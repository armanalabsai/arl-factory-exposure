"""Stage 3: requirements, via, plans that move packages together, reading the past, upgrades."""
import json
import os
import random
import time
import unittest
from unittest import mock

from app import planner
from tests.support import FLEET, Client

HERE = os.path.dirname(__file__)
ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


def between(first, last):
    return {"introduced": first, "fixed": last}


def needs(package, first, last):
    return {"package": package, "range": between(first, last)}


class Base(unittest.TestCase):
    def setUp(self):
        self.api = Client()
        self.api.reset()

    def release(self, package, version, day=0, requires=None, ecosystem="wren"):
        body = {"ecosystem": ecosystem, "package": package, "version": version, "day": day}
        if requires is not None:
            body["requires"] = requires
        return self.api.post("/releases", "feed", body)

    def scan(self, deployment_id, day, **running):
        packages = [{"ecosystem": "wren", "package": p, "version": v}
                    for p, v in sorted(running.items())]
        return self.api.post(f"/deployments/{deployment_id}/scans", "scanner",
                             {"day": day, "packages": packages})

    def advise(self, advisory_id, package, fixed, day, severity=50, first="0.0.0"):
        return self.api.post("/advisories", "feed", {
            "advisory_id": advisory_id, "ecosystem": "wren", "package": package,
            "ranges": [between(first, fixed)], "severity": severity, "likelihood": 100,
            "day": day})

    def exposures(self, query="", token="ops"):
        status, body = self.api.get(f"/exposures{query}", token)
        return status, body

    def plan(self, day, slots):
        status, body = self.api.post("/plans", "ops", {"day": day, "slots": slots})
        self.assertEqual(status, 201, body)
        return body["plan"]["upgrades"]


class Requires(Base):
    def test_a_release_shows_what_it_requires_and_nothing_when_it_requires_nothing(self):
        status, body = self.release("app", "2.1.0", 3, [needs("libz", "1.2.0", "2.0.0")])
        self.assertEqual((status, body["release"]["requires"]), (201, [needs("libz", "1.2.0", "2.0.0")]))
        self.assertEqual(self.release("lib", "1.0.0", 3)[1]["release"]["requires"], [])
        self.assertEqual(self.release("lib", "1.1.0", 3, requires=[])[1]["release"]["requires"], [])

    def test_a_requirement_is_checked(self):
        bad = {
            "not a list": {"package": "libz", "range": between("1.0.0", "2.0.0")},
            "more than ten": [needs(f"lib{n}", "1.0.0", "2.0.0") for n in range(11)],
            "its own package": [needs("app", "1.0.0", "2.0.0")],
            "a package twice": [needs("libz", "1.0.0", "2.0.0"), needs("libz", "1.1.0", "1.5.0")],
            "an ecosystem": [{"ecosystem": "wren", **needs("libz", "1.0.0", "2.0.0")}],
            "no range": [{"package": "libz"}],
            "no package": [{"range": between("1.0.0", "2.0.0")}],
            "a bad package": [needs("Libz!", "1.0.0", "2.0.0")],
            "a bad version": [needs("libz", "1.0", "2.0.0")],
            "an empty range": [needs("libz", "2.0.0", "2.0.0")],
            "a reversed range": [needs("libz", "2.0.0", "1.0.0")],
            "an extra range key": [{"package": "libz", "range": {**between("1.0.0", "2.0.0"),
                                                                 "x": 1}}],
            "an unordered wren range": [needs("libz", "1.0.0", "1.0.0-rc.1")],
        }
        for what, requires in bad.items():
            status, body = self.release("app", "2.1.0", requires=requires)
            self.assertEqual((what, status, body["error"]["code"]),
                             (what, 422, "validation_failed"))
        self.assertEqual(self.release("app", "2.1.0", requires=[
            needs(f"lib{n}", "1.0.0", "2.0.0") for n in range(10)])[0], 201)

    def test_a_range_may_leave_an_end_open_and_the_package_need_not_be_released(self):
        status, body = self.release("app", "1.0.0", requires=[
            {"package": "libz", "range": {"introduced": None, "fixed": None}},
            {"package": "libq", "range": {"introduced": "1.0.0", "fixed": None}}])
        self.assertEqual(status, 201, body)

    def test_a_yank_takes_no_requirements(self):
        self.release("app", "1.0.0")
        status, _ = self.api.post("/yanks", "feed", {"ecosystem": "wren", "package": "app",
                                                     "version": "1.0.0", "day": 0, "requires": []})
        self.assertEqual(status, 422)

    def test_requirements_survive_a_restart(self):
        self.release("libz", "1.0.0")
        self.release("app", "1.0.0", requires=[needs("libz", "1.0.0", "2.0.0")])
        self.advise("A1", "libz", "1.1.0", 0)
        self.scan("d1", 1, libz="1.0.0", app="1.0.0")
        before = self.exposures()
        self.api.start()
        self.assertEqual(self.exposures(), before)
        self.assertEqual(before[1]["exposures"][0]["via"], ["app"])


class Via(Base):
    def fleet(self):
        self.release("libz", "1.0.0")
        self.release("api", "1.0.0", requires=[needs("libz", "1.0.0", "1.1.0")])
        self.release("worker", "1.0.0", requires=[needs("libz", "1.0.0", "2.0.0"),
                                                  needs("api", "0.0.0", "9.0.0")])
        self.release("tool", "1.0.0")
        self.advise("A1", "libz", "1.1.0", 0)
        self.advise("A2", "api", "1.1.0", 0)
        self.advise("A3", "tool", "1.1.0", 0)

    def test_an_exposure_names_the_top_level_packages_that_bring_it_in(self):
        self.fleet()
        self.release("libz", "1.0.1")
        self.scan("d1", 1, libz="1.0.0", api="1.0.0", worker="1.0.0", tool="1.0.0")
        rows = {row["advisory_id"]: row for row in self.exposures()[1]["exposures"]}
        self.assertEqual(rows["A1"]["via"], ["worker"])      # api is required by the worker
        self.assertEqual(rows["A2"]["via"], ["worker"])
        self.assertEqual(rows["A3"]["via"], ["tool"])        # top-level: itself

    def test_a_requirement_that_does_not_hold_still_counts_and_a_missing_package_does_not(self):
        self.fleet()
        self.release("api", "2.0.0")
        self.scan("d1", 1, libz="1.0.0", api="1.0.0")        # no worker: api is top-level
        rows = {row["advisory_id"]: row["via"] for row in self.exposures()[1]["exposures"]}
        self.assertEqual(rows, {"A1": ["api"], "A2": ["api"]})

    def test_a_cycle_has_no_top_level_package(self):
        self.release("a", "1.0.0", requires=[needs("b", "0.0.0", "9.0.0")])
        self.release("b", "1.0.0", requires=[needs("a", "0.0.0", "9.0.0")])
        self.advise("A1", "a", "2.0.0", 0)
        self.scan("d1", 1, a="1.0.0", b="1.0.0")
        self.assertEqual(self.exposures()[1]["exposures"][0]["via"], [])

    def test_via_lists_names_in_order_once(self):
        for name in ("zed", "alpha", "mid"):
            self.release(name, "1.0.0", requires=[needs("libz", "0.0.0", "9.0.0")])
        self.release("libz", "1.0.0")
        self.advise("A1", "libz", "2.0.0", 0)
        self.scan("d1", 1, libz="1.0.0", zed="1.0.0", alpha="1.0.0", mid="1.0.0")
        self.assertEqual(self.exposures()[1]["exposures"][0]["via"], ["alpha", "mid", "zed"])


class Past(Base):
    def history(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0")
        self.release("libz", "1.2.0")
        self.scan("d1", 2, libz="1.0.0")                      # opens A1 on day 5
        self.advise("A1", "libz", "1.1.0", 5, severity=90)
        self.api.post("/advisories/A1/exploited", "feed", {"day": 8})
        self.api.post("/deployments/d1/changes", "ops", {"day": 9, "criticality": 5})
        self.api.post("/deployments/d1/changes", "ops", {"day": 10, "windows": [1, 2]})
        self.scan("d1", 20, libz="1.2.0")                     # closes it
        self.scan("d1", 30, libz="1.0.0")                     # opens it again
        self.scan("d2", 31, libz="1.0.0")

    def test_exposures_as_they_stood(self):
        self.history()
        row = lambda **now: {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren",
                             "package": "libz", "version": "1.0.0", "via": ["libz"],
                             "opened_day": 5, "fix_by": 12, "exploited": False,
                             "overdue": False, "accepted_until": None, **now}
        self.assertEqual(self.exposures("?as_of=4")[1]["exposures"], [])
        self.assertEqual(self.exposures("?as_of=5")[1]["exposures"], [row()])
        self.assertEqual(self.exposures("?as_of=8")[1]["exposures"], [row(exploited=True)])
        self.assertEqual(self.exposures("?as_of=12")[1]["exposures"], [row(exploited=True)])
        self.assertEqual(self.exposures("?as_of=13")[1]["exposures"],
                         [row(exploited=True, overdue=True)])
        self.assertEqual(self.exposures("?as_of=19")[1]["exposures"],
                         [row(exploited=True, overdue=True)])
        self.assertEqual(self.exposures("?as_of=20")[1]["exposures"], [])
        self.assertEqual(self.exposures("?as_of=29")[1]["exposures"], [])
        now = self.exposures("?as_of=30")[1]["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"]) for r in now],
                         [("d1", 30, 37)])
        self.assertEqual(self.exposures("?as_of=31"), self.exposures())
        self.assertEqual(len(self.exposures("?as_of=31")[1]["exposures"]), 2)

    def test_the_version_is_the_one_run_then(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.0.5")
        self.advise("A1", "libz", "1.1.0", 0)
        self.scan("d1", 3, libz="1.0.0")
        self.scan("d1", 6, libz="1.0.5")
        self.assertEqual(self.exposures("?as_of=5")[1]["exposures"][0]["version"], "1.0.0")
        self.assertEqual(self.exposures("?as_of=6")[1]["exposures"][0]["version"], "1.0.5")

    def test_via_is_the_one_it_had_then(self):
        self.release("libz", "1.0.0")
        self.release("app", "1.0.0", requires=[needs("libz", "1.0.0", "2.0.0")])
        self.advise("A1", "libz", "2.0.0", 0)
        self.scan("d1", 3, libz="1.0.0")
        self.scan("d1", 6, libz="1.0.0", app="1.0.0")
        self.assertEqual(self.exposures("?as_of=5")[1]["exposures"][0]["via"], ["libz"])
        self.assertEqual(self.exposures("?as_of=6")[1]["exposures"][0]["via"], ["app"])

    def test_the_other_parameters_still_apply(self):
        self.history()
        status, body = self.exposures("?as_of=31&limit=1")
        self.assertEqual((status, len(body["exposures"]), body["has_more"]), (200, 1, True))
        after = "d1/A1"
        status, body = self.exposures(f"?as_of=31&after={after}&ecosystem=wren")
        self.assertEqual([(r["deployment_id"]) for r in body["exposures"]], ["d2"])
        self.assertEqual(self.exposures("?as_of=31&ecosystem=heron")[1]["exposures"], [])
        self.assertEqual(self.exposures("?as_of=12&deployment_id=d2")[1]["exposures"], [])
        status, body = self.exposures("?as_of=12", "tok-t2")
        self.assertEqual(body["exposures"], [])

    def test_as_of_is_a_day_up_to_the_highest_accepted(self):
        self.history()
        for bad in ("32", "-1", "1.5", "x", "", "03", "1&as_of=2", "999999999999"):
            query = bad if bad.startswith("1&") else f"{bad}"
            status, body = self.exposures(f"?as_of={query}")
            self.assertEqual((bad, status, body["error"]["code"]),
                             (bad, 422, "validation_failed"))
        self.assertEqual(self.exposures("?as_of=0")[0], 200)
        self.assertEqual(self.exposures("?as_of=31")[0], 200)
        self.assertEqual(self.exposures("?limit=0&as_of=99")[1]["error"]["code"],
                         "validation_failed")

    def test_the_highest_day_counts_only_what_was_accepted(self):
        self.api.release("1.0.0", 3)
        self.api.post("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 50})
        self.assertEqual(self.exposures("?as_of=4")[0], 422)

    def test_the_summary_as_it_stood(self):
        self.history()
        self.assertEqual(self.api.get("/summary?as_of=4")[1], {
            "day": 4, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(self.api.get("/summary?as_of=5")[1]["risk"], 3 * 90)
        self.assertEqual(self.api.get("/summary?as_of=8")[1], {
            "day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 90 * 10})
        self.assertEqual(self.api.get("/summary?as_of=9")[1]["risk"], 5 * 90 * 10)
        self.assertEqual(self.api.get("/summary?as_of=13")[1], {
            "day": 13, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
            "risk": 5 * 90 * 10 * 5})
        self.assertEqual(self.api.get("/summary?as_of=20")[1]["open_exposures"], 0)
        self.assertEqual(self.api.get("/summary?as_of=31")[1], self.api.get("/summary")[1])
        self.assertEqual(self.api.get("/summary?as_of=32")[0], 422)
        self.assertEqual(self.api.get("/summary?as_of=x")[0], 422)

    def test_a_deployment_as_it_stood(self):
        self.history()
        shown = lambda day, token="ops": self.api.get(f"/deployments/d1?as_of={day}", token)[1][
            "deployment"]
        self.assertEqual(shown(0), {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                    "windows": [0], "packages": [], "last_scan_day": None})
        self.assertEqual(shown(1)["last_scan_day"], None)
        self.assertEqual(shown(2)["packages"], [{"ecosystem": "wren", "package": "libz",
                                                 "version": "1.0.0"}])
        self.assertEqual((shown(9)["criticality"], shown(9)["windows"]), (5, [0]))
        self.assertEqual((shown(10)["criticality"], shown(10)["windows"]), (5, [1, 2]))
        self.assertEqual((shown(25)["packages"][0]["version"], shown(25)["last_scan_day"]),
                         ("1.2.0", 20))
        self.assertEqual(shown(31, "tok-t1"), self.api.get("/deployments/d1")[1]["deployment"])
        self.assertEqual(self.api.get("/deployments/d1?as_of=32")[0], 422)
        self.assertEqual(self.api.get("/deployments/d1?as_of=-3")[0], 422)
        self.assertEqual(self.api.get("/deployments/d1?as_of=3", "tok-t2")[0], 404)

    def test_the_past_survives_a_restart(self):
        self.history()
        asked = ["/exposures?as_of=6", "/exposures?as_of=15", "/summary?as_of=9",
                 "/deployments/d1?as_of=10"]
        before = [self.api.get(path) for path in asked]
        self.api.start()
        self.assertEqual([self.api.get(path) for path in asked], before)
        status, document = self.api.get("/_test/export")
        self.assertEqual(status, 200)
        self.api.call("POST", "/_test/import", "ops", document)
        self.assertEqual([self.api.get(path) for path in asked], before)


class Upgrades(Base):
    def stage_two_export(self):
        self.release("libz", "1.0.0", 2)
        self.release("libz", "1.1.0", 4)
        self.advise("A1", "libz", "1.1.0", 7)
        self.scan("d1", 9, libz="1.0.0")
        self.api.post("/plans", "ops", {"day": 14, "slots": 3})
        status, document = self.api.get("/_test/export")
        document = {**document, "format": "exposure-service/2"}
        return document

    def test_a_stage_two_export_is_taken_over(self):
        document = self.stage_two_export()
        before = self.api.get("/exposures")
        self.assertEqual(self.api.call("POST", "/_test/import", "ops", document)[0], 204)
        self.assertEqual(self.api.get("/exposures")[1]["exposures"][0]["via"], ["libz"])
        self.assertEqual(self.api.get("/exposures")[1]["has_more"], before[1]["has_more"])
        self.assertEqual(self.api.post("/releases", "feed", {
            "ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 20})[0], 201)

    def test_after_such_an_import_as_of_is_at_least_the_highest_day(self):
        document = self.stage_two_export()
        self.api.call("POST", "/_test/import", "ops", document)
        for day in (0, 9, 13):
            self.assertEqual(self.api.get(f"/exposures?as_of={day}")[0], 422, day)
            self.assertEqual(self.api.get(f"/summary?as_of={day}")[0], 422, day)
            self.assertEqual(self.api.get(f"/deployments/d1?as_of={day}")[0], 422, day)
        self.assertEqual(self.api.get("/exposures?as_of=14")[0], 200)
        self.assertEqual(self.api.get("/summary?as_of=14")[1]["open_exposures"], 1)
        self.assertEqual(self.api.get("/deployments/d1?as_of=14")[0], 200)
        self.api.start()
        self.assertEqual(self.api.get("/exposures?as_of=13")[0], 422)

    def test_the_floor_is_kept_by_an_export_and_an_import_of_this_stage(self):
        document = self.stage_two_export()
        self.api.call("POST", "/_test/import", "ops", document)
        status, again = self.api.get("/_test/export")
        self.assertEqual(again["format"], "exposure-service/4")
        self.api.call("POST", "/_test/reset", "ops", FLEET)
        self.assertEqual(self.api.get("/summary?as_of=0")[0], 200)
        self.assertEqual(self.api.call("POST", "/_test/import", "ops", again)[0], 204)
        self.assertEqual(self.api.get("/summary?as_of=13")[0], 422)

    def test_a_response_completed_before_the_export_is_repeated_exactly(self):
        document = self.stage_two_export()
        sent = [record for record in document["records"] if record["kind"] == "call"][-1]
        self.api.call("POST", "/_test/import", "ops", document)
        status, body = self.api.call("POST", sent["path"], "ops", sent["body"], key=sent["key"])
        self.assertEqual((status, body), (sent["status"], sent["resp"]))

    def test_a_document_of_another_format_is_refused(self):
        document = self.stage_two_export()
        self.assertEqual(self.api.call("POST", "/_test/import", "ops",
                                       {**document, "format": "exposure-service/9"})[0], 422)

    def test_a_stage_one_export_is_still_taken_over(self):
        with open(os.path.join(HERE, "stage1_export.json"), encoding="utf-8") as one:
            document = json.load(one)
        self.assertEqual(self.api.call("POST", "/_test/import", "ops", document)[0], 204)


class Bundles(Base):
    """The example of the specification: libz, api and worker move together."""

    def setUp(self):
        super().setUp()
        self.api.reset({**FLEET, "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS}]})
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0")
        self.release("libz", "2.0.0")
        self.release("api", "1.0.0", requires=[needs("libz", "1.0.0", "1.1.0")])
        self.release("worker", "1.0.0", requires=[needs("libz", "1.0.0", "1.1.0")])
        self.release("api", "2.0.0", requires=[needs("libz", "1.1.0", None)])
        self.release("worker", "2.0.0", requires=[needs("libz", "1.1.0", "2.0.0")])
        self.advise("A1", "libz", "1.1.0", 0)
        self.scan("d1", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")

    def moves(self, upgrades):
        return sorted((u["package"], u["version"]) for u in upgrades)

    def test_three_slots_close_it_by_moving_the_clients_and_libz_together(self):
        self.assertEqual(self.moves(self.plan(0, 3)),
                         [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])

    def test_with_two_slots_no_set_fits_and_nothing_is_planned(self):
        self.assertEqual(self.plan(0, 2), [])

    def test_libz_alone_is_not_moved(self):
        for slots in (1, 2):
            self.assertNotIn(("libz", "1.1.0"), self.moves(self.plan(10 + slots, slots)))

    def test_a_plan_that_leaves_a_slot_unused_closes_nothing_it_could(self):
        plan = self.plan(0, 5)
        self.assertEqual(self.moves(plan), [("api", "2.0.0"), ("libz", "1.1.0"),
                                            ("worker", "2.0.0")])

    def test_a_package_that_needs_one_the_deployment_does_not_run_cannot_move(self):
        self.release("libz", "1.5.0")
        self.release("api", "3.0.0", requires=[needs("missing", "0.0.0", None)])
        self.assertNotIn(("api", "3.0.0"), self.moves(self.plan(0, 9)))

    def test_a_release_that_is_yanked_is_not_moved_to(self):
        self.api.post("/yanks", "feed", {"ecosystem": "wren", "package": "api",
                                         "version": "2.0.0", "day": 0})
        self.assertEqual(self.plan(0, 9), [])

    def test_the_other_deployment_joins_the_shared_slots(self):
        self.scan("d2", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")
        upgrades = self.plan(0, 3)
        self.assertEqual(sorted((u["deployment_id"], u["package"]) for u in upgrades),
                         [("d1", "api"), ("d1", "libz"), ("d1", "worker"),
                          ("d2", "api"), ("d2", "libz"), ("d2", "worker")])

    def test_a_plan_out_of_ordering_time_still_moves_what_the_requirements_force(self):
        with mock.patch.object(planner, "ORDER_SECONDS", 0):
            moves = self.moves(self.plan(0, 3))
        self.assertEqual(moves, [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])

    def test_a_plan_out_of_time_altogether_never_moves_libz_alone(self):
        with mock.patch.object(planner, "LAST_SECONDS", 0):
            moves = self.moves(self.plan(0, 3))
        if ("libz", "1.1.0") in moves:
            self.assertEqual(len(moves), 3)


class Chains(Base):
    """Packages that must move together are found however many they are."""

    def setUp(self):
        super().setUp()
        self.api.reset({**FLEET, "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS}]})

    def chain(self, size, cyclic=False, deployments=("d1",)):
        """p0..p(size-1): each release of p_i requires the same line of p_(i+1)."""
        for i in range(size):
            following = f"p{(i + 1) % size}" if cyclic or i + 1 < size else None
            for first, last in (("1.0.0", "2.0.0"), ("2.0.0", "3.0.0")):
                self.release(f"p{i}", first, requires=[needs(following, first, last)]
                             if following else [])
        self.advise("A1", "p0", "2.0.0", 0, severity=90)
        for deployment_id in deployments:
            self.scan(deployment_id, 0, **{f"p{i}": "1.0.0" for i in range(size)})

    def moved(self, plan):
        return sorted((u["deployment_id"], u["package"], u["version"]) for u in plan)

    def test_a_chain_of_any_length_moves_whole_when_the_slots_allow(self):
        for size in (13, 15, 20, 40):
            for slots in (size, size + 5):
                self.api.reset({**FLEET, "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                     "windows": ALL_DAYS}]})
                self.chain(size)
                self.assertEqual(self.moved(self.plan(0, slots)),
                                 sorted(("d1", f"p{i}", "2.0.0") for i in range(size)),
                                 (size, slots))

    def test_a_chain_with_one_slot_too_few_is_left_alone(self):
        self.chain(13)
        self.assertEqual(self.plan(0, 12), [])

    def test_a_chain_that_closes_on_itself_moves_whole(self):
        self.chain(15, cyclic=True)
        self.assertEqual(len(self.plan(0, 15)), 15)

    def fan_out(self):
        """p0 needs q0..q9 and each q_i needs r_i, in their 2.0.0 releases."""
        self.release("p0", "1.0.0")
        self.release("p0", "2.0.0", requires=[needs(f"q{i}", "2.0.0", "3.0.0") for i in range(10)])
        for i in range(10):
            self.release(f"q{i}", "1.0.0")
            self.release(f"q{i}", "2.0.0", requires=[needs(f"r{i}", "2.0.0", "3.0.0")])
            self.release(f"r{i}", "1.0.0")
            self.release(f"r{i}", "2.0.0")
        self.advise("A1", "p0", "2.0.0", 0, severity=90)
        names = ["p0"] + [f"{kind}{i}" for kind in "qr" for i in range(10)]
        self.scan("d1", 0, **{name: "1.0.0" for name in names})

    def test_one_package_that_needs_ten_that_each_need_one_moves_with_all_twenty_one(self):
        for slots in (21, 30):
            self.api.reset({**FLEET, "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS}]})
            self.fan_out()
            self.assertEqual(len(self.plan(0, slots)), 21, slots)

    def test_two_deployments_with_the_same_chain_share_its_slots(self):
        self.chain(13, deployments=("d1", "d2"))
        plan = self.plan(0, 13)
        self.assertEqual(len(plan), 26)
        self.assertEqual({u["deployment_id"] for u in plan}, {"d1", "d2"})


class Volume(Base):
    def test_a_full_fleet_with_dense_requirements_is_planned_in_under_a_second(self):
        """150 deployments of 30 consecutive packages out of 100, every release but the first
        requiring the next five packages."""
        self.api.reset({**FLEET, "deployments": [
            {"deployment_id": f"d{i:03}", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS}
            for i in range(150)]})
        for package in range(100):
            for version in range(12):
                needed = [needs(f"p{(package + k) % 100:03}", "1.0.0", "3.0.0") for k in range(1, 6)]
                self.release(f"p{package:03}", f"1.{version}.0", requires=needed if version else [])
            self.advise(f"A{package:03}", f"p{package:03}", "1.1.0", 0, severity=50 + package % 40)
        for i in range(150):
            self.scan(f"d{i:03}", 0, **{f"p{(i + k) % 100:03}": "1.0.0" for k in range(30)})
        began = time.monotonic()
        upgrades = self.plan(0, 1000)
        self.assertLess(time.monotonic() - began, 1.0)
        # the last five packages of a run need packages the deployment does not run: the other
        # twenty-five of each deployment all move, in one slot per package and version
        self.assertEqual(len(upgrades), 150 * 25)
        self.assertEqual(len({(one["package"], one["version"]) for one in upgrades}), 100)

    def test_a_start_of_quarter_with_every_exposure_open_fills_the_slots(self):
        """150 deployments of 30 random packages out of 100 (a quarter of them plain), six
        advisories on each package, releases 10 and up requiring three or ten peers: 27,000
        open exposures, every one with a release that closes it alone, and more upgrades than
        slots, so a plan that returns early with slots free is a break of rule 4."""
        rnd = random.Random(5)
        ecosystem = lambda package: "plain" if package % 4 == 0 else "wren"
        self.api.reset({**FLEET, "deployments": [
            {"deployment_id": f"d{i:03}", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS}
            for i in range(150)]})
        asked = {}
        for package in range(100):
            peers = [other for other in range(100)
                     if other != package and ecosystem(other) == ecosystem(package)]
            for version in range(20):
                count = 0 if version < 5 else 3 if version < 10 else 10
                asked[package, version] = rnd.sample(peers, count)
                status, _ = self.api.post("/releases", "feed", {
                    "ecosystem": ecosystem(package), "package": f"p{package:03}",
                    "version": f"1.{version}.0", "day": 0,
                    "requires": [needs(f"p{other:03}", "1.0.0", "3.0.0")
                                 for other in asked[package, version]]})
                self.assertEqual(status, 201)
            for number in range(6):
                self.api.post("/advisories", "feed", {
                    "advisory_id": f"A{package:03}{number}", "ecosystem": ecosystem(package),
                    "package": f"p{package:03}", "ranges": [between("1.0.0", f"1.{rnd.randint(1, 9)}.0")],
                    "severity": rnd.randint(20, 89), "likelihood": 50, "day": 0})
        running = {}
        for i in range(150):
            running[f"d{i:03}"] = rnd.sample(range(100), 30)
            self.api.post(f"/deployments/d{i:03}/scans", "scanner", {"day": 1, "packages": [
                {"ecosystem": ecosystem(package), "package": f"p{package:03}", "version": "1.0.0"}
                for package in sorted(running[f"d{i:03}"])]})
        began = time.monotonic()
        upgrades = self.plan(2, 1000)
        self.assertLess(time.monotonic() - began, 1.0)
        slots = sum(one["ecosystem"] == "plain" for one in upgrades) + len(
            {(one["package"], one["version"]) for one in upgrades if one["ecosystem"] != "plain"})
        self.assertEqual(slots, 1000)
        for one in upgrades:
            package, version = int(one["package"][1:]), int(one["version"].split(".")[1])
            self.assertTrue(all(other in running[one["deployment_id"]]
                                for other in asked[package, version]), one)


if __name__ == "__main__":
    unittest.main()
