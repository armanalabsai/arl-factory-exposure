"""Stage 2: ecosystems, version orders, shared slots, yanks, freezes, stage-1 import, dashboard."""
import json
import os
import re
import unittest

from app import versions
from tests.support import Client

HERE = os.path.dirname(__file__)


def older(ecosystem, first, second):
    return versions.parse(ecosystem, first) < versions.parse(ecosystem, second)


class Orders(unittest.TestCase):
    def test_each_chain_is_strictly_increasing(self):
        chains = {
            "plain": ["0.0.0", "0.0.1", "0.1.0", "1.9.0", "1.10.0", "2.0.0"],
            "wren": ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta",
                     "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-1", "1.0.0-2",
                     "1.0.0", "1.0.1"],
            "heron": ["0.9", "1.0.dev0", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1",
                      "1.0.1.dev0", "1.0.1", "1.1", "1!0.1"],
            "crane": ["1.0~rc1-1", "1.0~~", "1.0-1", "1.0-2", "1.0a", "1.0.", "1.0+", "1.1",
                      "1.10", "2:0.1"],
        }
        chains["crane"].remove("1.0~~")                  # not older than 1.0~rc1: checked below
        for ecosystem, chain in chains.items():
            for low, high in zip(chain, chain[1:]):
                self.assertTrue(older(ecosystem, low, high), (ecosystem, low, high))
                self.assertFalse(older(ecosystem, high, low), (ecosystem, high, low))
        self.assertTrue(older("crane", "1.0~~", "1.0~rc1"))

    def test_the_same_version_written_two_ways(self):
        for ecosystem, first, second in (
                ("wren", "1.0.0+a", "1.0.0+b.2"), ("heron", "2.0", "2.0.0"),
                ("heron", "0!2.0.0", "2"), ("crane", "1.01", "1.1"), ("crane", "1.0", "0:1.0-0"),
                ("crane", "1a", "1a0")):
            self.assertEqual(versions.parse(ecosystem, first), versions.parse(ecosystem, second),
                             (ecosystem, first, second))

    def test_wren_numeric_identifiers_are_newer_than_alphanumeric_ones(self):
        self.assertTrue(older("wren", "1.0.0-zzz", "1.0.0-0"))
        self.assertTrue(older("wren", "1.0.0-a", "1.0.0-a.0"))

    def test_text_that_is_not_a_version(self):
        for ecosystem, text in (
                ("plain", "1.0"), ("plain", "1.0.0-rc1"), ("plain", "01.0.0"),
                ("wren", "1.0.0-"), ("wren", "1.0.0-01"), ("wren", "1.0.0+"), ("wren", "1.0"),
                ("wren", "1.0.0-a..b"), ("wren", "1.0.0-a_b"),
                ("heron", ""), ("heron", "1.2.3.4.5.6"), ("heron", "1.0rc"), ("heron", "1.0.post"),
                ("heron", "01.0"), ("heron", "1.0a1.post1"), ("heron", "!1.0"),
                ("crane", "a1"), ("crane", "1.0-1-2"), ("crane", ""), ("crane", "1_0"),
                ("crane", "1234567890"), ("crane", "1.0-1234567890"), ("crane", "01:1.0"),
                ("wren", "1.0.0-" + "a" * 60)):
            self.assertIsNone(versions.parse(ecosystem, text), (ecosystem, text))
        self.assertIsNotNone(versions.parse("wren", "1.0.0-" + "a" * 58))
        self.assertIsNone(versions.parse("plain", 1))


class Base(unittest.TestCase):
    def setUp(self):
        self.api = Client()
        self.api.reset()

    def release(self, ecosystem, package, *texts, day=0):
        for text in texts:
            body = {"package": package, "version": text, "day": day}
            if ecosystem:
                body["ecosystem"] = ecosystem
            self.assertEqual(self.api.post("/releases", "feed", body)[0], 201, text)

    def advise(self, advisory_id, ecosystem, package, fixed, severity=50, introduced=None):
        body = {"advisory_id": advisory_id, "package": package, "severity": severity,
                "ranges": [{"introduced": introduced, "fixed": fixed}], "likelihood": 10,
                "day": 0}
        if ecosystem:
            body["ecosystem"] = ecosystem
        self.assertEqual(self.api.post("/advisories", "feed", body)[0], 201)

    def scan(self, deployment_id, *running, day=0):
        packages = [{"ecosystem": e, "package": p, "version": v} for e, p, v in running]
        return self.api.post(f"/deployments/{deployment_id}/scans", "scanner",
                             {"day": day, "packages": packages})

    def plan(self, day=0, slots=10):
        status, answer = self.api.post("/plans", "ops", {"day": day, "slots": slots})
        self.assertEqual(status, 201, answer)
        return [(u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                for u in answer["plan"]["upgrades"]]


class Ecosystems(Base):
    def test_a_package_is_its_ecosystem_and_its_name(self):
        self.release("wren", "libz", "1.0.0")
        self.release(None, "libz", "1.0.0")
        status, answer = self.api.post("/releases", "feed", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0+x", "day": 1})
        self.assertEqual((status, answer["error"]["code"]), (409, "already_released"))
        self.assertEqual(self.api.post("/releases", "feed", {
            "ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 0})[0], 422)
        for bad in (None, 3, ["wren"], "Wren", ""):
            self.assertEqual(self.api.post("/releases", "feed", {
                "ecosystem": bad, "package": "q", "version": "1.0.0", "day": 0})[0], 422, bad)

    def test_records_name_their_ecosystem_and_keep_the_text_as_written(self):
        self.release("heron", "libz", "2.0")
        self.assertEqual(self.api.post("/releases", "feed", {
            "ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 0},
            key="k")[1], {"release": {"ecosystem": "heron", "package": "libz",
                                      "version": "2.1.0", "day": 0,
                                      "requires": []}})
        self.advise("A1", "heron", "libz", "2.1.0")
        advisory = self.api.get("/advisories/A1")[1]["advisory"]
        self.assertEqual((advisory["ecosystem"], advisory["ranges"][0]["fixed"]),
                         ("heron", "2.1.0"))
        self.assertEqual(self.api.post("/advisories", "feed", {
            "advisory_id": "A2", "ecosystem": "crane", "package": "libz", "severity": 5,
            "likelihood": 5, "day": 0, "ranges": [{"introduced": None, "fixed": "2.0.0"}]})[0],
            201)
        self.assertEqual(self.scan("d1", ("heron", "libz", "2.0.0"))[1]["deployment"][
            "packages"], [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}])
        rows = self.api.get("/exposures")[1]["exposures"]
        self.assertEqual([(r["ecosystem"], r["version"]) for r in rows], [("heron", "2.0.0")])
        self.assertEqual(self.scan("d1", ("heron", "libz", "2.0"))[0], 200)

    def test_a_version_of_another_ecosystem_is_refused(self):
        self.release("wren", "libz", "1.0.0")
        body = {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "day": 0,
                "severity": 1, "likelihood": 1,
                "ranges": [{"introduced": None, "fixed": "1.0.0-rc.1"}]}
        self.assertEqual(self.api.post("/advisories", "feed", body)[0], 422)
        self.assertEqual(self.scan("d1", ("plain", "libz", "1.0.0-rc.1"))[0], 422)
        self.assertEqual(self.scan("d1", ("wren", "libz", "1.0.0"))[0], 200)
        self.assertEqual(self.scan("d1", ("wren", "libz", "1.0.0+other"))[0], 200)
        self.assertEqual(self.scan("d1", ("wren", "libz", "1.0.1"))[0], 409)

    def test_packages_are_listed_by_ecosystem_then_name(self):
        for ecosystem in ("wren", "plain", "crane"):
            self.release(ecosystem, "b", "1.0.0")
            self.release(ecosystem, "a", "1.0.0")
        self.scan("d1", *[(e, p, "1.0.0") for e in ("wren", "crane", "plain") for p in "ba"])
        packages = self.api.get("/deployments/d1")[1]["deployment"]["packages"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in packages], [
            ("crane", "a"), ("crane", "b"), ("plain", "a"), ("plain", "b"), ("wren", "a"),
            ("wren", "b")])
        self.assertEqual(self.scan("d1", ("wren", "a", "1.0.0"), ("wren", "a", "1.0.0"))[0], 422)

    def test_exposures_can_be_filtered_by_ecosystem(self):
        for ecosystem in ("wren", "crane"):
            self.release(ecosystem, "libz", "1.0", "1.1") if ecosystem == "crane" else \
                self.release(ecosystem, "libz", "1.0.0", "1.1.0")
        self.advise("A1", "wren", "libz", "1.1.0")
        self.advise("A2", "crane", "libz", "1.1")
        self.scan("d1", ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"))
        both = self.api.get("/exposures")[1]["exposures"]
        self.assertEqual([r["advisory_id"] for r in both], ["A1", "A2"])
        for ecosystem, want in (("wren", ["A1"]), ("crane", ["A2"]), ("plain", [])):
            got = self.api.get(f"/exposures?ecosystem={ecosystem}")[1]["exposures"]
            self.assertEqual([r["advisory_id"] for r in got], want)
        first = self.api.get("/exposures?ecosystem=crane&limit=1")[1]
        self.assertEqual((len(first["exposures"]), first["has_more"]), (1, False))
        page = self.api.get("/exposures?limit=1")[1]
        self.assertTrue(page["has_more"])
        for bad in ("pip", "", "Wren"):
            self.assertEqual(self.api.get(f"/exposures?ecosystem={bad}")[0], 422, bad)
        self.assertEqual(self.api.get("/exposures?ecosystem=wren&ecosystem=crane")[0], 422)


class Plans(Base):
    def exposed(self, ecosystem, texts, fixed, deployments=("d1", "d2", "d3"), package="libz"):
        self.release(ecosystem, package, *texts)
        self.advise(f"A-{ecosystem}-{package}", ecosystem, package, fixed)
        for deployment_id in deployments:
            self.scan(deployment_id, (ecosystem, package, texts[0]))

    def test_upgrades_of_one_package_to_one_version_share_a_slot(self):
        self.exposed("heron", ["1.0", "2.0"], "2.0")
        got = self.plan(0, 1)
        self.assertEqual(sorted(d for d, *_ in got), ["d1", "d2", "d3"])
        self.assertEqual({v for *_, v in got}, {"2.0"})

    def test_plain_upgrades_take_a_slot_each(self):
        self.exposed("plain", ["1.0.0", "2.0.0"], "2.0.0")
        self.assertEqual(len(self.plan(0, 2)), 2)

    def test_two_versions_or_two_packages_take_two_slots(self):
        for package in ("libz", "libq"):
            self.release("wren", package, "1.0.0", "2.0.0")
            self.advise(f"A-{package}", "wren", package, "2.0.0")
        for deployment_id in ("d1", "d2"):
            self.scan(deployment_id, ("wren", "libz", "1.0.0"), ("wren", "libq", "1.0.0"))
        self.assertEqual(len(self.plan(0, 1)), 2)

    def test_a_slot_that_is_left_is_used_while_an_upgrade_could_close_an_exposure(self):
        self.release("plain", "libz", "1.0.0", "2.0.0")
        self.release("crane", "libz", "1.0", "2.0")
        self.advise("A1", "plain", "libz", "2.0.0")
        self.advise("A2", "crane", "libz", "2.0")
        for deployment_id in ("d1", "d2", "d3"):
            self.scan(deployment_id, ("plain", "libz", "1.0.0"), ("crane", "libz", "1.0"))
        got = self.plan(0, 4)
        self.assertEqual(len(got), 6)          # three plain (3 slots) + three crane (1 slot)
        self.assertEqual(len(self.plan(1, 3)), 2)  # day 1 is in the windows of d3 only
        self.assertEqual(self.api.get("/summary")[1]["day"], 1)

    def test_an_exposure_is_valued_over_the_wait_to_the_next_window_and_some_days_more(self):
        # d1 is upgraded on day 0 only (next window in 7 days), d3 on every day (next in 1).
        # Over 7 and 1 days the criticality-3 severity-10 exposure is worth 210 against 100;
        # over 12 and 6 days it is worth 360 against 600, so the one slot goes to d3.
        for package, severity, deployment_id in (("libz", 10, "d1"), ("libq", 100, "d3")):
            self.release("plain", package, "1.0.0", "2.0.0")
            self.advise(f"A-{package}", "plain", package, "2.0.0", severity=severity)
            self.scan(deployment_id, ("plain", package, "1.0.0"))
        self.assertEqual(self.plan(0, 1), [("d3", "plain", "libq", "2.0.0")])

    def test_slots_never_exceeded(self):
        self.release("plain", "libz", "1.0.0", "2.0.0")
        self.release("crane", "libz", "1.0", "2.0")
        self.advise("A1", "plain", "libz", "2.0.0")
        self.advise("A2", "crane", "libz", "2.0")
        for deployment_id in ("d1", "d2", "d3"):
            self.scan(deployment_id, ("plain", "libz", "1.0.0"), ("crane", "libz", "1.0"))
        for day, slots in ((7, 0), (14, 1), (21, 2), (28, 3)):
            got = self.plan(day, slots)
            used = len({(e, p, v) for _, e, p, v in got if e != "plain"}) + \
                sum(1 for _, e, *_ in got if e == "plain")
            self.assertLessEqual(used, slots)

    def test_a_yanked_release_is_never_planned_and_the_walk_goes_on(self):
        self.release("wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        self.advise("A1", "wren", "libz", "1.1.0")
        self.scan("d1", ("wren", "libz", "1.0.0"))
        self.assertEqual(self.api.post("/yanks", "feed", {
            "ecosystem": "wren", "package": "libz", "version": "1.2.0+x", "day": 0})[0], 200)
        self.assertEqual(self.plan(0, 5), [("d1", "wren", "libz", "1.1.0")])
        self.api.post("/yanks", "feed", {"ecosystem": "wren", "package": "libz",
                                         "version": "1.1.0", "day": 1})
        self.assertEqual(self.plan(1, 5), [])      # no release closes it, nothing to plan

    def test_a_frozen_deployment_is_left_out_on_its_frozen_days(self):
        self.exposed("plain", ["1.0.0", "2.0.0"], "2.0.0", deployments=("d3",))
        self.assertEqual(self.api.post("/freezes", "tok-t1", {
            "deployment_id": "d3", "from": 2, "until": 3, "day": 0})[0], 201)
        self.assertEqual(self.plan(1, 5), [("d3", "plain", "libz", "2.0.0")])
        self.assertEqual(self.plan(2, 5), [])
        self.assertEqual(self.plan(3, 5), [])
        self.assertEqual(self.plan(4, 5), [("d3", "plain", "libz", "2.0.0")])


class Yanks(Base):
    def test_a_yank_names_the_release_as_it_was_released(self):
        self.release("heron", "libz", "2.0")
        status, answer = self.api.post("/yanks", "feed", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9})
        self.assertEqual((status, answer), (200, {"yank": {
            "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}))
        again = self.api.post("/yanks", "feed", {"ecosystem": "heron", "package": "libz",
                                                 "version": "2.0", "day": 9})
        self.assertEqual((again[0], again[1]["error"]["code"]), (409, "already_yanked"))
        unknown = self.api.post("/yanks", "feed", {"ecosystem": "heron", "package": "libz",
                                                   "version": "3.0", "day": 9})
        self.assertEqual((unknown[0], unknown[1]["error"]["code"]), (409, "unknown_release"))
        self.assertEqual(self.api.post("/yanks", "feed", {
            "package": "libz", "version": "2.0", "day": 9})[0], 422)
        self.assertEqual(self.api.post("/yanks", "ops", {
            "package": "libz", "version": "2.0.0", "day": 9})[0], 403)
        self.assertEqual(self.api.post("/yanks", "feed", {
            "package": "libz", "version": "2.0.0", "day": 1}, key=False)[0], 422)

    def test_a_scan_may_still_report_a_yanked_release(self):
        self.release("plain", "libz", "1.0.0")
        self.api.post("/yanks", "feed", {"package": "libz", "version": "1.0.0", "day": 0})
        self.assertEqual(Plans.scan(self, "d1", ("plain", "libz", "1.0.0"))[0], 200)


class Freezes(Base):
    def test_a_freeze_answers_and_is_checked(self):
        body = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
        self.assertEqual(self.api.post("/freezes", "ops", body), (201, {"freeze": body}))
        for change in ({"from": 9}, {"until": 11}, {"from": -1}, {"until": 1.5}, {"extra": 1},
                       {"deployment_id": 1}):
            self.assertEqual(self.api.post("/freezes", "ops", {**body, **change})[0], 422, change)
        self.assertEqual(self.api.post("/freezes", "ops", {**body, "from": 10, "until": 10})[0],
                         201)

    def test_who_may_freeze_what(self):
        body = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
        self.assertEqual(self.api.post("/freezes", "tok-t1", body)[0], 201)
        self.assertEqual(self.api.post("/freezes", "tok-t2", body)[0], 404)
        self.assertEqual(self.api.post("/freezes", "feed", body)[0], 403)
        self.assertEqual(self.api.post("/freezes", "scanner", body)[0], 403)
        self.assertEqual(self.api.post("/freezes", "ops", {**body, "deployment_id": "zz"})[0], 404)
        self.assertEqual(self.api.post("/freezes", "nobody", body)[0], 401)
        key = self.api.post("/freezes", "tok-t1", body, key="fz")
        self.assertEqual(self.api.post("/freezes", "tok-t1", body, key="fz"), key)
        self.assertEqual(self.api.post("/freezes", "tok-t1", {**body, "until": 3}, key="fz")[0],
                         409)

    def test_a_freeze_survives_a_restart_and_a_transfer(self):
        Plans.exposed(self, "plain", ["1.0.0", "2.0.0"], "2.0.0", deployments=("d3",))
        self.api.post("/freezes", "ops", {"deployment_id": "d3", "from": 2, "until": 3,
                                          "day": 0})
        document = self.api.call("GET", "/_test/export")[1]
        for other in (self.restarted(), self.imported(document)):
            self.assertEqual(other.post("/plans", "ops", {"day": 2, "slots": 5})[1]["plan"][
                "upgrades"], [])

    def restarted(self):
        self.api.start()
        return self.api

    def imported(self, document):
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=document)[0], 204)
        return other


class Upgrade(unittest.TestCase):
    def test_a_stage_1_export_is_taken_over(self):
        with open(os.path.join(HERE, "stage1_export.json"), encoding="utf-8") as handle:
            document = json.load(handle)
        records = document["records"]
        api = Client()
        self.assertEqual(api.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(api.get("/summary")[1], {"day": 8, "open_exposures": 2, "overdue": 0,
                                                   "exploited_open": 2, "risk": 6000})
        rows = api.get("/exposures")[1]["exposures"]
        self.assertEqual([(r["deployment_id"], r["ecosystem"], r["package"], r["version"])
                          for r in rows], [("d1", "plain", "libz", "1.0.0"),
                                           ("d2", "plain", "libz", "1.1.0")])
        packages = api.get("/deployments/d1")[1]["deployment"]["packages"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in packages],
                         [("plain", "libq"), ("plain", "libz")])
        plan = next(r for r in records if r.get("path") == "/plans")
        self.assertEqual(api.post("/plans", "ops", {"day": 7, "slots": 5}, key="plan-1"),
                         (plan["status"], plan["resp"]))
        self.assertEqual(api.post("/plans", "ops", {"day": 8, "slots": 5})[0], 201)
        self.assertEqual(api.post("/plans", "ops", {"day": 8, "slots": 5})[1]["error"]["code"],
                         "already_planned")
        refused = next(r for r in records if r.get("status") == 409 and r.get("path") == "/releases"
                       and r["key"] == "dup")
        self.assertEqual(api.post("/releases", "feed2", refused["body"], key="dup"),
                         (409, refused["resp"]))
        self.assertEqual(api.post("/releases", "feed", {"package": "libz", "version": "1.3.0",
                                                         "day": 8})[0], 401)
        self.assertEqual(api.post("/releases", "feed2", {"package": "libz", "version": "1.3.0",
                                                          "day": 7})[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(api.post("/releases", "feed2", {"package": "libz", "version": "1.3.0",
                                                          "day": 8})[0], 201)
        again = api.call("GET", "/_test/export")[1]
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=again)[0], 204)
        self.assertEqual(other.get("/summary"), api.get("/summary"))

    def test_a_document_that_was_not_exported_is_refused(self):
        with open(os.path.join(HERE, "stage1_export.json"), encoding="utf-8") as handle:
            document = json.load(handle)
        document["records"][2]["body"]["day"] = 50
        self.assertEqual(Client().call("POST", "/_test/import", body=document)[0], 422)


class Dashboard(unittest.TestCase):
    def test_the_page_is_served_without_a_token_and_loads_nothing_from_elsewhere(self):
        api = Client()
        status, page = api.call("GET", "/dashboard")
        self.assertEqual((status, page.content_type), (200, "text/html; charset=utf-8"))
        ids = set(re.findall(r'data-testid="([^"]+)"', page.text))
        for want in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                     "summary-day", "summary-open-exposures", "summary-overdue",
                     "summary-exploited-open", "summary-risk", "exposures-ecosystem",
                     "exposures"):
            self.assertIn(want, ids)
        self.assertEqual(re.findall(r'(?:src|href)="[^"#]', page.text), [])
        self.assertNotIn("http://", page.text)
        self.assertNotIn("https://", page.text)
        self.assertEqual(re.findall(r'<option value="([^"]*)"', page.text),
                         ["", "plain", "wren", "heron", "crane"])
        self.assertEqual(api.call("POST", "/dashboard")[0], 405)


if __name__ == "__main__":
    unittest.main()
