"""Stage 4: amendments and withdrawals, exploits found late, late scans, reading what was known,
accepted risk and upgrades from stage 3."""
import random
import unittest
from unittest import mock

from app import planner

from tests.support import Client


class Base(unittest.TestCase):
    def setUp(self):
        self.api = Client()
        self.api.reset()
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.api.release(version)

    def amend(self, day, advisory_id="A1", **fields):
        return self.api.post(f"/advisories/{advisory_id}/amendments", "feed",
                             {"day": day, **fields})

    def withdraw(self, day, advisory_id="A1"):
        return self.api.post(f"/advisories/{advisory_id}/withdrawal", "feed", {"day": day})

    def exposures(self, query="", token="ops"):
        status, body = self.api.get(f"/exposures{query}", token)
        self.assertEqual(status, 200, body)
        return body["exposures"]

    def summary(self, query=""):
        status, body = self.api.get(f"/summary{query}")
        self.assertEqual(status, 200, body)
        return body

    def one(self, query=""):
        rows = self.exposures(query)
        self.assertEqual(len(rows), 1, rows)
        return rows[0]

    def code(self, answer):
        return answer[0], answer[1].get("error", {}).get("code")


def fixed(version):
    return [{"introduced": "1.0.0", "fixed": version}]


class Amendments(Base):
    def setUp(self):
        super().setUp()
        self.api.advise("A1", 1)          # 1.0.0 up to 1.2.0, severity 75
        self.api.scan("d1", 3, libz="1.1.0")

    def test_new_ranges_close_and_reopen_the_exposure(self):
        self.assertEqual(self.one()["opened_day"], 3)
        status, body = self.amend(10, ranges=fixed("1.1.0"))
        advisory = body["advisory"]
        self.assertEqual((status, advisory["ranges"], advisory["amended_day"],
                          advisory["withdrawn_day"]), (200, fixed("1.1.0"), 10, None))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.one("?as_of=9")["opened_day"], 3)
        self.amend(12, ranges=fixed("1.3.0"))
        self.assertEqual(self.one()["opened_day"], 12)
        self.assertEqual(self.exposures("?as_of=11"), [])
        self.assertEqual(self.api.get("/advisories/A1")[1]["advisory"]["amended_day"], 12)

    def test_a_new_severity_moves_fix_by_by_the_day_read(self):
        self.assertEqual(self.one()["fix_by"], 3 + 30)
        self.amend(10, severity=95)
        self.assertEqual(self.one()["fix_by"], 3 + 7)
        self.assertEqual(self.one("?as_of=9")["fix_by"], 3 + 30)
        self.assertEqual(self.api.get("/advisories/A1")[1]["advisory"]["severity"], 95)
        self.amend(11, severity=10)
        self.assertEqual(self.one()["fix_by"], 3 + 180)
        self.assertEqual(self.summary()["risk"], 3 * 10)

    def test_an_amendment_is_checked_in_the_order_of_the_spec(self):
        self.assertEqual(self.code(self.api.post("/advisories/A1/amendments", None, {"day": 5})),
                         (401, "unauthenticated"))
        self.assertEqual(self.code(self.api.post("/advisories/A1/amendments", "ops", {"day": 5})),
                         (403, "forbidden"))
        self.assertEqual(self.code(self.amend(5, "NOPE", severity=5)), (404, "not_found"))
        for body in ({"day": 5}, {"day": 5, "severity": 101}, {"day": 5, "ranges": []},
                     {"day": 5, "ranges": [{"introduced": "x", "fixed": "1.2.0"}]},
                     {"day": 5, "severity": 5, "other": 1}, {"severity": 5}):
            self.assertEqual(self.api.post("/advisories/A1/amendments", "feed", body)[0], 422, body)
        self.assertEqual(self.amend(20, severity=5)[0], 200)
        self.assertEqual(self.code(self.amend(19, severity=5)), (409, "stale_time"))
        self.assertEqual(self.code(self.amend(19, ranges="bad")), (422, "validation_failed"))

    def test_an_amendment_is_idempotent_and_its_key_cannot_be_reused(self):
        body = {"day": 6, "severity": 99}
        first = self.api.post("/advisories/A1/amendments", "feed", body, key="same")
        again = self.api.post("/advisories/A1/amendments", "feed", body, key="same")
        self.assertEqual((first[0], again), (200, first))
        other = self.api.post("/advisories/A1/amendments", "feed", {**body, "severity": 5},
                              key="same")
        self.assertEqual(self.code(other), (409, "idempotency_key_reuse"))

    def test_a_withdrawal_ends_every_exposure_and_blocks_further_changes(self):
        status, body = self.withdraw(8)
        self.assertEqual((status, body["advisory"]["withdrawn_day"],
                          body["advisory"]["amended_day"]), (200, 8, None))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.one("?as_of=7")["opened_day"], 3)
        self.assertEqual(self.summary()["open_exposures"], 0)
        for answer in (self.amend(9, severity=5), self.withdraw(9),
                       self.api.post("/advisories/A1/exploited", "feed", {"day": 9})):
            self.assertEqual(self.code(answer), (409, "withdrawn"))
        self.api.scan("d2", 9, libz="1.0.0")
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.api.get("/advisories/A1")[1]["advisory"]["withdrawn_day"], 8)

    def test_an_advisory_published_after_a_scan_exposes_from_its_day(self):
        self.api.advise("A2", 6, package="libz", severity=50)
        self.assertEqual({row["advisory_id"]: row["opened_day"] for row in self.exposures()},
                         {"A1": 3, "A2": 6})


class ExploitsFoundLate(Base):
    def setUp(self):
        super().setUp()
        self.api.advise("A1", 2)
        self.api.scan("d1", 3, libz="1.1.0")

    def flag(self, day, **fields):
        return self.api.post("/advisories/A1/exploited", "feed", {"day": day, **fields})

    def test_since_names_the_day_exploitation_began(self):
        status, body = self.flag(30, since=24)
        self.assertEqual((status, body["advisory"]["exploited_day"]), (200, 24))
        self.assertTrue(self.one()["exploited"])
        self.assertTrue(self.one("?as_of=24")["exploited"])
        self.assertFalse(self.one("?as_of=23")["exploited"])
        self.assertEqual(self.summary("?as_of=23")["exploited_open"], 0)
        self.assertEqual(self.summary("?as_of=24")["exploited_open"], 1)

    def test_since_defaults_to_the_day_of_the_flag(self):
        self.assertEqual(self.flag(7)[1]["advisory"]["exploited_day"], 7)

    def test_a_bad_since_is_422_and_one_before_publication_is_409(self):
        for since in (31, -1, "5", 5.5, None, True):
            self.assertEqual(self.flag(30, since=since)[0], 422, since)
        self.assertEqual(self.code(self.flag(30, since=1)), (409, "before_publication"))
        self.assertEqual(self.flag(30, since=2)[0], 200)
        self.assertEqual(self.code(self.flag(31, since=3)), (409, "already_exploited"))

    def test_the_known_view_does_not_see_a_flag_made_later(self):
        self.api.release("1.3.0", 12)
        self.flag(30, since=5)
        self.assertTrue(self.one("?as_of=12")["exploited"])
        self.assertFalse(self.one("?as_of=12&known=29")["exploited"])
        self.assertTrue(self.one("?as_of=12&known=30")["exploited"])


class LateScans(Base):
    def setUp(self):
        super().setUp()
        self.api.advise("A1", 1)

    def test_a_scan_may_be_up_to_14_days_late_and_no_more(self):
        self.api.scan("d1", 20, libz="1.2.0")
        self.assertEqual(self.api.scan("d2", 6, libz="1.0.0")[0], 200)
        self.assertEqual(self.code(self.api.scan("d2", 5, libz="1.0.0")), (409, "stale_time"))
        self.assertEqual(self.code(self.api.post("/advisories", "feed", {
            "advisory_id": "B", "package": "libz", "ranges": fixed("1.1.0"), "severity": 5,
            "likelihood": 5, "day": 19})), (409, "stale_time"))

    def test_a_late_scan_changes_what_runs_only_until_the_later_scan(self):
        self.api.scan("d1", 10, libz="1.2.0")
        self.api.scan("d1", 4, libz="1.1.0")
        deployment = self.api.get("/deployments/d1")[1]["deployment"]
        self.assertEqual(deployment["packages"][0]["version"], "1.2.0")
        self.assertEqual(deployment["last_scan_day"], 10)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.one("?as_of=7")["opened_day"], 4)
        self.assertEqual(self.api.get("/deployments/d1?as_of=7")[1]["deployment"][
            "packages"][0]["version"], "1.1.0")
        self.assertEqual(self.exposures("?as_of=3"), [])

    def test_a_late_scan_that_is_the_last_changes_what_runs_now(self):
        self.api.scan("d1", 20, libz="1.2.0")
        self.api.scan("d2", 20, libz="1.2.0")
        self.api.scan("d1", 8, libz="1.0.0")      # a scan of the same day later is later
        deployment = self.api.get("/deployments/d1")[1]["deployment"]
        self.assertEqual(deployment["packages"][0]["version"], "1.2.0")
        self.assertEqual(self.exposures("?as_of=9")[0]["deployment_id"], "d1")
        self.assertEqual(self.exposures("?as_of=20"), [])

    def test_the_first_scan_may_itself_be_late(self):
        self.api.release("1.4.0", 20)
        self.api.scan("d1", 6, libz="1.0.0")
        self.assertEqual(self.one()["opened_day"], 6)
        self.assertEqual(self.api.get("/deployments/d1")[1]["deployment"]["last_scan_day"], 6)

    def test_requests_of_one_day_count_in_the_order_they_were_accepted(self):
        self.api.scan("d1", 5, libz="1.1.0")
        self.api.scan("d1", 5, libz="1.2.0")
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.exposures("?as_of=5"), [])
        self.assertEqual(self.api.get("/deployments/d1?as_of=5")[1]["deployment"][
            "packages"][0]["version"], "1.2.0")


class Known(Base):
    def setUp(self):
        super().setUp()
        self.api.advise("A1", 1)
        self.api.scan("d1", 2, libz="1.1.0")
        self.api.scan("d1", 10, libz="1.2.0")
        self.api.release("1.4.0", 14)
        self.api.scan("d1", 5, libz="1.2.0")      # late: closes the exposure at day 5

    def test_the_present_knows_the_late_scan(self):
        self.assertEqual(self.exposures("?as_of=8"), [])
        self.assertEqual(self.summary("?as_of=8")["open_exposures"], 0)

    def test_the_view_known_before_it_shows_what_the_service_then_thought(self):
        self.assertEqual(self.one("?as_of=8&known=10")["opened_day"], 2)
        self.assertEqual(self.summary("?as_of=8&known=10")["open_exposures"], 1)
        self.assertEqual(self.summary("?as_of=8&known=10")["risk"], 3 * 75)
        self.assertEqual(self.exposures("?as_of=8&known=14"), [])
        self.assertEqual(self.exposures("?as_of=8&known=13"), self.exposures("?as_of=8&known=10"))

    def test_known_must_be_a_day_from_as_of_to_the_highest_day(self):
        for query in ("known=10", "as_of=8&known=7", "as_of=8&known=15", "as_of=8&known=x",
                      "as_of=8&known=-1", "as_of=8&known=10&known=11", "as_of=15&known=15"):
            for path in ("/exposures", "/summary"):
                self.assertEqual(self.api.get(f"{path}?{query}")[0], 422, (path, query))
        self.assertEqual(self.api.get("/summary?as_of=14&known=14")[0], 200)
        self.assertEqual(self.api.get("/exposures?as_of=8&known=8")[0], 200)

    def test_a_flag_and_an_amendment_made_after_known_are_not_seen(self):
        self.api.scan("d2", 14, libz="1.0.0")
        self.api.post("/advisories/A1/exploited", "feed", {"day": 20, "since": 9})
        self.amend(21, severity=95)
        self.assertEqual(self.api.get("/summary?as_of=14&known=14")[1]["exploited_open"], 0)
        self.assertEqual(self.api.get("/summary?as_of=14&known=20")[1]["exploited_open"], 1)
        before = self.one("?as_of=14&known=14")
        after = self.one("?as_of=14&known=20")
        self.assertEqual((before["exploited"], before["fix_by"]), (False, 14 + 30))
        self.assertEqual((after["exploited"], after["fix_by"]), (True, 14 + 30))
        latest = self.one("?as_of=21&known=21")
        self.assertEqual((latest["exploited"], latest["fix_by"]), (True, 14 + 7))

    def amend(self, day, **fields):
        return self.api.post("/advisories/A1/amendments", "feed", {"day": day, **fields})


class Acceptances(Base):
    def setUp(self):
        super().setUp()
        self.api.advise("A1", 1)
        self.api.scan("d1", 3, libz="1.1.0")

    def accept(self, day, until, token="ops", deployment="d1", advisory="A1"):
        return self.api.post("/acceptances", token, {
            "deployment_id": deployment, "advisory_id": advisory, "until": until, "day": day})

    def test_an_accepted_exposure_is_not_overdue_and_weighs_nothing(self):
        self.api.release("1.4.0", 36)
        self.assertGreater(self.summary("?as_of=36")["risk"], 0)
        status, body = self.accept(36, 60)
        self.api.release("1.4.1", 40)
        self.assertEqual((status, body), (201, {"acceptance": {
            "deployment_id": "d1", "advisory_id": "A1", "from": 36, "until": 60}}))
        row = self.one("?as_of=40")
        self.assertEqual((row["accepted_until"], row["overdue"]), (60, False))
        counted = self.summary("?as_of=40")
        self.assertEqual((counted["open_exposures"], counted["overdue"], counted["risk"]),
                         (1, 0, 0))
        self.assertEqual(self.one("?as_of=35")["accepted_until"], None)
        self.assertTrue(self.one("?as_of=35")["overdue"] is (35 > 33))

    def test_the_acceptance_ends_after_until(self):
        self.accept(5, 9)
        self.api.release("1.4.0", 10)
        self.assertEqual(self.one("?as_of=9")["accepted_until"], 9)
        self.assertEqual(self.one("?as_of=10")["accepted_until"], None)
        self.assertEqual(self.one()["accepted_until"], None)

    def test_the_highest_covering_until_is_shown(self):
        self.accept(5, 9)
        self.accept(6, 30)
        self.accept(7, 12)
        self.api.release("1.4.0", 8)
        self.assertEqual(self.one("?as_of=8")["accepted_until"], 30)
        self.assertEqual(self.one("?as_of=5")["accepted_until"], 9)

    def test_acceptances_are_checked(self):
        self.assertEqual(self.code(self.accept(5, 9, token=None)), (401, "unauthenticated"))
        self.assertEqual(self.code(self.accept(5, 9, token="scanner")), (403, "forbidden"))
        self.assertEqual(self.code(self.accept(5, 9, deployment="zz")), (404, "not_found"))
        self.assertEqual(self.code(self.accept(5, 9, token="tok-t2")), (404, "not_found"))
        self.assertEqual(self.code(self.accept(5, 9, token="tok-t2", deployment="d2")),
                         (409, "not_exposed"))
        self.assertEqual(self.code(self.accept(5, 9, advisory="NOPE")), (409, "not_exposed"))
        self.assertEqual(self.code(self.accept(5, 4)), (422, "validation_failed"))
        self.assertEqual(self.accept(5, 5, token="tok-t1")[0], 201)
        self.assertEqual(self.code(self.accept(4, 9)), (409, "stale_time"))

    def test_an_exposure_that_is_closed_cannot_be_accepted(self):
        self.api.scan("d1", 6, libz="1.2.0")
        self.assertEqual(self.code(self.accept(7, 9)), (409, "not_exposed"))

    def test_an_acceptance_is_idempotent(self):
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}
        first = self.api.post("/acceptances", "ops", body, key="k")
        self.assertEqual(self.api.post("/acceptances", "ops", body, key="k"), first)

    def test_a_plan_leaves_accepted_exposures_off(self):
        self.api.scan("d3", 3, libz="1.1.0")
        self.accept(3, 40)
        plan = self.api.post("/plans", "ops", {"day": 7, "slots": 5})[1]["plan"]["upgrades"]
        self.assertEqual([one["deployment_id"] for one in plan], ["d3"])
        later = self.api.post("/plans", "ops", {"day": 42, "slots": 5})[1]["plan"]["upgrades"]
        self.assertEqual(sorted(one["deployment_id"] for one in later), ["d1", "d3"])

    def test_a_plan_may_close_an_exposure_whose_acceptance_ends_soon(self):
        self.accept(3, 9)
        plan = self.api.post("/plans", "ops", {"day": 7, "slots": 5})[1]["plan"]["upgrades"]
        self.assertEqual([one["deployment_id"] for one in plan], ["d1"])


class Stalled(Base):
    def setUp(self):
        super().setUp()
        self.api.advise("A1", 1)
        for deployment in ("d1", "d3"):
            self.api.scan(deployment, 3, libz="1.1.0")
        self.api.post("/plans", "ops", {"day": 7, "slots": 5})

    def stalled(self, day):
        return planner.stalled_teams(self.api.service.state, day)

    def test_a_team_that_carried_out_none_of_two_upgrades_is_stalled_for_two_days(self):
        self.assertEqual((self.stalled(7), self.stalled(8), self.stalled(9), self.stalled(10)),
                         (set(), {"t1"}, {"t1"}, set()))

    def test_a_team_that_carried_one_out_is_not_stalled(self):
        wanted = self.api.service.state.plans[7]["upgrades"][-1]
        self.api.scan(wanted["deployment_id"], 7, libz=wanted["version"])
        self.assertEqual(self.stalled(8), set())

    def test_a_stalled_team_is_planned_after_a_team_that_is_not(self):
        self.api.post("/deployments/d3/changes", "ops", {"day": 7, "criticality": 5})
        self.api.post("/deployments/d2/changes", "ops", {"day": 7, "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]})
        self.api.scan("d2", 7, libz="1.0.0")
        plan = self.api.post("/plans", "ops", {"day": 8, "slots": 1})[1]["plan"]["upgrades"]
        self.assertEqual([one["deployment_id"] for one in plan], ["d2"])


class FailedUpgrades(unittest.TestCase):
    """A plan whose upgrades were not carried out: the next scan shows the old versions."""

    def setUp(self):
        self.api = Client()
        self.api.reset()
        wren = {"ecosystem": "wren"}

        def release(package, version, requires=None):
            body = {**wren, "package": package, "version": version, "day": 0}
            if requires is not None:
                body["requires"] = requires
            self.assertEqual(self.api.post("/releases", "feed", body)[0], 201)

        def needs(first, last):
            return [{"package": "libz", "range": {"introduced": first, "fixed": last}}]
        release("libz", "1.1.0")
        release("libz", "1.2.0")
        release("app", "1.0.0", needs("1.0.0", "1.2.0"))
        release("app", "2.0.0", needs("1.2.0", "2.0.0"))
        self.assertEqual(self.api.post("/advisories", "feed", {
            **wren, "advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 10,
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "day": 0})[0], 201)
        self.running = [{**wren, "package": "app", "version": "1.0.0"},
                        {**wren, "package": "libz", "version": "1.1.0"}]
        self.scan(1)

    def scan(self, day):
        self.assertEqual(self.api.post("/deployments/d3/scans", "scanner", {
            "day": day, "packages": self.running})[0], 200)

    def plan(self, day):
        status, body = self.api.post("/plans", "ops", {"day": day, "slots": 5})
        self.assertEqual(status, 201, body)
        return [(one["package"], one["version"]) for one in body["plan"]["upgrades"]]

    def test_the_next_plan_moves_the_requiring_package_with_the_library_again(self):
        together = [("app", "2.0.0"), ("libz", "1.2.0")]
        self.assertEqual(self.plan(2), together)
        self.scan(2)                       # nothing was carried out
        self.assertEqual(self.api.get("/exposures")[1]["exposures"][0]["opened_day"], 1)
        self.assertEqual(self.plan(3), together)
        self.running = [{"ecosystem": "wren", "package": "app", "version": "2.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.2.0"}]
        self.scan(3)
        self.assertEqual(self.api.get("/exposures")[1]["exposures"], [])
        self.assertEqual(self.plan(4), [])


class Upgrades(Base):
    def build(self):
        self.api.advise("A1", 1)
        self.api.scan("d1", 3, libz="1.1.0")
        self.amend_and_accept()

    def amend_and_accept(self):
        self.api.post("/advisories/A1/amendments", "feed", {"day": 5, "severity": 95})
        self.api.scan("d1", 2, libz="1.0.0")
        self.api.post("/acceptances", "ops", {"deployment_id": "d1", "advisory_id": "A1",
                                              "until": 20, "day": 6})
        self.api.release("1.4.0", 9)

    def test_an_export_of_this_stage_imports_byte_for_byte(self):
        self.build()
        document = self.api.get("/_test/export")[1]
        self.assertEqual(document["format"], "exposure-service/4")
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(other.get("/_test/export")[1], document)
        for query in ("", "?as_of=3", "?as_of=3&known=5", "?as_of=2&known=9"):
            for path in ("/exposures", "/summary"):
                self.assertEqual(other.get(path + query), self.api.get(path + query), query)
        self.assertEqual(other.get("/advisories/A1"), self.api.get("/advisories/A1"))

    def test_a_restart_replays_the_log(self):
        self.build()
        before = [self.api.get(path) for path in (
            "/exposures", "/summary", "/exposures?as_of=3&known=6", "/advisories/A1")]
        self.api.start()
        self.assertEqual(before, [self.api.get(path) for path in (
            "/exposures", "/summary", "/exposures?as_of=3&known=6", "/advisories/A1")])

    def test_a_document_of_stage_2_keeps_no_days_before_its_highest(self):
        self.api.advise("A1", 1)
        self.api.scan("d1", 8, libz="1.1.0")
        document = {**self.api.get("/_test/export")[1], "format": "exposure-service/2"}
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(other.get("/exposures?as_of=7")[0], 422)
        self.assertEqual(other.get("/exposures?as_of=8")[0], 200)
        again = Client()
        self.assertEqual(again.call("POST", "/_test/import", body=other.get("/_test/export")[1])[0],
                         204)
        self.assertEqual(again.get("/exposures?as_of=7")[0], 422)

    def test_a_document_of_stage_3_is_taken_over_with_a_floor(self):
        self.api.advise("A1", 1)
        self.api.scan("d1", 8, libz="1.1.0")
        document = self.api.get("/_test/export")[1]
        document = {**document, "format": "exposure-service/3"}
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.code(other.scan("d1", 7, libz="1.0.0")), (409, "stale_time"))
        for day in range(0, 9):         # the history a stage-3 service kept is still read
            self.assertEqual(other.get(f"/exposures?as_of={day}")[0], 200, day)
            self.assertEqual(other.get(f"/summary?as_of={day}")[0], 200, day)
            self.assertEqual(other.get(f"/exposures?as_of={day}"),
                             self.api.get(f"/exposures?as_of={day}"), day)
        self.assertEqual(other.get("/exposures?as_of=9")[0], 422)
        self.assertEqual(other.scan("d1", 8, libz="1.0.0")[0], 200)
        self.assertEqual(other.get("/summary?as_of=8&known=7")[0], 422)
        self.assertEqual(other.get("/summary?as_of=8&known=8")[0], 200)
        self.assertEqual(other.get("/exposures?as_of=8&known=8")[0], 200)
        late = other.scan("d1", 12, libz="1.1.0")
        self.assertEqual(late[0], 200)
        self.assertEqual(other.scan("d1", 30, libz="1.1.0")[0], 200)
        self.assertEqual(self.code(other.scan("d1", 15, libz="1.1.0")), (409, "stale_time"))
        again = other.get("/_test/export")[1]
        third = Client()
        self.assertEqual(third.call("POST", "/_test/import", body=again)[0], 204)
        self.assertEqual(self.code(third.scan("d1", 7, libz="1.0.0")), (409, "stale_time"))

    def code(self, answer):
        return answer[0], answer[1].get("error", {}).get("code")


if __name__ == "__main__":
    unittest.main()


class PlansWithoutTime(FailedUpgrades):
    """Rule 4 does not depend on the clock: with no time at all the plan still uses its slots."""

    def setUp(self):
        super().setUp()
        for name in ("ORDER_SECONDS", "LAST_SECONDS"):
            patch = mock.patch.object(planner, name, -1.0)
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_library_and_the_package_requiring_it_are_still_planned_together(self):
        self.assertEqual(self.plan(2), [("app", "2.0.0"), ("libz", "1.2.0")])


class FleetPlannedWithoutTime(unittest.TestCase):
    def test_every_slot_is_used_when_that_many_exposures_can_be_closed(self):
        fleet = {"teams": [{"team_id": "t1", "token": "tok-t1"}],
                 "deployments": [{"deployment_id": f"d{n}", "team_id": "t1", "criticality": 1 + n % 5,
                                  "windows": [0, 1, 2, 3, 4, 5, 6]} for n in range(40)],
                 "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}
        api = Client()
        api.reset(fleet)
        for version in ("1.0.0", "1.2.0"):
            api.release(version)
        api.advise("A1", 0)
        for n in range(40):
            api.scan(f"d{n}", 1, libz="1.0.0")
        with mock.patch.object(planner, "ORDER_SECONDS", -1.0), \
                mock.patch.object(planner, "LAST_SECONDS", -1.0):
            status, body = api.post("/plans", "ops", {"day": 2, "slots": 18})
        self.assertEqual(status, 201, body)
        self.assertEqual(len(body["plan"]["upgrades"]), 18)


class ChoiceWithoutTime(unittest.TestCase):
    """Closing the exposure takes a choice between two releases of the package that requires
    the library: with no time at all the plan must still find one and use its slots."""

    def setUp(self):
        self.api = Client()
        self.api.reset()
        wren = {"ecosystem": "wren"}
        for package, version, requires in (
                ("libz", "1.1.0", None), ("libz", "1.2.0", None),
                ("app", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.2.0"}}]),
                ("app", "2.0.0", None), ("app", "2.1.0", None)):
            body = {**wren, "package": package, "version": version, "day": 0}
            if requires:
                body["requires"] = requires
            self.assertEqual(self.api.post("/releases", "feed", body)[0], 201)
        self.assertEqual(self.api.post("/advisories", "feed", {
            **wren, "advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 10,
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "day": 0})[0], 201)
        self.assertEqual(self.api.post("/deployments/d3/scans", "scanner", {"day": 1, "packages": [
            {**wren, "package": "app", "version": "1.0.0"},
            {**wren, "package": "libz", "version": "1.1.0"}]})[0], 200)

    def plan(self):
        status, body = self.api.post("/plans", "ops", {"day": 2, "slots": 2})
        self.assertEqual(status, 201, body)
        return [(one["package"], one["version"]) for one in body["plan"]["upgrades"]]

    def check(self):
        plan = self.plan()
        self.assertIn(("libz", "1.2.0"), plan)
        self.assertEqual(len(plan), 2)
        self.assertIn(plan[0][1], ("2.0.0", "2.1.0"))

    def test_with_the_clock(self):
        self.check()

    def test_with_no_time_at_all(self):
        with mock.patch.object(planner, "ORDER_SECONDS", -1.0), \
                mock.patch.object(planner, "LAST_SECONDS", -1.0):
            self.check()


class CoupledChains(unittest.TestCase):
    """Closing the exposure moves libz and each of L packages that require it, each to one of
    W newer releases; the last package only has its newest release that works, which a search
    that tries releases in turn only finds at the end."""

    def chain(self, count, width, slots_extra=2):
        api = Client()
        api.reset({"teams": [{"team_id": "t1", "token": "tok-t1"}],
                   "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 5,
                                    "windows": [0, 1, 2, 3, 4, 5, 6]}],
                   "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"})
        wren = {"ecosystem": "wren", "day": 0}

        def release(package, version, needs=None):
            body = {**wren, "package": package, "version": version}
            if needs:
                body["requires"] = [{"package": needs[0], "range": {"introduced": needs[1],
                                                                    "fixed": needs[2]}}]
            self.assertEqual(api.post("/releases", "feed", body)[0], 201)
        release("libz", "1.0.0")
        release("libz", "2.0.0")
        release("libx", "1.0.0")
        for number in range(1, count + 1):
            name = f"m{number:02}"
            release(name, "1.0.0", ("libz", "1.0.0", "2.0.0"))
            for later in range(2, width + 2):
                last = number == count and later <= width
                release(name, f"{later}.0.0", ("libx", "1.0.0", "2.0.0") if last
                        else ("libz", "2.0.0", "3.0.0"))
        api.post("/deployments/d1/scans", "scanner", {"day": 1, "packages": [
            {"ecosystem": "wren", "package": name, "version": "1.0.0"}
            for name in ["libz"] + [f"m{number:02}" for number in range(1, count + 1)]]})
        self.assertEqual(api.post("/advisories", "feed", {
            "ecosystem": "wren", "advisory_id": "A1", "package": "libz", "severity": 90,
            "likelihood": 10, "ranges": [{"introduced": None, "fixed": "2.0.0"}], "day": 2})[0], 201)
        status, body = api.post("/plans", "ops", {"day": 3, "slots": count + slots_extra + 1})
        self.assertEqual(status, 201, body)
        return {(one["package"], one["version"]) for one in body["plan"]["upgrades"]}

    def closes(self, count, width):
        moved = self.chain(count, width)
        self.assertIn(("libz", "2.0.0"), moved)
        self.assertEqual({package for package, _ in moved},
                         {"libz"} | {f"m{number:02}" for number in range(1, count + 1)})
        self.assertIn((f"m{count:02}", f"{width + 1}.0.0"), moved)

    def test_a_chain_of_eight_with_two_releases_each(self):
        self.closes(8, 2)

    def test_a_chain_of_five_with_six_releases_each(self):
        self.closes(5, 6)

    def test_with_no_time_at_all(self):
        with mock.patch.object(planner, "ORDER_SECONDS", -1.0), \
                mock.patch.object(planner, "LAST_SECONDS", -1.0):
            self.closes(7, 3)

    def test_a_long_chain(self):
        self.closes(40, 3)


class CoupledSwitches(unittest.TestCase):
    """Closing the exposure moves libz, each of L packages to one of W newer releases, and the
    switch packages those releases ask for: one release of each package fits one assignment of
    the switches, the others do not (a search that gives up when its steps run out, before it
    has tried the ways a choice leaves, closes nothing although many sets close the exposure)."""

    def plan(self, count, width, switches, seed):
        rnd = random.Random(seed)
        api = Client()
        api.reset({"teams": [{"team_id": "t1", "token": "tok-t1"}],
                   "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 5,
                                    "windows": [0, 1, 2, 3, 4, 5, 6]}],
                   "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"})

        def release(package, version, needs=()):
            body = {"package": package, "version": version, "day": 0}
            if needs:
                body["requires"] = [{"package": name, "range": {"introduced": low, "fixed": high}}
                                    for name, low, high in needs]
            self.assertEqual(api.post("/releases", "feed", body)[0], 201)
        release("libz", "1.0.0")
        release("libz", "2.0.0")
        for number in range(switches):
            for version in range(1, 6):
                release(f"s{number}", f"{version}.0.0")
        planted = {number: rnd.randint(2, 5) for number in range(switches)}
        for number in range(1, count + 1):
            release(f"m{number}", "1.0.0", [("libz", "1.0.0", "2.0.0")])
            good = rnd.randint(2, 1 + width)
            for later in range(2, 2 + width):
                needs = [("libz", "2.0.0", "3.0.0")]
                for number_s in rnd.sample(range(switches), min(switches, rnd.randint(1, 2))):
                    version = planted[number_s] if later == good else rnd.randint(2, 5)
                    needs.append((f"s{number_s}", f"{version}.0.0", f"{version + 1}.0.0"))
                release(f"m{number}", f"{later}.0.0", needs)
        running = {"libz": "1.0.0", **{f"s{number}": "1.0.0" for number in range(switches)},
                   **{f"m{number}": "1.0.0" for number in range(1, count + 1)}}
        api.post("/deployments/d1/scans", "scanner", {"day": 1, "packages": [
            {"package": name, "version": version} for name, version in running.items()]})
        self.assertEqual(api.post("/advisories", "feed", {
            "advisory_id": "A1", "package": "libz", "severity": 90, "likelihood": 10,
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "day": 2})[0], 201)
        status, body = api.post("/plans", "ops", {"day": 3, "slots": count + switches + 2})
        self.assertEqual(status, 201, body)
        return {one["package"] for one in body["plan"]["upgrades"]}

    def test_five_packages_of_six_releases_and_five_switches(self):
        self.assertIn("libz", self.plan(5, 6, 5, 6))

    def test_six_packages_and_four_switches(self):
        self.assertIn("libz", self.plan(6, 6, 4, 4))

    def test_eight_packages_of_three_releases_and_four_switches(self):
        self.assertIn("libz", self.plan(8, 3, 4, 17))

    def test_the_same_with_no_time_at_all(self):
        with mock.patch.object(planner, "ORDER_SECONDS", -1.0), \
                mock.patch.object(planner, "LAST_SECONDS", -1.0):
            self.assertIn("libz", self.plan(5, 6, 5, 6))


class PrunedCompletion(unittest.TestCase):
    """A release that needs a package the deployment does not run is never tried: the plan is
    the one without that shortcut."""

    def test_a_release_needing_a_package_that_is_not_run_is_refused(self):
        api = Client()
        api.reset()
        for package, version, needs in (("libz", "1.0.0", None), ("libz", "1.2.0", None),
                                        ("libx", "1.0.0", None), ("app", "1.0.0", None),
                                        ("app", "2.0.0", "libx")):
            body = {"ecosystem": "wren", "package": package, "version": version, "day": 0}
            if needs:
                body["requires"] = [{"package": needs, "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
            self.assertEqual(api.post("/releases", "feed", body)[0], 201)
        api.post("/deployments/d3/scans", "scanner", {"day": 1, "packages": [
            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]})
        state = api.service.state
        fleet = planner.Planner(state, 2, 5).fleet("d3")
        self.assertTrue(fleet.lacks(("wren", "app"), state.releases[("wren", "app")][-1]))
        self.assertFalse(fleet.lacks(("wren", "libz"), state.releases[("wren", "libz")][-1]))
