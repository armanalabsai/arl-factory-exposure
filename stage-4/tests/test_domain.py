"""Releases, advisories, scans, exposures, changes, summary and plans."""
import unittest

from tests.support import Client


class Base(unittest.TestCase):
    def setUp(self):
        self.api = Client()
        self.api.reset()

    def exposures(self, token="ops", query=""):
        status, answer = self.api.get(f"/exposures{query}", token)
        self.assertEqual(status, 200, answer)
        return answer


class Releases(Base):
    def test_a_release_is_echoed_and_cannot_be_repeated(self):
        self.assertEqual(self.api.release("1.10.0", 4), (201, {"release": {
            "ecosystem": "plain", "package": "libz", "version": "1.10.0", "day": 4,
            "requires": []}}))
        self.assertEqual(self.api.release("1.10.0", 4)[1]["error"]["code"], "already_released")


class Advisories(Base):
    def test_publish_flag_and_read(self):
        status, answer = self.api.advise("A1", 3)
        self.assertEqual(status, 201)
        self.assertEqual(answer["advisory"], {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
            "likelihood": 100, "published_day": 3, "exploited_day": None, "amended_day": None,
            "withdrawn_day": None})
        self.assertEqual(self.api.advise("A1", 3)[1]["error"]["code"], "already_exists")
        flagged = self.api.post("/advisories/A1/exploited", "feed", {"day": 9})
        self.assertEqual((flagged[0], flagged[1]["advisory"]["exploited_day"]), (200, 9))
        self.assertEqual(self.api.post("/advisories/A1/exploited", "feed", {"day": 9})[1][
            "error"]["code"], "already_exploited")
        self.assertEqual(self.api.post("/advisories/NOPE/exploited", "feed", {"day": 9})[0], 404)
        self.assertEqual(self.api.get("/advisories/A1")[1]["advisory"]["exploited_day"], 9)
        self.assertEqual(self.api.get("/advisories/NOPE")[0], 404)


class Scans(Base):
    def test_a_scan_replaces_what_runs(self):
        self.api.release("1.0.0")
        self.api.release("1.1.0")
        self.assertEqual(self.api.scan("d1", 2, libz="1.0.0")[1]["deployment"], {
            "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
            "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
            "last_scan_day": 2})
        self.assertEqual(self.api.get("/deployments/d2")[1]["deployment"]["last_scan_day"], None)
        self.api.scan("d1", 3, libz="1.1.0")
        self.assertEqual(self.api.get("/deployments/d1")[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}])
        self.api.scan("d1", 4)
        self.assertEqual(self.api.get("/deployments/d1")[1]["deployment"]["packages"], [])

    def test_refusals(self):
        self.api.release("1.0.0")
        self.assertEqual(self.api.scan("d1", 0, libz="9.9.9")[1]["error"]["code"],
                         "unknown_release")
        self.assertEqual(self.api.scan("d1", 0, libq="1.0.0")[0], 409)
        twice = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}] * 2}
        self.assertEqual(self.api.post("/deployments/d1/scans", "scanner", twice)[0], 422)
        self.assertEqual(self.api.get("/deployments/d1")[1]["deployment"]["last_scan_day"], None)

    def test_packages_are_in_package_order(self):
        for name in ("libz", "liba"):
            self.api.release("1.0.0", package=name)
        self.api.scan("d1", 0, libz="1.0.0", liba="1.0.0")
        self.assertEqual([p["package"] for p in self.api.get("/deployments/d1")[1][
            "deployment"]["packages"]], ["liba", "libz"])


class Exposures(Base):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.api.release(version)

    def test_a_scan_opens_and_closes(self):
        self.api.advise("A1", 0)
        self.api.scan("d1", 4, libz="1.0.0")
        self.assertEqual(self.exposures()["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"], "opened_day": 4, "fix_by": 34,
            "exploited": False, "overdue": False,
            "accepted_until": None}])
        self.api.scan("d1", 5, libz="1.1.0")
        self.assertEqual(self.exposures()["exposures"][0]["version"], "1.1.0")
        self.assertEqual(self.exposures()["exposures"][0]["opened_day"], 4)
        self.api.scan("d1", 6, libz="1.2.0")
        self.assertEqual(self.exposures(), {"exposures": [], "has_more": False})
        self.api.scan("d1", 40, libz="1.0.0")
        self.assertEqual(self.exposures()["exposures"][0]["opened_day"], 40)

    def test_an_advisory_opens_exposures_on_its_day(self):
        self.api.scan("d1", 1, libz="1.0.0")
        self.api.scan("d2", 1, libz="1.2.0")
        self.api.advise("A1", 6)
        rows = self.exposures()["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"]) for r in rows], [("d1", 6)])

    def test_fix_by_bands_and_overdue(self):
        self.api.scan("d1", 0, libz="1.0.0")
        for number, severity, days in ((1, 90, 7), (2, 89, 30), (3, 70, 30), (4, 69, 90),
                                       (5, 40, 90), (6, 39, 180), (7, 0, 180)):
            self.api.advise(f"B{number}", 0, severity=severity)
        got = {r["advisory_id"]: r["fix_by"] for r in self.exposures()["exposures"]}
        self.assertEqual(got, {"B1": 7, "B2": 30, "B3": 30, "B4": 90, "B5": 90, "B6": 180,
                               "B7": 180})
        self.api.release("1.3.0", 8)
        overdue = {r["advisory_id"]: r["overdue"] for r in self.exposures()["exposures"]}
        self.assertTrue(overdue["B1"])
        self.assertFalse(overdue["B2"])

    def test_exploited_and_risk(self):
        self.api.advise("A1", 0)
        self.api.scan("d1", 0, libz="1.0.0")
        self.assertEqual(self.api.get("/summary")[1], {
            "day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        self.api.post("/advisories/A1/exploited", "feed", {"day": 31})
        self.assertEqual(self.api.get("/summary")[1], {
            "day": 31, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
            "risk": 3 * 75 * 10 * 5})

    def test_changes_apply_to_weights_but_not_to_fix_by(self):
        self.api.advise("A1", 0)
        self.api.scan("d1", 0, libz="1.0.0")
        change = self.api.post("/deployments/d1/changes", "ops", {"day": 2, "criticality": 5,
                                                                  "windows": [1, 4]})
        self.assertEqual((change[0], change[1]["deployment"]["criticality"],
                          change[1]["deployment"]["windows"]), (200, 5, [1, 4]))
        self.assertEqual(self.api.get("/summary")[1]["risk"], 5 * 75)
        self.assertEqual(self.exposures()["exposures"][0]["fix_by"], 30)
        for body in ({"day": 3}, {"day": 3, "criticality": 0}, {"day": 3, "windows": []},
                     {"day": 3, "windows": [7]}, {"day": 3, "windows": [1, 1]},
                     {"day": 3, "criticality": 2, "x": 1}):
            self.assertEqual(self.api.post("/deployments/d1/changes", "ops", body)[0], 422, body)

    def test_listing_filters_and_pages(self):
        for name in ("a1", "a2", "a3"):
            self.api.advise(name, 0)
        for deployment_id in ("d1", "d2", "d3"):
            self.api.scan(deployment_id, 0, libz="1.0.0")
        everything = [(r["deployment_id"], r["advisory_id"]) for r in self.exposures()[
            "exposures"]]
        self.assertEqual(everything, [(d, a) for d in ("d1", "d2", "d3")
                                      for a in ("a1", "a2", "a3")])
        seen, after = [], ""
        while True:
            page = self.exposures(query=f"?limit=4{after}")
            seen += [(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]]
            if not page["has_more"]:
                break
            last = page["exposures"][-1]
            after = f"&after={last['deployment_id']}/{last['advisory_id']}"
        self.assertEqual(seen, everything)
        self.assertEqual(self.exposures(query="?limit=9")["has_more"], False)
        self.assertEqual(self.exposures(query="?limit=8")["has_more"], True)
        self.assertEqual(len(self.exposures(query="?deployment_id=d2")["exposures"]), 3)
        self.assertEqual(len(self.exposures(query="?after=d1/zz")["exposures"]), 6)
        mine = self.exposures("tok-t1")["exposures"]
        self.assertEqual({r["deployment_id"] for r in mine}, {"d1", "d3"})
        for bad in ("?limit=0", "?limit=501", "?limit=x", "?after=d1", "?after=a/b/c",
                    "?limit=1&limit=2"):
            self.assertEqual(self.api.get(f"/exposures{bad}")[0], 422, bad)
        self.assertEqual(self.api.get("/exposures?deployment_id=zz")[0], 404)


class Plans(Base):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.api.release(version)

    def plan(self, day, slots=10):
        status, answer = self.api.post("/plans", "ops", {"day": day, "slots": slots})
        self.assertEqual(status, 201, answer)
        return answer["plan"]

    def test_the_newest_of_the_versions_that_close_the_same_is_chosen(self):
        self.api.advise("A1", 0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=50)
        self.api.scan("d1", 0, libz="1.0.0")
        self.assertEqual(self.plan(7, 1)["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.3.0"}])

    def test_a_version_inside_another_advisorys_range_is_avoided(self):
        self.api.advise("A1", 0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=50)
        self.api.advise("A2", 0, ranges=[{"introduced": "1.3.0", "fixed": None}], severity=90)
        self.api.scan("d1", 0, libz="1.0.0")
        self.assertEqual(self.plan(7, 1)["upgrades"][0]["version"], "1.2.0")

    def test_the_version_that_closes_more_weight_is_chosen(self):
        self.api.advise("A1", 0, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=50)
        self.api.advise("A2", 0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=50)
        self.api.advise("A3", 0, ranges=[{"introduced": "1.3.0", "fixed": None}], severity=40)
        self.api.scan("d1", 0, libz="1.0.0")
        self.assertEqual(self.plan(7, 1)["upgrades"][0]["version"], "1.2.0")

    def test_the_slot_goes_to_the_weight_that_waits_longest(self):
        self.api.advise("A1", 0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=50)
        self.api.scan("d1", 0, libz="1.0.0")
        self.api.scan("d3", 0, libz="1.0.0")
        self.api.post("/deployments/d3/changes", "ops", {"day": 0, "criticality": 5})
        self.assertEqual([u["deployment_id"] for u in self.plan(7, 1)["upgrades"]], ["d1"])

    def test_an_exposure_of_no_weight_still_fills_a_slot(self):
        self.api.advise("A1", 0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=0)
        self.api.scan("d1", 0, libz="1.0.0")
        self.assertEqual(len(self.plan(7, 5)["upgrades"]), 1)

    def test_windows_slots_and_one_upgrade_per_pair(self):
        self.api.advise("A1", 0)
        self.api.advise("A2", 0, ranges=[{"introduced": None, "fixed": "1.3.0"}])
        for deployment_id in ("d1", "d2", "d3"):
            self.api.scan(deployment_id, 0, libz="1.0.0")
        self.assertEqual([u["deployment_id"] for u in self.plan(1, 10)["upgrades"]], ["d3"])
        self.assertEqual(self.plan(3, 0)["upgrades"], [])
        got = self.plan(7, 10)["upgrades"]
        self.assertEqual(sorted(u["deployment_id"] for u in got), ["d1", "d2", "d3"])
        self.assertEqual(len({(u["deployment_id"], u["package"]) for u in got}), 3)

    def test_only_what_would_close_is_planned(self):
        self.api.advise("A1", 0, ranges=[{"introduced": "1.0.0", "fixed": None}])
        self.api.scan("d1", 0, libz="1.0.0")
        self.assertEqual(self.plan(7)["upgrades"], [])

    def test_a_day_has_one_plan(self):
        self.plan(7)
        self.assertEqual(self.api.post("/plans", "ops", {"day": 7, "slots": 1})[1]["error"][
            "code"], "already_planned")
        self.assertEqual(self.api.post("/plans", "ops", {"day": 6, "slots": 1})[1]["error"][
            "code"], "stale_time")
        for body in ({"day": 8, "slots": -1}, {"day": 8, "slots": 1001}, {"day": 8}):
            self.assertEqual(self.api.post("/plans", "ops", body)[0], 422)


if __name__ == "__main__":
    unittest.main()
