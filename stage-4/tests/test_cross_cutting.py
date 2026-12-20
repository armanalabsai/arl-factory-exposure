"""Callers, the order of checks, validation, retries, restarts and state transfer."""
import copy
import unittest

from app.service import replay
from app.transfer import export_document
from tests.support import FLEET, Client


class Base(unittest.TestCase):
    def setUp(self):
        self.api = Client()
        self.api.reset()


class Health(Base):
    def test_health_and_unknown_routes(self):
        self.assertEqual(self.api.call("GET", "/health")[0], 200)
        self.assertEqual(self.api.call("GET", "/nothing", "ops")[0], 404)
        self.assertEqual(self.api.call("PUT", "/releases", "ops")[0], 405)


class Reset(Base):
    def test_invalid_reset_changes_nothing(self):
        self.api.release("1.0.0")
        for bad in ({}, {**FLEET, "extra": 1}, {**FLEET, "feed_token": "ops"},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "team_id": "zz"}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "windows": [1, 1]}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "team_id": []}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "team_id": {}}]},
                    {**FLEET, "teams": [{"team_id": ["t1"], "token": "a"}]},
                    {**FLEET, "teams": [{"team_id": "t1", "token": ["a"]}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "deployment_id": []}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "criticality": 6}]}):
            status, answer = self.api.call("POST", "/_test/reset", body=bad)
            self.assertEqual((status, answer["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.api.release("1.0.0")[1]["error"]["code"], "already_released")

    def test_reset_starts_over(self):
        self.api.release("1.0.0", day=9)
        self.api.reset()
        self.assertEqual(self.api.get("/summary")[1]["day"], 0)
        self.assertEqual(self.api.release("1.0.0")[0], 201)


class Callers(Base):
    def test_tokens_and_roles(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(self.api.post("/releases", None, body)[0], 401)
        self.assertEqual(self.api.post("/releases", "nope", body)[0], 401)
        self.assertEqual(self.api.post("/releases", "scanner", body)[0], 403)
        self.assertEqual(self.api.get("/summary", "tok-t1")[0], 403)
        self.assertEqual(self.api.get("/advisories/A1", "tok-t1")[0], 403)

    def test_a_team_sees_only_its_deployments(self):
        self.assertEqual(self.api.get("/deployments/d1", "tok-t1")[0], 200)
        self.assertEqual(self.api.get("/deployments/d1", "tok-t2")[0], 404)
        self.assertEqual(self.api.get("/exposures?deployment_id=d1", "tok-t2")[0], 404)

    def test_new_tokens(self):
        status, answer = self.api.post("/tokens", "ops", {"role": "feed", "token": "f2",
                                                          "day": 3})
        self.assertEqual((status, answer), (200, {"token": {"role": "feed", "day": 3}}))
        self.assertEqual(self.api.release("1.0.0", 3)[0], 401)
        self.assertEqual(self.api.post("/releases", "f2", {
            "package": "libz", "version": "1.0.0", "day": 3})[0], 201)
        status, answer = self.api.post("/tokens", "ops", {"team_id": "t1", "token": "x", "day": 3})
        self.assertEqual((status, answer), (200, {"token": {"team_id": "t1", "day": 3}}))
        self.assertEqual(self.api.get("/deployments/d1", "tok-t1")[0], 401)
        self.assertEqual(self.api.get("/deployments/d1", "x")[0], 200)

    def test_token_refusals(self):
        for body, want in (({"role": "feed", "token": "ops", "day": 0}, 409),
                           ({"role": "feed", "token": "feed", "day": 0}, 409),
                           ({"team_id": "zz", "token": "n", "day": 0}, 404),
                           ({"team_id": "t1", "role": "feed", "token": "n", "day": 0}, 422),
                           ({"token": "n", "day": 0}, 422),
                           ({"role": "ops", "token": "n", "day": 0}, 422),
                           ({"role": "feed", "token": "", "day": 0}, 422)):
            self.assertEqual(self.api.post("/tokens", "ops", body)[0], want, body)
        self.api.post("/tokens", "ops", {"role": "feed", "token": "f2", "day": 0})
        self.assertEqual(self.api.post("/tokens", "ops", {
            "role": "feed", "token": "feed", "day": 0})[1]["error"]["code"], "token_taken")


class Order(Base):
    def test_checks_come_in_the_order_of_the_spec(self):
        self.api.release("1.0.0", day=20)
        stale = {"day": 1, "packages": []}
        self.assertEqual(self.api.post("/deployments/d1/scans", None, stale)[0], 401)
        self.assertEqual(self.api.post("/deployments/zz/scans", "feed", stale)[0], 403)
        self.assertEqual(self.api.post("/deployments/zz/scans", "scanner", {})[0], 404)
        self.assertEqual(self.api.post("/deployments/d1/scans", "scanner", {})[0], 422)
        self.assertEqual(self.api.post("/deployments/d1/scans", "scanner", stale)[0], 409)
        self.assertEqual(self.api.post("/deployments/d1/scans", "scanner", stale)[1]["error"][
            "code"], "stale_time")

    def test_validation_beats_a_repeated_key_and_a_repeat_beats_stale_time(self):
        self.assertEqual(self.api.release("1.0.0", 5, "libz")[0], 201)
        first = self.api.post("/releases", "feed", {"package": "libq", "version": "1.0.0",
                                                    "day": 5}, key="same")
        self.assertEqual(first[0], 201)
        self.api.release("1.1.0", 9)
        again = self.api.post("/releases", "feed", {"package": "libq", "version": "1.0.0",
                                                    "day": 5}, key="same")
        self.assertEqual(again, first)
        other = self.api.post("/releases", "feed", {"package": "libq", "version": "1.0.1",
                                                    "day": 9}, key="same")
        self.assertEqual(other[1]["error"]["code"], "idempotency_key_reuse")
        invalid = self.api.post("/releases", "feed", {"package": "libq", "version": "x",
                                                      "day": 9}, key="same")
        self.assertEqual(invalid[0], 422)

    def test_a_stale_day_changes_nothing(self):
        self.api.release("1.0.0", 5)
        self.assertEqual(self.api.release("1.1.0", 4)[0], 409)
        self.assertEqual(self.api.get("/summary")[1]["day"], 5)
        self.assertEqual(self.api.release("1.1.0", 5)[0], 201)

    def test_a_refusal_does_not_raise_the_day(self):
        self.assertEqual(self.api.release("1.0.0", 2)[0], 201)
        self.assertEqual(self.api.release("1.0.0", 8)[0], 409)
        self.assertEqual(self.api.get("/summary")[1]["day"], 2)


class Validation(Base):
    def test_bodies(self):
        good = {"package": "libz", "version": "1.0.0", "day": 0}
        for bad in ({**good, "extra": 1}, {**good, "day": -1}, {**good, "day": True},
                    {**good, "day": 1.0}, {**good, "version": "01.0.0"},
                    {**good, "version": "1.0"}, {**good, "version": "1.0.0000000000"},
                    {**good, "package": "Libz"}, {**good, "package": "-z"},
                    {k: v for k, v in good.items() if k != "day"}, [], "x"):
            self.assertEqual(self.api.post("/releases", "feed", bad)[0], 422, bad)
        self.assertEqual(self.api.call("POST", "/releases", "feed", raw=b"{", key="k")[0], 422)
        self.assertEqual(self.api.call("POST", "/releases", "feed", raw=b"NaN", key="k")[0], 422)

    def test_idempotency_key_header(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(self.api.call("POST", "/releases", "feed", body, key=False)[0], 422)
        self.assertEqual(self.api.post("/releases", "feed", body, key="")[0], 422)
        self.assertEqual(self.api.post("/releases", "feed", body, key="k" * 201)[0], 422)
        self.assertEqual(self.api.post("/releases", "feed", body, key="k" * 200)[0], 201)

    def test_advisory_ranges(self):
        for ranges in ([], [{"introduced": "1.0.0"}], [{"introduced": "2.0.0", "fixed": "1.0.0"}],
                       [{"introduced": "1.0.0", "fixed": "1.0.0"}],
                       [{"introduced": None, "fixed": None, "x": 1}],
                       [{"introduced": None, "fixed": None}] * 11):
            self.assertEqual(self.api.advise(ranges=ranges)[0], 422, ranges)
        self.assertEqual(self.api.advise(ranges=[{"introduced": None, "fixed": None}] * 10)[0],
                         201)
        for field, value in (("severity", 101), ("severity", -1), ("likelihood", 1001),
                             ("advisory_id", "a/b"), ("package", "")):
            self.assertEqual(self.api.advise(**{"advisory_id": "B", field: value})[0], 422, field)


class Restart(Base):
    def test_everything_survives_a_kill(self):
        self.api.release("1.0.0")
        self.api.release("1.2.0")
        self.api.advise()
        self.api.scan("d1", 1, libz="1.0.0")
        first = self.api.post("/plans", "ops", {"day": 7, "slots": 3}, key="plan-key")
        before = [self.api.get(path)[1] for path in ("/summary", "/exposures", "/deployments/d1")]
        self.api.post("/tokens", "ops", {"role": "feed", "token": "f2", "day": 7})
        self.api.start()
        after = [self.api.get(path)[1] for path in ("/summary", "/exposures", "/deployments/d1")]
        self.assertEqual(before, after)
        self.assertEqual(self.api.post("/plans", "ops", {"day": 7, "slots": 3},
                                       key="plan-key"), first)
        self.assertEqual(self.api.post("/plans", "ops", {"day": 7, "slots": 3})[1]["error"][
            "code"], "already_planned")
        self.assertEqual(self.api.release("1.0.0", 7)[0], 401)
        self.assertEqual(self.api.post("/releases", "f2", {
            "package": "libz", "version": "1.0.0", "day": 7})[0], 409)


class Transfer(Base):
    def played(self, api):
        api.release("1.0.0")
        api.release("1.2.0")
        api.advise()
        api.scan("d1", 1, libz="1.0.0")
        api.post("/plans", "ops", {"day": 7, "slots": 1}, key="p")

    def test_export_then_import_into_another_service(self):
        self.played(self.api)
        document = self.api.call("GET", "/_test/export")[1]
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=document)[0], 204)
        for path in ("/summary", "/exposures", "/deployments/d1", "/advisories/A1"):
            self.assertEqual(self.api.get(path), other.get(path))
        self.assertEqual(other.post("/plans", "ops", {"day": 7, "slots": 1}, key="p"),
                         self.api.post("/plans", "ops", {"day": 7, "slots": 1}, key="p"))
        other.start()
        self.assertEqual(other.get("/summary"), self.api.get("/summary"))

    def test_a_foreign_document_is_refused_and_changes_nothing(self):
        self.played(self.api)
        document = self.api.call("GET", "/_test/export")[1]
        forged = copy.deepcopy(document)
        forged["records"][1]["body"]["day"] = 99
        for bad in ({}, [], {"format": "x"}, forged, {**document, "checksum": "0"}):
            self.assertEqual(self.api.call("POST", "/_test/import", body=bad)[0], 422)
        self.assertEqual(self.api.get("/summary")[1]["open_exposures"], 1)

    def test_a_day_planned_twice_in_a_document_is_refused(self):
        self.played(self.api)
        document = self.api.call("GET", "/_test/export")[1]
        records = document["records"] + [{**document["records"][-1], "key": "again"}]
        twice = export_document(records)
        self.assertEqual(self.api.call("POST", "/_test/import", body=twice)[0], 422)
        self.assertEqual(self.api.get("/summary")[1]["open_exposures"], 1)

    def test_a_replay_keeps_the_recorded_plan(self):
        self.played(self.api)
        records = self.api.call("GET", "/_test/export")[1]["records"]
        self.assertEqual(replay(records, strict=True).plans[7]["upgrades"],
                         records[-1]["resp"]["plan"]["upgrades"])


if __name__ == "__main__":
    unittest.main()
