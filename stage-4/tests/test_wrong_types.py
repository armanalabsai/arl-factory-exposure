"""Every field of every body, every parameter and every part of an import document: a value of
the wrong type is `422 validation_failed`, never a crash."""
import copy
import unittest

from tests.support import FLEET, Client

WRONG = ([], {}, True, False, 1.5, None, "!!", -1)
RANGES = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
BODIES = (
    ("/_test/reset", None, FLEET),
    ("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}),
    ("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "ranges": RANGES,
                             "severity": 5, "likelihood": 5, "day": 0}),
    ("/advisories/A1/exploited", "feed", {"day": 0}),
    ("/deployments/d1/scans", "scanner", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0"}]}),
    ("/deployments/d1/changes", "ops", {"day": 0, "criticality": 2, "windows": [1, 2]}),
    ("/tokens", "ops", {"team_id": "t1", "token": "n", "day": 0}),
    ("/tokens", "ops", {"role": "feed", "token": "n", "day": 0}),
    ("/plans", "ops", {"day": 0, "slots": 1}),
)
# Values that are valid in their place: a token is any non-empty string, a range end may be
# null, a scan may list nothing, a reset may have no teams or deployments.
VALID = {("token", str), ("feed_token", str), ("scanner_token", str), ("ops_token", str),
         ("introduced", type(None)), ("fixed", type(None)), ("packages", list),
         ("teams", list), ("deployments", list)}


def places(value, path=()):
    """Every field (and list entry) of a JSON value, as the path to it."""
    if isinstance(value, dict):
        for name, part in value.items():
            yield path + (name,)
            yield from places(part, path + (name,))
    elif isinstance(value, list):
        for index, part in enumerate(value):
            yield path + (index,)
            yield from places(part, path + (index,))


def put(body, path, value):
    """A copy of `body` with `value` at `path`."""
    body = copy.deepcopy(body)
    target = body
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = value
    return body


class WrongTypes(unittest.TestCase):
    def test_every_wrong_value_is_refused_with_422(self):
        api = Client()
        for path, token, body in BODIES:
            for place in places(body):
                for wrong in WRONG:
                    if (place[-1], type(wrong)) in VALID or (
                            place[-1] == "token" and isinstance(wrong, str)):
                        continue
                    api.reset()
                    if path.endswith("/exploited"):
                        api.advise()
                    sent = put(body, place, wrong)
                    status, answer = api.call("POST", path, token, sent)
                    self.assertEqual(
                        (status, answer["error"]["code"]), (422, "validation_failed"),
                        f"{path} {place} = {wrong!r}")

    def test_a_body_that_is_not_an_object_is_refused_with_422(self):
        api = Client()
        for path, token, body in BODIES:
            api.reset()
            api.advise()
            for wrong in (*WRONG, "x", [body]):
                status, _ = api.call("POST", path, token, wrong)
                self.assertEqual(status, 422, f"{path} {wrong!r}")

    def test_wrong_query_parameters(self):
        api = Client()
        api.reset()
        for query in ("limit=%5B%5D", "limit=1.5", "limit=", "after=", "after=%2F",
                      "after=a%2F", "deployment_id=%5B%5D", "limit=true"):
            status, _ = api.get(f"/exposures?{query}")
            self.assertIn(status, (404, 422), query)

    def test_wrong_import_documents(self):
        api = Client()
        api.reset()
        document = api.call("GET", "/_test/export")[1]
        for wrong in WRONG + ("x", [[]], [{"kind": []}]):
            for place in ((), ("format",), ("records",), ("checksum",)):
                sent = wrong if not place else put(document, place, wrong)
                status, _ = api.call("POST", "/_test/import", body=sent)
                self.assertEqual(status, 422, f"{place} = {wrong!r}")
        self.assertEqual(api.get("/summary")[0], 200)


if __name__ == "__main__":
    unittest.main()
