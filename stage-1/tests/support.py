"""A way to call the service in-process, as the HTTP layer does."""
import itertools
import json
import tempfile
import os

from app.service import Service
from app.store import Store


class Headers(dict):
    """Headers whose names do not depend on case."""

    def get(self, name, default=None):
        return super().get(name.lower(), default)


FLEET = {"teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
         "deployments": [
             {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
             {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
             {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
              "windows": [0, 1, 2, 3, 4, 5, 6]}],
         "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}
KEYS = itertools.count(1)


class Client:
    """Calls a `Service` with a token and a fresh idempotency key per POST."""

    def __init__(self, folder=None):
        self.folder = folder or tempfile.mkdtemp()
        self.service = None
        self.start()

    def start(self):
        """(Re)start the service on the same storage, as after a kill."""
        self.service = Service(Store(os.path.join(self.folder, "x.db")))

    def call(self, method, path, token=None, body=None, key=None, raw=None):
        """One request: (status, JSON)."""
        headers = Headers()
        if token is not None:
            headers["authorization"] = f"Bearer {token}"
        if key is not False and method == "POST":
            headers["idempotency-key"] = key if key is not None else f"k{next(KEYS)}"
        payload = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, answer = self.service.handle(method, path, headers, payload)
        return status, answer

    def get(self, path, token="ops"):
        """GET as `token`."""
        return self.call("GET", path, token)

    def post(self, path, token, body, key=None):
        """POST as `token`."""
        return self.call("POST", path, token, body, key)

    def reset(self, fleet=None):
        """Reset the service."""
        status, _ = self.call("POST", "/_test/reset", body=fleet or FLEET)
        assert status == 204, status

    def release(self, version, day=0, package="libz"):
        """The feed releases a version."""
        return self.post("/releases", "feed", {"package": package, "version": version,
                                               "day": day})

    def advise(self, advisory_id="A1", day=0, **fields):
        """The feed publishes an advisory."""
        body = {"advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                "likelihood": 100, "day": day, **fields}
        return self.post("/advisories", "feed", body)

    def scan(self, deployment_id, day=0, **running):
        """The scanner reports what a deployment runs."""
        packages = [{"package": p, "version": v} for p, v in sorted(running.items())]
        return self.post(f"/deployments/{deployment_id}/scans", "scanner",
                         {"day": day, "packages": packages})
