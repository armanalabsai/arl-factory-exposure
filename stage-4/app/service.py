"""The request pipeline: callers, the order of checks, retries, durability and state transfer."""
import json
import os
import threading
from dataclasses import dataclass
from functools import partial
from urllib.parse import parse_qs, unquote, urlsplit

from . import dashboard, routes
from .errors import ApiError, conflict, invalid, not_found
from .state import State
from .transfer import NO_HISTORY, canonical, check_document, check_reset, export_document


@dataclass(frozen=True)
class Page:
    """An answer that is a page, not JSON."""
    content_type: str
    text: str


@dataclass(frozen=True)
class Caller:
    """Who is calling: `feed`, `scanner`, `ops` or `team` (with its id)."""
    ident: str

    @property
    def kind(self) -> str:
        """The caller's role."""
        return self.ident.partition(":")[0]

    @property
    def team_id(self):
        """The team of a team caller, else None."""
        return self.ident.partition(":")[2] or None


def apply(state: State, route, caller: Caller, target, data: dict, run=None) -> tuple:
    """Run an accepted request on `state`: the stale-time check (a late request may be some
    days below the highest accepted day, never below the floor), then the work (`run`, by
    default the route's). A refusal is an answer like any other. The day rises only with a
    200 or 201."""
    try:
        if data["day"] < max(state.day - route.late, state.floor):
            raise conflict("stale_time", "the day is older than the highest accepted day")
        state.begin(data["day"])
        status, body = (run or route.run)(state, caller, target, data)
    except ApiError as refusal:
        return refusal.status, refusal.body()
    state.accepted(data["day"])
    return status, body


def replay(records: list, strict: bool) -> State:
    """The state a log of records leads to. When `strict`, every record must lead to the
    status it recorded. The answers stay as they were recorded: those of a stage-1 service
    differ from today's in the fields that name an ecosystem."""
    state = State()
    for record in records:
        if record["kind"] == "reset":
            state = State.from_reset(check_reset(record["body"]))
            continue
        if record["kind"] == "floor":
            state.floor = record["day"]
            state.as_of_floor = record.get("as_of", record["day"])
            continue
        state.answers[(record["caller"], record["key"])] = (
            record["path"], canonical(record["body"]), record["status"], record["resp"])
        if record["status"] in (200, 201):
            route, ids = routes.find("POST", record["path"])
            caller = Caller(record["caller"])
            target = route.bind(state, caller, ids, {})
            run = route.restore and partial(route.restore, answer=record["resp"])
            answer = apply(state, route, caller, target, route.check(target, record["body"]), run)
            if strict and answer[0] != record["status"]:
                raise ValueError("a record leads to another status")
    return state


class Service:
    """The whole service behind HTTP: `handle` takes a request and returns the answer."""

    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.records = store.load()
        self.state = replay(self.records, strict=False)

    def handle(self, method: str, target: str, headers, raw: bytes) -> tuple:
        """Answer one request: (status, JSON-able body or None)."""
        url = urlsplit(target)
        path = unquote(url.path)
        try:
            with self.lock:
                return self.dispatch(method, path, url.query, headers, raw)
        except ApiError as refusal:
            return refusal.status, refusal.body()
        except Exception:  # pylint: disable=broad-except
            return 500, {"error": {"code": "internal_error", "message": "unexpected failure"}}

    def dispatch(self, method, path, query, headers, raw) -> tuple:
        """Route a request."""
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/dashboard":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "that method is not allowed here")
            return 200, Page("text/html; charset=utf-8", dashboard.PAGE)
        if path.startswith("/_test/"):
            return self.test_endpoint(method, path, raw)
        route, ids = routes.find(method, path)
        if route is None:
            raise not_found("no such endpoint")
        if route is False:
            raise ApiError(405, "method_not_allowed", "that method is not allowed here")
        caller = self.authenticate(headers.get("Authorization"))
        if caller.kind not in route.roles:
            raise ApiError(403, "forbidden", "this caller may not make this call")
        found = parse_qs(query, keep_blank_values=True)
        target = route.bind(self.state, caller, ids, found)
        if not route.mutating:
            _, body = route.run(self.state, caller, target, route.validate(found))
            return 200, body
        return self.change(route, caller, target, path, headers, raw)

    def authenticate(self, header) -> Caller:
        """The caller a bearer token belongs to, or `401 unauthenticated`."""
        scheme, _, token = (header or "").partition(" ")
        ident = self.state.callers.get(token) if scheme.lower() == "bearer" else None
        if ident is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        return Caller(ident)

    def change(self, route, caller, target, path, headers, raw) -> tuple:
        """A request that changes state, once it is allowed and its path is known."""
        body = parse_body(raw)
        data = route.check(target, body)
        key = headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= 200:
            raise invalid("Idempotency-Key is 1 to 200 characters")
        first = self.state.answers.get((caller.ident, key))
        if first is not None:
            if first[0] == path and first[1] == canonical(body):
                return first[2], first[3]
            raise conflict("idempotency_key_reuse", "that key was used for another request")
        status, answer = apply(self.state, route, caller, target, data)
        record = {"kind": "call", "caller": caller.ident, "path": path, "key": key,
                  "body": body, "status": status, "resp": answer}
        self.state.answers[(caller.ident, key)] = (path, canonical(body), status, answer)
        self.persist(lambda: self.store.append(record), [record])
        return status, answer

    def persist(self, write, records: list) -> None:
        """Make `write` durable and keep `records` for export; a service that cannot store
        what it has answered stops, and starts again from what was stored."""
        try:
            write()
        except BaseException:  # pylint: disable=broad-except
            os._exit(1)  # pylint: disable=protected-access
        self.records.extend(records)

    def test_endpoint(self, method: str, path: str, raw: bytes) -> tuple:
        """`/_test/reset`, `/_test/export` and `/_test/import`."""
        if (method, path) == ("GET", "/_test/export"):
            return 200, export_document(self.records)
        if method != "POST" or path not in ("/_test/reset", "/_test/import"):
            raise not_found("no such endpoint")
        body = parse_body(raw)
        if path == "/_test/reset":
            record = {"kind": "reset", "body": check_reset(body)}
            records = [record]
            state = State.from_reset(record["body"])
        else:
            records, older = check_document(body)
            try:
                state = replay(records, strict=True)
            except Exception as bad:  # pylint: disable=broad-except
                raise invalid("the document does not replay") from bad
            if older:       # scans and `known` may not reach before the days the document records;
                #             `as_of` may not either when that service kept no history of them
                state.floor = state.day
                if older in NO_HISTORY:
                    state.as_of_floor = state.day
                records = [*records, {"kind": "floor", "day": state.day,
                                      "as_of": state.as_of_floor}]
        self.store.replace(records)
        self.records, self.state = list(records), state
        return 204, None


def parse_body(raw: bytes):
    """The JSON of a request body, or `422 validation_failed`."""
    def refuse(constant):
        raise ValueError(constant)
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=refuse)
    except ValueError as bad:
        raise invalid("the body is not JSON") from bad
