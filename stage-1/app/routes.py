"""The endpoints: who may call them, how their input is checked and what they do."""
from dataclasses import dataclass
from typing import Callable

from . import planner, rules
from .errors import conflict, invalid, not_found
from .state import Advisory


@dataclass(frozen=True)
class Route:  # pylint: disable=too-many-instance-attributes
    """One endpoint. `bind` finds what the path (and query) name, `validate` checks the input
    and `run` does the work; a route with `mutating` set takes an Idempotency-Key."""
    method: str
    segments: tuple              # path segments; "{id}" stands for an id
    roles: tuple
    bind: Callable
    validate: Callable
    run: Callable
    mutating: bool = False
    restore: Callable = None     # when set, a replay takes the recorded answer instead of `run`


def advisory_view(advisory: Advisory) -> dict:
    """An advisory as the API shows it."""
    return {"advisory_id": advisory.advisory_id, "package": advisory.package,
            "ranges": advisory.raw_ranges, "severity": advisory.severity,
            "likelihood": advisory.likelihood, "published_day": advisory.published_day,
            "exploited_day": advisory.exploited_day}


def deployment_view(deployment) -> dict:
    """A deployment as the API shows it."""
    return {"deployment_id": deployment.deployment_id, "team_id": deployment.team_id,
            "criticality": deployment.criticality, "windows": deployment.windows,
            "packages": [{"package": name, "version": rules.show_version(version)}
                         for name, version in sorted(deployment.packages.items())],
            "last_scan_day": deployment.last_scan_day}


def nothing(*_):
    """Binds a route that names nothing."""


def no_input(_):
    """Validates a route without input."""


# --- feed ------------------------------------------------------------------------------

def check_release(body):
    """POST /releases."""
    rules.require_fields(body, ("package", "version", "day"))
    return {"package": rules.require_name(body["package"]),
            "version": rules.require_version(body["version"]),
            "day": rules.require_day(body["day"])}


def run_release(state, _caller, _target, data):
    """Record a release."""
    state.release(data["package"], data["version"])
    return 201, {"release": {"package": data["package"],
                             "version": rules.show_version(data["version"]),
                             "day": data["day"]}}


def check_advisory(body):
    """POST /advisories."""
    rules.require_fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood",
                               "day"))
    return {"advisory_id": rules.require_ident(body["advisory_id"], "advisory_id"),
            "package": rules.require_name(body["package"]),
            "ranges": rules.parse_ranges(body["ranges"]), "raw_ranges": body["ranges"],
            "severity": rules.require_int(body["severity"], "severity", 0, 100),
            "likelihood": rules.require_int(body["likelihood"], "likelihood", 0, 1000),
            "day": rules.require_day(body["day"])}


def run_advisory(state, _caller, _target, data):
    """Publish an advisory."""
    advisory = Advisory(data["advisory_id"], data["package"], data["ranges"],
                        [dict(one) for one in data["raw_ranges"]], data["severity"],
                        data["likelihood"], data["day"])
    state.advise(advisory)
    return 201, {"advisory": advisory_view(advisory)}


def bind_advisory(state, _caller, ids, _query):
    """The advisory a path names."""
    found = state.advisories.get(ids[0])
    if found is None:
        raise not_found("no such advisory")
    return found


def check_day_only(body):
    """A body of nothing but a day."""
    rules.require_fields(body, ("day",))
    return {"day": rules.require_day(body["day"])}


def run_flag(state, _caller, target, data):
    """Flag an advisory exploited."""
    return 200, {"advisory": advisory_view(state.flag(target.advisory_id, data["day"]))}


def run_read_advisory(_state, _caller, target, _data):
    """GET /advisories/{id}."""
    return 200, {"advisory": advisory_view(target)}


# --- scanner and deployments -------------------------------------------------------------

def bind_deployment(state, caller, ids, _query):
    """The deployment a path names; a team sees only its own."""
    return state.deployment(ids[0], caller.team_id)


def check_scan(body):
    """POST /deployments/{id}/scans."""
    rules.require_fields(body, ("packages", "day"))
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    packages = {}
    for one in body["packages"]:
        rules.require_fields(one, ("package", "version"), what="package entry")
        name = rules.require_name(one["package"])
        if name in packages:
            raise invalid("a package is listed twice")
        packages[name] = rules.require_version(one["version"])
    return {"packages": packages, "day": rules.require_day(body["day"])}


def run_scan(state, _caller, target, data):
    """Replace what a deployment runs."""
    for name, version in data["packages"].items():
        if version not in state.releases.get(name, ()):
            raise conflict("unknown_release", f"{name} {rules.show_version(version)} "
                                              "has not been released")
    state.scan(target, data["packages"], data["day"])
    return 200, {"deployment": deployment_view(target)}


def check_change(body):
    """POST /deployments/{id}/changes."""
    rules.require_fields(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change carries criticality or windows")
    data = {"day": rules.require_day(body["day"])}
    if "criticality" in body:
        data["criticality"] = rules.require_criticality(body["criticality"])
    if "windows" in body:
        data["windows"] = rules.require_windows(body["windows"])
    return data


def run_change(_state, _caller, target, data):
    """Give a deployment new criticality or windows."""
    target.criticality = data.get("criticality", target.criticality)
    target.windows = data.get("windows", target.windows)
    return 200, {"deployment": deployment_view(target)}


def run_read_deployment(_state, _caller, target, _data):
    """GET /deployments/{id}."""
    return 200, {"deployment": deployment_view(target)}


# --- exposures, plans, summary -------------------------------------------------------------

def one_value(query: dict, name: str):
    """The single value of a query parameter, or None when it is absent."""
    values = query.get(name)
    if values is None:
        return None
    if len(values) != 1:
        raise invalid(f"{name} is given more than once")
    return values[0]


def bind_exposures(state, caller, _ids, query):
    """The deployments whose exposures are listed, in order."""
    named = one_value(query, "deployment_id")
    if named is not None:
        return [state.deployment(named, caller.team_id).deployment_id]
    return state.order if caller.team_id is None else state.by_team.get(caller.team_id, [])


def check_exposures(query):
    """The limit and the after cursor of GET /exposures."""
    limit, after = one_value(query, "limit"), one_value(query, "after")
    if limit is not None and not (limit.isascii() and limit.isdigit()
                                  and str(int(limit)) == limit and 1 <= int(limit) <= 500):
        raise invalid("limit is from 1 to 500")
    parts = None if after is None else after.split("/")
    if parts is not None and (len(parts) != 2 or not all(
            rules.IDENT.fullmatch(part) for part in parts)):
        raise invalid("after is <deployment_id>/<advisory_id>")
    return {"limit": 100 if limit is None else int(limit),
            "after": None if parts is None else tuple(parts)}


def run_exposures(state, _caller, target, data):
    """GET /exposures."""
    rows, more = state.page(target, data["after"], data["limit"])
    return 200, {"exposures": rows, "has_more": more}


def check_plan(body):
    """POST /plans."""
    rules.require_fields(body, ("day", "slots"))
    return {"day": rules.require_day(body["day"]),
            "slots": rules.require_int(body["slots"], "slots", 0, 1000)}


def run_plan(state, _caller, _target, data):
    """Plan the day's upgrades."""
    if data["day"] in state.plans:
        raise conflict("already_planned", "that day has a plan")
    plan = planner.make_plan(state, data["day"], data["slots"])
    state.plans[data["day"]] = plan
    return 201, {"plan": plan}


def restore_plan(state, _caller, _target, data, answer):
    """A recorded plan again: only the day is taken, the upgrades stay as they were answered."""
    if data["day"] in state.plans:
        raise conflict("already_planned", "that day has a plan")
    state.plans[data["day"]] = answer["plan"]
    return 201, answer


def run_summary(state, _caller, _target, _data):
    """GET /summary."""
    return 200, state.summary()


# --- tokens ----------------------------------------------------------------------------

def check_token(body):
    """POST /tokens: a token for a team or, by `role`, for the feed or the scanner."""
    rules.require_fields(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    if not isinstance(body["token"], str) or not body["token"]:
        raise invalid("token must be a non-empty string")
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise invalid("role is feed or scanner")
        who = body["role"]
    else:
        who = f"team:{rules.require_ident(body['team_id'], 'team_id')}"
    return {"who": who, "token": body["token"], "day": rules.require_day(body["day"])}


def run_token(state, _caller, _target, data):
    """Give the feed, the scanner or a team a new token."""
    who = data["who"]
    if who.startswith("team:") and who not in state.current:
        raise not_found("no such team")
    state.rotate(who, data["token"])
    named = {"team_id": who[5:]} if who.startswith("team:") else {"role": who}
    return 200, {"token": {**named, "day": data["day"]}}


ROUTES = (
    Route("POST", ("releases",), ("feed",), nothing, check_release, run_release, True),
    Route("POST", ("advisories",), ("feed",), nothing, check_advisory, run_advisory, True),
    Route("GET", ("advisories", "{id}"), ("ops",), bind_advisory, no_input, run_read_advisory),
    Route("POST", ("advisories", "{id}", "exploited"), ("feed",), bind_advisory, check_day_only,
          run_flag, True),
    Route("POST", ("deployments", "{id}", "scans"), ("scanner",), bind_deployment, check_scan,
          run_scan, True),
    Route("GET", ("deployments", "{id}"), ("ops", "team"), bind_deployment, no_input,
          run_read_deployment),
    Route("POST", ("deployments", "{id}", "changes"), ("ops",), bind_deployment, check_change,
          run_change, True),
    Route("GET", ("exposures",), ("ops", "team"), bind_exposures, check_exposures, run_exposures),
    Route("POST", ("plans",), ("ops",), nothing, check_plan, run_plan, True, restore_plan),
    Route("GET", ("summary",), ("ops",), nothing, no_input, run_summary),
    Route("POST", ("tokens",), ("ops",), nothing, check_token, run_token, True),
)


def find(method: str, path: str):
    """The route for a method and path and the ids in the path; `(None, None)` for an unknown
    path and `(False, None)` for a known path with another method."""
    parts = tuple(path.split("/")[1:]) if path.startswith("/") else ()
    known = False
    for route in ROUTES:
        if len(route.segments) != len(parts) or not all(
                want == "{id}" or want == got for want, got in zip(route.segments, parts)):
            continue
        if route.method == method:
            return route, [got for want, got in zip(route.segments, parts) if want == "{id}"]
        known = True
    return (False if known else None), None


