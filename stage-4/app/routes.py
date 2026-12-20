"""The endpoints: who may call them, how their input is checked and what they do."""
from dataclasses import dataclass
from typing import Callable

from . import planner, rules, versions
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
    late: int = 0                # how many days below the highest accepted day a request may be
    refine: Callable = None      # when set, checks what needs the target: (target, data) -> data

    def check(self, target, body):
        """The checked input of a request: `validate`, then `refine` once the target is known."""
        data = self.validate(body)
        return data if self.refine is None else self.refine(target, data)


def advisory_view(advisory: Advisory) -> dict:
    """An advisory as the API shows it."""
    return {"advisory_id": advisory.advisory_id, "ecosystem": advisory.ecosystem,
            "package": advisory.package, "ranges": advisory.raw_ranges, "severity": advisory.severity,
            "likelihood": advisory.likelihood, "published_day": advisory.published_day,
            "exploited_day": advisory.exploited_day, "amended_day": advisory.amended_day,
            "withdrawn_day": advisory.withdrawn_day}


def deployment_view(deployment, as_of: int = None) -> dict:
    """A deployment as the API shows it, as it stood at the end of `as_of` when that is given
    and an earlier day than the highest accepted."""
    if as_of is None:
        criticality, windows, scan = deployment.criticality, deployment.windows, \
            deployment.scans[-1] if deployment.scans else None
    else:
        _, criticality, windows = deployment.settings_at(as_of)
        scan = deployment.scan_at(as_of)
    packages = scan.packages if scan else {}
    return {"deployment_id": deployment.deployment_id, "team_id": deployment.team_id,
            "criticality": criticality, "windows": windows,
            "packages": [{"ecosystem": pkg[0], "package": pkg[1], "version": version[1]}
                         for pkg, version in sorted(packages.items())],
            "last_scan_day": scan.day if scan else None}


def nothing(*_):
    """Binds a route that names nothing."""


def no_input(_):
    """Validates a route without input."""


# --- feed ------------------------------------------------------------------------------

def check_version_named(body, optional: tuple = ()):
    """A body naming a version of a package, as a release or a yank does."""
    rules.require_fields(body, ("package", "version", "day"), ("ecosystem", *optional))
    ecosystem = rules.require_ecosystem(body)
    return {"pkg": (ecosystem, rules.require_name(body["package"])),
            "version": rules.require_version(body["version"], ecosystem),
            "day": rules.require_day(body["day"])}


def check_release(body):
    """POST /releases."""
    data = check_version_named(body, ("requires",))
    ecosystem, own = data["pkg"]
    data["requires"] = rules.parse_requires(body.get("requires", []), ecosystem, own)
    data["raw_requires"] = body.get("requires", [])
    return data


def run_release(state, _caller, _target, data):
    """Record a release."""
    (key, text), pkg = data["version"], data["pkg"]
    state.release(pkg, key, text, data["requires"])
    return 201, {"release": {"ecosystem": pkg[0], "package": pkg[1], "version": text,
                             "day": data["day"], "requires": data["raw_requires"]}}


def check_yank(body):
    """POST /yanks."""
    return check_version_named(body)


def run_yank(state, _caller, _target, data):
    """Yank a release."""
    pkg = data["pkg"]
    text = state.yank(pkg, data["version"][0])
    return 200, {"yank": {"ecosystem": pkg[0], "package": pkg[1], "version": text,
                          "day": data["day"]}}


def check_freeze(body):
    """POST /freezes."""
    rules.require_fields(body, ("deployment_id", "from", "until", "day"))
    day = rules.require_day(body["day"])
    first = rules.require_int(body["from"], "from", day)
    return {"deployment_id": rules.require_ident(body["deployment_id"], "deployment_id"),
            "from": first, "until": rules.require_int(body["until"], "until", first),
            "day": day}


def run_freeze(state, caller, _target, data):
    """Freeze a deployment for some days."""
    deployment = state.deployment(data["deployment_id"], caller.team_id)
    deployment.freezes.append((data["from"], data["until"]))
    return 201, {"freeze": {"deployment_id": deployment.deployment_id, "from": data["from"],
                            "until": data["until"], "day": data["day"]}}


def check_advisory(body):
    """POST /advisories."""
    rules.require_fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood",
                               "day"), ("ecosystem",))
    ecosystem = rules.require_ecosystem(body)
    return {"advisory_id": rules.require_ident(body["advisory_id"], "advisory_id"),
            "ecosystem": ecosystem, "package": rules.require_name(body["package"]),
            "ranges": rules.parse_ranges(body["ranges"], ecosystem),
            "raw_ranges": body["ranges"],
            "severity": rules.require_int(body["severity"], "severity", 0, 100),
            "likelihood": rules.require_int(body["likelihood"], "likelihood", 0, 1000),
            "day": rules.require_day(body["day"])}


def run_advisory(state, _caller, _target, data):
    """Publish an advisory."""
    advisory = Advisory(data["advisory_id"], data["ecosystem"], data["package"], data["ranges"],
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


def check_flag(body):
    """POST /advisories/{id}/exploited: the day, and since when the advisory is exploited."""
    rules.require_fields(body, ("day",), ("since",))
    day = rules.require_day(body["day"])
    since = day if "since" not in body else rules.require_int(body["since"], "since", 0, day)
    return {"day": day, "since": since}


def run_flag(state, _caller, target, data):
    """Flag an advisory exploited."""
    return 200, {"advisory": advisory_view(state.flag(target, data["since"]))}


def check_amendment(body):
    """POST /advisories/{id}/amendments: new ranges and/or a new severity from a day."""
    rules.require_fields(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment carries ranges or severity")
    day = rules.require_day(body["day"])
    return {"day": day,
            "severity": (rules.require_int(body["severity"], "severity", 0, 100)
                         if "severity" in body else None),
            "raw_ranges": body.get("ranges")}


def refine_amendment(target, data):
    """The ranges of an amendment, read in the advisory's ecosystem."""
    raw = data["raw_ranges"]
    return {**data, "ranges": None if raw is None else rules.parse_ranges(raw, target.ecosystem)}


def run_amendment(state, _caller, target, data):
    """Amend an advisory."""
    return 200, {"advisory": advisory_view(
        state.amend(target, data["ranges"], data["raw_ranges"], data["severity"]))}


def run_withdrawal(state, _caller, target, data):
    """Withdraw an advisory."""
    return 200, {"advisory": advisory_view(state.withdraw(target))}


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
        rules.require_fields(one, ("package", "version"), ("ecosystem",), what="package entry")
        ecosystem = rules.require_ecosystem(one)
        pkg = (ecosystem, rules.require_name(one["package"]))
        if pkg in packages:
            raise invalid("a package is listed twice")
        packages[pkg] = rules.require_version(one["version"], ecosystem)
    return {"packages": packages, "day": rules.require_day(body["day"])}


def run_scan(state, _caller, target, data):
    """Replace what a deployment runs."""
    for pkg, (key, text) in data["packages"].items():
        if key not in state.texts.get(pkg, ()):
            raise conflict("unknown_release", f"{pkg[0]} {pkg[1]} {text} has not been released")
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


def run_change(state, _caller, target, data):
    """Give a deployment new criticality or windows."""
    state.change(target, data["day"], data.get("criticality"), data.get("windows"))
    return 200, {"deployment": deployment_view(target)}


def check_as_of_only(query):
    """The `as_of` of a read that takes no other parameter."""
    return {"as_of": parse_as_of(query)}


def check_summary(query):
    """The `as_of` and `known` of GET /summary."""
    return {"as_of": parse_as_of(query), "known": parse_day(query, "known")}


def run_read_deployment(state, _caller, target, data):
    """GET /deployments/{id}."""
    state.check_as_of(data["as_of"])
    past = data["as_of"] is not None and data["as_of"] < state.day
    return 200, {"deployment": deployment_view(target, data["as_of"] if past else None)}


# --- exposures, plans, summary -------------------------------------------------------------

def one_value(query: dict, name: str):
    """The single value of a query parameter, or None when it is absent."""
    values = query.get(name)
    if values is None:
        return None
    if len(values) != 1:
        raise invalid(f"{name} is given more than once")
    return values[0]


def parse_day(query: dict, name: str):
    """A day given as digits in the query, or None when it is absent."""
    value = one_value(query, name)
    if value is not None and not (value.isascii() and value.isdigit()
                                  and str(int(value)) == value):
        raise invalid(f"{name} is a day")
    return None if value is None else int(value)


def parse_as_of(query: dict):
    """The `as_of` of a read: a day as digits, or None when it is absent."""
    return parse_day(query, "as_of")


def bind_exposures(state, caller, _ids, query):
    """The deployments whose exposures are listed, in order."""
    named = one_value(query, "deployment_id")
    if named is not None:
        return [state.deployment(named, caller.team_id).deployment_id]
    return state.order if caller.team_id is None else state.by_team.get(caller.team_id, [])


def check_exposures(query):
    """The limit and the after cursor of GET /exposures."""
    limit, after = one_value(query, "limit"), one_value(query, "after")
    ecosystem = one_value(query, "ecosystem")
    if ecosystem is not None and ecosystem not in versions.ECOSYSTEMS:
        raise invalid("ecosystem is plain, wren, heron or crane")
    if limit is not None and not (limit.isascii() and limit.isdigit()
                                  and str(int(limit)) == limit and 1 <= int(limit) <= 500):
        raise invalid("limit is from 1 to 500")
    parts = None if after is None else after.split("/")
    if parts is not None and (len(parts) != 2 or not all(
            rules.IDENT.fullmatch(part) for part in parts)):
        raise invalid("after is <deployment_id>/<advisory_id>")
    return {"limit": 100 if limit is None else int(limit),
            "after": None if parts is None else tuple(parts), "ecosystem": ecosystem,
            "as_of": parse_as_of(query), "known": parse_day(query, "known")}


def run_exposures(state, _caller, target, data):
    """GET /exposures."""
    state.check_as_of(data["as_of"])
    rows, more = state.page(target, data["after"], data["limit"], data["ecosystem"],
                            state.view(data["as_of"], data["known"]))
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


def run_summary(state, _caller, _target, data):
    """GET /summary."""
    state.check_as_of(data["as_of"])
    return 200, state.summary(state.view(data["as_of"], data["known"]))


def check_acceptance(body):
    """POST /acceptances."""
    rules.require_fields(body, ("deployment_id", "advisory_id", "until", "day"))
    day = rules.require_day(body["day"])
    return {"deployment_id": rules.require_ident(body["deployment_id"], "deployment_id"),
            "advisory_id": rules.require_ident(body["advisory_id"], "advisory_id"),
            "until": rules.require_int(body["until"], "until", day), "day": day}


def run_acceptance(state, caller, _target, data):
    """Accept the risk of an exposure until a day."""
    deployment = state.deployment(data["deployment_id"], caller.team_id)
    first, until = state.accept(deployment, data["advisory_id"], data["until"])
    return 201, {"acceptance": {"deployment_id": deployment.deployment_id,
                                "advisory_id": data["advisory_id"], "from": first,
                                "until": until}}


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


LATE_SCAN_DAYS = 14


ROUTES = (
    Route("POST", ("releases",), ("feed",), nothing, check_release, run_release, True),
    Route("POST", ("advisories",), ("feed",), nothing, check_advisory, run_advisory, True),
    Route("GET", ("advisories", "{id}"), ("ops",), bind_advisory, no_input, run_read_advisory),
    Route("POST", ("advisories", "{id}", "exploited"), ("feed",), bind_advisory, check_flag,
          run_flag, True),
    Route("POST", ("advisories", "{id}", "amendments"), ("feed",), bind_advisory, check_amendment,
          run_amendment, True, refine=refine_amendment),
    Route("POST", ("advisories", "{id}", "withdrawal"), ("feed",), bind_advisory, check_day_only,
          run_withdrawal, True),
    Route("POST", ("deployments", "{id}", "scans"), ("scanner",), bind_deployment, check_scan,
          run_scan, True, late=LATE_SCAN_DAYS),
    Route("GET", ("deployments", "{id}"), ("ops", "team"), bind_deployment, check_as_of_only,
          run_read_deployment),
    Route("POST", ("deployments", "{id}", "changes"), ("ops",), bind_deployment, check_change,
          run_change, True),
    Route("GET", ("exposures",), ("ops", "team"), bind_exposures, check_exposures, run_exposures),
    Route("POST", ("plans",), ("ops",), nothing, check_plan, run_plan, True, restore_plan),
    Route("GET", ("summary",), ("ops",), nothing, check_summary, run_summary),
    Route("POST", ("tokens",), ("ops",), nothing, check_token, run_token, True),
    Route("POST", ("yanks",), ("feed",), nothing, check_yank, run_yank, True),
    Route("POST", ("freezes",), ("team", "ops"), nothing, check_freeze, run_freeze, True),
    Route("POST", ("acceptances",), ("team", "ops"), nothing, check_acceptance, run_acceptance,
          True),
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


