"""The fleet as the service knows it: what is released, advised, run and exposed."""
from bisect import bisect_left, bisect_right, insort
from dataclasses import dataclass, field

from . import graph, rules
from .errors import conflict, invalid, not_found

ROLES = ("feed", "scanner", "ops")


@dataclass
class Scan:
    """What a scan reported on a day, and which top-level packages reach each package of it."""
    day: int
    packages: dict                                     # (ecosystem, name) -> (key, text)
    reach: dict = None

    def via(self, requires: dict) -> dict:
        """For each package, the names of the top-level packages that reach it."""
        if self.reach is None:
            self.reach = graph.via(self.packages, requires)
        return self.reach


@dataclass
class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment, what its latest scan reported and how it got there."""
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)       # (ecosystem, name) -> (key, text)
    last_scan_day: int = None
    freezes: list = field(default_factory=list)       # (from, until) days
    scans: list = field(default_factory=list)         # Scan, oldest first
    settings: list = field(default_factory=list)      # (day, criticality, windows), oldest first

    def frozen(self, day: int) -> bool:
        """Whether a freeze covers `day`."""
        return any(first <= day <= last for first, last in self.freezes)

    def scan_at(self, day: int):
        """The latest scan made on a day up to `day`, or None."""
        spot = bisect_right(self.scans, day, key=lambda scan: scan.day)
        return self.scans[spot - 1] if spot else None

    def settings_at(self, day: int) -> tuple:
        """The (day, criticality, windows) in force at the end of `day`."""
        return self.settings[bisect_right(self.settings, day, key=lambda one: one[0]) - 1]


@dataclass
class Advisory:
    """A published advisory."""
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list                                       # parsed (introduced, fixed) key pairs
    raw_ranges: list
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int = None

    @property
    def pkg(self) -> tuple:
        """The package, in its ecosystem."""
        return self.ecosystem, self.package


class State:  # pylint: disable=too-many-instance-attributes
    """Everything that a reset replaces."""

    def __init__(self):
        self.day = 0
        self.callers = {}          # token -> "feed" | "scanner" | "ops" | "team:<id>"
        self.held = set()          # every token any caller holds or has held
        self.current = {}          # caller -> its token
        self.deployments = {}
        self.order = []            # deployment ids in order
        self.by_team = {}          # team id -> deployment ids in order
        self.releases = {}         # (ecosystem, name) -> sorted version keys
        self.requires = {}         # ((ecosystem, name), version key) -> ((package, range), ...)
        self.texts = {}            # (ecosystem, name) -> {version key: text as released}
        self.yanked = set()        # (ecosystem, name, version key)
        self.advisories = {}
        self.advised = {}          # (ecosystem, name) -> advisories
        self.running = {}          # (ecosystem, name) -> ids of the deployments that run it
        self.exposed = {}          # deployment id -> {advisory id: (opened day, fix-by day)}
        self.exposed_ids = {}      # deployment id -> sorted advisory ids
        self.instances = {}        # deployment id -> [advisory id, opened, fix-by, closed or None]
        self.live = {}             # (deployment id, advisory id) -> its open instance
        self.then = {}             # (deployment id, day) -> instances open at the end of an earlier day
        self.summed_then = {}      # earlier day -> summary
        self.floor = 0             # the earliest day `as_of` may name
        self.plans = {}
        self.answers = {}          # (caller, idempotency key) -> (path, body text, status, body)
        self.safe = {}             # advisory id -> (release count, versions outside its ranges)
        self.version = 0           # rises with every change, so that a summary can be reused
        self.summed = None         # (version, summary)

    @classmethod
    def from_reset(cls, body: dict) -> "State":
        """The state right after a valid reset."""
        state = cls()
        for team in body["teams"]:
            state.give_token(f"team:{team['team_id']}", team["token"])
        for role in ROLES:
            state.give_token(role, body[f"{role}_token"])
        for one in body["deployments"]:
            deployment = Deployment(one["deployment_id"], one["team_id"], one["criticality"],
                                    list(one["windows"]))
            deployment.settings.append((-1, deployment.criticality, deployment.windows))
            state.deployments[one["deployment_id"]] = deployment
            state.exposed[one["deployment_id"]] = {}
            state.exposed_ids[one["deployment_id"]] = []
            state.instances[one["deployment_id"]] = []
        state.order = sorted(state.deployments)
        for deployment_id in state.order:
            state.by_team.setdefault(state.deployments[deployment_id].team_id, []).append(
                deployment_id)
        return state

    # --- callers -------------------------------------------------------------------

    def give_token(self, caller: str, token: str) -> None:
        """`token` now acts as `caller`; the caller's old token is unknown from now on."""
        self.callers.pop(self.current.get(caller), None)
        self.callers[token] = caller
        self.current[caller] = token
        self.held.add(token)

    def rotate(self, caller: str, token: str) -> None:
        """Give `caller` a new token (spec section 5)."""
        if token in self.held:
            raise conflict("token_taken", "that token is or was held")
        self.give_token(caller, token)

    # --- feed ----------------------------------------------------------------------

    def release(self, pkg: tuple, key, text: str, requires: tuple = ()) -> None:
        """Record a release and what it requires."""
        known = self.releases.setdefault(pkg, [])
        spot = bisect_left(known, key)
        if spot < len(known) and known[spot] == key:
            raise conflict("already_released", "that version is already released")
        known.insert(spot, key)
        self.texts.setdefault(pkg, {})[key] = text
        if requires:
            self.requires[(pkg, key)] = requires

    def yank(self, pkg: tuple, key) -> str:
        """Yank a release; the text it was released with."""
        text = self.texts.get(pkg, {}).get(key)
        if text is None:
            raise conflict("unknown_release", "that version has not been released")
        if (*pkg, key) in self.yanked:
            raise conflict("already_yanked", "that release is already yanked")
        self.yanked.add((*pkg, key))
        return text

    def advise(self, advisory: Advisory) -> None:
        """Publish an advisory and open its exposures."""
        if advisory.advisory_id in self.advisories:
            raise conflict("already_exists", "that advisory exists")
        self.advisories[advisory.advisory_id] = advisory
        self.advised.setdefault(advisory.pkg, []).append(advisory)
        for deployment_id in self.running.get(advisory.pkg, ()):
            version = self.deployments[deployment_id].packages[advisory.pkg][0]
            if rules.inside(version, advisory.ranges):
                self.open(deployment_id, advisory, advisory.published_day)

    def flag(self, advisory_id: str, day: int) -> Advisory:
        """Flag an advisory exploited."""
        advisory = self.advisories[advisory_id]
        if advisory.exploited_day is not None:
            raise conflict("already_exploited", "that advisory is already flagged")
        advisory.exploited_day = day
        return advisory

    # --- scans ---------------------------------------------------------------------

    def scan(self, deployment: Deployment, packages: dict, day: int) -> None:
        """Replace what `deployment` runs with `packages` and open and close its exposures."""
        for package in deployment.packages.keys() - packages.keys():
            self.running[package].discard(deployment.deployment_id)
        for package in packages.keys() - deployment.packages.keys():
            self.running.setdefault(package, set()).add(deployment.deployment_id)
        deployment.packages = packages
        deployment.scans.append(Scan(day, packages))
        deployment.last_scan_day = day
        held = {advisory.advisory_id: advisory for pkg, (key, _) in packages.items()
                for advisory in self.advised.get(pkg, ())
                if rules.inside(key, advisory.ranges)}
        for advisory_id in list(self.exposed[deployment.deployment_id]):
            if advisory_id not in held:
                self.close(deployment.deployment_id, advisory_id, day)
        for advisory_id, advisory in held.items():
            if advisory_id not in self.exposed[deployment.deployment_id]:
                self.open(deployment.deployment_id, advisory, day)

    def change(self, deployment: Deployment, day: int, criticality, windows) -> None:
        """Give a deployment new criticality or windows, as of `day`; `None` keeps the old."""
        deployment.criticality = deployment.criticality if criticality is None else criticality
        deployment.windows = deployment.windows if windows is None else windows
        deployment.settings.append((day, deployment.criticality, deployment.windows))

    def open(self, deployment_id: str, advisory: Advisory, day: int) -> None:
        """Open an exposure; its fix-by day never changes."""
        due = rules.fix_by(day, advisory.severity)
        self.exposed[deployment_id][advisory.advisory_id] = (day, due)
        insort(self.exposed_ids[deployment_id], advisory.advisory_id)
        instance = [advisory.advisory_id, day, due, None]
        self.instances[deployment_id].append(instance)
        self.live[(deployment_id, advisory.advisory_id)] = instance

    def close(self, deployment_id: str, advisory_id: str, day: int) -> None:
        """Close an exposure."""
        del self.exposed[deployment_id][advisory_id]
        ids = self.exposed_ids[deployment_id]
        del ids[bisect_left(ids, advisory_id)]
        self.live.pop((deployment_id, advisory_id))[3] = day

    # --- reading -------------------------------------------------------------------

    def deployment(self, deployment_id: str, team_id: str = None) -> Deployment:
        """A deployment, which is unknown to a team that does not own it."""
        found = self.deployments.get(deployment_id)
        if found is None or (team_id is not None and found.team_id != team_id):
            raise not_found("no such deployment")
        return found

    def check_as_of(self, as_of) -> None:
        """An `as_of` that is not a day from the floor to the highest accepted day is refused."""
        if as_of is not None and not self.floor <= as_of <= self.day:
            raise invalid("as_of is a day from the first the service can show to the highest "
                          "accepted day")

    def open_then(self, deployment_id: str, day: int) -> list:
        """The (advisory id, opened day, fix-by day) of the exposures a deployment had open at
        the end of `day`, an earlier day than the highest accepted, by advisory id."""
        found = self.then.get((deployment_id, day))
        if found is None:
            found = sorted((advisory_id, opened, due)
                           for advisory_id, opened, due, closed in self.instances[deployment_id]
                           if opened <= day and (closed is None or closed > day))
            if len(self.then) > 200000:
                self.then.clear()
            self.then[(deployment_id, day)] = found
        return found

    def exposure_row(self, deployment_id: str, advisory_id: str, when: tuple, day: int,
                     scan: Scan) -> dict:
        """An exposure, opened and due as `when` says, as the API shows it at the end of `day`
        for what the deployment's latest scan up to then reported."""
        advisory = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": scan.packages[advisory.pkg][1],
                "via": scan.via(self.requires)[advisory.pkg],
                "opened_day": when[0], "fix_by": when[1],
                "exploited": advisory.exploited_day is not None and advisory.exploited_day <= day,
                "overdue": day > when[1]}

    def page(self, deployment_ids: list, after: tuple, limit: int, ecosystem: str = None,
             as_of: int = None) -> tuple:
        """Up to `limit` open exposures of `deployment_ids` (in order), of packages in
        `ecosystem` when it is given, that sort after `after`, and whether more follow; as they
        stood at the end of `as_of` when it is given."""
        day = self.day if as_of is None else as_of
        rows = []
        for deployment_id in deployment_ids:
            if after is not None and deployment_id < after[0]:
                continue
            after_here = after is not None and deployment_id == after[0]
            if day < self.day:
                found = self.open_then(deployment_id, day)
                entries = found[bisect_right(found, (after[1], float("inf"))) if after_here
                                else 0:]
            else:
                ids = self.exposed_ids[deployment_id]
                entries = ((advisory_id, *self.exposed[deployment_id][advisory_id])
                           for advisory_id in ids[bisect_right(ids, after[1]) if after_here
                                                  else 0:])
            scan = self.deployments[deployment_id].scan_at(day)
            for advisory_id, opened, due in entries:
                if ecosystem is None or self.advisories[advisory_id].ecosystem == ecosystem:
                    rows.append(self.exposure_row(deployment_id, advisory_id, (opened, due), day,
                                                  scan))
                    if len(rows) > limit:
                        return rows[:limit], True
        return rows, False

    def summary(self, as_of: int = None) -> dict:
        """The fleet at the end of `as_of`, by default as of the highest accepted day."""
        if as_of is not None and as_of < self.day:
            if as_of not in self.summed_then:
                self.summed_then[as_of] = self.count(as_of)
            return self.summed_then[as_of]
        if self.summed is None or self.summed[0] != self.version:
            self.summed = (self.version, self.count(self.day))
        return self.summed[1]

    def count(self, day: int) -> dict:
        """Count and weigh the exposures open at the end of `day`."""
        counts = {"open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        for deployment_id, deployment in self.deployments.items():
            if day < self.day:
                criticality = deployment.settings_at(day)[1]
                open_ones = self.open_then(deployment_id, day)
            else:
                criticality = deployment.criticality
                open_ones = [(advisory_id, *when)
                             for advisory_id, when in self.exposed[deployment_id].items()]
            for advisory_id, _, due in open_ones:
                advisory = self.advisories[advisory_id]
                counts["open_exposures"] += 1
                counts["overdue"] += day > due
                counts["exploited_open"] += advisory.exploited_day is not None and \
                    advisory.exploited_day <= day
                counts["risk"] += rules.weight(criticality, advisory.severity,
                                               advisory.exploited_day, due, day)
        return {"day": day, **counts}

    def safe_set(self, advisory: Advisory) -> frozenset:
        """Released versions of the advisory's package that lie outside all of its ranges."""
        released = self.releases.get(advisory.pkg, [])
        cached = self.safe.get(advisory.advisory_id)
        if cached is None or cached[0] != len(released):
            cached = (len(released), frozenset(v for v in released
                                               if not rules.inside(v, advisory.ranges)))
            self.safe[advisory.advisory_id] = cached
        return cached[1]
