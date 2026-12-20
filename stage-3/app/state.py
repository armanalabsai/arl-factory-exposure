"""The fleet as the service knows it: what is released, advised, run and exposed."""
from bisect import bisect_left, bisect_right, insort
from dataclasses import dataclass, field

from . import rules
from .errors import conflict, not_found

ROLES = ("feed", "scanner", "ops")


@dataclass
class Deployment:
    """A deployment and what its latest scan reported."""
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)       # (ecosystem, name) -> (key, text)
    last_scan_day: int = None
    freezes: list = field(default_factory=list)       # (from, until) days

    def frozen(self, day: int) -> bool:
        """Whether a freeze covers `day`."""
        return any(first <= day <= last for first, last in self.freezes)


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
        self.texts = {}            # (ecosystem, name) -> {version key: text as released}
        self.yanked = set()        # (ecosystem, name, version key)
        self.advisories = {}
        self.advised = {}          # (ecosystem, name) -> advisories
        self.running = {}          # (ecosystem, name) -> ids of the deployments that run it
        self.exposed = {}          # deployment id -> {advisory id: (opened day, fix-by day)}
        self.exposed_ids = {}      # deployment id -> sorted advisory ids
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
            state.deployments[one["deployment_id"]] = Deployment(
                one["deployment_id"], one["team_id"], one["criticality"], list(one["windows"]))
            state.exposed[one["deployment_id"]] = {}
            state.exposed_ids[one["deployment_id"]] = []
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

    def release(self, pkg: tuple, key, text: str) -> None:
        """Record a release."""
        known = self.releases.setdefault(pkg, [])
        spot = bisect_left(known, key)
        if spot < len(known) and known[spot] == key:
            raise conflict("already_released", "that version is already released")
        known.insert(spot, key)
        self.texts.setdefault(pkg, {})[key] = text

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
        deployment.last_scan_day = day
        held = {advisory.advisory_id: advisory for pkg, (key, _) in packages.items()
                for advisory in self.advised.get(pkg, ())
                if rules.inside(key, advisory.ranges)}
        for advisory_id in list(self.exposed[deployment.deployment_id]):
            if advisory_id not in held:
                self.close(deployment.deployment_id, advisory_id)
        for advisory_id, advisory in held.items():
            if advisory_id not in self.exposed[deployment.deployment_id]:
                self.open(deployment.deployment_id, advisory, day)

    def open(self, deployment_id: str, advisory: Advisory, day: int) -> None:
        """Open an exposure; its fix-by day never changes."""
        self.exposed[deployment_id][advisory.advisory_id] = (
            day, rules.fix_by(day, advisory.severity))
        insort(self.exposed_ids[deployment_id], advisory.advisory_id)

    def close(self, deployment_id: str, advisory_id: str) -> None:
        """Close an exposure."""
        del self.exposed[deployment_id][advisory_id]
        ids = self.exposed_ids[deployment_id]
        del ids[bisect_left(ids, advisory_id)]

    # --- reading -------------------------------------------------------------------

    def deployment(self, deployment_id: str, team_id: str = None) -> Deployment:
        """A deployment, which is unknown to a team that does not own it."""
        found = self.deployments.get(deployment_id)
        if found is None or (team_id is not None and found.team_id != team_id):
            raise not_found("no such deployment")
        return found

    def exposure_row(self, deployment_id: str, advisory_id: str) -> dict:
        """An exposure as the API shows it."""
        advisory = self.advisories[advisory_id]
        opened, due = self.exposed[deployment_id][advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": self.deployments[deployment_id].packages[advisory.pkg][1],
                "opened_day": opened, "fix_by": due,
                "exploited": advisory.exploited_day is not None, "overdue": self.day > due}

    def page(self, deployment_ids: list, after: tuple, limit: int, ecosystem: str = None) -> tuple:
        """Up to `limit` open exposures of `deployment_ids` (in order), of packages in
        `ecosystem` when it is given, that sort after `after`, and whether more follow."""
        rows = []
        for deployment_id in deployment_ids:
            if after is not None and deployment_id < after[0]:
                continue
            ids = self.exposed_ids[deployment_id]
            start = bisect_right(ids, after[1]) if after is not None and \
                deployment_id == after[0] else 0
            for advisory_id in ids[start:]:
                if ecosystem is None or self.advisories[advisory_id].ecosystem == ecosystem:
                    rows.append(self.exposure_row(deployment_id, advisory_id))
                    if len(rows) > limit:
                        return rows[:limit], True
        return rows, False

    def summary(self) -> dict:
        """The fleet as of the highest accepted day."""
        if self.summed is None or self.summed[0] != self.version:
            self.summed = (self.version, self.count())
        return self.summed[1]

    def count(self) -> dict:
        """Count and weigh the open exposures."""
        counts = {"open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        for deployment_id, open_ones in self.exposed.items():
            criticality = self.deployments[deployment_id].criticality
            for advisory_id, (_, due) in open_ones.items():
                advisory = self.advisories[advisory_id]
                counts["open_exposures"] += 1
                counts["overdue"] += self.day > due
                counts["exploited_open"] += advisory.exploited_day is not None
                counts["risk"] += rules.weight(criticality, advisory.severity,
                                               advisory.exploited_day, due, self.day)
        return {"day": self.day, **counts}

    def safe_set(self, advisory: Advisory) -> frozenset:
        """Released versions of the advisory's package that lie outside all of its ranges."""
        released = self.releases.get(advisory.pkg, [])
        cached = self.safe.get(advisory.advisory_id)
        if cached is None or cached[0] != len(released):
            cached = (len(released), frozenset(v for v in released
                                               if not rules.inside(v, advisory.ranges)))
            self.safe[advisory.advisory_id] = cached
        return cached[1]
