"""The fleet as the service knows it: what is released, advised, run and exposed."""
from bisect import bisect_left, bisect_right, insort
from dataclasses import dataclass, field

from . import graph, rules
from .errors import conflict, invalid, not_found

ROLES = ("feed", "scanner", "ops")


@dataclass
class Scan:
    """What a scan reported on a day, and which top-level packages reach each package of it.
    `seq` numbers the requests the service has accepted; a late scan has a lower day than
    scans accepted before it."""
    day: int
    packages: dict                                     # (ecosystem, name) -> (key, text)
    seq: int = 0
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
    scans: list = field(default_factory=list)         # Scan, by day and then by order accepted
    settings: list = field(default_factory=list)      # (day, criticality, windows), oldest first
    ran: set = field(default_factory=set)             # every package any scan reported

    def frozen(self, day: int) -> bool:
        """Whether a freeze covers `day`."""
        return any(first <= day <= last for first, last in self.freezes)

    def scan_at(self, day: int, cutoff: int = None):
        """The latest scan made on a day up to `day` (and, when `cutoff` is given, accepted
        before request number `cutoff`), or None."""
        spot = bisect_right(self.scans, day, key=lambda scan: scan.day)
        while spot:
            scan = self.scans[spot - 1]
            if cutoff is None or scan.seq < cutoff:
                return scan
            spot -= 1
        return None

    def settings_at(self, day: int) -> tuple:
        """The (day, criticality, windows) in force at the end of `day`."""
        return self.settings[bisect_right(self.settings, day, key=lambda one: one[0]) - 1]


@dataclass
class Revision:
    """The ranges and severity an advisory had from the moment (day, seq) on."""
    day: int
    seq: int
    ranges: list
    severity: int


@dataclass
class Advisory:  # pylint: disable=too-many-instance-attributes
    """A published advisory, with its ranges and severity as they stand now."""
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list                                       # parsed (introduced, fixed) key pairs
    raw_ranges: list
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int = None
    seq: int = 0                                       # the request that published it
    exploited_seq: int = None                          # the request that flagged it
    amended_day: int = None
    withdrawn_day: int = None
    withdrawn_seq: int = None
    rev: int = 0                                       # rises with every amendment
    revisions: list = field(default_factory=list)      # Revision, publication first

    @property
    def pkg(self) -> tuple:
        """The package, in its ecosystem."""
        return self.ecosystem, self.package

    def severity_at(self, day: int, cutoff: int = None) -> int:
        """The severity at the end of `day` (counting requests accepted before request number
        `cutoff`, when that is given)."""
        for revision in reversed(self.revisions):
            if revision.day <= day and (cutoff is None or revision.seq < cutoff):
                return revision.severity
        return self.revisions[0].severity

    def exploited_on(self, day: int, cutoff: int = None):
        """The day exploitation began if it is known by the end of `day` (and by `cutoff`),
        else None."""
        if self.exploited_day is None or self.exploited_day > day or (
                cutoff is not None and self.exploited_seq >= cutoff):
            return None
        return self.exploited_day


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything that a reset replaces."""

    def __init__(self):
        self.day = 0
        self.seq = 0               # the requests accepted so far
        self.stamp = (0, 0)        # the moment (day, request number) of the request being run
        self.marks = ([], [], [])  # (low, high, request number): the first request accepted with
        #                            a day above each `known` from low to high - 1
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
        self.exposed = {}          # deployment id -> {advisory id: opened day}, those open now
        self.exposed_ids = {}      # deployment id -> sorted advisory ids
        self.instances = {}        # deployment id -> [advisory id, opened, closed or None]
        self.live = {}             # deployment id -> {advisory id: its open instance}
        self.acceptances = {}      # (deployment id, advisory id) -> [(from, until, request)]
        self.then = {}             # (cutoff, deployment id, day) -> instances open at the end of day
        self.known = {}            # (cutoff, deployment id) -> instances as known then
        self.summed_then = {}      # (cutoff, day) -> summary of an earlier day
        self.floor = 0             # the earliest day a scan or `known` may name
        self.as_of_floor = 0       # the earliest day `as_of` may name
        self.plans = {}
        self.answers = {}          # (caller, idempotency key) -> (path, body text, status, body)
        self.safe = {}             # advisory id -> (release count, amendments, versions outside)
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
            state.live[one["deployment_id"]] = {}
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

    # --- the order of requests -----------------------------------------------------

    def begin(self, day: int) -> None:
        """A request of `day` is about to run: it will be the next one accepted."""
        self.stamp = (day, self.seq + 1)

    def accepted(self, day: int) -> None:
        """The request that began has been accepted."""
        self.seq += 1
        if day > self.day:
            lows, highs, seqs = self.marks
            lows.append(self.day)
            highs.append(day)
            seqs.append(self.seq)
            self.day = day
        self.version += 1

    def cutoff_of(self, known: int):
        """The number of the first request accepted with a day above `known`, or None when
        there is none, so that everything accepted counts."""
        lows, highs, seqs = self.marks
        spot = bisect_right(lows, known) - 1
        return seqs[spot] if spot >= 0 and known < highs[spot] else None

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
        advisory.seq = self.stamp[1]
        advisory.revisions = [Revision(advisory.published_day, advisory.seq, advisory.ranges,
                                       advisory.severity)]
        self.advisories[advisory.advisory_id] = advisory
        self.advised.setdefault(advisory.pkg, []).append(advisory)
        for deployment_id in self.running.get(advisory.pkg, ()):
            version = self.deployments[deployment_id].packages[advisory.pkg][0]
            if rules.inside(version, advisory.ranges):
                self.open(deployment_id, advisory, advisory.published_day)

    def flag(self, advisory: Advisory, since: int) -> Advisory:
        """Flag an advisory exploited since `since`. The days before today change."""
        if advisory.withdrawn_day is not None:
            raise conflict("withdrawn", "that advisory is withdrawn")
        if advisory.exploited_day is not None:
            raise conflict("already_exploited", "that advisory is already flagged")
        if since < advisory.published_day:
            raise conflict("before_publication", "the advisory was published after that day")
        advisory.exploited_day, advisory.exploited_seq = since, self.stamp[1]
        self.forget_past()
        return advisory

    def amend(self, advisory: Advisory, ranges, raw_ranges, severity) -> Advisory:
        """Give an advisory new ranges and severity (`None` keeps the old), from now on."""
        if advisory.withdrawn_day is not None:
            raise conflict("withdrawn", "that advisory is withdrawn")
        day, seq = self.stamp
        if ranges is not None:
            advisory.ranges, advisory.raw_ranges = ranges, raw_ranges
        if severity is not None:
            advisory.severity = severity
        advisory.revisions.append(Revision(day, seq, advisory.ranges, advisory.severity))
        advisory.amended_day = day
        advisory.rev += 1
        for deployment_id in sorted(self.running.get(advisory.pkg, ())):
            version = self.deployments[deployment_id].packages[advisory.pkg][0]
            covered = rules.inside(version, advisory.ranges)
            if covered and advisory.advisory_id not in self.exposed[deployment_id]:
                self.open(deployment_id, advisory, day)
            elif not covered and advisory.advisory_id in self.exposed[deployment_id]:
                self.close(deployment_id, advisory.advisory_id, day)
        return advisory

    def withdraw(self, advisory: Advisory) -> Advisory:
        """Withdraw an advisory: from now on it exposes nothing."""
        if advisory.withdrawn_day is not None:
            raise conflict("withdrawn", "that advisory is withdrawn")
        advisory.withdrawn_day, advisory.withdrawn_seq = self.stamp
        for deployment_id in sorted(self.running.get(advisory.pkg, ())):
            if advisory.advisory_id in self.exposed[deployment_id]:
                self.close(deployment_id, advisory.advisory_id, advisory.withdrawn_day)
        return advisory

    def accept(self, deployment: Deployment, advisory_id: str, until: int) -> tuple:
        """The deployment accepts the risk of its exposure to an advisory from now on until a
        day; (from, until)."""
        if advisory_id not in self.exposed[deployment.deployment_id]:
            raise conflict("not_exposed", "the deployment has no open exposure to that advisory")
        day, seq = self.stamp
        self.acceptances.setdefault((deployment.deployment_id, advisory_id), []).append(
            (day, until, seq))
        return day, until

    # --- scans ---------------------------------------------------------------------

    def scan(self, deployment: Deployment, packages: dict, day: int) -> None:
        """Record a scan. What the deployment runs is what its latest scan reports; a late
        scan changes the days it covers, so the exposures are worked out again."""
        scan = Scan(day, packages, self.stamp[1])
        deployment.scans.insert(bisect_right(deployment.scans, day, key=lambda one: one.day),
                                scan)
        deployment.ran.update(packages)
        deployment.last_scan_day = deployment.scans[-1].day
        if deployment.scans[-1] is scan:
            for package in deployment.packages.keys() - packages.keys():
                self.running[package].discard(deployment.deployment_id)
            for package in packages.keys() - deployment.packages.keys():
                self.running.setdefault(package, set()).add(deployment.deployment_id)
            deployment.packages = packages
        if day < self.day:
            self.forget_past()
            self.refresh(deployment)
            return
        held = {advisory.advisory_id: advisory for pkg, (key, _) in packages.items()
                for advisory in self.advised.get(pkg, ())
                if advisory.withdrawn_day is None and rules.inside(key, advisory.ranges)}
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
        """Open an exposure."""
        self.exposed[deployment_id][advisory.advisory_id] = day
        insort(self.exposed_ids[deployment_id], advisory.advisory_id)
        instance = [advisory.advisory_id, day, None]
        self.instances[deployment_id].append(instance)
        self.live[deployment_id][advisory.advisory_id] = instance

    def close(self, deployment_id: str, advisory_id: str, day: int) -> None:
        """Close an exposure."""
        del self.exposed[deployment_id][advisory_id]
        ids = self.exposed_ids[deployment_id]
        del ids[bisect_left(ids, advisory_id)]
        self.live[deployment_id].pop(advisory_id)[2] = day

    def forget_past(self) -> None:
        """What is known of earlier days has changed."""
        self.then.clear()
        self.summed_then.clear()

    # --- exposures by moment -------------------------------------------------------

    def history(self, deployment: Deployment, cutoff: int = None) -> list:
        """Every exposure of a deployment as [advisory id, opened day, closed day or None],
        worked out moment by moment (scans and changes of advisories in order of day and then
        of acceptance), with the requests accepted before request number `cutoff` when that is
        given."""
        series = {}
        for scan in deployment.scans:
            if cutoff is None or scan.seq < cutoff:
                for pkg in deployment.ran:
                    key = scan.packages.get(pkg, (None,))[0]
                    seen = series.setdefault(pkg, [])
                    if not seen or seen[-1][2] != key:
                        seen.append((scan.day, scan.seq, key, True))
        found = []
        for pkg, moments in series.items():
            for advisory in self.advised.get(pkg, ()):
                found.extend(self.exposures_to(deployment, advisory, moments, cutoff))
        return found

    @staticmethod
    def exposures_to(deployment, advisory: Advisory, moments: list, cutoff) -> list:
        """The exposures of `deployment` to `advisory`, given the moments its version of the
        package changed."""
        moves = list(moments)
        moves.extend((revision.day, revision.seq, revision.ranges, False)
                     for revision in advisory.revisions
                     if cutoff is None or revision.seq < cutoff)
        if advisory.withdrawn_seq is not None and (cutoff is None or
                                                   advisory.withdrawn_seq < cutoff):
            moves.append((advisory.withdrawn_day, advisory.withdrawn_seq, None, False))
        moves.sort(key=lambda move: move[:2])
        found, version, ranges, open_one = [], None, None, None
        for day, _, value, is_scan in moves:
            if is_scan:
                version = value
            else:
                ranges = value
            covered = version is not None and ranges is not None and \
                rules.inside(version, ranges)
            if covered and open_one is None:
                open_one = [advisory.advisory_id, day, None]
                found.append(open_one)
            elif not covered and open_one is not None:
                open_one[2], open_one = day, None
        return found

    def refresh(self, deployment: Deployment) -> None:
        """Work a deployment's exposures out again from its scans."""
        deployment_id = deployment.deployment_id
        found = self.history(deployment)
        self.instances[deployment_id] = found
        self.live[deployment_id] = {one[0]: one for one in found if one[2] is None}
        self.exposed[deployment_id] = {one[0]: one[1] for one in found if one[2] is None}
        self.exposed_ids[deployment_id] = sorted(self.exposed[deployment_id])

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int, cutoff: int = None):
        """The highest `until` of the acceptances in force on `day`, or None."""
        found = None
        for first, until, seq in self.acceptances.get((deployment_id, advisory_id), ()):
            if first <= day <= until and (cutoff is None or seq < cutoff) and \
                    (found is None or until > found):
                found = until
        return found

    # --- reading -------------------------------------------------------------------

    def deployment(self, deployment_id: str, team_id: str = None) -> Deployment:
        """A deployment, which is unknown to a team that does not own it."""
        found = self.deployments.get(deployment_id)
        if found is None or (team_id is not None and found.team_id != team_id):
            raise not_found("no such deployment")
        return found

    def check_as_of(self, as_of) -> None:
        """An `as_of` that is not a day from the floor to the highest accepted day is refused."""
        if as_of is not None and not self.as_of_floor <= as_of <= self.day:
            raise invalid("as_of is a day from the first the service can show to the highest "
                          "accepted day")

    def view(self, as_of, known) -> tuple:
        """The (day, cutoff) a read shows: the day (the highest accepted by default) and the
        number of the first request not counted, or None when all are."""
        if known is not None and (as_of is None or not as_of <= known <= self.day
                                  or known < self.floor):
            raise invalid("known is a day from as_of to the highest accepted day, with as_of")
        day = self.day if as_of is None else as_of
        return day, (None if known is None else self.cutoff_of(known))

    def open_then(self, deployment_id: str, day: int, cutoff: int = None) -> list:
        """The (advisory id, opened day) of the exposures a deployment had open at the end of
        `day`, an earlier day than the highest accepted, by advisory id; as known before request
        number `cutoff`, when that is given."""
        found = self.then.get((cutoff, deployment_id, day))
        if found is None:
            if cutoff is None:
                instances = self.instances[deployment_id]
            else:
                instances = self.known.get((cutoff, deployment_id))
                if instances is None:
                    instances = self.history(self.deployments[deployment_id], cutoff)
                    if len(self.known) > 20000:
                        self.known.clear()
                    self.known[(cutoff, deployment_id)] = instances
            found = sorted((advisory_id, opened) for advisory_id, opened, closed in instances
                           if opened <= day and (closed is None or closed > day))
            if len(self.then) > 200000:
                self.then.clear()
            self.then[(cutoff, deployment_id, day)] = found
        return found

    def exposure_row(self, deployment_id: str, advisory_id: str, opened: int, day: int,
                     cutoff: int = None) -> dict:
        """An exposure, as the API shows it at the end of `day` for what the deployment's latest
        scan up to then reported."""
        advisory = self.advisories[advisory_id]
        scan = self.deployments[deployment_id].scan_at(day, cutoff)
        due = rules.fix_by(opened, advisory.severity_at(day, cutoff))
        until = self.accepted_until(deployment_id, advisory_id, day, cutoff)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": scan.packages[advisory.pkg][1],
                "via": scan.via(self.requires)[advisory.pkg],
                "opened_day": opened, "fix_by": due,
                "exploited": advisory.exploited_on(day, cutoff) is not None,
                "overdue": day > due and until is None, "accepted_until": until}

    def open_at(self, deployment_id: str, day: int, cutoff: int) -> list:
        """The (advisory id, opened day) of the open exposures of a deployment at the end of
        `day`, by advisory id."""
        if cutoff is None and day >= self.day:
            opened = self.exposed[deployment_id]
            return [(advisory_id, opened[advisory_id])
                    for advisory_id in self.exposed_ids[deployment_id]]
        return self.open_then(deployment_id, day, cutoff)

    def page(self, deployment_ids: list, after: tuple, limit: int, ecosystem: str = None,
             when: tuple = None) -> tuple:
        """Up to `limit` open exposures of `deployment_ids` (in order), of packages in
        `ecosystem` when it is given, that sort after `after`, and whether more follow; as they
        stood at `when` = (day, cutoff), by default now."""
        day, cutoff = (self.day, None) if when is None else when
        rows = []
        for deployment_id in deployment_ids:
            if after is not None and deployment_id < after[0]:
                continue
            found = self.open_at(deployment_id, day, cutoff)
            if after is not None and deployment_id == after[0]:
                found = found[bisect_right(found, (after[1], float("inf"))):]
            for advisory_id, opened in found:
                if ecosystem is None or self.advisories[advisory_id].ecosystem == ecosystem:
                    rows.append(self.exposure_row(deployment_id, advisory_id, opened, day,
                                                  cutoff))
                    if len(rows) > limit:
                        return rows[:limit], True
        return rows, False

    def summary(self, when: tuple = None) -> dict:
        """The fleet at `when` = (day, cutoff), by default now."""
        if when is None or when == (self.day, None):
            if self.summed is None or self.summed[0] != self.version:
                self.summed = (self.version, self.count(self.day, None))
            return self.summed[1]
        if when not in self.summed_then:
            self.summed_then[when] = self.count(*when)
        return self.summed_then[when]

    def count(self, day: int, cutoff: int) -> dict:
        """Count and weigh the exposures open at the end of `day`."""
        counts = {"open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        now = cutoff is None and day >= self.day
        for deployment_id, deployment in self.deployments.items():
            criticality = deployment.criticality if now else deployment.settings_at(day)[1]
            for advisory_id, opened in self.open_at(deployment_id, day, cutoff):
                advisory = self.advisories[advisory_id]
                severity = advisory.severity_at(day, cutoff)
                due = rules.fix_by(opened, severity)
                exploited = advisory.exploited_on(day, cutoff)
                counts["open_exposures"] += 1
                counts["exploited_open"] += exploited is not None
                if self.accepted_until(deployment_id, advisory_id, day, cutoff) is None:
                    counts["overdue"] += day > due
                    counts["risk"] += rules.weight(criticality, severity, exploited, due, day)
        return {"day": day, **counts}

    def safe_set(self, advisory: Advisory) -> frozenset:
        """Released versions of the advisory's package that lie outside all of its ranges."""
        released = self.releases.get(advisory.pkg, [])
        cached = self.safe.get(advisory.advisory_id)
        if cached is None or cached[0] != len(released) or cached[1] != advisory.rev:
            cached = (len(released), advisory.rev, frozenset(
                v for v in released if not rules.inside(v, advisory.ranges)))
            self.safe[advisory.advisory_id] = cached
        return cached[2]
