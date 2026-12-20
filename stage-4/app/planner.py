"""The day's plan: which upgrades to make with the slots there are (spec section 10 and, for
stages 2 and 3, "Plans").

An upgrade of a plain package takes a slot. The upgrades of one package of another ecosystem
to one version take one slot together, so the plan looks for versions that many deployments
can move to at once. Upgrades of one deployment are carried out together, so every requirement
of an upgraded package and every requirement on one must hold afterwards (stage 3): moving one
package may take moving others with it.
"""
import heapq
from bisect import bisect_right
from itertools import count
from time import monotonic

from . import rules

PLAIN = "plain"
# Days added to the wait for the deployment's next window when valuing an exposure: slots are
# scarce, so an exposure left open today is likely to stay open past the next window too.
# Chosen by measuring world_2 seeds 1-5 (total loss -11% against 0, flat from 4 to 7).
HORIZON_PAD = 5
# A team that carried out none of its upgrades of a plan up to STALL_DAYS ago has its upgrades
# valued at 1/STALL_DISCOUNT of their weight avoided today (they are still planned when slots
# remain).
STALL_DAYS = 2
STALL_DISCOUNT = 10
# A request is to be answered in a second. Packages that must move with an upgrade are found by
# following the requirements, which takes no clock and no depth cap (a requirement with one way
# to be kept forces that move); only a real choice between ways is searched, for at most
# SEARCH_STEPS choices per upgrade. The clock cuts only what is optional, measured from the start
# of the plan: the ordering of upgrades by value (after ORDER_SECONDS the plan only completes: it
# adds what can still be added) and the search for better moves in that ordering (after
# LAST_SECONDS). The completion pass, which decides whether a slot stays unused (rule 4), is cut
# by a count of searched branches, COMPLETE_CALLS, so it ends the same way on every machine; only
# HARD_SECONDS, far above what the count takes, guards a request that must be answered in a second.
SEARCH_STEPS = 200
DESCENT_STEPS = 4000       # choices tried once a search of few choices at a time has run out
ORDER_SECONDS = 0.3
LAST_SECONDS = 0.6
COMPLETE_CALLS = 3000
HARD_SECONDS = 0.8


def avoided(deployment, advisory, due: int, day: int, days: int) -> int:
    """The weight an exposure would add over the `days` days from `day` on if it stayed open:
    each day weighs as in rules.weight, and the days after `due` weigh the overdue factor more."""
    late = max(0, min(days, day + days - 1 - due))
    return (deployment.criticality * advisory.severity *
            (rules.EXPLOITED_FACTOR if advisory.exploited_day is not None else 1) *
            (days - late + rules.OVERDUE_FACTOR * late))


def worth(state, deployment, pkg: tuple, rows: list, day: int, days: int,
          kept_ids: tuple = ()) -> list:
    """The releases of `pkg` that close at least one of the exposures in `rows` ((advisory,
    fix-by day, first day that weighs) triples) of a deployment, as (version key, value), oldest
    first. The value is the weight avoided by the exposures the release closes, net of the
    exposures it would open; the exposures of `kept_ids` (advisory ids) are held too, but
    accepted for the whole span, so closing them gains nothing. Yanked releases are left out. It is the same for every deployment that holds
    the same exposures of a package, whatever version it runs."""
    held = {advisory.advisory_id for advisory, _, _ in rows}.union(kept_ids)
    gains = [(state.safe_set(advisory),
              avoided(deployment, advisory, due, start, day + days - start))
             for advisory, due, start in rows]
    costs = [(state.safe_set(advisory),
              avoided(deployment, advisory, rules.fix_by(day, advisory.severity), day, days))
             for advisory in state.advised[pkg]
             if advisory.advisory_id not in held and advisory.withdrawn_day is None]
    opened = sum(cost for _, cost in costs)
    yanked = state.yanked
    found = []
    for key in state.releases[pkg]:
        if yanked and (*pkg, key) in yanked:
            continue
        closes, closed = False, 0
        for safe, value in gains:
            if key in safe:
                closes, closed = True, closed + value
        if closes:
            kept = 0
            for safe, cost in costs:
                if key in safe:
                    kept += cost
            found.append((key, closed - (opened - kept)))
    return found


def options(deployment, pkg: tuple, table: list) -> list:
    """The releases in `table` (see `worth`) that the deployment could move to, as (value,
    version key), the best last; of equals the newest is last, as it is the likeliest to stay
    outside future ranges."""
    low = deployment.packages[pkg][0]
    return sorted((value, key) for key, value in table if key > low)


def wait_after(deployment, day: int) -> int:
    """The days from `day` to the next day the deployment can be upgraded on."""
    gap = 1
    while (day + gap) % 7 not in deployment.windows or deployment.frozen(day + gap):
        gap += 1
        if gap > 400:
            return 7
    return gap


def stalled_teams(state, day: int) -> set:
    """The teams that carried out none of two or more upgrades of the latest plan within the
    last two days (a team may fail its upgrades for several days, spec "Upgrades that fail"):
    their upgrades are likelier to fail again, so the plan values them less."""
    earlier = [past for past in state.plans if day - STALL_DAYS <= past < day]
    if not earlier:
        return set()
    planned, carried = {}, {}
    for one in state.plans[max(earlier)]["upgrades"]:
        deployment = state.deployments[one["deployment_id"]]
        pkg = (one.get("ecosystem", PLAIN), one["package"])   # a stage-1 plan names no ecosystem
        wanted = next((key for key, text in state.texts.get(pkg, {}).items()
                       if text == one["version"]), None)
        running = deployment.packages.get(pkg)
        planned[deployment.team_id] = planned.get(deployment.team_id, 0) + 1
        if running is not None and wanted is not None and running[0] >= wanted:
            carried[deployment.team_id] = carried.get(deployment.team_id, 0) + 1
    return {team for team, count_ in planned.items() if count_ >= 2 and team not in carried}


def holds(key, bounds: tuple) -> bool:
    """Whether the version key lies in the range (introduced, fixed); an end may be open."""
    low, high = bounds
    return (low is None or key >= low) and (high is None or key < high)


class Fleet:
    """What one deployment runs and requires, and what the plan has moved of it so far, for
    checking that more upgrades are allowed with those."""

    def __init__(self, state, deployment, needs=None):
        self.state = state
        self.keys = {pkg: version[0] for pkg, version in deployment.packages.items()}
        self.have = frozenset(self.keys)
        self.needs = {} if needs is None else needs   # (package, key) -> packages it requires, shared
        self.holders = {}              # package -> [(package that requires it, range)] as run
        for pkg, key in self.keys.items():
            for need, rng in state.requires.get((pkg, key), ()):
                self.holders.setdefault(need, []).append((pkg, rng))
        self.moved = {}                # package -> [(moved package that requires it, range)]
        self.moves = {}                # package -> version key it moves to

    def take(self, found: dict) -> None:
        """The plan moves these packages."""
        requires = self.state.requires
        for pkg, key in found.items():
            self.moves[pkg] = key
            for need, rng in requires.get((pkg, key), ()):
                self.moved.setdefault(need, []).append((pkg, rng))

    def broken(self, extra: dict) -> list:
        """The requirements that do not hold once `extra` (package -> version key) is carried out
        with what the plan moves, among those of a package in `extra` and those on one:
        (package, needed, range)."""
        keys, moves, requires = self.keys, self.moves, self.state.requires
        found = []
        for pkg, key in extra.items():
            for need, rng in requires.get((pkg, key), ()):
                have = extra[need] if need in extra else moves[need] if need in moves \
                    else keys.get(need)
                if have is None or not holds(have, rng):
                    found.append((pkg, need, rng))
        for pkg, key in extra.items():
            for holder, rng in self.holders.get(pkg, ()):
                if holder not in extra and holder not in moves and not holds(key, rng):
                    found.append((holder, pkg, rng))
            for holder, rng in self.moved.get(pkg, ()):
                if not holds(key, rng):
                    found.append((holder, pkg, rng))
        return found

    def lacks(self, pkg: tuple, key) -> bool:
        """Whether a release of `pkg` requires a package the deployment does not run: it can never
        be moved to, as plans only upgrade what is run."""
        wanted = self.needs.get((pkg, key))
        if wanted is None:
            wanted = self.needs[(pkg, key)] = frozenset(
                need for need, _ in self.state.requires.get((pkg, key), ()))
        return not wanted <= self.have

    def newer(self, pkg: tuple) -> list:
        """The releases of a package that is run, newer than the version run, not yanked."""
        released = self.state.releases[pkg]
        yanked = self.state.yanked
        return [key for key in released[bisect_right(released, self.keys[pkg]):]
                if not yanked or (*pkg, key) not in yanked]

    def repairs(self, extra: dict, bad: tuple) -> list:
        """The moves that could make a broken requirement hold: the needed package to a newer
        version inside the range, or the package that requires it to a newer release that needs
        nothing of it or something its new version meets; those that need nothing first."""
        holder, need, rng = bad
        found = []
        if need in self.keys and need not in extra and need not in self.moves:
            found.extend((need, key) for key in self.newer(need)
                         if holds(key, rng) and not self.lacks(need, key))
        if holder not in extra and holder not in self.moves:
            requires = self.state.requires
            final = extra[need] if need in extra else self.moves.get(need, self.keys.get(need))
            settled, later = [], []
            for key in self.newer(holder):
                if self.lacks(holder, key):
                    continue                   # it requires a package that is not run
                asked = [wanted for other, wanted in requires.get((holder, key), ()) if other == need]
                if not asked:
                    settled.append((holder, key))
                elif final is not None and holds(final, asked[0]):
                    later.append((holder, key))
            found.extend(settled)
            found.extend(later)
        return found


class Search:
    """The packages to move with one upgrade so that rule 3 allows it."""

    def __init__(self, planner, fleet, forced: bool = False):
        self.planner, self.fleet = planner, fleet
        self.forced = forced           # only the moves the requirements force, and no clock
        self.steps = SEARCH_STEPS
        self.cut = False               # a branch was cut for its number of choices
        self.dear = False              # a branch was cut for what it would cost
        self.spent = False             # the search ran out of steps or time
        self.timed = False             # ... of time (or of the plan's branches), not of steps

    def find(self, pkg: tuple, key):
        """The moves to add to the plan with `pkg` -> `key`, or None: first with the moves the
        requirements force, then allowing one more choice between ways at a time."""
        choices = 0
        while True:
            self.cut = False
            found = self.grow({pkg: key}, choices)
            if found is not None or self.forced:
                return found
            if self.spent:
                return None if self.timed else self.descend({pkg: key})
            if not self.cut:
                return None
            choices += 1

    def descend(self, extra: dict):
        """When trying more choices at a time ran out of steps: the moves that make `extra` allowed
        choosing as many ways as it takes, trying the ways of one choice in turn."""
        self.steps, self.spent, self.cut = DESCENT_STEPS, False, False
        return self.grow(extra, None)

    def grow(self, extra: dict, choices: int):
        """`extra`, grown by the forced moves and by at most `choices` moves chosen between
        several ways, until rule 3 allows it, or None."""
        extra = dict(extra)
        while True:
            bad = self.fleet.broken(extra)
            if not bad:
                return extra
            if not self.forced and self.planner.out_of_time():
                self.spent = self.timed = True
                return None
            ways = None
            for one in bad:
                repairs = self.fleet.repairs(extra, one)
                if not repairs:
                    return None
                if ways is None or len(repairs) < len(ways):
                    ways = repairs
                    if len(ways) == 1:
                        break
            if len(ways) > 1:
                break
            extra[ways[0][0]] = ways[0][1]
            if not self.planner.fits(extra):
                self.dear = True
                return None
        if choices == 0:
            self.cut = True
            return None
        self.steps -= 1
        if self.steps < 0:
            self.spent = True
            return None
        for pkg, key in ways:
            grown = {**extra, pkg: key}
            if not self.planner.fits(grown):
                self.dear = True
                continue
            found = self.grow(grown, None if choices is None else choices - 1)
            if found is not None or self.spent:
                return found
        return None


class Unit:  # pylint: disable=too-few-public-methods
    """A package of a deployment that may be upgraded, with the releases it may move to."""

    def __init__(self, deployment_id: str, pkg: tuple, found: list):
        self.deployment_id, self.pkg, self.found = deployment_id, pkg, found
        self.done = False
        self.seen = None               # (deployment version, groups version) of the last failure
        self.seen_forced = None        # the same for a failure when only forced moves were tried
        self.dear = False              # whether that failure was for what the move would cost


class Planner:  # pylint: disable=too-many-instance-attributes
    """Builds one day's plan."""

    def __init__(self, state, day: int, slots: int):
        self.state, self.day, self.slots = state, day, slots
        self.began = monotonic()
        self.groups = {}               # (package, key) of a shared slot -> upgrades in it
        self.plain = 0                 # slots taken by upgrades of plain packages
        self.version = {}              # deployment id -> number of upgrades it has in the plan
        self.fleets = {}
        self.needs = {}                # shared by the fleets: what each release requires
        self.refused = {}              # (deployment id, package, key) -> deployment version
        self.dear = False              # whether the last upgrade tried was refused for its cost
        self.forced = False            # whether upgrades are tried with the forced moves only
        self.calls = None              # branches the completion pass may still search; None: clock
        self.units = self.build_units()

    @property
    def taken(self) -> int:
        """The slots the plan takes so far."""
        return self.plain + len(self.groups)

    def ordering(self) -> bool:
        """Whether the plan may still take upgrades in order of their value."""
        return monotonic() < self.began + ORDER_SECONDS

    def last(self) -> bool:
        """Whether the plan has run for as long as it may."""
        return monotonic() > self.began + LAST_SECONDS

    def out_of_time(self) -> bool:
        """Whether a search must stop: the clock in the ordering, the branch count in the
        completion pass."""
        if self.calls is None:
            return self.last()
        self.calls -= 1
        return self.exhausted()

    def exhausted(self) -> bool:
        """Whether the completion pass has used its branches (or, far later, the hard limit)."""
        return not self.forced and self.calls is not None and (
            self.calls < 0 or monotonic() > self.began + HARD_SECONDS)

    def build_units(self) -> list:
        """Every (deployment, package) that today's plan may upgrade, the most valuable first."""
        units, tables, seen = [], {}, {}
        state, day = self.state, self.day
        stalled = stalled_teams(state, day)
        for deployment_id in state.order:
            deployment = state.deployments[deployment_id]
            if day % 7 not in deployment.windows or deployment.frozen(day):
                continue
            wait = wait_after(deployment, day) + HORIZON_PAD
            by_package, accepted = {}, {}
            for advisory_id, opened in state.exposed[deployment_id].items():
                advisory = state.advisories[advisory_id]
                until = state.accepted_until(deployment_id, advisory_id, day)
                if until is not None and until + 1 >= day + wait:
                    accepted.setdefault(advisory.pkg, []).append(advisory_id)
                else:
                    due = rules.fix_by(opened, advisory.severity)
                    start = day if until is None else until + 1
                    by_package.setdefault(advisory.pkg, []).append((advisory, due, start))
            for pkg, rows in by_package.items():
                # deployments in the same case share the answer, and the list that holds it
                kept = tuple(sorted(accepted.get(pkg, ())))
                held = (pkg, deployment.criticality, wait,
                        tuple((advisory.advisory_id, due, start) for advisory, due, start in rows),
                        kept)
                case = (held, deployment.packages[pkg][0])
                if case not in seen:
                    if held not in tables:
                        tables[held] = worth(state, deployment, pkg, rows, day, wait, kept)
                    seen[case] = options(deployment, pkg, tables[held])
                found = seen[case]
                if found and deployment.team_id in stalled:
                    found = seen.setdefault((case, "stalled"), sorted(
                        (value // STALL_DISCOUNT or 1 if value > 0 else value, key)
                        for value, key in found))
                if found:
                    units.append(Unit(deployment_id, pkg, found))
        units.sort(key=lambda unit: (-unit.found[-1][0], unit.deployment_id, unit.pkg))
        return units

    def fleet(self, deployment_id: str) -> Fleet:
        """What a deployment runs and requires."""
        if deployment_id not in self.fleets:
            self.fleets[deployment_id] = Fleet(self.state, self.state.deployments[deployment_id],
                                               self.needs)
        return self.fleets[deployment_id]

    def fits(self, extra: dict) -> bool:
        """Whether `extra` moves still fit in the slots the plan has left."""
        added, fresh = 0, set()
        for pkg, key in extra.items():
            if pkg[0] == PLAIN:
                added += 1
            elif (pkg, key) not in self.groups and (pkg, key) not in fresh:
                fresh.add((pkg, key))
                added += 1
        return self.taken + added <= self.slots

    def costs_nothing(self, extra: dict) -> bool:
        """Whether `extra` moves take no slot: each joins one the plan has taken."""
        return all(pkg[0] != PLAIN and (pkg, key) in self.groups for pkg, key in extra.items())

    def run(self) -> None:
        """The upgrades worth the most first, then more until nothing can be added: a slot is
        left unused only when no set of upgrades of one deployment that rule 3 allows would
        close an exposure (the clock cuts only the first part)."""
        self.pick_by_value()
        self.complete(True)
        self.complete(False)

    def complete(self, forced: bool) -> None:
        """Add upgrades while slots remain and some can be added. With `forced` only upgrades
        whose requirements force every other move are tried, which takes little work, so the
        clock does not cut it: a slot is left unused only when closing an exposure takes a
        choice between ways, which the pass that follows searches within COMPLETE_CALLS branches."""
        self.forced = forced
        self.calls = None if forced else COMPLETE_CALLS
        progress = True
        while progress and not self.exhausted():
            progress = False
            for unit in self.units:
                if self.exhausted():
                    break
                if not unit.done and self.retry(unit) and self.attempt(unit):
                    progress = True
        self.forced, self.calls = False, None

    def pick_by_value(self) -> None:
        """Take the upgrades in order of the weight they avoid. A version of a package outside
        plain shares its slot among the deployments that move to it, so those count together."""
        queue, order, groups, cases = [], count(), {}, {}
        for unit in self.units:
            if unit.pkg[0] == PLAIN:
                if unit.found[-1][0] > 0:
                    heapq.heappush(queue, (-unit.found[-1][0], next(order), unit, None))
            else:
                cases.setdefault(id(unit.found), (unit.pkg, unit.found, []))[2].append(unit)
        for pkg, found, units in cases.values():
            for value, key in found:
                groups.setdefault((pkg, key), []).append((value, units))
        for group, members in groups.items():
            total = sum(value * len(units) for value, units in members if value > 0)
            if total > 0:
                heapq.heappush(queue, (-total, next(order), group, members))
        while queue and self.taken < self.slots and self.ordering():
            _, _, what, members = heapq.heappop(queue)
            if members is None:
                if not what.done:
                    self.attempt(what)
                continue
            live = [(value, unit) for value, units in members if value > 0
                    for unit in units if not unit.done]
            total = sum(value for value, _ in live)
            if total <= 0:
                continue
            if queue and -queue[0][0] > total:
                heapq.heappush(queue, (-total, next(order), what, [(value, [unit]) for value, unit in live]))
                continue
            for value, unit in sorted(live, key=lambda one: -one[0]):
                if not unit.done:
                    self.move(unit, what[1], value)

    def retry(self, unit: Unit) -> bool:
        """Whether something has changed since `unit` last failed to be added."""
        seen = unit.seen_forced if self.forced else unit.seen
        if seen is None:
            return True
        deployment_version, groups_version = seen
        return deployment_version != self.version.get(unit.deployment_id, 0) or (
            unit.dear and groups_version != len(self.groups))

    def attempt(self, unit: Unit) -> bool:
        """Add the upgrade of `unit`, with whatever moves with it, that is worth the most and
        allowed, if there is one; one that joins a slot the plan has taken comes before one
        that takes another."""
        deployment_id = unit.deployment_id
        self.dear = False
        targets = list(reversed(unit.found))
        fleet = self.fleet(deployment_id)
        if unit.pkg not in fleet.moves:        # a release that needs what is not run is refused by `move`
            targets = [one for one in targets if not fleet.lacks(unit.pkg, one[1])]
        free = [one for one in targets if one[0] >= 0 and (unit.pkg, one[1]) in self.groups]
        if self.taken >= self.slots:
            targets = free
        else:
            targets = free + [one for one in targets if one not in free]
        for value, key in targets:
            if self.move(unit, key, value):
                return True
        seen = (self.version.get(deployment_id, 0), len(self.groups))
        if self.forced:
            unit.seen_forced = seen
        else:
            unit.seen = seen
        unit.dear = self.dear or self.taken >= self.slots
        return False

    def move(self, unit: Unit, key, value: int) -> bool:
        """Add the upgrade of `unit` to `key`, with whatever moves with it, if it is allowed
        and worth a slot (or takes none)."""
        deployment_id = unit.deployment_id
        fleet = self.fleet(deployment_id)
        if unit.pkg in fleet.moves:
            unit.done = True
            return False
        full = self.taken >= self.slots
        if full and value <= 0 or fleet.lacks(unit.pkg, key):
            return False
        if not self.fits({unit.pkg: key}):
            self.dear = True
            return False
        token = (deployment_id, unit.pkg, key)
        version = self.version.get(deployment_id, 0)
        if self.refused.get(token) == version:
            return False
        search = Search(self, fleet, self.forced)
        found = search.find(unit.pkg, key)
        self.dear = self.dear or search.dear
        if found is None or (full and not self.costs_nothing(found)):
            if not search.dear and not search.spent and found is None and not search.cut:
                self.refused[token] = version
            return False
        self.add(deployment_id, found)
        unit.done = True
        return True

    def add(self, deployment_id: str, found: dict) -> None:
        """Put moves into the plan."""
        self.fleet(deployment_id).take(found)
        self.version[deployment_id] = self.version.get(deployment_id, 0) + 1
        for pkg, key in found.items():
            if pkg[0] == PLAIN:
                self.plain += 1
            else:
                self.groups[(pkg, key)] = self.groups.get((pkg, key), 0) + 1

    def upgrades(self) -> list:
        """The plan's upgrades, in order of deployment and package, naming each release as it
        was released."""
        rows = [(deployment_id, pkg, key) for deployment_id, fleet in self.fleets.items()
                for pkg, key in fleet.moves.items()]
        rows.sort(key=lambda row: (row[0], row[1]))
        return [{"deployment_id": deployment_id, "ecosystem": pkg[0], "package": pkg[1],
                 "version": self.state.texts[pkg][key]} for deployment_id, pkg, key in rows]


def make_plan(state, day: int, slots: int) -> dict:
    """Fill the slots with the most valuable upgrades."""
    planner = Planner(state, day, slots)
    planner.run()
    return {"day": day, "slots": slots, "upgrades": planner.upgrades()}
