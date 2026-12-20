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

from . import rules

PLAIN = "plain"
# Days added to the wait for the deployment's next window when valuing an exposure: slots are
# scarce, so an exposure left open today is likely to stay open past the next window too.
# Chosen by measuring world_2 seeds 1-5 (total loss -11% against 0, flat from 4 to 7).
HORIZON_PAD = 5
# The search for the packages to move with an upgrade stops after this many steps.
SEARCH_STEPS = 400
MOST_MOVES = 12


def avoided(deployment, advisory, due: int, day: int, days: int) -> int:
    """The weight an exposure would add over the `days` days from `day` on if it stayed open:
    each day weighs as in rules.weight, and the days after `due` weigh the overdue factor more."""
    late = max(0, min(days, day + days - 1 - due))
    return (deployment.criticality * advisory.severity *
            (rules.EXPLOITED_FACTOR if advisory.exploited_day is not None else 1) *
            (days - late + rules.OVERDUE_FACTOR * late))


def options(state, deployment, pkg: tuple, rows: list, day: int, days: int) -> list:
    """The releases of `pkg` that the deployment could move to and that close at least one of
    the exposures in `rows` ((advisory, fix-by day) pairs), as (value, version key), the best
    last. The value is the weight avoided by the exposures the release closes, net of the
    exposures it would open; of equals the newest is last, as it is the likeliest to stay
    outside future ranges. Yanked releases are left out."""
    released = state.releases[pkg]
    held = {advisory.advisory_id for advisory, _ in rows}
    gains = [(state.safe_set(advisory), avoided(deployment, advisory, due, day, days))
             for advisory, due in rows]
    costs = [(state.safe_set(advisory),
              avoided(deployment, advisory, rules.fix_by(day, advisory.severity), day, days))
             for advisory in state.advised[pkg] if advisory.advisory_id not in held]
    opened = sum(cost for _, cost in costs)
    yanked = state.yanked
    found = []
    for key in released[bisect_right(released, deployment.packages[pkg][0]):]:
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
            found.append((closed - (opened - kept), key))
    found.sort()
    return found


def wait_after(deployment, day: int) -> int:
    """The days from `day` to the next day the deployment can be upgraded on."""
    gap = 1
    while (day + gap) % 7 not in deployment.windows or deployment.frozen(day + gap):
        gap += 1
        if gap > 400:
            return 7
    return gap


class Fleet:
    """What one deployment runs and requires, for checking that a set of upgrades is allowed."""

    def __init__(self, state, deployment):
        self.state = state
        self.keys = {pkg: version[0] for pkg, version in deployment.packages.items()}
        self.holders = {}              # package -> [(package that requires it, range)]
        for pkg, key in self.keys.items():
            for need, rng in state.requires.get((pkg, key), ()):
                self.holders.setdefault(need, []).append((pkg, rng))

    def broken(self, moves: dict):
        """A requirement that does not hold once `moves` (package -> version key) are carried
        out, among those of a moved package and those on one: (package, needed, range)."""
        keys, requires = self.keys, self.state.requires
        for pkg, key in moves.items():
            for need, rng in requires.get((pkg, key), ()):
                have = moves.get(need, keys.get(need))
                if have is None or not rules.inside(have, (rng,)):
                    return pkg, need, rng
        for pkg, key in moves.items():
            for holder, rng in self.holders.get(pkg, ()):
                if holder not in moves and not rules.inside(key, (rng,)):
                    return holder, pkg, rng
        return None

    def newer(self, pkg: tuple) -> list:
        """The releases of a package that is run, newer than the version run, not yanked."""
        released = self.state.releases[pkg]
        yanked = self.state.yanked
        return [key for key in released[bisect_right(released, self.keys[pkg]):]
                if not yanked or (*pkg, key) not in yanked]

    def repairs(self, moves: dict, bad: tuple) -> list:
        """The moves that could make a broken requirement hold: the needed package to a newer
        version inside the range, or the package that requires it to a newer release; those
        that settle it for good first."""
        holder, need, rng = bad
        found = []
        if need in self.keys and need not in moves:
            found.extend((need, key) for key in self.newer(need) if rules.inside(key, (rng,)))
        if holder not in moves:
            requires = self.state.requires
            settled, later = [], []
            for key in self.newer(holder):
                asked = [other for other, _ in requires.get((holder, key), ()) if other == need]
                (later if asked else settled).append((holder, key))
            found.extend(settled)
            found.extend(later)
        return found


class Search:
    """The packages to move with one upgrade so that rule 3 allows it, fewest first."""

    def __init__(self, fleet, plan_moves: dict, cost):
        self.fleet, self.plan_moves, self.cost = fleet, plan_moves, cost
        self.steps = SEARCH_STEPS
        self.cut = False               # a branch was cut for its depth
        self.dear = False              # a branch was cut for what it would cost

    def find(self, pkg: tuple, key):
        """The moves to add to the plan with `pkg` -> `key`, or None."""
        for limit in range(1, MOST_MOVES + 1):
            self.cut = False
            found = self.deepen({pkg: key}, limit)
            if found is not None or not self.cut or self.steps <= 0:
                return found
        return None

    def deepen(self, extra: dict, limit: int):
        """`extra`, grown by at most `limit` moves in all until rule 3 allows it, or None."""
        self.steps -= 1
        if self.steps < 0:
            return None
        moves = {**self.plan_moves, **extra}
        bad = self.fleet.broken(moves)
        if bad is None:
            return extra
        if len(extra) >= limit:
            self.cut = True
            return None
        for pkg, key in self.fleet.repairs(moves, bad):
            grown = {**extra, pkg: key}
            if not self.cost(grown):
                self.dear = True
                continue
            found = self.deepen(grown, limit)
            if found is not None:
                return found
        return None


class Unit:  # pylint: disable=too-few-public-methods
    """A package of a deployment that may be upgraded, with the releases it may move to."""

    def __init__(self, deployment_id: str, pkg: tuple, found: list):
        self.deployment_id, self.pkg, self.found = deployment_id, pkg, found
        self.done = False
        self.seen = None               # (deployment version, groups version) of the last failure
        self.dear = False              # whether that failure was for what the move would cost


class Planner:
    """Builds one day's plan."""

    def __init__(self, state, day: int, slots: int):
        self.state, self.day, self.slots = state, day, slots
        self.moves = {}                # deployment id -> {package: version key}
        self.groups = {}               # (package, key) of a shared slot -> upgrades in it
        self.plain = 0                 # slots taken by upgrades of plain packages
        self.version = {}              # deployment id -> number of upgrades it has in the plan
        self.fleets = {}
        self.dear = False              # whether the last upgrade tried was refused for its cost
        self.units = self.build_units()

    @property
    def taken(self) -> int:
        """The slots the plan takes so far."""
        return self.plain + len(self.groups)

    def build_units(self) -> list:
        """Every (deployment, package) that today's plan may upgrade, the most valuable first."""
        units = []
        state, day = self.state, self.day
        for deployment_id in state.order:
            deployment = state.deployments[deployment_id]
            if day % 7 not in deployment.windows or deployment.frozen(day):
                continue
            wait = wait_after(deployment, day) + HORIZON_PAD
            by_package = {}
            for advisory_id, (_, due) in state.exposed[deployment_id].items():
                advisory = state.advisories[advisory_id]
                by_package.setdefault(advisory.pkg, []).append((advisory, due))
            for pkg, rows in by_package.items():
                found = options(state, deployment, pkg, rows, day, wait)
                if found:
                    units.append(Unit(deployment_id, pkg, found))
        units.sort(key=lambda unit: (-unit.found[-1][0], unit.deployment_id, unit.pkg))
        return units

    def fleet(self, deployment_id: str) -> Fleet:
        """What a deployment runs and requires."""
        if deployment_id not in self.fleets:
            self.fleets[deployment_id] = Fleet(self.state, self.state.deployments[deployment_id])
        return self.fleets[deployment_id]

    def cost(self, extra: dict) -> bool:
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
        close an exposure."""
        self.pick_by_value()
        progress = True
        while progress:
            progress = False
            for unit in self.units:
                if not unit.done and self.retry(unit) and self.attempt(unit):
                    progress = True

    def pick_by_value(self) -> None:
        """Take the upgrades in order of the weight they avoid. A version of a package outside
        plain shares its slot among the deployments that move to it, so those count together."""
        queue, order, groups = [], count(), {}
        for unit in self.units:
            if unit.pkg[0] == PLAIN:
                if unit.found[-1][0] > 0:
                    heapq.heappush(queue, (-unit.found[-1][0], next(order), unit, None))
            else:
                for value, key in unit.found:
                    groups.setdefault((unit.pkg, key), []).append((value, unit))
        for group, members in groups.items():
            total = sum(value for value, _ in members if value > 0)
            if total > 0:
                heapq.heappush(queue, (-total, next(order), group, members))
        while queue and self.taken < self.slots:
            _, _, what, members = heapq.heappop(queue)
            if members is None:
                if not what.done:
                    self.attempt(what)
                continue
            live = [(value, unit) for value, unit in members if not unit.done and value > 0]
            total = sum(value for value, _ in live)
            if total <= 0:
                continue
            if queue and -queue[0][0] > total:
                heapq.heappush(queue, (-total, next(order), what, live))
                continue
            for value, unit in sorted(live, key=lambda one: -one[0]):
                if not unit.done:
                    self.move(unit, what[1], value)

    def retry(self, unit: Unit) -> bool:
        """Whether something has changed since `unit` last failed to be added."""
        if unit.seen is None:
            return True
        deployment_version, groups_version = unit.seen
        return deployment_version != self.version.get(unit.deployment_id, 0) or (
            unit.dear and groups_version != len(self.groups))

    def attempt(self, unit: Unit) -> bool:
        """Add the upgrade of `unit`, with whatever moves with it, that is worth the most and
        allowed, if there is one; one that joins a slot the plan has taken comes before one
        that takes another."""
        deployment_id = unit.deployment_id
        self.dear = False
        targets = list(reversed(unit.found))
        free = [one for one in targets if one[0] >= 0 and (unit.pkg, one[1]) in self.groups]
        for value, key in free + [one for one in targets if one not in free]:
            if self.move(unit, key, value):
                return True
        unit.seen = (self.version.get(deployment_id, 0), len(self.groups))
        unit.dear = self.dear or self.taken >= self.slots
        return False

    def move(self, unit: Unit, key, value: int) -> bool:
        """Add the upgrade of `unit` to `key`, with whatever moves with it, if it is allowed
        and worth a slot (or takes none)."""
        deployment_id = unit.deployment_id
        base = self.moves.setdefault(deployment_id, {})
        if unit.pkg in base:
            unit.done = True
            return False
        if self.taken >= self.slots and value <= 0:
            return False
        if not self.cost({unit.pkg: key}):
            self.dear = True
            return False
        search = Search(self.fleet(deployment_id), base, self.cost)
        found = search.find(unit.pkg, key)
        self.dear = self.dear or search.dear
        if found is None or (self.taken >= self.slots and not self.costs_nothing(found)):
            return False
        self.add(deployment_id, found)
        unit.done = True
        return True

    def add(self, deployment_id: str, found: dict) -> None:
        """Put moves into the plan."""
        self.moves[deployment_id].update(found)
        self.version[deployment_id] = self.version.get(deployment_id, 0) + 1
        for pkg, key in found.items():
            if pkg[0] == PLAIN:
                self.plain += 1
            else:
                self.groups[(pkg, key)] = self.groups.get((pkg, key), 0) + 1

    def upgrades(self) -> list:
        """The plan's upgrades, in order of deployment and package, naming each release as it
        was released."""
        rows = [(deployment_id, pkg, key) for deployment_id, moved in self.moves.items()
                for pkg, key in moved.items()]
        rows.sort(key=lambda row: (row[0], row[1]))
        return [{"deployment_id": deployment_id, "ecosystem": pkg[0], "package": pkg[1],
                 "version": self.state.texts[pkg][key]} for deployment_id, pkg, key in rows]


def make_plan(state, day: int, slots: int) -> dict:
    """Fill the slots with the most valuable upgrades."""
    planner = Planner(state, day, slots)
    planner.run()
    return {"day": day, "slots": slots, "upgrades": planner.upgrades()}
