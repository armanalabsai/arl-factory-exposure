"""The day's plan: which upgrades to make with the slots there are (spec section 10 and, for
stage 2, "Plans").

An upgrade of a plain package takes a slot. The upgrades of one package of another ecosystem
to one version take one slot together, so the plan looks for versions that many deployments
can move to at once.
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


class Pairs:
    """Every (deployment, package) that today's plan may upgrade, with its options."""

    def __init__(self, state, day: int):
        self.list = []                 # (deployment id, pkg, options)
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
                    self.list.append((deployment_id, pkg, found))


def make_plan(state, day: int, slots: int) -> dict:
    """Fill the slots with the most valuable upgrades."""
    pairs = Pairs(state, day).list
    chosen = {}                        # pair index -> version key
    shared = {}                        # (pkg, key) -> True, the slots taken by shared upgrades
    taken = 0
    queue, order = [], count()
    groups = {}                        # (pkg, key) -> [(value, pair index)]
    for index, (_, pkg, found) in enumerate(pairs):
        if pkg[0] == PLAIN:
            if found[-1][0] > 0:
                heapq.heappush(queue, (-found[-1][0], next(order), index, None))
        else:
            for value, key in found:
                groups.setdefault((pkg, key), []).append((value, index))
    for group, members in groups.items():
        total = sum(value for value, _ in members if value > 0)
        if total > 0:
            heapq.heappush(queue, (-total, next(order), group, members))
    while queue and taken < slots:
        negative, _, what, members = heapq.heappop(queue)
        if members is None:
            if what not in chosen:
                chosen[what] = pairs[what][2][-1][1]
                taken += 1
            continue
        live = [(value, index) for value, index in members if index not in chosen and value > 0]
        total = sum(value for value, _ in live)
        if total <= 0:
            continue
        if queue and -queue[0][0] > total:
            heapq.heappush(queue, (-total, next(order), what, live))
            continue
        shared[what] = True
        taken += 1
        for _, index in live:
            chosen[index] = what[1]
    join_shared(pairs, chosen, shared)
    fill(pairs, chosen, shared, slots, taken)
    return {"day": day, "slots": slots, "upgrades": upgrades(state, pairs, chosen)}


def join_shared(pairs: list, chosen: dict, shared: dict) -> None:
    """Move more deployments onto the shared upgrades the plan already makes: they cost no
    slot, so each takes the one that avoids the most weight, if it avoids any."""
    for index, (_, pkg, found) in enumerate(pairs):
        if index in chosen or pkg[0] == PLAIN:
            continue
        joined = [(value, key) for value, key in found if value > 0 and (pkg, key) in shared]
        if joined:
            chosen[index] = max(joined)[1]


def fill(pairs: list, chosen: dict, shared: dict, slots: int, taken: int) -> None:
    """While slots remain, upgrade what is left, the most valuable first (rule 4: a plan
    does not leave a slot unused while an upgrade could still close an exposure)."""
    left = sorted((index for index in range(len(pairs)) if index not in chosen),
                  key=lambda index: (-pairs[index][2][-1][0], pairs[index][0], pairs[index][1]))
    for index in left:
        if taken >= slots:
            break
        _, pkg, found = pairs[index]
        free = [(value, key) for value, key in found if (pkg, key) in shared]
        if free and free[-1][0] >= 0:
            chosen[index] = max(free)[1]
            continue
        key = found[-1][1]
        chosen[index] = key
        if pkg[0] == PLAIN or (pkg, key) not in shared:
            taken += 1
        if pkg[0] != PLAIN:
            shared[(pkg, key)] = True


def upgrades(state, pairs: list, chosen: dict) -> list:
    """The plan's upgrades, in order of deployment and package, naming each release as it
    was released."""
    rows = [(pairs[index][0], pairs[index][1], key) for index, key in chosen.items()]
    rows.sort(key=lambda row: (row[0], row[1]))
    return [{"deployment_id": deployment_id, "ecosystem": pkg[0], "package": pkg[1],
             "version": state.texts[pkg][key]} for deployment_id, pkg, key in rows]
