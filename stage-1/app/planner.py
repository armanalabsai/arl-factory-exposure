"""The day's plan: which upgrades to make with the slots there are (spec section 10)."""
from bisect import bisect_right

from . import rules


def avoided(deployment, advisory, due: int, day: int, days: int) -> int:
    """The weight an exposure would add over the `days` days from `day` on if it stayed open:
    each day weighs as in rules.weight, and the days after `due` weigh the overdue factor more."""
    late = max(0, min(days, day + days - 1 - due))
    return (deployment.criticality * advisory.severity *
            (rules.EXPLOITED_FACTOR if advisory.exploited_day is not None else 1) *
            (days - late + rules.OVERDUE_FACTOR * late))


def best_upgrade(state, deployment, package: str, rows: list, day: int, days: int):
    """The newer release of `package` that closes at least one of the exposures in `rows`
    ((advisory, fix-by day) pairs) and leaves the most weight avoided, net of the exposures it
    would open; the newest of equals, as it is the likeliest to stay outside future ranges.
    Returns (value, version), or None if no release closes any."""
    released = state.releases[package]
    held = {advisory.advisory_id for advisory, _ in rows}
    gains = [(state.safe_set(advisory), avoided(deployment, advisory, due, day, days))
             for advisory, due in rows]
    costs = [(state.safe_set(advisory),
              avoided(deployment, advisory, rules.fix_by(day, advisory.severity), day, days))
             for advisory in state.advised[package] if advisory.advisory_id not in held]
    best = None
    for version in released[bisect_right(released, deployment.packages[package]):]:
        closed = [value for safe, value in gains if version in safe]
        if closed:
            value = sum(closed) - sum(cost for safe, cost in costs if version not in safe)
            if best is None or value >= best[0]:
                best = (value, version)
    return best


def candidates(state, day: int) -> list:
    """Every upgrade rule 3 allows that closes an open exposure, one per deployment and
    package, as (value, deployment id, package, version), the most valuable first. The value
    is the weight avoided by acting today instead of on the deployment's next window."""
    found = []
    for deployment_id in state.order:
        deployment = state.deployments[deployment_id]
        if day % 7 not in deployment.windows:
            continue
        wait = next(gap for gap in range(1, 8) if (day + gap) % 7 in deployment.windows)
        by_package = {}
        for advisory_id, (_, due) in state.exposed[deployment_id].items():
            advisory = state.advisories[advisory_id]
            by_package.setdefault(advisory.package, []).append((advisory, due))
        for package, rows in by_package.items():
            best = best_upgrade(state, deployment, package, rows, day, wait)
            if best:
                found.append((best[0], deployment_id, package, best[1]))
    found.sort(key=lambda row: (-row[0], row[1], row[2]))
    return found


def make_plan(state, day: int, slots: int) -> dict:
    """Fill the slots with the most valuable upgrades."""
    upgrades = [{"deployment_id": deployment_id, "package": package,
                 "version": rules.show_version(version)}
                for _, deployment_id, package, version in candidates(state, day)[:slots]]
    return {"day": day, "slots": slots, "upgrades": upgrades}
