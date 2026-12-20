"""The day's plan: which upgrades to make with the slots there are (spec section 10)."""
from bisect import bisect_right

from . import rules


def candidates(state, day: int) -> list:
    """Every open exposure on a deployment in its window that a released, newer version would
    close, as (weight, deployment id, advisory id, oldest such version) sorted best first."""
    found = []
    for deployment_id in state.order:
        deployment = state.deployments[deployment_id]
        if day % 7 not in deployment.windows:
            continue
        for advisory_id, (_, due) in state.exposed[deployment_id].items():
            advisory = state.advisories[advisory_id]
            safe = state.safe_versions(advisory)
            newer = bisect_right(safe, deployment.packages[advisory.package])
            if newer < len(safe):
                found.append((rules.weight(deployment.criticality, advisory.severity,
                                           advisory.exploited_day, due, day),
                              deployment_id, advisory_id, safe[newer]))
    found.sort(key=lambda row: (-row[0], row[1], row[2]))
    return found


def make_plan(state, day: int, slots: int) -> dict:
    """The starting policy: take the heaviest exposures first, one upgrade per deployment and
    package, to the oldest released version that is outside the advisory's ranges."""
    upgrades, taken = [], set()
    for _, deployment_id, advisory_id, version in candidates(state, day):
        if len(upgrades) >= slots:
            break
        package = state.advisories[advisory_id].package
        if (deployment_id, package) not in taken:
            taken.add((deployment_id, package))
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": rules.show_version(version)})
    return {"day": day, "slots": slots, "upgrades": upgrades}
