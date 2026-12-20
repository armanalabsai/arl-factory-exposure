"""Requirements between the packages a deployment runs (stage 3, "Top-level packages")."""


def requirement_edges(packages: dict, requires: dict) -> dict:
    """For each package a deployment runs, the packages it runs that it requires: the release of
    the version it runs lists them, whether or not the requirement holds."""
    return {pkg: [need for need, _ in requires.get((pkg, version[0]), ()) if need in packages]
            for pkg, version in packages.items()}


def via(packages: dict, requires: dict) -> dict:
    """For each package a deployment runs, the names of the top-level packages that reach it
    along requirements, in order and without repeats. A package is top-level when none of the
    packages the deployment runs requires it."""
    edges = requirement_edges(packages, requires)
    required = {need for needs in edges.values() for need in needs}
    names = {pkg: set() for pkg in packages}
    for top in packages.keys() - required:
        seen, stack = {top}, [top]
        while stack:
            pkg = stack.pop()
            names[pkg].add(top[1])
            for need in edges[pkg]:
                if need not in seen:
                    seen.add(need)
                    stack.append(need)
    return {pkg: sorted(found) for pkg, found in names.items()}
