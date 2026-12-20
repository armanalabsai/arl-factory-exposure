"""Versions, names, ranges, fix-by days and weights (spec sections 3, 9 and 11)."""
import re

from .errors import invalid

VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


def parse_version(text) -> tuple:
    """A version as a tuple of numbers, or `None` for anything that is not a version."""
    found = VERSION.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in found.groups()) if found else None


def show_version(version: tuple) -> str:
    """The text of a version tuple."""
    return ".".join(str(part) for part in version)


def is_int(value) -> bool:
    """An integer that is not a boolean."""
    return isinstance(value, int) and not isinstance(value, bool)


def require_fields(obj, required: tuple, optional: tuple = (), what: str = "body") -> dict:
    """`obj` must be an object with every `required` field and no field that is not named."""
    if not isinstance(obj, dict):
        raise invalid(f"{what} must be an object")
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        raise invalid(f"{what} has unknown field {sorted(unknown)[0]}")
    missing = [name for name in required if name not in obj]
    if missing:
        raise invalid(f"{what} lacks {missing[0]}")
    return obj


def require_int(value, name: str, low: int, high: int = None) -> int:
    """An integer of at least `low` and, when given, at most `high`."""
    if not is_int(value) or value < low or (high is not None and value > high):
        raise invalid(f"{name} is out of range")
    return value


def require_day(value) -> int:
    """A day: an integer of 0 or more."""
    return require_int(value, "day", 0)


def require_name(value, field: str = "package") -> str:
    """A package name."""
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise invalid(f"{field} is not a package name")
    return value


def require_ident(value, field: str) -> str:
    """An id."""
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise invalid(f"{field} is not an id")
    return value


def require_version(value, field: str = "version") -> tuple:
    """A version, parsed."""
    parsed = parse_version(value)
    if parsed is None:
        raise invalid(f"{field} is not a version")
    return parsed


def require_windows(value) -> list:
    """A non-empty list of distinct integers from 0 to 6."""
    if not isinstance(value, list) or not value or \
            not all(is_int(day) and 0 <= day <= 6 for day in value) or \
            len(set(value)) != len(value):
        raise invalid("windows must be a non-empty list of distinct days 0 to 6")
    return list(value)


def require_criticality(value) -> int:
    """A criticality from 1 to 5."""
    return require_int(value, "criticality", 1, 5)


def parse_ranges(ranges) -> list:
    """The ranges of an advisory as (introduced, fixed) tuples of parsed versions or None."""
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    parsed = []
    for one in ranges:
        require_fields(one, ("introduced", "fixed"), what="range")
        introduced = None if one["introduced"] is None else \
            require_version(one["introduced"], "introduced")
        fixed = None if one["fixed"] is None else require_version(one["fixed"], "fixed")
        if introduced is not None and fixed is not None and not introduced < fixed:
            raise invalid("introduced must be older than fixed")
        parsed.append((introduced, fixed))
    return parsed


def inside(version: tuple, ranges: list) -> bool:
    """Whether `version` lies inside any of the parsed `ranges`."""
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day`."""
    return opened_day + next(days for floor, days in FIX_BANDS if severity >= floor)


def weight(criticality: int, severity: int, exploited_day, due: int, day: int) -> int:
    """The weight of an open exposure on `day`."""
    exploited = exploited_day is not None and exploited_day <= day
    return criticality * severity * (EXPLOITED_FACTOR if exploited else 1) * \
        (OVERDUE_FACTOR if day > due else 1)
