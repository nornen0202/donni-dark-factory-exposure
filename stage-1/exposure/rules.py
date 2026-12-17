"""The arithmetic of the specification: versions, fix-by days and weights."""
import re
from functools import lru_cache

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

# severity floor -> days allowed to fix (section 9)
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


@lru_cache(maxsize=65536)
def parse_version(text):
    """`(major, minor, patch)` for a valid version text, else None (section 3)."""
    if not isinstance(text, str):
        return None
    found = _VERSION.fullmatch(text)
    if found is None:
        return None
    return tuple(int(part) for part in found.groups())


def format_version(version) -> str:
    """The text of a parsed version."""
    return "%d.%d.%d" % version


def in_range(version, lower, upper) -> bool:
    """Whether a parsed version lies inside `[lower, upper)`; None leaves a side open."""
    return (lower is None or version >= lower) and (upper is None or version < upper)


def fix_by(opened_day: int, severity: int) -> int:
    """The day an exposure opened on `opened_day` must be fixed by (section 9)."""
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    raise ValueError("severity below zero")


def weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    """An open exposure's weight on a day (section 11)."""
    return (criticality * severity
            * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if overdue else 1))
