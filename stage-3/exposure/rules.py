"""The arithmetic of the specification: names, fix-by days and weights."""
import re

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

# severity floor -> days allowed to fix (stage 1, section 9)
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


def in_range(version, lower, upper) -> bool:
    """Whether a version key lies inside `[lower, upper)`; None leaves a side open."""
    return (lower is None or version >= lower) and (upper is None or version < upper)


def fix_by(opened_day: int, severity: int) -> int:
    """The day an exposure opened on `opened_day` must be fixed by."""
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    raise ValueError("severity below zero")


def weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    """An open exposure's weight on a day (stage 1, section 11)."""
    return (criticality * severity
            * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if overdue else 1))
