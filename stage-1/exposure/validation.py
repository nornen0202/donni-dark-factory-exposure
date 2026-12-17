"""Request validation: every failure is `422 validation_failed` (section 4)."""
import json

from . import rules
from .errors import invalid


def is_int(value) -> bool:
    """A JSON integer (booleans are not integers here)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _refuse_constant(name):
    raise ValueError("not JSON: " + name)


def parse_json(raw: bytes):
    """The JSON value of a request body, or 422."""
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        raise invalid("the body is not valid JSON") from None


def fields(value, required=(), optional=(), what="the body") -> dict:
    """`value` must be an object that has every required field and no field that is not named."""
    if not isinstance(value, dict):
        raise invalid(what + " must be an object")
    for name in required:
        if name not in value:
            raise invalid("%s lacks %s" % (what, name))
    for name in value:
        if name not in required and name not in optional:
            raise invalid("%s has the unknown field %s" % (what, name))
    return value


def day(value) -> int:
    """A day: an integer, 0 or more."""
    if not is_int(value) or value < 0:
        raise invalid("a day is an integer, 0 or more")
    return value


def ident(value, what="id") -> str:
    """A team, deployment or advisory id."""
    if not isinstance(value, str) or rules.IDENT.fullmatch(value) is None:
        raise invalid("%s is not a valid id" % what)
    return value


def package_name(value) -> str:
    """A package name."""
    if not isinstance(value, str) or rules.NAME.fullmatch(value) is None:
        raise invalid("not a valid package name")
    return value


def version(value):
    """A version text, returned parsed."""
    parsed = rules.parse_version(value)
    if parsed is None:
        raise invalid("not a version: MAJOR.MINOR.PATCH")
    return parsed


def bounded_int(value, low, high, what) -> int:
    """An integer from `low` to `high`."""
    if not is_int(value) or not low <= value <= high:
        raise invalid("%s is an integer from %d to %d" % (what, low, high))
    return value


def criticality(value) -> int:
    """A deployment's criticality."""
    return bounded_int(value, 1, 5, "criticality")


def windows(value) -> list:
    """A non-empty list of distinct weekdays 0..6."""
    if not isinstance(value, list) or not value:
        raise invalid("windows is a non-empty list")
    for item in value:
        bounded_int(item, 0, 6, "a window")
    if len(set(value)) != len(value):
        raise invalid("windows are distinct")
    return value


def non_empty_text(value, what) -> str:
    """A non-empty string."""
    if not isinstance(value, str) or not value:
        raise invalid("%s is a non-empty string" % what)
    return value


def ranges(value) -> list:
    """1 to 10 ranges `{introduced, fixed}`; each bound a version or null."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    checked = []
    for item in value:
        fields(item, ("introduced", "fixed"), what="a range")
        lower = None if item["introduced"] is None else version(item["introduced"])
        upper = None if item["fixed"] is None else version(item["fixed"])
        if lower is not None and upper is not None and not lower < upper:
            raise invalid("a range's introduced version is older than its fixed one")
        checked.append({"introduced": item["introduced"], "fixed": item["fixed"]})
    return checked


def running_packages(value) -> dict:
    """The packages of a scan: `[{package, version}]` with no package twice."""
    if not isinstance(value, list):
        raise invalid("packages is a list")
    found = {}
    for item in value:
        fields(item, ("package", "version"), what="a package entry")
        name = package_name(item["package"])
        if name in found:
            raise invalid("a package is listed twice")
        version(item["version"])
        found[name] = item["version"]
    return found
