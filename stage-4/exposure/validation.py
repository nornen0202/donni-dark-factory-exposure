"""Request validation: every failure is `422 validation_failed` (section 4)."""
import json

from . import rules, versions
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


def ecosystem(given) -> str:
    """The ecosystem a record names; `plain` when it names none."""
    if "ecosystem" not in given:
        return "plain"
    if given["ecosystem"] not in versions.ECOSYSTEMS:
        raise invalid("ecosystem is one of " + ", ".join(versions.ECOSYSTEMS))
    return given["ecosystem"]


def version(ecosystem_name, value):
    """A version text of an ecosystem, returned as its sort key."""
    parsed = versions.order_key(ecosystem_name, value)
    if parsed is None:
        raise invalid("not a %s version" % ecosystem_name)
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


def one_range(item, ecosystem_name) -> dict:
    """A range `{introduced, fixed}`; each bound a version of the ecosystem or null."""
    fields(item, ("introduced", "fixed"), what="a range")
    lower = None if item["introduced"] is None else version(ecosystem_name, item["introduced"])
    upper = None if item["fixed"] is None else version(ecosystem_name, item["fixed"])
    if lower is not None and upper is not None and not lower < upper:
        raise invalid("a range's introduced version is older than its fixed one")
    return {"introduced": item["introduced"], "fixed": item["fixed"]}


def ranges(value, ecosystem_name) -> list:
    """1 to 10 ranges."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    return [one_range(item, ecosystem_name) for item in value]


def requirements(value, ecosystem_name, own) -> list:
    """Up to 10 requirements `{package, range}` of a release of package `own`: each names
    another package (of the release's ecosystem), at most once, and a range of its versions."""
    if not isinstance(value, list) or len(value) > 10:
        raise invalid("requires holds up to 10 requirements")
    checked, named = [], set()
    for item in value:
        fields(item, ("package", "range"), what="a requirement")
        name = package_name(item["package"])
        if name == own or name in named:
            raise invalid("a requirement names another package, once")
        named.add(name)
        checked.append({"package": name, "range": one_range(item["range"], ecosystem_name)})
    return checked


def running_packages(value) -> dict:
    """The packages of a scan, `[{ecosystem?, package, version}]`, as `{package key: version
    text}`; no package of an ecosystem twice."""
    if not isinstance(value, list):
        raise invalid("packages is a list")
    found = {}
    for item in value:
        fields(item, ("package", "version"), ("ecosystem",), what="a package entry")
        ecosystem_name = ecosystem(item)
        key = ecosystem_name + "/" + package_name(item["package"])
        if key in found:
            raise invalid("a package is listed twice")
        version(ecosystem_name, item["version"])
        found[key] = item["version"]
    return found
