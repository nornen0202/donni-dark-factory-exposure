"""The authenticated endpoints: who may call them, how each is validated, decided and answered.

A read is `read(state, caller, ids, query) -> body`. A state change is a `Mutation`:
`validate` (422), `check` (the refusals that depend on state; returns the event to apply) and
`respond` (the body after the event is applied).
"""
import bisect
import itertools
import re

from . import rules, validation, versions
from .errors import conflict, invalid, not_found
from .state import package_key, split_key

FEED, SCANNER, OPS, TEAM = "feed", "scanner", "ops", "team"
AFTER = re.compile(r"(%s)/(%s)" % (rules.IDENT.pattern, rules.IDENT.pattern))
COUNT = re.compile(r"[0-9]{1,9}")
DEFAULT_LIMIT, MAX_LIMIT = 100, 500


class Route:  # pylint: disable=too-few-public-methods
    """One method of one path."""

    def __init__(self, roles, resolve=None, read=None, mutation=None):
        self.roles = roles
        self.resolve = resolve or (lambda state, caller, parts: {})
        self.read = read
        self.mutation = mutation


class Mutation:  # pylint: disable=too-few-public-methods
    """A state-changing endpoint."""

    def __init__(self, status, validate, check, respond):
        self.status = status
        self.validate = validate
        self.check = check
        self.respond = respond


# ---- path ids ---------------------------------------------------------------------------

def visible_deployment(state, caller, deployment_id):
    """A deployment the caller may see; another team's is not found to a team."""
    deployment = state.deployments.get(deployment_id)
    if deployment is None or (caller[0] == TEAM and deployment.team_id != caller[1]):
        raise not_found("no such deployment")
    return deployment


def deployment_in_path(state, caller, parts):
    """The deployment of the path."""
    return {"deployment_id": visible_deployment(state, caller, parts[2]).deployment_id}


def advisory_in_path(state, caller, parts):
    """The advisory of the path."""
    del caller
    if parts[2] not in state.advisories:
        raise not_found("no such advisory")
    return {"advisory_id": parts[2]}


# ---- reads ------------------------------------------------------------------------------

def _one(query, name):
    values = query.get(name)
    return values[0] if values else None


def as_of_day(state, query):
    """The `as_of` of a read: a day from the first the past can be read from to the highest
    accepted one (the present, then, is `None`); 422 otherwise."""
    text = _one(query, "as_of")
    if text is None:
        return None
    if COUNT.fullmatch(text) is None or not state.floor <= int(text) <= state.day:
        raise invalid("as_of is a day from %d to %d" % (state.floor, state.day))
    day = int(text)
    return None if day == state.day else day


def read_summary(state, caller, ids, query):
    """GET /summary."""
    del caller, ids
    return state.summary(as_of_day(state, query))


def read_deployment(state, caller, ids, query):
    """GET /deployments/{id}."""
    del caller
    return {"deployment": state.deployments[ids["deployment_id"]].record(
        as_of_day(state, query))}


def read_advisory(state, caller, ids, query):
    """GET /advisories/{id}."""
    del caller, query
    return {"advisory": state.advisories[ids["advisory_id"]].record()}


class Page:  # pylint: disable=too-few-public-methods
    """What a `GET /exposures` asks for: who may be listed, how many, after which."""

    def __init__(self, state, caller, query):
        self.visible = (state.deployment_ids if caller[0] == OPS
                        else state.team_deployments.get(caller[1], []))
        wanted = _one(query, "deployment_id")
        if wanted is not None:
            self.visible = [visible_deployment(state, caller, wanted).deployment_id]
        self.limit, text = DEFAULT_LIMIT, _one(query, "limit")
        if text is not None:
            if COUNT.fullmatch(text) is None or not 1 <= int(text) <= MAX_LIMIT:
                raise invalid("limit is an integer from 1 to %d" % MAX_LIMIT)
            self.limit = int(text)
        self.after = None
        text = _one(query, "after")
        if text is not None:
            found = AFTER.fullmatch(text)
            if found is None:
                raise invalid("after is <deployment_id>/<advisory_id>")
            self.after = found.groups()
        self.as_of = as_of_day(state, query)
        self.ecosystem = _one(query, "ecosystem")
        if self.ecosystem is not None and self.ecosystem not in versions.ECOSYSTEMS:
            raise invalid("ecosystem is one of " + ", ".join(versions.ECOSYSTEMS))


def read_exposures(state, caller, ids, query):
    """GET /exposures: open exposures in (deployment id, advisory id) order, paged; as they
    were at the end of a day with `as_of`."""
    del ids
    page = Page(state, caller, query)
    rows, more = [], False
    for exposure in _listed(state, page):
        if len(rows) == page.limit:
            more = True
            break
        rows.append(state.exposure_record(exposure, page.as_of))
    return {"exposures": rows, "has_more": more}


def _listed(state, page):
    """The exposures a page may list, in order, from just after its `after`."""
    visible = set(page.visible)
    if page.as_of is None:
        after_deployment, after_advisory = page.after or (None, None)
        for deployment_id in page.visible:
            if after_deployment is not None and deployment_id < after_deployment:
                continue
            exposures = state.exposures[deployment_id]
            for advisory_id in sorted(exposures):
                if deployment_id == after_deployment and advisory_id <= after_advisory:
                    continue
                yield from _matching(state, page, exposures[advisory_id])
        return
    rows = state.open_at(page.as_of)
    start = 0
    if page.after is not None:
        start = bisect.bisect_right(rows, page.after,
                                    key=lambda e: (e.deployment_id, e.advisory_id))
    everyone = len(visible) == len(state.deployment_ids)
    for exposure in itertools.islice(rows, start, None):
        if everyone or exposure.deployment_id in visible:
            yield from _matching(state, page, exposure)


def _matching(state, page, exposure):
    """The exposure, if it is in the ecosystem the page asks for."""
    if page.ecosystem is None or state.advisories[exposure.advisory_id].ecosystem == page.ecosystem:
        yield exposure


# ---- releases and yanks -----------------------------------------------------------------

def validate_release(body, ids):
    """POST /releases body: a version of a package, and what it requires."""
    del ids
    given = validation.fields(body, ("package", "version", "day"), ("ecosystem", "requires"))
    ecosystem = validation.ecosystem(given)
    validation.version(ecosystem, given["version"])
    package = validation.package_name(given["package"])
    return {"ecosystem": ecosystem, "package": package, "version": given["version"],
            "day": validation.day(given["day"]),
            "requires": validation.requirements(given.get("requires", []), ecosystem, package)}


def check_release(state, given, caller):
    """A package's version may be released once, however it is written."""
    del caller
    key = package_key(given["ecosystem"], given["package"])
    version = versions.order_key(given["ecosystem"], given["version"])
    if state.release_of(key, version) is not None:
        raise conflict("already_released", "that version is already released")
    return {"t": "release", **given}


def respond_release(state, given, event):
    """The release created."""
    del state, event
    return {"release": dict(given)}


def validate_yank(body, ids):
    """POST /yanks body: a version of a package."""
    del ids
    given = validation.fields(body, ("package", "version", "day"), ("ecosystem",))
    ecosystem = validation.ecosystem(given)
    validation.version(ecosystem, given["version"])
    return {"ecosystem": ecosystem, "package": validation.package_name(given["package"]),
            "version": given["version"], "day": validation.day(given["day"])}


def check_yank(state, given, caller):
    """A released version may be yanked once."""
    del caller
    key = package_key(given["ecosystem"], given["package"])
    version = versions.order_key(given["ecosystem"], given["version"])
    released = state.release_of(key, version)
    if released is None:
        raise conflict("unknown_release", "that version has not been released")
    if version in state.yanked.get(key, ()):
        raise conflict("already_yanked", "that release is already yanked")
    return {"t": "yank", **given, "version": released}


def respond_yank(state, given, event):
    """The yank, naming the release as it was released."""
    del state, given
    return {"yank": {name: event[name] for name in ("ecosystem", "package", "version", "day")}}


# ---- advisories -------------------------------------------------------------------------

def validate_advisory(body, ids):
    """POST /advisories body."""
    del ids
    given = validation.fields(body, ("advisory_id", "package", "ranges", "severity",
                                     "likelihood", "day"), ("ecosystem",))
    ecosystem = validation.ecosystem(given)
    return {"advisory_id": validation.ident(given["advisory_id"], "advisory_id"),
            "ecosystem": ecosystem, "package": validation.package_name(given["package"]),
            "ranges": validation.ranges(given["ranges"], ecosystem),
            "severity": validation.bounded_int(given["severity"], 0, 100, "severity"),
            "likelihood": validation.bounded_int(given["likelihood"], 0, 1000, "likelihood"),
            "day": validation.day(given["day"])}


def check_advisory(state, given, caller):
    """An advisory id may be published once."""
    del caller
    if given["advisory_id"] in state.advisories:
        raise conflict("already_exists", "that advisory id is already published")
    data = {name: given[name] for name in ("advisory_id", "ecosystem", "package", "ranges",
                                           "severity", "likelihood")}
    return {"t": "advisory", "advisory": data, "day": given["day"]}


def respond_advisory(state, given, event):
    """The advisory published."""
    del event
    return {"advisory": state.advisories[given["advisory_id"]].record()}


def validate_exploited(body, ids):
    """POST /advisories/{id}/exploited body."""
    given = validation.fields(body, ("day",))
    return {"advisory_id": ids["advisory_id"], "day": validation.day(given["day"])}


def check_exploited(state, given, caller):
    """An advisory is flagged once."""
    del caller
    if state.advisories[given["advisory_id"]].exploited_day is not None:
        raise conflict("already_exploited", "that advisory is already flagged")
    return {"t": "exploited", **given}


# ---- deployments ------------------------------------------------------------------------

def validate_scan(body, ids):
    """POST /deployments/{id}/scans body."""
    given = validation.fields(body, ("day", "packages"))
    return {"deployment_id": ids["deployment_id"], "day": validation.day(given["day"]),
            "packages": validation.running_packages(given["packages"])}


def check_scan(state, given, caller):
    """Every package version a scan reports must be released (as the same version)."""
    del caller
    for key, text in given["packages"].items():
        ecosystem, name = split_key(key)
        if state.release_of(key, versions.order_key(ecosystem, text)) is None:
            raise conflict("unknown_release", "%s %s %s has not been released" % (
                ecosystem, name, text))
    return {"t": "scan", **given}


def respond_deployment(state, given, event):
    """The deployment after a scan or a change."""
    del event
    return {"deployment": state.deployments[given["deployment_id"]].record()}


def validate_change(body, ids):
    """POST /deployments/{id}/changes body."""
    given = validation.fields(body, ("day",), ("criticality", "windows"))
    if "criticality" not in given and "windows" not in given:
        raise invalid("a change carries a criticality or windows")
    found = {"deployment_id": ids["deployment_id"], "day": validation.day(given["day"])}
    if "criticality" in given:
        found["criticality"] = validation.criticality(given["criticality"])
    if "windows" in given:
        found["windows"] = validation.windows(given["windows"])
    return found


def check_change(state, given, caller):
    """A change is always possible."""
    del state, caller
    return {"t": "change", **given}


def validate_freeze(body, ids):
    """POST /freezes body: `from` is at least `day`, `until` at least `from`."""
    del ids
    given = validation.fields(body, ("deployment_id", "from", "until", "day"))
    found = {"deployment_id": validation.ident(given["deployment_id"], "deployment_id"),
             "from": validation.day(given["from"]), "until": validation.day(given["until"]),
             "day": validation.day(given["day"])}
    if found["from"] < found["day"] or found["until"] < found["from"]:
        raise invalid("from is at least day and until at least from")
    return found


def check_freeze(state, given, caller):
    """The deployment must be the caller's to see."""
    visible_deployment(state, caller, given["deployment_id"])
    return {"t": "freeze", **given}


def respond_freeze(state, given, event):
    """The freeze made."""
    del state, event
    return {"freeze": dict(given)}


# ---- tokens -----------------------------------------------------------------------------

def validate_token(body, ids):
    """POST /tokens body: a token for the feed, the scanner or one team."""
    del ids
    given = validation.fields(body, ("token", "day"), ("role", "team_id"))
    if ("role" in given) == ("team_id" in given):
        raise invalid("name exactly one of role and team_id")
    found = {"token": validation.non_empty_text(given["token"], "token"),
             "day": validation.day(given["day"])}
    if "role" in given:
        if given["role"] not in (FEED, SCANNER):
            raise invalid("role is feed or scanner")
        found["role"] = given["role"]
    else:
        found["team_id"] = validation.ident(given["team_id"], "team_id")
    return found


def check_token(state, given, caller):
    """The team must exist and nobody may hold or have held the token."""
    del caller
    if "team_id" in given and given["team_id"] not in state.team_deployments:
        raise not_found("no such team")
    if given["token"] in state.tokens_ever:
        raise conflict("token_taken", "that token is or was in use")
    return {"t": "token", **given}


def respond_token(state, given, event):
    """The token's holder; the token itself is not repeated."""
    del state, event
    who = {"team_id": given["team_id"]} if "team_id" in given else {"role": given["role"]}
    return {"token": {**who, "day": given["day"]}}


# ---- plans ------------------------------------------------------------------------------

def validate_plan(body, ids):
    """POST /plans body."""
    del ids
    given = validation.fields(body, ("day", "slots"))
    return {"day": validation.day(given["day"]),
            "slots": validation.bounded_int(given["slots"], 0, 1000, "slots")}


def make_check_plan(planner):
    """The check of POST /plans: one plan a day, upgrades chosen by `planner`."""
    def check_plan(state, given, caller):
        del caller
        if given["day"] in state.plans:
            raise conflict("already_planned", "that day already has a plan")
        upgrades = planner.plan(state, given["day"], given["slots"])
        return {"t": "plan", "day": given["day"], "slots": given["slots"],
                "upgrades": upgrades}
    return check_plan


def respond_plan(state, given, event):
    """The plan made."""
    del event
    return {"plan": state.plans[given["day"]]}


def build_routes(planner):
    """The routing table: `(path pattern, {method: Route})`."""
    def deployment_post(role, validate, check):
        return Route({role}, deployment_in_path,
                     mutation=Mutation(200, validate, check, respond_deployment))

    return [
        (("", "summary"), {"GET": Route({OPS}, read=read_summary)}),
        (("", "exposures"), {"GET": Route({OPS, TEAM}, read=read_exposures)}),
        (("", "deployments", "{id}"), {"GET": Route({OPS, TEAM}, deployment_in_path,
                                                    read=read_deployment)}),
        (("", "advisories", "{id}"), {"GET": Route({OPS}, advisory_in_path,
                                                   read=read_advisory)}),
        (("", "releases"), {"POST": Route({FEED}, mutation=Mutation(
            201, validate_release, check_release, respond_release))}),
        (("", "yanks"), {"POST": Route({FEED}, mutation=Mutation(
            200, validate_yank, check_yank, respond_yank))}),
        (("", "freezes"), {"POST": Route({TEAM, OPS}, mutation=Mutation(
            201, validate_freeze, check_freeze, respond_freeze))}),
        (("", "advisories"), {"POST": Route({FEED}, mutation=Mutation(
            201, validate_advisory, check_advisory, respond_advisory))}),
        (("", "advisories", "{id}", "exploited"), {"POST": Route(
            {FEED}, advisory_in_path, mutation=Mutation(
                200, validate_exploited, check_exploited, respond_advisory))}),
        (("", "deployments", "{id}", "scans"), {
            "POST": deployment_post(SCANNER, validate_scan, check_scan)}),
        (("", "deployments", "{id}", "changes"), {
            "POST": deployment_post(OPS, validate_change, check_change)}),
        (("", "tokens"), {"POST": Route({OPS}, mutation=Mutation(
            200, validate_token, check_token, respond_token))}),
        (("", "plans"), {"POST": Route({OPS}, mutation=Mutation(
            201, validate_plan, make_check_plan(planner), respond_plan))}),
    ]
