"""The authenticated endpoints: who may call them, how each is validated, decided and answered.

A read is `read(state, caller, ids, query) -> body`. A state change is a `Mutation`:
`validate` (422), `check` (the refusals that depend on state; returns the event to apply) and
`respond` (the body after the event is applied).
"""
import bisect
import re

from . import rules, validation
from .errors import conflict, invalid, not_found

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

def deployment_in_path(state, caller, parts):
    """The deployment of the path; another team's is not found to a team."""
    deployment = state.deployments.get(parts[2])
    if deployment is None or (caller[0] == TEAM and deployment.team_id != caller[1]):
        raise not_found("no such deployment")
    return {"deployment_id": deployment.deployment_id}


def advisory_in_path(state, caller, parts):
    """The advisory of the path."""
    del caller
    if parts[2] not in state.advisories:
        raise not_found("no such advisory")
    return {"advisory_id": parts[2]}


# ---- reads ------------------------------------------------------------------------------

def read_summary(state, caller, ids, query):
    """GET /summary."""
    del caller, ids, query
    return state.summary()


def read_deployment(state, caller, ids, query):
    """GET /deployments/{id}."""
    del caller, query
    return {"deployment": state.deployments[ids["deployment_id"]].record()}


def read_advisory(state, caller, ids, query):
    """GET /advisories/{id}."""
    del caller, query
    return {"advisory": state.advisories[ids["advisory_id"]].record()}


def _one(query, name):
    values = query.get(name)
    return values[0] if values else None


def read_exposures(state, caller, ids, query):  # pylint: disable=too-many-locals
    """GET /exposures: open exposures in (deployment id, advisory id) order, paged."""
    del ids
    visible = (state.deployment_ids if caller[0] == OPS
               else state.team_deployments.get(caller[1], []))
    wanted = _one(query, "deployment_id")
    if wanted is not None:
        deployment = state.deployments.get(wanted)
        if deployment is None or (caller[0] == TEAM and deployment.team_id != caller[1]):
            raise not_found("no such deployment")
        visible = [wanted]
    limit, text = DEFAULT_LIMIT, _one(query, "limit")
    if text is not None:
        if COUNT.fullmatch(text) is None or not 1 <= int(text) <= MAX_LIMIT:
            raise invalid("limit is an integer from 1 to %d" % MAX_LIMIT)
        limit = int(text)
    after_deployment = after_advisory = None
    text = _one(query, "after")
    if text is not None:
        found = AFTER.fullmatch(text)
        if found is None:
            raise invalid("after is <deployment_id>/<advisory_id>")
        after_deployment, after_advisory = found.groups()
    rows, more = [], False
    start = bisect.bisect_left(visible, after_deployment) if after_deployment else 0
    for deployment_id in visible[start:]:
        exposures = state.exposures[deployment_id]
        for advisory_id in sorted(exposures):
            if deployment_id == after_deployment and advisory_id <= after_advisory:
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(state.exposure_record(deployment_id, advisory_id))
        if more:
            break
    return {"exposures": rows, "has_more": more}


# ---- releases ---------------------------------------------------------------------------

def validate_release(body, ids):
    """POST /releases body."""
    del ids
    given = validation.fields(body, ("package", "version", "day"))
    validation.version(given["version"])
    return {"package": validation.package_name(given["package"]), "version": given["version"],
            "day": validation.day(given["day"])}


def check_release(state, given):
    """A package and version may be released once."""
    parsed = rules.parse_version(given["version"])
    known = state.releases.get(given["package"], [])
    at = bisect.bisect_left(known, parsed)
    if at < len(known) and known[at] == parsed:
        raise conflict("already_released", "that version is already released")
    return {"t": "release", **given}


def respond_release(state, given, event):
    """The release created."""
    del state, event
    return {"release": dict(given)}


# ---- advisories -------------------------------------------------------------------------

def validate_advisory(body, ids):
    """POST /advisories body."""
    del ids
    given = validation.fields(body, ("advisory_id", "package", "ranges", "severity",
                                     "likelihood", "day"))
    return {"advisory_id": validation.ident(given["advisory_id"], "advisory_id"),
            "package": validation.package_name(given["package"]),
            "ranges": validation.ranges(given["ranges"]),
            "severity": validation.bounded_int(given["severity"], 0, 100, "severity"),
            "likelihood": validation.bounded_int(given["likelihood"], 0, 1000, "likelihood"),
            "day": validation.day(given["day"])}


def check_advisory(state, given):
    """An advisory id may be published once."""
    if given["advisory_id"] in state.advisories:
        raise conflict("already_exists", "that advisory id is already published")
    data = {name: given[name] for name in ("advisory_id", "package", "ranges", "severity",
                                           "likelihood")}
    return {"t": "advisory", "advisory": data, "day": given["day"]}


def respond_advisory(state, given, event):
    """The advisory published."""
    del event
    return {"advisory": state.advisories[given["advisory_id"]].record()}


def validate_exploited(body, ids):
    """POST /advisories/{id}/exploited body."""
    given = validation.fields(body, ("day",))
    return {"advisory_id": ids["advisory_id"], "day": validation.day(given["day"])}


def check_exploited(state, given):
    """An advisory is flagged once."""
    if state.advisories[given["advisory_id"]].exploited_day is not None:
        raise conflict("already_exploited", "that advisory is already flagged")
    return {"t": "exploited", **given}


# ---- deployments ------------------------------------------------------------------------

def validate_scan(body, ids):
    """POST /deployments/{id}/scans body."""
    given = validation.fields(body, ("day", "packages"))
    return {"deployment_id": ids["deployment_id"], "day": validation.day(given["day"]),
            "packages": validation.running_packages(given["packages"])}


def check_scan(state, given):
    """Every package version a scan reports must be released."""
    for name, text in given["packages"].items():
        known = state.releases.get(name, [])
        parsed = rules.parse_version(text)
        at = bisect.bisect_left(known, parsed)
        if at == len(known) or known[at] != parsed:
            raise conflict("unknown_release", "%s %s has not been released" % (name, text))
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


def check_change(state, given):
    """A change is always possible."""
    del state
    return {"t": "change", **given}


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


def check_token(state, given):
    """The team must exist and nobody may hold or have held the token."""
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
    def check_plan(state, given):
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
