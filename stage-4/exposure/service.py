"""The HTTP-independent service: routing, callers, the request order, retries and state.

`Service.handle` takes the pieces of one request and returns `(status, body bytes, content
type)`; the content type is None for JSON. A request is checked in the order of stage 1,
section 4: the token, what the caller may do, the ids in the path, the body, a repeated key,
`stale_time`, then the state the request needs.
"""
import hmac
import json
import sys
import threading
import traceback

from . import endpoints, validation
from .dashboard import PAGE
from .errors import ApiError, conflict, invalid, not_found
from .journal import NullJournal
from .planner import Planner
from .state import State

FORMAT = "exposure-journal/4"
# The export formats this service restores, each with the key its digest is sealed with. The
# stage-1 service wrote `/1`: every package in such a document is in `plain`. The stage-2
# service wrote `/2`: its releases require nothing. The past before such a document's last
# day was never kept, so `as_of` reads start there. The stage-3 service wrote `/3`: its
# advisories were never amended or withdrawn and nothing was accepted. After any of them is
# imported, no scan is dated before its last day and `known` is not before it either.
SEAL_KEYS = {"exposure-journal/1": b"exposure-journal/1 export seal",
             "exposure-journal/2": b"exposure-journal/2 export seal",
             "exposure-journal/3": b"exposure-journal/3 export seal",
             FORMAT: b"exposure-journal/4 export seal"}
PAST_UNKNOWN = ("exposure-journal/1", "exposure-journal/2")   # `as_of` starts at the last day
HTML = "text/html; charset=utf-8"


def seal(lines, document_format=FORMAT) -> str:
    """The digest of an export's entries: an edited, dropped, added or reordered entry changes
    it, so only a document this service produced is imported."""
    return hmac.new(SEAL_KEYS[document_format], "\n".join(lines).encode("utf-8"),
                    "sha256").hexdigest()


def dump(value) -> bytes:
    """A JSON body."""
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


class Service:  # pylint: disable=too-many-instance-attributes
    """All endpoints over one `State`, journalled to `journal`."""

    def __init__(self, journal=None, planner=None):
        self.journal = journal or NullJournal()
        self.routes = endpoints.build_routes(planner or Planner())
        self.lock = threading.RLock()
        self.state = None
        self.lines = []               # the journal's lines, in order

    # ---- start and restore --------------------------------------------------------------

    def start(self):
        """Rebuild the world from the journal (a restart, even an abrupt one)."""
        with self.lock:
            state, self.lines = self._replay(self.journal.load())
            self.state = state

    @staticmethod
    def _replay(lines):
        """The state the journal's lines lead to, and the lines kept."""
        state = None
        for line in lines:
            entry = json.loads(line)
            event = entry["e"]
            if event is not None and event["t"] == "reset":
                state = State(event["body"])
                continue
            if event is not None:
                state.apply(event)
            if "i" in entry:
                caller, key, path, canon, status, body = entry["i"]
                state.responses[(tuple(caller), key)] = (path, canon, status, body)
        return state, list(lines)

    # ---- the request --------------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, headers, raw: bytes):
        """Answer one request: `(status, body bytes, content type)`, durable before it is
        returned."""
        content_type = None
        try:
            with self.lock:
                reply = self._route(method, path, query, headers, raw)
                status, body = reply[:2]
                content_type = reply[2] if len(reply) > 2 else None
                seq = self.journal.mark
        except ApiError as refusal:
            status, body, seq = refusal.status, dump(refusal.body()), self.journal.mark
        except Exception:  # pylint: disable=broad-exception-caught
            traceback.print_exc(file=sys.stderr)
            refusal = ApiError(500, "internal_error", "the service failed")
            status, body, seq = 500, dump(refusal.body()), self.journal.mark
        self.journal.wait(seq)
        return status, body, content_type

    def _route(self, method, path, query, headers, raw):
        parts = tuple(path.split("/"))
        if len(parts) == 3 and parts[:2] == ("", "_test"):
            return self._test_endpoint(method, parts[2], raw)
        if path == "/health":
            self._allow(method, ("GET",))
            return 200, dump({"status": "ok"})
        if path == "/dashboard":
            self._allow(method, ("GET",))
            return 200, PAGE, HTML
        route = self._find(method, parts)
        caller = self._authenticate(headers)
        if caller[0] not in route.roles:
            raise ApiError(403, "forbidden", "this token may not make this call")
        ids = route.resolve(self.state, caller, parts)
        if route.read is not None:
            return 200, dump(route.read(self.state, caller, ids, query))
        return self._mutate(caller, path, route.mutation, ids, headers, raw)

    @staticmethod
    def _allow(method, allowed):
        if method not in allowed:
            raise ApiError(405, "method_not_allowed", "use " + "/".join(allowed))

    def _find(self, method, parts):
        for pattern, methods in self.routes:
            if len(pattern) == len(parts) and all(
                    p in (q, "{id}") for p, q in zip(pattern, parts)):
                self._allow(method, tuple(methods))
                return methods[method]
        raise not_found("no such endpoint")

    def _authenticate(self, headers):
        value = headers.get("Authorization")
        if value is None or self.state is None:
            raise ApiError(401, "unauthenticated", "a bearer token is required")
        scheme, _, token = value.partition(" ")
        caller = self.state.callers.get(token) if scheme.lower() == "bearer" else None
        if caller is None:
            raise ApiError(401, "unauthenticated", "the token is not known")
        return caller

    # ---- retries and state changes ------------------------------------------------------

    def _mutate(self, caller, path, mutation, ids, headers, raw):
        body = validation.parse_json(raw)
        given = mutation.validate(body, ids)
        key = headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= 200:
            raise invalid("Idempotency-Key is 1 to 200 characters")
        state = self.state
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        stored = state.responses.get((caller, key))
        if stored is not None:
            if stored[0] != path or stored[1] != canon:
                raise conflict("idempotency_key_reuse", "this key was used for another request")
            return stored[2], dump(stored[3])
        event = None
        try:
            if given["day"] < mutation.earliest(state):
                raise conflict("stale_time", "the day is too long before the highest accepted day")
            event = mutation.check(state, given, caller)
            state.apply(event)
            status, answer = mutation.status, mutation.respond(state, given, event)
        except ApiError as refusal:
            status, answer = refusal.status, refusal.body()
        self._record(event, [list(caller), key, path, canon, status, answer])
        return status, dump(answer)

    def _record(self, event, stored):
        """Journal an answer and the event behind it; the caller waits for durability."""
        line = json.dumps({"e": event, "i": stored}, separators=(",", ":"))
        self.journal.append(line)
        self.lines.append(line)
        caller, key, path, canon, status, body = stored
        self.state.responses[(tuple(caller), key)] = (path, canon, status, body)

    # ---- test endpoints -----------------------------------------------------------------

    def _test_endpoint(self, method, name, raw):
        if name == "reset":
            self._allow(method, ("POST",))
            return self._reset(raw)
        if name == "import":
            self._allow(method, ("POST",))
            return self._import(raw)
        if name == "export":
            self._allow(method, ("GET",))
            return 200, self._export()
        raise not_found("no such endpoint")

    def _reset(self, raw):
        body = validation.parse_json(raw)
        check_reset(body)
        line = json.dumps({"e": {"t": "reset", "body": body}}, separators=(",", ":"))
        state = State(body)
        self.journal.replace([line])
        self.state, self.lines = state, [line]
        return 204, b""

    def _export(self) -> bytes:
        return ('{"format":"%s","entries":[%s],"digest":"%s"}' % (
            FORMAT, ",".join(self.lines), seal(self.lines))).encode()

    def _import(self, raw):
        """Restore from an export. The whole document is verified before anything changes:
        its fields, its digest (so no entry was edited, dropped, added or reordered) and a
        full replay into a fresh state."""
        try:
            document = validation.fields(validation.parse_json(raw),
                                         ("format", "entries", "digest"), what="the document")
            entries = document["entries"]
            if document["format"] not in SEAL_KEYS or not isinstance(entries, list) \
                    or not isinstance(document["digest"], str):
                raise ValueError("not an export of this service")
            if not all(isinstance(entry, dict) and "e" in entry and set(entry) <= {"e", "i"}
                       for entry in entries):
                raise ValueError("an entry is malformed")
            lines = [json.dumps(entry, separators=(",", ":")) for entry in entries]
            if not hmac.compare_digest(seal(lines, document["format"]), document["digest"]):
                raise ValueError("the digest does not match the entries")
            if entries:
                first = entries[0]["e"]
                if not isinstance(first, dict) or first.get("t") != "reset":
                    raise ValueError("an export starts with a reset")
                check_reset(first["body"])
            state, kept = self._replay(lines)
            if document["format"] != FORMAT:
                for name in (("floor", "cutoff") if document["format"] in PAST_UNKNOWN
                             else ("cutoff",)):
                    line = json.dumps({"e": {"t": name, "day": state.day}},
                                      separators=(",", ":"))
                    state.apply(json.loads(line)["e"])
                    kept.append(line)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError,
                ApiError) as problem:
            raise invalid("the document is not an export of this service: %s" % problem) \
                from None
        self.journal.replace(kept)
        self.state, self.lines = state, kept
        return 204, b""


def check_reset(body):
    """Validate a `/_test/reset` body (section 4); 422 otherwise."""
    given = validation.fields(body, ("teams", "deployments", "feed_token", "scanner_token",
                                     "ops_token"))
    tokens = [validation.non_empty_text(given[name], name)
              for name in ("feed_token", "scanner_token", "ops_token")]
    if not isinstance(given["teams"], list) or not isinstance(given["deployments"], list):
        raise invalid("teams and deployments are lists")
    team_ids = set()
    for team in given["teams"]:
        validation.fields(team, ("team_id", "token"), what="a team")
        team_id = validation.ident(team["team_id"], "team_id")
        if team_id in team_ids:
            raise invalid("team ids are unique")
        team_ids.add(team_id)
        tokens.append(validation.non_empty_text(team["token"], "a token"))
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens are unique")
    seen = set()
    for row in given["deployments"]:
        validation.fields(row, ("deployment_id", "team_id", "criticality", "windows"),
                          what="a deployment")
        deployment_id = validation.ident(row["deployment_id"], "deployment_id")
        if deployment_id in seen:
            raise invalid("deployment ids are unique")
        seen.add(deployment_id)
        if validation.ident(row["team_id"], "team_id") not in team_ids:
            raise invalid("a deployment names an unknown team")
        validation.criticality(row["criticality"])
        validation.windows(row["windows"])
