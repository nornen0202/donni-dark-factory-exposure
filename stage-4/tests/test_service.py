"""Unit tests of the service without HTTP: `python -m unittest discover -s tests` from stage-1."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from exposure.journal import Journal  # noqa: E402
from exposure.service import Service  # noqa: E402

FLEET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": list(range(7))},
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}
RANGE = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


class Client:
    """Calls a `Service` the way the HTTP front does."""

    def __init__(self, service):
        self.service = service
        self.count = 0

    def call(self, method, path, token=None, body=None, key=None, raw=None, query=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key is not False and method == "POST" and path.split("/")[1] != "_test":
            self.count += 1
            headers["Idempotency-Key"] = key or "k%d" % self.count
        data = raw if raw is not None else json.dumps(body).encode() if body is not None else b""
        status, payload, _ = self.service.handle(method, path, query or {}, headers, data)
        return status, (json.loads(payload) if payload else None)

    def get(self, path, token, **query):
        return self.call("GET", path, token, query={k: [str(v)] for k, v in query.items()})

    def post(self, path, token, body=None, **kw):
        return self.call("POST", path, token, body, **kw)


def fresh(journal=None):
    service = Service(journal)
    service.start()
    client = Client(service)
    assert client.post("/_test/reset", None, FLEET)[0] == 204
    return client


def libz(client, versions=("1.0.0", "1.1.0", "1.2.0")):
    for version in versions:
        assert client.post("/releases", "feed",
                           {"package": "libz", "version": version, "day": 0})[0] == 201


def advisory(client, advisory_id="A1", day=0, **changes):
    body = {"advisory_id": advisory_id, "package": "libz", "ranges": RANGE, "severity": 75,
            "likelihood": 100, "day": day, **changes}
    return client.post("/advisories", "feed", body)


def scan(client, deployment, day=0, **running):
    packages = [{"package": p, "version": v} for p, v in sorted(running.items())]
    return client.post("/deployments/%s/scans" % deployment, "scan",
                       {"day": day, "packages": packages})


class RequestOrder(unittest.TestCase):
    def setUp(self):
        self.c = fresh()

    def test_token_then_role_then_path_then_body(self):
        self.assertEqual(self.c.post("/releases", None, {})[0], 401)
        self.assertEqual(self.c.post("/releases", "nope", {})[0], 401)
        self.assertEqual(self.c.post("/releases", "tt1", {})[0], 403)
        self.assertEqual(self.c.post("/deployments/zz/scans", "scan", {"bad": 1})[0], 404)
        self.assertEqual(self.c.post("/deployments/d1/scans", "scan", {"bad": 1})[0], 422)
        self.assertEqual(self.c.get("/deployments/d2", "tt1")[0], 404)
        self.assertEqual(self.c.get("/deployments/d1", "tt1")[0], 200)
        self.assertEqual(self.c.get("/summary", "tt1")[0], 403)
        self.assertEqual(self.c.get("/advisories/A1", "feed")[0], 403)

    def test_validation(self):
        bad = [{"package": "libz", "version": "1.2", "day": 0},
               {"package": "libz", "version": "01.2.0", "day": 0},
               {"package": "libz", "version": "1.2.0", "day": -1},
               {"package": "libz", "version": "1.2.0", "day": True},
               {"package": "Libz", "version": "1.2.0", "day": 0},
               {"package": "libz", "version": "1.2.0", "day": 0, "extra": 1},
               {"package": "libz", "version": "1.2.0"},
               {"package": "libz", "version": "1234567890.0.0", "day": 0}]
        for body in bad:
            self.assertEqual(self.c.post("/releases", "feed", body)[0], 422, body)
        self.assertEqual(self.c.post("/releases", "feed", raw=b"[1]")[0], 422)
        self.assertEqual(self.c.post("/releases", "feed", raw=b"{")[0], 422)
        self.assertEqual(self.c.post("/releases", "feed",
                                     {"package": "libz", "version": "1.2.0", "day": 0},
                                     key=False)[0], 422)
        self.assertEqual(self.c.post("/releases", "feed",
                                     {"package": "libz", "version": "1.2.0", "day": 0},
                                     key="x" * 201)[0], 422)

    def test_release_twice(self):
        libz(self.c, ("1.0.0",))
        status, body = self.c.post("/releases", "feed",
                                   {"package": "libz", "version": "1.0.0", "day": 1})
        self.assertEqual((status, body["error"]["code"]), (409, "already_released"))

    def test_advisory_validation(self):
        for changes in ({"severity": 101}, {"likelihood": 1001}, {"ranges": []},
                        {"ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]},
                        {"ranges": [{"introduced": "1.0.0"}]},
                        {"ranges": [{"introduced": None, "fixed": None, "x": 1}]}):
            self.assertEqual(advisory(self.c, **changes)[0], 422, changes)
        self.assertEqual(advisory(self.c, ranges=[{"introduced": None, "fixed": None}])[0], 201)
        self.assertEqual(advisory(self.c)[1]["error"]["code"], "already_exists")


class Retries(unittest.TestCase):
    def setUp(self):
        self.c = fresh()

    def test_same_key_same_body_returns_first_response(self):
        body = {"package": "libz", "version": "1.0.0", "day": 2}
        first = self.c.post("/releases", "feed", body, key="K")
        again = self.c.post("/releases", "feed", body, key="K")
        self.assertEqual(first, again)
        self.assertEqual(first[0], 201)
        self.assertEqual(self.c.get("/summary", "ops")[1]["day"], 2)

    def test_reuse_with_other_body_or_path(self):
        self.c.post("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}, key="K")
        status, body = self.c.post("/releases", "feed",
                                   {"package": "libz", "version": "1.1.0", "day": 0}, key="K")
        self.assertEqual((status, body["error"]["code"]), (409, "idempotency_key_reuse"))
        status, body = advisory(self.c)
        self.assertEqual(status, 201)
        status, body = self.c.post("/advisories/A1/exploited", "feed", {"day": 0}, key="K")
        self.assertEqual((status, body["error"]["code"]), (409, "idempotency_key_reuse"))

    def test_a_refusal_is_repeated_and_a_retry_beats_stale_time(self):
        libz(self.c)
        bad = [{"package": "libz", "version": "9.9.9"}]
        first = self.c.post("/deployments/d1/scans", "scan", {"day": 5, "packages": bad}, key="S")
        self.assertEqual(first[1]["error"]["code"], "unknown_release")
        self.c.post("/releases", "feed", {"package": "libz", "version": "9.9.9", "day": 5})
        again = self.c.post("/deployments/d1/scans", "scan", {"day": 5, "packages": bad}, key="S")
        self.assertEqual(first, again)
        self.c.post("/releases", "feed", {"package": "libz", "version": "9.9.8", "day": 9})
        self.assertEqual(self.c.post("/deployments/d1/scans", "scan",
                                     {"day": 5, "packages": bad}, key="S"), first)
        stale = self.c.post("/releases", "feed",
                            {"package": "libz", "version": "9.9.7", "day": 3})
        self.assertEqual((stale[0], stale[1]["error"]["code"]), (409, "stale_time"))

    def test_keys_belong_to_the_caller_not_the_token(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.c.post("/releases", "feed", body, key="K")
        self.assertEqual(self.c.post("/tokens", "ops", {"role": "feed", "token": "feed2",
                                                        "day": 0})[0], 200)
        self.assertEqual(self.c.post("/releases", "feed", body, key="K")[0], 401)
        self.assertEqual(self.c.post("/releases", "feed2", body, key="K"), first)

    def test_tokens(self):
        self.assertEqual(self.c.post("/tokens", "ops", {"team_id": "t1", "token": "tt2",
                                                        "day": 0})[1]["error"]["code"],
                         "token_taken")
        status, body = self.c.post("/tokens", "ops", {"team_id": "t1", "token": "new", "day": 4})
        self.assertEqual((status, body), (200, {"token": {"team_id": "t1", "day": 4}}))
        self.assertEqual(self.c.get("/deployments/d1", "tt1")[0], 401)
        self.assertEqual(self.c.get("/deployments/d1", "new")[0], 200)
        self.assertEqual(self.c.post("/tokens", "ops", {"team_id": "t1", "token": "tt1",
                                                        "day": 4})[1]["error"]["code"],
                         "token_taken")
        self.assertEqual(self.c.post("/tokens", "ops", {"team_id": "zz", "token": "q",
                                                        "day": 4})[0], 404)
        for body in ({"token": "q", "day": 4}, {"team_id": "t1", "role": "feed", "token": "q",
                                                "day": 4}, {"role": "ops", "token": "q",
                                                            "day": 4}):
            self.assertEqual(self.c.post("/tokens", "ops", body)[0], 422, body)


class Exposures(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)

    def test_scan_opens_and_closes(self):
        self.assertEqual(scan(self.c, "d1", 1, libz="1.0.0")[0], 200)
        self.assertEqual(advisory(self.c, day=2)[0], 201)
        rows = self.c.get("/exposures", "ops")[1]
        self.assertEqual(rows["has_more"], False)
        self.assertEqual(rows["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"], "opened_day": 2, "fix_by": 32,
            "exploited": False, "overdue": False, "accepted_until": None}])
        scan(self.c, "d1", 3, libz="1.1.0")
        self.assertEqual(self.c.get("/exposures", "ops")[1]["exposures"][0]["opened_day"], 2)
        scan(self.c, "d1", 4, libz="1.2.0")
        self.assertEqual(self.c.get("/exposures", "ops")[1]["exposures"], [])
        scan(self.c, "d1", 5, libz="1.0.0")
        self.assertEqual(self.c.get("/exposures", "ops")[1]["exposures"][0]["opened_day"], 5)

    def test_summary_and_overdue(self):
        scan(self.c, "d1", 0, libz="1.0.0")
        advisory(self.c, day=0, severity=95)
        self.c.post("/advisories/A1/exploited", "feed", {"day": 3})
        self.assertEqual(self.c.get("/summary", "ops")[1], {
            "day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
            "risk": 3 * 95 * 10})
        self.c.post("/deployments/d1/changes", "ops", {"day": 8, "criticality": 5})
        self.assertEqual(self.c.get("/summary", "ops")[1]["risk"], 5 * 95 * 10 * 5)
        self.assertTrue(self.c.get("/exposures", "ops")[1]["exposures"][0]["overdue"])

    def test_paging_and_visibility(self):
        advisory(self.c, "A1")
        advisory(self.c, "A2")
        for deployment in ("d1", "d2", "d3"):
            scan(self.c, deployment, 0, libz="1.0.0")
        everything = self.c.get("/exposures", "ops")[1]["exposures"]
        keys = [(r["deployment_id"], r["advisory_id"]) for r in everything]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), 6)
        page = self.c.get("/exposures", "ops", limit=2, after="d1/A2")[1]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]],
                         [("d2", "A1"), ("d2", "A2")])
        self.assertTrue(page["has_more"])
        self.assertFalse(self.c.get("/exposures", "ops", limit=2, after="d3/A1")[1]["has_more"])
        self.assertEqual(len(self.c.get("/exposures", "tt1")[1]["exposures"]), 4)
        self.assertEqual(self.c.get("/exposures", "tt1", deployment_id="d2")[0], 404)
        self.assertEqual(self.c.get("/exposures", "ops", deployment_id="dx")[0], 404)
        for bad in ({"limit": 0}, {"limit": 501}, {"limit": "a"}, {"after": "d1"},
                    {"after": "d1/a/b"}):
            self.assertEqual(self.c.get("/exposures", "ops", **bad)[0], 422, bad)

    def test_scan_is_atomic_and_strict(self):
        scan(self.c, "d1", 1, libz="1.0.0")
        status, body = self.c.post("/deployments/d1/scans", "scan", {"day": 2, "packages": [
            {"package": "libz", "version": "1.1.0"}, {"package": "libq", "version": "1.0.0"}]})
        self.assertEqual((status, body["error"]["code"]), (409, "unknown_release"))
        deployment = self.c.get("/deployments/d1", "ops")[1]["deployment"]
        self.assertEqual((deployment["packages"], deployment["last_scan_day"]),
                         ([{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], 1))
        twice = [{"package": "libz", "version": "1.0.0"}] * 2
        self.assertEqual(self.c.post("/deployments/d1/scans", "scan",
                                     {"day": 2, "packages": twice})[0], 422)
        self.assertEqual(scan(self.c, "d1", 2)[0], 200)
        self.assertEqual(self.c.get("/deployments/d1", "ops")[1]["deployment"]["packages"], [])

    def test_stale_time_changes_nothing(self):
        self.assertEqual(self.c.post("/releases", "feed", {"package": "libz",
                                                           "version": "9.0.0", "day": 20})[0], 201)
        scan(self.c, "d1", 20, libz="1.0.0")
        status, body = scan(self.c, "d1", 5, libz="1.2.0")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.c.get("/deployments/d1", "ops")[1]["deployment"]["packages"][0][
            "version"], "1.0.0")
        self.assertEqual(scan(self.c, "d1", 20, libz="1.1.0")[0], 200)
        status, body = self.c.post("/releases", "feed", {"package": "libz", "version": "9.0.1",
                                                         "day": 19})
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))


class Plans(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        advisory(self.c, severity=40)
        for deployment in ("d1", "d2", "d3"):
            scan(self.c, deployment, 0, libz="1.0.0")

    def plan(self, day, slots):
        status, body = self.c.post("/plans", "ops", {"day": day, "slots": slots})
        return status, body

    def test_windows_slots_and_rule_four(self):
        status, body = self.plan(0, 2)
        self.assertEqual(status, 201)
        self.assertEqual(body["plan"]["day"], 0)
        self.assertEqual(len(body["plan"]["upgrades"]), 2)
        self.assertEqual(body["plan"]["upgrades"][0]["version"], "1.2.0")
        status, body = self.plan(1, 5)
        self.assertEqual([u["deployment_id"] for u in body["plan"]["upgrades"]], ["d3"])
        self.assertEqual(self.plan(1, 5)[1]["error"]["code"], "already_planned")
        self.assertEqual(self.plan(0, 5)[1]["error"]["code"], "stale_time")
        self.assertEqual(self.plan(2, 0)[1]["plan"]["upgrades"], [])
        self.assertEqual(self.plan(3, 1001)[0], 422)
        self.assertEqual(self.plan(3, 1000)[0], 201)

    def test_a_plan_changes_nothing_that_runs(self):
        before = self.c.get("/deployments/d3", "ops")[1]
        self.plan(0, 9)
        self.assertEqual(self.c.get("/deployments/d3", "ops")[1], before)
        self.assertEqual(len(self.c.get("/exposures", "ops")[1]["exposures"]), 3)

    def test_picks_the_version_that_leaves_least_exposure(self):
        self.c.post("/releases", "feed", {"package": "libz", "version": "1.3.0", "day": 0})
        advisory(self.c, "A2", ranges=[{"introduced": "1.2.0", "fixed": "1.3.0"}], severity=90)
        upgrades = self.plan(0, 3)[1]["plan"]["upgrades"]
        self.assertEqual({u["version"] for u in upgrades}, {"1.3.0"})


class NothingToClose(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        for deployment in ("d1", "d2", "d3"):
            scan(self.c, deployment, 0, libz="1.0.0")

    def test_without_an_exposure_nothing_is_upgraded(self):
        self.assertEqual(self.c.post("/plans", "ops", {"day": 0, "slots": 5})[1]["plan"][
            "upgrades"], [])

    def test_no_upgrade_opens_an_exposure_it_could_avoid(self):
        advisory(self.c, "A9", ranges=[{"introduced": "1.2.0", "fixed": None}])
        advisory(self.c, "A1", ranges=[{"introduced": None, "fixed": "1.1.0"}])
        upgrades = self.c.post("/plans", "ops", {"day": 0, "slots": 3})[1]["plan"]["upgrades"]
        self.assertEqual({u["version"] for u in upgrades}, {"1.1.0"})


class Persistence(unittest.TestCase):
    def test_restart_replays_everything(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "journal.log")
            service = Service(Journal(path))
            service.start()
            client = Client(service)
            client.post("/_test/reset", None, FLEET)
            libz(client)
            advisory(client)
            scan(client, "d1", 0, libz="1.0.0")
            first = client.post("/plans", "ops", {"day": 0, "slots": 3}, key="P")
            exposures = client.get("/exposures", "ops")
            with open(path, "ab") as handle:
                handle.write(b'{"e":{"t":"rel')              # a torn write, never answered
            again = Service(Journal(path))
            again.start()
            other = Client(again)
            self.assertEqual(other.get("/exposures", "ops"), exposures)
            self.assertEqual(other.post("/plans", "ops", {"day": 0, "slots": 3}, key="P"), first)
            self.assertEqual(other.get("/summary", "ops")[1]["day"], 0)
            self.assertEqual(other.post("/plans", "ops", {"day": 0, "slots": 4})[1]["error"]
                             ["code"], "already_planned")

    def test_export_and_import(self):
        one = fresh()
        libz(one)
        advisory(one)
        scan(one, "d1", 0, libz="1.0.0")
        one.post("/tokens", "ops", {"role": "scanner", "token": "scan2", "day": 1})
        one.post("/plans", "ops", {"day": 1, "slots": 2})
        status, document = one.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        two = fresh()
        two.post("/releases", "feed", {"package": "other", "version": "1.0.0", "day": 0})
        self.assertEqual(two.call("POST", "/_test/import", body=document)[0], 204)
        for path, token in (("/exposures", "ops"), ("/summary", "ops"),
                            ("/deployments/d1", "ops")):
            self.assertEqual(two.get(path, token), one.get(path, token))
        self.assertEqual(two.post("/plans", "ops", {"day": 1, "slots": 2})[1]["error"]["code"],
                         "already_planned")
        self.assertEqual(two.get("/deployments/d1", "scan")[0], 401)
        before = two.get("/summary", "ops")
        for junk in ({}, [], {"format": "x", "entries": []}, {"entries": 3}):
            self.assertEqual(two.call("POST", "/_test/import", body=junk)[0], 422)
        self.assertEqual(two.call("POST", "/_test/import", raw=b"nope")[0], 422)
        self.assertEqual(two.get("/summary", "ops"), before)

    def test_import_refuses_documents_the_service_did_not_produce(self):
        one = fresh()
        libz(one)
        advisory(one)
        scan(one, "d1", 0, libz="1.0.0")
        document = one.call("GET", "/_test/export")[1]
        two = fresh()
        before = two.get("/summary", "ops")
        text = json.dumps(document)
        forged = [{**document, "zz_extra": 1},
                  json.loads(text.replace('"tt2"', '"forged-token"')),
                  json.loads(text.replace('"severity": 75', '"severity": 76')),
                  {**document, "entries": document["entries"][:-1]},
                  {**document, "entries": document["entries"][::-1]},
                  {**document, "entries": [{**document["entries"][0], "zz": 1}]
                   + document["entries"][1:]},
                  {k: v for k, v in document.items() if k != "digest"},
                  {**document, "digest": "0" * 64}]
        for number, bad in enumerate(forged):
            self.assertEqual(two.call("POST", "/_test/import", body=bad)[0], 422, number)
            self.assertEqual(two.get("/summary", "ops"), before, number)
            self.assertEqual(two.get("/deployments/d2", "forged-token")[0], 401, number)
        self.assertEqual(two.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(len(two.get("/exposures", "ops")[1]["exposures"]), 1)
        again = two.call("GET", "/_test/export")[1]
        self.assertEqual(again, document)

    def test_reset_validation(self):
        c = fresh()
        libz(c)
        for broken in ({}, {**FLEET, "ops_token": "feed"}, {**FLEET, "extra": 1},
                       {**FLEET, "deployments": [{**FLEET["deployments"][0], "team_id": "zz"}]},
                       {**FLEET, "deployments": [{**FLEET["deployments"][0], "windows": [1, 1]}]},
                       {**FLEET, "deployments": [{**FLEET["deployments"][0], "criticality": 6}]}):
            self.assertEqual(c.call("POST", "/_test/reset", body=broken)[0], 422)
        self.assertEqual(c.get("/summary", "ops")[0], 200)
        self.assertEqual(c.post("/releases", "feed", {"package": "libz", "version": "1.0.0",
                                                      "day": 0})[1]["error"]["code"],
                         "already_released")


if __name__ == "__main__":
    unittest.main()
