"""Stage 2 unit tests: ecosystems, yanks, freezes, shared slots, the dashboard page and the
import of a stage-1 export. Run with `python -m unittest discover -s tests` from stage-2."""
import json
import unittest

from test_service import fresh
from exposure.service import Service, seal


def release(client, ecosystem, package, *versions):
    for version in versions:
        body = {"ecosystem": ecosystem, "package": package, "version": version, "day": 0}
        assert client.post("/releases", "feed", body)[0] == 201, (ecosystem, version)


def advise(client, ecosystem, package, introduced, fixed, advisory_id="A1", **changes):
    body = {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": 50,
            "likelihood": 10, "day": 0, **changes}
    return client.post("/advisories", "feed", body)


def scan(client, deployment, day, *running):
    packages = [{"ecosystem": e, "package": p, "version": v} for e, p, v in running]
    return client.post("/deployments/%s/scans" % deployment, "scan",
                       {"day": day, "packages": packages})


class Ecosystems(unittest.TestCase):
    def setUp(self):
        self.c = fresh()

    def test_a_package_is_its_ecosystem_and_name(self):
        release(self.c, "wren", "libz", "1.0.0", "1.1.0")
        self.assertEqual(self.c.post("/releases", "feed", {"package": "libz", "version": "1.0.0",
                                                           "day": 0}), (201, {"release": {
                                                               "ecosystem": "plain",
                                                               "package": "libz",
                                                               "version": "1.0.0", "day": 0,
                                                           "requires": []}}))
        advise(self.c, "wren", "libz", None, "1.1.0")
        status, body = scan(self.c, "d1", 0, ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"))
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"]["packages"], [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        rows = self.c.get("/exposures", "ops")[1]["exposures"]
        self.assertEqual([(r["ecosystem"], r["package"]) for r in rows], [("wren", "libz")])
        self.assertEqual(self.c.get("/advisories/A1", "ops")[1]["advisory"]["ecosystem"], "wren")

    def test_validation(self):
        for body in ({"ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 0},
                     {"ecosystem": None, "package": "libz", "version": "1.0.0", "day": 0},
                     {"ecosystem": "heron", "package": "libz", "version": "1.0.0.0.0.0", "day": 0},
                     {"ecosystem": "wren", "package": "libz", "version": "1.0", "day": 0},
                     {"ecosystem": "wren", "package": "libz", "version": "1.0.0-01", "day": 0},
                     {"ecosystem": "crane", "package": "libz", "version": "1.2-3-4", "day": 0},
                     {"ecosystem": "crane", "package": "libz", "version": "1." + "0" * 64,
                      "day": 0},
                     {"ecosystem": "plain", "package": "libz", "version": "1.0.0-rc.1",
                      "day": 0}):
            self.assertEqual(self.c.post("/releases", "feed", body)[0], 422, body)
        self.assertEqual(self.c.post("/releases", "feed", {
            "ecosystem": "crane", "package": "libz", "version": "2:0.9~rc1-1", "day": 0})[0], 201)
        self.assertEqual(advise(self.c, "plain", "libz", "1.0.0", "1.0.0")[0], 422)
        self.assertEqual(advise(self.c, "wren", "libz", "1.0.0", "1.0.0+b.1")[0], 422)
        self.assertEqual(self.c.get("/exposures", "ops", ecosystem="pip")[0], 422)

    def test_the_same_version_written_two_ways(self):
        release(self.c, "heron", "libz", "2.0")
        status, body = self.c.post("/releases", "feed", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0})
        self.assertEqual((status, body["error"]["code"]), (409, "already_released"))
        status, body = scan(self.c, "d1", 0, ("heron", "libz", "2.0.0"))
        self.assertEqual(body["deployment"]["packages"][0]["version"], "2.0.0")
        self.assertEqual(scan(self.c, "d1", 0, ("heron", "libz", "2.1"))[1]["error"]["code"],
                         "unknown_release")

    def test_versions_compare_in_their_ecosystem(self):
        for ecosystem, older, newer in (("plain", "1.9.0", "1.10.0"),
                                        ("wren", "2.0.0-rc.1", "2.0.0"),
                                        ("heron", "9.0", "1!0.1"),
                                        ("crane", "1.0~rc1-1", "1.0-1")):
            c = fresh()
            release(c, ecosystem, "libz", older, newer)
            advise(c, ecosystem, "libz", None, newer)
            scan(c, "d1", 0, (ecosystem, "libz", older))
            scan(c, "d3", 0, (ecosystem, "libz", newer))
            rows = c.get("/exposures", "ops")[1]["exposures"]
            self.assertEqual([r["deployment_id"] for r in rows], [("d1")], ecosystem)

    def test_exposure_filter_by_ecosystem(self):
        release(self.c, "wren", "libz", "1.0.0", "1.1.0")
        release(self.c, "crane", "libz", "1.0-1", "1.0-2")
        advise(self.c, "wren", "libz", None, "1.1.0", "A1")
        advise(self.c, "crane", "libz", None, "1.0-2", "A2")
        scan(self.c, "d1", 0, ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0-1"))
        rows = self.c.get("/exposures", "ops", ecosystem="crane")[1]["exposures"]
        self.assertEqual([(r["advisory_id"], r["ecosystem"]) for r in rows], [("A2", "crane")])
        self.assertEqual(len(self.c.get("/exposures", "ops")[1]["exposures"]), 2)


class SlotsYanksFreezes(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        release(self.c, "crane", "libq", "1.0-1", "1.0-2")
        advise(self.c, "crane", "libq", None, "1.0-2")
        for deployment in ("d1", "d2", "d3"):
            scan(self.c, deployment, 0, ("crane", "libq", "1.0-1"))

    def plan(self, day, slots):
        return self.c.post("/plans", "ops", {"day": day, "slots": slots})

    def test_upgrades_to_one_version_share_a_slot(self):
        status, body = self.plan(0, 1)
        self.assertEqual(status, 201)
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                          for u in body["plan"]["upgrades"]],
                         [("d1", "crane", "libq", "1.0-2"), ("d2", "crane", "libq", "1.0-2"),
                          ("d3", "crane", "libq", "1.0-2")])

    def test_plain_upgrades_take_a_slot_each(self):
        c = fresh()
        libz = ("plain", "libz", "1.0.0", "1.2.0")
        release(c, libz[0], libz[1], libz[2], libz[3])
        advise(c, "plain", "libz", "1.0.0", "1.2.0")
        for deployment in ("d1", "d2", "d3"):
            scan(c, deployment, 0, ("plain", "libz", "1.0.0"))
        status, body = c.post("/plans", "ops", {"day": 0, "slots": 2})
        self.assertEqual(len(body["plan"]["upgrades"]), 2)

    def test_a_yank_is_never_planned_and_is_answered_as_released(self):
        release(self.c, "crane", "libq", "1.0-3", "1.0-4")
        status, body = self.c.post("/yanks", "feed", {
            "ecosystem": "crane", "package": "libq", "version": "0:1.0-4", "day": 0})
        self.assertEqual(status, 200)
        self.assertEqual(body, {"yank": {"ecosystem": "crane", "package": "libq",
                                         "version": "1.0-4", "day": 0}})
        again = self.c.post("/yanks", "feed", {"ecosystem": "crane", "package": "libq",
                                               "version": "1.0-4", "day": 1})
        self.assertEqual(again[1]["error"]["code"], "already_yanked")
        unknown = self.c.post("/yanks", "feed", {"ecosystem": "crane", "package": "libq",
                                                 "version": "9.9", "day": 1})
        self.assertEqual((unknown[0], unknown[1]["error"]["code"]), (409, "unknown_release"))
        self.assertEqual(self.c.post("/yanks", "scan", {"package": "libq", "version": "1.0-1",
                                                        "day": 1})[0], 403)
        upgrades = self.plan(2, 5)[1]["plan"]["upgrades"]
        self.assertEqual({u["version"] for u in upgrades}, {"1.0-3"})
        self.assertEqual(scan(self.c, "d1", 2, ("crane", "libq", "1.0-4"))[0], 200)

    def test_a_freeze_keeps_a_deployment_out_of_plans(self):
        status, body = self.c.post("/freezes", "tt1", {"deployment_id": "d1", "from": 0,
                                                       "until": 2, "day": 0})
        self.assertEqual((status, body), (201, {"freeze": {
            "deployment_id": "d1", "from": 0, "until": 2, "day": 0}}))
        self.assertEqual(self.c.post("/freezes", "tt1", {"deployment_id": "d2", "from": 0,
                                                         "until": 0, "day": 0})[0], 404)
        self.assertEqual(self.c.post("/freezes", "ops", {"deployment_id": "zz", "from": 0,
                                                         "until": 0, "day": 0})[0], 404)
        self.assertEqual(self.c.post("/freezes", "feed", {"deployment_id": "d1", "from": 0,
                                                          "until": 0, "day": 0})[0], 403)
        for bad in ({"from": 0, "until": 2, "day": 1}, {"from": 3, "until": 2, "day": 0}):
            self.assertEqual(self.c.post("/freezes", "ops", {"deployment_id": "d1", **bad})[0],
                             422, bad)
        ids = lambda plan: [u["deployment_id"] for u in plan["plan"]["upgrades"]]
        self.assertEqual(ids(self.plan(0, 5)[1]), ["d2", "d3"])

    def test_freeze_ends(self):
        self.c.post("/freezes", "ops", {"deployment_id": "d3", "from": 1, "until": 3, "day": 0})
        plan = self.plan(2, 5)[1]["plan"]["upgrades"]
        self.assertNotIn("d3", [u["deployment_id"] for u in plan])
        plan = self.plan(4, 5)[1]["plan"]["upgrades"]
        self.assertIn("d3", [u["deployment_id"] for u in plan])


class Pages(unittest.TestCase):
    def test_dashboard_is_served_without_a_token_and_loads_nothing_else(self):
        service = Service()
        status, body, content_type = service.handle("GET", "/dashboard", {}, {}, b"")
        self.assertEqual((status, content_type), (200, "text/html; charset=utf-8"))
        page = body.decode()
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh",
                       "dashboard-error", "summary-day", "summary-open-exposures",
                       "summary-overdue", "summary-exploited-open", "summary-risk",
                       "exposures-ecosystem", '"exposures"'):
            self.assertIn(testid, page)
        for external in ("http://", "https://", "//cdn", "src="):
            self.assertNotIn(external, page)


def as_stage_one(value):
    """What the stage-1 service wrote: no ecosystem anywhere, scan packages keyed by name."""
    if isinstance(value, dict):
        return {(k.removeprefix("plain/") if isinstance(k, str) else k): as_stage_one(v)
                for k, v in value.items() if k not in ("ecosystem", "requires")}
    if isinstance(value, list):
        return [as_stage_one(v) for v in value]
    return value


class StageOneExport(unittest.TestCase):
    def test_a_stage_one_export_is_imported(self):
        one = fresh()
        for version in ("1.0.0", "1.2.0"):
            one.post("/releases", "feed", {"package": "libz", "version": version, "day": 0},
                     key="K" + version)
        advise(one, "plain", "libz", "1.0.0", "1.2.0")
        scan(one, "d1", 1, ("plain", "libz", "1.0.0"))
        first = one.post("/plans", "ops", {"day": 1, "slots": 2}, key="P")
        document = one.call("GET", "/_test/export")[1]
        entries = as_stage_one(document["entries"])
        lines = [json.dumps(entry, separators=(",", ":")) for entry in entries]
        old = {"format": "exposure-journal/1", "entries": entries,
               "digest": seal(lines, "exposure-journal/1")}
        c = fresh()
        self.assertEqual(c.call("POST", "/_test/import", body=old)[0], 204)
        rows = c.get("/exposures", "ops")[1]["exposures"]
        self.assertEqual([(r["ecosystem"], r["package"], r["version"]) for r in rows],
                         [("plain", "libz", "1.0.0")])
        self.assertEqual(c.get("/summary", "ops")[1]["day"], 1)
        self.assertEqual(c.post("/plans", "ops", {"day": 1, "slots": 2}, key="P"), first)
        again = c.post("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0},
                       key="K1.0.0")
        self.assertEqual(again, (201, {"release": {"package": "libz", "version": "1.0.0",
                                                   "day": 0}}))      # exactly as stage 1 sent it
        reuse = c.post("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 5},
                       key="K1.0.0")
        self.assertEqual(reuse[1]["error"]["code"], "idempotency_key_reuse")
        wrong = dict(old, digest=seal(lines, "exposure-journal/2"))
        self.assertEqual(c.call("POST", "/_test/import", body=wrong)[0], 422)


if __name__ == "__main__":
    unittest.main()
