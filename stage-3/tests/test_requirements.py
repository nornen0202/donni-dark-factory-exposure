"""Stage 3 unit tests: requirements, `via`, plans that keep them holding, reading the past and
the import of a stage-2 export. Run with `python -m unittest discover -s tests` from stage-3."""
import json
import os
import tempfile
import unittest

from test_service import Client, fresh
from exposure.journal import Journal
from exposure.service import Service, seal


def need(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def release(client, package, version, *requires, day=0, ecosystem="wren"):
    body = {"ecosystem": ecosystem, "package": package, "version": version, "day": day}
    if requires:
        body["requires"] = list(requires)
    return client.post("/releases", "feed", body)


def advise(client, package="libz", fixed="1.1.0", day=0, advisory_id="A1", **changes):
    return client.post("/advisories", "feed", {
        "advisory_id": advisory_id, "ecosystem": "wren", "package": package,
        "ranges": [{"introduced": None, "fixed": fixed}], "severity": 80, "likelihood": 100,
        "day": day, **changes})


def scan(client, deployment, day, **running):
    return client.post("/deployments/%s/scans" % deployment, "scan", {"day": day, "packages": [
        {"ecosystem": "wren", "package": p, "version": v} for p, v in sorted(running.items())]})


def exposures(client, token="ops", **query):
    return client.get("/exposures", token, **query)[1]["exposures"]


class Requirements(unittest.TestCase):
    def setUp(self):
        self.c = fresh()

    def test_a_release_shows_what_it_requires(self):
        want = [need("libz", "1.0.0", "2.0.0"), need("cli", None, None)]
        status, body = release(self.c, "api", "1.0.0", *want)
        self.assertEqual((status, body["release"]["requires"]), (201, want))
        self.assertEqual(release(self.c, "libz", "1.0.0")[1]["release"]["requires"], [])

    def test_validation(self):
        base = {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0}
        for requires in ([need("api")], [need("libz"), need("libz", "1.0.0")],
                         [need("libz", "1.0")], [need("libz", "2.0.0", "1.0.0")],
                         [need("libz", "1.0.0", "1.0.0")], [need("Bad Name")],
                         [{"package": "libz"}], [{"package": "libz", "range": {"fixed": None}}],
                         [{"package": "libz", "range": {"introduced": None, "fixed": None},
                           "extra": 1}],
                         [need("p%d" % i) for i in range(11)], None, {}, "libz"):
            self.assertEqual(self.c.post("/releases", "feed", {**base, "requires": requires})[0],
                             422, requires)
        self.assertEqual(self.c.post("/releases", "feed", {
            **base, "requires": [need("p%d" % i) for i in range(10)]})[0], 201)
        # bounds are versions of the release's ecosystem
        self.assertEqual(self.c.post("/releases", "feed", {
            "ecosystem": "crane", "package": "api", "version": "1.0-1", "day": 0,
            "requires": [need("libz", "1.0-1", "2:0.1")]})[0], 201)

    def test_via_names_the_top_level_packages(self):
        for version in ("1.0.0", "1.1.0"):
            release(self.c, "libz", version)
        release(self.c, "net", "1.0.0", need("libz", "1.0.0"))
        release(self.c, "api", "1.0.0", need("net"))
        release(self.c, "worker", "1.0.0", need("libz", "1.0.0", "2.0.0"))
        release(self.c, "tool", "1.0.0")
        advise(self.c)
        scan(self.c, "d3", 0, libz="1.0.0", net="1.0.0", api="1.0.0", worker="1.0.0", tool="1.0.0")
        self.assertEqual([(e["package"], e["via"]) for e in exposures(self.c)],
                         [("libz", ["api", "worker"])])
        advise(self.c, "net", "1.0.1", advisory_id="A2")
        advise(self.c, "tool", "1.0.1", advisory_id="A3")
        advise(self.c, "api", "1.0.1", advisory_id="A4")
        by = {e["advisory_id"]: e["via"] for e in exposures(self.c)}
        self.assertEqual(by, {"A1": ["api", "worker"], "A2": ["api"], "A3": ["tool"],
                              "A4": ["api"]})

    def test_a_cycle_has_no_top_level_package(self):
        release(self.c, "a", "1.0.0", need("b"))
        release(self.c, "b", "1.0.0", need("a"))
        advise(self.c, "a", "2.0.0")
        scan(self.c, "d3", 0, a="1.0.0", b="1.0.0")
        self.assertEqual([e["via"] for e in exposures(self.c)], [[]])

    def test_a_requirement_on_what_is_not_run_changes_nothing(self):
        release(self.c, "libz", "1.0.0")
        release(self.c, "api", "1.0.0", need("elsewhere"))
        advise(self.c)
        advise(self.c, "api", "2.0.0", advisory_id="A2")
        scan(self.c, "d3", 0, libz="1.0.0", api="1.0.0")
        self.assertEqual({e["package"]: e["via"] for e in exposures(self.c)},
                         {"libz": ["libz"], "api": ["api"]})


class Plans(unittest.TestCase):
    def setUp(self):
        """The example of the specification: both clients require libz below 1.1.0 and the
        new ones need it from 1.1.0, one below 2.0.0."""
        self.c = fresh()
        for version in ("1.0.0", "1.1.0", "2.0.0"):
            release(self.c, "libz", version)
        release(self.c, "api", "1.0.0", need("libz", None, "1.1.0"))
        release(self.c, "worker", "1.0.0", need("libz", None, "1.1.0"))
        release(self.c, "api", "2.0.0", need("libz", "1.1.0", None))
        release(self.c, "worker", "2.0.0", need("libz", "1.1.0", "2.0.0"))
        advise(self.c)
        scan(self.c, "d3", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")

    def upgrades(self, slots, day=0):
        status, body = self.c.post("/plans", "ops", {"day": day, "slots": slots})
        self.assertEqual(status, 201)
        return sorted((u["package"], u["version"]) for u in body["plan"]["upgrades"])

    def test_a_bundle_closes_what_one_upgrade_would_break(self):
        self.assertEqual(self.upgrades(3), [("api", "2.0.0"), ("libz", "1.1.0"),
                                            ("worker", "2.0.0")])

    def test_nothing_that_breaks_a_requirement_is_planned(self):
        self.assertEqual(self.upgrades(2), [])

    def test_an_upgrade_must_keep_what_is_required_of_it(self):
        scan(self.c, "d2", 0, libz="1.0.0", api="1.0.0")
        self.c.post("/deployments/d2/changes", "ops", {"day": 0, "windows": [0]})
        self.assertEqual(sorted(u[0] for u in self.upgrades(9)), ["api", "api", "libz", "libz",
                                                                   "worker"])

    def test_a_package_must_not_ask_for_what_the_deployment_does_not_run(self):
        release(self.c, "api", "3.0.0", need("other"))
        self.assertNotIn(("api", "3.0.0"), self.upgrades(9))

    def test_slots_are_shared_by_the_bundles_of_many_deployments(self):
        for deployment in ("d1", "d2"):
            scan(self.c, deployment, 0, libz="1.0.0", api="1.0.0", worker="1.0.0")
        self.c.post("/deployments/d1/changes", "ops", {"day": 0, "windows": [0, 1]})
        plan = self.c.post("/plans", "ops", {"day": 0, "slots": 3})[1]["plan"]["upgrades"]
        self.assertEqual(sorted({u["deployment_id"] for u in plan}), ["d1", "d2", "d3"])
        self.assertEqual(len(plan), 9)


class Past(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        for version in ("1.0.0", "1.1.0"):
            release(self.c, "libz", version)
        release(self.c, "api", "1.0.0", need("libz", None, None))
        scan(self.c, "d3", 0, libz="1.0.0")
        advise(self.c, day=1)
        self.c.post("/advisories/A1/exploited", "feed", {"day": 3})
        scan(self.c, "d3", 4, libz="1.0.0", api="1.0.0")
        self.c.post("/deployments/d3/changes", "ops", {"day": 5, "criticality": 5})
        scan(self.c, "d3", 6, libz="1.1.0", api="1.0.0")
        self.c.post("/deployments/d3/changes", "ops", {"day": 7, "windows": [2]})

    def test_the_fleet_as_it_stood(self):
        self.assertEqual(exposures(self.c, as_of=0), [])
        for day, via, version in ((1, ["libz"], "1.0.0"), (3, ["libz"], "1.0.0"),
                                  (4, ["api"], "1.0.0"), (5, ["api"], "1.0.0")):
            rows = exposures(self.c, as_of=day)
            self.assertEqual([(r["via"], r["version"]) for r in rows], [(via, version)], day)
        self.assertEqual(exposures(self.c, as_of=6), [])
        self.assertEqual(exposures(self.c), [])
        row = exposures(self.c, as_of=2)[0]
        self.assertEqual((row["exploited"], row["overdue"], row["opened_day"]),
                         (False, False, 1))
        row = exposures(self.c, as_of=3)[0]
        self.assertEqual((row["exploited"], row["fix_by"]), (True, 31))

    def test_the_summary_as_it_stood(self):
        s = lambda day: self.c.get("/summary", "ops", as_of=day)[1]
        self.assertEqual(s(0), {"day": 0, "open_exposures": 0, "overdue": 0,
                                "exploited_open": 0, "risk": 0})
        self.assertEqual(s(2), {"day": 2, "open_exposures": 1, "overdue": 0,
                                "exploited_open": 0, "risk": 80})
        self.assertEqual(s(3)["risk"], 800)
        self.assertEqual(s(5), {"day": 5, "open_exposures": 1, "overdue": 0,
                                "exploited_open": 1, "risk": 5 * 80 * 10})
        self.assertEqual(s(6), {"day": 6, "open_exposures": 0, "overdue": 0,
                                "exploited_open": 0, "risk": 0})
        self.assertEqual(s(7), self.c.get("/summary", "ops")[1])

    def test_a_deployment_as_it_stood(self):
        d = lambda day: self.c.get("/deployments/d3", "ops", as_of=day)[1]["deployment"]
        self.assertEqual((d(0)["criticality"], d(0)["last_scan_day"]), (1, 0))
        self.assertEqual(d(4)["packages"], [
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        self.assertEqual((d(5)["criticality"], d(5)["last_scan_day"]), (5, 4))
        self.assertEqual(d(6)["packages"][1]["version"], "1.1.0")
        self.assertEqual(d(6)["windows"], list(range(7)))
        self.assertEqual(d(7)["windows"], [2])
        self.assertEqual(self.c.get("/deployments/d3", "ops")[1]["deployment"], d(7))
        self.assertEqual(self.c.get("/deployments/d1", "ops", as_of=3)[1]["deployment"][
            "last_scan_day"], None)
        self.assertEqual(self.c.get("/deployments/d1", "ops", as_of=3)[1]["deployment"][
            "packages"], [])

    def test_a_team_reads_only_its_own_past(self):
        self.assertEqual(self.c.get("/deployments/d2", "tt1", as_of=1)[0], 404)
        self.assertEqual(self.c.get("/deployments/d3", "tt1", as_of=1)[0], 200)
        scan(self.c, "d2", 7, libz="1.0.0")
        self.assertEqual([r["deployment_id"] for r in exposures(self.c, "tt2", as_of=7)],
                         ["d2"])
        self.assertEqual(exposures(self.c, "tt1", as_of=7), [])
        self.assertEqual(self.c.get("/summary", "tt1", as_of=1)[0], 403)

    def test_as_of_is_a_day_the_service_has_reached(self):
        for bad in ("-1", "8", "x", "1.5", "", "1e1", " 1", "99999999999"):
            for path in ("/exposures", "/summary", "/deployments/d3"):
                self.assertEqual(self.c.get(path, "ops", as_of=bad)[0], 422, (path, bad))
        self.assertEqual(self.c.get("/exposures", "ops", as_of=7)[0], 200)
        self.assertEqual(self.c.get("/exposures", "ops", as_of=0)[0], 200)
        status, body = self.c.get("/exposures", "ops", as_of="x")
        self.assertEqual(body["error"]["code"], "validation_failed")
        # limit and after are checked first, then as_of; a deployment that is not there is 404
        self.assertEqual(self.c.get("/exposures", "ops", as_of=99, limit=0)[0], 422)
        self.assertEqual(self.c.get("/exposures", "ops", as_of=1, deployment_id="zz")[0], 404)

    def test_the_other_parameters_still_apply(self):
        scan(self.c, "d2", 7, libz="1.0.0")
        scan(self.c, "d1", 7, libz="1.0.0")
        release(self.c, "libz", "1.2.0", day=9)
        self.assertEqual([r["deployment_id"] for r in exposures(self.c, as_of=7)],
                         ["d1", "d2"])
        both = self.c.get("/exposures", "ops", as_of=7, limit=1)[1]
        self.assertEqual((len(both["exposures"]), both["has_more"]), (1, True))
        rest = self.c.get("/exposures", "ops", as_of=7, limit=5, after="d1/A1")[1]
        self.assertEqual([r["deployment_id"] for r in rest["exposures"]], ["d2"])
        self.assertEqual(exposures(self.c, as_of=7, deployment_id="d2")[0]["deployment_id"], "d2")
        self.assertEqual(exposures(self.c, as_of=7, ecosystem="crane"), [])
        self.assertEqual(len(exposures(self.c, as_of=7, ecosystem="wren")), 2)

    def test_the_past_survives_a_restart_and_an_export(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "journal.log")
            service = Service(Journal(path))
            service.start()
            one = Client(service)
            one.post("/_test/reset", None, self.c.service.state.reset_body)
            release(one, "libz", "1.0.0")
            advise(one, day=1)
            scan(one, "d3", 2, libz="1.0.0")
            release(one, "libz", "1.1.0", day=3)
            scan(one, "d3", 4, libz="1.1.0")
            before = [exposures(one, as_of=day) for day in (1, 2, 3, 4)]
            self.assertEqual([len(rows) for rows in before], [0, 1, 1, 0])
            again = Service(Journal(path))
            again.start()
            self.assertEqual([exposures(Client(again), as_of=day) for day in (1, 2, 3, 4)], before)
            document = one.call("GET", "/_test/export")[1]
            two = fresh()
            self.assertEqual(two.call("POST", "/_test/import", body=document)[0], 204)
            self.assertEqual([exposures(two, as_of=day) for day in (1, 2, 3, 4)], before)


def as_stage_two(value):
    """What the stage-2 service wrote: releases that require nothing."""
    if isinstance(value, dict):
        return {k: as_stage_two(v) for k, v in value.items() if k != "requires"}
    if isinstance(value, list):
        return [as_stage_two(v) for v in value]
    return value


class StageTwoExport(unittest.TestCase):
    def test_a_stage_two_export_is_imported(self):
        one = fresh()
        for version in ("1.0.0", "1.1.0"):
            one.post("/releases", "feed", {"ecosystem": "heron", "package": "libz",
                                           "version": version, "day": 0}, key="K" + version)
        one.post("/advisories", "feed", {"advisory_id": "A1", "ecosystem": "heron",
                                         "package": "libz", "severity": 80, "likelihood": 100,
                                         "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                         "day": 1})
        one.post("/deployments/d1/scans", "scan", {"day": 2, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0"}]})
        one.post("/deployments/d1/scans", "scan", {"day": 5, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.1.0"}]})
        first = one.post("/plans", "ops", {"day": 5, "slots": 2}, key="P")
        document = one.call("GET", "/_test/export")[1]
        entries = as_stage_two(document["entries"])
        lines = [json.dumps(entry, separators=(",", ":")) for entry in entries]
        old = {"format": "exposure-journal/2", "entries": entries,
               "digest": seal(lines, "exposure-journal/2")}
        c = fresh()
        self.assertEqual(c.call("POST", "/_test/import", body=old)[0], 204)
        self.assertEqual(c.get("/summary", "ops")[1]["day"], 5)
        self.assertEqual(c.post("/plans", "ops", {"day": 5, "slots": 2}, key="P"), first)
        again = c.post("/releases", "feed", {"ecosystem": "heron", "package": "libz",
                                             "version": "1.0.0", "day": 0}, key="K1.0.0")
        self.assertEqual(again, (201, {"release": {"ecosystem": "heron", "package": "libz",
                                                   "version": "1.0.0", "day": 0}}))
        # the past is read from the document's last day on
        for bad in (0, 2, 4):
            self.assertEqual(c.get("/exposures", "ops", as_of=bad)[0], 422, bad)
            self.assertEqual(c.get("/summary", "ops", as_of=bad)[0], 422, bad)
            self.assertEqual(c.get("/deployments/d1", "ops", as_of=bad)[0], 422, bad)
        self.assertEqual(c.get("/summary", "ops", as_of=5)[1], c.get("/summary", "ops")[1])
        c.post("/releases", "feed", {"ecosystem": "heron", "package": "libz", "version": "2.0",
                                     "day": 6}, key="later")
        self.assertEqual(c.get("/exposures", "ops", as_of=5)[0], 200)
        # an import of a stage-3 document has the whole past
        copy = fresh()
        self.assertEqual(copy.call("POST", "/_test/import", body=c.call(
            "GET", "/_test/export")[1])[0], 204)
        self.assertEqual(copy.get("/exposures", "ops", as_of=4)[0], 422)
        wrong = dict(old, digest=seal(lines, "exposure-journal/3"))
        self.assertEqual(c.call("POST", "/_test/import", body=wrong)[0], 422)
        # the stage-1 formats keep working
        self.assertEqual(c.get("/summary", "ops")[1]["day"], 6)


if __name__ == "__main__":
    unittest.main()
