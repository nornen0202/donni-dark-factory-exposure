"""Stage 4 unit tests: amendments, withdrawals, exploits found late, scans that lag, reads of
what was known, accepted risk, and the import of a stage-3 export. Run with
`python -m unittest discover -s tests` from stage-4."""
import json
import os
import tempfile
import unittest

from test_service import RANGE, Client, advisory, fresh, libz, scan
from exposure.journal import Journal
from exposure.service import Service, seal


def listed(client, token="ops", **query):
    status, body = client.get("/exposures", token, **query)
    assert status == 200, (status, body)
    return body["exposures"]


def amend(client, day, advisory_id="A1", **changes):
    return client.post("/advisories/%s/amendments" % advisory_id, "feed",
                       {"day": day, **changes})


def withdraw(client, day, advisory_id="A1"):
    return client.post("/advisories/%s/withdrawal" % advisory_id, "feed", {"day": day})


def flag(client, day, advisory_id="A1", **changes):
    return client.post("/advisories/%s/exploited" % advisory_id, "feed", {"day": day, **changes})


def move(client, day):
    """Raise the highest accepted day with a request that changes nothing else."""
    return client.post("/releases", "feed", {"package": "filler", "version": "%d.0.0" % day,
                                             "day": day})


class Amendments(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        advisory(self.c)                          # A1: 1.0.0 up to 1.2.0, severity 75
        scan(self.c, "d1", 0, libz="1.1.0")

    def test_an_amendment_moves_what_is_covered(self):
        self.assertEqual([r["deployment_id"] for r in listed(self.c)], ["d1"])
        status, body = amend(self.c, 3, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
        self.assertEqual(status, 200)
        record = body["advisory"]
        self.assertEqual((record["amended_day"], record["withdrawn_day"], record["ranges"]),
                         (3, None, [{"introduced": "1.0.0", "fixed": "1.1.0"}]))
        self.assertEqual(listed(self.c), [])
        self.assertEqual(len(listed(self.c, as_of=2)), 1)
        self.assertEqual(listed(self.c, as_of=3), [])
        amend(self.c, 4, ranges=RANGE)
        again = listed(self.c)
        self.assertEqual([(r["deployment_id"], r["opened_day"]) for r in again], [("d1", 4)])
        self.assertEqual(self.c.get("/advisories/A1", "ops")[1]["advisory"]["amended_day"], 4)
        self.assertEqual([r["opened_day"] for r in listed(self.c, as_of=2)], [0])
        self.assertEqual(listed(self.c, as_of=3), [])

    def test_a_new_severity_moves_the_fix_by_day_it_is_read_on(self):
        scan(self.c, "d3", 1, libz="1.0.0")
        row = next(r for r in listed(self.c) if r["deployment_id"] == "d3")
        self.assertEqual(row["fix_by"], 31)
        amend(self.c, 2, severity=95)
        self.assertEqual(self.c.get("/advisories/A1", "ops")[1]["advisory"]["severity"], 95)
        row = next(r for r in listed(self.c) if r["deployment_id"] == "d3")
        self.assertEqual((row["fix_by"], row["opened_day"]), (8, 1))
        self.assertEqual([r["fix_by"] for r in listed(self.c, as_of=1, deployment_id="d3")], [31])
        self.assertEqual([r["fix_by"] for r in listed(self.c, as_of=2, deployment_id="d3")], [8])
        move(self.c, 9)
        row = next(r for r in listed(self.c) if r["deployment_id"] == "d3")
        self.assertTrue(row["overdue"])
        # a lower severity makes the weight lower, and the fix-by day later
        amend(self.c, 9, severity=10)
        self.assertEqual(self.c.get("/summary", "ops")[1]["risk"], 3 * 10 * 1 + 1 * 10)
        row = next(r for r in listed(self.c) if r["deployment_id"] == "d3")
        self.assertEqual((row["fix_by"], row["overdue"]), (181, False))
        self.assertEqual(self.c.get("/summary", "ops", as_of=3)[1]["risk"], 3 * 95 + 95)

    def test_validation_and_refusals(self):
        for body in ({"day": 1}, {"day": 1, "severity": 101}, {"day": 1, "severity": -1},
                     {"day": 1, "severity": True}, {"day": 1, "ranges": []},
                     {"day": 1, "ranges": [{"introduced": "1.0", "fixed": None}]},
                     {"day": 1, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
                     {"day": 1, "severity": 5, "likelihood": 5}, {"severity": 5},
                     {"day": -1, "severity": 5}, {"day": 1, "ranges": RANGE * 11}):
            self.assertEqual(self.c.post("/advisories/A1/amendments", "feed", body)[0], 422, body)
        self.assertEqual(self.c.post("/advisories/A1/amendments", "tt1",
                                     {"day": 1, "severity": 5})[0], 403)
        self.assertEqual(self.c.post("/advisories/A1/amendments", "nope",
                                     {"day": 1, "severity": 5})[0], 401)
        self.assertEqual(self.c.post("/advisories/Z9/amendments", "feed",
                                     {"day": 1, "severity": 5})[0], 404)
        self.assertEqual(self.c.post("/advisories/A1/amendments", "feed",
                                     {"day": 1, "severity": 5}, key=False)[0], 422)
        self.assertEqual(amend(self.c, 5, severity=5)[0], 200)
        status, body = amend(self.c, 4, severity=6)
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.c.get("/advisories/A1", "ops")[1]["advisory"]["severity"], 5)

    def test_ranges_are_in_the_ecosystem_of_the_advisory(self):
        self.c.post("/releases", "feed", {"ecosystem": "heron", "package": "hz", "version": "1.0",
                                          "day": 0})
        self.c.post("/advisories", "feed", {
            "advisory_id": "H1", "ecosystem": "heron", "package": "hz", "severity": 50,
            "likelihood": 1, "day": 0, "ranges": [{"introduced": "1.0", "fixed": "2.0"}]})
        self.assertEqual(amend(self.c, 1, "H1", ranges=[{"introduced": "1!0", "fixed": None}])[0],
                         200)
        self.assertEqual(amend(self.c, 1, "H1", ranges=[{"introduced": "1.0.0.0.0.0",
                                                         "fixed": None}])[0], 422)

    def test_a_retry_is_answered_again(self):
        first = amend(self.c, 2, severity=80)
        self.assertEqual(self.c.post("/advisories/A1/amendments", "feed",
                                     {"day": 2, "severity": 80}, key="k%d" % self.c.count), first)
        self.assertEqual(amend(self.c, 2, severity=80)[0], 200)


class Withdrawals(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        advisory(self.c)
        scan(self.c, "d1", 0, libz="1.1.0")
        scan(self.c, "d3", 1, libz="1.0.0")

    def test_a_withdrawn_advisory_exposes_nothing(self):
        status, body = withdraw(self.c, 4)
        self.assertEqual((status, body["advisory"]["withdrawn_day"]), (200, 4))
        self.assertEqual(listed(self.c), [])
        self.assertEqual(self.c.get("/summary", "ops")[1],
                         {"day": 4, "open_exposures": 0, "overdue": 0, "exploited_open": 0,
                          "risk": 0})
        self.assertEqual(len(listed(self.c, as_of=3)), 2)
        self.assertEqual(self.c.get("/summary", "ops", as_of=3)[1]["open_exposures"], 2)
        scan(self.c, "d2", 5, libz="1.0.0")
        self.assertEqual(listed(self.c), [])
        self.assertEqual(self.c.get("/advisories/A1", "ops")[1]["advisory"]["withdrawn_day"], 4)

    def test_a_withdrawn_advisory_is_final(self):
        withdraw(self.c, 4)
        for status, body in (withdraw(self.c, 4), amend(self.c, 5, severity=1),
                             flag(self.c, 5)):
            self.assertEqual((status, body["error"]["code"]), (409, "withdrawn"))
        self.assertEqual(self.c.post("/advisories/A1/withdrawal", "feed", {"day": 5,
                                                                          "x": 1})[0], 422)
        self.assertEqual(self.c.post("/advisories/Z/withdrawal", "feed", {"day": 5})[0], 404)
        self.assertEqual(self.c.post("/advisories/A1/withdrawal", "feed", {})[0], 422)
        self.assertEqual(self.c.post("/advisories/A1/withdrawal", "tt1", {"day": 5})[0], 403)

    def test_a_withdrawal_dated_the_same_day_as_a_scan_comes_after_it(self):
        scan(self.c, "d2", 4, libz="1.0.0")
        withdraw(self.c, 4)
        scan(self.c, "d2", 4, libz="1.1.0")
        self.assertEqual(listed(self.c, as_of=4), [])
        self.assertEqual(len(listed(self.c, as_of=3)), 2)


class ExploitsFoundLate(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        advisory(self.c, day=3)
        scan(self.c, "d3", 3, libz="1.0.0")

    def test_since_says_when_exploitation_began(self):
        status, body = flag(self.c, 8, since=4)
        self.assertEqual((status, body["advisory"]["exploited_day"]), (200, 4))
        self.assertEqual([r["exploited"] for r in listed(self.c, as_of=3)], [False])
        self.assertEqual([r["exploited"] for r in listed(self.c, as_of=4)], [True])
        self.assertEqual(self.c.get("/summary", "ops", as_of=3)[1]["exploited_open"], 0)
        self.assertEqual(self.c.get("/summary", "ops", as_of=5)[1]["risk"], 1 * 75 * 10)
        self.assertEqual(flag(self.c, 8)[1]["error"]["code"], "already_exploited")

    def test_without_since_the_flags_day_counts(self):
        self.assertEqual(flag(self.c, 8)[1]["advisory"]["exploited_day"], 8)

    def test_since_is_a_day_up_to_the_flags(self):
        for since in (-1, 9, "4", 4.5, True, None):
            self.assertEqual(flag(self.c, 8, since=since)[0], 422, since)
        self.assertEqual(flag(self.c, 8, since=8)[0], 200)

    def test_since_before_publication(self):
        status, body = flag(self.c, 8, since=2)
        self.assertEqual((status, body["error"]["code"]), (409, "before_publication"))
        self.assertIsNone(self.c.get("/advisories/A1", "ops")[1]["advisory"]["exploited_day"])
        self.assertEqual(flag(self.c, 8, since=3)[0], 200)

    def test_known_leaves_out_a_flag_that_came_later(self):
        flag(self.c, 8, since=4)
        self.assertEqual([r["exploited"] for r in listed(self.c, as_of=5, known=5)], [False])
        self.assertEqual([r["exploited"] for r in listed(self.c, as_of=5, known=7)], [False])
        self.assertEqual([r["exploited"] for r in listed(self.c, as_of=5, known=8)], [True])
        self.assertEqual([r["exploited"] for r in listed(self.c, as_of=5)], [True])
        self.assertEqual(self.c.get("/summary", "ops", as_of=5, known=7)[1]["risk"], 75)
        self.assertEqual(self.c.get("/summary", "ops", as_of=5, known=8)[1]["risk"], 750)


class LateScans(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        advisory(self.c)
        scan(self.c, "d3", 0, libz="1.0.0")

    def test_a_scan_may_lag_14_days_and_no_more(self):
        move(self.c, 20)
        status, body = scan(self.c, "d1", 5, libz="1.0.0")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.c.get("/deployments/d1", "ops")[1]["deployment"]["packages"], [])
        self.assertEqual(scan(self.c, "d1", 6, libz="1.0.0")[0], 200)
        self.assertEqual(self.c.post("/releases", "feed", {"package": "x", "version": "1.0.0",
                                                           "day": 19})[0], 409)
        self.assertEqual(self.c.post("/deployments/d1/changes", "ops",
                                     {"day": 19, "criticality": 2})[0], 409)
        self.assertEqual(self.c.post("/plans", "ops", {"day": 19, "slots": 1})[0], 409)

    def test_a_late_scan_rewrites_the_days_it_covers(self):
        move(self.c, 20)
        scan(self.c, "d1", 6, libz="1.0.0")
        self.assertEqual([(r["deployment_id"], r["opened_day"]) for r in listed(self.c)],
                         [("d1", 6), ("d3", 0)])
        self.assertEqual([r["deployment_id"] for r in listed(self.c, as_of=6)], ["d1", "d3"])
        self.assertEqual([r["deployment_id"] for r in listed(self.c, as_of=5)], ["d3"])
        self.assertEqual(self.c.get("/summary", "ops", as_of=6)[1]["open_exposures"], 2)
        self.assertEqual(self.c.get("/deployments/d1", "ops", as_of=5)[1]["deployment"][
            "last_scan_day"], None)
        self.assertEqual(self.c.get("/deployments/d1", "ops", as_of=6)[1]["deployment"][
            "last_scan_day"], 6)

    def test_a_late_scan_changes_what_runs_only_until_the_later_scan(self):
        scan(self.c, "d1", 10, libz="1.2.0")
        move(self.c, 12)
        scan(self.c, "d1", 4, libz="1.0.0")
        self.assertEqual(listed(self.c, deployment_id="d1"), [])
        both = [(r["opened_day"], r["version"]) for r in listed(self.c, as_of=7,
                                                              deployment_id="d1")]
        self.assertEqual(both, [(4, "1.0.0")])
        self.assertEqual(listed(self.c, as_of=10, deployment_id="d1"), [])
        record = self.c.get("/deployments/d1", "ops")[1]["deployment"]
        self.assertEqual((record["last_scan_day"], record["packages"][0]["version"]),
                         (10, "1.2.0"))
        record = self.c.get("/deployments/d1", "ops", as_of=7)[1]["deployment"]
        self.assertEqual((record["last_scan_day"], record["packages"][0]["version"]),
                         (4, "1.0.0"))
        # a scan between the two, later still
        scan(self.c, "d1", 8, libz="1.1.0")
        self.assertEqual([r["opened_day"] for r in listed(self.c, as_of=7, deployment_id="d1")],
                         [4])
        self.assertEqual([r["version"] for r in listed(self.c, as_of=8, deployment_id="d1")],
                         ["1.1.0"])

    def test_a_late_scan_sees_the_advisory_as_it_was_then(self):
        scan(self.c, "d1", 2, libz="1.1.0")
        amend(self.c, 5, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
        scan(self.c, "d2", 3, libz="1.1.0")
        # 1.1.0 was inside the ranges from day 0 until day 5, and the late scan says so
        self.assertEqual([r["deployment_id"] for r in listed(self.c, as_of=4)],
                         ["d1", "d2", "d3"])
        self.assertEqual([r["deployment_id"] for r in listed(self.c, as_of=5)], ["d3"])
        self.assertEqual([(r["deployment_id"], r["opened_day"]) for r in listed(self.c, as_of=4,
                                                                             known=5)],
                         [("d1", 2), ("d2", 3), ("d3", 0)])

    def test_known_shows_a_day_as_it_was_known(self):
        move(self.c, 20)
        scan(self.c, "d1", 6, libz="1.0.0")
        who = lambda **q: [r["deployment_id"] for r in listed(self.c, **q)]
        self.assertEqual(who(as_of=6), ["d1", "d3"])
        self.assertEqual(who(as_of=6, known=19), ["d3"])
        self.assertEqual(who(as_of=6, known=6), ["d3"])
        self.assertEqual(who(as_of=6, known=20), ["d1", "d3"])
        self.assertEqual(who(as_of=5, known=20), ["d3"])
        self.assertEqual(self.c.get("/summary", "ops", as_of=6, known=19)[1],
                         {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                          "risk": 1 * 75})
        self.assertEqual(self.c.get("/summary", "ops", as_of=6)[1]["open_exposures"], 2)
        # a scan that arrives after another request of a later day is unknown on days between
        move(self.c, 21)
        scan(self.c, "d2", 15, libz="1.0.0")
        who2 = lambda **q: [r["deployment_id"] for r in listed(self.c, **q)]
        self.assertEqual(who2(as_of=16, known=20), ["d1", "d3"])
        self.assertEqual(who2(as_of=16, known=21), ["d1", "d2", "d3"])
        self.assertEqual(who2(as_of=16), ["d1", "d2", "d3"])

    def test_known_goes_with_as_of(self):
        move(self.c, 9)
        for query in ({"known": 5}, {"as_of": 4, "known": 3}, {"as_of": 4, "known": 10},
                      {"as_of": 4, "known": "x"}, {"as_of": 4, "known": -1},
                      {"as_of": 4, "known": "5.0"}, {"as_of": 10, "known": 9},
                      {"as_of": "x", "known": 5}):
            self.assertEqual(self.c.get("/exposures", "ops", **query)[0], 422, query)
            self.assertEqual(self.c.get("/summary", "ops", **query)[0], 422, query)
        for query in ({"as_of": 4, "known": 4}, {"as_of": 4, "known": 9}, {"as_of": 9, "known": 9},
                      {"as_of": 0, "known": 0}):
            self.assertEqual(self.c.get("/exposures", "ops", **query)[0], 200, query)
            self.assertEqual(self.c.get("/summary", "ops", **query)[0], 200, query)
        # the page parameters are checked before as_of, as_of before known
        self.assertEqual(self.c.get("/exposures", "ops", limit=0, as_of=99)[0], 422)
        self.assertEqual(self.c.get("/exposures", "ops", as_of=4, known=4, limit=1, after="d3/A1"
                                    )[1], {"exposures": [], "has_more": False})

    def test_the_present_as_known(self):
        scan(self.c, "d1", 1, libz="1.0.0")
        self.assertEqual(listed(self.c, as_of=1, known=1), listed(self.c, as_of=1))
        self.assertEqual(listed(self.c, as_of=1, known=1)[0]["opened_day"], 1)


class AcceptedRisk(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        libz(self.c)
        advisory(self.c)                         # severity 75
        scan(self.c, "d1", 0, libz="1.0.0")      # d1: criticality 3, windows [0]
        scan(self.c, "d2", 0, libz="1.0.0")

    def accept(self, day=5, until=20, deployment="d1", token="tt1", **changes):
        return self.c.post("/acceptances", token, {
            "deployment_id": deployment, "advisory_id": "A1", "until": until, "day": day,
            **changes})

    def test_an_accepted_exposure_weighs_nothing_and_is_never_overdue(self):
        move(self.c, 5)
        before = self.c.get("/summary", "ops")[1]
        self.assertEqual(before["risk"], (3 + 5) * 75)
        status, body = self.accept()
        self.assertEqual((status, body), (201, {"acceptance": {
            "deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 20}}))
        rows = listed(self.c)
        self.assertEqual([(r["deployment_id"], r["accepted_until"]) for r in rows],
                         [("d1", 20), ("d2", None)])
        self.assertEqual(self.c.get("/summary", "ops")[1]["risk"], 5 * 75)
        self.assertEqual(self.c.get("/summary", "ops")[1]["open_exposures"], 2)
        self.assertEqual(self.c.get("/summary", "ops", as_of=4)[1]["risk"], (3 + 5) * 75)
        self.assertEqual(listed(self.c, as_of=4)[0]["accepted_until"], None)
        move(self.c, 31)
        rows = listed(self.c)
        self.assertEqual([(r["accepted_until"], r["overdue"]) for r in rows],
                         [(None, True), (None, True)])
        self.assertEqual([r["accepted_until"] for r in listed(self.c, as_of=20)], [20, None])
        self.assertEqual([r["overdue"] for r in listed(self.c, as_of=20)], [False, False])
        self.assertEqual([r["overdue"] for r in listed(self.c, as_of=31)], [True, True])

    def test_an_accepted_exposure_is_not_overdue_while_accepted(self):
        move(self.c, 29)
        self.accept(day=29, until=40)
        self.assertEqual([(r["overdue"], r["accepted_until"]) for r in listed(self.c)],
                         [(False, 40), (False, None)])
        move(self.c, 31)
        self.assertEqual([r["overdue"] for r in listed(self.c)], [False, True])
        self.assertEqual(self.c.get("/summary", "ops")[1]["overdue"], 1)
        move(self.c, 41)
        self.assertEqual([r["overdue"] for r in listed(self.c)], [True, True])

    def test_the_highest_until_counts(self):
        self.accept(day=1, until=10)
        self.accept(day=2, until=30)
        self.accept(day=3, until=5)
        self.assertEqual(listed(self.c)[0]["accepted_until"], 30)
        self.assertEqual(listed(self.c, as_of=0)[0]["accepted_until"], None)
        move(self.c, 40)
        self.assertEqual(listed(self.c, as_of=3)[0]["accepted_until"], 30)
        self.assertEqual(listed(self.c, as_of=31)[0]["accepted_until"], None)

    def test_refusals(self):
        self.assertEqual(self.accept(until=4, day=5)[0], 422)
        self.assertEqual(self.accept(extra=1)[0], 422)
        self.assertEqual(self.c.post("/acceptances", "tt1", {"deployment_id": "d1"})[0], 422)
        self.assertEqual(self.accept(deployment="nope")[0], 404)
        self.assertEqual(self.accept(deployment="d2")[0], 404)          # another team's
        self.assertEqual(self.accept(deployment="d2", token="tt2")[0], 201)
        self.assertEqual(self.accept(deployment="d3")[1]["error"]["code"], "not_exposed")
        status, body = self.c.post("/acceptances", "ops", {
            "deployment_id": "d1", "advisory_id": "ZZ", "until": 9, "day": 5})
        self.assertEqual((status, body["error"]["code"]), (409, "not_exposed"))
        self.assertEqual(self.c.post("/acceptances", "scan", {
            "deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5})[0], 403)
        self.assertEqual(self.c.post("/acceptances", "feed", {})[0], 403)
        self.assertEqual(self.c.post("/acceptances", None, {})[0], 401)
        self.assertEqual(self.c.post("/acceptances", "ops", {
            "deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}, key=False)[0], 422)
        scan(self.c, "d1", 6, libz="1.2.0")
        self.assertEqual(self.accept(day=7)[1]["error"]["code"], "not_exposed")
        move(self.c, 30)
        self.assertEqual(self.accept(day=7)[1]["error"]["code"], "stale_time")

    def test_ops_may_accept_and_a_retry_is_the_same_answer(self):
        body = {"deployment_id": "d2", "advisory_id": "A1", "until": 9, "day": 1}
        first = self.c.post("/acceptances", "ops", body, key="K")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.c.post("/acceptances", "ops", body, key="K"), first)
        self.assertEqual(self.c.post("/acceptances", "ops", {**body, "until": 8},
                                     key="K")[1]["error"]["code"], "idempotency_key_reuse")

    def test_rule_four_does_not_count_an_exposure_accepted_on_the_plans_day(self):
        self.accept(day=0, until=9, deployment="d1")
        self.accept(day=0, until=9, deployment="d2", token="tt2")
        self.assertEqual(self.c.post("/plans", "ops", {"day": 0, "slots": 5})[1]["plan"][
            "upgrades"], [])
        self.assertEqual(self.c.post("/plans", "ops", {"day": 3, "slots": 5})[1]["plan"][
            "upgrades"], [])
        move(self.c, 14)
        plan = self.c.post("/plans", "ops", {"day": 14, "slots": 5})[1]["plan"]
        self.assertEqual({u["deployment_id"] for u in plan["upgrades"]}, {"d1", "d2"})


class Reopened(unittest.TestCase):
    def test_an_exposure_that_holds_again_is_a_new_one(self):
        c = fresh()
        libz(c)
        advisory(c)
        scan(c, "d1", 1, libz="1.0.0")
        scan(c, "d1", 2, libz="1.2.0")
        scan(c, "d1", 3, libz="1.0.0")
        self.assertEqual([r["opened_day"] for r in listed(c)], [3])
        self.assertEqual([r["opened_day"] for r in listed(c, as_of=1)], [1])
        self.assertEqual(listed(c, as_of=2), [])

    def test_an_exposure_that_opens_and_closes_in_a_day_is_never_seen_at_its_end(self):
        c = fresh()
        libz(c)
        advisory(c)
        scan(c, "d1", 1, libz="1.0.0")
        scan(c, "d1", 1, libz="1.2.0")
        self.assertEqual(listed(c, as_of=1), [])
        self.assertEqual(listed(c), [])


def stage_three(document):
    """What the stage-3 service wrote: the same entries, sealed with its key."""
    lines = [json.dumps(entry, separators=(",", ":")) for entry in document["entries"]]
    return {"format": "exposure-journal/3", "entries": document["entries"],
            "digest": seal(lines, "exposure-journal/3")}


class StageThreeExport(unittest.TestCase):
    def test_a_stage_three_export_is_imported_and_nothing_before_it_is_changed(self):
        one = fresh()
        libz(one)
        advisory(one, day=1)
        scan(one, "d1", 2, libz="1.0.0")
        scan(one, "d1", 5, libz="1.2.0")
        first = one.post("/plans", "ops", {"day": 6, "slots": 2}, key="P")
        old = stage_three(one.call("GET", "/_test/export")[1])
        c = fresh()
        c.count = 1000                      # keys of its own, not those the document holds
        self.assertEqual(c.call("POST", "/_test/import", body=old)[0], 204)
        self.assertEqual(c.post("/plans", "ops", {"day": 6, "slots": 2}, key="P"), first)
        # the whole past is there
        self.assertEqual([r["opened_day"] for r in listed(c, as_of=3)], [2])
        self.assertEqual(listed(c, as_of=5), [])
        self.assertEqual(c.get("/deployments/d1", "ops", as_of=2)[0], 200)
        # no scan before the document's last day, however recent
        status, body = scan(c, "d3", 5, libz="1.0.0")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        self.assertEqual(scan(c, "d3", 6, libz="1.0.0")[0], 200)
        move(c, 8)
        self.assertEqual(scan(c, "d2", 6, libz="1.0.0")[0], 200)
        self.assertEqual(scan(c, "d2", 7, libz="1.0.0")[0], 200)
        status, body = scan(c, "d1", 5, libz="1.0.0")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        # `known` is not before it either
        for known in (3, 5):
            self.assertEqual(c.get("/exposures", "ops", as_of=3, known=known)[0], 422, known)
            self.assertEqual(c.get("/summary", "ops", as_of=3, known=known)[0], 422, known)
        self.assertEqual(c.get("/exposures", "ops", as_of=3, known=6)[0], 200)
        self.assertEqual(c.get("/summary", "ops", as_of=3, known=8)[0], 200)
        # it is a document of this service when it writes it again
        again = fresh()
        self.assertEqual(again.call("POST", "/_test/import", body=c.call(
            "GET", "/_test/export")[1])[0], 204)
        self.assertEqual(scan(again, "d3", 5, libz="1.0.0")[0], 409)
        self.assertEqual(again.get("/exposures", "ops", as_of=3, known=5)[0], 422)
        self.assertEqual(listed(again, as_of=7), listed(c, as_of=7))

    def test_a_document_that_was_altered_is_refused(self):
        one = fresh()
        libz(one)
        old = stage_three(one.call("GET", "/_test/export")[1])
        old["digest"] = "0" * 64
        self.assertEqual(fresh().call("POST", "/_test/import", body=old)[0], 422)
        old = stage_three(one.call("GET", "/_test/export")[1])
        old["format"] = "exposure-journal/9"
        self.assertEqual(fresh().call("POST", "/_test/import", body=old)[0], 422)


class Restarts(unittest.TestCase):
    def test_revisions_late_scans_and_acceptances_survive_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "journal.log")
            service = Service(Journal(path))
            service.start()
            one = Client(service)
            self.assertEqual(one.post("/_test/reset", None, {
                "teams": [{"team_id": "t1", "token": "tt1"}],
                "deployments": [{"deployment_id": "d%d" % n, "team_id": "t1",
                                 "criticality": 1 + n, "windows": [0, 3]} for n in range(3)],
                "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})[0], 204)
            libz(one)
            advisory(one, day=1)
            scan(one, "d0", 2, libz="1.0.0")
            scan(one, "d1", 2, libz="1.1.0")
            amend(one, 3, severity=30)
            flag(one, 4, since=3)
            one.post("/acceptances", "tt1", {"deployment_id": "d0", "advisory_id": "A1",
                                             "until": 12, "day": 4})
            move(one, 6)
            scan(one, "d2", 2, libz="1.0.0")                      # late
            amend(one, 7, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
            move(one, 9)
            withdraw(one, 9)
            reads = lambda c: [
                [c.get(name, "ops", **q)[1] for q in ({}, {"as_of": a}, {"as_of": a, "known": k})]
                for name in ("/exposures", "/summary")
                for a, k in ((2, 5), (3, 6), (5, 9), (8, 9))]
            before = reads(one)
            self.assertEqual(before[0][2]["exposures"][0]["accepted_until"], None)
            again = Service(Journal(path))
            again.start()
            self.assertEqual(reads(Client(again)), before)
            document = one.call("GET", "/_test/export")[1]
            two = fresh()
            self.assertEqual(two.call("POST", "/_test/import", body=document)[0], 204)
            self.assertEqual(reads(two), before)


if __name__ == "__main__":
    unittest.main()
