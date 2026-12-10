# SPDX-License-Identifier: Apache-2.0
import copy
import glob
import json
import os
import random
import sys
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "exposure-scanner"))

import graph  # noqa: E402
import routes  # noqa: E402

CASES = sorted(glob.glob(os.path.join(REPO, "spec", "control", "cases", "case-*.json")))
FIELDS = ("status", "keys", "delay_seconds", "key_ids", "reasons", "flags", "alternatives", "also_unresolved",
          "bounds", "candidate", "gate", "visible", "probably_visible", "not_seen", "display")


def load(n):
    with open(os.path.join(REPO, "spec", "control", "cases", "case-%02d.json" % n), encoding="utf-8") as fh:
        return json.load(fh)


def a(n):
    return "eip155:1:0x%040x" % n


def node(i, kind, **kw):
    base = {"id": a(i), "kind": kind, "status": "resolved", "reasons": [], "label": None}
    if kind == "account":
        base.update({"class": "not-seen", "delegate": None})
    elif kind == "contract":
        base.update({"proxy": None})
    elif kind == "timelock":
        base.update({"delay_seconds": 0, "delay_is_floor": False, "proposers": [], "executors": [], "admins": [],
                     "cancellers": [], "open_execution": False, "roles_complete": True, "flavour": "generic"})
    base.update(kw)
    return base


SIG = {"upgrade": "upgradeTo(address)", "grant-roles": "grantRole(bytes32,address)", "pause": "pause()", "freeze": "freeze(address)", "veto": "cancel(bytes32)", "acts-as": "execute(address,uint256,bytes)"}


def edge(frm, to, power, bound=None, delay=0):
    return {"id": graph.edge_id(a(frm), a(to), power), "from": a(frm), "to": a(to), "power": power,
            "via": ["made-up"], "delay_seconds": delay, "delay_is_floor": False, "condition": None, "bound": bound,
            "power_basis": "simulated",
            "evidence": [{"kind": "simulated-call", "at": a(to), "signature": SIG[power], "args": [],
                          "from": a(frm), "contrast_from": "0x000000000000000000000000000000000000dead"}],
            "status": "established"}


def g(nodes, edges):
    return {"control_spec": "control-1", "nodes": sorted(nodes, key=lambda n: n["id"]),
            "edges": sorted(edges, key=lambda e: e["id"])}


class S04(unittest.TestCase):
    def test_every_case_run(self):
        runs = 0
        for path in CASES:
            with open(path, encoding="utf-8") as fh:
                case = json.load(fh)
            for i, run in enumerate(case["runs"]):
                with self.subTest(case=case["case"], run=i):
                    exp = run["expect"]
                    if exp.get("error") == "round-bound":
                        with self.assertRaises(routes.RoundBoundError):
                            routes.result(case["graph"], run["target"], run["power"], run["count_default"],
                                          case_file=True)
                        runs += 1
                        continue
                    res = routes.result(case["graph"], run["target"], run["power"], run["count_default"],
                                        case_file=True)
                    self.assertEqual({f: res[f] for f in FIELDS}, {f: exp[f] for f in FIELDS})
                    self.assertEqual(res["marked"], exp.get("marked", []))     # CS 8: a run without it expects []
                    if "headline_full" in exp:
                        heads = routes.results(case["graph"], run["target"], run["count_default"], case_file=True)
                        self.assertEqual(heads["headline_full"], exp["headline_full"])
                        self.assertEqual(heads["headline_limited"], exp["headline_limited"])
                    runs += 1
        print("\ncase runs checked: %d" % runs)
        self.assertEqual(runs, 108)

    def test_forbidden_node_reason_refused(self):
        case = load(1)
        bad = copy.deepcopy(case["graph"])
        bad["nodes"][0]["status"] = "not-resolved"
        bad["nodes"][0]["reasons"] = [{"code": "search-cap"}]
        with mock.patch.object(routes, "_solve", side_effect=AssertionError("rules ran")):
            with self.assertRaises(ValueError):
                routes.result(bad, a(3), "acts-as", False, case_file=True)

    def test_ways_lists_every_way(self):
        c12 = load(12)
        ws = routes.ways(c12["graph"], a(8), "acts-as", False, case_file=True)
        self.assertTrue(any(w["marks"] == ["hb"] and w["delay_seconds"] == 0 for w in ws))
        self.assertTrue(any(a(1) + "#hatch" in w["passed"] and w["delay_seconds"] == 2592000 for w in ws))
        c40 = load(40)
        ws = routes.ways(c40["graph"], c40["runs"][0]["target"], "acts-as", False, case_file=True)
        self.assertTrue(any("hb" in w["marks"] for w in ws))
        self.assertTrue(any(w["marks"] == [] and len(w["keys"]) == 1 for w in ws))

    def test_case15_order_independent(self):
        case = load(15)
        run = case["runs"][0]
        want = routes.result(case["graph"], run["target"], run["power"], False, case_file=True)
        rnd = random.Random(7)
        for _ in range(3):
            gr = copy.deepcopy(case["graph"])
            rnd.shuffle(gr["nodes"])
            rnd.shuffle(gr["edges"])
            for n in gr["nodes"]:
                if "members" in n:
                    rnd.shuffle(n["members"])
            got = routes.result(gr, run["target"], run["power"], False, case_file=True)
            self.assertEqual({f: got[f] for f in FIELDS}, {f: want[f] for f in FIELDS})

    def test_two_routes(self):
        case = load(3)
        res = routes.result(case["graph"], a(1), "acts-as", False, case_file=True)
        self.assertEqual(res["display"], "3 keys after 240 h")
        self.assertEqual([(x["keys"], x["delay_seconds"]) for x in res["alternatives"]], [(9, 0)])

    def _limited_graph(self, freeze_class):
        nodes = [node(1, "contract"), node(2, "account"), node(3, "account", **{"class": freeze_class}),
                 node(4, "account")]
        return g(nodes, [edge(2, 1, "pause"), edge(3, 1, "freeze"), edge(4, 1, "veto")])

    def test_limited_powers_separate(self):
        gr = self._limited_graph("not-seen")
        out = routes.results(gr, a(1), False, case_file=True)   # made-up veto signature (ruling 10)
        self.assertEqual(out["powers"]["pause"]["key_ids"], [a(2)])
        self.assertEqual(out["powers"]["freeze"]["key_ids"], [a(3)])
        self.assertEqual(out["powers"]["veto"]["key_ids"], [a(4)])
        self.assertEqual(out["powers"]["mint"]["status"], "none-found")
        self.assertEqual(out["headline_limited"], "pause")
        self.assertEqual(out["headline_full"], "acts-as")

    def test_visible_key_wins_limited_headline(self):
        out = routes.results(self._limited_graph("visible"), a(1), False, case_file=True)
        self.assertEqual(out["headline_limited"], "freeze")

    def test_delay_part_boundaries(self):
        self.assertEqual(routes.delay_part(0, False), "")
        self.assertEqual(routes.delay_part(359, False), " after under 0.1 h")
        self.assertEqual(routes.delay_part(360, False), " after 0.1 h")
        self.assertEqual(routes.delay_part(5400, False), " after 1.5 h")
        self.assertEqual(routes.delay_part(864000, False), " after 240 h")
        self.assertEqual(routes.delay_part(864000, True), " after 240 h (at least)")

    def test_vetoable_by(self):
        bound = {"kind": "other", "value": "1898467200", "unit": "unix-time"}
        nodes = [node(1, "contract"), node(2, "timelock", delay_seconds=3600, proposers=[a(3)], executors=[a(3)],
                                                 cancellers=[a(4)]),
                 node(3, "account"), node(4, "account"), node(5, "account")]
        gr = g(nodes, [edge(2, 1, "acts-as"), edge(5, 2, "veto", bound=bound)])
        res = routes.result(gr, a(1), "acts-as", False, case_file=True)
        self.assertEqual(res["display"], "1 key after 1 h")
        self.assertEqual(res["vetoable_by"], [{"node": a(4), "bound": None}, {"node": a(5), "bound": bound}])
        self.assertEqual(res["route_edges"], [graph.edge_id(a(2), a(1), "acts-as")])
        self.assertIsNone(res["display_also"])

    def test_keyless_certain_way_fails(self):
        case = load(1)
        w = routes.Way(passed={a(3)})
        bare = {w.key: w}
        with mock.patch.object(routes, "_p_set", return_value=bare):
            with self.assertRaises(routes.InvalidWayError):
                routes.result(case["graph"], a(3), "acts-as", False, case_file=True)

    def test_round_bound_lowered(self):
        case = load(38)
        routes._solve(case["graph"], False, True, bound=11)          # settles: round 10 last change, 11 unchanged
        with self.assertRaises(routes.RoundBoundError):
            routes._solve(case["graph"], False, True, bound=10)

    # ---- adversarial review, CS rulings 25 to 30

    def test_not_resolved_node_keeps_in(self):
        """Ruling 25: a missing field drops only the node's own part, never IN(X)."""
        ms = node(50, "multisig", status="not-resolved", reasons=[{"code": "read-failed"}], members=[a(2), a(3)],
                  members_complete=True, guard=None, guard_status="none", module_guard_status="none",
                  rule_basis="read", flavour="wallet")
        nodes = [node(1, "account"), node(2, "account"), node(3, "account"), node(100, "contract")]
        edges = [edge(1, 50, "upgrade"), edge(50, 100, "acts-as")]
        with_k = routes.result(g(nodes + [dict(ms, threshold=2)], edges), a(100), "acts-as", False)
        without = routes.result(g(nodes + [ms], edges), a(100), "acts-as", False)
        self.assertEqual(without["display"], "at most 1 key; not resolved: read-failed")
        self.assertEqual(without["display"], with_k["display"])
        tl = node(60, "timelock", status="not-resolved", reasons=[{"code": "read-failed"}])
        del tl["delay_seconds"], tl["delay_is_floor"]
        res = routes.result(g([node(1, "account"), tl, node(100, "contract")],
                              [edge(1, 60, "grant-roles"), edge(60, 100, "acts-as")]), a(100), "acts-as", False)
        self.assertEqual((res["status"], res["keys"], res["delay_seconds"], res["flags"]),
                         ("at-most", 1, 0, ["delay is a floor"]))

    def test_missing_module_guard_status_is_doubt(self):
        """Ruling 26."""
        def run(missing):
            w = node(50, "multisig", threshold=1, members=[a(2)], members_complete=True, guard=None,
                     guard_status="none", module_guard_status="none", rule_basis="read", flavour="wallet")
            if missing:
                w = dict(w, status="not-resolved", reasons=[{"code": "read-failed"}])
                del w["module_guard_status"]
            e = edge(1, 100, "pause")
            e.update(power_basis="standard", evidence=[{"kind": "code-hash", "at": a(60), "hash": "0x" + "ab" * 32,
                                                         "catalogue_id": "test-allowance", "enabled_on": a(50)}])
            gr = g([node(1, "account"), node(2, "account"), w, node(60, "module", module_type="test-allowance"),
                    node(100, "contract")], [e])
            return routes.result(gr, a(100), "pause", False, case_file=True)["display"]
        self.assertEqual(run(False), "1 key")
        self.assertEqual(run(True), "not resolved: guard-not-analysed")

    def test_unknown_power_refused(self):
        """Ruling 27."""
        case = load(1)
        for fn in (routes.result, routes.ways):
            with self.assertRaises(ValueError):
                fn(case["graph"], a(3), "admin", False, case_file=True)

    def test_role_from_edge_that_does_not_enter_is_default(self):
        """Ruling 28: a conditional role-check edge shows its power with basis default."""
        holder = edge(2, 1, "pause")
        holder["condition"] = {"kind": "other", "seconds": None}
        holder["evidence"].append({"kind": "role-check", "at": a(1), "role": "MADE_UP_PAUSER", "signature": "hasRole(bytes32,address)"})
        # CS 2.1 (fix X-03): only a backed condition keeps an edge out; a merely stated one is read as none.
        holder["evidence"].append({"kind": "auditor", "signer": "test-auditor", "text": "made-up condition"})
        gr = g([node(1, "contract"), node(2, "account"), node(3, "account")], [holder, edge(3, 1, "grant-roles")])
        res = routes.result(gr, a(1), "pause", False, case_file=True)
        self.assertEqual(res["display"], "not resolved: power-not-established")

    def test_self_admin_timelock_huge_delay(self):
        """Ruling 31: the review's self-admin timelock gives the same result as without the self-admin edge."""
        for d in (2 ** 51, 2 ** 52 + 1):
            tl = node(50, "timelock", proposers=[a(2)], executors=[a(2)], delay_seconds=d)
            nodes = [node(2, "account"), tl, node(100, "contract")]
            with_self = routes.result(g(nodes, [edge(50, 50, "grant-roles"), edge(50, 100, "acts-as")]),
                                      a(100), "acts-as", False)
            plain = routes.result(g(nodes, [edge(50, 100, "acts-as")]), a(100), "acts-as", False)
            self.assertEqual({f: with_self[f] for f in FIELDS}, {f: plain[f] for f in FIELDS})

    def test_delay_saturates_with_floor(self):
        """Ruling 31: a sum past 2^53 - 1 becomes 2^53 - 1 with floor; exactly 2^53 - 1 is not marked."""
        top = 2 ** 53 - 1
        for second, floor in ((2, True), (1, False)):
            gr = g([node(1, "account"), node(2, "contract"), node(3, "contract")],
                   [edge(1, 2, "acts-as", delay=top - 1), edge(2, 3, "acts-as", delay=second)])
            res = routes.result(gr, a(3), "acts-as", False)
            self.assertEqual(res["delay_seconds"], top)
            self.assertEqual("delay is a floor" in res["flags"], floor)
            self.assertEqual(res["display"].endswith(" (at least)"), floor)

if __name__ == "__main__":
    unittest.main()
