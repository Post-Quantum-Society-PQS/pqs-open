# SPDX-License-Identifier: Apache-2.0
"""Part (b) of the routes-found floor (package R2-FLOOR; design sections 2 and 8 (b)): the F1 merge rule, the edge delay
rule (F4 i, N3), keyless holders (F3, N1, Q3) and the fields the totals tool reads. Each test fails without its rule.
Made-up addresses and fake chains only; run under tools/nonet."""
import contextlib
import copy
import hashlib
import io
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner", "patterns"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import discover  # noqa: E402
import graph  # noqa: E402
import pack_c  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
import test_S12a as t  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XNET3 as x3  # noqa: E402
import net  # noqa: E402
from rpc import Rpc  # noqa: E402
from unittest import mock  # noqa: E402
from keyless import is_keyless  # noqa: E402

P, A, B, C, W, Q, TL = t.P, t.A, t.B, t.C, t.W, t.G, t.Y
DEAD, ZERO, ONE = "0x000000000000000000000000000000000000dead", "0x" + "0" * 40, "0x" + "0" * 39 + "1"
CODE = {x: t.CONTRACT for x in (A, W, Q, TL)}
RNE = {"code": "rule-not-established"}


def key_sets(res):
    """Every key set anywhere in a routes result: figures, candidates and alternatives."""
    out = []

    def walk(x):
        if isinstance(x, dict):
            if isinstance(x.get("key_ids"), list) and x["key_ids"]:
                out.append(frozenset(x["key_ids"]))
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(res)
    return out


def scan(emissions, code=CODE):
    """{pattern number: {address: emission}}, W acts-as on A: -> (global graph, row result, annotations, log)."""
    tables = copy.deepcopy(emissions)
    tables.setdefault(29, {}).setdefault(A, t.em(edges=[t.getter_edge(W, A)]))
    out = t.run(t.FakeChain(code=code), tables, [{"row_id": "r1", "target": P + A}])
    g = out["rows"]["r1"]["graph"]
    graph.validate(g, scanner=True)
    return (t.nodes_of(out["global"]), routes.results(g, P + A, False), out["rows"]["r1"]["annotations"],
            out["log"])


def quorum(addr, members, rule="k-of-n", threshold=1, **f):
    base = dict(rule=rule, members=[P + m for m in members], members_complete=False, rule_basis="read")
    if rule != "all-of":
        base["threshold"] = threshold
    else:
        base["threshold"] = len(members)
    return t.node(addr, "quorum", **dict(base, **f))


def timelock(addr, delay, **f):
    base = dict(delay_seconds=delay, delay_is_floor=False, proposers=[P + B], executors=[P + B], admins=[],
                cancellers=[], open_execution=False, roles_complete=True, flavour="oz")
    return t.node(addr, "timelock", **dict(base, **f))


class F1Merge(unittest.TestCase):
    def test_threshold_clash(self):
        ns, res, _, log = scan({10: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=1)])},
                                11: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=2)])}})
        self.assertNotIn("threshold", ns[P + W])
        self.assertEqual(ns[P + W]["reasons"], [RNE])
        self.assertFalse([s for s in key_sets(res) if s & {P + B, P + C}])        # no route through the wallet
        self.assertTrue(any("threshold" in x for x in log))

    def test_members_clash(self):
        ns, res, _, _ = scan({10: {W: t.em(nodes=[t.multisig(W, [t.K, B], threshold=2)])},
                              11: {W: t.em(nodes=[t.multisig(W, [t.K, C], threshold=2)])}})
        self.assertNotIn("members", ns[P + W])
        self.assertEqual(ns[P + W]["reasons"], [RNE])
        self.assertFalse([x for x in key_sets(res) if x & {P + B, P + C}])        # no {B, C} way, no union

    def test_equal_readings_and_list_order(self):
        ns, _, _, _ = scan({10: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=2)])},
                            11: {W: t.em(nodes=[t.multisig(W, [C, B], threshold=2)])}})
        self.assertEqual((ns[P + W]["status"], ns[P + W]["threshold"]), ("resolved", 2))
        self.assertEqual(set(ns[P + W]["members"]), {P + B, P + C})

    def test_doubt_fields_merge_to_the_doubtful_value(self):
        src = [{"kind": "source-code", "at": P + W, "url": "https://example.org/w", "bytecode_match": True}]
        one = t.multisig(W, [B, C], threshold=2, members_complete=True, rule_basis="source", rule_evidence=src,
                         guard_status="none")
        two = t.multisig(W, [B, C], threshold=2, members_complete=False, rule_basis="read")
        n = discover._merge_nodes(P + W, [one, two], graph._default_spec(), [])
        self.assertEqual((n["status"], n["members_complete"], n["rule_basis"]), ("resolved", False, "read"))
        self.assertNotIn("rule_evidence", n)
        n = discover._merge_nodes(P + W, [dict(two, members_complete=True), two], graph._default_spec(), [])
        self.assertEqual((n["status"], n["members_complete"]), ("resolved", False))      # by AND, no doubt
        three = dict(copy.deepcopy(two), guard_status="not-analysed")    # `guard` is outside the rule: kept equal
        n = discover._merge_nodes(P + W, [two, three], graph._default_spec(), [])
        self.assertEqual((n["status"], n["guard_status"]), ("resolved", "not-analysed"))

    def test_timelock_delay_clash(self):
        ns, _, _, _ = scan({17: {W: t.em(nodes=[timelock(W, 48 * 3600)])},
                            18: {W: t.em(nodes=[timelock(W, 72 * 3600)])}})
        self.assertNotIn("delay_seconds", ns[P + W])
        self.assertEqual(ns[P + W]["reasons"], [RNE])

    def test_every_emission_is_compared(self):
        """Three readings, the first and the last differ: still a clash (F1 reads rule)."""
        ns, _, _, _ = scan({10: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=1)])},
                            11: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=1)])},
                            12: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=2)])}})
        self.assertNotIn("threshold", ns[P + W])

    def test_reads_of_every_emission(self):
        """An all-of reading has no threshold in reads; a k-of-n one does: the union is compared (review 2)."""
        a = quorum(Q, [B, C], rule="all-of")
        k = quorum(Q, [B, C], rule="k-of-n", threshold=1)
        n = discover._merge_nodes(P + Q, [a, k], graph._default_spec(), [])
        self.assertIn(RNE, n["reasons"])
        self.assertNotIn("rule", n)
        self.assertNotIn("threshold", n)            # 2 and 1: compared although the kept reading has none in reads

    def test_kind_clash_drops_the_rule(self):
        ns, res, _, _ = scan({10: {W: t.em(nodes=[t.multisig(W, [B, C], threshold=1)])},
                              11: {W: t.em(nodes=[quorum(W, [B, C], threshold=1)])}})
        w = ns[P + W]
        self.assertEqual(w["kind"], "multisig")
        self.assertIn(RNE, w["reasons"])
        self.assertNotIn({"code": "unknown-interface"}, w["reasons"])
        self.assertFalse(set(routes._Ctx.reads(w)) & set(w))
        self.assertFalse([s for s in key_sets(res) if s & {P + B, P + C}])


class EdgeDelay(unittest.TestCase):
    def merged(self, first, second):
        e1 = dict(t.getter_edge(B, A), delay_seconds=first[0], delay_is_floor=first[1])
        e2 = dict(t.getter_edge(B, A), delay_seconds=second[0], delay_is_floor=second[1])
        out = t.run(t.FakeChain(code=CODE), {1: {A: t.em(edges=[e1])}, 2: {A: t.em(edges=[e2])}},
                    [{"row_id": "r1", "target": P + A}])
        e = out["global"]["edges"][0]
        return e["delay_seconds"], e["delay_is_floor"]

    def test_differing_delays_keep_the_shorter_as_a_floor(self):
        self.assertEqual(self.merged((0, False), (3600, False)), (0, True))
        self.assertEqual(self.merged((3600, False), (0, False)), (0, True))

    def test_equal_delays_or_their_floors(self):                 # N3
        self.assertEqual(self.merged((3600, False), (3600, True)), (3600, True))
        self.assertEqual(self.merged((3600, True), (3600, False)), (3600, True))
        self.assertEqual(self.merged((3600, False), (3600, False)), (3600, False))


class Keyless(unittest.TestCase):
    def test_list(self):
        self.assertTrue(is_keyless(ONE))
        self.assertTrue(is_keyless("0x000000000000000000000000000000000000dEaD"))

    def test_edge_from_a_keyless_holder_is_dropped_and_noted(self):
        for who in (DEAD, ONE):
            with self.subTest(who=who):
                e = dict(t.getter_edge(who, A), power="mint", via=["mint(address,uint256)"])
                ns, res, ann, _ = scan({1: {A: t.em(edges=[e, t.getter_edge(who, A)])}})
                self.assertNotIn(P + who, ns)                       # never read, never a node
                self.assertFalse([s for s in key_sets(res) if P + who in s])
                self.assertIn({"read": "mint edge to " + P + A, "address": who}, ann[P + A]["keyless"])

    def test_keyless_never_a_sender_contrast_unchanged(self):
        g = {"nodes": [t.node(A)], "edges": [t.getter_edge(DEAD, A), t.getter_edge(B, A)]}
        self.assertEqual(powertest.senders(g, P + A), [P + B, P + A] if P + B < P + A else [P + A, P + B])
        self.assertIn(P + DEAD, powertest.senders(g, P + A, keyless=True))

    def test_two_of_three_with_a_dead_member(self):
        ns, res, ann, _ = scan({10: {W: t.em(nodes=[t.multisig(W, [B, C, DEAD], threshold=2)])}})
        self.assertEqual(ns[P + W]["members"], [P + B, P + C])
        self.assertEqual(ns[P + W]["threshold"], 2)
        self.assertIn(frozenset({P + B, P + C}), key_sets(res))
        self.assertEqual(ann[P + W]["keyless"], [{"read": "members of " + P + W, "address": DEAD}])

    def test_n1_all_of_quorum_with_a_keyless_member(self):
        ns, res, ann, _ = scan({10: {W: t.em(nodes=[quorum(W, [B, DEAD], rule="all-of")])}})
        w = ns[P + W]
        self.assertEqual((w["status"], w["reasons"]), ("not-resolved", [RNE]))
        self.assertNotIn("members", w)
        self.assertFalse([s for s in key_sets(res) if P + B in s])          # no rule way {B}
        self.assertTrue(ann[P + W]["keyless"])

    def test_complete_list_left_below_its_threshold(self):
        src = [{"kind": "source-code", "at": P + W, "url": "https://example.org/w", "bytecode_match": True}]
        ns, res, _, _ = scan({10: {W: t.em(nodes=[t.multisig(W, [B, DEAD], threshold=2, members_complete=True,
                                                             rule_basis="source", rule_evidence=src)])}})
        self.assertIn(RNE, ns[P + W]["reasons"])
        self.assertFalse([s for s in key_sets(res) if P + B in s])

    def test_q3_keyless_guard_is_not_cleared(self):
        ms = t.multisig(W, [B], threshold=1, guard=P + DEAD, guard_status="not-analysed")
        ns, res, _, _ = scan({10: {W: t.em(nodes=[ms])}})
        self.assertEqual((ns[P + W]["guard"], ns[P + W]["guard_status"]), (P + DEAD, "not-analysed"))
        self.assertFalse([r for r in res["powers"].values() if r["status"] in ("count", "at-most")])

    def test_q3_compound_timelock_whose_only_admin_is_keyless(self):
        tl = timelock(W, 3600, proposers=[], executors=[], admins=[P + DEAD], flavour="compound")
        ns, res, ann, _ = scan({18: {W: t.em(nodes=[tl])}})
        self.assertIn(RNE, ns[P + W]["reasons"])
        self.assertFalse(set(routes._Ctx.reads(ns[P + W])) & {"admins", "flavour"} & set(ns[P + W]))
        self.assertFalse([r for r in res["powers"].values() if r["status"] in ("count", "at-most")])
        self.assertTrue(ann[P + W]["keyless"])


class PackSites(unittest.TestCase):
    """Pattern 8 (pack_c): owner() read as 0x…dEaD or zero gives no holder and is noted."""

    def ctx(self, owner):
        script = {(TL, powertest._encode("executionDelay()", [])): ["0x" + "0" * 63 + "5"],
                  (TL, powertest._encode("owner()", [])): ["0x" + "0" * 24 + owner[2:]]}
        chain = t.FakeChain(code={TL: t.CONTRACT}, script=script)
        return {"chain": chain, "block": t.BLOCK, "block_hash": t.BLOCK_HASH, "node_id": P + TL, "address": TL,
                "graph": {"nodes": [], "edges": []}, "spec": graph._default_spec(), "logs": None, "candidates": [],
                "powertest": powertest}

    def test_owner_dead_or_zero(self):
        for owner in ("0x000000000000000000000000000000000000dEaD".lower(), ZERO):
            with self.subTest(owner=owner):
                em = pack_c.pattern_8(self.ctx(owner))
                tl = em["nodes"][0]
                self.assertEqual((tl["proposers"], tl["executors"]), ([], []))
                self.assertEqual(em["edges"], [])
                self.assertEqual(em["annotations"][P + TL]["keyless"], [{"read": "owner()", "address": owner}])


class Fields(x3.Base):
    """8 (b): scan_run and graph_sha256 in evidence; host_operators, endpoints_sha256 and replay in summary."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(net, "_dropped", {})
        p.start()
        self.addCleanup(p.stop)

    def test_written(self):
        hosts = ("rpc.one.example", "rpc.two.example")
        for h in hosts:
            x3.SERVE[h] = x3.chain_node(s12b.chain())
        with s12b.Env() as env:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                env.run("run", chain_=Rpc(endpoints=["https://" + h for h in hosts], pause=0, main=True))
            s = json.loads(s12b.read(env.path("run", "summary.json")))
            self.assertIs(s["replay"], False)
            self.assertEqual(set(s["http_requests"]), set(hosts))
            self.assertEqual(s["host_operators"], {"rpc.one.example": "one.example", "rpc.two.example": "two.example"})
            self.assertRegex(s["endpoints_sha256"], r"^[0-9a-f]{64}$")
            rows = [r["row_id"] for r in s["rows"] if r["state"] == "scanned"]
            self.assertTrue(rows)
            for rid in rows:
                ev = json.loads(s12b.read(env.path("run", "evidence", rid + ".json")))
                with open(env.path("run", "graphs", rid + ".json"), "rb") as f:
                    raw = f.read()
                self.assertEqual(ev["scan_run"], "run")
                self.assertEqual(ev["graph_sha256"], hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    unittest.main()
