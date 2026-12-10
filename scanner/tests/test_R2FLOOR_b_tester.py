# SPDX-License-Identifier: Apache-2.0
"""Part (b) of the routes-found floor, attacked (package R2-FLOOR; independent tester): the F1 clash rule, the edge
delay floor, keyless holders (F3, N1, Q3), the new run fields, and a test that joins the scanner to `r2.py agree`.
Made-up addresses; hosts are served by test_XNET3's no-socket handler, run under tools/nonet."""
import collections
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner", "patterns"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import net  # noqa: E402
import r2  # noqa: E402
import routes  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
import test_R2FLOOR_b as rb  # noqa: E402
import test_S12a as t  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
import test_XNET3 as x3  # noqa: E402

P, A, B, C, W = rb.P, rb.A, rb.B, rb.C, rb.W
DEAD, ONE, RNE = rb.DEAD, rb.ONE, rb.RNE
DEAD_MIXED = "0x000000000000000000000000000000000000dEaD"
FFFF, X10000 = "0x%040x" % 0xFFFF, "0x%040x" % 0x10000
ms = t.multisig


def shown(em):
    """-> (W's merged node, every key set of the row's results, W's keyless notes)."""
    ns, res, ann, _ = rb.scan(em)
    return ns.get(P + W, {}), rb.key_sets(res), ann.get(P + W, {}).get("keyless")


class Clash(unittest.TestCase):
    def test_three_readings_one_differs(self):
        for f, vals in (("threshold", (2, 2, 1)), ("threshold", (1, 2, 2)),
                        ("members", ([B, C], [C, B], [B, "0x" + "d" * 40])),
                        ("members", ([B, "0x" + "d" * 40], [C, B], [B, C]))):
            with self.subTest(field=f, vals=vals):
                ems = [ms(W, [B, C], threshold=2) for _ in range(3)]
                for n, v in zip(ems, vals):
                    n[f] = [P + x for x in v] if f == "members" else v
                w, keys, _ = shown({10 + i: {W: t.em(nodes=[n])} for i, n in enumerate(ems)})
                self.assertNotIn(f, w)
                self.assertEqual((w["status"], w["reasons"]), ("not-resolved", [RNE]))
                self.assertEqual(keys, [])                       # no figure through the wallet

    def test_one_reading_without_the_field_is_no_clash(self):
        """Pinned (design 2: "two emissions carry the field with different values"): absent is not a value."""
        bare = {k: v for k, v in ms(W, [B, C], threshold=2).items() if k != "threshold"}
        w, keys, _ = shown({10: {W: t.em(nodes=[ms(W, [B, C], threshold=2)])}, 11: {W: t.em(nodes=[bare])}})
        self.assertEqual((w["threshold"], w["status"]), (2, "resolved"))
        self.assertTrue(keys and all(len(k) == 2 for k in keys))   # never fewer keys than the one reading

    def test_contract_node_clash_stays_unknown_interface(self):
        c2 = dict(t.node(A), proxy={"kind": "eip1967", "implementation": P + C})
        out = t.run(t.FakeChain(code=rb.CODE), {1: {A: t.em(nodes=[t.node(A)], edges=[t.getter_edge(W, A)])},
                                                2: {A: t.em(nodes=[c2])}}, [{"row_id": "r1", "target": P + A}])
        a = t.nodes_of(out["global"])[P + A]
        self.assertEqual((a["status"], a["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))


class DelayFloor(unittest.TestCase):
    def merged(self, *readings):
        es = []
        for r in readings:
            e = t.getter_edge(B, A)
            if r is None:
                e.pop("delay_seconds", None)
                e.pop("delay_is_floor", None)
            else:
                e.update(delay_seconds=r[0], delay_is_floor=r[1])
            es.append(e)
        out = t.run(t.FakeChain(code=rb.CODE), {i + 1: {A: t.em(edges=[e])} for i, e in enumerate(es)},
                    [{"row_id": "r1", "target": P + A}])
        e = out["global"]["edges"][0]
        return e["delay_seconds"], e["delay_is_floor"]

    def test_never_longer_than_any_reading_and_floored(self):
        for rs, want in ((((7200, False), (3600, False), (7200, False)), (3600, True)),
                         (((3600, True), (7200, False)), (3600, True)),       # a clash after a floor
                         (((7200, True), (3600, False)), (3600, True)),
                         (((7200, False), (3600, True)), (3600, True)),
                         (((0, False), (0, False)), (0, False)),
                         (((0, True), (0, False), (0, False)), (0, True)),
                         ((None, (3600, False)), (0, True)),                   # pinned: a missing delay reads 0
                         (((3600, False), None), (0, True))):
            with self.subTest(rs=rs):
                self.assertEqual(self.merged(*rs), want)


class Keyless(unittest.TestCase):
    def test_upper_and_mixed_case_and_the_range_edge(self):
        w, keys, notes = shown({10: {W: t.em(nodes=[ms(W, [B, DEAD_MIXED, FFFF, X10000], threshold=2)])}})
        self.assertEqual(w["members"], [P + B, P + X10000])          # 0xffff out, 0x10000 in
        self.assertEqual(w["threshold"], 2)
        self.assertEqual(sorted(n["address"] for n in notes), [DEAD, FFFF])
        self.assertTrue(keys and all(k == {P + B, P + X10000} for k in keys))

    def test_drop_never_lowers_the_key_count(self):
        src = [{"kind": "source-code", "at": P + W, "url": "https://example.org/w", "bytecode_match": True}]
        for name, node, stands in (("complete 2 of 3", ms(W, [B, C, DEAD], threshold=2, members_complete=True,
                                                           rule_basis="source", rule_evidence=src), True),
                                   ("incomplete 2 of 3", ms(W, [B, C, DEAD], threshold=2), True),
                                   ("incomplete 3 of 3", ms(W, [B, C, DEAD], threshold=3), False),
                                   ("incomplete 1 of 1, only member keyless", ms(W, [DEAD], threshold=1), False),
                                   ("quorum 2 of 2, one keyless", rb.quorum(W, [B, DEAD], threshold=2), False)):
            with self.subTest(name=name):
                w, keys, _ = shown({10: {W: t.em(nodes=[node])}})
                self.assertTrue(all(len(k) >= node["threshold"] for k in keys), keys)
                self.assertEqual(bool(keys), stands)            # the figure over the other keys stands
                self.assertEqual(w["threshold"], node["threshold"])

    def test_drop_never_clears_a_reason(self):
        node = dict(ms(W, [B, C, DEAD], threshold=2), status="not-resolved", reasons=[{"code": "read-failed"}])
        w, _, notes = shown({10: {W: t.em(nodes=[node])}})
        self.assertEqual((w["status"], w["reasons"]), ("not-resolved", [{"code": "read-failed"}]))
        self.assertTrue(notes)

    def test_n1_all_of_with_a_mixed_case_keyless_member(self):
        w, keys, notes = shown({10: {W: t.em(nodes=[rb.quorum(W, [B, DEAD_MIXED], rule="all-of")])}})
        self.assertEqual((w["status"], w["reasons"]), ("not-resolved", [RNE]))
        self.assertEqual(keys, [])
        self.assertTrue(notes)

    def test_a_reading_with_and_one_without_the_keyless_member_agree(self):
        """After the drop [B, C, dead] and [B, C] are one reading: no clash, the keyless case still noted."""
        w, keys, notes = shown({10: {W: t.em(nodes=[ms(W, [B, C, DEAD], threshold=2)])},
                                11: {W: t.em(nodes=[ms(W, [B, C], threshold=2)])}})
        self.assertEqual((w["status"], w["members"]), ("resolved", [P + B, P + C]))
        self.assertTrue(notes)

    def test_edge_from_a_mixed_case_keyless_holder(self):
        e = dict(t.getter_edge(DEAD_MIXED, A), power="mint", via=["mint(address,uint256)"])
        ns, res, ann, _ = rb.scan({1: {A: t.em(edges=[e])}})
        self.assertFalse([k for k in rb.key_sets(res) if any(x.lower().endswith("dead") for x in k)])
        self.assertIn({"read": "mint edge to " + P + A, "address": DEAD}, ann[P + A]["keyless"])

    def test_target_itself_keyless(self):
        """A row whose target is 0x…0001: read, never a favourable figure, no error."""
        out = t.run(t.FakeChain(code={ONE: t.CONTRACT}), {29: {ONE: t.em(edges=[t.getter_edge(B, ONE)])}},
                    [{"row_id": "r1", "target": P + ONE}])
        res = routes.results(out["rows"]["r1"]["graph"], P + ONE, False)
        self.assertFalse([p for p in res["powers"].values() if p["status"] in ("count", "at-most")])


A_OPS = "publicnode.com,nownodes.io,drpc.org"                 # each set keeps a host on every chain and two
B_OPS = "blastapi.io,cloudflare-eth.com,optimism.io,tenderly.co"   # non-relay operators on the main chain
C_OPS = "nownodes.io,blastapi.io,optimism.io,tenderly.co"     # shares an operator with A


class Node(xb.Node):
    def answer(self, m, p):
        return hex(s12b.BLOCK) if m == "eth_blockNumber" else super().answer(m, p)


class TwoRuns(x3.Base):
    """Two control-1 runs of one row at one block, disjoint --operators, --logs rpc, each recorded; then agree."""

    def setUp(self):
        super().setUp()
        for obj, name, v in ((net, "_dropped", {}), (rpc, "OPERATORS", None)):
            p = mock.patch.object(obj, name, v)
            p.start()
            self.addCleanup(p.stop)
        net.set_ceilings(5000, 5000)
        node = Node(xb.CASES["a"])            # T: owner() K, an EOA; execute passes from K only
        for us in [u for _, _, u in rpc.CHAINS.values()] + [u for _, u in rpc.EVIDENCE.values()]:
            for u in us:
                x3.SERVE[rpc._host(u)] = node.serve
        self.d = tempfile.mkdtemp(prefix="r2b-")
        self.addCleanup(shutil.rmtree, self.d)
        self.rows = self.p("rows.json")
        with open(self.rows, "w") as f:
            json.dump([{"row_id": "r1", "name": "toy", "category": "token", "target": "eip155:1:" + xb.T,
                        "address_source": "https://example.org/1", "doc_urls": [], "web_domains": []}], f)
        os.makedirs(self.p("none"))

    def p(self, *a):
        return os.path.join(self.d, *a)

    def run_scan(self, name, ops):
        for k, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()), ("_dropped", {})):
            setattr(net, k, v)
        os.makedirs(self.p("rec-" + name))
        argv = [self.rows, "--rules", "control-1", "--out", self.p(name), "--block", str(s12b.BLOCK),
                "--records", self.p("rec-" + name), "--overrides", self.p("none"), "--version", "v-test.1",
                "--logs", "rpc", "--record", self.p("fx-" + name), "--operators", ops]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(scan.main(argv, chain=None, others={}, packs_dir=None), 0)
        with open(self.p(name, "summary.json")) as f:
            return json.load(f)

    def agree(self, a, b, rec_b, rec_a=None, out="agree"):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = r2.main(["agree", self.p(a), self.p(b), self.rows, "--recording",
                            rec_a or self.p("fx-" + a, "calls.jsonl"), "--recording", rec_b, "--out", self.p(out)])
        doc = None
        if code == 0:
            with open(self.p(out + ".json")) as f:
                doc = json.load(f)
        return code, doc, err.getvalue()

    def assert_good(self, doc):
        f = doc["floor"]
        self.assertEqual(f["table_a"]["1 key"]["0 s"], 1)        # K alone, no delay
        self.assertEqual(sum(sum(v.values()) for v in f["table_a"].values()), 1)
        self.assertEqual(f["two_readings_differed"], 0)
        self.assertEqual(doc["readings"]["differed"], [])

    def test_two_readings_then_agree(self):
        sa, sb = self.run_scan("A", A_OPS), self.run_scan("B", B_OPS)
        ops = lambda s: {rpc.operator("https://" + h) for h, n in s["http_requests"].items() if n}   # noqa: E731
        self.assertFalse(ops(sa) & ops(sb))
        self.assertEqual(sa["endpoints_sha256"], sb["endpoints_sha256"])
        self.assertEqual((sa["replay"], sa["logs"]), (False, "rpc"))
        rb2 = self.p("fx-B", "calls.jsonl")
        with self.subTest("two honest runs, their own recordings (equal bytes allowed, r2.py fixed)"):
            code, doc, err = self.agree("A", "B", rb2)
            self.assertEqual(code, 0, err)
            self.assert_good(doc)
        with self.subTest("the same recording file given for both runs is refused"):
            code, _, err = self.agree("A", "B", rb2, rec_a=rb2, out="same")
            self.assertEqual(code, 2, err)
        with self.subTest("graph bytes changed after the hash"):
            shutil.copytree(self.p("B"), self.p("Bg"))
            with open(self.p("Bg", "graphs", "r1.json"), "a") as f:
                f.write(" ")
            code, doc, err = self.agree("A", "Bg", rb2, out="g")
            self.assertIn(code, (0, 2))
            if code == 0:
                self.assertEqual(sum(sum(v.values()) for v in doc["floor"]["table_a"].values()), 0)
                self.assertEqual(doc["floor"]["lines"][r2.UNCHECKED], 1)
        with self.subTest("evidence names another run"):
            shutil.copytree(self.p("B"), self.p("Be"))
            with open(self.p("Be", "evidence", "r1.json")) as f:
                ev = json.load(f)
            with open(self.p("Be", "evidence", "r1.json"), "w") as f:
                json.dump(dict(ev, scan_run="A"), f)
            code, doc, err = self.agree("A", "Be", rb2, out="e")
            self.assertIn(code, (0, 2))
            if code == 0:
                self.assertEqual(doc["floor"]["lines"][r2.UNCHECKED], 1)
        for name, change in (("replay true", {"replay": True}), ("replay missing", {"replay": None}),
                             ("logs not rpc", {"logs": "none"}), ("no endpoints_sha256", {"endpoints_sha256": None}),
                             ("other endpoint list", {"endpoints_sha256": "0" * 64}),
                             ("host map lies", {"host_operators": {h: "other.example" for h in sb["http_requests"]}})):
            with self.subTest(name):
                shutil.copytree(self.p("B"), self.p("Bs"))
                s = {k: v for k, v in dict(sb, **change).items() if v is not None}
                with open(self.p("Bs", "summary.json"), "w") as f:
                    json.dump(s, f)
                code, _, err = self.agree("A", "Bs", rb2, out="s")
                self.assertEqual(code, 2, name)
                shutil.rmtree(self.p("Bs"))
        with self.subTest("a shared operator"):
            self.run_scan("C", C_OPS)
            code, _, err = self.agree("A", "C", self.p("fx-C", "calls.jsonl"), out="c")
            self.assertEqual(code, 2)
            self.assertIn("both runs", err)


if __name__ == "__main__":
    unittest.main()
