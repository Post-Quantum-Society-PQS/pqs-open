# SPDX-License-Identifier: Apache-2.0
"""Row independence (package ROW-INDEP): each row of a run is what a run of that row alone gives (R1), a run costs no
more main-chain reads than its rows run alone (R2), and a mapping's gate never depends on which candidates the graph
holds (R3). Real packs, a made-up chain, made-up addresses; run under tools/nonet."""
import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import discover  # noqa: E402
import logsource  # noqa: E402
import net  # noqa: E402
import powertest  # noqa: E402
import scan  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
from classify import sel  # noqa: E402
from rpc import RpcError  # noqa: E402

P = "eip155:1:"
A, B, C, K, K2, TL = ("0x%040x" % (0x10000 + n) for n in (0xA, 0xB, 0xC, 0xE1, 0xE2, 0x71))
MNE = "members-not-enumerable"


class Mapped(xb.Contract):
    """A contract whose `maps` getters answer per address argument (absent: 0, or a revert for `revert`); `bad`
    answers a non-word."""

    def __init__(self, views=None, gated=None, maps=None, bad=(), revert=()):
        self.maps, self.bad, self.revert = dict(maps or {}), set(bad), set(revert)
        super().__init__(dict(views or {}, **{s: "0x" for s in self.maps}), gated)

    def call(self, frm, data):
        for s, m in self.maps.items():
            if data[:10] == sel(s):
                a = "0x" + data[-40:].lower()
                if s in self.revert and a not in m:
                    return xb.REVERT
                return "0x1234" if s in self.bad else xb.word(m.get(a, 0))
        return super().call(frm, data)


class Chain:
    """test_XBATCH's node behind `send`; counts the items asked. `fail`: selectors (or methods) that raise RpcError."""

    def __init__(self, contracts, fail=()):
        self.node, self.items, self.fail = xb.Node(contracts), 0, set(fail)

    def pin_block(self):
        return s12b.BLOCK, s12b.BLOCK_TS

    def send(self, items):
        out = []
        for m, p in items:
            self.items += 1
            if m in self.fail or m == "eth_call" and p[0]["data"][:10] in self.fail:
                raise RpcError("made-up failure")
            r = self.node.answer(m, p)
            out.append(None if r is xb.REVERT else r)
        return out


def run(contracts, targets, fail=(), candidates=None, logs=None):
    chain = Chain(contracts, fail)
    out = discover.discover_rows(chain, [{"row_id": t, "target": P + t, "candidates": candidates or []}
                                         for t in targets], block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={},
                                 logs=logs(chain) if callable(logs) else logs)     # a factory: logs over `chain`
    return out, chain.items


def minter_token(minters=()):
    return Mapped(views={"owner()": xb.word(K)}, maps={"isMinter(address)": {m: 1 for m in minters}})


def ward_token(wards=()):
    return Mapped(maps={"wards(address)": {w: 1 for w in wards}})


def gated(out, row, node):
    n = {x["id"]: x for x in out["rows"][row]["graph"]["nodes"]}[P + node]
    return n.get("gated_powers") or []


class R1(unittest.TestCase):
    def same(self, contracts, targets):
        both, _ = run(contracts, targets)
        for t in targets:
            alone, _ = run(contracts, [t])
            self.assertEqual(both["rows"][t], alone["rows"][t], t)
        return both

    def test_a_is_a_minter_of_b(self):
        out = self.same({A: xb.two_step(K), B: minter_token([A])}, [A, B])
        self.assertNotIn(P + A, {n["id"] for n in out["rows"][B]["graph"]["nodes"]})   # A is not B's candidate
        self.assertIn({"power": "mint", "code": MNE}, gated(out, B, B))

    def test_a_is_a_ward_of_b(self):
        out = self.same({A: xb.two_step(K), B: ward_token([A])}, [A, B])
        self.assertNotIn(P + A, {n["id"] for n in out["rows"][B]["graph"]["nodes"]})
        self.assertIn({"power": "acts-as", "code": MNE}, gated(out, B, B))

    def test_one_shared_owner(self):
        out = self.same({A: xb.two_step(K), B: xb.two_step(K)}, [A, B])
        for t in (A, B):
            self.assertIn(P + K, {n["id"] for n in out["rows"][t]["graph"]["nodes"]})

    def test_one_shared_timelock(self):
        tl = Mapped(views={"owner()": xb.word(K), "executionDelay()": xb.word(3600)})
        out = self.same({A: xb.two_step(TL), B: xb.two_step(TL), TL: tl}, [A, B])
        for t in (A, B):
            ns = {n["id"]: n for n in out["rows"][t]["graph"]["nodes"]}
            self.assertEqual(ns[P + TL]["kind"], "timelock")
            self.assertNotIn(P + (B if t == A else A), ns)          # the other row's target is not carried in

    def test_own_node_triggers_pattern_26_with_no_candidate(self):
        out = self.same({C: minter_token()}, [C])
        self.assertIn({"power": "mint", "code": MNE}, gated(out, C, C))

    def test_candidates_are_per_row(self):
        chain_c = {A: xb.two_step(K), B: minter_token([C]), C: xb.two_step(K)}
        rows = [{"row_id": "a", "target": P + A, "candidates": [P + C]}, {"row_id": "b", "target": P + B}]
        both = discover.discover_rows(Chain(chain_c), rows, block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={})
        alone = discover.discover_rows(Chain(chain_c), rows[1:], block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH,
                                       others={})
        self.assertEqual(both["rows"]["b"], alone["rows"]["b"])                   # a's candidate C is not b's


class R2(unittest.TestCase):
    def test_no_more_reads_than_the_rows_alone(self):
        for shared in (True, False):
            ts = ["0x%040x" % (0x10B00 + i) for i in range(5)]
            cs = {t: xb.two_step(K if shared else "0x%040x" % (0x20E00 + i)) for i, t in enumerate(ts)}
            _, n = run(cs, ts)
            self.assertLessEqual(n, sum(run(cs, [t])[1] for t in ts), shared)


class R3(unittest.TestCase):
    def test_minter_mapping_seen_without_candidates(self):
        out, _ = run({C: minter_token()}, [C])
        self.assertIn({"power": "mint", "code": MNE}, gated(out, C, C))

    def test_minter_trigger_malformed_is_doubt(self):
        tok = Mapped(maps={"isMinter(address)": {}}, bad={"isMinter(address)"})
        out, _ = run({C: tok}, [C])
        n = {x["id"]: x for x in out["rows"][C]["graph"]["nodes"]}[P + C]
        self.assertEqual(n["status"], "not-resolved")

    def test_minter_true_for_contrast_is_doubt(self):
        out, _ = run({C: minter_token([discover.powertest.CONTRAST])}, [C])
        n = {x["id"]: x for x in out["rows"][C]["graph"]["nodes"]}[P + C]
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))

    def test_ward_mapping_seen_without_candidates(self):
        out, _ = run({C: ward_token()}, [C])
        self.assertIn({"power": "acts-as", "code": MNE}, gated(out, C, C))

    def test_ward_trigger_malformed_is_doubt(self):
        tok = Mapped(maps={"wards(address)": {}}, bad={"wards(address)"})
        out, _ = run({C: tok}, [C])
        n = {x["id"]: x for x in out["rows"][C]["graph"]["nodes"]}[P + C]
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))

    def test_failed_trigger_read_is_read_failed(self):
        for sig, tok in (("isMinter(address)", minter_token()), ("wards(address)", ward_token())):
            with self.subTest(sig=sig):
                out, _ = run({C: tok}, [C], fail={sel(sig)})
                n = {x["id"]: x for x in out["rows"][C]["graph"]["nodes"]}[P + C]
                self.assertEqual(n["status"], "not-resolved")
                self.assertIn({"code": "read-failed"}, n["reasons"])


M = "0x%040x" % 0x10D1                                  # a minter no row has as a candidate


def reverting_minter(selector=True):
    """isMinter(a) reverts unless a is a minter (M is one); with `selector` False, T's code lacks 0xaa271e1a."""
    tok = Mapped(maps={"isMinter(address)": {M: 1}}, revert={"isMinter(address)"})
    if not selector:
        tok.code = s12b.solc_code(["name()"])
    return tok


class R1Fix(unittest.TestCase):
    """Fix round 1, R-1: an isMinter that reverts for non-minters gates `mint` by T's code, not by candidates."""

    def test_selector_in_code_gates_without_candidates(self):
        for cands in ([], [P + M]):
            with self.subTest(candidates=cands):
                out, _ = run({C: reverting_minter()}, [C], candidates=cands)
                self.assertIn({"power": "mint", "code": MNE}, gated(out, C, C))

    def test_no_selector_no_gate(self):
        out, _ = run({C: reverting_minter(selector=False)}, [C])
        self.assertNotIn({"power": "mint", "code": MNE}, gated(out, C, C))   # the stated residual (LIVE-READS)

    def test_failed_code_read_is_doubt(self):
        spec = importlib.util.spec_from_file_location("ri_pack_g", os.path.join(ROOT, "exposure-scanner", "patterns",
                                                                                 "pack_g.py"))
        pack_g = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pack_g)

        class NullCode(Chain):
            def send(self, items):
                return [None if m == "eth_getCode" else r for (m, _), r in zip(items, super().send(items))]

        g = {"control_spec": "control-1", "nodes": [{"id": P + C, "kind": "contract", "status": "resolved",
                                                     "reasons": [], "label": None, "proxy": None}], "edges": []}
        ctx = {"chain": NullCode({C: reverting_minter()}), "block": s12b.BLOCK, "block_hash": s12b.BLOCK_HASH,
               "node_id": P + C, "address": C, "graph": g, "spec": discover.graph.load_spec(), "logs": None,
               "candidates": [], "powertest": powertest}
        em = pack_g.PATTERNS[26](ctx)
        n = {x["id"]: x for x in em["nodes"]}[P + C]
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        with self.assertRaises(RpcError):                       # an RpcError passes: the driver's read-failed
            pack_g.PATTERNS[26](dict(ctx, chain=Chain({C: reverting_minter()}, fail={"eth_getCode"})))


class R2Fix(unittest.TestCase):
    """R-2: the rpc span budget is per row; a run still sends no more than its rows alone."""

    def test_span_budget_is_per_row(self):
        logs = logsource.LogSource("rpc", chain=Chain({}))
        logs._spans = {"0x" + "11" * 20: [[0, logsource.RPC_MAX_RANGE]]}     # an earlier row's spent budget
        run({A: xb.two_step(K)}, [A], logs=logs)
        self.assertNotIn("0x" + "11" * 20, logs._spans)

    def test_twenty_rows_with_rpc_logs_no_more_reads(self):
        for shared in (True, False):
            ts = ["0x%040x" % (0x10B00 + i) for i in range(20)]
            cs = {t: xb.two_step(K if shared else "0x%040x" % (0x20E00 + i)) for i, t in enumerate(ts)}
            rpc_logs = lambda c: logsource.LogSource("rpc", chain=c)      # noqa: E731
            many = run(cs, ts, logs=rpc_logs)[1]
            alone = sum(run(cs, [t], logs=rpc_logs)[1] for t in ts)
            self.assertLessEqual(many, alone, shared)


class Boom(Exception):
    pass


class Stop(Exception):
    stops_run = True


def raising_at(addr, exc):
    real = discover.load_packs

    def load(d):
        packs = real(d)

        def bad(ctx):
            if ctx["address"] == addr:
                raise exc
            return None
        return dict(packs, zz_boom=[bad])
    return mock.patch.object(discover, "load_packs", load)


class R3Fix(unittest.TestCase):
    """R-3: one row's exception fails that row only; an exception marked `stops_run` still stops the run."""

    def test_row_2_of_3_fails_alone(self):
        cs = {A: xb.two_step(K), B: xb.two_step(K2), C: xb.two_step(K)}
        with raising_at(B, Boom("made-up fault")):
            both, _ = run(cs, [A, B, C])
            self.assertIsInstance(both["failed"][B], Boom)
            self.assertNotIn(B, both["rows"])
            for t in (A, C):
                self.assertEqual(both["rows"][t], run(cs, [t])[0]["rows"][t], t)
            with self.assertRaises(Boom):                       # one target alone raises, as before
                discover.discover(Chain(cs), P + B, block=s12b.BLOCK, others={})

    def test_stops_run_still_stops(self):
        with raising_at(B, Stop("made-up stop")), self.assertRaises(Stop):
            run({A: xb.two_step(K), B: xb.two_step(K2), C: xb.two_step(K)}, [A, B, C])
        self.assertTrue(scan.MissingRead.stops_run)

    def scan_run(self, exc):
        with s12b.Env() as env, mock.patch.object(net, "_stopped", None):
            with open(os.path.join(env.packs, "pack_9.py"), "w") as f:
                f.write("import net\nB = %r\ndef p(ctx):\n    if ctx['address'] == B:\n%s\n    return None\n"
                        "PATTERNS = {9: p}\n" % (s12b.B, exc))
            code = env.run("run", chain_=s12b.chain())
            with open(env.path("run", "summary.json"), encoding="utf-8") as f:
                summary = json.load(f)
            return code, summary, os.path.exists(env.path("run", "graphs", "r1.json"))

    def test_scan_fails_that_row_only(self):
        code, summary, r1 = self.scan_run("        raise ValueError('made-up fault')")
        self.assertEqual((code, r1), (1, True))
        self.assertEqual(summary["failed"], [{"row_id": "r2", "error": "discovery failed: ValueError: made-up fault"}])
        self.assertEqual({r["row_id"]: r["state"] for r in summary["rows"]}, {"r1": "scanned", "r2": "failed"})

    def test_scan_net_stop_still_stops_the_run(self):
        code, summary, r1 = self.scan_run("        net.stop('made-up ceiling')\n        raise ValueError('after the stop')")
        self.assertEqual((code, r1), (1, False))
        self.assertIn("run stopped", summary["error"])


if __name__ == "__main__":
    unittest.main()
