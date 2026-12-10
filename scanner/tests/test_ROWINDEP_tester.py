# SPDX-License-Identifier: Apache-2.0
"""Row independence, attacked (package ROW-INDEP; independent tester). R1: each row of a run equals a run of that row
alone (same block, same answers). R2: main-chain items asked by n rows <= the sum of the n single-row runs. R3: pattern
26's gate does not depend on the candidates; a failed, missing, empty or malformed trigger read is doubt. Plus review
items 1 to 6. Made-up addresses and fake chains only; run under tools/nonet."""
import collections
import contextlib
import hashlib
import importlib.util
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
import logsource  # noqa: E402
import net  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
from unittest import mock  # noqa: E402
import routes  # noqa: E402
import test_R2FLOOR_b_tester as rbt  # noqa: E402
import test_ROWINDEP as ri  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_S06g as g6  # noqa: E402
import test_XBATCH as xb  # noqa: E402
from classify import sel  # noqa: E402
from rpc import RpcError  # noqa: E402

P = ri.P


def addr(n):
    return "0x%040x" % (0x30000 + n)


T, A, B, O, TL, K, K2, H, C, W1, W2 = (addr(n) for n in (1, 0xA, 0xB, 0x0E, 0x71, 0xE1, 0xE2, 0xA1, 0xC1, 0x51, 0x52))
VER = "0x" + "%064x" % 32 + "%064x" % 5 + b"1.3.0".hex().ljust(64, "0")
MNE = "members-not-enumerable"
CLEAN = ("account", "not-seen", "resolved", [])


def owners(*ks):
    return "0x" + "%064x" % 32 + "%064x" % len(ks) + "".join("%064x" % int(k, 16) for k in ks)


def safe(ks, nonce):
    return xb.Contract(views={"getThreshold()": xb.word(1), "getOwners()": owners(*ks), "nonce()": xb.word(nonce),
                              "VERSION()": VER, "getModulesPaginated(address,uint256)":
                                  "0x" + "%064x" % 64 + "%064x" % 1 + "%064x" % 0})


class Flaky(ri.Chain):
    """`flaky` {(method, address or to): [outcome, ...]}: each ask of that read takes the next outcome, "bad" (an
    answer that is not hex: _Once raises after keeping the batch's good answers) or "err" (the whole send raises);
    when the list is used up it answers. `asks` counts items per read key."""

    def __init__(self, contracts, fail=(), flaky=None):
        super().__init__(contracts, fail)
        self.flaky = {k: list(v) for k, v in (flaky or {}).items()}
        self.asks = collections.Counter()

    def send(self, items):
        out = []
        for m, p in items:
            who = p[0]["to"] if m == "eth_call" else p[0].get("address") if m == "eth_getLogs" else p[0] if p else None
            who = who.lower() if isinstance(who, str) and m != "eth_getBlockByNumber" else None
            self.asks[(m, who)] += 1
            q = self.flaky.get((m, who))
            if q:
                x = q.pop(0)
                if x == "err":
                    self.items += 1
                    raise RpcError("made-up failure")
                if x == "bad":
                    self.items += 1
                    out.append("0xzz")
                    continue
            out += super().send([(m, p)])
        return out


def rows_of(targets):
    return [{"row_id": "r%d" % i, "target": P + t} for i, t in enumerate(targets)]


def go(contracts, rws, **kw):
    ch = Flaky(contracts, **kw)
    return discover.discover_rows(ch, rws, block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={}), ch.items


def node(out, row, a):
    n = {x["id"]: x for x in out["rows"][row]["graph"]["nodes"]}.get(P + a)
    return n and (n["kind"], n.get("class"), n["status"], [r["code"] for r in n["reasons"]])


def results(out, row, t):
    return {p: r["display"] for p, r in routes.results(out["rows"][row]["graph"], P + t, False)["powers"].items()}


class Mgr(xb.Contract):
    """A pausing manager: getPauser(T) answers H, any other argument 0."""

    def call(self, frm, data):
        if data[:10] == sel("getPauser(address)"):
            return xb.word(H) if data[-40:] == T[2:] else xb.word(0)
        return super().call(frm, data)


class AccessControl(ri.Mapped):
    """Not enumerable: hasRole(any role, K) true, false for anyone else; getRoleAdmin answers 0x00."""

    def __init__(self):
        super().__init__(views={"hasRole(bytes32,address)": "0x", "getRoleAdmin(bytes32)": xb.word(0)})

    def call(self, frm, data):
        if data[:10] == sel("hasRole(bytes32,address)"):
            return xb.word(1 if data[-40:] == K[2:] else 0)
        return super().call(frm, data)


# Scenarios with cross-row links (item 2): {name: (contracts, targets)}
SCENES = {
    "shared owner": ({A: xb.two_step(K), B: xb.two_step(K)}, [A, B]),
    "row is the other's owner": ({A: xb.two_step(O), O: xb.two_step(K)}, [A, O]),
    "row is the other's timelock": ({A: xb.two_step(TL), TL: ri.Mapped(views={"owner()": xb.word(K),
                                                                              "executionDelay()": xb.word(3600)})},
                                    [A, TL]),
    "row is the other's minter": ({A: xb.two_step(K), B: ri.minter_token([A])}, [A, B]),
    "row is the other's ward": ({A: xb.two_step(K), B: ri.ward_token([A])}, [A, B]),
    "same target twice": ({A: xb.two_step(K)}, [A, A]),
    "wallets share a key": ({W1: safe([K], 0), W2: safe([K], 3)}, [W1, W2]),
    "wallet, its key as a row": ({W2: safe([K], 3)}, [W2, K]),
    "manager and its target": ({T: xb.two_step(K), C: Mgr(views={"getPauser(address)": "0x"})}, [C, T]),
    "role holder as a row": ({T: AccessControl(), W1: safe([K], 0)}, [W1, T]),
}


class CandidatesPerRow(unittest.TestCase):
    def test_another_rows_candidate_is_not_mine(self):
        """Row a lists the pausing manager C as its candidate; row b (T) does not: b equals T alone."""
        cs = {A: xb.two_step(K), T: xb.two_step(K), C: Mgr(views={"getPauser(address)": "0x"})}
        both, _ = go(cs, [{"row_id": "a", "target": P + A, "candidates": [P + C]}, {"row_id": "b", "target": P + T}])
        alone, _ = go(cs, [{"row_id": "b", "target": P + T}])
        self.assertEqual(both["rows"]["b"], alone["rows"]["b"])


# ---------------------------------------------------------------- _RowReads itself (item 1)

class Inner:
    """answers {key: answer}; "bad" -> not hex; "err" -> the whole send raises. Counts items sent."""

    def __init__(self, answers):
        self.answers, self.sent = answers, []

    def send(self, items):
        self.sent += items
        if any(self.answers.get(p[0]) == "err" for _, p in items):
            raise RpcError("made up")
        return ["0xzz" if self.answers.get(p[0]) == "bad" else self.answers.get(p[0], "0x01") for _, p in items]


def code(a):
    return ("eth_getCode", [a, "0x1"])


class RowReadsUnit(unittest.TestCase):
    def setUp(self):
        self.inner = Inner({"y": "bad", "z": "err"})
        self.once = discover._Once(self.inner, 1)

    def test_rows_note_only_what_they_asked(self):
        a, b = discover._RowReads(self.once), discover._RowReads(self.once)
        a.send([code("x"), code("w")])
        b.send([code("x")])
        self.assertEqual([p[0] for _, p, _ in a.served], ["x", "w"])
        self.assertEqual([p[0] for _, p, _ in b.served], ["x"])            # cached for a, asked by b: noted for b
        self.assertEqual(len(self.inner.sent), 2)                         # x sent once for both rows

    def test_batch_with_one_unsound_item(self):
        a, b = discover._RowReads(self.once), discover._RowReads(self.once)
        with self.assertRaises(RpcError):
            a.send([code("x"), code("y")])
        self.assertEqual([p[0] for _, p, _ in a.served], ["x"])            # the good answer, asked by a
        self.assertEqual(b.served, [])                                    # b asked nothing
        with self.assertRaises(RpcError):
            b.send([code("y")])                                           # never cached: asked again
        self.assertEqual(b.served, [])
        self.assertEqual([p[0] for _, p in self.inner.sent].count("y"), 2)

    def test_whole_send_fails_after_another_row_cached_part(self):
        a, b = discover._RowReads(self.once), discover._RowReads(self.once)
        a.send([code("x")])
        with self.assertRaises(RpcError):
            b.send([code("x"), code("z")])
        self.assertEqual([p[0] for _, p, _ in b.served], ["x"])            # asked by b, answered (from the cache)
        with self.assertRaises(RpcError):
            a.send([code("z")])
        self.assertEqual([p[0] for _, p, _ in a.served], ["x"])

    def test_noted_once_per_row(self):
        a = discover._RowReads(self.once)
        a.send([code("x"), code("x")])
        a.send([code("x")])
        a.batch([("eth_getCode", ["x"])])
        self.assertEqual([p for _, p, _ in a.served], [["x", "0x1"]])


# ---------------------------------------------------------------- R1 and R2 over scenarios, both orders (item 2)

class R1R2(unittest.TestCase):
    def check(self, contracts, targets, **kw):
        both, n = go(contracts, rows_of(targets), **kw)
        alone_n = 0
        for i, t in enumerate(targets):
            one, m = go(contracts, [{"row_id": "r%d" % i, "target": P + t}], **kw)
            alone_n += m
            self.assertEqual(both["rows"]["r%d" % i], one["rows"]["r%d" % i], "row %d (%s)" % (i, t))
        self.assertLessEqual(n, alone_n)
        return both

    def test_scenes_both_orders(self):
        for name, (cs, ts) in SCENES.items():
            for order in (ts, ts[::-1]):
                with self.subTest(scene=name, order=[t[-2:] for t in order]):
                    self.check(cs, order)

    def test_scenes_with_a_failed_read(self):
        """Every scene again with the shared key's nonce always failing: still each row as alone."""
        for name, (cs, ts) in SCENES.items():
            with self.subTest(scene=name):
                self.check(cs, ts, flaky={("eth_getTransactionCount", K): ["err"] * 99})

    def test_global_is_first_row_first(self):
        out, _ = go({W1: safe([K], 0), W2: safe([K], 3)}, rows_of([W1, W2]))
        g = {n["id"]: n for n in out["global"]["nodes"]}
        self.assertEqual(g[P + K]["class"], "not-seen")                     # r0's reading of K, not r1's
        out, _ = go({W1: safe([K], 0), W2: safe([K], 3)}, rows_of([W2, W1]))
        self.assertEqual({n["id"]: n for n in out["global"]["nodes"]}[P + K]["class"], "probably-visible")


# ---------------------------------------------------------------- the shared cache with a flaky read (item 1)

class SharedCacheFlaky(unittest.TestCase):
    """A and B share their owner K. K's nonce read fails (twice: the driver retries once) for the first row to ask,
    then answers; and the other way round (answers, then would fail). A read that fails is never cached."""
    CS = {A: xb.two_step(K), B: xb.two_step(K)}

    def alone(self, t, row, fails):
        f = {("eth_getTransactionCount", K): ["err"] * 99} if fails else {}
        return go(self.CS, [{"row_id": row, "target": P + t}], flaky=f)[0]["rows"][row]

    def test_fails_for_the_first_row_then_answers(self):
        for kind in ("err", "bad"):
            with self.subTest(kind=kind):
                out, _ = go(self.CS, rows_of([A, B]), flaky={("eth_getTransactionCount", K): [kind, kind]})
                self.assertEqual(out["rows"]["r0"], self.alone(A, "r0", True))
                self.assertEqual(out["rows"]["r1"], self.alone(B, "r1", False))
                self.assertEqual(node(out, "r0", K)[2:], ("not-resolved", ["read-failed"]))
                self.assertEqual(node(out, "r1", K), CLEAN)

    def test_answers_for_the_first_row_then_would_fail(self):
        ch = Flaky(self.CS)
        out = discover.discover_rows(ch, rows_of([A, B]), block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={})
        self.assertEqual(ch.asks[("eth_getTransactionCount", K)], 1)        # asked once: the second row is served
        for i, t in enumerate((A, B)):                                       # from the cache, as if it answered
            self.assertEqual(out["rows"]["r%d" % i], self.alone(t, "r%d" % i, False))

    def test_records_hold_only_own_reads(self):
        """No row's evidence holds a read naming a node outside its own graph: B's records never cite A."""
        out, _ = go({A: xb.two_step(K), B: xb.two_step(K2)}, rows_of([A, B]))
        for row, other in (("r0", B), ("r1", A)):
            for rec in out["rows"][row]["evidence"]:
                self.assertNotIn(other, [x.lower() for x in rec["argv"] if isinstance(x, str)], (row, rec["argv"]))


# ---------------------------------------------------------------- item 3: a bare EOA row

class BareEOARow(unittest.TestCase):
    def test_eoa_row_alone_and_in_batches(self):
        """Pinned: a no-code row is a plain not-seen account and "1 key" for every power, alone and in every batch
        below. (The accepted scanner gave probably-visible after a row whose wallet lists it with a count of 3, and
        read-failed after a row whose wallet pattern failed: X-03 point 9, `unlisted`, run-wide.)"""
        cases = [({}, [K], {}),
                 ({W2: safe([K], 3)}, [W2, K], {}),
                 ({W1: safe([K], 0)}, [W1, K], {}),
                 ({W1: safe([K], 0)}, [W1, K], {"fail": {sel("nonce()")}})]
        for cs, ts, kw in cases:
            with self.subTest(targets=[t[-2:] for t in ts], **{k: True for k in kw}):
                out, _ = go(cs, rows_of(ts), **kw)
                r = "r%d" % ts.index(K)
                self.assertEqual(node(out, r, K), CLEAN)
                self.assertEqual(set(results(out, r, K).values()), {"1 key"})


# ---------------------------------------------------------------- item 4: a key seen only from another row

class KeySeenFromAnotherRow(unittest.TestCase):
    def test_smallest_case(self):
        """Pinned (method limit): K owns Safe W1 (nonce 0) and Safe W2 (nonce 3, so K's signatures are public).
        Row W1 shows K not-seen with no doubt; row W2 shows K probably-visible. The accepted scanner gave
        probably-visible in both rows."""
        out, _ = go({W1: safe([K], 0), W2: safe([K], 3)}, rows_of([W1, W2]))
        self.assertEqual(node(out, "r0", K), CLEAN)
        self.assertEqual(node(out, "r1", K), ("account", "probably-visible", "resolved", []))
        for row, w in (("r0", W1), ("r1", W2)):
            self.assertEqual(set(results(out, row, w).values()), {"at most 1 key; not resolved: " + MNE})


# ---------------------------------------------------------------- item 6: patterns 23 and pack_a 25

class LeftPatterns(unittest.TestCase):
    def test_pattern_23_member_not_a_candidate(self):
        """K holds every role (not enumerable, no logs), K is not a candidate: no gate from pattern 23; the row is
        not-resolved unknown-interface (the absence sweep), every power "not resolved: unknown-interface". With K
        as the row's candidate: the members-not-enumerable gates."""
        out, _ = go({T: AccessControl()}, rows_of([T]))
        n = {x["id"]: x for x in out["rows"]["r0"]["graph"]["nodes"]}[P + T]
        self.assertEqual((n["status"], n.get("gated_powers") or []), ("not-resolved", []))
        self.assertEqual(set(results(out, "r0", T).values()), {"not resolved: unknown-interface"})
        out, _ = go({T: AccessControl()}, [{"row_id": "r0", "target": P + T, "candidates": [P + K]}])
        n = {x["id"]: x for x in out["rows"]["r0"]["graph"]["nodes"]}[P + T]
        self.assertIn({"power": "acts-as", "code": MNE}, n["gated_powers"])

    def test_pack_a_25_manager_not_a_candidate(self):
        """FINDING (left open by the build): T owned by K, manager C answers getPauser(T) = H. Alone, T shows
        "1 key" for pause (K only, no doubt); with C as the row's candidate, pause is "at most 1 key; not
        resolved: power-not-established". Rows of C and T together give T the same "1 key"."""
        cs = {T: xb.two_step(K), C: Mgr(views={"getPauser(address)": "0x"})}
        for ts in ([T], [C, T]):
            out, _ = go(cs, rows_of(ts))
            self.assertEqual(results(out, "r%d" % ts.index(T), T)["pause"], "1 key")
        out, _ = go(cs, [{"row_id": "r0", "target": P + T, "candidates": [P + C]}])
        self.assertEqual(results(out, "r0", T)["pause"], "at most 1 key; not resolved: power-not-established")


# ---------------------------------------------------------------- R3: pattern 26's own trigger

class Minter(ri.Mapped):
    """isMinter: `contrast` answers for the contrast, `others` for anyone else, `who` true."""

    def __init__(self, contrast, others=None, who=()):
        self.contrast, self.others, self.who = contrast, others, {w.lower() for w in who}
        super().__init__(views={"owner()": xb.word(K), "isMinter(address)": "0x"})

    def call(self, frm, data):
        if data[:10] == sel("isMinter(address)"):
            a = "0x" + data[-40:]
            if a in self.who:
                return xb.word(1)
            r = self.contrast if a == discover.powertest.CONTRAST.lower() else self.others
            return xb.REVERT if r is None else r
        return super().call(frm, data)


def t_node(out, row="r0", t=T):
    return {x["id"]: x for x in out["rows"][row]["graph"]["nodes"]}[P + t]


class R3Pattern26(unittest.TestCase):
    def favourable(self, out):
        n = t_node(out)
        return n["status"] == "resolved" and {"power": "mint", "code": MNE} not in (n.get("gated_powers") or [])

    def test_gate_same_with_or_without_candidates(self):
        for who in ((), (A,)):
            with self.subTest(minters=len(who)):
                tok = Minter(xb.word(0), xb.word(0), who)
                cs = {T: tok, A: xb.two_step(K)}
                g = [t_node(go(cs, [dict(r0, candidates=c)])[0]).get("gated_powers")
                     for r0 in ({"row_id": "r0", "target": P + T},) for c in ([], [P + A], [P + A, P + B])]
                self.assertTrue(all(x == g[0] for x in g), g)
                self.assertIn({"power": "mint", "code": MNE}, g[0])

    def test_trigger_failures_never_favourable(self):
        for r in ("0x12", "0x" + "0" * 63 + "2", "0x" + "ff" * 32, "0x" + "0" * 66, "0x" + "00" * 31):
            with self.subTest(trigger=r):
                out, _ = go({T: Minter(r, xb.word(0))}, rows_of([T]))
                self.assertFalse(self.favourable(out))
                self.assertEqual(t_node(out)["status"], "not-resolved")

    def test_trigger_rpc_error_is_read_failed(self):
        out, _ = go({T: Minter(xb.word(0), xb.word(0))}, rows_of([T]), fail={sel("isMinter(address)")})
        self.assertIn({"code": "read-failed"}, t_node(out)["reasons"])

    def test_true_for_contrast_is_doubt(self):
        out, _ = go({T: Minter(xb.word(1), xb.word(0), (A,))}, [{"row_id": "r0", "target": P + T,
                                                                "candidates": [P + A]}])
        self.assertEqual(t_node(out)["status"], "not-resolved")

    def test_trigger_absent_for_contrast_but_true_for_a_minter(self):
        """isMinter reverts (or answers "0x") for the contrast and for non-minters, true for A: without A as a
        candidate the row must not read as favourable."""
        for miss in (None, "0x"):
            with self.subTest(contrast=miss):
                out, _ = go({T: Minter(miss, miss, (A,)), A: xb.two_step(K)}, rows_of([T]))
                self.assertFalse(self.favourable(out), "FAULT: a missing trigger read with no candidate is a clean "
                                                       "row while A can mint")


class R3Pattern26Emission(unittest.TestCase):
    """Pattern 26 alone (test_S06g's fake chain): what the pattern itself gives, before the driver's sweep."""

    def run26(self, contrast, candidates=(), minter=False):
        a = {(g6.T, None, g6.data("isMinter(address)", g6.DEAD)): contrast}
        if minter:
            a[(g6.T, None, g6.data("isMinter(address)", g6.M1))] = g6.TRUE
            a[(g6.T, g6.M1, g6.data("mint(address,uint256)", g6.DEAD, 1))] = g6.EMPTY
        return g6, g6.PATTERNS[26](g6.ctx_for(g6.FakeChain(a), candidates=list(candidates)))

    def test_false_trigger_gates_with_no_candidate(self):
        _, em = self.run26(g6_word(0))
        self.assertEqual(em["gated_powers"], {g6.P + g6.T: [{"power": "mint", "code": MNE}]})

    def test_malformed_trigger_is_doubt_with_no_candidate(self):
        for r in ("0x12", "0x" + "ff" * 32, "0x" + "0" * 63 + "2"):
            with self.subTest(trigger=r):
                _, em = self.run26(r)
                self.assertIsNotNone(em)
                self.assertEqual(g6.status_of(em, g6.T), ("not-resolved", [{"code": "unknown-interface"}]))

    def test_true_for_contrast_stops_before_any_minter(self):
        _, em = self.run26(g6_word(1), [g6.M1], minter=True)
        self.assertEqual(g6.status_of(em, g6.T)[0], "not-resolved")
        self.assertFalse([e for e in em["edges"] if e["from"] == g6.P + g6.M1])


def g6_word(v):
    return "0x%064x" % v


# ---------------------------------------------------------------- item 5: end to end, two readings and agree

class TwoReadingsBatch(rbt.TwoRuns):
    """Rows W1 and W2 sharing key K (the accepted scanner showed K probably-visible in W1's row through W2):
    two runs, disjoint operators, then r2.py agree; and W1's row equals a run of W1 alone."""
    CONTRACTS = {W1: safe([K], 0), W2: safe([K], 3)}

    def setUp(self):
        super().setUp()
        node = rbt.Node(self.CONTRACTS)
        for us in [u for _, _, u in rbt.rpc.CHAINS.values()] + [u for _, u in rbt.rpc.EVIDENCE.values()]:
            for u in us:
                rbt.x3.SERVE[rbt.rpc._host(u)] = node.serve
        self.write_rows(self.rows, [W1, W2])

    def write_rows(self, path, targets):
        with open(path, "w") as f:
            json.dump([{"row_id": "r%d" % i, "name": "toy %d" % i, "category": "token", "target": P + t,
                        "address_source": "https://example.org/%d" % i, "doc_urls": [], "web_domains": []}
                       for i, t in enumerate(targets)], f)

    def docs(self, name, row, run_id):
        out = {}
        for sub in ("results", "graphs", "evidence", "annotations"):
            p = self.p(name, sub, row + ".json")
            if os.path.exists(p):
                with open(p) as f:
                    out[sub] = f.read().replace(run_id, "RUN")
        return out

    def test_two_readings_then_agree(self):
        sa, sb = self.run_scan("A", rbt.A_OPS), self.run_scan("B", rbt.B_OPS)
        for name, s in (("A", sa), ("B", sb)):
            for row in ("r0", "r1"):
                with open(self.p(name, "graphs", row + ".json"), "rb") as f:
                    raw = f.read()
                with open(self.p(name, "evidence", row + ".json")) as f:
                    ev = json.load(f)
                self.assertEqual((ev["graph_sha256"], ev["scan_run"]), (hashlib.sha256(raw).hexdigest(), s["run_id"]))
        code, doc, err = self.agree("A", "B", self.p("fx-B", "calls.jsonl"))
        self.assertEqual(code, 0, err)
        self.assertEqual((doc["floor"]["two_readings_differed"], doc["readings"]["differed"]), (0, []))
        self.assertEqual(sum(sum(v.values()) for v in doc["floor"]["table_a"].values()), 2)
        both = self.docs("A", "r0", sa["run_id"])
        self.assertTrue({"results", "graphs", "evidence"} <= set(both), sorted(both))
        self.rows = self.p("rows1.json")
        self.write_rows(self.rows, [W1])
        s1 = self.run_scan("A1", rbt.A_OPS)
        self.assertEqual(self.docs("A1", "r0", s1["run_id"]), both)


# ================================================================ retest, fix round 1 (R-1, R-2, R-3)

FAULT = ri.Boom("made-up fault")
CS3 = {A: xb.two_step(K), B: xb.two_step(K2), C: xb.two_step(K)}


def alone(cs, row, t, **kw):
    return go(cs, [{"row_id": row, "target": P + t}], **kw)[0]


class R3RowFailure(unittest.TestCase):
    """Item 2: a row that fails changes no other row, in any order, and fails alone with the same class and text."""

    def test_any_order(self):
        for order in ([A, B, C], [C, B, A], [B, A, C], [A, C, B]):
            i = order.index(B)
            with self.subTest(order=[t[-2:] for t in order]), ri.raising_at(B, FAULT):
                out, _ = go(CS3, rows_of(order))
                one = alone(CS3, "x", B)
                self.assertEqual(set(out["failed"]), {"r%d" % i})
                for exc in (out["failed"]["r%d" % i], one["failed"]["x"]):
                    self.assertEqual((type(exc), str(exc)), (ri.Boom, "made-up fault"))
                self.assertNotIn("r%d" % i, out["rows"])
            for j, t in enumerate(order):
                if t != B:
                    self.assertEqual(out["rows"]["r%d" % j], alone(CS3, "r%d" % j, t)["rows"]["r%d" % j])
            self.assertEqual(out["global"], go(CS3, rows_of([t for t in order if t != B]))[0]["global"])

    def test_failing_node_inside_another_row(self):
        """B is A's owner: the pattern raising at B fails both rows, each as alone; C is untouched."""
        cs = {A: xb.two_step(B), B: xb.two_step(K2), C: xb.two_step(K)}
        with ri.raising_at(B, FAULT):
            out, _ = go(cs, rows_of([A, B, C]))
            self.assertEqual(sorted(out["failed"]), ["r0", "r1"])
            self.assertEqual(sorted(alone(cs, "r0", A)["failed"]), ["r0"])
        self.assertEqual(out["rows"]["r2"], alone(cs, "r2", C)["rows"]["r2"])

    def test_first_and_last_row_fail(self):
        for order in ([B, A], [A, B]):
            with self.subTest(order=[t[-2:] for t in order]), ri.raising_at(B, FAULT):
                out, _ = go(CS3, rows_of(order))
                self.assertEqual(list(out["failed"]), ["r%d" % order.index(B)])
                self.assertEqual(len(out["rows"]), 1)

    def test_a_stops_run_exception_is_not_a_failed_row(self):
        for exc in (ri.Stop("made-up stop"), scan.MissingRead("made-up key")):
            with self.subTest(exc=type(exc).__name__), ri.raising_at(B, exc), self.assertRaises(type(exc)):
                go(CS3, rows_of([A, B, C]))


# ---------------------------------------------------------------- item 3: R-1, pattern 26 by T's code

def _load_pack_g():
    spec = importlib.util.spec_from_file_location("rt_pack_g", os.path.join(ROOT, "exposure-scanner", "patterns",
                                                                             "pack_g.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


PACK_G = _load_pack_g()
ISM = sel("isMinter(address)")[2:]
GATE = {"power": "mint", "code": MNE}


def reverting(code_hex=None):
    tok = ri.reverting_minter()
    if code_hex is not None:
        tok.code = code_hex
    return tok


class CodeAs(ri.Chain):
    """eth_getCode answers `code` (None: null) whatever the contract holds."""

    def __init__(self, contracts, code):
        super().__init__(contracts)
        self.code = code

    def send(self, items):
        return [self.code if m == "eth_getCode" else r for (m, _), r in zip(items, super().send(items))]


def p26(chain):
    g = {"control_spec": "control-1", "nodes": [{"id": P + C, "kind": "contract", "status": "resolved", "reasons": [],
                                                 "label": None, "proxy": None}], "edges": []}
    return PACK_G.PATTERNS[26]({"chain": chain, "block": s12b.BLOCK, "block_hash": s12b.BLOCK_HASH, "node_id": P + C,
                                "address": C, "graph": g, "spec": discover.graph.load_spec(), "logs": None,
                                "candidates": [], "powertest": discover.powertest})


def p26_view(em):
    if em is None:
        return None
    n = {x["id"]: x for x in em["nodes"]}.get(P + C, {})
    return (n.get("status"), [r["code"] for r in n.get("reasons", [])], (em.get("gated_powers") or {}).get(P + C, []))


class R1Selector(unittest.TestCase):
    CODES = {   # T's code -> pattern 26's view, isMinter reverting for the contrast
        "dispatch PUSH4": (None, (None, [], [GATE])),
        "bare PUSH4 constant, no dispatch (over-doubt, allowed)": ("0x63" + ISM + "5000", (None, [], [GATE])),
        "inside PUSH5 data (not found)": ("0x6400" + ISM + "5000", None),
        "inside PUSH32 data (not found)": ("0x7f" + ISM + "00" * 28 + "5000", None),
        "truncated PUSH4 at the end (not found)": ("0x5063" + ISM[:6], None),
        "absent": (s12b.solc_code(["name()"]), None),
        "no code, 0x": ("0x", None),
    }

    def test_codes(self):
        for name, (code_hex, want) in self.CODES.items():
            with self.subTest(code=name):
                self.assertEqual(p26_view(p26(ri.Chain({C: reverting(code_hex)}))), want)

    def test_null_and_odd_code_are_doubt(self):
        for c in (None, "0x" + ISM + "5"):
            with self.subTest(code=c):
                v = p26_view(p26(CodeAs({C: reverting()}, c)))
                self.assertEqual(v[:2], ("not-resolved", ["unknown-interface"]))

    def test_code_read_error_passes(self):
        with self.assertRaises(RpcError):
            p26(ri.Chain({C: reverting()}, fail={"eth_getCode"}))

    def test_rows(self):
        """Row level: dispatch or bare constant gates mint; absent or PUSH5 gives the plain residual (no gate)."""
        for code_hex, gate in ((None, True), ("0x63" + ISM + "5000", True), (s12b.solc_code(["name()"]), False),
                               ("0x6400" + ISM + "5000", False)):
            with self.subTest(code=code_hex and code_hex[:14]):
                out, _ = go({C: reverting(code_hex)}, rows_of([C]))
                self.assertEqual(GATE in (t_node(out, t=C).get("gated_powers") or []), gate)

    def test_null_code_at_discover_is_read_failed(self):
        """Through discovery a null code is not a chain answer (_Once): the row is read-failed, never clean."""
        ch = CodeAs({C: reverting()}, None)
        out = discover.discover_rows(ch, rows_of([C]), block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={})
        n = t_node(out, t=C) if "r0" in out["rows"] else None
        self.assertTrue(n is None or n["status"] == "not-resolved", n)


class ProxyNode(xb.Node):
    def __init__(self, contracts, impl):
        super().__init__(contracts)
        self.impl = {k.lower(): v for k, v in impl.items()}

    def answer(self, m, p):
        if m == "eth_getStorageAt" and p[0].lower() in self.impl and p[1].lower() == PROXY_SLOT:
            return xb.word(self.impl[p[0].lower()])
        return super().answer(m, p)


PROXY_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
L = addr(0x1A)


class R1Proxy(unittest.TestCase):
    def test_proxy_gated(self):
        """T is an EIP-1967 proxy whose logic L holds isMinter (reverting for non-minters); T's own code lacks the
        selector. Pattern 26 searches L's code: T gets the mint gate, members-not-enumerable on `mint`."""
        cs = {T: reverting(s12b.solc_code(["upgradeTo(address)"])), L: reverting()}
        ch = Flaky(cs)
        ch.node = ProxyNode(cs, {T: L})
        out = discover.discover_rows(ch, rows_of([T]), block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={})
        n = t_node(out)
        self.assertTrue(n.get("proxy"), n)
        self.assertIn(GATE, n.get("gated_powers") or [])
        self.assertIn("mint", {p for p, d in results(out, "r0", T).items() if MNE in d})


# ---------------------------------------------------------------- item 4: R-2, many log windows per row

class LogNode(xb.Node):
    """eth_getLogs: a range wider than `wide` is refused (RpcError); otherwise RoleGranted(role, K) at block 500
    and at block 900 for every address in `grants`."""

    def __init__(self, contracts, grants, wide):
        super().__init__(contracts)
        self.grants, self.wide, self.asked = {g.lower() for g in grants}, wide, []

    def answer(self, m, p):
        if m != "eth_getLogs":
            return super().answer(m, p)
        q = p[0]
        lo, hi = int(q["fromBlock"], 16), int(q["toBlock"], 16)
        self.asked.append((q["address"], lo, hi))
        if hi - lo + 1 > self.wide:
            raise RpcError("made-up: range too wide")
        return [{"address": q["address"], "blockNumber": hex(b), "logIndex": "0x0", "data": "0x",
                 "transactionHash": "0x%064x" % b, "topics": [logsource.ROLE_GRANTED, q["topics"][1],
                                                              "0x" + "0" * 24 + K[2:]]}
                for b in (500, 900) if lo <= b <= hi and q["address"].lower() in self.grants
                and q["topics"][:1] == [logsource.ROLE_GRANTED] and len(q["topics"]) > 1]


T2 = addr(2)


def go_logs(cs, rws, wide=300, spent=None):
    ch = Flaky(cs)
    ch.node = LogNode(cs, [t for t in cs], wide)
    logs = logsource.LogSource("rpc", chain=ch)
    logs._spans = dict(spent or {})          # an earlier row's budget, as the run's one LogSource holds it
    out = discover.discover_rows(ch, rws, block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={}, logs=logs)
    return out, ch.node.asked


class R2Windows(unittest.TestCase):
    CS = {T: AccessControl(), T2: AccessControl()}

    def test_rows_equal_alone_with_learnt_width(self):
        for wide in (300, 37):
            for ts in ([T, T2], [T2, T], [T, T]):
                with self.subTest(wide=wide, targets=[t[-2:] for t in ts]):
                    out, asked = go_logs(self.CS, rows_of(ts), wide)
                    self.assertTrue(asked)
                    for i, t in enumerate(ts):
                        one, _ = go_logs(self.CS, [{"row_id": "r%d" % i, "target": P + t}], wide)
                        self.assertEqual(results(out, "r%d" % i, t), results(one, "r%d" % i, t))
                        self.assertEqual(out["rows"]["r%d" % i], one["rows"]["r%d" % i], "row %d" % i)

    def test_members_found_through_logs(self):
        out, _ = go_logs(self.CS, rows_of([T, T2]))
        for i in (0, 1):
            self.assertIn(P + K, {n["id"] for n in out["rows"]["r%d" % i]["graph"]["nodes"]})

    def test_an_earlier_rows_budget_is_not_charged(self):
        spent = {T.lower(): [[5000, 5000 + logsource.RPC_MAX_RANGE - 500]]}
        out, _ = go_logs(self.CS, rows_of([T]), spent=spent)
        self.assertEqual(out["rows"]["r0"], go_logs(self.CS, rows_of([T]))[0]["rows"]["r0"])

    def test_no_row_refused_a_window(self):
        """With R-LOG-5's budget set just above one row's need, the second row is never refused for the first."""
        with mock.patch.object(logsource, "RPC_MAX_RANGE", 1500):
            out, _ = go_logs({T: AccessControl()}, rows_of([T, T]))
            self.assertEqual(out["failed"], {})
            self.assertEqual(out["rows"]["r0"]["graph"], out["rows"]["r1"]["graph"])


# ---------------------------------------------------------------- item 5: an override that cannot apply

def override(row_id, node=None):
    return {"row_id": row_id, "add_edges": [],
            "add_reasons": [{"node": node, "code": "disputed", "source": "https://example.org/o"}] if node else []}


class OverrideRowFailure(unittest.TestCase):
    def test_bad_override_fails_that_row_only(self):
        cs = {A: xb.two_step(K), B: xb.two_step(K2)}
        for name, ov in (("names another row", override("r0", P + B)), ("stale node", override("r1", P + addr(0x99)))):
            with self.subTest(override=name):
                out, _ = go(cs, [{"row_id": "r0", "target": P + A}, {"row_id": "r1", "target": P + B, "override": ov}])
                self.assertEqual(list(out["failed"]), ["r1"])
                self.assertIsInstance(out["failed"]["r1"], ValueError)
                self.assertNotIn("r1", out["rows"])
                self.assertEqual(out["rows"]["r0"], alone(cs, "r0", A)["rows"]["r0"])

    def test_good_override_only_adds_doubt(self):
        cs = {B: xb.two_step(K2)}
        out, _ = go(cs, [{"row_id": "r1", "target": P + B, "override": override("r1", P + B)}])
        n = t_node(out, "r1", B)
        self.assertEqual(n["status"], "not-resolved")
        self.assertIn("disputed", [r["code"] for r in n["reasons"]])

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "index", "cmd.py")), "needs index/cmd.py")
    def test_scan_stale_override_is_a_failed_row(self):
        def run(write):
            with s12b.Env() as env, mock.patch.object(net, "_stopped", None):
                if write:
                    with open(env.path("overrides", "r2.json"), "w") as f:
                        json.dump(override("r2", P + addr(0x99)), f)
                with contextlib.redirect_stdout(io.StringIO()):
                    code = env.run("run", chain_=s12b.chain())
                with open(env.path("run", "summary.json")) as f:
                    sm = json.load(f)
                return code, sm, {f: s12b.read(env.path("run", "results", f)).replace(sm["run_id"], "RUN")
                                  for f in os.listdir(env.path("run", "results"))}
        code, sm, res = run(True)
        _, sm0, res0 = run(False)
        self.assertEqual(code, 1)
        self.assertEqual([(x["row_id"], x["error"].split(":")[0]) for x in sm["failed"]],
                         [("r2", "discovery failed")])
        self.assertIn("ValueError", sm["failed"][0]["error"])
        self.assertEqual({r["row_id"]: r["state"] for r in sm["rows"]}, {"r1": "scanned", "r2": "failed"})
        self.assertEqual(res.get("r1.json"), res0.get("r1.json"))
        self.assertNotIn("r2.json", res)


# ---------------------------------------------------------------- items 1 and 6: stops in row 2 of 3, end to end

class Stops3(TwoReadingsBatch):
    """Rows r0 A, r1 B, r2 C (A and C share owner K). Row r1 hits each stop in turn; then a plain bug in r1."""
    test_two_readings_then_agree = None

    def setUp(self):
        rbt.TwoRuns.setUp(self)
        self.node = rbt.Node(CS3)
        self.serve(self.node.serve)

    def serve(self, fn):
        for us in [u for _, _, u in rpc.CHAINS.values()] + [u for _, u in rpc.EVIDENCE.values()]:
            for u in us:
                rbt.x3.SERVE[rpc._host(u)] = fn

    def scan(self, name, rows, extra=(), ops=rbt.A_OPS, record=True):
        """rows: [(row_id, target)]. -> (exit code, summary, request log lines)."""
        for k, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()), ("_dropped", {})):
            setattr(net, k, v)
        net.set_ceilings(5000, 5000)
        open(self.log, "w").close()
        self.rows = self.p(name + ".rows.json")
        with open(self.rows, "w") as f:
            json.dump([{"row_id": r, "name": "toy " + r, "category": "token", "target": P + t,
                        "address_source": "https://example.org/" + r, "doc_urls": [], "web_domains": []}
                       for r, t in rows], f)
        os.makedirs(self.p("rec-" + name))
        argv = [self.rows, "--rules", "control-1", "--out", self.p(name), "--block", str(s12b.BLOCK), "--records",
                self.p("rec-" + name), "--overrides", self.p("none"), "--version", "v-test.1", "--logs", "rpc",
                *(["--record", self.p("fx-" + name)] if record else []), *(["--operators", ops] if ops else []), *extra]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = scan.main(argv, chain=None, others={}, packs_dir=None)
        with open(self.p(name, "summary.json")) as f:
            sm = json.load(f)
        with open(self.log) as f:
            return code, sm, [ln.split() for ln in f]

    def assert_stopped(self, name, got, why):
        code, sm, log = got
        kinds = [ln[1] if ln[1] in ("stop", "limited", "dropped") else ln[2] for ln in log]
        if not why.startswith("missing"):
            self.assertIn("stop", kinds)
            self.assertNotIn("send", kinds[kinds.index("stop"):])                       # nothing sent after it
        self.assertEqual(code, 1)
        self.assertIn(why, sm["error"])
        self.assertEqual({r["state"] for r in sm["rows"]}, {"not-reached"})
        self.assertEqual(sm["failed"], [])
        g = self.p(name, "graphs")
        self.assertEqual(os.listdir(g) if os.path.isdir(g) else [], [])
        rec = self.p("fx-" + name, "calls.jsonl")
        c, _, err = self.agree("bug", name, rec if os.path.exists(rec) else self.p("fx-bugb", "calls.jsonl"),
                               out="ag-" + name)
        self.assertEqual(c, 2, err)                                                   # r2.py agree refuses it

    def test_stops_and_a_plain_bug(self):
        rows3 = [("r0", A), ("r1", B), ("r2", C)]
        with ri.raising_at(B, FAULT):
            bug, bugb = self.scan("bug", rows3), self.scan("bugb", rows3, ops=rbt.B_OPS)
        with self.subTest("plain bug: r1 failed, r0 and r2 as alone"):
            for code, sm, _ in (bug, bugb):
                self.assertEqual((code, sm.get("error")), (1, None))
                self.assertEqual(sm["failed"], [{"row_id": "r1", "error": "discovery failed: Boom: made-up fault"}])
                self.assertEqual({r["row_id"]: r["state"] for r in sm["rows"]},
                                 {"r0": "scanned", "r1": "failed", "r2": "scanned"})
            for rid, t in (("r0", A), ("r2", C)):
                one = self.scan("one-" + rid, [(rid, t)])
                self.assertEqual(self.docs("bug", rid, bug[1]["run_id"]), self.docs("one-" + rid, rid, one[1]["run_id"]))
            self.assertFalse(os.path.exists(self.p("bug", "results", "r1.json")))
        with self.subTest("item 6: two readings with the failing row, then agree"):
            self.rows = self.p("bug.rows.json")
            code, doc, err = self.agree("bug", "bugb", self.p("fx-bugb", "calls.jsonl"))
            self.assertEqual(code, 0, err)
            self.assertEqual(doc["floor"]["lines"], {"only routes that need more than keys": 0,
                                                     "a route may exist, none could be stated": 0,
                                                     "no route found by these rules": 0, "could not be checked": 1})
            self.assertEqual(doc["floor"]["table_a"]["1 key"]["0 s"], 2)
            self.assertEqual(sum(sum(v.values()) for v in doc["floor"]["table_a"].values()), 2)
        one_a = self.scan("one-a", [("r0", A)])[1]
        n1, ph = one_a["http_total"], max(one_a["http_requests"].values())
        bh = B[2:].lower()

        def limited(p):
            return ("http", 429) if p and bh in json.dumps(p).lower() else self.node.serve(p)

        def wrong_canary(p):
            k, out = self.node.serve(p)
            if p and bh in json.dumps(p).lower():
                out = [dict(x, result="0xdead") if q["method"] == "eth_getCode" and q["params"][:1] == [rpc.DEPOSIT]
                       else x for q, x in zip(p, out)]
            return k, out
        for name, serve, extra, why in (
                ("total", None, ["--max-requests", str(n1 + 2), "--max-per-host", "5000"], "request ceiling reached"),
                ("host", None, ["--max-requests", "5000", "--max-per-host", str(ph + 2)], "request ceiling reached"),
                ("limit", limited, [], "rate-limited"), ("canary", wrong_canary, [], "canary")):
            with self.subTest(stop=name):
                self.serve(serve or self.node.serve)
                self.rows = self.p("bug.rows.json")
                self.assert_stopped(name, self.scan(name, rows3, extra), why)
        self.serve(self.node.serve)
        with self.subTest(stop="missing read"):
            self.scan("ac", [("r0", A), ("r2", C)])
            got = self.scan("replay", rows3, ["--replay", self.p("fx-ac")], ops=None, record=False)
            self.rows = self.p("bug.rows.json")
            self.assert_stopped("replay", got, "missing read")


if __name__ == "__main__":
    unittest.main()
