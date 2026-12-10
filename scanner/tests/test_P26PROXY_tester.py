# SPDX-License-Identifier: Apache-2.0
"""Pattern 26's search behind a proxy, tried to break (package P26-PROXY, item 2; independent tester). Slot order and
every listed proxy slot, bad slot words, bad logic answers, two hops, clones (good and malformed), beacon, selector as
data, the upgradeable-logic floor, R1/R2, the extra reads (none reach the chain), record then replay. A case pattern 26
alone leaves without doubt (two hops, empty logic) is checked at row level: the row must never be the favourable answer.
Real packs, a made-up chain, made-up addresses; run under tools/nonet."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_P26PROXY as pp  # noqa: E402  (puts exposure-scanner on the path)
import test_ROWINDEP as ri  # noqa: E402
import test_ROWINDEP_tester as rt  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
import discover  # noqa: E402
import powertest  # noqa: E402
from rpc import RpcError  # noqa: E402

P, T, C, L, A, K, GATE, ISM, MNE = ri.P, rt.T, rt.C, rt.L, rt.A, rt.K, rt.GATE, rt.ISM, rt.MNE
L2, L3 = rt.addr(0x2A), rt.addr(0x3A)
IMPL, LEGACY, BEACON, DOUBT = pp.IMPL, pp.LEGACY, pp.BEACON, pp.DOUBT
PROXIABLE = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"
ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
SLOTS = (IMPL, LEGACY, PROXIABLE)
SIGS = ("execute(address,uint256,bytes)", "owner()", "pendingOwner()")
GOOD = (None, [], [GATE])


def at(cs, over, frm, to):
    """The same scene with address `frm` renamed `to` (pattern-level scenes use C, row-level ones T)."""
    r = (lambda a: to if a == frm else a)
    return {r(a): c for a, c in cs.items()}, {(m, r(a), s): v for (m, a, s), v in over.items()}


def with_code(code, c=None):
    c = c or xb.two_step(K)
    c.code = code
    return c


def plain():
    """A logic with no isMinter (owner K)."""
    return xb.two_step(K)


def storage_records(em):
    return [r["argv"][3] for r in (em or {}).get("evidence", []) if r["argv"][:2] == ["cast", "storage"]]


def emission(cs, over=None, flaky=None):
    return rt.p26(pp.chain(cs, over, flaky))


def row_node(cs, over=None, flaky=None, rows=None):
    out, n = pp.row(*at(cs, over or {}, C, T), flaky=flaky, rows=rows)
    return rt.t_node(out), rt.results(out, "r0", T), out, n


class Slots(unittest.TestCase):
    def test_each_listed_proxy_slot_alone_gates(self):
        for s in SLOTS:
            with self.subTest(slot=s[:10]):
                cs, over = pp.proxied(C, slot=s)
                self.assertEqual(rt.p26_view(emission(cs, over)), GOOD)

    def test_slots_read_up_to_the_first_non_zero_only(self):
        for i, s in enumerate(SLOTS):
            with self.subTest(slot=s[:10]):
                cs, over = pp.proxied(C, slot=s)
                self.assertEqual(sorted(storage_records(emission(cs, over))), sorted(SLOTS[:i + 1]))

    def test_first_non_zero_wins(self):
        """Same rule as powertest._implementation (the sweep's): the first set slot names the logic."""
        cs = {C: rt.reverting(pp.delegating()), L: rt.reverting(), L2: plain()}
        for first, later, want in ((L, L2, GOOD), (L2, L, None)):
            with self.subTest(first=first[-2:]):
                over = {("eth_getStorageAt", C, IMPL): xb.word(first), ("eth_getStorageAt", C, LEGACY): xb.word(later)}
                self.assertEqual(rt.p26_view(emission(cs, over)), want)
                ch = pp.chain(cs, over)
                self.assertEqual(powertest._implementation(ch, C, discover.graph.load_spec(), s12b.BLOCK), first)

    def test_second_set_slot_with_isminter_row_not_favourable(self):
        """1967 names a logic without isMinter, the legacy slot one with it; T delegates: pattern 26 follows the
        first, and the row is not resolved (the sweep doubts a delegating T), never a clean "no route"."""
        cs = {C: rt.reverting(pp.delegating(SIGS)), L: rt.reverting(), L2: plain()}
        over = {("eth_getStorageAt", C, IMPL): xb.word(L2), ("eth_getStorageAt", C, LEGACY): xb.word(L)}
        n, res, _, _ = row_node(cs, over)
        self.assertEqual(n["status"], "not-resolved")
        self.assertIn("not resolved", res["mint"])


class BadSlotWord(unittest.TestCase):
    WORDS = {
        "null": None, "empty 0x": "0x", "short 0x0": "0x0", "63 digits": "0x" + "0" * 63,
        "high byte set": "0x01" + "0" * 22 + L[2:], "all ff": "0x" + "ff" * 32, "33 bytes": "0x00" + xb.word(L)[2:],
        "address only, unpadded": L, "leading space": " " + xb.word(L),
    }

    def test_each_bad_word_is_doubt_in_any_slot(self):
        for s in SLOTS:
            for name, w in self.WORDS.items():
                with self.subTest(slot=s[:10], word=name):
                    cs, over = pp.proxied(C, slot=IMPL)
                    over[("eth_getStorageAt", C, s)] = w
                    if s != IMPL:
                        over[("eth_getStorageAt", C, IMPL)] = xb.word(0)
                    try:
                        v = rt.p26_view(emission(cs, over))
                    except RpcError:
                        continue                        # not hex at all: the driver's read-failed
                    self.assertEqual(v, DOUBT)

    def test_upper_case_word_is_read(self):
        cs, over = pp.proxied(C)
        over[("eth_getStorageAt", C, IMPL)] = "0x" + xb.word(L)[2:].upper()
        self.assertEqual(rt.p26_view(emission(cs, over)), GOOD)

    def test_not_hex_and_rpc_error_pass_and_row_is_read_failed(self):
        cs, over = pp.proxied(C)
        over[("eth_getStorageAt", C, IMPL)] = "0xzz"
        with self.assertRaises(RpcError):
            emission(cs, over)
        with self.assertRaises(RpcError):
            emission(*pp.proxied(C), flaky={("eth_getStorageAt", C): ["err"]})
        n, res, _, _ = row_node(*pp.proxied(C), flaky={("eth_getStorageAt", T): ["err"] * 40})
        self.assertIn({"code": "read-failed"}, n["reasons"])
        self.assertIn("not resolved", res["mint"])

    def test_bad_word_after_a_zero_slot_is_doubt(self):
        cs, over = pp.proxied(C, slot=PROXIABLE)
        over[("eth_getStorageAt", C, LEGACY)] = "0x" + "0" * 62
        self.assertEqual(rt.p26_view(emission(cs, over)), DOUBT)


class LogicCode(unittest.TestCase):
    def logic(self, code):
        cs, over = pp.proxied(C)
        cs[L] = with_code(code, rt.reverting())
        return cs, over

    def test_selector_as_data_is_not_found_bare_push4_is(self):
        for name, code, want in (("PUSH32 data", "0x7f" + ISM + "00" * 28 + "5000", None),
                                 ("PUSH5 data", "0x6400" + ISM + "5000", None),
                                 ("truncated PUSH4", "0x5063" + ISM[:6], None),
                                 ("bare PUSH4 (over-doubt)", "0x63" + ISM + "5000", GOOD),
                                 ("PUSH4 after a PUSH2", "0x610102" + "63" + ISM + "5000", GOOD)):
            with self.subTest(code=name):
                self.assertEqual(rt.p26_view(emission(*self.logic(code))), want)

    def test_selector_only_in_t_or_only_in_logic(self):
        cs, over = pp.proxied(C)
        cs[C] = rt.reverting(pp.delegating(("isMinter(address)",)))   # in T's own code: gated before any slot read
        cs[L] = plain()
        em = emission(cs, over)
        self.assertEqual((rt.p26_view(em), storage_records(em)), (GOOD, []))

    def test_logic_code_null_odd_or_not_hex(self):
        for c in (None, "0x" + ISM + "5", "0x0"):
            with self.subTest(code=c):
                cs, over = pp.proxied(C)
                over[("eth_getCode", L, None)] = c
                self.assertEqual(rt.p26_view(emission(cs, over)), DOUBT)
        cs, over = pp.proxied(C)
        over[("eth_getCode", L, None)] = "0xq0"
        with self.assertRaises(RpcError):
            emission(cs, over)

    def test_logic_empty_two_hops_cycle_row_never_favourable(self):
        """Pattern 26 searches one hop; what lies past it must leave the row not resolved."""
        scenes = {
            "logic has no code": ({C: rt.reverting(pp.delegating(SIGS))}, IMPL, L2),
            "logic is a clone of a minter": ({C: rt.reverting(pp.delegating(SIGS)), L2: with_code(pp.clone(L)),
                                              L: rt.reverting()}, IMPL, L2),
            "logic delegates": ({C: rt.reverting(pp.delegating(SIGS)), L2: with_code(pp.delegating(SIGS))}, IMPL, L2),
            "slot names T itself": ({C: rt.reverting(pp.delegating(SIGS))}, IMPL, C),
            "non-delegating T, logic a clone": ({C: with_code(s12b.solc_code(list(SIGS))), L2: with_code(pp.clone(L)),
                                                 L: rt.reverting()}, IMPL, L2),
            "non-delegating T, logic empty": ({C: with_code(s12b.solc_code(list(SIGS)))}, IMPL, L2),
        }
        for name, (cs, slot, logic) in scenes.items():
            with self.subTest(scene=name):
                over = {("eth_getStorageAt", C, slot): xb.word(T if logic == C else logic),
                        ("eth_getStorageAt", C, ADMIN): xb.word(K)}
                n, res, _, _ = row_node(cs, over)
                self.assertEqual(n["status"], "not-resolved", name)
                self.assertIn("not resolved", res["mint"])


class SecondHop(unittest.TestCase):
    """Review finding 1: the logic found is itself a clone, is 7702-delegated, has no code, or is
    T: pattern 26 gives doubt, never None. M (= L3) holds isMinter where a hop leads. Written before the fix (they
    failed on pack_g 0e16e6c6); pass on 9850ed52."""

    def scene(self, logic_code=None, slot_value=L2):
        cs = {C: rt.reverting(pp.delegating()), L3: rt.reverting()}
        if logic_code is not None:
            cs[L2] = with_code(logic_code)
        return cs, {("eth_getStorageAt", C, IMPL): xb.word(slot_value)}

    def test_logic_is_a_clone(self):
        for code in (pp.clone(L3), "0x365f5f375f5f365f73" + L3[2:] + "5af43d5f5f3e5f3d91602a57fd5bf3"):
            with self.subTest(code=code[:12]):
                self.assertEqual(rt.p26_view(emission(*self.scene(code))), DOUBT)

    def test_logic_is_7702_delegated(self):
        self.assertEqual(rt.p26_view(emission(*self.scene("0xef0100" + L3[2:]))), DOUBT)

    def test_logic_has_no_code(self):
        self.assertEqual(rt.p26_view(emission(*self.scene())), DOUBT)

    def test_slot_names_t_itself(self):
        self.assertEqual(rt.p26_view(emission(*self.scene(slot_value=C))), DOUBT)

    def test_slot_names_t_itself_long_code(self):
        """T's code longer than SHORT_CODE (a real proxy's size), so only the self rule can give the doubt."""
        cs, over = self.scene(slot_value=C)
        cs[C] = rt.reverting(pp.delegating(SIGS + tuple("f%d()" % i for i in range(8))))
        self.assertGreater(len(cs[C].code) // 2 - 1, 64)
        self.assertEqual(rt.p26_view(emission(cs, over)), DOUBT)

    def test_logic_with_isminter_still_gates(self):
        """The fix must not turn a found selector into doubt: a logic holding it gates as before."""
        self.assertEqual(rt.p26_view(emission(*self.scene(rt.reverting().code))), GOOD)


class SecondHopAfterSelector(unittest.TestCase):
    """The fix checks the second hop only when the logic lacks the selector (could "after" give less doubt
    than the truth?). A clone body has no PUSH1-4 slot for it and T's own code lacks it by precondition, so
    those always reach the check. A 7702 designator or short delegating code can carry it: pattern 26 then gates
    `mint` members-not-enumerable (never "no route") and the row stays not resolved (the sweep sweeps the logic)."""
    SPELLS = "00000000000000000063" + ISM + "000000000000"      # an address whose bytes walk as PUSH4 isMinter

    def test_clone_never_carries_the_selector(self):
        m = "0x" + self.SPELLS
        for code in (pp.clone(m), "0x365f5f375f5f365f73" + m[2:] + "5af43d5f5f3e5f3d91602a57fd5bf3"):
            with self.subTest(code=code[:12]):
                self.assertNotIn("0x" + ISM, discover.sweep._wide(bytes.fromhex(code[2:])))
                cs = {C: rt.reverting(pp.delegating()), L2: with_code(code), m: rt.reverting()}
                self.assertEqual(rt.p26_view(emission(cs, {("eth_getStorageAt", C, IMPL): xb.word(L2)})), DOUBT)

    def test_selector_carrying_second_hop_gates_and_row_not_resolved(self):
        m = "0x" + self.SPELLS
        short = "0x63" + ISM + "50363d3d37" + "5af4" + "00"
        for name, code in (("7702 designator", "0xef0100" + m[2:]), ("short delegating", short)):
            with self.subTest(logic=name):
                cs = {C: rt.reverting(pp.delegating(SIGS)), L2: with_code(code), m: rt.reverting()}
                over = {("eth_getStorageAt", C, IMPL): xb.word(L2)}
                self.assertEqual(rt.p26_view(emission(cs, over)), GOOD)
                n, res, _, _ = row_node(cs, over)
                self.assertEqual(n["status"], "not-resolved")
                self.assertIn(GATE, n["gated_powers"])
                self.assertIn(MNE, res["mint"])


class RowMalformedSlot(unittest.TestCase):
    def test_31_byte_slot_answer_in_a_row_is_read_failed(self):
        """Review finding 5: in a run a malformed slot word is an endpoint fault (discover._sound): read-failed."""
        cs, over = pp.proxied(C)
        over[("eth_getStorageAt", C, IMPL)] = "0x" + xb.word(L)[4:]
        n, res, _, _ = row_node(cs, over)
        self.assertIn({"code": "read-failed"}, n["reasons"])
        self.assertIn("not resolved", res["mint"])


class Clones(unittest.TestCase):
    def test_clone_target_wins_and_no_slot_is_read(self):
        cs = {C: rt.reverting(pp.clone(L)), L: rt.reverting(), L2: plain()}
        over = {("eth_getStorageAt", C, IMPL): xb.word(L2)}
        em = emission(cs, over)
        self.assertEqual((rt.p26_view(em), storage_records(em)), (GOOD, []))

    def test_clone_target_is_the_pushed_address(self):
        """Neighbours of L (one off at each end) hold isMinter, L does not: no gate; and the other way round."""
        lo, hi = "0x%040x" % (int(L, 16) - 1), "0x%040x" % (int(L, 16) + 1)
        cs = {C: rt.reverting(pp.clone(L)), L: plain(), lo: rt.reverting(), hi: rt.reverting()}
        self.assertIsNone(rt.p26_view(emission(cs)))
        cs = {C: rt.reverting(pp.clone(L)), L: rt.reverting(), lo: plain(), hi: plain()}
        self.assertEqual(rt.p26_view(emission(cs)), GOOD)

    def test_malformed_clone_bodies_are_doubt(self):
        good = pp.clone(L)
        for name, code in (("19-byte push", "0x363d3d373d3d3d363d72" + L[4:] + "5af43d82803e903d91602b57fd5bf3"),
                           ("tail cut", good[:-2]), ("byte appended", good + "00"), ("byte prepended", "0x00" + good[2:]),
                           ("CALLCODE for DELEGATECALL", good.replace("5af43d", "5af23d"))):
            with self.subTest(body=name):
                cs = {C: rt.reverting(code), L: rt.reverting()}
                self.assertEqual(rt.p26_view(emission(cs)), DOUBT)

    def test_clone_of_zero_or_itself_row_not_favourable(self):
        for name, tgt in (("zero", "0x" + "0" * 40), ("itself", T)):
            with self.subTest(target=name):
                n, res, _, _ = row_node({C: rt.reverting(pp.clone(tgt))})
                self.assertEqual(n["status"], "not-resolved")
                self.assertIn("not resolved", res["mint"])


class BeaconAnd7702(unittest.TestCase):
    def test_beacon_not_taken_as_implementation(self):
        """The beacon address itself holds the selector: pattern 26 must not read it as the logic."""
        bc = with_code(s12b.solc_code(["implementation()", "isMinter(address)"]),
                       xb.Contract(views={"implementation()": xb.word(L)}))
        cs = {C: rt.reverting(pp.delegating()), pp.BC: bc, L: rt.reverting()}
        em = emission(cs, {("eth_getStorageAt", C, BEACON): xb.word(pp.BC)})
        self.assertEqual((rt.p26_view(em), sorted(storage_records(em))), (DOUBT, sorted(SLOTS)))

    def test_7702_delegated_target_row_not_favourable(self):
        n, res, _, _ = row_node({C: rt.reverting("0xef0100" + L[2:]), L: rt.reverting()})
        self.assertEqual(n["status"], "not-resolved")
        self.assertIn("not resolved", res["mint"])


class Floor(unittest.TestCase):
    def test_upgradeable_logic_minter_set_is_a_floor(self):
        """Transparent proxy (admin K) over a logic with isMinter: mint is gated members-not-enumerable (the minter
        set is never shown complete) and K's upgrade route stays; the same proxy over a logic without isMinter is clean."""
        t = with_code(s12b.solc_code(list(SIGS)))
        over = {("eth_getStorageAt", C, ADMIN): xb.word(K), ("eth_getStorageAt", C, IMPL): xb.word(L)}
        n, res, _, _ = row_node({C: t, L: rt.reverting()}, over)
        self.assertIn(GATE, n["gated_powers"])
        self.assertIn(MNE, res["mint"])
        self.assertIn("key", res["upgrade"])
        n, res, _, _ = row_node({C: with_code(s12b.solc_code(list(SIGS))), L: plain()}, over)
        self.assertEqual((n["status"], res["mint"]), ("resolved", "1 key"))


def without_search(fn):
    """discover.load_packs with pattern 26's logic search turned off (the reads it would make, not made)."""
    def load(d):
        packs = fn(d)
        for f in packs[26]:
            if "_logic_minter" in f.__globals__:
                f.__globals__["_logic_minter"] = lambda out, code: None
        return packs
    return load


class Logged(rt.Flaky):
    def send(self, items):
        self.sent = getattr(self, "sent", []) + [(m, json.dumps(p)) for m, p in items]
        return super().send(items)


class Reads(unittest.TestCase):
    SCENES = {
        "plain contract": ({T: plain()}, {}),
        "proxy, logic without isMinter": ({T: with_code(pp.delegating()), L: plain()},
                                          {("eth_getStorageAt", T, IMPL): xb.word(L)}),
        "proxied minter, legacy slot": ({T: rt.reverting(pp.delegating()), L: rt.reverting()},
                                        {("eth_getStorageAt", T, LEGACY): xb.word(L)}),
        "clone": ({T: rt.reverting(pp.clone(L)), L: rt.reverting()}, {}),
    }

    def go(self, cs, over, off=False):
        ch = Logged(cs)
        ch.node = pp.Node(cs, over)
        with mock.patch.object(discover, "load_packs", without_search(discover.load_packs)) if off else \
                mock.patch.object(discover, "PACKS_DIR", discover.PACKS_DIR):
            out = discover.discover_rows(ch, rt.rows_of([T]), block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH, others={})
        return out, ch

    def test_extra_reads_reach_the_chain_never(self):
        """Every slot and code read pattern 26 adds is one the row asks anyway: the requests sent and their keys are
        the same with and without the search; no storage or code key goes out twice."""
        for name, (cs, over) in self.SCENES.items():
            with self.subTest(scene=name):
                (_, on), (_, off) = self.go(cs, over), self.go(cs, over, off=True)
                self.assertEqual((on.items, sorted(set(on.sent))), (off.items, sorted(set(off.sent))))
                state = [k for k in on.sent if k[0] in ("eth_getStorageAt", "eth_getCode")]
                self.assertEqual(len(state), len(set(state)))

    def test_search_changes_only_the_proxied_minter(self):
        for name, (cs, over) in self.SCENES.items():
            with self.subTest(scene=name):
                (a, _), (b, _) = self.go(cs, over), self.go(cs, over, off=True)
                want = name in ("proxied minter, legacy slot", "clone")
                self.assertEqual(GATE in (rt.t_node(a).get("gated_powers") or []), want)
                self.assertNotIn(GATE, rt.t_node(b).get("gated_powers") or [])
                if not want:
                    self.assertEqual(a["rows"]["r0"], b["rows"]["r0"])


class Rows(unittest.TestCase):
    def test_r1_three_rows_any_order_equal_alone_r2_cost(self):
        cs = {T: rt.reverting(pp.delegating()), L: rt.reverting(), A: with_code(pp.delegating(), plain()),
              L2: plain(), C: rt.reverting(pp.delegating())}
        over = {("eth_getStorageAt", T, LEGACY): xb.word(L), ("eth_getStorageAt", A, IMPL): xb.word(L2),
                ("eth_getStorageAt", C, BEACON): xb.word(pp.BC)}
        alone = {t: pp.row(cs, over, rows=[{"row_id": "r0", "target": P + t}]) for t in (T, A, C)}
        for order in ((T, A, C), (C, T, A), (A, C, T)):
            with self.subTest(order=[t[-2:] for t in order]):
                many, n = pp.row(cs, over, rows=rt.rows_of(order))
                for i, t in enumerate(order):
                    self.assertEqual(many["rows"]["r%d" % i], alone[t][0]["rows"]["r0"])
                self.assertLessEqual(n, sum(k for _, k in alone.values()))
        self.assertIn(GATE, rt.t_node(alone[T][0]).get("gated_powers") or [])
        self.assertEqual(rt.t_node(alone[C][0], t=C)["status"], "not-resolved")


PT = xb.T


class RecordReplay(xb.Batch):
    CASE = ({PT: rt.reverting(pp.delegating()), L: rt.reverting()}, {("eth_getStorageAt", PT, LEGACY): xb.word(L)})

    def run_case(self, out, extra):
        cs, over = self.CASE
        with mock.patch.dict(xb.CASES, {"p26proxy": cs}), mock.patch.object(xb, "Node", lambda c: pp.Node(c, over)):
            return self.run_rows("p26proxy", out, extra=extra)

    def test_record_then_replay_equal_with_the_slot_reads_on_the_tape(self):
        fx = os.path.join(self.d, "fx")
        code1, _, docs1, reads = self.run_case("rec", ("--record", fx))
        self.fresh()
        code2, _, docs2, _ = self.run_case("rep", ("--replay", fx))
        self.assertEqual(self.sends(), xb.collections.Counter())
        self.assertEqual(code2, code1)
        self.assertEqual(docs2, docs1)
        g = json.loads(docs1["graphs/r1.json"])
        n = {x["id"]: x for x in g["nodes"]}[P + PT]
        self.assertIn(GATE, n["gated_powers"])
        slots = sorted(json.loads(r)[1][1] for r in reads if json.loads(r)[0] == "eth_getStorageAt"
                       and json.loads(r)[1][0] == PT.lower())
        self.assertIn(LEGACY, slots)
        self.assertIn(IMPL, slots)
        ev = json.loads(docs1["evidence/r1.json"])
        argv = [r["argv"] for r in ev.get("records", ev.get("evidence", [])) if r.get("argv", [None])[:2] ==
                ["cast", "storage"] and r["argv"][2] == PT.lower()]
        self.assertTrue({a[3] for a in argv} >= {IMPL, LEGACY}, argv)


if __name__ == "__main__":
    unittest.main()
