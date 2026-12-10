# SPDX-License-Identifier: Apache-2.0
"""Pattern 26 behind a proxy (package P26-PROXY, R-1): when isMinter gives no clean false and T's own code lacks its
selector, pattern 26 searches the code that serves T, found by reads of T alone (a clone's target, else the first
non-zero implementation slot); a bad slot or code answer, or delegating code with no logic found (a beacon proxy among
them), is doubt; an RpcError passes (read-failed). R1 and R3 still hold. Real packs, a made-up chain, made-up addresses;
run under tools/nonet."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_ROWINDEP as ri  # noqa: E402  (puts exposure-scanner on the path)
import test_ROWINDEP_tester as rt  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
import discover  # noqa: E402
from classify import sel  # noqa: E402
from rpc import RpcError  # noqa: E402

P, T, C, L, A, K, GATE, ISM = ri.P, rt.T, rt.C, rt.L, rt.A, rt.K, rt.GATE, rt.ISM
BC = rt.addr(0xBC)
IMPL = rt.PROXY_SLOT
LEGACY = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"
BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
DOUBT = ("not-resolved", ["unknown-interface"], [])


def delegating(sigs=("upgradeTo(address)",)):
    """test_S12b's solc code with GAS DELEGATECALL at an instruction boundary before the trailer."""
    body = bytes.fromhex("608060405260043610600f575f80fd5b5f3560e01c")
    for s in sigs:
        body += b"\x80\x63" + bytes.fromhex(sel(s)[2:]) + b"\x14\x61\x00\x10\x57"
    body += bytes.fromhex("5af45f80fd")
    meta = b"\xa1\x64solc\x43\x00\x08\x14"
    return "0x" + (body + meta + len(meta).to_bytes(2, "big")).hex()


def clone(target):
    return "0x363d3d373d3d3d363d73" + target[2:] + "5af43d82803e903d91602b57fd5bf3"


class Node(xb.Node):
    """xb.Node with `over` {(method, address, slot or None): answer}; an answer None is null."""

    def __init__(self, contracts, over):
        super().__init__(contracts)
        self.over = {(m, a.lower(), s): v for (m, a, s), v in over.items()}

    def answer(self, m, p):
        if m in ("eth_getStorageAt", "eth_getCode"):
            k = (m, p[0].lower(), p[1].lower() if m == "eth_getStorageAt" else None)
            if k in self.over:
                return self.over[k]
        return super().answer(m, p)


def chain(cs, over=None, flaky=None):
    ch = rt.Flaky(cs, flaky=flaky)
    ch.node = Node(cs, over or {})
    return ch


def view(cs, over=None, flaky=None):
    """Pattern 26 alone on C."""
    return rt.p26_view(rt.p26(chain(cs, over, flaky)))


def row(cs, over=None, flaky=None, rows=None):
    ch = chain(cs, over, flaky)
    out = discover.discover_rows(ch, rows or rt.rows_of([T]), block=s12b.BLOCK, block_hash=s12b.BLOCK_HASH,
                                 others={})
    return out, ch.items


def gated(out, r="r0", t=T):
    return rt.t_node(out, r, t).get("gated_powers") or []


def proxied(at=T, code=None, slot=IMPL):
    """T answers isMinter as its logic L would (true for ri.M only, a revert for anyone else); T's code lacks the
    selector and delegates; L's code holds it; `slot` of T names L."""
    return {at: rt.reverting(code or delegating()), L: rt.reverting()}, {("eth_getStorageAt", at, slot): xb.word(L)}


class Gate(unittest.TestCase):
    def test_eip1967_slot(self):
        self.assertEqual(view(*proxied(C)), (None, [], [GATE]))
        out, _ = row(*proxied())
        self.assertIn(GATE, gated(out))
        self.assertIn(rt.MNE, rt.results(out, "r0", T)["mint"])

    def test_legacy_slot_first_non_zero(self):
        self.assertEqual(view(*proxied(C, slot=LEGACY)), (None, [], [GATE]))

    def test_clone(self):
        for code in (clone(L), "0x365f5f375f5f365f73" + L[2:] + "5af43d5f5f3e5f3d91602a57fd5bf3"):
            with self.subTest(code=code[:20]):
                cs = {C: rt.reverting(code), L: rt.reverting()}
                self.assertEqual(view(cs), (None, [], [GATE]))
                cs = {T: rt.reverting(code), L: rt.reverting()}
                self.assertIn(GATE, gated(row(cs)[0]))

    def test_slot_on_code_that_does_not_delegate(self):
        """The sweep counts the slot's code as T's whether or not T delegates: so does pattern 26 (over-doubt)."""
        self.assertEqual(view(*proxied(C, code=s12b.solc_code(["upgradeTo(address)"]))), (None, [], [GATE]))

    def test_beacon_is_doubt(self):
        """Decision: the beacon is not followed; T's code delegates with no logic found, so doubt. The row is doubted
        by the sweep too (no implementation slot, delegating code)."""
        cs = {C: rt.reverting(delegating()), BC: xb.Contract(views={"implementation()": xb.word(L)}),
              L: rt.reverting()}
        self.assertEqual(view(cs, {("eth_getStorageAt", C, BEACON): xb.word(BC)}), DOUBT)
        cs = dict(cs, **{T: cs.pop(C)})
        out, _ = row(cs, {("eth_getStorageAt", T, BEACON): xb.word(BC)})
        self.assertEqual(rt.t_node(out)["status"], "not-resolved")


class NoGate(unittest.TestCase):
    def test_logic_without_selector(self):
        cs, over = proxied(C)
        cs[L] = xb.two_step(K)
        self.assertIsNone(view(cs, over))

    def test_uups_logic_that_delegates(self):
        """A logic holding a DELEGATECALL (every UUPS logic does) but not the selector: no gate, no doubt."""
        cs, over = proxied(C)
        cs[L] = xb.two_step(K)
        cs[L].code = delegating(("owner()", "pendingOwner()", "proxiableUUID()",          # past SHORT_CODE
                                 "upgradeToAndCall(address,bytes)"))
        self.assertIsNone(view(cs, over))

    def test_plain_code_no_slot(self):
        self.assertIsNone(view({C: rt.reverting(s12b.solc_code(["name()"]))}))


class Doubt(unittest.TestCase):
    def test_logic_code_null_or_odd(self):
        for c in (None, "0x" + ISM + "5"):
            with self.subTest(code=c):
                cs, over = proxied(C)
                over[("eth_getCode", L, None)] = c
                self.assertEqual(view(cs, over), DOUBT)

    def test_slot_answer_bad(self):
        for w in (None, "0x123", "0x" + "0" * 62, "0x" + "ff" * 32, "0x" + "0" * 66):
            with self.subTest(word=w):
                cs, over = proxied(C)
                over[("eth_getStorageAt", C, IMPL)] = w
                self.assertEqual(view(cs, over), DOUBT)

    def test_second_hop(self):
        """Review finding 1: a logic that is a clone, EIP-7702-delegated, without code, or T itself."""
        M2 = rt.addr(0xD2)
        for name, code in (("clone", clone(M2)), ("7702", "0xef0100" + M2[2:]), ("no code", "0x")):
            with self.subTest(logic=name):
                cs, over = proxied(C)
                cs[M2] = rt.reverting()
                over[("eth_getCode", L, None)] = code
                self.assertEqual(view(cs, over), DOUBT)
        with self.subTest(logic="T itself"):
            cs, over = proxied(C)
            over[("eth_getStorageAt", C, IMPL)] = xb.word(C)
            self.assertEqual(view(cs, over), DOUBT)

    def test_slot_answer_bad_in_a_run_is_read_failed(self):
        """Review finding 5: in a run a malformed slot answer is an endpoint fault (discover._sound): read-failed."""
        cs, over = proxied()
        over[("eth_getStorageAt", T, IMPL)] = "0x" + "0" * 62
        out, _ = row(cs, over)
        self.assertIn({"code": "read-failed"}, rt.t_node(out)["reasons"])

    def test_delegating_code_no_logic(self):
        self.assertEqual(view({C: rt.reverting(delegating())}), DOUBT)

    def test_logic_code_rpc_error_passes(self):
        cs, over = proxied(C)
        with self.assertRaises(RpcError):
            view(cs, over, flaky={("eth_getCode", L): ["err"]})
        out, _ = row(*proxied(), flaky={("eth_getCode", L): ["err"] * 20})
        self.assertIn({"code": "read-failed"}, rt.t_node(out)["reasons"])


class Rows(unittest.TestCase):
    def test_r3_gate_same_with_or_without_candidates(self):
        g = [gated(row(*proxied(), rows=[{"row_id": "r0", "target": P + T, "candidates": c}])[0])
             for c in ([], [P + ri.M], [P + A], [P + ri.M, P + A])]
        self.assertTrue(all(x == g[0] for x in g), g)
        self.assertIn(GATE, g[0])

    def test_r1_r2_minter_proxy_in_a_batch(self):
        cs, over = proxied()
        cs[A] = xb.two_step(K)
        both, n = row(cs, over, rows=rt.rows_of([T, A]))
        alone = [row(cs, over, rows=[r]) for r in rt.rows_of([T, A])]
        for i, (out, _) in enumerate(alone):
            self.assertEqual(both["rows"]["r%d" % i], out["rows"]["r%d" % i])
        self.assertIn(GATE, gated(both))
        self.assertLessEqual(n, sum(k for _, k in alone))


if __name__ == "__main__":
    unittest.main()
