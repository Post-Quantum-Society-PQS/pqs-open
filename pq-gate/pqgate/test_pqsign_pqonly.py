# SPDX-License-Identifier: Apache-2.0
"""F3-1 (a), (c), (d): the PQ-only path of pqsign against PQGate.sol after GV-30.

(a) PQ-only (OP 1, OP 2) signs only below 2^h - EVICTION_LEAVES (PQGate.executePqOnly's tail, R-PQO-2); key-only
actions keep every leaf; ordinary actions stay below 2^h - RESERVED_LEAVES. (c) A PQ-only request is checked against
pqNonce() read at the common block (R-ST-3), an action against nonce(); a failed, malformed or differing pqNonce()
read stops and never falls back to nonce(). (d) R-ST-10 per counter: actions share `nonce`, PQ-only has `pqNonce`.
Offline: test_pqsign's fake endpoints, its fixed clock and fresh keys. The H15 key has only the leaves these tests
sign at computed from its seed (the rest are filler, so its tree builds fast): TEST VALUES only.
"""
import json
import os
import shutil
import unittest
from unittest import mock

import test_pqsign as tp  # noqa: E402  (puts pqgate and signer/ on sys.path)
import test_pqsign_tester as tt  # noqa: E402  (its advance(): a folder that has used leaves 0 .. n-1)
import test_keydir as tk  # noqa: E402  (its Base and made-up keys: the H20 check without a tree)
import gatemsg as gm  # noqa: E402
from gatemsg import GateError  # noqa: E402
import keydir  # noqa: E402
import leg2  # noqa: E402

PQ_NONCE = "0x" + gm.selector("pqNonce()").hex()
H15_LEAVES = ((1 << 15) - 17, (1 << 15) - 16)


def sparse_tree(leaves):
    """leg2.lms_tree with real leaves only at `leaves`; any other leaf is filler (a test key, never used there)."""
    def lms_tree(seed, ident, lms_type, ots):
        n = 1 << leg2.LMS_H[lms_type]
        T = [bytes(32)] * (2 * n)
        for q in range(n):
            k = leg2.lmots_public(seed, ident, q, ots) if q in leaves else b"\x5a" * 32
            T[n + q] = leg2.sha256(ident + leg2.u32(n + q) + leg2.D_LEAF + k)
        for r in range(n - 1, 0, -1):
            T[r] = leg2.sha256(ident + leg2.u32(r) + leg2.D_INTR + T[2 * r] + T[2 * r + 1])
        return T
    return lms_tree


class Base(tp.Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with mock.patch.object(leg2, "lms_tree", sparse_tree(H15_LEAVES)), \
                keydir.KeyDir(os.path.join(cls.tpl, "k15")) as k:
            cls.pub15 = bytes.fromhex(k.create(7)["publicKey"][2:])

    def setUp(self):
        super().setUp()
        self.both(classical=tp.SAFE)                    # executePqOnly needs a classical approver

    def both(self, **kw):
        for e in (self.a, self.b):
            for k, v in kw.items():
                setattr(e, k, v)

    def at(self, nxt, h15=False):
        """Key directory and both endpoints at next = nxt (H10 key k0, or the H15 key)."""
        pub, t = (self.pub15, 7) if h15 else (self.pub0, 6)
        if h15:
            self.d = os.path.join(self.tmp, "k15")
            shutil.copytree(os.path.join(self.tpl, "k15"), self.d)
            self.set_endpoints(tp.UA, tp.UB)
            self.bind(tp.binding())
        tt.Base.advance(self, nxt)                      # journal of pops 0 .. nxt-1, state consistent
        for e in (self.a, self.b):
            e.signers[0] = (True, pub[8:24], nxt, t, 3, pub[24:])

    def pq(self, name, op, nonce, deadline=tp.NOW + tp.DAY):
        return self.request(name, kind="pq-only", op=op, nonce=nonce, deadline=deadline)

    def refused(self, req, code):
        before = (self.state(), self.journal())
        self.assertEqual(self.sign(req), code, self.err)
        self.assertEqual((self.state(), self.journal()), before, "a leaf was used or a line journalled")
        self.assertFalse(os.path.exists("sig.json"))
        self.assertNotIn("signed at leaf", self.out)

    def signed(self, req, q):
        self.assertEqual(self.sign(req), 0, self.err)
        self.assertEqual(self.sig()["q"], q)
        os.rename("sig.json", f"sent-{q}.json")


# ---------------------------------------------------------------- (a) leaf ceilings

class Ceiling(Base):
    def ceiling(self, op, h15=False):
        """OP `op` at 2^h - 17 signed, then the next one at 2^h - 16 refused (ReservedLeaf on chain)."""
        top = 1 << (15 if h15 else 10)
        self.at(top - 17, h15)
        self.signed(self.pq("a.json", op, 0), top - 17)
        self.both(nonce=1, pq_nonce=1)                  # equal, so only the leaf decides
        for e in (self.a, self.b):
            e.signers[0] = e.signers[0][:2] + (top - 16,) + e.signers[0][3:]
        self.refused(self.pq("b.json", op, 1), 1)
        self.assertIn(f"last {gm.EVICTION_LEAVES} leaves", self.err)
        self.assertEqual(self.state()["next"], top - 16)

    def test_op1_h10(self):
        self.ceiling(1)

    def test_op2_h10(self):
        self.ceiling(2)

    def test_op1_h15(self):
        self.ceiling(1, h15=True)

    def test_op2_h15(self):
        self.ceiling(2, h15=True)

    def test_key_only_action_at_last_leaf_still_signed(self):
        """Unchanged behaviour (passes on the old tool too): a key-only action may use 2^h - 1."""
        tp.AT33.add_k1_to_book(self)
        self.at(1023)
        self.signed(self.request(calls=[tp.AT33.replace_call(self, 1, self.pub1)], classical=tp.SAFE), 1023)

    def test_ordinary_action_below_2h_minus_32_only(self):
        """Unchanged behaviour (passes on the old tool too): ordinary action at 2^h - 33 signed, at 2^h - 32 refused."""
        self.at(991)
        self.signed(self.request(classical=tp.SAFE), 991)
        self.both(nonce=1)
        self.refused(self.request("b.json", nonce=1, classical=tp.SAFE), 1)
        self.assertIn("reserved range", self.err)


# ---------------------------------------------------------------- (c) pqNonce() read at the common block

class PqNonce(Base):
    def setUp(self):
        super().setUp()
        self.both(nonce=3, pq_nonce=0)                  # an action ran at nonce 0..2; no PQ-only operation yet

    def test_op2_at_pq_nonce_signed_after_actions(self):
        self.signed(self.pq("a.json", 2, 0), 0)
        self.assertEqual(self.journal()[-1]["kind"], "pq-only")

    def test_op2_at_action_nonce_refused(self):
        self.refused(self.pq("a.json", 2, 3), 4)
        self.assertIn("pqNonce 0", self.err)

    def test_action_still_checked_against_nonce(self):
        """Unchanged behaviour (passes on the old tool too): an action is checked against nonce(), not pqNonce()."""
        self.refused(self.request(nonce=0, classical=tp.SAFE), 4)
        self.signed(self.request("b.json", nonce=3, classical=tp.SAFE), 0)

    def broken(self, reply, ep=None):
        """Endpoint `ep` (A by default) answers pqNonce() with `reply` (a value, or an exception to raise);
        nonce() = pqNonce = 0 elsewhere, so a tool that falls back to nonce() would sign."""
        self.both(nonce=0, pq_nonce=0)
        ep = ep or self.a
        real = ep.call

        def call(c):
            if c["data"][:10] == PQ_NONCE:
                if isinstance(reply, Exception):
                    raise reply
                return reply
            return real(c)
        ep.call = call

    def test_pq_nonce_read_fails_on_one_endpoint(self):
        for name in ("a", "b"):
            with self.subTest(endpoint=name):
                self.broken(GateError(4, "rpc eth_call at fake: error or malformed reply"), getattr(self, name))
                self.refused(self.pq(f"{name}.json", 1, 0), 4)
                getattr(self, name).__dict__.pop("call")             # back to the class's answer

    def test_pq_nonce_differs_between_endpoints(self):
        self.both(nonce=0)
        self.b.pq_nonce = 1
        self.refused(self.pq("a.json", 1, 0), 3)
        self.assertIn("disagree on pqNonce()", self.err)

    def test_pq_nonce_malformed(self):
        word = gm.abi_encode(["uint64"], [0])
        for what, reply in (("empty", "0x"), ("null", None), ("short", "0x" + word[1:].hex()),
                            ("long", "0x" + (word + bytes(32)).hex()), ("dirty", "0x" + "01" + word[1:].hex()),
                            ("not hex", "0xzz"), ("number", 0)):
            with self.subTest(what=what):
                self.broken(reply)
                self.refused(self.pq(f"{what}.json", 2, 0), 4)


# ---------------------------------------------------------------- (d) R-ST-10 per counter

class RST10(Base):
    def test_pq_only_after_action_at_same_number_then_second_pq_only_refused(self):
        self.both(nonce=3, pq_nonce=3)
        self.signed(self.request(nonce=3, classical=tp.SAFE), 0)
        self.signed(self.pq("op1.json", 1, 3), 1)                       # pqNonce 3: another counter than nonce 3
        self.refused(self.pq("op1b.json", 1, 3, deadline=tp.NOW + tp.DAY - 1), 1)
        self.assertIn("signed another message at pqNonce 3", self.err)

    def test_action_after_pq_only_at_same_number(self):
        """RV7-1: a live PQ-only signature at pqNonce 3 does not hold nonce 3; a second action there still refused."""
        self.both(nonce=3, pq_nonce=3)
        self.signed(self.pq("op1.json", 1, 3), 0)
        self.signed(self.request(nonce=3, classical=tp.SAFE), 1)
        self.refused(self.request("a2.json", nonce=3, classical=tp.SAFE, calls=[tp.SET_THRESHOLD]), 1)
        self.assertIn("signed another message at nonce 3", self.err)


# ---------------------------------------------------------------- (a) at H20, without a tree

class H20Ceiling(tk.Base):
    def test_pq_only_ceiling_h20(self):
        """RV7-2: OP 1 and OP 2 at 2^20 - 17 pass every refusal and reach the tree (signing); at 2^20 - 16 they are
        refused (exit 1) before the tree and before any write. As test_keydir.test_RF4_reserved_range_h15_h20, no H20
        tree is built (even with filler leaves it is 2^21 hashes, a 64 MiB tree.cache and a 2^20-node check per sign):
        `_tree` raises a marker instead."""
        top = 1 << 20
        os.mkdir(self.d, 0o700)
        pub = tk.made_up_key(8, b"\x42" * 16)
        with self.w("key.json") as f:
            json.dump({"version": "pq-gate/key/1", "backend": "soft", "lmsType": 8, "otsType": 3,
                       "lmsId": "0x" + pub[8:24].hex(), "publicKey": "0x" + pub.hex()}, f)
        with self.w("state.json") as f:
            json.dump({"version": "pq-gate/state/1", "next": 0, "last": None, "pending": None, "retired": False,
                       "stopped": False}, f)
        self.put_journal([])
        reached = RuntimeError("past every refusal")
        for op in (1, 2):
            for q, ok in ((top - 17, True), (top - 16, False)):
                with self.subTest(op=op, q=q):
                    self.put_state(next=q)
                    with mock.patch.object(keydir.KeyDir, "_tree", side_effect=reached) as tree, self.kd() as k:
                        before = self.snapshot()
                        msg = tk.pq_only(op, 7)
                        if ok:
                            with self.assertRaises(RuntimeError):
                                self.sign(k, msg, "pq-only", op=op)
                        else:
                            e = self.assert_stopped(lambda: self.sign(k, msg, "pq-only", op=op), 1)
                            self.assertIn(f"last {gm.EVICTION_LEAVES} leaves", e.message)
                            tree.assert_not_called()
                        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
