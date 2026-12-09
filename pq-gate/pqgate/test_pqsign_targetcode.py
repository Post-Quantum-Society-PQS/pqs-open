# SPDX-License-Identifier: Apache-2.0
"""F2-1 option B (ruling 19:52): `pqsign show` reads eth_getCode for each distinct call target at the common block,
from both endpoints, and prints TARGET HAS NO CODE or TARGET CODE UNKNOWN. A failed or differing read is never
"has code". Show only. Offline, on test_pqsign's fake endpoints; TEST VALUES only.
"""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402
import pqsign  # noqa: E402
import test_pqsign as tp  # noqa: E402

CODE = "0x6001600055"
TARGET2 = 0x7A26E70000000000000000000000000000000004


class TargetCode(tp.Base):
    def show(self, calls):
        self.assertEqual(self.run_main("show", "--dir", self.d, "--request", self.request(calls=calls)), 0, self.err)
        return [ln for ln in self.out.splitlines() if "TARGET HAS NO CODE" in ln or "TARGET CODE UNKNOWN" in ln]

    def code_reads(self):
        return [p for e in self.eps.values() for m, p in e.seen if m == "eth_getCode"]

    def test_code_present_no_line(self):
        for e in (self.a, self.b):
            e.codes[tp.TARGET] = CODE
        self.assertEqual(self.show([(tp.TARGET, b"\x01")]), [])
        reads = self.code_reads()
        self.assertEqual(len(reads), 2)                                    # one per endpoint
        self.assertEqual({r[1]["blockHash"] for r in reads}, {tp.H(100 - pqsign.READ_MARGIN)})

    def test_empty_code_has_no_code_line(self):
        lines = self.show([(tp.TARGET, b"\x01")])
        self.assertEqual(len(lines), 1, self.out)
        self.assertIn("TARGET HAS NO CODE: 0x%040x" % tp.TARGET, lines[0])
        self.assertIn("earlier call in this action creates", " ".join(self.out.replace("DANGER+", "").split()))

    def test_read_failure_on_one_endpoint_unknown(self):
        real = gm.rpc

        def rpc(url, method, params):
            if url == tp.UB and method == "eth_getCode":
                raise gm.GateError(4, "rpc eth_getCode at node-b.test: transport fault")
            return real(url, method, params)
        for e in (self.a, self.b):
            e.codes[tp.TARGET] = CODE
        with mock.patch("gatemsg.rpc", rpc):
            lines = self.show([(tp.TARGET, b"\x01")])
        self.assertEqual(len(lines), 1, self.out)
        self.assertIn("TARGET CODE UNKNOWN: 0x%040x" % tp.TARGET, lines[0])

    def test_malformed_code_reply_unknown(self):
        self.a.codes[tp.TARGET] = CODE
        self.b.codes[tp.TARGET] = None                                     # null: a failed read, not "no code"
        lines = self.show([(tp.TARGET, b"\x01")])
        self.assertEqual(len(lines), 1, self.out)
        self.assertIn("TARGET CODE UNKNOWN", lines[0])

    def test_endpoints_disagree_unknown(self):
        self.a.codes[tp.TARGET] = CODE                                     # B says empty
        lines = self.show([(tp.TARGET, b"\x01")])
        self.assertEqual(len(lines), 1, self.out)
        self.assertIn("TARGET CODE UNKNOWN: 0x%040x" % tp.TARGET, lines[0])
        self.assertIn("disagree", self.out)

    def test_no_common_block_unknown_for_every_target(self):
        self.b.hashes[100 - pqsign.READ_MARGIN] = "0x" + "ee" * 32
        lines = self.show([(tp.TARGET, b"\x01"), (TARGET2, b"\x02")])
        self.assertEqual(len(lines), 2, self.out)
        self.assertTrue(all("TARGET CODE UNKNOWN" in ln for ln in lines))
        self.assertEqual(self.code_reads(), [])

    def test_two_calls_one_target_one_line(self):
        lines = self.show([(tp.TARGET, b"\x01"), (tp.TARGET, b"\x02")])
        self.assertEqual(len(lines), 1, self.out)
        self.assertEqual(len(self.code_reads()), 2)

    def test_pq_only_reads_nothing(self):
        self.assertEqual(self.run_main("show", "--dir", self.d, "--request", self.request(kind="pq-only", op=2)), 0,
                         self.err)
        self.assertEqual([m for e in self.eps.values() for m, _ in e.seen], [])


class CarriedPop(tp.Base):
    """RV3-1: a pop inside the action's addSigner/replaceSignerKey call at q >= 2^h - RESERVED_LEAVES (the key's own
    height; pub1 is H10) is refused before signing, by the rule of gatemsg._check_pop; an unreadable one too."""

    def setUp(self):
        super().setUp()
        tp.AT33.add_k1_to_book(self)

    def call(self, q=None, pop=None, sig="replaceSignerKey(uint8,bytes,bytes)"):
        pop = q.to_bytes(4, "big") + b"\x5a" * 60 if pop is None else pop
        return tp.GATE, tp.sel(sig) + gm.abi_encode(["uint8", "bytes", "bytes"], [1, self.pub1, pop])

    def refused(self, calls, text):
        self.assertEqual(self.sign(self.request(calls=calls)), 1, self.out)
        self.assertIn(text, self.err)
        self.assertEqual(self.state()["next"], 0)
        self.assertFalse(os.path.exists("sig.json"))

    def test_pop_below_reserved_signs(self):
        self.assertEqual(self.sign(self.request(calls=[self.call((1 << 10) - 33)])), 0, self.err)
        self.assertEqual(self.state()["next"], 1)

    def test_pop_in_reserved_refused(self):
        for q in ((1 << 10) - 32, (1 << 10) - 1):
            with self.subTest(q=q):
                self.refused([self.call(q)], "ReservedLeaf")
        self.refused([self.call((1 << 10) - 32, sig="addSigner(uint8,bytes,bytes)")], "ReservedLeaf")

    def test_reserved_pop_in_second_call_refused(self):
        """T3-1: every call is checked, not only the first."""
        self.refused([self.call(0), self.call((1 << 10) - 32)], "CALL 2: its pop is at leaf 992")

    def test_unreadable_pop_refused(self):
        self.refused([self.call(pop=b"\x00\x00\x00")], "cannot be read")
        good = self.call(0)
        self.refused([(tp.GATE, good[1][:-1])], "cannot be read")              # calldata cut short


if __name__ == "__main__":
    unittest.main()
