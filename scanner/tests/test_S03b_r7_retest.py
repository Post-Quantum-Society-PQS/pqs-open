# SPDX-License-Identifier: Apache-2.0
"""Sweep results that are not sure: the node is doubted and no power is "none-found" (package S03b, ruling 14;
independent retest). Made-up code and addresses only.

Every cause that makes `sweep()` not sure, with and without a counted edge, on a plain contract and on a multisig
node, and a node with no sweep result.
"""
import itertools
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_S12a as h  # noqa: E402  (helpers: FakeChain, run, em, getter_edge, ...)
from test_S12a import A, K, M1, P, TRUE, CONTRACT, NAME, sel, sweep  # noqa: E402

import routes  # noqa: E402

STRIP = 24                                              # hex chars of the made-up solc trailer
PAUSE = h.getter_edge(K, A, "pauser()", power="pause")   # one counted edge from an account

CLONE = "0x363d3d373d3d3d363d73" + "77" * 20 + "5af43d82803e903d91602b57fd5bf3"
UNKNOWN_OP = "0x60003560e01c" + "80630000000a1461001557610017565b005b340c50" + "80633659cfe61461002a57600080fd5b" \
    + "600160005500a164736f6c6343000814000a"             # 0x0c (undefined) before an upgradeTo arm; 0x0000000a open

CAUSES = {   # name: (code of A, script of answers)
    "outside-dictionary revert": (CONTRACT, {(A, NAME): [None] * 8}),
    "unlisted delegate": (CONTRACT[:-STRIP] + "5f5f5f5f5f5af4" + CONTRACT[-STRIP:], {}),
    "walk ends unsure (unknown-opcode)": (UNKNOWN_OP, {}),
    "not solc (no trailer)": (CONTRACT[:-STRIP], {}),
    "EIP-1167 clone": (CLONE, {}),
    "dispatcher lists nothing": (h.solc_code([]), {}),
    "unsimulable dictionary function": (h.solc_code(["pause(address)"]), {}),
    "guard not identified": (h.solc_code(["mint(address,uint256)"]), {}),
}


class Ruling14(unittest.TestCase):
    def out(self, code, script, edges, kind="contract", **kw):
        chain = h.FakeChain(code={A: code}, script=script)
        nodes = [h.multisig(A, [M1])] if kind == "multisig" else []
        out = h.run(chain, {1: {A: h.em(nodes=nodes, edges=edges)}}, [{"row_id": "r1", "target": P + A}], **kw)
        h.S12aTest.check_valid(self, out)
        return out

    def assert_no_none_found(self, out, why):
        a = h.nodes_of(out["global"])[P + A]
        self.assertEqual(a["status"], "not-resolved", why)
        self.assertTrue(a["reasons"], why)
        for p in routes.POWERS:
            self.assertNotEqual(routes.result(out["global"], P + A, p, False)["status"], "none-found", (why, p))

    def test_every_cause_with_and_without_counted_edge(self):
        for (name, (code, script)), edges in itertools.product(CAUSES.items(), ([PAUSE], [])):
            with self.subTest(name, counted=bool(edges)):
                sw = {}
                real = sweep.sweep
                with mock.patch.object(sweep, "sweep", lambda *a, **k: sw.setdefault("r", real(*a, **k))):
                    out = self.out(code, script, edges)
                self.assertFalse(sweep.swept(sw["r"]), name)           # the cause really makes the sweep unsure
                self.assert_no_none_found(out, name)
                if edges:
                    self.assertIn({"code": "unknown-interface"}, h.nodes_of(out["global"])[P + A]["reasons"])

    def test_multisig_node_with_unsure_sweep_is_doubted(self):
        for name, (code, script) in CAUSES.items():
            with self.subTest(name):
                out = self.out(code, script, [PAUSE], kind="multisig")
                a = h.nodes_of(out["global"])[P + A]
                self.assertEqual(a["kind"], "multisig")
                self.assertIn({"code": "unknown-interface"}, a["reasons"])

    def test_no_sweep_result(self):
        out = self.out(CONTRACT, {(A, NAME): [TRUE] * 8}, [PAUSE], max_depth=0)    # depth limit: never swept
        self.assert_no_none_found(out, "depth-limit")

    def test_sure_sweep_with_counted_edge_stays_clean(self):
        out = self.out(CONTRACT, {(A, NAME): [TRUE] * 8}, [PAUSE])
        self.assertEqual(h.nodes_of(out["global"])[P + A]["reasons"], [])


if __name__ == "__main__":
    unittest.main()
