# SPDX-License-Identifier: Apache-2.0
"""rpc.py: a null eth_call result is an unanswered call, never a revert (review of S03a, 7 December)."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "exposure-scanner"))
import rpc


def transport(answers):
    def t(url, payload, timeout):
        return [dict(answers[url], id=p["id"], jsonrpc="2.0") for p in payload]
    return t


class NullCall(unittest.TestCase):
    CALL = [("eth_call", [{"to": "0x" + "22" * 20, "data": "0x"}, "latest"])]

    def test_null_result_is_not_a_revert(self):
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": {"result": None}}))
        with self.assertRaises(rpc.RpcError):
            r.send(self.CALL)

    def test_next_endpoint_answers(self):
        r = rpc.Rpc(endpoints=["a", "b"], pause=0, transport=transport({"a": {"result": None}, "b": {"result": "0x01"}}))
        self.assertEqual(r.send(self.CALL), ["0x01"])

    def test_revert_is_still_none(self):
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": {"error": {"code": 3, "message": "execution reverted", "data": "0x"}}}))  # fix round: a revert carries code 3 and 0x-hex data
        self.assertEqual(r.send(self.CALL), [None])

    def test_null_is_no_answer_for_other_reads_either(self):
        # X-NULL (8 December) reversed the older rule on purpose: null is never a usable answer, for any method
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": {"result": None}}))
        with self.assertRaises(rpc.RpcError):
            r.send([("eth_getTransactionByHash", ["0x" + "00" * 32])])


if __name__ == "__main__":
    unittest.main()
