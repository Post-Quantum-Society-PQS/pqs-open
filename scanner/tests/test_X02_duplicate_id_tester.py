# SPDX-License-Identifier: Apache-2.0
"""rpc.Rpc._send reply shapes the confirm read of the duplicate-id fix left uncovered (independent tester's file).

1. an int id outside the batch; 2. a negative id; 3. one item with both `error` and `result`; 4. a batch of three
with one duplicated id: the clean ids kept, only the duplicate asked again, results in order. Fake transports only.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "exposure-scanner"))
import rpc  # noqa: E402

A, B = "https://a.example.test", "https://b.example.test"


def call(n=0):
    return ("eth_call", [{"to": "0x" + "5a" * 20, "data": "0x1234567%d" % n}, "0x10"])


VALUE = {"jsonrpc": "2.0", "result": "0x" + "00" * 31 + "01"}
OTHER = {"jsonrpc": "2.0", "result": "0x" + "00" * 31 + "02"}
REVERT_ERR = {"code": 3, "message": "execution reverted", "data": "0x08c379a0"}


def item(i, body):
    return dict(body, id=i)


def rpc_with(replies, endpoints=(A, B)):
    """replies: url -> function(payload) -> reply list. `asked` collects (url, ids asked)."""
    asked = []

    def transport(url, payload, timeout):
        asked.append((url, [p["id"] for p in payload]))
        return replies[url](payload)
    return rpc.Rpc(endpoints=list(endpoints), pause=0, transport=transport), asked


def down(payload):
    raise rpc.RpcError("endpoint down (made up)")


class OutsideTheBatch(unittest.TestCase):
    def test_stray_id_beside_no_answer(self):
        r, _ = rpc_with({A: lambda p: [item(7, VALUE)]}, (A,))
        with self.assertRaises(rpc.RpcError):
            r.send([call()])

    def test_stray_id_beside_a_clean_answer(self):
        r, _ = rpc_with({A: lambda p: [item(7, OTHER), item(0, VALUE)]}, (A,))
        self.assertEqual(r.send([call()]), [VALUE["result"]])

    def test_negative_id_is_not_the_last_item(self):
        r, _ = rpc_with({A: lambda p: [item(-1, VALUE)]}, (A,))
        with self.assertRaises(rpc.RpcError):
            r.send([call(0), call(1)])
        r, _ = rpc_with({A: lambda p: [item(-1, OTHER), item(0, VALUE), item(1, VALUE)]}, (A,))
        self.assertEqual(r.send([call(0), call(1)]), [VALUE["result"]] * 2)


class ErrorAndResult(unittest.TestCase):
    def test_revert_error_beside_a_result_is_a_revert(self):
        r, _ = rpc_with({A: lambda p: [item(0, dict(VALUE, error=REVERT_ERR))]}, (A,))
        self.assertEqual(r.send([call()]), [None])

    def test_other_error_beside_a_result_is_no_answer(self):
        for err in ({"code": -32000, "message": "out of gas"}, {"code": 3, "message": "execution reverted"},
                    {"code": 3, "data": "0x123"}, "out of gas"):
            r, _ = rpc_with({A: lambda p, e=err: [item(0, dict(VALUE, error=e))]}, (A,))
            with self.assertRaises(rpc.RpcError, msg=err):
                r.send([call()])


class OneDuplicateInThree(unittest.TestCase):
    def test_only_the_duplicate_is_asked_again(self):
        first = lambda p: [item(0, VALUE), item(1, VALUE), item(1, {"jsonrpc": "2.0", "error": REVERT_ERR}),
                           item(2, OTHER)]
        second = lambda p: [item(i, {"jsonrpc": "2.0", "result": "0x" + "%064x" % (10 + i)}) for i in [x["id"] for x in p]]
        r, asked = rpc_with({A: first, B: second})
        got = r.send([call(0), call(1), call(2)])
        self.assertEqual(asked, [(A, [0, 1, 2]), (B, [1])])
        self.assertEqual(got, [VALUE["result"], "0x" + "%064x" % 11, OTHER["result"]])

    def test_duplicate_never_answered(self):
        first = lambda p: [item(0, VALUE), item(1, VALUE), item(1, VALUE), item(2, OTHER)]
        r, _ = rpc_with({A: first, B: down})
        with self.assertRaises(rpc.RpcError):
            r.send([call(0), call(1), call(2)])


if __name__ == "__main__":
    unittest.main()
