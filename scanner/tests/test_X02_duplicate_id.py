# SPDX-License-Identifier: Apache-2.0
"""rpc.Rpc._send: a malformed batch reply never becomes an answer (confirm read of X-02/X-03 round 2).

An id that occurs twice in one reply gets no answer from that reply; only an id of type int counts; an item that is
not a dict is skipped. A skipped id is asked again at the next endpoint and ends in RpcError if none answers it once.
Fake transports, no network.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "exposure-scanner"))
import rpc  # noqa: E402

A, B = "https://a.example.test", "https://b.example.test"
CALL = ("eth_call", [{"to": "0x" + "5a" * 20, "data": "0x12345678"}, "0x10"])
VALUE = {"jsonrpc": "2.0", "result": "0x" + "00" * 31 + "01"}
REVERT = {"jsonrpc": "2.0", "error": {"code": 3, "message": "execution reverted", "data": "0x08c379a0"}}


def item(i, body):
    return dict(body, id=i)


def rpc_with(replies):
    """replies: url -> function(payload) -> reply list. Every endpoint is asked through the same fake."""
    asked = []

    def transport(url, payload, timeout):
        asked.append(url)
        return replies[url](payload)
    r = rpc.Rpc(endpoints=[A, B], pause=0, transport=transport)
    return r, asked


def never(payload):
    raise rpc.RpcError("endpoint down")


class DuplicateId(unittest.TestCase):
    def refused(self, reply_a, items=(CALL,)):
        r, _ = rpc_with({A: reply_a, B: never})
        with self.assertRaisesRegex(rpc.RpcError, "all endpoints failed"):
            r.send(list(items))

    def test_value_then_revert(self):
        self.refused(lambda p: [item(0, VALUE), item(0, REVERT)])

    def test_revert_then_value(self):
        self.refused(lambda p: [item(0, REVERT), item(0, VALUE)])

    def test_same_value_twice(self):
        # Over-doubt, on purpose: even two equal answers are a malformed reply and give no answer.
        self.refused(lambda p: [item(0, VALUE), item(0, VALUE)])

    def test_id_true_or_float_is_not_id_1(self):
        two = [CALL, CALL]
        for odd in (True, 1.0):
            with self.subTest(id=odd):
                self.refused(lambda p, odd=odd: [item(0, VALUE), item(odd, VALUE)], two)

    def test_item_not_a_dict_is_skipped(self):
        for odd in ("0x01", None, [0], 7):
            with self.subTest(item=odd):
                self.refused(lambda p, odd=odd: [odd])
                r, _ = rpc_with({A: lambda p, odd=odd: [odd, item(0, VALUE)], B: never})
                self.assertEqual(r.send([CALL]), [VALUE["result"]])

    def test_duplicate_first_endpoint_clean_second(self):
        for dup in ([item(0, VALUE), item(0, REVERT)], [item(0, REVERT), item(0, REVERT)]):
            with self.subTest(dup=dup):
                r, asked = rpc_with({A: lambda p, dup=dup: dup, B: lambda p: [item(0, VALUE)]})
                self.assertEqual(r.send([CALL]), [VALUE["result"]])
                self.assertEqual(asked, [A, B])

    def test_revert_data_with_a_duplicate_is_rpc_error(self):
        for dup in ([item(0, REVERT), item(0, REVERT)], [item(0, VALUE), item(0, REVERT)],
                    [item(0, REVERT), item(0, VALUE)]):
            with self.subTest(dup=dup):
                r, _ = rpc_with({A: lambda p, dup=dup: dup, B: never})
                with self.assertRaisesRegex(rpc.RpcError, "all endpoints failed"):
                    r.revert_data(*CALL[1])


if __name__ == "__main__":
    unittest.main()
