# SPDX-License-Identifier: Apache-2.0
"""rpc.Rpc.revert_data (package X-02, S03b ruling 2). Fake transports only; no network."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import rpc  # noqa: E402

CALL = {"from": "0x" + "de" * 20, "to": "0x" + "22" * 20, "data": "0x12345678"}
TAG = "0x1956f0c"


class Transport:
    """answers: url -> function(payload item) -> reply item (or an exception to raise)."""

    def __init__(self, answers):
        self.answers, self.sent = answers, []

    def __call__(self, url, payload, timeout):
        self.sent.append((url, payload))
        out = []
        for p in payload:
            got = self.answers[url](p)
            if isinstance(got, Exception):
                raise got
            out.append(dict(got, jsonrpc="2.0", id=p["id"]))
        return out


def reverting(data=None, code=3, message="execution reverted"):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return lambda p: {"error": err}


def client(answers, cache_path=None):
    t = Transport(answers)
    return rpc.Rpc(endpoints=list(answers), transport=t, pause=0, cache_path=cache_path), t


class RevertData(unittest.TestCase):
    def test_success_is_none(self):
        c, t = client({"https://a.example": lambda p: {"result": "0x" + "00" * 32}})
        self.assertIsNone(c.revert_data(CALL, TAG))
        (url, payload), = t.sent
        self.assertEqual([(p["method"], p["params"]) for p in payload], [("eth_call", [CALL, TAG])])

    def test_revert_with_string_data(self):
        c, _ = client({"https://a.example": reverting("0xE2517D3F" + "00" * 64)})
        self.assertEqual(c.revert_data(CALL, TAG), "0xe2517d3f" + "00" * 64)

    def test_revert_with_dict_data(self):
        c, _ = client({"https://a.example": reverting({"data": "0xAB12"}, message="VM Exception: revert")})
        self.assertEqual(c.revert_data(CALL, TAG), "0xab12")

    def test_revert_without_usable_data(self):
        for data in (None, "Reverted 0xab12", {"message": "x"}, 7, "0xzz"):   # fix round: no hex data, no revert
            c, _ = client({"https://a.example": reverting(data)})
            with self.assertRaises(rpc.RpcError, msg=data):
                c.revert_data(CALL, TAG)
        c, _ = client({"https://a.example": reverting({"data": "0xAB12"}, code=-32000)})   # code 3 only
        with self.assertRaises(rpc.RpcError):
            c.revert_data(CALL, TAG)

    def test_non_revert_error_rotates(self):
        c, t = client({"https://a.example": lambda p: {"error": {"code": -32000, "message": "missing trie node"}},
                       "https://b.example": reverting("0xab")})
        self.assertEqual(c.revert_data(CALL, TAG), "0xab")
        self.assertEqual([u for u, _ in t.sent], ["https://a.example", "https://b.example"])

    def test_all_endpoints_fail_raises(self):
        c, _ = client({"https://a.example": lambda p: OSError("down"),
                       "https://b.example": lambda p: {"error": {"code": -32005, "message": "rate limited"}}})
        with self.assertRaises(rpc.RpcError):
            c.revert_data(CALL, TAG)

    def test_method_is_fixed(self):
        c, t = client({"https://a.example": lambda p: {"result": "0x"}})
        c.revert_data(CALL, TAG)
        self.assertTrue(all(p["method"] == "eth_call" for _, payload in t.sent for p in payload))
        self.assertIn("eth_call", rpc.ALLOWED)

    def test_cached(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cache.json")
            c, t = client({"https://a.example": reverting("0xab")}, path)
            self.assertEqual(c.revert_data(CALL, TAG), "0xab")
            self.assertEqual(c.revert_data(CALL, TAG), "0xab")
            self.assertEqual(len(t.sent), 1)
            with open(path) as f:
                self.assertEqual(json.load(f)["calls"], {})        # never mixed with batch's keys
            c2, t2 = client({"https://a.example": reverting("0xcd")}, path)   # a rerun reads the same answer
            self.assertEqual(c2.revert_data(CALL, TAG), "0xab")
            self.assertEqual(t2.sent, [])
            ok, t3 = client({"https://a.example": lambda p: {"result": "0x01"}}, path)
            self.assertIsNone(ok.revert_data(dict(CALL, data="0x87654321"), TAG))
            self.assertIsNone(ok.revert_data(dict(CALL, data="0x87654321"), TAG))
            self.assertEqual(len(t3.sent), 1)


if __name__ == "__main__":
    unittest.main()
