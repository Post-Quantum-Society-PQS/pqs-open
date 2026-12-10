# SPDX-License-Identifier: Apache-2.0
"""Four node answers the scanner handled badly, found after pilot tries 3 to 7 (9 Dec). Made-up hosts under .example,
fake handlers and transports that open no socket (run under tools/nonet)."""
import collections
import os
import ssl
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_XNET3 as x3  # noqa: E402
from test_XNET3 import SERVE, net  # noqa: E402
import rpc  # noqa: E402

UNREGISTERED = {"timestamp": "2026-12-09T18:56:16.852918392Z", "status": 200,
                "error": "Method \"eth_call\" is not available for unregistered users"}


def tls(payload):
    raise urllib.error.URLError(ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number"))


class Base(x3.Base):
    def setUp(self):
        super().setUp()
        for name, v in (("_dropped", {}), ("_down", collections.Counter())):
            p = mock.patch.object(net, name, v)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(rpc.BATCH_MAX, clear=True)      # learnt caps do not reach later tests
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(rpc, "BATCH_MAX", {})
        p.start()
        self.addCleanup(p.stop)

    def fetch(self, h):
        return net.fetch("https://%s/KEY123" % h, [{"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"}])


class FailureCause(Base):
    def test_the_reasons_class_is_kept_never_its_text(self):
        SERVE["blocked.example"] = tls
        with self.assertRaises(net.NetError) as e:
            self.fetch("blocked.example")
        self.assertEqual(str(e.exception), "blocked.example: URLError (SSLError)")
        with open(self.log) as f:
            log = f.read()
        self.assertIn("failed blocked.example: URLError (SSLError)", log)
        self.assertNotIn("WRONG_VERSION", log)


class NoAnswerDrop(Base):
    def test_a_host_that_never_answers_is_dropped_and_not_asked_again(self):
        SERVE["blocked.example"] = tls
        for _ in range(net.DOWN_AFTER):
            with self.assertRaises(net.NetError):
                self.fetch("blocked.example")
        self.assertIn("blocked.example", net.counts()["dropped_hosts"])
        self.assertNotIn("blocked.example", net.counts()["limited_hosts"])
        with self.assertRaises(net.NetError) as e:
            self.fetch("blocked.example")
        self.assertIn("dropped", str(e.exception))
        self.assertEqual(self.sends()["blocked.example"], net.DOWN_AFTER)

    def test_only_failures_in_a_row_without_an_http_answer_count(self):
        down = [True]
        SERVE["flaky.example"] = lambda p: tls(p) if down[0] else x3.ok(p)
        SERVE["refusing.example"] = lambda p: ("http", 403)
        for _ in range(3):
            for _ in range(net.DOWN_AFTER - 1):
                with self.assertRaises(net.NetError):
                    self.fetch("flaky.example")
            down[0] = False
            self.fetch("flaky.example")
            down[0] = True
        for _ in range(net.DOWN_AFTER + 1):
            with self.assertRaises(net.NetError):
                self.fetch("refusing.example")
        self.assertEqual(net.counts()["dropped_hosts"], {})


def node(reply):
    """A transport: `reply(payload)` for the first host, every call answered "0x01" by any other."""
    def send(url, payload, timeout):
        if "first" in url:
            return reply(payload)
        return [{"jsonrpc": "2.0", "id": p["id"], "result": "0x01"} for p in payload]
    return send


CALLS = [("eth_getCode", ["0x" + "11" * 20, "latest"])] * 3


class MethodNotAvailable(Base):
    def rpc(self, reply):
        return rpc.Rpc(endpoints=["https://first.example/", "https://second.example/"], pause=0,
                       transport=node(reply))

    def test_a_whole_reply_drops_the_host_for_the_reading_not_a_limit(self):
        self.assertEqual(self.rpc(lambda p: UNREGISTERED).send(CALLS), ["0x01"] * 3)
        self.assertIn("first.example", net.counts()["dropped_hosts"])
        self.assertEqual(net.counts()["limited_hosts"], [])

    def test_one_items_error_drops_the_host_too(self):
        err = {"code": -32000, "message": "method not available"}
        self.assertEqual(self.rpc(lambda p: [{"jsonrpc": "2.0", "id": x["id"], "error": err} for x in p])
                         .send(CALLS), ["0x01"] * 3)
        self.assertIn("first.example", net.counts()["dropped_hosts"])
        self.assertEqual(net.counts()["limited_hosts"], [])

    def test_a_real_limit_and_a_revert_are_as_before(self):
        cu = dict(UNREGISTERED, error="cu limit exceeded; Request too fast per second.")
        self.rpc(lambda p: cu).send(CALLS)
        self.assertEqual(net.counts()["limited_hosts"], ["first.example"])
        net._limited.clear()
        rev = {"code": 3, "message": "execution reverted: method not available", "data": "0x"}
        call = [("eth_call", [{"to": "0x" + "11" * 20, "data": "0x"}, "latest"])]
        self.assertEqual(self.rpc(lambda p: [{"jsonrpc": "2.0", "id": x["id"], "error": rev} for x in p])
                         .send(call), [None])
        self.assertEqual((net.counts()["dropped_hosts"], net.counts()["limited_hosts"]), ({}, []))


class BatchCap(Base):
    def test_a_named_batch_cap_is_kept_and_the_host_asked_again(self):
        sizes = []

        def capped(url, payload, timeout):
            sizes.append(len(payload))
            if len(payload) > 10:
                return {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32044, "message": "Too many requests in a batch. Max allowed: 10"}}
            return [{"jsonrpc": "2.0", "id": p["id"], "result": "0x01"} for p in payload]
        r = rpc.Rpc(endpoints=["https://capped.example/"], pause=0, transport=capped)
        self.assertEqual(r.send(CALLS * 9), ["0x01"] * 27)
        self.assertEqual(sizes, [27, 10, 10, 7])
        r.send(CALLS * 5)
        self.assertEqual(sizes[4:], [10, 5])
        self.assertEqual((net.counts()["limited_hosts"], net.counts()["dropped_hosts"]), ([], {}))

    def test_a_cap_below_the_canarys_length_never_makes_an_empty_batch(self):
        sizes = []

        def capped(url, payload, timeout):
            sizes.append(len(payload))
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32044, "message": "Too many requests in a batch. Max allowed: 2"}}
        r = rpc.Rpc(endpoints=["https://capped.example/"], pause=0, transport=capped)
        r.canary = [("eth_getCode", ["0x" + "22" * 20, "latest"], "0x01")] * 3
        rpc.BATCH_MAX["capped.example"] = 2
        with self.assertRaises(rpc.RpcError):       # the host cannot carry the canary: a failed read, not no answer
            r.send(CALLS)
        self.assertEqual(set(sizes), {4})           # three canary items and one call, never an empty request


if __name__ == "__main__":
    unittest.main()
