# SPDX-License-Identifier: Apache-2.0
"""A null, "" or malformed answer is never a usable read (rpc.USABLE; package X-NULL), so a missing read never becomes
"no code", "nonce 0" or "not found". Fake transports and made-up hosts only; run under tools/nonet."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accounts  # noqa: E402
import classify  # noqa: E402
import probe  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
import test_S12b as s12b  # noqa: E402
from rpc import Rpc, RpcError  # noqa: E402

DELEGATION = "0xef0100" + "77" * 20


def node(code="0x", nonce="0x0", chain_id=8453):
    """A transport for Rpc: one made-up node of chain `chain_id` that answers `code` to every eth_getCode. F2: its
    blocks hold one signed transaction (test_F2HEAD), whose sender's nonce meets the evidence canary's floor."""
    import test_F2HEAD as f2
    tx = f2.signed_tx(2, 6, chain_id)

    def t(url, payload, timeout):
        block = {"number": "0x10", "hash": "0x" + "cd" * 32, "timestamp": hex(1765000016)}   # F2 F4: after the main block
        answers = {"eth_chainId": hex(chain_id), "eth_getCode": code, "eth_getTransactionCount": nonce}

        def blk(p):              # F2b review F1: blocks below the head are read too; each served as the one asked for
            b = dict(block, number=block["number"] if p["params"][0] == "latest" else p["params"][0])
            return dict(b, transactions=[tx]) if p["params"][1:] == [True] else b
        return [{"jsonrpc": "2.0", "id": p["id"], "result":
                 blk(p) if p["method"] == "eth_getBlockByNumber"
                 else "0x7" if p["method"] == "eth_getTransactionCount" and p["params"][0] == f2.SENDER
                 else answers[p["method"]]} for p in payload]
    return t


class Usable(unittest.TestCase):
    def test_every_allowed_method_has_a_rule(self):
        self.assertEqual(set(rpc.USABLE), rpc.ALLOWED)
        for m in rpc.ALLOWED:
            self.assertFalse(rpc._usable(m, None), m)                    # null is never usable

    def test_refused_and_accepted(self):
        refused = {"eth_getCode": ["", "0x1", "0xzz", 0, "ef0100", None],
                   "eth_getStorageAt": ["", "0x", None, 5], "eth_getBalance": ["", "0x", None],
                   "eth_call": ["", "1", "0xzz", None], "eth_getTransactionCount": ["", "0x", None],
                   "eth_getBlockByNumber": [None, "0x1", []], "eth_getLogs": [None, {}],
                   "eth_getTransactionByHash": [None, ""], "eth_getProof": [None, []]}
        accepted = {"eth_getCode": ["0x", DELEGATION, "0x6080"], "eth_getStorageAt": ["0x0", "0x" + "0" * 64],
                    "eth_getBalance": ["0x0"], "eth_call": ["0x", "0x" + "00" * 32],
                    "eth_getBlockByNumber": [{}], "eth_getLogs": [[]], "eth_getTransactionByHash": [{}]}
        for m, xs in refused.items():
            for x in xs:
                self.assertFalse(rpc._usable(m, x), (m, x))
        for m, xs in accepted.items():
            for x in xs:
                self.assertTrue(rpc._usable(m, x), (m, x))

    def test_null_code_goes_to_the_next_endpoint_then_rpc_error(self):
        nodes = {"https://a.example": node(code=None), "https://b.example": node(code="0x")}
        r = Rpc(endpoints=list(nodes), transport=lambda u, p, t: nodes[u](u, p, t), pause=0)
        self.assertEqual(r.send([("eth_getCode", ["0x" + "11" * 20, "latest"])]), ["0x"])
        for bad in (None, "", 0, "0x1"):
            with self.subTest(code=bad):
                r = Rpc(endpoints=["https://a.example"], transport=node(code=bad), pause=0)
                with self.assertRaises(RpcError):
                    r.send([("eth_getCode", ["0x" + "11" * 20, "latest"])])

    def test_cache_answer_that_is_not_usable_is_asked_again(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cache.json")
            key = lambda m, a: json.dumps([m, [a, "0x10"]], sort_keys=True)                     # noqa: E731
            with open(path, "w") as f:
                json.dump({"block": 16, "timestamp": 1, "version": rpc.CACHE_VERSION, "calls": {
                    key("eth_getCode", "a"): None, key("eth_getCode", "b"): "", key("eth_getCode", "c"): "0x",
                    key("eth_getTransactionCount", "a"): "0x0",
                    json.dumps(["eth_call", [{"to": "a"}, "0x10"]], sort_keys=True): None}}, f)
            calls = Rpc(cache_path=path).cache["calls"]
        self.assertEqual(sorted(json.loads(k)[1][0] if json.loads(k)[0] != "eth_call" else "call" for k in calls),
                         ["a", "c", "call"])                                     # null and "" code dropped

    def test_replay_line_with_an_unusable_value_is_refused(self):
        line = {"chain": "eip155:1", "block": 5, "method": "eth_getCode", "params": ["0x" + "11" * 20],
                "outcome": "value"}
        self.assertTrue(scan._check_line(dict(line, result="0x")))
        for bad in (None, "", "0x1"):
            self.assertFalse(scan._check_line(dict(line, result=bad)), bad)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "calls.jsonl"), "w") as f:
                f.write(json.dumps(dict(line, result="")) + "\n")
            with self.assertRaises(ValueError):
                scan.load_fixtures([d])


class Callers(unittest.TestCase):
    """Whatever chain object answers (a fake, an old cache), a code that is not usable raises RpcError."""

    class Chain:
        def __init__(self, code, nonce="0x0"):
            self.code, self.nonce = code, nonce

        def batch(self, calls):
            return [self.code if m == "eth_getCode" else self.nonce for m, _ in calls]

        def send(self, items):
            return [hex(1) if m == "eth_chainId" else None for m, _ in items]

        def pin_block(self):
            return 16, 1

    def test_accounts_and_classify_refuse(self):
        for bad in (None, ""):
            with self.subTest(code=bad):
                with self.assertRaises(RpcError):
                    accounts.account_class(self.Chain(bad), "0x" + "11" * 20)
                with self.assertRaises(RpcError):
                    accounts.account_class(self.Chain("0x"), "0x" + "11" * 20, others={"x": self.Chain(bad)})
                with self.assertRaises(RpcError):
                    classify.shows_key(bad, 0)
                with self.assertRaises(RpcError):
                    classify.Scanner(self.Chain(bad)).resolve("0x" + "11" * 20)
                with self.assertRaises(RpcError):
                    classify.Scanner(self.Chain("0x"), others={"x": self.Chain(bad)}).resolve("0x" + "11" * 20)

    def test_happy_path_unchanged(self):
        a = "0x" + "11" * 20
        self.assertEqual(accounts.account_class(self.Chain("0x"), a)["class"], "not-seen")
        self.assertEqual(accounts.account_class(self.Chain("0x", "0x1"), a)["class"], "visible")
        self.assertEqual(accounts.account_class(self.Chain("0x"), a, others={"x": self.Chain(DELEGATION)})["class"],
                         "visible")
        self.assertEqual(classify.Scanner(self.Chain("0x")).resolve(a)["exposure"], classify.NOT_SEEN)
        self.assertEqual(classify.Scanner(self.Chain("0x"), others={"x": self.Chain(DELEGATION)}).resolve(a)["exposure"],
                         classify.EXPOSED)


class EndToEnd(unittest.TestCase):
    def graph_node(self, code):
        """Scan the toy rows; the only evidence chain answers `code` to eth_getCode, nonce 0x0. K2's node in r2."""
        other = Rpc(endpoints=["https://ev.example"], transport=node(code=code), pause=0, latest=True)
        with s12b.Env() as env:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                env.run("run", chain_=s12b.chain(), others={"eip155:8453": other})
            with open(env.path("run", "graphs", "r2.json")) as f:
                g = json.load(f)
        return next(n for n in g["nodes"] if n["id"] == s12b.P + s12b.K2)

    def test_null_code_on_the_only_evidence_chain_is_never_not_seen(self):
        happy = self.graph_node("0x")                                                      # the happy path
        self.assertEqual((happy["class"], happy["status"], happy["reasons"]), ("not-seen", "resolved", []))
        for bad in (None, ""):
            with self.subTest(code=bad):
                n = self.graph_node(bad)
                self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "read-failed"}]), n)


class ProbeEndpointsFile(unittest.TestCase):
    def test_missing_or_unreadable_endpoints_file_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for path in (os.path.join(d, "missing.json"), d):                    # absent; a folder
                with self.subTest(path=path):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = probe.main(["--endpoints", path, "--calls", os.path.join(ROOT, "exposure-scanner",
                                                                                         "probe_calls.json")])
                    self.assertEqual(code, 2)
                    self.assertIn("refused: --endpoints", out.getvalue())
                    self.assertNotIn("Traceback", err.getvalue())



class Round2(unittest.TestCase):
    class Chain:
        def __init__(self, code, nonce):
            self.code, self.nonce = code, nonce

        def batch(self, calls):
            return [self.code if m == "eth_getCode" else self.nonce for m, _ in calls]

    BAD_NONCE = ("0X0", " 0x0", "0x0\n", "0", "0x_0", "+0x0", "0x", None, "")

    def test_bad_nonce_is_a_failed_read(self):          # item 1
        import other_chains
        a = "0x" + "11" * 20
        for bad in self.BAD_NONCE:
            with self.subTest(nonce=bad):
                with self.assertRaises(RpcError):
                    classify.Scanner(self.Chain("0x", bad)).resolve(a)
                with self.assertRaises(RpcError):
                    classify.Scanner(self.Chain("0x", "0x0"), others={"x": self.Chain("0x", bad)}).resolve(a)
                with self.assertRaises(RpcError):
                    other_chains.signed_on([a], self.Chain("0x", bad))
        self.assertEqual(classify.Scanner(self.Chain("0x", "0x0")).resolve(a)["exposure"], classify.NOT_SEEN)

    def test_eth_call_whole_bytes(self):                 # item 2
        for good in ("0x", "0x01", "0x" + "00" * 32):
            self.assertTrue(rpc._usable("eth_call", good), good)
        for bad in ("0x1", "0x123", "0X01", None, ""):
            self.assertFalse(rpc._usable("eth_call", bad), bad)
        line = {"block": 1, "chain": "eip155:1", "method": "eth_call", "params": [{}], "outcome": "revert"}
        self.assertTrue(scan._check_line(dict(line, result="0x08c379a0")))
        self.assertTrue(scan._check_line(dict(line, result=None)))
        self.assertFalse(scan._check_line(dict(line, result="0x123")))

    def test_replay_refusal_says_why(self):               # item 4
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "calls.jsonl"), "w") as f:
                f.write(json.dumps({"block": 1, "chain": "eip155:1", "method": "eth_getCode", "params": ["0x00"],
                                    "outcome": "value", "result": None}) + "\n")
            with self.assertRaisesRegex(ValueError, "line 1: eth_getCode result is not a usable answer"):
                scan.load_fixtures([d])

    def test_missing_or_unreadable_calls_file_is_refused(self):      # item 3
        with tempfile.TemporaryDirectory() as d:
            ep = os.path.join(d, "endpoints.json")
            with open(ep, "w") as f:
                json.dump({"eip155:1": ["https://a.example"]}, f)
            for path in (os.path.join(d, "missing.json"), d):
                with self.subTest(path=path):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = probe.main(["--endpoints", ep, "--calls", path])
                    self.assertEqual(code, 2)
                    self.assertIn("refused: --calls", out.getvalue())
                    self.assertNotIn("Traceback", err.getvalue())



class Round2cExecuted(unittest.TestCase):
    """Item 5: a multisig with no `executed` count (BitGo emits none) is unread, never 0."""
    def node(self, ann):
        import discover
        import graph
        import test_X0203_tester as t
        x3 = t.x3
        r = discover._Run(discover._Once(x3.Chain(), x3.BLOCK), x3.BLOCK, x3.BLOCK_HASH, graph.load_spec(),
                          [], [], {}, None, 8)
        r.annotations = dict(ann)
        n = r.account_node(x3.P + x3.K1, list(ann))               # K1: nonce 0 everywhere
        return n, r.reasons.get(x3.P + x3.K1, [])

    def test_bitgo_owner_with_nonce_0_is_never_plain_not_seen(self):
        for ann in ({"m": {}}, {"m": {"threshold": 2}}, {"m": {"executed": None}}):
            with self.subTest(ann=ann):
                n, why = self.node({"eip155:1:0x" + "b1" * 20: ann["m"]})
                self.assertEqual((n["class"], why), ("not-seen", [{"code": "read-failed"}]))   # doubt: not-resolved

    def test_safe_with_a_read_count_unchanged(self):
        n, why = self.node({"eip155:1:0x" + "b1" * 20: {"executed": 0}})
        self.assertEqual((n["class"], why), ("not-seen", []))
        n, why = self.node({"eip155:1:0x" + "b1" * 20: {"executed": 3}})
        self.assertEqual(n["class"], "probably-visible")


if __name__ == "__main__":
    unittest.main()
