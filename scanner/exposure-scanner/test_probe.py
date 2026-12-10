# SPDX-License-Identifier: Apache-2.0
"""probe.py with fake endpoints only. A socket guard refuses every connection; no test reaches a network."""
import copy
import json
import os
import socket
import tempfile
import unittest

import classify
import probe

ATTEMPTS = []
_saved = {}


class SocketGuard(Exception):
    pass


def _refuse(*a, **k):
    ATTEMPTS.append(a[1:2] or a[:1])
    raise SocketGuard("a test tried to open a connection")


def setUpModule():
    _saved.update(connect=socket.socket.connect, create=socket.create_connection)
    socket.socket.connect = _refuse
    socket.create_connection = _refuse


def tearDownModule():
    socket.socket.connect, socket.create_connection = _saved["connect"], _saved["create"]


with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe_calls.json")) as f:
    CALLS = json.load(f)
G = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
URL = "https://node.example.test/v1/SECRETKEY?token=SECRET2"


DAI, WETH = "0x6b175474e89094c44da98b954eedeac495271d0f", "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
DEPOSIT = "0x00000000219ab540356cbb839cbe05303d7705fa"     # X-CANARY C4: code at latest-2000 means old state


def filled():
    """The call list as shipped (no placeholder is left in it since X-NET-3 round 2); a copy a test may change."""
    return copy.deepcopy(CALLS)


def node(overrides=None):
    """A correct made-up mainnet node; overrides: {call to-address or method: reply item (no id)}."""
    overrides = overrides or {}
    sent = []

    def t(url, payload, timeout):
        sent.append(payload)
        out = []
        for p in payload:
            m, params = p["method"], p["params"]
            to = params[0]["to"] if m == "eth_call" else None
            key = next((k for k in (to, (m, json.dumps(params)), m) if k in overrides), None)
            if key is not None:
                r = overrides[key]
            elif m == "eth_chainId":
                r = {"result": "0x1"}
            elif m == "eth_blockNumber":
                r = {"result": "0x1700000"}
            elif m == "eth_getBlockByNumber":
                r = {"result": {"number": "0x0", "hash": G}}
            elif m == "eth_getCode" and params[0].lower() == DEPOSIT:
                r = {"result": "0x6080"}
            elif m == "eth_getCode":
                r = {"result": "0x"}
            elif m == "eth_getBalance":                     # X-CANARY round 2: the deposit contract's balance
                r = {"result": "0x1bc16d674ec80000"}
            elif m == "eth_getStorageAt":                   # and its deposit_count (slot 0x20)
                r = {"result": "0x" + "%064x" % 7}
            elif m == "eth_getTransactionCount":
                r = {"result": "0x0"}
            elif params[1] == "0xffffffffff":
                r = {"error": {"code": -32000, "message": "header not found"}}
            elif to == DAI:
                r = {"error": {"code": 3, "message": "execution reverted", "data": "0x08c379a0" + "00" * 4}}
            elif to == WETH:
                r = {"error": {"code": 3, "message": "execution reverted", "data": "0x"}}
            else:
                r = {"result": "0x"}
            out.append(dict(r, jsonrpc="2.0", id=p["id"]))
        return out[::-1]                       # reversed: answers must be matched by id
    t.sent = sent
    return t


def go(transport, calls=None, **kw):
    lines = []
    s = probe.run({"eip155:1": [URL]}, calls or filled(), transport=transport, out=lines.append, **kw)
    return s, lines


def got(lines, name, host="node.example.test"):
    """The class and printed value of one row: "<class>  <value>..." """
    return next(l for l in lines if l.startswith(host + "  ") and "  %s  " % name in l).split("got ")[1]


def summary_line(lines, host="node.example.test"):
    return next(l for l in lines if l.startswith(host + "  ") and "requests:" in l)


def down(url, payload, timeout):
    raise OSError("refused (made up) at " + url)


class Classes(unittest.TestCase):
    def test_correct_node_is_usable(self):
        s, lines = go(node())
        self.assertEqual(s["eip155:1"]["usable"], ["node.example.test"], lines)
        self.assertTrue(got(lines, "batch[1]").startswith("value  {"))         # the value is printed
        self.assertTrue(got(lines, "revert-with-data").startswith('revert  "0x08c379a0'))
        self.assertTrue(got(lines, "future-block").startswith('error  {"code": -32000'))
        self.assertTrue(any("not proof" in l for l in lines))

    def test_wrong_chain_and_wrong_value(self):
        s, lines = go(node({"eth_chainId": {"result": "0x38"}, "eth_getCode": {"result": "0x60"}}))
        self.assertEqual(got(lines, "chain-id"), 'wrong chain  "0x38"')
        self.assertEqual(got(lines, "code-zero-old"), 'wrong value  "0x60"  [informational]')
        self.assertEqual(s["eip155:1"]["usable"], [])

    def test_revert_shapes_rpc_does_not_read_as_revert(self):
        d1 = DAI
        for err, code, data in (({"code": -32000, "message": "execution reverted", "data": "0x08c379a0"}, -32000, "present"),
                                ({"code": 3, "message": "execution reverted", "data": "Reverted 0x08"}, 3, "present"),
                                ({"code": -32015, "message": "VM execution error."}, -32015, "absent")):
            s, lines = go(node({d1: {"error": err}}))
            line = got(lines, "revert-with-data")
            self.assertTrue(line.startswith("error  {"), line)
            self.assertIn("(error code %r, data %s)" % (code, data), line)
            self.assertEqual(s["eip155:1"]["usable"], [], "a read rpc.py does not trust never makes it usable")

    def test_empty_revert_where_data_expected_is_wrong(self):
        _, lines = go(node({DAI: {"error": {"code": 3, "message": "", "data": "0x"}}}))
        self.assertTrue(got(lines, "revert-with-data").startswith("wrong value"))

    def test_future_block(self):
        fut = ("eth_call", json.dumps([{"to": "0x" + "00" * 20, "data": "0x"}, "0xffffffffff"]))
        for answer, cls in (({"result": "0x"}, "wrong value"), ({"result": None}, "no answer"),
                            ({"error": {"code": "x", "message": "?"}}, "no answer"), ({"error": "header"}, "no answer")):
            s, lines = go(node({fut: answer}))
            self.assertTrue(got(lines, "future-block").startswith(cls), (answer, lines))
            self.assertEqual(s["eip155:1"]["usable"], [])

    def test_genesis_needs_the_block_object(self):            # P3
        g0 = ("eth_getBlockByNumber", json.dumps(["0x0", False]))
        # X-NULL: a block answer that is not an object (the bare hash) is no answer at all, not a wrong block
        for answer, cls in (({"result": G}, "no answer"), ({"result": {"hash": G, "number": "0x1"}}, "wrong value"),
                            ({"result": {"number": "0x0"}}, "wrong value")):
            s, lines = go(node({g0: answer}))
            self.assertTrue(got(lines, "genesis").startswith(cls), answer)
            self.assertEqual(s["eip155:1"]["usable"], [])

    def test_null_and_bad_answers_are_no_answer(self):
        s, lines = go(node({"eth_chainId": {"result": "0x"}, "0x" + "00" * 20: {"result": None}}))
        self.assertTrue(got(lines, "chain-id").startswith("no answer"))
        self.assertTrue(got(lines, "call-no-code").startswith("no answer"))
        self.assertEqual(s["eip155:1"]["usable"], [])

    def test_down_endpoint_is_failed_never_usable_and_retries_once(self):    # P2
        n = []

        def counted(url, payload, timeout):
            n.append(1)
            return down(url, payload, timeout)
        s, lines = go(counted)
        self.assertEqual(s["eip155:1"]["usable"], [])
        self.assertTrue(got(lines, "future-block").startswith("failed"))     # never equal to "error"
        self.assertEqual(len(n), 20)                                          # 2 per call until the cap
        self.assertIn("0/14 as expected, 20 requests: NOT usable", summary_line(lines))
        self.assertTrue(got(lines, "code-deposit-old").startswith("failed"))  # no block number: not sent

    def test_no_old_state_is_not_usable_other_old_rows_stay_informational(self):   # P6, narrowed by X-CANARY C4
        miss = {"code": -32000, "message": "missing trie node"}
        s, lines = go(node({"eth_getCode": {"error": miss}, "eth_getTransactionCount": {"error": miss},
                            "eth_blockNumber": {"result": "0x"}}))
        self.assertEqual(s["eip155:1"]["usable"], [])                  # C4: no old state is no longer usable
        self.assertIn("[informational]", got(lines, "nonce-zero-old"))
        self.assertIn("node.example.test  eip155:1  old state: NOT served", lines)

    def test_same_unexpected_answer_everywhere_flags_our_expectation(self):    # P6
        g0 = ("eth_getBlockByNumber", json.dumps(["0x0", False]))
        other = {g0: {"result": {"hash": "0x" + "77" * 32, "number": "0x0"}}}
        urls = ["https://a.example.test", "https://b.example.test"]
        lines = []
        s = probe.run({"eip155:1": urls}, filled(), transport=node(other), out=lines.append)
        self.assertEqual(s["eip155:1"]["check_ours"], ["batch[1]", "genesis"])
        self.assertEqual(s["eip155:1"]["usable"], [])
        self.assertTrue(all(v.startswith("UNDECIDED") for v in s["eip155:1"]["verdicts"].values()))
        self.assertIn("check OUR expectation", got(lines, "genesis", "a.example.test"))
        lines = []                                              # one endpoint alone: no flag, it is just wrong
        s = probe.run({"eip155:1": urls[:1]}, filled(), transport=node(other), out=lines.append)
        self.assertEqual((s["eip155:1"]["check_ours"], s["eip155:1"]["verdicts"]["a.example.test"]), ([], "NOT usable"))

    def test_agreement_per_call_never_on_failures(self):      # P2, P4
        urls = ["https://a.example.test", "https://b.example.test"]
        lines = []
        s = probe.run({"eip155:1": urls}, filled(), transport=node(), out=lines.append)
        agree = dict(s["eip155:1"]["agree"])
        self.assertEqual(sorted(agree), ["batch[1]", "code-zero-old", "genesis", "nonce-zero-old"])
        self.assertEqual(agree["genesis"], [["a.example.test", "b.example.test"]])
        s = probe.run({"eip155:1": urls}, filled(), transport=down, out=lambda l: None)
        self.assertEqual(dict(s["eip155:1"]["agree"]), {k: [] for k in agree})


class Limits(unittest.TestCase):
    def test_method_allow_list(self):
        c = filled()
        c["eip155:1"].append({"name": "send", "method": "eth_sendRawTransaction", "params": ["0x00"],
                              "expect": {"class": "error"}})
        t = node()
        with self.assertRaisesRegex(ValueError, "not allowed"):
            go(t, c)
        c = filled()
        c["eip155:1"][-1]["batch"].append({"method": "eth_getLogs", "params": [{}]})   # eth_getBalance is a probe read now
        c["eip155:1"][-1]["expect"].append({"class": "value"})
        with self.assertRaisesRegex(ValueError, "not allowed"):
            go(t, c)
        for bad in ({"name": "x", "params": []}, {"name": "x", "method": ["eth_call"], "params": [], "expect": {}},
                    {"method": "eth_chainId"}):
            c = filled()
            c["eip155:1"].append(bad)
            with self.assertRaises(ValueError):
                go(t, c)
        self.assertEqual(t.sent, [])

    def test_malformed_expects_refused_before_any_request(self):     # confirm read, probe (low)
        t = node()
        for change in (lambda c: c["eip155:1"][0]["expect"].pop("class"),
                       lambda c: c["eip155:1"][0].update(expect={"class": "no answer"}),
                       lambda c: c["eip155:1"][0].update(expect="value"),
                       lambda c: c["eip155:1"][-1]["expect"].pop(),
                       lambda c: c["eip155:1"][-1].update(expect={"class": "value"})):
            c = filled()
            change(c)
            with self.assertRaises(ValueError):
                go(t, c)
        self.assertEqual(t.sent, [])

    def test_header_says_agreement_is_not_proof(self):
        _, lines = go(node())
        self.assertEqual(lines[0], "endpoint probe: agreement is not proof: both can be wrong the same way")

    def test_only_https_or_loopback_http(self):              # P1, checked before any request
        t = node()
        for u in ("http://node.example.test", "file:///etc/hosts", "ftp://node.example.test"):
            with self.assertRaisesRegex(ValueError, "refused"):
                probe.run({"eip155:1": [URL, u]}, filled(), transport=t, out=lambda l: None)
        self.assertEqual(t.sent, [])
        s = probe.run({"eip155:1": ["http://127.0.0.1:8545"]}, filled(), transport=t, out=lambda l: None)
        self.assertEqual(s["eip155:1"]["usable"], ["127.0.0.1"])

    def test_request_cap(self):
        t = node()
        _, lines = go(t, cap=3)
        self.assertEqual(len(t.sent), 3)
        self.assertIn("NOT usable", summary_line(lines))

    def test_no_placeholder_left(self):
        """X-NET-3 round 2: both revert calls filled from public sources; the calldata checks against its rule."""
        text = json.dumps(CALLS)
        self.assertNotIn("FILL-ME", text)
        self.assertNotIn("placeholder", text)
        probe.check_calls(copy.deepcopy(CALLS))
        data = classify.sel("transfer(address,uint256)") + "%064x" % 1 + "ff" * 32      # the project's keccak
        self.assertEqual(data[:10], "0xa9059cbb")          # and the published selector, not only our own keccak
        calls = {x["name"]: x for x in CALLS["eip155:1"]}
        for name, to, want in (("revert-with-data", DAI, "some"), ("revert-empty", WETH, "empty")):
            x = calls[name]
            self.assertEqual(x["params"], [{"to": to, "data": data}, "latest"])
            self.assertEqual(x["expect"], {"class": "revert", "data": want})
            self.assertIn("8 December", x["source"])
        self.assertIn("not byte for byte", calls["revert-with-data"]["source"])
        self.assertIn("deployed bytecode was not compared", calls["revert-empty"]["source"])

    def test_placeholders_and_fill_me_refuse_to_run(self):
        t = node()
        c = filled()
        c["eip155:1"][0]["placeholder"] = True
        with self.assertRaisesRegex(ValueError, "placeholder"):
            go(t, c)
        c = filled()
        c["eip155:1"][0]["params"] = ["FILL-ME"]
        with self.assertRaisesRegex(ValueError, "FILL-ME"):
            go(t, c)
        self.assertEqual(t.sent, [])
        d = tempfile.mkdtemp()
        for name, data in (("e.json", {"eip155:1": [URL]}), ("c.json", c)):
            with open(os.path.join(d, name), "w") as f:
                json.dump(data, f)
        self.assertEqual(probe.main(["--endpoints", os.path.join(d, "e.json"), "--calls", os.path.join(d, "c.json")]), 1)

    def test_fixtures_host_plus_index_and_replay(self):
        d = tempfile.mkdtemp()
        other = "https://node.example.test/other/KEY3"
        down_on_other = node()

        def t(url, payload, timeout):
            return down(url, payload, timeout) if url == other else down_on_other(url, payload, timeout)
        lines = []
        probe.run({"eip155:1": [URL, other]}, filled(), d, transport=t, out=lines.append)
        self.assertEqual(sorted(os.listdir(d)), ["node.example.test-1.json", "node.example.test-2.json"])
        for name in os.listdir(d):
            with open(os.path.join(d, name)) as f:
                text = f.read()
            for secret in ("SECRET", "KEY3", "/v1/", "/other/"):
                self.assertNotIn(secret, text)
        self.assertFalse(any("SECRET" in l or "KEY3" in l for l in lines))
        s = probe.run({"eip155:1": [URL, other]}, filled(), replay=d, out=lambda l: None)
        self.assertEqual(s["eip155:1"]["verdicts"], {"node.example.test-1": "usable",
                                                     "node.example.test-2": "NOT usable"})   # each from its own file

    def test_generic_user_agent_and_socket_guard(self):
        self.assertEqual(probe.net.USER_AGENT, "json-rpc-client/1.0")
        before = len(ATTEMPTS)
        with self.assertRaises(Exception):
            probe.http_post("http://127.0.0.1:9/", [], 1)
        self.assertEqual(len(ATTEMPTS), before + 1, "the guard, not a network, stopped it")


class ZZNoConnection(unittest.TestCase):
    def test_no_test_opened_a_connection(self):
        self.assertLessEqual(len(ATTEMPTS), 1)      # only the guard's own deliberate check


if __name__ == "__main__":
    unittest.main()
