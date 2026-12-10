# SPDX-License-Identifier: Apache-2.0
"""Hosts without block N's state (package X-CANARY): such a host answers well-formed defaults ("0x" code, "0x0" nonce,
zero slots, empty calls). C1 no-code rows, C2 the run canary, C3 two operators agree on block N's hash, C4 probe's
old-state call. Fake hosts under .example only (test_XNET3's no-socket handler), run under tools/nonet."""
import collections
import contextlib
import io
import json
import os
import shutil
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import net  # noqa: E402
import rpc  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XNET3 as x3  # noqa: E402
from rpc import Rpc  # noqa: E402

A, B, C = "https://main-a.example", "https://main-b.example", "https://main-c.example"
ZERO = "0x" + "0" * 64


def defaults(payload):
    """A host without the block's state: the right header, then a well-formed default for every state read."""
    good = x3.chain_node(s12b.chain())(payload)[1]
    out = []
    for p, g in zip(payload, good):
        m = p["method"]
        r = (g.get("result") if m in ("eth_getBlockByNumber", "eth_chainId", "eth_blockNumber") else
             "0x" if m in ("eth_getCode", "eth_call") else "0x0" if m in ("eth_getTransactionCount", "eth_getBalance")
             else ZERO)
        out.append({"jsonrpc": "2.0", "id": p["id"], "result": r})
    return "json", out


def turns_bad(after):
    """Good for `after` requests, then defaults."""
    good, n = x3.chain_node(s12b.chain()), []
    return lambda p: good(p) if not n.append(1) and len(n) <= after else defaults(p)


class Case(x3.Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(net, "_dropped", {})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(setattr, rpc, "OPERATORS", None)     # review I-A: --operators is process-wide

    def scan(self, env, *extra, urls=(A, B, C)):
        r = Rpc(endpoints=list(urls), pause=0, main=True)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            code = env.run("run", *extra, chain_=r)
        with open(env.path("run", "summary.json")) as f:
            return code, json.load(f), out.getvalue()

    def results(self, env, out, summary):
        return x3.Replay.results(self, env, out, summary)

    def scanned(self, summary):
        return [r["row_id"] for r in summary["rows"] if r["state"] == "scanned"]

    def clean(self):
        """The rows' results from hosts that all hold the state."""
        for h in ("main-a.example", "main-b.example", "main-c.example"):
            x3.SERVE[h] = x3.chain_node(s12b.chain())
        with s12b.Env() as env:
            code, s, _ = self.scan(env)
            res = self.results(env, "run", s)
        self.assertEqual(code, 0)
        for name, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()), ("_dropped", {})):
            setattr(net, name, v)
        open(self.log, "w").close()
        return res


class Operators(unittest.TestCase):
    def test_twenty_endpoints_eleven_operators(self):
        urls = [u for _, _, us in rpc.CHAINS.values() for u in us] + [u for _, us in rpc.EVIDENCE.values() for u in us]
        self.assertEqual(len(urls), 20)
        self.assertEqual(sorted({rpc.operator(u) for u in urls}), [
            "1rpc.io", "blastapi.io", "cloudflare-eth.com", "drpc.org", "llamarpc.com", "meowrpc.com", "nownodes.io",
            "optimism.io", "publicnode.com", "tenderly.co", "zan.top"])
        self.assertEqual(rpc.operator("https://A.Main-B.example./x"), "main-b.example")


class C1NoCode(Case):
    def test_target_without_code_could_not_be_checked(self):
        fake = s12b.chain()
        del fake.code[s12b.A]                                     # r1's target has no code at block N
        with s12b.Env() as env:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = env.run("run", chain_=fake)
            with open(env.path("run", "summary.json")) as f:
                s = json.load(f)
            self.assertFalse(os.path.exists(env.path("run", "results", "r1.json")))
        self.assertEqual(code, 1)
        r1 = next(r for r in s["rows"] if r["row_id"] == "r1")
        self.assertEqual(r1["state"], "failed")
        self.assertTrue(r1["error"].startswith("could not be checked: no code at block %d" % s12b.BLOCK), r1)
        self.assertEqual(self.scanned(s), ["r2"])


class C2Canary(Case):
    def test_a_host_of_defaults_never_gives_a_figure(self):
        """main-a answers defaults for everything at N from the start: refused (no canary), or the host dropped."""
        x3.SERVE["main-a.example"] = defaults
        x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = x3.chain_node(s12b.chain())
        with s12b.Env() as env:
            code, s, out = self.scan(env)
        self.assertEqual(code, 1)
        self.assertEqual(self.scanned(s), [])
        self.assertIn("refused: no canary", s["error"])

    def test_host_that_turns_bad_mid_run_is_dropped_not_limited(self):
        want = self.clean()
        x3.SERVE["main-a.example"] = turns_bad(3)              # setup, header, one discovery batch; then defaults
        x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = x3.chain_node(s12b.chain())
        with s12b.Env() as env:
            code, s, _ = self.scan(env)
            got = self.results(env, "run", s)
        self.assertEqual(code, 0)
        self.assertEqual(got, want)                           # the same figures as hosts that hold the state
        self.assertEqual(list(s["dropped_hosts"]), ["main-a.example"])
        self.assertIn("canary", s["dropped_hosts"]["main-a.example"])
        self.assertEqual(s["limited_hosts"], [])
        self.assertEqual(len(self.lines("dropped")), 1)
        self.assertEqual(self.lines("limited"), [])
        x3.Scan.assert_counts(self, s)

    def test_canary_rides_in_every_main_chain_batch(self):
        real, seen = x3.chain_node(s12b.chain()), []
        for h in ("main-a.example", "main-b.example", "main-c.example"):
            x3.SERVE[h] = lambda p: seen.append(p) or real(p)
        with s12b.Env() as env:
            code, s, _ = self.scan(env)
        self.assertEqual(code, 0)
        tag = hex(s12b.BLOCK)
        canary = [("eth_getCode", [rpc.DEPOSIT, tag]), ("eth_getBalance", [rpc.DEPOSIT, tag]),
                  ("eth_getStorageAt", [rpc.DEPOSIT, "0x20", tag])]
        self.assertEqual([(x["method"], x["params"]) for x in seen[0]],      # setup: header and the three items
                         [("eth_getBlockByNumber", [tag, False])] + canary)
        self.assertEqual(seen[0], seen[1])                               # the same batch from a second operator
        batches = seen[2:]
        self.assertTrue(batches)
        for p in batches:          # every later request: the three items first, with ids none of ours uses
            self.assertEqual([(x["method"], x["params"]) for x in p[:3]], canary)
            ours = [x["id"] for x in p[3:]]
            self.assertTrue(all(x["id"] >= 0 and x["id"] not in ours for x in p[:3]))
            self.assertLessEqual(len(p), rpc.MAX_ITEMS)
        self.assertEqual(s["http_total"], len(seen))                    # no request of its own

    def test_both_hosts_bad_stops_the_run(self):
        x3.SERVE["main-a.example"] = turns_bad(2)
        x3.SERVE["main-b.example"] = turns_bad(1)
        with s12b.Env() as env:
            code, s, _ = self.scan(env, urls=(A, B))
            self.assertEqual(os.listdir(env.path("records")), [])
        self.assertEqual(code, 1)
        self.assertEqual(self.scanned(s), [])
        self.assertEqual(s["stopped"], rpc.CANARY_STOP)
        self.assertEqual(sorted(s["dropped_hosts"]), ["main-a.example", "main-b.example"])
        self.assertEqual(s["limited_hosts"], [])

    def test_canary_through_record_and_replay(self):
        x3.SERVE["main-a.example"] = turns_bad(3)
        x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = x3.chain_node(s12b.chain())
        with s12b.Env() as env:
            code1, s1, _ = self.scan(env, "--record", env.path("A"))
            res1 = self.results(env, "run", s1)
            with open(env.path("A", "calls.jsonl")) as f:
                lines = [json.loads(x) for x in f]
            for name, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()),
                            ("_dropped", {})):
                setattr(net, name, v)
            open(self.log, "w").close()
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code2 = env.run("run2", "--replay", env.path("A"), others={})
            with open(env.path("run2", "summary.json")) as f:
                s2 = json.load(f)
            res2 = self.results(env, "run2", s2)
        self.assertEqual(self.sends(), collections.Counter())  # nothing sent
        self.assertEqual((code2, res2), (code1, res1))
        self.assertEqual(code1, 0)
        # the canary's reference is in the recording as an ordinary value line
        self.assertIn({"chain": "eip155:1", "block": s12b.BLOCK, "method": "eth_getCode", "params": [s12b.A],
                       "result": s12b.CONTRACT, "outcome": "value"}, lines)


class Round2(Case):
    def serve_all(self, fn):
        for h in ("main-a.example", "main-b.example", "main-c.example"):
            x3.SERVE[h] = fn

    def test_missing_canary_item_rotates_and_does_not_drop(self):
        real, n = x3.chain_node(s12b.chain()), []

        def gappy(p):                       # main-a's third request leaves out one canary item
            n.append(1)
            kind, out = real(p)
            return kind, [x for x in out if not (len(n) == 3 and x["id"] == min(y["id"] for y in p[:3]))]
        x3.SERVE["main-a.example"] = gappy
        x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = real
        with s12b.Env() as env:
            code, s, _ = self.scan(env)
        self.assertGreaterEqual(len(n), 3)                         # the gap was served
        self.assertEqual(code, 0)
        self.assertEqual(s["dropped_hosts"], {})
        self.assertEqual(self.scanned(s), ["r1", "r2"])

    def test_canary_compared_lower_case(self):
        real = x3.chain_node(s12b.chain())

        def upper(p):
            kind, out = real(p)
            return kind, [dict(x, result=x["result"].upper().replace("0X", "0x"))
                          if isinstance(x.get("result"), str) and x["id"] in [y["id"] for y in p[:3]]
                          and p[0]["method"] != "eth_getBlockByNumber" else x for x in out]
        x3.SERVE["main-a.example"] = upper
        x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = real
        with s12b.Env() as env:
            code, s, _ = self.scan(env)
        self.assertEqual((code, s["dropped_hosts"]), (0, {}))

    def test_wrong_balance_or_count_drops_the_host(self):
        for method in ("eth_getBalance", "eth_getStorageAt"):
            with self.subTest(method=method):
                for name, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()),
                                ("_dropped", {})):
                    setattr(net, name, v)
                good, n = x3.chain_node(s12b.chain()), []

                def bad(p, method=method):
                    n.append(1)
                    kind, out = good(p)
                    ids = [y["id"] for y in p if y["method"] == method and y["params"][0] == rpc.DEPOSIT]
                    return kind, [dict(x, result="0x" + "0" * 63 + "2" if method == "eth_getStorageAt" else "0x2")
                                  if len(n) > 1 and x["id"] in ids else x for x in out]
                x3.SERVE["main-a.example"] = bad
                x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = good
                with s12b.Env() as env:
                    code, s, _ = self.scan(env)
                self.assertEqual(code, 0)
                self.assertEqual(list(s["dropped_hosts"]), ["main-a.example"])

    def test_a_relay_is_not_one_of_the_two_operators(self):
        good = x3.chain_node(s12b.chain())
        x3.SERVE["eth.llamarpc.com"] = x3.SERVE["main-b.example"] = good
        with s12b.Env() as env:
            code, s, _ = self.scan(env, urls=("https://eth.llamarpc.com", B))
        self.assertEqual(code, 1)
        self.assertIn("fewer than two operators", s["error"])

    def test_split_batch_host_is_not_caught_limit(self):
        """LIMIT, pinned as today's truth: a host that answers the canary items from a back end that holds the state
        and the rest of the same request from one that does not is NOT caught (one back end per request assumed)."""
        good = x3.chain_node(s12b.chain())

        def split(p):
            kind, out = good(p)
            d = defaults(p)[1]
            return kind, [g if x["params"][:1] == [rpc.DEPOSIT] or x["method"] == "eth_getBlockByNumber" else b
                          for x, g, b in zip(p, out, d)]
        self.serve_all(split)
        with s12b.Env() as env:
            code, s, _ = self.scan(env)
        self.assertEqual(s["dropped_hosts"], {})                    # not caught
        self.assertIsNone(s["stopped"])

    def test_replay_with_record_checks_the_header_hash(self):
        """L-4: the header comes from the fixtures, a later read is live: the hash two operators give must be it."""
        self.serve_all(x3.chain_node(s12b.chain()))                 # the hosts' hash is s12b.BLOCK_HASH
        with s12b.Env() as env:
            s12b.write_fx(env.path("fx"), [s12b.line("eth_getBlockByNumber", [hex(s12b.BLOCK), False],
                                                     {"hash": "0x" + "cd" * 32, "number": hex(s12b.BLOCK),
                                                      "timestamp": hex(s12b.BLOCK_TS)})])
            code, s, _ = self.scan(env, "--replay", env.path("fx"), "--record", env.path("fx2"))
        self.assertEqual(code, 1)
        self.assertIn("hash is not the one two operators gave", s["stopped"])
        self.assertEqual(self.scanned(s), [])

    def test_operators(self):
        with s12b.Env() as env:
            for bad in ("nowhere.example", "llamarpc.com", "publicnode.com,nowhere.example",
                        "publicnode.com,blastapi.io"):            # the last leaves polygon with no host
                with self.subTest(bad=bad), self.assertRaises(SystemExit) as cm, \
                        contextlib.redirect_stderr(io.StringIO()):
                    env.run("run", "--operators", bad)
                self.assertEqual(cm.exception.code, 2)
            for extra in (("--values",), ("--logs", "blockscout")):     # review L-A: hosts outside the set
                with self.subTest(extra=extra), self.assertRaises(SystemExit) as cm, \
                        contextlib.redirect_stderr(io.StringIO()):
                    env.run("run", "--operators", "blastapi.io,publicnode.com,drpc.org", *extra)
                self.assertEqual(cm.exception.code, 2)
            self.assertEqual(self.sends(), collections.Counter())    # nothing sent
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                env.run("run", "--operators", "blastapi.io,publicnode.com,drpc.org", chain_=s12b.chain())
        try:
            self.assertEqual([rpc.operator(u) for u in Rpc().endpoints], ["blastapi.io", "publicnode.com", "drpc.org"])
            self.assertEqual([rpc.operator(u) for u in Rpc(endpoints=rpc.CHAINS["bnb"][2]).endpoints],
                             ["blastapi.io", "publicnode.com"])
            self.assertEqual(Rpc(endpoints=rpc.EVIDENCE["polygon"][1]).endpoints, ["https://matic.drpc.org"])
        finally:
            rpc.OPERATORS = None
        self.assertEqual(Rpc().endpoints, rpc.ENDPOINTS)


class C3BlockHash(Case):
    def test_two_operators_disagree_on_the_hash(self):
        x3.SERVE["main-a.example"] = x3.chain_node(s12b.chain())
        other = s12b.chain()
        x3.SERVE["main-b.example"] = lambda p: ("json", [
            dict(x, result=dict(x["result"], hash="0x" + "cd" * 32)) if isinstance(x.get("result"), dict) else x
            for x in x3.chain_node(other)(p)[1]])
        with s12b.Env() as env:
            code, s, _ = self.scan(env, urls=(A, B))
        self.assertEqual(code, 1)
        self.assertIn("different block hashes", s["error"])
        self.assertEqual(self.scanned(s), [])

    def test_one_operator_is_not_two(self):
        x3.SERVE["a.op.example"] = x3.SERVE["b.op.example"] = x3.chain_node(s12b.chain())
        with s12b.Env() as env:
            code, s, _ = self.scan(env, urls=("https://a.op.example", "https://b.op.example"))
        self.assertEqual(code, 1)
        self.assertIn("fewer than two operators", s["error"])


class C4Probe(unittest.TestCase):
    def test_old_state_per_endpoint_and_exit(self):
        import probe
        import test_probe as tp
        old = hex(0x1700000 - 2000)
        D = "0x00000000219ab540356cBB839Cbe05303d7705Fa"
        no_code = {("eth_getCode", json.dumps([D, old])): {"result": "0x"}}
        newer = {("eth_getBalance", json.dumps([D, old])): {"result": "0x2"}}       # answers the newest block instead
        urls = ["https://a.one.test", "https://b.two.test", "https://c.three.test", "https://d.four.test"]
        nodes = {"one": tp.node(), "two": tp.node(), "three": tp.node(no_code), "four": tp.node(newer)}
        lines = []
        s = probe.run({"eip155:1": urls}, tp.filled(), out=lines.append,
                      transport=lambda u, p, t: nodes[u.split(".")[1]](u, p, t))
        self.assertIn("a.one.test  eip155:1  old state: served", lines)
        self.assertIn("b.two.test  eip155:1  old state: served", lines)
        self.assertIn("c.three.test  eip155:1  old state: NOT served", lines)
        self.assertIn("d.four.test  eip155:1  old state: NOT served", lines)     # ignores the block tag
        self.assertEqual(s["eip155:1"]["old_state_operators"], 2)

    def test_one_absolute_block_for_every_endpoint(self):
        import probe
        import test_probe as tp
        sent = []

        def t(u, p, timeout):
            sent.append(p)
            return tp.node({"eth_blockNumber": {"result": "0x1700000" if "a." in u else "0x1800000"}})(u, p, timeout)
        probe.run({"eip155:1": ["https://a.one.test", "https://b.two.test"]}, tp.filled(), transport=t,
                  out=lambda x: None)
        blocks = {x["params"][-1] for p in sent for x in p if x["method"] == "eth_getBalance"}
        self.assertEqual(blocks, {hex(0x1700000 - 2000)})

    def test_relays_do_not_make_two_operators(self):
        import probe
        import test_probe as tp
        s = probe.run({"eip155:1": ["https://a.one.test", "https://eth.llamarpc.com"]}, tp.filled(),
                      transport=lambda u, p, t: tp.node()(u, p, t), out=lambda x: None)
        self.assertEqual(s["eip155:1"]["old_state_operators"], 0)     # a relay agrees with nobody that counts


if __name__ == "__main__":
    unittest.main()
