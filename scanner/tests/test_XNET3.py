# SPDX-License-Identifier: Apache-2.0
"""Request ceilings and rate limits (package X-NET-3; net.py, rpc.py, scan.py, probe.py). Fake https handlers that open
no socket (net.EXTRA_HANDLERS, `no_socket = True`), made-up hosts under .example, run under tools/nonet. Every test gets
fresh ceilings, counts, stop and limited set, so the sticky process state never leaks between tests."""
import contextlib
import email.message
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import collections  # noqa: E402

import net  # noqa: E402
import probe  # noqa: E402
import scan  # noqa: E402
from rpc import Rpc, RpcError  # noqa: E402
import test_S12b as s12b  # noqa: E402

SERVE = {}     # host -> fn(payload or None for a GET) -> ("json", body) | ("http", code)


def ok(payload):
    """A plain node: every read answers (eth_call "0x01", a block header for eth_getBlockByNumber)."""
    if payload is None:
        return "json", {"ok": True}
    return "json", [{"jsonrpc": "2.0", "id": p["id"], "result": {"number": "0x1", "hash": "0x" + "ab" * 32,
                                                                   "timestamp": "0x1"}
                     if p["method"] == "eth_getBlockByNumber" else "0x01"} for p in payload]


class Fake(urllib.request.HTTPSHandler):
    no_socket = True

    def https_open(self, req):
        payload = json.loads(req.data) if req.data else None
        kind, body = SERVE.get(req.host, ok)(payload)
        if kind == "http":
            raise urllib.error.HTTPError(req.full_url, body, "Too Many Requests", email.message.Message(), None)
        out = urllib.response.addinfourl(io.BytesIO(json.dumps(body).encode()), email.message.Message(),
                                         req.full_url, 200)
        out.msg = "OK"
        return out


def item_error(code=None, message="no"):
    def f(payload):
        err = {"message": message} if code is None else {"code": code, "message": message}
        return "json", [{"jsonrpc": "2.0", "id": p["id"], "error": err} for p in payload]
    return f


def whole_error(code=None, message="no"):
    return lambda payload: ("json", {"jsonrpc": "2.0", "id": None,
                                     "error": {"message": message} if code is None else {"code": code,
                                                                                        "message": message}})


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir, self.log = d.name, os.path.join(d.name, "requests.log")
        for name, v in (("EXTRA_HANDLERS", [Fake]), ("LOG", self.log), ("_live", True),
                        ("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()),
                        ("MAX_TOTAL", net.MAX_TOTAL), ("MAX_PER_HOST", net.MAX_PER_HOST)):
            p = mock.patch.object(net, name, v)
            p.start()
            self.addCleanup(p.stop)
        SERVE.clear()
        self.addCleanup(SERVE.clear)

    def lines(self, kind):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [ln.split() for ln in f if ln.split()[1:2] == [kind] or ln.split()[2:3] == [kind]]

    def sends(self):
        return collections.Counter(ln[3].lower() for ln in self.lines("send"))

    def assert_within_ceilings(self):
        s = self.sends()
        self.assertLessEqual(sum(s.values()), net.MAX_TOTAL)
        for h, n in s.items():
            self.assertLessEqual(n, net.MAX_PER_HOST, h)
        self.assertEqual(net.counts()["http_requests"], dict(s))      # R4: the counts are the send lines
        self.assertEqual(net.counts()["http_total"], sum(s.values()))


class Ceilings(Base):
    def test_defaults(self):
        self.assertEqual((net.MAX_TOTAL, net.MAX_PER_HOST), (200, 100))

    def test_no_ceiling_or_limit_while_live_reads_are_off(self):
        """Only a test's no-socket fake is reachable then; its counts must not add up across a module's tests."""
        net._live = False
        net.set_ceilings(1, 1)
        SERVE["slow.example"] = lambda p: ("http", 429)
        for _ in range(3):
            net.fetch("https://one.example/x")
        with self.assertRaises(net.NetError):
            net.fetch("https://slow.example/x")
        self.assertIsNone(net.stopped())
        self.assertFalse(net.is_limited("slow.example"))

    def test_invariant_on_every_path(self):
        """Batch, single send, GET, rotation and retries, until the stop: the send lines never pass a ceiling."""
        net.set_ceilings(9, 4)
        SERVE["down.example"] = lambda p: ("http", 500)                                 # rotation away from it
        SERVE["half.example"] = lambda p: ("json", [{"jsonrpc": "2.0", "id": p[0]["id"], "result": "0x01"}])  # retries
        r = Rpc(endpoints=["https://down.example", "https://half.example", "https://ok.example"], pause=0)
        stopped = False
        for n in range(40):
            try:
                if n % 3 == 0:
                    r.send([("eth_getCode", ["0x%040x" % i, "latest"]) for i in range(3)])         # batch
                elif n % 3 == 1:
                    r.send([("eth_chainId", [])])                                                  # single
                else:
                    net.fetch("https://get-%d.example/api?q=%d" % (n % 2, n))                     # GET
            except (RpcError, net.NetError):
                pass                                                                               # whatever is caught
            self.assert_within_ceilings()
            stopped = stopped or net.stopped() is not None
        self.assertTrue(stopped)
        self.assertEqual(len(self.lines("stop")), 1)
        self.assertIn("request ceiling reached", net.stopped())

    def test_per_host_ceiling(self):
        net.set_ceilings(50, 2)
        for _ in range(2):
            net.fetch("https://one.example/x")
        with self.assertRaises(net.Stopped):
            net.fetch("https://ONE.example/x")                       # the count is per lower-case host
        self.assertEqual(self.sends(), {"one.example": 2})
        self.assertEqual(len(self.lines("stop")), 1)

    def test_stop_is_sticky_whatever_the_caller_catches(self):
        net.set_ceilings(1, 1)
        net.fetch("https://one.example/x")
        for h in ("one.example", "two.example", "three.example"):
            try:
                net.fetch("https://%s/x" % h)
            except Exception:
                pass                                                 # swallowed: still stopped
        with self.assertRaisesRegex(RpcError, "run stopped"):          # a failed read, nothing sent
            Rpc(endpoints=["https://four.example"], pause=0).send([("eth_chainId", [])])
        self.assertEqual(self.sends(), {"one.example": 1})
        self.assertEqual(len(self.lines("stop")), 1)

    def test_threads_never_pass_the_ceiling(self):
        net.set_ceilings(5, 5)

        def go():
            for _ in range(5):
                try:
                    net.fetch("https://one.example/x")
                except net.NetError:
                    pass
        ts = [threading.Thread(target=go) for _ in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(self.sends(), {"one.example": 5})
        self.assertEqual(len(self.lines("stop")), 1)


class RateLimits(Base):
    CASES = {"http 429": lambda p: ("http", 429),
             "reply code -32005": whole_error(-32005), "reply code 429": whole_error(429),
             "reply message": whole_error(message="Too Many Requests, slow down"),
             "item code -32005": item_error(-32005), "item code 429": item_error(429),
             "item message": item_error(-32000, "daily RATE LIMIT exceeded")}

    def test_each_kind_limits_the_host_and_moves_the_items_on(self):
        for name, serve in self.CASES.items():
            with self.subTest(name):
                self.setUp()
                SERVE["slow.example"] = serve
                r = Rpc(endpoints=["https://slow.example", "https://ok.example"], pause=0)
                self.assertEqual(r.send([("eth_getCode", ["0x" + "1" * 40, "latest"])]), ["0x01"])
                self.assertEqual(r.send([("eth_chainId", [])]), ["0x01"])      # never asked again
                again = Rpc(endpoints=["https://slow.example", "https://ok.example"], pause=0)
                again.send([("eth_chainId", [])])                               # sticky for the process
                self.assertEqual(self.sends(), {"slow.example": 1, "ok.example": 3})
                limited = self.lines("limited")
                self.assertEqual([ln[2] for ln in limited], ["slow.example"])
                self.assertEqual(net.counts()["limited_hosts"], ["slow.example"])
                self.assertIsNone(net.stopped())

    def test_one_limited_item_keeps_the_others_answers(self):
        SERVE["slow.example"] = lambda p: ("json", [{"jsonrpc": "2.0", "id": p[0]["id"], "result": "0x02"}] + [
            {"jsonrpc": "2.0", "id": x["id"], "error": {"code": 429, "message": "x"}} for x in p[1:]])
        r = Rpc(endpoints=["https://slow.example", "https://ok.example"], pause=0)
        got = r.send([("eth_getCode", ["0x%040x" % i, "latest"]) for i in range(3)])
        self.assertEqual(got, ["0x02", "0x01", "0x01"])
        self.assertEqual(self.sends(), {"slow.example": 1, "ok.example": 1})

    def test_round_3_detection(self):
        """L-1, L-2, T-3: wider wording, codes as numeric strings, text in `data`, HTTP 503; a revert never."""
        from rpc import _rate_limited
        for x in ({"code": "429"}, {"code": " -32005 "}, {"code": -32000, "message": "daily limit exceeded"},
                  {"code": -32000, "message": "Quota used up"}, {"code": -32000, "message": "request throttled"},
                  {"code": -32000, "message": "x", "data": "rate limit"},
                  urllib.error.HTTPError("https://a.example", 503, "busy", email.message.Message(), None)):
            self.assertTrue(_rate_limited(x), x)
        for x in ({"code": 3, "message": "execution reverted: rate limit exceeded", "data": "0x08c379a0"},
                  {"code": 429.0}, {"code": True}, {"code": "4 29"}, {"code": -32000, "message": "header not found"},
                  {"code": -32000, "message": "x", "data": {"rate limit": 1}}):
            self.assertIsNone(_rate_limited(x), x)

    def test_trailing_dot_is_the_same_host(self):                    # T-1
        net.set_ceilings(10, 2)
        net.fetch("https://a.example/x")
        net.fetch("https://A.example./x")
        with self.assertRaises(net.Stopped):
            net.fetch("https://a.example/x")
        self.assertEqual(net.counts()["http_requests"], {"a.example": 2})
        net.mark_limited("b.example.", "test")
        self.assertTrue(net.is_limited("B.EXAMPLE"))

    def test_not_a_limit(self):
        SERVE["odd.example"] = item_error(-32000, "header not found")
        r = Rpc(endpoints=["https://odd.example", "https://ok.example"], pause=0)
        self.assertEqual(r.send([("eth_chainId", [])]), ["0x01"])
        self.assertEqual(self.lines("limited"), [])

    def test_main_chain_with_no_host_left_stops_the_run(self):
        SERVE["a.example"] = SERVE["b.example"] = lambda p: ("http", 429)
        r = Rpc(endpoints=["https://a.example", "https://b.example"], pause=0, main=True)
        with self.assertRaises(RpcError) as cm:                     # a failed read, never "no code" or None
            r.send([("eth_getCode", ["0x" + "1" * 40, "latest"])])
        self.assertIn("run stopped", str(cm.exception))
        self.assertTrue(net.stopped().startswith("rate-limited"))
        self.assertEqual(len(self.lines("stop")), 1)
        with self.assertRaises(net.Stopped):
            net.fetch("https://c.example/x")
        self.assertEqual(self.sends(), {"a.example": 1, "b.example": 1})

    def test_other_chain_with_no_host_left_fails_its_read_only(self):
        SERVE["a.example"] = lambda p: ("http", 429)
        with self.assertRaises(RpcError):
            Rpc(endpoints=["https://a.example"], pause=0).send([("eth_chainId", [])])
        self.assertIsNone(net.stopped())
        self.assertEqual(Rpc(endpoints=["https://ok.example"], pause=0).send([("eth_chainId", [])]), ["0x01"])


DEPOSIT_READS = {"eth_getCode": s12b.CONTRACT, "eth_getBalance": "0x1", "eth_getStorageAt": "0x" + "00" * 31 + "01"}


def chain_node(fake):
    """A JSON-RPC host that answers as test_S12b's FakeChain does, read by read. X-CANARY round 2: it also holds the
    deposit contract the canary reads (code, balance, deposit_count)."""
    def f(payload):
        out = []
        for p in payload:
            if p["params"][:1] == ["0x00000000219ab540356cbb839cbe05303d7705fa"] and p["method"] in DEPOSIT_READS:
                out.append({"jsonrpc": "2.0", "id": p["id"], "result": DEPOSIT_READS[p["method"]]})
                continue
            try:
                out.append({"jsonrpc": "2.0", "id": p["id"], "result": fake.send([(p["method"], p["params"])])[0]})
            except RpcError:
                out.append({"jsonrpc": "2.0", "id": p["id"], "error": {"code": -32000, "message": "missing"}})
        return "json", out
    return f


class Scan(Base):
    def scan(self, env, *extra):
        r = Rpc(endpoints=["https://main-a.example", "https://main-b.example"], pause=0, main=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = env.run("run", *extra, chain_=r)
        with open(env.path("run", "summary.json")) as f:
            return code, json.load(f)

    def assert_counts(self, summary):
        self.assertEqual(summary["http_requests"], dict(self.sends()))
        self.assertEqual(summary["http_total"], sum(self.sends().values()))
        self.assertEqual(summary["ceilings"], {"total": net.MAX_TOTAL, "per_host": net.MAX_PER_HOST})

    def test_whole_run_within_the_ceilings(self):
        SERVE["main-a.example"] = SERVE["main-b.example"] = chain_node(s12b.chain())   # X-CANARY C2: two operators
        with s12b.Env() as env:
            code, summary = self.scan(env)
        self.assertEqual(code, 0)
        self.assertEqual([r["state"] for r in summary["rows"]], ["scanned", "scanned"])
        self.assertIsNone(summary["stopped"])
        self.assertEqual(summary["limited_hosts"], [])
        self.assert_counts(summary)

    def test_ceiling_hit_in_discovery(self):
        SERVE["main-a.example"] = SERVE["main-b.example"] = chain_node(s12b.chain())
        net.set_ceilings(4, 3)
        with s12b.Env() as env:
            code, summary = self.scan(env)
            self.assertEqual(os.listdir(env.path("records")), [])
        self.assertEqual(code, 1)
        self.assertNotIn("scanned", [r["state"] for r in summary["rows"]])
        self.assertIn("run stopped", summary["error"])
        self.assertIn("request ceiling reached", summary["stopped"])
        self.assert_counts(summary)
        self.assertEqual(len(self.lines("stop")), 1)

    def test_ceiling_hit_at_the_block_header(self):
        SERVE["main-a.example"] = chain_node(s12b.chain())
        net.set_ceilings(1, 1)
        with s12b.Env() as env:
            code, summary = self.scan(env)
        self.assertEqual(code, 1)                                       # not 3: the block was not refused
        self.assertTrue(summary["error"].startswith("run stopped"))
        self.assert_counts(summary)

    def test_main_chain_rate_limited(self):
        SERVE["main-a.example"] = lambda p: ("http", 429)
        SERVE["main-b.example"] = item_error(-32005, "x")
        with s12b.Env() as env:
            code, summary = self.scan(env)
        self.assertEqual(code, 1)
        self.assertNotIn("scanned", [r["state"] for r in summary["rows"]])
        self.assertTrue(summary["stopped"].startswith("rate-limited"))
        self.assertEqual(summary["limited_hosts"], ["main-a.example", "main-b.example"])
        self.assert_counts(summary)


class Replay(Base):
    """Round 2: a recording carries the stop; its replay ends the same way. A limited host (no stop) replays clean."""

    def fresh(self):
        for name, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set())):
            setattr(net, name, v)                 # a new process; Base's patches restore the originals
        open(self.log, "w").close()

    def run_pair(self, env, before):
        code1, s1 = Scan.scan(self, env, "--record", env.path("A"))
        res1 = self.results(env, "run", s1)
        self.fresh()
        shutil.rmtree(env.path("records"))
        os.mkdir(env.path("records"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code2 = env.run("run2", "--replay", env.path("A"), others={})
        with open(env.path("run2", "summary.json")) as f:
            s2 = json.load(f)
        self.assertEqual(self.sends(), collections.Counter(before))       # the replay sent nothing
        self.assertEqual(code2, code1)
        self.assertEqual(self.scanned(s2), self.scanned(s1))
        self.assertEqual(self.results(env, "run2", s2), res1)
        return s1, s2

    def scanned(self, summary):
        return [r["row_id"] for r in summary["rows"] if r["state"] == "scanned"]

    def results(self, env, out, summary):
        got = {}
        for rid in self.scanned(summary):
            with open(env.path(out, "results", rid + ".json")) as f:
                got[rid] = dict(json.load(f), scan_run=None)
        return got

    def test_stopped_run_replays_to_the_same_stop(self):
        SERVE["main-a.example"] = SERVE["main-b.example"] = chain_node(s12b.chain())
        net.set_ceilings(4, 3)
        with s12b.Env() as env:
            before = dict(self.sends())
            s1, s2 = self.run_pair(env, {})
            with open(env.path("A", "calls.jsonl")) as f:
                lines = [json.loads(x) for x in f]
        self.assertEqual(lines[-1], {"stop": s1["stopped"]})
        self.assertNotIn("error", [x.get("outcome") for x in lines])    # refused reads are not host failures
        self.assertEqual(s2["stopped"], "replayed: " + s1["stopped"])
        self.assertIn("run stopped", s2["error"])

    def test_limited_host_run_replays_clean(self):
        good, first = chain_node(s12b.chain()), []
        # X-CANARY C2: main-a answers the canary setup (two operators), then is limited
        SERVE["main-a.example"] = lambda p: good(p) if not first.append(1) and len(first) == 1 else ("http", 429)
        SERVE["main-b.example"] = good
        with s12b.Env() as env:
            s1, s2 = self.run_pair(env, {})
            with open(env.path("A", "calls.jsonl")) as f:
                self.assertNotIn('"stop"', f.read())
        self.assertEqual(s1["limited_hosts"], ["main-a.example"])
        self.assertEqual(self.scanned(s1), ["r1", "r2"])
        self.assertIsNone(s2["stopped"])

    def discovery_requests(self):
        """How many requests a whole run's discovery sends (one measuring run in its own folder)."""
        SERVE["main-a.example"] = SERVE["main-b.example"] = chain_node(s12b.chain())
        with s12b.Env() as env:
            _, summary = Scan.scan(self, env)
        self.fresh()
        return summary["http_total"]

    def test_stop_in_values_is_recorded_and_replayed(self):          # M-1, --values
        n = self.discovery_requests()
        net.set_ceilings(n, 100)                                     # the first value read stops the run
        with s12b.Env() as env:
            code1, s1 = Scan.scan(self, env, "--record", env.path("A"), "--values")
            with open(env.path("A", "calls.jsonl")) as f:
                last = json.loads(f.read().splitlines()[-1])
            self.fresh()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code2 = env.run("run2", "--replay", env.path("A"), others={})
            with open(env.path("run2", "summary.json")) as f:
                s2 = json.load(f)
        self.assertEqual((code1, code2), (1, 1))
        self.assertEqual(last, {"stop": s1["stopped"]})
        self.assertEqual(self.scanned(s1), [])
        self.assertEqual(self.scanned(s2), [])
        self.assertEqual(s2["stopped"], "replayed: " + s1["stopped"])

    def test_stop_in_bundles_is_recorded_and_replayed(self):         # M-1, --bundles
        n = self.discovery_requests()
        net.set_ceilings(n, 100)
        fake = mock.Mock()
        fake.build_row_bundle = lambda out, rid, live_state, out_path: live_state.send([("eth_chainId", [])])
        with s12b.Env() as env, mock.patch.object(scan, "_bundles_module", lambda: fake):
            code1, s1 = Scan.scan(self, env, "--record", env.path("A"), "--bundles")
            with open(env.path("A", "calls.jsonl")) as f:
                last = json.loads(f.read().splitlines()[-1])
            self.fresh()
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code2 = env.run("run2", "--replay", env.path("A"), others={})
            with open(env.path("run2", "summary.json")) as f:
                s2 = json.load(f)
        self.assertEqual((code1, code2), (1, 1))
        self.assertEqual(self.scanned(s1), ["r1", "r2"])                # the live run keeps its rows
        self.assertTrue(all(v.startswith("not built") for v in s1["bundles"].values()))
        self.assertEqual(last, {"stop": s1["stopped"]})
        self.assertEqual(self.scanned(s2), [])                          # the replay: fewer rows, never more
        self.assertEqual(s2["stopped"], "replayed: " + s1["stopped"])

    def test_a_stop_line_not_last_or_twice_is_refused(self):         # T-4
        for name, body in (("not last", ['{"stop":"x"}', '{"stop":"y"}']),
                           ("then a read", ['{"stop":"x"}', json.dumps({"chain": "eip155:1", "block": 1,
                            "method": "eth_chainId", "params": [], "result": "0x1", "outcome": "value"})])):
            with self.subTest(name):
                d = tempfile.mkdtemp(dir=self.dir)
                with open(os.path.join(d, "calls.jsonl"), "w") as f:
                    f.write("\n".join(body) + "\n")
                with self.assertRaisesRegex(ValueError, "after the stop line"):
                    scan.load_fixtures([d])

    def test_old_reader_refuses_a_stop_line(self):
        self.assertFalse(scan._check_line({"stop": "x"}))


class ProbeLimits(Base):
    """M-2, L-4: a rate-limit answer is its own class, the host is not asked again, and the exit is non-zero."""

    def files(self, calls):
        e, c = os.path.join(self.dir, "e.json"), os.path.join(self.dir, "c.json")
        with open(e, "w") as f:
            json.dump({"eip155:1": ["https://one.example"]}, f)
        with open(c, "w") as f:
            json.dump({"eip155:1": calls}, f)
        return ["--endpoints", e, "--calls", c]

    def main(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = probe.main(argv)
        return code, out.getvalue()

    FUTURE = {"name": "future-block", "method": "eth_call",
              "params": [{"to": "0x" + "00" * 20, "data": "0x"}, "0xffffffffff"], "expect": {"class": "error"}}
    ID = {"name": "id", "method": "eth_chainId", "params": [], "expect": {"class": "value"}}

    def test_a_limit_never_passes_the_future_block_row(self):
        SERVE["one.example"] = item_error(-32005, "slow down")
        code, out = self.main(self.files([self.FUTURE, self.ID, self.ID]))
        self.assertEqual(code, 1)
        self.assertIn("expected error  got limited", out)
        self.assertIn("NOT usable", out)
        self.assertEqual(self.sends(), {"one.example": 1})              # never asked again
        self.assertTrue(net.is_limited("one.example"))

    def test_whole_reply_and_http_limits(self):
        for name, serve in (("reply", whole_error(429, "x")), ("http 429", lambda p: ("http", 429)),
                            ("http 503", lambda p: ("http", 503))):
            with self.subTest(name):
                self.setUp()
                SERVE["one.example"] = serve
                code, out = self.main(self.files([self.ID, self.ID]))
                self.assertEqual(code, 1)
                self.assertEqual(self.sends(), {"one.example": 1})
                self.assertIn("got limited", out)

    def test_exit_after_a_stop_and_clean_exit(self):
        code, _ = self.main(self.files([self.ID]))
        self.assertEqual(code, 0)
        net.set_ceilings(1, 1)
        self.fresh_counts()
        code, _ = self.main(self.files([self.ID, self.ID]))
        self.assertEqual(code, 1)
        self.assertTrue(net.stopped())

    def fresh_counts(self):
        net._sent.clear()


class Flags(Base):
    def setUp(self):
        super().setUp()
        net._live = False                 # restored by Base's patch

    def refused(self, fn):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            fn()
        self.assertEqual(cm.exception.code, 2)                          # argparse's refusal, as every other one
        self.assertFalse(net.is_live())

    def test_live_needs_both_ceilings(self):
        live = ["--live", self.log]
        for extra in ([], ["--max-requests", "5"], ["--max-per-host", "5"], ["--max-requests", "0", "--max-per-host",
                                                                              "5"], ["--max-requests", "x"]):
            with self.subTest(extra):
                self.refused(lambda: scan.main(["rows.json"] + live + extra))
                self.refused(lambda: probe.main(["--endpoints", "e", "--calls", "c"] + live + extra))

    def test_ceilings_are_set(self):
        import argparse
        net.apply_ceilings(argparse.Namespace(live=None, max_requests=7, max_per_host=3), argparse.ArgumentParser())
        self.assertEqual((net.MAX_TOTAL, net.MAX_PER_HOST), (7, 3))


class Probe(Base):
    def test_probe_reports_the_counts(self):
        with open(os.path.join(self.dir, "endpoints.json"), "w") as f:
            json.dump({"eip155:1": ["https://one.example", "https://two.example"]}, f)
        with open(os.path.join(self.dir, "calls.json"), "w") as f:
            json.dump({"eip155:1": [{"name": "chain id", "method": "eth_chainId", "params": [],
                                     "expect": {"class": "value", "value": "0x01"}}]}, f)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            probe.main(["--endpoints", os.path.join(self.dir, "endpoints.json"),
                        "--calls", os.path.join(self.dir, "calls.json")])
        line = [ln for ln in out.getvalue().splitlines() if ln.startswith("http requests: ")][-1]
        got = json.loads(line[len("http requests: "):])
        self.assertEqual(got["http_requests"], dict(self.sends()))
        self.assertEqual(got["http_total"], sum(self.sends().values()))
        self.assertEqual(set(got["http_requests"]), {"one.example", "two.example"})


class Round4(Base):
    """X-NET-3 round 4: L-2 (a revert-shaped error is never a limit), N-1 (an Etherscan-style string `result`),
    N-3 (rerun's --live help)."""
    CALL = ("eth_call", [{"to": "0x" + "11" * 20, "data": "0x"}, "latest"])

    def test_l2_malformed_revert_is_a_failed_read_and_the_host_stays(self):
        from rpc import _rate_limited
        for err in ({"code": -32000, "message": "execution reverted: limit exceeded"},
                    {"message": "  Execution Reverted: quota"}, {"code": -32000, "message": "revert: throttled"},
                    {"code": 3, "message": "rate limit"}, {"code": "3", "message": "x", "data": "rate limit"}):
            self.assertIsNone(_rate_limited(err), err)
        SERVE["node.example"] = item_error(-32000, "execution reverted: limit exceeded")      # no data
        with self.assertRaises(RpcError):
            Rpc(endpoints=["https://node.example"], pause=0).send([self.CALL])
        self.assertFalse(net.is_limited("node.example"))
        self.assertEqual(self.lines("limited"), [])

    def test_l2b_whole_word_revert_prefix_only(self):                 # round 4b
        from rpc import _rate_limited
        self.assertTrue(_rate_limited({"code": -32000, "message": "reverting to backup node: rate limit exceeded"}))
        for m in ("revert: limit exceeded", "Reverted limit exceeded", "  EXECUTION REVERTED: quota"):
            self.assertIsNone(_rate_limited({"code": -32000, "message": m}), m)
        SERVE["slow.example"] = item_error(-32000, "reverting to backup node: rate limit exceeded")
        Rpc(endpoints=["https://slow.example", "https://ok.example"], pause=0).send([self.CALL])
        self.assertTrue(net.is_limited("slow.example"))

    def test_l2_same_text_with_a_limit_code_drops_the_host(self):
        SERVE["slow.example"] = item_error(-32005, "limit exceeded")
        Rpc(endpoints=["https://slow.example", "https://ok.example"], pause=0).send([self.CALL])
        self.assertTrue(net.is_limited("slow.example"))

    def test_l2_http_429_drops_the_host_whatever_the_body(self):
        from rpc import _rate_limited
        e = urllib.error.HTTPError("https://a.example", 429, "execution reverted", email.message.Message(), None)
        self.assertTrue(_rate_limited(e))
        SERVE["slow.example"] = lambda p: ("http", 429)
        Rpc(endpoints=["https://slow.example", "https://ok.example"], pause=0).send([self.CALL])
        self.assertTrue(net.is_limited("slow.example"))

    def blockscout(self, body):
        import logsource
        SERVE["logs.example"] = lambda p: ("json", body)
        with mock.patch.object(logsource, "BLOCKSCOUT", "https://logs.example/api"):
            src = logsource.LogSource("blockscout")
            src.pause = 0
            return src.get("0x" + "3" * 40, [], 1, 2)

    def test_n1_etherscan_style_string_result_limits_the_host(self):
        import logsource
        with self.assertRaises(logsource.LogError):
            self.blockscout({"status": "0", "message": "NOTOK", "result": "Max rate limit reached"})
        self.assertTrue(net.is_limited("logs.example"))

    def test_n1_a_list_result_is_never_pattern_matched(self):
        import logsource
        log = {"address": "0x" + "3" * 40, "topics": [], "data": "0x6c696d6974 rate limit", "blockNumber": "0x1",
               "transactionHash": "0x" + "ab" * 32, "logIndex": "0x0"}
        self.blockscout({"status": "1", "message": "OK", "result": [log]})
        with self.assertRaises(logsource.LogError):
            self.blockscout({"status": "0", "message": "NOTOK", "result": [log]})
        with self.assertRaises(logsource.LogError):
            self.blockscout({"status": "0", "message": "NOTOK", "result": {"note": "rate limit"}})
        self.assertFalse(net.is_limited("logs.example"))

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "index", "rerun.py")), "needs index/rerun.py")
    def test_n3_rerun_live_help_says_rerun_cannot_read_other_hosts(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("pqs_index_rerun", os.path.join(ROOT, "index", "rerun.py"))
        rerun = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rerun)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            rerun.main(["--help"])
        self.assertIn("rerun cannot read other hosts", " ".join(out.getvalue().split()))


if __name__ == "__main__":
    unittest.main()
