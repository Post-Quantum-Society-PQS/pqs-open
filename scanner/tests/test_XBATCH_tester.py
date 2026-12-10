# SPDX-License-Identifier: Apache-2.0
"""The run canary and the prefetch, attacked (X-CANARY round 2 and X-BATCH; independent tester). Made-up hosts under
.example only (test_XNET3's no-socket handler), run under tools/nonet. A test named *_FAULT is a fault found, left
failing on purpose."""
import collections
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classify  # noqa: E402
import discover  # noqa: E402
import net  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
import test_XNET3 as x3  # noqa: E402
from rpc import Rpc, RpcError  # noqa: E402

A, B, C = "https://main-a.example", "https://main-b.example", "https://main-c.example"
TAG = hex(s12b.BLOCK)
CANARY = [("eth_getCode", [rpc.DEPOSIT, TAG]), ("eth_getBalance", [rpc.DEPOSIT, TAG]),
          ("eth_getStorageAt", [rpc.DEPOSIT, "0x20", TAG])]
X = "0x" + "77" * 20
SLOT = ("eth_getStorageAt", [X, "0x0", TAG])
GOOD = "0x" + "%064x" % 7


def is_canary(x):
    return x["params"][:1] == [rpc.DEPOSIT]


def host(slot=GOOD, canary=None, drop_ids=(), extra=(), seen=None):
    """A main host. `canary`: {method: answer} in place of the reference (an answer of KeyError leaves the item out);
    `drop_ids`: ids of ours left out; `extra`: more items appended to the reply."""
    def f(payload):
        if seen is not None:
            seen.append(payload)
        out = []
        for x in payload:
            m = x["method"]
            if is_canary(x):
                v = (canary or {}).get(m, x3.DEPOSIT_READS[m])
                if v is KeyError:
                    continue
                out.append(dict({"jsonrpc": "2.0", "id": x["id"]}, **(v if isinstance(v, dict) and "error" in v
                                                                       else {"result": v})))
            elif x["id"] in drop_ids:
                continue
            elif m == "eth_getBlockByNumber":
                out.append({"jsonrpc": "2.0", "id": x["id"], "result": {"hash": s12b.BLOCK_HASH, "number": TAG,
                                                                       "timestamp": hex(s12b.BLOCK_TS)}})
            else:
                out.append({"jsonrpc": "2.0", "id": x["id"], "result": slot})
        return "json", out + [dict(e) for e in extra]
    return f


class Base(x3.Base):
    def setUp(self):
        super().setUp()
        for name, v in (("_dropped", {}),):
            p = mock.patch.object(net, name, v)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(rpc, "OPERATORS", None)
        p.start()
        self.addCleanup(p.stop)

    def rpc(self, *urls):
        r = Rpc(endpoints=list(urls or (A, B)), pause=0, main=True)
        r.canary = [(m, p, x3.DEPOSIT_READS[m].lower()) for m, p in CANARY]
        return r


class CanaryCompare(Base):
    """Round 2: present and wrong drops the host, missing rotates; the whole reply is thrown away either way."""

    def test_wrong_canary_drops_and_none_of_that_reply_is_a_value(self):
        for method in ("eth_getCode", "eth_getBalance", "eth_getStorageAt"):
            with self.subTest(method=method):
                net._dropped.clear(), net._limited.clear()
                x3.SERVE["main-a.example"] = host(slot="0x" + "%064x" % 666, canary={method: "0x" + "%064x" % 2})
                x3.SERVE["main-b.example"] = host()
                self.assertEqual(self.rpc()._send([SLOT]), [GOOD])
                self.assertEqual(list(net._dropped), ["main-a.example"])
                self.assertFalse(net.is_limited("main-a.example"))

    def test_canary_not_a_string_or_null_is_wrong(self):
        """Pinned: a null, a number or an object in place of the reference counts as present and wrong (drop).
        Open question: X-NULL calls a null answer no answer; here a null canary drops, it does not rotate."""
        for v in (None, 1, {"x": 1}, ["0x1"]):
            with self.subTest(v=v):
                net._dropped.clear()
                x3.SERVE["main-a.example"] = host(slot="0x" + "%064x" % 666, canary={"eth_getBalance": v})
                x3.SERVE["main-b.example"] = host()
                self.assertEqual(self.rpc()._send([SLOT]), [GOOD])
                self.assertEqual(list(net._dropped), ["main-a.example"])

    def test_missing_or_errored_canary_rotates_no_drop_and_no_value(self):
        for name, canary, limited in (("missing", {"eth_getCode": KeyError}, False),
                                      ("error", {"eth_getCode": {"error": {"code": -32000, "message": "no"}}}, False),
                                      ("rate limit", {"eth_getStorageAt": {"error": {"code": 429,
                                                                                    "message": "Too Many Requests"}}},
                                       True)):
            with self.subTest(name=name):
                net._dropped.clear(), net._limited.clear()
                x3.SERVE["main-a.example"] = host(slot="0x" + "%064x" % 666, canary=canary)
                x3.SERVE["main-b.example"] = host()
                self.assertEqual(self.rpc()._send([SLOT]), [GOOD])
                self.assertEqual(net._dropped, {})
                self.assertEqual(net.is_limited("main-a.example"), limited)

    def test_wrong_beats_a_rate_limit_in_the_same_reply(self):
        x3.SERVE["main-a.example"] = host(canary={"eth_getCode": "0x", "eth_getBalance": {
            "error": {"code": 429, "message": "Too Many Requests"}}})
        x3.SERVE["main-b.example"] = host()
        self.assertEqual(self.rpc()._send([SLOT]), [GOOD])
        self.assertEqual(list(net._dropped), ["main-a.example"])
        self.assertFalse(net.is_limited("main-a.example"))

    def test_canary_id_twice_is_missing(self):
        """The same canary id twice, both right: no answer from that reply, rotate, no drop."""
        seen = []
        x3.SERVE["main-a.example"] = lambda p: ("json", host(slot="0x" + "%064x" % 666)(p)[1] + [
            {"jsonrpc": "2.0", "id": p[0]["id"], "result": x3.DEPOSIT_READS[p[0]["method"]]}])
        x3.SERVE["main-b.example"] = host(seen=seen)
        self.assertEqual(self.rpc()._send([SLOT]), [GOOD])
        self.assertEqual((net._dropped, len(seen)), ({}, 1))

    def test_twice_wrong_the_second_copy_is_not_read(self):
        """A canary id twice, one copy right one wrong: no answer (missing), not a drop. Pinned."""
        x3.SERVE["main-a.example"] = lambda p: ("json", host()(p)[1] + [
            {"jsonrpc": "2.0", "id": p[0]["id"], "result": "0x"}])
        x3.SERVE["main-b.example"] = host()
        self.assertEqual(self.rpc()._send([SLOT]), [GOOD])
        self.assertEqual(net._dropped, {})

    def test_upper_case_canary_and_reference(self):
        x3.SERVE["main-a.example"] = host(canary={"eth_getCode": x3.DEPOSIT_READS["eth_getCode"].upper()
                                                  .replace("0X", "0x")})
        self.assertEqual(self.rpc(A)._send([SLOT]), [GOOD])
        self.assertEqual(net._dropped, {})

    def test_reply_with_a_forged_answer_under_a_canary_id_is_not_ours(self):
        """Canary ids are len(items)+k: an extra item under an id of ours that is out of range is never a value."""
        x3.SERVE["main-a.example"] = host(extra=[{"jsonrpc": "2.0", "id": 5, "result": "0xdead"}])
        self.assertEqual(self.rpc(A)._send([SLOT]), [GOOD])

    def test_a_dropped_host_is_never_asked_again(self):
        x3.SERVE["main-a.example"] = host(canary={"eth_getBalance": "0x0"})
        x3.SERVE["main-b.example"] = host()
        r = self.rpc()
        r._send([SLOT])
        before = self.sends()["main-a.example"]
        for _ in range(4):
            self.assertEqual(r._send([SLOT]), [GOOD])
        self.assertEqual(self.sends()["main-a.example"], before)
        self.assertIn("dropped_hosts", net.counts())

    def test_every_host_out_stops_with_canary_stop_sticky(self):
        for hosts, want in ((("bad", "bad"), rpc.CANARY_STOP), (("bad", "limit"), rpc.CANARY_STOP),
                            (("limit", "limit"), rpc.RATE_LIMITED)):
            with self.subTest(hosts=hosts):
                net._dropped.clear(), net._limited.clear()
                net._stopped = None
                for h, kind in zip(("main-a.example", "main-b.example"), hosts):
                    x3.SERVE[h] = host(canary={"eth_getCode": "0x"}) if kind == "bad" else \
                        (lambda p: ("http", 429))
                r = self.rpc()
                with self.assertRaises(RpcError):
                    r._send([SLOT])
                self.assertEqual(net.stopped(), want)
                n = sum(self.sends().values())
                x3.SERVE["main-a.example"] = x3.SERVE["main-b.example"] = host()
                with self.assertRaises(RpcError):
                    self.rpc()._send([SLOT])
                self.assertEqual(sum(self.sends().values()), n)        # sticky: nothing more goes out


class Cap(Base):
    def test_forty_items_canary_first_unused_ids_answers_in_order(self):
        seen = []
        x3.SERVE["main-a.example"] = lambda p: (seen.append(p), ("json", [
            {"jsonrpc": "2.0", "id": x["id"], "result": x3.DEPOSIT_READS[x["method"]] if is_canary(x)
             else "0x%064x" % int(x["params"][1], 16)} for x in p]))[1]
        r = self.rpc(A)
        items = [("eth_getStorageAt", [X, hex(i), TAG]) for i in range(80)]
        self.assertEqual(r._send(items), ["0x%064x" % i for i in range(80)])
        self.assertEqual([len(p) for p in seen], [40, 40, 9])           # 37 + 3, 37 + 3, 6 + 3
        for p in seen:
            self.assertEqual([(x["method"], x["params"]) for x in p[:3]], CANARY)
            ours = {x["id"] for x in p[3:]}
            self.assertFalse(ours & {x["id"] for x in p[:3]})
            self.assertEqual(len({x["id"] for x in p}), len(p))

    def test_forty_without_canary(self):
        seen = []
        x3.SERVE["main-a.example"] = host(seen=seen)
        r = Rpc(endpoints=[A], pause=0)
        r._send([("eth_getStorageAt", [X, hex(i), TAG]) for i in range(41)])
        self.assertEqual([len(p) for p in seen], [40, 1])

    def test_a_split_part_that_fails_fails_the_whole(self):
        """38 items -> two requests; the second fails at every host: no partial list is returned."""
        n = []

        def f(p):
            n.append(1)
            return host()(p) if len(n) == 1 else ("http", 500)
        x3.SERVE["main-a.example"] = f
        with self.assertRaises(RpcError):
            self.rpc(A)._send([("eth_getStorageAt", [X, hex(i), TAG]) for i in range(38)])


class PickCanary(Base):
    def picks(self, a, b, c=None, urls=(A, B, C)):
        for h, f in zip(("main-a.example", "main-b.example", "main-c.example"), (a, b, c or host())):
            x3.SERVE[h] = f
        r = Rpc(endpoints=list(urls), pause=0, main=True)
        return r, r.pick_canary(s12b.BLOCK)

    def test_case_differs_references_lower(self):
        up = x3.DEPOSIT_READS["eth_getCode"].upper().replace("0X", "0x")
        r, h = self.picks(host(canary={"eth_getCode": up}), host())
        self.assertEqual(h, s12b.BLOCK_HASH)
        self.assertEqual(r.canary[0][2], x3.DEPOSIT_READS["eth_getCode"].lower())

    def test_refused(self):
        for name, a, b in (
                ("no code at both", host(canary={"eth_getCode": "0x"}), host(canary={"eth_getCode": "0x"})),
                ("balance differs", host(canary={"eth_getBalance": "0x2"}), host()),
                ("slot differs", host(canary={"eth_getStorageAt": "0x" + "%064x" % 9}), host()),
                ("code differs", host(canary={"eth_getCode": "0x6001"}), host())):
            with self.subTest(name=name):
                with self.assertRaises(RpcError):
                    self.picks(a, b)

    def test_header_of_another_block_does_not_count(self):
        def other(p):
            kind, out = host()(p)
            return kind, [dict(x, result=dict(x["result"], number=hex(s12b.BLOCK + 1)))
                          if isinstance(x.get("result"), dict) else x for x in out]
        seen = []
        r, h = self.picks(other, host(seen=seen), host())
        self.assertEqual(h, s12b.BLOCK_HASH)
        self.assertEqual(len(seen), 1)

    def test_out_host_skipped_relay_never_counted(self):
        net.mark_limited("main-a.example", "test")
        x3.SERVE["eth.llamarpc.com"] = host()
        x3.SERVE["x.1rpc.io"] = host()
        with self.assertRaises(RpcError):
            self.picks(host(), host(), urls=(A, "https://eth.llamarpc.com", "https://x.1rpc.io", B))
        self.assertEqual(self.sends()["main-a.example"], 0)
        self.assertEqual(self.sends()["eth.llamarpc.com"] + self.sends()["x.1rpc.io"], 0)

    def test_the_picked_canary_then_catches_the_host(self):
        """After a good pick, a host that turns to defaults is caught on its next request."""
        n = []
        x3.SERVE["main-a.example"] = lambda p: (n.append(1), host()(p) if len(n) == 1 else
                                                host(slot="0x" + "0" * 64, canary={"eth_getCode": "0x",
                                                                                   "eth_getBalance": "0x0"})(p))[1]
        x3.SERVE["main-b.example"] = host()
        r = Rpc(endpoints=[A, B], pause=0, main=True)
        r.pick_canary(s12b.BLOCK)
        self.assertEqual(r._send([SLOT]), [GOOD])
        self.assertEqual(list(net._dropped), ["main-a.example"])


class Operators(Base):
    def test_no_request_reaches_an_operator_outside_the_set(self):
        rpc.OPERATORS = ["main-b.example", "main-c.example"]
        x3.SERVE["main-a.example"] = host()
        x3.SERVE["main-b.example"] = x3.SERVE["main-c.example"] = lambda p: ("http", 500)
        r = Rpc(endpoints=[A, B, C], pause=0, main=True)
        self.assertEqual(r.endpoints, [B, C])
        with self.assertRaises(RpcError):
            r.pick_canary(s12b.BLOCK)
        with self.assertRaises(RpcError):
            r._send([SLOT])
        self.assertFalse(rpc.serves(A, 1))
        self.assertFalse(Rpc(endpoints=[A]).endpoints)
        self.assertEqual(self.sends()["main-a.example"], 0)

    def test_order_is_the_operators_order(self):
        rpc.OPERATORS = ["main-c.example", "main-a.example"]
        self.assertEqual(Rpc(endpoints=[A, B, C]).endpoints, [C, A])

    def test_every_chain_and_evidence_list_filtered(self):
        rpc.OPERATORS = ["publicnode.com"]
        for us in [u for _, _, u in rpc.CHAINS.values()] + [u for _, u in rpc.EVIDENCE.values()]:
            self.assertTrue(all(rpc.operator(u) == "publicnode.com" for u in Rpc(endpoints=us).endpoints), us)
        self.assertTrue(all(rpc.operator(u) == "publicnode.com" for u in Rpc().endpoints))

    def test_flag_refusals_and_reset(self):
        with s12b.Env() as env:
            for bad in ("PublicNode.com", " publicnode.com", "", "1rpc.io", "publicnode.com,,drpc.org"):
                with self.subTest(bad=bad), self.assertRaises(SystemExit) as cm, \
                        contextlib.redirect_stderr(io.StringIO()):
                    env.run("run-x", "--operators", bad)
                self.assertEqual(cm.exception.code, 2)
            self.assertEqual(self.sends(), collections.Counter())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                env.run("run1", "--operators", "blastapi.io,publicnode.com,drpc.org", chain_=s12b.chain())
                self.assertIsNotNone(rpc.OPERATORS)
                env.run("run2", chain_=s12b.chain())
            self.assertIsNone(rpc.OPERATORS)                          # a later run without the flag: all hosts

    def test_relay_refused_even_when_every_chain_keeps_a_host(self):
        for relay in rpc.RELAYS:
            with self.subTest(relay=relay), s12b.Env() as env:
                with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()) as err:
                    env.run("run-r", "--operators", "blastapi.io,publicnode.com,drpc.org," + relay)
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("relay", err.getvalue().strip().splitlines()[-1])

    def test_operators_with_hosts_outside_rpc_refused_L_A(self):
        """L-A: --logs blockscout and --values reach hosts --operators does not govern: exit 2, nothing sent.
        --logs rpc and --logs none stay allowed."""
        with s12b.Env() as env:
            for extra in (("--logs", "blockscout"), ("--values",), ("--logs", "blockscout", "--values")):
                with self.subTest(extra=extra):
                    with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()) as err, \
                            contextlib.redirect_stdout(io.StringIO()):
                        env.run("run-la%d" % len(extra), "--operators", "blastapi.io,publicnode.com,drpc.org", *extra,
                                chain_=s12b.chain())
                    self.assertEqual(cm.exception.code, 2)
                    self.assertIn("operators", err.getvalue().strip().splitlines()[-1])     # the error line
            self.assertEqual(self.sends(), collections.Counter())
            for extra in (("--logs", "rpc"), ("--logs", "none")):
                with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), \
                        contextlib.redirect_stdout(io.StringIO()):
                    env.run("run-ok" + extra[1], "--operators", "blastapi.io,publicnode.com,drpc.org", *extra,
                            chain_=s12b.chain())


class Prefetch(xb.Batch):
    """The prefetch against hosts that fail, leave out, give wrong answers or are dropped inside a group."""

    def run_with(self, case, out, wrap, prefetch=True, extra=()):
        real = x3.SERVE.__setitem__
        with mock.patch.object(x3, "SERVE", _Wrapping(wrap)):
            return self.run_rows(case, out, prefetch=prefetch, extra=extra)

    def clean(self, case):
        self.fresh()
        got = self.run_rows(case, "clean-" + case, prefetch=False)
        self.fresh()
        return got

    def same(self, case, wrap, out, **kw):
        _, s0, docs0, _ = self.clean(case)
        code, s, docs, _ = self.run_with(case, out, wrap, **kw)
        self.assertTrue(docs0)
        self.assertEqual((code, s["error"], s["stopped"]), (0, None, None))
        self.assertEqual(docs, docs0)
        return code, s

    def test_partial_answers_inside_a_group(self):
        """main-a leaves out every other item of a group: the rest come from main-b, the same documents."""
        def wrap(h, serve):
            if h != "main-a.example":
                return serve
            return lambda p: ("json", [x for i, x in enumerate(serve(p)[1])
                                       if len(p) < 8 or is_canary(p[i]) or i % 2])
        code, s = self.same("safe", wrap, "partial")
        self.assertEqual(s["dropped_hosts"], {})

    def test_item_errors_and_not_hex_inside_a_group(self):
        def wrap(h, serve):
            if h != "main-a.example":
                return serve

            def f(p):
                out = serve(p)[1]
                if len(p) < 8:
                    return "json", out
                return "json", [x if is_canary(q) else
                                dict(x, result=None) if i % 3 == 0 else
                                {"jsonrpc": "2.0", "id": x["id"], "error": {"code": -32000, "message": "missing trie"}}
                                if i % 3 == 1 else x
                                for i, (q, x) in enumerate(zip(p, out))]
            return f
        code, s = self.same("safe", wrap, "errors")

    def test_a_host_always_not_hex_same_with_and_without_prefetch(self):
        """main-a answers every slot "0x0" (rpc._usable takes it, _sound refuses it), alone or in a group: the
        prefetch must not cache it, so both runs give the same documents."""
        def wrap(h, serve):
            if h != "main-a.example":
                return serve
            return lambda p: ("json", [dict(x, result="0x0") if q["method"] == "eth_getStorageAt" and not is_canary(q)
                                       else x for q, x in zip(p, serve(p)[1])])
        self.fresh()
        code0, s0, docs0, _ = self.run_with("safe", "nh-off", wrap, prefetch=False)
        self.fresh()
        code1, s1, docs1, _ = self.run_with("safe", "nh-on", wrap)
        self.assertEqual((code1, s1["error"]), (code0, s0["error"]))
        self.assertIn("results/r1.json", docs0)
        self.assertEqual(docs1, docs0)

    def test_not_hex_inside_a_group_is_not_recorded(self):
        """Was a fault (fixed in fix round 2: Tape.prefetch keeps only _sound answers). main-a answers a slot "0x0" (not one 32-byte word: _sound refuses it, rpc._usable does not) inside a
        group, and right when asked alone. Tape.prefetch (scan.py:478-480) records the "0x0" as a value before
        _Once.prefetch (discover.py:279) refuses to cache it; the one-by-one read then records the right word, and
        the two lines for one read fail the whole discovery ("two answers for one read"). Without the prefetch the
        same hosts give the clean documents. A refused answer must be neither cached nor recorded."""
        def wrap(h, serve):
            if h != "main-a.example":
                return serve

            def f(p):
                out = serve(p)[1]
                return "json", out if len(p) < 8 else [
                    dict(x, result="0x0") if q["method"] == "eth_getStorageAt" and not is_canary(q) else x
                    for q, x in zip(p, out)]
            return f
        self.same("safe", wrap, "unsound")

    def test_host_dropped_mid_group(self):
        """main-a answers a group with the canary wrong and every other answer a default: dropped, main-b answers."""
        def wrap(h, serve):
            if h != "main-a.example":
                return serve

            def f(p):
                out = serve(p)[1]
                if len(p) < 8:
                    return "json", out
                return "json", [dict(x, result="0x" if q["method"] in ("eth_getCode", "eth_call") else "0x" + "0" * 64)
                                for q, x in zip(p, out)]
            return f
        code, s = self.same("safe", wrap, "dropped")
        self.assertEqual(list(s["dropped_hosts"]), ["main-a.example"])

    def test_every_group_fails_at_every_host(self):
        def wrap(h, serve):
            return lambda p: ("http", 502) if len(p) > 8 else serve(p)
        code, s = self.same("safe", wrap, "fail")
        self.assertIsNone(s["stopped"])

    def test_every_host_dropped_inside_a_prefetch_stops_sticky(self):
        sent_after = []

        def wrap(h, serve):
            def f(p):
                if net.stopped():
                    sent_after.append(p)
                return ("json", [dict(x, result="0x") if is_canary(q) and q["method"] == "eth_getCode" else x
                                 for q, x in zip(p, serve(p)[1])]) if len(p) > 8 else serve(p)
            return f
        code, s, docs, _ = self.run_with("safe", "allbad", wrap)
        self.assertEqual(code, 1)
        self.assertEqual(s["stopped"], rpc.CANARY_STOP)
        self.assertNotIn("results/r1.json", docs)
        self.assertEqual(sent_after, [])

    def test_ceiling_inside_a_prefetch_no_send_after(self):
        self.fresh()
        _, s0, _, _ = self.run_rows("150", "c0")
        for n in range(3, s0["http_total"], max(1, s0["http_total"] // 4)):
            with self.subTest(n=n):
                self.fresh()
                net.set_ceilings(n, 1000)
                code, s, docs, _ = self.run_rows("150", "c-%d" % n)
                self.assertEqual(code, 1)
                self.assertTrue(s["stopped"].startswith("request ceiling reached"), s["stopped"])
                self.assertLessEqual(s["http_total"], n)
                self.assertNotIn("results/r1.json", docs)
                net.set_ceilings(5000, 5000)

    def test_replay_with_record_prefetch_waits_for_the_canary_X1(self):
        """--replay + --record: the canary is meant to be picked before the first live read the fixtures lack.
        Tape.prefetch (scan.py:472) sends through inner.send without first_live: a prefetch that is the first live
        read goes out with no canary, before the hash compare. main-a answers defaults to any request without the
        canary; with the canary picked first no such request exists, and the documents equal the clean run's.
        Failed before the fix round (X-1), passes on it."""
        fx = os.path.join(self.d, "fx")
        groups = []
        real = scan.Tape.prefetch

        def spy(tape, items):
            groups.append([json.dumps([m, list(p)]) for m, p in items])
            return real(tape, items)
        self.fresh()
        with mock.patch.object(scan.Tape, "prefetch", spy):
            code0, _, docs0, _ = self.run_rows("safe", "rec", extra=("--record", fx))
        self.assertEqual(code0, 0)
        first = next(g for g in groups if g)
        with open(os.path.join(fx, "calls.jsonl")) as f:
            lines = [json.loads(x) for x in f]
        keep = [ln for ln in lines if json.dumps([ln["method"], ln["params"] + [TAG]]) not in first]
        self.assertLess(len(keep), len(lines))
        fx2 = os.path.join(self.d, "fx-trim")
        os.makedirs(fx2)
        with open(os.path.join(fx2, "calls.jsonl"), "w") as f:
            f.writelines(json.dumps(ln) + "\n" for ln in keep)
        bare = []

        def wrap(h, serve):
            def f(p):
                if not any(is_canary(x) for x in p):
                    bare.append([x["method"] for x in p])
                    return "json", [dict(x, result="0x" if q["method"] in ("eth_getCode", "eth_call")
                                         else "0x" + "0" * 64 if q["method"] == "eth_getStorageAt" else x["result"])
                                    for q, x in zip(p, serve(p)[1])]
                return serve(p)
            return f
        self.fresh()
        code, s, docs, _ = self.run_with("safe", "rep", wrap,
                                         extra=("--replay", fx2, "--record", os.path.join(self.d, "fx3")))
        self.assertEqual(bare, [], "requests sent before the canary was picked")
        self.assertEqual((code, docs), (code0, {k.replace("rep", "rec"): v for k, v in docs.items()}))


    def test_replay_of_a_recording_with_a_refused_grouped_answer(self):
        """Recorded while main-a gave "0x0" slots inside groups only: the replay sends nothing, same documents."""
        def wrap(h, serve):
            if h != "main-a.example":
                return serve
            return lambda p: ("json", serve(p)[1] if len(p) < 8 else [
                dict(x, result="0x0") if q["method"] == "eth_getStorageAt" and not is_canary(q) else x
                for q, x in zip(p, serve(p)[1])])
        fx = os.path.join(self.d, "fx-u")
        self.fresh()
        code1, s1, docs1, _ = self.run_with("safe", "rec", wrap, extra=("--record", fx))
        with open(os.path.join(fx, "calls.jsonl")) as f:
            self.assertFalse([ln for ln in map(json.loads, f) if ln["method"] == "eth_getStorageAt" and ln["result"] == "0x0"])
        self.fresh()
        code2, _, docs2, _ = self.run_rows("safe", "rep", extra=("--replay", fx))
        self.assertEqual(self.sends(), collections.Counter())
        self.assertEqual(code1, 0)
        self.assertEqual((code2, docs2), (code1, docs1))


class TapeFilter(x3.Base):
    """Tape.prefetch keeps only answers discover._sound passes; a refused one is as if not asked."""
    W = "0x" + "%064x" % 5
    GOOD = {"eth_call": W, "eth_getCode": "0x6001", "eth_getStorageAt": W, "eth_getTransactionCount": "0x3",
            "eth_getBalance": "0x10"}
    BAD = {"eth_call": "0x123", "eth_getCode": "0x6", "eth_getStorageAt": "0x0", "eth_getTransactionCount": "0x"}

    def items(self, methods):
        return [(m, [X, TAG] if m in ("eth_getCode", "eth_getTransactionCount", "eth_getBalance") else
                 [X, "0x0", TAG] if m == "eth_getStorageAt" else [{"to": X, "data": "0x01020304"}, TAG])
                for m in methods]

    def tape(self, answers):
        class Inner:
            asked = []

            def send(self, items):
                self.asked.append(list(items))
                return [answers[m] for m, _ in items]
        return scan.Tape("eip155:1", s12b.BLOCK, Inner())

    def test_each_covered_method_refused_others_kept(self):
        for m, bad in self.BAD.items():
            with self.subTest(method=m):
                ans = dict(self.GOOD, **{m: bad})
                t = self.tape(ans)
                its = self.items(sorted(self.GOOD))
                got = t.prefetch(its)
                self.assertEqual([q[0] for q, _ in got], [x for x in sorted(self.GOOD) if x != m])
                self.assertEqual(len(t.recorded), len(self.GOOD) - 1)
                self.assertNotIn(bad, [ln["result"] for ln in t.recorded.values()])
                o = discover._Once(t, s12b.BLOCK)
                o.prefetch(its)
                self.assertEqual(len(o.cache), len(self.GOOD) - 1)
                with self.assertRaises(RpcError):               # the one-by-one read decides: refused again
                    o.send([its[sorted(self.GOOD).index(m)]])

    def test_every_answer_in_the_group_unsound(self):
        t = self.tape(self.BAD)
        self.assertEqual(t.prefetch(self.items(sorted(self.BAD))), [])
        self.assertEqual(t.recorded, {})

    def test_uncovered_method_same_on_both_paths(self):
        """eth_getBalance is outside _sound: kept unchecked by the prefetch, and the one-by-one path keeps the same
        answer unchecked too (rpc's USABLE is the only check on both). The two paths agree: no finding."""
        for v in ("0x0010", "0x10"):
            with self.subTest(v=v):
                a = self.tape(dict(self.GOOD, eth_getBalance=v))
                o = discover._Once(a, s12b.BLOCK)
                o.prefetch(self.items(["eth_getBalance", "eth_getCode"]))
                pre = (o.send(self.items(["eth_getBalance"])), dict(a.recorded))
                b = self.tape(dict(self.GOOD, eth_getBalance=v))
                one = (discover._Once(b, s12b.BLOCK).send(self.items(["eth_getBalance"])), dict(b.recorded))
                self.assertEqual(pre[0], one[0])
                self.assertEqual([x for x in pre[1].values() if x["method"] == "eth_getBalance"],
                                 list(one[1].values()))


class _Wrapping(dict):
    """x3.SERVE stand-in: what run_rows puts in for a host goes in wrapped."""

    def __init__(self, wrap):
        super().__init__(x3.SERVE)
        self.wrap = wrap

    def __setitem__(self, h, serve):
        super().__setitem__(h, self.wrap(h, serve))


class F5GetAdmin(unittest.TestCase):
    """ACC-READ F-5, a question only. Pattern D's trigger (getChainTypeManager) answers on target T; getAdmin() on
    T reverts or answers "0x". Pinned as today's truth, not a ruling."""
    T, M, K, K2 = ("0x" + c * 40 for c in "abcd")

    def run_admin(self, admin, in_code=True):
        T, M, K = self.T, self.M, self.K
        word = lambda a: "0x" + a[2:].rjust(64, "0")       # noqa: E731
        sigs = ["getChainTypeManager()"] + (["getAdmin()"] if in_code else [])
        reads = []

        class Chain(s12b.FakeChain):
            def send(self, items):
                out = []
                for m, p in items:
                    if m == "eth_call":
                        to, d = p[0]["to"].lower(), p[0]["data"][:10]
                        if to == T and d == classify.sel("getChainTypeManager()"):
                            out.append(word(M))
                            continue
                        if to == T and d == classify.sel("getAdmin()"):
                            reads.append(p)
                            out.append(admin)
                            continue
                        if to == M and d == classify.sel("owner()"):
                            out.append(word(K))
                            continue
                    out.extend(super().send([(m, p)]))
                return out
        c = Chain(code={T: s12b.solc_code(sigs), M: s12b.solc_code(["owner()"])})
        g = discover.discover_rows(c, [{"row_id": "r", "target": s12b.P + T}], block=s12b.BLOCK,
                                   block_hash=s12b.BLOCK_HASH, max_depth=3)
        gg = g["rows"]["r"]["graph"]
        t = {n["id"]: n for n in gg["nodes"]}[s12b.P + T]
        into = sorted((e["from"][-40:], e["power"]) for e in gg["edges"] if e["to"] == s12b.P + T)
        return len(reads), t["status"], t["reasons"], into

    def test_answered_admin_is_an_edge(self):
        n, status, reasons, into = self.run_admin("0x" + self.K2[2:].rjust(64, "0"))
        self.assertGreaterEqual(n, 1)
        self.assertIn(self.K2[2:], [f for f, _ in into])

    def test_missing_admin_is_doubt_on_the_target(self):
        """ACC-FIX F-5 (ruling): once the manager answered, a getAdmin() that reverts or answers "0x" is
        unknown-interface on T, never "no admin". Three pins changed from the F-5 question round ("0x" with the
        selector in the code or not, and a revert with it absent were resolved with no reason). A revert with the
        selector present also gets the sweep's doubt."""
        for admin, in_code in (("0x", True), ("0x", False), (None, False), (None, True)):
            with self.subTest(admin=admin, in_code=in_code):
                n, st, rs, into = self.run_admin(admin, in_code)
                self.assertGreaterEqual(n, 1)
                self.assertEqual(st, "not-resolved")
                self.assertIn({"code": "unknown-interface"}, rs)
                self.assertNotIn(self.K2[2:], [f for f, _ in into])

if __name__ == "__main__":
    unittest.main()
