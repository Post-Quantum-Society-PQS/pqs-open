# SPDX-License-Identifier: Apache-2.0
"""A failed or missing read never becomes the favourable answer: "no code", nonce 0, balance 0, a zero slot, not-seen
(package X-NULL; independent tester). Written from the rule, not from tests/test_XNULL.py. Fake transports only
(test_XNET3's SERVE/Fake, no socket), made-up hosts under .example and made-up addresses, run under tools/nonet."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, HERE)

import test_XNET3 as xb  # noqa: E402
import test_S12b as s12b  # noqa: E402
import accounts  # noqa: E402
import classify  # noqa: E402
import graph  # noqa: E402
import other_chains  # noqa: E402
import powertest  # noqa: E402
import probe  # noqa: E402
import scan  # noqa: E402
import value  # noqa: E402
from rpc import ALLOWED, Rpc, RpcError, _usable  # noqa: E402

SERVE = xb.SERVE
A = "0x" + "a1" * 20
WORD0, WORD1 = "0x" + "0" * 64, "0x" + "0" * 63 + "1"
CODE = "0x6080604052"
REVERT_DATA = "0x08c379a0" + "00" * 32
BAD = {"null": None, "empty": "", "bare 0x": "0x", "odd": "0x123", "upper 0X": "0X12", "number": 5, "true": True,
       "list": ["0x1"], "dict": {"x": 1}, "space": " 0x12", "newline": "0x12\n", "not hex": "0xzz"}
# what each method must refuse of BAD (a method may accept a shape a node really sends: "0x" code, odd eth_call)
GOOD = {"eth_getCode": ["0x", CODE, "0xEF0100" + "ab" * 20],
        "eth_getTransactionCount": ["0x0", "0x5", "0xA"],
        "eth_getBalance": ["0x0", "0xde0b6b3a7640000", WORD1],
        "eth_getStorageAt": ["0x0", WORD0, WORD1],
        "eth_chainId": ["0x1"], "eth_blockNumber": ["0x3e8"],
        "eth_call": ["0x", WORD1, "0x1234"],          # whole bytes (ruling F1)
        "eth_getBlockByNumber": [{"number": "0x3e8", "hash": "0x" + "ab" * 32, "timestamp": "0x1"}],
        "eth_getLogs": [[], [{"address": A}]]}
# malformed nonces that int(x, 16) reads as 0 (the favourable value): none is a usable quantity
ZERO_BAD = {"upper 0X": "0X0", "space": " 0x0", "newline": "0x0\n", "no prefix": "0", "underscore": "0x_0",
            "plus": "+0x0"}
ACCEPTED_BAD = {"eth_call": {"bare 0x"}, "eth_getCode": {"bare 0x"}}


def answer_all(value_):
    return lambda p: ("json", [{"jsonrpc": "2.0", "id": x["id"], "result": value_} for x in p])


def rpc(*hosts, **kw):
    return Rpc(endpoints=["https://%s" % h for h in hosts], pause=0, **kw)


def ev_chain():
    """F2: an evidence chain's fake whose blocks hold one ordinary signed transaction (test_F2HEAD), whose sender's
    nonce (0x7) meets the evidence canary's floor (nonce 6 + 1)."""
    import test_F2HEAD as f2
    fake = s12b.FakeChain(chain_id=0x2105, latest=True, nonces={f2.SENDER: "0x7"})
    tx, send = f2.signed_tx(2, 6), fake.send
    fake.send = lambda items: [dict(r, transactions=[tx]) if m == "eth_getBlockByNumber" and p[1:] == [True] else r
                               for (m, p), r in zip(items, send(items))]
    return fake


class Chain:
    """A chain object that is not an Rpc (as a test, a sweep or an evidence chain passes one)."""

    def __init__(self, code, nonce="0x0", latest=False, chain_id="0x1", block=None):
        self.code, self.nonce, self.latest, self.chain_id = code, nonce, latest, chain_id
        self.block = block if block is not None else {"number": "0x3e8", "hash": "0x" + "ab" * 32,
                                                      "timestamp": "0x6933c340"}

    def pin_block(self):
        return 1000, 1765000000

    def batch(self, calls):
        return self.send(calls)

    def send(self, items):
        return [{"eth_getCode": self.code, "eth_getTransactionCount": self.nonce, "eth_chainId": self.chain_id,
                 "eth_getBlockByNumber": self.block}[m] for m, _ in items]


# ---------------------------------------------------------------- the usable table, live Rpc
class Live(xb.Base):
    def test_table_covers_every_allowed_method(self):
        for m in ALLOWED:
            self.assertFalse(_usable(m, None), m)
            self.assertFalse(_usable(m, ""), m)

    def test_real_answers_stay_usable(self):
        for m, goods in GOOD.items():
            for g in goods:
                self.assertTrue(_usable(m, g), (m, g))

    def test_bad_shape_goes_to_the_next_endpoint_then_fails(self):
        for m in GOOD:
            params = [{"to": A, "data": "0x"}, "latest"] if m == "eth_call" else \
                [A, "latest"] if m in ("eth_getCode", "eth_getTransactionCount", "eth_getBalance") else \
                [A, "0x0", "latest"] if m == "eth_getStorageAt" else \
                [{"address": A}] if m == "eth_getLogs" else ["0x3e8", False] if m == "eth_getBlockByNumber" else []
            for name, bad in BAD.items():
                if name in ACCEPTED_BAD.get(m, ()) or _usable(m, bad):
                    continue
                with self.subTest(m=m, shape=name):
                    self.setUp()
                    SERVE["bad.example"], SERVE["good.example"] = answer_all(bad), answer_all(GOOD[m][-1])
                    self.assertEqual(rpc("bad.example", "good.example").send([(m, params)]), [GOOD[m][-1]])
                    self.setUp()
                    SERVE["bad.example"] = SERVE["bad2.example"] = answer_all(bad)
                    with self.assertRaises(RpcError):
                        rpc("bad.example", "bad2.example").send([(m, params)])

    def test_no_bad_shape_is_usable_for_a_quantity(self):
        for m in ("eth_getTransactionCount", "eth_getBalance", "eth_getStorageAt", "eth_chainId", "eth_blockNumber"):
            for name, bad in BAD.items():
                self.assertEqual(_usable(m, bad), name == "odd", (m, name))    # "0x123" is a quantity

    def test_code_refuses_every_bad_shape_but_bare_0x(self):
        for name, bad in BAD.items():
            self.assertEqual(_usable("eth_getCode", bad), name == "bare 0x", name)

    def test_block_and_logs_shapes(self):
        for bad in ("0x" + "ab" * 32, [], ["0x1"], None, 1):
            self.assertFalse(_usable("eth_getBlockByNumber", bad), bad)
        for bad in ({}, {"logs": []}, None, "0x", ""):
            self.assertFalse(_usable("eth_getLogs", bad), bad)

    def test_batch_with_one_null_code_keeps_the_others(self):
        def half(p):
            return "json", [{"jsonrpc": "2.0", "id": x["id"], "result": None if x["method"] == "eth_getCode"
                             else "0x0"} for x in p]
        SERVE["half.example"], SERVE["good.example"] = half, answer_all(CODE)
        r = rpc("half.example", "good.example")
        got = r.send([("eth_getTransactionCount", [A, "latest"]), ("eth_getCode", [A, "latest"])])
        self.assertEqual(got, ["0x0", CODE])                    # never None (no code) for the code read


# ---------------------------------------------------------------- the cache file and the replay recording
class Stored(unittest.TestCase):
    def cache(self, calls, version=True):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "cache.json")
        doc = {"block": 1000, "timestamp": 1, "calls": calls}
        if version:
            doc["version"] = Rpc(endpoints=["https://x.example"]).cache["version"]
        with open(p, "w") as f:
            json.dump(doc, f)
        return p

    def test_unusable_cached_answers_are_asked_again(self):
        asked = []

        def transport(url, payload, timeout):
            asked.extend(x["method"] for x in payload)
            return [{"jsonrpc": "2.0", "id": x["id"], "result": CODE if x["method"] == "eth_getCode" else "0x7"}
                    for x in payload]
        for version in (True, False):
            for name, bad in BAD.items():
                with self.subTest(version=version, shape=name):
                    asked.clear()
                    k_code = json.dumps(["eth_getCode", [A]], sort_keys=True)       # batch keys carry no tag
                    k_nonce = json.dumps(["eth_getTransactionCount", [A]], sort_keys=True)
                    r = Rpc(cache_path=self.cache({k_code: bad, k_nonce: bad}, version), endpoints=["https://c.example"],
                            transport=transport, pause=0)
                    code, nonce = r.batch([("eth_getCode", [A]), ("eth_getTransactionCount", [A])])
                    if name == "bare 0x":                   # a real "no code" answer stays; its nonce "0x" does not
                        self.assertEqual((code, nonce), ("0x", "0x7"))
                    elif name == "odd":                     # "0x123": odd code asked again, a quantity kept
                        self.assertEqual((code, nonce), (CODE, "0x123"))
                    else:
                        self.assertEqual((code, nonce), (CODE, "0x7"))

    def test_cached_revert_stays_a_revert_only_in_a_current_cache(self):
        k = json.dumps(["eth_call", [{"data": "0x", "to": A}]], sort_keys=True)
        transport = lambda url, payload, t: [{"jsonrpc": "2.0", "id": x["id"], "result": WORD1} for x in payload]
        r = Rpc(cache_path=self.cache({k: None}), endpoints=["https://c.example"], transport=transport, pause=0)
        self.assertEqual(r.batch([("eth_call", [{"to": A, "data": "0x"}])]), [None])
        r = Rpc(cache_path=self.cache({k: None}, False), endpoints=["https://c.example"], transport=transport, pause=0)
        self.assertEqual(r.batch([("eth_call", [{"to": A, "data": "0x"}])]), [WORD1])

    def line(self, method, result, outcome="value"):
        params = [A] if method in ("eth_getCode", "eth_getTransactionCount", "eth_getBalance") else \
            [A, "0x0"] if method == "eth_getStorageAt" else [{"to": A, "data": "0x"}] if method == "eth_call" else []
        return {"chain": "eip155:1", "block": 1000, "method": method, "params": params, "result": result,
                "outcome": outcome}

    def test_replay_value_lines_follow_the_table(self):
        for m in GOOD:
            for name, bad in BAD.items():
                with self.subTest(m=m, shape=name):
                    self.assertEqual(bool(scan._check_line(self.line(m, bad))), _usable(m, bad))
            for g in GOOD[m]:
                self.assertTrue(scan._check_line(self.line(m, g)), (m, g))

    def test_replay_revert_and_error_lines_carry_no_value(self):
        self.assertFalse(scan._check_line(self.line("eth_getCode", None, "revert")))   # only a call reverts
        self.assertFalse(scan._check_line(self.line("eth_getCode", "0x", "error")))
        self.assertTrue(scan._check_line(self.line("eth_getCode", None, "error")))
        for data in ("0x1", "0x123", "", "0X12", " 0x12", 5):       # revert data: whole bytes or null only
            self.assertFalse(scan._check_line(self.line("eth_call", data, "revert")), data)
        for data in (None, "0x", REVERT_DATA):
            self.assertTrue(scan._check_line(self.line("eth_call", data, "revert")), data)

    def test_recording_with_a_null_code_is_refused_at_load(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "calls.jsonl"), "w") as f:
            f.write(json.dumps(self.line("eth_getCode", None)) + "\n")
        with self.assertRaisesRegex(ValueError, "line 1: eth_getCode result is not a usable answer"):
            scan.load_fixtures([d])


# ---------------------------------------------------------------- callers handed a chain that is not an Rpc
class Callers(unittest.TestCase):
    NONCE_BAD = {k: v for k, v in BAD.items() if k != "odd"}

    def test_account_class_never_not_seen_from_a_bad_code(self):
        for name, bad in BAD.items():
            if name == "bare 0x":
                continue
            with self.subTest(shape=name):
                with self.assertRaises(RpcError):
                    accounts.account_class(Chain(bad), A)
                with self.assertRaises(RpcError):             # the evidence chain alone is bad
                    accounts.account_class(Chain("0x"), A, others={"ev": Chain(bad, latest=True, chain_id="0x2105")})

    def test_account_class_never_not_seen_from_a_bad_nonce(self):
        for name, bad in self.NONCE_BAD.items():
            with self.subTest(shape=name):
                with self.assertRaises(RpcError):
                    accounts.account_class(Chain("0x", bad), A)
                with self.assertRaises(RpcError):
                    accounts.account_class(Chain("0x"), A, others={"ev": Chain("0x", bad, latest=True,
                                                                               chain_id="0x2105")})

    def test_zero_shaped_bad_nonces_are_not_usable(self):
        for name, bad in ZERO_BAD.items():
            self.assertFalse(_usable("eth_getTransactionCount", bad), name)
            with self.assertRaises(RpcError):
                accounts.account_class(Chain("0x", bad), A)

    def test_account_class_real_answers(self):
        self.assertEqual(accounts.account_class(Chain("0x", "0x0"), A)["class"], "not-seen")
        self.assertEqual(accounts.account_class(Chain("0x", "0x3"), A)["class"], "visible")
        self.assertEqual(accounts.account_class(Chain("0x"), A, others={
            "ev": Chain("0x", "0x2", latest=True, chain_id="0x2105")})["class"], "visible")

    def test_account_class_evidence_block_shapes_fail(self):
        for blk in ({}, {"timestamp": None}, {"timestamp": ""}):
            with self.subTest(blk):
                with self.assertRaises(Exception):          # a failed read: never a class
                    accounts.account_class(Chain("0x"), A, others={"ev": Chain("0x", latest=True, chain_id="0x2105",
                                                                                 block=blk)})

    def test_shows_key_and_resolve(self):
        for name, bad in BAD.items():
            if name == "bare 0x":
                continue
            with self.subTest(shape=name):
                with self.assertRaises(RpcError):
                    classify.shows_key(bad, 0)
                with self.assertRaises(RpcError):
                    classify.Scanner(Chain(bad)).resolve(A)
                with self.assertRaises(RpcError):             # main chain quiet, the other chain's code is bad
                    classify.Scanner(Chain("0x"), others={"ev": Chain(bad)}).resolve(A)
        self.assertEqual(classify.Scanner(Chain("0x", "0x0")).resolve(A)["exposure"], classify.NOT_SEEN)

    def test_resolve_bad_nonce_never_gives_a_node(self):
        """FAULT if it fails: classify.py:237 reads the nonce with int(x, 16), which takes "0X0", " 0x0" and
        "0x0\n" as 0: a malformed nonce from a chain that is not an Rpc becomes not-seen (accounts refuses it)."""
        for name, bad in ZERO_BAD.items():
            with self.subTest(shape=name):
                with self.assertRaises(Exception):
                    classify.Scanner(Chain("0x", bad)).resolve(A)
                with self.assertRaises(Exception):
                    classify.Scanner(Chain("0x"), others={"ev": Chain("0x", bad)}).resolve(A)

    def test_signed_on_never_reads_bad_as_not_signed(self):
        for name, bad in BAD.items():
            if name == "bare 0x":
                continue
            with self.subTest(shape=name):
                with self.assertRaises(Exception):
                    other_chains.signed_on([A], Chain(bad))

    def test_signed_on_never_reads_a_bad_nonce_as_not_signed(self):
        """FAULT if it fails: other_chains.py:52 reads the nonce with int(x, 16): "0X0", " 0x0", "0x0\n" are 0."""
        for name, bad in ZERO_BAD.items():
            with self.subTest(shape=name):
                with self.assertRaises(Exception):
                    other_chains.signed_on([A], Chain("0x", bad))
        self.assertEqual(other_chains.signed_on([A], Chain("0x", "0x0")), set())
        self.assertEqual(other_chains.signed_on([A], Chain("0x", "0x1")), {A})

    def test_powertest_slot_answer_never_none_as_zero(self):
        """A null slot read is no answer (rpc refuses it); powertest._answer itself lets None through as a revert,
        so a chain object that is not an Rpc could hand it a null slot. Through Rpc it cannot."""
        self.assertFalse(_usable("eth_getStorageAt", None))
        for bad in ("", "0X12", 5, " 0x1"):
            with self.assertRaises(RpcError):
                powertest._answer(bad)

    def test_odd_or_empty_call_answers_decode_to_nothing(self):
        """eth_call "0x" stays usable, odd hex no longer reaches a decoder (F1); every decoder still gives None."""
        self.assertFalse(_usable("eth_call", "0x1"))
        self.assertFalse(_usable("eth_call", "0x123"))
        import importlib.util
        mods = {}
        for p in ("pack_a", "pack_b", "pack_c", "pack_d", "pack_e"):
            spec = importlib.util.spec_from_file_location("x_" + p, os.path.join(ROOT, "exposure-scanner",
                                                                                "patterns", p + ".py"))
            mods[p] = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mods[p])
        for r in ("0x", "0x1", "0x123", "0x" + "0" * 63):
            with self.subTest(r):
                self.assertIsNone(classify.as_uint(r))
                self.assertIsNone(classify.as_address(r))
                self.assertIsNone(mods["pack_a"]._uint(r))
                self.assertIsNone(mods["pack_a"]._address(r))
                self.assertIsNone(mods["pack_b"]._uint(r))
                self.assertIsNone(mods["pack_b"]._addr(r))
                self.assertIsNone(mods["pack_b"]._bool(r))
                self.assertIsNone(mods["pack_c"]._uint(r)[0])
                self.assertIsNone(mods["pack_c"]._bool(r))
                self.assertIsNone(mods["pack_c"]._address(r))
                self.assertIsNone(mods["pack_d"]._word(r))
                self.assertIsNone(mods["pack_e"]._uint(r))

    def test_value_reads_never_turn_a_bad_balance_into_zero(self):
        for name, bad in BAD.items():
            if _usable("eth_getBalance", bad):
                continue
            with self.subTest(shape=name):
                transport = lambda url, payload, t, b=bad: [
                    {"jsonrpc": "2.0", "id": x["id"], "result": b if x["method"] == "eth_getBalance" else WORD1}
                    for x in payload]
                chain = Rpc(endpoints=["https://v.example"], transport=transport, pause=0)
                chain.cache["block"], chain.cache["timestamp"] = 1000, 1
                with self.assertRaises(RpcError):
                    value.read_values([{"address": A}], chain, {"ETH": 1.0, "BTC": 1.0})


# ---------------------------------------------------------------- whole scans
class Scans(xb.Base):
    def run_scan(self, env, out, ev_hosts):
        main = rpc("main-a.example", "main-b.example", main=True)
        ev = Rpc(endpoints=["https://%s" % h for h in ev_hosts], pause=0, latest=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = env.run(out, chain_=main, others={s12b.EVM: ev})
        p = env.path(out, "graphs", "r2.json")
        if not os.path.exists(p):
            return code, None
        with open(p) as f:
            return code, {n["id"]: n for n in graph.loads(f.read())["nodes"]}[s12b.P + s12b.K2]

    def ev_node(self, code_answer):
        good = xb.chain_node(ev_chain())

        def f(p):
            kind, body = good(p)
            for x, q in zip(body, p):
                if q["method"] == "eth_getCode":
                    x.pop("error", None)
                    x["result"] = code_answer
            return kind, body
        return f

    def test_null_code_on_the_evidence_chain(self):
        SERVE["main-a.example"] = SERVE["main-b.example"] = xb.chain_node(s12b.chain())
        SERVE["ev-good.example"] = xb.chain_node(ev_chain())
        with s12b.Env() as env:
            _, clean = self.run_scan(env, "a", ["ev-good.example"])
        self.assertEqual((clean["class"], clean["status"]), ("not-seen", "resolved"))
        for name, bad in (("null", None), ("empty", ""), ("odd", "0x123"), ("number", 0)):
            with self.subTest(shape=name):
                self.setUp()
                SERVE["main-a.example"] = SERVE["main-b.example"] = xb.chain_node(s12b.chain())
                SERVE["ev-bad.example"] = self.ev_node(bad)
                SERVE["ev-good.example"] = xb.chain_node(ev_chain())
                with s12b.Env() as env:
                    _, both = self.run_scan(env, "b", ["ev-bad.example", "ev-good.example"])
                with s12b.Env() as env:                                 # a fresh records folder per run
                    _, only = self.run_scan(env, "c", ["ev-bad.example"])
                self.assertEqual(both, clean)                         # the second endpoint answers: same result
                self.assertEqual(only["status"], "not-resolved")       # never a resolved not-seen
                self.assertIn({"code": "read-failed"}, only["reasons"])

    def test_block_shapes_refuse_the_run(self):
        good = xb.chain_node(s12b.chain())
        for name, blk in (("hash", "0x" + "ab" * 32), ("list", []), ("empty dict", {}), ("null number",
                                                                                         {"number": None})):
            with self.subTest(shape=name):
                self.setUp()

                def f(p, b=blk):
                    kind, body = good(p)
                    for x, q in zip(body, p):
                        if q["method"] == "eth_getBlockByNumber":
                            x.pop("error", None)
                            x["result"] = b
                    return kind, body
                SERVE["main-a.example"] = SERVE["main-b.example"] = f
                with s12b.Env() as env:
                    main = rpc("main-a.example", "main-b.example", main=True)
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        code = env.run("r", chain_=main)
                    self.assertNotEqual(code, 0)
                    self.assertFalse(os.path.exists(env.path("r", "results")))


# ---------------------------------------------------------------- probe
class Probe(xb.Base):
    def test_bare_hash_block_is_never_usable(self):
        e, c = os.path.join(self.dir, "e.json"), os.path.join(self.dir, "c.json")
        call = {"name": "genesis", "method": "eth_getBlockByNumber", "params": ["0x0", False],
                "expect": {"class": "value", "object": {"number": "0x0"}}}
        for n_hosts in (1, 2):
            with self.subTest(endpoints=n_hosts):
                self.setUp()
                hosts = ["https://p%d.example" % i for i in range(n_hosts)]
                for h in hosts:
                    SERVE[h[8:]] = answer_all("0x" + "ab" * 32)
                with open(e, "w") as f:
                    json.dump({"eip155:1": hosts}, f)
                with open(c, "w") as f:
                    json.dump({"eip155:1": [call]}, f)
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    probe.main(["--endpoints", e, "--calls", c, "--out", os.path.join(self.dir, "o%d" % n_hosts)])
                self.assertIn("got no answer", out.getvalue())
                verdicts = [ln for ln in out.getvalue().splitlines() if " as expected, " in ln]
                self.assertEqual(len(verdicts), n_hosts)
                self.assertFalse(any(ln.endswith(": usable") for ln in verdicts), verdicts)

    def test_endpoints_file_missing_or_unreadable_is_exit_2(self):
        c = os.path.join(self.dir, "c.json")
        with open(c, "w") as f:
            json.dump({"eip155:1": []}, f)
        bad = os.path.join(self.dir, "bad.json")
        with open(bad, "wb") as f:
            f.write(b"\xff\xfe\x00")
        for e in (os.path.join(self.dir, "missing.json"), self.dir, bad):
            with self.subTest(e):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(probe.main(["--endpoints", e, "--calls", c]), 2)

    def test_calls_file_missing_or_unreadable_is_exit_2(self):
        e = os.path.join(self.dir, "e.json")
        with open(e, "w") as f:
            json.dump({"eip155:1": ["https://p.example"]}, f)
        bad = os.path.join(self.dir, "bad.json")
        with open(bad, "wb") as f:
            f.write(b"\xff\xfe\x00")
        for c in (os.path.join(self.dir, "missing.json"), self.dir, bad):
            with self.subTest(c):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(probe.main(["--endpoints", e, "--calls", c]), 2)
        self.assertEqual(self.sends(), {})


# ---------------------------------------------------------------- round 2c: a multisig's executed count
class Executed(unittest.TestCase):
    """BitGo 2-of-3 (pack_e pattern 16 writes no executed count): A sent the wallet transaction that carries B's
    signature; B's nonce is 0. A missing count is unread, never 0: B is never a clean not-seen."""
    P = "eip155:1:"
    A_, B_, C_ = ("0x" + c * 40 for c in "abc")
    MS = P + "0x" + "d" * 40

    class World:
        def __init__(self, nonces):
            self.nonces = nonces

        def pin_block(self):
            return 1000, 1765000000

        def batch(self, calls):
            return self.send(calls)

        def send(self, items):
            return [{"eth_getCode": "0x", "eth_chainId": "0x1"}.get(m) or self.nonces.get(p[0], "0x0")
                    for m, p in items]

    def node(self, ann, who):
        import discover
        run = discover._Run(self.World({self.A_: "0x1"}), 1000, "0x" + "ab" * 32, {}, {}, [], {}, None, 6)
        if ann is not None:
            run.annotations[self.MS] = ann
        nid = self.P + who
        n = run.account_node(nid, [self.MS])
        return n["class"], {r["code"] for r in run.reasons.get(nid, [])}

    def test_bitgo_member_with_nonce_0_is_not_clean_not_seen(self):
        for ann in (None, {}, {"kind": "bitgo"}):            # no annotation at all, or one without the count
            with self.subTest(ann):
                cls, why = self.node(ann, self.B_)
                self.assertTrue(cls != "not-seen" or "read-failed" in why, (cls, why))

    def test_bitgo_sender_is_visible(self):
        self.assertEqual(self.node({}, self.A_)[0], "visible")

    def test_safe_with_a_read_count(self):
        self.assertEqual(self.node({"executed": 3}, self.B_), ("probably-visible", set()))
        self.assertEqual(self.node({"executed": 0}, self.B_), ("not-seen", set()))   # read as 0: no doubt

    def test_safe_whose_count_read_failed(self):
        cls, why = self.node({"executed": None}, self.B_)
        self.assertEqual(cls, "not-seen")
        self.assertIn("read-failed", why)                     # X-03, unchanged


if __name__ == "__main__":
    unittest.main()
