# SPDX-License-Identifier: Apache-2.0
"""The evidence chain's pinned head and its canary, tried to break (package F2, tier A; independent tester):
scan.Tape.pin_head and _pick_floor, rpc._canary_ok and the evidence canary in Rpc._send, sigrecover.tx_floor. Recorded
runs go through scan.py with fake hosts that open no socket (test_XNET3's handler) under tools/nonet; rows, keys and
addresses are made up (test_S12b); the evidence host is test_F2HEAD.Moving, whose head moves one block per "latest"
read. Core rule: a failed, missing, defaulted or below-floor read is doubt (read-failed), never "not seen". The encoding
checks build transactions with this file's own RLP and field lists, written from the EIPs, not from sigrecover's."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "exposure-scanner"))
sys.path.insert(0, HERE)
import test_F2HEAD as f2  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XNET3 as x3  # noqa: E402
import ecrecover  # noqa: E402
import net  # noqa: E402
import r2  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
import sigrecover  # noqa: E402

EVM, K, K2, P = s12b.EVM, s12b.K, s12b.K2, s12b.P
N = f2.HEAD0 + 1                       # the evidence chain's pinned block: the first "latest" read moves the head once
TOP = N - scan.ROW_LAG                 # F2b review F1: the floor's look-back starts ROW_LAG below the head
R1_READ = N + 1 - scan.ROW_LAG              # r1's read block (its head N + 1 less ROW_LAG): the oldest any row reads at
ERR = {"code": -32000, "message": "missing trie node"}
KEY2 = 0x2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F80911      # made up, test only
KEY3 = 0x3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F8091A22      # made up, test only


def address(key):
    return ecrecover.pubkey_to_address(b"".join(c.to_bytes(32, "big")
                                                for c in f2._affine(ecrecover._mul(key, ecrecover.G + (1,)))))


SENDER2 = address(KEY2)


def part(s, keys=("block", "source", "dropped", "doubt")):
    """Some fields of a summary's evidence_canary entry for the evidence chain."""
    return {k: s["evidence_canary"][EVM][k] for k in keys}


def host(node, canary=None, fail=(), blocks=None, head_ts=None, end=None):
    """A JSON-RPC host over a test_F2HEAD.Moving node. `canary`: what the canary item (the first item of a request
    of more than one, eth_getTransactionCount of f2.SENDER) gets instead: ("result", x), ("error", e), "missing" or
    "twice" (two answers under its id). `fail`: addresses whose code and nonce reads answer an error, or (method,
    address) pairs for one read only. `blocks`:
    {hex block number: "error" or a dict served as that block (with its transactions)}. `head_ts`: the newest
    block's timestamp, instead of the node's. `end`: "error" or a dict served for block N's header without its
    transactions (F2b review F4: the end-of-reading re-read of the oldest block a row read at, r1's, block R1_READ; its
    first ask is r1's own header read, so only the second and later asks get `end`)."""
    asked_end = []

    def f(payload):
        kind, out = node(payload)
        byid = {x["id"]: x for x in out}
        res = []
        for i, p in enumerate(payload):
            x, m, ps = byid[p["id"]], p["method"], p["params"]
            if i == 0 and len(payload) > 1 and m == "eth_getTransactionCount" and ps[0] == f2.SENDER:
                if canary == "missing":
                    continue
                if canary == "twice":
                    res += [dict(x), dict(x, result="0x8")]
                    continue
                if canary is not None:
                    x = {"jsonrpc": "2.0", "id": p["id"], canary[0]: canary[1]}
            elif m in ("eth_getCode", "eth_getTransactionCount") and (ps[0] in fail or (m, ps[0]) in fail):
                x = {"jsonrpc": "2.0", "id": p["id"], "error": ERR}
            elif m == "eth_getBlockByNumber" and ps[0] == "latest" and head_ts is not None and "result" in x:
                x = dict(x, result=dict(x["result"], timestamp=hex(head_ts)))
            elif m == "eth_getBlockByNumber" and ps == [hex(R1_READ), False] and end is not None and asked_end.append(1) \
                    is None and len(asked_end) > 1:
                x = {"jsonrpc": "2.0", "id": p["id"], **({"error": ERR} if end == "error" else {"result": end})}
            elif m == "eth_getBlockByNumber" and ps[1:] == [True] and ps[0] in (blocks or {}):
                b = blocks[ps[0]]
                x = {"jsonrpc": "2.0", "id": p["id"], **({"error": ERR} if b == "error" else {"result": b})}
            res.append(x)
        return kind, res
    f.node = node
    return f


def ahead(node):
    """A second host: its head is far ahead, so it holds block N (Moving holds no block above its head)."""
    node.n = 10 ** 6
    return node


def only_at(*blocks, tx=None):
    """Moving `txs`: a deposit-like system transaction in every block, an ordinary signed one only in `blocks`."""
    return lambda b: [f2.SYSTEM] + ([tx or f2.signed_tx(2, 6)] if b in blocks else [])


class T(x3.Base):
    live, replay, summary, node, fx_lines, new_records, fresh, assert_doubt = (
        f2.F2Head.live, f2.F2Head.replay, f2.F2Head.summary, f2.F2Head.node, f2.F2Head.fx_lines,
        f2.F2Head.new_records, f2.F2Head.fresh, f2.F2Head.assert_doubt)

    def setUp(self):
        super().setUp()
        p = mock.patch.object(net, "_dropped", {})
        p.start()
        self.addCleanup(p.stop)
        x3.SERVE["main-a.example"] = x3.SERVE["main-b.example"] = x3.chain_node(s12b.chain())

    def run2(self, a, b=None, *extra, out="run"):
        """One run with host a (and b second); its summary."""
        x3.SERVE["ev-a.example"] = a
        hosts = ("ev-a.example",)
        if b is not None:
            x3.SERVE["ev-b.example"] = b
            hosts += ("ev-b.example",)
        self.env = self.enterContext(s12b.Env())
        main = rpc.Rpc(endpoints=["https://main-a.example", "https://main-b.example"], pause=0, main=True)
        ev = rpc.Rpc(endpoints=["https://%s" % h for h in hosts], pause=0, latest=True)
        with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()):
            code = self.env.run(out, *extra, chain_=main, others={EVM: ev})
        self.stdout, s = o.getvalue(), self.summary(self.env, out)
        self.assertEqual((code, s["failed"]), (0, []))
        return s

    def record_replay(self, a, b=None):
        """Record a run with host a (b second), replay it offline; r2 compare must find the two equal."""
        fx = self.enterContext(s12b.Env()).path("fx")
        self.run2(a, b, "--record", fx, out="a/run")
        self.fresh()
        self.new_records(self.env)
        open(self.log, "w").close()
        code, _ = self.replay(self.env, "b/run", fx)
        self.assertEqual(code, 0)
        self.assertEqual(sum(self.sends().values()), 0)                  # the replay sent nothing
        with contextlib.redirect_stdout(io.StringIO()) as o:
            self.assertEqual(r2.main(["compare", self.env.path("a", "run"), self.env.path("b", "run")]), 0)
        self.assertIn("equal: 2 rows compared", o.getvalue())
        return fx

    def cls(self, rid, key, out="run"):
        n = self.node(self.env, out, rid, P + key)
        return n["class"], n["status"], n["reasons"]

    def fxdir(self):
        """A new folder for a recording, outside the run's own Env."""
        self.fx = self.enterContext(s12b.Env()).path("fx")
        return self.fx

    def ev_values(self, addr):
        """The recording's value lines on the evidence chain for code and nonce reads of `addr`."""
        return [x["result"] for x in self.fx_lines(self.env, self.fx) if x["chain"] == EVM and x["params"] == [addr]
                and x["outcome"] == "value"]


# ---------------------------------------------------------------- 1: a host that answers well-formed defaults
class Defaults(T):
    def test_defaults_alone_is_doubt_and_never_on_the_tape(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, defaults=True)), None, "--record", self.fxdir())
        self.assert_doubt(self.env, "run")
        self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])
        self.assertIsNone(s["evidence_canary"][EVM]["doubt"])        # the chain had a canary; its host failed it
        for a in (K, K2, f2.SENDER):
            self.assertEqual(self.ev_values(a), [], a)          # no default ever recorded as an answer

    def test_defaults_then_honest_uses_the_honest_answer(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, defaults=True)), ahead(f2.Moving(nonces={K2: "0x3"})),
                      "--record", self.fxdir())
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))
        self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])
        self.assertEqual(self.ev_values(K2), ["0x", "0x3"])     # code and nonce from the honest host only

    def test_honest_first_then_defaults_after_the_reference_is_set(self):
        """The honest host passes the canary, then cannot read K2; the defaults host is asked and dropped."""
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), fail=(K2,)), ahead(f2.Moving(defaults=True)), "--record",
                      self.fxdir())
        self.assertEqual(self.cls("r1", K)[:2], ("visible", "resolved"))
        c, st, why = self.cls("r2", K2)
        self.assertEqual(st, "not-resolved")
        self.assertIn({"code": "read-failed"}, why)
        self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-b.example"])
        self.assertEqual(self.ev_values(K2), [])


# ---------------------------------------------------------------- 2: system / deposit transactions
SIGNED_SYSTEM = (0x7E, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x78, 0x7F, 0x5, 0xFF)


class SystemTx(T):
    def test_other_types_never_give_a_floor_even_when_signed(self):
        self.assertEqual(sigrecover.tx_floor(f2.signed_tx(2, 0, key=KEY2), 0x2105), (SENDER2, 1))   # the control
        for t in SIGNED_SYSTEM:
            tx = f2.signed_tx(t, 0, key=KEY2)      # signed and hashed as if it were a typed 1559 transaction
            self.assertIsNone(sigrecover.tx_floor(tx, 0x2105), hex(t))
        self.assertIsNone(sigrecover.tx_floor(f2.SYSTEM, 0x2105))
        self.assertIsNone(sigrecover.tx_floor(dict(f2.SYSTEM, type="0x7e", v="0x0", r="0x0", s="0x0"), 0x2105))
        polygon_state_sync = {"type": "0x0", "nonce": "0x0", "gasPrice": "0x0", "gas": "0x0", "value": "0x0",
                              "to": "0x" + "00" * 20, "input": "0x", "v": "0x0", "r": "0x0", "s": "0x0",
                              "hash": "0x" + "ab" * 32}
        self.assertIsNone(sigrecover.tx_floor(polygon_state_sync, 0x2105))

    def test_system_transactions_first_in_the_block_are_never_the_canary(self):
        txs = [f2.signed_tx(t, 0, key=KEY2) for t in (0x7E, 0x64, 0x6A)] + [f2.SYSTEM, f2.signed_tx(2, 6)]
        ev = f2.Moving(nonces={K2: "0x3", SENDER2: "0x1"}, txs=lambda b: txs)
        s = self.run2(host(ev))
        self.assertEqual(s["evidence_canary"][EVM]["block"], TOP)
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))
        asked = [ps[0] for m, ps in ev.asked if m == "eth_getTransactionCount"]
        self.assertIn(f2.SENDER, asked)
        self.assertNotIn(SENDER2, asked)


# ---------------------------------------------------------------- 3: the look-back and its bound
class LookBack(T):
    def fetched(self, ev):
        return [int(ps[0], 16) for m, ps in ev.asked if m == "eth_getBlockByNumber" and ps[1:] == [True]]

    def test_found_exactly_at_the_bound(self):
        ev = f2.Moving(nonces={K2: "0x3"}, txs=only_at(TOP - scan.CANARY_LOOKBACK, TOP - scan.CANARY_LOOKBACK - 1))
        s = self.run2(host(ev))
        self.assertEqual(scan.CANARY_LOOKBACK, 10)
        self.assertEqual(part(s), {"block": TOP - 10, "source": scan.ROW_LAG + 10, "dropped": [], "doubt": None})
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))
        self.assertEqual(self.fetched(ev), list(range(TOP, TOP - 11, -1)))

    def test_one_past_the_bound_is_doubt_for_the_whole_run(self):
        ev = f2.Moving(nonces={K2: "0x3"}, txs=only_at(TOP - 11))
        s = self.run2(host(ev))
        self.assert_doubt(self.env, "run")
        self.assertIn("no ordinary signed transaction in blocks %d to %d" % (TOP - 10, TOP),
                      s["evidence_canary"][EVM]["doubt"])
        self.assertEqual(self.fetched(ev), list(range(TOP, TOP - 11, -1)))    # TOP - 11 never asked
        self.assertIsNone(s["evidence_canary"][EVM]["block"])

    def test_look_back_a_few_blocks(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at(N - 4))))
        self.assertEqual(s["evidence_canary"][EVM]["block"], N - 4)
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))

    def test_unreadable_block_in_the_look_back_is_doubt(self):
        """Block TOP - 1 cannot be read; TOP - 2 holds a good transaction, but the pick stops: doubt."""
        ev = f2.Moving(nonces={K2: "0x3"}, txs=only_at(TOP - 2))
        s = self.run2(host(ev, blocks={hex(TOP - 1): "error"}))
        self.assert_doubt(self.env, "run")
        self.assertIn("block %d not read" % (TOP - 1), s["evidence_canary"][EVM]["doubt"])
        self.assertEqual(self.fetched(ev), [TOP, TOP - 1, TOP - 1])     # the one host, asked twice

    def test_malformed_block_in_the_look_back_is_doubt(self):
        """Asked for TOP - 1, a host serves another block (TOP - 5) that holds a good transaction; or a block whose
        transactions are not a list: neither is the block asked for."""
        for bad in ({"number": hex(TOP - 5), "hash": "0x" + "55" * 32, "timestamp": "0x1",
                     "transactions": [f2.signed_tx(2, 6)]},
                    {"number": hex(TOP - 1), "hash": "0x" + "55" * 32, "timestamp": "0x1", "transactions": "0x"},
                    {"number": hex(TOP - 1), "hash": "0x" + "55" * 32, "timestamp": "0x1"}):
            with self.subTest(bad=bad):
                self.fresh()
                self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at()), blocks={hex(TOP - 1): bad}))
                self.assert_doubt(self.env, "run")

    def test_hash_mismatch_and_other_chain_ids_are_skipped(self):
        """Block TOP: a transaction whose fields do not hash to its `hash` (nonce 99 would set floor 100), and
        transactions of chain 10 (typed and EIP-155); none is taken. TOP - 1's transaction is the canary."""
        forged = dict(f2.signed_tx(2, 6), nonce=hex(99))
        txs = {TOP: [forged, f2.signed_tx(2, 99, chain_id=10), f2.signed_tx(0, 99, chain_id=10)],
               TOP - 1: [f2.signed_tx(1, 6)]}
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=lambda b: txs.get(b, []))))
        self.assertEqual(part(s), {"block": TOP - 1, "source": scan.ROW_LAG + 1, "dropped": [], "doubt": None})
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))


# ---------------------------------------------------------------- 4: the canary answer itself
BAD_CANARY = {"missing": "missing", "error": ("error", ERR), "null": ("result", None), "empty": ("result", "0x"),
              "text": ("result", "seven"), "int": ("result", 7), "odd hex": ("result", "0x7g"),
              "equal to n": ("result", "0x6"), "zero": ("result", "0x0"), "twice": "twice"}


class Canary(T):
    def test_floor_comparison(self):
        ok = rpc._canary_ok
        self.assertEqual([ok(r, 7) for r in ("0x7", "0x8", "0xff", "0x07")], [True] * 4)
        self.assertEqual([ok(r, 7) for r in ("0x6", "0x0", "0x", "7", 7, None, True, "0x7g")], [False] * 8)
        self.assertEqual([ok(r, "0x7") for r in ("0x7", "0X7", "0x8", "0x07")], [True, True, False, False])

    def test_exactly_n_plus_one_passes(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), canary=("result", "0x7")))
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))
        self.assertEqual(s["evidence_canary"][EVM]["dropped"], [])

    def test_bad_canary_alone_is_doubt(self):
        for name, c in BAD_CANARY.items():
            with self.subTest(canary=name):
                self.fresh()
                s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), canary=c))
                self.assert_doubt(self.env, "run")
                self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])

    def test_bad_canary_then_honest_host(self):
        for name, c in BAD_CANARY.items():
            with self.subTest(canary=name):
                self.fresh()
                s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), canary=c), ahead(f2.Moving(nonces={K2: "0x3"})))
                self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))
                self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])

    def test_rate_limited_canary_is_out_and_doubt(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), canary=("error", {"code": 429, "message": "too many"})))
        self.assert_doubt(self.env, "run")
        self.assertEqual(s["limited_hosts"], ["ev-a.example"])

    def test_every_answer_is_compared_to_the_floor(self):
        """Review F5 (the exact-reference step cut): after a first host passed with 0x7, a host answering 0x8, 0x07
        or more (at or above the floor) passes too and its answers are used; the two canary answers for one read
        do not clash on the tape (F6), and the replay says what the run said."""
        for above in ("0x8", "0x07", "0xffffffff"):
            with self.subTest(answer=above):
                self.fresh()
                s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), fail=(K2,)),
                              host(ahead(f2.Moving(nonces={K2: "0x3"})), canary=("result", above)),
                              "--record", self.fxdir(), out="a/run")
                self.assertEqual(self.cls("r2", K2, "a/run"), ("visible", "resolved", []))
                self.assertEqual(s["evidence_canary"][EVM]["dropped"], [])
                self.fresh()
                self.new_records(self.env)
                self.assertEqual(self.replay(self.env, "b/run", self.fx)[0], 0)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(r2.main(["compare", self.env.path("a", "run"), self.env.path("b", "run")]), 0)

    def test_no_endpoint_evidence_chain_is_doubt(self):
        self.env = self.enterContext(s12b.Env())
        main = rpc.Rpc(endpoints=["https://main-a.example", "https://main-b.example"], pause=0, main=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = self.env.run("run", chain_=main, others={EVM: scan._NoEndpoint("no endpoint")})
        s = self.summary(self.env, "run")
        self.assertEqual((code, s["failed"]), (0, []))
        self.assert_doubt(self.env, "run")
        self.assertEqual(s["evidence_canary"][EVM]["checks"], 0)
        self.assertIn("newest block not read", s["evidence_canary"][EVM]["doubt"])


# ---------------------------------------------------------------- the canary's sender is also a row's key
def tables_with_sender_key():
    t = dict(s12b.TABLES[1])
    t[s12b.B] = s12b.em([s12b.getter_edge(f2.SENDER, s12b.B)])
    return {1: t}


class SenderIsKey(T):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(s12b, "TABLES", tables_with_sender_key())
        p.start()
        self.addCleanup(p.stop)

    def test_sender_key_is_read_as_any_key_and_replays(self):
        self.record_replay(host(f2.Moving()))
        self.assertEqual(self.cls("r2", f2.SENDER, "b/run"), ("visible", "resolved", []))

    def test_defaults_host_never_shows_the_sender_key_as_not_seen(self):
        self.run2(host(f2.Moving(defaults=True)))
        c, st, why = self.cls("r2", f2.SENDER)
        self.assertEqual(st, "not-resolved")
        self.assertIn({"code": "read-failed"}, why)

    def test_row_read_fails_but_canary_passes_replays_the_same(self):
        """The host answers the canary item, but its answer to the row's own nonce read of the same account (same
        method, params and block) is an error: live, the key is read-failed. The replay must say what the live run
        said."""
        fx = self.enterContext(s12b.Env()).path("fx")
        self.run2(host(f2.Moving(), fail=(("eth_getTransactionCount", f2.SENDER),)), None, "--record", fx,
                  out="a/run")
        live = self.cls("r2", f2.SENDER, "a/run")
        self.assertEqual(live[1], "not-resolved")
        self.fresh()
        self.new_records(self.env)
        code, _ = self.replay(self.env, "b/run", fx)
        self.assertEqual(code, 0)
        self.assertEqual(self.cls("r2", f2.SENDER, "b/run"), live)


# ---------------------------------------------------------------- 5: R1, a row alone is the row in a run
class R1(T):
    def files(self, out, rid):
        got = {}
        for sub in ("results", "annotations", "graphs", "evidence"):
            d = json.loads(s12b.read(self.env.path(out, sub, rid + ".json")))
            d.pop("scan_run", None)
            got[sub] = d
        return got

    def hosts(self):
        return (host(f2.Moving(nonces={K2: "0x3"}, defaults=True)),
                ahead(f2.Moving(nonces={K2: "0x3"}, txs=only_at(N - 2))))

    def alone(self, hosts):
        """F2b: each row reads its own evidence head, which moves between rows (and after a drop the next host's head
        is far ahead), so a row read live alone reads another head and names it. R1 on the run's own reads: each row
        replayed alone from the run's recording gives that row's files of the run."""
        fx = self.enterContext(s12b.Env()).path("fx")
        s = self.run2(*hosts, "--record", fx, out="both")
        both = {rid: self.files("both", rid) for rid in ("r1", "r2")}
        for row in s12b.ROWS:
            with self.subTest(row=row["row_id"]):
                self.fresh()
                with open(self.env.rows, "w") as f:
                    json.dump([row], f)
                self.new_records(self.env)
                out = "alone-%s/run" % row["row_id"]
                self.assertEqual(self.replay(self.env, out, fx)[0], 0)
                self.assertEqual(self.files(out, row["row_id"]), both[row["row_id"]])
        return s

    def test_row_alone_equals_row_in_the_run(self):
        s = self.alone(self.hosts())
        self.assertEqual((s["evidence_canary"][EVM]["block"], s["evidence_canary"][EVM]["dropped"]),
                         (TOP, ["ev-a.example"]))   # the defaults host served the pick's block, then failed the canary

    def test_row_alone_equals_row_in_the_run_with_a_canary(self):
        s = self.alone((host(f2.Moving(nonces={K2: "0x3"}, txs=only_at(N - 2)), canary=("result", "0x0")),
                        ahead(f2.Moving(nonces={K2: "0x3"}))))
        self.assertEqual((s["evidence_canary"][EVM]["block"], s["evidence_canary"][EVM]["dropped"]),
                         (N - 2, ["ev-a.example"]))


# ---------------------------------------------------------------- 6: record, replay; old recordings
class Replay(T):
    def test_record_then_replay_with_a_dropped_host_and_look_back(self):
        self.record_replay(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at(N - 3)), canary=("result", "0x6")),
                           ahead(f2.Moving(nonces={K2: "0x3"})))
        self.assertEqual(self.cls("r2", K2, "b/run"), ("visible", "resolved", []))

    def test_record_then_replay_of_a_doubt_run(self):
        for name, ev in (("no tx", host(f2.Moving(nonces={K2: "0x3"}, txs=only_at()))),
                         ("unreadable", host(f2.Moving(nonces={K2: "0x3"}), blocks={hex(TOP): "error"})),
                         ("defaults", host(f2.Moving(nonces={K2: "0x3"}, defaults=True)))):
            with self.subTest(case=name):
                self.fresh()
                self.record_replay(ev)
                self.assert_doubt(self.env, "b/run")

    def test_recording_made_before_f2_is_refused(self):
        """Pre-F2 lines: the evidence reads at "latest" (no block number, no block with transactions, no canary);
        one such stray line in an F2 recording is refused too, on the main chain as well."""
        fx = self.record_replay(host(f2.Moving(nonces={K2: "0x3"})))
        lines = self.fx_lines(self.env, fx)
        pre = [dict(x, block="latest") for x in lines if x["chain"] == EVM and x["params"][1:] != [True]
               and x["params"] != [f2.SENDER]] + [x for x in lines if x["chain"] != EVM]
        stray = lines + [s12b.line("eth_getCode", [K], "0x", chain_=EVM, block="latest")]
        main_latest = lines + [s12b.line("eth_getBalance", [K], "0x1", block="latest")]
        for name, fxl, chains in (("pre-F2", pre, EVM), ("stray", stray, EVM), ("main", main_latest, "eip155:1")):
            with self.subTest(case=name):
                d = self.env.path("old-" + name)
                s12b.write_fx(d, fxl)
                self.fresh()
                self.new_records(self.env)
                code, out = self.replay(self.env, "c-%s/run" % name, d)
                self.assertEqual(code, 1)
                self.assertIn('refused: fixtures hold reads at "latest" on %s' % chains, out)
                self.assertFalse(os.path.exists(self.env.path("c-" + name)))

    def test_head_line_alone_at_latest_is_accepted(self):
        fx = self.record_replay(host(f2.Moving(nonces={K2: "0x3"})))
        heads = [x for x in self.fx_lines(self.env, fx) if x["block"] == "latest"]
        self.assertEqual([(x["chain"], x["method"], x["params"]) for x in heads],      # F2b: the reading's, each row's
                         [(EVM + "#head", "eth_getBlockByNumber", ["latest", False])] +
                         [(EVM + "#row", "eth_getBlockByNumber", ["latest", False, r]) for r in ("r1", "r2")])


# ---------------------------------------------------------------- the review's fixes (F1, F3, F4, F6)
class ReviewFixes(T):
    def test_f1_negative_signature_values_skip_that_transaction(self):
        """r "-0x1" (and s, v, yParity) in a type-0x2 transaction: tx_floor gives None, never raises; in a block,
        that transaction is skipped and the next one is the canary: the reading goes on."""
        good = f2.signed_tx(2, 6)
        bare = {k: v for k, v in good.items() if k != "yParity"}            # v is read only without yParity
        for tx in (dict(good, r="-0x1"), dict(good, s="-0x1"), dict(good, yParity="-0x1"), dict(bare, v="-0x1")):
            with self.subTest(tx={k: tx.get(k) for k in ("r", "s", "v", "yParity")}):
                self.assertIsNone(sigrecover.tx_floor(tx, 0x2105))
        self.assertIsNone(sigrecover.tx_floor(dict(legacy(3, 0x2105), v="-0x1"), 0x2105))
        self.assertIsNone(sigrecover.tx_floor(dict(legacy(3, 0x2105), r="-0x1"), 0x2105))
        bad = dict(f2.signed_tx(2, 9, key=KEY2), r="-0x1")
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=lambda b: [bad, good])))
        self.assertEqual(s["evidence_canary"][EVM]["block"], TOP)
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))

    def test_f3_live_chain_without_a_canary_is_doubt(self):
        """An evidence chain object that is not an rpc.Rpc (no canary to carry): its accounts are read-failed."""
        inner = f2.Moving(nonces={"0x" + "22" * 20: "0x1"})

        class Node:
            latest = True

            def send(self, items):
                _, out = inner([{"id": i, "method": m, "params": p} for i, (m, p) in enumerate(items)])
                if any("error" in x for x in out):
                    raise rpc.RpcError("no")
                return [x["result"] for x in out]
        self.env = self.enterContext(s12b.Env())
        main = rpc.Rpc(endpoints=["https://main-a.example", "https://main-b.example"], pause=0, main=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = self.env.run("run", chain_=main, others={EVM: Node()})
        self.assertEqual((code, self.summary(self.env, "run")["failed"]), (0, []))
        self.assert_doubt(self.env, "run")

    def test_f3_replay_without_the_block_lines_is_never_not_seen(self):
        """A recording whose blocks-with-transactions lines were taken out: the replay stops or is doubt."""
        fx = self.record_replay(host(f2.Moving(nonces={K2: "0x3"})))
        lines = [x for x in self.fx_lines(self.env, fx) if not (x["chain"] == EVM and x["params"][1:] == [True])]
        d = self.env.path("cut")
        s12b.write_fx(d, lines)
        self.fresh()
        self.new_records(self.env)
        code, _ = self.replay(self.env, "c/run", d)
        if code == 0:
            self.assert_doubt(self.env, "c/run")
        else:
            self.assertFalse(os.path.exists(self.env.path("c", "run", "graphs", "r2.json")))

    def test_f4_head_older_than_the_main_block_is_doubt(self):
        """The main block's time is s12b.BLOCK_TS. An evidence head one second older: doubt for that chain, never
        "not seen"; a head at the same second is read."""
        self.run2(host(f2.Moving(nonces={K2: "0x3"}), head_ts=s12b.BLOCK_TS - 1))
        self.assert_doubt(self.env, "run")
        self.fresh()
        self.run2(host(f2.Moving(nonces={K2: "0x3"}), head_ts=s12b.BLOCK_TS - 86400))
        self.assert_doubt(self.env, "run")
        self.fresh()
        self.run2(host(f2.Moving(nonces={K2: "0x3"}), head_ts=s12b.BLOCK_TS))
        self.assertEqual(self.cls("r2", K2), ("visible", "resolved", []))

    def test_f4_stale_head_recorded_then_replayed_is_doubt(self):
        self.record_replay(host(f2.Moving(nonces={K2: "0x3"}), head_ts=s12b.BLOCK_TS - 1))
        self.assert_doubt(self.env, "b/run")


class PilotReport(T):
    """The summary's evidence_canary report fields (source, full_tx_block, end_readable, rows_in_doubt), the
    "all N rows in doubt" line, and F7's block N in the evidence records. No report field changes a figure."""
    ALL = "all 2 rows in doubt: evidence chain %s had no usable host" % EVM

    def test_source_is_the_look_back_depth(self):
        for at, source in ((TOP, scan.ROW_LAG), (N - 4, 4)):
            with self.subTest(at=at):
                self.fresh()
                s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at(at))))
                self.assertEqual(part(s, ("block", "source")), {"block": at, "source": source})
        self.fresh()
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at())))
        self.assertEqual(part(s, ("block", "source")), {"block": None, "source": None})

    def test_full_tx_block(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"})))
        self.assertIs(s["evidence_canary"][EVM]["full_tx_block"], True)
        self.fresh()
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), head_ts=s12b.BLOCK_TS - 1))     # never asked: null
        self.assertIsNone(s["evidence_canary"][EVM]["full_tx_block"])
        for name, blk in (("no transactions field", {"number": hex(N), "hash": "0x" + "55" * 32, "timestamp": "0x1"}),
                          ("hashes only", {"number": hex(N), "hash": "0x" + "55" * 32, "timestamp": "0x1",
                                           "transactions": ["0x" + "ab" * 32, "0x" + "cd" * 32]})):
            with self.subTest(block=name):
                self.fresh()
                blocks = {hex(b): dict(blk, number=hex(b)) for b in range(TOP - 10, N + 1)}
                s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), blocks=blocks))
                self.assert_doubt(self.env, "run")
                self.assertIs(s["evidence_canary"][EVM]["full_tx_block"], False)

    def figures(self, out):
        got = {}
        for rid in ("r1", "r2"):
            for sub in ("results", "annotations", "graphs", "evidence"):
                d = json.loads(s12b.read(self.env.path(out, sub, rid + ".json")))
                d.pop("scan_run", None)
                got[rid, sub] = d
        return got

    def test_end_readable_changes_no_figure(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"})))
        self.assertIs(s["evidence_canary"][EVM]["end_readable"], True)
        same = self.figures("run")
        for name, end in (("gone", "error"), ("other hash", {"number": hex(R1_READ), "hash": "0x" + "99" * 32,
                                                             "timestamp": hex(1765000000 + R1_READ)})):
            with self.subTest(end=name):
                self.fresh()
                s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), end=end))
                self.assertIs(s["evidence_canary"][EVM]["end_readable"], False)
                self.assertIsNone(s["evidence_canary"][EVM]["doubt"])
                self.assertEqual(self.figures("run"), same)
        self.fresh()
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at())))
        self.assertIsNone(s["evidence_canary"][EVM]["end_readable"])        # a chain in doubt: not asked

    def test_end_readable_is_on_the_tape(self):
        fx = self.record_replay(host(f2.Moving(nonces={K2: "0x3"}), end="error"))
        self.assertIs(self.summary(self.env, "b/run")["evidence_canary"][EVM]["end_readable"], False)
        self.assertIn([hex(R1_READ), False], [x["params"] for x in self.fx_lines(self.env, fx) if x["chain"] == EVM
                                        and x["method"] == "eth_getBlockByNumber"])

    def test_rows_in_doubt_and_the_all_rows_line(self):
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"})))
        self.assertEqual(s["evidence_canary"][EVM]["rows_in_doubt"], 0)
        self.assertNotIn("rows in doubt", self.stdout + s12b.read(self.env.path("run", "results.md")))
        self.fresh()
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}), fail=(K2,)))             # K2 alone unread: r2 only
        self.assertEqual(s["evidence_canary"][EVM]["rows_in_doubt"], 1)
        self.assertNotIn("rows in doubt", self.stdout + s12b.read(self.env.path("run", "results.md")))
        self.fresh()
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, txs=only_at())))           # the chain in doubt
        self.assertEqual(s["evidence_canary"][EVM]["rows_in_doubt"], 2)
        self.assertIn(self.ALL, self.stdout)
        self.assertIn(self.ALL, s12b.read(self.env.path("run", "results.md")))

    def test_all_hosts_dropped_counts_its_rows_in_doubt(self):
        """Every host fails the canary: both rows are doubt because of this chain (it had no usable host), though
        the chain itself has a canary (`doubt` null). The first failing read is accounts.py's eth_chainId."""
        s = self.run2(host(f2.Moving(nonces={K2: "0x3"}, defaults=True)))
        self.assert_doubt(self.env, "run")
        self.assertEqual(s["evidence_canary"][EVM]["rows_in_doubt"], 2)
        self.assertIn(self.ALL, self.stdout)

    def test_f7_evidence_cites_block_n(self):
        self.run2(host(f2.Moving(nonces={K2: "0x3"})))
        ann = json.loads(s12b.read(self.env.path("run", "annotations", "r2.json")))[P + K2]
        h = N + 2 - scan.ROW_LAG                         # F2b: r2's head N + 2 less ROW_LAG (review F1)
        self.assertIn({"chain": EVM, "block": h, "read_utc": "2025-12-06T07:10:01Z"}, ann["chains_read"])
        ev = json.loads(s12b.read(self.env.path("run", "evidence", "r2.json")))["evidence"]
        argv = [e["argv"] for e in ev if e["chain"] == EVM and e["argv"][1] in ("nonce", "code", "block")]
        self.assertEqual(len(argv), 3)
        for a in argv:                                   # cast nonce|code <addr> -B h, cast block h: never latest
            self.assertIn(str(h), a)
            self.assertNotIn("latest", a)


class ReviewF6(T):
    """The canary's sender is also a scanned key (r2's)."""
    def setUp(self):
        super().setUp()
        p = mock.patch.object(s12b, "TABLES", tables_with_sender_key())
        p.start()
        self.addCleanup(p.stop)

    def test_f6_upper_case_hex_answer_does_not_clash(self):
        """A host answers the sender's nonce as "0xA" (a quantity, at or above the floor 7): the canary line and the
        row's own read are one read with one answer; no row fails, and the replay is the run."""
        self.record_replay(host(f2.Moving(nonces={f2.SENDER: "0xA"})))
        self.assertEqual(self.cls("r2", f2.SENDER, "a/run"), ("visible", "resolved", []))
        self.assertEqual(self.cls("r2", f2.SENDER, "b/run"), ("visible", "resolved", []))


# ---------------------------------------------------------------- encodings, built here from the EIPs
def _len(n, off):
    if n < 56:
        return bytes([off + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([off + 55 + len(b)]) + b


def rlp(x):
    if isinstance(x, bytes):
        return x if len(x) == 1 and x[0] < 0x80 else _len(len(x), 0x80) + x
    body = b"".join(rlp(i) for i in x)
    return _len(len(body), 0xC0) + body


def ib(i):
    return i.to_bytes((i.bit_length() + 7) // 8, "big")


def sign(z, key, salt):
    k = (key * 31 + salt * 1000003) % ecrecover.N or 1
    rx, ry = f2._affine(ecrecover._mul(k, ecrecover.G + (1,)))
    r = rx % ecrecover.N
    s = pow(k, -1, ecrecover.N) * (int.from_bytes(z, "big") + r * key) % ecrecover.N
    rid = ry & 1
    if s > ecrecover.N // 2:                 # low s, as a node accepts it
        s, rid = ecrecover.N - s, rid ^ 1
    return r, s, rid


def typed(t, nonce, chain_id=0x2105, key=KEY3):
    """EIP-2930 (1), 1559 (2), 4844 (3), 7702 (4): rlp([chain_id, nonce, fees..., gas, to, value, data,
    access_list, (blob fee, blob hashes | authorization list), y_parity, r, s]) after the type byte."""
    to, data = bytes.fromhex("35" * 20), bytes.fromhex("abcd00")
    tx = {"type": hex(t), "chainId": hex(chain_id), "nonce": hex(nonce), "gas": hex(50000), "to": "0x" + to.hex(),
          "value": hex(10 ** 15), "input": "0x" + data.hex(),
          "accessList": [{"address": "0x" + "44" * 20, "storageKeys": ["0x" + "00" * 31 + "01", "0x" + "02" * 32]}]}
    acl = [[bytes.fromhex("44" * 20), [bytes(31) + b"\x01", bytes([2]) * 32]]]
    if t == 1:
        tx["gasPrice"] = hex(3 * 10 ** 9)
        fees = [ib(3 * 10 ** 9)]
    else:
        tx.update(maxPriorityFeePerGas="0x0", maxFeePerGas=hex(2 * 10 ** 9))
        fees = [b"", ib(2 * 10 ** 9)]
    f = [ib(chain_id), ib(nonce)] + fees + [ib(50000), to, ib(10 ** 15), data, acl]
    if t == 3:
        tx.update(maxFeePerBlobGas="0x1", blobVersionedHashes=["0x01" + "cd" * 31, "0x01" + "ef" * 31])
        f += [ib(1), [bytes.fromhex("01" + "cd" * 31), bytes.fromhex("01" + "ef" * 31)]]
    if t == 4:
        tx["authorizationList"] = [{"chainId": "0x0", "address": "0x" + "66" * 20, "nonce": hex(nonce + 1),
                                    "yParity": "0x0", "r": "0x" + "11" * 32, "s": "0x" + "02" * 31}]
        f.append([[b"", bytes.fromhex("66" * 20), ib(nonce + 1), b"", bytes([0x11]) * 32, bytes([2]) * 31]])
    r, s, rid = sign(ecrecover.keccak256(bytes([t]) + rlp(f)), key, t)
    tx.update(r=hex(r), s=hex(s), yParity=hex(rid), v=hex(rid))
    tx["hash"] = "0x" + ecrecover.keccak256(bytes([t]) + rlp(f + [ib(rid), ib(r), ib(s)])).hex()
    return tx


def legacy(nonce, chain_id=None, key=KEY3):
    """Legacy: pre-EIP-155 (v 27/28) when chain_id is None, else EIP-155 (v = 35 + 2 chain_id + y)."""
    base = [ib(nonce), ib(10 ** 9), ib(21000), bytes.fromhex("35" * 20), ib(5), b""]
    r, s, rid = sign(ecrecover.keccak256(rlp(base + ([] if chain_id is None else [ib(chain_id), b"", b""]))), key, 9)
    v = 27 + rid if chain_id is None else 35 + 2 * chain_id + rid
    return {"type": "0x0", "nonce": hex(nonce), "gasPrice": hex(10 ** 9), "gas": hex(21000), "to": "0x" + "35" * 20,
            "value": "0x5", "input": "0x", "v": hex(v), "r": hex(r), "s": hex(s),
            "hash": "0x" + ecrecover.keccak256(rlp(base + [ib(v), ib(r), ib(s)])).hex()}


class Encodings(unittest.TestCase):
    def test_eip155_example(self):
        """EIP-155's own example: key 0x46..46, nonce 9, chain 1; the signed bytes as the EIP prints them."""
        raw = bytes.fromhex("f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a0"
                            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb70330"
                            "4b3800ccf555c9f3dc64214b297fb1966a3b6d83")
        tx = {"type": "0x0", "nonce": "0x9", "gasPrice": hex(20 * 10 ** 9), "gas": hex(21000), "to": "0x" + "35" * 20,
              "value": hex(10 ** 18), "input": "0x", "v": "0x25",
              "r": "0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276",
              "s": "0x67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
              "hash": "0x" + ecrecover.keccak256(raw).hex()}
        self.assertEqual(sigrecover.tx_floor(tx, 1), (address(int("46" * 32, 16)), 10))
        self.assertIsNone(sigrecover.tx_floor(tx, 0x2105))                        # another chain's

    def test_typed_and_legacy_built_from_the_eips(self):
        who = address(KEY3)
        for t in (1, 2, 3, 4):
            with self.subTest(type=t):
                tx = typed(t, 41)
                self.assertEqual(sigrecover.tx_floor(tx, 0x2105), (who, 42))
                self.assertEqual(sigrecover.tx_floor({k: v for k, v in tx.items() if k != "yParity"}, 0x2105),
                                 (who, 42))                                        # a node that gives only v
                self.assertIsNone(sigrecover.tx_floor(tx, 10))                     # another chain's id
                self.assertIsNone(sigrecover.tx_floor(typed(t, 41, chain_id=10), 0x2105))
                self.assertIsNone(sigrecover.tx_floor(dict(tx, value="0x1"), 0x2105))    # not its hash
                self.assertIsNone(sigrecover.tx_floor(dict(tx, hash="0x" + "00" * 32), 0x2105))
        self.assertEqual(sigrecover.tx_floor(legacy(0), 0x2105), (who, 1))        # pre-155: in this chain's block
        self.assertEqual(sigrecover.tx_floor(legacy(7, 0x2105), 0x2105), (who, 8))
        self.assertIsNone(sigrecover.tx_floor(legacy(7, 10), 0x2105))
        self.assertIsNone(sigrecover.tx_floor(dict(legacy(7, 0x2105), v="0x1c"), 0x2105))    # v not its signature

    def test_never_raises_on_junk(self):
        for junk in ({}, {"type": "0x2"}, {"type": "zz"}, dict(typed(2, 1), r="0x"), dict(typed(2, 1), to="0x12"),
                     dict(typed(2, 1), accessList=[{"address": 5}]), dict(typed(4, 1), authorizationList=None),
                     dict(legacy(1, 0x2105), v=None), dict(typed(2, 1), chainId=None), [], "0x", None):
            with self.subTest(junk=str(junk)[:40]):
                self.assertIsNone(sigrecover.tx_floor(junk, 0x2105))


if __name__ == "__main__":
    unittest.main()
