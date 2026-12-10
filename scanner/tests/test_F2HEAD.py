# SPDX-License-Identifier: Apache-2.0
"""An evidence chain's newest block is read once per run, before the first row; every later read on it is at that
block's number (package F2). Recorded runs through scan.py --record with fake hosts that open no socket (test_XNET3's
handler), made-up rows and addresses (test_S12b), run under tools/nonet. The evidence host's head moves on every
"latest" header read, as a live chain's does; before F2 the second account read on it failed its row
("two answers for one read"). The evidence host also serves blocks with their transactions: by default each block
holds one deposit-like system transaction (type 0x7e, unsigned) and one EIP-1559 transaction really signed here by a
made-up key, so the canary's floor (that sender's nonce + 1) comes from a recovered signature."""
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
import accounts  # noqa: E402
import ecrecover  # noqa: E402
import net  # noqa: E402
import r2  # noqa: E402
import scan  # noqa: E402
import sigrecover  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XNET3 as x3  # noqa: E402
from rpc import Rpc, RpcError  # noqa: E402

EVM, K, K2 = s12b.EVM, s12b.K, s12b.K2
HEAD0 = 5000
KEY = 0x1F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A7988      # made up, test only


def _affine(pt):
    x, y, z = pt
    zi = pow(z, -1, ecrecover.P)
    return x * zi * zi % ecrecover.P, y * zi * zi * zi % ecrecover.P


SENDER = ecrecover.pubkey_to_address(b"".join(c.to_bytes(32, "big")
                                              for c in _affine(ecrecover._mul(KEY, ecrecover.G + (1,)))))


def signed_tx(t, nonce, chain_id=0x2105, key=KEY):
    """A transaction of type t (0 to 4) signed by `key` with a made-up deterministic k, as a node's JSON gives it."""
    tx = {"type": hex(t), "nonce": hex(nonce), "gas": hex(21000), "to": "0x" + "35" * 20, "value": "0x1",
          "input": "0x"}
    if t in (0, 1):
        tx["gasPrice"] = hex(10 ** 9)
    if t:
        tx.update(chainId=hex(chain_id), accessList=[{"address": "0x" + "44" * 20, "storageKeys": ["0x" + "00" * 32]}])
    if t >= 2:
        tx.update(maxPriorityFeePerGas="0x1", maxFeePerGas=hex(10 ** 9))
    if t == 3:
        tx.update(maxFeePerBlobGas="0x2", blobVersionedHashes=["0x01" + "ab" * 31])
    if t == 4:
        tx["authorizationList"] = [{"chainId": hex(chain_id), "address": "0x" + "66" * 20, "nonce": "0x0",
                                    "yParity": "0x1", "r": "0x" + "11" * 32, "s": "0x" + "22" * 32}]
    k = (key * 7 + nonce + 13 * t) % ecrecover.N or 1
    rx, ry = _affine(ecrecover._mul(k, ecrecover.G + (1,)))
    r, rid, i = rx % ecrecover.N, ry & 1, sigrecover._int
    if t == 0:
        base = [sigrecover._q(tx[f]) for f in ("nonce", "gasPrice", "gas")] + [bytes.fromhex("35" * 20), b"\x01", b""]
        z = ecrecover.keccak256(sigrecover._rlp(base + [i(chain_id), b"", b""]))
    else:
        z = ecrecover.keccak256(bytes([t]) + sigrecover._rlp(_typed(tx, chain_id)))
    s = pow(k, -1, ecrecover.N) * (int.from_bytes(z, "big") + r * key) % ecrecover.N
    tx.update(r=hex(r), s=hex(s))
    if t == 0:
        tx["v"] = hex(35 + 2 * chain_id + rid)
        signed = sigrecover._rlp(base + [i(35 + 2 * chain_id + rid), i(r), i(s)])
    else:
        tx["yParity"] = tx["v"] = hex(rid)
        signed = bytes([t]) + sigrecover._rlp(_typed(tx, chain_id) + [i(rid), i(r), i(s)])
    tx["hash"] = "0x" + ecrecover.keccak256(signed).hex()
    return tx


def _typed(tx, chain_id):
    """(payload, fields) for a typed tx, by the same field lists as sigrecover (a self-consistency check only)."""
    t = int(tx["type"], 16)
    q, b = sigrecover._q, sigrecover._b
    acl = [[b(a["address"], 20), [b(x, 32) for x in a["storageKeys"]]] for a in tx["accessList"]]
    fees = [q(tx["gasPrice"])] if t == 1 else [q(tx["maxPriorityFeePerGas"]), q(tx["maxFeePerGas"])]
    f = [sigrecover._int(chain_id), q(tx["nonce"])] + fees + [q(tx["gas"]), b(tx["to"], 20), q(tx["value"]),
                                                              b(tx["input"]), acl]
    if t == 3:
        f += [q(tx["maxFeePerBlobGas"]), [b(x, 32) for x in tx["blobVersionedHashes"]]]
    if t == 4:
        f.append([[q(a["chainId"]), b(a["address"], 20), q(a["nonce"]), q(a["yParity"]), q(a["r"]), q(a["s"])]
                  for a in tx["authorizationList"]])
    return f


SYSTEM = {"type": "0x7e", "from": "0x" + "de" * 20, "nonce": "0x0", "hash": "0x" + "7e" * 32, "input": "0x",
          "to": "0x" + "42" * 20, "value": "0x0", "gas": "0xf4240"}      # deposit-like: no signature


class Moving:
    """An evidence node whose head moves one block per "latest" header read. State is the same at every block it
    holds; `oldest` is the first block it still holds (short history), None: every block. `head_fails`: the
    "latest" header read is an error."""

    def __init__(self, nonces=None, oldest=None, head_fails=False, txs=None, defaults=False, drop_canary=False):
        self.n, self.nonces, self.oldest, self.head_fails, self.asked = HEAD0, nonces or {}, oldest, head_fails, []
        self.nonces.setdefault(SENDER, "0x7")             # the signer of the default transaction, nonce 6 + 1
        self.txs = txs or (lambda b: [SYSTEM, signed_tx(2, 6)])    # block number -> its transactions
        self.defaults, self.drop_canary, self.ts0 = defaults, drop_canary, 1765000000

    def __call__(self, payload):
        out = []
        for p in payload:
            m, ps = p["method"], p["params"]
            self.asked.append((m, ps))
            r, err = None, None
            if m == "eth_chainId":
                r = "0x2105"
            elif m == "eth_getBlockByNumber" and ps[0] == "latest":
                if self.head_fails:
                    err = "header not found"
                else:
                    self.n += 1
                    r = {"number": hex(self.n), "hash": "0x%064x" % self.n, "timestamp": hex(self.ts0 + self.n)}
            elif m in ("eth_getBlockByNumber", "eth_getCode", "eth_getTransactionCount"):
                b = int(ps[-1 if m != "eth_getBlockByNumber" else 0], 16)
                if b > self.n or self.oldest is not None and b < self.oldest:
                    err = "missing trie node"
                elif m == "eth_getBlockByNumber":
                    r = {"number": hex(b), "hash": "0x%064x" % b, "timestamp": hex(self.ts0 + b)}
                    if ps[1] is True:
                        r["transactions"] = self.txs(b)
                elif self.drop_canary and ps[0] == SENDER:
                    continue                                    # no answer for the canary item
                else:
                    r = "0x" if m == "eth_getCode" else "0x0" if self.defaults else self.nonces.get(ps[0], "0x0")
            else:
                raise AssertionError(m)
            out.append({"jsonrpc": "2.0", "id": p["id"], "error": {"code": -32000, "message": err}} if err else
                       {"jsonrpc": "2.0", "id": p["id"], "result": r})
        return "json", out


class Marker:
    latest = True        # an evidence chain, for an offline replay's chain set


class F2Head(x3.Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(net, "_dropped", {})
        p.start()
        self.addCleanup(p.stop)
        x3.SERVE["main-a.example"] = x3.SERVE["main-b.example"] = x3.chain_node(s12b.chain())

    def fresh(self):
        """A new process: net counts, stop, limited and dropped sets as at start."""
        for name, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()), ("_dropped", {})):
            setattr(net, name, v)

    def live(self, env, out, *extra, hosts=("ev-a.example",)):
        main = Rpc(endpoints=["https://main-a.example", "https://main-b.example"], pause=0, main=True)
        ev = Rpc(endpoints=["https://%s" % h for h in hosts], pause=0, latest=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = env.run(out, *extra, chain_=main, others={EVM: ev})
        return code, self.summary(env, out)

    def replay(self, env, out, fx):
        with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()):
            code = env.run(out, "--replay", fx, others={EVM: Marker()})
        return code, o.getvalue()

    def summary(self, env, out):
        p = env.path(out, "summary.json")
        return json.loads(s12b.read(p)) if os.path.exists(p) else None

    def node(self, env, out, rid, nid):
        g = json.loads(s12b.read(env.path(out, "graphs", rid + ".json")))
        return {n["id"]: n for n in g["nodes"]}[nid]

    def fx_lines(self, env, fx):
        return [json.loads(x) for x in s12b.read(env.path(fx, "calls.jsonl")).splitlines()]

    def new_records(self, env):
        shutil.rmtree(env.path("records"))
        os.mkdir(env.path("records"))

    # ---------------------------------------------------------------- the fault: fails without F2
    def test_moving_head_recorded_run(self):
        ev = x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"})
        with s12b.Env() as env:
            code, s = self.live(env, "run", "--record", env.path("fx"))
            self.assertEqual((code, s["failed"]), (0, []))
            self.assertEqual([r["state"] for r in s["rows"]], ["scanned", "scanned"])
            self.assertEqual(self.node(env, "run", "r2", s12b.P + K2)["class"], "visible")   # seen on the evidence chain
            k = self.node(env, "run", "r1", s12b.P + K)
            self.assertEqual((k["class"], k["status"]), ("visible", "resolved"))            # nonce 5 on the main chain
            # F2b: one head for the floor (N = HEAD0 + 1), then one per row (heads N + 1, N + 2); review F1: each row
            # reads ROW_LAG = 2 blocks behind its head (r1 at HEAD0, r2 at HEAD0 + 1), the floor from N - 2 down
            heads = [a for a in ev.asked if a == ("eth_getBlockByNumber", ["latest", False])]
            self.assertEqual(len(heads), 3)
            self.assertEqual({ps[-1] for m, ps in ev.asked if m in ("eth_getCode", "eth_getTransactionCount")},
                             {hex(HEAD0), hex(HEAD0 + 1)})
            ev_lines = [x for x in self.fx_lines(env, "fx") if x["chain"] == EVM]
            self.assertEqual({x["block"] for x in ev_lines}, {HEAD0, HEAD0 + 1})
            self.assertEqual(sorted((x["block"], x["params"]) for x in self.fx_lines(env, "fx")
                                    if x["chain"] == EVM + "#row" and x["block"] != "latest"),
                             [(HEAD0, [hex(HEAD0), False, "r1"]), (HEAD0 + 1, [hex(HEAD0 + 1), False, "r2"])])
            self.assertIn(("eth_getBlockByNumber", [hex(HEAD0), False], "0x%064x" % HEAD0),
                          [(x["method"], x["params"], isinstance(x["result"], dict) and x["result"].get("hash")) for x in ev_lines])   # end read: the oldest read block
            self.assertEqual([(x["chain"], x["params"]) for x in self.fx_lines(env, "fx") if x["block"] == "latest"],
                             [(EVM + "#head", ["latest", False]), (EVM + "#row", ["latest", False, "r1"]),
                              (EVM + "#row", ["latest", False, "r2"])])
            canary = s["evidence_canary"][EVM]
            self.assertEqual((canary["block"], canary["dropped"], canary["doubt"]), (HEAD0 - 1, [], None))
            self.assertEqual({k: canary[k] for k in ("source", "full_tx_block", "end_readable", "rows_in_doubt")},
                             {"source": 2, "full_tx_block": True, "end_readable": True, "rows_in_doubt": 0})
            self.assertGreater(canary["checks"], 0)
            self.assertFalse([x for x in ev_lines if SENDER in x["params"]])  # no canary answer under a row's key
            sender = [x for x in self.fx_lines(env, "fx") if x["chain"] == EVM + scan.CANARY_TAPE]
            self.assertEqual(len(sender), canary["checks"])                    # every canary answer, its own line
            self.assertEqual({(x["method"], x["block"], x["params"][0], x["params"][2], x["result"]) for x in sender},
                             {("eth_getTransactionCount", b, "ev-a.example", SENDER, "0x7") for b in (HEAD0, HEAD0 + 1)})
            self.assertIn(("eth_getBlockByNumber", [hex(HEAD0 - 1), True]), ev.asked)
            ann = json.loads(s12b.read(env.path("run", "annotations", "r2.json")))[s12b.P + K2]
            self.assertIn({"chain": EVM, "block": HEAD0 + 1, "read_utc": "2025-12-06T07:10:01Z"}, ann["chains_read"])
            ev = json.loads(s12b.read(env.path("run", "evidence", "r2.json")))["evidence"]
            cited = [r["argv"] for r in ev if r["chain"] == EVM and r["argv"][1] in ("code", "nonce", "block")]
            self.assertEqual(len(cited), 3)                     # review F7: each record names block N, never latest
            self.assertTrue(all(str(HEAD0 + 1) in a and "latest" not in a for a in cited), cited)   # r2's read block

    def test_replay_reproduces_the_live_run(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"})
        with s12b.Env() as env:
            self.assertEqual(self.live(env, "a/run", "--record", env.path("fx"))[0], 0)
            self.fresh()
            self.new_records(env)
            open(self.log, "w").close()
            code, _ = self.replay(env, "b/run", env.path("fx"))
            self.assertEqual(code, 0)
            self.assertEqual(self.sends(), collections.Counter())         # the replay sent nothing
            for sub in ("results", "annotations", "graphs"):
                for rid in ("r1", "r2"):
                    a = json.loads(s12b.read(env.path("a", "run", sub, rid + ".json")))
                    b = json.loads(s12b.read(env.path("b", "run", sub, rid + ".json")))
                    if sub == "results":
                        a["scan_run"] = b["scan_run"] = None
                    self.assertEqual(a, b, (sub, rid))
            with contextlib.redirect_stdout(io.StringIO()) as o:
                self.assertEqual(r2.main(["compare", env.path("a", "run"), env.path("b", "run")]), 0)
            self.assertIn("equal: 2 rows compared", o.getvalue())

    # ---------------------------------------------------------------- doubt, never "not seen"
    def assert_doubt(self, env, out):
        for rid, nid in (("r1", K), ("r2", K2)):
            n = self.node(env, out, rid, s12b.P + nid)
            self.assertEqual(n["status"], "not-resolved", nid)
            self.assertIn({"code": "read-failed"}, n["reasons"], nid)

    def test_failed_head_read_is_not_checked(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"}, head_fails=True)
        with s12b.Env() as env:
            code, s = self.live(env, "a/run", "--record", env.path("fx"))
            self.assertEqual((code, s["failed"]), (0, []))                  # no row fails: its accounts are in doubt
            self.assert_doubt(env, "a/run")
            self.assertIn("eip155:8453: newest block not read", json.dumps(s["log"]))
            ev_lines = [x for x in self.fx_lines(env, "fx") if x["chain"].startswith(EVM)]
            self.assertEqual([(x["chain"], x["block"], x["method"], x["outcome"]) for x in ev_lines],
                             [(EVM + "#head", "latest", "eth_getBlockByNumber", "error")])   # nothing read after it
            self.fresh()
            self.new_records(env)
            self.assertEqual(self.replay(env, "b/run", env.path("fx"))[0], 0)
            self.assert_doubt(env, "b/run")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(r2.main(["compare", env.path("a", "run"), env.path("b", "run")]), 0)

    def test_malformed_head_is_not_checked(self):
        t = scan.Tape(EVM, "latest", s12b.Inner({("eth_getBlockByNumber", json.dumps(["latest", False])): {"x": 1}}),
                      {}, latest=True)
        t.not_before = s12b.BLOCK_TS                  # review F7: without it, doubt before any read
        with self.assertRaisesRegex(RpcError, "newest block not read"):
            accounts.account_class(scan.Tape("eip155:1", s12b.BLOCK, s12b.FakeChain()), K2, others={EVM: t})

    def test_host_without_the_block_moves_to_the_next_host(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"}, oldest=10 ** 9)   # answers the head, holds no state
        x3.SERVE["ev-b.example"] = Moving(nonces={K2: "0x3"})
        x3.SERVE["ev-b.example"].n = 10 ** 6                                     # its head is ahead: holds N
        with s12b.Env() as env:
            code, s = self.live(env, "run", hosts=("ev-a.example", "ev-b.example"))
            self.assertEqual((code, s["failed"]), (0, []))
            self.assertEqual(self.node(env, "run", "r2", s12b.P + K2)["class"], "visible")

    def test_no_host_holds_the_block_is_doubt(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"}, oldest=10 ** 9)
        x3.SERVE["ev-b.example"] = Moving(nonces={K2: "0x3"}, oldest=10 ** 9)
        with s12b.Env() as env:
            code, s = self.live(env, "run", hosts=("ev-a.example", "ev-b.example"))
            self.assertEqual((code, s["failed"]), (0, []))                  # no failed row
            self.assert_doubt(env, "run")

    # ---------------------------------------------------------------- the canary (the package's checks; the tester has its own)
    def test_signed_types_recover_and_others_are_skipped(self):
        for t in range(5):
            self.assertEqual(sigrecover.tx_floor(signed_tx(t, 6), 0x2105), (SENDER, 7), t)
            self.assertIsNone(sigrecover.tx_floor(signed_tx(t, 6), 10), t)          # another chain's
            self.assertIsNone(sigrecover.tx_floor(dict(signed_tx(t, 6), nonce="0x5"), 0x2105), t)   # not its hash
        for t in ("0x7e", "0x6a", "0x5"):
            self.assertIsNone(sigrecover.tx_floor(dict(signed_tx(2, 6), type=t), 0x2105), t)
        self.assertIsNone(sigrecover.tx_floor(SYSTEM, 0x2105))

    def test_defaults_host_with_moving_head_is_doubt(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"}, defaults=True)
        with s12b.Env() as env:
            code, s = self.live(env, "a/run", "--record", env.path("fx"))
            self.assertEqual((code, s["failed"]), (0, []))
            self.assert_doubt(env, "a/run")
            self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])
            self.fresh()
            self.new_records(env)
            self.assertEqual(self.replay(env, "b/run", env.path("fx"))[0], 0)
            self.assert_doubt(env, "b/run")

    def test_defaults_host_then_a_good_host(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"}, defaults=True)
        x3.SERVE["ev-b.example"] = Moving(nonces={K2: "0x3"})
        x3.SERVE["ev-b.example"].n = 10 ** 6
        with s12b.Env() as env:
            code, s = self.live(env, "run", hosts=("ev-a.example", "ev-b.example"))
            self.assertEqual((code, s["failed"]), (0, []))
            self.assertEqual(self.node(env, "run", "r2", s12b.P + K2)["class"], "visible")
            self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])

    def test_canary_missing_from_the_answer_is_doubt(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"}, drop_canary=True)
        with s12b.Env() as env:
            code, s = self.live(env, "run")
            self.assertEqual((code, s["failed"]), (0, []))
            self.assert_doubt(env, "run")
            self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])

    def test_look_back_then_the_bound(self):
        n = HEAD0 + 1
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"},
                                          txs=lambda b: [SYSTEM] + ([signed_tx(0, 6)] if b == n - 3 else []))
        with s12b.Env() as env:
            code, s = self.live(env, "run")
            self.assertEqual((code, s["evidence_canary"][EVM]["block"]), (0, n - 3))
            self.assertEqual(self.node(env, "run", "r2", s12b.P + K2)["class"], "visible")
        self.fresh()
        x3.SERVE["ev-a.example"] = ev = Moving(nonces={K2: "0x3"}, txs=lambda b: [SYSTEM])
        with s12b.Env() as env:
            code, s = self.live(env, "a/run", "--record", env.path("fx"))
            self.assertEqual((code, s["failed"]), (0, []))
            self.assert_doubt(env, "a/run")
            top = n - scan.ROW_LAG                        # review F1: the look-back starts ROW_LAG below the head
            self.assertIn("no ordinary signed transaction in blocks %d to %d" % (top - scan.CANARY_LOOKBACK, top),
                          s["evidence_canary"][EVM]["doubt"])
            fetched = [ps[0] for m, ps in ev.asked if m == "eth_getBlockByNumber" and ps[1:] == [True]]
            self.assertEqual(fetched, [hex(b) for b in range(top, top - scan.CANARY_LOOKBACK - 1, -1)])
            self.fresh()
            self.new_records(env)
            self.assertEqual(self.replay(env, "b/run", env.path("fx"))[0], 0)      # the replay picks the same way
            self.assert_doubt(env, "b/run")

    # ---------------------------------------------------------------- old recordings
    def test_old_recording_with_latest_reads_is_refused(self):
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"})
        with s12b.Env() as env:
            self.assertEqual(self.live(env, "a/run", "--record", env.path("fx"))[0], 0)
            old = [dict(x, block="latest") if x["chain"] == EVM else x for x in self.fx_lines(env, "fx")]
            s12b.write_fx(env.path("old"), old)
            self.fresh()
            self.new_records(env)
            code, out = self.replay(env, "b/run", env.path("old"))
            self.assertEqual(code, 1)
            self.assertIn('refused: fixtures hold reads at "latest" on eip155:8453', out)
            self.assertFalse(os.path.exists(env.path("b", "run")))
            self.assertEqual(os.listdir(env.path("records")), [])

    # ---------------------------------------------------------------- R1: a row in the run is the row alone
    def test_row_in_run_equals_row_alone(self):
        def files(env, out, rid):
            got = {}
            for sub in ("results", "annotations", "graphs", "evidence"):
                d = json.loads(s12b.read(env.path(out, sub, rid + ".json")))
                d.pop("scan_run", None)
                got[sub] = d
            return got
        x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"})
        with s12b.Env() as env:
            self.assertEqual(self.live(env, "both")[0], 0)
            both = {rid: files(env, "both", rid) for rid in ("r1", "r2")}
        for i, row in enumerate(s12b.ROWS):
            self.fresh()
            x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"})          # the same answers, asked afresh
            x3.SERVE["ev-a.example"].n += i     # F2b: the head the row read in the run (one head per row before it)
            with s12b.Env() as env:
                with open(env.rows, "w") as f:
                    json.dump([row], f)
                self.assertEqual(self.live(env, "alone")[0], 0)
                self.assertEqual(files(env, "alone", row["row_id"]), both[row["row_id"]], row["row_id"])

    # ---------------------------------------------------------------- the Tape alone (repro_f2's case)
    def test_tape_reads_the_head_once(self):
        inner = Moving(nonces={"0x" + "22" * 20: "0x1"})

        class Node:
            def send(self, items):
                _, out = inner([{"id": i, "method": m, "params": p} for i, (m, p) in enumerate(items)])
                if any("error" in x for x in out):
                    raise RpcError("no")
                return [x["result"] for x in out]
        other = scan.Tape(EVM, "latest", Node(), {}, latest=True)
        other.not_before = s12b.BLOCK_TS              # review F7: without it, doubt before any read
        main = scan.Tape("eip155:1", s12b.BLOCK, s12b.FakeChain())
        # review F3: a client that is not an rpc.Rpc carries no canary, so nothing it answers is checked: doubt
        # (read-failed), never not-seen; before the fix this asserted ["not-seen", "visible"] through that open path
        for a in ("0x" + "11" * 20, "0x" + "22" * 20):
            with self.assertRaisesRegex(RpcError, "no canary"):
                accounts.account_class(main, a, others={EVM: other})
        self.assertEqual(sum(1 for a in inner.asked if a[1][:1] == ["latest"]), 1)
        self.assertEqual(other.block, HEAD0 + 1)
        self.assertFalse([a for a in inner.asked if a[0] != "eth_getBlockByNumber"])     # no state read went out

    def ev_tape(self, ev):
        x3.SERVE["ev-a.example"] = ev
        t = scan.Tape(EVM, "latest", Rpc(endpoints=["https://ev-a.example"], pause=0, latest=True), {}, latest=True)
        t.not_before = s12b.BLOCK_TS                  # the main block's time (scan.py passes it; review F7)
        return t

    # ---------------------------------------------------------------- review fixes
    def test_malformed_fields_skip_the_transaction(self):        # review F1
        good = signed_tx(2, 6)
        for f, v in (("r", "-0x1"), ("s", "-0x1"), ("yParity", "0x-1"), ("nonce", " 0x6"),
                     ("chainId", "0x_2105"), ("hash", None), ("input", "0x1"), ("type", "-0x2"), ("to", 5)):
            self.assertIsNone(sigrecover.tx_floor(dict(good, **{f: v}), 0x2105), f)
        for f, v in (("v", "-0x1"), ("r", "-0x1"), ("gasPrice", "0x")):
            self.assertIsNone(sigrecover.tx_floor(dict(signed_tx(0, 6), **{f: v}), 0x2105), f)
        t = self.ev_tape(Moving(txs=lambda b: [dict(signed_tx(2, 5), r="-0x1"), signed_tx(2, 6)]))
        t.pin_head()
        self.assertEqual((t.failed, t.floor), (None, {"block": HEAD0 - 1, "floor": 7}))   # the next tx gives it
        t = self.ev_tape(Moving())
        with mock.patch.object(sigrecover, "tx_floor", side_effect=OverflowError("boom")):
            t.pin_head()                                              # any exception of the pick: that chain's doubt
        self.assertIn("no canary (OverflowError: boom)", t.failed)
        with self.assertRaises(RpcError):
            t.batch([("eth_getCode", ["0x" + "22" * 20])])

    def test_sigrecover_loads_nothing_outside_the_scanner(self):     # review F2
        self.assertNotIn("pqs_attestation_proofread", sys.modules)
        self.assertTrue(all("attestation" not in (getattr(m, "__file__", None) or "") and
                            "vault-evm" not in (getattr(m, "__file__", None) or "") for m in list(sys.modules.values())))

    def test_head_older_than_the_main_block_is_doubt(self):         # review F4
        ev = x3.SERVE["ev-a.example"] = Moving(nonces={K2: "0x3"})
        ev.ts0 = s12b.BLOCK_TS - 86400 - HEAD0                       # its newest block: a day before the main block
        with s12b.Env() as env:
            code, s = self.live(env, "run")
            self.assertEqual((code, s["failed"]), (0, []))
            self.assert_doubt(env, "run")
            c = s["evidence_canary"][EVM]
            self.assertIn("is older than the main block", c["doubt"])
            self.assertEqual((c["full_tx_block"], c["end_readable"], c["rows_in_doubt"]), (None, None, 2))
            self.assertFalse([a for a in ev.asked if a[0] != "eth_getBlockByNumber" or a[1][0] != "latest"])
            self.assertIn("all 2 rows in doubt: evidence chain eip155:8453 had no usable host",
                          s12b.read(env.path("run", "results.md")))

    def test_canary_sender_scanned_and_upper_case_hex(self):        # review F6
        t = self.ev_tape(Moving(nonces={SENDER: "0xA"}))
        main = scan.Tape("eip155:1", s12b.BLOCK, s12b.FakeChain())
        self.assertEqual(accounts.account_class(main, SENDER, others={EVM: t})["class"], "visible")
        k = scan._fkey(EVM, t.row_block, "eth_getTransactionCount", [SENDER])      # F2b: at the row's head
        self.assertEqual(t.recorded[k]["result"], "0xA")             # the row's read, as the host gave it
        canary = [x for x in t.recorded.values() if x["chain"] == EVM + scan.CANARY_TAPE]
        self.assertEqual({x["result"] for x in canary}, {"0xA"})     # the canary's, each under its own key
        self.assertEqual(len(canary), len(t.inner.canary_log))

    def test_every_answer_is_compared_to_the_floor(self):           # review F5: no exact reference after a pass
        t = self.ev_tape(Moving(nonces={SENDER: "0x9"}))
        t.pin_head()
        t.batch([("eth_getCode", ["0x" + "22" * 20])])
        self.assertEqual(t.inner.canary[0][2], 7)                    # still the floor, not the first answer "0x9"


if __name__ == "__main__":
    unittest.main()
