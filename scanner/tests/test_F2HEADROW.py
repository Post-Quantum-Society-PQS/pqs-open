# SPDX-License-Identifier: Apache-2.0
"""One evidence head per ROW (package F2b; review 09, findings 1 to 3). Each row reads each evidence chain's
newest block at its first read there and reads that row's accounts at that number; the reading's own head (read once,
before the first row) only gives the floor, whose block must not be older than the main block; the floor's canary
rides at each row's block. Recorded runs through scan.py with fake hosts that open no socket (test_XNET3's handler),
made-up rows and addresses (test_S12b), run under tools/nonet. The evidence host is test_F2HEAD.Moving, here made to
jump `step` blocks per head read and to keep only the newest `keep` blocks' state (a short history), so a block
pinned once per reading is gone by the next row. Also: r2's exposure sentence, "X of the Y routes in Table A whose
reads all succeeded" (finding 2)."""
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
import net  # noqa: E402
import r2  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402

EVM, K, K2, P = s12b.EVM, s12b.K, s12b.K2, s12b.P
HEAD0, STEP, KEEP, LAG = f2.HEAD0, 50, 12, scan.ROW_LAG
# four rows: r3 and r4 are r1's and r2's targets again, so a run of many holds each target twice
ROWS4 = s12b.ROWS + [dict(s12b.ROWS[0], row_id="r3"), dict(s12b.ROWS[1], row_id="r4")]


class Jumping(f2.Moving):
    """test_F2HEAD.Moving whose head jumps `step` blocks per "latest" read and which holds only its newest `keep`
    blocks (state and blocks alike): a short history. `script`: head read i (0 = the reading's, 1 = the first row's,
    ...) answers "error", "malformed" (no number) or "low" (a number far below the reading's head) instead; with
    "old", "header-error" or "header-malformed" every header read of a numbered block until the next head read
    answers a time before the main block, an error, or no hash instead (the row's read block, review F1)."""

    def __init__(self, step=STEP, keep=KEEP, script=None, **kw):
        super().__init__(**kw)
        self.step, self.keep, self.script, self.heads, self.pending = step, keep, script or {}, 0, None

    def __call__(self, payload):
        latest = [p for p in payload if p["method"] == "eth_getBlockByNumber" and p["params"][0] == "latest"]
        if not latest:
            hdr = len(payload) == 1 and payload[0]["method"] == "eth_getBlockByNumber" and payload[0]["params"][1] is False
            if not (hdr and self.pending):
                return super().__call__(payload)
            p = payload[0]
            if self.pending == "header-error":
                return "json", [{"jsonrpc": "2.0", "id": p["id"], "error": {"code": -32000, "message": "no block"}}]
            kind, out = super().__call__(payload)
            r = out[0].get("result")
            if r is not None:
                r = dict(r, timestamp=hex(s12b.BLOCK_TS - 1)) if self.pending == "old" else {"number": r["number"]}
            return kind, [dict(out[0], result=r)]
        assert len(payload) == 1, payload               # a head read goes alone (scan.Tape._head_read)
        i, self.heads = self.heads, self.heads + 1
        how, p = self.script.get(i), payload[0]
        self.pending = how if how in ("old", "header-error", "header-malformed") else None
        if how == "error":
            return "json", [{"jsonrpc": "2.0", "id": p["id"], "error": {"code": -32000, "message": "no head"}}]
        self.n += self.step - 1                          # Moving adds the last one
        kind, out = super().__call__(payload)
        self.oldest = self.n - self.keep + 1
        r = out[0]["result"]
        if how == "malformed":
            r = {"hash": r["hash"]}
        elif how == "low":
            r = dict(r, number=hex(HEAD0 - 100), timestamp=r["timestamp"])
        return kind, [dict(out[0], result=r)]


class T(x3.Base):
    live, replay, summary, node, fx_lines, new_records, fresh, assert_doubt = (
        f2.F2Head.live, f2.F2Head.replay, f2.F2Head.summary, f2.F2Head.node, f2.F2Head.fx_lines,
        f2.F2Head.new_records, f2.F2Head.fresh, f2.F2Head.assert_doubt)

    def setUp(self):
        super().setUp()
        for name, v in (("_dropped", {}), ("MAX_TOTAL", 2000), ("MAX_PER_HOST", 1000)):
            p = mock.patch.object(net, name, v)
            p.start()
            self.addCleanup(p.stop)
        x3.SERVE["main-a.example"] = x3.SERVE["main-b.example"] = x3.chain_node(s12b.chain())

    def env(self, rows=None):
        env = self.enterContext(s12b.Env())
        if rows is not None:
            with open(env.rows, "w") as f:
                json.dump(rows, f)
        return env

    def files(self, env, out, rid):
        got = {}
        for sub in ("results", "annotations", "graphs", "evidence"):
            d = json.loads(s12b.read(env.path(out, sub, rid + ".json")))
            d.pop("scan_run", None)
            got[sub] = d
        return got

    def ev_block(self, env, out, rid, key):
        """The evidence chain's block this row's account was read at (its chains_read entry)."""
        ann = json.loads(s12b.read(env.path(out, "annotations", rid + ".json")))[P + key]
        return next(c["block"] for c in ann["chains_read"] if c["chain"] == EVM)

    def cls(self, env, out, rid, key):
        n = self.node(env, out, rid, P + key)
        return n["class"], n["status"], n["reasons"]


# ---------------------------------------------------------------- 1: a head per row, on the tape and in the replay
class HeadPerRow(T):
    def test_head_lines_per_row_and_the_replay_takes_each(self):
        ev = x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
        env = self.env(ROWS4)
        code, s = self.live(env, "a/run", "--record", env.path("fx"))
        self.assertEqual((code, s["failed"]), (0, []))
        lines = self.fx_lines(env, "fx")
        heads = [(x["chain"], x["params"]) for x in lines if x["block"] == "latest"]
        self.assertEqual(heads, [(EVM + "#head", ["latest", False])] +
                         [(EVM + "#row", ["latest", False, r]) for r in ("r1", "r2", "r3", "r4")])
        self.assertEqual(ev.heads, 5)                     # the cost: one for the floor, one per row that reads there
        hdr = [x for x in lines if x["chain"] == EVM + "#row" and x["block"] != "latest"]
        self.assertEqual(len(hdr), 4)                     # and (review F1) one header of the block each row reads at
        n = [HEAD0 + STEP * (i + 2) - LAG for i in range(4)]   # row i's head less LAG (the reading's is HEAD0 + STEP)
        self.assertEqual(sorted((x["block"], x["params"]) for x in hdr),
                         [(b, [hex(b), False, r]) for b, r in zip(n, ("r1", "r2", "r3", "r4"))])
        self.assertEqual([self.ev_block(env, "a/run", rid, k) for rid, k in (("r1", K), ("r2", K2), ("r3", K),
                                                                            ("r4", K2))], n)
        state = {x["block"] for x in lines if x["chain"] == EVM and x["method"] in scan.STATE_METHODS}
        self.assertEqual(state, set(n))                   # every state read at its row's own number
        canary = {x["block"] for x in lines if x["chain"] == EVM + scan.CANARY_TAPE}
        self.assertEqual(canary, set(n))                  # the floor rides at each row's block
        self.fresh()
        self.new_records(env)
        open(self.log, "w").close()
        code, _ = self.replay(env, "b/run", env.path("fx"))
        self.assertEqual((code, sum(self.sends().values())), (0, 0))
        with contextlib.redirect_stdout(io.StringIO()) as o:
            self.assertEqual(r2.main(["compare", env.path("a", "run"), env.path("b", "run")]), 0)
        self.assertIn("equal: 4 rows compared", o.getvalue())
        for rid, k in (("r2", K2), ("r4", K2)):
            self.assertEqual(self.ev_block(env, "b/run", rid, k), self.ev_block(env, "a/run", rid, k))

    def test_a_replay_without_a_rows_head_line_is_a_missing_read(self):
        x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
        env = self.env()
        self.assertEqual(self.live(env, "a/run", "--record", env.path("fx"))[0], 0)
        lines = [x for x in self.fx_lines(env, "fx") if x["params"] != ["latest", False, "r2"]]
        s12b.write_fx(env.path("cut"), lines)
        self.fresh()
        self.new_records(env)
        code, out = self.replay(env, "b/run", env.path("cut"))
        self.assertEqual(code, 1)
        self.assertIn('missing read: ["%s#row", "latest", "eth_getBlockByNumber", ["latest", false, "r2"]]' % EVM, out)
        self.assertEqual(os.listdir(env.path("records")), [])          # no row written from a default

    def test_a_dropped_host_stays_dropped_for_later_rows(self):
        a = x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"}, defaults=True)    # fails the floor at r1
        b = x3.SERVE["ev-b.example"] = Jumping(nonces={K2: "0x3"})
        b.n = 10 ** 6
        env = self.env()
        code, s = self.live(env, "run", hosts=("ev-a.example", "ev-b.example"))
        self.assertEqual((code, s["failed"], s["evidence_canary"][EVM]["dropped"]), (0, [], ["ev-a.example"]))
        self.assertEqual(a.heads, 2)                      # the reading's head and r1's; r2's went to b only
        self.assertEqual(self.cls(env, "run", "r2", K2)[0], "visible")


# ---------------------------------------------------------------- 2: a moving head with a short history
class ShortHistory(T):
    def test_each_row_reads_at_its_own_head_and_is_read(self):
        """The host keeps 12 blocks and its head moves 50 per head read: the reading's head is gone before the first
        row reads. F2 read every row at it (all read-failed); now each row reads at its own head and is read."""
        x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
        env = self.env(ROWS4)
        code, s = self.live(env, "run")
        self.assertEqual((code, s["failed"]), (0, []))
        for rid, key, cls in (("r1", K, "visible"), ("r2", K2, "visible"), ("r3", K, "visible"),
                              ("r4", K2, "visible")):
            with self.subTest(row=rid):
                self.assertEqual(self.cls(env, "run", rid, key), (cls, "resolved", []))
        c = s["evidence_canary"][EVM]
        self.assertEqual((c["doubt"], c["dropped"], c["rows_in_doubt"]), (None, [], 0))
        self.assertIs(c["end_readable"], False)           # the reading's head itself was gone by the end
        blocks = {self.ev_block(env, "run", rid, k) for rid, k in (("r1", K), ("r2", K2), ("r3", K), ("r4", K2))}
        self.assertEqual(len(blocks), 4)                  # each row its own number

    def test_reading_every_row_at_the_readings_head_would_fail(self):
        """The same host, read the F2 way (every row at the reading's head): the row's accounts there are gone, so a
        read at that block is an error on this host. The fixture shows why the order was given."""
        ev = Jumping(nonces={K2: "0x3"})
        x3.SERVE["ev-a.example"] = ev
        t = scan.Tape(EVM, "latest", rpc.Rpc(endpoints=["https://ev-a.example"], pause=0, latest=True), {},
                      latest=True)
        t.pin_head(not_before=s12b.BLOCK_TS)
        t.new_row("r1")
        t.batch([("eth_getCode", [K2])])                  # r1's head moves the host on by STEP
        with self.assertRaises(rpc.RpcError):
            t.inner.send([("eth_getCode", [K2, hex(t.block)])])


    def test_no_main_block_time_is_doubt(self):
        """Review F7: an evidence chain pinned with no main-block time to check against is in doubt (every read
        fails), never read unchecked; so is a row whose tape has lost it."""
        x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
        def tape():
            return scan.Tape(EVM, "latest", rpc.Rpc(endpoints=["https://ev-a.example"], pause=0, latest=True), {},
                             latest=True)
        t = tape()
        t.pin_head()
        self.assertIn("no main-block time", t.failed)
        t.new_row("r1")
        with self.assertRaises(rpc.RpcError):
            t.batch([("eth_getCode", [K2])])
        t = tape()
        t.pin_head(not_before=s12b.BLOCK_TS)
        self.assertIsNone(t.failed)
        t.not_before = None
        t.new_row("r1")
        with self.assertRaisesRegex(rpc.RpcError, "no main-block time"):
            t.batch([("eth_getCode", [K2])])


class Lagging(f2.Moving):
    """Review F1's case: one host behind a load balancer; each head read comes
    from a backend one block ahead of the one that answers the next request."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.lag = False

    def __call__(self, payload):
        if any(p["method"] == "eth_getBlockByNumber" and p["params"][0] == "latest" for p in payload):
            kind, out = super().__call__(payload)
            self.n -= 1
            self.lag = True
            out[0]["result"].update(number=hex(self.n + 1), hash="0x%064x" % (self.n + 1),
                                    timestamp=hex(self.ts0 + self.n + 1))
            return kind, out
        got = super().__call__(payload)
        if self.lag:
            self.n, self.lag = self.n + 1, False
        return got


class LaggingBackend(T):
    def test_one_request_a_block_behind_drops_no_host(self):
        """F2b put the canary at the row's newest block: the lagging backend errored on it and the only host was
        dropped (both rows read-failed). Reading ROW_LAG blocks behind the head, it answers."""
        x3.SERVE["ev-a.example"] = Lagging(nonces={K2: "0x3"})
        env = self.env()
        code, s = self.live(env, "run")
        c = s["evidence_canary"][EVM]
        self.assertEqual((code, c["dropped"], c["doubt"], c["rows_in_doubt"]), (0, [], None, 0))
        self.assertGreater(c["checks"], 0)
        self.assertEqual(self.cls(env, "run", "r1", K), ("visible", "resolved", []))
        self.assertEqual(self.cls(env, "run", "r2", K2), ("visible", "resolved", []))


# ---------------------------------------------------------------- 3: R1 with a moving head
class RowAlone(T):
    def test_row_alone_equals_row_in_a_run_of_many(self):
        x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
        env = self.env(ROWS4)
        self.assertEqual(self.live(env, "many", "--record", env.path("fx"))[0], 0)
        many = {r["row_id"]: self.files(env, "many", r["row_id"]) for r in ROWS4}
        for i, row in enumerate(ROWS4):
            with self.subTest(row=row["row_id"], how="live"):
                self.fresh()
                ev = x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
                ev.n += STEP * i            # the row's own head is the one it read in the run
                alone = self.env([row])
                code, s = self.live(alone, "alone")
                # review F5: live, with a moving head and the canary on (checked, passed, no host dropped)
                c = s["evidence_canary"][EVM]
                self.assertEqual((code, c["dropped"], c["doubt"]), (0, [], None))
                self.assertGreater(c["checks"], 0)
                self.assertEqual(self.files(alone, "alone", row["row_id"]), many[row["row_id"]])
            with self.subTest(row=row["row_id"], how="replayed alone from the run's recording"):
                self.fresh()
                with open(env.rows, "w") as f:
                    json.dump([row], f)
                self.new_records(env)
                out = "alone-%s/run" % row["row_id"]
                self.assertEqual(self.replay(env, out, env.path("fx"))[0], 0)
                self.assertEqual(self.files(env, out, row["row_id"]), many[row["row_id"]])


# ---------------------------------------------------------------- 4: a row's own head fails closed
class RowHeadDoubt(T):
    def test_each_bad_row_head_fails_that_rows_chain_only(self):
        for how in ("error", "malformed", "low", "old", "header-error", "header-malformed"):
            with self.subTest(how=how):
                self.fresh()
                x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"}, script={2: how, 3: how})   # r2's head,
                # asked twice (rpc.Rpc's second try)
                env = self.env()
                code, s = self.live(env, "a/run", "--record", env.path("fx"))
                self.assertEqual((code, s["failed"]), (0, []))
                self.assertEqual(self.cls(env, "a/run", "r1", K), ("visible", "resolved", []))
                n = self.node(env, "a/run", "r2", P + K2)
                self.assertEqual(n["status"], "not-resolved")                       # never not-seen as an answer
                self.assertIn({"code": "read-failed"}, n["reasons"])
                b = HEAD0 + 3 * STEP - LAG                   # r2's read block
                pre = "row r2: block to read not usable ("
                why = {"error": pre + "all endpoints failed", "malformed": pre + "newest block: not a block header",
                       "low": pre + "block %d (newest - %d) is below the canary's block" % (HEAD0 - 100 - LAG, LAG),
                       "old": pre + "block %d is older than the main block" % b,
                       "header-error": pre + "all endpoints failed",
                       "header-malformed": pre + "block %d: not its block header" % b}
                self.assertIn(why[how], json.dumps(s["log"]))
                c = s["evidence_canary"][EVM]
                self.assertEqual((c["doubt"], c["dropped"], c["rows_in_doubt"]), (None, [], 1))
                state = {x["params"][0] for x in self.fx_lines(env, "fx") if x["chain"] == EVM
                         and x["method"] in scan.STATE_METHODS}
                self.assertNotIn(K2, state)                # nothing read for r2 on the chain after its head
                self.fresh()
                self.new_records(env)
                self.assertEqual(self.replay(env, "b/run", env.path("fx"))[0], 0)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(r2.main(["compare", env.path("a", "run"), env.path("b", "run")]), 0)


# ---------------------------------------------------------------- 5: the floor's own block (finding 3)
class FloorBlock(T):
    def run_floor(self, tx_at):
        """Head 3 s after the main block, 1 s blocks; an ordinary signed transaction only in block N - tx_at."""
        x3.SERVE["ev-a.example"] = ev = f2.Moving(nonces={K2: "0x3"},
                                                   txs=lambda b: [f2.SYSTEM] + ([f2.signed_tx(2, 6)]
                                                                                if b == HEAD0 + 1 - tx_at else []))
        ev.ts0 = s12b.BLOCK_TS + 3 - (HEAD0 + 1)          # block N's time: the main block's + 3 s
        env = self.env()
        code, s = self.live(env, "run")
        self.assertEqual((code, s["failed"]), (0, []))
        return env, s["evidence_canary"][EVM]

    def test_a_floor_older_than_the_main_block_is_not_used(self):
        env, c = self.run_floor(5)                          # N - 5: 2 s before the main block
        self.assertIsNone(c["block"])
        self.assertIn("no canary, block %d is older than the main block" % (HEAD0 + 1 - 4), c["doubt"])
        self.assert_doubt(env, "run")

    def test_a_floor_at_the_main_blocks_time_is_used(self):
        env, c = self.run_floor(3)                          # N - 3: the main block's own time, not before it
        self.assertEqual((c["block"], c["source"], c["doubt"]), (HEAD0 + 1 - 3, 3, None))
        self.assertEqual(self.cls(env, "run", "r2", K2), ("visible", "resolved", []))


# ---------------------------------------------------------------- 6: F2's recordings are refused
class OldRecordings(T):
    def test_a_recording_with_one_head_per_reading_is_refused(self):
        x3.SERVE["ev-a.example"] = Jumping(nonces={K2: "0x3"})
        env = self.env()
        self.assertEqual(self.live(env, "a/run", "--record", env.path("fx"))[0], 0)
        # as F2 wrote it: its one head line under the chain's own name, no row's head
        f2_lines = [dict(x, chain=EVM) if x["chain"] == EVM + "#head" else x for x in self.fx_lines(env, "fx")
                    if x["chain"] != EVM + "#row"]
        s12b.write_fx(env.path("f2"), f2_lines)
        self.fresh()
        self.new_records(env)
        code, out = self.replay(env, "b/run", env.path("f2"))
        self.assertEqual(code, 1)
        self.assertIn('refused: fixtures hold reads at "latest" on %s (recorded before F2b\'s head per row); record '
                      'again' % EVM, out)
        self.assertFalse(os.path.exists(env.path("b")))
        self.assertEqual(os.listdir(env.path("records")), [])


# ---------------------------------------------------------------- 7: r2's exposure sentence (finding 2)
def frow(line="1 key", exposed=True, failed=False):
    return {"line": line, "col": r2.A_COLS[0], "exposed": exposed, "no_delay": True, "tv": False, "hb": False,
            "read_failed": failed, "keyless": False}


def sentence(rows):
    f = r2.floor_tally(rows, len(rows), 0)
    doc = {"floor": dict(f, notes=[]), "rows": len(rows), "block": 1, "not_read": 0, "rows_read": len(rows),
           "limited_hosts": [], "dropped_hosts": []}
    return f, next(x for x in r2.floor_markdown(doc) if x.startswith("On at least"))


class ExposureSentence(unittest.TestCase):
    def test_x_of_y_routes_whose_reads_all_succeeded(self):
        f, line = sentence([frow(), frow(exposed=False), frow(failed=True), frow(exposed=False, failed=True),
                            frow(line=r2.FLOOR_LINES[1], exposed=False)])
        self.assertEqual((f["exposed_all_read"], f["table_a_all_read"], f["failed_read"]), (1, 2, 2))
        self.assertEqual(line, "On at least 1 of the 2 routes in Table A whose reads all succeeded, every key is "
                               "exposed (seen on a chain read). A key not seen may still be exposed on a chain not "
                               "read.")

    def test_every_read_failed_is_0_of_0(self):
        f, line = sentence([frow(failed=True)] * 16)
        self.assertEqual((f["exposed_all_read"], f["table_a_all_read"]), (0, 0))
        self.assertTrue(line.startswith("On at least 0 of the 0 routes in Table A whose reads all succeeded"), line)

    def test_a_failed_read_never_raises_the_share(self):
        """Adding a row with a failed read to Table A changes neither X nor Y (the old X / Table A share fell)."""
        base = [frow(), frow(exposed=False)]
        for extra in (frow(failed=True), frow(exposed=False, failed=True)):
            with self.subTest(extra=extra["exposed"]):
                f0, f1 = sentence(base)[0], sentence(base + [extra])[0]
                self.assertEqual((f1["exposed_all_read"], f1["table_a_all_read"]),
                                 (f0["exposed_all_read"], f0["table_a_all_read"]))

    def test_the_old_field_is_gone(self):
        self.assertNotIn("every_key_exposed", sentence([frow()])[0])     # no consumer can print the old X


if __name__ == "__main__":
    unittest.main()
