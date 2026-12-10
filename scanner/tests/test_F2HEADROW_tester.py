# SPDX-License-Identifier: Apache-2.0
"""The per-row evidence head (scan.Tape.new_row, _row_pin, _head_read, _no_canary), the floor's block time check
(scan.Tape._pick_floor) and line B's X of Y (r2.floor_tally, floor_markdown), tried to break (package F2b, tier A;
independent tester). Fake hosts open no socket (test_XNET3's handler), rows and addresses are made up (test_S12b),
run under tools/nonet.
Core rule: a failed, malformed, stale, future or below-floor row head is doubt for that row (read-failed), never
"not seen"; a row read alone with the same answers gives the files it gives in a run (R1)."""
import itertools
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "exposure-scanner"))
sys.path.insert(0, HERE)
import test_F2HEAD as f2  # noqa: E402
import test_F2HEAD_tester as ft  # noqa: E402   (helpers only: host, ahead)
import test_F2HEADROW as hr  # noqa: E402       (helpers only: T, Jumping, ROWS4)
import test_S12b as s12b  # noqa: E402
import test_XNET3 as x3  # noqa: E402
import r2  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402

EVM, K, K2, P = s12b.EVM, s12b.K, s12b.K2, s12b.P
H = f2.HEAD0                                     # Fixed's head (step 0): the reading's head and every row's
LAG = scan.ROW_LAG                               # F2b review F1: a row reads at its head - 2; the floor's look-back
#                                                  starts there too, so with a transaction in every block the floor is H - 2


class Fixed(f2.Moving):
    """test_F2HEAD.Moving whose head moves `step` blocks per "latest" read (0: never moves), keeping only the newest
    `keep` blocks if set. `mode`, while set, rewrites every head answer: "error", or a function of the header. `reqs`:
    every request, as its methods and params (to see what rode with a head or end read). `hdr`, while set, rewrites
    the answer to a numbered header read without transactions (the read point's own header, the end check): "error",
    or a function of (block number, header)."""

    def __init__(self, step=0, keep=None, **kw):
        super().__init__(**kw)
        self.step, self.keep, self.mode, self.hdr, self.reqs, self.heads = step, keep, None, None, [], 0

    def __call__(self, payload):
        self.reqs.append([(p["method"], p["params"]) for p in payload])
        if not any(p["method"] == "eth_getBlockByNumber" and p["params"][0] == "latest" for p in payload):
            kind, out = super().__call__(payload)
            if self.hdr is not None:
                q = {p["id"]: p for p in payload}
                for i, x in enumerate(out):
                    p = q[x["id"]]
                    if p["method"] == "eth_getBlockByNumber" and p["params"][1] is False:
                        out[i] = ({"jsonrpc": "2.0", "id": x["id"], "error": {"code": -32000, "message": "no header"}}
                                  if self.hdr == "error" else
                                  dict(x, result=self.hdr(int(p["params"][0], 16), x["result"])) if "result" in x
                                  else x)
            return kind, out
        self.heads += 1
        if self.mode == "error":
            return "json", [{"jsonrpc": "2.0", "id": p["id"], "error": {"code": -32000, "message": "no head"}}
                            for p in payload]
        self.n += self.step - 1                          # Moving adds the last one
        kind, out = super().__call__(payload)
        if self.keep:
            self.oldest = self.n - self.keep + 1
        if callable(self.mode):
            out = [dict(x, result=self.mode(x["result"])) if isinstance(x.get("result"), dict) else x for x in out]
        return kind, out


def at(**f):
    """A head rewrite: the header with fields replaced (ints as quantities)."""
    return lambda r: dict(r, **{k: hex(v) if isinstance(v, int) else v for k, v in f.items()})


class T(hr.T):
    def tape(self, *nodes):
        """An evidence Tape over hosts ev-a (, ev-b), its reading's head and floor read (not_before: the main block)."""
        for name, node in zip("ab", nodes):
            x3.SERVE["ev-%s.example" % name] = node
        inner = rpc.Rpc(endpoints=["https://ev-%s.example" % n for n in "ab"[:len(nodes)]], pause=0, latest=True)
        t = scan.Tape(EVM, "latest", inner, {}, latest=True)
        t.pin_head(not_before=s12b.BLOCK_TS)
        return t

    def run_rows(self, rows, hosts, out="run", *extra, env=None):
        env = env or self.env(rows)
        if env is not None and rows is not None:
            with open(env.rows, "w") as f:
                json.dump(rows, f)
        for name, node in zip("ab", hosts):
            x3.SERVE["ev-%s.example" % name] = node
        code, s = self.live(env, out, *extra, hosts=tuple("ev-%s.example" % n for n in "ab"[:len(hosts)]))
        self.assertEqual((code, s["failed"]), (0, []))
        return env, s


# ---------------------------------------------------------------- 1: a row's own head, at the Tape
class RowHead(T):
    def test_each_bad_row_head_is_doubt_and_the_next_row_reads(self):
        """Smallest inputs, one row head each; the floor is block H (the reading's head). A bad head: the row's read
        raises RpcError (read-failed), no state read is sent, and the next row reads at its own good head."""
        cases = {"error": ("error", "not usable"),
                 "malformed": (lambda r: {"hash": r["hash"]}, "not a block header"),
                 "number not a quantity": (at(number="0x"), "not a block header"),
                 # the head's own time is not checked since review F1: the read block's header is (ReadPoint)
                 "head time 1 s older than the main block": (at(timestamp=s12b.BLOCK_TS - 1), None),
                 "one below the floor's block": (at(number=H - 1), "below the canary's block %d" % (H - LAG)),
                 "far below the floor's block": (at(number=0), "below the canary's block"),
                 "at the main block's time": (at(timestamp=s12b.BLOCK_TS), None),
                 "at the floor's block": (at(number=H), None)}   # point H - 2
        for how, (mode, why) in cases.items():
            with self.subTest(how=how):
                self.fresh()
                ev = Fixed(nonces={K2: "0x3"})
                t = self.tape(ev)
                self.assertEqual((t.failed, t.floor["block"]), (None, H - LAG))
                t.new_row("r1")
                ev.mode, sent = mode, len(ev.reqs)
                if why is None:
                    self.assertEqual(t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])]), ["0x", "0x3"])
                    continue
                with self.assertRaises(rpc.RpcError) as cm:
                    t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])])
                self.assertIn(why, str(cm.exception))
                self.assertIn(K2.lower(), t.unread)                        # rows_in_doubt sees it
                self.assertFalse([r for r in ev.reqs[sent:] if any(m != "eth_getBlockByNumber" for m, _ in r)])
                with self.assertRaises(rpc.RpcError):                       # the row stays failed on the chain
                    t.send([("eth_chainId", [])])
                ev.mode = None
                t.new_row("r2")                                             # the next row reads its own head
                self.assertEqual(t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])]), ["0x", "0x3"])

    def test_a_head_far_in_the_future_is_doubt_never_not_seen(self):
        """A host answers the head (no canary rides there) with a number it does not hold: every read there fails."""
        ev = Fixed(nonces={K2: "0x3"})
        t = self.tape(ev)
        t.new_row("r1")
        ev.mode = at(number=10 ** 9, timestamp=s12b.BLOCK_TS + 10 ** 9)
        with self.assertRaises(rpc.RpcError):
            t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])])
        self.assertIsNone(t.row_block)                         # its read block's header is not served: doubt
        self.assertIn("not usable", t.row_failed)
        self.assertNotIn("0x0", [x["result"] for x in t.recorded.values() if x["method"] in scan.STATE_METHODS])

    def test_the_row_reads_and_the_canary_ride_at_the_rows_own_head(self):
        ev = Fixed(step=5, nonces={K2: "0x3"})
        t = self.tape(ev)                                                   # the reading's head: H + 5
        self.assertEqual((t.block, t.floor["block"]), (H + 5, H + 5 - LAG))
        for i, rid in enumerate(("r1", "r2"), 2):
            t.new_row(rid)
            sent = len(ev.reqs)
            self.assertEqual(t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])]), ["0x", "0x3"])
            self.assertEqual(t.row_block, H + 5 * i - LAG)
            self.assertEqual(t.send([("eth_getBlockByNumber", ["latest", False])])[0]["number"], hex(H + 5 * i - LAG))
            state = [(m, p) for r in ev.reqs[sent:] for m, p in r if m in scan.STATE_METHODS]
            self.assertTrue(state)
            self.assertEqual({p[-1] for m, p in state}, {hex(H + 5 * i - LAG)})  # reads and canary: the row's point
            self.assertIn(("eth_getTransactionCount", [f2.SENDER, hex(H + 5 * i - LAG)]), state)

    def test_head_and_end_reads_carry_no_canary(self):
        ev = Fixed(step=5, nonces={K2: "0x3"})
        t = self.tape(ev)
        for rid in ("r1", "r2"):
            t.new_row(rid)
            t.batch([("eth_getCode", [K2])])
        self.assertTrue(t.inner.canary)                                     # a canary is set by now
        t.end_check()
        self.assertIs(t.end_readable, True)
        header = [r for r in ev.reqs if any(m == "eth_getBlockByNumber" and p[1] is False for m, p in r)]
        self.assertEqual(sum(1 for r in header if r[0][1][0] == "latest"), 3)             # 3 heads
        self.assertEqual(ev.reqs[-1][0][0], "eth_getBlockByNumber")                        # then the end check
        self.assertTrue(all(len(r) == 1 for r in header), header)          # every header read alone: no canary
        self.assertTrue(t.inner.canary)                                     # and it is back after them

    def test_a_dropped_host_stays_dropped_for_the_next_row(self):
        a, b = Fixed(nonces={K2: "0x3"}, defaults=True), Fixed(nonces={K2: "0x3"})   # a fails the floor (0 < 7)
        t = self.tape(a, b)
        t.new_row("r1")
        self.assertEqual(t.batch([("eth_getTransactionCount", [K2])]), ["0x3"])     # from b, a dropped
        asked = len(a.reqs)
        t.new_row("r2")
        self.assertEqual(t.batch([("eth_getTransactionCount", [K2])]), ["0x3"])
        self.assertEqual(len(a.reqs), asked)                                # neither r2's head nor its reads went to a


# ---------------------------------------------------------------- 2: the floor's block time (finding 3)
class FloorTime(T):
    def floor(self, d, older_tx=False):
        """An ordinary signed transaction only in block H - 2, whose time is the main block's + d (s); with
        `older_tx` also one in H - 3 (time d - 1)."""
        b = H - 2
        txs = f2.signed_tx(2, 6)
        ev = Fixed(txs=lambda n: [f2.SYSTEM] + ([txs] if n == b or older_tx and n == b - 1 else []))
        ev.ts0 = s12b.BLOCK_TS + d - b
        return self.tape(ev)

    def test_floor_block_time_against_the_main_block(self):
        for d, block in ((-1, None), (0, H - 2), (1, H - 2)):
            with self.subTest(d=d):
                self.fresh()
                t = self.floor(d)
                self.assertEqual((t.floor or {}).get("block"), block)
                if block is None:
                    self.assertIn("older than the main block", t.failed)
                    with self.assertRaises(rpc.RpcError):
                        t.batch([("eth_getCode", [K2])])
                else:
                    self.assertIsNone(t.failed)

    def test_the_pick_does_not_go_past_an_older_block(self):
        t = self.floor(-1, older_tx=True)
        self.assertIsNone(t.floor)
        self.assertIn("block %d is older than the main block" % (H - 2), t.failed)


# ---------------------------------------------------------------- 3: full runs (row heads, order, R1 with a drop)
class Runs(T):
    def test_a_failed_first_row_head_leaves_the_next_row_read(self):
        for how, script in (("error", {1: "error", 2: "error"}), ("old", {1: "old"}), ("low", {1: "low"}),
                            ("malformed", {1: "malformed"})):
            with self.subTest(how=how):
                self.fresh()
                env, s = self.run_rows(None, [hr.Jumping(nonces={K2: "0x3"}, script=script)])
                n = self.node(env, "run", "r1", P + K)
                self.assertEqual(n["status"], "not-resolved")
                self.assertIn({"code": "read-failed"}, n["reasons"])
                self.assertEqual(self.cls(env, "run", "r2", K2), ("visible", "resolved", []))
                self.assertEqual(s["evidence_canary"][EVM]["rows_in_doubt"], 1)

    def test_a_host_keeping_lag_plus_one_blocks_reads_every_row_and_one_fewer_is_doubt(self):
        """Head jumping 50 blocks per head read: a host keeping its newest LAG + 1 blocks still serves every row's read
        block; keeping LAG blocks, every row's key is read-failed (doubt), never not-seen."""
        for keep, ok in ((LAG + 1, True), (LAG, False)):
            with self.subTest(keep=keep):
                self.fresh()
                env, s = self.run_rows(hr.ROWS4, [hr.Jumping(keep=keep, nonces={K2: "0x3"})])
                for rid, key in (("r1", K), ("r2", K2), ("r3", K), ("r4", K2)):
                    n = self.node(env, "run", rid, P + key)
                    if ok:
                        self.assertEqual((n["class"], n["status"], n["reasons"]), ("visible", "resolved", []), rid)
                    else:
                        self.assertEqual(n["status"], "not-resolved", rid)
                        self.assertIn({"code": "read-failed"}, n["reasons"], rid)
                self.assertEqual(s["evidence_canary"][EVM]["dropped"], [])

    def test_rows_in_another_order(self):
        """Fixed heads: a live run of r2, r1 gives each row's files of a run of r1, r2."""
        env, _ = self.run_rows(s12b.ROWS, [Fixed(nonces={K2: "0x3"}, txs=ft.only_at(H - 2))], "ab")
        ab = {r["row_id"]: self.files(env, "ab", r["row_id"]) for r in s12b.ROWS}
        self.fresh()
        self.new_records(env)
        self.run_rows(s12b.ROWS[::-1], [Fixed(nonces={K2: "0x3"}, txs=ft.only_at(H - 2))], "ba", env=env)
        for rid in ab:
            self.assertEqual(self.files(env, "ba", rid), ab[rid], rid)

    def test_replay_in_another_order(self):
        env = self.env(s12b.ROWS)
        x3.SERVE["ev-a.example"] = hr.Jumping(nonces={K2: "0x3"})
        code, _ = self.live(env, "a/run", "--record", env.path("fx"))
        self.assertEqual(code, 0)
        rec = {r["row_id"]: self.files(env, "a/run", r["row_id"]) for r in s12b.ROWS}
        self.fresh()
        self.new_records(env)
        with open(env.rows, "w") as f:
            json.dump(s12b.ROWS[::-1], f)
        self.assertEqual(self.replay(env, "b/run", env.path("fx"))[0], 0)
        for rid in rec:
            self.assertEqual(self.files(env, "b/run", rid), rec[rid], rid)

    def alone_equals_run(self, hosts):
        """R1 with the same answers, live: fixed heads (every head read answers the same block on every host), so a
        row alone reads the head it read in the run; an earlier row's canary drop must change nothing."""
        env, s = self.run_rows(s12b.ROWS, hosts(), "both")
        self.assertEqual(s["evidence_canary"][EVM]["dropped"], ["ev-a.example"])
        both = {r["row_id"]: self.files(env, "both", r["row_id"]) for r in s12b.ROWS}
        for row in s12b.ROWS:
            with self.subTest(row=row["row_id"]):
                self.fresh()
                alone, s1 = self.run_rows([row], hosts(), "alone")
                self.assertEqual(s1["evidence_canary"][EVM]["dropped"], ["ev-a.example"])
                self.assertEqual(self.files(alone, "alone", row["row_id"]), both[row["row_id"]])
        return both

    def test_row_alone_equals_row_in_the_run_with_a_drop(self):
        # the floor's transaction two blocks back, so a read point two blocks behind the head is still at the floor
        self.alone_equals_run(lambda: (Fixed(nonces={K2: "0x3"}, defaults=True, txs=ft.only_at(H - 2)),
                                       Fixed(nonces={K2: "0x3"})))

    def test_row_alone_equals_row_in_the_run_with_a_failing_canary(self):
        self.alone_equals_run(lambda: (
            ft.host(Fixed(nonces={K2: "0x3"}, txs=ft.only_at(H - 2)), canary=("result", "0x0")),
            Fixed(nonces={K2: "0x3"})))

    def test_moving_heads_a_drop_never_leaves_a_later_row_with_less_doubt_than_alone(self):
        """Heads moving, host a dropped by r1's canary: r2 then reads b's head in the run, a's alone (a head read
        carries no canary). The block differs; the class and status may not be better in the run."""
        def hosts():
            return ft.host(f2.Moving(nonces={K2: "0x3"}, defaults=True)), ft.ahead(f2.Moving(nonces={K2: "0x3"}))
        env, _ = self.run_rows(s12b.ROWS, hosts(), "both")
        run = self.cls(env, "both", "r2", K2)
        self.fresh()
        alone, _ = self.run_rows([s12b.ROWS[1]], hosts(), "alone")
        self.assertEqual(self.cls(alone, "alone", "r2", K2), run)


# ---------------------------------------------------------------- 5: the review's fixes (9 Dec): FAIL until in
# F2b-review F1: each row reads at its head - 2, whose own header is read and checked (time not before the main
# block's, number not below the floor's block); a backend one block behind drops no host. F4: end_readable re-reads
# the oldest row block. F7: no main-block time is doubt. Fake heads move 5 blocks per head read, so the reading's head
# (and floor) is H + 5, row i's head H + 5 (i + 1), its read point 2 below.


class Lagging(Fixed):
    """The review probe on Fixed: a head read comes from a backend one block ahead
    of the one that answers the next request, which then catches up."""

    def __init__(self, **kw):
        super().__init__(step=5, **kw)
        self.lag = False

    def __call__(self, payload):
        head = any(p["method"] == "eth_getBlockByNumber" and p["params"][0] == "latest" for p in payload)
        kind, out = super().__call__(payload)
        if head:
            self.n, self.lag = self.n - 1, True
        elif self.lag:
            self.n, self.lag = self.n + 1, False
        return kind, out


class ReadPoint(T):
    def rows(self, t, ev, *rids):
        """Each row reads K2; -> [(its head, the requests of its reads)]."""
        out = []
        for rid in rids:
            t.new_row(rid)
            sent = len(ev.reqs)
            self.assertEqual(t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])]), ["0x", "0x3"])
            out.append(ev.reqs[sent:])
        return out

    def test_each_row_reads_two_blocks_behind_its_head_after_reading_that_blocks_header(self):
        ev = Fixed(step=5, nonces={K2: "0x3"})
        t = self.tape(ev)
        self.assertEqual(t.floor["block"], H + 5 - LAG)
        for i, reqs in enumerate(self.rows(t, ev, "r1", "r2"), 2):
            point = H + 5 * i - LAG
            with self.subTest(row=i - 1):
                self.assertIn([("eth_getBlockByNumber", [hex(point), False])], reqs)          # its own header, alone
                state = [(m, p) for r in reqs for m, p in r if m in scan.STATE_METHODS]
                self.assertEqual({p[-1] for m, p in state}, {hex(point)})      # the reads and the canary ride there
                self.assertIn(("eth_getTransactionCount", [f2.SENDER, hex(point)]), state)

    def test_the_read_points_header_is_checked(self):
        """Smallest inputs: row r1's head H + 10 (read point H + 8) unless the head is rewritten; each bad case is doubt
        for r1 (RpcError, no state read sent), and r2 then reads at its own point."""
        def hdr(**f):
            return lambda b, r: dict(r, **f) if b == H + 10 - LAG else r
        cases = {"its header not read": (None, "error", False),
                 "its header 1 s older than the main block": (None, hdr(timestamp=hex(s12b.BLOCK_TS - 1)), False),
                 "its header without a time": (None, lambda b, r: {"number": r["number"], "hash": r["hash"]}, False),
                 "its header is another block's": (None, hdr(number=hex(H + 10 - LAG + 1)), False),
                 "its header at the main block's time": (None, hdr(timestamp=hex(s12b.BLOCK_TS)), True),
                 "the point one below the floor's block": (at(number=H + 5 - 1), None, False),
                 "the point at the floor's block": (at(number=H + 5), None, True)}
        for how, (mode, header, ok) in cases.items():
            with self.subTest(how=how):
                self.fresh()
                ev = Fixed(step=5, nonces={K2: "0x3"})
                t = self.tape(ev)
                t.new_row("r1")
                ev.mode, ev.hdr, sent = mode, header, len(ev.reqs)
                if ok:
                    self.assertEqual(t.batch([("eth_getCode", [K2])]), ["0x"])
                    continue
                with self.assertRaises(rpc.RpcError):
                    t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])])
                self.assertFalse([r for r in ev.reqs[sent:] if any(m in scan.STATE_METHODS for m, _ in r)])
                ev.mode = ev.hdr = None
                self.rows(t, ev, "r2")

    def test_a_lagging_backend_drops_no_host(self):
        """Review F1's probe: one host whose head read is one block ahead of the next answer. F2b as built
        dropped the only host at r1's first read and left both rows read-failed."""
        env, s = self.run_rows(None, [Lagging(nonces={K2: "0x3"})])
        c = s["evidence_canary"][EVM]
        self.assertEqual((c["dropped"], c["doubt"], c["rows_in_doubt"]), ([], None, 0))
        self.assertEqual(self.cls(env, "run", "r1", K), ("visible", "resolved", []))
        self.assertEqual(self.cls(env, "run", "r2", K2), ("visible", "resolved", []))

    def test_end_readable_rereads_the_oldest_row_block(self):
        """Rows read at H + 8 and H + 13. The end check reads H + 8's header (alone, no canary): readable while the
        host keeps it, even when the reading's head H + 5 is gone; not readable once H + 8 is gone too."""
        for keep, readable in ((None, True), (9, True), (6, False)):
            with self.subTest(keep=keep):
                self.fresh()
                ev = Fixed(step=5, keep=keep, nonces={K2: "0x3"})
                t = self.tape(ev)
                self.rows(t, ev, "r1", "r2")
                sent = len(ev.reqs)
                t.end_check()
                self.assertEqual(ev.reqs[sent:], [[("eth_getBlockByNumber", [hex(H + 10 - LAG), False])]] *
                                 len(ev.reqs[sent:]))
                self.assertTrue(ev.reqs[sent:])
                self.assertIs(t.end_readable, readable)

    def test_no_main_block_time_is_doubt(self):
        for kw in ({}, {"not_before": None}):
            with self.subTest(kw=kw):
                self.fresh()
                ev = Fixed(step=5, nonces={K2: "0x3"})
                x3.SERVE["ev-a.example"] = ev
                t = scan.Tape(EVM, "latest", rpc.Rpc(endpoints=["https://ev-a.example"], pause=0, latest=True), {},
                              latest=True)
                t.pin_head(**kw)
                self.assertTrue(t.failed)
                t.new_row("r1")
                with self.assertRaises(rpc.RpcError):
                    t.batch([("eth_getCode", [K2]), ("eth_getTransactionCount", [K2])])
                self.assertFalse([r for r in ev.reqs if any(m in scan.STATE_METHODS for m, _ in r)])


# ---------------------------------------------------------------- 4: line B, X of Y
def frow(line, exposed, failed):
    return {"line": line, "col": r2.A_COLS[0], "exposed": exposed, "no_delay": False, "tv": False, "hb": False,
            "read_failed": failed, "keyless": False}


class LineB(unittest.TestCase):
    def test_every_three_row_mix(self):
        kinds = [(ln, e, f) for ln in (r2.A_ROWS[0], r2.A_ROWS[2], r2.FLOOR_LINES[1]) for e in (False, True)
                 for f in (False, True) if ln in r2.A_ROWS or not e]
        for rows in itertools.product(kinds, repeat=3):
            with self.subTest(rows=rows):
                fr = [frow(*r) for r in rows]
                f = r2.floor_tally(fr, 3, 0)
                x = sum(1 for ln, e, fl in rows if ln in r2.A_ROWS and e and not fl)
                y = sum(1 for ln, e, fl in rows if ln in r2.A_ROWS and not fl)
                self.assertEqual((f["exposed_all_read"], f["table_a_all_read"]), (x, y))
                self.assertLessEqual(x, y)
                self.assertEqual(sum(sum(c.values()) for c in f["table_a"].values()),
                                 y + sum(1 for ln, e, fl in rows if ln in r2.A_ROWS and fl))
                doc = {"floor": dict(f, notes=[]), "rows": 3, "block": 1, "not_read": 0, "rows_read": 3,
                       "limited_hosts": [], "dropped_hosts": []}
                line = next(s for s in r2.floor_markdown(doc) if s.startswith("On at least"))
                self.assertTrue(line.startswith("On at least %d of the %d routes in Table A whose reads all "
                                                "succeeded, every key is exposed" % (x, y)), line)


if __name__ == "__main__":
    unittest.main()
