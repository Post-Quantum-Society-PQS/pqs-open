# SPDX-License-Identifier: Apache-2.0
"""`r2run.py end`: the end-of-run block check of a run whose driver did not make it, made later through the driver's
own check and journaled so that `r2.py sum` reads it as the run's end check.

On test_GROUPS's harness (no socket). A killed driver is a BaseException out of the driver's loop: no line more, and
its lock goes as a dead process's does. Each `end` runs with the fresh net state of a new process. One small Popen
test shows the run folder's lock held by a child after the driver let it go.

Run: PYTHONPATH=<project>/tools/nonet python3 tests/test_R2END.py
"""
import contextlib
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_GROUPS as gr  # noqa: E402
import test_XNET3 as x3  # noqa: E402
import net  # noqa: E402
import r2run  # noqa: E402
import rpc  # noqa: E402

RUN_CHILD = r2run.run_child                       # before gr.Base puts its seam in
NO_END = "the driver ended without an end line"


class Killed(BaseException):
    """The driver's process ends here (SIGKILL, power loss): nothing catches it."""


def figures(doc):
    return {k: doc[k] for k in ("dimensions", "floor", "unchecked_reasons", "unchecked_share", "rows", "rows_read")}


class Run(gr.Base):
    """A driver run, killed or stopped, then `end`."""
    G, N_ROWS = 1, 3

    def killed(self, after=None, reading=None):
        """Drive until `after` groups have their after line, or until `reading` (a name) has run; then the driver
        dies."""
        ready = r2run.Driver.ready

        def stop(drv):
            if after is not None and len(self.lines("after")) >= after:
                raise Killed
            return ready(drv)

        def stop_in(argv, args):
            if "--live" in args and gr.reading(args) == reading:
                raise Killed
        self.seam.after.append(stop_in)
        with mock.patch.object(r2run.Driver, "ready", stop), self.assertRaises(Killed):
            self.drive()
        self.seam.after.remove(stop_in)

    def finish(self, *more, run=None, accepted=None):
        """`r2run.py end` as its own process runs it. -> exit code; self.printed."""
        argv = ["end", self.rows, "--run", run or self.run, "--accepted",
                accepted or os.path.join(self.proj, "tools", "accepted.sha256"),
                "--scanner-dir", os.path.join(self.proj, "exposure-scanner")] + list(more)
        out = io.StringIO()
        with contextlib.ExitStack() as st:
            for k, v in gr.FRESH().items():
                st.enter_context(mock.patch.object(net, k, v))
            st.enter_context(contextlib.redirect_stdout(out))
            code = r2run.main(argv)
        self.printed = out.getvalue()
        return code

    def raw(self, name="journal.jsonl"):
        with open(os.path.join(self.run, name), "rb") as f:
            return f.read()

    def driver_sends(self):
        return r2run._sends(os.path.join(self.run, "driver.log"))

    def stop_after(self, k):
        ready = r2run.Driver.ready

        def stop(drv):
            if len(self.lines("after")) >= k:
                r2run._on_signal(signal.SIGINT, None)
            return ready(drv)
        return mock.patch.object(r2run.Driver, "ready", stop)


class End(Run):
    def test_killed_after_2_groups_then_end_sums_as_an_operator_stop_after_2(self):
        self.killed(after=2)
        self.assertEqual([x["kind"] for x in self.journal()], ["plan"] + ["before", "after"] * 2)
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "void"), (2, "void"), (3, "not reached")])
        sent = self.driver_sends()
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual(self.driver_sends(), sent + 2, "one batch per set, logged to driver.log")
        j = self.journal()
        self.assertEqual([x["kind"] for x in j[-2:]], ["end", "end_check"])
        self.assertEqual((j[-2]["why"], j[-2]["finality"]), (NO_END, None))
        blocks = [b["block"] for b in self.lines("before")]
        self.assertEqual([(e["group"], e["attempt"], e["block"], e["a"], e["b"]) for e in j[-1]["finality"]],
                         [(i + 1, 1, n, gr.bhash(n), gr.bhash(n)) for i, n in enumerate(blocks)])
        self.assertIn("finality re-checked for groups 1, 2\n", self.printed)
        code, err, killed = self.summed()
        self.assertEqual(code, 0, err)
        self.run = os.path.join(self.tmp, "stopped")      # the same run, stopped by the operator after group 2
        with self.stop_after(2):
            self.assertEqual(self.drive(), 1)
        code, err, stopped = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(killed), [(1, "read"), (2, "read"), (3, "not reached")])
        self.assertEqual(self.verdicts(killed), self.verdicts(stopped))
        self.assertEqual(figures(killed), figures(stopped))

    def test_a_group_begun_and_not_finished_counts_as_failed(self):
        self.killed(reading="g002-1-b")
        self.assertEqual([x["kind"] for x in self.journal()], ["plan", "before", "after", "before"])
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual([e["group"] for e in self.journal()[-1]["finality"]], [1])
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "failed"), (3, "not reached")])
        self.assertEqual(doc["groups"][1]["reason"], "failed: no after line")

    def test_a_block_changed_before_end_voids_that_group_only(self):
        self.killed(after=2)
        n = self.lines("before")[0]["block"]
        self.world.hashes["b"][n] = gr.bhash(n, "moved")
        self.assertEqual(self.finish(), 0, self.printed)           # an answer that differs is an answer: journaled
        self.assertEqual(self.journal()[-1]["finality"][0]["b"], gr.bhash(n, "moved"))
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "void"), (2, "read"), (3, "not reached")])

    def test_a_rate_limit_end_gets_its_check_later(self):
        """test_GROUPS 4e's run: three readings limited by one host end it, and no end check is made (finality
        null); `end` makes it, and the groups read count."""
        x3.SERVE["base-rpc.publicnode.com"] = lambda payload: ("http", 429)
        self.assertEqual(self.drive(), 1)
        self.assertEqual((self.journal()[-1]["why"], self.journal()[-1]["finality"]),
                         ("rate limit: one host limited in 3 readings", None))
        read = [a["group"] for a in self.lines("after") if a["verdict"] == "read"]
        self.assertTrue(read)
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual([x["kind"] for x in self.journal()[-2:]], ["end", "end_check"])
        doc = self.summed()[2]
        self.assertEqual([g for g, v in self.verdicts(doc) if v == "read"], read)

    def test_an_outage_that_leaves_no_driver_host_gets_its_check_later(self):
        """Set a's hosts give no HTTP answer from group 2's newest-block ask on, set b's answer (their side, not a
        pause): group 2 fails with no newest block and the next ask drops them (DOWN_AFTER), so the run ends with no
        driver host of set a, not called a rate limit, and no end check. The network back, `end` checks group 1."""
        back = []
        for u in rpc.chosen(rpc.ENDPOINTS, gr.OPS_A.split(",")):
            def h(payload, real=x3.SERVE[net.host(u)]):
                if not back and self.lines("after"):
                    raise urllib.error.URLError("no route to host")
                return real(payload)
            x3.SERVE[net.host(u)] = h
        self.assertEqual(self.drive(), 1)
        self.assertEqual((self.journal()[-1]["why"], self.journal()[-1]["finality"]),
                         ("no driver host of set a left", None))
        self.assertNotIn("rate limit", self.printed)
        self.assertNotIn("pause", {x["kind"] for x in self.journal()})
        back.append(True)
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "failed"), (3, "not reached")])

    def test_no_answer_journals_nothing_and_may_be_run_again(self):
        self.killed(after=2)
        before = self.raw()
        self.world.down |= {("a", "eth_getBlockByNumber"), ("b", "eth_getBlockByNumber")}
        self.assertEqual(self.finish(), 1)
        self.assertEqual(self.raw(), before)
        self.assertIn("set a gave no answer for groups 1, 2; set b gave no answer for groups 1, 2: nothing journaled;"
                      " r2run.py end may be run again\n", self.printed)
        self.world.down.clear()
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "read"), (3, "not reached")])

    def test_one_silent_set_journals_nothing_then_end_sums_as_an_operator_stop(self):
        """All or nothing: set b silent, nothing is journaled and `end` may be run again; with set b back, the totals
        are those of the run stopped by the operator after group 2, not two groups void for good."""
        self.killed(after=2)
        before = self.raw()
        self.world.down.add(("b", "eth_getBlockByNumber"))
        self.assertEqual(self.finish(), 1, self.printed)
        self.assertEqual(self.raw(), before)
        self.assertEqual(self.printed, "set b gave no answer for groups 1, 2: nothing journaled; r2run.py end may be "
                                       "run again\n")
        self.world.down.clear()
        self.assertEqual(self.finish(), 0, self.printed)
        code, err, killed = self.summed()
        self.assertEqual(code, 0, err)
        self.run = os.path.join(self.tmp, "stopped")
        with self.stop_after(2):
            self.assertEqual(self.drive(), 1)
        stopped = self.summed()[2]
        self.assertEqual(self.verdicts(killed), [(1, "read"), (2, "read"), (3, "not reached")])
        self.assertEqual(self.verdicts(killed), self.verdicts(stopped))
        self.assertEqual(figures(killed), figures(stopped))

    def test_a_refused_try_leaves_a_torn_line_and_adds_no_end_line(self):
        self.killed(after=2)
        with open(os.path.join(self.run, "journal.jsonl"), "ab") as f:
            f.write(b'{"kind": "before", "gro')
        before = self.raw()
        self.world.down.add(("a", "eth_getBlockByNumber"))
        self.assertEqual(self.finish(), 1, self.printed)
        self.assertEqual(self.raw(), before)
        self.assertFalse(os.path.exists(os.path.join(self.run, "journal.torn")))
        self.world.down.clear()
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual([x["kind"] for x in self.journal()[-2:]], ["end", "end_check"])
        self.assertTrue(os.path.exists(os.path.join(self.run, "journal.torn")))

    def test_a_torn_last_line_is_cut_off_and_kept(self):
        self.killed(after=2)
        torn = b'{"kind": "before", "gro'
        with open(os.path.join(self.run, "journal.jsonl"), "ab") as f:
            f.write(torn)
        self.assertTrue(self.summed()[2]["journal_last_line_dropped"])
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual(self.raw("journal.torn"), torn)
        self.assertEqual(self.journal()[-1]["journal_cut"], {"file": "journal.torn", "bytes": len(torn),
                                                             "sha256": hashlib.sha256(torn).hexdigest()})
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertTrue(doc["journal_last_line_dropped"])
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "not reached")])

    def refused(self, why, *more, **kw):
        """`end` refuses: exit 2, the journal unchanged, nothing sent."""
        before, sent = self.raw(), self.driver_sends()
        self.assertEqual(self.finish(*more, **kw), 2, self.printed)
        self.assertIn("refused: " + why, self.printed)
        self.assertEqual((self.raw(), self.driver_sends()), (before, sent))

    def test_refused_once_the_end_check_is_journaled(self):
        self.assertEqual(self.drive(), 0)
        self.refused("the journal already has its end check")
        self.run = os.path.join(self.tmp, "run2")
        self.killed(after=1)
        self.assertEqual(self.finish(), 0, self.printed)
        self.refused("the journal already has its end check")

    def test_refused_while_the_driver_or_a_reading_holds_the_folder(self):
        self.killed(after=1)
        fd = r2run._lock(self.run)                # as a reading the killed driver left running holds it
        try:
            self.refused("the driver or one of its readings is still running")
        finally:
            os.close(fd)
        self.assertEqual(self.finish(), 0, self.printed)

    def test_refused_other_files_hosts_window_or_ceiling(self):
        self.killed(after=1)
        other = os.path.join(self.tmp, "other.sha256")
        with open(other, "w") as f:
            f.write("0" * 64 + "  exposure-scanner/scan.py\n")
        self.refused("--accepted is not the run's accepted list", accepted=other)
        first = rpc.chosen(rpc.ENDPOINTS, gr.OPS_A.split(","))[0]
        with mock.patch.object(rpc, "ENDPOINTS", [u for u in rpc.ENDPOINTS if u != first]):
            self.refused("the endpoints do not give the run's hosts")
        with mock.patch.object(r2run, "_wall", lambda: 10 ** 12):
            self.refused("the run's time window has passed")
        path = os.path.join(self.run, "journal.jsonl")
        j = self.journal()
        spent = sum(r2run._sends(os.path.join(self.run, n)) for n in os.listdir(self.run) if n.endswith(".log"))
        j[0]["limits"]["run_requests"] = spent
        with open(path, "w") as f:
            f.writelines(json.dumps(x, sort_keys=True) + "\n" for x in j)
        self.refused("no request is left under the run's request ceiling")
        with open(os.path.join(self.proj, "exposure-scanner", "scan.py"), "a") as f:
            f.write("# changed\n")
        self.refused("the scanner files are not the accepted list's")
        self.run = os.path.join(self.tmp, "empty")
        os.makedirs(self.run)
        self.assertEqual(self.finish(), 2)
        self.assertIn("refused: %s holds no journal" % self.run, self.printed)

    def test_refused_when_every_host_of_a_set_limited_the_run(self):
        """test_GROUPS f1: every set-a host answered 429 at group 2's newest-block ask; `end` never asks them."""
        for u in rpc.chosen(rpc.ENDPOINTS, gr.OPS_A.split(",")):
            def h(payload, real=x3.SERVE[net.host(u)]):
                if any(x["method"] == "eth_blockNumber" for x in payload) and self.lines("after"):
                    return ("http", 429)
                return real(payload)
            x3.SERVE[net.host(u)] = h
        self.assertEqual(self.drive(), 1)
        self.refused("no host of set a is left that did not ask the run to slow down")

    def test_the_driver_refuses_a_held_folder(self):
        os.makedirs(self.run)
        fd = r2run._lock(self.run)
        try:
            self.assertEqual(self.drive(), 2)
        finally:
            os.close(fd)
        self.assertIn("refused: another command holds", self.printed)
        self.assertFalse(os.path.exists(os.path.join(self.run, "journal.jsonl")))

    def test_the_sum_takes_one_end_check_after_an_end_line_without_one_only(self):
        self.killed(after=1)
        self.assertEqual(self.finish(), 0, self.printed)
        path = os.path.join(self.run, "journal.jsonl")
        good = self.journal()
        for name, j, why in (
                ("two", good + [good[-1]], "a journal line after the end line"),
                ("after a made check", good[:-2] + [dict(good[-2], finality=[])] + good[-1:],
                 "a journal line after the end line"),
                ("no end line", good[:-2] + good[-1:], "a journal line of unknown kind 'end_check'"),
                ("no finality", good[:-1] + [dict(good[-1], finality=None)], "an end_check line without its finality")):
            with self.subTest(name):
                with open(path, "w") as f:
                    f.writelines(json.dumps(x, sort_keys=True) + "\n" for x in j)
                code, err, doc = self.summed()
                self.assertEqual(code, 2)
                self.assertIn(why, err)


class Pause(Run):
    """D: no HTTP answer from any host of either set to the newest-block ask is this machine's connection: the run
    pauses, asks again every --rate-wait seconds within its window and ceiling, and goes on."""

    def setUp(self):
        super().setUp()
        self.out, self.drv = False, None
        for h, real in list(x3.SERVE.items()):            # every host the driver and the readings ask
            def down(payload, real=real):
                if self.out:
                    raise urllib.error.URLError("network is unreachable")
                return real(payload)
            x3.SERVE[h] = down

    def outage(self, after=1, back=None, then=None):
        """The connection drops once `after` groups have their after line, and is back when the driver has slept
        `back` seconds in all (None: never); `then(drv)` runs when it drops."""
        ready, sleep = r2run.Driver.ready, r2run._sleep

        def drop(drv):
            self.drv = drv
            if not self.out and len(self.lines("after")) == after and not self.lines("pause"):
                self.out = True
                if then:
                    then(drv)
            return ready(drv)

        def slept(s):
            sleep(s)
            if back is not None and sum(self.clock.slept) >= back:
                self.out = False
        return mock.patch.object(r2run.Driver, "ready", drop), mock.patch.object(r2run, "_sleep", slept)

    def drive_out(self, *patches, **kw):
        with contextlib.ExitStack() as st:
            for p in patches:
                st.enter_context(p)
            return self.drive(**kw)

    def kinds(self):
        return [x["kind"] for x in self.journal()]

    def dlog(self):
        with open(os.path.join(self.run, "driver.log")) as f:
            return f.read()

    def test_an_outage_at_a_group_boundary_pauses_and_the_run_goes_on(self):
        self.assertEqual(self.drive_out(*self.outage(after=1, back=90)), 0, self.printed)
        self.assertEqual(self.kinds(), ["plan", "before", "after", "pause", "pause_end", "before", "after", "before",
                                        "after", "end"])
        p, e = self.lines("pause")[0], self.lines("pause_end")[0]
        self.assertEqual(((p["group"], p["attempt"]), (e["group"], e["attempt"], e["asks"], e["ended"])),
                         ((2, 1), (2, 1, 3, "answered")))
        self.assertEqual(self.clock.slept, [1] * 90)       # --rate-wait 30 between asks, in 1 s steps
        self.assertNotIn(" dropped ", self.dlog())         # no host is dropped for this machine's outage
        self.assertIn("group 2 attempt 1: no host of either set answers", self.printed)
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "read")])
        self.assertEqual([{k: x[k] for k in ("group", "attempt", "asks", "ended")} for x in doc["pauses"]],
                         [{"group": 2, "attempt": 1, "asks": 3, "ended": "answered"}])
        self.assertEqual((doc["pauses"][0]["start"], doc["pauses"][0]["end"]), (p["time"], e["time"]))
        self.assertIn("The run paused once", self.md)

    def test_one_set_without_an_answer_is_their_side_and_no_pause(self):
        a = {net.host(u) for u in rpc.chosen(rpc.ENDPOINTS, gr.OPS_A.split(","))}
        for h in a:
            def down(payload, real=x3.SERVE[h]):
                if any(x["method"] == "eth_blockNumber" for x in payload) and len(self.lines("after")) == 1:
                    raise urllib.error.URLError("no route to host")
                return real(payload)
            x3.SERVE[h] = down
        self.assertEqual(self.drive(), 0, self.printed)
        self.assertNotIn("pause", self.kinds())
        self.assertEqual([x["verdict"] for x in self.lines("after")], ["read", "failed: no newest block", "read"])

    def test_a_slow_down_is_not_an_outage_and_stays_a_strike(self):
        """One set-b host answers 429 while every other host gives no answer: an HTTP answer, so no pause. The host
        is limited (a strike) and rpc's rotation drops set b's other host, so the run ends by its rule."""
        b = sorted(net.host(u) for u in rpc.chosen(rpc.ENDPOINTS, gr.OPS_B.split(",")))[0]
        slow = x3.SERVE[b]
        x3.SERVE[b] = lambda payload: ("http", 429) if self.out else slow(payload)
        self.assertEqual(self.drive_out(self.outage(after=1)[0]), 1, self.printed)
        self.assertNotIn("pause", self.kinds())
        self.assertEqual(r2run._limited(os.path.join(self.run, "driver.log")), {b})
        self.assertEqual((self.journal()[-1]["why"], self.journal()[-1]["finality"]),
                         ("rate limit: no driver host of set b left", None))

    def test_readings_in_flight_fail_their_group_only_and_the_next_ask_pauses(self):
        def cut(argv, args):
            if "--live" in args and gr.reading(args) == "g002-1-a":
                self.out = True
            return args
        self.seam.before.append(cut)
        sleep = r2run._sleep

        def slept(s):
            sleep(s)
            if sum(self.clock.slept) >= 60:
                self.out = False
        with mock.patch.object(r2run, "_sleep", slept):
            self.assertEqual(self.drive(), 0, self.printed)
        after = self.lines("after")
        self.assertEqual((after[1]["group"], after[1]["attempt"]), (2, 1))
        self.assertRegex(after[1]["verdict"], "^(failed|void): ")
        k = self.kinds()
        self.assertEqual(k[k.index("after", 3) + 1:k.index("after", 3) + 3], ["pause", "pause_end"])
        self.assertEqual(self.lines("pause_end")[0]["ended"], "answered")
        self.assertNotIn(" dropped ", self.dlog())
        self.assertEqual(self.lines("end")[0]["why"], "all groups")
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc)[0], (1, "read"))
        self.assertEqual(self.verdicts(doc)[2], (3, "read"))

    def test_the_window_ends_a_pause_and_the_end_check_waits_for_end(self):
        def window(drv):                          # the run's window ends 65 s into the pause
            need = (drv.group_requests + drv.end_requests) * r2run.DRIVER_SECONDS + drv.a.group_seconds + r2run.GRACE
            drv.deadline = self.clock.t + need + 65
        self.assertEqual(self.drive_out(*self.outage(after=1, then=window)), 1, self.printed)
        self.assertEqual((self.lines("pause_end")[0]["asks"], self.lines("pause_end")[0]["ended"]),
                         (2, "run time window"))
        self.assertEqual((self.journal()[-1]["why"], self.journal()[-1]["finality"]), ("run time window", None))
        self.out = False
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "not reached"), (3, "not reached")])

    def test_the_request_ceiling_ends_a_pause(self):
        def ceiling(drv):                         # two asks' worth left above what ready() keeps
            drv.a.run_requests = drv.spent() + 2 * drv.a.group_requests + drv.group_requests + drv.end_requests \
                + 2 * gr.ASK
        self.assertEqual(self.drive_out(*self.outage(after=1, then=ceiling)), 1, self.printed)
        self.assertEqual((self.lines("pause_end")[0]["asks"], self.lines("pause_end")[0]["ended"]),
                         (2, "run request ceiling"))
        self.assertEqual((self.journal()[-1]["why"], self.journal()[-1]["finality"]), ("run request ceiling", None))

    def test_a_stop_during_a_pause_leaves_the_end_check_to_end(self):
        sleep = r2run._sleep

        def hup(s):
            sleep(s)
            if sum(self.clock.slept) == 40:
                r2run._on_signal(signal.SIGHUP, None)
        p = self.outage(after=1)[0]
        self.assertEqual(self.drive_out(p, mock.patch.object(r2run, "_sleep", hup)), 1, self.printed)
        self.assertEqual((self.lines("pause_end")[0]["asks"], self.lines("pause_end")[0]["ended"]),
                         (1, "stopped by operator"))
        self.assertEqual((self.journal()[-1]["why"], self.journal()[-1]["finality"]), ("stopped by operator", None))
        self.assertNotIn(" dropped ", self.dlog())
        self.out = False
        self.assertEqual(self.finish(), 0, self.printed)
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "not reached"), (3, "not reached")])

    def test_killed_during_a_pause_then_end(self):
        sleep = r2run._sleep

        def die(s):
            sleep(s)
            if sum(self.clock.slept) == 45:
                raise Killed
        p = self.outage(after=1)[0]
        with self.assertRaises(Killed):
            self.drive_out(p, mock.patch.object(r2run, "_sleep", die))
        self.assertEqual(self.kinds()[-1], "pause")
        self.out = False
        self.assertEqual(self.finish(), 0, self.printed)
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "not reached"), (3, "not reached")])
        self.assertEqual([(x["group"], x["end"], x["asks"], x["ended"]) for x in doc["pauses"]],
                         [(2, None, None, None)])

    def test_sighup_is_handled_like_sigterm(self):
        before = signal.getsignal(signal.SIGHUP)
        seen = []

        def hup(argv, args):
            if "--live" in args and gr.reading(args) == "g002-1-b":
                seen.append([signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)])
                if signal.getsignal(signal.SIGHUP) is r2run._on_signal:     # else SIGHUP would end the test run
                    os.kill(os.getpid(), signal.SIGHUP)
        self.seam.after.append(hup)
        self.assertEqual(self.drive(), 1, self.printed)
        self.assertEqual(seen, [[r2run._on_signal] * 3])
        self.assertEqual(signal.getsignal(signal.SIGHUP), before)
        self.assertEqual(self.journal()[-1]["why"], "stopped by operator")
        self.assertEqual([e["group"] for e in self.journal()[-1]["finality"]], [1])

    def test_the_sum_refuses_a_pause_line_out_of_place(self):
        self.assertEqual(self.drive_out(*self.outage(after=1, back=30)), 0, self.printed)
        lines = self.raw().splitlines(keepends=True)
        i = self.kinds().index("pause")
        for bad in (lines[:i] + lines[i + 1:],                              # a pause_end without its pause
                    lines[:i + 1] + lines[i + 2:],                          # a pause followed by a before line
                    lines[:i] + [lines[i + 1], lines[i]] + lines[i + 2:]):  # the two the other way round
            with self.subTest(n=len(bad)):
                with open(os.path.join(self.run, "journal.jsonl"), "wb") as f:
                    f.writelines(bad)
                code, err, doc = self.summed()
                self.assertEqual(code, 2)
                self.assertIn("pause", err)


class Lock(unittest.TestCase):
    def test_a_child_holds_the_run_folder_until_it_ends(self):
        """The driver passes its lock to every child it starts; a child outlives a killed driver (its own session),
        and `end` is refused until it has ended."""
        with tempfile.TemporaryDirectory() as run:
            fd = r2run._lock(run)
            with mock.patch.object(r2run, "_lock_fd", fd):
                p = RUN_CHILD([sys.executable, "-c", "import time; time.sleep(60)"], os.path.join(run, "c.out"))
            os.close(fd)                          # the driver is gone
            try:
                self.assertIsNone(r2run._lock(run))
            finally:
                p.kill()
                p.wait()
            fd = r2run._lock(run)
            self.assertIsNotNone(fd)
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
