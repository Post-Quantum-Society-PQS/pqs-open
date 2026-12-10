# SPDX-License-Identifier: Apache-2.0
"""Short readings: attacks on the time gate, the sum, the driver and the pre-run file check (package GROUPS, tier A;
independent tester), on test_GROUPS's harness (in-process children, injected clocks, no-socket fake hosts). Each test
names its smallest input. Nothing here reads the wall clock or opens a socket.

Run: PYTHONPATH=<project>/tools/nonet python3 tests/test_GROUPS_tester.py
"""
import contextlib
import io
import json
import math
import os
import shutil
import signal
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_GROUPS as TG  # noqa: E402
import test_XNET3 as x3  # noqa: E402

net, r2, r2run, rpc = TG.net, TG.r2, TG.r2run, TG.rpc
U = r2.UNCHECKED


def figures(doc):
    """Everything a reader sees as a count: dimensions, table A, the floor lines and counters."""
    f = doc["floor"]
    return ({k: {x["bucket"]: x["rows"] for x in v} for k, v in doc["dimensions"].items()}, f["table_a"], f["lines"],
            {c: f[c] for c in ("exposed_all_read", "table_a_all_read", "exposed_one_reading", "no_delay", "token_vote",
                                 "hash_based", "keyless", "failed_read")})


# ---------------------------------------------------------------- the time gate (net)

class Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="groups-t-gate-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log, self.t = os.path.join(self.tmp, "requests.log"), [100.0]
        for k, v in dict(TG.FRESH(), LOG=self.log, _live=True, _clock=lambda: self.t[0]).items():
            p = mock.patch.object(net, k, v)
            p.start()
            self.addCleanup(p.stop)

    def sends(self):
        return sum(1 for f in r2.log_lines(self.log) if f[2:3] == ["send"])

    def test_the_bound_counts_from_when_it_is_set_and_holds_exactly_at_it(self):
        """Smallest input: bound 5 s set at t=100; requests at 104.999 leave, at 105.0 nothing leaves."""
        net.set_deadline(5)
        self.t[0] = 104.999
        net.fetch("https://one.example/x")
        self.t[0] = 105.0
        with self.assertRaises(net.Stopped):
            net.fetch("https://one.example/x")
        self.assertEqual((self.sends(), net.stopped()), (1, "time bound reached (5 s)"))
        stops = [f for f in r2.log_lines(self.log) if f[1:2] == ["stop"]]
        self.assertEqual(len(stops), 1)

    def test_a_non_live_run_is_never_stopped_and_a_later_live_one_is(self):
        net.set_deadline(1)
        self.t[0] = 10 ** 9
        with mock.patch.object(net, "_live", False):
            for _ in range(3):
                net.fetch("https://one.example/x")
        self.assertIsNone(net.stopped())
        with self.assertRaises(net.Stopped):
            net.fetch("https://one.example/x")

    def test_bad_bounds_refused(self):
        for bad in (0, -1, 1.5, True, "5"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                net.set_deadline(bad)
        self.assertIsNone(net._deadline)


# ---------------------------------------------------------------- the sum, on a cached run of three groups of two rows

class SumT(TG.Base):
    G, N_ROWS = 2, 6
    _cache = None
    p, edit, edit_journal, refused = TG.Sum.p, TG.Sum.edit, TG.Sum.edit_journal, TG.Sum.refused

    def setUp(self):
        super().setUp()
        if SumT._cache is None:
            self.assertEqual(self.drive(), 0)
            SumT._cache = tempfile.mkdtemp(prefix="groups-t-sum-")
            for x in ("run", "proj"):
                shutil.copytree(os.path.join(self.tmp, x), os.path.join(SumT._cache, x))
            shutil.copy(self.rows, os.path.join(SumT._cache, "rows.json"))
        else:
            shutil.rmtree(self.proj)
            for x in ("run", "proj"):
                shutil.copytree(os.path.join(SumT._cache, x), os.path.join(self.tmp, x))
            shutil.copy(os.path.join(SumT._cache, "rows.json"), self.rows)

    @classmethod
    def tearDownClass(cls):
        if cls._cache:
            shutil.rmtree(cls._cache, True)
            cls._cache = None

    def idx(self, kind, group):
        return [i for i, x in enumerate(self.journal()) if x["kind"] == kind and x.get("group") == group][0]

    def append(self, path, text):
        with open(path, "a") as f:
            f.write(text)

    def ok(self):
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        return doc

    def test_swapped_group_folders_refuse(self):
        """Smallest input: every g001-1-* and g002-1-* name swapped (folders, recordings, logs), or only the a side."""
        for sides in ("ab", "a"):
            with self.subTest(sides=sides):
                self.setUp()
                names = [n for n in os.listdir(self.run) if any(("g001-1-" + s) in n or ("g002-1-" + s) in n
                                                                for s in sides)]
                for n in names:
                    os.rename(self.p(n), self.p(n + ".swap"))
                for n in names:
                    m = n.replace("g001-1-", "g00X-1-").replace("g002-1-", "g001-1-").replace("g00X-1-", "g002-1-")
                    os.rename(self.p(n + ".swap"), self.p(m))
                code, err, doc = self.summed()
                self.assertEqual(code, 2, doc and self.verdicts(doc))
                self.assertRegex(err, "not at its group's block|different block numbers")

    def test_reordered_lines(self):
        """An after line before its before line refuses; whole groups in another order change no figure."""
        base = self.ok()
        j = self.journal()
        b2, a2 = self.idx("before", 2), self.idx("after", 2)
        j[b2], j[a2] = j[a2], j[b2]
        self.edit_journal(lambda x: x.__setitem__(slice(None), j))
        self.refused("an after line with no before line")
        self.setUp()
        j = self.journal()
        self.edit_journal(lambda x: x.__setitem__(slice(None), [j[0]] + j[5:7] + j[3:5] + j[1:3] + j[7:]))
        self.assertEqual(figures(self.ok()), figures(base))

    def test_a_torn_journal_after_group_2s_before_line(self):
        """A crash while group 2's after line was written: the journal ends in half of it, group 3 never started.
        Group 1 void (no end line), group 2 failed (no after line), group 3 not reached: all six rows unchecked."""
        with open(self.p("journal.jsonl")) as f:
            lines = f.readlines()
        a2 = self.idx("after", 2)
        with open(self.p("journal.jsonl"), "w") as f:
            f.writelines(lines[:a2] + [lines[a2][:30]])
        for n in os.listdir(self.run):
            if "g003-" in n:
                (shutil.rmtree if os.path.isdir(self.p(n)) else os.remove)(self.p(n))
        doc = self.ok()
        self.assertEqual(self.verdicts(doc), [(1, "void"), (2, "failed"), (3, "not reached")])
        self.assertEqual((self.unchecked(doc), doc["journal_last_line_dropped"]), (6, True))

    def test_finality_entries_edited(self):
        """The end line's entry for group 2 names another attempt, another block, a different hash, or is there
        twice; the after line's finality names a different hash: each makes the group void, never read."""
        h = "0x" + "ab" * 32
        for why, fn in (
                ("attempt", lambda j, e: e.update(attempt=2)),
                ("block", lambda j, e: e.update(block=e["block"] + 1)),
                ("hash a", lambda j, e: e.update(a=h)),
                ("hash b missing", lambda j, e: e.update(b=None)),
                ("twice", lambda j, e: j[-1]["finality"].append(dict(e))),
                ("after", lambda j, e: j[self.idx("after", 2)]["finality"].update(b=h))):
            with self.subTest(why=why):
                self.setUp()

                def f(j):
                    fn(j, [e for e in j[-1]["finality"] if e["group"] == 2][0])
                self.edit_journal(f)
                doc = self.ok()
                self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "void"), (3, "read")])
                self.assertEqual(self.unchecked(doc), 2)

    def test_a_verdict_that_is_not_exactly_read_never_counts(self):
        for v in ("Read", "read ", "", None, 1, "void", "failed", "not reached", "read: yes"):
            with self.subTest(v=v):
                self.setUp()
                self.edit_journal(lambda j: j[self.idx("after", 2)].update(verdict=v))
                doc = self.ok()
                self.assertNotEqual(doc["groups"][1]["verdict"], "read")
                self.assertEqual(self.unchecked(doc), 2)

    def test_a_reading_folder_gone_is_doubt(self):
        """A before line whose reading folder is missing (the rest of the group's files stay): could not be checked."""
        shutil.rmtree(self.p("g002-1-a"))
        doc = self.ok()
        self.assertEqual(doc["groups"][1]["verdict"], "failed")
        self.assertEqual(self.unchecked(doc), 2)

    def test_the_canary_report_never_moves_a_figure(self):
        """A summary's evidence_canary edited to clean, or to every row in doubt, changes no count."""
        base = self.ok()
        clean = {"eip155:10": TG.CLEAN}
        dirty = {"eip155:10": dict(TG.CLEAN, dropped=["x"], doubt="no usable host", rows_in_doubt=2)}
        for ec in (clean, dirty, None):
            with self.subTest(ec=ec):
                self.setUp()
                for x in "ab":
                    self.edit(self.p("g002-1-%s" % x, "summary.json"), lambda d: d.update(evidence_canary=ec))
                self.assertEqual(figures(self.ok()), figures(base))

    def test_any_group_failed_any_way_only_grows_could_not_be_checked(self):
        """Test 6 widened: each group in turn, seven ways to fail or void it (journal or folders). No bucket, table
        cell, line or counter but could not be checked grows; it grows by the group's 2 rows; every share is over
        all 6 rows."""
        base = self.ok()
        bd, bt, bl, bc = figures(base)

        def kinds(g):
            nm = "g%03d-1-" % g
            return (("after failed", lambda: self.edit_journal(lambda j: j[self.idx("after", g)].update(
                        verdict="failed: planted"))),
                    ("after gone", lambda: self.edit_journal(lambda j: j.pop(self.idx("after", g)))),
                    ("end entry gone", lambda: self.edit_journal(lambda j: j[-1].update(
                        finality=[e for e in j[-1]["finality"] if e["group"] != g]))),
                    ("replay gone", lambda: shutil.rmtree(self.p(nm + "a-replay"))),
                    ("extra send", lambda: self.append(self.p(nm + "b.log"),
                                                       "2026-12-08T00:00:00Z 1-999 send x.example POST rpc=eth_call\n")),
                    ("stopped", lambda: self.edit(self.p(nm + "a", "summary.json"),
                                                  lambda d: d.update(stopped="time bound reached (9 s)"))),
                    ("other hash", lambda: self.edit(self.p(nm + "b", "summary.json"),
                                                     lambda d: d.update(block_hash="0x" + "ee" * 32))))
        for g in (1, 2, 3):
            for name, plant in kinds(g):
                with self.subTest(group=g, how=name):
                    self.setUp()
                    plant()
                    doc = self.ok()
                    self.assertNotEqual(doc["groups"][g - 1]["verdict"], "read")
                    nd, nt, nl, nc = figures(doc)
                    for k in bd:
                        for b in bd[k]:
                            if b != U:
                                self.assertLessEqual(nd[k][b], bd[k][b], (k, b))
                        self.assertEqual(nd[k][U] - bd[k][U], 2)
                        self.assertEqual(sum(nd[k].values()), 6)
                        for x in doc["dimensions"][k]:
                            self.assertEqual(x["share_of_all_rows"], x["rows"] / 6)
                        self.assertEqual(doc["unchecked_share"][k], nd[k][U] / 6)
                    for r in bt:
                        for c in bt[r]:
                            self.assertLessEqual(nt[r][c], bt[r][c])
                    for ln in bl:
                        if ln != U:
                            self.assertLessEqual(nl[ln], bl[ln])
                    self.assertEqual(nl[U], bl[U] + 2)
                    self.assertEqual(doc["floor"]["unchecked_share"], nl[U] / 6)
                    for c in bc:
                        self.assertLessEqual(nc[c], bc[c])

    def test_figures_do_not_depend_on_the_group_size(self):
        """The same six rows driven in groups of 3 and in one group of 6 give the figures of groups of 2."""
        base = self.ok()
        for g in (3, 6):
            with self.subTest(group=g):
                self.run = os.path.join(self.tmp, "run-g%d" % g)
                self.assertEqual(self.drive(group=g), 0)
                doc = self.ok()
                self.assertEqual(len(doc["groups"]), 6 // g)
                self.assertEqual(figures(doc), figures(base))


# ---------------------------------------------------------------- attempt 2 (a cached run where group 2 is retried)

class RetryT(TG.Base):
    _cache = None

    def setUp(self):
        super().setUp()
        if RetryT._cache is None:
            self.plant({"g002-1-a", "g002-1-b"})
            self.assertEqual(self.drive(), 0)
            RetryT._cache = tempfile.mkdtemp(prefix="groups-t-retry-")
            for x in ("run", "proj"):
                shutil.copytree(os.path.join(self.tmp, x), os.path.join(RetryT._cache, x))
            shutil.copy(self.rows, os.path.join(RetryT._cache, "rows.json"))
        else:
            shutil.rmtree(self.proj)
            for x in ("run", "proj"):
                shutil.copytree(os.path.join(RetryT._cache, x), os.path.join(self.tmp, x))
            shutil.copy(os.path.join(RetryT._cache, "rows.json"), self.rows)

    @classmethod
    def tearDownClass(cls):
        if cls._cache:
            shutil.rmtree(cls._cache, True)
            cls._cache = None

    def test_the_run_reads_attempt_2(self):
        code, err, doc = self.summed()
        self.assertEqual((code, self.verdicts(doc), doc["groups"][1]["attempt"]),
                         (0, [(1, "read"), (2, "read"), (3, "read")], 2))

    def test_attempt_2_folders_under_attempt_1_names_refuse(self):
        """Attempt 2's lines dropped and its folders renamed to attempt 1's: the readings are not at attempt 1's
        block, so the sum refuses."""
        for n in os.listdir(self.run):
            if "g002-1-" in n:
                (shutil.rmtree if os.path.isdir(os.path.join(self.run, n)) else os.remove)(os.path.join(self.run, n))
        for n in os.listdir(self.run):
            if "g002-2-" in n:
                os.rename(os.path.join(self.run, n), os.path.join(self.run, n.replace("g002-2-", "g002-1-")))
        j = [x for x in self.journal() if not (x.get("group") == 2 and x.get("attempt") == 2)]
        j = [dict(x, verdict="read", finality={"a": None, "b": None}) if x["kind"] == "after" and x["group"] == 2
             else x for x in j]
        with open(os.path.join(self.run, "journal.jsonl"), "w") as f:
            f.writelines(json.dumps(x) + "\n" for x in j)
        code, err, _ = self.summed()
        self.assertEqual(code, 2)
        self.assertIn("not at its group's block", err)

    def test_attempt_2_lines_dropped_its_folders_kept_refuse(self):
        j = [x for x in self.journal() if not (x.get("group") == 2 and x.get("attempt") == 2)]
        with open(os.path.join(self.run, "journal.jsonl"), "w") as f:
            f.writelines(json.dumps(x) + "\n" for x in j)
        code, err, _ = self.summed()
        self.assertEqual(code, 2)
        self.assertIn("no before line names: g002-2-a", err)

    def test_a_row_file_of_attempt_2_copied_into_attempt_1_refuses(self):
        os.makedirs(os.path.join(self.run, "g002-1-b", "results"), exist_ok=True)
        shutil.copy(os.path.join(self.run, "g002-2-b", "results", "r002.json"),
                    os.path.join(self.run, "g002-1-b", "results", "r002.json"))
        code, err, _ = self.summed()
        self.assertEqual(code, 2)
        self.assertIn("attempt 2 whose attempt 1 wrote rows", err)


# ---------------------------------------------------------------- the driver

class DriverT(TG.Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(r2run._stopping.clear)
        self.in_child = [False]
        self.seam.before.append(lambda argv, args: self.in_child.__setitem__(0, True))
        self.seam.after.append(lambda argv, args: self.in_child.__setitem__(0, False))

    def need(self, groups=3):
        return 2 * 20000 + 2 * TG.ASK + TG.ASK * math.ceil(groups / rpc.MAX_ITEMS)

    def all_sends(self):
        return sum(r2run._sends(os.path.join(self.run, x)) for x in os.listdir(self.run) if x.endswith(".log"))

    def test_run_request_ceiling_exactly_at_the_reserve(self):
        """Smallest inputs: --run-requests = the first group's reserve (group 1 is read, then the run ends) and one
        less (no group starts, nothing is sent)."""
        self.assertEqual(self.drive(run_requests=self.need()), 1)
        self.assertEqual(([b["group"] for b in self.lines("before")], self.journal()[-1]["why"]),
                         ([1], "run request ceiling"))
        self.assertLessEqual(self.all_sends(), self.need())
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "not reached"), (3, "not reached")])
        self.run = os.path.join(self.tmp, "run2")
        self.assertEqual(self.drive(run_requests=self.need() - 1), 1)
        self.assertEqual((self.lines("before"), self.journal()[-1]["why"], self.all_sends()),
                         ([], "run request ceiling", 0))
        self.assertEqual(self.summed()[2]["unchecked_reasons"]["not reached"], 3)

    def test_run_window_exactly_at_the_reserve(self):
        need = 3 * TG.ASK * r2run.DRIVER_SECONDS + 1000 + r2run.GRACE
        self.assertEqual(self.drive(run_seconds=need), 1)
        self.assertEqual(([b["group"] for b in self.lines("before")], self.journal()[-1]["why"]),
                         ([1], "run time window"))
        self.run = os.path.join(self.tmp, "run2")
        self.assertEqual(self.drive(run_seconds=need - 1), 1)
        self.assertEqual((self.lines("before"), self.journal()[-1]["why"], self.all_sends()),
                         ([], "run time window", 0))

    def limit_reading_a(self, groups):
        """base-rpc.publicnode.com (set a's readings only) answers 429 while a group in `groups` is read."""
        real = x3.SERVE["base-rpc.publicnode.com"]

        def h(payload):
            done = len(self.lines("after")) if os.path.exists(os.path.join(self.run, "journal.jsonl")) else 0
            return ("http", 429) if done + 1 in groups else real(payload)
        x3.SERVE["base-rpc.publicnode.com"] = h

    def test_two_strikes_do_not_end_the_run_three_do(self):
        self.limit_reading_a({1, 2})
        self.assertEqual(self.drive(), 0)
        self.assertEqual(self.journal()[-1]["why"], "all groups")
        self.assertEqual(self.clock.slept, [1] * 60, "a wait after groups 1 and 2 only")
        self.run, self.clock.slept[:] = os.path.join(self.tmp, "run2"), []
        self.limit_reading_a({1, 2, 3})
        self.assertEqual(self.drive(), 1)
        self.assertEqual(self.journal()[-1]["why"], "rate limit: one host limited in 3 readings")
        self.assertEqual(self.journal()[-1]["finality"], [])

    def stray(self, where):
        """Group 2 attempt 1: both readings stop with no row (a planted ceiling); then one file is put in reading
        a's `where` (or its summary lists one row as scanned)."""
        self.plant({"g002-1-a", "g002-1-b"})

        def h(argv, args):
            if TG.reading(args) == "g002-1-a" and "--live" in args:
                if where == "summary":
                    path = os.path.join(TG.flag(args, "--out"), "summary.json")
                    with open(path) as f:
                        d = json.load(f)
                    d["rows"][0]["state"] = "scanned"
                    with open(path, "w") as f:
                        json.dump(d, f)
                    return
                d = TG.flag(args, "--records") if where == "records" else os.path.join(TG.flag(args, "--out"), where)
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "r002.json"), "w") as f:
                    f.write("{}")
        self.seam.after.append(h)

    def test_one_row_written_by_one_reading_forbids_the_retry(self):
        for where in ("results", "evidence", "bundles", "records", "summary"):
            with self.subTest(where=where):
                self.run = os.path.join(self.tmp, "run-" + where)
                self.seam.after[1:] = []
                self.seam.before[1:] = []
                self.stray(where)
                self.drive()
                a2 = [a for a in self.lines("after") if a["group"] == 2]
                self.assertEqual([a["attempt"] for a in a2], [1])
                self.assertEqual(a2[0]["wrote_rows"], {"a": True, "b": False})
                self.assertNotEqual(a2[0]["verdict"], "read")
                code, err, doc = self.summed()
                self.assertEqual(code, 0, err)
                self.assertNotEqual(doc["groups"][1]["verdict"], "read")

    def test_files_changed_after_a_failed_attempt_stop_the_retry(self):
        self.plant({"g002-1-a", "g002-1-b"})

        def h(argv, args):
            if TG.reading(args) == "g002-1-b-replay":
                with open(os.path.join(self.proj, "exposure-scanner", "scan.py"), "a") as f:
                    f.write("# edited\n")
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 1)
        self.assertEqual([(b["group"], b["attempt"]) for b in self.lines("before")], [(1, 1), (2, 1)])
        self.assertEqual(self.journal()[-1]["why"], "scanner files changed")

    def test_stop_between_the_readings_and_the_finality(self):
        """The operator's stop arrives while group 2's last check runs (after both readings, before the finality):
        group 2 fails, group 1 keeps its end-of-run finality, group 3 is not reached."""
        def h(argv, args):
            if os.path.basename(argv[-1]) == "g002-1-b-replay" and argv[-3] == "compare":
                r2run._on_signal(signal.SIGINT, None)
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 1)
        self.assertEqual([a["verdict"] for a in self.lines("after")], ["read", "failed: stopped by operator"])
        self.assertEqual(self.journal()[-1]["why"], "stopped by operator")
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "failed"), (3, "not reached")])

    def test_stop_during_the_finality_ask(self):
        """The stop arrives while the driver asks group 2's block hash: group 2 is read (its finality came back),
        and both groups get their end-of-run finality."""
        host = net.host(rpc.chosen(rpc.ENDPOINTS, TG.OPS_A.split(","))[0])
        real = x3.SERVE[host]

        def h(payload):
            if not self.in_child[0] and any(x["method"] == "eth_getBlockByNumber" for x in payload) \
                    and len(self.lines("before")) == 2 and len(self.lines("after")) == 1:
                r2run._on_signal(signal.SIGINT, None)
            return real(payload)
        x3.SERVE[host] = h
        self.assertEqual(self.drive(), 1)
        self.assertEqual([a["verdict"] for a in self.lines("after")], ["read", "read"])
        self.assertEqual([e["group"] for e in self.journal()[-1]["finality"] if e["a"] and e["b"]], [1, 2])
        self.assertEqual(self.verdicts(self.summed()[2]), [(1, "read"), (2, "read"), (3, "not reached")])

    def test_no_driver_host_left_at_the_end_of_run_check(self):
        """Every set-a host answers 429 to the end-of-run hash batch: nothing is counted as read, and nothing more
        is sent to a limited host."""
        asked = []
        for u in rpc.chosen(rpc.ENDPOINTS, TG.OPS_A.split(",")):
            def h(payload, real=x3.SERVE[net.host(u)], host=net.host(u)):
                if not self.in_child[0] and len(self.lines("after")) == 3:
                    asked.append(host)
                    return ("http", 429)
                return real(payload)
            x3.SERVE[net.host(u)] = h
        code = self.drive()
        self.assertLessEqual(len(asked), r2run.TRIES * len(rpc.chosen(rpc.ENDPOINTS, TG.OPS_A.split(","))))
        self.assertEqual(len(asked), len(set(asked)), "a limited host is asked once")
        doc = self.summed()[2]
        self.assertEqual([v for _, v in self.verdicts(doc)], ["void"] * 3)
        self.assertEqual(self.unchecked(doc), 3)

    def lose_set_a_at_the_end(self):
        for u in rpc.chosen(rpc.ENDPOINTS, TG.OPS_A.split(",")):
            def h(payload, real=x3.SERVE[net.host(u)]):
                if not self.in_child[0] and len(self.lines("after")) == 3:
                    return ("http", 429)
                return real(payload)
            x3.SERVE[net.host(u)] = h

    def test_T2_no_driver_host_left_at_the_end_check_ends_non_zero(self):
        """Tester T2 (fixed): every set-a driver host limited at the end-of-run check: exit 1, and the end line
        names "rate limit: no driver host of set a left", never "all groups"."""
        self.lose_set_a_at_the_end()
        code = self.drive()
        self.assertEqual((code, self.journal()[-1]["why"]), (1, "rate limit: no driver host of set a left"))


# ---------------------------------------------------------------- the pre-run file check

class FileCheckT(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="groups-t-tree-")
        self.addCleanup(shutil.rmtree, self.root, True)
        TG.write_tree(self.root)
        with open(os.path.join(self.root, "tools", "accepted.sha256"), "rb") as f:
            self.listed = f.read()
        self.s = os.path.join(self.root, "exposure-scanner")

    def check(self, listed=None):
        return r2.file_check(self.listed if listed is None else listed, self.root)

    def test_a_renamed_file(self):
        os.rename(os.path.join(self.s, "scan.py"), os.path.join(self.s, "scan2.py"))
        self.assertEqual(self.check(), ["listed file missing: exposure-scanner/scan.py",
                                        "unlisted file: exposure-scanner/scan2.py"])

    def test_symlinks(self):
        os.symlink(os.path.join(self.s, "scan.py"), os.path.join(self.s, "link.py"))
        self.assertEqual(self.check(), ["unlisted file: exposure-scanner/link.py"])
        os.remove(os.path.join(self.s, "link.py"))
        os.symlink(os.path.join(self.root, "nowhere"), os.path.join(self.s, "dangling.py"))
        self.assertEqual(self.check(), ["unlisted file: exposure-scanner/dangling.py"])
        os.remove(os.path.join(self.s, "dangling.py"))
        other = os.path.join(self.root, "other.py")
        with open(other, "w") as f:
            f.write("# other\n")
        os.remove(os.path.join(self.s, "r2.py"))
        os.symlink(other, os.path.join(self.s, "r2.py"))          # a listed name pointing at other bytes
        self.assertEqual(self.check(), ["listed file changed: exposure-scanner/r2.py"])

    def test_files_in_subfolders_and_pyc_outside_pycache(self):
        for rel in ("exposure-scanner/patterns/sub/zz.py", "exposure-scanner/patterns/pack.pyc",
                    "exposure-scanner/__init__.py", "exposure-scanner/patterns/__pycache__",
                    "exposure-scanner/x/__pycache__/../y.py"):
            with self.subTest(rel=rel):
                path = os.path.normpath(os.path.join(self.root, rel))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if os.path.isdir(path):
                    continue
                with open(path, "w") as f:
                    f.write("x")
                self.assertEqual(self.check(), ["unlisted file: " + os.path.relpath(path, self.root)])
                os.remove(path)
        os.makedirs(os.path.join(self.s, "x", "__pycache__"), exist_ok=True)
        with open(os.path.join(self.s, "x", "__pycache__", "y.cpython-314.pyc"), "w") as f:
            f.write("x")
        self.assertEqual(self.check(), [])        # never loaded: every child runs with -X pycache_prefix

    def test_a_file_named_pycache(self):
        with open(os.path.join(self.s, "patterns", "__pycache__"), "w") as f:
            f.write("x")
        self.assertEqual(self.check(), ["unlisted file: exposure-scanner/patterns/__pycache__"])

    def test_an_unreadable_folder_refuses(self):
        d = os.path.join(self.s, "locked")
        os.makedirs(d)
        os.chmod(d, 0)
        self.addCleanup(os.chmod, d, 0o755)
        if os.access(d, os.R_OK):
            self.skipTest("running as a user that reads any folder")
        self.assertIn("a folder could not be read (PermissionError)", self.check())

    def test_T1_a_path_listed_twice_with_one_wrong_hash_refuses(self):
        """Tester T1 (fixed): a path listed twice refuses, whichever line is wrong.
        As `shasum -c` checks it (design 6): every line must hash as recorded. Smallest input: the list with one
        extra line for a listed file, a wrong hash, before its right line."""
        text = self.listed.decode()
        line = [x for x in text.splitlines() if x.endswith("  exposure-scanner/scan.py")][0]
        bad = "0" * 64 + "  exposure-scanner/scan.py\n"
        self.assertNotEqual(self.check((bad + text).encode()), [])
        self.assertNotEqual(self.check((text + bad).encode()), [])
        self.assertIn(line, text)


# ---------------------------------------------------------------- part 2 review F2, F3, F7 (fail until the fix)

ALL_EVIDENCE = sorted("eip155:%d" % cid for cid, _ in TG.scan.EVIDENCE.values())


class ReviewFixes(unittest.TestCase):
    def test_f2_a_stopped_reading_never_blames_hosts(self):
        """Smallest input: a summary stopped by the time bound whose every chain reports doubt with all rows in doubt
        (what a stop before the evidence reads leaves): the report says the reading stopped, names no host failure,
        and is never clean, even when its figures would otherwise be clean."""
        why = "time bound reached (1050 s)"
        bad = dict(TG.CLEAN, doubt="newest block not read (run stopped: %s)" % why, rows_in_doubt=2,
                   full_tx_block=None, end_readable=None, checks=0)
        for ec in ({c: bad for c in ALL_EVIDENCE}, {c: TG.CLEAN for c in ALL_EVIDENCE}):
            with self.subTest(clean_figures=ec[ALL_EVIDENCE[0]] is TG.CLEAN):
                got, clean, lines = r2run.canary({"stopped": why, "evidence_canary": ec}, 2)
                text = "\n".join(lines)
                self.assertFalse(clean)
                self.assertNotIn("no usable host", text)
                self.assertEqual(text.count("reading stopped (%s): canary figures not about hosts" % why), 1)
                self.assertEqual(text.count("canary figures not about hosts"), 1)

    def test_f7_clean_needs_checks_and_every_evidence_chain(self):
        full = {c: TG.CLEAN for c in ALL_EVIDENCE}
        self.assertTrue(r2run.canary({"stopped": None, "evidence_canary": full}, 2)[1])
        for name, ec in (("checks 0", dict(full, **{ALL_EVIDENCE[0]: dict(TG.CLEAN, checks=0)})),
                         ("checks not an int", dict(full, **{ALL_EVIDENCE[0]: dict(TG.CLEAN, checks=True)})),
                         ("one chain only", {ALL_EVIDENCE[0]: TG.CLEAN}),
                         ("one chain missing", {c: TG.CLEAN for c in ALL_EVIDENCE[1:]}),
                         ("an extra chain", dict(full, **{"eip155:999": TG.CLEAN}))):
            with self.subTest(name=name):
                self.assertFalse(r2run.canary({"stopped": None, "evidence_canary": ec}, 2)[1])

    def test_f3_the_report_only_end_reread_never_loses_a_finished_reading(self):
        """A reading whose net clock moves 100 s per request sent; unbounded it sends N requests, the last ones the
        evidence chains' end re-reads. With --max-seconds 100*(N-k), or --max-requests N-k, k = 1..4 (only end
        re-reads past the limit), the reading writes its rows, exits 0, leaves some chain's end_readable null, and
        sends nothing past the limit. (The guard as built keeps room for a re-read's retries, so it skips one
        request earlier than the limit itself: more doubt, never fewer rows.)"""
        tmp = tempfile.mkdtemp(prefix="groups-t-f3-")
        self.addCleanup(shutil.rmtree, tmp, True)
        rows = os.path.join(tmp, "rows.json")
        with open(os.path.join(tmp, "list.txt"), "w") as f:
            f.write("\n".join(TG.lp.LIST[:2]) + "\n")
        r2.rows(os.path.join(tmp, "list.txt"), rows)
        by_sends = lambda: 100 * sum(net._sent.values())                               # noqa: E731

        def read(name, *extra):
            TG.serve(TG.World())
            d = lambda x: os.path.join(tmp, name + x)                                  # noqa: E731
            code = TG.in_process([os.path.join(TG.SCANNER, "scan.py"), rows, "--rules", "control-1", "--block",
                                  "4998", "--logs", "rpc", "--operators", TG.OPS_A, "--out", d(""), "--record",
                                  d("-fx"), "--records", d("-rec"), "--overrides", d("-none"), "--live", d(".log"),
                                  "--max-per-host", "20000"] + list(extra), clock=by_sends)
            return code, r2._read_json(d(""), "summary.json"), d
        self.addCleanup(x3.SERVE.clear)
        code, s, d = read("free", "--max-requests", "20000")
        n = s["http_total"]
        sends = [f for f in r2.log_lines(d(".log")) if f[2:3] == ["send"]]
        for f in sends[-4:]:                      # each end re-read is one request: the header read alone (F2-b)
            self.assertEqual((f[-1], f[3] in TG.lp.MAIN_HOSTS), ("rpc=eth_getBlockByNumber", False), f)
        self.assertEqual((code, [c["end_readable"] for c in s["evidence_canary"].values()]), (0, [True] * 4))
        for k in (1, 2, 3, 4):
            for name, extra in (("bound", ("--max-requests", "20000", "--max-seconds", str(100 * (n - k)))),
                                ("ceiling", ("--max-requests", str(n - k)))):
                with self.subTest(name=name, k=k):
                    code, s, d = read("%s%d" % (name, k), *extra)
                    self.assertTrue(r2.wrote_rows(d(""), d("-rec")), (code, s.get("stopped")))
                    self.assertEqual((code, s["stopped"]), (0, None))
                    self.assertLessEqual(s["http_total"], n - k)
                    self.assertEqual(r2.request_log_check(d(".log"), s), "ok")
                    self.assertIn(None, [c["end_readable"] for c in s["evidence_canary"].values()])


if __name__ == "__main__":
    unittest.main()
