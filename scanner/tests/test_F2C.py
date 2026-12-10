# SPDX-License-Identifier: Apache-2.0
"""The freeze fixes: `r2._merge`'s key-count check and `r2run.py size` (package F2-c).

- `r2._merge` refuses two readings whose key-class counts of one object do not add up to the same number of keys
  (its own test), and the agree path's both-readings rule shows in the floor markdown only with two readings.
- `r2run.py size` (rulings A and B): the full run's group size and ceilings from the pilot's own files. Each of the
  rehearsal's three times (10, 5, not asked for), worked figures for G = 10, 5 and 2 and the edges;
  every malformed journal refused with no figure printed; and it opens nothing but the journal, the two summaries of
  the pilot's last attempt and ROWS, and sends nothing.
The rehearsal of the plan's own `size` command on a real driver pilot is in tests/test_live_run_plan.py.

Run: PYTHONPATH=<project>/tools/nonet python3 tests/test_F2C.py
"""
import builtins
import contextlib
import datetime
import io
import json
import math
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import r2  # noqa: E402
import r2run  # noqa: E402

T0 = datetime.datetime(2026, 12, 9, tzinfo=datetime.timezone.utc)
HOSTS = {"a": ["https://a1.example/", "https://a2.example/"], "b": ["https://b1.example/", "https://b2.example/"]}


def stamp(sec):
    return (T0 + datetime.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Size(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="f2c-size-")
        self.addCleanup(shutil.rmtree, self.d)
        lst = os.path.join(self.d, "list.txt")
        with open(lst, "w") as f:
            f.write("".join("0x%040x\n" % (i + 1) for i in range(500)))
        self.rows = os.path.join(self.d, "rows.json")
        r2.rows(lst, self.rows)

    def pilot(self, s, planned=10, h=1000, t=1500, w=None, attempts=1, edit=None):
        """A pilot folder as the driver writes it (journal plan, before, after and end lines; the last attempt's two
        summary.json); w: the driver run in whole seconds (end time - plan time + 1). -> the journal's path."""
        run = tempfile.mkdtemp(dir=self.d)
        w = math.ceil(s) + 60 if w is None else w
        plan = {"kind": "plan", "schema": r2.JOURNAL_SCHEMA, "group_size": planned, "scanner_version": "v",
                "groups": [{"group": 1, "rows": ["r%03d" % i for i in range(1, planned + 1)], "file": "rows-g001.json",
                            "sha256": "0" * 64}], "hosts": HOSTS, "lag": 2,
                "limits": {"rate_wait": 30, "group_seconds": 1176}, "time": stamp(0)}
        lines = [plan]
        for k in range(1, attempts + 1):
            last = k == attempts
            lines += [{"kind": "before", "group": 1, "attempt": k, "block": 100 + k, "scanner_version": "v",
                       "time": stamp(0)},
                      {"kind": "after", "group": 1, "attempt": k, "verdict": "read" if last else "failed: x",
                       "wrote_rows": {"a": False, "b": False}, "seconds": {"a": s if last else 5000.0, "b": 0.5},
                       "time": stamp(0)}]
        lines.append({"kind": "end", "why": "all groups", "finality": [], "time": stamp(w - 1)})
        for x in "ab":
            os.makedirs(os.path.join(run, "g001-%d-%s" % (attempts, x)))
            with open(os.path.join(run, "g001-%d-%s" % (attempts, x), "summary.json"), "w") as f:
                json.dump({"http_requests": {"%s1.example" % x: h if x == "a" else 7, "%s2.example" % x: 3},
                           "http_total": t if x == "b" else 10}, f)
        if edit:
            lines = edit(lines, run)
        path = os.path.join(run, "journal.jsonl")
        with open(path, "w") as f:
            f.write("".join(json.dumps(x) + "\n" for x in lines))
        return path

    def size(self, journal, rows=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = r2run.main(["size", journal, rows or self.rows])
        return code, out.getvalue()

    def figures(self, out):
        return {ln.split()[0]: int(ln.split()[1]) for ln in out.splitlines()[1:] if ln.split()[1].isdigit()}

    # -- the rehearsal's three times, at the real pilot's 10 planned rows (s <= 392 s: 10; <= 784: 5; <= 1,960: 2)
    def test_time_392_gives_group_size_10(self):
        code, out = self.size(self.pilot(392.0))
        self.assertEqual((code, self.figures(out)["GROUP_SIZE"], self.figures(out)["GROUP_SECONDS"]), (0, 10, 1176))

    def test_time_392_001_gives_group_size_5(self):
        for s in (392.001, 392.0004):          # review finding 7: s is rounded up to the millisecond, never down
            code, out = self.size(self.pilot(s))
            self.assertEqual((code, self.figures(out)["GROUP_SIZE"], self.figures(out)["GROUP_SECONDS"]), (0, 5, 589))

    def test_time_1960_001_is_not_asked_for(self):
        code, out = self.size(self.pilot(1960.001))
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines()[1], "GROUP_SIZE not asked for: 3 x dur x 2 / 10 = 1177 s, more than 1176 s")
        self.assertEqual(len(out.splitlines()), 2, "no ceiling is printed")

    def test_the_design_figures_for_10_5_and_2_and_the_edges(self):
        """Figures for G = 10, 5 and 2 and the edges, computed by hand."""
        keys = ("GROUP_SIZE", "GROUP_SECONDS", "CEIL_HOST", "CEIL_TOTAL", "CEIL_RUN", "WINDOW")
        for s, want in ((350.5, (10, 1052, 3000, 4500, 905000, 134352)), (700.25, (5, 1051, 1500, 2250, 910000, 265271)),
                        (1100.0, (2, 660, 600, 900, 925000, 462260)), (392.0, (10, 1176)), (784.0, (5, 1176)),
                        (784.001, (2, 471)), (1960.0, (2, 1176))):
            with self.subTest(s=s):
                code, out = self.size(self.pilot(s))
                self.assertEqual(code, 0, out)
                self.assertEqual(tuple(self.figures(out)[k] for k in keys[:len(want)]), want)
        self.assertTrue(self.size(self.pilot(350.5))[1].startswith(
            "pilot: planned 10 rows, h 1000, req 1500, dur 350.500 s, w 411 s, H 4 hosts, rate wait 30 s; full run: N 500 rows"))

    def test_the_planned_rows_scale_never_the_rows_written(self):
        """Scaled by the pilot's PLANNED row count, from the plan line."""
        self.assertEqual(self.figures(self.size(self.pilot(39.2, planned=1))[1])["GROUP_SECONDS"], 1176)
        self.assertEqual(self.figures(self.size(self.pilot(39.201, planned=1))[1])["GROUP_SIZE"], 5)

    def test_the_last_attempt_is_used(self):
        code, out = self.size(self.pilot(350.5, attempts=2, w=6000))
        self.assertEqual((code, self.figures(out)["GROUP_SECONDS"]), (0, 1052))   # not attempt 1's 5,000 s

    def test_core_rule_the_ceilings_never_end_the_run_before_its_groups_need(self):
        """ready()'s reserve fits {CEIL_RUN} and {WINDOW} after every group's two attempts at their bounds."""
        for s in (350.5, 700.25, 1100.0, 1960.0):
            got = r2run.full_run_size(10, 1000, 1500, round(s * 1000), math.ceil(s) + 60, 4, 30, 500, 2)
            n, ask = 500 // got["GROUP_SIZE"], r2run.TRIES * 4
            spent = n * 2 * (2 * got["CEIL_TOTAL"] + 2 * ask) + ask * math.ceil(n / 40)
            self.assertLessEqual(spent, got["CEIL_RUN"])
            self.assertLessEqual(n * 2 * (got["GROUP_SECONDS"] + r2run.GRACE + r2run.KILL_WAIT), got["WINDOW"])

    # -- refusals: exit 2, "refused:", no figure
    def test_each_malformed_journal_is_refused(self):
        def drop(kind, n=1):
            def f(lines, run):
                hit = [i for i, x in enumerate(lines) if x["kind"] == kind][:n]
                return [x for i, x in enumerate(lines) if i not in hit]
            return f

        def plan_twice(lines, run):
            return [lines[0], lines[0]] + lines[1:]

        def with_(key, value, kind="after"):
            def f(lines, run):
                return [dict(x, **{key: value}) if x["kind"] == kind else x for x in lines]
            return f

        def no_summary(lines, run):
            os.remove(os.path.join(run, "g001-1-b", "summary.json"))
            return lines

        def two_groups(lines, run):
            lines[0] = dict(lines[0], groups=lines[0]["groups"] * 2)
            return lines
        cases = {"no plan line": drop("plan"), "two plan lines": plan_twice, "no end line": drop("end"),
                 "an attempt with no after line": drop("after"), "a plan of two groups": two_groups,
                 "the last attempt not read": with_("verdict", "void: block changed"),
                 "seconds not numbers": with_("seconds", {"a": "350", "b": 1}),
                 "seconds of one reading": with_("seconds", {"a": 350.5}),
                 "seconds true": with_("seconds", {"a": True, "b": 1}),
                 "a missing summary": no_summary, "no hosts": with_("hosts", {"a": []}, "plan"),
                 "no rate wait": with_("limits", {}, "plan"), "no plan time": with_("time", None, "plan"),
                 "a run shorter than its reading": with_("time", stamp(10), "end")}
        for why, edit in cases.items():
            with self.subTest(why):
                code, out = self.size(self.pilot(350.5, edit=edit))
                self.assertEqual(code, 2, out)
                self.assertTrue(out.startswith("refused: "), out)
                self.assertNotIn("GROUP_SIZE", out)
        code, out = self.size(os.path.join(self.d, "nothing.jsonl"))
        self.assertEqual((code, out.startswith("refused: ")), (2, True))
        code, out = self.size(self.pilot(350.5), os.path.join(self.d, "list.txt"))       # ROWS not a row file
        self.assertEqual((code, out.startswith("refused: ")), (2, True))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r2run.main(["size", "only-one"]), 2)

    def test_it_reads_only_its_inputs_and_sends_nothing(self):
        journal = self.pilot(350.5)
        run = os.path.dirname(journal)
        allowed = {journal, self.rows} | {os.path.join(run, "g001-1-%s" % x, "summary.json") for x in "ab"}
        opened, real = [], builtins.open

        def spy(path, *a, **k):
            opened.append(os.path.abspath(path))
            return real(path, *a, **k)

        def no_socket(*a, **k):
            raise AssertionError("a socket was opened")
        with mock.patch("builtins.open", spy), mock.patch.object(os, "open", no_socket), \
                mock.patch.object(socket, "socket", no_socket), mock.patch.object(socket, "create_connection", no_socket):
            code, out = self.size(journal)
        self.assertEqual(code, 0, out)
        self.assertEqual(set(opened), allowed)


class Merge(unittest.TestCase):
    def test_triples_of_different_sums_differ(self):
        """F2-c: one reading's malformed key-class counts are never hidden behind the other's."""
        x = {"key_ids": ["k0", "k1"], "visible": 2, "probably_visible": 0, "not_seen": 0}
        with self.assertRaises(r2._Differ):
            r2._merge(x, dict(x, visible=0, not_seen=1))
        self.assertEqual(r2._merge(x, dict(x, visible=0, not_seen=2))["visible"], 2)   # same sum: merged as before


if __name__ == "__main__":
    unittest.main()
