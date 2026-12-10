# SPDX-License-Identifier: Apache-2.0
"""r2.py on a run that stopped early (package R2-STOP, tier A; independent tester). X-NET-3: summary.json `stopped` =
reason, the recording ends in one {"stop": reason} line, rows never read stay "not-reached". The rules tested (8 Dec): 1
fixed sentence before any figure + machine fields; 2 "not-reached" rows only on "not read (run stopped)"; 3 refusals; 4
compare; 5 no figure higher than the truth, no less doubt. Recording form from ruling T-4: a stop line that is not the
last line, or two stop lines, is malformed. Helpers come from the accepted test_r2_tester.py (imported, not edited).

Run: PYTHONPATH=<project>/tools/nonet python3 test_r2_stop_tester.py
"""
import hashlib
import json
import sys
import os
import unittest

import r2
from test_r2_tester import Base, aggregate, buckets, cli, real

U = r2.UNCHECKED
REASON = "rate-limited: no main-chain host left that is not limited"     # a real net form (round 3)
SHOWN = "rate limited, no host left"


def rid(i):
    return "r%03d" % i


def tgt(i):
    return "eip155:1:0x%040x" % (0x1000 + i)


class Stop(Base):
    def run_dir(self, n=4, read=(0,), states=None, stopped=REASON, rec_lines=None, name="run", extra=None,
                results_for=None):
        """n rows; rows in `read` scanned with case-01's real result; the rest "not-reached" (or `states`).
        stopped: reason / None / "absent" (no X-NET-3 fields at all). rec_lines: the recording's lines."""
        run = os.path.join(self.root, name)
        os.makedirs(os.path.join(run, "results"), exist_ok=True)
        rows = [{"row_id": rid(i), "target": tgt(i)} for i in range(n)]
        for i in (read if results_for is None else results_for):
            doc = dict(real(1), row_id=rid(i), target=tgt(i))
            with open(os.path.join(run, "results", rid(i) + ".json"), "w") as f:
                json.dump(doc, f)
        st = states or {}
        summary = {"run_id": "run-a", "rules": "control-1", "count_default": False, "chain": "eip155:1",
                   "block": 21_000_000, "replay": True, "record": False, "failed": [], "log": [], "requests": [],
                   "error": None,
                   "rows": [{"row_id": r["row_id"], "target": r["target"],
                             "state": st.get(i, "scanned" if i in read else "not-reached")} for i, r in enumerate(rows)]}
        if stopped != "absent":
            summary.update(stopped=stopped, limited_hosts=[])
        summary.update(extra or {})
        with open(os.path.join(run, "summary.json"), "w") as f:
            json.dump(summary, f)
        rows_path = os.path.join(self.root, "rows.json")
        with open(rows_path, "w") as f:
            json.dump(rows, f)
        os.makedirs(os.path.join(self.root, "rec-" + name), exist_ok=True)
        rec = os.path.join(self.root, "rec-" + name, "calls.jsonl")
        if rec_lines is None:
            rec_lines = ['{"k":1}'] + (['{"stop":%s}' % json.dumps(stopped)] if isinstance(stopped, str) and stopped != "absent" else [])
        with open(rec, "w") as f:
            f.write("".join(x + "\n" for x in rec_lines))
        return run, rows_path, rec

    def agg(self, *a, **k):
        run, rows_path, rec = self.run_dir(*a, **k)
        return aggregate(self.root, run, rows_path, rec)

    def refused(self, *a, **k):
        code, doc, so, se, out = self.agg(*a, **k)
        self.assertEqual(code, 2, (so, se))
        self.assertIsNone(doc)
        self.assertFalse(os.path.exists(out + ".md"))
        return se


class Stopped(Stop):
    def test_sentence_first_and_fields(self):
        code, doc, so, se, out = self.agg(n=4, read=(0,))
        self.assertEqual(code, 0, se)
        md = open(out + ".md").read().splitlines()
        self.assertEqual(md[0], r2.STOPPED % SHOWN)
        self.assertEqual(doc["schema"], "pqs-r2-aggregate/3")      # F2b review F8: floor X of Y
        self.assertEqual((doc["stopped"], doc["stop_reason"], doc["not_read"], doc["rows_read"], doc["rows"]),
                         (True, REASON, 3, 1, 4))
        # ruling 5: header with read / not read counts, counts only
        self.assertTrue(md[2].startswith("Control-1 rules, block 21000000, 4 contracts: 1 read, 3 %s." % r2.NOT_READ),
                        md[2])
        first_fig = next(i for i, l in enumerate(md) if l.startswith("|"))
        self.assertLess(2, first_fig)
        self.assertNotIn("%", "\n".join(md))

    def test_unread_in_no_table_and_not_unchecked(self):
        code, doc, so, se, out = self.agg(n=5, read=(0, 1))
        self.assertEqual(code, 0)
        for k, b in buckets(doc).items():
            self.assertEqual(sum(b.values()), 2, k)
            self.assertNotIn(U, b)
            self.assertNotIn(r2.NOT_READ, b)
        self.assertEqual(doc["unchecked_share"], {"keys": None, "delay": None, "exposed": None})
        md = open(out + ".md").read()
        self.assertEqual(md.count("(could not be checked: 0 of the 2 contracts read)"), 3)

    def test_unread_with_a_favourable_result_file_is_still_unread(self):
        # a "not-reached" row whose results file exists (left from elsewhere) must not enter a table
        code, doc, *_ = self.agg(n=3, read=(0,), results_for=(0, 1, 2))
        self.assertEqual((code, doc["not_read"]), (0, 2))
        self.assertEqual(sum(buckets(doc)["keys"].values()), 1)

    def test_every_row_unread(self):
        self.refused(n=3, read=())                                # ruling 3: no row read -> exit 2, nothing written

    def test_stop_after_every_row_read_still_says_so(self):
        code, doc, so, se, out = self.agg(n=2, read=(0, 1))
        self.assertEqual((code, doc["stopped"], doc["not_read"]), (0, True, 0))
        self.assertEqual(open(out + ".md").read().splitlines()[0], r2.STOPPED % SHOWN)

    def test_complete_x_net_3_run_has_no_sentence(self):
        code, doc, so, se, out = self.agg(n=2, read=(0, 1), stopped=None)
        self.assertEqual((code, doc["stopped"], doc["stop_reason"], doc["not_read"]), (0, False, None, 0))
        md = open(out + ".md").read()
        self.assertNotIn("stopped early", md)
        self.assertNotIn(r2.NOT_READ, md)

    def test_pre_x_net_3_summary_reads_as_complete(self):
        code, doc, so, se, out = self.agg(n=2, read=(0, 1), stopped="absent")
        self.assertEqual((code, doc["stopped"], doc["not_read"]), (0, False, 0))


class States(Stop):
    def test_not_reached_in_a_run_that_did_not_stop_is_unchecked(self):
        code, doc, so, se, out = self.agg(n=3, read=(0,), stopped=None)
        self.assertEqual(code, 0, se)
        self.assertEqual(doc["not_read"], 0)
        self.assertEqual(buckets(doc)["keys"].get(U), 2)
        self.assertNotIn(r2.NOT_READ, open(out + ".md").read())

    def test_not_reached_in_a_pre_x_net_3_run_is_unchecked(self):
        code, doc, *_ = self.agg(n=3, read=(0,), stopped="absent")
        self.assertEqual((code, doc["not_read"], buckets(doc)["keys"].get(U)), (0, 0, 2))

    def test_mixed_states_is_not_read_as_scanned(self):
        run, rows_path, rec = self.run_dir(n=2, read=(0, 1))
        s = json.load(open(os.path.join(run, "summary.json")))
        s["rows"].append({"row_id": rid(1), "target": tgt(1), "state": "not-reached"})
        json.dump(s, open(os.path.join(run, "summary.json"), "w"))
        code, doc, *_ = aggregate(self.root, run, rows_path, rec)
        self.assertEqual(code, 0)
        b = buckets(doc)["keys"]
        self.assertEqual(b.get(U, 0) + doc["not_read"], 1)      # never a plain figure from a doubtful row

    def test_row_absent_from_summary_is_unchecked_not_dropped(self):
        run, rows_path, rec = self.run_dir(n=3, read=(0, 1))
        s = json.load(open(os.path.join(run, "summary.json")))
        s["rows"] = [x for x in s["rows"] if x["row_id"] != rid(1)]
        json.dump(s, open(os.path.join(run, "summary.json"), "w"))
        code, doc, *_ = aggregate(self.root, run, rows_path, rec)
        self.assertEqual((code, doc["not_read"], buckets(doc)["keys"].get(U)), (0, 1, 1))

    def test_failed_row_in_a_stopped_run_stays_unchecked(self):
        code, doc, *_ = self.agg(n=3, read=(0,), states={1: "failed"})
        self.assertEqual((code, doc["not_read"], buckets(doc)["keys"].get(U)), (0, 1, 1))


class Refusals(Stop):
    def test_no_summary(self):
        run, rows_path, rec = self.run_dir()
        os.remove(os.path.join(run, "summary.json"))
        code, doc, so, se, out = aggregate(self.root, run, rows_path, rec)
        self.assertEqual((code, doc), (2, None))

    def test_stop_line_but_no_stop_fields(self):
        self.refused(read=(0,), stopped="absent", rec_lines=['{"k":1}', '{"stop":"x"}'])

    def test_summary_stopped_recording_not(self):
        self.refused(read=(0,), rec_lines=['{"k":1}'])

    def test_summary_null_recording_stop_line(self):
        self.refused(read=(0,), stopped=None, rec_lines=['{"k":1}', '{"stop":"x"}'])

    def test_malformed_stopped(self):
        for bad in ("", False, 0, [], {}, True, 1):
            with self.subTest(bad=bad):
                self.refused(read=(0,), stopped=bad, rec_lines=['{"k":1}', '{"stop":"x"}'])
                self.refused(read=(0,), stopped=bad, rec_lines=['{"k":1}'])

    def test_malformed_limited_hosts(self):
        for bad in (None, "h", [1], {"h": 1}):
            with self.subTest(bad=bad):
                self.refused(read=(0,), extra={"limited_hosts": bad})

    def test_stop_line_not_last_no_stop_fields(self):
        # T-4: a stop line that is not the recording's last line is malformed; never read as complete
        self.refused(read=(0, 1, 2, 3), stopped="absent", rec_lines=['{"k":1}', '{"stop":"x"}', '{"k":2}'])

    def test_stop_line_then_torn_line_no_stop_fields(self):
        self.refused(read=(0, 1, 2, 3), stopped="absent", rec_lines=['{"k":1}', '{"stop":"x"}', '{"k":'])

    def test_stop_line_not_last_summary_null(self):
        self.refused(read=(0, 1, 2, 3), stopped=None, rec_lines=['{"k":1}', '{"stop":"x"}', '{"k":2}'])

    def test_two_stop_lines(self):
        # T-4: two stop lines are malformed
        self.refused(read=(0,), rec_lines=['{"k":1}', '{"stop":"%s"}' % REASON, '{"stop":"%s"}' % REASON])


class Compare(Stop):
    def two(self, a_kw, b_kw):
        a = self.run_dir(name="a", **a_kw)[0]
        b = self.run_dir(name="b", **b_kw)[0]
        return a, b

    def test_stopped_run_named_first_unread_left_out_exit_1(self):
        a, b = self.two(dict(n=4, read=(0, 1, 2, 3), stopped=None), dict(n=4, read=(0, 1)))
        code, so, se = cli("compare", a, b)
        lines = so.splitlines()
        self.assertEqual(code, 1, se)
        self.assertEqual(lines[0], "run b stopped early (%s)" % SHOWN)
        self.assertIn("left out, %s in a run: 2 rows" % r2.NOT_READ, lines)
        self.assertTrue(any(l.startswith("equal: 2 rows compared") for l in lines), lines)

    def test_both_stopped_left_out_is_union(self):
        a, b = self.two(dict(n=4, read=(0, 1, 2)), dict(n=4, read=(1, 2, 3)))
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 1, se)
        self.assertIn("left out, %s in a run: 2 rows" % r2.NOT_READ, so)
        self.assertIn("equal: 2 rows compared", so)

    def test_nothing_read_in_both_refused(self):
        a, b = self.two(dict(n=2, read=(0,)), dict(n=2, read=(1,)))
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 2, so)

    def test_malformed_stop_refused(self):
        a, b = self.two(dict(n=2, read=(0, 1), stopped=None), dict(n=2, read=(0, 1), stopped=""))
        self.assertEqual(cli("compare", a, b)[0], 2)

    def test_summary_not_an_object_refused(self):
        a, b = self.two(dict(n=2, read=(0, 1), stopped=None), dict(n=2, read=(0, 1), stopped=None))
        with open(os.path.join(b, "summary.json"), "w") as f:
            f.write("[]")
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 2, se[-300:])
        self.assertNotIn("Traceback", se)


CEIL = "request ceiling reached at %s (200 of 200 in all, 0 of 100 for this host)"     # net.py's own form


class Round2Shares(Stop):
    """Ruling 5: while any row is unread, counts only; a complete run renders as the accepted r2."""
    def test_no_percentage_anywhere_with_unchecked_rows_too(self):
        code, doc, so, se, out = self.agg(n=6, read=(0, 1, 2), states={2: "failed"})
        self.assertEqual(code, 0, se)
        md = open(out + ".md").read()
        self.assertNotIn("%", md)
        self.assertNotIn("share", md)
        self.assertEqual(md.count("| | contracts read |"), 3)
        self.assertEqual(md.count("(could not be checked: 1 of the 3 contracts read)"), 3)
        self.assertTrue(all(v is None for v in doc["unchecked_share"].values()))
        self.assertTrue(all(x["share_of_all_rows"] is None for v in doc["dimensions"].values() for x in v))

    def test_compare_prints_no_share(self):
        a = self.run_dir(name="a", n=4, read=(0, 1, 2, 3), stopped=None)[0]
        b = self.run_dir(name="b", n=4, read=(0, 1))[0]
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 1, se)
        self.assertNotIn("%", so + se)

    # The accepted (pre-R2-FLOOR) page and document for exactly this run, pinned so the test never reads what the
    # project held before a merge. Computed 2026-12-08 by running the pre-merge r2.py `aggregate` on this run_dir
    # (n=3, read=(0, 1), row 2 failed), both stop forms giving the same bytes:
    # sha256 of its .md bytes, and of its .json without "schema" as json.dumps(..., sort_keys=True).
    ACCEPTED_MD_SHA256 = "3a79dae2fd86d7b2462d3a86ca43da8621947b413ecde83566c8bbc4eb68c7fb"
    ACCEPTED_JSON_SHA256 = "d244a8770deee0f1453efac4fb8fbc2404de7a82ae1758be409f2b8390d4a6b8"

    def test_complete_run_renders_as_accepted_r2(self):
        """R2-FLOOR: the accepted page, with the routes-found section above its tables (design 4)."""
        for stopped in ("absent", None):
            with self.subTest(stopped=stopped):
                run, rows_path, rec = self.run_dir(n=3, read=(0, 1), states={2: "failed"}, stopped=stopped)
                code, doc, so, se, out = aggregate(self.root, run, rows_path, rec, out_name="new")
                self.assertEqual(code, 0, se)
                # the routes-found section sits above the accepted tables, which stay byte for byte
                lines = open(out + ".md", "rb").read().split(b"\n")
                i = lines.index(b"**Routes found**")
                j = lines.index(b"**Complete answers (every route resolved)**")
                self.assertEqual((lines.count(b"**Routes found**"), lines[j + 1]), (1, b""))
                self.assertTrue(lines[j + 2].startswith(b"**Fewest elliptic-curve keys"), lines[j + 2])
                self.assertEqual(hashlib.sha256(b"\n".join(lines[:i] + lines[j + 2:])).hexdigest(),
                                 self.ACCEPTED_MD_SHA256)
                old = {k: v for k, v in doc.items() if k not in ("floor", "schema", "dropped_hosts")}
                self.assertEqual(hashlib.sha256(json.dumps(old, sort_keys=True).encode()).hexdigest(),
                                 self.ACCEPTED_JSON_SHA256)

CEILP = "request ceiling reached at %s (%s of %s in all, %s of %s for this host)"
RATE = "rate-limited: no main-chain host left that is not limited"
NOT_SHOWN = "reason not shown"


class Round3Shown(Stop):
    """Round 3 A: the rendered reason is a fixed phrase per known kind, or "reason not shown"; nothing copied.
    The JSON keeps the full reason."""
    def shown(self, reason, extra=None, read=(0,)):
        code, doc, so, se, out = self.agg(n=3, read=read, stopped=reason, extra=extra)
        self.assertEqual(code, 0, se)
        self.assertEqual(doc["stop_reason"], reason)
        md = open(out + ".md").read()
        return md.splitlines()[0], md

    def expect(self, reason, phrase, secret=None):
        first, md = self.shown(reason)
        self.assertEqual(first, r2.STOPPED % phrase)
        for part in (secret or []):
            self.assertNotIn(part.lower(), md.lower())

    def test_total_ceiling_any_host(self):
        for h in ("eth.llamarpc.com", "2001:db8::1", "rpcnode-7", "203.0.113.7", "RPC.EXAMPLE.ORG",
                  "rpc.example.org:8545", "h(9", "x)y", "\u00e9t\u00e9.example"):
            with self.subTest(h=h):
                self.expect(CEIL % h, "request ceiling reached", [h, "2001:db8", "rpcnode", "llamarpc"])

    def test_per_host_ceiling(self):
        self.expect(CEILP % ("2001:db8::1", 5, 200, 100, 100), "per-host request ceiling reached", ["2001:db8"])
        self.expect(CEILP % ("h.example", 200, 200, 100, 100), "request ceiling reached", ["h.example"])

    def test_rate_limited_and_replayed(self):
        self.expect(RATE, "rate limited, no host left")
        self.expect("replayed: " + CEIL % "rpcnode-7", "replayed: request ceiling reached", ["rpcnode"])
        self.expect("replayed: " + RATE, "replayed: rate limited, no host left")

    def test_near_misses_show_nothing(self):
        h = "secret-host.example"
        for reason in ("x " + CEIL % h, CEIL % h + " x", CEIL % h + ")", CEIL % ("a b"),
                       CEILP % (h, 5, 200, 7, 100), CEILP % (h, "2e2", 200, 0, 100), CEILP % (h, "-1", 200, 0, 100),
                       CEILP % (h, "\u0662\u0660\u0660", 200, 0, 100), (CEILP % (h, 200, 200, 0, 100)).replace("in all", "in total"),
                       CEIL % (h + " (1 of 2 in all, 0 of 1 for this host)"), RATE + " " + h, h + ": " + RATE,
                       "replayed: replayed: " + RATE, "replayed:" + RATE, "Replayed: " + RATE, RATE.upper(),
                       "rate limited by " + h, "ceiling reached at " + h, "reason not shown " + h):
            with self.subTest(reason=reason):
                self.expect(reason, NOT_SHOWN, [h, "secret"])

    def test_newline_in_reason(self):
        # a summary edited to carry a newline (net.py cleans them): no copy of the host, no extra line
        self.expect(CEIL % "secret-host.example" + "\nrequest ceiling reached at x (1 of 1 in all, 0 of 1 for this host)",
                    NOT_SHOWN, ["secret-host"])

    def test_listed_host_still_hidden(self):
        first, md = self.shown(CEIL % "MyNode", extra={"limited_hosts": ["mynode"], "http_requests": {"mynode": 3}})
        self.assertNotIn("mynode", md.lower())

    def test_compare_stopped_line_has_no_host(self):
        a = self.run_dir(name="a", n=3, read=(0, 1, 2), stopped=None)[0]
        b = self.run_dir(name="b", n=3, read=(0, 1), stopped=CEIL % "rpcnode-7")[0]
        code, so, se = cli("compare", a, b)
        self.assertEqual(so.splitlines()[0], "run b stopped early (request ceiling reached)")
        self.assertNotIn("rpcnode", so + se)


class Round3Compare(Stop):
    """Round 3 B: rows with no result in either run are counted, never skipped silently."""
    def pair(self, sa=None, sb=None, a_kw=None, b_kw=None):
        a = self.run_dir(name="a", **dict(dict(n=3, read=(0, 1), stopped=None, states=sa), **(a_kw or {})))[0]
        b = self.run_dir(name="b", **dict(dict(n=3, read=(0, 1), stopped=None, states=sb), **(b_kw or {})))[0]
        return a, b

    def edit(self, run, fn):
        p = os.path.join(run, "summary.json")
        s = json.load(open(p))
        fn(s)
        json.dump(s, open(p, "w"))

    def test_failed_in_both_same_state(self):
        a, b = self.pair({2: "failed"}, {2: "failed"})
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 0, se)
        self.assertEqual(so.splitlines()[-1], "not compared, no result in either run: 1 rows")
        self.assertTrue(so.splitlines()[-2].startswith("equal: 2 rows compared"))

    def test_state_in_one_summary_only(self):
        a, b = self.pair({2: "failed"}, {2: "failed"})
        self.edit(b, lambda s: s.__setitem__("rows", [x for x in s["rows"] if x["row_id"] != rid(2)]))
        for x, y in ((a, b), (b, a)):
            code, so, se = cli("compare", x, y)
            self.assertEqual(code, 1, so)
            self.assertNotIn("equal", so)
            self.assertIn("not compared, no result in either run: 1 rows", so)

    def test_states_differ_in_case_or_type(self):
        # round 3b: a non-string state is refused (exit 2); null reads as no state (a difference, exit 1)
        for other, want in (("Failed", 1), ("failed ", 1), (None, 1), (1, 2), (["failed"], 2), ({"s": 1}, 2)):
            with self.subTest(other=other):
                a, b = self.pair({2: "failed"}, {2: "failed"})
                self.edit(b, lambda s: [x.__setitem__("state", other) for x in s["rows"] if x["row_id"] == rid(2)])
                code, so, se = cli("compare", a, b)
                self.assertEqual(code, want, so + se)
                self.assertNotIn("Traceback", se)
                self.assertNotIn("equal", so)
                import shutil
                shutil.rmtree(a), shutil.rmtree(b)

    def test_stopped_runs_with_stop_fields_removed(self):
        # two stopped runs; an operator deletes `stopped`/`limited_hosts` from both summaries: rows "not-reached"
        # in both with no result anywhere. Observed for the rule "same state leaves the exit code".
        a, b = self.pair(a_kw=dict(stopped=REASON), b_kw=dict(stopped=REASON))
        for r in (a, b):
            self.edit(r, lambda s: (s.pop("stopped"), s.pop("limited_hosts")))
        code, so, se = cli("compare", a, b)
        self.assertIn("not compared, no result in either run: 1 rows", so)
        self.assertNotIn("stopped early", so)
        self.assertEqual(code, 0, so)     # pinned as observed: an open case, not a fault

    def test_one_stopped_run_stripped_against_complete(self):
        a = self.run_dir(name="a", n=3, read=(0, 1, 2), stopped=None)[0]
        b = self.run_dir(name="b", n=3, read=(0, 1), stopped=REASON)[0]
        self.edit(b, lambda s: (s.pop("stopped"), s.pop("limited_hosts")))
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 1, so)
        self.assertNotIn("equal", so)


class Round2Reasons(Stop):
    """Ruling 1: the summary's reason equals the recording's, or "replayed: " + it."""
    def rec(self, r):
        return ['{"k":1}', json.dumps({"stop": r})]

    def test_accepted_pairs(self):
        for summ, rec in (("x", "x"), ("replayed: x", "x"), ("replayed: replayed: x", "replayed: x")):
            with self.subTest(summ=summ, rec=rec):
                code, doc, so, se, out = self.agg(read=(0,), stopped=summ, rec_lines=self.rec(rec))
                self.assertEqual(code, 0, se)

    def test_refused_pairs(self):
        for summ, rec in (("y", "x"), ("replayed: replayed: x", "x"), ("x", "replayed: x"), ("X", "x"),
                          ("x ", "x"), ("replayed:x", "x"), ("replayed: ", "")):
            with self.subTest(summ=summ, rec=rec):
                self.refused(read=(0,), stopped=summ, rec_lines=self.rec(rec))

    def test_stop_line_not_last_with_consistent_summary(self):
        # kills T02 alone: the summary's stop fields agree with the stop line, which is not the last line (T-4)
        self.refused(read=(0,), stopped="x", rec_lines=['{"k":1}', '{"stop":"x"}', '{"k":2}'])

    def test_limited_hosts_without_stopped(self):
        self.refused(read=(0,), stopped="absent", extra={"limited_hosts": []})

    def test_stop_line_not_exact(self):
        for line in ('{"stop":"x","k":1}', '{"stop":null}', '{"stop":""}', '{"stop":1}', '{"stop":["x"]}'):
            with self.subTest(line=line):
                self.refused(read=(0,), stopped="x", rec_lines=['{"k":1}', line])
                self.refused(read=(0, 1, 2, 3), stopped="absent", rec_lines=['{"k":1}', line])


class Round2CompareSummary(Stop):
    """Ruling 10 and 4: compare needs a readable JSON-object summary.json in both folders."""
    def pair(self):
        a = self.run_dir(name="a", n=2, read=(0, 1), stopped=None)[0]
        b = self.run_dir(name="b", n=2, read=(0, 1), stopped=None)[0]
        return a, b

    def test_missing_in_one_side_either_order(self):
        a, b = self.pair()
        os.remove(os.path.join(b, "summary.json"))
        for x, y in ((a, b), (b, a)):
            code, so, se = cli("compare", x, y)
            self.assertEqual(code, 2, so)
            self.assertNotIn("equal", so)

    def test_unreadable_or_not_object(self):
        for text in ("{", "", "null", "[]", '"x"', "1", "\xff"):
            with self.subTest(text=text):
                a, b = self.pair()
                with open(os.path.join(b, "summary.json"), "w", encoding="latin-1") as f:
                    f.write(text)
                code, so, se = cli("compare", a, b)
                self.assertEqual(code, 2, se[-200:])
                self.assertNotIn("Traceback", se)
                import shutil
                shutil.rmtree(a), shutil.rmtree(b)

    def test_summary_is_a_folder(self):
        a, b = self.pair()
        os.remove(os.path.join(b, "summary.json"))
        os.makedirs(os.path.join(b, "summary.json"))
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 2, se[-200:])
        self.assertNotIn("Traceback", se)


class Round3bGuard(Stop):
    """Round 3b: non-string row_id / state refused; anything else malformed is "refused: unreadable input", exit 2,
    never a traceback, never exit 0 or 1; a partly written output is removed."""
    def no_trace(self, code, so, se, want=2):
        self.assertEqual(code, want, (so, se[-300:]))
        self.assertNotIn("Traceback", se)

    def left_files(self):
        d = os.path.join(self.root, "outdir")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def summary_rows_edit(self, run, field, value):
        p = os.path.join(run, "summary.json")
        s = json.load(open(p))
        s["rows"][0][field] = value
        json.dump(s, open(p, "w"))

    def test_bad_row_id_or_state_aggregate_and_compare(self):
        for field in ("row_id", "state"):
            for value in ([rid(0)], {"id": rid(0)}, 7, True):
                with self.subTest(field=field, value=value):
                    run, rows_path, rec = self.run_dir(n=2, read=(0, 1), stopped=None)
                    self.summary_rows_edit(run, field, value)
                    code, doc, so, se, out = aggregate(self.root, run, rows_path, rec)
                    self.no_trace(code, so, se)
                    self.assertEqual(self.left_files(), [])
                    other = self.run_dir(name="o", n=2, read=(0, 1), stopped=None)[0]
                    for x, y in ((run, other), (other, run)):
                        self.no_trace(*cli("compare", x, y))
                    import shutil
                    shutil.rmtree(self.root), os.makedirs(self.root)

    def test_bad_row_id_in_a_stopped_run(self):
        run, rows_path, rec = self.run_dir(n=3, read=(0,))
        self.summary_rows_edit(run, "row_id", [rid(0)])
        self.no_trace(*aggregate(self.root, run, rows_path, rec)[:1], "", "")

    def test_deep_nesting_everywhere(self):
        deep = "[" * 200000 + "]" * 200000
        for target in ("summary", "rows", "result"):
            with self.subTest(target=target):
                run, rows_path, rec = self.run_dir(n=2, read=(0, 1), stopped=None)
                path = {"summary": os.path.join(run, "summary.json"), "rows": rows_path,
                        "result": os.path.join(run, "results", rid(0) + ".json")}[target]
                open(path, "w").write(deep)
                code, doc, so, se, out = aggregate(self.root, run, rows_path, rec)
                self.assertIn(code, (0, 2), se[-300:]) if target == "result" else self.no_trace(code, so, se)
                self.assertNotIn("Traceback", se)
                if target == "result" and code == 0:              # a result that cannot be read is never favourable
                    self.assertEqual(buckets(doc)["keys"].get(U), 1)
                if target != "rows":
                    other = self.run_dir(name="o", n=2, read=(0, 1), stopped=None)[0]
                    self.no_trace(*cli("compare", other, run))
                import shutil
                shutil.rmtree(self.root), os.makedirs(self.root)

    def test_bad_bytes_and_shapes(self):
        cases = {"summary.json": (b"\xff\xfe{", b'{"rows": {"a": 1}}', b'{"rows": [1, "x", null]}'),
                 "rec": (b"\xff\xfe\x00", b'{"stop": "x"}\n\xff')}
        for where, blobs in cases.items():
            for blob in blobs:
                with self.subTest(where=where, blob=blob):
                    run, rows_path, rec = self.run_dir(n=2, read=(0, 1), stopped=None)
                    open(os.path.join(run, "summary.json") if where == "summary.json" else rec, "wb").write(blob)
                    code, doc, so, se, out = aggregate(self.root, run, rows_path, rec)
                    self.assertIn(code, (0, 2), se[-300:])
                    self.assertNotIn("Traceback", se)
                    if code == 0 and where == "summary.json":   # a shape naming no row: nothing reads as scanned
                        self.assertEqual(buckets(doc)["keys"].get(U), 2, (where, blob))
                    import shutil
                    shutil.rmtree(self.root), os.makedirs(self.root)

    def test_partial_output_removed(self):
        run, rows_path, rec = self.run_dir(n=2, read=(0, 1), stopped=None)
        out = os.path.join(self.root, "outdir", "out")
        os.makedirs(out + ".md")                                   # the .md cannot be written
        code, so, se = cli("aggregate", run, rows_path, "--recording", rec, "--out", out)
        self.no_trace(code, so, se)
        self.assertEqual(self.left_files(), ["out.md"])            # no .json, no temp file
        self.assertEqual(os.listdir(out + ".md"), [])


if __name__ == "__main__":
    unittest.main()
