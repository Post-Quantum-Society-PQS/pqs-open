# SPDX-License-Identifier: Apache-2.0
"""Independent tests for r2.py (tier A), written from the rules of 8 Dec (03:14, 03:17) and the rules after the review
(8 Dec: one `sure` per row; fewest keys over all full powers; exposed plain only when sure, worst case over the count
powers; every delay bucket but "none" with a note; scan_run must match run_id), the round-4 rules (`marked`: old results
without it keep the interim notes; a `tv` entry notes keys and exposed; every entry checked; a vote / hash-based
candidate is "N with a note"), and the rulings sent with fault 3-6 (unclean none-found -> "not known"; ints only; delay
= least stated int delay_seconds of any route of any status; rows with no count power keyed by the headline's kind),
without reading test_r2.py. Expectations follow those rules, not the output of any one build of r2.py. Result documents
come from the real routes.results over spec/control cases, with the fields scan.py main_control1 adds; attacks edit
those real documents one field at a time.

Run: PYTHONPATH=<project>/tools/nonet python3 test_r2_tester.py
"""
import copy
import glob
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import r2  # noqa: E402
import routes  # noqa: E402

CASES = os.path.join(HERE, "..", "spec", "control", "cases")
BLOCK = 21_000_000
U, NONE, NOT_SEEN = r2.UNCHECKED, r2.NONE, r2.NOT_SEEN
EVERY = "a route with every key exposed"
HB_NOTES = False        # ruled for now: an `hb` entry in `marked` does not note keys / exposed. Flip if ruled otherwise.
FAV = {"keys": ("3 or more", NONE), "delay": ("1 day or longer", "under 1 day", NONE), "exposed": (NOT_SEEN, NONE)}


def real(case, target_index=0):
    """routes.results for one control case, plus the fields scan.py main_control1 writes."""
    c = json.load(open(os.path.join(CASES, "case-%02d.json" % case)))
    targets = sorted({r["target"] for r in c["runs"]})
    t = targets[target_index]
    res = routes.results(c["graph"], t, False, case_file=True)
    return dict(res, row_id="r001", target=t, block=BLOCK, rules="control-1", count_default=False, scan_run="run-a")


def old(case, target_index=0):
    """The same result in the shape from before `marked` (no field on any power)."""
    d = real(case, target_index)
    for r in d["powers"].values():
        r.pop("marked", None)
    return d


def entry(marks=("tv",), keys=2, delay=0, visible=0, probably_visible=0, not_seen=None):
    return {"marks": list(marks), "keys": keys, "delay_seconds": delay,
            "key_ids": ["eip155:1:0x%040x" % (0xbeef00 + i) for i in range(keys if isinstance(keys, int) and keys >= 0 else 0)],
            "flags": [], "bounds": [], "visible": visible, "probably_visible": probably_visible,
            "not_seen": keys - visible - probably_visible if not_seen is None else not_seen}


def power(case, p, target_index=0):
    return copy.deepcopy(real(case, target_index)["powers"][p])


def put(doc, p, res):
    doc["powers"][p] = dict(res, power=p)
    return doc


def make_run(root, rows_docs, scanned=None, summary_extra=None, name="run"):
    """rows_docs: list of (row_entry, result doc or None). Writes run/results, run/summary.json, rows.json, calls.jsonl."""
    run = os.path.join(root, name)
    os.makedirs(os.path.join(run, "results"), exist_ok=True)
    for row, doc in rows_docs:
        if doc is not None:
            with open(os.path.join(run, "results", row["row_id"] + ".json"), "w") as f:
                json.dump(doc, f)
    ids = [r["row_id"] for r, _ in rows_docs]
    scanned = ids if scanned is None else scanned
    summary = {"run_id": "run-a", "rules": "control-1", "count_default": False, "chain": "eip155:1", "block": BLOCK,
               "block_hash": "0x" + "ab" * 32, "replay": True, "record": False,
               "rows": [{"row_id": r["row_id"], "target": r["target"],
                         "state": "scanned" if r["row_id"] in scanned else "failed"} for r, _ in rows_docs],
               "failed": [], "log": [], "requests": [], "error": None}
    summary.update(summary_extra or {})
    with open(os.path.join(run, "summary.json"), "w") as f:
        json.dump(summary, f)
    rows_path = os.path.join(root, "rows.json")
    with open(rows_path, "w") as f:
        json.dump([r for r, _ in rows_docs], f)
    rec_dir = os.path.join(root, "rec")
    os.makedirs(rec_dir, exist_ok=True)
    rec = os.path.join(rec_dir, "calls.jsonl")
    with open(rec, "w") as f:
        f.write('{"k":1}\n')
    return run, rows_path, rec


def cli(*args):
    env = dict(os.environ)
    p = subprocess.run([sys.executable, os.path.join(HERE, "r2.py")] + list(args), capture_output=True, text=True,
                       env=env, cwd=HERE)
    return p.returncode, p.stdout, p.stderr


def aggregate(root, run, rows_path, rec, out_name="out"):
    out = os.path.join(root, "outdir", out_name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    code, so, se = cli("aggregate", run, rows_path, "--recording", rec, "--out", out)
    doc = None
    if os.path.exists(out + ".json"):
        with open(out + ".json") as f:
            doc = json.load(f)
    return code, doc, so, se, out


def buckets(doc):
    """{dimension: {bucket: rows}} with zero rows left out."""
    return {k: {x["bucket"]: x["rows"] for x in v if x["rows"]} for k, v in doc["dimensions"].items()}


def row(rid="r001", target=None):
    return {"row_id": rid, "target": target}


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def one(self, doc, scanned=None, extra=None):
        """Aggregate a one-row run; returns (keys, delay, exposed)."""
        r = row(doc["row_id"] if isinstance(doc, dict) and isinstance(doc.get("row_id"), str) else "r001",
                doc["target"] if isinstance(doc, dict) and isinstance(doc.get("target"), str) else "eip155:1:0x" + "1" * 40)
        run, rows_path, rec = make_run(self.root, [(r, doc)], scanned, extra)
        code, out, so, se, _ = aggregate(self.root, run, rows_path, rec)
        self.assertEqual(code, 0, se)
        b = buckets(out)
        got = []
        for k in ("keys", "delay", "exposed"):
            self.assertEqual(sum(b[k].values()), 1, b)
            got.append(next(iter(b[k])))
        return tuple(got)

    def notFavourable(self, got, dims=("keys", "delay", "exposed")):
        for k, g in zip(("keys", "delay", "exposed"), got):
            if k in dims:
                self.assertNotIn(g, FAV[k], "%s landed in a favourable bucket: %r" % (k, got))


# ---------------------------------------------------------------- 1. real results, hand-computed expectations

class RealCases(Base):
    def test_plain_count_1_key_no_delay(self):              # case 1: A -> PA -> C, 1 key, 0 s, key not seen
        self.assertEqual(self.one(real(1)), ("1", "none", NOT_SEEN))

    def test_plain_count_5_keys_two_days(self):             # case 35: 3 keys, 172800 s >= 1 day
        self.assertEqual(self.one(real(35)), ("3 or more", "1 day or longer", NOT_SEEN))

    def test_plain_count_alternative_sets_shortest_delay(self):   # case 34: 2 keys 36000 s, alt 3 keys 18000 s
        self.assertEqual(self.one(real(34)), ("2", "under 1 day", NOT_SEEN))

    def test_alternative_with_no_delay(self):               # case 3: 3 keys 10 days, alt 9 keys 0 s -> none
        self.assertEqual(self.one(real(3)), ("3 or more", "none", NOT_SEEN))

    def test_some_keys_visible(self):                       # case 16: 3 keys, 2 visible, 1 not seen
        self.assertEqual(self.one(real(16)), ("3 or more", "none", "some keys exposed"))

    def test_at_most(self):                                 # case 5: at-most 2, module-not-analysed
        self.assertEqual(self.one(real(5)), ("at most 2", "none with a note", "with a note"))

    def test_at_most_search_cap(self):                      # case 15: at-most 7 keys 7200 s, search-cap
        self.assertEqual(self.one(real(15)), ("at most N (N is 3 or more)", "under 1 day with a note", "with a note"))

    def test_flag_delay_floor(self):                        # case 14: 1 key, 172800 s, delay is a floor
        self.assertEqual(self.one(real(14)), ("1 with a note", "1 day or longer with a note", "with a note"))

    def test_flag_rule_from_verified_source(self):          # case 9: 4 keys, rule from verified source
        self.assertEqual(self.one(real(9)), ("3 or more with a note", "none with a note", "with a note"))

    def test_token_vote(self):                              # case 8: every full power token vote, 172800 s stated
        self.assertEqual(self.one(real(8)), ("token vote", "1 day or longer with a note", "no keys counted"))

    def test_hash_based(self):                              # case 13: pq gate, 0 keys, 0 s stated
        self.assertEqual(self.one(real(13)), ("hash-based signatures", "none with a note", "no keys counted"))

    # ruled: "token vote" / "hash-based signatures" / "no keys counted" only when every full power is that kind or a
    # clean none-found; beside a not-resolved power, also_unresolved or a flag: "not known" in keys and exposed
    def test_kind_buckets_need_every_power_of_that_kind(self):
        tv_flag = dict(power(8, "mint"), flags=["hatch"])
        tv_unres = dict(power(8, "mint"), also_unresolved=["guard-not-analysed"])
        for name, base, p, res, delay in (
                ("token vote + not-resolved", 8, "mint", power(22, "mint"), "1 day or longer with a note"),
                ("token vote + flag", 8, "mint", tv_flag, "1 day or longer with a note"),
                ("token vote + also_unresolved", 8, "mint", tv_unres, "1 day or longer with a note"),
                ("hash-based + not-resolved", 13, "grant-roles", power(22, "acts-as"), "none with a note")):
            with self.subTest(name):
                self.assertEqual(self.one(put(real(base), p, res)), ("not known", delay, "not known"))

    def test_kind_buckets_beside_clean_none_found(self):
        self.assertEqual(self.one(put(real(8), "mint", power(7, "mint"))),
                         ("token vote", "1 day or longer with a note", "no keys counted"))
        self.assertEqual(self.one(put(real(13), "mint", power(7, "mint"))),
                         ("hash-based signatures", "none with a note", "no keys counted"))

    def test_not_resolved(self):                            # case 22: members-not-enumerable, no delay stated
        self.assertEqual(self.one(real(22)), ("not known",) * 3)

    def test_not_resolved_with_candidate(self):
        # case 6: every power not-resolved with a candidate {keys 2, delay_seconds 0}. Ruled: a candidate's int
        # delay_seconds is a stated route for the delay only (never sure, so always with a note)
        self.assertEqual(self.one(real(6)), ("not known", "none with a note", "not known"))

    def test_none_found_everywhere(self):                   # case 7
        self.assertEqual(self.one(real(7)), (NONE,) * 3)

    def test_read_failed_in_another_full_power(self):       # case 1 with a read failure surfacing on upgrade
        d = real(1)
        d["powers"]["upgrade"]["also_unresolved"] = ["read-failed"]
        self.assertEqual(self.one(d), (U,) * 3)

    def test_headline_count_while_three_full_powers_not_resolved(self):
        # case 24, real output: mint and grant-roles count 1 key, acts-as / upgrade / move-funds not-resolved
        # (power-not-established), no flag: not sure, only "a cheaper route may exist" doubts -> "at most 1"
        self.assertEqual(self.one(real(24)), ("at most 1", "none with a note", "with a note"))

    def test_every_case_sums_and_is_known(self):
        """Every target of every control case: one bucket per dimension, a known one, in a 1-row aggregate."""
        n = 0
        for f in sorted(glob.glob(os.path.join(CASES, "case-*.json"))):
            c = json.load(open(f))
            for i in range(len({r["target"] for r in c["runs"]})):
                with self.subTest(case=os.path.basename(f), target=i):
                    got = self.one(real(int(f[-7:-5]), i))
                    self.assertIn(got[0], r2.KEYS)
                    self.assertIn(got[1], r2.DELAY)
                    self.assertIn(got[2], r2.EXPOSED)
                    n += 1
        self.assertGreater(n, 40)


# ---------------------------------------------------------------- 2. attacks on the favourable buckets

class AttackNoRoute(Base):
    """'no route found by these rules' (case 7 base)."""

    def test_base_is_none(self):
        self.assertEqual(self.one(real(7)), (NONE,) * 3)

    def test_one_power_not_resolved_headline_follows(self):
        d = put(real(7), "mint", power(22, "acts-as"))
        d["headline_full"] = "mint"                          # where routes.results ranks it (not-resolved < none-found)
        self.assertEqual(self.one(d), ("not known",) * 3)

    def test_one_power_not_resolved_headline_stale(self):
        self.assertEqual(self.one(put(real(7), "mint", power(22, "acts-as"))), ("not known",) * 3)

    def test_also_unresolved_on_one_power(self):
        d = real(7)
        d["powers"]["upgrade"]["also_unresolved"] = ["depth-limit"]
        self.assertEqual(self.one(d), ("not known",) * 3)

    def test_flag_on_one_power(self):
        d = real(7)
        d["powers"]["grant-roles"]["flags"] = ["hatch"]
        self.assertEqual(self.one(d), ("not known",) * 3)

    def test_reasons_on_a_none_found_power(self):
        # ruled: a none-found power with reasons is not clean -> not sure -> "not known" in all three
        d = real(7)
        d["powers"]["upgrade"]["reasons"] = ["search-cap"]
        self.assertEqual(self.one(d), ("not known",) * 3)

    def test_candidate_on_a_none_found_power(self):
        d = real(7)
        d["powers"]["upgrade"]["candidate"] = {"keys": 1, "delay_seconds": 0, "key_ids": [], "marks": []}
        self.assertEqual(self.one(d), ("not known",) * 3)

    def test_read_failed_reason_in_another_power(self):
        d = real(7)
        d["powers"]["mint"]["reasons"] = ["read-failed"]
        self.assertEqual(self.one(d), (U,) * 3)

    def test_unknown_status(self):
        for st in ("none", "unknown", "None-found", None, 0):
            with self.subTest(st=st):
                d = real(7)
                d["powers"]["upgrade"]["status"] = st
                self.assertEqual(self.one(d), (U,) * 3)

    def test_unknown_flag(self):
        d = real(7)
        d["powers"]["upgrade"]["flags"] = ["something new"]
        self.assertEqual(self.one(d), (U,) * 3)

    def test_wrong_block_rules_target_count_default(self):
        for field, value in (("block", BLOCK + 1), ("block", None), ("rules", "control-2"), ("rules", None),
                             ("count_default", True), ("count_default", 0), ("count_default", None)):
            with self.subTest(field=field, value=value):
                d = real(7)
                d[field] = value
                self.assertEqual(self.one(d), (U,) * 3)
        d = real(7)
        r = row("r001", "eip155:1:0x" + "2" * 40)                # result for another target
        run, rows_path, rec = make_run(self.root, [(r, d)])
        code, out, _, se, _ = aggregate(self.root, run, rows_path, rec)
        self.assertEqual(code, 0, se)
        self.assertEqual(buckets(out)["keys"], {U: 1})

    def test_block_as_float_or_bool(self):
        for v in (float(BLOCK), "%d" % BLOCK):
            with self.subTest(v=v):
                d = real(7)
                d["block"] = v
                self.assertEqual(self.one(d), (U,) * 3)

    def test_missing_fields(self):
        for k in ("powers", "headline_full", "row_id", "block", "rules", "count_default"):
            with self.subTest(drop=k):
                d = real(7)
                del d[k]
                self.assertEqual(self.one(d), (U,) * 3)
        for p in r2.FULL:
            with self.subTest(drop_power=p):
                d = real(7)
                del d["powers"][p]
                self.assertEqual(self.one(d), (U,) * 3)

    def test_headline_not_full(self):
        for h in ("pause", None, "ACTS-AS"):
            with self.subTest(h=h):
                d = real(7)
                d["headline_full"] = h
                self.assertEqual(self.one(d), (U,) * 3)

    def test_scan_run_differs_from_run_id(self):
        for v in ("run-b", None, ""):
            with self.subTest(scan_run=v):
                d = real(7)
                d["scan_run"] = v
                self.assertEqual(self.one(d), (U,) * 3)
        d = real(7)
        del d["scan_run"]
        self.assertEqual(self.one(d), (U,) * 3)

    def test_row_not_listed_as_scanned(self):
        for state in ("failed", "not-reached", None):
            with self.subTest(state=state):
                d = real(7)
                r = row("r001", d["target"])
                run, rows_path, rec = make_run(self.root, [(r, d)])
                s = json.load(open(os.path.join(run, "summary.json")))
                s["rows"][0]["state"] = state
                json.dump(s, open(os.path.join(run, "summary.json"), "w"))
                code, out, _, se, _ = aggregate(self.root, run, rows_path, rec)
                self.assertEqual(code, 0, se)
                self.assertEqual(buckets(out)["exposed"], {U: 1})

    def test_row_absent_from_summary_or_listed_twice(self):
        d = real(7)
        r = row("r001", d["target"])
        run, rows_path, rec = make_run(self.root, [(r, d)])
        s = json.load(open(os.path.join(run, "summary.json")))
        for rows_field in ([], s["rows"] + [dict(s["rows"][0], state="failed")], "r001", None):
            with self.subTest(rows=rows_field):
                json.dump(dict(s, rows=rows_field), open(os.path.join(run, "summary.json"), "w"))
                code, out, _, se, _ = aggregate(self.root, run, rows_path, rec)
                self.assertEqual(code, 0, se)
                self.assertEqual(buckets(out)["keys"], {U: 1})

    def test_result_file_unreadable(self):
        d = real(7)
        r = row("r001", d["target"])
        run, rows_path, rec = make_run(self.root, [(r, d)])
        for text in ("{", "[]", "null", '"x"', "\xff"):
            with self.subTest(text=text):
                with open(os.path.join(run, "results", "r001.json"), "w", encoding="latin-1") as f:
                    f.write(text)
                code, out, _, se, _ = aggregate(self.root, run, rows_path, rec)
                self.assertEqual(code, 0, se)
                self.assertEqual(buckets(out)["delay"], {U: 1})


class AttackThreeOrMore(Base):
    """'3 or more' (case 17 base: count 5, delay 0, keys not seen)."""

    def test_base(self):
        self.assertEqual(self.one(real(17)), ("3 or more", "none", NOT_SEEN))

    def test_another_full_power_not_resolved(self):
        # routes ranks count before not-resolved, so the headline stays acts-as; the unresolved power may hide
        # a route with fewer keys: '3 or more' must not stand plain
        d = put(real(17), "upgrade", power(6, "acts-as"))
        self.assertEqual(self.one(d), ("at most N (N is 3 or more)", "none with a note", "with a note"))

    def test_headline_also_unresolved(self):
        d = real(17)
        d["powers"]["acts-as"]["also_unresolved"] = ["guard-not-analysed"]
        self.assertEqual(self.one(d), ("at most N (N is 3 or more)", "none with a note", "with a note"))

    def test_headline_flag(self):
        d = real(17)
        d["powers"]["acts-as"]["flags"] = ["rests on the auditor"]
        self.assertEqual(self.one(d)[0], "3 or more with a note")

    def test_headline_is_not_the_fewest_key_power(self):
        # a document whose headline names a 5-key power while another full power counts 1 key
        d = put(real(17), "mint", power(1, "acts-as"))
        self.assertEqual(self.one(d), ("1", "none", NOT_SEEN))

    def test_at_most_power_with_fewer_keys(self):
        d = put(real(17), "upgrade", power(5, "acts-as"))    # at-most 2, module-not-analysed
        self.assertEqual(self.one(d)[0], "at most 2")

    def test_flag_on_another_power(self):
        d = put(real(17), "mint", power(14, "acts-as"))      # 1 key, delay is a floor
        self.assertEqual(self.one(d)[0], "1 with a note")

    def test_keys_wrong_type(self):
        for v in (True, 5.0, -5, 0, "5", None):
            with self.subTest(v=v):
                d = real(17)
                d["powers"]["acts-as"]["keys"] = v
                self.assertEqual(self.one(d), (U,) * 3)

    def test_keys_huge(self):
        d = real(17)
        h = d["powers"]["acts-as"]
        h["keys"], h["not_seen"] = 10 ** 30, 10 ** 30
        self.assertEqual(self.one(d), ("3 or more", "none", NOT_SEEN))


class AttackDelay(Base):
    """'1 day or longer' (case 35: 3 keys 172800 s) and 'under 1 day' (case 34: 2 keys 36000 s, alt 18000 s)."""

    def test_base(self):
        self.assertEqual(self.one(real(35))[1], "1 day or longer")
        self.assertEqual(self.one(real(34))[1], "under 1 day")

    def test_another_power_route_without_delay(self):
        d = put(real(35), "mint", power(17, "acts-as"))       # count 5 keys, 0 s
        self.assertEqual(self.one(d)[1], "none")

    def test_alternative_without_delay(self):
        d = real(35)
        d["powers"]["upgrade"]["alternatives"] = [{"keys": 9, "delay_seconds": 0, "key_ids": []}]
        self.assertEqual(self.one(d)[1], "none")

    def test_another_power_not_resolved(self):
        for base in (35, 34):
            with self.subTest(base=base):
                d = put(real(base), "grant-roles", power(6, "acts-as"))
                self.notFavourable(self.one(d), dims=("delay",))

    # ruled: the least stated int delay_seconds of any route of any status lowers the bucket; a row mixing a count
    # power with a token-vote or hash-based power is not sure, and that doubt is not a "cheaper route" one -> note
    def test_token_vote_with_a_shorter_known_delay(self):
        for base, keys in ((35, "3 or more with a note"), (34, "2 with a note")):
            with self.subTest(base=base):
                tv = power(8, "acts-as")
                tv["delay_seconds"] = 0
                d = put(real(base), "mint", tv)
                self.assertEqual(self.one(d), (keys, "none with a note", "with a note"))

    def test_token_vote_longer_delay_does_not_raise_it(self):
        d = put(real(34), "mint", power(8, "acts-as"))      # token vote 172800 s beside 2 keys 36000 / 18000 s
        self.assertEqual(self.one(d)[1], "under 1 day with a note")   # token-vote power: not sure

    def test_hash_based_with_a_shorter_known_delay(self):
        d = put(real(35), "mint", power(13, "acts-as"))      # hash-based, 0 keys, delay_seconds 0
        self.assertEqual(self.one(d), ("3 or more with a note", "none with a note", "with a note"))

    def test_delay_wrong_type(self):
        for where in ("head", "alt"):
            for v in (True, 172800.0, -1, None, "172800"):
                with self.subTest(where=where, v=v):
                    d = real(34)
                    if where == "head":
                        d["powers"]["acts-as"]["delay_seconds"] = v
                    else:
                        d["powers"]["acts-as"]["alternatives"][0]["delay_seconds"] = v
                    self.assertEqual(self.one(d), (U,) * 3)

    def test_alternative_not_a_dict(self):
        for alt in ([None], ["x"], [[1, 2]], "x", None):
            with self.subTest(alt=alt):
                d = real(34)
                d["powers"]["upgrade"]["alternatives"] = alt
                self.assertEqual(self.one(d), (U,) * 3)

    def test_at_most_elsewhere(self):
        d = put(real(35), "mint", dict(power(35, "mint"), status="at-most", reasons=["search-cap"]))
        self.notFavourable(self.one(d), dims=("delay",))


class AttackNotSeen(Base):
    """'no key seen exposed on the chains read' (case 1 base)."""

    def test_sum_does_not_add_up(self):
        for vis, prob, ns in ((0, 0, 0), (0, 0, 2), (1, 1, 0), (0, 1, 1)):
            with self.subTest(v=(vis, prob, ns)):
                d = real(1)
                h = d["powers"]["acts-as"]
                h["visible"], h["probably_visible"], h["not_seen"] = vis, prob, ns
                self.assertEqual(self.one(d), (U,) * 3)

    def test_counts_wrong_type(self):
        for k in ("visible", "probably_visible", "not_seen"):
            for v in (True, 1.0, -1, None, "1"):
                with self.subTest(k=k, v=v):
                    d = real(1)
                    d["powers"]["acts-as"][k] = v
                    self.assertEqual(self.one(d), (U,) * 3)

    def test_counts_wrong_type_on_another_power(self):
        d = real(1)
        d["powers"]["mint"]["visible"] = 0.0
        self.assertEqual(self.one(d), (U,) * 3)

    def test_headline_also_unresolved_outside_chains_read(self):
        d = real(1)
        d["powers"]["acts-as"]["also_unresolved"] = ["outside-chains-read"]
        self.assertEqual(self.one(d)[2], "with a note")

    def test_read_failed_in_another_power(self):
        d = real(1)
        d["powers"]["grant-roles"]["also_unresolved"] = ["read-failed"]
        self.assertEqual(self.one(d), (U,) * 3)

    def test_another_full_power_not_resolved(self):
        d = put(real(1), "move-funds", power(6, "acts-as"))
        self.assertEqual(self.one(d)[2], "with a note")

    def test_worst_case_over_the_count_powers(self):
        # sure row; the headline's key is not seen, another count power's 1 key is visible
        d = real(1)
        d["powers"]["mint"].update(visible=1, not_seen=0)
        self.assertEqual(self.one(d)[2], EVERY)
        d = real(17)
        d["powers"]["upgrade"].update(probably_visible=1, not_seen=4)
        self.assertEqual(self.one(d)[2], "keys probably exposed")

    def test_reasons_wrong_type(self):
        for v in ("read-failed", [1], None):
            with self.subTest(v=v):
                d = real(1)
                d["powers"]["upgrade"]["reasons"] = v
                self.assertEqual(self.one(d), (U,) * 3)


# ---------------------------------------------------------------- 2b. round 4: `marked`

class OldShape(Base):
    """Results without `marked` (from before the field): no plain keys but "1", no plain exposed but EVERY, no plain
    delay but "none"."""

    def test_plain_count_1_key(self):
        self.assertEqual(self.one(old(1)), ("1", "none", "with a note"))

    def test_plain_count_1_key_every_key_visible(self):
        d = old(1)
        d["powers"]["acts-as"].update(visible=1, not_seen=0)
        self.assertEqual(self.one(d), ("1", "none", EVERY))

    def test_size_and_delay_buckets(self):
        self.assertEqual(self.one(old(35)), ("3 or more with a note", "1 day or longer with a note", "with a note"))
        self.assertEqual(self.one(old(34)), ("2 with a note", "under 1 day with a note", "with a note"))
        self.assertEqual(self.one(old(16)), ("3 or more with a note", "none", "with a note"))
        self.assertEqual(self.one(old(23)), ("2 with a note", "none", "with a note"))

    def test_missing_on_one_power_only(self):
        d = real(35)
        del d["powers"]["grant-roles"]["marked"]
        self.assertEqual(self.one(d), ("3 or more with a note", "1 day or longer with a note", "with a note"))

    def test_unchanged_buckets(self):
        self.assertEqual(self.one(old(5)), ("at most 2", "none with a note", "with a note"))
        self.assertEqual(self.one(old(22)), ("not known",) * 3)
        self.assertEqual(self.one(old(7)), (NONE,) * 3)


class Marked(Base):
    def test_real_hb_entry_shortens_the_delay(self):
        # case 41, real: every full power count 3 keys 30 days, `marked` one hb route 3 keys 0 s
        exp = ("3 or more with a note", "none", "with a note") if HB_NOTES else ("3 or more", "none", NOT_SEEN)
        self.assertEqual(self.one(real(41)), exp)

    def test_real_hb_entry_beside_one_key(self):     # case 40, real: count 1 key 0 s, hb 0 keys 0 s
        self.assertEqual(self.one(real(40)), ("1", "none", "with a note" if HB_NOTES else NOT_SEEN))

    def test_real_hb_entry_with_hatch_flag(self):     # case 12, real: 3 keys 30 days, hatch, hb 3 keys 0 s
        self.assertEqual(self.one(real(12)), ("3 or more with a note", "none with a note", "with a note"))

    def test_real_tv_entry_on_token_vote_powers(self):
        # case 42, real: every full power token vote 172800 s, `marked` one tv route 2 keys 0 s. Ruled: the kind
        # buckets stand ("no keys counted" claims nothing favourable)
        self.assertEqual(self.one(real(42)), ("token vote", "none with a note", "no keys counted"))

    def test_tv_entry_hidden_in_a_non_headline_power(self):
        d = real(35)
        d["powers"]["mint"]["marked"] = [entry(("tv",), 2, 200000)]
        self.assertEqual(self.one(d), ("3 or more with a note", "1 day or longer", "with a note"))

    def test_tv_entry_beside_one_key(self):
        # ruled: "1" and EVERY are the unfavourable ends and stay plain beside a tv entry; every other keys or
        # exposed bucket takes the note
        d = real(1)
        d["powers"]["upgrade"]["marked"] = [entry(("tv",), 2, 0)]
        self.assertEqual(self.one(d), ("1", "none", "with a note"))
        d["powers"]["acts-as"].update(visible=1, not_seen=0)
        self.assertEqual(self.one(d), ("1", "none", EVERY))

    def test_entry_with_the_least_delay(self):
        for marks, exp in ((("hb",), ("3 or more with a note", "under 1 day", "with a note") if HB_NOTES
                            else ("3 or more", "under 1 day", NOT_SEEN)),
                           (("tv",), ("3 or more with a note", "under 1 day", "with a note"))):
            with self.subTest(marks=marks):
                d = real(35)
                d["powers"]["move-funds"]["marked"] = [entry(marks, 3, 3600)]
                self.assertEqual(self.one(d), exp)

    def test_bad_entries(self):
        bad = {"float delay": dict(entry(), delay_seconds=0.0), "bool delay": dict(entry(), delay_seconds=False),
               "negative delay": dict(entry(), delay_seconds=-1), "negative keys": entry(keys=-1, not_seen=0),
               "float keys": dict(entry(), keys=2.0), "unknown mark": entry(("xx",)), "no marks": entry(()),
               "marks not a list": dict(entry(), marks="tv"), "missing not_seen": {k: v for k, v in entry().items()
                                                                                  if k != "not_seen"},
               "counts do not sum": entry(not_seen=1), "count float": dict(entry(), visible=0.0),
               "key_ids not a list": dict(entry(), key_ids="x"), "flags unknown": dict(entry(), flags=["new"]),
               "bounds not a list": dict(entry(), bounds=None), "entry not a dict": ["tv"], "entry null": None}
        for name, e in bad.items():
            with self.subTest(name):
                d = real(35)
                d["powers"]["upgrade"]["marked"] = [e]
                self.assertEqual(self.one(d), (U,) * 3)

    def test_marked_not_a_list_on_one_power(self):
        for v in (None, {}, "tv", 0):
            with self.subTest(v=v):
                d = real(1)
                d["powers"]["mint"]["marked"] = v
                self.assertEqual(self.one(d), (U,) * 3)

    def test_vote_or_hash_candidate_is_not_at_most(self):
        for marks in (["tv"], ["hb"]):
            with self.subTest(marks=marks):
                nr = power(6, "upgrade")
                nr["candidate"]["marks"] = marks
                d = put(real(17), "upgrade", nr)
                self.assertEqual(self.one(d)[0], "3 or more with a note")
        nr = power(6, "upgrade")                              # plain candidate: still "at most"
        self.assertEqual(self.one(put(real(17), "upgrade", nr))[0], "at most N (N is 3 or more)")

    def test_candidate_marks_unknown(self):
        nr = power(6, "upgrade")
        nr["candidate"]["marks"] = ["xx"]
        self.assertEqual(self.one(put(real(17), "upgrade", nr)), (U,) * 3)


# ---------------------------------------------------------------- 3. sum rule and refusals write nothing

class Refusals(Base):
    def _base(self):
        d = real(1)
        return make_run(self.root, [(row("r001", d["target"]), d)])

    def assertNothingWritten(self, code, se, out):
        self.assertEqual(code, 2, se)
        self.assertTrue(se.startswith("refused:"), se)
        d = os.path.dirname(out)
        self.assertEqual(sorted(os.listdir(d)) if os.path.isdir(d) else [], [], "files left behind")

    def test_every_refusal_writes_nothing(self):
        bad_rows = {"empty": [], "not a list": {"a": 1}, "no target": [{"row_id": "r001"}],
                    "dup id": [{"row_id": "r001", "target": "eip155:1:0x" + "1" * 40},
                               {"row_id": "r001", "target": "eip155:1:0x" + "2" * 40}],
                    "dup target mixed case": [{"row_id": "r001", "target": "eip155:1:0x" + "a" * 40},
                                              {"row_id": "r002", "target": "eip155:1:0x" + "A" * 40}],
                    "id with slash": [{"row_id": "../r001", "target": "eip155:1:0x" + "1" * 40}],
                    "id with space": [{"row_id": "r 1", "target": "eip155:1:0x" + "1" * 40}],
                    "id empty": [{"row_id": "", "target": "eip155:1:0x" + "1" * 40}]}
        for name, rws in bad_rows.items():
            with self.subTest(rows=name):
                run, rows_path, rec = self._base()
                json.dump(rws, open(rows_path, "w"))
                code, doc, so, se, out = aggregate(self.root, run, rows_path, rec, "x-" + name.replace(" ", "_"))
                self.assertNothingWritten(code, se, out)
        bad_summary = {"block bool": {"block": True}, "block float": {"block": float(BLOCK)},
                       "block negative": {"block": -1}, "block missing": {"block": None},
                       "rules": {"rules": "control-2"}, "states a recording": {"recording_sha256": "00"},
                       "run_id null": {"run_id": None}, "run_id missing": {"run_id": "DELETE"},
                       "records field": {"records_dir": "x"}}
        for name, extra in bad_summary.items():
            with self.subTest(summary=name):
                d = real(1)
                run, rows_path, rec = make_run(self.root, [(row("r001", d["target"]), d)], summary_extra=extra)
                if extra.get("run_id") == "DELETE":
                    sp = os.path.join(run, "summary.json")
                    with open(sp) as f:
                        sd = json.load(f)
                    del sd["run_id"]
                    with open(sp, "w") as f:
                        json.dump(sd, f)
                code, doc, so, se, out = aggregate(self.root, run, rows_path, rec, "y-" + name.replace(" ", "_"))
                self.assertNothingWritten(code, se, out)

    def test_inputs_missing_or_unreadable(self):
        run, rows_path, rec = self._base()
        for name, args in (("no summary", (os.path.join(self.root, "nowhere"), rows_path, rec)),
                           ("no rows", (run, os.path.join(self.root, "none.json"), rec)),
                           ("no recording", (run, rows_path, os.path.join(self.root, "none.jsonl")))):
            with self.subTest(name):
                out = os.path.join(self.root, "o-" + name.replace(" ", "_"), "out")
                os.makedirs(os.path.dirname(out))
                code, so, se = cli("aggregate", args[0], args[1], "--recording", args[2], "--out", out)
                self.assertNothingWritten(code, se, out)

    def test_no_results_folder(self):
        run, rows_path, rec = self._base()
        os.rename(os.path.join(run, "results"), os.path.join(run, "res"))
        code, doc, so, se, out = aggregate(self.root, run, rows_path, rec)
        self.assertNothingWritten(code, se, out)

    def test_format_json_beside_recording(self):
        run, rows_path, rec = self._base()
        for stamp in ({"reverts": 1, "version": 1, "run_id": "run"}, [1], "x"):
            with self.subTest(stamp=stamp):
                with open(os.path.join(os.path.dirname(rec), "format.json"), "w") as f:
                    json.dump(stamp, f)
                code, doc, so, se, out = aggregate(self.root, run, rows_path, rec, "f%d" % len(str(stamp)))
                self.assertNothingWritten(code, se, out)

    def test_md_cannot_be_written(self):
        # FILE.md is a directory: the run must refuse with exit 2 and leave no FILE.json and no temp file
        run, rows_path, rec = self._base()
        out = os.path.join(self.root, "w", "out")
        os.makedirs(out + ".md")
        code, so, se = cli("aggregate", run, rows_path, "--recording", rec, "--out", out)
        self.assertEqual(code, 2, se)
        self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["out.md"], "partial output or temp file left")

    def test_out_folder_missing(self):
        run, rows_path, rec = self._base()
        out = os.path.join(self.root, "missing", "out")
        code, so, se = cli("aggregate", run, rows_path, "--recording", rec, "--out", out)
        self.assertEqual(code, 2, se)
        self.assertNotIn("Traceback", se)

    def test_sums_to_rows_over_a_mixed_run(self):
        docs = [real(n) for n in (1, 5, 6, 7, 8, 13, 14, 35)]
        pairs = []
        for i, d in enumerate(docs, 1):
            d["row_id"], d["target"] = "r%03d" % i, "eip155:1:0x%040x" % (0xabc000 + i)
            pairs.append((row(d["row_id"], d["target"]), d))
        pairs.append((row("r009", "eip155:1:0x" + "f" * 40), None))           # listed, no result file
        run, rows_path, rec = make_run(self.root, pairs)
        code, out, so, se, path = aggregate(self.root, run, rows_path, rec)
        self.assertEqual(code, 0, se)
        self.assertEqual(out["rows"], 9)
        for k, v in out["dimensions"].items():
            self.assertEqual(sum(x["rows"] for x in v), 9, k)
            self.assertAlmostEqual(sum(x["share_of_all_rows"] for x in v), 1.0)
        b = buckets(out)
        self.assertEqual(b["keys"], {"1": 1, "at most 2": 1, "not known": 1, NONE: 1, "token vote": 1,
                                     "hash-based signatures": 1, "1 with a note": 1, "3 or more": 1, U: 1})
        self.assertEqual(out["recording_checked"], False)
        self.assertEqual(out["block"], BLOCK)
        md = open(path + ".md").read()
        self.assertIn("block %d" % BLOCK, md)
        self.assertNotIn(".r2-", "".join(os.listdir(os.path.dirname(path))))


# ---------------------------------------------------------------- 4. leak check

class Leak(Base):
    def test_no_address_id_or_name_in_outputs(self):
        name = "AcmeTreasuryVault"
        secrets = []
        pairs = []
        for i, n in enumerate((1, 16, 5, 7, 24, 41, 42), 1):
            d = real(n)
            addr = "0x%040x" % (0x5eed0000000000 + 7919 * i)
            rid = "%s_%d" % (name, i)
            d["row_id"], d["target"] = rid, "eip155:1:" + addr
            d["label"] = name                                  # a made-up extra field in the result
            pairs.append(({"row_id": rid, "target": d["target"], "name": name}, d))
            secrets += [addr, addr[2:], rid]
            for p in d["powers"].values():
                secrets += [k.rsplit(":", 1)[1][2:] for k in p.get("key_ids", [])]
                secrets += [k.rsplit(":", 1)[1][2:] for e in p.get("marked") or [] for k in e["key_ids"]]
        run, rows_path, rec = make_run(self.root, pairs, summary_extra={"operator_note": name})
        code, out, so, se, path = aggregate(self.root, run, rows_path, rec)
        self.assertEqual(code, 0, se)
        texts = {"json": open(path + ".json").read(), "md": open(path + ".md").read(), "stdout": so, "stderr": se}
        for where, text in texts.items():
            low = text.lower()
            for s in set(secrets) | {name}:
                self.assertNotIn(s.lower(), low, "%s leaks %s" % (where, s))
            self.assertNotRegex(text, r"0x[0-9a-fA-F]{40}")

    def test_refusal_messages_hold_no_row_id(self):
        d = real(1)
        rid = "AcmeTreasuryVault_1"
        d["row_id"] = rid
        run, rows_path, rec = make_run(self.root, [(row(rid, d["target"]), d), (row(rid, d["target"]), d)])
        code, out, so, se, _ = aggregate(self.root, run, rows_path, rec)
        self.assertEqual(code, 2)
        self.assertNotIn(rid, so + se)
        self.assertNotIn(d["target"][-40:], so + se)


# ---------------------------------------------------------------- 5. rows and compare

A1, A2, A3 = "0x" + "aB" * 20, "0x" + "12" * 20, "0x" + "c3" * 20


class Rows(Base):
    def run_rows(self, text):
        src, dst = os.path.join(self.root, "in.txt"), os.path.join(self.root, "rows.json")
        with open(src, "w", encoding="utf-8") as f:
            f.write(text)
        code, so, se = cli("rows", src, dst)
        doc = json.load(open(dst)) if os.path.exists(dst) else None
        return code, doc, so, se

    def assertRefusedClean(self, code, doc, se):
        self.assertEqual(code, 2, se)
        self.assertIsNone(doc)
        self.assertEqual(sorted(os.listdir(self.root)), ["in.txt"])

    def test_plain_list_with_comments_and_blanks(self):
        code, doc, so, se = self.run_rows("# list\n\n%s\n  %s  \n%s\n" % (A1, A2, A3))
        self.assertEqual(code, 0, se)
        self.assertEqual(doc, [{"row_id": "r001", "target": "eip155:1:" + A1.lower()},
                               {"row_id": "r002", "target": "eip155:1:" + A2},
                               {"row_id": "r003", "target": "eip155:1:" + A3}])
        self.assertEqual(so.strip(), "wrote 3 rows")

    def test_csv_with_quotes(self):
        code, doc, so, se = self.run_rows('"%s","Acme, Inc",5\n%s,"x"\n' % (A1, A2))
        self.assertEqual(code, 0, se)
        self.assertEqual([r["target"] for r in doc], ["eip155:1:" + A1.lower(), "eip155:1:" + A2])

    def test_malformed_lines(self):
        for bad in ("0x123\n", A1 + "0\n", A1[:-1] + "g\n", "x" + A1[1:] + "\n", A1[2:] + "\n",
                    '"Acme, Inc",%s\n' % A1, "%s %s\n" % (A1, A2)):
            with self.subTest(bad=bad):
                code, doc, so, se = self.run_rows(A2 + "\n" + bad)
                self.assertRefusedClean(code, doc, se)

    def test_duplicate_in_mixed_case(self):
        code, doc, so, se = self.run_rows("%s\n%s\n" % (A1, A1.upper().replace("0X", "0x")))
        self.assertRefusedClean(code, doc, se)
        code, doc, so, se = self.run_rows("%s\n%s\n" % (A1.lower(), A1))
        self.assertRefusedClean(code, doc, se)

    def test_empty_list(self):
        for text in ("", "\n\n", "# only a comment\n"):
            with self.subTest(text=text):
                code, doc, so, se = self.run_rows(text)
                self.assertRefusedClean(code, doc, se)


class Compare(Base):
    def run_dir(self, name, docs):
        d = os.path.join(self.root, name, "results")
        os.makedirs(d)
        for k, v in docs.items():
            with open(os.path.join(d, k + ".json"), "w") as f:
                json.dump(v, f)
        with open(os.path.join(os.path.dirname(d), "summary.json"), "w") as f:   # R2-STOP round 2: compare needs one
            f.write("{}")
        return os.path.dirname(d)

    def docs(self, run_id="run-a"):
        out = {}
        for i, n in enumerate((1, 5, 7), 1):
            d = real(n)
            d["row_id"], d["scan_run"] = "r%03d" % i, run_id
            out[d["row_id"]] = d
        return out

    def test_zero_against_zero(self):
        a, b = self.run_dir("a", {}), self.run_dir("b", {})
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 2, se)

    def test_one_side_empty(self):
        a, b = self.run_dir("a", self.docs()), self.run_dir("b", {})
        self.assertEqual(cli("compare", a, b)[0], 2)
        self.assertEqual(cli("compare", b, a)[0], 2)

    def test_no_results_folder(self):
        a = self.run_dir("a", self.docs())
        os.makedirs(os.path.join(self.root, "b"))
        self.assertEqual(cli("compare", a, os.path.join(self.root, "b"))[0], 2)

    def test_same_run_against_itself(self):
        a = self.run_dir("a", self.docs())
        code, so, se = cli("compare", a, a)
        self.assertEqual(code, 0, se)
        self.assertIn("equal: 3 rows compared", so)

    def test_only_scan_run_differs(self):
        a, b = self.run_dir("a", self.docs("run-a")), self.run_dir("b", self.docs("run-b"))
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 0, se)
        self.assertIn("equal: 3 rows compared", so)

    def test_one_field_differs(self):
        da, db = self.docs(), self.docs("run-b")
        db["r002"]["powers"]["upgrade"]["delay_seconds"] = 1
        a, b = self.run_dir("a", da), self.run_dir("b", db)
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 1, se)
        self.assertIn("differ: 1 of 3 rows; first: r002", so)

    def test_type_only_difference(self):
        # count_default 0 against false: equal in Python, but aggregate sends the 0 row to "could not be checked",
        # so the two runs would not give the same figures
        for field, value in (("count_default", 0), ("block", float(BLOCK))):
            with self.subTest(field=field):
                da, db = self.docs(), self.docs()
                db["r001"][field] = value
                a, b = self.run_dir("a-" + field, da), self.run_dir("b-" + field, db)
                code, so, se = cli("compare", a, b)
                self.assertEqual(code, 1, so)

    def test_row_on_one_side_only(self):
        da = self.docs()
        db = dict(da)
        del db["r003"]
        a, b = self.run_dir("a", da), self.run_dir("b", db)
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 1)
        self.assertIn("differ: 1 of 3 rows; first: r003", so)

    def test_symlinked_results_folder(self):
        a = self.run_dir("a", self.docs())
        c = self.run_dir("c", dict(self.docs(), r001={"other": 1}))
        b = os.path.join(self.root, "b")
        os.makedirs(b)
        with open(os.path.join(b, "summary.json"), "w") as f:              # R2-STOP round 2: compare needs one
            f.write("{}")
        os.symlink(os.path.join(c, "results"), os.path.join(b, "results"))
        code, so, se = cli("compare", a, b)                  # read through the link: differs
        self.assertEqual(code, 1, se)
        self.assertIn("first: r001", so)
        os.makedirs(os.path.join(self.root, "d"))
        with open(os.path.join(self.root, "d", "summary.json"), "w") as f:  # R2-STOP round 2: compare needs one
            f.write("{}")
        os.symlink(os.path.join(a, "results"), os.path.join(self.root, "d", "results"))
        code, so, se = cli("compare", a, os.path.join(self.root, "d"))
        self.assertEqual(code, 0, se)                        # same files through a link: equal

    def test_unreadable_result_file(self):
        a = self.run_dir("a", self.docs())
        b = self.run_dir("b", self.docs())
        with open(os.path.join(b, "results", "r001.json"), "w") as f:
            f.write("{")
        code, so, se = cli("compare", a, b)
        self.assertEqual(code, 2, se)
        self.assertNotIn("Traceback", se)


if __name__ == "__main__":
    unittest.main(verbosity=1)
