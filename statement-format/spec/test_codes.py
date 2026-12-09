# SPDX-License-Identifier: Apache-2.0
"""SPEC.md, codes.json and tickers.json agree. Run from this folder's top level: python3 -m unittest spec.test_codes -v"""
import json
import re
import unittest
from pathlib import Path

STATEMENT = Path(__file__).resolve().parent.parent
SPEC = STATEMENT / "SPEC.md"
CODES = STATEMENT / "spec" / "codes.json"
TICKERS = STATEMENT / "spec" / "tickers.json"

PLACES = {"err", "stmt", "chain", "sig", "anc", "c*"} | {f"c{i}" for i in range(1, 9)}
VERDICTS = {"D", "X", "A", "N", None}
TABLE_HEAD = "### 6.17"
RULE_ID = re.compile(r"\*\*([A-Z]{1,2}-\d+[a-z]?)\*\*")
TICKED = re.compile(r"`([^`\n]+)`")
CODE_LIKE = re.compile(r"[A-Z]+-[A-Z0-9-]+")
B58 = re.compile(r"^[1-9A-HJ-NP-Za-km-z]+$")


def lines():
    return SPEC.read_text(encoding="utf-8").split("\n")


def sections():
    """Yield (heading path, line) for every line; the path is the list of open headings."""
    stack = []
    for line in lines():
        m = re.match(r"^(#+) (.*)$", line)
        if m:
            level = len(m.group(1))
            stack = [h for h in stack if h[0] < level] + [(level, m.group(2))]
        yield [h[1] for h in stack], line


def section_lines(prefix):
    return [l for path, l in sections() if path and path[-1].startswith(prefix.lstrip("# ")) and not l.startswith("#")]


def non_normative(path):
    return any("Non-normative" in h for h in path)


def codes():
    return json.loads(CODES.read_text(encoding="utf-8"))["codes"]


def table_rows():
    rows = []
    for l in section_lines(TABLE_HEAD):
        if not l.startswith("| `"):
            continue
        cells = [c.strip() for c in l.strip().strip("|").split("|")]
        code = cells[0].strip("`")
        rules = [r.strip().strip("`") for r in cells[1].split(",")]
        places = [p.strip() for p in cells[2].split(",")]
        verdict = None if cells[3] == "—" else cells[3]
        exit_ = int(cells[4].split()[0])
        rows.append((code, rules, places, verdict, exit_))
    return rows


class TestCodes(unittest.TestCase):
    def test_codes_json_matches_spec_table(self):
        doc = json.loads(CODES.read_text(encoding="utf-8"))
        self.assertEqual(doc["spec"], "exposure-statement 1.0")
        cs = doc["codes"]
        table = table_rows()
        self.assertEqual([(r[0], r[2], r[3], r[4]) for r in table],
                         [(c["code"], c["places"], c["verdict"], c["exit"]) for c in cs])
        self.assertEqual([r[1] for r in table], [c["rules"] for c in cs])
        self.assertEqual(len(cs), 109)
        self.assertEqual(len({c["code"] for c in cs}), 109)
        for c in cs:
            self.assertEqual(set(c), {"code", "rules", "places", "verdict", "exit", "stops", "exit_in_anc"}, c["code"])
            self.assertLessEqual(set(c["places"]), PLACES, c["code"])
            self.assertIn(c["verdict"], VERDICTS, c["code"])
            self.assertIn(c["exit"], (0, 1, 2, 3), c["code"])

    def test_every_code_has_a_rule_and_every_rule_code_is_listed(self):
        known = {c["code"] for c in codes()}
        text = [(p, l) for p, l in sections() if not non_normative(p)]
        rule_ids = {m for _, l in text for m in RULE_ID.findall(l)}
        self.assertTrue({"C-1", "M-3", "AU-1", "W-8", "X-1"} <= rule_ids, sorted(rule_ids))
        for _, l in text:
            for tok in TICKED.findall(l):
                if CODE_LIKE.fullmatch(tok):
                    self.assertIn(tok, known | rule_ids, f"unknown code-like token {tok!r} in: {l}")
        in_table = TABLE_HEAD.lstrip("# ")
        rule_text = "\n".join(l for p, l in text if not (p and p[-1].startswith(in_table)))
        for c in known:
            self.assertIn(f"`{c}`", rule_text, f"{c} is in no rule sentence")

    def test_fixed_rows(self):
        by = {c["code"]: c for c in codes()}
        self.assertEqual((by["P-HASH-DIFFERS"]["exit"], by["P-HASH-DIFFERS"]["stops"]), (1, True))
        self.assertEqual([c["code"] for c in codes() if c["stops"]], ["P-HASH-DIFFERS"])
        self.assertEqual((by["E-UNLINKED"]["exit"], by["E-UNLINKED"]["exit_in_anc"]), (3, 0))
        anc = [c for c in codes() if "anc" in c["places"]]
        self.assertEqual({c["code"] for c in codes() if c["exit_in_anc"] is not None},
                         {c["code"] for c in anc if c["exit"] != 0})
        self.assertTrue(all(c["exit_in_anc"] in (None, 0) for c in codes()))
        self.assertEqual((by["G-AUDITOR"]["verdict"], by["G-AUDITOR"]["exit"]), ("A", 0))
        d = by["D-DRAFT"]
        self.assertEqual((d["places"], d["verdict"], d["exit"]), (["c5", "c6", "c7", "c8"], "X", 3))
        k = by["K-DNS-NOT-CHECKED"]
        self.assertEqual((k["places"], k["exit"]), (["sig"], 3))
        m = by["D-MINOR"]
        self.assertEqual((m["places"], m["verdict"], m["exit"]), (["stmt"], "N", 0))
        self.assertEqual(by["R-CHAIN-NOT-READ"]["places"], ["c1", "c2", "c3", "c4"])

    def test_no_normative_sentence_names_a_code_file(self):
        for path, l in sections():
            if not non_normative(path):
                self.assertNotIn(".py", l, l)
                self.assertNotIn("pes/", l, l)

    def test_tickers_well_formed(self):
        chain_rows = [l for l in section_lines("### 5.2.4") if l.startswith("| `")]
        v1 = {l.split("`")[1] for l in chain_rows if ":" in l.split("`")[1]}
        self.assertEqual(len(v1), 9, v1)
        tickers = json.loads(TICKERS.read_text(encoding="utf-8"))
        self.assertTrue(tickers)
        for chain, table in tickers.items():
            self.assertIn(chain, v1)
            self.assertTrue(table, chain)
            for ticker, addr in table.items():
                self.assertRegex(ticker, r"^[A-Z0-9]{1,20}$")
                if chain.startswith("eip155:"):
                    self.assertRegex(addr, r"^0x[0-9a-f]{40}$")
                elif chain.startswith("tron:"):
                    self.assertTrue(B58.match(addr) and len(addr) == 34 and addr[0] == "T", addr)
                elif chain.startswith("solana:"):
                    self.assertTrue(B58.match(addr) and 32 <= len(addr) <= 44, addr)
                else:
                    self.fail(f"no tokens on {chain}")


if __name__ == "__main__":
    unittest.main()
