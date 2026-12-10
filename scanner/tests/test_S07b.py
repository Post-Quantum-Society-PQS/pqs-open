# SPDX-License-Identifier: Apache-2.0
"""The guard list exposure-scanner/guards.json (package S07b; index design R-GUARD; S07a rulings 5 and 8).

The list is read by `guard_status` in exposure-scanner/patterns/safe.py (S07a, accepted, not changed here). An entry
makes a guard `analysed` only with two analyses by different agents, each concluding exactly `no-route-blocked`,
`bytecode_match` true, an empty `conditions` list and a `signoff` (who and when). The real list starts empty: no guard
has two analyses yet. All entries below are made-up fixtures in temporary files.
"""
import copy
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import importlib.util  # noqa: E402

import graph  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
from classify import keccak256, sel  # noqa: E402

_spec = importlib.util.spec_from_file_location("s07b_safe", os.path.join(ROOT, "exposure-scanner", "patterns", "safe.py"))
safe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(safe)

GUARDS = os.path.join(ROOT, "exposure-scanner", "guards.json")
SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
GUARD_SLOT = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"


def a(n):
    return "0x" + ("%040x" % (0xb0000 + n))


SAFE, O1, O2, O3, GUARD = (a(i) for i in range(1, 6))
GUARD_CODE = "0x60016001600101"
GUARD_HASH = "0x" + keccak256(bytes.fromhex(GUARD_CODE[2:])).hex()


def w(x):
    return "%064x" % x


def enc_uint(x):
    return "0x" + w(x)


def enc_addr(x):
    return "0x" + w(int(x, 16))


def enc_addrs(xs):
    return "0x" + w(32) + w(len(xs)) + "".join(w(int(x, 16)) for x in xs)


def enc_page(xs, nxt):
    return "0x" + w(64) + w(int(nxt, 16)) + w(len(xs)) + "".join(w(int(x, 16)) for x in xs)


def enc_str(s):
    b = s.encode()
    return "0x" + w(32) + w(len(b)) + b.ljust(-(-len(b) // 32) * 32, b"\0").hex()


class FakeChain:
    """Answers eth_call by (to, selector), storage by (address, slot), code by address; unlisted calls revert."""

    def __init__(self, calls, storage, code):
        self.calls, self.storage, self.code = calls, storage, code

    def send(self, items):
        out = []
        for method, params in items:
            if method == "eth_call":
                out.append(self.calls.get((params[0]["to"], params[0]["data"][:10])))
            elif method == "eth_getStorageAt":
                out.append(self.storage.get((params[0], params[1]), "0x" + "0" * 64))
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            else:
                raise AssertionError(method)
        return out


def guarded_safe():
    """A made-up 2-of-3 Safe 1.4.1 (no module guard there) with a transaction guard set and no modules."""
    calls = {(SAFE, sel("getThreshold()")): enc_uint(2), (SAFE, sel("getOwners()")): enc_addrs([O1, O2, O3]),
             (SAFE, sel("nonce()")): enc_uint(1), (SAFE, sel("VERSION()")): enc_str("1.4.1"),
             (SAFE, sel("getModulesPaginated(address,uint256)")): enc_page([], "0x" + "0" * 39 + "1")}
    chain = FakeChain(calls, {(SAFE, GUARD_SLOT): enc_addr(GUARD)}, {GUARD: GUARD_CODE})
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + SAFE, "address": SAFE,
            "graph": {"control_spec": "control-1", "nodes": [], "edges": []}, "spec": SPEC, "logs": None,
            "candidates": [], "powertest": powertest}


def document(emissions):
    nodes = {}
    for em in emissions:
        for n in (em or {}).get("nodes", []):
            nodes[n["id"]] = n
    for o in (O1, O2, O3):
        nodes[P + o] = {"id": P + o, "kind": "account", "status": "resolved", "reasons": [], "label": None,
                        "class": "not-seen", "delegate": None}
    return {"control_spec": "control-1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]), "edges": []}


COMPLETE = {"code_hash": GUARD_HASH, "kind": "guard", "source_url": "https://example.org/made-up-guard",
            "bytecode_match": True,
            "analyses": [{"by": "agent-a", "path_or_text": "analysis one (made-up)", "conclusion": "no-route-blocked"},
                         {"by": "agent-b", "path_or_text": "analysis two (made-up)", "conclusion": "no-route-blocked"}],
            "conditions": [], "signoff": {"by": "lead", "utc": "2026-12-07T00:00:00Z"}}


def broken():
    """Each way of breaking a complete entry: (name, entry)."""
    e = copy.deepcopy(COMPLETE)
    an = e["analyses"]
    return [
        ("one analysis", dict(e, analyses=an[:1])),
        ("same agent twice", dict(e, analyses=[an[0], dict(an[1], by="agent-a")])),
        ("same agent, other case and spaces", dict(e, analyses=[an[0], dict(an[1], by=" AGENT-A ")])),
        ("a copy of the first analysis", dict(e, analyses=[an[0], copy.deepcopy(an[0])])),
        ("second conclusion differs", dict(e, analyses=[an[0], dict(an[1], conclusion="route-blocked")])),
        ("conclusion not exact", dict(e, analyses=[an[0], dict(an[1], conclusion="no-route-blocked ")])),
        ("no sign-off", {k: v for k, v in e.items() if k != "signoff"}),
        ("empty sign-off", dict(e, signoff={"by": " ", "utc": "2026-12-07T00:00:00Z"})),
        ("sign-off in the future", dict(e, signoff={"by": "lead", "utc": "2999-01-01T00:00:00Z"})),
        ("a condition", dict(e, conditions=["blocks while a setting is on"])),
        ("bytecode_match false", dict(e, bytecode_match=False)),
        ("bytecode_match missing", {k: v for k, v in e.items() if k != "bytecode_match"}),
        ("bytecode_match a string", dict(e, bytecode_match="true")),
        ("kind differs", dict(e, kind="module-guard")),
        ("code hash differs", dict(e, code_hash="0x" + "00" * 32)),
    ]


# Ruling 5 (S07a): a guard whose code delegates (DELEGATECALL to another contract) or is a proxy cannot be entered,
# because its code hash does not fix its behaviour. The list has no field that could prove it; the analyst records
# the delegation, and either of these forms keeps the guard `not-analysed`.
DELEGATING = [
    ("delegation listed as a condition",
     dict(COMPLETE, conditions=["delegates checkTransaction to a settable implementation"])),
    ("analyses conclude it delegates",
     dict(COMPLETE, analyses=[dict(x, conclusion="delegates") for x in COMPLETE["analyses"]])),
]


def write_list(d, entries):
    path = os.path.join(d, "guards.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"format": "guards-1", "entries": entries}, f)
    return path


def entry_admissible(e):
    """The check every real entry must pass: what guard_status accepts, plus what R-GUARD and the task add that
    guard_status does not read (a well-formed hash and kind, an https source, two analyses that are not copies)."""
    if not isinstance(e, dict) or e.get("kind") not in ("guard", "module-guard"):
        return False
    if not (isinstance(e.get("code_hash"), str) and re.fullmatch(r"0x[0-9a-f]{64}", e["code_hash"])):
        return False
    if not (isinstance(e.get("source_url"), str) and e["source_url"].startswith("https://")):
        return False
    if e.get("conditions") != []:
        return False
    texts = [x.get("path_or_text") for x in e.get("analyses") or [] if isinstance(x, dict)]
    if not all(isinstance(t, str) and t.strip() for t in texts) or len(set(texts)) != len(texts):
        return False
    with tempfile.TemporaryDirectory() as d:
        return safe.guard_status(e["code_hash"], write_list(d, [e]), kind=e["kind"]) == "analysed"


class GuardList(unittest.TestCase):
    def test_real_list_form(self):
        with open(GUARDS, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(sorted(doc), ["entries", "format"])
        self.assertEqual(doc["format"], "guards-1")
        self.assertIsInstance(doc["entries"], list)
        self.assertEqual(doc["entries"], [], "no guard has two analyses and a sign-off yet (task S07b, Step 3)")

    def test_every_entry_complete(self):
        with open(GUARDS, encoding="utf-8") as f:
            entries = json.load(f)["entries"]
        for e in entries:
            self.assertTrue(entry_admissible(e), e)
        hashes = [(e["code_hash"], e["kind"]) for e in entries]
        self.assertEqual(len(hashes), len(set(hashes)))
        # the check itself: the complete fixture passes, every broken form and a delegating guard are refused
        self.assertTrue(entry_admissible(COMPLETE))
        for name, e in broken()[:-1] + DELEGATING:
            if name != "kind differs":
                self.assertFalse(entry_admissible(e), name)

    def test_empty_or_missing_list_not_analysed(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(safe.guard_status(GUARD_HASH, write_list(d, [])), "not-analysed")
            self.assertEqual(safe.guard_status(GUARD_HASH, os.path.join(d, "missing.json")), "not-analysed")
            self.assertEqual(safe.guard_status(GUARD_HASH, os.path.join(d, "missing.json"), kind="module-guard"),
                             "not-analysed")
        for kind in ("guard", "module-guard"):
            self.assertEqual(safe.guard_status(GUARD_HASH, GUARDS, kind=kind), "not-analysed")
        self.assertEqual(safe.guard_status(None, GUARDS), "none")

    def test_complete_fixture_analysed(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(safe.guard_status(GUARD_HASH, write_list(d, [COMPLETE])), "analysed")
            mg = dict(COMPLETE, kind="module-guard")
            self.assertEqual(safe.guard_status(GUARD_HASH, write_list(d, [mg]), kind="module-guard"), "analysed")

    def test_each_break_not_analysed(self):
        with tempfile.TemporaryDirectory() as d:
            for name, e in broken():
                self.assertEqual(safe.guard_status(GUARD_HASH, write_list(d, [e])), "not-analysed", name)

    def test_copied_analysis_under_another_name_refused(self):
        """A review case: a second analysis that copies the first. guard_status sees two agents; the entry check
        refuses identical texts."""
        an = COMPLETE["analyses"][0]
        e = dict(COMPLETE, analyses=[an, dict(an, by="agent-b")])
        self.assertFalse(entry_admissible(e))

    def test_delegating_or_proxy_guard_cannot_be_entered(self):
        with tempfile.TemporaryDirectory() as d:
            for name, e in DELEGATING:
                self.assertEqual(safe.guard_status(GUARD_HASH, write_list(d, [e])), "not-analysed", name)
                self.assertFalse(entry_admissible(e), name)


class AT_T6(unittest.TestCase):
    def results(self, path):
        with mock.patch.object(safe, "GUARDS_PATH", path):
            c = guarded_safe()
            res = {n: safe.PATTERNS[n](c) for n in (10, 13)}
        node = next(n for n in res[10]["nodes"] if n["id"] == P + SAFE)
        doc = document(res.values())
        graph.validate(doc, SPEC)
        return node, routes.result(doc, P + SAFE, "acts-as", count_default=False)

    def test_unlisted_guard_uncertain(self):
        with tempfile.TemporaryDirectory() as d:
            for path in (GUARDS, write_list(d, []), os.path.join(d, "missing.json")):
                node, r = self.results(path)
                self.assertEqual((node["guard"], node["guard_status"]), (P + GUARD, "not-analysed"))
                self.assertEqual((r["status"], r["reasons"]), ("not-resolved", ["guard-not-analysed", "members-not-enumerable"]), path)  # X-02
            for name, e in broken() + DELEGATING:
                node, r = self.results(write_list(d, [e]))
                self.assertEqual(node["guard_status"], "not-analysed", name)
                self.assertEqual(r["status"], "not-resolved", name)

    def test_listed_guard_certain(self):
        with tempfile.TemporaryDirectory() as d:
            node, r = self.results(write_list(d, [COMPLETE]))
        self.assertEqual((node["guard"], node["guard_status"]), (P + GUARD, "analysed"))
        self.assertEqual(r["status"], "at-most")                                    # X-02 (A1): was "count"
        self.assertEqual(r["display"], "at most 2 keys; not resolved: members-not-enumerable")   # X-02: was "2 keys"


if __name__ == "__main__":
    unittest.main()
