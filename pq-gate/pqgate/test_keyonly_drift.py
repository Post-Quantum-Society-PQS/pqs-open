# SPDX-License-Identifier: Apache-2.0
"""GD-F1: the tool's key-only set (gatemsg._KEY_SELECTORS) and its leaf constants, tied to the contract source.

The contract is the reference: the selectors are read from the body of PQGate._keyOnly and their signatures from
IPQGate.sol, so a change on either side fails here. A read that finds nothing fails; it never passes.
Behaviour: an H10 directory at next = 1008 (inside the last 32 leaves, outside the last 16) signs
[replaceSignerKey, cancelClassicalChange] and still refuses a plain call. Offline; TEST VALUES only.
"""
import hashlib
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402
import keydir  # noqa: E402
import test_pqsign as tp  # noqa: E402  (its Base: fake endpoints, a fresh H10 key directory, the fixed clock)

SRC = os.path.join(os.path.dirname(HERE), "src")


def _read(name):
    with open(os.path.join(SRC, name)) as f:
        return f.read()


def _body(src, head):
    """The brace-matched body after `head`; AssertionError if `head` is missing or the braces never close."""
    i = src.find(head)
    if i < 0:
        raise AssertionError(f"{head!r} not found in the contract source")
    i = src.index("{", i)
    depth = 0
    for j in range(i, len(src)):
        depth += {"{": 1, "}": -1}.get(src[j], 0)
        if depth == 0:
            return src[i:j + 1]
    raise AssertionError(f"body of {head!r} never closes")


def _one(pattern, src, what):
    m = re.findall(pattern, src)
    if len(m) != 1:
        raise AssertionError(f"{what}: expected exactly one match of {pattern!r}, found {len(m)}")
    return m[0]


def _signature(iface, name):
    """Canonical `name(type,...)` from the one `function name(...)` declaration in IPQGate.sol."""
    params = _one(rf"function\s+{name}\s*\(([^)]*)\)", iface, f"IPQGate.{name}")
    if "(" in params or "[" in params:
        raise AssertionError(f"IPQGate.{name}: tuple or array parameter, extend this parser")
    types = [p.split()[0] for p in params.split(",") if p.strip()]
    return f"{name}({','.join(types)})"


def contract_key_selectors():
    body = _body(_read("PQGate.sol"), "function _keyOnly(")
    names = re.findall(r"\b(?:IPQGate|this)\.(\w+)\.selector\b", body)
    if not names:
        raise AssertionError("no IPQGate.<name>.selector / this.<name>.selector in the body of _keyOnly")
    iface = _read("IPQGate.sol")
    return {gm.selector(_signature(iface, n)): _signature(iface, n) for n in names}


class Drift(unittest.TestCase):
    def test_key_selectors_equal_the_contracts(self):
        contract = contract_key_selectors()
        self.assertGreaterEqual(len(contract), 1)
        self.assertEqual(set(gm._KEY_SELECTORS), set(contract), f"contract key-only set: {sorted(contract.values())}")

    def test_key_only_body_pinned(self):
        """The selector test reads names only; an added exclusion or a new condition in _keyOnly would pass it."""
        body = re.sub(r"\s+", " ", _body(_read("PQGate.sol"), "function _keyOnly("))
        self.assertEqual(hashlib.sha256(body.encode()).hexdigest(),
                         "a76104ef706422ec510aab606030f1e1c25d149eaceee8970893a2d1d2bdc9f9",
                         "the contract's key-only rule changed (PQGate._keyOnly): re-check gatemsg.key_only line by "
                         "line, then update this hash")

    def test_reserved_leaves_equal_the_contracts(self):
        n = int(_one(r"uint256\s+public\s+constant\s+RESERVED_LEAVES\s*=\s*(\d+)\s*;", _read("PQGate.sol"),
                     "RESERVED_LEAVES"))
        self.assertEqual(gm.RESERVED_LEAVES, n)

    def test_lms_types_and_heights_equal_the_contracts(self):
        gate, lms = _read("PQGate.sol"), _read("../../lms-verifier/src/LMS.sol")  # the verifier the gate imports
        lo = int(_one(r"constant\s+LMS_H10\s*=\s*(\d+)\s*;", gate, "LMS_H10"))
        hi = int(_one(r"constant\s+LMS_H20\s*=\s*(\d+)\s*;", gate, "LMS_H20"))
        _one(r"lmsType\s*<\s*LMS_H10\s*\|\|\s*lmsType\s*>\s*LMS_H20", gate, "accepted lmsType range check")
        base, step = map(int, _one(r"return\s*\(\s*lmsType\s*-\s*(\d+)\s*\)\s*\*\s*(\d+)\s*;", lms, "LMS.height"))
        want = {t: (t - base) * step for t in range(lo, hi + 1)}
        self.assertTrue(want)
        self.assertEqual(gm._HEIGHT, want)
        self.assertEqual(keydir.HEIGHT, want)          # the copy the reserved-range check (R-ST-8) uses

    def test_call_and_signer_limits_equal_the_contracts(self):
        gate = _read("PQGate.sol")
        calls = int(_one(r"uint256\s+public\s+constant\s+MAX_CALLS\s*=\s*(\d+)\s*;", gate, "MAX_CALLS"))
        signers = int(_one(r"uint256\s+public\s+constant\s+MAX_SIGNERS\s*=\s*(\d+)\s*;", gate, "MAX_SIGNERS"))
        self.assertEqual((gm.MAX_CALLS, gm.MAX_SIGNERS), (calls, signers))
        # decode.py (on tools/accepted.sha256, left unchanged) keeps its own literals: pin them to the contract's
        with open(os.path.join(HERE, "decode.py")) as f:
            dec = f.read()
        self.assertEqual(int(_one(r"new\[0\]\s*<=\s*new\[1\]\s*<=\s*(\d+)\s*:", dec, "decode threshold bound")),
                         signers)
        self.assertEqual(int(_one(r"len\(calls\)\s*>\s*(\d+)\s*:", dec, "decode call bound")), calls)
        self.assertEqual(int(_one(r"CALLS: MORE THAN (\d+),", dec, "decode call warning")), calls)

    def test_tail_per_entry_point(self):
        """PQGate.sol:175 and :207: execute passes 0 for key-only, RESERVED_LEAVES otherwise; executePqOnly
        passes EVICTION_LEAVES. keydir._reserved opens the last RESERVED_LEAVES to key-only actions and PQ-only
        operations and closes the last gatemsg.EVICTION_LEAVES to PQ-only (F3-1(a)): the two values must be equal."""
        gate = _read("PQGate.sol")
        for head, tail in (("function execute(", r"_keyOnly\(\s*a\.calls\s*\)\s*\?\s*0\s*:\s*RESERVED_LEAVES"),
                           ("function executePqOnly(", r"EVICTION_LEAVES")):
            body = _body(gate, head)
            _one(rf"_signaturePass\(\s*[^;]*,\s*sigs\s*,\s*{tail}\s*\)\s*;", body, f"{head} tail")
            self.assertEqual(len(re.findall(r"_signaturePass\(", body)), 1, f"{head}: one signature pass")
        self.assertEqual(int(_one(r"uint256\s+public\s+constant\s+EVICTION_LEAVES\s*=\s*(\d+)\s*;", gate,
                                  "EVICTION_LEAVES")), gm.EVICTION_LEAVES)

    def test_install_refuses_pop_in_reserved_leaves(self):
        """RV2-2: _install refuses a pop at q >= 2^h - RESERVED_LEAVES, the bound gatemsg._check_pop uses."""
        body = _body(_read("PQGate.sol"), "function _install(")
        _one(r"if\s*\(\s*q\s*>=\s*\(\s*uint256\(1\)\s*<<\s*LMS\.height\(\s*s\.lmsType\s*\)\s*\)\s*-\s*"
             r"RESERVED_LEAVES\s*\)\s*revert\s+ReservedLeaf\(\s*slot\s*\)\s*;", body, "_install reserved-leaf check")
        import inspect
        self.assertRegex(inspect.getsource(gm.pop_leaf_reserved),
                         r"return q >= \(1 << _HEIGHT\[lms_type\]\) - RESERVED_LEAVES\n")
        self.assertRegex(inspect.getsource(gm._check_pop), r"if pop_leaf_reserved\(o\[\"lmsKey\"\]\[3\], o\[\"q\"\]\):")


class Behaviour(tp.Base):
    NEXT = 1008                                         # H10: reserved from 992, eviction-only from 1008

    def setUp(self):
        super().setUp()
        with open(self.p("state.json")) as f:
            st = json.load(f)
        self.assertEqual((st["next"], st["last"]), (0, None))
        st["next"] = self.NEXT
        with os.fdopen(os.open(self.p("state.json"), os.O_WRONLY | os.O_TRUNC), "w") as f:
            json.dump(st, f)
        for e in (self.a, self.b):
            e.signers[0] = self.onchain(self.pub0, self.NEXT)

    def test_eviction_with_cancel_classical_signs_in_reserved_range(self):
        tp.AT33.add_k1_to_book(self)
        calls = [tp.AT33.replace_call(self, 1, self.pub1), (tp.GATE, gm.selector("cancelClassicalChange()"))]
        self.assertEqual(self.sign(self.request(calls=calls)), 0, self.err)
        self.assertEqual(self.sig()["q"], self.NEXT)
        self.assertEqual(self.state()["next"], self.NEXT + 1)

    def test_plain_call_still_refused_in_reserved_range(self):
        self.assertEqual(self.sign(self.request(calls=[tp.TRANSFER])), 1)
        self.assertIn("reserved range", self.err)
        self.assertEqual(self.state()["next"], self.NEXT)
        self.assertFalse(os.path.exists("sig.json"))


if __name__ == "__main__":
    unittest.main()
