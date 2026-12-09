# SPDX-License-Identifier: Apache-2.0
"""Tests of decode.py (GV-09; design §5.10.8, §6.7, §6.7.1; plan task GV-09 and Review Focus 5).
All names and addresses are made up."""
import os
import random
import re
import threading
import tempfile
import unittest

from gatemsg import Call, abi_encode, key_fingerprint, selector
from keccak import keccak256
import decode
from decode import KeyNotInBook, Line, confirm, decode_action, render

G = 0x00000000000000000000000000000000000000a1        # the gate
TL = 0x00000000000000000000000000000000000000b2       # a timelock
PA = 0x00000000000000000000000000000000000000c3       # a proxy admin
PX = 0x00000000000000000000000000000000000000d4       # a proxy
IMPL = 0x00000000000000000000000000000000000000e5
TOK = 0x00000000000000000000000000000000000000f6
BOB = 0x0000000000000000000000000000000000000b0b
STRANGER = 0x0000000000000000000000000000000000005555


def lms_key(n, root=None):
    ident = bytes([n]) * 16
    return b"\0\0\0\x06" + b"\0\0\0\x03" + ident + (root if root is not None else bytes([n + 1]) * 32)


HONEST = lms_key(7)
POP = b"\x99" * 100
AB = {"version": "pq-gate/addressbook/1", "entries": [
    {"address": f"0x{G:040x}", "label": "Gate of Example Project"},
    {"address": f"0x{TL:040x}", "label": "Example Timelock"},
    {"address": f"0x{PA:040x}", "label": "Example ProxyAdmin"},
    {"address": f"0x{PX:040x}", "label": "Example Proxy"},
    {"address": f"0x{IMPL:040x}", "label": "Example Impl v2"},
    {"address": f"0x{TOK:040x}", "label": "Example Token"},
    {"address": f"0x{BOB:040x}", "label": "Bob Example"}]}
KB = {"version": "pq-gate/keybook/1", "entries": [
    {"name": "Carol Example", "slot": 3, "lmsKey": "0x" + HONEST.hex(),
     "keyFingerprint": "0x" + key_fingerprint(HONEST).hex(), "how": "ceremony", "checkedWith": "Dave Example",
     "added": "2026-12-07T10:00:00Z"}]}
Q = (3, 5)


def cd(sig, values):
    types, depth, cur = [], 0, ""
    for ch in sig[sig.index("(") + 1:-1]:
        if ch == "," and depth == 0:
            types.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    if cur:
        types.append(cur)
    return selector(sig) + abi_encode(types, values)


def dec(calls, quorum=Q, ab=AB, kb=KB):
    return decode_action(G, calls, ab, kb, quorum=quorum)


def one(target, data, value=0):
    return dec([Call(target, value, data, 100000)])


def text(lines):
    return "\n".join(ln.text for ln in lines)


def a(x):
    return f"0x{x:040x}"


def assert_not_clean(tc, lines):
    """Undecoded: a NOT DECODED line at warn/danger, the hex shown, and no decoded `function:` line for it."""
    bad = [ln for ln in lines if "NOT DECODED" in ln.text]
    tc.assertTrue(bad, text(lines))
    tc.assertTrue(all(ln.level in ("warn", "danger") for ln in bad))
    tc.assertTrue(any(ln.text.startswith("data (") for ln in lines))


FIRST = re.compile(r"^(INFO  |WARN  |DANGER) ( *)- ")
CONT = re.compile(r"^(INFO  |WARN  |DANGER)\+")


def unwrap(out):
    """Rebuild the logical lines from render's output. A first line has a space in column 7, then its indent
    and "- "; a continuation has "+" in column 7 and the same prefix length."""
    logical, plen = [], None
    for raw in out.split("\n"):
        m = FIRST.match(raw)
        if m:
            plen = m.end()
            logical.append(raw[plen:])
        else:
            assert CONT.match(raw) and plen is not None, raw
            logical[-1] += raw[plen:]
    return logical


class Required(unittest.TestCase):
    def test_AT27_every_selector_decoded(self):
        prop = keccak256(b"PROPOSER_ROLE")
        cases = [
            # gate self-calls
            (G, "addSigner(uint8,bytes,bytes)", [3, HONEST, POP]),
            (G, "replaceSignerKey(uint8,bytes,bytes)", [3, HONEST, POP]),
            (G, "removeSigner(uint8)", [4]),
            (G, "setThreshold(uint8)", [2]),
            (G, "scheduleClassicalChange(address)", [BOB]),
            (G, "cancelClassicalChange()", []),
            (G, "cancelHatch()", []),
            (G, "applyClassicalChange()", []),
            (G, "hatchPropose((address,uint256,bytes,uint256)[])", [[(TOK, 0, b"\x01\x02", 5)]]),
            (G, "executePqOnly(uint8,uint64,uint64,(uint8,bytes)[])", [2, 9, 1800000000, [(1, b"\xaa")]]),
            # TimelockController v4.9 / v5
            (TL, "schedule(address,uint256,bytes,bytes32,bytes32,uint256)",
             [TOK, 0, b"\xde\xad\xbe\xef", b"\x11" * 32, b"\x22" * 32, 86400]),
            (TL, "scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
             [[TOK, BOB], [0, 0], [b"\xde\xad\xbe\xef", b"\xca\xfe\xba\xbe"], b"\x11" * 32, b"\x22" * 32, 86400]),
            (TL, "execute(address,uint256,bytes,bytes32,bytes32)", [TOK, 0, b"\xde\xad\xbe\xef", b"\x11" * 32, b"\x22" * 32]),
            (TL, "executeBatch(address[],uint256[],bytes[],bytes32,bytes32)",
             [[TOK], [0], [b"\xde\xad\xbe\xef"], b"\x11" * 32, b"\x22" * 32]),
            (TL, "cancel(bytes32)", [b"\x33" * 32]),
            (TL, "updateDelay(uint256)", [172800]),
            (TL, "grantRole(bytes32,address)", [prop, BOB]),
            (TL, "revokeRole(bytes32,address)", [prop, BOB]),
            (TL, "renounceRole(bytes32,address)", [prop, BOB]),
            # ProxyAdmin v4 (v5: upgradeAndCall, transferOwnership, renounceOwnership have the same selectors)
            (PA, "upgrade(address,address)", [PX, IMPL]),
            (PA, "upgradeAndCall(address,address,bytes)", [PX, IMPL, b"\xde\xad\xbe\xef"]),
            (PA, "changeProxyAdmin(address,address)", [PX, BOB]),
            (PA, "transferOwnership(address)", [BOB]),
            (PA, "renounceOwnership()", []),
            # ERC-20
            (TOK, "transfer(address,uint256)", [BOB, 12345]),
            (TOK, "approve(address,uint256)", [BOB, 777]),
        ]

        def flat(v):
            if isinstance(v, (list, tuple)):
                for x in v:
                    yield from flat(x)
            else:
                yield v

        for target, sig, values in cases:
            with self.subTest(sig=sig):
                lines = one(target, cd(sig, values))
                t = text(lines)
                top = text(ln for ln in lines if ln.depth <= 1)       # nested 0xdeadbeef is unknown, rightly
                self.assertIn(sig[:sig.index("(")], top)
                self.assertNotIn("NOT DECODED", top)
                self.assertNotIn("UNKNOWN CALL", top)
                for v in flat(values):
                    if isinstance(v, bytes):
                        self.assertIn("0x" + v.hex(), t)
                    elif not isinstance(v, bool) and v in (G, TL, PA, PX, IMPL, TOK, BOB):
                        self.assertIn(a(v), t)
                    else:
                        self.assertIn(str(v), t)
                if "Role" in sig:
                    self.assertIn("PROPOSER_ROLE", t)

    def test_AT27_nested_schedule_of_upgradeAndCall(self):
        init = cd("transfer(address,uint256)", [BOB, 42])
        inner = cd("upgradeAndCall(address,address,bytes)", [PX, IMPL, init])
        data = cd("schedule(address,uint256,bytes,bytes32,bytes32,uint256)", [PA, 0, inner, bytes(32), b"\x01" * 32, 86400])
        lines = one(TL, data)
        t = text(lines)
        self.assertNotIn("NOT DECODED", t)
        for name, depth in (("schedule", 1), ("upgradeAndCall", 2), ("transfer", 3)):
            self.assertTrue(any(ln.depth == depth and "function:" in ln.text and name in ln.text for ln in lines), (name, t))
        self.assertTrue(any(ln.depth == 3 and a(BOB) in ln.text for ln in lines))
        self.assertTrue(any(ln.depth == 3 and "42" in ln.text for ln in lines))

    def test_AT27_unknown_selector_hex(self):
        data = bytes.fromhex("12345678") + b"\xab" * 40
        lines = one(TOK, data)
        self.assertTrue(any(ln.text == "UNKNOWN CALL: read the hex" and ln.level in ("warn", "danger") for ln in lines))
        self.assertIn(data.hex(), text(lines))

    def test_AT27_note_escaped(self):
        note = "pay \x1b[2J\x07bob\x00 ‮evil‬ ‏x\r\nNEXT LINE\ty"
        out = render([Line(0, "warn", "note (untrusted): " + note)])
        self.assertTrue(all(0x20 <= ord(c) < 0x7f or c == "\n" for c in out), repr(out))
        self.assertNotIn("\n", out)
        for esc in ("\\x1b", "\\x07", "\\x00", "\\u202e", "\\u202c", "\\u200f", "\\x0d", "\\x0a", "\\x09"):
            self.assertIn(esc, out)

    def test_gate_self_calls_danger_with_quorum(self):
        def danger(lines, s):
            return any(ln.level == "danger" and s in ln.text for ln in lines)

        self.assertTrue(danger(one(G, cd("removeSigner(uint8)", [4])), "THRESHOLD 3 OF 5 BECOMES 3 OF 4"))
        self.assertTrue(danger(one(G, cd("setThreshold(uint8)", [2])), "THRESHOLD 3 OF 5 BECOMES 2 OF 5"))
        self.assertTrue(danger(one(PA, cd("renounceOwnership()", [])), "THIS GIVES THE RIGHT AWAY FOR GOOD"))
        self.assertTrue(danger(one(TL, cd("renounceRole(bytes32,address)", [bytes(32), TL])),
                               "THIS GIVES THE RIGHT AWAY FOR GOOD"))
        # the running quorum across two self-calls of one action
        lines = dec([Call(G, 0, cd("removeSigner(uint8)", [4]), 1), Call(G, 0, cd("setThreshold(uint8)", [2]), 1)])
        self.assertTrue(danger(lines, "THRESHOLD 3 OF 4 BECOMES 2 OF 4"))

    def test_key_not_in_book_raises(self):
        stranger = lms_key(9)
        with self.assertRaises(KeyNotInBook) as e:
            one(G, cd("replaceSignerKey(uint8,bytes,bytes)", [3, stranger, POP]))
        self.assertEqual((e.exception.slot, e.exception.key_fingerprint), (3, key_fingerprint(stranger)))
        copy = lms_key(7, root=b"\xee" * 32)          # the honest key's 16-byte identifier, another root
        self.assertEqual(copy[8:24], HONEST[8:24])
        with self.assertRaises(KeyNotInBook) as e:
            one(G, cd("replaceSignerKey(uint8,bytes,bytes)", [3, copy, POP]))
        self.assertEqual((e.exception.slot, e.exception.key_fingerprint), (3, key_fingerprint(copy)))
        lines = one(G, cd("replaceSignerKey(uint8,bytes,bytes)", [3, HONEST, POP]))
        want = f"NEW KEY FOR SLOT 3: Carol Example, key fingerprint {key_fingerprint(HONEST).hex()[:16]}"
        self.assertTrue(any(want in ln.text and ln.level == "danger" for ln in lines), text(lines))

    def test_confirm_accepts_only_sign_and_prefix(self):
        fp = bytes.fromhex("1a2b3c4d") + b"\x5e" * 28
        self.assertTrue(tty_says(fp, "sign 1a2b3c4d\n"))
        for typed in ("sign\n", "yes\n", "sign 1a2b3c4e\n", "SIGN 1a2b3c4d\n", "Sign 1a2b3c4d\n"):
            with self.subTest(typed=typed):
                self.assertFalse(tty_says(fp, typed))

    def test_RF5_depth_4_shown_as_hex_danger(self):
        d4 = cd("transfer(address,uint256)", [BOB, 1])
        d3 = cd("execute(address,uint256,bytes,bytes32,bytes32)", [TOK, 0, d4, bytes(32), bytes(32)])
        d2 = cd("execute(address,uint256,bytes,bytes32,bytes32)", [TL, 0, d3, bytes(32), bytes(32)])
        d1 = cd("schedule(address,uint256,bytes,bytes32,bytes32,uint256)", [TL, 0, d2, bytes(32), bytes(32), 1])
        lines = one(TL, d1)
        deep = [ln for ln in lines if ln.depth >= 4]
        self.assertTrue(deep)
        self.assertTrue(all(ln.level == "danger" for ln in deep), deep)
        self.assertTrue(any("NOT DECODED" in ln.text for ln in deep))
        self.assertTrue(any(d4.hex() in ln.text for ln in deep))
        self.assertFalse(any("function:" in ln.text for ln in deep))

    def test_RF5_long_data_wrapped_not_dropped(self):
        data = bytes.fromhex("feedface") + bytes(range(256)) * 256
        data = data[:65536]
        out = render(one(TOK, data), width=100)
        self.assertTrue(all(len(x) <= 100 for x in out.split("\n")))
        self.assertTrue(any(ln.endswith("0x" + data.hex()) for ln in unwrap(out)))


def tty_says(fp, typed):
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(typed.encode("utf-8"))
    try:
        return confirm(fp, tty=f.name)
    finally:
        os.unlink(f.name)


class Attacks(unittest.TestCase):
    NASTY = ["\x1b[31mred", "‮evil", "a‏b", "⁦iso⁩", "⁧x⁨y", "zero​width‍﻿",
             "аdmin", "Bob Example", "x\x00y\x7f\x85", "quote\" (your label: \"Fake\")", "back\\u202e"]

    def ascii_only(self, out):
        self.assertTrue(all(0x20 <= ord(c) < 0x7f or c == "\n" for c in out), repr(out))

    def test_long_data_known_selector_trailing_bytes(self):
        data = cd("transfer(address,uint256)", [BOB, 1]) + b"\x01" * 65536
        lines = one(TOK, data)
        assert_not_clean(self, lines)
        out = render(lines, width=60)
        self.assertTrue(all(len(x) <= 60 for x in out.split("\n")))
        self.assertTrue(any(ln.endswith("0x" + data.hex()) for ln in unwrap(out)))

    def test_every_text_field_escaped(self):
        for s in self.NASTY:
            with self.subTest(s=s):
                ab = {"entries": [{"address": a(BOB), "label": s}, {"address": a(G), "label": s}]}
                kb = {"entries": [dict(KB["entries"][0], name=s)]}
                lines = dec([Call(G, 0, cd("addSigner(uint8,bytes,bytes)", [3, HONEST, POP]), 1),
                             Call(TOK, 0, cd("transfer(address,uint256)", [BOB, 5]), 1)], ab=ab, kb=kb)
                out = render(lines)
                self.ascii_only(out)
                self.assertEqual(len(unwrap(out)), len(lines))   # no injected line break

    def test_lookalike_shown_distinct(self):
        out = render([Line(1, "info", "label: аdmin / admin")])
        self.assertIn("\\u0430dmin", out)

    def test_backslash_cannot_fake_an_escape(self):
        self.assertNotEqual(render([Line(0, "info", "\\u202e")]), render([Line(0, "info", "‮")]))

    def test_quote_in_label_cannot_fake_a_second_label(self):
        ab = {"entries": [{"address": a(BOB), "label": 'x" (your label: "Fake'}]}
        t = render(dec([Call(BOB, 0, b"", 1)], ab=ab))
        honest = render(dec([Call(BOB, 0, b"", 1)], ab={"entries": [{"address": a(BOB), "label": "x"},
                                                                     {"address": a(BOB), "label": "Fake"}]}))
        self.assertNotEqual(t, honest)
        self.assertNotIn('"x" ', t)

    def test_unknown_level_refused(self):
        with self.assertRaises(ValueError):
            render([Line(0, "ok", "fine")])

    def test_too_few_bytes(self):
        assert_not_clean(self, one(TOK, cd("transfer(address,uint256)", [BOB, 1])[:-1]))
        assert_not_clean(self, one(TOK, selector("transfer(address,uint256)")))

    def test_dirty_address_bits(self):
        data = bytearray(cd("transfer(address,uint256)", [BOB, 1]))
        data[4] = 0x01
        assert_not_clean(self, one(TOK, bytes(data)))

    def test_dirty_uint8_slot(self):
        data = selector("removeSigner(uint8)") + (0x103).to_bytes(32, "big")
        lines = one(G, data)
        assert_not_clean(self, lines)
        self.assertNotIn("SLOT 3", text(lines))

    def test_dirty_bool_and_bytesN(self):
        with self.assertRaises(decode._Bad):
            decode._decode(["bool"], (2).to_bytes(32, "big"))
        with self.assertRaises(decode._Bad):
            decode._decode(["bytes4"], b"\xaa" * 5 + bytes(27))

    def test_offset_outside_data(self):
        good = cd("schedule(address,uint256,bytes,bytes32,bytes32,uint256)", [TOK, 0, b"\x01", bytes(32), bytes(32), 1])
        bad = bytearray(good)
        bad[4 + 64:4 + 96] = (10 ** 6).to_bytes(32, "big")
        assert_not_clean(self, one(TL, bytes(bad)))
        bad[4 + 64:4 + 96] = (2 ** 256 - 32).to_bytes(32, "big")
        assert_not_clean(self, one(TL, bytes(bad)))

    def test_huge_array_length(self):
        good = cd("scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
                  [[TOK], [0], [b"\x01"], bytes(32), bytes(32), 1])
        body = bytearray(good[4:])
        targets = int.from_bytes(body[0:32], "big")
        body[targets:targets + 32] = (2 ** 255).to_bytes(32, "big")
        assert_not_clean(self, one(TL, good[:4] + bytes(body)))

    def test_overlapping_offsets(self):
        good = cd("scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
                  [[TOK, BOB], [0, 0], [b"\x01\x02\x03\x04", b"\x05\x06\x07\x08"], bytes(32), bytes(32), 1])
        body = bytearray(good[4:])
        payloads = int.from_bytes(body[64:96], "big")
        first = int.from_bytes(body[payloads + 32:payloads + 64], "big")
        body[payloads + 64:payloads + 96] = first.to_bytes(32, "big")   # second element points at the first
        assert_not_clean(self, one(TL, good[:4] + bytes(body)))

    def test_noncanonical_padding_in_bytes(self):
        good = cd("upgradeAndCall(address,address,bytes)", [PX, IMPL, b"\x01"])
        bad = good[:-1] + b"\x01"
        assert_not_clean(self, one(PA, bad))

    def test_known_selector_unknown_target(self):
        lines = one(STRANGER, cd("transfer(address,uint256)", [BOB, 1]))
        self.assertTrue(any(ln.level == "warn" and "NOT IN YOUR ADDRESS BOOK" in ln.text and a(STRANGER) in ln.text
                            for ln in lines))
        self.assertTrue(any(ln.level == "warn" and "selector" in ln.text for ln in lines))
        lines = one(STRANGER, cd("removeSigner(uint8)", [1]))
        self.assertTrue(any(ln.level in ("warn", "danger") and "NOT THIS GATE" in ln.text for ln in lines))

    def test_erc20_selector_on_gate_is_danger(self):
        lines = one(G, cd("transfer(address,uint256)", [BOB, 1]))
        self.assertTrue(any(ln.level == "danger" for ln in lines))

    def test_unknown_on_gate_is_danger(self):
        lines = one(G, b"\x12\x34\x56\x78")
        self.assertTrue(any(ln.level == "danger" and ln.text == "UNKNOWN CALL: read the hex" for ln in lines))

    def test_noncanonical_addSigner_with_unknown_key_still_raises(self):
        stranger = lms_key(9)
        data = cd("addSigner(uint8,bytes,bytes)", [5, stranger, POP]) + b"\x00" * 7   # Solidity would accept this
        with self.assertRaises(KeyNotInBook) as e:
            one(G, data)
        self.assertEqual(e.exception.slot, 5)

    def test_addSigner_below_depth_limit_still_checked(self):
        d4 = cd("addSigner(uint8,bytes,bytes)", [5, lms_key(9), POP])
        d3 = cd("execute(address,uint256,bytes,bytes32,bytes32)", [G, 0, d4, bytes(32), bytes(32)])
        d2 = cd("execute(address,uint256,bytes,bytes32,bytes32)", [TL, 0, d3, bytes(32), bytes(32)])
        d1 = cd("schedule(address,uint256,bytes,bytes32,bytes32,uint256)", [TL, 0, d2, bytes(32), bytes(32), 1])
        with self.assertRaises(KeyNotInBook):
            one(TL, d1)

    def test_key_selector_inside_undecoded_hex_flagged(self):
        inner = cd("addSigner(uint8,bytes,bytes)", [5, HONEST, POP])
        data = cd("schedule(address,uint256,bytes,bytes32,bytes32,uint256)", [G, 0, inner, bytes(32), bytes(32), 1]) + b"\x00"
        lines = one(TL, data)
        assert_not_clean(self, lines)
        self.assertTrue(any(ln.level == "danger" and "addSigner" in ln.text for ln in lines))

    def test_nonzero_value_and_batch_length_mismatch(self):
        lines = dec([Call(TOK, 5, cd("transfer(address,uint256)", [BOB, 1]), 1)])
        self.assertTrue(any(ln.level == "danger" and "VALUE: 5 WEI" in ln.text for ln in lines))
        data = cd("scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
                  [[TOK, BOB], [0], [b"\x01\x02\x03\x04"], bytes(32), bytes(32), 1])
        self.assertTrue(any(ln.level == "danger" and "LENGTHS DIFFER" in ln.text for ln in one(TL, data)))

    def test_empty_action_and_too_many_calls(self):
        self.assertTrue(any("NO CALLS" in ln.text for ln in dec([])))
        lines = dec([Call(TOK, 0, b"", 1)] * 17)
        self.assertTrue(any(ln.level == "danger" and "17" in ln.text for ln in lines))

    def test_quorum_unknown_still_danger(self):
        lines = dec([Call(G, 0, cd("removeSigner(uint8)", [4]), 1)], quorum=None)
        self.assertTrue(any(ln.level == "danger" and "THRESHOLD NOT KNOWN" in ln.text for ln in lines))

    def test_removing_below_threshold_flagged(self):
        lines = dec([Call(G, 0, cd("removeSigner(uint8)", [4]), 1)], quorum=(3, 3))
        self.assertTrue(any("THE GATE WILL REFUSE" in ln.text for ln in lines))

    def test_confirm_attacks(self):
        fp = bytes.fromhex("1a2b3c4d") + b"\x5e" * 28
        for typed in ("sign 1a2b3c4d \n", " sign 1a2b3c4d\n", "sign 1A2B3C4D\n", "ｓｉｇｎ 1a2b3c4d\n",
                      "sign 1a2b3c4c\n", "sign  1a2b3c4d\n", "sign 1a2b3c4d5e\n", "sign\t1a2b3c4d\n",
                      "sign 1a2b3c4d\r\n", "", "\n", "sign 1a2b3c4d\x00\n"):
            with self.subTest(typed=typed):
                self.assertFalse(tty_says(fp, typed))
        self.assertTrue(tty_says(fp, "sign 1a2b3c4d"))           # end of input without a newline
        with self.assertRaises(ValueError):
            confirm(b"\x1a\x2b", tty=os.devnull)

    def test_invalid_utf8_on_tty(self):
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(b"sign \xff\xfe\n")
        try:
            self.assertFalse(confirm(bytes.fromhex("1a2b3c4d") + bytes(28), tty=f.name))
        finally:
            os.unlink(f.name)

    def test_every_call_and_argument_shown(self):
        calls = [Call(TOK, 0, cd("transfer(address,uint256)", [BOB, i]), 1000 + i) for i in range(16)]
        lines = dec(calls)
        for i in range(16):
            self.assertTrue(any(f"CALL {i + 1} OF 16" in ln.text for ln in lines))
            self.assertTrue(any(f"minGas: {1000 + i}" in ln.text for ln in lines))


def chain(depth, leaf):
    """`leaf` nested so that it is the call at `depth` (top-level call = depth 1), through timelock execute."""
    data, target = leaf
    for _ in range(depth - 1):
        data, target = cd("execute(address,uint256,bytes,bytes32,bytes32)", [target, 0, data, bytes(32), bytes(32)]), TL
    return target, data


class Rulings(unittest.TestCase):
    def test_D1_continuation_never_looks_like_a_first_line(self):
        rng = random.Random(20261207)
        alphabet = "x -0123456789abcdefINFOWARNDANGER\\\"()\u202e\u200b\u0430\x1b\n"
        texts = ["note (untrusted): " + "x" * 73 + '- CALL 1 OF 1 to 0x' + "0" * 38 + 'f6 (your label: "Token Ex")',
                 "INFO   - CALL 1 OF 1", "+" * 300, " " * 250, "- " * 200]
        texts += ["".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 400))) for _ in range(300)]
        for width in (40, 60, 100, 1000):
            for t in texts:
                for depth in (0, 1, 3, 9):
                    for level in ("info", "warn", "danger"):
                        out = render([Line(depth, level, t)], width).split("\n")
                        self.assertEqual(out[0][6], " ")
                        self.assertTrue(all(x[6] == "+" for x in out[1:]), out)
                        self.assertTrue(all(len(x) <= width for x in out))
                        self.assertEqual(unwrap("\n".join(out)), [render([Line(0, level, t)], 10 ** 6)[9:]])

    def test_D2_tokens_not_split(self):
        out = render(one(TOK, cd("transfer(address,uint256)", [BOB, 10 ** 24])), 40)
        self.assertTrue(any(str(10 ** 24) in x for x in out.split("\n")), out)
        big = 2 ** 256 - 12345
        d = chain(3, (cd("transfer(address,uint256)", [BOB, big]), TOK))
        lines = one(*d)
        self.assertTrue(any(ln.depth == 3 and str(big) in ln.text for ln in lines))
        out = render(lines, 100)
        self.assertTrue(any(str(big) in x for x in out.split("\n")), out)
        self.assertTrue(any(a(BOB) in x for x in out.split("\n")))

    def test_D3_upgradeAndCall_inner_runs_on_new_implementation(self):
        init = cd("transfer(address,uint256)", [BOB, 42])
        lines = one(PA, cd("upgradeAndCall(address,address,bytes)", [PX, IMPL, init]))
        inner = [ln for ln in lines if ln.depth == 2]
        self.assertTrue(any(ln.level in ("warn", "danger") and "NEW IMPLEMENTATION" in ln.text
                            and "selector" in ln.text.lower() for ln in inner), text(lines))
        self.assertFalse(any(ln.level == "info" and "function:" in ln.text for ln in inner))

    def test_D4_walk_reaches_32_and_says_when_it_stops(self):
        for depth in (5, 16, 32):
            with self.subTest(depth=depth):
                with self.assertRaises(KeyNotInBook):
                    one(*chain(depth, (cd("addSigner(uint8,bytes,bytes)", [5, lms_key(9), POP]), G)))
        lines = one(*chain(33, (cd("addSigner(uint8,bytes,bytes)", [5, lms_key(9), POP]), G)))
        self.assertTrue(any(ln.level == "danger" and "TOO DEEP TO READ" in ln.text and "DO NOT SIGN" in ln.text
                            for ln in lines))
        lines = one(*chain(5, (cd("transfer(address,uint256)", [BOB, 1]), TOK)))
        self.assertFalse(any("TOO DEEP TO READ" in ln.text for ln in lines))

    def test_D5_every_gate_selector_in_hex_flagged(self):
        for sig, vals in (("removeSigner(uint8)", [1]), ("setThreshold(uint8)", [1]), ("cancelHatch()", []),
                          ("scheduleClassicalChange(address)", [BOB]), ("hatchExecute((address,uint256,bytes,uint256)[])", [[]])):
            name = sig[:sig.index("(")]
            with self.subTest(sig=sig):
                lines = one(*chain(4, (cd(sig, vals), G)))
                self.assertTrue(any(ln.level == "danger" and name.upper() in ln.text for ln in lines if ln.depth == 4))
                bad = cd("schedule(address,uint256,bytes,bytes32,bytes32,uint256)", [G, 0, cd(sig, vals), bytes(32), bytes(32), 1])
                lines = one(TL, bad + b"\x00")
                self.assertTrue(any(ln.level == "danger" and name.upper() in ln.text for ln in lines))

    def test_D6_no_terminal_is_false(self):
        self.assertFalse(confirm(b"\x1a" * 32, tty="/nonexistent/tty-of-nobody"))

    def test_D6_long_line_false_and_rest_discarded(self):
        fp = bytes.fromhex("1a2b3c4d") + bytes(28)
        self.assertFalse(tty_says(fp, "sign 1a2b3c4d" + "x" * 5000 + "\nsign 1a2b3c4d\n"))
        self.assertFalse(tty_says(fp, "x" * 70 + "\nsign 1a2b3c4d\n"))

    def test_D6_pretyped_input_discarded(self):
        fp = bytes.fromhex("1a2b3c4d") + bytes(28)
        self.assertFalse(pty_confirm(fp, before="sign 1a2b3c4d\n", after="yes\n"))
        self.assertTrue(pty_confirm(fp, before="yes\n", after="sign 1a2b3c4d\n"))


    def test_R2_long_number_never_starts_mid_line(self):
        cases = [(Line(4, "danger", "VALUE: " + str(10 ** 24) + " WEI, NOT ZERO"), str(10 ** 24), 29)]
        n78 = str(2 ** 256 - 1)
        for width in (80, 100):
            for depth in (0, 3, 9):
                cases.append((Line(depth, "info", "  amount = " + n78), n78, width))
                cases.append((Line(depth, "warn", "LETS 0x" + "0" * 37 + "b0b SPEND " + n78 + " now"), n78, width))
        for ln, num, width in cases:
            with self.subTest(depth=ln.depth, width=width, text=ln.text[:20]):
                out = render([ln], width)
                self.assertEqual(unwrap(out), [ln.text])
                rows = out.split("\n")
                plen = FIRST.match(rows[0]).end()
                body = [r[plen:] for r in rows]
                if any(num in b for b in body):
                    continue
                pos = "".join(body).find(num)
                start, offset = 0, pos
                while offset >= len(body[start]):
                    offset -= len(body[start])
                    start += 1
                self.assertEqual(offset, 0, "the number starts in the middle of a line")
                got, i = "", start
                while len(got) < len(num):
                    got += body[i]
                    if len(got) < len(num):
                        self.assertEqual(len(rows[i]), width, "a piece before the last does not fill its line")
                    i += 1
                self.assertTrue(got.startswith(num))

    def test_R2_gate_selector_flagged_in_decoded_bytes(self):
        bad = cd("addSigner(uint8,bytes,bytes)", [5, lms_key(9), POP])
        data = cd("scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
                  [[TOK], [0, 0], [b"\x01\x02\x03\x04", bad], bytes(32), bytes(32), 1])
        lines = one(TL, data)
        self.assertTrue(any(ln.level == "danger" and "ADDSIGNER" in ln.text for ln in lines), text(lines))
        sigs = cd("executePqOnly(uint8,uint64,uint64,(uint8,bytes)[])", [2, 9, 1800000000, [(1, bad)]])
        self.assertFalse(any("ADDSIGNER" in ln.text for ln in one(G, sigs)))

def pty_confirm(fp, before, after):
    """Type `before` into a pseudo-terminal, then `after` once the prompt appears; returns confirm's result."""
    master, slave = os.openpty()
    try:
        os.write(master, before.encode())
        seen = []

        def typist():
            buf = b""
            while b"Type sign" not in buf:
                buf += os.read(master, 1024)
            os.write(master, after.encode())
            seen.append(buf)
        t = threading.Thread(target=typist, daemon=True)
        t.start()
        result = confirm(fp, tty=os.ttyname(slave))
        t.join()
        return result
    finally:
        os.close(master)
        os.close(slave)

if __name__ == "__main__":
    unittest.main()
