# SPDX-License-Identifier: Apache-2.0
"""Tests of keydir (GV-08a): the key directory, its write-ahead leaf state and crash recovery (design §5.6,
§5.10.6, §6.6 R-ST-1 to R-ST-10, §5.10.8 KeyDir; AT-24, AT-25, AT-36).

Offline. Every secret here comes from os.urandom inside a fresh temporary directory and is a TEST VALUE;
addresses and keys are made up. The hardware backend is tested against the fake adapter at the end of this
file (`python3 test_keydir.py fake-adapter`), which speaks the §5.10.8 protocol; no real module is touched.
"""
import contextlib
import hashlib
import hmac
import errno
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402  (puts signer/ on sys.path)
import leg2  # noqa: E402

FAR = 4102444800          # 2100-01-01: a deadline that has not passed
GATE = 0x5A17E0000000000000000000000000000000C0DE   # made-up addresses (TEST VALUES)
GATE2 = 0x5A17E0000000000000000000000000000000BEEF
CLASSICAL = 0x5AFE000000000000000000000000000000000001
TARGET = 0x7A26E70000000000000000000000000000000002
EVIDENCE = {"q": 3, "txHash": "0x" + "11" * 32, "blockNumber": 100, "blockHash": "0x" + "22" * 32,
            "sigSha256": "0x" + "33" * 32, "messageFingerprint": "0x" + "44" * 32}


def action(nonce=7, tag=0, n_calls=1, deadline=FAR):
    calls = [gm.Call(TARGET, 0, b"\x12\x34\x56\x78" + bytes([tag]), 100000)][:n_calls]
    return gm.action_message(1, GATE, CLASSICAL, nonce, deadline, calls)


def pq_only(op, nonce=7):
    return gm.pq_only_message(1, GATE, op, nonce, FAR)


def binding(gate):
    return {"version": "pq-gate/binding/1", "mode": "init", "chainId": "1", "factory": "0x" + "ab" * 20,
            "factoryDeployerSalt": "0x" + gm.FACTORY_DEPLOYER_SALT.hex(), "logic": "0x" + "cd" * 20,
            "gate": "0x%040x" % gate, "slot": 0, "initHash": "0x" + "ef" * 32}


def made_up_key(lms_type, ident, root=b"\x99" * 32):
    return leg2.u32(lms_type) + leg2.u32(3) + ident + root


def book_entry(slot, lms_key, name="signer"):
    return {"name": name, "slot": slot, "lmsKey": "0x" + lms_key.hex(),
            "keyFingerprint": "0x" + gm.key_fingerprint(lms_key).hex(), "how": "ceremony",
            "checkedWith": "call with the holder", "added": "2026-12-07T10:00:00Z"}


CHILD_SIGN = r"""
import sys
sys.path.insert(0, sys.argv[1])
import keydir
keydir.TEST_CRASH = sys.argv[5] if len(sys.argv) > 5 else None
with keydir.KeyDir(sys.argv[2]) as k:
    k.recover()
    q, sig = k.sign(bytes.fromhex(sys.argv[3]), "action", None, 7, 4102444800, 1, False, False)
    keydir.write_out(sys.argv[4], sig)
print("released", q)
"""

CHILD_SECOND = r"""
import sys
sys.path.insert(0, sys.argv[1])
import gatemsg, keydir
try:
    with keydir.KeyDir(sys.argv[2]) as k:
        k.recover()
        k.sign(b"second process", "pop", None, None, None, None, False, False)
    print("signed")
except gatemsg.GateError as e:
    print("code", e.code)
"""


def torn_head(line):
    """W4's line for `line` (state.last) cut just inside its time string."""
    return json.dumps({k: line[k] for k in ("q", "fingerprint", "kind", "nonce", "deadline")} | {"time": ""},
                      separators=(",", ":"))[:-2]


class Base(unittest.TestCase):
    def setUp(self):
        global keydir
        import keydir  # noqa: F401  (failing first: ModuleNotFoundError until keydir.py exists)
        self.tmp = tempfile.mkdtemp(prefix="gv08a-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.d = os.path.join(self.tmp, "key")

    def mk(self, lms_type=6, **kw):
        with keydir.KeyDir(self.d) as k:
            return k.create(lms_type, **kw)

    @contextlib.contextmanager
    def kd(self):
        with keydir.KeyDir(self.d) as k:
            k.recover()
            yield k

    def sign(self, k, message, kind="action", op=None, nonce=7, deadline=FAR, n_calls=1, key_only=False,
             hatch_pending=False):
        if kind != "action":
            n_calls = None
        if kind == "pop":
            nonce = deadline = None
        return k.sign(message, kind, op, nonce, deadline, n_calls, key_only, hatch_pending)

    def p(self, name):
        return os.path.join(self.d, name)

    def raw_state(self):
        with open(self.p("state.json")) as f:
            return json.load(f)

    def put_state(self, **changes):
        st = dict(self.raw_state(), **changes)
        with self.w("state.json") as f:
            json.dump(st, f)

    def journal(self):
        with open(self.p("signatures.jsonl")) as f:
            return [json.loads(x) for x in f.read().splitlines()]

    def w(self, name):
        return os.fdopen(os.open(self.p(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w")

    def put_journal(self, lines, tail=""):
        with self.w("signatures.jsonl") as f:
            f.write("".join(json.dumps(x) + "\n" for x in lines) + tail)

    def snapshot(self):
        out = {}
        for n in sorted(os.listdir(self.d)):
            with open(self.p(n), "rb") as f:
                out[n] = f.read()
        return out

    def oracle(self, q, message, lms_type=6):
        """The §5.6 derivation, computed here independently of keydir."""
        with open(self.p("secret"), "rb") as f:
            secret = f.read()
        seed = hashlib.sha256(gm.pad32("pq-gate-signer/v1/lms-seed") + secret).digest()
        ident = hashlib.sha256(gm.pad32("pq-gate-signer/v1/lms-id") + secret).digest()[:16]
        T = leg2.lms_tree(seed, ident, lms_type, 3)
        C = hmac.new(seed, gm.pad32("pq-gate-signer/v1/lms-C") + ident + leg2.u32(q) + message,
                     hashlib.sha256).digest()
        return leg2.lms_sign(seed, ident, q, lms_type, 3, C, message, T), leg2.lms_public_key(lms_type, 3, ident, T[1])

    def assert_stopped(self, fn, code=3):
        with self.assertRaises(gm.GateError) as e:
            fn()
        self.assertEqual(e.exception.code, code, e.exception.message)
        return e.exception

    def assert_no_double_leaf(self):
        seen = {}
        for line in self.journal():
            if "q" in line:
                self.assertEqual(seen.setdefault(line["q"], line["fingerprint"]), line["fingerprint"])


class TestCreate(Base):
    def test_create_exclusive_and_modes(self):
        key = self.mk()
        self.assertEqual(stat.S_IMODE(os.stat(self.d).st_mode), 0o700)
        for n in os.listdir(self.d):
            self.assertEqual(stat.S_IMODE(os.stat(self.p(n)).st_mode), 0o600, n)
        self.assertEqual(sorted(os.listdir(self.d)), ["key.json", "secret", "signatures.jsonl", "state.json", "tree.cache"])
        _, pub = self.oracle(0, b"")
        self.assertEqual(key["publicKey"], "0x" + pub.hex())
        self.assertEqual(key["lmsId"], "0x" + pub[8:24].hex())
        self.assertEqual(self.raw_state(), {"version": "pq-gate/state/1", "next": 0, "last": None, "pending": None,
                                            "retired": False, "stopped": False})
        before = self.snapshot()
        self.assertEqual(self.assert_stopped(lambda: self.mk(), 1).code, 1)
        self.assertEqual(self.snapshot(), before)


    def test_create_refuses_bad_arguments(self):
        for kw in ({"lms_type": 5}, {"lms_type": 6, "backend": "cloud"}, {"lms_type": 6, "backend": "hsm"}):
            self.assert_stopped(lambda: self.mk(**kw), 1)
            self.assertEqual(os.listdir(self.d), [])


class TestCrashPoints(Base):
    def test_AT24_kill_at_each_point(self):
        msg_a, msg_b = action(7, 1), action(8, 2)
        for point in ("W2", "W3", "W4-torn", "W4", "W5", "W6", "W7-tmp"):
            with self.subTest(point=point):
                shutil.rmtree(self.d, ignore_errors=True)
                self.mk()
                with self.kd() as k:
                    self.sign(k, action(6, 0), nonce=6)          # q 0 used, so the journal is not empty
                out = os.path.join(self.tmp, "sig.out")
                for f in (out, out + ".tmp"):
                    if os.path.exists(f):
                        os.remove(f)
                p = subprocess.run([sys.executable, "-c", CHILD_SIGN, HERE, self.d, msg_a.hex(), out, point],
                                   capture_output=True, text=True)
                self.assertEqual(p.returncode, -signal.SIGKILL, p.stderr)
                self.assertFalse(os.path.exists(out))
                with self.kd() as k:
                    self.assertFalse(k.state()["stopped"])
                    q, sig = self.sign(k, msg_a)
                    self.assertEqual(q, 1)
                    self.assertEqual(sig, self.oracle(1, msg_a)[0])
                    if point == "W7-tmp":
                        with open(out + ".tmp", "rb") as f:
                            self.assertEqual(f.read(), sig)
                    q2, _ = self.sign(k, msg_b, nonce=8)
                    self.assertEqual(q2, 2)
                    self.assertFalse(k.state()["stopped"])
                self.assertFalse(os.path.exists(self.p("state.json.tmp")))
                self.assertEqual([x["q"] for x in self.journal()], [0, 1, 2])
                self.assert_no_double_leaf()

    def test_write_out_is_atomic(self):
        out = os.path.join(self.tmp, "sig.json")
        keydir.write_out(out, b"whole")
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"whole")
        self.assertFalse(os.path.exists(out + ".tmp"))

    def test_crash_variable_in_the_environment_has_no_effect(self):
        msg = action(7, 0)
        for point in ("W2", "W3", "W4-torn", "W4", "W5", "W6", "W7-tmp"):
            with self.subTest(point=point):
                shutil.rmtree(self.d, ignore_errors=True)
                self.mk()
                out = os.path.join(self.tmp, "sig-env.out")
                if os.path.exists(out):
                    os.remove(out)
                p = subprocess.run([sys.executable, "-c", CHILD_SIGN, HERE, self.d, msg.hex(), out],
                                   env=dict(os.environ, PQGATE_TEST_CRASH=point), capture_output=True, text=True)
                self.assertEqual((p.returncode, p.stdout.strip()), (0, "released 0"), p.stderr)
                self.assertTrue(os.path.exists(out))

    def test_write_out_never_replaces(self):
        out = os.path.join(self.tmp, "sig.json")
        with open(out, "wb") as f:
            f.write(b"planted")
        with self.assertRaises(FileExistsError):
            keydir.write_out(out, b"whole")
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"planted")
        self.assertFalse(os.path.exists(out + ".tmp"))

    def test_write_out_without_hard_links(self):
        out = os.path.join(self.tmp, "sig.json")
        no_link = mock.Mock(side_effect=OSError(errno.EPERM, "Operation not permitted"))
        with mock.patch("os.link", no_link):
            keydir.write_out(out, b"whole")
            with self.assertRaises(FileExistsError):
                keydir.write_out(out, b"other")
        self.assertEqual(no_link.call_count, 2)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"whole")
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.exists(out + ".tmp"))


class TestAT25(Base):
    def test_AT25_two_processes(self):
        self.mk()
        with self.kd():
            before = self.snapshot()
            p = subprocess.run([sys.executable, "-c", CHILD_SECOND, HERE, self.d], capture_output=True, text=True)
            self.assertEqual(p.stdout.strip(), "code 1", p.stderr)
            self.assertEqual(self.snapshot(), before)
            with self.assertRaises(gm.GateError) as e:     # a second KeyDir in this process too
                with keydir.KeyDir(self.d):
                    pass
            self.assertEqual(e.exception.code, 1)
        with self.kd() as k:                                  # released at the end of the with-block
            self.assertEqual(self.sign(k, b"after", "pop")[0], 0)

    def test_AT25_chain_ahead_stops_never_retires(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action())
            k.check_chain([1, 1])
            k.check_chain([0, 0])
            n = k.state()["next"]
            self.assert_stopped(lambda: k.check_chain([n + 1, n]))
            self.assertTrue(self.raw_state()["stopped"])
            self.assertFalse(self.raw_state()["retired"])
            self.assert_stopped(lambda: self.sign(k, action(8, 1), nonce=8))
            self.assert_stopped(lambda: k.restart([n + 1, n]))
            self.assertTrue(self.raw_state()["stopped"])
        good = self.journal()
        self.put_journal(good + [dict(good[0], q=5)])        # journal no longer passes recovery
        with keydir.KeyDir(self.d) as k:
            self.assert_stopped(lambda: k.restart([1, 1]))
        self.assertTrue(self.raw_state()["stopped"])
        self.put_journal(good)
        with keydir.KeyDir(self.d) as k:
            k.restart([1, 1])
            self.assertFalse(k.state()["stopped"])
            self.assertEqual(self.sign(k, action(8, 1), nonce=8)[0], 1)
        self.assertFalse(self.raw_state()["stopped"])

    def test_AT25_endpoints_disagree_stops(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action())
            self.assert_stopped(lambda: k.check_chain([1, 0]))
            self.assertTrue(self.raw_state()["stopped"])
            self.assert_stopped(lambda: k.check_chain([1]), 1)
            self.assert_stopped(lambda: k.check_chain([1, True]), 1)

    def test_AT25_journal_ahead_of_state(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action())
        line = self.journal()[0]
        self.put_journal([line, dict(line, q=1, fingerprint="0x" + "55" * 32)])
        with keydir.KeyDir(self.d) as k:
            self.assert_stopped(k.recover)
        self.assertTrue(self.raw_state()["stopped"])
        self.assertFalse(self.raw_state()["retired"])

    def test_AT25_same_q_other_fingerprint(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action())
        self.put_journal([dict(self.journal()[0], fingerprint="0x" + "55" * 32)])
        with keydir.KeyDir(self.d) as k:
            self.assert_stopped(k.recover)
        self.assertTrue(self.raw_state()["stopped"])

    def test_AT25_no_endpoints_json(self):
        self.mk()
        with self.kd() as k:
            self.assert_stopped(k.endpoints, 2)
            bad = ({"version": "pq-gate/endpoints/1", "endpoints": ["https://a.example/x", "https://A.example/y"]},
                   {"version": "pq-gate/endpoints/1", "endpoints": ["https://a.example"]},
                   {"version": "pq-gate/endpoints/1", "endpoints": ["ftp://a.example", "https://b.example"]},
                   {"version": "pq-gate/endpoints/1", "endpoints": ["https://a.example", "https://b.example"], "x": 1})
            for o in bad:
                with self.w("endpoints.json") as f:
                    json.dump(o, f)
                self.assert_stopped(k.endpoints, 2)
            with self.w("endpoints.json") as f:
                json.dump({"version": "pq-gate/endpoints/1", "endpoints": ["https://a.example/k", "http://b.example:8545"]}, f)
            self.assertEqual(k.endpoints(), ("https://a.example/k", "http://b.example:8545"))


class TestRecoverTable(Base):
    def two_signed(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(6, 0), nonce=6)
            self.sign(k, action(7, 1))
        return self.journal()

    def test_recover_table(self):
        with self.subTest("before W3: delete the temporary file, carry on"):
            lines = self.two_signed()
            st = self.raw_state()
            with self.w("state.json.tmp") as f:
                json.dump(dict(st, next=9), f)
            with self.kd() as k:
                self.assertEqual(k.state()["next"], 2)
            self.assertFalse(os.path.exists(self.p("state.json.tmp")))
            self.assertEqual(self.journal(), lines)
        for name, tail in (("between W3 and W4: repair the missing line", ""),
                           ("during W4: delete the torn line, then repair", 40)):
            with self.subTest(name):
                shutil.rmtree(self.d)
                lines = self.two_signed()
                self.put_journal(lines[:1], json.dumps(lines[1], separators=(",", ":"))[:tail] if tail else "")
                with self.kd() as k:
                    self.assertFalse(k.state()["stopped"])
                got = self.journal()
                self.assertEqual([{k: x[k] for k in self.raw_state()["last"]} for x in got[1:]], [self.raw_state()["last"]])
                self.assertEqual(got[0], lines[0])
                self.assertEqual(len(got), 2)
        with self.subTest("during W4, torn inside the time: repair"):
            shutil.rmtree(self.d)
            lines = self.two_signed()
            self.put_journal(lines[:1], torn_head(lines[1]) + "2026-12-07T10:0")
            with self.kd() as k:
                self.assertFalse(k.state()["stopped"])
            self.assertEqual(len(self.journal()), 2)
        with self.subTest("between W3 and W4 with an empty journal: repair"):
            shutil.rmtree(self.d)
            self.two_signed()
            self.put_state(next=1, last={k: self.journal()[0][k] for k in self.raw_state()["last"]})
            self.put_journal([])
            with self.kd() as k:
                self.assertFalse(k.state()["stopped"])
            self.assertEqual(len(self.journal()), 1)
        with self.subTest("after W4: carry on"):
            shutil.rmtree(self.d)
            lines = self.two_signed()
            with self.kd() as k:
                self.assertFalse(k.state()["stopped"])
            self.assertEqual(self.journal(), lines)
        stops = {
            "journal line above state.last.q": lambda ls: self.put_journal(ls + [dict(ls[1], q=2)]),
            "state.last's q with another fingerprint": lambda ls: self.put_journal([ls[0], dict(ls[1], fingerprint="0x" + "66" * 32)]),
            "state.last's q with another nonce": lambda ls: self.put_journal([ls[0], dict(ls[1], nonce="9")]),
            "state.next not above the journal's highest q": lambda ls: self.put_state(next=1),
            "state.last null, journal not empty": lambda ls: self.put_state(last=None),
            "journal line between state.last.q and next": lambda ls: (self.put_state(next=5), self.put_journal([ls[0], dict(ls[1], q=3)])),
            "journal file missing": lambda ls: os.remove(self.p("signatures.jsonl")),
            "journal empty, state.last.q > 0": lambda ls: self.put_journal([]),
            "gap below state.last.q": lambda ls: self.put_journal([ls[1]]),
            "last line complete but without its newline": lambda ls: self.put_journal([ls[0]], json.dumps(ls[1])),
            "torn tail that is not the rebuilt line's prefix": lambda ls: self.put_journal([ls[0]], '{"q":1,"fingerprint":"0x77'),
            "torn tail with a broken time": lambda ls: self.put_journal([ls[0]], torn_head(ls[1]) + "xyz"),
            "torn tail with an overlong time": lambda ls: self.put_journal([ls[0]], torn_head(ls[1]) + "2" * 25),
            "torn tail while state.last is null": lambda ls: (self.put_state(last=None, next=2),
                                                               self.put_journal([], torn_head(ls[0])[:20])),
            "lines missing below state.last.q": lambda ls: self.put_state(next=4, last=dict(self.raw_state()["last"], q=3)),
            "journal q not increasing": lambda ls: self.put_journal([ls[0], ls[0], ls[1]]),
            "damaged journal line": lambda ls: self.put_journal([ls[0]], "not json\n" + json.dumps(ls[1]) + "\n"),
            "journal line with an extra field": lambda ls: self.put_journal([ls[0], dict(ls[1], extra=1)]),
        }
        for name, tamper in stops.items():
            with self.subTest("anything else: stop", case=name):
                shutil.rmtree(self.d)
                tamper(self.two_signed())
                with keydir.KeyDir(self.d) as k:
                    self.assert_stopped(k.recover)
                    self.assert_stopped(lambda: self.sign(k, action(9, 9), nonce=9))
                self.assertTrue(self.raw_state()["stopped"])
                self.assertFalse(self.raw_state()["retired"])

    def test_missing_or_damaged_state_stops(self):
        for name, damage in (("missing", lambda: os.remove(self.p("state.json"))),
                             ("not json", lambda: os.truncate(self.p("state.json"), 5)),
                             ("bad field", lambda: self.put_state(next=-1)),
                             ("extra field", lambda: self.put_state(extra=True))):
            with self.subTest(name):
                shutil.rmtree(self.d, ignore_errors=True)
                self.two_signed()
                damage()
                before = self.snapshot()
                with keydir.KeyDir(self.d) as k:
                    self.assert_stopped(k.recover)
                    self.assert_stopped(lambda: self.sign(k, action(9, 9), nonce=9))
                self.assertEqual(self.snapshot(), before)

    def test_methods_need_recover_first(self):
        self.mk()
        with keydir.KeyDir(self.d) as k:
            self.assert_stopped(lambda: self.sign(k, action()))
            self.assert_stopped(k.state)
            self.assert_stopped(lambda: k.check_chain([0, 0]))
        self.assertEqual(self.journal(), [])


class TestSignArguments(Base):
    def test_sign_refuses_mismatched_arguments(self):
        self.mk()
        with self.kd() as k:
            before = self.snapshot()
            for args in (("action", 1, 7, FAR, 1), ("action", None, 7, FAR, None), ("action", None, -1, FAR, 1),
                         ("action", None, 7, 1 << 64, 1), ("pq-only", 3, 7, FAR, None), ("pq-only", 1, 7, FAR, 0),
                         ("pop", None, 7, None, None), ("bogus", None, None, None, None)):
                with self.subTest(args=args):
                    self.assert_stopped(lambda: k.sign(action(), *args, False, False), 1)
            self.assert_stopped(lambda: k.sign("text", "pop", None, None, None, None, False, False), 1)
            self.assertEqual(self.snapshot(), before)


class TestReviewRound1(Base):
    def old_state_after_two(self):
        """Sign at leaf 0 and keep that state.json; sign another message at leaf 1; put the old state back."""
        self.mk()
        with self.kd() as k:
            self.sign(k, action(1, 1), nonce=1)
        with open(self.p("state.json"), "rb") as f:
            old = f.read()
        with self.kd() as k:
            self.assertEqual(self.sign(k, action(2, 2), nonce=2)[0], 1)
        with open(self.p("state.json"), "wb") as f:
            f.write(old)

    def test_old_state_and_missing_journal_stops(self):
        self.old_state_after_two()
        os.remove(self.p("signatures.jsonl"))
        with keydir.KeyDir(self.d) as k:
            self.assert_stopped(k.recover)
            self.assert_stopped(lambda: self.sign(k, action(3, 3), nonce=3))
        self.assertFalse(os.path.exists(self.p("signatures.jsonl")))

    def test_old_state_and_torn_tail_stops_and_keeps_the_line(self):
        self.old_state_after_two()
        with open(self.p("signatures.jsonl"), "rb") as f:
            j = f.read()
        with open(self.p("signatures.jsonl"), "wb") as f:
            f.write(j[:-1])                                   # only the final newline lost
        with keydir.KeyDir(self.d) as k:
            self.assert_stopped(k.recover)
            self.assert_stopped(lambda: self.sign(k, action(3, 3), nonce=3))
        with open(self.p("signatures.jsonl"), "rb") as f:
            self.assertEqual(f.read(), j[:-1])                # the evidence of leaf 1 is still there

    def refused_open(self):
        before = {n: os.lstat(os.path.join(self.d, n)).st_mode for n in os.listdir(self.d)}
        with self.assertRaises(gm.GateError) as e:
            with self.kd() as k:
                self.sign(k, action())
        self.assertEqual(e.exception.code, 3)
        self.assertEqual({n: os.lstat(os.path.join(self.d, n)).st_mode for n in os.listdir(self.d)}, before)
        self.assert_no_hex(e.exception.message)
        return e.exception.message

    def assert_no_hex(self, message):
        """No hex value in an error. The temporary folder's random name can hold "0x" (about 1 name in 200),
        so that path is taken out first; "0x" anywhere else in the message still fails."""
        self.assertNotIn("0x", message.replace(self.tmp, ""))

    def test_hex_check_ignores_only_the_temporary_path(self):
        real = tempfile.mkdtemp
        with mock.patch.object(tempfile, "mkdtemp", lambda prefix="": real(prefix=prefix + "0x")):
            self.setUp()                                      # a new temporary folder whose name holds "0x"
        self.assertIn("0x", self.tmp)
        self.mk()
        os.chmod(self.p("secret"), 0o640)
        self.assertIn(self.d, self.refused_open())            # the refusal names the folder; the check passes
        with self.assertRaises(AssertionError):
            self.assert_no_hex(self.d + ": leaked 0x" + "ab" * 4)

    def test_world_writable_key_folder_refused(self):
        self.mk()
        os.chmod(self.d, 0o777)
        self.assertIn(self.d, self.refused_open())
        self.assertEqual(self.journal(), [])

    def test_group_readable_existing_folder_refused(self):
        os.mkdir(self.d, 0o700)
        os.chmod(self.d, 0o750)
        with self.assertRaises(gm.GateError) as e:
            self.mk()
        self.assertEqual(e.exception.code, 3)
        self.assertEqual(os.listdir(self.d), [])

    def test_symlinked_key_folder_refused(self):
        self.mk()
        os.rename(self.d, self.d + "-real")
        os.symlink(self.d + "-real", self.d)
        self.refused_open()
        self.assertEqual(self.journal(), [])

    def test_secret_mode_widened_refused(self):
        self.mk()
        os.chmod(self.p("secret"), 0o640)
        self.assertIn("secret", self.refused_open())
        self.assertEqual(self.journal(), [])

    def test_symlink_with_trailing_slash_refused(self):
        self.mk()
        os.rename(self.d, self.d + "-real")
        os.symlink(self.d + "-real", self.d)
        for given in (self.d + "/", self.d + "//", self.d + "/."):
            with self.subTest(given=given):
                with self.assertRaises(gm.GateError) as e:
                    with keydir.KeyDir(given) as k:
                        k.recover()
                        self.sign(k, action())
                self.assertEqual(e.exception.code, 3)
        self.assertEqual(self.journal(), [])

    def test_folder_swapped_after_open_is_not_followed(self):
        self.mk()
        held = self.d + "-held"
        with self.kd() as k:
            os.rename(self.d, held)                            # the folder moves away under the open KeyDir
            os.mkdir(self.d, 0o700)                            # and someone puts another folder at its name
            k.write_binding(binding(GATE))
            self.assertEqual(self.sign(k, action())[0], 0)
        self.assertEqual(os.listdir(self.d), [])               # nothing read or written through the name
        with open(os.path.join(held, "signatures.jsonl")) as f:
            self.assertEqual(json.loads(f.readline())["q"], 0)
        with open(os.path.join(held, "state.json")) as f:
            self.assertEqual(json.load(f)["next"], 1)
        self.assertTrue(os.path.exists(os.path.join(held, "binding.json")))

    def test_file_swapped_for_a_link_after_open_is_not_read(self):
        self.mk()
        with self.kd() as k:
            os.rename(self.p("key.json"), os.path.join(self.tmp, "key.json"))
            os.symlink(os.path.join(self.tmp, "key.json"), self.p("key.json"))
            self.assert_stopped(k.key, 1)

    def test_oversized_key_file_refused(self):
        self.mk()
        with self.w("addressbook.json") as f:
            f.write('{"version": "pq-gate/addressbook/1", "entries": []}' + " " * gm.MAX_FILE_BYTES)
        with self.kd() as k:
            self.assert_stopped(k.addressbook, 1)

    def test_folder_of_another_user_refused(self):
        self.mk()
        with mock.patch.object(keydir.os, "getuid", return_value=os.getuid() + 1):
            self.refused_open()

    def test_hardware_empty_journal_with_used_leaves_stops(self):
        for q in (1, 2):
            with self.subTest(q=q):
                shutil.rmtree(self.d, ignore_errors=True)
                os.mkdir(self.d, 0o700)
                pub = made_up_key(6, b"\x43" * 16)
                with self.w("key.json") as f:
                    json.dump({"version": "pq-gate/key/1", "backend": "hsm", "lmsType": 6, "otsType": 3,
                               "lmsId": "0x" + pub[8:24].hex(), "publicKey": "0x" + pub.hex(),
                               "adapter": "/nonexistent/adapter"}, f)
                last = {"q": q, "fingerprint": "0x" + "88" * 32, "kind": "pop", "nonce": None, "deadline": None}
                with self.w("state.json") as f:
                    json.dump({"version": "pq-gate/state/1", "next": q + 1, "last": last, "pending": None,
                               "retired": False, "stopped": False}, f)
                self.put_journal([])
                with keydir.KeyDir(self.d) as k:
                    self.assert_stopped(k.recover)

    def test_symlinked_or_odd_file_refused(self):
        self.mk()
        os.rename(self.p("state.json"), os.path.join(self.tmp, "state.json"))
        os.symlink(os.path.join(self.tmp, "state.json"), self.p("state.json"))
        msg = self.refused_open()
        self.assertIn("state.json: l", msg)                   # refused by the mode check, as a link
        os.remove(self.p("state.json"))
        os.rename(os.path.join(self.tmp, "state.json"), self.p("state.json"))
        os.mkdir(self.p("extra"), 0o700)
        self.assertIn("extra", self.refused_open())


class TestRST2(Base):
    def test_R_ST_2_same_request_same_signature(self):
        self.mk()
        with self.kd() as k:
            q1, s1 = self.sign(k, action())
        with self.kd() as k:
            q2, s2 = self.sign(k, action())
            self.assertEqual((q1, s1), (q2, s2))
            self.assertEqual(k.state()["next"], 1)
        self.assertEqual(len(self.journal()), 1)
        self.assertEqual(s1, self.oracle(0, action())[0])

    def test_R_ST_2_different_request_new_leaf(self):
        self.mk()
        with self.kd() as k:
            self.assertEqual(self.sign(k, action())[0], 0)
            self.assertEqual(self.sign(k, action(8, 1), nonce=8)[0], 1)
            self.assertEqual(k.state()["last"]["q"], 1)

    def test_R_ST_2_below_next_refused(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action())
            self.sign(k, action(8, 1), nonce=8)
            before = self.snapshot()
            self.assert_stopped(lambda: self.sign(k, action()), 1)
            self.assertEqual(self.snapshot(), before)


class TestRST8(Base):
    def at(self, nxt):
        self.put_state(next=nxt, last=None)
        self.put_journal([])

    def test_R_ST_8_reserved(self):
        self.mk()
        self.at(991)
        with self.kd() as k:
            self.assertEqual(self.sign(k, action(1, 1), nonce=1)[0], 991)
            before = self.snapshot()
            self.assert_stopped(lambda: self.sign(k, action(2, 2), nonce=2), 1)
            self.assert_stopped(lambda: self.sign(k, b"pop", "pop"), 1)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.sign(k, action(3, 3), nonce=3, key_only=True)[0], 992)
            self.assertEqual(self.sign(k, pq_only(1, 4), "pq-only", op=1, nonce=4)[0], 993)
            # OP 2 with no hatch pending: allowed, as no non-reserved leaf is left (q = next is reserved)
            self.assertEqual(self.sign(k, pq_only(2, 5), "pq-only", op=2, nonce=5)[0], 994)
            self.assertEqual(self.sign(k, pq_only(2, 6), "pq-only", op=2, nonce=6, hatch_pending=True)[0], 995)
        self.assertEqual([x["q"] for x in self.journal()], list(range(991, 996)))
        self.at(1023)
        with self.kd() as k:
            self.assertEqual(self.sign(k, action(7, 7), nonce=7, key_only=True)[0], 1023)
            self.assert_stopped(lambda: self.sign(k, action(8, 8), nonce=8, key_only=True), 1)  # no leaf left

    def test_RF4_reserved_range_h15_h20(self):
        for lms_type, first_reserved in ((7, 32736), (8, 1048544)):
            with self.subTest(lms_type=lms_type):
                shutil.rmtree(self.d, ignore_errors=True)
                os.mkdir(self.d, 0o700)
                pub = made_up_key(lms_type, b"\x42" * 16)
                key = {"version": "pq-gate/key/1", "backend": "soft", "lmsType": lms_type, "otsType": 3,
                       "lmsId": "0x" + pub[8:24].hex(), "publicKey": "0x" + pub.hex()}
                with self.w("key.json") as f:
                    json.dump(key, f)
                with self.w("state.json") as f:
                    json.dump({"version": "pq-gate/state/1", "next": first_reserved, "last": None, "pending": None,
                               "retired": False, "stopped": False}, f)
                self.put_journal([])
                reached = RuntimeError("past the reserved-range check")
                with mock.patch.object(keydir.KeyDir, "_tree", side_effect=reached) as tree:
                    with self.kd() as k:
                        before = self.snapshot()
                        self.assert_stopped(lambda: self.sign(k, action()), 1)
                        self.assertEqual(self.snapshot(), before)
                        tree.assert_not_called()
                    self.put_state(next=first_reserved - 1)
                    with self.kd() as k:
                        with self.assertRaises(RuntimeError):
                            self.sign(k, action())


class TestRST10(Base):
    def test_R_ST_10_second_message_at_signed_nonce(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(7, 1))
            before = self.snapshot()
            self.assert_stopped(lambda: self.sign(k, action(7, 2)), 1)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.sign(k, pq_only(2, 7), "pq-only", op=2)[0], 1)
            # per counter (F3-1(d)): the OP 2 holds pqNonce 7, so OP 1 there is refused; the action at nonce 7 does not
            before = self.snapshot()
            self.assert_stopped(lambda: self.sign(k, pq_only(1, 7), "pq-only", op=1), 1)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.sign(k, action(7, 3, n_calls=0), n_calls=0)[0], 2)
            # an earlier signature whose deadline has passed no longer blocks its nonce
            self.sign(k, action(8, 4, deadline=1), nonce=8, deadline=1)
            self.assertEqual(self.sign(k, action(8, 5), nonce=8)[0], 4)
            self.assertEqual(self.sign(k, b"pop at any nonce", "pop")[0], 5)

    def test_R_ST_10_deadline_boundary(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(7, 1, deadline=1000), deadline=1000)
            with mock.patch.object(keydir.time, "time", return_value=1000):     # deadline itself: not passed
                self.assert_stopped(lambda: self.sign(k, action(7, 2, deadline=1000), deadline=1000), 1)
            with mock.patch.object(keydir.time, "time", return_value=1001):
                self.assertEqual(self.sign(k, action(7, 2, deadline=1000), deadline=1000)[0], 1)


class TestBindingAndBooks(Base):
    def test_AT36_rebind_pop_at_next_leaf(self):
        key = self.mk()
        pub = bytes.fromhex(key["publicKey"][2:])
        with self.kd() as k:
            self.assertIsNone(k.binding())
            k.write_binding(binding(GATE))
            q, _ = self.sign(k, gm.pop_message(1, GATE, 0, pub), "pop")
            k.write_binding(binding(GATE2))
            self.assertEqual(k.binding()["gate"], "0x%040x" % GATE2)
            q2, _ = self.sign(k, gm.pop_message(1, GATE2, 0, pub), "pop")
            self.assertEqual(q2, q + 1)
            self.assert_stopped(lambda: k.write_binding(dict(binding(GATE), slot=16)), 1)
            self.sign(k, action())
            self.assert_stopped(lambda: k.write_binding(binding(GATE)), 1)
            self.assertEqual(k.binding()["gate"], "0x%040x" % GATE2)
        self.assertFalse(os.path.exists(self.p("binding.json.tmp")))

    def test_keybook_replacement_replaces_slot_entry(self):
        self.mk()
        a, b = made_up_key(6, b"\x01" * 16), made_up_key(6, b"\x02" * 16)
        with self.kd() as k:
            self.assertIsNone(k.keybook_find(a))
            k.keybook_add(book_entry(1, a, "first"))
            self.assertEqual(k.keybook_find(a)["name"], "first")
            k.keybook_add(book_entry(1, b, "replacement"))
            self.assertIsNone(k.keybook_find(a))
            self.assertEqual(k.keybook_find(b)["name"], "replacement")
            self.assertIsNone(k.keybook_find(made_up_key(6, b"\x02" * 16, b"\x98" * 32)))   # same id, other root
            self.assert_stopped(lambda: k.keybook_add(book_entry(2, made_up_key(6, b"\x02" * 16, b"\x98" * 32))), 1)
            self.assert_stopped(lambda: k.keybook_add(dict(book_entry(3, a), keyFingerprint="0x" + "00" * 32)), 1)
        self.assertEqual(len(gm.load(self.p("keybook.json"), "keybook")["entries"]), 1)

    def test_addressbook(self):
        self.mk()
        with self.kd() as k:
            self.assertEqual(k.addressbook(), {"version": "pq-gate/addressbook/1", "entries": []})
            book = {"version": "pq-gate/addressbook/1", "entries": [{"address": "0x" + "ab" * 20, "label": "Treasury"}]}
            with self.w("addressbook.json") as f:
                json.dump(book, f)
            self.assertEqual(k.addressbook(), book)


class TestFailuresAndRetire(Base):
    def test_failed_write_stops(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(6, 0), nonce=6)
            before = self.snapshot()
            with mock.patch.object(keydir.KeyDir, "_write", side_effect=OSError("disk full")), \
                    mock.patch.object(keydir.leg2, "lms_sign", wraps=leg2.lms_sign) as signer:
                self.assert_stopped(lambda: self.sign(k, action()))
                signer.assert_not_called()
            self.assertTrue(k.state()["stopped"])
            self.assertEqual(self.snapshot(), before)
            self.assert_stopped(lambda: self.sign(k, action()))

    def test_failed_journal_write_stops(self):
        self.mk()
        real = keydir.KeyDir._write

        def journal_fails(self, name, data, how=os.O_TRUNC):
            if name == "signatures.jsonl":
                raise OSError("disk full")
            return real(self, name, data, how)
        with self.kd() as k:
            with mock.patch.object(keydir.KeyDir, "_write", side_effect=journal_fails, autospec=True), \
                    mock.patch.object(keydir.leg2, "lms_sign", wraps=leg2.lms_sign) as signer:
                self.assert_stopped(lambda: self.sign(k, action()))
                signer.assert_not_called()
        self.assertTrue(self.raw_state()["stopped"])

    def test_own_signature_not_verifying_stops_leaf_stays_used(self):
        self.mk()
        real = leg2.lms_sign
        bad = lambda *a: (lambda s: s[:100] + bytes([s[100] ^ 1]) + s[101:])(real(*a))  # noqa: E731
        with self.kd() as k:
            with mock.patch.object(keydir.leg2, "lms_sign", side_effect=bad):
                self.assert_stopped(lambda: self.sign(k, action()))
        self.assertEqual(self.raw_state()["next"], 1)
        self.assertTrue(self.raw_state()["stopped"])

    def test_damaged_tree_cache_refused_before_any_write(self):
        self.mk()
        with open(self.p("tree.cache"), "r+b") as f:
            f.seek(32 * 700)
            f.write(b"\x00" * 32)
        with self.kd() as k:
            before = self.snapshot()
            self.assert_stopped(lambda: self.sign(k, action()), 1)
            self.assertEqual(self.snapshot(), before)
        with open(self.p("tree.cache"), "r+b") as f:
            f.seek(32)
            f.write(b"\x00" * 32)                        # the root itself
        with self.kd() as k:
            self.assert_stopped(lambda: self.sign(k, action()), 1)

    def test_retire_with_evidence_line(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action())
            before = self.snapshot()
            self.assert_stopped(lambda: k.retire(dict(EVIDENCE, txHash="0x12")), 1)
            self.assertEqual(self.snapshot(), before)
            k.retire(EVIDENCE)
            self.assertTrue(k.state()["retired"])
            self.assert_stopped(lambda: self.sign(k, action(8, 8), nonce=8), 1)
        last = self.journal()[-1]
        self.assertEqual(set(last), {"retire", "time"})
        self.assertEqual(last["retire"], EVIDENCE)
        self.assertTrue(self.raw_state()["retired"])
        with self.kd() as k:                                # recovery accepts the retire line
            self.assertFalse(k.state()["stopped"])
            self.assert_stopped(lambda: self.sign(k, action()), 1)

    def test_retire_by_hand_and_crash_before_flag(self):
        self.mk()
        with self.kd() as k:
            k.retire()
        self.assertEqual(self.journal(), [])
        self.assertTrue(self.raw_state()["retired"])
        shutil.rmtree(self.d)
        self.mk()
        self.put_journal([{"retire": EVIDENCE, "time": "2026-12-07T10:00:00Z"}])   # died before the flag
        with self.kd() as k:
            self.assertTrue(k.state()["retired"])
            self.assert_stopped(lambda: self.sign(k, action()), 1)


class TestHardware(Base):
    def setUp(self):
        super().setUp()
        self.fake = os.path.join(self.tmp, "fake-hsm")
        os.mkdir(self.fake)
        self.adapter = os.path.join(self.tmp, "adapter.sh")
        with open(self.adapter, "w") as f:
            f.write(f'#!/bin/sh\nexec "{sys.executable}" "{os.path.abspath(__file__)}" fake-adapter\n')
        os.chmod(self.adapter, 0o700)
        env = mock.patch.dict(os.environ, {"FAKE_HSM": self.fake, "FAKE_KEYDIR": self.d})
        env.start()
        self.addCleanup(env.stop)

    def mode(self, m):
        with open(os.path.join(self.fake, "mode"), "w") as f:
            f.write(m)

    def test_hsm_branch_fake_adapter(self):
        self.mode("L2")
        self.assert_stopped(lambda: self.mk(backend="hsm", adapter=self.adapter, hsm_label="test-label"), 1)
        self.assertEqual(os.listdir(self.d), [])
        self.mode("ok")
        key = self.mk(backend="hsm", adapter=self.adapter, hsm_label="test-label")
        self.assertEqual((key["backend"], key["adapter"], key["hsmLabel"]), ("hsm", self.adapter, "test-label"))
        self.assertFalse(os.path.exists(self.p("secret")))
        pub = bytes.fromhex(key["publicKey"][2:])
        msg = action()
        with self.kd() as k:
            q, sig = self.sign(k, msg)
            self.assertEqual(q, 0)
            self.assertEqual(leg2.lms_candidate_root(pub[8:24], 6, 3, msg, sig), (pub[24:], 0))
            self.assertIsNone(k.state()["pending"])
        with open(os.path.join(self.fake, "seen")) as f:
            self.assertEqual(f.read(), "0x" + gm.fingerprint(msg).hex())    # pending was on disk when asked
        self.assertEqual(self.journal()[0]["q"], 0)
        for m in ("nspk1", "badsig", "exhausted"):
            with self.subTest(mode=m):
                self.mode(m)
                with self.kd() as k:
                    n = k.state()["next"]
                    self.assert_stopped(lambda: self.sign(k, action(10 + len(m), len(m)), nonce=10 + len(m)))
                    self.assertTrue(self.raw_state()["stopped"])
                    self.mode("ok")
                    k.restart([n, n])
        with self.kd() as k:
            q, sig = self.sign(k, action(20, 20), nonce=20)      # the module skipped the leaves it used: no reuse
            self.assertEqual(q, 3)
            self.assert_stopped(lambda: self.sign(k, action(20, 20), nonce=20), 1)   # no byte-identical re-sign
        os.remove(os.path.join(self.fake, "counter"))           # a module whose counter went back
        with self.kd() as k:
            self.assert_stopped(lambda: self.sign(k, action(21, 21), nonce=21))
        self.assert_no_double_leaf()


def fake_adapter():
    """The §5.10.8 protocol, one request per run. Its LMS key is made from a test secret kept in $FAKE_HSM."""
    f = os.environ["FAKE_HSM"]
    path = lambda n: os.path.join(f, n)  # noqa: E731
    req = json.loads(sys.stdin.readline())
    with open(path("mode")) as fh:
        mode = fh.read()
    if not os.path.exists(path("secret")):
        with open(path("secret"), "wb") as fh:
            fh.write(os.urandom(32))
    with open(path("secret"), "rb") as fh:
        secret = fh.read()
    seed, ident = hashlib.sha256(b"fake-seed" + secret).digest(), hashlib.sha256(b"fake-id" + secret).digest()[:16]
    if not os.path.exists(path("tree")):
        with open(path("tree"), "wb") as fh:
            fh.write(b"".join(leg2.lms_tree(seed, ident, 6, 3)))
    with open(path("tree"), "rb") as fh:
        raw = fh.read()
    T = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    if req["op"] == "pubkey":
        out = {"hssPublicKey": "0x" + (leg2.u32(2 if mode == "L2" else 1) + leg2.lms_public_key(6, 3, ident, T[1])).hex()}
    elif mode == "exhausted":
        out = {"error": "exhausted", "detail": "no leaves left"}
    else:
        with open(os.path.join(os.environ["FAKE_KEYDIR"], "state.json")) as fh:
            pending = json.load(fh)["pending"]
        with open(path("seen"), "w") as fh:
            fh.write(str(pending))
        q = int(open(path("counter")).read()) if os.path.exists(path("counter")) else 0
        with open(path("counter"), "w") as fh:
            fh.write(str(q + 1))
        m = bytes.fromhex(req["message"][2:])
        sig = leg2.lms_sign(seed, ident, q, 6, 3, hashlib.sha256(b"fake-C" + m).digest(), m, T)
        if mode == "badsig":
            sig = sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
        out = {"hssSignature": "0x" + (leg2.u32(1 if mode == "nspk1" else 0) + sig).hex()}
    print(json.dumps(out))


if __name__ == "__main__":
    if sys.argv[1:] == ["fake-adapter"]:
        fake_adapter()
    else:
        unittest.main()
