# SPDX-License-Identifier: Apache-2.0
"""Audit tests of keydir (gate-audit F3-2, F3-3): a W4 line cut only before its newline, the write-ahead sync
order, check_chain at chain next = local next + 1, and a hardware journal one leaf ahead of state.last.

Offline; uses test_keydir's helpers. Every secret comes from os.urandom in a fresh temporary directory and is a
TEST VALUE; addresses and keys are made up.
"""
import errno
import json
import os
import shutil
import stat
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg  # noqa: E402,F401  (puts signer/ on sys.path)
import keydir  # noqa: E402
import leg2  # noqa: E402
from test_keydir import Base, action  # noqa: E402


class TestNewlineOnly(Base):
    """F3-2: the journal's last line is state.last's own line, complete but for its final newline."""

    def two_signed(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(6, 0), nonce=6)
            self.sign(k, action(7, 1))
        with open(self.p(keydir.JOURNAL), "rb") as f:
            raw = f.read()
        self.assertTrue(raw.endswith(b"\n"))
        return raw

    def put_raw(self, data):
        with open(self.p(keydir.JOURNAL), "wb") as f:
            f.write(data)

    def test_missing_newline_recovered_and_next_sign_new_leaf(self):
        for how in ("recover", "restart after a stop"):
            with self.subTest(how):
                shutil.rmtree(self.d, ignore_errors=True)
                raw = self.two_signed()
                self.put_raw(raw[:-1])                          # every byte of W4's line but its newline
                if how == "recover":
                    with self.kd() as k:
                        self.assertFalse(k.state()["stopped"])
                        q, sig = self.sign(k, action(8, 2), nonce=8)
                else:                                           # a short W4 write: _stop saved stopped = True
                    self.put_state(stopped=True)
                    with keydir.KeyDir(self.d) as k:
                        k.restart([2, 2])
                        self.assertFalse(k.state()["stopped"])
                        q, sig = self.sign(k, action(8, 2), nonce=8)
                self.assertEqual(q, 2)
                self.assertEqual(sig, self.oracle(2, action(8, 2))[0])
                with open(self.p(keydir.JOURNAL), "rb") as f:
                    self.assertTrue(f.read().startswith(raw))  # the line kept as written, newline added
                self.assertEqual([x["q"] for x in self.journal()], [0, 1, 2])
                self.assert_no_double_leaf()

    def test_failed_newline_write_stops_durably(self):
        for err in (errno.ENOSPC, errno.EIO):
            with self.subTest(errno=errno.errorcode[err]):
                shutil.rmtree(self.d, ignore_errors=True)
                raw = self.two_signed()
                self.put_raw(raw[:-1])
                write = keydir.KeyDir._write

                def w(k, name, data, how=os.O_TRUNC):
                    if data == b"\n":
                        raise OSError(err, os.strerror(err))
                    return write(k, name, data, how)
                lms_sign = mock.Mock(side_effect=leg2.lms_sign)
                with mock.patch.object(keydir.KeyDir, "_write", w), mock.patch.object(leg2, "lms_sign", lms_sign), \
                        keydir.KeyDir(self.d) as k:
                    e = self.assert_stopped(k.recover)
                    self.assertIn("journal repair failed", e.message)
                    self.assert_stopped(lambda: self.sign(k, action(8, 2), nonce=8))
                self.assertEqual(lms_sign.call_count, 0)                 # nothing signed
                with open(self.p(keydir.JOURNAL), "rb") as f:
                    self.assertEqual(f.read(), raw[:-1])
                self.assertTrue(self.raw_state()["stopped"])             # on disk
                self.assertEqual((self.raw_state()["next"], self.raw_state()["last"]["q"]), (2, 1))   # no leaf used
                with self.kd() as k:                                    # reopened, no fault: still stopped
                    self.assertTrue(k.state()["stopped"])
                    self.assert_stopped(lambda: self.sign(k, action(8, 2), nonce=8))
                self.assertEqual([x["q"] for x in self.journal()], [0, 1])

    def test_newline_repair_is_synced(self):
        """T6 / M6: the added newline is forced to disk (full_sync on the journal's inode, at its full size)."""
        raw = self.two_signed()
        self.put_raw(raw[:-1])
        ino, synced, sync = os.stat(self.p(keydir.JOURNAL)).st_ino, [], keydir.store.full_sync

        def s(fd):
            synced.append((os.fstat(fd).st_ino, os.fstat(fd).st_size))
            return sync(fd)
        with mock.patch.object(keydir.store, "full_sync", s), keydir.KeyDir(self.d) as k:
            k.recover()
        with open(self.p(keydir.JOURNAL), "rb") as f:
            self.assertEqual(f.read(), raw)
        self.assertIn((ino, len(raw)), synced)

    def test_own_line_with_another_time_recovered(self):
        raw = self.two_signed()
        last = self.raw_state()["last"]
        cut = raw[:-1].rfind(b"\n") + 1
        self.put_raw(raw[:cut] + keydir._line(last, "2030-01-02T03:04:05Z")[:-1].encode())
        with self.kd() as k:
            self.assertFalse(k.state()["stopped"])
        self.assertEqual(self.journal()[-1]["time"], "2030-01-02T03:04:05Z")

    def test_line_differing_in_another_field_stops(self):
        t = "2026-12-08T10:00:00Z"
        variants = {
            "q": lambda last: keydir._line(dict(last, q=2), t),
            "fingerprint": lambda last: keydir._line(dict(last, fingerprint="0x" + "66" * 32), t),
            "kind": lambda last: keydir._line(dict(last, kind="pop"), t),
            "nonce": lambda last: keydir._line(dict(last, nonce="9"), t),
            "deadline": lambda last: keydir._line(dict(last, deadline="1"), t),
            "time not a real time": lambda last: keydir._line(last, "2026-13-45T99:00:00Z"),
            "time not a string": lambda last: keydir._line(last, t).replace(f'"{t}"', "1"),
            "an extra field": lambda last: keydir._line(last, t)[:-2] + ',"x":1}\n',
            "spaced form": lambda last: json.dumps(json.loads(keydir._line(last, t))) + "\n",
        }
        for name, make in variants.items():
            self.assert_still_stops(name, lambda raw, last: raw[:raw[:-1].rfind(b"\n") + 1] + make(last)[:-1].encode())

    def test_different_complete_line_stops(self):
        retire = json.dumps({"retire": {"q": 3, "txHash": "0x" + "11" * 32, "blockNumber": 100, "blockHash":
                             "0x" + "22" * 32, "sigSha256": "0x" + "33" * 32, "messageFingerprint": "0x" + "44" * 32},
                             "time": "2026-12-08T10:00:00Z"}, separators=(",", ":"))
        tails = {"the line below state.last": lambda raw: raw.split(b"\n")[0], "a retire line": lambda raw:
                 retire.encode(), "1": lambda raw: b"1", "null": lambda raw: b"null", "[]": lambda raw: b"[]",
                 '"time"': lambda raw: b'"time"', "{}": lambda raw: b"{}"}
        for name, tail in tails.items():
            self.assert_still_stops(name, lambda raw, last: raw + tail(raw))

    def test_state_last_null_and_complete_line_stops(self):
        def tamper(raw, last):
            self.put_state(last=None, next=2)
            return raw[:-1]
        self.assert_still_stops("state.last null", tamper)

    def assert_still_stops(self, name, tamper):
        with self.subTest(name):
            shutil.rmtree(self.d, ignore_errors=True)
            raw = self.two_signed()
            data = tamper(raw, self.raw_state()["last"])
            self.assertFalse(data.endswith(b"\n"))
            self.put_raw(data)
            with keydir.KeyDir(self.d) as k:
                e = self.assert_stopped(k.recover)
                self.assertIn("no newline", e.message)
                self.assert_stopped(lambda: k.restart([2, 2]))
            with open(self.p(keydir.JOURNAL), "rb") as f:
                self.assertEqual(f.read(), data)                # nothing added, nothing cut
            self.assertTrue(self.raw_state()["stopped"])
            self.assertFalse(self.raw_state()["retired"])


class TestSyncOrder(Base):
    """F3-3 / M3: R-ST-1's durability order observed: W2 synced, W3 renamed and the folder synced, W4 synced,
    then sign. A killed process keeps the page cache, so only this order check sees a dropped fsync."""

    def test_write_ahead_is_synced_before_signing(self):
        self.mk()
        log, ino = [], {}
        sync, rename, lms_sign, write = keydir.store.full_sync, os.rename, leg2.lms_sign, keydir.KeyDir._write

        def s(fd):
            st = os.fstat(fd)
            log.append(("sync", "dir" if stat.S_ISDIR(st.st_mode) else ino.get(st.st_ino, st.st_ino)))
            return sync(fd)

        def r(src, dst, **kw):
            log.append(("rename", src))
            return rename(src, dst, **kw)

        def g(*a):
            log.append(("sign",))
            return lms_sign(*a)

        def w(k, name, data, how=os.O_TRUNC):                   # names the inode a later sync is for
            fd = k._open(name, os.O_WRONLY | os.O_CREAT)
            ino[os.fstat(fd).st_ino] = name
            os.close(fd)
            return write(k, name, data, how)
        with self.kd() as k, mock.patch.object(keydir.store, "full_sync", s), mock.patch.object(os, "rename", r), \
                mock.patch.object(leg2, "lms_sign", g), mock.patch.object(keydir.KeyDir, "_write", w):
            self.sign(k, b"pop message", "pop")
        want = [("sync", "state.json.tmp"), ("rename", "state.json.tmp"), ("sync", "dir"),
                ("sync", keydir.JOURNAL), ("sign",)]
        self.assertEqual([e for e in log if e in want], want, log)


class TestChainBoundary(Base):
    """F3-3 / M6 (and M10): chain next = local next + 1 is the case where a copy signed exactly one leaf."""

    def setUp(self):
        super().setUp()
        self.mk()
        with self.kd() as k:
            self.sign(k, b"pop message", "pop")                 # local next 1

    def test_check_chain_boundary(self):
        for pair, stops in (([1, 1], False), ([0, 0], False), ([2, 2], True), ([2, 1], True), ([1, 2], True)):
            with self.subTest(pair=pair), self.kd() as k:
                if stops:
                    self.assert_stopped(lambda: k.check_chain(pair))
                    self.assertTrue(k.state()["stopped"])
                    k.restart([1, 1])                           # put back for the next case
                else:
                    k.check_chain(pair)
                    self.assertFalse(k.state()["stopped"])

    def test_restart_refuses_either_endpoint_ahead(self):
        with self.kd() as k:
            self.assert_stopped(lambda: k.check_chain([2, 2]))
        for pair in ([2, 2], [0, 2], [2, 0]):
            with self.subTest(pair=pair), keydir.KeyDir(self.d) as k:
                self.assert_stopped(lambda: k.restart(pair))
                self.assertTrue(k.state()["stopped"])


class TestHardwareJournalAhead(Base):
    """F3-3 / M9: a hardware folder (no contiguity check) whose journal holds q 6 with state.last.q 5 and next 7
    must stop. Constructed folder, made-up key; the adapter is never run."""

    def test_journal_one_above_state_last_stops(self):
        os.mkdir(self.d, 0o700)
        pub = leg2.u32(6) + leg2.u32(3) + b"\x42" * 16 + b"\x99" * 32
        line = lambda q, fp: {"q": q, "fingerprint": "0x" + fp * 32, "kind": "pop", "nonce": None,  # noqa: E731
                              "deadline": None}
        with self.w("key.json") as f:
            json.dump({"version": keydir.KEY_VERSION, "backend": "hsm", "lmsType": 6, "otsType": 3,
                       "lmsId": "0x" + pub[8:24].hex(), "publicKey": "0x" + pub.hex(), "adapter": "/nonexistent"}, f)
        with self.w("state.json") as f:
            json.dump({"version": keydir.STATE_VERSION, "next": 7, "last": line(5, "aa"), "pending": None,
                       "retired": False, "stopped": False}, f)
        with self.w(keydir.JOURNAL) as f:
            f.write("".join(keydir._line(x, "2026-12-08T10:00:00Z") for x in (line(5, "aa"), line(6, "bb"))))
        with keydir.KeyDir(self.d) as k:
            e = self.assert_stopped(k.recover)
        self.assertIn("journal ahead of the state", e.message)


if __name__ == "__main__":
    unittest.main()
