# Reviewer attack tests for GV-08a. Each test asserts the refusing outcome; a failure is a finding.
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_keydir import Base, action, gm  # noqa: E402
import test_keydir  # noqa: E402


class Attacks(Base):
    def _three_signed_with_old_state(self):
        """Sign A at 0, keep state.json; sign B at 1. Returns (old state bytes, B's fingerprint)."""
        self.mk()
        with self.kd() as k:
            self.sign(k, action(nonce=1), nonce=1)
        old = open(self.p("state.json"), "rb").read()
        with self.kd() as k:
            q, _ = self.sign(k, action(nonce=2), nonce=2)
        self.assertEqual(q, 1)
        return old

    def _try_new_message(self):
        """After the tampering: does a different message get leaf 1 (already used by B)?"""
        with self.kd() as k:
            q, _ = self.sign(k, action(nonce=3), nonce=3)
        return q

    def test_old_state_and_missing_journal_must_stop(self):
        old = self._three_signed_with_old_state()
        open(self.p("state.json"), "wb").write(old)        # restored old state.json
        os.remove(self.p("signatures.jsonl"))               # journal not in the backup
        with self.assertRaises(gm.GateError, msg="signed a new message at a used leaf"):
            q = self._try_new_message()
            print("\n  leaf given to a new message:", q)

    def test_old_state_and_torn_tail_must_stop(self):
        old = self._three_signed_with_old_state()
        open(self.p("state.json"), "wb").write(old)        # restored old state.json
        j = open(self.p("signatures.jsonl"), "rb").read()
        open(self.p("signatures.jsonl"), "wb").write(j[:-1])  # only the final newline lost
        with self.assertRaises(gm.GateError, msg="torn-line repair erased the evidence of leaf 1"):
            q = self._try_new_message()
            print("\n  leaf given to a new message:", q)

    def test_old_state_and_current_journal_stops(self):  # control: keydir's own guard works
        old = self._three_signed_with_old_state()
        open(self.p("state.json"), "wb").write(old)
        self.assert_stopped(self._try_new_message)

    def test_world_writable_key_folder_refused(self):
        self.mk()
        os.chmod(self.d, 0o777)
        with self.assertRaises(gm.GateError, msg="signed from a mode-777 key folder"):
            self._try_new_message()

    def test_symlinked_key_folder_refused(self):
        self.mk()
        real = self.d + "-real"
        os.rename(self.d, real)
        os.symlink(real, self.d)
        with self.assertRaises(gm.GateError, msg="signed through a symlink"):
            self._try_new_message()

    def test_secret_mode_widened_refused(self):
        self.mk()
        os.chmod(self.p("secret"), 0o644)
        with self.assertRaises(gm.GateError, msg="used a group/world-readable secret"):
            self._try_new_message()

    def test_two_processes_racing_never_share_a_leaf(self):
        self.mk()
        child = test_keydir.CHILD_SIGN
        for i in range(4):
            ps = [subprocess.Popen([sys.executable, "-c", child, HERE, self.d,
                                    action(nonce=7, tag=10 * i + j).hex(), os.path.join(self.tmp, f"s{i}{j}")],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE) for j in range(2)]
            for p in ps:
                p.communicate()
        self.assert_no_double_leaf()

    def test_symlink_with_trailing_slash_refused(self):
        self.mk()
        real = self.d + "-real"; os.rename(self.d, real); os.symlink(real, self.d)
        self.d = self.d + "/"
        with self.assertRaises(gm.GateError, msg="signed through a symlink given with a trailing slash"):
            self._try_new_message()

    def test_journal_repeats_a_leaf_stops(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(nonce=1), nonce=1)
        j = self.journal(); self.put_journal(j + j)
        self.assert_stopped(self._try_new_message)

    def test_last_q_below_journal_top_stops(self):
        old = self._three_signed_with_old_state()
        st = self.raw_state(); import json
        oldst = json.loads(old); st["last"] = oldst["last"]
        self.put_state(**st); os.chmod(self.p("state.json"), 0o600)
        self.assert_stopped(self._try_new_message)

    def test_gap_in_journal_stops(self):
        self._three_signed_with_old_state()
        with self.kd() as k:
            self.sign(k, action(nonce=3), nonce=3)
        j = self.journal(); self.put_journal([j[0], j[2]])
        self.assert_stopped(self._try_new_message)

    def test_torn_prefix_of_other_leaf_stops(self):
        old = self._three_signed_with_old_state()
        open(self.p("state.json"), "wb").write(old)
        j = open(self.p("signatures.jsonl"), "rb").read()
        open(self.p("signatures.jsonl"), "wb").write(j[:-20])   # leaf-1 line cut mid-way
        self.assert_stopped(self._try_new_message)

    def test_torn_journal_complete_line_kept(self):
        self.mk()
        with self.kd() as k:
            self.sign(k, action(nonce=1), nonce=1)
        j = open(self.p("signatures.jsonl"), "rb").read()
        open(self.p("signatures.jsonl"), "wb").write(j[:-1])
        signed = False
        try:   # complete last line without newline: stop is fine, reuse is not
            with self.kd() as k:
                q, _ = self.sign(k, action(nonce=2), nonce=2)
            self.assertEqual(q, 1)
            signed = True
        except gm.GateError as e:
            self.assertEqual(e.code, 3)
        j2 = open(self.p("signatures.jsonl"), "rb").read()   # evidence kept: the newline back, or nothing written
        self.assertTrue(j2.startswith(j) if signed else j2 == j[:-1])

    def test_paths_with_dotdot_and_double_slash(self):
        self.mk()
        real = self.d + "-real"; os.rename(self.d, real); os.symlink(real, self.d)
        for p in (self.d + "//", self.d + "/.", os.path.join(self.tmp, "x", "..", "key")):
            self.d = p
            with self.assertRaises(gm.GateError, msg=p):
                self._try_new_message()

    def test_link_added_inside_open_folder(self):
        self.mk()
        with self.kd() as k:
            os.symlink("/nonexistent-gv08", os.path.join(self.tmp, "key", "binding.json"))
            with self.assertRaises(gm.GateError, msg="dangling link read as no binding"):
                k.binding()

    def test_folder_swapped_between_open_and_check(self):
        """Kills 'folder check by name': the opened folder is mode 777, a good folder is put at the name."""
        import keydir
        self.mk()
        os.chmod(self.d, 0o777)
        good = os.path.join(self.tmp, "good"); os.mkdir(good, 0o700)
        real_open = os.open
        def swap_open(path, flags, *a, **kw):
            fd = real_open(path, flags, *a, **kw)
            if path == self.d and not kw.get("dir_fd"):
                os.rename(self.d, self.d + "-bad"); os.rename(good, self.d)
            return fd
        with mock.patch.object(keydir.os, "open", swap_open):
            with self.assertRaises(gm.GateError):
                keydir.KeyDir(self.d).__enter__()

    def test_folder_moved_and_replaced_while_open(self):
        self.mk()
        with self.kd() as k:
            os.rename(self.d, self.d + "-moved")
            shutil.copytree(self.d + "-moved", self.d)
            q, _ = self.sign(k, action(nonce=1), nonce=1)
        self.d = self.d + "-moved"
        self.assertEqual(self.journal()[-1]["q"], q)       # wrote into the folder it locked


if __name__ == "__main__":
    unittest.main(verbosity=2)
