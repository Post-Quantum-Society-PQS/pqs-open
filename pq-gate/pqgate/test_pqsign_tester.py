# SPDX-License-Identifier: Apache-2.0
"""Tests of pqsign (GV-08b), written by an AI agent other than the one that wrote pqsign.

Offline. Two stand-in JSON-RPC servers on 127.0.0.1 (port 0), one reached as 127.0.0.1 and one as localhost so
the hosts differ; each answers from a test_pqsign.Endpoint. In-process runs fix the clock; the crash and
concurrency runs start real child processes with the clock fixed the same way. Keys are fresh TEST VALUES.
"""
import contextlib
import hashlib
import http.server
import io
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402
from gatemsg import GateError  # noqa: E402
import decode  # noqa: E402
import keydir  # noqa: E402
import leg2  # noqa: E402
import pqsign  # noqa: E402
import test_pqsign as T  # noqa: E402  (test_pqsign's fake chain state; only its helpers are used)

NOW, CHAIN, GATE, SAFE, TARGET, DAY, H = T.NOW, T.CHAIN, T.GATE, T.SAFE, T.TARGET, T.DAY, T.H
TRANSFER = gm.selector("transfer(address,uint256)") + bytes(64)


# ---------------------------------------------------------------- stand-in JSON-RPC servers

class Ep(T.Endpoint):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.fail = set()          # methods answered with a JSON-RPC error
        self.override = {}         # method -> fn(params) giving the result


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        ep = self.server.ep
        try:
            if q["method"] in ep.fail:
                raise GateError(4, "down")
            if q["method"] in ep.override:
                ep.seen.append((q["method"], q["params"]))
                body = {"result": ep.override[q["method"]](q["params"])}
            else:
                body = {"result": T.fake({0: ep})(0, q["method"], q["params"])}
        except GateError as e:
            body = {"error": {"code": -32000, "message": e.message}}
        data = json.dumps(dict(body, jsonrpc="2.0", id=q["id"])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Server:
    def __init__(self, ep, host):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.ep = ep
        self.url = f"http://{host}:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


CHILD = """
import sys, time
sys.path.insert(0, {here!r})
time.time = lambda: {now}
import keydir, pqsign
keydir.TEST_CRASH = {crash!r}
sys.exit(pqsign.main(sys.argv[1:]))
"""


class Base(T.Base):
    """test_pqsign.Base with real HTTP endpoints instead of a patched gatemsg.rpc."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gv08b-t-")
        self.addCleanup(shutil.rmtree, self.tmp)
        old = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, old)
        self.d = self.fresh("k0")
        self.tty = os.path.join(self.tmp, "tty")
        self.type_at_tty("")
        self.a, self.b = Ep(), Ep()
        self.sa, self.sb = Server(self.a, "127.0.0.1"), Server(self.b, "localhost")
        self.addCleanup(self.sa.close)
        self.addCleanup(self.sb.close)
        self.UA, self.UB = self.sa.url, self.sb.url
        self.eps = {self.UA: self.a, self.UB: self.b}
        for e in (self.a, self.b):
            e.signers[0] = self.onchain(self.pub0, 0)
        self.set_endpoints(self.UA, self.UB)
        self.bind(T.binding())
        for p in (mock.patch("time.time", return_value=NOW), mock.patch("pqsign.TTY", self.tty),
                  mock.patch.multiple(gm, _RPC_DEADLINE=20.0, _RPC_SOCKET_TIMEOUT=10)):
            p.start()
            self.addCleanup(p.stop)

    def fresh(self, name, src="k0"):
        d = os.path.join(self.tmp, name)
        shutil.copytree(os.path.join(self.tpl, src), d)
        return d

    def both(self, **kw):
        for e in (self.a, self.b):
            for k, v in kw.items():
                setattr(e, k, v)

    def snap(self, d=None):
        d = d or self.d
        out = {}
        for n in sorted(os.listdir(d)):
            with open(os.path.join(d, n), "rb") as f:
                out[n] = hashlib.sha256(f.read()).hexdigest()
        return out

    def refused(self, req, code, *extra, d=None, msg=""):
        """sign is refused with `code`; nothing in the key folder changed; no sig.json."""
        before = self.snap(d)
        got = self.sign(req, *extra, d=d)
        self.assertEqual(got, code, f"{msg}: {self.err}")
        self.assertEqual(self.snap(d), before, msg)
        self.assertFalse(os.path.exists("sig.json"), msg)
        self.assertNotIn("signed at leaf", self.out, msg)

    def sig(self):
        with open("sig.json") as f:                     # the current folder's sig.json
            return json.load(f)

    def move_sig(self, n):
        """What the tool tells the signer to do before a different request: move sig.json away (ruling 4)."""
        with open("sig.json") as f:
            kept = f.read()
        os.rename("sig.json", f"sig-{n}.json")
        return kept

    def add_book(self, pub, slot=1, d=None):
        with keydir.KeyDir(d or self.d) as k:
            k.recover()
            k.keybook_add({"name": "Bob", "slot": slot, "lmsKey": "0x" + pub.hex(),
                           "keyFingerprint": "0x" + gm.key_fingerprint(pub).hex(), "how": "ceremony",
                           "checkedWith": "call", "added": "2026-12-07T00:00:00Z"})

    def verify(self, msg, pub=None):
        """sig.json verifies over `msg` under the directory's key; returns sig.json."""
        pub = pub or self.pub0
        s = self.sig()
        sig = bytes.fromhex(s["lmsSig"][2:])
        self.assertEqual(leg2.lms_candidate_root(pub[8:24], 6, 3, msg, sig), (pub[24:], s["q"]))
        self.assertEqual(s["fingerprint"], "0x" + gm.fingerprint(msg).hex())
        self.assertIn("FINGERPRINT: 0x" + gm.fingerprint(msg).hex(), self.out)
        return s

    def child(self, argv, cwd, env=None, crash=None):
        return subprocess.run([sys.executable, "-c", CHILD.format(here=HERE, now=NOW, crash=crash), *argv], cwd=cwd,
                              env=dict(os.environ, **(env or {})), capture_output=True, text=True)

    def advance(self, n, d=None):
        """Test fixture: a directory that has used leaves 0 … n-1 (pops), journal and state consistent."""
        d = d or self.d
        lines, last = [], None
        for q in range(n):
            last = {"q": q, "fingerprint": "0x" + hashlib.sha256(b"fixture%d" % q).hexdigest(), "kind": "pop",
                    "nonce": None, "deadline": None}
            lines.append(keydir._line(last, "2026-12-07T00:00:00Z"))
        with open(os.path.join(d, "signatures.jsonl"), "w") as f:
            f.write("".join(lines))
        with open(os.path.join(d, "state.json"), "w") as f:
            json.dump({"version": keydir.STATE_VERSION, "next": n, "last": last, "pending": None, "retired": False,
                       "stopped": False}, f)


def action_msg(nonce=0, calls=None, classical=0, deadline=NOW + DAY):
    calls = calls if calls is not None else [(TARGET, TRANSFER)]
    return gm.action_message(CHAIN, GATE, classical, nonce, deadline, [gm.Call(t, 0, d, 100000) for t, d in calls])


def _gen(t, sig_name, arg):
    if t.endswith("[]"):
        return [_gen(t[:-2], sig_name, arg)]
    if t.startswith("("):
        return tuple(_gen(x, sig_name, arg) for x in decode._split(t[1:-1]))
    if t == "address":
        return TARGET
    if t == "bool":
        return True
    if t.startswith("uint"):
        return 1 if sig_name in ("addSigner", "replaceSignerKey", "removeSigner", "setThreshold") else 7
    if t == "bytes":
        return arg if arg is not None else b"\x22\x33"
    return bytes([0x11]) * int(t[5:])


# ---------------------------------------------------------------- 1. what is signed is what was shown

class Shown(Base):
    def test_every_known_selector_signed_as_shown(self):
        self.add_book(self.pub1)
        with open(os.path.join(self.d, "keybook.json")) as f:
            book = json.load(f)
        for i, (s, (fam, sig, names)) in enumerate(sorted(decode._FUNCS.items())):
            name = sig[:sig.index("(")]
            types = decode._split(sig[len(name) + 1:-1])
            vals = [_gen(t, name, self.pub1 if n == "lmsKey" else bytes(4) if n == "pop" else None)  # pop: q = 0
                    for t, n in zip(types, names)]
            data = s + gm.abi_encode(types, vals)
            target = GATE if fam == "gate" else TARGET
            with self.subTest(sig=sig):
                self.both(nonce=i)
                self.assertEqual(self.sign(self.request(nonce=i, calls=[(target, data)])), 0, self.err)
                self.verify(action_msg(i, [(target, data)]))
                shown = decode.render(decode.decode_action(GATE, [gm.Call(target, 0, data, 100000)], {"entries": []},
                                                           book, quorum=(1, 1)))
                self.assertIn(shown, self.out)
                os.unlink("sig.json")

    def test_multi_call_and_classical_signed_as_shown(self):
        self.both(classical=SAFE)
        calls = [(TARGET, TRANSFER), (SAFE, gm.selector("approve(address,uint256)") + bytes(64)), (TARGET, b"")]
        self.assertEqual(self.sign(self.request(calls=calls, classical=SAFE)), 0, self.err)
        self.verify(action_msg(0, calls, classical=SAFE))
        self.assertIn("action with 3 call(s)", self.out)

    def test_pq_only_ops_signed_as_shown(self):
        self.both(classical=SAFE)
        for op in (1, 2):
            with self.subTest(op=op):
                self.both(pq_nonce=op)
                self.assertEqual(self.sign(self.request(kind="pq-only", op=op, nonce=op)), 0, self.err)
                self.verify(gm.pq_only_message(CHAIN, GATE, op, op, NOW + DAY))
                self.assertIn(f"PQ-ONLY OPERATION {op}", self.out)
                self.assertNotIn(f"PQ-ONLY OPERATION {3 - op}", self.out)
                self.move_sig(op)

    def test_undecodable_shown_as_raw_with_warning(self):
        cases = {"unknown": b"\xde\xad\xbe\xef" + bytes(5), "short": b"\x01\x02",
                 "noncanonical": TRANSFER + b"\x00", "empty": b""}
        for i, (what, data) in enumerate(cases.items()):
            with self.subTest(what=what):
                self.both(nonce=i)
                self.assertEqual(self.sign(self.request(nonce=i, calls=[(TARGET, data)])), 0, self.err)
                self.verify(action_msg(i, [(TARGET, data)]))
                if what in ("unknown", "short"):
                    self.assertIn("UNKNOWN CALL: read the hex", self.out)
                if what == "noncanonical":
                    self.assertIn("NOT DECODED", self.out)
                if what == "empty":
                    self.assertIn("no data", self.out)
                shown = decode.render(decode.decode_action(GATE, [gm.Call(TARGET, 0, data, 100000)], {"entries": []},
                                                           {"entries": []}, quorum=(1, 1)))
                self.assertIn(shown, self.out)
                flat = "".join(x.split(" ", 1)[-1].strip() for x in shown.splitlines() if x.startswith("DANGER+") or
                               "data (" in x)
                self.assertIn(data.hex(), flat.replace(" ", "") if data else data.hex())
                os.unlink("sig.json")

    def typed(self, text):
        self.type_at_tty(text)
        return self.run_main("sign", "--dir", self.d, "--request", self.req)

    def test_typed_confirmation_cannot_be_skipped(self):
        self.req = self.request()
        fp8 = gm.fingerprint(action_msg()).hex()[:8]
        other8 = gm.fingerprint(action_msg(classical=SAFE)).hex()[:8]
        before = self.snap()
        for text in ("", "\n", "sign\n", "sign deadbeef\n", f"SIGN {fp8}\n", f"sign {fp8.upper()}\n" if fp8 !=
                     fp8.upper() else "sign x\n", f"sign {fp8} \n", f" sign {fp8}\n", f"sign  {fp8}\n",
                     f"sign {fp8}0\n", f"sign {fp8[:7]}\n", f"sign {other8}\n", "yes\n", "y\n", f"{fp8}\n",
                     "sign " + "a" * 300 + "\n", f"sign {fp8}\x00\n"):
            with self.subTest(text=text):
                self.assertEqual(self.typed(text), 5, self.err)
                self.assertEqual(self.snap(), before)
                self.assertFalse(os.path.exists("sig.json"))
                self.assertNotIn("NO HUMAN READ", self.out)
        with mock.patch("pqsign.TTY", os.path.join(self.tmp, "no-such-tty")):      # no terminal
            self.assertEqual(self.typed(""), 5)
        with mock.patch("sys.stdin", io.StringIO(f"sign {fp8}\n")):                  # stdin is never read
            self.assertEqual(self.typed(""), 5)
        self.assertEqual(self.snap(), before)
        self.assertEqual(self.typed(f"sign {fp8}\n"), 0, self.err)
        self.verify(action_msg())

    def test_yes_is_the_only_skip(self):
        req = self.request()
        for flag in ("-y", "--force", "--no-confirm"):
            self.assertEqual(self.run_main("sign", "--dir", self.d, "--request", req, flag), 2, flag)
        self.assertEqual(self.state()["next"], 0)


# ---------------------------------------------------------------- 2. leaf reuse

class Leaf(Base):
    def journal_qs(self, d=None):
        return [x["q"] for x in self.journal(d) if "q" in x]

    def test_crash_at_every_step(self):
        for point in ("W2", "W3", "W4-torn", "W4", "W5", "W6", "W7-tmp"):
            with self.subTest(point=point):
                d = self.fresh("c-" + point)
                self.set_endpoints(self.UA, self.UB, d)
                self.bind(T.binding(), d)
                cwd = os.path.join(self.tmp, "cwd-" + point)
                os.mkdir(cwd)
                req = self.request(f"r-{point}.json")
                p = self.child(["sign", "--dir", d, "--request", req, "--yes"], cwd, crash=point)
                self.assertEqual(p.returncode, -9, p.stderr)
                self.assertFalse(os.path.exists(os.path.join(cwd, "sig.json")))
                tmp_sig = None
                if point == "W7-tmp":
                    with open(os.path.join(cwd, "sig.json.tmp")) as f:
                        tmp_sig = json.load(f)
                with open(os.path.join(d, "state.json")) as f:
                    self.assertEqual(json.load(f)["next"], 0 if point == "W2" else 1)
                d2 = os.path.join(self.tmp, "c2-" + point)
                shutil.copytree(d, d2)
                os.chdir(cwd)                       # the crashed run's folder: its leftovers stay in place
                self.addCleanup(os.chdir, self.tmp)
                # the same request again: the same leaf, the byte-identical signature (R-ST-2)
                self.assertEqual(self.sign(req, d=d), 0, self.err)
                s = self.verify(action_msg())
                self.assertEqual(s["q"], 0)
                if tmp_sig:
                    self.assertEqual(s["lmsSig"], tmp_sig["lmsSig"])
                # another request takes a new leaf, never leaf 0 again
                kept = self.move_sig(0)
                self.both(nonce=1)
                try:
                    self.assertEqual(self.sign(self.request(f"r2-{point}.json", nonce=1), d=d), 0, self.err)
                finally:
                    self.both(nonce=0)
                self.assertEqual(self.sig()["q"], 1)
                self.assertNotEqual(self.sig()["lmsSig"], json.loads(kept)["lmsSig"])
                self.assertEqual(self.journal_qs(d), [0, 1])
                # restart, then retire, on the crashed copy
                self.type_at_tty("0\n")
                self.assertEqual(self.run_main("restart", "--dir", d2), 0, self.err)
                self.assertEqual(self.run_main("retire", "--dir", d2), 0, self.err)
                self.assertEqual(self.sign(req, d=d2), 1)
                self.assertTrue(self.state(d2)["retired"])
                self.assertEqual(self.journal_qs(d2), [] if point == "W2" else [0])
                os.chdir(self.tmp)

    def test_state_write_fails(self):
        real = keydir.KeyDir._save

        def bad(kd, st, crash=False):
            if crash:
                raise OSError(28, "No space left on device")
            return real(kd, st, crash)
        req = self.request()
        with mock.patch.object(keydir.KeyDir, "_save", bad):
            self.assertEqual(self.sign(req), 3)
        st = self.state()
        self.assertEqual((st["next"], st["stopped"], st["retired"]), (0, True, False))
        self.assertFalse(os.path.exists("sig.json"))
        self.assertEqual(self.sign(req), 3)
        self.type_at_tty("0\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 0, self.err)
        self.assertEqual(self.sign(req), 0, self.err)
        self.assertEqual(self.verify(action_msg())["q"], 0)

    def test_journal_write_fails(self):
        real = keydir.KeyDir._append

        def bad(kd, line, crash=False):
            if crash:
                raise OSError(5, "Input/output error")
            return real(kd, line, crash)
        req = self.request()
        with mock.patch.object(keydir.KeyDir, "_append", bad):
            self.assertEqual(self.sign(req), 3)
        st = self.state()
        self.assertEqual((st["next"], st["stopped"]), (1, True))
        self.assertFalse(os.path.exists("sig.json"))
        self.assertNotIn("lmsSig", self.out + self.err)
        self.assertEqual(self.sign(req), 3)                       # stopped: signs nothing
        self.type_at_tty("0\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 0, self.err)
        self.assertEqual(self.journal_qs(), [0])                  # recovery wrote the missing line first
        self.assertEqual(self.sign(req), 0, self.err)
        self.assertEqual(self.verify(action_msg())["q"], 0)
        kept = self.move_sig(0)
        self.both(nonce=1)
        self.assertEqual(self.sign(self.request("r1.json", nonce=1)), 0, self.err)
        self.assertEqual(self.sig()["q"], 1)
        with open("sig-0.json") as f:
            self.assertEqual(f.read(), kept)

    def test_signature_write_fails(self):
        req = self.request()
        with mock.patch("keydir.write_out", side_effect=OSError(28, "No space left on device")):
            try:
                code = self.sign(req)
            except OSError as e:
                code = f"uncaught {type(e).__name__}"
        self.assertFalse(os.path.exists("sig.json"))
        self.assertEqual(self.journal_qs(), [0])                  # the leaf is journalled, the signature not out
        self.assertEqual(self.state()["next"], 1)
        self.assertEqual(self.sign(req), 0, self.err)             # same request: same leaf, same bytes
        self.assertEqual(self.verify(action_msg())["q"], 0)
        self.assertIsInstance(code, int, "a failed sig.json write must end in an exit code, not a traceback")
        self.assertNotEqual(code, 0)

    def test_second_process_on_one_directory(self):
        req = self.request()
        with keydir.KeyDir(self.d):
            before = self.snap()
            self.assertEqual(self.sign(req), 1)
            self.assertIn("another process", self.err)
            self.assertEqual(self.snap(), before)
        for cmd in ("restart", "retire", "status"):
            with keydir.KeyDir(self.d):
                self.assertEqual(self.run_main(cmd, "--dir", self.d), 1, cmd)
        self.assertFalse(self.state()["retired"])

    def test_two_sign_processes_at_once(self):
        req = self.request()
        cwds = [os.path.join(self.tmp, f"p{i}") for i in range(4)]
        for c in cwds:
            os.mkdir(c)
        argv = ["sign", "--dir", self.d, "--request", req, "--yes"]
        procs = [subprocess.Popen([sys.executable, "-c", CHILD.format(here=HERE, now=NOW, crash=None), *argv], cwd=c,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for c in cwds]
        codes = [p.wait() for p in procs]
        for p in procs:
            p.stdout.close()
            p.stderr.close()
        self.assertTrue(set(codes) <= {0, 1}, codes)
        self.assertIn(0, codes)
        sigs = set()
        for c, code in zip(cwds, codes):
            if code == 0:
                with open(os.path.join(c, "sig.json")) as f:
                    s = json.load(f)
                sigs.add((s["q"], s["lmsSig"]))
        self.assertEqual(len(sigs), 1)                            # never two signatures, never two leaves
        self.assertEqual(self.journal_qs(), [0])
        self.assertEqual(self.state()["next"], 1)

    def test_retire_after_stop_and_after_crash_state(self):
        self.b.signers[0] = self.onchain(self.pub0, 3)            # endpoint B lies: stopped
        self.assertEqual(self.sign(self.request()), 3)
        self.assertTrue(self.state()["stopped"])
        self.assertEqual(self.run_main("retire", "--dir", self.d), 0, self.err)
        self.assertTrue(self.state()["retired"])
        self.b.signers[0] = self.onchain(self.pub0, 0)
        self.type_at_tty("0\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 0, self.err)
        self.assertEqual(self.sign(self.request()), 1)            # restart never un-retires
        self.assertTrue(self.state()["retired"])


# ---------------------------------------------------------------- 3. domain separation

class Domain(Base):
    def test_wrong_chain_id(self):
        for who in ("a", "b", "ab"):
            for cid in (1, CHAIN + 1):
                with self.subTest(who=who, cid=cid):
                    for e in (self.a, self.b):
                        e.chain_id = cid if ("a" if e is self.a else "b") in who else CHAIN
                    self.refused(self.request(), 4, msg=f"{who} {cid}")
        self.both(chain_id=CHAIN)
        for bad in ("0x", "31337", 31337, None, "0x7a69 "):
            with self.subTest(bad=bad):
                self.b.override["eth_chainId"] = lambda p, bad=bad: bad
                self.refused(self.request(), 4, msg=repr(bad))
        self.b.override.clear()
        self.assertEqual(self.sign(self.request()), 0, self.err)

    def test_wrong_gate_or_chain_in_request(self):
        for kw in ({"gate": "0x%040x" % (GATE ^ 1)}, {"chainId": str(CHAIN + 1)}, {"gate": "0x%040x" % SAFE}):
            self.refused(self.request(**kw), 1, msg=str(kw))

    def test_gate_without_code(self):
        for who in ((self.a,), (self.b,), (self.a, self.b)):
            for e in who:
                e.override["eth_call"] = lambda p, e=e: "0x" if int(p[0]["to"], 16) == GATE else e.call(p[0])
            self.refused(self.request(), 4)
            for e in who:
                e.override.clear()

    def test_slot_not_own_key(self):
        for who, val in (("b", self.onchain(T.other_key(self.pub0), 0)), ("a", self.onchain(self.pub0, 0, False)),
                         ("b", self.onchain(self.pub1, 0))):
            ep = self.a if who == "a" else self.b
            ep.signers[0] = val
            self.refused(self.request(), 4, msg=who)
            ep.signers[0] = self.onchain(self.pub0, 0)

    def test_nonce_differs_or_moved(self):
        self.refused(self.request(nonce=1), 4)                     # chain at 0
        self.both(nonce=1)
        self.refused(self.request(nonce=0), 4)                     # the nonce moved past the request
        self.a.nonce = 0                                           # endpoints disagree at the common block
        self.refused(self.request(nonce=0), 3)
        self.refused(self.request(nonce=1), 3)
        self.assertIn("disagree", self.err)
        self.both(classical=SAFE)
        self.a.nonce = 1
        self.refused(self.request(kind="pq-only", op=2, nonce=1), 4)   # PQ-only: pqNonce (0), never nonce (1)

    def test_endpoints_disagree_on_views(self):
        for field, val in (("classical", SAFE), ("threshold", 2), ("active", 3), ("hatch", b"\x01" * 32)):
            with self.subTest(field=field):
                old = getattr(self.b, field)
                setattr(self.b, field, val)
                self.refused(self.request(), 3, msg=field)
                setattr(self.b, field, old)
        self.assertFalse(self.state()["stopped"])

    def test_one_endpoint_failing_gives_no_signature(self):
        for ep in ("a", "b"):
            for m in ("eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_call"):
                with self.subTest(ep=ep, m=m):
                    e = self.a if ep == "a" else self.b
                    e.fail = {m}
                    self.refused(self.request(), 4, msg=f"{ep} {m}")
                    e.fail = set()
        self.assertFalse(self.state()["stopped"])

    def test_one_view_failing_gives_no_signature(self):
        for sig in ("signer(uint8)", "nonce()", "classical()", "threshold()", "activeSlots()", "hatch()"):
            s = gm.selector(sig)
            with self.subTest(view=sig):
                self.b.override["eth_call"] = lambda p, s=s: (_ for _ in ()).throw(GateError(4, "x")) \
                    if p[0]["data"].startswith("0x" + s.hex()) else self.b.call(p[0])
                self.refused(self.request(), 4, msg=sig)
                self.b.override.clear()

    def test_malformed_view_answers(self):
        for bad in (None, "0x00", "0x" + "00" * 33, "zz", 5, [1], {"a": 1}, "0xabc", "0x0g" + "00" * 31, "0X" + "00" * 32):
            with self.subTest(bad=bad):
                self.b.override["eth_call"] = lambda p, bad=bad: bad if int(p[0]["to"], 16) == GATE \
                    else self.b.call(p[0])
                before = self.snap()
                try:
                    code = self.sign(self.request())
                except Exception as e:                            # noqa: BLE001
                    code = f"uncaught {type(e).__name__}"
                self.assertEqual(self.snap(), before)
                self.assertFalse(os.path.exists("sig.json"))
                self.assertEqual(code, 4, f"malformed eth_call answer {bad!r}: {code}")
                self.b.override.clear()

    def test_every_read_at_block_B(self):
        self.a.head, self.b.head = 100, 103
        self.both(classical=SAFE)
        self.assertEqual(self.sign(self.request(classical=SAFE)), 0, self.err)
        self.assertEqual(self.run_main("status", "--dir", self.d), 0, self.err)
        self.type_at_tty("0\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 0, self.err)
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        for e in (self.a, self.b):
            reads = [(m, p) for m, p in e.seen if m in ("eth_call", "eth_getCode")]
            self.assertTrue(reads)
            for m, p in reads:
                self.assertEqual(p[1], {"blockHash": H(98)}, m)
            logs = [p for m, p in e.seen if m == "eth_getLogs"]
            self.assertTrue(logs)
            self.assertTrue(all(p[0]["toBlock"] == hex(98) for p in logs))


# ---------------------------------------------------------------- 4. common_block

class CommonBlock(Base):
    def cb(self, now=NOW):
        return pqsign.common_block((self.UA, self.UB), now)

    def raises(self, code, *words):
        with self.assertRaises(GateError) as cm:
            self.cb()
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        for w in words:
            self.assertIn(w, cm.exception.message)

    def test_agree(self):
        self.assertEqual(self.cb(), (98, H(98)))

    def test_stale_head(self):
        self.a.age = 121
        self.raises(3, "endpoint A", "old")
        self.a.age, self.b.age = 120, 121
        self.raises(3, "endpoint B")
        self.b.age = 120
        self.assertEqual(self.cb(), (98, H(98)))

    def test_head_in_the_future(self):
        # As built: R-ST-3 bounds only how far behind a head may be; a future head is accepted.
        self.a.age = -3600
        self.assertEqual(self.cb(), (98, H(98)))

    def test_one_endpoint_behind(self):
        self.b.head = 99
        self.assertEqual(self.cb(), (97, H(97)))
        self.b.head, self.a.head = 100, 95
        self.assertEqual(self.cb(), (93, H(93)))

    def test_hash_mismatch_at_B(self):
        self.a.hashes[98] = H(98, b"fork")
        self.raises(3, "B = 98")
        self.a.hashes = {}
        self.a.hashes[97] = H(97, b"fork")              # a difference below B does not matter
        self.assertEqual(self.cb(), (98, H(98)))

    def test_hash_case_only_differs(self):
        self.a.hashes[98] = H(98).upper().replace("0X", "0x")
        self.assertEqual(self.cb(), (98, H(98)))

    def test_no_block_B_or_too_low(self):
        self.b.missing.add(98)
        self.raises(3, "endpoint B", "no block")
        self.b.missing = set()
        self.both(head=1)
        self.raises(3)

    def test_lying_head_block(self):
        self.a.override["eth_getBlockByNumber"] = lambda p: dict(self.a.block(int(p[0], 16)) or {}, number=hex(7))
        self.raises(4, "endpoint A")
        self.a.override = {"eth_getBlockByNumber": lambda p: self.a.block(int(p[0], 16) - 1)}
        self.raises(4)
        for bad in (None, "100", 100, "0x", "0x" + "1" * 65):
            self.a.override = {"eth_blockNumber": lambda p, bad=bad: bad}
            self.raises(4)
        self.a.override = {"eth_getBlockByNumber": lambda p: dict(self.a.block(int(p[0], 16)), hash="0x12")}
        self.raises(4)

    def test_failed_endpoint(self):
        for m in ("eth_blockNumber", "eth_getBlockByNumber"):
            self.b.fail = {m}
            self.raises(4)
        self.b.fail = set()

    def test_sign_refusals_from_common_block_write_nothing(self):
        for setup in (lambda: setattr(self.b, "age", 500), lambda: self.b.hashes.__setitem__(98, H(98, b"x")),
                      lambda: self.a.missing.add(98)):
            setup()
            self.refused(self.request(), 3)
            self.a.missing, self.b.hashes, self.b.age = set(), {}, 10
        self.assertFalse(self.state()["stopped"])


# ---------------------------------------------------------------- 5. exit codes, no writes, no secrets

class Exits(Base):
    def test_refusals_write_nothing(self):
        cases = [(self.request("x1.json", deadline=NOW - 1), 1), (self.request("x2.json", deadline=NOW + 7 * DAY + 1), 1),
                 (self.request("x3.json", classical=SAFE), 4), (self.request("x4.json", nonce=3), 4),
                 (self.request("x5.json", calls=[(GATE, gm.selector("addSigner(uint8,bytes,bytes)") + gm.abi_encode(
                     ["uint8", "bytes", "bytes"], [1, self.pub1, b""]))]), 1),
                 (self.request("x6.json", kind="pq-only", op=1), 4)]
        for req, code in cases:
            self.refused(req, code, msg=req)
        os.unlink(self.p("endpoints.json"))
        self.refused(self.request(), 2)

    def test_retired_and_stopped_refuse_before_chain(self):
        self.assertEqual(self.run_main("retire", "--dir", self.d), 0)
        n = len(self.a.seen)
        self.refused(self.request(), 1)
        self.assertEqual(len(self.a.seen), n)

    def test_nothing_secret_printed_or_written(self):
        with open(self.p("secret"), "rb") as f:
            secret = f.read()
        seed, _ = keydir._derive(secret)
        texts = []
        self.add_book(self.pub1)
        d5 = self.fresh("k5")
        self.set_endpoints(self.UA, self.UB, d5)
        self.bind(T.binding(slot=5), d5)
        for argv in (("status", "--dir", self.d), ("show", "--dir", self.d, "--request", self.request("s1.json")),
                     ("sign", "--dir", self.d, "--request", self.request("s2.json"), "--yes"),
                     ("sign", "--dir", self.d, "--request", self.request("s3.json", nonce=9), "--yes"),
                     ("pop", "--dir", d5, "--for", "add")):
            self.run_main(*argv)
            texts += [self.out, self.err]
        for f in ("sig.json", "pop.json"):
            with open(f) as fh:
                texts.append(fh.read())
        blob = "\n".join(texts).lower()
        for s in (secret, seed):
            for form in (s.hex(), s.hex()[:16], s.hex()[-16:]):
                self.assertNotIn(form, blob)
        with open("sig.json", "rb") as fh:
            self.assertNotIn(secret, fh.read())

    def test_retire_json_holds_no_secret(self):
        msg = gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [])
        d = self.fresh("copy")
        with keydir.KeyDir(d) as k:
            k.recover()
            q, sig = k.sign(msg, "action", None, 0, NOW + DAY, 0, False, False)
        tx = "0x" + "aa" * 32
        log = {"address": "0x%040x" % GATE, "topics": [T.T_ACTION, "0x" + "00" * 32],
               "data": "0x" + gm.abi_encode(["bytes32", "uint8[]", "uint32[]"], [b"\x01" * 32, [0], [q]]).hex(),
               "blockNumber": hex(90), "blockHash": H(90), "transactionHash": tx, "logIndex": "0x0", "removed": False}
        for e in (self.a, self.b):
            e.logs = [log]
            e.txs = {tx: {"hash": tx, "to": "0x%040x" % GATE, "from": "0x%040x" % T.SENDER,
                          "input": "0x" + gm.execute_calldata(0, NOW + DAY, [], [(0, sig)]).hex()}}
        self.type_at_tty("retire\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        with open(self.p("secret"), "rb") as f:
            secret = f.read()
        with open("retire.json") as f:
            text = f.read().lower()
        for s in (secret, keydir._derive(secret)[0]):
            self.assertNotIn(s.hex()[:16], text + self.out.lower() + self.err.lower())


# ---------------------------------------------------------------- 6. check_nonce and signer_only_leaves

def _key_call(pub, slot=1):
    return GATE, gm.selector("replaceSignerKey(uint8,bytes,bytes)") + gm.abi_encode(["uint8", "bytes", "bytes"],
                                                                                    [slot, pub, bytes(4)])


class Rules(Base):
    def test_check_nonce(self):
        m = 2 ** 64 - 1                         # each kind its own counter; the other one equal never helps
        for n in (0, 1, m):
            pqsign.check_nonce({"kind": "action", "nonce": n}, {"nonce": n, "pq_nonce": m - n})
            pqsign.check_nonce({"kind": "pq-only", "nonce": n}, {"nonce": m - n, "pq_nonce": n})
        for r, g in ((0, 1), (1, 0), (m, 0), (5, 6), (6, 5)):
            for kind, gate in (("action", {"nonce": g, "pq_nonce": r}), ("pq-only", {"nonce": r, "pq_nonce": g})):
                with self.assertRaises(GateError) as cm:
                    pqsign.check_nonce({"kind": kind, "nonce": r}, gate)
                self.assertEqual(cm.exception.code, 4)

    def test_signer_only_leaves_unit(self):
        kc, tr = gm.Call(GATE, 0, _key_call(self.pub1)[1], 0), gm.Call(TARGET, 0, TRANSFER, 0)
        f = pqsign.signer_only_leaves
        for hp in (False, True):
            self.assertEqual(f({"kind": "action", "_calls": [kc]}, GATE, hp), (True, False))
            self.assertEqual(f({"kind": "action", "_calls": [kc, kc]}, GATE, hp), (True, False))
            self.assertEqual(f({"kind": "action", "_calls": [kc, tr]}, GATE, hp), (False, False))
            self.assertEqual(f({"kind": "action", "_calls": []}, GATE, hp), (False, False))
            self.assertEqual(f({"kind": "action", "_calls": [kc]}, GATE ^ 1, hp), (False, False))
            self.assertEqual(f({"kind": "action", "_calls": [gm.Call(GATE, 1, kc.data, 0)]}, GATE, hp), (False, False))
            self.assertEqual(f({"kind": "pq-only", "op": 2}, GATE, hp), (False, hp))
            self.assertEqual(f({"kind": "pq-only", "op": 1}, GATE, hp), (False, hp))

    def at(self, n, req, code, q=None, d=None):
        d = d or self.fresh(f"at-{n}-{len(os.listdir(self.tmp))}")
        self.set_endpoints(self.UA, self.UB, d)
        self.bind(T.binding(), d)
        self.add_book(self.pub1, d=d)
        if n:
            self.advance(n, d)
        if code:
            self.refused(req, code, d=d)
        else:
            self.assertEqual(self.sign(req, d=d), 0, self.err)
            self.assertEqual(self.sig()["q"], n if q is None else q)
            os.unlink("sig.json")
        return d

    def test_boundaries(self):
        top, start = 1 << 10, (1 << 10) - gm.RESERVED_LEAVES
        key = [_key_call(self.pub1)]
        self.both(classical=SAFE)
        ordinary = self.request("o.json", classical=SAFE)
        keyonly = self.request("k.json", classical=SAFE, calls=key)
        mixed = self.request("m.json", classical=SAFE, calls=key + [(TARGET, TRANSFER)])
        empty = self.request("e.json", classical=SAFE, calls=[])
        op1, op2 = self.request("p1.json", kind="pq-only", op=1), self.request("p2.json", kind="pq-only", op=2)
        # first leaf: everything may use an ordinary leaf, signer-only operations included
        for r in (ordinary, keyonly, mixed, empty, op1, op2):
            self.at(0, r, 0)
        # last ordinary leaf
        for r in (ordinary, mixed, empty):
            self.at(start - 1, r, 0)
        # first reserved leaf: only key-only actions and PQ-only operations
        for r in (ordinary, mixed, empty):
            self.at(start, r, 1)
        for r in (keyonly, op1, op2):
            self.at(start, r, 0)
        self.both(hatch=b"\x01" * 32)
        self.at(start, op2, 0)
        self.at(start, ordinary, 1)
        self.both(hatch=b"\0" * 32)
        # last leaf (PQ-only stops below 2^h - EVICTION_LEAVES, F3-1(a)), then none left
        self.at(top - 1, keyonly, 0)
        for r in (op1, op2):
            self.at(top - 1, r, 1)
        for r in (ordinary, keyonly, op1, op2):
            self.at(top, r, 1)

    def test_reserved_leaf_reached_by_signing(self):
        start = (1 << 10) - gm.RESERVED_LEAVES
        d = self.at(start - 1, self.request(), 0)
        self.both(nonce=1)
        self.refused(self.request("n1.json", nonce=1), 1, d=d)
        self.assertEqual(self.sign(self.request("k1.json", nonce=1, calls=[_key_call(self.pub1)]), d=d), 0, self.err)
        self.assertEqual(self.sig()["q"], start)


# ---------------------------------------------------------------- ruling 4: an earlier output is never replaced

class Ruling4(Base):
    def test_reissue_same_request_with_its_sig_json_present(self):
        req = self.request()
        self.assertEqual(self.sign(req), 0, self.err)
        with open("sig.json", "rb") as f:
            first = f.read()
        for _ in range(2):                                   # re-issue while the read block is before execution
            self.assertEqual(self.sign(req), 0, self.err)
            with open("sig.json", "rb") as f:
                self.assertEqual(f.read(), first)
        self.assertEqual(self.journal_qs(), [0])
        self.both(nonce=1)                                   # read block reached the execution: refused, file kept
        before = self.snap()
        self.assertEqual(self.sign(req), 4)
        self.assertEqual(self.snap(), before)
        with open("sig.json", "rb") as f:
            self.assertEqual(f.read(), first)

    def journal_qs(self, d=None):
        return [x["q"] for x in self.journal(d) if "q" in x]

    def genuine(self):
        """sig.json of this request from a scratch copy of the folder; the real folder is left unused."""
        d = self.fresh("gen")
        self.set_endpoints(self.UA, self.UB, d)
        self.bind(T.binding(), d)
        req = self.request()
        self.assertEqual(self.sign(req, d=d), 0, self.err)
        with open("sig.json", "rb") as f:
            raw = f.read()
        os.unlink("sig.json")
        return req, raw

    def blocked(self, req, msg):
        before = self.snap()
        code = self.sign(req)
        self.assertEqual(code, 1, f"{msg}: {self.err}")
        self.assertEqual(self.snap(), before, msg)
        self.assertEqual(self.state()["next"], 0, msg)

    def test_unusable_sig_json_refused_before_any_leaf(self):
        req, raw = self.genuine()
        src = os.path.join(self.tmp, "real-sig.json")
        with open(src, "wb") as f:
            f.write(raw)
        cases = {"empty": lambda: open("sig.json", "wb").close(),
                 "half": lambda: open("sig.json", "wb").write(raw[:len(raw) // 2]),
                 "not json": lambda: open("sig.json", "w").write("hello"),
                 "json list": lambda: open("sig.json", "w").write("[1]"),
                 "link to this request's own sig": lambda: os.symlink(src, "sig.json"),
                 "dangling link": lambda: os.symlink(os.path.join(self.tmp, "nowhere"), "sig.json"),
                 "folder": lambda: os.mkdir("sig.json")}
        for what, make in cases.items():
            with self.subTest(what=what):
                make()
                self.blocked(req, what)
                (os.rmdir if os.path.isdir("sig.json") and not os.path.islink("sig.json") else os.unlink)("sig.json")
        with open("sig.json", "wb") as f:
            f.write(raw)
        os.chmod("sig.json", 0)
        try:
            self.blocked(req, "unreadable")
        finally:
            os.chmod("sig.json", 0o600)
            os.unlink("sig.json")

    def test_other_key_same_request_refused(self):
        d1 = self.fresh("k1d", "k1")
        self.set_endpoints(self.UA, self.UB, d1)
        self.bind(T.binding(slot=1), d1)
        for e in (self.a, self.b):
            e.signers[1] = self.onchain(self.pub1, 0)
        req = self.request()
        self.assertEqual(self.sign(req, d=d1), 0, self.err)      # another signer's sig.json in the same folder
        self.blocked(req, "another key's signature of this request")

    def test_same_fingerprint_other_leaf_or_gate_refused_before_any_leaf(self):
        """A file naming this request's fingerprint and this key, but not the bytes this run would write
        (another leaf, another signature, another gate field): it must be refused before a leaf is used."""
        req, raw = self.genuine()
        o = json.loads(raw)
        for what, change in (("other leaf", {"q": 7}), ("other gate field", {"gate": "0x%040x" % SAFE}),
                             ("other signature", {"lmsSig": "0x" + "00" * (len(o["lmsSig"]) // 2 - 1)}),
                             ("reformatted", {})):
            with self.subTest(what=what):
                shutil.rmtree(self.d)                            # a fresh, unused folder for each case
                shutil.copytree(os.path.join(self.tpl, "k0"), self.d)
                self.set_endpoints(self.UA, self.UB)
                self.bind(T.binding())
                with open("sig.json", "w") as f:
                    f.write(json.dumps(dict(o, **change)) + ("\n" if change else ""))
                before = self.snap()
                code = self.sign(req)
                after = self.state()
                self.assertEqual(self.snap(), before, f"{what}: a leaf was used, then exit {code}: {self.err}")
                self.assertEqual((code, after["next"]), (1, 0), f"{what}: {self.err}")
                os.unlink("sig.json")

    def test_retire_json_foreign_refused_before_prompt(self):
        with open("retire.json", "w") as f:
            f.write("{}")
        msg = gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [])
        d = self.fresh("copy")
        with keydir.KeyDir(d) as k:
            k.recover()
            q, sig = k.sign(msg, "action", None, 0, NOW + DAY, 0, False, False)
        tx = "0x" + "aa" * 32
        log = {"address": "0x%040x" % GATE, "topics": [T.T_ACTION, "0x" + "00" * 32],
               "data": "0x" + gm.abi_encode(["bytes32", "uint8[]", "uint32[]"], [b"\x01" * 32, [0], [q]]).hex(),
               "blockNumber": hex(90), "blockHash": H(90), "transactionHash": tx, "logIndex": "0x0", "removed": False}
        for e in (self.a, self.b):
            e.logs = [log]
            e.txs = {tx: {"hash": tx, "to": "0x%040x" % GATE, "from": "0x%040x" % T.SENDER,
                          "input": "0x" + gm.execute_calldata(0, NOW + DAY, [], [(0, sig)]).hex()}}
        self.type_at_tty("retire\n")
        before = self.snap()
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 1, self.err)
        self.assertEqual(self.snap(), before)
        self.assertFalse(self.state()["retired"])
        os.unlink("retire.json")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        self.assertTrue(self.state()["retired"])

    def test_tmp_link_not_followed(self):
        """keydir.write_out: a planted sig.json.tmp link (and a stale tmp) is removed, never written through."""
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as f:
            f.write("keep")
        os.symlink(victim, "sig.json.tmp")
        self.assertEqual(self.sign(self.request()), 0, self.err)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.lexists("sig.json.tmp"))
        self.verify(action_msg())

    def test_tmp_link_raced_in_after_unlink(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as f:
            f.write("keep")
        real = os.unlink

        def racing(path, *a, **kw):
            real(path, *a, **kw)
            if str(path).endswith("sig.json.tmp"):
                os.symlink(victim, path)                     # the race: a link appears between unlink and open
        open("sig.json.tmp", "w").close()
        with mock.patch("os.unlink", racing):
            code = self.sign(self.request())
        self.assertEqual(code, 3, self.err)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.exists("sig.json"))
        self.assertEqual(self.journal_qs(), [0])            # leaf journalled; the same request re-issues it
        os.unlink("sig.json.tmp")
        self.assertEqual(self.sign(self.request()), 0, self.err)
        self.verify(action_msg())


# ---------------------------------------------------------------- retest 2: _reissue against KeyDir.sign

class Reissue(Base):
    def journal_qs(self, d=None):
        return [x["q"] for x in self.journal(d) if "q" in x]

    def run_inv(self, *argv, want=None):
        """Any non-zero exit leaves the leaf counter and the journal as they were."""
        st, jr = self.state()["next"], self.journal()
        code = self.run_main(*argv)
        if code != 0:
            self.assertEqual((self.state()["next"], self.journal()), (st, jr), f"{argv} exit {code}: {self.err}")
        if want is not None:
            self.assertEqual(code, want, f"{argv}: {self.err}")
        return code

    def signa(self, req, want=None):
        return self.run_inv("sign", "--dir", self.d, "--request", req, "--yes", want=want)

    def read(self, name):
        with open(name, "rb") as f:
            return f.read()

    def test_sequences(self):
        # pops first (a binding may change while only pops were released)
        self.bind(T.binding(slot=5))
        self.run_inv("pop", "--dir", self.d, "--for", "add", want=0)
        pop = self.read("pop.json")
        self.run_inv("pop", "--dir", self.d, "--for", "add", want=0)                   # re-issue
        self.assertEqual(self.read("pop.json"), pop)
        for e in (self.a, self.b):
            e.signers[5] = self.onchain(self.pub1, 0)
        self.run_inv("pop", "--dir", self.d, "--for", "replace", want=1)               # same message, other file
        self.assertEqual(self.read("pop.json"), pop)
        os.rename("pop.json", "pop-0.json")
        self.bind(T.binding())
        a = self.request("a.json")
        self.signa(a, 0)                                                               # sign after pop
        first = self.read("sig.json")
        self.signa(self.request("a-note.json", note="same message, other note"), 0)   # same message: re-issue
        self.assertEqual(self.read("sig.json"), first)
        self.signa(self.request("a-other.json", deadline=NOW + DAY - 1), 1)            # other message, file there
        self.both(classical=SAFE)
        self.signa(a, 4)                                                               # classical moved: refused
        self.both(classical=0)
        for e in (self.a, self.b):                                                     # pop after sign
            e.signers[0] = self.onchain(T.other_key(self.pub0), 0)
        self.run_inv("pop", "--dir", self.d, "--for", "replace", want=0)
        for e in (self.a, self.b):
            e.signers[0] = self.onchain(self.pub0, 0)
        self.signa(a, 1)                                                               # sig.json there, a not last
        self.move_sig(0)
        self.signa(a, 1)                                                               # KeyDir: signed below next
        self.assertEqual(self.journal_qs(), [0, 1, 2])

    def test_stop_restart_retire(self):
        a = self.request()
        self.signa(a, 0)
        first = self.read("sig.json")
        self.b.signers[0] = self.onchain(self.pub0, 4)
        self.signa(a, 3)
        self.b.signers[0] = self.onchain(self.pub0, 0)
        self.signa(a, 3)                                                               # stopped
        self.type_at_tty("0\n")
        self.run_inv("restart", "--dir", self.d, want=0)
        self.signa(a, 0)
        self.assertEqual(self.read("sig.json"), first)
        self.run_inv("retire", "--dir", self.d, want=0)
        self.signa(a, 1)
        os.unlink("sig.json")
        self.signa(a, 1)
        self.assertEqual(self.journal_qs(), [0])

    def test_reserved_range_reissue(self):
        start = (1 << 10) - gm.RESERVED_LEAVES
        self.add_book(self.pub1)
        self.advance(start)
        self.both(classical=SAFE, hatch=b"\x01" * 32)
        k = self.request("k.json", classical=SAFE, calls=[_key_call(self.pub1)])
        self.signa(k, 0)
        self.assertEqual(self.sig()["q"], start)
        self.signa(k, 0)
        self.move_sig(0)
        self.both(nonce=1)                                                             # pqNonce stays 0
        op2 = self.request("p2.json", kind="pq-only", op=2, nonce=0)
        self.signa(op2, 0)
        self.both(hatch=b"\0" * 32)                                                    # hatch gone: re-issue still
        self.signa(op2, 0)
        self.assertEqual(self.journal_qs()[-2:], [start, start + 1])

    def test_hsm_backend_never_reissues(self):
        a = self.request()
        self.signa(a, 0)
        real = keydir.KeyDir.key
        with mock.patch.object(keydir.KeyDir, "key", lambda kd: dict(real(kd), backend="hsm", adapter="/x")), \
                mock.patch.object(keydir.KeyDir, "_adapter", side_effect=AssertionError("module asked")):
            self.signa(a, 1)                                     # sig.json there and no re-issue: refused first
        self.assertEqual(self.journal_qs(), [0])

    def test_file_appearing_after_the_check_is_kept(self):
        """N2: a different sig.json that appears between the check and the write is never replaced (exit 3)."""
        real = keydir.KeyDir.sign

        def sign_then_plant(kd, *a):
            r = real(kd, *a)
            with open("sig.json", "w") as f:
                f.write("someone else's")
            return r
        with mock.patch.object(keydir.KeyDir, "sign", sign_then_plant):
            code = self.sign(self.request())
        self.assertEqual(code, 3, self.err)
        self.assertEqual(self.read("sig.json"), b"someone else's")
        os.unlink("sig.json")
        self.signa(self.request(), 0)                            # the same request then re-issues it
        self.verify(action_msg())

    def test_malformed_log_and_tx_hex(self):
        """N1: odd or non-hex log data and transaction input are a failed read (exit 4), never a traceback."""
        tx = "0x" + "aa" * 32
        for field, bad in (("data", "0xabc"), ("data", "0xzz"), ("input", "0xabc"), ("input", "0x0g")):
            with self.subTest(field=field, bad=bad):
                log = {"address": "0x%040x" % GATE, "topics": [T.T_ACTION, "0x" + "00" * 32],
                       "data": "0x" + gm.abi_encode(["bytes32", "uint8[]", "uint32[]"], [b"\x01" * 32, [0], [0]]).hex(),
                       "blockNumber": hex(90), "blockHash": H(90), "transactionHash": tx, "logIndex": "0x0",
                       "removed": False}
                txo = {"hash": tx, "to": "0x%040x" % GATE, "from": "0x%040x" % T.SENDER, "input": "0x"}
                (log if field == "data" else txo)[field] = bad
                for e in (self.a, self.b):
                    e.logs, e.txs = [log], {tx: txo}
                before = self.snap()
                try:
                    code = self.run_main("check-consumed", "--dir", self.d)
                except Exception as e:                                    # noqa: BLE001
                    code = f"uncaught {type(e).__name__}"
                self.assertIn(code, (4, 1), f"{field}={bad}: {code}")
                self.assertEqual(self.snap(), before)
                self.assertFalse(self.state()["retired"])


# ---------------------------------------------------------------- retest 3: write_out by hard link, F1, F3

import errno  # noqa: E402

REAL_LINK = os.link


class WriteOut(Base):
    def journal_qs(self, d=None):
        return [x["q"] for x in self.journal(d) if "q" in x]

    def checked(self, *argv, d=None):
        """Run; any 'nothing signed' or 'No new leaf used' text must be true: no leaf added."""
        st, jr = self.state(d)["next"], self.journal(d)
        code = self.run_main(*argv)
        text = self.err.lower()
        if "no new leaf used" in text or "nothing signed" in text:
            self.assertEqual((self.state(d)["next"], self.journal(d)), (st, jr), f"{argv}: {self.err}")
        return code

    def signc(self, req, d=None):
        return self.checked("sign", "--dir", d or self.d, "--request", req, "--yes", d=d)

    def plant(self, kind):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as f:
            f.write("keep")
        if kind == "file":
            with open("sig.json", "w") as f:
                f.write("planted")
        elif kind == "link":
            os.symlink(victim, "sig.json")
        else:
            os.symlink(os.path.join(self.tmp, "nowhere"), "sig.json")

    def planted_intact(self, kind):
        with open(os.path.join(self.tmp, "victim")) as f:
            self.assertEqual(f.read(), "keep")
        if kind == "file":
            with open("sig.json") as f:
                self.assertEqual(f.read(), "planted")
        else:
            self.assertTrue(os.path.islink("sig.json"))
            self.assertEqual(os.readlink("sig.json"), os.path.join(self.tmp, "victim" if kind == "link" else "nowhere"))

    def recover_after_3(self, req):
        self.assertIn("move sig.json away, then run the same request again", self.err)
        self.assertFalse(os.path.lexists("sig.json.tmp"))
        self.assertEqual(self.journal_qs(), [0])
        os.rename("sig.json", "planted-away")                    # what the user is told to do
        self.assertEqual(self.signc(req), 0, self.err)
        self.verify(action_msg())
        self.assertEqual(self.journal_qs(), [0])
        self.assertFalse(os.path.lexists("sig.json.tmp"))

    def test_entry_appears_in_the_window(self):
        real_write_out = keydir.write_out
        for moment in ("after _release's read", "just before os.link"):
            for kind in ("file", "link", "dangling"):
                with self.subTest(moment=moment, kind=kind):
                    shutil.rmtree(self.d)
                    shutil.copytree(os.path.join(self.tpl, "k0"), self.d)
                    self.set_endpoints(self.UA, self.UB)
                    self.bind(T.binding())
                    for n in ("sig.json", "planted-away", os.path.join(self.tmp, "victim")):
                        if os.path.lexists(n):
                            os.unlink(n)
                    req = self.request()
                    if moment == "after _release's read":
                        patch = mock.patch("keydir.write_out", lambda p, d, k=kind: (self.plant(k), real_write_out(p, d)))
                    else:
                        patch = mock.patch("os.link", lambda a, b, k=kind: (self.plant(k), REAL_LINK(a, b)))
                    with patch:
                        self.assertEqual(self.signc(req), 3, self.err)
                    self.planted_intact(kind)
                    self.recover_after_3(req)

    def test_link_planted_at_the_temp_name(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as f:
            f.write("keep")
        real_write_private = keydir.store.write_private

        def wp(path, data, how=os.O_TRUNC):
            if path.endswith(".tmp"):
                os.symlink(victim, path)                         # raced in after write_out's unlink
            return real_write_private(path, data, how)
        req = self.request()
        with mock.patch.object(keydir.store, "write_private", wp):
            self.assertEqual(self.signc(req), 3, self.err)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.lexists("sig.json"))
        self.assertEqual(self.journal_qs(), [0])
        self.assertIn("move sig.json away", self.err)
        self.assertEqual(self.signc(req), 0, self.err)           # the rerun removes the planted temp link
        self.verify(action_msg())
        with open(victim) as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.lexists("sig.json.tmp"))

    def test_link_errors_other_than_no_links_never_fall_back(self):
        for err in (errno.EXDEV, errno.EACCES, errno.EMLINK, errno.ENOENT, errno.EIO, errno.EEXIST, errno.EROFS):
            with self.subTest(errno=errno.errorcode[err]):
                for n in ("sig.json",):
                    if os.path.lexists(n):
                        os.unlink(n)
                shutil.rmtree(self.d)
                shutil.copytree(os.path.join(self.tpl, "k0"), self.d)
                self.set_endpoints(self.UA, self.UB)
                self.bind(T.binding())
                req = self.request()
                with mock.patch("os.link", side_effect=OSError(err, os.strerror(err))):
                    self.assertEqual(self.signc(req), 3, self.err)
                self.assertFalse(os.path.lexists("sig.json"), "the fallback was taken")
                self.assertFalse(os.path.lexists("sig.json.tmp"))
                self.assertEqual(self.journal_qs(), [0])
                self.assertEqual(self.signc(req), 0, self.err)
                self.assertEqual(self.journal_qs(), [0])

    def no_links(self, err=errno.EPERM, before=None):
        def link(a, b):
            if before:
                before()
            raise OSError(err, os.strerror(err))
        return mock.patch("os.link", link)

    def test_no_hard_links_route(self):
        for err in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP):
            with self.subTest(errno=errno.errorcode[err]):
                if os.path.lexists("sig.json"):
                    os.unlink("sig.json")
                shutil.rmtree(self.d)
                shutil.copytree(os.path.join(self.tpl, "k0"), self.d)
                self.set_endpoints(self.UA, self.UB)
                self.bind(T.binding())
                with self.no_links(err):
                    self.assertEqual(self.signc(self.request()), 0, self.err)
                self.verify(action_msg())
                self.assertEqual(os.stat("sig.json").st_mode & 0o777, 0o600)
                self.assertFalse(os.path.lexists("sig.json.tmp"))
        for kind in ("file", "link", "dangling"):                 # something at the path: never replaced or followed
            with self.subTest(kind=kind):
                for n in ("sig.json", "planted-away", os.path.join(self.tmp, "victim")):
                    if os.path.lexists(n):
                        os.unlink(n)
                shutil.rmtree(self.d)
                shutil.copytree(os.path.join(self.tpl, "k0"), self.d)
                self.set_endpoints(self.UA, self.UB)
                self.bind(T.binding())
                req = self.request()
                with self.no_links(before=lambda k=kind: self.plant(k)):
                    self.assertEqual(self.signc(req), 3, self.err)
                self.planted_intact(kind)
                self.recover_after_3(req)

    def test_no_hard_links_write_fails_half_way(self):
        real_write_private = keydir.store.write_private

        def wp(path, data, how=os.O_TRUNC):
            if not path.endswith(".tmp"):
                real_write_private(path, data[:len(data) // 2], how)
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_write_private(path, data, how)
        req = self.request()
        with self.no_links(), mock.patch.object(keydir.store, "write_private", wp):
            self.assertEqual(self.signc(req), 3, self.err)
        self.assertTrue(os.path.exists("sig.json"))               # the short file is left (stated: not atomic)
        self.assertFalse(os.path.lexists("sig.json.tmp"))
        self.assertEqual((self.journal_qs(), self.state()["next"]), ([0], 1))
        self.assertEqual(self.signc(req), 1, self.err)            # the rerun refuses it, no new leaf
        self.assertIn("No new leaf used", self.err)
        self.assertEqual((self.journal_qs(), self.state()["next"]), ([0], 1))
        os.rename("sig.json", "short-away")
        self.assertEqual(self.signc(req), 0, self.err)
        self.verify(action_msg())
        self.assertEqual(self.journal_qs(), [0])

    def test_refusal_texts_are_true(self):
        req = self.request()
        os.symlink(os.path.join(self.tmp, "x"), "sig.json")       # new-leaf path, _read_out
        self.assertEqual(self.signc(req), 1)
        self.assertIn("No new leaf used", self.err)
        os.unlink("sig.json")
        self.assertEqual(self.signc(req), 0, self.err)
        os.unlink("sig.json")
        os.symlink(os.path.join(self.tmp, "x"), "sig.json")       # re-issue path, _read_out inside _release
        self.assertEqual(self.signc(req), 1)
        os.unlink("sig.json")
        with open("sig.json", "w") as f:                          # re-issue path, _taken
            f.write("other")
        self.assertEqual(self.signc(req), 1)
        os.unlink("sig.json")
        self.type_at_tty("no\n")
        self.assertEqual(self.checked("sign", "--dir", self.d, "--request", req), 5)
        self.both(nonce=1)
        with open("sig.json", "w") as f:
            f.write("other")
        self.assertEqual(self.signc(self.request("b.json", nonce=1)), 1)   # new leaf refused before the chain
        self.assertEqual(self.journal_qs(), [0])


class Hardware(Base):
    def setUp(self):
        super().setUp()
        self.fake = os.path.join(self.tmp, "fake-hsm")
        os.mkdir(self.fake)
        with open(os.path.join(self.fake, "mode"), "w") as f:
            f.write("ok")
        adapter = os.path.join(self.tmp, "adapter.sh")
        with open(adapter, "w") as f:
            f.write(f'#!/bin/sh\nexec "{sys.executable}" "{os.path.join(HERE, "test_keydir.py")}" fake-adapter\n')
        os.chmod(adapter, 0o700)
        self.h = os.path.join(self.tmp, "hsm")
        p = mock.patch.dict(os.environ, {"FAKE_HSM": self.fake, "FAKE_KEYDIR": self.h})
        p.start()
        self.addCleanup(p.stop)
        with keydir.KeyDir(self.h) as k:
            key = k.create(6, "hsm", adapter)
        self.hpub = bytes.fromhex(key["publicKey"][2:])
        self.set_endpoints(self.UA, self.UB, self.h)
        self.bind(T.binding(), self.h)
        for e in (self.a, self.b):
            e.signers[0] = self.onchain(self.hpub, 0)

    def counter(self):
        with open(os.path.join(self.fake, "counter")) as f:
            return int(f.read())

    def test_hsm_exit_3_text_and_no_second_leaf(self):
        req = self.request()
        with mock.patch("os.link", lambda a, b: (open(b, "w").write("planted"), REAL_LINK(a, b))):
            self.assertEqual(self.sign(req, d=self.h), 3, self.err)
        self.assertIn("a hardware module cannot re-issue it (R-ST-7): the leaf is spent", self.err)
        self.assertNotIn("run the same request again", self.err)
        with open("sig.json") as f:
            self.assertEqual(f.read(), "planted")
        self.assertEqual(self.counter(), 1)
        jr = self.journal(self.h)
        self.assertEqual([x["q"] for x in jr], [0])
        self.assertEqual(self.sign(req, d=self.h), 1, self.err)   # file still there: refused
        os.rename("sig.json", "away")
        self.assertEqual(self.sign(req, d=self.h), 1, self.err)   # moved: KeyDir refuses, the module is not asked
        self.assertIn("already signed", self.err)
        self.assertEqual(self.counter(), 1)
        self.assertEqual(self.journal(self.h), jr)
        self.assertFalse(os.path.exists("sig.json"))


# ---------------------------------------------------------------- the crash hook is not in the environment

POINTS = ("W2", "W3", "W4-torn", "W4", "W5", "W6", "W7-tmp")


class Environment(Base):
    def test_env_crash_variable_ignored(self):
        """PQGATE_TEST_CRASH (and the old signer's PQ_SIGNER_TEST_CRASH) set to every point: sign and pop finish."""
        for point in POINTS:
            with self.subTest(point=point):
                d = self.fresh("e-" + point)
                self.set_endpoints(self.UA, self.UB, d)
                self.bind(T.binding(slot=5), d)
                cwd = os.path.join(self.tmp, "ecwd-" + point)
                os.mkdir(cwd)
                env = {"PQGATE_TEST_CRASH": point, "PQ_SIGNER_TEST_CRASH": point}
                p = self.child(["pop", "--dir", d, "--for", "add"], cwd, env)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.bind(T.binding(), d)
                p = self.child(["sign", "--dir", d, "--request", self.request(f"e-{point}.json"), "--yes"], cwd, env)
                self.assertEqual(p.returncode, 0, p.stderr)
                for name in ("pop.json", "sig.json"):
                    self.assertTrue(os.path.exists(os.path.join(cwd, name)))
                    self.assertFalse(os.path.lexists(os.path.join(cwd, name + ".tmp")))
                self.assertEqual([x["q"] for x in self.journal(d) if "q" in x], [0, 1])

    def test_no_environment_read_in_the_signer(self):
        """Source check: neither pqsign.py nor keydir.py nor store.py reads the environment. The two run end to end
        above with the old variables set."""
        pat = re.compile(r"os\.environ|getenv|environb")
        for name in ("pqsign.py", "keydir.py"):
            with open(os.path.join(HERE, name)) as f:
                code = [x for x in f.read().splitlines() if not x.lstrip().startswith("#")]
            self.assertEqual([x for x in code if pat.search(x)], [], name)
        import store
        with open(store.__file__) as f:
            reads = [x.strip() for x in f.read().splitlines() if pat.search(x)]
        self.assertEqual(reads, [])


if __name__ == "__main__":
    unittest.main()
