# SPDX-License-Identifier: Apache-2.0
"""net.py and the scanner transports on it (probe review P1, P5). Fakes at the opener level (protocol handlers that
answer without a socket); a socket guard refuses any real connection."""
import email.message
import io
import json
import os
import socket
import tempfile
import unittest
import urllib.request
import urllib.response
from unittest import mock

import btc
import logsource
import net
import rpc
import value

ATTEMPTS = []
_saved = {}


LOCAL = set()          # (127.0.0.1, port) of this file's own loopback servers: the only addresses allowed


def _connect(sock, address):
    if tuple(address[:2]) in LOCAL:
        return _saved["connect"](sock, address)
    ATTEMPTS.append(1)
    raise ConnectionRefusedError("socket guard: no test may connect")


def _create(address, *a, **k):
    if tuple(address[:2]) in LOCAL:
        return _saved["create"](address, *a, **k)
    ATTEMPTS.append(1)
    raise ConnectionRefusedError("socket guard: no test may connect")


def setUpModule():
    _saved.update(connect=socket.socket.connect, create=socket.create_connection, log=net.LOG,
                  logdir=tempfile.TemporaryDirectory())
    socket.socket.connect, socket.create_connection = _connect, _create
    net.LOG = os.path.join(_saved["logdir"].name, "requests.log")     # the fakes' requests are logged too


def tearDownModule():
    socket.socket.connect, socket.create_connection = _saved["connect"], _saved["create"]
    net.LOG = _saved["log"]
    _saved["logdir"].cleanup()


SEEN = []


def reply(req, code=200, body=b'{"ok": 1}', location=None):
    SEEN.append(req)
    h = email.message.Message()
    if location:
        h["Location"] = location
    r = urllib.response.addinfourl(io.BytesIO(body), h, req.full_url, code)
    r.msg = "fake"
    return r


class FakeHTTPS(urllib.request.HTTPSHandler):
    no_socket = True

    answer = staticmethod(reply)

    def https_open(self, req):
        return FakeHTTPS.answer(req)


class FakeHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return FakeHTTPS.answer(req)


KEYED = "https://node.example.test/v3/SECRETKEY?apikey=SECRET2"

# every scanner transport, as its callers use it: (name, call)
TRANSPORTS = [
    ("rpc.http_post", lambda u: rpc.http_post(u, [{"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"}], 5)),
    ("btc.http_get", lambda u: btc.http_get(u)),
    ("logsource.http_get", lambda u: logsource.http_get(u)),
    ("value.http_get", lambda u: value.http_get(u)),
]


class Base(unittest.TestCase):
    def setUp(self):
        SEEN.clear()
        FakeHTTPS.answer = staticmethod(reply)
        p = mock.patch.object(net, "EXTRA_HANDLERS", [FakeHTTPS, FakeHTTP])
        p.start()
        self.addCleanup(p.stop)


class Net(Base):
    def test_fetch_get_and_post(self):
        self.assertEqual(net.fetch("https://node.example.test/x"), {"ok": 1})
        self.assertEqual(net.fetch("https://node.example.test/x", [{"id": 1}]), {"ok": 1})
        req = SEEN[-1]
        self.assertEqual((req.get_method(), req.get_header("User-agent")), ("POST", net.USER_AGENT))
        self.assertEqual(json.loads(req.data), [{"id": 1}])

    def test_redirect_refused(self):
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, 302, b"", "https://elsewhere.example.test/"))
        with self.assertRaisesRegex(net.NetError, "HTTPError 302"):
            net.fetch("https://node.example.test/x", [{"id": 1}])
        self.assertEqual([r.host for r in SEEN], ["node.example.test"])     # never followed

    def test_environment_proxy_not_used(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example.test:3128",
                                          "https_proxy": "http://proxy.example.test:3128"}):
            net.fetch("https://node.example.test/x")
            self.assertFalse(SEEN[-1].has_proxy())
            self.assertEqual(SEEN[-1].host, "node.example.test")
            urllib.request.build_opener(FakeHTTPS).open("https://node.example.test/x").close()   # the default would
            self.assertEqual(SEEN[-1].host, "proxy.example.test:3128")

    def test_schemes(self):
        for u in ("file:///etc/passwd", "ftp://node.example.test/x", "data:,{}", "http://node.example.test/x",
                  "http://10.0.0.1/x", "node.example.test", "https:///nohost"):
            with self.assertRaises(net.NetError, msg=u):
                net.fetch(u)
        self.assertEqual(SEEN, [])
        for u in ("http://127.0.0.1:8545", "http://[::1]:8545"):
            self.assertEqual(net.fetch(u, [{"id": 1}]), {"ok": 1}, u)

    def test_user_part_backslash_and_names_refused(self):          # confirm read N2, N3
        for u in ("https://user@node.example.test/", "https://user:pw@node.example.test/",
                  "http://evil.example@127.0.0.1/", "http://127.0.0.1\\@evil.example/",
                  "https://node.example.test\\x", "http://localhost:8545/", "http://localhost.evil.example/",
                  "https://node.example.test/a@b?q=c@d",       # X-NET-2 X1: an @ anywhere, path and query too
                  "https://node.example.test/a b", "https://node.example.test/\x7f", "https://n\u00f6de.example.test/"):
            with self.assertRaises(net.NetError, msg=u):
                net.fetch(u)
        self.assertEqual(SEEN, [])

    def test_slow_drip_hits_the_total_limit(self):                 # confirm read N1: a local socket pair, no network
        import http.client
        import threading
        import time
        body = b'"' + b"a" * 60 + b'"'
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        stop = threading.Event()

        def server():
            b.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body))
            for i in range(len(body) // 2):          # half the body, one byte at a time, then nothing more
                if stop.wait(0.02):
                    return
                try:
                    b.sendall(body[i:i + 1])
                except OSError:
                    return
            stop.wait()
        threading.Thread(target=server, daemon=True).start()
        self.addCleanup(stop.set)

        def drip(req):
            SEEN.append(req)
            a.settimeout(0.5)        # above the patched total: only the total limit can end this read first
            r = http.client.HTTPResponse(a)
            r.begin()
            r.url, r.msg = req.full_url, r.reason
            return r
        FakeHTTPS.answer = staticmethod(drip)
        with mock.patch.object(net, "TOTAL_SECONDS", 0.2):
            with self.assertRaisesRegex(net.NetError, r"^node\.example\.test: reply took over 0\.2s$"):
                net.fetch("https://node.example.test/v1/KEY")

    def test_oversized_reply_is_an_error(self):
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, body=b'"' + b"a" * 300 + b'"'))
        with self.assertRaisesRegex(net.NetError, "over 100 bytes"):
            net.fetch("https://node.example.test/x", max_bytes=100)
        self.assertEqual(net.fetch("https://node.example.test/x", max_bytes=400), "a" * 300)

    def test_total_time_limit(self):
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, body=b"[" + b"1," * 70000 + b"1]"))
        clock = iter(range(0, 1000, 30))
        with mock.patch.object(net.time, "monotonic", lambda: next(clock)):
            with self.assertRaisesRegex(net.NetError, "took over"):
                net.fetch("https://node.example.test/x", total=60)

    def test_errors_name_the_host_only(self):
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, 500, b"oops"))
        for u in (KEYED, KEYED.replace("https", "gopher")):
            with self.assertRaises(net.NetError) as cm:
                net.fetch(u)
            self.assertNotIn("SECRET", str(cm.exception))
            self.assertIn("node.example.test", str(cm.exception))
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, body=b"not json"))
        with self.assertRaisesRegex(net.NetError, "not JSON"):
            net.fetch(KEYED)


class WholeRequestDeadline(unittest.TestCase):
    """Confirm read 2, R1: one deadline from before connect to the last byte, headers included."""

    def drip_server(self, head, gap=0.02):
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]
        LOCAL.add(("127.0.0.1", port))
        self.addCleanup(LOCAL.discard, ("127.0.0.1", port))
        done, stop = threading.Event(), threading.Event()
        self.addCleanup(stop.set)

        def serve():
            conn, _ = srv.accept()
            with conn:
                try:
                    conn.recv(65536)
                    for i in range(len(head)):
                        if stop.wait(gap):
                            return
                        conn.sendall(head[i:i + 1])
                    done.set()
                    conn.sendall(b'{"ok": 1}')
                except OSError:
                    return
        threading.Thread(target=serve, daemon=True).start()
        return "http://127.0.0.1:%d/v1/KEY" % port, done

    def test_dripped_headers_end_at_the_deadline(self):
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nX-Pad: " + b"p" * 60 + b"\r\n\r\n"   # ~2 s of drip
        url, done = self.drip_server(head)
        with mock.patch.object(net, "TOTAL_SECONDS", 0.3):
            with self.assertRaises(net.NetError) as cm:
                net.fetch(url, timeout=1)      # each byte comes well inside the per-read timeout
        self.assertEqual(str(cm.exception), "127.0.0.1: reply took over 0.3s")
        self.assertFalse(done.is_set(), "the request ended while the headers were still arriving")

    def test_fast_request_leaves_no_timer(self):
        import threading
        url, _ = self.drip_server(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", gap=0)
        self.assertEqual(net.fetch(url), {"ok": 1})
        self.assertEqual([t for t in threading.enumerate() if isinstance(t, threading.Timer)], [])

    def test_off_the_main_thread(self):
        import threading
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nX-Pad: " + b"p" * 60 + b"\r\n\r\n"
        url, done = self.drip_server(head)
        got = []

        def worker():
            try:
                net.fetch(url, timeout=1, total=0.3)
            except net.NetError as exc:
                got.append(str(exc))
        t = threading.Thread(target=worker)
        t.start()
        t.join(5)
        self.assertEqual(got, ["127.0.0.1: reply took over 0.3s"])
        self.assertFalse(done.is_set())

    def test_timer_that_fails_to_start_leaves_no_watch(self):     # confirm read 3, L2
        def broken(self):
            raise RuntimeError("can't start new thread (made up)")
        with mock.patch.object(net.threading.Timer, "start", broken):
            with self.assertRaises(RuntimeError):
                with net.deadline(1, "node.example.test"):
                    pass
        self.assertIsNone(getattr(net._local, "watch", None))

    def test_non_string_url_refused(self):
        for u in (None, 7, b"https://node.example.test/", ["https://node.example.test/"]):
            with self.assertRaisesRegex(net.NetError, "^refused: not a URL$"):
                net.fetch(u)
            with self.assertRaisesRegex(net.NetError, "^refused: not a URL$"):
                net.check_url(u)


class ScannerTransports(Base):
    """Step 2: rpc.py, btc.py, logsource.py, value.py all send through net.py."""

    def test_each_refuses_redirect_proxy_file_oversize(self):
        for name, call in TRANSPORTS:
            with self.subTest(name):
                SEEN.clear()
                FakeHTTPS.answer = staticmethod(lambda req: reply(req, 301, b"", "https://elsewhere.example.test/"))
                with self.assertRaises(Exception):
                    call("https://node.example.test/x")
                self.assertEqual([r.host for r in SEEN], ["node.example.test"])
                FakeHTTPS.answer = staticmethod(reply)
                with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example.test:3128",
                                                  "https_proxy": "http://proxy.example.test:3128"}):
                    self.assertEqual(call("https://node.example.test/x"), {"ok": 1})
                    self.assertFalse(SEEN[-1].has_proxy())
                    self.assertEqual(SEEN[-1].get_header("User-agent"), net.USER_AGENT)
                n = len(SEEN)
                with self.assertRaises(Exception):
                    call("file:///etc/hosts")
                self.assertEqual(len(SEEN), n)
                with mock.patch.object(net, "MAX_BYTES", 5):
                    with self.assertRaises(Exception):
                        call("https://node.example.test/x")
                self.assertEqual(call("http://127.0.0.1:8545"), {"ok": 1})
                with self.assertRaises(Exception) as cm:
                    FakeHTTPS.answer = staticmethod(lambda req: reply(req, 503, b""))
                    call(KEYED)
                self.assertNotIn("SECRET", str(cm.exception))

    def test_rpc_rotates_past_a_refused_endpoint(self):
        r = rpc.Rpc(endpoints=["file:///etc/hosts", "https://node.example.test/"], pause=0)
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, body=json.dumps(
            [{"jsonrpc": "2.0", "id": 0, "result": "0x1"}]).encode()))
        self.assertEqual(r.send([("eth_chainId", [])]), ["0x1"])

    def test_okx_default_opener(self):
        FakeHTTPS.answer = staticmethod(lambda req: reply(req, 302, b"", "https://elsewhere.example.test/"))
        with self.assertRaises(net.NetError):
            btc.okx_rows("https://por.example.test/por.zip")
        with self.assertRaises(net.NetError):
            btc.okx_rows("file:///etc/hosts")
        self.assertEqual([r.host for r in SEEN], ["por.example.test"])


class LiveReadsOff(unittest.TestCase):
    """No host but loopback is asked unless an entry point called allow_live(LOG) (or a no_socket handler is in);
    every request that is let through is first written to the request log."""

    class PlainFake(urllib.request.BaseHandler):
        """Answers https without a socket, but is no HTTPSHandler, so it does not lift the guard by itself. Records
        the request log as it stands when the request reaches it."""
        handler_order = 100                       # ahead of net's own https handler
        log_seen = []

        def https_open(self, req):
            with open(net.LOG) as f:
                self.log_seen.append(f.read())
            return reply(req)

    def setUp(self):
        SEEN.clear()
        self.PlainFake.log_seen.clear()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.log = os.path.join(d.name, "requests.log")
        for name, v in (("_live", False), ("LOG", None)):
            p = mock.patch.object(net, name, v)
            p.start()
            self.addCleanup(p.stop)

    def test_public_host_refused_without_a_socket(self):
        before = len(ATTEMPTS)
        with mock.patch.object(net, "EXTRA_HANDLERS", []):
            for u in ("https://node.example.test/v1/KEY", "https://8.8.8.8/"):
                with self.assertRaisesRegex(net.NetError, "live reads are off") as cm:
                    net.fetch(u, [{"id": 1}])
                self.assertNotIn("KEY", str(cm.exception))
        self.assertEqual(len(ATTEMPTS), before)
        self.assertFalse(os.path.exists(self.log))

    def test_loopback_still_works(self):
        url, _ = WholeRequestDeadline.drip_server(self, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", gap=0)
        with mock.patch.object(net, "EXTRA_HANDLERS", []):
            self.assertEqual(net.fetch(url), {"ok": 1})
        self.assertFalse(os.path.exists(self.log))          # loopback is not logged, and needs no log

    def test_switch_on_logs_before_the_request_leaves(self):
        before = len(ATTEMPTS)
        url = "https://node.example.test/rpc/PATHKEY?apikey=QUERYSECRET"
        calls = [{"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": ["0xPARAMSECRET", "latest"]},
                 {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"data": "0xPARAMSECRET"}]}]
        with mock.patch.object(net, "EXTRA_HANDLERS", [self.PlainFake]):
            with self.assertRaisesRegex(net.NetError, "live reads are off"):
                net.fetch(url, calls)
            self.assertEqual(SEEN, [])
            net.allow_live(self.log)
            self.assertEqual(net.fetch(url, calls), {"ok": 1})
        self.assertEqual([r.host for r in SEEN], ["node.example.test"])
        self.assertEqual(len(ATTEMPTS), before)
        seen = self.PlainFake.log_seen[0].splitlines()[-1].split()
        self.assertEqual(seen[2:], ["send", "node.example.test", "POST", "rpc=eth_getBalance,eth_call"])
        with open(self.log) as f:
            lines = f.read().splitlines()
        self.assertEqual([ln.split()[2:] for ln in lines[2:]], [["status", "200"], ["read", "9", "bytes"]])
        self.assertTrue(all(ln.split()[1] == seen[1] for ln in lines[2:]))       # same request id
        self.assertRegex(lines[1].split()[0], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        text = "\n".join(lines)
        for secret in ("QUERYSECRET", "PARAMSECRET", "apikey", "latest", "PATHKEY"):
            self.assertNotIn(secret, text)

    def test_unwritable_log_means_nothing_is_sent(self):
        with mock.patch.object(net, "EXTRA_HANDLERS", [self.PlainFake]):
            with self.assertRaisesRegex(net.NetError, "request log not writable"):
                net.allow_live(os.path.join(self.log, "no-such-dir", "requests.log"))
            self.assertFalse(net.is_live())                   # a failed switch leaves it off
            net.allow_live(self.log)
            os.remove(self.log)
            os.mkdir(self.log)                                # the log path is now a directory
            with self.assertRaisesRegex(net.NetError, "request log not writable"):
                net.fetch("https://node.example.test/x")
        self.assertEqual(SEEN, [])

    def test_no_socket_handler_is_logged_the_same_way(self):
        net.LOG = self.log
        with mock.patch.object(net, "EXTRA_HANDLERS", [FakeHTTPS]):
            self.assertEqual(net.fetch("https://node.example.test/x"), {"ok": 1})
            net.LOG = None
            with self.assertRaisesRegex(net.NetError, "no request log"):
                net.fetch("https://node.example.test/x")
        self.assertEqual(len(SEEN), 1)
        with open(self.log) as f:
            self.assertEqual(f.read().splitlines()[0].split()[2:], ["send", "node.example.test", "GET", "/x"])

    def test_the_flag(self):
        import argparse
        ap = argparse.ArgumentParser()
        net.add_live_flag(ap)
        net.apply_live(ap.parse_args([]))
        self.assertFalse(net.is_live())
        self.assertEqual(net.take_live_flag(["a", "b"]), ["a", "b"])
        self.assertFalse(net.is_live())
        self.assertEqual(net.take_live_flag(["a", "--live", self.log, "b"]), ["a", "b"])
        self.assertTrue(net.is_live())
        self.assertEqual(net.LOG, self.log)

    def test_the_old_variable_is_read_nowhere(self):
        old = "PQ_" + "LIVE_READS"
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        hits = []
        for top in ("exposure-scanner", "attestation", "tracker", "index"):
            for d, _, files in os.walk(os.path.join(root, top)):
                for f in files:
                    if f.endswith(".py"):
                        with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
                            if old in fh.read():
                                hits.append(os.path.join(d, f))
        self.assertEqual(hits, [])

    def test_https_handler_without_the_mark_does_not_lift_it(self):
        class Unmarked(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return reply(req)

        class Truthy(Unmarked):
            no_socket = 1                             # truthy but not True

        class Inherits(urllib.request.HTTPSHandler):  # its https_open would open a real socket
            pass
        before = len(ATTEMPTS)
        for handler in (Unmarked, Truthy, Inherits):
            with self.subTest(handler=handler.__name__), mock.patch.object(net, "EXTRA_HANDLERS", [handler]):
                with self.assertRaisesRegex(net.NetError, "live reads are off"):
                    net.fetch("https://node.example.test/x")
        self.assertEqual(SEEN, [])
        self.assertEqual(len(ATTEMPTS), before)


class ZZNoConnection(unittest.TestCase):
    def test_no_test_opened_a_connection(self):
        self.assertEqual(ATTEMPTS, [])


if __name__ == "__main__":
    unittest.main()
