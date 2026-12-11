# SPDX-License-Identifier: Apache-2.0
"""The one way this scanner talks to a network (probe review P1, P5). Every request:
- goes to https, or to plain http on a loopback host only (local test chains); any other scheme is refused;
- follows no redirect (a 3xx is an error) and uses no proxy from the environment or the system;
- is bounded: TIMEOUT per socket operation; one total, TOTAL_SECONDS, from before the connection opens to the last
  body byte: a timer (works off the main thread) shuts the socket down during connect-to-headers, so a status line
  or headers sent one byte at a time end too; checks between body reads bound the body against the same total (at
  most TOTAL_SECONDS + TIMEOUT); the TLS handshake is bounded as a whole by TIMEOUT. ponytail: the name lookup and
  the connect cannot be interrupted by the timer; they are bounded by the resolver and by TIMEOUT (30 s) per address;
- MAX_BYTES of reply (more is an error, never a truncated value);
- carries one generic User-Agent;
- fails with NetError, whose message names the host only, never the path or query (a key can sit there);
- to any host but loopback is off until a command-line entry point calls allow_live(log) because the operator passed
  --live LOG (add_live_flag/apply_live); a test's fake https handler that declares `no_socket = True` is let through;
- to any host but loopback is first written to the request log (UTC time, host, method, path without query, JSON-RPC
  method names, never params), then sent; the outcome follows as a second line. No log line, no request;
- to any host but loopback, while live reads are on, is bounded (X-NET-3): at most MAX_TOTAL `send` lines in all and MAX_PER_HOST per host.
  A request that would pass either is not sent: one `stop` line is logged and every later request is refused, for
  the rest of the process. A host that says "slow down" (HTTP 429 or 503 here; rpc.py reads JSON-RPC errors) is marked
  limited: one `limited` line, and it is never asked again. A host that gives no HTTP answer at all DOWN_AFTER times in
  a row (a refused or reset connection, a TLS failure, a name that does not resolve, a timeout) is dropped: one
  `dropped` line, and it is never asked again either. Not a limit.
"""
import collections
import argparse
import contextlib
import datetime
import itertools
import http.client
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "json-rpc-client/1.0"
TIMEOUT = 30                 # seconds, per socket operation
TOTAL_SECONDS = 60           # seconds, the whole reply
MAX_BYTES = 8 << 20          # 8 MiB: far above any JSON-RPC batch of 40 the scanner sends
LOOPBACK = {"127.0.0.1", "::1"}     # addresses only: a name is resolved through /etc/hosts
LOG = None                          # request log path: set by allow_live(), or by a test with a no_socket handler
_live = False                       # set only by allow_live()
_ids = itertools.count(1)
MAX_TOTAL, MAX_PER_HOST = 200, 100  # the ceilings; set_ceilings() for scan.py and probe.py (--max-requests ...)
_sent = collections.Counter()       # `send` lines written, per lower-case host
_stopped = None                     # the reason, once the run is stopped (sticky)
_limited = set()                    # hosts that said "slow down" (sticky)
_dropped = {}                       # X-CANARY: host -> why, a host whose canary failed (main chain: not the reference;
                                    # F2 evidence chain: below the floor, an error or missing); also no HTTP answer
                                    # DOWN_AFTER times in a row, or rpc.py's method not served
DOWN_AFTER = 3                      # requests in a row with no HTTP answer after which a host is dropped
_down = collections.Counter()       # per host: requests in a row with no HTTP answer
_held = None                        # hold() to release(): any HTTP answer, any miss, the drops kept back, _down before
_lock = threading.Lock()
_clock = time.monotonic             # short readings: a module attribute, so tests replace it
_deadline = None                    # --max-seconds: no request leaves at or after this _clock() value (live runs only)
_bound = None                       # the S of --max-seconds, for the stop line
_CHUNK = 1 << 16


class NetError(Exception):
    pass


class Off(NetError):
    """A request refused because this process may send none (live reads off, or no request log): no host was asked."""


class Stopped(NetError):
    """A request refused because the run is stopped (a ceiling, or no main-chain host left): a failed read."""


def set_ceilings(total, per_host):
    global MAX_TOTAL, MAX_PER_HOST
    for v in (total, per_host):
        if type(v) is not int or v < 1:
            raise ValueError("a ceiling is a positive int")
    MAX_TOTAL, MAX_PER_HOST = total, per_host


def stop(reason):
    """Stop the run: every later non-loopback request is refused. One `stop` line, the first time only."""
    with _lock:
        _stop(reason)


def _stop(reason):
    global _stopped
    if _stopped is None:
        _stopped = _clean(reason, " ")          # sticky first: a log that cannot be written leaves it stopped
        if LOG is not None:
            _append(LOG, "%s stop %s" % (_now(), _stopped))


def stopped():
    return _stopped


def _hkey(h):
    """The one key a host is counted and limited under: lower case, a trailing dot dropped (T-1: `a.example.` is
    `a.example`)."""
    return (h or "unknown-host").lower().rstrip(".") or "unknown-host"


def mark_limited(h, why):
    """The host said "slow down": one `limited` line, and no further request to it in this process."""
    h = _hkey(h)
    with _lock:
        if not _live or h in _limited:    # ponytail: live runs only, like the ceilings; a test fake is never limited
            return
        _limited.add(h)
        if LOG is not None:
            _append(LOG, "%s limited %s %s" % (_now(), _clean(h), _clean(why, " ")))


def is_limited(h):
    return _hkey(h) in _limited


def drop(h, why):
    """X-CANARY C2: the host answered the canary with something other than the reference (it may not hold the
    block's state); F2: on an evidence chain, also an answer below the floor, an error or no answer; and any host
    that gives no HTTP answer DOWN_AFTER times in a row, or does not serve a method (rpc.py). One `dropped` line,
    its own reason, and no further request to it in this process. Not a limit."""
    h = _hkey(h)
    with _lock:
        if h in _dropped:
            return
        _dropped[h] = why
        if LOG is not None:
            _append(LOG, "%s dropped %s %s" % (_now(), _clean(h), _clean(why, " ")))


def is_out(h):
    """Limited or dropped (or due a drop that hold() keeps back): never asked again."""
    return _hkey(h) in _limited or _hkey(h) in _dropped or _held is not None and _hkey(h) in _held["drops"]


def hold():
    """Until release(): note whether any host gives an HTTP answer, and keep back the drops for no answer (such a
    host is out meanwhile, as if dropped). r2run.py holds its own asks: no answer from any host is this machine's
    connection, not the hosts'."""
    global _held
    with _lock:
        _held = {"answered": False, "missed": False, "drops": {}, "down": _down.copy()}


def release():
    """-> True when the held requests got no HTTP answer from any host: then they count for no host (no drop, each
    host's run of misses as before the hold). Else the drops kept back are made now, as without the hold."""
    global _held
    with _lock:
        held, _held = _held, None
        outage = held["missed"] and not held["answered"]
        if outage:
            _down.clear()
            _down.update(held["down"])
    for h, why in ({} if outage else held["drops"]).items():
        drop(h, why)
    return outage


def counts():
    """What summary.json and probe.py report: equal to the `send` lines this process wrote."""
    return {"http_requests": dict(sorted(_sent.items())), "http_total": sum(_sent.values()),
            "ceilings": {"total": MAX_TOTAL, "per_host": MAX_PER_HOST}, "stopped": _stopped,
            "limited_hosts": sorted(_limited), "dropped_hosts": dict(sorted(_dropped.items()))}


def add_ceiling_flags(parser):
    parser.add_argument("--max-requests", type=int, metavar="N", help="with --live, required: at most N requests "
                        "to hosts other than this machine in the whole run")
    parser.add_argument("--max-per-host", type=int, metavar="N", help="with --live, required: at most N requests "
                        "to any one host")
    parser.add_argument("--max-seconds", type=int, metavar="S", help="with --live: no request leaves S seconds or "
                        "more after the start; the run stops there, like a ceiling")


def apply_ceilings(args, parser):
    """Before apply_live: --live needs both ceilings (a refusal otherwise, argparse's exit 2)."""
    given = (args.max_requests, args.max_per_host)
    if getattr(args, "live", None) and None in given:
        parser.error("--live needs --max-requests N and --max-per-host N")
    if given != (None, None):
        if None in given or any(v < 1 for v in given):
            parser.error("--max-requests and --max-per-host: both, positive ints")
        set_ceilings(*given)
    secs = getattr(args, "max_seconds", None)
    if secs is not None:
        if secs < 1:
            parser.error("--max-seconds: a positive int")
        set_deadline(secs)


def past_bound(sends=1, seconds=0):
    """Live only: True when `sends` more requests could reach a request ceiling (any host's), or the time bound is
    `seconds` or less away, or the run has stopped. For reads whose answer is a report only (scan.py's end re-read)."""
    return _live and (_stopped is not None or sum(_sent.values()) + sends > MAX_TOTAL or max(_sent.values(), default=0) + sends > MAX_PER_HOST or _deadline is not None and _clock() + seconds >= _deadline)  # noqa: E501


def set_deadline(seconds):
    """Short readings (design 2): the time bound starts now; checked with the ceilings, before a request leaves."""
    global _deadline, _bound
    if type(seconds) is not int or seconds < 1:
        raise ValueError("a time bound is a positive int of seconds")
    _deadline, _bound = _clock() + seconds, seconds


def host(url):
    try:
        return urllib.parse.urlsplit(url).hostname or "unknown-host"
    except ValueError:
        return "unknown-host"


def check_url(url):
    """Refuse every URL but https, or http to a loopback host; and any URL holding a backslash, an `@`, whitespace,
    a control or a non-ASCII character anywhere, before two parsers (ours and a child tool's) can disagree on its
    host. The one rule for every route, cast's endpoints included."""
    if not isinstance(url, str):
        raise NetError("refused: not a URL")
    if "\\" in url or "@" in url or re.search(r"[^\x21-\x7e]", url):
        raise NetError("refused: a URL with a backslash, an @, whitespace, a control or a non-ASCII character")
    try:
        parts = urllib.parse.urlsplit(url)
        scheme, h = parts.scheme.lower(), parts.hostname
        if parts.username is not None or "@" in parts.netloc:
            raise NetError("refused: a URL with a user part")
    except (ValueError, AttributeError):
        raise NetError("refused: not a URL")
    if not h:
        raise NetError("refused: %s URL without a host" % (scheme or "a"))
    if scheme == "https" or (scheme == "http" and h in LOOPBACK):
        return h
    raise NetError("refused: %s to %s (https only; http only to a loopback host)" % (scheme or "no scheme", h))


_local = threading.local()


class _Watch:
    """The deadline of one request: a timer that, when it fires, shuts down every socket the request opened."""

    def __init__(self, seconds):
        self.conns, self.expired, self.lock = [], False, threading.Lock()
        self.timer = threading.Timer(seconds, self._fire)
        self.timer.daemon = True

    def add(self, conn):
        with self.lock:
            self.conns.append(conn)

    def _fire(self):
        with self.lock:
            self.expired = True
            conns = list(self.conns)
        for c in conns:
            _shut(c.sock)


def _shut(sock):
    if sock is None:
        return
    for step in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
        try:
            step()
        except OSError:
            pass


def _watched(base):
    class Conn(base):
        def connect(self):
            w = getattr(_local, "watch", None)
            if w is not None:
                w.add(self)
            super().connect()
            if w is not None and w.expired:     # the timer fired while the socket was being made
                _shut(self.sock)
                raise TimeoutError("deadline")
    return Conn


_HTTPConnection, _HTTPSConnection = _watched(http.client.HTTPConnection), _watched(http.client.HTTPSConnection)


class _HTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _HTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=self._context)


@contextlib.contextmanager
def deadline(seconds, h):
    """One deadline over everything inside (connect, headers, body). Passed: NetError with the host only."""
    w, prev = _Watch(seconds), getattr(_local, "watch", None)
    w.timer.start()                             # first: a timer that fails to start leaves no watch behind
    _local.watch = w
    late = NetError("%s: reply took over %ss" % (h, seconds))
    try:
        yield w
    except Exception:
        if w.expired:
            raise late from None
        raise
    finally:
        w.timer.cancel()
        w.timer.join()
        _local.watch = prev
    if w.expired:                               # never an answer read past the deadline
        raise late


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None                          # the 3xx becomes an HTTPError


EXTRA_HANDLERS = []                          # test seam: fake protocol handlers (no socket)


def _opener():
    ours = [h for h in (_HTTP, _HTTPS) if not any(issubclass(e, h.__bases__[0]) for e in EXTRA_HANDLERS)]
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, *ours, *EXTRA_HANDLERS)


def _fail(h, exc):
    """NetError naming the host and the class names only (a TLS failure, a refused connection and a dead name differ
    there); never the reason's text."""
    code = ""
    if isinstance(exc, urllib.error.HTTPError):
        code = " %d" % exc.code
        exc.close()
    reason = getattr(exc, "reason", None)
    cause = " (%s)" % type(reason).__name__ if isinstance(reason, BaseException) else ""
    return NetError("%s: %s%s%s" % (h, type(exc).__name__, cause, code))


def _answered(h, yes, why=""):
    """Counts a host's requests in a row with no HTTP answer; DOWN_AFTER of them drop it. Live runs only, like
    mark_limited."""
    key = _hkey(h)
    with _lock:
        _down[key] = 0 if yes else _down[key] + 1
        n = _down[key]
        if _held is not None:
            _held["answered" if yes else "missed"] = True
            if _live and n >= DOWN_AFTER:
                _held["drops"].setdefault(key, "no HTTP answer %d times in a row (%s)" % (n, why))
            return
    if _live and n >= DOWN_AFTER:
        drop(h, "no HTTP answer %d times in a row (%s)" % (n, why))


def allow_live(log_path):
    """Live reads on, for this process. Only a command-line entry point calls this, when the operator passed
    --live LOG. The log must be writable now: else NetError and live reads stay off."""
    global LOG, _live
    _append(log_path, "%s live reads on (pid %d)" % (_now(), os.getpid()))
    LOG, _live = os.path.abspath(log_path), True


def add_live_flag(parser):
    parser.add_argument("--live", metavar="LOG", help="allow reads from hosts other than this machine; every "
                        "request is first appended to LOG (see exposure-scanner/LIVE-READS.md)")


def apply_live(args):
    """After parse_args: --live LOG switches live reads on; a log that cannot be written stops the run."""
    if getattr(args, "live", None):
        try:
            allow_live(args.live)
        except NetError as exc:
            raise SystemExit("--live: %s" % exc) from None


def take_live_flag(argv):
    """For entry points without argparse: drop `--live LOG` from argv (a list), switch live reads on; argv left.
    After `--` everything is data; a second --live is refused."""
    head = argv[:argv.index("--")] if "--" in argv else argv
    if head.count("--live") > 1:
        raise SystemExit("--live given twice")
    if "--live" not in head:
        return argv
    i = head.index("--live")
    if i + 1 >= len(head):
        raise SystemExit("--live needs a log file")
    apply_live(argparse.Namespace(live=argv[i + 1]))
    return argv[:i] + argv[i + 2:]


def is_live():
    return _live


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(text, low="\x21"):
    return re.sub("[^%s-\x7e]" % low, "?", text)          # one line per entry, whatever the URL or method holds


def _append(path, line):
    """One line, appended; NetError if it cannot be written whole."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            data = (line + "\n").encode()
            if os.write(fd, data) != len(data):
                raise OSError("short write")
            os.fsync(fd)
        finally:
            os.close(fd)
    except (OSError, TypeError, ValueError) as exc:
        raise NetError("request log not writable (%s), no request sent" % type(exc).__name__) from None


def _rpc_methods(data):
    try:
        body = json.loads(data)
    except (TypeError, ValueError):
        return ""
    calls = body if isinstance(body, list) else [body]
    names = [c.get("method") for c in calls if isinstance(c, dict)]
    return ",".join(_clean(n) for n in names if isinstance(n, str))


def log_request(h, method, path, detail=""):
    """The line before a request leaves; its id for log_outcome. NetError (nothing may be sent) if not written.
    path None: no path field (JSON-RPC: the key sits in the path)."""
    if LOG is None:
        raise Off("%s: no request log, no request sent" % h)
    key = _hkey(h)
    with _lock:                             # one section: check, line and count, so no two threads pass together
        if _live and _stopped is None and key not in _limited and key not in _dropped and (
                sum(_sent.values()) >= MAX_TOTAL or _sent[key] >= MAX_PER_HOST):
            _stop("request ceiling reached at %s (%d of %d in all, %d of %d for this host)"
                  % (key, sum(_sent.values()), MAX_TOTAL, _sent[key], MAX_PER_HOST))
        if _live and _stopped is None and _deadline is not None and _clock() >= _deadline:
            _stop("time bound reached (%d s)" % _bound)
        if _stopped is not None:
            raise Stopped("%s: run stopped (%s), no request sent" % (h, _stopped))
        if key in _limited:
            raise NetError("%s: host rate-limited, no request sent" % h)
        if key in _dropped:
            raise NetError("%s: host dropped, no request sent" % h)
        rid = "%d-%d" % (os.getpid(), next(_ids))
        _append(LOG, " ".join(x for x in (_now(), rid, "send", _clean(h), _clean(method),
                                          None if path is None else _clean(path or "/"),
                                          ("rpc=" + detail) if detail else "") if x))
        _sent[key] += 1                     # counted only once its line is written
    return rid


def log_outcome(rid, outcome):
    _append(LOG, "%s %s %s" % (_now(), rid, _clean(outcome, " ")))


def _allowed(h):
    # Known limit (X2): one no_socket handler lets every https host through to that handler; a test that wraps the
    # real urlopen in such a handler is stopped only by the test runner's socket block (tools/nonet).
    return h in LOOPBACK or _live or any(
        getattr(e, "no_socket", False) is True and issubclass(e, urllib.request.HTTPSHandler)
        for e in EXTRA_HANDLERS)


def _open(url, data, headers, timeout):
    """(response, log id or None). The id is None for a loopback host, which is not logged."""
    h = check_url(url)
    # Off by default: every caller routes through here, so a test or a tool run cannot reach a public host by
    # accident. Only allow_live() or a test's fake https handler that declares `no_socket = True` lets it through.
    if not _allowed(h):
        raise Off("%s: live reads are off, no request sent (an operator run passes --live LOG)" % h)
    rid = None
    if h not in LOOPBACK:
        # A POST (JSON-RPC) line has no path: RPC endpoints carry their key there. A GET (block explorers) keeps it,
        # since the path is what was asked. ponytail: a GET endpoint with a key in its path would still leak it to
        # the log; the upgrade is a per-host path rule.
        if data is not None:
            rid = log_request(h, "POST", None, _rpc_methods(data))
        else:
            rid = log_request(h, "GET", urllib.parse.urlsplit(url).path)
    req = urllib.request.Request(url, data=data, headers=dict({"user-agent": USER_AGENT}, **(headers or {})))
    try:
        resp = _opener().open(req, timeout=timeout)
    except Exception as exc:
        limited = isinstance(exc, urllib.error.HTTPError) and exc.code in (429, 503)
        err = _fail(h, exc)
        if rid:
            log_outcome(rid, "failed " + str(err))
            if limited:
                mark_limited(h, "HTTP %d" % exc.code)
            _answered(h, isinstance(exc, urllib.error.HTTPError), str(err).split(": ", 1)[-1])
        raise err from None
    if rid:
        _answered(h, True)
        try:
            log_outcome(rid, "status %s" % (getattr(resp, "status", None) or resp.getcode()))
        except NetError:
            resp.close()
            raise
    return resp, rid


def open_url(url, data=None, headers=None, timeout=TIMEOUT):
    """The checked, redirect-free, proxy-free response object (the caller closes it). For a streamed read whose
    caller stops on its own; JSON callers use fetch()."""
    return _open(url, data, headers, timeout)[0]


def fetch(url, payload=None, timeout=TIMEOUT, total=None, max_bytes=None, headers=None):
    """GET (payload None) or JSON POST; the parsed JSON reply. Every failure is NetError. total and max_bytes
    default to TOTAL_SECONDS and MAX_BYTES, read at the call."""
    h = check_url(url)
    total = TOTAL_SECONDS if total is None else total
    max_bytes = MAX_BYTES if max_bytes is None else max_bytes
    end = time.monotonic() + total
    data, hdrs = None, dict(headers or {})
    if payload is not None:
        data, hdrs["content-type"] = json.dumps(payload).encode(), "application/json"
    body, rid = b"", None
    try:
        with deadline(total, h):
            resp, rid = _open(url, data, hdrs, min(timeout, total))
            with resp:
                while True:
                    if time.monotonic() > end:
                        raise NetError("%s: reply took over %ss" % (h, total))
                    chunk = resp.read1(_CHUNK)    # what has arrived (at most TIMEOUT's wait), not a full chunk
                    if time.monotonic() > end:
                        raise NetError("%s: reply took over %ss" % (h, total))
                    if not chunk:
                        break
                    body += chunk
                    if len(body) > max_bytes:
                        raise NetError("%s: reply over %d bytes" % (h, max_bytes))
    except Exception as exc:
        err = exc if isinstance(exc, NetError) else _fail(h, exc)
        if rid:
            log_outcome(rid, "failed " + str(err))
        raise err from None
    if rid:
        log_outcome(rid, "read %d bytes" % len(body))
    try:
        return json.loads(body)
    except ValueError:
        raise NetError("%s: reply is not JSON" % h) from None
