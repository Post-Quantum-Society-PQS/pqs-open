#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Short readings, the release-two driver (sections 3, 4, 13, 14 of its unpublished design): ROWS read in groups of G rows, in rank
order, each group at its own block N_g = (the lower of the two operator sets' newest blocks) - L, by two readings side
by side, each replayed offline and checked; the journal DIR/journal.jsonl says what happened, before it happens.

    python3 -E -s -X pycache_prefix=DIR/pycache exposure-scanner/r2run.py ROWS --run DIR --group G --lag L
        --ops-a A1,A2 --ops-b B1,B2 --group-requests N --group-per-host N --group-seconds S --run-requests N
        --run-seconds S --rate-wait S --accepted tools/accepted.sha256 --scanner-dir exposure-scanner

Exit 0: every group was reached; 1: the run ended early (the journal's `end` line says why); 2: refused, nothing
read. After the pilot, the full run's group size and ceilings (F2-c, rulings A and B; exit 0: printed, 1: the full
run is not asked for, 2: refused; nothing is sent):

    python3 -E -s -X pycache_prefix=DIR/pycache exposure-scanner/r2run.py size PILOT_DIR/journal.jsonl ROWS

The end-of-run block check of a run whose driver did not make it (`end`; exit 0: journaled, 1: an operator set gave
no answer for a group read and nothing is journaled, 2: refused, nothing sent):

    python3 -E -s -X pycache_prefix=DIR/pycache exposure-scanner/r2run.py end ROWS --run DIR --accepted
        tools/accepted.sha256 --scanner-dir exposure-scanner [--endpoints FILE]
 Totals: python3 -E -s -X pycache_prefix=DIR/pycache exposure-scanner/r2.py sum ROWS DIR/journal.jsonl --out F.
scan.py is used only through its command line and its output folders; the driver's own reads (newest block, block
hashes) go through rpc.py and net.py, logged to DIR/driver.log, within the run's request ceiling and time window.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import threading
import time

import net
import r2
import rpc

_clock = time.monotonic         # tests replace these three
_sleep = time.sleep
_wall = time.time               # `end`: the run's window, counted from its plan line's time
STATE_WINDOW = 100              # blocks: the shortest state window rpc.py:19-21 records (design 4)
TRIES = 2                       # rpc.Rpc makes at most two tries per host of a batch's list
DRIVER_SECONDS = net.TOTAL_SECONDS + net.TIMEOUT    # one driver request at most. ponytail: a name lookup or connect
#                                 is bounded by net.TIMEOUT per address, not by the window (net.py:7-8)
HERE = os.path.dirname(os.path.abspath(__file__))  # review F5: must be --scanner-dir, so this code is checked too
GRACE = DRIVER_SECONDS + 30     # 13 F15: a reading's in-flight tail past its --max-seconds, then SIGINT
KILL_WAIT = 10                  # then SIGKILL
_stopping = []                  # the signal, once the operator has stopped the run
_lock_fd = None                 # the run folder's lock while the driver runs; every child holds it too


def run_child(argv, console):
    """13 F9, the seam: start one child; a Popen-like handle (poll, send_signal, kill, returncode). Tests run scan.py
    and r2.py in-process here, with fresh net state."""
    with open(console, "ab") as f:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                                start_new_session=True, pass_fds=() if _lock_fd is None else (_lock_fd,))


def _lock(run):
    """DIR/r2run.lock, locked: the fd, or None when it is held. The driver passes it to every child, which runs in its
    own session and outlives a killed driver, so the lock is free only once the driver and all its readings ended."""
    fd = os.open(os.path.join(run, "r2run.lock"), os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def python(run):
    """How every child starts (13 F8): no environment, no user site, no tree pycache."""
    return [sys.executable, "-E", "-s", "-X", "pycache_prefix=" + os.path.join(run, "pycache")]


def _on_signal(signum, frame):
    if not _stopping:
        _stopping.append(signum)


def _rest(seconds):
    """Wait, in 1 s steps so that the operator's stop ends it."""
    while seconds > 0 and not _stopping:
        step = min(1, seconds)
        _sleep(step)
        seconds -= step


def _utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sends(path):
    return sum(1 for f in r2.log_lines(path) if f[2:3] == ["send"])


def _limited(path):
    return {f[2].lower() for f in r2.log_lines(path) if f[1:2] == ["limited"] and len(f) > 2}


def _groups(gs):
    return ", ".join(map(str, gs)) or "none"


# F2's per-reading `evidence_canary` = {chain: {block, checks, dropped, doubt, source, full_tx_block,
# end_readable, rows_in_doubt}} (keys confirmed), reported per group, never trusted; a missing key is "not reported"
# (a null end_readable "not asked": _end)
EVIDENCE_REFS = {"eip155:%d" % cid for cid, _ in rpc.EVIDENCE.values()}     # scan.py's evidence tapes' refs
CANARY_KEYS = ("full_tx_block", "source", "checks", "dropped", "end_readable", "rows_in_doubt")


def _yn(x):
    return "yes" if x is True else "no" if x is False else "not reported"


def _end(c, stop):
    """end_readable as printed. Null is "not asked", with the reason the summary shows (scan.py Tape.end_check):
    none for a stopped reading (its stop is printed), a chain in doubt, no row read there (every row's read on it
    carries a canary check), else the margin end_check keeps so that a finished reading is never stopped."""
    x = c.get("end_readable")
    if x is not None or "end_readable" not in c:
        return _yn(x)
    if stop is not None:
        return "not asked"
    if c.get("doubt"):
        return "not asked (chain in doubt)"
    n = c.get("checks")
    if type(n) is not int:
        return "not asked"
    if n == 0:
        return "not asked (no row read on this chain)"
    return "not asked (time or requests left under the margin kept for a finished reading)"


def canary(summary, rows):
    """A reading's evidence canary, read defensively: (its chains' values for the journal or None, clean, printed
    lines). Clean only when every evidence chain of rpc.EVIDENCE, and no other, is reported, and each made at least
    one canary check, served a full-transaction block, dropped no host, found the oldest block it read still readable
    at the end (F2-b F4) and left no row in doubt; and the reading did not stop (review F7, F2). A reading without the
    field (a scan.py before F2) is "not reported" and never clean. A stopped reading's figures are about the stop, not
    the hosts: it prints the stop once, and no "no usable host" line."""
    ec = summary.get("evidence_canary") if isinstance(summary, dict) else None
    if not isinstance(ec, dict) or not ec:
        return None, False, ["evidence canary: not reported"]
    stop = summary.get("stopped")
    got, lines = {}, []
    clean = stop is None and set(ec) == EVIDENCE_REFS
    for chain in sorted(ec, key=str):
        c = ec[chain] if isinstance(ec[chain], dict) else {}
        v = got[str(chain)] = {k: c.get(k) for k in ("block", "doubt") + CANARY_KEYS}
        drop, doubt = v["dropped"], v["rows_in_doubt"]
        clean = clean and v["full_tx_block"] is True and v["end_readable"] is True and isinstance(drop, list) \
            and type(v["checks"]) is int and v["checks"] > 0 \
            and not drop and type(doubt) is int and doubt == 0 and "doubt" in c \
            and (c["doubt"] is None or c["doubt"] is False)
        src = v["source"]
        src = "block N" if type(src) is int and src == 0 else "%d blocks before N" % src if type(src) is int \
            else "not reported"
        lines.append("evidence chain %s: full-transaction block served: %s; canary source: %s; canary checks: %s; "
                     "hosts dropped: %s; oldest read block readable at the end: %s; rows in doubt: %s" % (     # F2b review F4
                         chain, _yn(v["full_tx_block"]), src, "not reported" if v["checks"] is None else v["checks"],
                         ", ".join(map(str, drop)) or "none" if isinstance(drop, list) else "not reported",
                         _end(c, stop), doubt if type(doubt) is int else "not reported"))
        if stop is None and type(doubt) is int and doubt and (v["doubt"] or doubt >= rows):   # F2's rule
            lines.append("all %d rows in doubt: evidence chain %s had no usable host" % (doubt, chain))
    if stop is not None:                          # review F2: whatever the figures say, once per reading
        lines.append("reading stopped (%s): canary figures not about hosts" % stop)
    return got, clean, lines


class Driver:
    def __init__(self, a, rows, listed, argv):
        self.a, self.rows, self.listed, self.argv = a, rows, listed, argv
        self.run, self.scanner = os.path.abspath(a.run), os.path.abspath(a.scanner_dir)
        self.root, self.version = os.path.dirname(self.scanner), hashlib.sha256(listed).hexdigest()
        self.journal, self.dlog = os.path.join(self.run, "journal.jsonl"), os.path.join(self.run, "driver.log")
        self.groups = [rows[i:i + a.group] for i in range(0, len(rows), a.group)]
        self.hosts = {x: rpc.chosen(rpc.ENDPOINTS, ops) for x, ops in (("a", a.ops_a), ("b", a.ops_b))}
        self.logs = []                            # every reading's request log so far
        self.prior = 0                            # `end`: the driver's sends in earlier processes
        self.lost = None                          # review F1: the end reason once a set has no host left
        self.holding = False                      # D: inside held()
        ask = sum(TRIES * len(h) for h in self.hosts.values())     # one batch from each set, every host twice
        self.group_requests = 2 * ask             # the driver's own per group: newest block and finality
        self.end_requests = ask * math.ceil(len(self.groups) / rpc.MAX_ITEMS)
        self.deadline = _clock() + a.run_seconds

    def note(self, obj):
        """One journal line: one write, then fsync, before the step it announces (design 3.2)."""
        data = (json.dumps(obj, sort_keys=True) + "\n").encode()
        fd = os.open(self.journal, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            if os.write(fd, data) != len(data):
                raise OSError("short write to the journal")
            os.fsync(fd)
        finally:
            os.close(fd)

    def spent(self, readings_only=False):
        """13 F6: requests spent, from the request logs (never from summaries)."""
        return sum(_sends(p) for p in self.logs) + (0 if readings_only else _sends(self.dlog))

    def post(self, url, payload, timeout):
        """The driver's transport: nothing is sent at or after the run's window ends; a request ends by then."""
        left = self.deadline - _clock()
        if left <= 0:
            raise net.NetError("%s: run time window reached, no request sent" % net.host(url))
        return net.fetch(url, payload, timeout=min(timeout, left), total=min(net.TOTAL_SECONDS, left))

    def ask(self, x, items):
        """One batch from set x, through its hosts in turn; a limited or dropped host is never asked again (review
        F1). Within the run's request ceiling and window (13 F7). None: no answer; when no host of the set is left,
        self.lost says so and the run ends."""
        left = self.a.run_requests - self.spent(readings_only=True) - self.prior
        if net.stopped() or left < 1 or _clock() >= self.deadline or self.lost:
            return None
        hosts = [u for u in self.hosts[x] if not net.is_out(net.host(u))]
        got = None
        if hosts:
            net.set_ceilings(left, left)          # net counts the driver's own sends against what the readings left
            try:
                got = rpc.Rpc(endpoints=hosts, pause=0, transport=self.post)._send(items)
            except rpc.RpcError:
                pass
        if not self.holding:
            self.settle()
        return got

    def settle(self):
        """Review F1: the end reason once every driver host of a set is out; "rate limit:" only when one of them asked
        us to slow down (F4 (a): then nothing more is sent), not when all were dropped."""
        for x in "ab":
            if not self.lost and all(net.is_out(net.host(u)) for u in self.hosts[x]):
                slow = any(net.is_limited(net.host(u)) for u in self.hosts[x])
                self.lost = "%sno driver host of set %s left" % ("rate limit: " if slow else "", x)

    def held(self, asks):
        """D: asks() under net.hold(). -> (its result, True when no host of either set gave any HTTP answer: this
        machine's own connection is down, and the misses count toward no host's drop)."""
        net.hold()
        self.holding = True
        try:
            got = asks()
        finally:
            self.holding = False
            outage = net.release()
        self.settle()
        return got, outage

    def newest(self):
        """Step 3's ask, each set's newest block, held (D)."""
        return self.held(lambda: {x: self.ask(x, [("eth_blockNumber", [])]) for x in "ab"})

    def pause(self, gi, k):
        """D: the newest-block ask got no HTTP answer from any host of either set. Journaled; every --rate-wait
        seconds (at least 1) it is asked again while ready() lets the run go on (no operator's stop or changed scanner
        file, within its window and ceiling). -> (the answers, None), or (None, the run's end reason)."""
        self.note({"kind": "pause", "group": gi, "attempt": k, "time": _utc()})
        print("group %d attempt %d: no host of either set answers; paused, asking again every %d s"
              % (gi, k, max(1, self.a.rate_wait)))
        asks, got, end = 0, None, None
        while True:
            _rest(max(1, self.a.rate_wait))
            end = self.ready()
            if end:
                break
            got, outage = self.newest()
            asks += 1
            if not outage:
                break
        self.note({"kind": "pause_end", "group": gi, "attempt": k, "asks": asks, "ended": end or "answered",
                   "time": _utc()})
        print("group %d attempt %d: pause ended after %d asks: %s" % (gi, k, asks, end or "answered"))
        return got, end

    def hashes(self, blocks):
        """{set: [block hash or None, per block]}, asked of each set in parts of rpc.MAX_ITEMS blocks, the size _send
        splits by (KNOWN-ISSUES 2): a part with no answer leaves only its own blocks None."""
        out = {}
        for x in "ab":
            got = []
            for i in range(0, len(blocks), rpc.MAX_ITEMS):
                part = blocks[i:i + rpc.MAX_ITEMS]
                got += self.ask(x, [("eth_getBlockByNumber", [hex(n), False]) for n in part]) or [None] * len(part)
            out[x] = [h["hash"] if isinstance(h, dict) and h.get("number") == hex(n) and isinstance(h.get("hash"), str)
                      and h["hash"] else None for h, n in zip(got, blocks)]
        return out

    def check(self, read):
        """3.5, the end-of-run block check: {group: (attempt, block)} of the groups read -> the end line's finality,
        every read group's block hash once more; ask() sends nothing past the run's ceiling or window, or to a
        limited host (F4 (a), (b))."""
        gs = sorted(read)
        h = self.hashes([read[g][1] for g in gs]) if gs else {"a": [], "b": []}
        return [{"group": g, "attempt": read[g][0], "block": read[g][1], "a": h["a"][i], "b": h["b"][i]}
                for i, g in enumerate(gs)]

    def ready(self):
        """Steps 1 and 2 (13 F3: before every attempt, a retry too): the run's end reason, or None to go on."""
        if _stopping:
            return "stopped by operator"
        try:
            with open(self.a.accepted, "rb") as f:
                same = hashlib.sha256(f.read()).hexdigest() == self.version
        except OSError:
            same = False
        if not same or r2.file_check(self.listed, self.root, os.path.relpath(self.scanner, self.root)):
            return "scanner files changed"
        if self.lost:
            return self.lost
        if self.spent() + 2 * self.a.group_requests + self.group_requests + self.end_requests > self.a.run_requests:
            return "run request ceiling"
        need = (self.group_requests + self.end_requests) * DRIVER_SECONDS + self.a.group_seconds + GRACE
        if _clock() + need > self.deadline:
            return "run time window"
        return None

    def wait(self, specs):
        """Start every child, then wait for all; one at its bound gets SIGINT, then SIGKILL (13 F15); on the
        operator's stop every child gets SIGINT (3.4). -> [{exit, seconds, timed_out}]."""
        kids = [{"p": run_child(argv, console), "t": _clock(), "limit": limit, "int": None, "killed": False,
                 "end": None, "timed_out": False} for argv, console, limit in specs]
        while True:
            live = 0
            for c in kids:
                if c["end"] is not None:
                    continue
                if c["p"].poll() is not None:
                    c["end"] = _clock()
                    continue
                live += 1
                now = _clock()
                over = c["limit"] is not None and now >= c["t"] + c["limit"]
                if c["int"] is None and (_stopping or over):
                    c["int"], c["timed_out"] = now, not _stopping
                    c["p"].send_signal(signal.SIGINT)
                elif c["int"] is not None and not c["killed"] and now >= c["int"] + KILL_WAIT:
                    c["p"].kill()
                    c["killed"] = True
            if not live:
                break
            time.sleep(0.05)
        return [{"exit": c["p"].returncode, "seconds": round(c["end"] - c["t"], 3), "timed_out": c["timed_out"]}
                for c in kids]

    def replay(self, rows_file, block, nm, wrote, summary):
        """Step 5 as fixed by 13 F2: a reading with rows is compared with its own offline replay; one without rows
        must have its replay stop with "replayed: " and the same reason, and write no rows."""
        p = lambda k: os.path.join(self.run, nm[k])                                   # noqa: E731
        argv = python(self.run) + [os.path.join(self.scanner, "scan.py"), rows_file, "--rules", "control-1",
                                   "--block", str(block), "--logs", "rpc", "--replay", p("fx"), "--out", p("replay"),
                                   "--records", p("replay_records"), "--overrides", os.path.join(self.run, "none")]
        stop = (summary or {}).get("stopped")
        if not wrote and not (isinstance(stop, str) and stop):
            return "not checked: no rows and no stop"     # ponytail: nothing of it is counted, its group failed
        self.wait([(argv, p("replay") + ".out", None)])
        if wrote:
            code = self.wait([(python(self.run) + [os.path.join(self.scanner, "r2.py"), "compare", p("out"),
                                                   p("replay")], p("replay") + ".out", None)])[0]["exit"]
            return "equal" if code == 0 else "differed: compare exit %s" % code
        rs = r2._read_json(p("replay"), "summary.json")
        if isinstance(rs, dict) and rs.get("stopped") == "replayed: " + stop \
                and not r2.wrote_rows(p("replay"), p("replay_records")):
            return "stopped the same"
        return "differed: the replay did not stop the same way"

    def attempt(self, gi, k):
        """Steps 3 to 7 of one attempt. -> (verdict, block or None, any rows written, end reason or None)."""
        rows_file = os.path.join(self.run, "rows-g%03d.json" % gi)
        lim0 = _limited(self.dlog)
        got, outage = self.newest()
        if outage:
            got, end = self.pause(gi, k)
            if end:                               # no line: the group was not reached
                return "not reached", None, False, end
        newest = {x: int(v[0], 16) if v and isinstance(v[0], str) and re.fullmatch("0x[0-9a-fA-F]+", v[0]) else None
                  for x, v in got.items()}
        block = None if None in newest.values() else min(newest.values()) - self.a.lag
        block = block if block is not None and block >= 0 else None
        if _stopping or self.lost:                # no line: the group was not reached
            return "not reached", None, False, "stopped by operator" if _stopping else self.lost
        nm = {x: r2._names(gi, k, x) for x in "ab"}
        p = lambda x, k2: os.path.join(self.run, nm[x][k2])                           # noqa: E731
        # design 3.4: min(group bound, window left); ready() keeps the window above it, so it is the group bound.
        # ponytail: counted from N_g's choice; the child's own bound starts when it starts
        secs = max(1, min(self.a.group_seconds, int(self.deadline - _clock())))
        argv = {x: python(self.run) + [
            os.path.join(self.scanner, "scan.py"), rows_file, "--rules", "control-1", "--block", str(block),
            "--logs", "rpc", "--operators", ",".join(getattr(self.a, "ops_" + x)), "--out", p(x, "out"),
            "--record", p(x, "fx"), "--records", p(x, "records"), "--overrides", os.path.join(self.run, "none"),
            "--live", p(x, "out") + ".log", "--max-requests", str(self.a.group_requests),
            "--max-per-host", str(self.a.group_per_host), "--max-seconds", str(secs)]
            + (["--endpoints", self.a.endpoints] if self.a.endpoints else []) for x in "ab"}
        self.note({"kind": "before", "group": gi, "attempt": k, "newest": newest, "block": block, "time": _utc(),
                   "scanner_version": self.version,
                   "readings": {} if block is None else {x: dict(nm[x], log=nm[x]["out"] + ".log", argv=argv[x])
                                                         for x in "ab"}})
        if block is None:     # ponytail: no retry at a later head; the sum refuses an attempt 2 after this one
            self.note({"kind": "after", "group": gi, "attempt": k, "verdict": "failed: no newest block"})
            return "failed: no newest block", None, False, "run request ceiling" if net.stopped() else None
        self.logs += [p(x, "out") + ".log" for x in "ab"]
        res = dict(zip("ab", self.wait([(argv[x], p(x, "out") + ".out", secs + GRACE) for x in "ab"])))
        wrote = {x: r2.wrote_rows(p(x, "out"), p(x, "records")) for x in "ab"}
        summ = {x: r2._read_json(p(x, "out"), "summary.json") for x in "ab"}
        summ = {x: s if isinstance(s, dict) else None for x, s in summ.items()}
        replay, logs, fin, end = {}, {}, None, None
        for x in "ab":
            if _stopping or res[x]["timed_out"]:
                replay[x] = logs[x] = "not checked: %s" % ("stopped" if _stopping else "timed out")
                continue
            logs[x] = r2.request_log_check(p(x, "out") + ".log", summ[x])
            replay[x] = self.replay(rows_file, block, nm[x], wrote[x], summ[x])
        doubt = {x: r2.reading_doubt(p(x, "out")) for x in "ab"}
        if _stopping:
            verdict, end = "failed: stopped by operator", "stopped by operator"
        elif any(v.startswith("differed") for v in replay.values()):
            verdict, end = "void: replay differed", "replay differed"
        elif any(v.startswith("mismatch") for v in logs.values()):
            verdict, end = "void: request log does not match its request count", "request log mismatch"
        elif any(res[x]["timed_out"] for x in "ab"):
            verdict = "failed: " + "; ".join("reading %s timed out" % x for x in "ab" if res[x]["timed_out"])
        elif any(doubt.values()):
            verdict = "failed: " + "; ".join("reading %s: %s" % (x, d) for x, d in doubt.items() if d)
        elif summ["a"].get("block_hash") != summ["b"].get("block_hash"):
            verdict = "void: block changed (the two readings' block hashes differ)"
        else:
            h, _ = self.held(lambda: self.hashes([block]))  # D: an outage voids the group and drops no host
            fin = {x: h[x][0] for x in "ab"}
            ok = all(v is not None and v == summ["a"]["block_hash"] for v in fin.values())
            moved = any(v is not None and v != summ["a"]["block_hash"] for v in fin.values())
            verdict = "read" if ok else "void: no driver host left for the finality check" if self.lost \
                else "void: block changed" if moved else "void: no answer to the finality check"
        if net.stopped() and not end:
            end = "run request ceiling"
        end = end or self.lost
        can = {x: canary(summ[x], len(self.groups[gi - 1])) for x in "ab"}
        self.note({"kind": "after", "group": gi, "attempt": k, "verdict": verdict, "finality": fin,
                   "evidence_canary": {x: can[x][0] for x in "ab"}, "canary_clean": {x: can[x][1] for x in "ab"},
                   "exit": {x: res[x]["exit"] for x in "ab"}, "seconds": {x: res[x]["seconds"] for x in "ab"},
                   "timed_out": {x: res[x]["timed_out"] for x in "ab"}, "wrote_rows": wrote,
                   "stopped": {x: (summ[x] or {}).get("stopped") for x in "ab"},
                   "limited_hosts": {x: (summ[x] or {}).get("limited_hosts") for x in "ab"},
                   "http_total": {x: (summ[x] or {}).get("http_total") for x in "ab"},
                   "sends": {x: _sends(p(x, "out") + ".log") for x in "ab"}, "replay": replay, "log_check": logs,
                   "time": _utc()})
        print("group %d attempt %d at block %s: %s" % (gi, k, block, verdict))
        for x in "ab":
            print("\n".join("  reading %s: %s" % (x, ln) for ln in can[x][2]))
        print("  BNB Chain is read at its own pinned block and has no host check: no evidence-chain line for it")
        # 13 F14: strikes first, then the wait, then (the caller) the retry
        strikes = {}          # ponytail: driver.log is one strike source for the whole run; F1's rotation covers it
        for path in self.logs + [self.dlog]:
            for h in _limited(path):
                strikes[h] = strikes.get(h, 0) + 1
        if not end and max(strikes.values(), default=0) >= 3:
            end = "rate limit: one host limited in 3 readings"
        if not end and (any(_limited(p(x, "out") + ".log") for x in "ab") or _limited(self.dlog) - lim0):
            _rest(self.a.rate_wait)
        return verdict, block, any(wrote.values()), end

    def go(self):
        with open(self.a.rows, "rb") as f:
            rows_sha = hashlib.sha256(f.read()).hexdigest()
        plan = {"kind": "plan", "schema": r2.JOURNAL_SCHEMA, "rows": len(self.rows), "group_size": self.a.group,
                "rows_sha256": rows_sha,
                "groups": [], "ops_a": self.a.ops_a, "ops_b": self.a.ops_b, "lag": self.a.lag,
                "limits": {k: getattr(self.a, k) for k in ("group_requests", "group_per_host", "group_seconds",
                                                           "run_requests", "run_seconds", "rate_wait")},
                "grace": GRACE, "driver_seconds": DRIVER_SECONDS, "scanner_version": self.version,
                "accepted_copy": "accepted.sha256", "scanner_dir": self.scanner, "time": _utc(), "argv": self.argv,
                # each endpoint by its host only, as rpc.py names it in every log: a keyed URL's path and query hold
                # its key (rpc.add_private). size reads only how many there are
                "hosts": {x: [net.host(u) for u in us] for x, us in self.hosts.items()}}
        for gi, part in enumerate(self.groups, 1):
            name = "rows-g%03d.json" % gi
            text = json.dumps(part, indent=1) + "\n"
            with open(os.path.join(self.run, name), "x", encoding="utf-8") as f:
                f.write(text)
            plan["groups"].append({"group": gi, "rows": [r["row_id"] for r in part], "file": name,
                                   "sha256": hashlib.sha256(text.encode()).hexdigest()})
        with open(os.path.join(self.run, "accepted.sha256"), "xb") as f:
            f.write(self.listed)
        self.note(plan)                           # every group is planned before any reading starts
        end, read = None, {}
        for gi in range(1, len(self.groups) + 1):
            for k in (1, 2):
                end = self.ready()
                if end:
                    break
                verdict, block, wrote, end = self.attempt(gi, k)
                if verdict == "read":
                    read[gi] = (k, block)
                # ruling 3: a retry only when neither reading wrote rows, and only after a reading was started
                if end or verdict == "read" or wrote or block is None:
                    break
            if end:
                break
        end, gs, fin = end or "all groups", sorted(read), None     # null: the end check was not made
        if end.startswith("rate limit:") or self.lost:  # F4 (a): "send no more"; or a set has no driver host left
            print("%s: no end check made; groups %s not re-checked until r2run.py end" % (end, _groups(gs)))
        else:                                     # and after the operator's stop too (F4)
            fin, outage = self.held(lambda: self.check(read))
            if outage:                            # D: no host of either set answered, so it was not made
                fin = None
                print("%s: no host answered the end check; groups %s not re-checked until r2run.py end"
                      % (end, _groups(gs)))
            else:
                ok = [e["group"] for e in fin if e["a"] and e["b"]]
                gone = [g for g in gs if g not in ok]
                if end == "all groups" and self.lost:    # tester T2: a set lost every driver host at the end check
                    end = self.lost
                if end == "stopped by operator":
                    print("stopped by operator: finality re-checked for groups %s%s" % (
                        _groups(ok), "; groups %s not re-checked, void" % _groups(gone) if gone else ""))
                elif gone:
                    print("%s: groups %s not re-checked, void" % (end, _groups(gone)))
        self.note({"kind": "end", "why": end, "finality": fin, "time": _utc()})
        print("run ended: %s; %d of %d groups read" % (end, len(read), len(self.groups)))
        return 0 if end == "all groups" else 1


SIZES = (10, 5, 2)                 # F2-c ruling B: the full run's group size, the largest that fits first


def _up(a, b):
    return -(-a // b)                 # whole a / b, rounded up


def full_run_size(planned, h, t, s_ms, w, hosts, rate_wait, rows, lag):
    """F2-c rulings A and B: the full run's group size G and ceilings from the pilot's one group of `planned` rows, or
    None (the full run is not asked for). h: the most requests one host got in a pilot reading; t: the larger
    `http_total` (the note's req); s_ms: the longer reading's time in ms (the note's dur); w: the pilot driver run in
    whole seconds; hosts: the main-chain hosts of both sets; rows: the full run's rows. Every division is rounded up."""
    cap = (STATE_WINDOW - lag) * 12
    g = next((g for g in SIZES if _up(3 * s_ms * g, 1000 * planned) <= cap), None)
    if g is None:
        return None
    gs, n, ct, ask = _up(3 * s_ms * g, 1000 * planned), _up(rows, g), _up(3 * t * g, planned), TRIES * hosts
    per = 2 * (gs + GRACE + KILL_WAIT) + 2 * rate_wait + _up(3 * (1000 * w - s_ms), 1000)   # a group, two attempts
    keep = (2 * ask + ask * _up(n, rpc.MAX_ITEMS)) * DRIVER_SECONDS + gs + GRACE           # ready()'s reserve
    return {"GROUP_SIZE": g, "GROUP_SECONDS": gs, "CEIL_HOST": _up(3 * h * g, planned), "CEIL_TOTAL": ct,
            "CEIL_RUN": n * (4 * ct + 100), "WINDOW": n * per + keep}


def _whole(x):
    return type(x) is int and x >= 0


def size(journal, rows_path):
    """`size`: reads JOURNAL, the two summary.json of the pilot's last attempt beside it, and ROWS; nothing else."""
    lines, _ = r2._journal(journal)
    plan = lines[0] if lines else None
    if not isinstance(plan, dict) or plan.get("kind") != "plan" or not isinstance(plan.get("groups"), list) \
            or len(plan["groups"]) != 1 or not isinstance(plan["groups"][0], dict):
        raise r2.Refused("the journal does not begin with a plan line of one group")
    planned, hosts, lim = plan["groups"][0].get("rows"), plan.get("hosts"), plan.get("limits")
    if not isinstance(planned, list) or not planned or not isinstance(hosts, dict) or sorted(hosts) != ["a", "b"] \
            or not all(isinstance(v, list) and v for v in hosts.values()) or not isinstance(lim, dict) \
            or not _whole(lim.get("rate_wait")) or not _whole(plan.get("lag")):
        raise r2.Refused("the plan line has no planned rows, hosts of both sets, lag or rate wait")
    bef, aft, end = r2._index(lines, plan)       # refuses a second plan line, an unknown kind, a line after the end
    if end is None:
        raise r2.Refused("the journal has no end line")
    if any(k not in aft for k in bef):
        raise r2.Refused("an attempt has no after line")
    if not bef:
        raise r2.Refused("the pilot group has no attempt")
    k = max(k for _, k in bef)                   # the last attempt, as the sum takes it
    a = aft[(1, k)]
    secs = a.get("seconds")
    if a.get("verdict") != "read" or not isinstance(secs, dict) or sorted(secs) != ["a", "b"] or not all(
            type(v) in (int, float) and 0 <= v < 10 ** 9 for v in secs.values()):
        raise r2.Refused("the last attempt was not read, or its seconds are not two numbers of 0 or more")
    s_ms = max(math.ceil(round(v * 1000, 6)) for v in secs.values())     # up to the ms; round(): 2.007 is 2,007
    summ = [r2._read_json(os.path.dirname(os.path.abspath(journal)), r2._names(1, k, x)["out"], "summary.json")
            for x in "ab"]
    if not all(isinstance(s, dict) and _whole(s.get("http_total")) and isinstance(s.get("http_requests"), dict)
               and s["http_requests"] and all(_whole(c) for c in s["http_requests"].values()) for s in summ):
        raise r2.Refused("a summary.json of the last attempt is missing or has no request counts")
    stamp = [datetime.datetime.strptime(x.get("time"), "%Y-%m-%dT%H:%M:%SZ") for x in (plan, end)]
    w = int((stamp[1] - stamp[0]).total_seconds()) + 1           # both cut to the second: + 1 rounds up
    if 1000 * w < s_ms:
        raise r2.Refused("the pilot run is shorter than its reading")
    h, t = max(max(s["http_requests"].values()) for s in summ), max(s["http_total"] for s in summ)
    n_rows, n_hosts = len(r2._load_rows(rows_path)), sum(len(v) for v in hosts.values())
    got = full_run_size(len(planned), h, t, s_ms, w, n_hosts, lim["rate_wait"], n_rows, plan["lag"])
    print("pilot: planned %d rows, h %d, req %d, dur %.3f s, w %d s, H %d hosts, rate wait %d s; "
          "full run: N %d rows" % (
        len(planned), h, t, s_ms / 1000, w, n_hosts, lim["rate_wait"], n_rows))
    if got is None:
        print("GROUP_SIZE not asked for: 3 x dur x %d / %d = %d s, more than %d s" % (
            SIZES[-1], len(planned), _up(3 * s_ms * SIZES[-1], 1000 * len(planned)), (STATE_WINDOW - plan["lag"]) * 12))
        return 1
    for name, v in got.items():
        print("%s %d" % (name, v))
    return 0


def finish(argv):
    """`end`: the end-of-run block check of a run whose driver did not make it (killed, or ended by a rate limit or
    with no driver host left), through the driver's own check, with the run's operator sets, ceilings and accepted
    list, journaled as one `end_check` line that `r2.py sum` reads as the run's end check. A killed driver's journal
    first gets the end line it lacks, and a torn last line is cut off into DIR/journal.torn, its size and hash
    journaled. All or nothing: unless both sets answer every read group's hash, nothing is written and `end` may be
    run again. It reads no row and asks no host that asked the run to slow down."""
    ap = argparse.ArgumentParser(prog="r2run.py end", description=finish.__doc__.splitlines()[0])
    ap.add_argument("rows")
    ap.add_argument("--run", required=True, metavar="DIR")
    ap.add_argument("--accepted", required=True)
    ap.add_argument("--scanner-dir", required=True)
    ap.add_argument("--endpoints", metavar="FILE", type=os.path.abspath, help="the run's own, when it had one")
    a = ap.parse_args(argv)
    if a.endpoints:
        rpc.add_private(a.endpoints)
    run, scanner = os.path.abspath(a.run), os.path.abspath(a.scanner_dir)
    if not os.path.isdir(scanner) or not os.path.samefile(HERE, scanner):
        raise r2.Refused("the driver is not in --scanner-dir, so its own code would not be checked")
    if not os.path.isfile(os.path.join(run, "journal.jsonl")):
        raise r2.Refused("%s holds no journal" % a.run)
    lock = _lock(run)
    if lock is None:
        raise r2.Refused("the driver or one of its readings is still running in %s" % a.run)
    try:
        return _finish(a, run, scanner, argv)
    finally:
        os.close(lock)


def _finish(a, run, scanner, argv):
    path = os.path.join(run, "journal.jsonl")
    with open(path, "rb") as f:
        raw = f.read()
    with open(a.rows, "rb") as f:
        rows_raw = f.read()
    lines, torn = r2._journal(path)
    rows = r2._load_rows(a.rows)
    plan = r2._plan(lines, rows, rows_raw, run)               # each refuses as the sum does
    bef, aft, last = r2._index(lines, plan)
    if last is not None and last.get("finality") is not None:
        raise r2.Refused("the journal already has its end check")
    with open(a.accepted, "rb") as f, open(os.path.join(run, "accepted.sha256"), "rb") as g:
        listed, copy = f.read(), g.read()
    if hashlib.sha256(listed).hexdigest() != plan["scanner_version"] or copy != listed:
        raise r2.Refused("--accepted is not the run's accepted list")
    problems = r2.file_check(listed, os.path.dirname(scanner), os.path.basename(scanner))
    if problems:
        raise r2.Refused("the scanner files are not the accepted list's: " + problems[0])
    lim = plan.get("limits") or {}
    if not all(type(lim.get(k)) is int and lim[k] > 0 for k in ("run_requests", "run_seconds")):
        raise r2.Refused("the plan line has no run request ceiling or window")
    drv = Driver(argparse.Namespace(run=run, scanner_dir=scanner, group=plan["group_size"], ops_a=plan["ops_a"],
                                    ops_b=plan["ops_b"], **lim), rows, listed, ["end"] + argv)
    if {x: [net.host(u) for u in us] for x, us in drv.hosts.items()} != plan.get("hosts"):
        raise r2.Refused("the endpoints do not give the run's hosts (with --endpoints, give the run's own file)")
    drv.logs = [os.path.join(run, r["log"]) for b in bef.values() for r in (b.get("readings") or {}).values()]
    out = set().union(*map(_limited, drv.logs + [drv.dlog]))
    drv.hosts = {x: [u for u in us if net.host(u).lower() not in out] for x, us in drv.hosts.items()}
    for x, us in sorted(drv.hosts.items()):
        if not us:
            raise r2.Refused("no host of set %s is left that did not ask the run to slow down" % x)
    t0 = datetime.datetime.strptime(plan["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    left = t0.timestamp() + lim["run_seconds"] - _wall()
    if left <= 0:
        raise r2.Refused("the run's time window has passed")
    drv.deadline, drv.prior = _clock() + left, _sends(drv.dlog)
    if lim["run_requests"] - drv.spent() < 1:
        raise r2.Refused("no request is left under the run's request ceiling")
    net.allow_live(drv.dlog)
    read = {g: (k, bef[(g, k)]["block"]) for (g, k), x in aft.items() if x.get("verdict") == "read"}
    fin = drv.check(read)
    silent = {x: [e["group"] for e in fin if e[x] is None] for x in "ab"}
    if any(silent.values()):          # all or nothing: a hash not answered would leave its group void for good
        print("%s: nothing journaled; r2run.py end may be run again" % "; ".join(
            "set %s gave no answer for groups %s" % (x, _groups(gs)) for x, gs in sorted(silent.items()) if gs))
        return 1
    mark = {}
    if torn:                                      # a crash in mid-write: the sum dropped it; keep it beside
        i = raw.rstrip().rfind(b"\n") + 1
        with open(os.path.join(run, "journal.torn"), "xb") as f:
            f.write(raw[i:])
        fd = os.open(path, os.O_WRONLY)
        try:
            os.ftruncate(fd, i)
            os.fsync(fd)
        finally:
            os.close(fd)
        mark = {"journal_cut": {"file": "journal.torn", "bytes": len(raw) - i,
                                "sha256": hashlib.sha256(raw[i:]).hexdigest()}}
    if last is None:
        drv.note({"kind": "end", "why": "the driver ended without an end line", "finality": None, "time": _utc()})
    drv.note(dict({"kind": "end_check", "finality": fin, "time": _utc(), "argv": ["end"] + argv}, **mark))
    print("end check made after the driver ended: finality re-checked for groups %s" % _groups(sorted(read)))
    return 0


def _ops(text):
    return [o for o in text.split(",") if o]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] in (["size"], ["end"]):
        if argv[0] == "size" and len(argv) != 3:
            print("usage: r2run.py size PILOT_DIR/journal.jsonl ROWS")
            return 2
        try:
            return size(argv[1], argv[2]) if argv[0] == "size" else finish(argv[1:])
        except Exception as exc:                 # as r2.py main (F11): anything malformed refuses, no figure printed
            why = exc if isinstance(exc, r2.Refused) else "unreadable input (%s)" % type(exc).__name__
            print("refused: %s" % why)
            return 2
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("rows")
    ap.add_argument("--run", required=True, metavar="DIR")
    ap.add_argument("--group", type=int, default=10)
    ap.add_argument("--lag", type=int, required=True)
    ap.add_argument("--ops-a", type=_ops, required=True)
    ap.add_argument("--ops-b", type=_ops, required=True)
    for k in ("group-requests", "group-per-host", "group-seconds", "run-requests", "run-seconds", "rate-wait"):
        ap.add_argument("--" + k, type=int, required=True)
    ap.add_argument("--accepted", required=True)
    ap.add_argument("--scanner-dir", required=True)
    ap.add_argument("--endpoints", metavar="FILE", type=os.path.abspath, help="scan.py --endpoints, for both readings")
    a = ap.parse_args(argv)
    if a.endpoints:
        rpc.add_private(a.endpoints)
    if a.group < 1 or a.lag < 0 or a.rate_wait < 0 or min(a.group_requests, a.group_per_host, a.group_seconds,
                                                           a.run_requests, a.run_seconds) < 1:
        ap.error("--group and every ceiling and bound: positive ints; --lag and --rate-wait: 0 or more")
    if a.group_seconds > (STATE_WINDOW - a.lag) * 12:     # design 4: never more than the state window allows
        ap.error("--group-seconds: more than the state window allows, (%d - L) x 12 s" % STATE_WINDOW)
    lists = [us for _, _, us in rpc.CHAINS.values()] + [us for _, us in rpc.EVIDENCE.values()]
    for ops in (a.ops_a, a.ops_b):                # as scan.py --operators checks them, and the sets disjoint
        for op in ops:
            if op in rpc.RELAYS or not any(rpc.operator(u) == op for us in lists for u in us):
                ap.error("%r is no operator of rpc.py's endpoints, or is a relay" % op)
        if not all(rpc.chosen(us, ops) for us in lists):
            ap.error("an operator set leaves a chain with no host")
    if set(a.ops_a) & set(a.ops_b):
        ap.error("--ops-a and --ops-b share an operator")
    run = os.path.abspath(a.run)
    if os.path.exists(os.path.join(run, "journal.jsonl")):
        print("refused: %s already holds a journal (no resume of a run)" % a.run)
        return 2
    try:
        rows = r2._load_rows(a.rows)
        with open(a.accepted, "rb") as f:
            listed = f.read()
    except (r2.Refused, OSError) as exc:
        print("refused: %s" % exc)
        return 2
    if not all(r["target"].startswith("eip155:1:") for r in rows):
        print("refused: ROWS holds a row that is not on eip155:1")
        return 2
    scanner = os.path.abspath(a.scanner_dir)
    if not os.path.isdir(scanner) or not os.path.samefile(HERE, scanner):
        print("refused: the driver is not in --scanner-dir, so its own code would not be checked")
        return 2
    problems = r2.file_check(listed, os.path.dirname(scanner), os.path.basename(scanner))
    if problems:
        print("refused: the scanner files are not the accepted list's:\n  " + "\n  ".join(problems))
        return 2
    os.makedirs(run, exist_ok=True)
    global _lock_fd
    _lock_fd, old = _lock(run), {}
    if _lock_fd is None:
        print("refused: another command holds %s" % a.run)
        return 2
    try:
        try:
            net.allow_live(os.path.join(run, "driver.log"))
        except net.NetError as exc:
            print("refused: %s" % exc)
            return 2
        del _stopping[:]
        if threading.current_thread() is threading.main_thread():
            old = {s: signal.signal(s, _on_signal) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        return Driver(a, rows, listed, argv).go()
    finally:
        for s, h in old.items():
            signal.signal(s, h)
        os.close(_lock_fd)
        _lock_fd = None


if __name__ == "__main__":
    if not r2.flags_ok():                         # 13 F8: the operator's command starts the driver as its children
        print("refused: start the driver as python3 -E -s -X pycache_prefix=DIR/pycache r2run.py ...")
        sys.exit(2)
    sys.exit(main())
