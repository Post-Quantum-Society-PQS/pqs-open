# SPDX-License-Identifier: Apache-2.0
# Unaudited research code. Test networks only. Not for use with funds or admin rights.
"""The signer's key directory (design §5.6, §5.10.6, §6.6; owned by GV-08a): the only module that touches one.

One directory holds one LMS key. Its leaf state is written ahead of every signature, in the order of R-ST-1:
(W1) the exclusive directory lock; (W2) `state.json.tmp` with `next = q + 1`, synced; (W3) renamed over
`state.json`, directory synced; (W4) the journal line for q appended to `signatures.jsonl`, synced; (W5) sign;
(W6) self-verify; (W7) the caller writes `sig.json` through `write_out`. A crash at any point can lose a leaf,
never reuse one: `recover` repairs only a journal that lacks the `state.last` line (or ends in a torn line, or in that
line without its newline) and stops on anything else. A missing or damaged `state.json` stops signing; nothing is
ever rebuilt from a guess.

Test hook: the module attribute `TEST_CRASH` (None in production; never read from the environment) set to a point
kills the process with SIGKILL right after W2, W3, W4-torn (half a journal line written), W4, W5, W6 or W7-tmp
(temporary file written, not linked). Only a test sets it, in a process it controls, e.g. a child started as
`python3 -c "import sys, keydir, pqsign; keydir.TEST_CRASH = sys.argv[1]; sys.exit(pqsign.main(sys.argv[2:]))" <point> …`.
"""
import copy
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import signal
import stat
import subprocess
import time
import urllib.parse
from datetime import datetime, timezone

import gatemsg as gm  # first: puts signer/ on sys.path
from gatemsg import GateError
import leg2
import store

HEIGHT = {6: 10, 7: 15, 8: 20}
STATE_VERSION, KEY_VERSION = "pq-gate/state/1", "pq-gate/key/1"
JOURNAL = "signatures.jsonl"

# The shapes of key.json and of the journal's lines, from gatemsg's own field checks (GateError(1) on a fault).
_KEY = gm._obj({"version": gm._const(KEY_VERSION), "backend": gm._enum("soft", "hsm"), "lmsType": gm._int(6, 8),
                "otsType": gm._int(3, 3), "lmsId": gm._hex(16), "publicKey": gm._lms_key},
               {"adapter": gm._str, "hsmLabel": gm._str})
_SIG_LINE = gm._obj({"q": gm._U32, "kind": gm._enum("action", "pq-only", "pop"), "nonce": gm._null_or(gm._U64),
                     "deadline": gm._null_or(gm._U64), "fingerprint": gm._H32, "time": gm._iso})
_RETIRE_LINE = gm._obj({"retire": gm._EVIDENCE, "time": gm._iso})
_ENDPOINTS = gm._obj({"version": gm._const("pq-gate/endpoints/1"), "endpoints": gm._list(gm._str, 2, 2)})


TEST_CRASH = None


def _crash(point):
    if TEST_CRASH == point:
        os.kill(os.getpid(), signal.SIGKILL)


def _hx(b):
    return "0x" + b.hex()


def _unhex(s):
    try:
        return bytes.fromhex(s[2:]) if type(s) is str and s.startswith("0x") else None
    except ValueError:
        return None


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dec(n):
    return None if n is None else str(n)


def _sync_dir(d):
    fd = os.open(d, os.O_RDONLY)
    try:
        store.full_sync(fd)
    finally:
        os.close(fd)


def _derive(secret):
    """§5.6: SEED and I from the 32-byte secret."""
    seed = hashlib.sha256(gm.pad32("pq-gate-signer/v1/lms-seed") + secret).digest()
    return seed, hashlib.sha256(gm.pad32("pq-gate-signer/v1/lms-id") + secret).digest()[:16]


def _line(last, time):
    """The journal line for `state.last`, in one fixed form (W4 and the repair write the same bytes but the time)."""
    return json.dumps({k: last[k] for k in ("q", "fingerprint", "kind", "nonce", "deadline")} | {"time": time},
                      separators=(",", ":")) + "\n"


def _torn_write_of(tail, last):
    """True only if `tail` (no final newline) does not parse and is a prefix of last's line (its time unknown)."""
    try:
        json.loads(tail)
        return False                                   # a complete line is evidence: never deleted
    except ValueError:
        pass
    head = _line(last, "")[:-3]                        # ends in "time":"
    return head.startswith(tail) or tail.startswith(head) and \
        re.fullmatch(r'[0-9TZ:\-]{0,20}"?', tail[len(head):]) is not None


def _unended_line_of(tail, last):
    """True only if `tail` is last's own line, every byte but its final newline, with a real time of its own."""
    try:
        t = json.loads(tail.decode("utf-8"))["time"]
        gm._iso(t, JOURNAL)
    except (ValueError, TypeError, KeyError, GateError):
        return False
    return tail == _line(last, t)[:-1].encode()


_NO_LINKS = {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP}


def write_out(path: str, data: bytes) -> None:
    """W7: `sig.json` or `pop.json` through a synced temporary file and a hard link, so a torn file is never handed
    on and an existing file is never replaced (OSError EEXIST)."""
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)                                   # a stale one (a crash at W7-tmp) or a planted link: never followed
    except FileNotFoundError:
        pass
    store.write_private(tmp, data, os.O_EXCL | os.O_NOFOLLOW)
    _crash("W7-tmp")
    try:
        os.link(tmp, path)                               # EEXIST if anything is at path: never replaces, never follows
    except OSError as e:
        if e.errno not in _NO_LINKS:
            raise
        # ponytail: no hard links here (FAT/exFAT): path is created directly, never replaced, but not atomically; a
        # crash can leave a short file, which a rerun refuses as "a different file": move it and run again
        store.write_private(path, data, os.O_EXCL | os.O_NOFOLLOW)
    finally:
        os.unlink(tmp)
    _sync_dir(os.path.dirname(os.path.abspath(path)))


class KeyDir:
    """Context manager holding the exclusive lock on the directory itself (R-ST-5). A second holder is refused
    (GateError(1)), never made to share. Run `recover()` before anything else that reads or writes state."""

    def __init__(self, path: str):
        self.path = os.path.normpath(path)      # "key/" or "key/." would make O_NOFOLLOW follow a link
        self._fd = None                          # the folder, opened once; every key file is reached through it
        self._st = None

    def __enter__(self):
        try:
            os.mkdir(self.path, 0o700)
        except FileExistsError:
            pass
        except OSError as e:
            raise GateError(1, f"cannot make the key directory: {e.strerror}") from None
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        except OSError as e:
            raise GateError(3, f"{self.path}: not a directory that opens without following a link ({e.strerror}). "
                               "Nothing read or written") from None
        try:
            self._check_modes(fd)                 # before any read of a key file
            # store.locked takes a path; the same exclusive flock is taken here on the handle itself, without waiting
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise GateError(1, "another process holds this key directory (R-ST-5); nothing done") from None
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(self, *exc):
        fd, self._fd, self._st = self._fd, None, None
        os.close(fd)                              # releases the lock

    def _check_modes(self, fd):
        """§5.6: the folder a directory, its files regular files; all owned by this user, no group or other bit."""
        def check(where, st, kind_ok):
            if not kind_ok(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise GateError(3, f"{where}: {stat.filemode(st.st_mode)} owned by uid {st.st_uid}; a key folder must "
                                   "be a directory of regular files, owned by you, with no group or other permission. "
                                   "Nothing read or written")
        check(self.path, os.fstat(fd), stat.S_ISDIR)
        for name in os.listdir(fd):
            check(os.path.join(self.path, name), os.stat(name, dir_fd=fd, follow_symlinks=False), stat.S_ISREG)

    # ------------------------------------------------------------ files

    def _open(self, name, flags):
        return os.open(name, flags | os.O_NOFOLLOW, 0o600, dir_fd=self._fd)

    def _read(self, name):
        with os.fdopen(self._open(name, os.O_RDONLY), "rb") as f:
            return f.read()

    def _exists(self, name):
        try:
            os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False

    def _write(self, name, data, how=os.O_TRUNC):
        """store.write_private, through the folder handle: mode 600, forced to disk before returning."""
        with os.fdopen(self._open(name, os.O_WRONLY | os.O_CREAT | how), "wb") as f:
            f.write(data)
            f.flush()
            store.full_sync(f.fileno())

    def _rename(self, src, dst):
        # os.replace takes no dir_fd on macOS; os.rename with both dir_fds is renameat, which replaces atomically
        os.rename(src, dst, src_dir_fd=self._fd, dst_dir_fd=self._fd)
        store.full_sync(self._fd)

    def _replace(self, name, data):
        self._write(name + ".tmp", data)
        self._rename(name + ".tmp", name)

    def _held(self):
        if self._fd is None:
            raise GateError(2, "KeyDir used outside its with-block")

    def _ready(self):
        self._held()
        if self._st is None:
            raise GateError(3, "recover() has not run in this process; nothing done")
        return self._st

    def _json(self, name, kind=None):
        """Read a key file through the handle; with `kind`, the checks of gatemsg.load. GateError(1) on a fault."""
        try:
            raw = self._read(name)
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise GateError(1, f"{name}: cannot read ({type(e).__name__})") from None
        if len(raw) > gm.MAX_FILE_BYTES:
            raise GateError(1, f"{name}: larger than {gm.MAX_FILE_BYTES} bytes")
        obj = gm._parse(text, name)
        if kind:
            gm._KINDS[kind](obj, name)
        return obj

    def _write_checked(self, name, obj, kind):
        """Write `name` atomically, but only if gatemsg's checks accept what would be written."""
        self._write(name + ".tmp", (json.dumps(obj, indent=1) + "\n").encode())
        try:
            self._json(name + ".tmp", kind)
        except GateError:
            os.unlink(name + ".tmp", dir_fd=self._fd)
            raise
        self._rename(name + ".tmp", name)

    def _save(self, st, crash=False):
        """W2 and W3. self._st changes only once the new state is durable. Raises OSError on a failed write."""
        self._write("state.json.tmp", (json.dumps(st, indent=1) + "\n").encode())
        if crash:
            _crash("W2")
        self._rename("state.json.tmp", "state.json")
        self._st = st
        if crash:
            _crash("W3")

    def _append(self, line, crash=False):
        """W4: one complete line, synced. Raises OSError on a failed write."""
        new = not self._exists(JOURNAL)
        data = (_line(line, line["time"]) if "q" in line else json.dumps(line, separators=(",", ":")) + "\n").encode()
        if crash and TEST_CRASH == "W4-torn":
            self._write(JOURNAL, data[:len(data) // 2], os.O_APPEND)
            _crash("W4-torn")
        self._write(JOURNAL, data, os.O_APPEND)
        if new:
            store.full_sync(self._fd)
        if crash:
            _crash("W4")

    def _stop(self, why):
        """Set `stopped` (durably if the disk lets us; in memory always) and exit 3. Never retires (R-ST-3, -4)."""
        self._st = dict(self._st, stopped=True)
        try:
            self._save(self._st)
        except OSError:
            pass
        raise GateError(3, f"{why}. The key is stopped until restart")

    def _journal(self):
        """Every complete line of the journal, checked; a damaged line stops the key."""
        try:
            text = self._read(JOURNAL).decode("utf-8")
        except FileNotFoundError:
            return []
        except (OSError, UnicodeDecodeError) as e:
            self._stop(f"journal unreadable ({type(e).__name__})")
        lines = []
        for i, s in enumerate(text.split("\n")[:-1], 1):
            try:
                line = gm._parse(s, f"{JOURNAL}:{i}")
                (_SIG_LINE if type(line) is dict and "q" in line else _RETIRE_LINE)(line, f"{JOURNAL}:{i}")
            except GateError as e:
                self._stop(f"damaged journal line: {e.message}")
            lines.append(line)
        return lines

    # ------------------------------------------------------------ §5.10.8 interface

    def create(self, lms_type: int, backend: str = "soft", adapter: str | None = None,
               hsm_label: str | None = None) -> dict:
        self._held()
        if os.listdir(self._fd):
            raise GateError(1, "the directory is not empty; a key is made only in a new directory")
        if lms_type not in HEIGHT or backend not in ("soft", "hsm") or (backend == "hsm") != (adapter is not None):
            raise GateError(1, "lms_type must be 6, 7 or 8; backend soft, or hsm with an adapter")
        key = {"version": KEY_VERSION, "backend": backend, "lmsType": lms_type, "otsType": 3}
        if backend == "hsm":
            hss = _unhex(self._adapter(adapter, {"op": "pubkey"}).get("hssPublicKey"))
            if hss is None or len(hss) != 60 or hss[:4] != leg2.u32(1) or hss[4:12] != leg2.u32(lms_type) + leg2.u32(3):
                raise GateError(1, "the module's key is not an HSS key with L = 1 of the asked LMS type and W4")
            pub = hss[4:]
            key["adapter"] = adapter
            if hsm_label is not None:
                key["hsmLabel"] = hsm_label
        if backend == "soft":
            secret = os.urandom(32)
            self._write("secret", secret, os.O_EXCL)
            seed, ident = _derive(secret)
            T = leg2.lms_tree(seed, ident, lms_type, 3)
            self._replace("tree.cache", b"".join(T))
            pub = leg2.lms_public_key(lms_type, 3, ident, T[1])
        key.update(lmsId=_hx(pub[8:24]), publicKey=_hx(pub))
        self._replace("key.json", (json.dumps(key, indent=1) + "\n").encode())
        self._replace(JOURNAL, b"")
        st = {"version": STATE_VERSION, "next": 0, "last": None, "pending": None, "retired": False, "stopped": False}
        self._replace("state.json", (json.dumps(st, indent=1) + "\n").encode())   # last: usable now
        return key

    def key(self) -> dict:
        self._held()
        k = self._json("key.json")
        _KEY(k, "key.json")
        pub = _unhex(k["publicKey"])
        if pub[:4] != leg2.u32(k["lmsType"]) or _hx(pub[8:24]) != k["lmsId"] or (k["backend"] == "hsm") != ("adapter" in k):
            raise GateError(1, "key.json: lmsType, lmsId, publicKey or adapter disagree")
        return k

    def binding(self) -> dict | None:
        self._held()
        return self._json("binding.json", "binding") if self._exists("binding.json") else None

    def state(self) -> dict:
        return copy.deepcopy(self._ready())

    def write_binding(self, binding: dict) -> None:
        self._ready()
        if any(line.get("kind") in ("action", "pq-only") for line in self._journal()):
            raise GateError(1, "an action or PQ-only signature was released under this binding; it cannot change")
        self._write_checked("binding.json", binding, "binding")

    def recover(self) -> None:
        """R-ST-1's crash table. Repairs only a journal missing the `state.last` line, or ending in that line torn or
        without its newline; anything else stops."""
        self._held()
        self._st = None
        if self._exists("state.json.tmp"):
            os.unlink("state.json.tmp", dir_fd=self._fd)
            store.full_sync(self._fd)
        try:
            st = self._json("state.json", "state")
        except GateError as e:
            raise GateError(3, f"state.json missing or damaged ({e.message}); nothing signed. Retire this key "
                               "unless you know why (R-ST-6)") from None
        self._st = st
        last = st["last"]
        if not self._exists(JOURNAL):
            self._stop("signatures.jsonl is missing (create always writes it); restore or copy?")
        raw = self._read(JOURNAL)
        if last is not None and raw and not raw.endswith(b"\n") and _unended_line_of(raw[raw.rfind(b"\n") + 1:], last):
            try:                                        # W4 cut only before its newline: finish the line, synced
                self._write(JOURNAL, b"\n", os.O_APPEND)
            except OSError as e:
                self._stop(f"journal repair failed ({e.strerror})")
            raw += b"\n"
        if raw and not raw.endswith(b"\n"):           # torn last line: delete it only if it is W4's own torn write
            cut = raw.rfind(b"\n") + 1
            try:
                torn = last is not None and _torn_write_of(raw[cut:].decode("utf-8"), last)
            except UnicodeDecodeError:
                torn = False
            if not torn:
                self._stop("the journal's last line has no newline and is not a torn write of state.last's line")
            fd = self._open(JOURNAL, os.O_WRONLY)
            try:
                os.ftruncate(fd, cut)
                store.full_sync(fd)
            finally:
                os.close(fd)
        lines = self._journal()
        qs = [line["q"] for line in lines if "q" in line]
        state_says = f"state.next {st['next']}, state.last.q {last and last['q']}"
        if last is not None and not qs and last["q"] > 0:
            self._stop(f"journal empty; {state_says}")
        try:
            soft = self.key()["backend"] == "soft"
        except GateError as e:
            self._stop(f"key.json unreadable ({e.message})")
        if soft and last is not None and (qs != list(range(len(qs))) or len(qs) not in (last["q"], last["q"] + 1)):
            self._stop(f"journal leaves do not run from 0 to state.last.q without a gap; {state_says}")
        if any(b <= a for a, b in zip(qs, qs[1:])):
            self._stop(f"journal leaves not strictly increasing; {state_says}")
        if last is None and qs:
            self._stop(f"journal holds signatures but state.last is null; journal's highest q {qs[-1]}")
        if st["next"] <= max(qs + ([last["q"]] if last else []), default=-1):
            self._stop(f"state.next is not above the highest leaf used; {state_says}, journal's highest q "
                       f"{qs[-1] if qs else None}")
        if last is not None:
            if qs and qs[-1] > last["q"]:
                self._stop(f"journal ahead of the state: journal's highest q {qs[-1]}; {state_says}")
            same = [line for line in lines if line.get("q") == last["q"]]
            if same and {k: same[0][k] for k in last} != last:
                self._stop(f"journal line for q {last['q']} differs from state.last (another message?)")
            if not same:
                try:
                    self._append(dict(last, time=_now()))
                except OSError as e:
                    self._stop(f"journal repair failed ({e.strerror})")
        if any("retire" in line for line in lines) and not st["retired"]:
            try:                                          # a retire whose flag write did not finish
                self._save(dict(st, retired=True))
            except OSError as e:
                self._stop(f"state write failed ({e.strerror})")

    def endpoints(self) -> tuple[str, str]:
        self._held()
        try:
            o = self._json("endpoints.json")
            _ENDPOINTS(o, "endpoints.json")
            a, b = (urllib.parse.urlsplit(u) for u in o["endpoints"])
            if {a.scheme, b.scheme} - {"http", "https"} or not a.hostname or not b.hostname or a.hostname == b.hostname:
                raise GateError(1, "two http(s) URLs with different hosts needed")
        except (GateError, ValueError) as e:
            raise GateError(2, f"no valid endpoints.json: {getattr(e, 'message', e)}; run endpoints set") from None
        return tuple(o["endpoints"])

    def _chain(self, onchain_next):
        if type(onchain_next) is not list or len(onchain_next) != 2 or \
                any(type(n) is not int or n < 0 for n in onchain_next):
            raise GateError(1, "two on-chain next values needed, one per endpoint")
        return onchain_next

    def check_chain(self, onchain_next: list[int]) -> None:
        st = self._ready()
        a, b = self._chain(onchain_next)
        if max(a, b) > st["next"] or a != b:
            try:
                slot = self.binding()["slot"]
            except (GateError, TypeError):
                slot = "?"
            self._stop(f"slot {slot}: local next {st['next']}; endpoint A says {a}, endpoint B "
                       f"says {b}. Possible restore or copy, or a wrong endpoint. Nothing signed")

    def restart(self, onchain_next: list[int]) -> None:
        self.recover()
        a, b = self._chain(onchain_next)
        if max(a, b) > self._st["next"]:
            raise GateError(3, f"an endpoint shows the chain ahead (local next {self._st['next']}, endpoints {a} and "
                               f"{b}); still stopped")
        try:
            self._save(dict(self._st, stopped=False))
        except OSError as e:
            self._stop(f"state write failed ({e.strerror})")

    def retire(self, evidence: dict | None = None) -> None:
        st = self._ready()
        if evidence is not None:
            line = {"retire": evidence, "time": _now()}
            _RETIRE_LINE(line, "retire evidence")
            try:
                self._append(line)
            except OSError as e:
                self._stop(f"journal write failed ({e.strerror})")
        try:
            self._save(dict(st, retired=True))
        except OSError as e:
            self._stop(f"state write failed ({e.strerror})")

    def sign(self, message: bytes, kind: str, op: int | None, nonce: int | None, deadline: int | None,
             n_calls: int | None, key_only: bool, hatch_pending: bool) -> tuple[int, bytes]:
        # R-ST-1: a recovered directory that is neither retired nor stopped.
        st = self._ready()
        if st["retired"]:
            raise GateError(1, "this key is retired and never signs again")
        if st["stopped"]:
            raise GateError(3, "this key is stopped; run restart")
        u64 = lambda n: type(n) is int and 0 <= n < 1 << 64  # noqa: E731
        if not (type(message) is bytes and (
                kind == "action" and op is None and u64(nonce) and u64(deadline) and type(n_calls) is int and n_calls >= 0
                or kind == "pq-only" and op in (1, 2) and u64(nonce) and u64(deadline) and n_calls is None
                or kind == "pop" and op is nonce is deadline is n_calls is None)):
            raise GateError(1, "sign: kind, op, nonce, deadline and n_calls do not fit together")
        key = self.key()
        fph = _hx(gm.fingerprint(message))
        lines = [line for line in self._journal() if "q" in line]
        # R-ST-2 (and R-ST-7: a hardware module picks its own q, so it never re-signs byte-identically).
        last = st["last"]
        resign = key["backend"] == "soft" and last is not None and last["fingerprint"] == fph
        if not resign and any(line["fingerprint"] == fph for line in lines):
            raise GateError(1, f"this message was already signed at a leaf below next ({st['next']}); not again")
        q = last["q"] if resign else st["next"]
        self._reserved(key, q, kind, op, key_only, hatch_pending)          # R-ST-8
        if kind != "pop" and not (kind == "pq-only" and op == 2 or kind == "action" and n_calls == 0):   # R-ST-10
            # per counter: every action (key-only included) has kind "action" and uses `nonce`; PQ-only uses `pqNonce`
            counter, now = "nonce" if kind == "action" else "pqNonce", time.time()
            for line in lines:
                if line["kind"] == kind and line["nonce"] == str(nonce) and line["fingerprint"] != fph and \
                        now <= int(line["deadline"]):
                    cancel = "an OP 2 (at pqNonce) or an empty action" if kind == "action" else "an OP 2"
                    raise GateError(1, f"leaf {line['q']} signed another message at {counter} {nonce} whose deadline "
                                       f"has not passed; only the cancel ({cancel}) may be signed")
        new_last = {"q": q, "fingerprint": fph, "kind": kind, "nonce": _dec(nonce), "deadline": _dec(deadline)}
        if key["backend"] == "hsm":
            return self._sign_hsm(key, message, new_last, kind, op, key_only, hatch_pending)
        seed, ident, T = self._tree(key)                                    # before any write
        if not resign:
            try:
                self._save(dict(st, next=q + 1, last=new_last), crash=True)   # W2, W3
                self._append(dict(new_last, time=_now()), crash=True)          # W4
            except OSError as e:
                self._stop(f"state write failed ({e.strerror}); nothing signed")
        C = hmac.new(seed, gm.pad32("pq-gate-signer/v1/lms-C") + ident + leg2.u32(q) + message, hashlib.sha256).digest()
        sig = leg2.lms_sign(seed, ident, q, key["lmsType"], 3, C, message, T)  # W5
        _crash("W5")
        if leg2.lms_candidate_root(ident, key["lmsType"], 3, message, sig) != (T[1], q):   # W6
            self._stop(f"own signature at leaf {q} does not verify; the leaf stays used")
        _crash("W6")
        return q, sig

    def _reserved(self, key, q, kind, op, key_only, hatch_pending):
        """R-ST-8: the last RESERVED_LEAVES leaves only for key-only actions and the two PQ-only operations; the last
        EVICTION_LEAVES only for key-only actions (R-LEAF-T item 1; the gate's executePqOnly refuses them, R-PQO-2)."""
        top = 1 << HEIGHT[key["lmsType"]]
        start = top - gm.RESERVED_LEAVES
        if q >= top:
            raise GateError(1, "every leaf of this key is used")
        if kind == "pq-only" and q >= top - gm.EVICTION_LEAVES:
            raise GateError(1, f"leaf {q} is in the last {gm.EVICTION_LEAVES} leaves (from {top - gm.EVICTION_LEAVES}): "
                               "only key-only actions may use them; the gate refuses a PQ-only operation there "
                               "(ReservedLeaf, R-PQO-2)")
        no_normal_left = self._st["next"] >= start
        if q >= start and not (kind == "action" and key_only or kind == "pq-only" and op == 1
                               or kind == "pq-only" and op == 2 and (hatch_pending or no_normal_left)):
            raise GateError(1, f"leaf {q} is in the reserved range (from {start}): only key-only actions and PQ-only "
                               "operations may use it")

    def _tree(self, key):
        """SEED, I and the cached tree, checked against key.json's public key before any use."""
        try:
            secret, raw = self._read("secret"), self._read("tree.cache")
        except OSError as e:
            raise GateError(1, f"cannot read secret or tree.cache ({type(e).__name__}); run rebuild-tree") from None
        seed, ident = _derive(secret)
        pub, n = _unhex(key["publicKey"]), 1 << HEIGHT[key["lmsType"]]
        T = [raw[i:i + 32] for i in range(0, len(raw), 32)]
        if len(secret) != 32 or ident != pub[8:24] or len(raw) != 64 * n or T[1] != pub[24:] or any(
                T[r] != leg2.sha256(ident + leg2.u32(r) + leg2.D_INTR + T[2 * r] + T[2 * r + 1]) for r in range(1, n)):
            raise GateError(1, "secret or tree.cache does not give this key's public key; run rebuild-tree")
        return seed, ident, T

    def _adapter(self, adapter, request):
        """One request of the §5.10.8 hardware protocol; a failure comes back as {"error": …}."""
        try:
            p = subprocess.run([adapter], input=json.dumps(request) + "\n", capture_output=True, text=True)
            reply = json.loads(p.stdout.splitlines()[0])
        except (OSError, ValueError, IndexError):
            return {"error": "device", "detail": "no reply from the adapter"}
        return reply if type(reply) is dict else {"error": "other", "detail": "reply is not an object"}

    def _sign_hsm(self, key, message, new_last, kind, op, key_only, hatch_pending):
        """R-ST-7: `pending` durable before asking; the q the module returns recorded; verified before release."""
        try:
            self._save(dict(self._st, pending=new_last["fingerprint"]), crash=True)
        except OSError as e:
            self._stop(f"state write failed ({e.strerror}); nothing asked")
        reply = self._adapter(key["adapter"], {"op": "sign", "message": _hx(message)})
        if "error" in reply:
            self._stop(f"hardware module: {str(reply.get('error'))[:20]}")
        hss = _unhex(reply.get("hssSignature"))
        if hss is None or hss[:4] != leg2.u32(0):
            self._stop("the module's HSS signature does not have Nspk = 0")
        sig, pub = hss[4:], _unhex(key["publicKey"])
        q = int.from_bytes(sig[:4], "big")
        if leg2.lms_candidate_root(pub[8:24], key["lmsType"], 3, message, sig) != (pub[24:], q):
            self._stop("the module's signature does not verify against publicKey")
        if q < self._st["next"]:
            self._stop(f"the module signed at leaf {q}, below local next {self._st['next']}")
        try:
            self._reserved(key, q, kind, op, key_only, hatch_pending)
        except GateError as e:
            self._stop(f"the module's leaf: {e.message}")
        new_last = dict(new_last, q=q)
        try:
            self._save(dict(self._st, next=q + 1, last=new_last, pending=None))
            self._append(dict(new_last, time=_now()))
        except OSError as e:
            self._stop(f"state write failed ({e.strerror}); signature not released")
        return q, sig

    # ------------------------------------------------------------ books

    def _book(self, name, kind):
        if not self._exists(name):
            return {"version": f"pq-gate/{kind}/1", "entries": []}
        return self._json(name, kind)

    def keybook_add(self, entry: dict) -> None:
        """Review ruling: a key for a slot replaces that slot's entry (one entry per slot and per identifier)."""
        self._held()
        book = self._book("keybook.json", "keybook")
        book["entries"] = [e for e in book["entries"] if e["slot"] != entry.get("slot")] + [entry]
        self._write_checked("keybook.json", book, "keybook")

    def keybook(self) -> dict:
        self._held()
        return self._book("keybook.json", "keybook")

    def keybook_find(self, lms_key: bytes) -> dict | None:
        self._held()
        return next((e for e in self._book("keybook.json", "keybook")["entries"] if _unhex(e["lmsKey"]) == lms_key), None)

    def addressbook(self) -> dict:
        self._held()
        return self._book("addressbook.json", "addressbook")
