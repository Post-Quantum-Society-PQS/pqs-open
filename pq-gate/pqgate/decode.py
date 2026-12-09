# SPDX-License-Identifier: Apache-2.0
# Unaudited research code. Test networks only. Not for use with funds or admin rights.
"""Decoder and display of a gate action (design §5.10.8, §6.7 step 3, §6.7.1; owned by GV-09).

Pure: no files, no network (confirm() reads only the terminal it is given). A signer reads this display and
nothing else, so:
- every call and every argument is shown in full, never shortened;
- calldata is decoded only when it is the exact canonical ABI encoding of a known function (offsets where
  Solidity's encoder puts them, zero padding, clean upper bits, no trailing bytes); anything else is shown
  as hex at warn or danger with a line saying it was not decoded;
- calls nested deeper than MAX_DEPTH are shown as hex at danger, but are still walked for the key-book check;
- render() escapes every character outside printable ASCII, and the backslash itself.
"""
import os
import termios
from dataclasses import dataclass

from gatemsg import Call, key_fingerprint, selector  # noqa: F401  (Call: the type of decode_action's calls)
from keccak import keccak256  # on sys.path once gatemsg is imported

MAX_DEPTH = 3          # §6.7 step 3
_WALK_DEPTH = 32       # below MAX_DEPTH nothing is shown, but addSigner/replaceSignerKey are still checked;
                       # below _WALK_DEPTH nothing is searched, and the display says so
LEVELS = ("info", "warn", "danger")


@dataclass(frozen=True)
class Line:
    depth: int
    level: str   # info, warn, danger
    text: str


class KeyNotInBook(Exception):
    """An addSigner/replaceSignerKey whose full 56-byte key is not in the signer's key book (R-ST-11)."""

    def __init__(self, slot: int, key_fingerprint: bytes):
        super().__init__(f"KEY NOT IN YOUR KEY BOOK: slot {slot}, key fingerprint {key_fingerprint.hex()[:16]}")
        self.slot = slot
        self.key_fingerprint = key_fingerprint


# ---------------------------------------------------------------- strict ABI decoding

class _Bad(Exception):
    pass


def _split(inner):
    """Top-level comma split of a tuple's inside: "a,(b,c)[],d" -> ["a", "(b,c)[]", "d"]."""
    parts, depth, cur = [], 0, ""
    for ch in inner:
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    if cur:
        parts.append(cur)
    return parts


def _dyn(t):
    return t == "bytes" or t.endswith("[]") or t.startswith("(") and any(_dyn(x) for x in _split(t[1:-1]))


def _head(t):
    if _dyn(t):
        return 32
    if t.startswith("("):
        return sum(_head(x) for x in _split(t[1:-1]))
    return 32


def _word(data, pos):
    if pos + 32 > len(data):
        raise _Bad(f"needs bytes {pos}..{pos + 32}, data has {len(data)}")
    return int.from_bytes(data[pos:pos + 32], "big")


def _static(t, data, pos):
    if t.startswith("("):
        return _tuple(_split(t[1:-1]), data, pos)[0]
    w = _word(data, pos)
    if t.startswith("uint"):
        if w >> int(t[4:]):
            raise _Bad(f"{t} with dirty upper bits")
        return w
    if t == "address":
        if w >> 160:
            raise _Bad("address with dirty upper bits")
        return w
    if t == "bool":
        if w > 1:
            raise _Bad("bool that is not 0 or 1")
        return bool(w)
    n = int(t[5:])                                     # bytesN
    if any(data[pos + n:pos + 32]):
        raise _Bad(f"{t} with dirty lower bytes")
    return data[pos:pos + n]


def _dynamic(t, data, at):
    """Value and encoded length of a dynamic value starting at `at`."""
    if t == "bytes":
        n = _word(data, at)
        pad = -n % 32
        if at + 32 + n + pad > len(data):
            raise _Bad("bytes run past the end of the data")
        if any(data[at + 32 + n:at + 32 + n + pad]):
            raise _Bad("bytes with non-zero padding")
        return data[at + 32:at + 32 + n], 32 + n + pad
    if t.endswith("[]"):
        n = _word(data, at)
        if n * _head(t[:-2]) > len(data) - at - 32:
            raise _Bad("array longer than the data")
        values, size = _tuple([t[:-2]] * n, data, at + 32)
        return values, 32 + size
    return _tuple(_split(t[1:-1]), data, at)


def _tuple(types, data, start):
    """Decode a tuple at `start`; each dynamic part must sit exactly where the canonical encoder puts it.
    Returns (values, encoded length)."""
    values, pos, tail = [], start, sum(_head(t) for t in types)
    for t in types:
        if _dyn(t):
            off = _word(data, pos)
            if off != tail:
                raise _Bad(f"offset {off} where the canonical encoding has {tail} (overlap, gap or outside)")
            v, size = _dynamic(t, data, start + off)
            tail += size
        else:
            v = _static(t, data, pos)
        values.append(v)
        pos += _head(t)
    return values, tail


def _decode(types, body):
    values, size = _tuple(types, body, 0)
    if size != len(body):
        raise _Bad(f"{len(body) - size} bytes after the arguments")
    return values


# ---------------------------------------------------------------- known functions (§6.7.1)

_CALL_T = "(address,uint256,bytes,uint256)"
_ACTION_T = f"(uint64,uint64,{_CALL_T}[])"
_TUPLE_NAMES = {_CALL_T: ("target", "value", "data", "minGas"),
                _ACTION_T: ("nonce", "deadline", "calls"),
                "(uint8,bytes)": ("slot", "lmsSig"),
                "(address,uint8,uint32,uint32,bytes[])": ("classical", "threshold", "dropDelay", "hatchDelay",
                                                          "lmsKeys")}
_FAMILIES = {"gate": "PQGate", "timelock": "TimelockController v4.9/v5", "pa4": "ProxyAdmin v4",
             "pa": "ProxyAdmin v4/v5 (or any Ownable)", "erc20": "ERC-20"}
_FUNCS = {}   # selector -> (family, signature, argument names)
for _fam, _sig, _names in (
        # gate: every function of §5.1.4
        ("gate", f"initialize((address,uint8,uint32,uint32,bytes[]),bytes[])", "init pops"),
        ("gate", f"execute({_ACTION_T},(uint8,bytes)[])", "a sigs"),
        ("gate", "executePqOnly(uint8,uint64,uint64,(uint8,bytes)[])", "op nonce deadline sigs"),
        ("gate", "addSigner(uint8,bytes,bytes)", "slot lmsKey pop"),
        ("gate", "replaceSignerKey(uint8,bytes,bytes)", "slot lmsKey pop"),
        ("gate", "removeSigner(uint8)", "slot"),
        ("gate", "setThreshold(uint8)", "k"),
        ("gate", "scheduleClassicalChange(address)", "newClassical"),
        ("gate", "cancelClassicalChange()", ""),
        ("gate", "cancelHatch()", ""),
        ("gate", "applyClassicalChange()", ""),
        ("gate", f"hatchPropose({_CALL_T}[])", "calls"),
        ("gate", f"hatchExecute({_CALL_T}[])", "calls"),
        ("gate", "nonce()", ""), ("gate", "threshold()", ""), ("gate", "activeSlots()", ""),
        ("gate", "classical()", ""), ("gate", "dropDelay()", ""), ("gate", "hatchDelay()", ""),
        ("gate", "seenLmsId(bytes16)", "id"),
        ("gate", f"actionMessage({_ACTION_T})", "a"),
        ("gate", "pqOnlyMessage(uint8,uint64,uint64)", "op nonce deadline"),
        ("gate", "popMessage(uint8,bytes)", "slot lmsKey"),
        ("gate", "signer(uint8)", "slot"), ("gate", "leavesLeft(uint8)", "slot"),
        ("gate", "pending()", ""), ("gate", "hatch()", ""),
        # TimelockController v4.9 and v5 (same selectors)
        ("timelock", "schedule(address,uint256,bytes,bytes32,bytes32,uint256)", "target value data predecessor salt delay"),
        ("timelock", "scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
         "targets values payloads predecessor salt delay"),
        ("timelock", "execute(address,uint256,bytes,bytes32,bytes32)", "target value payload predecessor salt"),
        ("timelock", "executeBatch(address[],uint256[],bytes[],bytes32,bytes32)", "targets values payloads predecessor salt"),
        ("timelock", "cancel(bytes32)", "id"),
        ("timelock", "updateDelay(uint256)", "newDelay"),
        ("timelock", "grantRole(bytes32,address)", "role account"),
        ("timelock", "revokeRole(bytes32,address)", "role account"),
        ("timelock", "renounceRole(bytes32,address)", "role account(v4.9)/callerConfirmation(v5)"),
        # ProxyAdmin v4; v5 shares upgradeAndCall, transferOwnership, renounceOwnership
        ("pa4", "upgrade(address,address)", "proxy implementation"),
        ("pa", "upgradeAndCall(address,address,bytes)", "proxy implementation data"),
        ("pa4", "changeProxyAdmin(address,address)", "proxy newAdmin"),
        ("pa", "transferOwnership(address)", "newOwner"),
        ("pa", "renounceOwnership()", ""),
        # ERC-20
        ("erc20", "transfer(address,uint256)", "to amount"),
        ("erc20", "approve(address,uint256)", "spender amount")):
    _s = selector(_sig)
    assert _s not in _FUNCS, _sig
    _FUNCS[_s] = (_fam, _sig, _names.split())

_GATE_SELF = ("addSigner", "replaceSignerKey", "removeSigner", "setThreshold", "scheduleClassicalChange",
              "cancelClassicalChange", "cancelHatch")
_GATE_SELECTORS = {s: f[1] for s, f in _FUNCS.items() if f[0] == "gate"}   # every function of §5.1.4
_ROLES = {bytes(32): "DEFAULT_ADMIN_ROLE"}
for _r in ("TIMELOCK_ADMIN_ROLE", "PROPOSER_ROLE", "EXECUTOR_ROLE", "CANCELLER_ROLE", "MINTER_ROLE", "PAUSER_ROLE",
           "UPGRADER_ROLE", "BURNER_ROLE", "ADMIN_ROLE", "OPERATOR_ROLE"):
    _ROLES[keccak256(_r.encode())] = _r


def _q(s):
    """A book name or label in double quotes; a quote inside cannot end it early."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _as_int(x):
    return int(x, 16) if isinstance(x, str) else int(x)


def _as_bytes(x):
    return bytes.fromhex(x[2:]) if isinstance(x, str) else bytes(x)


# ---------------------------------------------------------------- decoding an action

class _Ctx:
    def __init__(self, gate, addressbook, keybook, quorum):
        self.gate = gate
        self.out = []
        self.labels = {}
        for e in (addressbook or {}).get("entries", []):
            self.labels.setdefault(_as_int(e["address"]), []).append(e["label"])
        self.keys = {}
        for e in (keybook or {}).get("entries", []):
            self.keys.setdefault(_as_bytes(e["lmsKey"]), []).append(e)
        self.quorum = tuple(quorum) if quorum is not None else None
        self.limit = MAX_DEPTH

    def emit(self, depth, level, text):
        self.out.append(Line(depth, level, text))

    def addr(self, a):
        tags = ["THIS GATE"] if a == self.gate else []
        if a in self.labels:
            tags.append("your label: " + " / ".join(_q(x) for x in self.labels[a]))
        elif a != self.gate:
            tags.append("NOT IN YOUR ADDRESS BOOK")
        return f"0x{a:040x} ({'; '.join(tags)})"

    def hexdump(self, depth, level, data):
        self.emit(depth, level, f"data ({len(data)} bytes): 0x{data.hex()}")
        self.flag_gate_selectors(depth, data)

    def flag_gate_selectors(self, depth, data):
        """D5: for every bytes value shown as hex, name each gate function whose selector appears in it."""
        for sel, sig in _GATE_SELECTORS.items():
            if sel in data:
                name = sig[:sig.index("(")]
                self.emit(depth, "danger", f"THE HEX CONTAINS THE SELECTOR OF THE GATE FUNCTION {name.upper()} "
                                           f"[{sig}]: IT MAY BE A HIDDEN GATE CALL; A KEY INSIDE IT CANNOT BE "
                                           "CHECKED AGAINST YOUR KEY BOOK")

    def key_check(self, data):
        """R-ST-11, read the way Solidity's decoder reads it (lenient), so no encoding trick hides a key."""
        body = data[4:]
        try:
            slot, off = _word(body, 0), _word(body, 32)
            n = _word(body, off)
        except _Bad:
            return                                     # the gate's decoder reverts: nothing is installed
        if slot > 255 or off + 32 + n > len(body):
            return
        key = body[off + 32:off + 32 + n]
        if key not in self.keys:
            raise KeyNotInBook(slot, key_fingerprint(key))

    def call(self, depth, head, target, value, data, min_gas=None, new_impl=None):
        if depth > self.limit:
            if self.limit != MAX_DEPTH:
                self.cut[0] = True                     # a shadow walk stops at _WALK_DEPTH
                return
            shadow = self._shadow()
            shadow.call(depth, head, target, value, data, min_gas)
            if shadow.cut[0]:
                self.emit(depth, "danger", f"NESTED TOO DEEP TO READ (MORE THAN {_WALK_DEPTH} LEVELS): THE DECODER DID "
                                           "NOT SEARCH IT. DO NOT SIGN UNLESS IT IS DECODED BY OTHER MEANS")
            self.emit(depth, "danger", f"NOT DECODED: {head} is nested deeper than {MAX_DEPTH} levels; read the hex")
            self.emit(depth, "danger", f"to {self.addr(target)}")
            if value:
                self.emit(depth, "danger", f"VALUE: {value} WEI, NOT ZERO")
            self.hexdump(depth, "danger", data)
            return
        known = (target == self.gate or target in self.labels) and new_impl is None
        self.emit(depth, "danger" if target == self.gate else "info" if known else "warn", f"{head} to {self.addr(target)}")
        if new_impl is not None:
            self.emit(depth, "danger", f"THIS CALL RUNS ON THE NEW IMPLEMENTATION 0x{new_impl:040x}, NOT ON THE CODE "
                                       "THE PROXY HAS NOW: ITS FUNCTION IS NAMED FROM THE SELECTOR ONLY")
        if value:
            self.emit(depth, "danger", f"VALUE: {value} WEI, NOT ZERO")
        elif value is not None:
            self.emit(depth, "info", "value: 0 wei")
        if min_gas is not None:
            self.emit(depth, "info", f"minGas: {min_gas}")
        if not data:
            self.emit(depth, "danger" if target == self.gate else "warn", "no data: a plain call with empty calldata")
            return
        f = _FUNCS.get(data[:4]) if len(data) >= 4 else None
        if f is None:
            level = "danger" if target == self.gate else "warn"
            self.emit(depth, level, "UNKNOWN CALL: read the hex")
            self.hexdump(depth, level, data)
            return
        family, sig, names = f
        name = sig[:sig.index("(")]
        types = _split(sig[len(name) + 1:-1])
        if name in ("addSigner", "replaceSignerKey"):
            self.key_check(data)
        try:
            values = _decode(types, data[4:])
        except _Bad as e:
            self.emit(depth, "danger", f"NOT DECODED: the data starts with the selector of {_FAMILIES[family]} {sig} "
                                       f"but is not its exact encoding ({e}); read the hex")
            self.hexdump(depth, "danger", data)
            return
        self.function(depth, target, family, sig, name, names, types, values, new_impl)

    def _shadow(self):
        s = _Ctx.__new__(_Ctx)
        s.__dict__.update(self.__dict__, out=[], limit=_WALK_DEPTH, cut=[False])
        return s

    def function(self, depth, target, family, sig, name, names, types, values, new_impl=None):
        level = "info" if new_impl is None else "warn"
        if target == self.gate:
            level = "danger"
            if family != "gate":
                self.emit(depth, "danger", "THE GATE HAS NO SUCH FUNCTION: THIS CALL WILL REVERT")
            elif name in _GATE_SELF:
                self.gate_self(depth, name, values)
            else:
                self.emit(depth, "danger", f"THE GATE CALLS ITS OWN {name.upper()}: NOT A SELF-CALL THE TOOLS MAKE")
        elif family == "gate":
            self.emit(depth, "warn", "A PQGATE FUNCTION, BUT THE TARGET IS NOT THIS GATE")
        if target != self.gate and target not in self.labels and new_impl is None:
            self.emit(depth, "warn", "named from the selector only: the decoder cannot see what code the target runs")
        self.emit(depth, level, f"function: {_FAMILIES[family]} {name}({', '.join(names)})  [{sig}]")
        for n, t, v in zip(names, types, values):
            self.arg(depth, level, n, t, v)
        self.effects(depth, family, name, values)
        self.nested(depth, family, name, values)

    def arg(self, depth, level, name, t, v):
        if t.endswith("[]"):
            self.emit(depth, level, f"  {name}: list of {len(v)}")
            for i, x in enumerate(v):
                self.arg(depth, level, f"{name}[{i}]", t[:-2], x)
        elif t.startswith("("):
            fields = _TUPLE_NAMES.get(t) or [str(i) for i in range(len(v))]
            for f, ft, x in zip(fields, _split(t[1:-1]), v):
                self.arg(depth, level, f"{name}.{f}", ft, x)
        elif t == "address":
            self.emit(depth, level, f"  {name} = {self.addr(v)}")
        elif t == "bool":
            self.emit(depth, level, f"  {name} = {'true' if v else 'false'}")
        elif t.startswith("uint"):
            self.emit(depth, level, f"  {name} = {v}")
        elif t == "bytes":
            self.emit(depth, level, f"  {name} = ({len(v)} bytes) 0x{v.hex()}")
            if not name.endswith(".lmsSig"):          # signatures are random bytes: not flagged
                self.flag_gate_selectors(depth, v)
        else:
            role = f" ({_ROLES[v]})" if name == "role" and v in _ROLES else ""
            self.emit(depth, level, f"  {name} = 0x{v.hex()}{role}")

    def gate_self(self, depth, name, values):
        if name in ("addSigner", "replaceSignerKey"):
            slot, key = values[0], values[1]
            what = "ADD A SIGNER IN SLOT" if name == "addSigner" else "REPLACE THE KEY OF SLOT"
            self.emit(depth, "danger", f"GATE SELF-CALL: {what} {slot}")
            entries = self.keys[key]
            self.emit(depth, "danger", f"NEW KEY FOR SLOT {slot}: {' / '.join(e['name'] for e in entries)}, "
                                       f"key fingerprint {key_fingerprint(key).hex()[:16]}")
            for e in entries:
                if e["slot"] != slot:
                    self.emit(depth, "danger", f"YOUR KEY BOOK RECORDS {_q(e['name'])} FOR SLOT {e['slot']}, NOT {slot}")
        elif name == "removeSigner":
            self.emit(depth, "danger", f"GATE SELF-CALL: REMOVE THE SIGNER IN SLOT {values[0]}")
        elif name == "setThreshold":
            self.emit(depth, "danger", f"GATE SELF-CALL: SET THE THRESHOLD TO {values[0]}")
        elif name == "scheduleClassicalChange":
            to = "NOBODY: THE GATE BECOMES PQ-ONLY" if values[0] == 0 else self.addr(values[0])
            self.emit(depth, "danger", f"GATE SELF-CALL: SCHEDULE A CHANGE OF THE CLASSICAL APPROVER TO {to}")
        elif name == "cancelClassicalChange":
            self.emit(depth, "danger", "GATE SELF-CALL: CANCEL THE PENDING CLASSICAL CHANGE")
        else:
            self.emit(depth, "danger", "GATE SELF-CALL: CANCEL THE PENDING HATCH")
        delta = {"addSigner": 1, "removeSigner": -1}.get(name, 0)
        if self.quorum is None:
            change = {1: "ONE SIGNER MORE", -1: "ONE SIGNER FEWER"}.get(delta, "SIGNER COUNT UNCHANGED")
            if name == "setThreshold":
                change = f"THRESHOLD BECOMES {values[0]}"
            self.emit(depth, "danger", f"CURRENT THRESHOLD NOT KNOWN TO THE DECODER ({change}): CHECK threshold() "
                                       "AND THE ACTIVE SIGNERS ON CHAIN")
            return
        k, n = self.quorum
        new = (values[0] if name == "setThreshold" else k, n + delta)
        verb = "BECOMES" if new != (k, n) else "STAYS"
        self.emit(depth, "danger", f"THRESHOLD {k} OF {n} {verb} {new[0]} OF {new[1]}")
        if not 1 <= new[0] <= new[1] <= 16:
            self.emit(depth, "danger", "THE GATE WILL REFUSE THIS (BadThreshold): THE WHOLE ACTION REVERTS")
        elif depth == 1:
            self.quorum = new

    def effects(self, depth, family, name, v):
        if name in ("renounceOwnership", "renounceRole"):
            self.emit(depth, "danger", "THIS GIVES THE RIGHT AWAY FOR GOOD")
        elif name == "transferOwnership":
            self.emit(depth, "danger", f"MOVES OWNERSHIP TO {self.addr(v[0])}")
        elif name == "changeProxyAdmin":
            self.emit(depth, "danger", f"MOVES THE ADMIN OF PROXY 0x{v[0]:040x} TO {self.addr(v[1])}")
        elif name in ("upgrade", "upgradeAndCall"):
            self.emit(depth, "danger", f"CHANGES THE CODE BEHIND PROXY 0x{v[0]:040x} TO 0x{v[1]:040x}")
        elif name == "grantRole":
            self.emit(depth, "danger", f"GIVES ROLE {_ROLES.get(v[0], '0x' + v[0].hex())} TO 0x{v[1]:040x}")
        elif name == "revokeRole":
            self.emit(depth, "warn", f"TAKES ROLE {_ROLES.get(v[0], '0x' + v[0].hex())} FROM 0x{v[1]:040x}")
        elif name == "updateDelay":
            self.emit(depth, "warn", f"CHANGES THE TIMELOCK DELAY TO {v[0]} SECONDS")
        elif family == "erc20":
            self.emit(depth, "info", "amount is in the token's raw units (the decoder does not know its decimals)")
            if name == "approve":
                self.emit(depth, "warn", f"LETS 0x{v[0]:040x} SPEND {'UNLIMITED' if v[1] == 2 ** 256 - 1 else v[1]}")

    def nested(self, depth, family, name, v):
        inner = []
        if family == "timelock" and name in ("schedule", "execute"):
            inner = [(v[0], v[1], v[2], None, None)]
        elif family == "timelock" and name in ("scheduleBatch", "executeBatch"):
            if not len(v[0]) == len(v[1]) == len(v[2]):
                self.emit(depth, "danger", f"ARRAY LENGTHS DIFFER ({len(v[0])}, {len(v[1])}, {len(v[2])}): "
                                           "THE TIMELOCK REFUSES IT; every element is listed above")
            inner = [(t, x, d, None, None) for t, x, d in zip(v[0], v[1], v[2])]
        elif family == "pa" and name == "upgradeAndCall" and v[2]:
            inner = [(v[0], None, v[2], None, v[1])]
        elif family == "gate" and name == "execute":
            inner = [(*c, None) for c in v[0][2]]
        elif family == "gate" and name in ("hatchPropose", "hatchExecute"):
            inner = [(*c, None) for c in v[0]]
        for i, (t, x, d, g, impl) in enumerate(inner):
            self.call(depth + 1, f"NESTED CALL {i + 1} OF {len(inner)} (inside {name})", t, x, d, g, impl)


def decode_action(gate: int, calls: list, addressbook: dict, keybook: dict, *, quorum=None) -> list:
    """Lines for the signer. `quorum` = (threshold, active signers) read from the gate; without it the
    gate self-calls say that the current threshold is not known. Raises KeyNotInBook (R-ST-11)."""
    ctx = _Ctx(gate, addressbook, keybook, quorum)
    if not calls:
        ctx.emit(0, "warn", "NO CALLS: this action only uses up the nonce")
    else:
        ctx.emit(0, "info", f"action with {len(calls)} call(s), run in this order")
    if len(calls) > 16:
        ctx.emit(0, "danger", f"{len(calls)} CALLS: MORE THAN 16, THE GATE WILL REFUSE THIS ACTION")
    for i, c in enumerate(calls):
        ctx.call(1, f"CALL {i + 1} OF {len(calls)}", c.target, c.value, c.data, c.min_gas)
    return ctx.out


# ---------------------------------------------------------------- display and confirmation

_MARK = {"info": "INFO  ", "warn": "WARN  ", "danger": "DANGER"}
CONTINUED = "+"   # column 7 of every continuation line; a first line has a space there. No text reaches column 7.


def _units(text):
    for ch in text:
        o = ord(ch)
        if ch == "\\":
            yield "\\\\"
        elif 0x20 <= o < 0x7f:
            yield ch
        elif o < 0x100:
            yield f"\\x{o:02x}"
        elif o < 0x10000:
            yield f"\\u{o:04x}"
        else:
            yield f"\\U{o:08x}"


def _tokens(text):
    """Runs of non-space units and runs of spaces, each a list of units (an escape is one unit)."""
    tokens = []
    for u in _units(text):
        if tokens and (u == " ") == (tokens[-1][0] == " "):
            tokens[-1].append(u)
        else:
            tokens.append([u])
    return tokens


def render(lines: list, width: int = 100) -> str:
    """Column 1-6: the level; column 7: a space on the first line of a Line, CONTINUED on each wrapped
    continuation; then the indent, and "- " (first line) or "  ". Text wraps only between tokens: a token that
    does not fit in what is left of a line starts a fresh line; only a token longer than a whole line (calldata
    hex, a 78-digit number at a deep indent) is split, every piece but the last filling its line, nothing dropped. Every character outside
    printable ASCII, and the backslash, is shown as an escape."""
    out = []
    for ln in lines:
        if ln.level not in _MARK:
            raise ValueError(f"unknown level {ln.level!r}")
        indent = "  " * min(max(ln.depth, 0), 8)
        first, cont = f"{_MARK[ln.level]} {indent}- ", f"{_MARK[ln.level]}{CONTINUED}{indent}  "
        room = width - len(first)
        if room < 12:
            raise ValueError(f"width {width} too small")
        rows, cur = [], ""
        for tok in _tokens(ln.text):
            size = sum(map(len, tok))
            if cur and len(cur) + size > room:         # a run that does not fit starts a fresh line
                rows.append(cur)
                cur = ""
            for u in tok:
                if len(cur) + len(u) > room:
                    rows.append(cur)
                    cur = ""
                cur += u
        rows.append(cur)
        out.append(first + rows[0])
        out.extend(cont + r for r in rows[1:])
    return "\n".join(out)


MAX_TYPED = 64


def confirm(fingerprint: bytes, tty: str = "/dev/tty") -> bool:
    """True only for exactly `sign <first 8 hex of the fingerprint>` (lower case), then a newline or the end.
    Reads the terminal only, never stdin. Input typed before the prompt is discarded. No terminal, or a line
    longer than MAX_TYPED (its rest is read and discarded): False."""
    if len(fingerprint) != 32:
        raise ValueError("fingerprint must be 32 bytes")
    want = b"sign " + fingerprint.hex()[:8].encode()
    try:
        fd = os.open(tty, os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return False
    try:
        if os.isatty(fd):
            termios.tcflush(fd, termios.TCIFLUSH)
            os.write(fd, b"Type sign and the first 8 hex digits of the fingerprint: ")
        got = b""
        while True:
            b = os.read(fd, 1)
            if not b or b == b"\n":
                break
            if len(got) <= MAX_TYPED:              # past the limit: keep reading, discard
                got += b
        return len(got) <= MAX_TYPED and got == want
    except OSError:
        return False
    finally:
        os.close(fd)
