# SPDX-License-Identifier: Apache-2.0
"""Safe and legacy multisig wallets: who the members are and how many must sign (patterns 10 to 15, 40, 41;
package S07a; index design 6.7; CS 1.1, 1.3, 2.3, 3.4, 4.2).

What was read, and where it was confirmed (published source, read-only, 7 December 2026; repository
safe-global/safe-smart-account, raw files at https://raw.githubusercontent.com/safe-global/safe-smart-account/<tag>/):
- getThreshold(), getOwners() (address[], no sentinel), nonce(), VERSION(): contracts/base/OwnerManager.sol and
  GnosisSafe.sol (v1.0.0, v1.1.1, v1.2.0, v1.3.0) or Safe.sol (v1.4.1, v1.5.0). VERSION is "1.0.0" ... "1.5.0".
- Modules, contracts/base/ModuleManager.sol. SENTINEL_MODULES = address(0x1) in every tag.
  v1.0.0: getModules() returns the full list; there is no paginated view.
  v1.1.1, v1.2.0, v1.3.0: getModulesPaginated(address,uint256) returns (address[] array, address next) where `next` is
  the first module NOT returned; asking again from `next` starts after it. getModules() = the first 10 only.
  v1.4.1, v1.5.0: `next` is the last element returned when more follow, 0x1 at the end.
  Both: this module adds `next` itself (deduplicated) before asking from it, which is right for either meaning.
- Transaction guard slot 0x4a20...34c8 = keccak256("guard_manager.guard.address"): contracts/base/GuardManager.sol
  (v1.3.0, v1.4.1, v1.5.0; absent before v1.3.0, where the slot is read anyway: a non-zero word is doubt).
- Module guard slot 0xb104...9947 = keccak256("module_manager.module_guard.address"): v1.5.0 ModuleManager.sol only.
- Fallback handler slot 0x6c9a...18d5 = keccak256("fallback_manager.handler.address"): contracts/base/FallbackManager.sol
  (v1.1.1 to v1.5.0). The fallback forwards with CALL, never DELEGATECALL: the handler runs in its own context and
  cannot start a Safe transaction, so it gets an annotation and no edge (pattern 40).
- Legacy multisig: https://raw.githubusercontent.com/gnosis/MultiSigWallet/master/contracts/MultiSigWallet.sol
  (`required`, `transactionCount`, `getOwners()`).

What identifies a Safe here (index 5.4 F, 6.7 pattern 10): getThreshold() and getOwners() answer. That is not enough
for a proxy to an unknown singleton: VERSION() must also answer one of the versions above, else the node is
`not-resolved` with `unknown-interface` (its reads are shown, its own rule stands with the doubt beside it). The
singleton's code hash is not checked here; a fork that answers a known VERSION is read as that version (Q-16). The
sweep (discover, sweep.published_singleton) follows a singleton matched to the addresses and code hashes Safe
publishes for its deployments; that match never touches members_complete (A1), modules or guards.

Doubt, never "none": every read that errors raises RpcError, the trigger and every later hop alike (R-DISC-1, ruling 31);
the pack never catches it and never sets `read-failed`, which only the driver does. A malformed answer (bad ABI, an address word with high bytes,
zero or sentinel owner, duplicate owner, threshold above the owners) or a module list not read to its end (a cut
page, a zero `next`, a cycle, more than MAX_PAGES pages) makes it `not-resolved` `unknown-interface`. A field that
could not be read is left out of the node (CS 4.3 first row: then only the doubt way stands for the node's own rule);
an unread module guard is left out too, which CS ruling 26 reads as `not-analysed`.

Who emits what (the same reads are made once per ctx and shared): 10 the multisig node and its annotations; 11 the
catalogued modules and their catalogue edges; 12 the unknown modules and their `acts-as` edges; 13 the guard nodes;
14 member multisigs, one level; 15 the legacy multisig; 40 the fallback-handler annotation; 41 the node again when
getModules() was used or neither modules view answered. Every emission carries all command records of the reads.
Nodes the emissions only name (owners, a deputy, a target) are left to discovery, which reads their kind.
"""
import datetime
import hashlib
import json
import os
import re

from classify import keccak256, sel
from rpc import RpcError
import graph as _graph

SENTINEL = "0x" + "0" * 39 + "1"
ZERO = "0x" + "0" * 40
GUARD_SLOT = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"
MODULE_GUARD_SLOT = "0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947"
FALLBACK_SLOT = "0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5"
VERSIONS = ("1.0.0", "1.1.1", "1.2.0", "1.3.0", "1.4.1", "1.5.0")
PAGE = 10
MAX_PAGES = 100          # ponytail: 1000 modules; past that the list is doubt
PAGINATED, GET_MODULES = "getModulesPaginated(address,uint256)", "getModules()"
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARDS_PATH = os.path.join(_ROOT, "exposure-scanner", "guards.json")


class _Bad(Exception):
    """A malformed chain answer."""


# ---------------------------------------------------------------- guard list (R-GUARD, S07b's file)

def guard_status(code_hash, guards_path: str = "exposure-scanner/guards.json", *, kind: str = "guard") -> str:
    """`none` when there is no guard (code_hash None); `analysed` only for a complete entry of the list of that kind
    (two analyses by different agents, bytecode match, a sign-off); a missing file reads as empty."""
    if code_hash is None:
        return "none"
    if not os.path.isabs(guards_path):
        guards_path = os.path.join(_ROOT, guards_path)
    try:
        with open(guards_path, encoding="utf-8") as fh:
            entries = json.load(fh)["entries"]
    except (OSError, ValueError, KeyError, TypeError):     # missing, empty, not JSON, no `entries`, not an object
        return "not-analysed"
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return "not-analysed"                              # a list it cannot read is never `analysed`
    for e in entries:
        if e.get("code_hash") == code_hash and e.get("kind") == kind \
                and e.get("bytecode_match") is True and _agreed(e.get("analyses")) \
                and _signed(e.get("signoff")) and not e.get("conditions") \
                and _who(e["signoff"]["by"]) not in _agreed(e["analyses"]):    # the signer is not an analyst
            return "analysed"
    return "not-analysed"


def _who(x):
    """Rulings 8 (14:53) and S03b 13 (15:14): an agent or signer is a string of printable ASCII only, not empty after
    stripping, compared stripped and case-folded; else None (no zero-width, full-width or control character)."""
    if not isinstance(x, str) or not all(" " <= ch <= "~" for ch in x):
        return None
    return x.strip().casefold() or None


def _agreed(analyses):
    """The agents of at least two analyses, each by a distinct agent, all concluding no-route-blocked; else None."""
    if not isinstance(analyses, list) or len(analyses) < 2 or not all(isinstance(a, dict) for a in analyses):
        return None
    by = [_who(a.get("by")) for a in analyses]
    ok = all(by) and len(set(by)) == len(by) and all(a.get("conclusion") == "no-route-blocked" for a in analyses)
    return set(by) if ok else None


def _signed(s):
    """Rulings 5 and 8: a signer and a `Z` time with a clock part, not later than now."""
    if not isinstance(s, dict) or not _who(s.get("by")) or not isinstance(s.get("utc"), str) \
            or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z", s["utc"]):
        return False
    try:
        t = datetime.datetime.fromisoformat(s["utc"][:-1] + "+00:00")
    except ValueError:
        return False
    return t <= datetime.datetime.now(datetime.timezone.utc)


# ---------------------------------------------------------------- reads

class _Reader:
    def __init__(self, ctx):
        self.chain, self.block = ctx["chain"], ctx["block"]
        nid = ctx["node_id"]
        self.prefix = nid.rsplit(":", 1)[0] + ":"
        self.chain_id = self.prefix[:-1]
        self.records = {}

    def _record(self, argv, result):
        rid = "r-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
        outcome = "revert" if result is None else ("absent" if result in ("0x", "") else "value")
        self.records.setdefault(rid, {"id": rid, "chain": self.chain_id, "argv": argv, "output": result or "",
                                      "outcome": outcome, "compare": "revert" if result is None else "exact",
                                      "supports": []})
        return rid

    def _send(self, method, params, argv):
        r = self.chain.send([(method, params + [hex(self.block)])])[0]
        if r is not None and not (isinstance(r, str) and r.startswith("0x")):
            raise RpcError("not a chain answer: %r" % (r,))
        return r, self._record(argv, r)

    def call(self, at, signature, args=()):
        data = sel(signature) + "".join("%064x" % (int(x, 16) if isinstance(x, str) else x) for x in args)
        argv = ["cast", "call", at, signature] + [str(x) for x in args] + ["-b", str(self.block), "-r", "$RPC_1"]
        return self._send("eth_call", [{"to": at, "data": data}], argv)

    def storage(self, at, slot):
        return self._send("eth_getStorageAt", [at, slot], ["cast", "storage", at, slot, "-b", str(self.block), "-r", "$RPC_1"])

    def code(self, at):
        return self._send("eth_getCode", [at], ["cast", "code", at, "-b", str(self.block), "-r", "$RPC_1"])


def _bytes(r):
    try:
        return bytes.fromhex(r[2:])
    except (TypeError, ValueError):
        raise _Bad(r) from None


def _uint(r):
    b = _bytes(r)
    if len(b) != 32:
        raise _Bad(r)
    return int.from_bytes(b, "big")


def _addr_int(v):
    if v >> 160:
        raise _Bad("high bytes")
    return "0x%040x" % v


def _addr(r):
    return _addr_int(_uint(r))


def _array_at(b, off):
    """address[] whose length word is at `off`; the data must end exactly after it (as Solidity encodes it)."""
    if off + 32 > len(b):
        raise _Bad("offset")
    n = int.from_bytes(b[off:off + 32], "big")
    if off + 32 + 32 * n != len(b):          # checked before any loop: a huge n is refused at once
        raise _Bad("length")
    return [_addr_int(int.from_bytes(b[off + 32 + 32 * i:off + 64 + 32 * i], "big")) for i in range(n)]


def _addresses(r):
    b = _bytes(r)
    if len(b) < 64 or int.from_bytes(b[:32], "big") != 32:
        raise _Bad("head")
    return _array_at(b, 32)


def _page(r):
    b = _bytes(r)
    if len(b) < 96 or int.from_bytes(b[:32], "big") != 64:
        raise _Bad("head")
    return _array_at(b, 64), _addr_int(int.from_bytes(b[32:64], "big"))


def _string(r):
    b = _bytes(r)
    if len(b) < 64 or int.from_bytes(b[:32], "big") != 32:
        raise _Bad("head")
    n = int.from_bytes(b[32:64], "big")
    if 64 + -(-n // 32) * 32 != len(b):
        raise _Bad("length")
    try:
        return b[64:64 + n].decode()
    except UnicodeDecodeError:
        raise _Bad("utf-8") from None


def _answers(r):
    return r is not None and r not in ("0x", "")


def _code_hash(code):
    return "0x" + keccak256(_bytes(code)).hex()


# ---------------------------------------------------------------- one wallet

def _wallet(ctx, at, rd):
    """All reads of one wallet. None when neither trigger (Safe: getThreshold + getOwners; legacy: required +
    getOwners, getThreshold not answering) holds. Every read raises RpcError (ruling 31)."""
    th, th_id = rd.call(at, "getThreshold()")
    flavour = "safe"
    if not _answers(th):
        th, th_id = rd.call(at, "required()")
        flavour = "legacy"
        if not _answers(th):
            return None
    ow, ow_id = rd.call(at, "getOwners()")
    if ow is None:
        return None
    nid = rd.prefix + at
    reasons, fe, ann = set(), {}, {}
    node = {"id": nid, "kind": "multisig", "status": "resolved", "reasons": [], "label": None,
            "rule_basis": "read", "flavour": flavour,
            "gated_powers": [{"power": "acts-as", "code": "members-not-enumerable"}] if flavour == "safe" else []}
    w = {"node": node, "reasons": reasons, "ann": ann, "fe": fe, "modules": [], "guards": [], "fallback": None,
         "old_modules": False}

    def safely(fn):
        try:
            return fn()
        except _Bad:
            reasons.add("unknown-interface")
        return None

    owners = safely(lambda: _addresses(ow))
    if owners is not None and (len(set(owners)) != len(owners) or ZERO in owners or SENTINEL in owners or not owners):
        reasons.add("unknown-interface")
        owners = None
    threshold = safely(lambda: _uint(th))
    if threshold is not None and not (1 <= threshold and owners is not None and threshold <= len(owners)):
        reasons.add("unknown-interface")
        threshold = None
    if owners is not None:
        # X-02, node-reads.json. Safe, A1: code identity proves the code, not the storage; an owner (or, above, a
        # module) can exist that the getters never return, so never complete, and the unlisted module way is gated.
        # Legacy: complete only once code identity passed (A6), which this pack does not check.
        node["members"], node["members_complete"] = [rd.prefix + o for o in owners], False
        fe["members"] = fe["members_complete"] = [ow_id]
    if threshold is not None:
        node["threshold"], fe["threshold"] = threshold, [th_id]

    def executed():
        r, _ = rd.call(at, "nonce()" if flavour == "safe" else "transactionCount()")
        v = _uint(r) if _answers(r) else None
        return v if v is None or v <= 2 ** 53 - 1 else None
    try:
        ann["executed"] = executed()
    except _Bad:
        ann["executed"] = None              # unread, not 0: discover.account_node makes it read-failed doubt (X-03)
    if reasons:                             # S-1: a count from code the pack already doubts is not read (X-03)
        ann["executed"] = None

    if flavour == "legacy":
        node.update(guard=None, guard_status="none", module_guard_status="none")
        # Ruling 1 (14:43). MultiSigWalletWithDailyLimit: `uint public dailyLimit`; executeTransaction runs
        # an unconfirmed transfer when `isUnderLimit(txn.value)` (internal), so one owner alone can send coin up to
        # the limit. https://raw.githubusercontent.com/gnosis/MultiSigWallet/master/contracts/MultiSigWalletWithDailyLimit.sol
        def daily_limit():
            r, rid = rd.call(at, "dailyLimit()")
            return _uint(r) if _answers(r) else 0      # no such function: the k-of-n rule stands
        if safely(daily_limit):
            reasons.add("rule-not-established")
        return _finish(w)

    def version():
        r, _ = rd.call(at, "VERSION()")
        return _string(r) if _answers(r) else None
    v = safely(version)
    ann["version"] = v
    if v not in VERSIONS:
        reasons.add("unknown-interface")
        ann["executed"] = None              # S-1: unknown code's count is not read (X-03)

    def guard_word(slot):
        r, rid = rd.storage(at, slot)
        return _addr(r), rid

    def guard(slot, kind):
        """-> (guard address or None, status) or None when not read."""
        got = safely(lambda: guard_word(slot))
        if got is None:
            return None
        g, rid = got
        if g == ZERO:
            return None, "none", rid
        try:
            r, _ = rd.code(g)
            h = _code_hash(r) if r is not None else None
        except _Bad:
            h = None
        st = guard_status(h, GUARDS_PATH, kind=kind) if h else "not-analysed"
        w["guards"].append({"id": rd.prefix + g, "code_hash": h})
        return g, st, rid

    tg = guard(GUARD_SLOT, "guard")
    if tg is not None:
        node["guard"] = rd.prefix + tg[0] if tg[0] else None
        node["guard_status"] = tg[1]
        fe["guard"] = fe["guard_status"] = [tg[2]]
    if v == "1.5.0":
        mg = guard(MODULE_GUARD_SLOT, "module-guard")
        if mg is not None:
            node["module_guard_status"], fe["module_guard_status"] = mg[1], [mg[2]]
            ann["module_guard"] = rd.prefix + mg[0] if mg[0] else None
    elif v in VERSIONS:
        node["module_guard_status"] = "none"      # no module guard before 1.5.0
    # an unknown version leaves module_guard_status out: read as not-analysed (CS ruling 26)

    fb = safely(lambda: _addr(rd.storage(at, FALLBACK_SLOT)[0]))
    w["fallback"] = None if fb in (None, ZERO) else rd.prefix + fb

    mods = safely(lambda: _modules(rd, at, v, w))
    if mods is not None:
        w["modules"] = mods
        ann["modules"] = [rd.prefix + m for m in mods]
    return _finish(w)


def _modules(rd, at, version, w):
    """The full module list, or raise _Bad when it was not read to its end."""
    r, _ = rd.call(at, PAGINATED, [SENTINEL, PAGE])
    if r is None:                                     # pattern 41
        w["old_modules"] = True
        r, _ = rd.call(at, GET_MODULES)
        if r is None:
            raise _Bad("neither modules view answered")
        mods = _addresses(r)
        w["via"] = GET_MODULES
        if version != "1.0.0":                        # later getModules() is capped at 10
            raise _Bad("getModules() is a first page only")
        out = mods
    else:
        w["via"] = PAGINATED
        out, starts = [], set()
        for _ in range(MAX_PAGES):
            page, nxt = _page(r)
            out += [m for m in page if m not in out]
            if nxt == SENTINEL:
                break
            if nxt == ZERO or len(page) != PAGE or nxt in starts:
                raise _Bad("module list cut")         # modules may exist past what was read
            starts.add(nxt)
            if nxt not in out:
                out.append(nxt)                       # 1.1.1 to 1.3.0: `next` itself is not on any page
            r, _ = rd.call(at, PAGINATED, [nxt, PAGE])
            if r is None:
                raise _Bad("page reverted")
        else:
            raise _Bad("too many pages")
    if ZERO in out or SENTINEL in out or len(set(out)) != len(out) or at in out:
        raise _Bad("bad module")
    return out


def _finish(w):
    node = w["node"]
    if w["reasons"]:
        node["status"] = "not-resolved"
        node["reasons"] = [{"code": c} for c in sorted(w["reasons"])]
    return w


def _read(ctx, at=None):
    """The wallet's reads, made once per ctx (cached in it under a private key)."""
    at = (at or ctx["address"]).rsplit(":", 1)[-1].lower()
    cache = ctx.setdefault("_s07a", {})
    key = (ctx["node_id"].rsplit(":", 1)[0], at, ctx["block"])     # ruling 3: (chain id, address, block)
    if key not in cache:
        rd = _Reader(ctx)
        w = _wallet(ctx, at, rd)
        if w is not None:
            w["rd"] = rd
            _classify_modules(ctx, at, w)
        cache[key] = w
    return cache[key]


# ---------------------------------------------------------------- modules (patterns 11, 12)

def _edge(frm, to, power, via, item, bound=None):
    return {"id": _graph.edge_id(frm, to, power), "from": frm, "to": to, "power": power, "via": [via],
            "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": bound,
            "power_basis": "standard", "evidence": [item], "status": "established"}


def _number(rd, module, to_id, getter, on):
    """A uint read by a zero-argument getter on the module (`on` = "module") or on the edge's target ("to")."""
    if on not in ("module", "to"):
        raise _Bad(on)
    r, _ = rd.call(module if on == "module" else to_id.rsplit(":", 1)[-1], getter)
    v = _uint(r)
    if v > 2 ** 53 - 1:
        raise _Bad("too large")
    return v


def _catalogue_edges(rd, m, entry, safe_id):
    """Catalogue entry shape read here (modules.json names only from_getter, to, power, bound; the rest is this
    package's reading, request Q-8): `to` is "$safe" or a zero-argument getter on the module returning the target;
    `bound` is null or {kind, unit, value | value_getter [, value_on: module | to]}; `condition` is absent, null or
    {kind, seconds | seconds_getter [, seconds_on]}."""
    """The entry's edges, or None when any read fails or is malformed (the module is then treated as unknown)."""
    out = []
    try:
        for ce in entry["edges"]:
            r, _ = rd.call(m, ce["from_getter"])
            frm = _addr(r)
            if ce["to"] == "$safe":
                to = safe_id
            else:
                r, _ = rd.call(m, ce["to"])
                to = rd.prefix + _addr(r)
            if frm == ZERO or to == rd.prefix + ZERO:
                return None
            b, c = ce.get("bound"), ce.get("condition")
            if b is not None:
                value = b.get("value")
                if "value_getter" in b:
                    value = str(_number(rd, m, to, b["value_getter"], b.get("value_on", "module")))
                b = {"kind": b["kind"], "value": value, "unit": b.get("unit")}
            if c is not None:
                seconds = c.get("seconds")
                if "seconds_getter" in c:
                    seconds = _number(rd, m, to, c["seconds_getter"], c.get("seconds_on", "module"))
                c = {"kind": c["kind"], "seconds": seconds}
            item = {"kind": "code-hash", "at": rd.prefix + m, "hash": entry["code_hash"],
                    "catalogue_id": entry["module_type"], "enabled_on": safe_id}
            e = _edge(rd.prefix + frm, to, ce["power"], ce["from_getter"], item, b)
            e["condition"] = c            # from the catalogue only (CS 2.1 "Conditions must be established too")
            out.append(e)
    except (_Bad, KeyError, TypeError):
        return None
    return out


def _module_node(nid, module_type, reasons=()):
    return {"id": nid, "kind": "module", "status": "not-resolved" if reasons else "resolved",
            "reasons": [{"code": c} for c in reasons], "label": None, "module_type": module_type, "gated_powers": []}


def _classify_modules(ctx, at, w):
    rd, safe_id = w["rd"], w["node"]["id"]
    catalogue = {e["code_hash"]: e for e in ctx["spec"]["modules"]["items"]}
    w["catalogued"], w["unknown"], w["module_ann"] = [], [], {}
    for m in w["modules"]:
        mid = rd.prefix + m
        try:
            r, _ = rd.code(m)
            h = _code_hash(r) if r is not None else None
        except _Bad:
            h = None
        if h:
            w["module_ann"][mid] = {"code_hash": h}
        edges = _catalogue_edges(rd, m, catalogue[h], safe_id) if h in catalogue else None
        if edges is not None:
            w["catalogued"].append((_module_node(mid, catalogue[h]["module_type"]), edges))
        else:
            item = {"kind": "getter", "at": safe_id, "signature": w["via"], "value": m}
            w["unknown"].append((_module_node(mid, "unknown", ["module-not-analysed"]),
                                 _edge(mid, safe_id, "acts-as", w["via"], item)))


# ---------------------------------------------------------------- emissions

def _emission(w, nodes=(), edges=(), annotations=None, requests=()):
    merged = {}
    for e in edges:                      # CS 2.1: one edge per (from, to, power), evidence merged
        if e["id"] in merged:
            merged[e["id"]]["evidence"] += [x for x in e["evidence"] if x not in merged[e["id"]]["evidence"]]
        else:
            merged[e["id"]] = e
    records = w["rd"].records
    return {"nodes": list(nodes), "edges": [merged[k] for k in sorted(merged)], "annotations": annotations or {},
            "gated_powers": {}, "evidence": [records[k] for k in sorted(records)], "requests": list(requests)}


def _safe_annotations(w):
    a = dict(w["ann"])
    a["field_evidence"] = dict(w["fe"])
    return {w["node"]["id"]: a}


def _safe_only(ctx):
    w = _read(ctx)
    return w if w is not None and w["node"]["flavour"] == "safe" else None


def pattern_10(ctx):
    w = _safe_only(ctx)
    return w and _emission(w, [w["node"]], annotations=_safe_annotations(w))


def pattern_11(ctx):
    w = _safe_only(ctx)
    if not w or not w["catalogued"]:
        return None
    return _emission(w, [n for n, _ in w["catalogued"]], [e for _, es in w["catalogued"] for e in es],
                     {n["id"]: w["module_ann"][n["id"]] for n, _ in w["catalogued"]})


def pattern_12(ctx):
    w = _safe_only(ctx)
    if not w or not w["unknown"]:
        return None
    return _emission(w, [n for n, _ in w["unknown"]], [e for _, e in w["unknown"]],
                     {n["id"]: w["module_ann"][n["id"]] for n, _ in w["unknown"] if n["id"] in w["module_ann"]},
                     requests=["Q-8"])


def pattern_13(ctx):
    w = _safe_only(ctx)
    if not w or not w["guards"]:
        return None
    nodes, ann = {}, {}
    for g in w["guards"]:
        nodes[g["id"]] = {"id": g["id"], "kind": "guard", "status": "resolved", "reasons": [], "label": None,
                          "gated_powers": []}
        if g["code_hash"]:
            ann[g["id"]] = {"code_hash": g["code_hash"]}
    return _emission(w, [nodes[k] for k in sorted(nodes)], annotations=ann)


def pattern_14(ctx):
    """Members that are multisigs: their nodes, one level (discovery goes on from each)."""
    w = _read(ctx)
    if not w:
        return None
    found = []
    for mid in w["node"].get("members", []):
        inner = _read(ctx, mid)      # ruling 31: an endpoint fault passes through to the driver
        if inner is not None:
            found.append(inner)
    if not found:
        return None
    em = _emission(w, [_as_member(i) for i in found])
    ann = {}
    for i in found:
        ann.update(_safe_annotations(i))
        em["evidence"] += [i["rd"].records[k] for k in sorted(i["rd"].records)]
    em["annotations"] = ann
    return em


# Code hashes of the official fallback handlers per version (request Q-17). EMPTY until they are entered from the
# published deployment records; no hash is guessed here.
KNOWN_HANDLERS = {}
SIGNS_BY_HANDLER = ("1.3.0", "1.4.1", "1.5.0")


def _as_member(inner):
    """Ruling 2 (14:43). From 1.3.0 a Safe has no isValidSignature of its own (v1.2.0 GnosisSafe.sol has one;
    v1.3.0 GnosisSafe.sol and v1.4.1/v1.5.0 Safe.sol do not), and checkNSignatures, for a v = 0 part, calls
    ISignatureValidator(owner).isValidSignature(...) on the contract owner, which on a Safe reaches its fallback
    handler (v1.3.0 contracts/handler/CompatibilityFallbackHandler.sol implements it). So a member Safe whose handler is
    set and not a known handler may sign for the outer wallet by rules nobody examined: `module-not-analysed`.
    The member's own funds are unchanged (design 6.7 row 40); this applies only to the node as a member."""
    node = inner["node"]
    if inner["ann"].get("version") not in SIGNS_BY_HANDLER or inner["fallback"] is None:
        return node
    try:
        r, _ = inner["rd"].code(inner["fallback"].rsplit(":", 1)[-1])
        h = _code_hash(r) if r is not None else None
    except _Bad:
        h = None
    if h is not None and h in KNOWN_HANDLERS:     # a failed read is never a known handler
        return node
    node = dict(node, status="not-resolved")
    node["reasons"] = sorted([r for r in node["reasons"] if r["code"] != "module-not-analysed"]
                             + [{"code": "module-not-analysed"}], key=lambda r: r["code"])
    return node


def pattern_15(ctx):
    w = _read(ctx)
    if not w or w["node"]["flavour"] != "legacy":
        return None
    return _emission(w, [w["node"]], annotations=_safe_annotations(w))


def pattern_40(ctx):
    w = _safe_only(ctx)
    if not w or not w["fallback"]:
        return None
    return _emission(w, annotations={w["node"]["id"]: {"fallback_handler": w["fallback"]}})


def pattern_41(ctx):
    w = _safe_only(ctx)
    if not w or not w["old_modules"]:
        return None
    return _emission(w, [w["node"]], annotations=_safe_annotations(w))


PATTERNS = {10: pattern_10, 11: pattern_11, 12: pattern_12, 13: pattern_13, 14: pattern_14, 15: pattern_15,
            40: pattern_40, 41: pattern_41}
