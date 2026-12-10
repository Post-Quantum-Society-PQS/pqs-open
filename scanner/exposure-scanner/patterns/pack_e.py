# SPDX-License-Identifier: Apache-2.0
"""Pattern pack E: patterns 16, 19, 30, 33 and 34 (package S06e; index design 6.7). Standard library only.

Interfaces read, each confirmed from published source (read 7 December 2026):
- Pattern 16, `address[] public signers` (so `signers(uint256)`), exactly three set in the constructor,
  `sendMultiSig(...) onlySigner` plus one recovered other signer (two signatures), and
  `activateSafeMode() public onlySigner` (one signer alone; restricts the wallet, ruling 29):
  https://raw.githubusercontent.com/BitGo/eth-multisig-v2/master/contracts/WalletSimple.sol
  (The v4 wallet keeps `mapping(address => bool) public signers`: `signers(uint256)` does not answer there, so this
  pattern does not see it: https://raw.githubusercontent.com/BitGo/eth-multisig-v4/master/contracts/WalletSimple.sol)
- Pattern 19, `delay()`, `proxy()`, `plot`/`drop` `auth`, `exec` open, `setOwner`/`setAuthority`/`setDelay` `wait`
  (only the pause proxy, so only through the delay):
  https://raw.githubusercontent.com/dapphub/ds-pause/master/src/pause.sol
  `owner()`, `authority()` and `auth` (owner, or `authority.canCall(src, this, sig)`):
  https://raw.githubusercontent.com/dapphub/ds-auth/master/src/auth.sol
  The authority's token-vote test is pack B's pattern 27, loaded by path at run time (ruling 14).
- Pattern 30, controller `members()`, `factory()`, `mint(address,uint256) onlyFactory`:
  https://raw.githubusercontent.com/WrappedBTC/bitcoin-token-smart-contracts/master/ethereum/contracts/controller/Controller.sol
  registry `custodian()`, `getMerchants()` (address[]), `setCustodian(address)`, `addMerchant(address)` onlyOwner:
  https://raw.githubusercontent.com/WrappedBTC/bitcoin-token-smart-contracts/master/ethereum/contracts/factory/Members.sol
  factory `addMintRequest` onlyMerchant, `confirmMintRequest` onlyCustodian -> `controller.mint(...)`:
  https://raw.githubusercontent.com/WrappedBTC/bitcoin-token-smart-contracts/master/ethereum/contracts/factory/Factory.sol
- Pattern 33, `wards(address)`, `rely`/`deny`, `event Rely(address indexed usr)`, the constructor's `emit Rely(msg.sender)`:
  https://raw.githubusercontent.com/makerdao/dss/master/src/dog.sol
  anonymous `LogNote(bytes4 indexed sig, address indexed usr, bytes32 indexed arg1, bytes32 indexed arg2, bytes data)`,
  topics: selector left-aligned, caller, calldata word 1, word 2: https://raw.githubusercontent.com/makerdao/dss/1.2.0/src/lib.sol
  a note-style constructor sets a ward with no log: https://raw.githubusercontent.com/makerdao/dss/1.2.0/src/vat.sol
  and a contract may log nothing at all: https://raw.githubusercontent.com/makerdao/dss/master/src/vat.sol
- Pattern 34, `getFacilitatorsList()` (address[]), `getFacilitator(address)` -> (uint128 bucketCapacity,
  uint128 bucketLevel, string label), `mint(address,uint256)` limited by the bucket:
  https://raw.githubusercontent.com/aave/gho-core/main/src/contracts/gho/GhoToken.sol
  https://raw.githubusercontent.com/aave/gho-core/main/src/contracts/gho/interfaces/IGhoToken.sol

Reads, records and edge status come from pack D's `_Out` (loaded by path, not copied). Status and basis are computed
from fit (CS rulings 16, 20); every address is lower case (ruling 17).
"""
import importlib.util
import os

import logsource
from classify import keccak256
from rpc import RpcError

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    spec = importlib.util.spec_from_file_location("_pack_e_" + name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_d = _load("pack_d")
_PACK_B = None


def _pack_b():
    """Pack B, loaded by path on first use (ruling 14: its governor table decides a token vote)."""
    global _PACK_B
    if _PACK_B is None:
        _PACK_B = _load("pack_b")
    return _PACK_B


class _Out(_d._Out):
    """Pack D's reads (its `read` raises `RpcError` on a non-hex answer, ruling 23), with the same for the code
    read, which pack D turns into None. An `RpcError` is never caught in this pack (ruling 31)."""

    def code_hash(self, at):
        code = self.ctx["powertest"]._answer(self.ctx["chain"].send([("eth_getCode", [at, hex(self.block)])])[0])
        code = code or "0x"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex() if len(code) % 2 == 0 else None
        self._record(["cast", "codehash", at, "-b", str(self.block), "-r", self.rpc], h)
        return h

ZERO = "0x" + "0" * 40
MAX = 2 ** 53 - 1
MAX_LIST = 256          # ponytail: an address[] answer longer than this is doubt, not read
RELY = "0xdd0e34038ac38b2a1ce960229778ac48a8719bc900b6c4f8d0475c6e8b385a60"          # Rely(address), index 5.4 H
NOTE_RELY = "0x65fae35e" + "0" * 56                                                   # LogNote topic 0 of rely(address)
UPGRADED = "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b"      # Upgraded(address)
BEACON_UPGRADED = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
SAFE_MODE = {"signature": "activateSafeMode()", "power": "other-limited", "args": []}   # one signer alone (ruling 29)

# Rules from verified source (ruling 6): runtime code hash -> {"url", and "threshold" and/or "rule"}. An entry
# is made only after the source's bytecode match was recorded, and states the lowest threshold over all actions
# (ruling 10). Empty until the entries asked for under Q-19 (x01-requests/S06e.json) are entered.
SOURCE_RULES = {}


# ---------------------------------------------------------------- answers (ruling 13)

def _words(r):
    if not (isinstance(r, str) and r.startswith("0x") and len(r) > 2 and (len(r) - 2) % 64 == 0):
        return None
    try:
        return [int(r[i:i + 64], 16) for i in range(2, len(r), 64)]
    except ValueError:
        return None


def _uint(r):
    w = _words(r)
    return w[0] if w else None


def _addr(r):
    """First word as an address; None when it is not one or is zero (a zero address is never a controller)."""
    v = _uint(r)
    return None if v is None or v >> 160 or v == 0 else "0x%040x" % v


def _addr_list(r):
    """An ABI address[] answer -> list of addresses (zeros kept for the caller to drop), or None when malformed."""
    w = _words(r)
    if not w or w[0] % 32 or w[0] // 32 >= len(w):
        return None
    i = w[0] // 32
    n = w[i]
    if n > MAX_LIST or i + 1 + n > len(w) or any(x >> 160 for x in w[i + 1:i + 1 + n]):
        return None
    return ["0x%040x" % x for x in w[i + 1:i + 1 + n]]


def _bare(ctx):
    return ctx["node_id"].rsplit(":", 1)[1].lower()


def _getter_edge(out, at, signature):
    """A listed edge probe's hit on `at` gets its default edge (CS 2.3); an unlisted one is only read. -> holder."""
    r, rid = out.read(at, signature)
    holder = _addr(r)
    power = holder and holder != at and out._edge_power(signature, out.nid(at))
    if power:
        out.edge(out.nid(holder), out.nid(at), power,
                 {"kind": "getter", "at": out.nid(at), "signature": signature, "value": holder}, signature, rid)
    return holder, rid


def _simulate(out, target, holders):
    """CS 2.2 through powertest on `target` with `holders` among the senders; keeps the holders' edges into it."""
    pt, ctx = out.ctx["powertest"], out.ctx
    g = dict(ctx["graph"], nodes=list({n["id"]: n for n in ctx["graph"].get("nodes", []) + list(out.nodes.values())}
                                     .values()),
             edges=list(ctx["graph"].get("edges", [])) + list(out.edges.values()))
    res = pt.test_powers(ctx["chain"], g, out.nid(target), out.spec, out.block, ctx["block_hash"],
                         extra_senders=[out.nid(h) for h in holders])
    ids = {out.nid(h) for h in holders}
    kept = {e["id"] for e in res["edges"] if e["from"] in ids}
    for e in res["edges"]:
        if e["id"] in kept:
            out.edges[e["id"]] = e
    for rec in res["evidence"]:
        if set(rec["supports"]) <= kept:
            out.records[rec["id"]] = rec


def _gate(out, node_id, powers, code):
    n = out.nodes.get(node_id) or dict(out.node_of(node_id) or {"id": node_id, "kind": "contract", "status": "resolved",
                                                                "reasons": [], "label": None, "proxy": None})
    g = [x for x in n.get("gated_powers", [])]
    for p in sorted(powers):
        if {"power": p, "code": code} not in g:
            g.append({"power": p, "code": code})
    out.nodes[node_id] = dict(n, gated_powers=g)


def _not_resolved(node, code):
    node.update(status="not-resolved", reasons=[{"code": code}])
    for k in ("threshold", "rule_basis", "rule_evidence"):
        node.pop(k, None)
    return node


def _rule(out, at, node):
    """Fill the rule fields from SOURCE_RULES by T's code hash, else `rule-not-established` (CS 1.4, ruling 6)."""
    h = out.code_hash(at)
    src = SOURCE_RULES.get(h)
    want = node.get("rule")
    if not src or ("rule" in src and src["rule"] != want) or (want != "all-of" and "threshold" not in src):
        return _not_resolved(node, "rule-not-established")
    if want != "all-of":
        t = src["threshold"]
        if not (isinstance(t, int) and 1 <= t <= MAX):
            return _not_resolved(node, "unknown-interface")      # ruling 11
        node["threshold"] = t
    node.update(rule_basis="source",
                rule_evidence=[{"kind": "source-code", "at": node["id"], "url": src["url"], "bytecode_match": True}])
    if node.get("members_complete") and node["threshold"] > len(node["members"]):
        return _not_resolved(node, "unknown-interface")          # CS ruling 29: a bad read, never "no route"
    return node


def _done(out):
    em = out.done()
    for e in em["edges"]:                           # ruling 28: an asserted edge leaves its doubt on the node it enters
        if e["status"] == "asserted":
            _gate(out, e["to"], {e["power"]}, "power-not-established")
    em["nodes"] = [out.nodes[k] for k in sorted(out.nodes)]
    em["gated_powers"] = {n["id"]: n["gated_powers"] for n in em["nodes"] if n.get("gated_powers")}
    return em


# ---------------------------------------------------------------- 16: BitGo-style wallet

def pattern_16(ctx):
    """`signers(0..3)` gives exactly 3: a `multisig` (`bitgo`), threshold from verified source only."""
    out, t = _Out(ctx), _bare(ctx)
    answers, rids = [], []
    for i in range(4):
        r, rid = out.read(t, "signers(uint256)", [i])
        answers.append(r)
        rids.append(rid)
    if any(_words(r) is None for r in answers[:3]) or answers[3] is not None:
        return None
    signers = [_uint(r) for r in answers[:3]]
    if any(v >> 160 for v in signers):
        return None
    members = []
    for v in signers:
        m = out.nid("0x%040x" % v)
        if v and m not in members:                  # a zero address is never a member (ruling 13); ruling 29
            members.append(m)
    node = {"id": ctx["node_id"], "kind": "multisig", "status": "resolved", "reasons": [], "label": None,
            "members": members, "members_complete": True, "guard": None, "guard_status": "none",
            "module_guard_status": "none", "flavour": "bitgo"}
    if ctx["node_id"] in members:
        _not_resolved(node, "unknown-interface")    # ruling 12: a wallet among its own signers
    else:
        _rule(out, t, node)
    node["members_complete"] = node.get("rule_basis") == "source"   # X-02, node-reads A6: only with code identity
    out.nodes[node["id"]] = node
    h = [r for r in out.records.values() if r["argv"][1] == "codehash"]
    fe = {"members": rids[:4]}
    if "threshold" in node:
        fe["threshold"] = [h[0]["id"]]
    out.annotations[node["id"]] = dict({"field_evidence": fe}, **({"code_hash": h[0]["output"]} if h else {}))
    out.requests.add("Q-10")                        # signers(uint256) is not in probes.json
    pt = ctx["powertest"]
    contrast = pt.contrast_for(ctx["node_id"], members)
    for m in members:                               # ruling 29: one signer alone may switch on safe mode
        if m == ctx["node_id"]:
            continue
        res = pt._simulate(ctx["chain"], ctx["node_id"], SAFE_MODE, m, contrast, out.block, {})
        if res:
            item, results = res
            rids = [out._record(argv, r) for argv, r in zip(item["commands"], results)]
            out.edge(m, ctx["node_id"], "other-limited", {k: v for k, v in item.items() if k != "commands"},
                     SAFE_MODE["signature"], rids[0])
            out.requests.add("Q-11")                # activateSafeMode() is not in the dictionary: the edge asserts
    return _done(out)


# ---------------------------------------------------------------- 19: pause-proxy timelock

def pattern_19(ctx):
    """`delay()` + `proxy()` + `authority()`: a `timelock` (`dspause`). Owner and authority can plot and drop
    (`auth`), anyone can exec after the delay, and the pause changes itself only through its proxy (`wait`)."""
    out, t = _Out(ctx), _bare(ctx)
    delay, r_delay = out.read(t, "delay()")
    proxy, r_proxy = out.read(t, "proxy()")
    auth_raw, _ = out.read(t, "authority()")
    d = _uint(delay)
    if d is None or _words(proxy) is None or _words(auth_raw) is None:
        return None
    node = {"id": ctx["node_id"], "kind": "timelock", "status": "resolved", "reasons": [], "label": None,
            "delay_seconds": min(d, MAX), "delay_is_floor": d > MAX, "proposers": [], "executors": [],
            "admins": [], "cancellers": [], "open_execution": True, "roles_complete": True, "flavour": "dspause"}
    out.nodes[node["id"]] = node                    # set first: the getters' power is read for a timelock
    authority, r_auth = _getter_edge(out, t, "authority()")    # listed edge probes: default edges (ruling 3)
    owner, r_owner = _getter_edge(out, t, "owner()")
    holders = [h for h in (authority, owner) if h]
    if t in holders or _addr(proxy) in (None, t):
        _not_resolved(node, "unknown-interface")    # ruling 12; a pause with no proxy is not this interface
    for h in holders:
        if h != t and out.nid(h) not in node["proposers"]:
            node["proposers"].append(out.nid(h))
    node["cancellers"] = list(node["proposers"])
    out.annotations[node["id"]] = {"field_evidence": {"delay_seconds": [r_delay], "flavour": [r_delay, r_proxy],
                                                      "proposers": [r_auth, r_owner], "cancellers": [r_auth, r_owner]}}
    out.requests.add("Q-10")        # dspause field-probe entries for authority() and owner(); see the request file
    proven = False
    if authority:                   # ruling 14: pack B decides whether the authority is a token vote
        em27 = _pack_b().pattern_27(dict(ctx, node_id=out.nid(authority), address=authority))
        proven = bool(em27) and any(n["id"] == out.nid(authority) and n["kind"] == "token-vote"
                                    and n["status"] == "resolved" for n in em27["nodes"])
        if em27:
            for n in em27["nodes"]:
                out.nodes.setdefault(n["id"], n)
            for e in em27["edges"]:
                out.edges.setdefault(e["id"], e)
            for r in em27["evidence"]:
                out.records.setdefault(r["id"], r)
            for k, v in em27["annotations"].items():
                out.annotations.setdefault(k, v)
            out.requests.update(em27["requests"])
    if authority and not proven:
        node["roles_complete"] = False              # ruling 30: canCall may permit callers no read lists
    return _done(out)


# ---------------------------------------------------------------- 30: custodian and merchant mint

def pattern_30(ctx):
    """`members()` + `factory()` on the controller. The factory is an all-of `quorum` over the merchants (a 1-of-n
    `quorum` at the members registry) and the custodian; factory -> controller `mint` by a simulated mint; the
    registry owner -> registry `grant-roles` by simulated `setCustodian`/`addMerchant` once listed (Q-11)."""
    out, c = _Out(ctx), _bare(ctx)
    reg, r_reg = out.read(c, "members()")
    fac, r_fac = out.read(c, "factory()")
    reg, fac = _addr(reg), _addr(fac)
    if not reg or not fac:
        return None
    cust_raw, r_cust = out.read(reg, "custodian()")
    mer_raw, r_mer = out.read(reg, "getMerchants()")
    cust, merchants = _addr(cust_raw), _addr_list(mer_raw)
    rid, fid = out.nid(reg), out.nid(fac)
    mq = {"id": rid, "kind": "quorum", "status": "resolved", "reasons": [], "label": None, "rule": "k-of-n",
          "members": [], "members_complete": merchants is not None}
    for m in merchants or []:
        if int(m, 16) and out.nid(m) not in mq["members"]:
            mq["members"].append(out.nid(m))
    fq = {"id": fid, "kind": "quorum", "status": "resolved", "reasons": [], "label": None, "rule": "all-of",
          "members": [rid] + ([out.nid(cust)] if cust else []), "members_complete": True, "threshold": 2}
    out.nodes[rid], out.nodes[fid] = mq, fq
    if merchants is None or not mq["members"] or rid in mq["members"] or fid in mq["members"]:
        _not_resolved(mq, "unknown-interface")      # malformed or empty list, or self-reference (rulings 12, 13)
    else:
        _rule(out, reg, mq)
    if _words(cust_raw) is None and mq["status"] == "resolved":
        _not_resolved(mq, "unknown-interface")      # ruling 31: the registry read reverted or answered badly
    if not cust or cust in (fac, reg, c):
        fq.pop("threshold")
        _not_resolved(fq, "unknown-interface")
    else:
        _rule(out, fac, fq)
    # X-02 fix round, point 5: false by default as in every pack; complete only with the code's identity (source)
    mq["members_complete"] = merchants is not None and mq.get("rule_basis") == "source"
    fq["members_complete"] = fq.get("rule_basis") == "source"
    out.annotations[rid] = {"field_evidence": {"members": [r_mer]}}
    out.annotations[fid] = {"field_evidence": {"members": [r_reg, r_cust]}}
    if fac != c:
        _simulate(out, c, [fac])                    # the controller's mint from the factory (R-DISC-6)
        out.edge(fid, ctx["node_id"], "mint", {"kind": "getter", "at": ctx["node_id"], "signature": "factory()",
                                                   "value": fac}, "factory()", r_fac)   # unlisted: asserts only
    owner, _ = _getter_edge(out, reg, "owner()")
    if owner and owner != reg:
        _simulate(out, reg, [owner])
    link = [r for r in ctx["spec"]["registry_links"]["items"] if r["getter"] == "members()"]
    for r in link:                                  # once X-01 lists it (Q-5): registry -> controller
        out.edge(rid, ctx["node_id"], r["power"], {"kind": "registry-link", "at": ctx["node_id"], "getter": "members()",
                                                   "registry": rid, "registry_power": r["registry_power"]},
                 "members()", r_reg)
    if not link:                                    # ruling 30: the owner can replace the custodian and add a merchant
        _gate(out, ctx["node_id"], {"mint"}, "power-not-established")
        out.requests.add("Q-5")
    if not {"setCustodian(address)", "addMerchant(address)"} <= {f["signature"] for f in ctx["spec"]["probes"]["functions"]}:
        out.requests.add("Q-11")
    out.requests.add("Q-10")                        # members(), factory(), custodian(), getMerchants()
    return _done(out)


# ---------------------------------------------------------------- 33: wards

def _ward_logs(out, t):
    """Rely and LogNote(rely) logs of T -> (nominees {addr: [event-log items]}, complete).
    Complete only with a recorded creation block, gap-free coverage of both forms from it, a Rely logged in the
    creation block (the constructor's ward: a note-style or silent constructor logs none), no note-style rely,
    and no Upgraded log in the range (R-LOG-4, ruling 17). A LogError is incomplete logs, never an exception."""
    src, block = out.ctx.get("logs"), out.block
    if src is None:
        return {}, False
    try:
        try:
            deploy, how = logsource.deployment_block(src, t)
        except LookupError:
            deploy, how = None, None
        start = min(deploy, block) if deploy is not None else max(0, block - logsource.RPC_MAX_RANGE + 2)
        rely, c1 = src.get(t, [RELY], start, block)
        note, c2 = src.get(t, [NOTE_RELY], start, block)
        upgraded, c3 = src.get(t, [UPGRADED], start, block)
        beacon, c4 = src.get(t, [BEACON_UPGRADED], start, block)
    except (logsource.LogError, RpcError, ValueError):   # log-source faults only (rulings 17, 25)
        return {}, False
    upgraded += beacon
    found = {}
    for e, i, name in [(e, 1, "Rely(address)") for e in rely] + \
            [(e, 2, "LogNote(bytes4,address,bytes32,bytes32,bytes)") for e in note]:
        a = _addr(e["topics"][i]) if len(e["topics"]) > i else None
        if a:
            found.setdefault(a, []).append({"kind": "event-log", "at": out.nid(t), "event": name, "tx": e["tx"],
                                            "log_index": e["log_index"]})
    complete = how == "recorded" and all(logsource.complete(cv, deploy, block) for cv in (c1, c2, c3, c4)) and \
        any(e["block"] == deploy for e in rely) and not note and \
        len(upgraded) <= 1 and all(e["block"] == deploy for e in upgraded)     # ruling 22
    return found, complete


def pattern_33(ctx):
    """`wards(address)` on candidates (ctx candidates, graph nodes, logs). A ward is only what reads 1 at the block;
    logs only nominate (R-LOG-3). ward -> T `acts-as` default (role-check) plus simulated powers. Unless the logs
    are complete, the wards' powers go into T's `gated_powers` with `members-not-enumerable` (R-LOG-4)."""
    out, t = _Out(ctx), _bare(ctx)
    me = ctx["node_id"]
    nominated, complete = _ward_logs(out, t)
    prefix = out.chain_id + ":"
    cands = {x.rsplit(":", 1)[-1].lower() for x in ctx.get("candidates") or []} | \
        {n["id"].rsplit(":", 1)[1] for n in ctx["graph"].get("nodes", []) if n["id"].startswith(prefix)} | set(nominated)
    r, _ = out.read(t, "wards(address)", [ctx["powertest"].CONTRAST])
    if _uint(r) == 1:                               # ruling 26: true for the contrast sender proves nothing
        n = dict(out.node_of(me) or {"id": me, "kind": "contract", "label": None, "proxy": None})
        out.nodes[me] = dict(n, status="not-resolved", reasons=[{"code": "unknown-interface"}])
        return _done(out)
    answered, wards, self_ward = False, [], False
    for a in sorted(cands - {ZERO}):
        r, rid = out.read(t, "wards(address)", [a])
        v = _uint(r)
        if v not in (0, 1) or (r is not None and len(r) != 66):
            if a in nominated:
                complete = False                    # a nominee with no clear answer: doubt stays
            continue
        answered = True
        if v != 1:
            continue
        if a == t:
            self_ward = True                        # ruling 12: no self-edge; the node is not resolved
            continue
        e = out.edge(out.nid(a), me, "acts-as", {"kind": "role-check", "at": me, "role": "wards",
                                                 "signature": "wards(address)"}, "wards(address)", rid)
        for item in nominated.get(a, []):
            if item not in e["evidence"]:
                e["evidence"].append(item)
        wards.append(a)
        if ctx.get("logs") is not None and a not in nominated:
            complete = False                        # ruling 26: the logs miss a grant, so they may miss others
    if not answered:
        return None
    if wards:
        _simulate(out, t, wards)
    if not complete:
        _gate(out, me, {e["power"] for e in out.edges.values() if e["to"] == me} | {"acts-as"},
              "members-not-enumerable")
    if self_ward:
        _gate(out, me, set(), "members-not-enumerable")
        n = out.nodes[me]
        n.update(status="not-resolved", reasons=[{"code": "unknown-interface"}])
    return _done(out)


# ---------------------------------------------------------------- 34: facilitators

def pattern_34(ctx):
    """`getFacilitatorsList()` (a listed edge probe, `mint`): facilitator -> token `mint` default, simulated mint
    from it, `bound` = the bucket capacity from `getFacilitator(addr)`."""
    out, t = _Out(ctx), _bare(ctx)
    me = ctx["node_id"]
    r, rid = out.read(t, "getFacilitatorsList()")
    if r is None:
        return None
    facs = _addr_list(r)
    if facs is None or t in (facs or []):
        n = dict(out.node_of(me) or {"id": me, "kind": "contract", "label": None, "proxy": None})
        out.nodes[me] = dict(n, status="not-resolved", reasons=[{"code": "unknown-interface"}])   # rulings 12, 13
        return _done(out)
    holders = []
    for f in facs:
        if not int(f, 16) or f in holders:
            continue
        holders.append(f)
        e = out.edge(out.nid(f), me, "mint", {"kind": "getter", "at": me, "signature": "getFacilitatorsList()",
                                              "value": f}, "getFacilitatorsList()", rid)
        b, brid = out.read(t, "getFacilitator(address)", [f])
        w = _words(b)
        if w and w[0] == 32 and len(w) >= 3:        # (bucketCapacity, bucketLevel, label) behind one offset
            e["bound"] = {"kind": "amount", "value": str(w[1]), "unit": "token"}
            out.records[brid]["supports"] = sorted(set(out.records[brid]["supports"]) | {e["id"]})
    if holders:
        _simulate(out, t, holders)
    return _done(out)


PATTERNS = {16: pattern_16, 19: pattern_19, 30: pattern_30, 33: pattern_33, 34: pattern_34}
