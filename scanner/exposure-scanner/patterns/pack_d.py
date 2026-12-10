# SPDX-License-Identifier: Apache-2.0
"""Pattern pack D: patterns 6, 24 and 32 (package S06d; index design 6.7). Standard library only.

Interfaces read, each confirmed from the project's published source (read 7 December 2026):
- `getAdmin()`, `getChainTypeManager()` (diamond getters facet):
  https://raw.githubusercontent.com/matter-labs/era-contracts/main/l1-contracts/contracts/state-transition/chain-interfaces/IGetters.sol
- chain type manager `owner()` (Ownable2StepUpgradeable), `executeUpgrade(uint256,DiamondCutData)` and
  `upgradeChainFromVersion(uint256,uint256,DiamondCutData)`, both `onlyOwner`:
  https://raw.githubusercontent.com/matter-labs/era-contracts/main/l1-contracts/contracts/state-transition/ChainTypeManagerBase.sol
  https://raw.githubusercontent.com/matter-labs/era-contracts/main/l1-contracts/contracts/state-transition/IChainTypeManager.sol
- upgrade handler `emergencyUpgradeBoard()` (public address) and
  `executeEmergencyUpgrade(UpgradeProposal) onlyEmergencyUpgradeBoard`:
  https://raw.githubusercontent.com/zksync-association/zk-governance/master/l1-contracts/src/ProtocolUpgradeHandler.sol
- boards and councils: `members(uint256)` (public `address[]`), `EIP1271_THRESHOLD()` (public immutable uint256):
  https://raw.githubusercontent.com/zksync-association/zk-governance/master/l1-contracts/src/Multisig.sol
  `softFreezeThreshold()` (public uint256, live soft-freeze threshold) and the public constants
  `APPROVE_UPGRADE_SECURITY_COUNCIL_THRESHOLD()`, `HARD_FREEZE_THRESHOLD()`, `UNFREEZE_THRESHOLD()` (one per action;
  public constants have getters; `SOFT_FREEZE_CONSERVATIVE_THRESHOLD` and `RECOMMENDED_SOFT_FREEZE_THRESHOLD` are values
  the soft-freeze threshold is set to, not actions of their own, so `softFreezeThreshold()` covers them):
  https://raw.githubusercontent.com/zksync-association/zk-governance/master/l1-contracts/src/SecurityCouncil.sol
  The emergency upgrade board has no threshold of its own: its signers' wallets check their own signatures
  (https://raw.githubusercontent.com/zksync-association/zk-governance/master/l1-contracts/src/EmergencyUpgradeBoard.sol).
- `ADDRESSES_PROVIDER()`: https://raw.githubusercontent.com/aave/aave-v3-core/master/contracts/interfaces/IPool.sol
  `getPoolConfigurator()`: https://raw.githubusercontent.com/aave/aave-v3-core/master/contracts/interfaces/IPoolAddressesProvider.sol
  `setReservePause(address,bool)`, `setPoolPause(bool)`:
  https://raw.githubusercontent.com/aave/aave-v3-core/master/contracts/interfaces/IPoolConfigurator.sol

What an emission holds: only items written as found (CS ruling 16); status and basis computed from fit with
`graph.fits` (rulings 16, 20, 28); every address lower case (ruling 17). Edges name controller nodes that the
discovery driver adds when it visits them; this pack adds only the nodes its pattern defines (pattern 24's quorum).
"""
import hashlib
import json
import re

import graph as _graph
from rpc import RpcError
from classify import keccak256, sel, word
from keyless import is_keyless

MAX_INT = 2 ** 53 - 1  # CS ruling 21
# Pattern 24 (ruling 10): every per-action threshold getter; the probe list's quorum threshold getters are added at run time.
THRESHOLD_GETTERS = ("EIP1271_THRESHOLD()", "softFreezeThreshold()", "APPROVE_UPGRADE_SECURITY_COUNCIL_THRESHOLD()",
                     "HARD_FREEZE_THRESHOLD()", "UNFREEZE_THRESHOLD()")
MAX_MEMBERS = 64     # ponytail: members(i) read up to 64; past that `members_complete` is false
_BASIS_OF = {"simulated-call": "simulated", "slot": "standard", "code-hash": "standard", "registry-link": "standard",
             "getter": "default", "role-check": "default"}

# Pattern 24, rule from verified source: runtime code hash -> {"threshold": int, "url": str}. An entry is made only
# after the source's bytecode match was recorded (CS 1.1). Empty: no such match is recorded yet.
SOURCE_RULES = {}

# Pattern 32: registry paths that registry-links.json lacks (requests Q-5, Q-9). Each stays asserted until X-01
# lists it; `registry_power` here is the value the request proposes, read by no rule while the link is asserted.
UNLISTED_LINKS = (
    {"path": ("getChainTypeManager()",), "power": "upgrade", "registry_power": "upgrade", "request": "Q-9"},
    {"path": ("ADDRESSES_PROVIDER()", "getPoolConfigurator()"), "power": "pause", "registry_power": "pause",
     "request": "Q-5"},
)


def _word(result):
    """The first word of a whole-word answer (as Solidity decodes it, ruling 13); None for anything else."""
    if isinstance(result, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{64})+", result):
        return int(result[2:66], 16)
    return None


def _answered(result):
    """A revert (None) and an empty answer are no answer; anything else answered, well formed or not."""
    return result not in (None, "0x", "")


class _Out:
    """One emission under construction, with the reads behind it as command records (index 5.6, R-DISC-12)."""

    def __init__(self, ctx):
        self.ctx, self.spec, self.block = ctx, ctx["spec"], ctx["block"]
        self.chain_id = ctx["node_id"].rsplit(":", 1)[0]
        self.rpc = "$RPC_" + self.chain_id.split(":", 1)[1]
        self.nodes, self.edges, self.records, self.requests, self.annotations = {}, {}, {}, set(), {}
        self.cache, self.gated = {}, {}
        self.me = ctx["node_id"]

    def doubt(self, code, node_id=None):
        """Rulings 12, 13, 19: the node whose answer is missing (T by default) becomes not-resolved with `code`
        (a copy of its node, or a contract stub when the graph has none yet, emitted)."""
        node_id = node_id or self.me
        n = dict(self.node_of(node_id) or {"id": node_id, "kind": "contract", "label": None, "proxy": None})
        n["status"], n["reasons"] = "not-resolved", list(n.get("reasons") or [])
        if {"code": code} not in n["reasons"]:
            n["reasons"] = sorted(n["reasons"] + [{"code": code}], key=lambda r: r["code"])
        self.nodes[node_id] = n

    def nid(self, addr):
        return self.chain_id + ":" + addr.lower()

    def _record(self, argv, result):
        rid = "d-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
        self.records.setdefault(rid, {"id": rid, "chain": self.chain_id, "argv": argv, "output": result or "",
                                      "outcome": "revert" if result is None else "absent" if result in ("0x", "")
                                      else "value", "compare": "revert" if result is None else "exact",
                                      "supports": []})
        return rid

    def read(self, at, signature, args=()):
        """eth_call at the block, from no sender -> (result or None for a revert, record id)."""
        key = (at, signature, tuple(args))
        if key not in self.cache:
            call = {"to": at, "data": sel(signature) + "".join(word(a) for a in args)}
            result = self.ctx["chain"].send([("eth_call", [call, hex(self.block)])])[0]
            if not (result is None or (isinstance(result, str) and re.fullmatch(r"0x[0-9a-fA-F]*", result))):
                raise RpcError("not a chain answer: %r" % (result,))   # ruling 23: an endpoint fault
            argv = ["cast", "call", at, signature, *map(str, args), "-b", str(self.block), "-r", self.rpc]
            self.cache[key] = (result, self._record(argv, result))
        return self.cache[key]

    def code_hash(self, at):
        code = self.ctx["chain"].send([("eth_getCode", [at, hex(self.block)])])[0] or "0x"
        if not (isinstance(code, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", code)):
            return None
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        self._record(["cast", "codehash", at, "-b", str(self.block), "-r", self.rpc], h)
        return h

    def node_of(self, node_id):
        if node_id in self.nodes:
            return self.nodes[node_id]
        return next((n for n in self.ctx["graph"].get("nodes", []) if n["id"] == node_id), {})

    def _edge_power(self, signature, to_id):
        """The probe-list power of a getter hit on `to_id` (ruling 7); None for a field probe or an unlisted getter."""
        to = self.node_of(to_id)
        kind = to.get("kind", "contract")
        entries = [g for g in self.spec["probes"]["getters"] if g["signature"] == signature]
        chosen = [g for g in entries if g.get("flavour") and kind == "timelock" and g["flavour"] == to.get("flavour")] \
            or [g for g in entries if not g.get("flavour") and kind in g["node_kinds"]]
        if not chosen or any(g["probe"] == "field" for g in chosen):
            return None
        return chosen[0]["default_power"]

    def addr(self, at, signature, args=(), must=False):
        """A getter read that answers one address; a probe-list edge probe gets its default edge (CS 2.3). `must`: a
        non-answer is doubt on T too (ACC-FIX F-5)."""
        is_t = self.nid(at) == self.me
        result, rid = self.read(at, signature, args)  # ruling 31: an RpcError is raised on every hop; the driver retries
        if not _answered(result):
            if not is_t or must:
                self.doubt("unknown-interface", self.nid(at))   # rulings 19, 31: a later hop does not end silently
            return None
        w = _word(result)
        if w is None or w >> 160:
            self.doubt("unknown-interface", self.nid(at))   # rulings 13, 19: malformed, never a ValueError
            return None
        holder = "0x%040x" % w
        if not w:
            return None                               # the zero address is never a controller
        if holder == at:
            self.doubt("unknown-interface", self.nid(at))   # ruling 12: self-reference, no edge to itself
            return None
        if not is_t and self.nid(holder) == self.me:
            self.doubt("unknown-interface")          # rulings 12, 22: a later hop names the target itself
            return None
        power = self._edge_power(signature, self.nid(at))
        if power:
            item = {"kind": "getter", "at": self.nid(at), "signature": signature, "value": holder}
            self.edge(self.nid(holder), self.nid(at), power, item, signature, rid)
        return holder

    def edge(self, frm, to, power, item, via, rid=None):
        eid = _graph.edge_id(frm, to, power)
        e = self.edges.setdefault(eid, {"id": eid, "from": frm, "to": to, "power": power, "via": [],
                                        "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                                        "bound": None, "power_basis": "default", "evidence": [],
                                        "status": "asserted"})
        if item not in e["evidence"]:
            e["evidence"].append(item)
        if via not in e["via"]:
            e["via"].append(via)
        if rid:
            self.records[rid]["supports"] = sorted(set(self.records[rid]["supports"]) | {eid})
        return e

    def simulate(self, holders):
        """CS 2.2 by `powertest.test_powers` on T, the holders among the senders; keeps the holders' edges."""
        pt, t = self.ctx["powertest"], self.ctx["node_id"]
        g = dict(self.ctx["graph"], edges=list(self.ctx["graph"].get("edges", [])) + list(self.edges.values()))
        res = pt.test_powers(self.ctx["chain"], g, t, self.spec, self.block, self.ctx["block_hash"],
                             extra_senders=list(holders))
        ids = {self.nid(h) for h in holders}
        kept = {e["id"] for e in res["edges"] if e["from"] in ids}
        for e in res["edges"]:
            if e["id"] in kept:
                self.edges[e["id"]] = e
        for rec in res["evidence"]:
            if set(rec["supports"]) <= kept:
                self.records[rec["id"]] = rec

    def done(self):
        nodes = {n["id"]: n for n in self.ctx["graph"].get("nodes", [])}
        nodes.update(self.nodes)
        for e in self.edges.values():          # rulings 2, 20: an id the driver has not added yet reads as its stub
            for i in (e["from"], e["to"]):
                nodes.setdefault(i, {"id": i, "kind": "contract", "status": "resolved", "reasons": [],
                                     "label": None, "proxy": None})
        for e in self.edges.values():          # rulings 16, 20: status and basis from the items that fit
            given = {_BASIS_OF[x["kind"]] for x in e["evidence"] if x["kind"] in _BASIS_OF
                     and _graph.fits(x, e, nodes, self.spec, False)}
            e["status"] = "established" if given else "asserted"
            e["power_basis"] = next(b for b in ("simulated", "standard", "default") if b in given or b == "default")
        return {"nodes": [self.nodes[k] for k in sorted(self.nodes)],
                "edges": [self.edges[k] for k in sorted(self.edges)],
                "annotations": self.annotations, "gated_powers": self.gated,
                "evidence": [self.records[k] for k in sorted(self.records)],
                "requests": sorted(self.requests)}


def _bare(ctx):
    return ctx["node_id"].rsplit(":", 1)[1].lower()


def pattern_6(ctx):
    """Diamond with a chain manager; an upgrade handler's emergency board.
    getAdmin() and getChainTypeManager() on the diamond, emergencyUpgradeBoard() on the handler: each a probe-list
    getter whose hit is a `default` edge (CS 2.3); every other power only by a simulated call from that holder.
    The manager's registry link is pattern 32's (Q-9)."""
    out, t = _Out(ctx), _bare(ctx)
    manager = out.addr(t, "getChainTypeManager()")
    board = out.addr(t, "emergencyUpgradeBoard()")
    if not manager and not board:
        return out.done() if out.nodes else None
    # ACC-FIX F-5, A-1: once the manager or the board answered, a getAdmin() that does not answer is doubt, never
    # "no admin"
    holders = [h for h in (manager, out.addr(t, "getAdmin()", must=True), board) if h]
    if manager:
        out.requests.add("Q-9")
        owner = out.addr(manager, "owner()")   # later hop: the manager's owner (default edge), or doubt on the manager
        _pending_owner(out, manager, owner)
    if board and not any(f["signature"].startswith("executeEmergencyUpgrade(") for f in ctx["spec"]["probes"]["functions"]):
        out.requests.add("Q-11")      # no dictionary entry: the board's edge stays `default`
    out.simulate(holders)
    return out.done()


def _pending_owner(out, at, owner):
    """ACC-FIX F-4, ruling 32 b, on the chain type manager (Ownable2Step): a pending owner whose own simulated
    `acceptOwnership()` passes while the contrast's reverts gets the owner's edges on `at`, no wait; an unclear
    simulation gates `at` with those powers while the transfer is open. Malformed: doubt on `at` (ruling 13)."""
    pt, a = out.ctx["powertest"], out.nid(at)
    r, rid = out.read(at, "pendingOwner()")
    if not _answered(r):
        return                                       # no two-step transfer to read
    w = _word(r)
    if w is None or w >> 160:
        out.doubt("unknown-interface", a)
        return
    p = "0x%040x" % w
    if is_keyless(p) or p in (at, owner) or out.nid(p) == out.me:
        if is_keyless(p) and w:
            pt.keyless_note(out.annotations, a, "pendingOwner()", p)
        return                                       # nothing pending, a burn address, itself or the owner
    out.annotations.setdefault(a, {})["pending_owner"] = out.nid(p)
    powers = sorted({e["power"] for e in out.edges.values() if owner and e["from"] == out.nid(owner)
                     and e["to"] == a} or {out._edge_power("owner()", a)} - {None})
    entry = {"signature": "acceptOwnership()", "args": [], "alternates": []}
    contrast = pt.contrast_for(a, pt.senders(out.ctx["graph"], a, [out.nid(p)] + ([out.nid(owner)] if owner else []),
                                             keyless=True))
    res = pt._simulate(out.ctx["chain"], a, entry, out.nid(p), contrast, out.block,
                       {"dead": pt.CONTRAST, "zero": "0x" + "0" * 40, "self": at})
    if not res:
        out.gated.setdefault(a, []).extend({"power": x, "code": "power-not-established"} for x in powers)
        return
    item, results = res
    rids = [out._record(argv, result) for argv, result in zip(item["commands"], results)] + [rid]
    for x in powers:
        e = out.edge(out.nid(p), a, x, {k: v for k, v in item.items() if k != "commands"}, "acceptOwnership()")
        for i in rids:
            out.records[i]["supports"] = sorted(set(out.records[i]["supports"]) | {e["id"]})


def pattern_24(ctx):
    """Boards and councils: a `quorum` over `members(i)`. Threshold (ruling 10): every threshold getter; one value
    -> `read`, resolved; different values -> the lowest, `rule-not-established`; a SOURCE_RULES entry (the lowest over
    all actions, from verified source) -> `source`, resolved; none -> `rule-not-established`. A value that does not fit
    the field, or exceeds a complete member list, leaves the field out with `unknown-interface` (ruling 11)."""
    out, t = _Out(ctx), _bare(ctx)
    getters = list(THRESHOLD_GETTERS) + [g["signature"] for g in ctx["spec"]["probes"]["getters"]
                                         if g.get("field") == "threshold" and "quorum" in g["node_kinds"]
                                         and g["signature"] not in THRESHOLD_GETTERS]
    values, thr_rids, reasons, answered = [], [], set(), False
    for sig in getters:
        r, rid = out.read(t, sig)
        if _answered(r):
            answered = True
            w = _word(r)
            if w is None or not 1 <= w <= MAX_INT:
                reasons.add("unknown-interface")          # ruling 11, 13
            else:
                values.append(w)
                thr_rids.append(rid)
    members, member_rids, complete = [], [], False
    for i in range(MAX_MEMBERS):
        r, rid = out.read(t, "members(uint256)", [i])
        if r is None:
            complete = True        # the array getter reverts past its end
            break
        member_rids.append(rid)
        w = _word(r)
        if w is None or w >> 160 or not w:
            break                  # malformed or zero: the list stops being read, incomplete (ruling 13)
        m = out.nid("0x%040x" % w)
        if m == ctx["node_id"]:
            reasons.add("unknown-interface")              # ruling 12: listed as its own member
            break
        if m not in members:       # ruling 29
            members.append(m)
    if not answered and not _answered(out.read(t, "members(uint256)", [0])[0]):
        return None                # no threshold and no first member: an empty answer is a fallback's, not a list
    node = {"id": ctx["node_id"], "kind": "quorum", "status": "resolved", "reasons": [], "label": None,
            "rule": "k-of-n", "members": members, "members_complete": complete}
    fe = {"members": member_rids}
    h = out.code_hash(t)
    src = SOURCE_RULES.get(h) if h else None
    node["members_complete"] = complete and src is not None   # X-02, node-reads A8/A6: only with code identity
    if src:
        node.update(threshold=src["threshold"], rule_basis="source", rule_evidence=[
            {"kind": "source-code", "at": ctx["node_id"], "url": src["url"], "bytecode_match": True}])
    elif values and "unknown-interface" not in reasons:
        node.update(threshold=min(values), rule_basis="read")
        fe["threshold"] = thr_rids
        if len(set(values)) > 1:
            reasons.add("rule-not-established")           # ruling 10: fewer keys may do for some action
    elif not reasons:
        reasons.add("rule-not-established")
    if "threshold" in node and complete and node["threshold"] > len(members):
        reasons.add("unknown-interface")                  # ruling 11, 29
    if "unknown-interface" in reasons:
        for k in ("threshold", "rule_basis", "rule_evidence"):
            node.pop(k, None)
        fe.pop("threshold", None)
    if reasons:
        node.update(status="not-resolved", reasons=[{"code": c} for c in sorted(reasons)])
    out.nodes[node["id"]] = node
    out.annotations[node["id"]] = {"field_evidence": fe}
    out.requests.add("Q-10")       # the threshold getters and members(uint256) are not in probes.json
    return out.done()


def pattern_32(ctx):
    """Registries a contract obeys. A registry-links.json getter gives registry -> T by a `registry-link` item
    carrying the list's `registry_power` (`standard`); an unlisted path gives an asserted link (Q-5, Q-9)."""
    out, t = _Out(ctx), _bare(ctx)
    me = ctx["node_id"]
    listed = {(r["getter"], r["power"]) for r in ctx["spec"]["registry_links"]["items"]}
    for r in ctx["spec"]["registry_links"]["items"]:
        reg = out.addr(t, r["getter"])
        if reg:
            out.edge(out.nid(reg), me, r["power"], {"kind": "registry-link", "at": me, "getter": r["getter"],
                                                    "registry": out.nid(reg), "registry_power": r["registry_power"]},
                     r["getter"], out.read(t, r["getter"])[1])
    for u in UNLISTED_LINKS:
        if len(u["path"]) == 1 and (u["path"][0], u["power"]) in listed:
            continue                                  # entered by X-01: handled above
        at, rids = t, []
        for getter in u["path"]:
            prev, at = at, out.addr(at, getter)
            if (prev, getter, ()) in out.cache:
                rids.append(out.cache[(prev, getter, ())][1])
            if not at:
                break
            out.requests.add(u["request"])            # the path is asked for once its first hop answers
        if not at:
            continue
        path = ".".join(u["path"])
        out.edge(out.nid(at), me, u["power"], {"kind": "registry-link", "at": me, "getter": path,
                                               "registry": out.nid(at), "registry_power": u["registry_power"]}, path)
        eid = _graph.edge_id(out.nid(at), me, u["power"])
        for rid in rids:
            out.records[rid]["supports"] = sorted(set(out.records[rid]["supports"]) | {eid})
    return out.done() if out.edges or out.nodes else None


PATTERNS = {6: pattern_6, 24: pattern_24, 32: pattern_32}
