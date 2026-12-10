# SPDX-License-Identifier: Apache-2.0
"""Pattern pack C: 7 governor-membership proxy, 8 delayed executor, 31 oracle committees (package S06c; index
design 6.7). Interface: PATTERNS[n](ctx) -> emission. Delays per R-DISC-11; holder doubt per R-LOG-4; nothing is counted
before its list entry exists (index 5.11, "Until entered").

Interfaces read, each confirmed from published source (read-only, 7 December 2026):
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/main/src/starkware/solidity/upgrade/ProxyGovernance.sol
  `proxyIsGovernor(address) returns (bool)`, governance tag "StarkEx.Proxy.2019.GovernorsInformation".
- https://raw.githubusercontent.com/starkware-libs/cairo-lang/master/src/starkware/starknet/solidity/StarknetGovernance.sol
  `starknetIsGovernor(address) returns (bool)`, tag "STARKNET_1.0_GOVERNANCE_INFO".
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/main/src/starkware/solidity/components/Governance.sol
  events `LogNominatedGovernor(address)`, `LogNewGovernorAccepted(address)`, `LogRemovedGovernor(address)`,
  `LogNominationCancelled()` (no indexed field); the first governor too is added through acceptNewGovernor, so
  every governor ever added has a `LogNewGovernorAccepted` log. `_nominateNewGovernor` sets one candidate at a
  time; `_acceptGovernance` requires only `msg.sender == candidateGovernor` (ruling 32 b: a nominee takes the
  governor's powers with one call of its own); `_cancelNomination` clears the candidate. The external accept is
  `proxyAcceptGovernance()` (ProxyGovernance.sol above) and `starknetAcceptGovernance()` (StarknetGovernance.sol
  above), each with the body `_acceptGovernance();` and no modifier: confirmed.
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/main/src/starkware/solidity/upgrade/Proxy.sol
  `implementation() returns (address)`, `addImplementation(address,bytes,bool) onlyGovernance` (sets the activation
  time to now + `getUpgradeActivationDelay()`), `upgradeTo(address,bytes,bool)` requires that time to have passed
  (enforcement checked: the slot delay is exact, not a floor), except while `implementation()` is zero
  ("On the first time an implementation is set - time-lock should not be enforced"), so the delay is recorded only
  when `implementation()` answers a non-zero address (ruling 27); `setUpgradeActivationDelay` is private and
  called only by the constructor; event `ImplementationUpgraded(address indexed,bytes)`;
  `upgradeTo` delegatecalls `initialize(data)` on the new implementation, which can write the governor mapping
  without an event, so an upgrade inside the log range makes the list incomplete (R-LOG-4).
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/main/src/starkware/solidity/upgrade/StorageSlots.sol
  `UPGRADE_DELAY_SLOT` = keccak("StarkWare.Upgradibility.Delay.Slot") = 0xc21dbb30...5db1f (recomputed).
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/v2.0.1/src/solidity/StarknetTokenBridge.sol
  `enableWithdrawalLimit(address) onlySecurityAgent`. The agent's own check (`isSecurityAgent(address)`) was NOT
  found in published source: it is not read here and is asked for (Q-10).
- https://matter-labs.github.io/zksync-contracts/latest/contracts/l1-contracts/state-transition/IValidatorTimelock.sol/interface.IValidatorTimelock.html
  (source https://github.com/matter-labs/zksync-contracts/blob/6245bef69b4083c54d126bd38227a18c32f20858/contracts/l1-contracts/state-transition/IValidatorTimelock.sol)
  `executionDelay() returns (uint32)`.
- https://raw.githubusercontent.com/matter-labs/era-contracts/main/l1-contracts/contracts/state-transition/validators/ValidatorTimelock.sol
  `setExecutionDelay(uint32) external onlyOwner` sets it at once, so under ruling 27 the delay binds nobody: 0.
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/RocketBase.sol
  contract lookup `getAddress(keccak256(abi.encodePacked("contract.address", name)))`.
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/dao/node/RocketDAONodeTrusted.sol
  `getMemberCount()`, `getMemberAt(uint256) returns (address)`, `getMemberQuorumVotesRequired()` (= members x
  quorum fraction, in 1e18 units).
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/dao/node/RocketDAONodeTrustedProposals.sol
  each member votes with weight `1 ether`; a proposal starts after `getVoteDelayTime()`; names
  "rocketDAONodeTrusted", "rocketDAONodeTrustedSettingsProposals", "rocketDAONodeTrustedUpgrade".
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/dao/node/settings/RocketDAONodeTrustedSettingsProposals.sol
  `getVoteDelayTime() returns (uint256)`.
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/dao/protocol/settings/RocketDAOProtocolSettingsSecurity.sol
  `getUpgradeDelay()`, `getUpgradeVetoQuorum()` (uint256).
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/dao/node/RocketDAONodeTrustedUpgrade.sol
  an upgrade ends at start + `getUpgradeDelay()`; `veto(uint256)` only from "rocketDAOSecurityUpgrade";
  `bootstrapUpgrade(...) onlyGuardian onlyBootstrapMode` upgrades with no delay while
  `getBool(keccak256(abi.encodePacked("dao.trustednodes.", "bootstrapmode.disabled")))` is false.
- https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/RocketStorage.sol
  `getBool(bytes32) returns (bool)`, `getAddress(bytes32) returns (address)`.
"""
import copy
import re

import graph
import logsource
from classify import keccak256
from keyless import is_keyless

ZERO = "0x" + "0" * 40
MAX_INT = 2 ** 53 - 1
MNE = "members-not-enumerable"
DELAY_SLOT = "0xc21dbb3089fcb2c4f4c6a67854ab4db2b0f233ea4b21b21f912d52d18fc5db1f"
ACCEPTED = "0x" + keccak256(b"LogNewGovernorAccepted(address)").hex()
NOMINATED = "0x" + keccak256(b"LogNominatedGovernor(address)").hex()
CANCELLED = "0x" + keccak256(b"LogNominationCancelled()").hex()
ACCEPT = {"proxyIsGovernor(address)": "proxyAcceptGovernance()",
          "starknetIsGovernor(address)": "starknetAcceptGovernance()"}
UPGRADED = "0x" + keccak256(b"ImplementationUpgraded(address,bytes)").hex()
ADDED = "0x" + keccak256(b"ImplementationAdded(address,bytes,bool)").hex()   # ACC-FIX F-3: a queued upgrade
# ACC-FIX F-2: code hashes of the recorded zkSync ValidatorTimelock; pattern 8's roles are complete only on one. Empty
# today, so pattern 8 never says complete (and reads no code hash).
VALIDATOR_TIMELOCKS = frozenset()
GOVERNANCE = {"proxyIsGovernor(address)": "StarkEx.Proxy.2019.GovernorsInformation",
              "starknetIsGovernor(address)": "STARKNET_1.0_GOVERNANCE_INFO"}
GOVERNOR_UPGRADE = "addImplementation(address,bytes,bool)"
AGENT_FUNCTION = "enableWithdrawalLimit(address)"
BOOTSTRAP_DISABLED = "0x" + keccak256(b"dao.trustednodes." + b"bootstrapmode.disabled").hex()
MAX_MEMBERS = 64      # ponytail: getMemberAt read up to 64; past that `members_complete` is false
VOTE = 10 ** 18       # one member's vote weight


# ---------------------------------------------------------------- reads

class _Run:
    """One pattern run: pinned reads through ctx's chain, their command records (index 5.6) and annotations."""

    def __init__(self, ctx):
        self.ctx, self.pt, self.spec = ctx, ctx["powertest"], ctx["spec"]
        self.chain_id = ctx["node_id"].rsplit(":", 1)[0]
        self.rpc = "$RPC_" + self.chain_id.split(":")[1]
        self.records, self.annotations, self.edges, self.doubts = {}, {}, {}, {}

    def doubt(self, node_id, code="unknown-interface"):
        """Rulings 19, 31: the node whose own answer reverted or was malformed is not resolved."""
        self.doubts.setdefault(node_id, code)

    def id(self, addr):
        return addr if ":" in addr else self.chain_id + ":" + addr.lower()

    def call(self, at, signature, *args):
        """-> (answer or None for a revert, record id)."""
        at = _bare(at)
        args = [_bare(a) if isinstance(a, str) and re.fullmatch(r"(\S+:)?0x[0-9a-fA-F]{40}", a) else str(a)
                for a in args]
        r = self.pt._answer(self.ctx["chain"].send([("eth_call", [{"to": at, "data": self.pt._encode(signature, args)},
                                                                   hex(self.ctx["block"])])])[0])
        argv = ["cast", "call", at, signature, *args, "-b", str(self.ctx["block"]), "-r", self.rpc]
        return r, self.pt._record(self.records, self.chain_id, argv, r, None)

    def storage(self, at, slot):
        at = _bare(at)
        r = self.pt._answer(self.ctx["chain"].send([("eth_getStorageAt", [at, slot, hex(self.ctx["block"])])])[0])
        argv = ["cast", "storage", at, slot, "-b", str(self.ctx["block"]), "-r", self.rpc]
        return r, self.pt._record(self.records, self.chain_id, argv, r, None)

    def code_hash(self, at):
        """ACC-FIX F-2: keccak of the runtime code at the block (`cast code`), as pack_a; not hex bytes raises RpcError."""
        at = _bare(at)
        r = self.ctx["chain"].send([("eth_getCode", [at, hex(self.ctx["block"])])])[0]
        self.pt._record(self.records, self.chain_id, ["cast", "code", at, "-b", str(self.ctx["block"]), "-r", self.rpc],
                        r, None)
        if not (isinstance(r, str) and re.fullmatch(r"0x([0-9a-fA-F]{2})*", r)):
            raise self.pt.RpcError("not a chain answer: %r" % (r,))
        return "0x" + keccak256(bytes.fromhex(r[2:])).hex()

    def support(self, rec_id, edge_id):
        rec = self.records[rec_id]
        rec["supports"] = sorted(set(rec["supports"]) | {edge_id})

    def field(self, node_id, name, rec_ids):
        self.annotations.setdefault(node_id, {}).setdefault("field_evidence", {})[name] = sorted(rec_ids)

    def edge(self, frm, to, power, item=None, via=None, rid=None, **fields):
        if frm == to:
            return None                        # ruling 12: never an edge from a node to itself
        eid = graph.edge_id(frm, to, power)
        e = self.edges.setdefault(eid, {"id": eid, "from": frm, "to": to, "power": power, "via": [],
                                        "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                                        "bound": None, "power_basis": "default", "evidence": [], "status": "asserted"})
        e.update(fields)
        if item and item not in e["evidence"]:
            e["evidence"].append(item)
        if via and via not in e["via"]:
            e["via"] = sorted(e["via"] + [via])
        if rid:
            self.support(rid, eid)
        return e

    def emission(self, nodes=(), gated=None, requests=()):
        graph_nodes = {n["id"]: n for n in self.ctx["graph"].get("nodes", [])}
        nodes = {n["id"]: n for n in nodes}
        for nid, code in sorted(self.doubts.items()):
            n = nodes.setdefault(nid, copy.deepcopy(graph_nodes.get(nid) or
                                                    {"id": nid, "kind": "contract", "label": None, "proxy": None}))
            reasons = [r for r in n.get("reasons", []) if r["code"] != code]
            n.update(status="not-resolved", reasons=reasons + [{"code": code}])
        nodes = [nodes[k] for k in sorted(nodes)]
        known = dict(graph_nodes)
        known.update({n["id"]: n for n in nodes})
        for e in self.edges.values():          # CS rulings 16, 20: status and basis from the items that fit
            fit = [x for x in e["evidence"] if graph.fits(x, e, known, self.spec, False)]
            e["status"] = "established" if any(x["kind"] in graph.POSITIVE_KINDS for x in fit) else "asserted"
            e["power_basis"] = "simulated" if any(x["kind"] == "simulated-call" for x in fit) else "default"
        gated = {k: list(v) for k, v in (gated or {}).items()}
        for e in self.edges.values():          # ruling 28: an asserted edge is not doubt; the gate is
            if e["status"] == "asserted":
                gated.setdefault(e["to"], []).append({"power": e["power"], "code": "power-not-established"})
        gated = {k: [{"power": p, "code": c} for p, c in sorted({(g["power"], g["code"]) for g in v})]
                 for k, v in sorted(gated.items()) if v}
        return {"nodes": nodes, "edges": [self.edges[k] for k in sorted(self.edges)],
                "annotations": self.annotations, "gated_powers": gated,
                "evidence": [self.records[k] for k in sorted(self.records)], "requests": sorted(set(requests))}


def _bare(x):
    return x.rsplit(":", 1)[-1].lower()


def _word(r):
    """The first word of an answer that is a whole number of words (ruling 13); None for anything else."""
    if isinstance(r, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{64})+", r):
        return r[2:66]
    return None


def _uint(r):
    """A single word -> (value, floor): above 2^53 - 1 it saturates with floor true (CS ruling 31)."""
    w = _word(r)
    if w is None:
        return None, False
    v = int(w, 16)
    return (MAX_INT, True) if v > MAX_INT else (v, False)


def _bool(r):
    w = _word(r)
    return None if w is None or int(w, 16) > 1 else int(w, 16) == 1


def _address(r):
    w = _word(r)
    return "0x" + w[24:].lower() if w is not None and int(w[:24], 16) == 0 else None


def _entry(spec, signature):
    return next((f for f in spec["probes"]["functions"] if f["signature"] == signature), None)


# ---------------------------------------------------------------- pattern 7

def _governor_logs(logs, addr, block):
    """-> (complete, nominees, open, no_queue). Complete only with a deployment block, gap-free governor-event and
    `ImplementationUpgraded` coverage from it to the block, and no upgrade in that range (R-LOG-2, R-LOG-4).
    `open`: nominees of `LogNominatedGovernor` with no later accept of their own and no later cancel (ruling 32 b)."""
    if logs is None:
        return False, set(), set(), False
    try:
        deploy, _ = logsource.deployment_block(logs, addr)
    except LookupError:
        deploy = None
    except logsource.LogError:               # ruling 17: a log fault is doubt, never an exception
        return False, set(), set(), False
    if deploy is not None:
        start = min(deploy, block)
    elif logs.backend == "rpc":
        start = max(0, block - logsource.RPC_MAX_RANGE + 2)
    else:
        start = 0
    try:
        accepted, cov = logs.get(addr, [ACCEPTED], start, block)
        nominees = {a for a in (_address(e.get("data")) for e in accepted) if a and a != ZERO}
        upgraded, cov2 = logs.get(addr, [UPGRADED], start, block)
        nominated, cov3 = logs.get(addr, [NOMINATED], start, block)
        cancelled, cov4 = logs.get(addr, [CANCELLED], start, block)
        added, cov5 = logs.get(addr, [ADDED], start, block)
    except (ValueError, logsource.LogError):   # refused (R-LOG-5) or unreadable: the list stays incomplete
        return False, set(), set(), False
    at = lambda e: (e["block"], e["log_index"])
    still = set()
    for e in nominated:
        a = _address(e.get("data"))
        if a and a != ZERO and not any(at(x) > at(e) for x in cancelled) \
                and not any(at(x) > at(e) and _address(x.get("data")) == a for x in accepted):
            still.add(a)
    ok = deploy is not None and not upgraded and all(logsource.complete(c, deploy, block)
                                                     for c in (cov, cov2, cov3, cov4))
    # ACC-FIX F-3: an implementation added in range may be past its activation time at the block and need no wait.
    # Its time is not read, so the governor's delay stands only when the logs show none added.
    return ok, nominees, still, ok and not added and logsource.complete(cov5, deploy, block)


def pattern_7(ctx: dict) -> dict | None:
    """Governor-membership proxy. Trigger: `proxyIsGovernor` or `starknetIsGovernor` answers a bool on T for some
    candidate (the contrast address is always asked, so the interface is seen with no candidate). Candidates: ctx's
    and the nominees of `LogNewGovernorAccepted` logs; each is confirmed at the block (R-LOG-3).
    Emits governor -> T at the membership's probe power (`default`); for `proxyIsGovernor` a simulated
    `addImplementation` from the governor makes it `simulated`, with `delay_seconds` from the upgrade-delay slot
    when an implementation is set (else 0, ruling 27) and complete logs show no `ImplementationAdded` (else 0 as a
    floor, ACC-FIX F-3). A list is incomplete also when a log nominee has no clear
    answer or a confirmed governor has no grant log (ruling 26); a check true for the contrast sender leaves T
    `not-resolved` with `unknown-interface` and no edge from that check.
    An open nomination (ruling 32 b) whose own simulated accept passes while the contrast's reverts gets the
    governor's edge with `delay_seconds` 0 (asserted until the accept function is listed, so ruling 28 gates it);
    when no accept passes, T is gated with the governors' powers (`power-not-established`).
    A candidate whose simulated `enableWithdrawalLimit` passes on T gets a `rate-limit` edge (the agent).
    Unless governor-event coverage is complete, every governed power goes into T's `gated_powers` with
    `members-not-enumerable`; agents are never enumerated, so `rate-limit` is gated whenever one is found."""
    run, pt = _Run(ctx), ctx["powertest"]
    t, block = ctx["node_id"], ctx["block"]
    cands = {_bare(c) for c in ctx.get("candidates") or () if re.fullmatch(r"(\S+:)?0x[0-9a-fA-F]{40}", c)}
    # The trigger before any log read: a contract that answers no check for the contrast or a candidate is not
    # governed here, and a failed log read must not fail every other contract.
    # ponytail: a check answered only for a log nominee is missed; widen if such a contract is ever seen
    if all(_bool(run.call(t, sig, c)[0]) is None for sig in GOVERNANCE
           for c in sorted((cands - {_bare(t), ZERO}) | {pt.CONTRAST})):
        return None
    complete, nominees, still, no_queue = _governor_logs(ctx.get("logs"), _bare(t), block)
    cands = sorted((cands | nominees) - {_bare(t), ZERO})
    governors, answered, said = {}, [], {}
    for sig in GOVERNANCE:
        for c in sorted(set(cands) | {pt.CONTRAST}):
            r, rid = run.call(t, sig, c)
            b = said[(sig, c)] = _bool(r)
            if b is None:
                continue
            if sig not in answered:
                answered.append(sig)
            if b:
                governors.setdefault(sig, []).append((c, rid))
    if not answered:
        return None
    for sig in answered:
        if any(said.get((sig, c)) is None for c in nominees):
            complete = False            # ruling 26: a nominee with no clear answer
        if any(c not in nominees for c, _ in governors.get(sig, [])):
            complete = False            # ruling 26: a governor with no grant log in the range
        if said.get((sig, pt.CONTRAST)):
            governors.pop(sig, None)    # ruling 26: true for the contrast sender proves nothing
            run.doubt(t)
    impl = _address(run.call(t, "implementation()")[0])
    delay, floor, slot_rid = 0, False, None
    if impl and impl != ZERO:           # ruling 27: the time lock is skipped while no implementation is set
        w, slot_rid = run.storage(t, DELAY_SLOT)
        delay, floor = _uint(w)
        if delay is None:
            delay, floor = 0, True      # unreadable slot: at least no delay
        if delay and not no_queue:      # ACC-FIX F-3: a queued upgrade past its time needs no wait; its time is not
            delay, floor = 0, True      # read, so the delay stands only when complete logs show none added
    place = {"dead": pt.CONTRAST, "zero": ZERO, "self": _bare(t)}
    if impl and impl != ZERO:
        place["implementation"] = impl
    all_govs = [run.id(c) for hits in governors.values() for c, _ in hits]
    still = sorted(still - {_bare(t)} - {c for hits in governors.values() for c, _ in hits})
    contrast = pt.contrast_for(t, pt.senders(ctx["graph"], t, all_govs + [run.id(c) for c in cands + still], keyless=True))
    sims, gated = [], []
    live = [s for s in answered if not said.get((s, pt.CONTRAST))]
    for c in still:                     # ruling 32 b: an open nomination is a key that needs only its own call
        took = False
        for sig in live:
            entry = {"signature": ACCEPT[sig], "args": [], "alternates": []}
            res = pt._simulate(ctx["chain"], t, entry, run.id(c), contrast, block, place)
            if res:
                took = True
                sims.append((run.edge(run.id(c), t, _membership_power(run.spec, sig)), res))
        if not took:                    # unclear: gate T with the governors' powers while it is open
            gated += [{"power": _membership_power(run.spec, s), "code": "power-not-established"} for s in live]
    for sig, hits in sorted(governors.items()):
        for c, rid in hits:
            power = _membership_power(run.spec, sig)
            item = {"kind": "role-check", "at": t, "role": GOVERNANCE[sig], "signature": sig}
            e = run.edge(run.id(c), t, power, item, sig, rid)
            if sig == "proxyIsGovernor(address)":
                e.update(delay_seconds=delay, delay_is_floor=floor)
                if slot_rid:
                    run.support(slot_rid, e["id"])
                entry = _entry(run.spec, GOVERNOR_UPGRADE)
                res = entry and pt._simulate(ctx["chain"], t, entry, run.id(c), contrast, block, place)
                if res:
                    sims.append((e, res))
    agents = False
    entry = _entry(run.spec, AGENT_FUNCTION)
    for c in cands if entry else ():
        res = pt._simulate(ctx["chain"], t, entry, run.id(c), contrast, block, place)
        if res:
            agents = True
            sims.append((run.edge(run.id(c), t, entry["power"]), res))
    for e, (item, results) in sims:
        run.edge(e["from"], e["to"], e["power"], {k: v for k, v in item.items() if k != "commands"},
                 item["signature"])
        for argv, result in zip(item["commands"], results):
            pt._record(run.records, run.chain_id, argv, result, e["id"])
    gated += [] if complete else [{"power": _membership_power(run.spec, s), "code": MNE} for s in answered]
    if agents and entry:
        gated.append({"power": entry["power"], "code": MNE})
    gated = sorted({(g["power"], g["code"]) for g in gated})
    return run.emission(gated={t: [{"power": p, "code": c} for p, c in gated]} if gated else {},
                        requests=["Q-10"])


def _membership_power(spec, signature):
    return next(m["default_power"] for m in spec["probes"]["memberships"] if m["signature"] == signature)


# ---------------------------------------------------------------- pattern 8

def pattern_8(ctx: dict) -> dict | None:
    """Delayed executor. Trigger: `owner()` and `executionDelay()` both answer. Emits a `timelock` (flavour
    `delayed-executor`), the owner as only proposer and executor, `delay_seconds` 0: the owner can set
    `executionDelay()` at once (ruling 27, overriding design 6.7). The `owner()` hit makes an edge only when probes.json
    does not mark it a field probe on this flavour (CS 2.3, ruling 7)."""
    run = _Run(ctx)
    t = ctx["node_id"]
    r, rid_d = run.call(t, "executionDelay()")
    delay, floor = _uint(r)
    if delay is not None:   # ruling 27: the owner resets it at once (setExecutionDelay onlyOwner): it binds nobody
        delay, floor = 0, False
    r, rid_o = run.call(t, "owner()")
    owner = _address(r)
    if delay is None or owner is None:
        return None
    base = copy.deepcopy(next((n for n in ctx["graph"].get("nodes", []) if n["id"] == t), {}))
    self_ref = run.id(owner) == t                  # ruling 12: an owner that is the node itself
    holders = [] if is_keyless(owner) or self_ref else [run.id(owner)]     # R2-FLOOR F3
    if is_keyless(owner):
        ctx["powertest"].keyless_note(run.annotations, t, "owner()", owner)
    tl = {"id": t, "kind": "timelock", "status": base.get("status", "resolved"), "reasons": base.get("reasons", []),
          "label": base.get("label"), "delay_seconds": delay, "delay_is_floor": floor,
          "proposers": holders, "executors": list(holders), "admins": [], "cancellers": [],
          "open_execution": False, "flavour": "delayed-executor",
          "roles_complete": bool(holders) and bool(VALIDATOR_TIMELOCKS) and run.code_hash(t) in VALIDATOR_TIMELOCKS}
    if self_ref:     # ruling 12: a cyclic read, not-resolved, never "no route found"
        tl.update(status="not-resolved",
                  reasons=[x for x in tl["reasons"] if x["code"] != "unknown-interface"] + [{"code": "unknown-interface"}])
    tl.update({k: base[k] for k in ("roles", "roles_swept") if k in base})
    run.field(t, "delay_seconds", [rid_d])
    run.field(t, "proposers", [rid_o])
    run.field(t, "executors", [rid_o])
    entries = [g for g in run.spec["probes"]["getters"] if g["signature"] == "owner()" and "timelock" in g["node_kinds"]]
    chosen = [g for g in entries if g.get("flavour") == "delayed-executor"] or \
        [g for g in entries if not g.get("flavour")]
    if holders and chosen and not any(g["probe"] == "field" for g in chosen):
        run.edge(holders[0], t, chosen[0]["default_power"],
                 {"kind": "getter", "at": t, "signature": "owner()", "value": owner}, "owner()", rid_o)
    gated = _pending_owner(ctx, run, t, holders, tl) if not self_ref else None
    return run.emission([tl], gated=gated)


def _pending_owner(ctx, run, t, holders, tl):
    """ACC-FIX F-4, ruling 32 b: an open ownership transfer. A pending owner whose own simulated `acceptOwnership()`
    passes while the contrast's reverts takes the owner's role entries (proposer and executor, no wait); an unclear
    simulation or a malformed answer gates T's `acts-as` while it is open. -> gated powers or None."""
    pt = ctx["powertest"]
    r, rid = run.call(t, "pendingOwner()")
    if r in (None, "0x", ""):
        return None                             # no two-step transfer to read
    p = _address(r)
    gate = {t: [{"power": "acts-as", "code": "power-not-established"}]}
    if p is None:
        return gate                             # ruling 13: malformed
    if is_keyless(p) or run.id(p) == t or run.id(p) in holders:
        if is_keyless(p) and p != ZERO:
            pt.keyless_note(run.annotations, t, "pendingOwner()", p)
        return None                             # nothing pending, a burn address, itself (ruling 12) or the owner
    run.annotations.setdefault(t, {})["pending_owner"] = run.id(p)
    entry = {"signature": "acceptOwnership()", "args": [], "alternates": []}
    contrast = pt.contrast_for(t, pt.senders(ctx["graph"], t, holders + [run.id(p)], keyless=True))
    res = pt._simulate(ctx["chain"], t, entry, run.id(p), contrast, ctx["block"],
                       {"dead": pt.CONTRAST, "zero": ZERO, "self": _bare(t)})
    if not res:
        return gate
    item, results = res
    for argv, result in zip(item["commands"], results):
        pt._record(run.records, run.chain_id, argv, result, None)
    for f in ("proposers", "executors"):
        tl[f] = tl[f] + [run.id(p)]
        run.field(t, f, sorted(set(run.annotations[t]["field_evidence"].get(f, [])) | {rid}))
    return None


# ---------------------------------------------------------------- pattern 31

def _key(name):
    return "0x" + keccak256(b"contract.address" + name.encode()).hex()


def pattern_31(ctx: dict) -> dict | None:
    """Oracle committee over a storage registry R (run on R). Trigger: R's `getAddress` answers the committee
    contract Q ("rocketDAONodeTrusted"). Emits: Q as a `quorum` k-of-n (members by `getMemberAt`, k = quorum votes
    required / one vote, `rule_basis` `read`); each `getAddress` hit as its probe's default edge to R (CS 2.3);
    Q -> R `upgrade` with `delay_seconds` = vote delay + upgrade delay, a floor only when bootstrap mode is read as
    off (else R's `upgrade` is gated, ruling 27), and the veto contract -> R `veto` with the veto quorum as
    `bound`. Both stay `asserted` until Q-6 gives a form for them, so R is gated for both (ruling 28). A revert or
    malformed answer on a later hop makes the node read `not-resolved` (rulings 19, 31); an RpcError passes."""
    run = _Run(ctx)
    r_id = ctx["node_id"]
    found = {}
    for name in ("rocketDAONodeTrusted", "rocketDAONodeTrustedSettingsProposals",
                 "rocketDAOProtocolSettingsSecurity", "rocketDAOSecurityUpgrade"):
        res, rid = run.call(r_id, "getAddress(bytes32)", _key(name))
        a = _address(res)
        if a and is_keyless(a) and a != ZERO:        # R2-FLOOR F3
            ctx["powertest"].keyless_note(run.annotations, r_id, "getAddress(bytes32)", a)
        elif a and a != ZERO:
            found[name] = a                  # an address equal to R gets no edge (ruling 12, in run.edge)
            run.edge(run.id(a), r_id, "acts-as",
                     {"kind": "getter", "at": r_id, "signature": "getAddress(bytes32)", "value": a},
                     "getAddress(bytes32)", rid)
    if "rocketDAONodeTrusted" not in found:
        return None
    q = run.id(found["rocketDAONodeTrusted"])
    if q == r_id:            # ruling 12: the registry names itself as the committee: a cyclic read
        base = copy.deepcopy(next((n for n in ctx["graph"].get("nodes", []) if n["id"] == r_id),
                                  {"id": r_id, "kind": "contract", "label": None, "proxy": None}))
        base.update(status="not-resolved", reasons=[{"code": "unknown-interface"}])
        return run.emission([base], requests=["Q-6", "Q-10"])
    n, rid_n = run.call(q, "getMemberCount()")
    n, _ = _uint(n)
    if n is None:
        run.doubt(q)
    members, rids, complete = [], [rid_n], n is not None and n <= MAX_MEMBERS
    for i in range(min(n or 0, MAX_MEMBERS)):
        res, rid = run.call(q, "getMemberAt(uint256)", i)
        rids.append(rid)
        a = _address(res)
        if a is None:
            run.doubt(q)                     # rulings 19, 31: reverted or malformed on this hop
            complete = False
            break
        if a == ZERO or run.id(a) in (q, r_id):
            complete = False                 # did not answer, zero, or itself (rulings 12, 13): not complete
            break
        if run.id(a) in members:             # the same member twice: not a list this pack can read
            run.doubt(q)
            complete = False
            break
        members.append(run.id(a))
    votes, rid_v = run.call(q, "getMemberQuorumVotesRequired()")
    w = _word(votes)               # in 1e18 units: k is checked against 2^53 - 1, not the raw word
    votes = int(w, 16) if w is not None else None
    if votes is None:
        run.doubt(q)
    node = {"id": q, "kind": "quorum", "status": "resolved", "reasons": [], "label": None, "rule": "k-of-n",
            "members": members, "members_complete": False}     # X-02, node-reads A3: other contracts write the list
    k = -(-votes // VOTE) if votes else None
    big = k is not None and k > MAX_INT
    run.field(q, "members", rids)
    run.field(q, "members_complete", rids)
    if big:                  # ruling 11: a threshold that does not fit leaves the field out
        node.update(status="not-resolved", reasons=[{"code": "unknown-interface"}])
    elif k is None or (complete and k > len(members)):
        node.update(status="not-resolved", reasons=[{"code": "rule-not-established"}])
    else:
        node.update(threshold=k, rule_basis="read")
        run.field(q, "threshold", [rid_v])
    delay, floor_rids = 0, [rid_v]
    for name, sig in (("rocketDAONodeTrustedSettingsProposals", "getVoteDelayTime()"),
                      ("rocketDAOProtocolSettingsSecurity", "getUpgradeDelay()")):
        if name in found:
            res, rid = run.call(found[name], sig)
            v, _ = _uint(res)
            if v is None:
                run.doubt(run.id(found[name]))
            else:
                delay += v
                floor_rids.append(rid)
    # ruling 27: while bootstrap mode is on, a guardian upgrades with no delay (RocketDAONodeTrustedUpgrade
    # `bootstrapUpgrade ... onlyGuardian onlyBootstrapMode`; the flag is RocketStorage `getBool` of this key)
    res, rid_b = run.call(r_id, "getBool(bytes32)", BOOTSTRAP_DISABLED)
    bootstrap_off = _bool(res) is True
    floor_rids.append(rid_b)
    c = run.edge(q, r_id, "upgrade", via="getMemberQuorumVotesRequired()",
                 delay_seconds=min(delay, MAX_INT), delay_is_floor=bootstrap_off)   # vote time may add to it
    for rid in floor_rids:
        run.support(rid, c["id"])
    if "rocketDAOSecurityUpgrade" in found and "rocketDAOProtocolSettingsSecurity" in found:
        res, rid = run.call(found["rocketDAOProtocolSettingsSecurity"], "getUpgradeVetoQuorum()")
        w = _word(res)
        if w is None:
            run.doubt(run.id(found["rocketDAOProtocolSettingsSecurity"]))
        bound = {"kind": "other", "value": str(int(w, 16)), "unit": "vote-fraction-1e18"} if w else None
        run.edge(run.id(found["rocketDAOSecurityUpgrade"]), r_id, "veto", via="getUpgradeVetoQuorum()", rid=rid,
                 bound=bound)
    gated = {} if bootstrap_off else {r_id: [{"power": "upgrade", "code": "power-not-established"}]}
    return run.emission([node], gated, requests=["Q-6", "Q-10"])


PATTERNS = {7: pattern_7, 8: pattern_8, 31: pattern_31}
