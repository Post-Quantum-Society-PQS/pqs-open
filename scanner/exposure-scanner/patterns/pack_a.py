# SPDX-License-Identifier: Apache-2.0
"""Pattern pack A: 20 emergency-protected timelock with committees, 25 pausing-manager forms, 39 motion-based
execution with objection (package S06a; index design 6.7). Interface: PATTERNS[n](ctx) -> emission.

None of these forms has a catalogue entry yet (index 5.11 Q-6, Q-9, Q-10), so every power they forward is recorded
as 5.11's "Until entered" column says: a `gated_powers` entry {power, `power-not-established`} on the controlled
node, and an `asserted` edge for a read the probe list lacks. Nothing here is counted before its entry exists.

Interfaces read, each confirmed from published source (read-only, 7 December 2026):
- https://raw.githubusercontent.com/lidofinance/dual-governance/main/contracts/EmergencyProtectedTimelock.sol
  `getAfterSubmitDelay()` and `getAfterScheduleDelay()` return `Duration`, a uint32 user type
  (https://raw.githubusercontent.com/lidofinance/dual-governance/main/contracts/types/Duration.sol);
  `getEmergencyActivationCommittee()`, `getEmergencyExecutionCommittee()` return address;
  `emergencyExecute(uint256)` runs a scheduled proposal with an after-schedule delay of zero.
- https://raw.githubusercontent.com/lidofinance/circuit-breaker/main/src/CircuitBreaker.sol
  `getPauser(address) returns (address)`, `isPauserLive(address) returns (bool)`, `pauseDuration() returns (uint256)`;
  the pauser calls `pause(address)` on the manager, which calls `pauseFor(uint256)` on the target.
- https://raw.githubusercontent.com/lidofinance/easy-track/master/contracts/EasyTrack.sol,
  .../MotionSettings.sol, .../EVMScriptFactoriesRegistry.sol, .../EVMScriptExecutor.sol, .../TrustedCaller.sol
  (same repository and branch): `evmScriptExecutor()`, `governanceToken()`, `motionDuration()` (uint256),
  `getEVMScriptFactories() returns (address[])` on the motion contract; `easyTrack()` on the executor;
  `trustedCaller()` on a factory.
"""
import copy
import re

import graph
from classify import keccak256
from keyless import is_keyless

ZERO = "0x" + "0" * 40
MAX_INT = 2 ** 53 - 1
GATED_PNE = "power-not-established"
# Ruling 14: code hash of the contract that runs an objection vote -> {"url": verified source, "token": the
# getter whose answer is the voting token}. Empty until entered through request Q-18 and an update of the
# control lists (the same form as pack_b's table; not imported from it).
GOVERNORS = {}


# ---------------------------------------------------------------- reads

class _Run:
    """One pattern run: pinned reads through ctx's chain, their command records (index 5.6 shape) and annotations."""

    def __init__(self, ctx):
        self.ctx, self.pt, self.spec = ctx, ctx["powertest"], ctx["spec"]
        self.chain_id = ctx["node_id"].rsplit(":", 1)[0]
        self.records, self.annotations = {}, {}

    def id(self, addr):
        return addr if ":" in addr else self.chain_id + ":" + addr.lower()

    def call(self, at, signature, *args):
        """-> (answer or None for a revert, record id). The driver's chain raises on an unanswered read."""
        at = at.rsplit(":", 1)[-1].lower()
        args = [a.rsplit(":", 1)[-1].lower() if isinstance(a, str) else str(a) for a in args]
        r = self.pt._answer(self.ctx["chain"].send([("eth_call", [{"to": at, "data": self.pt._encode(signature, args)},
                                                                   hex(self.ctx["block"])])])[0])
        argv = ["cast", "call", at, signature, *args, "-b", str(self.ctx["block"]),
                "-r", "$RPC_" + self.chain_id.split(":")[1]]
        return r, self.pt._record(self.records, self.chain_id, argv, r, None)

    def code_hash(self, at):
        """keccak of the runtime code at the block (`cast code`); an answer that is not hex bytes raises RpcError."""
        at = at.rsplit(":", 1)[-1].lower()
        r = self.ctx["chain"].send([("eth_getCode", [at, hex(self.ctx["block"])])])[0]
        self.pt._record(self.records, self.chain_id, ["cast", "code", at, "-b", str(self.ctx["block"]),
                                                      "-r", "$RPC_" + self.chain_id.split(":")[1]], r, None)
        if not (isinstance(r, str) and re.fullmatch(r"0x([0-9a-fA-F]{2})*", r)):
            raise self.pt.RpcError("not a chain answer: %r" % (r,))     # ruling 23, 31: an endpoint fault
        return "0x" + keccak256(bytes.fromhex(r[2:])).hex()

    def support(self, rec_id, edge_id):
        rec = self.records[rec_id]
        rec["supports"] = sorted(set(rec["supports"]) | {edge_id})

    def field(self, node_id, name, rec_ids):
        self.annotations.setdefault(node_id, {}).setdefault("field_evidence", {})[name] = sorted(rec_ids)

    def emission(self, nodes=(), edges=(), gated=None, requests=()):
        return {"nodes": list(nodes), "edges": sorted(edges, key=lambda e: e["id"]), "annotations": self.annotations,
                "gated_powers": gated or {}, "evidence": [self.records[k] for k in sorted(self.records)],
                "requests": sorted(set(requests))}


def _answered(r):
    """Not a revert and not empty (no code): the read answered, well formed or not."""
    return r is not None and r != "0x"


def _word(r):
    """The first word of an answer that is a whole number of words (ruling 13, as Solidity decodes it)."""
    return r[2:66] if isinstance(r, str) and re.fullmatch(r"0x([0-9a-fA-F]{64})+", r) else None


def _big(r):
    w = _word(r)
    return None if w is None else int(w, 16)


def _uint(r):
    """A uint within +-(2^53 - 1) (CS ruling 21), else None."""
    v = _big(r)
    return v if v is not None and v <= MAX_INT else None


def _doubt(node):
    """Rulings 11 and 13: a field that could not be read makes the node not-resolved with unknown-interface."""
    if {"code": "unknown-interface"} not in node["reasons"]:
        node["reasons"] = node["reasons"] + [{"code": "unknown-interface"}]
    node["status"] = "not-resolved"


def _address(r):
    """A single address word (high 12 bytes zero), lower case; None for anything else (index Review Focus 2)."""
    w = _word(r)
    return "0x" + w[24:].lower() if w is not None and int(w[:24], 16) == 0 else None


def _address_list(r):
    """ABI `address[]`, bounds-checked against the bytes returned; None when malformed."""
    if not isinstance(r, str) or not re.fullmatch(r"0x([0-9a-fA-F]{64})*", r) or len(r) < 130:
        return None
    words = [r[2 + 64 * i: 66 + 64 * i] for i in range((len(r) - 2) // 64)]
    off = int(words[0], 16)
    if off % 32 or off // 32 >= len(words):
        return None
    start = off // 32
    n = int(words[start], 16)
    if n > len(words) - start - 1:
        return None
    out = [_address("0x" + w) for w in words[start + 1: start + 1 + n]]
    return None if None in out else out


# ---------------------------------------------------------------- edges

def _edge(run, frm, to, power, items, via, nodes, bound=None):
    """A CS 2.1 edge whose status and basis are computed from its items (CS rulings 16, 20)."""
    e = {"id": graph.edge_id(frm, to, power), "from": frm, "to": to, "power": power, "via": sorted(set(via)),
         "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": bound, "power_basis": "default",
         "evidence": items, "status": "asserted"}
    fit = [x for x in items if graph.fits(x, e, nodes, run.spec, False)]
    e["status"] = "established" if any(x["kind"] in graph.POSITIVE_KINDS for x in fit) else "asserted"
    e["power_basis"] = "simulated" if any(x["kind"] == "simulated-call" for x in fit) else "default"
    return e


def _nodes(ctx, *extra):
    nodes = {n["id"]: n for n in ctx["graph"].get("nodes", [])}
    nodes.update({n["id"]: n for n in extra})
    return nodes


# ---------------------------------------------------------------- pattern 20

def pattern_20(ctx: dict) -> dict | None:
    """Emergency-protected timelock with committees. Trigger: both delay getters answer. Emits the `timelock`
    with delay = after-submit + after-schedule (R-DISC-11, not a floor); each committee getter hit as its probe's
    default edge (CS 2.3 probe completeness); and, until Q-6 catalogues the committees, {acts-as,
    power-not-established} in the timelock's `gated_powers`: an execution committee can run a scheduled proposal
    without the after-schedule delay, which no CS rule can count, so the widest power stands for it (CS 2.3)."""
    run = _Run(ctx)
    t = ctx["node_id"]
    (sub, r1), (sch, r2) = run.call(t, "getAfterSubmitDelay()"), run.call(t, "getAfterScheduleDelay()")
    if not (_answered(sub) and _answered(sch)):
        return None
    sub, sch = _big(sub), _big(sch)
    base = copy.deepcopy(next((n for n in ctx["graph"].get("nodes", []) if n["id"] == t), {}))
    tl = {"id": t, "kind": "timelock", "status": base.get("status", "resolved"), "reasons": base.get("reasons", []),
          "label": base.get("label"), "proposers": [], "executors": [], "admins": [], "cancellers": [],
          "open_execution": False, "roles_complete": False, "flavour": "emergency-protected"}
    tl.update({k: base[k] for k in ("roles", "roles_swept") if k in base})
    if sub is None or sch is None:
        _doubt(tl)                             # ruling 13: a malformed delay answer
    else:                                      # ruling 11, CS ruling 31: saturate with floor
        tl.update(delay_seconds=min(sub + sch, MAX_INT), delay_is_floor=sub + sch > MAX_INT)
        run.field(t, "delay_seconds", [r1, r2])
    nodes = _nodes(ctx, tl)
    found, doubt = {}, False
    for sig in ("getEmergencyActivationCommittee()", "getEmergencyExecutionCommittee()"):
        r, rid = run.call(t, sig)
        c = _address(r)
        if c is None:
            doubt = True                       # a committee read that did not answer leaves the doubt
        elif is_keyless(c):                     # R2-FLOOR F3: a committee that can never sign is none
            if c != ZERO:
                ctx["powertest"].keyless_note(run.annotations, t, sig, c)
        else:
            doubt = True
            if run.id(c) == t:
                continue                       # ruling 12: never an edge from a node to itself
            found.setdefault(run.id(c), []).append(({"kind": "getter", "at": t, "signature": sig, "value": c}, rid))
    edges = []
    for c, hits in sorted(found.items()):
        e = _edge(run, c, t, "veto", [x for x, _ in hits], [x["signature"] for x, _ in hits], nodes)
        edges.append(e)
        for _, rid in hits:
            run.support(rid, e["id"])
    gated = {t: [{"power": "acts-as", "code": GATED_PNE}]} if doubt else {}
    return run.emission([tl], edges, gated, ["Q-6"] if doubt else [])


# ---------------------------------------------------------------- pattern 25 (pausing-manager forms only)

def pattern_25(ctx: dict) -> dict | None:
    """Pausing manager. Trigger: a candidate C answers `getPauser(T)` with a non-zero address H. Emits H -> T
    `pause` (the getter's default edge, `asserted` until Q-10 lists `getPauser`; `simulated` when one of T's
    dictionary pause functions passes from H), with `bound` from `pauseDuration()`; no edge when
    `isPauserLive(H)` says false. The manager route itself (H calls C, C pauses T) is a Q-6 / Q-9 item, so
    {pause, power-not-established} goes into T's `gated_powers`."""
    run, pt = _Run(ctx), ctx["powertest"]
    t = ctx["node_id"]
    nodes, edges, hit = _nodes(ctx), [], False
    for cand in sorted({c.rsplit(":", 1)[-1].lower() for c in ctx.get("candidates") or ()}):
        if not re.fullmatch(r"0x[0-9a-f]{40}", cand) or run.id(cand) == t:
            continue
        r, rid = run.call(cand, "getPauser(address)", t)
        if not _answered(r):
            continue
        h = _address(r)
        if h is not None and is_keyless(h):     # R2-FLOOR F3 (zero: no pauser set)
            if h != ZERO:
                pt.keyless_note(run.annotations, t, "getPauser(address)", h)
            continue
        hit = True
        if h is None or run.id(h) == t:
            continue                            # ruling 13: malformed gives doubt; ruling 12: no self edge
        live, _ = run.call(cand, "isPauserLive(address)", h)
        if _word(live) is not None and int(live, 16) == 0:
            continue                            # heartbeat expired: the pauser can no longer act
        dur, _ = run.call(cand, "pauseDuration()")
        dur = _big(dur)                         # a bound is a decimal string: any size fits
        bound = {"kind": "duration", "value": str(dur), "unit": "seconds"} if dur is not None else None
        hid = run.id(h)
        items = [{"kind": "getter", "at": run.id(cand), "signature": "getPauser(address)", "value": h}]
        sims = []
        contrast = pt.contrast_for(t, pt.senders(ctx["graph"], t, [hid], keyless=True))
        place = {"dead": pt.CONTRAST, "zero": ZERO, "self": t.rsplit(":", 1)[-1]}
        for entry in run.spec["probes"]["functions"]:
            if entry["power"] == "pause" and entry.get("args") is not None:
                res = pt._simulate(ctx["chain"], t, entry, hid, contrast, ctx["block"], place)
                if res:
                    sims.append(res)
                    items.append({k: v for k, v in res[0].items() if k != "commands"})
        e = _edge(run, hid, t, "pause", items, [x["signature"] for x in items], nodes, bound)
        edges.append(e)
        run.support(rid, e["id"])
        for item, results in sims:
            for argv, result in zip(item["commands"], results):
                pt._record(run.records, run.chain_id, argv, result, e["id"])
    if not hit:
        return None
    return run.emission([], edges, {t: [{"power": "pause", "code": GATED_PNE}]}, ["Q-6", "Q-10"])


# ---------------------------------------------------------------- pattern 39

def pattern_39(ctx: dict) -> dict | None:
    """Motion-based execution with objection, run on the executor X. Trigger: `easyTrack()` on X names a motion
    contract M whose `evmScriptExecutor()` is X, and M's `motionDuration()` answers. Emits, until Q-6: {acts-as,
    power-not-established} in X's `gated_powers` (a factory's trusted caller can have X run what the factory
    permits, after the motion duration, unless the token vote objects); each factory's `trustedCaller()` hit as its
    probe's default edge to the factory (CS 2.3); and the objecting token vote as a `token-vote` node with a `veto`
    edge to X, `asserted` until Q-10 lists the token getter, only when M's code hash is in `GOVERNORS` (ruling 14;
    else M is a `contract`, `not-resolved` with `rule-not-established`, and Q-18 is asked). A factory list or a
    `trustedCaller()` read that reverts or answers badly leaves that node `not-resolved` with `unknown-interface`
    (rulings 19, 31); an RpcError is never caught here."""
    run = _Run(ctx)
    x = ctx["node_id"]
    r, _ = run.call(x, "easyTrack()")
    m = _address(r)
    if m is None or m == ZERO:
        return None
    r, _ = run.call(m, "evmScriptExecutor()")
    if _address(r) != x.rsplit(":", 1)[-1]:
        return None
    dur, rdur = run.call(m, "motionDuration()")
    if not _answered(dur):
        return None
    dur = _uint(dur)
    mid, nodes, flagged, edges = run.id(m), _nodes(ctx), {}, []

    def flag(nid, code):
        """Ruling 19: the node whose read failed or answered badly is emitted not-resolved; ruling 14 likewise."""
        n = flagged.setdefault(nid, {"id": nid, "kind": "contract", "status": "not-resolved", "reasons": [],
                                     "label": None, "proxy": None})
        if {"code": code} not in n["reasons"]:
            n["reasons"].append({"code": code})

    r, _ = run.call(m, "getEVMScriptFactories()")
    factories = _address_list(r)
    if factories is None:
        flag(mid, "unknown-interface")       # ruling 31: a revert or a bad shape
    for f in sorted(set(factories or []) - {ZERO}):
        tr, rid = run.call(f, "trustedCaller()")
        c = _address(tr)
        if not _answered(tr):
            flag(run.id(f), "unknown-interface")   # ruling 31: a revert; RpcError passes
            continue
        if c is None or c == f:                 # malformed, or the factory names itself (ruling 12)
            flag(run.id(f), "unknown-interface")
            continue
        if is_keyless(c):                       # R2-FLOOR F3 (zero: no trusted caller set)
            if c != ZERO:
                ctx["powertest"].keyless_note(run.annotations, run.id(f), "trustedCaller()", c)
            continue
        e = _edge(run, run.id(c), run.id(f), "acts-as",
                  [{"kind": "getter", "at": run.id(f), "signature": "trustedCaller()", "value": c}],
                  ["trustedCaller()"], nodes)
        edges.append(e)
        run.support(rid, e["id"])
    new_nodes, requests = [], ["Q-6", "Q-10"]
    entry = GOVERNORS.get(run.code_hash(m))
    tok = rtok = None
    if entry is None:                           # ruling 14: an objection vote detected, not proven
        flag(mid, "rule-not-established")
        requests.append("Q-18")
    else:
        r, rtok = run.call(m, entry["token"])
        tok = _address(r)
    if tok is not None and tok != ZERO and run.id(tok) != x:   # ruling 12: the vote never vetoes itself
        tv = {"id": run.id(tok), "kind": "token-vote", "status": "resolved", "reasons": [], "label": None,
              "token": run.id(tok), "quorum_votes": None}
        new_nodes.append(tv)
        run.field(tv["id"], "token", [rtok])
        if dur is None:
            _doubt(tv)                          # ruling 11, 13: the duration does not fit its field
        else:
            tv["voting_period_seconds"] = dur
            run.field(tv["id"], "voting_period_seconds", [rdur])
        e = _edge(run, tv["id"], x, "veto",
                  [{"kind": "getter", "at": mid, "signature": entry["token"], "value": tok}],
                  [entry["token"]], _nodes(ctx, tv))
        edges.append(e)
        run.support(rtok, e["id"])
    nodes_out = new_nodes + [flagged[k] for k in sorted(flagged)]
    return run.emission(nodes_out, edges, {x: [{"power": "acts-as", "code": GATED_PNE}]}, requests)


PATTERNS = {20: pattern_20, 25: pattern_25, 39: pattern_39}
