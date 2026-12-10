# SPDX-License-Identifier: Apache-2.0
"""Pattern pack B: 18 Compound-style timelock, 27 token-vote governance, 28 Aragon permissions, 29 council executors
(package S06b; index design 6.7). Interface: PATTERNS[n](ctx) -> emission.

Interfaces read, confirmed from published source (read 7 December 2026):
- Compound Timelock: `delay()`, `GRACE_PERIOD()`, `admin()`, `pendingAdmin()` (public state; queue/execute need admin)
  https://raw.githubusercontent.com/compound-finance/compound-protocol/master/contracts/Timelock.sol
- OZ Governor `votingPeriod()` (IGovernor), `token()` (GovernorVotes)
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/governance/IGovernor.sol
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/governance/extensions/GovernorVotes.sol
- GovernorBravo `votingPeriod()`, `comp()` (public state)
  https://raw.githubusercontent.com/compound-finance/compound-protocol/master/contracts/Governance/GovernorBravoInterfaces.sol
- Aragon Voting `voteTime()` (uint64 seconds), `token()`
  https://raw.githubusercontent.com/aragon/aragon-apps/master/apps/voting/contracts/Voting.sol
- DSChief `hat()`, `GOV()` https://raw.githubusercontent.com/dapphub/ds-chief/master/src/chief.sol
- Aragon Kernel `acl()`, `APP_MANAGER_ROLE`, `setApp(bytes32,bytes32,address)` auth(APP_MANAGER_ROLE)
  https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/kernel/Kernel.sol
  Aragon ACL `hasPermission(address,address,bytes32)`, `getPermissionManager(address,bytes32)`,
  event `SetPermission(address indexed entity, address indexed app, bytes32 indexed role, bool allowed)`
  https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/acl/ACL.sol
  App `kernel()`: probes.json's source (aragonOS contracts/apps/AppStorage.sol); not re-read by this pack.
  ACL `getPermissionParamsLength(address,address,bytes32)`, `ANY_ENTITY = address(-1)`; the three-argument
  `hasPermission` evaluates with empty params, so a grant with parameters reads false (same URL).
  Kernel event `SetApp(bytes32 indexed namespace, bytes32 indexed appId, address app)`
  https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/kernel/IKernel.sol
  App `appId()`, `kernel()` https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/apps/AppStorage.sol
- Upgrade executor `EXECUTOR_ROLE`, `execute(address,bytes)`, `executeCall(address,bytes)` onlyRole(EXECUTOR_ROLE)
  https://raw.githubusercontent.com/OffchainLabs/upgrade-executor/main/src/UpgradeExecutor.sol
- EIP-1967 `Upgraded(address indexed implementation)`, `BeaconUpgraded(address indexed beacon)`
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/interfaces/IERC1967.sol
"""
import contextlib
import hashlib
import json
import re

import graph as G
import logsource
from classify import keccak256, sel, word
from keyless import is_keyless
from rpc import RpcError

ZERO = "0x" + "0" * 40
EXECUTOR_ROLE = "0x" + keccak256(b"EXECUTOR_ROLE").hex()
APP_MANAGER_ROLE = "0x" + keccak256(b"APP_MANAGER_ROLE").hex()
SET_PERMISSION = "0x" + keccak256(b"SetPermission(address,address,bytes32,bool)").hex()
SET_APP = "0x" + keccak256(b"SetApp(bytes32,bytes32,address)").hex()
UPGRADED = "0x" + keccak256(b"Upgraded(address)").hex()
BEACON_UPGRADED = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
UPGRADE_LOGS = ([UPGRADED], [BEACON_UPGRADED])        # rulings 22, 25: both count, one topic per query


def _slot(label, minus=1):
    return "0x%064x" % (int.from_bytes(keccak256(label.encode()), "big") - minus)


# EIP-1967 implementation, admin, beacon; the two zeppelinos slots (slots.json lists the admin and beacon ones)
BEACON_SLOT = _slot("eip1967.proxy.beacon")
PROXY_SLOTS = (_slot("eip1967.proxy.implementation"), _slot("org.zeppelinos.proxy.implementation", 0),
               _slot("eip1967.proxy.admin"), _slot("org.zeppelinos.proxy.admin", 0), BEACON_SLOT)
ANY_ENTITY = "0x" + "f" * 40
PARAMS_LENGTH = "getPermissionParamsLength(address,address,bytes32)"


class _SourceFault(RpcError):
    """An RpcError from the log source's own request (ruling 25); still an RpcError for the rpc backend's narrowing."""


# ruling 17: doubt, never raised. A call read's RpcError is not here: it passes through (rulings 9, 23, 25)
LOG_FAULTS = (logsource.LogError, _SourceFault, ValueError, LookupError)


@contextlib.contextmanager
def _log_reads(src):
    """Mark faults of the log source's own requests while the log logic runs; the source is restored after."""
    chain, get = src.chain, src.http_get

    class _Chain:
        def send(self, items):
            try:
                return chain.send(items)
            except RpcError as exc:
                raise _SourceFault(str(exc)) from exc

    def http(url):
        try:
            return get(url)
        except Exception as exc:                          # any failure of a log request is a log fault
            raise logsource.LogError(str(exc)[:200]) from exc
    src.chain, src.http_get = (_Chain() if chain is not None else None), http
    try:
        yield
    finally:
        src.chain, src.http_get = chain, get

# Ruling 14: code hash -> {"url": verified source, "token": the getter whose answer is the voting token}.
# Empty until entered through request Q-18 and an update of the control lists.
GOVERNORS = {}
HAS_PERMISSION = "hasPermission(address,address,bytes32)"
HAS_ROLE = "hasRole(bytes32,address)"
EXECUTE_FUNCS = ("execute(address,bytes)", "executeCall(address,bytes)", "execute(address,uint256,bytes)")
_MAX = 2 ** 53 - 1


def _bare(x):
    return x.rsplit(":", 1)[-1].lower()


class _Em:
    """One pattern run: reads with their command records, and the emission being built."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.id = ctx["node_id"].lower()
        self.prefix = self.id.rsplit(":", 1)[0] + ":"
        self.rpc = "$RPC_" + self.prefix.split(":")[1]
        self.records, self.edges, self.nodes, self.ann, self.requests = {}, {}, {}, {}, set()

    def nid(self, addr):
        return self.prefix + _bare(addr)

    def record(self, argv, result):
        rid = "r-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
        self.records.setdefault(rid, {"id": rid, "chain": self.prefix[:-1], "argv": argv, "output": result or "",
                                      "outcome": "revert" if result is None else "absent" if result == "0x" else "value",
                                      "compare": "revert" if result is None else "exact", "supports": []})
        return rid

    def code_hash(self, at):
        at = _bare(at)
        r = self.ctx["chain"].send([("eth_getCode", [at, hex(self.ctx["block"])])])[0]
        if not (isinstance(r, str) and re.fullmatch(r"0x[0-9a-fA-F]*", r)):
            raise RpcError("not a chain answer: %r" % (r,))      # ruling 23
        self.record(["cast", "code", at, "-b", str(self.ctx["block"]), "-r", self.rpc], r)
        ok = len(r) > 2 and len(r) % 2 == 0                       # odd or empty code: no hash, no table entry
        return "0x" + keccak256(bytes.fromhex(r[2:])).hex() if ok else None

    def storage(self, at, slot):
        """eth_getStorageAt at the block, a call read: a non-hex answer raises (ruling 23)."""
        at = _bare(at)
        r = self.ctx["chain"].send([("eth_getStorageAt", [at, slot, hex(self.ctx["block"])])])[0]
        if not (isinstance(r, str) and re.fullmatch(r"0x[0-9a-fA-F]*", r)):
            raise RpcError("not a chain answer: %r" % (r,))
        self.record(["cast", "storage", at, slot, "-b", str(self.ctx["block"]), "-r", self.rpc], r)
        return r

    def call(self, to, signature, *args):
        """eth_call from no sender at the block -> (result or None on revert, record id)."""
        to = _bare(to)
        r = self.ctx["chain"].send([("eth_call", [{"to": to, "data": sel(signature) + "".join(word(a) for a in args)},
                                                 hex(self.ctx["block"])])])[0]
        if r is not None and not (isinstance(r, str) and re.fullmatch(r"0x[0-9a-fA-F]*", r)):
            raise RpcError("not a chain answer: %r" % (r,))
        argv = ["cast", "call", to, signature, *[str(a) for a in args], "-b", str(self.ctx["block"]), "-r", self.rpc]
        return r, self.record(argv, r)

    def edge(self, frm, to, power, item, via, rid=None):
        eid = G.edge_id(frm, to, power)
        e = self.edges.setdefault(eid, {"id": eid, "from": frm, "to": to, "power": power, "via": [],
                                        "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                                        "bound": None, "power_basis": "default", "evidence": [],
                                        "status": "established"})
        if item not in e["evidence"]:
            e["evidence"].append(item)
        if via not in e["via"]:
            e["via"].append(via)
        if item["kind"] == "simulated-call":
            e["power_basis"] = "simulated"
        for r in rid if isinstance(rid, list) else [rid] if rid else []:
            sup = self.records[r]["supports"]
            if eid not in sup:
                self.records[r]["supports"] = sorted(sup + [eid])
        return e

    def simulate(self, at, entry, frm, controllers):
        """CS 2.2 through powertest; the two calls become command records. -> item without `commands`, or None."""
        pt = self.ctx["powertest"]
        contrast = pt.contrast_for(at, set(controllers) | set(pt.senders(self.ctx["graph"], at, keyless=True)))
        ph = {"dead": pt.CONTRAST, "zero": ZERO, "self": _bare(at)}
        # ponytail: powertest exposes the call results only through _simulate; a public form would be cleaner
        res = pt._simulate(self.ctx["chain"], at, entry, frm, contrast, self.ctx["block"], ph)
        if not res:
            return None
        item, results = res
        rids = [self.record(argv, r) for argv, r in zip(item["commands"], results)]
        return {k: v for k, v in item.items() if k != "commands"}, rids

    def own_node(self):
        """T as a contract node to carry gated_powers (ruling 16: never the kind the graph happens to hold;
        S12a lets any other emitted kind win over `contract`, ruling 18)."""
        return self.nodes.setdefault(self.id, {"id": self.id, "kind": "contract", "status": "resolved",
                                               "reasons": [], "label": None, "proxy": None})

    def gate(self, powers, code):
        n = self.own_node()
        g = n.setdefault("gated_powers", [])
        for p in sorted(powers):
            if {"power": p, "code": code} not in g:
                g.append({"power": p, "code": code})

    def out(self):
        # ruling 28: an edge no item establishes is `asserted`, and its power stays doubt on its `to` (always T here)
        nodes = {n["id"]: n for n in self.ctx["graph"].get("nodes", [])}
        nodes.update(self.nodes)
        for e in self.edges.values():
            e["status"] = G.edge_status(e, self.ctx["spec"], {"nodes": list(nodes.values())})
            if e["status"] == "asserted":
                self.gate({e["power"]}, "power-not-established")
        gated = {n["id"]: n["gated_powers"] for n in self.nodes.values() if n.get("gated_powers")}
        return {"nodes": [self.nodes[k] for k in sorted(self.nodes)], "edges": [self.edges[k] for k in sorted(self.edges)],
                "annotations": self.ann, "gated_powers": gated,
                "evidence": [self.records[k] for k in sorted(self.records)], "requests": sorted(self.requests)}


def _uint(r):
    """First word of an answer that is a whole number of words (ruling 13); anything else -> None."""
    if isinstance(r, str) and len(r) >= 66 and (len(r) - 2) % 64 == 0 and re.fullmatch(r"0x[0-9a-fA-F]+", r):
        return int(r[2:66], 16)
    return None


def _addr(r):
    """An address answer; non-zero high bytes or a malformed answer -> None (not an address)."""
    v = _uint(r)
    return None if v is None or v >> 160 else "0x%040x" % v


def _bool(r):
    v = _uint(r)
    return v if v in (0, 1) else None


def _not_resolved(node_id, kind, code="unknown-interface", **fields):
    return dict({"id": node_id, "kind": kind, "status": "not-resolved", "reasons": [{"code": code}],
                 "label": None}, **fields)


def _upgraded(em, src, addr, queries, deploy, seen=()):
    """R-LOG-4, rulings 22, 25 and 34: an upgrade log of `addr` after its creation block, more than one at it,
    no gap-free record of there being none, a proxy slot set with no upgrade log at creation, or the same of the
    beacon its beacon slot names. Run inside _log_reads."""
    block, at_deploy = em.ctx["block"], 0
    for topics in queries:
        entries, ranges = src.get(addr, topics, deploy, block)
        if not logsource.complete(ranges, deploy, block) or any(e["block"] > deploy for e in entries):
            return True
        at_deploy += sum(e["block"] == deploy for e in entries)
    if at_deploy > 1:
        return True
    if queries is not UPGRADE_LOGS:
        return False
    words = {s: _uint(em.storage(addr, s)) for s in PROXY_SLOTS}
    if None in words.values():
        return True                                       # a malformed slot answer: doubt (ruling 13)
    if any(words.values()) and not at_deploy:
        return True                                       # ruling 34: a proxy that never logged an upgrade
    beacon = words[BEACON_SLOT]
    if not beacon:
        return False
    b = "0x%040x" % beacon
    if beacon >> 160 or b == _bare(addr) or b in seen:
        return True
    try:
        b_deploy = logsource.deployment_block(src, b)[0]
    except LookupError:
        return True
    return _upgraded(em, src, b, UPGRADE_LOGS, b_deploy, seen + (_bare(addr),))


# ---------------------------------------------------------------- 18: Compound-style timelock

def pattern_18(ctx):
    em = _Em(ctx)
    t = em.id
    delay, r_delay = em.call(t, "delay()")
    grace, r_grace = em.call(t, "GRACE_PERIOD()")
    if _uint(delay) is None or _uint(grace) is None:
        return None
    admin, r_admin = em.call(t, "admin()")
    pending, r_pending = em.call(t, "pendingAdmin()")
    d, a, p = _uint(delay), _addr(admin), _addr(pending)
    timing = {"delay_seconds": min(d, _MAX), "delay_is_floor": d > _MAX}     # ruling 11 (CS ruling 31)
    # ruling 32: acceptAdmin() needs only the pending admin's own call, so it is an admin too (no wait of its own)
    admins = [x for x, r in ((a, r_admin), (p, r_pending)) if x and not is_keyless(x)][:1]   # R2-FLOOR F3
    if a and is_keyless(a):
        ctx["powertest"].keyless_note(em.ann, t, "admin()", a)
    if p and is_keyless(p) and p != ZERO:
        ctx["powertest"].keyless_note(em.ann, t, "pendingAdmin()", p)
    if not a or not p or _bare(t) in (a, p) or not admins:   # rulings 12, 13: doubt, IN' kept (CS ruling 25)
        em.nodes[t] = _not_resolved(t, "timelock", **timing)
    else:
        em.nodes[t] = dict({"id": t, "kind": "timelock", "status": "resolved", "reasons": [], "label": None,
                            "proposers": [], "executors": [], "admins": [em.nid(x) for x in admins], "cancellers": [],
                            "open_execution": False, "roles_complete": True, "flavour": "compound"}, **timing)
        # the admin() hit is a field probe: no edge (CS 2.3, ruling 19); the driver adds the listed nodes (ruling 20)
        if not is_keyless(a) and a != p and not is_keyless(p):
            # ponytail: CS 4.3 (graph.validate) allows one admin, so a second key cannot be listed; its power stays
            # doubt on T until the validator takes ruling 32's second admin
            em.gate({"acts-as"}, "power-not-established")
    fe = {"delay_seconds": [r_delay], "delay_is_floor": [r_delay], "flavour": [r_delay, r_grace],
          "admins": [r_admin if not is_keyless(a) else r_pending]}
    ann = {"field_evidence": {k: v for k, v in fe.items() if k in em.nodes[t]}}
    if p and not is_keyless(p) and p != _bare(t):
        ann["pending_admin"] = em.nid(p)     # kept with ruling 32's admins entry (pack ruling 5)
    em.ann[t] = dict(em.ann.get(t, {}), **ann)
    return em.out()


# ---------------------------------------------------------------- 27: token-vote governance

def _getter_edge(em, signature, value, rid):
    """A probe-list edge-probe hit on T: edge value -> T at the list's default power (CS 2.3 probe completeness)."""
    a = _addr(value)
    if a and is_keyless(a) and a != ZERO:            # R2-FLOOR F3
        em.ctx["powertest"].keyless_note(em.ann, em.id, signature, a)
    if not a or is_keyless(a) or em.nid(a) == em.id:
        return
    t = em.nodes.get(em.id) or em.own_node()
    for g in G._entries({"kind": "getter", "signature": signature}, t, em.ctx["spec"]):
        if g["probe"] == "edge" and g.get("default_power") and t.get("kind") in g["node_kinds"]:
            em.edge(em.nid(a), em.id, g["default_power"], {"kind": "getter", "at": em.id, "signature": signature,
                                                            "value": a}, signature, rid)


def pattern_27(ctx):
    em = _Em(ctx)
    t = em.id
    hat, r_hat = em.call(t, "hat()")
    gov, r_gov = em.call(t, "GOV()")
    chief = bool(_addr(hat) and _addr(gov))
    period, r_period = None, None
    if not chief:
        vote_time, r_vt = em.call(t, "voteTime()")
        if _uint(vote_time) is not None:                  # Aragon Voting: voteTime() + token()
            if not _addr(em.call(t, "token()")[0]):
                return None
            period, r_period = _uint(vote_time), r_vt
        elif _uint(em.call(t, "votingPeriod()")[0]) is None:   # OZ Governor or GovernorBravo
            return None
    entry = GOVERNORS.get(em.code_hash(t))
    if entry is None:                                     # ruling 14: detected, not proven
        em.nodes[t] = _not_resolved(t, "contract", "rule-not-established", proxy=None)
        em.requests.add("Q-18")
    else:
        token, r_token = em.call(t, entry["token"])
        tok = _addr(token)
        if not tok or tok in (ZERO, _bare(t)):
            em.nodes[t] = _not_resolved(t, "token-vote")
        elif period is not None and period > _MAX:        # ruling 11: the field is left out
            em.nodes[t] = _not_resolved(t, "token-vote", token=em.nid(tok), quorum_votes=None)
        else:                                             # votingPeriod() counts clock units, not seconds: null
            em.nodes[t] = {"id": t, "kind": "token-vote", "status": "resolved", "reasons": [], "label": None,
                           "token": em.nid(tok), "quorum_votes": None, "voting_period_seconds": period}
        fe = {"token": [r_token], "voting_period_seconds": [r_period]}
        em.ann[t] = {"field_evidence": {k: v for k, v in fe.items() if k in em.nodes[t] and v != [None]}}
    if chief:
        _getter_edge(em, "hat()", hat, r_hat)             # CS ruling 5: hat() is an acts-as getter (token-vote only)
        _getter_edge(em, "GOV()", gov, r_gov)             # probes.json lists GOV() as an edge probe (request Q-10)
        if em.edges:
            em.requests.add("Q-10")
    return em.out()


# ---------------------------------------------------------------- 28: Aragon permissions

def _role_power(spec, role):
    """The power of a permission id on an app (a contract): a listed role's default power, else hasPermission's."""
    for r in spec["probes"]["roles"]:
        if r.get("role") == role and r["probe"] == "edge" and "contract" in r["node_kinds"]:
            return r["default_power"]
    return next(m["default_power"] for m in spec["probes"]["memberships"] if m["signature"] == HAS_PERMISSION)


def _permission_logs(em, acl, kernel, where):
    """SetPermission logs on the ACL for `where` -> (entries, complete). Complete only with gap-free coverage from
    the ACL's creation and no upgrade of the ACL after it (R-LOG-4, ruling 17). Any log fault: incomplete."""
    src, block, entries = em.ctx.get("logs"), em.ctx["block"], []
    if src is None:
        return [], False
    try:
        with _log_reads(src):
            deploy = logsource.deployment_block(src, acl)[0]
    except LookupError:
        deploy = None
    except LOG_FAULTS:
        return [], False
    try:
        with _log_reads(src):
            start = min(deploy, block) if deploy is not None else max(0, block - logsource.RPC_MAX_RANGE + 2)
            entries, ranges = src.get(acl, [SET_PERMISSION, None, "0x" + word(where)], start, block)
        if deploy is None or not logsource.complete(ranges, deploy, block):
            return entries, False
        app_id = em.call(acl, "appId()")[0]               # a call read: its RpcError passes through (ruling 25)
        if _uint(app_id) is None:
            return entries, False                          # the ACL's app id is unknown: an upgrade cannot be ruled out
        app_id = app_id[:66].lower()
        with _log_reads(src):
            return entries, not (_upgraded(em, src, acl, UPGRADE_LOGS, deploy)
                                 or _upgraded(em, src, kernel, [[SET_APP, None, app_id]], deploy))
    except LOG_FAULTS:
        return entries, False


def pattern_28(ctx):
    em = _Em(ctx)
    t, spec = em.id, ctx["spec"]
    kernel, r_kernel = em.call(t, "kernel()")
    k = _addr(kernel)
    if k and k not in (ZERO, _bare(t)):                   # an app: its kernel's ACL holds its permissions
        acl, r_acl = em.call(k, "acl()")                  # an RpcError passes through (ruling 31)
        _getter_edge(em, "kernel()", kernel, r_kernel)    # kernel -> app `upgrade` (probes.json default)
        a = _addr(acl)
        if not a or a in (ZERO, k, _bare(t)):             # rulings 19, 31: the kernel's own answer is doubt
            em.nodes[em.nid(k)] = _not_resolved(em.nid(k), "contract", proxy=None)
            em.gate({"acts-as"}, "members-not-enumerable")
            return em.out()
    else:                                                 # the kernel itself (setApp lives here)
        acl, r_acl = em.call(t, "acl()")
        k = _bare(t)
        _getter_edge(em, "acl()", acl, r_acl)
    a = _addr(acl)
    if not a or a in (ZERO, _bare(t)):
        return None
    where = _bare(t)
    entries, complete = _permission_logs(em, a, k, where)
    nominated = {}
    for e in entries:
        if len(e["topics"]) > 3 and _addr(e["topics"][1]):
            nominated.setdefault((_addr(e["topics"][1]), e["topics"][3]), []).append(e)
    role_ids = sorted({r["role"] for r in spec["probes"]["roles"] if r.get("role")})
    roles = sorted({r for _, r in nominated} | set(role_ids))
    open_roles = {r for r in roles if _bool(em.call(a, HAS_PERMISSION, ANY_ENTITY, where, r)[0]) == 1}
    if open_roles:                                        # ruling 15: anyone holds it, like an open executor
        em.gate({_role_power(spec, r) for r in open_roles}, "power-not-established")
    cands = {_bare(c) for c in ctx.get("candidates") or []} | {_bare(n["id"]) for n in ctx["graph"].get("nodes", [])
                                                               if n["id"].startswith(em.prefix)}
    pairs = set(nominated) | {(c, r) for c in cands for r in role_ids}
    found, fake = {}, {}
    contrast = ctx["powertest"].contrast_for(t, cands | {w for w, _ in nominated})
    for who, role in sorted(pairs):
        if who in (where, ZERO, ANY_ENTITY) or role in open_roles:
            continue
        ans, rid = em.call(a, HAS_PERMISSION, who, where, role)
        b = _bool(ans)
        if b is None and (who, role) in nominated:
            complete = False                              # a log nominee without a clear answer: doubt stays
        if b == 0 and (who, role) in nominated:           # ruling 15: a grant with parameters reads false
            if _uint(em.call(a, PARAMS_LENGTH, who, where, role)[0]) != 0:
                em.gate({_role_power(spec, role)}, "power-not-established")
        if b != 1:
            continue
        if role not in fake:                              # ruling 26: true for the contrast sender proves nothing
            fake[role] = _bool(em.call(a, HAS_PERMISSION, contrast, where, role)[0]) == 1
        if fake[role]:
            continue
        if (who, role) not in nominated:
            complete = False                              # ruling 26: a holder with no grant log; logs miss grants
        power = _role_power(spec, role)
        item = {"kind": "role-check", "at": t, "role": role, "signature": HAS_PERMISSION}
        e = em.edge(em.nid(who), t, power, item, role, rid)
        for log in nominated.get((who, role), []):
            ev = {"kind": "event-log", "at": em.nid(a), "event": "SetPermission(address,address,bytes32,bool)",
                  "tx": log["tx"], "log_index": log["log_index"]}
            if ev not in e["evidence"]:
                e["evidence"].append(ev)
        found.setdefault(role, []).append(who)
    for role in sorted(found):                            # the permission manager can grant and revoke it
        mgr, rid = em.call(a, "getPermissionManager(address,bytes32)", where, role)
        m = _addr(mgr)
        if m is None:                                     # rulings 19, 31: the ACL's own answer is doubt
            em.nodes[em.nid(a)] = _not_resolved(em.nid(a), "contract", proxy=None)
            em.gate({"grant-roles"}, "power-not-established")
        elif is_keyless(m) and m != ZERO:                   # R2-FLOOR F3
            ctx["powertest"].keyless_note(em.ann, t, "getPermissionManager(address,bytes32)", m)
        elif m not in (ZERO, where, ANY_ENTITY):
            em.edge(em.nid(m), t, "grant-roles", {"kind": "getter", "at": t, "value": m,
                                                  "signature": "getPermissionManager(address,bytes32)"},
                    "getPermissionManager(address,bytes32)", rid)
    entry = next(f for f in spec["probes"]["functions"] if f["signature"] == "setApp(bytes32,bytes32,address)")
    for who in found.get(APP_MANAGER_ROLE, []) if k == where else []:
        if entry.get("args") is None:
            em.requests.add("Q-11")                       # no template: the default `upgrade` edge stays
            continue
        sim = em.simulate(t, entry, em.nid(who), [em.nid(x) for x in found[APP_MANAGER_ROLE]])
        if sim:
            em.edge(em.nid(who), t, entry["power"], sim[0], entry["signature"], sim[1])
    if any(fake.values()):
        em.own_node().update(status="not-resolved", reasons=[{"code": "unknown-interface"}])
    if not complete:                                      # R-LOG-4: an unfound holder may hold any of them
        em.gate({e["power"] for e in em.edges.values() if e["to"] == t
                 and any(i["kind"] == "role-check" for i in e["evidence"])} | {"acts-as"}, "members-not-enumerable")
    return em.out()


# ---------------------------------------------------------------- 29: council executors

def _executor_logs(em):
    """EXECUTOR_ROLE members from logs -> (members, complete, faulted); an upgrade after creation or a log fault
    makes it incomplete (ruling 17)."""
    src = em.ctx.get("logs")
    if src is None:
        return [], False, False
    members = []
    try:
        with _log_reads(src):                             # the role checks inside use ctx's chain, not wrapped
            got = logsource.enumerate_role(em.ctx["chain"], src, _bare(em.id), EXECUTOR_ROLE, em.ctx["block"])
        members = got["members"]
        if not got["complete"]:
            return members, False, False
        with _log_reads(src):
            return members, not _upgraded(em, src, _bare(em.id), UPGRADE_LOGS, got["coverage"]["deployment"][0]), False
    except LOG_FAULTS:
        return members, False, True


def pattern_29(ctx):
    em = _Em(ctx)
    t, spec = em.id, ctx["spec"]
    min_delay = em.call(t, "getMinDelay()")[0]
    if _uint(min_delay) is not None:                      # ruling 16: a timelock, pattern 17's
        return None
    if min_delay not in (None, "0x"):                     # ruling 13: a malformed answer is doubt
        em.nodes[t] = _not_resolved(t, "contract", proxy=None)
        return em.out()
    open_ans, r_open = em.call(t, HAS_ROLE, EXECUTOR_ROLE, ZERO)
    if open_ans is None:
        return None
    is_open = _bool(open_ans)
    if is_open is None:                                   # a malformed answer: doubt (pack ruling 9)
        em.nodes[t] = _not_resolved(t, "contract", proxy=None)
        return em.out()
    members, complete, faulted = _executor_logs(em)
    cands = {_bare(c) for c in ctx.get("candidates") or []} | {_bare(n["id"]) for n in ctx["graph"].get("nodes", [])
                                                               if n["id"].startswith(em.prefix)}
    contrast = ctx["powertest"].contrast_for(t, cands | set(members))
    if not is_open and _bool(em.call(t, HAS_ROLE, EXECUTOR_ROLE, contrast)[0]) == 1:
        em.nodes[t] = _not_resolved(t, "contract", proxy=None)   # ruling 26: true for anyone proves nothing
        return em.out()
    holders = {}
    for who in sorted(set(members) | cands):
        if who in (_bare(t), ZERO):
            continue
        ans, rid = em.call(t, HAS_ROLE, EXECUTOR_ROLE, who)
        if _bool(ans) == 1:
            holders[who] = rid
            complete = complete and who in members        # ruling 26: a holder with no grant log
    if not holders and not is_open and not faulted:     # a log fault may hide a holder: doubt, not None
        return None
    for who, rid in holders.items():
        em.edge(em.nid(who), t, "acts-as", {"kind": "role-check", "at": t, "role": "EXECUTOR_ROLE",
                                            "signature": HAS_ROLE}, "EXECUTOR_ROLE", rid)
    funcs = [f for f in spec["probes"]["functions"] if f["signature"] in EXECUTE_FUNCS and f.get("args") is not None]
    if not {f["signature"] for f in funcs} & set(EXECUTE_FUNCS[:2]):
        em.requests.add("Q-11")                           # the executor's own execute functions are not listed yet
    for who in holders:
        for f in funcs:
            sim = em.simulate(t, f, em.nid(who), [em.nid(h) for h in holders])
            if sim:
                em.edge(em.nid(who), t, f["power"], sim[0], f["signature"], sim[1])
                break
    if is_open:
        # anyone may execute: no key needed and no edge from the zero address; the doubt way stands for it
        em.gate({"acts-as"}, "power-not-established")
    if not complete:
        em.gate({"acts-as"}, "members-not-enumerable")    # R-LOG-4
    return em.out()


PATTERNS = {18: pattern_18, 27: pattern_27, 28: pattern_28, 29: pattern_29}
