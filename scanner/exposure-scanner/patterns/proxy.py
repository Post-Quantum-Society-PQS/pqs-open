# SPDX-License-Identifier: Apache-2.0
"""Proxies and the OpenZeppelin timelock: 1 transparent proxy (EIP-1967), 2 legacy OZ proxy, 3 beacon proxy, 4 UUPS,
5 immutable-admin proxy, 17 OZ TimelockController (package S07c; index design 6.7).
Interface: PATTERNS[n](ctx) -> emission, or None when the trigger read does not answer.

Interfaces and slots read, confirmed from published text and source (read-only, 7 December 2026):
- EIP-1967 slots (implementation, beacon, admin) and the beacon's `implementation()`:
  https://eips.ethereum.org/EIPS/eip-1967
- ProxyAdmin (Ownable; `upgrade(proxy, impl)`, `upgradeAndCall(proxy, impl, bytes)` onlyOwner):
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/proxy/transparent/ProxyAdmin.sol
- UpgradeableBeacon (Ownable; `implementation()`, `upgradeTo(address)` onlyOwner):
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/proxy/beacon/UpgradeableBeacon.sol
- UUPS `upgradeToAndCall(address,bytes)` (onlyProxy, then `_authorizeUpgrade`):
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/proxy/utils/UUPSUpgradeable.sol
- Legacy admin slot keccak("org.zeppelinos.proxy.admin") = 0x10d6a54a…390b, `admin()`/`upgradeTo` ifAdmin:
  https://raw.githubusercontent.com/zeppelinos/zos/v2.0.0/packages/lib/contracts/upgradeability/AdminUpgradeabilityProxy.sol
  (`admin()` ifAdmin falls through to the implementation for any other sender:
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-sdk/master/packages/lib/contracts/upgradeability/BaseAdminUpgradeabilityProxy.sol)
- TimelockController: AccessControl (not enumerable); `getMinDelay()`; PROPOSER_ROLE, EXECUTOR_ROLE, CANCELLER_ROLE;
  admin role TIMELOCK_ADMIN_ROLE (v4) or DEFAULT_ADMIN_ROLE (v5), held by the timelock itself and an optional admin;
  open execution = `hasRole(EXECUTOR_ROLE, address(0))` (onlyRoleOrOpenRole):
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/governance/TimelockController.sol
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.1.0/contracts/governance/TimelockController.sol
Every slot, getter, role and function this pack makes an edge from is already in spec/control (no request file).
"""
import copy
import hashlib
import json
import re

import graph as G
import logsource
from classify import keccak256, sel, word
from keyless import is_keyless
from rpc import RpcError

ZERO = "0x" + "0" * 40
_MAX = 2 ** 53 - 1
SLOT_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
SLOT_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
SLOT_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
SLOT_LEGACY_IMPL = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"
SLOT_LEGACY_ADMIN = "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b"
HAS_ROLE = "hasRole(bytes32,address)"
UPGRADED = "0x" + keccak256(b"Upgraded(address)").hex()
BEACON_UPGRADED = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
LOG_FAULTS = (logsource.LogError, RpcError, ValueError)   # ruling 17: a log fault is doubt, never an exception


class _CallFault(RpcError):
    """An RpcError from a call read made inside the log logic: not a log fault, raised to the driver (rulings 25, 31)."""


class _Calls:
    """The chain as enumerate_role's role checks see it: their network faults become _CallFault."""

    def __init__(self, chain):
        self.chain = chain

    def send(self, items):
        try:
            return self.chain.send(items)
        except RpcError as e:
            raise _CallFault(str(e)) from e


def _role(name):
    return "0x" + keccak256(name.encode()).hex()


ROLE_FIELDS = (("proposers", [_role("PROPOSER_ROLE")]), ("executors", [_role("EXECUTOR_ROLE")]),
               ("cancellers", [_role("CANCELLER_ROLE")]),
               ("admins", [_role("TIMELOCK_ADMIN_ROLE"), "0x" + "0" * 64]))   # v4 and v5 admin roles


def _bare(x):
    return x.rsplit(":", 1)[-1].lower()


def _uint(r):
    """The first word of a whole-word answer (ruling 13: Solidity ignores what follows); None otherwise."""
    return int(r[2:66], 16) if isinstance(r, str) and re.fullmatch(r"0x([0-9a-fA-F]{64})+", r) else None


def _answered(r):
    """A call that answered something: neither a revert nor empty (`0x`)."""
    return r not in (None, "0x")


def _addr(r):
    """A one-word address; non-zero high bytes, another length or zero -> None."""
    v = _uint(r)
    return None if v is None or v >> 160 or v == 0 else "0x%040x" % v


def _bool(r):
    v = _uint(r)
    return v if v in (0, 1) else None


class _Em:
    """One pattern run: reads with their command records, and the emission being built."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.id = ctx["node_id"].lower()
        self.prefix = self.id.rsplit(":", 1)[0] + ":"
        self.rpc = "$RPC_" + self.prefix.split(":")[1]
        self.records, self.edges, self.nodes, self.ann = {}, {}, {}, {}

    def nid(self, addr):
        return self.prefix + _bare(addr)

    def node(self, nid):
        return next((n for n in self.ctx["graph"].get("nodes", []) if n["id"] == nid), None)

    def record(self, argv, result):
        rid = "r-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
        self.records.setdefault(rid, {"id": rid, "chain": self.prefix[:-1], "argv": argv, "output": result or "",
                                      "outcome": "revert" if result is None else "absent" if result == "0x" else "value",
                                      "compare": "revert" if result is None else "exact", "supports": []})
        return rid

    def _send(self, method, params):
        r = self.ctx["chain"].send([(method, params + [hex(self.ctx["block"])])])[0]
        if r is not None and not (isinstance(r, str) and re.fullmatch(r"0x[0-9a-fA-F]*", r)):
            raise RpcError("not a chain answer: %r" % (r,))
        return r

    def call(self, to, signature, *args, frm=None):
        """eth_call at the block (from no sender unless `frm`) -> (result or None on revert, record id)."""
        to = _bare(to)
        c = {"to": to, "data": sel(signature) + "".join(word(a) for a in args)}
        if frm:
            c["from"] = _bare(frm)
        r = self._send("eth_call", [c])
        argv = ["cast", "call", to, signature, *[str(a) for a in args]] + (["--from", _bare(frm)] if frm else []) + \
               ["-b", str(self.ctx["block"]), "-r", self.rpc]
        return r, self.record(argv, r)

    def slot(self, at, slot):
        """-> (address in the slot or None, record id). A word that is not one clean address reads as None."""
        r = self._send("eth_getStorageAt", [_bare(at), slot])
        rid = self.record(["cast", "storage", _bare(at), slot, "-b", str(self.ctx["block"]), "-r", self.rpc], r)
        return (_addr(r) if r and len(r) == 66 else None), rid

    def doubt(self, nid, hop=False):
        """`nid` as a `not-resolved` node with `unknown-interface` (rulings 12, 19, 31): its read was cyclic or bad.
        On a later hop (`hop`) a node of another kind is left to its own pack: the doubt goes on a `contract` stub,
        which S12a drops if that pack resolves it (ruling 31)."""
        n, g = self.nodes.get(nid), self.node(nid)
        if not n:
            n = copy.deepcopy(g) if g and not (hop and g["kind"] != "contract") else \
                {"id": nid, "kind": "contract", "label": None, "proxy": None, "reasons": []}
        n["status"] = "not-resolved"
        n["reasons"] = [r for r in n["reasons"] if r["code"] != "unknown-interface"] + [{"code": "unknown-interface"}]
        self.nodes[nid] = n

    def edge(self, frm, to, power, item, via, rids=()):
        if frm == to:                                     # ruling 12: never a self edge (set_proxy, _owner doubt)
            return None
        eid = G.edge_id(frm, to, power)
        e = self.edges.setdefault(eid, {"id": eid, "from": frm, "to": to, "power": power, "via": [],
                                        "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                                        "bound": None, "power_basis": "default", "evidence": [],
                                        "status": "established"})
        if item not in e["evidence"]:
            e["evidence"].append(item)
        if via not in e["via"]:
            e["via"].append(via)
        basis = {"simulated-call": "simulated", "slot": "standard"}.get(item["kind"], "default")
        order = ("simulated", "standard", "default")
        e["power_basis"] = min(e["power_basis"], basis, key=order.index)    # CS 2.3 order (ruling 20)
        for r in rids:
            self.records[r]["supports"] = sorted(set(self.records[r]["supports"]) | {eid})
        return e

    def getter_edge(self, to, signature, value, rid):
        """A probe-list getter hit on `to`: value -> to at the list's default power (CS 2.3), unless a field probe."""
        tn = self.node(to) or {"id": to, "kind": "contract"}
        for g in G._entries({"kind": "getter", "signature": signature}, tn, self.ctx["spec"]):
            if g["probe"] == "edge" and g.get("default_power"):
                self.edge(self.nid(value), to, g["default_power"],
                          {"kind": "getter", "at": to, "signature": signature, "value": _bare(value)}, signature, [rid])

    def simulate(self, at, signature, frm, controllers, **placeholders):
        """CS 2.2 through powertest; both calls become command records. A pass makes the edge. -> passed?"""
        pt, spec = self.ctx["powertest"], self.ctx["spec"]
        entry = next((f for f in spec["probes"]["functions"] if f["signature"] == signature), None)
        if entry is None or _bare(frm) == _bare(at):
            return False
        contrast = pt.contrast_for(at, set(controllers) | set(pt.senders(self.ctx["graph"], at, keyless=True)))
        ph = dict({"dead": pt.CONTRAST, "zero": ZERO, "self": _bare(at)}, **placeholders)
        res = pt._simulate(self.ctx["chain"], at, entry, frm, contrast, self.ctx["block"], ph)
        if not res:
            return False
        item, results = res
        rids = [self.record(argv, r) for argv, r in zip(item["commands"], results)]
        self.edge(frm.lower(), at.lower(), entry["power"], {k: v for k, v in item.items() if k != "commands"},
                  item["signature"], rids)
        return True

    def set_proxy(self, value, rids):
        """The `proxy` field (CS 1.1: shown, read by no rule) on T, only where T is a contract node. A slot or
        implementation naming T itself is a cyclic read (ruling 12)."""
        if self.id in value.values():
            self.doubt(self.id)
        n = self.nodes.get(self.id) or self.node(self.id)
        if n is not None and n["kind"] != "contract":
            return
        n = copy.deepcopy(n) if n else {"id": self.id, "kind": "contract", "status": "resolved", "reasons": [],
                                         "label": None}
        n["proxy"] = value
        self.nodes[self.id] = n
        self.ann.setdefault(self.id, {})["field_evidence"] = {"proxy": sorted(set(rids))}

    def out(self):
        gated = {n["id"]: list(n["gated_powers"]) for n in self.nodes.values() if n.get("gated_powers")}
        nodes = dict({n["id"]: n for n in self.ctx["graph"].get("nodes", [])}, **self.nodes)
        counted = {e["id"] for e in self.ctx["graph"].get("edges", []) if e.get("status") == "established"}
        for e in self.edges.values():           # ruling 28: an asserted edge leaves its doubt in gated_powers
            if not any(G.fits(x, e, nodes, self.ctx["spec"], False) for x in e["evidence"]):
                e["status"] = "asserted"
                g = {"power": e["power"], "code": "power-not-established"}
                if e["id"] not in counted and g not in gated.setdefault(e["to"], []):
                    gated[e["to"]].append(g)
        return {"nodes": [self.nodes[k] for k in sorted(self.nodes)], "edges": [self.edges[k] for k in sorted(self.edges)],
                "annotations": self.ann, "gated_powers": gated,
                "evidence": [self.records[k] for k in sorted(self.records)], "requests": []}


def _kind(em, addr):
    n = em.node(em.nid(addr))
    return n["kind"] if n else None


# ---------------------------------------------------------------- 1, 2, 3: proxies with an admin or beacon slot

def _admin_proxy(ctx, admin_slot, slot_name, impl_slot, standard):
    em = _Em(ctx)
    t = em.id
    admin, r_admin = em.slot(t, admin_slot)
    if not admin:
        return None, None, None
    impl, r_impl = em.slot(t, impl_slot)
    em.edge(em.nid(admin), t, "upgrade", {"kind": "slot", "at": t, "slot": slot_name, "value": admin},
            slot_name, [r_admin])
    em.set_proxy({"standard": standard, "admin": em.nid(admin), "implementation": impl and em.nid(impl)},
                 [r_admin, r_impl])
    return em, admin, impl


def _hop_addr(em, at, r):
    """An address read on a later hop. A revert, or hex of the wrong shape, puts the doubt on `at` (ruling 31);
    zero is a clean answer naming nobody."""
    v = _uint(r)
    if v is None or v >> 160:
        em.doubt(em.nid(at), hop=True)
        return None
    return _addr(r)


def _owner(em, at):
    """owner() on a contract (not on an account: it has no code to answer) -> owner address or None."""
    if _kind(em, at) == "account":
        return None
    r, rid = em.call(at, "owner()")
    o = _hop_addr(em, at, r)
    if o == _bare(at):                                    # owns itself: the doubt sits on it (rulings 12, 19)
        em.doubt(em.nid(at), hop=True)
        return None
    if (o is None and _uint(r) == 0) or (o and is_keyless(o)):     # R2-FLOOR F3: renounced, or a burn address
        em.ctx["powertest"].keyless_note(em.ann, em.nid(at), "owner()", o or "0x" + "0" * 40)
        return None
    if o:
        em.getter_edge(em.nid(at), "owner()", o, rid)
    return o


def pattern_1(ctx):
    """Transparent proxy: admin -> proxy `upgrade` (slot, standard); owner -> admin default; simulated
    `upgradeAndCall(proxy, current implementation, 0x)` from the owner on the admin -> `upgrade`."""
    em, admin, impl = _admin_proxy(ctx, SLOT_ADMIN, "eip1967.proxy.admin", SLOT_IMPL, "eip1967-transparent")
    if not em:
        return None
    o = _owner(em, admin)
    if o and impl:
        em.simulate(em.nid(admin), "upgradeAndCall(address,address,bytes)", em.nid(o), [em.nid(o)],
                    proxy=_bare(em.id), implementation=impl)
    return em.out()


def pattern_2(ctx):
    """Legacy OZ (zeppelinos) proxy: admin -> proxy `upgrade` (slot, standard; the slot is in slots.json)."""
    em, _, _ = _admin_proxy(ctx, SLOT_LEGACY_ADMIN, "org.zeppelinos.proxy.admin", SLOT_LEGACY_IMPL, "zeppelinos")
    return em and em.out()


def pattern_3(ctx):
    """Beacon proxy: beacon -> proxy `upgrade` (slot, standard); owner -> beacon default + simulated `upgradeTo`."""
    em = _Em(ctx)
    t = em.id
    beacon, r_beacon = em.slot(t, SLOT_BEACON)
    if not beacon:
        return None
    em.edge(em.nid(beacon), t, "upgrade", {"kind": "slot", "at": t, "slot": "eip1967.proxy.beacon", "value": beacon},
            "eip1967.proxy.beacon", [r_beacon])
    impl, r_impl = (None, None) if _kind(em, beacon) == "account" else em.call(beacon, "implementation()")
    impl = r_impl and _hop_addr(em, beacon, impl)
    em.set_proxy({"standard": "eip1967-beacon", "beacon": em.nid(beacon), "implementation": impl and em.nid(impl)},
                 [r for r in (r_beacon, r_impl) if r])
    o = _owner(em, beacon)
    if o and impl:
        em.simulate(em.nid(beacon), "upgradeTo(address)", em.nid(o), [em.nid(o)], implementation=impl)
    return em.out()


# ---------------------------------------------------------------- 4, 5: upgrade shown only by simulation

def _no_admin_proxy(ctx):
    """Implementation slot set, admin and beacon slots empty -> (em, implementation, record id) or Nones."""
    em = _Em(ctx)
    impl, r_impl = em.slot(em.id, SLOT_IMPL)
    if not impl:
        return None, None, None
    for s in (SLOT_ADMIN, SLOT_BEACON):
        if em.slot(em.id, s)[0]:
            return None, None, None
    return em, impl, r_impl


def _try_senders(em, impl, extra):
    """R-DISC-6 senders (plus `extra`) each try `upgradeToAndCall(current, 0x)`; a pass -> sender -> T `upgrade`
    with only a `simulated-call` item: the evidence itself says the power is shown by simulation."""
    pt = em.ctx["powertest"]
    ss = [s for s in pt.senders(em.ctx["graph"], em.id, extra) if s.startswith(em.prefix)]   # T itself: simulate skips it
    for s in ss:
        em.simulate(em.id, "upgradeToAndCall(address,bytes)", s, ss, implementation=impl)


def pattern_4(ctx):
    """UUPS. No edge without a passing simulation; a gated upgrade with no holder is the sweep's (R-DISC-7, S03b),
    which also sees whether the selector exists at all."""
    em, impl, r_impl = _no_admin_proxy(ctx)
    if not em:
        return None
    em.set_proxy({"standard": "eip1967-uups", "implementation": em.nid(impl)}, [r_impl])
    owner = _addr(em.call(em.id, "owner()")[0])        # a getter read on T names a sender (R-DISC-6); its edge is S06g's
    if owner == _bare(em.id):
        em.doubt(em.id)                                   # ruling 12: owns itself
    _try_senders(em, impl, [owner] if owner else [])
    return em.out()


def pattern_5(ctx):
    """Immutable-admin proxy: `admin()` reverts from the contrast sender; each sender (R-DISC-6 and the row's
    candidates, R-DISC-3) passing simulated `upgradeToAndCall` -> proxy `upgrade`."""
    em, impl, r_impl = _no_admin_proxy(ctx)
    if not em:
        return None
    pt = ctx["powertest"]
    contrast = pt.contrast_for(em.id, pt.senders(ctx["graph"], em.id, keyless=True))
    r, _ = em.call(em.id, "admin()", frm=contrast)
    if r is not None:
        return None
    em.set_proxy({"standard": "immutable-admin", "implementation": em.nid(impl)}, [r_impl])
    _try_senders(em, impl, [_bare(c) for c in ctx.get("candidates") or []])
    return em.out()


# ---------------------------------------------------------------- 17: OZ TimelockController

def _upgraded_inside(em, logs, deploy, at=None, depth=0):
    """R-LOG-4's other condition: a proxied timelock may have changed its roles without a RoleGranted or RoleRevoked
    event. -> (True when an upgrade cannot be ruled out, record ids behind the answer). Ruling 22: the beacon slot as
    well as the implementation slots, and more than one Upgraded or BeaconUpgraded log in [deploy, block], or one
    after the deployment block, is an upgrade (the deployment's own log is the constructor's). Ruling 34: with a
    proxy slot set and no such log at the deployment block, the code may change without one. A beacon is checked
    the same way from its own deployment block (its constructor logs Upgraded); a beacon that is itself a proxy
    needs its own constructor log."""
    at, block, rids = at or _bare(em.id), em.ctx["block"], []
    for s in (SLOT_IMPL, SLOT_LEGACY_IMPL, SLOT_BEACON, SLOT_ADMIN, SLOT_LEGACY_ADMIN):
        rids.append(em.slot(at, s)[1])
    proxied = any(_uint(em.records[r]["output"]) != 0 for r in rids)   # a malformed word may be a proxy
    if not proxied and depth == 0:
        return False, rids
    beacon = _addr(em.records[rids[2]]["output"] or None)
    if _uint(em.records[rids[2]]["output"]) and (not beacon or depth):
        return True, rids                     # no address; a beacon behind a beacon (or itself, ruling 12) is not followed
    entries = []
    for topic in (UPGRADED, BEACON_UPGRADED):
        try:
            got, ranges = logs.get(at, [topic], deploy, block)
        except LOG_FAULTS:
            return True, rids
        rids.append(em.record(["cast", "logs", "--from-block", str(deploy), "--to-block", str(block), "--address", at,
                               topic, "-r", em.rpc], json.dumps({"ranges": ranges, "entries": len(got)})))
        if not logsource.complete(ranges, deploy, block):
            return True, rids
        entries += got
    if len(entries) > 1 or any(e["block"] != deploy for e in entries) or (proxied and not entries):
        return True, rids
    if beacon:                                # upgrading the beacon upgrades the timelock
        try:
            b_deploy, _ = logsource.deployment_block(logs, beacon)
        except (LookupError,) + LOG_FAULTS:
            return True, rids
        changed, more = _upgraded_inside(em, logs, b_deploy, beacon, depth + 1)
        return changed, rids + more
    return False, rids


def pattern_17(ctx):
    """OZ TimelockController: `timelock` (flavour `oz`); proposer, executor and canceller hits are field probes (no
    edge); each admin is in `admins` and, except the timelock itself, has an admin -> timelock `grant-roles` edge
    (`default` from the role hit, `simulated` when `grantRole` passes). Holders come from RoleGranted logs, the row's
    candidates and the graph's nodes, each confirmed by `hasRole` at the block (R-LOG-3). `roles_complete` only with
    complete log coverage of every role and no upgrade inside the range (R-LOG-4); otherwise CS 4.3 adds the unlisted
    way, so an empty or partly listed timelock is `members-not-enumerable`, never `none-found`."""
    em = _Em(ctx)
    t, bt, logs = em.id, _bare(em.id), ctx.get("logs")
    delay, r_delay = em.call(t, "getMinDelay()")
    if not _answered(delay):
        return None
    probe, _ = em.call(t, HAS_ROLE, ROLE_FIELDS[0][1][0], ZERO)
    if not _answered(probe):
        return None                                       # not AccessControl: another timelock form
    d = _uint(delay)
    open_ans, r_open = em.call(t, HAS_ROLE, ROLE_FIELDS[1][1][0], ZERO)
    is_open = _bool(open_ans)
    complete = logs is not None and is_open is not None
    nominees = {bt} | {_bare(c) for c in ctx.get("candidates") or []} | \
        {_bare(n["id"]) for n in ctx["graph"].get("nodes", []) if n["id"].startswith(em.prefix)}
    fields, fe, held, cov, deploy, logged, bad = {}, {}, {}, [], None, {}, False
    for field, roles in ROLE_FIELDS:
        found = set()
        for role in roles:
            if logs is not None:
                try:
                    got = logsource.enumerate_role(_Calls(ctx["chain"]), logs, bt, role, ctx["block"])
                except _CallFault:
                    raise                                 # a call read's fault is the driver's (rulings 25, 31)
                except LOG_FAULTS:
                    complete = False                      # a log fault or unclear log nominee: doubt, not error
                    continue
                logged[role] = set(got["members"])
                nominees |= logged[role]
                complete = complete and got["complete"]
                c = got["coverage"]
                deploy = deploy if c["deployment"] is None else c["deployment"][0]
                cov.append(em.record(["cast", "logs", "--from-block", str(c["ranges"][0][0] if c["ranges"] else
                                                                           ctx["block"]),
                                      "--to-block", str(ctx["block"]), "--address", bt, logsource.ROLE_GRANTED, role,
                                      "-r", em.rpc], json.dumps(c)))
        for role in roles:
            contrast = ctx["powertest"].contrast_for(t, nominees)
            if _bool(em.call(t, HAS_ROLE, role, contrast)[0]) == 1:
                bad = True                                # true for everyone proves nothing (ruling 26): no holders
                continue
            for who in sorted(nominees - {ZERO}):
                ans, rid = em.call(t, HAS_ROLE, role, who)
                b = _bool(ans)
                if b is None:
                    complete = False                      # no clear answer (ruling 26)
                elif b == 1:
                    if who not in logged.get(role, {who}):
                        complete = False                  # a holder with no grant log: the logs miss grants (26)
                    found.add(em.nid(who))
                    if field == "admins":
                        held.setdefault(who, []).append((role, rid))
                    fe.setdefault(field, []).append(rid)
        fields[field] = sorted(found)
    if complete:
        upgraded, rids = _upgraded_inside(em, logs, deploy)
        complete = not upgraded
        cov += rids
    node = dict({"id": t, "kind": "timelock", "status": "resolved", "reasons": [], "label": None,
                 "open_execution": is_open == 1, "roles_complete": complete, "flavour": "oz"}, **fields)
    if d is not None:
        node.update(delay_seconds=min(d, _MAX), delay_is_floor=d > _MAX)    # CS ruling 31: saturate, a floor
        fe["delay_seconds"] = [r_delay]
    em.nodes[t] = node
    # rulings 12, 13: a malformed answer, or the timelock as the only one who can propose or execute, is doubt
    alone = [t] in (fields["proposers"], [] if is_open == 1 else fields["executors"])
    if d is None or _bool(probe) is None or alone or bad:
        em.doubt(t)
    fe.update(open_execution=[r_open], roles_complete=cov)
    em.ann[t] = {"field_evidence": {k: sorted(set(v)) for k, v in fe.items() if v}}
    controllers = [x for f in fields.values() for x in f]
    for who, roles in sorted(held.items()):               # its own admin: `edge` makes no self edge, nothing gated
        for role, rid in roles:
            em.edge(em.nid(who), t, "grant-roles", {"kind": "role-check", "at": t, "role": role, "signature": HAS_ROLE},
                    role, [rid])
            em.simulate(t, "grantRole(bytes32,address)", em.nid(who), controllers, role=role)
    return em.out()


PATTERNS = {1: pattern_1, 2: pattern_2, 3: pattern_3, 4: pattern_4, 5: pattern_5, 17: pattern_17}
