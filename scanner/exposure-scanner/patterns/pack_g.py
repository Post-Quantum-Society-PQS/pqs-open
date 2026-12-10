# SPDX-License-Identifier: Apache-2.0
"""Pattern pack G, common forms: patterns 9, 21, 22, 23, 25 (all forms but the pausing manager, which is pack A's),
26, 35 (package S06g; index design 6.7). Standard library only. Interface: PATTERNS[n](ctx) -> emission.

Interfaces read, each confirmed from published source (read-only, 7 December 2026):
- `owner()`, `pendingOwner() returns (address)`; `acceptOwnership()` checks only that the caller is the pending owner:
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.1.0/contracts/access/Ownable2Step.sol
- `pendingDefaultAdmin() returns (address newAdmin, uint48 schedule)`; `acceptDefaultAdminTransfer()` from the
  pending admin once the schedule has passed:
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.1.0/contracts/access/extensions/AccessControlDefaultAdminRules.sol
- `getRoleMember(bytes32,uint256) returns (address)`, `getRoleMemberCount(bytes32) returns (uint256)`,
  `getRoleMembers(bytes32) returns (address[])`:
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.1.0/contracts/access/extensions/AccessControlEnumerable.sol
- `hasRole(bytes32,address) returns (bool)`, `getRoleAdmin(bytes32) returns (bytes32)`,
  `RoleGranted(bytes32 indexed,address indexed,address indexed)`:
  https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.1.0/contracts/access/IAccessControl.sol
- `masterMinter` (public address), `isMinter(address) returns (bool)`, `minterAllowance(address) returns (uint256)`;
  `mint(address,uint256)` is `onlyMinters` and spends the caller's allowance:
  https://raw.githubusercontent.com/circlefin/stablecoin-evm/master/contracts/v1/FiatTokenV1.sol
- `guardian() returns (address)`; `pause(string)` only from the guardian:
  https://raw.githubusercontent.com/ethereum-optimism/optimism/op-contracts/v1.8.0/packages/contracts-bedrock/src/L1/SuperchainConfig.sol
- `isPauser` (public mapping(address => bool)):
  https://raw.githubusercontent.com/Layr-Labs/eigenlayer-contracts/main/src/contracts/permissions/PauserRegistry.sol
- Minimal proxies: EIP-1167 `363d3d373d3d3d363d73` + 20-byte target + `5af43d82803e903d91602b57fd5bf3`
  (https://eips.ethereum.org/EIPS/eip-1167); EIP-7511 `365f5f375f5f365f73` + 20-byte target +
  `5af43d5f5f3e5f3d91602a57fd5bf3` (https://eips.ethereum.org/EIPS/eip-7511).
- `Upgraded(address indexed)`, `BeaconUpgraded(address indexed)`: https://eips.ethereum.org/EIPS/eip-1967
The other getters (`pauser()`, `blacklister()`, `pauseGuardian()`, `emergency_admin()`, `assetProtectionRole()`,
`supplyController()`, `minter()`, `superchainConfig()`, `pauserRegistry()`) are used as `probes.json` lists them.

Rules applied (pack rulings 2 to 33): items written only as found, status and basis computed from fit (CS rulings
16, 20, 28); an asserted edge of power p into X also puts (p, `power-not-established`) in X's `gated_powers` (28);
role holders count only when `hasRole` at the block says true, and an incomplete list leaves {power,
`members-not-enumerable`}, never a smaller count (R-LOG-4, 17, 26); role admins are followed to a fixed point (33);
a pending owner or pending default admin gets the edges the current holder gets, `delay_seconds` 0 (32; it replaces
the former "no node, no edge": the pending holder is named by its edges, and S12a adds its node, ruling 2); a
holder equal to the node read is an incomplete read, never an edge (12); a whole-word answer is read by its first
word, `0x` on a trigger read means the function is absent, any other bad shape makes the node read `not-resolved`
with `unknown-interface` (13, 31, 33); an `RpcError` from a call read is never caught (31); what a contract is
follows from this pack's own reads (16).
"""
import hashlib
import json
import re

import graph as _graph
from keyless import is_keyless
import logsource
from classify import keccak256, sel
import sweep

ZERO = "0x" + "0" * 40
ZERO_ROLE = "0x" + "0" * 64
MAX_MEMBERS = 256        # ponytail: a role list longer than this is left as doubt, not read
MAX_ROLES = 64           # ponytail: role-admin chains past this many roles are left as doubt
SHORT_CODE = 64          # ponytail: unrecognised code this short that delegates is treated as an unread proxy
MNE, PNE = "members-not-enumerable", "power-not-established"
UPGRADED = "0x" + keccak256(b"Upgraded(address)").hex()
BEACON_UPGRADED = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
HAS_ROLE = "hasRole(bytes32,address)"
_BASIS_OF = {"simulated-call": "simulated", "slot": "standard", "code-hash": "standard", "registry-link": "standard",
             "getter": "default", "role-check": "default"}
_CLONES = ((re.compile(r"363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3"), "eip-1167"),
           (re.compile(r"365f5f375f5f365f73([0-9a-f]{40})5af43d5f5f3e5f3d91602a57fd5bf3"), "eip-7511"))
P25_GETTERS = ("pauser()", "blacklister()", "pauseGuardian()", "guardian()", "emergency_admin()",
               "assetProtectionRole()")
P26_GETTERS = ("masterMinter()", "supplyController()", "minter()")


def _absent(r):
    """A revert, or `0x` (a fallback that does not revert): the function is not there."""
    return r is None or r == "0x"


def _word(r):
    """The first word of a whole-word answer (ruling 13: Solidity ignores what follows); None otherwise."""
    return r[2:66] if isinstance(r, str) and len(r) >= 66 and (len(r) - 2) % 64 == 0 \
        and re.fullmatch(r"0x[0-9a-fA-F]*", r) else None


def _address(r):
    w = _word(r)
    return "0x" + w[24:].lower() if w is not None and int(w[:24], 16) == 0 else None


def _uint(r):
    w = _word(r)
    return int(w, 16) if w is not None else None


def _bool(r):
    w = _word(r)
    return {0: False, 1: True}.get(int(w, 16)) if w is not None else None


def _address_list(r):
    """ABI `address[]`, bounds-checked against the bytes returned before anything is allocated; None if malformed."""
    if not isinstance(r, str) or not re.fullmatch(r"0x([0-9a-fA-F]{64})+", r) or len(r) < 130:
        return None
    count = (len(r) - 2) // 64
    word = lambda i: r[2 + 64 * i: 66 + 64 * i]   # noqa: E731
    off = int(word(0), 16)
    if off % 32 or off // 32 >= count:
        return None
    start = off // 32
    n = int(word(start), 16)
    if n > count - start - 1:
        return None
    out = [_address("0x" + word(start + 1 + i)) for i in range(n)]
    return None if None in out else out


def _clone_target(code):
    c = code.lower()[2:]
    for rx, _ in _CLONES:
        m = rx.fullmatch(c)
        if m:
            return "0x" + m.group(1)
    return None


def _delegates_short(code):
    """Short code with a DELEGATECALL byte that is not a recognised clone (ponytail: byte scan, push data included)."""
    raw = bytes.fromhex(code[2:])
    return 0 < len(raw) <= SHORT_CODE and 0xf4 in raw and not code.lower().startswith("0xef0100")


class _Out:
    """One emission under construction, with the reads behind it as command records (index 5.6, R-DISC-12)."""

    def __init__(self, ctx):
        self.ctx, self.spec, self.block, self.pt = ctx, ctx["spec"], ctx["block"], ctx["powertest"]
        self.t = ctx["node_id"]
        self.chain_id = self.t.rsplit(":", 1)[0]
        self.rpc = "$RPC_" + self.chain_id.split(":", 1)[1]
        self.nodes, self.edges, self.records, self.requests, self.annotations = {}, {}, {}, set(), {}
        self.gated, self.cache, self.doubt = {}, {}, set()

    def nid(self, addr):
        return addr if ":" in addr else self.chain_id + ":" + addr.lower()

    def bare(self, x):
        return x.rsplit(":", 1)[-1].lower()

    def record(self, argv, result, supports=()):
        rid = "g-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
        rec = self.records.setdefault(rid, {"id": rid, "chain": self.chain_id, "argv": argv, "output": result or "",
                                            "outcome": "revert" if result is None else "absent"
                                            if result in ("0x", "") else "value",
                                            "compare": "revert" if result is None else "exact", "supports": []})
        rec["supports"] = sorted(set(rec["supports"]) | set(supports))
        return rid

    def read(self, at, signature, *args):
        """eth_call at the block from no sender -> (answer or None for a revert, record id). RpcError passes."""
        at, args = self.bare(at), [self.bare(a) if isinstance(a, str) and ":" in a else str(a) for a in args]
        key = (at, signature, tuple(args))
        if key not in self.cache:
            r = self.pt._answer(self.ctx["chain"].send([("eth_call", [{"to": at, "data": self.pt._encode(signature, args)},
                                                                      hex(self.block)])])[0])
            argv = ["cast", "call", at, signature, *args, "-b", str(self.block), "-r", self.rpc]
            self.cache[key] = (r, self.record(argv, r))
        return self.cache[key]

    def code(self, at, null=False):
        """T's code, `0x` for none; with `null`, a null answer (a failed read) comes back as None."""
        c = self.pt._answer(self.ctx["chain"].send([("eth_getCode", [self.bare(at), hex(self.block)])])[0])
        self.record(["cast", "code", self.bare(at), "-b", str(self.block), "-r", self.rpc], c or "0x")
        return c if null else c or "0x"

    def slot(self, at, slot):
        """eth_getStorageAt at the block, the answer as given (None for null), recorded. RpcError passes."""
        w = self.pt._answer(self.ctx["chain"].send([("eth_getStorageAt", [self.bare(at), slot, hex(self.block)])])[0])
        self.record(["cast", "storage", self.bare(at), slot, "-b", str(self.block), "-r", self.rpc], w or "0x")
        return w

    def node_of(self, node_id):
        if node_id in self.nodes:
            return self.nodes[node_id]
        return next((n for n in self.ctx["graph"].get("nodes", []) if n["id"] == node_id), {})

    def _getter_power(self, signature):
        """The probe-list power of a getter hit (plain entry: timelocks are excluded by reads, ruling 16)."""
        chosen = [g for g in self.spec["probes"]["getters"] if g["signature"] == signature and not g.get("flavour")
                  and "contract" in g["node_kinds"]]
        if not chosen or any(g["probe"] == "field" for g in chosen):
            return None
        return chosen[0]["default_power"]

    def getter(self, at, signature, required=False):
        """A getter that answers one address. A probe-list edge probe gets its default edge (CS 2.3). An answer of
        the wrong shape, a self-reference, or (when `required`) an absent answer leave `at` not resolved."""
        r, rid = self.read(at, signature)
        if _absent(r):
            if required:
                self.doubt.add(self.nid(at))
            return None
        holder = _address(r)
        if holder is None or self.nid(holder) == self.nid(at):     # rulings 13, 12
            self.doubt.add(self.nid(at))
            return None
        if is_keyless(holder):                  # R2-FLOOR F3 (zero: no holder set)
            if holder != ZERO:
                self.pt.keyless_note(self.annotations, self.nid(at), signature, holder)
            return None
        power = self._getter_power(signature)
        if power:
            self.edge(self.nid(holder), self.nid(at), power,
                      {"kind": "getter", "at": self.nid(at), "signature": signature, "value": holder}, signature, rid)
        return holder

    def edge(self, frm, to, power, item, via, rid=None):
        eid = _graph.edge_id(frm, to, power)
        e = self.edges.setdefault(eid, {"id": eid, "from": frm, "to": to, "power": power, "via": [],
                                        "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                                        "bound": None, "power_basis": "default", "evidence": [],
                                        "status": "asserted"})
        if item and item not in e["evidence"]:
            e["evidence"].append(item)
        if via not in e["via"]:
            e["via"].append(via)
        if rid:
            self.records[rid]["supports"] = sorted(set(self.records[rid]["supports"]) | {eid})
        return e

    def gate(self, node_id, power, code=MNE):
        g = self.gated.setdefault(node_id, [])
        if {"power": power, "code": code} not in g:
            g.append({"power": power, "code": code})

    def simulate(self, at, holders):
        """CS 2.2 by `powertest.test_powers` on `at`, the holders among the senders; keeps the holders' edges."""
        if not holders:
            return
        g = dict(self.ctx["graph"], edges=list(self.ctx["graph"].get("edges", [])) + list(self.edges.values()))
        res = self.pt.test_powers(self.ctx["chain"], g, at, self.spec, self.block, self.ctx["block_hash"],
                                  extra_senders=sorted(holders))
        ids = {self.nid(h) for h in holders}
        kept = {e["id"] for e in res["edges"] if e["from"] in ids}
        for e in res["edges"]:
            if e["id"] in kept:
                self.edges[e["id"]] = e
        for rec in res["evidence"]:
            if set(rec["supports"]) <= kept:
                self.records[rec["id"]] = rec

    def candidates(self):
        """Addresses to try a membership read on: the row's candidates and every node already in the graph."""
        found = set(self.ctx.get("candidates") or ()) | {n["id"] for n in self.ctx["graph"].get("nodes", [])}
        out = {self.bare(c) for c in found if isinstance(c, str)
               and (":" not in c or c.rsplit(":", 1)[0] == self.chain_id)}
        return sorted(c for c in out if re.fullmatch(r"0x[0-9a-f]{40}", c) and c != ZERO and c != self.bare(self.t))

    def not_resolved(self, node_id=None):
        self.doubt.add(node_id or self.t)
        return self.done()

    def is_timelock(self):
        """Ruling 16: by this pack's reads at the block, not by the graph's kind."""
        return any(_word(self.read(self.t, s)[0]) is not None for s in ("getMinDelay()", "executionDelay()"))

    def done(self):
        for nid in sorted(self.doubt):
            base = dict(self.node_of(nid)) or {"id": nid, "kind": "contract", "label": None, "proxy": None}
            reasons = list(base.get("reasons") or [])
            if {"code": "unknown-interface"} not in reasons:
                reasons.append({"code": "unknown-interface"})
            base.update(status="not-resolved", reasons=reasons)
            self.nodes[nid] = base
        nodes = {n["id"]: n for n in self.ctx["graph"].get("nodes", [])}
        nodes.update(self.nodes)
        counted = {e["id"] for e in self.ctx["graph"].get("edges", []) if e.get("status") == "established"}
        for e in self.edges.values():          # rulings 16, 20: status and basis from the items that fit
            given = {_BASIS_OF[x["kind"]] for x in e["evidence"] if x["kind"] in _BASIS_OF
                     and _graph.fits(x, e, nodes, self.spec, False)}
            e["status"] = "established" if given else "asserted"
            e["power_basis"] = next(b for b in ("simulated", "standard", "default") if b in given or b == "default")
            if e["status"] == "asserted" and e["id"] not in counted:
                self.gate(e["to"], e["power"], PNE)        # ruling 28: an asserted edge is doubt
        return {"nodes": [self.nodes[k] for k in sorted(self.nodes)],
                "edges": [self.edges[k] for k in sorted(self.edges)],
                "annotations": self.annotations, "gated_powers": self.gated,
                "evidence": [self.records[k] for k in sorted(self.records)],
                "requests": sorted(self.requests)}


def _pending(out, signature, current_powers, annotation):
    """Ruling 32: a non-zero pending holder that is not T gets the current holder's powers on T, delay 0, by its own
    getter item (asserted until Q-10 lists the getter, so each power is also gated by ruling 28)."""
    r, rid = out.read(out.t, signature)
    if _absent(r):
        return False
    p = _address(r)
    if p is None or out.nid(p) == out.t:
        out.doubt.add(out.t)                    # rulings 13, 12
        return True
    if is_keyless(p):                           # R2-FLOOR F3 (zero: nothing pending)
        if p != ZERO:
            out.pt.keyless_note(out.annotations, out.t, signature, p)
        return True
    out.annotations.setdefault(out.t, {})[annotation] = out.nid(p)
    item = {"kind": "getter", "at": out.t, "signature": signature, "value": p}
    for power in sorted(current_powers):
        out.edge(out.nid(p), out.t, power, item, signature, rid)
    return True


# ---------------------------------------------------------------- pattern 9

def pattern_9(ctx):
    """Ownable, two-step. Trigger: `pendingOwner()` answers an address (`0x` or a revert: absent). owner -> T default
    (+ simulated powers); the pending owner gets the same powers (ruling 32) and the `pending_owner` annotation."""
    out = _Out(ctx)
    r = out.read(out.t, "pendingOwner()")[0]
    if _absent(r):
        return None
    if _address(r) is None:
        return out.not_resolved()
    if out.is_timelock():
        return None                             # pattern 8's
    owner = out.getter(out.t, "owner()", required=True)
    out.simulate(out.t, [owner] if owner else [])
    powers = {out._getter_power("owner()")} | {e["power"] for e in out.edges.values()
                                               if owner and e["from"] == out.nid(owner) and e["to"] == out.t}
    _pending(out, "pendingOwner()", powers, "pending_owner")
    out.requests.add("Q-10")                    # pendingOwner() is not in probes.json (index 5.4 C)
    return out.done()


# ---------------------------------------------------------------- patterns 21, 22, 23

def _roles(out):
    """{role id: power} for T: listed roles whose plain entry is an edge probe (CS 2.3; timelocks are excluded by
    reads, ruling 16), and the roles of T's `roles` field (R-DISC-13); an unlisted id is asked for (Q-10)."""
    roles = {}
    for rid in sorted({r["role"] for r in out.spec["probes"]["roles"]}):
        entries = [r for r in out.spec["probes"]["roles"] if r["role"] == rid and "contract" in r["node_kinds"]]
        if entries and not any(r["probe"] == "field" for r in entries):
            roles[rid] = entries[0]["default_power"]
    for r in out.node_of(out.t).get("roles") or []:
        if isinstance(r.get("role"), str) and re.fullmatch(r"0x[0-9a-f]{64}", r["role"]) and r["role"] not in roles:
            roles[r["role"]] = r["power"]
    return roles


def _holder(out, role, power, member):
    item = {"kind": "role-check", "at": out.t, "role": role, "signature": HAS_ROLE}
    out.edge(out.nid(member), out.t, power, item, HAS_ROLE, out.read(out.t, HAS_ROLE, role, member)[1])


def _list21(out, role):
    r, _ = out.read(out.t, "getRoleMemberCount(bytes32)", role)
    if r is None:
        return [], False
    n = _uint(r)
    if n is None:
        return None
    if n > MAX_MEMBERS:
        return [], False
    members = []
    for i in range(n):
        m = _address(out.read(out.t, "getRoleMember(bytes32,uint256)", role, i)[0])
        if m is None:
            return None
        members.append(m)
    return members, True


def _list22(out, role):
    r, _ = out.read(out.t, "getRoleMembers(bytes32)", role)
    if r is None:
        return [], False
    members = _address_list(r)
    if members is None:
        return None
    if len(members) > MAX_MEMBERS:
        return [], False
    return members, True


def _no_upgrade(out, deploy):
    """R-LOG-4 (rulings 17, 22, 25): no Upgraded/BeaconUpgraded log after deployment, at most one at it."""
    seen = 0
    for topic in (UPGRADED, BEACON_UPGRADED):
        try:
            entries, cov = out.ctx["logs"].get(out.bare(out.t), [topic], deploy, out.block)
        except (logsource.LogError, ValueError):
            return False                        # a log-source fault (ruling 25); RpcError propagates (31)
        out.record(["cast", "logs", "--from-block", str(deploy), "--to-block", str(out.block), "--address",
                    out.bare(out.t), topic, "-r", out.rpc], json.dumps({"ranges": cov, "entries": len(entries)}))
        seen += len(entries)
        if not logsource.complete(cov, deploy, out.block) or any(e["block"] != deploy for e in entries):
            return False
    return seen <= 1


def _logs23(out, role, state):
    """Pattern 23: RoleGranted nominees confirmed by hasRole (enumerate_role), then the candidates. A candidate
    confirmed without a grant log, or an unclear check, makes the list incomplete (ruling 26). -> (members, complete,
    fault)."""
    members, complete, fault = [], False, False
    if out.ctx.get("logs") is not None:
        try:
            res = logsource.enumerate_role(out.ctx["chain"], out.ctx["logs"], out.bare(out.t), role, out.block)
        except logsource.LogError:
            res, fault = None, True             # ruling 17: a log fault is doubt for that role
        if res:
            members, complete = list(res["members"]), res["complete"]
            cov = res["coverage"]
            start = cov["ranges"][0][0] if cov["ranges"] else out.block
            out.record(["cast", "logs", "--from-block", str(start), "--to-block", str(out.block), "--address",
                        out.bare(out.t), logsource.ROLE_GRANTED, role, "-r", out.rpc], json.dumps(cov))
            if complete:
                if "upgrade_ok" not in state:
                    state["upgrade_ok"] = _no_upgrade(out, cov["deployment"][0])
                complete = state["upgrade_ok"]
    for c in out.candidates():
        if c in members:
            continue
        b = _bool(out.read(out.t, HAS_ROLE, role, c)[0])
        if b is None:
            fault, complete = True, False
        elif b:
            members.append(c)
            complete = False
    return members, complete, fault


def _role_pattern(out, form):
    """Common part of 21, 22, 23: holders per role, role admins to a fixed point (ruling 33), the pending default
    admin (ruling 32), simulated powers from every holder."""
    roles = _roles(out)
    known = {r.get("role") for r in out.node_of(out.t).get("roles") or []}
    admin_only, seen, queue, holders, state = set(), set(), sorted(roles), set(), {}
    admins, held, faulty = {}, {}, set()     # ruling 33: every admin role's holders also get grant-roles
    while queue:
        role = queue.pop(0)
        if role in seen:
            continue
        seen.add(role)
        power = roles[role]
        if _bool(out.read(out.t, HAS_ROLE, role, out.pt.CONTRAST)[0]):
            return out.not_resolved()           # ruling 26: true for anyone proves nothing
        if form == 23:
            members, complete, fault = _logs23(out, role, state)
            confirmed = True
        else:
            got = (_list21 if form == 21 else _list22)(out, role)
            if got is None:
                return out.not_resolved()       # ruling 13, Review Focus 2
            (members, complete), fault, confirmed = got, False, False
        found = odd = False
        for m in members:
            if m == ZERO or out.nid(m) == out.t:
                complete, odd = False, True                      # rulings 12, 13: an incomplete read
                continue
            if confirmed or _bool(out.read(out.t, HAS_ROLE, role, m)[0]):
                _holder(out, role, power, m)
                held.setdefault(role, []).append(m)
                holders.add(m)
                found = True
            else:
                complete = False                # listed but not confirmed at the block
        if form != 23:
            fault = not complete
        elif odd or (not complete and (found or role in known or role in admin_only)):
            fault = True
        if fault:
            faulty.add(role)
            out.gate(out.t, "grant-roles", PNE) if role in admin_only else out.gate(out.t, power)
        a, arid = out.read(out.t, "getRoleAdmin(bytes32)", role)
        a = _word(a)
        if a is None:
            out.gate(out.t, "grant-roles", PNE)  # the admin role cannot be read (ruling 33)
            continue
        admins.setdefault("0x" + a.lower(), arid)
        if "0x" + a.lower() not in roles:
            if len(roles) >= MAX_ROLES:
                out.gate(out.t, "grant-roles", PNE)
            else:
                roles["0x" + a.lower()] = "grant-roles"
                admin_only.add("0x" + a.lower())
                queue.append("0x" + a.lower())
    for role in sorted(set(admins) & seen):
        if roles[role] != "grant-roles":    # the role-check item gives the role's own power (ruling 10): the
            item = {"kind": "getter", "at": out.t, "signature": "getRoleAdmin(bytes32)", "value": role}
            for m in held.get(role, []):    # admin read names the power; asserted until Q-10 lists it
                out.edge(out.nid(m), out.t, "grant-roles", item, "getRoleAdmin(bytes32)", admins[role])
        if role in faulty:
            out.gate(out.t, "grant-roles", PNE)
    _pending(out, "pendingDefaultAdmin()", {roles[ZERO_ROLE]}, "pending_admin")
    out.simulate(out.t, holders)
    out.requests.add("Q-10")                    # the enumeration and admin reads are not in probes.json
    return out.done()


def pattern_21(ctx):
    """AccessControl, enumerable. Trigger: `getRoleMemberCount(0x00..)` decodes as a number (ruling 33)."""
    out = _Out(ctx)
    if _uint(out.read(out.t, "getRoleMemberCount(bytes32)", ZERO_ROLE)[0]) is None or out.is_timelock():
        return None
    return _role_pattern(out, 21)


def pattern_22(ctx):
    """AccessControl, array. Trigger: `getRoleMembers(0x00..)` answers something other than a revert or `0x`, and
    `getRoleMemberCount` does not decode as a number (else pattern 21). A bad list makes T not resolved."""
    out = _Out(ctx)
    if _absent(out.read(out.t, "getRoleMembers(bytes32)", ZERO_ROLE)[0]) or \
            _uint(out.read(out.t, "getRoleMemberCount(bytes32)", ZERO_ROLE)[0]) is not None or out.is_timelock():
        return None
    return _role_pattern(out, 22)


def pattern_23(ctx):
    """AccessControl, not enumerable. Trigger: `hasRole(0x00.., 0x00..)` answers a bool, the count does not decode
    as a number and `getRoleMembers` does not decode as an address list (ruling 33)."""
    out = _Out(ctx)
    if _bool(out.read(out.t, HAS_ROLE, ZERO_ROLE, ZERO)[0]) is None or \
            _uint(out.read(out.t, "getRoleMemberCount(bytes32)", ZERO_ROLE)[0]) is not None or \
            _address_list(out.read(out.t, "getRoleMembers(bytes32)", ZERO_ROLE)[0]) is not None or out.is_timelock():
        return None
    return _role_pattern(out, 23)


# ---------------------------------------------------------------- pattern 25 (not the pausing manager)

def pattern_25(ctx):
    """Pausers, blacklisters and guardians. Getter holders -> T default + simulated `pause`/`freeze`; a registry of
    registry-links.json -> T by `registry-link` (CS 3.3); its holders: `guardian()` on a superchain config,
    `isPauser(address)` on a pauser registry over candidates (a mapping: {pause, members-not-enumerable} on it).
    A later-hop read that reverts or answers a bad shape leaves the registry not resolved (ruling 31)."""
    out = _Out(ctx)
    holders = {h for h in (out.getter(out.t, s) for s in P25_GETTERS) if h}
    hit = bool(holders)
    for link in ctx["spec"]["registry_links"]["items"]:
        reg = out.getter(out.t, link["getter"])
        if not reg:
            continue
        hit, rid = True, out.nid(reg)
        out.edge(rid, out.t, link["power"], {"kind": "registry-link", "at": out.t, "getter": link["getter"],
                                             "registry": rid, "registry_power": link["registry_power"]},
                 link["getter"], out.read(out.t, link["getter"])[1])
        if link["getter"] == "superchainConfig()":
            g = out.getter(reg, "guardian()", required=True)
            out.simulate(rid, [g] if g else [])
        elif link["getter"] == "pauserRegistry()":
            out.gate(rid, link["registry_power"])
            if _bool(out.read(reg, "isPauser(address)", out.pt.CONTRAST)[0]):
                out.doubt.add(rid)                      # ruling 26
                continue
            for c in out.candidates():
                if c == reg:
                    continue
                r, rec = out.read(reg, "isPauser(address)", c)
                b = _bool(r)
                if b is None:
                    out.doubt.add(rid)                  # ruling 31: the registry's own bad answer
                elif b:
                    item = {"kind": "role-check", "at": rid, "role": "isPauser(address)",
                            "signature": "isPauser(address)"}
                    out.edge(out.nid(c), rid, link["registry_power"], item, "isPauser(address)", rec)
                    holders.add(c)
    if not (hit or out.doubt):
        return None
    out.simulate(out.t, holders)
    return out.done()


# ---------------------------------------------------------------- pattern 26

def _logic_minter(out, code):
    """R-1 behind a proxy, by reads of T alone: the logic is a clone's target, else the first non-zero implementation
    slot (as powertest._implementation, the sweep's, finds it). False (gate `mint`) when the logic's code holds the
    isMinter selector, None otherwise. Doubt: a slot answer that is null or not one address word, a logic code answer
    null or odd, T's code delegating with no logic found, or a second hop (a logic with no code, a clone, short
    delegating code, an EIP-7702 delegation, T itself). ponytail: one hop, and an EIP-1967 beacon is left as doubt
    by the delegating rule (the sweep doubts such a row anyway: no implementation slot, delegating code); follow the
    beacon if beacon proxies should resolve."""
    logic = _clone_target(code)
    for s in [] if logic else [s for s in out.spec["probes"]["slot_reads"] if s.get("field") == "proxy"]:
        w = out.slot(out.t, s["slot"])
        if w is None or not re.fullmatch(r"0x0{24}[0-9a-fA-F]{40}", w):
            out.doubt.add(out.t)
            return None
        if int(w, 16):
            logic = "0x" + w[-40:].lower()
            break
    if logic is None:
        if sweep._delegates(bytes.fromhex(code[2:])):
            out.doubt.add(out.t)
        return None
    lcode = out.code(logic, null=True)
    if lcode is None or len(lcode) % 2:
        out.doubt.add(out.t)
        return None
    if sel("isMinter(address)") in sweep._wide(bytes.fromhex(lcode[2:])):
        return False
    # a second hop (pattern 35's shapes; not plain _delegates: every UUPS logic holds a DELEGATECALL) is doubt
    if lcode == "0x" or _clone_target(lcode) or _delegates_short(lcode) or lcode.lower().startswith("0xef0100") \
            or logic == out.bare(out.t):
        out.doubt.add(out.t)
    return None


def pattern_26(ctx):
    """Minters. Getter holders (`masterMinter()`, `supplyController()`, `minter()`) get their probe's default edge
    (pack ruling 3); a minter found by `isMinter(address)` holds `mint` only by a simulated `mint` (R-DISC-6),
    `bound` = `minterAllowance`. The minter mapping cannot be read to the end: {mint, members-not-enumerable}.
    MINTER_ROLE holders are patterns 21 to 23's."""
    out = _Out(ctx)
    holders = {h for h in (out.getter(out.t, s) for s in P26_GETTERS) if h}
    hit, minters = bool(holders), []
    # ROW-INDEP R3: the mapping's own trigger, asked with the contrast, so the gate never depends on which
    # candidates the graph holds; true for the contrast proves nothing (ruling 26)
    r = out.read(out.t, "isMinter(address)", out.pt.CONTRAST)[0]
    b = _bool(r)
    if b is None and not _absent(r):
        out.doubt.add(out.t)                            # ruling 13
    if b is None:
        # ROW-INDEP R-1: no clean false (a revert for non-minters, say), so the code that serves T decides: the
        # selector in a PUSH of T's code, or of its logic (_logic_minter), gates `mint`; a null code answer is doubt
        # (an RpcError passes: read-failed)
        code = out.code(out.t, null=True)
        if code is None or len(code) % 2:
            out.doubt.add(out.t)
        elif sel("isMinter(address)") in sweep._wide(bytes.fromhex(code[2:])):
            b = False                                   # the mapping is there: gate it as an answer would
        else:
            b = _logic_minter(out, code)
    if b is not None:
        hit = True
        out.gate(out.t, "mint")
        out.requests.add("Q-10")
    if b:
        return out.not_resolved()                       # ruling 26
    for c in out.candidates():
        r = out.read(out.t, "isMinter(address)", c)[0]
        b = _bool(r)
        if b is None and not _absent(r):
            out.doubt.add(out.t)                        # ruling 13
        if b is not None:
            hit = True
            out.gate(out.t, "mint")
            out.requests.add("Q-10")
        if b:
            minters.append(c)
    if not (hit or out.doubt):
        return None
    out.simulate(out.t, holders | set(minters))
    for m in minters:
        e = out.edges.get(_graph.edge_id(out.nid(m), out.t, "mint"))
        if e:
            r, rid = out.read(out.t, "minterAllowance(address)", m)
            amount = _uint(r)
            if amount is not None:
                e["bound"] = {"kind": "amount", "value": str(amount), "unit": "token"}
                out.records[rid]["supports"] = sorted(set(out.records[rid]["supports"]) | {e["id"]})
    return out.done()


# ---------------------------------------------------------------- pattern 35

def pattern_35(ctx):
    """Minimal proxy (EIP-1167, EIP-7511): a fixed target, not upgradeable; annotation `clone_of`. A target that is
    zero, the clone itself, empty, an EIP-7702 delegated account (its key can replace the logic), or itself a delegating proxy (a clone chain or cycle), and any other short code
    that delegates (a clone variant not confirmed from source), leave the node not resolved, never "no route"."""
    out = _Out(ctx)
    code = out.code(out.t)
    target = _clone_target(code)
    if target is None:
        if _delegates_short(code):
            return out.not_resolved()
        return None
    if target == ZERO or out.nid(target) == out.t:
        return out.not_resolved()
    tcode = out.code(target)
    if tcode == "0x" or tcode.lower().startswith("0xef0100") or _clone_target(tcode) or _delegates_short(tcode):
        return out.not_resolved()
    out.annotations[out.t] = {"clone_of": out.nid(target)}
    return out.done()


PATTERNS = {9: pattern_9, 21: pattern_21, 22: pattern_22, 23: pattern_23, 25: pattern_25, 26: pattern_26,
            35: pattern_35}
