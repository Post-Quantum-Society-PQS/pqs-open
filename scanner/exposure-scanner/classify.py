# SPDX-License-Identifier: Apache-2.0
"""Work out who controls an Ethereum address, from public chain state only.

`chain` is anything with batch(calls) -> results, where calls are (method, params)
tuples without a block tag, and an eth_call that reverted comes back as None (see rpc.Rpc).
Nothing here touches the network, so it runs offline against a fake chain in the tests.
"""

# ---------------------------------------------------------------- keccak and ABI helpers
from ecrecover import keccak256


def sel(signature):
    return "0x" + keccak256(signature.encode())[:4].hex()


def slot(label, minus=0):
    return "0x%064x" % (int.from_bytes(keccak256(label.encode()), "big") - minus)


def word(value):
    """ABI-encode one address, int or 32-byte hex string as a 64-char hex word."""
    if isinstance(value, int):
        return "%064x" % value
    return value.lower().replace("0x", "").rjust(64, "0")


def as_uint(raw):
    if not isinstance(raw, str) or len(raw) != 66:
        return None
    return int(raw, 16)


def as_address(raw):
    """A 32-byte word that plausibly holds an address; None for zero, tiny numbers or junk."""
    value = as_uint(raw)
    if value is None or value >> 160 or value < 1 << 64:
        return None
    return "0x%040x" % value


def as_addresses(raw):
    """Decode a returned address[] (first head word is its offset). None if it does not parse."""
    if not isinstance(raw, str) or len(raw) < 130:
        return None
    body = raw[2:]
    try:
        off = int(body[:64], 16) * 2
        count = int(body[off:off + 64], 16)
        if count > 200 or len(body) < off + 64 * (count + 1):
            return None
        items = [as_address("0x" + body[off + 64 * (i + 1):off + 64 * (i + 2)]) for i in range(count)]
    except ValueError:
        return None
    return None if None in items else items


def as_text(raw):
    """Decode a returned string, or a bytes32 used as a string (old tokens)."""
    if not isinstance(raw, str) or len(raw) < 66:
        return None
    body = bytes.fromhex(raw[2:])
    try:
        if len(body) >= 96 and int.from_bytes(body[:32], "big") == 32:
            size = int.from_bytes(body[32:64], "big")
            return body[64:64 + size].decode("utf-8", "replace") if size <= len(body) - 64 else None
        return body[:32].rstrip(b"\x00").decode("utf-8", "replace") or None
    except ValueError:
        return None


# ---------------------------------------------------------------- what we probe for
SLOTS = {
    "eip1967 implementation": slot("eip1967.proxy.implementation", 1),
    "eip1967 admin": slot("eip1967.proxy.admin", 1),
    "eip1967 beacon": slot("eip1967.proxy.beacon", 1),
    "oz-legacy implementation": slot("org.zeppelinos.proxy.implementation"),
    "oz-legacy admin": slot("org.zeppelinos.proxy.admin"),
    "eip1822 implementation": slot("PROXIABLE"),
}

# (role label, getter). A getter returning a non-zero address makes that address a controller.
ADDRESS_GETTERS = [
    ("owner", "owner()"), ("owner", "getOwner()"), ("admin", "admin()"), ("admin", "getAdmin()"),
    ("proxy owner (upgrade)", "proxyOwner()"),
    ("governance", "governance()"), ("governor", "governor()"), ("timelock", "timelock()"),
    ("authority", "authority()"), ("governance", "getGovernance()"),
    ("master minter", "masterMinter()"), ("minter", "minter()"),
    ("supply controller", "supplyController()"), ("ACL admin", "getACLAdmin()"),
    ("ownership admin", "ownership_admin()"), ("parameter admin", "parameter_admin()"),
    ("fee setter", "feeToSetter()"),
    ("pauser", "pauser()"), ("blacklister", "blacklister()"), ("rescuer", "rescuer()"),
    ("asset protection", "assetProtectionRole()"), ("guardian", "guardian()"),
    ("emergency admin", "emergency_admin()"),
    ("emergency activation committee", "getEmergencyActivationCommittee()"),
    ("emergency execution committee", "getEmergencyExecutionCommittee()"),
]
# Read only by Scanner(deep=True), which scan.py uses. attestation/verify.py builds a Scanner without it:
# its recorded fixtures and proof bundles hold only the reads of the rules above, and its claim 3
# compares a contract's controller list, which Safe modules and the WBTC route would extend.
DEEP_GETTERS = [("deputy", "deputy()"), ("pauser registry", "pauserRegistry()"), ("unpauser", "unpauser()"),
                ("superchain config (pause)", "superchainConfig()"),
                ("dao", "dao()"), ("emergency DAO (power not established)", "emergency_dao()")]
DEEP_OTHER = ["ADDRESSES_PROVIDER()", "members()", "factory()"]
DEEP_MEMBER_CHECKS = [("pauser", "isPauser(address)")]
DEEP_ROLE_NAMES = ["EMERGENCY_ADMIN", "POOL_ADMIN"]
GUARD_SLOT = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"  # Safe transaction guard
UNRELATED = "0x000000000000000000000000000000000000dead"  # caller with no role, for the mint simulation
# Roles that can pause, freeze or veto but not upgrade, mint or take ownership.
LIMITED_ROLES = {"pauser", "blacklister", "rescuer", "asset protection", "guardian",
                 "emergency admin", "PAUSER_ROLE", "security admin",
                 "emergency activation committee", "emergency execution committee",
                 "deputy", "pauser registry", "unpauser", "EMERGENCY_ADMIN", "superchain config (pause)",
                 "emergency DAO (power not established)"}
# Roles that give full authority over the contract they are set on. Only these are followed
# upward through an intermediate contract: holding MINTER_ROLE on a token's owner contract
# does not make you the owner. Everything else on an intermediate is reported as a lead.
FULL_ROLES = {"owner", "admin", "proxy admin (upgrade)", "beacon (upgrade)", "proxy owner (upgrade)",
              "governance", "governor", "timelock", "authority", "ownership admin", "ward", "proposer",
              "DEFAULT_ADMIN_ROLE", "TIMELOCK_ADMIN_ROLE", "PROPOSER_ROLE", "ADMIN_ROLE", "UPGRADER_ROLE",
              "proxy governor (upgrade)", "upgrade governor", "governance admin", "dao", "Safe module",
              "ACL manager"}

OTHER_GETTERS = ["getOwners()", "getThreshold()", "required()", "nonce()", "transactionCount()",
                 "getMinDelay()", "delay()", "GRACE_PERIOD()", "proxy()", "votingPeriod()",
                 "voteTime()", "token()", "hat()", "gov()", "GOV()", "kernel()",
                 "getAfterSubmitDelay()", "getAfterScheduleDelay()",
                 "implementation()", "getUpgradeActivationDelay()", "symbol()", "name()"]

ROLE_NAMES = ["DEFAULT_ADMIN_ROLE", "TIMELOCK_ADMIN_ROLE", "PROPOSER_ROLE", "EXECUTOR_ROLE",
              "ADMIN_ROLE", "UPGRADER_ROLE", "MINTER_ROLE", "PAUSER_ROLE"]


def role_id(name):
    return "0" * 64 if name == "DEFAULT_ADMIN_ROLE" else keccak256(name.encode()).hex()


# bool-or-uint f(address) membership tests that cannot be enumerated from state.
MEMBER_CHECKS = [
    ("ward", "wards(address)"), ("governor", "starknetIsGovernor(address)"),
    ("proxy governor (upgrade)", "proxyIsGovernor(address)"), ("governor", "isGovernor(address)"),
    ("upgrade governor", "isUpgradeGovernor(address)"),
    ("governance admin", "isGovernanceAdmin(address)"), ("security admin", "isSecurityAdmin(address)"),
    ("proposer", "isProposer(address)"),
]
ARAGON_APP_ROLES = ["EXECUTE_ROLE", "RUN_SCRIPT_ROLE"]
ZERO = "0x" + "0" * 40

EXPOSED = "public key exposed"
PROBABLY = "probably exposed (inferred)"
NOT_SEEN = "no public key from its own transactions"
MINIMAL_PROXY = "0x363d3d373d3d3d363d73"
EIP7702 = "0xef0100"


def call(to, signature, *args):
    return ("eth_call", [{"to": to, "data": sel(signature) + "".join(word(a) for a in args)}])


def _code(code):
    """X-NULL: an eth_getCode answer, or RpcError: null, "", a number or odd hex is a failed read, never "no code"."""
    from rpc import RpcError, _usable          # here, so classify stays import-free for its other users
    if not _usable("eth_getCode", code):
        raise RpcError("not a code answer: %r" % (code,))
    return code


def _nonce(nonce):
    """X-NULL round 2: an eth_getTransactionCount answer as an int, or RpcError: int() alone reads "0X0", " 0x0",
    "0", "+0x0" or "0x_0" as 0, a nonce never read as "never sent"."""
    from rpc import RpcError, _usable
    if not _usable("eth_getTransactionCount", nonce):
        raise RpcError("not a nonce answer: %r" % (nonce,))
    return int(nonce, 16)


def shows_key(code, nonce):
    """Do the code and nonce of an address on one chain show that its key has signed there?
    Yes for a sent transaction, and for an EIP-7702 delegation (its authorization is a signature).
    No for a contract: its nonce counts what it created, and it has no key."""
    if _code(code) == "0x":
        return nonce > 0
    return code.startswith(EIP7702)


# ---------------------------------------------------------------- resolving the control tree
class Scanner:
    """Builds the tree of controllers under an address.

    candidates: addresses taken from documentation; the scanner only ever reports one as a
    controller after confirming the role on chain (hasRole, wards, ...).
    others: {chain name: client} for the other EVM chains. One key controls the same address on
    every EVM chain, so a plain account with nothing to show on `chain` is looked up on these too.
    deep: also apply the rules added after the 6 December review (DEEP_*: mint simulation, Safe modules
    and guard, timelock executors, the WBTC mint route). Off by default; see DEEP_GETTERS.
    """

    def __init__(self, chain, candidates=(), max_depth=6, others=None, deep=False):
        self.chain, self.max_depth, self.others, self.deep = chain, max_depth, others or {}, deep
        self.candidates = [c.lower() for c in candidates]
        self.memo = {}

    def resolve(self, addr, depth=0, path=()):
        addr = addr.lower()
        if addr in path:
            return {"address": addr, "kind": "cycle"}
        if addr in self.memo:
            return self.memo[addr]
        code, nonce = self.chain.batch([("eth_getCode", [addr]), ("eth_getTransactionCount", [addr])])
        code, nonce = _code(code), _nonce(nonce)
        if code == "0x" or code.startswith(EIP7702):
            node = {"address": addr, "kind": "eoa", "nonce": nonce,
                    "exposure": EXPOSED if shows_key(code, nonce) else NOT_SEEN, "notes": []}
            if code and code.startswith(EIP7702):
                node["notes"].append("EIP-7702 delegation to 0x" + code[8:48])
            # ponytail: one request per quiet account and other chain. Batch them across accounts
            # when the table grows past two chains or a list has thousands of quiet accounts.
            for name, other in self.others.items():
                if node["exposure"] != NOT_SEEN:        # seen already: the other chains are not asked
                    break
                code, n = other.batch([("eth_getCode", [addr]), ("eth_getTransactionCount", [addr])])
                n = _nonce(n)
                if shows_key(code, n):
                    node["exposure"] = EXPOSED
                    node["notes"].append("nothing sent on this chain; the key is public on %s (%s there)" % (
                        name, "nonce %d" % n if n else "an EIP-7702 delegation"))
                elif code != "0x":
                    node["notes"].append("a contract on %s at this address; a contract shows no key" % name)
        elif depth >= self.max_depth:
            return {"address": addr, "kind": "depth-limit"}
        else:
            node = self._contract(addr, code, depth, path + (addr,))
        self.memo[addr] = node
        return node

    def _probe(self, addr):
        getters, other, checks = self.getters, OTHER_GETTERS + (DEEP_OTHER if self.deep else []), self.checks
        names = list(SLOTS) + [g for _, g in getters] + other + ["hasRole"] + [sig for _, sig in checks]
        calls = [("eth_getStorageAt", [addr, s]) for s in SLOTS.values()] \
            + [call(addr, g) for _, g in getters] + [call(addr, g) for g in other] \
            + [call(addr, "hasRole(bytes32,address)", 0, 0)] \
            + [call(addr, sig, 0) for _, sig in checks]
        if self.deep:
            names.append("signers(0)")
            calls.append(call(addr, "signers(uint256)", 0))
        return dict(zip(names, self.chain.batch(calls)))

    @property
    def getters(self):
        return ADDRESS_GETTERS + (DEEP_GETTERS if self.deep else [])

    @property
    def checks(self):
        return MEMBER_CHECKS + (DEEP_MEMBER_CHECKS if self.deep else [])

    def _contract(self, addr, code, depth, path):
        f = self._probe(addr)
        node = {"address": addr, "kind": "contract", "notes": [], "controllers": []}
        for key in ("symbol()", "name()"):
            if as_text(f[key]):
                node[key[:-2]] = as_text(f[key])
        found = []  # (role, address, inferred)

        # --- proxy patterns
        proxy = {name: as_address(f[name]) for name in SLOTS if as_address(f[name])}
        if code.startswith(MINIMAL_PROXY):
            proxy["eip1167 clone of"] = "0x" + code[22:62]
            node["notes"].append("EIP-1167 minimal proxy: fixed target, not upgradeable")
        if as_address(f["implementation()"]) and not any("implementation" in k for k in proxy):
            proxy["implementation() getter"] = as_address(f["implementation()"])
        if proxy:
            node["proxy"] = proxy
        upgraders = [(k, v) for k, v in proxy.items() if k.endswith("admin") or k.endswith("beacon")]
        for name, target in upgraders:
            found.append(("proxy admin (upgrade)" if name.endswith("admin") else "beacon (upgrade)",
                          target, False))

        # --- kinds with their own meaning
        owners = as_addresses(f["getOwners()"])
        threshold = as_uint(f["getThreshold()"]) or as_uint(f["required()"])
        bitgo = False
        if self.deep and not owners and as_address(f.get("signers(0)")):
            more = self.chain.batch([call(addr, "signers(uint256)", i) for i in (1, 2, 3)])
            if [bool(as_address(x)) for x in more] == [True, True, False]:
                # ponytail: three signers(i) is read as a BitGo-style wallet (the WBTC custodian). Its threshold,
                # 2 of 3, is the wallet's published design, not read from its code. Check the code for other wallets.
                owners, threshold = [as_address(f["signers(0)"])] + [as_address(x) for x in more[:2]], 2
                bitgo = True                      # no executed-count getter in this interface
                node["notes"].append("three signers(i): threshold 2 of 3 by the wallet's design, not checked in code")
        delay = None
        if owners and threshold:
            is_safe = bool(as_uint(f["getThreshold()"]))
            node["kind"] = "safe" if is_safe else "multisig"
            node["threshold"] = threshold
            executed = as_uint(f["nonce()"] if is_safe else f["transactionCount()"])
            if executed is None and not bitgo:    # X-02 fix round, point 4: null is not 0; as a failed own read
                from rpc import RpcError          # here, so classify stays import-free for its other users
                raise RpcError("executed count of %s not read: an owner cannot be called not seen on it" % addr)
            node["executed"] = executed or 0
            self._warm(owners)
            node["owners"] = [self._owner(o, node["executed"], depth, path) for o in owners]
            if is_safe:
                reads = [call(addr, "getModulesPaginated(address,uint256)", 1, 10)]
                if self.deep:
                    reads.append(("eth_getStorageAt", [addr, GUARD_SLOT]))
                got = self.chain.batch(reads)
                mods = as_addresses(got[0])
                if mods:
                    node["modules"] = mods
                    node["notes"].append("Safe has enabled module(s) %s: a module can execute without owner "
                                         "signatures (%s)" % (", ".join(mods), "followed as a controller of the Safe"
                                                              if self.deep else "not followed"))
                if self.deep and as_address(got[1]):
                    node["guard"] = as_address(got[1])
                    node["notes"].append("transaction guard %s set; what it allows was not read" % node["guard"])
                if self.deep and mods:
                    self._warm(mods)
                    node["controllers"] = [{"roles": ["Safe module"], "inferred": False,
                                            "node": self.resolve(m, depth + 1, path)} for m in mods]
            return node
        if as_uint(f["votingPeriod()"]) is not None:
            node.update(kind="governor", detail="governor contract (votingPeriod)")
        elif as_uint(f["voteTime()"]) is not None and as_address(f["token()"]):
            node.update(kind="governor", detail="Aragon voting app")
        elif as_uint(f["hat()"]) is not None and (as_address(f["gov()"]) or as_address(f["GOV()"])):
            node.update(kind="governor", detail="DSChief-style approval voting")
        if node["kind"] == "governor":
            token = as_address(f["token()"]) or as_address(f["gov()"]) or as_address(f["GOV()"])
            if token:
                node["vote_token"] = token
            return node
        if as_uint(f["getMinDelay()"]) is not None:
            delay, node["detail"] = as_uint(f["getMinDelay()"]), "OpenZeppelin TimelockController"
        elif as_uint(f["delay()"]) is not None and as_uint(f["GRACE_PERIOD()"]) is not None:
            delay, node["detail"] = as_uint(f["delay()"]), "Compound-style Timelock"
        elif as_uint(f["delay()"]) is not None and as_address(f["proxy()"]) \
                and as_uint(f["authority()"]) is not None:
            delay, node["detail"] = as_uint(f["delay()"]), "DSPause"
        elif as_uint(f["getAfterSubmitDelay()"]) is not None and as_uint(f["getAfterScheduleDelay()"]) is not None:
            delay = as_uint(f["getAfterSubmitDelay()"]) + as_uint(f["getAfterScheduleDelay()"])
            node["detail"] = "emergency-protected timelock, submit + schedule delays"
        if delay is not None:
            node.update(kind="timelock", delay_hours=round(delay / 3600, 2))
        elif as_uint(f["getUpgradeActivationDelay()"]):
            node["upgrade_delay_hours"] = round(as_uint(f["getUpgradeActivationDelay()"]) / 3600, 2)

        # --- controllers named by getters
        for role, getter in self.getters:
            if as_address(f[getter]):
                found.append((role, as_address(f[getter]), False))

        # --- role members
        if as_uint(f["hasRole"]) in (0, 1):
            found += self._access_control(addr, node)
        present = [(role, sig) for role, sig in self.checks if as_uint(f[sig]) is not None]
        if present:
            pairs = [(role, sig, c) for role, sig in present for c in self.candidates]
            hits = self.chain.batch([call(addr, sig, c) for _, sig, c in pairs])
            found += [(role, c, False) for (role, _, c), hit in zip(pairs, hits) if as_uint(hit)]
            node["notes"].append("%s: members cannot be listed from state; only documented "
                                 "candidates were checked" % ", ".join(sig for _, sig in present))
        if as_address(f["kernel()"]):
            found += self._aragon(addr, as_address(f["kernel()"]), node)
        if self.deep and as_address(f["ADDRESSES_PROVIDER()"]):    # Aave v3: roles live in the ACL manager
            acl = as_address(self.chain.batch([call(as_address(f["ADDRESSES_PROVIDER()"]), "getACLManager()")])[0])
            if acl:
                found.append(("ACL manager", acl, False))

        if proxy and not upgraders and "eip1167 clone of" not in proxy:
            node["notes"].append("implementation set but no admin slot: the upgrade right is decided "
                                 "inside the implementation (UUPS style) or by an immutable admin; "
                                 "owner or role holders are the likely upgraders (inferred)")

        # --- merge by address, drop self references, recurse
        merged = {}
        for role, target, inferred in found:
            if target in (addr, ZERO):
                continue
            entry = merged.setdefault(target, {"roles": [], "inferred": True})
            if role not in entry["roles"]:
                entry["roles"].append(role)
            entry["inferred"] = entry["inferred"] and inferred
        if node["kind"] == "timelock" and self.deep and as_uint(f["hasRole"]) in (0, 1):
            # a queued call runs only when an executor runs it: keep who can (see cost())
            executors = [t for t, e in merged.items() if "EXECUTOR_ROLE" in e["roles"]]
            node["executor_open"] = as_uint(self.chain.batch(
                [call(addr, "hasRole(bytes32,address)", role_id("EXECUTOR_ROLE"), ZERO)])[0]) == 1
            self._warm(executors)
            node["executors"] = [self.resolve(t, depth + 1, path) for t in executors]
        if node["kind"] == "timelock":  # executors only run what proposers queued
            merged = {t: e for t, e in merged.items() if e["roles"] != ["EXECUTOR_ROLE"]}
        self._warm(merged)
        mint = self._mint_check(addr, [t for t, e in merged.items() if "MINTER_ROLE" in e["roles"]]) \
            if self.deep and depth else {}
        for target, entry in merged.items():
            ctl = {"roles": entry["roles"], "inferred": entry["inferred"], "node": self.resolve(target, depth + 1, path)}
            if target in mint:
                ctl[mint[target][0]] = mint[target][1]
            node["controllers"].append(ctl)
        if self.deep and as_address(f["members()"]) and as_address(f["factory()"]):
            self._wbtc(node, as_address(f["members()"]), as_address(f["factory()"]), depth, path)
        return node

    def _mint_check(self, addr, holders):
        """{holder: ("mint", how) or ("mint_check", why not)}. A mint role counts as a route only when a
        simulated mint(address,uint256) from the holder succeeds and the same call from UNRELATED reverts."""
        if not holders:
            return {}
        data = sel("mint(address,uint256)") + word(UNRELATED) + word(10 ** 18)
        got = self.chain.batch([("eth_call", [{"from": a, "to": addr, "data": data}]) for a in holders + [UNRELATED]])
        out = {}
        for holder, ok in zip(holders, got):
            if ok is not None and got[-1] is None:
                out[holder] = ("mint", "simulated mint(address,uint256) succeeds from the holder, reverts from %s"
                               % UNRELATED)
            else:
                out[holder] = ("mint_check", "simulated mint(address,uint256) %s" % (
                    "succeeds from an unrelated address too" if ok is not None else "reverts from the holder"))
        return out

    def _wbtc(self, node, members, factory, depth, path):
        """ponytail: WBTC's Controller only (members() and factory()). Its Factory mints when a merchant asks
        and the custodian confirms: the merchant with the fewest keys plus the custodian's keys. Taken from the
        published Factory design and the Members state; the request and confirmation were not simulated."""
        custodian, merchants = self.chain.batch([call(members, "custodian()"), call(members, "getMerchants()")])
        custodian, merchants = as_address(custodian), as_addresses(merchants)
        if not (custodian and merchants):
            node["notes"].append("members() and factory() found, but no custodian and merchant list on %s" % members)
            return
        self._warm(merchants + [custodian])
        path = path + (factory,)
        party = {"address": factory, "kind": "two-party", "controllers": [], "notes": [
            "mint: a merchant listed on %s asks the Factory, the custodian confirms" % members],
            "owners": [self.resolve(m, depth + 2, path) for m in merchants],
            "custodian": self.resolve(custodian, depth + 2, path)}
        node["controllers"].append({"roles": ["mint via Factory (merchant + custodian)"], "inferred": False,
                                    "mint": "by the Factory's design; merchant and custodian read from Members",
                                    "node": party})

    def _warm(self, addrs):
        """One batch for code and nonce of all children, so resolving each is a cache hit."""
        self.chain.batch([(m, [a]) for a in addrs for m in ("eth_getCode", "eth_getTransactionCount")])

    def _owner(self, addr, executed, depth, path):
        node = self.resolve(addr, depth + 1, path)
        if node["kind"] == "eoa" and node["exposure"] == NOT_SEEN and executed > 0:
            node = dict(node, exposure=PROBABLY, notes=node["notes"] + [
                "nonce 0, but the multisig has executed %d transaction(s); an owner who signed "
                "one off chain has a signature in calldata" % executed])
        return node

    def _access_control(self, addr, node):
        names = ROLE_NAMES + (DEEP_ROLE_NAMES if self.deep else [])
        ids = {name: role_id(name) for name in names}
        counts = self.chain.batch([call(addr, "getRoleMemberCount(bytes32)", ids[n]) for n in names])
        if as_uint(counts[0]) is not None:  # AccessControlEnumerable
            wanted = [(n, i) for n, c in zip(names, counts) for i in range(min(as_uint(c) or 0, 12))]
            members = self.chain.batch([call(addr, "getRoleMember(bytes32,uint256)", ids[n], i)
                                        for n, i in wanted])
            return [(n, as_address(m), False) for (n, _), m in zip(wanted, members) if as_address(m)]
        if self.deep:  # getRoleMembers(bytes32) without a count: one address[] per role
            lists = self.chain.batch([call(addr, "getRoleMembers(bytes32)", ids[n]) for n in names])
            if as_addresses(lists[0]) is not None:
                return [(n, a, False) for n, got in zip(names, lists) for a in as_addresses(got) or []]
        pairs = [(n, c) for n in names for c in self.candidates]
        hits = self.chain.batch([call(addr, "hasRole(bytes32,address)", ids[n], c) for n, c in pairs])
        node["notes"].append("AccessControl without enumeration: role members can only be found from "
                             "RoleGranted event logs; only documented candidates were checked")
        return [(n, c, False) for (n, c), hit in zip(pairs, hits) if as_uint(hit) == 1]

    def _aragon(self, addr, kernel, node):
        acl = as_address(self.chain.batch([call(kernel, "acl()")])[0])
        if not acl:
            return []
        node["notes"].append("Aragon app (kernel %s): rights are ACL permissions; permission "
                             "managers are read from the ACL, current holders need event logs or "
                             "documented candidates" % kernel)
        wanted = [(kernel, "APP_MANAGER_ROLE")] + [(addr, r) for r in ARAGON_APP_ROLES]
        managers = self.chain.batch([call(acl, "getPermissionManager(address,bytes32)", where,
                                          keccak256(r.encode()).hex()) for where, r in wanted])
        out = [("Aragon manager of %s%s" % (r, " on kernel (app upgrades)" if where == kernel else ""),
                as_address(m), True) for (where, r), m in zip(wanted, managers) if as_address(m)]
        pairs = [(where, r, c) for where, r in wanted for c in self.candidates]
        hits = self.chain.batch([call(acl, "hasPermission(address,address,bytes32)", c, where,
                                      keccak256(r.encode()).hex()) for where, r, c in pairs])
        return out + [("Aragon " + r, c, False) for (_, r, c), hit in zip(pairs, hits) if as_uint(hit) == 1]


# ---------------------------------------------------------------- counting keys
def limited(controller):
    """Pause/freeze/veto only. scan.py also marks a root role limited from a documented per-row override."""
    return controller.get("limited") or all(r in LIMITED_ROLES for r in controller["roles"])


def authority(controller, node):
    """Does holding this role let you act as `node`? "full", "inferred" or None (narrow role)."""
    roles = controller["roles"]
    if controller.get("mint") or any(r in FULL_ROLES or r.startswith("Aragon") for r in roles):
        # ponytail: a mint shown on a contract that controls the root is taken to mint the root token;
        # the call trace of the simulated mint is not read
        return "full"
    if "EXECUTOR_ROLE" in roles and node["kind"] != "timelock":
        return "inferred"  # by its name the role executes arbitrary calls; not checked in code
    return None


def _rank(c):
    """fewest keys first; among equals, those whose public keys are already on chain"""
    return c["keys"], c["delay_hours"], sum(leaf["exposure"] != EXPOSED for leaf in c["leaves"])


def _join(parts, route):
    """All of `parts` are needed: their keys add up."""
    return {"keys": sum(c["keys"] for c in parts), "delay_hours": max(c["delay_hours"] for c in parts),
            "leaves": [leaf for c in parts for leaf in c["leaves"]], "route": route,
            "inferred": any(c.get("inferred") for c in parts)}


def cost(node, strong_only=False, root=True, follow_limited=False):
    """The way to act as `node` with the fewest keys: {"keys", "delay_hours", "leaves", "route"} or None.

    keys counts elliptic-curve keys to forge; None means no key-only route was resolved
    (token vote, unknown contract, cycle). At the root every role counts (strong_only skips
    pause/freeze-only ones); below the root only roles with full authority are followed, and
    pause/freeze-only ones too with follow_limited. A route through such a role carries
    "limited_role", naming the outermost one.
    """
    kind = node["kind"]
    if kind == "eoa":
        return {"keys": 1, "delay_hours": 0, "leaves": [node], "route": ["EOA " + node["address"]]}
    if kind == "two-party":  # WBTC: one merchant asks, the custodian confirms (Scanner._wbtc)
        merchants = sorted((c for c in (cost(o, strong_only, False) for o in node["owners"]) if c), key=_rank)
        custodian = cost(node["custodian"], strong_only, False)
        if not (merchants and custodian):
            return None
        return _join([merchants[0], custodian], ["merchant %s + custodian %s" % (
            " -> ".join(merchants[0]["route"]), " -> ".join(custodian["route"]))])
    if kind in ("safe", "multisig"):
        known = sorted((c for c in (cost(o, strong_only, False) for o in node["owners"]) if c), key=_rank)
        known = known[:node["threshold"]]
        best = None
        if len(known) == node["threshold"]:
            label = "%d-of-%d %s %s" % (node["threshold"], len(node["owners"]), kind, node["address"])
            inner = [" -> ".join(c["route"]) for c in known if len(c["route"]) > 1 or c["keys"] > 1]
            if inner:
                label += " (" + "; ".join(inner) + ")"
            best = _join(known, [label])
        for ctl in node.get("controllers", []):   # Safe modules (Scanner(deep=True)): a module acts as the Safe
            c = cost(ctl["node"], strong_only, False, follow_limited)
            if c and (best is None or (c["keys"], c["delay_hours"]) < (best["keys"], best["delay_hours"])):
                best = dict(c, route=["Safe %s via module" % node["address"]] + c["route"])
        return best
    if kind not in ("contract", "timelock"):
        return None
    best = None
    for ctl in node["controllers"]:
        tier = "full" if root else authority(ctl, node)
        if tier is None and follow_limited and limited(ctl):
            tier = "limited"
        if tier is None or (root and strong_only and limited(ctl)):
            continue
        c = cost(ctl["node"], strong_only, False, follow_limited)
        if c and _needs_executor(ctl, node):
            run = sorted((e for e in (cost(n, strong_only, False) for n in node["executors"]) if e), key=_rank)
            c = _join([c, run[0]], c["route"] + ["plus EXECUTOR_ROLE: " + " -> ".join(run[0]["route"])]) \
                if run else None
        if not c:
            continue
        lim = "/".join(ctl["roles"]) + ("" if root else " on " + node["address"]) if limited(ctl) \
            else c.get("limited_role")
        rank = _rank(c)[:2] + (not lim,) + _rank(c)[2:]   # at equal cost: a limited role, then public keys
        if best is None or rank < best[4]:
            best = (ctl, c, ctl["inferred"] or tier == "inferred", lim, rank)
    if best is None:
        return None
    ctl, c, inferred, lim, _ = best
    step = "/".join(ctl["roles"]) + (" [inferred]" if inferred else "") + (" [mint]" if ctl.get("mint") else "")
    # a timelock delays what its proposers queue, not its pause/veto-only roles
    own_delay = 0 if limited(ctl) else node.get("delay_hours", 0)
    out = {"keys": c["keys"], "delay_hours": c["delay_hours"] + own_delay,
           "leaves": c["leaves"], "route": [step] + c["route"],
           "inferred": inferred or c.get("inferred", False)}
    if lim:
        out["limited_role"] = lim
    return out


def _needs_executor(ctl, node):
    """A proposer's queued call runs only if someone can execute it: the proposer itself, anyone
    (EXECUTOR_ROLE held by the zero address), or an executor whose keys are added to the route.
    Only for timelocks whose executors were read (Scanner(deep=True)); an admin can grant itself the role."""
    roles = set(ctl["roles"])
    return "executors" in node and not node["executor_open"] and "PROPOSER_ROLE" in roles \
        and not roles & {"EXECUTOR_ROLE", "TIMELOCK_ADMIN_ROLE", "DEFAULT_ADMIN_ROLE"}


def leads(root, best_keys):
    """Narrow roles on intermediate contracts held by fewer keys than the counted route."""
    out = []
    for node in walk(root):
        if node is root or node["kind"] not in ("contract", "timelock"):
            continue
        for ctl in node["controllers"]:
            c = cost(ctl["node"], root=False) if authority(ctl, node) is None and not limited(ctl) else None
            if c and (best_keys is None or c["keys"] < best_keys):
                out.append({"roles": ctl["roles"], "on": node["address"], "keys": c["keys"],
                            "holder": ctl["node"]["address"]})
                if ctl.get("mint_check"):
                    out[-1]["why"] = "not counted: " + ctl["mint_check"]
    return out


def walk(node, seen=None):
    seen = set() if seen is None else seen
    if id(node) in seen:
        return
    seen.add(id(node))
    yield node
    for child in [c["node"] for c in node.get("controllers", [])] + node.get("owners", []) \
            + node.get("executors", []) + ([node["custodian"]] if node.get("custodian") else []):
        yield from walk(child, seen)


def is_unknown(node):
    return node["kind"] in ("cycle", "depth-limit") or (
        node["kind"] in ("contract", "timelock") and not node["controllers"])


def flags(nodes):
    """What may make a count too low, stated on the row."""
    out = []
    for n in nodes:
        if n.get("guard"):
            out.append("guard not read: the count may be too low (Safe %s has transaction guard %s)"
                       % (n["address"], n["guard"]))
        if n["kind"] == "safe":
            out += ["module not resolved: module %s on Safe %s" % (ctl["node"]["address"], n["address"])
                    for ctl in n["controllers"] if ctl["node"]["kind"] != "cycle"   # a cycle is counted above
                    and not cost(ctl["node"], root=False, follow_limited=True)]
    return out


def summarise(root):
    """Per-asset summary. States only what the tree shows; gaps lower the confidence."""
    anyc, strong = cost(root, follow_limited=True), cost(root, strong_only=True)
    nodes = list(walk(root))
    gaps = []
    unknown = [n for n in nodes[1:] if is_unknown(n)]
    if unknown:
        gaps.append("%d controller contract(s) not resolved: %s" % (
            len(unknown), ", ".join("%s (%s)" % (n["address"], n["kind"]) for n in unknown[:4])))
    notes = [n["address"][:10] + ": " + t for n in nodes if n["kind"] != "eoa" for t in n.get("notes", [])]
    gaps += notes
    governors = [n for n in nodes if n["kind"] == "governor"]
    delays = [n for n in nodes if n["kind"] == "timelock"]

    def describe(c):
        if not c:
            return None
        tally = {}
        for leaf in c["leaves"]:
            tally[leaf["exposure"]] = tally.get(leaf["exposure"], 0) + 1
        return {"keys": c["keys"], "delay_hours": c["delay_hours"], "route": " -> ".join(c["route"]),
                "role": c.get("limited_role") or (c["route"][0] if len(c["route"]) > 1 else "direct"),
                "exposure": tally, "inferred": c.get("inferred", False)}

    if root["kind"] == "eoa":
        headline, confidence = "single key (EOA)", "high"
    elif strong:
        headline = "%d key(s)" % strong["keys"]
        confidence = "medium" if gaps or anyc.get("inferred") else "high"
    elif governors:
        headline, confidence = "no key-only route found (token vote)", "medium" if gaps else "high"
    elif anyc:
        headline = "no upgrade route found; limited role %d key(s)" % anyc["keys"]
        confidence = "medium" if gaps or anyc.get("inferred") else "high"
    elif is_unknown(root) and not root.get("proxy"):
        headline, confidence = "no privileged controller found by the probes", "medium"
    else:
        headline, confidence = "unresolved", "low"
    return {"headline": headline, "any_role": describe(anyc), "upgrade_owner_mint": describe(strong),
            # the route with the fewest keys through a pause/freeze/veto-only role, if none without one needs as few
            "limited_role": describe(anyc) if anyc and anyc.get("limited_role") else None,
            "flags": flags(nodes),
            "leads_not_counted": leads(root, anyc["keys"] if anyc else None),
            "timelocks_in_tree": [dict({"address": n["address"], "delay_hours": n["delay_hours"]}, **(
                {"executors": [e["address"] for e in n["executors"]], "executor_open": n["executor_open"]}
                if "executors" in n else {})) for n in delays],
            "token_vote_in_tree": [n["address"] for n in governors],
            "confidence": confidence, "gaps": gaps}


# ---------------------------------------------------------------- plain words
def describe_node(node, labels=None, indent=0, roles=None, inferred=False, seen=None):
    """The control path as an indented bullet list."""
    labels, seen = labels or {}, set() if seen is None else seen
    kind, addr = node["kind"], node["address"]
    if kind == "eoa":
        what = "EOA, nonce %d, %s" % (node["nonce"], node["exposure"])
    elif kind in ("safe", "multisig"):
        what = "%s %d-of-%d, %d executed transaction(s)" % (
            "Safe" if kind == "safe" else "multisig wallet", node["threshold"], len(node["owners"]),
            node["executed"])
    elif kind == "timelock":
        what = "timelock (%s), delay %s h" % (node["detail"], node["delay_hours"])
        if "executors" in node:
            what += ", executors: %s" % ("anyone (EXECUTOR_ROLE held by the zero address)" if node["executor_open"]
                                         else ", ".join(e["address"] for e in node["executors"])
                                         or "none found among the checked candidates")
    elif kind == "two-party":
        what = "Factory mint route: one merchant plus the custodian"
    elif kind == "governor":
        what = "token-vote governance (%s)" % node["detail"]
    elif kind == "cycle":
        what = "already on this path (cycle)"
    elif kind == "depth-limit":
        what = "contract, not followed (depth limit)"
    else:
        what = "contract"
        if node.get("proxy"):
            what += ", proxy (%s)" % "; ".join("%s %s" % kv for kv in node["proxy"].items())
        if not node["controllers"]:
            what += ", no recognised control interface"
    if node.get("upgrade_delay_hours"):
        what += ", upgrade activation delay %s h" % node["upgrade_delay_hours"]
    if addr in labels:
        what += " [documented as: %s]" % labels[addr]
    head = ("%s: " % "/".join(roles) if roles else "") + "`%s` %s" % (addr, what)
    if inferred:
        head += " (inferred)"
    lines = ["  " * indent + "- " + head]
    if id(node) in seen and kind not in ("eoa", "cycle", "depth-limit"):
        return [lines[0] + " (described above)"]
    seen.add(id(node))
    for note in node.get("notes", []):
        lines.append("  " * (indent + 1) + "- note: " + note)
    for owner in node.get("owners", []):
        lines += describe_node(owner, labels, indent + 1, ["merchant" if kind == "two-party" else "owner"], False, seen)
    if node.get("custodian"):
        lines += describe_node(node["custodian"], labels, indent + 1, ["custodian"], False, seen)
    for ctl in node.get("controllers", []):
        roles = list(ctl["roles"])
        if ctl.get("mint") or ctl.get("mint_check"):
            roles[-1] += " [%s: %s]" % (("mint counted", ctl["mint"]) if ctl.get("mint") else ("mint not counted", ctl["mint_check"]))
        lines += describe_node(ctl["node"], labels, indent + 1, roles, ctl["inferred"], seen)
    for ex in node.get("executors", []):     # executor-only holders; the others are listed above
        if all(ex is not ctl["node"] for ctl in node["controllers"]):
            lines += describe_node(ex, labels, indent + 1, ["EXECUTOR_ROLE"], False, seen)
    return lines
