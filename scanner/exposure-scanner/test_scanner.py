# SPDX-License-Identifier: Apache-2.0
"""The exposure scanner's hashing, classification, review rules, values, RPC client, evidence chains, command line and
other chains (scan.py, classify.py, value.py, rpc.py), offline: python3 -m unittest. The chain is a hand-written
dictionary, no network."""
import json
import os
import tempfile
import unittest

import classify as c
from rpc import Rpc, RpcError
import value
from scan import load_list, markdown, ranked, scan


def addr(n):
    return "0x" + ("%02x" % n) * 20


def w_addr(a):
    return "0x" + c.word(a)


def w_int(n):
    return "0x" + c.word(n)


def w_list(addrs, head=0x20, extra=""):
    return "0x" + c.word(head) + extra + c.word(len(addrs)) + "".join(c.word(a) for a in addrs)


class FakeChain:
    """accounts: {address: {"code", "nonce", "storage": {slot: word}, "calls": {signature or calldata: word}}}"""

    def __init__(self, accounts):
        self.accounts = {k.lower(): v for k, v in accounts.items()}
        self.calls = 0

    def batch(self, calls):
        self.calls += 1
        out = []
        for method, params in calls:
            if method == "eth_call":
                acct = self.accounts.get(params[0]["to"], {})
                data = params[0]["data"]
                table = {(k if k.startswith("0x") else c.sel(k)): v for k, v in acct.get("calls", {}).items()}
                if "from" in params[0]:   # a simulated call answers per caller: key "<from>:<calldata>"
                    out.append(table.get(params[0]["from"] + ":" + data))
                    continue
                out.append(table.get(data, table.get(data[:10]) if len(data) == 10 else None))
                continue
            acct = self.accounts.get(params[0], {})
            if method == "eth_getBalance":
                out.append(hex(acct.get("balance", 0)))
            elif method == "eth_getCode":
                out.append(acct.get("code", "0x"))
            elif method == "eth_getTransactionCount":
                out.append(hex(acct.get("nonce", 0)))
            else:
                out.append(acct.get("storage", {}).get(params[1], "0x" + "0" * 64))
        return out


CODE = "0x6080604052"


def eoa(nonce):
    return {"nonce": nonce}


def safe(owners, threshold, executed=0):
    return {"code": CODE, "nonce": 1, "calls": {
        "getOwners()": w_list(owners), "getThreshold()": w_int(threshold), "nonce()": w_int(executed)}}


def resolve(accounts, target, candidates=()):
    root = c.Scanner(FakeChain(accounts), candidates).resolve(target)
    return root, c.summarise(root)


class Hashing(unittest.TestCase):
    def test_keccak_and_selectors(self):
        self.assertEqual(c.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(c.sel("owner()"), "0x8da5cb5b")
        self.assertEqual(c.sel("getOwners()"), "0xa0e67e2b")
        self.assertEqual(c.sel("transfer(address,uint256)"), "0xa9059cbb")
        self.assertEqual(c.keccak256(b"a" * 200).hex(), c.keccak256(bytearray(b"a" * 200)).hex())

    def test_eip1967_slots(self):
        self.assertEqual(c.SLOTS["eip1967 implementation"],
                         "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
        self.assertEqual(c.SLOTS["eip1967 admin"],
                         "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")

    def test_decoders_reject_junk(self):
        self.assertIsNone(c.as_address("0x"))
        self.assertIsNone(c.as_address(w_int(1)))          # `true` is not an address
        self.assertIsNone(c.as_address(w_int(0)))
        self.assertEqual(c.as_address(w_addr(addr(7))), addr(7))
        self.assertIsNone(c.as_addresses("0x" + "ff" * 64))
        self.assertEqual(c.as_addresses(w_list([addr(1), addr(2)])), [addr(1), addr(2)])
        self.assertEqual(c.as_text("0x" + c.word(32) + c.word(4) + b"USDC".hex().ljust(64, "0")), "USDC")
        self.assertEqual(c.as_text("0x" + b"MKR".hex().ljust(64, "0")), "MKR")


class Classification(unittest.TestCase):
    def test_eoa_exposure_by_nonce(self):
        root, s = resolve({addr(1): eoa(5)}, addr(1))
        self.assertEqual((root["kind"], root["exposure"]), ("eoa", c.EXPOSED))
        self.assertEqual(s["any_role"]["keys"], 1)
        root, _ = resolve({}, addr(2))
        self.assertEqual(root["exposure"], c.NOT_SEEN)

    def test_eip7702_account_is_an_eoa(self):
        root, _ = resolve({addr(1): {"code": "0xef0100" + "ab" * 20, "nonce": 3}}, addr(1))
        self.assertEqual(root["kind"], "eoa")
        self.assertIn("EIP-7702", root["notes"][0])

    def test_a_key_that_signed_on_another_chain_is_exposed_on_every_chain(self):
        here = FakeChain({addr(1): eoa(0), addr(2): eoa(0), addr(3): eoa(4)})
        there = FakeChain({addr(1): eoa(6), addr(3): eoa(0)})
        resolve = lambda a, **kw: c.Scanner(here, **kw).resolve(a)
        self.assertEqual(resolve(addr(1))["exposure"], c.NOT_SEEN)                 # one client: read on one chain, as before
        node = resolve(addr(1), others={"bnb": there})
        self.assertEqual((node["nonce"], node["exposure"]), (0, c.EXPOSED))        # nonce 0 here, 6 there
        self.assertIn("the key is public on bnb (nonce 6 there)", node["notes"][0])
        self.assertEqual(resolve(addr(2), others={"bnb": there})["exposure"], c.NOT_SEEN)   # nothing on either chain
        asked = there.calls
        self.assertEqual(resolve(addr(3), others={"bnb": there})["exposure"], c.EXPOSED)
        self.assertEqual(there.calls, asked)                                       # seen here: the other chain is not asked
        # the second of two other chains decides, and the scan passes its other clients on
        node = c.Scanner(here, others={"bnb": FakeChain({}), "x": there}).resolve(addr(1))
        self.assertIn("public on x", node["notes"][0])
        rows = scan([{"name": "a", "address": addr(1)}], here, {}, log=lambda m: None, others={"bnb": there})
        self.assertEqual(rows[0]["tree"]["exposure"], c.EXPOSED)
        self.assertIn("nonce 0, public key exposed", rows[0]["path_text"][0])
        self.assertIn("also looked up on: bnb (block 7)", markdown(rows, 123, "2026-12-06 09:47", other_blocks={"bnb": 7}))

    def test_a_delegation_on_another_chain_counts_and_a_contract_there_does_not(self):
        delegated = {"code": "0xef0100" + "ab" * 20}                               # nonce 0: the code alone is the evidence
        self.assertEqual(resolve({addr(1): delegated}, addr(1))[0]["exposure"], c.EXPOSED)
        node = c.Scanner(FakeChain({}), others={"bnb": FakeChain({addr(1): delegated})}).resolve(addr(1))
        self.assertEqual(node["exposure"], c.EXPOSED)
        self.assertIn("an EIP-7702 delegation there", node["notes"][0])
        # a contract's nonce counts what it created; it is not a signature by a key
        node = c.Scanner(FakeChain({}), others={"bnb": FakeChain({addr(1): {"code": CODE, "nonce": 1}})}).resolve(addr(1))
        self.assertEqual(node["exposure"], c.NOT_SEEN)
        self.assertIn("a contract on bnb", node["notes"][0])

    def test_a_safe_owner_seen_on_another_chain_is_exposed_not_inferred(self):
        accounts = {addr(9): safe([addr(1), addr(2)], 2, executed=4)}
        root = c.Scanner(FakeChain(accounts), others={"bnb": FakeChain({addr(1): eoa(2)})}).resolve(addr(9))
        self.assertEqual([o["exposure"] for o in root["owners"]], [c.EXPOSED, c.PROBABLY])

    def test_safe_owner_with_nonce_zero_is_probably_exposed(self):
        accounts = {addr(9): safe([addr(1), addr(2), addr(3)], 2, executed=4),
                    addr(1): eoa(3), addr(2): eoa(0), addr(3): eoa(0)}
        root, s = resolve(accounts, addr(9))
        self.assertEqual((root["kind"], root["threshold"]), ("safe", 2))
        self.assertEqual([o["exposure"] for o in root["owners"]], [c.EXPOSED, c.PROBABLY, c.PROBABLY])
        self.assertEqual(s["any_role"]["keys"], 2)
        self.assertEqual(s["any_role"]["exposure"], {c.EXPOSED: 1, c.PROBABLY: 1})

    def test_unused_safe_does_not_expose_nonce_zero_owners(self):
        root, _ = resolve({addr(9): safe([addr(1)], 1, executed=0)}, addr(9))
        self.assertEqual(root["owners"][0]["exposure"], c.NOT_SEEN)

    def test_safe_module_is_reported(self):
        acct = safe([addr(1)], 1)
        acct["calls"][c.sel("getModulesPaginated(address,uint256)") + c.word(1) + c.word(10)] = \
            w_list([addr(0x55)], head=0x40, extra=c.word(1))
        root, s = resolve({addr(9): acct}, addr(9))
        self.assertEqual(root["modules"], [addr(0x55)])
        self.assertEqual(s["confidence"], "medium")

    def test_legacy_multisig(self):
        acct = {"code": CODE, "calls": {"getOwners()": w_list([addr(1), addr(2), addr(3)]),
                                        "required()": w_int(2), "transactionCount()": w_int(7)}}
        root, s = resolve({addr(9): acct, addr(1): eoa(1)}, addr(9))
        self.assertEqual((root["kind"], root["threshold"], root["executed"]), ("multisig", 2, 7))
        self.assertEqual(s["any_role"]["keys"], 2)

    def test_proxy_admin_timelock_safe_chain(self):
        proxy, padmin, lock, msig = addr(0x10), addr(0x11), addr(0x12), addr(0x13)
        accounts = {
            proxy: {"code": CODE, "storage": {c.SLOTS["eip1967 implementation"]: w_addr(addr(0x20)),
                                              c.SLOTS["eip1967 admin"]: w_addr(padmin)},
                    "calls": {"symbol()": "0x" + c.word(32) + c.word(3) + b"TKN".hex().ljust(64, "0")}},
            padmin: {"code": CODE, "calls": {"owner()": w_addr(lock)}},
            lock: {"code": CODE, "calls": {"delay()": w_int(172800), "GRACE_PERIOD()": w_int(1209600),
                                           "admin()": w_addr(msig)}},
            msig: safe([addr(1), addr(2), addr(3)], 2, executed=1),
            addr(1): eoa(1), addr(2): eoa(1), addr(3): eoa(1),
        }
        root, s = resolve(accounts, proxy)
        self.assertEqual(root["symbol"], "TKN")
        self.assertEqual(root["proxy"]["eip1967 admin"], padmin)
        self.assertEqual((s["any_role"]["keys"], s["any_role"]["delay_hours"]), (2, 48.0))
        self.assertEqual(s["timelocks_in_tree"], [{"address": lock, "delay_hours": 48.0}])
        self.assertEqual(s["confidence"], "high")
        self.assertIn("timelock", "\n".join(c.describe_node(root)))

    def test_pause_only_role_is_separated_from_upgrade(self):
        token = addr(0x10)
        accounts = {
            token: {"code": CODE, "storage": {c.SLOTS["oz-legacy implementation"]: w_addr(addr(0x20)),
                                              c.SLOTS["oz-legacy admin"]: w_addr(addr(0x13))},
                    "calls": {"pauser()": w_addr(addr(1)), "owner()": w_addr(addr(0x13))}},
            addr(0x13): safe([addr(2), addr(3), addr(4)], 3, executed=2),
            addr(1): eoa(9),
        }
        _, s = resolve(accounts, token)
        self.assertEqual(s["any_role"]["keys"], 1)
        self.assertIn("pauser", s["any_role"]["route"])
        self.assertEqual(s["upgrade_owner_mint"]["keys"], 3)

    def test_nested_safes_add_up(self):
        accounts = {addr(9): safe([addr(0x21), addr(0x22)], 2),
                    addr(0x21): safe([addr(1), addr(2), addr(3)], 2),
                    addr(0x22): safe([addr(4), addr(5), addr(6), addr(7)], 3)}
        _, s = resolve(accounts, addr(9))
        self.assertEqual(s["any_role"]["keys"], 5)

    def test_one_of_two_safe_takes_the_branch_with_fewer_keys_and_its_delay(self):
        lock = {"code": CODE, "calls": {"delay()": w_int(36000), "GRACE_PERIOD()": w_int(1),
                                        "admin()": w_addr(addr(1))}}
        accounts = {addr(9): safe([addr(0x21), addr(0x22)], 1), addr(0x21): lock,
                    addr(0x22): safe([addr(4), addr(5), addr(6)], 3), addr(1): eoa(1)}
        _, s = resolve(accounts, addr(9))
        self.assertEqual((s["any_role"]["keys"], s["any_role"]["delay_hours"]), (1, 10.0))

    def test_governor_is_a_token_vote_not_a_key_count(self):
        factory, lock, gov = addr(0x10), addr(0x11), addr(0x12)
        accounts = {
            factory: {"code": CODE, "calls": {"owner()": w_addr(lock)}},
            lock: {"code": CODE, "calls": {"delay()": w_int(172800), "GRACE_PERIOD()": w_int(1),
                                           "admin()": w_addr(gov)}},
            gov: {"code": CODE, "calls": {"votingPeriod()": w_int(40320), "admin()": w_addr(lock),
                                          "timelock()": w_addr(lock)}},
        }
        root, s = resolve(accounts, factory)
        self.assertIsNone(s["any_role"])
        self.assertEqual(s["headline"], "no key-only route found (token vote)")
        self.assertEqual(s["token_vote_in_tree"], [gov])
        self.assertEqual(s["confidence"], "high")

    def test_cycle_terminates(self):
        a, b = addr(0x10), addr(0x11)
        accounts = {a: {"code": CODE, "calls": {"owner()": w_addr(b)}},
                    b: {"code": CODE, "calls": {"owner()": w_addr(a)}}}
        root, s = resolve(accounts, a)
        self.assertEqual(root["controllers"][0]["node"]["controllers"][0]["node"]["kind"], "cycle")
        self.assertEqual((s["headline"], s["confidence"]), ("unresolved", "low"))

    def test_depth_limit(self):
        accounts = {addr(i): {"code": CODE, "calls": {"owner()": w_addr(addr(i + 1))}} for i in range(0x10, 0x20)}
        root = c.Scanner(FakeChain(accounts), max_depth=4).resolve(addr(0x10))
        kinds = [n["kind"] for n in c.walk(root)]
        self.assertEqual(kinds, ["contract"] * 4 + ["depth-limit"])

    def test_contract_with_no_interface_claims_nothing(self):
        root, s = resolve({addr(0x10): {"code": CODE}}, addr(0x10))
        self.assertEqual(s["headline"], "no privileged controller found by the probes")
        self.assertIsNone(s["any_role"])
        accounts = {addr(0x10): {"code": CODE, "calls": {"owner()": w_addr(addr(0x11))}},
                    addr(0x11): {"code": CODE}}
        _, s = resolve(accounts, addr(0x10))
        self.assertEqual((s["headline"], s["confidence"]), ("unresolved", "low"))

    def test_access_control_only_reports_confirmed_candidates(self):
        lock, holder, other = addr(0x10), addr(0x21), addr(0x22)
        proposer = c.role_id("PROPOSER_ROLE")
        executor = c.role_id("EXECUTOR_ROLE")
        has = c.sel("hasRole(bytes32,address)")
        accounts = {
            lock: {"code": CODE, "calls": {
                "getMinDelay()": w_int(86400), has + c.word(0) + c.word(0): w_int(0),
                has + proposer + c.word(holder): w_int(1), has + proposer + c.word(other): w_int(0),
                has + executor + c.word(other): w_int(1)}},
            holder: safe([addr(1), addr(2)], 2), other: eoa(4),
        }
        root, s = resolve(accounts, lock, candidates=[holder, other])
        self.assertEqual(root["kind"], "timelock")
        self.assertEqual([(x["roles"], x["node"]["address"]) for x in root["controllers"]],
                         [(["PROPOSER_ROLE"], holder)])       # executor-only holder is not a controller
        self.assertEqual((s["any_role"]["keys"], s["any_role"]["delay_hours"]), (2, 24.0))
        self.assertEqual(s["confidence"], "medium")            # other proposers may exist
        _, s = resolve(accounts, lock)                          # no candidates: nothing is claimed
        self.assertIsNone(s["any_role"])

    def test_enumerable_roles_are_listed(self):
        token = addr(0x10)
        count, member = c.sel("getRoleMemberCount(bytes32)"), c.sel("getRoleMember(bytes32,uint256)")
        calls = {c.sel("hasRole(bytes32,address)") + c.word(0) + c.word(0): w_int(0)}
        for name in c.ROLE_NAMES:
            calls[count + c.role_id(name)] = w_int(0)
        calls[count + c.role_id("DEFAULT_ADMIN_ROLE")] = w_int(1)
        calls[member + c.role_id("DEFAULT_ADMIN_ROLE") + c.word(0)] = w_addr(addr(1))
        root, s = resolve({token: {"code": CODE, "calls": calls}, addr(1): eoa(2)}, token)
        self.assertEqual(root["controllers"][0]["roles"], ["DEFAULT_ADMIN_ROLE"])
        self.assertEqual((s["any_role"]["keys"], s["confidence"]), (1, "high"))

    def test_narrow_role_on_intermediate_is_a_lead_not_a_route(self):
        token, manager = addr(0x10), addr(0x11)
        count, member = c.sel("getRoleMemberCount(bytes32)"), c.sel("getRoleMember(bytes32,uint256)")
        calls = {c.sel("hasRole(bytes32,address)") + c.word(0) + c.word(0): w_int(0)}
        for name in c.ROLE_NAMES:
            calls[count + c.role_id(name)] = w_int(1 if name in ("DEFAULT_ADMIN_ROLE", "MINTER_ROLE") else 0)
        calls[member + c.role_id("DEFAULT_ADMIN_ROLE") + c.word(0)] = w_addr(addr(0x13))
        calls[member + c.role_id("MINTER_ROLE") + c.word(0)] = w_addr(addr(1))
        accounts = {token: {"code": CODE, "calls": {"owner()": w_addr(manager)}},
                    manager: {"code": CODE, "calls": calls},
                    addr(0x13): safe([addr(2), addr(3), addr(4)], 3), addr(1): eoa(7)}
        _, s = resolve(accounts, token)
        self.assertEqual(s["any_role"]["keys"], 3)          # the minter EOA is not counted as owner
        self.assertEqual(s["leads_not_counted"], [{"roles": ["MINTER_ROLE"], "on": manager, "keys": 1,
                                                   "holder": addr(1)}])

    def test_executor_role_on_non_timelock_counts_but_is_marked_inferred(self):
        proxy, padmin, executor = addr(0x10), addr(0x11), addr(0x12)
        has = c.sel("hasRole(bytes32,address)")
        accounts = {
            proxy: {"code": CODE, "storage": {c.SLOTS["eip1967 implementation"]: w_addr(addr(0x20)),
                                              c.SLOTS["eip1967 admin"]: w_addr(padmin)}},
            padmin: {"code": CODE, "calls": {"owner()": w_addr(executor)}},
            executor: {"code": CODE, "calls": {
                has + c.word(0) + c.word(0): w_int(0),
                has + c.role_id("EXECUTOR_ROLE") + c.word(addr(0x13)): w_int(1)}},
            addr(0x13): safe([addr(1), addr(2)], 2),
        }
        _, s = resolve(accounts, proxy, candidates=[addr(0x13)])
        self.assertEqual((s["any_role"]["keys"], s["any_role"]["inferred"]), (2, True))
        self.assertEqual(s["any_role"]["role"], "proxy admin (upgrade)")
        self.assertEqual(s["confidence"], "medium")

    def test_wards_need_candidates(self):
        dai, pause_proxy = addr(0x10), addr(0x11)
        wards = c.sel("wards(address)")
        accounts = {dai: {"code": CODE, "calls": {wards + c.word(0): w_int(0),
                                                  wards + c.word(pause_proxy): w_int(1)}},
                    pause_proxy: {"code": CODE, "calls": {"owner()": w_addr(addr(1))}}, addr(1): eoa(1)}
        root, s = resolve(accounts, dai, candidates=[pause_proxy])
        self.assertEqual(root["controllers"][0]["roles"], ["ward"])
        self.assertEqual((s["any_role"]["keys"], s["confidence"]), (1, "medium"))


def deep(accounts, target, candidates=()):
    root = c.Scanner(FakeChain(accounts), candidates, deep=True).resolve(target)
    return root, c.summarise(root)


def roles_on(members):
    """An AccessControlEnumerable contract's calls: {role name: [holders]}."""
    count, member = c.sel("getRoleMemberCount(bytes32)"), c.sel("getRoleMember(bytes32,uint256)")
    calls = {c.sel("hasRole(bytes32,address)") + c.word(0) + c.word(0): w_int(0)}
    for name in c.ROLE_NAMES + c.DEEP_ROLE_NAMES:
        calls[count + c.role_id(name)] = w_int(len(members.get(name, [])))
        for i, a in enumerate(members.get(name, [])):
            calls[member + c.role_id(name) + c.word(i)] = w_addr(a)
    return calls


class ReviewRules(unittest.TestCase):
    """Rules added after the 6 December review. They apply only with Scanner(deep=True), which scan.py uses."""

    def test_a_mint_role_counts_only_when_the_simulated_mint_shows_it(self):
        token, manager, minter, other = addr(0x10), addr(0x11), addr(1), addr(2)
        mint = c.sel("mint(address,uint256)") + c.word(c.UNRELATED) + c.word(10 ** 18)
        calls = roles_on({"DEFAULT_ADMIN_ROLE": [addr(0x13)], "MINTER_ROLE": [minter]})
        calls[minter + ":" + mint] = w_int(1)                 # the holder's mint succeeds, UNRELATED's reverts
        accounts = {token: {"code": CODE, "calls": {"owner()": w_addr(manager)}},
                    manager: {"code": CODE, "calls": calls},
                    addr(0x13): safe([addr(3), addr(4), addr(5)], 3), minter: eoa(7)}
        _, s = deep(accounts, token)
        self.assertEqual(s["upgrade_owner_mint"]["keys"], 1)
        self.assertIn("MINTER_ROLE [mint] -> EOA " + minter, s["upgrade_owner_mint"]["route"])
        self.assertEqual(s["leads_not_counted"], [])
        _, old = resolve(accounts, token)                     # without deep: as before, a lead only
        self.assertEqual(old["upgrade_owner_mint"]["keys"], 3)
        # no evidence: it stays a lead, and the row says why
        for why, answers in (("reverts from the holder", {}),
                             ("succeeds from an unrelated address too", {minter: 1, c.UNRELATED: 1})):
            for a in (minter, c.UNRELATED):
                calls.pop(a + ":" + mint, None)
            calls.update({a + ":" + mint: w_int(v) for a, v in answers.items()})
            _, s = deep(accounts, token)
            self.assertEqual(s["upgrade_owner_mint"]["keys"], 3)
            self.assertEqual(s["leads_not_counted"][0]["why"], "not counted: simulated mint(address,uint256) " + why)

    def test_safe_module_acts_as_the_safe_and_a_deputy_is_pause_only(self):
        portal, admin_safe, guardian, module, deputy_key = addr(0x10), addr(0x11), addr(0x12), addr(0x55), addr(1)
        mods = c.sel("getModulesPaginated(address,uint256)") + c.word(1) + c.word(10)
        guardian_safe = safe([addr(2), addr(7)], 2)
        guardian_safe["calls"][mods] = w_list([module], head=0x40, extra=c.word(1))
        admin = safe([addr(3), addr(4), addr(5)], 3)
        admin["calls"][mods] = w_list([addr(0x56)], head=0x40, extra=c.word(1))   # a module with nothing readable
        accounts = {portal: {"code": CODE, "calls": {"owner()": w_addr(admin_safe), "guardian()": w_addr(guardian)}},
                    admin_safe: admin, guardian: guardian_safe, addr(0x56): {"code": CODE},
                    module: {"code": CODE, "calls": {"deputy()": w_addr(deputy_key)}}}
        root, s = deep(accounts, portal)
        self.assertEqual((s["limited_role"]["keys"], s["limited_role"]["role"]), (1, "guardian"))
        self.assertIn("via module", s["limited_role"]["route"])
        self.assertEqual(s["limited_role"]["exposure"], {c.NOT_SEEN: 1})
        self.assertEqual(s["upgrade_owner_mint"]["keys"], 3)   # the deputy cannot upgrade
        self.assertEqual(s["flags"], ["module not resolved: module %s on Safe %s" % (addr(0x56), admin_safe)])
        self.assertEqual(resolve(accounts, portal)[0]["controllers"][1]["node"]["controllers"], [])  # not deep: not followed
        # a bridge whose pause is read from a shared config contract: the same 1-key pause reaches it
        accounts[addr(0x30)] = {"code": CODE, "calls": {"owner()": w_addr(admin_safe), "superchainConfig()": w_addr(addr(0x31))}}
        accounts[addr(0x31)] = {"code": CODE, "calls": {"guardian()": w_addr(guardian), "owner()": w_addr(admin_safe)}}
        _, s = deep(accounts, addr(0x30))
        self.assertEqual((s["upgrade_owner_mint"]["keys"], s["limited_role"]["keys"], s["limited_role"]["role"]),
                         (3, 1, "superchain config (pause)"))

    def test_a_proposer_needs_an_executor(self):
        lock, proposer, both = addr(0x10), addr(0x21), addr(0x22)
        has = c.sel("hasRole(bytes32,address)")
        P, E = c.role_id("PROPOSER_ROLE"), c.role_id("EXECUTOR_ROLE")
        calls = {"getMinDelay()": w_int(3600), has + c.word(0) + c.word(0): w_int(0),
                 has + P + c.word(proposer): w_int(1), has + P + c.word(both): w_int(1), has + E + c.word(both): w_int(1)}
        accounts = {lock: {"code": CODE, "calls": calls},
                    proposer: safe([addr(1), addr(2)], 2), both: safe([addr(3), addr(4), addr(5)], 3)}
        root, s = deep(accounts, lock, candidates=[proposer, both])
        self.assertEqual([e["address"] for e in root["executors"]], [both])
        self.assertEqual(s["any_role"]["keys"], 3)            # the 2-key proposer alone cannot execute
        self.assertEqual(s["timelocks_in_tree"][0]["executors"], [both])
        self.assertIn("executors: " + both, "\n".join(c.describe_node(root)))
        del calls[has + E + c.word(both)]                     # nobody can execute: no route
        self.assertIsNone(deep(accounts, lock, candidates=[proposer, both])[1]["any_role"])
        calls[has + E + c.word(c.ZERO)] = w_int(1)             # open executor role: the proposer alone will do
        self.assertEqual(deep(accounts, lock, candidates=[proposer, both])[1]["any_role"]["keys"], 2)
        _, old = resolve(accounts, lock, candidates=[proposer, both])
        self.assertEqual(old["any_role"]["keys"], 2)           # without deep: as before

    def test_limited_role_override_moves_a_role_to_the_limited_column(self):
        accounts = {addr(0x10): {"code": CODE, "calls": {"admin()": w_addr(addr(0x11))}},
                    addr(0x11): safe([addr(1), addr(2)], 2, executed=3), addr(1): eoa(4), addr(2): eoa(5)}
        entry = {"name": "chain", "address": addr(0x10)}
        row, = scan([entry], FakeChain(accounts), {}, log=lambda m: None)
        self.assertEqual((row["summary"]["upgrade_owner_mint"]["keys"], row["summary"]["limited_role"]), (2, None))
        entry.update(limited_roles=["admin"], limited_roles_source="the docs say so")
        row, = scan([entry], FakeChain(accounts), {}, log=lambda m: None)
        s = row["summary"]
        self.assertIsNone(s["upgrade_owner_mint"])
        self.assertEqual((s["limited_role"]["keys"], s["limited_role"]["role"]), (2, "admin"))
        self.assertIn("limited_roles override (admin): the docs say so", s["gaps"][0])
        text = markdown([row], 1, "now")
        self.assertIn("| 1 | chain |  | no upgrade route found; limited role 2 key(s) |  |  |  | 2 | admin | none | 2 of 2 (100%) "
                      "| not read | no |  | medium |", text)

    def test_a_limited_role_below_the_root_is_named_with_its_contract(self):
        pool, acl, emergency = addr(0x10), addr(0x11), addr(0x12)
        accounts = {pool: {"code": CODE, "calls": {"ADDRESSES_PROVIDER()": w_addr(addr(0x13))}},
                    addr(0x13): {"code": CODE, "calls": {"getACLManager()": w_addr(acl)}},
                    acl: {"code": CODE, "calls": roles_on({"EMERGENCY_ADMIN": [emergency]})},
                    emergency: safe([addr(1), addr(2)], 2)}
        _, s = deep(accounts, pool)
        self.assertIsNone(s["upgrade_owner_mint"])
        self.assertEqual((s["limited_role"]["keys"], s["limited_role"]["role"]), (2, "EMERGENCY_ADMIN on " + acl))

    def test_a_safe_guard_flags_the_row(self):
        acct = safe([addr(1)], 1)
        acct["storage"] = {c.GUARD_SLOT: w_addr(addr(0x74))}
        root, s = deep({addr(9): acct}, addr(9))
        self.assertEqual(root["guard"], addr(0x74))
        self.assertEqual(s["flags"], ["guard not read: the count may be too low (Safe %s has transaction guard %s)"
                                      % (addr(9), addr(0x74))])
        self.assertNotIn("guard", resolve({addr(9): acct}, addr(9))[0])   # not deep: not read

    def test_wbtc_mints_with_one_merchant_and_the_custodian(self):
        token, controller, members, factory, custodian = addr(0x10), addr(0x11), addr(0x12), addr(0x13), addr(0x14)
        signer = c.sel("signers(uint256)")
        accounts = {
            token: {"code": CODE, "calls": {"owner()": w_addr(controller)}},
            controller: {"code": CODE, "calls": {"owner()": w_addr(addr(0x15)), "members()": w_addr(members),
                                                 "factory()": w_addr(factory)}},
            addr(0x15): safe([addr(5), addr(6), addr(7), addr(8)], 4),
            members: {"code": CODE, "calls": {"custodian()": w_addr(custodian),
                                              "getMerchants()": w_list([addr(1), addr(2)])}},
            custodian: {"code": CODE, "calls": {signer + c.word(0): w_addr(addr(3)), signer + c.word(1): w_addr(addr(4)),
                                                signer + c.word(2): w_addr(addr(9))}},
            addr(1): eoa(0), addr(2): eoa(12), addr(3): eoa(1), addr(4): eoa(2)}
        root, s = deep(accounts, token)
        wallet = root["controllers"][0]["node"]["controllers"][1]["node"]["custodian"]
        self.assertEqual((wallet["kind"], wallet["threshold"], len(wallet["owners"])), ("multisig", 2, 3))
        self.assertIn("by the wallet's design, not checked in code", wallet["notes"][0])
        up = s["upgrade_owner_mint"]
        self.assertEqual((up["keys"], up["exposure"]), (3, {c.EXPOSED: 3}))   # the merchant with a public key
        self.assertIn("merchant EOA " + addr(2), up["route"])
        self.assertEqual(resolve(accounts, token)[1]["upgrade_owner_mint"]["keys"], 4)   # not deep: owner only


class Values(unittest.TestCase):
    PRICES = {"ETH": 2000.0, "BTC": 50000.0}

    def chain(self, extra):
        accounts = {a: {"code": CODE, "calls": {"decimals()": w_int(18)}} for a, _ in value.HELD.values()}
        accounts[value.HELD["USDC"][0]]["calls"]["decimals()"] = w_int(6)
        accounts[value.HELD["WBTC"][0]]["calls"]["decimals()"] = w_int(8)
        accounts[value.HELD["wstETH"][0]]["calls"]["stEthPerToken()"] = w_int(12 * 10 ** 17)
        for a, calls in extra.items():
            accounts.setdefault(a, {"code": CODE, "calls": {}})["calls"].update(calls)
        return FakeChain(accounts)

    def test_token_supply_is_priced_by_unit(self):
        usd, btc = addr(0x31), addr(0x32)
        chain = self.chain({usd: {"totalSupply()": w_int(5 * 10 ** 12), "decimals()": w_int(6)},
                            btc: {"totalSupply()": w_int(3 * 10 ** 8), "decimals()": w_int(8)}})
        entries = [{"address": usd, "value": "supply", "expect": "TKN"},
                   {"address": btc, "value": "supply", "unit": "btc", "expect": "xBTC"},
                   {"address": addr(0x33), "value": "supply"}]
        a, b, c_ = value.read_values(entries, chain, self.PRICES)
        self.assertEqual((a["usd"], a["units"]), (5e6, {"TKN": 5e6}))
        self.assertEqual(b["usd"], 150000.0)
        self.assertIsNone(c_["usd"])                       # no totalSupply(): nothing is claimed
        self.assertEqual(value.describe(a), "$5.00M (5.00M TKN supply)")

    def test_held_balances_are_summed(self):
        bridge = addr(0x41)
        bal = c.sel("balanceOf(address)") + c.word(bridge)
        chain = self.chain({value.HELD["USDC"][0]: {bal: w_int(1000 * 10 ** 6)},
                            value.HELD["wstETH"][0]: {bal: w_int(10 ** 18)},
                            value.HELD["WBTC"][0]: {bal: w_int(2 * 10 ** 8)}})
        chain.accounts[bridge] = {"code": CODE, "balance": 3 * 10 ** 18}
        (v,) = value.read_values([{"address": bridge}], chain, self.PRICES)
        self.assertEqual(v["basis"], "held")
        self.assertAlmostEqual(v["usd"], 3 * 2000 + 1000 + 1.2 * 2000 + 2 * 50000)
        self.assertEqual(sorted(v["units"]), ["ETH", "USDC", "WBTC", "wstETH"])

    def test_ranked_list_splits_public_from_probably(self):
        def row(name, usd, exposure, keys=1):
            route = {"keys": keys, "delay_hours": 0, "exposure": exposure}
            return {"name": name, "summary": {"upgrade_owner_mint": route}, "value": {"usd": usd}}
        rows = [row("small", 10, {c.EXPOSED: 1}), row("big", 99, {c.EXPOSED: 3}, 3),
                row("council", 500, {c.EXPOSED: 1, c.PROBABLY: 2}, 3),
                row("fresh", 900, {c.NOT_SEEN: 1}),
                {"name": "vote", "summary": {"upgrade_owner_mint": None}, "value": {"usd": 1e9}}]
        strict, probable = ranked(rows)
        self.assertEqual([r["name"] for r in strict], ["big", "small"])
        self.assertEqual([r["name"] for r in probable], ["council"])


class RpcClient(unittest.TestCase):
    def transport(self, script):
        log = []

        def post(url, payload, timeout):
            log.append((url, [p["method"] for p in payload]))
            return script(url, payload)
        return post, log

    def answer(self, payload):
        out = []
        for p in payload:
            if p["method"] == "eth_blockNumber":
                out.append({"id": p["id"], "result": "0x10"})
            elif p["method"] == "eth_getBlockByNumber":
                out.append({"id": p["id"], "result": {"timestamp": "0x64"}})
            elif p["method"] == "eth_call" and p["params"][0]["data"] == "0xdead":
                out.append({"id": p["id"], "error": {"code": 3, "message": "execution reverted", "data": "0x"}})  # fix round: a revert carries code 3 and 0x-hex data
            else:
                out.append({"id": p["id"], "result": "0x" + p["params"][-1][2:].rjust(4, "0")})
        return out

    def test_fallback_cache_and_reverts(self):
        def script(url, payload):
            if url == "bad":
                raise OSError("down")
            return self.answer(payload)
        post, log = self.transport(script)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cache.json")
            rpc = Rpc(cache_path=path, endpoints=["bad", "good"], pause=0, transport=post)
            calls = [("eth_getCode", ["0xaa"]), ("eth_call", [{"to": "0xaa", "data": "0xdead"}]),
                     ("eth_getCode", ["0xaa"])]
            self.assertEqual(rpc.batch(calls), ["0x0010", None, "0x0010"])   # pinned block tag 0x10 appended
            self.assertEqual(rpc.endpoints[0], "good")
            sent = len(log)
            self.assertEqual(rpc.batch(calls), ["0x0010", None, "0x0010"])
            self.assertEqual(len(log), sent)                                  # served from memory
            again = Rpc(cache_path=path, endpoints=["bad"], pause=0, transport=post)
            self.assertEqual(again.pin_block(), (16, 100))
            self.assertEqual(again.batch(calls), ["0x0010", None, "0x0010"])
            self.assertEqual(len(log), sent)                                  # served from disk

    def test_rate_limit_error_is_not_cached_as_revert(self):
        def script(url, payload):
            if url == "limited" and payload[0]["method"] == "eth_call":
                return [{"id": p["id"], "error": {"code": -32005, "message": "rate limit"}} for p in payload]
            return self.answer(payload)
        post, _ = self.transport(script)
        rpc = Rpc(endpoints=["limited", "good"], pause=0, transport=post)
        self.assertEqual(rpc.batch([("eth_call", [{"to": "0xaa", "data": "0x01"}])]), ["0x0010"])

    def test_all_endpoints_down_raises_and_writes_are_refused(self):
        def script(url, payload):
            raise OSError("down")
        post, _ = self.transport(script)
        rpc = Rpc(endpoints=["a", "b"], pause=0, transport=post)
        with self.assertRaises(RpcError):
            rpc.pin_block()
        with self.assertRaises(RpcError):
            rpc._send([("eth_sendRawTransaction", ["0x00"])])

    def test_allow_list_is_exactly_the_read_set(self):
        import rpc as rpc_module
        self.assertEqual(rpc_module.ALLOWED, {
            "eth_blockNumber", "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getCode",
            "eth_getBalance", "eth_getTransactionCount", "eth_getStorageAt", "eth_call",
            "eth_chainId", "eth_getProof", "eth_getLogs", "eth_getTransactionByHash",
            "eth_getTransactionReceipt", "eth_getBlockReceipts"})

    def test_writes_and_unlisted_methods_are_refused_before_sending(self):
        post, log = self.transport(lambda url, payload: self.answer(payload))
        rpc = Rpc(endpoints=["good"], pause=0, transport=post)
        for method in ("eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "personal_sign",
                       "eth_signTypedData_v4", "debug_traceCall", "eth_newFilter", "admin_peers",
                       "eth_getlogs", "", None, 7, b"eth_call", ["eth_call"]):
            with self.assertRaises(RpcError):
                rpc.send([(method, [])])
            with self.assertRaises(RpcError):          # one refused method refuses the whole batch
                rpc.send([("eth_chainId", []), (method, [])])
        self.assertEqual(log, [])                       # nothing reached the transport

    def test_new_reads_go_out_untagged(self):
        seen = []

        def script(url, payload):
            seen.extend(payload)
            return [{"id": p["id"], "result": []} for p in payload]
        post, _ = self.transport(script)
        rpc = Rpc(endpoints=["good"], pause=0, transport=post)
        query = {"address": "0x" + "00" * 19 + "01", "fromBlock": "0x1", "toBlock": "0xa"}
        self.assertEqual(rpc.send([("eth_getLogs", [query])]), [[]])
        self.assertEqual(seen[0]["params"], [query])    # no block tag appended


class EvidenceChains(unittest.TestCase):
    """Evidence chains: chains where only code and transaction count are read, as evidence that a key has signed."""

    def test_an_evidence_client_reads_the_newest_block_and_pins_none(self):
        asked = []

        def post(url, payload, timeout):
            asked.extend((p["method"], p["params"][-1]) for p in payload)
            return [{"id": p["id"], "result": "0x5"} for p in payload]
        client = Rpc(endpoints=["x"], pause=0, transport=post, latest=True)
        self.assertEqual(client.batch([("eth_getTransactionCount", ["0xaa"])]), ["0x5"])
        self.assertEqual(asked, [("eth_getTransactionCount", "latest")])      # no eth_blockNumber, no block number
        self.assertIsNone(client.cache["block"])

    def test_an_endpoint_on_another_chain_is_not_used(self):
        import rpc

        def post(url, payload, timeout):
            if url == "down":
                raise OSError("down")
            return [{"id": p["id"], "result": {"arbitrum": "0xa4b1", "other": "0x1", "junk": "zz"}[url]} for p in payload]
        self.assertEqual([rpc.serves(url, 42161, post) for url in ("arbitrum", "other", "junk", "down")], [True, False, False, False])
        self.assertEqual(rpc.EVIDENCE["arbitrum"][0], 42161)
        self.assertFalse(set(rpc.EVIDENCE) & set(rpc.CHAINS))                 # an evidence chain is not a table chain

    def test_the_scanner_takes_a_signature_on_an_evidence_chain(self):
        quiet = "0x" + "11" * 20

        class Chain:
            def __init__(self, nonce):
                self.nonce = nonce

            def batch(self, calls):
                return ["0x" if m == "eth_getCode" else hex(self.nonce) for m, _ in calls]
        node = c.Scanner(Chain(0), others={"bnb": Chain(0), "arbitrum": Chain(3)}).resolve(quiet)
        self.assertEqual((node["exposure"], node["nonce"]), (c.EXPOSED, 0))
        self.assertIn("the key is public on arbitrum (nonce 3 there)", node["notes"][0])
        self.assertEqual(c.Scanner(Chain(0), others={"bnb": Chain(0), "arbitrum": Chain(0)}).resolve(quiet)["exposure"], c.NOT_SEEN)


class CommandLine(unittest.TestCase):
    def test_list_formats_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "list.txt")
            with open(path, "w") as f:
                f.write("# comment\n%s Hot wallet\n" % addr(1))
            entries, labels = load_list(path)
            self.assertEqual(entries, [{"address": addr(1), "name": "Hot wallet"}])
            with open(path, "w") as f:
                json.dump({"entries": [{"name": "T", "address": addr(0x10), "expect": "TKN"}],
                           "labels": {addr(1).upper().replace("0X", "0x"): "ops key"}}, f)
            entries2, labels = load_list(path)
        accounts = {addr(1): eoa(2), addr(0x10): {"code": CODE, "calls": {
            "owner()": w_addr(addr(1)),
            "symbol()": "0x" + c.word(32) + c.word(3) + b"TKN".hex().ljust(64, "0")}}}
        rows = scan(entries + entries2, FakeChain(accounts), labels, log=lambda m: None)
        self.assertTrue(rows[1]["onchain_identity"]["confirmed"])
        text = markdown(rows, 123, "2026-12-06 09:47")
        self.assertIn("block 123", text)
        self.assertIn("documented as: ops key", text)
        self.assertIn("| 1 | Hot wallet |", text)
        json.dumps(rows)  # the result must be serialisable


class OtherChains(unittest.TestCase):
    """other_chains.py, the measurement: which nonce-0 accounts of a stored scan have signed elsewhere."""

    def test_accounts_routes_and_value_split(self):
        import other_chains as o
        accounts = {addr(9): safe([addr(1), addr(2), addr(3)], 2, executed=4), addr(1): eoa(3),
                    addr(8): {"code": CODE, "calls": {"owner()": w_addr(addr(4))}}}
        stored = [{"tree": c.Scanner(FakeChain(accounts)).resolve(addr(9)), "value": {"usd": 300.0}},
                  {"tree": c.Scanner(FakeChain(accounts)).resolve(addr(8)), "value": {"usd": 50.0}},
                  {"tree": c.Scanner(FakeChain(accounts)).resolve(addr(8))}, {"error": "scan failed"}]
        quiet = o.quiet_accounts(json.loads(json.dumps(stored)))        # as read back from results.json
        self.assertEqual(quiet, {addr(2): c.PROBABLY, addr(3): c.PROBABLY, addr(4): c.NOT_SEEN})
        counted = o.routes(stored)
        self.assertEqual(counted, [(300.0, [addr(1), addr(2)]), (50.0, [addr(4)])])     # 2 of 3: the seen owner first
        there = FakeChain({addr(2): eoa(1), addr(3): {"code": CODE, "nonce": 1}, addr(4): {"code": "0xef0100" + "ab" * 20}})
        signed = o.signed_on(sorted(quiet), there)
        self.assertEqual(signed, {addr(2), addr(4)})                    # a contract there is not a signature
        self.assertEqual(o.value_behind(counted, set(quiet)), 150.0 + 50.0)
        self.assertEqual(o.value_behind(counted, signed & {addr(2), addr(3)}), 150.0)
        self.assertEqual(o.EVIDENCE["bnb"][0], 56)


if __name__ == "__main__":
    unittest.main()
