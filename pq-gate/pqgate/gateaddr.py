# SPDX-License-Identifier: Apache-2.0
# Unaudited research code. Test networks only. Not for use with funds or admin rights.
"""Gate addresses and existing-gate checks (design §5.1.7, §5.7 `bind` / `bind --existing`, §5.10.8; owned by GV-10).

Every signer derives the gate address itself and binds only to a genuine factory and clone:
  clone_runtime / clone_init_code   the EIP-1167 bytes the factory's `_cloneCode` builds for `LOGIC`
  logic_address                     `LOGIC`: the factory's first CREATE, in its constructor (nonce 1)
  check_factory                     the factory is the keyless deployer's under FACTORY_DEPLOYER_SALT, else GateError(4)
  predict                           PQGateFactory.predict, given gatemsg.init_hash(salt, init)
  check_existing                    `bind --existing`: genuine deployer, factory and clone code and the GateDeployed log,
                                    through two different endpoints that agree at one block

Standard library only. Pure except `check_existing`, which reads through `gatemsg.rpc` (read-only).
"""
import json
import re
import urllib.parse

import gatemsg  # first: puts signer/ on sys.path
from gatemsg import FACTORY_DEPLOYER_SALT, GateError
from keccak import keccak256
import vaultaddr

_RUNTIME_HEAD = bytes.fromhex("363d3d373d3d3d363d73")
_RUNTIME_TAIL = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
_INIT_HEAD = bytes.fromhex("3d602d80600a3d3981f3")
# runtime code of the keyless deterministic deployer (as signer/e2e.py checks it); it has no SELFDESTRUCT
DEPLOYER_CODE = ("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b"
                 "8082525050506014600cf3")
GATE_DEPLOYED = "0x" + keccak256(b"GateDeployed(address,bytes32)").hex()
# Root of trust: keccak256 of PQGateFactory's creation code (out/PQGate.sol/PQGateFactory.json, built from
# this folder by `forge build`, solc 0.8.38, optimizer 10000 runs, evm osaka). The artifact file is compared
# with it before it is used.
# REGENERATE this constant whenever PQGate.sol or its compiler settings change, or the metadata does
# (a licence line, a comment or an import path counts):
#   python3 -c "import json,sys; sys.path.insert(0,'signer'); from keccak import keccak256; print(keccak256(bytes.fromhex(
#   json.load(open('out/PQGate.sol/PQGateFactory.json'))['bytecode']['object'][2:])).hex())"   (run in pq-gate)
FACTORY_CREATION_CODE_HASH = "0xe7fec815cbdc74674566789d4dcb54d1b0d708e008beb5ba0416a36065e19249"
CHECK_EXISTING_LIMITS = (
    "two endpoints are only two different host:port texts: aliases of one server, or one provider behind two names, "
    "pass as two",
    "both endpoints telling the same lie (same block hash, codes and log) is not detected",
    "the gate's settings (slots, keys, threshold, classical) are not checked: the caller of bind --existing must",
)

logic_address = vaultaddr.logic_address   # same rule: keccak256(rlp([factory, 1]))[12:]; the anvil test checks LOGIC()


def clone_runtime(logic: int) -> bytes:
    return _RUNTIME_HEAD + logic.to_bytes(20, "big") + _RUNTIME_TAIL


def clone_init_code(logic: int) -> bytes:
    return _INIT_HEAD + clone_runtime(logic)


def _artifact(path):
    """(creation code, runtime code with LOGIC filled in by `runtime(logic)`) of a forge artifact; GateError(2) if unreadable."""
    try:
        with open(path) as f:
            a = json.load(f)
        code = bytes.fromhex(a["bytecode"]["object"].removeprefix("0x"))
        rt = bytearray.fromhex(a["deployedBytecode"]["object"].removeprefix("0x"))
        refs = [(r["start"], r["length"]) for v in a["deployedBytecode"]["immutableReferences"].values() for r in v]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise GateError(2, f"cannot read the factory artifact {path}: {type(e).__name__}") from None
    if not code or not rt or any(n != 32 or s < 0 or s + n > len(rt) for s, n in refs):
        raise GateError(2, f"the factory artifact {path} has no usable creation or runtime code")
    if "0x" + keccak256(code).hex() != FACTORY_CREATION_CODE_HASH:
        raise GateError(4, f"the factory artifact {path} is not the pinned build (creation-code hash differs from "
                           "gateaddr.FACTORY_CREATION_CODE_HASH); nothing was changed")

    def runtime(logic):   # the factory's only immutable is LOGIC; any other would get the wrong value and be refused
        out = bytearray(rt)
        for s, n in refs:
            out[s:s + n] = logic.to_bytes(32, "big")
        return "0x" + out.hex()
    return code, runtime


def check_factory(factory: int, artifact_path: str) -> None:
    """Refuse (GateError(4)) a factory address the keyless deployer does not give this artifact's creation code under
    FACTORY_DEPLOYER_SALT."""
    code, _ = _artifact(artifact_path)
    want = vaultaddr.factory_address(code, int.from_bytes(FACTORY_DEPLOYER_SALT, "big"))
    if factory != want:
        raise GateError(4, "the factory address 0x%040x is not 0x%040x, the one the keyless deployer gives this artifact "
                           "under the gate's deployer salt; nothing was changed" % (factory, want))


def predict(factory: int, init_hash: bytes) -> int:
    """The gate's CREATE2 address: salt keccak256(abi.encode(salt, init)) = gatemsg.init_hash, EIP-1167 init code."""
    if len(init_hash) != 32:
        raise ValueError("init_hash must be 32 bytes")
    return vaultaddr.create2(factory, init_hash, clone_init_code(logic_address(factory)))


_QTY = re.compile(r"0x[0-9a-fA-F]{1,64}")
_H32 = re.compile(r"0x[0-9a-fA-F]{64}")
_A20 = re.compile(r"0x[0-9a-fA-F]{40}")
_DATA = re.compile(r"0x(?:[0-9a-fA-F]{2})*")


def _qty(x):
    if type(x) is not str or not _QTY.fullmatch(x):
        raise ValueError("not a hex quantity")
    return int(x[2:], 16)


def _exact(pattern, x, what):
    if type(x) is not str or not pattern.fullmatch(x):
        raise ValueError(f"malformed {what}")
    return x.lower()


def _endpoint(url):
    """(host, port) with case and default ports normalised; scheme and path do not count."""
    p = urllib.parse.urlsplit(url)
    return p.hostname, p.port or {"http": 80, "https": 443}.get(p.scheme.lower())


def _deployed_logs(logs, fac, topic, b):
    """The GateDeployed(gate, …) logs from `fac` up to block b, matched here (the endpoint's filter is not trusted)."""
    if type(logs) is not list:
        raise ValueError("eth_getLogs did not return a list")
    out = set()
    for g in logs:
        if type(g) is not dict or type(g.get("topics")) is not list:
            raise ValueError("malformed log")
        topics = [_exact(_H32, t, "topic") for t in g["topics"]]
        if (_exact(_A20, g.get("address"), "log address") == fac and g.get("removed") is not True
                and topics == [GATE_DEPLOYED, topic] and _qty(g.get("blockNumber")) <= b):
            out.add((_qty(g["blockNumber"]), _exact(_H32, g.get("blockHash"), "log block hash"),
                     _exact(_H32, g.get("transactionHash"), "transaction hash"), _qty(g.get("logIndex")),
                     _exact(_DATA, g.get("data"), "log data")))
    return out


def _agreed_hash(urls, n):
    """The hash of block n; both endpoints must give it, and the same one."""
    hashes = []
    for u in urls:
        block = gatemsg.rpc(u, "eth_getBlockByNumber", [hex(n), False])
        if type(block) is not dict or _qty(block.get("number")) != n:
            raise ValueError(f"block reply is not block {n}")
        hashes.append(_exact(_H32, block.get("hash"), "block hash"))
    if hashes[0] != hashes[1]:
        raise GateError(4, f"the two endpoints disagree on the hash of block {n}")
    return hashes[0]


def check_existing(urls: tuple[str, str], factory: int, gate: int, artifact_path: str, *,
                   chain_id: int) -> tuple[int, tuple[str, ...]]:
    """B1 checks of `bind --existing`; returns (logic address, CHECK_EXISTING_LIMITS) for the caller to print.
    Relies on no earlier check by the caller.

    The two endpoints must differ in host or port (scheme and path do not count) and both report `chain_id`.
    Block B is the lower of their heads (however far behind: nothing checked here can change after it is true, so an
    older B only refuses more); both must give the same hash H for B. Read at H (EIP-1898), each must show the
    keyless deployer's code, the pinned artifact's factory code (with LOGIC = logic_address(factory)) at the factory
    address `check_factory` accepts, and exactly `clone_runtime(logic)` at `gate`; both must return the same non-empty
    set of GateDeployed(gate, …) logs from the factory up to B (read by number: EIP-234's blockHash filter finds one
    block's logs only), and each matched log's own blockHash must be the hash both endpoints give for its block
    number. Last, the hash at B is read again from both and must still be H. Any difference, missing value or malformed reply
    (hex is strict: quantities 0x + 1..64 digits, hashes and addresses at their exact length): GateError(4).

    Limits (CHECK_EXISTING_LIMITS): two endpoints are only two different host:port texts; the same lie told by both
    is not detected; the gate's settings are not checked."""
    if not (0 < factory < 1 << 160 and 0 < gate < 1 << 160):
        raise GateError(2, "factory and gate must be addresses")
    check_factory(factory, artifact_path)
    _, runtime = _artifact(artifact_path)
    logic = logic_address(factory)
    want = {vaultaddr.DEPLOYER: DEPLOYER_CODE, factory: runtime(logic), gate: "0x" + clone_runtime(logic).hex()}
    fac, topic = "0x%040x" % factory, "0x%064x" % gate
    try:
        if len(urls) != 2 or _endpoint(urls[0]) == _endpoint(urls[1]):
            raise GateError(4, "bind --existing needs two different endpoints (host or port)")
        for u in urls:
            got = _qty(gatemsg.rpc(u, "eth_chainId", []))
            if got != chain_id:
                raise GateError(4, f"an endpoint serves chain {got}, not {chain_id}")
        b = min(_qty(gatemsg.rpc(u, "eth_blockNumber", [])) for u in urls)
        tag = hex(b)
        h = _agreed_hash(urls, b)
        at = {"blockHash": h}
        seen = []
        for u in urls:
            for addr, code in want.items():
                got = gatemsg.rpc(u, "eth_getCode", ["0x%040x" % addr, at])
                if type(got) is not str or got.lower() != code:
                    raise GateError(4, "the code at 0x%040x is not the expected %s (logic 0x%040x)" % (
                        addr, "clone" if addr == gate else "factory" if addr == factory else "keyless deployer", logic))
            # ponytail: one eth_getLogs from block 0 to B by number (EIP-234's blockHash filter returns one block's
            # logs only); providers that cap the range refuse it (exit 4, safe). Add a --from-block hint if needed.
            seen.append(_deployed_logs(gatemsg.rpc(u, "eth_getLogs", [{"address": fac, "topics": [GATE_DEPLOYED, topic],
                                                                      "fromBlock": "0x0", "toBlock": tag}]), fac, topic, b))
        if not seen[0] or seen[0] != seen[1]:
            raise GateError(4, "no GateDeployed(0x%040x) log from the factory 0x%040x up to block %d, or the endpoints "
                               "disagree on it" % (gate, factory, b))
        for number, block_hash, *_ in seen[0]:
            if _agreed_hash(urls, number) != block_hash:
                raise GateError(4, f"the GateDeployed log's block hash is not the hash of block {number} on both endpoints")
        if _agreed_hash(urls, b) != h:
            raise GateError(4, f"block {b} changed on an endpoint during the check (reorg)")
    except (ValueError, TypeError, AttributeError, KeyError) as e:
        raise GateError(4, f"malformed endpoint reply in bind --existing: {type(e).__name__}: {e}") from None
    return logic, CHECK_EXISTING_LIMITS
