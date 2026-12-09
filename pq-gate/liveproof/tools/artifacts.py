#!/usr/bin/env python3
"""Checks and values taken from the forge artifacts of liveproof/tools/build.sh. Standard library only.
Unaudited research code, test networks only.

  artifacts.py check <out>    exit 0 only if PQGateFactory's creation code is the build pqgate/gateaddr.py pins
  artifacts.py plan <out>     JSON: creation codes, the factory's and the logic's address, deployer calldata

Reuses pqgate/gateaddr.py and gatemsg.py (read only, no bytecode written).
"""
import json
import os
import sys

sys.dont_write_bytecode = True
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_ROOT, "pqgate"))
import gatemsg as gm  # noqa: E402  (puts signer/ on sys.path)
import gateaddr  # noqa: E402
from keccak import keccak256  # noqa: E402
import vaultaddr  # noqa: E402


def code(out, name, contract=None):
    with open(os.path.join(out, name + ".sol", (contract or name) + ".json")) as f:
        return bytes.fromhex(json.load(f)["bytecode"]["object"].removeprefix("0x"))


def plan(out):
    factory_code = code(out, "PQGate", "PQGateFactory")
    got = "0x" + keccak256(factory_code).hex()
    if got != gateaddr.FACTORY_CREATION_CODE_HASH:
        sys.exit(f"REFUSED: PQGateFactory creation-code hash {got} is not the pinned "
                 f"{gateaddr.FACTORY_CREATION_CODE_HASH} (pqgate/gateaddr.py)")
    salt = gm.FACTORY_DEPLOYER_SALT
    factory = vaultaddr.factory_address(factory_code, int.from_bytes(salt, "big"))
    wallet = code(out, "LiveProofWallet") + gm.abi_encode(["address"], [factory])
    return {
        "deployer": "0x%040x" % vaultaddr.DEPLOYER,
        "deployerRuntimeCode": gateaddr.DEPLOYER_CODE,
        "factoryCreationCodeHash": got,
        "factoryDeployCalldata": "0x" + (salt + factory_code).hex(),
        "factory": "0x%040x" % factory,
        "logic": "0x%040x" % gateaddr.logic_address(factory),
        "verifierCreationCode": "0x" + code(out, "LmsVerifier").hex(),
        "walletCreationCode": "0x" + wallet.hex(),
        "sizes": {"factoryCreation": len(factory_code), "verifierCreation": len(code(out, "LmsVerifier")),
                  "walletCreation": len(wallet)},
    }


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("check", "plan"):
        sys.exit(__doc__)
    p = plan(sys.argv[2])
    if sys.argv[1] == "check":
        print(f"artifacts: factory creation code is the pinned build ({p['factoryCreationCodeHash']}); "
              f"factory {p['factory']}, logic {p['logic']}; sizes {p['sizes']}")
    else:
        print(json.dumps(p, indent=1))
