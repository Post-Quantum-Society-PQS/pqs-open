"""Contract addresses from public values: CREATE2 through the keyless deterministic deployer, and the first
contract a factory creates. Python 3 standard library only.

The file name comes from the project's earlier vault prototype, which used the same address rules.
"""
from keccak import keccak256
from store import b32


DEPLOYER = 0x4E59B44847B379578588920CA78FBF26C0B4956C  # the keyless deterministic deployer (CREATE2)


def create2(creator, salt, init_code):
    return int.from_bytes(keccak256(b"\xff" + creator.to_bytes(20, "big") + salt + keccak256(init_code))[12:], "big")


def factory_address(factory_code, deployer_salt):
    """The address the keyless deployer gives the factory's creation code under the 32-byte `deployer_salt`."""
    return create2(DEPLOYER, b32(deployer_salt), factory_code)


def logic_address(factory):
    """The logic contract every clone forwards to: the first contract the factory created (in its
    constructor), so its address is keccak256(rlp([factory, nonce 1]))."""
    return int.from_bytes(keccak256(b"\xd6\x94" + factory.to_bytes(20, "big") + b"\x01")[12:], "big")
