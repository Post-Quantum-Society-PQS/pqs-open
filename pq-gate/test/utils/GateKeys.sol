// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LmsSigner} from "./LmsSigner.sol";

/// @notice The 20 precomputed LMS test keys of the gate's tests (H10, W4), read from
/// `test/fixtures/gate-keys.json` (made by `script/gate_keys.py`). TEST VALUES ONLY: their secrets are
/// public; never use them for anything real. No tree is built in the EVM: a signature reads its 10
/// path nodes from the fixture.
abstract contract GateKeys is Test {
    uint256 internal constant GATE_KEY_COUNT = 20;
    uint256 private constant GATE_LMS_TYPE = 6; // LMS_SHA256_M32_H10
    uint256 private constant GATE_OTS_TYPE = 3; // LMOTS_SHA256_N32_W4
    uint256 private constant GATE_H = 10;
    string private constant GATE_KEYS_FILE = "test/fixtures/gate-keys.json";

    /// @notice The 56-byte raw LMS public key of test key i.
    function gateKey(uint256 i) internal view returns (bytes memory) {
        (, bytes16 id, bytes32 root,) = _gateKeyRead(i, 0, false);
        return LmsSigner.publicKey(GATE_LMS_TYPE, GATE_OTS_TYPE, id, root);
    }

    /// @notice The LMS identifier I of test key i.
    function gateKeyId(uint256 i) internal view returns (bytes16 id) {
        (, id,,) = _gateKeyRead(i, 0, false);
    }

    /// @notice Raw LMS signature (2,508 bytes) of `message` by leaf q of test key i;
    ///         C = sha256(abi.encodePacked(seed, q, message)).
    function gateSign(uint256 i, uint32 q, bytes memory message) internal view returns (bytes memory) {
        (bytes32 seed, bytes16 id,, bytes memory path_) = _gateKeyRead(i, q, true);
        bytes32 C = sha256(abi.encodePacked(seed, q, message));
        return LmsSigner.sign(seed, id, q, GATE_LMS_TYPE, GATE_OTS_TYPE, C, message, path_);
    }

    /// @dev The fixture is 2.8 MB; Solidity never frees memory, so after reading what it needs this
    ///      winds the free-memory pointer back over the file text. Only `path_`, allocated before the
    ///      read, and stack values survive.
    function _gateKeyRead(uint256 i, uint32 q, bool withPath)
        private
        view
        returns (bytes32 seed, bytes16 id, bytes32 root, bytes memory path_)
    {
        require(i < GATE_KEY_COUNT, "GateKeys: no such test key");
        require(q < (1 << GATE_H), "GateKeys: leaf out of range");
        path_ = new bytes(withPath ? 32 * GATE_H : 0);
        uint256 mark;
        assembly {
            mark := mload(0x40)
        }
        string memory json = vm.readFile(GATE_KEYS_FILE);
        string memory k = string.concat(".keys[", vm.toString(i), "]");
        seed = vm.parseJsonBytes32(json, string.concat(k, ".seed"));
        id = bytes16(vm.parseJsonBytes(json, string.concat(k, ".I")));
        root = vm.parseJsonBytes32(json, string.concat(k, ".root"));
        if (withPath) {
            uint256 node = (1 << GATE_H) + q; // RFC 8554 node number of leaf q; T[1] is the root
            for (uint256 j; j < GATE_H; ++j) {
                bytes32 sib = vm.parseJsonBytes32(json, string.concat(k, ".tree[", vm.toString(node ^ 1), "]"));
                assembly {
                    mstore(add(add(path_, 32), mul(j, 32)), sib)
                }
                node >>= 1;
            }
        }
        assembly {
            mstore(0x40, mark)
        }
    }
}
