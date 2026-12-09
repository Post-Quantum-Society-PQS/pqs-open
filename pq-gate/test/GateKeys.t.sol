// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {GateKeys} from "./utils/GateKeys.sol";
import {LmsHarness} from "./utils/LmsSigner.sol";

contract GateKeysTest is GateKeys {
    string internal constant FIXTURE = "test/fixtures/gate-keys.json";

    /// forge-config: default.fuzz.runs = 1
    function test_signVerifiesAtLeaves_0_500_1023() public {
        LmsHarness h = new LmsHarness();
        string memory json = vm.readFile(FIXTURE);
        uint32[3] memory leaves = [uint32(0), 500, 1023];
        for (uint256 i; i < GATE_KEY_COUNT; ++i) {
            bytes32 root = vm.parseJsonBytes32(json, string.concat(".keys[", vm.toString(i), "].root"));
            bytes memory pk = gateKey(i);
            assertEq(pk.length, 56);
            for (uint256 j; j < 3; ++j) {
                bytes memory m = abi.encode(i, leaves[j]);
                (bytes32 tc, uint256 q,) = h.root(pk, m, gateSign(i, leaves[j], m));
                assertEq(tc, root);
                assertEq(q, leaves[j]);
            }
        }
    }

    function test_fixtureMarkedTestOnly() public view {
        string memory note = vm.parseJsonString(vm.readFile(FIXTURE), ".note");
        assertTrue(vm.contains(note, "TEST VALUES ONLY"));
    }

    function test_twentyDistinctIdentifiers() public view {
        bytes16[] memory ids = new bytes16[](GATE_KEY_COUNT);
        for (uint256 i; i < GATE_KEY_COUNT; ++i) {
            ids[i] = gateKeyId(i);
            for (uint256 j; j < i; ++j) {
                assertTrue(ids[i] != ids[j]);
            }
        }
    }
}
