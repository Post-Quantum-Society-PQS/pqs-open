// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {GateKeys} from "./utils/GateKeys.sol";
import {IPQGate} from "../src/IPQGate.sol";
import {PQGateFactory} from "../src/PQGate.sol";

/// @notice Smoke test of GV-01: a 3-of-5 gate made by the factory runs one no-op action.
///         The rule-by-rule tests are GV-03's (test/PQGate.t.sol). Keys: GV-26's test keys only.
contract PQGateSmokeTest is GateKeys {
    bytes32 private constant POP_TAG = "pq-gate/signer-key/v1";

    function test_smoke_deploy3of5_noOpAction() public {
        PQGateFactory factory = new PQGateFactory();

        bytes[] memory keys = new bytes[](5);
        for (uint256 i; i < 5; ++i) {
            keys[i] = gateKey(i);
        }
        IPQGate.GateInit memory init = IPQGate.GateInit({
            classical: address(this), threshold: 3, dropDelay: 14 days, hatchDelay: 30 days, lmsKeys: keys
        });
        bytes32 salt = "pq-gate/smoke";
        address predicted = factory.predict(init, salt);

        // Proofs of possession at leaf 0, over popMessage(slot, key) of the predicted address.
        bytes[] memory pops = new bytes[](5);
        for (uint256 i; i < 5; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            pops[i] = gateSign(i, 0, abi.encode(POP_TAG, block.chainid, predicted, uint8(i), keys[i]));
        }

        address gateAddress = factory.deploy(init, salt, pops);
        assertEq(gateAddress, predicted, "deploy != predict");
        IPQGate gate = IPQGate(gateAddress);
        for (uint256 i; i < 5; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            assertEq(gate.popMessage(uint8(i), keys[i]), abi.encode(POP_TAG, block.chainid, predicted, uint8(i), keys[i]));
        }

        // A no-op action at nonce 0, signed by slots 0, 1, 2 at leaf 1.
        IPQGate.Action memory a;
        a.nonce = 0;
        a.deadline = uint64(block.timestamp + 1 days);
        a.calls = new IPQGate.Call[](0);
        bytes memory m = gate.actionMessage(a);
        IPQGate.SignerSig[] memory sigs = new IPQGate.SignerSig[](3);
        for (uint256 i; i < 3; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            sigs[i] = IPQGate.SignerSig({slot: uint8(i), lmsSig: gateSign(i, 1, m)});
        }

        uint256 before = gasleft();
        gate.execute(a, sigs);
        emit log_named_uint("gas of a no-op 3-of-5 execute (call from the test)", before - gasleft());

        assertEq(gate.nonce(), 1, "nonce");
        for (uint256 i; i < 5; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            (bool active,, uint32 next,,,) = gate.signer(uint8(i));
            assertTrue(active, "active");
            assertEq(next, i < 3 ? 2 : 1, "next");
            assertTrue(gate.seenLmsId(gateKeyId(i)), "seenLmsId");
        }
    }
}
