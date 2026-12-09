// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {GateKeys} from "./utils/GateKeys.sol";
import {IPQGate} from "../src/IPQGate.sol";
import {PQGateFactory} from "../src/PQGate.sol";

/// @dev Call target that records who called it.
contract Recorder {
    address public lastCaller;
    uint256 public calls;

    function record() external {
        lastCaller = msg.sender;
        calls += 1;
    }
}

/// @notice Smoke test of GV-02's paths on a 2-of-3 gate in phase 1 (this test contract is
///         the classical approver): hatch proposed, vetoed, blocked, proposed again and executed;
///         a PQ-only removal at a reserved leaf, applied; a classical change scheduled through an
///         action, cancelled by the approver, scheduled again and applied. The rule-by-rule tests
///         are GV-03's. Keys: GV-26's test keys only.
contract PQGateDualSmokeTest is GateKeys {
    bytes32 private constant POP_TAG = "pq-gate/signer-key/v1";
    uint8 private constant OP_REMOVE = 1;
    uint8 private constant OP_CANCEL_HATCH = 2;

    IPQGate internal gate;
    Recorder internal recorder;

    function setUp() public {
        PQGateFactory factory = new PQGateFactory();
        recorder = new Recorder();
        bytes[] memory keys = new bytes[](3);
        for (uint256 i; i < 3; ++i) {
            keys[i] = gateKey(i);
        }
        IPQGate.GateInit memory init = IPQGate.GateInit({
            classical: address(this), threshold: 2, dropDelay: 14 days, hatchDelay: 30 days, lmsKeys: keys
        });
        bytes32 salt = "pq-gate/dual-smoke";
        address predicted = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](3);
        for (uint256 i; i < 3; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            pops[i] = gateSign(i, 0, abi.encode(POP_TAG, block.chainid, predicted, uint8(i), keys[i]));
        }
        gate = IPQGate(factory.deploy(init, salt, pops));
    }

    /// @dev Signatures of slots 0 and 1 at leaf q over m.
    function _sigs(bytes memory m, uint32 q) internal view returns (IPQGate.SignerSig[] memory sigs) {
        sigs = new IPQGate.SignerSig[](2);
        sigs[0] = IPQGate.SignerSig({slot: 0, lmsSig: gateSign(0, q, m)});
        sigs[1] = IPQGate.SignerSig({slot: 1, lmsSig: gateSign(1, q, m)});
    }

    function _recordCall() internal view returns (IPQGate.Call[] memory calls) {
        calls = new IPQGate.Call[](1);
        calls[0] = IPQGate.Call({
            target: address(recorder), value: 0, data: abi.encodeCall(Recorder.record, ()), minGas: 100_000
        });
    }

    function test_dual_hatchProposeVetoBlockedExecute() public {
        IPQGate.Call[] memory calls = _recordCall();
        gate.hatchPropose(calls);
        (bytes32 h, uint40 readyAt,) = gate.hatch();
        assertEq(h, keccak256(abi.encode(calls)), "hatch hash");
        assertEq(readyAt, block.timestamp + 30 days, "hatch readyAt");

        // Veto by k signers, sent by a stranger, at the current pqNonce (0).
        uint64 deadline = uint64(block.timestamp + 1 days);
        IPQGate.SignerSig[] memory sigs = _sigs(gate.pqOnlyMessage(OP_CANCEL_HATCH, 0, deadline), 1);
        vm.prank(address(0xBEEF));
        uint256 before = gasleft();
        gate.executePqOnly(OP_CANCEL_HATCH, 0, deadline, sigs);
        emit log_named_uint("gas of executePqOnly OP 2, 2-of-3, cancels a hatch", before - gasleft());
        uint40 blockedUntil;
        (h,, blockedUntil) = gate.hatch();
        assertEq(h, bytes32(0), "hatch cleared");
        assertEq(blockedUntil, block.timestamp + 30 days, "cooldown");
        // GV-30 (R-PQO-6): a PQ-only operation moves pqNonce, never nonce
        assertEq(gate.nonce(), 0, "nonce");
        (bool got, bytes memory ret) = address(gate).staticcall(abi.encodeWithSignature("pqNonce()"));
        assertTrue(got, "pqNonce() getter");
        assertEq(abi.decode(ret, (uint64)), 1, "pqNonce");

        vm.expectRevert(abi.encodeWithSelector(IPQGate.HatchBlocked.selector, blockedUntil));
        gate.hatchPropose(calls);

        vm.warp(blockedUntil);
        gate.hatchPropose(calls);
        (, readyAt,) = gate.hatch();
        vm.expectRevert(abi.encodeWithSelector(IPQGate.NotReady.selector, readyAt));
        gate.hatchExecute(calls);

        vm.warp(readyAt);
        before = gasleft();
        gate.hatchExecute(calls);
        emit log_named_uint("gas of hatchExecute, one call", before - gasleft());
        assertEq(recorder.lastCaller(), address(gate), "hatch calls run as the gate");
        assertEq(recorder.calls(), 1, "one call");
        (h,,) = gate.hatch();
        assertEq(h, bytes32(0), "hatch cleared after execute");
    }

    function test_dual_pqOnlyRemovalAtReservedLeaf_applied() public {
        // Leaf 1000 is in the reserved range of an H10 key (>= 992) and below 2^10 - 16: allowed for
        // PQ-only ops (R-PQO-2).
        uint64 deadline = uint64(block.timestamp + 1 days);
        gate.executePqOnly(OP_REMOVE, 0, deadline, _sigs(gate.pqOnlyMessage(OP_REMOVE, 0, deadline), 1000));
        (address newClassical, uint40 readyAt, bool pqOnly) = gate.pending();
        assertEq(newClassical, address(0), "pending 0");
        assertEq(readyAt, block.timestamp + 14 days, "readyAt");
        assertTrue(pqOnly, "pqOnly");
        (,, uint32 next,,,) = gate.signer(0);
        assertEq(next, 1001, "leaf counter");

        vm.expectRevert(abi.encodeWithSelector(IPQGate.NotReady.selector, readyAt));
        gate.applyClassicalChange();
        vm.warp(readyAt);
        vm.prank(address(0xBEEF));
        gate.applyClassicalChange();
        assertEq(gate.classical(), address(0), "classical dropped");
        assertEq(gate.hatchDelay(), 0, "hatch off for ever");

        vm.expectRevert(IPQGate.NotClassical.selector);
        gate.hatchPropose(_recordCall());
        vm.expectRevert(IPQGate.NoClassical.selector);
        gate.executePqOnly(OP_CANCEL_HATCH, 1, deadline, new IPQGate.SignerSig[](0));
    }

    function test_dual_classicalChangeScheduleCancelApply() public {
        address newSafe = address(0x5AFE);
        IPQGate.Action memory a;
        a.deadline = uint64(block.timestamp + 1 days);
        a.calls = new IPQGate.Call[](1);
        a.calls[0] = IPQGate.Call({
            target: address(gate), value: 0, data: abi.encodeCall(IPQGate.scheduleClassicalChange, (newSafe)), minGas: 0
        });
        gate.execute(a, _sigs(gate.actionMessage(a), 1));
        (address pendingAddress, uint40 readyAt, bool pqOnly) = gate.pending();
        assertEq(pendingAddress, newSafe, "pending");
        assertEq(readyAt, block.timestamp + 14 days, "readyAt");
        assertFalse(pqOnly, "not pqOnly");

        gate.cancelClassicalChange(); // by the classical approver directly
        (, readyAt,) = gate.pending();
        assertEq(readyAt, 0, "cancelled");
        vm.expectRevert(IPQGate.NothingPending.selector);
        gate.applyClassicalChange();

        a.nonce = 1;
        gate.execute(a, _sigs(gate.actionMessage(a), 2));
        (, readyAt,) = gate.pending();
        vm.warp(readyAt);
        vm.prank(address(0xBEEF));
        gate.applyClassicalChange();
        assertEq(gate.classical(), newSafe, "classical changed");
        assertEq(gate.hatchDelay(), 30 days, "hatch kept with a new approver");
        (, readyAt,) = gate.pending();
        assertEq(readyAt, 0, "pending cleared");
    }
}
