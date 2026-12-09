// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";
import {IPQGate} from "../src/IPQGate.sol";
import {PQGateHandler, CallSink} from "./utils/PQGateHandler.sol";
import {IPQNonce} from "./utils/PQGateBase.sol";

/// @notice GV-04 / AT-19: properties P1-P9, P12, P13, P15 of design §7.3 as invariants over
///         `PQGateHandler`'s fuzzed entry points, plus signature-mutation fuzzing. Beside the plan's
///         entry points the handler has directed probes: time limits at their edge (`edge`), removal
///         at k = active slots (`removeAtThreshold`), a key's last leaf and its exhaustion (`lastLeaf`)
///         and further gates of other shapes, at and one second below each delay floor
///         (`deployShape`).
/// forge-config: default.invariant.runs = 256
/// forge-config: default.invariant.depth = 64
/// forge-config: default.fuzz.runs = 1000
contract PQGateInvariantTest is Test {
    PQGateHandler internal h;
    IPQGate internal gate;
    CallSink internal sink;

    function setUp() public {
        h = new PQGateHandler();
        gate = h.gate();
        sink = h.sink();
        targetContract(address(h));
        targetSelector(FuzzSelector({addr: address(h), selectors: _entryPoints()}));
    }

    function _entryPoints() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](13);
        s[0] = PQGateHandler.execute.selector;
        s[1] = PQGateHandler.executePqOnly.selector;
        s[2] = PQGateHandler.hatchPropose.selector;
        s[3] = PQGateHandler.hatchExecute.selector;
        s[4] = PQGateHandler.applyClassicalChange.selector;
        s[5] = PQGateHandler.cancelClassicalChange.selector;
        s[6] = PQGateHandler.selfCallDirect.selector;
        s[7] = PQGateHandler.warp.selector;
        s[8] = PQGateHandler.outsideClone.selector;
        s[9] = PQGateHandler.edge.selector;
        s[10] = PQGateHandler.removeAtThreshold.selector;
        s[11] = PQGateHandler.lastLeaf.selector;
        s[12] = PQGateHandler.deployShape.selector;
    }

    // ------------------------------------------------------------------ invariants

    /// @notice P1: every call the sink received came from the gate, through an execute the model
    ///         authorised or an unvetoed, ready hatchExecute by the classical approver.
    function invariant_P1_callsOnlyWithAuthority() public view {
        assertEq(sink.count(), h.authorizedCalls(), "P1: sink calls != authorised calls");
        assertEq(_callsFrom(address(gate)), sink.count(), "P1: a sink call not sent by the gate");
    }

    /// @notice P2 (GV-30): `nonce` equals the number of successful `execute` calls and `pqNonce` the
    ///         number of successful `executePqOnly` calls; neither moves on any other call.
    function invariant_P2_nonceStepsByOne() public view {
        assertEq(gate.nonce(), h.ghostNonce(), "P2: nonce");
        assertEq(IPQNonce(address(gate)).pqNonce(), h.ghostPqNonce(), "P2: pqNonce");
    }

    /// @notice P3: an installed slot's `next` is past every leaf the gate accepted for its key.
    function invariant_P3_nextOnlyIncreases() public view {
        for (uint8 s; s < 16; ++s) {
            (bool active,, uint32 next,,,) = gate.signer(s);
            if (active) assertGe(next, h.ghostNext(s), "P3");
        }
    }

    /// @notice P4: no identifier was accepted for installation twice, and each stays seen; and
    ///         `seenLmsId` of every identifier the handler ever sent equals the model's (R-KEY-1.4,
    ///         R-KEY-2): none forgotten, none marked without an install.
    function invariant_P4_noIdTwice() public view {
        uint256 u = h.ghostUsedIdsLength();
        for (uint256 i; i < u; ++i) {
            bytes16 id = h.ghostUsedIds(i);
            assertEq(gate.seenLmsId(id), h.mSeen(id), "P4: seenLmsId differs from the model");
        }
        uint256 n = h.ghostSeenLength();
        for (uint256 i; i < n; ++i) {
            bytes16 id = h.ghostSeen(i);
            assertTrue(gate.seenLmsId(id), "P4: not seen");
            for (uint256 j = i + 1; j < n; ++j) {
                assertTrue(h.ghostSeen(j) != id, "P4: identifier installed twice");
            }
        }
    }

    /// @notice P5: 1 <= threshold <= active slots <= 16.
    function invariant_P5_thresholdBounds() public view {
        uint256 active;
        for (uint8 s; s < 16; ++s) {
            (bool a,,,,,) = gate.signer(s);
            if (a) active++;
        }
        uint256 bits = gate.activeSlots();
        uint256 popcount;
        for (; bits != 0; bits &= bits - 1) {
            popcount++;
        }
        assertEq(popcount, active, "P5: activeSlots");
        assertGe(gate.threshold(), 1, "P5: threshold 0");
        assertLe(gate.threshold(), active, "P5: threshold > active");
        assertLe(active, 16, "P5");
    }

    /// @notice P6: once classical has been 0, hatchDelay stays 0 (also after a new approver).
    function invariant_P6_noHatchAfterPhase2() public view {
        if (h.everPhase2() || gate.classical() == address(0)) assertEq(gate.hatchDelay(), 0, "P6");
    }

    /// @notice P7 (GV-30): no accepted ordinary action used a leaf at or above 2^h - 32 and no accepted
    ///         PQ-only operation one at or above 2^h - 16; only key-only actions use the last 16.
    function invariant_P7_reservedOnlyKeyOnlyOrPqOnly() public view {
        assertEq(h.p7Misuse(), 0, "P7");
    }

    /// @notice P15 (GV-30; stateful, with conditions): whatever came before, in phase 1 a key-only
    ///         eviction from the classical approver (replaceSignerKey with a fresh key, plus
    ///         cancelClassicalChange if a change is pending) signed by k slots at leaves in
    ///         [2^h - 16, 2^h) succeeds. Tried on a snapshot by `PQGateHandler.p15Probe`.
    function invariant_P15_evictionAlwaysPossible() public {
        (bool checked, bool ok) = h.p15Probe();
        if (checked) assertTrue(ok, "P15: key-only eviction in the last 16 leaves refused");
    }

    /// @notice P8: the logic's storage holds only `initialized` (slot 0, byte 20, §5.1.3) and it made
    ///         no call.
    function invariant_P8_logicStorageEmpty() public view {
        address logic = h.logic();
        assertEq(vm.load(logic, 0), bytes32(uint256(1) << 160), "P8: slot 0");
        for (uint256 i = 1; i < 38; ++i) {
            assertEq(vm.load(logic, bytes32(i)), bytes32(0), "P8: slot not empty");
        }
        assertEq(_callsFrom(logic), 0, "P8: the logic made a call");
        _noIdSeen(logic, "P8: the logic marked an identifier seen");
    }

    /// @notice P9: an action or hatch with a failing or starved call changed nothing; nor did any
    ///         other call the model says must be refused (§6 "reverts" = no state change).
    function invariant_P9_failedCallChangesNothing() public view {
        assertEq(h.p9Changed(), 0, "P9: failing call changed the gate");
        assertEq(h.rejectedChanged(), 0, "P9: refused call changed the gate");
    }

    /// @notice P12: the clone made without the factory has empty storage and made no call.
    function invariant_P12_outsideCloneInert() public view {
        address o = h.outside();
        for (uint256 i; i < 38; ++i) {
            assertEq(vm.load(o, bytes32(i)), bytes32(0), "P12: storage");
        }
        assertEq(_callsFrom(o), 0, "P12: the clone made a call");
        assertEq(h.outsideAccepted(), 0, "P12: a call was accepted");
        _noIdSeen(o, "P12: the clone marked an identifier seen");
    }

    /// @notice The handler's model and the gate agree in both directions over the whole campaign: no
    ///         call the design says must work was refused (`unexpectedRevert`), no call it says must
    ///         fail was accepted (`wronglyAccepted`, gate deployments included), and every gate the
    ///         factory deployed holds the settings it was given.
    function invariant_modelAgreesWithGate() public view {
        assertEq(h.unexpectedRevert(), 0, "a call the model expected to work was refused");
        assertEq(h.wronglyAccepted(), 0, "a call the model says must fail was accepted");
        assertEq(h.shapeWrong(), 0, "a deployed gate differs from its GateInit");
    }

    /// @notice P13: no hatchPropose succeeded before the cooldown of the last veto ended.
    function invariant_P13_noProposeInCooldown() public view {
        assertEq(h.p13Early(), 0, "P13");
    }

    // ------------------------------------------------------------------ fuzz

    /// @notice Any change to one signature of a valid action makes `execute` refuse it, with no
    ///         call and no nonce step.
    function testFuzz_execute_mutatedSignatureNeverPasses(bytes32 flip, uint16 at) public {
        vm.assume(flip != 0);
        (IPQGate.Action memory a, IPQGate.SignerSig[] memory sigs) = h.signedSinkAction(at);
        bytes memory s = sigs[at % sigs.length].lmsSig;
        uint256 pos = uint256(at) % s.length;
        bool changed;
        for (uint256 j; j < 32 && pos + j < s.length; ++j) {
            s[pos + j] = s[pos + j] ^ flip[j];
            changed = changed || flip[j] != 0;
        }
        vm.assume(changed);
        uint64 n = gate.nonce();
        vm.prank(h.mClassical());
        (bool ok,) = address(gate).call(abi.encodeCall(IPQGate.execute, (a, sigs)));
        assertFalse(ok, "mutated signature passed");
        assertEq(sink.count(), 0, "call made");
        assertEq(gate.nonce(), n, "nonce moved");
    }

    /// @notice The unmutated base of the fuzz test passes, so the fuzz test's refusals are the
    ///         mutation's doing.
    function test_unmutatedSignaturePasses() public {
        (IPQGate.Action memory a, IPQGate.SignerSig[] memory sigs) = h.signedSinkAction(7);
        vm.prank(h.mClassical());
        gate.execute(a, sigs);
        assertEq(sink.count(), 1);
        assertEq(gate.nonce(), 1);
    }

    // ------------------------------------------------------------------ reach

    /// @notice 64 episodes of 64 pseudo-random handler calls, each from the fresh 2-of-4 gate (as a
    ///         campaign run): prints calls per entry point (did work / reverted) and the states
    ///         reached, summed over the episodes; asserts every state the invariants need was
    ///         reached, that no call the model expected to work was refused, and every invariant at
    ///         the end of each episode.
    function test_handlerReach() public {
        string[13] memory names = [
            "execute",
            "executePqOnly",
            "hatchPropose",
            "hatchExecute",
            "applyClassicalChange",
            "cancelClassicalChange",
            "selfCallDirect",
            "warp",
            "outsideClone",
            "edge",
            "removeAtThreshold",
            "lastLeaf",
            "deployShape"
        ];
        bytes32[50] memory states = [
            bytes32("phase1Steps"),
            bytes32("phase2Steps"),
            bytes32("hatchProposed"),
            bytes32("hatchVetoed"),
            bytes32("hatchExecuted"),
            bytes32("clsScheduled"),
            bytes32("clsCancelledByClassical"),
            bytes32("clsCancelledBySelf"),
            bytes32("clsAppliedTo0"),
            bytes32("clsAppliedToSafe"),
            bytes32("reservedLeafKeyOnly"),
            bytes32("reservedLeafPqOnly"),
            bytes32("signerReplaced"),
            bytes32("signerRemoved"),
            bytes32("signerAdded"),
            bytes32("thresholdSet"),
            bytes32("op2NothingPending"),
            bytes32("pqEvictionLeafRefused"), // GV-30
            bytes32("pqLeaf2hMinus17"), // GV-30
            bytes32("cancelClsAtReservedLeaf"), // GV-30
            bytes32("removeAtKRefused"),
            bytes32("removeAfterLower"),
            bytes32("lastLeafUsed"),
            bytes32("exhaustedRefused"),
            bytes32("shapeAccepted"),
            bytes32("shapeAtDropFloor"),
            bytes32("shapeAtHatchFloor"),
            bytes32("shapeDropFloorMinus1Refused"),
            bytes32("shapeHatchFloorMinus1Refused"),
            // edge<w>/<side>: w 0 execute deadline, 1 PQ-only deadline, 2 hatch ready, 3 hatch expiry,
            // 4 classical change ready, 5 its expiry, 6 cooldown end; side 0 = 1 s before, 1 = at,
            // 2 = 1 s after; counted only when the gate did what the design says
            "edge0/0", "edge0/1", "edge0/2", "edge1/0", "edge1/1", "edge1/2", "edge2/0",
            "edge2/1", "edge2/2", "edge3/0", "edge3/1", "edge3/2", "edge4/0", "edge4/1",
            "edge4/2", "edge5/0", "edge5/1", "edge5/2", "edge6/0", "edge6/1", "edge6/2"
        ];
        uint256[13] memory done;
        uint256[13] memory reverted;
        uint256[50] memory seen;
        uint256 p15Checked;
        uint256 invalidRefused;
        for (uint256 ep; ep < 64; ++ep) {
            uint256 snap = vm.snapshotState();
            for (uint256 i; i < 64; ++i) {
                (uint256 e, bool ok, bool invalid) = _step(uint256(keccak256(abi.encode("GV-04 reach", ep, i))));
                if (ok) done[e]++;
                else reverted[e]++;
                if (!ok && invalid) invalidRefused++;
            }
            p15Checked += _checkAll();
            for (uint256 j; j < states.length; ++j) {
                seen[j] += h.reached(states[j]);
            }
            vm.revertToState(snap);
        }
        uint256 calls;
        uint256 revs;
        for (uint256 e; e < 13; ++e) {
            console.log(
                string.concat(
                    "REACH ", names[e], " calls ", vm.toString(done[e] + reverted[e]), " did-work ", vm.toString(done[e])
                )
            );
            calls += done[e] + reverted[e];
            revs += reverted[e];
        }
        console.log(string.concat("REACH total calls ", vm.toString(calls), " reverted ", vm.toString(revs)));
        assertLt(revs * 2, calls, "half or more of the handler calls reverted");
        console.log("REACH invalid signatures refused", invalidRefused);
        for (uint256 j; j < states.length; ++j) {
            console.log(string.concat("REACH ", string(abi.encodePacked(states[j]))), seen[j]);
        }
        assertGt(invalidRefused, 0, "no invalid signature tried");
        console.log("REACH P15 probes run", p15Checked);
        assertGt(p15Checked, 0, "P15 never probed");
        for (uint256 j; j < states.length; ++j) {
            assertGt(seen[j], 0, string(abi.encodePacked(states[j])));
        }
    }

    /// @dev One handler call chosen by r; e = entry point index; invalid = a deliberately invalid
    ///      execute or executePqOnly.
    function _step(uint256 r) internal returns (uint256 e, bool ok, bool invalid) {
        e = r % 13;
        uint256 s = r >> 8;
        bool valid = (r >> 4) % 2 != 0;
        bytes memory data;
        if (e == 0) data = abi.encodeCall(PQGateHandler.execute, (s, valid));
        // forge-lint: disable-next-line(unsafe-typecast)
        else if (e == 1) data = abi.encodeCall(PQGateHandler.executePqOnly, (uint8(s >> 64), s, valid));
        else if (e == 2) data = abi.encodeCall(PQGateHandler.hatchPropose, (s));
        else if (e == 3) data = abi.encodeCall(PQGateHandler.hatchExecute, (s));
        else if (e == 4) data = abi.encodeCall(PQGateHandler.applyClassicalChange, ());
        else if (e == 5) data = abi.encodeCall(PQGateHandler.cancelClassicalChange, (valid));
        // forge-lint: disable-next-line(unsafe-typecast)
        else if (e == 6) data = abi.encodeCall(PQGateHandler.selfCallDirect, (uint8(s)));
        // forge-lint: disable-next-line(unsafe-typecast)
        else if (e == 7) data = abi.encodeCall(PQGateHandler.warp, (uint32(s)));
        // forge-lint: disable-next-line(unsafe-typecast)
        else if (e == 8) data = abi.encodeCall(PQGateHandler.outsideClone, (uint8(s)));
        // forge-lint: disable-next-line(unsafe-typecast)
        else if (e == 9) data = abi.encodeCall(PQGateHandler.edge, (uint8(s), uint8(s >> 8), s >> 16));
        else if (e == 10) data = abi.encodeCall(PQGateHandler.removeAtThreshold, (s, valid));
        else if (e == 11) data = abi.encodeCall(PQGateHandler.lastLeaf, (s, valid));
        else data = abi.encodeCall(PQGateHandler.deployShape, (s));
        (ok,) = address(h).call(data);
        invalid = e < 2 && h.isInvalid(s, valid);
    }

    function _checkAll() internal returns (uint256 p15) {
        invariant_P1_callsOnlyWithAuthority();
        invariant_P2_nonceStepsByOne();
        invariant_P3_nextOnlyIncreases();
        invariant_P4_noIdTwice();
        invariant_P5_thresholdBounds();
        invariant_P6_noHatchAfterPhase2();
        invariant_P7_reservedOnlyKeyOnlyOrPqOnly();
        invariant_P8_logicStorageEmpty();
        invariant_P9_failedCallChangesNothing();
        invariant_P12_outsideCloneInert();
        invariant_P13_noProposeInCooldown();
        invariant_modelAgreesWithGate();
        (bool checked, bool ok) = h.p15Probe(); // invariant_P15, counted
        if (checked) assertTrue(ok, "P15: key-only eviction in the last 16 leaves refused");
        if (checked) p15 = 1;
    }

    /// @dev `seenLmsId` of every identifier the handler used is false in `a` (its slot-37 mapping).
    function _noIdSeen(address a, string memory why) internal view {
        uint256 u = h.ghostUsedIdsLength();
        for (uint256 i; i < u; ++i) {
            assertEq(vm.load(a, keccak256(abi.encode(h.ghostUsedIds(i), uint256(37)))), bytes32(0), why);
        }
    }

    function _callsFrom(address a) internal view returns (uint256 n) {
        uint256 c = sink.count();
        for (uint256 i; i < c; ++i) {
            if (sink.senders(i) == a) n++;
        }
    }
}
