// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IPQGate} from "../../src/IPQGate.sol";
import {PQGateBase} from "../utils/PQGateBase.sol";

/// @notice Gate-audit B2: fix of F2-2 (R-KEY-1 refuses a proof of possession at a leaf
///         q >= 2^h - RESERVED_LEAVES with `ReservedLeaf(slot)`, checked after `InvalidSignature`),
///         plus test gaps C3 and C4 from R2. H10 TEST KEYS ONLY: 2^10 - 32 = 992 (RESERVED_H10).
contract B2_PopLeaf is PQGateBase {
    uint32 internal constant LAST_LEAF_H10 = 1023;
    uint32 internal constant BELOW_RESERVED_H10 = RESERVED_H10 - 1; // 991 = 2^10 - 33

    /// @dev Keys `idx` with pops at `leaves` (one per slot), classical 0, hatch 0.
    function _deployAt(uint256[] memory idx, uint8 k, uint32[] memory leaves, bytes32 salt)
        internal
        returns (IPQGate.GateInit memory init, address p, bytes[] memory pops)
    {
        init = _init(idx, k, address(0), 0);
        p = factory.predict(init, salt);
        pops = new bytes[](idx.length);
        for (uint256 i; i < idx.length; ++i) {
            pops[i] = _pop(p, uint8(i), idx[i], leaves[i]);
        }
    }

    function _reserved(uint8 slot) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPQGate.ReservedLeaf.selector, slot);
    }

    function _callFailedReserved(uint8 slot) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPQGate.CallFailed.selector, uint256(0), _reserved(slot));
    }

    // ------------------------------------------------------------ initialize (R-INI-4)

    /// F2-2 smallest input: keys 0, 1, 2; k 3; classical 0; hatch 0; pops at 0, 0, 1023.
    /// Before the fix: deployed, leavesLeft(2) == 0, every execute LeafAlreadyUsed(2, 1024).
    function test_F2_2_initPopAtLastLeafRefused() public {
        bytes32 salt = bytes32(uint256(0xC2));
        (IPQGate.GateInit memory init, address p, bytes[] memory pops) =
            _deployAt(_ids(3), 3, _u32(0, 0, LAST_LEAF_H10), salt);
        vm.expectRevert(_reserved(2));
        factory.deploy(init, salt, pops);
        assertEq(p.code.length, 0, "no gate at the predicted address");
    }

    /// The first reserved leaf, 2^10 - 32, is refused too.
    function test_F2_2_initPopAtFirstReservedLeafRefused() public {
        bytes32 salt = bytes32(uint256(0xC3));
        (IPQGate.GateInit memory init,, bytes[] memory pops) = _deployAt(_ids(3), 3, _u32(0, RESERVED_H10, 0), salt);
        vm.expectRevert(_reserved(1));
        factory.deploy(init, salt, pops);
    }

    /// Slot 0 is checked too (kills T2's M10: the check skipped when slot == 0).
    function test_F2_2_initSlot0PopAtReservedLeafRefused() public {
        bytes32 salt = bytes32(uint256(0xC6));
        (IPQGate.GateInit memory init,, bytes[] memory pops) = _deployAt(_ids(3), 3, _u32(RESERVED_H10, 0, 0), salt);
        vm.expectRevert(_reserved(0));
        factory.deploy(init, salt, pops);
    }

    /// §6.0 order: a pop that does not verify reports InvalidSignature, not ReservedLeaf.
    function test_F2_2_initBadPopAtReservedLeafIsInvalidSignature() public {
        bytes32 salt = bytes32(uint256(0xC4));
        (IPQGate.GateInit memory init,, bytes[] memory pops) = _deployAt(_ids(3), 3, _u32(0, 0, 0), salt);
        pops[2] = _pop(address(0xdead), 2, 2, LAST_LEAF_H10); // signed for another gate
        vm.expectRevert(abi.encodeWithSelector(IPQGate.InvalidSignature.selector, uint8(2)));
        factory.deploy(init, salt, pops);
    }

    /// Boundary: a pop at 2^10 - 33 still installs; next = 2^10 - 32. Residual (reported): that slot
    /// cannot sign an ordinary action (ReservedLeaf), only key-only and PQ-only ones, so the quorum
    /// repairs it with one key-only replaceSignerKey; the gate is not locked.
    function test_F2_2_initPopBelowReservedInstalls() public {
        bytes32 salt = bytes32(uint256(0xC5));
        (IPQGate.GateInit memory init, address p, bytes[] memory pops) =
            _deployAt(_ids(3), 3, _u32(0, 0, BELOW_RESERVED_H10), salt);
        IPQGate g = IPQGate(factory.deploy(init, salt, pops));
        assertEq(address(g), p);
        assertEq(_next(g, 2), RESERVED_H10);
        assertEq(g.leavesLeft(2), 32);

        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _execRevert(g, outsider, a, _sigs(g, _actionMessage(g, a), _u8(0, 1, 2), _u32(1, 1, RESERVED_H10)), _reserved(2));

        IPQGate.Action memory r = _act(
            0, _calls(_call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (2, _key(5), _pop(address(g), 2, 5, 0)))))
        );
        _exec(g, outsider, r, _sigs(g, _actionMessage(g, r), _u8(0, 1, 2), _u32(1, 1, RESERVED_H10)));
        keyOf[address(g)][2] = 5 + 1;
        assertEq(_next(g, 2), 1);

        a = _act(1, _calls(_poke(1)));
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1, 2)));
        assertEq(target.count(), 1);
    }

    // ------------------------------------------------------------ addSigner (R-MGT-1) as an executed action

    function test_F2_2_addSignerPopAtReservedLeafRefused() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        IPQGate.Action memory a = _act(
            0,
            _calls(_call(address(g), abi.encodeCall(IPQGate.addSigner, (2, _key(5), _pop(address(g), 2, 5, LAST_LEAF_H10)))))
        );
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)), _callFailedReserved(2));
        a = _act(
            0, _calls(_call(address(g), abi.encodeCall(IPQGate.addSigner, (2, _key(5), _pop(address(g), 2, 5, RESERVED_H10)))))
        );
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)), _callFailedReserved(2));
        assertEq(g.nonce(), 0);
        assertEq(g.leavesLeft(2), 0, "slot 2 still inactive");
    }

    function test_F2_2_addSignerPopBelowReservedInstalls() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        IPQGate.Action memory a = _act(
            0,
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.addSigner, (2, _key(5), _pop(address(g), 2, 5, BELOW_RESERVED_H10))))
            )
        );
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)));
        assertEq(_next(g, 2), RESERVED_H10);
        assertEq(g.leavesLeft(2), 32);
    }

    // ------------------------------------------------------------ H15 boundary (RV2-3): the ceiling uses the key's own height

    /// Sparse H15 TEST key: pop at 2^15 - 32 = 32736 refused.
    function test_F2_2_addSignerH15PopAtReservedLeafRefused() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        IPQGate.Action memory a = _act(
            0,
            _calls(
                _call(
                    address(g),
                    abi.encodeCall(IPQGate.addSigner, (2, _key(H15_KEY), _pop(address(g), 2, H15_KEY, H15_LEAVES - 32)))
                )
            )
        );
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)), _callFailedReserved(2));
        assertEq(g.nonce(), 0);
    }

    /// Sparse H15 TEST key: pop at 2^15 - 33 = 32735 installs (an H10 ceiling would refuse it).
    function test_F2_2_addSignerH15PopBelowReservedInstalls() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        IPQGate.Action memory a = _act(
            0,
            _calls(
                _call(
                    address(g),
                    abi.encodeCall(IPQGate.addSigner, (2, _key(H15_KEY), _pop(address(g), 2, H15_KEY, H15_LEAVES - 33)))
                )
            )
        );
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)));
        assertEq(_next(g, 2), H15_LEAVES - 32);
        assertEq(g.leavesLeft(2), 32);
    }

    // ------------------------------------------------------------ replaceSignerKey (R-MGT-2) as an executed action

    /// Before the fix: 2-of-2, slot 1 replaced by key 5 with a pop at 1023, then locked for good.
    function test_F2_2_replacePopAtReservedLeafRefused() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        IPQGate.Action memory a = _act(
            0,
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (1, _key(5), _pop(address(g), 1, 5, LAST_LEAF_H10))))
            )
        );
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)), _callFailedReserved(1));
        a = _act(
            0,
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (1, _key(5), _pop(address(g), 1, 5, RESERVED_H10))))
            )
        );
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)), _callFailedReserved(1));
        assertEq(g.nonce(), 0);
        assertEq(_next(g, 1), 1, "old key kept");

        // the gate still acts
        a = _act(0, _calls(_poke(1)));
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)));
        assertEq(target.count(), 1);
    }

    function test_F2_2_replacePopBelowReservedInstalls() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        IPQGate.Action memory a = _act(
            0,
            _calls(
                _call(
                    address(g), abi.encodeCall(IPQGate.replaceSignerKey, (1, _key(5), _pop(address(g), 1, 5, BELOW_RESERVED_H10)))
                )
            )
        );
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)));
        assertEq(_next(g, 1), RESERVED_H10);
        assertEq(g.leavesLeft(1), 32);
    }

    // ------------------------------------------------------------ test gaps from R2 (C3, C4)

    /// C3: a nested `execute` made by the gate itself in phase 1 is not the approver.
    function test_C3_nestedExecuteNotClassical() public {
        IPQGate g = _deploy(1, 1, safe, 0);
        IPQGate.Action memory b = _act(1, _calls(_poke(9)));
        IPQGate.SignerSig[] memory sb = _sigs(g, _actionMessage(g, b), _u8(0), _u32(2, 0)); // leaf 2 (only the first is used)
        IPQGate.Action memory a = _act(0, _calls(_call(address(g), abi.encodeCall(IPQGate.execute, (b, sb)))));
        IPQGate.SignerSig[] memory sa = _sigs(g, _actionMessage(g, a), _u8(0), _u32(1, 0)); // leaf 1
        _execRevert(
            g,
            safe,
            a,
            sa,
            abi.encodeWithSelector(IPQGate.CallFailed.selector, 0, abi.encodeWithSelector(IPQGate.NotClassical.selector))
        );
        assertEq(target.count(), 0);
        assertEq(g.nonce(), 0);
    }

    /// C4: `Call.value` is sent.
    function test_C4_callValueIsSent() public {
        IPQGate g = _deploy(1, 1, address(0), 0);
        vm.deal(address(g), 1 ether);
        IPQGate.Call memory c = _poke(1);
        c.value = 5;
        IPQGate.Action memory a = _act(0, _calls(c));
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)));
        assertEq(address(target).balance, 5, "target got the value");
        assertEq(address(g).balance, 1 ether - 5, "gate paid it");
    }
}
