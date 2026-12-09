// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IPQGate} from "../../src/IPQGate.sol";
import {PQGateBase, Target, Reverter} from "../utils/PQGateBase.sol";

/// @dev Creates a Target with CREATE2, so a call of an action can make the next call's target.
contract Create2Maker {
    function make(bytes32 salt) external returns (address) {
        return address(new Target{salt: salt}());
    }
}

/// @notice Gate-audit B5: F2-1 option A (ruling 19:52). In `_makeCalls`, a call with non-empty data to an
///         address with no code reverts `NoCodeAtTarget(i)`; order per call: InsufficientGas, NoCodeAtTarget,
///         CallFailed. Value-only calls are not checked. Serves `execute` and `hatchExecute`. H10 TEST KEYS ONLY.
contract B5_NoCodeTarget is PQGateBase {
    bytes internal constant MEMO = hex"01";

    function _noCode(uint256 i) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPQGate.NoCodeAtTarget.selector, i);
    }

    function _gate() internal returns (IPQGate) {
        return _deploy(1, 1, address(0), 0);
    }

    /// 1 (smallest input of F2-1): one call, 1 byte of data, to an address with no code. Before: it succeeded,
    /// ran nothing, used the nonce and the leaf. Now `NoCodeAtTarget(0)`, nothing moves, and the call is never made.
    function test_B5_dataToNoCodeReverts() public {
        IPQGate g = _gate();
        uint32 next0 = _next(g, 0);
        address plain = makeAddr("plain");
        IPQGate.Action memory a = _act(0, _calls(_call(plain, MEMO)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0));
        vm.expectCall(plain, MEMO, 0); // refused before the call (kills: check moved after the call)
        _execRevert(g, outsider, a, s, _noCode(0));
        assertEq(g.nonce(), 0, "nonce unchanged");
        assertEq(_next(g, 0), next0, "leaf unchanged");
    }

    /// 2: the codeless target is call 2 of 3; calls 0 and 1 are valid and are rolled back.
    function test_B5_thirdCallIndex() public {
        IPQGate g = _gate();
        uint32 next0 = _next(g, 0);
        IPQGate.Action memory a = _act(0, _calls(_poke(1), _poke(2), _call(makeAddr("plain"), MEMO)));
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)), _noCode(2));
        assertEq(target.count(), 0, "calls 0 and 1 rolled back");
        assertEq(g.nonce(), 0);
        assertEq(_next(g, 0), next0, "leaf unchanged");
    }

    /// 3: a value-only call (empty data) to a plain address still works, and the value arrives.
    function test_B5_valueOnlyToPlainAddressWorks() public {
        IPQGate g = _gate();
        address plain = makeAddr("plain");
        vm.deal(address(g), 5);
        IPQGate.Call memory c = _call(plain, "");
        c.value = 5;
        IPQGate.Action memory a = _act(0, _calls(c));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0));
        vm.expectCall(plain, 5, "", 1); // control: expectCall counts a call into an address with no code
        _exec(g, outsider, a, s);
        assertEq(plain.balance, 5, "value arrived");
        assertEq(address(g).balance, 0);
        assertEq(g.nonce(), 1);
    }

    /// 4: call 0 creates the target (CREATE2), call 1 calls it with data: passes, the check runs when call 1
    /// is reached.
    function test_B5_targetCreatedByEarlierCallPasses() public {
        IPQGate g = _gate();
        Create2Maker maker = new Create2Maker();
        bytes32 salt = keccak256("B5");
        address made = vm.computeCreate2Address(salt, keccak256(type(Target).creationCode), address(maker));
        assertEq(made.code.length, 0, "no code before the action");
        IPQGate.Action memory a = _act(
            0,
            _calls(_call(address(maker), abi.encodeCall(Create2Maker.make, (salt))), _call(made, abi.encodeCall(Target.poke, (7))))
        );
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)));
        assertEq(Target(made).count(), 1, "call 1 ran on the new code");
        assertEq(Target(made).last(), 7);
        assertEq(Target(made).lastSender(), address(g));
        assertEq(g.nonce(), 1);
    }

    /// 5: order. A codeless target with data AND a minGas the gate cannot give: InsufficientGas(0) first.
    function test_B5_orderInsufficientGasFirst() public {
        IPQGate g = _gate();
        IPQGate.Action memory a = _act(0, _calls(_callG(makeAddr("plain"), MEMO, HUGE_MIN_GAS)));
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)), _e(IPQGate.InsufficientGas.selector, 0));
    }

    /// 5b: order across calls: NoCodeAtTarget of call 0 before InsufficientGas of call 1.
    function test_B5_orderAcrossCalls() public {
        IPQGate g = _gate();
        IPQGate.Action memory a =
            _act(0, _calls(_call(makeAddr("plain"), MEMO), _callG(address(target), abi.encodeCall(Target.poke, (1)), HUGE_MIN_GAS)));
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)), _noCode(0));
    }

    /// 6: hatchExecute uses the same `_makeCalls`: NoCodeAtTarget(0), the hatch stays pending.
    function test_B5_hatchExecuteDataToNoCode() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        address plain = makeAddr("plain");
        IPQGate.Call[] memory c = _calls(_call(plain, MEMO));
        vm.prank(safe);
        g.hatchPropose(c);
        vm.warp(block.timestamp + HATCH);
        vm.expectCall(plain, MEMO, 0);
        vm.expectRevert(_noCode(0));
        vm.prank(safe);
        g.hatchExecute(c);
        (bytes32 hh,,) = g.hatch();
        assertEq(hh, keccak256(abi.encode(c)), "a refused hatch stays pending");
    }

    /// 6b: hatchExecute, order: InsufficientGas(0) before NoCodeAtTarget(0); value-only call 1 works.
    function test_B5_hatchExecuteOrderAndValueOnly() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        address plain = makeAddr("plain");
        IPQGate.Call[] memory st = _calls(_callG(plain, MEMO, HUGE_MIN_GAS));
        vm.prank(safe);
        g.hatchPropose(st);
        vm.warp(block.timestamp + HATCH);
        vm.expectRevert(_e(IPQGate.InsufficientGas.selector, 0));
        vm.prank(safe);
        g.hatchExecute(st);
        vm.deal(address(g), 3);
        IPQGate.Call memory v = _call(plain, "");
        v.value = 3;
        IPQGate.Call[] memory ok = _calls(_poke(1), v);
        vm.prank(safe);
        g.hatchPropose(ok);
        vm.warp(block.timestamp + HATCH);
        vm.prank(safe);
        g.hatchExecute(ok);
        assertEq(plain.balance, 3);
        assertEq(target.count(), 1);
    }

    /// 7: a target with code that reverts still gives CallFailed (unchanged). Control: expectCall counts a call
    /// made inside a frame that reverts, so the count-0 checks of tests 1 and 6 are not vacuous.
    function test_B5_codeThatRevertsStillCallFailed() public {
        IPQGate g = _gate();
        bytes memory d = abi.encodeCall(Reverter.fail, ());
        IPQGate.Action memory a = _act(0, _calls(_call(address(reverter), d)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0));
        vm.expectCall(address(reverter), d, 1);
        _execRevert(g, outsider, a, s, abi.encodeWithSelector(IPQGate.CallFailed.selector, 0, _nope()));
    }

    /// 8: an account with an EIP-7702 delegation designator (0xef0100 || address) has code: data to it passes
    /// and runs the delegate's code in the account's storage.
    function test_B5_eip7702DelegatedAccountPasses() public {
        IPQGate g = _gate();
        address eoa = makeAddr("eoa7702");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(target)));
        assertGt(eoa.code.length, 0, "designator counts as code");
        IPQGate.Action memory a = _act(0, _calls(_call(eoa, abi.encodeCall(Target.poke, (3)))));
        _exec(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)));
        assertEq(Target(eoa).count(), 1, "ran in the account's storage");
        assertEq(target.count(), 0, "not in the delegate's");
    }

    /// What option A breaks (stated in R-EXE-10): data to a precompile (no code) and a memo with value to a plain
    /// address are refused.
    function test_B5_breaksPrecompileAndMemo() public {
        IPQGate g = _gate();
        IPQGate.Action memory a = _act(0, _calls(_call(address(0x02), MEMO))); // SHA-256 precompile
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)), _noCode(0));
        vm.deal(address(g), 1);
        IPQGate.Call memory m = _call(makeAddr("plain"), MEMO);
        m.value = 1;
        a = _act(0, _calls(m));
        _execRevert(g, outsider, a, _sigsNext(g, _actionMessage(g, a), _u8(0)), _noCode(0));
        assertEq(address(g).balance, 1);
    }
}
