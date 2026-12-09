// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IPQGate} from "../../src/IPQGate.sol";
import {PQGateBase} from "../utils/PQGateBase.sol";

/// @notice F2-3 and F2-4 (KNOWN-ISSUES.md) are covered by B2_PopLeaf (C3, C4). This adds the
///         one case B2 lacks: a call's value above the gate's balance fails the call. H10 TEST KEYS ONLY.
contract B4_GateGaps is PQGateBase {
    /// F2-4: the gate holds 4 wei, the call asks for 5: `CallFailed(0, "")` (no return data), nothing moves.
    function test_F2_4_valueAboveBalanceFails() public {
        IPQGate g = _deploy(1, 1, address(0), 0);
        vm.deal(address(g), 4);
        IPQGate.Call memory c = _poke(1);
        c.value = 5;
        IPQGate.Action memory a = _act(0, _calls(c));
        _execRevert(
            g,
            outsider,
            a,
            _sigsNext(g, _actionMessage(g, a), _u8(0)),
            abi.encodeWithSelector(IPQGate.CallFailed.selector, uint256(0), bytes(""))
        );
        assertEq(address(g).balance, 4, "gate kept its balance");
        assertEq(target.count(), 0);
        assertEq(g.nonce(), 0);
    }
}
