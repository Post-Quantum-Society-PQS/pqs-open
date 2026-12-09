// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IPQGate, IPQGateFactory} from "./IPQGate.sol";

/// @title Live-proof test wallet: test ether booked per gate, paid out on that gate's call
/// @notice UNAUDITED RESEARCH CODE. TEST NETWORKS ONLY. Never send it anything of value.
///         One shared contract. It keeps a balance per address; `send` moves the balance of
///         whoever calls it, and nothing else moves one. A visitor's balance is booked under
///         their gate's address, and a gate makes a call only after its LMS signature check
///         passed. A gate takes no ether itself, which is why the demo needs this contract.
/// @dev Not upgradeable, no owner, no fee. The constructor refuses Ethereum mainnet (chain id 1);
///      it cannot tell other chains apart, so do not deploy it anywhere ether has value.
///      Produced with AI models; no person has checked it.
contract LiveProofWallet {
    /// @notice The gate factory `open` deploys through.
    IPQGateFactory public immutable FACTORY;

    /// @notice Test ether booked under each address (a gate, for the demo).
    mapping(address => uint256) public balanceOf;

    event Deposited(address indexed gate, address indexed from, uint256 amount);
    event Sent(address indexed gate, address indexed to, uint256 amount);

    error MainnetNotAllowed();
    error SendFailed();

    constructor(IPQGateFactory factory) {
        if (block.chainid == 1) revert MainnetNotAllowed();
        FACTORY = factory;
    }

    /// @notice Book `msg.value` under the gate with these settings, creating it through the
    ///         factory if it is not there yet. Its address is `FACTORY.predict(init, salt)`,
    ///         whoever calls.
    /// @dev The factory lets anyone deploy a gate from the same arguments, which are public once
    ///      this call is pending. So an existing gate is not an error here: `pops` is then unused.
    function open(IPQGate.GateInit calldata init, bytes32 salt, bytes[] calldata pops)
        external
        payable
        returns (address gate)
    {
        gate = FACTORY.predict(init, salt);
        if (gate.code.length == 0) FACTORY.deploy(init, salt, pops);
        balanceOf[gate] += msg.value;
        emit Deposited(gate, msg.sender, msg.value);
    }

    /// @notice Send `amount` of the caller's own balance to `to`. For the demo the caller is a
    ///         gate, inside an action its LMS signers signed. Reverts if the balance is too small.
    function send(address payable to, uint256 amount) external {
        balanceOf[msg.sender] -= amount; // checked: reverts on underflow; written before the call
        emit Sent(msg.sender, to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}
