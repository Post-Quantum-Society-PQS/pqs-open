// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {LmsHarness} from "./utils/LmsSigner.sol";
import {Rfc8554Vectors as V} from "lms-verifier/test/utils/Rfc8554Vectors.sol";
import {IPQGate, IPQGateFactory} from "../src/IPQGate.sol";
import {PQGateBase, Target, Reverter, Writer, GasProbe, Reenter} from "./utils/PQGateBase.sol";

/// @notice Spec-driven unit, rejection and order tests of the post-quantum gate (GV-03).
/// Written by an AI agent from §5.1, §6.0–§6.9 and §9.2 of the gate's design document, which is
/// not published (README.md, "Labels in the code"), and from `IPQGate.sol` only; that agent did not
/// read the gate's source. The factory is deployed by artifact name so this file compiles
/// against the interface alone. Messages are built here with `abi.encode` per §5.1.4.
/// Each test carries `/// rules: …; order: <function>` for the rule-to-test map (GV-22).
/// Keys are GateKeys' H10 TEST keys (their secrets are public).

contract PQGateTest is PQGateBase {
    // =================================================================== AT-01 deployment

    /// rules: R-INI-1, R-INI-2, R-INI-3, R-INI-4, R-KEY-1, R-LMS-1; order: initialize
    function test_AT01_deploy3of5() public {
        IPQGate.GateInit memory init = _init(_ids(5), 3, safe, HATCH);
        bytes32 salt = bytes32(uint256(0xabc));
        address p = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](5);
        for (uint256 i; i < 5; ++i) {
            pops[i] = _pop(p, uint8(i), i, 0);
        }
        vm.recordLogs();
        address gate = factory.deploy(init, salt, pops);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(gate, p, "address == predict");
        IPQGate g = IPQGate(gate);

        uint256 j;
        bool deployedSeen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(factory) && logs[i].topics[0] == IPQGateFactory.GateDeployed.selector) {
                assertEq(logs[i].topics[1], bytes32(uint256(uint160(gate))));
                assertEq(logs[i].data, abi.encode(salt), "GateDeployed carries the caller's salt (ruling)");
                deployedSeen = true;
            }
            if (logs[i].emitter != gate) continue;
            if (j < 5) {
                assertEq(logs[i].topics[0], IPQGate.SignerSet.selector, "SignerSet in slot order");
                assertEq(logs[i].topics[1], bytes32(j));
                assertEq(logs[i].data, abi.encode(_id(j), _key(j), uint32(1)));
            } else {
                assertEq(logs[i].topics[0], IPQGate.Initialized.selector, "Initialized last");
                assertEq(logs[i].data, abi.encode(safe, uint8(3), DROP, HATCH));
            }
            ++j;
        }
        assertEq(j, 6, "five SignerSet + Initialized, no ThresholdChanged");
        assertTrue(deployedSeen, "GateDeployed");

        assertEq(g.threshold(), 3);
        assertEq(g.activeSlots(), 0x1f);
        assertEq(g.classical(), safe);
        assertEq(g.dropDelay(), DROP);
        assertEq(g.hatchDelay(), HATCH);
        assertEq(g.nonce(), 0);
        for (uint8 i; i < 5; ++i) {
            _checkFreshSigner(g, i);
        }
        (bool act5,,,,,) = g.signer(5);
        assertFalse(act5);
        _checkNothingPending(g);
        _assertP5(g);
    }

    function _checkFreshSigner(IPQGate g, uint8 i) internal {
        assertTrue(g.seenLmsId(_id(i)));
        (bool active, bytes16 id, uint32 next, uint8 lt, uint8 ot, bytes32 root) = g.signer(i);
        assertTrue(active);
        assertEq(id, _id(i));
        assertEq(next, 1);
        assertEq(lt, 6);
        assertEq(ot, 3);
        assertEq(root, _rootOf(_key(i)));
        assertEq(g.leavesLeft(i), 1023);
    }

    function _checkNothingPending(IPQGate g) internal view {
        (address pc, uint40 pr, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertEq(pr, 0);
        assertFalse(pp);
        (bytes32 hh, uint40 hr, uint40 hb) = g.hatch();
        assertEq(hh, bytes32(0));
        assertEq(hr, 0);
        assertEq(hb, 0);
    }

    /// @notice The storage of a deployed gate is the §5.1.3 layout (RF4 and other tests rely on it);
    ///         a pop at leaf 7 gives next = 8 (R-KEY-1 step 4).
    /// rules: R-KEY-1, R-INI-4; order: initialize
    function test_layoutMatchesDesign() public {
        IPQGate.GateInit memory init = _init(_ids(2), 2, safe, HATCH);
        bytes32 salt = bytes32(uint256(0xdef));
        address p = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](2);
        pops[0] = _pop(p, 0, 0, 0);
        pops[1] = _pop(p, 1, 1, 7);
        vm.expectEmit(p);
        emit IPQGate.SignerSet(1, _id(1), _key(1), 8);
        factory.deploy(init, salt, pops);

        uint256 w0 = uint256(vm.load(p, bytes32(0)));
        assertEq(uint64(w0), 0, "nonce");
        assertEq(uint8(w0 >> 64), 2, "threshold");
        assertEq(uint8(w0 >> 72), 2, "activeCount");
        assertEq(uint16(w0 >> 80), 3, "activeSlots");
        assertEq(uint32(w0 >> 96), DROP, "dropDelay");
        assertEq(uint32(w0 >> 128), HATCH, "hatchDelay");
        assertEq(uint8(w0 >> 160), 1, "initialized");
        assertEq(w0 >> 168, 0);
        assertEq(vm.load(p, bytes32(uint256(1))), bytes32(uint256(uint160(safe))), "classical");
        for (uint256 s = 2; s <= 4; ++s) {
            assertEq(vm.load(p, bytes32(s)), bytes32(0));
        }
        for (uint256 i; i < 2; ++i) {
            uint256 w = uint256(vm.load(p, bytes32(SIGNERS_SLOT + 2 * i)));
            assertEq(bytes16(uint128(w)), _id(i), "lmsId");
            assertEq(uint32(w >> 128), i == 0 ? 1 : 8, "next");
            assertEq(uint8(w >> 160), 6, "lmsType");
            assertEq(uint8(w >> 168), 3, "otsType");
            assertEq(vm.load(p, bytes32(SIGNERS_SLOT + 2 * i + 1)), _rootOf(_key(i)), "root");
            assertEq(vm.load(p, keccak256(abi.encode(_id(i), SEEN_SLOT))), bytes32(uint256(1)), "seenLmsId");
        }
        assertEq(IPQGate(p).leavesLeft(1), 1024 - 8);
    }

    // =================================================================== AT-02

    /// rules: R-KEY-1, R-INI-4; order: initialize
    function test_AT02_badPop() public {
        IPQGate.GateInit memory init = _init(_ids(2), 1, safe, HATCH);
        bytes32 salt = bytes32(uint256(1));
        address p = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](2);
        pops[0] = _pop(p, 0, 0, 0);
        pops[1] = _pop(p, 0, 1, 0); // key 1's pop, but over slot 0's message
        vm.expectRevert(_e(IPQGate.InvalidSignature.selector, 1));
        factory.deploy(init, salt, pops);
        assertEq(p.code.length, 0);
    }

    /// rules: R-LMS-1, R-KEY-1; order: initialize
    function test_AT02_w8Key() public {
        IPQGate.GateInit memory init = _init(_ids(2), 1, safe, HATCH);
        init.lmsKeys[1] = _keyWithTypes(1, 6, 4);
        bytes32 salt = bytes32(uint256(2));
        address p = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](2);
        pops[0] = _pop(p, 0, 0, 0);
        pops[1] = _fakeSig(0);
        vm.expectRevert(_e(IPQGate.ParamSetNotAllowed.selector, 6, 4));
        factory.deploy(init, salt, pops);
        assertEq(p.code.length, 0);
    }

    /// rules: R-KEY-1, R-KEY-2; order: initialize
    function test_AT02_repeatedKey() public {
        uint256[] memory idx = new uint256[](2); // key 0 twice
        IPQGate.GateInit memory init = _init(idx, 1, safe, HATCH);
        bytes32 salt = bytes32(uint256(3));
        address p = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](2);
        pops[0] = _pop(p, 0, 0, 0);
        pops[1] = _pop(p, 1, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(0)));
        factory.deploy(init, salt, pops);
        assertEq(p.code.length, 0);
    }

    // =================================================================== AT-03

    /// rules: R-INI-1, R-INI-5; order: initialize
    function test_AT03_initializeOnLogic() public {
        IPQGate.GateInit memory init = _init(_ids(1), 1, safe, HATCH);
        bytes[] memory pops = new bytes[](1);
        pops[0] = _fakeSig(0);
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(address(factory));
        logic.initialize(init, pops);
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(outsider);
        logic.initialize(init, pops);
    }

    /// rules: R-INI-1; order: initialize
    function test_AT03_secondInitializeAndNonFactory() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.GateInit memory init = _init(_ids(1), 1, safe, HATCH);
        bytes[] memory pops = new bytes[](1);
        pops[0] = _fakeSig(0);
        vm.expectRevert(IPQGate.AlreadyInitialized.selector);
        vm.prank(address(factory));
        g.initialize(init, pops);
        vm.expectRevert(IPQGate.OnlyFactory.selector);
        vm.prank(outsider);
        g.initialize(init, pops);
        // review ruling: a clone's initialize called by anyone but the factory
        address c = _rawClone();
        vm.expectRevert(IPQGate.OnlyFactory.selector);
        vm.prank(outsider);
        IPQGate(c).initialize(init, pops);
        vm.expectRevert(IPQGate.OnlyFactory.selector);
        vm.prank(safe);
        IPQGate(c).initialize(init, pops);
    }

    /// rules: R-INI-7, R-EXE-1; order: execute
    function test_AT03_uninitialisedCloneRefusesEverything() public {
        IPQGate c = IPQGate(_rawClone());
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        IPQGate.SignerSig[] memory none = new IPQGate.SignerSig[](0);
        IPQGate.Call[] memory calls = _calls(_poke(1));
        address[3] memory senders = [outsider, safe, address(0)];
        for (uint256 i; i < 3; ++i) {
            vm.startPrank(senders[i]);
            vm.expectRevert(IPQGate.NotInitialized.selector);
            c.execute(a, none);
            vm.expectRevert(IPQGate.NotInitialized.selector);
            c.executePqOnly(2, 0, uint64(block.timestamp + 1), none);
            vm.expectRevert(IPQGate.NotInitialized.selector);
            c.hatchPropose(calls);
            vm.expectRevert(IPQGate.NotInitialized.selector);
            c.hatchExecute(calls);
            vm.expectRevert(IPQGate.NotInitialized.selector);
            c.applyClassicalChange();
            vm.expectRevert(IPQGate.NotInitialized.selector);
            c.cancelClassicalChange();
            vm.stopPrank();
        }
        for (uint256 s; s <= SEEN_SLOT; ++s) {
            assertEq(vm.load(address(c), bytes32(s)), bytes32(0), "clone storage stays empty");
        }
        assertEq(target.count(), 0, "no call");
        assertEq(c.threshold(), 0);
        assertEq(c.nonce(), 0);
        assertEq(c.classical(), address(0));
    }

    /// @notice P8: the logic's storage is empty except `initialized`; it makes no call.
    /// rules: R-INI-5, R-EXE-1; order: execute
    function test_logicStorageAndNoCall() public {
        address lg = address(logic);
        assertEq(uint256(vm.load(lg, bytes32(0))), uint256(1) << 160, "only initialized set");
        for (uint256 s = 1; s <= SEEN_SLOT; ++s) {
            assertEq(vm.load(lg, bytes32(s)), bytes32(0));
        }
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(outsider);
        IPQGate(logic).execute(_act(0, _calls(_poke(1))), new IPQGate.SignerSig[](0));
        vm.expectRevert(IPQGate.NotAClone.selector);
        IPQGate(logic).executePqOnly(2, 0, uint64(block.timestamp), new IPQGate.SignerSig[](0));
        assertEq(target.count(), 0);
    }

    /// @notice R-INI-6 by bytecode: the logic has no SELFDESTRUCT and no DELEGATECALL; neither the
    ///         logic nor the factory uses the Osaka-only CLZ opcode (review ruling: Cancun chains).
    /// rules: R-INI-6; order: initialize
    function test_logicBytecodeHasNoSelfdestructDelegatecallOrClz() public view {
        _scanOpcodes(address(factory.LOGIC()).code, true);
        _scanOpcodes(address(factory).code, false);
    }

    function _scanOpcodes(bytes memory code, bool isLogic) internal pure {
        // strip the CBOR metadata: its length is the last two bytes
        uint256 len = code.length;
        uint256 meta = (uint256(uint8(code[len - 2])) << 8) | uint8(code[len - 1]);
        uint256 end = len - meta - 2;
        for (uint256 i; i < end; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
                continue;
            }
            assertTrue(op != 0x1e, "CLZ");
            if (isLogic) {
                assertTrue(op != 0xff, "SELFDESTRUCT");
                assertTrue(op != 0xf4, "DELEGATECALL");
            }
        }
    }

    // =================================================================== AT-04, AT-05

    /// rules: R-EXE-2, R-EXE-7, R-EXE-8, R-EXE-9, R-EXE-10; order: execute
    function test_AT04_valid3of5FromSafe() public {
        IPQGate g = _deploy(5, 3, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_callG(address(target), abi.encodeCall(Target.poke, (42)), 50_000)));
        bytes memory m = _actionMessage(address(g), safe, a);
        uint8[] memory slots = _u8(0, 2, 4);
        uint32[] memory leaves = _u32(1, 4, 9);
        IPQGate.SignerSig[] memory s = _sigs(g, m, slots, leaves);
        vm.expectEmit(address(g));
        emit IPQGate.ActionExecuted(0, sha256(m), slots, leaves);
        _exec(g, safe, a, s);
        assertEq(target.count(), 1);
        assertEq(target.last(), 42);
        assertEq(target.lastSender(), address(g), "called as the gate");
        assertEq(g.nonce(), 1);
        assertEq(_next(g, 0), 2);
        assertEq(_next(g, 2), 5);
        assertEq(_next(g, 4), 10);
        assertEq(_next(g, 1), 1);
        assertEq(_next(g, 3), 1);
        assertEq(g.leavesLeft(4), 1024 - 10);
    }

    /// rules: R-EXE-2; order: execute
    function test_AT05_otherSenderPhase1() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(5)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(address(g), safe, a), _u8(0, 1));
        bytes32 before = _storageHash(address(g));
        address[4] memory others = [outsider, address(this), address(target), address(0)];
        for (uint256 i; i < 4; ++i) {
            _execRevert(g, others[i], a, s, _e(IPQGate.NotClassical.selector));
        }
        assertEq(_storageHash(address(g)), before);
        _exec(g, safe, a, s); // the same signatures are valid from the Safe
        assertEq(target.count(), 1);
    }

    // =================================================================== AT-06 mutations

    /// rules: R-EXE-7, R-EXE-8, R-LMS-1; order: execute
    function test_AT06_mutations() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate gB = _deploy(2, 2, safe, HATCH); // another gate, same keys in slots 0 and 1
        IPQGate.Action memory a = _act(0, _calls(_poke(9), _callG(address(target), abi.encodeCall(Target.poke, (10)), 7)));
        bytes memory m = _actionMessage(address(g), safe, a);
        IPQGate.SignerSig[] memory s = _sigs(g, m, _u8(0, 1), _u32(2, 3));
        bytes32 before = _storageHash(address(g));

        // --- one bit in each field of each signature
        for (uint256 j; j < 2; ++j) {
            _mutateSignature(g, a, s, j);
        }
        _mutateLength(g, a, s);
        _mutateMessage(g, gB, a, s);

        assertEq(_storageHash(address(g)), before, "nothing changed");
        assertEq(target.count(), 0);
        _exec(g, safe, a, s); // the unmutated bundle is valid
        assertEq(g.nonce(), 1);
        assertEq(target.count(), 2);
    }

    function _mutateLength(IPQGate g, IPQGate.Action memory a, IPQGate.SignerSig[] memory s) internal {
        for (uint256 j; j < 2; ++j) {
            bytes memory orig = s[j].lmsSig;
            s[j].lmsSig = bytes.concat(orig, hex"00");
            _expectExecRaw(g, safe, a, s, _e(IPQGate.BadLmsSignature.selector));
            bytes memory shorter = new bytes(orig.length - 1);
            for (uint256 i; i < shorter.length; ++i) {
                shorter[i] = orig[i];
            }
            s[j].lmsSig = shorter;
            _expectExecRaw(g, safe, a, s, _e(IPQGate.BadLmsSignature.selector));
            s[j].lmsSig = orig;
        }
    }

    function _mutateMessage(IPQGate g, IPQGate gB, IPQGate.Action memory a, IPQGate.SignerSig[] memory s) internal {
        bytes memory inv0 = _e(IPQGate.InvalidSignature.selector, 0);
        IPQGate.Action memory b = _act(0, _calls(_poke(9), _callG(address(target), abi.encodeCall(Target.poke, (10)), 7)));
        b.nonce = 1;
        _expectExecRaw(g, safe, b, s, _e(IPQGate.BadNonce.selector, 0));
        b.nonce = 0;
        b.deadline = a.deadline + 1;
        _expectExecRaw(g, safe, b, s, inv0);
        b.deadline = a.deadline;
        b.calls[0].target = address(reverter);
        _expectExecRaw(g, safe, b, s, inv0);
        b.calls[0].target = address(target);
        b.calls[0].value = 1;
        _expectExecRaw(g, safe, b, s, inv0);
        b.calls[0].value = 0;
        b.calls[1].data = abi.encodeCall(Target.poke, (11));
        _expectExecRaw(g, safe, b, s, inv0);
        b.calls[1].data = abi.encodeCall(Target.poke, (10));
        b.calls[1].minGas = 8;
        _expectExecRaw(g, safe, b, s, inv0);
        b.calls[1].minGas = 7;
        _expectExecRaw(g, safe, _act(0, _calls(_poke(9))), s, inv0); // a call dropped
        _expectExecRaw(g, safe, _act(0, _calls(_poke(9), b.calls[1], _poke(1))), s, inv0); // a call added
        _expectExecRaw(g, safe, _act(0, _calls(b.calls[1], _poke(9))), s, inv0); // reordered
        // signed with another `classical` in the message
        IPQGate.SignerSig[] memory sc = _sigs(g, _actionMessage(address(g), outsider, a), _u8(0, 1), _u32(2, 3));
        _expectExecRaw(g, safe, a, sc, inv0);
        // wrong chain id
        uint256 cid = block.chainid;
        vm.chainId(cid + 1);
        _expectExecRaw(g, safe, a, s, inv0);
        vm.chainId(cid);
        // another gate
        bytes32 beforeB = _storageHash(address(gB));
        _expectExecRaw(gB, safe, a, s, inv0);
        assertEq(_storageHash(address(gB)), beforeB);
    }

    function _expectExecRaw(
        IPQGate g,
        address sender,
        IPQGate.Action memory a,
        IPQGate.SignerSig[] memory s,
        bytes memory err
    ) internal {
        bytes32 before = _storageHash(address(g));
        vm.prank(sender);
        (bool ok, bytes memory ret) = address(g).call(abi.encodeCall(IPQGate.execute, (a, s)));
        assertFalse(ok, "must revert");
        assertEq(ret, err);
        assertEq(_storageHash(address(g)), before, "state unchanged");
    }

    function _flip(IPQGate g, IPQGate.Action memory a, IPQGate.SignerSig[] memory s, uint256 j, uint256 pos, uint8 mask, bytes memory err)
        internal
    {
        bytes memory orig = s[j].lmsSig;
        bytes memory mut = bytes.concat(orig);
        mut[pos] = mut[pos] ^ bytes1(mask);
        s[j].lmsSig = mut;
        _expectExecRaw(g, safe, a, s, err);
        s[j].lmsSig = orig;
    }

    /// @dev q: the error follows from the mutated leaf (R-EXE-8 steps 2-4).
    function _mutateQ(IPQGate g, IPQGate.Action memory a, IPQGate.SignerSig[] memory s, uint256 j) internal {
        uint8 slot = s[j].slot;
        uint32 next = _next(g, slot);
        uint32 q = uint32(bytes4(s[j].lmsSig));
        uint8[4] memory bits = [0, 1, 9, 31];
        for (uint256 b; b < 4; ++b) {
            uint32 q2 = q ^ (uint32(1) << bits[b]);
            bytes memory err = q2 < next
                ? _e(IPQGate.LeafAlreadyUsed.selector, slot, next)
                : (q2 >= RESERVED_H10 ? _e(IPQGate.ReservedLeaf.selector, slot) : _e(IPQGate.InvalidSignature.selector, slot));
            _flip(g, a, s, j, 3 - bits[b] / 8, uint8(1) << (bits[b] % 8), err);
        }
    }

    function _mutateSignature(IPQGate g, IPQGate.Action memory a, IPQGate.SignerSig[] memory s, uint256 j) internal {
        _mutateQ(g, a, s, j);
        bytes memory inv = _e(IPQGate.InvalidSignature.selector, s[j].slot);
        bytes memory badSig = _e(IPQGate.BadLmsSignature.selector);
        // otsType (bytes 4..7) and lmsType (bytes 2184..2187): typecode mismatch
        _flip(g, a, s, j, 4, 0x80, badSig);
        _flip(g, a, s, j, 7, 0x01, badSig);
        _flip(g, a, s, j, 2184, 0x80, badSig);
        _flip(g, a, s, j, 2187, 0x01, badSig);
        // C (8..39)
        _flip(g, a, s, j, 8, 0x80, inv);
        _flip(g, a, s, j, 39, 0x01, inv);
        // each y chunk boundary (40 + 32 i)
        for (uint256 i; i < 67; ++i) {
            _flip(g, a, s, j, 40 + 32 * i, 0x80, inv);
            _flip(g, a, s, j, 40 + 32 * i + 31, 0x01, inv);
        }
        // path (2188 + 32 i)
        for (uint256 i; i < 10; ++i) {
            _flip(g, a, s, j, 2188 + 32 * i, 0x80, inv);
            _flip(g, a, s, j, 2188 + 32 * i + 31, 0x01, inv);
        }
    }

    // =================================================================== AT-07 slot pass

    /// rules: R-EXE-6; order: execute
    function test_AT07_duplicateAndDescendingSlots() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 0), 5), _e(IPQGate.SlotsNotAscending.selector));
        _execRevert(g, safe, a, _fakeSigs(_u8(1, 0), 5), _e(IPQGate.SlotsNotAscending.selector));
        _execRevert(g, safe, a, _fakeSigs(_u8(2, 1), 5), _e(IPQGate.SlotsNotAscending.selector));
    }

    /// rules: R-EXE-6; order: execute
    function test_AT07_wrongSignatureCount() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _execRevert(g, safe, a, _fakeSigs(_u8(0), 5), _e(IPQGate.WrongSignatureCount.selector, 2));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 1, 2), 5), _e(IPQGate.WrongSignatureCount.selector, 2));
        _execRevert(g, safe, a, new IPQGate.SignerSig[](0), _e(IPQGate.WrongSignatureCount.selector, 2));
    }

    /// rules: R-EXE-6; order: execute
    function test_AT07_inactiveSlot() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 3), 5), _e(IPQGate.InactiveSlot.selector, 3));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 16), 5), _e(IPQGate.InactiveSlot.selector, 16));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 255), 5), _e(IPQGate.InactiveSlot.selector, 255));
        _execRevert(g, safe, a, _fakeSigs(_u8(15, 16), 5), _e(IPQGate.InactiveSlot.selector, 15));
    }

    /// @notice The slot pass runs over the whole array before any signature work.
    /// rules: R-EXE-6, R-EXE-8; order: execute
    function test_AT07_inactiveSlotAfterBadSignature() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        IPQGate.SignerSig[] memory s = _fakeSigs(_u8(0, 5), 5); // sig 0 is invalid, slot 5 inactive
        _execRevert(g, safe, a, s, _e(IPQGate.InactiveSlot.selector, 5));
        s[0].lmsSig = _fakeSig(0); // leaf already used
        _execRevert(g, safe, a, s, _e(IPQGate.InactiveSlot.selector, 5));
        s[0].lmsSig = hex"0001"; // shorter than 4 bytes
        _execRevert(g, safe, a, s, _e(IPQGate.InactiveSlot.selector, 5));
        s = _fakeSigs(_u8(0, 1, 2), 5);
        s[1].slot = 0;
        // wrong count is checked before the slot pass
        _execRevert(g, safe, a, s, _e(IPQGate.WrongSignatureCount.selector, 2));
    }

    /// @notice Every adjacent pair of §6.0's `execute` row: the earlier error wins.
    /// rules: R-EXE-1, R-EXE-2, R-EXE-3, R-EXE-4, R-EXE-5, R-EXE-6, R-EXE-8, R-EXE-10, R-EXE-12; order: execute
    function test_order_execute() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory bad = _act(5, _manyCalls(17));
        bad.deadline = uint64(block.timestamp - 1);
        IPQGate.SignerSig[] memory badSigs = _fakeSigs(_u8(1, 0, 9), 0);
        // NotAClone > NotInitialized (the logic) and NotInitialized > NotClassical (a raw clone)
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(outsider);
        logic.execute(bad, badSigs);
        IPQGate c = IPQGate(_rawClone());
        _execRevert(c, outsider, bad, badSigs, _e(IPQGate.NotInitialized.selector));
        // NotClassical > Expired
        _execRevert(g, outsider, bad, badSigs, _e(IPQGate.NotClassical.selector));
        // Expired > BadNonce
        _execRevert(g, safe, bad, badSigs, _e(IPQGate.Expired.selector, bad.deadline));
        // BadNonce > TooManyCalls
        bad.deadline = uint64(block.timestamp);
        _execRevert(g, safe, bad, badSigs, _e(IPQGate.BadNonce.selector, 0));
        // TooManyCalls > WrongSignatureCount
        bad.nonce = 0;
        _execRevert(g, safe, bad, badSigs, _e(IPQGate.TooManyCalls.selector));
        // WrongSignatureCount > slot pass
        bad.calls = _manyCalls(16);
        _execRevert(g, safe, bad, badSigs, _e(IPQGate.WrongSignatureCount.selector, 2));
        // slot pass > signature pass; within the slot pass, element by element
        _execRevert(g, safe, bad, _fakeSigs(_u8(1, 0), 0), _e(IPQGate.SlotsNotAscending.selector));
        _execRevert(g, safe, bad, _fakeSigs(_u8(9, 0), 0), _e(IPQGate.InactiveSlot.selector, 9));
        // signature pass, per signature in array order
        IPQGate.SignerSig[] memory s = _fakeSigs(_u8(0, 1), 5);
        s[1].lmsSig = _fakeSig(0);
        _execRevert(g, safe, bad, s, _e(IPQGate.InvalidSignature.selector, 0)); // sig 0 first
        s[0].lmsSig = hex"000000";
        _execRevert(g, safe, bad, s, _e(IPQGate.BadLmsSignature.selector)); // under 4 bytes
        s[0].lmsSig = _fakeSig(0);
        _execRevert(g, safe, bad, s, _e(IPQGate.LeafAlreadyUsed.selector, 0, 1));
        s[0].lmsSig = _fakeSig(RESERVED_H10);
        _execRevert(g, safe, bad, s, _e(IPQGate.ReservedLeaf.selector, 0));
        // LeafAlreadyUsed > ReservedLeaf: next of slot 0 set to 1000 on the §5.1.3 layout
        bytes32 key0 = bytes32(SIGNERS_SLOT);
        uint256 w = uint256(vm.load(address(g), key0));
        vm.store(address(g), key0, bytes32((w & ~(uint256(type(uint32).max) << 128)) | (uint256(1000) << 128)));
        s[0].lmsSig = _fakeSig(995);
        _execRevert(g, safe, bad, s, _e(IPQGate.LeafAlreadyUsed.selector, 0, 1000));
        vm.store(address(g), key0, bytes32(w));

        // per call, in call order: InsufficientGas (minGas over 2^128, R-EXE-12a) before CallFailed of
        // the same call; CallFailed of call 0 before InsufficientGas of call 1
        IPQGate.Action memory a1 = _act(0, _calls(_callG(address(reverter), abi.encodeCall(Reverter.fail, ()), HUGE_MIN_GAS)));
        _execRevert(g, safe, a1, _sigs(g, _actionMessage(g, a1), _u8(0, 1), _u32(1, 1)), _e(IPQGate.InsufficientGas.selector, 0));
        IPQGate.Action memory a2 = _act(
            0,
            _calls(
                _call(address(reverter), abi.encodeCall(Reverter.fail, ())),
                _callG(address(target), abi.encodeCall(Target.poke, (1)), HUGE_MIN_GAS)
            )
        );
        IPQGate.SignerSig[] memory s2 = _sigs(g, _actionMessage(g, a2), _u8(0, 1), _u32(1, 1));
        _execRevert(g, safe, a2, s2, abi.encodeWithSelector(IPQGate.CallFailed.selector, 0, _nope()));
        assertEq(g.nonce(), 0);
        assertEq(_next(g, 0), 1);
    }

    // =================================================================== AT-08 leaves

    /// rules: R-EXE-8; order: execute
    function test_AT08_leafBelowNext() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 1), 0), _e(IPQGate.LeafAlreadyUsed.selector, 0, 1));
    }

    /// rules: R-EXE-7, R-EXE-8; order: execute
    function test_AT08_reservedLeafNormalAction() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 1), RESERVED_H10), _e(IPQGate.ReservedLeaf.selector, 0));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 1), 1023), _e(IPQGate.ReservedLeaf.selector, 0));
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 1), RESERVED_H10 - 1), _e(IPQGate.InvalidSignature.selector, 0));
        // an action with no calls is not key-only
        _execRevert(g, safe, _empty(0), _fakeSigs(_u8(0, 1), RESERVED_H10), _e(IPQGate.ReservedLeaf.selector, 0));
    }

    /// @notice A call with value > 0, data under 4 bytes, another target or another selector makes an
    ///         otherwise key-only action normal (R-EXE-7), so a reserved leaf is refused.
    ///         GV-30: `cancelClassicalChange` is a key-only selector now (R-EXE-7), so with it the
    ///         action stays key-only and reaches the LMS check.
    /// rules: R-EXE-7, R-EXE-8; order: execute
    function test_AT08_notKeyOnlyReservedLeaf() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Call memory rep = _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (2, _key(5), _fakeSig(0))));
        IPQGate.SignerSig[] memory s = _fakeSigs(_u8(0, 1), RESERVED_H10);
        bytes memory res = _e(IPQGate.ReservedLeaf.selector, 0);
        IPQGate.Call memory valued = _call(address(g), abi.encodeCall(IPQGate.setThreshold, (2)));
        valued.value = 1;
        _execRevert(g, safe, _act(0, _calls(rep, valued)), s, res);
        _execRevert(g, safe, _act(0, _calls(rep, _call(address(g), hex"aabbcc"))), s, res);
        _execRevert(g, safe, _act(0, _calls(rep, _call(address(g), ""))), s, res);
        _execRevert(g, safe, _act(0, _calls(rep, _call(address(target), abi.encodeCall(IPQGate.setThreshold, (2))))), s, res);
        _execRevert(g, safe, _act(0, _calls(rep, _call(address(g), abi.encodeCall(IPQGate.scheduleClassicalChange, (address(0)))))), s, res);
        _execRevert(g, safe, _act(0, _calls(rep, _call(address(g), abi.encodeCall(IPQGate.cancelHatch, ())))), s, res);
        // the same shape that is key-only passes the leaf checks and reaches the LMS check
        bytes memory lms = _e(IPQGate.InvalidSignature.selector, 0);
        _execRevert(g, safe, _act(0, _calls(rep)), s, lms);
        _execRevert(g, safe, _act(0, _calls(rep, _call(address(g), abi.encodeCall(IPQGate.cancelClassicalChange, ())))), s, lms);
        // ... also in the last 16 leaves (2^h - 16 and 2^h - 1), which only a key-only action may use
        IPQGate.Call memory ccc = _call(address(g), abi.encodeCall(IPQGate.cancelClassicalChange, ()));
        _execRevert(g, safe, _act(0, _calls(ccc)), _fakeSigs(_u8(0, 1), EVICTION_H10), lms);
        _execRevert(g, safe, _act(0, _calls(ccc)), _fakeSigs(_u8(0, 1), 1023), lms);
        _execRevert(g, safe, _act(0, _calls(rep, valued)), _fakeSigs(_u8(0, 1), 1023), res);
    }

    /// @notice Reserved leaves in a `replaceSignerKey`-only action: success.
    /// rules: R-EXE-7, R-EXE-8, R-MGT-2, R-MGT-6, R-KEY-1; order: execute
    function test_AT08_reservedLeafReplaceOnly() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a =
            _act(0, _calls(_call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (2, _key(5), _pop(address(g), 2, 5, 0))))));
        IPQGate.SignerSig[] memory s = _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(RESERVED_H10, 1023));
        _exec(g, safe, a, s);
        assertEq(_lmsId(g, 2), _id(5));
        assertEq(_next(g, 0), RESERVED_H10 + 1);
        assertEq(_next(g, 1), 1024);
        assertEq(g.leavesLeft(1), 0);
        assertTrue(g.seenLmsId(_id(2)), "old id stays seen");
    }

    /// @notice Review ruling (tests owed): a key-only action using reserved leaves, with all four
    ///         key-management selectors and several slots in one action (R-MGT-6).
    /// rules: R-EXE-7, R-EXE-8, R-MGT-1, R-MGT-2, R-MGT-3, R-MGT-4, R-MGT-6; order: execute
    function test_lead_keyOnlyActionReservedLeavesAllSelectors() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Call[] memory c = new IPQGate.Call[](4);
        c[0] = _call(address(g), abi.encodeCall(IPQGate.addSigner, (3, _key(5), _pop(address(g), 3, 5, 0))));
        c[1] = _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (2, _key(6), _pop(address(g), 2, 6, 0))));
        c[2] = _call(address(g), abi.encodeCall(IPQGate.removeSigner, (1)));
        c[3] = _call(address(g), abi.encodeCall(IPQGate.setThreshold, (3)));
        IPQGate.Action memory a = _act(0, c);
        _exec(g, safe, a, _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(1000, RESERVED_H10)));
        assertEq(g.activeSlots(), 0x0d);
        assertEq(g.threshold(), 3);
        assertEq(_lmsId(g, 3), _id(5));
        assertEq(_lmsId(g, 2), _id(6));
        _assertP5(g);
    }

    /// @notice GV-30: reserved leaves below 2^h - 16 in OP 1 and OP 2 succeed; a leaf in the last 16
    ///         (2^h - 16 up to 2^h - 1) is `ReservedLeaf` in a PQ-only operation, for either op and
    ///         either position in the array. Both ops move `pqNonce`, never `nonce`.
    /// rules: R-PQO-2, R-PQO-3, R-PQO-4, R-PQO-6, R-EXE-8; order: executePqOnly
    function test_AT08_reservedLeafPqOnly() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        // OP 2 and OP 1 at 2^h - 16 or above: refused before any LMS work, nothing moves
        IPQGate.SignerSig[] memory e = _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(EVICTION_H10, 1000));
        _pqRevert(g, 2, 0, dl, e, _e(IPQGate.ReservedLeaf.selector, 0));
        e = _sigs(g, _pqOnlyMessage(address(g), 1, 0, dl), _u8(1, 2), _u32(1000, 1023));
        _pqRevert(g, 1, 0, dl, e, _e(IPQGate.ReservedLeaf.selector, 2));
        assertEq(_next(g, 1), 1, "refused: no leaf moved");
        // below 2^h - 16: success
        IPQGate.SignerSig[] memory s2 =
            _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(RESERVED_H10, EVICTION_H10 - 1));
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, s2);
        IPQGate.SignerSig[] memory s1 =
            _sigs(g, _pqOnlyMessage(address(g), 1, 1, dl), _u8(0, 2), _u32(EVICTION_H10 - 1, 1001));
        vm.prank(outsider);
        g.executePqOnly(1, 1, dl, s1);
        assertEq(_pqNonce(g), 2, "pqNonce");
        assertEq(g.nonce(), 0, "nonce never moves here (R-PQO-6)");
        assertEq(_next(g, 0), EVICTION_H10, "P7: next <= 2^h - 16");
        assertEq(_next(g, 1), EVICTION_H10);
        assertEq(_next(g, 2), 1002);
        (address pc,, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertTrue(pp);
        // slots 0 and 1 now stand at 2^h - 16: no further PQ-only operation can use them
        IPQGate.SignerSig[] memory s3 = _sigs(g, _pqOnlyMessage(address(g), 2, 2, dl), _u8(0, 1), _u32(EVICTION_H10, EVICTION_H10));
        _pqRevert(g, 2, 2, dl, s3, _e(IPQGate.ReservedLeaf.selector, 0));
    }

    // =================================================================== AT-09 to AT-11, RF3

    /// rules: R-EXE-4, R-EXE-9; order: execute
    function test_AT09_replay() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(3)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        _exec(g, safe, a, s);
        _execRevert(g, safe, a, s, _e(IPQGate.BadNonce.selector, 1));
        assertEq(target.count(), 1);
    }

    /// rules: R-EXE-4, R-EXE-13; order: execute
    function test_AT10_sameNonceAndEmptyCancel() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(3)));
        IPQGate.SignerSig[] memory sa = _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(1, 1));
        IPQGate.Action memory cancel = _empty(0);
        bytes memory mc = _actionMessage(g, cancel);
        IPQGate.SignerSig[] memory sc = _sigs(g, mc, _u8(0, 1), _u32(2, 2));
        vm.expectEmit(address(g));
        emit IPQGate.ActionExecuted(0, sha256(mc), _u8(0, 1), _u32(2, 2));
        _exec(g, safe, cancel, sc);
        assertEq(g.nonce(), 1, "empty action uses the nonce");
        _execRevert(g, safe, a, sa, _e(IPQGate.BadNonce.selector, 1));
        assertEq(target.count(), 0);
    }

    /// rules: R-EXE-3; order: execute
    function test_AT11_expired() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(3)));
        vm.warp(a.deadline + 1);
        _execRevert(g, safe, a, _fakeSigs(_u8(0, 1), 1), _e(IPQGate.Expired.selector, a.deadline));
    }

    /// rules: R-EXE-3; order: execute
    function test_RF3_deadlineEqualsTimestampExecutes() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(3)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        vm.warp(a.deadline + 1);
        _execRevert(g, safe, a, s, _e(IPQGate.Expired.selector, a.deadline));
        vm.warp(a.deadline);
        _exec(g, safe, a, s);
        assertEq(g.nonce(), 1);
    }

    // =================================================================== AT-12 calls

    /// rules: R-EXE-10, R-EXE-11; order: execute
    function test_AT12_failingCall() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a =
            _act(0, _calls(_poke(1), _call(address(reverter), abi.encodeCall(Reverter.fail, ()))));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        bytes32 before = _storageHash(address(g));
        _execRevert(g, safe, a, s, abi.encodeWithSelector(IPQGate.CallFailed.selector, 1, _nope()));
        assertEq(_storageHash(address(g)), before);
        assertEq(g.nonce(), 0);
        assertEq(_next(g, 0), 1);
        assertEq(_next(g, 1), 1);
        assertEq(target.count(), 0, "earlier call undone");
    }

    /// rules: R-EXE-10, R-EXE-11; order: execute
    function test_AT12_hugeRevertDataCapped() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_call(address(reverter), abi.encodeCall(Reverter.big, ()))));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        bytes memory head = new bytes(256);
        for (uint256 i; i < 256; i += 32) {
            uint256 word = 0x1111111111111111111111111111111111111111111111111111111111111111 + i;
            assembly {
                mstore(add(add(head, 32), i), word)
            }
        }
        bytes32 before = _storageHash(address(g));
        _execRevert(g, safe, a, s, abi.encodeWithSelector(IPQGate.CallFailed.selector, 0, head));
        assertEq(_storageHash(address(g)), before);
    }

    /// @notice Gas sweep against a storage-writing target, 100k to 3M in steps of 100k plus a fine
    ///         sweep (steps of 4k) around the lowest gas that succeeds, under osaka and amsterdam.
    /// rules: R-EXE-10, R-EXE-11; order: execute
    function test_AT12_gasSweep() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        Writer wr = new Writer();
        IPQGate.Action memory a = _act(0, _calls(_callG(address(wr), abi.encodeCall(Writer.write, (77)), 60_000)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        bytes memory payload = abi.encodeCall(IPQGate.execute, (a, s));
        bytes32 before = _storageHash(address(g));
        _sweep(g, wr, payload, before, "osaka");
        vm.setEvmVersion("amsterdam");
        _sweep(g, wr, payload, before, "amsterdam");
    }

    function _try(IPQGate g, Writer wr, bytes memory payload, uint256 gas_, bytes32 before) internal returns (bool ok) {
        uint256 snap = vm.snapshotState();
        vm.prank(safe);
        (ok,) = address(g).call{gas: gas_}(payload);
        if (ok) {
            assertEq(g.nonce(), 1, "success: nonce");
            assertEq(wr.x(), 77, "success: target written");
            assertEq(wr.y(), 77);
            assertEq(_next(g, 0), 2);
        } else {
            assertEq(_storageHash(address(g)), before, "revert: gate unchanged");
            assertEq(wr.x(), 0, "revert: target unchanged");
            assertEq(wr.y(), 0);
        }
        vm.revertToState(snap);
    }

    function _sweep(IPQGate g, Writer wr, bytes memory payload, bytes32 before, string memory rules) internal {
        uint256 ok;
        for (uint256 gas_ = 100_000; gas_ <= 3_000_000; gas_ += 100_000) {
            if (_try(g, wr, payload, gas_, before)) ++ok;
        }
        uint256 hi = _lowest(g, wr, payload, before);
        uint256 fine;
        for (uint256 gas_ = hi - 60_000; gas_ <= hi + 60_000; gas_ += 4_000) {
            if (_try(g, wr, payload, gas_, before)) ++fine;
        }
        emit log_named_string("rules", rules);
        emit log_named_uint("coarse points succeeding (of 30)", ok);
        emit log_named_uint("lowest gas that succeeds", hi);
        emit log_named_uint("fine points succeeding (of 31)", fine);
    }

    function _lowest(IPQGate g, Writer wr, bytes memory payload, bytes32 before) internal returns (uint256 hi) {
        uint256 lo = 100_000;
        hi = 60_000_000;
        assertTrue(_try(g, wr, payload, hi, before), "succeeds with ample gas");
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_try(g, wr, payload, mid, before)) hi = mid;
            else lo = mid;
        }
    }

    /// @notice Review ruling (tests owed): a call with more than 64 KB of data at the lowest gas limit
    ///         that passes still gives the callee at least `minGas` (R-EXE-12a).
    /// rules: R-EXE-10, R-EXE-12; order: execute
    function test_lead_bigDataLowestGasKeepsMinGas() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        GasProbe probe = new GasProbe();
        uint256 minGas = 1_000_000;
        bytes memory data = abi.encodePacked(bytes4(0xdeadbeef), new bytes(200_000));
        IPQGate.Action memory a = _act(0, _calls(_callG(address(probe), data, minGas)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        bytes memory payload = abi.encodeCall(IPQGate.execute, (a, s));
        uint256 lo = 100_000;
        uint256 hi = 200_000_000;
        require(_tryProbe(g, payload, hi), "ample gas");
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_tryProbe(g, payload, mid)) hi = mid;
            else lo = mid;
        }
        vm.prank(safe);
        (bool ok,) = address(g).call{gas: hi}(payload);
        assertTrue(ok);
        emit log_named_uint("lowest gas that passes", hi);
        emit log_named_uint("gas the callee saw on entry", probe.seen());
        assertGe(probe.seen(), minGas, "callee got minGas");
    }

    function _tryProbe(IPQGate g, bytes memory payload, uint256 gas_) internal returns (bool ok) {
        uint256 snap = vm.snapshotState();
        vm.prank(safe);
        (ok,) = address(g).call{gas: gas_}(payload);
        vm.revertToState(snap);
    }

    // =================================================================== AT-13 re-entry

    /// @notice Phase 1: a target calling `execute` and `hatchExecute` back gets `NotClassical`; the
    ///         outer action makes its call once.
    /// rules: R-EXE-12, R-HAT-2; order: hatchExecute
    function test_AT13_reentry() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        Reenter r = new Reenter();
        IPQGate.Action memory a = _act(0, _calls(_call(address(r), abi.encodeCall(Reenter.go, ()))));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        r.set(address(g), abi.encodeCall(IPQGate.execute, (a, s)), abi.encodeCall(IPQGate.hatchExecute, (a.calls)));
        _exec(g, safe, a, s);
        assertEq(r.count(), 1, "called once");
        assertFalse(r.ok1());
        assertEq(r.r1(), _e(IPQGate.NotClassical.selector));
        assertFalse(r.ok2());
        assertEq(r.r2(), _e(IPQGate.NotClassical.selector));
        assertEq(g.nonce(), 1);
    }

    /// @notice Phase 2: a target replaying the running action gets `BadNonce` (effects before calls);
    ///         calling `hatchExecute` back gets `NotClassical` (nobody is classical).
    /// rules: R-EXE-12, R-EXE-9, R-HAT-2; order: execute
    function test_AT13_reentryReplayPhase2() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        Reenter r = new Reenter();
        IPQGate.Action memory a = _act(0, _calls(_call(address(r), abi.encodeCall(Reenter.go, ()))));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        r.set(address(g), abi.encodeCall(IPQGate.execute, (a, s)), abi.encodeCall(IPQGate.hatchExecute, (a.calls)));
        _exec(g, outsider, a, s);
        assertEq(r.count(), 1, "called once");
        assertFalse(r.ok1());
        assertEq(r.r1(), _e(IPQGate.BadNonce.selector, 1));
        assertFalse(r.ok2());
        assertEq(r.r2(), _e(IPQGate.NotClassical.selector));
        assertEq(g.nonce(), 1);
    }

    /// @notice Review ruling (tests owed): a callback that starts nonce n+1 during n. R-EXE-12/12a allow
    ///         it: effects of n are written first, so n+1 needs its own k signatures at fresh leaves.
    /// rules: R-EXE-12, R-EXE-9; order: execute
    function test_lead_callbackStartsNextNonce() public {
        IPQGate g = _deploy(2, 2, address(0), 0);
        Reenter r = new Reenter();
        IPQGate.Action memory outer = _act(0, _calls(_call(address(r), abi.encodeCall(Reenter.go, ()))));
        IPQGate.Action memory inner = _act(1, _calls(_poke(7)));
        bytes memory mo = _actionMessage(g, outer);
        bytes memory mi = _actionMessage(g, inner);
        IPQGate.SignerSig[] memory so = _sigs(g, mo, _u8(0, 1), _u32(2, 2));
        IPQGate.SignerSig[] memory si = _sigs(g, mi, _u8(0, 1), _u32(3, 3));
        r.set(address(g), abi.encodeCall(IPQGate.execute, (inner, si)), "");
        vm.recordLogs();
        _exec(g, outsider, outer, so);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(r.ok1(), "n+1 ran inside n");
        assertEq(g.nonce(), 2);
        assertEq(target.count(), 1);
        assertEq(r.count(), 1);
        assertEq(_next(g, 0), 4);
        assertEq(_next(g, 1), 4);
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(g) && logs[i].topics[0] == IPQGate.ActionExecuted.selector) {
                assertEq(logs[i].topics[1], bytes32(seen), "ActionExecuted(0) before ActionExecuted(1)");
                ++seen;
            }
        }
        assertEq(seen, 2);
    }

    // =================================================================== AT-14

    /// rules: R-MGT-1, R-MGT-2, R-MGT-3, R-MGT-4, R-CLS-1, R-HAT-4; order: addSigner
    function test_AT14_selfCallsFromOutside() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        address[4] memory callers = [outsider, safe, address(factory), address(factory.LOGIC())];
        bytes memory k = _key(3);
        bytes memory p = _fakeSig(0);
        for (uint256 i; i < 4; ++i) {
            vm.startPrank(callers[i]);
            vm.expectRevert(IPQGate.OnlySelf.selector);
            g.addSigner(1, k, p);
            vm.expectRevert(IPQGate.OnlySelf.selector);
            g.replaceSignerKey(0, k, p);
            vm.expectRevert(IPQGate.OnlySelf.selector);
            g.removeSigner(0);
            vm.expectRevert(IPQGate.OnlySelf.selector);
            g.setThreshold(1);
            vm.expectRevert(IPQGate.OnlySelf.selector);
            g.scheduleClassicalChange(outsider);
            vm.expectRevert(IPQGate.OnlySelf.selector);
            g.cancelHatch();
            vm.stopPrank();
        }
    }

    // =================================================================== AT-15 signer management

    /// rules: R-MGT-1, R-MGT-2, R-MGT-3, R-MGT-4, R-MGT-5, R-KEY-1, R-KEY-2, R-EXE-10; order: addSigner
    function test_AT15_manageThroughActions() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        // slot 16 through an action: the self-call's error comes back inside CallFailed
        IPQGate.Action memory a = _act(0, _calls(_call(address(g), abi.encodeCall(IPQGate.removeSigner, (16)))));
        _execRevert(
            g,
            safe,
            a,
            _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(1, 1)),
            abi.encodeWithSelector(IPQGate.CallFailed.selector, 0, _e(IPQGate.BadSlot.selector, 16))
        );

        // add slot 3 and raise the threshold
        a = _act(
            0,
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.addSigner, (3, _key(3), _pop(address(g), 3, 3, 0)))),
                _call(address(g), abi.encodeCall(IPQGate.setThreshold, (3)))
            )
        );
        IPQGate.SignerSig[] memory s = _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(2, 2));
        vm.expectEmit(address(g));
        emit IPQGate.SignerSet(3, _id(3), _key(3), 1);
        vm.expectEmit(address(g));
        emit IPQGate.ThresholdChanged(3);
        _exec(g, safe, a, s);
        assertEq(g.activeSlots(), 0x0f);
        assertEq(g.threshold(), 3);
        _assertP5(g);

        // replace slot 1's key
        a = _act(1, _calls(_call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (1, _key(4), _pop(address(g), 1, 4, 0))))));
        _exec(g, safe, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1, 2)));
        keyOf[address(g)][1] = 4 + 1;
        assertEq(_lmsId(g, 1), _id(4));
        assertEq(_next(g, 1), 1);
        assertTrue(g.seenLmsId(_id(1)), "replaced id stays seen");
        assertTrue(g.seenLmsId(_id(4)));
        _assertP5(g);

        // remove slot 2 and lower the threshold
        a = _act(
            2,
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.removeSigner, (2))),
                _call(address(g), abi.encodeCall(IPQGate.setThreshold, (2)))
            )
        );
        s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1, 3));
        vm.expectEmit(address(g));
        emit IPQGate.SignerRemoved(2, _id(2));
        _exec(g, safe, a, s);
        assertEq(g.activeSlots(), 0x0b);
        assertEq(g.threshold(), 2);
        (bool active,,,,,) = g.signer(2);
        assertFalse(active);
        assertEq(g.leavesLeft(2), 0);
        assertTrue(g.seenLmsId(_id(2)), "removed id stays seen");
        _assertP5(g);

        // re-adding the removed key fails, in any slot
        vm.startPrank(address(g));
        vm.expectRevert(abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(2)));
        g.addSigner(2, _key(2), _fakeSig(0));
        vm.expectRevert(abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(1)));
        g.addSigner(5, _key(1), _fakeSig(0));
        vm.expectRevert(abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(2)));
        g.replaceSignerKey(0, _key(2), _fakeSig(0));
        vm.stopPrank();
        assertEq(g.nonce(), 3);
    }

    /// rules: R-MGT-1, R-MGT-2, R-MGT-3, R-MGT-4, R-MGT-5; order: removeSigner
    function test_AT15_boundsAsSelf() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        bytes memory k = _key(7);
        vm.startPrank(address(g));
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.addSigner(16, k, _fakeSig(0));
        vm.expectRevert(_e(IPQGate.SlotInUse.selector, 1));
        g.addSigner(1, k, _fakeSig(0));
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.replaceSignerKey(16, k, _fakeSig(0));
        vm.expectRevert(_e(IPQGate.SlotEmpty.selector, 5));
        g.replaceSignerKey(5, k, _fakeSig(0));
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.removeSigner(16);
        vm.expectRevert(_e(IPQGate.SlotEmpty.selector, 5));
        g.removeSigner(5);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.setThreshold(0);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.setThreshold(4);
        g.setThreshold(3);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.removeSigner(0);
        g.setThreshold(2);
        g.removeSigner(0);
        vm.expectRevert(_e(IPQGate.SlotEmpty.selector, 0));
        g.removeSigner(0);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.removeSigner(1);
        g.setThreshold(1);
        g.removeSigner(1);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.removeSigner(2);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.setThreshold(2);
        vm.stopPrank();
        assertEq(g.activeSlots(), 0x04);
        assertEq(g.threshold(), 1);
        _assertP5(g);
    }

    /// rules: R-MGT-7; order: signer
    function test_AT15_viewsBadSlotAndLeavesLeft() public {
        IPQGate g = _deploy(2, 1, safe, HATCH);
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.signer(16);
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.leavesLeft(16);
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 255));
        g.signer(255);
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 255));
        g.leavesLeft(255);
        assertEq(g.leavesLeft(0), 1024 - 1, "2^h - next");
        assertEq(g.leavesLeft(2), 0, "inactive");
        assertEq(g.leavesLeft(15), 0);
        (bool active, bytes16 id, uint32 next, uint8 lt, uint8 ot, bytes32 root) = g.signer(15);
        assertFalse(active);
        assertEq(id, bytes16(0));
        assertEq(next, 0);
        assertEq(lt, 0);
        assertEq(ot, 0);
        assertEq(root, bytes32(0));
    }

    /// @notice Review ruling (tests owed): one action that removes, re-adds and replaces the same slot.
    /// rules: R-MGT-1, R-MGT-2, R-MGT-3, R-KEY-2; order: replaceSignerKey
    function test_lead_removeReaddReplaceSameSlot() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Call[] memory c = _calls(
            _call(address(g), abi.encodeCall(IPQGate.removeSigner, (2))),
            _call(address(g), abi.encodeCall(IPQGate.addSigner, (2, _key(5), _pop(address(g), 2, 5, 0)))),
            _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (2, _key(6), _pop(address(g), 2, 6, 3))))
        );
        IPQGate.Action memory a = _act(0, c);
        _exec(g, safe, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)));
        assertEq(g.activeSlots(), 0x07);
        assertEq(_lmsId(g, 2), _id(6));
        assertEq(_next(g, 2), 4);
        assertTrue(g.seenLmsId(_id(2)));
        assertTrue(g.seenLmsId(_id(5)));
        assertTrue(g.seenLmsId(_id(6)));
        _assertP5(g);
    }

    /// @notice Review ruling (tests owed): a proof of possession reused on another slot or another gate.
    /// rules: R-KEY-1, R-KEY-3; order: addSigner
    function test_lead_popReusedOnOtherSlotOrGate() public {
        IPQGate g = _deploy(2, 1, safe, HATCH);
        IPQGate h = _deploy(1, 1, safe, HATCH);
        bytes memory pop3 = _pop(address(g), 3, 5, 0);
        vm.prank(address(g));
        vm.expectRevert(_e(IPQGate.InvalidSignature.selector, 4));
        g.addSigner(4, _key(5), pop3);
        vm.prank(address(h));
        vm.expectRevert(_e(IPQGate.InvalidSignature.selector, 3));
        h.addSigner(3, _key(5), pop3);
        vm.prank(address(g));
        g.addSigner(3, _key(5), pop3); // where it belongs
        assertEq(_lmsId(g, 3), _id(5));
        // at deployment: pops made for one predicted address, used for another salt
        IPQGate.GateInit memory init = _init(_ids(1), 1, safe, HATCH);
        bytes[] memory pops = new bytes[](1);
        pops[0] = _pop(factory.predict(init, bytes32(uint256(500))), 0, 0, 0);
        vm.expectRevert(_e(IPQGate.InvalidSignature.selector, 0));
        factory.deploy(init, bytes32(uint256(501)), pops);
    }

    // =================================================================== AT-16 PQ-only removal

    /// rules: R-PQO-1, R-PQO-3, R-PQO-6, R-CLS-2, R-CLS-4; order: cancelClassicalChange
    function test_AT16_pqOnlyRemovalCancelledBySafe() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        uint40 readyAt = uint40(block.timestamp + DROP);
        IPQGate.SignerSig[] memory s = _sigs(g, _pqOnlyMessage(address(g), 1, 0, dl), _u8(0, 1), _u32(1, 2));
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeScheduled(address(0), readyAt, true);
        vm.expectEmit(address(g));
        emit IPQGate.PqOnlyExecuted(0, 1, _u8(0, 1), _u32(1, 2));
        vm.prank(outsider);
        g.executePqOnly(1, 0, dl, s);
        assertEq(_pqNonce(g), 1, "GV-30: OP 1 moves pqNonce");
        assertEq(g.nonce(), 0, "GV-30: OP 1 never moves nonce (R-PQO-6)");
        (address pc, uint40 pr, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertEq(pr, readyAt);
        assertTrue(pp);
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeCancelled(safe);
        vm.prank(safe);
        g.cancelClassicalChange();
        (pc, pr, pp) = g.pending();
        assertEq(pc, address(0));
        assertEq(pr, 0);
        assertFalse(pp);
        vm.warp(readyAt);
        vm.expectRevert(IPQGate.NothingPending.selector);
        g.applyClassicalChange();
        assertEq(g.classical(), safe);
    }

    /// rules: R-PQO-3, R-CLS-3, R-CLS-5; order: applyClassicalChange
    function test_AT16_pqOnlyRemovalApplied() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        uint40 readyAt = uint40(block.timestamp + DROP);
        _pqOp(g, 1, _u8(0, 1));
        vm.warp(readyAt - 1);
        vm.expectRevert(_e(IPQGate.NotReady.selector, readyAt));
        g.applyClassicalChange();
        vm.warp(readyAt);
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChanged(safe, address(0));
        vm.prank(outsider);
        g.applyClassicalChange();
        assertEq(g.classical(), address(0));
        assertEq(g.hatchDelay(), 0, "P6");
        (address pc, uint40 pr, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertEq(pr, 0);
        assertFalse(pp);
        // R-CLS-5: an approver added again later does not bring the hatch back
        vm.prank(address(g));
        g.scheduleClassicalChange(safe);
        vm.warp(block.timestamp + DROP);
        g.applyClassicalChange();
        assertEq(g.classical(), safe);
        assertEq(g.hatchDelay(), 0, "hatchDelay stays 0");
        vm.expectRevert(IPQGate.HatchDisabled.selector);
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(1)));
    }

    /// rules: R-CLS-3; order: applyClassicalChange
    function test_AT16_pqOnlyRemovalExpired() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        uint40 readyAt = uint40(block.timestamp + DROP);
        _pqOp(g, 1, _u8(0, 1));
        uint256 snap = vm.snapshotState();
        vm.warp(readyAt + FINALIZE_WINDOW + 1);
        vm.expectRevert(IPQGate.PendingExpired.selector);
        g.applyClassicalChange();
        vm.revertToState(snap);
        vm.warp(readyAt + FINALIZE_WINDOW); // the last second of the window
        g.applyClassicalChange();
        assertEq(g.classical(), address(0));
    }

    /// rules: R-CLS-1; order: scheduleClassicalChange
    function test_AT16_scheduleClassicalIsGate() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.BadClassical.selector);
        vm.prank(address(g));
        g.scheduleClassicalChange(address(g));
    }

    /// @notice `initialize` with `classical` = the gate itself. Through the factory the address commits
    ///         to `classical`, so the case is built on a clone with the factory as sender (pranked).
    /// rules: R-INI-3; order: initialize
    function test_AT16_initializeClassicalIsGate() public {
        address c = _rawClone();
        IPQGate.GateInit memory init = _init(_ids(1), 1, c, HATCH);
        bytes[] memory pops = new bytes[](1);
        pops[0] = _fakeSig(0);
        vm.expectRevert(IPQGate.BadClassical.selector);
        vm.prank(address(factory));
        IPQGate(c).initialize(init, pops);
    }

    /// rules: R-CLS-4; order: cancelClassicalChange
    function test_AT16_cancelClassicalChangeNothingPending() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(safe);
        g.cancelClassicalChange();
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(outsider);
        g.cancelClassicalChange();
    }

    // =================================================================== AT-17 cooperative changes

    /// rules: R-CLS-1, R-CLS-3, R-EXE-7, R-HAT-2; order: applyClassicalChange
    function test_AT17_cooperativeDrop() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(1)));
        IPQGate.Action memory drop = _act(0, _calls(_call(address(g), abi.encodeCall(IPQGate.scheduleClassicalChange, (address(0))))));
        _exec(g, safe, drop, _sigs(g, _actionMessage(g, drop), _u8(0, 1), _u32(1, 1)));
        (address pc, uint40 pr, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertEq(pr, uint40(block.timestamp + DROP));
        assertFalse(pp);
        // a bundle for nonce 1 signed before the change (classical = safe in its message)
        IPQGate.Action memory old = _act(1, _calls(_poke(2)));
        old.deadline = uint64(block.timestamp + 20 days);
        IPQGate.SignerSig[] memory so = _sigs(g, _actionMessage(g, old), _u8(0, 1), _u32(2, 2));
        vm.warp(block.timestamp + DROP);
        g.applyClassicalChange();
        assertEq(g.classical(), address(0));
        assertEq(g.hatchDelay(), 0);
        (bytes32 hh, uint40 hr,) = g.hatch();
        assertEq(hh, bytes32(0), "hatch cleared");
        assertEq(hr, 0);
        _execRevert(g, outsider, old, so, _e(IPQGate.InvalidSignature.selector, 0));
        _execRevert(g, safe, old, so, _e(IPQGate.InvalidSignature.selector, 0));
        assertEq(target.count(), 0);
    }

    /// rules: R-CLS-1, R-CLS-3, R-EXE-2, R-EXE-7; order: applyClassicalChange
    function test_AT17_cooperativeChangeToNewSafe() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        address newSafe = makeAddr("newSafe");
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(1)));
        IPQGate.Action memory chg = _act(0, _calls(_call(address(g), abi.encodeCall(IPQGate.scheduleClassicalChange, (newSafe)))));
        _exec(g, safe, chg, _sigs(g, _actionMessage(g, chg), _u8(0, 1), _u32(1, 1)));
        IPQGate.Action memory old = _act(1, _calls(_poke(2)));
        old.deadline = uint64(block.timestamp + 20 days);
        IPQGate.SignerSig[] memory so = _sigs(g, _actionMessage(g, old), _u8(0, 1), _u32(2, 2));
        vm.warp(block.timestamp + DROP);
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChanged(safe, newSafe);
        g.applyClassicalChange();
        assertEq(g.classical(), newSafe);
        assertEq(g.hatchDelay(), HATCH, "hatch kept for a non-zero approver");
        (bytes32 hh,,) = g.hatch();
        assertEq(hh, bytes32(0), "hatch cleared");
        _execRevert(g, newSafe, old, so, _e(IPQGate.InvalidSignature.selector, 0));
        _execRevert(g, safe, old, so, _e(IPQGate.NotClassical.selector));
    }

    // =================================================================== AT-18 hatch

    /// rules: R-HAT-1, R-HAT-4, R-PQO-4; order: hatchPropose
    function test_AT18_vetoAndCooldown() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Call[] memory c = _calls(_poke(5));
        uint40 readyAt = uint40(block.timestamp + HATCH);
        vm.expectEmit(address(g));
        emit IPQGate.HatchProposed(keccak256(abi.encode(c)), readyAt);
        vm.prank(safe);
        g.hatchPropose(c);
        (bytes32 hh, uint40 hr,) = g.hatch();
        assertEq(hh, keccak256(abi.encode(c)));
        assertEq(hr, readyAt);
        vm.warp(block.timestamp + 10 days);
        uint40 until = uint40(block.timestamp + HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.SignerSig[] memory s = _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(1, 1));
        vm.expectEmit(address(g));
        emit IPQGate.HatchCancelled(until);
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, s);
        uint40 hb;
        (hh, hr, hb) = g.hatch();
        assertEq(hh, bytes32(0));
        assertEq(hr, 0, "readyAt cleared by the veto (ruling)");
        assertEq(hb, until);
        vm.warp(until - 1);
        vm.expectRevert(_e(IPQGate.HatchBlocked.selector, until));
        vm.prank(safe);
        g.hatchPropose(c);
        vm.warp(until);
        vm.prank(safe);
        g.hatchPropose(c);
        (hh,,) = g.hatch();
        assertEq(hh, keccak256(abi.encode(c)));
    }

    /// @notice GV-30 (AT-18): a veto at leaf 2^h - 16 is rejected (`ReservedLeaf`, the hatch stays
    ///         pending, nothing moves); at 2^h - 17 it is accepted. Real signatures throughout.
    /// rules: R-HAT-4, R-PQO-2, R-PQO-4, R-EXE-8; order: executePqOnly
    function test_AT18_vetoAtLeafCeiling() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Call[] memory c = _calls(_poke(5));
        vm.prank(safe);
        g.hatchPropose(c);
        uint64 dl = uint64(block.timestamp + 1 days);
        bytes memory m = _pqOnlyMessage(address(g), 2, 0, dl);
        bytes32 before = _storageHash(address(g));
        _pqRevert(g, 2, 0, dl, _sigs(g, m, _u8(0, 1), _u32(EVICTION_H10 - 1, EVICTION_H10)), _e(IPQGate.ReservedLeaf.selector, 1));
        _pqRevert(g, 2, 0, dl, _sigs(g, m, _u8(0, 1), _u32(EVICTION_H10, EVICTION_H10 - 1)), _e(IPQGate.ReservedLeaf.selector, 0));
        assertEq(_storageHash(address(g)), before, "rejected veto changed nothing");
        (bytes32 hh,,) = g.hatch();
        assertEq(hh, keccak256(abi.encode(c)), "hatch still pending");
        vm.expectEmit(address(g));
        emit IPQGate.HatchCancelled(uint40(block.timestamp + HATCH));
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, _sigs(g, m, _u8(0, 1), _u32(EVICTION_H10 - 1, EVICTION_H10 - 1)));
        (hh,,) = g.hatch();
        assertEq(hh, bytes32(0));
        assertEq(_next(g, 0), EVICTION_H10, "P7");
        assertEq(_pqNonce(g), 1);
        assertEq(g.nonce(), 0);
    }

    /// @notice GV-30 (AT-18): OP 2 with no hatch pending succeeds, again and again; it moves `pqNonce`
    ///         by 1 and the signing slots' `next`, and nothing else: `nonce`, the rest of slot 0,
    ///         slots 1 to 4 and the hatch cooldown stay as they were.
    /// rules: R-PQO-4, R-PQO-6, R-PQO-2, R-HAT-4; order: executePqOnly
    function test_AT18_op2WithNoHatch() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        uint256 w0 = uint256(vm.load(address(g), bytes32(0)));
        IPQGate.SignerSig[] memory s = _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(1, 1));
        vm.expectEmit(address(g));
        emit IPQGate.PqOnlyExecuted(0, 2, _u8(0, 1), _u32(1, 1));
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, s);
        assertEq(_pqNonce(g), 1, "pqNonce + 1");
        assertEq(g.nonce(), 0, "nonce unchanged");
        // slot 0 (§5.1.3): only pqNonce (offset 21, 8 bytes) differs
        uint256 pqMask = uint256(type(uint64).max) << 168;
        assertEq(uint256(vm.load(address(g), bytes32(0))) & ~pqMask, w0 & ~pqMask, "slot 0 apart from pqNonce");
        s = _sigs(g, _pqOnlyMessage(address(g), 2, 1, dl), _u8(0, 1), _u32(2, 5));
        vm.expectEmit(address(g));
        emit IPQGate.PqOnlyExecuted(1, 2, _u8(0, 1), _u32(2, 5));
        vm.prank(safe);
        g.executePqOnly(2, 1, dl, s);
        assertEq(_pqNonce(g), 2);
        assertEq(g.nonce(), 0);
        (bytes32 hh, uint40 hr, uint40 hb) = g.hatch();
        assertEq(hh, bytes32(0));
        assertEq(hr, 0);
        assertEq(hb, 0, "no cooldown");
        for (uint256 slot = 1; slot <= 4; ++slot) {
            assertEq(vm.load(address(g), bytes32(slot)), slot == 1 ? bytes32(uint256(uint160(safe))) : bytes32(0));
        }
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(5))); // not blocked
    }

    /// rules: R-HAT-1, R-HAT-2, R-HAT-3, R-HAT-5; order: hatchExecute
    function test_AT18_proposeWaitExecute() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Call[] memory c = _calls(_poke(5), _poke(6));
        vm.prank(safe);
        g.hatchPropose(c);
        uint40 readyAt = uint40(block.timestamp + HATCH);
        vm.warp(readyAt - 1);
        vm.expectRevert(_e(IPQGate.NotReady.selector, readyAt));
        vm.prank(safe);
        g.hatchExecute(c);
        vm.warp(readyAt);
        vm.expectEmit(address(g));
        emit IPQGate.HatchExecuted(keccak256(abi.encode(c)));
        vm.prank(safe);
        g.hatchExecute(c);
        assertEq(target.count(), 2);
        assertEq(target.last(), 6);
        assertEq(target.lastSender(), address(g), "executed as the gate");
        assertEq(g.nonce(), 0, "the hatch uses no nonce");
        (bytes32 hh,,) = g.hatch();
        assertEq(hh, bytes32(0), "cleared");
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(safe);
        g.hatchExecute(c);
    }

    /// rules: R-HAT-3, R-MGT-2, R-MGT-4; order: hatchExecute
    function test_AT18_hatchTakesWholeGate() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Call[] memory c = _calls(
            _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (0, _key(5), _pop(address(g), 0, 5, 0)))),
            _call(address(g), abi.encodeCall(IPQGate.setThreshold, (1)))
        );
        vm.prank(safe);
        g.hatchPropose(c);
        vm.warp(block.timestamp + HATCH);
        vm.prank(safe);
        g.hatchExecute(c);
        assertEq(_lmsId(g, 0), _id(5));
        assertEq(g.threshold(), 1);
        _assertP5(g);
    }

    /// rules: R-HAT-2; order: hatchExecute
    function test_AT18_wrongCallsAndWindow() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Call[] memory c = _calls(_poke(5));
        vm.prank(safe);
        g.hatchPropose(c);
        uint40 readyAt = uint40(block.timestamp + HATCH);
        vm.warp(readyAt);
        vm.expectRevert(IPQGate.HatchMismatch.selector);
        vm.prank(safe);
        g.hatchExecute(_calls(_poke(6)));
        uint256 snap = vm.snapshotState();
        vm.warp(readyAt + FINALIZE_WINDOW + 1);
        vm.expectRevert(IPQGate.PendingExpired.selector);
        vm.prank(safe);
        g.hatchExecute(c);
        vm.revertToState(snap);
        vm.warp(readyAt + FINALIZE_WINDOW);
        vm.prank(safe);
        g.hatchExecute(c);
        assertEq(target.count(), 1);
    }

    /// rules: R-HAT-1, R-INI-3; order: hatchPropose
    function test_AT18_hatchDisabled() public {
        IPQGate g = _deploy(1, 1, safe, 0);
        vm.expectRevert(IPQGate.HatchDisabled.selector);
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(5)));
    }

    /// @notice After phase 2 nobody is `classical`: the hatch gives `NotClassical` (§6.0 checks it before
    ///         `HatchDisabled`; plan Q13) and OP 2 gives `NoClassical`.
    /// rules: R-HAT-1, R-HAT-2, R-PQO-1, R-CLS-3; order: hatchPropose
    function test_AT18_afterPhase2() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        vm.prank(address(g));
        g.scheduleClassicalChange(address(0));
        vm.warp(block.timestamp + DROP);
        g.applyClassicalChange();
        bytes32 before = _storageHash(address(g));
        IPQGate.Call[] memory c = _calls(_poke(5));
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(safe);
        g.hatchPropose(c);
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(safe);
        g.hatchExecute(c);
        vm.expectRevert(IPQGate.NoClassical.selector);
        vm.prank(outsider);
        g.executePqOnly(2, 0, uint64(block.timestamp + 1 days), _fakeSigs(_u8(0, 1), 1));
        assertEq(_storageHash(address(g)), before, "state unchanged");
        assertEq(target.count(), 0);
    }

    /// rules: R-HAT-4; order: cancelHatch
    function test_AT18_cancelHatchSelfCall() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(address(g));
        g.cancelHatch();
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(5)));
        uint40 until = uint40(block.timestamp + HATCH);
        vm.expectEmit(address(g));
        emit IPQGate.HatchCancelled(until);
        vm.prank(address(g));
        g.cancelHatch();
        (bytes32 hh,, uint40 hb) = g.hatch();
        assertEq(hh, bytes32(0));
        assertEq(hb, until);
    }

    // =================================================================== AT-38 nonces and ceilings (GV-30)
    // Each test below states, against the as-built gate, which GV-30 rule it pins. Fresh gates start
    // at nonce 0 and pqNonce 0, so the first PQ-only operation of a test passes 0 as a literal; the
    // assertions on `pqNonce()` come after the behaviour they follow.

    /// @dev Slots 0 and 2: H10 fixture keys; slots 1 and 3: sparse H15 keys; k = 2; phase 1.
    function _mixed() internal returns (IPQGate g) {
        uint256[] memory idx = new uint256[](4);
        (idx[0], idx[1], idx[2], idx[3]) = (0, H15_KEY, 1, H15_KEY + 1);
        g = _deployIdx(idx, 2, safe, HATCH);
        (,,, uint8 lt1,,) = g.signer(1);
        (,,, uint8 lt0,,) = g.signer(0);
        assertEq(lt0, 6, "slot 0 is H10");
        assertEq(lt1, 7, "slot 1 is H15");
        assertEq(g.leavesLeft(1), H15_LEAVES - 1);
    }

    /// @notice AT-38 "OP 2 with no hatch pending, then an action signed at the old nonce": the OP 2
    ///         moves only `pqNonce`, so the action bundle signed before it still executes.
    /// rules: R-PQO-4, R-PQO-6, R-EXE-4, P2; order: executePqOnly
    function test_AT38_op2NoHatchThenActionAtOldNonce() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(7)));
        IPQGate.SignerSig[] memory sa = _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(5, 5)); // held by the Safe
        uint64 dl = uint64(block.timestamp + 1 days);
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(1, 1)));
        assertEq(g.nonce(), 0, "OP 2 leaves nonce alone");
        _exec(g, safe, a, sa);
        assertEq(target.count(), 1, "the action signed at the old nonce executed");
        assertEq(g.nonce(), 1);
        assertEq(_pqNonce(g), 1, "OP 2 moved pqNonce by 1");
    }

    /// @notice AT-38 "OP 1 and OP 2 at leaf 2^h - 17 and at 2^h - 16, on H10 and H15 slots of one gate":
    ///         success at 2^h - 17, `ReservedLeaf` at 2^h - 16, h of each slot's own key (an H15 slot
    ///         is not held to the H10 ceiling, nor an H10 slot let past it by an H15 neighbour).
    /// rules: R-PQO-2, R-PQO-3, R-PQO-4, R-EXE-8, P7; order: executePqOnly
    function test_AT38_pqCeilingH10AndH15() public {
        IPQGate g = _mixed();
        uint64 dl = uint64(block.timestamp + 1 days);
        uint32 h15Ceil = H15_LEAVES - 16;
        // OP 2 at 2^h - 17 on slot 0 (H10) and slot 1 (H15): success
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(EVICTION_H10 - 1, h15Ceil - 1)));
        assertEq(_next(g, 0), EVICTION_H10, "P7: H10 slot left at 2^10 - 16");
        assertEq(_next(g, 1), h15Ceil, "P7: H15 slot left at 2^15 - 16");
        uint64 pn = 1; // pqNonce after one operation (on the as-built gate, nonce is 1 too)
        bytes memory m1 = _pqOnlyMessage(address(g), 1, pn, dl);
        bytes memory m2 = _pqOnlyMessage(address(g), 2, pn, dl);
        // 2^h - 16 on the H10 slot, then on the H15 slot, then on an H10 slot beside an H15 slot below its ceiling
        _pqRevert(g, 1, pn, dl, _sigs(g, m1, _u8(0, 1), _u32(EVICTION_H10, h15Ceil)), _e(IPQGate.ReservedLeaf.selector, 0));
        _pqRevert(g, 1, pn, dl, _sigs(g, m1, _u8(1, 2), _u32(h15Ceil, 1)), _e(IPQGate.ReservedLeaf.selector, 1));
        _pqRevert(g, 2, pn, dl, _sigs(g, m2, _u8(2, 3), _u32(EVICTION_H10, h15Ceil - 1)), _e(IPQGate.ReservedLeaf.selector, 2));
        // OP 1 at 2^h - 17 on slot 2 (H10) and slot 3 (H15): success, removal pending
        vm.prank(outsider);
        g.executePqOnly(1, pn, dl, _sigs(g, m1, _u8(2, 3), _u32(EVICTION_H10 - 1, h15Ceil - 1)));
        (address pc,, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertTrue(pp);
        assertEq(_next(g, 2), EVICTION_H10);
        assertEq(_next(g, 3), h15Ceil);
        assertEq(g.nonce(), 0, "R-PQO-6");
        assertEq(_pqNonce(g), 2);
    }

    /// @notice AT-38 "an ordinary action at 2^h - 33 and 2^h - 32", on H10 and H15 slots of one gate:
    ///         success / `ReservedLeaf` (unchanged by GV-30; pinned here beside the new ceilings).
    /// rules: R-EXE-7, R-EXE-8, P7; order: execute
    function test_AT38_ordinaryCeilingH10AndH15() public {
        IPQGate g = _mixed();
        IPQGate.Action memory a = _act(0, _calls(_poke(3)));
        bytes memory m = _actionMessage(g, a);
        _execRevert(g, safe, a, _sigs(g, m, _u8(0, 1), _u32(RESERVED_H10, 1)), _e(IPQGate.ReservedLeaf.selector, 0));
        _execRevert(g, safe, a, _sigs(g, m, _u8(0, 1), _u32(1, H15_LEAVES - 32)), _e(IPQGate.ReservedLeaf.selector, 1));
        _exec(g, safe, a, _sigs(g, m, _u8(0, 1), _u32(RESERVED_H10 - 1, H15_LEAVES - 33)));
        assertEq(target.count(), 1);
        assertEq(_next(g, 1), H15_LEAVES - 32);
    }

    /// @notice AT-38 "a key-only action and a `cancelClassicalChange`-only action at 2^h - 1": success,
    ///         on H10 and H15 slots. `cancelClassicalChange` is a key-only selector (GV-30).
    /// rules: R-EXE-7, R-EXE-8, R-CLS-4, R-MGT-2, P7, P15; order: execute
    function test_AT38_keyOnlyAndCancelOnlyAtLastLeaf() public {
        IPQGate g = _mixed();
        uint64 dl = uint64(block.timestamp + 1 days);
        vm.prank(outsider);
        g.executePqOnly(1, 0, dl, _sigs(g, _pqOnlyMessage(address(g), 1, 0, dl), _u8(2, 3), _u32(1, 1)));
        // cancelClassicalChange-only action at 2^h - 1 on slot 0 (H10) and slot 1 (H15)
        IPQGate.Action memory a = _act(g.nonce(), _calls(_call(address(g), abi.encodeCall(IPQGate.cancelClassicalChange, ()))));
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeCancelled(address(g)); // review ruling: `by` is the caller, here the gate
        _exec(g, safe, a, _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(1023, H15_LEAVES - 1)));
        (, uint40 pr,) = g.pending();
        assertEq(pr, 0, "removal cancelled");
        assertEq(g.leavesLeft(0), 0);
        assertEq(g.leavesLeft(1), 0);
        // key-only action at 2^h - 1 on slot 2 (H10) and slot 3 (H15) replacing the two used-up keys
        IPQGate.Action memory b = _act(
            g.nonce(),
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (0, _key(5), _pop(address(g), 0, 5, 0)))),
                _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (1, _key(H15_KEY + 2), _pop(address(g), 1, H15_KEY + 2, 0))))
            )
        );
        _exec(g, safe, b, _sigs(g, _actionMessage(g, b), _u8(2, 3), _u32(1023, H15_LEAVES - 1)));
        assertEq(_lmsId(g, 0), _id(5));
        assertEq(_lmsId(g, 1), _id(H15_KEY + 2));
        assertEq(g.leavesLeft(2), 0);
        assertEq(g.leavesLeft(3), 0);
        assertEq(g.nonce(), 2);
    }

    /// @notice AT-38 "a thief's OP 1 at 2^h - 17 on k slots, then the honest key-only eviction at the
    ///         last 16 leaves": the thief can push its slots no further than 2^h - 16; the approver and
    ///         the honest holders of those slots then replace both keys and cancel the removal in one
    ///         action at leaves 2^h - 16 (P15 at its tightest).
    /// rules: R-PQO-2, R-PQO-3, R-PQO-6, R-EXE-7, R-EXE-8, R-CLS-4, R-MGT-2, P7, P15; order: execute
    function test_AT38_thiefOp1ThenEviction() public {
        IPQGate g = _mixed();
        uint64 dl = uint64(block.timestamp + 1 days);
        uint32 h15Ceil = H15_LEAVES - 16;
        // the thief holds the keys of slots 0 (H10) and 1 (H15)
        vm.prank(outsider);
        g.executePqOnly(1, 0, dl, _sigs(g, _pqOnlyMessage(address(g), 1, 0, dl), _u8(0, 1), _u32(EVICTION_H10 - 1, h15Ceil - 1)));
        uint64 pn = 1; // pqNonce after one operation (on the as-built gate, nonce is 1 too)
        // ... and can go no further with them: every leaf left is in the last 16
        _pqRevert(g, 2, pn, dl, _sigs(g, _pqOnlyMessage(address(g), 2, pn, dl), _u8(0, 1), _u32(EVICTION_H10, h15Ceil)), _e(IPQGate.ReservedLeaf.selector, 0));
        _pqRevert(g, 1, pn, dl, _sigs(g, _pqOnlyMessage(address(g), 1, pn, dl), _u8(0, 1), _u32(1023, H15_LEAVES - 1)), _e(IPQGate.ReservedLeaf.selector, 0));
        // honest eviction: approver + the k honest holders, leaves 2^h - 16
        IPQGate.Action memory a = _act(
            g.nonce(),
            _calls(
                _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (0, _key(5), _pop(address(g), 0, 5, 0)))),
                _call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (1, _key(H15_KEY + 2), _pop(address(g), 1, H15_KEY + 2, 0)))),
                _call(address(g), abi.encodeCall(IPQGate.cancelClassicalChange, ()))
            )
        );
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeCancelled(address(g)); // review ruling: `by` is the caller, here the gate
        _exec(g, safe, a, _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(EVICTION_H10, h15Ceil)));
        assertEq(_lmsId(g, 0), _id(5), "slot 0 replaced");
        assertEq(_lmsId(g, 1), _id(H15_KEY + 2), "slot 1 replaced");
        _checkNothingPending(g);
        assertEq(g.classical(), safe);
        assertEq(g.nonce(), 1);
        assertEq(_pqNonce(g), 1);
    }

    /// @notice AT-38 "a phase-1 void of a bundle by OP 2 at higher leaves on one of its slots": the
    ///         bundle then reverts `LeafAlreadyUsed`, `nonce` has not moved, and a new action at the
    ///         same nonce works. A key-only bundle signed in the last 16 leaves cannot be voided so:
    ///         OP 2 cannot reach past 2^h - 17.
    /// rules: R-PQO-4, R-PQO-2, R-PQO-6, R-EXE-8, R-EXE-13; order: executePqOnly
    function test_AT38_voidBundleByOp2() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.Action memory a = _act(0, _calls(_poke(7)));
        IPQGate.SignerSig[] memory sa = _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(1, 1)); // unsent
        // k signers alone (no approver): OP 2, nothing pending, slot 1 above its bundle leaf
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(1, 2), _u32(2, 1)));
        _execRevert(g, safe, a, sa, _e(IPQGate.LeafAlreadyUsed.selector, 1, 3));
        assertEq(g.nonce(), 0, "the void does not move nonce");
        assertEq(target.count(), 0);
        IPQGate.Action memory a2 = _act(0, _calls(_poke(8)));
        _exec(g, safe, a2, _sigsNext(g, _actionMessage(g, a2), _u8(0, 1)));
        assertEq(target.last(), 8);
        // a key-only bundle at leaves in the last 16 stays usable whatever OP 2 the signers send
        IPQGate.Action memory k = _act(1, _calls(_call(address(g), abi.encodeCall(IPQGate.replaceSignerKey, (2, _key(5), _pop(address(g), 2, 5, 0))))));
        IPQGate.SignerSig[] memory sk = _sigs(g, _actionMessage(g, k), _u8(0, 1), _u32(1015, 1015));
        bytes memory m2 = _pqOnlyMessage(address(g), 2, 1, dl);
        _pqRevert(g, 2, 1, dl, _sigs(g, m2, _u8(0, 1), _u32(1016, 1016)), _e(IPQGate.ReservedLeaf.selector, 0));
        vm.prank(outsider);
        g.executePqOnly(2, 1, dl, _sigs(g, m2, _u8(0, 1), _u32(EVICTION_H10 - 1, EVICTION_H10 - 1)));
        _exec(g, safe, k, sk);
        assertEq(_lmsId(g, 2), _id(5));
        assertEq(_pqNonce(g), 2);
    }

    /// @notice AT-38 "an action signature offered as a PQ-only one and the reverse": `InvalidSignature`
    ///         (the tags differ, §5.1.2). Also with the counters equal in value (both 0) and apart.
    /// rules: R-PQO-2, R-PQO-6, R-EXE-8; order: executePqOnly
    function test_AT38_crossKindSignatures() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.Action memory a = IPQGate.Action(0, dl, new IPQGate.Call[](0));
        IPQGate.SignerSig[] memory sa = _sigs(g, _actionMessage(g, a), _u8(0, 1), _u32(1, 1));
        IPQGate.SignerSig[] memory sp = _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(1, 1));
        _pqRevert(g, 2, 0, dl, sa, _e(IPQGate.InvalidSignature.selector, 0));
        _execRevert(g, safe, a, sp, _e(IPQGate.InvalidSignature.selector, 0));
        // counters apart: nonce 1, pqNonce 0; a PQ-only message signed for 1 is no action at nonce 1
        _exec(g, safe, a, sa);
        IPQGate.Action memory b = IPQGate.Action(1, dl, new IPQGate.Call[](0));
        _execRevert(g, safe, b, _sigs(g, _pqOnlyMessage(address(g), 2, 1, dl), _u8(0, 1), _u32(2, 2)), _e(IPQGate.InvalidSignature.selector, 0));
        assertEq(g.nonce(), 1);
        assertEq(_pqNonce(g), 0);
    }

    /// @notice AT-38 / P2: `execute` moves only `nonce`, `executePqOnly` only `pqNonce`, each by 1;
    ///         `PqOnlyExecuted.nonce` is the `pqNonce` used; a message for one counter's value is
    ///         `BadNonce` against the other; `pqNonce` is slot 0, offset 21, 8 bytes (§5.1.3).
    /// rules: R-PQO-2, R-PQO-6, R-EXE-4, R-EXE-9, P2; order: executePqOnly
    function test_AT38_twoCountersAndLayout() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        uint64 dl = uint64(block.timestamp + 1 days);
        _exec(g, safe, _empty(0), _sigsNext(g, _actionMessage(g, _empty(0)), _u8(0, 1)));
        assertEq(g.nonce(), 1);
        IPQGate.SignerSig[] memory s = _sigs(g, _pqOnlyMessage(address(g), 2, 0, dl), _u8(0, 1), _u32(2, 2));
        vm.expectEmit(address(g));
        emit IPQGate.PqOnlyExecuted(0, 2, _u8(0, 1), _u32(2, 2));
        vm.prank(outsider);
        g.executePqOnly(2, 0, dl, s);
        s = _sigs(g, _pqOnlyMessage(address(g), 1, 1, dl), _u8(0, 1), _u32(3, 3));
        vm.expectEmit(address(g));
        emit IPQGate.PqOnlyExecuted(1, 1, _u8(0, 1), _u32(3, 3));
        vm.prank(outsider);
        g.executePqOnly(1, 1, dl, s);
        assertEq(g.nonce(), 1, "PQ-only operations never move nonce");
        assertEq(_pqNonce(g), 2);
        uint256 w0 = uint256(vm.load(address(g), bytes32(0)));
        assertEq(uint64(w0), 1, "nonce at offset 0");
        assertEq(uint64(w0 >> 168), 2, "pqNonce at slot 0, offset 21");
        assertEq(w0 >> 232, 0, "nothing after pqNonce");
        _execRevert(g, safe, _empty(2), _fakeSigs(_u8(0, 1), 9), _e(IPQGate.BadNonce.selector, 1));
        _pqRevert(g, 2, 1, dl, _fakeSigs(_u8(0, 1), 9), _e(IPQGate.BadNonce.selector, 2));
        _exec(g, safe, _empty(1), _sigsNext(g, _actionMessage(g, _empty(1)), _u8(0, 1)));
        assertEq(g.nonce(), 2);
        assertEq(_pqNonce(g), 2, "execute never moves pqNonce");
    }

    // =================================================================== AT-20 RFC 8554 vectors

    /// rules: R-LMS-1, R-KEY-1; order: initialize
    function test_AT20_rfc8554VectorsThroughInstallPath() public {
        LmsHarness hv = new LmsHarness();
        // Case 2 top level is LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4: verifies in this build
        (bytes32 tc,,) = hv.root(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
        assertEq(tc, _rootOf(V.CASE2_PUB0));
        // ... and passes the install path's parameter check: it fails only at the proof of possession
        _expectInstallError(V.CASE2_PUB0, V.CASE2_SIG0, _e(IPQGate.InvalidSignature.selector, 0));
        // every other vector key (H5, W8) is refused at install
        _expectInstallError(V.CASE1_PUB0, V.CASE1_SIG0, _e(IPQGate.ParamSetNotAllowed.selector, 5, 4));
        _expectInstallError(V.CASE1_PUB1, V.CASE1_SIG1, _e(IPQGate.ParamSetNotAllowed.selector, 5, 4));
        _expectInstallError(V.CASE2_PUB1, V.CASE2_SIG1, _e(IPQGate.ParamSetNotAllowed.selector, 5, 4));
        // H15 and H20 with W4 pass the parameter check (no RFC vector exists at those heights)
        _expectInstallError(_keyWithTypes(0, 7, 3), _fakeSigH(7, 15), _e(IPQGate.InvalidSignature.selector, 0));
        _expectInstallError(_keyWithTypes(0, 8, 3), _fakeSigH(8, 20), _e(IPQGate.InvalidSignature.selector, 0));
        // other known sets are refused; unknown typecodes fail parsing
        _expectInstallError(_keyWithTypes(0, 9, 3), _fakeSig(0), _e(IPQGate.ParamSetNotAllowed.selector, 9, 3));
        _expectInstallError(_keyWithTypes(0, 5, 3), _fakeSig(0), _e(IPQGate.ParamSetNotAllowed.selector, 5, 3));
        _expectInstallError(_keyWithTypes(0, 6, 2), _fakeSig(0), _e(IPQGate.ParamSetNotAllowed.selector, 6, 2));
        _expectInstallError(_keyWithTypes(0, 6, 1), _fakeSig(0), _e(IPQGate.ParamSetNotAllowed.selector, 6, 1));
        _expectInstallError(_keyWithTypes(0, 10, 3), _fakeSig(0), _e(IPQGate.BadLmsPublicKey.selector));
        _expectInstallError(_keyWithTypes(0, 6, 5), _fakeSig(0), _e(IPQGate.BadLmsPublicKey.selector));
    }

    function _fakeSigH(uint32 lmsType, uint256 h) internal pure returns (bytes memory s) {
        s = new bytes(44 + 32 * (67 + h));
        s[7] = 0x03;
        uint256 pos = 40 + 67 * 32;
        s[pos + 3] = bytes1(uint8(lmsType));
        s[100] = 0x5a;
    }

    function _expectInstallError(bytes memory key, bytes memory pop, bytes memory err) internal {
        IPQGate.GateInit memory init;
        init.classical = safe;
        init.threshold = 1;
        init.dropDelay = DROP;
        init.hatchDelay = HATCH;
        init.lmsKeys = new bytes[](1);
        init.lmsKeys[0] = key;
        bytes[] memory pops = new bytes[](1);
        pops[0] = pop;
        bytes32 salt = bytes32(++saltCounter);
        vm.expectRevert(err);
        factory.deploy(init, salt, pops);
    }

    // =================================================================== order tables (§6.0)

    /// rules: R-INI-1, R-INI-2, R-INI-3, R-INI-4, R-KEY-1, R-LMS-1; order: initialize
    function test_order_initialize() public {
        IPQGate.GateInit memory bad; // no keys, k = 0, classical 0, delays 0
        bad.lmsKeys = new bytes[](0);
        bytes[] memory onePop = new bytes[](1);
        onePop[0] = _fakeSig(0);
        // NotAClone > OnlyFactory > AlreadyInitialized
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(outsider);
        logic.initialize(bad, onePop);
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.OnlyFactory.selector);
        vm.prank(outsider);
        g.initialize(bad, onePop);
        // AlreadyInitialized > R-INI-2
        vm.expectRevert(IPQGate.AlreadyInitialized.selector);
        vm.prank(address(factory));
        g.initialize(bad, onePop);

        // the rest on a clone with the factory as sender
        address c = _rawClone();
        bad.classical = c;
        _initRevert(c, bad, onePop, _e(IPQGate.BadThreshold.selector)); // no keys
        bad.lmsKeys = new bytes[](17);
        _initRevert(c, bad, onePop, _e(IPQGate.TooManySigners.selector)); // > 16 before k
        bad.threshold = 17;
        _initRevert(c, bad, onePop, _e(IPQGate.TooManySigners.selector));
        bad.lmsKeys = new bytes[](1);
        bad.lmsKeys[0] = hex"00"; // a bad key, checked only in R-KEY-1
        bad.threshold = 0;
        _initRevert(c, bad, onePop, _e(IPQGate.BadThreshold.selector)); // k before R-INI-3
        bad.threshold = 2;
        _initRevert(c, bad, onePop, _e(IPQGate.BadThreshold.selector));
        bad.threshold = 1;
        _initRevert(c, bad, onePop, _e(IPQGate.BadClassical.selector)); // BadClassical before BadDelay
        bad.classical = safe;
        bytes[] memory noPops = new bytes[](0);
        _initRevert(c, bad, noPops, _e(IPQGate.BadDelay.selector)); // BadDelay before PopCountMismatch
        bad.dropDelay = 3 days - 1;
        bad.hatchDelay = 7 days;
        _initRevert(c, bad, noPops, _e(IPQGate.BadDelay.selector));
        bad.dropDelay = 3 days;
        bad.hatchDelay = 7 days - 1;
        _initRevert(c, bad, noPops, _e(IPQGate.BadDelay.selector));
        bad.classical = address(0);
        bad.hatchDelay = 7 days; // a hatch with no classical approver
        _initRevert(c, bad, noPops, _e(IPQGate.BadDelay.selector));
        bad.classical = safe;
        _initRevert(c, bad, noPops, _e(IPQGate.PopCountMismatch.selector)); // before R-KEY-1
        bytes[] memory twoPops = new bytes[](2);
        _initRevert(c, bad, twoPops, _e(IPQGate.PopCountMismatch.selector));

        // R-KEY-1, slot by slot and check by check
        bad.lmsKeys = new bytes[](2);
        bad.lmsKeys[0] = _keyWithTypes(0, 6, 4);
        bad.lmsKeys[1] = hex"00";
        twoPops[0] = _fakeSig(0);
        twoPops[1] = _fakeSig(0);
        _initRevert(c, bad, twoPops, _e(IPQGate.ParamSetNotAllowed.selector, 6, 4)); // slot 0 first
        bad.lmsKeys[0] = hex"00";
        bad.lmsKeys[1] = _keyWithTypes(0, 6, 4);
        _initRevert(c, bad, twoPops, _e(IPQGate.BadLmsPublicKey.selector));
        bad.lmsKeys[0] = _keyWithTypes(0, 10, 4); // unknown typecode: parsing fails first
        _initRevert(c, bad, twoPops, _e(IPQGate.BadLmsPublicKey.selector));
        bad.lmsKeys[0] = _key(0);
        twoPops[0] = _pop(c, 0, 0, 0);
        bad.lmsKeys[1] = _keyWithTypes(0, 6, 4); // same id, W8: parameter check before seen check
        _initRevert(c, bad, twoPops, _e(IPQGate.ParamSetNotAllowed.selector, 6, 4));
        bad.lmsKeys[1] = _key(0);
        twoPops[1] = hex"000000"; // badly formed pop: seen check first
        _initRevert(c, bad, twoPops, abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(0)));
        bad.lmsKeys[1] = _key(1);
        _initRevert(c, bad, twoPops, _e(IPQGate.BadLmsSignature.selector)); // badly formed pop
        twoPops[1] = _fakeSig(0);
        _initRevert(c, bad, twoPops, _e(IPQGate.InvalidSignature.selector, 1)); // well formed, wrong
        // the delay floors themselves are accepted
        bad.lmsKeys = new bytes[](1);
        bad.lmsKeys[0] = _key(0);
        bad.dropDelay = 3 days;
        bad.hatchDelay = 7 days;
        onePop[0] = twoPops[0];
        vm.prank(address(factory));
        IPQGate(c).initialize(bad, onePop);
        assertEq(IPQGate(c).threshold(), 1);
        assertEq(IPQGate(c).hatchDelay(), 7 days);
    }

    function _initRevert(address c, IPQGate.GateInit memory init, bytes[] memory pops, bytes memory err) internal {
        vm.expectRevert(err);
        vm.prank(address(factory));
        IPQGate(c).initialize(init, pops);
    }

    /// @notice §6.0 row `executePqOnly`, every adjacent pair. GV-30: `BadNonce` is checked against
    ///         `pqNonce` (the gate is first brought to nonce 2, pqNonce 1, so the two differ), and
    ///         the signature pass has `ReservedLeaf` at q >= 2^h - 16 (after `LeafAlreadyUsed`,
    ///         before the LMS check); q = 2^h - 17 and lower reserved leaves reach the LMS check.
    /// rules: R-PQO-1, R-PQO-2, R-PQO-5, R-PQO-6, R-EXE-3, R-EXE-4, R-EXE-6, R-EXE-8; order: executePqOnly
    function test_order_executePqOnly() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate p2 = _deploy(1, 1, address(0), 0);
        // nonce 2 (two empty actions), pqNonce 1 (one OP 2 with nothing pending)
        _exec(g, safe, _empty(0), _sigsNext(g, _actionMessage(g, _empty(0)), _u8(0, 1)));
        _exec(g, safe, _empty(1), _sigsNext(g, _actionMessage(g, _empty(1)), _u8(0, 1)));
        _pqOp(g, 2, _u8(0, 1));
        assertEq(g.nonce(), 2);
        assertEq(_pqNonce(g), 1);
        uint64 past = uint64(block.timestamp - 1);
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.SignerSig[] memory bs = _fakeSigs(_u8(1, 0, 9), 0);
        _pqRevert(factory.LOGIC(), 9, 5, past, bs, _e(IPQGate.NotAClone.selector));
        _pqRevert(IPQGate(_rawClone()), 9, 5, past, bs, _e(IPQGate.NotInitialized.selector));
        _pqRevert(p2, 9, 5, past, bs, _e(IPQGate.NoClassical.selector));
        _pqRevert(g, 0, 5, past, bs, _e(IPQGate.UnknownOp.selector, 0));
        _pqRevert(g, 3, 5, past, bs, _e(IPQGate.UnknownOp.selector, 3));
        _pqRevert(g, 2, 5, past, bs, _e(IPQGate.Expired.selector, past));
        _pqRevert(g, 2, 5, dl, bs, _e(IPQGate.BadNonce.selector, 1));
        _pqRevert(g, 2, 2, dl, bs, _e(IPQGate.BadNonce.selector, 1)); // the value of `nonce`: wrong counter
        _pqRevert(g, 2, 0, dl, bs, _e(IPQGate.BadNonce.selector, 1));
        _pqRevert(g, 1, 1, dl, bs, _e(IPQGate.WrongSignatureCount.selector, 2));
        _pqRevert(g, 1, 1, dl, _fakeSigs(_u8(1, 0), 0), _e(IPQGate.SlotsNotAscending.selector));
        IPQGate.SignerSig[] memory s = _fakeSigs(_u8(0, 9), 0);
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.InactiveSlot.selector, 9));
        s = _fakeSigs(_u8(0, 1), 0);
        uint32 n0 = _next(g, 0);
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.LeafAlreadyUsed.selector, 0, n0));
        s[0].lmsSig = hex"00";
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.BadLmsSignature.selector));
        // ReservedLeaf (q >= 2^h - 16) > LMS check; sig 0 before sig 1
        s[1].lmsSig = _fakeSig(EVICTION_H10);
        s[0].lmsSig = _fakeSig(EVICTION_H10);
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.ReservedLeaf.selector, 0));
        s[0].lmsSig = _fakeSig(1023);
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.ReservedLeaf.selector, 0));
        s[0].lmsSig = _fakeSig(EVICTION_H10 - 1); // 2^h - 17: passes the ceiling, sig 0 fails in LMS
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.InvalidSignature.selector, 0));
        s[0].lmsSig = _fakeSig(RESERVED_H10); // reserved below 2^h - 16 allowed: reaches the LMS check
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.InvalidSignature.selector, 0));
        // LeafAlreadyUsed > ReservedLeaf: next of slot 0 set to 1010 on the §5.1.3 layout
        bytes32 key0 = bytes32(SIGNERS_SLOT);
        uint256 w = uint256(vm.load(address(g), key0));
        vm.store(address(g), key0, bytes32((w & ~(uint256(type(uint32).max) << 128)) | (uint256(1010) << 128)));
        s[0].lmsSig = _fakeSig(1009);
        _pqRevert(g, 1, 1, dl, s, _e(IPQGate.LeafAlreadyUsed.selector, 0, 1010));
        vm.store(address(g), key0, bytes32(w));
        assertEq(g.nonce(), 2);
        assertEq(_pqNonce(g), 1);
    }

    function _pqRevert(IPQGate g, uint8 op, uint64 n, uint64 dl, IPQGate.SignerSig[] memory s, bytes memory err)
        internal
    {
        vm.expectRevert(err);
        vm.prank(outsider);
        g.executePqOnly(op, n, dl, s);
    }

    /// rules: R-HAT-1, R-HAT-4, R-INI-7; order: hatchPropose
    function test_order_hatchPropose() public {
        IPQGate off = _deploy(1, 1, safe, 0);
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Call[] memory many = _manyCalls(17);
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(safe);
        logic.hatchPropose(many);
        vm.expectRevert(IPQGate.NotInitialized.selector);
        vm.prank(safe);
        rawClone.hatchPropose(many);
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(outsider);
        off.hatchPropose(many);
        vm.expectRevert(IPQGate.HatchDisabled.selector);
        vm.prank(safe);
        off.hatchPropose(many);
        vm.prank(safe);
        g.hatchPropose(_calls(_poke(1)));
        vm.prank(address(g));
        g.cancelHatch();
        uint40 until = uint40(block.timestamp + HATCH);
        vm.expectRevert(_e(IPQGate.HatchBlocked.selector, until));
        vm.prank(safe);
        g.hatchPropose(many);
        vm.warp(until);
        vm.expectRevert(IPQGate.TooManyCalls.selector);
        vm.prank(safe);
        g.hatchPropose(many);
        vm.prank(safe);
        g.hatchPropose(_manyCalls(16));
    }

    /// rules: R-HAT-2, R-EXE-10; order: hatchExecute
    function test_order_hatchExecute() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Call[] memory c = _calls(_poke(1));
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(safe);
        logic.hatchExecute(c);
        vm.expectRevert(IPQGate.NotInitialized.selector);
        vm.prank(safe);
        rawClone.hatchExecute(c);
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(outsider);
        g.hatchExecute(c);
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(safe);
        g.hatchExecute(c);
        vm.prank(safe);
        g.hatchPropose(c);
        uint40 readyAt = uint40(block.timestamp + HATCH);
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(outsider);
        g.hatchExecute(_calls(_poke(2)));
        vm.expectRevert(IPQGate.HatchMismatch.selector);
        vm.prank(safe);
        g.hatchExecute(_calls(_poke(2)));
        vm.expectRevert(_e(IPQGate.NotReady.selector, readyAt));
        vm.prank(safe);
        g.hatchExecute(c);
        vm.warp(readyAt + FINALIZE_WINDOW + 1);
        vm.expectRevert(IPQGate.HatchMismatch.selector); // mismatch before the window
        vm.prank(safe);
        g.hatchExecute(_calls(_poke(2)));
        vm.expectRevert(IPQGate.PendingExpired.selector);
        vm.prank(safe);
        g.hatchExecute(c);
        // per call: CallFailed of call 0 before InsufficientGas of call 1; InsufficientGas first
        IPQGate.Call[] memory f = _calls(
            _call(address(reverter), abi.encodeCall(Reverter.fail, ())),
            _callG(address(target), abi.encodeCall(Target.poke, (1)), HUGE_MIN_GAS)
        );
        vm.prank(safe);
        g.hatchPropose(f);
        vm.warp(block.timestamp + HATCH);
        vm.expectRevert(abi.encodeWithSelector(IPQGate.CallFailed.selector, 0, _nope()));
        vm.prank(safe);
        g.hatchExecute(f);
        IPQGate.Call[] memory st = _calls(_callG(address(reverter), abi.encodeCall(Reverter.fail, ()), HUGE_MIN_GAS));
        vm.prank(safe);
        g.hatchPropose(st);
        vm.warp(block.timestamp + HATCH);
        vm.expectRevert(_e(IPQGate.InsufficientGas.selector, 0));
        vm.prank(safe);
        g.hatchExecute(st);
        (bytes32 hh,,) = g.hatch();
        assertEq(hh, keccak256(abi.encode(st)), "a failed hatch stays pending");
    }

    /// rules: R-CLS-3, R-INI-7; order: applyClassicalChange
    function test_order_applyClassicalChange() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.NotAClone.selector);
        logic.applyClassicalChange();
        vm.expectRevert(IPQGate.NotInitialized.selector);
        rawClone.applyClassicalChange();
        vm.expectRevert(IPQGate.NothingPending.selector);
        g.applyClassicalChange();
        address newSafe = makeAddr("newSafe");
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeScheduled(newSafe, uint40(block.timestamp + DROP), false);
        vm.prank(address(g));
        g.scheduleClassicalChange(newSafe);
        uint40 readyAt = uint40(block.timestamp + DROP);
        vm.expectRevert(_e(IPQGate.NotReady.selector, readyAt));
        g.applyClassicalChange();
        vm.warp(readyAt + FINALIZE_WINDOW + 1);
        vm.expectRevert(IPQGate.PendingExpired.selector);
        g.applyClassicalChange();
    }

    /// rules: R-CLS-4, R-INI-7; order: cancelClassicalChange
    function test_order_cancelClassicalChange() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.NotAClone.selector);
        vm.prank(safe);
        logic.cancelClassicalChange();
        vm.expectRevert(IPQGate.NotInitialized.selector);
        vm.prank(safe);
        rawClone.cancelClassicalChange();
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(outsider);
        g.cancelClassicalChange();
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(safe);
        g.cancelClassicalChange();
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(address(g));
        g.cancelClassicalChange();
        vm.prank(address(g));
        g.scheduleClassicalChange(outsider);
        vm.expectRevert(IPQGate.NotClassical.selector);
        vm.prank(outsider);
        g.cancelClassicalChange();
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeCancelled(address(g));
        vm.prank(address(g));
        g.cancelClassicalChange();
        (, uint40 pr,) = g.pending();
        assertEq(pr, 0);
    }

    /// rules: R-MGT-1, R-KEY-1, R-KEY-2, R-LMS-1; order: addSigner
    function test_order_addSigner() public {
        IPQGate g = _deploy(2, 1, safe, HATCH);
        vm.expectRevert(IPQGate.OnlySelf.selector);
        vm.prank(outsider);
        g.addSigner(16, hex"00", hex"00");
        vm.startPrank(address(g));
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.addSigner(16, hex"00", hex"00");
        vm.expectRevert(_e(IPQGate.SlotInUse.selector, 0));
        g.addSigner(0, hex"00", hex"00");
        vm.expectRevert(IPQGate.BadLmsPublicKey.selector);
        g.addSigner(5, hex"00", hex"00");
        vm.expectRevert(_e(IPQGate.ParamSetNotAllowed.selector, 6, 4));
        g.addSigner(5, _keyWithTypes(1, 6, 4), hex"00");
        vm.expectRevert(abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(1)));
        g.addSigner(5, _key(1), hex"00");
        vm.expectRevert(IPQGate.BadLmsSignature.selector);
        g.addSigner(5, _key(5), hex"00");
        vm.expectRevert(_e(IPQGate.InvalidSignature.selector, 5));
        g.addSigner(5, _key(5), _fakeSig(0));
        vm.stopPrank();
    }

    /// rules: R-MGT-2, R-KEY-1; order: replaceSignerKey
    function test_order_replaceSignerKey() public {
        IPQGate g = _deploy(2, 1, safe, HATCH);
        vm.expectRevert(IPQGate.OnlySelf.selector);
        vm.prank(outsider);
        g.replaceSignerKey(16, hex"00", hex"00");
        vm.startPrank(address(g));
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.replaceSignerKey(16, hex"00", hex"00");
        vm.expectRevert(_e(IPQGate.SlotEmpty.selector, 5));
        g.replaceSignerKey(5, hex"00", hex"00");
        vm.expectRevert(IPQGate.BadLmsPublicKey.selector);
        g.replaceSignerKey(0, hex"00", hex"00");
        vm.expectRevert(_e(IPQGate.ParamSetNotAllowed.selector, 8, 4));
        g.replaceSignerKey(0, _keyWithTypes(5, 8, 4), hex"00");
        vm.expectRevert(abi.encodeWithSelector(IPQGate.LmsKeyAlreadySeen.selector, _id(0)));
        g.replaceSignerKey(0, _key(0), hex"00"); // its own key again
        vm.expectRevert(IPQGate.BadLmsSignature.selector);
        g.replaceSignerKey(0, _key(5), hex"00");
        vm.expectRevert(_e(IPQGate.InvalidSignature.selector, 0));
        g.replaceSignerKey(0, _key(5), _fakeSig(0));
        vm.stopPrank();
    }

    /// rules: R-MGT-3; order: removeSigner
    function test_order_removeSigner() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        vm.expectRevert(IPQGate.OnlySelf.selector);
        vm.prank(outsider);
        g.removeSigner(16);
        vm.startPrank(address(g));
        vm.expectRevert(_e(IPQGate.BadSlot.selector, 16));
        g.removeSigner(16);
        vm.expectRevert(_e(IPQGate.SlotEmpty.selector, 5));
        g.removeSigner(5);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        g.removeSigner(1);
        vm.stopPrank();
    }

    /// rules: R-MGT-4; order: setThreshold
    function test_order_setThreshold() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.OnlySelf.selector);
        vm.prank(outsider);
        g.setThreshold(0);
        vm.expectRevert(IPQGate.BadThreshold.selector);
        vm.prank(address(g));
        g.setThreshold(0);
    }

    /// rules: R-CLS-1; order: scheduleClassicalChange
    function test_order_scheduleClassicalChange() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.OnlySelf.selector);
        vm.prank(outsider);
        g.scheduleClassicalChange(address(g));
        vm.expectRevert(IPQGate.BadClassical.selector);
        vm.prank(address(g));
        g.scheduleClassicalChange(address(g));
        vm.prank(address(g));
        g.scheduleClassicalChange(outsider);
        (address pc, uint40 pr, bool pp) = g.pending();
        assertEq(pc, outsider);
        assertEq(pr, uint40(block.timestamp + DROP));
        assertFalse(pp);
    }

    /// rules: R-HAT-4; order: cancelHatch
    function test_order_cancelHatch() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        vm.expectRevert(IPQGate.OnlySelf.selector);
        vm.prank(outsider);
        g.cancelHatch();
        vm.expectRevert(IPQGate.NothingPending.selector);
        vm.prank(address(g));
        g.cancelHatch();
    }

    /// rules: R-MGT-7; order: signer, leavesLeft
    function test_order_signerLeavesLeft() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        for (uint256 s = 16; s < 256; s += 239) {
            vm.expectRevert(_e(IPQGate.BadSlot.selector, s));
            g.signer(uint8(s));
            vm.expectRevert(_e(IPQGate.BadSlot.selector, s));
            g.leavesLeft(uint8(s));
        }
    }

    // =================================================================== messages, RF4

    /// rules: R-EXE-7, R-PQO-2, R-KEY-1; order: execute
    function test_messagesAgreeWithViews() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Action memory a = _act(3, _calls(_poke(1), _callG(address(reverter), hex"01020304050607", 9_999)));
        a.calls[1].value = 5;
        for (uint256 r; r < 2; ++r) {
            assertEq(g.actionMessage(a), _actionMessage(address(g), safe, a), "actionMessage");
            assertEq(g.actionMessage(_empty(0)), _actionMessage(address(g), safe, _empty(0)));
            assertEq(g.pqOnlyMessage(1, 7, 123), _pqOnlyMessage(address(g), 1, 7, 123), "pqOnlyMessage");
            assertEq(g.pqOnlyMessage(2, 0, type(uint64).max), _pqOnlyMessage(address(g), 2, 0, type(uint64).max));
            assertEq(g.popMessage(3, _key(4)), _popMessage(address(g), 3, _key(4)), "popMessage");
            vm.chainId(block.chainid + 7);
        }
    }

    /// @notice Review Focus 4: the reserved range follows each slot's own height, not 992 hard-coded.
    ///         `ReservedLeaf` is checked before the LMS check, so `lmsType` is written with `vm.store`.
    /// rules: R-EXE-8, R-LMS-1, R-MGT-7; order: execute
    function test_RF4_reservedRangeFollowsSlotHeight() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Action memory a = _act(0, _calls(_poke(1)));
        _expectReservedBoundary(g, a, RESERVED_H10);
        _setLmsType(g, 0, 7);
        assertEq(g.leavesLeft(0), (1 << 15) - 1, "2^15 - next");
        _expectReservedBoundary(g, a, 32_736);
        _setLmsType(g, 0, 8);
        assertEq(g.leavesLeft(0), (1 << 20) - 1, "2^20 - next");
        _expectReservedBoundary(g, a, 1_048_544);
    }

    function _setLmsType(IPQGate g, uint8 slot, uint8 lmsType) internal {
        bytes32 k = bytes32(SIGNERS_SLOT + 2 * uint256(slot));
        uint256 w = uint256(vm.load(address(g), k));
        assertEq(bytes16(uint128(w)), _lmsId(g, slot), "layout: lmsId");
        assertEq(uint32(w >> 128), _next(g, slot), "layout: next");
        w = (w & ~(uint256(0xff) << 160)) | (uint256(lmsType) << 160);
        vm.store(address(g), k, bytes32(w));
        (,,, uint8 lt,,) = g.signer(slot);
        assertEq(lt, lmsType);
    }

    /// @dev q = first reserved leaf gives ReservedLeaf(0); q - 1, and 992 for a taller key, pass the
    ///      reserved check and fail in LMS: InvalidSignature(0) for H10 (the junk body), and
    ///      BadLmsSignature for a taller key (an H10-length signature has the wrong length for it).
    function _expectReservedBoundary(IPQGate g, IPQGate.Action memory a, uint32 first) internal {
        _execRevert(g, safe, a, _fakeSigs(_u8(0), first), _e(IPQGate.ReservedLeaf.selector, 0));
        bytes memory lmsErr =
            first == RESERVED_H10 ? _e(IPQGate.InvalidSignature.selector, 0) : _e(IPQGate.BadLmsSignature.selector);
        _execRevert(g, safe, a, _fakeSigs(_u8(0), first - 1), lmsErr);
        if (first != RESERVED_H10) _execRevert(g, safe, a, _fakeSigs(_u8(0), RESERVED_H10), lmsErr);
    }

    // =================================================================== round 2 (two reviews' gaps)

    /// @notice §5.1.7: the gate address commits to the salt and to every init field.
    /// rules: R-INI-1, R-INI-4; order: initialize
    function test_r2_predictCommitsToSaltAndEveryInitField() public {
        IPQGate.GateInit memory init = _init(_ids(2), 1, safe, HATCH);
        bytes32 salt = bytes32(uint256(77));
        address base = factory.predict(init, salt);
        assertTrue(factory.predict(init, bytes32(uint256(78))) != base, "salt");
        init.classical = outsider;
        assertTrue(factory.predict(init, salt) != base, "classical");
        init.classical = safe;
        init.threshold = 2;
        assertTrue(factory.predict(init, salt) != base, "threshold");
        init.threshold = 1;
        init.dropDelay = DROP + 1;
        assertTrue(factory.predict(init, salt) != base, "dropDelay");
        init.dropDelay = DROP;
        init.hatchDelay = HATCH + 1;
        assertTrue(factory.predict(init, salt) != base, "hatchDelay");
        init.hatchDelay = HATCH;
        init.lmsKeys[1] = _key(2);
        assertTrue(factory.predict(init, salt) != base, "lmsKeys");
        init.lmsKeys[1] = _key(1);
        assertEq(factory.predict(init, salt), base, "restored");
    }

    /// @notice OP 1 replaces a pending cooperative change: pending = (0, now + drop, true).
    /// rules: R-PQO-3, R-CLS-2; order: executePqOnly
    function test_r2_op1ReplacesPendingCooperativeChange() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        vm.prank(address(g));
        g.scheduleClassicalChange(makeAddr("newSafe"));
        vm.warp(block.timestamp + 3 days);
        uint40 readyAt = uint40(block.timestamp + DROP);
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.SignerSig[] memory s = _sigs(g, _pqOnlyMessage(address(g), 1, 0, dl), _u8(0, 1), _u32(1, 1));
        vm.expectEmit(address(g));
        emit IPQGate.ClassicalChangeScheduled(address(0), readyAt, true);
        vm.prank(outsider);
        g.executePqOnly(1, 0, dl, s);
        (address pc, uint40 pr, bool pp) = g.pending();
        assertEq(pc, address(0));
        assertEq(pr, readyAt);
        assertTrue(pp);
    }

    /// @notice With minGas = 3M, minGas / 63 (47,619) exceeds what CALL_RESERVE leaves after the
    ///         63/64 rule, so at the lowest gas limit that passes the callee still gets minGas only
    ///         if the check keeps the minGas / 63 term.
    /// rules: R-EXE-10, R-EXE-11; order: execute
    function test_r2_minGasOver63TermKept() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        GasProbe probe = new GasProbe();
        uint256 minGas = 3_000_000;
        IPQGate.Action memory a = _act(0, _calls(_callG(address(probe), hex"deadbeef", minGas)));
        IPQGate.SignerSig[] memory s = _sigsNext(g, _actionMessage(g, a), _u8(0, 1));
        bytes memory payload = abi.encodeCall(IPQGate.execute, (a, s));
        uint256 lo = 100_000;
        uint256 hi = 60_000_000;
        require(_tryProbe(g, payload, hi), "ample gas");
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_tryProbe(g, payload, mid)) hi = mid;
            else lo = mid;
        }
        vm.prank(safe);
        (bool ok,) = address(g).call{gas: hi}(payload);
        assertTrue(ok);
        emit log_named_uint("gas the callee saw on entry", probe.seen());
        assertGe(probe.seen(), minGas, "callee got minGas");
    }

    /// rules: R-MGT-3; order: removeSigner
    function test_r2_removeSignerClearsKeyFields() public {
        IPQGate g = _deploy(3, 2, safe, HATCH);
        bytes16 id1 = _id(1);
        vm.expectEmit(address(g));
        emit IPQGate.SignerRemoved(1, id1);
        vm.prank(address(g));
        g.removeSigner(1);
        (bool act, bytes16 id, uint32 nx, uint8 lt, uint8 ot, bytes32 root) = g.signer(1);
        assertFalse(act);
        assertEq(id, bytes16(0), "lmsId");
        assertEq(nx, 0, "next");
        assertEq(lt, 0, "lmsType");
        assertEq(ot, 0, "otsType");
        assertEq(root, bytes32(0), "root");
        assertEq(vm.load(address(g), bytes32(SIGNERS_SLOT + 2)), bytes32(0));
        assertEq(vm.load(address(g), bytes32(SIGNERS_SLOT + 3)), bytes32(0));
        assertEq(g.leavesLeft(1), 0);
        assertTrue(g.seenLmsId(id1), "id stays seen");
    }

    /// @notice The hatch is cleared before its calls: a hatch call reading `hatch()` sees it cleared,
    ///         and one re-entering `hatchExecute` as the classical approver gets `NothingPending`.
    /// rules: R-HAT-2, R-EXE-12; order: hatchExecute
    function test_r2_hatchClearedBeforeCalls() public {
        Reenter r = new Reenter();
        IPQGate g = _deploy(1, 1, address(r), HATCH);
        IPQGate.Call[] memory c = _calls(_call(address(r), abi.encodeCall(Reenter.go, ())));
        r.set(address(g), abi.encodeCall(IPQGate.hatch, ()), abi.encodeCall(IPQGate.hatchExecute, (c)));
        vm.prank(address(r));
        g.hatchPropose(c);
        vm.warp(block.timestamp + HATCH);
        vm.expectEmit(address(g));
        emit IPQGate.HatchExecuted(keccak256(abi.encode(c)));
        vm.prank(address(r));
        g.hatchExecute(c);
        assertEq(r.count(), 1, "called once");
        assertTrue(r.ok1());
        assertEq(r.r1(), abi.encode(bytes32(0), uint40(0), uint40(0)), "hatch cleared before the call");
        assertFalse(r.ok2());
        assertEq(r.r2(), _e(IPQGate.NothingPending.selector));
    }

    /// @notice A new proposal replaces a pending hatch and restarts the clock: the old time is
    ///         refused, the new time executes.
    /// rules: R-HAT-1, R-HAT-2; order: hatchPropose
    function test_r2_reproposedHatchRestartsClock() public {
        IPQGate g = _deploy(1, 1, safe, HATCH);
        IPQGate.Call[] memory c1 = _calls(_poke(1));
        IPQGate.Call[] memory c2 = _calls(_poke(2));
        uint40 oldReady = uint40(block.timestamp + HATCH);
        vm.prank(safe);
        g.hatchPropose(c1);
        vm.warp(block.timestamp + 10 days);
        uint40 newReady = uint40(block.timestamp + HATCH);
        vm.expectEmit(address(g));
        emit IPQGate.HatchProposed(keccak256(abi.encode(c2)), newReady);
        vm.prank(safe);
        g.hatchPropose(c2);
        (bytes32 hh, uint40 hr, uint40 hb) = g.hatch();
        assertEq(hh, keccak256(abi.encode(c2)));
        assertEq(hr, newReady, "new readyAt");
        assertEq(hb, 0);
        vm.warp(oldReady);
        vm.expectRevert(IPQGate.HatchMismatch.selector);
        vm.prank(safe);
        g.hatchExecute(c1);
        vm.expectRevert(_e(IPQGate.NotReady.selector, newReady));
        vm.prank(safe);
        g.hatchExecute(c2);
        vm.warp(newReady);
        vm.prank(safe);
        g.hatchExecute(c2);
        assertEq(target.count(), 1);
        assertEq(target.last(), 2);
    }

    /// rules: R-EXE-5, R-EXE-10; order: execute
    function test_r2_sixteenCallsExecute() public {
        IPQGate g = _deploy(2, 2, safe, HATCH);
        IPQGate.Action memory a = _act(0, _manyCalls(16));
        _exec(g, safe, a, _sigsNext(g, _actionMessage(g, a), _u8(0, 1)));
        assertEq(target.count(), 16);
        assertEq(target.last(), 15);
        assertEq(g.nonce(), 1);
    }

    /// rules: R-INI-2, R-INI-4, R-KEY-1; order: initialize
    function test_r2_sixteenKeyInitialize() public {
        IPQGate g = _deploy(16, 16, safe, HATCH);
        assertEq(g.activeSlots(), 0xffff);
        assertEq(g.threshold(), 16);
        for (uint8 i; i < 16; ++i) {
            _checkFreshSigner(g, i);
        }
        _assertP5(g);
        uint8[] memory slots = new uint8[](16);
        for (uint8 i; i < 16; ++i) {
            slots[i] = i;
        }
        IPQGate.Action memory a = _act(0, _calls(_poke(9)));
        _exec(g, safe, a, _sigsNext(g, _actionMessage(g, a), slots));
        assertEq(target.count(), 1);
        assertEq(g.nonce(), 1);
    }
}
