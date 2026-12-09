// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {GateKeys} from "./GateKeys.sol";
import {LmsSigner} from "./LmsSigner.sol";
import {IPQGate} from "../../src/IPQGate.sol";
import {PQGateFactory} from "../../src/PQGate.sol";
import {IPQNonce} from "./PQGateBase.sol";

/// @notice Call target of the invariant tests: records every call it receives with its sender.
contract CallSink {
    address[] public senders;

    function record() external {
        senders.push(msg.sender);
    }

    function fail() external pure {
        revert("CallSink: fail");
    }

    function count() external view returns (uint256) {
        return senders.length;
    }
}

/// @notice GV-04 handler: drives one 2-of-4 gate (phase 1, classical approver A, dropDelay and
///         hatchDelay on their floors MIN_DROP_DELAY = 3 days and MIN_HATCH_DELAY = 7 days) through
///         every entry point with valid and invalid signatures, plus an uninitialised clone, the logic
///         itself and further gates of other shapes from the same factory. It keeps its own model of
///         the gate, written from the design (§5.1.2 constants, §5.1.4 messages, §6 rules), not read
///         from the gate: each "must this work" below cites the rule it comes from. A gate call the
///         model says must fail makes the fuzzed entry points revert (`Rejected`), so the campaign's
///         revert count is the count of refusals; the directed probes (`edge`, `removeAtThreshold`,
///         `lastLeaf`, `deployShape`) check both outcomes in one call and return normally. A call the
///         model expects to work that the gate refuses is counted in `unexpectedRevert`; a call it
///         says must fail that the gate accepts in `wronglyAccepted`. Keys: GV-26's test keys only.
contract PQGateHandler is GateKeys {
    bytes32 private constant ACTION_TAG = "pq-gate/action/v1";
    bytes32 private constant PQONLY_TAG = "pq-gate/pq-only/v1";
    bytes32 private constant POP_TAG = "pq-gate/signer-key/v1";
    uint32 private constant LEAVES = 1024; // H10: leaves 0..1023
    uint32 private constant RESERVED_FROM = LEAVES - 32; // RESERVED_LEAVES = 32 (§5.1.2)
    uint32 private constant PQ_LIMIT = LEAVES - 16; // EVICTION_LEAVES = 16: PQ-only below it (GV-30, R-PQO-2)
    uint32 private constant MIN_DROP = 3 days; // MIN_DROP_DELAY (§5.1.2)
    uint32 private constant MIN_HATCH = 7 days; // MIN_HATCH_DELAY (§5.1.2)
    uint256 private constant WINDOW = 30 days; // FINALIZE_WINDOW (§5.1.2)
    uint8 private constant NORMAL = 0; // leaves below the reserved range only
    uint8 private constant ALLOW_RESERVED = 1; // key-only: any leaf (R-EXE-8.3)
    uint8 private constant FORCE_RESERVED = 2; // key-only, every signature at a reserved leaf
    uint8 private constant PQ_ALLOW = 3; // PQ-only: any leaf below 2^h - 16 (GV-30, R-PQO-2)
    uint8 private constant PQ_FORCE_RESERVED = 4; // PQ-only, every signature in [2^h - 32, 2^h - 16)
    uint8 private constant PQ_EVICT = 5; // PQ-only, every signature in the last 16 leaves: must fail
    uint256 private constant P15_KEY = GATE_KEY_COUNT - 1; // kept fresh for the P15 probe, never installed
    uint64 private constant DEFAULT_DL = type(uint64).max;
    address public constant CLASSICAL_A = address(0xA11CE);
    address public constant CLASSICAL_B = address(0xB0B);
    address public constant STRANGER = address(0x5757);

    error Rejected();
    error CannotSign();

    PQGateFactory public factory;
    IPQGate public gate;
    CallSink public sink;
    address public logic;
    address public outside; // EIP-1167 clone of the logic made without the factory (P12)

    // ghosts named in the plan
    uint64 public ghostNonce; // nonce of execute only (GV-30, R-PQO-6)
    uint64 public ghostPqNonce; // pqNonce of executePqOnly only (GV-30, R-PQO-6)
    uint32[16] public ghostNext; // next leaf of each slot by the model: past every leaf the gate accepted
    bytes16[] public ghostSeen; // every identifier the gate accepted for installation, in order
    uint256 public authorizedCalls; // sink calls made by an authorised execute or hatchExecute
    bytes16[] public ghostUsedIds; // every identifier the handler ever sent to the gate (finding 6)
    mapping(bytes16 => bool) private used;
    mapping(bytes16 => bool) public mSeen; // model of seenLmsId (R-KEY-1.4, R-KEY-2)

    // model of the gate (§5.1.3 fields, kept by the handler)
    bool[16] private mActive;
    uint8[16] private mKey; // test key index in each slot
    uint8 public mThreshold;
    address public mClassical;
    uint32 public mHatchDelay;
    bool private mPending;
    address private mPendingNew;
    uint256 private mPendingReady;
    bool private mHatch;
    bool private mHatchFails;
    uint256 private mHatchReady;
    uint256 public mBlockedUntil;
    uint256 private keyCursor = 4; // next test key never installed
    uint256 private rng;
    uint256 private shapeCount;

    // violations, each read by one invariant
    uint256 public p7Misuse; // an accepted ordinary action at q >= 2^h - 32, or PQ-only operation at q >= 2^h - 16
    uint256 public p9Changed; // an action or hatch with a failing or starved call changed the gate
    uint256 public rejectedChanged; // any other call the model says must fail changed the gate
    uint256 public p13Early; // hatchPropose succeeded before the model's hatchBlockedUntil
    uint256 public outsideAccepted; // the outside clone or the logic accepted a call
    uint256 public wronglyAccepted; // the gate or factory accepted a call the model says must fail
    uint256 public shapeWrong; // a deployed gate's settings differ from its GateInit
    bool public everPhase2;

    // model fidelity and reach
    uint256 public unexpectedRevert;
    mapping(bytes32 => uint256) public reached;

    // test-key cache: GateKeys re-reads the 2.8 MB fixture for every path node, too slow for
    // 256 x 64 calls per invariant, so the handler reads each key's tree once.
    bytes32[GATE_KEY_COUNT] private seeds;
    bytes16[GATE_KEY_COUNT] private ids;
    mapping(uint256 => bytes32[]) private trees;

    struct Eff {
        uint8 kind; // 0 no-op, 1 sink, 2 sink + failing call, 3 sink + starved call, 4 add, 5 replace,
            // 7 remove, 8 setThreshold, 9 schedule, 10 cancel classical change, 11 cancel hatch
        uint8 slot;
        uint8 key;
        uint8 k;
        address addr;
        uint32 popLeaf;
        bool mustFail;
        bool failingCall;
        bool reserved;
        bool authorised; // signatures, sender, nonce and deadline are all right (P1)
    }

    constructor() {
        string memory json = vm.readFile("test/fixtures/gate-keys.json");
        for (uint256 i; i < GATE_KEY_COUNT; ++i) {
            string memory k = string.concat(".keys[", vm.toString(i), "]");
            seeds[i] = vm.parseJsonBytes32(json, string.concat(k, ".seed"));
            ids[i] = bytes16(vm.parseJsonBytes(json, string.concat(k, ".I")));
            trees[i] = vm.parseJsonBytes32Array(json, string.concat(k, ".tree"));
        }

        sink = new CallSink();
        factory = new PQGateFactory();
        logic = address(factory.LOGIC());
        bytes[] memory keys = new bytes[](4);
        for (uint256 i; i < 4; ++i) {
            keys[i] = _pub(i);
        }
        IPQGate.GateInit memory init = IPQGate.GateInit({
            classical: CLASSICAL_A, threshold: 2, dropDelay: MIN_DROP, hatchDelay: MIN_HATCH, lmsKeys: keys
        });
        address predicted = factory.predict(init, "GV-04");
        bytes[] memory pops = new bytes[](4);
        for (uint256 i; i < 4; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            pops[i] = _sign(i, 0, abi.encode(POP_TAG, block.chainid, predicted, uint8(i), keys[i]));
        }
        gate = IPQGate(factory.deploy(init, "GV-04", pops));
        for (uint256 i; i < 4; ++i) {
            mActive[i] = true;
            // forge-lint: disable-next-line(unsafe-typecast)
            mKey[i] = uint8(i);
            ghostNext[i] = 1;
            ghostSeen.push(ids[i]);
            mSeen[ids[i]] = true;
            _use(i);
        }
        mThreshold = 2;
        mClassical = CLASSICAL_A;
        mHatchDelay = MIN_HATCH;

        bytes memory code = abi.encodePacked(
            hex"3d602d80600a3d3981f3363d3d373d3d3d363d73", logic, hex"5af43d82803e903d91602b57fd5bf3"
        );
        address o;
        assembly {
            o := create(0, add(code, 0x20), mload(code))
        }
        require(o != address(0), "clone");
        outside = o;
    }

    // ------------------------------------------------------------------ fuzzed entry points

    /// @notice True for a deliberately invalid execute or executePqOnly (a quarter of the calls).
    function isInvalid(uint256 seed, bool valid) public pure returns (bool) {
        return !valid && (seed >> 252) % 2 == 0;
    }

    /// @notice Valid: an action the model says is authorised (one of 13 kinds, weighted toward kinds
    ///         that work; some must still fail: failing or starved call, seen key, bad slot or
    ///         threshold). Invalid: a sink call and one flaw: wrong sender, flipped byte, reused leaf,
    ///         reserved leaf, one signature short, signed under another approver, expired, wrong nonce,
    ///         inactive slot, a repeated slot, slots in descending order.
    function execute(uint256 seed, bool valid) external {
        IPQGate.Call[] memory calls;
        Eff memory e;
        uint8 mode;
        bool invalid = isInvalid(seed, valid);
        uint256 bad = (seed >> 200) % 11;
        if (!invalid) {
            (calls, e, mode) = _plan(seed);
            e.authorised = true;
            if (e.kind == 4 || e.kind == 5) _use(e.key);
        } else {
            calls = _one(_record(0));
            e.kind = 1;
            e.mustFail = true;
            if (bad == 0 && mClassical == address(0)) bad = 1; // R-EXE-2: any sender in phase 2
            if (bad == 3) (e.reserved, mode) = (true, FORCE_RESERVED); // R-EXE-8.3
        }
        if (!_canSign(mode)) {
            if (mode == NORMAL && _revive(seed)) return;
            revert CannotSign();
        }
        IPQGate.Action memory a = IPQGate.Action(
            ghostNonce + (invalid && bad == 7 ? uint64(1) : 0), // R-EXE-4
            uint64(invalid && bad == 6 ? block.timestamp - 1 : block.timestamp + 1 days), // R-EXE-3
            calls
        );
        address cls = mClassical;
        if (invalid && bad == 5) cls = cls == CLASSICAL_B ? CLASSICAL_A : CLASSICAL_B; // §5.1.4
        bytes memory m = abi.encode(ACTION_TAG, block.chainid, address(gate), cls, a.nonce, a.deadline, calls);
        (IPQGate.SignerSig[] memory sigs, uint32[] memory leaves) = _sigs(m, seed, mode);
        if (invalid) sigs = _spoil(sigs, leaves, m, seed, bad);

        bool ok = _runExecute(invalid && bad == 0 ? STRANGER : _sender(), a, sigs, leaves, e);
        if (!ok && e.mustFail) revert Rejected();
        if (ok && !e.mustFail && e.reserved) reached["reservedLeafKeyOnly"]++;
        if (ok && !e.mustFail && e.reserved && e.kind == 10) reached["cancelClsAtReservedLeaf"]++;
    }

    /// @notice OP 1 or OP 2 (op % 8: 1-3 -> OP 1, 4-6 -> OP 2, 0 and 7 -> unknown ops 0 and 3), any
    ///         sender, a quarter of them at reserved leaves below 2^h - 16. Invalid: flipped byte,
    ///         reused leaf, wrong pqNonce, expired, a repeated slot, descending slots, every leaf in the
    ///         last 16 (GV-30, R-PQO-2), signed for the value of `nonce` (GV-30, R-PQO-6).
    function executePqOnly(uint8 op, uint256 seed, bool valid) external {
        uint8 o = [0, 1, 1, 1, 2, 2, 2, 3][op % 8];
        bool invalid = isInvalid(seed, valid);
        if (!_canSign(PQ_ALLOW)) _revive(seed);
        (uint64 n, uint64 dl, IPQGate.SignerSig[] memory sigs, uint32[] memory leaves) = _pqSigned(o, seed, invalid);
        // R-PQO-1 (NoClassical in phase 2), R-PQO-5 (UnknownOp)
        bool mustFail = invalid || mClassical == address(0) || o == 0 || o == 3;
        address sender = (seed & 1 == 0 || mClassical == address(0)) ? STRANGER : mClassical; // any sender
        bool ok = _runPqOnly(sender, o, n, dl, sigs, leaves, mustFail);
        if (!ok && mustFail) revert Rejected();
    }

    /// @dev Nonce, deadline and k signatures for `executePqOnly(o, ...)`; if `invalid`, one flaw.
    function _pqSigned(uint8 o, uint256 seed, bool invalid)
        internal
        view
        returns (uint64 n, uint64 dl, IPQGate.SignerSig[] memory sigs, uint32[] memory leaves)
    {
        uint256 bad = (seed >> 200) % 8;
        uint8 mode = (seed >> 1) % 4 == 0 ? PQ_FORCE_RESERVED : PQ_ALLOW; // R-PQO-2
        if (invalid && bad == 6) mode = PQ_EVICT; // GV-30, R-PQO-2: last 16 leaves refused
        if (!_canSign(mode)) revert CannotSign();
        n = ghostPqNonce + (invalid && bad == 2 ? uint64(1) : 0); // R-EXE-4 via R-PQO-2, against pqNonce
        uint64 mn = n; // the nonce inside the signed message
        if (invalid && bad == 7) mn = ghostNonce != ghostPqNonce ? ghostNonce : n + 1; // GV-30, R-PQO-6
        dl = uint64(invalid && bad == 3 ? block.timestamp - 1 : block.timestamp + 1 days); // R-EXE-3
        bytes memory m = abi.encode(PQONLY_TAG, block.chainid, address(gate), o, mn, dl);
        (sigs, leaves) = _sigs(m, seed, mode);
        if (invalid && (bad < 2 || bad == 4 || bad == 5)) {
            sigs = _spoil(sigs, leaves, m, seed, [uint256(1), 2, 0, 0, 9, 10][bad]);
        }
    }

    /// @notice By the classical approver (7 in 8) or a stranger; one hatch in eight holds a failing
    ///         call. Half of the proposals inside a cooldown first move time to its end.
    function hatchPropose(uint256 seed) external {
        address sender = (seed % 8 == 0 || mClassical == address(0)) ? STRANGER : mClassical;
        if (sender == mClassical && block.timestamp < mBlockedUntil && (seed >> 6) % 2 == 0) {
            vm.warp(mBlockedUntil + (seed >> 8) % 1 hours);
        }
        (bool ok, bool expectOk) = _proposeHatch(sender, (seed >> 3) % 8 == 0);
        if (!ok && !expectOk) revert Rejected();
    }

    /// @notice By the classical approver (7 in 8) or a stranger; one in ten with calls that do not
    ///         match the pending hatch. Drives toward a ready hatch: with nothing pending, half the
    ///         time it proposes one first; with one pending but not ready, three times in four it moves
    ///         time to its ready time (plus up to 2 days).
    function hatchExecute(uint256 seed) external {
        address sender = (seed % 8 == 0 || mClassical == address(0)) ? STRANGER : mClassical;
        if (sender == mClassical && !mHatch && mHatchDelay > 0 && (seed >> 3) % 2 == 0) {
            if (block.timestamp < mBlockedUntil) vm.warp(mBlockedUntil);
            _proposeHatch(sender, (seed >> 4) % 8 == 0);
        }
        if (mHatch && block.timestamp < mHatchReady && (seed >> 5) % 4 != 0) {
            vm.warp(mHatchReady + (seed >> 16) % 2 days);
        }
        (bool ok, bool mustFail) = _hatchExecute(sender, mHatchFails != ((seed >> 2) % 10 == 0));
        if (!ok && mustFail) revert Rejected();
    }

    /// @notice By a stranger (R-CLS-3: anyone). Drives: with nothing pending, half the time it
    ///         schedules a change to a classical approver first; with one pending but not ready, three
    ///         times in four it moves time to its ready time (plus up to a day).
    function applyClassicalChange() external {
        uint256 r = _rand();
        if (!mPending && r % 2 == 0 && _canSign(ALLOW_RESERVED)) _scheduleTo(_otherClassical(), r);
        if (mPending && block.timestamp < mPendingReady && (r >> 1) % 4 != 0) {
            vm.warp(mPendingReady + (r >> 8) % 1 days);
        }
        (bool ok, bool expectOk) = _applyCls();
        if (!ok && !expectOk) revert Rejected();
    }

    /// @notice By the classical approver (`asClassical`, or 3 in 4 otherwise) or a stranger. With
    ///         nothing pending, half the time it schedules a change first. With a change pending, half
    ///         the time the cancel goes as a signed key-only action at reserved leaves instead (GV-30:
    ///         `cancelClassicalChange` is a key-only selector, R-EXE-7, R-EXE-8.3); it must work.
    function cancelClassicalChange(bool asClassical) external {
        uint256 r = _rand();
        if (!mPending && r % 2 == 0 && _canSign(ALLOW_RESERVED)) _scheduleTo(_otherClassical(), r);
        if (mPending && (r >> 3) % 2 == 0 && _canSign(FORCE_RESERVED)) {
            Eff memory e;
            e.kind = 10;
            e.authorised = true;
            e.reserved = true;
            IPQGate.Call[] memory c = _one(_self(abi.encodeCall(IPQGate.cancelClassicalChange, ())));
            if (_doExec(e, c, FORCE_RESERVED, r, DEFAULT_DL)) reached["cancelClsAtReservedLeaf"]++;
            return;
        }
        address sender = (asClassical || (r >> 1) % 4 != 0) && mClassical != address(0) ? mClassical : STRANGER;
        bool expectOk = sender == mClassical && mPending; // R-CLS-4

        bytes32 before = _stateHash();
        vm.prank(sender);
        (bool ok,) = address(gate).call(abi.encodeCall(IPQGate.cancelClassicalChange, ()));
        if (!ok) {
            if (!expectOk) revert Rejected();
            unexpectedRevert++;
            return;
        }
        if (!expectOk) {
            _rejected(before, false);
            return;
        }
        mPending = false;
        reached["clsCancelledByClassical"]++;
        _observe();
    }

    /// @notice An onlySelf function called from outside (a stranger or the classical approver), with
    ///         arguments that would pass every later check (an unseen key with a valid proof of
    ///         possession for that slot, an inactive slot for add, an active one for replace), so only
    ///         the access check (OnlySelf, §6.0) can refuse it: must always fail.
    function selfCallDirect(uint8 which) external {
        uint8 w = which % 7;
        address sender = (which & 0x80 != 0 && mClassical != address(0) && w != 6) ? mClassical : STRANGER;
        // ponytail: once all 16 spare keys are installed the key is a seen one; access still comes first.
        uint256 key = keyCursor < P15_KEY ? keyCursor : P15_KEY - 1;
        _use(key);
        bytes memory data;
        if (w <= 1) {
            uint8 slot = _slotWhere(w == 1, which >> 3);
            if (slot == 16) slot = w == 0 ? 15 : 0;
            bytes memory pk = _pub(key);
            bytes memory pop = _sign(key, 0, abi.encode(POP_TAG, block.chainid, address(gate), slot, pk));
            data = w == 0
                ? abi.encodeCall(IPQGate.addSigner, (slot, pk, pop))
                : abi.encodeCall(IPQGate.replaceSignerKey, (slot, pk, pop));
        } else if (w == 2) {
            data = abi.encodeCall(IPQGate.removeSigner, (_slotWhere(true, which >> 3)));
        } else if (w == 3) {
            data = abi.encodeCall(IPQGate.setThreshold, (1));
        } else if (w == 4) {
            data = abi.encodeCall(IPQGate.scheduleClassicalChange, (CLASSICAL_B));
        } else if (w == 5) {
            data = abi.encodeCall(IPQGate.cancelHatch, ());
        } else {
            data = abi.encodeCall(IPQGate.cancelClassicalChange, ());
        }

        bytes32 before = _stateHash();
        vm.prank(sender);
        (bool ok,) = address(gate).call(data);
        if (!ok) revert Rejected();
        _rejected(before, false);
    }

    /// @notice Up to 8 days forward (past one hatch delay, so ready hatches are reached).
    function warp(uint32 secs) external {
        vm.warp(block.timestamp + 1 + uint256(secs) % 8 days);
        _observe();
    }

    /// @notice An entry point of the uninitialised clone (or, with the top bit, of the logic) with no
    ///         signatures and a sink call; `initialize` with a key and its valid proof of possession for
    ///         that address, so only NotAClone / OnlyFactory (R-INI-1) can refuse it. Must always fail.
    function outsideClone(uint8 which) external {
        address target = which & 0x80 != 0 ? logic : outside;
        uint8 w = which % 7;
        IPQGate.Call[] memory calls = _one(_record(0));
        IPQGate.SignerSig[] memory none = new IPQGate.SignerSig[](0);
        bytes memory data;
        if (w == 0) data = abi.encodeCall(IPQGate.execute, (IPQGate.Action(0, type(uint64).max, calls), none));
        else if (w == 1) data = abi.encodeCall(IPQGate.executePqOnly, (1, 0, type(uint64).max, none));
        else if (w == 2) data = abi.encodeCall(IPQGate.hatchPropose, (calls));
        else if (w == 3) data = abi.encodeCall(IPQGate.hatchExecute, (calls));
        else if (w == 4) data = abi.encodeCall(IPQGate.applyClassicalChange, ());
        else if (w == 5) data = abi.encodeCall(IPQGate.cancelClassicalChange, ());
        else data = _outsideInit(target, (which >> 3) % GATE_KEY_COUNT);
        vm.prank(STRANGER);
        (bool ok,) = target.call(data);
        if (!ok) revert Rejected();
        outsideAccepted++;
    }

    /// @notice Finding 3: a time limit at its edge, one second before (side 0), at (1) and one second
    ///         after (2). which % 7: 0 execute deadline (R-EXE-3), 1 executePqOnly deadline (R-PQO-2),
    ///         2 hatch ready time (R-HAT-2), 3 hatch expiry readyAt + FINALIZE_WINDOW (R-HAT-2),
    ///         4 classical change ready time (R-CLS-3), 5 its finalize window (R-CLS-3), 6 end of the
    ///         veto cooldown (R-HAT-1, R-HAT-4). Hatch cases fall back to 0 when there is no hatch.
    function edge(uint8 which, uint8 side, uint256 seed) external {
        uint8 w = which % 7;
        int256 o = int256(uint256(side % 3)) - 1; // now - limit
        bool hatchOn = mClassical != address(0) && mHatchDelay > 0;
        if ((w == 1 && mClassical == address(0)) || (!hatchOn && (w == 2 || w == 3 || w == 6))) w = 0;
        bool asExpected;
        if (w == 0) asExpected = _edgeDeadline(o, seed);
        else if (w == 1) asExpected = _edgePqDeadline(o, seed);
        else if (w <= 3) asExpected = _edgeHatch(w == 3, o);
        else if (w <= 5) asExpected = _edgeCls(w == 5, o, seed);
        else asExpected = _edgeCooldown(o, seed);
        if (asExpected) {
            reached[bytes32(bytes(string.concat("edge", vm.toString(w), "/", vm.toString(side % 3))))]++;
        }
    }

    /// @notice Finding 2 (P5, R-MGT-3). Without `lowerFirst`: raise k to the number of active slots,
    ///         then remove a slot, which must be refused (activeCount - 1 < threshold). With it: lower
    ///         k to activeCount - 1 first, then the removal must work.
    function removeAtThreshold(uint256 seed, bool lowerFirst) external {
        uint256 ac = _activeCount();
        if (lowerFirst && ac < 2) revert CannotSign();
        uint8 k = uint8(lowerFirst ? ac - 1 : ac);
        if (mThreshold != k && !_setK(k, seed)) return;
        if (mThreshold != k || !_canSign(ALLOW_RESERVED)) revert CannotSign();

        Eff memory e;
        e.kind = 7;
        e.authorised = true;
        e.slot = _slotWhere(true, seed >> 8);
        e.mustFail = _activeCount() - 1 < mThreshold; // R-MGT-3
        bool ok = _doExec(e, _one(_self(abi.encodeCall(IPQGate.removeSigner, (e.slot)))), ALLOW_RESERVED, seed, DEFAULT_DL);
        if (ok == !e.mustFail) reached[lowerFirst ? bytes32("removeAfterLower") : bytes32("removeAtKRefused")]++;
        // k = all active slots leaves no spare signer: bring k back down so the campaign goes on
        if (!lowerFirst && mThreshold > 1 && _canSign(ALLOW_RESERVED)) _setK(uint8(1 + seed % (mThreshold - 1)), seed);
    }

    /// @notice Finding 3: one slot signs at its last leaf, 2^10 - 1 = 1023, in a key-only action
    ///         (R-EXE-8.3 allows any leaf there); it must work. Then the key is used up: an action
    ///         where that slot signs again, at leaf 1023 again (R-EXE-8.2) or at a forged leaf 1024
    ///         (R-EXE-8.4: LMS needs q < 2^h), must be refused. With `pqOnly` (GV-30, R-PQO-2, P7):
    ///         an OP 2 where that slot signs at a leaf in the last 16 must be refused; one where it
    ///         signs at 2^h - 17 must work (if its counter is not past it).
    function lastLeaf(uint256 seed, bool pqOnly) external {
        if (mClassical == address(0)) pqOnly = false; // R-PQO-1
        uint8 s = 16;
        for (uint256 j; j < 16; ++j) {
            // forge-lint: disable-next-line(unsafe-typecast)
            uint8 c = uint8((seed + j) % 16);
            if (mActive[c] && ghostNext[c] < LEAVES) {
                s = c;
                break;
            }
        }
        if (s == 16 || !_canSpare()) revert CannotSign();
        if (pqOnly) {
            _pqCeiling(s, seed);
            return;
        }
        (uint8[] memory slots, uint32[] memory leaves) = _withSlotAt(s, LEAVES - 1, seed);

        if (!_lastLeafOnce(slots, leaves, false, 16)) return;
        reached["lastLeafUsed"]++;
        for (uint256 i; i < slots.length; ++i) {
            if (slots[i] != s) leaves[i] = ghostNext[slots[i]];
            if (leaves[i] >= LEAVES) return; // another key ran out too: nothing honest left to sign
        }
        if (!_lastLeafOnce(slots, leaves, false, (seed >> 128) % 2 == 0 ? s : 16)) reached["exhaustedRefused"]++;
        _revive(seed);
    }

    /// @dev GV-30, R-PQO-2: OP 2 with slot `s` at a leaf in the last 16 is refused; at 2^h - 17 it works.
    function _pqCeiling(uint8 s, uint256 seed) internal {
        uint32 q0 = PQ_LIMIT + uint32((seed >> 64) % 16);
        if (q0 < ghostNext[s]) q0 = ghostNext[s];
        (uint8[] memory slots, uint32[] memory leaves) = _withSlotAt(s, q0, seed);
        if (!_lastLeafOnce(slots, leaves, true, 16)) reached["pqEvictionLeafRefused"]++;
        if (ghostNext[s] > PQ_LIMIT - 1) return;
        (slots, leaves) = _withSlotAt(s, PQ_LIMIT - 1, seed);
        if (_lastLeafOnce(slots, leaves, true, 16)) reached["pqLeaf2hMinus17"]++;
    }

    /// @dev One more slot than k can still sign, so k remain after one key is used up.
    function _canSpare() internal view returns (bool) {
        uint256 cnt;
        for (uint8 s; s < 16; ++s) {
            if (mActive[s] && ghostNext[s] < LEAVES) cnt++;
        }
        return cnt > mThreshold;
    }

    /// @dev Keep the campaign alive when keys wear out (R-MGT-6): a key-only action (reserved leaves
    ///      allowed, R-EXE-8.3) replaces the first worn slot with a fresh key, or once the spare keys
    ///      are gone removes it (R-MGT-3), lowering k first if needed (R-MGT-4). Returns whether it
    ///      did anything.
    function _revive(uint256 seed) internal returns (bool) {
        uint8 s = _worn();
        if (s == 16 || !_canSign(ALLOW_RESERVED)) return false;
        Eff memory e;
        e.authorised = true;
        e.slot = s;
        if (keyCursor < P15_KEY) {
            e.kind = 5;
            // forge-lint: disable-next-line(unsafe-typecast)
            e.key = uint8(keyCursor);
            _use(e.key);
            bytes memory pk = _pub(e.key);
            bytes memory pop = _sign(e.key, 0, abi.encode(POP_TAG, block.chainid, address(gate), s, pk));
            return _doExec(
                e, _one(_self(abi.encodeCall(IPQGate.replaceSignerKey, (s, pk, pop)))), ALLOW_RESERVED, seed, DEFAULT_DL
            );
        }
        if (_activeCount() - 1 < mThreshold) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return mThreshold > 1 && _setK(uint8(_activeCount() - 1), seed);
        }
        e.kind = 7;
        return _doExec(e, _one(_self(abi.encodeCall(IPQGate.removeSigner, (s)))), ALLOW_RESERVED, seed, DEFAULT_DL);
    }

    /// @notice Finding 4: a further gate from the same factory, of a random shape: 1-3 keys, k from 0
    ///         to n + 1, classical approver 0 or A, dropDelay MIN_DROP_DELAY - 1, MIN_DROP_DELAY or 14
    ///         days, hatchDelay 0, MIN_HATCH_DELAY - 1, MIN_HATCH_DELAY or 30 days. It must deploy iff
    ///         R-INI-2 and R-INI-3 hold, and then hold exactly the settings asked for.
    function deployShape(uint256 seed) external {
        shapeCount++;
        (IPQGate.GateInit memory init, bytes32 salt, bytes[] memory pops) = _shape(seed);
        uint256 n = init.lmsKeys.length;
        bool kOk = init.threshold >= 1 && init.threshold <= n; // R-INI-2
        bool dropOk = init.dropDelay >= MIN_DROP; // R-INI-3
        bool hatchOk = init.hatchDelay == 0 || init.hatchDelay >= MIN_HATCH; // R-INI-3
        bool clsOk = init.classical != address(0) || init.hatchDelay == 0; // R-INI-3
        bool expectOk = kOk && dropOk && hatchOk && clsOk;

        (bool ok, bytes memory ret) = address(factory).call(abi.encodeCall(PQGateFactory.deploy, (init, salt, pops)));
        if (!ok) {
            if (expectOk) unexpectedRevert++;
            else if (!dropOk && kOk && hatchOk && clsOk) reached["shapeDropFloorMinus1Refused"]++;
            else if (!hatchOk && kOk && dropOk && clsOk) reached["shapeHatchFloorMinus1Refused"]++;
            else reached["shapeRefused"]++;
            return;
        }
        if (!expectOk) {
            wronglyAccepted++;
            return;
        }
        IPQGate g = IPQGate(abi.decode(ret, (address)));
        if (
            g.threshold() != init.threshold || g.dropDelay() != init.dropDelay || g.hatchDelay() != init.hatchDelay
                || g.classical() != init.classical || g.nonce() != 0 || IPQNonce(address(g)).pqNonce() != 0
                || g.activeSlots() != (uint256(1) << n) - 1
        ) shapeWrong++;
        reached["shapeAccepted"]++;
        if (init.dropDelay == MIN_DROP) reached["shapeAtDropFloor"]++;
        if (init.hatchDelay == MIN_HATCH) reached["shapeAtHatchFloor"]++;
    }

    // ------------------------------------------------------------------ for the tests (not fuzzed)

    /// @notice A valid one-sink-call action at the current nonce, signed by k active slots.
    function signedSinkAction(uint256 seed)
        external
        view
        returns (IPQGate.Action memory a, IPQGate.SignerSig[] memory sigs)
    {
        a = IPQGate.Action(ghostNonce, uint64(block.timestamp + 1 days), _one(_record(0)));
        (sigs,) = _sigs(
            abi.encode(ACTION_TAG, block.chainid, address(gate), mClassical, a.nonce, a.deadline, a.calls), seed, NORMAL
        );
    }

    /// @notice P15 (GV-30; stateful, with conditions), read from the gate, not the model: in phase 1,
    ///         with the fresh key P15_KEY unseen and k active slots that still have a leaf below 2^h,
    ///         a key-only action from `classical` that replaces the first of those slots' keys with
    ///         P15_KEY (valid proof at its leaf 0) and, if a change is pending, cancels it, signed by
    ///         those k slots each at leaf max(next, 2^h - 16), deadline a day ahead, must succeed.
    ///         Runs on a snapshot that is reverted: leaves nothing behind. (checked, ok).
    function p15Probe() external returns (bool checked, bool ok) {
        address cls = gate.classical();
        if (cls == address(0) || gate.seenLmsId(ids[P15_KEY])) return (false, false);
        uint256 k = gate.threshold();
        uint8[] memory slots = new uint8[](k);
        uint32[] memory leaves = new uint32[](k);
        uint256 cnt;
        for (uint8 s; s < 16 && cnt < k; ++s) {
            (bool active,, uint32 next,,,) = gate.signer(s);
            if (!active || next >= LEAVES) continue;
            slots[cnt] = s;
            leaves[cnt++] = next < PQ_LIMIT ? PQ_LIMIT : next;
        }
        if (k == 0 || cnt < k) return (false, false);
        (, uint40 pendingReadyAt,) = gate.pending();
        IPQGate.Call[] memory calls = new IPQGate.Call[](pendingReadyAt != 0 ? 2 : 1);
        bytes memory pk = _pub(P15_KEY);
        bytes memory pop = _sign(P15_KEY, 0, abi.encode(POP_TAG, block.chainid, address(gate), slots[0], pk));
        calls[0] = _self(abi.encodeCall(IPQGate.replaceSignerKey, (slots[0], pk, pop)));
        if (pendingReadyAt != 0) calls[1] = _self(abi.encodeCall(IPQGate.cancelClassicalChange, ()));
        IPQGate.Action memory a = IPQGate.Action(gate.nonce(), uint64(block.timestamp + 1 days), calls);
        bytes memory m = abi.encode(ACTION_TAG, block.chainid, address(gate), cls, a.nonce, a.deadline, calls);
        IPQGate.SignerSig[] memory sigs = new IPQGate.SignerSig[](k);
        for (uint256 i; i < k; ++i) {
            sigs[i] = IPQGate.SignerSig(slots[i], _sign(mKey[slots[i]], leaves[i], m));
        }
        uint256 snap = vm.snapshotState();
        vm.prank(cls);
        (ok,) = address(gate).call(abi.encodeCall(IPQGate.execute, (a, sigs)));
        vm.revertToStateAndDelete(snap);
        checked = true;
    }

    function ghostSeenLength() external view returns (uint256) {
        return ghostSeen.length;
    }

    function ghostUsedIdsLength() external view returns (uint256) {
        return ghostUsedIds.length;
    }

    // ------------------------------------------------------------------ gate calls with the model

    /// @dev Send an action and keep the model: P1 authorised calls, P7, then on success the nonce
    ///      (R-EXE-9), the leaf counters (R-EXE-8.5) and the effects. Returns whether the gate took it.
    function _runExecute(
        address sender,
        IPQGate.Action memory a,
        IPQGate.SignerSig[] memory sigs,
        uint32[] memory leaves,
        Eff memory e
    ) internal returns (bool ok) {
        bytes32 before = _stateHash();
        vm.prank(sender);
        (ok,) = address(gate).call(abi.encodeCall(IPQGate.execute, (a, sigs)));
        if (!ok) {
            if (!e.mustFail) unexpectedRevert++;
            return false;
        }
        if (e.authorised) {
            authorizedCalls += _records(a.calls);
            if (e.kind == 4 || e.kind == 5) ghostSeen.push(ids[e.key]);
        }
        bool keyOnly = _keyOnly(a.calls);
        for (uint256 i; i < leaves.length; ++i) {
            if (leaves[i] >= RESERVED_FROM && !keyOnly) p7Misuse++;
        }
        if (e.mustFail) {
            _rejected(before, e.failingCall);
            return true;
        }
        ghostNonce = a.nonce + 1;
        for (uint256 i; i < sigs.length; ++i) {
            ghostNext[sigs[i].slot] = leaves[i] + 1;
        }
        _apply(e);
        _observe();
    }

    /// @dev Sign and send an action at the current nonce with deadline `dl` (`DEFAULT_DL`: a day
    ///      from now).
    function _doExec(Eff memory e, IPQGate.Call[] memory calls, uint8 mode, uint256 seed, uint64 dl)
        internal
        returns (bool)
    {
        if (mode == NORMAL && !_canSign(NORMAL)) _revive(seed);
        if (!_canSign(mode)) revert CannotSign();
        if (dl == DEFAULT_DL) dl = uint64(block.timestamp + 1 days);
        IPQGate.Action memory a = IPQGate.Action(ghostNonce, dl, calls);
        bytes memory m = abi.encode(ACTION_TAG, block.chainid, address(gate), mClassical, a.nonce, dl, calls);
        (IPQGate.SignerSig[] memory sigs, uint32[] memory leaves) = _sigs(m, seed, mode);
        return _runExecute(_sender(), a, sigs, leaves, e);
    }

    function _runPqOnly(
        address sender,
        uint8 o,
        uint64 n,
        uint64 dl,
        IPQGate.SignerSig[] memory sigs,
        uint32[] memory leaves,
        bool mustFail
    ) internal returns (bool ok) {
        bytes32 before = _stateHash();
        vm.prank(sender);
        (ok,) = address(gate).call(abi.encodeCall(IPQGate.executePqOnly, (o, n, dl, sigs)));
        if (!ok) {
            if (!mustFail) unexpectedRevert++;
            return false;
        }
        for (uint256 i; i < leaves.length; ++i) {
            if (leaves[i] >= PQ_LIMIT) p7Misuse++; // GV-30, P7
        }
        if (mustFail) {
            _rejected(before, false);
            return true;
        }
        ghostPqNonce = n + 1; // GV-30: R-PQO-2, R-PQO-6 (nonce does not move)
        for (uint256 i; i < sigs.length; ++i) {
            ghostNext[sigs[i].slot] = leaves[i] + 1;
            if (leaves[i] >= RESERVED_FROM) reached["reservedLeafPqOnly"]++;
        }
        if (o == 1) _pend(address(0)); // R-PQO-3
        else if (mHatch) _veto(); // R-PQO-4
        else reached["op2NothingPending"]++;
        _observe();
    }

    /// @dev OP 2 at the current pqNonce, signed by k slots (reserved leaves below 2^h - 16 allowed).
    function _pqOp2(uint64 dl, uint256 seed) internal returns (bool ok, bool mustFail) {
        if (!_canSign(PQ_ALLOW)) revert CannotSign();
        uint64 n = ghostPqNonce;
        (IPQGate.SignerSig[] memory sigs, uint32[] memory leaves) =
            _sigs(abi.encode(PQONLY_TAG, block.chainid, address(gate), uint8(2), n, dl), seed, PQ_ALLOW);
        mustFail = mClassical == address(0) || block.timestamp > dl; // R-PQO-1, R-EXE-3
        ok = _runPqOnly(STRANGER, 2, n, dl, sigs, leaves, mustFail);
    }

    /// @dev R-HAT-1: only the classical approver, hatchDelay > 0, not before hatchBlockedUntil.
    function _proposeHatch(address sender, bool fails) internal returns (bool ok, bool expectOk) {
        expectOk = sender == mClassical && mClassical != address(0) && mHatchDelay > 0
            && block.timestamp >= mBlockedUntil;
        bytes32 before = _stateHash();
        vm.prank(sender);
        (ok,) = address(gate).call(abi.encodeCall(IPQGate.hatchPropose, (_hatchCalls(fails))));
        if (!ok) {
            if (expectOk) unexpectedRevert++;
            return (false, expectOk);
        }
        if (block.timestamp < mBlockedUntil) p13Early++;
        if (!expectOk) {
            _rejected(before, false);
            return (true, false);
        }
        mHatch = true;
        mHatchFails = fails;
        mHatchReady = block.timestamp + mHatchDelay;
        reached["hatchProposed"]++;
        _observe();
    }

    /// @dev R-HAT-2: only the classical approver, a hatch pending with these calls, at or after its
    ///      ready time and not after ready + FINALIZE_WINDOW; all or nothing (R-EXE-11).
    function _hatchExecute(address sender, bool fails) internal returns (bool ok, bool mustFail) {
        bool authorised = sender == mClassical && mClassical != address(0) && mHatch && fails == mHatchFails
            && block.timestamp >= mHatchReady && block.timestamp <= mHatchReady + WINDOW;
        mustFail = !authorised || fails;
        bytes32 before = _stateHash();
        IPQGate.Call[] memory calls = _hatchCalls(fails);
        vm.prank(sender);
        (ok,) = address(gate).call(abi.encodeCall(IPQGate.hatchExecute, (calls)));
        if (!ok) {
            if (!mustFail) unexpectedRevert++;
            return (false, mustFail);
        }
        if (authorised) authorizedCalls += _records(calls);
        if (mustFail) {
            _rejected(before, authorised && fails);
            return (true, true);
        }
        mHatch = false;
        reached["hatchExecuted"]++;
        _observe();
    }

    /// @dev R-CLS-3: anyone; something pending, at or after readyAt, not after readyAt + WINDOW.
    function _applyCls() internal returns (bool ok, bool expectOk) {
        expectOk = mPending && block.timestamp >= mPendingReady && block.timestamp <= mPendingReady + WINDOW;
        bytes32 before = _stateHash();
        vm.prank(STRANGER);
        (ok,) = address(gate).call(abi.encodeCall(IPQGate.applyClassicalChange, ()));
        if (!ok) {
            if (expectOk) unexpectedRevert++;
            return (false, expectOk);
        }
        if (!expectOk) {
            _rejected(before, false);
            return (true, false);
        }
        mClassical = mPendingNew;
        mPending = false;
        mHatch = false; // R-CLS-3 clears any pending hatch
        if (mPendingNew == address(0)) mHatchDelay = 0; // R-CLS-3, R-CLS-5
        reached[mPendingNew == address(0) ? bytes32("clsAppliedTo0") : bytes32("clsAppliedToSafe")]++;
        _observe();
    }

    /// @dev A signed action that schedules a classical change to `to` (R-CLS-1).
    function _scheduleTo(address to, uint256 seed) internal returns (bool) {
        Eff memory e;
        e.kind = 9;
        e.addr = to;
        e.authorised = true;
        e.mustFail = to == address(gate); // R-CLS-1 BadClassical
        return _doExec(e, _one(_self(abi.encodeCall(IPQGate.scheduleClassicalChange, (to)))), NORMAL, seed, DEFAULT_DL);
    }

    /// @dev A signed key-only action setting k (R-MGT-4: 1 <= k <= activeCount).
    function _setK(uint8 k, uint256 seed) internal returns (bool) {
        if (!_canSign(ALLOW_RESERVED)) revert CannotSign();
        Eff memory e;
        e.kind = 8;
        e.k = k;
        e.authorised = true;
        e.mustFail = k == 0 || k > _activeCount();
        return _doExec(e, _one(_self(abi.encodeCall(IPQGate.setThreshold, (k)))), ALLOW_RESERVED, seed, DEFAULT_DL);
    }

    // ------------------------------------------------------------------ directed probes

    /// @dev R-EXE-3: execute works iff now <= deadline. Returns whether the gate did as expected.
    function _edgeDeadline(int256 o, uint256 seed) internal returns (bool) {
        Eff memory e;
        e.kind = 1;
        e.mustFail = o > 0;
        e.authorised = !e.mustFail;
        bool ok = _doExec(e, _one(_record(0)), NORMAL, seed, uint64(_at(block.timestamp, -o)));
        return ok == !e.mustFail;
    }

    /// @dev R-PQO-2 with R-EXE-3: executePqOnly works iff now <= deadline.
    function _edgePqDeadline(int256 o, uint256 seed) internal returns (bool) {
        (bool ok, bool mustFail) = _pqOp2(uint64(_at(block.timestamp, -o)), seed);
        return ok == !mustFail;
    }

    /// @dev R-HAT-2: hatchExecute works iff readyAt <= now <= readyAt + FINALIZE_WINDOW.
    function _edgeHatch(bool expiry, int256 o) internal returns (bool) {
        uint256 off = expiry ? WINDOW : 0;
        if (!mHatch || mHatchFails || _past(mHatchReady + off, o)) {
            if (block.timestamp < mBlockedUntil) vm.warp(mBlockedUntil);
            (bool proposed,) = _proposeHatch(mClassical, false);
            if (!proposed) return false;
        }
        vm.warp(_at(mHatchReady + off, o));
        (bool ok, bool mustFail) = _hatchExecute(mClassical, false);
        return ok == !mustFail;
    }

    /// @dev R-CLS-3: applyClassicalChange works iff readyAt <= now <= readyAt + FINALIZE_WINDOW.
    function _edgeCls(bool expiry, int256 o, uint256 seed) internal returns (bool) {
        uint256 off = expiry ? WINDOW : 0;
        if (!mPending || _past(mPendingReady + off, o)) {
            if (!_scheduleTo(_otherClassical(), seed)) return false;
        }
        vm.warp(_at(mPendingReady + off, o));
        (bool ok, bool expectOk) = _applyCls();
        return ok == expectOk;
    }

    /// @dev R-HAT-1 / R-HAT-4: after a veto, hatchPropose works iff now >= hatchBlockedUntil.
    function _edgeCooldown(int256 o, uint256 seed) internal returns (bool) {
        if (_past(mBlockedUntil, o)) {
            if (!mHatch) {
                (bool proposed,) = _proposeHatch(mClassical, false);
                if (!proposed) return false;
            }
            (bool vetoed,) = _pqOp2(uint64(block.timestamp + 1 days), seed);
            if (!vetoed) return false;
        }
        vm.warp(_at(mBlockedUntil, o));
        (bool ok, bool expectOk) = _proposeHatch(mClassical, false);
        return ok == expectOk;
    }

    /// @dev k slots, ascending, including `s` at leaf `q`; the others at their next leaf.
    function _withSlotAt(uint8 s, uint32 q, uint256 seed)
        internal
        view
        returns (uint8[] memory slots, uint32[] memory leaves)
    {
        uint256 k = mThreshold;
        slots = new uint8[](k);
        leaves = new uint32[](k);
        uint256 cnt;
        for (uint256 j; j < 16 && cnt < k; ++j) {
            // forge-lint: disable-next-line(unsafe-typecast)
            uint8 c = uint8((seed + j) % 16);
            if (c == s) continue;
            if (cnt + 1 < k && mActive[c] && ghostNext[c] < LEAVES) slots[cnt++] = c;
        }
        if (k == 0 || cnt + 1 != k) revert CannotSign();
        slots[cnt] = s;
        for (uint256 i = 1; i < k; ++i) {
            for (uint256 j = i; j > 0 && slots[j - 1] > slots[j]; --j) {
                (slots[j - 1], slots[j]) = (slots[j], slots[j - 1]);
            }
        }
        for (uint256 i; i < k; ++i) {
            leaves[i] = slots[i] == s ? q : ghostNext[slots[i]];
        }
    }

    /// @dev One signed key-only action (setThreshold to the current k) or OP 2 with these slots and
    ///      leaves. The signature of `forgeSlot` (16: none) gets leaf field 1024 (no such leaf).
    ///      Expected to work iff every leaf is at or past its slot's counter and below 2^h, nothing
    ///      forged, and for OP 2 every leaf below 2^h - 16 (R-EXE-8.2, R-EXE-8.4; any leaf in a
    ///      key-only action, R-EXE-8.3; GV-30, R-PQO-2).
    function _lastLeafOnce(uint8[] memory slots, uint32[] memory leaves, bool pqOnly, uint8 forgeSlot)
        internal
        returns (bool ok)
    {
        bool mustFail = forgeSlot < 16;
        for (uint256 i; i < slots.length; ++i) {
            if (leaves[i] < ghostNext[slots[i]]) mustFail = true;
            if (pqOnly && leaves[i] >= PQ_LIMIT) mustFail = true; // GV-30, R-PQO-2
        }
        uint64 n = pqOnly ? ghostPqNonce : ghostNonce; // GV-30, R-PQO-6
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.Call[] memory calls = _one(_self(abi.encodeCall(IPQGate.setThreshold, (mThreshold))));
        bytes memory m = pqOnly
            ? abi.encode(PQONLY_TAG, block.chainid, address(gate), uint8(2), n, dl)
            : abi.encode(ACTION_TAG, block.chainid, address(gate), mClassical, n, dl, calls);
        IPQGate.SignerSig[] memory sigs = new IPQGate.SignerSig[](slots.length);
        for (uint256 i; i < slots.length; ++i) {
            sigs[i] = IPQGate.SignerSig(slots[i], _sign(mKey[slots[i]], leaves[i], m));
            if (slots[i] == forgeSlot) {
                sigs[i].lmsSig[2] = bytes1(0x04); // q = 1024 = 2^h
                sigs[i].lmsSig[3] = bytes1(0x00);
            }
        }
        if (pqOnly) return _runPqOnly(STRANGER, 2, n, dl, sigs, leaves, mustFail);
        Eff memory e;
        e.kind = 8;
        e.k = mThreshold;
        e.authorised = !mustFail;
        e.mustFail = mustFail;
        return _runExecute(_sender(), IPQGate.Action(n, dl, calls), sigs, leaves, e);
    }

    function _shape(uint256 seed) internal view returns (IPQGate.GateInit memory init, bytes32 salt, bytes[] memory pops) {
        uint32[3] memory drops = [MIN_DROP - 1, MIN_DROP, 14 days];
        uint32[4] memory hatches = [uint32(0), MIN_HATCH - 1, MIN_HATCH, 30 days];
        uint256 n = 1 + seed % 3;
        uint256 base = (seed >> 8) % GATE_KEY_COUNT;
        bytes[] memory keys = new bytes[](n);
        for (uint256 i; i < n; ++i) {
            keys[i] = _pub((base + i) % GATE_KEY_COUNT);
        }
        init = IPQGate.GateInit({
            classical: (seed >> 16) % 3 == 0 ? address(0) : CLASSICAL_A,
            // forge-lint: disable-next-line(unsafe-typecast)
            threshold: uint8((seed >> 24) % (n + 2)),
            dropDelay: drops[(seed >> 32) % 3],
            hatchDelay: hatches[(seed >> 40) % 4],
            lmsKeys: keys
        });
        salt = keccak256(abi.encode("GV-04 shape", shapeCount, seed));
        address predicted = factory.predict(init, salt);
        pops = new bytes[](n);
        for (uint256 i; i < n; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            pops[i] = _sign((base + i) % GATE_KEY_COUNT, 0, abi.encode(POP_TAG, block.chainid, predicted, uint8(i), keys[i]));
        }
    }

    function _outsideInit(address target, uint256 key) internal returns (bytes memory) {
        _use(key);
        bytes[] memory keys = new bytes[](1);
        keys[0] = _pub(key);
        bytes[] memory pops = new bytes[](1);
        pops[0] = _sign(key, 0, abi.encode(POP_TAG, block.chainid, target, uint8(0), keys[0]));
        return abi.encodeCall(IPQGate.initialize, (IPQGate.GateInit(STRANGER, 1, MIN_DROP, 0, keys), pops));
    }

    // ------------------------------------------------------------------ model

    /// @dev A valid action of one of 13 kinds (weighted toward those that work), what the model
    ///      expects of it, and which leaves its signatures may use.
    function _plan(uint256 seed) internal view returns (IPQGate.Call[] memory calls, Eff memory e, uint8 mode) {
        uint8[11] memory more = [1, 1, 4, 5, 7, 8, 9, 0, 1, 12, 4];
        uint256 x = seed % 24;
        // forge-lint: disable-next-line(unsafe-typecast)
        e.kind = x < 13 ? uint8(x) : more[x - 13];
        uint256 r = seed >> 16;
        if (e.kind == 0) {
            calls = new IPQGate.Call[](0); // R-EXE-13
        } else if (e.kind == 1) {
            calls = _one(_record(0));
        } else if (e.kind == 2) {
            calls = new IPQGate.Call[](2);
            calls[0] = _record(0);
            calls[1] = IPQGate.Call(address(sink), 0, abi.encodeCall(CallSink.fail, ()), 0);
            e.mustFail = e.failingCall = true; // R-EXE-10, R-EXE-11
        } else if (e.kind == 3) {
            calls = new IPQGate.Call[](2);
            calls[0] = _record(0);
            calls[1] = _record(r & 1 == 0 ? uint256(1) << 129 : type(uint64).max); // R-EXE-12a, R-EXE-10
            e.mustFail = e.failingCall = true;
        } else if (e.kind <= 6) {
            // 4 add a fresh key, 5 replace with a fresh key (a worn key first), 6 add or replace with a
            // key already seen. Key-only, so reserved leaves may sign (R-EXE-8.3).
            mode = ALLOW_RESERVED;
            bool add = e.kind == 4 || (e.kind == 6 && r & 1 == 0);
            e.slot = add ? _slotWhere(false, r >> 1) : _slotWhere(true, r >> 1);
            if (!add && (r >> 2) % 2 == 0 && _worn() < 16) e.slot = _worn();
            // forge-lint: disable-next-line(unsafe-typecast)
            if ((r >> 8) % 8 == 0) e.slot = uint8((r >> 12) % 17);
            // forge-lint: disable-next-line(unsafe-typecast)
            e.key = uint8(e.kind != 6 && keyCursor < P15_KEY ? keyCursor : (r >> 20) % keyCursor);
            e.popLeaf = uint32((r >> 28) % 3);
            // R-MGT-1 BadSlot / SlotInUse, R-MGT-2 SlotEmpty, R-KEY-2 LmsKeyAlreadySeen
            e.mustFail = e.key != keyCursor || e.slot >= 16 || mActive[e.slot] == add;
            bytes memory pk = _pub(e.key);
            bytes memory pop = _sign(e.key, e.popLeaf, abi.encode(POP_TAG, block.chainid, address(gate), e.slot, pk));
            calls = _one(
                _self(
                    add
                        ? abi.encodeCall(IPQGate.addSigner, (e.slot, pk, pop))
                        : abi.encodeCall(IPQGate.replaceSignerKey, (e.slot, pk, pop))
                )
            );
            e.kind = add ? 4 : 5;
        } else if (e.kind == 7) {
            mode = ALLOW_RESERVED;
            // forge-lint: disable-next-line(unsafe-typecast)
            e.slot = uint8(r % 17);
            e.mustFail = e.slot >= 16 || !mActive[e.slot] || _activeCount() - 1 < mThreshold; // R-MGT-3
            calls = _one(_self(abi.encodeCall(IPQGate.removeSigner, (e.slot))));
        } else if (e.kind == 8) {
            mode = ALLOW_RESERVED;
            // forge-lint: disable-next-line(unsafe-typecast)
            e.k = uint8(r % (_activeCount() + 2));
            e.mustFail = e.k == 0 || e.k > _activeCount(); // R-MGT-4
            calls = _one(_self(abi.encodeCall(IPQGate.setThreshold, (e.k))));
        } else if (e.kind == 9) {
            address[8] memory to = [
                address(0), CLASSICAL_A, CLASSICAL_B, address(gate), CLASSICAL_A, CLASSICAL_B, CLASSICAL_A, CLASSICAL_B
            ];
            e.addr = to[r % 8];
            e.mustFail = e.addr == address(gate); // R-CLS-1
            calls = _one(_self(abi.encodeCall(IPQGate.scheduleClassicalChange, (e.addr))));
        } else if (e.kind == 10) {
            mode = ALLOW_RESERVED; // GV-30: cancelClassicalChange is a key-only selector (R-EXE-7)
            e.mustFail = !mPending; // R-CLS-4
            calls = _one(_self(abi.encodeCall(IPQGate.cancelClassicalChange, ())));
        } else if (e.kind == 11) {
            e.mustFail = !mHatch; // R-HAT-4
            calls = _one(_self(abi.encodeCall(IPQGate.cancelHatch, ())));
        } else {
            // 12: a key-only action at reserved leaves, allowed (R-EXE-8.3); with a change pending,
            // half the time cancelClassicalChange, key-only since GV-30 (R-EXE-7)
            e.reserved = true;
            mode = FORCE_RESERVED;
            if (mPending && r & 1 == 0) {
                e.kind = 10;
                calls = _one(_self(abi.encodeCall(IPQGate.cancelClassicalChange, ())));
            } else {
                e.kind = 8;
                e.k = mThreshold;
                calls = _one(_self(abi.encodeCall(IPQGate.setThreshold, (e.k))));
            }
        }
    }

    /// @dev Model effects of a successful valid action (§6.5, §6.9).
    function _apply(Eff memory e) internal {
        if (e.kind == 4 || e.kind == 5) {
            mActive[e.slot] = true;
            mKey[e.slot] = e.key;
            ghostNext[e.slot] = e.popLeaf + 1; // R-KEY-1.4
            mSeen[ids[e.key]] = true;
            keyCursor++;
            reached[e.kind == 4 ? bytes32("signerAdded") : bytes32("signerReplaced")]++;
        } else if (e.kind == 7) {
            mActive[e.slot] = false;
            ghostNext[e.slot] = 0;
            reached["signerRemoved"]++;
        } else if (e.kind == 8) {
            mThreshold = e.k;
            reached["thresholdSet"]++;
        } else if (e.kind == 9) {
            _pend(e.addr);
        } else if (e.kind == 10) {
            mPending = false;
            reached["clsCancelledBySelf"]++;
        } else if (e.kind == 11) {
            _veto();
        }
    }

    function _pend(address to) internal {
        mPending = true;
        mPendingNew = to;
        mPendingReady = block.timestamp + MIN_DROP; // R-CLS-1, R-PQO-3: now + dropDelay
        reached["clsScheduled"]++;
    }

    function _veto() internal {
        mHatch = false;
        mBlockedUntil = block.timestamp + mHatchDelay; // R-HAT-4
        reached["hatchVetoed"]++;
    }

    function _observe() internal {
        if (gate.classical() == address(0)) {
            everPhase2 = true;
            reached["phase2Steps"]++;
        } else {
            reached["phase1Steps"]++;
        }
    }

    /// @dev A call the model says must fail went through: always a disagreement; flag it as P9 /
    ///      refused-call damage too if it changed the gate.
    function _rejected(bytes32 before, bool p9) internal {
        wronglyAccepted++;
        if (_stateHash() != before) {
            if (p9) p9Changed++;
            else rejectedChanged++;
        }
    }

    function _sender() internal view returns (address) {
        return mClassical == address(0) ? STRANGER : mClassical; // R-EXE-2
    }

    function _otherClassical() internal view returns (address) {
        return mClassical == CLASSICAL_A ? CLASSICAL_B : CLASSICAL_A;
    }

    function _rand() internal returns (uint256) {
        rng = uint256(keccak256(abi.encode(rng, block.timestamp, ghostNonce)));
        return rng;
    }

    function _at(uint256 t, int256 o) internal pure returns (uint256) {
        return uint256(int256(t) + o);
    }

    /// @dev t + o lies before now (t may be 0).
    function _past(uint256 t, int256 o) internal view returns (bool) {
        return int256(t) + o < int256(block.timestamp);
    }

    function _use(uint256 key) internal {
        bytes16 id = ids[key];
        if (!used[id]) {
            used[id] = true;
            ghostUsedIds.push(id);
        }
    }

    function _limit(uint8 mode) internal pure returns (uint32) {
        if (mode == NORMAL) return RESERVED_FROM;
        if (mode == PQ_ALLOW || mode == PQ_FORCE_RESERVED) return PQ_LIMIT;
        return LEAVES;
    }

    function _canSign(uint8 mode) internal view returns (bool) {
        uint256 cnt;
        for (uint8 s; s < 16; ++s) {
            if (mActive[s] && ghostNext[s] < _limit(mode)) cnt++;
        }
        return mThreshold > 0 && cnt >= mThreshold;
    }

    /// @dev k signatures by active slots in ascending order, each at the slot's next leaf or one
    ///      later; NORMAL keeps below the reserved range, FORCE_RESERVED moves each leaf into it
    ///      (anywhere up to the last leaf, 1023), PQ_ALLOW keeps below 2^h - 16, PQ_FORCE_RESERVED
    ///      moves each leaf into [2^h - 32, 2^h - 16), PQ_EVICT into the last 16 (GV-30).
    function _sigs(bytes memory m, uint256 seed, uint8 mode)
        internal
        view
        returns (IPQGate.SignerSig[] memory sigs, uint32[] memory leaves)
    {
        uint8[] memory chosen = _choose(seed, mode);
        uint256 k = chosen.length;
        uint32 lim = _limit(mode);
        sigs = new IPQGate.SignerSig[](k);
        leaves = new uint32[](k);
        for (uint256 i; i < k; ++i) {
            uint8 s = chosen[i];
            uint32 q = ghostNext[s];
            if ((seed >> (8 + i)) & 1 == 1 && q + 1 < lim) q += 1;
            if (mode == FORCE_RESERVED && q < RESERVED_FROM) q = RESERVED_FROM + uint32((seed >> (40 + 5 * i)) % 32);
            if (mode == PQ_FORCE_RESERVED && q < RESERVED_FROM) q = RESERVED_FROM + uint32((seed >> (40 + 5 * i)) % 16);
            if (mode == PQ_EVICT && q < PQ_LIMIT) q = PQ_LIMIT + uint32((seed >> (40 + 5 * i)) % 16);
            leaves[i] = q;
            sigs[i] = IPQGate.SignerSig(s, _sign(mKey[s], q, m));
        }
    }

    /// @dev k active slots with a leaf left under the mode's limit, ascending.
    function _choose(uint256 seed, uint8 mode) internal view returns (uint8[] memory chosen) {
        uint256 k = mThreshold;
        uint32 lim = _limit(mode);
        uint8[16] memory use;
        uint256 cnt;
        for (uint8 s; s < 16; ++s) {
            if (mActive[s] && ghostNext[s] < lim) use[cnt++] = s;
        }
        if (k == 0 || cnt < k) revert CannotSign();
        chosen = new uint8[](k);
        uint256 start = seed % cnt;
        for (uint256 i; i < k; ++i) {
            chosen[i] = use[(start + i) % cnt];
        }
        for (uint256 i = 1; i < k; ++i) {
            for (uint256 j = i; j > 0 && chosen[j - 1] > chosen[j]; --j) {
                (chosen[j - 1], chosen[j]) = (chosen[j], chosen[j - 1]);
            }
        }
    }

    /// @dev One flaw: 1 flipped byte, 2 reused leaf (a real signature at an accepted leaf),
    ///      4 one signature short, 8 an inactive slot, 9 a slot repeated (the same key signing twice,
    ///      at two good leaves), 10 two slots swapped into descending order (R-EXE-6: strictly
    ///      increasing is the duplicate check). 9 and 10 need k >= 2, else a flipped byte. Other
    ///      codes leave the signatures as they are. `leaves` follows the change.
    function _spoil(
        IPQGate.SignerSig[] memory sigs,
        uint32[] memory leaves,
        bytes memory m,
        uint256 seed,
        uint256 bad
    ) internal view returns (IPQGate.SignerSig[] memory) {
        uint256 k = sigs.length;
        if ((bad == 9 || bad == 10) && k < 2) bad = 1;
        if (bad == 9 || bad == 10) {
            uint256 j = 1 + seed % (k - 1);
            uint8 prev = sigs[j - 1].slot;
            uint32 q = leaves[j - 1] + 1;
            if (bad == 10) {
                (sigs[j - 1], sigs[j]) = (sigs[j], sigs[j - 1]);
                (leaves[j - 1], leaves[j]) = (leaves[j], leaves[j - 1]);
                return sigs;
            }
            if (q < LEAVES) {
                sigs[j] = IPQGate.SignerSig(prev, _sign(mKey[prev], q, m));
                leaves[j] = q;
                return sigs;
            }
            bad = 1;
        }
        uint256 i = seed % k;
        uint8 s = sigs[i].slot;
        if (bad == 2 && ghostNext[s] > 0) {
            sigs[i].lmsSig = _sign(mKey[s], ghostNext[s] - 1, m);
        } else if (bad == 4) {
            IPQGate.SignerSig[] memory fewer = new IPQGate.SignerSig[](k - 1);
            for (uint256 j; j < fewer.length; ++j) {
                fewer[j] = sigs[j];
            }
            return fewer;
        } else if (bad == 8) {
            uint256 last = k - 1;
            uint8 prev = last == 0 ? 0 : sigs[last - 1].slot;
            uint8 to = 16;
            for (uint8 j = 15; j > prev; --j) {
                if (!mActive[j]) {
                    to = j;
                    break;
                }
            }
            sigs[last].slot = to;
        } else if (bad == 1 || bad == 2) {
            bytes memory b = sigs[i].lmsSig;
            uint256 pos = 4 + (seed >> 32) % (b.length - 4);
            b[pos] = b[pos] ^ 0x01;
        }
        return sigs;
    }

    /// @dev R-EXE-7, from the design (GV-30: cancelClassicalChange is key-only).
    function _keyOnly(IPQGate.Call[] memory calls) internal view returns (bool) {
        if (calls.length == 0) return false;
        for (uint256 i; i < calls.length; ++i) {
            IPQGate.Call memory c = calls[i];
            if (c.target != address(gate) || c.value != 0 || c.data.length < 4) return false;
            bytes4 sel = bytes4(c.data);
            if (
                sel != IPQGate.addSigner.selector && sel != IPQGate.replaceSignerKey.selector
                    && sel != IPQGate.removeSigner.selector && sel != IPQGate.setThreshold.selector
                    && sel != IPQGate.cancelClassicalChange.selector
            ) return false;
        }
        return true;
    }

    function _records(IPQGate.Call[] memory calls) internal view returns (uint256 n) {
        for (uint256 i; i < calls.length; ++i) {
            if (calls[i].target == address(sink) && bytes4(calls[i].data) == CallSink.record.selector) n++;
        }
    }

    function _hatchCalls(bool fails) internal view returns (IPQGate.Call[] memory calls) {
        calls = new IPQGate.Call[](fails ? 2 : 1);
        calls[0] = _record(0);
        if (fails) calls[1] = IPQGate.Call(address(sink), 0, abi.encodeCall(CallSink.fail, ()), 0);
    }

    function _record(uint256 minGas) internal view returns (IPQGate.Call memory) {
        return IPQGate.Call(address(sink), 0, abi.encodeCall(CallSink.record, ()), minGas);
    }

    function _self(bytes memory data) internal view returns (IPQGate.Call memory) {
        return IPQGate.Call(address(gate), 0, data, 0);
    }

    function _one(IPQGate.Call memory c) internal pure returns (IPQGate.Call[] memory calls) {
        calls = new IPQGate.Call[](1);
        calls[0] = c;
    }

    /// @dev First slot from r (cyclic) that is active (or inactive); 16 if none.
    function _slotWhere(bool active, uint256 r) internal view returns (uint8) {
        for (uint256 j; j < 16; ++j) {
            // forge-lint: disable-next-line(unsafe-typecast)
            uint8 s = uint8((r + j) % 16);
            if (mActive[s] == active) return s;
        }
        return 16;
    }

    /// @dev First active slot whose key is in its reserved range or used up; 16 if none.
    function _worn() internal view returns (uint8) {
        for (uint8 s; s < 16; ++s) {
            if (mActive[s] && ghostNext[s] >= RESERVED_FROM) return s;
        }
        return 16;
    }

    function _activeCount() internal view returns (uint256 n) {
        for (uint256 s; s < 16; ++s) {
            if (mActive[s]) n++;
        }
    }

    /// @dev Slots 0..37 of the gate's storage (§5.1.3), then `seenLmsId` of every identifier the
    ///      handler ever sent it (finding 6), so a refused call that changes only that mapping shows.
    function _stateHash() internal view returns (bytes32 h) {
        for (uint256 i; i < 38; ++i) {
            h = keccak256(abi.encode(h, vm.load(address(gate), bytes32(i))));
        }
        for (uint256 i; i < ghostUsedIds.length; ++i) {
            h = keccak256(abi.encode(h, gate.seenLmsId(ghostUsedIds[i])));
        }
    }

    function _pub(uint256 key) internal view returns (bytes memory) {
        return LmsSigner.publicKey(6, 3, ids[key], trees[key][1]);
    }

    /// @dev As `GateKeys.gateSign`, from the cached tree.
    function _sign(uint256 key, uint32 q, bytes memory message) internal view returns (bytes memory) {
        bytes32 seed = seeds[key];
        bytes memory path_ = new bytes(320);
        uint256 node = LEAVES + q;
        for (uint256 j; j < 10; ++j) {
            bytes32 sib = trees[key][node ^ 1];
            assembly {
                mstore(add(add(path_, 32), mul(j, 32)), sib)
            }
            node >>= 1;
        }
        return LmsSigner.sign(seed, ids[key], q, 6, 3, sha256(abi.encodePacked(seed, q, message)), message, path_);
    }
}
