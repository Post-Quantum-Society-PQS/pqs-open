// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {LMS} from "lms-verifier/src/LMS.sol";
import {IPQGate, IPQGateFactory} from "./IPQGate.sol";

/// @title Post-quantum gate: logic
/// @notice Holds one admin right of a project. `execute` makes the calls of an action only after k
///         valid LMS signatures (RFC 8554, SHA-256, W4) from distinct active signer slots over the
///         exact `actionMessage`, and, while a classical approver is set, only when that approver
///         sends the transaction. Each signature uses a one-time leaf; the per-slot counter `next`
///         only grows, so no leaf is accepted twice.
/// @dev Rule names (R-INI-x, R-KEY-x, R-EXE-x, R-MGT-x, R-PQO-x, R-CLS-x, R-HAT-x) refer to §6 of
///      the gate's design document, which is not published (README.md, "Labels in the code");
///      the order of checks in every function is its §6.0 table.
///      Runs only behind EIP-1167 clones made by `PQGateFactory`. Not upgradeable, no owner, takes no
///      ether, contains no SELFDESTRUCT and no DELEGATECALL, has no setter for `dropDelay`.
///      A clone that was not initialised by the factory refuses every entry point (R-INI-7).
///      Every LMS signature and pop stays in calldata from the entry point to `LMS.candidateRoot`.
contract PQGate is IPQGate {
    // ------------------------------------------------------------------ constants (§5.1.2)

    bytes32 public constant VERSION = "pq-gate/1";
    bytes32 public constant ACTION_TAG = "pq-gate/action/v1";
    bytes32 public constant PQONLY_TAG = "pq-gate/pq-only/v1";
    bytes32 public constant POP_TAG = "pq-gate/signer-key/v1";
    uint256 public constant MAX_SIGNERS = 16;
    uint256 public constant MAX_CALLS = 16;
    /// @notice The last leaves of each key: never used by an ordinary action (R-EXE-8.3).
    uint256 public constant RESERVED_LEAVES = 32;
    /// @notice The last leaves of each key: used only by key-only actions (R-PQO-2).
    uint256 public constant EVICTION_LEAVES = 16;
    /// @notice Gas kept back beyond a call's `minGas` and its 1/63.
    uint256 public constant CALL_RESERVE = 40_000;
    uint256 public constant FINALIZE_WINDOW = 30 days;
    uint256 public constant MIN_DROP_DELAY = 3 days;
    uint256 public constant MIN_HATCH_DELAY = 7 days;
    uint8 public constant OP_PROPOSE_CLASSICAL_REMOVAL = 1;
    uint8 public constant OP_CANCEL_HATCH = 2;

    /// @dev Most bytes of a failed call's return data that `CallFailed` carries.
    uint256 private constant MAX_RETURN_DATA = 256;
    /// @dev Accepted parameter sets (R-LMS-1): LMOTS_SHA256_N32_W4 and LMS_SHA256_M32_H10/H15/H20.
    uint256 private constant OTS_W4 = 3;
    uint256 private constant LMS_H10 = 6;
    uint256 private constant LMS_H20 = 8;

    // ------------------------------------------------------------------ storage (§5.1.3, this exact order)

    /// @dev One signer slot, two storage slots. All zero when the slot is inactive.
    struct Signer {
        bytes16 lmsId; // RFC 8554 identifier I
        uint32 next; // next unused leaf q
        uint8 lmsType; // 6, 7 or 8
        uint8 otsType; // 3
        bytes32 root; // T[1]
    }

    // slot 0
    uint64 public nonce;
    uint8 public threshold;
    uint8 activeCount;
    uint16 public activeSlots; // bit i set = slot i active
    uint32 public dropDelay;
    uint32 public hatchDelay; // set to 0 for ever when classical becomes 0
    bool initialized;
    uint64 public pqNonce; // nonce of executePqOnly only (R-PQO-6)
    // slot 1
    address public classical;
    // slot 2
    address pendingClassical;
    uint40 pendingReadyAt; // 0 = nothing pending
    bool pendingPqOnly; // proposed by executePqOnly
    // slot 3
    bytes32 hatchHash; // keccak256(abi.encode(Call[])) of the pending hatch, 0 = none
    // slot 4
    uint40 hatchReadyAt;
    uint40 hatchBlockedUntil; // after a veto, no hatchPropose before this time (R-HAT-4)
    // slots 5..36
    Signer[16] signers;
    // slot 37
    mapping(bytes16 => bool) public seenLmsId; // every identifier ever installed in this gate

    // ------------------------------------------------------------------ immutables

    /// @notice The factory that created this logic; the only caller of `initialize`.
    address public immutable FACTORY;
    /// @dev This logic's own address, to refuse calls that do not come through a clone.
    address private immutable SELF = address(this);

    /// @dev R-INI-5: the logic itself can never be initialised.
    constructor() {
        FACTORY = msg.sender;
        initialized = true;
    }

    // ------------------------------------------------------------------ guards

    /// @dev R-INI-7 / R-EXE-1: `NotAClone` on the logic, then `NotInitialized` on a clone the
    ///      factory did not initialise. First checks of every open entry point.
    modifier live() {
        if (address(this) == SELF) revert NotAClone();
        if (!initialized) revert NotInitialized();
        _;
    }

    /// @dev The sender is this gate, which happens only inside the calls of `execute` or
    ///      `hatchExecute`.
    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    // ------------------------------------------------------------------ set-up

    /// @notice Install the settings and the first keys, slot i = `init.lmsKeys[i]` with proof
    ///         `pops[i]`, a signature by that key over `popMessage(i, key)`. Factory only, once.
    /// @dev Order (§6.0): NotAClone, OnlyFactory, AlreadyInitialized, R-INI-2, R-INI-3,
    ///      PopCountMismatch, then R-KEY-1 per slot in slot order. Emits one `SignerSet` per slot,
    ///      then `Initialized`. No call leaves the gate here (only the SHA-256 precompile).
    function initialize(GateInit calldata init, bytes[] calldata pops) external {
        if (address(this) == SELF) revert NotAClone();
        if (msg.sender != FACTORY) revert OnlyFactory();
        if (initialized) revert AlreadyInitialized();

        uint256 n = init.lmsKeys.length;
        if (n == 0) revert BadThreshold();
        if (n > MAX_SIGNERS) revert TooManySigners();
        if (init.threshold == 0 || init.threshold > n) revert BadThreshold();

        if (init.classical == address(this)) revert BadClassical();
        if (
            init.dropDelay < MIN_DROP_DELAY || (init.hatchDelay != 0 && init.hatchDelay < MIN_HATCH_DELAY)
                || (init.classical == address(0) && init.hatchDelay != 0)
        ) revert BadDelay();

        if (pops.length != n) revert PopCountMismatch();

        initialized = true;
        threshold = init.threshold;
        activeCount = uint8(n); // n <= 16
        activeSlots = uint16((uint256(1) << n) - 1); // n <= 16
        dropDelay = init.dropDelay;
        hatchDelay = init.hatchDelay;
        classical = init.classical;

        for (uint256 i; i < n; ++i) {
            _install(uint8(i), init.lmsKeys[i], pops[i]);
        }
        emit Initialized(init.classical, init.threshold, init.dropDelay, init.hatchDelay);
    }

    // ------------------------------------------------------------------ actions

    /// @notice Verify k signatures over `actionMessage(a)`, use the nonce and the leaves, then make
    ///         every call of `a` in order. All or nothing: if any call fails or is starved, the whole
    ///         transaction reverts and no counter moves (R-EXE-11).
    /// @dev Order (§6.0): NotAClone, NotInitialized, NotClassical, Expired, BadNonce, TooManyCalls,
    ///      WrongSignatureCount, slot pass, signature pass, effects, calls. Nonce and leaf counters are
    ///      written before any call (R-EXE-12), so a re-entrant `execute` needs fresh signatures for
    ///      the next nonce.
    /// @param a the action; `a.nonce` must equal `nonce()`, `a.deadline` must not have passed
    /// @param sigs exactly `threshold()` signatures, slots strictly increasing, each slot active
    function execute(Action calldata a, SignerSig[] calldata sigs) external live {
        address c = classical;
        if (c != address(0) && msg.sender != c) revert NotClassical();
        if (block.timestamp > a.deadline) revert Expired(a.deadline);
        uint64 n = nonce;
        if (a.nonce != n) revert BadNonce(n);
        if (a.calls.length > MAX_CALLS) revert TooManyCalls();
        _slotPass(sigs);

        bytes memory m = actionMessage(a);
        (uint8[] memory slots, uint32[] memory leaves) =
            _signaturePass(m, sigs, _keyOnly(a.calls) ? 0 : RESERVED_LEAVES);

        nonce = n + 1;
        emit ActionExecuted(n, sha256(m), slots, leaves);

        _makeCalls(a.calls);
    }

    /// @notice PQ-only operations (§6.4), for k signers without the classical approver, any sender,
    ///         only while a classical approver is set. OP 1 schedules the approver's removal after
    ///         `dropDelay` (R-PQO-3); OP 2 vetoes a pending hatch, or only uses `pqNonce` if none is
    ///         pending (R-PQO-4). Signatures may use reserved leaves below the last
    ///         `EVICTION_LEAVES` (R-PQO-2). Uses `pqNonce`, never `nonce` (R-PQO-6). Makes no call.
    /// @dev Order (§6.0): NotAClone, NotInitialized, NoClassical, UnknownOp, Expired, BadNonce
    ///      (against `pqNonce`), WrongSignatureCount, slot pass, signature pass, effects. The effect's
    ///      own event comes first, then `PqOnlyExecuted` with the `pqNonce` used.
    /// @param op `OP_PROPOSE_CLASSICAL_REMOVAL` (1) or `OP_CANCEL_HATCH` (2)
    /// @param pqNonce_ must equal `pqNonce()`; not shared with `execute` (R-PQO-6)
    /// @param deadline last unix second at which it may execute
    /// @param sigs exactly `threshold()` signatures over `pqOnlyMessage(op, pqNonce_, deadline)`
    function executePqOnly(uint8 op, uint64 pqNonce_, uint64 deadline, SignerSig[] calldata sigs)
        external
        live
    {
        if (classical == address(0)) revert NoClassical();
        if (op != OP_PROPOSE_CLASSICAL_REMOVAL && op != OP_CANCEL_HATCH) revert UnknownOp(op);
        if (block.timestamp > deadline) revert Expired(deadline);
        uint64 n = pqNonce;
        if (pqNonce_ != n) revert BadNonce(n);
        _slotPass(sigs);

        (uint8[] memory slots, uint32[] memory leaves) =
            _signaturePass(pqOnlyMessage(op, pqNonce_, deadline), sigs, EVICTION_LEAVES);

        if (op == OP_PROPOSE_CLASSICAL_REMOVAL) {
            _schedule(address(0), true);
        } else if (hatchHash != 0) {
            _cancelHatch();
        }
        pqNonce = n + 1;
        emit PqOnlyExecuted(n, op, slots, leaves);
    }

    // ------------------------------------------------------------------ signer management (self-calls, §6.5)

    /// @notice Install a key in an inactive slot (R-MGT-1).
    /// @dev Order: OnlySelf, BadSlot, SlotInUse, R-KEY-1.
    /// @param slot 0..15, must be inactive
    /// @param lmsKey RFC 8554 public key, 56 bytes, never installed in this gate before
    /// @param pop signature by that key over `popMessage(slot, lmsKey)`
    function addSigner(uint8 slot, bytes calldata lmsKey, bytes calldata pop) external onlySelf {
        if (slot >= MAX_SIGNERS) revert BadSlot(slot);
        if (_isActive(slot)) revert SlotInUse(slot);
        _install(slot, lmsKey, pop);
        activeSlots |= uint16(1) << slot;
        activeCount += 1;
    }

    /// @notice Replace the key of an active slot (R-MGT-2). The old identifier stays seen for ever.
    /// @dev Order: OnlySelf, BadSlot, SlotEmpty, R-KEY-1.
    function replaceSignerKey(uint8 slot, bytes calldata lmsKey, bytes calldata pop) external onlySelf {
        if (slot >= MAX_SIGNERS) revert BadSlot(slot);
        if (!_isActive(slot)) revert SlotEmpty(slot);
        _install(slot, lmsKey, pop);
    }

    /// @notice Deactivate a slot and clear its key (R-MGT-3). Its identifier stays seen for ever.
    /// @dev Order: OnlySelf, BadSlot, SlotEmpty, BadThreshold (k active slots must remain).
    function removeSigner(uint8 slot) external onlySelf {
        if (slot >= MAX_SIGNERS) revert BadSlot(slot);
        if (!_isActive(slot)) revert SlotEmpty(slot);
        if (activeCount - 1 < threshold) revert BadThreshold();
        bytes16 id = signers[slot].lmsId;
        delete signers[slot];
        activeSlots &= ~(uint16(1) << slot);
        activeCount -= 1;
        emit SignerRemoved(slot, id);
    }

    /// @notice Set k (R-MGT-4): 1 <= k <= number of active slots.
    /// @dev Order: OnlySelf, BadThreshold.
    function setThreshold(uint8 k) external onlySelf {
        if (k == 0 || k > activeCount) revert BadThreshold();
        threshold = k;
        emit ThresholdChanged(k);
    }

    // ------------------------------------------------------------------ classical approver (§6.9)

    /// @notice Schedule a new classical approver, or 0 to drop the classical side, after
    ///         `dropDelay` (R-CLS-1). Replaces any pending change. Self-call only, so in phase 1 the
    ///         approver and k signers both approved it.
    /// @dev Order: OnlySelf, BadClassical (the gate as its own approver would make `execute`
    ///      unreachable).
    function scheduleClassicalChange(address newClassical) external onlySelf {
        if (newClassical == address(this)) revert BadClassical();
        _schedule(newClassical, false);
    }

    /// @notice Drop the pending classical change, a PQ-only removal included (R-CLS-4). By the
    ///         classical approver directly, or by the gate itself.
    /// @dev Order: NotAClone, NotInitialized, NotClassical (sender neither `classical` nor the
    ///      gate), NothingPending.
    function cancelClassicalChange() external live {
        if (msg.sender != classical && msg.sender != address(this)) revert NotClassical();
        if (pendingReadyAt == 0) revert NothingPending();
        _clearPending();
        emit ClassicalChangeCancelled(msg.sender);
    }

    /// @notice Apply the pending classical change once ready and not stale; anyone may call
    ///         (R-CLS-3). Clears any pending hatch. A new value of 0 ends the hatch for ever
    ///         (`hatchDelay = 0`, R-CLS-5).
    /// @dev Order: NotAClone, NotInitialized, NothingPending, NotReady, PendingExpired. A pending
    ///      hatch is cleared without `HatchCancelled` and without a cooldown (R-CLS-3 names only
    ///      `ClassicalChanged`).
    function applyClassicalChange() external live {
        uint40 readyAt = pendingReadyAt;
        if (readyAt == 0) revert NothingPending();
        if (block.timestamp < readyAt) revert NotReady(readyAt);
        if (block.timestamp > uint256(readyAt) + FINALIZE_WINDOW) revert PendingExpired();

        address previous = classical;
        address current = pendingClassical;
        classical = current;
        _clearPending();
        hatchHash = 0;
        hatchReadyAt = 0;
        if (current == address(0)) hatchDelay = 0;
        emit ClassicalChanged(previous, current);
    }

    // ------------------------------------------------------------------ hatch (§6.9, phase 1 only)

    /// @notice Veto the pending hatch from inside an executed action (R-HAT-4); starts the cooldown.
    /// @dev Order: OnlySelf, NothingPending.
    function cancelHatch() external onlySelf {
        if (hatchHash == 0) revert NothingPending();
        _cancelHatch();
    }

    /// @notice The classical approver proposes calls the gate makes after `hatchDelay` without any
    ///         LMS signature (R-HAT-1). Replaces any pending hatch and restarts its clock. k signers
    ///         can veto it before it runs (OP 2).
    /// @dev Order: NotAClone, NotInitialized, NotClassical, HatchDisabled, HatchBlocked,
    ///      TooManyCalls. With no classical approver no sender matches, so `NotClassical`.
    function hatchPropose(Call[] calldata calls) external live {
        if (msg.sender != classical) revert NotClassical();
        uint32 delay = hatchDelay;
        if (delay == 0) revert HatchDisabled();
        uint40 blockedUntil = hatchBlockedUntil;
        if (block.timestamp < blockedUntil) revert HatchBlocked(blockedUntil);
        if (calls.length > MAX_CALLS) revert TooManyCalls();

        bytes32 callsHash = keccak256(abi.encode(calls));
        uint40 readyAt = uint40(block.timestamp + delay);
        hatchHash = callsHash;
        hatchReadyAt = readyAt;
        emit HatchProposed(callsHash, readyAt);
    }

    /// @notice Make the calls of the pending hatch once ready and not stale (R-HAT-2). They run as
    ///         the gate, self-calls included, so an executed hatch takes the whole gate (R-HAT-3).
    ///         All or nothing, as `execute`'s calls.
    /// @dev Order: NotAClone, NotInitialized, NotClassical, NothingPending, HatchMismatch, NotReady,
    ///      PendingExpired, then per call InsufficientGas, NoCodeAtTarget, CallFailed. The hatch is
    ///      cleared before the first call; `HatchExecuted` is emitted after the calls, as R-HAT-2
    ///      lists it.
    function hatchExecute(Call[] calldata calls) external live {
        if (msg.sender != classical) revert NotClassical();
        bytes32 callsHash = hatchHash;
        if (callsHash == 0) revert NothingPending();
        if (keccak256(abi.encode(calls)) != callsHash) revert HatchMismatch();
        uint40 readyAt = hatchReadyAt;
        if (block.timestamp < readyAt) revert NotReady(readyAt);
        if (block.timestamp > uint256(readyAt) + FINALIZE_WINDOW) revert PendingExpired();

        hatchHash = 0;
        hatchReadyAt = 0;
        _makeCalls(calls);
        emit HatchExecuted(callsHash);
    }

    // ------------------------------------------------------------------ views

    /// @notice The bytes every signer of `execute` signs, unhashed (§5.1.4). Carries the gate's
    ///         current `classical`, so a bundle signed for one approver cannot run under another or
    ///         after the approver is dropped.
    function actionMessage(Action calldata a) public view returns (bytes memory) {
        return abi.encode(ACTION_TAG, block.chainid, address(this), classical, a.nonce, a.deadline, a.calls);
    }

    /// @notice The bytes every signer of `executePqOnly` signs, unhashed (§5.1.4).
    function pqOnlyMessage(uint8 op, uint64 pqNonce_, uint64 deadline) public view returns (bytes memory) {
        return abi.encode(PQONLY_TAG, block.chainid, address(this), op, pqNonce_, deadline);
    }

    /// @notice The bytes a new key signs to prove it can sign for `slot` of this gate (§5.1.4).
    function popMessage(uint8 slot, bytes calldata lmsKey) public view returns (bytes memory) {
        return abi.encode(POP_TAG, block.chainid, address(this), slot, lmsKey);
    }

    /// @notice State of one slot; all zero for an inactive slot. Reverts `BadSlot` if slot >= 16.
    function signer(uint8 slot)
        external
        view
        returns (bool active, bytes16 lmsId, uint32 next, uint8 lmsType, uint8 otsType, bytes32 root)
    {
        if (slot >= MAX_SIGNERS) revert BadSlot(slot);
        Signer storage s = signers[slot];
        return (_isActive(slot), s.lmsId, s.next, s.lmsType, s.otsType, s.root);
    }

    /// @notice Leaves the slot's key has not used, 2^h - next (reserved leaves included); 0 if the
    ///         slot is inactive. Reverts `BadSlot` if slot >= 16.
    function leavesLeft(uint8 slot) external view returns (uint256) {
        if (slot >= MAX_SIGNERS) revert BadSlot(slot);
        if (!_isActive(slot)) return 0;
        Signer storage s = signers[slot];
        return (uint256(1) << LMS.height(s.lmsType)) - s.next;
    }

    /// @notice The pending classical change, if any (readyAt 0 = none).
    function pending() external view returns (address newClassical, uint40 readyAt, bool pqOnly) {
        return (pendingClassical, pendingReadyAt, pendingPqOnly);
    }

    /// @notice The pending hatch (callsHash 0 = none) and the end of the veto cooldown.
    function hatch() external view returns (bytes32 callsHash, uint40 readyAt, uint40 blockedUntil) {
        return (hatchHash, hatchReadyAt, hatchBlockedUntil);
    }

    // ------------------------------------------------------------------ internals

    /// @dev Pending classical change = (newClassical, now + dropDelay, pqOnly), replacing any
    ///      pending one (R-CLS-1, R-PQO-3).
    function _schedule(address newClassical, bool pqOnly) private {
        uint40 readyAt = uint40(block.timestamp + dropDelay);
        pendingClassical = newClassical;
        pendingReadyAt = readyAt;
        pendingPqOnly = pqOnly;
        emit ClassicalChangeScheduled(newClassical, readyAt, pqOnly);
    }

    function _clearPending() private {
        pendingClassical = address(0);
        pendingReadyAt = 0;
        pendingPqOnly = false;
    }

    /// @dev R-HAT-4: clear the pending hatch and block a new proposal for one hatch delay. The
    ///      caller has checked that a hatch is pending.
    function _cancelHatch() private {
        uint40 blockedUntil = uint40(block.timestamp + hatchDelay);
        hatchHash = 0;
        hatchReadyAt = 0;
        hatchBlockedUntil = blockedUntil;
        emit HatchCancelled(blockedUntil);
    }

    function _isActive(uint8 slot) private view returns (bool) {
        return (activeSlots >> slot) & 1 == 1;
    }

    /// @dev R-KEY-1: parse, R-LMS-1, never seen before, pop verifies against the key's own root
    ///      over `popMessage(slot, lmsKey)`, then `ReservedLeaf` unless the pop's leaf q is below
    ///      2^h - RESERVED_LEAVES (R-INI-4; as `pqsign` R-LEAF-T item 4). The slot's counter
    ///      starts after the pop's leaf.
    ///      Does not touch the active bit or `activeCount`.
    ///      The key fields are written before the pop is checked (fewer stack variables); a failing
    ///      check reverts the whole transaction, so no half-installed key can remain.
    function _install(uint8 slot, bytes calldata lmsKey, bytes calldata pop) private {
        Signer storage s = signers[slot];
        _writeKey(s, lmsKey);
        (bytes32 candidate, uint256 q) =
            LMS.candidateRoot(s.lmsId, s.lmsType, s.otsType, popMessage(slot, lmsKey), pop);
        if (candidate != s.root) revert InvalidSignature(slot);
        if (q >= (uint256(1) << LMS.height(s.lmsType)) - RESERVED_LEAVES) revert ReservedLeaf(slot);

        uint32 next = uint32(q + 1); // q < 2^20: LMS.candidateRoot checked q < 2^h
        s.next = next;
        seenLmsId[s.lmsId] = true;
        emit SignerSet(slot, s.lmsId, lmsKey, next);
    }

    /// @dev R-KEY-1 steps 1 and 2: parse (`BadLmsPublicKey`), R-LMS-1 (`ParamSetNotAllowed`), never
    ///      installed in this gate (`LmsKeyAlreadySeen`). Writes identifier, typecodes and root.
    function _writeKey(Signer storage s, bytes calldata lmsKey) private {
        (uint256 lmsType, uint256 otsType, bytes16 id, bytes32 root) = LMS.parsePublicKey(lmsKey);
        if (otsType != OTS_W4 || lmsType < LMS_H10 || lmsType > LMS_H20) {
            revert ParamSetNotAllowed(lmsType, otsType);
        }
        if (seenLmsId[id]) revert LmsKeyAlreadySeen(id);
        s.lmsId = id;
        s.lmsType = uint8(lmsType);
        s.otsType = uint8(otsType);
        s.root = root;
    }

    /// @dev R-EXE-6, over the whole array before any signature work: exactly k signatures; then for
    ///      each, `SlotsNotAscending` unless above the previous slot (this is the duplicate check),
    ///      then `InactiveSlot` unless below 16 and active.
    function _slotPass(SignerSig[] calldata sigs) private view {
        uint256 k = threshold;
        if (sigs.length != k) revert WrongSignatureCount(k);
        uint256 active = activeSlots;
        uint256 previous;
        for (uint256 i; i < k; ++i) {
            uint8 slot = sigs[i].slot;
            if (i > 0 && slot <= previous) revert SlotsNotAscending();
            if (slot >= MAX_SIGNERS || (active >> slot) & 1 == 0) revert InactiveSlot(slot);
            previous = slot;
        }
    }

    /// @dev R-EXE-7: true iff there is at least one call and every call is a call to this gate with
    ///      no value and the selector of `addSigner`, `replaceSignerKey`, `removeSigner`,
    ///      `setThreshold` or `cancelClassicalChange`. Only such an action may use the last
    ///      `EVICTION_LEAVES`.
    function _keyOnly(Call[] calldata calls) private view returns (bool) {
        uint256 n = calls.length;
        if (n == 0) return false;
        for (uint256 i; i < n; ++i) {
            Call calldata c = calls[i];
            if (c.target != address(this) || c.value != 0 || c.data.length < 4) return false;
            bytes4 sel = bytes4(c.data[:4]);
            if (
                sel != IPQGate.addSigner.selector && sel != IPQGate.replaceSignerKey.selector
                    && sel != IPQGate.removeSigner.selector && sel != IPQGate.setThreshold.selector
                    && sel != IPQGate.cancelClassicalChange.selector
            ) return false;
        }
        return true;
    }

    /// @dev R-EXE-8, in array order. Slots were checked by `_slotPass` (active, below 16). Per
    ///      signature: `BadLmsSignature` if under 4 bytes; `LeafAlreadyUsed` if q is below the slot's
    ///      counter; `ReservedLeaf` if q is in the last `tail` leaves of that slot's own tree
    ///      (`RESERVED_LEAVES` for an ordinary action, `EVICTION_LEAVES` for a PQ-only operation, 0 for
    ///      a key-only action); then `LMS.candidateRoot` (length, typecodes, q < 2^h) and
    ///      `InvalidSignature` unless it leads to the slot's root; then the counter moves to q + 1.
    ///      Ascending slots mean no slot is visited twice.
    /// @return slots the slot of each signature
    /// @return leaves the leaf q each signature used
    function _signaturePass(bytes memory m, SignerSig[] calldata sigs, uint256 tail)
        private
        returns (uint8[] memory slots, uint32[] memory leaves)
    {
        uint256 k = sigs.length;
        slots = new uint8[](k);
        leaves = new uint32[](k);
        for (uint256 i; i < k; ++i) {
            uint8 slot = sigs[i].slot;
            slots[i] = slot;
            leaves[i] = _useLeaf(m, slot, sigs[i].lmsSig, tail);
        }
    }

    /// @dev R-EXE-8 steps 1 to 5 for one signature of an active slot. Returns the leaf q it used.
    function _useLeaf(bytes memory m, uint8 slot, bytes calldata sig, uint256 tail) private returns (uint32 q) {
        if (sig.length < 4) revert BadLmsSignature();
        q = uint32(bytes4(sig[0:4]));

        Signer storage s = signers[slot];
        uint32 next = s.next;
        if (q < next) revert LeafAlreadyUsed(slot, next);
        uint256 lmsType = s.lmsType;
        if (tail != 0 && q >= (uint256(1) << LMS.height(lmsType)) - tail) {
            revert ReservedLeaf(slot);
        }
        (bytes32 candidate,) = LMS.candidateRoot(s.lmsId, lmsType, s.otsType, m, sig);
        if (candidate != s.root) revert InvalidSignature(slot);

        s.next = q + 1; // q < 2^h <= 2^20
    }

    /// @dev R-EXE-10/11. Before each call, at least `minGas + minGas / 63 + CALL_RESERVE` must be
    ///      left, so the callee gets at least `minGas` whatever the CALL itself costs (63/64 rule);
    ///      a `minGas` too large to add up is starved too. Then a call with data to an address
    ///      with no code reverts with `NoCodeAtTarget(i)`: it would succeed and run nothing (F2-1).
    ///      Checked when call i is reached, so a target an earlier call created passes; a
    ///      value-only call (empty data) is not checked. A failed call reverts the whole
    ///      transaction with `CallFailed(i, first 256 bytes of what it returned)`; copying at most
    ///      256 bytes keeps a huge revert blob from making this transaction run out of gas.
    function _makeCalls(Call[] calldata calls) private {
        uint256 n = calls.length;
        for (uint256 i; i < n; ++i) {
            Call calldata c = calls[i];
            // R-EXE-12a: copy first, so memory growth cannot eat into minGas after the check.
            bytes memory data = c.data;
            uint256 minGas = c.minGas;
            if (minGas > type(uint128).max || gasleft() < minGas + minGas / 63 + CALL_RESERVE) {
                revert InsufficientGas(i);
            }
            address target = c.target;
            if (data.length != 0 && target.code.length == 0) revert NoCodeAtTarget(i);
            uint256 value = c.value;
            bool ok;
            assembly ("memory-safe") {
                ok := call(gas(), target, value, add(data, 0x20), mload(data), 0, 0)
            }
            if (!ok) {
                bytes memory ret;
                assembly ("memory-safe") {
                    let size := returndatasize()
                    if gt(size, MAX_RETURN_DATA) { size := MAX_RETURN_DATA }
                    ret := mload(0x40)
                    mstore(ret, size)
                    returndatacopy(add(ret, 0x20), 0, size)
                    mstore(0x40, add(add(ret, 0x20), and(add(size, 31), not(31))))
                }
                revert CallFailed(i, ret);
            }
        }
    }
}

/// @title Factory of post-quantum gates (§5.1.7)
/// @notice Creates the logic once, then EIP-1167 clones of it. A gate's address is the CREATE2
///         address for salt `keccak256(abi.encode(salt, init))` and the EIP-1167 creation code for
///         `LOGIC`, so it commits to every init value: anyone may deploy a predicted address and gets
///         exactly the gate that was predicted. `deploy` initialises the clone in the same
///         transaction, so nobody else can initialise it.
/// @dev DEPLOY THIS FACTORY THROUGH THE KEYLESS DETERMINISTIC DEPLOYER
///      (0x4e59b44847b379578588920cA78FbF26c0B4956C) with salt "pq-gate/factory/v1" right-padded
///      with zeros to 32 bytes, so the factory and its logic have the same address on every chain.
contract PQGateFactory is IPQGateFactory {
    /// @notice The logic every gate of this factory forwards to. Created in the constructor.
    IPQGate public immutable LOGIC;

    /// @dev CREATE2 failed: the predicted gate already exists.
    error DeployFailed();

    constructor() {
        LOGIC = new PQGate();
    }

    /// @inheritdoc IPQGateFactory
    function predict(IPQGate.GateInit calldata init, bytes32 salt) external view returns (address) {
        bytes32 codeHash = keccak256(_cloneCode());
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(init, salt), codeHash))))
        );
    }

    /// @inheritdoc IPQGateFactory
    function deploy(IPQGate.GateInit calldata init, bytes32 salt, bytes[] calldata pops)
        external
        returns (address gate)
    {
        bytes memory code = _cloneCode();
        bytes32 s = _salt(init, salt);
        assembly ("memory-safe") {
            gate := create2(0, add(code, 0x20), mload(code), s)
        }
        if (gate == address(0)) revert DeployFailed();
        IPQGate(gate).initialize(init, pops);
        emit GateDeployed(gate, salt);
    }

    function _salt(IPQGate.GateInit calldata init, bytes32 salt) private pure returns (bytes32) {
        return keccak256(abi.encode(salt, init));
    }

    /// @dev EIP-1167 creation code (55 bytes) for a minimal proxy to `LOGIC`.
    function _cloneCode() private view returns (bytes memory) {
        return abi.encodePacked(
            hex"3d602d80600a3d3981f3363d3d373d3d3d363d73", address(LOGIC), hex"5af43d82803e903d91602b57fd5bf3"
        );
    }
}
