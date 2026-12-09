// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title Post-quantum gate: interface
/// @notice A gate holds one admin right of a project and makes a call only after k valid LMS
///         (RFC 8554) signatures from distinct active signer slots over the exact action message,
///         with the classical approver (the project's existing multisig) as sender while one is set.
///         Section numbers (§5.1 types, functions, events, errors; §6 rules; §6.0 the order of checks
///         that decides which error a caller sees) refer to the gate's design document, which is not
///         published (README.md, "Labels in the code").
/// @dev Constants live in `PQGate` (an interface cannot hold them). The eight getters below are
///      generated in `PQGate` from its public storage variables (§5.1.3).
interface IPQGate {
    // ------------------------------------------------------------------ types (§5.1.1)

    struct Call {
        address target;
        uint256 value; // wei; the gate takes no ether, so non-zero only if ether was forced on it
        bytes data; // calldata, signed whole
        uint256 minGas; // gas the callee must be able to get (R-EXE-10)
    }

    struct Action {
        uint64 nonce; // must equal the gate's nonce
        uint64 deadline; // last unix second at which it may execute
        Call[] calls; // 0 to 16 calls; 0 = a no-op that only uses the nonce
    }

    struct SignerSig {
        uint8 slot; // signer slot 0..15; strictly increasing across the array
        bytes lmsSig; // raw RFC 8554 LMS signature (not HSS), q in its first 4 bytes
    }

    struct GateInit {
        address classical; // classical approver; 0 = PQ-only from the start
        uint8 threshold; // k, 1..n
        uint32 dropDelay; // seconds; delay of every classical change
        uint32 hatchDelay; // seconds; 0 = no hatch
        bytes[] lmsKeys; // n keys, slot i = lmsKeys[i]; 56 bytes each (RFC 8554 public key)
    }

    // ------------------------------------------------------------------ events (§5.1.5)

    event Initialized(address classical, uint8 threshold, uint32 dropDelay, uint32 hatchDelay);
    event SignerSet(uint8 indexed slot, bytes16 lmsId, bytes lmsKey, uint32 firstLeaf);
    event SignerRemoved(uint8 indexed slot, bytes16 lmsId);
    event ThresholdChanged(uint8 threshold);
    event ActionExecuted(uint64 indexed nonce, bytes32 fingerprint, uint8[] slots, uint32[] leaves);
    event PqOnlyExecuted(uint64 indexed nonce, uint8 op, uint8[] slots, uint32[] leaves);
    event ClassicalChangeScheduled(address newClassical, uint40 readyAt, bool pqOnly);
    event ClassicalChangeCancelled(address by);
    event ClassicalChanged(address previous, address current);
    event HatchProposed(bytes32 callsHash, uint40 readyAt);
    event HatchCancelled(uint40 blockedUntil);
    event HatchExecuted(bytes32 callsHash);

    // ------------------------------------------------------------------ errors (§5.1.6)

    error NotAClone();
    error OnlyFactory();
    error AlreadyInitialized();
    error OnlySelf();
    error NotClassical();
    error NoClassical();
    error Expired(uint64 deadline);
    error BadNonce(uint64 expected);
    error WrongSignatureCount(uint256 expected);
    error SlotsNotAscending();
    error InactiveSlot(uint8 slot);
    error LeafAlreadyUsed(uint8 slot, uint32 next);
    error ReservedLeaf(uint8 slot);
    error InvalidSignature(uint8 slot);
    error ParamSetNotAllowed(uint256 lmsType, uint256 otsType);
    error LmsKeyAlreadySeen(bytes16 lmsId);
    error SlotInUse(uint8 slot);
    error SlotEmpty(uint8 slot);
    error BadThreshold();
    error TooManySigners();
    error TooManyCalls();
    error InsufficientGas(uint256 callIndex);
    error NoCodeAtTarget(uint256 callIndex); // R-EXE-10: non-empty data to an address with no code
    error CallFailed(uint256 callIndex, bytes returnData); // first 256 bytes
    error NothingPending();
    error NotReady(uint40 readyAt);
    error PendingExpired();
    error HatchDisabled();
    error HatchMismatch();
    error BadDelay();
    error UnknownOp(uint8 op);
    error NotInitialized(); // R-INI-7
    error BadSlot(uint8 slot); // slot >= 16 in a self-call or view
    error BadClassical(); // classical approver set to the gate itself
    error HatchBlocked(uint40 until); // R-HAT-4
    error PopCountMismatch(); // pops.length != lmsKeys.length
    // the three of LMS.sol, same selectors
    error BadLmsSignature();
    error BadLmsPublicKey();
    error Sha256Failed();

    // ------------------------------------------------------------------ set-up (factory only, once per clone)

    /// @notice Install the first keys and settings (§6.1, R-KEY-1 per slot).
    function initialize(GateInit calldata init, bytes[] calldata pops) external;

    // ------------------------------------------------------------------ actions

    /// @notice Make the action's calls after k valid signatures over `actionMessage(a)` (§6.3).
    function execute(Action calldata a, SignerSig[] calldata sigs) external;

    /// @notice OP 1 (propose removal of the classical approver) or OP 2 (cancel the hatch) (§6.4).
    ///         Uses `pqNonce`, never `nonce` (R-PQO-6).
    function executePqOnly(uint8 op, uint64 pqNonce, uint64 deadline, SignerSig[] calldata sigs) external;

    // ------------------------------------------------------------------ self-calls only (inside an executed action)

    function addSigner(uint8 slot, bytes calldata lmsKey, bytes calldata pop) external;
    function replaceSignerKey(uint8 slot, bytes calldata lmsKey, bytes calldata pop) external;
    function removeSigner(uint8 slot) external;
    function setThreshold(uint8 k) external;
    /// @param newClassical 0 = drop the classical side
    function scheduleClassicalChange(address newClassical) external;
    /// @notice Also callable by `classical` directly.
    function cancelClassicalChange() external;
    function cancelHatch() external;

    // ------------------------------------------------------------------ open after a delay

    function applyClassicalChange() external;

    // ------------------------------------------------------------------ classical approver only

    function hatchPropose(Call[] calldata calls) external;
    function hatchExecute(Call[] calldata calls) external;

    // ------------------------------------------------------------------ getters (public storage of PQGate)

    function nonce() external view returns (uint64);
    function pqNonce() external view returns (uint64);
    function threshold() external view returns (uint8);
    function activeSlots() external view returns (uint16);
    function classical() external view returns (address);
    function dropDelay() external view returns (uint32);
    function hatchDelay() external view returns (uint32);
    function seenLmsId(bytes16 id) external view returns (bool);

    // ------------------------------------------------------------------ other views

    function actionMessage(Action calldata a) external view returns (bytes memory);
    function pqOnlyMessage(uint8 op, uint64 pqNonce, uint64 deadline) external view returns (bytes memory);
    function popMessage(uint8 slot, bytes calldata lmsKey) external view returns (bytes memory);
    /// @dev Reverts `BadSlot` if slot >= 16.
    function signer(uint8 slot)
        external
        view
        returns (bool active, bytes16 lmsId, uint32 next, uint8 lmsType, uint8 otsType, bytes32 root);
    /// @return 2^h - next, 0 if inactive. Reverts `BadSlot` if slot >= 16.
    function leavesLeft(uint8 slot) external view returns (uint256);
    function pending() external view returns (address newClassical, uint40 readyAt, bool pqOnly);
    function hatch() external view returns (bytes32 callsHash, uint40 readyAt, uint40 blockedUntil);
}

/// @title Factory of post-quantum gates (§5.1.7)
/// @notice Makes EIP-1167 clones of `LOGIC` at CREATE2 addresses that commit to every init value,
///         and initialises each in the same transaction.
interface IPQGateFactory {
    event GateDeployed(address indexed gate, bytes32 salt);

    /// @notice The logic every gate of this factory forwards to. Created in the factory's constructor.
    // forge-lint: disable-next-line(mixed-case-function)
    function LOGIC() external view returns (IPQGate);

    /// @notice Address `deploy` gives for these arguments on this chain.
    function predict(IPQGate.GateInit calldata init, bytes32 salt) external view returns (address);

    /// @notice Create the clone and call its `initialize(init, pops)`. Anyone may call this.
    function deploy(IPQGate.GateInit calldata init, bytes32 salt, bytes[] calldata pops)
        external
        returns (address gate);
}
