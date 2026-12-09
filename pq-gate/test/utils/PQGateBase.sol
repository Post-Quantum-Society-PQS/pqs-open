// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {GateKeys} from "./GateKeys.sol";
import {LmsSigner} from "./LmsSigner.sol";
import {LMSReference as Ref} from "lms-verifier/src/LMSReference.sol";
import {IPQGate, IPQGateFactory} from "../../src/IPQGate.sol";

/// @dev GV-30: the getter `pqNonce()` of design §5.1.4, read through its own interface so these tests
///      compile against the gate as built (which lacks it) and against `IPQGate`.
interface IPQNonce {
    function pqNonce() external view returns (uint64);
}

/// @notice Call targets and helpers of test/PQGate.t.sol (GV-03), split out only for length.
/// Written by an AI agent from §5.1 of the gate's design document, which is not published
/// (README.md, "Labels in the code"), and from IPQGate.sol; that agent did not read the gate's source.

contract Target {
    uint256 public count;
    uint256 public last;
    address public lastSender;

    function poke(uint256 x) external payable {
        count++;
        last = x;
        lastSender = msg.sender;
    }
}

contract Reverter {
    function fail() external pure {
        revert("nope");
    }

    /// @dev 1 MB of revert data; its first 512 bytes are a known pattern.
    function big() external pure {
        assembly {
            for { let i := 0 } lt(i, 512) { i := add(i, 32) } {
                mstore(i, add(0x1111111111111111111111111111111111111111111111111111111111111111, i))
            }
            revert(0, 0x100000)
        }
    }
}

contract Writer {
    uint256 public x;
    uint256 public y;

    function write(uint256 v) external {
        x = v;
        y = v;
    }
}

/// @dev Records the gas it gets on entry (any calldata goes to the fallback).
contract GasProbe {
    uint256 public seen;

    fallback() external {
        assembly {
            sstore(0, gas())
        }
    }
}

/// @dev A call target that calls the gate back with up to two stored payloads.
contract Reenter {
    address public gate;
    bytes public p1;
    bytes public p2;
    uint256 public count;
    bool public ok1;
    bool public ok2;
    bytes public r1;
    bytes public r2;

    function set(address g, bytes calldata a, bytes calldata b) external {
        gate = g;
        p1 = a;
        p2 = b;
    }

    function go() external {
        count++;
        (bool o, bytes memory r) = gate.call(p1);
        ok1 = o;
        r1 = r;
        if (p2.length != 0) {
            (o, r) = gate.call(p2);
            ok2 = o;
            r2 = r;
        }
    }
}

/// @notice Gate helpers: messages per §5.1.4 with abi.encode, deployment through the factory with
///         real proofs of possession, signatures from GateKeys' H10 TEST keys.
abstract contract PQGateBase is GateKeys {
    // ---------------------------------------------------------------- design values (§5.1.2)
    bytes32 internal constant ACTION_TAG = "pq-gate/action/v1";
    bytes32 internal constant PQONLY_TAG = "pq-gate/pq-only/v1";
    bytes32 internal constant POP_TAG = "pq-gate/signer-key/v1";
    uint32 internal constant RESERVED_H10 = 992; // 2^10 - RESERVED_LEAVES
    uint32 internal constant EVICTION_H10 = 1008; // 2^10 - EVICTION_LEAVES (GV-30, R-PQO-2)
    uint32 internal constant H15_LEAVES = 1 << 15;
    uint256 internal constant H15_KEY = 100; // key index >= 100: sparse H15 test key number (index - 100)
    uint256 internal constant FINALIZE_WINDOW = 30 days;
    uint32 internal constant DROP = 14 days;
    uint32 internal constant HATCH = 30 days;
    uint256 internal constant HUGE_MIN_GAS = (1 << 128) + 1; // R-EXE-12a: refused with InsufficientGas
    uint256 internal constant SIGNERS_SLOT = 5; // §5.1.3: Signer[16] from slot 5, 2 slots each
    uint256 internal constant SEEN_SLOT = 37;

    IPQGateFactory internal factory;
    address internal safe;
    address internal outsider;
    Target internal target;
    Reverter internal reverter;
    uint256 internal saltCounter;
    IPQGate internal logic;
    IPQGate internal rawClone; // an EIP-1167 clone made without the factory (never initialised)

    mapping(uint256 => bytes) internal keyCache;
    mapping(address => mapping(uint8 => uint256)) internal keyOf; // key index + 1; 0 = slot index

    function setUp() public virtual {
        factory = IPQGateFactory(deployCode("PQGate.sol:PQGateFactory"));
        safe = makeAddr("safe");
        outsider = makeAddr("outsider");
        target = new Target();
        reverter = new Reverter();
        vm.warp(1_800_000_000);
        logic = factory.LOGIC();
        rawClone = IPQGate(_rawClone());
    }

    // =================================================================== helpers: keys and messages

    function _key(uint256 i) internal returns (bytes memory k) {
        k = keyCache[i];
        if (k.length == 0) {
            k = i >= H15_KEY ? _h15Key(i - H15_KEY) : gateKey(i);
            keyCache[i] = k;
        }
    }

    /// @notice LMS signature of `m` at leaf q by test key i (H10 fixture key, or sparse H15 key).
    function _signKey(uint256 i, uint32 q, bytes memory m) internal view returns (bytes memory) {
        return i >= H15_KEY ? _h15Sign(i - H15_KEY, q, m) : gateSign(i, q, m);
    }

    // ------------------------------------------------- sparse H15 TEST keys (GV-30, AT-38)
    // An LMS_SHA256_M32_H15 / LMOTS W4 key whose tree has real one-time keys only at the leaves the
    // tests sign with (`_h15Leaves`) and a filler hash for every subtree without one.
    // To the verifier it is an ordinary H15 key. TEST VALUES ONLY.

    mapping(uint256 => mapping(uint32 => bytes32)) internal h15K; // OTS public key of each real leaf
    mapping(uint256 => bytes32) internal h15Root;

    function _h15Leaves() internal pure returns (uint32[10] memory) {
        // 0 pop; 1..2 ordinary; 2^15-33, -32 ordinary ceiling; -17, -16 PQ-only ceiling; -15, -2, -1 last 16
        return [uint32(0), 1, 2, 32_735, 32_736, 32_751, 32_752, 32_753, 32_766, 32_767];
    }

    function _h15Seed(uint256 j) internal pure returns (bytes32) {
        return keccak256(abi.encode("pq-gate GV-30 sparse H15 TEST key, secret is public", j));
    }

    function _h15Id(uint256 j) internal pure returns (bytes16) {
        return bytes16(keccak256(abi.encode("pq-gate GV-30 sparse H15 TEST id", j)));
    }

    function _h15Key(uint256 j) internal returns (bytes memory) {
        if (h15Root[j] == 0) {
            uint32[10] memory L = _h15Leaves();
            for (uint256 i; i < L.length; ++i) {
                h15K[j][L[i]] = LmsSigner.otsPublicKey(_h15Seed(j), _h15Id(j), L[i], 3);
            }
            h15Root[j] = _h15Node(j, 1);
        }
        return LmsSigner.publicKey(7, 3, _h15Id(j), h15Root[j]);
    }

    /// @dev RFC 8554 node r of sparse key j (T[1] root, T[2^15 + q] leaf q).
    function _h15Node(uint256 j, uint256 r) internal view returns (bytes32) {
        uint256 d;
        while ((r >> (d + 1)) != 0) ++d;
        uint256 span = uint256(1) << (15 - d);
        uint256 lo = r * span - H15_LEAVES;
        uint32[10] memory L = _h15Leaves();
        bool real;
        for (uint256 i; i < L.length; ++i) {
            if (L[i] >= lo && L[i] < lo + span) real = true;
        }
        if (!real) return keccak256(abi.encode("filler", j, r));
        if (r >= H15_LEAVES) return Ref.leafHash(_h15Id(j), r, h15K[j][uint32(r - H15_LEAVES)]);
        return Ref.interiorHash(_h15Id(j), r, _h15Node(j, 2 * r), _h15Node(j, 2 * r + 1));
    }

    function _h15Sign(uint256 j, uint32 q, bytes memory m) internal view returns (bytes memory) {
        require(h15K[j][q] != 0, "sparse H15: not a real leaf (or key not built)");
        bytes memory path_;
        for (uint256 node = H15_LEAVES + q; node > 1; node >>= 1) {
            path_ = bytes.concat(path_, _h15Node(j, node ^ 1));
        }
        bytes32 seed = _h15Seed(j);
        return LmsSigner.sign(seed, _h15Id(j), q, 7, 3, sha256(abi.encodePacked(seed, q, m)), m, path_);
    }

    function _idOf(bytes memory key) internal pure returns (bytes16) {
        bytes32 w;
        assembly {
            w := mload(add(key, 40))
        }
        return bytes16(w);
    }

    function _rootOf(bytes memory key) internal pure returns (bytes32 r) {
        assembly {
            r := mload(add(key, 56))
        }
    }

    function _id(uint256 i) internal returns (bytes16) {
        return _idOf(_key(i));
    }

    /// @dev A 56-byte key with the given typecodes and the identifier and root of test key i.
    function _keyWithTypes(uint256 i, uint32 lmsType, uint32 otsType) internal returns (bytes memory) {
        bytes memory k = _key(i);
        return abi.encodePacked(lmsType, otsType, _idOf(k), _rootOf(k));
    }

    function _actionMessage(address gate, address classical, IPQGate.Action memory a)
        internal
        view
        returns (bytes memory)
    {
        return abi.encode(ACTION_TAG, block.chainid, gate, classical, a.nonce, a.deadline, a.calls);
    }

    function _actionMessage(IPQGate g, IPQGate.Action memory a) internal view returns (bytes memory) {
        return _actionMessage(address(g), g.classical(), a);
    }

    function _pqOnlyMessage(address gate, uint8 op, uint64 nonce_, uint64 deadline) internal view returns (bytes memory) {
        return abi.encode(PQONLY_TAG, block.chainid, gate, op, nonce_, deadline);
    }

    function _popMessage(address gate, uint8 slot, bytes memory lmsKey) internal view returns (bytes memory) {
        return abi.encode(POP_TAG, block.chainid, gate, slot, lmsKey);
    }

    function _pop(address gate, uint8 slot, uint256 keyIdx, uint32 leaf) internal returns (bytes memory) {
        return _signKey(keyIdx, leaf, _popMessage(gate, slot, _key(keyIdx)));
    }

    function _keyIdx(IPQGate g, uint8 slot) internal view returns (uint256) {
        uint256 k = keyOf[address(g)][slot];
        return k == 0 ? slot : k - 1;
    }

    /// @notice LMS signatures of `m` by the keys of `slots` at `leaves` (plan's helper).
    function _sigs(IPQGate g, bytes memory m, uint8[] memory slots, uint32[] memory leaves)
        internal
        view
        returns (IPQGate.SignerSig[] memory s)
    {
        s = new IPQGate.SignerSig[](slots.length);
        for (uint256 i; i < slots.length; ++i) {
            s[i] = IPQGate.SignerSig(slots[i], _signKey(_keyIdx(g, slots[i]), leaves[i], m));
        }
    }

    /// @notice As `_sigs`, each slot at its current `next` leaf (read from the gate).
    function _sigsNext(IPQGate g, bytes memory m, uint8[] memory slots)
        internal
        view
        returns (IPQGate.SignerSig[] memory)
    {
        uint32[] memory leaves = new uint32[](slots.length);
        for (uint256 i; i < slots.length; ++i) {
            (,, leaves[i],,,) = g.signer(slots[i]);
        }
        return _sigs(g, m, slots, leaves);
    }

    /// @notice A well-formed H10/W4 signature of the right length whose body is junk: it passes every
    ///         check up to the LMS root comparison, which it fails (InvalidSignature).
    function _fakeSig(uint32 q) internal pure returns (bytes memory s) {
        s = new bytes(2508);
        s[0] = bytes1(uint8(q >> 24));
        s[1] = bytes1(uint8(q >> 16));
        s[2] = bytes1(uint8(q >> 8));
        s[3] = bytes1(uint8(q));
        s[7] = 0x03;
        s[2187] = 0x06;
        s[100] = 0x5a;
    }

    function _fakeSigs(uint8[] memory slots, uint32 q) internal pure returns (IPQGate.SignerSig[] memory s) {
        s = new IPQGate.SignerSig[](slots.length);
        for (uint256 i; i < slots.length; ++i) {
            s[i] = IPQGate.SignerSig(slots[i], _fakeSig(q));
        }
    }

    // =================================================================== helpers: gates

    function _ids(uint256 n) internal pure returns (uint256[] memory idx) {
        idx = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            idx[i] = i;
        }
    }

    function _init(uint256[] memory idx, uint8 k, address classical, uint32 hatchDelay)
        internal
        returns (IPQGate.GateInit memory init)
    {
        init.classical = classical;
        init.threshold = k;
        init.dropDelay = DROP;
        init.hatchDelay = hatchDelay;
        init.lmsKeys = new bytes[](idx.length);
        for (uint256 i; i < idx.length; ++i) {
            init.lmsKeys[i] = _key(idx[i]);
        }
    }

    function _deploy(uint256 n, uint8 k, address classical, uint32 hatchDelay) internal returns (IPQGate) {
        return _deployIdx(_ids(n), k, classical, hatchDelay);
    }

    function _deployIdx(uint256[] memory idx, uint8 k, address classical, uint32 hatchDelay)
        internal
        returns (IPQGate g)
    {
        IPQGate.GateInit memory init = _init(idx, k, classical, hatchDelay);
        bytes32 salt = bytes32(++saltCounter);
        address p = factory.predict(init, salt);
        bytes[] memory pops = new bytes[](idx.length);
        for (uint256 i; i < idx.length; ++i) {
            pops[i] = _pop(p, uint8(i), idx[i], 0);
        }
        g = IPQGate(factory.deploy(init, salt, pops));
        assertEq(address(g), p, "deploy != predict");
        for (uint256 i; i < idx.length; ++i) {
            if (idx[i] != i) keyOf[p][uint8(i)] = idx[i] + 1;
        }
    }

    /// @dev EIP-1167 clone of the logic, made without the factory (R-INI-7).
    function _rawClone() internal returns (address c) {
        bytes memory code = abi.encodePacked(
            hex"3d602d80600a3d3981f3363d3d373d3d3d363d73", address(factory.LOGIC()), hex"5af43d82803e903d91602b57fd5bf3"
        );
        assembly {
            c := create(0, add(code, 32), mload(code))
        }
        require(c != address(0), "clone");
    }

    function _storageHash(address g) internal view returns (bytes32 h) {
        for (uint256 s; s <= SEEN_SLOT; ++s) {
            h = keccak256(abi.encode(h, vm.load(g, bytes32(s))));
        }
    }

    function _popcount(uint16 x) internal pure returns (uint256 c) {
        for (; x != 0; x &= x - 1) {
            ++c;
        }
    }

    /// @dev P5: 1 <= threshold <= activeCount <= 16 (activeCount read as the active bits).
    function _assertP5(IPQGate g) internal view {
        uint256 active = _popcount(g.activeSlots());
        assertGe(g.threshold(), 1, "P5 k>=1");
        assertLe(g.threshold(), active, "P5 k<=active");
        assertLe(active, 16, "P5 active<=16");
    }

    function _next(IPQGate g, uint8 slot) internal view returns (uint32 n) {
        (,, n,,,) = g.signer(slot);
    }

    function _lmsId(IPQGate g, uint8 slot) internal view returns (bytes16 id) {
        (, id,,,,) = g.signer(slot);
    }

    // =================================================================== helpers: actions

    function _call(address t, bytes memory data) internal pure returns (IPQGate.Call memory) {
        return IPQGate.Call({target: t, value: 0, data: data, minGas: 0});
    }

    function _callG(address t, bytes memory data, uint256 minGas) internal pure returns (IPQGate.Call memory) {
        return IPQGate.Call({target: t, value: 0, data: data, minGas: minGas});
    }

    function _calls(IPQGate.Call memory a) internal pure returns (IPQGate.Call[] memory c) {
        c = new IPQGate.Call[](1);
        c[0] = a;
    }

    function _calls(IPQGate.Call memory a, IPQGate.Call memory b) internal pure returns (IPQGate.Call[] memory c) {
        c = new IPQGate.Call[](2);
        c[0] = a;
        c[1] = b;
    }

    function _calls(IPQGate.Call memory a, IPQGate.Call memory b, IPQGate.Call memory d)
        internal
        pure
        returns (IPQGate.Call[] memory c)
    {
        c = new IPQGate.Call[](3);
        c[0] = a;
        c[1] = b;
        c[2] = d;
    }

    function _act(uint64 n, IPQGate.Call[] memory calls) internal view returns (IPQGate.Action memory) {
        return IPQGate.Action({nonce: n, deadline: uint64(block.timestamp + 1 days), calls: calls});
    }

    function _empty(uint64 n) internal view returns (IPQGate.Action memory) {
        return _act(n, new IPQGate.Call[](0));
    }

    function _poke(uint256 x) internal view returns (IPQGate.Call memory) {
        return _call(address(target), abi.encodeCall(Target.poke, (x)));
    }

    function _manyCalls(uint256 n) internal view returns (IPQGate.Call[] memory c) {
        c = new IPQGate.Call[](n);
        for (uint256 i; i < n; ++i) {
            c[i] = _poke(i);
        }
    }

    function _u8(uint8 a) internal pure returns (uint8[] memory r) {
        r = new uint8[](1);
        r[0] = a;
    }

    function _u8(uint8 a, uint8 b) internal pure returns (uint8[] memory r) {
        r = new uint8[](2);
        r[0] = a;
        r[1] = b;
    }

    function _u8(uint8 a, uint8 b, uint8 c) internal pure returns (uint8[] memory r) {
        r = new uint8[](3);
        r[0] = a;
        r[1] = b;
        r[2] = c;
    }

    function _u32(uint32 a, uint32 b) internal pure returns (uint32[] memory r) {
        r = new uint32[](2);
        r[0] = a;
        r[1] = b;
    }

    function _u32(uint32 a, uint32 b, uint32 c) internal pure returns (uint32[] memory r) {
        r = new uint32[](3);
        r[0] = a;
        r[1] = b;
        r[2] = c;
    }

    function _exec(IPQGate g, address sender, IPQGate.Action memory a, IPQGate.SignerSig[] memory s) internal {
        vm.prank(sender);
        g.execute(a, s);
    }

    function _execRevert(
        IPQGate g,
        address sender,
        IPQGate.Action memory a,
        IPQGate.SignerSig[] memory s,
        bytes memory err
    ) internal {
        vm.expectRevert(err);
        vm.prank(sender);
        g.execute(a, s);
    }

    /// @notice `pqNonce()` of design §5.1.4 (GV-30, R-PQO-6).
    function _pqNonce(IPQGate g) internal view returns (uint64) {
        return IPQNonce(address(g)).pqNonce();
    }

    /// @dev Signs and runs a PQ-only op at the current `pqNonce` (GV-30, R-PQO-2, R-PQO-6; it used
    ///      `nonce` before) with the given slots at their next leaves.
    function _pqOp(IPQGate g, uint8 op, uint8[] memory slots) internal {
        uint64 n = _pqNonce(g);
        uint64 dl = uint64(block.timestamp + 1 days);
        IPQGate.SignerSig[] memory s = _sigsNext(g, _pqOnlyMessage(address(g), op, n, dl), slots);
        vm.prank(outsider);
        g.executePqOnly(op, n, dl, s);
    }

    function _e(bytes4 sel) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel);
    }

    function _e(bytes4 sel, uint256 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel, a);
    }

    function _e(bytes4 sel, uint256 a, uint256 b) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel, a, b);
    }

    function _nope() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Error(string)", "nope");
    }

}
