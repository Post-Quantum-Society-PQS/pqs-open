// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LMS} from "../src/LMS.sol";
import {LMSReference as Ref} from "../src/LMSReference.sol";
import {Rfc8554Vectors as V} from "./utils/Rfc8554Vectors.sol";

/// @notice Calls the library through an external function so it reads calldata, as on chain.
contract LmsHarness {
    function root(bytes calldata pk, bytes memory message, bytes calldata sig)
        external
        view
        returns (bytes32 tc, uint256 q, uint256 gasUsed)
    {
        (uint256 lmsType, uint256 otsType, bytes16 id,) = LMS.parsePublicKey(pk);
        uint256 g = gasleft();
        (tc, q) = LMS.candidateRoot(id, lmsType, otsType, message, sig);
        gasUsed = g - gasleft();
    }

    /// @notice The full check a caller makes: Tc equals the stored root T[1].
    function verify(bytes calldata pk, bytes memory message, bytes calldata sig) external view returns (bool) {
        (uint256 lmsType, uint256 otsType, bytes16 id, bytes32 t1) = LMS.parsePublicKey(pk);
        (bytes32 tc,) = LMS.candidateRoot(id, lmsType, otsType, message, sig);
        return tc == t1;
    }

    function refRoot(bytes memory pk, bytes memory message, bytes memory sig) external pure returns (bytes32) {
        return Ref.candidateRoot(pk, message, sig);
    }
}

/// @notice RFC 8554 Appendix F vectors, accepted and rejected, against the library alone.
contract LMSTest is Test {
    LmsHarness h = new LmsHarness();

    function _t1(bytes memory pk) internal pure returns (bytes32 r) {
        assembly {
            r := mload(add(pk, 56)) // bytes 24..55
        }
    }

    function _accept(bytes memory pk, bytes memory message, bytes memory sig, uint256 q, string memory label)
        internal
    {
        (bytes32 tc, uint256 gotQ, uint256 gasUsed) = h.root(pk, message, sig);
        assertEq(tc, _t1(pk), "optimised verifier");
        assertEq(gotQ, q, "leaf number");
        assertEq(h.refRoot(pk, message, sig), _t1(pk), "reference verifier");
        assertTrue(h.verify(pk, message, sig));
        emit log_named_uint(label, gasUsed);
    }

    function _reject(bytes memory pk, bytes memory message, bytes memory sig) internal view {
        assertFalse(h.verify(pk, message, sig));
    }

    function _copy(bytes memory b) internal pure returns (bytes memory) {
        return bytes.concat(b);
    }

    function _slice(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[i];
        }
    }

    // ------------------------------------------------------------ accepted

    /// Test Case 1: LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8 at both levels.
    function test_rfc8554_case1() public {
        _accept(V.CASE1_PUB0, V.CASE1_PUB1, V.CASE1_SIG0, 5, "gas H5/W8 case1 level0");
        _accept(V.CASE1_PUB1, V.CASE1_MESSAGE, V.CASE1_SIG1, 10, "gas H5/W8 case1 level1");
    }

    /// Test Case 2: LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4 on top, H5 / W8 below.
    function test_rfc8554_case2() public {
        _accept(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0, 3, "gas H10/W4 case2 level0");
        _accept(V.CASE2_PUB1, V.CASE2_MESSAGE, V.CASE2_SIG1, 4, "gas H5/W8 case2 level1");
    }

    // ------------------------------------------------------------ rejected: no match

    function test_reject_flippedBitInSignature() public view {
        uint256 yEnd = 40 + 67 * 32;
        uint256[4] memory pos = [uint256(8), 40, yEnd - 1, yEnd + 4 + 100]; // C, y[0], y[66], a path node
        for (uint256 k; k < pos.length; ++k) {
            bytes memory sig = _copy(V.CASE2_SIG0);
            sig[pos[k]] ^= bytes1(0x01);
            _reject(V.CASE2_PUB0, V.CASE2_PUB1, sig);
        }
    }

    function test_reject_flippedBitInMessage() public view {
        bytes memory message = _copy(V.CASE1_MESSAGE);
        message[0] ^= bytes1(0x80);
        _reject(V.CASE1_PUB1, message, V.CASE1_SIG1);
        _reject(V.CASE1_PUB1, bytes.concat(V.CASE1_MESSAGE, hex"00"), V.CASE1_SIG1); // one byte longer
    }

    function test_reject_flippedBitInPublicKey() public view {
        bytes memory pk = _copy(V.CASE2_PUB0);
        pk[8] ^= bytes1(0x01); // identifier I
        _reject(pk, V.CASE2_PUB1, V.CASE2_SIG0);
        pk = _copy(V.CASE2_PUB0);
        pk[55] ^= bytes1(0x01); // root T[1]
        _reject(pk, V.CASE2_PUB1, V.CASE2_SIG0);
    }

    function test_reject_wrongLeafIndex() public view {
        bytes memory sig = _copy(V.CASE2_SIG0);
        sig[3] = 0x02; // q = 2 instead of 3
        (bytes32 tc, uint256 q,) = h.root(V.CASE2_PUB0, V.CASE2_PUB1, sig);
        assertEq(q, 2);
        assertTrue(tc != _t1(V.CASE2_PUB0));
        _reject(V.CASE2_PUB0, V.CASE2_PUB1, sig);
    }

    function test_reject_otherKeysSignature() public view {
        // a well-formed H5/W8 signature checked against another H5/W8 key
        _reject(V.CASE1_PUB1, V.CASE2_MESSAGE, V.CASE2_SIG1);
    }

    /// Any single flipped bit in the message or in the signature body leads to a different root.
    function testFuzz_reject_bitFlip(uint256 where, uint8 bit, bool inMessage) public view {
        bytes memory message = _copy(V.CASE2_PUB1);
        bytes memory sig = _copy(V.CASE2_SIG0);
        if (inMessage) {
            where = bound(where, 0, message.length - 1);
            message[where] ^= bytes1(uint8(1 << (bit % 8)));
        } else {
            // skip q and the two typecodes: flips there are format errors, tested below
            where = bound(where, 8, sig.length - 1);
            vm.assume(where < 40 + 67 * 32 || where >= 44 + 67 * 32);
            sig[where] ^= bytes1(uint8(1 << (bit % 8)));
        }
        _reject(V.CASE2_PUB0, message, sig);
    }

    // ------------------------------------------------------------ rejected: malformed input reverts

    function test_revert_truncatedSignature() public {
        bytes memory sig = V.CASE2_SIG0;
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, _slice(sig, sig.length - 1));
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, _slice(sig, sig.length - 32)); // one path node short
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, bytes.concat(sig, hex"00")); // one byte long
    }

    function _revertsOnLength(bytes memory pk, bytes memory message, bytes memory sig) internal {
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(pk, message, bytes.concat(sig, hex"00")); // one byte appended
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(pk, message, _slice(sig, sig.length - 1)); // last byte removed
    }

    /// The four real RFC 8554 signatures (H5/W8 and H10/W4), one byte longer or shorter.
    function test_revert_oneByteLongerOrShorter_rfc() public {
        _revertsOnLength(V.CASE1_PUB0, V.CASE1_PUB1, V.CASE1_SIG0);
        _revertsOnLength(V.CASE1_PUB1, V.CASE1_MESSAGE, V.CASE1_SIG1);
        _revertsOnLength(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
        _revertsOnLength(V.CASE2_PUB1, V.CASE2_MESSAGE, V.CASE2_SIG1);
    }

    /// All 20 parameter sets (every W, every height): a signature of exactly the right length for the
    /// set, with a body of filler, one byte longer or shorter. The length check runs before any hashing,
    /// so the filler body does not matter here; the exact-length signature itself is not rejected on length.
    function test_revert_oneByteLongerOrShorter_allParameterSets() public {
        for (uint256 otsType = 1; otsType <= 4; ++otsType) {
            for (uint256 lmsType = 5; lmsType <= 9; ++lmsType) {
                (, uint256 p,) = LMS.otsParams(otsType);
                uint256 height = LMS.height(lmsType);
                // forge-lint: disable-next-line(unsafe-typecast)
                bytes memory sig = abi.encodePacked(
                    uint32(0), uint32(otsType), _random(bytes32(otsType), 32 * (p + 1)), uint32(lmsType),
                    _random(bytes32(lmsType), 32 * height)
                );
                // forge-lint: disable-next-line(unsafe-typecast)
                bytes memory pk = abi.encodePacked(uint32(lmsType), uint32(otsType), bytes16(0), bytes32(0));
                assertFalse(h.verify(pk, "m", sig)); // right length: no revert, just no match
                _revertsOnLength(pk, "m", sig);
            }
        }
    }

    function test_revert_wrongTypeCodeInSignature() public {
        bytes memory sig = _copy(V.CASE2_SIG0);
        sig[7] = 0x04; // LM-OTS typecode differs from the key's
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, sig);

        sig = _copy(V.CASE2_SIG0);
        sig[40 + 67 * 32 + 3] = 0x05; // LMS typecode differs from the key's
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, sig);

        // a signature of the right shape for another parameter set
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE1_SIG0);
    }

    function test_revert_leafIndexOutsideTree() public {
        bytes memory sig = _copy(V.CASE2_SIG0);
        sig[2] = 0x04; // q = 1027 >= 2^10
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(V.CASE2_PUB0, V.CASE2_PUB1, sig);
    }

    function test_revert_wrongTypeCodeInPublicKey() public {
        bytes memory pk = _copy(V.CASE2_PUB0);
        pk[3] = 0x0a; // unknown LMS typecode
        vm.expectRevert(LMS.BadLmsPublicKey.selector);
        h.verify(pk, V.CASE2_PUB1, V.CASE2_SIG0);

        pk = _copy(V.CASE2_PUB0);
        pk[7] = 0x05; // unknown LM-OTS typecode
        vm.expectRevert(LMS.BadLmsPublicKey.selector);
        h.verify(pk, V.CASE2_PUB1, V.CASE2_SIG0);

        pk = _copy(V.CASE2_PUB0);
        pk[3] = 0x05; // a known but different LMS typecode: the signature no longer fits
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.verify(pk, V.CASE2_PUB1, V.CASE2_SIG0);

        vm.expectRevert(LMS.BadLmsPublicKey.selector);
        h.verify(_slice(V.CASE2_PUB0, 55), V.CASE2_PUB1, V.CASE2_SIG0); // truncated key
    }

    // ------------------------------------------------------------ optimised == reference

    /// The library computes a root from any well-formed byte string, valid or not, so random
    /// signature bodies exercise every chain length. All four Winternitz parameters, all five heights.
    function testFuzz_optimisedMatchesReference(
        bytes16 id,
        uint32 q,
        uint8 otsSel,
        uint8 lmsSel,
        bytes memory message,
        bytes32 entropy
    ) public view {
        uint256 otsType = 1 + (otsSel % 4);
        uint256 lmsType = 5 + (lmsSel % 5);
        (, uint256 p,) = LMS.otsParams(otsType);
        uint256 height = LMS.height(lmsType);
        q = uint32(bound(q, 0, (1 << height) - 1));
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory sig = abi.encodePacked(
            q, uint32(otsType), _random(entropy, 32 * (p + 1)), uint32(lmsType), _random(~entropy, 32 * height)
        );
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory pk = abi.encodePacked(uint32(lmsType), uint32(otsType), id, bytes32(0));
        (bytes32 tc,,) = h.root(pk, message, sig);
        assertEq(tc, h.refRoot(pk, message, sig));
    }

    function _random(bytes32 entropy, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            bytes32 word = keccak256(abi.encode(entropy, i));
            assembly {
                mstore(add(add(out, 0x20), i), word)
            }
        }
    }
}
