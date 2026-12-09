// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title Readable RFC 8554 LMS verification. Not used on chain; `LMS` is fuzzed against it and the
///        test signer is built on it. Written to read like the RFC's pseudocode.
/// @dev Imports nothing from the `LMS` library: its parameter tables and errors are its own, so a
///      wrong value in one library's table makes the two disagree instead of agreeing on the same
///      mistake. The errors have the same names, and so the same selectors, as in `LMS`.
library LMSReference {
    error BadLmsSignature();
    error BadLmsPublicKey();

    uint16 internal constant D_PBLC = 0x8080;
    uint16 internal constant D_MESG = 0x8181;
    uint16 internal constant D_LEAF = 0x8282;
    uint16 internal constant D_INTR = 0x8383;

    /// @notice LM-OTS parameters, RFC 8554 Table 1 (n = 32 for all four).
    /// @return w bits per digit, p number of chains, ls left shift of the checksum
    function otsParams(uint256 otsType) internal pure returns (uint256 w, uint256 p, uint256 ls) {
        if (otsType == 1) return (1, 265, 7); // LMOTS_SHA256_N32_W1
        if (otsType == 2) return (2, 133, 6); // LMOTS_SHA256_N32_W2
        if (otsType == 3) return (4, 67, 4); // LMOTS_SHA256_N32_W4
        if (otsType == 4) return (8, 34, 0); // LMOTS_SHA256_N32_W8
        revert BadLmsPublicKey();
    }

    /// @notice Tree height, RFC 8554 Table 2 (m = 32 for all five).
    function height(uint256 lmsType) internal pure returns (uint256) {
        if (lmsType == 5) return 5; // LMS_SHA256_M32_H5
        if (lmsType == 6) return 10; // LMS_SHA256_M32_H10
        if (lmsType == 7) return 15; // LMS_SHA256_M32_H15
        if (lmsType == 8) return 20; // LMS_SHA256_M32_H20
        if (lmsType == 9) return 25; // LMS_SHA256_M32_H25
        revert BadLmsPublicKey();
    }

    /// @notice coef(S, i, w): the i-th w-bit digit of S, most significant first.
    function coef(bytes memory S, uint256 i, uint256 w) internal pure returns (uint256) {
        return ((1 << w) - 1) & (uint8(S[(i * w) / 8]) >> (8 - (w * (i % (8 / w)) + w)));
    }

    /// @notice Q || Cksm(Q) (Algorithm 2).
    function withChecksum(bytes32 Q, uint256 w, uint256 ls) internal pure returns (bytes memory) {
        bytes memory S = abi.encodePacked(Q);
        uint256 sum;
        for (uint256 i; i < 256 / w; ++i) {
            sum += (1 << w) - 1 - coef(S, i, w);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(Q, uint16(sum << ls));
    }

    /// @notice Apply the chain function to `tmp` for j = from .. to - 1.
    function chain(bytes16 I, uint32 q, uint16 i, uint256 from, uint256 to, bytes32 tmp)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 j = from; j < to; ++j) {
            // forge-lint: disable-next-line(unsafe-typecast)
            tmp = sha256(abi.encodePacked(I, q, i, uint8(j), tmp));
        }
        return tmp;
    }

    function messageHash(bytes16 I, uint32 q, bytes32 C, bytes memory message) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(I, q, D_MESG, C, message));
    }

    function leafHash(bytes16 I, uint256 node, bytes32 K) internal pure returns (bytes32) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return sha256(abi.encodePacked(I, uint32(node), D_LEAF, K));
    }

    function interiorHash(bytes16 I, uint256 node, bytes32 left, bytes32 right) internal pure returns (bytes32) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return sha256(abi.encodePacked(I, uint32(node), D_INTR, left, right));
    }

    /// @notice Algorithm 6a on an in-memory signature and public key. Returns Tc, or reverts where the
    ///         RFC says INVALID.
    function candidateRoot(bytes memory pk, bytes memory message, bytes memory sig) internal pure returns (bytes32) {
        if (pk.length != 56) revert BadLmsPublicKey();
        bytes16 I = bytes16(_word(pk, 8));
        uint32 q = _u32(sig, 0);
        uint256 pathOffset;
        uint256 h = height(_u32(pk, 0));
        {
            (, uint256 p,) = otsParams(_u32(pk, 4));
            pathOffset = 12 + 32 * (p + 1);
            if (sig.length != pathOffset + 32 * h) revert BadLmsSignature();
            if (_u32(sig, 4) != _u32(pk, 4) || _u32(sig, pathOffset - 4) != _u32(pk, 0) || q >= 1 << h) {
                revert BadLmsSignature();
            }
        }
        bytes32 tmp = otsCandidate(I, q, _u32(pk, 4), message, sig);

        // Algorithm 6a step 4
        uint256 node = (1 << h) + q;
        tmp = leafHash(I, node, tmp);
        for (uint256 i; node > 1; ++i) {
            bytes32 sibling = _word(sig, pathOffset + 32 * i);
            tmp = node & 1 == 1 ? interiorHash(I, node / 2, sibling, tmp) : interiorHash(I, node / 2, tmp, sibling);
            node /= 2;
        }
        return tmp;
    }

    /// @notice Algorithm 4b: the LM-OTS public key candidate Kc. `sig` is the whole LMS signature.
    function otsCandidate(bytes16 I, uint32 q, uint256 otsType, bytes memory message, bytes memory sig)
        internal
        pure
        returns (bytes32)
    {
        (uint256 w, uint256 p, uint256 ls) = otsParams(otsType);
        bytes memory Qc = withChecksum(messageHash(I, q, _word(sig, 8), message), w, ls);
        bytes memory z = abi.encodePacked(I, q, D_PBLC);
        for (uint256 i; i < p; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            z = bytes.concat(z, chain(I, q, uint16(i), coef(Qc, i, w), (1 << w) - 1, _word(sig, 40 + 32 * i)));
        }
        return sha256(z);
    }

    function _word(bytes memory b, uint256 offset) private pure returns (bytes32 x) {
        assembly ("memory-safe") {
            x := mload(add(add(b, 0x20), offset))
        }
    }

    function _u32(bytes memory b, uint256 offset) private pure returns (uint32) {
        return uint32(bytes4(_word(b, offset)));
    }
}
