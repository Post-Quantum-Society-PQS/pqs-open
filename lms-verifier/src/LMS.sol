// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title LMS signature verification, RFC 8554, SHA-256 with n = m = 32
/// @notice Computes the LMS public key candidate Tc from a single-level LMS signature (Algorithm 6a
///         with Algorithm 4b inside). The caller compares Tc with the root T[1] of its stored key.
///         Every hash is SHA-256 through the precompile at address 0x02. No keccak256 in this file.
/// @dev Byte layouts, all big-endian, as the RFC defines them:
///        public key  u32 lmsType | u32 otsType | I (16) | T[1] (32)                      = 56 bytes
///        signature   u32 q | u32 otsType | C (32) | y[0..p-1] (32 each) | u32 lmsType | path[0..h-1]
///      The RFC's `w` is the number of bits per Winternitz digit (1, 2, 4 or 8).
library LMS {
    /// @dev Wrong length, wrong typecode or q outside the tree: the RFC's INVALID.
    error BadLmsSignature();
    error BadLmsPublicKey();
    /// @dev A call to the SHA-256 precompile at 0x02 failed or did not return exactly 32 bytes.
    ///      Every call is followed by a `returndatasize() == 32` check: on a chain without the
    ///      precompile the call to 0x02 succeeds and returns nothing, and the code would otherwise go
    ///      on with whatever stale memory sits where the hash should have been written.
    error Sha256Failed();

    uint256 internal constant PUBLIC_KEY_BYTES = 56;

    /// @notice LM-OTS parameters for a typecode (RFC 8554 Table 1).
    /// @return w bits per digit, p number of chains, ls left shift of the checksum
    function otsParams(uint256 otsType) internal pure returns (uint256 w, uint256 p, uint256 ls) {
        if (otsType == 3) return (4, 67, 4); // LMOTS_SHA256_N32_W4
        if (otsType == 2) return (2, 133, 6); // LMOTS_SHA256_N32_W2
        if (otsType == 4) return (8, 34, 0); // LMOTS_SHA256_N32_W8
        if (otsType == 1) return (1, 265, 7); // LMOTS_SHA256_N32_W1
        revert BadLmsPublicKey();
    }

    /// @notice Tree height for an LMS typecode (RFC 8554 Table 2): LMS_SHA256_M32_H5 .. H25.
    function height(uint256 lmsType) internal pure returns (uint256) {
        if (lmsType < 5 || lmsType > 9) revert BadLmsPublicKey();
        return (lmsType - 4) * 5;
    }

    /// @notice Split a 56-byte LMS public key. Reverts unless both typecodes are known.
    function parsePublicKey(bytes calldata pk)
        internal
        pure
        returns (uint256 lmsType, uint256 otsType, bytes16 id, bytes32 root)
    {
        if (pk.length != PUBLIC_KEY_BYTES) revert BadLmsPublicKey();
        lmsType = uint32(bytes4(pk[0:4]));
        otsType = uint32(bytes4(pk[4:8]));
        id = bytes16(pk[8:24]);
        root = bytes32(pk[24:56]);
        otsParams(otsType);
        height(lmsType);
    }

    /// @notice Algorithm 6a: the root a signature leads to, and the leaf number q it was made with.
    /// @param id the key's identifier I
    /// @param lmsType LMS typecode of the key
    /// @param otsType LM-OTS typecode of the key
    /// @param message the signed message, unhashed
    /// @param sig the LMS signature
    function candidateRoot(bytes16 id, uint256 lmsType, uint256 otsType, bytes memory message, bytes calldata sig)
        internal
        view
        returns (bytes32 root, uint256 q)
    {
        (uint256 w, uint256 p, uint256 ls) = otsParams(otsType);
        uint256 h = height(lmsType);
        q = _header(lmsType, otsType, p, h, sig);
        // I || u32str(q), left-aligned: the first 20 bytes of every LM-OTS hash input
        uint256 prefix = uint256(bytes32(id)) | (q << 96);
        root = _q(prefix, _offset(sig) + 8, message);
        root = _kc(prefix, root, _offset(sig) + 40, w, p, ls);
        root = _root(uint256(bytes32(id)), (1 << h) | q, root, _offset(sig) + 44 + (p << 5), h);
    }

    function _offset(bytes calldata b) private pure returns (uint256 o) {
        assembly ("memory-safe") {
            o := b.offset
        }
    }

    /// @dev Algorithm 6a step 2: length, both typecodes and the range of q. Returns q.
    function _header(uint256 lmsType, uint256 otsType, uint256 p, uint256 h, bytes calldata sig)
        private
        pure
        returns (uint256 q)
    {
        if (sig.length != 44 + ((p + h) << 5)) revert BadLmsSignature();
        q = uint32(bytes4(sig[0:4]));
        if (
            uint32(bytes4(sig[4:8])) != otsType || uint32(bytes4(sig[40 + (p << 5):44 + (p << 5)])) != lmsType
                || q >> h != 0
        ) revert BadLmsSignature();
    }

    /// @dev Q = H(I || u32str(q) || u16str(D_MESG) || C || message). `c` is the calldata offset of C.
    function _q(uint256 prefix, uint256 c, bytes memory message) private view returns (bytes32 Q) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            let len := mload(message)
            mstore(m, or(prefix, shl(80, 0x8181)))
            mstore(add(m, 22), calldataload(c))
            mcopy(add(m, 54), add(message, 0x20), len)
            let ok := staticcall(gas(), 2, m, add(54, len), 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 0x20)) // no precompile = no data (see Sha256Failed)
            if iszero(ok) {
                mstore(0x00, 0xc176b3c500000000000000000000000000000000000000000000000000000000) // Sha256Failed()
                revert(0x00, 0x04)
            }
            Q := mload(0x00)
        }
    }

    /// @dev Algorithm 4b step 3: LM-OTS public key candidate Kc. `y` is the calldata offset of y[0].
    ///      The 55-byte chain input I || q || u16str(i) || u8str(j) || tmp lives at memory 0x00..0x36:
    ///      one word write per chain, then one byte write (j) and one precompile call per step, the
    ///      result landing back in the tmp field. Chain ends are collected past the free pointer.
    function _kc(uint256 prefix, bytes32 Q, uint256 y, uint256 w, uint256 p, uint256 ls)
        private
        view
        returns (bytes32 kc)
    {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, or(prefix, shl(80, 0x8080))) // I || q || D_PBLC; z[0] starts at byte 22
            let ok := 1
            let wm1 := sub(shl(w, 1), 1)
            let csum := 0
            let i := 0
            let limit := div(256, w) // first pass: the digits of Q
            for {} 1 {} {
                for {} lt(i, limit) { i := add(i, 1) } {
                    let a := shr(sub(256, w), Q) // coef: digits are taken from the most significant end
                    Q := shl(w, Q)
                    csum := add(csum, sub(wm1, a))
                    mstore(0x00, or(prefix, shl(80, i)))
                    mstore(0x17, calldataload(add(y, shl(5, i))))
                    for {} lt(add(a, 3), wm1) { a := add(a, 4) } {
                        mstore8(0x16, a)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                        mstore8(0x16, add(a, 1))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                        mstore8(0x16, add(a, 2))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                        mstore8(0x16, add(a, 3))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                    }
                    if lt(add(a, 1), wm1) {
                        mstore8(0x16, a)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                        mstore8(0x16, add(a, 1))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                        a := add(a, 2)
                    }
                    if lt(a, wm1) {
                        mstore8(0x16, a)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 0x37, 0x17, 0x20))
                        ok := and(ok, eq(returndatasize(), 0x20))
                    }
                    mstore(add(add(m, 22), shl(5, i)), mload(0x17))
                }
                if eq(limit, p) { break }
                // second pass: the digits of Cksm(Q) = u16str(sum << ls), again from the top
                Q := shl(add(240, ls), csum)
                limit := p
            }
            ok := and(ok, staticcall(gas(), 2, m, add(22, shl(5, p)), 0x00, 0x20))
            ok := and(ok, eq(returndatasize(), 0x20))
            if iszero(ok) {
                mstore(0x00, 0xc176b3c500000000000000000000000000000000000000000000000000000000) // Sha256Failed()
                revert(0x00, 0x04)
            }
            kc := mload(0x00)
        }
    }

    /// @dev Algorithm 6a step 4. `id` is I left-aligned, `node` = 2^h + q, `path` the calldata offset
    ///      of path[0].
    function _root(uint256 id, uint256 node, bytes32 kc, uint256 path, uint256 h) private view returns (bytes32 t) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, or(id, or(shl(96, node), shl(80, 0x8282)))) // I || u32str(node) || D_LEAF
            mstore(add(m, 22), kc)
            let ok := staticcall(gas(), 2, m, 54, 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 0x20))
            for { let end := add(path, shl(5, h)) } lt(path, end) { path := add(path, 0x20) } {
                let right := shl(5, and(node, 1)) // an odd node is a right child: its sibling goes first
                node := shr(1, node)
                mstore(m, or(id, or(shl(96, node), shl(80, 0x8383)))) // I || u32str(parent) || D_INTR
                mstore(add(add(m, 22), right), mload(0x00))
                mstore(add(add(m, 22), xor(right, 0x20)), calldataload(path))
                ok := and(ok, staticcall(gas(), 2, m, 86, 0x00, 0x20))
                ok := and(ok, eq(returndatasize(), 0x20))
            }
            if iszero(ok) {
                mstore(0x00, 0xc176b3c500000000000000000000000000000000000000000000000000000000) // Sha256Failed()
                revert(0x00, 0x04)
            }
            t := mload(0x00)
        }
    }
}
