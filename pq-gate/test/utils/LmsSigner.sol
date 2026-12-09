// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {LMS} from "lms-verifier/src/LMS.sol";
import {LMSReference as Ref} from "lms-verifier/src/LMSReference.sol";

/// @notice Test-only RFC 8554 LMS signer, built on the readable reference. It stands in for the
/// hardware module that would hold this key in practice. Private key elements follow Appendix A:
/// x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED).
library LmsSigner {
    function x(bytes32 seed, bytes16 I, uint32 q, uint256 i) internal pure returns (bytes32) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return sha256(abi.encodePacked(I, q, uint16(i), uint8(0xff), seed));
    }

    /// @notice LM-OTS public key K of leaf q (Algorithm 1).
    function otsPublicKey(bytes32 seed, bytes16 I, uint32 q, uint256 otsType) internal pure returns (bytes32) {
        (uint256 w, uint256 p,) = LMS.otsParams(otsType);
        bytes memory z = abi.encodePacked(I, q, Ref.D_PBLC);
        for (uint256 i; i < p; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes32 xi = x(seed, I, q, i);
            // forge-lint: disable-next-line(unsafe-typecast)
            xi = Ref.chain(I, q, uint16(i), 0, (1 << w) - 1, xi);
            z = bytes.concat(z, xi);
        }
        return sha256(z);
    }

    /// @notice All nodes of the tree over the LM-OTS public keys `K`, indexed by the RFC's node number
    ///         (T[1] is the root, T[2^h + q] the leaf q; T[0] is unused).
    function tree(bytes16 I, bytes32[] memory K) internal pure returns (bytes32[] memory T) {
        uint256 n = K.length;
        T = new bytes32[](2 * n);
        for (uint256 q; q < n; ++q) {
            T[n + q] = Ref.leafHash(I, n + q, K[q]);
        }
        for (uint256 r = n - 1; r > 0; --r) {
            T[r] = Ref.interiorHash(I, r, T[2 * r], T[2 * r + 1]);
        }
    }

    function path(bytes32[] memory T, uint32 q) internal pure returns (bytes memory p) {
        for (uint256 node = T.length / 2 + q; node > 1; node /= 2) {
            p = bytes.concat(p, T[node ^ 1]);
        }
    }

    function publicKey(uint256 lmsType, uint256 otsType, bytes16 I, bytes32 root) internal pure returns (bytes memory) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(uint32(lmsType), uint32(otsType), I, root);
    }

    /// @notice LMS signature by leaf q (Algorithm 5 with Algorithm 3 inside). `C` is the randomiser.
    function sign(
        bytes32 seed,
        bytes16 I,
        uint32 q,
        uint256 lmsType,
        uint256 otsType,
        bytes32 C,
        bytes memory message,
        bytes memory path_
    ) internal pure returns (bytes memory sig) {
        (uint256 w, uint256 p, uint256 ls) = LMS.otsParams(otsType);
        bytes memory Qc = Ref.withChecksum(Ref.messageHash(I, q, C, message), w, ls);
        // forge-lint: disable-next-line(unsafe-typecast)
        sig = abi.encodePacked(q, uint32(otsType), C);
        for (uint256 i; i < p; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes32 xi = x(seed, I, q, i);
            // forge-lint: disable-next-line(unsafe-typecast)
            xi = Ref.chain(I, q, uint16(i), 0, Ref.coef(Qc, i, w), xi);
            sig = bytes.concat(sig, xi);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        sig = bytes.concat(sig, abi.encodePacked(uint32(lmsType)), path_);
    }
}

/// @notice Exposes the LMS library through external calls so tests can pass calldata and read gas.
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

    function refRoot(bytes memory pk, bytes memory message, bytes memory sig) external pure returns (bytes32) {
        return Ref.candidateRoot(pk, message, sig);
    }
}
