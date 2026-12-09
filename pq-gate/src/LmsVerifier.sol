// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {LMS} from "lms-verifier/src/LMS.sol";

/// @title Stand-alone LMS signature check (RFC 8554, SHA-256), for anyone to call with eth_call
/// @notice UNAUDITED RESEARCH CODE. TEST NETWORKS ONLY. Not for use with funds or admin rights.
///         A thin wrapper so that the library `LMS.sol` (internal functions only) has an address:
///         it parses a 56-byte LMS public key, computes the root a signature leads to, and says
///         whether that is the key's root. It holds no state, takes no ether and makes no call
///         except to the SHA-256 precompile.
/// @dev LMS is a one-time-leaf scheme. This contract cannot see whether a leaf was used before;
///      that is the job of whoever keeps the key's counter (the gate does it on chain).
///      Produced with AI models; no person has checked it.
contract LmsVerifier {
    /// @return ok true iff `sig` is a valid LMS signature of `message` under `publicKey`.
    /// @dev Reverts (it does not return false) on a malformed key or signature: wrong length, an
    ///      unknown or mismatched typecode, or a leaf number outside the tree (`BadLmsPublicKey`,
    ///      `BadLmsSignature`), as RFC 8554 Algorithm 6a's INVALID.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool ok)
    {
        (uint256 lmsType, uint256 otsType, bytes16 id, bytes32 root) = LMS.parsePublicKey(publicKey);
        (bytes32 candidate,) = LMS.candidateRoot(id, lmsType, otsType, message, sig);
        return candidate == root;
    }
}
