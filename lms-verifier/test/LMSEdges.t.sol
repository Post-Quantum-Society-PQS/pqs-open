// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LMS} from "../src/LMS.sol";
import {LMSReference as Ref} from "../src/LMSReference.sol";
import {Rfc8554Vectors as V} from "./utils/Rfc8554Vectors.sol";

/// @notice Calls the library through an external function so it reads calldata, as on chain.
contract LmsEdgeHarness {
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

    /// @notice `LMS.parsePublicKey` alone, as the gate and the vault call it.
    function parse(bytes calldata pk)
        external
        pure
        returns (uint256 lmsType, uint256 otsType, bytes16 id, bytes32 t1)
    {
        return LMS.parsePublicKey(pk);
    }
}

/// @notice The verifier alone, no gate code: parameter tables against RFC 8554, a missing SHA-256
///         precompile, and valid signatures at the first and last leaf of every parameter set.
contract LMSEdgesTest is Test {
    LmsEdgeHarness h = new LmsEdgeHarness();

    /// @dev One key and two signatures per set (leaf 0 and leaf 2^h - 1), made with the project's own
    ///      signer from a throwaway seed that was deleted after signing. Keys "H<h>W<w>", fields pk,
    ///      m0/s0 (q = 0) and m1/s1 (q = 2^h - 1). For W1 and W2 `_digitEnds` asserts that the
    ///      Q || Cksm(Q) digits of each of these signatures include both 0 (a full chain of 2^w - 1
    ///      hashes) and 2^w - 1 (no hash at all), the two ends no RFC 8554 vector covers.
    string constant FIXTURE = "test/fixtures/lms-edges.json";

    // ------------------------------------------------------------ tables (RFC 8554 Tables 1 and 2)

    /// RFC 8554 Table 1: n = 32 for all; (typecode, w, p, ls, LM-OTS signature length 4 + n(p + 1)).
    /// Table 2: m = 32 for all; (typecode, h). Written here as literals, checked against both libraries.
    function test_tables_matchRfc8554() public view {
        uint256[5][4] memory t1 =
            [[uint256(1), 1, 265, 7, 8516], [uint256(2), 2, 133, 6, 4292], [uint256(3), 4, 67, 4, 2180], [uint256(4), 8, 34, 0, 1124]];
        uint256[2][5] memory t2 = [[uint256(5), 5], [uint256(6), 10], [uint256(7), 15], [uint256(8), 20], [uint256(9), 25]];
        uint256 n = 32;
        uint256 m = 32;
        for (uint256 a; a < 4; ++a) {
            (uint256 w, uint256 p, uint256 ls) = LMS.otsParams(t1[a][0]);
            assertEq(w, t1[a][1], "LMS Table 1 w");
            assertEq(p, t1[a][2], "LMS Table 1 p");
            assertEq(ls, t1[a][3], "LMS Table 1 ls");
            (w, p, ls) = Ref.otsParams(t1[a][0]);
            assertEq(w, t1[a][1], "LMSReference Table 1 w");
            assertEq(p, t1[a][2], "LMSReference Table 1 p");
            assertEq(ls, t1[a][3], "LMSReference Table 1 ls");
            assertEq(4 + n * (t1[a][2] + 1), t1[a][4], "LM-OTS signature length");
        }
        for (uint256 b; b < 5; ++b) {
            assertEq(LMS.height(t2[b][0]), t2[b][1], "LMS Table 2");
            assertEq(Ref.height(t2[b][0]), t2[b][1], "LMSReference Table 2");
        }
        // Both libraries take exactly u32 q || LM-OTS signature || u32 type || m * h bytes, nothing else.
        for (uint256 a; a < 4; ++a) {
            for (uint256 b; b < 5; ++b) {
                uint256 len = 4 + t1[a][4] + 4 + m * t2[b][1];
                // forge-lint: disable-next-line(unsafe-typecast)
                bytes memory pk = abi.encodePacked(uint32(t2[b][0]), uint32(t1[a][0]), bytes16(0), bytes32(0));
                bytes memory sig = new bytes(len);
                _put32(sig, 4, t1[a][0]);
                _put32(sig, 4 + t1[a][4], t2[b][0]);
                h.root(pk, "m", sig); // the exact length: no revert
                h.refRoot(pk, "m", sig);
                bytes memory short = new bytes(len - 1);
                for (uint256 i; i < len - 1; ++i) {
                    short[i] = sig[i];
                }
                try h.root(pk, "m", short) {
                    assertTrue(false, "LMS accepted a short signature");
                } catch (bytes memory e) {
                    assertEq(bytes4(e), LMS.BadLmsSignature.selector);
                }
                try h.refRoot(pk, "m", short) {
                    assertTrue(false, "LMSReference accepted a short signature");
                } catch (bytes memory e) {
                    assertEq(bytes4(e), Ref.BadLmsSignature.selector);
                }
            }
        }
    }

    function _put32(bytes memory b, uint256 offset, uint256 v) private pure {
        for (uint256 i; i < 4; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            b[offset + i] = bytes1(uint8(v >> (24 - 8 * i)));
        }
    }

    // ------------------------------------------------------------ SHA-256 precompile missing

    /// On a chain where address 0x02 returns no data, every hash would read stale memory. The library
    /// must revert with `Sha256Failed` instead of returning a root.
    function test_sha256Precompile_emptyReturn_reverts() public {
        vm.mockCall(address(2), bytes(""), bytes(""));
        vm.expectRevert(LMS.Sha256Failed.selector);
        h.root(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
    }

    /// Only exactly 32 bytes of return data count as a hash.
    function test_sha256Precompile_wrongReturnSize_reverts() public {
        vm.mockCall(address(2), bytes(""), abi.encode(bytes32(0), bytes32(0)));
        vm.expectRevert(LMS.Sha256Failed.selector);
        h.root(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
    }

    // ------------------------------------------------------------ one test per return-size check (11 sites)
    //
    // `vm.mockCall` matches on a calldata prefix, so only the call whose input starts with `prefix`
    // gets empty return data; every other call reaches the real precompile and returns 32 bytes. With
    // the check after that one call deleted, nothing reverts (each later check reads its own call's
    // size), so each test below fails if and only if its own site's check is missing.
    //
    // The vector is RFC 8554 Test Case 2, top level (H10/W4, q = 3). Prefixes, all distinct because
    // bytes 20..21 differ (digit index i < 265 for a chain call, 0x8181/0x8080/0x8282/0x8383 otherwise):
    //   message hash  I || u32(q) || 0x8181
    //   chain step    I || u32(q) || u16(i) || u8(j), exactly one call per (i, j)
    //   Kc            I || u32(q) || 0x8080
    //   leaf          I || u32(2^h + q) || 0x8282
    //   path, level 0 I || u32((2^h + q) >> 1) || 0x8383 (each tree level has its own node number)

    uint256 constant TC2_NODE = 1024 + 3; // 2^h + q of CASE2_SIG0

    function _tc2() private pure returns (bytes16 I, uint32 q) {
        I = bytes16(_slice32(V.CASE2_PUB0, 8));
        q = uint32(bytes4(_slice32(V.CASE2_SIG0, 0)));
        assertEq(q, 3);
    }

    /// @dev A digit index i whose coef is 0 in CASE2_SIG0, found with the reference library before any
    ///      mock is set. With w = 4 (2^w - 1 = 15) a digit of 0 runs j = 0 .. 14 through the chain loop:
    ///      the unrolled loop takes a = 0, 4, 8 (it stops when a + 3 >= 15) and hits its four calls with
    ///      j = a, a + 1, a + 2, a + 3; then a = 12, so the two-call block hits j = 12 and 13, and the
    ///      single call hits j = 14. So (i, 0), (i, 1), (i, 2), (i, 3) land on the four unrolled calls,
    ///      (i, 12) and (i, 13) on the two-call block, (i, 14) on the single call, one call each.
    function _zeroDigit() private pure returns (uint16) {
        (bytes16 I, uint32 q) = _tc2();
        bytes memory Qc =
            Ref.withChecksum(Ref.messageHash(I, q, _slice32(V.CASE2_SIG0, 8), V.CASE2_PUB1), 4, 4);
        for (uint256 i; i < 67; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            if (Ref.coef(Qc, i, 4) == 0) return uint16(i);
        }
        revert("no zero digit");
    }

    function _emptyAt(bytes memory prefix) private {
        (bytes32 tc,,) = h.root(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
        assertEq(tc, _slice32(V.CASE2_PUB0, 24), "accepted before the mock");
        vm.mockCall(address(2), prefix, bytes(""));
        vm.expectRevert(LMS.Sha256Failed.selector);
        h.root(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
    }

    function _chainAt(uint8 j) private {
        (bytes16 I, uint32 q) = _tc2();
        _emptyAt(abi.encodePacked(I, q, _zeroDigit(), j));
    }

    function test_sha256Site01_messageHash() public {
        (bytes16 I, uint32 q) = _tc2();
        _emptyAt(abi.encodePacked(I, q, uint16(0x8181)));
    }

    function test_sha256Site02_chainUnrolledFirst() public {
        _chainAt(0);
    }

    function test_sha256Site03_chainUnrolledSecond() public {
        _chainAt(1);
    }

    function test_sha256Site04_chainUnrolledThird() public {
        _chainAt(2);
    }

    function test_sha256Site05_chainUnrolledFourth() public {
        _chainAt(3);
    }

    function test_sha256Site06_chainPairFirst() public {
        _chainAt(12);
    }

    function test_sha256Site07_chainPairSecond() public {
        _chainAt(13);
    }

    function test_sha256Site08_chainSingle() public {
        _chainAt(14);
    }

    function test_sha256Site09_kc() public {
        (bytes16 I, uint32 q) = _tc2();
        _emptyAt(abi.encodePacked(I, q, uint16(0x8080)));
    }

    function test_sha256Site10_leaf() public {
        (bytes16 I,) = _tc2();
        // forge-lint: disable-next-line(unsafe-typecast)
        _emptyAt(abi.encodePacked(I, uint32(TC2_NODE), uint16(0x8282)));
    }

    function test_sha256Site11_path() public {
        (bytes16 I,) = _tc2();
        // forge-lint: disable-next-line(unsafe-typecast)
        _emptyAt(abi.encodePacked(I, uint32(TC2_NODE >> 1), uint16(0x8383)));
    }

    // ------------------------------------------------------------ exact lengths and known type codes

    /// `parsePublicKey` alone refuses an LMS type code outside Table 2 (5..9), the LM-OTS type staying
    /// valid: 0, 4 and 10 (0x0a, one past each end of the table) and 2^32 - 1.
    function test_parsePublicKey_unknownLmsType_reverts() public {
        uint32[4] memory bad = [uint32(0), 4, 0x0a, type(uint32).max];
        for (uint256 k; k < bad.length; ++k) {
            bytes memory pk = bytes.concat(bytes4(bad[k]), _tail(V.CASE2_PUB0, 4));
            vm.expectRevert(LMS.BadLmsPublicKey.selector);
            h.parse(pk);
        }
        (uint256 lmsType,,,) = h.parse(V.CASE2_PUB0); // the unchanged key parses
        assertEq(lmsType, 6);
    }

    /// A valid 56-byte key with one byte appended is refused by `parsePublicKey` and by verification.
    function test_publicKey_oneByteLonger_reverts() public {
        bytes memory pk = bytes.concat(V.CASE2_PUB0, hex"00");
        vm.expectRevert(LMS.BadLmsPublicKey.selector);
        h.parse(pk);
        vm.expectRevert(LMS.BadLmsPublicKey.selector);
        h.root(pk, V.CASE2_PUB1, V.CASE2_SIG0);
    }

    /// A valid signature with one byte appended is refused: the four RFC 8554 signatures (H5/W8,
    /// H10/W4) and one fixture signature for each W (H5, leaf 0).
    function test_signature_oneByteLonger_reverts() public {
        _longerSig(V.CASE1_PUB0, V.CASE1_PUB1, V.CASE1_SIG0);
        _longerSig(V.CASE1_PUB1, V.CASE1_MESSAGE, V.CASE1_SIG1);
        _longerSig(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0);
        _longerSig(V.CASE2_PUB1, V.CASE2_MESSAGE, V.CASE2_SIG1);
        string memory json = vm.readFile(FIXTURE);
        string[4] memory keys = [".H5W1", ".H5W2", ".H5W4", ".H5W8"];
        for (uint256 k; k < 4; ++k) {
            _longerSig(
                vm.parseJsonBytes(json, string.concat(keys[k], ".pk")),
                vm.parseJsonBytes(json, string.concat(keys[k], ".m0")),
                vm.parseJsonBytes(json, string.concat(keys[k], ".s0"))
            );
        }
    }

    /// The signature verifies as given; one byte longer it reverts.
    function _longerSig(bytes memory pk, bytes memory message, bytes memory sig) private {
        (bytes32 tc,,) = h.root(pk, message, sig);
        assertEq(tc, _slice32(pk, 24), "valid as given");
        vm.expectRevert(LMS.BadLmsSignature.selector);
        h.root(pk, message, bytes.concat(sig, hex"00"));
    }

    function _tail(bytes memory b, uint256 from) private pure returns (bytes memory out) {
        out = new bytes(b.length - from);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[from + i];
        }
    }

    // ------------------------------------------------------------ valid signatures at both edges, all 20 sets

    function test_edges_allParameterSets() public {
        string memory json = vm.readFile(FIXTURE);
        uint256[5] memory hs = [uint256(5), 10, 15, 20, 25];
        uint256[4] memory ws = [uint256(1), 2, 4, 8];
        for (uint256 b; b < 5; ++b) {
            for (uint256 a; a < 4; ++a) {
                string memory key = string.concat("H", vm.toString(hs[b]), "W", vm.toString(ws[a]));
                bytes memory pk = vm.parseJsonBytes(json, string.concat(".", key, ".pk"));
                assertEq(uint32(bytes4(pk)), b + 5, "lms type");
                _edge(pk, json, key, "0", 0);
                _edge(pk, json, key, "1", (uint256(1) << hs[b]) - 1);
            }
        }
    }

    function _edge(bytes memory pk, string memory json, string memory key, string memory n, uint256 q) private {
        bytes memory message = vm.parseJsonBytes(json, string.concat(".", key, ".m", n));
        bytes memory sig = vm.parseJsonBytes(json, string.concat(".", key, ".s", n));
        bytes32 t1 = _slice32(pk, 24); // T[1]
        (bytes32 tc, uint256 gotQ, uint256 gasUsed) = h.root(pk, message, sig);
        assertEq(tc, t1, string.concat(key, " q", n));
        assertEq(gotQ, q, "leaf number");
        assertEq(h.refRoot(pk, message, sig), t1, "reference");
        _digitEnds(pk, message, sig, string.concat(key, " q", n), q);
        message[0] ^= bytes1(0x01);
        (tc,,) = h.root(pk, message, sig);
        assertTrue(tc != t1, "another message");
        emit log_named_uint(string.concat("gas ", key, " q", n), gasUsed);
    }

    /// @dev W1 and W2 only: the Q || Cksm(Q) digits, computed with the reference, include 0 and 2^w - 1.
    function _digitEnds(bytes memory pk, bytes memory message, bytes memory sig, string memory label, uint256 q)
        private
        pure
    {
        (uint256 w, uint256 p, uint256 ls) = Ref.otsParams(uint32(bytes4(_slice32(pk, 4))));
        if (w > 2) return;
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes32 Q = Ref.messageHash(bytes16(_slice32(pk, 8)), uint32(q), _slice32(sig, 8), message);
        bytes memory Qc = Ref.withChecksum(Q, w, ls);
        bool zero;
        bool full;
        for (uint256 i; i < p; ++i) {
            uint256 d = Ref.coef(Qc, i, w);
            zero = zero || d == 0;
            full = full || d == (1 << w) - 1;
        }
        assertTrue(zero, string.concat(label, " has a digit 0"));
        assertTrue(full, string.concat(label, " has a digit 2^w - 1"));
    }

    // ------------------------------------------------------------ gas of the RFC 8554 vectors

    function test_gas_rfc8554() public {
        _gas(V.CASE1_PUB0, V.CASE1_PUB1, V.CASE1_SIG0, "gas H5/W8 case1 level0");
        _gas(V.CASE1_PUB1, V.CASE1_MESSAGE, V.CASE1_SIG1, "gas H5/W8 case1 level1");
        _gas(V.CASE2_PUB0, V.CASE2_PUB1, V.CASE2_SIG0, "gas H10/W4 case2 level0");
        _gas(V.CASE2_PUB1, V.CASE2_MESSAGE, V.CASE2_SIG1, "gas H5/W8 case2 level1");
    }

    function _gas(bytes memory pk, bytes memory message, bytes memory sig, string memory label) private {
        (bytes32 tc,, uint256 gasUsed) = h.root(pk, message, sig);
        assertEq(tc, bytes32(_slice32(pk, 24)));
        emit log_named_uint(label, gasUsed);
    }

    function _slice32(bytes memory b, uint256 offset) private pure returns (bytes32 x) {
        assembly ("memory-safe") {
            x := mload(add(add(b, 0x20), offset))
        }
    }
}
