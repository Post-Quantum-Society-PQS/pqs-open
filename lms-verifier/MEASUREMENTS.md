# Gas for one verification

Source measured: `src/LMS.sol`, SHA-256 `d789d6099ab57919c57e92bc54ae3ac15320a5bc373ca43791283086c4ff888f`. The `src/LMS.sol` in this folder (SHA-256 `377c3d3a92f39c6c3932c3ac6d9dc02b73a601edb9a603e9c053529873c7e0f8`) differs from it only in its SPDX comment line; the figures were not re-measured.
Compiler: solc 0.8.38, optimizer on, 10000 runs, EVM version `osaka` (from `foundry.toml`). Forge 1.8.7.

**What the number is.** The gas used by one call of `LMS.candidateRoot`, read with `gasleft()` before and after the call inside the test harness (`LmsEdgeHarness.root` in `test/LMSEdges.t.sol`; `LmsHarness.root` in `test/LMS.t.sol` does the same). It includes all hashing (SHA-256 precompile calls, each followed by its return-size check) and memory use of the verification. It excludes the transaction base cost, calldata cost, the external call into the harness, ABI decoding, `LMS.parsePublicKey` and the final comparison with the stored root.

The cost of the one-time signature part depends on the digits of the message hash, so another message under the same parameter set gives a somewhat different number. Each figure below is one verification of one valid signature.

All figures are reproducible from this folder with:

```
forge test --offline -vv
```

## Every parameter set

Signatures from `test/fixtures/lms-edges.json` (`test_edges_allParameterSets`): one key per set, one signature at leaf 0 and one at leaf 2^h − 1.

| LMS type | W1 leaf 0 / last | W2 leaf 0 / last | W4 leaf 0 / last | W8 leaf 0 / last |
|---|---|---|---|---|
| H5 | 113665 / 109997 | 88200 / 91028 | 146142 / 123736 | 1219459 / 1156082 |
| H10 | 114800 / 117352 | 95136 / 94503 | 148225 / 140920 | 1094889 / 1158098 |
| H15 | 116603 / 113603 | 92983 / 95069 | 150282 / 150282 | 969737 / 1096755 |
| H20 | 118610 / 120246 | 93605 / 94341 | 167125 / 144978 | 1162192 / 1162132 |
| H25 | 116497 / 117441 | 96331 / 100636 | 154239 / 154199 | 1037292 / 1164195 |

## RFC 8554 Appendix F vectors

`test_gas_rfc8554` (and `test_rfc8554_case1`/`_case2`, which print the same figures):

| Vector | Parameter set | Gas |
|---|---|---|
| Test Case 1, top level | H5 / W8 | 1092646 |
| Test Case 1, second level | H5 / W8 | 1029314 |
| Test Case 2, top level | H10 / W4 | 155523 |
| Test Case 2, second level | H5 / W8 | 1092746 |

## Reading the numbers

W8 costs about one million gas per verification and W4 about 120 to 170 thousand. Tree height adds little: each level of the path is one more hash. W1 and W2 cost less gas to verify but have longer signatures (more calldata, which these figures do not include).
