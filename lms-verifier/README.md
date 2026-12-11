# LMS signature verifier in Solidity (RFC 8554)

**Licence:** `src/`, `test/` (except `test/utils/Rfc8554Vectors.sol`, see `THIRD-PARTY.md`), `foundry.toml`, `remappings.txt`, `README.md`, `MEASUREMENTS.md` and `THIRD-PARTY.md` under Apache-2.0 (`LICENSE`). `lib/forge-std/` keeps its own licences (see `THIRD-PARTY.md`).

**Unaudited research code. Not for use with funds or admin rights.**

## What it is

A Solidity library, `src/LMS.sol`, that checks a single-level Leighton-Micali (LMS) hash-based signature as defined in RFC 8554. Given a public key, a message and a signature, it computes the public key candidate Tc (RFC 8554 Algorithm 6a, with Algorithm 4b inside). The caller accepts the signature only if Tc equals the root T[1] stored in its copy of the public key. Every hash is SHA-256 through the EVM precompile at address `0x02`.

`src/LMSReference.sol` is not needed to verify signatures: `LMS.sol` imports nothing. It is a slower, readable version written to follow the RFC's pseudocode, kept only so the tests can compare the optimised library with it. It is not meant for use on chain. `LMSReference.sol` has its own parameter tables and imports nothing from `LMS.sol`.

## What it verifies

- Hash: SHA-256, n = m = 32 bytes.
- LM-OTS types (RFC 8554 Table 1): `LMOTS_SHA256_N32_W1`, `_W2`, `_W4`, `_W8` (typecodes 1 to 4).
- LMS types (RFC 8554 Table 2): `LMS_SHA256_M32_H5`, `_H10`, `_H15`, `_H20`, `_H25` (typecodes 5 to 9).
- Any of the 20 combinations. A wrong length, an unknown or mismatched typecode, or a leaf number outside the tree reverts with `BadLmsSignature` or `BadLmsPublicKey`. `Sha256Failed` is raised if a call to the SHA-256 precompile fails or does not return exactly 32 bytes. The library assumes the standard SHA-256 precompile at address `0x02`.

The return-size check is there for a chain that has no SHA-256 precompile at `0x02`: there the call succeeds with no data, and without the check the library would compute from stale memory instead of reverting.

Byte layouts are the RFC's, big-endian: public key `u32 lmsType | u32 otsType | I (16) | T[1] (32)`, 56 bytes; signature `u32 q | u32 otsType | C (32) | y[0..p-1] | u32 lmsType | path[0..h-1]`.

## What it does not do

- No key generation and no signing.
- No state handling. LMS is a stateful scheme: each one-time leaf must sign only once. A leaf used twice breaks the scheme, and this code cannot see that; keeping track of used leaves is the signer's job.
- No HSS. It checks one LMS level. A caller that needs HSS must chain the levels itself.
- Only the 20 parameter sets of RFC 8554 (SHA-256, 32-byte hashes). Sets with 24-byte hashes (SHA-256/192) or with SHAKE256 are not supported.
- It returns the candidate root; comparing it with the stored root is the caller's job.

## Running the tests

Needs Foundry (`forge`) and solc 0.8.38 (`foundry.toml` pins it; the EVM version is `osaka` because the library uses `mcopy`).

```
forge build --offline
forge test --offline -vv
```

`--offline` keeps `forge` from downloading anything, so solc 0.8.38 must already be installed for `forge`. On a run with Forge 1.8.7 the tests printed `Ran 2 test suites` and `34 tests passed, 0 failed, 0 skipped (34 total tests)`.

`test/LMS.t.sol` checks the RFC 8554 Appendix F vectors (`test/utils/Rfc8554Vectors.sol`, both test cases, both levels of each) and these rejects: a flipped bit in the signature, in the message and in the public key, a wrong leaf index, a leaf index outside the tree, a signature one byte longer or one byte shorter (for the four RFC signatures and for all 20 parameter sets), a signature one path node short, a wrong typecode in the signature or the public key, and another key's signature. A fuzz test compares the library with the readable reference on random input across all 20 parameter sets. `-vv` also prints the gas of each vector's verification.

`test/LMSEdges.t.sol` checks the parameter tables against RFC 8554 Tables 1 and 2 as literals, valid signatures at leaf 0 and leaf 2^h − 1 for all 20 parameter sets (`test/fixtures/lms-edges.json`, made with this project's own signer from a deleted throwaway seed), that for W1 and W2 each of these fixture signatures has a Winternitz digit 0 and a digit 2^w − 1 (computed with the readable reference `LMSReference.sol`), a SHA-256 precompile that returns no data or the wrong length, an unknown LMS typecode refused by `parsePublicKey` alone, a public key one byte longer, and a valid signature one byte longer (the four RFC signatures and one fixture signature per W).

Cross-checked against a second, independent implementation of RFC 8554, on 672 cases: 32 valid signatures (28 made with this project's own signer, 4 from RFC 8554) were accepted by both; 608 tampered cases were rejected by both; the two disagreed on the other 32. Those 32 are each valid signature with one zero byte added at the end: the other implementation accepted them, and `LMS.sol` rejects them, because RFC 8554 (Algorithm 6a) requires the signature to have the exact length. That cross-check was run by AI workers of the project; its inputs and the other implementation are not in this folder, so it cannot be rerun from here.

`MEASUREMENTS.md` gives the gas for one verification per parameter set.

## Prior work

Other on-chain hash-based signature verifiers exist. This one was written from the RFC text.

## Files

| Path | What |
|---|---|
| `src/LMS.sol` | the verifier |
| `src/LMSReference.sol` | readable reference, used by the tests |
| `test/LMS.t.sol`, `test/LMSEdges.t.sol` | tests |
| `test/fixtures/lms-edges.json` | public keys, messages and signatures for the edge tests |
| `test/utils/Rfc8554Vectors.sol` | RFC 8554 Appendix F vectors |
| `lib/forge-std/` | test helpers, see `THIRD-PARTY.md` |
| `MEASUREMENTS.md` | gas figures |
| `THIRD-PARTY.md` | third-party files and their licences |
| `SECURITY.md`, `CONTRIBUTING.md` | how to report a security problem; how to propose a change |
| `LICENSE` | Licence |
| `MANIFEST.sha256` | SHA-256 of every other file |

## Questions

**Is elliptic-curve cryptography broken?** As of 10 December 2026 the project knows of no public evidence that it is: no recovered key and no forged signature has been shown in public. On 2 December 2026 US agencies said that American companies working on advanced AI had disclosed discoveries that affect the security of some cryptography currently in use, and that these are no immediate and widespread threat; on 5 December two AI labs said they had found such weaknesses. None of these statements named an algorithm. An NSA advisory from the same week, as other pages quote it, tells operators of national security systems to check for algorithms outside its approved suite and lists among them elliptic curves other than P-384 and P-521; as quoted, it does not say that any algorithm is broken. The project has not read the advisory itself. On 6 December the Ethereum Foundation said that one curve, BN254, which is used for proofs and not for account signatures, should be treated as insecure. Sources: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities , https://www.anthropic.com/news/joint-statement-cryptography , https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html (quotes the advisory), https://blog.ethereum.org/2026/12/06/bn254-security-warning . A hash-based signature such as LMS rests on the hash function (and on the signer never reusing a leaf), so a verifier for it is worth having ready either way.

**Why does this name no project?** The verifier checks signatures; it makes no claim about any real contract, key or holder. The test keys were generated for the tests or come from RFC 8554.

**Can you check my contract?** This library checks one LMS signature; it does not review contracts. It is unaudited research code, not for use with funds or admin rights. Questions are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## How this was made

The verifier, its readable reference, the tests, the fixtures, the gas figures and these texts were produced with AI models, directed and published by the maintainer. The cross-check above was run by AI workers of the project. No person has checked the code or the tests, and there has been no outside audit.

## Who publishes this

Published in the repository https://github.com/Post-Quantum-Society-PQS/pqs-open by Post Quantum Society (PQS), an open source project maintained by Ilan Rakhmanov.

Post Quantum Society (PQS) has no token, no sale and no airdrop; anything that claims otherwise is not from it.
