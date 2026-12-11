**DRAFT for comment, part of release one. Not a standard.** **Licences:** `spec/test_codes.py`, the JSON tables in `spec/` and `examples/` under Apache-2.0 (`LICENSE`); `SPEC.md`, `README.md` and `PROVENANCE.md` under CC BY 4.0 (`LICENSE-docs`).

# Exposure statement format `exposure-statement` 1.0 (draft)

An exposure statement is a JSON document in which a holder states, at one moment, which addresses it holds on which chains, how much is behind keys whose public key has appeared on chain, who can act on its contracts, and how it migrated. A holder officer and an auditor each sign it with a hash-based signature (SLH-DSA, FIPS 205). This folder holds the format's specification, its tables of codes, forks and tickers, one example statement, and a test that the code table and the specification agree.

**What a statement proves today.** A statement checked today proves two signatures, not a position. The checks for claims 1 to 4 (holdings, exposure, admin surface, migrations) are specified here, but no verifier for them is released. Claims 5 to 8 rest on the auditor by design.

## Files

| File | What it is |
|---|---|
| `SPEC.md` | The specification (normative) |
| `spec/codes.json` | The closed list of reason codes, the machine copy of SPEC.md §6.17 |
| `spec/forks.json` | Fork table for EVM chains (rule E-9) |
| `spec/tickers.json` | Ticker table: token contract per (chain, ticker) for two public stablecoins (rule D-7). A lookup table, not a finding about the issuers |
| `spec/test_codes.py` | Test that SPEC.md, `codes.json` and `tickers.json` agree |
| `examples/statement.json` | One example statement, unsigned |
| `PROVENANCE.md` | Where the tables and the example come from |
| `LICENSE`, `LICENSE-docs` | Licences |
| `SECURITY.md`, `CONTRIBUTING.md` | How to report a security problem; how to propose a change |
| `MANIFEST.sha256` | SHA-256 of every other file |

## Which sections are the format, and which describe a verifier

| SPEC.md section | What it is |
|---|---|
| §0 Conventions | Format: types, time, number and address forms |
| §5.2 Statement document (5.2.1 to 5.2.9) | **Format**: every field of a statement, the eight claims, classes |
| §5.4 and §6.1 Canonical bytes and hash (C) | **Format**: the bytes that are hashed and signed |
| §5.5.1 Control graph document fields | **Format** of claim 3's graph; its vocabulary is the control spec `control-1`, published separately (`control-spec.md` with its data files) |
| §5.6, §5.7 EVM and Bitcoin proof files | **Format** of the proof files a statement is checked against |
| §5.8.1, §5.8.3 to §5.8.6 Scheme, signature rows, key file, DNS record, anchored key record | **Format**: the two signatures and where their keys are published |
| §5.9 Anchoring, §5.10 Auditor challenge | **Format** of anchors and of the auditor's challenge |
| §6.2 Document structure (D), §6.3 Time (T) | Rules a statement must meet; checked by a verifier |
| §6.17 Every code | **Reason codes**: the closed list, with place, verdict and exit status |
| §4.4.1 `ProvenState`, §5.1 Commands, §5.3 Holder list, §5.5.2 and §5.5.3, §5.8.2, §5.8.7, §5.11 Machine output | Verifier and tool behaviour. The tool these sections name (`pes`) is not released |
| §6.4 to §6.16 (claims, P, E, B, V, G, W, X, S/K, A, AU, DF, M) | How a verifier checks each claim and prints the result. Specified; no released tool implements them |
| "Built-in control-1 files" | Hashes a verifier checks its installed control files against: 52 files of the published control spec `control-1`: its 7 data files, 44 cases and README |
| "Non-normative notes" | Sources, OpenSSL commands, known limits |

## How to run the test

Stdlib Python only. Run on Python 3.14.7. From this folder:

```
python3 -m unittest spec.test_codes -v
```

On a run on Python 3.14.7 it printed `Ran 5 tests` and `OK`.

## What it does not do

- No verifier is released. Nothing here checks a real statement.
- The example statement is made up (holder "Example Ltd", addresses like `0x1111…1111`, filler block hashes). It is unsigned. It names one real token contract, taken from the ticker table, only to show how a token row looks.
- A statement does not prove that its list of addresses is complete.
- A statement says nothing about any time after the moment it describes.
- "Hidden key" means no public key for the address was seen on any chain read. As SPEC.md §5.2.9 says, it does not mean "post-quantum".
- The format makes no claim about any real holder or contract. It has had no outside review.

As of December 2026 the project found no published format in which a holder states which addresses it holds and how much sits behind keys whose public key has appeared on chain, signed by the holder and an auditor. Signed proof-of-reserves formats cover part of this, and one per-client score of holdings behind such keys has been reported in the press. Comments are welcome.

## Questions

**Is elliptic-curve cryptography broken?** As of 10 December 2026 the project knows of no public evidence that it is: no recovered key and no forged signature has been shown in public. On 2 December 2026 US agencies said that American companies working on advanced AI had disclosed discoveries that affect the security of some cryptography currently in use, and that these are no immediate and widespread threat; on 5 December two AI labs said they had found such weaknesses. None of these statements named an algorithm. An NSA advisory from the same week, as other pages quote it, tells operators of national security systems to check for algorithms outside its approved suite and lists among them elliptic curves other than P-384 and P-521; as quoted, it does not say that any algorithm is broken. The project has not read the advisory itself. On 6 December the Ethereum Foundation said that one curve, BN254, which is used for proofs and not for account signatures, should be treated as insecure. Sources: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities , https://www.anthropic.com/news/joint-statement-cryptography , https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html (quotes the advisory), https://blog.ethereum.org/2026/12/06/bn254-security-warning . A statement is signed with a hash-based scheme and says how much a holder keeps behind keys whose public key has been seen on chain, which is worth knowing either way.

**Why are no holders named?** The format and its example make no claim about any real holder or contract; the example holder is made up. The ticker table names the token contracts of two public stablecoins only so a reader can match a token row; that is a lookup, not a finding about the issuers.

**Can you check my contract?** Not with this draft: no verifier is released. Questions are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## How this was made

This draft, its tables, its test, its example and these texts were produced with AI models, directed and published by the maintainer. No person has checked them, and there has been no outside audit.

## Who publishes this

Published in the repository https://github.com/Post-Quantum-Society-PQS/pqs-open by Post Quantum Society (PQS), an open source project maintained by Ilan Rakhmanov.

Post Quantum Society (PQS) has no token, no sale and no airdrop; anything that claims otherwise is not from it.
