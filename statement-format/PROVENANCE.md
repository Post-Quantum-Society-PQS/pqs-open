**DRAFT for comment, part of release one. Not a standard.**

# Provenance

This file says where the tables and the example come from, using only what the files and SPEC.md record. Where nothing is recorded, it says "source not recorded".

## How this was made

The tables, the example and this file were produced with AI models, directed and published by the maintainer (see "How this was made" in `README.md`).

## `spec/codes.json`

The machine copy of SPEC.md §6.17: 109 codes, in the same order (SPEC.md §0). `spec/test_codes.py` checks that the two agree. It is not taken from an outside source.

## `spec/forks.json`

Each row names its source. The project's notes record that every value was read on 2026-12-07 from the source named next to it.

- `eip155:1` from header timestamp 1746612311: `prague` (https://github.com/ethereum/execution-specs/blob/master/docs/specs/protocol_history.md)
- `eip155:1` from header timestamp 1764798551: `osaka` (https://github.com/ethereum/execution-specs/blob/master/docs/specs/protocol_history.md)
- `eip155:56` from header timestamp 1742436600: `prague` (https://github.com/bnb-chain/bsc/blob/master/params/config.go)
- `eip155:56` from header timestamp 1777343400: `osaka` (https://github.com/bnb-chain/bsc/blob/master/params/config.go)

## `spec/tickers.json`

SPEC.md "Non-normative notes" names the sources, read on 7 December 2026: the issuers' own public pages for USDT (`https://tether.to/en/supported-protocols/`) and USDC (`https://developers.circle.com/stablecoins/usdc-contract-addresses`). Neither page was checked against chain state. The table is a lookup of public token contracts, not a finding about the issuers.

## `examples/statement.json`

Made up for the project as a test input for the (unreleased) verifier: holder "Example Ltd" at `example.com`, filler addresses and block hashes. The one real value is the USDT contract on `eip155:1`, taken from `spec/tickers.json`. Source otherwise not recorded. Its validity under SPEC.md was not checked by a released tool.
