# Third-party values and public reference points

No source file of another project is copied into this folder. The scanner's Keccak-256 and its secp256k1
public-key recovery are written in its own files (`classify.py`, `ecrecover.py`), on the Python standard library
only.

| Where | What | Origin |
|---|---|---|
| `tests/test_S08a.py`, `test_eip155_vector` | the example transaction, its signature and its private key (`0x46…46`) | EIP-155 (https://eips.ethereum.org/EIPS/eip-155), published under CC0. The key is a published example: never use it for anything real. |
| comments of `exposure-scanner/patterns/*.py` and `sweep.py` | URLs of public contract sources | The scanner uses the function signatures, event signatures and storage slots of those interfaces (and of EIP-1967, EIP-1822, EIP-1167, EIP-7511 and EIP-7702). Only the URLs are given; nothing of those sources is copied. |

## Public contract addresses in the code

These addresses are used as fixed points of the chain, not as findings. This folder states no result about any of
them.

- Ethereum's deposit contract (`rpc.py`, `LIVE-READS.md`, `probe_calls.json` and four tests): the old-state check
  reads its code, balance and deposit count before a reading starts.
- Eleven deployments of one multisig wallet family's shared logic, by version (`sweep.py`): used to recognise
  which version a wallet runs from its code hash.
- Seven token contracts (`value.py`), two of them also in `test_probe.py` and `probe_calls.json`: the older
  scanner's `--values` option reads their supply and balances to price holdings. The two-reading count does not use
  `--values`.
- One Ethereum address in `exposure-scanner/test_btc.py` is used only as an input string that the Bitcoin scanner
  must refuse.
- Bitcoin address strings in `exposure-scanner/test_btc.py`, used to check that each address type is recognised:
  the example addresses of BIP-173 (`bc1qw508…`, `bc1qrp33…`) and BIP-350 (`bc1p0xlx…`), the P2SH example
  `3J98t1Wp…` that Bitcoin's documentation uses, and the address paid by the first block of the Bitcoin chain
  (`1A1zP1eP…`). Of the three Bitcoin strings in its list of addresses to refuse, two are these with the last
  character changed, so their checksums fail, and one is the BIP-350 address carrying the older bech32 checksum.
  Nothing reads these addresses on any chain.

Every other address in the tests is made up (`0x…0001`, repeated bytes and the like), and every host name in the
tests is made up (`.example`) or is a placeholder for a keyed address that holds no key.
