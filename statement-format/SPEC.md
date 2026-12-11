**DRAFT for comment, part of release one. Not a standard. No verifier for this format is released.**

# `exposure-statement` 1.0: normative specification

Status: draft normative text for verifiers of this format and the tools that write their inputs. It names the project's tool `pes` 1.0.0, which is not released. Format `exposure-statement`, version `1.0`; control spec `control-1`.

This document, the control spec `control-1` and the test vectors (not part of this draft) are the whole of what two independent verifiers share. Section numbers follow an earlier design document of the project, which is not released, so some section numbers are skipped.

## 0. Conventions

- **MUST**, **MUST NOT**, **MAY** are requirements a test cites by rule number (for example D-4). Every rule names the reason code it emits. The closed list of codes is §6.17; its one machine copy is `spec/codes.json`, which carries exactly the rows of §6.17 in the same order. No verifier emits a code outside §6.17, and every code of §6.17 has a rule here.
- **CS §n** is section n of the control spec `control-1` (published separately: `control-spec.md` with its data files). The control spec is the only definition of node kinds, powers, evidence kinds, reason codes, account classes, the graph schema, when a power is established, the route rules and the display strings. This document cites it and does not restate it. Where this document and the control spec differ, the control spec wins.
- **Tables of this spec** are files in `spec/`: `codes.json` (§6.17), `tickers.json` (D-7), `forks.json` (E-9). They are part of the spec; a new ticker row or fork row is a minor version (D-2).
- Examples use made-up names (`example.com`, `audit.example`, "Example Ltd").
- "[M]" marks a fact that this specification has not confirmed from a primary source. A vector that depends on an [M] fact MUST NOT be frozen until the fact is confirmed.

Types used throughout: `str` non-empty text unless "may be empty"; `int` whole number 0 to 2^53−1; `amount` decimal string of base units, no leading zeros (`"0"` allowed); `time` UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`; `hash32` `0x` + 64 lower-case hex; `hex` `0x` + an even number of lower-case hex digits; `base64` canonical RFC 4648 base64 (standard alphabet, padding present, unused pad bits zero, no white space or line breaks).

Type rules that hold everywhere (each failure is `D-TYPE` in a statement, `P-FORMAT` in a proof file, `K-FILE-INVALID` in a key file or key record):

- A `time` MUST be a valid RFC 3339 calendar date and time in UTC in exactly the form `YYYY-MM-DDTHH:MM:SSZ`: month 01 to 12, a day that exists in that month and year, hour 00 to 23, minute and second 00 to 59 (no second 60), ending in `Z`.
- `null` is never the same as an absent field. A field MAY be `null` only where its table names null; anywhere else `null` is invalid, and an absent required field is `D-MISSING-FIELD` (or `P-FORMAT` in a proof file).
- Every length limit (characters of a `str`, `asset`, `name` and so on) counts Unicode code points, with no normalisation.
- A `base64` value that is not canonical is invalid.
- **Domain form.** Every field or value that holds a domain (`holder.domain`, `claims.*.auditor.domain`, `signatures[].domain`, an `auditor` item's `signer`, the `domain` of a key file or key record, the `auditor=` of a challenge line) MUST have this one form: lower-case ASCII; at least two labels separated by `.`; each label 1 to 63 characters from `a`-`z`, `0`-`9` and `-`, not starting or ending with `-`; at most 253 characters in all; no trailing dot. A value outside the form (a trailing dot, upper case, an empty label) is invalid: `D-TYPE` (exit 2) for a statement field, signed or not, unsigned drafts included, except `signatures[].domain`, which is `S-DOMAIN` (S-4); `K-FILE-INVALID` in a key file or key record.

## 4.4.1 `ProvenState`: the read interface

Every check of the verifier MUST read chain state only through this interface. An implementation MUST NOT return a value it could not read: it returns `CannotCheck` with a code of §6.17. Three implementations exist: one built from a test dictionary (`FakeState`, for tests only, never used by the command line), one built from a proof file and the reader's block hash (`ProofState`), and one built from an endpoint (`LiveState`, used by `pes draft`, `pes prove` and `pes drift`, and by `pes verify` online only for an evidence chain listed with `read_at`, as V-3 and §6.8.1 allow).

```
class CannotCheck(NamedTuple): code: str             # a code of §6.17, e.g. "E-OPCODE"
class Return(NamedTuple):      data: bytes           # execution ended with STOP or RETURN
class Revert(NamedTuple):      data: bytes           # REVERT, or any exceptional halt except out of gas
class Account(NamedTuple):     nonce: int; balance: int; code_hash: bytes; storage_root: bytes; code: bytes
class Tx(NamedTuple):          raw: bytes; receipt: bytes; status: int; sender: bytes; block: int; index: int
class Header(NamedTuple):      number: int; timestamp: int; hash: bytes; fields: dict

class ProvenState(Protocol):
    chain: str        # CAIP-2 id
    number: int       # block number of the state
    timestamp: int    # that header's timestamp
    live: bool        # True only for LiveState
    def account(self, address: bytes) -> Account | CannotCheck               # absent account: Account(0, 0, KECCAK_EMPTY, EMPTY_ROOT, b"")
    def storage(self, address: bytes, slot: bytes) -> bytes | CannotCheck    # 32 bytes; absent slot: 32 zero bytes
    def call(self, at: bytes, data: bytes, sender: bytes) -> Return | Revert | CannotCheck   # value 0, rules E-5 to E-8
    def transaction(self, number: int, index: int) -> Tx | CannotCheck       # rules E-11, E-12
    def header(self, number: int) -> Header | CannotCheck                    # the state's header, or a linked older one (E-12)

class FakeState:      # implements ProvenState from a dict, for tests; never used by the CLI
    def __init__(self, chain: str, number: int, timestamp: int, accounts: dict, storage: dict,
                 calls: dict[tuple[bytes, bytes, bytes], Return | Revert | CannotCheck], txs: dict = {}, headers: dict = {})

def live_reader(chain: str):   # the live-row reader for a live chain (Tron, Solana), or None
```

- Out of gas in any call frame of a replayed call, whether the frame's caller catches it or not, MUST make the whole call `CannotCheck("E-GAS")`, never `Revert` or `Return`: the gas cap is the verifier's, not the chain's.
- Addresses are 20 raw bytes; slots and hashes 32 raw bytes. `KECCAK_EMPTY` is Keccak-256 of the empty string; `EMPTY_ROOT` is the root of the empty trie.
- A read on a chain that counts as not read MUST return `CannotCheck("R-CHAIN-NOT-READ")` (R-4).
- The Bitcoin side has no state; it is read through its proof file (§5.7) and rules B.

## 5. Interfaces and formats

### 5.1 Commands

One command, `pes`, run with Python 3.12 or later. Global flags: `--json` (machine output to standard output, §5.11), `--quiet`.

| Command | Purpose | Key flags | Exit |
|---|---|---|---|
| `pes doctor` | Report what is installed (for OpenSSL: its absolute path, its version line, and whether a built-in known-answer signature check gives both right answers), and the SHA-256 of each built-in `control-1` file compared with the list in section "Built-in control-1 files" | `--openssl PATH` | 0 all found and all hashes equal; 3 something missing or a hash differs. This catches a damaged or stale install, not a deliberately modified one |
| `pes draft LIST --out FILE --proofs DIR` | Draft a statement and its proof files | `--newest` (newest instead of last final block; printed as a warning), `--endpoint CHAIN=URL` (repeatable), `--no-proofs`, `--as-of ISO8601` (default: now, UTC, seconds) | 0 drafted; 2 list invalid; 3 could not read or prove |
| `pes prove FILE --chain CAIP2 --out FILE` | Build or rebuild one proof file for a drafted statement | `--endpoint` | 0; 2; 3 |
| `pes verify FILE` | Check a statement | `--proofs DIR` (files named per §5.6.4), `--proof CAIP2=FILE` (repeatable), `--anchors DIR` (§5.9), `--block-hash CAIP2=HASH` (repeatable; also `CAIP2@HEIGHT=HASH` for an extra block, §5.6.3), `--offline`, `--keys FILE` (repeatable; a key record, §5.8.7, or a bare key file), `--endpoint CHAIN=URL` (online only: finality, live chains), `--btc-node URL`, `--btc-index URL`, `--detail` (per-address lines; a target map, printed with a warning), `--now ISO8601` (for tests), `--openssl PATH` (an implementation setting: the OpenSSL that checks signatures, for an implementation that runs one; any other implementation accepts and ignores it), `--spec-dir DIR` (for tests: control spec files other than the built-in `control-1` copy; MUST always add `D-TEST-SPEC`), `--help-bitcoin` (prints the reader procedure of §6.7 and exits 0) | 0, 1, 2, 3 (§6.11) |
| `pes merge FILE AUDITOR.json --out FILE` | Put the auditor's sections into the draft | — | 0; 2 |
| `pes sign FILE --role officer\|auditor\|preparer --key PEM --name TEXT --domain DOMAIN` | Add one signature, signed with fresh randomness (the FIPS 205 hedged variant). It MUST verify the new signature with the same OpenSSL before writing and MUST write nothing unless that check gives `verified` | `--openssl PATH`, `--deterministic` (the deterministic variant, for test vectors only; printed as a warning) | 0; 2 (document invalid); 3 (OpenSSL missing or older than 3.5, the key is not of a scheme of §5.8.1, or the new signature did not verify) |
| `pes keys new --out PEM` | Make an SLH-DSA key with OpenSSL: SLH-DSA-SHA2-256s unless `--set` says otherwise. An `--out` that already exists (a link included) is refused and left as it is (exit 3) | `--set 128s\|192s\|256s` (default `256s`), `--openssl PATH` | 0; 3 |
| `pes keys publish PEM... --domain D --out FILE` | Write the key file and print the DNS records | `--endorse-with PEM` (old key signs the new file), `--revoke KEY_ID --reason TEXT` | 0; 2 |
| `pes keys check DOMAIN --out RECORD` | Fetch the key file over HTTPS and the DNS TXT records of a domain, check them against each other (K-3), write a key record (§5.8.7) | `--previous RECORD` (report key-set changes without an endorsement, K-5) | 0; 1 (mismatch); 3 (not reachable) |
| `pes challenge new FILE --auditor-domain D --out PRIVATE.json --text CHALLENGE.txt` | Auditor: make a challenge | `--accept-cannot-check` (AU-1; recorded in the private file) | 0; 2 (bad input); 3 (claims 1 to 4 not all reproduced or none listed, flag absent) |
| `pes challenge check PRIVATE.json RESPONSES.json FILE --out EVIDENCE.json` | Auditor: check responses | — | 0 all shown; 1 some failed; 2 bad input |
| `pes challenge purge FILE...` | Auditor: overwrite with zeros, sync and delete the named private files | — | 0; 2 (a file is not a challenge, response or evidence file) |
| `pes anchor prepare FILE --chain CAIP2 [--kind statement\|key --key-id ID]` | Print the payload and an unsigned transaction | — | 0 |
| `pes anchor prove --chain CAIP2 --tx ID --out DIR` | Build an anchor proof after the transaction is final | `--endpoint`, `--btc-node` | 0; 3 |
| `pes diff OLD NEW` | What changed between two statements (DF-1, DF-2) | `--detail` | 0 no material change; 1 material changes listed; 2 invalid input |
| `pes drift FILE` | What changed on chain since the statement (DF-3) | `--endpoint` | 0 nothing changed; 1 changes found; 3 could not read |
| `pes migrate OLD_0_2 --out LIST` | Convert a 0.2 document to a holder list (§5.3) | — | 0 (the list has placeholders that fail validation; it prints what to fill); 2 |

**Usage errors (exit 64).** A usage error prints no report, writes one line to standard error naming the flag (and the chain, where there is one), and exits 64. No code of §6.17 is emitted. `CAIP2=HASH` in `--block-hash` is shorthand for `CAIP2@<the chain's stated height>=HASH`; "chain and height" below means the pair after that expansion. There are two kinds:

- **Kind 1, needs only the command line**, detected at step 1 of X-1, before any file is read: a flag or flag value that does not parse (`--now` not a `time`, `--endpoint` not `CHAIN=URL`, an unknown flag); a `--block-hash` hash not in its chain's form (EVM chains `0x` + 64 lower-case hex; Bitcoin 64 lower-case hex without `0x`, in display byte order, the order block explorers show; hashes are compared byte for byte with `chains[].block_hash` by P-2, with no normalising, so upper case, a missing or extra `0x` or another length is a usage error); a `--block-hash` or `--proof` whose chain id is not in the table of §5.2.4; two `--proof` values for the same chain; two `--block-hash` values in the same form for the same chain and height.
- **Key files naming one domain**, detected at step 2 of X-1: two `--keys` files that both parse and name the same domain (K-2). This is a usage error, exit 64, with no verdict output.
- **Kind 2, needs the document**, detected at step 4 of X-1, after a successful structure pass and before the signature-field pass: a `--block-hash CAIP2=HASH` for a chain the statement does not list in `chains`, or lists without `block_hash`; a `--block-hash CAIP2@HEIGHT=HASH` whose chain and height the statement does not itself refer to (the stated height of that chain in `chains`, the `height` of a `migrations[]` entry on that chain, or the height of the newest header of an anchor file given with `--anchors` for that chain; §5.6.3, §5.9). Nothing is taken from a file that gets `P-FORMAT` or that does not parse under C-1 and C-2 (C-7), its header number included: such a file adds no height the statement refers to, and a `--block-hash CAIP2@HEIGHT=HASH` whose height nothing else refers to is then this usage error. The usage message MUST name every given file that failed to parse; two `--block-hash` values for the same chain and height in any mix of the two forms, equal or not.

A document that fails the structure pass exits 2, whatever its kind-2 flags say.

Endpoint lists (the default public endpoints of T-6 and of live reads) are an implementation setting, not part of this specification; a report MUST name every endpoint it read. An endpoint is named, in a report and in every error or log text, by its scheme, host and port only: the user part, the path and the query of its address can hold an access key and MUST NOT be printed.

Network use: all read-only, none in `--offline` mode.

| What | Protocol | Methods or requests | Used by |
|---|---|---|---|
| EVM chains | JSON-RPC over HTTPS (plain HTTP only to a loopback address, the reader's own node) | allow-list, exactly: `eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getCode`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getStorageAt`, `eth_call` (with `from`), `eth_getProof`, `eth_getTransactionByHash`, `eth_getTransactionReceipt`, `eth_getBlockReceipts`. Any other method MUST be refused before sending | draft, prove, drift, anchor prove, verify online (T-6, and the live read of an evidence chain listed with `read_at`, V-3) |
| Tron | TronGrid-compatible HTTP API | account and transaction reads | draft, verify online |
| Solana | JSON-RPC | account and token reads | draft, verify online |
| Bitcoin | Bitcoin Core JSON-RPC (the reader's node); Esplora HTTP API (the reader's index) | `getblockhash`, `getblockheader`, `gettxout`, `scantxoutset`; Esplora address, transaction and outspend reads (§6.7) | verify, anchor prove, draft |
| Keys | HTTPS GET of the `.well-known` key file; DNS TXT query | — | verify online, keys check |

No command sends a transaction. No command reads a private key except `pes sign` and `pes keys new`, which pass a key file path to OpenSSL and MUST NOT load the key into the tool's own memory. An implementation that checks signatures by running an outside program MUST pass it a fixed argument list with no shell, MUST NOT pass text from a statement, key file, key record, flag value or environment as an option, and MUST treat every answer other than that program's exact success answer as not verified (S-2). The verifier MUST NOT use any scanner code: the control graph is recomputed from proofs and the control spec only.

### 5.2 Statement document, version 1.0

A statement is one JSON object. **Every object in the document has a closed set of fields: an unknown field anywhere is an error** (D-3). Types as §0.

#### 5.2.1 Top level

| Field | Type | Req | Meaning |
|---|---|---|---|
| `format` | `"exposure-statement"` | yes | fixed |
| `version` | `"1.0"` | yes | exactly `1.` followed by a minor number without leading zeros (`1.0`, `1.1`, …; `1.00` and `1.01` are invalid). A 1.0 verifier fully reads `1.0`; for `1.k`, k > 0, D-2 applies |
| `holder` | object §5.2.2 | yes | who states the position |
| `as_of` | time | yes | the moment the statement describes (T-1) |
| `valid_until` | time | yes | after this the verifier prints the expiry line (T-3, T-4) |
| `snapshot_method` | object §5.2.3 | yes | how the blocks were chosen |
| `chains` | list §5.2.4 | yes | one row per chain read; at least one |
| `scope` | object §5.2.5 | yes | what is in and out |
| `reconciliation` | list §5.2.6 | yes, may be empty | listed totals against an outside figure |
| `previous` | object §5.2.7 or `null` | yes | the holder's previous statement |
| `claims` | object §5.2.8 | yes | exactly the eight members |
| `note` | str, may be empty | no | free text, not checked |
| `signatures` | list §5.8.3 | no | not part of the canonical bytes |

#### 5.2.2 `holder`

| Field | Type | Req | Meaning |
|---|---|---|---|
| `name` | str ≤ 200 characters | yes | legal or trading name |
| `domain` | str in the domain form of §0 | yes | the canonical domain; key file and statement are published there (K-1) |
| `entities` | list of str, ≥ 1 | yes | legal entities whose assets are in scope |

#### 5.2.3 `snapshot_method`

| Field | Type | Req | Meaning |
|---|---|---|---|
| `kind` | `"holder-chosen"` \| `"auditor-chosen"` \| `"beacon"` | yes | who picked the blocks |
| `announced` | str | if and only if `kind` is `beacon` | where and when the rule was announced. Not checked; rests on the auditor |
| `detail` | str | no | free text |

#### 5.2.4 `chains[]`

One row per chain read, in any order, unique by `chain`. The v1 chains and their fixed roles are exactly these. In a document of version `1.0`, any other `chain` value is invalid (`D-CHAINS`, exit 2). In a document whose minor version is higher than the verifier's (`1.k`, k > 0, for a 1.0 verifier), a chain value not in this table is a chain added by that minor version (D-2): a `chains` entry, row or node on it gets only the checks that need no knowledge of the chain (CAIP-2 syntax `namespace:reference`, known field names and their types); its `role` check (D-19), its address form (D-4), its `token` rule (D-7) and its class-kind rule (D-8) are skipped; and the verifier emits `P-UNKNOWN-CHAIN` (exit 3) with every check that needs that chain "cannot check" (P-1). In a document of the verifier's own minor version or lower, the same input is `D-CHAINS`, exit 2:

| CAIP-2 id | Chain | Role |
|---|---|---|
| `bip122:000000000019d6689c085ae165831e93` | Bitcoin | `table` |
| `eip155:1` | Ethereum | `table` |
| `eip155:56` | BNB Chain | `table` |
| `eip155:42161` | Arbitrum One | `evidence` |
| `eip155:8453` | Base | `evidence` |
| `eip155:10` | Optimism | `evidence` |
| `eip155:137` | Polygon PoS | `evidence` |
| `tron:728126428` | Tron | `live` if any row is on Tron, else `evidence` |
| `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` | Solana | `live` |

Sources for the two non-EVM ids, read on 7 December 2026 in the CAIP namespaces repository: `https://raw.githubusercontent.com/ChainAgnostic/namespaces/main/solana/caip2.md` (Solana mainnet `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, the first 32 characters of the genesis hash) and `https://raw.githubusercontent.com/ChainAgnostic/namespaces/main/tron/caip2.md` (Tron mainnet `tron:728126428`, the chain id in decimal; that page is a draft and says a reader may accept `tron:0x2b6653dc` on input and normalise it). Earlier drafts used `tron:mainnet`; the id is `tron:728126428`. In a statement the id MUST be written exactly as in the table above; `tron:0x2b6653dc` and `tron:mainnet` are invalid (`D-CHAINS`).

| Field | Type | Req | Meaning |
|---|---|---|---|
| `chain` | CAIP-2 id from the table above | yes | |
| `role` | `"table"` \| `"evidence"` \| `"live"` | yes | MUST be the role the table above fixes (`D-CHAINS`) |
| `height` | int | for `table`; for `evidence` with a proof file | block number; for an evidence chain, the block its proof file is built at |
| `block_hash` | hash32; Bitcoin: 64 lower-case hex without `0x`, display byte order | if and only if `height` is present | the block at `height`. Never trusted: compared with the reader's hash (P-2) |
| `block_time` | int (Unix seconds) | for `table` only | the header's timestamp (T-1, T-2) |
| `read_at` | time | for `live`; for `evidence` read live | when the live read was made |

A `table` row has `height`, `block_hash`, `block_time` and no `read_at`. A `live` row has `read_at` only. An `evidence` row has exactly one of `height` (with `block_hash`; it is read from a proof file) or `read_at` (it is read live); Tron as an evidence chain always has `read_at`, since no Tron proof file exists. A field the row's role does not allow is `D-UNKNOWN-FIELD`; an evidence row with neither or both of `height` and `read_at` is `D-MISSING-FIELD`.

**Rule D-19** is stated in §6.2.

#### 5.2.5 `scope`

| Field | Type | Req | Meaning |
|---|---|---|---|
| `statement` | str | yes | in words, what is covered |
| `assets` | list of {`chain`, `asset`} | yes | the chain and asset pairs in scope. Every address row's pair MUST be here and every pair here MUST have at least one row (D-6) |
| `exclusions` | list of {`what`: str, `reason`: str, `value_band`: str or null} | yes, may be empty | what is deliberately left out |

#### 5.2.6 `reconciliation[]`

| Field | Type | Req | Meaning |
|---|---|---|---|
| `chain` | CAIP-2 | yes | |
| `asset` | str | yes | as in address rows |
| `listed_total` | amount | yes | sum of `amount` over the address rows of this chain and asset (D-9) |
| `reference_total` | amount | yes | the outside figure |
| `reference_source` | str | yes | what the figure is |
| `reference_date` | time | yes | |
| `tolerance_bp` | int ≤ 10000 | yes | |
| `explanation` | str, may be empty | yes | non-empty when the difference exceeds tolerance (D-9) |

#### 5.2.7 `previous`

`null` for a first statement, else `{"hash": <64 lower-case hex, no 0x>, "as_of": time, "url": str}`: the statement hash, `as_of` and publication URL of the holder's previous statement.

#### 5.2.8 `claims`

Exactly these eight members: `addresses`, `exposure`, `admin_surface`, `migrations`, `completeness`, `control`, `key_handling`, `offchain_inventory`.

**Claim 1, `addresses`** = `{"rows": [...], "removed": [...]}`.

`addresses.rows[]`:

| Field | Type | Req | Meaning |
|---|---|---|---|
| `id` | str matching `[a-z0-9-]{1,40}`, unique in the document | yes | stable row name. Not an address |
| `chain` | CAIP-2 of a `table` or `live` chain | yes | |
| `asset` | str ≤ 20 characters | yes | ticker as the holder names it |
| `token` | address | if and only if the asset is not the chain's own coin (D-7) | EVM token contract; Tron TRC-20 contract (base58check); Solana mint (base58) |
| `address` | address | yes | as D-4 |
| `kind` | Bitcoin: `P2PKH`\|`P2SH`\|`P2WPKH`\|`P2WSH`\|`P2TR`; EVM and Tron: `account`\|`contract`; Solana: `keypair`\|`program-derived` | yes | |
| `amount` | amount | yes | balance at the chain's stated block (live chains: at `read_at`) |
| `class` | one of §5.2.9 | yes | |
| `utxos` | list of {`txid`: 64 lower-case hex, `vout`: int, `value`: amount} | Bitcoin rows: yes; other rows: absent | the unspent outputs making up `amount` (D-21) |

`(chain, asset, address)` is unique (D-5).

`addresses.removed[]`: rows dropped since `previous`. Required; may be empty; MUST be empty when `previous` is null (D-10).

| Field | Type | Req | Meaning |
|---|---|---|---|
| `id` | str | yes | the row's `id` in the previous statement |
| `chain`, `asset`, `address` | as rows | yes | |
| `token` | as rows | as rows | |
| `amount` | amount | yes | balance at this statement's block; re-read (D-10) |
| `reason` | str | yes | free text |

**Claim 2, `exposure`** = `{"shares": [...], "constant_signers": [...]}`.

`shares[]`: exactly one row per `(chain, asset)` pair of the address rows, no others (D-20).

| Field | Type | Req | Meaning |
|---|---|---|---|
| `chain`, `asset` | as rows | yes | |
| `total` | amount | yes | sum of the pair's row amounts (D-20) |
| `shares_bp` | object class → int | yes | basis points per class present; a class is present when at least one row of the pair has it, whatever its amount; exactly those keys (D-20) |

`constant_signers[]`: keys that must sign all the time (bridge guardians, validator sets, oracle committees). Each points at a graph node.

| Field | Type | Req | Meaning |
|---|---|---|---|
| `chain` | CAIP-2 | yes | MUST equal the chain part of `node` |
| `node` | node id (CAIP-10) of claim 3's graph | yes | a node of kind `quorum` or `multisig` (CS §1.1) whose members are all `account` nodes |
| `visible_keys` | int | yes | recomputed (D-11) |
| `value_asset` | str | yes | |
| `value_per_visible_key` | amount | yes | rests on the auditor |
| `time_to_rotate_hours` | int | yes | rests on the auditor |

**Claim 3, `admin_surface`**: the control graph, §5.5.

**Claim 4, `migrations[]`**:

| Field | Type | Req | Meaning |
|---|---|---|---|
| `chain` | CAIP-2 of a `table` chain | yes | |
| `txid` | EVM: hash32; Bitcoin: 64 lower-case hex | yes | |
| `from` | address | yes | the old address |
| `to` | row `id` | yes | the new address, by row id |
| `height` | int ≤ the chain's stated height (above it: `D-TYPE`) | yes | the block that holds the transaction |

**Claims 5 to 8** (`completeness`, `control`, `key_handling`, `offchain_inventory`): each an object with these fields:

| Field | Type | Req | Meaning |
|---|---|---|---|
| `re_runnable` | `false` | yes | fixed |
| `auditor` | {`name`: str, `domain`: str in the domain form of §0} | yes | `domain` is where the auditor's key file is (K-1). A draft carries the placeholder name `TO BE STATED BY THE AUDITOR` and domain `to-be-stated.invalid` (D-17) |
| `statement` | str | yes | what the auditor states, in its words |
| `period` | {`from`: time, `to`: time} | yes | when the procedures ran |
| `procedures` | list of str, ≥ 1 | yes | what was done |

Extra fields per claim, each required:

- `completeness`: none.
- `control`: `methods[]`, each {`method`, `rows`: list of row ids or `["*"]`, `rows_covered`: int, `value_covered`: list of {`chain`, `asset`, `amount`}, `challenge_hash`: 64 lower-case hex or null, `evidence_commitment`: 64 lower-case hex or null}. `method` is one of `private-challenge`, `custody-attestation`, `witnessed-sweep`, `witnessed-ceremony`, `public-signature`, `hash-based-contract-signature` (D-13 to D-16). `["*"]` covers every row.
- `key_handling`: `public_key_seen_by`: list of {`party`: str, `rows`: list of row ids or `["*"]`, `why`: str, `retention`: str} (D-15).
- `offchain_inventory`: `items`: list of {`use`: str, `algorithm`: str, `migration_plan`: str}.

Auditor-asserted control links and auditor-narrowed powers live in the graph itself, as evidence items of kind `auditor` (CS §1.3) with `power_basis` `auditor` (CS §2.3); they are attributed to the auditor of `claims.control.auditor` and covered by the auditor's signature (G-12).

#### 5.2.9 Classes

| Class (exact string) | Applies to | Meaning |
|---|---|---|
| `hidden key` | Bitcoin rows; EVM and Tron `account` rows | no public key for the address was seen on any chain read (rules V). It does not mean "post-quantum" |
| `visible key` | the same, plus Solana `keypair` rows | the key is on chain (rules V) |
| `contract, elliptic-curve signers only` | EVM `contract` rows | G-9 |
| `contract, hash-based spending path only` | EVM `contract` rows | G-9 |
| `contract, control not resolved` | every other contract row: EVM contract rows not in the two classes above; Tron `contract` rows; Solana `program-derived` rows | G-9 |

Graph `account` nodes carry the control spec's classes (CS §1.5), not these. They map one way: row class `visible key` ↔ node class `visible` or `probably-visible`; `hidden key` ↔ `not-seen` (V-9).

### 5.3 Holder list (`pes draft` input)

A JSON object, parsed under C-1 and C-2, with exactly these fields; an unknown field, or a bare address string in `contracts`, makes the list invalid (exit 2):

| Field | Req | Meaning |
|---|---|---|
| `holder` | yes | as §5.2.2 |
| `as_of` | no | time; default now |
| `valid_days` | no | int; default 31, at most 35 |
| `snapshot_method` | yes | as §5.2.3 |
| `scope` | yes | {`statement`, `exclusions`}; assets are derived from rows |
| `addresses` | yes | list of {`id`, `chain`, `asset`, `token`?, `address`} |
| `contracts` | yes | list of {`chain`, `address`} |
| `candidates` | yes | list of {`chain`, `address`, `note`} |
| `reconciliation` | yes | list of §5.2.6 rows without `listed_total` |
| `previous` | yes | as §5.2.7 |
| `migrations` | yes, may be empty | list of {`chain`, `txid`, `from`, `to`}; the draft finds the height |
| `heights` | no | object CAIP-2 → int, pinned heights |

Example:

```json
{
  "holder": {"name": "Example Ltd", "domain": "example.com", "entities": ["Example Ltd"]},
  "as_of": "2026-12-31T00:00:00Z",
  "valid_days": 31,
  "snapshot_method": {"kind": "holder-chosen"},
  "scope": {"statement": "All addresses of the entities listed", "exclusions": []},
  "addresses": [{"id": "hot-1", "chain": "eip155:1", "asset": "ETH", "address": "0x…"}],
  "contracts": [{"chain": "eip155:1", "address": "0x…"}],
  "candidates": [{"chain": "eip155:1", "address": "0x…", "note": "role holder from docs"}],
  "reconciliation": [],
  "previous": null,
  "migrations": []
}
```

### 5.4 Canonical bytes and hash

Rules C-1 to C-7 (§6.1). C-3 is the definition.

### 5.5 Control graph (claim 3)

The control spec `control-1` is the only definition of the vocabulary (CS §1), the graph schema and when a power is established (CS §2), the lists (CS §3, the data files published with the control spec), the route rules (CS §4) and the display strings (CS §5). A statement MUST be checked with the route rules run with **`count_default` = true** (CS §2.3). This section defines only the document fields that carry the graph (§5.5.1), how every evidence item and node field is recomputed offline (§5.5.2) and what is compared (§5.5.3).

#### 5.5.1 Document fields

`admin_surface` is an object with exactly these fields:

| Field | Type | Meaning |
|---|---|---|
| `control_spec`, `probe_set` | `"control-1"` | the control spec version and the probe list the verifier MUST use (CS §3). Any other value: `D-PROBE-SET` (D-23) |
| `roots` | list of node ids | every contract row and every listed contract, once (G-10) |
| `nodes` | list of CS §1.1 node objects | the common fields (`id`, `kind`, `status`, `reasons`, `label`) and exactly the kind-specific fields of CS §1.1. Node ids are CAIP-10 with lower-case hex. A node's chain is `eip155:1` or `eip155:56`, or the Solana chain for `program` nodes (G-1). `label` MUST NOT be printed without "(label by holder)" |
| `edges` | list of CS §2.1 edge objects, each with one more field `id` | `id` = `e-` + the first 12 lower-case hex digits of SHA-256 of the ASCII bytes `from|to|power` (CS §2.1). No two edges share (`from`, `to`, `power`). There are no member edges: members are node fields (CS §1.2) |
| `results` | list of §5.5.3 result objects | exactly one row per root and per power of CS §1.2, eleven per root, roots in `roots` order, powers in the order of CS §1.2's table; `power` is a power id, never a group name |
| `headlines` | list of §5.5.3 headline objects | exactly two per root, in `roots` order, `group` `full` then `limited` |

Every object is closed (D-3); types are those of CS §1 and §2, with the integer and string rules of §0.

#### 5.5.2 Offline recomputation of each evidence kind

All reads go through the `ProvenState` of the node's chain (§4.4.1), built from that chain's proof file bound to the reader's hash (P-3). "Call" means `ProvenState.call` (E-5 to E-8). A `CannotCheck` from any read makes that item "not recomputed": the read's own code goes into claim 3's reasons, and for a probe read `G-PROBE-UNREAD` goes there too; claim 3 is "cannot check" for everything that depends on the item. An item that was not recomputed is never counted positive or not positive, so it never gives `G-EDGE-STATUS`, `G-POWER-BASIS`, `G-NODE-FIELD` or any other code with verdict `D`. The item kinds and their fields are CS §1.3; this section decides how each is recomputed and when it is positive in a statement.

Common rules for every item (`D-GRAPH` when broken):

- `at` MUST be a node id of the graph.
- For `slot`, `getter`, `role-check`, `simulated-call`, `registry-link` and `event-log` items, `at` MUST equal the edge's `to`.
- For a `code-hash` item on an edge, `at` MUST be a `module` node of the graph: the module whose catalogue entry creates the edge (the edge runs from the address the entry's getter returns straight to the target the entry names, CS §3 item 4), and its `enabled_on` MUST be a `multisig` node of the graph (CS §1.3).
- A `simulated-call` item's `from` MUST equal the edge's `from` (CS §2.2).
- A `simulated-call` item's `args` MUST equal the argument template of its function in `probes.json`.

A 32-byte word "holds address A" when its high 12 bytes are zero and its low 20 bytes equal A. A return shorter than 32 bytes holds no address and is not true.

| Kind (CS §1.3) | Recomputed offline from | Positive in a statement when |
|---|---|---|
| `slot` | `storage(to, slot)`; `slot` is a name from `slots.json` or `0x` + 64 lower-case hex, which MUST then equal a slot of `slots.json` | the word holds `from`'s address and the slot is in `slots.json` |
| `getter` | `call(to, selector(signature), sender = 20 zero bytes)`; `signature` MUST be in `probes.json` | the call returns (`Return`) and its first word holds `from`'s address |
| `role-check` | `call(to, hasRole(role, from))`, or the membership function `probes.json` lists, with `from` as its argument, sender 20 zero bytes; `role` is a name of `probes.json` or `0x` + 64 lower-case hex | the call returns and its first word is non-zero |
| `simulated-call` | the two calls of CS §2.2: `call(to, calldata, from)` and `call(to, calldata, contrast_from)`, calldata = `selector(signature)` followed by the ABI encoding of `args` | CS §2.2 holds |
| `event-log` | — | never in 1.0. An edge resting only on it is `asserted` |
| `registry-link` | `call(to, selector(getter), sender 20 zero bytes)`; `registry_power` read from the item | the word holds the address of the edge's `from` (the registry), (getter, the edge's power) is an entry of `registry-links.json`, and `registry_power` equals that entry's `registry_power` and the power `probes.json` gives that entry's function on the registry (CS §1.3, §3 item 3). The route rules start the edge from P(registry, `registry_power`) (CS §4.3) |
| `code-hash` | `account(at).code_hash`; `call(at, selector(the entry's getter), sender 20 zero bytes)`; `call(enabled_on, <module check>(at), sender 20 zero bytes)` with the module-check function `probes.json` lists for `enabled_on`'s flavour | the code hash equals `hash`; (`hash`, `catalogue_id`) is an entry of `modules.json` (CS §3 item 4); the getter's answer holds the edge's `from`; the edge's `to`, `power` and `bound` are those of an edge the entry creates; and the module check returns with a non-zero first word. A flavour with no module check never makes the item positive. A `delegate` entry creates no edges and is read only for an account's `delegate` |
| `source-code` | — | never positive for an edge. Held only in a node's `rule_evidence`, which a node with `rule_basis` = `source` MUST carry and every other node MUST leave empty or absent (`D-GRAPH`) |
| `auditor` | not recomputed | `signer` equals `claims.control.auditor.domain` and the statement carries an auditor signature with result `verified` (S-2, K-3 to K-6); else not positive. Printed "rests on the auditor" |
| `documentation` | — | never |

**Edge status and basis.** An edge's `status` is recomputed by CS §1.3 using this table's positivity, and its `power_basis` by CS §2.3: `simulated` needs a positive `simulated-call` item; `standard` needs a positive `slot` item for an EIP-1967 admin or beacon slot, a positive `code-hash` or `registry-link` item, or the module-on-multisig case; `default` needs a positive `getter` or `role-check` item; `auditor` needs a positive `auditor` item. Where the items support more than one basis, the basis is the first of `simulated`, `standard`, `auditor`, `default`. Edges are one per power: a simulated call that shows a narrower power makes a second edge and never changes the default edge, which keeps basis `default` unless that same power is simulated or standard. A stated `status` that differs is `G-EDGE-STATUS`; a stated `power_basis` that differs is `G-POWER-BASIS` (G-2).

**Module-guard doubt** (CS §4.2). The route rules add `guard-not-analysed` to every way through an edge that acts through a module of a multisig W whose recomputed `module_guard_status` is `not-analysed`: an edge from a `module` node into W, and any edge holding a positive `code-hash` item whose `enabled_on` is W, wherever that edge points. The doubt is carried by the edge, in A and in P alike; it is not read from the target node.

**Node fields.** Every kind-specific field of CS §1.1 except `label` is recomputed by the reads `node-reads.json` lists for the node's recomputed kind and flavour; `flavour` is the one its recogniser gives. A field that differs is `G-NODE-FIELD`. A field the reads cannot settle (the flavour has no getter that answers) makes the node `not-resolved` with the CS §1.4 reason `unknown-interface`, or `rule-not-established` for a threshold or rule; a stated `resolved` is then `G-NODE-FIELD`. A read that fails is `CannotCheck`, not a node reason. Every node is run through the kind procedure of `node-reads.json` (pass 1 and pass 2): a stated kind other than the recomputed one is `G-KIND` (G-3); a node whose kind is ambiguous MUST be `not-resolved` with `unknown-interface`. A field no read settles is left out of the recomputed node; one that no rule reads is null. Further:

- `guard_status` and `module_guard_status`: `none` when the guard address is zero or the flavour has no such guard; for a Safe-flavour multisig, the transaction guard is the `guard_manager.guard.address` slot read of `probes.json`, read on every version, and the module guard is the `module_manager.module_guard.address` slot read, read only when `VERSION()` is `1.5.0`; on earlier versions `module_guard_status` is `none`. A non-zero guard address gives `not-analysed`. Chain data never gives `analysed`: a stated `analysed` is accepted only when the statement carries a verified auditor signature, and then every result whose chosen way passes that multisig rests on the auditor (G-8); otherwise the verifier uses `not-analysed` and the stated value is `G-NODE-FIELD`.
- `rule_basis`: MUST be `read` when the flavour's reads include a threshold getter that answers; a stated `source` there is `G-NODE-FIELD`. When no threshold getter answers, `source` is allowed: the `threshold` (and a quorum's `rule`) is then not recomputed and cannot cause `G-NODE-FIELD`; members are still recomputed; every result whose chosen way passes the node rests on the auditor (G-8). With `rule_basis` = `read` and no answering getter, the node is `not-resolved` with `rule-not-established`. When the node's code hash is an entry of a `node-reads.json` source list, the threshold is recomputed from that entry and does not rest on the auditor.
- `roles` and `roles_swept` (on every node that can be the target of a `grant-roles` edge): a node's `roles` list is believed only when a `grant-roles` edge into that node carries a positive `auditor` item and the statement carries a verified auditor signature; an auditor item on any other edge into the node does not back the list. A backed list with `roles_swept` = true limits `grant-roles` to the powers the roles show (CS §1.2), and results whose chosen way uses the `grant-roles` implication through that list rest on the auditor (G-8). Otherwise the verifier MUST compute with `roles_swept` = false, so `grant-roles` implies every power (CS §1.2), and through CS §4.3 IN(X) every role admin of a controller contract counts as able to act as that contract. A stated `roles_swept` = true without that backing is `G-ROLES-UNBACKED` (notice); stated results that relied on the short list then differ (`G-RESULT`).
- `members_complete` and `roles_complete` are decided by chain reads only: true only when the enumeration of the node's flavour was read to its end from proven state within the limits of G-3; otherwise false, which adds CS §4.3's unlisted way. Neither the holder nor the auditor can make them true (`G-MEMBERS`).
- Account nodes: `class` by V-9; `delegate` = the 20 bytes after `0xef0100` when the account's code is `0xef0100` + 20 bytes (EIP-7702), else null; an `account` node with any other non-empty code is `G-KIND`. An account whose `delegate` is not null MUST be `not-resolved` with reason `unknown-interface` (`at` = the delegate); in `control-1` the `modules.json` exception is never taken (CS ruling 24); a stated `resolved` is then `G-NODE-FIELD`.
- A `module` node's `module_type` is recomputed from its code hash against `modules.json`: not listed gives `unknown`, which makes the node `not-resolved` with `module-not-analysed`; a catalogued module is `resolved` (CS §1.4).

**Node status and reasons** (CS §1.1, §1.4). `reasons` are objects (`code`, optional `at`, and `source` for `disputed`). The verifier recomputes `status` and the reason codes: `module-not-analysed`, `unknown-interface` and `rule-not-established` by the rules above; `depth-limit` MAY be stated by the holder and is kept. `read-failed`, `outside-chains-read` and `disputed`, or any code CS §1.4 says is never a node reason, in a node's `reasons` is `D-GRAPH`. Any other difference in `status` or in the set of codes is `G-NODE-FIELD`. The `at` of a reason is shown and never compared.

**Graph shape rules** (each `D-GRAPH` when broken):

- `gated_powers` holds only `members-not-enumerable` entries; the verifier recomputes them by `node-reads.json` (a missing entry is `G-NODE-FIELD`; an extra one is allowed). An entry is exactly {`power`, `code`}: a missing key is `D-MISSING-FIELD` only and an unknown key is `D-UNKNOWN-FIELD` only; `D-GRAPH` is for a key that is present with a wrong value.
- A multisig's `guard` is null exactly when `guard_status` is `none`.
- A `pq-gate` has 0 ≤ `threshold` ≤ `signers`.
- A timelock with `flavour` = `compound` has exactly one `admins` entry, empty `proposers` and `executors`, `open_execution` false and `roles_complete` true.
- A `roles` entry's `power_basis` is `simulated`, `standard` or `default`, never `auditor`, and the entry carries its own `evidence`, recomputed like an edge's.
- An `account` is never the `to` of an edge.
- Edges into a `program` node are allowed and shown but enter no route rule (CS §4.3); a program's one way carries `unknown-interface` plus every code in its `reasons`. `program` nodes are live only; offline their results carry `R-LIVE-OFFLINE` (G-11).

There is no holder evidence kind: a link the holder believes but nothing proves is `asserted`, or the auditor asserts it.

#### 5.5.3 Stated results and what is compared

```
"results": [{"target": "eip155:1:0x…", "power": "upgrade", "status": "count", "keys": 3,
             "delay_seconds": 864000, "key_ids": ["eip155:1:0x…", "…", "…"],
             "flags": ["delay is a floor"],
             "alternatives": [{"keys": 9, "delay_seconds": 0, "key_ids": ["…"]}],
             "also_unresolved": ["guard-not-analysed"]}, …],
"headlines": [{"target": "eip155:1:0x…", "group": "full", "power": "upgrade"},
              {"target": "eip155:1:0x…", "group": "limited", "power": "pause"}, …]
```

A result object has exactly these fields (meanings CS §4.6):

| Field | Type | Meaning |
|---|---|---|
| `target` | node id | a root |
| `power` | a power id of CS §1.2 | |
| `status` | `count` \| `at-most` \| `token-vote` \| `hash-based` \| `not-resolved` \| `none-found` | |
| `keys` | int or null | \|K\| of the reported way; null when the status reports no way |
| `delay_seconds` | int or null | D of the reported way |
| `key_ids` | list of node ids, sorted as byte strings | K of the reported way; empty when none |
| `flags` | list of CS §4.6 flag strings, in that section's order | |
| `alternatives` | list of {`keys`, `delay_seconds`, `key_ids`} in CS §4.5 order | CS §4.6 |
| `also_unresolved` | list of CS §1.4 reason codes, codes only, sorted as byte strings | CS §4.6; empty for `not-resolved` and `none-found` |

A headline object has exactly `target` (a root), `group` (`full` or `limited`) and `power` (the power id whose result CS §4.7 picks for that group, with that section's tie-breaks).

The verifier MUST compute P(T, p) and the result for every root and power by CS §4 with `count_default` = true and compare exactly seven fields: `status`, `keys`, `delay_seconds`, `key_ids`, `flags`, `alternatives`, `also_unresolved`. It MUST also recompute each headline's `power` by CS §4.7. It does not compare a route. Any difference is `G-RESULT` (G-8). P(T, p) is A(T) plus the edges that give p directly (CS §4.4), so a root that is a multisig, timelock or gate gets its own members' ways, and a timelock's `veto` result includes its cancellers with no delay. Computed and printed but not stated (never part of `G-RESULT`): the reasons of an `at-most` or `not-resolved` result, the `visible`, `probably_visible` and `not_seen` counts, `bounds` and `marked` (CS §4.6), `candidate`, `gate`, and the display string (CS §5).

**Where `also_unresolved` is printed.** The string is CS §5's (`other routes not resolved: ` + the reasons in CS §1.4 order joined by `, `). When non-empty it MUST be printed on the line after the result's display string, at that line's indentation plus two spaces. Under a contract's headline line it is `full power: ` or `limited power: ` followed by that string, one line per headline whose result has it, full first. It MUST be printed under every result and headline that has it, in the default report and in `--detail`, and is never dropped by the five-line limit of §6.4.

### 5.6 EVM proof file (`exposure-proof`, version 1)

#### 5.6.1 Fields

| Field | Type | Req | Meaning |
|---|---|---|---|
| `format` | `"exposure-proof"` | yes | |
| `version` | `"1"` | yes | |
| `chain` | CAIP-2 | yes | MUST equal the chain the reader names for it (P-1) |
| `evm_rules` | str or null | yes | table chains: a fork name of `spec/forks.json` (E-9), never null (null is `P-FORMAT`); evidence chains: null (any other value is `P-FORMAT`) |
| `header` | object | yes | the header at the stated height, with exactly the fields of one layout of E-1, JSON-RPC field names, encoded as E-1 says |
| `accounts` | list | yes | one EIP-1186 proof per account: `address`, `accountProof`, `nonce`, `balance`, `storageHash`, `codeHash`, `storageProof[]` (`key`, `value`, `proof`) |
| `code` | object address → hex | yes | code of each account with code |
| `headers` | list of header objects | no | a chain of headers, newest first, each the parent of the one before, ending at the stated header's ancestor (E-12) |
| `transactions` | list | no | inclusion proofs: {`block`: quantity, `index`: quantity, `raw`: hex (EIP-2718 encoded transaction), `proof`: list of hex nodes against `transactionsRoot`, `receipt`: hex (EIP-2718 encoded receipt), `receipt_proof`: list of hex nodes against `receiptsRoot`} |

The block hash is never in the proof file.

Format rules (P-6, `P-FORMAT`; the whole file is refused and its chain counts as not read): every object is closed; quantities (`nonce`, `balance`, header quantities, `block`, `index`) are `0x` + lower-case hex without leading zeros (`0x0` for zero); fixed-length data (`address` 20 bytes; hashes and roots 32; storage keys and values 32; `logsBloom` 256; a header's `nonce` 8) are `0x` + exactly that many bytes in lower-case hex; variable data (`code`, proof nodes, `raw`, `receipt`, `extraData`) is `0x` + even-length lower-case hex; an address appears in at most one `accounts` entry and as at most one `code` key; a storage key appears at most once per account.

#### 5.6.2 Size limits

| Item | Limit |
|---|---|
| Whole file, uncompressed | 64 MiB |
| `accounts` | 50,000 entries |
| One code entry | 49,152 bytes |
| One proof list | 64 nodes |
| `headers` | 100,000 headers |
| `transactions` | 10,000 entries |

Over a limit, the file is refused whole (E-10, `P-TOO-LARGE`) and no read on that chain counts. The parser MUST stop at the limit and MUST NOT load more than 64 MiB.

#### 5.6.3 Extra block hashes

`--block-hash CAIP2@HEIGHT=HASH` gives the hash of an extra block the reader trusts; it is accepted only for a chain and height the statement refers to (§5.1, usage errors of kind 2). A header in `headers`, or a transaction's block, is proven if it hashes to a given extra hash at that height, or links by parent hashes to the stated header (E-12).

#### 5.6.4 File names in a proofs directory

`<caip2 with ':' replaced by '_'>.proof.json`, for example `eip155_1.proof.json`, `bip122_000000000019d6689c085ae165831e93.proof.json`. Anchor proofs, in the directory given by `--anchors`: `<caip2 with ':' replaced by '_'>.anchor.json`.

### 5.7 Bitcoin proof file

A Bitcoin proof file is a JSON object with exactly these fields. Bitcoin anchor files (§5.9) are §5.7 files and follow every rule of this section.

| Field | Type | Req | Meaning |
|---|---|---|---|
| `format` | `"exposure-proof"` | yes | |
| `version` | `"1"` | yes | |
| `chain` | `bip122:000000000019d6689c085ae165831e93` | yes | |
| `headers` | list of 160 lower-case hex strings without `0x` (80-byte raw headers), at most 100,000 | exactly one of `headers`, `headers_file` | consecutive headers from the lowest block needed up to the stated height, oldest first (B-1, B-2) |
| `headers_file` | str | exactly one of `headers`, `headers_file` | a bare file name matching `[a-z0-9._-]{1,64}` and ending `.bin`, opened in the directory of the proof file and nowhere else (see below) |
| `start_height` | int | yes | height of the first header (`headers[0]`, or the first header of the header file) |
| `outputs` | list | yes | one per listed UTXO and per migration: {`txid`: 64 lower-case hex without `0x`, `vout`: int, `raw_tx`: §0 `hex` (`0x`-prefixed; full transaction, witness included or stripped), `height`: int, `index`: int (position in block), `branch`: list of 64 lower-case hex without `0x` (Merkle branch, display byte order, leaf level first)} |
| `spends` | list | no | per migration: the spending transaction with its inclusion proof, same shape as an `outputs` entry; in a `spends` entry `txid` is the spending transaction's, and `vout` MUST be 0 and is not read (`P-FORMAT` otherwise) |
| `coinbases` | list | yes | closed objects {`height`: int, `raw_tx`: §0 `hex`, `branch`: list of 64 lower-case hex without `0x`}, exactly one for each distinct `height` used by an `outputs` or `spends` entry (B-4a). Two entries for one height, or an entry for a height no `outputs` or `spends` entry uses: `P-FORMAT` |

All objects are closed (`P-FORMAT`, P-6). Exactly one of `headers` or `headers_file` MUST be present; both or neither is `P-FORMAT`. No `(txid, vout)` appears twice within one list; the uniqueness is per list (`outputs`, `spends`), not across both (`P-FORMAT`). A `raw_tx` that is valid §0 hex but does not parse as one transaction with canonical CompactSize encodings and no trailing bytes, or whose txid (B-3) differs from the entry's `txid`, is `B-INCLUSION` for that entry, not `P-FORMAT`.

**Header file.** The file named by `headers_file` is raw bytes: n headers of 80 bytes each, oldest first, 1 ≤ n ≤ 2,000,000; `start_height` is the height of its first header. Missing, unreadable, empty, not a regular file, itself a symbolic link, or a length that is not a multiple of 80: `P-FORMAT`. The verifier decides the size limit from the file's size before it reads the headers. More than 2,000,000 headers: `P-TOO-LARGE`. The verifier MUST read it in bounded pieces and MUST check every header in it under B-1 and B-2, exactly as for inline headers; its last header MUST hash to the reader's hash (P-3). The header file does not count toward the 64 MiB limit of the proof file. The file is self-checking (anyone can make it from any node), so no hash of it is stated.

**Header set.** The header set is `headers`, or the headers of the header file; n is its number of headers. An empty header set, or a stated height that is not `start_height` + n − 1 (the height of the last header), is `P-HEADER`: the last header is the one bound to the reader's hash (P-3), and a header above the stated height is bound to nothing. An anchor file's stated height is the height of its last header.

**Limits for a Bitcoin proof file** (over a limit: `P-TOO-LARGE`, the file is refused whole): the whole proof file, uncompressed, 64 MiB (the header file not counted); inline `headers` 100,000 entries; the header file 2,000,000 headers. There is no separate limit on the number of `outputs`, `spends` or `coinbases` entries.

### 5.8 Signatures and keys

#### 5.8.1 Scheme

Three schemes in 1.0, all pure SLH-DSA (FIPS 205, not the pre-hash variant) with an empty context string:

| `scheme` | Parameter set | Public key | Private key | Signature |
|---|---|---|---|---|
| `slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s | 32 bytes | 64 bytes | 7,856 bytes |
| `slh-dsa-sha2-192s` | SLH-DSA-SHA2-192s | 48 bytes | 96 bytes | 16,224 bytes |
| `slh-dsa-sha2-256s` | SLH-DSA-SHA2-256s | 64 bytes | 128 bytes | 29,792 bytes |

Any other `scheme` value is `D-TYPE` in a statement and makes a key file refused (§5.8.4). Lengths MUST be checked exactly against this table before any signature check. Either FIPS 205 signing variant (hedged or deterministic) is accepted.

Message signed, exact ASCII bytes: `exposure-statement/1 ` + role + ` ` + statement hash in 64 lower-case hex, no trailing newline (93 bytes for `officer` and `auditor`, 94 for `preparer`).

#### 5.8.2 Libraries

Not normative; see "Non-normative notes".

#### 5.8.3 Signature rows (`signatures[]`)

| Field | Type | Req | Meaning |
|---|---|---|---|
| `role` | `officer` \| `auditor` \| `preparer` | yes | `preparer` carries no assurance (S-5) |
| `name` | str | yes | person and title |
| `domain` | str | yes | where the key file is. Officer: MUST equal `holder.domain`. Auditor: MUST equal `claims.control.auditor.domain` (S-4). Preparer: any DNS name |
| `scheme` | a scheme of §5.8.1 | yes | any other value: `D-TYPE` |
| `key_id` | 64 lower-case hex | yes | SHA-256 of the decoded public key (S-3) |
| `public_key` | lower-case hex, no `0x` | yes | exactly the public-key length of the row's `scheme` (§5.8.1): 64, 96 or 128 hex digits; another length is `D-TYPE` |
| `signature` | base64 (§0) | yes | exactly the signature length of the row's `scheme` decoded (§5.8.1); another length is `D-TYPE` |

Officer signatures come before auditor signatures in the list; a list in any other order is `D-TYPE`. Signatures are not in the canonical bytes.

#### 5.8.4 Key file at `https://<domain>/.well-known/exposure-statement-keys.json`

```json
{
  "format": "exposure-statement-keys",
  "version": "1",
  "domain": "example.com",
  "expires": "2027-06-30T00:00:00Z",
  "keys": [
    {"key_id": "…64 hex…", "scheme": "slh-dsa-sha2-128s", "public_key": "…64 hex…",
     "role": "officer", "holder_name": "J. Doe, CFO",
     "valid_from": "2026-12-01T00:00:00Z", "valid_until": "2027-12-01T00:00:00Z",
     "status": "active", "revoked_at": null, "revocation_reason": null, "replaces": null}
  ],
  "endorsements": [
    {"key_id": "…old key…", "signature": "base64"}
  ]
}
```

- Every object is closed. `status` is `active`, `retired` (no longer signs; old signatures stay valid) or `revoked` (K-6). `revoked_at` is a time when `status` is `revoked`, else null; `revocation_reason` is a str when `status` is `revoked`, else null; `replaces` is a key id (64 lower-case hex) or null.
- `expires` is at most 400 days after the file was written; since the file carries no write time, the verifier checks that `expires` is at most 34,560,000 seconds after the verifier's clock (or `--now`) read once at the start of the run.
- `endorsements` is optional. Each signs the message `exposure-statement-keys/1 ` + SHA-256 hex of the file's canonical bytes without `endorsements` (C-6). A rotation is endorsed by the key it replaces (K-5).
- Served over HTTPS with content type `application/json` at that one path only.
- Refusal of the whole file: a key file fetched for a domain gives `K-FILE-INVALID` for every signature of that domain; a `--keys` file that does not parse or is refused gives `K-FILE-INVALID` for every signature of the statement, whatever its domain, and is never ignored (K-2). Reasons for refusal: it does not parse under C-1 and C-2; an object has an unknown or missing field or a value of the wrong type or form (§0); `format` or `version` is another value; a `scheme` that is not one of §5.8.1; a `public_key` whose decoded length is not its `scheme`'s; `status` is outside its list, or `revoked_at` or `revocation_reason` disagrees with `status`; `expires` is more than 400 days ahead (more than 34,560,000 seconds after the verifier's clock, or `--now`, read once at the start of the run); one decoded public key appears in more than one `keys` entry; it was served with another content type; an endorsement does not verify with the key it names, cannot be checked (no usable signature checker, S-2), or names a key not in the file.
- Refusal of one entry (the entry is ignored, as if absent): its `key_id` is not SHA-256 of its decoded `public_key` (K-3).

Keys are looked up by public-key bytes: a signature row's key is the entry whose decoded `public_key` equals the row's decoded `public_key` and whose `scheme` equals the row's `scheme`.

#### 5.8.5 DNS record

Name `_exposure-statement.<domain>`, type TXT, one record per key: `v=pes1; r=<role>; s=<scheme>; p=<public key in hex>`, where `<scheme>` is a scheme of §5.8.1 and the key has 64, 96 or 128 hex digits by scheme. DNSSEC is not required; when validated, the verifier prints "DNSSEC validated".

Parsing, exactly: the character strings of one TXT record are joined with nothing between them; the result is split on `;`; parts that are empty after stripping ASCII space and tab are skipped; each other part is split at its first `=` (a part without `=` makes the record ignored) into key and value, with ASCII space and tab stripped from both ends of the part, of the key and of the value. Keys are compared exactly and MUST be lower case. A record is used only when it has exactly the keys `v`, `r`, `s`, `p`, each once, with `v` = `pes1`, `r` a role of §5.8.3, `s` a scheme of §5.8.1 and `p` exactly twice as many hex digits as that scheme's public-key length (64, 96 or 128); `p` is compared with the public key case-insensitively. A record with an unknown key, a repeated key, or any other value is ignored. Other TXT records at the name are ignored.

#### 5.8.6 Anchored first-seen record of a key

Optional: an anchor (§5.9) of kind `key` whose payload is the key's `key_id`. It proves the key id was on chain no later than that block. It does not prove who anchored it and never stands in for the domain checks of K-3.

#### 5.8.7 Key record (`pes keys check --out`)

```json
{
  "format": "exposure-statement-keycheck", "version": "1",
  "domain": "example.com",
  "fetched_at": "2026-12-06T10:00:00Z",
  "key_file": { "…": "the key file exactly as served, parsed" },
  "dns": {"status": "answered", "dnssec": false, "records": ["v=pes1; r=officer; s=slh-dsa-sha2-128s; p=…"]}
}
```

`dns.status` is `answered`, `nxdomain` or `failed`; `dnssec` is a boolean. `key_file` is always the parsed key file: when the key file cannot be fetched or is refused (§5.8.4), `pes keys check` writes no record and exits 3. A record whose `key_file` is absent or null is refused like a key file that does not parse (`K-FILE-INVALID`, K-2). A bare key file passed to `--keys` is accepted as a key file only: its keys can count as published, but `K-DNS-NOT-CHECKED` is emitted (K-3).

### 5.9 Anchoring

**Payload (37 bytes):** ASCII `PES1` (4 bytes) + a kind byte (`0x01` statement hash, `0x02` key id) + the 32 bytes of the statement hash or key id.

| Chain | Where | Proof file |
|---|---|---|
| `eip155:1` | the `input` of a transaction with value 0 whose `to` is its own sender | EVM proof file (§5.6) with `headers` from the anchor block to a recent block, and `transactions` holding the anchor transaction and receipt |
| Bitcoin | an `OP_RETURN` output whose data is the 37-byte payload in one push | Bitcoin proof file (§5.7, with all of its rules, `coinbases` and `headers_file` included) with the transaction in `outputs`, its branch, and headers up to a recent block |

Anchor proof files are named as §5.6.4 says and passed with `--anchors DIR`. Binding: the newest header in the file (EVM: `header`; Bitcoin: the last header of the header set of §5.7, from `headers` or `headers_file`) MUST hash to the hash the reader gives as `--block-hash CAIP2@HEIGHT=HASH` for that height; the stated-height rule of P-3 does not apply to anchor files. An anchor file whose newest header has no reader hash is `P-NO-HASH`, and one whose header does not hash to it is `P-HEADER`, both in that anchor's `reasons` (A-2). The anchor reference sits beside the statement, never inside it.

### 5.10 Auditor challenge

`challenge.txt` holds one ASCII line followed by one `\n`:

```
exposure-statement/1 control challenge subject=<64 hex> nonce=<32 hex> auditor=<domain>
```

`subject` = SHA-256 (64 lower-case hex) of the canonical bytes (C-3) of `{"holder": …, "as_of": …, "chains": …, "addresses": claims.addresses}` taken from the draft. `nonce` = 16 random bytes made by the auditor, 32 lower-case hex. The signed message and `challenge_hash` (D-16) are over the line's ASCII bytes **without** the newline.

`responses.json` (private, holder to auditor): `[{"row": "<row id>", "scheme": "eip191" | "tron-message" | "bip137" | "bip322-simple", "signature": "<base64 for bip137 and bip322-simple; 0x-hex for eip191 and tron-message>"}]`.

| Scheme | Rows | Check |
|---|---|---|
| `eip191` | EVM `account` rows | hash with the EIP-191 personal-message prefix (`\x19Ethereum Signed Message:\n` + decimal byte length), recover the secp256k1 public key, derive the address, compare |
| `tron-message` | Tron `account` rows | the same with the prefix `\x19TRON Signed Message:\n` + decimal byte length [M]; derive the Tron address (0x41 + the same 20 bytes, base58check) and compare |
| `bip137` | Bitcoin `P2PKH`, `P2WPKH`; `P2SH` only when the recovered key's P2SH-P2WPKH address equals the row address | legacy signed message with the BIP-137 header byte; recover, derive, compare |
| `bip322-simple` | Bitcoin `P2WPKH`, `P2TR` | BIP-322 simple signature |
| none | Bitcoin `P2WSH`, other `P2SH`, wallets that cannot sign messages | the auditor uses `custody-attestation`, `witnessed-sweep` or `witnessed-ceremony` |

`control-evidence.json` (the auditor's private record) holds the challenge, every response, the recovered public key per row and the result. Its public part is `evidence_commitment` = SHA-256 of the concatenation of the raw 32-byte digests SHA-256(decoded signature bytes), one per verified row, rows ordered by row id compared as ASCII bytes; written as 64 lower-case hex.

### 5.11 Machine output (`--json`)

```json
{
  "tool": "pes 1.0.0", "spec": "exposure-statement 1.0", "control_spec": "control-1",
  "wording": [{"id": "W-1", "text": "This statement was checked …"}, …],
  "document_hash": "…", "structure": "valid" | "invalid" | "incomplete",
  "errors": [{"code": "D-…", "where": "claims.addresses.rows[3]"}],
  "reasons": [{"code": "T-EXPIRED", "where": ""}],
  "time": {"as_of": "…", "valid_until": "…", "expired": false},
  "chains": [{"chain": "eip155:1", "read": "proof" | "live" | "not read", "reasons": [{"code": "P-NO-HASH", "where": ""}]}],
  "signatures": [{"role": "officer", "key_id": "…", "result": "verified" | "invalid" | "not checked", "revoked_anchored": false,
                  "reasons": [{"code": "K-DNS-NOT-CHECKED", "where": ""}]}],
  "claims": [{"n": 1, "verdict": "reproduced" | "differs" | "cannot check" | "rests on the auditor" | "none listed",
              "reasons": [{"code": "R-AMOUNT", "where": "claims.addresses.rows[3]"}]}],
  "results": [{"target": "eip155:1:0x…", "power": "upgrade", "computed": {"status": "…", "keys": 3, "delay_seconds": 0,
               "key_ids": […], "reasons": […], "flags": […], "alternatives": […], "marked": […], "also_unresolved": […],
               "bounds": [{"edge": "e-…", "bound": {…}}], "candidate": null, "gate": null,
               "visible": 0, "probably_visible": 0, "not_seen": 3},
               "display": "3 keys after 240 h", "also_unresolved_line": "other routes not resolved: guard-not-analysed" | null,
               "verdict": "reproduced" | "differs" | "cannot check" | "rests on the auditor"}],
  "headlines": [{"target": "eip155:1:0x…", "group": "full" | "limited", "power": "upgrade"}],
  "anchors": [{"chain": "…", "height": 0, "time": 0, "reasons": [{"code": "A-INVALID", "where": ""}]}],
  "exit": 0
}
```

- Every `code` MUST be from §6.17 and MUST appear only in a place §6.17 names for it. `where` is a JSON path into the statement (`claims.addresses.rows[3]`, `claims.admin_surface.edges[7]`) or empty. It is built only from field names this specification defines and from array indexes, so it holds no text taken from the statement: for `D-UNKNOWN-FIELD` it is the path of the object that holds the unknown field, and the unknown name is not part of it. A printer that meets, in a `where`, any character other than an ASCII letter, an ASCII digit, `_`, `.`, `[` or `]` prints that `where` by the quoting rule of §6.4.
- `display` is the CS §5 string, delay part rounded down in tenths of an hour, `under 0.1` below six minutes.
- `computed` uses the field names of the control spec's case-file runs (CS §8) exactly. Two differ in place, not meaning: a run's `headline_full` and `headline_limited` are here `headlines[]` objects with `group` and `power`; and `bounds` entries carry the edge id as `edge`. `count_default` is always true in a statement.
- Only the seven stated fields of §5.5.3 enter `G-RESULT`; the rest are computed for the reader.
- `signatures[].revoked_anchored` is true exactly when the signature's `result` is `verified` and case (a) of K-6 holds for its key; it is false for every other row. When it is true the report prints "signed before the key was revoked (anchored)" for that signature, never the bare word "verified". A row whose result is `invalid` or `not checked` always prints that result word.
- An implementation that ran an outside program to check signatures MAY add a top-level object `checker`, naming each such program by `path` (absolute), `version` (its version line) and `tested` (true when the version of the library that does the check is one the release was tested with), for example `{"openssl": {"path": "/usr/local/bin/openssl", "version": "OpenSSL 4.1.0 …", "tested": true}}`. It is not compared. The report then ends with one line per program: `signature checker: <version> (<file name>), a version this release was tested with; the signature results above are its answers`, or the same with `was not tested with`. When no usable program was found or it failed its known-answer check: `signature checker: none usable (<why>); no signature was checked`. The absolute path is printed only with `--detail`. Lines printed after the claims follow every rule of §6.4 for tool text, address hiding included.
- An implementation that emits `X-INCOMPLETE` MUST add a top-level array `incomplete` of printable-ASCII strings, one per `verifier incomplete:` line, holding the text after that prefix; an implementation MAY add it empty when it emits none. It is not compared.
- An implementation MAY add to each `signatures[]` object a member `key_source`: `"file"` when the reader gave a bare key file for the row's domain, `"record"` when a key record (§5.8.7), `null` when neither; with `"record"` it MAY add `stated_fetched`, the record's own `fetched_at` as the record states it (the run did not observe that fetch); it is absent when a file or record was given but no key of it checked the row (the file was refused, or holds no such key). It is not compared.
- While a structure part is missing, the report prints `structure: valid, except the D-GRAPH shape rules (pes.graph.structure not built)` and the JSON's `structure` is `"incomplete"`, a value a complete verifier never emits.
- Two implementations agree when these are equal: `structure`; `wording` (ids and texts, byte for byte); the set of codes in `errors`, `reasons`, each `chains[].reasons`, each `signatures[].reasons`, each `claims[].reasons` and each `anchors[].reasons`; `chains[].read`; `signatures[].result`; `signatures[].revoked_anchored`; `claims[].verdict`; `results[].computed` (every field; reason codes only, never the `at` details); `results[].display`; `results[].also_unresolved_line`; `results[].verdict`; `headlines[]`; and `exit`. `where` and free text are not compared.

## 6. Rules and algorithms

### 6.1 Canonical bytes and hash (C)

- **C-1** Input MUST be UTF-8 JSON (RFC 8259). Each of these makes the document invalid (`D-PARSE`, exit 2): bytes that are not valid UTF-8; a byte order mark; nesting deeper than 64 arrays and objects; a repeated key in any object, compared after unescaping; a number with a fraction, an exponent or a minus sign; an integer above 2^53−1; `NaN`, `Infinity`; a lone surrogate, raw or escaped (`\ud800`); white space other than space, tab, newline and carriage return between tokens.
- **C-2** Every object key MUST be ASCII (`D-PARSE` otherwise). No Unicode normalisation is applied: strings are compared and hashed as the code points given.
- **C-3** Canonical bytes (the definition): the document without its top-level `signatures` member; object keys sorted by code point; no white space between tokens; list order kept; integers in decimal without leading zeros; strings escaped exactly so: `"` as `\"`, `\` as `\\`, U+0008 as `\b`, U+000C as `\f`, U+000A as `\n`, U+000D as `\r`, U+0009 as `\t`, every other code point below U+0020 as `\u00` + two lower-case hex digits, and every other code point (U+007F, `<`, `>`, `&`, U+2028, U+2029 and all non-ASCII included) as its raw UTF-8 bytes. Under C-1 and C-2 this equals RFC 8785 [M]. A generic JSON encoder that escapes `<`, `>`, `&`, U+2028 or U+2029, or replaces invalid UTF-8, does not produce it; a decoder MUST detect repeated keys and read integers exactly.
- **C-4** Statement hash = SHA-256 of the canonical bytes, written as 64 lower-case hex.
- **C-5** List order is meaningful: the same rows in another order give another hash. `pes draft` writes rows in the order of the holder's list.
- **C-6** Key files are canonicalised the same way, without `endorsements` instead of without `signatures`.
- **C-7** Proof files, anchor files, key records, key files and holder lists MUST be parsed under C-1 and C-2 too (`P-FORMAT` for a proof file, `A-INVALID` for an anchor file, `K-FILE-INVALID` for a key record or key file, exit 2 for a holder list), but are never hashed by C-4.

### 6.2 Document structure (D)

- **D-1** `format` MUST be `exposure-statement` (`D-FORMAT`); `version` MUST be as §5.2.1 (`D-VERSION`). A document whose `version` is `0.1` or `0.2` (any `0.x`) gets `D-OLD-VERSION` only, not `D-VERSION` and no other code, exit 2, with the line "this is a format 0.x attestation; convert it with `pes migrate`".
- **D-2** A 1.0 verifier reading `1.k` with k > 0 MUST check every field it knows, refuse unknown fields as usual (`D-UNKNOWN-FIELD`), and print "written for 1.k; this verifier knows 1.0" (`D-MINOR`). Minor versions may only add optional fields, fork-table rows, ticker-table rows or chains; the probe list changes only with a new `control_spec` value.
- **D-3** Every object MUST have exactly the fields §5.2, §5.5.1 and §5.5.3 list: an unknown field is `D-UNKNOWN-FIELD`, a missing required field `D-MISSING-FIELD`. A field of the wrong type or format (an `amount` with a leading zero, a `time` not in the stated form, a `hash32` in upper case, an `int` out of range, an empty `str` where text is required) is `D-TYPE`. A `null` where the field's table does not name null is `D-TYPE` (§0).
- **D-4** Every address MUST be valid for its chain (`D-ADDRESS`):
  - EVM: `0x` + 40 lower-case hex digits; no checksum casing.
  - Bitcoin: base58 alphabet `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`; base58check means the decoded bytes are payload + 4 checksum bytes, the checksum being the first 4 bytes of SHA-256(SHA-256(payload)). `P2PKH`: base58check, payload = 0x00 + 20 bytes. `P2SH`: base58check, payload = 0x05 + 20 bytes. Segwit: lower case only, human-readable part `bc`; witness version 0 with bech32 (BIP-173) and a program of 20 bytes (`P2WPKH`) or 32 bytes (`P2WSH`); witness version 1 with bech32m (BIP-350) and a program of 32 bytes (`P2TR`). Any other version, length, case or checksum is invalid. A row's `kind` MUST equal the type so derived.
  - Tron: base58check, payload = 0x41 + 20 bytes (34 characters starting with `T`).
  - Solana: base58 that decodes to exactly 32 bytes and re-encodes to the same string.
  - Output scripts (B-3), with `<n>` a push of n bytes: `P2PKH` `76 a9 14 <20> 88 ac`; `P2SH` `a9 14 <20> 87`; `P2WPKH` `00 14 <20>`; `P2WSH` `00 20 <32>`; `P2TR` `51 20 <32>`.
- **D-5** Row ids, node ids, edge triples (`from`, `to`, `power`) and `(chain, asset, address)` of rows MUST each be unique (`D-DUPLICATE`). The (`txid`, `vout`) pairs of the UTXOs listed for one chain MUST be unique too (`D-DUPLICATE`): a UTXO listed twice would be counted twice and still pass D-21.
- **D-6** Every row's chain MUST be in `chains` with role `table` or `live`; every row's `(chain, asset)` MUST be in `scope.assets` and every pair of `scope.assets` MUST have a row (`D-SCOPE`).
- **D-7** `token` MUST be present if and only if the asset is not the chain's own coin (`ETH` on `eip155:1`, `BNB` on `eip155:56`, `BTC` on Bitcoin, `TRX` on Tron, `SOL` on Solana). If `(chain, asset)` is in the ticker table `spec/tickers.json`, `token` MUST be that table's address. Either failure: `D-TOKEN`. A token whose ticker is not in the table is printed in claim 1 as "token contract chosen by the holder; ticker not in the table"; token amounts are printed with the table's ticker, never a holder-chosen name for another contract. The ticker table is closed; its rows and the issuer pages they come from are listed in "Non-normative notes".
- **D-8** Class MUST match kind: Bitcoin rows and EVM or Tron `account` rows have `hidden key` or `visible key`; contract rows and Solana `program-derived` rows have a contract class; Solana `keypair` rows have `visible key` (`D-CLASS`). Which contract class is right is claim 2's question (G-9).
- **D-9** `reconciliation[].listed_total` MUST equal the sum of the row amounts of that pair; if `|listed_total − reference_total| × 10000 > reference_total × tolerance_bp` then `explanation` MUST be non-empty (`D-RECON`). The reference itself is not checked. Every `reconciliation[]` `(chain, asset)` MUST be a pair of the address rows, at most once (`D-SCOPE`).
- **D-10** `addresses.removed` MUST be empty when `previous` is null, and no removed row's `id` may be a current row id (`D-REMOVED`). A removed row's amount is re-read like a claim 1 row: a non-zero re-read amount is printed "removed with value still on it" (`R-REMOVED-WITH-VALUE`); a stated amount that differs from the re-read one is `R-AMOUNT`.
- **D-11** `constant_signers[]` MUST be as §5.2.8 (`D-CONSTANT-SIGNERS`). `visible_keys` is recomputed as the number of member accounts whose node class (V-9) is `visible` or `probably-visible` (`R-CONSTANT-SIGNERS` if different). `value_per_visible_key` and `time_to_rotate_hours` are printed "rests on the auditor".
- **D-12** A class, power, status, flag or reason field MUST hold a value of its closed list (`D-TYPE`). Free-text fields (`note`, `statement`, `scope.statement`, `detail`, `announced`, labels, `explanation`, `reason`, `what`, `value_band`, auditor `text`, `why`, `retention`) are printed only in `--detail`, each preceded by "(holder's words)" or "(auditor's words)". The one exception: claim 7 prints `why` and `retention` in the default report, each preceded by "(auditor's words)".
- **D-13** `control.methods[].method` MUST be in the closed list of §5.2.8; `zk-key-knowledge` is refused in 1.0 (`D-METHOD`).
- **D-14** `public-signature` MAY cover only rows classed `visible key` (`D-PUBLIC-SIG-ON-HIDDEN`).
- **D-15** If a `control.methods[]` row with method `private-challenge` covers rows classed `hidden key`, `key_handling.public_key_seen_by` MUST have an entry whose `rows` cover all of them and whose `party` is the auditor, written as `claims.control.auditor.name` (`D-SEEN-BY`).
- **D-16** A `private-challenge` row MUST have non-null `challenge_hash` (SHA-256 of the challenge line, §5.10) and `evidence_commitment`; rows of every other method MUST have both null (`D-CHALLENGE-FIELDS`).
- **D-17** Claims 5 to 8: `re_runnable` is `false`, the auditor is named with a domain, `procedures` is non-empty (else `D-MISSING-FIELD` or `D-TYPE`). The placeholder auditor of §5.2.8 is valid, but each of claims 5 to 8 that carries it is "cannot check" with `D-DRAFT` in that claim's `reasons` (not in `errors`), and the verifier prints the difference line `cannot check: draft: auditor sections not filled (D-DRAFT)`, once per report, as the first line of the first claim that carries `D-DRAFT`. A claim that carries `D-DRAFT` prints no other line of its own: nothing is printed as stated by an auditor who has stated nothing. A claim carries the placeholder auditor when its auditor `name` is the placeholder name or its `domain` is the placeholder domain or, in claim 7, a `public_key_seen_by[].party` is the placeholder name. A filled claim among 5 to 8 rests on the auditor only if its `auditor` `name` and `domain` both equal `claims.control.auditor`'s and an `auditor` signature has result `verified` (S-1, S-4); otherwise it is "cannot check" with `S-AUDITOR-UNVERIFIED` in that claim's `reasons`. Version 1 therefore has one auditor for claims 5 to 8.
- **D-18** Size: document ≤ 16 MiB, ≤ 100,000 rows, ≤ 20,000 graph nodes, ≤ 100,000 edges, ≤ 16 evidence items per edge, ≤ 1,000 members per node (`D-TOO-LARGE`). The parser MUST stop at 16 MiB.
- **D-19** Chains (`D-CHAINS`): every `chain` value and `role` as the table of §5.2.4 (for `1.k` documents see §5.2.4). A statement that has any EVM row, listed contract or graph node, or any Tron `account` row (the same secp256k1 key family), MUST list both EVM table chains (`eip155:1`, `eip155:56`) with a height, and every evidence chain of §5.2.4 (Arbitrum One, Base, Optimism, Polygon PoS and Tron). A statement whose only rows and nodes are on Solana needs to list only Solana; one with Bitcoin rows lists Bitcoin. An evidence chain listed without a height is read live only; offline it is not read (V-3, §6.8.1).
- **D-20** Shares (claim 2). For a pair with total T > 0 and a class with amount sum A, the computed share is `bp(A, T) = floor((20000 × A + T) / (2 × T))` in exact integer arithmetic. A stated share more than 1 away from the computed one is `R-SHARE`. The stated shares of a pair MUST sum to 10000 within the number of classes present (|Σ − 10000| ≤ count), else `R-SHARE`. With T = 0 every stated share MUST be 0 and the sum rule does not apply. `total` MUST equal the sum of the pair's row amounts (`R-TOTAL`). A `shares` row for a pair with no rows, a pair with no `shares` row, or a `shares_bp` whose keys are not exactly the classes present in the pair (a class whose rows all have amount `0` is present and MUST have its key): `D-SCOPE`.
- **D-21** Bitcoin rows: the `utxos` values MUST sum to `amount` (`D-UTXO-SUM`).
- **D-22** Graph structure (`D-GRAPH`): every edge's `from` and `to`, every member, `guard`, `classical`, every timelock role entry, every root and every `constant_signers[].node` MUST be a node id of the graph; edge `id` as §5.5.1; `results` exactly one row per root and power in the order of §5.5.1, each with a CS §1.2 power id; `headlines` exactly two per root, `full` then `limited`, each naming a power of that group; node chains as G-1; the item rules and shape rules of §5.5.2. Two of those item rules by name: a `getter` evidence item whose `signature` is not in `probes.json`, and a `slot` evidence item whose `slot` is neither a name of `slots.json` nor the hex of one of its slots, are `D-GRAPH`.
- **D-23** `admin_surface.control_spec` and `admin_surface.probe_set` MUST both be `control-1` (`D-PROBE-SET`).
- **D-24** Every row id named in `control.methods[].rows`, `key_handling.public_key_seen_by[].rows` (other than `"*"`) and `migrations[].to` MUST be the `id` of a row of `addresses.rows` (`D-REF`). `control.methods[].rows_covered` MUST equal the number of distinct rows that `rows` covers (`D-REF`). Every `control.methods[].value_covered` entry MUST name a `(chain, asset)` pair of the address rows, at most once per method (`D-SCOPE`), and its `amount` MUST equal the sum of the amounts of that pair's rows among the rows the method covers (`D-RECON`): the coverage a method states is never more, and never other, than its rows carry.

### 6.3 Time (T)

- **T-1** For every `table` chain, |`block_time` − `as_of`| MUST be at most 3600 s, with `as_of` in Unix seconds: 3600 passes, 3601 is `T-WINDOW`. Checked on the stated values, offline too.
- **T-2** `block_time` MUST equal the proven header's timestamp (`T-BLOCK-TIME`), checked when the proof file is valid and bound.
- **T-3** `valid_until` MUST be after `as_of` and at most `as_of` + 35 days (`T-VALIDITY`).
- **T-4** If the verifier's clock (or `--now`) is after `valid_until`, the verifier MUST print "EXPIRED on <valid_until as YYYY-MM-DDTHH:MM:SSZ>. This statement says nothing about any later time." as the first line after the fixed wording (`T-EXPIRED`). Otherwise the first line after the fixed wording is `as of <as_of>`.
- **T-5** An evidence-chain proof file whose proven header timestamp is more than 3600 s before the newest proven table-chain header counts as not read for `hidden key` and `not-seen` and still counts for `visible key` (`T-EVIDENCE-STALE`; its effect reaches claims 2 and 3 through V-3 and V-9). "Table-chain header" means the header of any chain whose role in §5.2.4 is `table`, Bitcoin included, that has a proven header in this run. A stale chain is left out of W-2's list of chains read and its `chains[].read` is `not read`.
- **T-6** Finality, online only (without `--offline`), for every EVM chain with a proof file: the verifier asks the chain's endpoint (`--endpoint`, else its implementation-set default list, §5.1) for the `finalized` block; the stated height MUST be at or below it. Not yet final, or no answer: `T-NOT-FINAL`, printed "not final yet, run again later". Bitcoin with `--btc-node`: the stated height MUST be at least 6 below the node's tip, else `T-NOT-FINAL`. Offline, finality is printed "not checked" with no code. Table chains are never read live by `pes verify`.

### 6.4 The eight claims

Verdicts: **reproduced**, **differs**, **cannot check**, **rests on the auditor**, and **none listed** (claim 4 with an empty list; it contributes exit 0 and no code).

A claim's verdict is the worst of the verdicts its reasons carry, in the order differs, cannot check, rests on the auditor, reproduced, using the verdict §6.17 gives each code (`D` differs, `X` cannot check, `A` rests on the auditor, `N` none). A claim with no reasons, or only `N` reasons, is reproduced (claims 1 to 4) or rests on the auditor (claims 5 to 8).

| # | Claim | What proves it | reproduced when | differs when | cannot check when |
|---|---|---|---|---|---|
| 1 | Holdings | EVM: proven account and token `balanceOf` call; Bitcoin: each listed UTXO's inclusion and value (B-3 to B-4a) and spend status from the reader's node (B-5); live chains: endpoint read | every row read equals the statement | a row's kind or amount differs; a listed UTXO is not the stated output | a row cannot be read |
| 2 | Exposure: classes, shares, constant signers | V-1 to V-9; G-9 from claim 3's results; D-20; D-11 | every class, share and count equals the computed one | a class differs; a share off by more than 1 bp; `visible_keys` wrong | a class needs a read that failed or a chain not read; Bitcoin without `--btc-index`; a contract class whose results cannot be computed |
| 3 | Admin surface | §5.5.2, G-7, G-8 | every stated status, field and result equals the recomputed one and probe completeness holds | G codes with verdict `D` | a needed read has no proof; a call refused by E-5 to E-8; live-only nodes offline |
| 4 | Migrations | EVM: E-11, E-12 and R-3; Bitcoin: B-1 to B-4a and R-3 | every listed migration proven | R-3 | the block is not linked to a reader hash (E-12); Bitcoin without the needed headers |
| 5 | Completeness | the auditor; reconciliation totals recomputed (D-9) and printed | — | — | — |
| 6 | Control of the listed rows | the auditor, by method; coverage printed per method in rows and per chain and asset as a percentage of listed amount | — | — | — |
| 7 | Key handling | the auditor; `public_key_seen_by` printed in full | — | — | — |
| 8 | Off-chain inventory | the auditor | — | — | — |

Report form: after the fixed wording (§6.10) and the T-4 line, one line per claim, `claim <n>  <title>` and the verdict, then indented lines. The line after the T-4 line is `result: <meaning> (exit <n>)`, where `<meaning>` is the exit's row of the X-3 table, word for word. While `X-INCOMPLETE` is emitted, the next line is `this verifier is incomplete: <k> part(s) not built, listed at the end; no claim they cover was checked`. The line after those is `checked: signatures <v> of <n> verified; chains <r> of <m> read; claims <k> of 8 checked here, <a> rest on the auditor, <u> could not be checked`, where `<n>` counts signature rows, `<m>` the `chains` entries, `<v>` and `<r>` those with result `verified` and read `proof` or `live`; `<k>` counts the claims this verifier decided by its own recomputation (`reproduced`, `differs`, `none listed`), `<a>` those that rest on the auditor, `<u>` the rest, so that `<k>` + `<a>` + `<u>` = 8. A run that stopped (X-2) prints `<v>`, `<r>`, `<k>` and `<a>` as 0 and `<u>` as 8. Example:

```
claim 1  holdings at the stated blocks                       reproduced
           note: 412 of 412 rows read; 2 removed rows re-read, 1 with value still on it
claim 2  exposure classes and value-weighted shares          differs
           differs: rows[17]: class stated "hidden key", computed "visible key" (signed on eip155:42161)
claim 3  admin surface (control graph, control-1)            cannot check
           cannot check: a call ran BLOCKHASH, whose result the proofs do not fix (E-OPCODE)
           rests on the auditor: 2 result(s) (shown with --detail)
           contract 1  full power: 3 keys after 240 h (upgrade); limited power: 1 key (pause)
             full power: other routes not resolved: guard-not-analysed
claim 4  migrations                                          none listed
claim 5  completeness                                        rests on the auditor ("Example Audit LLP")
           listed totals reconcile to "reserve report 2026-12-01" within 10 bp for 5 of 5 assets
claim 6  control of the listed addresses                     rests on the auditor ("Example Audit LLP")
           private-challenge: 380 rows; eip155:1 ETH 97.10 % of listed amount
           witnessed-sweep: 12 rows; eip155:1 ETH 2.90 % of listed amount
claim 7  key handling                                        rests on the auditor ("Example Audit LLP")
           auditor states no party saw a public key
claim 8  off-chain cryptographic inventory                   rests on the auditor ("Example Audit LLP")
           auditor states 3 item(s); none checked
```

- At most 5 difference lines per claim by default; all with `--detail`. `also_unresolved` lines (§5.5.3) do not count against the limit.
- Claim 6 prints one line per `methods[]` entry, in document order; claim 7 one line per `public_key_seen_by[]` entry. They are not difference lines and do not count against the limit of 5.
- Lines of claims 5 to 8 state what the auditor states, never a finding of the verifier. Claim 5 as in the sample. Claim 7: `auditor states public key seen by "<party>" for <k> row(s); why (auditor's words) "..."; retention (auditor's words) "..."`. Claim 8: `auditor states <k> item(s); none checked`. With nothing listed: `no reconciliation stated`, `no method stated`, `auditor states no party saw a public key`.
- Each signature line is followed by one line naming what backed it: `  key source: key file given by the reader (DNS not checked)` or `  key source: key record given by the reader; the record says it was fetched <fetched_at>`, only when the key that checked the signature came from that file or record; otherwise (none given, or given but refused or without that key) there is no such line, and the row's codes say why. A row of a key record that K-8 sets aside is followed instead by `  key record not used: the time it says it was fetched is later than this run's time; nothing in it was used`, and nothing from that record (revocation, fetch time, source) is printed for the row. With `--offline` the report carries once, after the signature lines, `this run fetched nothing: keys and proofs are the files the reader gave`. The signature line of a key with status `revoked` that is not printed "signed before the key was revoked (anchored)" ends `; the key is revoked (<revoked_at>)`, for example `signature auditor: not checked (K-NOT-CHECKED); the key is revoked (2027-01-02T00:00:00Z)`.
- The signature checker line is as §5.11 says for `checker`; it is printed after the claims and follows every rule of this section for tool text, address hiding included.
- A chain listed with `read_at` is printed, with `--offline`, as `chain <id>: not read (read live only; --offline)` with no code. Its effect reaches the claims as `R-CHAIN-NOT-READ` or `R-LIVE-OFFLINE`. The statement's `valid_until` is printed as `stated valid until <time>`. When the run stopped before signatures were checked (X-2), the report prints `signatures: not checked (the check stopped at P-HASH-DIFFERS)` and never `unsigned draft`, which is printed only for a statement with no signature row.
- The default report MUST NOT carry any address or transaction id; rows are named by index, contracts are numbered in `roots` order.
- Every percentage printed is `bp(A, T)` of D-20 divided by 100 with exactly two decimals; with T = 0 it is `0.00`. Two cases print otherwise, so that rounding never shows a part as the whole or as nothing: when `bp(A, T)` is 10000 and A < T it prints `>99.99`, and when `bp(A, T)` is 0 and A > 0 it prints `<0.01`. Claim 6 coverage is the one exception to `bp`: it prints `floor(10000 × A / T)` divided by 100, so that coverage is never rounded up (and `<0.01` when that is 0 and A > 0); with T = 0 it is `0.00`.
- Every printed line holds only printable ASCII (U+0020 to U+007E): the tool's own text uses no other character (a list that is cut short ends in `...`), and text from the statement gets there by the quoting rule.
- Quoting rule. Text taken from the statement (the auditor's name, labels, reference names, tickers) is never printed as given. In this order: if the text has a run of 25 or more ASCII letters and digits, or, once U+0020 and the characters `-`, `_`, `.` and `:` are removed, a run of 40 or more hex digits of either case, the whole text is replaced by `[hidden]` (it may be an address or a transaction id); every run of U+0020 becomes one U+0020; `\` becomes `\\` and `"` becomes `\"`; every code point outside U+0020 to U+007E becomes `\u{H}`, H its value in upper-case hex without leading zeros; if the result is longer than 64 characters it is cut before the character or escape that would pass 64 and `...[cut]` is appended; the result is put in double quotes. The rule needs no Unicode table, so two implementations agree byte for byte; a name in another script prints as escapes in the report and stays as given in `--json`.
- A difference line is a line that states a difference or a cannot-check. Difference lines are printed before any other line of the claim, those that state a difference before those that state a cannot-check, and only they count against the limit of 5; a claim whose verdict is "differs" or "cannot check" always shows at least one of them.
- An anchor with `A-INVALID` is printed "invalid, does not count"; "cannot check" is for the proof-level failures of A-2 only. A valid anchor's line carries the A-1 statement that an anchor says nothing about who wrote the statement.

- **R-1** Claim 1, per row. Kind: an EVM or Tron row is `account` if and only if its proven code is empty or an EIP-7702 delegation (`0xef0100` + 20 bytes), else `contract`; Solana as V-7; Bitcoin as D-4. A kind that differs: `R-KIND`. Amount: EVM native = proven balance; EVM token = the first word of `balanceOf(address)` called on `token` from the zero address (`Revert` or a return shorter than 32 bytes: `R-AMOUNT`); Bitcoin = the sum of the listed UTXOs, each proven by B-3 to B-4a and unspent at N by B-5. An amount that differs: `R-AMOUNT`. Live rows offline: `R-LIVE-OFFLINE`.
- **R-2** Claim 2: classes by V-1 to V-9 and G-9 (`R-CLASS`, `R-CLASS-UNREAD`), shares and totals by D-20 (`R-SHARE`, `R-TOTAL`), constant signers by D-11 (`R-CONSTANT-SIGNERS`).
- **R-3** Claim 4, per migration. Inclusion by E-11 and E-12 (EVM) or B-1 to B-4a (Bitcoin), else the read's code. The proven transaction's hash is not `txid`, or its block is not `height`: `R-MIGRATION-NOT-FOUND`. EVM receipt status 0: `R-MIGRATION-FAILED`. Sender: EVM, the recovered sender is not `from`; Bitcoin, no input spends a proven output (in `outputs` or `spends`) whose script is `from`'s script: `R-MIGRATION-FROM`. Payment: EVM, neither a native value above 0 to row `to`'s address nor, in the receipt, an ERC-20 `Transfer(from, to, value > 0)` log emitted by row `to`'s `token`; Bitcoin, no output paying row `to`'s script: `R-MIGRATION-TO`.
- **R-4** A read on a chain that counts as not read (P-1, P-3, P-6, E-10, B-1, or T-5 for hidden keys) MUST return `CannotCheck("R-CHAIN-NOT-READ")`.

### 6.5 Proof binding (P)

- **P-1** A proof file's `chain` MUST equal the chain the reader named for it, by `--proof CAIP2=FILE` or by its file name in `--proofs` (`P-CHAIN`; the file is ignored). A `--block-hash` or `--proof` for a chain id not in §5.2.4's table is a usage error (§5.1, exit 64). A chain of a `1.k` document that this verifier does not know (§5.2.4): `P-UNKNOWN-CHAIN` in the top-level `reasons`, and in the reasons of every claim with a row or node on that chain, verdict "cannot check", exit 3; never exit 2 and never exit 0.
- **P-2** The reader's block hash for a chain MUST equal `chains[].block_hash`, for table and evidence chains alike; a difference ends the check at once (`P-HASH-DIFFERS`, X-2). The verifier MUST NOT take a hash from the statement or the proof file.
- **P-3** Every proof file, evidence chains included, MUST hash to a reader-supplied block hash: its header MUST hash (E-1 or B-1) to the reader's `--block-hash` for that chain and its number MUST equal the stated height. No reader hash for its chain: not read (`P-NO-HASH`). A header that does not hash to it, or another number: not read (`P-HEADER`). A chain that needs a proof file and has none: not read (`P-NO-PROOF`).
- **P-4** A read with no valid proof is "cannot check", never "reproduced".
- **P-5** A failing proof removes only the reads that need it.
- **P-6** Proof files MUST follow §5.6.1 and §5.7 (`P-FORMAT`; the whole file is refused).

### 6.6 EVM proofs and calls (E)

- **E-1** Header hash = Keccak-256 of the RLP list of the header's fields in the order below. The header object MUST hold exactly the first L fields of this order, with L ∈ {15, 16, 17, 20, 21} (else `P-FORMAT`); the list has L items. A quantity is the big-endian bytes of the integer with no leading zero byte (zero is the empty byte string), RLP-encoded as a byte string; fixed-length fields are RLP byte strings of exactly that length; `extraData` is the bytes as given. A header that hashes to something other than the reader's hash: `P-HEADER`.

| # | JSON field | Encoding |
|---|---|---|
| 1 | `parentHash` | 32 bytes |
| 2 | `sha3Uncles` | 32 bytes |
| 3 | `miner` | 20 bytes |
| 4 | `stateRoot` | 32 bytes |
| 5 | `transactionsRoot` | 32 bytes |
| 6 | `receiptsRoot` | 32 bytes |
| 7 | `logsBloom` | 256 bytes |
| 8 | `difficulty` | quantity |
| 9 | `number` | quantity |
| 10 | `gasLimit` | quantity |
| 11 | `gasUsed` | quantity |
| 12 | `timestamp` | quantity |
| 13 | `extraData` | bytes, as given |
| 14 | `mixHash` | 32 bytes |
| 15 | `nonce` | 8 bytes |
| 16 | `baseFeePerGas` | quantity |
| 17 | `withdrawalsRoot` | 32 bytes |
| 18 | `blobGasUsed` | quantity |
| 19 | `excessBlobGas` | quantity |
| 20 | `parentBeaconBlockRoot` | 32 bytes |
| 21 | `requestsHash` | 32 bytes |

- **E-2** The account proof is walked from `stateRoot` (E-4a) with the key Keccak-256(address); the stated nonce, balance, storage root and code hash MUST be the proven ones; a proof of absence means nonce 0, balance 0, no code, no storage. A proof that does not verify, or a proof the read needs that is absent from the file: that account's reads are "cannot check" (`E-PROOF`).
- **E-3** Storage proofs are walked from the proven storage root with the key Keccak-256(slot); an absent slot is 0. Failure: `E-PROOF`.
- **E-4** Each `code` entry MUST hash (Keccak-256) to the proven code hash. Failure: `E-PROOF`.
- **E-4a** Trie walk: every node in a proof list MUST be referenced by the 32-byte Keccak-256 hash in its parent (the first by the trie root). A child reference shorter than 32 bytes (an embedded node) MUST be refused, not followed (`E-PROOF`).
- **E-5** A call is replayed on a local EVM holding only proven state, at the header's number and timestamp, with the chain's chain id, under the fork named by E-9, from the stated sender (any address), value 0, gas limit 30,000,000. Every account and slot the call touches MUST be proven, else "cannot check" (`E-UNPROVEN`). Out of gas: `E-GAS`.
- **E-6** Allowed opcodes, the complete list; any other opcode met makes the call "cannot check" (`E-OPCODE`):
  - arithmetic and logic: `STOP ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND LT GT SLT SGT EQ ISZERO AND OR XOR NOT BYTE SHL SHR SAR CLZ KECCAK256`;
  - environment: `ADDRESS ORIGIN CALLER CALLVALUE CALLDATALOAD CALLDATASIZE CALLDATACOPY CODESIZE CODECOPY RETURNDATASIZE RETURNDATACOPY CHAINID SELFBALANCE NUMBER TIMESTAMP`;
  - memory, flow, stack: `POP MLOAD MSTORE MSTORE8 JUMP JUMPI PC MSIZE GAS JUMPDEST TLOAD TSTORE MCOPY PUSH0 PUSH1`–`PUSH32 DUP1`–`DUP16 SWAP1`–`SWAP16 LOG0`–`LOG4`;
  - state: `SLOAD SSTORE BALANCE EXTCODESIZE EXTCODECOPY EXTCODEHASH`;
  - calls: `CALL STATICCALL DELEGATECALL CALLCODE`;
  - ends: `RETURN REVERT INVALID`.

  A byte executed as an opcode that has no opcode in the pinned fork's table (an undefined opcode) is `E-OPCODE`, not an exceptional halt. `CALLER` and `ORIGIN` give the stated sender; `NUMBER` and `TIMESTAMP` the proven header's values; `GAS` the local meter. An opcode allowed here but not active under the fork is E-8.
- **E-7** Calls to addresses 0x01 to 0x0a run as precompiles; a call to any other address below 2^16 is refused (`E-LOW-ADDRESS`); EIP-7702 delegated code is refused, not followed (`E-DELEGATED`).
- **E-8** An opcode the local EVM reports as not activated under the fork is refused, never read as a revert (`E-NOT-ACTIVATED`).
- **E-9** Fork table `spec/forks.json`: rows (chain, from header timestamp, fork name). The verifier MUST pick the last row of the chain whose timestamp is at or before the proven header's timestamp and run the local EVM under that fork; a proof file whose `evm_rules` names another fork is refused for calls (`E-FORK`: no call on that chain counts; state reads still do). A header older than the chain's first row, or a chain with no row: calls "cannot check" (`E-NO-FORK`). A header after the last row runs under the last row. Evidence chains need no row. The rows are those of `spec/forks.json`: an object CAIP-2 → list of {`from_timestamp`, `fork`, `source`} in increasing `from_timestamp`; it has rows for `eip155:1` and `eip155:56`. A table chain with no row is `E-NO-FORK` for calls; balances and nonces are still proven.
- **E-10** The size limits of §5.6.2 (`P-TOO-LARGE`).
- **E-11** Transaction inclusion: the trie key is RLP(index), not hashed; the transactions trie is walked from the block's `transactionsRoot` and the receipts trie from `receiptsRoot`, each by E-4a. A proof that does not verify: `E-PROOF`. The sender is recovered from the transaction's secp256k1 signature. The decoded receipt's status is returned; claim 4 and anchors decide what status 0 means.
- **E-12** A block other than the stated one is proven if its header hashes to a hash the reader gave as `CAIP2@HEIGHT=HASH`, or if headers in `headers` link it to the stated header (each header hashes to the next newer one's `parentHash`, numbers consecutive). Else its transactions are "cannot check" (`E-UNLINKED`).

### 6.7 Bitcoin proofs and the reader procedure (B)

- **B-1** Headers (`B-HEADER`; the chain is not read). Each header is 80 bytes: version (4, little-endian), previous block hash (32, internal byte order), Merkle root (32, internal order), time (4, little-endian), bits (4, little-endian), nonce (4, little-endian). Its hash is SHA-256(SHA-256(header)); the display form reverses the 32 bytes. Each header's previous-hash field MUST equal the hash of the one before. Proof of work per header: with e = bits >> 24 and m = bits & 0x007fffff, the header is refused if bits & 0x00800000 ≠ 0 or m = 0; the target is m × 2^(8 × (e − 3)) (for e < 3, m >> (8 × (3 − e))); the target MUST NOT exceed 0x00000000ffff × 2^208; the hash read as a little-endian 256-bit integer MUST be at or below the target. Difficulty adjustment is not checked. The last header MUST hash to the reader's hash for the stated height (P-3). The maximum target and the address encodings of D-4 can be overridden only under `--spec-dir`, which adds `D-TEST-SPEC`.
- **B-2** The header of height `start_height + i` is the header at position i (from 0) of the header set (§5.7): `headers[i]`, or bytes 80 × i to 80 × i + 79 of the header file.
- **B-3** Inclusion (`B-INCLUSION`). A `raw_tx` MUST parse as one transaction with canonical CompactSize encodings and no trailing bytes, and its txid MUST equal the entry's `txid`, else `B-INCLUSION` for that entry (§5.7). `txid` = SHA-256(SHA-256(non-witness serialisation)); if `raw_tx` has marker 0x00 and flag 0x01 after the version, marker, flag and witness data are removed first. The Merkle root is rebuilt from `txid` (internal order), `index` and `branch` (each element reversed from display order): at level i, if bit i of `index` is 1 the pair is (branch[i], current), else (current, branch[i]); the parent is SHA-256(SHA-256(left ‖ right)); `index` MUST be below 2^(length of `branch`). The result MUST equal the header's Merkle root. Then output `vout` of `raw_tx` MUST exist, its script MUST equal the row address's script (D-4) and its value the stated value; otherwise the row differs (`B-OUTPUT`).
- **B-4** A `raw_tx` whose non-witness serialisation is exactly 64 bytes is refused (`B-64-BYTE-TX`).
- **B-4a** Tree depth (`B-INCLUSION`). For each `outputs` and `spends` entry at height h, the `coinbases` entry for h MUST exist; its `raw_tx` MUST parse, MUST have exactly one input whose previous-output hash is 32 zero bytes and whose index is 0xffffffff, and MUST pass B-4; its txid with index 0 and its `branch` MUST rebuild that header's Merkle root (B-3); and the length of the entry's `branch` MUST equal the length of that coinbase `branch`. Any failure is `B-INCLUSION` for every entry at that height.
- **B-5** Unspent at the stated height N needs the reader's node; without `--btc-node` every listed UTXO is "cannot check" (`B-NO-NODE`). With it: (a) `getblockhash N` MUST equal the reader's hash, else `B-NODE-HASH`; (b) for each listed UTXO, `gettxout txid vout false` (include_mempool false: the mempool is not chain state): an output returned is unspent at the tip and, created at or below N (B-3), was unspent at N; (c) nothing returned: the verifier asks `--btc-index` for the spending transaction (Esplora `GET /tx/<txid>/outspend/<vout>` [M]): spent after N is unspent at N; spent at or before N differs (`B-SPENT`); no index: `B-SPENT-UNKNOWN`.
- **B-6** Completeness per address, with `--btc-node`: `scantxoutset start ["addr(<address>)"]` at the tip. Outputs created after N are ignored; an output created at or below N that is not listed differs (`B-UNLISTED-UTXO`). An unlisted output spent between N and the tip is not seen: printed as a limit, with no code.
- **B-7** `hidden key` for a Bitcoin row means no output ever paid to the address was spent at or below N, and the type is not `P2TR`. Checked only with `--btc-index`: the verifier lists the address's transactions (Esplora `GET /address/<address>/txs` and its `/txs/chain/<last txid>` pages [M]) and asks each output's outspend as in B-5; any spend at or below N makes the row `visible key`. Without the index: `B-NEVER-SPENT-UNKNOWN`. `P2TR` is always `visible key`.
- **B-8** A reader MAY use a pinned UTXO snapshot of their own node instead of B-5; the verifier does not drive it in 1.0 and it changes no rule.
- **B-9** Offline, without a node, claim 1 Bitcoin rows print "existence and amount at creation proven; unspent at the stated block not checked (needs your node)" and are "cannot check" for claims 1 and 2 (`B-NO-NODE`); never "reproduced" offline.

Reader procedure for Bitcoin, printed by `pes verify --help-bitcoin`:
1. Run your own Bitcoin Core node, fully synced (`txindex=1` not required). Pass its RPC URL with `--btc-node`.
2. For the never-spent check, run your own Esplora-compatible index on that node and pass it with `--btc-index`.
3. Get the block hash at the stated height from your node (`getblockhash <height>`) and pass it with `--block-hash bip122:…=<hash>`.
4. Run `pes verify` with the Bitcoin proof file. Bitcoin rows are "reproduced" only if steps 1 to 3 were done.

### 6.8 Visibility across chains and classes (V)

- **V-1** An EVM or Tron account (row, multisig member, edge controller) "has signed on a chain" when, on that chain at the read block, its transaction count is above 0 or its code starts `0xef0100`. A contract at the same address on another chain is not a signature.
- **V-2** An account's class is `visible key` if it has signed on any chain of `chains` with role `table` or `evidence` (Tron by V-5), or if V-6's inference applies to it; else `hidden key`. V-6 wins over the absence of a signature: a row stated `hidden key` whose account is a member of a multisig with nonce above 0 is `R-CLASS`. Read order: own chain, the other table chains in `chains` order, then evidence chains; stop at the first signature. A stated class that differs: `R-CLASS`.
- **V-3** A `hidden key` class needs every table and evidence chain read: by a valid proof file bound to the reader's hash (P-3) and not stale (T-5), or live online. Any such chain not read makes the class "cannot check" for that account (`R-CHAIN-NOT-READ`). A claim carries at most one `R-CHAIN-NOT-READ` per chain not read, with `where` = `chains[i]` of that chain, however many rows or nodes it affects.
- **V-4** A `visible key` class that rests only on a chain not read is "cannot check", never "differs" (`R-CHAIN-NOT-READ`).
- **V-5** Tron: the Tron account with the same 20 bytes (prefix 0x41, base58check) is read live; it has signed when at least one transaction was sent from it. Live only: offline Tron is not read and V-3 applies; Tron rows are "cannot check" offline (`R-LIVE-OFFLINE`).
- **V-6** Multisig inference: an account that is in the `members` of a `multisig` node of claim 3's graph whose proven nonce (the flavour's `executed` read in `node-reads.json`) is above 0 is inferred to have signed: an address row of that account is `visible key` (V-2), and a graph account node of it with no signature of its own is `probably-visible` (V-9). The verifier prints how many accounts are classed so. A failed nonce read is `CannotCheck` and makes a `hidden key` or `not-seen` class "cannot check".
- **V-7** Solana: a `keypair` row is `visible key` (its address is its Ed25519 public key); a `program-derived` row has no key. On-curve test: the 32 bytes decode as an Ed25519 point. A `keypair` that is not on the curve, or a `program-derived` that is: `R-CLASS`.
- **V-8** Bitcoin classes are by B-7. A key that signed only on a chain outside `chains` is still `hidden key`; the chains read are printed every time (W-2).
- **V-9** Graph account nodes: `class` = `visible` if V-1 and V-2 find a signature, else `probably-visible` if V-6 applies, else `not-seen` (CS §1.5). A stated node class that differs: `G-NODE-FIELD`. A `not-seen` class needs every chain read as V-3 (`R-CHAIN-NOT-READ` on claim 3).

#### 6.8.1 What offline means for hidden keys (reader note, normative)

Tron is an evidence chain for every EVM and Tron key (D-19), and Tron is read live only: no Tron proof file exists. So with `--offline`, every row classed `hidden key` on an EVM or Tron account and every graph account node classed `not-seen` ends "cannot check" with `R-CHAIN-NOT-READ` naming Tron, and the exit status is at least 3. Offline, exit 0 is reachable only for a statement with no such row and no such node. To check hidden keys, run `pes verify` online, with an endpoint for Tron.

### 6.9 Control graph (G)

Vocabulary, schema, establishment and route rules are CS §1, §2 and §4; these rules add only what a statement needs. G codes are claim 3 reasons unless §6.17 says otherwise.

- **G-1** Graph scope in 1.0: nodes on `eip155:1` and `eip155:56`, plus Solana `program` nodes (live only). A Bitcoin key is never a graph node. Tron contracts have no graph; their rows are `contract, control not resolved`. Structure as §5.5.1 and D-22 (`D-GRAPH`).
- **G-2** Evidence items are recomputed as §5.5.2. An edge's `status` MUST equal the recomputed one (`G-EDGE-STATUS`), and its `power_basis` likewise (`G-POWER-BASIS`). These codes need a successful recomputation that differs: when any item of the edge was not recomputed (a failed read), the edge's status and basis are "cannot check" (the read's code, exit 3), never `G-EDGE-STATUS` or `G-POWER-BASIS`. The same holds for every code with verdict `D`: "differs" needs every read it rests on to have succeeded.
- **G-3** Node fields and kinds are recomputed as §5.5.2 (`G-NODE-FIELD`, `G-KIND`). `members_complete` or `roles_complete` true needs a complete enumeration read from state as `node-reads.json` gives it for the flavour (never for a Safe owner list or a member registry; an owner list read whole only after code identity; an enumerable role read to its count; a council array ended by a non-answer, or by a zero only where its entry states `no-holes`); otherwise it MUST be false (`G-MEMBERS`). Enumeration limits are those of `node-reads.json` (1,000 members per list, 10 module pages of 10); past a limit the field MUST be false, and a module list that is not read to the sentinel makes the node `not-resolved` with `unknown-interface`. A false field does not make the node `not-resolved`: the proven members' ways stay and CS §4.3 adds the unlisted way, also when the list is empty. `roles` and `roles_swept` as §5.5.2 (`G-ROLES-UNBACKED`).
- **G-4** Probe reads: a probe answer is "controller A" (the word holds a non-zero address A, or a membership or role check of candidate A returns a non-zero first word), "no controller" (the call returns zero, returns less than 32 bytes, holds no address, or reverts), or "unreadable" (`CannotCheck`: `G-PROBE-UNREAD` plus the read's own code, both in claim 3's reasons). Role and membership probes are run for every candidate: every `account` and contract-like node of the graph on that chain, and the zero address.
- **G-5** Edge conditions (CS §2.1). An edge's `condition` counts only if it equals, in `kind` and `seconds`, the condition the catalogue entry of the edge's own positive `code-hash` item defines for this edge (its `from`, `to` and `power` match the entry), or the edge has a positive `auditor` item. Otherwise the verifier MUST treat the condition as null, so the edge enters the route rules, and emit `G-CONDITION-IGNORED` (notice); stated results that relied on it then differ (`G-RESULT`). An edge from an `account` node at a module position of a Safe (`node-reads.json` pass 2) counts no condition of any kind, stated or backed by an `auditor` item: the verifier treats its condition as null and emits `G-CONDITION-IGNORED`, and stated results that relied on it differ (`G-RESULT`).
- **G-6** Narrowing: an edge may be stated wider than a probe's default power. Only an `auditor` item may narrow a default (CS §2.3); a simulated call adds a power and never removes the default edge.
- **G-7** Probe completeness (CS §2.3): every contract-like node whose kind was decided (`node-reads.json` pass 1 and pass 2) MUST be run through every probe of `probes.json` that names its kind; a node whose kind cannot be checked is not probed, and no `G-PROBE-UNREAD` is given for it. An `account` is not probed; a hit on an account makes no edge. For each hit of an edge probe (controller C of node T, default power p), the graph MUST hold an established edge C → T whose power is p or implies p (CS §1.2). None at all: `G-PROBE-UNLISTED`. Only edges at narrower powers, and no positive `auditor` item on any C → T edge: `G-POWER-NARROWED`. A hit of a field probe is satisfied when C is in the field of T that `probes.json` names for it, needs no edge, and C missing from that field is `G-PROBE-UNLISTED`. An edge C → T with `power_basis` `default` whose only positive evidence is a field probe's hit is `G-FIELD-EDGE` and is left out of the recomputed graph.
- **G-8** Results: the verifier MUST build the recomputed graph (stated nodes and edges, with recomputed node fields, edge `status` and `power_basis`, conditions per G-5, `G-FIELD-EDGE` edges left out; edges G-7 found missing are not added), compute P(T, p) and the CS §4.6 result for every root and power with `count_default` = true, and compare the seven fields of §5.5.3 and each headline's power (`G-RESULT`). A and the P sets that registry links need are computed together in all-at-once rounds (CS §4.3); every other P(T, p) once from the settled sets (CS §4.4). If a change (a changed passed set included) is still seen after S + 1 rounds, S being the number of sets the rounds compute (A(X) for every node and P(C, q) for every distinct registry link): `G-NOT-CONVERGED`. A result rests on the auditor (`G-AUDITOR`) when its chosen way carries the flag `rests on the auditor` (an edge with basis `auditor` in its passed set, CS §4.6), or passes a quorum or multisig with `rule_basis` `source` whose threshold was not recomputed from a `node-reads.json` source entry, or passes a multisig whose `analysed` guard status was accepted under §5.5.2, or uses the `grant-roles` implication through an auditor-backed `roles` list. "Passes" is read from the way's passed set (CS §4.6).

  **Second computation.** When the graph has any positive `auditor` item or an accepted `analysed` guard status, the verifier MUST run the same full computation a second time with every auditor-backed removal undone: conditions that count only because of an `auditor` item treated as null; where an `auditor` edge replaced a probe's default edge, the default edge C → T at the probe's default power with basis `default` put back beside it; every `roles_swept` read as false; every accepted `analysed` read as `not-analysed`. For each root and power whose seven compared fields differ between the two runs, the result rests on the auditor (`G-AUDITOR`). The first computation is the one stated and compared.
- **G-9** Contract row classes (claim 2), from the results of the root at the row's address: `contract, elliptic-curve signers only` if the full-power headline (CS §4.7) has status `count` or `at-most`; `contract, hash-based spending path only` if, for each of the five full powers of CS §1.2, the status is `hash-based` or `none-found`, the result's reasons are empty, its `also_unresolved` is empty, at least one of the five is `hash-based`, and none of the five rests on the auditor (G-8; a threshold recomputed from a `node-reads.json` source entry does not rest on the auditor); otherwise `contract, control not resolved`. A stated class that differs: `R-CLASS`. If any full-power result cannot be computed: `R-CLASS-UNREAD`. A `pq-gate` is recognised only by code hash against `gates.json` (CS §4.3); while that list is empty no contract has the hash-based class.
- **G-10** Every contract row and every listed contract MUST be a root, exactly once, and `roots` MUST hold nothing else (`G-ROOT`).
- **G-11** Live-only nodes (`program`) offline: their results carry `R-LIVE-OFFLINE`.
- **G-12** An `auditor` item's `signer` MUST equal `claims.control.auditor.domain` (§5.5.2). Its `text` is printed with "(auditor's words)" in `--detail` only.

### 6.10 Fixed reader wording (W)

Every verifier MUST print these lines, exactly, at the top of every report, before anything else, in this order. `--json` carries them as `"wording": [{"id": "W-1", "text": "…"}, …]`, the same bytes, in the same order (§5.11). Placeholders are filled exactly so:

- `<list of chains read>`: the CAIP-2 ids of the chains read in this run (a valid bound proof file that is not stale under T-5, or a live read online), in the order of the statement's `chains` list, joined by `, ` (comma, space); `none` if no chain was read. A stale chain (T-5) is left out of this list and shown in `chains[]` with `read` = `not read` and `T-EVIDENCE-STALE`.
- `<n>`: a decimal integer without leading zeros. `<m>`: likewise.
- `<auditor name>`: `claims.control.auditor.name` by the quoting rule of §6.4, double quotes included.
- `<chains>`: the CAIP-2 ids of the `live` chains, in `chains` order, joined by `, `.
- `<time>`: the earliest `read_at` of those chains, as `YYYY-MM-DDTHH:MM:SSZ`.

- **W-1** `This statement was checked against chain data at the blocks it names. It says nothing about any later block.`
- **W-2** `"Hidden key" means no public key was seen on the chains read: <list of chains read>. It is not a judgement of the holder or its assets. It ends the moment the key signs.`
- **W-3** `This statement says nothing about liabilities or solvency.`
- **W-4** (only when claim 6 has `private-challenge` rows covering rows classed `hidden key`) `A HIDDEN KEY WAS SHOWN TO THE AUDITOR: the holder signed a private challenge with <n> of its <m> hidden-key addresses. Their public keys are now known to <auditor name>, and to anyone that party gives them. They are still hidden on chain.` Here `<n>` counts the rows classed `hidden key` covered by `private-challenge` methods (`["*"]` covers all), and `<m>` all rows classed `hidden key`.
- **W-5** `Keys needed is a count from chain state at the stated block. "At most" means a cheaper route may exist. Delays and vetoes are shown separately.`
- **W-6** `Claims 5 to 8 rest on the auditor named. This tool checked that they are present and signed, not that they are true. Text in the statement is the holder's or the auditor's own words.`
- **W-7** (only when any chain is `live`) `Rows on <chains> were read live from public endpoints at <time>. They cannot be checked offline.`
- **W-8** (only for Bitcoin rows without `--btc-node`) `Bitcoin: that outputs exist is proven; that they were unspent at the stated block needs your own node.`

- **W-9** No fixed output of the verifier (these wording lines, claim and result lines, verdicts, notices, display strings; every line except holder or auditor free text printed under D-12) may contain the words "safe", "secure", "quantum-safe", "solvent", "passed" or the phrase "verified statement", quoted or not. The check is literal: each word is matched case-insensitively as a whole word (bounded by characters other than letters, digits and `-`), with no stemming and no exception for quotation marks. "Verified" is used only for signatures.

Rule W-4 counts each row once, however many `private-challenge` methods cover it; "classed" means the row's stated `class`.

### 6.11 Exit status (X)

- **X-1** Order. The verifier MUST run in these numbered steps, in this order, and stop where a step says.
  1. Command line: parse every flag. A usage error of kind 1 (§5.1) ends the run: no report, exit 64. No file has been read.
  2. Key files: read and parse every `--keys` file, before any other file. If two files that parse name the same domain, the run ends as a usage error (§5.1): no verdict output, exit 64. A file that does not parse is kept for K-2.
  2a. Control spec: read the seven `control-1` data files `vocabulary.json`, `slots.json`, `probes.json`, `registry-links.json`, `modules.json`, `gates.json` and `node-reads.json`, built in or from `--spec-dir`. If any of them cannot be read, is larger than 16 MiB, or does not parse under C-1 and C-2, or if `node-reads.json` fails the checks on its `code_lists`, the run ends: one line on standard error naming the file, no report, no code, exit 3. The other built-in `control-1` files (the cases and `README.md`) are not read or parsed here; `pes doctor` hashes every built-in `control-1` file against section "Built-in control-1 files". With `--json`, standard output carries only `tool`, `spec`, `control_spec` and `exit`.
  3. Structure pass on the statement: C-1, C-2 and every rule whose code has place `err` (the D codes, `T-VALIDITY`, `G-ROOT`); these are the structure codes. If any is emitted, the output carries only structure codes, nothing else is evaluated (no usage error of kind 2, not P-2, not signatures, not time, not claims), and the exit is 2.
  4. Anchor files: parse every `--anchors` file for form (P-6) only, then check the usage errors of kind 2 (§5.1). One of them ends the run: no report, exit 64.
  5. Signature-field pass: S-3 and S-4 (`S-KEY-ID`, `S-DOMAIN`, place `sig`). If either is emitted, the output carries only the structure result `valid`, those codes and the signatures they concern; nothing else is evaluated; the exit is 2.
  6. P-2 for every chain, before any proof is read (X-2).
  7. Everything else.
- **X-2** When `P-HASH-DIFFERS` is emitted the verifier MUST stop at once, emit nothing further, and exit 1.
- **X-3** Exit 2 comes only from steps 3 and 5 of X-1, so no claim verdict is ever printed with exit 2, and step 2a gives exit 3. `S-KEY-ID`, `S-DOMAIN` and `P-UNKNOWN-CHAIN` are not structure codes. After steps 1 to 6, the exit status is computed from the codes emitted and nothing else: each code of §6.17 has an exit contribution (0, 1, 2 or 3), and the exit status is the first of 2, 1, 3 that any emitted code contributes, else 0. A code emitted in `anc` contributes its `exit_in_anc` (0) when that column is set. Exit 0 therefore implies: structure valid; an officer and an auditor signature verified against published, unrevoked keys whose domain DNS was checked; no claim differs or is "cannot check"; not expired; every proof bound to the reader's hash.
- **X-4** A signature with any exit-1 code has result `invalid`. A signature with no exit-1 code and with `K-DNS-NOT-CHECKED` as its only exit-3 code has result `verified` (and still contributes 3). Any other signature with an exit-3 code has result `not checked`. Otherwise `verified`.
- **X-5** An implementation that lacks a check a rule of this specification requires (a part not built, or one that did not run to an answer) MUST NOT give anything that check covers a result other than "cannot check". It emits `X-INCOMPLETE`: in the reasons of each claim the check serves, in a chain's `reasons` for a chain whose binding it cannot check, or in the top-level `reasons` for a check that serves no single claim or chain. It also prints, at the end of the report, one line `verifier incomplete: <part>` per part. A claim's verdict is never taken from anything but its reasons. An implementation that cannot check anchor files treats every anchor file given with `--anchors` as an anchor of this statement that could not be checked, so a revoked key gets `K-NOT-CHECKED` (K-6 (b)), never `K-REVOKED`. A complete 1.0 verifier never emits `X-INCOMPLETE`.
- **X-6** A fault of the verifier itself (an unexpected error, not a finding about the statement) never gives exit 0 or 1: the run ends with exit 3, one line on standard error, `pes verify: internal error (<exception type>); no result was produced`, and nothing on standard output that reads as a result, with or without `--json`. An interrupt by the user keeps its usual behaviour.

| Exit | Meaning |
|---|---|
| 0 | everything checkable was reproduced |
| 1 | something differs |
| 2 | not a valid statement |
| 3 | nothing differs, but something could not be checked |

### 6.12 Signatures and keys (S, K)

- **S-1** At least one `officer` and one `auditor` signature MUST have result `verified` (S-2, K-3 to K-6) for exit 0. `S-MISSING` is emitted for each of the roles `officer` and `auditor` that has no signature row at all; a statement with no signatures prints "unsigned draft". A signature row that is present but not `verified` emits its own codes (S-2, K rules), not `S-MISSING`; its exit contribution keeps exit 0 out of reach.
- **S-2** Each signature MUST verify with the SLH-DSA parameter set its `scheme` names (§5.8.1), pure, empty context, over the message of §5.8.1 for its `role` (`S-INVALID`). `S-INVALID` MUST be emitted only when the check ran and found the signature invalid. When the check could not run to a clear answer (the program that checks it missing, older than 3.5 for OpenSSL, timed out, failing its known-answer check, or giving any answer other than its exact success or exact failure answer), the signature MUST get `S-NOT-CHECKED` (exit 3), and MUST NOT be `verified` and MUST NOT get `S-INVALID`.
- **S-3** `key_id` MUST be SHA-256 of the decoded public key (`S-KEY-ID`).
- **S-4** `domain` MUST follow §5.8.3 (`S-DOMAIN`). Every signature `domain`, `preparer` included, MUST be in the domain form of §0; anything else: `S-DOMAIN`, exit 2.
- **S-5** A `preparer` signature is checked like any other and printed "preparer (no assurance)"; it never satisfies S-1. A preparer signature that cannot be checked (no key file or key record for its domain, offline) gets `K-NOT-CHECKED`, exit 3, like any other signature (K-2).
- **K-1** Keys are bound to a domain by the key file at `https://<domain>/.well-known/exposure-statement-keys.json` and the DNS TXT records of §5.8.5.
- **K-2** At most one `--keys` file per domain (two that parse and name the same domain are a usage error, step 2 of X-1, §5.1). When `--keys` is given for a domain, nothing is fetched for that domain in any mode, online included, and the file's own kind decides the result (a key record as K-3; a bare key file always gives `K-DNS-NOT-CHECKED`). Otherwise, online, the verifier fetches both (K-7). With neither a `--keys` file nor an online fetch for a signature's domain, that signature is "not checked" (`K-NOT-CHECKED`). A `--keys` file that does not parse, or that is refused whole (§5.8.4), names no domain the verifier can trust, so it is never ignored: `K-FILE-INVALID` (exit 3) is emitted on every signature of the statement, whatever its domain. A signature whose domain is then left with no usable file also gets `K-NOT-CHECKED`. A file that parses but is for another domain plays no part for a signature.
- **K-3** The signature's key is looked up in the key file by public-key bytes (§5.8.4); an entry whose `key_id` is not SHA-256 of its decoded `public_key` is invalid and ignored. A key counts as published if it is in the key file with status `active` or `retired` (or `revoked` under K-6's exception, and only then) and the same role, the file's `domain` is the signature's domain, and the file's `expires` is after the verifier's clock (else `K-FILE-EXPIRED`). Key not in the file (including only in an ignored entry), or in it with another role: `K-NOT-PUBLISHED`. A key with status `revoked` that does not meet K-6's exception: `K-REVOKED`. The DNS answer (online, or in a key record with `dns.status` `answered` or `nxdomain`) MUST hold a record with the same public key, role and scheme; file and DNS disagree, or DNS answered without the key: `K-MISMATCH`. DNS failed or was not checked (a bare key file, or a key record with `dns.status` `failed`): `K-DNS-NOT-CHECKED`. An anchored first-seen record never lifts `K-DNS-NOT-CHECKED`.
- **K-4** The signing key's `valid_from` ≤ `as_of` ≤ `valid_until` (`K-VALIDITY`).
- **K-5** Rotation: a new key's entry has `replaces` = the old key id and the file carries an endorsement by the old key. A key file with no endorsement is accepted; `pes keys check --previous` reports when the key set changed without one. An endorsement by an entry whose `status` is `revoked` is checked like any other (§5.8.4) but is not an endorsement for this rule: the change is reported as made without one. No verifier code.
- **K-6** An anchor file is "of this statement" when the payload carried in the file's own transaction bytes (EVM: the `input` of the `raw` transaction in `transactions`; Bitcoin: the single push of an `OP_RETURN` output of a `raw_tx` in `outputs`) is kind `0x01` followed by this statement's hash (C-4). That is decided from the file's bytes alone, before and apart from any proof; the proof decides only whether the anchor is checked or not checked. Nothing is taken from a file that gets `P-FORMAT` or that does not parse under C-1 and C-2 (C-7), so such a file is not of this statement. A signature by a key with status `revoked` is decided by the anchor files of this statement: (a) if an anchor of this statement is proven valid in a block whose time is before `revoked_at`, the signature is printed "signed before the key was revoked (anchored)" and K-6 emits nothing; (b) otherwise, a revoked key plus an anchor file of this statement that cannot be checked (`P-NO-HASH` or any other cannot-check code in that anchor's `reasons`) gives `K-NOT-CHECKED`, exit 3, with the anchor's own code kept in that anchor's `reasons`; (c) otherwise (no anchor file of this statement exists, or every checked one is at or after `revoked_at`): `K-REVOKED`, exit 1. An anchor file whose payload is another hash is not of this statement and plays no part in K-6.
- **K-7** The key file is fetched over HTTPS with certificate validation; a redirect to another host MUST be refused and counts as not fetched (`K-NOT-CHECKED`).
- **K-8** A key record whose `fetched_at` is later than the verifier's clock (`--now`, or the time the run read once) is not a key source: nothing in it counts, for or against. Every signature of its domain gets `K-FETCH-FUTURE` (exit 3) and no code taken from the record's contents (no `K-NOT-PUBLISHED`, `K-MISMATCH`, `K-REVOKED`, `K-VALIDITY`, `K-DNS-NOT-CHECKED`, `K-FILE-EXPIRED` or refusal of it). Such a record never makes a row `verified`, and never `invalid` on the strength of anything in the record; a result of the signature check itself (`S-INVALID`, checked against the key in the statement) is not affected, so a tampered statement is `invalid` with `S-INVALID` and `K-FETCH-FUTURE`, exit 1. Codes decided before the record's time can be read (a `--keys` file that cannot be read, does not parse under C-1 and C-2, or is not a key file or key record: `K-FILE-INVALID`) stand. A `fetched_at` equal to the clock is accepted; there is no tolerance window.

### 6.13 Anchors (A)

- **A-1** An anchor proves the payload was on chain by that block, and nothing about who wrote it; it is printed so.
- **A-2** EVM anchor: a transaction proven by E-11 and E-12 whose `input` equals the payload and whose receipt status is 1. Bitcoin anchor: a transaction proven by B-1 to B-4a with an `OP_RETURN` output whose single push equals the payload. The file MUST be bound as §5.9 says. Only an anchor of kind `0x01` whose 32 bytes are this statement's hash counts for this statement and for K-6; a key anchor (`0x02`) counts only as §5.8.6 says. A proof-level failure (the file or its header not bound: `P-NO-HASH`, `P-HEADER`; `P-FORMAT`, `P-TOO-LARGE`, `B-HEADER`, `E-PROOF`, `E-UNLINKED`, `B-INCLUSION`, `B-64-BYTE-TX`) keeps its own code in that anchor's `reasons`, and the anchor is printed "cannot check" and does not count. A transaction that is proven but whose payload, receipt status or kind does not match: `A-INVALID`, and the anchor does not count. Every anchor code contributes exit 0.
- **A-3** The anchor's block time is printed as "existed by <time>" (`YYYY-MM-DDTHH:MM:SSZ`). With more than one valid anchor, the earliest counts.
- **A-4** No valid anchor: "not anchored" (`A-NONE`). Anchors change the exit status only through K-6.
- **A-5** `pes` never signs or sends an anchor transaction.

### 6.14 Auditor workflow (AU)

Tool rules, not verifier rules.

- **AU-1** `pes challenge new` MUST run the verifier on the auditor's machine and refuse (exit 3) a statement whose claims 1 to 4 are not each "reproduced" or "none listed", unless `--accept-cannot-check` is given; it MUST refuse any statement with a claim that differs or with exit 2, flag or not. The flag is recorded in the private challenge file and copied into `control-evidence.json`.
- **AU-2** Each response is checked by the scheme of §5.10. A response for a row not in the statement, or with a scheme not allowed for the row's kind, is refused.
- **AU-3** Coverage = rows and value (per chain and asset, at the statement's amounts) with a verified response; printed, and written into the auditor's `control.methods[]` row by `pes merge`.
- **AU-4** For each row covered by `private-challenge`, `key_handling.public_key_seen_by` MUST list the auditor (D-15); the verifier prints W-4.
- **AU-5** The auditor keeps responses only as long as its stated `retention` and then deletes them; `pes challenge purge` overwrites and deletes the private files.
- **AU-6** An `auditor` evidence item names in its `text` the reference of the procedure in the auditor's working papers; the format does not check it.
- **AU-7** The auditor signs after the officer (§5.8.3 order). The auditor's signature covers the whole document; it covers claims 1 to 4 as re-run, not as audited.

### 6.15 Diff and drift (DF)

Tool rules, not verifier rules.

- **DF-1** `pes diff OLD NEW`: both MUST be valid; NEW's `previous.hash` MUST equal OLD's statement hash, else the warning "not linked". Output per section: rows added, removed (with reason), class changed (hidden → visible first), amount moved more than 1 % of its pair total; shares changed in bp; graph edges added or removed; results changed in any of the seven compared fields of §5.5.3; scope, exclusions and auditor changes. Exit 1 if any material change: a class change hidden → visible, a full-power headline that moves earlier in CS §4.7's order of status or, within `count` or `at-most`, earlier in CS §4.5's order, a new exclusion, a different auditor, a reused row id (DF-2). Else 0.
- **DF-2** Rows are matched by `id`; a row whose `id` is kept but whose address changed is reported "row id reused for another address" (material).
- **DF-3** `pes drift FILE` (online only) reads every listed account's transaction count and code, each listed balance and every edge's evidence at the current block of each chain, and reports hidden keys that have since signed (material), balances moved by more than 1 % of the pair total, edges no longer proven, and probes that find new controllers. It prints the blocks it used and writes no proof.

### 6.16 Migration from 0.2 (M)

Tool rules, not verifier rules.

- **M-1** `pes migrate` writes a holder list (§5.3), not a statement: heights → `heights` (`ethereum` → `eip155:1`, `bnb` → `eip155:56`, `bitcoin` → the Bitcoin CAIP-2 id); `addresses[]` → `addresses[]` with ids `r-<index>`; admin-surface contract addresses → `contracts[]`, their signers and role holders → `candidates[]`; `migrations[]` → `migrations[]` with `to` mapped from an address to the row id. The graph is not carried over.
- **M-2** Fields 0.2 lacks are written as placeholders that fail list validation until filled: `holder.domain`, `holder.entities`, `scope`, `snapshot_method`, `reconciliation`, `previous`. `pes migrate` lists them and exits 0. `as_of` is not carried over, so the carried `heights` are old: `pes migrate` names them in the same list as to be reviewed, because a statement drafted later needs heights inside its own window (T-WINDOW). A `to` matches a row when the addresses are equal, compared without regard to letter case on `eip155:` chains and exactly elsewhere. Fields of the old document that M-1 does not carry are counted and named in the list, never dropped silently. Every name or value from the old document that `pes migrate` prints is printed by the quoting rule of §6.4. A role name of the old document that is not carried exactly is counted and named as not carried (a name is carried exactly only when §6.4 quoting prints it unchanged: not hidden, cut, escaped or with spaces collapsed), and a controller that holds several roles keeps each of them. The `--out` path is the caller's own argument, not text of the old document: it is printed whole, with each character outside printable ASCII escaped as §6.4 escapes it, and is neither hidden nor cut; in `--json` the `out` member holds the path itself.
- **M-3** 0.2 signatures are dropped.

### 6.17 Every code: rule, place, verdict, exit

The closed list, in the order of `spec/codes.json`. **Place**: `err` = `errors[]`; `stmt` = top-level `reasons[]`; `chain` = `chains[].reasons`; `sig` = `signatures[].reasons`; `anc` = `anchors[].reasons`; `c1` to `c8` = that claim's `reasons`; `c*` = the reasons of the claim whose check made the read. **Verdict** is what the code does to its claim or result row: `D` differs, `X` cannot check, `A` rests on the auditor, `N` notice; `—` none. **Exit** is the code's contribution (X-1); "(stops)" marks X-2; "(anchors: 0)" is the contribution when emitted in `anc`. A read that returns `CannotCheck(code)` puts that code in the reasons of the claim that needed the read. Flag `--spec-dir` (§5.1) is the rule for `D-TEST-SPEC`: any run with `--spec-dir` MUST emit it.

| Code | Rule | Place | Verdict | Exit |
|---|---|---|---|---|
| `D-PARSE` | C-1, C-2 | err | — | 2 |
| `D-FORMAT` | D-1 | err | — | 2 |
| `D-VERSION` | D-1, §5.2.1 | err | — | 2 |
| `D-OLD-VERSION` | D-1 | err | — | 2 |
| `D-UNKNOWN-FIELD` | D-2, D-3 | err | — | 2 |
| `D-MISSING-FIELD` | D-3, D-17 | err | — | 2 |
| `D-TYPE` | D-3, D-12, D-17 | err | — | 2 |
| `D-MINOR` | D-2 | stmt | N | 0 |
| `D-TEST-SPEC` | §5.1 | stmt | X | 3 |
| `D-ADDRESS` | D-4 | err | — | 2 |
| `D-DUPLICATE` | D-5 | err | — | 2 |
| `D-SCOPE` | D-6, D-9, D-20, D-24 | err | — | 2 |
| `D-TOKEN` | D-7 | err | — | 2 |
| `D-CLASS` | D-8 | err | — | 2 |
| `D-RECON` | D-9, D-24 | err | — | 2 |
| `D-REMOVED` | D-10 | err | — | 2 |
| `D-CONSTANT-SIGNERS` | D-11 | err | — | 2 |
| `D-METHOD` | D-13 | err | — | 2 |
| `D-PUBLIC-SIG-ON-HIDDEN` | D-14 | err | — | 2 |
| `D-SEEN-BY` | D-15 | err | — | 2 |
| `D-CHALLENGE-FIELDS` | D-16 | err | — | 2 |
| `D-TOO-LARGE` | D-18 | err | — | 2 |
| `D-CHAINS` | D-19 | err | — | 2 |
| `D-UTXO-SUM` | D-21 | err | — | 2 |
| `D-GRAPH` | D-22, G-1, §5.5.2 | err | — | 2 |
| `D-PROBE-SET` | D-23 | err | — | 2 |
| `D-REF` | D-24 | err | — | 2 |
| `T-VALIDITY` | T-3 | err | — | 2 |
| `S-KEY-ID` | S-3 | sig | — | 2 |
| `S-DOMAIN` | S-4 | sig | — | 2 |
| `G-ROOT` | G-10 | err | — | 2 |
| `P-UNKNOWN-CHAIN` | P-1, D-2 | stmt, c* | X | 3 |
| `T-EXPIRED` | T-4 | stmt | — | 3 |
| `S-MISSING` | S-1 | stmt | — | 3 |
| `A-NONE` | A-4 | stmt | — | 0 |
| `P-HASH-DIFFERS` | P-2 | chain | — | 1 (stops) |
| `T-WINDOW` | T-1 | chain | — | 1 |
| `T-BLOCK-TIME` | T-2 | chain | — | 1 |
| `P-CHAIN` | P-1 | chain | — | 3 |
| `P-NO-HASH` | P-3, §5.9 | chain, anc | — | 3 (anchors: 0) |
| `P-HEADER` | P-3, E-1, §5.9, §5.7 | chain, anc | — | 3 (anchors: 0) |
| `P-NO-PROOF` | P-3 | chain | — | 3 |
| `P-FORMAT` | P-6, E-1, C-7, A-2 | chain, anc | — | 3 (anchors: 0) |
| `P-TOO-LARGE` | E-10, A-2, §5.7 | chain, anc | — | 3 (anchors: 0) |
| `B-HEADER` | B-1, A-2 | chain, anc | — | 3 (anchors: 0) |
| `B-NODE-HASH` | B-5 | chain | — | 3 |
| `T-NOT-FINAL` | T-6 | chain | — | 3 |
| `T-EVIDENCE-STALE` | T-5 | chain | N | 0 |
| `E-PROOF` | E-2, E-3, E-4, E-4a, E-11, A-2 | c*, anc | X | 3 (anchors: 0) |
| `E-UNPROVEN` | E-5 | c* | X | 3 |
| `E-GAS` | E-5, §4.4.1 | c* | X | 3 |
| `E-OPCODE` | E-6 | c* | X | 3 |
| `E-LOW-ADDRESS` | E-7 | c* | X | 3 |
| `E-DELEGATED` | E-7 | c* | X | 3 |
| `E-NOT-ACTIVATED` | E-8 | c* | X | 3 |
| `E-FORK` | E-9 | c* | X | 3 |
| `E-NO-FORK` | E-9 | c* | X | 3 |
| `E-UNLINKED` | E-12 | c4, anc | X | 3 (anchors: 0) |
| `B-INCLUSION` | B-3, A-2, B-4a, §5.7 | c1, c4, anc | X | 3 (anchors: 0) |
| `B-64-BYTE-TX` | B-4, A-2 | c1, c4, anc | X | 3 (anchors: 0) |
| `B-OUTPUT` | B-3 | c1 | D | 1 |
| `B-NO-NODE` | B-5, B-9 | c1, c2 | X | 3 |
| `B-SPENT` | B-5 | c1 | D | 1 |
| `B-SPENT-UNKNOWN` | B-5 | c1 | X | 3 |
| `B-UNLISTED-UTXO` | B-6 | c1 | D | 1 |
| `B-NEVER-SPENT-UNKNOWN` | B-7 | c2 | X | 3 |
| `R-KIND` | R-1 | c1 | D | 1 |
| `R-AMOUNT` | R-1, D-10 | c1 | D | 1 |
| `R-REMOVED-WITH-VALUE` | D-10 | c1 | N | 0 |
| `R-LIVE-OFFLINE` | R-1, V-5, G-11 | c1, c2, c3 | X | 3 |
| `R-CHAIN-NOT-READ` | V-3, V-4, V-9, R-4 | c1, c2, c3, c4 | X | 3 |
| `R-CLASS` | V-2, V-7, G-9 | c2 | D | 1 |
| `R-CLASS-UNREAD` | G-9 | c2 | X | 3 |
| `R-SHARE` | D-20 | c2 | D | 1 |
| `R-TOTAL` | D-20 | c2 | D | 1 |
| `R-CONSTANT-SIGNERS` | D-11 | c2 | D | 1 |
| `G-EDGE-STATUS` | G-2 | c3 | D | 1 |
| `G-POWER-BASIS` | G-2 | c3 | D | 1 |
| `G-NODE-FIELD` | G-3, V-9 | c3 | D | 1 |
| `G-KIND` | G-3 | c3 | D | 1 |
| `G-MEMBERS` | G-3 | c3 | D | 1 |
| `G-PROBE-UNLISTED` | G-7 | c3 | D | 1 |
| `G-POWER-NARROWED` | G-7 | c3 | D | 1 |
| `G-FIELD-EDGE` | G-7 | c3 | D | 1 |
| `G-ROLES-UNBACKED` | §5.5.2, G-3 | c3 | N | 0 |
| `G-PROBE-UNREAD` | G-4 | c3 | X | 3 |
| `G-RESULT` | G-8 | c3 | D | 1 |
| `G-NOT-CONVERGED` | G-8 | c3 | X | 3 |
| `G-AUDITOR` | G-8 | c3 | A | 0 |
| `G-CONDITION-IGNORED` | G-5 | c3 | N | 0 |
| `R-MIGRATION-NOT-FOUND` | R-3 | c4 | D | 1 |
| `R-MIGRATION-FAILED` | R-3 | c4 | D | 1 |
| `R-MIGRATION-FROM` | R-3 | c4 | D | 1 |
| `R-MIGRATION-TO` | R-3 | c4 | D | 1 |
| `D-DRAFT` | D-17 | c5, c6, c7, c8 | X | 3 |
| `S-AUDITOR-UNVERIFIED` | S-1, D-17 | c5, c6, c7, c8 | X | 3 |
| `S-INVALID` | S-2 | sig | — | 1 |
| `S-NOT-CHECKED` | S-2 | sig | — | 3 |
| `K-NOT-PUBLISHED` | K-3 | sig | — | 1 |
| `K-MISMATCH` | K-3 | sig | — | 1 |
| `K-VALIDITY` | K-4 | sig | — | 1 |
| `K-REVOKED` | K-3, K-6 | sig | — | 1 |
| `K-FILE-EXPIRED` | K-3 | sig | — | 3 |
| `K-NOT-CHECKED` | K-2, K-6, K-7 | sig | — | 3 |
| `K-DNS-NOT-CHECKED` | K-3 | sig | — | 3 |
| `K-FILE-INVALID` | K-2, C-7, §5.8.4 | sig | — | 3 |
| `K-FETCH-FUTURE` | K-8 | sig | — | 3 |
| `A-INVALID` | A-2, §5.9 | anc | — | 0 |
| `X-INCOMPLETE` | X-5 | stmt, chain, c1, c2, c3, c4, c5, c6, c7, c8 | X | 3 |

## Built-in control-1 files

`spec/control/X` is the file `X` of the control spec `control-1` as published.

004952bfe4ab34d12a2578533350e125721fe4f4a81a7a242325ef1178de30e4  spec/control/cases/case-18.json
0a7773ea2e9bdda17939127f6c8c71d12942df980a4cf11d32e56f3ecbdd3b02  spec/control/vocabulary.json
0c16a2c5b8d20918584a120d8ecff01ff5fb73e16cf7e759c7bfb3ebf593aa58  spec/control/cases/case-21.json
0e46c8b4ed4cc4a2920456e05f4bc8a9deef22c357c754d83ad161abea9348a4  spec/control/cases/case-14.json
104895517c6b9b7570160c878333e3c00885f6745651e04fec2806f1e6cfc70f  spec/control/cases/case-04.json
15801b195273e831606fe875df00148044bd91726c2b5743d595d284752f0d76  spec/control/cases/case-12.json
1bd958010c1a6f76c38d3b0c69476e51c465784e204ac3bf5874f543ee591624  spec/control/cases/case-22.json
252dd33ab5192349e1f06d1985ecc3b6a2a09d291e07c8e3f70dfe861f5ecfe1  spec/control/cases/case-33.json
32936d66e926b84f058ef1087c6157586a50abf8b6dc44b6c961d489b7e9aa93  spec/control/cases/case-02.json
33b4bc6385cd59fd6889c208ce8340170b0079c710a59d7c975c3ef229c6810c  spec/control/cases/case-03.json
3ea7b03888e2a6b6130a33f1262b590b8ce8ba8913805a1097eab89114b62cbb  spec/control/cases/case-37.json
41ee1643704fe14a7a7c9587906ed296bc6ed893663e832a2e7037b85aab3a11  spec/control/cases/case-25.json
45332bf46e3c1cca369405d6c7158042d357515e740619a73fb65c7d4dc5348a  spec/control/cases/case-07.json
45f8cbd62d980321b7f07e352a8c85ab7146de18d8f1e35001885e6bd4e5a7de  spec/control/cases/case-01.json
4a9e948bb97823c01ec4a72bc9a35ad92d9fec5dbf5904f1b241ac574453be4e  spec/control/cases/case-13.json
4bc381e9019b029ef78f335663302777e3e723550e83e83b139b2e28b8ff2ae7  spec/control/probes.json
56305ef9183c54b60885e22dd2af36bbc50d71f3fa9fb261e30092c774ecf559  spec/control/cases/case-19.json
566e9c51591685bdb51a0dd512b536e51c9cebab814f8bdc96bd071543b668e1  spec/control/cases/case-34.json
567c176598ce67c151244996d630a437106b4e9eb29212560582c2803e509fcb  spec/control/cases/case-23.json
65f7179f180c78c5adeaf4418a395b7f08b58625d2eed51ddfbd92eb842e4a3f  spec/control/cases/case-31.json
692f04b32e9ec9ab6049d61b0218cb81bdec46b513db82ad5f3ed24bbba6b783  spec/control/cases/case-06.json
69f07946f5d97da09cd1fbebf9b302c79f6a574b1534d98a8093ed1485bcd861  spec/control/cases/case-08.json
71b36651b43a1c454c32000f85459d6ebf5b2ed452faf63b859c63c17599a834  spec/control/slots.json
7ef43213bf1101bb198b4f41749e24d2340df0d97f7de617daa71b16a54d702f  spec/control/cases/case-41.json
82564c61732c51e86f7c0ec476bf4049f9ec21c26ab49fb9c6861beda9abeb5b  spec/control/cases/case-29.json
84f57c54b3aa1b9c46f1c78a7919308b1ac8d8b6d5606eac8089ed96f5a08f87  spec/control/cases/case-35.json
87632b7bae6c6c6c7bd0603221c462bf69d3a9fdc88e25a0cab007173db6c97e  spec/control/cases/case-15.json
8e669c31f1562dbe00d72e5027d64d50ce8c67e708dc016cada4df8c59921810  spec/control/cases/case-38.json
904bd794b83337e8cbe51c82f95f2284963870dba852cdc0a3001f0e3976fd84  spec/control/cases/case-16.json
916c89c29839b9d9595ad171b9af5762c435b57e44b7dfd44262655e248b6e8f  spec/control/cases/case-17.json
9324eae8225aa5e73fab1e2a200235157f2b04216776e9d2509c224566b51422  spec/control/cases/case-44.json
997722304b8b9b5fc3f35cfe759bffb4e3cdb09d4aef663de12418dd80e0833b  spec/control/cases/case-39.json
9d8cd4203996ed628ce8ec0f236e72938b90ce556fe2b05a1c1e1ed8bf70e2e4  spec/control/cases/case-30.json
a5076393eebba72185bfbe956eb67d0a7d61feca9bfd96968ef71d31f3937e1c  spec/control/cases/case-05.json
a8e6b240bccacf577e8cb9221b9653a8f675a8f3b4aad6b7ddca992b1b602686  spec/control/registry-links.json
aa89980a732b1c433cdb1b6e5ae63c65fb0bfb245f5bcba9d610365b0cc882c4  spec/control/cases/case-27.json
b0950b74447ee5e763f51fe06d2e02f42bc8e786702774cce89ce23294b69462  spec/control/cases/case-26.json
b168441629763051b63261c73146cf7e76d94e91fb0cd55c7253d0a7e57aa7a4  spec/control/cases/case-40.json
c075faa5a8bf525adcea3f2e074daee092e05517712b6b3f75e49ff419c99272  spec/control/cases/case-09.json
c14c8c48093eece5e9c750078faf473904783b1dea9f97fa1925ecc290915f10  spec/control/cases/case-24.json
aa667c1f52c5b02516aed26876fe3b0958a6e357885c9b8633b11ac4ce2cf318  spec/control/README.md
c2400a1d4ce5ed987ec9d66652ffaf5755e481b6069fe068aef11f16253e83f8  spec/control/cases/case-32.json
c4f32f5845017e52788ee8e2dfee8335aa6ad4b19497ef0be47d4367a9b6c914  spec/control/cases/case-10.json
c86c40725ee74497f9c9befd9bfe06448bd592a4c706c918837dd6fbba640c06  spec/control/node-reads.json
cc13869b05285329681362a8cb1e5c77991bb602a1f0ea0a5338457163af1e86  spec/control/cases/case-36.json
d3c9b66fcc349ed7566fa0493b3f5cbde93b8ee92eed8e0a81c734fe87734656  spec/control/gates.json
d3c9b66fcc349ed7566fa0493b3f5cbde93b8ee92eed8e0a81c734fe87734656  spec/control/modules.json
d9cb1a2378f022f3ce013bfd43929df48e53f8d7d2fd21daafe581d30f3896ec  spec/control/cases/case-20.json
e335f62feaa6295b90e1d5ab26350f36b430bc130de6b84b2b61aaa4d4cb389d  spec/control/cases/case-42.json
e5f85dc12ac16a94ebb0cdbda42e3bd9cd4d7efcabebb102fb981ed9baaa8f25  spec/control/cases/case-28.json
e9e0ce50ae9a13698e543e6e1915111bffed6c42fa1d41c313d717478aa48259  spec/control/cases/case-43.json
f38c24c0fcf65e12023611fb0da640bbf809b3b6c003f030c62edb110177b8cc  spec/control/cases/case-11.json

## Non-normative notes

Nothing in this section is a rule.

- **Sources of the ticker table** (`spec/tickers.json`), read on 7 December 2026: Tether's page `https://tether.to/en/supported-protocols/` (USDT on Ethereum `0xdac17f958d2ee523a2206206994597c13d831ec7`, Tron `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`, Solana `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB`); Circle's page `https://developers.circle.com/stablecoins/usdc-contract-addresses` (USDC on Ethereum `0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48`, written there in mixed-case checksum form, and Solana `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`). Neither issuer's page lists a contract on BNB Chain, so `eip155:56` has no ticker row [M]; a BNB token row is printed as chosen by the holder. Neither page was checked against chain state here.
- **Expected header layouts** (E-1), for builders and fixtures, all [M]: Ethereum 21 since Prague; BNB Chain 21 since its Prague-equivalent fork; Optimism and Base 21 since the OP Stack Isthmus upgrade; Arbitrum One 16; Polygon PoS 16 (or 20 or 21 if added later). Any listed L is accepted on any chain: the reader's hash fixes the bytes.
- **Signing and verifying with OpenSSL** (§5.8.2; run on OpenSSL 4.1.0 on 8 December 2026 UTC; 3.5 and 3.6 not run): key `openssl genpkey -algorithm SLH-DSA-SHA2-256s -out KEY.pem` (or `-128s`, `-192s`; PKCS#8); public key `openssl pkey -in KEY.pem -pubout -outform DER -out PUB.der` (128s: 50 bytes, the 18-byte prefix `3030300b0609608648016503040314032100` and the 32-byte key; 192s: 66 bytes, prefix `3040300b0609608648016503040316033100`; 256s: 82 bytes, prefix `3050300b0609608648016503040318034100`; the same prefix plus a statement's `public_key` gives the file the verifier passes); sign `openssl pkeyutl -sign -rawin -inkey KEY.pem -in MSG -out SIG` (7,856, 16,224 or 29,792 bytes; hedged by default for all three sets, so each run gives other bytes; `-pkeyopt deterministic:1` gives the deterministic variant); verify `openssl pkeyutl -verify -pubin -keyform DER -inkey PUB.der -rawin -in MSG -sigfile SIG`. The context is empty unless `-pkeyopt context-string:` or `-pkeyopt hexcontext-string:` is given; `pes` gives neither. Verify prints `Signature Verified Successfully` and exits 0, or prints `Signature Verification Failure` and exits 1; with the message on standard input it printed the same failure line, exit 1, without checking, so that line alone does not prove a check ran. A bad signature, a truncated or lengthened one, a wrong key and a key of another algorithm all give that failure line and exit 1; an unreadable or raw 32-byte key file gives exit 1 with no line on standard output. One sign and one verify, each a new process, on one machine: 128s 89 ms and 11 ms; 192s 183 ms and 10 ms; 256s 201 ms and 10 ms.
- **Known limits**: a statement does not prove that the list of addresses is complete; auditor-backed parts say so on every result they touch. The built-in control-file hashes catch a damaged or stale install, not a modified one.
- **Chain ids**: the Tron CAIP-2 page is a draft; if its id changes, the Tron row of §5.2.4 changes in a new version.
