# Third-party files

| Path | Origin | Version | Licence | Licence file |
|---|---|---|---|---|
| `lib/forge-std/src/` (32 `.sol` files) | Forge Standard Library (Foundry test helpers), unchanged | 1.17.0 (`lib/forge-std/package.json`) | MIT OR Apache-2.0 (each file's SPDX line) | `lib/forge-std/LICENSE-MIT`, `lib/forge-std/LICENSE-APACHE` |
| `lib/forge-std/package.json` | Forge Standard Library, unchanged (kept as the version record) | 1.17.0 | MIT OR Apache-2.0 | as above |
| `test/utils/Rfc8554Vectors.sol` (the hex values) | RFC 8554, Appendix F, Test Cases 1 and 2, split into their LMS parts | RFC 8554 (April 2019) | The hex values are reproduced unchanged from RFC 8554, Appendix F: Copyright (c) 2019 IETF Trust and the persons identified as the document authors; the RFC says it is subject to BCP 78 and the IETF Trust's Legal Provisions (https://trustee.ietf.org/license-info). The project claims no rights in the values; the SPDX line covers only the Solidity declarations around them. The file carries `SPDX-License-Identifier: Apache-2.0`, the same line as the project's code. | none in this folder |

## Project-made test data (not third-party)

`test/fixtures/lms-edges.json` holds 20 public keys (one per parameter set) and, for each, two messages and two signatures (leaf 0 and leaf 2^h − 1). It was made with this project's own LMS signer from a throwaway seed that was deleted after signing. It contains no seed or private key.

`forge-std` is used by the tests only. The verifier (`src/`) imports nothing.

There is no LGPL or MPL code, no compiled bytecode of other projects' contracts, and no private keys, seeds or other secret key material in this folder (the RFC vectors and the edge fixture contain public keys, messages and signatures only).
