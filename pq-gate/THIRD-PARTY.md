# Third-party values and test key material

| Path | Origin | Licence |
|---|---|---|
| `liveproof/tests/unit.test.mjs`, the constant `RFC2` | RFC 8554, Appendix F, Test Case 2: the private key's SEED and I of both levels, reproduced unchanged | Copyright (c) 2019 IETF Trust and the persons identified as the document authors; the RFC says it is subject to BCP 78 and the IETF Trust's Legal Provisions (https://trustee.ietf.org/license-info). The project claims no rights in the values; the file's licence covers only the code around them. |

The tests also read the RFC 8554 Appendix F vectors and the LMS edge fixtures of `../lms-verifier` in place, and use
its copy of the Forge Standard Library (`../lms-verifier/lib/forge-std/`); that folder's `THIRD-PARTY.md` gives
their origin and licences. Nothing from them is copied here.

## Test key material (project-made, public on purpose)

- `test/fixtures/gate-keys.json` holds 20 LMS keys (LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4) with their secrets,
  seeds and full trees. Each secret is SHA-256 of a fixed public label and the key's number
  (`script/gate_keys.py`), so anyone can make them again. They are test values: never use them for anything real.
- `liveproof/e2e/run.sh` puts the first development key of the local anvil chain into a keystore in its scratch
  folder at run time. That key is published by anvil itself and is worthless; it is not stored in this folder.
- The Python tests make fresh random keys at run time in temporary folders.

There are no other private keys, seeds or recovery phrases in this folder, and no compiled bytecode of other
projects' contracts.
