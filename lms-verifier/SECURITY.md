# Security

This is unaudited research code, not for use with funds or admin rights.

## What to report

Report privately: a signature that `LMS.candidateRoot` turns into the stored root although RFC 8554 rejects it; a valid RFC 8554 signature it rejects; an input that makes it read memory it should not or run out of gas in a way a caller cannot bound; a public key that `LMS.parsePublicKey` accepts although RFC 8554 rejects it.

Out of scope: keeping track of used one-time leaves (that is the signer's job, see `README.md`), HSS, and parameter sets this library does not claim to support.

## How to report

Report it privately through the repository's Security tab: "Report a vulnerability" (https://github.com/Post-Quantum-Society-PQS/pqs-open/security/advisories/new). Do not open a public issue for it. Give the parameter set, the public key, message and signature in hex, and what you expected. Please wait for a reply before you describe the problem in public.

Never send private keys, seeds or recovery phrases, yours or anyone's. This project will never ask for them.
