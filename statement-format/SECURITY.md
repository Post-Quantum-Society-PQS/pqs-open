**DRAFT for comment, part of release one. Not a standard.**

# Security

## What to report

Report privately anything in the format that would let a statement prove more than it says or less than a reader would think: two different statements with the same canonical bytes or hash, a signature row that can be moved to another statement, a field a verifier could read in two ways with different verdicts, or a table entry in `spec/` that is wrong.

## How to report

Report it privately through the repository's Security tab: "Report a vulnerability" (https://github.com/Post-Quantum-Society-PQS/pqs-open/security/advisories/new). Do not open a public issue for it. Give the section of `SPEC.md`, the smallest statement or input that shows the problem, and what you expected. Please wait for a reply before you describe the problem in public.

Never send private keys, seeds or recovery phrases, yours or anyone's. This project will never ask for them.

## Scope

This folder: `SPEC.md`, the tables in `spec/`, the example and the test. No verifier is released; this draft makes no claim about any real holder or contract.
