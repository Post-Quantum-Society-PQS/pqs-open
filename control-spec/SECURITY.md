# Security

## What to report

Report privately anything that could make a result look better than the truth: a rule, list entry or case that gives more keys or a longer delay than a contract really has, that drops a doubt ("at most", "not resolved"), or a checker fault that lets a malformed list or case pass. A result with more doubt than needed is not a security problem; report it as an ordinary change (see `CONTRIBUTING.md`).

## How to report

Report it privately through the repository's Security tab: "Report a vulnerability" (https://github.com/Post-Quantum-Society-PQS/pqs-open/security/advisories/new). Do not open a public issue for it. Give the file and line, the smallest graph or input that shows the problem, and the result you expected. Please wait for a reply before you describe the problem in public.

Never send private keys, seeds or recovery phrases, yours or anyone's. This project will never ask for them.

## Scope

This folder: `control-spec.md`, the JSON lists, the cases, `check.py` and its tests. This release makes no claim about any real contract; a problem in a deployed contract belongs to that contract's own maintainers.
