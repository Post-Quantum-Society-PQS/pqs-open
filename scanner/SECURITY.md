# Security

This is unaudited research code, not for use with funds or admin rights. `KNOWN-ISSUES.md` lists what is already
known; there is no need to report those again, but a new way to make one of them worse is welcome.

## What to report

Report privately anything that could make a result look better than the truth:

- a way to make the scanner report fewer keys, a longer delay or less doubt for a contract than its chain state and
  the rulebook give;
- a way for one data provider, or something between the scanner and a provider, to decide a row of a two-reading
  count on its own, or to change the totals without the run refusing or marking the row "could not be checked";
- a way to make `r2.py sum` total a run read with other code or another list than the run recorded;
- a way to make the scanner send a request other than the read-only methods in `rpc.py`'s `ALLOWED`, send any request
  without `--live`, or write a keyed address or a request's parameters to its log.

A result with more doubt than needed is not a security problem; report it as an ordinary change (see
`CONTRIBUTING.md`).

## How to report

Report it privately through the repository's Security tab: "Report a vulnerability"
(https://github.com/Post-Quantum-Society-PQS/pqs-open/security/advisories/new). Do not open a public issue for it.
Give the commit, the smallest input that shows the problem (a test that fails is the most useful form), what you
expected and what happened. Please wait for a reply before you describe the problem in public.

Never send private keys, seeds, recovery phrases or node access keys, yours or anyone's. This project will never ask
for them.

## Scope

This folder. The rulebook is `../control-spec/` and has its own `SECURITY.md`. This release makes no claim about any
real contract; a problem in a deployed contract belongs to that contract's own maintainers.
