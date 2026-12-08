## What and why

<!-- One behaviour per pull request. What changes, and what attack or friction it addresses. -->

## Checks

- [ ] A regression test that fails on `main` and passes here
- [ ] `pytest` passes
- [ ] `llm-bouncer eval --gate both --check` passes (scenarios and README numbers updated if totals changed)
- [ ] New wording is in `messages.py`; agent notes do not quote untrusted text
- [ ] `docs/state-machines.md` updated if a state changed
