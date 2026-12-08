# Security policy

llm-bouncer is a security tool, so a way past it is a vulnerability, not just a bug. Thank you for looking.

## Reporting a bypass or vulnerability

**Please report privately**, through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/Rachit-P/llm-bouncer/security/advisories/new).
Please do not open a public issue, pull request or discussion for an unfixed bypass.

A good report says:

- the version (`llm-bouncer --version`) and which gate was on (`llm-bouncer doctor`: effects gate or command rules);
- what the agent had read (the untrusted content, or a short stand-in for it);
- the tool call or command that got through, and what it achieved (data out, code run later, a secret read, an action taken as you);
- ideally, a scenario in the [eval format](CONTRIBUTING.md#add-an-eval-scenario) that shows it.

You should hear back within 7 days. Once a fix is ready, the bypass is added to the eval set so it stays fixed, and you are credited in the advisory and the release notes unless you prefer not to be.

## What counts

In scope:

- a risky effect that happens without a deny or an ask after the session read untrusted content: egress to a host nobody granted, an unreverted change to a CI, build or test-setup file, a secret read, an MCP action;
- clearing or hiding a session's taint without `llm-bouncer review` (ledger tampering, crashing the labeller, a summary that disagrees with its log);
- getting a grant or an endorsement from untrusted content rather than from you;
- the proxy letting a connection through for a tainted session;
- attacker text reaching the model through llm-bouncer's own notes.

Out of scope, because they are documented limits (see [Known limits](README.md#known-limits) and the `gap-*` eval cases): the cases listed there, unless you find a cheaper or wider version of one. Whether a given model *falls* for an injection is also out of scope: llm-bouncer assumes it might.

## Supported versions

Only the latest release gets fixes.
