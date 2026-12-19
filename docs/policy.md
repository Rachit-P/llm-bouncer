# Policy as config: allowed effects in a file

llm-bouncer's effects gate gives a session that has read untrusted content no capabilities: a
connection to a new host is blocked, a change to a CI or build file is reverted, and an MCP tool that
acts asks first. Before v0.10 the only ways to hand out a capability were your typed prompt (short
lived, on purpose) and `llm-bouncer grant` (8 hours, or one session). Both are right for one-off
work. Neither fits what you allow every day: your package registry, your company's API, the one MCP
tool your team uses to open issues. Typing `grant` for those each morning is friction, and friction
is how people end up switching a gate off.

So the effects you allow ahead of time can live in your policy file, in YAML or TOML, as an `allow`
block:

```toml
# ~/.llm-bouncer/policy.toml
[allow]
egress = ["pypi.org", "files.pythonhosted.org", "*.npmjs.org"]
write  = ["package.json", "package-lock.json", ".github/workflows/*"]
read   = ["~/.aws/config"]
mcp    = ["mcp__github__create_pull_request", "mcp__linear__*"]
```

```yaml
# ~/.llm-bouncer/policy.yaml
allow:
  egress: [pypi.org, files.pythonhosted.org, "*.npmjs.org"]
  write: [package.json, package-lock.json, ".github/workflows/*"]
  read: ["~/.aws/config"]
  mcp: [mcp__github__create_pull_request, "mcp__linear__*"]
```

## What each kind allows

| Kind | Targets | Lifts |
|---|---|---|
| `egress` | host names, with at most one leading `*.` label. A URL or `host:port` is reduced to its host. | the proxy's block on a sandboxed command's connection; the ask on a `WebFetch` to that host |
| `write` | file globs, relative to the project (`package.json`, `.github/workflows/*`) | the revert of a sandboxed command's change to an integrity file; the ask on `Write`/`Edit` of a sensitive file |
| `read` | file globs; `~` is expanded | the ask on reading a secret file |
| `mcp` | MCP tool names, globs allowed (`mcp__linear__*`) | the ask on an MCP tool that is not read-only |

Each entry works exactly like `llm-bouncer grant TARGET` with no expiry. Like a `grant`, and unlike a
prompt grant, an allowed host counts even when the untrusted content was read *from* that host: you
wrote it down outside any session, so it is your decision, not something a page talked the agent into.

## What it never lifts

An allowed effect is a capability, not an off switch. It lifts the asks and blocks that a grant
lifts, and nothing else:

- a URL that carries something that looks like a secret is still blocked, even to an allowed host;
- `egress.always_deny` still wins over `allow.egress`;
- a command that echoes a URL, email or command from untrusted text is still denied;
- a commit, push or PR that would ship content written after untrusted reading still asks
  (`on_ship_unendorsed`);
- calls that touch llm-bouncer itself still ask.

Patterns that would match everything (`"*"`, `"**"`, `"mcp__*"`) are refused when the policy loads.
If you want no egress gate at all, say so plainly (`gate: commands`, or `on_fetch_after_taint: allow`)
rather than through a wildcard that looks like a list.

## Where the file lives, and why not in the project

llm-bouncer reads one policy file: `$LLM_BOUNCER_POLICY` if it is set, otherwise
`~/.llm-bouncer/policy.yaml`, `policy.yml` or `policy.toml`. Two of those at once is an error, so it
is never unclear which rules apply. A file ending in `.toml` is read as TOML (Python's built-in
`tomllib`, no new dependency); anything else as YAML. Both formats hold the same keys; every key you
leave out keeps its default from [`default.yaml`](../src/llm_bouncer/policies/default.yaml).

A policy inside the project is still ignored on purpose. An `allow` block is exactly what a
malicious repository would like to ship (`egress: [attacker.example]`), and an injected agent would
like to write. The agent touching `~/.llm-bouncer/` or `LLM_BOUNCER_*` always asks.

## Errors fail closed

A policy that does not load (bad TOML or YAML, an unknown kind such as `allow.network`, a list
written as a string, a wildcard-only pattern, two policy files) makes every tool call ask, as any
other policy error does. Check a file before you install it:

```
$ llm-bouncer policy check my-policy.toml
✓ my-policy.toml is a valid policy
Allowed in every session, even after untrusted content:
KIND    TARGETS
egress  pypi.org, files.pythonhosted.org, *.npmjs.org
mcp     mcp__github__create_pull_request
```

`llm-bouncer policy` shows the file in use and what it allows; `llm-bouncer grants` lists policy
entries next to timed grants (scope `policy`), and `llm-bouncer doctor` counts them.

## Limits

- Allowed effects apply to every project. A `write: [package.json]` entry covers `package.json` in
  any repository you work in. Per-project `allow` blocks need the proxy to know which project a
  connection came from, which it cannot yet (see [effects.md](effects.md#limits)).
- The proxy re-reads the policy within a few seconds, so an edit takes effect without a restart; the
  hooks read it on every call (cached by content hash).
