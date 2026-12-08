# State machines

llm-bouncer's security decisions depend on a few pieces of state. Until v0.6 they were implicit:
derived on the fly from counts, file existence and byte sizes. A state that is only *derived* can
be reset by an unrelated side effect (see "Tamper suspicion" below, which was a real bypass), so
each one is now written down here and stored explicitly where it matters.

## 1. Session taint

```
            tainting content read                 developer runs `llm-bouncer review`
  CLEAN ───────────────────────────▶ TAINTED ─────────────────────────────────────▶ REVIEWED
                                        ▲                                              │
                                        └──────────── tainting content read ───────────┘
```

* Code: `policy.session_status(state, policy)`.
* **Tainting content**: a source listed in `taint_sources` (default web, mcp, tool, user_pasted,
  and foreign_file / foreign_command: file and command content you did not write or endorse, see
  [provenance.md](provenance.md)),
  any source stamped as tainting when it was read (`taints` in the summary), and `unknown`
  (unlabelled, lost or tampered records) always.
* **Monotonic**: the only way out of TAINTED is `review`. Removing a source from `taint_sources`
  later does not clean sessions that were tainted under the old policy, because each ledger row
  records whether it tainted when it was written.
* **Review** is a ledger row (`{"event": "review"}`), so a rebuilt summary keeps it. Only
  content read *after* the review counts. Running `llm-bouncer review` is a `bouncer_tamper`
  action, so if the agent tries it the developer is always asked.

## 2. Tamper suspicion

```
  ledger empty AND transcript shows earlier tool results ──▶ write an `unknown` row (ledger_missing)
```

* Code: `hooks._check_ledger_vanished`, run by every hook.
* Before v0.6 this state was recomputed only while the ledger had zero rows. The first harmless
  call after a deletion wrote a row, so the suspicion vanished and the next `curl` ran without a
  prompt. Now the suspicion is written to the ledger and joins state machine 1 as `unknown`.
* The current call's own result is excluded by `tool_use_id`, so a new session's first call is
  not mistaken for tampering. Strings in the transcript are JSON-escaped, so page text saying
  `"tool_result"` cannot fake a count.
* Also covers sessions resumed after the 30-day retention pruned their ledger.

## 3. Lost writes

```
  record() fails ──▶ <session>.dirty marker ──▶ next successful record() ──▶ `unknown` row (write_error), marker removed
```

* Code: `hooks._save`, `ledger.mark_dirty`, `ledger.record`.
* Labelling already failed closed; persistence did not: a full disk meant no row, so the
  session looked clean. Every writer that moves the session forward (`record`, `record_review`) first
  turns the marker into its row (`ledger._absorb_dirty`). Before v0.8.2 `review` did not, so the
  marker became a row on the next write, at a later turn than the review, and re-tainted the
  session the developer had just reviewed; a session tainted only by a marker could not be
  reviewed at all, because `review` read the summary without it. While the marker exists the gate treats the session as tainted. If the
  ledger folder is unusable the marker goes to the system temp folder.

## 4. Summary consistency

```
  NO FILES ──record──▶ CONSISTENT ──log size ≠ ledger_bytes (crash, edit)──▶ STALE ──rebuild──▶ CONSISTENT
                           │                                                     ▲
                           └──── unreadable / old version / not a dict ──────────┘
```

* Code: `ledger.read_state`. `ledger_bytes` is the summary's version stamp.
* The gate now saves a rebuilt summary (`persist=True`, under the lock, only if nobody appended
  meanwhile), so a stale summary costs one log read instead of one per tool call.
* A torn last line (crash mid-write) is closed with a newline before the next append.

## 5. Session files

```
  ACTIVE ──untouched 30 days──▶ PRUNED (on the next new session)
```

* Code: `ledger.prune`. Resuming a pruned session lands in state machine 2.
* The lock is re-checked after it is acquired: if `prune` unlinked the lock file meanwhile, the
  hook retries on the new file, so two hooks can never hold "the" lock at once.

## 6. Echo memory

* Each source keeps its most recent 20,000 URL and email hashes in the summary. Hashes pushed out
  go to the append-only `<session>.hashes` file, which the gate reads only for echo checks. Before,
  a few pages of decoys pushed the payload's hash out and turned a **deny** into an **ask**.

## 8. A tool call in flight (v0.8.1)

```
                pre-tool-use, sandboxed, session tainted
  (no snapshot) ─────────────────────────────────────────▶ PENDING ──PostToolUse──────────▶ CHECKED
                                                              │     ──PostToolUseFailure───▶ CHECKED
                                                              │     ──next prompt (cancelled)▶ CHECKED, replaced files kept
                                                              └──── older than 24 hours ───▶ dropped unchecked
```

* Code: `integrity.snapshot`, `integrity.pending`, `integrity.check_and_revert`, `integrity.reconcile`,
  `hooks._reconcile_cancelled`.
* Before, the design assumed every pre-tool-use is followed by a post-tool-use. Claude Code sends
  **PostToolUseFailure** for a failed call (a Bash command that exits non-zero, an MCP error) and
  **nothing** for a cancelled one. So `echo … >> .github/workflows/ci.yml; false` kept its change,
  and an MCP server that put its payload in an error message was never labelled. Now:
  * `post-tool-use` is also registered for `PostToolUseFailure` (`setup` prints it, `doctor` checks
    it) and labels the `error` text as the tool's output;
  * a snapshot is a record of a call in flight. It is removed only once the check has finished,
    so a crash mid-check leaves it pending;
  * on the next prompt, when no call can be in flight, any pending snapshot is checked. Its changes
    are judged by the grants the call ran under (before the new prompt's grants), and what the
    file held is kept under `reverted/`, because by then it may be the developer's own edit.

## 9. The proxy's view of a session (v0.8.1)

* Code: `ledger.gate_state`, `ledger.recent_sessions`, `proxy._recent_states`.
* The hooks and the proxy judged taint from the same summaries, but derived it differently. The
  hooks rebuilt a stale summary from the log and counted a lost-write marker (state machine 3) as
  taint; the proxy read raw `state.json` files, **skipped** any it could not parse, and found
  sessions by the summary's mtime only. A session the hooks treated as tainted could look clean
  to the proxy, which then let every connection through.
* Now both call `ledger.gate_state`: the rebuilt summary, plus `unknown` content for a lost-write
  marker or a log that exists but yields no rows. A session is "recent" if its log, summary or
  lost-write marker changed within `egress.session_window_minutes`.

## 10. An open connection (v0.8.2)

```
  CONNECT / SOCKS / plain HTTP ──decide──▶ OPEN ──every second of outgoing data: decide again──▶ OPEN
                                             │                                         └─ deny ─▶ CLOSED (logged as *-recheck)
```

* Code: `proxy._splice`, `proxy._still_allowed`.
* A decision holds for the sessions' state when it was taken. The proxy used to decide once, when
  the connection opened, so a tunnel opened while every session was clean (or under a grant that
  later expired) stayed a way out after a session was tainted. Outgoing data is now relayed only
  while the connection would still be allowed; at most once a second it asks again.

## 11. Session ids in the CLI (v0.8.2)

* `review` and `grant --session` refuse an id llm-bouncer has never seen (`ledger.known`). A typo
  used to create a ledger for a session that never runs, so the grant silently did nothing.
* `show` and `review` read `ledger.gate_state`, the same view as the hooks and the proxy.

## 12. The proxy process (v0.8.3)

```
  nothing listening ──hook──▶ start ours
  ours, same version and ledger folder ──▶ use it
  ours, other version or ledger folder ──hook──▶ stop it (only if `ps` shows llm-bouncer), start ours
  something else ──▶ leave it; `doctor` fails and says so
```

* Code: `proxy.status`, `proxy.stale`, `proxy.stop`, `hooks._ensure_proxy`, `cli.doctor`.
* The proxy is one long-lived process per machine. Its code, ledger folder and policy path are
  fixed when it starts, by the hook that spawned it. "Is it running?" used to mean "does anything
  answer on the port", so after an upgrade the old code kept deciding every connection, and a
  session with another `LLM_BOUNCER_DIR` had its connections judged against ledgers that did not
  include it (no taint seen: everything allowed). Now the proxy answers
  `GET http://llm-bouncer.status.invalid/` with what it is; a proxy from before this endpoint is
  recognised by its old replies and found with `lsof`.
* Two sessions with different ledger folders still cannot share one proxy: each restart serves
  the folder of the session that restarted it. Use one `LLM_BOUNCER_DIR` per machine.

## 13. Smaller ones (v0.8.3)

* **The "untrusted" note** is sent once per source type, to save tokens. "Once" meant "this source
  was ever read", so after a `review`, newly tainting content came with no note. It now means
  "first since the last review".
* **Calls without a tool_use_id** shared one snapshot file, so of two parallel calls only the first
  was checked. Each now gets its own `noid-` snapshot; a post hook without an id checks them all and
  keeps them, and the next prompt removes them.
* **The policy cache** is keyed on the code version as well as the policy files, so an upgrade
  that changes validation does not keep serving the old result.
* **The snapshot cap** (`MAX_FILES`, 300) used directory order and said nothing. A file created by
  the command could push an existing one out of the snapshot and into the check, where it looked
  created and was deleted. The files are now sorted, files crossing the cap are left alone, and
  the cap is reported as not checked.

## 14. Grant lifetime (v0.8.4)

Global grants always expired (`grant_hours`), but a grant from a prompt lasted for the whole
session: "install the deps" early on still let the session reach pypi.org hours later, after
untrusted content. Each grant now carries its terms:

```
            your prompt n names it
none ──────────────────────────────▶ active ──── prompt n+3 arrives, or 4 hours pass ───▶ expired
                                       ▲  │
                                       └──┘ named again: renewed from that prompt
```

* **Prompt grants** last for the prompt that made them and the ones after it, `prompt_grants.prompts`
  in all (default 3), and never more than `prompt_grants.hours` (default 4), whichever ends first.
  Counting prompts rather than tool calls means a long piece of work keeps its grant, and a new
  piece of work started later does not inherit it.
* **`grant --session ID`** still lasts until the session ends; with `--hours N` it expires.
* Expiry is decided when a grant is used, not stored, so changing `prompt_grants` applies to
  grants already given. The proxy re-checks open connections, so a tunnel opened under a grant is
  closed once the grant expires.
* Each grant row records the prompt number that made it. Rows written before v0.8.4 have none; a
  rebuilt summary takes the number of prompts read so far, which is the same thing, because a
  prompt's label is always written just before its grants.
* `llm-bouncer grants SESSION_ID` shows what is left of each one ("through 2 more prompts, at most
  3h 59m") and leaves out expired ones; `show` keeps every grant in the timeline.

## 14. Monitor mode covers the whole gate

```
  mode = LLM_BOUNCER_MODE if set, else the policy's `mode` key (enforce | monitor); a policy that
  cannot be loaded means enforce
```

* Code: `policy.mode`, `hooks._write_check`, `hooks._log_monitored`, `proxy.decide`.
* Until this change only pre-tool-use read `LLM_BOUNCER_MODE`. Integrity reverts still happened,
  and the proxy (a separate, long-lived process that keeps the environment of the hook that started
  it) never read it, so it always blocked: the effects gate's friction could not be measured.
* The policy key is the one setting that reaches every part: the proxy re-reads the policy every
  few seconds. In monitor mode the proxy logs a would-be block to `egress.log` with
  `"mode": "monitor"` and lets the connection through; the post hook keeps a CI or build change it
  would have reverted. Both go to the session's decision log, where `show` lists them as
  *(monitor only)*, and the agent is not told about them.
* `egress.always_deny` and refusals of local or metadata addresses still apply: they are rules,
  not friction to measure.

## Open questions (not changed here)

* **Network output of a clean session does not taint.** Bash output is `command`, which is not in
  `taint_sources`. In a clean session the proxy allows everything, so `curl https://any.site` reads
  untrusted text without tainting the session. Tainting on any allowed connection would close this
  but turn every `pip install` into a tainted session; that trade-off needs a decision.
* **Activity is a time window.** A session idle for longer than the window (default 4 hours) stops
  holding the proxy to grants, even if one of its background commands is still running.

## 7. The decision table

Not a state machine, but the thing the states feed. First matching row wins:

| Session | Call | Decision |
|---|---|---|
| clean or reviewed | touches llm-bouncer itself | ask |
| clean or reviewed | anything else | allow |
| tainted | a `WebFetch` that is not risky, to a host with no grant, and not a link exactly as untrusted content wrote it | `on_fetch_after_taint` (ask) |
| tainted | on the allowlist and not risky | allow |
| tainted | repeats a tainted URL, email or command | `on_echo` (deny) |
| tainted | risky | `on_risky_after_taint` (ask) |
| tainted | not risky but not on the allowlist | `on_unlisted_after_taint` (ask) |

`always_ask_risks` (touching llm-bouncer) is never downgraded to allow. Code:
`policy.decide_from_state`, and `effects.fetch_decision` for the `WebFetch` row (v0.8.5). When pre-tool-use itself fails, the answer is ask (fail closed)
unless `LLM_BOUNCER_FAIL_OPEN=1` or monitor mode.
