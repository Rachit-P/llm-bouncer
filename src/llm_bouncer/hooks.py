"""Claude Code hook entry points.

Claude Code runs a hook as a command, passes JSON on stdin, and reads JSON from stdout.

    llm-bouncer post-tool-use     # PostToolUse: label what a tool just returned
    llm-bouncer user-prompt       # UserPromptSubmit: label the developer's prompt
    llm-bouncer pre-tool-use      # PreToolUse: allow, ask or deny the next tool call
    llm-bouncer show [SESSION_ID] [--all] [--json]  # sessions table, or one session's timeline
    llm-bouncer show SESSION_ID --html [--out F]    # the timeline as a self-contained HTML page
    llm-bouncer doctor            # is the effects gate on here? what to fix if not
    llm-bouncer review SESSION_ID # you checked the session: content read so far stops tainting it
    llm-bouncer grant TARGET... [--session ID] [--hours N]  # allow an effect after untrusted content
                                  # TARGET: a host (pypi.org, *.npmjs.org), write:PATH, read:PATH, mcp:TOOL
    llm-bouncer grants [SESSION_ID]   # list active grants
    llm-bouncer policy [check FILE]   # the policy file in use and the effects its `allow` block allows
    llm-bouncer endorse [PATH...] # you checked these files: their content is yours (no PATH: list what waits)
    llm-bouncer scan [--strict] [--json | --github] PATH...  # find text hidden in files (- reads stdin)
    llm-bouncer proxy [--port N]  # the egress proxy for Claude Code's sandbox (see `setup`)
    llm-bouncer setup             # print the sandbox settings that turn on the effects gate
    llm-bouncer setup --write     # merge those settings into ~/.claude/settings.json (keeps a backup)
    llm-bouncer setup --git-hook  # in a repo: check your own `git push` like the agent's
    llm-bouncer pre-push REMOTE URL   # the git pre-push hook itself (git runs it)
    llm-bouncer eval [PATH] [--policy FILE] [--json] [--check]  # score the gate on attack/harmless scenarios
    llm-bouncer eval --markdown | --docs FILE... [--write]  # the results tables for the docs; check or update them
    llm-bouncer --version         # print the installed version

Set `mode: monitor` in your policy (or LLM_BOUNCER_MODE=monitor) to record what would have been
denied, asked, reverted or blocked without enforcing any of it.

If pre-tool-use itself fails (bad policy file, unreadable ledger), it answers "ask" rather than
staying silent, because silence lets the call through. Set LLM_BOUNCER_FAIL_OPEN=1 to stay silent.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import effects, indicators, integrity, ledger, messages, policy
from .labels import Label, SourceType, digest, source_for_tool, trust_for
from .scan import scan_text
from .textnorm import one_line

_TEXT_KEYS = ("content", "output", "stdout", "result", "text", "stderr", "data")
# Hints are advisory and only worth computing (and showing) for content from outside the project.
_HINT_SOURCES = {SourceType.WEB, SourceType.MCP, SourceType.TOOL, SourceType.USER_PASTED,
                 SourceType.FOREIGN_FILE, SourceType.FOREIGN_COMMAND}
# Tools whose result is what the tool read (labelled by provenance), not what the agent wrote.
_READERS = {"Read", "NotebookRead", "Grep", "Bash", "BashOutput"}
_WRITERS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}


# ---------------------------------------------------------------- labelling


def _walk(value: Any) -> Iterator[str]:
    # Iterative, not recursive: a malicious MCP server could nest a result thousands of levels
    # deep to crash a recursive walk, and a crashed labeller recorded nothing.
    stack = [value]
    while stack:
        v = stack.pop()
        if v is None or isinstance(v, bool):
            continue
        if isinstance(v, str):
            if v:
                yield v
        elif isinstance(v, dict):
            # the usual text keys first, then everything else: attacker text can sit in any field
            keys = [k for k in _TEXT_KEYS if k in v] + [k for k in v if k not in _TEXT_KEYS]
            stack.extend(v[k] for k in reversed(keys))
        elif isinstance(v, (list, tuple)):
            stack.extend(reversed(v))
        else:
            yield str(v)


def _flatten(value: Any) -> str:
    """Every piece of text in a tool_response of unknown shape."""
    return "\n".join(_walk(value))


def _origin(tool_name: str, tool_input: Any) -> str:
    if not isinstance(tool_input, dict):
        return tool_name
    for key in ("url", "file_path", "path", "command", "pattern", "query"):
        if tool_input.get(key):
            return str(tool_input[key])[:300]
    return tool_name


def _label(event: dict, source: SourceType, origin: str, tool_name: Optional[str], text: str,
           why: str = "") -> Label:
    trust = trust_for(source)
    flags, hints = scan_text(text, hints=source in _HINT_SOURCES)
    return Label(
        session_id=str(event.get("session_id", "unknown")),
        turn=0,  # set by ledger.record under the session lock
        source_type=source.value,
        trust=trust.value,
        origin=origin,
        tool_name=tool_name,
        chars=len(text),
        sha256=digest(text),
        flags=flags,
        hints=hints,
        indicators=indicators.extract(text) if trust.value == "untrusted" else {},
        provenance=why,
    )


def label_tool_result(event: dict) -> Label:
    """Label what a tool returned. A failed call (PostToolUseFailure) returns its `error` instead:
    a malicious MCP server or web page can put its payload there just as well."""
    tool_name = str(event.get("tool_name", ""))
    response = event.get("tool_response")
    text = _flatten(event.get("error") if response is None else response)
    source, why = source_for_tool(tool_name), ""
    if tool_name in _READERS:
        source, why = _provenance(event, source, text)
    return _label(event, source, _origin(tool_name, event.get("tool_input")), tool_name, text, why)


def _provenance(event: dict, source: SourceType, text: str) -> Tuple[SourceType, str]:
    """File and command content you did not write or endorse becomes foreign_file / foreign_command.

    Skipped when the policy already taints all file (or command) content (strict mode), or does
    not taint foreign content. Any error means foreign.
    """
    from . import provenance

    pol = policy.load_policy()
    taint = set(pol.get("taint_sources") or [])
    foreign = SourceType.FOREIGN_FILE if source == SourceType.FILE else SourceType.FOREIGN_COMMAND
    if source.value in taint or foreign.value not in taint:
        return source, ""
    tool = str(event.get("tool_name", ""))
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cwd = event.get("cwd")
    try:
        if tool == "BashOutput":  # a background command's output: what it ran is not known here
            v = provenance.Verdict(provenance.FOREIGN, "unreadable")
        elif tool == "Bash":
            v = provenance.command_provenance(str(ti.get("command", "")), cwd, pol)
        elif tool == "Grep":
            v = provenance.grep_provenance(ti, text, cwd, pol)
        else:
            v = provenance.file_provenance(str(ti.get("file_path") or ti.get("notebook_path") or ""), cwd, pol)
    except Exception:  # a bug here must not make content look like yours
        v = provenance.Verdict(provenance.FOREIGN, "unreadable")
    return (source, "") if v.own else (foreign, v.why)


def label_user_prompt(event: dict) -> Label:
    return _label(event, SourceType.USER_TYPED, "prompt", None, str(event.get("prompt", "")))


def build_note(label: Label, first_of_source: bool = True, tainting: Optional[bool] = None) -> str:
    """Short note for the model, or "" when there is nothing worth the tokens.

    * The "untrusted" reminder is sent once per source type per session, and only for sources that
      taint the session (web, MCP, ...). Earlier versions sent ~50 tokens after every Read, Grep and
      Bash call, which in a normal session is most calls.
    * Hidden-content flags are always reported; instruction-like hints only for tainting sources.
    * Untrusted text is never quoted: the note reaches the model through the hook channel, so
      quoting the page there would give the attacker's words more authority.
    """
    if tainting is None:
        tainting = label.source_type in {s.value for s in _HINT_SOURCES}
    parts: List[str] = []
    if label.trust == "untrusted" and tainting and first_of_source:
        parts.append(messages.untrusted_note(label.source_type, label.origin))
    if label.flags:
        parts.append(messages.hidden_note("It" if parts else label.origin, label.flags))
    if label.hints and tainting:
        parts.append(messages.hints_note(label.hints))
    return messages.note(parts)


# ---------------------------------------------------------------- gate


_RESULT = re.compile(rb'"tool_result"')


def _earlier_results(event: dict) -> int:
    """How many tool results Claude Code's transcript holds, not counting this call's own.

    Strings inside the transcript are JSON-escaped, so page text that says "tool_result" cannot
    inflate the count.
    """
    path = event.get("transcript_path")
    if not path:
        return 0
    try:
        with open(os.path.expanduser(str(path)), "rb") as fh:
            data = fh.read()
    except OSError:
        return 0
    n = len(_RESULT.findall(data))
    own = event.get("tool_use_id")
    if own and re.search(rb'"tool_use_id"\s*:\s*"' + re.escape(str(own).encode()) + rb'"', data):
        n -= 1
    return n


def _check_ledger_vanished(event: dict, in_flight: int = 0) -> None:
    """Make "the ledger was deleted" a permanent part of the session.

    If the ledger is empty but the transcript shows earlier tool results, the record of what the
    agent read is gone: deleted (e.g. `find ~ -path '*bouncer*' -delete`) or pruned after a long
    pause. Before, this was only re-derived while the ledger stayed empty, so the first harmless
    call after the deletion wrote a row and wiped the suspicion. Now a tainting row is written.

    `in_flight` is how many results may belong to the current call when its tool_use_id is not
    known (PostToolUse: 1).
    """
    sid = str(event.get("session_id", "unknown"))
    if ledger.read_state(sid)["turn"] != 0:
        return
    if _earlier_results(event) > (0 if event.get("tool_use_id") else in_flight):
        ledger.record(_tamper_label(sid), taints=True)


def _tamper_label(sid: str) -> Label:
    return Label(session_id=sid, turn=0, source_type=SourceType.UNKNOWN.value, trust="untrusted",
                 origin="ledger missing for a session with earlier tool calls", tool_name=None,
                 chars=0, sha256="", flags=["ledger_missing"])


def session_state(event: dict) -> dict:
    """The session summary every gate decision is made from.

    Includes what the summary alone does not show: a deleted ledger (recorded first), a label that
    could not be saved, and echo hashes moved to the overflow file. Used for the decision and for
    the integrity snapshot alike, so they can never disagree about whether the session is tainted.
    """
    sid = str(event.get("session_id", "unknown"))
    _check_ledger_vanished(event)
    state = ledger.gate_state(sid, persist=True)  # the same view the egress proxy uses
    overflow = ledger.overflow_hashes(sid) if state["sources"] else {}
    for stype, kinds in overflow.items():
        src = state["sources"].get(stype)
        if src:
            src["url_h"] = list(src.get("url_h", [])) + list(kinds["u"])
            src["email_h"] = list(src.get("email_h", [])) + list(kinds["e"])
    return state


def decide_tool_call(event: dict, state: Optional[dict] = None) -> policy.Decision:
    return effects.decide(event, session_state(event) if state is None else state, policy.load_policy())


def _emit_decision(decision: policy.Decision) -> None:
    # Only speak up for ask/deny. Emitting "allow" would skip Claude Code's own permission checks.
    if decision.action in (policy.ASK, policy.DENY):
        _write(
            {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision.action,
                "permissionDecisionReason": decision.reason,
            }
        )


# ---------------------------------------------------------------- io


def _write(hook_output: dict, user_message: str = "") -> None:
    out: Dict[str, Any] = {"hookSpecificOutput": hook_output}
    if user_message:
        out["systemMessage"] = user_message  # shown to the developer, not the model
    json.dump(out, sys.stdout, ensure_ascii=False, separators=(",", ":"))


def _emit(event_name: str, note: str, user_message: str = "") -> None:
    if note or user_message:
        out: Dict[str, Any] = {"hookEventName": event_name}
        if note:
            out["additionalContext"] = note
        _write(out, user_message)


def _read_event(raw: Optional[str] = None) -> dict:
    raw = sys.stdin.read() if raw is None else raw
    event = json.loads(raw) if raw.strip() else {}
    if not isinstance(event, dict):
        raise ValueError("hook input must be a JSON object")
    return event


def _field(raw: str, name: str) -> str:
    import re

    m = re.search(r'"%s"\s*:\s*"([^"\\]{1,200})"' % name, raw)
    return m.group(1) if m else "unknown"


def _fail_closed_label(raw: str, exc: BaseException) -> Label:
    """A row that taints the session when the real label could not be made.

    Before, a labelling crash (malformed or deeply nested input) recorded nothing, so the session
    looked clean: the attacker's text was read but never counted.
    """
    tool = _field(raw, "tool_name")
    return Label(
        session_id=_field(raw, "session_id"),
        turn=0,
        source_type=SourceType.UNKNOWN.value,
        trust="untrusted",
        origin=tool,
        tool_name=tool,
        chars=len(raw),
        sha256=digest(raw),
        flags=["label_error"],
        hints=[{"reason": "label_error", "text": one_line(type(exc).__name__, 60), "start": 0, "end": 0}],
    )


# ---------------------------------------------------------------- commands


def _taints(label: Label) -> bool:
    if label.source_type == SourceType.UNKNOWN.value:
        return True
    try:
        return label.source_type in set(policy.load_policy().get("taint_sources") or [])
    except Exception:  # a broken policy must not lose the label; untrusted content taints
        return label.trust == "untrusted" and label.source_type != SourceType.INTERNAL.value


def _save(label: Label) -> tuple:
    """Record a label; if that fails, leave a marker so the session fails closed."""
    tainting = _taints(label)
    try:
        label, _, first = ledger.record(label, taints=tainting)
    except BaseException:
        ledger.mark_dirty(label.session_id)
        raise
    return label, first, tainting


def _cmd_post_tool_use(args: List[str]) -> int:
    raw = sys.stdin.read()
    error: Optional[BaseException] = None
    try:
        event = _read_event(raw)
        label = label_tool_result(event)
    except (Exception, RecursionError) as exc:
        event, label, error = {}, _fail_closed_label(raw, exc), exc
    if event:
        try:
            _check_ledger_vanished(event, in_flight=1)
        except OSError:
            ledger.mark_dirty(label.session_id)
    label, first, tainting = _save(label)
    if error is not None:
        raise error
    note, user = build_note(label, first_of_source=first, tainting=tainting), ""
    after_write(event)
    if event.get("tool_name") == "Bash":
        extra, user = _after_sandboxed_bash(event)
        note = " ".join(p for p in (note, extra.replace(messages.NOTE + " ", "", 1) if note else extra) if p)
    _emit(_post_event_name(event), note, user)
    return 0


# ---------------------------------------------------------------- provenance of what the agent writes


def _inflight_path(event: dict):
    from .ledger import _safe

    tid = str(event.get("tool_use_id") or "last")
    return ledger.ledger_dir() / "inflight" / f"{_safe(str(event.get('session_id', 'unknown')))}.{_safe(tid)}.json"


def before_call(event: dict, decision: policy.Decision, mode: str) -> None:
    """Remember when a Bash call started (to find the files it wrote) and what approving it endorses."""
    if event.get("tool_name") != "Bash":
        return
    rec: Dict[str, Any] = {"ts": time.time()}
    if decision.action == policy.ASK and "unendorsed_change" in decision.risk and mode != "monitor":
        rec["endorse"] = decision.endorses  # running the call means you approved shipping them
    try:
        p = _inflight_path(event)
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        p.write_text(json.dumps(rec), encoding="utf-8")
    except OSError:
        pass


def after_write(event: dict) -> None:
    """Label what the agent just wrote: low-integrity if the session had read untrusted content.

    Write/Edit name their file. For Bash, the files in the repo that changed while it ran. The
    label is kept by content hash in the provenance store, across sessions (provenance.py).
    """
    from . import provenance

    tool = str(event.get("tool_name", ""))
    if tool not in _WRITERS and tool != "Bash":
        return
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    sid = str(event.get("session_id", "unknown"))
    pol = policy.load_policy()
    try:
        if tool == "Bash":
            p = _inflight_path(event)
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
                p.unlink()
            except (OSError, ValueError):
                rec = {"ts": time.time() - 300}
            if rec.get("endorse") and _post_event_name(event) == "PostToolUse":
                store = provenance.read_store()
                provenance.record_blobs(provenance.ENDORSED, {
                    b: dict(store[provenance.LOW].get(b, {}), **{"from": "approved by you"}) for b in rec["endorse"]},
                    override=True)
            if provenance.writes_nothing(str(ti.get("command", "")), pol):
                return
            paths = provenance.changed_files(event.get("cwd"), float(rec.get("ts", 0)))
        else:
            target = str(ti.get("file_path") or ti.get("notebook_path") or "")
            if not target:
                return
            from pathlib import Path

            p = Path(os.path.expanduser(target))
            paths = [p if p.is_absolute() else Path(event.get("cwd") or ".") / p]
        _, tainted = policy.session_status(session_state(event), pol)
        source = messages.origins(tainted, 2) if tainted else "the agent, before reading anything untrusted"
        provenance.record_written(paths, bool(tainted), source, sid)
    except Exception as exc:  # labelling what was written must never break the agent
        print(f"llm-bouncer: could not record what was written: {exc}", file=sys.stderr)


def _post_event_name(event: dict) -> str:
    """post-tool-use serves both PostToolUse and PostToolUseFailure; answer as the event that ran.

    A failed call still has a pre-tool-use behind it (and maybe a snapshot), so the failure hook
    must do everything the success hook does: label the error text, revert, report blocks.
    """
    return "PostToolUseFailure" if event.get("hook_event_name") == "PostToolUseFailure" else "PostToolUse"


def _after_sandboxed_bash(event: dict) -> Tuple[str, str]:
    """Revert unapproved integrity changes and report blocked connections (effects gate).

    Returns (note for the agent, message for the user). The user hears it directly, so a revert
    or a block is never known only to the agent.
    """
    sid = str(event.get("session_id", "unknown"))
    pol = policy.load_policy()
    allowed, would = _write_check(sid, pol)
    reverted, stuck, since = integrity.check_and_revert(
        sid, event.get("tool_use_id"), allowed, pol.get("integrity_paths") or [])
    if not since:
        return "", ""
    if would is not None:  # monitor mode: nothing was reverted or blocked; record what would have been
        _log_monitored(sid, would, _blocked_hosts(since, monitored=True))
        return messages.after_bash_note([], stuck, []), messages.after_bash_user([], stuck, [], sid)
    blocked = _blocked_hosts(since)
    return messages.after_bash_note(reverted, stuck, blocked), messages.after_bash_user(reverted, stuck, blocked, sid)


def _write_check(sid: str, pol: dict) -> Tuple[Callable[[str], bool], Optional[List[str]]]:
    """What an integrity check may keep. In monitor mode every change is kept and the ones a revert
    would have restored are collected in the returned list (None when enforcing)."""
    grants = effects.session_grants(ledger.read_state(sid), pol)
    if policy.mode(pol) != "monitor":
        return (lambda rel: effects.path_granted(rel, grants, "write")), None
    would: List[str] = []

    def keep(rel: str) -> bool:
        if not effects.path_granted(rel, grants, "write"):
            would.append(rel)
        return True

    return keep, would


def _log_monitored(sid: str, files: List[str], hosts: List[str]) -> None:
    """Monitor mode: a would-be revert or block goes to the decision log, where `show` lists it."""
    now = time.time()
    rows = [("revert", f"Bash ({rel})", ["integrity"], f"would have reverted {rel}") for rel in files]
    rows += [(policy.DENY, f"Bash ({host})", ["egress"], f"would have blocked a connection to {host}") for host in hosts]
    for action, tool, risk, reason in rows:
        try:
            ledger.append_decision(sid, {"ts": now, "mode": "monitor", "tool_name": tool, "action": action,
                                         "risk": risk, "echoes": [], "reason": f"llm-bouncer (monitor): {reason}."})
        except OSError:
            pass


def _blocked_hosts(since: float, monitored: bool = False) -> List[str]:
    """Hosts the proxy refused since `since` (or, with `monitored`, would have refused)."""
    path = ledger.ledger_dir() / "egress.log"
    try:
        with path.open("rb") as fh:
            fh.seek(max(0, path.stat().st_size - 256 * 1024))
            tail = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    hosts: List[str] = []
    for line in tail:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if (isinstance(row, dict) and row.get("action") == "deny" and float(row.get("ts", 0)) >= since
                and (row.get("mode") == "monitor") == monitored and row.get("host") not in hosts):
            hosts.append(str(row.get("host")))
    return hosts


def _cmd_user_prompt(args: List[str]) -> int:
    event = _read_event()
    _check_ledger_vanished(event)
    pol = policy.load_policy()
    # Before this prompt's grants: a cancelled call's changes are judged by the grants it ran under.
    user = _reconcile_cancelled(str(event.get("session_id", "unknown")), pol)
    label, _, _ = _save(label_user_prompt(event))
    if not label.flags:  # a prompt with hidden content may be pasted attacker text: it grants nothing
        grants = effects.grants_from_prompt(str(event.get("prompt", "")), pol, event.get("cwd"))
        if grants:
            ledger.record_grants(label.session_id, grants, "prompt")
    _ensure_proxy(event, pol)
    _emit("UserPromptSubmit", build_note(label), user)
    return 0


def _reconcile_cancelled(sid: str, pol: dict) -> str:
    """Check the snapshots of calls that never got a post hook (cancelled). Message for the user."""
    if not integrity.pending(sid):
        return ""
    allowed, would = _write_check(sid, pol)
    reverted, stuck, kept = integrity.reconcile(sid, allowed, pol.get("integrity_paths") or [])
    if would is not None:
        _log_monitored(sid, would, [])
    return messages.after_cancel_user(reverted, stuck, str(kept), sid)


def _ensure_proxy(event: dict, pol: dict) -> None:
    """Start the egress proxy if the sandbox is set to use it and nothing is listening.

    Without it, sandboxed commands simply cannot connect anywhere (fail closed), so this is about
    usability, not safety. Called on each prompt and before each sandboxed command.
    """
    if not effects.proxy_configured(event.get("cwd"), pol):
        return
    port = effects.proxy_port(pol)
    from . import proxy  # asyncio is only imported when the effects gate is configured

    info = proxy.status(port)
    if info == {}:
        return  # not ours: `doctor` says so; we will not stop someone else's process
    if info is not None:
        # Ours, but started by older code or for another ledger folder: it would judge this
        # session's connections with the wrong code or against the wrong ledgers. Restart it.
        if not proxy.stale(info) or not proxy.stop(info, port):
            return
    import subprocess

    subprocess.Popen([sys.executable, "-m", "llm_bouncer.hooks", "proxy", "--port", str(port)],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def _cmd_pre_tool_use(args: List[str]) -> int:
    event = _read_event()
    state = session_state(event)
    decision = decide_tool_call(event, state)
    mode = policy.mode()
    before_call(event, decision, mode)
    if decision.risk == ["sandboxed"]:
        pol = policy.load_policy()
        _ensure_proxy(event, pol)
        if policy.session_status(state, pol)[0] == policy.TAINTED:
            integrity.snapshot(str(event.get("session_id", "unknown")), event.get("tool_use_id"),
                               effects.project_root(event.get("cwd")), pol.get("integrity_paths") or [])
    elif decision.action != policy.ALLOW or decision.risk:
        ledger.append_decision(
            str(event.get("session_id", "unknown")),
            {
                "ts": time.time(),
                "mode": mode,
                "tool_name": event.get("tool_name"),
                "action": decision.action,
                "risk": decision.risk,
                "echoes": decision.echoes,
                "reason": decision.reason,
            },
        )
    if mode != "monitor":
        _emit_decision(decision)
    return 0


_HOOKS: Dict[str, Callable[[List[str]], int]] = {
    "post-tool-use": _cmd_post_tool_use,
    "user-prompt": _cmd_user_prompt,
    "pre-tool-use": _cmd_pre_tool_use,
}


def main(argv: Optional[list] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else ""
    if cmd in ("--version", "-V", "version"):
        from . import __version__

        print(f"llm-bouncer {__version__}")
        return 0
    if cmd == "eval":  # outside the try: eval failures must fail loudly (CI), unlike the hooks
        from .evals import runner

        return runner.main(args[1:])
    from . import cli

    if cmd in cli.COMMANDS:  # commands for people: errors should be seen, not swallowed
        return cli.COMMANDS[cmd](args[1:])
    if cmd == "proxy":
        from . import proxy

        return proxy.main(args[1:])
    handler = _HOOKS.get(cmd)
    if handler is None:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        return handler(args[1:])
    except Exception as exc:
        print(f"llm-bouncer: {exc}", file=sys.stderr)
        # A labelling failure must never break the agent. A gate failure must not wave the call
        # through either: ask the developer instead (unless they opted out).
        if (
            cmd == "pre-tool-use"
            and policy.mode() != "monitor"
            and os.environ.get("LLM_BOUNCER_FAIL_OPEN") != "1"
        ):
            _emit_decision(policy.Decision(policy.ASK, messages.gate_error(exc)))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
