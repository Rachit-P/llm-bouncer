"""Commands for people (not Claude Code hooks): review, grant, grants, endorse, setup, show, doctor,
and the git pre-push hook that checks pushes you run yourself.

Unlike the hooks, these fail loudly: a typo should be seen, not swallowed.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
import time
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import effects, filescan, install, ledger, messages, policy, report
from .textnorm import one_line


def _usage(text: str) -> int:
    print(f"usage: {text}", file=sys.stderr)
    return 2


def _take(args: List[str], flag: str) -> Tuple[Optional[str], List[str], bool]:
    """Remove `flag VALUE` from args. Returns (value, rest, ok)."""
    if flag not in args:
        return None, args, True
    i = args.index(flag)
    if i + 1 >= len(args) or args[i + 1].startswith("--"):
        return None, args, False
    return args[i + 1], args[:i] + args[i + 2:], True


def _tainted_by_type(state: dict, pol: dict) -> List[Tuple[str, dict]]:
    _, tainted = policy.session_status(state, pol)
    return [(k, v) for k, v in (state.get("sources") or {}).items() if any(v is t for t in tainted)]


def _status(sid: str, pol: dict) -> Tuple[str, dict]:
    """A session's state as the gates see it (ledger.gate_state), for people."""
    state = ledger.gate_state(sid)
    status, _ = policy.session_status(state, pol)
    if ledger.is_dirty(sid):
        status = "tainted (lost writes)"
    return status, state


def _no_session(sid: str) -> int:
    print(f"llm-bouncer: no session {sid!r}. `llm-bouncer show` lists sessions.", file=sys.stderr)
    return 2


def review(args: List[str]) -> int:
    if len(args) != 1:
        return _usage("llm-bouncer review SESSION_ID  (see `llm-bouncer show` for session ids)")
    sid, pol = args[0], policy.load_policy()
    if not ledger.known(sid):
        return _no_session(sid)
    state = ledger.gate_state(sid)  # what the gates see, lost writes included
    status, _ = policy.session_status(state, pol)
    if status != policy.TAINTED:
        print(f"{sid}: {status}, nothing to review")
        return 0
    rows = [[stype, str(v.get("count", 0)), messages.origins([v])] for stype, v in _tainted_by_type(state, pol)]
    print(f"Untrusted content read in {sid}:\n")
    print(messages.table(["SOURCE", "ITEMS", "MOST RECENT"], rows))
    ledger.record_review(sid)
    print("\nMarked reviewed: this content no longer counts. Anything read from now on taints the session again.")
    return 0


def grant(args: List[str]) -> int:
    usage = "llm-bouncer grant TARGET... [--session SESSION_ID] [--hours N]\n" \
            "  TARGET: a host (pypi.org, *.npmjs.org, a URL), write:PATH, read:PATH or mcp:TOOL"
    session, args, ok1 = _take(args, "--session")
    hours_s, args, ok2 = _take(args, "--hours")
    if not (ok1 and ok2) or not args or any(a.startswith("--") for a in args):
        return _usage(usage)
    targets = []
    for a in args:
        t = effects.normalize_target(a)
        if t is None:
            print(f"llm-bouncer grant: not a host, URL, write:, read: or mcp: target: {a!r}", file=sys.stderr)
            return 2
        targets.append(t)
    if session and not ledger.known(session):  # a typo would grant to a session that never runs
        return _no_session(session)
    if session and hours_s is None:
        ledger.record_grants(session, targets, "cli")
        print(f"Granted until session {session} ends: {', '.join(targets)}")
        return 0
    try:
        hours = float(hours_s) if hours_s is not None else float((policy.load_policy().get("egress") or {}).get("grant_hours", 8))
    except ValueError:
        return _usage(usage)
    if not 0 < hours < float("inf"):
        return _usage(usage)
    expires = time.time() + hours * 3600
    until = time.strftime("%H:%M", time.localtime(expires))
    if session:
        ledger.record_grants(session, targets, "cli", expires=expires)
        print(f"Granted to session {session} for {hours:g} hours (until {until}): {', '.join(targets)}")
        return 0
    ledger.add_global_grants(targets, hours)
    print(f"Granted to all sessions for {hours:g} hours (until {until}): {', '.join(targets)}")
    return 0


def _by_kind(targets: List[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for t in targets:
        kind, _, value = t.partition(":")
        out.setdefault(kind, []).append(value)
    return out


def grants(args: List[str]) -> int:
    """Active grants, one row per scope and kind, so a long prompt grant stays readable."""
    now = time.time()
    rows = []
    for g in sorted(ledger.global_grant_rows(now), key=lambda g: g["expires"]):
        kind, _, value = g["target"].partition(":")
        rows.append(["global", kind, f"expires {messages.until(g['expires'] - now)}", value])
    try:
        allowed = policy.allowed_effects(policy.load_policy())
    except policy.PolicyError:
        allowed = []  # `llm-bouncer doctor` and `policy check` explain a policy that does not load
    rows += [["policy", kind, "while in your policy", ", ".join(values)] for kind, values in _by_kind(allowed).items()]
    if args:
        state = ledger.read_state(args[0])
        pol = policy.load_policy()
        mine, prompt = effects.active_grants(state, pol, now)
        valid: Dict[Tuple[str, str], List[str]] = {}
        for g in mine:
            exp = effects.grant_terms(state.get("grants"))[g].get("expires")
            kind, _, value = g.partition(":")
            valid.setdefault((kind, "until the session ends" if exp is None else f"expires {messages.until(exp - now)}"), []).append(value)
        rows += [["session", kind, note, ", ".join(values)] for (kind, note), values in valid.items()]
        valid = {}
        for g in prompt:
            kind, _, value = g.partition(":")
            note = messages.prompt_grant_valid(*effects.prompt_grant_left(effects.grant_terms(state.get("prompt_grants"))[g], state, pol, now))
            valid.setdefault((kind, note + ("; not for a host the session read from" if kind == "egress" else "")), []).append(value)
        rows += [["prompt", kind, note, ", ".join(values)] for (kind, note), values in valid.items()]
    if not rows:
        print("No active grants." + ("" if args else " Pass a session id to include its grants."))
        return 0
    print(messages.table(["SCOPE", "KIND", "VALID", "TARGETS"], rows))
    return 0


HOOK_MARK = "llm-bouncer pre-push"


def _hook_script() -> str:
    return f"""#!/bin/sh
# Installed by `llm-bouncer setup --git-hook`. Stops a push that would send changes an AI agent
# made after reading untrusted content, until you check and endorse them (`llm-bouncer endorse`).
# Skip it once with `git push --no-verify`.
if command -v llm-bouncer >/dev/null 2>&1; then exec {HOOK_MARK} "$@"; fi
exec {shlex.quote(sys.executable)} -m llm_bouncer.hooks pre-push "$@"
"""


def git_hook_status(cwd: str) -> Tuple[str, Optional[Path]]:
    """("installed" | "missing" | "other" | "no-repo", the hook's path)."""
    from . import provenance

    root = provenance.repo_root(Path(cwd))
    hooks = provenance.hooks_dir(root) if root else None
    if hooks is None:
        return "no-repo", None
    path = hooks / "pre-push"
    if not path.exists():
        return "missing", path
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "other", path
    return ("installed" if HOOK_MARK in text or "llm_bouncer.hooks pre-push" in text else "other"), path


def install_git_hook(cwd: str) -> int:
    """`setup --git-hook`: the same check as `git push` from the agent, for pushes you run yourself."""
    state, path = git_hook_status(cwd)
    if state == "no-repo":
        print("llm-bouncer setup --git-hook: run it inside the git repository to protect", file=sys.stderr)
        return 2
    if state == "installed":
        print(f"✓ the pre-push hook is already installed: {path}")
        return 0
    if state == "other":
        print(f"{path} is another tool's pre-push hook, so it was left alone. Add this line to it:\n")
        print(f'  {HOOK_MARK} "$@" || exit 1')
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_hook_script(), encoding="utf-8")
    path.chmod(0o755)
    print(f"✓ installed {path}")
    print("  `git push` now stops if it would send changes the agent made after reading untrusted content.")
    print("  Claude Code's sandbox keeps the agent from changing .git/hooks.")
    return 0


def pre_push(args: List[str]) -> int:
    """The git pre-push hook. git passes `REMOTE URL` and one line per ref on stdin."""
    from . import provenance

    updates = []
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) == 4:
            updates.append((parts[0], parts[1], parts[2], parts[3]))
    try:
        root = provenance.repo_root(Path(os.getcwd()))
        if root is None:
            return 0
        changes = provenance.unendorsed_in_push(root, updates)
    except Exception as exc:  # fail closed: you can always skip the check once
        print(messages.push_check_failed(exc), file=sys.stderr)
        return 1
    if changes:
        print(messages.push_blocked(changes), file=sys.stderr)
        return 1
    return 0


def setup(args: List[str]) -> int:
    if args == ["--git-hook"]:
        return install_git_hook(os.getcwd())
    if args == ["--write"]:
        return write_settings()
    if args:
        return _usage("llm-bouncer setup [--write | --git-hook]")
    print("Add this to ~/.claude/settings.json (merge with your existing \"sandbox\" and \"hooks\" keys),")
    print("or run `llm-bouncer setup --write` to merge it for you:\n")
    print(json.dumps(install.wanted_settings(policy.load_policy()), indent=2))
    print("\nThe hooks start the proxy when needed; or run `llm-bouncer proxy` yourself.")
    print("Sandboxed Bash calls then run without command rules; llm-bouncer decides their network and file effects.")
    print("Both proxy ports must point at llm-bouncer, or Bash falls back to the command rules.")
    print("Then run `llm-bouncer doctor` in your project to check that the effects gate is on.")
    print("In each repository, `llm-bouncer setup --git-hook` gives your own `git push` the same check as the agent's.")
    return 0


def write_settings() -> int:
    """`setup --write`: merge the sandbox and hook settings into ~/.claude/settings.json."""
    path = install.user_settings_path()
    try:
        changes, backup = install.write(path, install.wanted_settings(policy.load_policy()))
    except (install.SettingsError, OSError) as exc:
        print(f"llm-bouncer setup --write: {exc}\nNothing was changed.", file=sys.stderr)
        return 1
    if not changes:
        print(f"✓ {path} already has everything llm-bouncer needs")
    else:
        print(f"✓ updated {path}")
        for change in changes:
            print(f"    {change}")
        if backup:
            print(f"  your previous settings: {backup}")
        print("  Restart Claude Code, then run `llm-bouncer doctor` in your project to check it.")
    if shutil.which("llm-bouncer") is None:
        print("✗ `llm-bouncer` is not on your PATH, so Claude Code cannot run the hooks")
        print("    fix: install it with pipx, or add the folder it is installed in to PATH")
        return 1
    return 0


def _sessions_table(show_all: bool) -> int:
    pol, now = policy.load_policy(), time.time()
    sids = sorted(ledger.sessions(), key=ledger.last_active, reverse=True)
    shown = sids if show_all else sids[:20]
    rows = []
    for sid in shown:
        status, state = _status(sid, pol)
        read = ", ".join(f"{k} {v.get('count', 0)}" for k, v in _tainted_by_type(state, pol)) or "-"
        actions = [d.get("action") for d in ledger.read_decisions(sid) if d.get("mode") != "monitor"]
        rows.append([sid, status, messages.ago(now - ledger.last_active(sid)), read,
                     str(actions.count(policy.ASK)), str(actions.count(policy.DENY))])
    if not rows:
        print("No sessions yet.")
        return 0
    print(messages.table(["SESSION", "STATE", "LAST ACTIVE", "UNTRUSTED READ", "ASKED", "BLOCKED"], rows))
    if len(sids) > len(shown):
        print(f"\n{len(sids) - len(shown)} older sessions hidden; `llm-bouncer show --all` lists them.")
    print("\n`llm-bouncer show SESSION_ID` shows one session's timeline.")
    return 0


def _event(row: dict) -> Tuple[str, str]:
    """(event, detail) for one ledger or decision row."""
    if row.get("event") == "review":
        return "review", "you marked everything so far as reviewed"
    if row.get("event") == "grant":
        parts = []
        for kind, values in _by_kind(row.get("grants") or []).items():
            parts.append(f"{kind} {', '.join(values[:3])}" + (f" +{len(values) - 3} more" if len(values) > 3 else ""))
        src = "your prompt" if row.get("source") == "prompt" else "llm-bouncer grant"
        return "grant", f"{'; '.join(parts)} (from {src})"
    if "action" in row and "source_type" not in row:
        risk = row.get("risk") or []
        mode = " (monitor only)" if row.get("mode") == "monitor" else ""
        what = messages.risk_phrase(risk) if risk else "could not be checked"
        return str(row.get("action")).upper() + mode, f"{row.get('tool_name')} {what}"
    if row.get("source_type") == "user_typed":
        return "prompt", "you"
    extras = []
    if row.get("flags"):
        extras.append("hidden: " + ", ".join(messages.FLAGS.get(f, f) for f in row["flags"]))
    if row.get("hints"):
        extras.append(messages.count(len(row["hints"]), "instruction-like sentence"))
    taint = "untrusted" if row.get("taints") else "read"
    detail = f"{row.get('source_type')}  {one_line(row.get('origin', '?'), 70)}"
    return taint, detail + (f"  [{'; '.join(extras)}]" if extras else "")


def _timeline(sid: str, show_all: bool) -> int:
    pol = policy.load_policy()
    rows = ledger.read_all(sid) + ledger.read_decisions(sid)
    if not rows:
        print(f"No ledger for session {sid!r}. `llm-bouncer show` lists sessions.")
        return 1
    rows.sort(key=lambda r: float(r.get("ts") or 0))
    status, state = _status(sid, pol)
    print(f"Session {sid}: {status}, last active {messages.ago(time.time() - ledger.last_active(sid))}")
    for stype, v in _tainted_by_type(state, pol):
        print(f"  untrusted {stype}: {v.get('count', 0)} item(s), most recent {messages.origins([v])}")
    print()
    shown = rows if show_all else rows[-50:]
    table = []
    for r in shown:
        event, detail = _event(r)
        ts = float(r.get("ts") or 0)
        table.append([time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "-", str(r.get("turn", "")), event, detail])
    print(messages.table(["TIME", "TURN", "EVENT", "DETAIL"], table))
    if state.get("grants") or state.get("prompt_grants"):
        print(f"\n`llm-bouncer grants {sid}` lists every grant in full.")
    if len(rows) > len(shown):
        print(f"\n{len(rows) - len(shown)} earlier events hidden; add --all to see them, or --json for raw rows.")
    print(f"\n`llm-bouncer show {sid} --html` draws this timeline as a page.")
    return 0


def _html(sid: str, out: Optional[str], open_it: bool) -> int:
    rows = ledger.read_all(sid) + ledger.read_decisions(sid)
    if not rows:
        print(f"No ledger for session {sid!r}. `llm-bouncer show` lists sessions.")
        return 1
    rows.sort(key=lambda r: float(r.get("ts") or 0))
    pol = policy.load_policy()
    status, _ = _status(sid, pol)
    page = report.render(sid, rows, status, pol, dirty=ledger.is_dirty(sid))
    if out == "-":
        sys.stdout.write(page)
        return 0
    path = os.path.abspath(out) if out else str(ledger.report_path(sid))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # The page quotes untrusted text the agent read: keep it as private as the ledger it comes from.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(page)
    url = "file://" + urllib.request.pathname2url(path)
    print(f"Wrote {path}\nOpen {url}")
    if open_it:
        import webbrowser

        webbrowser.open(url)
    return 0


def show(args: List[str]) -> int:
    usage = "llm-bouncer show [SESSION_ID] [--all] [--json] | show SESSION_ID --html [--out FILE|-] [--open]"
    out, args, ok = _take(args, "--out")
    if not ok:
        return _usage(usage)
    as_json, show_all, as_html, open_it = ("--json" in args, "--all" in args, "--html" in args, "--open" in args)
    args = [a for a in args if a not in ("--json", "--all", "--html", "--open")]
    if len(args) > 1 or any(a.startswith("--") for a in args):
        return _usage(usage)
    if (out is not None or open_it) and not as_html or as_html and (as_json or not args):
        return _usage(usage)
    if as_html:
        return _html(args[0], out, open_it)
    if not args:
        if as_json:
            for sid in ledger.sessions():
                print(sid)
            return 0
        return _sessions_table(show_all)
    if as_json:
        for row in ledger.read_all(args[0]):
            print(json.dumps(row, ensure_ascii=False))
        return 0
    return _timeline(args[0], show_all)


def doctor(args: List[str]) -> int:
    """Explain, check by check, whether the effects gate is on for this project."""
    cwd = os.getcwd()
    ok = True
    try:
        pol = policy.load_policy()
        print(f"✓ policy loads ({policy._policy_path() or 'built-in default'})")
    except policy.PolicyError as exc:
        print(f"✗ policy does not load: {exc}")
        return 1
    print(f"  project root: {effects.project_root(cwd)}")
    print(f"  ledger: {ledger.ledger_dir()}")
    problems = effects.sandbox_problems(cwd, pol)
    if problems:
        ok = False
        print("✗ effects gate is off: sandboxed Bash uses the command rules (more approval prompts)")
        for problem, fix in problems:
            print(f"    - {problem}\n      fix: {fix}")
    else:
        print("✓ effects gate is on: sandboxed Bash is judged by what it reaches and writes")
    missing = effects.missing_hooks(cwd)
    if missing:
        ok = False
        print(f"✗ llm-bouncer is not hooked into {', '.join(missing)}")
        print("    fix: add the \"hooks\" block that `llm-bouncer setup` prints to ~/.claude/settings.json")
    else:
        print("✓ hooks are set for " + ", ".join(effects.HOOKS))
    port = effects.proxy_port(pol)
    from . import proxy

    info = proxy.status(port)
    if info == {}:
        ok = False
        print(f"✗ something that is not llm-bouncer is listening on 127.0.0.1:{port}")
        print("    fix: stop it, or set egress.proxy_port in your policy and the sandbox ports to a free pair")
    elif info and proxy.stale(info):
        print(f"  egress proxy on 127.0.0.1:{port} is stale ({'; '.join(proxy.stale(info))}); "
              "the hooks restart it on your next prompt")
        print("    if it stays: pkill -f 'llm_bouncer.hooks proxy'")
    elif info:
        print(f"✓ egress proxy is listening on 127.0.0.1:{port} (SOCKS {port + 1})")
    elif problems:
        print("  egress proxy is not running (not needed while the effects gate is off)")
    else:
        print("  egress proxy is not running; the hooks start it on your next prompt, or run `llm-bouncer proxy`")
    hook, path = git_hook_status(cwd)
    if hook == "installed":
        print("✓ git pre-push hook is installed: your own pushes are checked like the agent's")
    elif hook == "missing":
        print("  git pre-push hook is not installed: pushes you run yourself are not checked")
        print("    to add it: llm-bouncer setup --git-hook")
    elif hook == "other":
        print(f"  {path} is not llm-bouncer's: pushes you run yourself are not checked")
        print(f'    to add the check, put this line in it: {HOOK_MARK} "$@" || exit 1')
    n = len(ledger.global_grant_rows())
    print(f"  {messages.count(n, 'global grant')} active" + ("; `llm-bouncer grants` lists them" if n else ""))
    n = len(policy.allowed_effects(pol))
    print(f"  {messages.count(n, 'allowed effect')} in your policy" + ("; `llm-bouncer policy` lists them" if n else ""))
    return 0 if ok else 1


def endorse(args: List[str]) -> int:
    """You checked these files: their current content is yours (provenance.py).

    With no PATH, list what the agent wrote after reading untrusted content and is still on disk
    unchanged, so you can check it before you commit or push by hand.
    """
    from . import provenance

    if any(a.startswith("-") for a in args):
        return _usage("llm-bouncer endorse [PATH...]  (no PATH: list what is waiting for you)")
    if args:
        missing = [a for a in args if not Path(a).exists()]
        if missing:
            print(f"llm-bouncer endorse: no such file: {missing[0]}", file=sys.stderr)
            return 2
        done = provenance.endorse_paths(args, os.getcwd())
        print(f"Endorsed {messages.count(len(done), 'file')}: their current content counts as yours.")
        return 0
    rows = []
    for blob, info in provenance.read_store()[provenance.LOW].items():
        path = Path(str(info.get("path", "")))
        if path.is_file() and provenance.file_blob(path) == blob:
            rows.append([str(path), messages.one_line(str(info.get("from", "?")), 60), str(info.get("session", "?"))])
    if not rows:
        print("Nothing waiting: no file holds content the agent wrote after reading untrusted content.")
        return 0
    print("Written by the agent after it read untrusted content (check, then `llm-bouncer endorse PATH`):\n")
    print(messages.table(["FILE", "AFTER READING", "SESSION"], rows))
    return 0


def policy_cmd(args: List[str]) -> int:
    """Which policy file is in use and the effects it allows; `check FILE` validates a file first."""
    usage = "llm-bouncer policy [check FILE]"
    if args and args[0] == "check":
        if len(args) != 2:
            return _usage(usage)
        path = args[1]
        try:
            pol = policy._parse(path)
        except (policy.PolicyError, OSError) as exc:
            print(f"✗ {path}: {exc}")
            return 1
        print(f"✓ {path} is a valid policy")
    elif args:
        return _usage(usage)
    else:
        try:
            path = str(policy._policy_path() or "built-in default (no ~/.llm-bouncer/policy.yaml or policy.toml)")
            pol = policy.load_policy()
        except (policy.PolicyError, OSError) as exc:
            print(f"✗ policy does not load: {exc}")
            return 1
        print(f"policy: {path}")
        print(f"mode: {policy.mode(pol)}")
    allowed = policy.allowed_effects(pol)
    if not allowed:
        print("No allowed effects. Add an `allow` block to allow some ahead of time (see docs/policy.md).")
        return 0
    rows = [[kind, ", ".join(values)] for kind, values in _by_kind(allowed).items()]
    print("Allowed in every session, even after untrusted content:")
    print(messages.table(["KIND", "TARGETS"], rows))
    return 0


COMMANDS: Dict[str, Callable[[List[str]], int]] = {
    "endorse": endorse, "pre-push": pre_push, "review": review, "grant": grant, "grants": grants, "setup": setup, "show": show, "doctor": doctor, "policy": policy_cmd, "scan": filescan.main,
}
