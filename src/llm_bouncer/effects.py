"""The effects gate: mediate what a command does, not what it says.

A shell can spell anything, so a list of dangerous (or safe) command texts is never complete. But an
injected agent can only hurt you through a few effects:

* egress     data leaves the machine (network, DNS)
* integrity  writes to files that run code later (CI, builds, test setup, agent instructions)
* secrets    reading credentials
* authority  acting as you (publishing, sending, MCP writes)

With Claude Code's sandbox on and `llm-bouncer proxy` as its network proxy, any Bash command may
run: the proxy decides egress, protected paths and the snapshot/revert in `integrity` decide
writes. After untrusted content an effect needs a capability ("grant"). Capabilities come only from
the trusted channel: the developer's typed prompt (see `intents` in the policy) or
`llm-bouncer grant`. Untrusted text can supply data, never capabilities.

Calls the sandbox cannot contain (no sandbox, unsandboxed retries, excludedCommands, background
commands) fall back to the command rules in policy.py.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from . import ledger, messages, policy
from .policy import ALLOW, ASK, DENY, Decision
from .textnorm import key_hash, url_key

EFFECTS, COMMANDS = "effects", "commands"
GRANT_KINDS = ("egress", "write", "read", "mcp")


# ---------------------------------------------------------------- where the project is


def project_root(cwd: Optional[str]) -> Path:
    """The project Claude Code runs in, even when a hook's cwd is a subfolder.

    $CLAUDE_PROJECT_DIR when the cwd is inside it, else the nearest folder above the cwd that
    holds `.claude` or `.git`, else the cwd.
    """
    here = Path(cwd or os.getcwd()).resolve()
    env = os.environ.get("CLAUDE_PROJECT_DIR")
    if env:
        root = Path(env).resolve()
        if here == root or root in here.parents:
            return root
    for d in (here, *here.parents):
        if (d / ".claude").is_dir() or (d / ".git").exists():
            return d
    return here


# ---------------------------------------------------------------- sandbox detection


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _settings_files(cwd: Optional[str]) -> List[Path]:
    root = project_root(cwd)
    return [Path.home() / ".claude" / "settings.json", root / ".claude" / "settings.json",
            root / ".claude" / "settings.local.json"]


# Every hook event llm-bouncer needs, and the command it runs. A failed tool call fires
# PostToolUseFailure instead of PostToolUse: without it, an MCP error carrying a payload is never
# labelled and a sandboxed command that exits non-zero keeps its changes to CI files.
HOOKS = {
    "UserPromptSubmit": "user-prompt",
    "PreToolUse": "pre-tool-use",
    "PostToolUse": "post-tool-use",
    "PostToolUseFailure": "post-tool-use",
}


def hook_settings() -> Dict[str, Any]:
    """The `hooks` block that runs llm-bouncer (what `setup` prints)."""
    return {event: ([{"hooks": [{"type": "command", "command": f"llm-bouncer {cmd}"}]}] if event == "UserPromptSubmit"
                    else [{"matcher": "*", "hooks": [{"type": "command", "command": f"llm-bouncer {cmd}"}]}])
            for event, cmd in HOOKS.items()}


def hooked_events(settings: dict) -> List[str]:
    """Hook events in HOOKS that these settings point at llm-bouncer."""
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return []
    return [event for event, cmd in HOOKS.items()
            if re.search(r"\bllm[-_]bouncer(\.hooks)?\s+" + re.escape(cmd) + r"\b", json.dumps(hooks.get(event)))]


def missing_hooks(cwd: Optional[str]) -> List[str]:
    """Hook events in HOOKS that no settings file points at llm-bouncer."""
    found = {event for f in _settings_files(cwd) for event in hooked_events(_read_json(f))}
    return [e for e in HOOKS if e not in found]


def sandbox_settings(cwd: Optional[str]) -> dict:
    """The merged `sandbox` settings Claude Code would use (user, then project, then local)."""
    merged: Dict[str, Any] = {}
    for f in _settings_files(cwd):
        sb = _read_json(f).get("sandbox")
        if not isinstance(sb, dict):
            continue
        for k, v in sb.items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k] = {**merged[k], **v}
            elif isinstance(v, list) and isinstance(merged.get(k), list):
                merged[k] = merged[k] + v
            else:
                merged[k] = v
    return merged


def proxy_port(pol: Dict[str, Any]) -> int:
    return int((pol.get("egress") or {}).get("proxy_port", 18877))


def _shown(value: Any) -> str:
    return "not set" if value is None else repr(value)


def sandbox_problems(cwd: Optional[str], pol: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Why sandboxed Bash would not be contained by llm-bouncer: [(problem, fix)]; empty = contained.

    Both ports must be ours: a SOCKS port left to Claude Code's built-in proxy would be a second,
    taint-blind way out. The ledger must also be out of reach of sandboxed commands, which may
    write anywhere in the project: otherwise a command could edit its own grants.
    """
    sb = sandbox_settings(cwd)
    net = sb.get("network") if isinstance(sb.get("network"), dict) else {}
    fs = sb.get("filesystem") if isinstance(sb.get("filesystem"), dict) else {}
    port = proxy_port(pol)
    out: List[Tuple[str, str]] = []
    if (pol.get("gate") or "auto") == COMMANDS:
        out.append(("the policy sets `gate: commands`", "remove `gate: commands` from your policy file"))
    if not sb.get("enabled"):
        out.append(("the sandbox is off", 'set "sandbox": {"enabled": true} (see `llm-bouncer setup`)'))
    if net.get("httpProxyPort") != port:
        out.append((f"sandbox.network.httpProxyPort is {_shown(net.get('httpProxyPort'))}, not {port}",
                    f'set "httpProxyPort": {port}'))
    if net.get("socksProxyPort") != port + 1:
        out.append((f"sandbox.network.socksProxyPort is {_shown(net.get('socksProxyPort'))}, not {port + 1}",
                    f'set "socksProxyPort": {port + 1}'))
    if fs.get("disabled"):
        out.append(("sandbox.filesystem is disabled", 'remove "disabled" from sandbox.filesystem'))
    root, ledger_dir = project_root(cwd), ledger.ledger_dir().resolve()
    if ledger_dir == root or root in ledger_dir.parents:
        denied = [Path(os.path.expanduser(str(p))).resolve() for p in fs.get("denyWrite") or []]
        if not any(d == ledger_dir or d in ledger_dir.parents for d in denied):
            out.append((f"the ledger ({ledger_dir}) is inside the project and sandboxed commands can write it",
                        f'add "{ledger_dir}" to sandbox.filesystem.denyWrite'))
    return out


def proxy_configured(cwd: Optional[str], pol: Dict[str, Any]) -> bool:
    """Is the sandbox on, with every sandboxed connection going through llm-bouncer's proxy?"""
    return not [p for p in sandbox_problems(cwd, pol) if not p[0].startswith("the policy sets")]


_SEGMENT = re.compile(r"\s*(?:&&|\|\||[;|&\n])\s*")


def runs_sandboxed(event: dict, pol: Dict[str, Any]) -> bool:
    """Will this Bash call run in the sandbox, behind llm-bouncer's proxy, so its effects can be checked?

    Any doubt means no, and the command rules apply. A repository's settings can only push a call
    towards the command rules (turn the sandbox off, exclude commands, change a port), never away.
    """
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    if ti.get("dangerouslyDisableSandbox") or ti.get("run_in_background"):
        # Unsandboxed: nothing contains it. Background: it outlives the post-tool-use hook, so its
        # writes cannot be checked when it ends.
        return False
    if not proxy_configured(event.get("cwd"), pol):
        return False
    cmd = str(ti.get("command", ""))
    parts = [cmd] + [p for p in _SEGMENT.split(cmd) if p]
    for pat in sandbox_settings(event.get("cwd")).get("excludedCommands") or []:
        if not isinstance(pat, str):
            continue
        for part in parts:
            if fnmatch.fnmatchcase(part, pat) or fnmatch.fnmatchcase(part.split(" ")[0], pat):
                return False
    return True


def gate_mode(event: dict, pol: Dict[str, Any]) -> str:
    """effects or commands for this Bash call.

    `gate: commands` in the policy turns the effects gate off. LLM_BOUNCER_GATE=effects (used by
    `eval --gate effects`) skips the settings check but never treats an unsandboxed or background
    call as contained.
    """
    if (pol.get("gate") or "auto") == COMMANDS:
        return COMMANDS
    if os.environ.get("LLM_BOUNCER_GATE") == EFFECTS:
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        return COMMANDS if ti.get("dangerouslyDisableSandbox") or ti.get("run_in_background") else EFFECTS
    if os.environ.get("LLM_BOUNCER_GATE") == COMMANDS:
        return COMMANDS
    return EFFECTS if runs_sandboxed(event, pol) else COMMANDS


# ---------------------------------------------------------------- grants


def _host(target: str) -> str:
    return target.lower().rstrip(".")


def normalize_target(target: str) -> Optional[str]:
    """`pypi.org`, `https://pypi.org/x`, `egress:*.npmjs.org`, `write:Makefile`... -> a grant, or None."""
    target = target.strip()
    kind, sep, rest = target.partition(":")
    if sep and kind in GRANT_KINDS:
        return f"{kind}:{rest}" if rest else None
    if "://" in target:
        host = urlparse(target).hostname
        return f"egress:{host}" if host else None
    if re.fullmatch(r"(\*\.)?[A-Za-z0-9.-]+", target):
        return "egress:" + target
    m = re.fullmatch(r"((?:\*\.)?[A-Za-z0-9.-]+):\d+", target) or re.fullmatch(r"\[?([0-9a-fA-F:]+)\]?", target)
    return "egress:" + m.group(1) if m else None


def host_granted(host: str, grants: Iterable[str]) -> bool:
    host = _host(host)
    for g in grants:
        if g.startswith("egress:") and fnmatch.fnmatchcase(host, _host(g[len("egress:"):])):
            return True
    return False


def path_granted(path: str, grants: Iterable[str], kind: str = "write") -> bool:
    path = str(path).replace("\\", "/")
    base = path.rsplit("/", 1)[-1]
    for g in grants:
        if not g.startswith(kind + ":"):
            continue
        pat = g[len(kind) + 1:]
        if pat.startswith("./"):
            pat = pat[2:]
        if fnmatch.fnmatchcase(path, pat) or fnmatch.fnmatchcase(path, "*/" + pat) or fnmatch.fnmatchcase(base, pat):
            return True
    return False


def tool_granted(tool_name: str, grants: Iterable[str]) -> bool:
    return any(g.startswith("mcp:") and fnmatch.fnmatchcase(tool_name, g[4:]) for g in grants)


def _git_remote_hosts(cwd: Optional[str]) -> List[str]:
    try:
        out = subprocess.run(["git", "-C", str(project_root(cwd)), "remote", "-v"], capture_output=True, text=True,
                             timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    hosts: List[str] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        m = re.match(r"^[\w.+-]+@([^:/]+):", parts[1])  # git@github.com:me/app.git
        h = (m.group(1) if m else (urlparse(parts[1]).hostname or "")).lower()
        if h and h not in hosts:
            hosts.append(h)
    return hosts


_DOMAIN = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
_FILE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+\.(?:ya?ml|json|toml|py|cfg|ini|lock|txt|md|rs|mk|sh|js|ts))\b"
                   r"|\b(Makefile|GNUmakefile|Dockerfile)\b")
_NOT_TLD = {"py", "md", "txt", "json", "yml", "yaml", "toml", "cfg", "ini", "lock", "js", "ts", "rs", "sh", "mk", "html",
            "css", "log", "csv", "xml", "sql", "go", "rb", "java", "kt", "swift", "c", "h", "cpp", "env"}


def grants_from_prompt(prompt: str, pol: Dict[str, Any], cwd: Optional[str] = None) -> List[str]:
    """Capabilities the developer's own prompt grants."""
    grants: List[str] = []

    def add(g: str) -> None:
        if g not in grants:
            grants.append(g)

    for m in _DOMAIN.finditer(prompt):
        dom = m.group(1).lower()
        if dom.rsplit(".", 1)[-1] not in _NOT_TLD:
            add("egress:" + dom)
    for m in _FILE.finditer(prompt):
        add("write:" + (m.group(1) or m.group(2)))
    for intent in pol.get("intents") or []:
        if re.search(str(intent.get("match", "(?!)")), prompt, re.I):
            for g in intent.get("grants") or []:
                if g == "egress:@git-remotes":
                    for h in _git_remote_hosts(cwd):
                        add("egress:" + h)
                else:
                    add(str(g))
    return grants


def prompt_grant_policy(pol: Dict[str, Any]) -> Tuple[int, float]:
    """How long a prompt's grants last: (prompts, hours). See `prompt_grants` in the policy."""
    pg = pol.get("prompt_grants") or {}
    return int(pg.get("prompts", 3)), float(pg.get("hours", 4))


def prompt_grant_left(terms: Dict[str, Any], state: Dict[str, Any], pol: Dict[str, Any],
                      now: Optional[float] = None) -> Tuple[int, float]:
    """(later prompts it still covers, seconds left) for one prompt grant. Expired if either is < 0 / <= 0.

    A grant covers the prompt that made it and the ones after it, `prompts` in all, and never
    lasts more than `hours`. "install requests" opens the package registries for that piece of
    work, not for the rest of a session that may run for days.
    """
    prompts, hours = prompt_grant_policy(pol)
    now = time.time() if now is None else now
    later = prompts - 1 - (ledger.prompt_count(state) - int(terms.get("prompt", 0)))
    return later, float(terms.get("ts", 0)) + hours * 3600 - now


def active_grants(state: Dict[str, Any], pol: Dict[str, Any], now: Optional[float] = None) -> Tuple[List[str], List[str]]:
    """The session's grants still in force: (from `llm-bouncer grant --session`, from your prompts)."""
    now = time.time() if now is None else now
    mine = [g for g, t in grant_terms(state.get("grants")).items() if t.get("expires") is None or t["expires"] > now]
    prompt = [g for g, t in grant_terms(state.get("prompt_grants")).items() if _live(prompt_grant_left(t, state, pol, now))]
    return mine, prompt


def _live(left: Tuple[int, float]) -> bool:
    return left[0] >= 0 and left[1] > 0


def grant_terms(grants: Any) -> Dict[str, Dict[str, Any]]:
    """A summary's grants as {target: terms}."""
    # A summary from before v0.8.4 held plain lists; read_state rebuilds those, this is a backstop
    # (an old prompt grant without terms counts as expired).
    if isinstance(grants, dict):
        return {g: t for g, t in grants.items() if isinstance(t, dict)}
    return {g: {"expires": None, "prompt": 0, "ts": 0.0} for g in grants or [] if isinstance(g, str)}


def standing_grants(pol: Dict[str, Any]) -> List[str]:
    """Capabilities every session holds: `llm-bouncer grant` without --session, and the policy's `allow` block.

    Both come from you outside any session, so both are strong: unlike a prompt grant they also
    cover a host that untrusted content was read from.
    """
    return ledger.global_grants() + policy.allowed_effects(pol)


def session_grants(state: Dict[str, Any], pol: Dict[str, Any]) -> List[str]:
    """Every capability this session holds now (yours, your prompts', global ones and your policy's)."""
    mine, prompt = active_grants(state, pol)
    return mine + prompt + standing_grants(pol)


# ---------------------------------------------------------------- egress (used by the proxy)


def egress_decision(host: str, url: Optional[str], states: Dict[str, dict], pol: Dict[str, Any]) -> Decision:
    """May a sandboxed command connect to `host`? `states` are the recently active sessions.

    The proxy cannot tell which session a connection comes from, so it is conservative: if any
    recent session is tainted, connections need a capability from some recent session, a
    global grant or the policy's `allow` block. `url` is only known for plain-HTTP requests (HTTPS is not decrypted).

    A host granted only by a prompt does not count if untrusted content was read *from* it:
    "summarise https://blog.example/post" lets the agent read that page, not send your files
    back to the site that wrote it. `llm-bouncer grant` overrides this.
    """
    eg = pol.get("egress") or {}
    host = _host(host)
    if any(fnmatch.fnmatchcase(host, _host(p)) for p in eg.get("always_deny") or []):
        return Decision(DENY, f"llm-bouncer: {host} is in egress.always_deny in your policy. [risk: egress]", ["egress", "always_deny"])
    if any(fnmatch.fnmatchcase(host, _host(p)) for p in eg.get("always_allow") or []):
        return Decision(ALLOW)
    tainted: List[dict] = []
    strong, prompt = standing_grants(pol), []
    for st in states.values():
        tainted += policy.session_status(st, pol)[1]
        mine, from_prompts = active_grants(st, pol)
        strong += mine
        prompt += from_prompts
    if not tainted:
        return Decision(ALLOW)
    if url and policy.looks_secret(url, pol):
        return Decision(DENY, f"llm-bouncer: blocked a request to {host}: its URL carries something that looks like "
                        "a secret, and this session has read untrusted content. [risk: egress, secret_in_url]",
                        ["egress", "secret_in_url"])
    if host_granted(host, strong):
        return Decision(ALLOW, risk=["egress", "granted"])
    untrusted_from = {h for v in tainted for h in v.get("hosts", [])}
    if host_granted(host, prompt) and host not in untrusted_from:
        return Decision(ALLOW, risk=["egress", "granted"])
    return Decision(DENY, messages.egress_reason(host, tainted, host in untrusted_from), ["egress"])


# ---------------------------------------------------------------- the hook gate

# Which grant kind lifts an "ask" for each risk, and where the call names what it touches.
_COVERS = {
    "sensitive_file_write": ("write", ("file_path", "notebook_path")),
    "secrets_read": ("read", ("file_path", "path", "notebook_path")),
    "mcp_external_action": ("mcp", ()),
    "mcp_tool_not_read_only": ("mcp", ()),
}


def _covered(tool: str, tool_input: Dict[str, Any], risks: List[str], grants: List[str]) -> bool:
    for r in risks:
        if r not in _COVERS:
            return False  # data in a URL, unlisted commands...: no grant makes those safe
        kind, keys = _COVERS[r]
        if kind == "mcp":
            if not tool_granted(tool, grants):
                return False
        else:
            target = next((str(tool_input[k]) for k in keys if tool_input.get(k)), "")
            if not target or not path_granted(target, grants, kind):
                return False
    return bool(risks)


def fetch_decision(url: str, state: Dict[str, Any], pol: Dict[str, Any], session_id: str) -> Optional[Decision]:
    """May WebFetch request `url` in this session? None = no objection.

    A fetch is outbound too: whatever the agent puts in the URL reaches that host. So after
    untrusted content it needs what a sandboxed command's connection needs (see egress_decision),
    with one addition: following a link exactly as untrusted content wrote it is allowed, because
    it carries nothing the agent added (a search result, a "next page" link). Changing the path or
    adding a query string to it counts as a new URL.
    """
    _, tainted = policy.session_status(state, pol)
    action = pol.get("on_fetch_after_taint", ASK)
    if not tainted or action == ALLOW:
        return None
    host = _host(urlparse(url).hostname or "")
    if not host:
        return Decision(action, messages.fetch_reason(url, tainted, False), ["fetch_egress"])
    eg = pol.get("egress") or {}
    if any(fnmatch.fnmatchcase(host, _host(p)) for p in eg.get("always_deny") or []):
        return Decision(DENY, f"llm-bouncer: {host} is in egress.always_deny in your policy. [risk: fetch_egress]",
                        ["fetch_egress"])
    if any(fnmatch.fnmatchcase(host, _host(p)) for p in eg.get("always_allow") or []):
        return None
    mine, prompt = active_grants(state, pol)
    if host_granted(host, mine + standing_grants(pol)):
        return None
    untrusted_from = {h for v in tainted for h in v.get("hosts", [])}
    if host_granted(host, prompt) and host not in untrusted_from:
        return None
    seen = set().union(*(t.get("url_h", []) for t in tainted))
    if key_hash(url_key(url.split("#", 1)[0])) in seen:
        return None  # a link exactly as the page wrote it
    reason = messages.with_grant_hint(messages.fetch_reason(host, tainted, host in untrusted_from),
                                      f"{shlex.quote(host)} --session {session_id}")
    return Decision(action, reason, ["fetch_egress"])


def decide(event: dict, state: Dict[str, Any], pol: Dict[str, Any]) -> Decision:
    """Pre-tool-use decision under the effects model."""
    tool = str(event.get("tool_name", ""))
    ti = event.get("tool_input")
    if tool == "Bash":
        ship = ship_decision(event, pol)
        if ship:
            return ship
    if tool == "Bash" and gate_mode(event, pol) == EFFECTS:
        if "bouncer_tamper" in policy.classify(tool, ti, pol):
            return Decision(ASK, messages.tamper_reason(["bouncer_tamper"]), ["bouncer_tamper"])
        # Runs in the sandbox: egress is decided by the proxy, writes by the sandbox and the
        # integrity snapshot. Nothing to predict from the command text.
        return Decision(ALLOW, risk=["sandboxed"])
    d = policy.decide_from_state(tool, ti, state, pol)
    tid = ti if isinstance(ti, dict) else {}
    if tool == "WebFetch" and d.action == ALLOW:
        fd = fetch_decision(str(tid.get("url", "")), state, pol, str(event.get("session_id", "SESSION_ID")))
        if fd:
            return fd
    if d.action == ASK and "bouncer_tamper" not in d.risk:
        if _covered(tool, tid, d.risk, session_grants(state, pol)):
            return Decision(ALLOW, risk=d.risk + ["granted"])
        hint = grant_hint(tool, tid, d.risk, event.get("cwd"))
        if hint:
            d.reason = messages.with_grant_hint(d.reason, f"{hint} --session {event.get('session_id', 'SESSION_ID')}")
    return d


_SHIPS = re.compile(r"\bgit\b[^|;&\n]*\s(commit|push)\b|\bgh\s+pr\s+create\b")


def ship_decision(event: dict, pol: Dict[str, Any]) -> Optional[Decision]:
    """A commit, push or PR that would ship content the agent wrote after reading untrusted content.

    Editing a file is local and can be undone; shipping it is the effect. So an edit made after
    untrusted reading is not stopped, it is labelled (provenance.py), and you endorse it here, once,
    when it is committed or pushed. No grant covers it: "push" in your prompt says where to push,
    not that what a web page asked for is what you want. Applies in clean sessions too, because
    the label outlives the session that wrote it.
    """
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cmd = str(ti.get("command", ""))
    if not _SHIPS.search(cmd):
        return None
    from . import provenance

    try:
        changes = provenance.unendorsed_changes(cmd, event.get("cwd"), pol)
    except Exception:
        return None  # the content stays labelled; the next commit or push checks again
    if not changes:
        return None
    action = pol.get("on_ship_unendorsed", ASK)
    if action == ALLOW:
        return None
    return Decision(action, messages.ship_reason(changes, ["unendorsed_change"]), ["unendorsed_change"],
                    endorses=[c["blob"] for c in changes])


def grant_hint(tool: str, tool_input: Dict[str, Any], risks: List[str], cwd: Optional[str]) -> Optional[str]:
    """The grant that would cover this call, if one can (see _COVERS); None otherwise."""
    targets = []
    for r in risks:
        if r not in _COVERS:
            return None
        kind, keys = _COVERS[r]
        if kind == "mcp":
            targets.append(f"mcp:{tool}")
            continue
        path = next((str(tool_input[k]) for k in keys if tool_input.get(k)), "")
        if not path:
            return None
        p = Path(os.path.expanduser(path))
        try:
            p = (p if p.is_absolute() else Path(cwd or ".") / p).resolve()
            path = p.relative_to(project_root(cwd)).as_posix()
        except (ValueError, OSError):
            pass
        targets.append(shlex.quote(f"{kind}:{path}"))
    return " ".join(dict.fromkeys(targets)) or None
