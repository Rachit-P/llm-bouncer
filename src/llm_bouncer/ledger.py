"""Per-session storage.

Two files per session, in ~/.llm-bouncer/sessions/ (or $LLM_BOUNCER_DIR):

* ``<session>.jsonl``: append-only audit log, one label per line. Never read on the hot path.
* ``<session>.state.json``: a small summary the hooks actually use: turn counter, and per source
  type the count, last turn, last origins and the indicators seen. Reading it costs the same on
  turn 5 and turn 5,000, unlike re-reading the whole log on every tool call.
* ``<session>.hashes``: URL/email hashes pushed out of the summary by its size cap. Append-only and
  read only for echo checks, so flooding a session with decoys cannot make it forget the payload.
* ``<session>.dirty``: an empty marker meaning "a label could not be saved". It taints the
  session until the next successful write turns it into a ledger row.

The session's states (clean, tainted, reviewed) are described in docs/state-machines.md.

Writes take a per-session lock, because Claude Code runs hooks for parallel tool calls at the same
time. Files are created private (0600) since they hold URLs and commands the agent saw.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

try:
    import fcntl
except ImportError:  # Windows: no advisory locks; writes are still single os.write calls
    fcntl = None

from .labels import Label
from .textnorm import key_hash, norm, url_keys

STATE_VERSION = 5  # 2: per-source last_turn, stamped taint, review rows; 3: prompt grants kept apart, origin hosts;
# 4: grants carry their terms (when and at which prompt they were given, when they expire);
# 5: URLs are also hashed without their query string and fragment
MAX_HOSTS = 200  # hosts untrusted content was read from, per source type
MAX_ORIGINS = 3
MAX_COMMANDS = 5000  # per source type; the oldest are dropped first
MAX_READABLE = 50  # recent URLs/emails kept as text, for `show` and reasons
MAX_HASHES = 20_000  # URL/email key hashes per kind and source type kept in the summary; older ones
# move to the append-only <session>.hashes file instead of being forgotten
_KINDS = ("commands", "urls", "emails")


# ---------------------------------------------------------------- paths


def ledger_dir(cwd: str | None = None) -> Path:
    """Where ledgers live. Keyed by session only, never by the working directory.

    `cwd` is accepted for backwards compatibility and ignored.
    """
    override = os.environ.get("LLM_BOUNCER_DIR")
    if override:
        return Path(override)
    return Path.home() / ".llm-bouncer" / "sessions"


def _safe(session_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:100] or "unknown"
    if safe != session_id:
        # "a/b" and "a_b" must not share a file
        safe += "-" + hashlib.sha256(session_id.encode("utf-8", "replace")).hexdigest()[:10]
    return safe


def ledger_path(session_id: str, cwd: str | None = None) -> Path:
    return ledger_dir() / f"{_safe(session_id)}.jsonl"


def _state_path(session_id: str) -> Path:
    return ledger_dir() / f"{_safe(session_id)}.state.json"


def _hashes_path(session_id: str) -> Path:
    return ledger_dir() / f"{_safe(session_id)}.hashes"


def _dirty_path(session_id: str) -> Path:
    return ledger_dir() / f"{_safe(session_id)}.dirty"


def _decisions_path(session_id: str) -> Path:
    return ledger_dir() / f"{_safe(session_id)}.decisions.jsonl"


def report_path(session_id: str) -> Path:
    """Where `show --html` writes a session's page: beside its ledger, so it is pruned with it."""
    return ledger_dir() / f"{_safe(session_id)}.report.html"


def _ensure_dir() -> Path:
    d = ledger_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


# ---------------------------------------------------------------- low-level io


def _ends_mid_line(path: Path) -> bool:
    """True if the file's last write was cut off before its newline (a crash or a full disk)."""
    try:
        with path.open("rb") as fh:
            fh.seek(-1, os.SEEK_END)
            return fh.read(1) != b"\n"
    except OSError:  # missing or empty
        return False


def _append_line(path: Path, obj: dict, newline_first: bool = False) -> None:
    # One os.write on an O_APPEND fd: parallel hooks cannot interleave half-lines,
    # which buffered file writes over 8 KB could. newline_first closes a torn last line so it
    # does not swallow this row too.
    data = (("\n" if newline_first else "") + json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _write_atomic(path: Path, obj: dict) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)  # readers see the old state or the new one, never half of it


@contextmanager
def _locked(session_id: str) -> Iterator[None]:
    _ensure_dir()
    if fcntl is None:
        yield
        return
    path = ledger_dir() / f"{_safe(session_id)}.lock"
    while True:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        # If prune() unlinked the lock file while we waited, we hold a lock on a file nobody else
        # will open: a second hook would create a new one and both would write at once. Retry
        # until the locked file is the one at the path.
        try:
            same = os.fstat(fd).st_ino == os.stat(path).st_ino
        except FileNotFoundError:
            same = False
        if same:
            break
        os.close(fd)
    try:
        yield
    finally:
        os.close(fd)  # closing releases the lock


# ---------------------------------------------------------------- state


def empty_state() -> dict:
    # taints: source types that tainted the session under the policy in force when they were
    # read. Kept so that later removing a source from taint_sources cannot un-taint old sessions.
    # reviewed_turn: the developer marked everything up to this turn as reviewed (`review`).
    # grants: capabilities you gave with `llm-bouncer grant --session`, {target: {"expires": ts or None}}.
    # prompt_grants: capabilities read from your typed prompts, {target: {"prompt": n, "ts": ts}};
    # they are weaker (see effects.egress_decision) and expire (see effects.active_grants).
    return {"v": STATE_VERSION, "turn": 0, "sources": {}, "taints": [], "reviewed_turn": 0, "grants": {}, "prompt_grants": {}}


def prompt_count(state: dict) -> int:
    """How many prompts the developer has sent in this session."""
    return int(((state.get("sources") or {}).get("user_typed") or {}).get("count", 0))


def _fold(state: dict, row: dict, evicted: Optional[List[str]] = None) -> None:
    """Add one ledger row to a state summary.

    Hashes pushed out by the cap are added to `evicted` as "<source> <u|e> <hash>" lines.
    """
    turn = int(row.get("turn") or 0)
    state["turn"] = max(int(state.get("turn", 0)), turn)
    if row.get("event") == "review":
        state["reviewed_turn"] = max(int(state.get("reviewed_turn", 0)), turn)
        return
    if row.get("event") == "grant":
        ts = row.get("ts") if isinstance(row.get("ts"), (int, float)) else 0.0
        if row.get("source") == "prompt":
            # The prompt that granted it: recorded since v0.8.4, else the prompts counted so far
            # (its own label is always written just before its grants).
            n = row.get("prompt") if isinstance(row.get("prompt"), int) else prompt_count(state)
            grants, terms = state.setdefault("prompt_grants", {}), {"prompt": n, "ts": ts}
        else:
            exp = row.get("expires")
            grants, terms = state.setdefault("grants", {}), {"expires": exp if isinstance(exp, (int, float)) else None}
        for g in row.get("grants") or []:
            if isinstance(g, str):  # granting again renews: the latest terms win
                grants.pop(g, None)
                grants[g] = dict(terms)
        return
    stype = str(row.get("source_type"))
    if row.get("taints") and stype not in state["taints"]:
        state["taints"].append(stype)
    src = state["sources"].setdefault(stype, {"count": 0, "origins": []})
    src["count"] += 1
    src["last_turn"] = max(int(src.get("last_turn", 0)), turn)
    origin = str(row.get("origin", "?"))
    origins = [o for o in src["origins"] if o != origin] + [origin]
    src["origins"] = origins[-MAX_ORIGINS:]
    host = _origin_host(origin)
    if host:
        src["hosts"] = _recent(src.get("hosts", []), [host], MAX_HOSTS)
    for kind, items in (row.get("indicators") or {}).items():
        if kind not in _KINDS:
            continue
        # Keep the most recent, de-duplicated. The old cap (first 200 kept, later ones dropped)
        # let a page fill the list with decoys so the real payload was never stored.
        cap = MAX_COMMANDS if kind == "commands" else MAX_READABLE
        src[kind] = _recent(src.get(kind, []), items, cap)
        if kind != "commands":
            # Every URL and email is kept as a short hash, so decoys cannot push the payload out.
            # A URL is kept with and without its query string and fragment, so a call that reuses
            # its address with different data ("?d=<token>" in place of "?d=YOUR_TOKEN") still matches.
            keys = [k for i in items for k in url_keys(i)] if kind == "urls" else [norm(i) for i in items]
            dropped = [] if evicted is not None else None
            src[kind[:-1] + "_h"] = _recent(src.get(kind[:-1] + "_h", []), [key_hash(k) for k in keys], MAX_HASHES, dropped)
            if dropped:
                evicted.extend(f"{stype} {kind[0]} {h}" for h in dropped)


def _origin_host(origin: str) -> str:
    if "://" not in origin:
        return ""
    from urllib.parse import urlparse

    try:
        return (urlparse(origin.strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _recent(have: List[str], new: List[str], cap: int, dropped: Optional[List[str]] = None) -> List[str]:
    d = dict.fromkeys(have)
    for item in new:
        d.pop(item, None)
        d[item] = None
    out = list(d)
    if dropped is not None and len(out) > cap:
        dropped.extend(out[:-cap])
    return out[-cap:]


def state_from_rows(rows: List[dict]) -> dict:
    # Rebuilding never writes the overflow file: hashes evicted here were already saved there
    # when their rows were first recorded.
    state = empty_state()
    for row in rows:
        _fold(state, row)
    return state


def overflow_hashes(session_id: str) -> Dict[str, Dict[str, set]]:
    """Hashes evicted from the summary, by source type: {"web": {"u": {...}, "e": {...}}}."""
    out: Dict[str, Dict[str, set]] = {}
    try:
        with _hashes_path(session_id).open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 3 and parts[1] in ("u", "e"):
                    out.setdefault(parts[0], {"u": set(), "e": set()})[parts[1]].add(parts[2])
    except OSError:
        pass
    return out


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def read_state(session_id: str, cwd: str | None = None, persist: bool = False) -> dict:
    """The session summary. Rebuilt from the log if it is missing or damaged.

    With persist=True a rebuilt summary is saved, so the next hook does not re-read the whole log
    again. Callers already holding the session lock must leave it False (flock is per open file).
    """
    path = _state_path(session_id)
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if (
            isinstance(state, dict)
            and state.get("v") == STATE_VERSION
            and isinstance(state.get("sources"), dict)
            # The summary must describe the log as it is now. If a hook died between appending a
            # row and saving the summary (or the log was edited), the summary is stale: rebuild.
            and state.get("ledger_bytes") == _size(ledger_path(session_id))
        ):
            return state
    except FileNotFoundError:
        if not ledger_path(session_id).exists():
            return empty_state()
    except (OSError, ValueError):
        pass
    state = state_from_rows(read_all(session_id))
    state["ledger_bytes"] = _size(ledger_path(session_id))
    if persist:
        try:
            with _locked(session_id):
                # Save only if no hook appended in the meantime; otherwise its own save wins.
                if state["ledger_bytes"] == _size(ledger_path(session_id)):
                    _write_atomic(_state_path(session_id), state)
        except OSError:
            pass  # saving the summary is an optimisation only
    return state


def known(session_id: str) -> bool:
    """Has llm-bouncer seen this session (a log, a summary or a lost-write marker)?"""
    return any(p.exists() for p in _session_files(session_id))


def is_dirty(session_id: str) -> bool:
    return _dirty_path(session_id).exists() or _fallback_dirty_path(session_id).exists()


def _fallback_dirty_path(session_id: str) -> Path:
    import tempfile

    uid = os.getuid() if hasattr(os, "getuid") else 0
    return Path(tempfile.gettempdir()) / f"llm-bouncer-{uid}-{_safe(session_id)}.dirty"


def mark_dirty(session_id: str) -> bool:
    """Record that a label was lost, so the session fails closed. True if a marker was written.

    Creating an empty file usually still works when appending to the ledger does not (a full
    disk); if the ledger folder itself is unusable, the system temp folder is tried.
    """
    for path in (_dirty_path(session_id), _fallback_dirty_path(session_id)):
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
            return True
        except OSError:
            continue
    return False


# ---------------------------------------------------------------- public api


def _add_row(session_id: str, state: dict, row: dict, evicted: List[str]) -> None:
    log = ledger_path(session_id)
    _append_line(log, row, newline_first=_ends_mid_line(log))
    _fold(state, row, evicted)


def _absorb_dirty(sid: str, state: dict, evicted: List[str]) -> List[Path]:
    """Under the session lock: turn lost-write markers into a permanent tainting row.

    Returns the markers, to remove once the summary is saved. Every writer that moves the session
    forward must do this first, or the marker outlives the write and is turned into a row later,
    at a later turn: after a `review`, that re-tainted the session the developer had just cleared.
    """
    dirty = [p for p in (_dirty_path(sid), _fallback_dirty_path(sid)) if p.exists()]
    if dirty:
        state["turn"] = int(state["turn"]) + 1
        _add_row(sid, state, {"session_id": sid, "turn": state["turn"], "source_type": "unknown",
                              "trust": "untrusted", "origin": "a label that could not be saved",
                              "flags": ["write_error"], "taints": True, "ts": time.time()}, evicted)
    return dirty


def _clear_dirty(markers: List[Path]) -> None:
    for p in markers:
        try:
            p.unlink()
        except OSError:
            pass


def record(label: Label, cwd: str | None = None, taints: Optional[bool] = None) -> Tuple[Label, dict, bool]:
    """Append a label and update the state, atomically per session.

    `taints` stamps whether the current policy counts this source as tainting, so the session
    stays tainted even if the policy later changes. Returns (label with its turn set, new state,
    whether this is the session's first label from this source type).
    """
    sid = label.session_id
    with _locked(sid):
        state = read_state(sid)
        new_session = state["turn"] == 0 and not _state_path(sid).exists()
        evicted: List[str] = []
        dirty = _absorb_dirty(sid, state, evicted)
        # "First" since the last review: once the developer has reviewed the session, new content
        # from the same source taints it again and the model must be told again.
        seen = state["sources"].get(label.source_type)
        first_of_source = not seen or int(seen.get("last_turn", 0)) <= int(state.get("reviewed_turn") or 0)
        label.turn = int(state["turn"]) + 1
        row = label.to_dict()
        if taints is not None:
            row["taints"] = bool(taints)
        _add_row(sid, state, row, evicted)
        if evicted:
            _append_text(_hashes_path(sid), "\n".join(evicted) + "\n")
        state["ledger_bytes"] = _size(ledger_path(sid))
        _write_atomic(_state_path(sid), state)
        _clear_dirty(dirty)
    if new_session:
        prune()
    return label, state, first_of_source


def record_review(session_id: str) -> dict:
    """The developer reviewed the session: content read so far no longer taints it.

    Anything tainting read after this point taints the session again. Written as a ledger row so
    a rebuilt summary keeps it.
    """
    with _locked(session_id):
        state = read_state(session_id)
        dirty = _absorb_dirty(session_id, state, [])  # a lost label is part of what was reviewed
        state["turn"] = int(state["turn"]) + 1
        _add_row(session_id, state, {"event": "review", "session_id": session_id, "turn": state["turn"], "ts": time.time()}, [])
        state["ledger_bytes"] = _size(ledger_path(session_id))
        _write_atomic(_state_path(session_id), state)
        _clear_dirty(dirty)
    return state


def record_grants(session_id: str, grants: List[str], source: str, expires: Optional[float] = None) -> dict:
    """Capabilities for this session (from a typed prompt or `llm-bouncer grant --session`).

    A prompt's grants are stamped with the prompt's number; how long they last is policy
    (`prompt_grants`), decided when they are used. `expires` is for `grant --session --hours`.
    """
    with _locked(session_id):
        state = read_state(session_id)
        state["turn"] = int(state["turn"]) + 1
        row = {"event": "grant", "session_id": session_id, "turn": state["turn"], "grants": list(grants),
               "source": source, "ts": time.time()}
        if source == "prompt":
            row["prompt"] = prompt_count(state)
        elif expires is not None:
            row["expires"] = float(expires)
        _add_row(session_id, state, row, [])
        state["ledger_bytes"] = _size(ledger_path(session_id))
        _write_atomic(_state_path(session_id), state)
    return state


def gate_state(session_id: str, persist: bool = False) -> dict:
    """The summary every gate decides from: the hooks and the egress proxy alike.

    On top of `read_state` (which already rebuilds a stale or damaged summary from the log):

    * a lost-write marker counts as unknown content, so the session is tainted (state machine 3);
    * a log that exists but yields no rows (unreadable, or every line damaged) is unknown content too.

    Before v0.8.1 the proxy read raw summaries itself and skipped any it could not parse, so a
    session the hooks saw as tainted could look clean to the proxy. One function, one answer.
    """
    state = read_state(session_id, persist=persist)
    if is_dirty(session_id):
        state["sources"].setdefault("unknown", {"count": 1, "origins": ["a label that could not be saved"]})
    elif state["turn"] == 0 and _size(ledger_path(session_id)) > 0:
        state["sources"].setdefault("unknown", {"count": 1, "origins": ["a ledger that could not be read"]})
    return state


def _session_files(session_id: str) -> List[Path]:
    """Every file whose change means the session was active."""
    return [ledger_path(session_id), _state_path(session_id), _dirty_path(session_id), _fallback_dirty_path(session_id)]


def recent_sessions(minutes: float) -> List[str]:
    """Sessions whose log, summary or lost-write marker changed in the last `minutes`.

    Activity is judged from all of them, not only the summary: a hook can die after appending a
    row and before saving the summary, and a lost write leaves only a marker.
    """
    d = ledger_dir()
    cutoff = time.time() - minutes * 60
    found: Dict[str, None] = {}
    names: List[Tuple[Path, str]] = []
    if d.exists():
        for p in d.iterdir():
            for suffix in (".state.json", ".dirty", ".jsonl"):
                if p.name.endswith(suffix) and not p.name.endswith(".decisions.jsonl"):
                    names.append((p, p.name[: -len(suffix)]))
                    break
    import tempfile

    uid = os.getuid() if hasattr(os, "getuid") else 0
    prefix = f"llm-bouncer-{uid}-"
    for p in Path(tempfile.gettempdir()).glob(prefix + "*.dirty"):
        names.append((p, p.name[len(prefix): -len(".dirty")]))
    for p, safe in names:
        try:
            if p.stat().st_mtime >= cutoff:
                found[safe] = None
        except OSError:
            continue
    return list(found)


def recent_states(minutes: float) -> Dict[str, dict]:
    """Gate summaries of sessions active in the last `minutes` (for the egress proxy)."""
    return {sid: gate_state(sid) for sid in recent_sessions(minutes)}


def global_grants_path() -> Path:
    return ledger_dir() / "grants.json"


def global_grant_rows(now: Optional[float] = None) -> List[dict]:
    """Unexpired grants made with `llm-bouncer grant` (no --session): [{"target", "expires"}]."""
    now = time.time() if now is None else now
    try:
        rows = json.loads(global_grants_path().read_text(encoding="utf-8")).get("grants", [])
    except (OSError, ValueError, AttributeError):
        return []
    return [r for r in rows if isinstance(r, dict) and isinstance(r.get("expires"), (int, float))
            and r["expires"] > now and isinstance(r.get("target"), str)]


def global_grants(now: Optional[float] = None) -> List[str]:
    return [r["target"] for r in global_grant_rows(now)]


def add_global_grants(targets: List[str], hours: float) -> None:
    _ensure_dir()
    with _locked("_grants"):
        now = time.time()
        try:
            rows = json.loads(global_grants_path().read_text(encoding="utf-8")).get("grants", [])
        except (OSError, ValueError, AttributeError):
            rows = []
        rows = [r for r in rows if isinstance(r, dict) and r.get("expires", 0) > now and r.get("target") not in targets]
        rows += [{"target": t, "expires": now + hours * 3600} for t in targets]
        _write_atomic(global_grants_path(), {"grants": rows})


def _append_text(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def append(label: Label, cwd: str | None = None) -> Path:
    """Backwards-compatible wrapper around record()."""
    record(label)
    return ledger_path(label.session_id)


def read_all(session_id: str, cwd: str | None = None) -> List[dict]:
    path = ledger_path(session_id)
    if not path.exists():
        return []
    out = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue  # a torn or hand-edited line must not break the session
            if isinstance(row, dict):
                out.append(row)
    return out


def next_turn(session_id: str, cwd: str | None = None) -> int:
    return int(read_state(session_id)["turn"]) + 1


def read_decisions(session_id: str) -> List[dict]:
    path = _decisions_path(session_id)
    out = []
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    out.append(row)
    except OSError:
        pass
    return out


def last_active(session_id: str) -> float:
    """When the session last wrote its ledger (0 if never)."""
    try:
        return ledger_path(session_id).stat().st_mtime
    except OSError:
        return 0.0


def append_decision(session_id: str, record_: dict, cwd: str | None = None) -> Path:
    """Decisions go to a separate file so the label log stays one-row-per-text."""
    _ensure_dir()
    path = _decisions_path(session_id)
    _append_line(path, record_)
    return path


def sessions() -> List[str]:
    d = ledger_dir()
    if not d.exists():
        return []
    return sorted(p.name[: -len(".jsonl")] for p in d.glob("*.jsonl") if not p.name.endswith(".decisions.jsonl"))


_OWN_FILE = re.compile(
    r"^(?:[A-Za-z0-9_.-]+\.(?:jsonl|decisions\.jsonl|state\.json|lock|hashes|dirty|report\.html)"
    r"|policy\.cache\.json|grants\.json|egress\.log|[A-Za-z0-9_.-]+\.snap\.json|\.[A-Za-z0-9_.-]+\.\d+\.tmp|\.policy\.cache\.\d+\.tmp)$"
)


def prune(days: Optional[float] = None) -> int:
    """Delete session files untouched for `days` (default $LLM_BOUNCER_RETENTION_DAYS or 30).

    Runs once when a new session starts, so the folder cannot grow forever. 0 disables it.
    """
    if days is None:
        try:
            days = float(os.environ.get("LLM_BOUNCER_RETENTION_DAYS", "30"))
        except ValueError:
            days = 30.0
    if days <= 0:
        return 0
    cutoff = time.time() - days * 86400
    removed = 0
    d = ledger_dir()
    if not d.exists():
        return 0
    for p in d.iterdir():
        # Only files llm-bouncer itself creates: LLM_BOUNCER_DIR may point at a folder that
        # holds other things, and those must never be deleted.
        if _OWN_FILE.match(p.name):
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink()
                    removed += 1
            except OSError:
                continue
    return removed
