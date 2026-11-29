"""Snapshot files that run code later before a sandboxed command, revert unapproved changes after.

The sandbox lets commands write anywhere in the project, and it already protects .claude/,
.git/hooks, .git/config and shell rc files. It does not know that `.github/workflows/ci.yml`,
`package.json` or `conftest.py` decide what runs on the next `git push`, `npm install` or `pytest`.
Rather than guess from the command text whether it writes them, look at the files before and after.

Paths are relative to the project root, not the hook's cwd, so `cd src && ...` changes nothing.
Symlinks count too: a `conftest.py` turned into a link to /tmp/evil.py is a change.

A snapshot is an explicit record of a call in flight (docs/state-machines.md, section 8):

    (no file) --pre-tool-use, tainted--> PENDING --post-tool-use or PostToolUseFailure--> CHECKED (file removed)
                                            |
                                            +--next prompt (the call was cancelled)--> CHECKED, replaced files kept
                                            +--older than MAX_AGE--> dropped unchecked

The file is removed only after the check has finished, so a crash mid-check leaves it PENDING.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import ledger

MAX_FILE = 1 << 20  # larger files are left alone (and reported, not reverted)
MAX_FILES = 300
MAX_AGE = 24 * 3600  # a snapshot older than this is stale (its post-tool-use never ran)


def _entries(root: Path, patterns: List[str]) -> Dict[str, Path]:
    out: Dict[str, Path] = {}
    for pat in patterns:
        for p in root.glob(pat):
            if p.is_symlink() or p.is_file():
                out[p.relative_to(root).as_posix()] = p
                if len(out) >= MAX_FILES:
                    return out
    return out


def _read(p: Path) -> Optional[dict]:
    """What a path holds: {"link": target} or {"data": base64}; None if too large or unreadable."""
    try:
        if p.is_symlink():
            return {"link": os.readlink(p)}
        if p.stat().st_size > MAX_FILE:
            return None
        return {"data": base64.b64encode(p.read_bytes()).decode("ascii")}
    except OSError:
        return None


def _snap_path(session_id: str, tool_use_id: Optional[str]) -> Path:
    tid = "".join(c if c.isalnum() or c in "_-" else "_" for c in (tool_use_id or "last"))[:80]
    return ledger.ledger_dir() / f"{ledger._safe(session_id)}.{tid}.snap.json"


def snapshot(session_id: str, tool_use_id: Optional[str], root: Path, patterns: List[str]) -> Path:
    files = {rel: _read(p) for rel, p in _entries(root, patterns).items()}
    path = _snap_path(session_id, tool_use_id)
    ledger._ensure_dir()
    ledger._write_atomic(path, {"ts": time.time(), "session_id": session_id, "tool_use_id": tool_use_id,
                                "root": str(root), "files": files})
    return path


def pending(session_id: str) -> List[str]:
    """Tool calls of this session whose snapshot has not been checked yet."""
    out: List[str] = []
    for p in sorted(ledger.ledger_dir().glob(f"{ledger._safe(session_id)}.*.snap.json")):
        try:
            snap = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(snap, dict) and snap.get("session_id") == session_id:
            out.append(str(snap.get("tool_use_id") or "last"))
    return out


def _restore(p: Path, old: dict) -> None:
    if p.is_symlink() or p.exists():
        p.unlink()
    p.parent.mkdir(parents=True, exist_ok=True)
    if "link" in old:
        os.symlink(old["link"], p)
        return
    tmp = p.with_name(f".{p.name}.llm-bouncer.{os.getpid()}")
    tmp.write_bytes(base64.b64decode(old["data"]))
    os.replace(tmp, p)


def check_and_revert(session_id: str, tool_use_id: Optional[str], allowed: Callable[[str], bool],
                     patterns: List[str], keep_dir: Optional[Path] = None) -> Tuple[List[str], List[str], float]:
    """Compare with the snapshot; revert changes `allowed(path)` does not permit.

    Returns (reverted paths, changed-but-could-not-revert paths, snapshot time). No snapshot
    means the command ran in a clean session: nothing to do. With `keep_dir`, what a revert
    replaces or removes is copied there first (used when the change might be the developer's).
    """
    path = _snap_path(session_id, tool_use_id)
    try:
        snap = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], [], 0.0
    ts = float(snap.get("ts") or 0)
    if time.time() - ts > MAX_AGE:
        _drop(path)
        return [], [], 0.0
    root, before = Path(snap.get("root") or snap.get("cwd") or "."), snap.get("files") or {}
    now = _entries(root, patterns)
    reverted: List[str] = []
    stuck: List[str] = []
    for rel in sorted(set(before) | set(now)):
        old = before.get(rel)
        if rel in before and rel in now:
            if old is None:
                continue  # too large to snapshot: cannot tell whether it changed
            if _read(now[rel]) == old:
                continue
        if allowed(rel):
            continue
        if rel in before and old is None:
            stuck.append(rel)  # deleted, but too large to have been snapshotted
            continue
        try:
            if keep_dir is not None and rel in now:
                _keep(now[rel], keep_dir / rel)
            if rel in before:
                _restore(root / rel, old)
            else:
                (root / rel).unlink()  # created by the command
            reverted.append(rel)
        except OSError:
            stuck.append(rel)
    _drop(path)  # only now: a crash above leaves the snapshot pending, to be checked again
    return reverted, stuck, ts


def reconcile(session_id: str, allowed: Callable[[str], bool], patterns: List[str]) -> Tuple[List[str], List[str], Path]:
    """Check every snapshot a cancelled call left behind (it got no post hook).

    Run on the next prompt, when no call of the session is in flight. Files are reverted as
    usual, but what they held is kept under the returned folder first: the developer may have
    edited the file by hand after cancelling.
    """
    keep_dir = ledger.ledger_dir() / "reverted" / f"{ledger._safe(session_id)}-{int(time.time())}"
    reverted: List[str] = []
    stuck: List[str] = []
    for tid in pending(session_id):
        r, s_, _ = check_and_revert(session_id, None if tid == "last" else tid, allowed, patterns, keep_dir)
        reverted += [x for x in r if x not in reverted]
        stuck += [x for x in s_ if x not in stuck]
    return reverted, stuck, keep_dir


def _keep(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if src.is_symlink():
        dest.with_name(dest.name + ".symlink").write_text(os.readlink(src), encoding="utf-8")
    else:
        dest.write_bytes(src.read_bytes())


def _drop(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass
