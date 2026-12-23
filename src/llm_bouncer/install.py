"""Merge llm-bouncer's sandbox and hook settings into Claude Code's settings file (`setup --write`).

Your own settings survive: other keys are untouched, lists are extended, and other tools' hooks stay.
A file that cannot be merged safely (not JSON, or an unexpected shape) is refused, never replaced.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import effects, ledger


class SettingsError(Exception):
    """The settings file cannot be merged without risking what is in it."""


def user_settings_path() -> Path:
    return Path.home() / ".claude" / "settings.json"


def wanted_settings(pol: Dict[str, Any]) -> Dict[str, Any]:
    """The settings that turn on the effects gate (what `setup` prints)."""
    port = effects.proxy_port(pol)
    return {
        "sandbox": {
            "enabled": True,
            "network": {"httpProxyPort": port, "socksProxyPort": port + 1},
            # Sandboxed commands may read most of the machine by default; keep credentials out,
            # and keep llm-bouncer's own state out of reach even if the project is your home folder.
            "filesystem": {
                "denyRead": ["~/.ssh", "~/.aws", "~/.config/gcloud", "~/.netrc", "~/.git-credentials"],
                "denyWrite": [str(ledger.ledger_dir())],
            },
        },
        "hooks": effects.hook_settings(),
    }


def _merge_sandbox(mine: Dict[str, Any], wanted: Dict[str, Any], where: str, changes: List[str]) -> None:
    for key, value in wanted.items():
        name = f"{where}.{key}"
        if isinstance(value, (dict, list)) and key in mine and not isinstance(mine[key], type(value)):
            raise SettingsError(f"{name} is not a JSON {'object' if isinstance(value, dict) else 'list'}")
        if isinstance(value, dict):
            _merge_sandbox(mine.setdefault(key, {}), value, name, changes)
        elif isinstance(value, list):
            new = [v for v in value if v not in mine.get(key, [])]
            if new:
                mine[key] = mine.get(key, []) + new
                changes.append(f"{name}: added {', '.join(new)}")
        elif key not in mine:
            mine[key] = value
            changes.append(f"{name}: set to {json.dumps(value)}")
        elif mine[key] != value:
            changes.append(f"{name}: changed from {json.dumps(mine[key])} to {json.dumps(value)}")
            mine[key] = value


def merge(existing: Dict[str, Any], wanted: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """(existing plus wanted, what changed in words). `existing` is not modified."""
    out, changes = copy.deepcopy(existing), []
    for key in ("sandbox", "hooks"):
        if not isinstance(out.setdefault(key, {}), dict):
            raise SettingsError(f"{key} is not a JSON object")
    _merge_sandbox(out["sandbox"], wanted["sandbox"], "sandbox", changes)
    hooked = effects.hooked_events(out)
    for event, entries in wanted["hooks"].items():
        if event in hooked:
            continue
        if not isinstance(out["hooks"].setdefault(event, []), list):
            raise SettingsError(f"hooks.{event} is not a JSON list")
        out["hooks"][event] += entries
        changes.append(f"hooks.{event}: added llm-bouncer")
    return out, changes


def _read(path: Path) -> Optional[Dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError as exc:
        raise SettingsError(f"{path} is not UTF-8 text ({exc.reason})") from exc
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError as exc:
        raise SettingsError(f"{path} is not valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise SettingsError(f"{path} is not a JSON object")
    return data


def _new_file(path: Path, content: bytes, mode: int) -> None:
    """Create `path`, which must not exist, with these permissions from the start."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as fh:
        fh.write(content)


def write(path: Path, wanted: Dict[str, Any]) -> Tuple[List[str], Optional[Path]]:
    """Merge `wanted` into the file. Returns (changes, where the previous version was copied)."""
    path = path.resolve()  # a settings file linked from a dotfiles repo stays a link
    existing = _read(path)
    merged, changes = merge(existing or {}, wanted)
    if not changes:
        return [], None
    path.parent.mkdir(parents=True, exist_ok=True)
    backup, mode = None, 0o600
    if existing is not None:
        mode = path.stat().st_mode & 0o777
        backup = path.with_name(f"{path.name}.{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10**6:06d}.bak")
        _new_file(backup, path.read_bytes(), mode)
    # Replaced in one step, so Claude Code never reads half a file.
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return changes, backup
