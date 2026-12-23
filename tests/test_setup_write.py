"""`llm-bouncer setup --write` merges the settings into ~/.claude/settings.json without losing yours."""

import json
import os
from pathlib import Path

import pytest

from llm_bouncer import effects, hooks, install, policy


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/local/bin/{name}")
    path = Path(os.environ["HOME"]) / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    return path


def _backups(path):
    return sorted(path.parent.glob("*.bak"))


def test_creates_the_file_and_turns_the_effects_gate_on(settings, tmp_path, capsys):
    settings.parent.rmdir()  # a machine where Claude Code has never written settings
    assert hooks.main(["setup", "--write"]) == 0
    assert "updated" in capsys.readouterr().out
    assert effects.sandbox_problems(str(tmp_path), policy.load_policy()) == []
    assert effects.missing_hooks(str(tmp_path)) == []
    assert settings.stat().st_mode & 0o777 == 0o600 and _backups(settings) == []


def test_written_settings_are_the_ones_setup_prints(settings, capsys):
    hooks.main(["setup"])
    out = capsys.readouterr().out
    printed, _ = json.JSONDecoder().raw_decode(out[out.index("{"):])
    hooks.main(["setup", "--write"])
    assert json.loads(settings.read_text()) == printed


def test_keeps_your_settings_and_a_backup(settings, capsys):
    mine = {
        "model": "opus", "note": "नमस्ते",
        "sandbox": {"enabled": False, "network": {"allowedDomains": ["pypi.org"]}, "filesystem": {"denyRead": ["~/private", "~/.ssh"]}},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-linter"}]}],
                  "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]},
    }
    before = json.dumps(mine)
    settings.write_text(before)
    settings.chmod(0o640)
    assert hooks.main(["setup", "--write"]) == 0
    now = json.loads(settings.read_text())
    assert now["model"] == "opus" and "नमस्ते" in settings.read_text()
    assert now["sandbox"]["network"]["allowedDomains"] == ["pypi.org"]
    assert now["sandbox"]["filesystem"]["denyRead"][:2] == ["~/private", "~/.ssh"]
    assert now["sandbox"]["filesystem"]["denyRead"].count("~/.ssh") == 1
    assert now["hooks"]["PreToolUse"][0] == mine["hooks"]["PreToolUse"][0] and len(now["hooks"]["PreToolUse"]) == 2
    assert now["hooks"]["Stop"] == mine["hooks"]["Stop"]
    assert settings.stat().st_mode & 0o777 == 0o640
    (backup,) = _backups(settings)
    assert backup.read_text() == before and backup.stat().st_mode & 0o777 == 0o640
    assert "sandbox.enabled: changed from false to true" in capsys.readouterr().out


def test_running_it_again_changes_nothing(settings, capsys):
    hooks.main(["setup", "--write"])
    before = settings.read_bytes()
    capsys.readouterr()
    assert hooks.main(["setup", "--write"]) == 0
    assert "already has everything" in capsys.readouterr().out
    assert settings.read_bytes() == before and _backups(settings) == []


def test_does_not_add_a_second_hook_next_to_a_module_style_one(settings):
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "*", "hooks": [{"type": "command", "command": "python3 -m llm_bouncer.hooks pre-tool-use"}]}]}}))
    hooks.main(["setup", "--write"])
    assert len(json.loads(settings.read_text())["hooks"]["PreToolUse"]) == 1


@pytest.mark.parametrize("content", [
    '{"model": "opus",}',  # trailing comma: a person's typo, not ours to throw away
    "[]", '{"hooks": []}', '{"sandbox": true}', '{"hooks": {"PreToolUse": {}}}',
    '{"sandbox": {"network": 1}}', '{"sandbox": {"filesystem": {"denyRead": "~/.ssh"}}}',
])
def test_a_file_it_cannot_merge_is_left_alone(settings, capsys, content):
    settings.write_text(content)
    assert hooks.main(["setup", "--write"]) == 1
    assert "Nothing was changed" in capsys.readouterr().err
    assert settings.read_text() == content and list(settings.parent.iterdir()) == [settings]


def test_a_symlinked_settings_file_stays_a_symlink(settings, tmp_path):
    real = tmp_path / "dotfiles" / "claude.json"
    real.parent.mkdir()
    real.write_text("{}")
    settings.symlink_to(real)
    hooks.main(["setup", "--write"])
    assert settings.is_symlink() and "hooks" in json.loads(real.read_text())


def test_a_failed_write_keeps_the_old_file(settings, monkeypatch):
    settings.write_text('{"model": "opus"}')
    monkeypatch.setattr(install.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    assert hooks.main(["setup", "--write"]) == 1
    assert settings.read_text() == '{"model": "opus"}'
    assert not [p for p in settings.parent.iterdir() if p.name.startswith(".settings")]


def test_says_when_the_hooks_could_not_run(settings, monkeypatch, capsys):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert hooks.main(["setup", "--write"]) == 1
    assert "not on your PATH" in capsys.readouterr().out


def test_the_agent_needs_your_approval_to_run_it():
    """It edits the settings that hold the hooks."""
    pol = policy.load_policy()
    assert "bouncer_tamper" in policy.classify("Bash", {"command": "llm-bouncer setup --write"}, pol)
    assert "bouncer_tamper" not in policy.classify("Bash", {"command": "llm-bouncer setup"}, pol)
