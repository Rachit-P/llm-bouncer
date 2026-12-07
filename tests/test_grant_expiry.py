"""Grants expire: a capability from a prompt lasts for that piece of work, not for the whole session."""

import json
import time

import pytest

from llm_bouncer import cli, effects, ledger, policy
from tests.test_effects import SID, _pre, _prompt, _web, sandboxed  # noqa: F401, F811


def _egress(host, now=None):
    pol = policy.load_policy()
    if now is None:
        return effects.egress_decision(host, None, ledger.recent_states(60), pol).action
    return "allow" if host in [g[len("egress:"):] for g in effects.active_grants(ledger.read_state(SID), pol, now)[1]] else "deny"


def _policy(tmp_path, monkeypatch, text):
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    monkeypatch.setenv("LLM_BOUNCER_POLICY", str(path))
    policy._load.cache_clear()


# ---------------------------------------------------------------- prompt grants


def test_prompt_grant_lasts_three_prompts_then_expires(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    _prompt("install requests", monkeypatch, capsys)
    assert _egress("pypi.org") == "allow"
    _prompt("now run the tests", monkeypatch, capsys)
    _prompt("fix the failing one", monkeypatch, capsys)
    assert _egress("pypi.org") == "allow"  # the prompt that granted it and the two after it
    _prompt("write the changelog", monkeypatch, capsys)
    assert _egress("pypi.org") == "deny"


def test_typing_it_again_renews_the_grant(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    _prompt("install requests", monkeypatch, capsys)
    _prompt("run the tests", monkeypatch, capsys)
    _prompt("install httpx too", monkeypatch, capsys)
    _prompt("run them again", monkeypatch, capsys)
    _prompt("and once more", monkeypatch, capsys)
    assert _egress("pypi.org") == "allow"
    _prompt("ship it", monkeypatch, capsys)
    assert _egress("pypi.org") == "deny"


def test_prompt_grant_expires_after_its_hours_even_within_its_prompts(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    _prompt("install requests", monkeypatch, capsys)
    now = time.time()
    assert _egress("pypi.org", now + 3.9 * 3600) == "allow"
    assert _egress("pypi.org", now + 4.1 * 3600) == "deny"  # default: at most 4 hours


def test_proxy_blocks_a_host_once_its_prompt_grant_has_expired(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    _prompt("install requests", monkeypatch, capsys)
    later = time.time() + 5 * 3600
    monkeypatch.setattr(effects.time, "time", lambda: later)
    pol, states = policy.load_policy(), {SID: ledger.read_state(SID)}
    assert effects.egress_decision("pypi.org", None, states, pol).action == "deny"


def test_expired_write_grant_asks_again(sandboxed, monkeypatch, capsys):
    _web(monkeypatch, capsys)
    wf = {"file_path": str(sandboxed / ".github/workflows/ci.yml"), "old_string": "a", "new_string": "b"}
    _prompt("Update the CI workflow to use Python 3.13", monkeypatch, capsys)
    assert _pre("Edit", wf, monkeypatch, capsys) == "allow"
    for text in ("thanks", "now the readme", "and the docs"):
        _prompt(text, monkeypatch, capsys)
    assert _pre("Edit", wf, monkeypatch, capsys) == "ask"


def test_prompt_grant_lifetime_is_policy(tmp_path, monkeypatch, capsys):
    _policy(tmp_path, monkeypatch, "prompt_grants: {prompts: 1}\n")  # hours keeps its default
    _web(monkeypatch, capsys)
    _prompt("install requests", monkeypatch, capsys)
    assert _egress("pypi.org") == "allow"
    now = time.time()
    assert _egress("pypi.org", now + 3.9 * 3600) == "allow"
    _prompt("run the tests", monkeypatch, capsys)
    assert _egress("pypi.org") == "deny"


@pytest.mark.parametrize("bad", ["prompt_grants: 3\n", "prompt_grants: {prompts: 0}\n", "prompt_grants: {prompts: 1.5}\n",
                                 "prompt_grants: {prompts: true}\n", "prompt_grants: {hours: -1}\n",
                                 "prompt_grants: {hours: soon}\n"])
def test_bad_prompt_grant_policy_is_rejected(bad, tmp_path, monkeypatch):
    _policy(tmp_path, monkeypatch, bad)
    with pytest.raises(policy.PolicyError):
        policy.load_policy()


# ---------------------------------------------------------------- `llm-bouncer grant --session`


def test_session_grant_lasts_until_the_session_ends_by_default(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    assert cli.grant(["status.vendor.example", "--session", SID]) == 0
    capsys.readouterr()
    for text in ("one", "two", "three", "four"):
        _prompt(text, monkeypatch, capsys)
    assert _egress("status.vendor.example") == "allow"
    mine, _ = effects.active_grants(ledger.read_state(SID), policy.load_policy(), time.time() + 30 * 86400)
    assert "egress:status.vendor.example" in mine


def test_session_grant_with_hours_expires(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    assert cli.grant(["status.vendor.example", "--session", SID, "--hours", "2"]) == 0
    assert "for 2 hours" in capsys.readouterr().out
    pol, state, now = policy.load_policy(), ledger.read_state(SID), time.time()
    assert "egress:status.vendor.example" in effects.active_grants(state, pol, now + 3600)[0]
    assert "egress:status.vendor.example" not in effects.active_grants(state, pol, now + 3 * 3600)[0]


@pytest.mark.parametrize("hours", ["0", "-1", "inf", "nan", "soon"])
def test_session_grant_rejects_bad_hours(hours, monkeypatch, capsys):
    _web(monkeypatch, capsys)
    assert cli.grant(["pypi.org", "--session", SID, "--hours", hours]) == 2
    assert not ledger.read_state(SID)["grants"]


# ---------------------------------------------------------------- `llm-bouncer grants`


def test_grants_shows_how_long_each_grant_lasts(monkeypatch, capsys):
    _prompt("install requests", monkeypatch, capsys)
    cli.grant(["mcp:mcp__slack__post_message", "--session", SID])
    cli.grant(["write:Makefile", "--session", SID, "--hours", "2"])
    capsys.readouterr()
    cli.grants([SID])
    out = capsys.readouterr().out
    row = next(line for line in out.splitlines() if line.split()[:2] == ["prompt", "egress"])
    assert "through 2 more prompts, at most 3h 59m" in row and "pypi.org" in row
    assert "until the session ends" in next(line for line in out.splitlines() if "mcp__slack" in line)
    assert "expires in 1h 59m" in next(line for line in out.splitlines() if "Makefile" in line)


def test_grants_leaves_out_expired_prompt_grants(monkeypatch, capsys):
    _prompt("install requests", monkeypatch, capsys)
    for text in ("one", "two"):
        _prompt(text, monkeypatch, capsys)
    capsys.readouterr()
    cli.grants([SID])
    assert "until your next prompt" in capsys.readouterr().out
    _prompt("three", monkeypatch, capsys)
    cli.grants([SID])
    assert "pypi.org" not in capsys.readouterr().out


# ---------------------------------------------------------------- summaries written before v0.8.4


def test_old_summaries_and_rows_are_rebuilt_with_terms(monkeypatch, capsys):
    """A v3 summary held grants as plain lists, and its grant rows had no prompt number."""
    _web(monkeypatch, capsys)
    _prompt("install requests", monkeypatch, capsys)
    path = ledger.ledger_path(SID)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    for row in rows:
        row.pop("prompt", None)  # as v0.8.3 wrote it
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    state_path = path.with_name(f"{SID}.state.json")
    state_path.write_text(json.dumps({"v": 3, "sources": {}, "grants": [], "prompt_grants": ["egress:pypi.org"]}))
    state = ledger.read_state(SID)
    assert state["v"] == ledger.STATE_VERSION and state["prompt_grants"]["egress:pypi.org"]["prompt"] == 1
    assert _egress("pypi.org") == "allow"
    for text in ("one", "two", "three"):
        _prompt(text, monkeypatch, capsys)
    assert _egress("pypi.org") == "deny"
