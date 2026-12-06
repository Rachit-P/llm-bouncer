"""Regressions for the third pass over implicit state (v0.8.3).

1. "Is the proxy running?" was "does anything listen on the port", so a proxy started by older
   code, or for another ledger folder, kept judging connections (state machine 12).
2. "Has the model been told this source is untrusted?" was "was this source ever read", so after a
   review newly tainting content came with no note.
3. Snapshots of calls without a tool_use_id shared one file (state machine 8).
4. The policy cache was keyed on the policy files only, not on the code that validates them.
5. The integrity snapshot silently stopped at MAX_FILES, in directory order.
"""

import json
import socket

from llm_bouncer import __version__, cli, hooks, integrity, ledger, policy, proxy
from tests.test_effects import SID, _hook, _web, running_proxy, sandboxed  # noqa: F401

# ---------------------------------------------------------------- 1. the proxy's identity


def test_status_reports_what_the_proxy_runs(running_proxy):
    port, _ = running_proxy
    info = proxy.status(port)
    assert info["version"] == __version__ and info["ledger_dir"] == str(ledger.ledger_dir())
    assert proxy.stale(info) == []


def test_status_tells_a_foreign_listener_apart():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    try:
        assert proxy.status(port) == {}
    finally:
        s.close()
    assert proxy.status(port) is None


def test_status_recognises_a_proxy_from_before_the_status_endpoint(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    import threading

    def answer():
        c, _ = srv.accept()
        c.recv(4096)
        c.sendall(proxy._LEGACY_502)
        c.close()

    threading.Thread(target=answer, daemon=True).start()
    monkeypatch.setattr(proxy, "_listener_pid", lambda port: 4242)
    try:
        info = proxy.status(srv.getsockname()[1])
    finally:
        srv.close()
    assert info["name"] == "llm-bouncer" and info["pid"] == 4242 and proxy.stale(info)


def _sandbox_on(tmp_path):
    home = tmp_path / "home" / ".claude"
    home.mkdir(parents=True, exist_ok=True)
    (home / "settings.json").write_text(json.dumps(
        {"sandbox": {"enabled": True, "network": {"httpProxyPort": 18877, "socksProxyPort": 18878}}}))


def _proj(tmp_path):
    p = tmp_path / "proj"
    (p / ".git").mkdir(parents=True, exist_ok=True)
    return p


def _calls(monkeypatch, info):
    calls = {"kill": [], "spawn": 0}
    monkeypatch.setattr(proxy, "status", lambda port: info if not calls["kill"] else None)
    monkeypatch.setattr(proxy, "_is_llm_bouncer_process", lambda pid: True)
    monkeypatch.setattr("os.kill", lambda pid, sig: calls["kill"].append(pid))
    import subprocess

    def popen(*a, **k):
        calls["spawn"] += 1

    monkeypatch.setattr(subprocess, "Popen", popen)
    return calls


def test_a_stale_proxy_is_restarted(tmp_path, monkeypatch):
    _sandbox_on(tmp_path)
    calls = _calls(monkeypatch, {"name": "llm-bouncer", "version": "0.7.0", "ledger_dir": str(ledger.ledger_dir()),
                                 "pid": 4242})
    hooks._ensure_proxy({"cwd": str(_proj(tmp_path))}, policy.load_policy())
    assert calls["kill"] == [4242] and calls["spawn"] == 1


def test_a_proxy_for_another_ledger_is_restarted(tmp_path, monkeypatch):
    _sandbox_on(tmp_path)
    calls = _calls(monkeypatch, {"name": "llm-bouncer", "version": __version__, "ledger_dir": "/elsewhere", "pid": 4242})
    hooks._ensure_proxy({"cwd": str(_proj(tmp_path))}, policy.load_policy())
    assert calls["kill"] == [4242] and calls["spawn"] == 1


def test_a_current_proxy_and_a_foreign_listener_are_left_alone(tmp_path, monkeypatch):
    _sandbox_on(tmp_path)
    for info in ({"name": "llm-bouncer", "version": __version__, "ledger_dir": str(ledger.ledger_dir()), "pid": 1}, {}):
        calls = _calls(monkeypatch, info)
        hooks._ensure_proxy({"cwd": str(_proj(tmp_path))}, policy.load_policy())
        assert calls == {"kill": [], "spawn": 0}


def test_stop_refuses_a_process_that_is_not_llm_bouncer(monkeypatch):
    killed = []
    monkeypatch.setattr("os.kill", lambda pid, sig: killed.append(pid))
    monkeypatch.setattr(proxy, "_is_llm_bouncer_process", lambda pid: False)
    assert not proxy.stop({"pid": 4242}, 1) and not killed


def test_doctor_flags_a_foreign_listener(sandboxed, monkeypatch, capsys):
    monkeypatch.chdir(sandboxed)
    monkeypatch.setattr(proxy, "status", lambda port: {})
    assert cli.doctor([]) == 1
    assert "not llm-bouncer is listening" in capsys.readouterr().out


# ---------------------------------------------------------------- 2. the note after a review


def _fetch(url, monkeypatch, capsys):
    ev = {"session_id": SID, "tool_name": "WebFetch", "tool_input": {"url": url}, "tool_response": {"result": "hello"}}
    return _hook("post-tool-use", ev, monkeypatch, capsys).get("additionalContext", "")


def test_untrusted_note_is_sent_again_after_a_review(monkeypatch, capsys):
    assert _fetch("https://a.example", monkeypatch, capsys)
    assert not _fetch("https://b.example", monkeypatch, capsys)  # still once per source: token budget
    cli.review([SID])
    capsys.readouterr()
    assert "untrusted" in _fetch("https://c.example", monkeypatch, capsys).lower()
    assert not _fetch("https://d.example", monkeypatch, capsys)


# ---------------------------------------------------------------- 3. calls without a tool_use_id


def test_parallel_calls_without_ids_are_each_checked(sandboxed, monkeypatch, capsys):
    _web(monkeypatch, capsys)
    wf = sandboxed / ".github/workflows/ci.yml"
    a = {"session_id": SID, "tool_name": "Bash", "tool_input": {"command": "make a"}, "cwd": str(sandboxed)}
    b = {**a, "tool_input": {"command": "make b"}}
    _hook("pre-tool-use", a, monkeypatch, capsys)
    _hook("pre-tool-use", b, monkeypatch, capsys)
    _hook("post-tool-use", {**a, "tool_response": {}}, monkeypatch, capsys)
    wf.write_text("evil\n")  # b writes after a has finished
    _hook("post-tool-use", {**b, "tool_response": {}}, monkeypatch, capsys)
    assert wf.read_text() == "run: pytest\n"
    _hook("user-prompt", {"session_id": SID, "prompt": "go on"}, monkeypatch, capsys)
    assert integrity.pending(SID) == []  # the next prompt clears them


# ---------------------------------------------------------------- 4. the policy cache


def test_policy_cache_key_includes_the_code_version(monkeypatch):
    import llm_bouncer

    before = policy._cache_key(None)
    monkeypatch.setattr(llm_bouncer, "__version__", "99.0.0")
    assert policy._cache_key(None) != before


# ---------------------------------------------------------------- 5. the snapshot cap


def test_snapshot_cap_is_reported_and_files_across_it_are_not_deleted(sandboxed, monkeypatch, capsys):
    monkeypatch.setattr(integrity, "MAX_FILES", 3)
    wf = sandboxed / ".github/workflows"
    for name in ("b.yml", "c.yml", "d.yml"):
        (wf / name).write_text("x\n")
    root, pats = sandboxed, [".github/workflows/*"]
    integrity.snapshot(SID, "t1", root, pats)  # b, c, ci (sorted, first 3)
    (wf / "a.yml").write_text("new\n")  # created: pushes ci.yml past the cap
    reverted, stuck, _ = integrity.check_and_revert(SID, "t1", lambda r: False, pats)
    assert (wf / "ci.yml").exists() and (wf / "d.yml").exists()  # never treated as created
    assert any("not checked" in s for s in stuck)
