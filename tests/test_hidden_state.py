"""Regressions for the second pass over implicit state (v0.8.2).

* A `review` did not absorb a lost-write marker: the marker became a tainting row on the next
  write, at a later turn, and re-tainted the session the developer had just reviewed. A session
  tainted only by a lost write could not be reviewed at all ("clean, nothing to review").
* A proxy decision was taken once, when a connection opened. A tunnel opened while every session
  was clean stayed a way out after a session was tainted.
* `grant --session` and `review` accepted any id, so a typo granted to a session that never runs.

See docs/state-machines.md, sections 3, 9 and 10.
"""

import socket
import threading
import time

from llm_bouncer import cli, hooks, ledger, policy, proxy
from llm_bouncer.labels import Label
from tests.test_effects import SID, _allow_local, _web, running_proxy  # noqa: F401


def _read_file(sid=SID):
    ledger.record(Label(session_id=sid, turn=0, source_type="file", trust="trusted", origin="README.md",
                        tool_name="Read", chars=1, sha256=""), taints=False)


def _status():
    return policy.session_status(hooks.session_state({"session_id": SID}), policy.load_policy())[0]


# ---------------------------------------------------------------- review and lost writes


def test_a_session_tainted_only_by_a_lost_write_can_be_reviewed(capsys):
    _read_file()
    ledger.mark_dirty(SID)
    assert _status() == policy.TAINTED
    assert cli.review([SID]) == 0
    assert "nothing to review" not in capsys.readouterr().out
    _read_file()  # the next write must not bring the lost label back as new content
    assert _status() == policy.REVIEWED


def test_review_absorbs_a_lost_write_in_a_tainted_session(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    ledger.mark_dirty(SID)
    cli.review([SID])
    assert not ledger.is_dirty(SID)
    _read_file()
    assert _status() == policy.REVIEWED


def test_a_label_lost_after_the_review_still_taints(monkeypatch, capsys):
    _web(monkeypatch, capsys)
    cli.review([SID])
    ledger.mark_dirty(SID)
    _read_file()
    assert _status() == policy.TAINTED


# ---------------------------------------------------------------- unknown session ids


def test_grant_to_an_unknown_session_is_refused(capsys):
    _read_file()
    assert cli.grant(["pypi.org", "--session", "typo-" + SID]) == 2
    assert "no session" in capsys.readouterr().err
    assert not ledger.known("typo-" + SID)
    assert cli.grant(["pypi.org", "--session", SID]) == 0


def test_review_of_an_unknown_session_is_refused(capsys):
    assert cli.review(["nope"]) == 2
    assert not ledger.known("nope")


# ---------------------------------------------------------------- a tunnel outlives its decision


def _echo_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def echo(c=c):
                with c:
                    while data := c.recv(4096):
                        c.sendall(data)

            threading.Thread(target=echo, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def _recv(c):
    try:
        return c.recv(4096)
    except OSError:
        return b""


def test_open_tunnel_is_closed_once_a_session_is_tainted(running_proxy, monkeypatch, capsys):
    port, _ = running_proxy
    _allow_local(monkeypatch)
    monkeypatch.setattr(proxy, "_RECHECK", 0.0)
    srv = _echo_server()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
            c.sendall(f"CONNECT 127.0.0.1:{srv.getsockname()[1]} HTTP/1.1\r\n\r\n".encode())
            assert c.recv(1024).startswith(b"HTTP/1.1 200")
            c.sendall(b"before")
            assert _recv(c) == b"before"  # clean: the tunnel works
            _web(monkeypatch, capsys)  # now a session is tainted and nothing grants 127.0.0.1
            c.sendall(b"secret")
            deadline, got = time.time() + 3, b""
            while time.time() < deadline:
                chunk = _recv(c)
                if not chunk:
                    break
                got += chunk
            assert b"secret" not in got
    finally:
        srv.close()
    assert "connect-recheck" in (ledger.ledger_dir() / "egress.log").read_text()


def test_open_tunnel_to_a_granted_host_stays_open(running_proxy, monkeypatch, capsys):
    port, _ = running_proxy
    _allow_local(monkeypatch)
    monkeypatch.setattr(proxy, "_RECHECK", 0.0)
    srv = _echo_server()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
            c.sendall(f"CONNECT 127.0.0.1:{srv.getsockname()[1]} HTTP/1.1\r\n\r\n".encode())
            assert c.recv(1024).startswith(b"HTTP/1.1 200")
            hooks.main(["grant", "127.0.0.1", "--hours", "1"])
            capsys.readouterr()
            _web(monkeypatch, capsys)
            c.sendall(b"still fine")
            assert _recv(c) == b"still fine"
    finally:
        srv.close()
