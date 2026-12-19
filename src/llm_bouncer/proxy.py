"""The egress proxy: Claude Code's sandbox sends every connection a Bash command makes through here.

Set `sandbox.network.httpProxyPort` (and `socksProxyPort`) to the ports below; `llm-bouncer setup`
prints the settings. Each connection is decided by `effects.egress_decision` from the hostname the
client asks for: nothing is resolved, so a blocked `$(cat .env).evil.example` never reaches DNS.
HTTPS is not decrypted, so for HTTPS only the host is known; plain HTTP is also checked by URL.

    llm-bouncer proxy [--port N]       # HTTP proxy on N (default egress.proxy_port), SOCKS5 on N+1

Set LLM_BOUNCER_UPSTREAM_PROXY=http://host:port to send allowed traffic on through another proxy.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import socket
import sys
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from . import __version__, effects, ledger, policy

MAX_HEAD = 64 * 1024
STATUS_HOST = "llm-bouncer.status.invalid"  # .invalid never resolves, so this never leaves the machine


def identity() -> Dict[str, object]:
    """What this proxy process is. Fixed when it starts: the code it runs and the environment of
    the hook that spawned it (ledger folder, policy file)."""
    try:
        pol_path = str(policy._policy_path() or "built-in")
    except policy.PolicyError as exc:  # two policy files: connections fail closed in _policy()
        pol_path = f"error: {exc}"
    return {"name": "llm-bouncer", "version": __version__, "ledger_dir": str(ledger.ledger_dir()),
            "policy": pol_path, "pid": os.getpid()}


def _log(host: str, port: int, decision: policy.Decision, kind: str, mode: str = "enforce") -> None:
    row = {"ts": time.time(), "host": host, "port": port, "via": kind, "action": decision.action, "reason": decision.reason}
    if mode == "monitor":
        row["mode"] = mode  # logged as what would have happened; the connection went ahead
    try:
        ledger._ensure_dir()
        ledger._append_line(ledger.ledger_dir() / "egress.log", row)
    except OSError:
        pass


_POLICY_TTL = 5.0
_policy_at = 0.0
_states: Dict[str, Tuple[tuple, dict]] = {}  # log path -> (file stamps, gate state)


def _policy() -> dict:
    """The proxy is long-lived: pick up policy edits within a few seconds, as the hooks do."""
    global _policy_at
    if time.monotonic() - _policy_at > _POLICY_TTL:
        policy._load.cache_clear()
        _policy_at = time.monotonic()
    return policy.load_policy()


def _stamp(sid: str) -> Tuple[Tuple[int, int], ...]:
    """What changes whenever the session's gate state could change (log, summary, lost-write marker)."""
    out = []
    for p in ledger._session_files(sid):
        try:
            st = p.stat()
            out.append((st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((0, -1))
    return tuple(out)


def _recent_states(minutes: float) -> Dict[str, dict]:
    """Recently active sessions, each as the hooks see it (`ledger.gate_state`).

    Summaries can hold tens of thousands of hashes; parsing all of them on every connection made
    each connection cost more the longer the sessions ran, so a session is re-read only when one
    of its files changed.
    """
    out: Dict[str, dict] = {}
    for sid in ledger.recent_sessions(minutes):
        key, stamp = str(ledger.ledger_path(sid)), _stamp(sid)
        cached = _states.get(key)
        if not cached or cached[0] != stamp:
            _states[key] = cached = (stamp, ledger.gate_state(sid))
        out[sid] = cached[1]
    for key in set(_states) - {str(ledger.ledger_path(sid)) for sid in out}:
        del _states[key]
    return out


def decide(host: str, port: int, url: Optional[str], kind: str) -> policy.Decision:
    pol: Optional[dict] = None
    try:
        pol = _policy()
        minutes = float((pol.get("egress") or {}).get("session_window_minutes", 240))
        d = effects.egress_decision(host, url, _recent_states(minutes), pol)
    except Exception as exc:  # fail closed: a broken policy or ledger blocks egress
        d = policy.Decision(policy.DENY, f"llm-bouncer: could not check this connection ({exc}).", ["egress", "error"])
    # Monitor mode (re-read with the policy): log what would be blocked and let it through. A host
    # you listed in always_deny stays blocked; a policy that cannot be loaded means enforce.
    mode = policy.mode(pol) if pol is not None else policy.mode({})
    if mode == "monitor" and d.action != policy.ALLOW and "always_deny" not in d.risk:
        _log(host, port, d, kind, mode)
        return policy.Decision(policy.ALLOW, risk=["egress", "monitor"])
    if d.action != policy.ALLOW or d.risk:
        _log(host, port, d, kind)
    return d


async def _authorize(host: str, port: int, url: Optional[str], kind: str) -> policy.Decision:
    d = decide(host, port, url, kind)
    if d.action == policy.ALLOW:
        reason = await _check_resolution(host, port)
        if reason:
            d = policy.Decision(policy.DENY, reason, ["egress", "local_address"])
            _log(host, port, d, kind)
    return d


def _local_refusal(host: str, addrs: List[str]) -> Optional[str]:
    """Refuse names that resolve to this machine or the cloud metadata range.

    Like Claude Code's built-in proxy: a hostname that resolves only to loopback or link-local
    addresses is a way to reach local services (DNS rebinding), and 169.254.169.254 serves cloud
    credentials. Names in egress.always_allow (localhost, 127.0.0.1 by default) are exempt.
    """
    import ipaddress

    ips = []
    for a in addrs:
        try:
            ips.append(ipaddress.ip_address(a.split("%")[0]))
        except ValueError:
            continue
    if any(ip.is_link_local for ip in ips):
        return f"llm-bouncer: {host} resolves to a link-local address (cloud metadata range)."
    if ips and all(ip.is_loopback or ip.is_unspecified for ip in ips):
        return f"llm-bouncer: {host} resolves to this machine; add it to egress.always_allow if that is intended."
    return None


async def _check_resolution(host: str, port: int) -> Optional[str]:
    pol = _policy()
    allow = (pol.get("egress") or {}).get("always_allow") or []
    if any(fnmatch.fnmatchcase(host.lower(), str(p).lower()) for p in allow) or os.environ.get("LLM_BOUNCER_UPSTREAM_PROXY"):
        return None  # exempt, or the upstream proxy resolves and applies its own rules
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None  # the connection attempt will fail on its own
    return _local_refusal(host, [i[4][0] for i in infos])


async def _open(host: str, port: int) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    up = os.environ.get("LLM_BOUNCER_UPSTREAM_PROXY")
    if not up:
        return await asyncio.wait_for(asyncio.open_connection(host, port), 30)
    u = urlparse(up)
    r, w = await asyncio.wait_for(asyncio.open_connection(u.hostname, u.port or 8080), 30)
    auth = ""
    if u.username:
        import base64
        from urllib.parse import unquote

        cred = base64.b64encode(f"{unquote(u.username)}:{unquote(u.password or '')}".encode()).decode()
        auth = f"Proxy-Authorization: Basic {cred}\r\n"
    w.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n".encode())
    await w.drain()
    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 30)
    if b" 200" not in head.split(b"\r\n", 1)[0]:
        w.close()
        raise OSError(f"upstream proxy refused {host}:{port}")
    return r, w


_RECHECK = 1.0  # seconds between re-checks of an open tunnel's decision


def _still_allowed(host: str, port: int, kind: str) -> bool:
    """Is a connection opened earlier still allowed now?

    A decision is not a property of the connection: it holds for the sessions' state at the time.
    A tunnel opened while every session was clean (or under a grant that has since expired) must
    not stay a way out once a session is tainted, so the client-to-server direction re-asks.
    """
    return decide(host, port, None, kind + "-recheck").action == policy.ALLOW


async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter, check=None) -> None:
    checked = time.monotonic()
    try:
        while True:
            data = await r.read(65536)
            if not data:
                break
            if check is not None and time.monotonic() - checked >= _RECHECK:
                if not check():
                    break
                checked = time.monotonic()
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.IncompleteReadError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def _splice(cr, cw, sr, sw, host: str, port: int, kind: str) -> None:
    """Relay both ways. Data going out is relayed only while the connection is still allowed;
    when it is not, both sides are closed."""
    async def out() -> None:
        await _pipe(cr, sw, lambda: _still_allowed(host, port, kind))
        for w in (cw, sw):
            try:
                w.close()
            except Exception:
                pass

    await asyncio.gather(out(), _pipe(sr, cw))


def _refusal(d: policy.Decision) -> bytes:
    body = (d.reason or "blocked by llm-bouncer").encode("utf-8", "replace") + b"\n"
    return (
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-LLM-Bouncer: blocked\r\n"
        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
    )


def _split_hostport(target: str, default: int) -> Tuple[str, int]:
    if target.startswith("["):  # [::1]:443
        host, _, rest = target[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default
    host, sep, port = target.rpartition(":")
    if sep and port.isdigit() and host:
        return host, int(port)
    return target, default


async def handle_http(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
    try:
        head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 30)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
        cw.close()
        return
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ", 2)
    except ValueError:
        cw.close()
        return
    if method.upper() == "GET" and urlparse(target).hostname == STATUS_HOST:
        body = json.dumps(identity()).encode()
        cw.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                 + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        await cw.drain()
        cw.close()
        return
    if method.upper() == "CONNECT":
        host, port = _split_hostport(target, 443)
        d = await _authorize(host, port, None, "connect")
        if d.action != policy.ALLOW:
            cw.write(_refusal(d))
            await cw.drain()
            cw.close()
            return
        try:
            sr, sw = await _open(host, port)
        except (OSError, asyncio.TimeoutError) as exc:
            cw.write(f"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\nX-LLM-Bouncer-Error: {type(exc).__name__}\r\n\r\n".encode())
            cw.close()
            return
        cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await cw.drain()
        await _splice(cr, cw, sr, sw, host, port, "connect")
        return
    # Plain HTTP with an absolute URL: the full URL is visible, so it is checked too.
    u = urlparse(target)
    if u.scheme != "http" or not u.hostname:
        cw.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        cw.close()
        return
    host, port = u.hostname, u.port or 80
    d = await _authorize(host, port, target, "http")
    if d.action != policy.ALLOW:
        cw.write(_refusal(d))
        await cw.drain()
        cw.close()
        return
    try:
        sr, sw = await _open(host, port)
    except (OSError, asyncio.TimeoutError):
        cw.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        cw.close()
        return
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    # One request per connection: a kept-alive connection could carry a second, unchecked URL.
    headers = [h for h in lines[1:] if h and not h.lower().startswith(("proxy-", "connection:", "keep-alive:"))]
    out = f"{method} {path} {version}\r\n" + "\r\n".join(headers + ["Connection: close"]) + "\r\n\r\n"
    sw.write(out.encode("latin-1"))
    await sw.drain()
    await _splice(cr, cw, sr, sw, host, port, "http")


async def handle_socks(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
    """SOCKS5, CONNECT only, no authentication."""
    try:
        ver, n = await cr.readexactly(2)
        await cr.readexactly(n)
        if ver != 5:
            cw.close()
            return
        cw.write(b"\x05\x00")
        await cw.drain()
        ver, cmd, _, atyp = await cr.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, await cr.readexactly(4))
        elif atyp == 3:
            ln = (await cr.readexactly(1))[0]
            host = (await cr.readexactly(ln)).decode("ascii", "replace")  # on the wire, names are ASCII (punycode)
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, await cr.readexactly(16))
        else:
            cw.close()
            return
        port = int.from_bytes(await cr.readexactly(2), "big")
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        cw.close()
        return
    fail = b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"  # "connection not allowed by ruleset"
    if cmd != 1:
        cw.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        cw.close()
        return
    d = await _authorize(host, port, None, "socks")
    if d.action != policy.ALLOW:
        cw.write(fail)
        await cw.drain()
        cw.close()
        return
    try:
        sr, sw = await _open(host, port)
    except (OSError, asyncio.TimeoutError):
        cw.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        cw.close()
        return
    cw.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    await cw.drain()
    await _splice(cr, cw, sr, sw, host, port, "socks")


async def serve(port: int, host: str = "127.0.0.1", ready: Optional[asyncio.Event] = None) -> None:
    http = await asyncio.start_server(handle_http, host, port, limit=MAX_HEAD)
    socks = await asyncio.start_server(handle_socks, host, port + 1)
    if ready is not None:
        ready.set()
    async with http, socks:
        await asyncio.gather(http.serve_forever(), socks.serve_forever())


def status(port: int) -> Optional[dict]:
    """Who listens on `port`: None if nobody, {} if something that is not llm-bouncer's proxy,
    else the proxy's identity(). "Something is listening" alone was taken to mean "our proxy, as
    configured now", so an upgrade or a different ledger folder never reached a running proxy."""
    data, connected = b"", False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
            connected = True
            c.settimeout(1.0)
            c.sendall(f"GET http://{STATUS_HOST}/ HTTP/1.1\r\nHost: {STATUS_HOST}\r\n\r\n".encode())
            while len(data) < 65536:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
    except ConnectionRefusedError:
        return None
    except OSError:
        if not connected:
            return None
        if not data:
            return {}  # something accepted the connection but did not answer like our proxy
    head, _, body = data.partition(b"\r\n\r\n")
    if head.startswith(b"HTTP/1.1 403") and b"X-LLM-Bouncer: blocked" in head or data == _LEGACY_502:
        # A proxy from before the status endpoint: it treated the request as plain HTTP.
        return {"name": "llm-bouncer", "version": "before 0.8.3", "pid": _listener_pid(port)}
    if not head.startswith(b"HTTP/1.1 200"):
        return {}
    try:
        info = json.loads(body.decode("utf-8"))
    except ValueError:
        return {}
    return info if isinstance(info, dict) and info.get("name") == "llm-bouncer" else {}


_LEGACY_502 = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"


def _listener_pid(port: int) -> Optional[int]:
    """The process listening on 127.0.0.1:`port`, if lsof can tell (macOS, most Linux)."""
    import subprocess

    try:
        out = subprocess.run(["lsof", "-nP", "-t", f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True,
                             timeout=2).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return None
    return int(out[0]) if out and out[0].isdigit() else None


def is_running(port: int) -> bool:
    return status(port) is not None


def stale(info: dict) -> List[str]:
    """How a running proxy differs from what this process would start; empty if it matches."""
    out = []
    if info.get("version") != __version__:
        out.append(f"version {info.get('version')} (installed: {__version__})")
    if info.get("ledger_dir") != str(ledger.ledger_dir()):
        out.append(f"ledger {info.get('ledger_dir')} (this session: {ledger.ledger_dir()})")
    return out


def _is_llm_bouncer_process(pid: int) -> bool:
    """Only ever stop a process that really runs llm-bouncer: the pid comes from whatever answered."""
    import subprocess

    try:
        cmd = subprocess.run(["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "llm_bouncer" in cmd or "llm-bouncer" in cmd


def stop(info: dict, port: int) -> bool:
    """Stop a stale proxy of ours and wait for its port to close. False if it could not be stopped."""
    import signal

    pid = info.get("pid")
    if not isinstance(pid, int) or pid == os.getpid() or not _is_llm_bouncer_process(pid):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False
    for _ in range(40):
        if status(port) is None:
            return True
        time.sleep(0.05)
    return False


def main(args: List[str]) -> int:
    port = int((policy.load_policy().get("egress") or {}).get("proxy_port", 18877))
    if "--port" in args:
        port = int(args[args.index("--port") + 1])
    print(f"llm-bouncer proxy: HTTP on 127.0.0.1:{port}, SOCKS5 on 127.0.0.1:{port + 1}", file=sys.stderr)
    try:
        asyncio.run(serve(port))
    except KeyboardInterrupt:
        pass
    return 0
