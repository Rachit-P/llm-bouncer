"""`llm-bouncer show SESSION_ID --html`: one session as a self-contained HTML page.

The page answers three questions at a glance: what did the agent read, when did the session become
tainted, and what did llm-bouncer stop afterwards. A strip across the top shows the whole session,
one column per event, coloured by the session's state at that moment; below it, the timeline lists
every event, with the untrusted text, hidden content and indicators folded under each one.

The page is built for reading attacker-written text safely:

* every string from the ledger is HTML-escaped, and nothing from it becomes a link, so an
  untrusted URL can be read and copied but not clicked by accident;
* invisible characters (zero-width, bidi controls, tag characters) are shown as visible
  ``⟨U+200B⟩`` markers instead of being rendered, so hidden instructions can be seen;
* a Content-Security-Policy allows inline styles only: no scripts, images, fonts or requests,
  so opening the page never contacts any host.
"""

from __future__ import annotations

import html
import re
import time
from typing import Dict, Iterable, List, Optional, Tuple

from . import messages, policy
from .textnorm import _FORMAT_CHARS

HINT_LIMIT = 600  # characters of an instruction-like sentence shown in full
REASON_LIMIT = 1200

CLEAN, TAINTED = "clean", "tainted"


# ---------------------------------------------------------------- text


def _visible(text: object, limit: Optional[int] = None) -> str:
    """Escape untrusted text for HTML, with invisible characters turned into visible markers."""
    s = str(text)
    cut = limit is not None and len(s) > limit
    if cut:
        s = s[:limit]
    out = []
    pos = 0
    for m in _FORMAT_CHARS.finditer(s):
        out.append(html.escape(s[pos:m.start()]))
        out.append(f'<span class="inv" title="invisible character">⟨U+{ord(m.group()):04X}⟩</span>')
        pos = m.end()
    out.append(html.escape(s[pos:]))
    text_ = "".join(out)
    # Other control characters (not newlines or tabs) as markers too.
    text_ = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", lambda m: f'<span class="inv">⟨U+{ord(m.group()):04X}⟩</span>', text_)
    return text_ + ('<span class="more">… (cut)</span>' if cut else "")


def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def _clock(ts: float, with_date: bool) -> str:
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S", time.localtime(ts))


# ---------------------------------------------------------------- events


def _kind(row: dict) -> str:
    if row.get("event") in ("review", "grant"):
        return str(row["event"])
    if "action" in row and "source_type" not in row:
        action = str(row.get("action") or "")
        if row.get("mode") == "monitor":
            return "monitor"
        return action if action in (policy.DENY, policy.ASK) else "decision"
    if row.get("source_type") == "user_typed":
        return "prompt"
    return "read"


def _taints(row: dict, taint_sources: set) -> bool:
    if "taints" in row:
        return bool(row["taints"])
    return row.get("source_type") in taint_sources


def _by_kind(targets: Iterable[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for t in targets:
        kind, sep, value = str(t).partition(":")
        if not sep or kind not in ("egress", "write", "mcp"):
            kind, value = "egress", str(t)
        out.setdefault(kind, []).append(value)
    return out


def walk(rows: List[dict], pol: dict) -> List[dict]:
    """Each row with the session's state after it, and whether it changed the state.

    Mirrors policy.session_status: tainting content taints the session, `review` clears it.
    """
    taint_sources = set(pol.get("taint_sources") or []) | {"unknown"}
    state, out = CLEAN, []
    for i, row in enumerate(rows):
        kind = _kind(row)
        change = None
        if kind == "read" and _taints(row, taint_sources):
            if state == CLEAN:
                change = TAINTED
            state = TAINTED
        elif kind == "review":
            if state == TAINTED:
                change = "reviewed"
            state = CLEAN
        out.append({"i": i, "row": row, "kind": kind, "state": state, "change": change,
                    "tainting": kind == "read" and _taints(row, taint_sources)})
    return out


def _title(ev: dict) -> Tuple[str, str, str]:
    """(badge, headline, plain-text summary for the strip tooltip) for one event."""
    row, kind = ev["row"], ev["kind"]
    if kind == "prompt":
        return "You", "You sent a prompt", "you sent a prompt"
    if kind == "review":
        return "Review", "You reviewed the session", "you reviewed the session"
    if kind == "grant":
        src = "from your prompt" if row.get("source") == "prompt" else "with llm-bouncer grant"
        n = len(row.get("grants") or [])
        what = "1 capability" if n == 1 else f"{n} capabilities"
        return "Grant", f"{what} granted {src}", f"{what} granted"
    if kind in (policy.DENY, policy.ASK, "monitor", "decision"):
        badge = {"deny": "Blocked", "ask": "Asked", "monitor": "Would stop", "decision": str(row.get("action"))}[kind]
        risk = row.get("risk") or []
        what = messages.risk_phrase(risk) if risk else "could not be checked"
        tool = str(row.get("tool_name") or "?")
        return badge, f"<code>{_e(tool)}</code> {_e(what)}", f"{badge.lower()}: {tool} {what}"
    src = messages.SOURCES.get(str(row.get("source_type")), str(row.get("source_type")))
    origin = str(row.get("origin") or "?")
    badge = "Untrusted" if ev["tainting"] else ("Read" if row.get("trust") != "trusted" else "Trusted")
    short = origin if len(origin) <= 90 else origin[:89] + "…"
    return badge, f"{_e(src)} <code>{_visible(short)}</code>", f"{src.lower()}: {short}"


def _details(ev: dict) -> str:
    row, kind = ev["row"], ev["kind"]
    parts: List[str] = []
    if kind == "grant":
        for k, values in _by_kind(row.get("grants") or []).items():
            parts.append(f'<div class="kv"><span>{_e(k)}</span><code>{_e(", ".join(values))}</code></div>')
    elif kind in (policy.DENY, policy.ASK, "monitor", "decision"):
        if row.get("echoes"):
            items = "".join(f"<li><code>{_visible(x, 300)}</code></li>" for x in row["echoes"])
            parts.append(f'<div class="sub">Copied from untrusted content</div><ul class="ind">{items}</ul>')
        if row.get("reason"):
            parts.append(f'<div class="sub">Reason given</div><p class="reason">{_visible(row["reason"], REASON_LIMIT)}</p>')
        if row.get("risk"):
            parts.append(f'<div class="kv"><span>risk codes</span><code>{_e(", ".join(row["risk"]))}</code></div>')
    elif kind == "read":
        meta = [f"{row.get('chars', 0):,} characters", str(row.get("trust") or "")]
        if row.get("tool_name"):
            meta.append(f"via {row['tool_name']}")
        if row.get("origin") and len(str(row["origin"])) > 90:
            parts.append(f'<div class="kv"><span>origin</span><code>{_visible(row["origin"], 2000)}</code></div>')
        parts.append(f'<div class="meta">{_e(" · ".join(m for m in meta if m))}</div>')
        flags = row.get("flags") or []
        if flags:
            names = ", ".join(messages.FLAGS.get(f, f) for f in flags)
            parts.append(f'<div class="kv warn"><span>hidden content</span>{_e(names)}</div>')
        for h in row.get("hints") or []:
            why = messages.HINTS.get(h.get("reason"), str(h.get("reason") or ""))
            parts.append(f'<div class="sub">Instruction-like sentence ({_e(why)}), shown as data</div>'
                         f'<pre class="untrusted">{_visible(h.get("text", ""), HINT_LIMIT)}</pre>')
        ind = row.get("indicators") or {}
        for key, label in (("urls", "URLs"), ("emails", "Email addresses"), ("commands", "Commands")):
            vals = ind.get(key) or []
            if vals:
                items = "".join(f"<li><code>{_visible(v, 300)}</code></li>" for v in vals[:20])
                more = f"<li class=\"more\">and {len(vals) - 20} more</li>" if len(vals) > 20 else ""
                parts.append(f'<div class="sub">{label} found in it</div><ul class="ind">{items}{more}</ul>')
        if row.get("sha256"):
            parts.append(f'<div class="meta">sha256 {_e(row["sha256"])}</div>')
    return "".join(parts)


# ---------------------------------------------------------------- page


def render(sid: str, rows: List[dict], status: str, pol: dict, dirty: bool = False,
           now: Optional[float] = None) -> str:
    """The whole HTML page for one session. `rows` are ledger and decision rows, in time order."""
    now = time.time() if now is None else now
    events = walk(rows, pol)
    stamps = [float(r.get("ts") or 0) for r in rows if r.get("ts")]
    first, last = (min(stamps), max(stamps)) if stamps else (0.0, 0.0)
    with_date = time.localtime(first)[:3] != time.localtime(last)[:3]

    reads = [e for e in events if e["kind"] == "read"]
    untrusted = [e for e in reads if e["tainting"]]
    denied = [e for e in events if e["kind"] == policy.DENY]
    asked = [e for e in events if e["kind"] == policy.ASK]
    would = [e for e in events if e["kind"] == "monitor"]
    first_taint = next((e for e in events if e["change"] == TAINTED), None)

    by_type: Dict[str, int] = {}
    for e in untrusted:
        t = str(e["row"].get("source_type"))
        by_type[t] = by_type.get(t, 0) + 1
    untrusted_detail = ", ".join(f"{messages.SOURCES.get(k, k).lower()} {v}" for k, v in by_type.items()) or "none"

    state_cls = "tainted" if status.startswith(policy.TAINTED) else ("reviewed" if status == "reviewed" else "clean")
    state_icon = {"tainted": "⚠", "reviewed": "✓", "clean": "✓"}[state_cls]

    # ------------------------------------------------------------ strip: one column per event
    cells = []
    for e in events:
        badge, _, tip = _title(e)
        mark = {"deny": "m-deny", "ask": "m-ask", "monitor": "m-ask", "read": "m-read" if e["tainting"] else "",
                "prompt": "m-you", "review": "m-you", "grant": "m-grant"}.get(e["kind"], "")
        when = _clock(float(e["row"].get("ts") or 0), with_date)
        cells.append(f'<a class="cell s-{e["state"]}" href="#e{e["i"]}" title="{_e(when + " · " + tip)}">'
                     f'<i class="{mark}"></i></a>')
    strip = "".join(cells)

    # ------------------------------------------------------------ timeline rows
    items = []
    for e in events:
        row = e["row"]
        if e["change"] == TAINTED:
            src = messages.SOURCES.get(str(row.get("source_type")), str(row.get("source_type"))).lower()
            items.append(f'<li class="divider d-tainted"><span>⚠ Session tainted here: it read untrusted {_e(src)} '
                         f'content. Risky actions now need your approval.</span></li>')
        elif e["change"] == "reviewed":
            items.append('<li class="divider d-clean"><span>✓ Reviewed: everything read so far is marked as checked.'
                         '</span></li>')
        badge, head, _ = _title(e)
        body = _details(e)
        turn = row.get("turn")
        when = _clock(float(row.get("ts") or 0), with_date)
        inner = (f'<span class="time">{_e(when)}</span>'
                 f'<span class="turn">{_e("turn " + str(turn)) if turn not in (None, "") else ""}</span>'
                 f'<span class="badge b-{_e(e["kind"])}{" b-untrusted" if e["tainting"] else ""}">{_e(badge)}</span>'
                 f'<span class="head">{head}</span>')
        cls = f'ev k-{e["kind"]} s-{e["state"]}' + (" tainting" if e["tainting"] else "")
        if body:
            items.append(f'<li id="e{e["i"]}" class="{cls}"><details><summary>{inner}</summary>'
                         f'<div class="body">{body}</div></details></li>')
        else:
            items.append(f'<li id="e{e["i"]}" class="{cls}"><div class="row">{inner}</div></li>')

    tainted_at = "never"
    if first_taint:
        t = first_taint["row"]
        tainted_at = f'turn {_e(t.get("turn", "?"))} · {_e(_clock(float(t.get("ts") or 0), with_date))}'

    notes = []
    if dirty:
        notes.append("Some ledger writes failed, so this session is treated as tainted even where the timeline "
                     "does not show why.")
    if status.startswith(policy.TAINTED) and not first_taint and not dirty:
        notes.append("llm-bouncer treats this session as tainted for a reason the ledger does not show "
                     "(for example, a deleted or unreadable ledger).")
    if would:
        notes.append(f"{messages.count(len(would), 'call')} would have been stopped; monitor mode only logged "
                     "them.")
    note_html = "".join(f'<p class="note">{_e(n)}</p>' for n in notes)

    span = messages.ago(now - last).replace(" ago", "") if last else "-"
    duration = messages.ago(last - first).replace(" ago", "") if last > first else "under 1s"

    return _PAGE.format(
        sid=_e(sid), state_cls=state_cls, state=_e(status), state_icon=state_icon,
        started=_e(_clock(first, True)), duration=_e(duration), last=_e(span),
        n_reads=len(reads), n_untrusted=len(untrusted), untrusted_detail=_e(untrusted_detail),
        tainted_at=tainted_at, n_denied=len(denied), n_asked=len(asked), n_events=len(events),
        strip=strip, items="\n".join(items), notes=note_html, css=_CSS,
        generated=_e(_clock(now, True)),
    )


_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#191919;--muted:#666;--line:#e7e7e7;--card:#f7f7f7;
--good:#0aac23;--warn:#fbb315;--serious:#f18a59;--crit:#dc3c3d;--you:#257de0;--grant:#7a5ae0;
--taint-bg:#fff4d6;--clean-bg:#e9f7ec;--inv:#b3261e}
@media (prefers-color-scheme:dark){:root{--bg:#191919;--fg:#efefef;--muted:#9c9c9c;--line:#303030;--card:#222;
--you:#338ced;--grant:#9a80ff;--taint-bg:#3a2f12;--clean-bg:#14301b;--inv:#ff8a80}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:28px 20px 60px}
code,pre{font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
h1{font-size:20px;margin:0 0 4px}h1 code{font-size:16px;color:var(--muted)}
.sub{font-size:12px;color:var(--muted);margin:10px 0 4px;text-transform:uppercase;letter-spacing:.04em}
.lede{color:var(--muted);margin:0 0 18px}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:13px;margin-left:8px;vertical-align:2px}
.pill.tainted{background:var(--warn);color:#0b0b0b}.pill.clean,.pill.reviewed{background:var(--good);color:#fff}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:18px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px}
.tile b{display:block;font-size:22px;font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);font-size:12.5px}
.tile.t-deny b{color:var(--crit)}.tile.t-ask b{color:var(--serious)}
.strip{display:flex;gap:2px;height:46px;margin:6px 0 4px;align-items:stretch;overflow-x:auto}
.cell{flex:1 1 0;min-width:3px;border-radius:4px;position:relative;display:block}
.cell.s-clean{background:var(--clean-bg)}.cell.s-tainted{background:var(--taint-bg)}
.cell:hover{outline:2px solid var(--fg)}
.cell i{position:absolute;left:0;right:0;bottom:0;height:10px;border-radius:0 0 4px 4px}
.m-deny{background:var(--crit);height:100%!important;border-radius:4px!important}
.m-ask{background:var(--serious);height:60%!important;border-radius:4px!important}
.m-read{background:var(--warn)}.m-you{background:var(--you)}.m-grant{background:var(--grant)}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:12px}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;font-size:12.5px;color:var(--muted);margin:10px 0 26px}
.legend span::before{content:"";display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px;background:var(--c)}
ol{list-style:none;margin:0;padding:0;border-left:2px solid var(--line);margin-left:6px}
li.ev{position:relative;margin:0 0 2px;padding-left:16px}
li.ev::before{content:"";position:absolute;left:-7px;top:13px;width:12px;height:12px;border-radius:50%;
background:var(--bg);border:2px solid var(--line)}
li.k-deny::before{background:var(--crit);border-color:var(--crit)}
li.k-ask::before,li.k-monitor::before{background:var(--serious);border-color:var(--serious)}
li.tainting::before{background:var(--warn);border-color:var(--warn)}
li.k-prompt::before,li.k-review::before{background:var(--you);border-color:var(--you)}
li.k-grant::before{background:var(--grant);border-color:var(--grant)}
li.ev:target>details>summary,li.ev:target>.row{outline:2px solid var(--you);border-radius:6px}
summary,.row{display:flex;gap:10px;align-items:baseline;padding:6px 8px;border-radius:6px;cursor:default;list-style:none}
summary{cursor:pointer}summary::-webkit-details-marker{display:none}
summary:hover{background:var(--card)}
summary::after{content:"▸";color:var(--muted);margin-left:auto}details[open]>summary::after{content:"▾"}
.time{color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.turn{color:var(--muted);font-size:12px;min-width:48px;white-space:nowrap}
.head{overflow-wrap:anywhere}
.badge{font-size:11.5px;font-weight:600;padding:1px 8px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.b-deny{background:var(--crit);border-color:var(--crit);color:#fff}
.b-ask,.b-monitor{background:var(--serious);border-color:var(--serious);color:#0b0b0b}
.b-untrusted{background:var(--warn);border-color:var(--warn);color:#0b0b0b}
.b-prompt,.b-review{color:var(--you);border-color:var(--you)}.b-grant{color:var(--grant);border-color:var(--grant)}
.body{margin:2px 0 10px 8px;padding:10px 14px;background:var(--card);border:1px solid var(--line);border-radius:8px}
.kv{display:flex;gap:10px;margin:4px 0}.kv span{color:var(--muted);min-width:110px}
.kv.warn{color:var(--crit)}
.meta{color:var(--muted);font-size:12.5px}
pre.untrusted{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:8px 10px;border-left:3px solid var(--warn);background:var(--bg);border-radius:4px}
p.reason{margin:0;overflow-wrap:anywhere}
ul.ind{margin:0;padding-left:18px}ul.ind code{overflow-wrap:anywhere}
.inv{color:var(--inv);font-weight:600;font-size:11px}
.more{color:var(--muted)}
li.divider{margin:10px 0 10px -8px}
li.divider span{display:inline-block;padding:5px 12px;border-radius:6px;font-weight:600;font-size:13px}
.d-tainted span{background:var(--warn);color:#0b0b0b}.d-clean span{background:var(--good);color:#fff}
.note{background:var(--card);border-left:3px solid var(--serious);padding:8px 12px;margin:8px 0;border-radius:4px}
footer{margin-top:40px;color:var(--muted);font-size:12px}
@media (forced-colors:active){.cell,.badge,li.ev::before{border:1px solid CanvasText}}
@media print{summary::after{display:none}details>.body{display:block}}
"""

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>llm-bouncer · session {sid}</title>
<style>{css}</style>
</head>
<body>
<main>
<h1>Session <code>{sid}</code><span class="pill {state_cls}">{state_icon} {state}</span></h1>
<p class="lede">Started {started} · ran for {duration} · last active {last} ago</p>
{notes}
<section class="tiles" aria-label="Summary">
<div class="tile"><b>{n_reads}</b><span>things read</span></div>
<div class="tile"><b>{n_untrusted}</b><span>untrusted ({untrusted_detail})</span></div>
<div class="tile"><b style="font-size:16px;line-height:33px">{tainted_at}</b><span>first tainted</span></div>
<div class="tile t-ask"><b>{n_asked}</b><span>asked you</span></div>
<div class="tile t-deny"><b>{n_denied}</b><span>blocked</span></div>
</section>
<div class="sub">The session at a glance: {n_events} events, oldest left</div>
<nav class="strip" aria-label="Session strip: one column per event; click one to jump to it">{strip}</nav>
<div class="axis"><span>start</span><span>now</span></div>
<div class="legend">
<span style="--c:var(--clean-bg)">clean</span><span style="--c:var(--taint-bg)">tainted</span>
<span style="--c:var(--warn)">untrusted content read</span><span style="--c:var(--serious)">asked you</span>
<span style="--c:var(--crit)">blocked</span><span style="--c:var(--you)">you</span><span style="--c:var(--grant)">grant</span>
</div>
<div class="sub">Timeline (click an event for what was read or why it was stopped)</div>
<ol class="timeline">
{items}
</ol>
<footer>Generated by llm-bouncer at {generated}. Untrusted text is shown as plain text: no links, scripts or requests;
invisible characters appear as ⟨U+…⟩.</footer>
</main>
</body>
</html>
"""
