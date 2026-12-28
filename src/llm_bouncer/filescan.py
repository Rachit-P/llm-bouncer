"""`llm-bouncer scan`: find text hidden from people in files, before an agent reads them.

Two kinds of finding:

* **hidden** (exact): invisible characters with no ordinary use where they appear. These fail the
  scan. Emoji sequences, flags, joiners in scripts that need them (Hindi, Persian...) and
  direction marks beside right-to-left text are ordinary use and are not reported.
* **hint** (heuristic, may be wrong): an HTML comment, which a rendered page does not show, that
  reads like instructions for an AI. Shown, and fails the scan only with --strict. The same words
  in plain sight are not reported: a person can read those.
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Iterator, List, NamedTuple, Optional, Tuple

from .scan import find_hints
from .textnorm import one_line

_JOINERS = "\u200b\u200c\u200d"
_MARKS = "\u200e\u200f\u061c"
_TAG_RANGE = "\U000e0000-\U000e007f"
_INVISIBLE_RUN = re.compile(f"[{_JOINERS}{_MARKS}\u00ad\u2060\ufeff\u202a-\u202e\u2066-\u2069{_TAG_RANGE}]+")
# One selector after a character picks its glyph (an emoji or text style). Two in a row do nothing,
# except carry bytes.
_SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")
# The only emoji flags built from tag characters: England, Scotland, Wales.
_FLAG_TAGS = {"".join(chr(0xE0000 + ord(c)) for c in name) + "\U000e007f" for name in ("gbeng", "gbsct", "gbwls")}


class Finding(NamedTuple):
    line: int
    column: int
    kind: str  # "hidden" | "hint"
    what: str
    text: str  # what it spells or says; made safe to print


def _is_ordinary(text: str, start: int, run: str) -> bool:
    before = text[start - 1] if start else ""
    if run == "\ufeff" and start == 0:
        return True  # byte order mark
    if before == "\U0001f3f4" and run in _FLAG_TAGS:
        return True
    if len(run) > 1 or not before:
        return False
    after = text[start + 1:start + 2]
    if run in _JOINERS:
        if ord(before) >= 0x590 and unicodedata.category(before)[0] in "LM":
            return True  # Indic, Arabic, Thai, Khmer... need joiners or invisible breaks
        return run == "\u200d" and after > "\x7f" and (before == "\ufe0f" or unicodedata.category(before) in ("So", "Sk"))
    if run in _MARKS:
        line = text[text.rfind("\n", 0, start) + 1:].split("\n", 1)[0]
        return any(unicodedata.bidirectional(c) in ("R", "AL") for c in line if c not in _MARKS)
    return False


def _spelled(run: str) -> str:
    """The text a run of invisible characters carries, if it uses a known encoding."""
    if any("\U000e0020" <= c <= "\U000e007e" for c in run):
        return "".join(chr(ord(c) - 0xE0000) for c in run if "\U000e0020" <= c <= "\U000e007e")
    if _SELECTOR_RUN.fullmatch(run):
        data = bytes(ord(c) - 0xFE00 if c <= "\ufe0f" else ord(c) - 0xE0100 + 16 for c in run)
        return data.decode("utf-8", "replace")
    return ""


def _name(run: str) -> str:
    if _SELECTOR_RUN.fullmatch(run):
        kind = "variation selector"
    elif any("\U000e0000" <= c <= "\U000e007f" for c in run):
        kind = "Unicode tag character"
    elif re.search("[\u202a-\u202e\u2066-\u2069]", run):
        kind = "text-direction control"
    else:
        kind = "invisible character"
    codes = list(dict.fromkeys(f"U+{ord(c):04X}" for c in run))
    listed = ", ".join(codes[:3]) + (", …" if len(codes) > 3 else "")
    return f"{len(run)} {kind}{'s' if len(run) > 1 else ''} ({listed})"


def scan_file_text(text: str) -> List[Finding]:
    found: List[Tuple[int, str, str, str]] = []
    if not text.isascii():
        for m in _INVISIBLE_RUN.finditer(text):
            if not _is_ordinary(text, m.start(), m.group()):
                found.append((m.start(), "hidden", _name(m.group()), _spelled(m.group())))
        for m in _SELECTOR_RUN.finditer(text):
            found.append((m.start(), "hidden", _name(m.group()), _spelled(m.group())))
    for start, end in _comments(text):
        for hint in find_hints(text[start:end]):
            found.append((start + hint["start"], "hint", "instruction-like text in an HTML comment", hint["text"]))
    found.sort(key=lambda f: f[0])
    out = []
    line, last = 1, 0
    for pos, kind, what, said in found:
        line += text.count("\n", last, pos)
        last = pos
        out.append(Finding(line, pos - text.rfind("\n", 0, pos), kind, what, one_line(said)))
    return out


def _comments(text: str) -> Iterator[Tuple[int, int]]:
    """Where the inside of each HTML comment starts and ends."""
    # str.find, not a regex: linear even on thousands of unclosed "<!--".
    start = text.find("<!--")
    while start != -1 and (end := text.find("-->", start + 4)) != -1:
        yield start + 4, end
        start = text.find("<!--", end + 3)


def _files(path: Path) -> Iterator[Path]:
    """`path`, or the files under it: what git tracks or would add, or everything outside a repo."""
    if not path.is_dir():
        yield path
        return
    listed = subprocess.run(
        ["git", "-C", str(path), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True, check=False,
    )
    if listed.returncode == 0:
        names = sorted(set(listed.stdout.decode("utf-8", "surrogateescape").split("\0")) - {""})
        candidates = [path / name for name in names]
    else:
        candidates = sorted(p for p in path.rglob("*") if ".git" not in p.parts)
    yield from (p for p in candidates if p.is_file() and not p.is_symlink())


def _read(path: Optional[Path]) -> Optional[str]:
    """The text of a file (None: stdin), or None if it is binary."""
    data = sys.stdin.buffer.read() if path is None else path.read_bytes()
    return None if b"\0" in data else data.decode("utf-8", "replace")


def _safe(name: str) -> str:
    """A file name is untrusted too: no control characters, escapes or lone surrogates in the terminal."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in name)


def _annotation(name: str, f: Finding, strict: bool) -> str:
    """A GitHub Actions workflow command that shows the finding on its line in the pull request."""
    def escaped(value: str) -> str:
        return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    level = "error" if f.kind == "hidden" or strict else "warning"
    file = escaped(name).replace(":", "%3A").replace(",", "%2C")
    message = f.what + (f': "{f.text}"' if f.text else "")
    return f"::{level} file={file},line={f.line},col={f.column},title=llm-bouncer scan::{escaped(message)}"


def main(args: List[str]) -> int:
    as_json, strict, github = "--json" in args, "--strict" in args, "--github" in args
    paths = [a for a in args if a not in ("--json", "--strict", "--github")]
    if not paths or (as_json and github) or any(p.startswith("-") and p != "-" for p in paths):
        print("usage: llm-bouncer scan [--strict] [--json | --github] PATH...  (- reads stdin)", file=sys.stderr)
        return 2
    # The report quotes file names and hidden text, and the Actions runner obeys commands it finds
    # in a step's output ("##[...]" even mid-line). Turn them off until the report is printed; the
    # token that turns them back on is random so that no file can contain it.
    resume = secrets.token_hex(16)
    if github:
        print(f"::stop-commands::{resume}", flush=True)

    rows, binary, scanned, unreadable = [], [], 0, False
    for given in paths:
        for path in [None] if given == "-" else _files(Path(given)):
            name = _safe("<stdin>" if path is None else str(path))
            try:
                text = _read(path)
            except OSError as exc:
                print(f"llm-bouncer: cannot read {name}: {exc.strerror}", file=sys.stderr)
                unreadable = True
                continue
            if text is None:
                binary.append(name)
                continue
            scanned += 1
            rows += [(name, f) for f in scan_file_text(text)]

    hidden = sum(f.kind == "hidden" for _, f in rows)
    hints = len(rows) - hidden
    if as_json:
        print(json.dumps({"files": scanned, "skipped_binary": binary,
                          "findings": [{"file": name, **f._asdict()} for name, f in rows]}, indent=2))
    else:
        for name, f in rows:
            mark = "✗" if f.kind == "hidden" else "?"
            print(f"{mark} {name}:{f.line}:{f.column}: {f.what}" + (f': "{f.text}"' if f.text else ""))
        if binary:
            print(f"Not scanned, binary: {', '.join(binary[:5])}" + (f" and {len(binary) - 5} more" if len(binary) > 5 else ""))
        print(f"{scanned} file{'' if scanned == 1 else 's'} scanned: {hidden} hidden (✗), "
              f"{hints} instruction-like (?, a guess: read {'it' if hints == 1 else 'them'})." if rows else
              f"{scanned} file{'' if scanned == 1 else 's'} scanned: nothing hidden found.")
    if github:
        print(f"::{resume}::")
        for name, f in rows:
            print(_annotation(name, f, strict))
    if unreadable:
        return 2  # a file nobody looked at must not read as a pass
    return 1 if hidden or (strict and hints) else 0
