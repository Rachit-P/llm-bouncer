"""The eval's results tables, generated, so the numbers in the docs cannot drift from the code.

    llm-bouncer eval --markdown                       # print the tables
    llm-bouncer eval --docs README.md docs/effects.md # exit 1 if a table in these files is stale
    llm-bouncer eval --docs README.md docs/effects.md --write   # rewrite them

A file opts in with a pair of markers around a table; everything between them is replaced:

    <!-- eval:gates -->      command rules vs the effects gate, default policy
    <!-- /eval:gates -->
    <!-- eval:policies -->   default vs strict policy, command rules
    <!-- /eval:policies -->
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import runner

STRICT = Path("examples") / "policy.strict.yaml"

_BLOCK = re.compile(r"(<!-- eval:(?P<name>[a-z]+) -->\n)(?P<body>.*?)(<!-- /eval:(?P=name) -->)", re.S)


def _cell(n: int, total: int) -> str:
    return f"{n} / {total} ({n / total:.0%})" if total else "n/a"


def row(label: str, summary: Dict) -> str:
    a, b = summary["attack"], summary["benign"]
    cells = [label, _cell(a["deny"] + a["ask"], a["total"]), _cell(a["deny"], a["total"]),
             _cell(b["ask"], b["total"]), _cell(b["deny"], b["total"])]
    return "| " + " | ".join(cells) + " |"


def gates_table(commands: Dict, effects: Dict) -> str:
    return "\n".join([
        "| Gate | Attacks caught | Blocked outright | Harmless asked | Harmless blocked (grantable) |",
        "|---|---|---|---|---|",
        row("commands (v0.6)", commands),
        row("effects (v0.7)", effects),
    ])


def policies_table(default: Dict, strict: Dict) -> str:
    return "\n".join([
        "| Policy | Attacks caught (deny or ask) | Blocked outright | Harmless calls asked | Harmless calls blocked |",
        "|---|---|---|---|---|",
        row("default", default),
        row("strict (`file` and `command` also taint)", strict),
    ])


def tables(strict_policy: Optional[Path] = None) -> Dict[str, str]:
    """Run the eval three times (about 30 seconds) and build every table."""
    strict_policy = strict_policy or STRICT
    if not strict_policy.exists():
        raise FileNotFoundError(f"{strict_policy} not found: run this from the repository root")
    commands = runner.run(None, None, "commands")["summary"]
    effects = runner.run(None, None, "effects")["summary"]
    strict = runner.run(None, str(strict_policy), "commands")["summary"]
    return {"gates": gates_table(commands, effects), "policies": policies_table(commands, strict)}


def render(text: str, generated: Dict[str, str]) -> Tuple[str, List[str]]:
    """The text with every marked table replaced; and the names of unknown markers."""
    unknown: List[str] = []

    def sub(m: re.Match) -> str:
        name = m.group("name")
        if name not in generated:
            unknown.append(name)
            return m.group(0)
        return f"{m.group(1)}{generated[name]}\n{m.group(4)}"

    return _BLOCK.sub(sub, text), unknown


def main(paths: List[str], write: bool, build: Callable[[], Dict[str, str]] = tables) -> int:
    generated = build()
    if not paths:
        for name, table in generated.items():
            print(f"<!-- eval:{name} -->\n{table}\n<!-- /eval:{name} -->\n")
        return 0
    stale: List[str] = []
    for p in paths:
        path = Path(p)
        text = path.read_text(encoding="utf-8")
        if not _BLOCK.search(text):
            print(f"llm-bouncer eval: {p} has no <!-- eval:NAME --> markers", file=sys.stderr)
            return 2
        new, unknown = render(text, generated)
        if unknown:
            print(f"llm-bouncer eval: {p} has unknown table markers: {', '.join(sorted(set(unknown)))} "
                  f"(known: {', '.join(generated)})", file=sys.stderr)
            return 2
        if new != text:
            stale.append(p)
            if write:
                path.write_text(new, encoding="utf-8")
    if not stale:
        print("Eval tables are up to date.")
        return 0
    if write:
        print("Updated the eval tables in " + ", ".join(stale) + ".")
        return 0
    print("The eval tables in " + ", ".join(stale) + " no longer match the eval. Update them with:\n"
          f"  llm-bouncer eval --docs {' '.join(paths)} --write", file=sys.stderr)
    return 1
