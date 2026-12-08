"""The package version is stated once for people (pyproject) and once for code (__version__)."""

import tomllib
from pathlib import Path

from llm_bouncer import __version__
from llm_bouncer.hooks import main

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_and_code_agree_on_the_version():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert meta["version"] == __version__


def test_version_flag(capsys):
    for flag in ("--version", "-V", "version"):
        assert main([flag]) == 0
        assert capsys.readouterr().out.strip() == f"llm-bouncer {__version__}"
