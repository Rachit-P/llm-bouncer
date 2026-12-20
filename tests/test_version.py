"""The version is written in four places; a release needs them to agree."""

import re
import subprocess
import tomllib
from pathlib import Path

import llm_bouncer
from llm_bouncer import hooks

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_matches_package_version():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert pyproject["project"]["version"] == llm_bouncer.__version__


def test_readme_status_line_names_the_current_version():
    status = re.search(r"\*\*Status: v([0-9][^*]*?)\.\*\*", (ROOT / "README.md").read_text())
    assert status, "README.md has no '**Status: vX.Y.Z.**' line"
    assert status.group(1) == llm_bouncer.__version__


def test_changelog_has_a_dated_section_for_the_current_version():
    changelog = (ROOT / "CHANGELOG.md").read_text()
    released = re.findall(r"^## \[([0-9][^\]]*)\] - \d{4}-\d{2}-\d{2}$", changelog, re.M)
    assert released and released[0] == llm_bouncer.__version__, "newest CHANGELOG.md section is not this version"
    assert f"[{llm_bouncer.__version__}]: " in changelog, "CHANGELOG.md is missing the link for this version"


def test_version_flag(capsys):
    for flag in ("--version", "-V"):
        assert hooks.main([flag]) == 0
        assert capsys.readouterr().out.strip() == f"llm-bouncer {llm_bouncer.__version__}"


def test_release_notes_extraction_matches_the_workflow():
    """Run the same awk the release workflow runs, so a CHANGELOG format change fails here, not at release time."""
    workflow = (ROOT / ".github/workflows/release.yml").read_text()
    script = re.search(r"awk -v v=\"\$version\" '\n(.*?)\n\s*' CHANGELOG.md", workflow, re.S)
    assert script, "release.yml no longer extracts notes with awk"
    notes = subprocess.run(
        ["awk", "-v", f"v={llm_bouncer.__version__}", script.group(1), str(ROOT / "CHANGELOG.md")],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "--version" in notes and "## [" not in notes
