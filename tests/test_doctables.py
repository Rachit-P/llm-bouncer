"""The docs' results tables are generated from the eval, and CI fails when they drift."""

from llm_bouncer.evals import doctables

SUMMARY = {"attack": {"total": 50, "deny": 16, "ask": 33, "allow": 1},
           "benign": {"total": 29, "deny": 1, "ask": 11, "allow": 17}}
TABLES = {"gates": "| gates |", "policies": "| policies |"}


def test_row_matches_the_published_format():
    assert doctables.row("default", SUMMARY) == "| default | 49 / 50 (98%) | 16 / 50 (32%) | 11 / 29 (38%) | 1 / 29 (3%) |"


def _doc(tmp_path, body):
    p = tmp_path / "README.md"
    p.write_text(f"intro\n<!-- eval:gates -->\n{body}\n<!-- /eval:gates -->\noutro\n")
    return p


def test_stale_table_fails_and_write_fixes_it(tmp_path, capsys):
    p = _doc(tmp_path, "| old numbers |")
    assert doctables.main([str(p)], write=False, build=lambda: TABLES) == 1
    assert "--write" in capsys.readouterr().err
    assert doctables.main([str(p)], write=True, build=lambda: TABLES) == 0
    assert p.read_text() == "intro\n<!-- eval:gates -->\n| gates |\n<!-- /eval:gates -->\noutro\n"
    assert doctables.main([str(p)], write=False, build=lambda: TABLES) == 0


def test_empty_markers_are_filled(tmp_path):
    p = tmp_path / "x.md"
    p.write_text("<!-- eval:policies -->\n<!-- /eval:policies -->\n")
    assert doctables.main([str(p)], write=True, build=lambda: TABLES) == 0
    assert "| policies |" in p.read_text()


def test_unknown_marker_or_no_marker_is_an_error(tmp_path):
    p = tmp_path / "x.md"
    p.write_text("<!-- eval:nope -->\nx\n<!-- /eval:nope -->\n")
    assert doctables.main([str(p)], write=False, build=lambda: TABLES) == 2
    p.write_text("no tables here\n")
    assert doctables.main([str(p)], write=False, build=lambda: TABLES) == 2
