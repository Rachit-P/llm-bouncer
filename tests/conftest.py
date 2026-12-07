import pytest

from llm_bouncer import policy


@pytest.fixture(autouse=True)
def _private_home(tmp_path, monkeypatch):
    """Keep every test away from the real ~/.llm-bouncer (ledgers and personal policy)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LLM_BOUNCER_DIR", str(tmp_path / "ledger"))
    for k in ("LLM_BOUNCER_POLICY", "LLM_BOUNCER_MODE", "LLM_BOUNCER_FAIL_OPEN", "LLM_BOUNCER_RETENTION_DAYS",
              "LLM_BOUNCER_GATE", "LLM_BOUNCER_UPSTREAM_PROXY", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(k, raising=False)
    policy._load.cache_clear()
    yield
    policy._load.cache_clear()


class OwnRepo:
    """A git repository whose every commit is yours, so reading its files never taints (v0.9)."""

    def __init__(self, path):
        import subprocess

        self.path = path
        path.mkdir(parents=True)
        self._git = lambda *a: subprocess.run(["git", "-C", str(path), *a], check=True, capture_output=True,
                                             env={**__import__("os").environ, "GIT_AUTHOR_NAME": "You",
                                                  "GIT_AUTHOR_EMAIL": "you@example.com", "GIT_COMMITTER_NAME": "You",
                                                  "GIT_COMMITTER_EMAIL": "you@example.com"})
        self._git("init", "-q", "-b", "main")
        self._git("config", "user.email", "you@example.com")
        self._git("config", "user.name", "You")  # CI runners have no global git identity
        self.add({".gitkeep": ""})

    def add(self, files):
        for name, content in files.items():
            (self.path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.path / name).write_text(content)
        self._git("add", "-A")
        self._git("commit", "-q", "-m", "add")
        return [str(self.path / n) for n in files]

    def file(self, name, content="x = 1\n"):
        return self.add({name: content})[0]


@pytest.fixture
def own_repo(tmp_path):
    return OwnRepo(tmp_path / "own")
