"""Who wrote the text the agent reads: provenance for files and command output (v0.9).

Up to v0.8, trust was decided by *channel*: everything a `Read` or `Bash` call returned was
labelled `file` or `command`, whatever wrote it. Those channels carry your own code and other
people's text side by side, so the policy could only choose all (every read taints, which taints
every real session) or nothing (an instruction planted in CONTRIBUTING.md or a vendored file
steers the agent unseen). This module answers the question that matters instead: is this exact
text something you wrote or endorsed?

A file is **endorsed** (yours) when its exact content, by git blob hash, is:

* committed at HEAD of a git repo, and every commit on the first-parent line that touched it was
  authored by a trusted identity (this repo's `git config user.email`, plus `trusted_authors`).
  First-parent means a pull request you merged counts as yours: the merge commit is.
  In a repo listed in `own_repos`, commits already on the remote default branch are yours too,
  whoever wrote them; only commits since then are checked; or
* written by the agent while the session had read nothing untrusted (kept by hash in the
  provenance store); or
* endorsed by you with `llm-bouncer endorse PATH`.

Anything else is **foreign**: other people's commits, unmerged branches, vendored and dependency
folders (`third_party_paths`), untracked or changed files nobody recorded, files outside a repo,
and anything the agent wrote *after* reading untrusted content. That last rule makes taint follow
the data: a web page cannot launder its instructions through a `notes.md` the agent wrote for it,
in this session or a later one.

Command output inherits the provenance of what the command read:

* commands that fetch from the network or install packages (`foreign_output_commands`): foreign;
* read-only commands on the allowlist (`cat`, `grep`, `git log`...): the files and folders they
  name, or the repo they run in;
* anything else runs the project's own code: the provenance of the repo it runs in.

Everything here is deterministic: git plumbing, hashes and globs. Any doubt (a git error, a
timeout, a file that cannot be read) means foreign.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import ledger

OWN, FOREIGN = "own", "foreign"
LOW, ENDORSED = "low", "endorsed"

MAX_STORE = 20000  # blobs kept per kind in the provenance store (oldest dropped)
MAX_FILE = 8 << 20  # larger files are not hashed: foreign
GIT_TIMEOUT = 3
MAX_OPERANDS = 40

# Why a piece of content is foreign, in words (messages.py shows these).
WHY = {
    "own": "content you wrote or endorsed",
    "low": "written by the agent after it read untrusted content",
    "third_party_path": "a vendored or dependency folder",
    "outside_repo": "outside any git repository",
    "untracked": "an untracked file nobody recorded writing",
    "changed": "uncommitted changes nobody recorded making",
    "other_author": "committed by someone you have not listed as trusted",
    "unreadable": "a file that could not be checked",
    "network": "a command that fetches from the network or installs packages",
}


class Verdict:
    __slots__ = ("kind", "why", "path")

    def __init__(self, kind: str, why: str, path: str = "") -> None:
        self.kind, self.why, self.path = kind, why, path

    @property
    def own(self) -> bool:
        return self.kind == OWN

    def __repr__(self) -> str:
        return f"Verdict({self.kind!r}, {self.why!r}, {self.path!r})"


def blob_id(data: bytes) -> str:
    """git's blob hash, so a file can be compared with what is committed without running git."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def file_blob(path: Path) -> Optional[str]:
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            return None
        return blob_id(path.read_bytes())
    except OSError:
        return None


# ---------------------------------------------------------------- the store

def _store_path() -> Path:
    return ledger.ledger_dir() / "provenance.json"


def read_store() -> Dict[str, Dict[str, dict]]:
    try:
        data = json.loads(_store_path().read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {k: v if isinstance(v, dict) else {} for k, v in
                    ((LOW, data.get(LOW)), (ENDORSED, data.get(ENDORSED)))}
    except (OSError, ValueError):
        pass
    return {LOW: {}, ENDORSED: {}}


def record_blobs(kind: str, entries: Dict[str, dict], override: bool = False) -> None:
    """Remember blobs as low-integrity or endorsed. A blob is in one set at a time.

    Low-integrity wins over the agent's own clean writes: a clean session that copies a file the
    agent wrote after reading a web page (`cp notes.md plan.md`) must not launder it. Only you
    endorse it (`override`: `llm-bouncer endorse`, or approving the commit or push that ships it).
    """
    if not entries:
        return
    other = ENDORSED if kind == LOW else LOW
    with ledger._locked("_provenance"):
        store = read_store()
        for blob, info in entries.items():
            if kind == ENDORSED and blob in store[LOW] and not override:
                continue
            store[other].pop(blob, None)
            store[kind].pop(blob, None)
            store[kind][blob] = dict(info, ts=time.time())
        for k in (LOW, ENDORSED):
            if len(store[k]) > MAX_STORE:
                store[k] = dict(list(store[k].items())[-MAX_STORE:])
        ledger._ensure_dir()
        ledger._write_atomic(_store_path(), store)


# ---------------------------------------------------------------- git

def _git(cwd: Path, *args: str) -> Optional[str]:
    try:
        out = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=GIT_TIMEOUT,
                             env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def repo_root(path: Path) -> Optional[Path]:
    d = path if path.is_dir() else path.parent
    while not d.exists() and d != d.parent:
        d = d.parent
    out = _git(d, "rev-parse", "--show-toplevel")
    return Path(out.strip()).resolve() if out and out.strip() else None


def _remote_slugs(root: Path) -> List[str]:
    """`host/owner/repo` for each remote, e.g. github.com/Rachit-P/llm-bouncer."""
    slugs = []
    for line in (_git(root, "remote", "-v") or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        url = parts[1]
        m = re.match(r"^(?:[\w.+-]+@)?([^:/]+):(?!//)(.+)$", url)  # git@github.com:me/app.git
        if m and "://" not in url:
            host, path = m.group(1), m.group(2)
        else:
            from urllib.parse import urlparse
            u = urlparse(url)
            host, path = u.hostname or "", u.path
        slug = f"{host.lower()}/{path.strip('/')}"
        slug = slug[:-4] if slug.endswith(".git") else slug
        if host and slug not in slugs:
            slugs.append(slug)
    return slugs


def _owned(root: Path, pol: Dict[str, Any]) -> bool:
    pats = [str(p).lower() for p in pol.get("own_repos") or []]
    return bool(pats) and any(fnmatch.fnmatchcase(s.lower(), p) for s in _remote_slugs(root) for p in pats)


def _default_ref(root: Path) -> Optional[str]:
    """The remote default branch (origin/HEAD, else origin/main or origin/master)."""
    out = _git(root, "symbolic-ref", "-q", "refs/remotes/origin/HEAD")
    if out and out.strip():
        return out.strip()
    for ref in ("refs/remotes/origin/main", "refs/remotes/origin/master"):
        if _git(root, "rev-parse", "-q", "--verify", ref) is not None:
            return ref
    return None


def _trusted_authors(root: Path, pol: Dict[str, Any]) -> List[str]:
    pats = [str(p).lower() for p in pol.get("trusted_authors") or []]
    me = (_git(root, "config", "user.email") or "").strip().lower()
    return pats + ([me] if me else [])


def _authors_ok(root: Path, rng: str, rel: str, pol: Dict[str, Any]) -> bool:
    out = _git(root, "log", "--first-parent", "--format=%ae", rng, "--", rel)
    if out is None:
        return False
    trusted = _trusted_authors(root, pol)
    return all(any(fnmatch.fnmatchcase(a.lower(), p) for p in trusted) for a in out.split())


def _committed_ok(root: Path, rel: str, pol: Dict[str, Any]) -> bool:
    """Is what HEAD holds at `rel` (or under it, for a folder) endorsed by its history?"""
    if _owned(root, pol):
        base = _default_ref(root)
        if base:
            return _authors_ok(root, f"{base}..HEAD", rel, pol)
    return _authors_ok(root, "HEAD", rel, pol)


def third_party(rel: str, pol: Dict[str, Any]) -> bool:
    rel = rel.replace("\\", "/")
    return any(fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase("/" + rel, "*/" + p)
               for p in pol.get("third_party_paths") or [])


# ---------------------------------------------------------------- files

def file_provenance(path: str, cwd: Optional[str], pol: Dict[str, Any],
                    store: Optional[dict] = None) -> Verdict:
    """Is this file's current content yours (endorsed) or foreign?"""
    p = Path(os.path.expanduser(path))
    p = (p if p.is_absolute() else Path(cwd or ".") / p)
    try:
        p = p.resolve()
    except OSError:
        return Verdict(FOREIGN, "unreadable", path)
    if third_party(p.as_posix(), pol):
        return Verdict(FOREIGN, "third_party_path", path)
    blob = file_blob(p)
    if blob is None:
        return Verdict(FOREIGN, "unreadable", path)
    store = read_store() if store is None else store
    if blob in store[LOW]:
        return Verdict(FOREIGN, "low", path)
    if blob in store[ENDORSED]:
        return Verdict(OWN, "own", path)
    root = repo_root(p)
    if root is None:
        return Verdict(FOREIGN, "outside_repo", path)
    rel = p.relative_to(root).as_posix()
    if third_party(rel, pol):
        return Verdict(FOREIGN, "third_party_path", path)
    head = _git(root, "rev-parse", "-q", "--verify", f"HEAD:{rel}")
    if head is None:
        return Verdict(FOREIGN, "untracked", path)
    if head.strip() != blob:
        return Verdict(FOREIGN, "changed", path)
    return Verdict(OWN, "own", path) if _committed_ok(root, rel, pol) else Verdict(FOREIGN, "other_author", path)


def folder_provenance(path: str, cwd: Optional[str], pol: Dict[str, Any],
                      store: Optional[dict] = None, contents: bool = False) -> Verdict:
    """A command that works on a whole folder (grep -r, git log, pytest): is everything in it yours?

    `contents`: the command prints the files' text (grep -r, rg), so vendored files in the folder
    count. A command that runs or describes the code (pytest, make, git log) is judged by the
    project's own files; what dependencies print is a documented limit, as for installed packages.
    """
    p = Path(os.path.expanduser(path))
    p = (p if p.is_absolute() else Path(cwd or ".") / p)
    try:
        p = p.resolve()
    except OSError:
        return Verdict(FOREIGN, "unreadable", path)
    if third_party(p.as_posix() + "/", pol) or third_party(p.as_posix(), pol):
        return Verdict(FOREIGN, "third_party_path", path)
    root = repo_root(p)
    if root is None:
        return Verdict(FOREIGN, "outside_repo", path)
    rel = p.relative_to(root).as_posix() if p != root else "."
    if rel != "." and third_party(rel, pol):
        return Verdict(FOREIGN, "third_party_path", path)
    tracked = _git(root, "ls-files", "-z", "--", rel)
    if tracked is None:
        return Verdict(FOREIGN, "unreadable", path)
    if contents and any(third_party(f, pol) for f in tracked.split("\0") if f):
        return Verdict(FOREIGN, "third_party_path", path)
    if contents:  # plain grep -r also reads ignored folders such as node_modules
        for name in os.listdir(p) if p.is_dir() else []:
            if third_party(f"{rel}/{name}/" if rel != "." else f"{name}/", pol):
                return Verdict(FOREIGN, "third_party_path", path)
    status = _git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--", rel)
    if status is None:
        return Verdict(FOREIGN, "unreadable", path)
    store = read_store() if store is None else store
    for entry in status.split("\0"):
        if len(entry) < 4:
            continue
        f = entry[3:]
        v = file_provenance(str(root / f), None, pol, store)
        if v.why == "third_party_path" and not contents:
            continue
        if not v.own and v.why != "unreadable":  # a deleted file holds nothing to read
            return Verdict(FOREIGN, v.why, f)
    return Verdict(OWN, "own", path) if _committed_ok(root, rel, pol) else Verdict(FOREIGN, "other_author", path)


# ---------------------------------------------------------------- command output

_SEP = re.compile(r"\s*(?:&&|\|\||[;|&\n])\s*")
# Commands whose arguments are not files to read (output is the agent's own text or metadata).
_NO_READ = {"echo", "printf", "pwd", "which", "type", "date", "whoami", "true", "false", "test", "basename",
            "dirname", "realpath", "readlink", "ls", "tree", "du", "df", "stat", "file", "find"}
_GIT_NO_READ = {"status", "rev-parse", "branch", "remote", "tag", "add", "commit", "stash", "switch",
                "checkout", "restore", "ls-files"}


def command_provenance(command: str, cwd: Optional[str], pol: Dict[str, Any]) -> Verdict:
    """Where the output of a shell command came from (see the module docstring)."""
    from . import policy

    if policy._any(pol.get("foreign_output_commands"), command):
        return Verdict(FOREIGN, "network", "")
    store = read_store()
    here = cwd or os.getcwd()
    if not policy.bash_is_safe(command, pol):
        # Runs project code (a script, make, a build): its output is derived from the repo.
        return folder_provenance(here, None, pol, store)
    operands: List[str] = []
    whole_repo, whole_contents = False, False
    for seg in _SEP.split(command):
        try:
            words = shlex.split(seg)
        except ValueError:
            return Verdict(FOREIGN, "unreadable", "")
        if not words:
            continue
        first = words[0]
        if first == "git":
            sub = next((w for w in words[1:] if not w.startswith("-")), "")
            if sub in _GIT_NO_READ:
                continue
            whole_repo = True  # log, show, blame, diff, grep: commit messages and content
            continue
        if first in _NO_READ:
            continue  # names and sizes, not contents (find is checked for -exec by the allowlist)
        recursive = first in ("grep", "egrep", "fgrep") and any(re.match(r"^-[a-zA-Z]*[rR]", w) or w == "--recursive"
                                                                  for w in words[1:])
        args = [w for w in words[1:] if not w.startswith("-")]
        if first in ("grep", "egrep", "fgrep", "rg") and args:
            args = args[1:]  # the pattern
        named = [a for a in args if Path(here, os.path.expanduser(a)).exists()]
        if not named and (first == "rg" or recursive):
            whole_repo = whole_contents = True  # prints the text of every file it searches
        elif not named and first in ("pytest", "ruff", "mypy", "black", "isort", "eslint", "prettier", "tsc") \
                or first in ("python", "python3", "npm", "yarn", "pnpm", "go", "cargo"):
            whole_repo = True  # runs or checks the project's code
        operands += named
    if len(operands) > MAX_OPERANDS:
        whole_repo, operands = True, []
    for path in operands:
        full = Path(here, os.path.expanduser(path))
        v = (folder_provenance(str(full), None, pol, store, contents=True) if full.is_dir()
             else file_provenance(str(full), None, pol, store))
        if not v.own:
            return v
    if whole_repo:
        return folder_provenance(here, None, pol, store, contents=whole_contents)
    return Verdict(OWN, "own", "")


def grep_provenance(tool_input: Any, response_text: str, cwd: Optional[str], pol: Dict[str, Any]) -> Verdict:
    """The Grep tool: the files whose lines it returned, or the folder it searched."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    where = str(ti.get("path") or cwd or ".")
    mode = str(ti.get("output_mode") or "files_with_matches")
    if mode == "files_with_matches":
        return Verdict(OWN, "own", "")  # file names only
    full = Path(os.path.expanduser(where))
    full = full if full.is_absolute() else Path(cwd or ".") / full
    if full.is_file():
        return file_provenance(str(full), None, pol)
    store = read_store()
    seen = []
    for line in response_text.splitlines()[:2000]:
        m = re.match(r"^(.+?)[:-]\d+[:-]", line) or re.match(r"^(.+?):", line)
        if m and m.group(1) not in seen:
            seen.append(m.group(1))
    seen = [s for s in seen if Path(full, s).is_file() or Path(s).is_file()][:MAX_OPERANDS]
    if not seen:
        return folder_provenance(str(full), None, pol, store, contents=True)
    for s in seen:
        v = file_provenance(s if Path(s).is_absolute() else str(Path(full, s)), None, pol, store)
        if not v.own:
            return v
    return Verdict(OWN, "own", "")


# ---------------------------------------------------------------- what is about to ship

def unendorsed_changes(command: str, cwd: Optional[str], pol: Dict[str, Any]) -> List[dict]:
    """Low-integrity content a `git commit` or `git push` (or `gh pr create`) would ship.

    commit: what is staged, plus tracked changes for `-a`/`--all`. push and PR: files that differ
    from the upstream (or the remote default branch) at HEAD. Returns the store entries
    ({"path", "from", "session"}) of low-integrity blobs among them.
    """
    store = read_store()
    if not store[LOW]:
        return []
    root = repo_root(Path(cwd or os.getcwd()))
    if root is None:
        return []
    found: Dict[str, dict] = {}

    def check(rel: str, blob: Optional[str]) -> None:
        if blob and blob in store[LOW] and blob not in found:
            found[blob] = dict(store[LOW][blob], path=rel, blob=blob)

    if re.search(r"\bgit\b[^|;&\n]*\scommit\b", command):
        staged = _git(root, "diff", "--cached", "--name-only", "-z") or ""
        names = [n for n in staged.split("\0") if n]
        if re.search(r"\scommit\b[^|;&\n]*\s(-[a-zA-Z]*a[a-zA-Z]*|--all)\b", command):
            names += [n for n in (_git(root, "diff", "--name-only", "-z") or "").split("\0") if n]
        for rel in names:
            check(rel, file_blob(root / rel))
            idx = _git(root, "rev-parse", "-q", "--verify", f":{rel}")
            check(rel, idx.strip() if idx else None)
    if re.search(r"\bgit\b[^|;&\n]*\spush\b|\bgh\s+pr\s+create\b", command):
        base = None
        up = _git(root, "rev-parse", "-q", "--verify", "@{upstream}")
        base = up.strip() if up else _default_ref(root)
        rng = [f"{base}...HEAD"] if base else ["HEAD"]
        names = _git(root, "diff", "--name-only", "-z", *rng) if base else _git(root, "ls-files", "-z")
        for rel in (names or "").split("\0"):
            if rel:
                head = _git(root, "rev-parse", "-q", "--verify", f"HEAD:{rel}")
                check(rel, head.strip() if head else None)
    return list(found.values())


def endorse_paths(paths: Iterable[str], cwd: Optional[str]) -> List[str]:
    """`llm-bouncer endorse`: you checked these files; their content is yours.

    Both what is on disk and what HEAD holds at that path, so a change you committed by hand and
    checked with `git show` can then be pushed.
    """
    entries, done = {}, []
    for path in paths:
        p = Path(os.path.expanduser(path))
        p = p if p.is_absolute() else Path(cwd or ".") / p
        files = [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else [p]
        for f in files:
            blobs = [file_blob(f)]
            root = repo_root(f)
            if root is not None:
                head = _git(root, "rev-parse", "-q", "--verify", f"HEAD:{f.resolve().relative_to(root).as_posix()}")
                blobs.append(head.strip() if head else None)
            for blob in filter(None, blobs):
                entries[blob] = {"path": str(f), "from": "endorsed by you"}
            if any(blobs):
                done.append(str(f))
    record_blobs(ENDORSED, entries, override=True)
    return done


# ---------------------------------------------------------------- your own pushes (git pre-push hook)

_ZERO = re.compile(r"^0+$")


def unendorsed_in_push(root: Path, updates: Iterable[Tuple[str, str, str, str]]) -> List[dict]:
    """Low-integrity content in what a `git push` sends, for the git pre-push hook.

    `updates` are the lines git gives the hook: (local ref, local sha, remote ref, remote sha).
    Every blob in the pushed commits that the remote does not have yet is checked, intermediate
    versions included: history is pushed too. A new branch is compared with every remote-tracking
    branch. Returns store entries ({"path", "from", "session", "blob"}).
    """
    store = read_store()
    if not store[LOW]:
        return []
    found: Dict[str, dict] = {}
    for _local_ref, local_sha, _remote_ref, remote_sha in updates:
        if _ZERO.match(local_sha):
            continue  # deleting a remote branch sends nothing
        known = not _ZERO.match(remote_sha) and _git(root, "cat-file", "-e", f"{remote_sha}^{{commit}}") is not None
        rng = [local_sha, "--not", remote_sha] if known else [local_sha, "--not", "--remotes"]
        out = _git(root, "rev-list", "--objects", *rng)
        if out is None:
            raise RuntimeError(f"git rev-list failed for {local_sha}")
        for line in out.splitlines():
            sha, _, path = line.partition(" ")
            if sha in store[LOW] and sha not in found:
                found[sha] = dict(store[LOW][sha], path=path or store[LOW][sha].get("path", "?"), blob=sha)
    return list(found.values())


def hooks_dir(root: Path) -> Optional[Path]:
    """Where git looks for this repo's hooks (core.hooksPath if set)."""
    custom = (_git(root, "config", "core.hooksPath") or "").strip()
    if custom:
        p = Path(os.path.expanduser(custom))
        return p if p.is_absolute() else root / p
    out = _git(root, "rev-parse", "--git-path", "hooks")
    if not out or not out.strip():
        return None
    p = Path(out.strip())
    return p if p.is_absolute() else root / p


# ---------------------------------------------------------------- what the agent writes

_PURE = {"ls", "pwd", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "echo", "printf", "which", "type",
         "file", "stat", "du", "df", "tree", "sort", "uniq", "cut", "tr", "diff", "cmp", "date", "whoami", "basename",
         "dirname", "realpath", "readlink", "jq", "true", "false", "test"}
_GIT_PURE = {"status", "diff", "log", "show", "rev-parse", "ls-files", "blame", "describe", "shortlog", "grep"}


def writes_nothing(command: str, pol: Dict[str, Any]) -> bool:
    """A read-only command on the allowlist: no need to look for files it changed."""
    from . import policy

    if not policy.bash_is_safe(command, pol):
        return False
    for seg in _SEP.split(command):
        words = seg.split()
        if not words:
            continue
        if words[0] == "git":
            if next((w for w in words[1:] if not w.startswith("-")), "") not in _GIT_PURE:
                return False
        elif words[0] not in _PURE:
            return False
    return True


def changed_files(cwd: Optional[str], since: float, limit: int = 500) -> List[Path]:
    """Files in the repo that changed (tracked or untracked, not ignored) since `since`."""
    root = repo_root(Path(cwd or os.getcwd()))
    if root is None:
        return []
    status = _git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    out: List[Path] = []
    for entry in (status or "").split("\0"):
        if len(entry) < 4:
            continue
        p = root / entry[3:]
        try:
            if p.is_file() and p.stat().st_mtime >= since - 1:
                out.append(p)
        except OSError:
            continue
        if len(out) >= limit:
            break
    return out


def record_written(paths: Iterable[Path], low: bool, source: str, session_id: str) -> None:
    """What the agent wrote: low-integrity if it had read untrusted content, else endorsed."""
    entries = {}
    for p in paths:
        blob = file_blob(p)
        if blob:
            entries[blob] = {"path": str(p), "from": source, "session": session_id}
    record_blobs(LOW if low else ENDORSED, entries)
