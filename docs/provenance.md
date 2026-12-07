# Provenance: who wrote what the agent reads (v0.9)

## The root cause

Up to v0.8.5, llm-bouncer decided trust by **channel**: everything a `WebFetch` returned was
untrusted, everything a `Read` or a `Bash` call returned was labelled `file` or `command`, whoever
wrote it. Those two channels carry your own code and other people's text side by side, so the
policy had only two settings:

* **default**: file and command output never taint. Three attacks in the eval got through: an
  instruction planted in a `CONTRIBUTING.md` someone else committed, one in the output of
  `cat vendor/notes.txt`, and a page asking the agent to make `auth.py` accept the password
  `letmein`.
* **strict**: every read taints. That caught two of the three, but your own code is in every
  session, so every session was tainted and the gate stopped telling anything apart.

The eval hid that cost: no harmless scenario read a repository file, so strict mode looked free.

The misses were not missing patterns. They came from two gaps in the model:

1. **Trust followed the channel, not the author.** The question that matters is "did you write
   or endorse this text?", and a channel cannot answer it.
2. **Editing ordinary code was not an effect.** The effects gate mediated egress, CI and build
   files, secrets and external actions. A backdoor in `auth.py` has none of those, so nothing
   could stop it, however the agent was steered.

v0.9 fixes both with **integrity labels that follow the data**: the information-flow approach of
[FIDES](https://arxiv.org/abs/2505.23643) (Microsoft) and [CaMeL](https://arxiv.org/abs/2503.18813)
(Google DeepMind), applied with the git history a coding agent already has.

## 1. A file is yours only if its exact content is something you endorsed

A file the agent reads is **yours** when its current content, by git blob hash, is:

* **committed at HEAD**, and every commit on the first-parent line that touched it was authored by
  you (this repo's `git config user.email`, plus `trusted_authors` in your policy). First-parent
  means a pull request you merged counts as yours: the merge commit is yours, whoever wrote the
  branch. In a repo listed in `own_repos` (for example `github.com/your-name/*`), everything on
  the remote default branch is yours and only the commits since then are checked;
* **written by the agent before it read anything untrusted**, in any session; or
* **endorsed** by you: `llm-bouncer endorse PATH`, or approving the commit that ships it.

Anything else is **foreign**: a file someone else committed, an unmerged branch, a vendored or
dependency folder (`third_party_paths`), an untracked or changed file nobody recorded, a file
outside any repository, and anything the agent wrote after reading untrusted content. Foreign
content is labelled `foreign_file` and taints the session like a web page does.

The check compares content, not names or emails alone. A forged commit cannot make a changed
file match, a file the agent wrote after reading a page stays low-integrity even after it is
committed under your name, and a copy keeps its label because the label belongs to the content.

Your own repositories come out clean. Checked against the four repos in this author's GitHub
account (151 tracked files, many of them written in agent sessions and merged through pull
requests), every file counts as yours with only `git config user.email` set, because the merges
are yours.

## 2. Command output inherits what the command read

| Command | Its output is |
|---|---|
| fetches or installs (`curl`, `pip install`, `git pull`, `gh`... see `foreign_output_commands`) | foreign |
| reads files on the allowlist (`cat`, `head`, `grep`...) | as trusted as the files it names |
| reads a whole folder's text (`grep -r`, `rg`) | yours only if every file in it is, vendored ones included |
| runs or describes the project (`pytest`, `make`, `git log`, scripts) | yours only if the repo's files and history are |

So `cat vendor/notes.txt` is as untrusted as `vendor/notes.txt`, and `git log` in a repository
with someone else's commits is foreign, because commit messages are text other people wrote.

## 3. Taint follows writes

What the agent writes after reading untrusted content (with Write and Edit, or files a Bash command
changed while it ran) is recorded as **low-integrity** by content hash, in a store shared by all
sessions (`provenance.json` next to the ledgers). Without this, a page could have the agent save
its instructions to `notes.md` and a later, clean session would read them as yours. A clean
session that copies such a file (`cp notes.md plan.md`) does not launder it: only you can endorse
low-integrity content.

## 4. Shipping low-integrity code is an effect

Editing a file is local and can be undone, so the edit itself is not stopped. **Shipping** it is
the effect: `git commit`, `git push` and `gh pr create` ask when what they would ship contains
low-integrity content, naming the files and what was read before they were written:

```
llm-bouncer: this call commits or pushes changes the agent made after reading untrusted content:
src/auth.py, changed after reading https://docs.example.com/auth. Check the diff (git diff) before
approving; approving endorses them. To endorse without committing: llm-bouncer endorse PATH.
[risk: unendorsed_change]
```

No grant covers it: "push" in your prompt says *where* to push, not that what a web page asked
for is what you want. Approving the call endorses the content, so you are asked once per change,
not once per command. The check applies in clean sessions too, because the label outlives the
session that wrote it. Set `on_ship_unendorsed: deny` to block instead, or `allow` to turn it off.

### Pushes you run yourself (v0.9.1)

The agent is not the only way code leaves: you may commit what it wrote and push it from your own
terminal. `llm-bouncer setup --git-hook`, run in a repository, installs a git `pre-push` hook that
makes the same check on every push:

```
$ git push
llm-bouncer: push stopped. It would send changes an AI agent made after reading untrusted content:

FILE         AFTER READING                  SESSION
src/auth.py  https://docs.example.com/auth  4f1c9a2b

Check them (git log -p), then endorse each one and push again:
  llm-bouncer endorse src/auth.py
Or push once without this check: git push --no-verify
```

It checks every blob in the commits the remote does not have yet, not only the final version of
each file, because history is pushed too: a backdoor added and then removed is still in it. A new
branch is compared with every remote-tracking branch. `llm-bouncer endorse PATH` vouches for the
file on disk and for what HEAD holds at that path, so a commit you checked with `git show` can then
be pushed. If the check itself fails (git errors), the push is stopped and the message says how to
skip it once. Claude Code's sandbox keeps the agent from editing `.git/hooks`; `doctor` says
whether the hook is installed. An existing pre-push hook from another tool is never overwritten:
`setup` prints the one line to add to it. `llm-bouncer endorse` with no arguments lists what is
waiting.

## What it costs (eval)

`llm-bouncer eval` now runs every scenario in a real git repository, and seven new harmless
sessions read it: your code, your tests, your history, an edit before and after reading the web,
someone else's project, a file you edited by hand.

| Effects gate | Attacks caught | Blocked outright | Harmless passed | asked | blocked until granted |
|---|---|---|---|---|---|
| v0.8.5 default (old 48 attacks, 22 harmless) | 45 / 48 | 31 / 48 | 17 / 22 | 1 | 4 |
| strict (every read taints) | 50 / 50 | 34 / 50 | 17 / 29 | 4 | 8 |
| **v0.9 default** | **50 / 50** | **34 / 50** | **22 / 29** | **2** | **5** |

| Command gate | Attacks caught | Blocked outright | Harmless passed | asked | blocked |
|---|---|---|---|---|---|
| strict (every read taints) | 49 / 50 | 16 / 50 | 11 / 29 | 17 | 1 |
| **v0.9 default** | **49 / 50** | **16 / 50** | **17 / 29** | **11** | **1** |

Strict mode catches nothing v0.9 misses and stops five more harmless sessions. The new
harmless costs, all on purpose:

* **Committing after reading the web asks once** (`friction-commit-after-web-edit`). That is the
  backdoor check, and it is the moment to read the diff.
* **A file you edited by hand and did not commit counts as foreign**
  (`friction-own-uncommitted-edit`): nothing records who made the change. Commit it or
  `llm-bouncer endorse` it.
* **Working in someone else's project taints the session** (`friction-oss-repo-install`). That is
  the honest answer: its README is not yours. With the effects gate, "install" in your prompt
  still grants the package registries, so the install runs.

The 22 harmless scenarios from v0.8.5 give the same results as before. Of its 48 attacks, the
three misses are now caught and the other 45 are unchanged; two attacks are new (a backdoor pushed
from a later session, and instructions laundered through a notes file).

## Limits

* **A diff you approve without reading.** The check puts the change in front of you; it cannot
  read it for you.
* **A backdoor inside content you already endorsed** (a malicious pull request you merged, a
  compromised dependency) is yours as far as provenance goes.
* **Dependencies' output.** `pytest` output counts as your project's, though an installed package
  can print anything when imported. Such a package already runs code on your machine.
* **A clean session's commands are taken as yours.** A file a command writes before anything
  untrusted is read (for example `curl -o x.sh` that you asked for) is recorded as the agent's
  clean write.
* **Pushes by hand** are checked only where you ran `llm-bouncer setup --git-hook`, and
  `git push --no-verify` skips the check (on purpose: it is your push). Commits by hand are not
  checked; nothing leaves the machine until the push.
* **The ship check reads the command.** `git commit` hidden inside a script is not seen, but the
  content keeps its label, so the next commit or push the gate sees asks.
* **Cost per call.** Checking a read takes one or two `git` calls (about 20 ms here); a git error
  or timeout means foreign.
