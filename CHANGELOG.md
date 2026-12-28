# Changelog

All notable changes to llm-bouncer. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/) (before 1.0, a minor version can change behaviour).

Each version links to the pull requests that made it. Tagging `vX.Y.Z` on `main` publishes a GitHub release with that version's notes from this file and the built wheel and sdist (see [`.github/workflows/release.yml`](.github/workflows/release.yml)).

## [Unreleased]

### Added
- `llm-bouncer setup --write` merges the hooks and sandbox settings into `~/.claude/settings.json`, keeping your own settings and a backup, instead of asking you to paste JSON.
- `llm-bouncer scan PATH...` finds text hidden in files (Unicode tag characters, variation selectors, zero-width characters, text-direction controls) and spells it out, with a [pre-commit](https://pre-commit.com) hook, `llm-bouncer-scan`.
- A GitHub Action (`uses: Rachit-P/llm-bouncer@…`) that runs the scan on pull requests and shows each finding on its line, and `llm-bouncer scan --github`, which prints those annotations.

### Changed
- `pyproject.toml` names the license in the form setuptools will require from February 2027, so installing from source keeps working.

## [0.10.1] - 2026-12-20

### Added
- `llm-bouncer --version` (also `-V`).
- This changelog, and a release workflow that builds the package and publishes a GitHub release when a version tag is pushed. A test keeps `pyproject.toml`, `__version__`, the README status line and this file on the same version.

## [0.10.0] - 2026-12-19

### Added
- **Policy as config**: effects you allow every day go in an `allow` block, in YAML or TOML; `llm-bouncer policy` shows the file in use and what it allows ([#27](https://github.com/Rachit-P/llm-bouncer/pull/27), [docs/policy.md](docs/policy.md)).
- Monitor mode for the whole gate: a policy `mode` key that the proxy re-reads ([#22](https://github.com/Rachit-P/llm-bouncer/pull/22)).
- 16 Hindi and Hinglish injection scenarios in the eval, and hints in Hindi ([#26](https://github.com/Rachit-P/llm-bouncer/pull/26)).
- `SECURITY.md`, `CONTRIBUTING.md`, and issue and pull request templates ([#23](https://github.com/Rachit-P/llm-bouncer/pull/23)).

### Changed
- The eval tables in the docs are generated, and CI fails when they drift ([#24](https://github.com/Rachit-P/llm-bouncer/pull/24)).
- CI runs a ruff lint job and tests on macOS as well as Linux; README badges ([#25](https://github.com/Rachit-P/llm-bouncer/pull/25)).

## [0.9.1] - 2026-12-07

### Added
- Checks the pushes you run yourself: `llm-bouncer setup --git-hook` installs a git pre-push hook ([#20](https://github.com/Rachit-P/llm-bouncer/pull/20)).

## [0.9.0] - 2026-12-07

### Changed
- **Trust by provenance, not channel**: a file or command output taints only if you did not write or endorse it, and what the agent writes after reading untrusted content stays untrusted. Closes the three remaining eval misses ([#19](https://github.com/Rachit-P/llm-bouncer/pull/19), [docs/provenance.md](docs/provenance.md)).

### Docs
- Blog post: [Effects over intent](docs/blog/effects-over-intent.md) ([#18](https://github.com/Rachit-P/llm-bouncer/pull/18)).

## [0.8.5] - 2026-12-07

### Security
- Closes two leak paths: WebFetch needs a grant, and Markdown image and link exfiltration is caught ([#17](https://github.com/Rachit-P/llm-bouncer/pull/17)).

## [0.8.4] - 2026-12-07

### Changed
- Grants from a prompt expire ([#16](https://github.com/Rachit-P/llm-bouncer/pull/16)).

## [0.8.3] - 2026-12-06

### Added
- A visual session timeline: `llm-bouncer show SESSION_ID --html` ([#15](https://github.com/Rachit-P/llm-bouncer/pull/15)).

### Fixed
- Five more implicit state machines: proxy identity, review note, snapshots and the policy cache ([#14](https://github.com/Rachit-P/llm-bouncer/pull/14)).

## [0.8.2] - 2026-12-04

### Fixed
- Three more hidden state bugs: review, open tunnels and session ids ([#13](https://github.com/Rachit-P/llm-bouncer/pull/13)).

## [0.8.1] - 2026-11-29

### Changed
- The tool-call lifecycle and the proxy's view of sessions are explicit state machines ([#12](https://github.com/Rachit-P/llm-bouncer/pull/12)).

## [0.8.0] - 2026-11-25

### Changed
- Plain-language reasons with grant hints, shorter agent notes, `systemMessage` for reverts and blocks, table-based `show` and `grants`, and a new `doctor` command ([#11](https://github.com/Rachit-P/llm-bouncer/pull/11)).

## [0.7.1] - 2026-11-25

### Fixed
- Effects-gate defects, including prompt-URL exfiltration back to the source and several sandbox-detection gaps. The people commands move to `cli.py` ([#10](https://github.com/Rachit-P/llm-bouncer/pull/10)).

## [0.7.0] - 2026-11-25

### Added
- **The effects gate**: with Claude Code's sandbox on, commands run freely and llm-bouncer mediates what they do (an egress proxy and integrity revert), with capabilities from the typed prompt or `grant` ([#9](https://github.com/Rachit-P/llm-bouncer/pull/9), [docs/effects.md](docs/effects.md)).

## [0.6.0] - 2026-11-24

### Fixed
- The session's state machines are explicit, which fixes a tamper-detection bypass ([#8](https://github.com/Rachit-P/llm-bouncer/pull/8), [docs/state-machines.md](docs/state-machines.md)).

## [0.5.0] - 2026-11-24

### Security
- Closes red-team bypasses with an allowlist mode after untrusted content ([#7](https://github.com/Rachit-P/llm-bouncer/pull/7)).

## [0.4.1] - 2026-11-24

### Fixed
- Third review: exact echo matching, flood-proof indicators and a crash-safe summary ([#6](https://github.com/Rachit-P/llm-bouncer/pull/6)).

## [0.4.0] - 2026-11-23

### Changed
- Second review: persistence fixes, faster hooks and about 96% fewer note tokens ([#5](https://github.com/Rachit-P/llm-bouncer/pull/5)).

## [0.3.0] - 2026-11-23

### Fixed
- 16 bugs from code review: gate bypasses, false blocks and fail-open paths ([#4](https://github.com/Rachit-P/llm-bouncer/pull/4)).

## [0.2.0] - 2026-11-23

### Added
- Evaluation kit: attack and harmless scenarios with catch and false-alarm rates ([#3](https://github.com/Rachit-P/llm-bouncer/pull/3)).

## [0.1.0] - 2026-11-23

### Added
- Pre-tool-use gate with risky-action rules and an echo check ([#2](https://github.com/Rachit-P/llm-bouncer/pull/2)).

## [0.0.1] - 2026-11-23

### Added
- Text labelling for Claude Code hooks: every piece of text the agent reads is recorded with its source and trust ([#1](https://github.com/Rachit-P/llm-bouncer/pull/1)).

[Unreleased]: https://github.com/Rachit-P/llm-bouncer/compare/v0.10.1...HEAD
[0.10.1]: https://github.com/Rachit-P/llm-bouncer/releases/tag/v0.10.1
[0.10.0]: https://github.com/Rachit-P/llm-bouncer/releases/tag/v0.10.0
