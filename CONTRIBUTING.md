# Contributing

## Language

Everything in the repository is English: code, comments, docs, commit messages, PRs, issues.

## Commits

- **Conventional Commits**: `type(scope): summary` in the imperative, ≤ 72 chars.
  - Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`, `build`.
  - Scopes: `keystore`, `wallet`, `guard`, `zenvoyd`, `x402`, `ipc`, `flow`, `sdk`, `mcp`, `demo`, `deploy`, `bench`, `deps`, `license`, or omit. Use the crate or directory name; `daemon` is retired in favor of `zenvoyd`.
- **Small and frequent**: one logical change per commit, committed as soon as it builds and its tests pass. Do not batch a phase into one commit.
- Body explains *why*, and cites evidence (txid, test name, benchmark file) when it makes a claim.
- **AI use**: AI-assisted commits carry a `Co-Authored-By:` trailer; see [AI use](#ai-use).

## Branches and PRs

- Branch names: `<type>/<slug>` (e.g. `feat/kill-switch`).
- Every PR fills in the checklist in [.github/pull_request_template.md](.github/pull_request_template.md).
- CI must be green (the `ci-ok` check: fmt, clippy `-D warnings`, tests, cargo-deny, SDKs, Docker). Pull requests run on Linux only; macOS and Windows run after the merge to `main`, weekly and on tags. A red macOS or Windows run on `main` is fixed before the next merge. See [CI](#ci).

## CI

[.github/workflows/ci.yml](.github/workflows/ci.yml) is shaped by cost (issue #42). The organization's included Actions minutes ran out in November 2026; macOS minutes bill at 10x and Windows at 2x.

- **Pull requests**: Linux only (test, lint, deny, SDK, Docker). A new push cancels the PR's previous run.
- **Push to `main`, `v*` tags, Mondays 03:23 UTC, manual dispatch**: adds `test (macos-latest)`, `test (windows-latest)` and `sdk (windows-latest)`. To test a PR on macOS or Windows before merging, run the workflow by hand on its branch (Actions, CI, "Run workflow").
- **Path filter** (`changes` job): a change that touches only `*.md`, `docs/`, `results/`, `LICENSE-*`, `.claude/` or `spikes/` skips every Rust job; a change limited to `sdk/` runs only the SDK job. Anything unclassified runs everything.
- **Required check**: `ci-ok` always reports and fails if any job failed or was cancelled. Branch protection on `main` is off (2026-11-19: `GET repos/deegalabs/zenvoy402/branches/main/protection` returns 404); if it is turned on, require `ci-ok` only.
- **Caches**: `Swatinem/rust-cache`, keyed on `rust-toolchain.toml`, the rustc version, `Cargo.lock` and the OS, saved from `main` only and restored by PRs. No npm or pip cache: the SDKs have no dependencies. The release workflow has no cache on purpose (two independent builds).
- **Actions** are pinned by full commit SHA with the tag as a comment. Bump them deliberately, in their own commit.
- **New jobs** (e.g. a fuzz job) take `needs: changes`, run only when `needs.changes.outputs.full == 'true'` (main, weekly, tags, manual) unless they are cheap, and join `ci-ok.needs`.

Billed minutes per run, measured from six successful runs on 2026-11-18 (three pull requests, three pushes to `main`: 44353995643, 44358208781, 44361190499, 44361389867, 44367099771, 44370474731). Each job's duration (`completedAt - startedAt` from `gh run view <id> --json jobs`) is rounded up to the whole minute, as GitHub bills it, and averaged. "Weighted" applies the 10x macOS and 2x Windows multipliers.

| Run | Before (raw / weighted) | After, cold cache (raw / weighted) |
|---|---|---|
| Pull request touching code | 53.3 / 109.5 | 31.2 / 31.2 |
| Pull request touching only docs | 53.3 / 109.5 | 2 / 2 |
| Push to `main` touching code | 53.3 / 109.5 | 55.3 / 111.5 |
| Push to `main` touching only docs | 53.3 / 109.5 | 2 / 2 |
| Weekly schedule | none | 55.3 / 111.5 |

Per job before (billed minutes per run): Linux test 11.0, Docker 11.8, lint 3.8, deny 1.5, SDK 1.0; Windows test 19.2 (x2), Windows SDK 1.0 (x2); macOS test 4.0 (x10). After adds the `changes` and `ci-ok` jobs, one billed minute each. The "after" figures use the measured uncached job times; how much the Rust cache cuts test, lint and the Windows and macOS tests is not measured yet. The Docker job builds the image without a layer cache and is the largest Linux job.

At November's pace (60 PR runs and 48 `main` runs from 1 to 19 November), pushes to `main` are now the largest cost: 48 x 111.5 weighted minutes against 60 x 31.2 for the PRs. If that is still too much, change one line in the `changes` job so pushes to `main` run Linux only and macOS and Windows run weekly, on tags and by hand: a code push to `main` then costs 31.2 weighted minutes.

## Decisions and follow-ups

- Architectural decisions: new ADR in [docs/adr/](docs/adr/) (copy the template). Never silently rewrite an accepted ADR; amend with a dated note or supersede.
- Anything deferred becomes a GitHub issue with a "Done when" section (labels: `dependencies`, `security`, `tech-debt`, `privacy`). No orphan TODOs.
- Claims about security, speed or privacy need evidence next to them: a test, a measurement in [results/](results/), or a txid in [docs/PROOF.md](docs/PROOF.md).

## AI use

The commit trailer follows the rule in the AGENTS.md files of librustzcash and zips (checked 2026-11-13). The PR-description statement and the exemption for issues and docs are this project's own.

- A commit prepared with the help of an AI tool **must** carry a `Co-Authored-By:` trailer naming the AI system and its version, e.g. `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; use the bare form `Co-Authored-By: Claude <noreply@anthropic.com>` only if the version is unknown. A commit written by hand carries none. Do not add a "Generated with …" line.
- Commits and pull requests carry no link to an AI session or conversation. A session can hold more than the change shows, and a link in the history cannot be withdrawn; the repository's tool configuration keeps session links off.
- The author of a commit is the person who directed and reviewed the work, under their own identity. Nobody commits under another person's name. The human author is solely responsible for the change; "the AI generated it" is not a justification in review.
- Pull requests state AI use in the description: the tool, the scope (what it wrote: code, tests, docs, the PR text), who reviewed it, and which automated reviews or audits were run.
- Issues, ADRs and docs carry no in-text marker; the commit trailer and this policy cover them. Public texts (posts, proposals) carry a standing statement of AI use and are signed by a person.
- History is not rewritten. Commits up to and including the one that introduced this rule carry no trailer, and most of them were prepared with AI assistance under the earlier rule.
