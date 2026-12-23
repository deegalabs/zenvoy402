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
- CI must be green (the `ci-ok` check: fmt, clippy `-D warnings`, tests, cargo-deny, SDKs, Docker). Pull requests run on Linux only; macOS and Windows run only when the workflow is run by hand. Since 2026-12-06 nothing runs on pushes to `main`, tags or a schedule, so a macOS or Windows break shows only in a manual run. See [CI](#ci).

## CI

[.github/workflows/ci.yml](.github/workflows/ci.yml) is shaped by cost (issue #42). In November 2026 GitHub stopped starting jobs with the annotation "recent account payments have failed or your spending limit needs to be increased"; the organization had used its included Actions usage for the month.

- **Pull requests**: Linux only (test, lint, deny, SDK, Docker). A new push cancels the PR's previous run.
- **Manual dispatch** (the only other trigger since 2026-12-06; pushes to `main`, `v*` tags and the Monday schedule no longer run CI): adds `test (macos-latest)`, `test (windows-latest)` and `sdk (windows-latest)` and runs everything. A manual run is never cancelled or replaced while pending. To test a PR on macOS or Windows before merging, run the workflow by hand on its branch (Actions, CI, "Run workflow").
- **Path filter** (`changes` job, [.github/ci/changes.sh](.github/ci/changes.sh) and [.github/ci/classify.sh](.github/ci/classify.sh)): a change that touches only top-level `*.md` and `LICENSE-*` files, `docs/`, `results/`, `.claude/` or `spikes/` skips every Rust job; a change limited to `sdk/` (plus those docs) runs only the SDK job. Markdown anywhere else (`crates/`, `fuzz/`, `.github/`) and anything unclassified runs everything. Renames count under both paths (`git diff --no-renames`), so moving code into `docs/` or `spikes/` still runs the Rust jobs.
- **Required check**: `ci-ok` ([.github/ci/ci-ok.sh](.github/ci/ci-ok.sh)) always reports. It reads each job's gate from ci.yml and fails unless `changes` succeeded and every job ended exactly as its gate says: `success` when the `changes` outputs the gate names are all `true`, `skipped` otherwise. A new job needs no extra line there. Branch protection on `main` is off (2026-11-19: `GET repos/deegalabs/zenvoy402/branches/main/protection` returns 404); if it is turned on, require `ci-ok` only. Known gap: a docs-only push right after a red `main` run is green, because it is compared with the red push, not with the last green one. Read the run history, not only the latest run.
- **Caches**: `Swatinem/rust-cache`, keyed on `rust-toolchain.toml`, the rustc version, `Cargo.lock` and the OS, saved from `main` only (`save-if`, also in the nightly slow test; both scheduled workflows, slow tests and advisories, are switched off on GitHub, checked 2026-12-23) and restored by PRs; with no CI runs on `main`, only a manual run on `main` saves one. No npm or pip cache: the SDKs have no dependencies. The release workflow has no cache on purpose (two independent builds).
- **Actions** are pinned by full commit SHA with the tag as a comment. Bump them deliberately, in their own commit.
- **New-job rule** (the same text is in the header of ci.yml): every job other than `changes` and `ci-ok` has exactly `needs: changes` (no other dependency), one job-level gate of the form `if: needs.changes.outputs.<x> == 'true'` (optionally `&& ...` more of the same), no job-level `continue-on-error`, and an entry in the one-line `ci-ok.needs`. A job that costs more than a few minutes (e.g. `fuzz`, PR #90) uses `if: needs.changes.outputs.full == 'true' && needs.changes.outputs.rust == 'true'`, so it runs on manual runs only.
- **Workflow checks**: [.github/ci/check-workflows.sh](.github/ci/check-workflows.sh) runs in `changes` and enforces that rule. It also refuses an action not pinned by SHA with a `# vX.Y.Z` comment, `uses` written in any form other than `uses: ` or `- uses: `, local actions (`action.yml` under `.github/`) and non-YAML files under `.github/workflows/`, in `*.yml` and `*.yaml` workflows alike. It also refuses duplicate job keys, a second dependency next to `changes` (GitHub skips a job whose dependency was skipped, whatever its own gate says) and job-level `continue-on-error`. It refuses some valid forms it cannot read, with a readable error: a gate written `if: ${{ ... }}`, a comment containing `uses:`, a local reusable workflow, YAML anchors on job keys. Not covered: a separate workflow file that is pinned but ignores the `changes` gate. It guards against accidents, not against its author: a pull request can edit the check too.
- **Tests**: `.github/ci/test-*.sh` run in `changes` on every run: the classifier (20 cases, including renames), `changes.sh` (13 event and diff-base cases), the workflow checks (28 mutations, each expected to fail with a named error or to pass) and `ci-ok.sh` (23 result combinations, including a gated `fuzz` job). The last two run against the frozen [.github/ci/fixtures/ci.yml](.github/ci/fixtures/ci.yml), not the live file, so adding a job by the rule needs no test edit; the live ci.yml is checked by `check-workflows.sh`. Run them locally with `for t in .github/ci/test-*.sh; do bash "$t"; done`.

### Cost

Measured from six successful runs on 2026-11-18 (three pull requests, three pushes to `main`: 44353995643, 44358208781, 44361190499, 44361389867, 44367099771, 44370474731). Each job's duration (`completedAt - startedAt` from `gh run view <id> --json jobs`) is rounded up to the whole minute and averaged. Source for the rounding and the rates: GitHub's "Actions runner pricing" reference (docs.github.com/en/billing/reference/actions-runner-pricing, read 2026-11-19): "GitHub rounds the minutes and partial minutes each job uses up to the nearest whole minute"; Linux 2-core $0.006, Windows 2-core $0.010, macOS $0.062 per minute, which is 1 : 1.67 : 10.3. Assumption: "weighted" uses the 2x Windows and 10x macOS minute multipliers GitHub used to publish, which the current pages no longer name; the dollar column is the one to trust.

| Run | Before (raw min / weighted / USD) | After, uncached (raw min / weighted / USD) |
|---|---|---|
| Pull request touching code | 53.3 / 109.5 / $0.625 | 31.2 / 31.2 / $0.187 |
| Pull request touching only docs | 53.3 / 109.5 / $0.625 | 2 / 2 / $0.012 |
| Push to `main` touching code | 53.3 / 109.5 / $0.625 | 55.3 / 111.5 / $0.637 |
| Push to `main` touching only docs | 53.3 / 109.5 / $0.625 | 2 / 2 / $0.012 |
| Weekly schedule | none | 55.3 / 111.5 / $0.637 |

Per job before (billed minutes per run): Linux test 11.0, Docker 11.8, lint 3.8, deny 1.5, SDK 1.0; Windows test 19.2, Windows SDK 1.0; macOS test 4.0. "After" adds the `changes` and `ci-ok` jobs, one billed minute each, and uses the measured uncached job times; how much the Rust cache cuts test, lint and the Windows and macOS tests is not measured yet. The Docker job builds the image without a layer cache and is the largest Linux job.

Total over the 9 days with CI runs in November before this change (2026-11-11 to 2026-11-19 UTC: 57 PR runs, 48 pushes to `main`), counting every run as touching code, so an upper bound: before $65.6 (11,498 weighted minutes), after $41.2 (7,129), a cut of 37% (38% weighted). Docs-only changes and cache hits lower the "after" figure further. Pushes to `main` are 74% of what remains. Not in these figures: the two daily jobs (slow tests about 5 min, advisories about 2 min, Linux) and release runs (16 min, Linux).

A further cut was considered at the time and never applied; it was overtaken on 2026-12-06, when pushes to `main` stopped running CI at all: one line in [.github/ci/changes.sh](.github/ci/changes.sh) (`full=true` for push events) and its tests, so that pushes to `main` would run Linux only and macOS and Windows would run weekly, on tags and by hand. Over the same 9 days that would have given about $20.3 (105 x $0.187 plus one weekly run at $0.637), a cut of about 69%, at the price of catching a macOS or Windows break up to a week later.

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
