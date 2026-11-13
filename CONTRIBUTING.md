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
- CI must be green on Linux, macOS and Windows (fmt, clippy `-D warnings`, tests, cargo-deny).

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
