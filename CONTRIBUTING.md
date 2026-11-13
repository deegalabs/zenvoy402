# Contributing

## Language

Everything in the repository is English: code, comments, docs, commit messages, PRs, issues.

## Commits

- **Conventional Commits**: `type(scope): summary` in the imperative, ≤ 72 chars.
  - Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`, `build`.
  - Scopes: `keystore`, `wallet`, `guard`, `zenvoyd`, `x402`, `ipc`, `flow`, `sdk`, `mcp`, `demo`, `deploy`, `bench`, `deps`, `license`, or omit. Use the crate or directory name; `daemon` is retired in favor of `zenvoyd`.
- **Small and frequent**: one logical change per commit, committed as soon as it builds and its tests pass. Do not batch a phase into one commit.
- Body explains *why*, and cites evidence (txid, test name, benchmark file) when it makes a claim.
- **No AI attribution trailers** (`Co-Authored-By: Claude …`, "Generated with …"). This project deliberately differs from other DeegaLabs repos on this point.

## Branches and PRs

- Branch names: `<type>/<slug>` (e.g. `feat/kill-switch`).
- Every PR fills in the checklist in [.github/pull_request_template.md](.github/pull_request_template.md).
- CI must be green on Linux, macOS and Windows (fmt, clippy `-D warnings`, tests, cargo-deny).

## Decisions and follow-ups

- Architectural decisions: new ADR in [docs/adr/](docs/adr/) (copy the template). Never silently rewrite an accepted ADR; amend with a dated note or supersede.
- Anything deferred becomes a GitHub issue with a "Done when" section (labels: `dependencies`, `security`, `tech-debt`, `privacy`). No orphan TODOs.
- Claims about security, speed or privacy need evidence next to them: a test, a measurement in [results/](results/), or a txid in [docs/PROOF.md](docs/PROOF.md).
