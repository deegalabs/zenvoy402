# ADR-0039: A changed policy pays nothing until the operator accepts it

- **Status:** Accepted
- **Date:** 2026-12-07

## Context

Until this ADR, every command that opened the guard (`run`, `send`, `split`, `pause`, `resume`,
`ledger verify`) loaded whatever `policy.toml` held and, when its digest differed from the last
one in the ledger, recorded a `policy_loaded` entry and went on (ADR-0010, ADR-0018 "Policy is
read once per process"). The passphrase typed at start proves that a human is present, not that
the human saw the policy. A file rewritten between two starts, by an operator's mistake, a
configuration tool, a partial restore or a process running as the service account, was paid
under at the next start, and any passphrase command (a `pause` during an incident) silently
turned the change into the recorded policy (issue #201).

ADR-0018 rule 7 states the intent for a reload: a loosening change needs a human. It does not
say what the human must see, and there is no reload yet: every change goes through a restart.

## Decision

1. **Only an accepted policy spends.** The ledger's last `policy_loaded` entry names the policy
   the operator accepted (`Ledger::accepted_policy`). `open_guard` compares it with the digest of
   the file it loaded (`Guard::policy_acceptance`). The commands that can spend (`run`, `send`,
   `split`) refuse to start when the two differ or when the ledger records no acceptance, before
   any network access; the error names both digests and the two commands below.
2. **Commands that spend nothing still run.** `pause`, `resume` and `ledger verify` run under any
   policy that loads, so the kill switch and inspection keep working during an incident. They
   warn that the policy is not the accepted one and record nothing about it.
3. **Acceptance is a separate, explicit step.** `zenvoyd policy-check` (no passphrase) prints the
   summary and the file's sha256. `zenvoyd policy-accept --sha256 <hex>` (passphrase, daemon
   stopped: it takes the ledger lock) loads the file again, prints the same summary, refuses
   unless the digest given equals the file's, and appends `policy_loaded`. The summary is one
   function (`zenvoyd::policy_file::summary`) that destructures every field of `Policy` and
   `DomainRule`, so a new field does not compile until it is shown. Guides do not compute the
   digest in the same command that accepts it; the demo scripts (`local-playground.sh`, `run-demo.sh`,
   `gate2-cipherpay/run.sh`) do, as demos, each accepting only the file it has just written.
4. **No implicit first acceptance.** `init` accepts the default policy only when the file on disk
   is exactly the bytes it wrote; a `policy.toml` already present is neither loaded nor accepted,
   with a warning, so a file the daemon would refuse does not stop `init` halfway. `ledger reset` carries the last accepted digest into the new ledger, as it carries an
   engaged kill switch (ADR-0021), but only from an old ledger whose chain verifies; otherwise the
   new ledger records no acceptance and the daemon spends nothing until `policy-accept`.
5. **Meaning of `policy_loaded`.** Entries written by a build with this ADR mean "accepted by the
   operator". Older entries mean "observed at a start". The ledger format does not change; an
   existing ledger's last entry is treated as the accepted policy, so an unchanged deployment keeps
   starting. `ledger export` (ADR-0037) lists the entries as before.

## Alternatives rejected

- **Accept implicitly on the first load of a fresh ledger.** Whoever can rewrite the policy file
  can usually also cut the ledger back to its genesis (ADR-0010 "Tail truncation"); a fresh-looking
  ledger would then accept the new policy without a human. Rejected for decision 4.
- **Gate only `run` and `send`.** `pause`, `resume`, `ledger verify` and `split` would still
  record the change, so the next `run` would see it as accepted. Rejected for decisions 1 and 2.
- **Show only the difference from the accepted policy.** It needs the accepted bytes kept beside
  the ledger and checked against the recorded digest. Deferred: the full summary is readable for a
  handful of domains, not for fifty. Follow-up proposed as an issue.
- **A new ledger event (`policy_accepted`).** It would change the ledger format for no gain over
  redefining an event only this code writes.

## Security and privacy trade-offs

- Closes: a policy rewritten between starts is never paid under without a human reading its
  summary and typing the passphrase. A passphrase command run for another reason no longer
  accepts it.
- **Not detected: a return to an earlier accepted policy.** Someone who can write both the policy
  file and the ledger file can cut the ledger back to an earlier `policy_loaded` entry and put the
  earlier policy bytes back; the daemon sees an accepted policy. That policy was once accepted, and
  compromise of the service account is out of scope (ADR-0018). Per-row digests (#163) would narrow
  it.
- The acceptance proves that someone with the passphrase ran `policy-accept` on that digest, not
  that they read the summary.
- The digest and the summary are operator output; nothing reaches the agent API.

## Consequences

- Every deployment gains a step after editing the policy: `policy-check`, then `policy-accept`.
  Guides that edit the policy say so (docs/DEPLOY-docker.md, docs/QUICKSTART-testnet.md); the demo
  scripts that write their own policy (demo/run-demo.sh for the policy demo/setup-isolation.sh
  writes, demo/local-playground.sh, demo/gate2-cipherpay/run.sh) need the step too. The native-Linux
  isolation demo evidence (results/20261124T1326Z) predates this ADR and does not carry to a build
  with it until the demo is run again. Migration in [MIGRATIONS.md](../MIGRATIONS.md).
- A systemd start under an unaccepted policy fails, and the journal shows the error; nothing is
  paid.

*Note 2026-12-23 (#218):* the native-Linux run cited above (`results/20261124T1326Z-native-linux-demo-transcript.txt`) was built from commit cc80b33.
- Rule 7 of ADR-0018 becomes concrete for restarts: any change, tightening or loosening, needs
  acceptance. A future reload ADR may let a proven tightening apply at once.
- Invariant I-206.
