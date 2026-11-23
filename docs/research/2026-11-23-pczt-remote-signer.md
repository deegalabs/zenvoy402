# Can Zenvoy402 split into a watch-only daemon plus a PCZT remote signer (Lightning style)?
Date: 2026-11-23 · Tracked in #165

## Answer
- Feasibility: **yes, technically, in the current pins once the `pczt` feature of `zcash_client_backend` is enabled (it is not in our Cargo.toml today)** (pczt 0.10.0 and zcash_client_backend 0.25 have Orchard and Ironwood in every role; Ironwood PCZT through zcash_client_backend 0.25 is not shown end to end). **Partly** for our threat model: the library Signer does NOT check payee or amount. We would have to write that check ourselves, and that check is the whole value of the split.
- Sketch: watch-only `zenvoyd` (UFVK: sync, guard, proposal, `create_pczt_from_proposal`, Prover) sends a PCZT to a signer holding only the seed/ask. The signer re-derives the sighash, runs a mini-guard (payee pin, caps, budget, ledger), signs, and returns only spend-auth signatures. The daemon combines and extracts.
- Effort: **L** (signer binary, signer-side policy and ledger, transport and auth, rewrite of `build_payment`, new adversarial tests, ADR). Not an S or M, because the guard has to be duplicated or moved.
- Recommendation: **ADR candidate after mainnet**, not a blocker. It strengthens invariant 1 and invariant 2 against a compromised daemon, but it changes the key-holder model that the audit will review. Spike first (M-sized, 2-3 days UNVERIFIED estimate).

## Evidence
1. PCZT status and crate
- ZIP 374 (PCZT) is still **Draft**, Revision 0, created 2024-12-09; source: ZIP 374, https://zips.z.cash/zip-0374, read 2026-11-23.
- `pczt` latest is **0.10.0 (2026-10-21)**, with a `0.10.0-keystone.0` backport (2026-11-10). Ironwood bundle added in 0.8.0 (2026-07-23) (changelog: "every PCZT role gained Ironwood support"); Orchard and Ironwood spend-auth signatures can be transported separately; 0.10.0 adds sighash policies and RNG arguments; source: pczt CHANGELOG, https://raw.githubusercontent.com/zcash/librustzcash/main/pczt/CHANGELOG.md, read 2026-11-23.
- Features: `pczt` has per-pool features such as `orchard` and `sapling` and per-role features; exact names were not re-checked (UNVERIFIED), and the Creator, Updater and Combiner roles are listed by ZIP 374; source: pczt/Cargo.toml, https://raw.githubusercontent.com/zcash/librustzcash/main/pczt/Cargo.toml, read 2026-11-23. The Combiner is not mentioned in the changelog (UNVERIFIED beyond the ZIP listing it).
- Signer API (main branch): `Signer::new` computes the shielded sighash itself; `sign_orchard` / `sign_ironwood(rng, index, &SpendAuthorizingKey)`; `apply_*_signature` for externally produced RedPallas signatures; `extract_orchard_spend_auth_signatures` and `apply_orchard_spend_auth_signature` (pool-selected); source: pczt/src/roles/signer/mod.rs, https://raw.githubusercontent.com/zcash/librustzcash/main/pczt/src/roles/signer/mod.rs, read 2026-11-23.
- `zcash_client_backend` 0.25.0 (2026-10-21): `create_pczt_from_proposal` and `extract_and_store_transaction_from_pczt` take `clock` and `rng`; 0.24.0 (2026-08-18) added `redact_pczt_for_signer`, `redact_pczt_for_batch_signer`, `SignerView` behind the `pczt` feature. The 0.24.0 entry for `create_pczt_from_proposal` states that the Ironwood bundle's padding is derived from the proposal; source: zcash_client_backend CHANGELOG, https://raw.githubusercontent.com/zcash/librustzcash/main/zcash_client_backend/CHANGELOG.md, read 2026-11-23.
- Our code today calls `create_proposed_transactions` with `SpendingKeys::from_unified_spending_key(usk)` after `UnifiedSpendingKey::from_seed`, crates/zenvoy-wallet/src/lib.rs, `UnifiedSpendingKey::from_seed` at line 769 and `create_proposed_transactions` at line 777 (origin/main, read 2026-11-23). The key is derived per build and dropped when the build returns; I-007 covers that no spending key is stored in the wallet DB.

2. Who uses PCZT
- Keystone: next firmware to "support Ironwood from the first day" (article 2026-06-20, citing a Keystone post of 2026-06-19); source: Live Bitcoin News, https://www.livebitcoinnews.com/zcash-ironwood-upgrade-gets-keystone-day-one-support-after-orchard-patch-fast/. That article does not mention PCZT; the PCZT-over-QR link comes from a search snippet only (UNVERIFIED). The `-keystone.0` pczt backport (2026-11-10) is circumstantial evidence.
- zcash-devtool: `src/commands/pczt/` has create, prove, sign, combine, extract, inspect, redact, send, shield, update_with_signature, qr, etc.; source: https://github.com/zcash/zcash-devtool/tree/main/src/commands/pczt, read 2026-11-23 (listing may be incomplete; Ironwood support in devtool UNVERIFIED).
- Zashi: PCZT use UNVERIFIED (nothing confirmed in sources).
- dmarzzz/x402-zcash: independent, pre-1.0 (v0.1.1, mocked RPC tests, "not production-ready"). The client has Zallet create, prove, sign and extract a PCZT without broadcasting; `ZalletPcztSigner` "never exports private keys"; the facilitator broadcasts and holds no key; source: https://github.com/dmarzzz/x402-zcash, read 2026-11-23. No commit dates visible. This is a remote-signer pattern, but the signer is a full wallet with no payee policy that we could verify.
- Zallet PCZT RPCs: create, decode, combine, finalize, extract working; fund and sign stubbed as of PR dated 2026-01-06 (status may have changed); source: search result, not re-fetched, https://github.com/zcash/wallet/pull/354. Also an OWS PR open-wallet-standard/core #204 claims shielded PCZT signing, via one forum grant post (UNVERIFIED).

3. What the signer must check
- ZIP 374 says a Signer MUST reject a PCZT with `dummy_ask` or `dummy_sk`; MUST check that an output's `user_address`, if present, contains the output `recipient`; SHOULD check that explicit values and note data match the effecting data (value commitments, ciphertext decryption for non-fabricated outputs); source: https://zips.z.cash/zip-0374, read 2026-11-23.
- The library Signer does nullifier consistency (when note components are present) but a doc comment saying semantic validity checks are the caller's responsibility; no check of output addresses, amounts or change; no described `ak`-to-`ask` match (read from a summary of the source, not the source itself), signer/mod.rs source above. The new `SighashPolicy` only gates transparent sighash types; default is ALL_ONLY.
- Implication (our analysis): the signer must itself decrypt every output with the OVK/IVK or recompute note commitments from explicit data, and must not trust the `user_address` field the daemon filled in. `user_address` is optional and set by the Creator or Updater, which is the compromised side.

4. Spend authority apart from the FVK
- RedPallas spend authorization takes `orchard::keys::SpendAuthorizingKey` only; signing takes `&ask` (signer API above), and externally produced signatures can be applied. So a signer holding ask, with the watch-only side holding the UFVK, is supported by the API. The Prover role sits separate from Signer (feature `prover`), consistent with proofs not needing ask (design inference, from the role split; the Halo 2 witness code was not read, UNVERIFIED).
- Latency (reasoned, not measured): proofs stay on the watch-only host at about 1.7 s per payment with the proving key built once (about 2.1 s) per our own baseline in docs/PROOF.md. Signing is RedPallas, expected well under 100 ms; the new cost is PCZT serialization plus transport, plus the signer's output trial decryption (our measured 60-73 ms full-tx decryption, n=2). Needs measurement. Sapling params are still needed for `create_proposed_transactions` per docs/PROOF.md, but Sapling is not in play for Ironwood-only spends (UNVERIFIED).

5. Lightning model
- lightning-agent-tools: default is a watch-only lnd on the agent machine plus a separate signer on another machine ("keys never leave the signer"); macaroon scopes pay-only, invoice-only, read-only, channel-admin, signer-only; a two-agent production variant; source: https://github.com/lightninglabs/lightning-agent-tools, read 2026-11-23, no dates on the page, exact permissions per scope not described.
- Lesson: in lnd the signer validates generic channel-state rules, while the payment decision (who and how much) stays in the watch-only node, so a hijacked node can still route funds within a macaroon's limits. Zenvoy's thesis is stricter, so the signer must hold payee and budget policy. lnd remote-signer internals: not read in this pass (UNVERIFIED).

## Sketch and invariants that move
- Watch-only daemon (agent-facing API, UFVK, sync, proposal, Creator, Updater, Prover, Combiner, Extractor, broadcast). Signer (seed or ask, signer-side policy, ledger, kill switch, Signer role only).
- Move to the signer, since a compromised daemon could lie about them: invariant 5 (payee pinning), price caps and budgets (the ledger HMAC chain and its lock), the kill switch, invariant 2 (policy files), invariant 4 (every spend path goes through the guard: the signer is the only place that can enforce it).
- Stay in the daemon: x402 parsing, HTTPS and allowlist (advisory only, since the signer cannot see the URL unless it is bound in the request), rate limit, wallet cross-check gate (the signer needs its own view or a trusted attestation, hard).
- Memo-bound nonce: the signer should verify the memo decrypts to the nonce it is shown, and the (domain, payTo, amount, nonce) tuple must be passed out-of-band in the signing request.
- Invariant 1 improves: the daemon host never holds ask. Today the OS service user already protects the seed from the agent, so the gain is against a daemon compromise (RCE in the Tor, HTTP or lightwalletd parsing path), not against the agent.

## Conflicts and gaps
- ZIP 374 is only Draft while the crate is at 0.10.0 with a breaking release cadence (0.6 to 0.10 in about 6 months); churn risk is real. V7 PCZTs are "experimental under NuTachyon".
- Signer checks were read from a summary of signer/mod.rs, not the source. Read the source, and the Ironwood PCZT specifics, before an ADR.
- Not verified: the `SignerView` contents and whether it exposes per-output recipient and value for policy; whether `create_pczt_from_proposal` works end to end for Ironwood spends in 0.25 (the pczt crate supports it, the backend changelog is silent on Ironwood PCZT); Keystone's PCZT use; Zashi's.
- Hardware wallets (Keystone) can display and confirm but cannot run our ledger and budgets, so that variant is "human in the loop per payment" and does not fit autonomous agent payments.

## What would change the answer
- Source reading shows the Ironwood PCZT path is incomplete in `zcash_client_backend` 0.25 (feasibility drops to "not yet").
- The signer cannot decrypt outputs without the OVK/IVK, or the SignerView is too thin: the signer would need the UFVK anyway (privacy trade-off but not a key risk).
- ZIP 374 final status or a pczt 1.0 would lower the churn risk. A breaking PCZT format change before mainnet would raise it.
- An auditor insists on the single-process model for the first release: then defer further.
