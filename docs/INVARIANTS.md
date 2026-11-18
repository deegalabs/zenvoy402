# Invariants

Numbered properties that must always hold. Each cites the tests that prove it and the threat-model attack (A-xx) it defends against. An invariant without a test is a design goal, not a claim — mark it **UNTESTED**.

## Secrets

| ID | Invariant | Attack | Tests |
|---|---|---|---|
| I-001 | The mnemonic is only written to disk encrypted (age/scrypt); the keystore file never contains mnemonic words. | A1 | `zenvoy-keystore::ciphertext_does_not_contain_mnemonic_words` |
| I-002 | The keystore is created exclusively and never overwritten. | A1 | `refuses_to_overwrite_existing_keystore` |
| I-003 | Keystore and wallet DB are 0600 and the data dir 0700 (Unix), independent of the process umask; an existing world-readable wallet DB is tightened on open. | A1 | `keystore_file_is_owner_only`, `zenvoyd::data_dir_and_keystore_are_owner_only`, `zenvoy-wallet::wallet_db_is_owner_only_regardless_of_umask`; container: `deploy/docker/smoke-test.sh` (found the pre-fix 0644 wallet DB) |
| I-004 | Passphrases are never read from environment variables or CLI arguments. | A1 | `zenvoyd::passphrase_is_not_read_from_environment` |
| I-005 | The mnemonic and passphrase never appear in process output or in any file other than the keystore. | A1, A9 | `zenvoyd::init_never_reveals_mnemonic`, `backup_refuses_non_terminal_stdout` |
| I-006 | Secret-bearing types redact `Debug`. | A9 | `debug_output_is_redacted`, `key_debug_is_redacted`, `built_tx_debug_does_not_dump_raw_bytes` |
| I-007 | Spending keys are derived per build and never stored in the wallet DB. | A1 | `zenvoy-wallet::spending_keys_and_seed_never_reach_the_wallet_db` (account created offline, every `wallet.sqlite*` file scanned for seed and Orchard/Sapling spending-key bytes; payment building is not exercised offline because it needs spendable notes) |
| I-008 | Unlock accepts a keystore whose scrypt work factor is at most 21 regardless of host speed, refuses a larger one before any key derivation with `UnsupportedWorkFactor`, and `init` never writes a factor above 21 and decrypts what it writes before writing it. In optimized builds `init` also writes at least 18 (`MIN_CREATE_WORK_FACTOR`); the exemption for unoptimized builds is a compile-time constant; unlock has no minimum. | A1 | `zenvoy-keystore::work_factor_above_the_bound_is_refused_with_its_own_error`, `bound_is_checked_against_the_given_maximum`, `public_unlock_path_uses_exactly_the_fixed_bound`, `create_never_writes_above_the_unlock_bound`, `creation_enforces_a_minimum_work_factor_when_it_applies`, `creation_keeps_a_factor_at_or_above_the_minimum`, `creation_keeps_the_benchmark_factor_when_the_minimum_does_not_apply`, `this_build_takes_the_branch_its_profile_selects`, `unlock_has_no_minimum_work_factor`; slow: `work_factor::unlock_accepts_any_factor_up_to_the_fixed_bound` (`--ignored`, debug); release: cargo test -p zenvoy-keystore --release (CI) |

## Guard and policy

| ID | Invariant | Attack | Tests |
|---|---|---|---|
| I-010 | No payment is approved for a domain absent from the allowlist; the default policy allowlists nothing. | A5 | `denies_unlisted_domain_and_homographs`, `default_policy_is_valid_and_denies_everything`, `zenvoyd::default_policy_denies_everything` |
| I-011 | A domain can only be paid at its pinned `pay_to`. | A5 | `denies_payee_swap`, `zenvoyd::payee_swap_is_denied` |
| I-012 | Only https URLs without userinfo, with ASCII hosts, are payable. | A5 | `denies_plain_http`, `host_normalization`, `zenvoyd::over_price_and_plain_http_and_userinfo_are_denied` |
| I-013 | No single payment exceeds `max_per_call_zats` or the domain's `max_price_zats`. | A4, A5 | `denies_zero_and_oversized_amounts` |
| I-014 | Approved amounts within any rolling 24 h never exceed the global or per-domain budget. | A4 | `enforces_global_budget_across_domains_and_rolls_over`, `enforces_domain_budget`, `payment_loop_is_cut_off` |
| I-015 | No more than `max_payments_per_minute` approvals in any rolling 60 s. | A4 | `enforces_rate_limit_then_recovers` |
| I-016 | Approval is recorded (reservation) before any transaction is built or network accessed; unsettled reservations count. | A4 | `released_reservations_stop_counting_but_pending_ones_count`, `zenvoyd::approved_payment_without_network_is_released` |
| I-017 | A reservation is settled at most once. | A3 | `reservations_cannot_be_settled_twice` |
| I-018 | Moving the clock backwards cannot reopen a budget. | A4 | `clock_rollback_does_not_reopen_budget` |
| I-019 | Budgets survive restarts. | A3, A4 | `budget_survives_restart` |
| I-020 | Internal operations (note splits) need a guard decision and are capped per 24 h. | A4 | `internal_operations_are_bounded` |
| I-021 | While the kill switch is engaged, every payment and internal operation is denied; the state survives restarts. | A4 | `kill_switch_blocks_payments_and_internal_ops`, `kill_switch_survives_restart_and_is_idempotent`, `zenvoyd::kill_switch_denies_until_resumed` |
| I-022 | The policy file is rejected if group/world-writable, has unknown fields, inconsistent caps, or a network mismatch. | A2 | `refuses_group_writable_policy_file`, `rejects_unknown_fields`, `rejects_inconsistent_caps`, `rejects_network_mismatch`, `zenvoyd::group_writable_policy_fails_closed` |
| I-023 | Every policy change between runs is recorded in the ledger. | A2 | `policy_changes_are_recorded_once_per_change`, `zenvoyd::policy_edits_between_runs_are_recorded` |
| I-095 | The budgets bound the wallet's outflow, not only the prices: every approval counts the price plus the policy's `max_fee_zats` (default 20000, validated to `1..=daily_budget_zats`), the wallet refuses to build a payment whose proposed fee is above that ceiling, and the wallet cross-check counts each observed payment with its recorded fee. Note splits are bounded by count only (`max_internal_per_day`). | A4 | `zenvoy-guard::approved_payments_never_outspend_the_budget_once_fees_are_counted`, `zenvoy-guard::a_payment_whose_price_plus_fee_ceiling_exceeds_the_budget_left_is_denied`, `zenvoy-guard::the_fee_ceiling_is_validated_and_has_a_default`, `zenvoy-wallet::a_fee_above_the_ceiling_is_refused_and_the_ceiling_itself_is_allowed`, `flow::pays_and_returns_resource` (ceiling reaches the payer) |

## Ledger

| ID | Invariant | Attack | Tests |
|---|---|---|---|
| I-030 | A missing ledger means no payment. | A3 | `missing_ledger_fails_closed`, `zenvoyd::deleted_ledger_fails_closed` |
| I-031 | Edited, reordered, inserted or appended-garbage entries are detected; the daemon refuses to pay. | A3 | `edited_amount_is_detected`, `deleted_middle_line_is_detected`, `appended_garbage_is_detected`, `zenvoyd::tampered_ledger_fails_closed` |
| I-032 | A ledger created under another seed is rejected. | A3 | `forged_ledger_without_seed_is_rejected`, `zenvoyd::forged_ledger_from_another_seed_fails_closed` |
| I-033 | Only the operator (passphrase + explicit flag) can start a new ledger. | A3 | `zenvoyd::ledger_reset_requires_explicit_flag` |
| I-034 | Tail truncation (or a ledger reset) cannot under-count spends: budgets use the larger of the ledger's usage and the wallet's own outgoing payments in the last 24 h (per pinned domain and globally), and payments are refused until that cross-check is loaded. | A3 | `truncated_ledger_cannot_hide_spends_the_wallet_observed`, `payments_are_refused_until_the_wallet_cross_check_is_loaded`, `wallet_spends_count_against_the_pinned_domain_budget`, `ledger_and_wallet_views_are_not_double_counted_and_expire_after_24h`, `spends_to_unpinned_addresses_count_globally`, `zenvoy-wallet::outgoing_query_matches_the_migrated_schema`. Limit: an attacker who can also rewrite `wallet.sqlite` (the daemon's own OS user) can still hide spends; the isolated deployment (I-070) is what stops that |
| I-059 | Only one process can hold the ledger open; a second opener is refused instead of forking the HMAC chain. | A3 | `second_opener_is_locked_out_until_first_drops` |
| I-060 | A running daemon engages the kill switch on SIGUSR1 (signal restricted to its OS user/root). | A4 | Live demo (`run-demo.sh` kill-switch section) — **UNTESTED** as an automated test |

## x402 client and agent API

| ID | Invariant | Attack | Tests |
|---|---|---|---|
| I-050 | Only x402 v2 challenges are accepted; a Zcash option must match network, asset `ZEC`, digit-only amount in range, network-prefixed Unified Address, timeout bounds. | A5, A8 | `zenvoy-x402::rejects_v1_and_garbage`, `rejects_wrong_network_asset_scheme`, `rejects_bad_amounts`, `rejects_non_unified_or_wrong_network_pay_to`, `rejects_out_of_range_timeouts` |
| I-051 | When the merchant requests memo binding, the payment carries exactly `x402:v1:nonce=<nonce>`; an invalid binding refuses the option rather than paying unbound. | A6 | `memo_binding_is_honored`, `invalid_memo_binding_refuses_option_instead_of_paying_unbound`, `zenvoyd::flow::pays_and_returns_resource` |
| I-052 | The guard decides before any payment: payee swap, inflated price and unlisted merchants never reach the wallet. | A5 | `flow::payee_swap_in_challenge_is_refused_before_paying`, `inflated_price_is_refused_before_paying`, `unlisted_merchant_is_refused` |
| I-053 | One challenge is paid at most once, including across retried agent calls. | A4 | `flow::retries_until_merchant_accepts_without_paying_twice`, `timeout_returns_txid_and_a_second_call_reuses_it` |
| I-054 | The agent cannot inject payment headers. | A11 | `flow::agent_cannot_inject_payment_headers` |
| I-055 | A failed wallet payment releases its reservation. | A4 | `flow::wallet_failure_releases_reservation` |
| I-056 | Agent-facing errors are coarse codes; caps, amounts and hosts are not disclosed. | A9 | `zenvoy-guard::agent_facing_codes_leak_no_amounts_or_hosts`, `flow::inflated_price_is_refused_before_paying` |
| I-057 | The agent API listens only on a 0600 Unix socket (or local-only named pipe), never TCP; requests are capped at 1 MiB. | A2, A9 | `ipc::bounded_line_reader_rejects_oversized_requests`, `ipc::socket_permissions_are_enforced` (0600/0660 applied, world bits refused, live socket not replaced) |
| I-061 | The agent cannot exhaust the daemon through the agent API (ADR-0017). At most 16 connections are served at once; extra ones get `busy` and are closed, and the `busy` replies are bounded too. Each connection may send 20 requests back to back and then 20 per second, and all connections together 50 and then 50 per second, blank lines included; past that the connection is closed with `too_many_requests`. A connection is closed 30 s after its last handled non-empty request (blank or partial lines do not extend it) or when it does not read a response within 30 s. Accept errors do not stop the API, refusal logs are throttled, and agent-supplied text in flow log lines is cut to about 256 bytes with control characters escaped. The limits are daemon constants; no agent method reads or changes them. | A11 | `ipc::connection_flood_beyond_the_cap_is_refused_and_a_normal_client_is_served`, `ipc::refusals_in_flight_are_bounded_too`, `ipc::request_rate_cap_per_connection_is_enforced`, `ipc::reconnecting_does_not_reset_the_global_request_budget`, `ipc::idle_or_dripping_connections_release_their_slot`, `ipc::blank_lines_do_not_keep_a_connection_alive`, `ipc::a_client_sending_requests_stays_connected_past_the_timeout`, `ipc::a_client_that_never_reads_releases_its_slot`, `ipc::a_refused_client_that_never_reads_releases_the_refusal_slot`, `ipc::oversized_request_line_is_refused_and_never_handled`, `ipc::request_line_size_boundary_and_invalid_utf8`, `ipc::token_bucket_refills_at_the_sustained_rate`, `ipc::log_throttle_lets_one_line_through_per_interval`, `ipc::unix_socket_accept_loop_applies_the_connection_cap`, `flow::log_fields_are_clipped_to_a_bounded_length`; the Windows pipe loop is compiled in CI but not tested |
| I-058 | Only https URLs are fetched over trusted TLS; redirects are returned, not followed; bodies are capped at 10 MiB. | A5 | `flow::plain_http_and_unsupported_challenges_are_refused`, `http::redirects_are_returned_not_followed`, `http::plain_http_is_refused_by_the_client`, `http::untrusted_certificates_are_refused_without_the_extra_ca`, `http::oversized_bodies_are_refused` |

## Network privacy (ADR-0013)

| ID | Invariant | Attack | Tests |
|---|---|---|---|
| I-090 | With `--tor`, lightwalletd and merchant traffic go through Tor; if Tor cannot start, the daemon stops instead of falling back to clearnet. | A7 | `zenvoyd::tor_failure_stops_the_daemon_instead_of_falling_back_to_clearnet`; live: `results/20261111T1759Z-tor-live-transcript.txt` (sync over Tor; merchant fetch reports `IsTor=true`) |
| I-091 | lightwalletd and each merchant host use separate isolated Tor circuits; the per-host map is bounded. | A7 | `http::each_merchant_host_gets_its_own_circuit_and_the_map_is_bounded` (circuit isolation itself is Arti's `isolated_client` guarantee, not observed on the wire) |
| I-092 | Tor merchant requests keep the clearnet rules: https only, GET/POST only, blocked hop-by-hop headers, no redirects, 10 MiB cap; a private merchant CA is refused with `--tor`. | A5, A7 | `http::tor_requests_are_validated_before_any_traffic`, `http::hop_by_hop_and_routing_headers_are_blocked`, `zenvoyd::tor_refuses_a_private_merchant_ca_before_unlocking` |
| I-093 | Merchant requests carry only the allowlisted agent headers (accept, accept-language, content-type, authorization, validated) and one fixed User-Agent on clearnet and Tor; the daemon's own PAYMENT-SIGNATURE is sent exactly once on the paid retry and an agent-supplied payment header never is. | A7, A11 | `http::paid_retry_carries_the_daemons_payment_signature_on_the_wire`, `http::agent_supplied_payment_headers_never_reach_the_wire_only_the_daemons_do`, `http::clearnet_default_headers_match_the_tor_set` |
| I-094 | An option whose payment proof would exceed 4096 bytes is refused before anything is paid; the fetcher's cap is the same constant. | A5 | `zenvoy-x402::option_whose_proof_is_just_over_the_limit_is_refused_with_the_reason`, `zenvoy-x402::the_proof_limit_is_four_kib_and_the_whole_header_line_fits_an_eight_kib_line`, `zenvoy-x402::large_unselected_options_do_not_count_against_the_selected_proof`, `http::a_challenge_whose_proof_exactly_fits_the_cap_is_paid_and_proven_on_the_wire`, `http::the_fetcher_cap_is_the_clients_proof_limit` |

## Isolated deployment (ADR-0012)

| ID | Invariant | Attack | Evidence |
|---|---|---|---|
| I-070 | The agent's OS user cannot read or modify anything in the daemon's data dir, nor read the daemon's environment, memory or file descriptors. | A1, A2, A3 | `demo/run-demo.sh` checks (live transcript in results/) |
| I-071 | The only object shared with the agent is the 0660 socket in a setgid group directory; world-accessible socket modes are refused. | A11 | `ipc::serve` mode check; live transcript |
| I-072 | Under the systemd unit, the passphrase reaches the daemon only through a one-shot root-only socket wired to its stdin (never Environment=, argv, credential or file); without a human unlock the unit cannot run, and a crashed daemon stays down. | A1 | `zenvoyd::unlock_service_refuses_a_shared_socket_directory`; live: `results/20261111T1903Z-systemd-unit-transcript.txt` (17 PASS: no-unlock start refused, wrong passphrase refused, passphrase absent from environ/argv, unlock socket removed, crash stays down) |
| I-073 | The systemd unit runs with no capabilities, NoNewPrivileges, no core dumps, MemoryDenyWriteExecute and a syscall filter, and every file it creates is owner-only; the agent can use the socket but cannot read the data dir, the daemon's /proc, or signal it. | A1, A2, A3 | live: `results/20261111T1903Z-systemd-unit-transcript.txt` (`systemd-analyze security` exposure 1.2 "OK") |

## Wallet

| ID | Invariant | Attack | Tests |
|---|---|---|---|
| I-040 | Network must be named explicitly; mainnet is never a default. | — | `network_parsing_requires_explicit_name` |
| I-041 | No silent fallback to a mock wallet or transparent address: payments go only to Unified Addresses with an Orchard receiver (landing in Ironwood); transparent and Sapling-only recipients are refused before any key derivation. | A8 | `zenvoy-wallet::transparent_and_sapling_only_recipients_are_refused`; no mock wallet exists in non-test code |
| I-042 | Mainnet requires an explicit `--allow-mainnet` acknowledgement in addition to `--network mainnet`; without it nothing is created or unlocked. | — | `zenvoyd::mainnet_requires_explicit_opt_in` |
| I-043 | A new account's birthday is at least 100 blocks below the tip and rounded down to a 10,000-block boundary, so lightwalletd learns only the ~2.9-day window. | A7 | `zenvoy-wallet::birthdays_are_bucketed_below_the_reorg_margin`; first-sync cost in `results/20261111T1945Z-birthday-bucket-sync.txt` |
