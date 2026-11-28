# ADR-0013: Tor transport via Arti for lightwalletd and merchants

- **Status:** Accepted
- **Date:** 2026-11-11

**Amendment 2026-11-13:** the latency benchmark this ADR waits for now exists ([results/1794425676-tor-latency-i7-8750H-wsl2.json](../../results/1794425676-tor-latency-i7-8750H-wsl2.json), n=5, i7-8750H under WSL2, 2026-11-11): Tor bootstrap 7,394 ms cold and 287 ms warm (median), and a sync round of 5,045 ms over Tor against 764 ms over clearnet. Tor stays opt-in ([roadmap](../roadmap.md)). It did not measure a paid x402 payment over Tor, so the default-on decision is still open (#19) and needs a new ADR that supersedes the opt-in part of this one. The decision above is otherwise unchanged.

## Context

Today zenvoyd talks to the network in the clear:

- **lightwalletd** sees our IP address, our wallet birthday (#7), our sync timing, and every transaction we broadcast.
- **Merchants** see our IP address on every paid and unpaid request. They can correlate it across sessions and with the payment memo nonce.
- **Local DNS** leaks every host the agent fetches.

Shielded payments hide amounts and counterparties on chain. The network layer then leaks most of that metadata again. The roadmap commits Phase 5 to Tor through Arti (the Rust Tor implementation; `arti-client` 0.43.0 in Cargo.lock), with no Tor daemon as a sidecar.

Verified facts (crate sources in `~/.cargo/registry`, read 2026-11-11):

- `zcash_client_backend` 0.25.0 has a `tor` feature that depends on `arti-client` 0.43 (with `onion-service-client`) and `tor-rtcompat` 0.43.
- It exposes `tor::Client::create(dir, perms)`, which bootstraps Arti with its state in `<dir>/arti-data` and `<dir>/arti-cache`. `fs-mistrust` permission checks are on by default.
- `connect_to_lightwalletd(uri, allow_onion)` returns the same `CompactTxStreamerClient<Channel>` type we already use.
- `http_get` / `http_post` speak HTTP/1.1 over a Tor stream. They use rustls with webpki roots, do not follow redirects, take caller-supplied headers, give the caller the raw body stream, and apply per-phase timeouts (30 s connect, 60 s request, 60 s body by default).
- `isolated_client()` returns a handle whose streams never share circuits with any other handle.
- Hostnames are resolved by the Tor exit, so no local DNS query is made.

## Decision

1. **Build Tor in, but leave it off by default.** Tor is always compiled. It is enabled per invocation with the global `--tor` flag.
2. **No clearnet fallback.** With `--tor`, lightwalletd and every merchant request go through Tor. If bootstrap or a connection fails, the operation fails (fail closed). It never retries over clearnet.
3. **Separate circuits.** lightwalletd gets its own isolated client. Each merchant host gets its own isolated client, kept in memory for the life of the process. The map is cleared once it exceeds 256 hosts. Exit-side observers therefore cannot link payment traffic with wallet sync, or one merchant with another, by circuit.
4. **Tor state** lives in `<data-dir>/tor/`, owned by the service user, with mode 0700. Arti's own permission checks stay enabled.
5. **Merchant requests over Tor:** only `GET` and `POST` (other methods are refused with a clear error); only `https`; the 10 MiB body cap; no redirects. `--extra-root-ca` is refused together with `--tor`, because a private CA implies a private merchant that Tor cannot reach.
6. `.onion` lightwalletd endpoints are allowed.

## Alternatives rejected

- **Turn Tor on by default now.** Bootstrap adds seconds to every cold start, and each new merchant circuit adds latency on top of the ~1.8 s prove+sign time. We have no measurements on the reference hardware yet. Default-on is a mainnet-readiness item ([MAINNET-READINESS.md](../MAINNET-READINESS.md)), to be decided once we have a benchmark.
- **System Tor daemon with a SOCKS proxy (reqwest `socks5h`).** It adds a second privileged service to deploy, isolate and keep updated, and its circuit isolation depends on SOCKS auth conventions. Arti runs in-process inside the already-isolated service user and gives explicit isolation handles.
- **Using `arti-client` directly** for merchant HTTP, with our own hyper and TLS stack. More code for us to own and audit, for no gain: the `zcash_client_backend` wrapper already enforces timeouts and rustls verification, and it is maintained with the wallet stack we pin.
- **Making Tor a Cargo feature (off in some builds).** That creates two security profiles to test and ship. Arti builds on all three CI platforms, and the cost is compile time and binary size, not runtime.

## Security and privacy trade-offs

- **Protects:** our IP address from lightwalletd and from merchants, local DNS leaks, and correlation of sync traffic with payments and of one merchant with another (separate circuits).
- **Does not protect:**
  - the birthday that `GetTreeState` reveals to lightwalletd (#7);
  - a merchant that fingerprints the request itself (User-Agent, header order, timing);
  - lightwalletd linking our own sync sessions over time. The same blocks are requested from the same wallet birthday, and the same isolated client is reused for the whole run.
- **New attack surface:** the Arti dependency tree: 234 more crates (Cargo.lock went from 503 to 737 packages). `cargo deny` runs on it in CI. Arti is the Tor Project's official Rust client, but it is a large codebase that we do not audit.
- **Fail-closed cost:** if the Tor network is unreachable, no payments are made, which is an availability loss. The operator can drop `--tor` and accept the privacy loss explicitly.

## Consequences

- Wallet connections go through a `Transport` value (`Direct` or `Tor`) instead of a server string, and `zenvoyd run` passes it to the service task.
- Revisit default-on after we benchmark Tor bootstrap and per-payment latency on the reference hardware (results/).
- Arti releases often. Re-run `cargo deny` whenever `zcash_client_backend` is bumped (it pins the Arti version).

## Amendment 2026-11-13: request headers and User-Agent (issue #37)

Both merchant fetchers (clearnet and Tor) now build their headers with one function, `outgoing_headers` in `crates/zenvoyd/src/http.rs`. This replaces the earlier blocklist of hop-by-hop headers, which forwarded identity headers (`Cookie`, `Referer`, `From`, `X-Forwarded-For`, a custom `User-Agent`) and, over Tor, sent two `User-Agent` headers.

- The agent may pass only `accept`, `accept-language`, `content-type` and `authorization` (case-insensitive). Everything else is dropped, including `user-agent`, hop-by-hop headers and any payment header the agent supplies (the flow strips those first, then the fetcher drops anything off the list).
- The daemon adds its own `PAYMENT-SIGNATURE` on the paid retry, and it passes: exactly one (a second copy fails the request), with a byte check (visible ASCII) and a 4 KiB cap, the x402 client's proof limit (`MAX_PAYMENT_PROOF_BYTES`). `select_option` refuses, before paying, an option whose proof would exceed that limit, computing the size through the same function that builds the real proof; the fetcher's cap is the same constant and stays as the fail-closed backstop. Tests cover both sides of the boundary end to end. An invalid daemon-owned value fails the request before anything is sent. The fetcher cannot tell the daemon's header from an agent's, so it relies on the flow's strip; a typed field on the request is the follow-up (#37).
- An agent header value must be 1 to 2048 bytes of visible ASCII (space and tab allowed). A value with CR, LF, NUL, DEL or non-ASCII drops that occurrence; the request still goes out. The first valid occurrence of each name is sent; duplicates are not.
- The daemon sends one fixed `User-Agent`, `http-client`: no product name, no version, not a browser string. The agent cannot change it. If the agent sets no `accept`, `accept: */*` is sent. Clearnet and Tor send the same header names.
- Not hidden: that this is not a browser (the TLS fingerprint is rustls, HTTP/1.1 only); that `http-client` is itself a distinctive literal; whether Tor is used, and in part the request target, which is absolute-form over Tor and origin-form on clearnet; and any `authorization` value the agent chooses to send.
- Not done here: a per-host operator opt-in for further headers. Revisit if a merchant needs one.
