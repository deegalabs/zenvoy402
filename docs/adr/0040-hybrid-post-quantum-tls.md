# ADR-0040: Hybrid post-quantum key exchange to lightwalletd and merchants (aws-lc-rs provider)

- **Status:** Accepted (2026-12-08, the maintainer)
- **Date:** 2026-12-08

**Amendment 2026-12-14 (#224):** `demo/gate2-cipherpay` (the explorer shim and the watcher) now installs `aws-lc-rs` as well, with one install site per binary, so a new gate 2 run should offer X25519MLKEM768 first to lightwalletd (not captured for gate 2). The recorded run of 2026-11-20 ([transcript](../../results/20261120T0115Z-gate2-cipherpay-transcript.txt)) used `ring`, so X25519 by the 2026-12-08 measurement in the Context (the transcript does not record the group). The sentence of item 6 saying that `demo/gate2-cipherpay` stays on `ring` no longer holds; the rest of item 6 is unchanged. Demo code.

## Context

zenvoyd makes five kinds of outbound TLS connection: gRPC to lightwalletd (tonic), gRPC to
lightwalletd through Tor (zcash_client_backend 0.25.0 `src/tor/grpc.rs:56`, tonic again), HTTPS to
merchants (reqwest), HTTPS to merchants through Tor (zcash_client_backend `src/tor/http.rs:378`,
`ClientConfig::builder()`), and the Arti link layer to Tor relays. All take the rustls *process
default* `CryptoProvider` first: tonic 0.14.9 `src/transport/channel/service/tls.rs:78`, reqwest
0.12.28 `src/async_impl/client.rs:763`, Arti tor-rtcompat 0.43.0 `src/impls/rustls.rs:34-45` (the
application is responsible for calling `CryptoProvider::install_default()`). zcash_client_backend's
Tor client installs `ring` itself only when no default exists yet (`src/tor.rs:143-146`), so the
order of installation matters. Before this change zenvoyd installed `ring` as that default
(`crates/zenvoyd/src/main.rs:373` at a1ebdfb), after the `doctor` branch had returned. All read 2026-12-08.

The `ring` provider in rustls 0.23.46 offers X25519, secp256r1 and secp384r1 only
(`src/crypto/ring/mod.rs:180`). The `aws-lc-rs` provider offers the hybrid group X25519MLKEM768,
and puts it first under the `prefer-post-quantum` feature (`src/crypto/aws_lc_rs/mod.rs:254`). That
feature is part of rustls' own default feature set (`Cargo.toml` `[features] default`).

Measured on 2026-12-08 with a throwaway spike that uses the product's rustls, tokio-rustls and
webpki-roots versions
([results/20261208T1137Z-pq-tls-handshake-transcript.txt](../../results/20261208T1137Z-pq-tls-handshake-transcript.txt)):

- With `ring`, every handshake negotiates X25519: testnet.zec.rocks (the default testnet
  lightwalletd), zec.rocks (the default mainnet one), na/eu/ap/sa.zec.rocks and cipherpay.app.
- With `aws-lc-rs` + `prefer-post-quantum`, every one of those servers negotiates
  X25519MLKEM768.
- A rustls server on `ring` (the demo merchant's setup) and an `aws-lc-rs` client negotiate X25519
  with no error: the fallback works.

The spike is a plain tokio-rustls client, not tonic or zenvoyd; the Tor paths were not measured.

Why it matters: an observer who records our traffic today (a network operator, a Tor exit for the
`--tor` path) and later gets a cryptographically relevant quantum computer can recover an X25519
session key and read the session's content. For zenvoyd that content is: the 402 challenges and
the paths and responses fetched from merchants; the payment proof we send back (the txid); the raw
transactions we broadcast, and the txids and blocks we ask lightwalletd for, which show what the
wallet looks at. The host stays visible without breaking anything (SNI, DNS, IP addresses, timing
and sizes), so TLS of any kind hides the content of a session, not the fact that this client
talked to that server. The merchant `payTo` is a weak reason here: a domain pays one pinned
address and the 402 is unauthenticated, so anyone can ask the merchant for it (and with it try the
harvest-now-decrypt-later attack on notes paid to it; ZIP 2005 rationale, read 2026-12-07). Hybrid
key exchange removes the transport part of the exposure above. It does nothing for the Zcash pool
itself.

## Decision

1. zenvoyd installs the `aws-lc-rs` provider as the process default, in place of `ring`, through
   one function, `install_tls_provider()`, called as the first statement of `main` (before the
   `doctor` branch, logging and the tokio runtime). The workspace `rustls` dependency adds the
   `aws_lc_rs` and `prefer-post-quantum` features and keeps `ring` (zcash_client_backend's Tor
   client and the `ring`-only test servers need it); `tokio-rustls` (a dev-dependency of zenvoyd)
   follows. Through the process default this applies to all five connection kinds above. No
   per-client provider override is added (one place for the rule).
2. Key-exchange preference is the provider's default order: X25519MLKEM768, X25519, secp256r1,
   secp384r1. **PQ is not required (no fail closed).** A server without ML-KEM gets X25519. The
   policy has no knob for it in this change.
3. If installing fails because another provider is already installed, or a pure check of the
   installed default (`check_provider()`) finds that it does not offer X25519MLKEM768 first (for
   example a build without `prefer-post-quantum`), zenvoyd refuses to run any command that opens a
   network connection (`run`, `send`, `split`, and any other command that builds a TLS client; one
   list in code). Offline operator commands (`pause`, `resume`, `ledger`, `policy-check`,
   `policy-accept`, `pending`, `status`, `doctor`) still run and print a warning, so the kill
   switch never depends on the TLS build. Decisions 2 and 3 do not conflict: 3 checks what we
   *offer*, 2 declines to require what the server *accepts*. A build that silently offered no
   hybrid group would run without the property this ADR claims.
4. Tests, each able to fail:
   - `check_provider()` accepts the product provider and rejects `ring` and an `aws-lc-rs`
     provider without the hybrid group first; a second install is reported as an error.
   - zenvoyd's real merchant client negotiates X25519MLKEM768 against a local `aws-lc-rs` server
     and X25519 against a `ring`-only one (read on the server side).
   - A source tripwire: `main` calls `install_tls_provider()` before anything else, and no other
     `install_default` call exists in non-test product code. Test code gets the product provider
     through one shared helper, in every crate whose tests open TLS, including zenvoy-wallet's
     lightwalletd tests (with both provider features compiled, rustls no longer picks one on its
     own). Servers that must be `ring`-only get the provider passed explicitly, never installed.
     The existing `install_default` in `crates/zenvoyd/src/http.rs:675` goes.
     Amendment 2026-12-14 (#226): the tripwire also flags a client built with its own
     provider (`builder_with_provider(`, `builder_with_details(`, `with_provider_and_`,
     `use_preconfigured_tls(`, a `CryptoProvider {` literal), any mention of the ring provider
     (including braced `crypto::{` imports), and a client held to TLS 1.2
     (`with_protocol_versions(`, `max_tls_version(`, `TLS12`), outside an explicit allowlist
     (`zenvoyd/src/tls.rs`), `tests` directories and unit-test modules. It cannot see Cargo
     features, custom tonic connectors or third-party provider crates; those are checked by
     review. `demo/` stays out of its scope: each demo binary installs aws-lc-rs once, first in
     its own `main`, and that is checked by review.
   - The lightwalletd path: tonic exposes no negotiated group, and zenvoyd cannot report which
     group a session used. The evidence is a capture of the ServerHello during a real `zenvoyd run`
     sync against testnet, recorded in `results/` as part of this change's done criteria.
   - The Tor paths are not measured; the claim for them rests on reading the code (Context above).
5. Builds compile aws-lc from its bundled source: release, Docker and CI set
   `AWS_LC_SYS_USE_SYSTEM=0`. Without it, aws-lc-sys 0.47.0 first looks for an AWS-LC installed on
   the build host and links that instead (`builder/main.rs:737-760`), which would make the binary
   depend on the host. A check confirms that the release binary has no shared libcrypto among its
   dynamic dependencies.
6. The demo merchant moves to `aws-lc-rs` as well, so the local playground shows the PQ group, with
   the same single install site. It is demo code; the change is for the demonstration only.
   `demo/gate2-cipherpay` stays on `ring` (a recorded gate run), though it compiles aws-lc as part
   of the workspace.
7. Arti's relay links take the same process default, so they would offer the hybrid group to a
   relay that supports it (not measured, not claimed): Tor circuit handshakes (ntor v3) stay classical, and Arti
   PQ is tracked in #211.

## Alternatives rejected

- **Keep `ring`, no PQ.** Smallest tree. Leaves the content of every recorded session readable to
  a future quantum adversary: what this client fetched, the proofs it sent, what the wallet asked
  lightwalletd. The measurement shows the servers we use already offer the hybrid group, so the
  gain is real today.
- **A pure-Rust provider.** `rustls-rustcrypto` is at 0.1.0-pre.0 (crates.io, 2026-12-08), a
  pre-release. `rustls-pure` 0.15.6 claims X25519MLKEM768 but has an unknown maintainer and no audit
  we could find (UNVERIFIED). Swapping the provider of every TLS connection for a pre-release or an
  unknown crate is a larger supply-chain risk than one C library maintained by AWS and the rustls
  default.
- **`ring` for everything plus a hand-built hybrid group** (ring X25519 + the RustCrypto `ml-kem`
  crate behind rustls' `SupportedKxGroup`). This is hand-written key-exchange glue, the place
  where subtle mistakes (key-share encoding, the combiner order) are invisible to tests against
  servers that accept them. Rejected: we do not write crypto glue.
- **A composite provider** (`ring` for ciphers and signatures, `aws-lc-rs` only for the key
  exchange). Same C build cost, two providers in the security path, and a custom provider to keep
  in step with rustls. It would keep less of the TLS path in aws-lc (see the trade-offs), but the
  key exchange, the part that parses attacker input first, would be in aws-lc either way.
- **Require PQ (fail closed).** Refusing a merchant or lightwalletd that offers only X25519 would
  break payments to ordinary servers for a transport property that is not part of the project's
  thesis (the agent boundary is). A downgrade by an active attacker needs a real-time forgery of the
  server's certificate signature, which is not the harvest-now threat this ADR addresses. The
  fallback costs no extra round trip (the client also sends an X25519 share). Revisit if an
  operator asks for it or the servers we use all offer the group.
- **FIPS mode of aws-lc.** Needs cmake and Go at build time, and no requirement asks for it.

## Security and privacy trade-offs

- Protects: the content of recorded TLS sessions (402 challenges, fetched paths and responses,
  payment proofs, broadcast transactions, lightwalletd queries) against a later quantum adversary,
  where the server offers ML-KEM. The hybrid keeps X25519, so the session is no weaker than today if
  ML-KEM turns out to be broken.
- Does not protect: which servers this client talks to, and when (SNI, DNS, IP, timing, sizes);
  the Zcash shielded pool (note encryption and proofs are discrete-log based; a `payTo` the
  attacker learns, from the merchant or otherwise, still feeds the on-chain HNDL attack); the
  server's certificate signature (classical, but only an active, real-time attacker could use
  that); servers without ML-KEM; Tor circuit crypto.
- Scope of the switch: the provider is the whole TLS crypto, not only the key exchange. Signature
  verification, AEAD, HKDF and the TLS random numbers move from `ring` to aws-lc; cipher suites,
  the RSA 2048-bit minimum and certificate-chain validation (rustls-webpki) are unchanged. The
  accepted signature schemes widen (the aws-lc-rs provider also offers ECDSA P-521, and ML-DSA,
  which only matters if a server presents it). The server's key share and ML-KEM ciphertext are
  parsed by aws-lc's C code before the server is authenticated, in the process that holds the
  unlocked seed; that code is reachable by any on-path network attacker or Tor exit. No known bug;
  it is the cost of using a C library on this path, accepted over writing our own glue.
- Supply chain: adds aws-lc-rs 1.19.0 (licence `ISC AND (Apache-2.0 OR ISC)`) and aws-lc-sys 0.47.0
  (licence `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND ...`, all on the
  allow list), a C and assembly library built by a build script (14.1 s of the spike's build on the
  host in the transcript). `ring` stays in the tree (rcgen, rustls-webpki, zcash_client_backend's
  `tor` feature), so both libraries are compiled. The workspace lock already has cc, jobserver and
  pkg-config; it gains aws-lc-rs, aws-lc-sys, cmake (the crate; the cmake program was not needed),
  dunce and fs_extra; the exact diff is recorded with the change. rustls always enables aws-lc-rs'
  `prebuilt-nasm` feature: on Windows the build links 26 prebuilt `.obj` files shipped in
  aws-lc-sys instead of assembling them from source. `cargo deny check` is part of CI (`deny`
  job) and runs on the workspace with this change; a run on the spike's tree on 2026-12-08 reported
  no advisory for aws-lc-sys 0.47.0 (output not kept).
- Fingerprint: our ClientHello changes (an extra 1,216-byte key share and the wider list of
  signature schemes). The provider Arti recommends is `aws-lc-rs` (tor-rtcompat 0.43.0 doc
  comment, `src/impls/rustls.rs:34-45`), so the Tor link layer moves towards upstream Arti, not
  away from it (INFERRED).
- Mixed server fleets: rustls remembers, per server name, the group it last negotiated. After an
  X25519 handshake with one server behind a name, later connections to that name may start with
  X25519 even where another server behind it would accept the hybrid. An attacker cannot force
  this beyond what a downgrade already needs; it means "where the server supports it" holds per
  name, not per connection.
- Availability: a server or middlebox that rejects the larger ClientHello fails outright instead of
  falling back, and this change gives no setting to turn the hybrid group off. None of the servers
  measured did; if one does, the remedy is a later ADR, not a silent fallback.

## Consequences

- Build: needs a C compiler where the daemon is built, as `ring` and the bundled SQLite already
  do. The Docker build stage (`rust:1-bookworm`) and the GitHub Linux runners have one; no cmake
  program was needed on the test host. macOS and Windows CI (manual dispatch) are UNVERIFIED until a
  run.
- Reproducible build: the spike, built twice in different paths by the method of
  `.github/workflows/release.yml`, gave identical SHA-256 on the test host. The release workflow
  must still reproduce zenvoyd itself after the change, with `AWS_LC_SYS_USE_SYSTEM=0` set; both
  A/B builds run on the same runner, so that setting, not the A/B check, is what keeps a host
  AWS-LC out. That run is part of the done criteria.
- Binary size and build time grow. Measured 2026-12-08 (`results/20261208T1616Z-aws-lc-release-build-size-and-reproducibility.md`):
  the stripped release binary grows by 2,751,272 bytes (+3.5 %), a cold release build by about a third on the
  test host, two builds of the same commit in different paths are bit-identical, and the binary links no shared
  libcrypto.
- `docs/INVARIANTS.md` gains a row for the provider check and the tripwire, and
  `docs/threat-model.md` an entry for recorded-traffic decryption by the network actor, with this
  ADR's limits.
- Docs may then say: "Hybrid post-quantum TLS (X25519MLKEM768) to lightwalletd and merchants,
  where the server supports it", with the transcript and the `zenvoyd run` capture, and next to it
  that the Tor paths are not measured. Never "quantum-safe" or "post-quantum wallet".
- Revisit when: rustls changes its default order or drops the hybrid; a lightwalletd or merchant we
  rely on stops offering ML-KEM; a server or middlebox we rely on rejects the larger ClientHello;
  Arti ships PQ circuit handshakes (#211); or `ring` gains ML-KEM.
