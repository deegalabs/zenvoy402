# ADR-0040: Hybrid post-quantum key exchange to lightwalletd and merchants (aws-lc-rs provider)

- **Status:** Proposed
- **Date:** 2026-12-08

## Context

zenvoyd makes five kinds of outbound TLS connection: gRPC to lightwalletd (tonic), gRPC to
lightwalletd through Tor (zcash_client_backend 0.25.0 `src/tor/grpc.rs:56`, tonic again), HTTPS to
merchants (reqwest), HTTPS to merchants through Tor (zcash_client_backend `src/tor/http.rs:378`,
`ClientConfig::builder()`), and the Arti link layer to Tor relays. All take the rustls *process
default* `CryptoProvider` first: tonic 0.14.9 `src/transport/channel/service/tls.rs:78`, reqwest
0.12.28 `src/async_impl/client.rs:763`, Arti tor-rtcompat 0.43.0 `src/impls/rustls.rs:34-45` (the
application is responsible for calling `CryptoProvider::install_default()`). zcash_client_backend's
Tor client installs `ring` itself only when no default exists yet (`src/tor.rs:146`), so the order
of installation matters. `zenvoyd doctor` returns before the install and makes no connection. zenvoyd installs `ring` as that
default (`crates/zenvoyd/src/main.rs:373`). All read 2026-12-08.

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

Why it matters: an observer who records our traffic today (a network operator, a Tor exit for the
`--tor` path) and later gets a cryptographically relevant quantum computer can recover an X25519
session key and read the session: which URLs this client fetched, when, the amounts it paid, and
our lightwalletd queries, which show what the wallet looks at. The main gain is unlinking this client
from that record. The merchant `payTo` is a weaker reason: a domain pays one pinned address and the
402 is unauthenticated, so anyone can ask the merchant for it, and with it try the
harvest-now-decrypt-later attack on the notes paid to it (ZIP 2005 rationale, read 2026-12-07; hub
research note 2026-12-07-post-quantum-check). Hybrid key exchange removes the transport part of that
exposure. It does nothing for the Zcash pool itself.

## Decision

1. zenvoyd installs the `aws-lc-rs` provider as the process default, in place of `ring`, at the
   same place in `main.rs`, before any TLS client is built. The workspace `rustls` dependency
   enables `aws_lc_rs` and `prefer-post-quantum`; `tokio-rustls` in zenvoyd follows. Through the
   process default this applies to all four connection kinds above. No per-client provider
   override is added (one place for the rule).
2. Key-exchange preference is the provider's default order: X25519MLKEM768, X25519, secp256r1,
   secp384r1. **PQ is not required (no fail closed).** A server without ML-KEM gets X25519. The
   policy has no knob for it in this change.
3. Tests: the provider zenvoyd installs offers X25519MLKEM768 first; zenvoyd's real merchant
   client negotiates X25519MLKEM768 against a local `aws-lc-rs` server and X25519 against a
   `ring`-only one (read on the server side). Tests get the product provider through one shared
   helper, and servers that must be `ring`-only get it passed explicitly, so no test result depends
   on which test installed the process default first. A source tripwire keeps a single install
   site. The lightwalletd path (tonic) exposes no negotiated group; it rests on the spike's
   capture, redone against the provider zenvoyd builds with. The Tor paths are not measured.
4. If installing the provider fails because another one is already installed, or the installed
   default does not offer X25519MLKEM768 first (a build without `prefer-post-quantum`), zenvoyd
   refuses to start: it would otherwise run without the property this ADR claims.
5. The demo merchant moves to `aws-lc-rs` as well, so the local playground shows the PQ group. It
   is demo code; the change is for the demonstration only. `demo/gate2-cipherpay` stays on `ring`
   (a recorded gate run; nothing to show there).
6. Arti's relay links also get the hybrid group where a relay offers it. This is a side effect of
   the process default and is not claimed: Tor circuit handshakes (ntor v3) stay classical, and Arti
   PQ is tracked in #211.

## Alternatives rejected

- **Keep `ring`, no PQ.** Smallest tree, no C build. Leaves every recorded session readable to a
  future quantum adversary, including the `payTo` that feeds the on-chain HNDL attack. The
  measurement shows the servers we use already offer the hybrid group, so the gain is real today.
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
  in step with rustls. No gain over decision 1.
- **Require PQ (fail closed).** Refusing a merchant or lightwalletd that offers only X25519 would
  break payments to ordinary servers for a transport property that is not part of the project's
  thesis (the agent boundary is). A downgrade by an active attacker needs a real-time forgery of the
  server's certificate signature, which is not the harvest-now threat this ADR addresses. The
  fallback costs no extra round trip (the client also sends an X25519 share). Revisit if an
  operator asks for it or the servers we use all offer the group.
- **FIPS mode of aws-lc.** Needs cmake and Go at build time, and no requirement asks for it.

## Security and privacy trade-offs

- Protects: confidentiality of recorded TLS sessions (lightwalletd queries, 402 challenges,
  `payTo`, URLs, amounts) against a later quantum adversary, where the server offers ML-KEM. The
  hybrid keeps X25519, so the session is no weaker than today if ML-KEM turns out to be broken.
- Does not protect: the Zcash shielded pool (note encryption and proofs are discrete-log based; a
  `payTo` the attacker learns elsewhere, for example from the merchant's own pages, still feeds the
  on-chain HNDL attack); the server's certificate signature (classical, but only an active,
  real-time attacker could use that); servers without ML-KEM; Tor circuit crypto.
- Supply chain: adds aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0, a C/assembly library built from
  source by a build script (14.1 s of the spike's build on the host in the transcript). `ring` stays
  in the tree (rcgen, rustls-webpki, zcash_client_backend's `tor` feature), so both libraries are
  compiled. On the spike's tree the lock gains aws-lc-rs, aws-lc-sys and their build helpers cc,
  cmake (the crate; the cmake program was not needed), dunce, fs_extra, jobserver and pkg-config;
  the workspace diff is recorded after the change. `cargo deny check` with the repository's `deny.toml` on the spike's tree: advisories,
  bans, licences, sources all ok (aws-lc-sys `ISC AND (Apache-2.0 OR ISC)`; aws-lc-rs ISC, Apache-2.0,
  MIT and BSD-3-Clause terms, all on the allow list). To re-run on the workspace after the change.
- Fingerprint: our ClientHello changes (an extra 1,216-byte key share). The provider Arti recommends
  is `aws-lc-rs` (tor-rtcompat 0.43.0 doc comment, `src/impls/rustls.rs:34-45`), so the Tor link
  layer moves towards upstream Arti, not away from it (INFERRED).
- Availability: a server or middlebox that rejects the larger ClientHello fails outright instead of
  falling back, and this change gives no setting to turn the hybrid group off. None of the servers
  measured did; if one does, the remedy is a later ADR, not a silent fallback.

## Consequences

- Build: needs a C compiler (gcc or clang) where the daemon is built. The Docker build stage
  (`rust:1-bookworm`) and the GitHub Linux runners have one; no cmake was needed on the test host.
  macOS and Windows CI (manual dispatch) are UNVERIFIED until a run: rustls enables aws-lc-rs'
  `prebuilt-nasm` for Windows.
- Reproducible build: the spike, built twice in different paths by the method of
  `.github/workflows/release.yml`, gave identical SHA-256 on the test host. The release workflow
  must still reproduce zenvoyd itself after the change; that run is part of the done criteria.
- Binary size and build time grow (to measure on zenvoyd after the change and record next to
  this ADR).
- Docs may then say: "Hybrid post-quantum TLS (X25519MLKEM768) to lightwalletd and merchants,
  where the server supports it", with the transcript. Never "quantum-safe" or "post-quantum
  wallet".
- Revisit when: rustls changes its default order or drops the hybrid; a lightwalletd or merchant we
  rely on stops offering ML-KEM; Arti ships PQ circuit handshakes (#211); or `ring` gains ML-KEM.
