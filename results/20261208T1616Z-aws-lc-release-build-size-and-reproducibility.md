# zenvoyd release build after the aws-lc-rs switch: size, build time, reproducibility (ADR-0040)

Date: 2026-12-08. Host: AMD Ryzen 7 5700X3D (8 cores, 16 threads) under WSL2 (Linux 6.18), toolchain from
`rust-toolchain.toml`. One run of each build; build times are wall clock and include compiling every dependency
from a cold target dir.

## Method

Each build used a fresh `git archive` of its commit, extracted to its own directory, and its own target dir, with
the settings of `.github/workflows/release.yml`: `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`,
`CARGO_PROFILE_RELEASE_STRIP=symbols`, `SOURCE_DATE_EPOCH=0`, `--remap-path-prefix` of the source dir and of
`~/.cargo`, `cargo build --release --locked -p zenvoyd`. `AWS_LC_SYS_USE_SYSTEM=0` came from `.cargo/config.toml`
(forced `[env]`). Builds `a` and `b` are the same commit extracted to two different paths.

## Result

| Build | Commit | Build time | Size (bytes) | SHA-256 |
|---|---|---|---|---|
| main (ring provider) | 76ab941 | 228 s | 79,226,536 | `a831fdd7…c841` |
| a (aws-lc-rs provider) | 0520eeb | 289 s | 81,977,808 | `9fb91525…207a` |
| b (same commit, other path) | 0520eeb | 312 s | 81,977,808 | `9fb91525…207a` |

- `a` and `b` are bit-identical: full SHA-256
  `9fb9152579a3764acaa64e7a887b014d77332870ff76c15473de6e44ceb6207a`.
- The switch adds 2,751,272 bytes (+3.5 %) to the stripped binary and about 61 to 84 s (+27 to 37 %) to a cold release
  build on this host.
- `readelf -d` of build `a` lists only `libgcc_s.so.1`, `libm.so.6`, `libc.so.6` and `ld-linux-x86-64.so.2` as
  NEEDED: no shared libcrypto or libssl, so aws-lc is linked statically from the source aws-lc-sys ships.
- `Cargo.lock` gained exactly five packages: aws-lc-rs 1.19.0, aws-lc-sys 0.47.0, cmake, dunce, fs_extra (ring
  stays, for zcash_client_backend's Tor path).

## What this does not show

- That the release workflow on GitHub's runner reproduces it: that is checked when the workflow runs (its A/B step
  and the new "No shared libcrypto" step).
- Reproducibility across hosts or toolchain installs; both builds ran on one host.
- Build times are n=1 per build on a busy development machine; treat them as an order of magnitude.
- Anything about macOS or Windows builds.
