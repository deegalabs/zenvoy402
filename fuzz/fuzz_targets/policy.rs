#![no_main]
//! Hostile `policy.toml` text and host names. Oracle: see `oracles::policy`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zenvoy_fuzz::oracles::policy(data));
