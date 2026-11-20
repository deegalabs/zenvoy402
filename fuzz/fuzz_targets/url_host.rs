#![no_main]
//! The URL of an agent request and the host the guard decides on. Oracle: see `oracles::url_host`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zenvoy_fuzz::oracles::url_host(data));
