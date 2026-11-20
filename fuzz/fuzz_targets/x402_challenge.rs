#![no_main]
//! Hostile `PAYMENT-REQUIRED` / `PAYMENT-RESPONSE` header text. Oracle: see `oracles::challenge`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zenvoy_fuzz::oracles::challenge(data));
