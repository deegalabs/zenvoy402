#![no_main]
//! The memo-binding extension inside an otherwise valid option. Oracle: see `oracles::memo`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zenvoy_fuzz::oracles::memo(data));
