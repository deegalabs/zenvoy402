#![no_main]
//! One request line of the agent API. Oracle: see `oracles::ipc`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zenvoy_fuzz::oracles::ipc(data));
