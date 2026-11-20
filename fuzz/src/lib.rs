//! Entry functions of the fuzz targets (see `oracles.rs`). The daemon's request parser is
//! included from its source file, because `zenvoyd` is a binary crate.
#[path = "../oracles.rs"]
pub mod oracles;
#[path = "../../crates/zenvoyd/src/wire.rs"]
pub mod wire;
