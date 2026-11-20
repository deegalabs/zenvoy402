//! `zenvoyd doctor`: a per-check, point-in-time self-test of a deployment (ADR-0028, #34).

// Wired into `main` in the last commit of this change; until then only tests reach it.
#![allow(dead_code, unused_imports)]

pub mod escape;
pub mod sys;
pub mod trust;
