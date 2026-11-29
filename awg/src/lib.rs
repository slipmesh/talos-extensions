//! The daemon's modules; `main.rs` is a thin binary entry point over them. Its config is
//! `sliplib_config::awg`, its interfaces and handshakes `sliplib_awg`'s.

pub mod gc;
pub mod metrics;
