//! Library surface for `router`'s own modules - exists so sibling crates in this workspace
//! (`slipmesh-talos`, generating the config this daemon reads, rather than reading it) can reuse the
//! real rendering of `bird.conf` instead of duplicating it. `main.rs` is a thin binary entry point
//! over this same module tree, not a separate copy.

/// Talks netlink (address bookkeeping around BIRD). Gated so `slipmesh-talos` can reuse `bird_conf`
/// without building rtnetlink, which does not exist off Linux.
#[cfg(feature = "runtime")]
pub mod bird;
pub mod bird_conf;
/// Runs the `bird` child process, which `slipmesh-talos` has no business doing.
#[cfg(feature = "runtime")]
pub mod bird_process;
/// Speaks BIRD's control protocol over a unix socket, which is a runtime concern and not portable;
/// `bird_conf` does not touch it.
#[cfg(feature = "runtime")]
pub mod birdc;
/// Spawns a child process, which `slipmesh-talos` has no business doing.
#[cfg(feature = "runtime")]
pub mod exporter;
