//! Spoke mode for the wgmesh iOS app: the packet-tunnel extension runs WireGuard itself, with GotaTun, as a
//! plain spoke of the hub's gateway interface `wgm-gw0`, from the same wg-quick text the hub prints for the
//! stock WireGuard app (DESIGN.md sections 9.1, 9.4 and 11.2). Full mesh membership (M4) later reuses this
//! engine.
//!
//! - [`config`] parses that text strictly; the keys live in buffers that wipe themselves.
//! - [`summary`] gives Swift the public part (addresses, routes, MTU, endpoint) for the network settings.
//! - [`engine`] runs one GotaTun device with one peer on the TUN descriptor, on one tokio runtime with two
//!   workers, with sleep, wake, network-change and status operations.
//! - [`ffi`] is the C ABI of `include/wgm_spoke.h`.
//! - [`tun`] and the private `udp` module are GotaTun's transports: the TUN descriptor (Linux TUN or iOS
//!   utun framing) and one dual-stack UDP socket the engine owns.
//!
//! The crate stands outside the Cargo workspace. It is its own composition root: it builds the runtime
//! (section 12.4 allows that only there) and is linked into the extension as a static library. `unsafe` is
//! allowed in two modules only, [`ffi`] and [`tun`]; the crate root denies it everywhere else.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod config;
pub mod engine;
pub mod ffi;
pub mod logging;
pub mod summary;
pub mod tun;
mod udp;

pub use engine::{Engine, EngineError, NetChange, State, Status};
pub use tun::Framing;
