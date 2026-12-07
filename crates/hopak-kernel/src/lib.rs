//! The kernel WireGuard backend of hopak: [`WgBackend`](hopak_core::WgBackend) on Linux's in-kernel
//! WireGuard, over generic netlink, with the link itself over route netlink (DESIGN.md sections 5.1, 5.2 and
//! 5.6).
//!
//! It is a ring 2 adapter. It implements the port that `hopak-core` owns, for one device at a time: the
//! mesh device `hpk0` or the spoke device `hpk-gw0`. It owns the netlink sockets it uses and nothing else:
//! addresses, routes and the filter belong to the host adapter, and the link is left down for it to bring
//! up once peers and endpoints are configured (section 5.2, "Creation").
//!
//! | Need | Use |
//! |---|---|
//! | Drive `hpk0` or `hpk-gw0` | [`KernelBackend::open`] on the runtime, then the methods of `WgBackend` |
//! | Tell why it failed | [`KernelError`], [`Request`]; `WgError` takes it with `From` |
//!
//! # How the port's rules are kept on the kernel
//!
//! - **`configure`** creates the link with the MTU of the spec when it is absent, or sets that MTU on the
//!   link that is there, and sets the private key and the listen port. It sends neither the replace-peers
//!   flag nor any peer, and the kernel changes neither key nor port when they are unchanged, so an agent
//!   that restarts beside a live device keeps its sessions.
//! - **`Upsert`** of a peer the device lacks creates it in one message with its keepalive, preshared key,
//!   allowed addresses and `initial_endpoint`. Of a peer the device holds, it sends the preshared key (32
//!   zero bytes clear it), the keepalive only if it changed, and the difference of the allowed addresses:
//!   additions without the replace flag, removals with `WGALLOWEDIP_F_REMOVE_ME`, or, on a kernel that
//!   refuses that flag, the whole list with the replace flag. It never writes the endpoint of a peer that
//!   exists. The difference is taken against a dump read for the list, which the backend keeps up to date
//!   as it applies the list's operations.
//! - **`SetKeepalive`, `SetEndpoint` and `SetEndpointIf`** carry `WGPEER_F_UPDATE_ONLY`, so they create no
//!   peer. `SetEndpointIf` reads the device, compares and writes; it is not atomic.
//! - **`Remove`** of a peer the device lacks is no error.
//! - **`snapshot`** dumps the device and turns each handshake's wall-clock stamp into an age at the moment
//!   of reading; a stamp that is zero, malformed, in the future or before 2020 gives `None`.
//!
//! # Guarantees
//!
//! - **No key is logged or kept.** The private key and preshared keys leave the process only in netlink
//!   messages. The backend uses its own generic netlink socket rather than `nl-wireguard`, whose transport
//!   logs whole messages, keys included. Send buffers, receive buffers and parsed dumps are zeroed once used,
//!   and a refused request is not echoed back with its keys (`NETLINK_CAP_ACK`). Copies inside the
//!   dependencies' value types are wiped too, a reply to an earlier request is skipped unparsed, and a
//!   message whose request fails before it is sent is wiped as well. Device dumps are parsed directly from
//!   the zeroized receive buffer without copying private or preshared keys onto the heap (ISSUES #39). Out
//!   of reach: what the kernel and the stack hold.
//! - **No task, no runtime.** Every call runs on the caller's task. It needs a Tokio runtime with I/O and
//!   time enabled, such as the agent's current-thread runtime (section 12.4), and every wait for the kernel
//!   is under a time-out of 5 s.
//! - **Panic-free and unsafe-free.** Every function returns a value or a typed error.
//! - **Linux only.** On any other operating system the crate is empty and links nothing.
//!
//! # Example
//!
//! ```no_run
//! use hopak_core::{DeviceId, DeviceSpec, PeerOp, WgBackend, WgError};
//! use hopak_kernel::KernelBackend;
//! use hopak_trust::WgSecretKey;
//!
//! # async fn run(private_key: WgSecretKey, ops: Vec<PeerOp>) -> Result<(), Box<dyn std::error::Error>> {
//! let mut backend = KernelBackend::open(DeviceId::Mesh)?;
//! // The mesh device for the default mesh MTU of 1280.
//! let spec = DeviceSpec { device: DeviceId::Mesh, private_key, listen_port: 51821, mtu: 1360 };
//! backend.configure(&spec).await?;
//! backend.apply(&ops).await?;
//! let peers = backend.snapshot().await?;
//! let without_handshake = peers.iter().filter(|peer| peer.handshake_age.is_none()).count();
//! # let _ = without_handshake;
//! # Ok(())
//! # }
//! ```
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests may panic to pinpoint assertion failures"
    )
)]

mod backend;
mod device;
mod dump;
mod error;
mod genl;
mod handshake;
mod link;
mod message;

pub use backend::KernelBackend;
pub use error::{KernelError, Request};
