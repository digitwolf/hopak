//! The backend contract (DESIGN.md section 5.2): the port through which the core drives a WireGuard
//! device, and the types that cross it.
//!
//! The port lives here, in the crate that decides what a device must hold, so that neither implementation
//! depends on the other: the kernel backend links the netlink crates, which do not build for Apple
//! targets, and the userspace engine links GotaTun.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use wgmesh_proto::WgPublicKey;
use wgmesh_trust::{Psk, WgSecretKey};

use crate::error::WgError;
use crate::net::IpNet;

/// One of the two WireGuard devices a node can have (DESIGN.md section 5.4 and section 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceId {
    /// The mesh device, `wgm0` on Linux: the node's sessions with other nodes, under its mesh key. Every
    /// node has it.
    Mesh,
    /// The spoke device, `wgm-gw0` on Linux: a gateway's sessions with its stock spokes, under the gateway
    /// key, which is long-lived because every spoke configuration pins it. Only a gateway has it.
    Gateway,
}

impl DeviceId {
    /// The name of the Linux interface: `wgm0` or `wgm-gw0`.
    pub const fn interface(self) -> &'static str {
        match self {
            Self::Mesh => "wgm0",
            Self::Gateway => "wgm-gw0",
        }
    }
}

impl fmt::Display for DeviceId {
    /// Writes the interface name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.interface())
    }
}

/// What a backend can and cannot do, so that a difference between backends is data the caller reads and
/// not a method that silently does something else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCaps {
    /// Whether the device and its sessions outlive the process that configured them. True for the kernel:
    /// an agent that starts finds a live device and reconciles against it, never writing the endpoint of a
    /// peer that exists. False for the userspace engine, which starts empty.
    pub survives_agent_restart: bool,
    /// Whether the device's state is learnt by [`WgBackend::snapshot`] alone, with no notification when an
    /// endpoint roams or a handshake completes. True for both backends of version one; the kernel's reads
    /// are whole-device dumps.
    pub poll_only: bool,
}

/// What a device is before it has peers: which of the two it is, its private key, its UDP port and its MTU.
///
/// The private key is the mesh key or the gateway key, the port is the one the node's record announces
/// (`wg_port` or `gw_port`), and the MTU is the device MTU of DESIGN.md section 5.6, which the netmap gives
/// ([`Device::mtu`](crate::Device::mtu)). The value holds a secret, so it cannot be copied or compared, and its `Debug`
/// shows the key's fingerprint.
#[derive(Debug)]
pub struct DeviceSpec {
    /// Which device this is.
    pub device: DeviceId,
    /// The device's WireGuard private key. Replacing the key of a live device ends every session on it.
    pub private_key: WgSecretKey,
    /// The UDP port the device listens on, never 0.
    pub listen_port: u16,
    /// The device MTU in bytes: the roster's `mtu` + 80 on the mesh device and the roster's `mtu` on the
    /// spoke device (DESIGN.md section 5.6). A backend that cannot set it refuses the spec.
    pub mtu: u16,
}

/// One change to the peers of a device (DESIGN.md section 5.2).
///
/// A list of them is applied in order, and the order carries meaning: the netmap differ puts a change that
/// frees an address before the one that gives it to another peer ([`diff`](crate::diff)).
///
/// Only [`Self::Upsert`] creates a peer. The three operations that set one thing of a peer change nothing
/// on a device that does not hold the peer, and never create it: a peer made that way would have a key and
/// no allowed address, and nothing would remove it again.
///
/// The value may hold a preshared key, so it cannot be copied or compared, and its `Debug` shows that
/// key's fingerprint.
#[derive(Debug)]
pub enum PeerOp {
    /// Creates the peer, or brings an existing one to this configuration. It is declarative: what it names
    /// is what the peer has afterwards.
    ///
    /// A backend applies it as a difference against the peer's current state, so that a live peer is never
    /// without its unchanged prefixes: addresses the peer lacks are added, those it should no longer have
    /// are removed, and the session is kept. A backend need not take a prefix from another peer that still
    /// holds it (GotaTun does not), which is why the differ orders the list.
    Upsert {
        /// The peer's WireGuard public key, which is its identity on the device.
        key: WgPublicKey,
        /// The preshared key; `None` clears one that is set. Only a spoke has one in version one.
        psk: Option<Psk>,
        /// The allowed addresses, all of them (DESIGN.md section 7.2).
        allowed_ips: Vec<IpNet>,
        /// The persistent keepalive interval in seconds; 0 turns it off.
        keepalive_s: u16,
        /// The endpoint a new peer starts with. It applies only when this operation creates the peer and is
        /// ignored for a peer that exists: a kernel peer created with a keepalive and no endpoint builds a
        /// handshake initiation, drops it, and is rate-limited for 5 s, and the endpoint of an existing
        /// peer is where its traffic goes, which only the path rules may change (section 6.1).
        initial_endpoint: Option<SocketAddr>,
    },
    /// Sets the persistent keepalive interval of an existing peer, in seconds; 0 turns it off. A change
    /// from 0 makes the kernel send one keepalive at once (DESIGN.md section 5.7). It creates no peer.
    SetKeepalive {
        /// The peer.
        key: WgPublicKey,
        /// The interval in seconds.
        keepalive_s: u16,
    },
    /// Writes the endpoint of an existing peer and keeps its session (guarantee C2). It creates no peer.
    SetEndpoint {
        /// The peer.
        key: WgPublicKey,
        /// Where the peer's traffic goes from now on, until WireGuard roams it away.
        endpoint: SocketAddr,
    },
    /// Writes the endpoint of an existing peer only if it is `expect` now: read back, compare, write. It
    /// is not atomic on the kernel, where an authenticated packet can move the endpoint between the read
    /// and the write, and the endpoint afterwards proves nothing: an endpoint the agent wrote looks
    /// exactly like one WireGuard roamed to (DESIGN.md sections 5.2 and 6.4). It creates no peer.
    SetEndpointIf {
        /// The peer.
        key: WgPublicKey,
        /// The endpoint the peer must have for the write to happen.
        expect: SocketAddr,
        /// The endpoint to write.
        endpoint: SocketAddr,
    },
    /// Removes the peer with its session keys. Removing a peer that does not exist is no error.
    Remove {
        /// The peer.
        key: WgPublicKey,
    },
}

impl PeerOp {
    /// The peer the operation is about.
    pub const fn key(&self) -> WgPublicKey {
        match self {
            Self::Upsert { key, .. }
            | Self::SetKeepalive { key, .. }
            | Self::SetEndpoint { key, .. }
            | Self::SetEndpointIf { key, .. }
            | Self::Remove { key } => *key,
        }
    }
}

/// What a device reports about one peer in a snapshot (DESIGN.md section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStats {
    /// The peer's WireGuard public key.
    pub key: WgPublicKey,
    /// The current endpoint: where the peer's traffic goes now, written by the agent or roamed to by
    /// WireGuard. `None` for a peer that has none yet.
    pub endpoint: Option<SocketAddr>,
    /// How long ago the last handshake completed, or `None` if none has, or if the backend cannot tell.
    /// The kernel reports a wall-clock stamp; its backend turns the stamp into an age when it reads it and
    /// gives `None` for a negative or implausible one. A healthy idle session shows ages up to 180 s, so a
    /// missing handshake is never a prompt signal (section 5.7).
    pub handshake_age: Option<Duration>,
    /// The bytes received from the peer. It rises for data packets (guarantee C5); the kernel also counts
    /// handshake messages and keepalives here, and GotaTun does not.
    pub rx_bytes: u64,
    /// The bytes sent to the peer. Both backends count keepalives here.
    pub tx_bytes: u64,
}

/// A WireGuard device as the core drives it: the port of DESIGN.md section 5.2.
///
/// Implemented by the kernel backend (netlink), by the userspace engine (GotaTun) and by the simulator's
/// model. One value is one device, [`DeviceId::Mesh`] or [`DeviceId::Gateway`]. It is used through
/// generics, as `B: WgBackend`, and never as a trait object: the methods return futures, which makes the
/// trait not dyn compatible on purpose. An implementation that awaits writes `async fn`; one that never
/// waits returns `std::future::ready(…)` from a plain `fn`.
///
/// # The contract
///
/// Every implementation guarantees the following. The path rules of DESIGN.md section 6 are built on these
/// rows and on nothing else a backend happens to do. The namespace rig pins each row on the kernel backend
/// and on the engine, and the simulator's model asserts the same list (section 14).
///
/// | # | Guarantee |
/// |---|---|
/// | C1 | Any authenticated packet from a peer moves that peer's endpoint to the packet's source |
/// | C2 | [`PeerOp::SetEndpoint`] keeps the session: no new handshake is needed after it |
/// | C3 | [`WgBackend::snapshot`] returns the current endpoint of every peer |
/// | C4 | A queued data packet for a peer with no session starts a handshake to the current endpoint |
/// | C5 | [`PeerStats::rx_bytes`] rises for data packets received from the peer |
/// | C6 | An endpoint inside a prefix that another peer owns nests the session inside that peer's |
/// | C7 | While a peer is pinned, its nested datagrams cannot move its endpoint to a relay handle |
///
/// C6 is what makes a relay handle work: the encrypted datagram for the peer is routed back into the
/// device and encrypted again for the relay (section 5.4). C7 is the pin of section 6.4; the pin itself is
/// set outside this port (a filter set on Linux, the nesting transport in the engine), and the backend's
/// part is that nothing else moves the endpoint to the handle meanwhile.
///
/// Where implementations may differ, the difference is stated on the item it concerns: what the byte
/// counters include ([`PeerStats`]), how [`PeerOp::Upsert`] takes over a prefix, that
/// [`PeerOp::SetEndpointIf`] is not atomic, and what [`BackendCaps`] reports.
///
/// # Errors
///
/// Every method fails with a [`WgError`]. Whether a list of operations that failed was applied in part is
/// not promised: the caller learns the device's state from the next snapshot.
pub trait WgBackend: Send {
    /// What this backend can do. It is constant for the life of the value.
    fn caps(&self) -> BackendCaps;

    /// Sets the device's private key and listen port. Peers that the device already holds stay as they
    /// are, with their endpoints; a changed private key ends their sessions.
    fn configure(&mut self, dev: &DeviceSpec) -> impl Future<Output = Result<(), WgError>> + Send;

    /// Applies the operations in the order of the list.
    fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> + Send;

    /// Reads every peer of the device: its endpoint, its handshake age and its byte counters, in no
    /// particular order.
    fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> + Send;
}

// Operations and snapshots travel between the task that owns the state machines and the one that owns the
// device.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<DeviceSpec>();
    shared::<PeerOp>();
    shared::<PeerStats>();
    shared::<BackendCaps>();
};
