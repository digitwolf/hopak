//! Deterministic in-memory [`WgBackend`] for userspace member execution, FFI testing, and Miri checks.
//!
//! Performs zero OS I/O and returns ready futures (`std::future::ready`), faithfully enforcing the peer
//! table semantics of `DESIGN.md` section 5.2 (including bounded peer capacity, `SetEndpoint`,
//! `SetEndpointIf`, `SetKeepalive`, `Remove`, and `snapshot`).

use std::collections::BTreeMap;
use std::future::ready;
use std::net::SocketAddr;
use std::time::Duration;

use hopak_core::{BackendCaps, DeviceId, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend, WgError};
use hopak_proto::WgPublicKey;

/// Maximum peer entries permitted on a mobile userspace mesh device (DESIGN.md section 11.2).
pub const MAX_PEERS: usize = 64;

/// State of one configured peer inside [`MemoryBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryPeer {
    /// Allowed IP prefixes of this peer.
    pub allowed_ips: Vec<IpNet>,
    /// Persistent keepalive interval in seconds (0 = disabled).
    pub keepalive_s: u16,
    /// Current endpoint of this peer.
    pub endpoint: Option<SocketAddr>,
    /// Simulated handshake age.
    pub handshake_age: Option<Duration>,
    /// Simulated received bytes.
    pub rx_bytes: u64,
    /// Simulated transmitted bytes.
    pub tx_bytes: u64,
}

/// Pure safe, I/O-free [`WgBackend`] storing peer table state in memory.
#[derive(Debug)]
pub struct MemoryBackend {
    device: DeviceId,
    configured: bool,
    listen_port: u16,
    mtu: u16,
    public_key: Option<WgPublicKey>,
    peers: BTreeMap<WgPublicKey, MemoryPeer>,
    max_peers: usize,
    fail_next_apply: bool,
}

impl MemoryBackend {
    /// Creates an unconfigured in-memory backend for `device` bounded to [`MAX_PEERS`].
    pub fn new(device: DeviceId) -> Self {
        Self {
            device,
            configured: false,
            listen_port: 0,
            mtu: 0,
            public_key: None,
            peers: BTreeMap::new(),
            max_peers: MAX_PEERS,
            fail_next_apply: false,
        }
    }

    /// Returns whether [`WgBackend::configure`] has been called successfully.
    #[inline]
    pub const fn is_configured(&self) -> bool {
        self.configured
    }

    /// Returns the configured listen port, or 0 before configuration.
    #[inline]
    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// Returns the configured device MTU, or 0 before configuration.
    #[inline]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Returns the public key derived from the last configured private key.
    #[inline]
    pub const fn public_key(&self) -> Option<WgPublicKey> {
        self.public_key
    }

    /// Returns the number of currently installed peers.
    #[inline]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Looks up a configured peer by public key.
    pub fn peer(&self, key: &WgPublicKey) -> Option<&MemoryPeer> {
        self.peers.get(key)
    }

    /// Looks up a configured peer mutably (for tests simulating handshakes, roaming, or traffic counters).
    pub fn peer_mut(&mut self, key: &WgPublicKey) -> Option<&mut MemoryPeer> {
        self.peers.get_mut(key)
    }

    /// Injects a single transient `WgError::Busy` failure on the next [`WgBackend::apply`] call.
    pub fn inject_apply_failure(&mut self) {
        self.fail_next_apply = true;
    }

    /// Simulates a live handshake and traffic counters for `key` (returns `false` if peer is absent).
    pub fn record_traffic(
        &mut self,
        key: &WgPublicKey,
        handshake_age: Duration,
        rx_delta: u64,
        tx_delta: u64,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(key) else {
            return false;
        };
        peer.handshake_age = Some(handshake_age);
        peer.rx_bytes = peer.rx_bytes.saturating_add(rx_delta);
        peer.tx_bytes = peer.tx_bytes.saturating_add(tx_delta);
        true
    }
}

impl WgBackend for MemoryBackend {
    fn caps(&self) -> BackendCaps {
        BackendCaps {
            survives_agent_restart: false,
            poll_only: true,
        }
    }

    fn configure(&mut self, dev: &DeviceSpec) -> impl Future<Output = Result<(), WgError>> + Send {
        if dev.device != self.device {
            return ready(Err(WgError::NoDevice));
        }
        if dev.listen_port == 0 || dev.mtu < 1280 {
            return ready(Err(WgError::Other(
                "invalid listen port or MTU below 1280".to_owned(),
            )));
        }
        let next_pub = dev.private_key.public_key();
        if self.public_key.is_some_and(|prev| prev != next_pub) {
            // Changing the private key ends every existing session (DESIGN.md section 5.2).
            for peer in self.peers.values_mut() {
                peer.handshake_age = None;
            }
        }
        self.public_key = Some(next_pub);
        self.listen_port = dev.listen_port;
        self.mtu = dev.mtu;
        self.configured = true;
        ready(Ok(()))
    }

    fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> + Send {
        if !self.configured {
            return ready(Err(WgError::NoDevice));
        }
        if self.fail_next_apply {
            self.fail_next_apply = false;
            return ready(Err(WgError::Busy));
        }
        for op in ops {
            match op {
                PeerOp::Upsert {
                    key,
                    allowed_ips,
                    keepalive_s,
                    initial_endpoint,
                    ..
                } => {
                    if let Some(existing) = self.peers.get_mut(key) {
                        existing.allowed_ips.clone_from(allowed_ips);
                        existing.keepalive_s = *keepalive_s;
                    } else {
                        if self.peers.len() >= self.max_peers {
                            return ready(Err(WgError::Busy));
                        }
                        self.peers.insert(
                            *key,
                            MemoryPeer {
                                allowed_ips: allowed_ips.clone(),
                                keepalive_s: *keepalive_s,
                                endpoint: *initial_endpoint,
                                handshake_age: None,
                                rx_bytes: 0,
                                tx_bytes: 0,
                            },
                        );
                    }
                }
                PeerOp::SetKeepalive { key, keepalive_s } => {
                    if let Some(peer) = self.peers.get_mut(key) {
                        peer.keepalive_s = *keepalive_s;
                    }
                }
                PeerOp::SetEndpoint { key, endpoint } => {
                    if let Some(peer) = self.peers.get_mut(key) {
                        peer.endpoint = Some(*endpoint);
                    }
                }
                PeerOp::SetEndpointIf {
                    key,
                    expect,
                    endpoint,
                } => {
                    if let Some(peer) = self.peers.get_mut(key)
                        && peer.endpoint == Some(*expect)
                    {
                        peer.endpoint = Some(*endpoint);
                    }
                }
                PeerOp::Remove { key } => {
                    self.peers.remove(key);
                }
            }
        }
        ready(Ok(()))
    }

    fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> + Send {
        if !self.configured {
            return ready(Err(WgError::NoDevice));
        }
        let stats = self
            .peers
            .iter()
            .map(|(key, peer)| PeerStats {
                key: *key,
                endpoint: peer.endpoint,
                handshake_age: peer.handshake_age,
                rx_bytes: peer.rx_bytes,
                tx_bytes: peer.tx_bytes,
            })
            .collect();
        ready(Ok(stats))
    }
}
