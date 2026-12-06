//! [`KernelBackend`]: the port of DESIGN.md section 5.2 on in-kernel WireGuard.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use hopak_core::{BackendCaps, DeviceId, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend, WgError};
use hopak_proto::WgPublicKey;
use hopak_trust::Psk;
use netlink_packet_wireguard::WireguardTimeSpec;

use crate::device::{DeviceState, PeerState, PrefixChange};
use crate::error::{EINVAL, KernelError, Request};
use crate::genl::Genl;
use crate::handshake::handshake_age;
use crate::link::{self, Created, MIN_MTU};
use crate::message::{self, Removal};

/// How often a dump that a change to the device interrupted is read again before the read fails as busy.
const DUMP_ATTEMPTS: u32 = 3;

/// One kernel WireGuard device, `hpk0` or `hpk-gw0`, driven over netlink (DESIGN.md sections 5.1 and 5.2).
///
/// The device and its sessions outlive the process: [`WgBackend::caps`] says so, and a backend opened beside
/// a live device changes no endpoint of a peer that exists. Its methods take `&mut self`, so one request runs
/// at a time, as the agent's single driver task issues them.
///
/// It needs a Tokio runtime with I/O and time enabled; [`KernelBackend::open`] must be called on it.
pub struct KernelBackend {
    device: DeviceId,
    ifname: &'static str,
    genl: Genl,
    /// How allowed addresses are removed. It starts with `WGALLOWEDIP_F_REMOVE_ME` and falls back to the
    /// replace flag, for the life of the value, the first time the kernel refuses the flag.
    removal: Removal,
}

impl fmt::Debug for KernelBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelBackend")
            .field("device", &self.device)
            .field("ifname", &self.ifname)
            .field("removal", &self.removal)
            .finish_non_exhaustive()
    }
}

impl KernelBackend {
    /// Opens the backend of one device.
    ///
    /// Nothing on the device changes until [`WgBackend::configure`], which creates the link if it is absent,
    /// with the device MTU of its [`DeviceSpec`]. It must be called inside a Tokio runtime with I/O and time
    /// enabled, which registers the socket.
    ///
    /// # Errors
    ///
    /// [`KernelError::NoRuntime`] outside a Tokio runtime, and [`KernelError::Socket`] when no netlink socket
    /// can be opened.
    pub fn open(device: DeviceId) -> Result<Self, KernelError> {
        Self::open_named(device, device.interface())
    }

    /// Opens an isolated kernel WireGuard backend for the Edge Shield third-party VPN provider interface
    /// (`hpk-ext0`, `DESIGN.md` section 5.10). Uses the exact same zeroizing netlink path as `hpk0` while
    /// keeping third-party keys strictly separated from Hopak mesh/gateway interfaces.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_external() -> Result<Self, KernelError> {
        Self::open_named(DeviceId::Mesh, hopak_core::edge::EXT_EXIT_INTERFACE)
    }

    fn open_named(device: DeviceId, ifname: &'static str) -> Result<Self, KernelError> {
        // Registering a socket outside a runtime panics inside Tokio; refuse instead.
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(KernelError::NoRuntime);
        }
        Ok(Self {
            device,
            ifname,
            genl: Genl::open()?,
            removal: Removal::RemoveMe,
        })
    }

    /// The device this backend drives.
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Reads the allowed addresses of every peer, in rising order, for diagnostics and tests: the port's
    /// snapshot does not carry them.
    ///
    /// # Errors
    ///
    /// As [`WgBackend::snapshot`], before the mapping onto `WgError`.
    pub async fn allowed_ips(&mut self) -> Result<BTreeMap<WgPublicKey, Vec<IpNet>>, KernelError> {
        let state = self.read().await?;
        Ok(state
            .peers
            .into_iter()
            .map(|(key, peer)| (key, peer.allowed_ips.into_iter().collect()))
            .collect())
    }

    fn ifname(&self) -> &'static str {
        self.ifname
    }

    /// Creates the link if it is absent, sets its key and port, and its MTU (DESIGN.md section 5.2).
    async fn configure_device(&mut self, spec: &DeviceSpec) -> Result<(), KernelError> {
        if spec.device != self.device {
            return Err(KernelError::WrongDevice {
                backend: self.device,
                spec: spec.device,
            });
        }
        let mtu = u32::from(spec.mtu);
        if mtu < MIN_MTU {
            return Err(KernelError::Mtu { got: mtu });
        }
        let created = link::create(self.ifname(), mtu).await?;
        // The key and the port go first: on a link of that name that is no WireGuard device the kernel
        // refuses them, before its MTU is touched. The kernel replaces neither when it is unchanged, so the
        // sessions of an agent's restart survive.
        let mut message = message::set_device(self.ifname(), &spec.private_key, spec.listen_port);
        self.genl.set(Request::SetDevice, &mut message).await?;
        if created == Created::AlreadyThere {
            link::set_mtu(self.ifname(), mtu).await?;
        }
        Ok(())
    }

    /// Reads the device, again while a change interrupts the dump.
    async fn read(&mut self) -> Result<DeviceState, KernelError> {
        for _ in 0..DUMP_ATTEMPTS {
            let (dump, interrupted) = self.genl.dump(self.ifname()).await?;
            if interrupted {
                continue;
            }
            return DeviceState::from_dump(&dump).map_err(|problem| KernelError::Reply {
                request: Request::ReadDevice,
                problem,
            });
        }
        Err(KernelError::Interrupted {
            request: Request::ReadDevice,
            attempts: DUMP_ATTEMPTS,
        })
    }

    /// Applies the list in order. A dump is read when the first operation needs the device's state, and the
    /// backend's picture of the device follows each operation it applies after that.
    async fn apply_ops(&mut self, ops: &[PeerOp]) -> Result<(), KernelError> {
        let mut state: Option<DeviceState> = None;
        for op in ops {
            match op {
                PeerOp::Upsert {
                    key,
                    psk,
                    allowed_ips,
                    keepalive_s,
                    initial_endpoint,
                } => {
                    let current = match state.take() {
                        Some(current) => current,
                        None => self.read().await?,
                    };
                    let upsert = Upsert {
                        key: *key,
                        psk: psk.as_ref(),
                        allowed_ips,
                        keepalive_s: *keepalive_s,
                        initial_endpoint: *initial_endpoint,
                    };
                    state = Some(self.upsert(current, &upsert).await?);
                }
                PeerOp::SetKeepalive { key, keepalive_s } => {
                    let mut message = message::set_keepalive(self.ifname(), *key, *keepalive_s);
                    self.genl.set(Request::SetKeepalive, &mut message).await?;
                    if let Some(peer) = state.as_mut().and_then(|state| state.peers.get_mut(key)) {
                        peer.keepalive_s = *keepalive_s;
                    }
                }
                PeerOp::SetEndpoint { key, endpoint } => {
                    self.genl
                        .set(
                            Request::SetEndpoint,
                            &mut message::set_endpoint(self.ifname(), *key, *endpoint),
                        )
                        .await?;
                    if let Some(peer) = state.as_mut().and_then(|state| state.peers.get_mut(key)) {
                        peer.endpoint = Some(*endpoint);
                    }
                }
                PeerOp::SetEndpointIf {
                    key,
                    expect,
                    endpoint,
                } => {
                    // Read back, compare, write (DESIGN.md section 5.2). The read is fresh, because the
                    // endpoint follows every authenticated packet; the kernel can still move it between the
                    // read and the write.
                    let mut fresh = self.read().await?;
                    let matches = fresh
                        .peers
                        .get(key)
                        .and_then(|peer| peer.endpoint)
                        .is_some_and(|current| same_endpoint(current, *expect));
                    if matches {
                        self.genl
                            .set(
                                Request::SetEndpoint,
                                &mut message::set_endpoint(self.ifname(), *key, *endpoint),
                            )
                            .await?;
                        if let Some(peer) = fresh.peers.get_mut(key) {
                            peer.endpoint = Some(*endpoint);
                        }
                    }
                    state = Some(fresh);
                }
                PeerOp::Remove { key } => {
                    self.genl
                        .set(
                            Request::RemovePeer,
                            &mut message::remove_peer(self.ifname(), *key),
                        )
                        .await?;
                    if let Some(state) = state.as_mut() {
                        state.peers.remove(key);
                    }
                }
            }
        }
        Ok(())
    }

    /// Creates the peer, or brings it to the upsert as a difference against what it holds (DESIGN.md
    /// section 5.2, on allowed addresses), and returns the device as it is afterwards.
    async fn upsert(
        &mut self,
        mut state: DeviceState,
        upsert: &Upsert<'_>,
    ) -> Result<DeviceState, KernelError> {
        let wanted: BTreeSet<IpNet> = upsert.allowed_ips.iter().copied().collect();
        let wanted_list: Vec<IpNet> = wanted.iter().copied().collect();
        match state.peers.get(&upsert.key) {
            None => {
                let mut message = message::create_peer(
                    self.ifname(),
                    upsert.key,
                    upsert.psk,
                    &wanted_list,
                    upsert.keepalive_s,
                    upsert.initial_endpoint,
                );
                self.genl.set(Request::CreatePeer, &mut message).await?;
                state.give(upsert.key, &wanted_list);
                state.peers.insert(
                    upsert.key,
                    PeerState {
                        endpoint: upsert.initial_endpoint,
                        keepalive_s: upsert.keepalive_s,
                        last_handshake: WireguardTimeSpec::default(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        allowed_ips: wanted,
                    },
                );
            }
            Some(peer) => {
                let change = PrefixChange::between(&peer.allowed_ips, &wanted);
                let keepalive = (peer.keepalive_s != upsert.keepalive_s).then_some(upsert.keepalive_s);
                self.update(upsert, keepalive, &change, &wanted_list).await?;
                state.give(upsert.key, &change.add);
                if let Some(peer) = state.peers.get_mut(&upsert.key) {
                    peer.allowed_ips = wanted;
                    peer.keepalive_s = upsert.keepalive_s;
                }
            }
        }
        Ok(state)
    }

    /// Sends the update of an existing peer, falling back to the replace flag the first time the kernel
    /// refuses `WGALLOWEDIP_F_REMOVE_ME`, which kernels before 6.16 do not know and refuse with `EINVAL`.
    async fn update(
        &mut self,
        upsert: &Upsert<'_>,
        keepalive: Option<u16>,
        change: &PrefixChange,
        all: &[IpNet],
    ) -> Result<(), KernelError> {
        let ifname = self.ifname();
        let message =
            |removal| message::update_peer(ifname, upsert.key, upsert.psk, keepalive, change, all, removal);
        let mut first = message(self.removal);
        let outcome = self.genl.set(Request::UpdatePeer, &mut first).await;
        match outcome {
            Err(error) if refuses_remove_me(self.removal, change, &error) => {
                tracing::warn!(
                    device = %self.device,
                    "the kernel refuses to remove single allowed addresses; replacing whole lists from now on"
                );
                self.removal = Removal::Replace;
                let mut second = message(Removal::Replace);
                self.genl.set(Request::UpdatePeer, &mut second).await
            }
            other => other,
        }
    }

    /// Reads every peer's endpoint, handshake age and counters.
    async fn stats(&mut self) -> Result<Vec<PeerStats>, KernelError> {
        let state = self.read().await?;
        // Read after the dump, so that a handshake the dump shows is never in the future of the reading.
        let wall_now = SystemTime::now().duration_since(UNIX_EPOCH).ok();
        Ok(state
            .peers
            .iter()
            .map(|(key, peer)| PeerStats {
                key: *key,
                endpoint: peer.endpoint,
                handshake_age: wall_now.and_then(|now| handshake_age(peer.last_handshake, now)),
                rx_bytes: peer.rx_bytes,
                tx_bytes: peer.tx_bytes,
            })
            .collect())
    }
}

/// Whether a refused update says that the kernel does not know `WGALLOWEDIP_F_REMOVE_ME`: it was sent,
/// with something to remove, and refused with `EINVAL`. Any other refusal fails the update and leaves the
/// backend on the flag, so that one unrelated error cannot cost every later update its gap-free removal.
fn refuses_remove_me(removal: Removal, change: &PrefixChange, error: &KernelError) -> bool {
    removal == Removal::RemoveMe && !change.remove.is_empty() && error.errno() == Some(EINVAL)
}

/// The parts of a [`PeerOp::Upsert`], borrowed.
struct Upsert<'a> {
    key: WgPublicKey,
    psk: Option<&'a Psk>,
    allowed_ips: &'a [IpNet],
    keepalive_s: u16,
    initial_endpoint: Option<SocketAddr>,
}

/// Whether two endpoints are the same for `SetEndpointIf`: address, port and, for IPv6, the scope. The flow
/// label is not part of where traffic goes.
fn same_endpoint(a: SocketAddr, b: SocketAddr) -> bool {
    match (a, b) {
        (SocketAddr::V4(a), SocketAddr::V4(b)) => a == b,
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            a.ip() == b.ip() && a.port() == b.port() && a.scope_id() == b.scope_id()
        }
        (SocketAddr::V4(_), SocketAddr::V6(_)) | (SocketAddr::V6(_), SocketAddr::V4(_)) => false,
    }
}

impl WgBackend for KernelBackend {
    fn caps(&self) -> BackendCaps {
        BackendCaps {
            survives_agent_restart: true,
            poll_only: true,
        }
    }

    async fn configure(&mut self, dev: &DeviceSpec) -> Result<(), WgError> {
        self.configure_device(dev).await.map_err(WgError::from)
    }

    async fn apply(&mut self, ops: &[PeerOp]) -> Result<(), WgError> {
        self.apply_ops(ops).await.map_err(WgError::from)
    }

    async fn snapshot(&mut self) -> Result<Vec<PeerStats>, WgError> {
        self.stats().await.map_err(WgError::from)
    }
}

// The agent's driver owns the backend in a task.
const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<KernelBackend>();
};

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    use super::*;

    #[test]
    fn only_an_invalid_argument_to_a_removal_switches_to_the_replace_flag() {
        let refused = |errno| KernelError::Refused {
            request: Request::UpdatePeer,
            source: std::io::Error::from_raw_os_error(errno),
        };
        let prefix = IpNet::new(std::net::IpAddr::V4(Ipv4Addr::new(100, 80, 7, 2)), 32).unwrap();
        let removes = PrefixChange {
            add: vec![],
            remove: vec![prefix],
        };
        let adds = PrefixChange {
            add: vec![prefix],
            remove: vec![],
        };
        assert!(refuses_remove_me(Removal::RemoveMe, &removes, &refused(EINVAL)));
        assert!(!refuses_remove_me(Removal::RemoveMe, &removes, &refused(19)));
        assert!(!refuses_remove_me(Removal::RemoveMe, &removes, &refused(12)));
        assert!(!refuses_remove_me(Removal::RemoveMe, &adds, &refused(EINVAL)));
        assert!(!refuses_remove_me(Removal::Replace, &removes, &refused(EINVAL)));
    }

    #[test]
    fn endpoints_compare_by_address_port_and_scope_only() {
        let v6 = |flow, scope| SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 51821, flow, scope));
        assert!(same_endpoint(v6(0, 0), v6(7, 0)));
        assert!(!same_endpoint(v6(0, 0), v6(0, 2)));
        let v4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51821));
        assert!(same_endpoint(v4, v4));
        assert!(!same_endpoint(
            v4,
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51822))
        ));
        assert!(!same_endpoint(v4, v6(0, 0)));
    }
}
