//! The host side of the agent: the two kernel WireGuard devices, each with its `DeviceSync`, and the host
//! adapter for addresses, routes, table `inet hopak` and a gateway's forwarding flags (DESIGN.md sections
//! 5.2, 6.7, 7.3, 8.3, 9.2 and 12.2), with the uplink flags and table `inet hopak-exit` of an internet exit
//! (decision-log row 138).
//!
//! The forwarding flags never fail an apply: a flag that cannot be read or written is a fault the host
//! adapter keeps ([`Devices::forwarding`], [`Devices::uplinks`]) and tries again at the next apply, so that a
//! read-only `/proc/sys` or a kernel without `force_forwarding` leaves `hpk0` holding its netmap, which the
//! control stream waits for (decision-log row 113). Emptying the devices of a node that is no member leaves
//! the flags of `hpk0` and `hpk-gw0` as they are, with the addresses, routes and filter; the uplink flags the
//! agent owns are cleared beside it ([`Devices::clear_uplinks`]). The ownership of uplink flags outlives a
//! restart in the state directory's record, which [`Devices::open`] reads.
//!
//! The order of one apply is the one section 5.2 asks for: each device is configured (created down, with its
//! key, port and MTU) and given its peers, and only then does the host adapter bring the links up and set
//! their addresses, routes and filter. A device is configured when what it should hold changed, after a
//! failure, and when its interface index is not the one it had when the agent configured it: a device
//! deleted and made again behind the agent holds nothing the agent set, so the agent forgets it and reads
//! its peers again (decision-log row 135; row 118 has the same rule for the forwarding flags). The index is
//! read before and after the backend's requests, and a configure is recorded only when both reads agree;
//! one that is not, as when the backend created the link, is done again, with a read, by the next apply.
//! Every list a device is given comes from its `DeviceSync`, and the outcome goes back to it, so a list that
//! failed is followed by one that brings the device back from a snapshot, as at a restart. Between the two, a
//! member of `hpk0` that has no static candidate is given the first local endpoint of its record as the
//! endpoint it is created with, and after the list one that exists without any endpoint is given it with a
//! `SetEndpoint`: the interim rule until the path manager ([`crate::endpoints`]).
//!
//! A newcomer has no netmap until a roster lists it as a member (DESIGN.md section 3.4): `hpk0` then holds
//! the bootstrap tunnel of [`crate::join::Bootstrap`], the key in use and one peer for the coordinator host,
//! through the same backend, and the host holds the tunnel's address, route and filter
//! ([`Devices::bootstrap`]). Once a netmap exists and lacks a peer with that key, the bootstrap peer is kept
//! beside it: the netmap's `DeviceSync` is not let remove it, it is created again if the device lacks it,
//! and the host holds the netmap's state with the tunnel's route beside it unless the netmap's routes cover
//! it. Once the netmap has the coordinator host's peer, the netmap governs, and once the join is over the
//! bootstrap peer is never kept again. A join that fails brings `hpk0` back to the mesh key, without peers,
//! and takes the tunnel's address, route and filter away ([`Devices::retire_bootstrap`]).

use std::collections::BTreeMap;
#[cfg(feature = "backend-quinn")]
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "backend-quinn")]
use std::os::fd::OwnedFd;
use std::sync::Arc;

use hopak_core::{
    BackendCaps, BackendKind, DeviceId, DeviceSpec, DeviceSync, IpNet, Netmap, PeerOp, PeerStats, WgBackend,
    WgError,
};
use hopak_host::{
    DefenseFilterConfig, EdgeForwardConfig, FilterParams, Forwarding, HostError, HostState, IfName,
    LinuxHost, Nft, Uplinks, netmap_has_any_exits,
};
#[cfg(feature = "backend-quinn")]
use hopak_host::{TunCapabilities, open_linux_tun_with_offload};
#[cfg(feature = "backend-kernel")]
use hopak_kernel::KernelBackend;
use hopak_proto::{AddressPlan, QuicSpkiCommit, WgPublicKey};
#[cfg(feature = "backend-quinn")]
use hopak_quinn::{
    DEFAULT_DEFENSE_CHANNEL_CAPACITY, DefenseTelemetry, DefenseTelemetryReceiver, FastDropCache, Framing,
    QuicIdentitySeed, QuinnBackend, TunOpener,
};
use hopak_trust::WgSecretKey;

use crate::endpoints;
use crate::error::{AgentError, DeviceError};
use crate::files::UPLINK_RECORD;
use crate::join::{Bootstrap, BootstrapPeer};
use crate::peers::interface_index;
use crate::record::Ports;
use crate::state::{NodeKeys, StateDir};
#[cfg(feature = "backend-quinn")]
use crate::state::{Random, load_or_create_quic_seed};
use crate::tunnel::TunnelSettings;

/// What the agent set on a device, and the device it set it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Configured {
    /// The device's interface index in the agent's network namespace, the same before and after the
    /// backend's requests that configured it. A device of that name with another index was deleted, and
    /// maybe made again, behind the agent: it holds nothing the agent set (decision-log row 135).
    index: u32,
    /// The listen port.
    port: u16,
    /// The device MTU.
    mtu: u16,
    /// The public half of the private key.
    key: WgPublicKey,
}

/// What a device needs before its list, by what the agent recorded of it and its interface index now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// Nothing: the agent configured it with these values, and it has the index it had then.
    Nothing,
    /// To be configured with other values. The agent knows the peers it holds.
    Values,
    /// To be configured, and its peers read: the agent recorded no configure of it, before the first, after
    /// a failure, after one whose device may have changed while it ran, or while its index cannot be read.
    Unknown,
    /// To be configured, and its peers read, with a warning: it is gone or has another index than the one
    /// the agent configured, so it was deleted, and maybe made again, behind the agent.
    Replaced,
}

impl Configured {
    /// What the device needs, given `recorded`, what the agent recorded of it, its interface `index` now,
    /// and the values it should hold.
    fn needs(recorded: Option<Self>, index: Option<u32>, port: u16, mtu: u16, key: WgPublicKey) -> Needs {
        match recorded {
            None => Needs::Unknown,
            Some(held) if index != Some(held.index) => Needs::Replaced,
            Some(held) if (held.port, held.mtu, held.key) == (port, mtu, key) => Needs::Nothing,
            Some(_) => Needs::Values,
        }
    }

    /// What the agent records of a device it configured with `port`, `mtu` and `key`, whose interface index
    /// was `before` the backend's requests and is `after` them: nothing unless both are the same index. The
    /// requests (link, key and port, MTU) go by name, so a device deleted and made again while they ran may
    /// hold only some of them; and one that was missing before, which the backend creates, is recorded by
    /// the next configure, one more that changes nothing.
    fn settled(
        before: Option<u32>,
        after: Option<u32>,
        port: u16,
        mtu: u16,
        key: WgPublicKey,
    ) -> Option<Self> {
        let index = before.filter(|index| after == Some(*index))?;
        Some(Self {
            index,
            port,
            mtu,
            key,
        })
    }
}

/// Chooses the `hopak-quinn` TUN framing matching the capabilities negotiated with `/dev/net/tun`:
/// 10-byte `virtio_net_hdr` v1 GSO/GRO framing when `IFF_VNET_HDR` + offload succeeded, or plain
/// bare IP packets otherwise.
#[cfg(feature = "backend-quinn")]
const fn framing_for_tun_caps(caps: TunCapabilities) -> Framing {
    if caps.vnet_hdr {
        Framing::VirtioNetV1
    } else {
        Framing::Plain
    }
}

/// Opens a Linux Layer-3 TUN device for `QuinnBackend`, requesting `IFF_VNET_HDR` GSO/GRO offload
/// (`open_linux_tun_with_offload(ifname, mtu, 1)`) and falling back cleanly to `Framing::Plain` when
/// the kernel or container refuses `IFF_VNET_HDR`.
#[cfg(feature = "backend-quinn")]
fn open_quinn_tun(ifname: &'static str, mtu: u16) -> io::Result<(OwnedFd, Framing)> {
    let tun = open_linux_tun_with_offload(ifname, mtu, 1)?;
    let Some(queue) = tun.queues.into_iter().next() else {
        return Err(io::Error::other(
            "open_linux_tun_with_offload returned no TUN queue",
        ));
    };
    let framing = framing_for_tun_caps(tun.caps);
    tracing::info!(
        ifname,
        mtu,
        vnet_hdr = tun.caps.vnet_hdr,
        ?framing,
        "opened Linux TUN for QUIC backend"
    );
    Ok((OwnedFd::from(queue), framing))
}

#[cfg(feature = "backend-quinn")]
fn open_quinn_backend(
    device: DeviceId,
    tunnel: &TunnelSettings,
    seed: Option<&QuicIdentitySeed>,
    defense: Option<&(DefenseTelemetry, DefenseTelemetryReceiver, FastDropCache)>,
) -> Result<Box<QuinnBackend>, AgentError> {
    let opener: TunOpener = Arc::new(open_quinn_tun);
    let mut quinn = QuinnBackend::open(device, tunnel.to_quinn_settings(device), Some(opener))?;
    if let Some(seed) = seed {
        quinn = quinn.with_identity_seed(seed.clone_secret());
    }
    if let Some((tx, _, cache)) = defense {
        quinn = quinn
            .with_defense_channel(tx.clone())
            .with_fast_drop_cache(cache.clone());
    }
    Ok(Box::new(quinn))
}

/// Eight-hex-digit fingerprint of a mesh key for status output (never the whole key).
#[cfg(feature = "backend-quinn")]
fn key_fingerprint(key: &WgPublicKey) -> String {
    key.as_bytes().get(..4).map(crate::text::hex).unwrap_or_default()
}

/// Collects the verified peer postures and the SPV rejections of one `QuinnBackend` for `status`.
#[cfg(feature = "backend-quinn")]
fn posture_view_of(quinn: &QuinnBackend) -> crate::status::PostureView {
    let peers = quinn
        .all_peer_postures()
        .into_iter()
        .map(|(key, claims)| crate::status::PeerPostureView {
            peer: key_fingerprint(&key),
            rot: claims.posture.as_ref().map(|p| p.rot.to_string()),
            os: claims.posture.as_ref().map(|p| p.os.to_claim_value()),
            attestation: claims.posture.as_ref().map(|p| p.attestation.to_string()),
            epoch: claims.posture.as_ref().map(|p| p.posture_epoch),
            roles: claims.roles.iter().map(ToString::to_string).collect(),
        })
        .collect();
    let rejections = quinn
        .posture_rejections()
        .into_iter()
        .map(|r| crate::status::PostureRejectionView {
            peer: key_fingerprint(&r.peer_key),
            violation: r.violation.to_string(),
            rot: r.peer_rot.map(|rot| rot.to_string()),
            os: r.peer_os.as_ref().map(hopak_proto::OsPosture::to_claim_value),
            at: r.at_unix,
        })
        .collect();
    crate::status::PostureView { peers, rejections }
}

/// Side-by-side adapter driving `hpk0` via either in-kernel WireGuard or userspace PQC QUIC (`hopak-quinn`).
#[derive(Debug)]
enum MeshBackend {
    #[cfg(feature = "backend-kernel")]
    Kernel(KernelBackend),
    #[cfg(feature = "backend-quinn")]
    Quinn(Box<QuinnBackend>),
}

impl MeshBackend {
    const fn kind(&self) -> BackendKind {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => BackendKind::Kernel,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(_) => BackendKind::Quinn,
        }
    }

    fn tcp_fallback_view(&self) -> Option<crate::status::TcpFallbackView> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => None,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => {
                let stats = inner.tcp_fallback_stats();
                Some(crate::status::TcpFallbackView {
                    listen_addr: stats.listen_addr.map(|addr| addr.to_string()),
                    active_peers: stats.active_peers,
                    failover_switches: stats.failover_switches,
                    udp_recoveries: stats.udp_recoveries,
                    decoy_responses: stats.decoy_responses,
                    rejected_upgrades: stats.rejected_upgrades,
                })
            }
        }
    }

    fn posture_view(&self) -> crate::status::PostureView {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => crate::status::PostureView::default(),
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => posture_view_of(inner),
        }
    }

    fn sync_spki_pins(&mut self, pins: &BTreeMap<WgPublicKey, QuicSpkiCommit>) {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => {
                let _ = pins;
            }
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => {
                for (&peer, &commit) in pins {
                    inner.pin_peer_spki(peer, commit.into());
                }
            }
        }
    }

    #[cfg(feature = "backend-quinn")]
    fn replace_identity_seed(&mut self, seed: QuicIdentitySeed) -> bool {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => {
                drop(seed);
                false
            }
            Self::Quinn(inner) => inner.replace_identity_seed(seed),
        }
    }

    fn pin_peer_spki(&mut self, peer: WgPublicKey, commit: QuicSpkiCommit) {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => {
                let _ = (peer, commit);
            }
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.pin_peer_spki(peer, commit.into()),
        }
    }
}

impl WgBackend for MeshBackend {
    fn caps(&self) -> BackendCaps {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.caps(),
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.caps(),
        }
    }

    async fn configure(&mut self, dev: &DeviceSpec) -> Result<(), WgError> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.configure(dev).await,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.configure(dev).await,
        }
    }

    async fn apply(&mut self, ops: &[PeerOp]) -> Result<(), WgError> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.apply(ops).await,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.apply(ops).await,
        }
    }

    async fn snapshot(&mut self) -> Result<Vec<PeerStats>, WgError> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.snapshot().await,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.snapshot().await,
        }
    }
}

/// Side-by-side adapter driving `hpk-gw0` spoke gateway via either in-kernel WireGuard (compatible
/// with stock WireGuard apps) or userspace PQC QUIC (`hopak-quinn`, compatible with iOS PQC spokes).
#[derive(Debug)]
enum GatewayBackend {
    #[cfg(feature = "backend-kernel")]
    Kernel(KernelBackend),
    #[cfg(feature = "backend-quinn")]
    Quinn(Box<QuinnBackend>),
}

impl GatewayBackend {
    const fn kind(&self) -> BackendKind {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => BackendKind::Kernel,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(_) => BackendKind::Quinn,
        }
    }

    /// Tears down an active userspace gateway device when the node loses the gateway role (ISSUES #55).
    ///
    /// For the kernel backend all spoke peers have already been removed via [`Slot::empty`]; for the QUIC
    /// backend this closes the active endpoint, UDP socket, and TUN descriptor cleanly.
    #[cfg(feature = "backend-quinn")]
    async fn teardown(&mut self) {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => {}
            Self::Quinn(inner) => inner.close().await,
        }
    }

    /// Tears down an active gateway device when the node loses the gateway role (ISSUES #55).
    ///
    /// For the kernel-only build all spoke peers have already been removed via [`Slot::empty`].
    #[cfg(not(feature = "backend-quinn"))]
    fn teardown(&mut self) -> impl Future<Output = ()> {
        let _ = self;
        std::future::ready(())
    }

    fn posture_view(&self) -> crate::status::PostureView {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => crate::status::PostureView::default(),
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => posture_view_of(inner),
        }
    }

    fn sync_spki_pins(&mut self, pins: &BTreeMap<WgPublicKey, QuicSpkiCommit>) {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(_) => {
                let _ = pins;
            }
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => {
                for (&peer, &commit) in pins {
                    inner.pin_peer_spki(peer, commit.into());
                }
            }
        }
    }
}

impl WgBackend for GatewayBackend {
    fn caps(&self) -> BackendCaps {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.caps(),
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.caps(),
        }
    }

    async fn configure(&mut self, dev: &DeviceSpec) -> Result<(), WgError> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.configure(dev).await,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.configure(dev).await,
        }
    }

    async fn apply(&mut self, ops: &[PeerOp]) -> Result<(), WgError> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.apply(ops).await,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.apply(ops).await,
        }
    }

    async fn snapshot(&mut self) -> Result<Vec<PeerStats>, WgError> {
        match self {
            #[cfg(feature = "backend-kernel")]
            Self::Kernel(inner) => inner.snapshot().await,
            #[cfg(feature = "backend-quinn")]
            Self::Quinn(inner) => inner.snapshot().await,
        }
    }
}

/// One tunnel device, its backend and what the driver knows of it.
#[derive(Debug)]
struct Slot<B> {
    backend: B,
    sync: DeviceSync,
    /// What the device was configured with, once it was.
    configured: Option<Configured>,
    /// The last snapshot, for `status`.
    live: Vec<PeerStats>,
    /// The bootstrap peer the device was last given beside a netmap, until it fails or a snapshot shows it
    /// gone.
    kept: Option<WgPublicKey>,
}

/// Parameters for bringing one [`Slot`] to a netmap.
struct SlotApply<'a> {
    netmap: &'a Arc<Netmap>,
    key: &'a WgSecretKey,
    port: u16,
    snapshot: bool,
    keep: Option<&'a BootstrapPeer>,
    initial_endpoints: Option<&'a BTreeMap<WgPublicKey, SocketAddr>>,
    quic_port_remap: Option<(u16, u16)>,
}

impl<B: WgBackend> Slot<B> {
    fn new(device: DeviceId, backend: B) -> Self {
        Self {
            backend,
            sync: DeviceSync::new(device),
            configured: None,
            live: Vec::new(),
            kept: None,
        }
    }

    /// Brings the device to `netmap`: configured, then given the list of its `DeviceSync`, and on `hpk0`
    /// the bootstrap peer `keep` while the netmap has no peer with its key.
    ///
    /// After any failure the device is configured and read again by the next call. Configuring is
    /// idempotent and creates a link that is missing, so a device deleted behind the agent's back
    /// (`NoDevice` from every snapshot) comes back at the next retry instead of failing until the agent
    /// restarts. One deleted and made again between two calls has another interface index, and is
    /// configured and read again.
    async fn apply(&mut self, req: SlotApply<'_>) -> Result<usize, WgError> {
        let applied = self.try_apply(req).await;
        if applied.is_err() {
            self.configured = None;
            self.kept = None;
        }
        applied
    }

    /// Configures the device with `key`, `port` and `mtu` unless it holds them already: unless the agent
    /// configured it with them and it still has the interface index it had then. A new key ends every
    /// session on the device and keeps its peers.
    ///
    /// A device whose index changed, or that is gone, was deleted behind the agent's back, and one made
    /// again in its place holds no key, port, MTU or peer of the agent's: the agent forgets what it set,
    /// configures the device again (which creates a missing link) and reads it before the next list. The
    /// index is read before and after the backend's requests, and the configure is recorded only when both
    /// reads show the same index ([`Configured::settled`]); a device whose configure was not recorded, or
    /// whose index cannot be read, is configured again and read by the next call.
    async fn configure(&mut self, key: &WgSecretKey, port: u16, mtu: u16) -> Result<(), WgError> {
        let device = self.sync.device();
        let key_pub = key.public_key();
        let before = interface_index(device.interface());
        match Configured::needs(self.configured, before, port, mtu, key_pub) {
            Needs::Nothing => return Ok(()),
            Needs::Values => {}
            Needs::Unknown => self.forget(),
            Needs::Replaced => {
                tracing::warn!(
                    device = device.interface(),
                    "the device was deleted behind the agent: configured again, and its peers read"
                );
                self.forget();
            }
        }
        let spec = DeviceSpec {
            device,
            private_key: WgSecretKey::from_bytes(key.expose_bytes()),
            listen_port: port,
            mtu,
        };
        self.backend.configure(&spec).await?;
        let after = interface_index(device.interface());
        if after != before {
            // Not the device read before: made by the requests, made again behind the agent while they
            // ran, or gone. It holds no peer of the agent's.
            self.forget();
        }
        self.configured = Configured::settled(before, after, port, mtu, key_pub);
        Ok(())
    }

    /// Forgets what the agent set on the device and what it knows of the device's peers: the next list
    /// starts from a snapshot.
    fn forget(&mut self) {
        self.configured = None;
        self.kept = None;
        self.live = Vec::new();
        self.sync = DeviceSync::new(self.sync.device());
    }

    async fn try_apply(&mut self, req: SlotApply<'_>) -> Result<usize, WgError> {
        let SlotApply {
            netmap,
            key,
            port,
            snapshot,
            keep,
            initial_endpoints,
            quic_port_remap,
        } = req;
        let device = self.sync.device();
        let Some(spec) = netmap.device(device) else {
            // ISSUES #55: When a member loses the gateway role, empty `hpk-gw0` so spoke sessions are
            // removed instead of staying active on the former gateway device.
            if device == DeviceId::Gateway {
                let removed = self.empty().await?;
                self.configured = None;
                if removed > 0 {
                    tracing::info!(
                        device = device.interface(),
                        removed,
                        "gateway role lost: spoke peers removed"
                    );
                }
                return Ok(removed);
            }
            return Ok(0);
        };
        self.configure(key, port, spec.mtu()).await?;
        // Whether this call read the device, so that `live` is what it holds now.
        let mut read = snapshot || !self.sync.is_known();
        let ops = if read {
            self.live = self.backend.snapshot().await?;
            self.sync.ops(netmap, Some(&self.live))
        } else {
            self.sync.ops(netmap, None)
        };
        let mut ops = if let Some(ops) = ops {
            ops
        } else {
            read = true;
            self.live = self.backend.snapshot().await?;
            self.sync.ops(netmap, Some(&self.live)).unwrap_or_default()
        };
        if device == DeviceId::Mesh {
            if let Some(initial) = initial_endpoints {
                fill_path_endpoints(initial, &mut ops);
            }
            endpoints::fill_first_endpoints(netmap, &mut ops);
            if let Some((wg_port, quic_port)) = quic_port_remap {
                remap_initial_endpoint_port(&mut ops, wg_port, quic_port);
            }
        }
        let kept = if device == DeviceId::Mesh {
            let live = read.then_some(self.live.as_slice());
            keep_bootstrap(&mut ops, netmap, keep, self.kept, live)
        } else {
            None
        };
        let applied = ops.len();
        if !ops.is_empty() {
            let outcome = self.backend.apply(&ops).await;
            self.sync.applied(&outcome);
            outcome?;
        }
        self.kept = kept;
        let written = if device == DeviceId::Mesh {
            self.write_first_endpoints(netmap, quic_port_remap).await?
        } else {
            0
        };
        Ok(applied.saturating_add(written))
    }

    /// Gives each member that exists on `hpk0` without any endpoint the first local endpoint of its record
    /// (the interim rule of [`crate::endpoints`]), after the list of the `DeviceSync`, which never writes
    /// the endpoint of a peer that exists. The device is read again first, so that the decision is not
    /// taken on an old snapshot, but only when the last one leaves a member in doubt; an endpoint the
    /// device shows is never replaced. The `DeviceSync` is not told: it leaves endpoints to others.
    async fn write_first_endpoints(
        &mut self,
        netmap: &Netmap,
        quic_port_remap: Option<(u16, u16)>,
    ) -> Result<usize, WgError> {
        if !endpoints::may_lack_endpoint(netmap, &self.live) {
            return Ok(0);
        }
        self.live = self.backend.snapshot().await?;
        let mut writes = endpoints::first_endpoint_writes(netmap, &self.live);
        if let Some((wg_port, quic_port)) = quic_port_remap {
            remap_initial_endpoint_port(&mut writes, wg_port, quic_port);
        }
        if writes.is_empty() {
            return Ok(0);
        }
        self.backend.apply(&writes).await?;
        for op in &writes {
            if let PeerOp::SetEndpoint { key, endpoint } = op
                && let Some(stats) = self.live.iter_mut().find(|stats| stats.key == *key)
            {
                stats.endpoint = Some(*endpoint);
            }
        }
        Ok(writes.len())
    }

    /// Brings `hpk0` to the bootstrap tunnel `plan` with `key` on `port` (DESIGN.md section 3.4): the key in
    /// use, the MTU, the coordinator host's peer and no other. The device is read first every time: a
    /// newcomer's device holds one peer, and whatever it held before is removed. The `DeviceSync` forgets
    /// the device, so that a netmap that follows starts from a snapshot.
    async fn bootstrap(&mut self, plan: &Bootstrap, key: &WgSecretKey, port: u16) -> Result<usize, WgError> {
        let applied = self.try_bootstrap(plan, key, port).await;
        if applied.is_err() {
            self.configured = None;
        }
        self.kept = None;
        self.sync = DeviceSync::new(self.sync.device());
        applied
    }

    async fn try_bootstrap(
        &mut self,
        plan: &Bootstrap,
        key: &WgSecretKey,
        port: u16,
    ) -> Result<usize, WgError> {
        self.configure(key, port, plan.mtu).await?;
        self.live = self.backend.snapshot().await?;
        let ops = bootstrap_ops(plan, &self.live);
        self.backend.apply(&ops).await?;
        Ok(ops.len())
    }

    /// Removes every peer of the device: for a node that is no member (DESIGN.md section 12.2).
    async fn empty(&mut self) -> Result<usize, WgError> {
        let live = match self.backend.snapshot().await {
            Ok(live) => live,
            // A device that does not exist holds no peer.
            Err(WgError::NoDevice) => return Ok(0),
            Err(error) => return Err(error),
        };
        self.remove_all(&live).await
    }

    /// Brings a device that a failed join left at its bootstrap tunnel back to `key` on `port` with `mtu`,
    /// and removes every peer: it then holds nothing of the invite and calls nobody (DESIGN.md section 3.4).
    /// A device that does not exist is left so.
    async fn retire(&mut self, key: &WgSecretKey, port: u16, mtu: u16) -> Result<usize, WgError> {
        let live = match self.backend.snapshot().await {
            Ok(live) => live,
            Err(WgError::NoDevice) => return Ok(0),
            Err(error) => return Err(error),
        };
        if let Err(error) = self.configure(key, port, mtu).await {
            self.configured = None;
            return Err(error);
        }
        self.remove_all(&live).await
    }

    /// Removes the peers `live` lists; the next netmap starts from a snapshot.
    async fn remove_all(&mut self, live: &[PeerStats]) -> Result<usize, WgError> {
        let ops: Vec<PeerOp> = live.iter().map(|peer| PeerOp::Remove { key: peer.key }).collect();
        // Whatever the device holds afterwards, the next netmap starts from a snapshot.
        self.sync = DeviceSync::new(self.sync.device());
        self.live = Vec::new();
        self.kept = None;
        if ops.is_empty() {
            return Ok(0);
        }
        self.backend.apply(&ops).await.map(|()| ops.len())
    }
}

/// Patches creating `PeerOp::Upsert` operations that lack an `initial_endpoint` with the endpoint chosen
/// by [`hopak_core::path::PathManager::initial_endpoint`] (DESIGN.md section 6.1, case a).
fn fill_path_endpoints(endpoints: &BTreeMap<WgPublicKey, SocketAddr>, ops: &mut [PeerOp]) {
    for op in ops {
        if let PeerOp::Upsert {
            key,
            initial_endpoint,
            ..
        } = op
            && initial_endpoint.is_none()
            && let Some(endpoint) = endpoints.get(key)
        {
            *initial_endpoint = Some(*endpoint);
        }
    }
}

/// When `hpk0` runs `QuinnBackend` on a dedicated `quic_port` separate from `wg_port`, remaps initial
/// peer endpoints still carrying the default WireGuard `wg_port` (e.g. from cached WireGuard records or
/// static roster entries) to `quic_port` so peers switching protocols reach the QUIC UDP socket immediately.
fn remap_initial_endpoint_port(ops: &mut [PeerOp], wg_port: u16, quic_port: u16) {
    if wg_port == quic_port {
        return;
    }
    for op in ops {
        match op {
            PeerOp::Upsert {
                initial_endpoint: Some(ep),
                ..
            }
            | PeerOp::SetEndpoint { endpoint: ep, .. }
                if ep.port() == wg_port =>
            {
                ep.set_port(quic_port);
            }
            PeerOp::Upsert { .. }
            | PeerOp::SetKeepalive { .. }
            | PeerOp::SetEndpoint { .. }
            | PeerOp::SetEndpointIf { .. }
            | PeerOp::Remove { .. } => {}
        }
    }
}

/// Keeps the bootstrap peer `keep` in `ops`, a list for `hpk0` from its `DeviceSync`, while `netmap` has no
/// peer with its key (DESIGN.md section 3.4, ISSUES #43). The `DeviceSync` does not know the peer, so the
/// prune of a snapshot removes it: that `Remove` is dropped. An `Upsert` of it is added when the device may
/// lack it: when `kept`, the bootstrap key the last list that succeeded held, is another, or when `live`, a
/// snapshot read for this list, does not show it. The key kept afterwards comes back; `None` once the
/// netmap has a peer with that key and governs, or without a bootstrap peer.
pub(crate) fn keep_bootstrap(
    ops: &mut Vec<PeerOp>,
    netmap: &Netmap,
    keep: Option<&BootstrapPeer>,
    kept: Option<WgPublicKey>,
    live: Option<&[PeerStats]>,
) -> Option<WgPublicKey> {
    let peer = keep.filter(|peer| netmap.mesh().peer(&peer.key).is_none())?;
    ops.retain(|op| !matches!(op, PeerOp::Remove { key } if *key == peer.key));
    let gone = live.is_some_and(|live| !live.iter().any(|stats| stats.key == peer.key));
    if kept != Some(peer.key) || gone {
        ops.push(peer.upsert());
    }
    if let Some(endpoint) = peer.endpoint
        && live.is_some_and(|live| {
            live.iter()
                .any(|stats| stats.key == peer.key && stats.endpoint.is_some_and(|cur| cur != endpoint))
        })
    {
        ops.push(PeerOp::SetEndpoint {
            key: peer.key,
            endpoint,
        });
    }
    Some(peer.key)
}

/// What the host holds for `netmap`, with the ports `params`: the netmap's state, with the `uplinks` of
/// the internet exit while the netmap lists an exit spoke (DESIGN.md section 9.2, decision-log row 138),
/// host-connected public IPv4 prefixes blocked for exit spokes (`exit_blocked`, ISSUES #82), and the
/// bootstrap tunnel `kept` beside it while its peer is kept on `hpk0` (section 3.4, ISSUES #43). The
/// netmap's own filter already lets the agent's control stream out and its replies in. Without an exit
/// spoke the uplinks and blocked prefixes are dropped, and the state is the one of a node without the exit.
/// Uplinks that are not known (`None`) keep the uplink flags the host owns as they are
/// ([`HostState::with_uplinks_unknown`]).
#[cfg(test)]
pub(crate) fn host_state(
    netmap: &Netmap,
    params: FilterParams,
    kept: Option<&Bootstrap>,
    uplinks: Option<&[IfName]>,
    exit_blocked: &[IpNet],
    defense: Option<&DefenseFilterConfig>,
) -> HostState {
    host_state_with_edge(netmap, params, kept, uplinks, exit_blocked, defense, None)
}

pub(crate) fn host_state_with_edge(
    netmap: &Netmap,
    params: FilterParams,
    kept: Option<&Bootstrap>,
    uplinks: Option<&[IfName]>,
    exit_blocked: &[IpNet],
    defense: Option<&DefenseFilterConfig>,
    edge_forward: Option<&EdgeForwardConfig>,
) -> HostState {
    let state = HostState::from_netmap_with_options(netmap, params, defense, edge_forward);
    let state = match uplinks {
        Some(uplinks) => state.with_uplinks(uplinks),
        None => state.with_uplinks_unknown(),
    };
    let state = if exit_blocked.is_empty() {
        state
    } else {
        state.with_exit_blocked(exit_blocked)
    };
    match kept {
        Some(plan) => state.with_bootstrap(&plan.host),
        None => state,
    }
}

/// The list that brings `hpk0`, which holds `live`, to the bootstrap tunnel `plan`: every other peer
/// removed, then the coordinator host's peer created or, if it exists, brought to the plan. An `Upsert` is
/// declarative, so a peer that exists keeps its session and its endpoint and gets the plan's allowed address
/// and keepalive (DESIGN.md section 5.2); when the bootstrap endpoint rotated to a different candidate than
/// the live peer currently targets, an explicit `SetEndpoint` redirects the peer to the new candidate.
pub(crate) fn bootstrap_ops(plan: &Bootstrap, live: &[PeerStats]) -> Vec<PeerOp> {
    let peer = plan.peer.key;
    let mut ops: Vec<PeerOp> = live
        .iter()
        .filter(|stats| stats.key != peer)
        .map(|stats| PeerOp::Remove { key: stats.key })
        .chain([plan.peer.upsert()])
        .collect();
    if let Some(endpoint) = plan.peer.endpoint
        && live
            .iter()
            .any(|stats| stats.key == peer && stats.endpoint.is_some_and(|cur| cur != endpoint))
    {
        ops.push(PeerOp::SetEndpoint { key: peer, endpoint });
    }
    ops
}

/// What one apply did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Operations applied to `hpk0` and to `hpk-gw0`.
    pub ops: [usize; 2],
    /// Whether the host adapter changed anything.
    pub host_changed: bool,
}

/// What an apply holds beside the netmap: the bootstrap tunnel of a join that is not over, and the uplinks
/// of the internet exit. The default holds no bootstrap tunnel and no uplink.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Beside<'a> {
    /// The bootstrap tunnel whose peer is kept on `hpk0` while the netmap has no peer with its key, and
    /// whose route the host keeps beside the netmap's (DESIGN.md section 3.4, ISSUES #43).
    pub(crate) bootstrap: Option<&'a Bootstrap>,
    /// The uplinks whose IPv4 forwarding flag the internet exit wants, while the netmap lists an exit spoke
    /// (DESIGN.md section 9.2, decision-log row 138); `None` while they are not known, as before the first
    /// reading of the default route succeeded, and the host then keeps the flags it owns as they are.
    pub(crate) uplinks: Option<&'a [IfName]>,
    /// Initial endpoints chosen by `PathManager::initial_endpoint` for creating `Upsert`s on `hpk0`
    /// (DESIGN.md section 6.1, case a; ISSUES #97).
    pub(crate) initial_endpoints: Option<&'a BTreeMap<WgPublicKey, SocketAddr>>,
    /// Optional pre-conntrack UDP port defense `nftables` configuration (`None` when `Off`).
    pub(crate) defense: Option<&'a DefenseFilterConfig>,
    /// Optional active Home Edge Shield LAN-to-`hpk0` forwarding config (`None` when Edge Shield is `Off`).
    pub(crate) edge_forward: Option<&'a EdgeForwardConfig>,
    /// Verified peer `QuicSpkiCommit` pins from `TrustState` `NodeRecord`s for `hpk0` (`CRYPTO-02`).
    pub(crate) mesh_spki_pins: Option<&'a BTreeMap<WgPublicKey, QuicSpkiCommit>>,
    /// Verified spoke `QuicSpkiCommit` pins from `TrustState` `Roster` spokes for `hpk-gw0` (`CRYPTO-02`).
    pub(crate) gateway_spki_pins: Option<&'a BTreeMap<WgPublicKey, QuicSpkiCommit>>,
}

impl Default for Beside<'_> {
    fn default() -> Self {
        Self {
            bootstrap: None,
            uplinks: Some(&[]),
            initial_endpoints: None,
            defense: None,
            edge_forward: None,
            mesh_spki_pins: None,
            gateway_spki_pins: None,
        }
    }
}

/// How long the steps of the last [`Devices::apply`] took; `None` for a step it did not reach.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Took {
    /// `hpk0` brought to the netmap.
    pub mesh: Option<std::time::Duration>,
    /// `hpk-gw0` brought to the netmap.
    pub gateway: Option<std::time::Duration>,
    /// The host adapter's apply.
    pub host: Option<std::time::Duration>,
}

/// The tunnel devices (`hpk0` on `MeshBackend`, `hpk-gw0` on `GatewayBackend`) and the host adapter.
#[derive(Debug)]
pub struct Devices {
    mesh: Slot<MeshBackend>,
    gateway: Slot<GatewayBackend>,
    host: LinuxHost,
    /// How long the steps of the last apply took (decision-log row 137).
    took: Took,
    /// Shared `hopak-quinn` defense telemetry channel and `FastDropCache` handed off to `Agent`.
    #[cfg(feature = "backend-quinn")]
    quinn_defense: Option<(DefenseTelemetry, DefenseTelemetryReceiver, FastDropCache)>,
    /// The host adapter's netlink connection, which runs until the host is dropped.
    connection: tokio::task::JoinHandle<()>,
}

impl Drop for Devices {
    fn drop(&mut self) {
        self.connection.abort();
    }
}

impl Devices {
    /// Opens both backends and the host adapter, on the agent's runtime. Nothing on the host changes yet.
    ///
    /// The host adapter keeps the ownership of the internet exit's uplink flags in the record
    /// `uplink-forwarding` of the state directory `dir`, and reads it now, so that the first apply clears a
    /// flag whose grant ended while the agent was stopped (DESIGN.md section 9.2, decision-log row 138). That
    /// read blocks, for a file of at most 4 KiB, before the agent serves anything, as the agent's other
    /// files are read; a record that cannot be read owns nothing and is a fault in `status`.
    pub fn open(nft: Nft, dir: &StateDir) -> Result<Self, AgentError> {
        Self::open_with(nft, dir, &TunnelSettings::default())
    }

    /// Opens both backends and the host adapter according to `tunnel`: `hpk0` uses `KernelBackend` or
    /// `QuinnBackend` (subject to compile-time features), while `hpk-gw0` uses `KernelBackend` when
    /// `backend-kernel` is compiled in (`DESIGN.md` section 9).
    pub fn open_with(nft: Nft, dir: &StateDir, tunnel: &TunnelSettings) -> Result<Self, AgentError> {
        let (host, connection) = LinuxHost::connect(nft)?;
        let host = host.with_uplink_record(dir.root().join(UPLINK_RECORD));
        #[cfg(feature = "backend-quinn")]
        let (quinn_defense, quic_seed) =
            if tunnel.backend == BackendKind::Quinn || tunnel.gw_backend == BackendKind::Quinn {
                dir.ensure()?;
                let (seed, created) = load_or_create_quic_seed(dir, &Random::system())?;
                if created {
                    tracing::info!(key = "QUIC identity key", "key created");
                }
                let (tx, rx) = DefenseTelemetry::channel(DEFAULT_DEFENSE_CHANNEL_CAPACITY);
                let cache = FastDropCache::new();
                (Some((tx, rx, cache)), Some(seed))
            } else {
                (None, None)
            };
        let mesh_backend = match tunnel.backend {
            BackendKind::Kernel => {
                #[cfg(feature = "backend-kernel")]
                {
                    MeshBackend::Kernel(KernelBackend::open(DeviceId::Mesh)?)
                }
                #[cfg(not(feature = "backend-kernel"))]
                {
                    return Err(AgentError::BackendUnavailable {
                        backend: BackendKind::Kernel,
                    });
                }
            }
            BackendKind::Quinn => {
                #[cfg(feature = "backend-quinn")]
                {
                    MeshBackend::Quinn(open_quinn_backend(
                        DeviceId::Mesh,
                        tunnel,
                        quic_seed.as_ref(),
                        quinn_defense.as_ref(),
                    )?)
                }
                #[cfg(not(feature = "backend-quinn"))]
                {
                    return Err(AgentError::BackendUnavailable {
                        backend: BackendKind::Quinn,
                    });
                }
            }
        };
        let gateway_backend = match tunnel.gw_backend {
            BackendKind::Kernel => {
                #[cfg(feature = "backend-kernel")]
                {
                    GatewayBackend::Kernel(KernelBackend::open(DeviceId::Gateway)?)
                }
                #[cfg(not(feature = "backend-kernel"))]
                {
                    return Err(AgentError::BackendUnavailable {
                        backend: BackendKind::Kernel,
                    });
                }
            }
            BackendKind::Quinn => {
                #[cfg(feature = "backend-quinn")]
                {
                    GatewayBackend::Quinn(open_quinn_backend(
                        DeviceId::Gateway,
                        tunnel,
                        quic_seed.as_ref(),
                        quinn_defense.as_ref(),
                    )?)
                }
                #[cfg(not(feature = "backend-quinn"))]
                {
                    return Err(AgentError::BackendUnavailable {
                        backend: BackendKind::Quinn,
                    });
                }
            }
        };
        Ok(Self {
            mesh: Slot::new(DeviceId::Mesh, mesh_backend),
            gateway: Slot::new(DeviceId::Gateway, gateway_backend),
            host,
            took: Took::default(),
            #[cfg(feature = "backend-quinn")]
            quinn_defense,
            connection: tokio::spawn(connection),
        })
    }

    /// Takes the shared `hopak-quinn` defense telemetry channel and pre-GMAC [`FastDropCache`],
    /// if a QUIC backend was opened for `hpk0` or `hpk-gw0`.
    #[cfg(feature = "backend-quinn")]
    pub(crate) fn take_quinn_defense(
        &mut self,
    ) -> Option<(DefenseTelemetry, DefenseTelemetryReceiver, FastDropCache)> {
        self.quinn_defense.take()
    }

    /// Whether the kernel accepted `nfnetlink_log` group 88 on the last defense filter apply.
    #[inline]
    pub(crate) fn host_nflog_available(&self) -> Option<bool> {
        self.host.nflog_available()
    }

    /// Borrowed Linux host adapter for Edge Shield table, policy routing, and `hpk-ext0` management.
    #[inline]
    pub(crate) fn host(&self) -> &LinuxHost {
        &self.host
    }

    /// How long the steps of the last [`Self::apply`] took, for the agent's metrics.
    pub fn took(&self) -> Took {
        self.took
    }

    /// Brings both devices and the host to `netmap`. With `snapshot`, each device is read first, so that
    /// `prune` catches a peer that a lost `Remove` left (DESIGN.md section 12.2).
    ///
    /// # Errors
    ///
    /// The first step that failed. The devices that failed are unknown to their `DeviceSync` and are
    /// brought back from a snapshot by the next call.
    pub async fn apply(
        &mut self,
        netmap: &Arc<Netmap>,
        keys: &NodeKeys,
        ports: Ports,
        params: FilterParams,
        snapshot: bool,
    ) -> Result<Applied, DeviceError> {
        self.apply_keeping(netmap, keys, ports, params, snapshot, Beside::default())
            .await
    }

    /// [`Self::apply`], with what `beside` holds: the bootstrap tunnel kept on `hpk0` while the netmap has
    /// no peer with its peer's key (DESIGN.md section 3.4, ISSUES #43), its peer on the device and on the
    /// host its route beside the netmap's, unless they cover it ([`HostState::with_bootstrap`]); and the
    /// uplinks of the internet exit, whose flags the host wants while the netmap lists an exit spoke
    /// ([`HostState::with_uplinks`], section 9.2, decision-log row 138).
    pub(crate) async fn apply_keeping(
        &mut self,
        netmap: &Arc<Netmap>,
        keys: &NodeKeys,
        ports: Ports,
        params: FilterParams,
        snapshot: bool,
        beside: Beside<'_>,
    ) -> Result<Applied, DeviceError> {
        let keep = beside.bootstrap;
        let mut applied = Applied::default();
        self.took = Took::default();
        let started = tokio::time::Instant::now();
        let mesh_kind = self.mesh.backend.kind();
        let mesh_port = ports.mesh_port(mesh_kind);
        let quic_port_remap =
            (mesh_kind == BackendKind::Quinn && ports.wg != ports.quic).then_some((ports.wg, ports.quic));
        if let Some(pins) = beside.mesh_spki_pins {
            self.mesh.backend.sync_spki_pins(pins);
        }
        let mesh = self
            .mesh
            .apply(SlotApply {
                netmap,
                key: &keys.mesh,
                port: mesh_port,
                snapshot,
                keep: keep.map(|plan| &plan.peer),
                initial_endpoints: beside.initial_endpoints,
                quic_port_remap,
            })
            .await;
        let between = tokio::time::Instant::now();
        self.took.mesh = Some(between.saturating_duration_since(started));
        let gw_port = ports.gateway_port(self.gateway.backend.kind());
        if let Some(pins) = beside.gateway_spki_pins {
            self.gateway.backend.sync_spki_pins(pins);
        }
        let gateway = self
            .gateway
            .apply(SlotApply {
                netmap,
                key: &keys.gateway,
                port: gw_port,
                snapshot,
                keep: None,
                initial_endpoints: None,
                quic_port_remap: None,
            })
            .await;
        if netmap.gateway().is_none() && gateway.is_ok() {
            self.gateway.backend.teardown().await;
        }
        let host_started = tokio::time::Instant::now();
        self.took.gateway = Some(host_started.saturating_duration_since(between));
        let failed = |device| move |source| DeviceError::Device { device, source };
        applied.ops = [
            mesh.map_err(failed(DeviceId::Mesh))?,
            gateway.map_err(failed(DeviceId::Gateway))?,
        ];
        let kept = keep.filter(|_| self.mesh.kept.is_some());
        let exit_blocked = if netmap_has_any_exits(netmap) {
            self.host
                .connected_ipv4_prefixes()
                .await
                .map_err(|source| DeviceError::Host { source })?
        } else {
            Vec::new()
        };
        let state = host_state_with_edge(
            netmap,
            params,
            kept,
            beside.uplinks,
            &exit_blocked,
            beside.defense,
            beside.edge_forward,
        );
        let report = self.host.apply(&state).await;
        self.took.host = Some(tokio::time::Instant::now().saturating_duration_since(host_started));
        let report = report.map_err(|source| DeviceError::Host { source })?;
        applied.host_changed = !report.is_empty();
        Ok(applied)
    }

    /// Brings `hpk0` to a newcomer's bootstrap tunnel `plan`, with `key` in use on `port` (DESIGN.md section
    /// 3.4): the WireGuard half through the backend, which leaves a new link down, then the host half through
    /// the host adapter ([`HostState::bootstrap`]): the filter that lets the control stream out and its
    /// replies in, first while no table of the agent's is in force, so that a failure to write it leaves the
    /// link down; then the link up with the app address and the route of the coordinator host's app address.
    /// `hpk-gw0` is left alone.
    ///
    /// # Errors
    ///
    /// The step that failed: the device's, after which it is brought back from a snapshot by the next call,
    /// or the host's, which the next call continues.
    /// Replaces the QUIC `ML-DSA` identity seed used by `hpk0` (switching between the invite's derived
    /// bootstrap seed and the node's permanent `quic.key`), invalidating cached device configuration if
    /// the seed changed so the next apply rebuilds the leaf certificate.
    #[cfg(feature = "backend-quinn")]
    pub(crate) fn set_mesh_identity_seed(&mut self, seed: QuicIdentitySeed) {
        if self.mesh.backend.replace_identity_seed(seed) {
            self.mesh.configured = None;
        }
    }

    pub(crate) async fn bootstrap(
        &mut self,
        plan: &Bootstrap,
        key: &WgSecretKey,
        port: u16,
    ) -> Result<Applied, DeviceError> {
        if let Some(commit) = plan.peer.spki_commit {
            self.mesh.backend.pin_peer_spki(plan.peer.key, commit);
        }
        let ops = self
            .mesh
            .bootstrap(plan, key, port)
            .await
            .map_err(|source| DeviceError::Device {
                device: DeviceId::Mesh,
                source,
            })?;
        let report = self
            .host
            .apply(&HostState::bootstrap(&plan.host))
            .await
            .map_err(|source| DeviceError::Host { source })?;
        Ok(Applied {
            ops: [ops, 0],
            host_changed: !report.is_empty(),
        })
    }

    /// Brings `hpk0` back from the bootstrap tunnel of a join that failed: `key`, the mesh key, on `port`
    /// with `mtu`, and no peer, so that the device holds nothing of the invite and stops calling the
    /// coordinator host (DESIGN.md section 3.4, decision-log row 103); then takes away the tunnel's address,
    /// route and filter, every address, route and table of the agent's ([`LinuxHost::withdraw`]), so that
    /// the host is as an agent that holds no roster leaves it. The link stays. What came back counts the
    /// peers removed from `hpk0`. `hpk-gw0` keeps its peers.
    ///
    /// # Errors
    ///
    /// The step that failed: the device's, which is configured again by the next call, or the host's, which
    /// the next call continues.
    pub(crate) async fn retire_bootstrap(
        &mut self,
        key: &WgSecretKey,
        port: u16,
        mtu: u16,
    ) -> Result<Applied, DeviceError> {
        let removed = self
            .mesh
            .retire(key, port, mtu)
            .await
            .map_err(|source| DeviceError::Device {
                device: DeviceId::Mesh,
                source,
            })?;
        // ISSUES #55: `withdraw` removes table `inet hopak`, so empty `hpk-gw0` as well so no spoke
        // left from an earlier membership remains active without a forward chain.
        let gw_removed = self.gateway.empty().await.map_err(|source| DeviceError::Device {
            device: DeviceId::Gateway,
            source,
        })?;
        self.gateway.configured = None;
        self.gateway.backend.teardown().await;
        let report = self
            .host
            .withdraw()
            .await
            .map_err(|source| DeviceError::Host { source })?;
        Ok(Applied {
            ops: [removed, gw_removed],
            host_changed: !report.is_empty(),
        })
    }

    /// Removes every peer of both devices; addresses, routes and the filter stay. The filter is written
    /// again by the next apply.
    pub async fn empty(&mut self) -> Result<usize, DeviceError> {
        let failed = |device| move |source| DeviceError::Device { device, source };
        let mesh = self.mesh.empty().await.map_err(failed(DeviceId::Mesh))?;
        let gateway = self.gateway.empty().await.map_err(failed(DeviceId::Gateway))?;
        self.host.forget_filter();
        Ok(mesh.saturating_add(gateway))
    }

    /// The addresses of the host's interfaces that lie outside the mesh, from which a relay, a gateway or the
    /// coordinator host publishes its local endpoints (DESIGN.md section 13.2): not loopback, the `hpk`
    /// devices, a link that is down, or one of containers and virtual machines, and those of the default
    /// route's interface first (decision-log row 139, [`LinuxHost::lan_addresses`]).
    ///
    /// # Errors
    ///
    /// The netlink failures of reading the links and addresses.
    pub async fn interface_addresses(&self, plan: AddressPlan) -> Result<Vec<IpAddr>, HostError> {
        self.host.lan_addresses(Some(plan)).await
    }

    /// The forwarding flags as the host adapter keeps them: the flags kept for the node's roles, the faults,
    /// a refusal and the resets found (DESIGN.md section 6.7), for `status` and the driver's log of resets.
    #[inline]
    pub fn forwarding(&self) -> &Forwarding {
        self.host.forwarding()
    }

    /// The uplinks of the internet exit (DESIGN.md section 9.2, decision-log row 138): the interfaces of the
    /// main table's IPv4 default route with the lowest metric, never `lo` or a `hpk` device, in rising
    /// order ([`LinuxHost::default_route_interfaces`]). The agent reads them only while its netmap lists an
    /// exit spoke.
    ///
    /// # Errors
    ///
    /// The netlink failures of reading the routes and the interfaces.
    pub async fn default_route_interfaces(&self) -> Result<Vec<IfName>, HostError> {
        self.host.default_route_interfaces().await
    }

    /// The uplink flags of the internet exit as the host adapter keeps them: owned, found on, the faults,
    /// the resets found and whether table `inet hopak-exit` is loaded (DESIGN.md section 9.2,
    /// decision-log row 138), for `status`.
    #[inline]
    pub fn uplinks(&self) -> &Uplinks {
        self.host.uplinks()
    }

    /// Live TCP/443 fallback carrier telemetry for `hpk0` when running `QuinnBackend`.
    pub(crate) fn tcp_fallback_view(&self) -> Option<crate::status::TcpFallbackView> {
        self.mesh.backend.tcp_fallback_view()
    }

    /// Verified peer postures and SPV rejections of `hpk0` and `hpk-gw0`, newest rejection first and
    /// at most 64 of them (DESIGN.md section 10.4).
    pub(crate) fn posture_view(&self) -> crate::status::PostureView {
        let mut view = self.mesh.backend.posture_view();
        let gateway = self.gateway.backend.posture_view();
        view.peers.extend(gateway.peers);
        view.rejections.extend(gateway.rejections);
        view.rejections.sort_by_key(|a| std::cmp::Reverse(a.at));
        view.rejections.truncate(64);
        view
    }

    /// Clears the uplink flags the agent owns, and with the last of them removes table `inet hopak-exit`,
    /// for a node that is no member (DESIGN.md sections 9.2 and 12.2): nothing it forwards needs them. The
    /// flags of `hpk0` and `hpk-gw0` stay (row 118). Nothing fails: what cannot be brought to its value is a
    /// fault of [`Self::uplinks`], and the next call tries again.
    pub async fn clear_uplinks(&mut self) {
        self.host.clear_uplinks().await;
    }

    /// A fresh snapshot of `hpk0` alone, for the gossip's reading of which sessions are live and for the
    /// path manager's ticks (DESIGN.md sections 6.6 and 10.3).
    ///
    /// # Errors
    ///
    /// The backend's, when the device cannot be read.
    pub(crate) async fn mesh_stats(&mut self) -> Result<Vec<PeerStats>, WgError> {
        let live = self.mesh.backend.snapshot().await?;
        self.mesh.live.clone_from(&live);
        Ok(live)
    }

    /// A fresh snapshot of `hpk-gw0` alone, for UDP port defense peer-authentication tracking on
    /// gateway ports (`51820` / `51823`).
    ///
    /// # Errors
    ///
    /// The backend's, when the gateway device cannot be read.
    pub(crate) async fn gateway_stats(&mut self) -> Result<Vec<PeerStats>, WgError> {
        let live = self.gateway.backend.snapshot().await?;
        self.gateway.live.clone_from(&live);
        Ok(live)
    }

    /// Applies path-manager operations (`SetEndpoint`, `SetEndpointIf`, `SetKeepalive`) directly to `hpk0`
    /// without disturbing `DeviceSync` (DESIGN.md section 6.1, ISSUES #97).
    ///
    /// # Errors
    ///
    /// The backend's, when `hpk0` refuses an operation.
    pub(crate) async fn apply_mesh_ops(&mut self, ops: &[PeerOp]) -> Result<(), WgError> {
        if ops.is_empty() {
            return Ok(());
        }
        self.mesh.backend.apply(ops).await
    }

    /// Fresh snapshots of both devices, for `status`: `hpk0`'s, then `hpk-gw0`'s.
    pub async fn snapshots(&mut self) -> crate::status::Snapshots {
        let mesh = snapshot_slot(&mut self.mesh).await;
        let gateway = snapshot_slot(&mut self.gateway).await;
        [(DeviceId::Mesh, mesh), (DeviceId::Gateway, gateway)]
    }
}

async fn snapshot_slot<B: WgBackend>(slot: &mut Slot<B>) -> Result<Vec<PeerStats>, WgError> {
    let live = slot.backend.snapshot().await?;
    slot.live.clone_from(&live);
    Ok(live)
}

#[cfg(test)]
pub(crate) mod tests {
    use hopak_core::build_netmap;
    use hopak_host::BootstrapHost;
    use hopak_proto::signed::encode_payload;
    use hopak_proto::{Roles, Roster, Ula, WallTime, wire};
    use hopak_trust::{Psk, TrustState};
    use prost::Message as _;

    use super::*;
    use crate::upstream::tests::{
        T0, apply_record, apply_roster, authority, empty, mesh, mesh_key, netmap, node, roster,
    };

    /// The hub's peer as a newcomer's token gives it.
    fn hub_peer() -> BootstrapPeer {
        BootstrapPeer {
            key: mesh_key(1),
            spki_commit: None,
            allowed: IpNet::from(Ula::from_mesh_id(&mesh()).app(node(1))),
            endpoint: Some("192.0.2.1:51821".parse().unwrap()),
            keepalive_s: 25,
        }
    }

    fn stats(key: WgPublicKey) -> PeerStats {
        PeerStats {
            key,
            endpoint: None,
            handshake_age: None,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    fn keys(ops: &[PeerOp]) -> Vec<(bool, WgPublicKey)> {
        ops.iter()
            .map(|op| (matches!(op, PeerOp::Remove { .. }), op.key()))
            .collect()
    }

    /// The interface index read before and after the backend's requests (decision-log row 135): a configure
    /// is recorded only when both reads show the same index, and a device whose configure was not recorded
    /// is configured, and read, again by the next call.
    #[test]
    fn a_configure_is_recorded_only_when_the_index_held_across_it_and_is_done_again_otherwise() {
        let key = mesh_key(1);
        let (port, mtu) = (51_821, 1420);
        let settled = |before, after| Configured::settled(before, after, port, mtu, key);
        let needs = |recorded, index| Configured::needs(recorded, index, port, mtu, key);

        // The same device throughout: recorded, and held by the next call while its index stays.
        let held = settled(Some(4), Some(4));
        assert_eq!(
            held,
            Some(Configured {
                index: 4,
                port,
                mtu,
                key
            })
        );
        assert_eq!(needs(held, Some(4)), Needs::Nothing);
        for (port, mtu, key) in [(port, 1280, key), (51_822, mtu, key), (port, mtu, mesh_key(2))] {
            assert_eq!(Configured::needs(held, Some(4), port, mtu, key), Needs::Values);
        }
        // Gone, or made again, between two calls: a warning, then configured and read.
        assert_eq!(needs(held, Some(5)), Needs::Replaced);
        assert_eq!(needs(held, None), Needs::Replaced);

        // Made again between the requests and the read after them, created by them, gone after them, or
        // never readable: nothing is recorded, so the next call configures the device again and reads it,
        // whatever its index is then.
        for (before, after) in [(Some(4), Some(5)), (None, Some(5)), (Some(4), None), (None, None)] {
            let recorded = settled(before, after);
            assert_eq!(recorded, None, "{before:?} then {after:?}");
            for now in [after, Some(4), Some(6), None] {
                assert_eq!(
                    needs(recorded, now),
                    Needs::Unknown,
                    "{before:?} then {after:?}, now {now:?}"
                );
            }
        }
    }

    #[test]
    fn the_bootstrap_peer_stays_beside_a_netmap_without_the_hub_until_the_netmap_has_it() {
        // Box 3 is a member; it holds no record of the hub, so its netmap has no peer for it.
        let mut state = empty();
        apply_roster(&mut state, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
        apply_record(&mut state, 3, &[]);
        let without = Arc::new(netmap(&state, 3));
        assert!(without.mesh().peer(&mesh_key(1)).is_none());
        let peer = hub_peer();
        let stray = mesh_key(9);

        // A snapshot's prune removes it: the removal is dropped and nothing else is touched.
        let mut ops = vec![PeerOp::Remove { key: peer.key }, PeerOp::Remove { key: stray }];
        let live = [stats(peer.key), stats(stray)];
        let kept = keep_bootstrap(&mut ops, &without, Some(&peer), Some(peer.key), Some(&live));
        assert_eq!(kept, Some(peer.key));
        assert_eq!(keys(&ops), [(true, stray)]);
        // Not yet on the device, or not known to be: it is created.
        let mut ops = Vec::new();
        keep_bootstrap(&mut ops, &without, Some(&peer), None, None);
        assert_eq!(keys(&ops), [(false, peer.key)]);
        let mut ops = Vec::new();
        keep_bootstrap(
            &mut ops,
            &without,
            Some(&peer),
            Some(peer.key),
            Some(&[stats(stray)]),
        );
        assert_eq!(keys(&ops), [(false, peer.key)], "a snapshot shows it gone");
        // Kept and not read again: nothing to do.
        let mut ops = Vec::new();
        keep_bootstrap(&mut ops, &without, Some(&peer), Some(peer.key), None);
        assert!(ops.is_empty(), "{ops:?}");

        // Once the hub's record is held the netmap has the peer and governs: a removal stands.
        apply_record(&mut state, 1, &["192.0.2.1:51821"]);
        let with = Arc::new(netmap(&state, 3));
        assert!(with.mesh().peer(&mesh_key(1)).is_some());
        let mut ops = vec![PeerOp::Remove { key: peer.key }];
        assert_eq!(
            keep_bootstrap(&mut ops, &with, Some(&peer), Some(peer.key), None),
            None
        );
        assert_eq!(keys(&ops), [(true, peer.key)]);
        // Without a bootstrap peer the list is the netmap's.
        let mut ops = vec![PeerOp::Remove { key: peer.key }];
        assert_eq!(keep_bootstrap(&mut ops, &without, None, None, None), None);
        assert_eq!(keys(&ops), [(true, peer.key)]);
    }

    /// The tunnel of node 3 to the hub, before a roster.
    fn plan() -> Bootstrap {
        let ula = Ula::from_mesh_id(&mesh());
        Bootstrap {
            address: ula.app(node(3)),
            mtu: 1360,
            peer: hub_peer(),
            host: BootstrapHost::new(ula, node(3), node(1), None),
        }
    }

    #[test]
    fn beside_a_netmap_the_host_holds_the_netmaps_state_with_the_tunnels_needs() {
        // Box 3 is a member; it holds no record of the hub, so its netmap has no peer for it.
        let mut state = empty();
        apply_roster(&mut state, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
        apply_record(&mut state, 3, &[]);
        let netmap = netmap(&state, 3);
        let plain = HostState::from_netmap(&netmap, FilterParams::default());
        assert_eq!(
            host_state(&netmap, FilterParams::default(), None, Some(&[]), &[], None),
            plain
        );
        // The netmap's app IPv6 route covers the hub's app address, and its filter lets the control stream
        // through: nothing is added.
        let kept = host_state(
            &netmap,
            FilterParams::default(),
            Some(&plan()),
            Some(&[]),
            &[],
            None,
        );
        assert_eq!(kept, plain);
        assert_eq!(kept.bootstrap_route(), None);
        // A tunnel whose host no route of the netmap covers keeps its route.
        let mut elsewhere = plan();
        elsewhere.host = BootstrapHost::new(
            Ula::from_mesh_id(&hopak_proto::MeshId::from_bytes([7; 32])),
            node(3),
            node(1),
            None,
        );
        let beside = host_state(
            &netmap,
            FilterParams::default(),
            Some(&elsewhere),
            Some(&[]),
            &[],
            None,
        );
        assert_eq!(
            beside.bootstrap_route(),
            Some(IpNet::from(elsewhere.host.coordinator()))
        );
        assert_eq!(beside.filter(), plain.filter());
    }

    /// The preshared key of the hub's spoke, node 20, in [`hub_state_with_a_spoke`].
    pub(crate) fn phone_psk() -> Psk {
        Psk::from_bytes(&[0xE0; 32])
    }

    /// The verified state of the hub, node 1 with every role and its record, whose roster 2 lists the spoke
    /// node 20 of the hub with the internet exit granted or not (DESIGN.md section 9.2).
    pub(crate) fn hub_state_with_a_spoke(exit: bool) -> TrustState {
        let base = roster(2, &[(1, Roles::ALL, &[])]);
        let mut message = wire::Roster::decode(base.payload()).unwrap();
        message.spokes.push(wire::Spoke {
            node_id: 20,
            name: "phone".into(),
            wg_pub: mesh_key(20).into(),
            gateway: 1,
            tags: vec!["spoke".into()],
            psk_commit: phone_psk().commit(mesh(), node(20)).into(),
            not_after: 0,
            renewals: 0,
            exit,
            quic_spki_commit: Vec::new(),
        });
        let granted = Roster::from_payload(encode_payload(&message).unwrap()).unwrap();
        let mut state = empty();
        state.apply_roster(authority().sign(&granted)).unwrap();
        apply_record(&mut state, 1, &[]);
        state
    }

    /// The netmap of the hub of [`hub_state_with_a_spoke`] with the spoke's preshared key held: an exit
    /// spoke with the grant.
    fn hub_with_a_spoke(exit: bool) -> Netmap {
        let psks = BTreeMap::from([(node(20), phone_psk())]);
        let state = hub_state_with_a_spoke(exit);
        let (netmap, _) = build_netmap(&state, node(1), &psks, WallTime::from(T0 + 100)).unwrap();
        netmap
    }

    /// The uplinks reach the host state only beside an exit spoke (DESIGN.md section 9.2, decision-log row
    /// 138): a hub whose netmap lists one wants the flag of each uplink, with or without the bootstrap tunnel
    /// beside it, and keeps the four flags of its own interfaces as they were; one without the grant holds
    /// the state of a node without the exit, byte for byte, whatever uplinks it is handed.
    #[test]
    fn the_uplinks_reach_the_host_state_only_beside_an_exit_spoke() {
        let params = FilterParams::default();
        let eth0 = [IfName::new("eth0").unwrap()];
        let granted = hub_with_a_spoke(true);
        assert_eq!(granted.exits().len(), 1, "{:?}", granted.exits());
        let plain_state = HostState::from_netmap(&granted, params);
        let state = host_state(&granted, params, None, Some(&eth0), &[], None);
        assert_eq!(state.uplinks(), eth0);
        assert_eq!(state.forwarding(), plain_state.forwarding());
        assert_eq!(state.forwarding().len(), 4, "{:?}", state.forwarding());
        assert_eq!(state.filter(), plain_state.filter(), "no line names the uplink");
        assert_eq!(
            host_state(&granted, params, Some(&plan()), Some(&eth0), &[], None).uplinks(),
            eth0
        );
        let none = host_state(&granted, params, None, Some(&[]), &[], None);
        assert_eq!(none.uplinks(), []);
        assert!(
            !none.uplinks_unknown(),
            "no default route: the owned flags are cleared"
        );
        // Uplinks not known, as when no reading of the default route has succeeded yet: the host keeps the
        // flags it owns rather than clear them.
        let unknown = host_state(&granted, params, None, None, &[], None);
        assert_eq!(unknown.uplinks(), []);
        assert!(unknown.uplinks_unknown());
        assert_eq!(unknown.filter(), state.filter());
        assert!(host_state(&granted, params, Some(&plan()), None, &[], None).uplinks_unknown());
        assert!(Beside::default().uplinks.is_some_and(<[IfName]>::is_empty));

        // Connected public IPv4 prefixes reach `@exit_blocked_v4` when an exit spoke exists (ISSUES #82).
        let public_lan = IpNet::new(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap();
        let blocked = host_state(&granted, params, None, Some(&eth0), &[public_lan], None);
        assert_eq!(blocked.exit_blocked(), [public_lan]);
        assert!(
            blocked.filter().as_str().contains("198.51.100.0/24"),
            "{}",
            blocked.filter().as_str()
        );

        let ungranted = hub_with_a_spoke(false);
        assert_eq!(ungranted.exits(), []);
        assert!(
            ungranted
                .gateway()
                .is_some_and(|device| device.peer_of(node(20)).is_some())
        );
        let plain = HostState::from_netmap(&ungranted, params);
        assert_eq!(
            host_state(&ungranted, params, None, Some(&eth0), &[public_lan], None),
            plain
        );
        assert_eq!(
            host_state(&ungranted, params, None, Some(&eth0), &[public_lan], None).exit_blocked(),
            []
        );
        assert_eq!(
            host_state(&ungranted, params, None, Some(&eth0), &[], None).uplinks(),
            []
        );
        assert_eq!(host_state(&ungranted, params, None, None, &[], None), plain);
        assert_ne!(
            plain.filter(),
            plain_state.filter(),
            "the grant writes the exit's lines"
        );

        // Passing DefenseFilterConfig emits pre-conntrack raw_prerouting/raw_output rules.
        let defense_cfg = DefenseFilterConfig {
            notrack_ports: vec![51_820, 51_821],
            ..DefenseFilterConfig::default()
        };
        let gw_params = FilterParams::default().with_gw_wg_port(51_820);
        let defended = host_state(&granted, gw_params, None, Some(&eth0), &[], Some(&defense_cfg));
        assert!(defended.has_defense());
        let script = defended.filter().as_str();
        assert!(script.contains("chain raw_prerouting"), "{script}");
        assert!(script.contains("chain raw_output"), "{script}");
        assert!(script.contains("51820"), "{script}");
    }

    #[test]
    fn the_bootstrap_tunnel_removes_every_other_peer_and_brings_the_hubs_to_the_plan() {
        let plan = plan();
        let stray = mesh_key(9);
        let ops = bootstrap_ops(&plan, &[stats(stray), stats(plan.peer.key)]);
        assert_eq!(keys(&ops), [(true, stray), (false, plan.peer.key)]);
        let Some(PeerOp::Upsert {
            allowed_ips,
            keepalive_s,
            initial_endpoint,
            ..
        }) = ops.last()
        else {
            panic!("the hub's peer last: {ops:?}");
        };
        assert_eq!(allowed_ips, &[plan.peer.allowed]);
        assert_eq!((*keepalive_s, *initial_endpoint), (25, plan.peer.endpoint));
        assert_eq!(keys(&bootstrap_ops(&plan, &[])), [(false, plan.peer.key)]);

        // When the live peer already targets a different endpoint (e.g. unreachable WAN IP),
        // rotating the bootstrap plan to a new endpoint emits an explicit SetEndpoint.
        let rotated_ep: SocketAddr = "192.0.2.99:51822".parse().unwrap();
        let mut rotated_plan = plan;
        rotated_plan.peer.endpoint = Some(rotated_ep);
        let mut existing = stats(plan.peer.key);
        existing.endpoint = plan.peer.endpoint;
        let ops = bootstrap_ops(&rotated_plan, &[existing]);
        assert!(
            ops.iter().any(|op| matches!(
                op,
                PeerOp::SetEndpoint { key, endpoint }
                    if *key == plan.peer.key && *endpoint == rotated_ep
            )),
            "expected SetEndpoint to rotated endpoint, got {ops:?}"
        );

        // When the live peer already matches the desired endpoint, no redundant SetEndpoint is emitted.
        let mut already_rotated = stats(plan.peer.key);
        already_rotated.endpoint = Some(rotated_ep);
        let ops = bootstrap_ops(&rotated_plan, &[already_rotated]);
        assert!(
            !ops.iter().any(|op| matches!(op, PeerOp::SetEndpoint { .. })),
            "unexpected SetEndpoint when endpoint already matches: {ops:?}"
        );
    }

    /// In-memory `WgBackend` for testing `Slot<B>` gateway role loss without kernel devices (ISSUES #55).
    #[derive(Debug, Default)]
    struct FakeBackend {
        exists: bool,
        peers: BTreeMap<WgPublicKey, Option<SocketAddr>>,
        configures: usize,
        removes: Vec<WgPublicKey>,
    }

    impl WgBackend for FakeBackend {
        fn caps(&self) -> BackendCaps {
            BackendCaps {
                survives_agent_restart: true,
                poll_only: true,
            }
        }

        fn configure(&mut self, _dev: &DeviceSpec) -> impl Future<Output = Result<(), WgError>> {
            self.exists = true;
            self.configures += 1;
            std::future::ready(Ok(()))
        }

        fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> {
            for op in ops {
                match op {
                    PeerOp::Upsert {
                        key,
                        initial_endpoint,
                        ..
                    } => {
                        self.peers.entry(*key).or_insert(*initial_endpoint);
                    }
                    PeerOp::Remove { key } => {
                        self.peers.remove(key);
                        self.removes.push(*key);
                    }
                    PeerOp::SetEndpoint { key, endpoint } => {
                        if let Some(slot) = self.peers.get_mut(key) {
                            *slot = Some(*endpoint);
                        }
                    }
                    PeerOp::SetEndpointIf {
                        key,
                        expect,
                        endpoint,
                    } => {
                        if let Some(slot) = self.peers.get_mut(key)
                            && *slot == Some(*expect)
                        {
                            *slot = Some(*endpoint);
                        }
                    }
                    PeerOp::SetKeepalive { .. } => {}
                }
            }
            std::future::ready(Ok(()))
        }

        fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> {
            if !self.exists {
                return std::future::ready(Err(WgError::NoDevice));
            }
            std::future::ready(Ok(self
                .peers
                .iter()
                .map(|(key, endpoint)| PeerStats {
                    key: *key,
                    endpoint: *endpoint,
                    handshake_age: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                })
                .collect()))
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn losing_the_gateway_role_empties_hpk_gw0_and_removes_all_spokes() {
        // ISSUES #55: when a member loses `Roles::GATEWAY`, `hpk-gw0` must have all spoke peers removed
        // and its configured state cleared instead of staying active.
        let gw_key = WgSecretKey::from_bytes(&[0xC2; 32]);
        let with_gw = Arc::new(hub_with_a_spoke(false));
        assert!(with_gw.gateway().is_some());
        let spoke_key = mesh_key(20);

        let mut slot = Slot::new(DeviceId::Gateway, FakeBackend::default());
        let gw_req = |netmap, snapshot| SlotApply {
            netmap,
            key: &gw_key,
            port: 51_820,
            snapshot,
            keep: None,
            initial_endpoints: None,
            quic_port_remap: None,
        };
        let applied = slot.apply(gw_req(&with_gw, true)).await.unwrap();
        assert_eq!(applied, 1, "one spoke peer installed");
        assert!(slot.backend.peers.contains_key(&spoke_key));

        // Now node 1 loses the GATEWAY role in a new roster -> netmap has no gateway device.
        let mut without_gw_state = empty();
        apply_roster(
            &mut without_gw_state,
            3,
            &[(1, Roles::COORDINATOR | Roles::RELAY, &[])],
        );
        apply_record(&mut without_gw_state, 1, &[]);
        let without_gw = Arc::new(netmap(&without_gw_state, 1));
        assert!(without_gw.gateway().is_none());

        let removed = slot.apply(gw_req(&without_gw, false)).await.unwrap();
        assert_eq!(removed, 1, "spoke peer removed when gateway role lost");
        assert!(slot.backend.peers.is_empty(), "hpk-gw0 holds no spokes");
        assert_eq!(slot.backend.removes, vec![spoke_key]);
        assert_eq!(slot.configured, None);
        assert_eq!(slot.live, []);

        // A second apply without the gateway role is a clean no-op.
        let again = slot.apply(gw_req(&without_gw, false)).await.unwrap();
        assert_eq!(again, 0);

        // Regaining the gateway role re-configures hpk-gw0 and re-installs the spoke cleanly.
        let reinstalled = slot.apply(gw_req(&with_gw, false)).await.unwrap();
        assert_eq!(reinstalled, 1);
        assert!(slot.backend.peers.contains_key(&spoke_key));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_gateway_role_when_hpk_gw0_does_not_exist_is_a_clean_noop() {
        let gw_key = WgSecretKey::from_bytes(&[0xC2; 32]);
        let mut state = empty();
        apply_roster(&mut state, 1, &[(1, Roles::COORDINATOR, &[])]);
        apply_record(&mut state, 1, &[]);
        let without_gw = Arc::new(netmap(&state, 1));
        assert!(without_gw.gateway().is_none());

        let mut slot = Slot::new(DeviceId::Gateway, FakeBackend::default());
        assert!(!slot.backend.exists);
        let ops = slot
            .apply(SlotApply {
                netmap: &without_gw,
                key: &gw_key,
                port: 51_820,
                snapshot: true,
                keep: None,
                initial_endpoints: None,
                quic_port_remap: None,
            })
            .await
            .unwrap();
        assert_eq!(ops, 0);
        assert!(!slot.backend.exists, "hpk-gw0 was never created");
    }

    #[cfg(feature = "backend-quinn")]
    #[test]
    fn framing_for_tun_caps_selects_virtio_when_vnet_hdr_is_active_and_plain_otherwise() {
        assert_eq!(
            framing_for_tun_caps(TunCapabilities {
                vnet_hdr: true,
                multi_queue: false,
            }),
            Framing::VirtioNetV1,
        );
        assert_eq!(
            framing_for_tun_caps(TunCapabilities {
                vnet_hdr: true,
                multi_queue: true,
            }),
            Framing::VirtioNetV1,
        );
        assert_eq!(
            framing_for_tun_caps(TunCapabilities {
                vnet_hdr: false,
                multi_queue: false,
            }),
            Framing::Plain,
        );
    }

    pub(crate) mod netns {
        //! [`Devices`] against kernel WireGuard, rtnetlink and nftables, inside a scratch user and network
        //! namespace (DESIGN.md sections 3.4 and 6.7, ISSUES #47): what a newcomer's bootstrap tunnel puts on
        //! the host, what a failed join takes away, a gateway under a read-only `/proc/sys`, and the uplink
        //! flag of an internet exit in the state directory's record (section 9.2, decision-log row 138).
        //!
        //! Each test is ignored by default and refuses to run anywhere but in a fresh network namespace that
        //! holds nothing but `lo`: outside one, `hpk0` would be the host's. `bin/hopakd/netns-test.sh` runs
        //! each in its own `unshare -Urnmpf --mount-proc`, which needs no root and gives the test a mount
        //! namespace and a `/proc` of its own. Every key is test data that configures a device inside that
        //! namespace alone.

        use std::process::Command;

        use hopak_host::{ForwardFlag, SysctlError};
        use hopak_trust::IdentitySecretKey;

        use super::*;

        /// The mesh device's UDP port inside the namespace.
        const PORT: u16 = 51_821;

        /// Stops unless this process is in a network namespace of its own, made for the test.
        pub(crate) fn scratch_namespace() {
            assert_eq!(
                std::env::var("HOPAK_NETNS_TEST").as_deref(),
                Ok("1"),
                "run these tests through bin/hopakd/netns-test.sh, which gives each a namespace of its own"
            );
            let dev = std::fs::read_to_string("/proc/self/net/dev").unwrap();
            let links: Vec<&str> = dev
                .lines()
                .skip(2)
                .filter_map(|line| line.split(':').next())
                .map(str::trim)
                .collect();
            assert_eq!(
                links,
                ["lo"],
                "this is not a fresh network namespace: refusing to change it"
            );
        }

        /// Runs a command inside the namespace and returns its standard output.
        pub(crate) fn sh(args: &[&str]) -> String {
            let output = Command::new(args[0]).args(&args[1..]).output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        }

        /// A state directory of the test's own, which holds the uplinks' ownership record
        /// ([`Devices::open`]), and the directory that is removed when it is dropped.
        fn state_dir() -> (tempfile::TempDir, StateDir) {
            let scratch = tempfile::tempdir().unwrap();
            let dir = StateDir::new(scratch.path());
            (scratch, dir)
        }

        /// Whether `hpk0` is up.
        fn hpk0_up() -> bool {
            sh(&["ip", "-o", "link", "show", "hpk0"]).contains(",UP")
        }

        /// The addresses on `hpk0` but the IPv6 link-local ones, which the kernel owns.
        fn addresses() -> Vec<String> {
            sh(&["ip", "-o", "address", "show", "dev", "hpk0"])
                .lines()
                .filter(|line| !line.contains("scope link"))
                .filter_map(|line| line.split_whitespace().nth(3).map(str::to_owned))
                .collect()
        }

        /// The routes of the agent's protocol, IPv4 and IPv6.
        fn routes() -> String {
            let mut routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
            routes.push_str(&sh(&["ip", "-o", "-6", "route", "show", "proto", "87"]));
            routes
        }

        /// The keys of the peers `hpk0` holds.
        async fn peers(devices: &mut Devices) -> Vec<WgPublicKey> {
            let [(DeviceId::Mesh, Ok(live)), _] = devices.snapshots().await else {
                panic!("hpk0 is read");
            };
            live.iter().map(|stats| stats.key).collect()
        }

        /// The flag's value in this namespace.
        fn flag(flag: ForwardFlag) -> String {
            let path = flag
                .key()
                .split('.')
                .fold(std::path::PathBuf::from("/proc/sys"), |path, part| {
                    path.join(part)
                });
            std::fs::read_to_string(path).unwrap().trim().to_owned()
        }

        /// A gateway's netmap under a read-only `/proc/sys`, as in a container that was not given the flags
        /// (`tests/docker`): a fault of a flag is no error of the apply, so `hpk0` holds the netmap, which
        /// the control stream waits for (decision-log row 113), and the faults are there for `status`.
        /// Once the flags can be written, the next apply sets them.
        #[test]
        #[ignore = "changes a network namespace: run by bin/hopakd/netns-test.sh"]
        fn a_gateway_applies_under_a_read_only_proc_sys_and_keeps_the_flags_it_cannot_set_as_faults() {
            scratch_namespace();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut state = empty();
                apply_roster(&mut state, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
                apply_record(&mut state, 1, &[]);
                apply_record(&mut state, 3, &[]);
                let netmap = Arc::new(netmap(&state, 1));
                assert!(netmap.gateway().is_some(), "the hub is a gateway");
                let keys = NodeKeys {
                    identity: IdentitySecretKey::from_bytes(&[0x11; 32]),
                    mesh: WgSecretKey::from_bytes(&[0x12; 32]),
                    gateway: WgSecretKey::from_bytes(&[0x13; 32]),
                };
                let (ports, params) = (Ports::default(), FilterParams::default());
                // New interfaces take the `default` flags: IPv6 forwarding is off there.
                sh(&["mount", "--bind", "/proc/sys", "/proc/sys"]);
                sh(&["mount", "-o", "remount,bind,ro", "/proc/sys"]);
                let (_scratch, dir) = state_dir();
                let mut devices = Devices::open(Nft::default(), &dir).unwrap();
                for _ in 0..2 {
                    let applied = devices.apply(&netmap, &keys, ports, params, true).await;
                    assert!(applied.is_ok(), "{applied:?}");
                    assert!(hpk0_up());
                    let faulty: Vec<ForwardFlag> = devices
                        .forwarding()
                        .faults()
                        .map(hopak_host::FlagFault::flag)
                        .collect();
                    for wanted in [
                        ForwardFlag::Ipv6(DeviceId::Mesh),
                        ForwardFlag::Ipv6(DeviceId::Gateway),
                    ] {
                        assert!(faulty.contains(&wanted), "{faulty:?}");
                    }
                    for fault in devices.forwarding().faults() {
                        let SysctlError::Write { source, .. } = fault.error() else {
                            panic!("{fault:?}");
                        };
                        assert_eq!(source.raw_os_error(), Some(30), "EROFS: {source}");
                    }
                }
                let held = addresses();
                assert_eq!(held.len(), 2, "the app addresses: {held:?}");
                sh(&["umount", "/proc/sys"]);
                devices.apply(&netmap, &keys, ports, params, true).await.unwrap();
                assert_eq!(devices.forwarding().faults().count(), 0);
                let wanted = ForwardFlag::wanted_by(&netmap);
                assert_eq!(wanted.len(), 4);
                for one in wanted {
                    assert_eq!(flag(one), "1", "{one}");
                }
            });
        }

        /// A newcomer's tunnel, first under an `nft` that refuses every text, then under the real one, then
        /// retired after a failed join.
        #[test]
        #[ignore = "changes a network namespace: run by bin/hopakd/netns-test.sh"]
        fn a_newcomers_tunnel_comes_up_under_its_table_alone_and_a_failed_join_takes_it_away() {
            scratch_namespace();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let plan = plan();
                let invite = WgSecretKey::from_bytes(&[0x1E; 32]);
                let mesh = WgSecretKey::from_bytes(&[0x3E; 32]);

                // `false` fails and writes nothing: hpk0 holds the hub's peer, and stays down, without the
                // tunnel's address and route, as long as no table of the agent's is in force.
                let (_scratch, dir) = state_dir();
                let mut refusing = Devices::open(Nft::new("false"), &dir).unwrap();
                for _ in 0..2 {
                    let error = refusing.bootstrap(&plan, &invite, PORT).await.unwrap_err();
                    assert!(matches!(error, DeviceError::Host { .. }), "{error:?}");
                    assert!(!hpk0_up(), "{}", sh(&["ip", "-o", "link", "show", "hpk0"]));
                    assert_eq!(addresses(), Vec::<String>::new());
                    assert_eq!(routes(), "");
                }
                assert_eq!(peers(&mut refusing).await, [plan.peer.key]);
                drop(refusing);

                // The real `nft`: the table, then the link up with the app address and the hub's route.
                let (_scratch, dir) = state_dir();
                let mut devices = Devices::open(Nft::default(), &dir).unwrap();
                let applied = devices.bootstrap(&plan, &invite, PORT).await.unwrap();
                assert!(applied.host_changed, "{applied:?}");
                assert!(hpk0_up());
                assert_eq!(addresses(), [format!("{}/128", plan.address)]);
                let routes_held = routes();
                assert_eq!(routes_held.lines().count(), 1, "{routes_held}");
                assert!(
                    routes_held.starts_with(&format!("{} dev hpk0 ", plan.host.coordinator())),
                    "{routes_held}"
                );
                assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet hopak");
                assert_eq!(peers(&mut devices).await, [plan.peer.key]);
                // Again: the one declarative upsert, and nothing on the host.
                let again = devices.bootstrap(&plan, &invite, PORT).await.unwrap();
                assert_eq!(
                    again,
                    Applied {
                        ops: [1, 0],
                        host_changed: false
                    }
                );

                // The join fails: the mesh key without peers, and nothing of the agent's on the host.
                let retired = devices.retire_bootstrap(&mesh, PORT, plan.mtu).await.unwrap();
                assert_eq!(
                    retired,
                    Applied {
                        ops: [1, 0],
                        host_changed: true
                    }
                );
                assert_eq!(peers(&mut devices).await, []);
                assert_eq!(addresses(), Vec::<String>::new());
                assert_eq!(routes(), "");
                assert_eq!(sh(&["nft", "list", "tables"]), "");
                assert!(hpk0_up(), "the link stays, as the kernel backend owns it");
                let again = devices.retire_bootstrap(&mesh, PORT, plan.mtu).await.unwrap();
                assert_eq!(again, Applied::default());
            });
        }

        /// The interface index of `name`, from `ip`, which asks this namespace's kernel.
        #[cfg(feature = "backend-kernel")]
        fn link_index(name: &str) -> u32 {
            let line = sh(&["ip", "-o", "link", "show", name]);
            line.split(':').next().unwrap().trim().parse().unwrap()
        }

        /// The MTU of `hpk0`.
        #[cfg(feature = "backend-kernel")]
        fn hpk0_mtu() -> u32 {
            let line = sh(&["ip", "-o", "link", "show", "hpk0"]);
            let mut words = line.split_whitespace();
            words.find(|word| *word == "mtu").unwrap();
            words.next().unwrap().parse().unwrap()
        }

        /// Whether the kernel's table of IPv4 UDP sockets lists one on `port`: a WireGuard device's, while
        /// it is up.
        #[cfg(feature = "backend-kernel")]
        fn udp_port_bound(port: u16) -> bool {
            std::fs::read_to_string("/proc/net/udp")
                .unwrap()
                .lines()
                .skip(1)
                .filter_map(|line| line.split_whitespace().nth(1)?.rsplit_once(':'))
                .any(|(_, hex)| u16::from_str_radix(hex, 16) == Ok(port))
        }

        /// What `hpk0` holds of what the agent sets on it, as the kernel shows it: its MTU, whether a UDP
        /// socket is bound to `port`, and whether `hub`, which plays the hub on `hpk-gw0`, completes a
        /// handshake with `hpk0`'s key `box_key` at `127.0.0.1:port` within 10 s. The hub's peer for the box
        /// is made anew each time, so a session with an earlier `hpk0` does not count.
        #[cfg(feature = "backend-kernel")]
        async fn held(hub: &mut KernelBackend, box_key: WgPublicKey, port: u16) -> (u32, bool, bool) {
            hub.apply(&[PeerOp::Remove { key: box_key }]).await.unwrap();
            let upsert = PeerOp::Upsert {
                key: box_key,
                psk: None,
                allowed_ips: Vec::new(),
                keepalive_s: 1,
                initial_endpoint: Some(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
            };
            hub.apply(&[upsert]).await.unwrap();
            let until = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let shaken = loop {
                let live = hub.snapshot().await.unwrap();
                if live
                    .iter()
                    .any(|stats| stats.key == box_key && stats.handshake_age.is_some())
                {
                    break true;
                }
                if tokio::time::Instant::now() >= until {
                    break false;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            };
            (hpk0_mtu(), udp_port_bound(port), shaken)
        }

        /// `hpk0` deleted and made again between two applies, as `ip link del` and `ip link add` do it, with
        /// no failed apply between them: the device of that name that the second apply finds has another
        /// index and holds no key, port, MTU or peer of the agent's, and the apply sets them all again,
        /// without a snapshot asked for. That holds before the agent recorded a configure of the device (the
        /// first apply created the link, so its index was not read before the requests) and after (the
        /// index check of decision-log row 135). The test plays the hub on `hpk-gw0` with the key the netmap
        /// gives the hub, so WireGuard itself checks `hpk0`'s key and port by a handshake over loopback.
        #[cfg(feature = "backend-kernel")]
        #[test]
        #[ignore = "changes a network namespace: run by bin/hopakd/netns-test.sh"]
        fn a_hpk0_made_again_between_two_applies_is_given_its_key_port_mtu_and_peers_again() {
            scratch_namespace();
            sh(&["ip", "link", "set", "lo", "up"]);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                // Box 3 holds the hub's record, so its netmap has the hub's peer.
                let mut state = empty();
                apply_roster(&mut state, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
                apply_record(&mut state, 1, &[]);
                apply_record(&mut state, 3, &[]);
                let netmap = Arc::new(netmap(&state, 3));
                assert!(
                    netmap.gateway().is_none(),
                    "the box is no gateway: hpk-gw0 is the test's"
                );
                assert!(
                    netmap.mesh().peer(&mesh_key(1)).is_some(),
                    "the hub is the box's peer"
                );
                let mtu = u32::from(netmap.mesh().mtu());
                let keys = NodeKeys {
                    identity: IdentitySecretKey::from_bytes(&[0xB3; 32]),
                    mesh: WgSecretKey::from_bytes(&[0xC3; 32]),
                    gateway: WgSecretKey::from_bytes(&[0xC4; 32]),
                };
                let box_key = keys.mesh.public_key();
                let (ports, params) = (Ports::default(), FilterParams::default());
                let mut hub = KernelBackend::open(DeviceId::Gateway).unwrap();
                let spec = DeviceSpec {
                    device: DeviceId::Gateway,
                    private_key: WgSecretKey::from_bytes(&[0xC1; 32]),
                    listen_port: PORT + 10,
                    mtu: 1280,
                };
                hub.configure(&spec).await.unwrap();
                sh(&["ip", "link", "set", "hpk-gw0", "up"]);

                let (_scratch, dir) = state_dir();
                let mut devices = Devices::open(Nft::default(), &dir).unwrap();
                devices.apply(&netmap, &keys, ports, params, true).await.unwrap();
                assert_eq!(held(&mut hub, box_key, ports.wg).await, (mtu, true, true));

                for recorded in [false, true] {
                    assert_eq!(devices.mesh.configured.is_some(), recorded);
                    let index = link_index("hpk0");
                    sh(&["ip", "link", "del", "hpk0"]);
                    sh(&["ip", "link", "add", "hpk0", "type", "wireguard"]);
                    assert_ne!(link_index("hpk0"), index);
                    let applied = devices.apply(&netmap, &keys, ports, params, false).await.unwrap();
                    assert_eq!(
                        held(&mut hub, box_key, ports.wg).await,
                        (mtu, true, true),
                        "after {applied:?}, with a configure recorded before: {recorded}"
                    );
                    assert_eq!(peers(&mut devices).await, [mesh_key(1)]);
                    assert!(hpk0_up());
                    let now = devices.mesh.configured.map(|held| held.index);
                    assert_eq!(now, Some(link_index("hpk0")));
                }
            });
        }

        /// The uplink flag of an exit hub (DESIGN.md sections 9.2 and 12.2, decision-log row 138): found off,
        /// it is set and owned beside table `inet hopak-exit`, with the ownership in the record of the state
        /// directory [`Devices::open`] was given; a node that is no member clears it, removes the table and
        /// drops it from the record, while the flags of `hpk0` and `hpk-gw0` stay on.
        #[test]
        #[ignore = "changes a network namespace: run by bin/hopakd/netns-test.sh"]
        fn an_exit_hub_records_the_uplink_flag_it_owns_and_clears_it_once_no_member() {
            scratch_namespace();
            // A user namespace inherits the host's IPv4 flags, which may be on: start from a host that does
            // not forward, then make the uplink, which takes the `default` flags.
            std::fs::write("/proc/sys/net/ipv4/conf/all/forwarding", "0").unwrap();
            sh(&["ip", "link", "add", "up0", "type", "veth", "peer", "name", "up1"]);
            let uplink = "/proc/sys/net/ipv4/conf/up0/forwarding";
            let read = |path: &str| std::fs::read_to_string(path).unwrap().trim().to_owned();
            assert_eq!(read(uplink), "0");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let netmap = Arc::new(hub_with_a_spoke(true));
                let keys = NodeKeys {
                    identity: IdentitySecretKey::from_bytes(&[0x11; 32]),
                    mesh: WgSecretKey::from_bytes(&[0x12; 32]),
                    gateway: WgSecretKey::from_bytes(&[0x13; 32]),
                };
                let (_scratch, dir) = state_dir();
                let record = dir.root().join(UPLINK_RECORD);
                let mut devices = Devices::open(Nft::default(), &dir).unwrap();
                assert_eq!(devices.uplinks().record_path(), Some(record.as_path()));
                let up0 = [IfName::new("up0").unwrap()];
                let beside = Beside {
                    uplinks: Some(&up0),
                    ..Beside::default()
                };
                let (ports, params) = (Ports::default(), FilterParams::default());
                let applied = devices
                    .apply_keeping(&netmap, &keys, ports, params, true, beside)
                    .await
                    .unwrap();
                assert!(applied.host_changed, "{applied:?}");
                assert_eq!(read(uplink), "1");
                let uplinks = devices.uplinks();
                assert_eq!(uplinks.owned().collect::<Vec<_>>(), up0, "{uplinks:?}");
                assert!(uplinks.exit_table_loaded(), "{uplinks:?}");
                assert_eq!(uplinks.faults().count(), 0, "{uplinks:?}");
                let held = std::fs::read_to_string(&record).unwrap();
                assert_eq!(
                    held.lines().filter(|line| line.starts_with("up0 ")).count(),
                    1,
                    "{held}"
                );
                assert!(sh(&["nft", "list", "tables"]).contains("table inet hopak-exit"));

                devices.empty().await.unwrap();
                devices.clear_uplinks().await;
                assert_eq!(read(uplink), "0");
                let uplinks = devices.uplinks();
                assert_eq!(uplinks.owned().count(), 0, "{uplinks:?}");
                assert_eq!(uplinks.faults().count(), 0, "{uplinks:?}");
                let left = std::fs::read_to_string(&record).unwrap_or_default();
                assert!(!left.lines().any(|line| line.starts_with("up0 ")), "{left}");
                assert!(!sh(&["nft", "list", "tables"]).contains("hopak-exit"));
                for one in ForwardFlag::wanted_by(&netmap) {
                    assert_eq!(flag(one), "1", "{one}");
                }
            });
        }
    }
}
