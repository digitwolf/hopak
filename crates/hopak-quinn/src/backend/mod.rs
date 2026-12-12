//! [`QuinnBackend`]: the `hopak_core::WgBackend` implementation over QUIC (`quinn` + `rustls` PQC mTLS).

mod config;
mod dataplane;

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hopak_core::{BackendCaps, DeviceId, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend, WgError};
use hopak_pki::LeafClaims;
use hopak_proto::{PosturePolicy, WgPublicKey};
use quinn::{Endpoint, VarInt};
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::backend::config::{
    BuiltQuicConfigs, LiveLeafKeyHandle, build_endpoint_config, build_quic_configs,
};
use crate::backend::dataplane::{
    PeerRuntime, SharedPipeline, ensure_connecting, peer_cert_chain_of, rearm_keepalive, spawn_accept_loop,
    spawn_egress_loop,
};
use crate::certs::{build_node_cert_with_seed, resolve_owner_ca_trust_store, verify_local_owner_ca_chain};
use crate::defense::{DefenseTelemetry, FastDropCache};
use crate::error::QuinnError;
use crate::mux::{
    DetachedUdpSocket, PeerMuxSocket, PeerMuxState, TcpFallbackCounters, TcpFallbackRuntime, TcpRxQueue,
    authenticated_rx_frames, bind_tcp_listener, bind_udp_socket, build_tcp_client_config,
    build_tcp_server_config, spawn_tcp_listener, spawn_tcp_supervisor,
};
use crate::settings::{
    CertMode, PeerCarrier, QuicIdentitySeed, QuicSpkiCommit, QuinnSettings, TcpFallbackStats,
};
use crate::tun::{
    EgressSource, PacketSink, PacketTap, TunEndpoint, TunOpener, memory_pair, open_fd_endpoint,
};
use crate::verify::{AuthorizedPeers, HopakVerifier, PostureRejection};

/// Minimum device MTU accepted by `QuinnBackend` (`DESIGN.md` section 5.6).
const MIN_MTU: u16 = 1280;
/// Bounded cooperative yields while waiting for Quinn's `ConnectionDriver` tasks to process
/// `ConnectionEvent::Rebind(DetachedUdpSocket)` and drop their `Arc<UdpSocket>` clones.
const MAX_DETACH_YIELDS: usize = 64;
/// Bounded sleep iterations after `MAX_DETACH_YIELDS` for multi-thread runtimes still finishing a poll.
const MAX_DETACH_SLEEPS: usize = 10;
/// Milliseconds per fallback sleep while waiting for the physical UDP socket to drop on shutdown.
const DETACH_SLEEP_MS: u64 = 5;

/// Preserved peer entry carried across a local key rotation or reconfigure (`DESIGN.md` section 5.2).
struct PreservedPeer {
    key: WgPublicKey,
    allowed_ips: Vec<IpNet>,
    keepalive_s: u16,
    endpoint: Option<SocketAddr>,
}

/// Opened TUN or in-memory packet pipes for an [`ActiveDevice`].
struct TunSetup {
    sink: PacketSink,
    egress: EgressSource,
}

/// Shared inner state coordinated between `QuinnBackend`, the accept loop, and packet forwarders.
struct ActiveDevice {
    listen_port: u16,
    mtu: u16,
    local_udp_addr: SocketAddr,
    local_tcp_addr: Option<SocketAddr>,
    spki_commit: QuicSpkiCommit,
    local_pkcs8: PrivatePkcs8KeyDer<'static>,
    live_leaf_key: LiveLeafKeyHandle,
    provider: Arc<CryptoProvider>,
    crls: Arc<RwLock<Vec<Vec<u8>>>>,
    authorized: Arc<RwLock<AuthorizedPeers>>,
    posture_policy: Arc<RwLock<PosturePolicy>>,
    verifier: Arc<HopakVerifier>,
    pipeline: SharedPipeline,
    /// Weak handle to the physical OS UDP socket held by Quinn's `EndpointDriver` / `ConnectionDriver`s,
    /// polled down to `strong_count() == 0` on shutdown so immediate port rebind never hits `EADDRINUSE`.
    udp_weak: Weak<UdpSocket>,
    tcp_rx: Arc<TcpRxQueue>,
    tcp_counters: Arc<TcpFallbackCounters>,
    accept_task: Option<JoinHandle<()>>,
    egress_task: Option<JoinHandle<()>>,
    tcp_listener_task: Option<JoinHandle<()>>,
    tcp_supervisor_task: Option<JoinHandle<()>>,
}

impl Drop for ActiveDevice {
    fn drop(&mut self) {
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.egress_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.tcp_listener_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.tcp_supervisor_task.take() {
            handle.abort();
        }
        let dropped_mux_conns = self
            .pipeline
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_all_connections();
        drop(dropped_mux_conns);
        self.pipeline
            .endpoint
            .close(VarInt::from_u32(0), b"device closed");
    }
}

impl ActiveDevice {
    /// Aborts all peer tasks and the four device background tasks (`egress_task`, `accept_task`,
    /// `tcp_listener_task`, `tcp_supervisor_task`), detaches the physical OS `UdpSocket` from
    /// Quinn's `EndpointDriver` and every active/draining `ConnectionDriver` via double
    /// `rebind_abstract` onto a descriptor-free [`DetachedUdpSocket`], and waits until the last
    /// `Arc<UdpSocket>` reference drops so rebinding the same port never hits `EADDRINUSE`.
    async fn abort_and_await_tasks(mut self, peer_tasks: Vec<JoinHandle<()>>) {
        let egress_task = self.egress_task.take();
        let accept_task = self.accept_task.take();
        let tcp_listener_task = self.tcp_listener_task.take();
        let tcp_supervisor_task = self.tcp_supervisor_task.take();
        for handle in [
            egress_task.as_ref(),
            accept_task.as_ref(),
            tcp_listener_task.as_ref(),
            tcp_supervisor_task.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            handle.abort();
        }
        for handle in peer_tasks.into_iter().chain(
            [egress_task, accept_task, tcp_listener_task, tcp_supervisor_task]
                .into_iter()
                .flatten(),
        ) {
            let _cancelled = handle.await;
        }
        let endpoint = self.pipeline.endpoint.clone();
        let local_port = self.local_udp_addr.port();
        let udp_weak = Weak::clone(&self.udp_weak);
        // Clear cached `quinn::Connection` handles from `PeerMuxState` (and drop them outside the
        // `mux` lock) BEFORE detaching `PeerMuxSocket` from `ConnectionDriver`s: if `PeerMuxSocket`
        // dropped a `Connection` inside `ConnectionDriver::poll`, it would re-enter that
        // connection's already-held state mutex and self-deadlock.
        let dropped_mux_conns = self
            .pipeline
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_all_connections();
        drop(dropped_mux_conns);
        endpoint.close(VarInt::from_u32(0), b"device closed");
        // Calling `rebind_abstract` twice replaces both `EndpointDriver`'s `socket` and `prev_socket`
        // slots while dispatching `ConnectionEvent::Rebind` to every active or draining connection.
        let detached: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(DetachedUdpSocket::new(local_port));
        let _best_effort_first = endpoint.rebind_abstract(Arc::clone(&detached));
        let _best_effort_second = endpoint.rebind_abstract(detached);
        drop(endpoint);
        drop(self);

        // Let Quinn's `ConnectionDriver` tasks run one poll to consume `ConnectionEvent::Rebind` and
        // drop their `PeerMuxSocket` + `MuxUdpPoller` clones of the physical `UdpSocket`.
        for _ in 0..MAX_DETACH_YIELDS {
            if udp_weak.strong_count() == 0 {
                return;
            }
            tokio::task::yield_now().await;
        }
        for _ in 0..MAX_DETACH_SLEEPS {
            if udp_weak.strong_count() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(DETACH_SLEEP_MS)).await;
        }
    }
    /// Re-verifies every currently open peer session against the live CRLs and SPKI pins,
    /// closing any invalidated session immediately without holding locks across crypto (`CRYPTO-04`).
    fn evict_invalidated_peers(&self, reason: &'static [u8]) {
        let candidates: Vec<(
            WgPublicKey,
            usize,
            Option<Vec<rustls_pki_types::CertificateDer<'static>>>,
        )> = {
            let peers = self
                .pipeline
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            peers
                .iter()
                .filter_map(|(key, peer)| {
                    let conn = peer.connection.as_ref()?;
                    Some((*key, conn.stable_id(), peer_cert_chain_of(conn)))
                })
                .collect()
        };
        if candidates.is_empty() {
            return;
        }
        let now = UnixTime::now();
        let mut to_close = Vec::new();
        for (peer_key, stable_id, chain_opt) in candidates {
            let valid = chain_opt
                .as_deref()
                .and_then(|chain| chain.split_first())
                .is_some_and(|(leaf, inter)| {
                    self.verifier
                        .reverify_active_peer(peer_key, leaf, inter, now)
                        .is_ok()
                });
            if !valid {
                to_close.push((peer_key, stable_id));
            }
        }
        if to_close.is_empty() {
            return;
        }
        let mut evicted_any = false;
        {
            let mut peers = self
                .pipeline
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (peer_key, stable_id) in to_close {
                if let Some(peer) = peers.get_mut(&peer_key)
                    && peer
                        .connection
                        .as_ref()
                        .is_some_and(|c| c.stable_id() == stable_id)
                {
                    tracing::warn!(
                        peer = %peer_key,
                        "closing active QUIC session after CRL or SPKI pin update"
                    );
                    peer.close_session(reason);
                    self.verifier.clear_peer_posture(&peer_key);
                    evicted_any = true;
                }
            }
        }
        if evicted_any {
            self.pipeline.bump_route_gen();
        }
    }

    /// Proactively closes every active QUIC session (used after rotating our own local leaf
    /// certificate so all peers immediately re-handshake and verify our updated certificate).
    fn close_all_sessions(&self, reason: &'static [u8]) {
        let mut closed_any = false;
        {
            let mut peers = self
                .pipeline
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for peer in peers.values_mut() {
                if peer.connection.is_some() || peer.connecting {
                    peer.close_session(reason);
                    closed_any = true;
                }
            }
        }
        if closed_any {
            self.pipeline.bump_route_gen();
        }
    }
}

/// Post-quantum QUIC + `rustls` mTLS tunnel backend implementing [`hopak_core::WgBackend`].
pub struct QuinnBackend {
    runtime: Handle,
    device: DeviceId,
    settings: QuinnSettings,
    identity_seed: Option<QuicIdentitySeed>,
    seed_dirty: bool,
    tun_opener: Option<TunOpener>,
    pending_memory_tun: Option<TunEndpoint>,
    pinned_spkis: BTreeMap<WgPublicKey, QuicSpkiCommit>,
    fast_drop: FastDropCache,
    defense_tx: Option<DefenseTelemetry>,
    active: Option<ActiveDevice>,
}

impl fmt::Debug for QuinnBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnBackend")
            .field("device", &self.device)
            .field("settings", &self.settings)
            .field("configured", &self.active.is_some())
            .finish_non_exhaustive()
    }
}

impl QuinnBackend {
    /// Opens a `QuinnBackend` for `device` with `settings` and an optional platform TUN opener.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::NoRuntime`] if called outside an active Tokio runtime.
    pub fn open(
        device: DeviceId,
        settings: QuinnSettings,
        tun_opener: Option<TunOpener>,
    ) -> Result<Self, QuinnError> {
        let runtime = Handle::try_current().map_err(|_err| QuinnError::NoRuntime)?;
        Ok(Self {
            runtime,
            device,
            settings,
            identity_seed: None,
            seed_dirty: false,
            tun_opener,
            pending_memory_tun: None,
            pinned_spkis: BTreeMap::new(),
            fast_drop: FastDropCache::new(),
            defense_tx: None,
            active: None,
        })
    }

    /// Opens an in-memory `QuinnBackend` paired with a [`PacketTap`] so tests and benchmarks can drive
    /// real UDP + PQC mTLS tunnels without root or `/dev/net/tun`.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::NoRuntime`] if called outside an active Tokio runtime.
    pub fn open_in_memory(
        device: DeviceId,
        settings: QuinnSettings,
    ) -> Result<(Self, PacketTap), QuinnError> {
        let runtime = Handle::try_current().map_err(|_err| QuinnError::NoRuntime)?;
        let (tap, endpoint) = memory_pair();
        Ok((
            Self {
                runtime,
                device,
                settings,
                identity_seed: None,
                seed_dirty: false,
                tun_opener: None,
                pending_memory_tun: Some(endpoint),
                pinned_spkis: BTreeMap::new(),
                fast_drop: FastDropCache::new(),
                defense_tx: None,
                active: None,
            },
            tap,
        ))
    }

    /// Supplies an independent post-quantum [`QuicIdentitySeed`] before [`WgBackend::configure`]
    /// so `ML-DSA` signing keys are cryptographically decoupled from `X25519`
    /// [`hopak_trust::WgSecretKey`] (`CRYPTO-01`).
    #[must_use]
    pub fn with_identity_seed(mut self, seed: QuicIdentitySeed) -> Self {
        self.identity_seed = Some(seed);
        self
    }

    /// Sets or replaces the independent post-quantum [`QuicIdentitySeed`] prior to
    /// [`WgBackend::configure`] (`CRYPTO-01`).
    pub fn set_identity_seed(&mut self, seed: QuicIdentitySeed) {
        let _ = self.replace_identity_seed(seed);
    }

    /// Replaces the independent post-quantum [`QuicIdentitySeed`], returning `true` when the seed
    /// changed so callers know to re-run [`WgBackend::configure`] to rebuild the leaf certificate.
    pub fn replace_identity_seed(&mut self, seed: QuicIdentitySeed) -> bool {
        let changed = self
            .identity_seed
            .as_ref()
            .is_none_or(|cur| cur.expose_bytes() != seed.expose_bytes());
        if changed {
            self.identity_seed = Some(seed);
            self.seed_dirty = true;
        }
        changed
    }

    /// Attaches a non-blocking bounded [`DefenseTelemetry`] sender before [`WgBackend::configure`]
    /// so `PeerMuxSocket` and the accept/roam loops emit coalesced rejections and immediate
    /// `PeerAuthenticated` notifications.
    #[must_use]
    pub fn with_defense_channel(mut self, telemetry: DefenseTelemetry) -> Self {
        self.defense_tx = Some(telemetry);
        self
    }

    /// Replaces the backend's pre-GMAC [`FastDropCache`] (for example with a mobile-sized cache)
    /// before [`WgBackend::configure`].
    #[must_use]
    pub fn with_fast_drop_cache(mut self, fast_drop: FastDropCache) -> Self {
        self.fast_drop = fast_drop;
        self
    }

    /// Sets or clears the [`DefenseTelemetry`] sender prior to [`WgBackend::configure`].
    pub fn set_defense_telemetry(&mut self, telemetry: Option<DefenseTelemetry>) {
        self.defense_tx = telemetry;
    }

    /// Returns a shared handle to this backend's pre-GMAC [`FastDropCache`].
    pub fn fast_drop_cache(&self) -> FastDropCache {
        self.fast_drop.clone()
    }

    /// Returns the attached [`DefenseTelemetry`] handle, if configured.
    pub const fn defense_telemetry(&self) -> Option<&DefenseTelemetry> {
        self.defense_tx.as_ref()
    }

    /// Returns the active settings of this backend.
    pub const fn settings(&self) -> &QuinnSettings {
        &self.settings
    }

    /// Returns the bound local UDP `SocketAddr` once [`WgBackend::configure`] has succeeded.
    pub fn local_udp_addr(&self) -> Option<SocketAddr> {
        self.active.as_ref().map(|dev| dev.local_udp_addr)
    }

    /// Returns the bound local TCP/443 fallback listener `SocketAddr` when listening is active.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.active.as_ref().and_then(|dev| dev.local_tcp_addr)
    }

    /// Returns live observability counters for the TCP/443 fallback carrier.
    pub fn tcp_fallback_stats(&self) -> TcpFallbackStats {
        let Some(active) = &self.active else {
            return TcpFallbackStats::default();
        };
        let active_peers = active
            .pipeline
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_tcp_peer_count();
        active.tcp_counters.snapshot(active.local_tcp_addr, active_peers)
    }

    /// Returns the active physical carrier (`Udp` or `Tcp`) for `peer`, if configured.
    pub fn peer_carrier(&self, peer: &WgPublicKey) -> Option<PeerCarrier> {
        let active = self.active.as_ref()?;
        active
            .pipeline
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peer_carrier(peer)
    }

    /// Returns this node's deterministic X.509 `SubjectPublicKeyInfo` commitment once configured.
    pub fn local_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.active.as_ref().map(|dev| dev.spki_commit)
    }

    /// Explicitly pins `peer`'s expected `ML-DSA` SPKI commitment (`CertMode::SelfIssued` Roster pin)
    /// and immediately closes any active session whose leaf certificate does not match (`CRYPTO-04`).
    pub fn pin_peer_spki(&mut self, peer: WgPublicKey, commit: QuicSpkiCommit) {
        let changed = self.pinned_spkis.insert(peer, commit) != Some(commit);
        if let Some(active) = &self.active {
            {
                let mut auth = active
                    .authorized
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                auth.upsert(peer, Some(commit));
            }
            if changed {
                active.evict_invalidated_peers(b"spki pin mismatch");
            }
        }
    }

    /// Hot-reloads the DER-encoded RFC 5280 X.509 v2 CRLs enforced in [`crate::CertMode::OwnerCa`]
    /// handshakes without restarting the QUIC endpoint and immediately evicts any established
    /// sessions whose certificates are now revoked (`CRYPTO-04`).
    pub fn update_crls(&mut self, crl_ders: Vec<Vec<u8>>) {
        self.settings.owner_ca_crls.clone_from(&crl_ders);
        if let Some(active) = &self.active {
            {
                let mut guard = active
                    .crls
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = crl_ders;
            }
            active.evict_invalidated_peers(b"certificate revoked");
        }
    }

    /// Validating variant of [`Self::update_crls`]: every entry of `crl_ders` must parse as an
    /// RFC 5280 X.509 v2 `CertificateList` before any state changes, so a truncated or malformed
    /// push can never replace the live revocation set (and never causes a handshake outage).
    ///
    /// On success the live CRL set is swapped under lock without restarting the QUIC endpoint and
    /// every connected peer is re-verified; sessions whose leaf serial is now revoked are closed
    /// immediately and fail verification on reconnect (`CRYPTO-04`).
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Certificate`] if any CRL fails to parse; the previous set stays active.
    pub fn try_update_crls(&mut self, crl_ders: Vec<Vec<u8>>) -> Result<(), QuinnError> {
        for der in &crl_ders {
            webpki::BorrowedCertRevocationList::from_der(der).map_err(|_err| QuinnError::Certificate {
                what: "CRL update contains a malformed X.509 v2 CertificateList",
            })?;
        }
        self.update_crls(crl_ders);
        Ok(())
    }

    /// Hot-updates this participant's Security Posture Verification (SPV) and certificate-`AuthZ`
    /// preferences (`PosturePolicy`), immediately evicting any connected peer whose verified
    /// certificate no longer meets the new posture requirements (e.g. enabling
    /// `require_hardware_rot` or raising a minimum OS version).
    pub fn update_posture_policy(&mut self, policy: PosturePolicy) {
        self.settings.posture_policy = policy.clone();
        if let Some(active) = &self.active {
            {
                let mut guard = active
                    .posture_policy
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = policy;
            }
            active.evict_invalidated_peers(b"posture policy updated");
        }
    }

    /// Hot-rotates this node's local Tier-2 operational leaf certificate chain (`[leaf, issuing_ca, ...]`)
    /// after a permission, role, posture, or periodic rotation without tearing down the TUN device
    /// or UDP socket.
    ///
    /// Optionally applies `updated_crls` atomically before evicting stale sessions so every peer
    /// immediately reconnects and verifies the rotated certificate's updated claims and epoch.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Certificate`] or [`QuinnError::Tls`] if the new chain is empty,
    /// fails `OwnerCa` chain/CRL verification, or does not match the node's active private key.
    pub fn rotate_local_certificate(
        &mut self,
        new_chain_der: Vec<Vec<u8>>,
        updated_crls: Option<Vec<Vec<u8>>>,
    ) -> Result<(), QuinnError> {
        let Some((leaf_raw, inter_raws)) = new_chain_der.split_first() else {
            return Err(QuinnError::Certificate {
                what: "rotated certificate chain must contain at least a leaf certificate",
            });
        };
        let leaf_der = CertificateDer::from(leaf_raw.clone());
        let intermediates: Vec<CertificateDer<'static>> = inter_raws
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let effective_crls = updated_crls.as_deref().unwrap_or(&self.settings.owner_ca_crls);

        if self.settings.cert_mode == CertMode::OwnerCa {
            let store = resolve_owner_ca_trust_store(&self.settings)?;
            let local_mesh = self
                .active
                .as_ref()
                .and_then(|dev| self.settings.mesh_id.map(|mid| (dev.pipeline.local_key, mid)));
            verify_local_owner_ca_chain(
                &store,
                &leaf_der,
                &intermediates,
                effective_crls,
                local_mesh,
                UnixTime::now(),
            )?;
        }

        let mut full_chain = Vec::with_capacity(1 + intermediates.len());
        full_chain.push(leaf_der);
        full_chain.extend(intermediates);

        if let Some(active) = &self.active {
            let new_ck = CertifiedKey::from_der(
                full_chain,
                PrivateKeyDer::Pkcs8(active.local_pkcs8.clone_key()),
                &active.provider,
            )
            .map_err(|source| QuinnError::Tls {
                source: Box::new(source),
            })?;
            *active
                .live_leaf_key
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(new_ck);
            if let Some(crls) = updated_crls.as_ref() {
                active
                    .crls
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone_from(crls);
            }
            active.close_all_sessions(b"local certificate rotated");
        }

        self.settings.participant_chain_der = new_chain_der;
        if let Some(crls) = updated_crls {
            self.settings.owner_ca_crls = crls;
        }
        Ok(())
    }

    /// Returns the verified [`LeafClaims`] (including reported OS version, Hardware `RoT`,
    /// attestation level, roles, tags, and epoch) for `peer`, if authenticated.
    pub fn peer_posture(&self, peer: &WgPublicKey) -> Option<LeafClaims> {
        self.active
            .as_ref()
            .and_then(|dev| dev.verifier.peer_posture(peer))
    }

    /// Returns verified [`LeafClaims`] for all authenticated peers on this backend.
    pub fn all_peer_postures(&self) -> BTreeMap<WgPublicKey, LeafClaims> {
        self.active
            .as_ref()
            .map(|dev| dev.verifier.all_peer_postures())
            .unwrap_or_default()
    }

    /// Returns bounded per-peer Security Posture Verification (SPV) rejection diagnostics recorded
    /// during QUIC mTLS handshakes (at most [`crate::MAX_POSTURE_REJECTIONS`] entries, newest first).
    pub fn posture_rejections(&self) -> Vec<PostureRejection> {
        self.active
            .as_ref()
            .map(|dev| dev.verifier.posture_rejections())
            .unwrap_or_default()
    }

    /// Hitlessly binds a fresh UDP socket (port `0`) and swaps it into the live QUIC endpoint
    /// without dropping active sessions (for mobile network path changes, `DESIGN.md` section 6.8).
    /// Sends a keepalive datagram to every connected peer so the remote side roams to the new source
    /// port immediately.
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Socket`] if binding or rebinding fails, or [`QuinnError::Tun`] if the
    /// device has not been configured yet.
    pub fn rebind_udp(&mut self) -> Result<SocketAddr, QuinnError> {
        let Some(active) = &mut self.active else {
            return Err(QuinnError::Tun {
                ifname: self.device.interface(),
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "device not configured yet",
                )),
            });
        };
        let bind_addr = SocketAddr::new(self.settings.bind_ip, 0);
        let udp = bind_udp_socket(bind_addr).map_err(|source| QuinnError::Socket {
            addr: bind_addr,
            source: Box::new(source),
        })?;
        let local_udp_addr = udp.local_addr().map_err(|source| QuinnError::Socket {
            addr: bind_addr,
            source: Box::new(source),
        })?;
        let udp = Arc::new(udp);
        let udp_weak = Arc::downgrade(&udp);
        let mux_socket = Arc::new(PeerMuxSocket::new(
            udp,
            local_udp_addr,
            Arc::clone(&active.pipeline.mux),
            Arc::clone(&active.tcp_rx),
            self.fast_drop.clone(),
            self.defense_tx.clone(),
        ));
        active
            .pipeline
            .endpoint
            .rebind_abstract(mux_socket)
            .map_err(|source| QuinnError::Socket {
                addr: local_udp_addr,
                source: Box::new(source),
            })?;
        active.udp_weak = udp_weak;
        active.local_udp_addr = local_udp_addr;
        active
            .pipeline
            .local_port
            .store(local_udp_addr.port(), Ordering::Release);

        // Nudge every peer so the hub learns the new NAT port immediately instead of waiting for
        // the next 25 s keepalive tick.
        let mut peers = active
            .pipeline
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let to_connect: Vec<WgPublicKey> = peers
            .iter()
            .filter_map(|(key, peer)| {
                if let Some(conn) = &peer.connection {
                    let _unreliable = conn.send_datagram(Bytes::new());
                    None
                } else if peer.keepalive_s > 0 {
                    Some(*key)
                } else {
                    None
                }
            })
            .collect();
        for key in to_connect {
            ensure_connecting(&active.pipeline, key, &mut peers);
        }
        Ok(local_udp_addr)
    }

    /// Subscribes to a level-triggered watch channel that transitions to `true` if the active OS
    /// TUN egress reader exits unexpectedly (EOF or fatal descriptor error).
    pub fn subscribe_egress_closed(&self) -> Option<watch::Receiver<bool>> {
        self.active
            .as_ref()
            .map(|dev| dev.pipeline.egress_closed.subscribe())
    }

    /// Deterministically closes the active QUIC endpoint, aborts background accept, egress, and
    /// TCP fallback tasks, and awaits their exit so sockets and TUN descriptors close first.
    pub async fn close(&mut self) {
        let Some(old) = self.active.take() else {
            return;
        };
        let mut peer_tasks = Vec::new();
        {
            let mut peers_guard = old
                .pipeline
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for peer in peers_guard.values_mut() {
                peer_tasks.extend(peer.close_session_and_take_tasks(b"device closed"));
            }
        }
        old.abort_and_await_tasks(peer_tasks).await;
    }

    fn build_local_bundle(
        &mut self,
        pub_key: WgPublicKey,
    ) -> Result<crate::certs::NodeCertBundle, QuinnError> {
        if self.identity_seed.is_none() {
            match self.settings.cert_mode {
                CertMode::SelfIssued => self.identity_seed = Some(QuicIdentitySeed::generate()?),
                CertMode::OwnerCa => return Err(QuinnError::MissingIdentitySeed),
            }
        }
        let seed = self
            .identity_seed
            .as_ref()
            .ok_or(QuinnError::MissingIdentitySeed)?;
        build_node_cert_with_seed(pub_key, seed, &self.settings)
    }

    async fn configure_device(&mut self, spec: &DeviceSpec) -> Result<(), QuinnError> {
        if spec.device != self.device {
            return Err(QuinnError::WrongDevice {
                backend: self.device,
                spec: spec.device,
            });
        }
        if spec.mtu < MIN_MTU {
            return Err(QuinnError::Mtu {
                got: spec.mtu,
                min: MIN_MTU,
            });
        }
        let pub_key = spec.private_key.public_key();
        if !self.seed_dirty
            && let Some(active) = &self.active
            && active.pipeline.local_key == pub_key
            && active.listen_port == spec.listen_port
            && active.mtu == spec.mtu
        {
            return Ok(());
        }

        let preserved = self.take_preserved_peers().await;
        let bundle = self.build_local_bundle(pub_key)?;
        let crls = Arc::new(RwLock::new(self.settings.owner_ca_crls.clone()));
        let authorized = self.init_authorized_peers();
        let posture_policy = Arc::new(RwLock::new(self.settings.posture_policy.clone()));
        let BuiltQuicConfigs {
            client: client_cfg,
            server: server_cfg,
            verifier,
            live_leaf_key,
            provider,
        } = build_quic_configs(
            &bundle,
            &self.settings,
            Arc::clone(&crls),
            Arc::clone(&authorized),
            Arc::clone(&posture_policy),
            spec.mtu,
        )?;

        let (local_udp_addr, udp_weak, endpoint, mux, tcp_rx, tcp_counters) =
            self.open_quic_endpoint(spec, client_cfg, server_cfg)?;
        let (local_tcp_addr, tcp_listener_task, tcp_supervisor_task) =
            self.start_tcp_fallback(&mux, &tcp_rx, &tcp_counters)?;

        let tun = self.setup_tun_io(spec.mtu)?;
        let peers = self.restore_preserved_peers(preserved, &authorized, &mux);
        let pipeline = SharedPipeline {
            runtime: self.runtime.clone(),
            endpoint,
            local_key: pub_key,
            mesh_id: self.settings.mesh_id,
            peers,
            mux,
            sink: tun.sink,
            route_gen: Arc::new(AtomicU64::new(1)),
            egress_closed: watch::channel(false).0,
            local_port: Arc::new(AtomicU16::new(local_udp_addr.port())),
            defense_tx: self.defense_tx.clone(),
        };
        let accept_task = spawn_accept_loop(pipeline.clone());
        let egress_task = Some(spawn_egress_loop(pipeline.clone(), tun.egress));

        tracing::info!(
            device = self.device.interface(),
            udp = %local_udp_addr,
            tcp_fallback = %self.settings.tcp_fallback.mode,
            tcp_listen = ?local_tcp_addr,
            mtu = spec.mtu,
            cert_mode = %self.settings.cert_mode,
            kem = %self.settings.pq_kem,
            sig = %self.settings.pq_sig,
            congestion = %self.settings.congestion,
            "configured QUIC PQC mTLS tunnel device"
        );

        self.active = Some(ActiveDevice {
            listen_port: spec.listen_port,
            mtu: spec.mtu,
            local_udp_addr,
            local_tcp_addr,
            spki_commit: bundle.spki_commit,
            local_pkcs8: bundle.pkcs8_der,
            live_leaf_key,
            provider,
            crls,
            authorized,
            posture_policy,
            verifier,
            pipeline,
            udp_weak,
            tcp_rx,
            tcp_counters,
            accept_task: Some(accept_task),
            egress_task,
            tcp_listener_task,
            tcp_supervisor_task,
        });
        self.seed_dirty = false;
        Ok(())
    }

    #[expect(
        clippy::type_complexity,
        reason = "internal helper returning bound UDP addr, QUIC endpoint, mux, TCP queue, and counters"
    )]
    fn open_quic_endpoint(
        &self,
        spec: &DeviceSpec,
        client_cfg: quinn::ClientConfig,
        server_cfg: quinn::ServerConfig,
    ) -> Result<
        (
            SocketAddr,
            Weak<UdpSocket>,
            Endpoint,
            Arc<Mutex<PeerMuxState>>,
            Arc<TcpRxQueue>,
            Arc<TcpFallbackCounters>,
        ),
        QuinnError,
    > {
        let bind_addr = SocketAddr::new(self.settings.bind_ip, spec.listen_port);
        let udp = bind_udp_socket(bind_addr).map_err(|source| QuinnError::Socket {
            addr: bind_addr,
            source: Box::new(source),
        })?;
        let local_udp_addr = udp.local_addr().map_err(|source| QuinnError::Socket {
            addr: bind_addr,
            source: Box::new(source),
        })?;
        let udp = Arc::new(udp);
        let udp_weak = Arc::downgrade(&udp);
        let tcp_rx = Arc::new(TcpRxQueue::new());
        let tcp_counters = Arc::new(TcpFallbackCounters::default());
        let mux = Arc::new(Mutex::new(PeerMuxState::with_tcp_fallback(
            &spec.private_key,
            self.settings.tcp_fallback.mode,
            Arc::clone(&tcp_counters),
        )));
        let mux_socket = Arc::new(PeerMuxSocket::new(
            udp,
            local_udp_addr,
            Arc::clone(&mux),
            Arc::clone(&tcp_rx),
            self.fast_drop.clone(),
            self.defense_tx.clone(),
        ));
        let endpoint_cfg = build_endpoint_config()?;
        let runtime = quinn::default_runtime().ok_or(QuinnError::NoRuntime)?;
        let mut endpoint =
            Endpoint::new_with_abstract_socket(endpoint_cfg, Some(server_cfg), mux_socket, runtime).map_err(
                |source| QuinnError::Tls {
                    source: Box::new(source),
                },
            )?;
        endpoint.set_default_client_config(client_cfg);
        Ok((local_udp_addr, udp_weak, endpoint, mux, tcp_rx, tcp_counters))
    }

    #[expect(
        clippy::type_complexity,
        reason = "internal tuple returning optional TCP bind addr, listener handle, and supervisor handle"
    )]
    fn start_tcp_fallback(
        &self,
        mux: &Arc<Mutex<PeerMuxState>>,
        tcp_rx: &Arc<TcpRxQueue>,
        tcp_counters: &Arc<TcpFallbackCounters>,
    ) -> Result<(Option<SocketAddr>, Option<JoinHandle<()>>, Option<JoinHandle<()>>), QuinnError> {
        let tcp_cfg = &self.settings.tcp_fallback;
        if !tcp_cfg.mode.is_enabled() {
            return Ok((None, None, None));
        }
        // Keep `tcp_rx` wake registration active whenever TCP fallback is enabled so outbound
        // fallback sessions wake `PeerMuxSocket::poll_recv` even on client-only nodes without a
        // local TCP listener.
        tcp_rx.increment_active();

        let client_tls = build_tcp_client_config()?;
        let mut local_tcp_addr = None;
        let mut listener_opt = None;
        if let Some(listen_port) = tcp_cfg.listen_port {
            let bind_addr = SocketAddr::new(self.settings.bind_ip, listen_port);
            match bind_tcp_listener(bind_addr) {
                Ok(listener) => {
                    let bound = listener.local_addr().map_err(|source| QuinnError::TcpSocket {
                        addr: bind_addr,
                        source: Box::new(source),
                    })?;
                    local_tcp_addr = Some(bound);
                    listener_opt = Some(listener);
                }
                Err(err)
                    if tcp_cfg.listen_best_effort
                        && matches!(
                            err.kind(),
                            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                        ) =>
                {
                    tracing::warn!(
                        %bind_addr,
                        error = %err,
                        "TCP/443 fallback listener port unavailable; continuing with UDP and outbound TCP"
                    );
                }
                Err(source) => {
                    return Err(QuinnError::TcpSocket {
                        addr: bind_addr,
                        source: Box::new(source),
                    });
                }
            }
        }

        let local_tcp_port = local_tcp_addr.map(|addr| addr.port()).unwrap_or(tcp_cfg.port);
        let fallback_rt = TcpFallbackRuntime {
            runtime: self.runtime.clone(),
            settings: tcp_cfg.clone(),
            mux: Arc::clone(mux),
            rx_queue: Arc::clone(tcp_rx),
            fast_drop: self.fast_drop.clone(),
            telemetry: self.defense_tx.clone(),
            counters: Arc::clone(tcp_counters),
            client_tls,
            local_tcp_port,
        };

        let listener_task = if let Some(listener) = listener_opt {
            let server_tls = build_tcp_server_config(&tcp_cfg.sni)?;
            Some(spawn_tcp_listener(fallback_rt.clone(), listener, server_tls))
        } else {
            None
        };
        let supervisor_task = Some(spawn_tcp_supervisor(fallback_rt));
        Ok((local_tcp_addr, listener_task, supervisor_task))
    }

    async fn take_preserved_peers(&mut self) -> Vec<PreservedPeer> {
        let Some(old) = self.active.take() else {
            return Vec::new();
        };
        let mut peer_tasks = Vec::new();
        let preserved = {
            let mux_guard = old
                .pipeline
                .mux
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut peers_guard = old
                .pipeline
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            peers_guard
                .values_mut()
                .map(|p| {
                    peer_tasks.extend(p.close_session_and_take_tasks(b"rekey"));
                    PreservedPeer {
                        key: p.key,
                        allowed_ips: p.allowed_ips.clone(),
                        keepalive_s: p.keepalive_s,
                        endpoint: mux_guard.endpoint_of(&p.key),
                    }
                })
                .collect()
        };
        // Wait for all old background tasks (including peer tasks, egress holding the TUN `OwnedFd`,
        // TCP listener/supervisor tasks, and Quinn's `EndpointDriver`/`ConnectionDriver` UDP socket
        // references) to finish dropping descriptors before reopening on reconfigure.
        old.abort_and_await_tasks(peer_tasks).await;
        preserved
    }

    fn init_authorized_peers(&self) -> Arc<RwLock<AuthorizedPeers>> {
        let mut auth = AuthorizedPeers::new(self.settings.allow_unpinned_self_issued_tofu);
        for (key, commit) in &self.pinned_spkis {
            auth.upsert(*key, Some(*commit));
        }
        Arc::new(RwLock::new(auth))
    }

    fn restore_preserved_peers(
        &self,
        preserved: Vec<PreservedPeer>,
        authorized: &Arc<RwLock<AuthorizedPeers>>,
        mux: &Arc<Mutex<PeerMuxState>>,
    ) -> Arc<Mutex<BTreeMap<WgPublicKey, PeerRuntime>>> {
        let mut map = BTreeMap::new();
        for entry in preserved {
            authorized
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .upsert(entry.key, self.pinned_spkis.get(&entry.key).copied());
            let mut mux_guard = mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            mux_guard.upsert(entry.key, entry.endpoint);
            mux_guard.set_peer_allowed_ips(entry.key, &entry.allowed_ips);
            drop(mux_guard);
            map.insert(
                entry.key,
                PeerRuntime::new(entry.key, entry.allowed_ips, entry.keepalive_s),
            );
        }
        Arc::new(Mutex::new(map))
    }

    fn setup_tun_io(&mut self, mtu: u16) -> Result<TunSetup, QuinnError> {
        if let Some(mem) = self.pending_memory_tun.take() {
            return Ok(wrap_tun_endpoint(mem));
        }
        if let Some(opener) = &self.tun_opener {
            let ifname = self.device.interface();
            let (owned_fd, framing) = opener(ifname, mtu).map_err(|source| QuinnError::Tun {
                ifname,
                source: Box::new(source),
            })?;
            let endpoint = open_fd_endpoint(owned_fd, framing).map_err(|source| QuinnError::Tun {
                ifname,
                source: Box::new(source),
            })?;
            return Ok(wrap_tun_endpoint(endpoint));
        }
        Ok(TunSetup {
            sink: PacketSink::None,
            egress: EgressSource::None,
        })
    }

    fn apply_ops(&mut self, ops: &[PeerOp]) -> Result<(), QuinnError> {
        let Some(active) = &self.active else {
            return Err(QuinnError::Tun {
                ifname: self.device.interface(),
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "device not configured yet",
                )),
            });
        };
        for op in ops {
            apply_single_op(active, &mut self.pinned_spkis, op);
        }
        Ok(())
    }

    fn read_snapshot(&self) -> Result<Vec<PeerStats>, QuinnError> {
        struct PeerSnapshotRow {
            key: WgPublicKey,
            conn: Option<quinn::Connection>,
            handshake_at: Option<Instant>,
            rx_bytes: u64,
            tx_bytes: u64,
        }
        struct SampledPeerRow {
            key: WgPublicKey,
            rx_frames: Option<u64>,
            handshake_at: Option<Instant>,
            rx_bytes: u64,
            tx_bytes: u64,
        }
        let Some(active) = &self.active else {
            return Err(QuinnError::Tun {
                ifname: self.device.interface(),
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "device not configured yet",
                )),
            });
        };
        let now = Instant::now();
        let peer_rows: Vec<PeerSnapshotRow> = {
            let peers = active
                .pipeline
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            peers
                .iter()
                .map(|(key, peer)| PeerSnapshotRow {
                    key: *key,
                    conn: peer.connection.clone(),
                    handshake_at: peer.handshake_at,
                    rx_bytes: peer.rx_bytes.load(Ordering::Relaxed),
                    tx_bytes: peer.tx_bytes.load(Ordering::Relaxed),
                })
                .collect()
        };
        // Sample `conn.stats()` outside `mux` lock to avoid AB-BA lock inversion with `quinn::Connection`.
        let sampled: Vec<SampledPeerRow> = peer_rows
            .into_iter()
            .map(|row| SampledPeerRow {
                key: row.key,
                rx_frames: row.conn.as_ref().map(|c| authenticated_rx_frames(&c.stats())),
                handshake_at: row.handshake_at,
                rx_bytes: row.rx_bytes,
                tx_bytes: row.tx_bytes,
            })
            .collect();

        let mut mux = active
            .pipeline
            .mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stats = Vec::with_capacity(sampled.len());
        let mut promoted_endpoints = Vec::new();
        for row in sampled {
            let endpoint = if let Some(frames) = row.rx_frames {
                let outcome = mux.confirm_authenticated_rx(row.key, frames);
                if let Some(roamed) = outcome.promoted {
                    promoted_endpoints.push(roamed);
                }
                outcome.current
            } else {
                mux.endpoint_of(&row.key)
            };
            stats.push(PeerStats {
                key: row.key,
                endpoint,
                handshake_age: row.handshake_at.map(|at| now.saturating_duration_since(at)),
                rx_bytes: row.rx_bytes,
                tx_bytes: row.tx_bytes,
            });
        }
        drop(mux);
        for roamed in promoted_endpoints {
            active.pipeline.emit_peer_authenticated(roamed);
        }
        Ok(stats)
    }
}

fn wrap_tun_endpoint(endpoint: TunEndpoint) -> TunSetup {
    match endpoint {
        TunEndpoint::Memory {
            rx_outbound,
            tx_inbound,
        } => TunSetup {
            sink: PacketSink::Memory(tx_inbound),
            egress: EgressSource::Memory(rx_outbound),
        },
        TunEndpoint::Fd {
            reader,
            writer,
            framing,
        } => TunSetup {
            sink: PacketSink::Fd { writer, framing },
            egress: EgressSource::Fd { reader, framing },
        },
    }
}

fn apply_single_op(
    active: &ActiveDevice,
    pinned_spkis: &mut BTreeMap<WgPublicKey, QuicSpkiCommit>,
    op: &PeerOp,
) {
    let pipe = &active.pipeline;
    match op {
        PeerOp::Upsert {
            key,
            psk: _psk,
            allowed_ips,
            keepalive_s,
            initial_endpoint,
        } => {
            upsert_peer(
                active,
                pinned_spkis,
                *key,
                allowed_ips,
                *keepalive_s,
                *initial_endpoint,
            );
        }
        PeerOp::SetKeepalive { key, keepalive_s } => {
            set_peer_keepalive(pipe, *key, *keepalive_s);
        }
        PeerOp::SetEndpoint { key, endpoint } => {
            let mut peers = pipe
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(peer) = peers.get_mut(key) {
                let prev_endpoint = {
                    let mut mux = pipe.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let prev = mux.endpoint_of(key);
                    mux.set_endpoint(*key, *endpoint);
                    prev
                };
                if let Some(conn) = &peer.connection {
                    // Send a 0-byte keepalive datagram immediately so the remote peer roams onto
                    // our new path without waiting for the next 25 s keepalive tick.
                    let _unreliable = conn.send_datagram(Bytes::new());
                } else if peer.keepalive_s > 0 {
                    // If a prior handshake attempt is stalled on a different unreachable endpoint
                    // (e.g., bootstrap rotating from a non-hairpinning WAN IP to a LAN IP), abort
                    // it so a fresh QUIC Initial targets the new endpoint immediately.
                    if peer.connecting && prev_endpoint != Some(*endpoint) {
                        if let Some(handle) = peer.connect_task.take() {
                            handle.abort();
                        }
                        peer.connecting = false;
                    }
                    ensure_connecting(pipe, *key, &mut peers);
                }
            }
        }
        PeerOp::SetEndpointIf {
            key,
            expect,
            endpoint,
        } => {
            let exists = pipe
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(key);
            if exists {
                pipe.mux
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .set_endpoint_if(*key, *expect, *endpoint);
            }
        }
        PeerOp::Remove { key } => {
            pinned_spkis.remove(key);
            active.verifier.clear_peer_state(key);
            active
                .authorized
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
            pipe.mux
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
            if let Some(mut removed) = pipe
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key)
            {
                removed.close_session(b"removed");
                pipe.bump_route_gen();
                tracing::info!(peer = %key, "removed QUIC peer and closed session");
            }
        }
    }
}

fn upsert_peer(
    active: &ActiveDevice,
    pinned_spkis: &BTreeMap<WgPublicKey, QuicSpkiCommit>,
    key: WgPublicKey,
    allowed_ips: &[IpNet],
    keepalive_s: u16,
    initial_endpoint: Option<SocketAddr>,
) {
    let pipe = &active.pipeline;
    active
        .authorized
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .upsert(key, pinned_spkis.get(&key).copied());
    {
        let mut mux_guard = pipe.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        mux_guard.upsert(key, initial_endpoint);
        mux_guard.set_peer_allowed_ips(key, allowed_ips);
    }

    let mut peers = pipe
        .peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let trigger_handshake = if let Some(existing) = peers.get_mut(&key) {
        existing.update_allowed_ips(allowed_ips);
        existing.keepalive_s = keepalive_s;
        rearm_keepalive(&pipe.runtime, existing);
        keepalive_s > 0 && existing.connection.is_none() && !existing.connecting
    } else {
        let runtime = PeerRuntime::new(key, allowed_ips.to_vec(), keepalive_s);
        let start_now = keepalive_s > 0 && initial_endpoint.is_some();
        peers.insert(key, runtime);
        start_now
    };
    pipe.bump_route_gen();
    if trigger_handshake {
        ensure_connecting(pipe, key, &mut peers);
    }
}

fn set_peer_keepalive(pipe: &SharedPipeline, key: WgPublicKey, keepalive_s: u16) {
    let mut peers = pipe
        .peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let trigger_now = if let Some(peer) = peers.get_mut(&key) {
        let was_zero = peer.keepalive_s == 0;
        peer.keepalive_s = keepalive_s;
        rearm_keepalive(&pipe.runtime, peer);
        if was_zero && keepalive_s > 0 {
            if let Some(conn) = &peer.connection {
                let _unreliable = conn.send_datagram(Bytes::new());
                false
            } else {
                true
            }
        } else {
            false
        }
    } else {
        false
    };
    if trigger_now {
        ensure_connecting(pipe, key, &mut peers);
    }
}

impl WgBackend for QuinnBackend {
    fn caps(&self) -> BackendCaps {
        BackendCaps {
            survives_agent_restart: false,
            poll_only: true,
        }
    }

    async fn configure(&mut self, dev: &DeviceSpec) -> Result<(), WgError> {
        self.configure_device(dev).await.map_err(WgError::from)
    }

    fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> {
        std::future::ready(self.apply_ops(ops).map_err(WgError::from))
    }

    fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> {
        std::future::ready(self.read_snapshot().map_err(WgError::from))
    }
}

const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<QuinnBackend>();
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use hopak_trust::WgSecretKey;

    use super::*;
    use crate::settings::{TcpFallbackMode, TcpFallbackSettings};

    #[tokio::test]
    async fn remove_peer_cleans_up_pinned_spki_and_close_awaits_all_tasks() {
        let sk_local = WgSecretKey::from_bytes(&[0x11; 32]);
        let pk_peer = WgSecretKey::from_bytes(&[0x22; 32]).public_key();
        let commit = QuicSpkiCommit::from_bytes([0xAA; 32]);

        let settings = QuinnSettings {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            tcp_fallback: TcpFallbackSettings {
                mode: TcpFallbackMode::Auto,
                listen_port: Some(0),
                ..TcpFallbackSettings::default()
            },
            ..QuinnSettings::default()
        };
        let (mut backend, _tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open");
        backend.pin_peer_spki(pk_peer, commit);
        assert!(backend.pinned_spkis.contains_key(&pk_peer));

        backend
            .configure(&DeviceSpec {
                device: DeviceId::Mesh,
                private_key: sk_local,
                listen_port: 0,
                mtu: 1360,
            })
            .await
            .expect("configure");
        assert!(backend.local_tcp_addr().is_some());

        backend
            .apply(&[PeerOp::Upsert {
                key: pk_peer,
                psk: None,
                allowed_ips: vec![IpNet::host(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)))],
                keepalive_s: 0,
                initial_endpoint: None,
            }])
            .await
            .expect("upsert");
        assert!(backend.pinned_spkis.contains_key(&pk_peer));

        backend
            .apply(&[PeerOp::Remove { key: pk_peer }])
            .await
            .expect("remove");
        assert!(
            !backend.pinned_spkis.contains_key(&pk_peer),
            "PeerOp::Remove must purge peer key from pinned_spkis"
        );

        backend.close().await;
        assert!(backend.local_udp_addr().is_none());
        assert!(backend.local_tcp_addr().is_none());
    }
}
