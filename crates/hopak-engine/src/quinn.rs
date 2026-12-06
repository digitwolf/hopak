//! Optional concrete wiring of [`crate::MeshEngine`] over [`hopak_quinn::QuinnBackend`] (enabled via the
//! `backend-quinn` Cargo feature).

use std::fmt;

use hopak_core::defense::MOBILE_MAX_ACTIVE_BANS;
use hopak_core::{DeviceId, Mono, Seed};
use hopak_proto::{NodeId, WgPublicKey};
use hopak_quinn::{
    DefenseTelemetry, FastDropCache as QuinnFastDropCache, PacketTap, QuicIdentitySeed, QuicSpkiCommit,
    QuinnBackend, QuinnError, QuinnSettings, TunOpener,
};
use hopak_trust::TrustState;

use crate::engine::{EngineConfig, MeshEngine};
use crate::enrol::MemberKeys;
use crate::error::EngineError;

/// Bounded mobile defense telemetry channel capacity between `PeerMuxSocket` and `QuinnMeshEngine`
/// (`designs/udp-port-defense-firewall.md` §2.5, §4). Keeps mobile heap usage minimal while
/// absorbing bursty 32-packet coalesced reject batches.
const MOBILE_DEFENSE_CHANNEL_CAPACITY: usize = 128;

/// A [`MeshEngine`] backed by the post-quantum QUIC + `rustls` mTLS [`QuinnBackend`].
pub type QuinnMeshEngine = MeshEngine<QuinnBackend>;

/// Backend parameters for opening a [`QuinnMeshEngine`].
#[derive(Default)]
pub struct QuinnOpenOptions {
    /// Post-quantum QUIC settings (certificate mode, KEM/signature suites, congestion control).
    pub settings: QuinnSettings,
    /// Optional platform TUN opener (`None` uses the default platform TUN path).
    pub tun_opener: Option<TunOpener>,
    /// Optional independent post-quantum [`QuicIdentitySeed`] (`CRYPTO-01`). Required in
    /// `CertMode::OwnerCa`; generated automatically via OS CSPRNG when omitted in `SelfIssued`.
    pub identity_seed: Option<QuicIdentitySeed>,
    /// Initial peer `ML-DSA` SPKI pins applied before connecting (`CRYPTO-02`).
    pub peer_spki_pins: Vec<(WgPublicKey, QuicSpkiCommit)>,
}

impl fmt::Debug for QuinnOpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnOpenOptions")
            .field("settings", &self.settings)
            .field("has_tun_opener", &self.tun_opener.is_some())
            .field("identity_seed", &self.identity_seed)
            .field("peer_spki_pin_count", &self.peer_spki_pins.len())
            .finish()
    }
}

/// Opens a [`QuinnMeshEngine`] bound to `options` with mobile-profile `UdpDefense` telemetry,
/// pre-MAC `FastDropCache` synchronization, optional independent [`QuicIdentitySeed`], and SPKI
/// pins pre-wired (`CRYPTO-01`, `CRYPTO-02`).
///
/// Must be called inside an active Tokio runtime (as required by [`QuinnBackend::open`]).
pub fn open_quinn_engine(
    options: QuinnOpenOptions,
    config: EngineConfig,
    me: NodeId,
    keys: MemberKeys,
    trust: TrustState,
    seed: &Seed,
    now: Mono,
) -> Result<QuinnMeshEngine, QuinnEngineError> {
    let quinn_fast_drop = QuinnFastDropCache::with_capacity(MOBILE_MAX_ACTIVE_BANS);
    let (telemetry, defense_rx) = DefenseTelemetry::channel(MOBILE_DEFENSE_CHANNEL_CAPACITY);
    let mut backend = QuinnBackend::open(DeviceId::Mesh, options.settings, options.tun_opener)?
        .with_fast_drop_cache(quinn_fast_drop.clone())
        .with_defense_channel(telemetry);
    if let Some(id_seed) = options.identity_seed {
        backend = backend.with_identity_seed(id_seed);
    }
    let mut engine = MeshEngine::new(backend, config, me, keys, trust, seed, now)?;
    engine.attach_quinn_defense(quinn_fast_drop, defense_rx);
    engine.sync_peer_spki_pins_from_trust();
    for (peer, commit) in options.peer_spki_pins {
        engine.pin_peer_spki(peer, commit);
    }
    Ok(engine)
}

/// Opens an in-memory [`QuinnMeshEngine`] paired with a [`PacketTap`] for UDP + PQC mTLS tests without
/// root or `/dev/net/tun`, with mobile `UdpDefense` telemetry and pre-MAC `FastDropCache` pre-wired.
///
/// Must be called inside an active Tokio runtime.
pub fn open_quinn_in_memory(
    settings: QuinnSettings,
    config: EngineConfig,
    me: NodeId,
    keys: MemberKeys,
    trust: TrustState,
    seed: &Seed,
    now: Mono,
) -> Result<(QuinnMeshEngine, PacketTap), QuinnEngineError> {
    open_quinn_in_memory_with_options(
        QuinnOpenOptions {
            settings,
            ..QuinnOpenOptions::default()
        },
        config,
        me,
        keys,
        trust,
        seed,
        now,
    )
}

/// Opens an in-memory [`QuinnMeshEngine`] with explicit [`QuinnOpenOptions`] (including SPKI pins
/// and an optional independent [`QuicIdentitySeed`]) paired with a [`PacketTap`].
///
/// Must be called inside an active Tokio runtime.
pub fn open_quinn_in_memory_with_options(
    options: QuinnOpenOptions,
    config: EngineConfig,
    me: NodeId,
    keys: MemberKeys,
    trust: TrustState,
    seed: &Seed,
    now: Mono,
) -> Result<(QuinnMeshEngine, PacketTap), QuinnEngineError> {
    let quinn_fast_drop = QuinnFastDropCache::with_capacity(MOBILE_MAX_ACTIVE_BANS);
    let (telemetry, defense_rx) = DefenseTelemetry::channel(MOBILE_DEFENSE_CHANNEL_CAPACITY);
    let (backend, tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, options.settings)?;
    let mut backend = backend
        .with_fast_drop_cache(quinn_fast_drop.clone())
        .with_defense_channel(telemetry);
    if let Some(id_seed) = options.identity_seed {
        backend = backend.with_identity_seed(id_seed);
    }
    let mut engine = MeshEngine::new(backend, config, me, keys, trust, seed, now)?;
    engine.attach_quinn_defense(quinn_fast_drop, defense_rx);
    engine.sync_peer_spki_pins_from_trust();
    for (peer, commit) in options.peer_spki_pins {
        engine.pin_peer_spki(peer, commit);
    }
    Ok((engine, tap))
}

impl QuinnMeshEngine {
    /// Pins `peer`'s expected `ML-DSA` SPKI commitment (`CRYPTO-02`) and immediately closes any
    /// active session that does not match (`CRYPTO-04`).
    pub fn pin_peer_spki(&mut self, peer: WgPublicKey, commit: QuicSpkiCommit) {
        self.backend_mut().pin_peer_spki(peer, commit);
    }

    /// Propagates verified `quic_spki_commit` pins from [`TrustState`] (`NodeRecord` and `Spoke`
    /// entries) into the underlying [`QuinnBackend`] (`CRYPTO-02`), immediately evicting any active
    /// session whose certificate does not match the updated commitment (`CRYPTO-04`).
    pub fn sync_peer_spki_pins_from_trust(&mut self) {
        let mut pins: Vec<(WgPublicKey, QuicSpkiCommit)> = self
            .trust()
            .records()
            .filter_map(|verified| {
                let record = verified.object();
                let commit = record.quic_spki_commit()?;
                Some((record.wg_key(), QuicSpkiCommit::from(commit)))
            })
            .collect();
        pins.extend(self.trust().spokes().filter_map(|spoke| {
            let commit = spoke.quic_spki_commit()?;
            Some((spoke.wg_key(), QuicSpkiCommit::from(commit)))
        }));
        let backend = self.backend_mut();
        for (peer, commit) in pins {
            backend.pin_peer_spki(peer, commit);
        }
    }

    /// Hot-reloads Owner-CA DER CRLs and immediately closes any revoked active sessions (`CRYPTO-04`).
    pub fn update_crls(&mut self, crl_ders: Vec<Vec<u8>>) {
        self.backend_mut().update_crls(crl_ders);
    }

    /// Returns this node's local `ML-DSA` SPKI commitment once the QUIC backend is configured.
    pub fn local_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.backend().local_spki_commit()
    }
}

/// Errors returned while constructing a [`QuinnMeshEngine`].
#[derive(Debug, thiserror::Error)]
pub enum QuinnEngineError {
    /// Opening the `hopak-quinn` backend failed.
    #[error("opening QUIC tunnel backend")]
    Quinn(#[from] QuinnError),
    /// Initializing the mesh engine failed.
    #[error("initializing mesh engine")]
    Engine(#[from] EngineError),
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use hopak_proto::{MeshId, WallTime};
    use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, WgSecretKey};

    use super::*;

    #[tokio::test]
    async fn quinn_open_options_wires_identity_seed_and_spki_pins() {
        let mesh = MeshId::from_bytes([0x66; 32]);
        let authority = AuthoritySecretKey::from_bytes(&[0xA5; 32]);
        let me_id = IdentitySecretKey::from_bytes(&[0xB5; 32]);
        let (me_wg, id_seed) = QuicIdentitySeed::derive_from_master(&[0x7A; 32]).expect("master-seed split");
        let peer_wg = WgSecretKey::from_bytes(&[0x55; 32]).public_key();
        let pin = QuicSpkiCommit::from_bytes([0xCC; 32]);

        let trust = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: authority.public_key(),
            },
        );
        let options = QuinnOpenOptions {
            settings: QuinnSettings {
                bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ..QuinnSettings::default()
            },
            tun_opener: None,
            identity_seed: Some(id_seed),
            peer_spki_pins: vec![(peer_wg, pin)],
        };
        let dbg_text = format!("{options:?}");
        assert!(dbg_text.contains("QuicIdentitySeed(#"), "{dbg_text}");
        assert!(dbg_text.contains("peer_spki_pin_count: 1"), "{dbg_text}");

        let probe_port = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("bind ephemeral probe port")
            .local_addr()
            .expect("probe addr")
            .port();

        let (mut engine, _tap) = open_quinn_in_memory_with_options(
            options,
            EngineConfig {
                wg_port: probe_port,
                ..EngineConfig::default()
            },
            NodeId::new(2).expect("node 2"),
            MemberKeys::new(me_id, me_wg),
            trust,
            &Seed::from_bytes([3; 32]),
            Mono::ZERO,
        )
        .expect("open quinn engine with options");

        engine
            .start(Mono::from_millis(500), WallTime::from(1_800_000_000))
            .await
            .expect("start engine");
        assert!(engine.local_spki_commit().is_some());
        engine.pin_peer_spki(peer_wg, QuicSpkiCommit::from_bytes([0xDD; 32]));
        engine.update_crls(Vec::new());
        engine.stop().await.expect("stop engine");
    }
}
