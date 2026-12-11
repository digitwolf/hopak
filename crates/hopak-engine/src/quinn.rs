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
    engine.set_quinn_spki_sync(sync_quinn_spki_pins);
    for (peer, commit) in options.peer_spki_pins {
        engine.pin_peer_spki(peer, commit);
    }
    engine.sync_peer_spki_pins_from_trust();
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
    engine.set_quinn_spki_sync(sync_quinn_spki_pins);
    for (peer, commit) in options.peer_spki_pins {
        engine.pin_peer_spki(peer, commit);
    }
    engine.sync_peer_spki_pins_from_trust();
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
        self.sync_with_trust(sync_quinn_spki_pins);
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

fn sync_quinn_spki_pins(backend: &mut QuinnBackend, trust: &TrustState) {
    for verified in trust.records() {
        let record = verified.object();
        if let Some(commit) = record.quic_spki_commit() {
            backend.pin_peer_spki(record.wg_key(), QuicSpkiCommit::from(commit));
        }
    }
    for spoke in trust.spokes() {
        if let Some(commit) = spoke.quic_spki_commit() {
            backend.pin_peer_spki(spoke.wg_key(), QuicSpkiCommit::from(commit));
        }
    }
    if let Some(roster) = trust.roster() {
        for invite in roster.object().invites() {
            if let Some(commit) = invite.quic_spki_commit() {
                backend.pin_peer_spki(invite.wg_key(), QuicSpkiCommit::from(commit));
            }
        }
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
    use std::time::Duration;

    use hopak_policy::Policy;
    use hopak_proto::signed::encode_payload;
    use hopak_proto::{MeshId, NodeRecord, Roles, Roster, WallTime, wire};
    use hopak_quinn::CertMode;
    use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, WgSecretKey};

    use super::*;
    use crate::packet::build_udp_ip_packet;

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

    const T0: u64 = 1_800_000_000;

    struct PublishedNode {
        node_id: u32,
        id_pub: hopak_proto::SigPublicKey,
        wg_pub: WgPublicKey,
        port: u16,
        static_ep: Option<std::net::SocketAddr>,
        spki_commit: QuicSpkiCommit,
    }

    fn ephemeral_localhost_port() -> u16 {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("bind ephemeral probe port")
            .local_addr()
            .expect("probe addr")
            .port()
    }

    fn open_empty_self_issued_test_node(
        mesh: MeshId,
        authority: &AuthoritySecretKey,
        node_num: u16,
        seeds: (u8, u8),
        mobile: bool,
    ) -> (QuinnMeshEngine, PacketTap, WgPublicKey, u16) {
        let (id_seed_byte, master_seed_byte) = seeds;
        let (wg_sk, quic_seed) =
            QuicIdentitySeed::derive_from_master(&[master_seed_byte; 32]).expect("master seed");
        let wg_pub = wg_sk.public_key();
        let port = ephemeral_localhost_port();
        let settings = QuinnSettings {
            cert_mode: CertMode::SelfIssued,
            allow_unpinned_self_issued_tofu: false,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ..QuinnSettings::default()
        };
        let trust = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: authority.public_key(),
            },
        );
        let (engine, tap) = open_quinn_in_memory_with_options(
            QuinnOpenOptions {
                settings,
                tun_opener: None,
                identity_seed: Some(quic_seed),
                peer_spki_pins: Vec::new(),
            },
            EngineConfig {
                wg_port: port,
                mobile,
                ..EngineConfig::default()
            },
            NodeId::new(node_num).expect("node id"),
            MemberKeys::new(IdentitySecretKey::from_bytes(&[id_seed_byte; 32]), wg_sk),
            trust,
            &Seed::from_bytes([master_seed_byte; 32]),
            Mono::ZERO,
        )
        .expect("open empty self-issued node");
        (engine, tap, wg_pub, port)
    }

    fn build_two_node_roster_and_records(
        mesh: MeshId,
        authority: &AuthoritySecretKey,
        hub: &PublishedNode,
        client: &PublishedNode,
    ) -> (Roster, NodeRecord, NodeRecord) {
        let roster_wire = wire::Roster {
            format: 1,
            mesh_id: mesh.into(),
            serial: 1,
            issued_at: T0,
            authorities: vec![authority.public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".to_owned(),
                mtu: 1280,
                dns_suffix: "mesh.internal".to_owned(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 14 * 24 * 3600,
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: vec![
                wire::Member {
                    node_id: hub.node_id,
                    name: "hub".to_owned(),
                    identity_pub: hub.id_pub.to_wire(),
                    roles: Roles::ALL.bits(),
                    static_endpoints: hub.static_ep.iter().map(ToString::to_string).collect(),
                    ..Default::default()
                },
                wire::Member {
                    node_id: client.node_id,
                    name: "client".to_owned(),
                    identity_pub: client.id_pub.to_wire(),
                    roles: Roles::NONE.bits(),
                    ..Default::default()
                },
            ],
            policy_toml: Policy::INIT.to_owned(),
            ..Default::default()
        };
        let roster = Roster::from_payload(encode_payload(&roster_wire).expect("enc")).expect("roster");
        let build_rec = |n: &PublishedNode| {
            NodeRecord::from_payload(
                encode_payload(&wire::NodeRecord {
                    mesh_id: mesh.into(),
                    node_id: n.node_id,
                    seq: 1,
                    wg_pub: n.wg_pub.into(),
                    wg_port: u32::from(n.port),
                    cap: 1,
                    issued_at: T0,
                    not_after: T0 + 86_400,
                    quic_spki_commit: n.spki_commit.as_bytes().to_vec(),
                    ..Default::default()
                })
                .expect("enc rec"),
            )
            .expect("rec")
        };
        (roster, build_rec(hub), build_rec(client))
    }

    async fn apply_signed_mesh_state(
        engines: [&mut QuinnMeshEngine; 2],
        authority: &AuthoritySecretKey,
        hub_id: &IdentitySecretKey,
        client_id: &IdentitySecretKey,
        state: &(Roster, NodeRecord, NodeRecord),
    ) {
        let (roster, hub_rec, client_rec) = state;
        let t1 = Mono::from_millis(500);
        let wall1 = WallTime::from(T0 + 5);
        for engine in engines {
            let _ = engine
                .apply_roster(authority.sign(roster), t1, wall1)
                .await
                .expect("apply roster")
                .0
                .expect("roster accepted");
            let _ = engine
                .apply_record(hub_id.sign(hub_rec), t1, wall1)
                .await
                .expect("apply hub rec")
                .0
                .expect("hub rec accepted");
            let _ = engine
                .apply_record(client_id.sign(client_rec), t1, wall1)
                .await
                .expect("apply client rec")
                .0
                .expect("client rec accepted");
        }
    }

    #[tokio::test]
    async fn empty_trust_self_issued_engine_auto_syncs_peer_spki_commits_on_roster_and_record() {
        let mesh = MeshId::from_bytes([0x71; 32]);
        let authority = AuthoritySecretKey::from_bytes(&[0xA9; 32]);
        let hub_id = IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let client_id = IdentitySecretKey::from_bytes(&[0xB2; 32]);

        let (mut hub_engine, mut hub_tap, hub_pub, _hub_port) =
            open_empty_self_issued_test_node(mesh, &authority, 1, (0xB1, 0x41), false);
        let (mut client_engine, client_tap, client_pub, client_port) =
            open_empty_self_issued_test_node(mesh, &authority, 2, (0xB2, 0x42), true);
        assert!(!client_engine.backend().settings().allow_unpinned_self_issued_tofu);

        // Start both engines while `TrustState` is completely empty (`NoRoster`).
        hub_engine
            .start(Mono::from_millis(100), WallTime::from(T0))
            .await
            .expect("start hub");
        client_engine
            .start(Mono::from_millis(100), WallTime::from(T0))
            .await
            .expect("start client");

        let hub_bound = hub_engine.backend().local_udp_addr().expect("hub bound addr");
        let doc_hub_ep = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), hub_bound.port());
        let state = build_two_node_roster_and_records(
            mesh,
            &authority,
            &PublishedNode {
                node_id: 1,
                id_pub: hub_id.public_key(),
                wg_pub: hub_pub,
                port: hub_bound.port(),
                static_ep: Some(doc_hub_ep),
                spki_commit: hub_engine.local_spki_commit().expect("hub local spki"),
            },
            &PublishedNode {
                node_id: 2,
                id_pub: client_id.public_key(),
                wg_pub: client_pub,
                port: client_port,
                static_ep: None,
                spki_commit: client_engine.local_spki_commit().expect("client local spki"),
            },
        );
        apply_signed_mesh_state(
            [&mut hub_engine, &mut client_engine],
            &authority,
            &hub_id,
            &client_id,
            &state,
        )
        .await;

        // Point the physical UDP transport at localhost (candidate sanitizer strips 127.0.0.1 from
        // roster static_endpoints) WITHOUT calling `pin_peer_spki` or `sync_peer_spki_pins_from_trust`.
        hopak_core::WgBackend::apply(
            client_engine.backend_mut(),
            &[hopak_core::PeerOp::SetEndpoint {
                key: hub_pub,
                endpoint: hub_bound,
            }],
        )
        .await
        .expect("set localhost test endpoint");

        // Send an L3 packet across the QUIC PQC mTLS tunnel without calling `pin_peer_spki` or
        // `sync_peer_spki_pins_from_trust` manually.
        let pkt = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(100, 80, 7, 2)),
            51_000,
            IpAddr::V4(Ipv4Addr::new(100, 80, 7, 1)),
            9_000,
            b"auto-spki-sync-ok",
        )
        .expect("valid v4 packet");
        client_tap
            .send_ip(pkt.clone().into())
            .await
            .expect("send over tap");
        let delivered = tokio::time::timeout(Duration::from_secs(5), hub_tap.recv_ip())
            .await
            .expect("PQC mTLS session must establish using auto-synced SPKI pins")
            .expect("tap open");
        assert_eq!(delivered.as_ref(), pkt.as_slice());

        let t2 = Mono::from_millis(1_000);
        hub_engine
            .tick(t2, WallTime::from(T0 + 10))
            .await
            .expect("hub tick");
        client_engine
            .tick(t2, WallTime::from(T0 + 10))
            .await
            .expect("client tick");
        let client_status = client_engine.status_snapshot();
        assert!(
            client_status
                .peers
                .iter()
                .any(|p| p.public_key == hub_pub && p.live),
            "expected live QUIC session to hub in status snapshot: {client_status:?}"
        );

        client_engine.stop().await.expect("stop client");
        hub_engine.stop().await.expect("stop hub");
    }
}
