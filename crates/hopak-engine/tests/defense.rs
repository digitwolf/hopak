//! Integration tests for `hopak-engine` mobile `UdpDefense`: `MobileConstrained` profile bounds,
//! `FastDropCache` ban/unban/expiry synchronization, `ShedMemory` retention of active bans,
//! `Monitor` mode non-dropping, secret/IP-free `StatusSnapshot` JSON, and `backend-quinn` wiring.
#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert directly on structured fixture state"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use hopak_core::defense::{
    BanKey, DefenseAction, DefenseConfig, DefenseEvent, DefenseMode, DefenseProfile, MOBILE_MAX_ACTIVE_BANS,
    MOBILE_MAX_KNOWN_PEERS, MOBILE_MAX_TRACKED_SOURCES, RejectReason, SHED_TRACKED_SOURCES,
};
use hopak_core::{DeviceId, Mono, Seed};
use hopak_engine::{DEFAULT_WG_PORT, EngineConfig, MemberKeys, MemoryBackend, MeshEngine};
use hopak_proto::{MeshId, NodeId, WallTime};
use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, TrustState, WgSecretKey};

const T0: u64 = 1_800_000_000;

const fn secs(s: u64) -> Mono {
    Mono::from_millis(s * 1_000)
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let pinned = pin!(fut);
    match pinned.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("MemoryBackend futures must resolve immediately"),
    }
}

fn make_mobile_engine(now: Mono) -> MeshEngine<MemoryBackend> {
    let mesh = MeshId::from_bytes([0x42; 32]);
    let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
    let me_id = IdentitySecretKey::from_bytes(&[0xB3; 32]);
    let me_wg = WgSecretKey::from_bytes(&[0x53; 32]);
    let trust = TrustState::new(
        mesh,
        Anchor::AuthorityKey {
            key: authority.public_key(),
        },
    );
    let keys = MemberKeys::new(me_id, me_wg);
    let me = NodeId::new(3).expect("valid node id");
    MeshEngine::new(
        MemoryBackend::new(DeviceId::Mesh),
        EngineConfig::default(),
        me,
        keys,
        trust,
        &Seed::from_bytes([7; 32]),
        now,
    )
    .expect("construct engine")
}

#[test]
fn mobile_defense_bans_syncs_fast_drop_unbans_and_expires_on_tick() {
    let mut engine = make_mobile_engine(secs(1));
    let cfg = engine.defense().config();
    assert_eq!(cfg.profile, DefenseProfile::MobileConstrained);
    assert_eq!(cfg.max_tracked_sources, MOBILE_MAX_TRACKED_SOURCES);
    assert_eq!(cfg.max_active_bans, MOBILE_MAX_ACTIVE_BANS);
    assert_eq!(cfg.max_known_peers, MOBILE_MAX_KNOWN_PEERS);

    let fast_drop = engine.defense_fast_drop();
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    assert!(!fast_drop.should_drop(attacker_v4));

    // 10 BadStealthTag packets (weight 3 * 10 = 30 >= threshold 30) trigger an automatic ban.
    let actions = engine.defense_event(
        secs(2),
        DefenseEvent::Reject {
            src_ip: attacker_v4,
            src_port: 44_000,
            local_port: DEFAULT_WG_PORT,
            reason: RejectReason::BadStealthTag,
            count: 10,
        },
    );
    assert!(
        actions.iter().any(
            |a| matches!(a, DefenseAction::InstallBan { key, .. } if *key == BanKey::from_ip(attacker_v4))
        ),
        "expected InstallBan action, got {actions:?}"
    );
    assert!(fast_drop.contains(attacker_v4));
    assert!(fast_drop.should_drop(attacker_v4));
    assert!(fast_drop.should_drop(attacker_v4));
    assert_eq!(fast_drop.dropped_total(), 2);

    // StatusSnapshot JSON must report compact counts without leaking raw attacker IPs.
    let snap = engine.status_snapshot();
    assert_eq!(snap.defense.mode, DefenseMode::Enforce);
    assert_eq!(snap.defense.active_bans, 1);
    assert_eq!(snap.defense.flood_ports, [0_u16; 0]);
    assert_eq!(snap.defense.total_drops, 12); // 10 rejected + 2 fast-dropped

    let json_text = snap.to_json();
    assert!(
        !json_text.contains("198.51.100.42"),
        "status JSON must never leak raw attacker IP: {json_text}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid status JSON");
    assert_eq!(parsed["defense"]["mode"], "enforce");
    assert_eq!(parsed["defense"]["active_bans"], 1);
    assert_eq!(parsed["defense"]["flood_ports"], serde_json::json!([]));
    assert_eq!(parsed["defense"]["total_drops"], 12);

    // Manual unban removes the ban from both UdpDefense and FastDropCache immediately.
    let unban_actions = engine.defense_event(
        secs(3),
        DefenseEvent::ManualUnban {
            key: BanKey::from_ip(attacker_v4),
        },
    );
    assert!(
        unban_actions
            .iter()
            .any(|a| matches!(a, DefenseAction::RemoveBan { key } if *key == BanKey::from_ip(attacker_v4))),
        "expected RemoveBan action, got {unban_actions:?}"
    );
    assert!(!fast_drop.contains(attacker_v4));
    assert_eq!(engine.status_snapshot().defense.active_bans, 0);

    // Install a 10 s manual ban on an IPv6 /64 prefix and verify natural expiry on Tick purges
    // FastDropCache as well.
    let v6_host = Ipv6Addr::new(0x2001, 0x0DB8, 0xBEEF, 0x0001, 0, 0, 0, 0x77);
    let _ = engine.defense_event(
        secs(10),
        DefenseEvent::ManualBan {
            key: BanKey::v6_net(v6_host),
            ttl: Duration::from_secs(10),
        },
    );
    assert!(fast_drop.contains(IpAddr::V6(v6_host)));
    assert_eq!(engine.status_snapshot().defense.active_bans, 1);

    // Advance past the 10 s TTL and tick.
    block_on(engine.tick(secs(25), WallTime::from(T0 + 25))).expect("tick");
    assert!(!fast_drop.contains(IpAddr::V6(v6_host)));
    assert_eq!(engine.status_snapshot().defense.active_bans, 0);
}

#[test]
fn mobile_shed_memory_shrinks_tracked_sources_while_preserving_active_bans() {
    let mut engine = make_mobile_engine(secs(1));
    let fast_drop = engine.defense_fast_drop();

    // Install 3 active bans first.
    let banned_ips = [
        Ipv4Addr::new(203, 0, 113, 1),
        Ipv4Addr::new(203, 0, 113, 2),
        Ipv4Addr::new(203, 0, 113, 3),
    ];
    for ip in banned_ips {
        let _ = engine.defense_event(
            secs(2),
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(ip),
                src_port: 5000,
                local_port: DEFAULT_WG_PORT,
                reason: RejectReason::UnknownPeer,
                count: 3, // weight 10 * 3 = 30 -> ban
            },
        );
    }
    assert_eq!(fast_drop.len(), 3);

    // Populate 180 non-banned tracked sources (single low-weight reject each).
    for host in 1_u8..=180 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, host));
        let _ = engine.defense_event(
            secs(3),
            DefenseEvent::Reject {
                src_ip: ip,
                src_port: 6000,
                local_port: DEFAULT_WG_PORT,
                reason: RejectReason::BadStealthTag,
                count: 1,
            },
        );
    }
    let before = engine.defense_snapshot(secs(3));
    assert_eq!(before.tracked_sources, 180);
    assert_eq!(before.active_bans_v4, 3);

    // Trigger iOS low-memory shed (< 8 MiB headroom).
    engine.shed_memory(secs(4));
    let after = engine.defense_snapshot(secs(4));
    assert!(
        after.tracked_sources <= SHED_TRACKED_SOURCES,
        "tracked_sources should shrink to <= {SHED_TRACKED_SOURCES}, got {}",
        after.tracked_sources
    );
    assert_eq!(after.counters.memory_sheds, 1);
    assert_eq!(after.active_bans_v4, 3, "active bans must survive shed_memory");
    for ip in banned_ips {
        assert!(fast_drop.contains(IpAddr::V4(ip)));
    }
}

#[test]
fn monitor_mode_never_populates_fast_drop_cache() {
    let mut cfg = DefenseConfig::mobile();
    cfg.mode = DefenseMode::Monitor;
    let mut engine = make_mobile_engine(secs(1)).with_defense_config(cfg, secs(1));
    let fast_drop = engine.defense_fast_drop();

    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let _ = engine.defense_event(
        secs(2),
        DefenseEvent::Reject {
            src_ip: attacker,
            src_port: 7000,
            local_port: DEFAULT_WG_PORT,
            reason: RejectReason::UnknownPeer,
            count: 5,
        },
    );
    assert!(
        !fast_drop.contains(attacker),
        "Monitor mode must never drop packets in FastDropCache"
    );
    assert_eq!(engine.status_snapshot().defense.mode, DefenseMode::Monitor);
    assert_eq!(engine.status_snapshot().defense.active_bans, 1);
}

#[cfg(feature = "backend-quinn")]
#[tokio::test]
async fn quinn_mesh_engine_syncs_fast_drop_and_drains_telemetry() {
    use std::net::SocketAddr;

    use hopak_engine::quinn::open_quinn_in_memory;
    use hopak_quinn::QuinnSettings;
    use tokio::net::UdpSocket;

    let mesh = MeshId::from_bytes([0x88; 32]);
    let authority = AuthoritySecretKey::from_bytes(&[0xA2; 32]);
    let me_id = IdentitySecretKey::from_bytes(&[0xB4; 32]);
    let me_wg = WgSecretKey::from_bytes(&[0x54; 32]);
    let trust = TrustState::new(
        mesh,
        Anchor::AuthorityKey {
            key: authority.public_key(),
        },
    );
    let keys = MemberKeys::new(me_id, me_wg);
    let me = NodeId::new(4).expect("node 4");
    let config = EngineConfig {
        wg_port: 41_822,
        ..EngineConfig::default()
    };

    let (mut engine, _tap) = open_quinn_in_memory(
        QuinnSettings {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ..QuinnSettings::default()
        },
        config,
        me,
        keys,
        trust,
        &Seed::from_bytes([11; 32]),
        secs(1),
    )
    .expect("open quinn mesh engine");

    engine
        .start(secs(1), WallTime::from(T0))
        .await
        .expect("start quinn engine");
    let srv_addr = engine.backend().local_udp_addr().expect("bound udp addr");
    let quinn_fast_drop = engine.backend().fast_drop_cache();

    // Verify ban sync from MeshEngine -> QuinnBackend's pre-GMAC FastDropCache.
    let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    let _ = engine.defense_event(
        secs(2),
        DefenseEvent::Reject {
            src_ip: attacker,
            src_port: 12_345,
            local_port: srv_addr.port(),
            reason: RejectReason::UnknownPeer,
            count: 3,
        },
    );
    assert!(engine.defense_fast_drop().contains(attacker));
    assert!(quinn_fast_drop.contains(attacker));

    // PeerAuthenticated unbans immediately in both caches.
    let _ = engine.defense_event(
        secs(3),
        DefenseEvent::PeerAuthenticated {
            endpoint: SocketAddr::new(attacker, 12_345),
            local_port: srv_addr.port(),
        },
    );
    assert!(!engine.defense_fast_drop().contains(attacker));
    assert!(!quinn_fast_drop.contains(attacker));

    // Send a real UDP garbage probe to the live Quinn socket and verify `drain_quinn_defense`
    // pulls the telemetry event into `UdpDefense` (loopback is allowlisted so `allowlist_reject_ignored`
    // and `rejects_bad_stealth_tag` both increment).
    let probe = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind probe");
    let _ = probe.send_to(&[0xEE; 64], srv_addr).await.expect("send probe");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let _ = engine.drain_quinn_defense(secs(4));
            if engine.defense_snapshot(secs(4)).counters.rejects_bad_stealth_tag >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("QuinnMeshEngine must drain real UDP reject telemetry");
    assert!(engine.defense_snapshot(secs(4)).counters.allowlist_reject_ignored >= 1);

    engine.stop().await.expect("stop");
}
