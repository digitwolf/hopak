//! Layer-1 behavioral and property tests for `hopak_core::defense::UdpDefense`
//! (`designs/udp-port-defense-firewall.md` §3.1, §5.1 Layer 1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests may panic to pinpoint assertion failures"
)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hopak_core::defense::{
    BanKey, BanKeyParseError, BanOrigin, DefenseAction, DefenseConfig, DefenseEvent, DefenseMode,
    DefenseProfile, DefenseSettingError, FloodPhase, MAX_MANUAL_BAN_TTL, NotrackPolicy, RejectReason,
    SHED_TRACKED_SOURCES, SHED_V6_PREFIXES, UdpDefense, ipv6_net64, redact_ban_key_for_bugreport,
    redact_ip_for_bugreport,
};
use hopak_core::{IpNet, Mono};
use proptest::prelude::*;

fn secs(s: u64) -> Mono {
    Mono::from_origin(Duration::from_secs(s))
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("valid test IP")
}

fn v4(text: &str) -> Ipv4Addr {
    text.parse().expect("valid test IPv4")
}

fn v6(text: &str) -> Ipv6Addr {
    text.parse().expect("valid test IPv6")
}

fn ep(text: &str) -> SocketAddr {
    text.parse().expect("valid test SocketAddr")
}

fn net(text: &str) -> IpNet {
    let (addr, len) = text.split_once('/').expect("CIDR with slash");
    IpNet::new(ip(addr), len.parse().expect("valid prefix length")).expect("valid test IpNet")
}

fn reject(src_ip: IpAddr, local_port: u16, reason: RejectReason, count: u32) -> DefenseEvent {
    DefenseEvent::Reject {
        src_ip,
        src_port: 40_000,
        local_port,
        reason,
        count,
    }
}

fn kernel_drops(port: u16, drops: u64) -> DefenseEvent {
    DefenseEvent::KernelCounters {
        port_flood_drops: vec![(port, drops)],
    }
}

#[test]
fn single_ip_threshold_escalation_and_strike_reset() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let attacker = ip("203.0.113.10");
    let key = BanKey::V4(v4("203.0.113.10"));

    // 9 BadStealthTag packets (weight 3) = score 27 < 30 -> no ban yet.
    assert_eq!(
        defense.step(secs(1), reject(attacker, 51_822, RejectReason::BadStealthTag, 9)),
        []
    );
    assert!(!defense.is_banned(attacker, secs(1)));

    // 1 more BadStealthTag crosses threshold (30) -> strike 1: 60s ban.
    assert_eq!(
        defense.step(secs(2), reject(attacker, 51_822, RejectReason::BadStealthTag, 1)),
        [DefenseAction::InstallBan {
            key,
            ttl: Duration::from_secs(60),
            origin: BanOrigin::QuinnCrypto,
        }]
    );
    assert!(defense.is_banned(attacker, secs(2)));
    assert!(defense.is_banned(attacker, secs(61)));
    assert_eq!(defense.next_deadline(), Some(secs(62)));

    // In-flight packets during the active ban bump hits without re-escalating or emitting actions.
    assert_eq!(
        defense.step(secs(5), reject(attacker, 51_822, RejectReason::BadStealthTag, 20)),
        []
    );
    let snap = defense.snapshot(secs(5));
    assert_eq!(snap.active_bans_v4, 1);
    assert_eq!(
        snap.active_bans.first().map(|b| (b.strikes, b.hits)),
        Some((1, 30))
    );

    // Natural expiry at t = 62s.
    assert_eq!(defense.step(secs(62), DefenseEvent::Tick), []);
    assert!(!defense.is_banned(attacker, secs(62)));
    assert_eq!(defense.snapshot(secs(62)).counters.bans_expired, 1);

    // Repeat offense within 3600s -> strike 2: 300s (5 min).
    assert_eq!(
        defense.step(secs(65), reject(attacker, 51_822, RejectReason::UnknownPeer, 3)),
        [DefenseAction::InstallBan {
            key,
            ttl: Duration::from_secs(300),
            origin: BanOrigin::QuinnCrypto,
        }]
    );

    // Expire at t = 365s, re-offend at t = 370s -> strike 3: 1800s (30 min hard cap).
    defense.step(secs(365), DefenseEvent::Tick);
    assert_eq!(
        defense.step(
            secs(370),
            reject(attacker, 51_822, RejectReason::MalformedInitial, 5)
        ),
        [DefenseAction::InstallBan {
            key,
            ttl: Duration::from_mins(30),
            origin: BanOrigin::QuinnCrypto,
        }]
    );

    // After silence > 3600s past last ban (370 + 3601 = 3971s), strike resets to 60s.
    defense.step(secs(3971), DefenseEvent::Tick);
    assert_eq!(
        defense.step(
            secs(3972),
            reject(attacker, 51_822, RejectReason::SizeViolation, 8)
        ),
        [DefenseAction::InstallBan {
            key,
            ttl: Duration::from_secs(60),
            origin: BanOrigin::QuinnCrypto,
        }]
    );
}

#[test]
fn kernel_autoban_escalates_across_expirations() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let attacker = BanKey::V4(v4("198.51.100.44"));

    let first = defense.step(
        secs(10),
        DefenseEvent::KernelAutoban {
            key: attacker,
            local_port: 51_821,
        },
    );
    assert_eq!(
        first,
        [DefenseAction::InstallBan {
            key: attacker,
            ttl: Duration::from_secs(60),
            origin: BanOrigin::KernelMeter,
        }]
    );

    // Duplicate nflog during active ban does not escalate prematurely.
    let dup = defense.step(
        secs(12),
        DefenseEvent::KernelAutoban {
            key: attacker,
            local_port: 51_821,
        },
    );
    assert_eq!(dup, []);

    // After 60s expiry, next kernel auto-ban upgrades to 300s.
    defense.step(secs(70), DefenseEvent::Tick);
    let second = defense.step(
        secs(75),
        DefenseEvent::KernelAutoban {
            key: attacker,
            local_port: 51_821,
        },
    );
    assert_eq!(
        second,
        [DefenseAction::InstallBan {
            key: attacker,
            ttl: Duration::from_secs(300),
            origin: BanOrigin::KernelMeter,
        }]
    );
}

#[test]
fn integer_halflife_decay_and_extreme_values_never_overflow() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let src = ip("203.0.113.77");

    // Score 24 (8 * BadStealthTag = 24 < 30).
    assert_eq!(
        defense.step(
            secs(0),
            DefenseEvent::Reject {
                src_ip: src,
                src_port: 5000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 8,
            },
        ),
        []
    );
    // After 1 half-life (10s), score halves to 12; adding 15 (5 * 3) yields 27 < 30 (no ban).
    assert_eq!(
        defense.step(
            secs(10),
            DefenseEvent::Reject {
                src_ip: src,
                src_port: 5000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 5,
            },
        ),
        []
    );
    // Immediate 1 more packet crosses 30 -> banned.
    let banned = defense.step(
        secs(10),
        DefenseEvent::Reject {
            src_ip: src,
            src_port: 5000,
            local_port: 51_822,
            reason: RejectReason::BadStealthTag,
            count: 1,
        },
    );
    assert_eq!(banned.len(), 1);

    // Extreme u32::MAX burst, non-monotonic timestamp, and massive clock jump never panic.
    let extreme = ip("203.0.113.88");
    let actions = defense.step(
        secs(5),
        DefenseEvent::Reject {
            src_ip: extreme,
            src_port: 5001,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: u32::MAX,
        },
    );
    assert_eq!(actions.len(), 1);
    let far_future = Mono::from_origin(Duration::from_secs(u64::MAX / 4));
    let _ = defense.step(far_future, DefenseEvent::Tick);
    assert!(!defense.is_banned(extreme, far_future));
}

#[test]
fn spoofed_known_peer_and_allowlist_cannot_self_dos() {
    let mut cfg = DefenseConfig::linux_server();
    cfg.allowlist = vec![net("100.80.7.0/24"), net("fd5e:1c2b:3a49::/48")];
    let mut defense = UdpDefense::new(cfg, secs(0));

    let peer_ep = ep("203.0.113.42:41928");
    let actions = defense.step(
        secs(1),
        DefenseEvent::PeerAuthenticated {
            endpoint: peer_ep,
            local_port: 51_822,
        },
    );
    assert_eq!(
        actions,
        [DefenseAction::UpsertKnownPeer {
            endpoint: peer_ep,
            ep_ttl: Duration::from_secs(180),
            ip_ttl: Some(Duration::from_mins(15)),
        }]
    );

    // 10,000 spoofed UnknownPeer rejects against the active peer IP never produce InstallBan.
    for i in 0_u16..100 {
        let out = defense.step(
            secs(2),
            DefenseEvent::Reject {
                src_ip: peer_ep.ip(),
                src_port: 50_000 + i,
                local_port: 51_822,
                reason: RejectReason::UnknownPeer,
                count: 100,
            },
        );
        assert_eq!(out, [], "active peer IP must never be banned");
    }
    assert!(!defense.is_banned(peer_ep.ip(), secs(2)));
    assert_eq!(defense.snapshot(secs(2)).counters.known_peer_reject_ignored, 100);

    // ManualBan against active peer or allowlisted addresses is refused.
    for protected in [
        BanKey::V4(v4("203.0.113.42")),
        BanKey::V4(v4("127.0.0.1")),
        BanKey::V4(v4("169.254.10.1")),
        BanKey::V4(v4("192.168.1.5")),
        BanKey::V4(v4("100.80.7.3")),
        BanKey::V6(v6("::1")),
        BanKey::V6(v6("fe80::1")),
        BanKey::V6(v6("fd5e:1c2b:3a49::1")),
        BanKey::v6_net(v6("fd5e:1c2b:3a49::1")),
    ] {
        let out = defense.step(
            secs(3),
            DefenseEvent::ManualBan {
                key: protected,
                ttl: Duration::from_secs(120),
            },
        );
        assert_eq!(out, [], "protected key {protected} must not be bannable");
    }
    assert_eq!(defense.snapshot(secs(3)).counters.manual_bans_rejected, 9);

    // When allow_lan is false (VPC / Docker lab), RFC 1918 addresses CAN be banned.
    let mut lab_cfg = DefenseConfig::linux_server();
    lab_cfg.allow_lan = false;
    let mut lab_defense = UdpDefense::new(lab_cfg, secs(0));
    let lab_attacker = ip("172.16.0.99");
    let out = lab_defense.step(
        secs(1),
        DefenseEvent::Reject {
            src_ip: lab_attacker,
            src_port: 9999,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 5,
        },
    );
    assert_eq!(out.len(), 1);
    assert!(lab_defense.is_banned(lab_attacker, secs(1)));

    // Adding an allowlist CIDR overlapping an active ban immediately removes it.
    let unbanned = lab_defense.step(secs(2), DefenseEvent::UpdateAllowlist(vec![net("172.16.0.0/24")]));
    assert_eq!(
        unbanned,
        [DefenseAction::RemoveBan {
            key: BanKey::V4(v4("172.16.0.99")),
        }]
    );
    assert!(!lab_defense.is_banned(lab_attacker, secs(2)));
}

#[test]
fn shared_cgnat_known_ip_ref_counting_protects_co_resident_peer() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let cgnat_ip = ip("198.51.100.77");
    let peer_a = ep("198.51.100.77:41928");
    let peer_b = ep("198.51.100.77:42010");

    defense.step(
        secs(1),
        DefenseEvent::PeerAuthenticated {
            endpoint: peer_a,
            local_port: 51_821,
        },
    );
    defense.step(
        secs(2),
        DefenseEvent::PeerAuthenticated {
            endpoint: peer_b,
            local_port: 51_821,
        },
    );

    // Revoking peer A removes ONLY its endpoint; remove_ip MUST stay false while peer B lives.
    let revoke_a = defense.step(
        secs(5),
        DefenseEvent::PeerRevoked {
            endpoints: vec![peer_a],
        },
    );
    assert_eq!(
        revoke_a,
        [DefenseAction::RemoveKnownPeer {
            endpoint: peer_a,
            remove_ip: false,
        }]
    );
    assert!(defense.is_known_peer_ip(cgnat_ip, secs(5)));

    // Neighbor flood on same CGNAT IP still cannot ban while peer B is active.
    let flood = defense.step(
        secs(6),
        DefenseEvent::Reject {
            src_ip: cgnat_ip,
            src_port: 55_001,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 20,
        },
    );
    assert_eq!(flood, []);

    // Revoking peer B drops ref-count to 0 -> remove_ip becomes true and IP loses immunity.
    let revoke_b = defense.step(
        secs(10),
        DefenseEvent::PeerRevoked {
            endpoints: vec![peer_b],
        },
    );
    assert_eq!(
        revoke_b,
        [DefenseAction::RemoveKnownPeer {
            endpoint: peer_b,
            remove_ip: true,
        }]
    );
    assert!(!defense.is_known_peer_ip(cgnat_ip, secs(10)));

    // Now the IP can be banned if it floods.
    let banned = defense.step(
        secs(11),
        DefenseEvent::Reject {
            src_ip: cgnat_ip,
            src_port: 55_001,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 5,
        },
    );
    assert_eq!(banned.len(), 1);
    assert!(defense.is_banned(cgnat_ip, secs(11)));
}

#[test]
fn probe_candidates_unban_roaming_peer_without_granting_ip_immunity() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let roaming_ep = ep("198.51.100.99:51821");

    // Pre-emptively ban the brand-new roaming IP.
    defense.step(
        secs(1),
        DefenseEvent::Reject {
            src_ip: roaming_ep.ip(),
            src_port: 9000,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 5,
        },
    );
    assert!(defense.is_banned(roaming_ep.ip(), secs(1)));

    // PathOffer / ProbeCandidates immediately unbans and registers exact endpoint with ip_ttl = None.
    let actions = defense.step(
        secs(2),
        DefenseEvent::ProbeCandidates {
            endpoints: vec![roaming_ep],
        },
    );
    assert_eq!(
        actions,
        [
            DefenseAction::RemoveBan {
                key: BanKey::V4(v4("198.51.100.99")),
            },
            DefenseAction::UpsertKnownPeer {
                endpoint: roaming_ep,
                ep_ttl: Duration::from_secs(15),
                ip_ttl: None,
            },
        ]
    );
    assert!(!defense.is_banned(roaming_ep.ip(), secs(2)));
    assert!(!defense.is_known_peer_ip(roaming_ep.ip(), secs(2)));

    // Failed probe evicts the unconfirmed endpoint cleanly.
    let failed = defense.step(
        secs(4),
        DefenseEvent::ProbeCandidatesFailed {
            endpoints: vec![roaming_ep],
        },
    );
    assert_eq!(
        failed,
        [DefenseAction::RemoveKnownPeer {
            endpoint: roaming_ep,
            remove_ip: false,
        }]
    );

    // PeerAuthenticated on an auto-banned IP unbans BEFORE upserting known peer.
    defense.step(
        secs(5),
        DefenseEvent::KernelAutoban {
            key: BanKey::V4(v4("198.51.100.99")),
            local_port: 51_821,
        },
    );
    let auth = defense.step(
        secs(6),
        DefenseEvent::PeerAuthenticated {
            endpoint: roaming_ep,
            local_port: 51_821,
        },
    );
    assert_eq!(
        auth,
        [
            DefenseAction::RemoveBan {
                key: BanKey::V4(v4("198.51.100.99")),
            },
            DefenseAction::UpsertKnownPeer {
                endpoint: roaming_ep,
                ep_ttl: Duration::from_secs(180),
                ip_ttl: Some(Duration::from_mins(15)),
            },
        ]
    );
    // ProbeCandidatesFailed never removes a confirmed authenticated endpoint.
    assert_eq!(
        defense.step(
            secs(7),
            DefenseEvent::ProbeCandidatesFailed {
                endpoints: vec![roaming_ep],
            },
        ),
        []
    );
}

#[test]
fn manual_ban_is_never_cleared_by_probe_candidates_or_peer_authenticated() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let banned_ep = ep("198.51.100.77:51821");
    let key = BanKey::V4(v4("198.51.100.77"));

    defense.step(
        secs(1),
        DefenseEvent::ManualBan {
            key,
            ttl: Duration::from_secs(300),
        },
    );
    assert!(defense.is_banned(banned_ep.ip(), secs(1)));

    // Compromised peer advertising the manually banned IP in PathOffer/PathAnswer must neither
    // remove the ManualBan nor insert a probe-candidate bypass into `@known_peer_ep_*`.
    let probe_actions = defense.step(
        secs(2),
        DefenseEvent::ProbeCandidates {
            endpoints: vec![banned_ep],
        },
    );
    assert_eq!(probe_actions, []);
    assert!(defense.is_banned(banned_ep.ip(), secs(2)));

    // Even PeerAuthenticated must preserve BanOrigin::Manual in the ban table (no RemoveBan).
    let auth_actions = defense.step(
        secs(3),
        DefenseEvent::PeerAuthenticated {
            endpoint: banned_ep,
            local_port: 51_821,
        },
    );
    assert!(
        !auth_actions
            .iter()
            .any(|a| matches!(a, DefenseAction::RemoveBan { key: k } if *k == key)),
        "BanOrigin::Manual must never be cleared by unban_host_for_peer: {auth_actions:?}"
    );
    assert_eq!(defense.snapshot(secs(3)).active_bans_v4, 1);
}

#[test]
fn hundred_thousand_random_ip_spray_stays_strictly_bounded_and_preserves_high_score_attacker() {
    let mut cfg = DefenseConfig::linux_server();
    cfg.max_tracked_sources = 128;
    cfg.max_active_bans = 32;
    cfg.flood_enter_sources = 1_000_000; // isolate tracked-source eviction from flood mode
    let mut defense = UdpDefense::new(cfg, secs(0));

    // Seed one high-score attacker (score 24 < 30).
    let heavy_attacker = ip("203.0.113.200");
    defense.step(
        secs(0),
        DefenseEvent::Reject {
            src_ip: heavy_attacker,
            src_port: 4000,
            local_port: 51_822,
            reason: RejectReason::BadStealthTag,
            count: 8,
        },
    );

    // Spray 100,000 distinct 1-packet IPv4 sources across 198.18.0.0/15-like test space.
    for idx in 0_u32..100_000 {
        let b1 = u8::try_from((idx >> 16) & 0xFF).expect("byte");
        let b2 = u8::try_from((idx >> 8) & 0xFF).expect("byte");
        let b3 = u8::try_from(idx & 0xFF).expect("byte");
        let src = IpAddr::V4(Ipv4Addr::new(198, 18 + (b1 & 1), b2, b3));
        defense.step(
            secs(1),
            DefenseEvent::Reject {
                src_ip: src,
                src_port: 12_345,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 1,
            },
        );
    }

    let snap = defense.snapshot(secs(1));
    assert!(snap.tracked_sources <= 128, "tracked={}", snap.tracked_sources);
    assert!(snap.active_bans_v4 <= 32);
    assert!(snap.counters.tracked_sources_evicted > 90_000);

    // High-score attacker survived the 100k spray: 2 more BadStealthTag (+6 => 30) ban immediately!
    let actions = defense.step(
        secs(1),
        DefenseEvent::Reject {
            src_ip: heavy_attacker,
            src_port: 4000,
            local_port: 51_822,
            reason: RejectReason::BadStealthTag,
            count: 2,
        },
    );
    assert_eq!(
        actions,
        [DefenseAction::InstallBan {
            key: BanKey::V4(v4("203.0.113.200")),
            ttl: Duration::from_secs(60),
            origin: BanOrigin::QuinnCrypto,
        }]
    );
}

#[test]
fn ipv6_slash128_bans_escalate_to_slash64_when_no_peer_and_skip_when_peer_in_prefix() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let innocent_neighbor = ip("2001:db8:cafe:1::50");

    // First 3 distinct /128 offenders get individual /128 bans; neighbor stays unbanned.
    for iid in 1_u16..=3 {
        let addr = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, iid);
        let actions = defense.step(
            secs(u64::from(iid)),
            DefenseEvent::Reject {
                src_ip: IpAddr::V6(addr),
                src_port: 5000 + iid,
                local_port: 51_822,
                reason: RejectReason::UnknownPeer,
                count: 3,
            },
        );
        assert_eq!(
            actions,
            [DefenseAction::InstallBan {
                key: BanKey::V6(addr),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::QuinnCrypto,
            }]
        );
        assert!(!defense.is_banned(innocent_neighbor, secs(u64::from(iid))));
    }

    // 4th distinct /128 inside the same /64 (no active peer in /64) escalates to /64 and folds.
    let fourth = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, 4);
    let prefix = ipv6_net64(fourth);
    let actions = defense.step(
        secs(10),
        DefenseEvent::Reject {
            src_ip: IpAddr::V6(fourth),
            src_port: 5004,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 3,
        },
    );
    assert_eq!(
        actions,
        [
            DefenseAction::InstallBan {
                key: BanKey::V6Net(prefix),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::QuinnCrypto,
            },
            DefenseAction::RemoveBan {
                key: BanKey::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, 1)),
            },
            DefenseAction::RemoveBan {
                key: BanKey::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, 2)),
            },
            DefenseAction::RemoveBan {
                key: BanKey::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, 3)),
            },
        ]
    );
    let snap = defense.snapshot(secs(10));
    assert_eq!(snap.active_bans_v6, 0);
    assert_eq!(snap.active_bans_v6_net, 1);
    assert!(defense.is_banned(innocent_neighbor, secs(10)));

    // An authenticated peer handshake inside that /64 clears the automatic V6Net ban.
    let known_peer = ep("[2001:db8:cafe:1::99]:51822");
    let auth_actions = defense.step(
        secs(11),
        DefenseEvent::PeerAuthenticated {
            endpoint: known_peer,
            local_port: 51_822,
        },
    );
    assert!(
        auth_actions.contains(&DefenseAction::RemoveBan {
            key: BanKey::V6Net(prefix),
        }),
        "authenticated peer handshake must clear auto V6Net ban: {auth_actions:?}"
    );
    assert_eq!(defense.snapshot(secs(11)).active_bans_v6_net, 0);

    // Now that an active peer resides in that /64, 4 more distinct /128 offenders must NOT escalate to /64.
    for iid in 11_u16..=14 {
        let addr = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, iid);
        let res = defense.step(
            secs(12 + u64::from(iid - 11)),
            DefenseEvent::Reject {
                src_ip: IpAddr::V6(addr),
                src_port: 6000 + iid,
                local_port: 51_822,
                reason: RejectReason::UnknownPeer,
                count: 3,
            },
        );
        assert_eq!(
            res,
            [DefenseAction::InstallBan {
                key: BanKey::V6(addr),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::QuinnCrypto,
            }]
        );
    }
    assert_eq!(defense.snapshot(secs(16)).active_bans_v6_net, 0);
    assert!(!defense.is_banned(innocent_neighbor, secs(16)));
    assert!(!defense.is_banned(known_peer.ip(), secs(16)));
}

#[test]
fn allow_lan_protects_fc00_slash7_and_allowlist_pins_front_entries_before_truncation() {
    let mut cfg = DefenseConfig::linux_server();
    cfg.allow_lan = true;
    let mut defense = UdpDefense::new(cfg, secs(0));
    assert!(defense.is_allowlisted(ip("fc00::1")));
    assert!(defense.is_allowlisted(ip("fd12:3456:789a::1")));

    // When allow_lan is false, ULA is not built-in allowlisted.
    let mut no_lan_cfg = DefenseConfig::linux_server();
    no_lan_cfg.allow_lan = false;
    let no_lan_defense = UdpDefense::new(no_lan_cfg, secs(0));
    assert!(!no_lan_defense.is_allowlisted(ip("fd12:3456:789a::1")));

    // Pin mesh4 and ULA at the front ahead of 150 IPv4 operator CIDRs (which sort before IPv6):
    // neither mesh4 nor ULA may be evicted by MAX_ALLOWLIST_ENTRIES (128) truncation.
    let mesh4 = net("100.80.7.0/24");
    let ula = net("fd5e:1c2b:3a49::/48");
    let mut prefixes = vec![mesh4, ula];
    for octet in 0_u8..150 {
        prefixes.push(IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 0, octet, 0)), 24).unwrap());
    }
    defense.step(secs(1), DefenseEvent::UpdateAllowlist(prefixes));
    assert_eq!(defense.config().allowlist.len(), 128);
    assert!(defense.config().allowlist.contains(&mesh4));
    assert!(defense.config().allowlist.contains(&ula));
}

#[test]
fn flood_mode_hysteresis_arms_holds_refreshes_isolates_ports_and_disarms_cleanly() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let set_51821 = DefenseAction::SetFloodPort {
        local_port: 51_821,
        ttl: Duration::from_secs(120),
    };

    // Port 51821 accumulates 600 drops over 2s (>= 500 threshold) -> arms Flood Mode.
    assert_eq!(defense.step(secs(1), kernel_drops(51_821, 300)), []);
    assert_eq!(
        defense.step(secs(2), kernel_drops(51_821, 300)).as_slice(),
        std::slice::from_ref(&set_51821)
    );
    assert_eq!(defense.snapshot(secs(2)).flood_ports, [51_821]);

    // While 51821 is flooding, 51821 pauses per-IP auto-bans, but 51822 still bans normally.
    assert_eq!(
        defense.step(
            secs(5),
            reject(ip("203.0.113.11"), 51_821, RejectReason::UnknownPeer, 5)
        ),
        []
    );
    assert_eq!(
        defense.step(
            secs(5),
            reject(ip("203.0.113.12"), 51_822, RejectReason::UnknownPeer, 5)
        ),
        [DefenseAction::InstallBan {
            key: BanKey::V4(v4("203.0.113.12")),
            ttl: Duration::from_secs(60),
            origin: BanOrigin::QuinnCrypto,
        }]
    );

    // Sustained drops at t = 47s (45s after entry) refresh @flood_ports dead-man TTL without flapping.
    assert_eq!(
        defense.step(secs(47), kernel_drops(51_821, 5000)).as_slice(),
        std::slice::from_ref(&set_51821)
    );

    // At t = 62s (60s min_hold elapsed), quiet drops (0) transition Armed -> Cooldown (still armed!).
    assert_eq!(defense.step(secs(62), kernel_drops(51_821, 0)), []);
    assert_eq!(
        defense
            .snapshot(secs(62))
            .port_flood_states
            .first()
            .map(|s| s.phase),
        Some(FloodPhase::Cooldown)
    );

    // Spike during Cooldown (t = 77s, 50 drops in 1s > 25) snaps back to Armed.
    defense.step(secs(76), kernel_drops(51_821, 0));
    assert_eq!(defense.step(secs(77), kernel_drops(51_821, 50)), []);
    assert_eq!(
        defense
            .snapshot(secs(77))
            .port_flood_states
            .first()
            .map(|s| s.phase),
        Some(FloodPhase::Armed)
    );

    // Drops cease at t = 78s -> re-enters Cooldown; at t = 92s refreshes TTL; at t = 108s (30s quiet)
    // disarms cleanly.
    defense.step(secs(78), kernel_drops(51_821, 0));
    assert_eq!(defense.step(secs(92), DefenseEvent::Tick), [set_51821]);
    assert_eq!(
        defense.step(secs(108), DefenseEvent::Tick),
        [DefenseAction::ClearFloodPort { local_port: 51_821 }]
    );
    let snap = defense.snapshot(secs(108));
    assert_eq!(snap.flood_ports, []);
    assert_eq!(snap.counters.flood_entries, 1);
    assert_eq!(snap.counters.flood_exits, 1);
}

#[test]
fn shed_memory_shrinks_mobile_tracking_while_preserving_active_bans() {
    let mut cfg = DefenseConfig::mobile();
    cfg.flood_enter_sources = 1000; // keep flood mode off while populating mobile tracking slots
    let mut defense = UdpDefense::new(cfg, secs(0));

    // Install 10 active bans (mobile profile produces EngineUserspace origin).
    for i in 1_u8..=10 {
        let actions = defense.step(
            secs(1),
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)),
                src_port: 3000,
                local_port: 51_822,
                reason: RejectReason::UnknownPeer,
                count: 3,
            },
        );
        assert_eq!(
            actions,
            [DefenseAction::InstallBan {
                key: BanKey::V4(Ipv4Addr::new(203, 0, 113, i)),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::EngineUserspace,
            }]
        );
    }

    // Fill all 256 tracked source slots and 32 IPv6 /64 prefix buckets.
    for i in 0_u16..256 {
        let hi = u8::try_from(i >> 8).expect("hi");
        let lo = u8::try_from(i & 0xFF).expect("lo");
        defense.step(
            secs(2),
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100 + hi, lo)),
                src_port: 4000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 2,
            },
        );
    }
    for net_id in 1_u16..=32 {
        defense.step(
            secs(3),
            DefenseEvent::Reject {
                src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xdead, net_id, 0, 0, 0, 1)),
                src_port: 5000,
                local_port: 51_822,
                reason: RejectReason::UnknownPeer,
                count: 3,
            },
        );
    }

    let before = defense.snapshot(secs(4));
    assert!(before.tracked_sources > SHED_TRACKED_SOURCES);
    assert!(before.tracked_v6_prefixes > SHED_V6_PREFIXES);
    assert_eq!(before.active_bans_v4, 10);

    assert_eq!(defense.step(secs(4), DefenseEvent::ShedMemory), []);
    let after = defense.snapshot(secs(4));
    assert!(after.tracked_sources <= SHED_TRACKED_SOURCES);
    assert!(after.tracked_v6_prefixes <= SHED_V6_PREFIXES);
    assert_eq!(after.active_bans_v4, 10);
    assert_eq!(after.active_bans_v6, 32);
    assert_eq!(after.counters.memory_sheds, 1);
    for i in 1_u8..=10 {
        assert!(defense.is_banned(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)), secs(4)));
    }
}

#[test]
fn modes_manual_bans_parsers_and_bugreport_redaction() {
    // Setting parsers round-trip cleanly.
    assert_eq!("enforce".parse::<DefenseMode>(), Ok(DefenseMode::Enforce));
    assert_eq!("monitor".parse::<DefenseMode>(), Ok(DefenseMode::Monitor));
    assert_eq!("off".parse::<DefenseMode>(), Ok(DefenseMode::Off));
    assert_eq!(
        "invalid".parse::<DefenseMode>(),
        Err(DefenseSettingError {
            what: "defense mode",
            got: "invalid".to_owned(),
        })
    );

    assert_eq!("auto".parse::<NotrackPolicy>(), Ok(NotrackPolicy::Auto));
    assert_eq!("always".parse::<NotrackPolicy>(), Ok(NotrackPolicy::Always));
    assert_eq!("never".parse::<NotrackPolicy>(), Ok(NotrackPolicy::Never));
    assert_eq!(
        "bogus".parse::<NotrackPolicy>(),
        Err(DefenseSettingError {
            what: "defense notrack policy",
            got: "bogus".to_owned(),
        })
    );

    assert_eq!(
        "2001:db8:cafe:1::42/64".parse::<BanKey>(),
        Ok(BanKey::V6Net(v6("2001:db8:cafe:1::")))
    );
    assert_eq!(
        BanKey::V6Net(v6("2001:db8:cafe:1::42")).to_string(),
        "2001:db8:cafe:1::/64"
    );
    assert_eq!(
        "192.0.2.0/24".parse::<BanKey>(),
        Err(BanKeyParseError {
            got: "192.0.2.0/24".to_owned(),
        })
    );
    let huge = "z".repeat(2048);
    assert_eq!(huge.parse::<DefenseMode>().unwrap_err().got.len(), 64);
    assert_eq!(huge.parse::<NotrackPolicy>().unwrap_err().got.len(), 64);
    assert_eq!(huge.parse::<BanKey>().unwrap_err().got.len(), 64);

    // Off mode is completely inert.
    let mut off_cfg = DefenseConfig::for_profile(DefenseProfile::LinuxServer);
    off_cfg.mode = DefenseMode::Off;
    let mut off = UdpDefense::new(off_cfg, secs(0));
    assert_eq!(
        off.step(
            secs(1),
            DefenseEvent::ManualBan {
                key: BanKey::V4(v4("203.0.113.5")),
                ttl: Duration::from_secs(60),
            },
        ),
        []
    );
    assert_eq!(off.next_deadline(), None);

    // Monitor mode computes bans/telemetry for dry-run auditing but is_banned stays false.
    let mut mon_cfg = DefenseConfig::linux_server();
    mon_cfg.mode = DefenseMode::Monitor;
    let mut mon = UdpDefense::new(mon_cfg, secs(0));
    let out = mon.step(
        secs(1),
        DefenseEvent::ManualBan {
            key: BanKey::V4(v4("203.0.113.5")),
            ttl: Duration::from_hours(48), // clamped to 24h
        },
    );
    assert_eq!(
        out,
        [DefenseAction::InstallBan {
            key: BanKey::V4(v4("203.0.113.5")),
            ttl: MAX_MANUAL_BAN_TTL,
            origin: BanOrigin::Manual,
        }]
    );
    assert!(!mon.is_banned(ip("203.0.113.5"), secs(1)));
    assert_eq!(mon.active_bans(secs(1), 10).len(), 1);
    assert_eq!(
        mon.step(
            secs(2),
            DefenseEvent::ManualUnban {
                key: BanKey::V4(v4("203.0.113.5")),
            },
        ),
        [DefenseAction::RemoveBan {
            key: BanKey::V4(v4("203.0.113.5")),
        }]
    );

    // Bugreport redaction strips raw host octets and /64 IIDs while tagging deterministically.
    let salt = [0xA5; 32];
    let r_v4 = redact_ip_for_bugreport(ip("203.0.113.199"), &salt);
    assert!(r_v4.starts_with("203.0.113.0/24#"), "{r_v4}");
    assert!(!r_v4.contains("199"), "{r_v4}");
    let r_net64 = redact_ban_key_for_bugreport(BanKey::v6_net(v6("2001:db8:cafe:9999::1")), &salt);
    assert!(r_net64.starts_with("2001:db8:cafe::/48#"), "{r_net64}");
    assert!(r_net64.ends_with(" (net64)"), "{r_net64}");
    assert!(!r_net64.contains("9999"), "{r_net64}");
}

#[test]
fn ban_table_eviction_prefers_earliest_non_manual_ban() {
    let mut cfg = DefenseConfig::linux_server();
    cfg.max_active_bans = 2;
    cfg.flood_enter_sources = 1000;
    let mut defense = UdpDefense::new(cfg, secs(0));

    // Slot 1: manual ban expiring earliest (t = 20s) — must NOT be evicted by auto-ban.
    defense.step(
        secs(0),
        DefenseEvent::ManualBan {
            key: BanKey::V4(v4("203.0.113.1")),
            ttl: Duration::from_secs(20),
        },
    );
    // Slot 2: auto ban expiring at t = 65s.
    defense.step(
        secs(5),
        DefenseEvent::Reject {
            src_ip: ip("203.0.113.2"),
            src_port: 4000,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 3,
        },
    );

    // 3rd auto ban evicts slot 2 (earliest non-manual), preserving the manual ban in slot 1.
    let actions = defense.step(
        secs(10),
        DefenseEvent::Reject {
            src_ip: ip("203.0.113.3"),
            src_port: 4000,
            local_port: 51_822,
            reason: RejectReason::UnknownPeer,
            count: 3,
        },
    );
    assert_eq!(
        actions,
        [
            DefenseAction::RemoveBan {
                key: BanKey::V4(v4("203.0.113.2")),
            },
            DefenseAction::InstallBan {
                key: BanKey::V4(v4("203.0.113.3")),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::QuinnCrypto,
            },
        ]
    );
    assert!(defense.is_banned(ip("203.0.113.1"), secs(10)));
    assert!(!defense.is_banned(ip("203.0.113.2"), secs(10)));
    assert!(defense.is_banned(ip("203.0.113.3"), secs(10)));
    assert_eq!(defense.snapshot(secs(10)).counters.bans_evicted, 1);
}

#[test]
fn flood_mode_arms_on_unique_source_churn_and_tracks_deadlines() {
    let mut cfg = DefenseConfig::linux_server();
    cfg.flood_enter_sources = 8;
    let mut defense = UdpDefense::new(cfg, secs(0));

    // 7 distinct unknown sources within 5s -> not armed yet.
    for i in 1_u8..=7 {
        let out = defense.step(
            secs(10),
            DefenseEvent::Reject {
                src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)),
                src_port: 5000,
                local_port: 51_822,
                reason: RejectReason::BadStealthTag,
                count: 1,
            },
        );
        assert_eq!(out, []);
    }
    assert_eq!(defense.next_deadline(), None);

    // 8th distinct unknown source arms Flood Mode on port 51822.
    let armed = defense.step(
        secs(10),
        DefenseEvent::Reject {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
            src_port: 5000,
            local_port: 51_822,
            reason: RejectReason::BadStealthTag,
            count: 1,
        },
    );
    assert_eq!(
        armed,
        [DefenseAction::SetFloodPort {
            local_port: 51_822,
            ttl: Duration::from_secs(120),
        }]
    );
    // Next deadline is the 45s dead-man TTL refresh at t = 55s (earlier than 60s min-hold at 70s).
    assert_eq!(defense.next_deadline(), Some(secs(55)));
    assert_eq!(
        defense.step(secs(55), DefenseEvent::Tick),
        [DefenseAction::SetFloodPort {
            local_port: 51_822,
            ttl: Duration::from_secs(120),
        }]
    );
    // After refresh at 55s, next deadline is min_hold at 70s (earlier than next refresh at 100s).
    assert_eq!(defense.next_deadline(), Some(secs(70)));
    assert_eq!(defense.step(secs(70), DefenseEvent::Tick), []);
    // Now in Cooldown until 70s + 30s = 100s (tie with refresh at 100s; clears cleanly).
    assert_eq!(defense.next_deadline(), Some(secs(100)));
    assert_eq!(
        defense.step(secs(100), DefenseEvent::Tick),
        [DefenseAction::ClearFloodPort { local_port: 51_822 }]
    );
    assert_eq!(defense.next_deadline(), None);
}

#[test]
fn ipv6_slash64_escalation_respects_30s_window() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let neighbor = ip("2001:db8:cafe:2::50");

    // 4 distinct /128 offenders spaced 15s apart (span 45s > 30s window) never escalate to /64.
    for i in 0_u16..4 {
        let addr = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0002, 0, 0, 0, i + 1);
        let t = secs(u64::from(i) * 15);
        let out = defense.step(
            t,
            DefenseEvent::Reject {
                src_ip: IpAddr::V6(addr),
                src_port: 5000,
                local_port: 51_822,
                reason: RejectReason::UnknownPeer,
                count: 3,
            },
        );
        assert_eq!(
            out,
            [DefenseAction::InstallBan {
                key: BanKey::V6(addr),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::QuinnCrypto,
            }]
        );
        assert!(!defense.is_banned(neighbor, t));
    }
    assert_eq!(defense.snapshot(secs(45)).active_bans_v6_net, 0);
}

#[test]
fn sustained_flood_next_deadline_never_busy_spins_and_zero_quiet_clears_without_refresh() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));

    // Arm Flood Mode at t = 0s (min_hold = 60s, refresh = 45s).
    assert_eq!(
        defense.step(secs(0), kernel_drops(51_821, 600)),
        [DefenseAction::SetFloodPort {
            local_port: 51_821,
            ttl: Duration::from_secs(120),
        }]
    );
    assert_eq!(defense.next_deadline(), Some(secs(45)));

    // Sustained flood past refresh (45s) and past min_hold (60s): next_deadline MUST stay > now.
    assert_eq!(
        defense.step(secs(45), kernel_drops(51_821, 5000)),
        [DefenseAction::SetFloodPort {
            local_port: 51_821,
            ttl: Duration::from_secs(120),
        }]
    );
    assert_eq!(defense.next_deadline(), Some(secs(60)));
    assert_eq!(defense.step(secs(60), kernel_drops(51_821, 5000)), []);
    assert_eq!(defense.next_deadline(), Some(secs(90)));
    assert_eq!(defense.step(secs(70), DefenseEvent::Tick), []);
    assert!(defense.next_deadline().is_none_or(|d| d > secs(70)));

    // Enter Cooldown at t = 75s, snap back to Armed at t = 80s: next_deadline MUST still be > 80s.
    defense.step(secs(75), kernel_drops(51_821, 0));
    assert_eq!(
        defense
            .snapshot(secs(75))
            .port_flood_states
            .first()
            .map(|s| s.phase),
        Some(FloodPhase::Cooldown)
    );
    defense.step(secs(80), kernel_drops(51_821, 500));
    assert_eq!(
        defense
            .snapshot(secs(80))
            .port_flood_states
            .first()
            .map(|s| s.phase),
        Some(FloodPhase::Armed)
    );
    assert_eq!(defense.next_deadline(), Some(secs(90)));
    assert_eq!(defense.step(secs(80), DefenseEvent::Tick), []);
    assert!(defense.next_deadline().is_none_or(|d| d > secs(80)));

    // With flood_exit_quiet == 0, disarming on a refresh boundary emits ONLY ClearFloodPort.
    let mut zq_cfg = DefenseConfig::linux_server();
    zq_cfg.flood_min_hold = Duration::from_secs(45);
    zq_cfg.flood_refresh_interval = Duration::from_secs(45);
    zq_cfg.flood_exit_quiet = Duration::ZERO;
    let mut zq = UdpDefense::new(zq_cfg, secs(0));
    zq.step(secs(0), kernel_drops(51_822, 600));
    assert_eq!(
        zq.step(secs(45), DefenseEvent::Tick),
        [DefenseAction::ClearFloodPort { local_port: 51_822 }]
    );
    assert_eq!(zq.next_deadline(), None);
}

#[test]
fn ipv6_slash64_fold_at_full_ban_capacity_never_evicts_unrelated_ban() {
    let mut cfg = DefenseConfig::linux_server();
    cfg.max_active_bans = 4;
    cfg.flood_enter_sources = 1000;
    let mut defense = UdpDefense::new(cfg, secs(0));

    // Slot 1: unrelated active IPv4 ban.
    let unrelated = ip("203.0.113.1");
    defense.step(secs(0), reject(unrelated, 51_822, RejectReason::UnknownPeer, 3));
    assert!(defense.is_banned(unrelated, secs(0)));

    // Slots 2..=4: three /128 offenders inside 2001:db8:cafe:3::/64 (exact capacity = 4).
    for iid in 1_u16..=3 {
        let addr = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0003, 0, 0, 0, iid);
        defense.step(
            secs(u64::from(iid)),
            reject(IpAddr::V6(addr), 51_822, RejectReason::UnknownPeer, 3),
        );
    }
    assert_eq!(defense.snapshot(secs(3)).active_bans.len(), 4);

    // 4th /128 folds the 3 /128 entries BEFORE inserting /64 -> zero spurious eviction!
    let fourth = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0003, 0, 0, 0, 4);
    let prefix = ipv6_net64(fourth);
    let actions = defense.step(
        secs(4),
        reject(IpAddr::V6(fourth), 51_822, RejectReason::UnknownPeer, 3),
    );
    assert_eq!(
        actions,
        [
            DefenseAction::InstallBan {
                key: BanKey::V6Net(prefix),
                ttl: Duration::from_secs(60),
                origin: BanOrigin::QuinnCrypto,
            },
            DefenseAction::RemoveBan {
                key: BanKey::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0003, 0, 0, 0, 1)),
            },
            DefenseAction::RemoveBan {
                key: BanKey::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0003, 0, 0, 0, 2)),
            },
            DefenseAction::RemoveBan {
                key: BanKey::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0003, 0, 0, 0, 3)),
            },
        ]
    );
    let snap = defense.snapshot(secs(4));
    assert_eq!(snap.counters.bans_evicted, 0);
    assert!(defense.is_banned(unrelated, secs(4)));
    assert_eq!(snap.active_bans_v4, 1);
    assert_eq!(snap.active_bans_v6, 0);
    assert_eq!(snap.active_bans_v6_net, 1);
}

#[test]
fn manual_ban_rejects_ipv6_slash64_containing_known_peer() {
    let mut defense = UdpDefense::new(DefenseConfig::linux_server(), secs(0));
    let peer_ep = ep("[2001:db8:cafe:7::42]:51822");
    defense.step(
        secs(1),
        DefenseEvent::PeerAuthenticated {
            endpoint: peer_ep,
            local_port: 51_822,
        },
    );

    // Manual /64 ban covering an authenticated peer's /64 must be rejected to prevent self-DoS.
    let net_key = BanKey::v6_net(v6("2001:db8:cafe:7::9999"));
    let rejected = defense.step(
        secs(2),
        DefenseEvent::ManualBan {
            key: net_key,
            ttl: Duration::from_secs(300),
        },
    );
    assert_eq!(rejected, []);
    assert!(!defense.is_banned(peer_ep.ip(), secs(2)));
    assert!(!defense.is_banned(ip("2001:db8:cafe:7::9999"), secs(2)));
    assert_eq!(defense.snapshot(secs(2)).counters.manual_bans_rejected, 1);

    // Once the peer is revoked, manual /64 ban on that prefix is accepted normally.
    defense.step(
        secs(3),
        DefenseEvent::PeerRevoked {
            endpoints: vec![peer_ep],
        },
    );
    let installed = defense.step(
        secs(4),
        DefenseEvent::ManualBan {
            key: net_key,
            ttl: Duration::from_secs(300),
        },
    );
    assert_eq!(
        installed,
        [DefenseAction::InstallBan {
            key: BanKey::V6Net(v6("2001:db8:cafe:7::")),
            ttl: Duration::from_secs(300),
            origin: BanOrigin::Manual,
        }]
    );
    assert!(defense.is_banned(ip("2001:db8:cafe:7::9999"), secs(4)));
}

#[derive(Debug, Clone)]
enum PropOp {
    Tick(u64),
    Reject {
        ip: IpAddr,
        port: u16,
        reason_idx: u8,
        count: u32,
    },
    KernelAutoban {
        ip: IpAddr,
        port: u16,
    },
    KernelCounters {
        port: u16,
        drops: u64,
    },
    PeerAuth(SocketAddr),
    PeerRevoke(SocketAddr),
    Probe(SocketAddr),
    ProbeFail(SocketAddr),
    ManualBan {
        ip: IpAddr,
        ttl_s: u64,
    },
    ManualUnban(IpAddr),
    ShedMemory,
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        // Public documentation IPv4 pool
        (1_u8..=32).prop_map(|last| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))),
        // Allowlisted mesh4 & loopback IPv4
        Just(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 5))),
        Just(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Just(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        // Public documentation IPv6 pool across 2 /64s
        (1_u16..=2, 1_u16..=8).prop_map(|(net_id, host)| IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xcafe, net_id, 0, 0, 0, host
        ))),
        // Allowlisted IPv6
        Just(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Just(IpAddr::V6(Ipv6Addr::new(0xfd5e, 0x1c2b, 0x3a49, 0, 0, 0, 0, 1))),
    ]
}

fn arb_port() -> impl Strategy<Value = u16> {
    prop_oneof![Just(51_820), Just(51_821), Just(51_822), Just(51_823)]
}

fn arb_op() -> impl Strategy<Value = PropOp> {
    prop_oneof![
        (0_u64..=40).prop_map(PropOp::Tick),
        (arb_ip(), arb_port(), 0_u8..7, 0_u32..40).prop_map(|(ip, port, reason_idx, count)| {
            PropOp::Reject {
                ip,
                port,
                reason_idx,
                count,
            }
        }),
        (arb_ip(), arb_port()).prop_map(|(ip, port)| PropOp::KernelAutoban { ip, port }),
        (arb_port(), 0_u64..1000).prop_map(|(port, drops)| PropOp::KernelCounters { port, drops }),
        (arb_ip(), 40_000_u16..40_004).prop_map(|(ip, port)| PropOp::PeerAuth(SocketAddr::new(ip, port))),
        (arb_ip(), 40_000_u16..40_004).prop_map(|(ip, port)| PropOp::PeerRevoke(SocketAddr::new(ip, port))),
        (arb_ip(), 40_000_u16..40_004).prop_map(|(ip, port)| PropOp::Probe(SocketAddr::new(ip, port))),
        (arb_ip(), 40_000_u16..40_004).prop_map(|(ip, port)| PropOp::ProbeFail(SocketAddr::new(ip, port))),
        (arb_ip(), 0_u64..100_000).prop_map(|(ip, ttl_s)| PropOp::ManualBan { ip, ttl_s }),
        arb_ip().prop_map(PropOp::ManualUnban),
        Just(PropOp::ShedMemory),
    ]
}

fn reason_from_idx(idx: u8) -> RejectReason {
    match idx % 7 {
        0 => RejectReason::SizeViolation,
        1 => RejectReason::BadStealthTag,
        2 => RejectReason::Replay,
        3 => RejectReason::MalformedInitial,
        4 => RejectReason::UnknownPeer,
        5 => RejectReason::KernelAutoBan,
        _ => RejectReason::KernelGlobalCap,
    }
}

fn make_prop_config() -> DefenseConfig {
    let mut cfg = DefenseConfig::mobile();
    cfg.max_tracked_sources = 16;
    cfg.max_active_bans = 12;
    cfg.max_known_peers = 8;
    cfg.allowlist = vec![net("100.80.7.0/24"), net("fd5e:1c2b:3a49::/48")];
    cfg
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn arbitrary_sequences_stay_bounded_deterministic_and_never_ban_protected_ips(
        ops in prop::collection::vec(arb_op(), 0..200),
    ) {
        let mut d1 = UdpDefense::new(make_prop_config(), secs(0));
        let mut d2 = UdpDefense::new(make_prop_config(), secs(0));
        let mut now_s = 0_u64;
        let mut seen_ips = BTreeSet::new();

        for op in ops {
            let event = match op {
                PropOp::Tick(dt) => {
                    now_s = now_s.saturating_add(dt);
                    DefenseEvent::Tick
                }
                PropOp::Reject { ip, port, reason_idx, count } => {
                    seen_ips.insert(ip);
                    DefenseEvent::Reject {
                        src_ip: ip,
                        src_port: 50_000,
                        local_port: port,
                        reason: reason_from_idx(reason_idx),
                        count,
                    }
                }
                PropOp::KernelAutoban { ip, port } => {
                    seen_ips.insert(ip);
                    DefenseEvent::KernelAutoban {
                        key: BanKey::from_ip(ip),
                        local_port: port,
                    }
                }
                PropOp::KernelCounters { port, drops } => DefenseEvent::KernelCounters {
                    port_flood_drops: vec![(port, drops)],
                },
                PropOp::PeerAuth(addr) => {
                    seen_ips.insert(addr.ip());
                    DefenseEvent::PeerAuthenticated {
                        endpoint: addr,
                        local_port: 51_822,
                    }
                }
                PropOp::PeerRevoke(addr) => DefenseEvent::PeerRevoked {
                    endpoints: vec![addr],
                },
                PropOp::Probe(addr) => {
                    seen_ips.insert(addr.ip());
                    DefenseEvent::ProbeCandidates {
                        endpoints: vec![addr],
                    }
                }
                PropOp::ProbeFail(addr) => DefenseEvent::ProbeCandidatesFailed {
                    endpoints: vec![addr],
                },
                PropOp::ManualBan { ip, ttl_s } => {
                    seen_ips.insert(ip);
                    DefenseEvent::ManualBan {
                        key: BanKey::from_ip(ip),
                        ttl: Duration::from_secs(ttl_s),
                    }
                }
                PropOp::ManualUnban(ip) => DefenseEvent::ManualUnban {
                    key: BanKey::from_ip(ip),
                },
                PropOp::ShedMemory => DefenseEvent::ShedMemory,
            };

            let now = secs(now_s);
            let is_tick = matches!(event, DefenseEvent::Tick);
            let a1 = d1.step(now, event.clone());
            let a2 = d2.step(now, event);

            // Strict determinism across independent runs.
            prop_assert_eq!(&a1, &a2);
            prop_assert_eq!(d1.next_deadline(), d2.next_deadline());
            if is_tick {
                prop_assert!(
                    d1.next_deadline().is_none_or(|deadline| deadline > now),
                    "busy-spin deadline {:?} <= now {}",
                    d1.next_deadline(),
                    now
                );
            }

            // Never emit InstallBan for any allowlisted or currently known-peer host IP.
            for action in &a1 {
                if let DefenseAction::InstallBan { key, .. } = action {
                    match *key {
                        BanKey::V4(addr) => {
                            let host = IpAddr::V4(addr);
                            prop_assert!(!d1.is_allowlisted(host), "banned allowlisted {host}");
                            prop_assert!(!d1.is_known_peer_ip(host, now), "banned known peer {host}");
                        }
                        BanKey::V6(addr) => {
                            let host = IpAddr::V6(addr);
                            prop_assert!(!d1.is_allowlisted(host), "banned allowlisted {host}");
                            prop_assert!(!d1.is_known_peer_ip(host, now), "banned known peer {host}");
                        }
                        BanKey::V6Net(prefix) => {
                            prop_assert_eq!(prefix, ipv6_net64(prefix));
                        }
                    }
                }
            }

            // Hard memory ceilings hold at every step.
            let snap = d1.snapshot(now);
            prop_assert_eq!(&snap, &d2.snapshot(now));
            prop_assert!(snap.tracked_sources <= 16, "tracked={}", snap.tracked_sources);
            prop_assert!(
                snap.active_bans_v4 + snap.active_bans_v6 + snap.active_bans_v6_net <= 12,
                "bans={}",
                snap.active_bans.len()
            );

            // Allowlisted and known-peer IPs are NEVER reported as banned.
            for &ip in &seen_ips {
                if d1.is_allowlisted(ip) || d1.is_known_peer_ip(ip, now) {
                    prop_assert!(!d1.is_banned(ip, now), "protected ip {ip} reported banned");
                }
            }
        }
    }
}
