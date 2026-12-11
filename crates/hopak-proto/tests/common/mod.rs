//! Strategies and helpers shared by the integration tests.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hopak_proto::wire;
use hopak_proto::wire::envelope::Msg;
use hopak_proto::{Candidate, CandidateClass, InBand, RosterHash, Serial, WallTime};
use proptest::collection::vec;
use proptest::prelude::*;

/// Arbitrary bytes, up to `max` of them.
pub(crate) fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..=max)
}

/// Arbitrary text, up to `max` characters.
pub(crate) fn text(max: usize) -> impl Strategy<Value = String> {
    vec(any::<char>(), 0..=max).prop_map(String::from_iter)
}

/// Up to `max` arbitrary texts of up to 12 characters.
fn texts(max: usize) -> impl Strategy<Value = Vec<String>> {
    vec(text(12), 0..=max)
}

/// `len` bytes from a xorshift generator. Large hostile inputs come from a seed, because a strategy that
/// draws each byte on its own is far too slow at 256 KiB.
pub(crate) fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let words = std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()
    });
    words.flatten().take(len).collect()
}

/// A `Signed` with arbitrary fields and a payload of up to `max_payload` bytes.
pub(crate) fn signed(max_payload: usize) -> impl Strategy<Value = wire::Signed> {
    (
        any::<u32>(),
        bytes(max_payload),
        bytes(12),
        any::<u32>(),
        bytes(72),
    )
        .prop_map(|(kind, payload, key_id, alg, sig)| wire::Signed {
            kind,
            payload,
            key_id,
            alg,
            sig,
        })
}

fn params() -> impl Strategy<Value = wire::Params> {
    (text(18), any::<u32>(), text(16), any::<[u32; 7]>()).prop_map(|(mesh4, mtu, dns_suffix, numbers)| {
        let [
            min_cap,
            freshness_mode,
            freshness_ttl_s,
            freshness_quorum,
            pq_mode,
            control_port,
            sync_port,
        ] = numbers;
        wire::Params {
            mesh4,
            mtu,
            dns_suffix,
            min_cap,
            freshness_mode,
            freshness_ttl_s,
            freshness_quorum,
            pq_mode,
            control_port,
            sync_port,
        }
    })
}

fn member() -> impl Strategy<Value = wire::Member> {
    (
        any::<u32>(),
        text(12),
        bytes(40),
        texts(3),
        any::<u32>(),
        texts(3),
        any::<u64>(),
        text(24),
    )
        .prop_map(
            |(node_id, name, identity_pub, tags, roles, static_endpoints, min_record_seq, spoke_endpoint)| {
                wire::Member {
                    node_id,
                    name,
                    identity_pub,
                    tags,
                    roles,
                    static_endpoints,
                    min_record_seq,
                    spoke_endpoint,
                    allowed_exits: Vec::new(),
                }
            },
        )
}

fn spoke() -> impl Strategy<Value = wire::Spoke> {
    (
        any::<u32>(),
        text(12),
        bytes(40),
        any::<u32>(),
        texts(3),
        bytes(40),
        any::<u64>(),
        any::<u32>(),
        any::<bool>(),
        bytes(40),
    )
        .prop_map(
            |(
                node_id,
                name,
                wg_pub,
                gateway,
                tags,
                psk_commit,
                not_after,
                renewals,
                exit,
                quic_spki_commit,
            )| {
                wire::Spoke {
                    node_id,
                    name,
                    wg_pub,
                    gateway,
                    tags,
                    psk_commit,
                    not_after,
                    renewals,
                    exit,
                    quic_spki_commit,
                }
            },
        )
}

fn invite() -> impl Strategy<Value = wire::Invite> {
    (
        any::<u32>(),
        text(12),
        bytes(40),
        bytes(40),
        texts(3),
        any::<u32>(),
        any::<u64>(),
        text(24),
        bytes(40),
    )
        .prop_map(
            |(
                node_id,
                name,
                cred_pub,
                invite_wg_pub,
                tags,
                roles,
                not_after,
                dial_endpoint,
                quic_spki_commit,
            )| wire::Invite {
                node_id,
                name,
                cred_pub,
                invite_wg_pub,
                tags,
                roles,
                not_after,
                dial_endpoint,
                quic_spki_commit,
            },
        )
}

/// A `Roster` with arbitrary fields. Nothing in it is meant to be valid: the codec does not judge.
pub(crate) fn roster() -> impl Strategy<Value = wire::Roster> {
    let scalars = (
        any::<u32>(),
        bytes(40),
        any::<u64>(),
        any::<u64>(),
        text(40),
        text(12),
    );
    let lists = (
        vec(bytes(40), 0..3),
        proptest::option::of(params()),
        vec(member(), 0..4),
        vec(spoke(), 0..3),
        vec(invite(), 0..3),
        vec(any::<u32>(), 0..6),
    );
    (scalars, lists).prop_map(|(scalars, lists)| {
        let (format, mesh_id, serial, issued_at, policy_toml, writer) = scalars;
        let (authorities, params, members, spokes, invites, tombstones) = lists;
        wire::Roster {
            format,
            mesh_id,
            serial,
            issued_at,
            authorities,
            params,
            members,
            spokes,
            invites,
            tombstones,
            policy_toml,
            writer,
        }
    })
}

/// A `NodeRecord` with arbitrary fields.
pub(crate) fn node_record() -> impl Strategy<Value = wire::NodeRecord> {
    let keys = (bytes(40), bytes(40), bytes(40), bytes(40), bytes(40), bytes(40));
    let numbers = (any::<[u32; 5]>(), any::<[u64; 4]>());
    (keys, numbers, texts(8)).prop_map(|(keys, numbers, local_endpoints)| {
        let (mesh_id, wg_pub, gw_pub, next_wg_pub, quic_spki_commit, gw_quic_spki_commit) = keys;
        let ([node_id, wg_port, gw_port, cap, features], [seq, issued_at, not_after, key_issued_at]) =
            numbers;
        wire::NodeRecord {
            mesh_id,
            node_id,
            seq,
            wg_pub,
            gw_pub,
            wg_port,
            gw_port,
            cap,
            features,
            local_endpoints,
            issued_at,
            not_after,
            next_wg_pub,
            key_issued_at,
            quic_spki_commit,
            gw_quic_spki_commit,
        }
    })
}

/// A `Redemption` with arbitrary fields.
pub(crate) fn redemption() -> impl Strategy<Value = wire::Redemption> {
    (bytes(40), any::<u32>(), bytes(40), any::<u64>()).prop_map(|(mesh_id, node_id, identity_pub, time)| {
        wire::Redemption {
            mesh_id,
            node_id,
            identity_pub,
            time,
        }
    })
}

/// A `FreshnessStmt` with arbitrary fields.
pub(crate) fn freshness() -> impl Strategy<Value = wire::FreshnessStmt> {
    (bytes(40), any::<u64>(), bytes(40), any::<u64>(), any::<u64>()).prop_map(
        |(mesh_id, serial, roster_hash, time, crl_number)| wire::FreshnessStmt {
            mesh_id,
            serial,
            roster_hash,
            time,
            crl_number,
        },
    )
}

fn token_endpoint() -> impl Strategy<Value = wire::token::Endpoint> {
    (any::<u32>(), text(24)).prop_map(|(class, endpoint)| wire::token::Endpoint { class, endpoint })
}

/// A `Token` with arbitrary fields.
pub(crate) fn token() -> impl Strategy<Value = wire::Token> {
    let introducer = (any::<u32>(), bytes(40), vec(token_endpoint(), 0..4), bytes(40)).prop_map(
        |(node_id, wg_pub, endpoints, quic_spki_commit)| wire::token::Introducer {
            node_id,
            wg_pub,
            endpoints,
            quic_spki_commit,
        },
    );
    let coordinator =
        (any::<u32>(), bytes(40)).prop_map(|(node_id, wg_pub)| wire::token::Coordinator { node_id, wg_pub });
    let scalars = (
        bytes(40),
        bytes(40),
        any::<u64>(),
        bytes(40),
        any::<u32>(),
        bytes(40),
        any::<u64>(),
        any::<bool>(),
    );
    (
        scalars,
        proptest::option::of(introducer),
        proptest::option::of(coordinator),
    )
        .prop_map(|(scalars, introducer, coordinator)| {
            let (
                mesh_id,
                authority_pub,
                roster_serial,
                roster_hash,
                node_id,
                invite_seed,
                not_after,
                dial_out,
            ) = scalars;
            wire::Token {
                mesh_id,
                authority_pub,
                roster_serial,
                roster_hash,
                introducer,
                coordinator,
                node_id,
                invite_seed,
                not_after,
                dial_out,
                authority_pub_sha384: Vec::new(),
            }
        })
}

fn heads() -> impl Strategy<Value = wire::Heads> {
    let record = (any::<u32>(), any::<u64>()).prop_map(|(node_id, seq)| wire::RecordHead { node_id, seq });
    (any::<u64>(), bytes(40), vec(record, 0..5), any::<u64>()).prop_map(
        |(roster_serial, roster_hash, record_seqs, crl_number)| wire::Heads {
            roster_serial,
            roster_hash,
            record_seqs,
            crl_number,
        },
    )
}

fn update() -> impl Strategy<Value = wire::Update> {
    let presence = vec(any::<u32>(), 0..6).prop_map(|online| wire::Presence { online });
    let lists = (
        vec(signed(60), 0..3),
        vec(signed(60), 0..4),
        vec(signed(60), 0..3),
        vec(signed(60), 0..2),
    );
    (lists, proptest::option::of(presence), any::<u64>()).prop_map(|(lists, presence, server_time)| {
        let (roster_path, records, freshness, crls) = lists;
        wire::Update {
            roster_path,
            records,
            freshness,
            presence,
            server_time,
            crls,
        }
    })
}

/// Any message of a control or sync stream, with arbitrary fields.
pub(crate) fn message() -> impl Strategy<Value = Msg> {
    let hello = (
        any::<u32>(),
        bytes(40),
        any::<u32>(),
        proptest::option::of(heads()),
        bytes(40),
    )
        .prop_map(|(cap, mesh_id, node_id, heads, nonce_c)| {
            Msg::Hello(wire::Hello {
                cap,
                mesh_id,
                node_id,
                heads,
                nonce_c,
            })
        });
    let challenge =
        (bytes(40), any::<u64>(), proptest::option::of(heads())).prop_map(|(nonce_s, server_time, heads)| {
            Msg::Challenge(wire::Challenge {
                nonce_s,
                server_time,
                heads,
            })
        });
    let auth = bytes(72).prop_map(|sig| Msg::Auth(wire::Auth { sig }));
    let enrol = (proptest::option::of(signed(60)), proptest::option::of(signed(60)))
        .prop_map(|(redemption, record)| Msg::Enrol(wire::Enrol { redemption, record }));
    let publish = proptest::option::of(signed(60))
        .prop_map(|record| Msg::PublishRecord(wire::PublishRecord { record }));
    let submit =
        proptest::option::of(signed(60)).prop_map(|roster| Msg::SubmitRoster(wire::SubmitRoster { roster }));
    let stored = prop_oneof![
        any::<u64>().prop_map(wire::ack::Stored::RosterSerial),
        (any::<u32>(), any::<u64>())
            .prop_map(|(node_id, seq)| wire::ack::Stored::Record(wire::RecordHead { node_id, seq })),
    ];
    let ack = proptest::option::of(stored).prop_map(|stored| Msg::Ack(wire::Ack { stored }));
    let conflict =
        proptest::option::of(signed(60)).prop_map(|roster| Msg::Conflict(wire::Conflict { roster }));
    let notice = (any::<u32>(), any::<u32>(), text(40)).prop_map(|(code, retry_after_s, text)| {
        Msg::Notice(wire::Notice {
            code,
            retry_after_s,
            text,
        })
    });
    prop_oneof![
        hello,
        challenge,
        auth,
        update().prop_map(Msg::Update),
        enrol,
        publish,
        submit,
        ack,
        conflict,
        Just(Msg::Ping(wire::Ping {})),
        Just(Msg::Pong(wire::Pong {})),
        notice,
        Just(Msg::ControlListener(wire::ControlListener {})),
    ]
}

/// An address that may travel in a datagram: IPv4, or IPv6 that is not IPv4-mapped.
pub(crate) fn socket_addr() -> impl Strategy<Value = SocketAddr> {
    let v4 = any::<[u8; 4]>().prop_map(IpAddr::from);
    let v6 = any::<[u8; 16]>()
        .prop_map(Ipv6Addr::from)
        .prop_filter("IPv4-mapped addresses do not travel", |ip| {
            ip.to_ipv4_mapped().is_none()
        })
        .prop_map(IpAddr::V6);
    (prop_oneof![v4, v6], any::<u16>()).prop_map(|(ip, port)| SocketAddr::new(ip, port))
}

/// A candidate of any class.
pub(crate) fn candidate() -> impl Strategy<Value = Candidate> {
    let class = (1_u32..=5).prop_map(|number| CandidateClass::try_from(number).expect("1 to 5 are classes"));
    (class, socket_addr()).prop_map(|(class, addr)| Candidate { class, addr })
}

/// Any in-band message that the codec can carry.
pub(crate) fn in_band() -> impl Strategy<Value = InBand> {
    let candidates = || vec(candidate(), 0..=8);
    prop_oneof![
        (any::<u64>(), any::<u64>(), any::<u32>()).prop_map(|(txid, round, step)| InBand::Probe {
            txid,
            round,
            step
        }),
        (any::<u64>(), proptest::option::of(socket_addr()))
            .prop_map(|(txid, observed)| InBand::ProbeAck { txid, observed }),
        (any::<u64>(), any::<u64>(), candidates()).prop_map(|(offer_id, epoch, candidates)| {
            InBand::PathOffer {
                offer_id,
                epoch,
                candidates,
            }
        }),
        (any::<u64>(), any::<u64>(), candidates(), any::<bool>()).prop_map(
            |(offer_id, epoch, candidates, declined)| InBand::PathAnswer {
                offer_id,
                epoch,
                candidates,
                declined
            }
        ),
        (any::<u64>(), any::<[u8; 32]>(), any::<u64>(), any::<u64>()).prop_map(
            |(serial, hash, fresh_time, crl_number)| InBand::Head {
                serial: Serial::from(serial),
                roster_hash: RosterHash::from_bytes(hash),
                fresh_time: WallTime::from(fresh_time),
                crl_number: hopak_proto::CrlNumber::from(crl_number),
            },
        ),
        any::<u64>().prop_map(|txid| InBand::Commit { txid }),
        any::<u64>().prop_map(|txid| InBand::CommitAck { txid }),
    ]
}

/// The mesh id of the fixtures below.
pub(crate) const MESH: [u8; 32] = [0x07; 32];

/// A signature public key in its wire form: the Ed25519 type byte, then 32 bytes of `fill`. A made-up
/// key; no validator checks that it is a curve point.
pub(crate) fn sig_key(fill: u8) -> Vec<u8> {
    [vec![1], vec![fill; 32]].concat()
}

/// The policy text that `init` writes, with the example test of DESIGN.md section 8.1.
pub(crate) const POLICY: &str = r#"version = 1

[[allow]]
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]
src   = ["kind:spoke"]
dst   = ["*"]
ports = ["*"]

[[test]]
src   = "phone-stock"
allow = ["box2:tcp/22"]
"#;

/// The base case of the roster tests: a roster that keeps every rule of DESIGN.md section 13.2 and uses
/// every kind of entry. It is shape 2 of section 1.5: a VPS relay and gateway listed before the home hub,
/// one ordinary node, two spokes, two open invites and two tombstones.
///
/// | List | Position | Node id | Name | Notes |
/// |---|---|---|---|---|
/// | members | 0 | 2 | `vps` | relay and gateway, tag `infra` |
/// | members | 1 | 1 | `hub` | all four roles |
/// | members | 2 | 3 | `box2` | no role, tags `server` and `linux` |
/// | spokes | 0 | 20 | `phone-stock` | gateway 1, lapses |
/// | spokes | 1 | 21 | `tablet-stock` | gateway 2, never lapses |
/// | invites | 0 | 4 | `laptop` | |
/// | invites | 1 | 5 | `vps2` | relay, dial-out |
/// | tombstones | 0, 1 | 7, 9 | | |
pub(crate) fn base_roster() -> wire::Roster {
    wire::Roster {
        format: 1,
        mesh_id: MESH.to_vec(),
        serial: 12,
        issued_at: 1_800_000_000,
        authorities: vec![sig_key(0xA1), sig_key(0xA2)],
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 1_209_600,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![
            wire::Member {
                node_id: 2,
                name: "vps".into(),
                identity_pub: sig_key(0xB2),
                tags: vec!["infra".into()],
                roles: 6,
                static_endpoints: vec!["vps.example.net:51821".into(), "203.0.113.7:51821".into()],
                min_record_seq: 0,
                spoke_endpoint: "vps.example.net:51820".into(),
                allowed_exits: Vec::new(),
            },
            wire::Member {
                node_id: 1,
                name: "hub".into(),
                identity_pub: sig_key(0xB1),
                tags: Vec::new(),
                roles: 15,
                static_endpoints: vec!["home.example.net:51821".into()],
                min_record_seq: 1_799_000_000,
                spoke_endpoint: "home.example.net:51820".into(),
                allowed_exits: Vec::new(),
            },
            wire::Member {
                node_id: 3,
                name: "box2".into(),
                identity_pub: sig_key(0xB3),
                tags: vec!["server".into(), "linux".into()],
                ..Default::default()
            },
        ],
        spokes: vec![
            wire::Spoke {
                node_id: 20,
                name: "phone-stock".into(),
                wg_pub: vec![0xC1; 32],
                gateway: 1,
                tags: vec!["spoke".into()],
                psk_commit: vec![0xD1; 32],
                not_after: 1_815_552_000,
                renewals: 2,
                ..wire::Spoke::default()
            },
            wire::Spoke {
                node_id: 21,
                name: "tablet-stock".into(),
                wg_pub: vec![0xC2; 32],
                gateway: 2,
                tags: vec!["spoke".into()],
                psk_commit: vec![0xD2; 32],
                ..wire::Spoke::default()
            },
        ],
        invites: vec![
            wire::Invite {
                node_id: 4,
                name: "laptop".into(),
                cred_pub: sig_key(0xE1),
                invite_wg_pub: vec![0xF1; 32],
                tags: vec!["server".into()],
                roles: 0,
                not_after: 1_800_000_900,
                dial_endpoint: String::new(),
                quic_spki_commit: Vec::new(),
            },
            wire::Invite {
                node_id: 5,
                name: "vps2".into(),
                cred_pub: sig_key(0xE2),
                invite_wg_pub: vec![0xF2; 32],
                tags: vec!["infra".into()],
                roles: 2,
                not_after: 1_800_000_900,
                dial_endpoint: "[2001:db8::5]:51821".into(),
                quic_spki_commit: Vec::new(),
            },
        ],
        tombstones: vec![7, 9],
        policy_toml: POLICY.into(),
        writer: "hopak 0.1.0".into(),
    }
}

/// The base case of the node record tests: the record of the hub of [`base_roster`], a gateway that has
/// announced its next mesh key.
pub(crate) fn base_record() -> wire::NodeRecord {
    wire::NodeRecord {
        mesh_id: MESH.to_vec(),
        node_id: 1,
        seq: 1_800_000_000,
        wg_pub: vec![0x51; 32],
        gw_pub: vec![0x52; 32],
        wg_port: 51_821,
        gw_port: 51_820,
        cap: 1,
        features: 0,
        local_endpoints: vec!["192.0.2.10:51821".into(), "[2001:db8::10]:51821".into()],
        issued_at: 1_800_000_000,
        not_after: 1_807_776_000,
        next_wg_pub: vec![0x53; 32],
        key_issued_at: 0,
        quic_spki_commit: Vec::new(),
        gw_quic_spki_commit: Vec::new(),
    }
}

/// The base case of the redemption tests: the invite `laptop` of [`base_roster`], redeemed.
pub(crate) fn base_redemption() -> wire::Redemption {
    wire::Redemption {
        mesh_id: MESH.to_vec(),
        node_id: 4,
        identity_pub: sig_key(0xB4),
        time: 1_800_000_300,
    }
}

/// The base case of the freshness statement tests: a statement about a roster with the serial of
/// [`base_roster`].
pub(crate) fn base_freshness() -> wire::FreshnessStmt {
    wire::FreshnessStmt {
        mesh_id: MESH.to_vec(),
        serial: 12,
        roster_hash: vec![0x33; 32],
        time: 1_800_003_600,
        crl_number: 0,
    }
}
