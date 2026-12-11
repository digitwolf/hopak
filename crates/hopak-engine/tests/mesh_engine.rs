//! Integration tests for `hopak-engine`: enrolment state machine, userspace L3/L4 packet filter
//! enforcement (allow-only + reply-stateful + pin precedence + infra isolation), in-tunnel Mesh DNS
//! responder, roster revocation cutting peers immediately, and network change / sleep / wake lifecycle.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "integration tests assert directly on structured fixture state"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use hopak_core::path::{LocalAddr, LocalNet, SiteKey};
use hopak_core::{DeviceId, Mono, Seed};
use hopak_engine::{
    DropReason, EngineConfig, EngineError, EngineState, EnrolPhase, FilterDecision, JoinTokenSummary,
    MAX_FLOWS, MemberKeys, MemoryBackend, MeshEngine, OutboundDecision, PacketFilter,
};
use hopak_policy::Policy;
use hopak_proto::signed::encode_payload;
use hopak_proto::token;
use hopak_proto::{
    AddressPlan, MeshId, NodeId, NodeRecord, Roles, Roster, WallTime, WgPublicKey, inband, wire,
};
use hopak_trust::{
    Anchor, AuthoritySecretKey, EnrolFingerprint, IdentitySecretKey, InviteSeed, Signed, TrustState,
    WgSecretKey, roster_hash,
};

const T0: u64 = 1_800_000_000;
const TTL: u64 = 30 * 24 * 3600;

const fn secs(s: u64) -> Mono {
    Mono::from_millis(s * 1_000)
}

/// Polls a [`MemoryBackend`]-backed future synchronously without OS epoll/threads so the entire suite
/// runs cleanly under Miri as well as native targets.
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let pinned = pin!(fut);
    match pinned.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("MemoryBackend futures must resolve immediately"),
    }
}

struct MeshFixture {
    mesh: MeshId,
    authority: AuthoritySecretKey,
    hub_id: IdentitySecretKey,
    hub_wg: WgSecretKey,
    peer_id: IdentitySecretKey,
    peer_wg: WgSecretKey,
    me_id: IdentitySecretKey,
    me_wg: WgSecretKey,
}

impl MeshFixture {
    fn new() -> Self {
        Self {
            mesh: MeshId::from_bytes([0x42; 32]),
            authority: AuthoritySecretKey::from_bytes(&[0xA1; 32]),
            hub_id: IdentitySecretKey::from_bytes(&[0xB1; 32]),
            hub_wg: WgSecretKey::from_bytes(&[0x51; 32]),
            peer_id: IdentitySecretKey::from_bytes(&[0xB2; 32]),
            peer_wg: WgSecretKey::from_bytes(&[0x52; 32]),
            me_id: IdentitySecretKey::from_bytes(&[0xB3; 32]),
            me_wg: WgSecretKey::from_bytes(&[0x53; 32]),
        }
    }

    fn node(n: u16) -> NodeId {
        NodeId::new(n).expect("valid node id")
    }

    fn member_wire(
        node_id: u32,
        name: &str,
        id: &IdentitySecretKey,
        roles: Roles,
        endpoint: Option<&str>,
    ) -> wire::Member {
        wire::Member {
            node_id,
            name: name.to_owned(),
            identity_pub: id.public_key().to_wire(),
            roles: roles.bits(),
            static_endpoints: endpoint.map(str::to_owned).into_iter().collect(),
            ..Default::default()
        }
    }

    fn sign_roster(
        &self,
        serial: u64,
        members: Vec<wire::Member>,
        invites: Vec<wire::Invite>,
        policy_toml: &str,
    ) -> (Roster, Signed<Roster>) {
        let msg = wire::Roster {
            format: 1,
            mesh_id: self.mesh.into(),
            serial,
            issued_at: T0,
            authorities: vec![self.authority.public_key().to_wire()],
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
            members,
            invites,
            policy_toml: policy_toml.to_owned(),
            ..Default::default()
        };
        let payload = encode_payload(&msg).expect("encode roster");
        let roster = Roster::from_payload(payload).expect("valid roster");
        let signed = self.authority.sign(&roster);
        (roster, signed)
    }

    fn sign_record(
        &self,
        node_id: u32,
        seq: u64,
        id: &IdentitySecretKey,
        wg_pub: WgPublicKey,
        issued_at: u64,
        not_after: u64,
    ) -> Signed<NodeRecord> {
        let msg = wire::NodeRecord {
            mesh_id: self.mesh.into(),
            node_id,
            seq,
            wg_pub: wg_pub.into(),
            wg_port: 51_821,
            cap: 1,
            issued_at,
            not_after,
            ..Default::default()
        };
        let payload = encode_payload(&msg).expect("encode record");
        let record = NodeRecord::from_payload(payload).expect("valid record");
        id.sign(&record)
    }

    fn my_keys(&self) -> MemberKeys {
        MemberKeys::new(
            IdentitySecretKey::from_bytes(self.me_id.expose_bytes()),
            WgSecretKey::from_bytes(self.me_wg.expose_bytes()),
        )
    }

    fn plan(&self) -> AddressPlan {
        AddressPlan::new("100.80.7.0/24".parse().expect("mesh4"), &self.mesh)
    }
}

fn ipv4_tcp(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let mut pkt = vec![0_u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40_u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[32] = 0x50;
    pkt
}

fn ipv4_udp(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).expect("udp len");
    let total_len = 20 + udp_len;
    let mut pkt = vec![0_u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn ipv6_udp(src: Ipv6Addr, src_port: u16, dst: Ipv6Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).expect("udp len");
    let mut pkt = vec![0_u8; 40 + usize::from(udp_len)];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    pkt
}

fn ipv6_tcp(src: Ipv6Addr, src_port: u16, dst: Ipv6Addr, dst_port: u16) -> Vec<u8> {
    let mut pkt = vec![0_u8; 60];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&20_u16.to_be_bytes());
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[52] = 0x50;
    pkt
}

fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        msg.push(u8::try_from(label.len()).expect("label len"));
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1_u16.to_be_bytes());
    msg
}

fn build_test_invite_token(
    fx: &MeshFixture,
    me: NodeId,
    invite_seed_bytes: [u8; 32],
) -> (Roster, Signed<Roster>, WgSecretKey, token::TokenText) {
    let invite_seed = InviteSeed::from_bytes(&invite_seed_bytes);
    let cred_key = invite_seed.credential_key(fx.mesh, me).expect("cred key");
    let invite_wg = invite_seed.wg_key(fx.mesh, me).expect("invite wg");
    let invite_wire = wire::Invite {
        node_id: u32::from(me.get()),
        name: "phone".to_owned(),
        cred_pub: cred_key.public_key().to_wire(),
        invite_wg_pub: invite_wg.public_key().into(),
        not_after: T0 + 3600,
        ..Default::default()
    };
    let (pinned_roster, signed_pinned) = fx.sign_roster(
        1,
        vec![MeshFixture::member_wire(
            1,
            "hub",
            &fx.hub_id,
            Roles::ALL,
            Some("192.0.2.1:51821"),
        )],
        vec![invite_wire],
        Policy::INIT,
    );
    let wire_token = wire::Token {
        mesh_id: fx.mesh.into(),
        authority_pub: fx.authority.public_key().to_wire(),
        roster_serial: 1,
        roster_hash: roster_hash(&pinned_roster).into(),
        introducer: Some(wire::token::Introducer {
            node_id: 1,
            wg_pub: fx.hub_wg.public_key().into(),
            endpoints: vec![wire::token::Endpoint {
                class: 2,
                endpoint: "192.0.2.1:51821".to_owned(),
            }],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: 1,
            wg_pub: fx.hub_wg.public_key().into(),
        }),
        node_id: u32::from(me.get()),
        invite_seed: invite_seed_bytes.to_vec(),
        not_after: T0 + 3600,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    };
    let token_text = token::encode(&wire_token).expect("encode token");
    (pinned_roster, signed_pinned, invite_wg, token_text)
}

fn running_three_node_engine(fx: &MeshFixture, policy: &str) -> MeshEngine<MemoryBackend> {
    let me = MeshFixture::node(3);
    let mut trust = TrustState::new(
        fx.mesh,
        Anchor::AuthorityKey {
            key: fx.authority.public_key(),
        },
    );
    let (_, r1) = fx.sign_roster(
        1,
        vec![
            MeshFixture::member_wire(1, "hub", &fx.hub_id, Roles::ALL, Some("192.0.2.1:51821")),
            MeshFixture::member_wire(2, "box2", &fx.peer_id, Roles::NONE, None),
            MeshFixture::member_wire(3, "phone", &fx.me_id, Roles::NONE, None),
        ],
        Vec::new(),
        policy,
    );
    trust.apply_roster(r1).expect("r1");
    trust
        .apply_record(fx.sign_record(1, 1, &fx.hub_id, fx.hub_wg.public_key(), T0, T0 + TTL))
        .expect("hub rec");
    trust
        .apply_record(fx.sign_record(2, 1, &fx.peer_id, fx.peer_wg.public_key(), T0, T0 + TTL))
        .expect("peer rec");
    trust
        .apply_record(fx.sign_record(3, 1, &fx.me_id, fx.me_wg.public_key(), T0, T0 + TTL))
        .expect("me rec");

    let mut engine = MeshEngine::new(
        MemoryBackend::new(DeviceId::Mesh),
        EngineConfig::default(),
        me,
        fx.my_keys(),
        trust,
        &Seed::from_bytes([2; 32]),
        Mono::ZERO,
    )
    .expect("engine");
    block_on(engine.start(secs(1), WallTime::from(T0 + 10))).expect("start");
    engine
}

#[test]
fn join_token_summary_is_secret_free_and_expired_token_rejected() {
    let fx = MeshFixture::new();
    let me = MeshFixture::node(3);
    let (_, _, _, token_text) = build_test_invite_token(&fx, me, [0x99; 32]);

    let summary = JoinTokenSummary::parse(token_text.expose_str()).expect("summary");
    assert_eq!(summary.node_id, me);
    assert_eq!(summary.roster_serial.get(), 1);
    assert_eq!(summary.introducer_endpoint_count, 1);
    let summary_json = summary.to_json();
    assert!(!summary_json.contains("999999"), "seed leaked into summary JSON");

    let expired = MeshEngine::from_join_token(
        MemoryBackend::new(DeviceId::Mesh),
        EngineConfig::default(),
        token_text.expose_str(),
        fx.my_keys(),
        &Seed::from_bytes([1; 32]),
        Mono::ZERO,
        WallTime::from(T0 + 3600),
    );
    assert!(
        matches!(expired, Err(EngineError::TokenExpired { .. })),
        "expired token must fail: {expired:?}"
    );
}

#[test]
fn enrolment_state_machine_bootstraps_and_confirms_into_running_member() {
    let fx = MeshFixture::new();
    let me = MeshFixture::node(3);
    let (pinned_roster, signed_pinned, invite_wg, token_text) = build_test_invite_token(&fx, me, [0x99; 32]);

    let (mut engine, enrol_fp) = MeshEngine::from_join_token(
        MemoryBackend::new(DeviceId::Mesh),
        EngineConfig::default(),
        token_text.expose_str(),
        fx.my_keys(),
        &Seed::from_bytes([1; 32]),
        Mono::ZERO,
        WallTime::from(T0 + 10),
    )
    .expect("bootstrap engine");
    assert_eq!(
        enrol_fp,
        EnrolFingerprint::of(fx.mesh, me, &fx.me_id.public_key())
    );

    block_on(engine.start(secs(1), WallTime::from(T0 + 10))).expect("start enrolling");
    assert_eq!(engine.state(), EngineState::Enrolling);
    assert_eq!(engine.backend().public_key(), Some(invite_wg.public_key()));
    assert_eq!(engine.backend().peer_count(), 1);

    // Build signed Redemption + NodeRecord and verify them against a hub TrustState.
    let (redemption, first_record) = engine
        .enrolment()
        .expect("enrolment state")
        .build_enrolment_objects(&fx.my_keys(), 51_821, true, WallTime::from(T0 + 15))
        .expect("build enrolment objects");
    let mut hub_trust = TrustState::new(
        fx.mesh,
        Anchor::AuthorityKey {
            key: fx.authority.public_key(),
        },
    );
    hub_trust
        .apply_roster(fx.authority.sign(&pinned_roster))
        .expect("hub takes roster 1");
    let verified_enrol = hub_trust
        .verify_enrolment(redemption, first_record, WallTime::from(T0 + 15))
        .expect("hub verifies enrolment");
    let hub_fp = EnrolFingerprint::of(fx.mesh, me, &verified_enrol.redemption().object().identity_key());
    assert_eq!(hub_fp, enrol_fp);

    // Pinned roster 1 (invite only) keeps engine in Enrolling.
    let (res1, _) = block_on(engine.apply_roster(signed_pinned, secs(2), WallTime::from(T0 + 20)))
        .expect("apply pinned roster");
    assert!(res1.expect("accepted").is_changed());
    assert_eq!(engine.state(), EngineState::Enrolling);
    assert_eq!(
        engine.enrolment().expect("enrol").phase(),
        EnrolPhase::AwaitingConfirmation
    );

    // Confirming roster serial 2 transitions to Running and switches to member WireGuard key.
    let (_, signed_roster_2) = fx.sign_roster(
        2,
        vec![
            MeshFixture::member_wire(1, "hub", &fx.hub_id, Roles::ALL, Some("192.0.2.1:51821")),
            MeshFixture::member_wire(3, "phone", &fx.me_id, Roles::NONE, None),
        ],
        Vec::new(),
        Policy::INIT,
    );
    let (res2, _) = block_on(engine.apply_roster(signed_roster_2, secs(3), WallTime::from(T0 + 25)))
        .expect("apply confirming roster");
    assert!(res2.expect("accepted").is_changed());
    assert_eq!(engine.state(), EngineState::Running);
    assert_eq!(engine.enrolment().expect("enrol").phase(), EnrolPhase::Confirmed);
    assert_eq!(engine.backend().public_key(), Some(fx.me_wg.public_key()));

    let hub_rec = fx.sign_record(1, 1, &fx.hub_id, fx.hub_wg.public_key(), T0, T0 + TTL);
    let (rec_out, _) =
        block_on(engine.apply_record(hub_rec, secs(4), WallTime::from(T0 + 30))).expect("apply hub record");
    assert!(rec_out.expect("accepted").is_changed());
    assert!(engine.backend().peer(&fx.hub_wg.public_key()).is_some());

    let status_json = engine.status_snapshot().to_json();
    let parsed: serde_json::Value = serde_json::from_str(&status_json).expect("valid status JSON");
    assert_eq!(parsed["state"], "running");
    assert_eq!(parsed["roster_serial"], 2);
    assert_eq!(parsed["peer_count"], 1);
    assert_eq!(parsed["enrol_fingerprint"], enrol_fp.to_string());
    assert!(!status_json.contains("999999"), "seed must not appear in status");
}

#[test]
fn packet_filter_enforces_compiled_policy_and_reply_stateful_narrowing() {
    let fx = MeshFixture::new();
    let plan = fx.plan();
    let (me_v4, _) = plan.app(MeshFixture::node(3)).expect("me addr");
    let (peer_v4, _) = plan.app(MeshFixture::node(2)).expect("peer addr");
    let (hub_v4, _) = plan.app(MeshFixture::node(1)).expect("hub addr");

    let policy_v1 = r#"
version = 1

[[allow]]
src = ["box2"]
dst = ["phone"]
ports = ["tcp/22", "udp/5000-5010"]
"#;
    let mut engine = running_three_node_engine(&fx, policy_v1);
    let t = secs(2);

    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 41000, me_v4, 22), t),
        FilterDecision::Accept
    );
    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 41001, me_v4, 5432), t),
        FilterDecision::Drop(DropReason::PolicyDenied)
    );
    assert_eq!(
        engine.filter_inbound(&ipv4_udp(peer_v4, 41002, me_v4, 5005, b"ok"), t),
        FilterDecision::Accept
    );
    assert_eq!(
        engine.filter_inbound(&ipv4_udp(peer_v4, 41003, me_v4, 5011, b"no"), t),
        FilterDecision::Drop(DropReason::PolicyDenied)
    );
    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 41000, hub_v4, 22), t),
        FilterDecision::Drop(DropReason::WrongDestination)
    );

    // Reply-stateful shortcut allows replies to locally-initiated outbound flows.
    assert_eq!(
        engine.handle_outbound(&ipv4_tcp(me_v4, 55555, peer_v4, 5432), t),
        OutboundDecision::Forward
    );
    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 5432, me_v4, 55555), t),
        FilterDecision::AcceptReply
    );

    // Narrowing policy immediately stops inbound TCP 22 on the next packet (DESIGN.md section 8.1).
    let policy_v2 = r#"
version = 1

[[allow]]
src = ["box2"]
dst = ["phone"]
ports = ["udp/5000-5010"]
"#;
    let (_, r2) = fx.sign_roster(
        2,
        vec![
            MeshFixture::member_wire(1, "hub", &fx.hub_id, Roles::ALL, Some("192.0.2.1:51821")),
            MeshFixture::member_wire(2, "box2", &fx.peer_id, Roles::NONE, None),
            MeshFixture::member_wire(3, "phone", &fx.me_id, Roles::NONE, None),
        ],
        Vec::new(),
        policy_v2,
    );
    let (out2, _) =
        block_on(engine.apply_roster(r2, secs(3), WallTime::from(T0 + 20))).expect("narrow policy");
    assert!(out2.expect("accepted").is_changed());
    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 41000, me_v4, 22), secs(4)),
        FilterDecision::Drop(DropReason::PolicyDenied)
    );
}

#[test]
fn packet_filter_enforces_infra_ports_pins_and_flow_bound() {
    let fx = MeshFixture::new();
    let me = MeshFixture::node(3);
    let plan = fx.plan();
    let (me_v4, me_v6) = plan.app(me).expect("me addr");
    let (peer_v4, peer_v6) = plan.app(MeshFixture::node(2)).expect("peer addr");
    let mut engine = running_three_node_engine(&fx, Policy::INIT);
    let t = secs(2);

    // Outbound infrastructure ports from utun are dropped (DESIGN.md section 8.3).
    assert_eq!(
        engine.handle_outbound(&ipv6_tcp(me_v6, 40000, peer_v6, 8765), t),
        OutboundDecision::Drop(DropReason::OutboundInfraPort)
    );
    assert_eq!(
        engine.handle_outbound(&ipv6_udp(me_v6, 40000, peer_v6, inband::PORT, b"x"), t),
        OutboundDecision::Drop(DropReason::OutboundInfraPort)
    );
    assert_eq!(
        engine.handle_outbound(&ipv6_tcp(me_v6, 40000, peer_v6, 8767), t),
        OutboundDecision::Drop(DropReason::OutboundInfraPort)
    );

    // Inbound infrastructure ports: DNS 53 dropped from remote peer; in-band 8766 & sync 8767 consumed.
    assert_eq!(
        engine.filter_inbound(&ipv4_udp(peer_v4, 45000, me_v4, 53, b"q"), t),
        FilterDecision::Drop(DropReason::InboundInfraPort)
    );
    assert_eq!(
        engine.filter_inbound(&ipv6_udp(peer_v6, inband::PORT, me_v6, inband::PORT, b"h"), t),
        FilterDecision::ControlInBand(MeshFixture::node(2))
    );
    assert_eq!(
        engine.filter_inbound(&ipv6_tcp(peer_v6, 45000, me_v6, 8767), t),
        FilterDecision::ControlSync(MeshFixture::node(2))
    );

    // Pin precedence drops nested WireGuard from pinned peer transport addresses.
    let relay = MeshFixture::node(1);
    let peer2_transport = plan.ula().transport(relay, MeshFixture::node(2)).expect("t2");
    let me_transport = plan.ula().transport(relay, me).expect("t3");
    let nested_wg = ipv6_udp(peer2_transport, 51_821, me_transport, 51_821, b"wg-cipher");
    let mut filter = PacketFilter::new();
    filter.apply_netmap(engine.netmap().expect("netmap"), 8765, 8767, 51_821);
    assert_eq!(
        filter.filter_inbound(&nested_wg, t),
        FilterDecision::NestedWireGuard
    );
    filter.pin(MeshFixture::node(2));
    assert!(filter.is_pinned(MeshFixture::node(2)));
    assert_eq!(
        filter.filter_inbound(&nested_wg, t),
        FilterDecision::Drop(DropReason::PinnedTransport)
    );
    // An address in the relay prefix whose middle interface-ID bytes are non-zero is NOT peer 2's exact
    // transport address and must not falsely trigger the pin drop.
    let mut non_matching_octets = peer2_transport.octets();
    non_matching_octets[8] = 0xFF;
    let non_matching_src = Ipv6Addr::from(non_matching_octets);
    let other_nested = ipv6_udp(non_matching_src, 51_821, me_transport, 51_821, b"wg-cipher");
    assert_eq!(
        filter.filter_inbound(&other_nested, t),
        FilterDecision::NestedWireGuard
    );
    filter.unpin(MeshFixture::node(2));
    assert_eq!(
        filter.filter_inbound(&nested_wg, t),
        FilterDecision::NestedWireGuard
    );

    // Flow table stays bounded at MAX_FLOWS (2048).
    for port in 1_u16..=2200_u16 {
        assert_eq!(
            engine.handle_outbound(&ipv4_udp(me_v4, port, peer_v4, 9000, b"d"), secs(5)),
            OutboundDecision::Forward
        );
    }
    assert!(engine.filter().stats().active_flows <= MAX_FLOWS);
}

#[test]
fn mesh_dns_answers_a_aaaa_ptr_nxdomain_and_refused_over_sentinel() {
    let fx = MeshFixture::new();
    let me = MeshFixture::node(3);
    let plan = fx.plan();
    let (_, me_v6) = plan.app(me).expect("me addr");
    let sentinel = plan.ula().dns_sentinel();

    let mut trust = TrustState::new(
        fx.mesh,
        Anchor::AuthorityKey {
            key: fx.authority.public_key(),
        },
    );
    let (_, r1) = fx.sign_roster(
        1,
        vec![
            MeshFixture::member_wire(1, "hub", &fx.hub_id, Roles::ALL, Some("192.0.2.1:51821")),
            MeshFixture::member_wire(3, "phone", &fx.me_id, Roles::NONE, None),
        ],
        Vec::new(),
        Policy::INIT,
    );
    trust.apply_roster(r1).expect("r1");

    let mut engine = MeshEngine::new(
        MemoryBackend::new(DeviceId::Mesh),
        EngineConfig::default(),
        me,
        fx.my_keys(),
        trust,
        &Seed::from_bytes([3; 32]),
        Mono::ZERO,
    )
    .expect("engine");
    block_on(engine.start(secs(1), WallTime::from(T0 + 10))).expect("start");
    assert_eq!(engine.dns().sentinel(), Some(sentinel));
    assert_eq!(engine.dns().zone_name_count(), 2);

    let q_a = ipv6_udp(
        me_v6,
        51234,
        sentinel,
        53,
        &dns_query(0x1122, "hub.mesh.internal", 1),
    );
    let OutboundDecision::DnsReply(reply_pkt) = engine.handle_outbound(&q_a, secs(2)) else {
        panic!("expected Mesh DNS reply for hub.mesh.internal A query");
    };
    assert_eq!(&reply_pkt[8..24], &sentinel.octets());
    assert_eq!(&reply_pkt[24..40], &me_v6.octets());
    assert_eq!(&reply_pkt[reply_pkt.len() - 4..], &[100, 80, 7, 1]);

    let q_aaaa = ipv6_udp(
        me_v6,
        51235,
        sentinel,
        53,
        &dns_query(0x3344, "phone.mesh.internal", 28),
    );
    let OutboundDecision::DnsReply(reply_aaaa) = engine.handle_outbound(&q_aaaa, secs(2)) else {
        panic!("expected Mesh DNS reply for phone.mesh.internal AAAA query");
    };
    assert_eq!(&reply_aaaa[reply_aaaa.len() - 16..], &me_v6.octets());

    let q_nx = ipv6_udp(
        me_v6,
        51236,
        sentinel,
        53,
        &dns_query(0x5566, "ghost.mesh.internal", 1),
    );
    let OutboundDecision::DnsReply(reply_nx) = engine.handle_outbound(&q_nx, secs(2)) else {
        panic!("expected NXDOMAIN reply");
    };
    assert_eq!(reply_nx[48 + 3] & 0x0F, 3, "expected NXDOMAIN rcode");

    let q_ref = ipv6_udp(me_v6, 51237, sentinel, 53, &dns_query(0x7788, "example.com", 1));
    let OutboundDecision::DnsReply(reply_ref) = engine.handle_outbound(&q_ref, secs(2)) else {
        panic!("expected REFUSED reply");
    };
    assert_eq!(reply_ref[48 + 3] & 0x0F, 5, "expected REFUSED rcode");

    let stats = engine.dns().stats();
    assert_eq!(stats.queries, 4);
    assert_eq!(stats.records, 2);
    assert_eq!(stats.nxdomain, 1);
    assert_eq!(stats.refused, 1);
}

#[test]
fn roster_revocation_cuts_peer_and_self_immediately() {
    let fx = MeshFixture::new();
    let me = MeshFixture::node(3);
    let plan = fx.plan();
    let (me_v4, _) = plan.app(me).expect("me addr");
    let (peer_v4, _) = plan.app(MeshFixture::node(2)).expect("peer addr");
    let mut engine = running_three_node_engine(&fx, Policy::INIT);
    assert_eq!(engine.backend().peer_count(), 2);

    assert_eq!(
        engine.handle_outbound(&ipv4_tcp(me_v4, 42000, peer_v4, 8080), secs(2)),
        OutboundDecision::Forward
    );

    // 1. Revoke peer 2 in roster serial 2: peer 2 removed from backend and filter immediately.
    let (_, r2) = fx.sign_roster(
        2,
        vec![
            MeshFixture::member_wire(1, "hub", &fx.hub_id, Roles::ALL, Some("192.0.2.1:51821")),
            MeshFixture::member_wire(3, "phone", &fx.me_id, Roles::NONE, None),
        ],
        Vec::new(),
        Policy::INIT,
    );
    let (out2, _) =
        block_on(engine.apply_roster(r2, secs(3), WallTime::from(T0 + 20))).expect("revoke peer 2");
    assert!(out2.expect("accepted").is_changed());
    assert_eq!(engine.state(), EngineState::Running);
    assert!(engine.backend().peer(&fx.peer_wg.public_key()).is_none());
    assert_eq!(engine.backend().peer_count(), 1);
    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 8080, me_v4, 42000), secs(4)),
        FilterDecision::Drop(DropReason::PolicyDenied)
    );

    // 2. Revoke self (member 3) in roster serial 3: all peers cut, state transitions to Revoked.
    let (_, r3) = fx.sign_roster(
        3,
        vec![MeshFixture::member_wire(
            1,
            "hub",
            &fx.hub_id,
            Roles::ALL,
            Some("192.0.2.1:51821"),
        )],
        Vec::new(),
        Policy::INIT,
    );
    let (out3, _) = block_on(engine.apply_roster(r3, secs(5), WallTime::from(T0 + 30))).expect("revoke self");
    assert!(out3.expect("accepted").is_changed());
    assert_eq!(engine.state(), EngineState::Revoked);
    assert_eq!(engine.backend().peer_count(), 0);
    assert_eq!(engine.dns().zone_name_count(), 0);
    assert_eq!(
        engine.filter_inbound(&ipv4_tcp(peer_v4, 22, me_v4, 22), secs(6)),
        FilterDecision::Drop(DropReason::NoPolicy)
    );
}

#[test]
fn network_change_sleep_wake_and_stop_lifecycle() {
    let fx = MeshFixture::new();
    let me = MeshFixture::node(3);

    let mut trust = TrustState::new(
        fx.mesh,
        Anchor::AuthorityKey {
            key: fx.authority.public_key(),
        },
    );
    let (_, r1) = fx.sign_roster(
        1,
        vec![
            MeshFixture::member_wire(1, "hub", &fx.hub_id, Roles::ALL, Some("192.0.2.1:51821")),
            MeshFixture::member_wire(2, "box2", &fx.peer_id, Roles::NONE, None),
            MeshFixture::member_wire(3, "phone", &fx.me_id, Roles::NONE, None),
        ],
        Vec::new(),
        Policy::INIT,
    );
    trust.apply_roster(r1).expect("r1");
    trust
        .apply_record(fx.sign_record(1, 1, &fx.hub_id, fx.hub_wg.public_key(), T0, T0 + TTL))
        .expect("hub");
    trust
        .apply_record(fx.sign_record(2, 1, &fx.peer_id, fx.peer_wg.public_key(), T0, T0 + 600))
        .expect("peer2");
    trust
        .apply_record(fx.sign_record(3, 1, &fx.me_id, fx.me_wg.public_key(), T0, T0 + TTL))
        .expect("me");

    let mut engine = MeshEngine::new(
        MemoryBackend::new(DeviceId::Mesh),
        EngineConfig::default(),
        me,
        fx.my_keys(),
        trust,
        &Seed::from_bytes([5; 32]),
        Mono::ZERO,
    )
    .expect("engine");
    block_on(engine.start(secs(1), WallTime::from(T0 + 10))).expect("start");
    assert_eq!(engine.backend().peer_count(), 2);

    let wifi = LocalNet {
        addrs: vec![LocalAddr {
            addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            prefix_len: 24,
        }],
        gateways: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
        site: Some(SiteKey::from_bits(0x11)),
        portmapped: None,
    };
    block_on(engine.network_changed(wifi, secs(2))).expect("net changed 1");
    let cell = LocalNet {
        addrs: vec![LocalAddr {
            addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)),
            prefix_len: 24,
        }],
        gateways: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))],
        site: Some(SiteKey::from_bits(0x22)),
        portmapped: None,
    };
    block_on(engine.network_changed(cell, secs(3))).expect("net changed 2");

    engine
        .backend_mut()
        .record_traffic(&fx.hub_wg.public_key(), Duration::from_secs(5), 512, 256);
    let _effects = block_on(engine.tick(secs(5), WallTime::from(T0 + 20))).expect("tick");

    engine.sleep().expect("sleep");
    assert_eq!(engine.state(), EngineState::Suspended);
    engine.sleep().expect("sleep idempotent");

    let _wake_effects =
        block_on(engine.wake(Duration::from_secs(1000), secs(1005), WallTime::from(T0 + 1020)))
            .expect("wake");
    assert_eq!(engine.state(), EngineState::Running);
    assert!(engine.backend().peer(&fx.peer_wg.public_key()).is_none());
    assert_eq!(engine.backend().peer_count(), 1);

    let snap = engine.status_snapshot();
    assert_eq!(snap.network_changes, 2);
    assert_eq!(snap.sleep_count, 1);
    assert_eq!(snap.wake_count, 1);
    let json: serde_json::Value = serde_json::from_str(&snap.to_json()).expect("json");
    assert_eq!(json["network_changes"], 2);
    assert_eq!(json["sleep_count"], 1);
    assert_eq!(json["wake_count"], 1);

    block_on(engine.stop()).expect("stop");
    assert_eq!(engine.state(), EngineState::Stopped);
    assert_eq!(engine.backend().peer_count(), 0);
    block_on(engine.stop()).expect("double stop");
}

#[test]
fn inband_head_gossip_triggers_sync_for_higher_serial() {
    let fx = MeshFixture::new();
    let mut engine = running_three_node_engine(&fx, Policy::INIT);
    engine
        .backend_mut()
        .record_traffic(&fx.peer_wg.public_key(), Duration::from_secs(5), 256, 256);
    let _ = block_on(engine.tick(secs(2), WallTime::from(T0 + 15))).expect("tick populates gossip peers");

    let mut wire_head = Vec::new();
    inband::encode(
        &hopak_proto::InBand::Head {
            serial: hopak_proto::Serial::from(9),
            roster_hash: hopak_proto::RosterHash::from_bytes([0xAB; 32]),
            fresh_time: WallTime::from(T0 + 15),
            crl_number: hopak_proto::CrlNumber::from(0),
        },
        &mut wire_head,
    )
    .expect("encode Head");
    let effects = block_on(engine.handle_inband(MeshFixture::node(2), &wire_head, secs(3)))
        .expect("handle inband head");
    assert_eq!(effects.sync_peers, vec![MeshFixture::node(2)]);
}
