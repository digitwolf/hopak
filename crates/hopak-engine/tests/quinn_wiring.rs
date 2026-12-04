//! Integration test verifying `hopak-engine` concrete wiring over `hopak-quinn` (`backend-quinn` feature).
#![cfg(feature = "backend-quinn")]

use hopak_core::{Mono, Seed};
use hopak_engine::quinn::open_quinn_in_memory;
use hopak_engine::{EngineConfig, EngineState, MemberKeys};
use hopak_policy::Policy;
use hopak_proto::signed::encode_payload;
use hopak_proto::{MeshId, NodeId, NodeRecord, Roles, Roster, WallTime, wire};
use hopak_quinn::QuinnSettings;
use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, TrustState, WgSecretKey};

#[tokio::test]
async fn quinn_mesh_engine_configures_and_stops_cleanly() {
    let mesh = MeshId::from_bytes([0x77; 32]);
    let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
    let hub_id = IdentitySecretKey::from_bytes(&[0xB1; 32]);
    let hub_wg = WgSecretKey::from_bytes(&[0x51; 32]);
    let me_id = IdentitySecretKey::from_bytes(&[0xB3; 32]);
    let me_wg = WgSecretKey::from_bytes(&[0x53; 32]);

    let roster_msg = wire::Roster {
        format: 1,
        mesh_id: mesh.into(),
        serial: 1,
        issued_at: 1_800_000_000,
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
                node_id: 1,
                name: "hub".to_owned(),
                identity_pub: hub_id.public_key().to_wire(),
                roles: Roles::ALL.bits(),
                static_endpoints: vec!["192.0.2.1:51821".to_owned()],
                ..Default::default()
            },
            wire::Member {
                node_id: 3,
                name: "phone".to_owned(),
                identity_pub: me_id.public_key().to_wire(),
                ..Default::default()
            },
        ],
        policy_toml: Policy::INIT.to_owned(),
        ..Default::default()
    };
    let roster = Roster::from_payload(encode_payload(&roster_msg).expect("enc")).expect("roster");
    let hub_rec_msg = wire::NodeRecord {
        mesh_id: mesh.into(),
        node_id: 1,
        seq: 1,
        wg_pub: hub_wg.public_key().into(),
        wg_port: 51_821,
        cap: 1,
        issued_at: 1_800_000_000,
        not_after: 1_802_000_000,
        ..Default::default()
    };
    let hub_rec = NodeRecord::from_payload(encode_payload(&hub_rec_msg).expect("enc")).expect("rec");

    let mut trust = TrustState::new(
        mesh,
        Anchor::AuthorityKey {
            key: authority.public_key(),
        },
    );
    trust.apply_roster(authority.sign(&roster)).expect("apply roster");
    trust
        .apply_record(hub_id.sign(&hub_rec))
        .expect("apply hub record");

    let keys = MemberKeys::new(me_id, me_wg);
    let me = NodeId::new(3).expect("node 3");
    let config = EngineConfig {
        wg_port: 41_821,
        ..EngineConfig::default()
    };
    let (mut engine, _tap) = open_quinn_in_memory(
        QuinnSettings::default(),
        config,
        me,
        keys,
        trust,
        &Seed::from_bytes([9; 32]),
        Mono::ZERO,
    )
    .expect("open quinn engine");

    engine
        .start(Mono::from_millis(1_000), WallTime::from(1_800_000_100))
        .await
        .expect("start quinn engine");
    assert_eq!(engine.state(), EngineState::Running);
    assert!(engine.backend().local_udp_addr().is_some());

    engine.stop().await.expect("stop quinn engine");
    assert_eq!(engine.state(), EngineState::Stopped);
}
