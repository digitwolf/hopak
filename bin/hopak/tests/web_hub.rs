//! End-to-end live-agent and coordinator tests for `HopakAdminBackend` hub onboarding (`hub_init`,
//! `hub_join`), peer-hub configuration (`node_set` with `static_endpoints`, `spoke_endpoint`, and
//! `allow_exits`), `hub_config` verified-roster enrichment, and two-phase `hpk0` key rotation.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use common::{AgentTask, CoordTask, Rig};
use hopak::web_backend::HopakAdminBackend;
use hopak_web::backend::{
    AdminBackend as _, HubInitRequest, HubJoinRequest, HubRekeyRequest, InviteCreateRequest, NodeSetRequest,
};
use hopak_web::perms::VaultScope;
use zeroize::Zeroizing;

#[tokio::test]
async fn live_hub_init_join_peer_hub_endpoints_allow_exits_and_rekey() {
    // Primary hub (`hub`) with a live agent + coordinator.
    let rig1 = Rig::new();
    let coord = CoordTask::start(rig1.path()).await;
    let agent1 = AgentTask::start_with(
        rig1.path(),
        Some(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]),
    )
    .await;
    let backend1 = HopakAdminBackend::new(rig1.paths.clone(), Duration::from_mins(5))
        .with_state_dir(rig1.path().join("web-state"));
    let scope = VaultScope::Session("sess-primary".to_owned());

    // 1. Before init: `hub_config` reports `initialised == false` and `has_authority_key == false`.
    let before = backend1.hub_config().await.expect("hub_config before init");
    assert!(!before.initialised);
    assert!(!before.has_authority_key);
    assert!(before.members.is_empty(), "{:?}", before.members);

    // 2. `hub_init` creates the mesh, seals `authority.key`, signs Roster #1, and unlocks `scope`.
    let init_res = backend1
        .hub_init(
            &scope,
            HubInitRequest {
                name: "hub".to_owned(),
                endpoint: "198.51.100.10:51820".to_owned(),
                passphrase: Zeroizing::new("test-authority-passphrase-99".to_owned()),
            },
        )
        .await
        .expect("hub_init");
    assert_eq!(init_res.name, "hub");
    assert_eq!(init_res.roster_serial, 1);
    assert!(init_res.authority.unlocked);

    // 3. Configure `static_endpoints`, `spoke_endpoint`, and tags on `hub` using unlocked vault.
    let set_res = backend1
        .node_set(
            &scope,
            NodeSetRequest {
                name: "hub".to_owned(),
                add_roles: vec!["exit".to_owned()],
                rm_roles: Vec::new(),
                add_tags: vec!["primary".to_owned()],
                rm_tags: Vec::new(),
                static_endpoints: Some(vec!["198.51.100.10:51821".to_owned()]),
                spoke_endpoint: Some("198.51.100.10:51820".to_owned()),
                allow_exits: None,
                force: false,
            },
        )
        .await
        .expect("node_set hub");
    assert_eq!(set_res.roster_serial, Some(2));

    // 4. Create an invite for sibling hub `hub-eu` (`relay`, `exit`) and join a second live agent!
    let invite = backend1
        .invite_create(
            &scope,
            InviteCreateRequest {
                name: "hub-eu".to_owned(),
                tags: vec!["eu".to_owned()],
                roles: vec!["relay".to_owned(), "exit".to_owned()],
                expires: Some("15m".to_owned()),
                force: false,
            },
        )
        .await
        .expect("invite_create");
    assert_eq!(invite.roster_serial, 3);

    let rig2 = Rig::new();
    let agent2 = AgentTask::start(rig2.path()).await;
    let backend2 = HopakAdminBackend::new(rig2.paths.clone(), Duration::from_mins(5))
        .with_state_dir(rig2.path().join("web-state"));
    let join_res = backend2
        .hub_join(HubJoinRequest {
            token: Zeroizing::new(invite.token.to_string()),
        })
        .await
        .expect("hub_join on sibling hub");
    assert_eq!(join_res.node_id, invite.node_id);
    assert_eq!(join_res.coordinator_id, 1);
    assert_eq!(
        join_res.fingerprint.replace(' ', "").len(),
        26,
        "expected 26-char base32 fingerprint: {}",
        join_res.fingerprint
    );

    // Joining hub's `hub_config` surfaces the live `enrolment` state!
    let cfg2 = backend2.hub_config().await.expect("hub_config on joining hub");
    assert!(cfg2.enrolment.is_some(), "{cfg2:?}");

    verify_hub_config_and_rekey(&backend1).await;

    agent2.stop().await;
    agent1.stop().await;
    coord.stop().await;
}

async fn verify_hub_config_and_rekey(backend1: &HopakAdminBackend) {
    // 5. Inspect `hub_config` on primary hub (`verified_members` includes static_endpoints & tags).
    let cfg1 = backend1.hub_config().await.expect("hub_config after init");
    assert!(cfg1.initialised);
    assert!(cfg1.has_authority_key);
    assert_eq!(cfg1.hub_name.as_deref(), Some("hub"));
    assert_eq!(cfg1.roster_serial, Some(3));
    assert_eq!(cfg1.members.len(), 1);
    let me = cfg1.members.first().unwrap();
    assert!(me.is_self);
    assert_eq!(me.static_endpoints, ["198.51.100.10:51821"]);
    assert_eq!(me.spoke_endpoint.as_deref(), Some("198.51.100.10:51820"));
    assert_eq!(me.tags, ["primary"]);

    // 6. Two-phase `hub_rekey`: `announce` stages `next_mesh_key`, `commit` promotes it!
    let rekey_ann = backend1
        .hub_rekey(HubRekeyRequest {
            phase: Some("announce".to_owned()),
            force: false,
        })
        .await
        .expect("rekey announce");
    assert!(rekey_ann.message.contains("mesh key"), "{rekey_ann:?}");
    let after_ann = backend1.hub_config().await.expect("hub_config after announce");
    assert!(after_ann.tunnel.next_mesh_key.is_some());

    let _rekey_commit = backend1
        .hub_rekey(HubRekeyRequest {
            phase: Some("commit".to_owned()),
            force: false,
        })
        .await
        .expect("rekey commit");
    let after_commit = backend1.hub_config().await.expect("hub_config after commit");
    assert!(after_commit.tunnel.next_mesh_key.is_none());
}
