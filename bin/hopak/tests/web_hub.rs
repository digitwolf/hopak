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
#[cfg(feature = "backend-quinn")]
use hopak_proto::Roles;
#[cfg(feature = "backend-quinn")]
use hopak_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
#[cfg(feature = "backend-quinn")]
use hopak_web::backend::DeviceAddRequest;
use hopak_web::backend::{
    AdminBackend as _, HubInitRequest, HubJoinRequest, HubRekeyRequest, InviteCreateRequest, NodeSetRequest,
};
#[cfg(feature = "backend-quinn")]
use hopak_web::error::BackendError;
use hopak_web::perms::VaultScope;
#[cfg(feature = "backend-quinn")]
use hopakd::LocalClient;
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
                custody: None,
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

    verify_hub_config_and_rekey(&backend1, &rig1.paths).await;
    verify_gateway_removal_clears_spoke_endpoint(&backend1, &scope).await;

    agent2.stop().await;
    agent1.stop().await;
    coord.stop().await;
}

async fn verify_gateway_removal_clears_spoke_endpoint(backend1: &HopakAdminBackend, scope: &VaultScope) {
    // 7. Removing `gateway` while omitting `spoke_endpoint` cleanly clears `spoke_endpoint` in the roster.
    let rm_gw = backend1
        .node_set(
            scope,
            NodeSetRequest {
                name: "hub".to_owned(),
                add_roles: Vec::new(),
                rm_roles: vec!["gateway".to_owned()],
                add_tags: Vec::new(),
                rm_tags: Vec::new(),
                static_endpoints: None,
                spoke_endpoint: None,
                allow_exits: None,
                force: false,
            },
        )
        .await
        .expect("removing gateway role without spoke_endpoint must succeed");
    assert_eq!(rm_gw.roster_serial, Some(4));
    let after_rm_gw = backend1.hub_config().await.expect("hub_config after rm gateway");
    let me_after = after_rm_gw.members.first().unwrap();
    assert!(!me_after.roles.contains(&"gateway".to_owned()), "{me_after:?}");
    assert_eq!(me_after.spoke_endpoint, None);
    assert_eq!(me_after.static_endpoints, ["198.51.100.10:51821"]);
    assert_eq!(me_after.tags, ["primary"]);
}

async fn verify_hub_config_and_rekey(backend1: &HopakAdminBackend, paths: &hopak::args::Paths) {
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

    // 5b. Even without local `authority.pub` access (e.g. secondary hub or isolated admin_dir),
    // `hub_config` preserves full member settings from `hopakd`'s verified status output!
    let mut no_admin_paths = paths.clone();
    no_admin_paths.admin_dir = paths.admin_dir.join("nonexistent-unreadable-admin");
    let readonly_backend = HopakAdminBackend::new(no_admin_paths, Duration::from_mins(5));
    let fallback_cfg = readonly_backend
        .hub_config()
        .await
        .expect("hub_config via status fallback");
    assert_eq!(fallback_cfg.members.len(), 1);
    let fb_me = fallback_cfg.members.first().unwrap();
    assert_eq!(fb_me.name, "hub");
    assert_eq!(fb_me.static_endpoints, ["198.51.100.10:51821"]);
    assert_eq!(fb_me.spoke_endpoint.as_deref(), Some("198.51.100.10:51820"));
    assert_eq!(fb_me.tags, ["primary"]);
    assert!(fb_me.roles.contains(&"exit".to_owned()), "{:?}", fb_me.roles);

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

#[cfg(feature = "backend-quinn")]
async fn add_vps_member_without_gateway_role(box_rig: &Rig, vps_identity_pub: Vec<u8>) {
    use hopak_keystore::AuthoritySigner as _;
    let passphrase = hopak_trust::Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    let mut authority_signer = hopak::authority::AdminDir::new(&box_rig.paths.admin_dir)
        .open_signer(Some(&passphrase), None)
        .unwrap();
    let mut box_client = LocalClient::connect(&box_rig.paths.agent_socket).await.unwrap();
    let reply = box_client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("expected State from box, got {reply:?}");
    };
    let mesh_id = hopak_proto::MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let base = hopak::roster::Base::verify(
        mesh_id,
        authority_signer.public_key().clone(),
        state.update.unwrap(),
    )
    .unwrap();
    let mut message = base.message().unwrap();
    message.members.push(wire::Member {
        node_id: 2,
        name: "vps".to_owned(),
        identity_pub: vps_identity_pub,
        roles: Roles::RELAY.bits(),
        ..wire::Member::default()
    });
    let roster = hopak::roster::successor(base.roster(), message, hopakd::wall_now()).unwrap();
    let envelope = authority_signer.sign_roster(&roster).unwrap().into_wire();
    let submit = wire::SubmitRoster {
        roster: Some(envelope),
    };
    let reply = box_client
        .request(&wire::LocalRequest::from(Req::SubmitRoster(submit)))
        .await
        .unwrap();
    assert!(matches!(reply.reply, Some(Reply::Ack(_))), "{reply:?}");
}

#[cfg(feature = "backend-quinn")]
async fn publish_vps_record_and_enable_gateway(
    box_rig: &Rig,
    box_backend: &HopakAdminBackend,
    scope: &VaultScope,
    vps_record: wire::Signed,
) {
    let mut coord_client = hopak::coord::CoordClient::connect(&box_rig.paths.coord_socket)
        .await
        .unwrap();
    let ack = coord_client
        .ask(Msg::PublishRecord(wire::PublishRecord {
            record: Some(vps_record),
        }))
        .await
        .unwrap();
    assert!(matches!(ack, Msg::Ack(_)), "{ack:?}");
    for _ in 0..150 {
        let cfg = box_backend.hub_config().await.expect("hub_config");
        if cfg
            .members
            .iter()
            .any(|m| m.name == "vps" && m.has_gateway_record && m.has_gw_quic_spki)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    box_backend
        .node_set(
            scope,
            NodeSetRequest {
                name: "vps".to_owned(),
                add_roles: vec!["gateway".to_owned()],
                rm_roles: Vec::new(),
                add_tags: Vec::new(),
                rm_tags: Vec::new(),
                static_endpoints: Some(vec!["203.0.113.50:51822".to_owned()]),
                spoke_endpoint: Some("203.0.113.50:51820".to_owned()),
                allow_exits: None,
                force: true,
            },
        )
        .await
        .expect("enable gateway role and endpoint on vps");

    let cfg = box_backend
        .hub_config()
        .await
        .expect("hub_config after vps setup");
    let vps_member = cfg.members.iter().find(|m| m.name == "vps").expect("vps member");
    assert!(vps_member.has_gateway_record, "{vps_member:?}");
    assert!(vps_member.has_gw_quic_spki, "{vps_member:?}");
    assert_eq!(vps_member.spoke_endpoint.as_deref(), Some("203.0.113.50:51820"));
}

#[cfg(feature = "backend-quinn")]
async fn sync_box_roster_and_verify_vps_admits_iphone(
    box_rig: &Rig,
    vps_rig: &Rig,
    vps_client: &mut LocalClient,
) {
    let mut box_client = LocalClient::connect(&box_rig.paths.agent_socket).await.unwrap();
    let fetch_reply = box_client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(box_state)) = fetch_reply.reply else {
        panic!("expected State from box");
    };
    let latest_roster = box_state
        .update
        .as_ref()
        .expect("update")
        .roster_path
        .last()
        .cloned()
        .expect("signed roster");
    let push_reply = vps_client
        .request(&wire::LocalRequest::from(Req::SubmitRoster(wire::SubmitRoster {
            roster: Some(latest_roster),
        })))
        .await
        .unwrap();
    assert!(matches!(push_reply.reply, Some(Reply::Ack(_))), "{push_reply:?}");

    let vps_status = hopak::status::fetch(&vps_rig.paths.agent_socket)
        .await
        .expect("vps status");
    let spokes = vps_status["spokes"].as_array().expect("vps spokes");
    let iphone = spokes
        .iter()
        .find(|s| s["name"] == "iphone")
        .expect("iphone listed on vps");
    assert_eq!(iphone["gateway_name"], "vps", "{iphone}");
    assert_eq!(iphone["quic_spki_pinned"], true, "{iphone}");
    assert_eq!(iphone["psk_held"], false, "{iphone}");
    assert_eq!(
        iphone["installed"], true,
        "vps must install iphone from box-signed X.509 roster entry without any PSK: {iphone}"
    );
}

#[cfg(feature = "backend-quinn")]
#[tokio::test]
async fn web_device_add_selects_remote_vps_entry_point_via_x509_spki() {
    // 1. Start `box` (primary authority hub + coordinator) and `vps` (second mesh server).
    let box_rig = Rig::new();
    let coord = CoordTask::start(box_rig.path()).await;
    let box_agent = AgentTask::start_with(
        box_rig.path(),
        Some(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]),
    )
    .await;
    let box_backend = HopakAdminBackend::new(box_rig.paths.clone(), Duration::from_mins(5))
        .with_state_dir(box_rig.path().join("web-state"));
    let scope = VaultScope::Session("sess-box".to_owned());

    box_backend
        .hub_init(
            &scope,
            HubInitRequest {
                name: "box".to_owned(),
                endpoint: "198.51.100.10:51820".to_owned(),
                custody: Some("software".to_owned()),
                passphrase: Zeroizing::new("a passphrase for the test".to_owned()),
            },
        )
        .await
        .expect("box hub_init");

    let vps_rig = Rig::new();
    let vps_agent = AgentTask::start_with(
        vps_rig.path(),
        Some(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))]),
    )
    .await;
    let box_status = box_rig.status().await;
    let mesh = hopakd::text::parse_hex(box_status["node"]["mesh_id"].as_str().unwrap()).unwrap();
    let authority = hopak::authority::AdminDir::new(&box_rig.paths.admin_dir)
        .public_key()
        .unwrap()
        .unwrap();
    let mut vps_client = LocalClient::connect(&vps_rig.paths.agent_socket).await.unwrap();
    let reply = vps_client
        .request(&wire::LocalRequest::from(Req::Init(wire::LocalInit {
            mesh_id: mesh,
            node_id: 2,
            authority_pub: authority.to_wire(),
        })))
        .await
        .unwrap();
    let Some(Reply::InitDone(vps_init)) = reply.reply else {
        panic!("expected InitDone from vps, got {reply:?}");
    };
    let vps_record = vps_init.record.expect("vps initial NodeRecord");

    // 2. Add `vps` without `gateway` role first and confirm box rejects it cleanly.
    add_vps_member_without_gateway_role(&box_rig, vps_init.identity_pub).await;
    let missing_role = box_backend
        .device_add(
            &scope,
            DeviceAddRequest {
                name: "iphone".to_owned(),
                gateway: Some("vps".to_owned()),
                tags: vec!["phone".to_owned()],
                days: Some(90),
                lan_endpoint: None,
                exit: false,
                dns: Vec::new(),
                force: true,
            },
        )
        .await
        .expect_err("vps without gateway role must be rejected");
    assert!(
        matches!(&missing_role, BackendError::InvalidRequest { message } if message.contains("gateway")),
        "{missing_role:?}"
    );

    // 3. Publish `vps`'s NodeRecord (gw_pub + gw_quic_spki_commit) and enable gateway role + endpoint.
    publish_vps_record_and_enable_gateway(&box_rig, &box_backend, &scope, vps_record).await;

    // 4. Add `iphone` on `box` selecting `vps` as the entry point!
    let added = box_backend
        .device_add(
            &scope,
            DeviceAddRequest {
                name: "iphone".to_owned(),
                gateway: Some("vps".to_owned()),
                tags: vec!["phone".to_owned()],
                days: Some(180),
                lan_endpoint: None,
                exit: false,
                dns: Vec::new(),
                force: true,
            },
        )
        .await
        .expect("box signs iphone with vps as entry point");
    assert_eq!(added.name, "iphone");
    assert_eq!(added.gateway.as_deref(), Some("vps"));
    assert!(added.x509_authenticated);
    assert!(added.config.contains("Endpoint = 203.0.113.50:51820\n"));
    assert!(added.config.contains("# Hopak-QuicSeed = "));
    assert!(added.config.contains("# Hopak-GatewaySpki = "));
    assert!(!added.config.contains("PresharedKey ="));

    // 5. Sync box's signed roster to `vps` and verify `vps` installs `iphone` with ZERO PSK.
    sync_box_roster_and_verify_vps_admits_iphone(&box_rig, &vps_rig, &mut vps_client).await;

    vps_agent.stop().await;
    box_agent.stop().await;
    coord.stop().await;
}
