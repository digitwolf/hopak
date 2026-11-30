//! The admin sequence of DESIGN.md section 4.6, end to end without root: `wgmesh admin` against a real agent
//! (its driver without kernel devices) and a real coordinator, on sockets in a temporary directory. `init`,
//! `spoke add`, `renew`, `rm` and `revoke`; the agent first, then the coordinator; what each refusal stops.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::str::FromStr;
use std::time::Duration;

use serde_json::Value;
use wgmesh::admin;
use wgmesh::args::{Expiry, InitArgs, RevokeArgs, SignArgs, SpokeRenewArgs, SpokeRmArgs};
use wgmesh_proto::WgPublicKey;
use wgmesh_proto::wire;

use common::{AgentTask, CoordTask, Rig, line, position};

#[tokio::test(flavor = "current_thread")]
async fn init_spoke_add_renew_and_rm_follow_the_admin_sequence() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;

    let out = rig.init().await;
    assert!(out.contains("signed: roster 1"), "{out}");
    assert!(
        position(&out, "agent: holds roster 1") < position(&out, "coordinator: holds roster 1"),
        "{out}"
    );
    assert!(out.contains("coordinator: holds mesh"), "{out}");
    assert!(out.contains("coordinator: holds the hub's node record"), "{out}");
    let key = fs::metadata(rig.paths.admin_dir.join("authority.key")).unwrap();
    assert_eq!(key.permissions().mode() & 0o777, 0o600);
    assert_eq!(rig.coordinator_serial().await, 1);
    let status = rig.status().await;
    assert_eq!(status["node"]["name"], "hub");
    assert_eq!(status["node"]["roles_bits"], 15);
    assert_eq!(status["roster"]["serial"], 1);
    assert_eq!(status["node"]["spoke_endpoint"], "home.example.net:51820");
    assert!(status["record"]["seq"].as_u64().is_some(), "{status}");

    // spoke add: the roster to the agent, then its key, then the coordinator; the configuration last.
    let out = rig.spoke_add("phone-stock", Some("192.0.2.10")).await.unwrap();
    let agent_roster = position(&out, "agent: holds roster 2");
    let agent_psk = position(&out, "agent: holds the preshared key of spoke 2");
    let coord_roster = position(&out, "coordinator: holds roster 2");
    let config = position(&out, "[Interface]");
    assert!(
        agent_roster < agent_psk && agent_psk < coord_roster && coord_roster < config,
        "{out}"
    );
    assert!(out.contains("it reaches hub: "), "{out}");
    assert_eq!(line(&out, "Endpoint"), "home.example.net:51820");
    assert!(
        out.contains("Endpoint = 192.0.2.10:51820"),
        "the home network configuration: {out}"
    );
    assert_eq!(line(&out, "MTU"), "1280");
    assert_eq!(line(&out, "PersistentKeepalive"), "25");
    let gateway_key = rig.status().await["node"]["gateway_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(line(&out, "PublicKey"), gateway_key);

    // The agent keeps the preshared key that the configuration carries, in a file of mode 0600.
    let psk_file = rig.path().join("agent-state/spokes/2.psk");
    assert_eq!(
        fs::metadata(&psk_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let printed = WgPublicKey::from_str(line(&out, "PresharedKey")).unwrap();
    assert_eq!(fs::read(&psk_file).unwrap(), printed.as_bytes());
    let status = rig.status().await;
    let spoke = &status["spokes"][0];
    assert_eq!(spoke["name"], "phone-stock");
    assert_eq!(spoke["psk_held"], true);
    assert_eq!(spoke["installed"], true, "{status}");
    assert_eq!(spoke["renewals"], 0);
    assert_eq!(rig.coordinator_serial().await, 2);

    // renew: keys and preshared key unchanged, the entry's expiry and count moved.
    let mut out = Vec::new();
    let args = SpokeRenewArgs {
        name: "phone-stock".into(),
        expires: Expiry::Never,
        sign: rig.sign(),
    };
    admin::spoke_renew(&rig.paths, &args, &mut out).await.unwrap();
    let status = rig.status().await;
    assert_eq!(status["spokes"][0]["renewals"], 1);
    assert_eq!(status["spokes"][0]["never_expires"], true);
    assert_eq!(
        status["spokes"][0]["installed"], true,
        "the same key fits the renewed entry"
    );

    // rm: the spoke goes, its id is tombstoned, its key file is deleted.
    let mut out = Vec::new();
    let args = SpokeRmArgs {
        name: "phone-stock".into(),
        sign: rig.sign(),
    };
    admin::spoke_rm(&rig.paths, &args, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("removed: spoke \"phone-stock\", node 2"), "{out}");
    assert_eq!(rig.status().await["spokes"], Value::Array(Vec::new()));
    assert!(!psk_file.exists(), "the key of a removed spoke is deleted");
    assert_eq!(rig.coordinator_serial().await, 4);
    let last = fs::read_to_string(rig.paths.admin_dir.join("last-signed")).unwrap();
    assert!(last.starts_with("serial 4\nhash "), "{last}");

    // A new spoke never gets the removed id again.
    let out = rig.spoke_add("tablet", None).await.unwrap();
    assert!(out.contains("agent: holds the preshared key of spoke 3"), "{out}");

    // revoke takes spokes too, and refuses the host itself.
    let mut out = Vec::new();
    let args = RevokeArgs {
        names: vec!["hub".into()],
        sign: rig.sign(),
    };
    let err = admin::revoke(&rig.paths, &args, &mut out).await.unwrap_err();
    assert!(format!("{err:#}").contains("cannot revoke itself"), "{err:#}");
    let args = RevokeArgs {
        names: vec!["tablet".into()],
        sign: rig.sign(),
    };
    admin::revoke(&rig.paths, &args, &mut out).await.unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 6);

    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_holds_the_roster_when_the_coordinator_is_down_and_restarts_from_its_cache() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    coord.stop().await;

    let out = rig.spoke_add("phone-stock", None).await.unwrap();
    assert!(out.contains("agent: holds roster 2"), "{out}");
    assert!(out.contains("coordinator: unreachable"), "{out}");
    assert!(
        out.contains("[Interface]"),
        "the configuration is printed all the same: {out}"
    );

    // A restarted agent rebuilds its state from the cache, with the coordinator still down.
    agent.stop().await;
    let agent = AgentTask::start(rig.path()).await;
    let status = rig.status().await;
    assert_eq!(status["roster"]["serial"], 2);
    assert_eq!(status["cache"]["state"], "restored");
    assert_eq!(status["spokes"][0]["psk_held"], true);
    assert_eq!(status["coordinator"]["connected"], false);

    // The coordinator comes back and the agent's next hello brings it up to date.
    let coord = CoordTask::start(rig.path()).await;
    agent.stop().await;
    let agent = AgentTask::start(rig.path()).await;
    let mut serial = 0;
    for _ in 0..100 {
        serial = rig.coordinator_serial().await;
        if serial == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(serial, 2, "the agent gave the coordinator the roster it lacked");
    agent.stop().await;
    coord.stop().await;
}

/// The hub as the owner first ran it: an agent started with no cache, `init`, `spoke add`, then `status`.
#[tokio::test(flavor = "current_thread")]
async fn status_shows_what_the_coordinator_holds_now_and_the_cache_generation_written() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    let status = rig.status().await;
    assert_eq!(status["cache"]["state"], "none", "{status}");
    assert_eq!(status["cache"]["generation"], Value::Null, "{status}");

    // The CLI gives the coordinator roster 1 itself, after the agent's hello found it without a mesh.
    rig.init().await;
    let status = rig.status().await;
    assert_eq!(status["coordinator"]["roster_serial"], 1, "{status}");
    assert_eq!(status["cache"]["state"], "written", "{status}");
    assert_eq!(status["cache"]["at_start"], "none", "{status}");
    assert_eq!(status["cache"]["generation"], "cache.bin", "{status}");
    assert_eq!(status["cache"]["serial"], 1, "{status}");

    // The agent gives the coordinator roster 2 before the CLI does: its heads were 1 when it pushed.
    rig.spoke_add("phone-stock", None).await.unwrap();
    let status = rig.status().await;
    assert_eq!(status["coordinator"]["roster_serial"], 2, "{status}");
    assert_eq!(status["cache"]["serial"], 2, "{status}");
    assert_eq!(status["cache"]["previous_kept"], true, "{status}");
    let mut text = Vec::new();
    wgmesh::status::render(&status, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(
        text.contains("coordinator: connected, holds roster 2\n"),
        "{text}"
    );
    assert!(
        text.contains("roster 2 in cache.bin, previous generation kept (at start: none)"),
        "{text}"
    );

    // What status reports is on disk: a restart with the coordinator down restores roster 2 from it.
    agent.stop().await;
    coord.stop().await;
    let agent = AgentTask::start(rig.path()).await;
    let status = rig.status().await;
    assert_eq!(status["cache"]["state"], "restored", "{status}");
    assert_eq!(status["cache"]["serial"], 2, "{status}");
    assert_eq!(status["roster"]["serial"], 2, "{status}");
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_coordinator_that_does_not_answer_delays_status_by_the_wait_alone() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    // A coordinator that takes the stream and never answers.
    let listener = tokio::net::UnixListener::bind(rig.path().join("coord-agent.sock")).unwrap();
    let silent = tokio::spawn(async move {
        let mut streams = Vec::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            streams.push(stream);
        }
    });
    let mut connected = false;
    for _ in 0..200 {
        let status = rig.status().await;
        if status["coordinator"]["connected"] == Value::Bool(true) {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "the agent connects to the silent coordinator");
    let started = std::time::Instant::now();
    let status = rig.status().await;
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_secs(4),
        "status waited {took:?}"
    );
    assert_eq!(status["coordinator"]["roster_serial"], Value::Null, "{status}");
    silent.abort();
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_roster_the_agent_refuses_never_reaches_the_coordinator() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    agent.stop().await;

    // Both cache generations unreadable: the agent accepts nothing (DESIGN.md section 4.4).
    let state = rig.path().join("agent-state");
    fs::write(state.join("cache.bin"), b"garbage").unwrap();
    fs::write(state.join("cache.bin.prev"), b"garbage").unwrap();
    let agent = AgentTask::start(rig.path()).await;
    assert_eq!(
        rig.status().await["cache"]["state"],
        "unreadable: accepting nothing"
    );
    let err = rig.spoke_add("phone-stock", None).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("no roster signed by this authority key"),
        "{err:#}"
    );
    assert_eq!(rig.coordinator_serial().await, 1);

    // Even a roster this authority signed is refused, from the admin tool as from the coordinator.
    let passphrase = wgmesh_trust::Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    let authority = wgmesh::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap();
    let status = rig.status().await;
    let mesh = wgmeshd::text::parse_hex(status["node"]["mesh_id"].as_str().unwrap()).unwrap();
    let mesh = wgmesh_proto::MeshId::try_from(mesh.as_slice()).unwrap();
    let identity = wgmesh_trust::IdentitySecretKey::from_bytes(&[0x07; 32]).public_key();
    let endpoint: wgmesh_proto::Endpoint = "home.example.net:51820".parse().unwrap();
    let message = wgmesh::roster::init_roster(
        mesh,
        authority.public_key(),
        "100.80.7.0/24".parse().unwrap(),
        "hub",
        identity,
        &endpoint,
        wgmeshd::wall_now(),
    );
    let payload = wgmesh_proto::signed::encode_payload(&message).unwrap();
    let roster = wgmesh_proto::Roster::from_payload(payload).unwrap();
    let submit = wire::SubmitRoster {
        roster: Some(authority.sign(&roster).into_wire()),
    };
    let request = wire::LocalRequest::from(wire::local_request::Req::SubmitRoster(submit));
    let mut client = wgmeshd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    let reply = client.request(&request).await.unwrap();
    let Some(wire::local_reply::Reply::Notice(notice)) = reply.reply else {
        panic!("a notice, not {reply:?}");
    };
    assert!(notice.text.contains("cache could not be read"), "{}", notice.text);
    assert_eq!(rig.status().await["roster"], Value::Null);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_wrong_passphrase_or_a_conflicting_last_signed_signs_nothing() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    let wrong = rig.path().join("wrong");
    fs::write(&wrong, "not the passphrase\n").unwrap();
    let mut out = Vec::new();
    let args = SpokeRmArgs {
        name: "nobody".into(),
        sign: SignArgs {
            force: false,
            passphrase_file: Some(wrong),
        },
    };
    let err = admin::spoke_rm(&rig.paths, &args, &mut out).await.unwrap_err();
    assert!(format!("{err:#}").contains("passphrase"), "{err:#}");

    // `last-signed` names a later roster than the agent holds and no copy of it is kept, as after an
    // upgrade from a CLI that kept none: the agent is behind, and nothing is signed.
    fs::remove_file(rig.paths.admin_dir.join("last-signed.roster")).unwrap();
    let hash = "33".repeat(32);
    fs::write(
        rig.paths.admin_dir.join("last-signed"),
        format!("serial 5\nhash {hash}\n"),
    )
    .unwrap();
    let err = rig.spoke_add("phone-stock", None).await.unwrap_err();
    assert!(format!("{err:#}").contains("signed here already"), "{err:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    assert_eq!(rig.coordinator_serial().await, 1);

    // init a second time is refused: the key exists.
    let args = InitArgs {
        name: "hub".into(),
        endpoint: "home.example.net".into(),
        passphrase_file: Some(rig.passphrase.clone()),
    };
    let err = admin::init(&rig.paths, &args, &mut Vec::new()).await.unwrap_err();
    assert!(err.to_string().contains("authority key exists"), "{err:#}");
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_keeps_no_preshared_key_that_a_verified_entry_does_not_commit_to() {
    use wgmesh_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    let psk_file = rig.path().join("agent-state/spokes/2.psk");
    let held = fs::read(&psk_file).unwrap();

    let mut client = wgmeshd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    for (node_id, psk) in [(2, vec![0x11; 32]), (3, vec![0x11; 32]), (2, vec![0x11; 31])] {
        let request = wire::LocalRequest::from(Req::SpokePsk(wire::SpokePsk { node_id, psk }));
        let reply = client.request(&request).await.unwrap();
        assert!(matches!(reply.reply, Some(Reply::Notice(_))), "{reply:?}");
    }
    assert_eq!(fs::read(&psk_file).unwrap(), held, "the key that fits stays");
    assert!(!rig.path().join("agent-state/spokes/3.psk").exists());
    assert_eq!(rig.status().await["spokes"][0]["installed"], true);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn init_with_the_coordinator_down_leaves_the_agent_with_its_roster_and_its_own_record() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    let out = rig.init().await;
    assert!(out.contains("agent: holds roster 1"), "{out}");
    assert!(out.contains("coordinator: the mesh was not recorded"), "{out}");
    assert!(
        out.contains("wgmesh-coord init --mesh-id ") && out.contains("--authority-key Ed25519:"),
        "how to record the mesh by hand: {out}"
    );
    assert!(out.contains("coordinator: unreachable"), "{out}");
    let status = rig.status().await;
    assert!(
        status["record"]["seq"].as_u64().is_some(),
        "the agent took its own record: {status}"
    );
    // A spoke needs the gateway's record; the agent has it without the coordinator.
    let out = rig.spoke_add("phone-stock", None).await.unwrap();
    assert!(out.contains("agent: holds the preshared key of spoke 2"), "{out}");
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_init_whose_arguments_break_roster_1_leaves_the_agent_without_a_mesh() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;

    // A name roster 1 refuses, then an endpoint that is no host[:port]: both are refused before the agent
    // hears of the mesh, so a corrected command can run.
    for (name, endpoint) in [("Hub!", "home.example.net"), ("hub", "home example net")] {
        let args = InitArgs {
            name: name.into(),
            endpoint: endpoint.into(),
            passphrase_file: Some(rig.passphrase.clone()),
        };
        let err = admin::init(&rig.paths, &args, &mut Vec::new()).await.unwrap_err();
        assert!(!format!("{err:#}").contains("local agent refused"), "{err:#}");
        assert_eq!(rig.status().await["node"]["mesh_id"], Value::Null, "{err:#}");
        assert!(!rig.paths.admin_dir.join("authority.key").exists());
    }
    let out = rig.init().await;
    assert!(out.contains("agent: holds roster 1"), "{out}");
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_roster_the_agent_cannot_cache_is_not_reported_as_held() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    // A directory where the cache's temporary file goes: every cache write fails, as on a full disk.
    fs::create_dir(rig.path().join("agent-state/cache.bin.tmp")).unwrap();
    let err = rig.spoke_add("phone-stock", None).await.unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("could not keep roster 2"), "{text}");
    assert!(text.contains("cache could not be written"), "{text}");
    assert_eq!(
        rig.coordinator_serial().await,
        1,
        "the CLI submitted nothing after the agent's step"
    );
    agent.stop().await;
    coord.stop().await;
}

/// ISSUES #38: roster 2 was signed and recorded in `last-signed`, and the agent lost it (it could not cache
/// it, then restarted). The next command hands it exactly roster 2 again and only then signs roster 3.
#[tokio::test(flavor = "current_thread")]
async fn a_roster_signed_here_that_the_agent_lost_is_handed_to_it_again_before_anything_is_signed() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let obstacle = rig.path().join("agent-state/cache.bin.tmp");
    fs::create_dir(&obstacle).unwrap();
    rig.spoke_add("phone-stock", None).await.unwrap_err();
    let copy = fs::read(rig.paths.admin_dir.join("last-signed.roster")).unwrap();
    let last = fs::read_to_string(rig.paths.admin_dir.join("last-signed")).unwrap();
    assert!(last.starts_with("serial 2\n"), "{last}");
    coord.stop().await;
    agent.stop().await;
    fs::remove_dir(&obstacle).unwrap();
    let agent = AgentTask::start(rig.path()).await;
    assert_eq!(
        rig.status().await["roster"]["serial"],
        1,
        "the agent lost roster 2"
    );

    // A command that signs nothing in the end still brings the agent to roster 2 first, with those bytes.
    let mut out = Vec::new();
    let args = SpokeRmArgs {
        name: "nobody".into(),
        sign: rig.sign(),
    };
    let err = admin::spoke_rm(&rig.paths, &args, &mut out).await.unwrap_err();
    assert!(format!("{err:#}").contains("no spoke \"nobody\""), "{err:#}");
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("roster 2 was signed here and did not reach it"),
        "{out}"
    );
    assert!(out.contains("agent: holds roster 2"), "{out}");
    let status = rig.status().await;
    assert_eq!(status["roster"]["serial"], 2, "{status}");
    assert_eq!(
        format!("hash {}", status["roster"]["hash"].as_str().unwrap()),
        last.lines().nth(1).unwrap(),
        "the agent holds the roster 2 that was signed, not another"
    );
    assert_eq!(
        fs::read(rig.paths.admin_dir.join("last-signed.roster")).unwrap(),
        copy,
        "nothing new was signed"
    );

    // The next change builds on roster 2 and signs roster 3.
    let out = rig.spoke_add("tablet", None).await.unwrap();
    assert!(!out.contains("handing it again"), "{out}");
    assert!(
        out.contains("base: roster 2") && out.contains("signed: roster 3"),
        "{out}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 3);
    agent.stop().await;
}

/// The copy beside `last-signed` is handed out only when it is the roster `last-signed` names.
#[tokio::test(flavor = "current_thread")]
async fn a_copy_that_is_not_the_roster_last_signed_names_is_not_handed_out() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    // `last-signed` names roster 2; the copy beside it is roster 1, as after a crash between the writes.
    let last = fs::read_to_string(rig.paths.admin_dir.join("last-signed")).unwrap();
    fs::write(
        rig.paths.admin_dir.join("last-signed"),
        last.replace("serial 1\n", "serial 2\n"),
    )
    .unwrap();
    let err = rig.spoke_add("phone-stock", None).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("holds roster 1, not roster 2"),
        "{err:#}"
    );
    // A copy that does not verify is refused too.
    let mut copy = fs::read(rig.paths.admin_dir.join("last-signed.roster")).unwrap();
    let last_byte = copy.len() - 1;
    copy[last_byte] ^= 0x01;
    fs::write(rig.paths.admin_dir.join("last-signed.roster"), &copy).unwrap();
    let err = rig.spoke_add("phone-stock", None).await.unwrap_err();
    assert!(format!("{err:#}").contains("does not verify"), "{err:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    agent.stop().await;
}

/// Signs the agent's roster + 1 with `edit` applied, as the CLI would, and hands it to the agent. Returns
/// the mesh and the authority key.
async fn sign_edited(
    rig: &Rig,
    edit: impl FnOnce(&mut wire::Roster, wgmesh_proto::MeshId),
) -> (wgmesh_proto::MeshId, wgmesh_trust::AuthoritySecretKey) {
    use wgmesh_proto::wire::{local_reply::Reply, local_request::Req};

    let passphrase = wgmesh_trust::Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    let authority = wgmesh::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap();
    let mut client = wgmeshd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    let reply = client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("a state, not {reply:?}");
    };
    let mesh = wgmesh_proto::MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let base = wgmesh::roster::Base::verify(mesh, authority.public_key(), state.update.unwrap()).unwrap();
    let mut message = base.message().unwrap();
    edit(&mut message, mesh);
    let roster = wgmesh::roster::successor(base.roster(), message, wgmeshd::wall_now()).unwrap();
    let submit = wire::SubmitRoster {
        roster: Some(authority.sign(&roster).into_wire()),
    };
    let reply = client
        .request(&wire::LocalRequest::from(Req::SubmitRoster(submit)))
        .await
        .unwrap();
    assert!(matches!(reply.reply, Some(Reply::Ack(_))), "{reply:?}");
    (mesh, authority)
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_takes_its_anchor_once_and_refuses_another_mesh() {
    use wgmesh_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let status = rig.status().await;
    let mesh = wgmeshd::text::parse_hex(status["node"]["mesh_id"].as_str().unwrap()).unwrap();
    let authority = wgmesh_trust::AuthoritySecretKey::from_bytes(&[0xA7; 32]).public_key();
    let mut client = wgmeshd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    for (mesh_id, why) in [
        (vec![0x5A; 32], "another mesh"),
        (mesh.clone(), "the same mesh under another authority key"),
    ] {
        let init = wire::LocalInit {
            mesh_id,
            node_id: 1,
            authority_pub: authority.to_wire(),
        };
        let reply = client
            .request(&wire::LocalRequest::from(Req::Init(init)))
            .await
            .unwrap();
        let Some(Reply::Notice(notice)) = reply.reply else {
            panic!("{why}: a notice, not {reply:?}");
        };
        assert!(notice.text.contains("already"), "{why}: {}", notice.text);
    }
    let anchor = fs::read_to_string(rig.path().join("agent-state/anchor")).unwrap();
    assert!(
        !anchor.contains(&wgmeshd::text::hex(&authority.to_wire())),
        "{anchor}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_base_that_lists_other_agent_nodes_needs_force() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let other = wgmesh_trust::IdentitySecretKey::from_bytes(&[0x0B; 32]).public_key();
    sign_edited(&rig, |message, _| {
        let mut member = message.members[0].clone();
        member.node_id = 5;
        member.name = "box2".into();
        member.identity_pub = other.to_wire();
        member.roles = 0;
        member.spoke_endpoint = String::new();
        message.members.push(member);
    })
    .await;
    let err = rig.spoke_add("phone-stock", None).await.unwrap_err();
    assert!(format!("{err:#}").contains("--force"), "{err:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 2, "nothing was signed");
    let mut out = Vec::new();
    let mut sign = rig.sign();
    sign.force = true;
    let args = wgmesh::args::SpokeAddArgs {
        name: "phone-stock".into(),
        pubkey: None,
        expires: Expiry::After(180 * common::DAY),
        lan_endpoint: None,
        sign,
    };
    admin::spoke_add(&rig.paths, &args, &mut out).await.unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 3);
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_keeps_no_preshared_key_for_a_spoke_entry_that_has_lapsed() {
    use wgmesh_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let psk = wgmesh_trust::Psk::from_bytes(&[0x3C; 32]);
    let node = wgmesh_proto::NodeId::new(2).unwrap();
    let key = wgmesh_trust::WgSecretKey::from_bytes(&[0x3D; 32]).public_key();
    let lapsed = wgmeshd::wall_now().as_secs() - 60;
    let gateway = wgmesh_proto::NodeId::new(1).unwrap();
    sign_edited(&rig, |message, mesh| {
        let commit = psk.commit(mesh, node);
        wgmesh::roster::add_spoke(message, node, "old-phone", key, gateway, commit, lapsed);
    })
    .await;
    let mut client = wgmeshd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    let request = wire::LocalRequest::from(Req::SpokePsk(wire::SpokePsk {
        node_id: 2,
        psk: psk.expose_bytes().to_vec(),
    }));
    let reply = client.request(&request).await.unwrap();
    assert!(matches!(reply.reply, Some(Reply::Notice(_))), "{reply:?}");
    assert!(!rig.path().join("agent-state/spokes/2.psk").exists());
    agent.stop().await;
}
