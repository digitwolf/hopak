//! The admin sequence of DESIGN.md section 4.6, end to end without root: `hopak admin` against a real agent
//! (its driver without kernel devices) and a real coordinator, on sockets in a temporary directory. `init`,
//! `spoke add` (also with the internet exit of decision-log row 138), `renew`, `rm`, `revoke`, `node set`
//! and `device exit`; the agent first, then the coordinator; what each refusal stops.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::str::FromStr;
use std::time::Duration;

use hopak::admin;
use hopak::args::{
    ExitState, Expiry, InitArgs, NodeSetArgs, RevokeArgs, SignArgs, SpokeExitArgs, SpokeRenewArgs,
    SpokeRmArgs,
};
use hopak::runner::{Clock, Scripted};
use hopak_proto::wire;
use hopak_proto::{NodeId, Roles, SigPublicKey, WgPublicKey};
use hopakd::record::Ports;
use serde_json::Value;

use common::{AgentTask, CoordTask, Rig, line, position};

async fn assert_init_sequence(rig: &Rig, out: &str) {
    assert!(out.contains("signed: roster 1"), "{out}");
    assert!(
        position(out, "agent: holds roster 1") < position(out, "coordinator: holds roster 1"),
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
}

#[tokio::test(flavor = "current_thread")]
async fn init_spoke_add_renew_and_rm_follow_the_admin_sequence() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;

    let out = rig.init().await;
    assert_init_sequence(&rig, &out).await;

    // spoke add: the roster to the agent, then its key, then the coordinator; the configuration last.
    let out = rig.spoke_add("phone-stock", Some("192.0.2.10")).await.unwrap();
    let agent_roster = position(&out, "agent: holds roster 2");
    let agent_psk = position(&out, "agent: holds the preshared key of device 2");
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
    assert_eq!(status["spokes"][0]["name"], "phone-stock");
    assert_eq!(status["spokes"][0]["psk_held"], true);
    assert_eq!(status["spokes"][0]["installed"], true, "{status}");
    assert_eq!(status["spokes"][0]["renewals"], 0);
    assert_eq!(rig.coordinator_serial().await, 2);

    // renew: keys and preshared key unchanged, the entry's expiry and count moved.
    let mut out = Vec::new();
    let renew_args = SpokeRenewArgs {
        name: "phone-stock".into(),
        expires: Expiry::Never,
        sign: rig.sign(),
    };
    admin::spoke_renew(&rig.paths, &renew_args, &mut out)
        .await
        .unwrap();
    let status = rig.status().await;
    assert_eq!(status["spokes"][0]["renewals"], 1);
    assert_eq!(status["spokes"][0]["never_expires"], true);
    assert_eq!(
        status["spokes"][0]["installed"], true,
        "the same key fits the renewed entry"
    );

    // rm: the spoke goes, its id is tombstoned, its key file is deleted.
    let mut out = Vec::new();
    let rm_args = SpokeRmArgs {
        name: "phone-stock".into(),
        prune_policy: false,
        sign: rig.sign(),
    };
    admin::spoke_rm(&rig.paths, &rm_args, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("removed: device \"phone-stock\", node 2"), "{out}");
    assert_eq!(rig.status().await["spokes"], Value::Array(Vec::new()));
    assert!(!psk_file.exists(), "the key of a removed spoke is deleted");
    assert_eq!(rig.coordinator_serial().await, 4);
    let last = fs::read_to_string(rig.paths.admin_dir.join("last-signed")).unwrap();
    assert!(last.starts_with("serial 4\nhash "), "{last}");
    let out = rig.spoke_add("tablet", None).await.unwrap();
    assert!(out.contains("holds the preshared key of device 3"), "{out}");

    // revoke takes spokes too, and refuses the host itself.
    let mut out = Vec::new();
    let revoke_for = |name: &str| RevokeArgs {
        names: vec![name.into()],
        prune_policy: false,
        sign: rig.sign(),
    };
    let err = common::revoke(&rig.paths, &revoke_for("hub"), &mut out)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("cannot revoke itself"), "{err:#}");
    common::revoke(&rig.paths, &revoke_for("tablet"), &mut out)
        .await
        .unwrap();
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
    hopak::status::render(&status, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(
        text.contains("coordinator: connected over unix, holds roster 2\n"),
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
    let passphrase = hopak_trust::Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    let authority = hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap();
    let status = rig.status().await;
    let mesh = hopakd::text::parse_hex(status["node"]["mesh_id"].as_str().unwrap()).unwrap();
    let mesh = hopak_proto::MeshId::try_from(mesh.as_slice()).unwrap();
    let identity = hopak_trust::IdentitySecretKey::from_bytes(&[0x07; 32]).public_key();
    let endpoint: hopak_proto::Endpoint = "home.example.net:51820".parse().unwrap();
    let message = hopak::roster::init_roster(
        mesh,
        &authority.public_key(),
        "100.80.7.0/24".parse().unwrap(),
        "hub",
        &identity,
        &endpoint,
        hopakd::wall_now(),
    );
    let payload = hopak_proto::signed::encode_payload(&message).unwrap();
    let roster = hopak_proto::Roster::from_payload(payload).unwrap();
    let submit = wire::SubmitRoster {
        roster: Some(authority.sign(&roster).into_wire()),
    };
    let request = wire::LocalRequest::from(wire::local_request::Req::SubmitRoster(submit));
    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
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
        prune_policy: false,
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
        software: true,
        tpm_pin: false,
        legacy_ed25519: true,
        mock_tpm_state: false,
        passphrase_file: Some(rig.passphrase.clone()),
    };
    let err = common::init(&rig.paths, &args, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("authority key exists"), "{err:#}");
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_keeps_no_preshared_key_that_a_verified_entry_does_not_commit_to() {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    let psk_file = rig.path().join("agent-state/spokes/2.psk");
    let held = fs::read(&psk_file).unwrap();

    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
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
async fn the_agent_refuses_a_join_request_without_showing_the_token() {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    // Not a token anyone made: the agent refuses it, and its answer quotes nothing of the text.
    let request = wire::LocalRequest::from(Req::Join(wire::LocalJoin {
        token: "hpk1.c2VjcmV0".into(),
    }));
    let reply = client.request(&request).await.unwrap();
    let Some(Reply::Notice(notice)) = reply.reply else {
        panic!("{reply:?}");
    };
    assert_ne!(notice.text, "");
    assert!(
        !notice.text.contains("c2VjcmV0") && !notice.text.contains("hpk1."),
        "{}",
        notice.text
    );
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn init_with_the_coordinator_down_leaves_the_agent_with_its_roster_and_its_own_record() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    let out = rig.init().await;
    assert!(out.contains("agent: holds roster 1"), "{out}");
    assert!(out.contains("coordinator: the mesh was not recorded"), "{out}");
    assert!(
        out.contains("hopak-coord init --mesh-id ") && out.contains("--authority-key Ed25519:"),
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
    assert!(out.contains("holds the preshared key of device 2"), "{out}");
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
            software: true,
            tpm_pin: false,
            legacy_ed25519: true,
            mock_tpm_state: false,
            passphrase_file: Some(rig.passphrase.clone()),
        };
        let err = common::init(&rig.paths, &args, &mut Vec::new())
            .await
            .unwrap_err();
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
        prune_policy: false,
        sign: rig.sign(),
    };
    let err = admin::spoke_rm(&rig.paths, &args, &mut out).await.unwrap_err();
    assert!(format!("{err:#}").contains("no device \"nobody\""), "{err:#}");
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

#[tokio::test(flavor = "current_thread")]
async fn the_agent_takes_its_anchor_once_and_refuses_another_mesh() {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let status = rig.status().await;
    let mesh = hopakd::text::parse_hex(status["node"]["mesh_id"].as_str().unwrap()).unwrap();
    let authority = hopak_trust::AuthoritySecretKey::from_bytes(&[0xA7; 32]).public_key();
    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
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
        !anchor.contains(&hopakd::text::hex(&authority.to_wire())),
        "{anchor}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    agent.stop().await;
}

/// Row 142: run on a terminal, as the dashboard runs it, a signing command names the agent node that was
/// only silent and asks; anything but yes signs nothing, yes signs.
#[tokio::test(flavor = "current_thread")]
async fn on_a_terminal_a_silent_agent_node_is_named_and_the_owner_asked() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    common::a_second_member(&rig).await;
    for (answer, serial) in [("no", 2), ("yes", 3)] {
        let (master, terminal) = common::pty();
        let mut child = tokio::process::Command::new("setsid")
            .args(["--ctty", "--wait", env!("CARGO_BIN_EXE_hopak")])
            .args(common::path_args(&rig.paths))
            .args(["admin", "device", "add", "phone-stock", "--passphrase-file"])
            .arg(&rig.passphrase)
            .stdin(std::process::Stdio::from(terminal.try_clone().unwrap()))
            .stdout(std::process::Stdio::from(terminal.try_clone().unwrap()))
            .stderr(std::process::Stdio::from(terminal))
            .spawn()
            .unwrap();
        let shown = common::Screen::default();
        let reader = {
            let shown = shown.clone();
            let master = master.try_clone().unwrap();
            std::thread::spawn(move || {
                let mut buffer = [0_u8; 4096];
                while let Ok(read) = rustix::io::read(&master, &mut buffer) {
                    if read == 0 {
                        break;
                    }
                    shown.0.lock().unwrap().extend_from_slice(&buffer[..read]);
                }
            })
        };
        shown
            .wait_for(0, "\"box2\" (node 5) has not been heard from")
            .await;
        shown.wait_for(0, "Go on anyway? type yes: ").await;
        rustix::io::write(&master, format!("{answer}\n").as_bytes()).unwrap();
        let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .expect("the command ends")
            .unwrap();
        assert_eq!(status.success(), answer == "yes", "{status}:\n{}", shown.text());
        drop(master);
        reader.join().unwrap();
        assert_eq!(
            rig.status().await["roster"]["serial"],
            serial,
            "{answer}:\n{}",
            shown.text()
        );
    }
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_base_that_lists_other_agent_nodes_needs_force() {
    // The rig's agent has no devices and binds no in-band socket, so it receives no Head from box2 and the
    // base may be stale (DESIGN.md section 4.6); the predicate itself is tested in `admin.rs`.
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    common::a_second_member(&rig).await;
    let err = format!("{:#}", rig.spoke_add("phone-stock", None).await.unwrap_err());
    assert!(
        err.contains(
            "\"box2\" (node 5) has not been heard from: the local agent has received no Head from it since \
             it started"
        ) && err.ends_with("or with --force"),
        "{err}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 2, "nothing was signed");
    let mut out = Vec::new();
    let mut sign = rig.sign();
    sign.force = true;
    let args = hopak::args::SpokeAddArgs {
        name: "phone-stock".into(),
        pubkey: None,
        expires: Expiry::After(180 * common::DAY),
        lan_endpoint: None,
        exit: false,
        dns: Vec::new(),
        gateway: None,
        psk_commit: None,
        sign,
    };
    admin::spoke_add(&rig.paths, &args, &mut out).await.unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 3);
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_keeps_no_preshared_key_for_a_spoke_entry_that_has_lapsed() {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let psk = hopak_trust::Psk::from_bytes(&[0x3C; 32]);
    let node = hopak_proto::NodeId::new(2).unwrap();
    let key = hopak_trust::WgSecretKey::from_bytes(&[0x3D; 32]).public_key();
    let lapsed = hopakd::wall_now().as_secs() - 60;
    let gateway = hopak_proto::NodeId::new(1).unwrap();
    common::sign_edited(&rig, |message, mesh| {
        let commit = psk.commit(mesh, node);
        hopak::roster::add_spoke(message, node, "old-phone", key, gateway, commit, lapsed);
    })
    .await;
    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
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

/// `admin node set <name> --spoke-endpoint <endpoint>` as the binary runs it: on the system's clock, nothing
/// on standard input. Its report, or its error.
async fn node_set(rig: &Rig, name: &str, endpoint: &str, force: bool) -> anyhow::Result<String> {
    let mut sign = rig.sign();
    sign.force = force;
    let args = NodeSetArgs {
        name: name.into(),
        spoke_endpoint: Some(endpoint.into()),
        add_roles: Vec::new(),
        rm_roles: Vec::new(),
        add_tags: Vec::new(),
        rm_tags: Vec::new(),
        static_endpoints: Vec::new(),
        clear_static_endpoints: false,
        allow_exits: Vec::new(),
        clear_allowed_exits: false,
        sign,
    };
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);
    let mut out = Vec::new();
    Box::pin(admin::node_set(&rig.paths, &args, &mut runner, &mut out)).await?;
    Ok(String::from_utf8(out).unwrap())
}

/// The public half of the rig's authority key, unsealed as the CLI unseals it.
fn authority(rig: &Rig) -> SigPublicKey {
    let passphrase = hopak_trust::Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap()
        .public_key()
}

/// The roster the local agent holds, verified under `authority` and decoded into its wire message.
async fn held_roster(rig: &Rig, authority: &SigPublicKey) -> wire::Roster {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    let reply = client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("a state, not {reply:?}");
    };
    let mesh = hopak_proto::MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let base = hopak::roster::Base::verify(mesh, authority.clone(), state.update.unwrap()).unwrap();
    base.message().unwrap()
}

/// Asserts that `after` is `before` with the next serial, a later issue time and `endpoint` as the spoke
/// endpoint of member `node`, and nothing else changed: no other member, spoke, invite, tombstone,
/// parameter, authority or policy, and no other field of that member.
fn only_the_spoke_endpoint_changed(before: wire::Roster, after: &wire::Roster, node: u32, endpoint: &str) {
    assert!(after.issued_at >= before.issued_at, "{after:?}");
    let mut expected = before;
    expected.serial += 1;
    expected.issued_at = after.issued_at;
    let member = expected
        .members
        .iter_mut()
        .find(|member| member.node_id == node)
        .unwrap();
    assert_ne!(member.spoke_endpoint, endpoint, "the test changes the endpoint");
    endpoint.clone_into(&mut member.spoke_endpoint);
    assert_eq!(after, &expected);
}

/// `node set --spoke-endpoint` (DESIGN.md sections 4.6 and 9.1): a DNS name and addresses with and without
/// a port, each signed as base + 1 with nothing else changed, held by the agent first and then by the
/// coordinator, and printed by the next `spoke add`.
#[tokio::test(flavor = "current_thread")]
async fn node_set_moves_the_spoke_endpoint_that_spoke_add_prints_and_nothing_else() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    let authority = authority(&rig);
    let mut old = "home.example.net:51820".to_owned();
    for (serial, (given, set)) in (3_u64..).zip([
        ("hub.example.org", "hub.example.org:51820"),
        ("203.0.113.7:4500", "203.0.113.7:4500"),
        ("203.0.113.7", "203.0.113.7:51820"),
        ("2001:db8::7", "[2001:db8::7]:51820"),
        ("[2001:db8::7]:4500", "[2001:db8::7]:4500"),
    ]) {
        let before = held_roster(&rig, &authority).await;
        let out = node_set(&rig, "hub", given, false).await.unwrap();
        assert!(
            out.contains(&format!("device address of \"hub\": {old} -> {set}\n")),
            "{given}: {out}"
        );
        let signed = position(&out, &format!("signed: roster {serial}\n"));
        let held = position(&out, &format!("agent: holds roster {serial}\n"));
        let coordinator = position(&out, &format!("coordinator: holds roster {serial}\n"));
        let reminder = position(
            &out,
            "Devices added before keep their own Endpoint line (1 device(s) of \"hub\"",
        );
        assert!(
            signed < held && held < coordinator && coordinator < reminder,
            "{out}"
        );
        assert!(out.contains(&format!("get {set}.")), "{out}");
        let status = rig.status().await;
        assert_eq!(status["roster"]["serial"], serial, "{status}");
        assert_eq!(status["node"]["spoke_endpoint"], set, "{status}");
        assert_eq!(rig.coordinator_serial().await, serial);
        let after = held_roster(&rig, &authority).await;
        only_the_spoke_endpoint_changed(before, &after, 1, set);
        set.clone_into(&mut old);
    }
    // A spoke added from now on is given the new endpoint.
    let out = rig.spoke_add("tablet", None).await.unwrap();
    assert_eq!(line(&out, "Endpoint"), "[2001:db8::7]:4500");
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn node_set_of_the_value_the_roster_holds_signs_nothing() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let last = fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();
    let copy = fs::read(rig.paths.admin_dir.join("last-signed.roster")).unwrap();
    for given in ["home.example.net", "home.example.net:51820"] {
        let out = node_set(&rig, "hub", given, false).await.unwrap();
        assert!(
            out.contains(
                "device address of \"hub\": home.example.net:51820 in roster 1 already: nothing to sign\n"
            ),
            "{given}: {out}"
        );
        assert!(!out.contains("signed:") && !out.contains(" -> "), "{out}");
    }
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    assert_eq!(rig.coordinator_serial().await, 1);
    assert_eq!(fs::read(rig.paths.admin_dir.join("last-signed")).unwrap(), last);
    assert_eq!(
        fs::read(rig.paths.admin_dir.join("last-signed.roster")).unwrap(),
        copy
    );
    agent.stop().await;
    coord.stop().await;
}

/// `node set` reads the endpoint with the roster's own parser (DESIGN.md section 13.2), before it asks for
/// the passphrase, so it never signs an endpoint an agent would refuse.
#[tokio::test(flavor = "current_thread")]
async fn node_set_refuses_an_endpoint_the_roster_refuses() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let last = fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();

    // Not one spelling of host:port: a space, upper case, an empty label, a hyphen in front, port 0, a
    // leading zero, a port above 65535, a sign, an IPv4 address with a leading zero or three octets or an
    // octet above 255, an open bracket, an IPv6 address not in RFC 5952, an IPv4-mapped one, two ports.
    for bad in [
        "",
        "home example net",
        "Home.example.net",
        "hub..example.org",
        "-hub.example.org",
        "hub.example.org:0",
        "hub.example.org:051820",
        "hub.example.org:65536",
        "hub.example.org:+1",
        "203.0.113.07",
        "203.0.113",
        "999.0.113.7",
        "[2001:db8::7",
        "2001:DB8::7",
        "[2001:0db8::7]:4500",
        "::ffff:192.0.2.1",
        "[::ffff:192.0.2.1]:51820",
        "hub.example.org:51820:1",
    ] {
        let err = node_set(&rig, "hub", bad, false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("{bad:?} is no host[:port]")),
            "{bad:?}: {err:#}"
        );
    }
    // The endpoint is judged before the passphrase is asked for.
    let mut sign = rig.sign();
    sign.passphrase_file = Some(rig.path().join("no-such-file"));
    let args = NodeSetArgs {
        name: "hub".into(),
        spoke_endpoint: Some("home example net".into()),
        add_roles: Vec::new(),
        rm_roles: Vec::new(),
        add_tags: Vec::new(),
        rm_tags: Vec::new(),
        static_endpoints: Vec::new(),
        clear_static_endpoints: false,
        allow_exits: Vec::new(),
        clear_allowed_exits: false,
        sign,
    };
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);
    let err = Box::pin(admin::node_set(&rig.paths, &args, &mut runner, &mut Vec::new()))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("is no host[:port]"), "{err:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    assert_eq!(
        fs::read(rig.paths.admin_dir.join("last-signed")).unwrap(),
        last,
        "nothing was signed"
    );
    agent.stop().await;
}

/// `node set` changes the spoke endpoint of a member with the gateway role and nothing else (DESIGN.md
/// section 13.2): not of a spoke, an invite, a name the roster does not list or a member without the role.
#[tokio::test(flavor = "current_thread")]
async fn node_set_changes_the_spoke_endpoint_of_a_gateway_member_alone() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    let last = fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();

    // A spoke and a name the roster does not list.
    let err = node_set(&rig, "phone-stock", "203.0.113.7", false)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("\"phone-stock\" is a device (node 2), not a member"),
        "{err:#}"
    );
    let err = node_set(&rig, "nobody", "203.0.113.7", false).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("the roster lists no member \"nobody\""),
        "{err:#}"
    );

    // A tag on the hub; a member without the gateway role; a second gateway, elsewhere, with a tag, a static
    // endpoint and a record sequence floor, which a change of its spoke endpoint keeps, and no spoke
    // endpoint yet, as `confirm` makes a member; an invite; a tombstone. The roster now lists other agent
    // nodes, with which the rig's agent, which binds no in-band socket, exchanges no Head, so a change
    // wants --force (DESIGN.md section 4.6).
    let box2 = hopak_trust::IdentitySecretKey::from_bytes(&[0x0B; 32]).public_key();
    let vps = hopak_trust::IdentitySecretKey::from_bytes(&[0x0C; 32]).public_key();
    common::sign_edited(&rig, |message, mesh| {
        message.members[0].tags.push("home".into());
        message.members.push(wire::Member {
            node_id: 5,
            name: "box2".into(),
            identity_pub: box2.to_wire(),
            tags: vec!["server".into()],
            roles: 0,
            static_endpoints: vec!["198.51.100.20:51821".into()],
            min_record_seq: 0,
            spoke_endpoint: String::new(),
            allowed_exits: Vec::new(),
        });
        message.members.push(wire::Member {
            node_id: 6,
            name: "vps".into(),
            identity_pub: vps.to_wire(),
            tags: vec!["cloud".into()],
            roles: Roles::GATEWAY.bits(),
            static_endpoints: vec!["198.51.100.9:51821".into()],
            min_record_seq: 3,
            spoke_endpoint: String::new(),
            allowed_exits: Vec::new(),
        });
        let node = NodeId::new(7).unwrap();
        let seed = hopak_trust::InviteSeed::from_bytes(&[0x5E; 32]);
        let invite = hopak::roster::NewInvite {
            node,
            name: "box3",
            credential: seed.credential_key(mesh, node).unwrap().public_key(),
            wg_key: seed.wg_key(mesh, node).unwrap().public_key(),
            tags: &[],
            roles: Roles::NONE,
            not_after: hopakd::wall_now().checked_add_secs(900).unwrap(),
            quic_spki_commit: None,
        };
        hopak::roster::add_invite(message, &invite);
        message.tombstones.push(9);
    })
    .await;
    for (name, refusal) in [
        ("box2", "\"box2\" (node 5) has no gateway role"),
        ("box3", "\"box3\" is an invite (node 7), not a member yet"),
    ] {
        let err = node_set(&rig, name, "203.0.113.7:51820", true).await.unwrap_err();
        assert!(format!("{err:#}").contains(refusal), "{err:#}");
    }
    let err = node_set(&rig, "hub", "hub.example.org", false).await.unwrap_err();
    assert!(format!("{err:#}").contains("--force"), "{err:#}");
    // The port of a gateway whose record the local agent does not hold is not guessed.
    let err = node_set(&rig, "vps", "198.51.100.9", true).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("holds no node record of \"vps\" (node 6)"),
        "{err:#}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 3);
    assert_eq!(
        fs::read(rig.paths.admin_dir.join("last-signed")).unwrap(),
        last,
        "nothing was signed"
    );

    // With --force: the second gateway's endpoint, then the hub's, and nothing else in the roster.
    let authority = authority(&rig);
    let before = held_roster(&rig, &authority).await;
    let out = node_set(&rig, "vps", "198.51.100.9:51820", true).await.unwrap();
    assert!(
        out.contains("device address of \"vps\": none -> 198.51.100.9:51820\n"),
        "{out}"
    );
    assert!(out.contains("(0 device(s) of \"vps\""), "{out}");
    let after = held_roster(&rig, &authority).await;
    only_the_spoke_endpoint_changed(before, &after, 6, "198.51.100.9:51820");
    let out = node_set(&rig, "hub", "hub.example.org", true).await.unwrap();
    assert!(
        out.contains("device address of \"hub\": home.example.net:51820 -> hub.example.org:51820\n"),
        "{out}"
    );
    let latest = held_roster(&rig, &authority).await;
    only_the_spoke_endpoint_changed(after, &latest, 1, "hub.example.org:51820");
    assert_eq!(rig.status().await["roster"]["serial"], 5);
    agent.stop().await;
    coord.stop().await;
}

/// A port left out is the one the gateway's node record gives `hpk-gw0`, for `init --endpoint` as for
/// `node set --spoke-endpoint` (DESIGN.md section 9.1); a port given is kept, since a router may forward
/// another outside port to it.
#[tokio::test(flavor = "current_thread")]
async fn a_spoke_endpoint_without_a_port_takes_the_port_of_hpk_gw0_from_the_record() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let ports = Ports {
        wg: 51_821,
        gw: 51_999,
        ..Ports::default()
    };
    let agent = AgentTask::start_on(rig.path(), None, ports).await;
    rig.init().await;
    let status = rig.status().await;
    assert_eq!(
        status["node"]["spoke_endpoint"], "home.example.net:51999",
        "{status}"
    );
    let out = node_set(&rig, "hub", "203.0.113.7", false).await.unwrap();
    assert!(
        out.contains("device address of \"hub\": home.example.net:51999 -> 203.0.113.7:51999\n"),
        "{out}"
    );
    node_set(&rig, "hub", "203.0.113.7:51820", false).await.unwrap();
    let out = rig.spoke_add("phone-stock", None).await.unwrap();
    assert_eq!(line(&out, "Endpoint"), "203.0.113.7:51820");
    agent.stop().await;
    coord.stop().await;
}

/// `admin device exit <name> on --dns <dns>…`, or `off` without `on`, on `clock` with nothing on standard
/// input: as the binary runs it when `clock` is the system's. Its report, or its error.
async fn device_exit(
    rig: &Rig,
    name: &str,
    on: bool,
    dns: &[Ipv4Addr],
    sign: SignArgs,
    clock: Clock,
) -> anyhow::Result<String> {
    let args = SpokeExitArgs {
        name: name.into(),
        state: if on { ExitState::On } else { ExitState::Off },
        dns: dns.to_vec(),
        sign,
    };
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);
    runner.clock = clock;
    let mut out = Vec::new();
    Box::pin(admin::spoke_exit(&rig.paths, &args, &mut runner, &mut out)).await?;
    Ok(String::from_utf8(out).unwrap())
}

/// [`device_exit`] on the system's clock, with the rig's signing options.
async fn exit(rig: &Rig, name: &str, on: bool, dns: &[Ipv4Addr]) -> anyhow::Result<String> {
    device_exit(rig, name, on, dns, rig.sign(), Clock::system()).await
}

/// A resolver of the documentation ranges, which stand for public ones.
const RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

/// Asserts that `after` is `before` with the next serial, a later issue time and `exit` as the internet
/// exit of the device named `name`, and nothing else changed.
fn only_the_exit_changed(before: wire::Roster, after: &wire::Roster, name: &str, exit: bool) {
    assert!(after.issued_at >= before.issued_at, "{after:?}");
    let mut expected = before;
    expected.serial += 1;
    expected.issued_at = after.issued_at;
    let spoke = expected
        .spokes
        .iter_mut()
        .find(|spoke| spoke.name == name)
        .unwrap();
    assert_ne!(spoke.exit, exit, "the test changes the exit");
    spoke.exit = exit;
    assert_eq!(after, &expected);
}

/// The two app prefixes the configuration of a device of the mesh alone routes, from its `AllowedIPs`.
fn mesh_prefixes(config: &str) -> String {
    let allowed = line(config, "AllowedIPs");
    assert!(!allowed.contains("/0"), "{allowed}");
    allowed.to_owned()
}

/// `device add --exit --dns` (DESIGN.md section 9.1, decision-log row 138): the entry carries the grant,
/// signed with the roster, and every configuration printed routes everything into the tunnel and names the
/// resolvers; a device added without it gets the configuration of the mesh alone.
#[tokio::test(flavor = "current_thread")]
async fn device_add_with_the_exit_grants_it_and_prints_a_full_tunnel_configuration() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let plain = rig.spoke_add("tablet", None).await.unwrap();
    let mesh = mesh_prefixes(&plain);
    assert!(!plain.contains("DNS") && !plain.contains("internet"), "{plain}");

    let resolvers = [Ipv4Addr::new(198, 51, 100, 53), RESOLVER];
    let out = rig
        .spoke_add_with("phone", Some("192.0.2.10"), true, &resolvers)
        .await
        .unwrap();
    let full = format!("AllowedIPs = {mesh}, 0.0.0.0/0, ::/0\n");
    let dns = "DNS = 198.51.100.53, 192.0.2.53\n";
    assert_eq!(out.matches(&full).count(), 2, "both configurations: {out}");
    assert_eq!(out.matches(dns).count(), 2, "both configurations: {out}");
    assert!(
        position(&out, "Address = ") < position(&out, dns) && position(&out, dns) < position(&out, "MTU = "),
        "{out}"
    );
    assert!(
        out.contains(
            "it reaches the internet through hub, IPv4 only, and asks 198.51.100.53, 192.0.2.53 for names\n"
        ),
        "{out}"
    );
    assert!(
        position(&out, "coordinator: holds roster 3") < position(&out, "it reaches the internet"),
        "{out}"
    );
    assert!(
        out.contains("`sudo hopak doctor` checks what that needs here"),
        "{out}"
    );

    // The grant is in the signed roster, for this device alone, and the agent shows it.
    let held = held_roster(&rig, &authority(&rig)).await;
    let exits: Vec<(&str, bool)> = held
        .spokes
        .iter()
        .map(|spoke| (spoke.name.as_str(), spoke.exit))
        .collect();
    assert_eq!(exits, [("tablet", false), ("phone", true)]);
    let status = rig.status().await;
    assert_eq!(status["spokes"][0]["exit"], false, "{status}");
    assert_eq!(status["spokes"][1]["exit"], true, "{status}");
    assert_eq!(status["spokes"][1]["gateway_name"], "hub", "{status}");
    assert_eq!(rig.coordinator_serial().await, 3);
    agent.stop().await;
    coord.stop().await;
}

/// `--dns` is judged before the passphrase is asked for (DESIGN.md section 9.1): 1 to 4 IPv4 addresses the
/// exit forwards to, without duplicates, and only with `--exit` or `on`. Nothing is signed.
#[tokio::test(flavor = "current_thread")]
async fn resolvers_the_exit_cannot_use_are_refused_before_the_passphrase() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone", None).await.unwrap();
    let last = fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();
    let mut sign = rig.sign();
    sign.passphrase_file = Some(rig.path().join("no-such-file"));
    let add = |exit: bool, dns: &[Ipv4Addr]| hopak::args::SpokeAddArgs {
        name: "tablet".into(),
        pubkey: None,
        expires: Expiry::After(180 * common::DAY),
        lan_endpoint: None,
        exit,
        dns: dns.to_vec(),
        gateway: None,
        psk_commit: None,
        sign: sign.clone(),
    };
    let public = |last: u8| Ipv4Addr::new(198, 51, 100, last);
    let five: Vec<Ipv4Addr> = (1..=5).map(public).collect();
    let blocked = "the hub's internet exit does not forward to private, mesh or special addresses";
    for (dns, refusal) in [
        (
            vec![Ipv4Addr::new(192, 168, 1, 1)],
            format!("--dns 192.168.1.1: {blocked}"),
        ),
        (
            vec![Ipv4Addr::new(10, 0, 0, 53)],
            format!("--dns 10.0.0.53: {blocked}"),
        ),
        (
            vec![Ipv4Addr::new(100, 80, 7, 1)],
            format!("--dns 100.80.7.1: {blocked}"),
        ),
        (five, "--dns takes at most 4 addresses, not 5".to_owned()),
        (
            vec![public(1), public(1)],
            "--dns names 198.51.100.1 twice".to_owned(),
        ),
        (Vec::new(), "the internet exit needs --dns".to_owned()),
    ] {
        let mut out = Vec::new();
        let err = admin::spoke_add(&rig.paths, &add(true, &dns), &mut out)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").starts_with(&refusal), "{dns:?}: {err:#}");
        let err = device_exit(&rig, "phone", true, &dns, sign.clone(), Clock::system())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").starts_with(&refusal), "{dns:?}: {err:#}");
    }
    let err = admin::spoke_add(&rig.paths, &add(false, &[RESOLVER]), &mut Vec::new())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").starts_with("--dns goes with --exit"),
        "{err:#}"
    );
    let err = device_exit(&rig, "phone", false, &[RESOLVER], sign.clone(), Clock::system())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").starts_with("`off` takes no --dns"), "{err:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 2);
    assert_eq!(
        fs::read(rig.paths.admin_dir.join("last-signed")).unwrap(),
        last,
        "nothing was signed"
    );
    agent.stop().await;
}

/// Asserts that `out`, the report of `device exit phone on --dns 192.0.2.53` that signs roster 3, holds its
/// steps in order and then the two lines to set in the WireGuard app, with `mesh` the device's mesh prefixes,
/// and no key.
fn assert_reports_the_lines_to_set(out: &str, mesh: &str) {
    let signed = position(out, "signed: roster 3\n");
    let held = position(out, "agent: holds roster 3\n");
    let granted = position(
        out,
        "device \"phone\" (node 2): internet exit on, through \"hub\"\n",
    );
    let coordinator = position(out, "coordinator: holds roster 3\n");
    let lines = position(out, "  in [Interface]:  DNS = 192.0.2.53\n");
    assert!(
        signed < held && held < granted && granted < coordinator && coordinator < lines,
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "  in [Peer]:       AllowedIPs = {mesh}, 0.0.0.0/0, ::/0\n"
        )),
        "{out}"
    );
    assert!(
        out.contains(
            "No new QR code: the device's private key is not kept, and the preshared key never leaves the \
             gateway's agent."
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "`sudo hopak admin device rm phone`, then `sudo hopak admin device add phone --exit --dns \
             192.0.2.53`"
        ),
        "{out}"
    );
    assert!(
        out.contains("`sudo hopak doctor` checks what the internet exit needs"),
        "{out}"
    );
    assert!(
        !out.contains("PrivateKey") && !out.contains("PresharedKey"),
        "{out}"
    );
}

/// Asserts that `device exit NAME on` and `off` refuse each of `names` in the device's words.
async fn assert_no_device(rig: &Rig, names: &[&str]) {
    for name in names {
        for on in [true, false] {
            let dns: &[Ipv4Addr] = if on { &[RESOLVER] } else { &[] };
            let err = exit(rig, name, on, dns).await.unwrap_err();
            assert!(
                format!("{err:#}").contains(&format!(
                    "the roster lists no device {name:?}: `hopak admin device ls` lists them"
                )),
                "{name} {on}: {err:#}"
            );
        }
    }
}

/// `device exit NAME on|off` (DESIGN.md section 9.1, decision-log row 138) signs the grant of one device
/// and nothing else, on the runner's clock; a value the entry holds signs nothing; `renew` keeps the grant;
/// a name that is no device is refused in the device's words.
#[tokio::test(flavor = "current_thread")]
async fn exit_on_and_off_sign_the_grant_alone_and_a_value_held_signs_nothing() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let mesh = mesh_prefixes(&rig.spoke_add("phone", None).await.unwrap());
    let authority = authority(&rig);
    let last = || fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();

    // Off for a device that does not have it: nothing is signed.
    let before = last();
    let out = exit(&rig, "phone", false, &[]).await.unwrap();
    assert!(
        out.contains("\"phone\" does not have the internet exit: nothing to sign\n"),
        "{out}"
    );
    assert!(!out.contains("signed:"), "{out}");
    assert_eq!(last(), before);

    // On, signed at the runner's clock: the grant and nothing else, then the two lines to set.
    let before = held_roster(&rig, &authority).await;
    let at = hopakd::wall_now().checked_add_secs(30).unwrap();
    let clock = Clock::from_fn(move || at);
    let out = device_exit(&rig, "phone", true, &[RESOLVER], rig.sign(), clock)
        .await
        .unwrap();
    assert_reports_the_lines_to_set(&out, &mesh);
    let after = held_roster(&rig, &authority).await;
    assert_eq!(after.issued_at, at.as_secs(), "signed at the runner's clock");
    only_the_exit_changed(before, &after, "phone", true);
    assert_eq!(rig.status().await["spokes"][0]["exit"], true);
    assert_eq!(rig.coordinator_serial().await, 3);

    // On again: the entry holds it, so nothing is signed.
    let before = last();
    let out = exit(&rig, "phone", true, &[RESOLVER]).await.unwrap();
    assert!(
        out.contains("device \"phone\": internet exit already on in roster 3: nothing to sign\n"),
        "{out}"
    );
    assert!(!out.contains("signed:"), "{out}");
    assert_eq!(last(), before);

    // A renewal keeps the grant.
    let args = SpokeRenewArgs {
        name: "phone".into(),
        expires: Expiry::Never,
        sign: rig.sign(),
    };
    admin::spoke_renew(&rig.paths, &args, &mut Vec::new())
        .await
        .unwrap();
    let renewed = held_roster(&rig, &authority).await;
    assert_eq!((renewed.serial, renewed.spokes[0].exit), (4, true));

    // Off: the grant and nothing else, and the lines that end the full tunnel.
    let out = exit(&rig, "phone", false, &[]).await.unwrap();
    assert!(
        out.contains("device \"phone\" (node 2): internet exit off\n"),
        "{out}"
    );
    assert!(
        out.contains("it has no internet while its tunnel is on, until that configuration changes"),
        "{out}"
    );
    assert!(out.contains("  in [Interface]:  remove the DNS line\n"), "{out}");
    assert!(
        out.contains(&format!("  in [Peer]:       AllowedIPs = {mesh}\n")),
        "{out}"
    );
    let withdrawn = held_roster(&rig, &authority).await;
    only_the_exit_changed(renewed, &withdrawn, "phone", false);
    assert_eq!(rig.status().await["spokes"][0]["exit"], false);
    let before = last();
    let out = exit(&rig, "phone", false, &[]).await.unwrap();
    assert!(
        out.contains("\"phone\" does not have the internet exit: nothing to sign\n"),
        "{out}"
    );
    assert_eq!(last(), before);

    // A name the roster does not list, and a member's: no device, nothing signed.
    assert_no_device(&rig, &["nobody", "hub"]).await;
    assert_eq!(last(), before);
    assert_eq!(rig.status().await["roster"]["serial"], 5);
    agent.stop().await;
    coord.stop().await;
}

/// A node record of the member `node` with capability `cap`, as its agent would sign it with `identity`.
fn record_of(
    identity: &hopak_trust::IdentitySecretKey,
    mesh: hopak_proto::MeshId,
    node: u16,
    cap: u32,
    seq: u64,
    key_issued_at: u64,
) -> wire::Signed {
    let issued_at = hopakd::wall_now().as_secs().max(key_issued_at);
    let message = wire::NodeRecord {
        mesh_id: mesh.into(),
        node_id: node.into(),
        seq,
        wg_pub: hopak_trust::WgSecretKey::from_bytes(&[0x61; 32])
            .public_key()
            .into(),
        gw_pub: hopak_trust::WgSecretKey::from_bytes(&[0x62; 32])
            .public_key()
            .into(),
        wg_port: 51_821,
        gw_port: 51_820,
        cap,
        issued_at,
        not_after: issued_at + 7 * common::DAY,
        key_issued_at,
        ..wire::NodeRecord::default()
    };
    let payload = hopak_proto::signed::encode_payload(&message).unwrap();
    identity
        .sign(&hopak_proto::NodeRecord::from_payload(payload).unwrap())
        .into_wire()
}

/// Publishes `record` to the coordinator, as the agent of its node would, and waits until the local agent
/// holds the record of `node` with sequence number `seq`.
async fn publish_record(rig: &Rig, record: wire::Signed, node: u32, seq: u64) {
    use hopak_proto::wire::{envelope::Msg, local_reply::Reply, local_request::Req};

    let mut coord = hopak::coord::CoordClient::connect(&rig.paths.coord_socket)
        .await
        .unwrap();
    let answer = coord
        .ask(Msg::PublishRecord(wire::PublishRecord { record: Some(record) }))
        .await
        .unwrap();
    assert!(matches!(answer, Msg::Ack(_)), "{answer:?}");
    for _ in 0..250 {
        let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
            .await
            .unwrap();
        let reply = client
            .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
            .await
            .unwrap();
        let Some(Reply::State(state)) = reply.reply else {
            panic!("a state, not {reply:?}");
        };
        let held = state.update.unwrap_or_default().records.iter().any(|signed| {
            let record: wire::NodeRecord = hopak_proto::signed::decode_payload(&signed.payload).unwrap();
            record.node_id == node && record.seq == seq
        });
        if held {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the local agent never held record {seq} of node {node}");
}

/// `exit on` asks the record of the device's gateway, before the passphrase is asked for (DESIGN.md section
/// 9.1, decision-log row 138): none, or one of capability 1, is refused; once the gateway's agent publishes
/// capability 2, the grant is signed, and its agent is the one that acts on it.
#[tokio::test(flavor = "current_thread")]
async fn exit_on_wants_the_devices_gateway_to_know_the_exit() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let vps = hopak_trust::IdentitySecretKey::from_bytes(&[0x0C; 32]);
    let psk = hopak_trust::Psk::from_bytes(&[0x3C; 32]);
    let key = hopak_trust::WgSecretKey::from_bytes(&[0x3D; 32]).public_key();
    let (mesh, _) = common::sign_edited(&rig, |message, mesh| {
        message.members.push(wire::Member {
            node_id: 6,
            name: "vps".into(),
            identity_pub: vps.public_key().to_wire(),
            roles: Roles::GATEWAY.bits(),
            ..wire::Member::default()
        });
        let node = NodeId::new(7).unwrap();
        let gateway = NodeId::new(6).unwrap();
        let commit = psk.commit(mesh, node);
        hopak::roster::add_spoke(message, node, "tab", key, gateway, commit, 0);
    })
    .await;
    // The coordinator takes roster 2 from the agent before it judges the gateway's records by it.
    for _ in 0..250 {
        if rig.coordinator_serial().await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rig.coordinator_serial().await, 2);
    let mut sign = rig.sign();
    sign.force = true;
    let mut unread = sign.clone();
    unread.passphrase_file = Some(rig.path().join("no-such-file"));

    let err = device_exit(&rig, "tab", true, &[RESOLVER], unread.clone(), Clock::system())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").starts_with("gateway \"vps\" has published no node record"),
        "{err:#}"
    );
    // An admin directory that keeps no public key has the record judged once the key is unsealed, on the
    // base the change would be signed on: refused all the same, and nothing signed.
    let admin_dir = hopak::authority::AdminDir::new(&rig.paths.admin_dir);
    fs::remove_file(admin_dir.public_key_path()).unwrap();
    let last = fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();
    let err = device_exit(&rig, "tab", true, &[RESOLVER], sign.clone(), Clock::system())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").starts_with("gateway \"vps\" has published no node record"),
        "{err:#}"
    );
    assert!(
        admin_dir.public_key().unwrap().is_some(),
        "the unsealing kept it again"
    );
    assert_eq!(fs::read(rig.paths.admin_dir.join("last-signed")).unwrap(), last);
    let seq = hopakd::wall_now().as_secs();
    publish_record(&rig, record_of(&vps, mesh, 6, 1, seq, seq), 6, seq).await;
    let err = device_exit(&rig, "tab", true, &[RESOLVER], unread, Clock::system())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").starts_with(
            "gateway \"vps\" runs a hopak that ignores the exit: its node record has capability 1"
        ),
        "{err:#}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 2, "nothing was signed");

    publish_record(&rig, record_of(&vps, mesh, 6, 2, seq + 1, seq), 6, seq + 1).await;
    let out = device_exit(&rig, "tab", true, &[RESOLVER], sign, Clock::system())
        .await
        .unwrap();
    assert!(
        out.contains("device \"tab\" (node 7): internet exit on, through \"vps\"\n"),
        "{out}"
    );
    assert!(
        out.contains("\"tab\" is a device of \"vps\": its agent acts on the grant once it holds roster 3"),
        "{out}"
    );
    assert_eq!(rig.status().await["spokes"][0]["exit"], true);
    agent.stop().await;
    coord.stop().await;
}

/// A local agent from before the internet exit, whose status has no `exit` object, ignores the grant: a
/// record keeps its capability until its agent signs a new one, so after a rollback the record may still
/// claim it. `device add --exit` and `device exit on` stop before the passphrase is asked for (DESIGN.md
/// section 9.1).
#[tokio::test(flavor = "current_thread")]
async fn a_local_agent_whose_status_shows_no_exit_takes_no_grant() {
    use hopak_proto::wire::local_reply::Reply;

    let rig = Rig::new();
    // A stand-in for the older agent: every request gets its status, which has no `exit` object.
    let listener = hopakd::listen::bind(&rig.paths.agent_socket).unwrap();
    let (calls, mut inbox) = tokio::sync::mpsc::channel(hopakd::listen::CALL_QUEUE);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let accept = tokio::spawn(hopakd::listen::serve(
        listener,
        common::uid(rig.path()),
        calls,
        stopped,
    ));
    let older = tokio::spawn(async move {
        while let Some(call) = inbox.recv().await {
            let json = r#"{"version":"0.1.0","forwarding":{"wanted":[],"kept":[]},"spokes":[]}"#;
            let status = Reply::Status(wire::LocalStatusReply { json: json.into() });
            drop(call.reply.send(wire::LocalReply::from(status)));
        }
    });
    let mut sign = rig.sign();
    sign.passphrase_file = Some(rig.path().join("no-such-file"));
    let refusal = "the local agent runs a hopak that ignores the exit";

    let args = hopak::args::SpokeAddArgs {
        name: "phone".into(),
        pubkey: None,
        expires: Expiry::After(180 * common::DAY),
        lan_endpoint: None,
        exit: true,
        dns: vec![RESOLVER],
        gateway: None,
        psk_commit: None,
        sign: sign.clone(),
    };
    let err = admin::spoke_add(&rig.paths, &args, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").starts_with(refusal), "{err:#}");
    let err = device_exit(&rig, "phone", true, &[RESOLVER], sign, Clock::system())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").starts_with(refusal), "{err:#}");

    stop.send_replace(true);
    accept.await.unwrap();
    older.await.unwrap();
}

/// A stale, mismatched, or malformed `authority.pub` must not stop a signing command that runs
/// `preflight_base` (`device rm`, `device exit`, etc.): it defers to `Session::open`, which unseals
/// `authority.key`, verifies the agent's roster, and repairs `authority.pub` (DESIGN.md section 3.1,
/// decision-log row 121).
#[tokio::test(flavor = "current_thread")]
async fn device_rm_and_exit_repair_stale_or_malformed_authority_pub() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let kept_path = rig.paths.admin_dir.join("authority.pub");
    let real_pub = fs::read(&kept_path).unwrap();

    rig.spoke_add("phone", None).await.unwrap();
    rig.spoke_add("tablet", None).await.unwrap();

    // 1. Wrong authority key in `authority.pub`: `device rm` must unseal, remove `phone`, and repair it.
    let stranger = hopak_trust::AuthoritySecretKey::from_bytes(&[0x5A; 32]).public_key();
    fs::write(&kept_path, stranger.to_wire()).unwrap();
    let rm_phone = SpokeRmArgs {
        name: "phone".into(),
        prune_policy: false,
        sign: rig.sign(),
    };
    let mut out = Vec::new();
    admin::spoke_rm(&rig.paths, &rm_phone, &mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("removed: device \"phone\""), "{text}");
    assert_eq!(fs::read(&kept_path).unwrap(), real_pub);

    // 2. Malformed bytes in `authority.pub`: `device rm` must still unseal, remove `tablet`, and repair it.
    fs::write(&kept_path, b"not-a-public-key").unwrap();
    let rm_tablet = SpokeRmArgs {
        name: "tablet".into(),
        prune_policy: false,
        sign: rig.sign(),
    };
    let mut out = Vec::new();
    admin::spoke_rm(&rig.paths, &rm_tablet, &mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("removed: device \"tablet\""), "{text}");
    assert_eq!(fs::read(&kept_path).unwrap(), real_pub);
    assert_eq!(rig.status().await["spokes"].as_array().unwrap().len(), 0);

    // 3. Wrong authority key in `authority.pub` with `exit_preflight`: `device add --exit` repairs it too.
    fs::write(&kept_path, stranger.to_wire()).unwrap();
    let add_exit = hopak::args::SpokeAddArgs {
        name: "kisa-ios".into(),
        pubkey: None,
        expires: Expiry::Never,
        lan_endpoint: None,
        exit: true,
        dns: vec![RESOLVER],
        gateway: None,
        psk_commit: None,
        sign: rig.sign(),
    };
    admin::spoke_add(&rig.paths, &add_exit, &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(fs::read(&kept_path).unwrap(), real_pub);

    agent.stop().await;
    coord.stop().await;
}

/// `hopak admin device add` emits `# Hopak-QuicSeed` and `# Hopak-GatewaySpki` in the printed spoke
/// profile and stores the spoke's `quic_spki_commit` in the signed roster so iOS and Android spokes
/// satisfy strict fail-closed `CRYPTO-02` SPKI pinning out of the box.
#[cfg(feature = "backend-quinn")]
#[tokio::test(flavor = "current_thread")]
async fn device_add_emits_quic_seed_and_spki_commits() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let authority = authority(&rig);

    let out = rig.spoke_add("phone-pqc", None).await.unwrap();
    assert!(
        out.contains("# Hopak-QuicSeed = "),
        "CLI spoke config must embed # Hopak-QuicSeed:\n{out}"
    );
    assert!(
        out.contains("# Hopak-GatewaySpki = "),
        "CLI spoke config must embed # Hopak-GatewaySpki:\n{out}"
    );
    assert!(
        out.contains("PresharedKey = "),
        "local CLI spoke keeps WireGuard PSK fallback:\n{out}"
    );

    let roster = held_roster(&rig, &authority).await;
    let spoke = roster
        .spokes
        .iter()
        .find(|s| s.name == "phone-pqc")
        .expect("spoke in roster");
    assert_eq!(
        spoke.quic_spki_commit.len(),
        32,
        "roster spoke must carry 32-byte ML-DSA SPKI commitment"
    );

    agent.stop().await;
    coord.stop().await;
}

async fn run_web_crl_json(paths: &hopak::args::Paths, web_dir: std::path::PathBuf) -> Value {
    use hopak::args::{WebCommand, WebCrlArgs, WebCrlFormat};

    let mut crl_out = Vec::new();
    hopak::web::run(
        paths,
        WebCommand::Crl(WebCrlArgs {
            web_dir,
            format: WebCrlFormat::Json,
            refresh: false,
            out: None,
        }),
        &mut crl_out,
    )
    .await
    .expect("hopak web crl");
    serde_json::from_slice(&crl_out).expect("parse CRL json")
}

async fn run_web_cert_perms(
    paths: &hopak::args::Paths,
    web_dir: std::path::PathBuf,
    id: &str,
    perms: &str,
) -> String {
    use hopak::args::{WebCertCommand, WebCertPermsArgs, WebCommand};

    let mut perms_out = Vec::new();
    hopak::web::run(
        paths,
        WebCommand::Cert(WebCertCommand::Perms(WebCertPermsArgs {
            web_dir,
            id: id.to_owned(),
            perms: perms.to_owned(),
        })),
        &mut perms_out,
    )
    .await
    .expect("hopak web cert perms");
    String::from_utf8(perms_out).unwrap()
}

/// `hopak web cert perms` automatically re-issues the client certificate over the device's stored
/// SPKI with an incremented `epoch`, revokes the superseded serial in the RFC 5280 X.509 v2 CRL,
/// and exports the updated CRL cleanly.
#[tokio::test(flavor = "current_thread")]
async fn web_cert_perms_automatically_rotates_cert_and_updates_crl() {
    use hopak::args::{WebCertCommand, WebCertIssueArgs, WebCommand, WebInitArgs};
    use hopak_pki::{CertRole, decode_pem_or_der, extract_leaf_claims};
    use hopak_web::store::WebStore;

    let rig = Rig::new();
    let web_dir = rig.path().join("web-perms-test");
    let pw_file = rig.path().join("web-admin.pw");
    fs::write(&pw_file, "correct-horse-battery-staple-99\n").unwrap();

    hopak::web::run(
        &rig.paths,
        WebCommand::Init(WebInitArgs {
            web_dir: web_dir.clone(),
            username: "admin".to_owned(),
            perms: "full".to_owned(),
            sans: vec!["192.0.2.10".to_owned()],
            password_file: Some(pw_file),
        }),
        &mut Vec::new(),
    )
    .await
    .expect("hopak web init");

    hopak::web::run(
        &rig.paths,
        WebCommand::Cert(WebCertCommand::Issue(WebCertIssueArgs {
            web_dir: web_dir.clone(),
            name: "admin-iphone".to_owned(),
            spoke: Some("iphone".to_owned()),
            perms: "viewer".to_owned(),
            days: 90,
            hub_url: Some("https://192.0.2.10:8443".to_owned()),
            qr: false,
            out_file: None,
        })),
        &mut Vec::new(),
    )
    .await
    .expect("hopak web cert issue");

    let store = WebStore::open_dir(&web_dir).expect("open web store");
    let before = store
        .get_client_cert("admin-iphone")
        .expect("query initial cert")
        .expect("initial cert exists");
    assert_eq!(before.permissions.to_csv(), "read");
    assert!(before.cert_serial_hex.is_some(), "{before:?}");

    let perms_text = run_web_cert_perms(
        &rig.paths,
        web_dir.clone(),
        &before.cert_id,
        "read,devices,defense",
    )
    .await;
    assert!(
        perms_text.contains("rotated certificate admin-iphone")
            && perms_text.contains("to epoch 2")
            && perms_text.contains("revoked old serial"),
        "{perms_text}"
    );
    let pem_start = perms_text
        .find("-----BEGIN CERTIFICATE-----")
        .expect("reissued PEM in CLI output");
    let reissued_der =
        decode_pem_or_der(&perms_text.as_bytes()[pem_start..], "CERTIFICATE").expect("decode reissued PEM");
    let claims = extract_leaf_claims(&reissued_der).expect("extract reissued leaf claims");
    assert_eq!(claims.admin_id.as_deref(), Some(before.cert_id.as_str()));
    assert!(claims.roles.contains(&CertRole::Admin), "{claims:?}");
    assert!(
        claims.perms.contains("read") && claims.perms.contains("devices") && claims.perms.contains("defense"),
        "{claims:?}"
    );

    let after = store
        .get_client_cert(&before.cert_id)
        .expect("query rotated cert")
        .expect("rotated cert exists");
    assert_ne!(after.fingerprint, before.fingerprint);
    assert_ne!(after.cert_serial_hex, before.cert_serial_hex);
    assert_eq!(after.permissions.to_csv(), "read,devices,defense");

    let crl_json = run_web_crl_json(&rig.paths, web_dir.clone()).await;
    assert!(crl_json["crl_number"].as_u64().unwrap_or(0) >= 1, "{crl_json}");
    assert_eq!(crl_json["entries_count"], 1, "{crl_json}");

    let perms_text2 = run_web_cert_perms(&rig.paths, web_dir.clone(), &before.cert_id, "full").await;
    assert!(perms_text2.contains("to epoch 3"), "{perms_text2}");
    let crl_json2 = run_web_crl_json(&rig.paths, web_dir).await;
    assert_eq!(crl_json2["entries_count"], 2, "{crl_json2}");
}

#[cfg(feature = "backend-quinn")]
struct QuicCaFixture {
    tmp: tempfile::TempDir,
    root_key: std::path::PathBuf,
    root_cert: std::path::PathBuf,
    ica_key: std::path::PathBuf,
    ica_cert: std::path::PathBuf,
    ica_der: Vec<u8>,
    node_csr: std::path::PathBuf,
    mesh_hex: String,
    mesh_id: hopak_proto::MeshId,
}

#[cfg(feature = "backend-quinn")]
impl QuicCaFixture {
    fn setup() -> Self {
        use hopak::args::{QuicCaCsrArgs, QuicCaInitArgs, QuicCaInitIntermediateArgs};
        use hopak::quic_ca;
        use hopak_pki::{decode_pem_or_der, extract_basic_constraints};
        use hopak_proto::MeshId;
        use hopak_quinn::PqSig;

        let tmp = tempfile::tempdir().expect("tempdir");
        let root_key = tmp.path().join("root.key");
        let root_cert = tmp.path().join("root.pem");
        let ica_key = tmp.path().join("ica.key");
        let ica_cert = tmp.path().join("ica.pem");
        let node_state = tmp.path().join("node-state");
        let node_csr = tmp.path().join("node.csr");
        let mesh_hex = "11".repeat(32);
        let mesh_id = MeshId::from_bytes([0x11; 32]);
        let mut out = Vec::new();

        quic_ca::init(
            &QuicCaInitArgs {
                ca_seed: root_key.clone(),
                ca_cert: root_cert.clone(),
                passphrase_file: None,
                cn: Some("Hopak Test Root CA".to_owned()),
                pem: true,
                sig: PqSig::MlDsa87,
            },
            &mut out,
        )
        .expect("quic-ca init");
        let root_der = decode_pem_or_der(&fs::read(&root_cert).unwrap(), "CERTIFICATE").unwrap();
        assert_eq!(extract_basic_constraints(&root_der).unwrap(), (true, Some(1)));

        quic_ca::csr(
            &QuicCaCsrArgs {
                state_dir: node_state,
                out: node_csr.clone(),
                mesh_id: Some(mesh_hex.clone()),
                der: false,
                sig: PqSig::MlDsa87,
            },
            &mut out,
        )
        .expect("quic-ca csr");

        quic_ca::init_intermediate(
            &QuicCaInitIntermediateArgs {
                root_key: root_key.clone(),
                root_cert: root_cert.clone(),
                root_passphrase_file: None,
                out_key: ica_key.clone(),
                passphrase_file: None,
                out_cert: ica_cert.clone(),
                cn: "Hopak Mesh Issuing CA".to_owned(),
                mesh_id: Some(mesh_hex.clone()),
                subnets: vec!["192.0.2.0/24".to_owned()],
                lifetime_days: 365,
                pem: true,
                sig: PqSig::MlDsa87,
            },
            &mut out,
        )
        .expect("quic-ca init-intermediate");
        let ica_der = decode_pem_or_der(&fs::read(&ica_cert).unwrap(), "CERTIFICATE").unwrap();
        assert_eq!(extract_basic_constraints(&ica_der).unwrap(), (true, Some(0)));

        Self {
            tmp,
            root_key,
            root_cert,
            ica_key,
            ica_cert,
            ica_der,
            node_csr,
            mesh_hex,
            mesh_id,
        }
    }

    fn base_issue(
        &self,
        ca_seed: std::path::PathBuf,
        ca_cert: Option<std::path::PathBuf>,
        out_name: &str,
    ) -> hopak::args::QuicCaIssueArgs {
        hopak::args::QuicCaIssueArgs {
            ca_seed,
            ca_cert,
            passphrase_file: None,
            csr: Some(self.node_csr.clone()),
            state_dir: None,
            spki: None,
            peer_key: None,
            mesh_id: Some(self.mesh_hex.clone()),
            roles: Vec::new(),
            tags: Vec::new(),
            rot: None,
            os: None,
            epoch: None,
            out: self.tmp.path().join(out_name),
            pem_chain: true,
            lifetime_days: 90,
            sig: hopak_quinn::PqSig::MlDsa87,
        }
    }
}

/// `hopak admin quic-ca` enforces strict 3-tier `RootCa -> IssuingCa -> Leaf` separation (refusing
/// direct Root -> Leaf shortcuts, `IssuingCa` -> Sub-CA issuance, and incomplete SPV flags).
#[cfg(feature = "backend-quinn")]
#[test]
fn quic_ca_enforces_strict_three_tier_hierarchy_separation() {
    use hopak::args::QuicCaInitIntermediateArgs;
    use hopak::quic_ca;
    use hopak_pki::HardwareRot;
    use hopak_quinn::PqSig;

    let fx = QuicCaFixture::setup();
    let mut out = Vec::new();

    let root_leaf_err = quic_ca::issue(
        &fx.base_issue(fx.root_key.clone(), Some(fx.root_cert.clone()), "bad1.pem"),
        &mut out,
    )
    .expect_err("Tier-0 Root CA must never sign a leaf directly in 3-tier mode");
    assert!(
        format!("{root_leaf_err:#}").contains("pathLen=0"),
        "{root_leaf_err:#}"
    );
    let _no_cert_err = quic_ca::issue(&fx.base_issue(fx.root_key.clone(), None, "bad2.pem"), &mut out)
        .expect_err("PKCS#8 Root CA key must not bypass 3-tier --ca-cert check");

    let _sub_err = quic_ca::init_intermediate(
        &QuicCaInitIntermediateArgs {
            root_key: fx.ica_key.clone(),
            root_cert: fx.ica_cert.clone(),
            root_passphrase_file: None,
            out_key: fx.tmp.path().join("sub2.key"),
            passphrase_file: None,
            out_cert: fx.tmp.path().join("sub2.pem"),
            cn: "Forbidden Tier-2 CA".to_owned(),
            mesh_id: None,
            subnets: Vec::new(),
            lifetime_days: 90,
            pem: true,
            sig: PqSig::MlDsa87,
        },
        &mut out,
    )
    .expect_err("Tier-1 IssuingCa must not be accepted as Tier-0 RootCa");

    let mut only_rot = fx.base_issue(fx.ica_key.clone(), Some(fx.ica_cert.clone()), "bad3.pem");
    only_rot.rot = Some(HardwareRot::Tpm2);
    assert!(quic_ca::issue(&only_rot, &mut out).is_err());

    let mut only_os = fx.base_issue(fx.ica_key.clone(), Some(fx.ica_cert.clone()), "bad4.pem");
    only_os.os = Some("linux:6.12.4".parse().unwrap());
    assert!(quic_ca::issue(&only_os, &mut out).is_err());

    let mut only_epoch = fx.base_issue(fx.ica_key.clone(), Some(fx.ica_cert.clone()), "bad5.pem");
    only_epoch.epoch = Some(2);
    assert!(quic_ca::issue(&only_epoch, &mut out).is_err());
}

/// `hopak admin quic-ca issue` stamps SPV & `AuthZ` `LeafClaims` onto Tier-2 operational leaves
/// (honestly keeping CLI `--rot` at `SelfReported`), and `quic-ca crl` signs Issuing-CA CRLs.
#[cfg(feature = "backend-quinn")]
#[test]
fn quic_ca_issues_spv_leaf_claims_and_issuing_ca_crls() {
    use std::collections::BTreeSet;

    use hopak::quic_ca;
    use hopak_pki::{
        AttestationLevel, CertRole, HardwareRot, OsFamily, OsPosture, OsVersion, PosturePolicy,
        decode_pem_cert_chain_or_der, extract_basic_constraints, extract_leaf_claims,
    };

    let fx = QuicCaFixture::setup();
    let mut out = Vec::new();

    let mut tpm_issue = fx.base_issue(fx.ica_key.clone(), Some(fx.ica_cert.clone()), "hub-tpm.pem");
    let tpm_chain_path = tpm_issue.out.clone();
    tpm_issue.roles = vec![CertRole::Hub, CertRole::Gateway];
    tpm_issue.tags = vec!["prod".to_owned(), "home".to_owned()];
    tpm_issue.rot = Some(HardwareRot::Tpm2);
    tpm_issue.os = Some("linux:6.12.4:arch".parse::<OsPosture>().unwrap());
    tpm_issue.epoch = Some(3);
    quic_ca::issue(&tpm_issue, &mut out).expect("issue TPM Tier-2 operational leaf");

    let chain = decode_pem_cert_chain_or_der(&fs::read(&tpm_chain_path).unwrap()).unwrap();
    assert_eq!(chain.len(), 2, "expected [leaf, issuing_ca] PEM chain");
    assert_eq!(extract_basic_constraints(&chain[0]).unwrap(), (false, None));
    assert_eq!(chain[1], fx.ica_der);

    let tpm_claims = extract_leaf_claims(&chain[0]).expect("extract TPM leaf claims");
    assert_eq!(tpm_claims.mesh_id, Some(fx.mesh_id));
    assert!(tpm_claims.peer_key.is_some());
    assert_eq!(
        tpm_claims.roles,
        BTreeSet::from([CertRole::Hub, CertRole::Gateway])
    );
    assert_eq!(
        tpm_claims.tags,
        BTreeSet::from(["home".to_owned(), "prod".to_owned()])
    );
    let tpm_posture = tpm_claims.posture.as_ref().expect("SPV posture present");
    assert_eq!(tpm_posture.rot, HardwareRot::Tpm2);
    assert_eq!(tpm_posture.os.to_claim_value(), "linux:6.12.4:arch");
    assert_eq!(tpm_posture.attestation, AttestationLevel::SelfReported);
    assert_eq!(tpm_posture.posture_epoch, 3);

    let hw_rot_policy = PosturePolicy::require_hardware_rot()
        .with_min_os_version(OsFamily::Linux, OsVersion::new(6, 6, 0))
        .with_required_role(CertRole::Gateway)
        .with_required_tag("prod");
    tpm_claims
        .evaluate_policy(&hw_rot_policy)
        .expect("TPM leaf satisfies hardware-RoT + OS + AuthZ policy");
    assert!(
        tpm_claims
            .evaluate_policy(&PosturePolicy::strict_hardware_attested())
            .is_err(),
        "unverified CLI `--rot` leaf must not bypass strict_hardware_attested()"
    );

    let mut sw_issue = fx.base_issue(fx.ica_key.clone(), Some(fx.ica_cert.clone()), "hub-sw.pem");
    let sw_chain_path = sw_issue.out.clone();
    sw_issue.roles = vec![CertRole::Hub];
    sw_issue.rot = Some(HardwareRot::Software);
    sw_issue.os = Some("linux:6.12.4".parse::<OsPosture>().unwrap());
    quic_ca::issue(&sw_issue, &mut out).expect("issue software Tier-2 leaf");

    let sw_chain = decode_pem_cert_chain_or_der(&fs::read(&sw_chain_path).unwrap()).unwrap();
    let sw_claims = extract_leaf_claims(&sw_chain[0]).expect("extract software leaf claims");
    assert_eq!(
        sw_claims.posture.as_ref().map(|p| (p.rot, p.attestation)),
        Some((HardwareRot::Software, AttestationLevel::SelfReported))
    );
    sw_claims
        .evaluate_policy(&PosturePolicy::permissive())
        .expect("permissive policy accepts software leaf");
    assert!(
        sw_claims
            .evaluate_policy(&PosturePolicy::require_hardware_rot())
            .is_err()
    );

    assert_issuing_ca_crl_and_reject_leaf_signer(&fx, &tpm_chain_path);
}

#[cfg(feature = "backend-quinn")]
fn assert_issuing_ca_crl_and_reject_leaf_signer(fx: &QuicCaFixture, leaf_chain_path: &std::path::Path) {
    use hopak::args::QuicCaCrlArgs;
    use hopak::quic_ca;
    use hopak_quinn::PqSig;

    let mut out = Vec::new();
    let crl_path = fx.tmp.path().join("ica.crl.pem");
    quic_ca::crl(
        &QuicCaCrlArgs {
            ca_seed: fx.ica_key.clone(),
            ca_cert: Some(fx.ica_cert.clone()),
            passphrase_file: None,
            out: crl_path.clone(),
            crl_number: 1,
            validity_days: 30,
            revoke_certs: vec![leaf_chain_path.to_path_buf()],
            revoke_serials: Vec::new(),
            reason: Some("superseded".to_owned()),
            pem: true,
            sig: PqSig::MlDsa87,
        },
        &mut out,
    )
    .expect("Issuing CA signs CRL");
    let crl_pem = fs::read_to_string(&crl_path).unwrap();
    assert!(crl_pem.contains("-----BEGIN X509 CRL-----"), "{crl_pem}");

    let _leaf_crl_err = quic_ca::crl(
        &QuicCaCrlArgs {
            ca_seed: fx.ica_key.clone(),
            ca_cert: Some(leaf_chain_path.to_path_buf()),
            passphrase_file: None,
            out: fx.tmp.path().join("bad.crl"),
            crl_number: 1,
            validity_days: 30,
            revoke_certs: Vec::new(),
            revoke_serials: Vec::new(),
            reason: None,
            pem: true,
            sig: PqSig::MlDsa87,
        },
        &mut out,
    )
    .expect_err("end-entity leaf certificate must never sign a CRL");
}

/// `hopak admin quic-ca bootstrap` must fail closed before writing anything if `--peer-key` is
/// passed without `--state-dir`, `--csr`, or `--spki`, preventing unbootable throwaway keys.
#[cfg(feature = "backend-quinn")]
#[test]
fn quic_ca_bootstrap_rejects_bare_peer_key_without_spki_source() {
    use hopak::args::QuicCaBootstrapArgs;
    use hopak::quic_ca;
    use hopak_pki::CertRole;
    use hopak_quinn::PqSig;

    let tmp = tempfile::tempdir().expect("tempdir");
    let out_dir = tmp.path().join("should-not-exist");
    let err = quic_ca::bootstrap(
        &QuicCaBootstrapArgs {
            mesh_id: "5A".repeat(32),
            out_dir: out_dir.clone(),
            node_name: Some("hub".to_owned()),
            state_dir: None,
            csr: None,
            spki: None,
            peer_key: Some(WgPublicKey::from_bytes([0x3C; 32])),
            roles: vec![CertRole::Hub],
            subnets: Vec::new(),
            passphrase_file: None,
            sig: PqSig::MlDsa87,
        },
        &mut Vec::new(),
    )
    .expect_err("bare --peer-key without --state-dir/--csr/--spki must fail closed");
    assert!(
        format!("{err:#}").contains("quic.key"),
        "error should explain quic.key SPKI derivation: {err:#}"
    );
    assert!(!out_dir.exists());
}

/// `hopak admin quic-ca bootstrap --state-dir <DIR>` creates a valid 3-tier `RootCa -> IssuingCa`
/// (with critical mesh `NameConstraints`) + initial Tier-1 CRL + Tier-2 leaf & `chain.pem` signed
/// over the node's actual `<state_dir>/quic.key`-derived SPKI (no throwaway `leaf.key`)
/// (`DESIGN.md` row 177).
#[cfg(feature = "backend-quinn")]
#[test]
fn quic_ca_bootstrap_produces_verifiable_three_tier_hierarchy_and_crl() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use hopak::args::QuicCaBootstrapArgs;
    use hopak::quic_ca;
    use hopak_pki::{
        CertRole, LeafUsage, PosturePolicy, TrustPolicy, TrustStore, decode_pem_cert_chain_or_der,
        decode_pem_or_der, extract_basic_constraints, extract_cert_spki, peer_mesh_dns_name,
    };
    use hopak_proto::MeshId;
    use hopak_quinn::{PqSig, derive_participant_spki_from_seed};
    use hopakd::{NodeKeys, Random, StateDir, load_or_create_quic_seed};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("node-state");
    let out_dir = tmp.path().join("pki");
    let mesh_id = MeshId::from_bytes([0x5A; 32]);
    let mesh_hex = "5A".repeat(32);

    // Pre-initialize the node's state dir (`mesh.key` + `quic.key`) just like `hopakd` does.
    let dir = StateDir::new(&state_dir);
    dir.ensure().expect("ensure state_dir");
    let (keys, _) = NodeKeys::load_or_create(&dir, &Random::system()).expect("node keys");
    let (quic_seed, _) = load_or_create_quic_seed(&dir, &Random::system()).expect("quic seed");
    let peer_key = keys.mesh.public_key();
    let expected_spki = derive_participant_spki_from_seed(&quic_seed, peer_key, PqSig::MlDsa87)
        .expect("derive expected participant SPKI");

    let mut out = Vec::new();
    quic_ca::bootstrap(
        &QuicCaBootstrapArgs {
            mesh_id: mesh_hex,
            out_dir: out_dir.clone(),
            node_name: Some("hub".to_owned()),
            state_dir: Some(state_dir),
            csr: None,
            spki: None,
            peer_key: None,
            roles: vec![CertRole::Hub, CertRole::Gateway],
            subnets: vec!["192.0.2.0/24".to_owned()],
            passphrase_file: None,
            sig: PqSig::MlDsa87,
        },
        &mut out,
    )
    .expect("quic-ca bootstrap --state-dir");

    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("3-tier PKI bootstrapped"), "{text}");
    assert!(text.contains("Next steps:"), "{text}");

    for secret_name in ["root-ca.key", "issuing-ca.key"] {
        let mode = fs::metadata(out_dir.join(secret_name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{secret_name} must be mode 0600");
    }
    assert!(
        !out_dir.join("leaf.key").exists(),
        "bootstrap must never mint a throwaway leaf.key; node key lives in <state_dir>/quic.key"
    );

    let root_der = decode_pem_or_der(&fs::read(out_dir.join("root-ca.crt")).unwrap(), "CERTIFICATE")
        .expect("decode root-ca.crt");
    let ica_der = decode_pem_or_der(&fs::read(out_dir.join("issuing-ca.crt")).unwrap(), "CERTIFICATE")
        .expect("decode issuing-ca.crt");
    let crl_der = decode_pem_or_der(&fs::read(out_dir.join("issuing-ca.crl")).unwrap(), "X509 CRL")
        .expect("decode issuing-ca.crl");
    let chain = decode_pem_cert_chain_or_der(&fs::read(out_dir.join("chain.pem")).unwrap())
        .expect("decode chain.pem");

    assert_eq!(extract_basic_constraints(&root_der).unwrap(), (true, Some(1)));
    assert_eq!(extract_basic_constraints(&ica_der).unwrap(), (true, Some(0)));
    assert_eq!(chain.len(), 2);
    assert_eq!(extract_basic_constraints(&chain[0]).unwrap(), (false, None));
    assert_eq!(chain[1], ica_der);
    assert_eq!(
        extract_cert_spki(&chain[0]).expect("extract leaf SPKI"),
        expected_spki,
        "bootstrapped leaf SPKI must match <state_dir>/quic.key so hopakd starts cleanly"
    );

    let store = TrustStore::from_policy(&TrustPolicy::Explicit {
        roots_der: vec![root_der],
    })
    .expect("TrustStore from bootstrapped RootCa");
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let expected_dns = peer_mesh_dns_name(peer_key, mesh_id);
    let sn = ServerName::try_from(expected_dns.as_str()).expect("server name");
    let policy = PosturePolicy::permissive()
        .with_required_role(CertRole::Hub)
        .with_required_role(CertRole::Gateway);
    let claims = store
        .verify_chain_with_claims(
            &CertificateDer::from(chain[0].as_slice()),
            &[CertificateDer::from(chain[1].as_slice())],
            &[crl_der],
            LeafUsage::MutualPeerAuth,
            Some(&sn),
            Some(mesh_id),
            &policy,
            UnixTime::since_unix_epoch(Duration::from_secs(now_secs)),
        )
        .expect("bootstrapped 3-tier chain + CRL must verify under TrustStore");
    assert_eq!(claims.mesh_id, Some(mesh_id));
    assert_eq!(claims.peer_key, Some(peer_key));
    assert!(claims.roles.contains(&CertRole::Hub));
    assert!(claims.roles.contains(&CertRole::Gateway));
}
