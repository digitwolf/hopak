//! End-to-end integration tests for M5 admin and ops CLI deliverables:
//! pre-sign policy safety (ISSUES #11), `admin node set` (roles, tags, static endpoints),
//! `admin authority add | rm | ls`, `admin log`, `admin backup create | restore`, `bugreport` redaction,
//! and `netcheck`.
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use hopak::args::{
    AuthorityAddArgs, AuthorityLsArgs, AuthorityRmArgs, AuthoritySelector, BackupCreateArgs,
    BackupRestoreArgs, BugreportArgs, LogArgs, NetcheckArgs, NodeSetArgs, Paths, PolicyApplyArgs,
    PolicyPlanArgs, RevokeArgs, RoleName, SignArgs, SpokeRmArgs,
};
use hopak::runner::{Clock, Scripted};
use hopak::{admin, authority_ops, backup, bugreport, log, netcheck, policy};
use hopak_proto::{Roles, SigPublicKey, wire};
use hopak_trust::AuthoritySecretKey;
use serde_json::Value;
use tokio::net::UdpSocket;

use common::{AgentTask, CoordTask, Rig, a_second_member, line};

/// Fetches and decodes the wire roster currently held by the rig's local agent.
async fn current_roster(rig: &Rig, anchor: &SigPublicKey) -> wire::Roster {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    let reply = client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("expected State reply, got {reply:?}");
    };
    let mesh = hopak_proto::MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    hopak::roster::Base::verify(mesh, anchor.clone(), state.update.unwrap())
        .unwrap()
        .message()
        .unwrap()
}

/// Applies `policy_toml` through `policy plan` + `policy apply`.
async fn apply_policy(rig: &Rig, policy_toml: &str, force: bool) {
    let file = rig.path().join("policy.toml");
    fs::write(&file, policy_toml).unwrap();
    let mut plan_out = Vec::new();
    let plan_args = PolicyPlanArgs {
        file: file.clone(),
        passphrase_file: Some(rig.passphrase.clone()),
    };
    policy::plan(&rig.paths, &plan_args, &mut plan_out).await.unwrap();
    let plan_text = String::from_utf8(plan_out).unwrap();
    let plan_hash = plan_text
        .lines()
        .find_map(|l| l.strip_prefix("plan: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut sign = rig.sign();
    sign.force = force;
    let apply_args = PolicyApplyArgs {
        file,
        plan: plan_hash,
        sign,
    };
    policy::apply(&rig.paths, &apply_args, &mut Vec::new())
        .await
        .unwrap();
}

fn empty_node_set(name: &str, sign: SignArgs) -> NodeSetArgs {
    NodeSetArgs {
        name: name.into(),
        spoke_endpoint: None,
        add_roles: Vec::new(),
        rm_roles: Vec::new(),
        add_tags: Vec::new(),
        rm_tags: Vec::new(),
        static_endpoints: Vec::new(),
        clear_static_endpoints: false,
        allow_exits: Vec::new(),
        clear_allowed_exits: false,
        sign,
    }
}

/// ISSUES #11: mutating commands (`device rm`, `revoke`, `node set`) check policy compilation and tests
/// BEFORE prompting for the passphrase, and `--prune-policy` removes dangling references cleanly.
#[tokio::test(flavor = "current_thread")]
async fn pre_sign_policy_safety_refuses_before_passphrase_and_prune_policy_repairs() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    rig.spoke_add("tablet", None).await.unwrap();
    a_second_member(&rig).await;

    // Give `box2` tag `db` so a policy test can rely on `tag:db`.
    let mut sign_force = rig.sign();
    sign_force.force = true;
    let mut tag_args = empty_node_set("box2", sign_force.clone());
    tag_args.add_tags = vec!["db".into()];
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);
    admin::node_set(&rig.paths, &tag_args, &mut runner, &mut Vec::new())
        .await
        .unwrap();

    let strict_policy = r#"version = 1

[[allow]]
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]
src   = ["phone-stock"]
dst   = ["hub", "tablet", "tag:db"]
ports = ["tcp/5432"]

[[test]]
src   = "phone-stock"
allow = ["box2:tcp/5432", "tablet:tcp/5432"]
"#;
    apply_policy(&rig, strict_policy, true).await;
    let serial_before = rig.status().await["roster"]["serial"].as_u64().unwrap();

    // Use a missing passphrase file: every refusal below MUST happen before unsealing the key.
    let no_pass = SignArgs {
        force: true,
        passphrase_file: Some(rig.path().join("does-not-exist")),
    };

    let rm_args = SpokeRmArgs {
        name: "phone-stock".into(),
        prune_policy: false,
        sign: no_pass.clone(),
    };
    let err = format!(
        "{:#}",
        admin::spoke_rm(&rig.paths, &rm_args, &mut Vec::new())
            .await
            .unwrap_err()
    );
    assert!(
        err.contains("breaks policy compilation") && err.contains("--prune-policy"),
        "{err}"
    );

    let revoke_args = RevokeArgs {
        names: vec!["tablet".into()],
        prune_policy: false,
        sign: no_pass.clone(),
    };
    let err = format!(
        "{:#}",
        common::revoke(&rig.paths, &revoke_args, &mut Vec::new())
            .await
            .unwrap_err()
    );
    assert!(
        err.contains("breaks policy compilation") && err.contains("--prune-policy"),
        "{err}"
    );

    // Removing tag `db` from `box2` breaks the `[[test]]` allowing `phone-stock -> box2:tcp/5432`.
    let mut rm_tag = empty_node_set("box2", no_pass);
    rm_tag.rm_tags = vec!["db".into()];
    let err = format!(
        "{:#}",
        admin::node_set(&rig.paths, &rm_tag, &mut runner, &mut Vec::new())
            .await
            .unwrap_err()
    );
    assert!(err.contains("fails 1 policy test"), "{err}");
    assert_eq!(rig.status().await["roster"]["serial"], serial_before);

    // Passing `--prune-policy` prunes references and signs valid rosters.
    let mut out = Vec::new();
    let revoke_prune = RevokeArgs {
        names: vec!["tablet".into()],
        prune_policy: true,
        sign: sign_force.clone(),
    };
    common::revoke(&rig.paths, &revoke_prune, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("pruned references to tablet"), "{out}");

    let mut out = Vec::new();
    let rm_prune = SpokeRmArgs {
        name: "phone-stock".into(),
        prune_policy: true,
        sign: sign_force,
    };
    admin::spoke_rm(&rig.paths, &rm_prune, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("pruned references to \"phone-stock\""), "{out}");
    assert_eq!(rig.status().await["roster"]["serial"], serial_before + 2);

    agent.stop().await;
    coord.stop().await;
}

/// DESIGN.md §4.6: `node set` edits roles, tags, static endpoints, and device endpoints end to end.
#[tokio::test(flavor = "current_thread")]
async fn node_set_edits_roles_tags_and_static_endpoints_end_to_end() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    a_second_member(&rig).await;

    let anchor = hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .public_key()
        .unwrap()
        .unwrap();
    let mut sign = rig.sign();
    sign.force = true;
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);

    // Add roles, tags, static endpoints, and gateway device endpoint in one command.
    let mut args = empty_node_set("box2", sign.clone());
    args.add_roles = vec![
        RoleName(Roles::RELAY),
        RoleName(Roles::GATEWAY),
        RoleName(Roles::WITNESS),
    ];
    args.add_tags = vec!["edge".into(), "eu".into()];
    args.static_endpoints = vec!["192.0.2.50:51821".into(), "[2001:db8::50]:51821".into()];
    args.spoke_endpoint = Some("198.51.100.50:51820".into());
    let mut out = Vec::new();
    admin::node_set(&rig.paths, &args, &mut runner, &mut out)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("roles of \"box2\":"), "{text}");
    assert!(text.contains("tags of \"box2\": none -> edge, eu"), "{text}");
    assert!(text.contains("static endpoints of \"box2\":"), "{text}");

    let roster = current_roster(&rig, &anchor).await;
    let box2 = roster.members.iter().find(|m| m.name == "box2").unwrap();
    assert_eq!(
        box2.roles,
        (Roles::RELAY | Roles::GATEWAY | Roles::WITNESS).bits()
    );
    assert_eq!(box2.tags, ["edge", "eu"]);
    assert_eq!(
        box2.static_endpoints,
        ["192.0.2.50:51821", "[2001:db8::50]:51821"]
    );
    assert_eq!(box2.spoke_endpoint, "198.51.100.50:51820");

    // Re-applying identical tag/role is a no-op.
    let serial_before = roster.serial;
    let mut noop = empty_node_set("box2", sign.clone());
    noop.add_roles = vec![RoleName(Roles::RELAY)];
    noop.add_tags = vec!["edge".into()];
    let mut out = Vec::new();
    admin::node_set(&rig.paths, &noop, &mut runner, &mut out)
        .await
        .unwrap();
    assert!(String::from_utf8(out).unwrap().contains("nothing to sign"));
    assert_eq!(current_roster(&rig, &anchor).await.serial, serial_before);

    // Adding coordinator while `hub` is already coordinator fails before passphrase.
    let mut bad_coord = empty_node_set(
        "box2",
        SignArgs {
            force: true,
            passphrase_file: Some(rig.path().join("missing")),
        },
    );
    bad_coord.add_roles = vec![RoleName(Roles::COORDINATOR)];
    let err = format!(
        "{:#}",
        admin::node_set(&rig.paths, &bad_coord, &mut runner, &mut Vec::new())
            .await
            .unwrap_err()
    );
    assert!(err.contains("already the coordinator"), "{err}");

    // Remove gateway + witness, remove tag `eu`, clear static endpoints -> spoke_endpoint clears too.
    let mut clear = empty_node_set("box2", sign);
    clear.rm_roles = vec![RoleName(Roles::GATEWAY), RoleName(Roles::WITNESS)];
    clear.rm_tags = vec!["eu".into()];
    clear.clear_static_endpoints = true;
    admin::node_set(&rig.paths, &clear, &mut runner, &mut Vec::new())
        .await
        .unwrap();
    let after = current_roster(&rig, &anchor).await;
    let box2 = after.members.iter().find(|m| m.name == "box2").unwrap();
    assert_eq!(box2.roles, Roles::RELAY.bits());
    assert_eq!(box2.tags, ["edge"]);
    assert_eq!(box2.static_endpoints, Vec::<String>::new());
    assert_eq!(box2.spoke_endpoint, "");

    agent.stop().await;
    coord.stop().await;
}

/// DESIGN.md §3.6 & §4.6: `authority add --offline` installs a rank-0 root key, demotes the working hub key
/// to rank 1 (still able to add devices, refused from changing authorities), and the exported offline key
/// can retire the old working key.
#[tokio::test(flavor = "current_thread")]
async fn authority_add_offline_and_rm_enforce_rank_zero_rules() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    let working_pub = hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .public_key()
        .unwrap()
        .unwrap();
    let offline_key_path = rig.path().join("offline.key");
    let offline_pass = rig.path().join("offline-pass");
    fs::write(&offline_pass, "offline root passphrase\n").unwrap();

    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);
    let mut out = Vec::new();
    let add_args = AuthorityAddArgs {
        offline: true,
        key: None,
        first: false,
        out: Some(offline_key_path.clone()),
        export_passphrase_file: Some(offline_pass.clone()),
        key_file: None,
        sign: rig.sign(),
    };
    authority_ops::add(&rig.paths, &add_args, &mut runner, &mut out)
        .await
        .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("at rank 0"), "{out}");
    assert!(out.contains("seed (hex):"), "{out}");
    assert_eq!(
        fs::metadata(&offline_key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // `authority ls --json` lists rank 0 (offline) and rank 1 (working).
    let mut ls_out = Vec::new();
    authority_ops::ls(
        &rig.paths,
        &AuthorityLsArgs {
            json: true,
            passphrase_file: None,
        },
        &mut ls_out,
    )
    .await
    .unwrap();
    let ls_json: Value = serde_json::from_slice(&ls_out).unwrap();
    assert_eq!(ls_json["authorities"].as_array().unwrap().len(), 2);
    assert_eq!(ls_json["authorities"][0]["can_change_authorities"], true);
    assert_eq!(
        ls_json["authorities"][1]["key_id"],
        working_pub.key_id().to_string()
    );

    // Working key (rank 1) still signs normal roster changes.
    rig.spoke_add("phone-stock", None).await.unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 3);

    // Working key (rank 1) is refused from changing authorities before passphrase.
    let extra = AuthoritySecretKey::from_bytes(&[0xEE; 32]).public_key();
    let denied_add = AuthorityAddArgs {
        offline: false,
        key: Some(extra),
        first: false,
        out: None,
        export_passphrase_file: None,
        key_file: None,
        sign: SignArgs {
            force: false,
            passphrase_file: Some(rig.path().join("missing")),
        },
    };
    let err = format!(
        "{:#}",
        authority_ops::add(&rig.paths, &denied_add, &mut runner, &mut Vec::new())
            .await
            .unwrap_err()
    );
    assert!(err.contains("is rank 1"), "{err}");

    // Exported offline key (rank 0) removes the working key cleanly.
    let mut rm_out = Vec::new();
    let rm_args = AuthorityRmArgs {
        key: AuthoritySelector::KeyId(working_pub.key_id()),
        key_file: Some(offline_key_path),
        sign: SignArgs {
            force: false,
            passphrase_file: Some(offline_pass),
        },
    };
    authority_ops::rm(&rig.paths, &rm_args, &mut runner, &mut rm_out)
        .await
        .unwrap();
    let rm_text = String::from_utf8(rm_out).unwrap();
    assert!(
        rm_text.contains("1 authority key(s) remain in roster 4"),
        "{rm_text}"
    );
    assert_eq!(rig.coordinator_serial().await, 4);

    agent.stop().await;
    coord.stop().await;
}

/// DESIGN.md §4.6: `admin log` collects verified roster history from coordinator, agent, admin dir,
/// and cache.
#[tokio::test(flavor = "current_thread")]
async fn admin_log_displays_verified_history_from_coordinator_agent_and_cache() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let extra = AuthoritySecretKey::from_bytes(&[0xCC; 32]).public_key();
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = common::system_runner(&mut stdin);
    authority_ops::add(
        &rig.paths,
        &AuthorityAddArgs {
            offline: false,
            key: Some(extra),
            first: false,
            out: None,
            export_passphrase_file: None,
            key_file: None,
            sign: rig.sign(),
        },
        &mut runner,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    rig.spoke_add("phone-stock", None).await.unwrap();

    let cache_path = rig.path().join("agent-state/cache.bin");
    let mut text_out = Vec::new();
    log::run(
        &rig.paths,
        &LogArgs {
            limit: None,
            json: false,
            cache: Some(cache_path.clone()),
            passphrase_file: None,
        },
        &mut text_out,
    )
    .await
    .unwrap();
    let text = String::from_utf8(text_out).unwrap();
    assert!(text.contains("convenience, not evidence"), "{text}");
    assert!(
        text.contains("serial 3") && text.contains("coordinator"),
        "{text}"
    );

    let mut json_out = Vec::new();
    log::run(
        &rig.paths,
        &LogArgs {
            limit: Some(1),
            json: true,
            cache: Some(cache_path),
            passphrase_file: None,
        },
        &mut json_out,
    )
    .await
    .unwrap();
    let doc: Value = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(doc["unverified_skipped"], 0);
    let entries = doc["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["serial"], 3);
    assert_eq!(entries[0]["devices"], 1);

    agent.stop().await;
    coord.stop().await;
}

/// Runs `backup::restore` into `restored-*` directories under `rig.path()`.
fn run_restore(
    rig: &Rig,
    file: &Path,
    passphrase_file: &Path,
    force: bool,
    verify_only: bool,
) -> anyhow::Result<String> {
    let restored_paths = Paths {
        agent_socket: rig.paths.agent_socket.clone(),
        coord_socket: rig.paths.coord_socket.clone(),
        admin_dir: rig.path().join("restored-admin"),
    };
    let mut out = Vec::new();
    backup::restore(
        &restored_paths,
        &BackupRestoreArgs {
            file: file.to_path_buf(),
            agent_dir: rig.path().join("restored-agent"),
            coord_dir: rig.path().join("restored-coord"),
            force,
            verify_only,
            passphrase_file: Some(passphrase_file.to_path_buf()),
        },
        &mut out,
    )?;
    Ok(String::from_utf8(out)?)
}

/// Verifies every restored file matches the original bytes and has strict mode `0600` (with
/// `authority.pub` excluded per DESIGN.md §15.2).
fn assert_restored_files(rig: &Rig) {
    let r_admin = rig.path().join("restored-admin");
    let r_agent = rig.path().join("restored-agent");
    let r_coord = rig.path().join("restored-coord");
    assert!(!r_admin.join("authority.pub").exists());
    for (src, dst) in [
        (
            rig.paths.admin_dir.join("authority.key"),
            r_admin.join("authority.key"),
        ),
        (
            rig.paths.admin_dir.join("last-signed.roster"),
            r_admin.join("last-signed.roster"),
        ),
        (
            rig.path().join("agent-state/identity.key"),
            r_agent.join("identity.key"),
        ),
        (
            rig.path().join("agent-state/spokes/2.psk"),
            r_agent.join("spokes/2.psk"),
        ),
    ] {
        assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());
        assert_eq!(fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(r_coord.join("coord.db").is_file());
    assert_eq!(
        fs::metadata(r_coord.join("coord.db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

/// DESIGN.md §15.2: `backup create` & `backup restore` seal, verify, and restore with strict 0600 modes.
#[tokio::test(flavor = "current_thread")]
async fn backup_create_and_restore_round_trip_and_reject_tampering() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    agent.stop().await;
    coord.stop().await;

    let archive = rig.path().join("hub-backup.hpk");
    let backup_pass = rig.path().join("backup-pass");
    fs::write(&backup_pass, "backup archive passphrase\n").unwrap();

    let mut create_out = Vec::new();
    backup::create(
        &rig.paths,
        &BackupCreateArgs {
            out: archive.clone(),
            agent_dir: rig.path().join("agent-state"),
            coord_dir: rig.path().to_path_buf(),
            passphrase_file: Some(backup_pass.clone()),
        },
        &Clock::system(),
        &mut create_out,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::metadata(&archive).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(String::from_utf8(create_out).unwrap().contains("roster serial 2"));

    // Wrong passphrase and tampered ciphertext both fail cleanly.
    let wrong_pass = rig.path().join("wrong-backup-pass");
    fs::write(&wrong_pass, "wrong passphrase\n").unwrap();
    let err = format!(
        "{:#}",
        run_restore(&rig, &archive, &wrong_pass, false, false).unwrap_err()
    );
    assert!(err.contains("passphrase"), "{err}");

    let tampered = rig.path().join("tampered.hpk");
    let mut raw = fs::read(&archive).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    fs::write(&tampered, &raw).unwrap();
    let _err = run_restore(&rig, &tampered, &backup_pass, false, true).unwrap_err();

    // `--verify-only` checks integrity without writing files.
    let verify_text = run_restore(&rig, &archive, &backup_pass, false, true).unwrap();
    assert!(verify_text.contains("verified"), "{verify_text}");
    assert!(!rig.path().join("restored-admin").exists());

    // Full restore writes every file with mode 0600 and omits `authority.pub`.
    let restore_text = run_restore(&rig, &archive, &backup_pass, false, false).unwrap();
    assert!(
        restore_text.contains("restored roster serial 2"),
        "{restore_text}"
    );
    assert!(
        restore_text.contains("Warning (DESIGN.md section 15.2)"),
        "{restore_text}"
    );

    assert_restored_files(&rig);
    let r_coord = rig.path().join("restored-coord");

    // Second restore refuses without `--force` and succeeds with `--force`, clearing stale SQLite
    // WAL/SHM sidecars so SQLite cannot replay stale frames onto the restored database.
    let stale_wal = r_coord.join("coord.db-wal");
    let stale_shm = r_coord.join("coord.db-shm");
    fs::write(&stale_wal, b"stale wal frames").unwrap();
    fs::write(&stale_shm, b"stale shm index").unwrap();
    let err = format!(
        "{:#}",
        run_restore(&rig, &archive, &backup_pass, false, false).unwrap_err()
    );
    assert!(err.contains("refusing to overwrite"), "{err}");
    assert!(stale_wal.exists() && stale_shm.exists());
    run_restore(&rig, &archive, &backup_pass, true, false).unwrap();
    assert!(
        !stale_wal.exists(),
        "stale coord.db-wal must be removed on restore"
    );
    assert!(
        !stale_shm.exists(),
        "stale coord.db-shm must be removed on restore"
    );
}

/// DESIGN.md §15.5: `bugreport` collects status, doctor, metrics, and system info with zero secrets.
#[tokio::test(flavor = "current_thread")]
async fn bugreport_collects_bundle_with_zero_secrets() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let spoke_out = rig.spoke_add("phone-stock", None).await.unwrap();
    let private_key = line(&spoke_out, "PrivateKey").to_owned();
    let psk = line(&spoke_out, "PresharedKey").to_owned();

    let report_file = rig.path().join("bugreport.txt");
    let mut summary = Vec::new();
    bugreport::run(
        &rig.paths,
        &BugreportArgs {
            out: Some(report_file.clone()),
            json: false,
        },
        &mut summary,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::metadata(&report_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(&report_file).unwrap();
    assert!(text.contains("=== hopak bugreport"), "{text}");
    assert!(text.contains("=== doctor ==="), "{text}");
    assert!(text.contains("=== status (json) ==="), "{text}");
    assert!(text.contains("=== metrics ==="), "{text}");
    assert!(text.contains("hopak_agent_uptime_seconds"), "{text}");

    let mut json_buf = Vec::new();
    bugreport::run(
        &rig.paths,
        &BugreportArgs {
            out: None,
            json: true,
        },
        &mut json_buf,
    )
    .await
    .unwrap();
    let json_text = String::from_utf8(json_buf).unwrap();
    let parsed: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["status"]["roster"]["serial"], 2);
    assert_eq!(parsed["admin_dir"]["authority_key_present"], true);

    // Strictly zero secret material in either text or JSON bundles.
    let auth_bytes = fs::read(rig.paths.admin_dir.join("authority.key")).unwrap();
    let auth_hex = hopakd::text::hex(&auth_bytes);
    let id_hex = hopakd::text::hex(&fs::read(rig.path().join("agent-state/identity.key")).unwrap());
    let psk_hex = hopakd::text::hex(&fs::read(rig.path().join("agent-state/spokes/2.psk")).unwrap());
    for bundle in [&text, &json_text] {
        for secret in [&private_key, &psk, &auth_hex, &id_hex, &psk_hex] {
            assert!(!bundle.contains(secret.as_str()), "secret leaked into bugreport");
        }
        assert!(!bundle.contains("a passphrase for the test"));
    }

    agent.stop().await;
    coord.stop().await;
}

/// DESIGN.md §15.5: `netcheck` runs unprivileged and reports local stack + UDP probe RTT/reflexive mapping.
#[tokio::test(flavor = "current_thread")]
async fn netcheck_runs_unprivileged_and_classifies_udp_probes() {
    let spawn_responder = || async {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            if let Ok((_, peer)) = sock.recv_from(&mut buf).await {
                let _sent = sock.send_to(b"observed 192.0.2.99:44444\n", peer).await;
            }
        });
        (addr, handle)
    };
    let (addr1, t1) = spawn_responder().await;
    let (addr2, t2) = spawn_responder().await;

    let paths = Paths {
        agent_socket: Path::new("/nonexistent/hopak-agent.sock").to_path_buf(),
        coord_socket: Path::new("/nonexistent/hopak-coord.sock").to_path_buf(),
        admin_dir: Path::new("/nonexistent/hopak-admin").to_path_buf(),
    };
    let mut json_out = Vec::new();
    netcheck::run(
        &paths,
        &NetcheckArgs {
            json: true,
            timeout: 2,
            probes: vec![addr1.to_string(), addr2.to_string()],
        },
        &mut json_out,
    )
    .await
    .unwrap();
    t1.await.unwrap();
    t2.await.unwrap();

    let doc: Value = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(doc["ipv4"]["udp_bind"], true);
    assert_eq!(doc["agent"]["reachable"], false);
    assert_eq!(doc["nat"]["mapping"], "consistent");
    let probes = doc["probes"].as_array().unwrap();
    assert_eq!(probes.len(), 2);
    assert_eq!(probes[0]["status"], "replied");
    assert_eq!(probes[1]["status"], "replied");
    assert_eq!(probes[0]["reflexive"], "192.0.2.99:44444");

    // Human-readable output renders cleanly without panicking.
    let mut text_out = Vec::new();
    netcheck::render_text(&doc, &mut text_out).unwrap();
    let text = String::from_utf8(text_out).unwrap();
    assert!(text.contains("hopak netcheck:"), "{text}");
    assert!(text.contains("nat: mapping=consistent"), "{text}");
}
