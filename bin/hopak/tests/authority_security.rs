//! End-to-end integration tests for authority key custody, `hpkseal` v2 domain-separated sealing,
//! Shamir $k$-of-$n$ offline recovery, live post-quantum (`HybridEd25519MlDsa87`) & TPM 2.0
//! (`HybridP256MlDsa87`) migration, `hpk2.` join tokens, and privilege-separated `hopak-signerd`
//! (`DESIGN.md` sections 3.1, 3.6, 4.6, 13.1 and decision-log row 171).
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use common::{AgentTask, CoordTask, Rig, system_runner};
use hopak::args::{
    AuthorityAddArgs, AuthorityInitTpmArgs, AuthorityLsArgs, AuthorityMigratePqArgs, AuthorityPasswdArgs,
    AuthorityPqAlgArg, AuthorityRecoverArgs, AuthoritySplitRecoveryArgs, DAY, Expiry, InitArgs, SignArgs,
    SpokeAddArgs, SpokeRmArgs,
};
use hopak::authority::AdminDir;
use hopak::runner::{Clock, Scripted};
use hopak::signerd::{SignerClient, SignerdClientError, SignerdConfig, serve_until};
use hopak::web_backend::HopakAdminBackend;
use hopak::{admin, authority_custody, authority_ops, roster};
use hopak_proto::{JoinToken, Roster, SigAlg, TokenAuthority};
use hopak_trust::seal::{self, SealPurpose, SealV2Context};
use hopak_trust::{Passphrase, SealParams};
use hopak_web::backend::{AdminBackend, DeviceAddRequest, InviteCreateRequest, NodeSetRequest};
use hopak_web::error::BackendError;
use hopak_web::perms::VaultScope;
use hopak_web::store::WebStore;
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const STRONG_PASS_1: &str = "correct-horse-battery-staple-99!";
const STRONG_PASS_2: &str = "quantum-lattice-authority-guard!";
const TPM_PIN: &str = "tpm-pin-2026";

async fn spawn_test_signerd(
    rig: &Rig,
    name: &str,
) -> (PathBuf, watch::Sender<bool>, JoinHandle<anyhow::Result<()>>) {
    let sock_path = rig.path().join(name);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = SignerdConfig {
        socket_path: sock_path.clone(),
        admin_dir: rig.paths.admin_dir.clone(),
        idle_timeout: Duration::from_secs(300),
    };
    let handle = tokio::spawn(async move { serve_until(cfg, shutdown_rx).await });
    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sock_path.exists(), "signer socket did not appear");
    (sock_path, shutdown_tx, handle)
}

#[tokio::test(flavor = "current_thread")]
async fn authority_passwd_enforces_policy_reseals_v2_and_rotates_cleanly() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    let weak_file = rig.path().join("weak.pass");
    fs::write(&weak_file, "shortpass\n").unwrap();
    let err = authority_custody::passwd(
        &rig.paths,
        &AuthorityPasswdArgs {
            key_file: None,
            old_passphrase_file: Some(rig.passphrase.clone()),
            new_passphrase_file: Some(weak_file),
        },
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("passphrase"),
        "expected weak passphrase rejection, got: {err:#}"
    );

    let strong_file = rig.path().join("strong.pass");
    fs::write(&strong_file, format!("{STRONG_PASS_1}\n")).unwrap();
    let mut out = Vec::new();
    authority_custody::passwd(
        &rig.paths,
        &AuthorityPasswdArgs {
            key_file: None,
            old_passphrase_file: Some(rig.passphrase.clone()),
            new_passphrase_file: Some(strong_file),
        },
        &mut out,
    )
    .await
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("hpkseal v2"), "{text}");

    let admin = AdminDir::new(&rig.paths.admin_dir);
    let raw_key = fs::read(admin.key_path()).unwrap();
    let header = seal::peek_v2_header(&raw_key).unwrap().unwrap();
    assert_eq!(header.purpose, SealPurpose::AuthorityKey);
    assert!(header.mesh_id.is_some());

    let old_pass = Passphrase::from_bytes(fs::read(&rig.passphrase).unwrap());
    let _old_err = admin.open_signer(Some(&old_pass), None).unwrap_err();

    fs::write(&rig.passphrase, format!("{STRONG_PASS_1}\n")).unwrap();
    rig.spoke_add("phone-after-passwd", None).await.unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 2);

    agent.stop().await;
    coord.stop().await;
}

async fn migrate_to_hybrid_pq(
    rig: &Rig,
    pq_pass_file: &std::path::Path,
    runner: &mut hopak::runner::Runner<'_>,
) {
    authority_custody::migrate_pq(
        &rig.paths,
        &AuthorityMigratePqArgs {
            alg: AuthorityPqAlgArg::HybridEd25519MlDsa87,
            retire_old: true,
            new_passphrase_file: Some(pq_pass_file.to_path_buf()),
            sign: SignArgs {
                force: false,
                passphrase_file: Some(rig.passphrase.clone()),
            },
        },
        runner,
        &mut Vec::new(),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn migrate_pq_transitions_authority_and_mints_hpk2_join_tokens() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    let pq_pass_file = rig.path().join("pq.pass");
    fs::write(&pq_pass_file, format!("{STRONG_PASS_1}\n")).unwrap();
    let mut console = Scripted::piped(Vec::new());
    let mut runner = system_runner(&mut console);

    migrate_to_hybrid_pq(&rig, &pq_pass_file, &mut runner).await;
    fs::write(&rig.passphrase, format!("{STRONG_PASS_1}\n")).unwrap();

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
    let ls_doc: Value = serde_json::from_slice(&ls_out).unwrap();
    assert_eq!(ls_doc["roster_serial"], 3);
    assert!(
        ls_doc["authorities"][0]["public_key"]
            .as_str()
            .unwrap()
            .starts_with("HybridEd25519MlDsa87:"),
        "{ls_doc}"
    );

    let (pq_sock, pq_stop_tx, pq_daemon) = spawn_test_signerd(&rig, "pq-signer.sock").await;
    let pq_backend = HopakAdminBackend::new(rig.paths.clone(), Duration::from_secs(300))
        .with_state_dir(rig.path().join("agent"))
        .with_signer_socket(pq_sock);
    let pq_scope = VaultScope::Session("pq-sess".to_owned());
    pq_backend
        .authority_unlock(
            &pq_scope,
            Passphrase::from_bytes(STRONG_PASS_1.as_bytes().to_vec()),
        )
        .await
        .unwrap();
    pq_backend
        .node_set(
            &pq_scope,
            NodeSetRequest {
                name: "hub".to_owned(),
                add_roles: Vec::new(),
                rm_roles: Vec::new(),
                add_tags: Vec::new(),
                rm_tags: Vec::new(),
                static_endpoints: Some(vec!["192.0.2.1:51821".to_owned()]),
                spoke_endpoint: None,
                allow_exits: None,
                force: false,
            },
        )
        .await
        .unwrap();
    let created_inv = pq_backend
        .invite_create(
            &pq_scope,
            InviteCreateRequest {
                name: "pq-node".to_owned(),
                tags: Vec::new(),
                roles: Vec::new(),
                expires: Some("15m".to_owned()),
                force: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(created_inv.roster_serial, 5);
    assert!(created_inv.token.starts_with("hpk2."));
    let parsed_token: JoinToken = created_inv.token.parse().unwrap();
    assert!(matches!(parsed_token.authority(), TokenAuthority::Commit(_)));
    assert!(parsed_token.authority_key().is_none());

    pq_stop_tx.send(true).unwrap();
    pq_daemon.await.unwrap().unwrap();
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn shamir_recovery_and_tpm_working_key_custody_flow() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    let pq_pass_file = rig.path().join("pq.pass");
    fs::write(&pq_pass_file, format!("{STRONG_PASS_1}\n")).unwrap();
    let mut console = Scripted::piped(Vec::new());
    let mut runner = system_runner(&mut console);

    migrate_to_hybrid_pq(&rig, &pq_pass_file, &mut runner).await;

    let shares_dir = rig.path().join("shares");
    authority_custody::split_recovery(
        &rig.paths,
        &AuthoritySplitRecoveryArgs {
            threshold: 3,
            shares: 5,
            out_dir: shares_dir.clone(),
            key_file: None,
            force: false,
            passphrase_file: Some(pq_pass_file),
        },
        &mut runner,
        &mut Vec::new(),
    )
    .unwrap();

    let recovered_key = rig.path().join("recovered-rank0.key");
    let recovered_pass_file = rig.path().join("recovered.pass");
    fs::write(&recovered_pass_file, format!("{STRONG_PASS_2}\n")).unwrap();
    authority_custody::recover(
        &rig.paths,
        &AuthorityRecoverArgs {
            share_files: vec![
                shares_dir.join("share-1-of-5.txt"),
                shares_dir.join("share-3-of-5.txt"),
                shares_dir.join("share-5-of-5.txt"),
            ],
            out: Some(recovered_key.clone()),
            force: false,
            new_passphrase_file: Some(recovered_pass_file.clone()),
        },
        &mut Vec::new(),
    )
    .await
    .unwrap();

    let tpm_pin_file = rig.path().join("tpm.pin");
    fs::write(&tpm_pin_file, format!("{TPM_PIN}\n")).unwrap();
    authority_custody::init_tpm(
        &rig.paths,
        &AuthorityInitTpmArgs {
            out: None,
            force: false,
            pin: true,
            mock_tpm_state: true,
            passphrase_file: Some(tpm_pin_file),
        },
        &mut runner,
        &mut Vec::new(),
    )
    .await
    .unwrap();
    let admin = AdminDir::new(&rig.paths.admin_dir);
    let tpm_bundle =
        hopak_keystore::TpmAuthorityBundle::decode(&fs::read(admin.tpm_bundle_path()).unwrap()).unwrap();
    let tpm_pub = tpm_bundle.public_key();
    assert_eq!(tpm_pub.alg(), SigAlg::HybridP256MlDsa87);

    authority_ops::add(
        &rig.paths,
        &AuthorityAddArgs {
            offline: false,
            key: Some(tpm_pub),
            first: false,
            out: None,
            export_passphrase_file: None,
            key_file: Some(recovered_key),
            sign: SignArgs {
                force: false,
                passphrase_file: Some(recovered_pass_file),
            },
        },
        &mut runner,
        &mut Vec::new(),
    )
    .await
    .unwrap();

    fs::remove_file(admin.key_path()).unwrap();
    fs::write(&rig.passphrase, format!("{TPM_PIN}\n")).unwrap();
    rig.spoke_add("tpm-signed-phone", None).await.unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 5);

    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn signerd_isolates_authority_key_from_web_backend_and_blocks_remote_authority_edits() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;

    let (sock_path, shutdown_tx, daemon_task) = spawn_test_signerd(&rig, "signer.sock").await;
    let backend = HopakAdminBackend::new(rig.paths.clone(), Duration::from_secs(300))
        .with_state_dir(rig.path().join("agent"))
        .with_signer_socket(sock_path.clone());
    let web_scope = VaultScope::Session("sess-1234".to_owned());

    assert!(!backend.authority_status(&web_scope).await.unwrap().unlocked);
    let bad = Passphrase::from_bytes(b"wrong-passphrase".to_vec());
    assert!(matches!(
        backend.authority_unlock(&web_scope, bad).await,
        Err(BackendError::InvalidPassphrase)
    ));

    let raw_pass = fs::read_to_string(&rig.passphrase).unwrap();
    let pass = Passphrase::from_bytes(raw_pass.trim_end().as_bytes().to_vec());
    assert!(backend.authority_unlock(&web_scope, pass).await.unwrap().unlocked);
    assert!(
        !backend.has_local_vault_key(&web_scope),
        "in-process web AuthorityVault must hold zero keys when signerd is active"
    );

    let added = backend
        .device_add(
            &web_scope,
            DeviceAddRequest {
                name: "web-phone".to_owned(),
                days: Some(30),
                lan_endpoint: None,
                exit: false,
                dns: Vec::new(),
                gateway: None,
                tags: Vec::new(),
                force: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(added.roster_serial, 2);

    let client = SignerClient::new(&sock_path);
    let admin = AdminDir::new(&rig.paths.admin_dir);
    let last_wire = admin.signed_roster().unwrap().unwrap();
    let current = Roster::from_payload(last_wire.payload).unwrap();
    let mut rogue_msg: hopak_proto::wire::Roster =
        hopak_proto::signed::decode_payload(current.payload()).unwrap();
    let attacker_pub = hopak_trust::AuthoritySecretKey::from_bytes(&[0x99; 32]).public_key();
    roster::add_authority(&mut rogue_msg, &attacker_pub, true).unwrap();
    let rogue_roster = roster::successor(&current, rogue_msg, Clock::system().now()).unwrap();
    let denied = client
        .sign_roster("web:session:sess-1234", &rogue_roster)
        .await
        .unwrap_err();
    assert!(matches!(denied, SignerdClientError::PolicyDenied(_)));

    assert!(!backend.authority_lock(&web_scope).await.unwrap().unlocked);
    let after_lock = backend
        .device_add(
            &web_scope,
            DeviceAddRequest {
                name: "web-phone-2".to_owned(),
                days: Some(30),
                lan_endpoint: None,
                exit: false,
                dns: Vec::new(),
                gateway: None,
                tags: Vec::new(),
                force: false,
            },
        )
        .await;
    assert!(matches!(after_lock, Err(BackendError::AuthorityLocked)));

    shutdown_tx.send(true).unwrap();
    daemon_task.await.unwrap().unwrap();
    agent.stop().await;
    coord.stop().await;
}

#[test]
fn web_admin_ca_seals_in_hpkseal_v2_and_rejects_cross_purpose_substitution() {
    let dir = tempfile::tempdir().unwrap();
    let store = WebStore::open_dir(dir.path()).unwrap();
    let (ca_before, _srv) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca_pass = Passphrase::from_bytes(STRONG_PASS_2.as_bytes().to_vec());
    store
        .seal_admin_ca_key(&ca_pass, SealParams::RFC9106_SECOND)
        .unwrap();
    let sealed_ca_bytes = fs::read(store.ca_key_path()).unwrap();
    let ca_hdr = seal::peek_v2_header(&sealed_ca_bytes).unwrap().unwrap();
    assert_eq!(ca_hdr.purpose, SealPurpose::WebAdminCa);

    seal::open_v2(
        &ca_pass,
        SealV2Context::software(SealPurpose::AuthorityKey, None),
        &sealed_ca_bytes,
    )
    .unwrap_err();

    let (ca_after, _) = store.load_pki_with_passphrase(Some(&ca_pass)).unwrap().unwrap();
    assert_eq!(ca_before.fingerprint(), ca_after.fingerprint());
}

#[tokio::test(flavor = "current_thread")]
async fn init_tpm_pcr_only_signs_without_passphrase_and_auto_unlocks_web_backend() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;

    let mut console = Scripted::piped(Vec::new());
    let mut runner = system_runner(&mut console);
    let mut init_out = Vec::new();
    admin::init(
        &rig.paths,
        &InitArgs {
            name: "hub".to_owned(),
            endpoint: "home.example.net".to_owned(),
            software: false,
            tpm_pin: false,
            legacy_ed25519: false,
            mock_tpm_state: true,
            passphrase_file: None,
        },
        &mut runner,
        &mut init_out,
    )
    .await
    .unwrap();
    let init_text = String::from_utf8(init_out).unwrap();
    assert!(init_text.contains("HybridP256MlDsa87"), "{init_text}");
    assert!(init_text.contains("PIN-less"), "{init_text}");

    admin::spoke_add(
        &rig.paths,
        &SpokeAddArgs {
            name: "tpm-phone".to_owned(),
            pubkey: None,
            expires: Expiry::After(30 * DAY),
            lan_endpoint: None,
            exit: false,
            dns: Vec::new(),
            gateway: None,
            psk_commit: None,
            sign: SignArgs {
                force: false,
                passphrase_file: None,
            },
        },
        &mut Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(rig.status().await["roster"]["serial"], 2);

    let backend = HopakAdminBackend::new(rig.paths.clone(), Duration::from_secs(300))
        .with_state_dir(rig.path().join("agent"));
    let scope = VaultScope::Session("tpm-pcr-sess".to_owned());
    let st = backend.authority_status(&scope).await.unwrap();
    assert_eq!(st.custody_mode, "tpm_pcr_only");
    assert_eq!(st.algorithm.as_deref(), Some("HybridP256MlDsa87"));
    assert!(!st.requires_secret);

    let added = backend
        .device_add(
            &scope,
            DeviceAddRequest {
                name: "tpm-web-phone".to_owned(),
                days: Some(30),
                lan_endpoint: None,
                exit: false,
                dns: Vec::new(),
                gateway: None,
                tags: Vec::new(),
                force: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(added.roster_serial, 3);

    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn init_software_pqc_hybrid_unlocks_and_mints_hpk2_join_tokens() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;

    let pass_file = rig.path().join("sw-pqc.pass");
    fs::write(&pass_file, format!("{STRONG_PASS_1}\n")).unwrap();
    let mut console = Scripted::piped(Vec::new());
    let mut runner = system_runner(&mut console);
    let mut init_out = Vec::new();
    admin::init(
        &rig.paths,
        &InitArgs {
            name: "hub".to_owned(),
            endpoint: "home.example.net".to_owned(),
            software: true,
            tpm_pin: false,
            legacy_ed25519: false,
            mock_tpm_state: false,
            passphrase_file: Some(pass_file),
        },
        &mut runner,
        &mut init_out,
    )
    .await
    .unwrap();
    let init_text = String::from_utf8(init_out).unwrap();
    assert!(init_text.contains("HybridEd25519MlDsa87"), "{init_text}");

    let backend = HopakAdminBackend::new(rig.paths.clone(), Duration::from_secs(300))
        .with_state_dir(rig.path().join("agent"));
    let scope = VaultScope::Session("sw-pqc-sess".to_owned());
    let locked_st = backend.authority_status(&scope).await.unwrap();
    assert_eq!(locked_st.custody_mode, "software_v2");
    assert_eq!(locked_st.algorithm.as_deref(), Some("HybridEd25519MlDsa87"));
    assert!(locked_st.requires_secret);

    let unlocked_st = backend
        .authority_unlock(&scope, Passphrase::from_bytes(STRONG_PASS_1.as_bytes().to_vec()))
        .await
        .unwrap();
    assert!(unlocked_st.unlocked);
    assert_eq!(unlocked_st.algorithm.as_deref(), Some("HybridEd25519MlDsa87"));

    backend
        .node_set(
            &scope,
            NodeSetRequest {
                name: "hub".to_owned(),
                add_roles: Vec::new(),
                rm_roles: Vec::new(),
                add_tags: Vec::new(),
                rm_tags: Vec::new(),
                static_endpoints: Some(vec!["192.0.2.1:51821".to_owned()]),
                spoke_endpoint: None,
                allow_exits: None,
                force: false,
            },
        )
        .await
        .unwrap();
    let inv = backend
        .invite_create(
            &scope,
            InviteCreateRequest {
                name: "sw-pq-peer".to_owned(),
                tags: Vec::new(),
                roles: Vec::new(),
                expires: Some("15m".to_owned()),
                force: false,
            },
        )
        .await
        .unwrap();
    assert!(inv.token.starts_with("hpk2."), "{}", inv.token.as_str());
    let parsed: JoinToken = inv.token.parse().unwrap();
    assert!(matches!(parsed.authority(), TokenAuthority::Commit(_)));

    agent.stop().await;
    coord.stop().await;
}

/// After `migrate-pq --retire-old`, removing `authority.pub` (as `backup restore` does) causes subsequent
/// commands to anchor on the new PQ authority key while the local agent's `roster_path` still starts with
/// the pre-rotation Ed25519 bridge roster. `device rm` must still verify and succeed.
#[tokio::test(flavor = "current_thread")]
async fn device_rm_succeeds_after_migrate_pq_when_authority_pub_is_removed() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("kisa-ios", None).await.unwrap();

    let pq_pass_file = rig.path().join("pq.pass");
    fs::write(&pq_pass_file, format!("{STRONG_PASS_1}\n")).unwrap();
    let mut console = Scripted::piped(Vec::new());
    let mut runner = system_runner(&mut console);
    migrate_to_hybrid_pq(&rig, &pq_pass_file, &mut runner).await;
    fs::write(&rig.passphrase, format!("{STRONG_PASS_1}\n")).unwrap();

    // Simulate `backup restore`, which omits `authority.pub` per DESIGN.md section 15.2.
    let admin_dir = AdminDir::new(&rig.paths.admin_dir);
    fs::remove_file(admin_dir.public_key_path()).unwrap();

    let rm_args = SpokeRmArgs {
        name: "kisa-ios".into(),
        prune_policy: false,
        sign: rig.sign(),
    };
    let mut out = Vec::new();
    admin::spoke_rm(&rig.paths, &rm_args, &mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("removed: device \"kisa-ios\""), "{text}");
    assert_eq!(rig.status().await["spokes"].as_array().unwrap().len(), 0);
    assert!(admin_dir.public_key().unwrap().is_some());

    // Subsequent read-only `authority ls` using the newly kept PQ `authority.pub` also succeeds.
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
    let ls_doc: Value = serde_json::from_slice(&ls_out).unwrap();
    assert_eq!(ls_doc["roster_serial"], 5);

    agent.stop().await;
    coord.stop().await;
}
