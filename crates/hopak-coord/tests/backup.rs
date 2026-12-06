//! Coordinator backup and verified restore (DESIGN.md sections 4.5 and 15.2): atomic `VACUUM INTO`
//! backups with mode `0600`, `--from-backup` and `--from-cache` round-trips, tampered cache rejection,
//! stripping unverified rows from backups, CLI end-to-end execution, and restoring an older backup followed
//! by newer objects returning from peers.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::{
    Join, NEWBOX, T0, TestResult, anchor, authority, box_record, credential, db, first_record, hub_identity,
    join_message, join_roster, mesh, newcomer_identity, node, now, redemption, roster_message,
    roster_message_with_spoke, sign, signed_record, signed_roster, stranger, validated,
};
use hopak_coord::backup::{
    self, BACKUP_MODE, CACHE_HEADER_LEN, CACHE_MAGIC, CACHE_VERSION, decode_cache, encode_cache,
};
use hopak_coord::session::{self, SessionLimits, Socket};
use hopak_coord::{Origin, RestoreError, Store, StoreService};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{FreshnessStmt, MeshId, Serial};
use hopak_trust::{Batch, TrustState, roster_hash};
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

const WAIT: Duration = Duration::from_secs(5);

fn signed_freshness(roster: &wire::Roster, time: u64) -> wire::Signed {
    let hash = roster_hash(&validated(roster));
    let stmt = FreshnessStmt::from_payload(
        encode_payload(&wire::FreshnessStmt {
            mesh_id: mesh().into(),
            serial: roster.serial,
            roster_hash: hash.into(),
            time,
            crl_number: 0,
        })
        .expect("freshness encodes"),
    )
    .expect("freshness validates");
    hub_identity().sign(&stmt).into_wire()
}

fn mode_bits(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn hex_mesh(id: MeshId) -> String {
    let mut out = String::with_capacity(64);
    for byte in id.as_bytes() {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{byte:02x}");
    }
    out
}

async fn send_frame<W: tokio::io::AsyncWrite + Unpin>(stream: &mut W, msg: Msg) {
    let mut frame = Vec::new();
    encode(&Envelope::from(msg), &mut frame).unwrap();
    stream.write_all(&frame).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_frame<R: tokio::io::AsyncRead + Unpin>(stream: &mut R, decoder: &mut FrameDecoder) -> Msg {
    loop {
        let mut byte = [0_u8; 1];
        let n = tokio::time::timeout(WAIT, stream.read(&mut byte))
            .await
            .expect("frame in time")
            .unwrap();
        assert!(n > 0, "unexpected EOF waiting for frame");
        if let Some(frame) = decoder.next_frame(&mut &byte[..]).unwrap() {
            return decode_envelope(&frame).unwrap();
        }
    }
}

#[test]
fn backup_and_restore_from_backup_round_trip_preserves_history_and_mode_0600() -> TestResult {
    let src_dir = tempfile::tempdir()?;
    let bak_dir = tempfile::tempdir()?;
    let dst_dir = tempfile::tempdir()?;

    // Populate a live WAL-mode store with 3 rosters (including an unknown field in roster 2 to prove
    // exact payload preservation), 2 node records, a freshness statement, and a held redemption.
    let mut store = Store::open(db(src_dir.path()), now())?;
    store.init_mesh(mesh(), anchor(), now())?;

    let r1 = join_roster(1, Join::Before);
    store.submit_roster(r1, Origin::AdminSocket, now())?;

    let mut r2_payload = encode_payload(&join_message(2, Join::Invited))?;
    r2_payload.extend_from_slice(&[0xF8, 0x07, 0x2A]);
    let r2_validated = hopak_proto::Roster::from_payload(r2_payload.clone())?;
    let r2_signed = authority().sign(&r2_validated).into_wire();
    store.submit_roster(r2_signed, Origin::AdminSocket, now())?;

    let r3_msg = join_message(3, Join::Invited);
    let r3 = sign(&r3_msg);
    store.submit_roster(r3, Origin::AdminSocket, now())?;

    store.publish_record(signed_record(T0), Origin::AgentSocket, now())?;
    store.publish_record(box_record(T0 + 5), Origin::AgentSocket, now())?;
    store.publish_freshness(signed_freshness(&r3_msg, T0 + 10), Origin::AgentSocket, now())?;
    store.enrol(
        node(NEWBOX),
        redemption(credential(), newcomer_identity()),
        first_record(newcomer_identity()),
        now(),
    )?;

    // Take backup WHILE `store` is still open in WAL mode (testing live WAL consistency).
    let backup_path = bak_dir.path().join("coord-backup.db");
    let report = backup::backup_file(db(src_dir.path()), &backup_path)?;
    assert_eq!(report.mesh, Some(mesh()));
    assert_eq!(report.serial, Some(Serial::from(3)));
    assert!(report.bytes > 0);
    assert_eq!(mode_bits(&backup_path), BACKUP_MODE);

    // Overwriting an existing backup via `Store::backup` also works atomically at mode 0600.
    let report2 = store.backup(&backup_path)?;
    assert_eq!(report2.serial, Some(Serial::from(3)));
    assert_eq!(mode_bits(&backup_path), BACKUP_MODE);

    // No leftover staging directories beside the backup.
    let entries: Vec<_> = std::fs::read_dir(bak_dir.path())?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, ["coord-backup.db"]);
    drop(store);

    // Restore from backup into a fresh state directory.
    let restored_db = db(dst_dir.path());
    let restored = backup::restore_from_backup(&backup_path, &restored_db, None, None, now())?;
    assert_eq!(restored.mesh, mesh());
    assert_eq!(restored.serial, Some(Serial::from(3)));
    assert_eq!(
        restored.rosters, 3,
        "full verified roster history must be preserved"
    );
    assert_eq!(restored.records, 2);
    assert_eq!(restored.freshness, 1);
    assert_eq!(restored.redemptions, 1);
    assert_eq!(restored.rejected, hopak_coord::Rejected::default());
    assert_eq!(mode_bits(&restored_db), BACKUP_MODE);

    // Reopen the restored database through Store::open and verify all state + raw payload bytes.
    let reopened = Store::open(&restored_db, now())?;
    let state = reopened.state().expect("mesh loaded");
    assert_eq!(state.serial(), Some(Serial::from(3)));
    assert_eq!(state.records().count(), 2);
    assert_eq!(state.statements().count(), 1);
    assert!(reopened.redemption(node(NEWBOX)).is_some());
    assert_eq!(reopened.forged_rows(), 0);

    let conn = Connection::open(&restored_db)?;
    let stored_rosters: i64 = conn.query_row("SELECT count(*) FROM roster", [], |r| r.get(0))?;
    assert_eq!(stored_rosters, 3);
    let stored_r2_payload: Vec<u8> = conn.query_row(
        "SELECT payload FROM roster WHERE serial = ?1",
        [2_u64.to_be_bytes()],
        |r| r.get(0),
    )?;
    assert_eq!(stored_r2_payload, r2_payload, "unknown protobuf field survived");
    Ok(())
}

#[test]
fn restore_from_backup_drops_unverified_rows_and_never_trusts_them() -> TestResult {
    let src_dir = tempfile::tempdir()?;
    let bak_dir = tempfile::tempdir()?;
    let dst_dir = tempfile::tempdir()?;

    let mut store = Store::open(db(src_dir.path()), now())?;
    store.init_mesh(mesh(), anchor(), now())?;
    store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
    store.publish_record(signed_record(T0), Origin::AgentSocket, now())?;
    let backup_path = bak_dir.path().join("tampered.db");
    store.backup(&backup_path)?;
    drop(store);

    // Inject a forged roster with an unauthorized spoke AND corrupt the stored node record in the backup.
    let forged = stranger()
        .sign(&validated(&roster_message_with_spoke(2)))
        .into_wire();
    {
        let conn = Connection::open(&backup_path)?;
        conn.execute(
            "INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            rusqlite::params![
                mesh().as_bytes(),
                2_u64.to_be_bytes(),
                [0xEE_u8; 32],
                forged.key_id,
                i64::from(forged.alg),
                forged.sig,
                forged.payload
            ],
        )?;
        let bad_record = signed_record(T0 + 50);
        conn.execute("UPDATE record SET payload = ?1", [bad_record.payload])?;
    }

    let target = db(dst_dir.path());
    let report = backup::restore_from_backup(&backup_path, &target, Some(mesh()), Some(anchor()), now())?;
    assert_eq!(report.serial, Some(Serial::from(1)));
    assert_eq!(report.rosters, 1);
    assert_eq!(report.records, 0);
    assert_eq!(report.rejected.rosters, 1);
    assert_eq!(report.rejected.records, 1);

    // The rebuilt database contains ZERO unverified rows and zero spokes.
    let reopened = Store::open(&target, now())?;
    let state = reopened.state().unwrap();
    assert_eq!(state.serial(), Some(Serial::from(1)));
    assert_eq!(state.spokes().count(), 0);
    assert_eq!(state.records().count(), 0);
    assert_eq!(reopened.forged_rows(), 0);
    Ok(())
}

#[test]
fn restore_from_cache_round_trip_and_existing_db_anchor_fallback() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Build a genuine agent cache from TrustState::save().
    let mut trust = TrustState::new(mesh(), anchor());
    let r1 = signed_roster(1);
    let r2_msg = roster_message_with_spoke(2);
    let r2 = sign(&r2_msg);
    let rec = signed_record(T0);
    let fresh = signed_freshness(&r2_msg, T0 + 30);
    let batch = Batch {
        rosters: vec![r1, r2],
        records: vec![rec],
        freshness: vec![fresh],
        crls: vec![],
    };
    let _report = trust.apply_batch(batch);
    let cache_bytes = encode_cache(&trust.save())?;
    let cache_path = dir.path().join("cache.bin");
    std::fs::write(&cache_path, &cache_bytes)?;

    // Without anchor and without existing DB -> MissingAnchor.
    let fresh_db = dir.path().join("no-anchor.db");
    let err = backup::restore_from_cache(&cache_path, &fresh_db, None, None, now()).unwrap_err();
    assert!(matches!(err, RestoreError::MissingAnchor), "{err:?}");
    assert!(!fresh_db.exists());

    // With explicit trusted (mesh, anchor) -> restores cleanly with mode 0600.
    let target_db = dir.path().join("restored.db");
    let report = backup::restore_from_cache(&cache_path, &target_db, Some(mesh()), Some(anchor()), now())?;
    assert_eq!(report.mesh, mesh());
    assert_eq!(report.serial, Some(Serial::from(2)));
    assert_eq!(report.records, 1);
    assert_eq!(report.freshness, 1);
    assert_eq!(mode_bits(&target_db), BACKUP_MODE);

    let reopened = Store::open(&target_db, now())?;
    let state = reopened.state().unwrap();
    assert_eq!(state.serial(), Some(Serial::from(2)));
    assert_eq!(state.spokes().count(), 1);
    assert_eq!(state.records().count(), 1);
    assert_eq!(state.statements().count(), 1);
    drop(reopened);

    // When target DB already holds a mesh row, omitting --mesh-id/--authority-key reuses its trusted anchor.
    let again = backup::restore_from_cache(&cache_path, &target_db, None, None, now())?;
    assert_eq!(again.serial, Some(Serial::from(2)));
    Ok(())
}

#[test]
fn tampered_cache_is_rejected_and_leaves_existing_database_untouched() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target_db = db(dir.path());

    // Seed an existing database at serial 1 to verify failed restores never corrupt or replace it.
    {
        let mut store = Store::open(&target_db, now())?;
        store.init_mesh(mesh(), anchor(), now())?;
        store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
    }

    // 1. Wrong magic.
    assert!(matches!(
        decode_cache(b"notcache\x01", Path::new("bad")),
        Err(RestoreError::NotACache { .. })
    ));

    // 2. Unknown format version.
    let mut bad_ver = vec![0_u8; CACHE_HEADER_LEN];
    bad_ver[..8].copy_from_slice(CACHE_MAGIC);
    bad_ver[8] = CACHE_VERSION + 1;
    assert!(matches!(
        decode_cache(&bad_ver, Path::new("ver")),
        Err(RestoreError::UnknownCacheVersion { got: 2, .. })
    ));

    // 3. Truncated / mismatched length.
    let valid_batch = Batch {
        rosters: vec![signed_roster(1)],
        records: vec![],
        freshness: vec![],
        crls: vec![],
    };
    let mut truncated = encode_cache(&valid_batch)?;
    truncated.pop();
    assert!(matches!(
        decode_cache(&truncated, Path::new("trunc")),
        Err(RestoreError::CacheLength { .. })
    ));

    // 4. Bit-flipped content fails SHA-256 checksum.
    let mut flipped = encode_cache(&valid_batch)?;
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    let flipped_path = dir.path().join("flipped.bin");
    std::fs::write(&flipped_path, &flipped)?;
    let err = backup::restore_from_cache(&flipped_path, &target_db, Some(mesh()), Some(anchor()), now())
        .unwrap_err();
    assert!(matches!(err, RestoreError::CacheChecksum { .. }), "{err:?}");

    // 5. Recomputed valid SHA-256 over a cache containing a forged roster signed by a stranger.
    let forged_cache = encode_cache(&Batch {
        rosters: vec![
            signed_roster(1),
            stranger()
                .sign(&validated(&roster_message_with_spoke(2)))
                .into_wire(),
        ],
        records: vec![],
        freshness: vec![],
        crls: vec![],
    })?;
    let forged_path = dir.path().join("forged.bin");
    std::fs::write(&forged_path, &forged_cache)?;
    let err = backup::restore_from_cache(&forged_path, &target_db, Some(mesh()), Some(anchor()), now())
        .unwrap_err();
    assert!(
        matches!(err, RestoreError::TamperedCache { rejected: 1, .. }),
        "{err:?}"
    );

    // 6. Recomputed valid SHA-256 over a genuine roster + tampered node record.
    let mut tampered_rec = signed_record(T0);
    tampered_rec.sig[0] ^= 0xFF;
    let bad_rec_cache = encode_cache(&Batch {
        rosters: vec![signed_roster(1)],
        records: vec![tampered_rec],
        freshness: vec![],
        crls: vec![],
    })?;
    let bad_rec_path = dir.path().join("bad-rec.bin");
    std::fs::write(&bad_rec_path, &bad_rec_cache)?;
    let err = backup::restore_from_cache(&bad_rec_path, &target_db, Some(mesh()), Some(anchor()), now())
        .unwrap_err();
    assert!(
        matches!(err, RestoreError::TamperedCache { rejected: 1, .. }),
        "{err:?}"
    );

    // 7. Empty cache with valid checksum is rejected.
    let empty_cache = encode_cache(&Batch::default())?;
    let empty_path = dir.path().join("empty.bin");
    std::fs::write(&empty_path, &empty_cache)?;
    let err =
        backup::restore_from_cache(&empty_path, &target_db, Some(mesh()), Some(anchor()), now()).unwrap_err();
    assert!(matches!(err, RestoreError::EmptyCache { .. }), "{err:?}");

    // Existing database at serial 1 was never modified by any of the failed restores.
    let still_intact = Store::open(&target_db, now())?;
    assert_eq!(still_intact.state().unwrap().serial(), Some(Serial::from(1)));
    assert_eq!(still_intact.state().unwrap().spokes().count(), 0);
    Ok(())
}

#[tokio::test]
async fn restoring_an_older_backup_catches_up_when_newer_objects_return_from_peers() -> TestResult {
    // DESIGN.md section 15.2: restore an older backup (serial 1, older records) and confirm the
    // coordinator accepts newer rosters (serial 2, 3) and newer records arriving from a reconnecting peer
    // and distributes them to subscribed sessions.
    let dir = tempfile::tempdir()?;
    let backup_path = dir.path().join("older.db");

    // 1. Coordinator at serial 1 + initial hub record; take backup.
    {
        let mut store = Store::open(db(dir.path()), now())?;
        store.init_mesh(mesh(), anchor(), now())?;
        store.submit_roster(join_roster(1, Join::Before), Origin::AdminSocket, now())?;
        store.publish_record(signed_record(T0), Origin::AgentSocket, now())?;
        store.backup(&backup_path)?;
    }

    // 2. Meanwhile the mesh moved forward on peers: serial 2, serial 3, and newer records.
    let r2 = join_roster(2, Join::Invited);
    let r3 = join_roster(3, Join::Confirmed);
    let newer_hub = signed_record(T0 + 120);
    let newer_box = box_record(T0 + 180);

    // 3. Restore coordinator from the older backup (serial 1).
    let restored_dir = tempfile::tempdir()?;
    let restored_db = db(restored_dir.path());
    let report = backup::restore_from_backup(&backup_path, &restored_db, None, None, now())?;
    assert_eq!(report.serial, Some(Serial::from(1)));

    // 4. Start StoreService + StoreOwner on the restored database.
    let store = Store::open(&restored_db, now())?;
    let (service, owner) = StoreService::new(store, now, WAIT);
    let owner_task = tokio::spawn(owner.run());
    let (stop_tx, stop_rx) = watch::channel(false);

    // Connect a second observer (e.g., local admin/agent) that subscribes before the peer catches us up.
    let (observer_srv, mut observer_cli) = tokio::io::duplex(64 * 1024);
    let observer_task = tokio::spawn(session::serve(
        observer_srv,
        Socket::Admin,
        service.clone(),
        stop_rx.clone(),
        SessionLimits::default(),
    ));
    let mut obs_dec = FrameDecoder::new();
    send_frame(&mut observer_cli, Msg::Hello(wire::Hello::default())).await;
    let Msg::Hello(hello_reply) = read_frame(&mut observer_cli, &mut obs_dec).await else {
        panic!("expected Hello reply");
    };
    assert_eq!(hello_reply.heads.unwrap().roster_serial, 1);
    let Msg::Update(initial_update) = read_frame(&mut observer_cli, &mut obs_dec).await else {
        panic!("expected initial Update");
    };
    assert_eq!(initial_update.roster_path.len(), 1);

    // 5. Connect the reconnecting peer carrying the newer state (serial 2, 3 + newer records).
    let (peer_srv, mut peer_cli) = tokio::io::duplex(64 * 1024);
    let peer_task = tokio::spawn(session::serve(
        peer_srv,
        Socket::Agent,
        service.clone(),
        stop_rx.clone(),
        SessionLimits::default(),
    ));
    let mut peer_dec = FrameDecoder::new();
    send_frame(
        &mut peer_cli,
        Msg::Update(wire::Update {
            roster_path: vec![r2.clone(), r3.clone()],
            records: vec![newer_hub.clone(), newer_box.clone()],
            freshness: vec![],
            presence: None,
            server_time: 0,
            crls: vec![],
        }),
    )
    .await;
    // Ping/Pong acts as a barrier proving the Update has been fully processed by the store owner.
    send_frame(&mut peer_cli, Msg::Ping(wire::Ping {})).await;
    assert_eq!(
        read_frame(&mut peer_cli, &mut peer_dec).await,
        Msg::Pong(wire::Pong {})
    );

    // 6. Coordinator has caught up to serial 3 and both newer records, and pushed them to the observer.
    let snap = service.snapshot();
    assert_eq!(snap.serial(), Some(Serial::from(3)));
    let state = snap.state().unwrap();
    assert_eq!(state.record(node(1)).unwrap().object().seq().get(), T0 + 120);
    assert_eq!(state.record(node(3)).unwrap().object().seq().get(), T0 + 180);

    // Drain observer updates until it receives serial 3 and both newer records.
    let mut saw_r3 = false;
    let mut saw_box = false;
    for _ in 0..4 {
        if saw_r3 && saw_box {
            break;
        }
        let Msg::Update(pushed) = read_frame(&mut observer_cli, &mut obs_dec).await else {
            continue;
        };
        if pushed.roster_path.contains(&r3) {
            saw_r3 = true;
        }
        if pushed.records.contains(&newer_box) {
            saw_box = true;
        }
    }
    assert!(
        saw_r3 && saw_box,
        "observer must receive caught-up roster and record"
    );

    // Clean shutdown and verify persistence on disk.
    stop_tx.send_replace(true);
    drop((peer_cli, observer_cli, service));
    let _peer_end = peer_task.await??;
    let _obs_end = observer_task.await??;
    let store = owner_task.await??;
    assert_eq!(store.state().unwrap().serial(), Some(Serial::from(3)));
    Ok(())
}

#[test]
fn cli_backup_and_restore_subcommands_work_end_to_end() -> TestResult {
    let src_dir = tempfile::tempdir()?;
    let dst_backup_dir = tempfile::tempdir()?;
    let dst_cache_dir = tempfile::tempdir()?;
    let bin = env!("CARGO_BIN_EXE_hopak-coord");

    // Initialize + populate source DB.
    let mut store = Store::open(db(src_dir.path()), now())?;
    store.init_mesh(mesh(), anchor(), now())?;
    store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
    store.submit_roster(sign(&roster_message(2)), Origin::AdminSocket, now())?;
    store.publish_record(signed_record(T0), Origin::AgentSocket, now())?;
    let saved_batch = store.state().unwrap().save();
    drop(store);

    // 1. `hopak-coord backup --output <file> --state-dir <src>`
    let backup_file = src_dir.path().join("snapshot.db");
    let out = Command::new(bin)
        .args([
            "backup",
            "--output",
            backup_file.to_str().unwrap(),
            "--state-dir",
            src_dir.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(
        out.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mode_bits(&backup_file), BACKUP_MODE);

    // 2. `hopak-coord restore --from-backup <file> --state-dir <dst>`
    let out = Command::new(bin)
        .args([
            "restore",
            "--from-backup",
            backup_file.to_str().unwrap(),
            "--state-dir",
            dst_backup_dir.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(
        out.status.success(),
        "restore --from-backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("roster serial 2") && stdout.contains("revocations included"),
        "expected serial and stale-backup warning, got: {stdout}"
    );
    let reopened = Store::open(db(dst_backup_dir.path()), now())?;
    assert_eq!(reopened.state().unwrap().serial(), Some(Serial::from(2)));
    assert_eq!(reopened.state().unwrap().records().count(), 1);

    // 3. `hopak-coord restore --from-cache <file> --mesh-id ... --authority-key ... --state-dir <dst>`
    let cache_file = src_dir.path().join("agent-cache.bin");
    std::fs::write(&cache_file, encode_cache(&saved_batch)?)?;
    let out = Command::new(bin)
        .args([
            "restore",
            "--from-cache",
            cache_file.to_str().unwrap(),
            "--mesh-id",
            &hex_mesh(mesh()),
            "--authority-key",
            &authority().public_key().to_string(),
            "--state-dir",
            dst_cache_dir.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(
        out.status.success(),
        "restore --from-cache failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reopened = Store::open(db(dst_cache_dir.path()), now())?;
    assert_eq!(reopened.state().unwrap().serial(), Some(Serial::from(2)));
    assert_eq!(reopened.state().unwrap().records().count(), 1);
    Ok(())
}

#[test]
fn hostile_backup_view_trigger_symlink_and_oversized_blob_are_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target_db = dir.path().join("target.db");

    {
        let mut store = Store::open(&target_db, now())?;
        store.init_mesh(mesh(), anchor(), now())?;
        store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
        store.submit_roster(sign(&roster_message(2)), Origin::AdminSocket, now())?;
    }

    // 1. Symlink backup is rejected before SQLite opens it.
    let valid_bak = dir.path().join("valid.db");
    backup::backup_file(&target_db, &valid_bak)?;
    let link_bak = dir.path().join("link.db");
    std::os::unix::fs::symlink(&valid_bak, &link_bak)?;
    let err = backup::verify_backup(&link_bak, None, None).unwrap_err();
    assert!(matches!(err, RestoreError::InvalidBackupFile { .. }), "{err:?}");

    // 2. Crafted backup containing a recursive-CTE VIEW is refused before executing any query.
    let view_bak = dir.path().join("view.db");
    std::fs::copy(&valid_bak, &view_bak)?;
    {
        let conn = Connection::open(&view_bak)?;
        conn.execute("DROP TABLE roster", [])?;
        conn.execute(
            "CREATE VIEW roster AS WITH RECURSIVE boom(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM boom) \
             SELECT x'00' AS mesh_id, x'00' AS serial, x'00' AS roster_hash, x'00' AS key_id, 1 AS alg, \
             x'00' AS sig, x'00' AS payload, 0 AS stored_at, NULL AS audited_hash FROM boom",
            [],
        )?;
    }
    let err = backup::verify_backup(&view_bak, None, None).unwrap_err();
    assert!(
        matches!(err, RestoreError::DisallowedSchemaObject { ref kind, .. } if kind == "view"),
        "{err:?}"
    );

    // 3. Crafted backup containing a TRIGGER is refused.
    let trig_bak = dir.path().join("trigger.db");
    std::fs::copy(&valid_bak, &trig_bak)?;
    {
        let conn = Connection::open(&trig_bak)?;
        conn.execute(
            "CREATE TRIGGER evil AFTER INSERT ON roster BEGIN SELECT 1; END",
            [],
        )?;
    }
    let err = backup::verify_backup(&trig_bak, None, None).unwrap_err();
    assert!(
        matches!(err, RestoreError::DisallowedSchemaObject { ref kind, .. } if kind == "trigger"),
        "{err:?}"
    );

    // 4. Crafted backup containing a whitespace/comment-obfuscated VIRTUAL TABLE is refused.
    let vtab_bak = dir.path().join("vtab.db");
    std::fs::copy(&valid_bak, &vtab_bak)?;
    {
        let conn = Connection::open(&vtab_bak)?;
        conn.execute_batch(
            "PRAGMA writable_schema = ON; \
             INSERT INTO sqlite_schema(type, name, tbl_name, rootpage, sql) \
             VALUES ('table', 'evil_vt', 'evil_vt', 0, \
             'CREATE\n/* sneaky */\tVIRTUAL -- bypass\nTABLE evil_vt USING fts5(x)'); \
             PRAGMA writable_schema = OFF;",
        )?;
    }
    let err = backup::verify_backup(&vtab_bak, None, None).unwrap_err();
    assert!(
        matches!(
            err,
            RestoreError::DisallowedSchemaObject { ref kind, ref name, .. }
                if kind == "virtual table" && name == "evil_vt"
        ),
        "{err:?}"
    );

    // 5. Oversized BLOB (> 256 KiB) in roster is refused before buffering.
    let big_bak = dir.path().join("bigblob.db");
    std::fs::copy(&valid_bak, &big_bak)?;
    {
        let conn = Connection::open(&big_bak)?;
        let huge = vec![0xAA_u8; 300 * 1024];
        conn.execute("UPDATE roster SET payload = ?1", [huge])?;
    }
    let err = backup::verify_backup(&big_bak, None, None).unwrap_err();
    assert!(matches!(err, RestoreError::BackupBlobTooLarge { .. }), "{err:?}");
    Ok(())
}

#[test]
fn restore_refuses_roster_rollback_and_anchor_swap_without_explicit_flags() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target_db = dir.path().join("target.db");

    {
        let mut store = Store::open(&target_db, now())?;
        store.init_mesh(mesh(), anchor(), now())?;
        store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
        store.submit_roster(sign(&roster_message(2)), Origin::AdminSocket, now())?;
    }

    // 1. Restoring an older backup (serial 1) over target_db (serial 2) is refused without allow_rollback.
    let old_src = dir.path().join("old-src.db");
    let old_bak = dir.path().join("old.db");
    {
        let mut store = Store::open(&old_src, now())?;
        store.init_mesh(mesh(), anchor(), now())?;
        store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
    }
    backup::backup_file(&old_src, &old_bak)?;
    let err = backup::restore_from_backup(&old_bak, &target_db, None, None, now()).unwrap_err();
    assert!(matches!(err, RestoreError::RosterRollback { .. }), "{err:?}");

    // Explicit allow_rollback permits the rollback cleanly.
    let report = backup::restore_from_backup_with_options(
        &old_bak,
        &target_db,
        None,
        None,
        now(),
        backup::RestoreOptions {
            force_new_anchor: false,
            allow_rollback: true,
        },
    )?;
    assert_eq!(report.serial, Some(Serial::from(1)));

    // 2. Restoring a backup with a DIFFERENT anchor over target_db is refused without force_new_anchor.
    let alt_key = hopak_trust::AuthoritySecretKey::from_bytes(&[0x99; 32]);
    let alt_anchor = hopak_trust::Anchor::AuthorityKey {
        key: alt_key.public_key(),
    };
    let alt_src = dir.path().join("alt-src.db");
    let alt_bak = dir.path().join("alt.db");
    {
        let mut store = Store::open(&alt_src, now())?;
        store.init_mesh(mesh(), alt_anchor, now())?;
        let mut msg = roster_message(1);
        msg.authorities = vec![alt_key.public_key().to_wire()];
        let payload = encode_payload(&msg)?;
        let validated = hopak_proto::Roster::from_payload(payload)?;
        store.submit_roster(alt_key.sign(&validated).into_wire(), Origin::AdminSocket, now())?;
    }
    backup::backup_file(&alt_src, &alt_bak)?;
    let err = backup::restore_from_backup(&alt_bak, &target_db, None, None, now()).unwrap_err();
    assert!(matches!(err, RestoreError::AnchorMismatch { .. }), "{err:?}");

    // Explicit force_new_anchor allows anchor replacement.
    let replaced = backup::restore_from_backup_with_options(
        &alt_bak,
        &target_db,
        None,
        None,
        now(),
        backup::RestoreOptions {
            force_new_anchor: true,
            allow_rollback: false,
        },
    )?;
    assert_eq!(replaced.serial, Some(Serial::from(1)));
    Ok(())
}
