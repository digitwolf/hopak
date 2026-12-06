//! The coordinator's store on a temporary database (DESIGN.md section 4.5): schema and migration, what is
//! stored and refused, the compare-and-swap on the roster serial, and rows forged into the database.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic_in_result_fn,
    clippy::unwrap_in_result,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Barrier};

use common::{
    TestResult, anchor, authority, db, mesh, now, roster_message, roster_message_with_spoke, sign,
    signed_record, signed_roster, stranger, validated,
};
use hopak_coord::{
    Origin, RecordVerdict, Rejected, RosterVerdict, SCHEMA_VERSION, Snapshot, Store, StoreError,
};
use hopak_proto::{MeshId, Serial};
use hopak_trust::{RecordRejection, RosterRejection};
use rusqlite::Connection;

/// A store on a new database in `dir`, for the fixture mesh.
fn initialised(dir: &std::path::Path) -> Store {
    let mut store = Store::open(db(dir), now()).expect("a new database opens");
    store
        .init_mesh(mesh(), anchor(), now())
        .expect("the mesh is recorded");
    store
}

/// Submits a roster from the admin socket.
fn submit(store: &mut Store, signed: hopak_proto::wire::Signed) -> RosterVerdict {
    store
        .submit_roster(signed, Origin::AdminSocket, now())
        .expect("the database can be written")
}

/// How many rows the audit table holds.
fn audit_rows(dir: &std::path::Path) -> i64 {
    let conn = Connection::open(db(dir)).unwrap();
    conn.query_row("SELECT count(*) FROM audit", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn a_new_database_is_created_at_the_current_schema_in_wal_mode_without_a_copy() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = Store::open(db(dir.path()), now())?;
    assert_eq!(store.mesh_id(), None);
    drop(store);
    let conn = Connection::open(db(dir.path()))?;
    let version: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    assert_eq!((version, mode.as_str()), (SCHEMA_VERSION, "wal"));
    let mut tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    tables.sort();
    assert_eq!(
        tables,
        [
            "audit",
            "crl",
            "freshness",
            "mesh",
            "record",
            "redemption",
            "roster"
        ]
    );
    let copies: Vec<_> = std::fs::read_dir(dir.path())?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".bak"))
        .collect();
    assert!(copies.is_empty(), "{copies:?}");
    Ok(())
}

#[test]
fn a_database_at_schema_0_is_copied_with_vacuum_into_and_then_migrated() -> TestResult {
    let dir = tempfile::tempdir()?;
    {
        let conn = Connection::open(db(dir.path()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE legacy (x INTEGER); INSERT INTO legacy VALUES (7);",
        )?;
    }
    let store = Store::open(db(dir.path()), now())?;
    drop(store);
    let backup = dir.path().join(format!("coord.db.schema0-{}.bak", now()));
    let copy = Connection::open(&backup)?;
    let kept: i64 = copy.query_row("SELECT x FROM legacy", [], |row| row.get(0))?;
    let copy_version: u32 = copy.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!((kept, copy_version), (7, 0));
    let conn = Connection::open(db(dir.path()))?;
    let version: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION);
    let meshes: i64 = conn.query_row("SELECT count(*) FROM mesh", [], |row| row.get(0))?;
    assert_eq!(meshes, 0);
    Ok(())
}

#[test]
fn a_database_of_a_newer_schema_is_refused_and_left_alone() -> TestResult {
    let dir = tempfile::tempdir()?;
    {
        let conn = Connection::open(db(dir.path()))?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)?;
    }
    let error = Store::open(db(dir.path()), now()).unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::NewerSchema { found, supported, .. }
                if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION
        ),
        "{error:?}"
    );
    let conn = Connection::open(db(dir.path()))?;
    let version: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION + 1);
    Ok(())
}

#[test]
fn the_mesh_is_recorded_once_and_another_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = Store::open(db(dir.path()), now())?;
    let error = store
        .submit_roster(signed_roster(1), Origin::AdminSocket, now())
        .unwrap_err();
    assert!(matches!(error, StoreError::NoMesh { .. }), "{error:?}");
    store.init_mesh(mesh(), anchor(), now())?;
    store.init_mesh(mesh(), anchor(), now())?;
    let other = store
        .init_mesh(MeshId::from_bytes([1; 32]), anchor(), now())
        .unwrap_err();
    assert!(matches!(other, StoreError::OtherMesh { .. }), "{other:?}");
    assert_eq!(store.mesh_id(), Some(mesh()));
    Ok(())
}

#[test]
fn a_mesh_recorded_by_another_process_is_found_by_the_next_request() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut daemon = Store::open(db(dir.path()), now())?;
    // What `hopak-coord init` does while the daemon runs.
    initialised(dir.path());
    assert!(matches!(
        submit(&mut daemon, signed_roster(1)),
        RosterVerdict::Stored { .. }
    ));
    Ok(())
}

#[test]
fn a_roster_is_stored_with_its_payload_bytes_exactly_as_received() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    // A payload with a field this version does not know: a re-encoding would drop it.
    let mut payload = hopak_proto::signed::encode_payload(&roster_message(1))?;
    payload.extend_from_slice(&[0xF8, 0x07, 0x2A]);
    let roster = hopak_proto::Roster::from_payload(payload.clone())?;
    let signed = authority().sign(&roster).into_wire();
    assert!(
        matches!(submit(&mut store, signed.clone()), RosterVerdict::Stored { serial } if serial.get() == 1)
    );
    drop(store);

    let conn = Connection::open(db(dir.path()))?;
    let (stored, sig): (Vec<u8>, Vec<u8>) = conn.query_row("SELECT payload, sig FROM roster", [], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    assert_eq!((stored, sig), (payload.clone(), signed.sig));
    // Read back, verified again, and served as the same bytes.
    let store = Store::open(db(dir.path()), now())?;
    let snapshot = Snapshot::of(store.state().expect("the mesh is loaded"));
    assert_eq!(
        snapshot.roster().map(|roster| roster.payload.clone()),
        Some(payload)
    );
    assert_eq!(store.rejected(), Rejected::default());
    Ok(())
}

#[test]
fn a_successor_is_stored_and_the_same_roster_again_is_held() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    assert!(matches!(
        submit(&mut store, signed_roster(1)),
        RosterVerdict::Stored { .. }
    ));
    assert!(
        matches!(submit(&mut store, signed_roster(2)), RosterVerdict::Stored { serial } if serial.get() == 2)
    );
    assert!(
        matches!(submit(&mut store, signed_roster(2)), RosterVerdict::Held { serial } if serial.get() == 2)
    );
    let reopened = Store::open(db(dir.path()), now())?;
    assert_eq!(
        reopened.state().and_then(hopak_trust::TrustState::serial),
        Some(Serial::from(2))
    );
    Ok(())
}

#[test]
fn a_roster_at_or_below_the_serial_in_force_loses_with_the_winner() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));
    let winner = signed_roster(2);
    submit(&mut store, winner.clone());
    // Another roster with serial 2, from the same authority: a node would hold both, the coordinator
    // keeps the first.
    let rival = sign(&roster_message_with_spoke(2));
    let RosterVerdict::Conflict { held } = submit(&mut store, rival) else {
        panic!("a second roster with the serial in force loses");
    };
    assert_eq!(*held, winner);
    let older = submit(&mut store, signed_roster(1));
    assert!(
        matches!(&older, RosterVerdict::Conflict { held } if **held == winner),
        "{older:?}"
    );
    assert_eq!(store.rejected(), Rejected::default());
    Ok(())
}

#[test]
fn a_roster_of_a_key_that_is_no_authority_is_refused_audited_and_not_stored() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));
    let forged = stranger()
        .sign(&validated(&roster_message_with_spoke(2)))
        .into_wire();
    let verdict = submit(&mut store, forged);
    assert!(
        matches!(
            verdict,
            RosterVerdict::Refused(RosterRejection::UnknownSigner { .. })
        ),
        "{verdict:?}"
    );
    assert_eq!(store.rejected().rosters, 1);
    assert_eq!(audit_rows(dir.path()), 1);
    let conn = Connection::open(db(dir.path()))?;
    let rosters: i64 = conn.query_row("SELECT count(*) FROM roster", [], |row| row.get(0))?;
    assert_eq!(rosters, 1);
    Ok(())
}

#[test]
fn a_malformed_envelope_is_refused_and_audited() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    let mut envelope = signed_roster(1);
    envelope.alg = 99;
    let verdict = submit(&mut store, envelope);
    assert!(
        matches!(
            verdict,
            RosterVerdict::Refused(RosterRejection::NotVerified { .. })
        ),
        "{verdict:?}"
    );
    assert_eq!(audit_rows(dir.path()), 1);
    Ok(())
}

/// Writes a roster row straight into the database, as someone with access to the file could.
fn forge_roster_row(dir: &std::path::Path, serial: u64, signed: &hopak_proto::wire::Signed) {
    let conn = Connection::open(db(dir)).unwrap();
    conn.execute(
        "INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
        rusqlite::params![
            mesh().as_bytes(),
            serial.to_be_bytes(),
            [serial.to_le_bytes(), [0; 8], [0; 8], [0; 8]].concat(),
            signed.key_id,
            i64::from(signed.alg),
            signed.sig,
            signed.payload
        ],
    )
    .unwrap();
}

#[test]
fn a_spoke_row_written_into_the_database_without_an_authority_signature_is_rejected_and_logged() -> TestResult
{
    // M1 exit criterion 4.
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    let genuine = signed_roster(1);
    submit(&mut store, genuine.clone());
    drop(store);

    // Roster 2 with a spoke: once with the signature of roster 1 pasted on, once signed by a stranger.
    let payload = hopak_proto::signed::encode_payload(&roster_message_with_spoke(2))?;
    let pasted = hopak_proto::wire::Signed {
        payload,
        ..genuine.clone()
    };
    forge_roster_row(dir.path(), 2, &pasted);
    let stranger_signed = stranger()
        .sign(&validated(&roster_message_with_spoke(3)))
        .into_wire();
    forge_roster_row(dir.path(), 3, &stranger_signed);

    let store = Store::open(db(dir.path()), now())?;
    let state = store.state().expect("the mesh is loaded");
    assert_eq!(state.serial(), Some(Serial::from(1)));
    assert_eq!(state.spokes().count(), 0);
    assert_eq!(store.rejected().rosters, 2);
    let snapshot = Snapshot::of(state);
    assert_eq!(snapshot.roster(), Some(&genuine));
    let conn = Connection::open(db(dir.path()))?;
    let reasons: Vec<(String, String)> = conn
        .prepare("SELECT origin, reason FROM audit ORDER BY id")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons[0].0.starts_with("database row roster/"), "{reasons:?}");
    assert!(
        reasons[0].1.starts_with("roster could not be verified"),
        "{reasons:?}"
    );
    assert!(
        reasons[1].1.contains("which is no authority known to this node"),
        "{reasons:?}"
    );
    // The next genuine roster still goes in on top of the one in force.
    let mut store = store;
    assert!(matches!(
        submit(&mut store, signed_roster(2)),
        RosterVerdict::Stored { .. }
    ));
    Ok(())
}

#[test]
fn of_two_stores_on_one_database_the_second_submission_of_a_serial_loses() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut first = initialised(dir.path());
    submit(&mut first, signed_roster(1));
    let mut second = Store::open(db(dir.path()), now())?;
    let winner = sign(&roster_message_with_spoke(2));
    assert!(matches!(
        submit(&mut first, winner.clone()),
        RosterVerdict::Stored { .. }
    ));
    // The second store still holds serial 1 in memory; the write lock and the generation show it the
    // database as it is.
    let verdict = submit(&mut second, signed_roster(2));
    let RosterVerdict::Conflict { held } = verdict else {
        panic!("the second submission of serial 2 must lose, got {verdict:?}");
    };
    assert_eq!(*held, winner);
    assert_eq!(
        second.state().and_then(hopak_trust::TrustState::serial),
        Some(Serial::from(2))
    );
    Ok(())
}

#[test]
fn of_many_racing_submissions_of_one_serial_exactly_one_is_stored() -> TestResult {
    const RACERS: usize = 6;
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));
    drop(store);
    let path = db(dir.path());
    let start = Arc::new(Barrier::new(RACERS));
    let racers: Vec<_> = (0..RACERS)
        .map(|index| {
            let path = path.clone();
            let start = Arc::clone(&start);
            let mut message = roster_message(2);
            message.writer = format!("racer {index}");
            let signed = sign(&message);
            std::thread::spawn(move || {
                let mut store = Store::open(&path, now()).expect("the database opens");
                start.wait();
                store
                    .submit_roster(signed.clone(), Origin::AdminSocket, now())
                    .map(|verdict| (verdict, signed))
            })
        })
        .collect();
    let mut stored = Vec::new();
    let mut lost = Vec::new();
    for racer in racers {
        match racer.join().expect("a racer does not panic")? {
            (RosterVerdict::Stored { .. }, signed) => stored.push(signed),
            (RosterVerdict::Conflict { held }, _) => lost.push(*held),
            (other, _) => panic!("{other:?}"),
        }
    }
    assert_eq!(stored.len(), 1, "exactly one submission wins");
    assert_eq!(lost.len(), RACERS - 1);
    assert!(
        lost.iter().all(|held| *held == stored[0]),
        "every loser is shown the winner"
    );
    let store = Store::open(&path, now())?;
    assert_eq!(Snapshot::of(store.state().unwrap()).roster(), Some(&stored[0]));
    Ok(())
}

#[test]
fn a_node_record_is_stored_and_an_older_one_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    let before = store.publish_record(signed_record(T0_SEQ), Origin::AgentSocket, now())?;
    assert!(
        matches!(before, RecordVerdict::Refused(RecordRejection::NoRoster)),
        "{before:?}"
    );
    submit(&mut store, signed_roster(1));
    let verdict = store.publish_record(signed_record(T0_SEQ), Origin::AgentSocket, now())?;
    assert!(
        matches!(verdict, RecordVerdict::Stored { seq, .. } if seq.get() == T0_SEQ),
        "{verdict:?}"
    );
    let again = store.publish_record(signed_record(T0_SEQ), Origin::AgentSocket, now())?;
    assert!(matches!(again, RecordVerdict::Held { .. }), "{again:?}");
    let older = store.publish_record(signed_record(T0_SEQ - 1), Origin::AgentSocket, now())?;
    assert!(
        matches!(older, RecordVerdict::Refused(RecordRejection::LowerSeq { .. })),
        "{older:?}"
    );
    let reopened = Store::open(db(dir.path()), now())?;
    let state = reopened.state().unwrap();
    assert_eq!(state.records().count(), 1);
    assert_eq!(reopened.rejected(), Rejected::default());
    Ok(())
}

/// The sequence number of the fixture record.
const T0_SEQ: u64 = common::T0;

#[test]
fn a_record_row_whose_payload_was_changed_in_the_database_is_rejected() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));
    store.publish_record(signed_record(T0_SEQ), Origin::AgentSocket, now())?;
    drop(store);
    let other = signed_record(T0_SEQ + 5);
    let conn = Connection::open(db(dir.path()))?;
    conn.execute("UPDATE record SET payload = ?1", [other.payload])?;
    drop(conn);
    let store = Store::open(db(dir.path()), now())?;
    assert_eq!(store.state().unwrap().records().count(), 0);
    assert_eq!(store.rejected().records, 1);
    assert_eq!(audit_rows(dir.path()), 1);
    Ok(())
}

#[test]
fn forged_rows_are_audited_once_across_restarts_unless_re_tampered() -> TestResult {
    // ISSUES #28: reopening a database that holds an already-audited forged envelope must not insert
    // duplicate audit rows on every start, while still rejecting the row and counting it.
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    let genuine = signed_roster(1);
    submit(&mut store, genuine);
    store.publish_record(signed_record(T0_SEQ), Origin::AgentSocket, now())?;
    drop(store);

    let forged_roster = stranger()
        .sign(&validated(&roster_message_with_spoke(2)))
        .into_wire();
    forge_roster_row(dir.path(), 2, &forged_roster);
    let tampered_record = signed_record(T0_SEQ + 9);
    {
        let conn = Connection::open(db(dir.path()))?;
        conn.execute("UPDATE record SET payload = ?1", [tampered_record.payload])?;
    }

    // First restart: audits both forged rows once.
    let first = Store::open(db(dir.path()), now())?;
    assert_eq!(first.state().unwrap().serial(), Some(Serial::from(1)));
    assert_eq!(first.state().unwrap().records().count(), 0);
    assert_eq!(first.forged_rows(), 2);
    assert_eq!(audit_rows(dir.path()), 2);
    drop(first);

    // Second and third restarts: still refuses and counts both, but appends no duplicate audit rows.
    for _ in 0..2 {
        let reopened = Store::open(db(dir.path()), now())?;
        assert_eq!(reopened.state().unwrap().serial(), Some(Serial::from(1)));
        assert_eq!(reopened.state().unwrap().records().count(), 0);
        assert_eq!(reopened.forged_rows(), 2);
        assert_eq!(audit_rows(dir.path()), 2);
    }

    // Modifying the forged row to a different forged envelope audits the new forgery once.
    let second_forgery = stranger()
        .sign(&validated(&roster_message_with_spoke(3)))
        .into_wire();
    {
        let conn = Connection::open(db(dir.path()))?;
        conn.execute(
            "UPDATE roster SET payload = ?1, sig = ?2 WHERE serial = ?3",
            rusqlite::params![second_forgery.payload, second_forgery.sig, 2_u64.to_be_bytes()],
        )?;
    }
    let after_change = Store::open(db(dir.path()), now())?;
    assert_eq!(after_change.forged_rows(), 2);
    assert_eq!(audit_rows(dir.path()), 3);
    drop(after_change);

    let after_again = Store::open(db(dir.path()), now())?;
    assert_eq!(after_again.forged_rows(), 2);
    assert_eq!(audit_rows(dir.path()), 3);
    Ok(())
}

#[test]
fn audit_table_growth_is_bounded_to_max_audit_rows() -> TestResult {
    // ISSUES #28: audit rows per mesh are capped at MAX_AUDIT_ROWS, evicting the oldest entries first.
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));

    // Seed MAX_AUDIT_ROWS rows in one transaction with deterministic ids 1..=MAX_AUDIT_ROWS.
    {
        let mut conn = Connection::open(db(dir.path()))?;
        let tx = conn.transaction()?;
        for id in 1..=hopak_coord::MAX_AUDIT_ROWS {
            tx.execute(
                "INSERT INTO audit (id, mesh_id, at, event, origin, kind, key_id, reason, object)
                 VALUES (?1, ?2, ?3, 'rejected', 'seed', 1, NULL, ?4, NULL)",
                rusqlite::params![
                    i64::try_from(id).unwrap(),
                    mesh().as_bytes(),
                    i64::try_from(common::T0).unwrap(),
                    format!("seed-{id}")
                ],
            )?;
        }
        tx.commit()?;
    }
    assert_eq!(
        audit_rows(dir.path()),
        i64::try_from(hopak_coord::MAX_AUDIT_ROWS).unwrap()
    );

    // Submit 5 refused rosters; each inserts one audit row and trims the oldest.
    for serial in 2..=6_u64 {
        let forged = stranger().sign(&validated(&roster_message(serial))).into_wire();
        assert!(matches!(
            submit(&mut store, forged),
            RosterVerdict::Refused(RosterRejection::UnknownSigner { .. })
        ));
    }

    assert_eq!(
        audit_rows(dir.path()),
        i64::try_from(hopak_coord::MAX_AUDIT_ROWS).unwrap()
    );
    let conn = Connection::open(db(dir.path()))?;
    let oldest_id: i64 = conn.query_row("SELECT min(id) FROM audit", [], |row| row.get(0))?;
    assert_eq!(oldest_id, 6, "oldest 5 seed rows must have been evicted");
    Ok(())
}

/// Schema 1 DDL (pre-`audited_hash`, pre-`audit_by_mesh_id`) for testing schema 1 -> 2 migration.
const SCHEMA_1_DDL: &str = "
PRAGMA journal_mode = WAL;
CREATE TABLE mesh (
    mesh_id BLOB PRIMARY KEY NOT NULL,
    anchor_kind INTEGER NOT NULL,
    anchor_key BLOB NOT NULL,
    pin_serial BLOB,
    pin_hash BLOB,
    generation INTEGER NOT NULL DEFAULT 0,
    roster_serial BLOB,
    roster_hash BLOB,
    created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE roster (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    serial BLOB NOT NULL,
    hash BLOB NOT NULL,
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, hash)
) STRICT;
CREATE INDEX roster_by_serial ON roster (mesh_id, serial);
CREATE TABLE record (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    node_id INTEGER NOT NULL,
    seq BLOB NOT NULL,
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, node_id)
) STRICT;
CREATE TABLE freshness (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, key_id)
) STRICT;
CREATE TABLE redemption (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    node_id INTEGER NOT NULL,
    redemption BLOB NOT NULL,
    record BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, node_id)
) STRICT;
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    mesh_id BLOB NOT NULL,
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    origin TEXT NOT NULL,
    kind INTEGER,
    key_id BLOB,
    reason TEXT NOT NULL,
    object BLOB
) STRICT;
PRAGMA user_version = 1;
";

#[test]
fn a_schema_1_database_is_copied_with_vacuum_into_and_migrated_to_schema_2() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = db(dir.path());
    let genuine = signed_roster(1);
    let forged = stranger()
        .sign(&validated(&roster_message_with_spoke(2)))
        .into_wire();
    {
        let conn = Connection::open(&path)?;
        conn.execute_batch(SCHEMA_1_DDL)?;
        conn.execute(
            "INSERT INTO mesh (mesh_id, anchor_kind, anchor_key, created_at) VALUES (?1, 1, ?2, ?3)",
            rusqlite::params![
                mesh().as_bytes(),
                authority().public_key().to_wire(),
                i64::try_from(common::T0).unwrap()
            ],
        )?;
        conn.execute(
            "INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            rusqlite::params![
                mesh().as_bytes(),
                1_u64.to_be_bytes(),
                [1_u8; 32],
                genuine.key_id,
                i64::from(genuine.alg),
                genuine.sig,
                genuine.payload
            ],
        )?;
        conn.execute(
            "INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            rusqlite::params![
                mesh().as_bytes(),
                2_u64.to_be_bytes(),
                [2_u8; 32],
                forged.key_id,
                i64::from(forged.alg),
                forged.sig,
                forged.payload
            ],
        )?;
    }

    let store = Store::open(&path, now())?;
    assert_eq!(store.state().unwrap().serial(), Some(Serial::from(1)));
    assert_eq!(store.forged_rows(), 1);
    assert_eq!(audit_rows(dir.path()), 1);
    drop(store);

    // Pre-migration VACUUM INTO backup exists at schema 1 and has explicit mode 0600 (CORE-13).
    let pre_mig = dir.path().join(format!("coord.db.schema1-{}.bak", now()));
    let copy = Connection::open(&pre_mig)?;
    let copy_ver: u32 = copy.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(copy_ver, 1);
    assert_eq!(std::fs::metadata(&pre_mig)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);

    // Reopening after migration does not duplicate the audit row.
    let reopened = Store::open(&path, now())?;
    assert_eq!(reopened.state().unwrap().serial(), Some(Serial::from(1)));
    assert_eq!(audit_rows(dir.path()), 1);
    Ok(())
}

#[test]
fn record_rate_limiter_and_single_tx_update_batching_prevent_write_amplification() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));

    // Burst of RECORD_RATE_BURST (8) rising-seq records for one NodeId succeeds at T0.
    for i in 0..u64::from(hopak_coord::RECORD_RATE_BURST) {
        let verdict = store.publish_record(signed_record(T0_SEQ + i), Origin::AgentSocket, now())?;
        assert!(
            matches!(verdict, RecordVerdict::Stored { .. }),
            "record #{i} within burst must be stored: {verdict:?}"
        );
    }
    // Idempotent re-delivery of the already-held record does NOT get rate-limited.
    let latest_seq = T0_SEQ + u64::from(hopak_coord::RECORD_RATE_BURST) - 1;
    let held = store.publish_record(signed_record(latest_seq), Origin::AgentSocket, now())?;
    assert!(matches!(held, RecordVerdict::Held { .. }), "{held:?}");

    // 9th distinct rising-seq record at the same timestamp is rate-limited.
    let limited = store.publish_record(signed_record(latest_seq + 1), Origin::AgentSocket, now())?;
    assert!(
        matches!(limited, RecordVerdict::RateLimited { retry_after_s, .. } if retry_after_s > 0),
        "expected RateLimited after burst exhaustion: {limited:?}"
    );

    // Advancing wall clock by RECORD_RATE_REFILL_SECS refills 1 token.
    let later = hopak_proto::WallTime::from(now().as_secs() + hopak_coord::RECORD_RATE_REFILL_SECS);
    let ok = store.publish_record(signed_record(latest_seq + 1), Origin::AgentSocket, later)?;
    assert!(matches!(ok, RecordVerdict::Stored { .. }), "{ok:?}");

    // A wire::Update carrying 20 rising-seq records runs in ONE transaction (1 generation bump)
    // and enforces the per-NodeId token bucket across the batch.
    let later_full = hopak_proto::WallTime::from(later.as_secs() + hopak_coord::RECORD_RATE_REFILL_SECS * 10);
    let conn = Connection::open(db(dir.path()))?;
    let gen_before: i64 = conn.query_row("SELECT generation FROM mesh", [], |r| r.get(0))?;
    let batch_start = latest_seq + 2;
    let update = hopak_proto::wire::Update {
        records: (0..20_u64).map(|i| signed_record(batch_start + i)).collect(),
        ..hopak_proto::wire::Update::default()
    };
    let outcome = store.apply_update(update, Origin::AgentSocket, None, later_full)?;
    let gen_after: i64 = conn.query_row("SELECT generation FROM mesh", [], |r| r.get(0))?;
    assert_eq!(
        gen_after - gen_before,
        1,
        "entire Update batch must commit in a single SQLite transaction (1 generation bump)"
    );
    assert_eq!(
        outcome.rate_limited,
        20 - hopak_coord::RECORD_RATE_BURST,
        "records past burst must be rate-limited within the batch"
    );
    Ok(())
}

#[test]
fn old_non_checkpoint_rosters_are_compacted_while_preserving_restore() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    let total = u64::try_from(hopak_coord::RECENT_ROSTER_TAIL).unwrap() + 20;
    for serial in 1..=total {
        submit(&mut store, signed_roster(serial));
    }
    drop(store);

    let conn = Connection::open(db(dir.path()))?;
    let rows: usize =
        usize::try_from(conn.query_row::<i64, _, _>("SELECT count(*) FROM roster", [], |r| r.get(0))?)
            .unwrap();
    assert!(
        rows <= hopak_coord::RECENT_ROSTER_TAIL + 2,
        "roster table must compact old non-checkpoint rows (got {rows}, cap tail {})",
        hopak_coord::RECENT_ROSTER_TAIL
    );
    drop(conn);

    // Reopening the compacted database restores cleanly to the latest serial with zero forged rows.
    let reopened = Store::open(db(dir.path()), now())?;
    assert_eq!(reopened.state().unwrap().serial(), Some(Serial::from(total)));
    assert_eq!(reopened.forged_rows(), 0);
    Ok(())
}

#[test]
fn store_rejects_future_skew_freshness_statements_on_publish_and_update() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = initialised(dir.path());
    submit(&mut store, signed_roster(1));
    let state = store.state().expect("initialised state");
    let roster = state.roster().expect("roster 1").object();
    let hash = hopak_trust::roster_hash(roster);
    let now_s = now().as_secs();
    let too_far = now_s + hopak_trust::MAX_FRESHNESS_FUTURE_SKEW_SECS + 10;

    let make_stmt = |time: u64| {
        let msg = hopak_proto::wire::FreshnessStmt {
            mesh_id: mesh().into(),
            serial: 1,
            roster_hash: hash.into(),
            time,
            crl_number: 0,
        };
        let payload = hopak_proto::signed::encode_payload(&msg).expect("encode");
        let stmt = hopak_proto::FreshnessStmt::from_payload(payload).expect("valid");
        common::hub_identity().sign(&stmt).into_wire()
    };

    let refused = store.publish_freshness(make_stmt(too_far), Origin::AgentSocket, now())?;
    assert!(
        matches!(
            refused,
            hopak_coord::FreshnessVerdict::Refused(hopak_trust::FreshnessRejection::FutureTime { .. })
        ),
        "publish_freshness must reject > now + 300s: {refused:?}"
    );

    let update = hopak_proto::wire::Update {
        freshness: vec![make_stmt(too_far)],
        ..hopak_proto::wire::Update::default()
    };
    let outcome = store.apply_update(update, Origin::AgentSocket, None, now())?;
    assert_eq!(
        outcome.refusals.len(),
        1,
        "apply_update must reject future-skew freshness statement"
    );

    // An in-bounds statement succeeds.
    let ok = store.publish_freshness(make_stmt(now_s + 60), Origin::AgentSocket, now())?;
    assert!(matches!(ok, hopak_coord::FreshnessVerdict::Stored), "{ok:?}");
    Ok(())
}
