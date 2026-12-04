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
        ["audit", "freshness", "mesh", "record", "redemption", "roster"]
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
