//! Coordinator metrics integration tests (DESIGN.md section 15.5, ISSUES #80): store transaction
//! histograms and queue wait, active admin/agent/control sessions, stored roster serial and record gauges,
//! rejected and forged object counts, and Prometheus text rendering.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    BOX, Join, T0, TestResult, anchor, app, box_record, db, join_roster, mesh, now,
    roster_message_with_spoke, signed_record, signed_roster, stranger, validated,
};
use hopak_coord::control::{self, ControlContext, ControlLimits, Handshakes, Nonces, Presence};
use hopak_coord::metrics::{CoordMetrics, RejectedKind, SessionKind, StoreOp};
use hopak_coord::session::{self, SessionLimits, Socket};
use hopak_coord::{Origin, Store, StoreService};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_trust::HelloNonce;
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

const WAIT: Duration = Duration::from_secs(5);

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

async fn seed_store(service: &StoreService) -> TestResult {
    service.init(mesh(), anchor()).await?;
    service
        .submit_roster(join_roster(1, Join::Before), Origin::AdminSocket)
        .await?;
    service
        .publish_record(signed_record(T0), Origin::AgentSocket)
        .await?;
    service
        .publish_record(box_record(T0), Origin::AgentSocket)
        .await?;
    let forged = stranger()
        .sign(&validated(&roster_message_with_spoke(2)))
        .into_wire();
    let _verdict = service.submit_roster(forged, Origin::AdminSocket).await?;
    Ok(())
}

fn assert_prometheus_lines(prom: &str) {
    for expected in [
        "hopak_coordinator_store_tx_seconds_count{op=\"init\"} 1",
        "hopak_coordinator_store_tx_seconds_count{op=\"roster\"} 2",
        "hopak_coordinator_store_tx_seconds_count{op=\"record\"} 2",
        "hopak_coordinator_sessions_active{kind=\"admin\"} 1",
        "hopak_coordinator_sessions_active{kind=\"agent\"} 1",
        "hopak_coordinator_sessions_active{kind=\"control\"} 1",
        "hopak_coordinator_sessions_total{kind=\"admin\"} 1",
        "hopak_coordinator_sessions_total{kind=\"agent\"} 1",
        "hopak_coordinator_sessions_total{kind=\"control\"} 1",
        "hopak_coordinator_roster_serial 1",
        "hopak_coordinator_records 2",
        "hopak_coordinator_objects_rejected_total{kind=\"roster\"} 1",
    ] {
        assert!(
            prom.lines().any(|line| line == expected),
            "expected {expected:?} in:\n{prom}"
        );
    }
}

#[tokio::test]
async fn live_store_and_sessions_populate_metrics_and_prometheus_output() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = Store::open(db(dir.path()), now())?;
    let metrics = Arc::new(CoordMetrics::new());
    let (service, owner) = StoreService::new_with_metrics(store, now, WAIT, Arc::clone(&metrics));
    let owner_task = tokio::spawn(owner.run());
    seed_store(&service).await?;

    assert_eq!(metrics.roster_serial(), 1);
    assert_eq!(metrics.record_count(), 2);
    assert_eq!(metrics.tx_histogram(StoreOp::Init).count, 1);
    assert_eq!(metrics.tx_histogram(StoreOp::Roster).count, 2);
    assert_eq!(metrics.tx_histogram(StoreOp::Record).count, 2);
    assert_eq!(metrics.queue_wait_histogram().count, 5);
    assert!(metrics.snapshot_publishes() >= 4);
    assert_eq!(metrics.rejected(RejectedKind::Roster), 1);

    let (stop_tx, stop_rx) = watch::channel(false);
    let (admin_srv, mut admin_cli) = tokio::io::duplex(16 * 1024);
    let admin_task = tokio::spawn(session::serve(
        admin_srv,
        Socket::Admin,
        service.clone(),
        stop_rx.clone(),
        SessionLimits::default(),
    ));
    let (agent_srv, mut agent_cli) = tokio::io::duplex(16 * 1024);
    let agent_task = tokio::spawn(session::serve(
        agent_srv,
        Socket::Agent,
        service.clone(),
        stop_rx.clone(),
        SessionLimits::default(),
    ));
    let (ctrl_srv, mut ctrl_cli) = tokio::io::duplex(16 * 1024);
    let ctrl_ctx = ControlContext {
        store: service.clone(),
        nonces: Nonces::from_fn(|| HelloNonce::from_bytes([0x42; 32])),
        presence: Presence::new(),
        handshakes: Handshakes::new(),
        limits: ControlLimits::default(),
        stop: stop_rx.clone(),
    };
    let ctrl_task = tokio::spawn(control::serve(ctrl_srv, app(BOX), ctrl_ctx));

    let mut admin_dec = FrameDecoder::new();
    send_frame(&mut admin_cli, Msg::Ping(wire::Ping {})).await;
    assert_eq!(
        read_frame(&mut admin_cli, &mut admin_dec).await,
        Msg::Pong(wire::Pong {})
    );

    let mut agent_dec = FrameDecoder::new();
    send_frame(&mut agent_cli, Msg::Ping(wire::Ping {})).await;
    assert_eq!(
        read_frame(&mut agent_cli, &mut agent_dec).await,
        Msg::Pong(wire::Pong {})
    );

    let mut ctrl_dec = FrameDecoder::new();
    send_frame(
        &mut ctrl_cli,
        Msg::Hello(wire::Hello {
            cap: 1,
            mesh_id: mesh().into(),
            node_id: u32::from(BOX),
            heads: None,
            nonce_c: vec![0x11; 32],
        }),
    )
    .await;
    assert!(matches!(
        read_frame(&mut ctrl_cli, &mut ctrl_dec).await,
        Msg::Challenge(_)
    ));

    assert_eq!(metrics.active_sessions(SessionKind::Admin), 1);
    assert_eq!(metrics.active_sessions(SessionKind::Agent), 1);
    assert_eq!(metrics.active_sessions(SessionKind::Control), 1);
    assert_prometheus_lines(&metrics.render_prometheus());

    stop_tx.send_replace(true);
    drop((admin_cli, agent_cli, ctrl_cli, service));
    let _admin_end = admin_task.await??;
    let _agent_end = agent_task.await??;
    let _ctrl_end = ctrl_task.await??;
    let _store = owner_task.await??;

    for kind in SessionKind::ALL {
        assert_eq!(metrics.active_sessions(kind), 0);
        assert_eq!(metrics.sessions_total(kind), 1);
    }
    Ok(())
}

#[test]
fn forged_rows_in_database_are_reflected_in_coordinator_metrics() -> TestResult {
    let dir = tempfile::tempdir()?;
    {
        let mut store = Store::open(db(dir.path()), now())?;
        store.init_mesh(mesh(), anchor(), now())?;
        store.submit_roster(signed_roster(1), Origin::AdminSocket, now())?;
    }
    let forged = stranger()
        .sign(&validated(&roster_message_with_spoke(2)))
        .into_wire();
    {
        let conn = Connection::open(db(dir.path()))?;
        conn.execute(
            "INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            rusqlite::params![
                mesh().as_bytes(),
                2_u64.to_be_bytes(),
                [0xAA_u8; 32],
                forged.key_id,
                i64::from(forged.alg),
                forged.sig,
                forged.payload
            ],
        )?;
    }

    let store = Store::open(db(dir.path()), now())?;
    let metrics = CoordMetrics::new();
    metrics.update_store_state(&store);
    assert_eq!(metrics.roster_serial(), 1);
    assert_eq!(metrics.rejected(RejectedKind::Roster), 1);
    assert_eq!(metrics.rejected(RejectedKind::ForgedRow), 1);
    let prom = metrics.render_prometheus();
    assert!(
        prom.lines()
            .any(|line| line == "hopak_coordinator_objects_rejected_total{kind=\"forged_row\"} 1"),
        "{prom}"
    );
    Ok(())
}
