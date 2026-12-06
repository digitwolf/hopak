//! Redemptions in the store and on the local sockets (DESIGN.md sections 3.4, 4.5 and 4.6): the first valid
//! one per invite, a repeat and a rival, the confirmation that stores the first record, the 24 hours, a void
//! one, rows that no longer verify, and the admin socket's `Enrol` for every redemption held.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::cell::Cell;
use std::time::Duration;

use common::{
    BOX, INVITE_CLOSES, Join, NEWBOX, T0, TestResult, anchor, box_record, credential, db, first_record,
    join_roster, mesh, newcomer_identity, node, now, redemption, rival_identity, signed_record,
};
use hopak_coord::session::{self, SessionLimits, Socket};
use hopak_coord::{
    EnrolVerdict, Origin, REDEMPTION_HOLD, RecordFate, RecordVerdict, RosterVerdict, ServiceError,
    Settlement, Store, StoreService,
};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use hopak_proto::{NodeId, WallTime};
use hopak_trust::EnrolRejection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(5);

fn at(secs: u64) -> WallTime {
    WallTime::from(secs)
}

/// A store with the join mesh: roster 1 with the invite, and the records of the hub and the box.
fn store(dir: &std::path::Path) -> Store {
    let mut store = Store::open(db(dir), now()).unwrap();
    store.init_mesh(mesh(), anchor(), now()).unwrap();
    let verdict = store.submit_roster(join_roster(1, Join::Invited), Origin::AdminSocket, now());
    assert!(matches!(verdict, Ok(RosterVerdict::Stored { .. })), "{verdict:?}");
    for record in [signed_record(T0), box_record(T0)] {
        store.publish_record(record, Origin::AgentSocket, now()).unwrap();
    }
    store
}

fn enrol(
    store: &mut Store,
    invite: NodeId,
    identity: &hopak_trust::IdentitySecretKey,
    at: WallTime,
) -> EnrolVerdict {
    let redemption = redemption(credential(), identity);
    store
        .enrol(invite, redemption, first_record(identity), at)
        .unwrap()
}

fn audit_rows(dir: &std::path::Path, event: &str) -> i64 {
    let conn = rusqlite::Connection::open(db(dir)).unwrap();
    conn.query_row("SELECT count(*) FROM audit WHERE event = ?1", [event], |row| {
        row.get(0)
    })
    .unwrap()
}

#[test]
fn the_first_valid_redemption_is_kept_and_a_repeat_is_answered_by_its_identity_key() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    let verdict = enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    assert!(
        matches!(verdict, EnrolVerdict::Stored { node } if node == common::node(NEWBOX)),
        "{verdict:?}"
    );
    let held = store.redemption(node(NEWBOX)).expect("the redemption is held");
    assert_eq!(
        held.redemption().object().identity_key(),
        newcomer_identity().public_key()
    );
    assert_eq!(held.stored_at(), now());

    // The same identity key again is acknowledged again, also after the invite lapsed.
    let again = enrol(
        &mut store,
        node(NEWBOX),
        newcomer_identity(),
        at(INVITE_CLOSES + 1),
    );
    assert!(matches!(again, EnrolVerdict::Held { .. }), "{again:?}");
    // Another identity key is refused, and the first stays.
    let rival = enrol(&mut store, node(NEWBOX), rival_identity(), now());
    assert!(matches!(rival, EnrolVerdict::Taken { .. }), "{rival:?}");
    let kept = store.redemption(node(NEWBOX)).unwrap();
    assert_eq!(
        kept.redemption().object().identity_key(),
        newcomer_identity().public_key()
    );
    assert_eq!(audit_rows(dir.path(), "redemption stored"), 1);
    let conn = rusqlite::Connection::open(db(dir.path()))?;
    let origin: String = conn.query_row(
        "SELECT origin FROM audit WHERE event = 'redemption stored'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        origin, "control stream of node 30",
        "the row names the stream's node"
    );
    drop(conn);

    // The redemption is read back, and verified again, when the store is opened.
    drop(store);
    let reopened = Store::open(db(dir.path()), now())?;
    let held = reopened
        .redemption(node(NEWBOX))
        .expect("the redemption is kept across a restart");
    assert_eq!(held.record().object().node_id(), node(NEWBOX));
    assert_eq!(reopened.rejected().enrolments, 0);
    Ok(())
}

#[test]
fn a_redemption_is_refused_when_the_invite_lapsed_or_names_another_invite_than_the_stream() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    let lapsed = enrol(&mut store, node(NEWBOX), newcomer_identity(), at(INVITE_CLOSES));
    assert!(
        matches!(lapsed, EnrolVerdict::Refused(EnrolRejection::InviteLapsed { .. })),
        "{lapsed:?}"
    );
    // A session of another node cannot store the redemption of invite 30.
    let other = enrol(&mut store, node(31), newcomer_identity(), now());
    assert!(matches!(other, EnrolVerdict::OtherInvite { .. }), "{other:?}");
    // A redemption signed by a key that is no invite's credential key.
    let forged = store.enrol(
        node(NEWBOX),
        redemption(common::other_credential(), newcomer_identity()),
        first_record(newcomer_identity()),
        now(),
    )?;
    assert!(
        matches!(
            forged,
            EnrolVerdict::Refused(EnrolRejection::UnknownInvite { .. })
        ),
        "{forged:?}"
    );
    // A first record signed by another key than the one the redemption presents.
    let mixed = store.enrol(
        node(NEWBOX),
        redemption(credential(), newcomer_identity()),
        first_record(rival_identity()),
        now(),
    )?;
    assert!(
        matches!(mixed, EnrolVerdict::Refused(EnrolRejection::Record { .. })),
        "{mixed:?}"
    );
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(store.rejected().enrolments, 4);
    // Refusals are logged and counted, not audited (ISSUES #28).
    assert_eq!(audit_rows(dir.path(), "rejected"), 0);
    Ok(())
}

#[test]
fn the_roster_that_confirms_a_redemption_stores_its_first_record_and_removes_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    assert_eq!(store.state().unwrap().record(node(NEWBOX)), None);

    let verdict = store.submit_roster(join_roster(2, Join::Confirmed), Origin::AdminSocket, now())?;
    assert!(matches!(verdict, RosterVerdict::Stored { .. }), "{verdict:?}");
    let record = store
        .state()
        .unwrap()
        .record(node(NEWBOX))
        .expect("the first record is the node's");
    assert_eq!(record.to_wire(), first_record(newcomer_identity()));
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption confirmed"), 1);

    drop(store);
    let reopened = Store::open(db(dir.path()), now())?;
    assert!(reopened.state().unwrap().record(node(NEWBOX)).is_some());
    assert_eq!(reopened.redemption(node(NEWBOX)), None);
    Ok(())
}

#[test]
fn confirming_roster_via_apply_update_writes_redemption_confirmed_audit_row() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    assert_eq!(store.state().unwrap().record(node(NEWBOX)), None);

    let outcome = store.apply_update(
        hopak_proto::wire::Update {
            roster_path: vec![join_roster(2, Join::Confirmed)],
            ..Default::default()
        },
        Origin::AdminSocket,
        None,
        now(),
    )?;
    assert!(outcome.refusals.is_empty(), "{outcome:?}");
    let record = store
        .state()
        .unwrap()
        .record(node(NEWBOX))
        .expect("the first record is stored on confirmation");
    assert_eq!(record.to_wire(), first_record(newcomer_identity()));
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption confirmed"), 1);
    Ok(())
}

#[test]
fn a_redemption_still_unconfirmed_after_24_hours_is_dropped() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    let drop_at = T0 + REDEMPTION_HOLD.as_secs();
    assert_eq!(store.next_drop(), Some(at(drop_at)));

    // A store just opened settles what it read back; nothing is decided yet.
    assert!(store.sweep(at(drop_at - 1))?.is_empty());
    assert!(!store.sweep_due(at(drop_at - 1)));
    assert!(store.redemption(node(NEWBOX)).is_some());

    assert!(store.sweep_due(at(drop_at)));
    let settled = store.sweep(at(drop_at))?;
    assert!(
        matches!(settled.as_slice(), [Settlement::Unconfirmed { node }] if *node == common::node(NEWBOX)),
        "{settled:?}"
    );
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption dropped"), 1);
    drop(store);
    assert_eq!(Store::open(db(dir.path()), now())?.redemption(node(NEWBOX)), None);
    Ok(())
}

#[test]
fn a_redemption_is_dropped_with_the_roster_that_withdraws_its_invite() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    store.submit_roster(join_roster(2, Join::Withdrawn), Origin::AdminSocket, now())?;
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(store.state().unwrap().record(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption dropped"), 1);
    Ok(())
}

/// The store of `dir` with a redemption held, the box's renewed record claiming the key the newcomer's
/// first record claims, and roster 2, which confirms the newcomer, stored.
fn confirmed_while_the_key_is_claimed(dir: &std::path::Path) -> Store {
    let mut store = store(dir);
    enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    let claim = common::record_of(BOX, common::newcomer_wg(), T0 + 1, common::box_identity());
    let verdict = store.publish_record(claim, Origin::AgentSocket, now()).unwrap();
    assert!(matches!(verdict, RecordVerdict::Stored { .. }), "{verdict:?}");
    let verdict = store
        .submit_roster(join_roster(2, Join::Confirmed), Origin::AdminSocket, now())
        .unwrap();
    assert!(matches!(verdict, RosterVerdict::Stored { .. }), "{verdict:?}");
    store
}

fn audit_reason(dir: &std::path::Path, event: &str) -> String {
    let conn = rusqlite::Connection::open(db(dir)).unwrap();
    conn.query_row(
        "SELECT reason FROM audit WHERE event = ?1 ORDER BY rowid LIMIT 1",
        [event],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn a_confirmed_redemption_whose_first_record_is_refused_waits_until_the_rules_take_the_record() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let mut store = confirmed_while_the_key_is_claimed(dir.path());
    // Kept: the new member has no record, so no peer on the hub, and cannot publish one of its own.
    let held = store.redemption(node(NEWBOX)).expect("the redemption waits");
    assert!(held.is_confirmed());
    assert_eq!(store.state().unwrap().record(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption confirmed"), 1);
    let reason = audit_reason(dir.path(), "redemption confirmed");
    assert!(reason.contains("refused") && reason.contains("kept"), "{reason}");

    // The clock never drops it: a sweep 24 hours later leaves it, and then the owner has nothing to sweep,
    // so it does not sweep in a loop.
    let late = at(T0 + REDEMPTION_HOLD.as_secs() + 1);
    assert_eq!(store.next_drop(), None);
    assert!(store.sweep(late)?.is_empty());
    assert!(store.redemption(node(NEWBOX)).is_some());
    assert!(!store.sweep_due(late));
    // A later roster tries the record again, and writes nothing while the rules refuse it.
    store.submit_roster(join_roster(3, Join::Confirmed), Origin::AdminSocket, now())?;
    assert!(store.redemption(node(NEWBOX)).is_some());
    assert_eq!(audit_rows(dir.path(), "redemption confirmed"), 1);

    // It is read back as it was kept, not as a row that fails to verify, though no roster held lists its
    // invite any more.
    drop(store);
    let mut store = Store::open(db(dir.path()), now())?;
    let held = store.redemption(node(NEWBOX)).expect("kept across a restart");
    assert!(held.is_confirmed());
    assert!(store.sweep(now())?.is_empty());
    assert_eq!(audit_rows(dir.path(), "rejected"), 0);
    assert_eq!(audit_rows(dir.path(), "redemption confirmed"), 1);

    // The box takes its own key back: the record changed, the owner's next sweep is due, and it stores the
    // newcomer's first record and removes the redemption.
    store.publish_record(box_record(T0 + 2), Origin::AgentSocket, now())?;
    assert!(store.sweep_due(now()));
    let settled = store.sweep(now())?;
    assert!(
        matches!(
            settled.as_slice(),
            [Settlement::Confirmed { node, record: RecordFate::Stored }] if *node == common::node(NEWBOX)
        ),
        "{settled:?}"
    );
    let record = store
        .state()
        .unwrap()
        .record(node(NEWBOX))
        .expect("the node's record");
    assert_eq!(record.to_wire(), first_record(newcomer_identity()));
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption confirmed"), 2);
    drop(store);
    let reopened = Store::open(db(dir.path()), now())?;
    assert_eq!(reopened.redemption(node(NEWBOX)), None);
    assert!(reopened.state().unwrap().record(node(NEWBOX)).is_some());
    Ok(())
}

#[test]
fn a_waiting_redemption_that_no_roster_confirms_any_more_is_left_to_the_clock_again() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = confirmed_while_the_key_is_claimed(dir.path());
    // Roster 3 lists the invite again instead of the member: pending once more, and the owner's clock
    // drops it at the end of its 24 hours.
    store.submit_roster(join_roster(3, Join::Invited), Origin::AdminSocket, now())?;
    let held = store.redemption(node(NEWBOX)).expect("pending again");
    assert!(!held.is_confirmed());
    let drop_at = at(T0 + REDEMPTION_HOLD.as_secs());
    assert_eq!(store.next_drop(), Some(drop_at));
    assert!(store.sweep_due(drop_at));
    let settled = store.sweep(drop_at)?;
    assert!(
        matches!(settled.as_slice(), [Settlement::Unconfirmed { .. }]),
        "{settled:?}"
    );
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption dropped"), 1);
    Ok(())
}

#[test]
fn a_waiting_redemption_is_dropped_with_the_roster_that_removes_its_member() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = confirmed_while_the_key_is_claimed(dir.path());
    assert!(store.redemption(node(NEWBOX)).is_some());
    let mut revoked = common::join_message(3, Join::Withdrawn);
    revoked.tombstones.push(u32::from(NEWBOX));
    let verdict = store.submit_roster(common::sign(&revoked), Origin::AdminSocket, now())?;
    assert!(matches!(verdict, RosterVerdict::Stored { .. }), "{verdict:?}");
    assert_eq!(store.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "redemption dropped"), 1);
    Ok(())
}

#[test]
fn a_stored_redemption_that_no_longer_verifies_is_audited_once_and_deleted() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut store = store(dir.path());
    enrol(&mut store, node(NEWBOX), newcomer_identity(), now());
    drop(store);
    // Someone with write access to the database swaps the first record for one signed by another key.
    let conn = rusqlite::Connection::open(db(dir.path()))?;
    let forged = hopak_proto::signed::encode(&first_record(rival_identity()))?;
    conn.execute("UPDATE redemption SET record = ?1", [forged])?;
    drop(conn);

    let reopened = Store::open(db(dir.path()), now())?;
    assert_eq!(reopened.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "rejected"), 1);
    drop(reopened);
    // The row is gone, so the next start audits nothing more.
    let again = Store::open(db(dir.path()), now())?;
    assert_eq!(again.redemption(node(NEWBOX)), None);
    assert_eq!(audit_rows(dir.path(), "rejected"), 1);
    Ok(())
}

// The service: the owner's timer, the agent socket and the admin socket.

thread_local! {
    /// The store's clock in the service tests: the owner and the sessions read it on the test's thread.
    static CLOCK: Cell<u64> = const { Cell::new(T0) };
}

fn clock() -> WallTime {
    WallTime::from(CLOCK.with(Cell::get))
}

/// A store service on the join mesh, with its owner task.
struct Rig {
    dir: tempfile::TempDir,
    service: StoreService,
    owner: JoinHandle<Result<Store, ServiceError>>,
    stop: watch::Sender<bool>,
}

impl Rig {
    fn new() -> Self {
        Self::with_store(store)
    }

    /// A rig on the store that `make` builds in its directory.
    fn with_store(make: fn(&std::path::Path) -> Store) -> Self {
        CLOCK.with(|clock| clock.set(T0));
        let dir = tempfile::tempdir().unwrap();
        let store = make(dir.path());
        let (service, owner) = StoreService::new(store, clock, WAIT);
        let owner = tokio::spawn(owner.run());
        let (stop, _) = watch::channel(false);
        Self {
            dir,
            service,
            owner,
            stop,
        }
    }

    fn connect(&self, socket: Socket) -> Client {
        let (client, server) = UnixStream::pair().unwrap();
        let limits = SessionLimits {
            idle: Duration::from_secs(600),
            write: WAIT,
        };
        tokio::spawn(session::serve(
            server,
            socket,
            self.service.clone(),
            self.stop.subscribe(),
            limits,
        ));
        Client {
            stream: client,
            decoder: FrameDecoder::new(),
            pending: Vec::new(),
        }
    }

    async fn close(self) -> Store {
        let Self {
            service, owner, stop, ..
        } = self;
        stop.send_replace(true);
        drop(service);
        owner.await.unwrap().unwrap()
    }
}

struct Client {
    stream: UnixStream,
    decoder: FrameDecoder,
    pending: Vec<Msg>,
}

impl Client {
    async fn send(&mut self, msg: Msg) {
        let mut frame = Vec::new();
        encode(&Envelope::from(msg), &mut frame).unwrap();
        self.stream.write_all(&frame).await.unwrap();
    }

    async fn expect(&mut self) -> Msg {
        loop {
            if !self.pending.is_empty() {
                return self.pending.remove(0);
            }
            let mut buffer = vec![0_u8; 64 * 1024];
            let read = tokio::time::timeout(WAIT, self.stream.read(&mut buffer))
                .await
                .expect("the server answers in time")
                .unwrap();
            assert_ne!(read, 0, "the stream is still open");
            let mut input = &buffer[..read];
            while let Some(frame) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push(decode_envelope(&frame).unwrap());
            }
        }
    }

    /// Sends a `Hello` with the heads of `snapshot`, so the first `Update` is empty, and reads both answers.
    async fn hello(&mut self, heads: wire::Heads) {
        self.send(Msg::Hello(wire::Hello {
            cap: 1,
            mesh_id: mesh().into(),
            heads: Some(heads),
            ..wire::Hello::default()
        }))
        .await;
        assert!(matches!(self.expect().await, Msg::Hello(_)));
        assert!(matches!(self.expect().await, Msg::Update(_)));
    }

    /// The next message, skipping updates.
    async fn next_but_updates(&mut self) -> Msg {
        loop {
            match self.expect().await {
                Msg::Update(_) => {}
                other => return other,
            }
        }
    }
}

fn enrol_message(identity: &hopak_trust::IdentitySecretKey) -> wire::Enrol {
    wire::Enrol {
        redemption: Some(redemption(credential(), identity)),
        record: Some(first_record(identity)),
    }
}

#[tokio::test]
async fn the_admin_socket_is_sent_every_redemption_held_and_each_one_stored_later() -> TestResult {
    let rig = Rig::new();
    let heads = rig.service.snapshot().heads();
    let mut early = rig.connect(Socket::Admin);
    early.hello(heads.clone()).await;
    let mut agent = rig.connect(Socket::Agent);
    agent.hello(heads.clone()).await;

    let verdict = rig
        .service
        .enrol(
            node(NEWBOX),
            redemption(credential(), newcomer_identity()),
            first_record(newcomer_identity()),
        )
        .await?;
    assert!(matches!(verdict, EnrolVerdict::Stored { .. }), "{verdict:?}");
    // The admin session subscribed before is sent the new one.
    assert_eq!(
        early.next_but_updates().await,
        Msg::Enrol(enrol_message(newcomer_identity()))
    );
    // A later one is sent the one held, after its hello.
    let mut late = rig.connect(Socket::Admin);
    late.hello(heads).await;
    assert_eq!(
        late.expect().await,
        Msg::Enrol(enrol_message(newcomer_identity()))
    );
    // The agent socket is never sent one: its next answer is the pong.
    agent.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(agent.next_but_updates().await, Msg::Pong(wire::Pong {}));
    // A repeat stores nothing new, so nothing more is sent.
    rig.service
        .enrol(
            node(NEWBOX),
            redemption(credential(), newcomer_identity()),
            first_record(newcomer_identity()),
        )
        .await?;
    early.send(Msg::Ping(wire::Ping {})).await;
    assert_eq!(early.next_but_updates().await, Msg::Pong(wire::Pong {}));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn the_first_record_of_a_confirmed_redemption_reaches_the_agent_like_any_record() -> TestResult {
    let rig = Rig::new();
    let mut agent = rig.connect(Socket::Agent);
    agent.hello(rig.service.snapshot().heads()).await;
    rig.service
        .enrol(
            node(NEWBOX),
            redemption(credential(), newcomer_identity()),
            first_record(newcomer_identity()),
        )
        .await?;
    let confirmed = rig
        .service
        .submit_roster(join_roster(2, Join::Confirmed), Origin::AdminSocket)
        .await?;
    assert!(matches!(confirmed, RosterVerdict::Stored { .. }), "{confirmed:?}");
    let Msg::Update(update) = agent.expect().await else {
        panic!("the agent is sent the change");
    };
    assert_eq!(update.roster_path, [join_roster(2, Join::Confirmed)]);
    assert_eq!(update.records, [first_record(newcomer_identity())]);
    let store = rig.close().await;
    assert_eq!(store.redemption(node(NEWBOX)), None);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_owner_drops_an_unconfirmed_redemption_once_its_24_hours_are_over() -> TestResult {
    let rig = Rig::new();
    let mut admin = rig.connect(Socket::Admin);
    admin.hello(rig.service.snapshot().heads()).await;
    rig.service
        .enrol(
            node(NEWBOX),
            redemption(credential(), newcomer_identity()),
            first_record(newcomer_identity()),
        )
        .await?;
    assert!(matches!(admin.next_but_updates().await, Msg::Enrol(_)));
    // The wall clock passes the 24 hours; the owner looks at it within its sweep interval.
    CLOCK.with(|clock| clock.set(T0 + REDEMPTION_HOLD.as_secs()));
    tokio::time::sleep(hopak_coord::SWEEP_INTERVAL + Duration::from_secs(1)).await;
    let store = rig.close().await;
    assert_eq!(store.redemption(node(NEWBOX)), None);
    Ok(())
}

#[tokio::test]
async fn a_sweep_that_fails_holds_up_no_request_and_the_owner_still_ends() -> TestResult {
    let rig = Rig::new();
    rig.service
        .enrol(
            node(NEWBOX),
            redemption(credential(), newcomer_identity()),
            first_record(newcomer_identity()),
        )
        .await?;
    // The table goes from under the coordinator, so dropping the lapsed redemption fails.
    rusqlite::Connection::open(db(rig.dir.path()))?.execute_batch("DROP TABLE redemption")?;
    CLOCK.with(|clock| clock.set(T0 + REDEMPTION_HOLD.as_secs()));
    for seq in [T0 + 1, T0 + 2] {
        let verdict = rig
            .service
            .publish_record(box_record(seq), Origin::AgentSocket)
            .await?;
        assert!(matches!(verdict, RecordVerdict::Stored { .. }), "{verdict:?}");
    }
    let store = rig.close().await;
    assert!(store.redemption(node(NEWBOX)).is_some(), "kept for the next try");
    Ok(())
}

#[tokio::test]
async fn a_waiting_first_record_reaches_the_agent_once_its_key_is_free_and_admin_sees_it_meanwhile()
-> TestResult {
    let rig = Rig::with_store(confirmed_while_the_key_is_claimed);
    let heads = rig.service.snapshot().heads();
    let mut admin = rig.connect(Socket::Admin);
    admin.hello(heads.clone()).await;
    // The admin socket is sent the redemption that waits, so the owner sees a member without a record.
    assert_eq!(
        admin.expect().await,
        Msg::Enrol(enrol_message(newcomer_identity()))
    );
    let mut agent = rig.connect(Socket::Agent);
    agent.hello(heads).await;

    // The box takes its own key back; the owner sweeps after the record, and the agent is sent the newcomer's
    // first record like any record.
    rig.service
        .publish_record(box_record(T0 + 2), Origin::AgentSocket)
        .await?;
    let mut records = Vec::new();
    while !records.contains(&first_record(newcomer_identity())) {
        let Msg::Update(update) = agent.expect().await else {
            panic!("the agent is sent updates only");
        };
        records.extend(update.records);
    }
    let store = rig.close().await;
    assert_eq!(store.redemption(node(NEWBOX)), None);
    Ok(())
}
