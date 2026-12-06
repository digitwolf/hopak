//! The TCP control stream on the session function, over `tokio::io::duplex` with made-up peer addresses
//! (DESIGN.md sections 4.2, 4.3 and 13.3): the member and the enrolment form end to end against the real
//! control client of `hopak-core`, the handshake's refusals, the end of a stream when the roster drops its
//! node, one stream per node, and the time-outs with paused time.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use common::{
    BOX, HUB_NODE, INVITE_CLOSES, Join, NEWBOX, T0, TestResult, anchor, app, box_identity, box_record,
    box_wg, credential, db, first_record, hub_identity, hub_wg, invite_wg, join_roster, mesh,
    newcomer_identity, node, now, pinned, redemption, rival_identity, sign, signed_record,
};
use hopak_coord::control::{
    self, ControlContext, ControlEnd, ControlLimits, ControlStats, Handshakes, Nonces, Presence,
};
use hopak_coord::{Origin, Refusal, ServiceError, SessionError, Store, StoreService};
use hopak_core::Mono;
use hopak_core::control::{
    AuthParams, ClientConfig, CloseReason, ControlClient, ControlIn, ControlOut, Form, NoticeKind, Phase,
    Stored,
};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use hopak_proto::{NoticeCode, WallTime};
use hopak_trust::{
    Anchor, Batch, ChannelBinding, CredentialSecretKey, HelloAuth, HelloNonce, IdentitySecretKey, Signed,
    TrustState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// How long a test waits for the other side before it fails.
const WAIT: Duration = Duration::from_secs(5);

/// The result of a session task.
type Served = JoinHandle<Result<(ControlEnd, ControlStats), SessionError>>;

/// The store's clock in most tests.
fn clock() -> WallTime {
    now()
}

/// The store's clock once the invite has lapsed.
fn late_clock() -> WallTime {
    WallTime::from(INVITE_CLOSES)
}

/// Nonces that differ for every session: a counter in the first byte, the rest fixed.
fn nonces() -> Nonces {
    let next = Arc::new(AtomicU8::new(1));
    Nonces::from_fn(move || HelloNonce::from_bytes([next.fetch_add(1, Ordering::Relaxed); 32]))
}

/// A store service on the join mesh and the context its control sessions share.
struct Rig {
    dir: tempfile::TempDir,
    service: StoreService,
    owner: JoinHandle<Result<Store, ServiceError>>,
    /// Lets a stalled owner run, so that it can end.
    release: Option<tokio::sync::oneshot::Sender<()>>,
    presence: Presence,
    handshakes: Handshakes,
    nonces: Nonces,
    stop: watch::Sender<bool>,
    limits: ControlLimits,
}

impl Rig {
    /// Rosters `rosters` stored in order, then the records of the hub and the box at `T0`.
    fn new(rosters: &[wire::Signed], clock: fn() -> WallTime) -> Self {
        Self::build(rosters, clock, false, false)
    }

    /// The rig of [`Self::new`] on a store that was closed after it took its rosters and opened again, so
    /// that what it serves comes from its rows, as after a restart.
    fn restarted(rosters: &[wire::Signed]) -> Self {
        Self::build(rosters, clock, true, false)
    }

    /// The rig of most tests whose store owner takes no request until the rig closes: every request waits
    /// for the one-second time-out of its service. The handshake asks the store nothing.
    fn stalled() -> Self {
        Self::build(&[join_roster(1, Join::Invited)], clock, false, true)
    }

    fn build(rosters: &[wire::Signed], clock: fn() -> WallTime, restart: bool, stall: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(db(dir.path()), now()).unwrap();
        store.init_mesh(mesh(), anchor(), now()).unwrap();
        for roster in rosters {
            store
                .submit_roster(roster.clone(), Origin::AdminSocket, now())
                .unwrap();
        }
        for record in [signed_record(T0), box_record(T0)] {
            store.publish_record(record, Origin::AgentSocket, now()).unwrap();
        }
        if restart {
            drop(store);
            store = Store::open(db(dir.path()), now()).unwrap();
        }
        let timeout = if stall { Duration::from_secs(1) } else { WAIT };
        let (service, owner) = StoreService::new(store, clock, timeout);
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let owner = tokio::spawn(async move {
            if stall {
                drop(released.await);
            }
            owner.run().await
        });
        let (stop, _) = watch::channel(false);
        Self {
            dir,
            service,
            owner,
            release: stall.then_some(release),
            presence: Presence::new(),
            handshakes: Handshakes::new(),
            nonces: nonces(),
            stop,
            limits: ControlLimits::default(),
        }
    }

    /// The rig of most tests: roster 1 with the invite.
    fn invited() -> Self {
        Self::new(&[join_roster(1, Join::Invited)], clock)
    }

    fn context(&self) -> ControlContext {
        ControlContext {
            store: self.service.clone(),
            nonces: self.nonces.clone(),
            presence: self.presence.clone(),
            handshakes: self.handshakes.clone(),
            limits: self.limits,
            stop: self.stop.subscribe(),
        }
    }

    /// A control session from `peer`, and the client's end of its stream.
    fn open(&self, peer: SocketAddr) -> (DuplexStream, Served) {
        self.open_with(peer, 256 * 1024)
    }

    fn open_with(&self, peer: SocketAddr, capacity: usize) -> (DuplexStream, Served) {
        let (client, server) = tokio::io::duplex(capacity);
        let session = tokio::spawn(control::serve(server, peer, self.context()));
        (client, session)
    }

    async fn close(self) -> Store {
        let Self {
            service,
            owner,
            stop,
            release,
            ..
        } = self;
        stop.send_replace(true);
        drop(service);
        if let Some(release) = release {
            // The owner waits for this, so it is there to hear it.
            let _ignored = release.send(());
        }
        owner.await.unwrap().unwrap()
    }

    /// How many audit rows of `event` the database holds.
    fn audit_rows(&self, event: &str) -> i64 {
        let conn = rusqlite::Connection::open(db(self.dir.path())).unwrap();
        conn.query_row("SELECT count(*) FROM audit WHERE event = ?1", [event], |row| {
            row.get(0)
        })
        .unwrap()
    }
}

/// The key a client signs its hello with.
#[derive(Clone, Copy)]
enum Key {
    Identity(&'static IdentitySecretKey),
    Credential(&'static CredentialSecretKey),
}

/// The real control client of `hopak-core`, driven as the agent drives it: every output executed in order,
/// the hello signed, what arrives applied to its state.
struct Peer {
    client: ControlClient,
    state: TrustState,
    io: DuplexStream,
    key: Key,
    started: Instant,
    /// Every output but `Send`, `SignHello`, `Received` and `Closed`, in order.
    events: Vec<ControlOut>,
    /// Every batch that arrived.
    batches: Vec<Batch>,
    closed: Option<CloseReason>,
}

impl Peer {
    async fn new(config: ClientConfig, state: TrustState, key: Key, io: DuplexStream, nonce: u8) -> Self {
        let started = Instant::now();
        let (client, out) =
            ControlClient::new(config, HelloNonce::from_bytes([nonce; 32]), Mono::ZERO, &state);
        let mut peer = Self {
            client,
            state,
            io,
            key,
            started,
            events: Vec::new(),
            batches: Vec::new(),
            closed: None,
        };
        peer.execute(out).await;
        peer
    }

    /// The box, as a member, with this state.
    async fn member(rig: &Rig, state: TrustState) -> (Self, Served) {
        let (io, session) = rig.open(app(BOX));
        let config = ClientConfig {
            mesh: mesh(),
            node: node(BOX),
            cap: 1,
            form: Form::Member(AuthParams {
                coordinator: node(HUB_NODE),
                binding: ChannelBinding::from_wg_keys(&hub_wg(), &box_wg()),
                signer: box_identity().public_key(),
            }),
        };
        (
            Self::new(config, state, Key::Identity(box_identity()), io, 0xB0).await,
            session,
        )
    }

    /// The hub, as a member, with this state.
    async fn hub(rig: &Rig, state: TrustState) -> (Self, Served) {
        let (io, session) = rig.open(app(HUB_NODE));
        let config = ClientConfig {
            mesh: mesh(),
            node: node(HUB_NODE),
            cap: 1,
            form: Form::Member(AuthParams {
                coordinator: node(HUB_NODE),
                binding: ChannelBinding::from_wg_keys(&hub_wg(), &hub_wg()),
                signer: hub_identity().public_key(),
            }),
        };
        (
            Self::new(config, state, Key::Identity(hub_identity()), io, 0xA0).await,
            session,
        )
    }

    /// The newcomer, on its enrolment stream, with this state.
    async fn newcomer(rig: &Rig, state: TrustState) -> (Self, Served) {
        let (io, session) = rig.open(app(NEWBOX));
        let config = ClientConfig {
            mesh: mesh(),
            node: node(NEWBOX),
            cap: 1,
            form: Form::Enrolment(AuthParams {
                coordinator: node(HUB_NODE),
                binding: ChannelBinding::from_wg_keys(&hub_wg(), &invite_wg()),
                signer: credential().public_key(),
            }),
        };
        (
            Self::new(config, state, Key::Credential(credential()), io, 0xE0).await,
            session,
        )
    }

    fn now(&self) -> Mono {
        let millis = u64::try_from(self.started.elapsed().as_millis()).unwrap();
        Mono::from_millis(millis)
    }

    /// Executes the outputs of a step, and those of the steps they lead to.
    async fn execute(&mut self, out: Vec<ControlOut>) {
        let mut queue: VecDeque<ControlOut> = out.into();
        while let Some(output) = queue.pop_front() {
            match output {
                ControlOut::Send(bytes) => {
                    // A server that closed the stream no longer reads; the client hears of it at its
                    // next read.
                    let _ignored = self.io.write_all(&bytes).await;
                }
                ControlOut::SignHello(hello) => {
                    let signature = match self.key {
                        Key::Identity(key) => key.sign_hello(mesh(), &hello),
                        Key::Credential(key) => key.sign_hello(mesh(), &hello),
                    };
                    queue.extend(self.client.authenticate(signature, &self.state).unwrap());
                }
                ControlOut::Received(batch) => {
                    self.batches.push(batch.clone());
                    let report = self.state.apply_batch(batch);
                    assert_eq!(report.refused(), 0, "the server sends what verifies: {report:?}");
                    let now = self.now();
                    queue.extend(self.client.step(now, ControlIn::StateChanged, &self.state));
                }
                ControlOut::Closed(reason) => self.closed = Some(reason),
                other => self.events.push(other),
            }
        }
    }

    /// Reads and steps until `done` holds, the stream ends, or the test's patience does.
    async fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        let mut buffer = vec![0_u8; 64 * 1024];
        while !done(self) && self.closed.is_none() {
            let read = tokio::time::timeout(WAIT, self.io.read(&mut buffer))
                .await
                .expect("the server answers in time")
                .unwrap();
            let now = self.now();
            let out = if read == 0 {
                self.client.step(now, ControlIn::Ended, &self.state)
            } else {
                self.client
                    .step(now, ControlIn::Received(&buffer[..read]), &self.state)
            };
            self.execute(out).await;
        }
    }

    fn established(&self) -> bool {
        self.client.phase() == Phase::Established
    }

    fn has(&self, wanted: impl Fn(&ControlOut) -> bool) -> bool {
        self.events.iter().any(wanted)
    }

    /// Writes a frame on the stream past the client, as a broken or hostile client would.
    async fn write_raw(&mut self, msg: Msg) {
        self.io.write_all(&framed(msg)).await.unwrap();
    }
}

fn framed(msg: Msg) -> Vec<u8> {
    let mut frame = Vec::new();
    encode(&Envelope::from(msg), &mut frame).unwrap();
    frame
}

/// A state of the mesh: the rosters, then the records, as a node that holds them.
fn state_with(rosters: &[wire::Signed], records: &[wire::Signed]) -> TrustState {
    let mut state = TrustState::new(mesh(), anchor());
    let report = state.apply_batch(Batch {
        rosters: rosters.to_vec(),
        records: records.to_vec(),
        freshness: Vec::new(),
        crls: Vec::new(),
    });
    assert_eq!(report.refused(), 0, "{report:?}");
    state
}

#[tokio::test]
async fn a_member_stream_is_answered_with_an_update_even_when_it_lacks_nothing() -> TestResult {
    let rig = Rig::invited();
    let state = state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0)],
    );
    let (mut peer, _) = Peer::member(&rig, state).await;
    peer.run_until(Peer::established).await;
    assert!(peer.established(), "{:?}", peer.closed);
    assert_eq!(peer.batches, [], "the box lacked nothing");
    // The first update carried the presence list, with the box in it.
    assert!(peer.has(|event| matches!(event, ControlOut::Presence(online) if *online == [node(BOX)])));
    assert!(peer.has(|event| matches!(event, ControlOut::ServerTime(time) if *time == now())));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_member_stream_reconciles_both_ways_and_is_pushed_every_change() -> TestResult {
    let rig = Rig::invited();
    // The box holds a newer record of its own and lacks the hub's.
    let state = state_with(&[join_roster(1, Join::Invited)], &[box_record(T0 + 5)]);
    let (mut peer, _) = Peer::member(&rig, state).await;
    peer.run_until(|peer| peer.has(|event| matches!(event, ControlOut::Ack(_))))
        .await;
    let box_acked = |event: &ControlOut| {
        let ControlOut::Ack(Stored::Record { node, .. }) = event else {
            return false;
        };
        *node == common::node(BOX)
    };
    assert!(peer.has(box_acked), "{:?}", peer.events);
    assert_eq!(peer.batches.len(), 1);
    assert_eq!(peer.batches[0].records, [signed_record(T0)]);
    // The owner publishes the snapshot before it sends the verdict, so once the Ack is in, it serves it.
    let snapshot = rig.service.snapshot();
    let held = snapshot.state().unwrap().record(node(BOX)).unwrap();
    assert_eq!(
        held.object().seq().get(),
        T0 + 5,
        "the server took the box's record"
    );

    // A roster submitted elsewhere is pushed to the stream.
    let roster = join_roster(2, Join::Invited);
    rig.service
        .submit_roster(roster.clone(), Origin::AdminSocket)
        .await?;
    peer.run_until(|peer| peer.batches.iter().any(|batch| batch.rosters.contains(&roster)))
        .await;
    assert_eq!(peer.state.serial().map(u64::from), Some(2));
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_member_is_told_who_else_holds_a_stream() -> TestResult {
    let rig = Rig::invited();
    let state = state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0)],
    );
    let (mut peer, _) = Peer::member(&rig, state.clone()).await;
    peer.run_until(Peer::established).await;

    // The hub opens a stream of its own.
    let (io, hub_session) = rig.open(app(HUB_NODE));
    let config = ClientConfig {
        mesh: mesh(),
        node: node(HUB_NODE),
        cap: 1,
        form: Form::Member(AuthParams {
            coordinator: node(HUB_NODE),
            binding: ChannelBinding::from_wg_keys(&hub_wg(), &hub_wg()),
            signer: hub_identity().public_key(),
        }),
    };
    let mut hub = Peer::new(config, state, Key::Identity(hub_identity()), io, 0xA0).await;
    hub.run_until(Peer::established).await;
    let both = [node(HUB_NODE), node(BOX)];
    peer.run_until(|peer| peer.has(|event| matches!(event, ControlOut::Presence(online) if *online == both)))
        .await;
    assert_eq!(rig.presence.online(), both);

    // The hub leaves; the box hears that it did.
    drop(hub);
    assert_eq!(hub_session.await??.0, ControlEnd::Closed);
    peer.events.clear();
    peer.run_until(|peer| {
        peer.has(|event| matches!(event, ControlOut::Presence(online) if *online == [node(BOX)]))
    })
    .await;
    assert_eq!(rig.presence.online(), [node(BOX)]);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_member_stream_ends_when_the_roster_in_force_no_longer_lists_the_member() -> TestResult {
    let rig = Rig::invited();
    let state = state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0)],
    );
    let (mut peer, session) = Peer::member(&rig, state).await;
    peer.run_until(Peer::established).await;
    let mut without = common::join_message(2, Join::Invited);
    without.members.retain(|member| member.node_id != u32::from(BOX));
    rig.service
        .submit_roster(sign(&without), Origin::AdminSocket)
        .await?;
    assert_eq!(session.await??.0, ControlEnd::Unlisted);
    peer.run_until(|_| false).await;
    assert!(
        peer.has(|event| matches!(event, ControlOut::Notice(notice) if notice.kind == NoticeKind::Refused))
    );
    assert!(
        matches!(peer.closed, Some(CloseReason::Ended { .. })),
        "{:?}",
        peer.closed
    );
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_second_stream_of_a_node_replaces_the_first() -> TestResult {
    let rig = Rig::invited();
    let state = state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0)],
    );
    let (mut first, first_session) = Peer::member(&rig, state.clone()).await;
    first.run_until(Peer::established).await;
    let (mut second, _) = Peer::member(&rig, state).await;
    second.run_until(Peer::established).await;
    assert_eq!(first_session.await??.0, ControlEnd::Replaced);
    assert_eq!(
        rig.presence.online(),
        [node(BOX)],
        "the second stream still counts"
    );
    rig.close().await;
    Ok(())
}

/// Rosters 1 to 3 of the newcomer tests, and the anchor of the newcomer's token, which pins roster 2.
///
/// Roster 1 invites another newcomer, so the history the store keeps starts there; 2 brings this one's
/// invite; 3 changes something else and keeps both.
fn invite_path() -> ([wire::Roster; 3], Anchor) {
    let mut first = common::join_message(1, Join::Before);
    first.invites.push(common::second_invite_entry());
    let mut second = common::join_message(2, Join::Invited);
    second.invites.push(common::second_invite_entry());
    let mut third = second.clone();
    third.serial = 3;
    third.members[1].tags = vec!["storage".into()];
    let pin = Anchor::PinnedRoster {
        signer: common::authority().public_key(),
        serial: hopak_proto::Serial::from(2),
        hash: hopak_trust::roster_hash(&common::validated(&second)),
    };
    ([first, second, third], pin)
}

#[tokio::test]
async fn a_coordinator_that_restarted_sends_a_newcomer_the_same_path() -> TestResult {
    let (messages, pin) = invite_path();
    let rosters = messages.each_ref().map(sign);
    let rig = Rig::restarted(&rosters);
    let (mut peer, _) = Peer::newcomer(&rig, TrustState::new(mesh(), pin)).await;
    peer.run_until(Peer::established).await;
    assert!(peer.established(), "{:?}", peer.closed);
    let sent: Vec<_> = peer
        .batches
        .iter()
        .flat_map(|batch| batch.rosters.clone())
        .collect();
    assert_eq!(sent, rosters[1..], "the history read back from the rows");
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_newcomer_is_sent_the_rosters_from_the_one_its_token_pins_and_nothing_else() -> TestResult {
    let (messages, pin) = invite_path();
    let [_, _, third] = messages.clone();
    let rosters = messages.each_ref().map(sign);
    let rig = Rig::new(&rosters, clock);
    let empty = TrustState::new(mesh(), pin);
    let (mut peer, session) = Peer::newcomer(&rig, empty).await;
    peer.run_until(Peer::established).await;
    assert!(peer.established(), "{:?}", peer.closed);
    let rosters_sent: Vec<_> = peer
        .batches
        .iter()
        .flat_map(|batch| batch.rosters.clone())
        .collect();
    assert_eq!(
        rosters_sent,
        rosters[1..],
        "the path from the pinned roster on, not the one before"
    );
    assert_eq!(peer.state.serial().map(u64::from), Some(3));

    // The Enrol is acknowledged once the store holds the redemption.
    let enrol = peer.client.enrol(
        Signed::from_wire(redemption(credential(), newcomer_identity()))?,
        Signed::from_wire(first_record(newcomer_identity()))?,
    )?;
    peer.execute(enrol).await;
    peer.run_until(|peer| peer.has(|event| matches!(event, ControlOut::Ack(Stored::Nothing))))
        .await;
    assert!(
        peer.has(|event| matches!(event, ControlOut::Ack(Stored::Nothing))),
        "{:?}",
        peer.events
    );

    // What an enrolment stream sends beside Enrol, Ping and Pong is skipped and stored nowhere, however
    // valid it is.
    let mut later = third.clone();
    later.serial = 4;
    let fourth = sign(&later);
    let newer = box_record(T0 + 9);
    peer.write_raw(Msg::SubmitRoster(wire::SubmitRoster {
        roster: Some(fourth.clone()),
    }))
    .await;
    peer.write_raw(Msg::PublishRecord(wire::PublishRecord {
        record: Some(newer.clone()),
    }))
    .await;
    peer.write_raw(Msg::Update(wire::Update {
        roster_path: vec![fourth.clone()],
        records: vec![newer],
        ..wire::Update::default()
    }))
    .await;
    // A roster stored elsewhere reaches the newcomer; records never do.
    rig.service.submit_roster(fourth, Origin::AdminSocket).await?;
    peer.run_until(|peer| peer.state.serial().map(u64::from) == Some(4))
        .await;
    let snapshot = rig.service.snapshot();
    let box_seq = snapshot
        .state()
        .unwrap()
        .record(node(BOX))
        .unwrap()
        .object()
        .seq()
        .get();
    assert_eq!(box_seq, T0, "nothing the newcomer sent was stored");
    assert_eq!(
        peer.client.stats().dropped,
        0,
        "the server sent no record, statement or presence list"
    );
    assert!(
        peer.batches
            .iter()
            .all(|batch| batch.records.is_empty() && batch.freshness.is_empty())
    );
    drop(peer);
    let (_, stats) = session.await??;
    assert_eq!(stats.skipped, 3);
    // The Ack came once the store held the redemption, and the store holds it with the newcomer's key.
    let store = rig.close().await;
    let held = store
        .redemption(node(NEWBOX))
        .expect("the acknowledged redemption is stored");
    assert_eq!(
        held.redemption().object().identity_key(),
        newcomer_identity().public_key()
    );
    assert_eq!(held.record().to_wire(), first_record(newcomer_identity()));
    Ok(())
}

#[tokio::test]
async fn a_repeated_enrol_is_acknowledged_again_and_another_identity_is_refused() -> TestResult {
    let rig = Rig::invited();
    let pin = || TrustState::new(mesh(), pinned(1, Join::Invited));
    for identity in [newcomer_identity(), newcomer_identity(), rival_identity()] {
        let (mut peer, _) = Peer::newcomer(&rig, pin()).await;
        peer.run_until(Peer::established).await;
        let enrol = peer.client.enrol(
            Signed::from_wire(redemption(credential(), identity))?,
            Signed::from_wire(first_record(identity))?,
        )?;
        peer.execute(enrol).await;
        peer.run_until(|peer| peer.has(|event| matches!(event, ControlOut::Ack(_) | ControlOut::Notice(_))))
            .await;
        let acked = peer.has(|event| matches!(event, ControlOut::Ack(Stored::Nothing)));
        assert_eq!(
            acked,
            identity.public_key() == newcomer_identity().public_key(),
            "{:?}",
            peer.events
        );
    }
    let store = rig.close().await;
    let held = store.redemption(node(NEWBOX)).unwrap();
    assert_eq!(
        held.redemption().object().identity_key(),
        newcomer_identity().public_key()
    );
    Ok(())
}

#[tokio::test]
async fn a_newcomer_is_not_told_which_nodes_record_holds_a_key_its_first_record_claims() -> TestResult {
    let rig = Rig::invited();
    let (mut peer, _) = Peer::newcomer(&rig, TrustState::new(mesh(), pinned(1, Join::Invited))).await;
    peer.run_until(Peer::established).await;
    // The first record claims the box's mesh key, which the box's record holds.
    let claim = common::record_of(NEWBOX, box_wg(), T0, newcomer_identity());
    let enrol = peer.client.enrol(
        Signed::from_wire(redemption(credential(), newcomer_identity()))?,
        Signed::from_wire(claim)?,
    )?;
    peer.execute(enrol).await;
    peer.run_until(|peer| peer.has(|event| matches!(event, ControlOut::Notice(_))))
        .await;
    let text = peer
        .events
        .iter()
        .find_map(|event| match event {
            ControlOut::Notice(notice) => Some(notice.text.clone()),
            _ => None,
        })
        .expect("the Enrol is refused with a notice");
    // Not "…, which the record of node 3 holds": the holder is record data.
    assert_eq!(
        text,
        "the first record of node 30 claims a WireGuard key that is held"
    );
    assert!(rig.close().await.redemption(node(NEWBOX)).is_none());
    Ok(())
}

#[tokio::test]
async fn an_enrolment_stream_ends_with_the_roster_that_confirms_the_newcomer() -> TestResult {
    let rig = Rig::invited();
    let (mut peer, session) = Peer::newcomer(&rig, TrustState::new(mesh(), pinned(1, Join::Invited))).await;
    peer.run_until(Peer::established).await;
    rig.service
        .submit_roster(join_roster(2, Join::Confirmed), Origin::AdminSocket)
        .await?;
    assert_eq!(session.await??.0, ControlEnd::Unlisted);
    peer.run_until(|_| false).await;
    // The roster that confirmed it did not reach it over the invite's stream (decision-log row 103).
    assert_eq!(peer.state.serial().map(u64::from), Some(1));
    rig.close().await;
    Ok(())
}

// The handshake, written by hand.

/// The client's end of a stream, written frame by frame.
struct Raw {
    io: DuplexStream,
    decoder: FrameDecoder,
    pending: VecDeque<Msg>,
}

impl Raw {
    fn new(io: DuplexStream) -> Self {
        Self {
            io,
            decoder: FrameDecoder::new(),
            pending: VecDeque::new(),
        }
    }

    async fn send(&mut self, msg: Msg) {
        self.io.write_all(&framed(msg)).await.unwrap();
    }

    /// The next message, or `None` when the stream ends.
    async fn next(&mut self) -> Option<Msg> {
        loop {
            if let Some(msg) = self.pending.pop_front() {
                return Some(msg);
            }
            let mut buffer = vec![0_u8; 64 * 1024];
            let read = tokio::time::timeout(WAIT, self.io.read(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            if read == 0 {
                return None;
            }
            let mut input = &buffer[..read];
            while let Some(frame) = self.decoder.next_frame(&mut input).unwrap() {
                self.pending.push_back(decode_envelope(&frame).unwrap());
            }
        }
    }

    /// Sends a `Hello` for `node` with this nonce and returns the `Challenge`.
    async fn hello(&mut self, node: u16, nonce_c: [u8; 32]) -> Msg {
        self.send(hello_from(node, nonce_c)).await;
        self.next().await.expect("an answer")
    }
}

fn hello_from(node: u16, nonce_c: [u8; 32]) -> Msg {
    Msg::Hello(wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        node_id: u32::from(node),
        heads: None,
        nonce_c: nonce_c.to_vec(),
    })
}

/// The `Auth` of the box for this challenge, signed by `key`.
fn box_auth(challenge: &Msg, nonce_c: [u8; 32], key: &IdentitySecretKey) -> Msg {
    let Msg::Challenge(challenge) = challenge else {
        panic!("a challenge, not {challenge:?}");
    };
    let hello = HelloAuth {
        coordinator: node(HUB_NODE),
        client: node(BOX),
        nonce_s: HelloNonce::try_from(challenge.nonce_s.as_slice()).unwrap(),
        nonce_c: HelloNonce::from_bytes(nonce_c),
        binding: ChannelBinding::from_wg_keys(&hub_wg(), &box_wg()),
    };
    Msg::Auth(wire::Auth {
        sig: key.sign_hello(mesh(), &hello).to_wire(),
    })
}

/// Runs one handshake that the server refuses, and returns the refusal and the notice's text.
async fn refused(rig: &Rig, peer: SocketAddr, hello: Msg) -> (Refusal, String) {
    let (io, session) = rig.open(peer);
    let mut raw = Raw::new(io);
    raw.send(hello).await;
    let Some(Msg::Notice(notice)) = raw.next().await else {
        panic!("a refused hello is answered with a notice");
    };
    assert_eq!(notice.code, 0);
    assert_eq!(raw.next().await, None, "and the stream is closed");
    let (end, _) = session.await.unwrap().unwrap();
    let ControlEnd::Refused(refusal) = end else {
        panic!("refused, not {end:?}");
    };
    (refusal, notice.text)
}

#[tokio::test]
async fn a_hello_is_refused_for_another_mesh_a_wrong_source_or_an_unknown_node() -> TestResult {
    let rig = Rig::invited();
    let mut other_mesh = hello_from(BOX, [1; 32]);
    if let Msg::Hello(hello) = &mut other_mesh {
        hello.mesh_id = vec![0x11; 32];
    }
    assert_eq!(refused(&rig, app(BOX), other_mesh).await.0, Refusal::OtherMesh);

    // The source must be the app address of the node the hello names: another node's, an IPv4-mapped
    // form, and an IPv4 address are not.
    let box_node = node(BOX);
    let (refusal, text) = refused(&rig, app(NEWBOX), hello_from(BOX, [1; 32])).await;
    assert_eq!(refusal, Refusal::Source { node: box_node });
    assert!(text.contains("app address of node 3"), "{text}");
    let mapped = SocketAddr::new(Ipv4Addr::new(100, 80, 7, 3).to_ipv6_mapped().into(), 40_000);
    assert_eq!(
        refused(&rig, mapped, hello_from(BOX, [1; 32])).await.0,
        Refusal::Source { node: box_node }
    );
    let v4 = SocketAddr::new(Ipv4Addr::new(100, 80, 7, 3).into(), 40_000);
    assert_eq!(
        refused(&rig, v4, hello_from(BOX, [1; 32])).await.0,
        Refusal::Source { node: box_node }
    );
    let loopback = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 40_000);
    assert_eq!(
        refused(&rig, loopback, hello_from(BOX, [1; 32])).await.0,
        Refusal::Source { node: box_node }
    );

    // A node that is neither a member nor an invite, and malformed hellos.
    assert_eq!(
        refused(&rig, app(40), hello_from(40, [1; 32])).await.0,
        Refusal::Unknown { node: node(40) }
    );
    assert_eq!(
        refused(&rig, app(BOX), hello_from(0, [1; 32])).await.0,
        Refusal::NodeId { got: 0 }
    );
    let mut short = hello_from(BOX, [1; 32]);
    if let Msg::Hello(hello) = &mut short {
        hello.nonce_c.truncate(31);
    }
    assert_eq!(refused(&rig, app(BOX), short).await.0, Refusal::Nonce { got: 31 });
    let (refusal, _) = refused(&rig, app(BOX), Msg::Ping(wire::Ping {})).await;
    assert_eq!(
        refusal,
        Refusal::Unexpected {
            expected: "Hello",
            got: "Ping"
        }
    );
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_lapsed_invite_is_refused_and_an_open_one_is_challenged() -> TestResult {
    let late = Rig::new(&[join_roster(1, Join::Invited)], late_clock);
    let (refusal, _) = refused(&late, app(NEWBOX), hello_from(NEWBOX, [1; 32])).await;
    assert_eq!(
        refusal,
        Refusal::Lapsed {
            node: node(NEWBOX),
            not_after: WallTime::from(INVITE_CLOSES)
        }
    );
    late.close().await;

    let open = Rig::invited();
    let (io, _) = open.open(app(NEWBOX));
    let mut raw = Raw::new(io);
    let Msg::Challenge(challenge) = raw.hello(NEWBOX, [1; 32]).await else {
        panic!("an open invite is challenged");
    };
    assert_eq!(challenge.nonce_s.len(), 32);
    assert_eq!(challenge.server_time, T0);
    let heads = challenge.heads.unwrap();
    assert_eq!(heads.roster_serial, 1);
    assert_eq!(
        heads.record_seqs,
        [],
        "an enrolment stream is told nothing of records"
    );
    open.close().await;
    Ok(())
}

#[tokio::test]
async fn an_auth_signed_by_another_nodes_key_or_replayed_from_another_session_is_refused() -> TestResult {
    let rig = Rig::invited();
    let nonce_c = [7; 32];
    // The hub's identity key is no proof of the box's.
    let (io, session) = rig.open(app(BOX));
    let mut raw = Raw::new(io);
    let challenge = raw.hello(BOX, nonce_c).await;
    raw.send(box_auth(&challenge, nonce_c, hub_identity())).await;
    assert!(matches!(raw.next().await, Some(Msg::Notice(_))));
    assert_eq!(session.await??.0, ControlEnd::Refused(Refusal::Auth));

    // An Auth made for one session, with the box's key, does not open another: its nonce differs.
    let (io, first) = rig.open(app(BOX));
    let mut one = Raw::new(io);
    let challenge = one.hello(BOX, nonce_c).await;
    let auth = box_auth(&challenge, nonce_c, box_identity());
    let (io, second) = rig.open(app(BOX));
    let mut two = Raw::new(io);
    let _ = two.hello(BOX, nonce_c).await;
    two.send(auth.clone()).await;
    assert!(matches!(two.next().await, Some(Msg::Notice(_))));
    assert_eq!(second.await??.0, ControlEnd::Refused(Refusal::Auth));
    // In its own session it opens the stream, and the first update follows.
    one.send(auth).await;
    assert!(matches!(one.next().await, Some(Msg::Update(_))));
    drop(one);
    assert_eq!(first.await??.0, ControlEnd::Closed);

    // Nothing but the Auth is taken after the challenge.
    let (io, session) = rig.open(app(BOX));
    let mut raw = Raw::new(io);
    let _ = raw.hello(BOX, nonce_c).await;
    raw.send(Msg::PublishRecord(wire::PublishRecord {
        record: Some(box_record(T0 + 1)),
    }))
    .await;
    assert!(matches!(raw.next().await, Some(Msg::Notice(_))));
    let end = session.await??.0;
    assert_eq!(
        end,
        ControlEnd::Refused(Refusal::Unexpected {
            expected: "Auth",
            got: "PublishRecord"
        })
    );
    let snapshot = rig.service.snapshot();
    assert_eq!(
        snapshot
            .state()
            .unwrap()
            .record(node(BOX))
            .unwrap()
            .object()
            .seq()
            .get(),
        T0
    );
    rig.close().await;
    Ok(())
}

// The time-outs, with paused time. Nothing here asks the store, so no request waits on a blocking thread.

#[tokio::test(start_paused = true)]
async fn a_stream_that_does_not_finish_its_handshake_is_closed_after_ten_seconds() -> TestResult {
    let rig = Rig::invited();
    let started = Instant::now();
    let (io, session) = rig.open(app(BOX));
    let mut raw = Raw::new(io);
    // A hello, then silence: the handshake's clock runs from the connection, not from the last frame.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let _ = raw.hello(BOX, [1; 32]).await;
    let ended = session.await?;
    assert!(
        matches!(ended, Err(SessionError::HandshakeTimedOut { secs: 10 })),
        "{ended:?}"
    );
    assert_eq!(started.elapsed().as_secs(), 10);
    rig.close().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_open_stream_that_sends_nothing_is_closed_after_165_seconds() -> TestResult {
    let rig = Rig::invited();
    let (io, session) = rig.open(app(BOX));
    let mut raw = Raw::new(io);
    let challenge = raw.hello(BOX, [1; 32]).await;
    raw.send(box_auth(&challenge, [1; 32], box_identity())).await;
    assert!(matches!(raw.next().await, Some(Msg::Update(_))));
    let opened = Instant::now();
    // At 100 s the hub opens a stream, and the box is sent the new presence list: what the server sends
    // does not count as the client's.
    tokio::time::sleep(Duration::from_secs(100)).await;
    let (io, _hub_session) = rig.open(app(HUB_NODE));
    let mut hub = Raw::new(io);
    let Msg::Challenge(challenge) = hub.hello(HUB_NODE, [2; 32]).await else {
        panic!("the hub is challenged");
    };
    let hello = HelloAuth {
        coordinator: node(HUB_NODE),
        client: node(HUB_NODE),
        nonce_s: HelloNonce::try_from(challenge.nonce_s.as_slice())?,
        nonce_c: HelloNonce::from_bytes([2; 32]),
        binding: ChannelBinding::from_wg_keys(&hub_wg(), &hub_wg()),
    };
    let sig = hub_identity().sign_hello(mesh(), &hello).to_wire();
    hub.send(Msg::Auth(wire::Auth { sig })).await;
    assert!(matches!(hub.next().await, Some(Msg::Update(_))));
    let Some(Msg::Update(pushed)) = raw.next().await else {
        panic!("the box is sent the new presence list");
    };
    assert_eq!(pushed.presence.map(|presence| presence.online), Some(vec![1, 3]));
    assert_eq!(session.await??.0, ControlEnd::Idle);
    assert_eq!(opened.elapsed().as_secs(), 165);
    rig.close().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_client_that_takes_no_frame_is_dropped_after_the_write_time_out() -> TestResult {
    let rig = Rig::invited();
    // A pipe of 16 bytes: the challenge does not fit, and the client never reads.
    let (mut io, session) = rig.open_with(app(BOX), 16);
    io.write_all(&framed(hello_from(BOX, [1; 32]))).await?;
    let started = Instant::now();
    let ended = session.await?;
    assert!(
        matches!(ended, Err(SessionError::WriteTimedOut { secs: 10 })),
        "{ended:?}"
    );
    assert_eq!(started.elapsed().as_secs(), 10);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn the_stop_signal_ends_an_open_stream() -> TestResult {
    let rig = Rig::invited();
    let state = state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0)],
    );
    let (mut peer, session) = Peer::member(&rig, state).await;
    peer.run_until(Peer::established).await;
    rig.stop.send_replace(true);
    assert_eq!(session.await??.0, ControlEnd::Stopped);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn the_accept_loop_tells_a_source_over_its_handshakes_that_the_coordinator_is_busy() -> TestResult {
    let rig = Rig::invited();
    let listener = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let accept = tokio::spawn(control::accept(listener, rig.context()));
    // Two streams from [::1] say nothing and hold the source's two slots.
    let _first = tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?;
    let _second = tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?;
    let mut third = tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?;
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, third.read_to_end(&mut answer)).await??;
    let frame = FrameDecoder::new()
        .next_frame(&mut answer.as_slice())?
        .expect("one frame");
    let Msg::Notice(notice) = decode_envelope(&frame)? else {
        panic!("a notice");
    };
    assert_eq!((notice.code, notice.retry_after_s), (1, 1));
    rig.stop.send_replace(true);
    accept.await?;
    rig.close().await;
    Ok(())
}

// Refusals, a store that does not answer, and the budgets of streams in their handshake and established.

/// The state of a member that holds what the rig's store holds.
fn full_state() -> TrustState {
    state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0)],
    )
}

/// A record of the box signed by a key that is no member's identity key: the rules refuse it.
fn forged_box_record(seq: u64) -> wire::Signed {
    common::record_of(BOX, box_wg(), seq, rival_identity())
}

/// Whether a client output is a `Notice` with `code`.
fn notice_with(code: NoticeCode) -> impl Fn(&ControlOut) -> bool + Copy {
    move |event| matches!(event, ControlOut::Notice(notice) if notice.kind == NoticeKind::Code(code))
}

/// Whether a client output is a `Notice` whose text holds `text`.
fn notice_saying(text: &'static str) -> impl Fn(&ControlOut) -> bool + Copy {
    move |event| matches!(event, ControlOut::Notice(notice) if notice.text.contains(text))
}

/// The frames of `msgs`, one after the other, as one write, so that the stream can close behind them.
fn frames(msgs: impl IntoIterator<Item = Msg>) -> Vec<u8> {
    msgs.into_iter().flat_map(framed).collect()
}

#[tokio::test]
async fn a_member_that_sends_refused_objects_writes_no_audit_row_and_is_closed_at_its_budget() -> TestResult {
    let rig = Rig::invited();
    // A reconnect starts a budget of its own, so both rounds end at 16.
    for round in 0..2 {
        let (mut peer, session) = Peer::member(&rig, full_state()).await;
        peer.run_until(Peer::established).await;
        // Twenty forged records in one update: the sixteenth refusal ends the stream, and the rest are not
        // judged.
        let records = (1..=20).map(|seq| forged_box_record(T0 + seq)).collect();
        peer.write_raw(Msg::Update(wire::Update {
            records,
            ..wire::Update::default()
        }))
        .await;
        let (end, stats) = session.await??;
        assert_eq!((end, stats.refused), (ControlEnd::Refusals, 16), "round {round}");
        peer.run_until(|_| false).await;
        assert!(peer.has(notice_saying("16 objects")), "{:?}", peer.events);
    }
    assert_eq!(
        rig.audit_rows("rejected"),
        0,
        "a control stream is no trusted writer"
    );
    let store = rig.close().await;
    assert_eq!(store.rejected().records, 32);
    Ok(())
}

#[tokio::test]
async fn refused_submissions_are_answered_and_spend_the_same_budget() -> TestResult {
    let mut rig = Rig::invited();
    rig.limits.refusals = 3;
    let (mut peer, session) = Peer::member(&rig, full_state()).await;
    peer.run_until(Peer::established).await;
    let foreign = common::stranger()
        .sign(&common::validated(&common::join_message(2, Join::Invited)))
        .into_wire();
    let bytes = frames([
        Msg::PublishRecord(wire::PublishRecord {
            record: Some(forged_box_record(T0 + 1)),
        }),
        Msg::SubmitRoster(wire::SubmitRoster {
            roster: Some(foreign),
        }),
        Msg::SubmitRoster(wire::SubmitRoster { roster: None }),
        Msg::Ping(wire::Ping {}),
    ]);
    peer.io.write_all(&bytes).await?;
    let (end, stats) = session.await??;
    assert_eq!((end, stats.refused), (ControlEnd::Refusals, 3));
    peer.run_until(|_| false).await;
    let notices = peer
        .events
        .iter()
        .filter(|event| matches!(event, ControlOut::Notice(_)))
        .count();
    assert_eq!(notices, 4, "three answers and the end: {:?}", peer.events);
    assert_eq!(rig.audit_rows("rejected"), 0);
    let rejected = rig.close().await.rejected();
    assert_eq!((rejected.records, rejected.rosters), (1, 1));
    Ok(())
}

#[tokio::test]
async fn a_newcomer_that_sends_refused_enrols_is_closed_at_its_budget_and_nothing_is_audited() -> TestResult {
    let rig = Rig::invited();
    let (mut peer, session) = Peer::newcomer(&rig, TrustState::new(mesh(), pinned(1, Join::Invited))).await;
    peer.run_until(Peer::established).await;
    // Signed by a credential key that is no invite's: each one is refused before anything is stored.
    let forged = wire::Enrol {
        redemption: Some(redemption(common::other_credential(), newcomer_identity())),
        record: Some(first_record(newcomer_identity())),
    };
    let bytes = frames((0..20).map(|_| Msg::Enrol(forged.clone())));
    peer.io.write_all(&bytes).await?;
    let (end, stats) = session.await??;
    assert_eq!((end, stats.refused), (ControlEnd::Refusals, 16));
    assert_eq!(rig.audit_rows("rejected"), 0);
    let store = rig.close().await;
    assert_eq!(store.rejected().enrolments, 16);
    assert!(store.redemption(node(NEWBOX)).is_none());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_request_the_store_does_not_answer_ends_the_stream_so_that_a_new_one_reconciles() -> TestResult {
    let rig = Rig::stalled();
    let overload = |event: &ControlOut| {
        matches!(event, ControlOut::Notice(notice)
            if notice.kind == NoticeKind::Code(NoticeCode::Overload)
                && notice.retry_after == Some(Duration::from_secs(1)))
    };
    // The box holds a newer record of the hub, which it sends in an Update with its Auth, and a newer record
    // of its own, which it publishes: neither is answered within the service's second.
    for state in [
        state_with(
            &[join_roster(1, Join::Invited)],
            &[signed_record(T0 + 5), box_record(T0)],
        ),
        state_with(
            &[join_roster(1, Join::Invited)],
            &[signed_record(T0), box_record(T0 + 5)],
        ),
    ] {
        let (mut peer, session) = Peer::member(&rig, state).await;
        peer.run_until(|_| false).await;
        assert_eq!(session.await??.0, ControlEnd::StoreUnavailable);
        assert!(peer.has(overload), "{:?}", peer.events);
    }
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_store_that_cannot_be_written_keeps_a_member_stream_and_ends_an_enrolment_stream() -> TestResult {
    let rig = Rig::invited();
    // The tables go from under the coordinator, so the next record and the next redemption cannot be
    // written.
    let conn = rusqlite::Connection::open(db(rig.dir.path()))?;
    conn.execute_batch("DROP TABLE record; DROP TABLE redemption")?;
    drop(conn);
    let unwritable = notice_with(NoticeCode::StoreUnwritable);
    // A member that publishes a newer record of its own is told, and keeps its stream: sent away, it would
    // be back at once and meet the same store.
    let state = state_with(
        &[join_roster(1, Join::Invited)],
        &[signed_record(T0), box_record(T0 + 5)],
    );
    let (mut member, session) = Peer::member(&rig, state).await;
    member.run_until(|peer| peer.has(unwritable)).await;
    assert!(member.established(), "{:?}", member.closed);
    drop(member);
    assert_eq!(session.await??.0, ControlEnd::Closed);
    // A newcomer sends one Enrol per session: its stream ends, so that it can send it again.
    let (mut peer, session) = Peer::newcomer(&rig, TrustState::new(mesh(), pinned(1, Join::Invited))).await;
    peer.run_until(Peer::established).await;
    let enrol = peer.client.enrol(
        Signed::from_wire(redemption(credential(), newcomer_identity()))?,
        Signed::from_wire(first_record(newcomer_identity()))?,
    )?;
    peer.execute(enrol).await;
    peer.run_until(|_| false).await;
    assert!(peer.has(unwritable), "{:?}", peer.events);
    assert_eq!(session.await??.0, ControlEnd::StoreUnavailable);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn a_source_has_two_streams_in_their_handshake_and_cannot_keep_another_node_out() -> TestResult {
    let rig = Rig::invited();
    // Two silent streams from the box's address hold its two slots; a third is told the coordinator is busy.
    let (first, first_session) = rig.open(app(BOX));
    let (_second, _) = rig.open(app(BOX));
    let (third, third_session) = rig.open(app(BOX));
    let mut third = Raw::new(third);
    let Some(Msg::Notice(notice)) = third.next().await else {
        panic!("the third stream is refused");
    };
    assert_eq!((notice.code, notice.retry_after_s), (1, 1));
    assert_eq!(third.next().await, None, "and closed");
    assert_eq!(third_session.await??.0, ControlEnd::Overloaded);
    assert_eq!(rig.handshakes.in_progress(), 2);

    // The hub authenticates beside them, and leaves the handshake budget once established.
    let (mut hub, _) = Peer::hub(&rig, full_state()).await;
    hub.run_until(Peer::established).await;
    assert!(hub.established(), "{:?}", hub.closed);
    assert_eq!(rig.handshakes.in_progress(), 2);

    // Once a silent stream goes, the box has a slot again.
    drop(first);
    assert_eq!(first_session.await??.0, ControlEnd::Closed);
    let (mut member, _) = Peer::member(&rig, full_state()).await;
    member.run_until(Peer::established).await;
    assert!(member.established(), "{:?}", member.closed);
    assert_eq!(rig.handshakes.in_progress(), 1);
    rig.close().await;
    Ok(())
}

#[tokio::test]
async fn established_streams_and_streams_in_their_handshake_have_budgets_of_their_own() -> TestResult {
    let mut rig = Rig::invited();
    rig.limits.handshakes = 1;
    rig.limits.streams = 1;
    // The box takes the one established stream, and gives its handshake slot back.
    let (mut member, first_box) = Peer::member(&rig, full_state()).await;
    member.run_until(Peer::established).await;
    assert_eq!(rig.handshakes.in_progress(), 0);
    // The hub's handshake passes; its Auth finds no established stream free.
    let (mut hub, hub_session) = Peer::hub(&rig, full_state()).await;
    hub.run_until(|_| false).await;
    assert_eq!(hub_session.await??.0, ControlEnd::Overloaded);
    let overload = notice_with(NoticeCode::Overload);
    assert!(hub.has(overload), "{:?}", hub.events);
    // A new stream of the box takes the place of its own at the limit.
    let (mut again, _) = Peer::member(&rig, full_state()).await;
    again.run_until(Peer::established).await;
    assert!(again.established(), "{:?}", again.closed);
    assert_eq!(first_box.await??.0, ControlEnd::Replaced);
    // A silent stream of the newcomer holds the one handshake slot: the hub is refused before its hello.
    let (_silent, _) = rig.open(app(NEWBOX));
    let (io, hub_session) = rig.open(app(HUB_NODE));
    let mut raw = Raw::new(io);
    let Some(Msg::Notice(notice)) = raw.next().await else {
        panic!("the hub is refused");
    };
    assert_eq!(notice.code, 1);
    assert_eq!(hub_session.await??.0, ControlEnd::Overloaded);
    rig.close().await;
    Ok(())
}
