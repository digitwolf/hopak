//! The sync server (DESIGN.md sections 4.3 and 13.3) against the control client of the unauthenticated
//! form, the two passing frames in memory: convergence both ways, the first answer, records and their
//! answers, the handshake's rules and timers with time as a value, the frame limits, and hostile bytes.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::time::Duration;

use common::{BOX, HUB, NAS, Scene, T0, identity, mesh, node, validated};
use hopak_core::Mono;
use hopak_core::control::{
    ClientConfig, ControlClient, ControlIn, ControlOut, Form, HANDSHAKE_TIMEOUT, MessageKind, Phase,
    Published, SILENCE_LIMIT, ServerClose, ServerConfig, ServerOut, ServerPhase, Stored, SyncServer, heads,
};
use hopak_proto::frame::{self, FrameDecoder, MAX_FRAME_LEN, MAX_UPDATE_OBJECTS, decode_envelope};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{FrameError, FreshnessStmt, NodeRecord, RecordSeq, Serial};
use hopak_trust::{HelloNonce, Signed, TrustState, Verified, roster_hash};
use proptest::prelude::*;

/// The capability both ends state.
const CAP: u32 = 1;

/// The monotonic time `millis` milliseconds after the origin.
fn ms(millis: u64) -> Mono {
    Mono::from_millis(millis)
}

/// The frames of a message.
fn framed(msg: Msg) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame::encode(&Envelope::from(msg), &mut bytes).expect("the test frames fit");
    bytes
}

/// Every message in a run of whole frames.
fn messages(mut bytes: &[u8]) -> Vec<Msg> {
    let mut decoder = FrameDecoder::new();
    let mut messages = Vec::new();
    while let Some(body) = decoder
        .next_frame(&mut bytes)
        .expect("the server keeps the frame limit")
    {
        messages.push(decode_envelope(&body).expect("the server writes valid envelopes"));
    }
    assert!(decoder.is_idle(), "the server writes whole frames");
    messages
}

/// `value` as a protobuf varint.
fn varint(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = u8::try_from(value & 0x7F).unwrap();
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// The home scene at `serial`, with a tag on the box for each serial so that every roster differs.
fn scene_at(serial: u64) -> Scene {
    let mut scene = Scene::home();
    scene.roster.serial = serial;
    scene.roster.issued_at = T0 + serial;
    scene.member_mut(BOX).tags = (1..serial).map(|n| format!("t{n}")).collect();
    scene
}

/// A validated record of the fixture mesh with this sequence number.
fn record_with_seq(id: u8, seq: u64) -> NodeRecord {
    let mut message = common::record(id);
    message.seq = seq;
    NodeRecord::from_payload(encode_payload(&message).expect("a record is short")).expect("a valid record")
}

/// A state that holds the rosters of serials `1..=serial` and the records of `records`, the newest of
/// each node at the sequence number given.
fn state_with(serial: u64, records: &[(u8, u64)]) -> TrustState {
    let mut scene = scene_at(1);
    scene.records.clear();
    let mut state = scene.state();
    for next in 2..=serial {
        let roster = common::authority().sign(&validated(&scene_at(next).roster));
        state.apply_roster(roster).expect("the next roster");
    }
    for (id, seq) in records {
        let applied = state.apply_record(identity(*id).sign(&record_with_seq(*id, *seq)));
        assert!(applied.is_ok(), "{applied:?}");
    }
    state
}

/// The client is the box, the server the hub.
fn client_config() -> ClientConfig {
    ClientConfig {
        mesh: mesh(),
        node: node(BOX),
        cap: CAP,
        form: Form::Unauthenticated,
    }
}

fn server_config() -> ServerConfig {
    ServerConfig {
        mesh: mesh(),
        me: node(HUB),
        cap: CAP,
        peer: node(BOX),
    }
}

/// A sync session between two agents in memory: each end's driver executes the outputs of a step in
/// order, applies what arrives to its state, and tells its end so, as the agent does.
struct Pair {
    now: Mono,
    client: ControlClient,
    client_state: TrustState,
    server: SyncServer,
    server_state: TrustState,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    /// The server's outputs but `Send`, `Received` and `Publish`.
    server_events: Vec<ServerOut>,
    /// The client's outputs but `Send` and `Received`.
    client_events: Vec<ControlOut>,
    /// The kinds of every message the server read.
    server_read: Vec<MessageKind>,
    /// The kinds of every message the client read.
    client_read: Vec<MessageKind>,
    /// The records the server was asked to judge, and what it said.
    publishes: Vec<Published>,
}

impl Pair {
    fn new(client_state: TrustState, server_state: TrustState) -> Self {
        let now = ms(1_000);
        let (client, out) = ControlClient::new(
            client_config(),
            HelloNonce::from_bytes([0; 32]),
            now,
            &client_state,
        );
        let server = SyncServer::new(server_config(), now);
        let mut pair = Self {
            now,
            client,
            client_state,
            server,
            server_state,
            to_server: Vec::new(),
            to_client: Vec::new(),
            server_events: Vec::new(),
            client_events: Vec::new(),
            server_read: Vec::new(),
            client_read: Vec::new(),
            publishes: Vec::new(),
        };
        pair.run_client(out);
        pair
    }

    fn run_client(&mut self, out: Vec<ControlOut>) {
        for output in out {
            match output {
                ControlOut::Send(bytes) => self.to_server.extend(bytes),
                ControlOut::Received(batch) => {
                    let _ = self.client_state.apply_batch(batch);
                    let out = self
                        .client
                        .step(self.now, ControlIn::StateChanged, &self.client_state);
                    self.run_client(out);
                }
                other => self.client_events.push(other),
            }
        }
    }

    fn run_server(&mut self, out: Vec<ServerOut>) {
        for output in out {
            match output {
                ServerOut::Send(bytes) => self.to_client.extend(bytes),
                ServerOut::Received(batch) => {
                    let _ = self.server_state.apply_batch(batch);
                    let out = self
                        .server
                        .step(self.now, ControlIn::StateChanged, &self.server_state);
                    self.run_server(out);
                }
                ServerOut::Publish(record) => {
                    let verdict = judge(&mut self.server_state, record);
                    self.publishes.push(verdict.clone());
                    let out = self.server.published(verdict);
                    self.run_server(out);
                    let out = self
                        .server
                        .step(self.now, ControlIn::StateChanged, &self.server_state);
                    self.run_server(out);
                }
                other => self.server_events.push(other),
            }
        }
    }

    /// Passes the bytes both ways until neither end has anything to say.
    fn converse(&mut self) {
        for _ in 0..64 {
            let to_server = std::mem::take(&mut self.to_server);
            let to_client = std::mem::take(&mut self.to_client);
            if to_server.is_empty() && to_client.is_empty() {
                return;
            }
            if !to_server.is_empty() {
                self.server_read
                    .extend(messages(&to_server).iter().map(MessageKind::of));
                let out = self
                    .server
                    .step(self.now, ControlIn::Received(&to_server), &self.server_state);
                self.run_server(out);
            }
            if !to_client.is_empty() {
                self.client_read
                    .extend(messages(&to_client).iter().map(MessageKind::of));
                let out = self
                    .client
                    .step(self.now, ControlIn::Received(&to_client), &self.client_state);
                self.run_client(out);
            }
        }
        panic!("the session did not settle");
    }
}

/// What the agent does with a published record: applies it, and names it in the answer if it is held.
fn judge(state: &mut TrustState, record: wire::Signed) -> Published {
    let sig = record.sig.clone();
    let signed: Signed<NodeRecord> = match Signed::from_wire(record) {
        Ok(signed) => signed,
        Err(error) => {
            return Published::Refused {
                text: error.to_string(),
            };
        }
    };
    match state.apply_record(signed) {
        Ok(_) => {
            let held = state.records().find(|held| held.to_wire().sig == sig);
            let held = held.expect("a record taken is held");
            Published::Held {
                node: held.object().node_id(),
                seq: held.object().seq(),
            }
        }
        Err(rejection) => Published::Refused {
            text: rejection.to_string(),
        },
    }
}

/// The heads of a state, for comparison.
fn heads_of(state: &TrustState) -> wire::Heads {
    heads(state)
}

#[test]
fn a_session_brings_both_ends_to_the_same_heads() {
    // The hub holds roster 3 and old records; the box holds roster 1 and newer records of its own and the
    // nas's.
    let hub = state_with(3, &[(HUB, T0 + 5), (BOX, T0 + 1)]);
    let boxed = state_with(1, &[(BOX, T0 + 9), (NAS, T0 + 4)]);
    let mut pair = Pair::new(boxed, hub);
    pair.converse();
    assert_eq!(pair.client.phase(), Phase::Established);
    assert_eq!(pair.server.phase(), ServerPhase::Established);
    assert_eq!(pair.client_state.serial(), Some(Serial::from(3)));
    assert_eq!(heads_of(&pair.client_state), heads_of(&pair.server_state));
    // The box's own record went as `PublishRecord` and was answered with `Ack` naming it.
    assert_eq!(
        pair.publishes,
        [Published::Held {
            node: node(BOX),
            seq: RecordSeq::from(T0 + 9)
        }]
    );
    assert!(
        pair.client_events.contains(&ControlOut::Ack(Stored::Record {
            node: node(BOX),
            seq: RecordSeq::from(T0 + 9)
        })),
        "{:?}",
        pair.client_events
    );
    assert_eq!(
        pair.server_read,
        [
            MessageKind::Hello,
            MessageKind::Update,
            MessageKind::PublishRecord
        ]
    );
}

#[test]
fn the_first_answer_is_a_hello_and_one_update_even_when_the_client_lacks_nothing() {
    let state = state_with(2, &[(HUB, T0), (BOX, T0)]);
    let mut server = SyncServer::new(server_config(), ms(0));
    let hello = framed(Msg::Hello(wire::Hello {
        cap: CAP,
        mesh_id: mesh().into(),
        node_id: u32::from(node(BOX)),
        heads: Some(heads(&state)),
        nonce_c: vec![0; 32],
    }));
    let out = server.step(ms(1), ControlIn::Received(&hello), &state);
    let [ServerOut::Send(bytes), ServerOut::Established] = out.as_slice() else {
        panic!("{out:?}");
    };
    let sent = messages(bytes);
    let [Msg::Hello(answer), Msg::Update(update)] = sent.as_slice() else {
        panic!("{sent:?}");
    };
    assert_eq!(answer.node_id, u32::from(node(HUB)));
    assert_eq!(answer.mesh_id, mesh().as_bytes());
    assert_eq!(answer.heads.as_ref(), Some(&heads(&state)));
    assert_eq!(update, &wire::Update::default());
    assert_eq!(server.client_serial(), Some(Serial::from(2)));
}

#[test]
fn the_servers_own_record_goes_in_an_update_and_a_refused_record_gets_notice_code_0() {
    let hub = state_with(1, &[(HUB, T0 + 5)]);
    let mut server = SyncServer::new(server_config(), ms(0));
    let hello = framed(Msg::Hello(wire::Hello {
        cap: CAP,
        mesh_id: mesh().into(),
        node_id: u32::from(node(BOX)),
        heads: Some(heads(&state_with(1, &[]))),
        nonce_c: Vec::new(),
    }));
    let out = server.step(ms(1), ControlIn::Received(&hello), &hub);
    let [ServerOut::Send(bytes), ServerOut::Established] = out.as_slice() else {
        panic!("{out:?}");
    };
    let sent = messages(bytes);
    let [Msg::Hello(_), Msg::Update(update)] = sent.as_slice() else {
        panic!("{sent:?}");
    };
    assert_eq!(update.records.len(), 1, "the hub's own record, in the update");
    assert_eq!(update.roster_path.len(), 0, "the box holds roster 1");
    // A record signed by another key than the box's identity: published, judged, refused.
    let forged = identity(NAS).sign(&record_with_seq(BOX, T0 + 50)).into_wire();
    let publish = framed(Msg::PublishRecord(wire::PublishRecord {
        record: Some(forged.clone()),
    }));
    let out = server.step(ms(2), ControlIn::Received(&publish), &hub);
    assert_eq!(out, [ServerOut::Publish(forged)]);
    let out = server.published(Published::Refused {
        text: "not signed by the node's key".into(),
    });
    let [ServerOut::Send(bytes)] = out.as_slice() else {
        panic!("{out:?}");
    };
    let notices = messages(bytes);
    let [Msg::Notice(notice)] = notices.as_slice() else {
        panic!("a notice: {notices:?}");
    };
    assert_eq!(
        (notice.code, notice.text.as_str()),
        (0, "not signed by the node's key")
    );
    // A `PublishRecord` without a record is skipped; a roster submission is no peer's business.
    let empty = framed(Msg::PublishRecord(wire::PublishRecord { record: None }));
    let submit = framed(Msg::SubmitRoster(wire::SubmitRoster {
        roster: hub.roster().map(Verified::to_wire),
    }));
    assert_eq!(server.step(ms(3), ControlIn::Received(&empty), &hub), []);
    assert_eq!(server.step(ms(3), ControlIn::Received(&submit), &hub), []);
    assert_eq!(server.stats().skipped, 2);
    assert_eq!(server.phase(), ServerPhase::Established);
}

#[test]
fn a_hello_of_another_node_or_mesh_and_anything_before_the_hello_end_the_session() {
    let state = state_with(1, &[]);
    let hello = |node_id: u32, mesh_id: Vec<u8>| {
        framed(Msg::Hello(wire::Hello {
            cap: CAP,
            mesh_id,
            node_id,
            heads: None,
            nonce_c: Vec::new(),
        }))
    };
    let cases = [
        (
            hello(u32::from(node(NAS)), mesh().into()),
            ServerClose::OtherNode {
                got: u32::from(node(NAS)),
            },
        ),
        (
            hello(u32::from(node(BOX)), vec![0xEE; 32]),
            ServerClose::OtherMesh,
        ),
        (hello(u32::from(node(BOX)), Vec::new()), ServerClose::OtherMesh),
        (
            framed(Msg::Update(wire::Update::default())),
            ServerClose::BeforeHello {
                got: MessageKind::Update,
            },
        ),
        (
            framed(Msg::PublishRecord(wire::PublishRecord::default())),
            ServerClose::BeforeHello {
                got: MessageKind::PublishRecord,
            },
        ),
    ];
    for (bytes, reason) in cases {
        let mut server = SyncServer::new(server_config(), ms(0));
        let out = server.step(ms(1), ControlIn::Received(&bytes), &state);
        assert_eq!(out, [ServerOut::Closed(reason)]);
        assert_eq!(server.phase(), ServerPhase::Closed);
        assert_eq!(server.next_deadline(), None);
        assert_eq!(server.step(ms(2), ControlIn::Received(&bytes), &state), []);
    }
    // A keep-alive before the hello is answered and changes nothing else.
    let mut server = SyncServer::new(server_config(), ms(0));
    let out = server.step(
        ms(1),
        ControlIn::Received(&framed(Msg::Ping(wire::Ping {}))),
        &state,
    );
    let [ServerOut::Send(bytes)] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!(messages(bytes), [Msg::Pong(wire::Pong {})]);
    assert_eq!(server.phase(), ServerPhase::AwaitingHello);
}

#[test]
fn the_hello_has_10_s_and_an_established_session_ends_after_165_s_of_silence() {
    let state = state_with(1, &[]);
    let mut server = SyncServer::new(server_config(), ms(1_000));
    let limit = ms(1_000).saturating_add(HANDSHAKE_TIMEOUT);
    assert_eq!(server.next_deadline(), Some(limit));
    assert_eq!(server.step(ms(10_999), ControlIn::Tick, &state), []);
    let out = server.step(limit, ControlIn::Tick, &state);
    assert_eq!(
        out,
        [ServerOut::Closed(ServerClose::HandshakeTimedOut { secs: 10 })]
    );

    let mut server = SyncServer::new(server_config(), ms(0));
    let hello = framed(Msg::Hello(wire::Hello {
        cap: CAP,
        mesh_id: mesh().into(),
        node_id: u32::from(node(BOX)),
        heads: Some(heads(&state)),
        nonce_c: Vec::new(),
    }));
    server.step(ms(5_000), ControlIn::Received(&hello), &state);
    // A ping 100 s later moves the silence limit.
    let ping = framed(Msg::Ping(wire::Ping {}));
    server.step(ms(105_000), ControlIn::Received(&ping), &state);
    let silent_at = ms(105_000).saturating_add(SILENCE_LIMIT);
    assert_eq!(server.next_deadline(), Some(silent_at));
    assert_eq!(server.step(ms(105_000 + 164_999), ControlIn::Tick, &state), []);
    let out = server.step(silent_at, ControlIn::Tick, &state);
    assert_eq!(out, [ServerOut::Closed(ServerClose::Silent { secs: 165 })]);
}

#[test]
fn an_update_over_1024_objects_and_a_frame_over_256_kib_are_refused_before_they_are_decoded() {
    let state = state_with(1, &[]);
    let mut server = SyncServer::new(server_config(), ms(0));
    let hello = framed(Msg::Hello(wire::Hello {
        cap: CAP,
        mesh_id: mesh().into(),
        node_id: u32::from(node(BOX)),
        heads: Some(heads(&state)),
        nonce_c: Vec::new(),
    }));
    server.step(ms(1), ControlIn::Received(&hello), &state);
    // The encoder refuses such a frame, so it is written by hand: an `Update` (envelope field 4) of 1025
    // empty records (update field 2), two bytes each.
    let body_len = 2 * (MAX_UPDATE_OBJECTS + 1);
    let mut envelope = vec![0x22];
    envelope.extend(varint(body_len));
    envelope.extend([0x12, 0x00].repeat(MAX_UPDATE_OBJECTS + 1));
    let mut too_many = u32::try_from(envelope.len()).unwrap().to_be_bytes().to_vec();
    too_many.extend(envelope);
    assert_eq!(server.step(ms(2), ControlIn::Received(&too_many), &state), []);
    assert_eq!(server.stats().skipped, 1, "counted and skipped");
    assert_eq!(server.phase(), ServerPhase::Established);
    let prefix = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
    let out = server.step(ms(3), ControlIn::Received(&prefix), &state);
    let [ServerOut::Closed(ServerClose::Framing { source })] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert!(matches!(source, FrameError::TooLong { .. }), "{source:?}");
}

#[test]
fn the_end_of_the_stream_inside_a_frame_is_named() {
    let state = state_with(1, &[]);
    let mut server = SyncServer::new(server_config(), ms(0));
    server.step(ms(1), ControlIn::Received(&[0, 0, 0, 9, 1]), &state);
    let out = server.step(ms(2), ControlIn::Ended, &state);
    assert_eq!(out, [ServerOut::Closed(ServerClose::Ended { mid_frame: true })]);
}

#[test]
fn what_the_client_sent_is_not_sent_back_and_a_later_change_goes_out_once() {
    let hub = state_with(1, &[(HUB, T0)]);
    let boxed = state_with(2, &[(HUB, T0), (BOX, T0 + 3)]);
    let mut pair = Pair::new(boxed, hub);
    pair.converse();
    assert_eq!(pair.server_state.serial(), Some(Serial::from(2)));
    // The roster the box brought is not sent back to it, and nothing more moves.
    let updates_out = pair.server.stats().updates_out;
    let out = pair
        .server
        .step(pair.now, ControlIn::StateChanged, &pair.server_state);
    assert_eq!(out, []);
    // The hub gains a roster from elsewhere: it goes to the box once.
    let roster = common::authority().sign(&validated(&scene_at(3).roster));
    pair.server_state.apply_roster(roster).unwrap();
    let out = pair
        .server
        .step(pair.now, ControlIn::StateChanged, &pair.server_state);
    pair.run_server(out);
    pair.converse();
    assert_eq!(pair.client_state.serial(), Some(Serial::from(3)));
    assert_eq!(pair.server.stats().updates_out, updates_out + 1);
    assert_eq!(pair.server.client_serial(), Some(Serial::from(3)));
    let out = pair
        .server
        .step(pair.now, ControlIn::StateChanged, &pair.server_state);
    assert_eq!(out, []);
}

#[test]
fn freshness_statements_propagate_in_initial_sync_reconciliation() {
    let mut hub = state_with(2, &[(HUB, T0)]);
    let boxed = state_with(2, &[(HUB, T0), (BOX, T0 + 1)]);
    let roster = hub.roster().expect("roster 2").object().clone();
    let raw_stmt = wire::FreshnessStmt {
        mesh_id: mesh().into(),
        serial: roster.serial().into(),
        roster_hash: roster_hash(&roster).into(),
        time: T0 + 120,
        crl_number: 0,
    };
    let stmt =
        FreshnessStmt::from_payload(encode_payload(&raw_stmt).expect("encode stmt")).expect("valid stmt");
    hub.apply_freshness(identity(HUB).sign(&stmt))
        .expect("hub witness signs freshness statement");
    assert_eq!(hub.statements().count(), 1);
    assert_eq!(boxed.statements().count(), 0);

    let mut pair = Pair::new(boxed, hub);
    pair.converse();
    assert_eq!(
        pair.client_state.statements().count(),
        1,
        "sync reconciliation must deliver FreshnessStmt to client"
    );
}

/// A record set for a property: for each of four nodes, no record or one of these sequence numbers.
fn records() -> impl Strategy<Value = Vec<(u8, u64)>> {
    let node = prop_oneof![Just(HUB), Just(common::VPS), Just(BOX), Just(NAS)];
    proptest::collection::btree_map(node, T0..T0 + 4, 0..4).prop_map(|map| map.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Whatever the two ends hold, one session leaves both with the same heads: the higher roster and the
    /// newer record of each node.
    #[test]
    fn one_session_brings_any_two_states_to_the_same_heads(
        client_serial in 1_u64..4,
        server_serial in 1_u64..4,
        client_records in records(),
        server_records in records(),
    ) {
        let client = state_with(client_serial, &client_records);
        let server = state_with(server_serial, &server_records);
        let mut pair = Pair::new(client, server);
        pair.converse();
        prop_assert_eq!(pair.client.phase(), Phase::Established);
        prop_assert_eq!(heads_of(&pair.client_state), heads_of(&pair.server_state));
        prop_assert_eq!(
            pair.client_state.serial(),
            Some(Serial::from(client_serial.max(server_serial)))
        );
    }

    /// No bytes make a step panic, and the session ends or goes on as the protocol says.
    #[test]
    fn any_bytes_leave_the_server_whole(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..8),
        ticks in proptest::collection::vec(0_u64..400_000, 0..4),
    ) {
        let state = state_with(1, &[(HUB, T0)]);
        let mut server = SyncServer::new(server_config(), ms(0));
        let mut now = ms(0);
        for chunk in &chunks {
            now = now.saturating_add(Duration::from_millis(1));
            let _ = server.step(now, ControlIn::Received(chunk), &state);
        }
        for tick in ticks {
            let _ = server.step(ms(tick), ControlIn::Tick, &state);
        }
        let _ = server.step(now, ControlIn::StateChanged, &state);
        let _ = server.published(Published::Refused { text: String::new() });
        let _ = server.step(now, ControlIn::Ended, &state);
        prop_assert_eq!(server.phase(), ServerPhase::Closed);
        prop_assert_eq!(server.next_deadline(), None);
    }

    /// A valid hello followed by any bytes: the server answers within the frame limit and never panics.
    #[test]
    fn any_bytes_after_a_hello_are_taken_or_skipped(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..8),
    ) {
        let state = state_with(1, &[(HUB, T0)]);
        let mut server = SyncServer::new(server_config(), ms(0));
        let hello = framed(Msg::Hello(wire::Hello {
            cap: CAP,
            mesh_id: mesh().into(),
            node_id: u32::from(node(BOX)),
            heads: None,
            nonce_c: Vec::new(),
        }));
        let out = server.step(ms(1), ControlIn::Received(&hello), &state);
        prop_assert!(out.contains(&ServerOut::Established));
        for chunk in &chunks {
            for output in server.step(ms(2), ControlIn::Received(chunk), &state) {
                if let ServerOut::Send(bytes) = output {
                    let _ = messages(&bytes);
                }
            }
        }
    }
}
