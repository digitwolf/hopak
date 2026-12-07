//! The control client (DESIGN.md sections 4.2, 4.3 and 13.3) against a server written by hand in this file
//! from the same wire types: the handshake of each form, reconciliation both ways, the enrolment form's
//! restrictions, the frame limits, the timers with time as a value, and hostile bytes.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use std::time::Duration;

use common::{BOX, HUB, INVITE_CLOSES, NAS, NEWBOX, PHONE, Scene, T0};
use common::{at, authority, credential, identity, invite, mesh, mesh_key, node, rekeyed, validated};
use hopak_core::Mono;
use hopak_core::control::{
    AuthParams, ClientConfig, CloseReason, ControlClient, ControlError, ControlIn, ControlOut,
    ENROL_PING_INTERVAL, ENROL_SILENCE_LIMIT, Form, HANDSHAKE_TIMEOUT, MessageKind, NoticeKind,
    PING_INTERVAL, Phase, SILENCE_LIMIT, Stored, Violation,
};
use hopak_proto::frame::{self, FrameDecoder, MAX_FRAME_LEN, decode_envelope};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{FrameError, NodeId, NodeRecord, NoticeCode, RecordSeq, Redemption, Serial, SigAlg};
use hopak_trust::{
    Anchor, Batch, ChannelBinding, CredentialSecretKey, HelloAuth, HelloNonce, IdentitySecretKey, Signature,
    TrustState, Verified, roster_hash,
};
use proptest::prelude::*;

/// The client's nonce in every test.
const NONCE_C: [u8; 32] = [0xC1; 32];
/// The server's nonce in every test.
const NONCE_S: [u8; 32] = [0x5E; 32];
/// The capability the tests' client states.
const CAP: u32 = 1;

/// The monotonic time `millis` milliseconds after the origin.
fn ms(millis: u64) -> Mono {
    Mono::from_millis(millis)
}

/// The frames of a message, as a server writes them.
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
        .expect("the client keeps the frame limit")
    {
        messages.push(decode_envelope(&body).expect("the client writes valid envelopes"));
    }
    assert!(decoder.is_idle(), "the client writes whole frames");
    messages
}

/// The kinds of the messages in a run of frames.
fn kinds(bytes: &[u8]) -> Vec<MessageKind> {
    messages(bytes).iter().map(MessageKind::of).collect()
}

/// The bytes a step asks to send, which must be its only output.
fn sent(out: &[ControlOut]) -> Vec<u8> {
    let [ControlOut::Send(bytes)] = out else {
        panic!("one send and nothing else: {out:?}");
    };
    bytes.clone()
}

/// The channel binding of the member streams: the hub's mesh key, then the box's.
fn member_binding() -> ChannelBinding {
    ChannelBinding::from_wg_keys(&mesh_key(HUB), &mesh_key(BOX))
}

/// The channel binding of the enrolment stream: the hub's mesh key, then the invite's WireGuard key.
fn invite_binding() -> ChannelBinding {
    ChannelBinding::from_wg_keys(&mesh_key(HUB), &mesh_key(NEWBOX))
}

/// The configuration of the box's control stream to the hub.
fn member_config() -> ClientConfig {
    ClientConfig {
        mesh: mesh(),
        node: node(BOX),
        cap: CAP,
        form: Form::Member(AuthParams {
            coordinator: node(HUB),
            binding: member_binding(),
            signer: identity(BOX).public_key(),
        }),
    }
}

/// The configuration of the newcomer's enrolment stream to the hub.
fn enrolment_config() -> ClientConfig {
    ClientConfig {
        mesh: mesh(),
        node: node(NEWBOX),
        cap: CAP,
        form: Form::Enrolment(AuthParams {
            coordinator: node(HUB),
            binding: invite_binding(),
            signer: credential(NEWBOX).public_key(),
        }),
    }
}

/// The configuration of the box's stream to the coordinator over a local socket.
fn local_config() -> ClientConfig {
    ClientConfig {
        mesh: mesh(),
        node: node(BOX),
        cap: CAP,
        form: Form::Unauthenticated,
    }
}

/// A validated record of the fixture mesh with this sequence number.
fn record_with_seq(id: u8, seq: u64) -> NodeRecord {
    let mut message = common::record(id);
    message.seq = seq;
    NodeRecord::from_payload(encode_payload(&message).expect("a record is short")).expect("a valid record")
}

/// The home scene with a second roster, serial 2, that names a new tag on the box, and an invite for the
/// newcomer.
fn scene_at(serial: u64) -> Scene {
    let mut scene = Scene::home();
    scene.roster.serial = serial;
    scene.roster.issued_at = T0 + serial;
    scene.member_mut(BOX).tags = (1..serial).map(|n| format!("t{n}")).collect();
    scene
        .roster
        .invites
        .push(invite(NEWBOX, "newbox", INVITE_CLOSES, ""));
    scene
}

/// A state of the scene with `records` replaced by records of these sequence numbers.
fn state_of(scene: &Scene, records: &[(u8, u64)]) -> TrustState {
    let mut state = scene.state();
    for (id, seq) in records {
        let applied = state.apply_record(identity(*id).sign(&record_with_seq(*id, *seq)));
        assert!(applied.is_ok(), "{applied:?}");
    }
    state
}

/// The key a test driver signs the hello with.
#[derive(Clone, Copy)]
enum HelloKey {
    Identity(&'static IdentitySecretKey),
    Credential(&'static CredentialSecretKey),
}

/// A driver as the agent will be one: it executes the outputs of each step in order, signs the hello,
/// applies what arrives to its state and tells the client so, and keeps the bytes for the server.
struct Driver {
    client: ControlClient,
    state: TrustState,
    key: HelloKey,
    now: Mono,
    /// Bytes the client wrote that the server has not read yet.
    to_server: Vec<u8>,
    /// Every output but `Send`, `SignHello` and `Received`, in order.
    events: Vec<ControlOut>,
    /// Every batch that arrived.
    batches: Vec<Batch>,
}

impl Driver {
    fn new(config: ClientConfig, state: TrustState, key: HelloKey) -> Self {
        let now = ms(1_000);
        let (client, out) = ControlClient::new(config, HelloNonce::from_bytes(NONCE_C), now, &state);
        let mut driver = Self {
            client,
            state,
            key,
            now,
            to_server: Vec::new(),
            events: Vec::new(),
            batches: Vec::new(),
        };
        driver.run(out);
        driver
    }

    /// Executes the outputs of one step.
    fn run(&mut self, out: Vec<ControlOut>) {
        for output in out {
            match output {
                ControlOut::Send(bytes) => self.to_server.extend(bytes),
                ControlOut::SignHello(hello) => {
                    let signature = match self.key {
                        HelloKey::Identity(key) => key.sign_hello(mesh(), &hello),
                        HelloKey::Credential(key) => key.sign_hello(mesh(), &hello),
                    };
                    let out = self
                        .client
                        .authenticate(signature, &self.state)
                        .expect("the right key");
                    self.run(out);
                }
                ControlOut::Received(batch) => {
                    self.batches.push(batch.clone());
                    let _ = self.state.apply_batch(batch);
                    let out = self.client.step(self.now, ControlIn::StateChanged, &self.state);
                    self.run(out);
                }
                other => self.events.push(other),
            }
        }
    }

    /// Feeds the client one step.
    fn step(&mut self, input: ControlIn<'_>) {
        let out = self.client.step(self.now, input, &self.state);
        self.run(out);
    }

    /// Lets client and server talk until neither has anything to say.
    fn converse(&mut self, server: &mut Server) {
        for _ in 0..32 {
            let bytes = std::mem::take(&mut self.to_server);
            let answer = server.feed(&bytes);
            if bytes.is_empty() && answer.is_empty() {
                return;
            }
            if !answer.is_empty() {
                self.step(ControlIn::Received(&answer));
            }
        }
        panic!("the conversation did not settle");
    }
}

/// A coordinator written by hand from the wire types and `hopak-trust`, independent of the client's own
/// reconciliation: it answers a `Hello` with a `Challenge`, checks the `Auth` against the member's identity
/// key or the invite's credential key, sends what the client's heads lack, stores what the client sends and
/// acknowledges records and enrolments.
struct Server {
    state: TrustState,
    decoder: FrameDecoder,
    hello: Option<wire::Hello>,
    authenticated: bool,
    /// Whether it breaks the enrolment rule and sends a newcomer records and presence too.
    pushy: bool,
    /// Whether it answers a `Hello` with its own, as a local socket or a sync server does.
    unauthenticated: bool,
    /// The kinds of the messages it read, in order.
    got: Vec<MessageKind>,
    /// The signatures it refused.
    refused_auth: usize,
}

impl Server {
    fn new(state: TrustState) -> Self {
        Self {
            state,
            decoder: FrameDecoder::new(),
            hello: None,
            authenticated: false,
            pushy: false,
            unauthenticated: false,
            got: Vec::new(),
            refused_auth: 0,
        }
    }

    /// The heads of the server's state, counted here rather than by the client's code.
    fn heads(&self) -> wire::Heads {
        wire::Heads {
            roster_serial: self.state.serial().map(Serial::get).unwrap_or(0),
            roster_hash: self.state.hash().map(Vec::from).unwrap_or_default(),
            record_seqs: self
                .state
                .records()
                .map(|record| wire::RecordHead {
                    node_id: u32::from(record.object().node_id()),
                    seq: record.object().seq().get(),
                })
                .collect(),
            crl_number: self.state.crl_number().map(u64::from).unwrap_or(0),
        }
    }

    /// Reads what the client wrote and returns what the server writes back.
    fn feed(&mut self, mut bytes: &[u8]) -> Vec<u8> {
        let mut answer = Vec::new();
        while let Some(body) = self
            .decoder
            .next_frame(&mut bytes)
            .expect("the client keeps the limit")
        {
            let msg = decode_envelope(&body).expect("the client writes valid envelopes");
            self.got.push(MessageKind::of(&msg));
            match msg {
                Msg::Hello(hello) => {
                    let reply = if self.unauthenticated {
                        Msg::Hello(wire::Hello {
                            cap: 1,
                            mesh_id: mesh().into(),
                            node_id: 0,
                            heads: Some(self.heads()),
                            nonce_c: Vec::new(),
                        })
                    } else {
                        Msg::Challenge(wire::Challenge {
                            nonce_s: NONCE_S.to_vec(),
                            server_time: T0,
                            heads: Some(self.heads()),
                        })
                    };
                    answer.extend(framed(reply));
                    let client_heads = hello.heads.clone().unwrap_or_default();
                    self.hello = Some(hello);
                    if self.unauthenticated {
                        self.authenticated = true;
                        answer.extend(self.difference(&client_heads));
                    }
                }
                Msg::Auth(auth) => {
                    let hello = self.hello.clone().expect("a hello came first");
                    if self.verify(&hello, &auth) {
                        self.authenticated = true;
                        answer.extend(self.difference(&hello.heads.unwrap_or_default()));
                    } else {
                        self.refused_auth += 1;
                    }
                }
                Msg::Update(update) if self.authenticated => {
                    let _ = self.state.apply_batch(Batch {
                        rosters: update.roster_path,
                        records: update.records,
                        freshness: update.freshness,
                        crls: update.crls,
                    });
                }
                Msg::PublishRecord(publish) if self.authenticated => {
                    let signed = hopak_trust::Signed::from_wire(publish.record.expect("a record"));
                    let applied = self.state.apply_record(signed.expect("a typed record"));
                    let reply = match applied {
                        Ok(_) => {
                            let record = self.state.record(node(BOX)).expect("the box's record");
                            let head = wire::RecordHead {
                                node_id: u32::from(BOX),
                                seq: record.object().seq().get(),
                            };
                            Msg::Ack(wire::Ack {
                                stored: Some(wire::ack::Stored::Record(head)),
                            })
                        }
                        Err(_) => notice(0, "refused"),
                    };
                    answer.extend(framed(reply));
                }
                Msg::Enrol(enrol) if self.authenticated => {
                    let redemption = hopak_trust::Signed::from_wire(enrol.redemption.expect("one"));
                    let record = hopak_trust::Signed::from_wire(enrol.record.expect("one"));
                    let verdict = self.state.verify_enrolment(
                        redemption.expect("typed"),
                        record.expect("typed"),
                        at(T0),
                    );
                    let reply = match verdict {
                        Ok(_) => Msg::Ack(wire::Ack { stored: None }),
                        Err(_) => notice(0, "refused"),
                    };
                    answer.extend(framed(reply));
                }
                Msg::Ping(_) => answer.extend(framed(Msg::Pong(wire::Pong {}))),
                _ => {}
            }
        }
        answer
    }

    /// Whether an `Auth` holds for the client the hello named.
    fn verify(&self, hello: &wire::Hello, auth: &wire::Auth) -> bool {
        let client = NodeId::try_from(hello.node_id).expect("a node id");
        let (key, client_wg) = if let Some(member) = self.state.member(client) {
            let record = self.state.record(client).expect("the member's record");
            (member.identity_key(), record.object().wg_key())
        } else {
            let invite = self.state.invite(client).expect("an invite");
            (invite.cred_key(), invite.wg_key())
        };
        let hub_wg = self
            .state
            .record(node(HUB))
            .expect("the hub's record")
            .object()
            .wg_key();
        let signed = HelloAuth {
            coordinator: node(HUB),
            client,
            nonce_s: HelloNonce::from_bytes(NONCE_S),
            nonce_c: HelloNonce::try_from(hello.nonce_c.as_slice()).expect("32 bytes"),
            binding: ChannelBinding::from_wg_keys(&hub_wg, &client_wg),
        };
        let Ok(signature) = Signature::from_wire(SigAlg::Ed25519, &auth.sig) else {
            return false;
        };
        signed.verify(mesh(), &key, &signature).is_ok()
    }

    /// What a client lacks by its heads, as one `Update`: the rosters above its serial and the records it
    /// holds an older one of; to a member also the presence list.
    fn difference(&self, heads: &wire::Heads) -> Vec<u8> {
        let client = self.hello.as_ref().expect("a hello came first").node_id;
        let member = NodeId::try_from(client).is_ok_and(|client| self.state.member(client).is_some());
        let above = Serial::from(heads.roster_serial.saturating_add(1));
        let roster_path = self.state.rosters_since(above).map(Verified::to_wire).collect();
        let held = |id: NodeId| {
            let head = heads
                .record_seqs
                .iter()
                .find(|head| head.node_id == u32::from(id));
            head.map(|head| RecordSeq::from(head.seq))
        };
        let records = if member || self.pushy {
            let newer = |record: &&Verified<NodeRecord>| {
                held(record.object().node_id()).is_none_or(|seq| seq < record.object().seq())
            };
            self.state
                .records()
                .filter(newer)
                .map(Verified::to_wire)
                .collect()
        } else {
            Vec::new()
        };
        let presence = (member || self.pushy).then(|| wire::Presence {
            online: vec![u32::from(HUB), u32::from(BOX), 0],
        });
        framed(Msg::Update(wire::Update {
            roster_path,
            records,
            freshness: Vec::new(),
            presence,
            server_time: T0 + 1,
            crls: Vec::new(),
        }))
    }
}

/// A `Notice` with this code.
fn notice(code: u32, text: &str) -> Msg {
    Msg::Notice(wire::Notice {
        code,
        retry_after_s: 0,
        text: text.into(),
    })
}

/// The bytes of `value` as a protobuf varint.
fn varint(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 0x80 {
        bytes.push(u8::try_from(value & 0x7F).expect("seven bits") | 0x80);
        value >>= 7;
    }
    bytes.push(u8::try_from(value).expect("below 0x80"));
    bytes
}

#[test]
fn a_member_stream_reconciles_both_ways() {
    // The server is a serial ahead and holds a newer record of the nas; the box re-signed its own record
    // and holds a newer record of the phone.
    let mut server = Server::new(state_of(&scene_at(2), &[(NAS, T0 + 50)]));
    let client_state = state_of(&scene_at(1), &[(BOX, T0 + 100), (PHONE, T0 + 70)]);
    let mut driver = Driver::new(member_config(), client_state, HelloKey::Identity(identity(BOX)));
    assert_eq!(driver.client.phase(), Phase::AwaitingAnswer);
    driver.converse(&mut server);

    assert_eq!(driver.client.phase(), Phase::Established);
    assert_eq!(server.refused_auth, 0);
    // One hello and one auth, then what the server lacked: the phone's record in an update and the box's own
    // record published apart, which the server acknowledges.
    assert_eq!(
        server.got,
        [
            MessageKind::Hello,
            MessageKind::Auth,
            MessageKind::Update,
            MessageKind::PublishRecord
        ]
    );
    assert_eq!(
        driver.events,
        [
            ControlOut::ServerTime(at(T0)),
            ControlOut::Established,
            ControlOut::Presence(vec![node(HUB), node(BOX)]),
            ControlOut::ServerTime(at(T0 + 1)),
            ControlOut::Ack(Stored::Record {
                node: node(BOX),
                seq: RecordSeq::from(T0 + 100)
            }),
        ]
    );
    // Both sides now hold the same roster and the newest record of every node.
    assert_eq!(driver.state.serial(), Some(Serial::from(2)));
    assert_eq!(driver.state.hash(), server.state.hash());
    for (id, seq) in [(BOX, T0 + 100), (NAS, T0 + 50), (PHONE, T0 + 70), (HUB, T0)] {
        for state in [&driver.state, &server.state] {
            let record = state.record(node(id)).expect("a record of every member");
            assert_eq!(record.object().seq(), RecordSeq::from(seq), "node {id}");
        }
    }
    let stats = driver.client.stats();
    assert_eq!((stats.updates_in, stats.updates_out, stats.skipped), (1, 1, 0));
}

#[test]
fn what_the_server_pushes_is_not_sent_back_and_a_local_change_goes_out_once() {
    let scene = scene_at(1);
    let mut server = Server::new(scene.state());
    let mut driver = Driver::new(member_config(), scene.state(), HelloKey::Identity(identity(BOX)));
    driver.converse(&mut server);
    assert_eq!(server.got, [MessageKind::Hello, MessageKind::Auth]);

    // The coordinator takes roster 2 from an admin and pushes it.
    let next = authority().sign(&validated(&scene_at(2).roster));
    let applied = server.state.apply_roster(next);
    assert!(applied.is_ok(), "{applied:?}");
    let push = framed(Msg::Update(wire::Update {
        roster_path: server
            .state
            .rosters_since(Serial::from(2))
            .map(Verified::to_wire)
            .collect(),
        ..Default::default()
    }));
    driver.step(ControlIn::Received(&push));
    assert_eq!(driver.state.serial(), Some(Serial::from(2)));
    assert_eq!(driver.to_server, [], "roster 2 came from the server");

    // The box re-signs its record: it goes out once, as `PublishRecord`.
    let resigned = identity(BOX).sign(&record_with_seq(BOX, T0 + 7));
    let _ok = driver.state.apply_record(resigned).expect("resigned record");
    driver.step(ControlIn::StateChanged);
    assert_eq!(kinds(&driver.to_server), [MessageKind::PublishRecord]);
    driver.to_server.clear();
    driver.step(ControlIn::StateChanged);
    assert_eq!(driver.to_server, []);
}

#[test]
fn a_roster_the_server_lacks_goes_out_in_an_update_in_rising_order() {
    let mut server = Server::new(scene_at(1).state());
    let mut client_state = scene_at(1).state();
    for serial in [2, 3] {
        let roster = authority().sign(&validated(&scene_at(serial).roster));
        let _ok = client_state.apply_roster(roster).expect("next roster");
    }
    let mut driver = Driver::new(member_config(), client_state, HelloKey::Identity(identity(BOX)));
    driver.converse(&mut server);
    assert_eq!(
        server.got[..3],
        [MessageKind::Hello, MessageKind::Auth, MessageKind::Update]
    );
    assert_eq!(server.state.serial(), Some(Serial::from(3)));
    assert_eq!(server.state.hash(), driver.state.hash());
}

#[test]
fn a_second_roster_of_the_servers_serial_goes_out_although_the_serials_are_equal() {
    // The same authority signed two rosters of serial 2 (ISSUES #15). The server holds one, the client both;
    // the heads name one serial and one hash, and the client sends the other roster.
    let held = scene_at(2);
    let mut contested = held.clone();
    let mut rival = held.roster.clone();
    rival.writer = "hopak 0.1.1".into();
    contested.rival = Some(rival);
    let mut server = Server::new(held.state());
    let client_state = contested.state();
    assert_eq!(client_state.rosters_since(Serial::from(2)).count(), 2);
    let mut driver = Driver::new(member_config(), client_state, HelloKey::Identity(identity(BOX)));
    driver.converse(&mut server);
    assert_eq!(
        server.got[..3],
        [MessageKind::Hello, MessageKind::Auth, MessageKind::Update]
    );
    assert_eq!(server.state.rosters_since(Serial::from(2)).count(), 2);
    assert_eq!(server.state.hash(), driver.state.hash());
}

#[test]
fn an_unauthenticated_stream_is_established_by_the_servers_hello() {
    let mut server = Server::new(state_of(&scene_at(2), &[]));
    server.unauthenticated = true;
    let client_state = state_of(&scene_at(1), &[(BOX, T0 + 100)]);
    let mut driver = Driver::new(local_config(), client_state, HelloKey::Identity(identity(BOX)));
    driver.converse(&mut server);
    assert_eq!(driver.client.phase(), Phase::Established);
    assert_eq!(
        server.got,
        [MessageKind::Hello, MessageKind::PublishRecord],
        "no auth on a local socket"
    );
    assert_eq!(driver.state.serial(), Some(Serial::from(2)));
    assert!(
        driver.events.contains(&ControlOut::Established),
        "{:?}",
        driver.events
    );
}

#[test]
fn an_unauthenticated_stream_sends_what_the_servers_hello_lacks_at_once() {
    // A server that answers with its heads and has nothing to send: the client's difference goes out with
    // no update to wait for.
    let state = state_of(&scene_at(2), &[(BOX, T0 + 100)]);
    let (mut client, _) = ControlClient::new(local_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    let heads = wire::Heads {
        roster_serial: 1,
        roster_hash: roster_hash(&validated(&scene_at(1).roster)).into(),
        record_seqs: Vec::new(),
        crl_number: 0,
    };
    let answer = framed(Msg::Hello(wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        heads: Some(heads),
        ..Default::default()
    }));
    let out = client.step(ms(1), ControlIn::Received(&answer), &state);
    let [ControlOut::Established, ControlOut::Send(bytes)] = out.as_slice() else {
        panic!("{out:?}");
    };
    let sent = messages(bytes);
    let [Msg::Update(update), Msg::PublishRecord(_)] = sent.as_slice() else {
        panic!("{sent:?}");
    };
    // Roster 2, and the records of the five other members; the box's own goes apart.
    assert_eq!((update.roster_path.len(), update.records.len()), (1, 5));
}

#[test]
fn a_servers_hello_of_another_mesh_ends_an_unauthenticated_stream() {
    let state = scene_at(1).state();
    let (mut client, _) = ControlClient::new(local_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    let other = framed(Msg::Hello(wire::Hello {
        mesh_id: vec![0xEE; 32],
        ..Default::default()
    }));
    let out = client.step(ms(1), ControlIn::Received(&other), &state);
    let source = Violation::OtherMesh;
    assert_eq!(out, [ControlOut::Closed(CloseReason::Protocol { source })]);
}

/// The newcomer's state: the roster its token pins, and nothing yet.
fn newcomer_state(scene: &Scene) -> TrustState {
    let roster = validated(&scene.roster);
    let anchor = Anchor::PinnedRoster {
        signer: authority().public_key(),
        serial: roster.serial(),
        hash: roster_hash(&roster),
    };
    TrustState::new(mesh(), anchor)
}

/// The newcomer's redemption and its first record, under its new identity key.
fn enrolment_objects() -> (hopak_trust::Signed<Redemption>, hopak_trust::Signed<NodeRecord>) {
    let redemption = wire::Redemption {
        mesh_id: mesh().into(),
        node_id: u32::from(NEWBOX),
        identity_pub: identity(NEWBOX).public_key().to_wire(),
        time: T0,
    };
    let redemption = Redemption::from_payload(encode_payload(&redemption).expect("short")).expect("valid");
    let mut record = common::record(NEWBOX);
    // The invite's WireGuard key is held; the newcomer's mesh key is a key of its own.
    record.wg_pub = rekeyed(NEWBOX).into();
    let record = NodeRecord::from_payload(encode_payload(&record).expect("short")).expect("valid");
    (
        credential(NEWBOX).sign(&redemption),
        identity(NEWBOX).sign(&record),
    )
}

#[test]
fn an_enrolment_stream_takes_rosters_only_and_sends_one_enrol() {
    let scene = scene_at(1);
    let mut server = Server::new(scene.state());
    // A server that breaks the rule and sends the newcomer records and presence as well.
    server.pushy = true;
    let mut driver = Driver::new(
        enrolment_config(),
        newcomer_state(&scene),
        HelloKey::Credential(credential(NEWBOX)),
    );
    let hello = messages(&driver.to_server);
    let [Msg::Hello(hello)] = hello.as_slice() else {
        panic!("{hello:?}");
    };
    assert_eq!(hello.node_id, u32::from(NEWBOX));
    assert_eq!(hello.heads.as_ref().map(|heads| heads.record_seqs.len()), Some(0));
    driver.converse(&mut server);

    assert_eq!(driver.client.phase(), Phase::Established);
    // The pinned roster arrived and was taken; the records and the presence list did not reach the driver.
    assert_eq!(driver.state.serial(), Some(Serial::from(1)));
    let [batch] = driver.batches.as_slice() else {
        panic!("{:?}", driver.batches);
    };
    assert_eq!((batch.rosters.len(), batch.records.len()), (1, 0));
    assert_eq!(
        driver.client.stats().dropped,
        6 + 1,
        "six records and the presence list"
    );
    assert!(
        !driver
            .events
            .iter()
            .any(|out| matches!(out, ControlOut::Presence(_))),
        "{:?}",
        driver.events
    );

    // The state changes, and still nothing but the enrolment goes out.
    let resigned = identity(BOX).sign(&record_with_seq(BOX, T0 + 9));
    let _ignored = driver.state.apply_record(resigned);
    driver.step(ControlIn::StateChanged);
    assert_eq!(driver.to_server, []);
    let (redemption, record) = enrolment_objects();
    let out = driver.client.enrol(redemption, record).expect("one enrol");
    driver.run(out);
    driver.converse(&mut server);
    assert_eq!(
        server.got,
        [MessageKind::Hello, MessageKind::Auth, MessageKind::Enrol]
    );
    assert_eq!(driver.events.last(), Some(&ControlOut::Ack(Stored::Nothing)));

    let (redemption, record) = enrolment_objects();
    let again = driver.client.enrol(redemption, record);
    assert!(matches!(again, Err(ControlError::EnrolSent)), "{again:?}");
}

#[test]
fn only_an_established_enrolment_stream_sends_an_enrol() {
    let state = scene_at(1).state();
    let (mut member, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    let (redemption, record) = enrolment_objects();
    let refused = member.enrol(redemption, record);
    assert!(matches!(refused, Err(ControlError::NotEnrolment)), "{refused:?}");

    let newcomer = newcomer_state(&scene_at(1));
    let nonce = HelloNonce::from_bytes(NONCE_C);
    let (mut client, _) = ControlClient::new(enrolment_config(), nonce, ms(0), &newcomer);
    let (redemption, record) = enrolment_objects();
    let early = client.enrol(redemption, record);
    let phase = Phase::AwaitingAnswer;
    assert!(
        matches!(early, Err(ControlError::NotEstablished { phase: p }) if p == phase),
        "{early:?}"
    );
}

#[test]
fn a_hello_signed_with_another_key_than_the_forms_is_refused() {
    let newcomer = newcomer_state(&scene_at(1));
    let nonce = HelloNonce::from_bytes(NONCE_C);
    let (mut client, _) = ControlClient::new(enrolment_config(), nonce, ms(0), &newcomer);
    let early = client.authenticate(identity(NEWBOX).sign_hello(mesh(), &hello_of(NEWBOX)), &newcomer);
    assert!(
        matches!(early, Err(ControlError::NoSignatureAsked { .. })),
        "{early:?}"
    );

    let out = client.step(
        ms(1),
        ControlIn::Received(&challenge(NONCE_S.to_vec())),
        &newcomer,
    );
    let [ControlOut::SignHello(hello)] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!(*hello, hello_of(NEWBOX));
    // The newcomer's identity key is not the invite credential key the enrolment form names.
    let wrong = client.authenticate(identity(NEWBOX).sign_hello(mesh(), hello), &newcomer);
    assert!(matches!(wrong, Err(ControlError::Signature { .. })), "{wrong:?}");
    assert_eq!(client.phase(), Phase::AwaitingSignature);
    let right = client.authenticate(credential(NEWBOX).sign_hello(mesh(), hello), &newcomer);
    let right = right.expect("the credential key signs");
    assert_eq!(kinds(&sent(&right)), [MessageKind::Auth]);
    assert_eq!(client.phase(), Phase::Authenticating);
}

/// The hello the enrolment stream signs.
fn hello_of(id: u8) -> HelloAuth {
    HelloAuth {
        coordinator: node(HUB),
        client: node(id),
        nonce_s: HelloNonce::from_bytes(NONCE_S),
        nonce_c: HelloNonce::from_bytes(NONCE_C),
        binding: invite_binding(),
    }
}

/// A `Challenge` frame with this nonce.
fn challenge(nonce_s: Vec<u8>) -> Vec<u8> {
    framed(Msg::Challenge(wire::Challenge {
        nonce_s,
        server_time: 0,
        heads: None,
    }))
}

/// A member client that has signed its hello and waits for the server to take it, at time 0.
fn authenticating(state: &TrustState) -> ControlClient {
    let (mut client, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), state);
    let out = client.step(ms(0), ControlIn::Received(&challenge(NONCE_S.to_vec())), state);
    let [ControlOut::SignHello(hello)] = out.as_slice() else {
        panic!("{out:?}");
    };
    let signature = identity(BOX).sign_hello(mesh(), hello);
    client
        .authenticate(signature, state)
        .expect("the identity key signs");
    client
}

/// A member client that the server took, at time `now`.
fn established(state: &TrustState, now: Mono) -> ControlClient {
    let mut client = authenticating(state);
    let out = client.step(
        now,
        ControlIn::Received(&framed(Msg::Update(wire::Update::default()))),
        state,
    );
    assert_eq!(out, [ControlOut::Established]);
    client
}

#[test]
fn a_second_challenge_is_skipped_and_never_signed() {
    let state = scene_at(1).state();
    let mut client = authenticating(&state);
    let out = client.step(ms(1), ControlIn::Received(&challenge(vec![0x77; 32])), &state);
    assert_eq!(out, []);
    assert_eq!(client.stats().skipped, 1);
    assert_eq!(client.phase(), Phase::Authenticating);
}

#[test]
fn a_challenge_without_a_nonce_of_32_bytes_ends_the_session() {
    let state = scene_at(1).state();
    let (mut client, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    let out = client.step(ms(1), ControlIn::Received(&challenge(vec![1; 31])), &state);
    let source = Violation::Nonce { got: 31 };
    assert_eq!(out, [ControlOut::Closed(CloseReason::Protocol { source })]);
    assert_eq!(client.next_deadline(), None);
}

#[test]
fn a_message_out_of_place_in_the_handshake_ends_the_session() {
    let state = scene_at(1).state();
    let (mut client, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    let update = framed(Msg::Update(wire::Update::default()));
    let out = client.step(ms(1), ControlIn::Received(&update), &state);
    let source = Violation::Unexpected {
        phase: Phase::AwaitingAnswer,
        got: MessageKind::Update,
    };
    assert_eq!(out, [ControlOut::Closed(CloseReason::Protocol { source })]);
}

#[test]
fn a_notice_in_the_handshake_refuses_the_session_with_the_servers_hint() {
    let state = scene_at(1).state();
    let mut client = authenticating(&state);
    let busy = framed(Msg::Notice(wire::Notice {
        code: 1,
        retry_after_s: 7,
        text: "the coordinator is busy".into(),
    }));
    let out = client.step(ms(1), ControlIn::Received(&busy), &state);
    let retry_after = Some(Duration::from_secs(7));
    let notice = hopak_core::control::Notice {
        kind: NoticeKind::Code(NoticeCode::Overload),
        retry_after,
        text: "the coordinator is busy".into(),
    };
    assert_eq!(
        out,
        [
            ControlOut::Notice(notice),
            ControlOut::Closed(CloseReason::Refused { retry_after })
        ]
    );
}

#[test]
fn notice_codes_keep_zero_as_refused_and_an_unknown_code_as_it_came() {
    let state = scene_at(1).state();
    let mut client = established(&state, ms(0));
    let mut bytes = framed(notice(0, "the record is held out of force"));
    bytes.extend(framed(notice(9, "")));
    let out = client.step(ms(1), ControlIn::Received(&bytes), &state);
    let kinds: Vec<NoticeKind> = out
        .iter()
        .map(|out| match out {
            ControlOut::Notice(notice) => notice.kind,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, [NoticeKind::Refused, NoticeKind::Unknown(9)]);
    assert_eq!(client.phase(), Phase::Established);
}

#[test]
fn the_handshake_times_out_at_its_limit_and_not_before_on_every_form() {
    let state = scene_at(1).state();
    assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(10));
    for config in [member_config(), enrolment_config(), local_config()] {
        let (mut client, _) =
            ControlClient::new(config.clone(), HelloNonce::from_bytes(NONCE_C), ms(500), &state);
        let limit = ms(500).saturating_add(HANDSHAKE_TIMEOUT);
        assert_eq!(client.next_deadline(), Some(limit), "{:?}", config.form);
        // The enrolment form's silence limit does not apply before the session is established.
        let silent = ms(500).saturating_add(ENROL_SILENCE_LIMIT);
        assert_eq!(client.step(silent, ControlIn::Tick, &state), []);
        let before = Mono::from_origin(limit.since_origin().saturating_sub(Duration::from_millis(1)));
        assert_eq!(client.step(before, ControlIn::Tick, &state), []);
        let secs = HANDSHAKE_TIMEOUT.as_secs();
        assert_eq!(
            client.step(limit, ControlIn::Tick, &state),
            [ControlOut::Closed(CloseReason::HandshakeTimedOut { secs })],
            "{:?}",
            config.form
        );
        assert_eq!(client.step(limit, ControlIn::Tick, &state), []);
    }
}

#[test]
fn an_established_session_pings_every_55_s_and_ends_after_165_s_of_silence() {
    let state = scene_at(1).state();
    let start = ms(10_000);
    let mut client = established(&state, start);
    let first = start.saturating_add(PING_INTERVAL);
    assert_eq!(client.next_deadline(), Some(first));
    let early = Mono::from_origin(first.since_origin().saturating_sub(Duration::from_millis(1)));
    assert_eq!(client.step(early, ControlIn::Tick, &state), []);
    let pinged = client.step(first, ControlIn::Tick, &state);
    assert_eq!(kinds(&sent(&pinged)), [MessageKind::Ping]);
    // A pong postpones the end of the session, a ping is due 55 s after the last one.
    let pong_at = first.saturating_add(Duration::from_secs(1));
    let pong = framed(Msg::Pong(wire::Pong {}));
    assert_eq!(client.step(pong_at, ControlIn::Received(&pong), &state), []);
    assert_eq!(client.next_deadline(), Some(first.saturating_add(PING_INTERVAL)));

    // From then on the server is silent: three more pings go out, then the session ends.
    let mut now = first;
    for _ in 0..3 {
        now = now.saturating_add(PING_INTERVAL);
        assert_eq!(client.next_deadline(), Some(now));
        assert_eq!(
            kinds(&sent(&client.step(now, ControlIn::Tick, &state))),
            [MessageKind::Ping]
        );
    }
    let silent = pong_at.saturating_add(SILENCE_LIMIT);
    assert_eq!(client.next_deadline(), Some(silent));
    let secs = SILENCE_LIMIT.as_secs();
    assert_eq!(
        client.step(silent, ControlIn::Tick, &state),
        [ControlOut::Closed(CloseReason::Silent { secs })]
    );
    assert_eq!(client.next_deadline(), None);
}

/// An enrolment client that the server took, at time `now`, opened then too.
fn enrolment_established(state: &TrustState, now: Mono) -> ControlClient {
    let nonce = HelloNonce::from_bytes(NONCE_C);
    let (mut client, _) = ControlClient::new(enrolment_config(), nonce, now, state);
    let out = client.step(now, ControlIn::Received(&challenge(NONCE_S.to_vec())), state);
    let [ControlOut::SignHello(hello)] = out.as_slice() else {
        panic!("{out:?}");
    };
    let signature = credential(NEWBOX).sign_hello(mesh(), hello);
    let out = client
        .authenticate(signature, state)
        .expect("the credential key signs");
    assert_eq!(kinds(&sent(&out)), [MessageKind::Auth]);
    let update = framed(Msg::Update(wire::Update::default()));
    let out = client.step(now, ControlIn::Received(&update), state);
    assert_eq!(out, [ControlOut::Established]);
    client
}

#[test]
fn an_enrolment_stream_pings_every_2_s_and_ends_after_8_s_of_silence() {
    assert_eq!(
        (ENROL_PING_INTERVAL, ENROL_SILENCE_LIMIT),
        (Duration::from_secs(2), Duration::from_secs(8))
    );
    let state = newcomer_state(&scene_at(1));
    let start = ms(10_000);
    let mut client = enrolment_established(&state, start);
    let first = start.saturating_add(ENROL_PING_INTERVAL);
    assert_eq!(client.next_deadline(), Some(first));
    let early = Mono::from_origin(first.since_origin().saturating_sub(Duration::from_millis(1)));
    assert_eq!(client.step(early, ControlIn::Tick, &state), []);
    let pinged = client.step(first, ControlIn::Tick, &state);
    assert_eq!(kinds(&sent(&pinged)), [MessageKind::Ping]);
    // A pong postpones the end of the session; a ping is due 2 s after the last one.
    let pong_at = first.saturating_add(Duration::from_secs(1));
    let pong = framed(Msg::Pong(wire::Pong {}));
    assert_eq!(client.step(pong_at, ControlIn::Received(&pong), &state), []);
    assert_eq!(
        client.next_deadline(),
        Some(first.saturating_add(ENROL_PING_INTERVAL))
    );

    // From then on the server is silent, as it is once the hub has removed the invite peer: four more pings
    // go out, at 1, 3, 5 and 7 s after the pong, then the session ends 8 s after it, and not 1 ms before.
    let mut now = first;
    for _ in 0..4 {
        now = now.saturating_add(ENROL_PING_INTERVAL);
        assert_eq!(client.next_deadline(), Some(now));
        assert_eq!(
            kinds(&sent(&client.step(now, ControlIn::Tick, &state))),
            [MessageKind::Ping]
        );
    }
    let silent = pong_at.saturating_add(ENROL_SILENCE_LIMIT);
    assert_eq!(client.next_deadline(), Some(silent));
    let before = Mono::from_origin(silent.since_origin().saturating_sub(Duration::from_millis(1)));
    assert_eq!(client.step(before, ControlIn::Tick, &state), []);
    assert_eq!(client.phase(), Phase::Established);
    assert_eq!(
        client.step(silent, ControlIn::Tick, &state),
        [ControlOut::Closed(CloseReason::Silent { secs: 8 })]
    );
    assert_eq!(client.next_deadline(), None);
}

#[test]
fn a_member_stream_keeps_its_55_s_pings_where_an_enrolment_stream_has_ended() {
    let start = ms(0);
    let state = scene_at(1).state();
    let mut member = established(&state, start);
    let newcomer = newcomer_state(&scene_at(1));
    let mut enrolment = enrolment_established(&newcomer, start);
    let silent = start.saturating_add(ENROL_SILENCE_LIMIT);
    assert_eq!(member.step(silent, ControlIn::Tick, &state), []);
    assert_eq!(member.next_deadline(), Some(start.saturating_add(PING_INTERVAL)));
    let mut out = Vec::new();
    let mut now = start;
    while now < silent {
        now = enrolment.next_deadline().expect("open until the limit");
        out = enrolment.step(now, ControlIn::Tick, &newcomer);
    }
    assert_eq!(now, silent);
    assert_eq!(out, [ControlOut::Closed(CloseReason::Silent { secs: 8 })]);
    assert_eq!(member.phase(), Phase::Established);
}

#[test]
fn a_control_listener_from_a_server_ends_the_handshake_and_is_skipped_once_established() {
    let state = scene_at(1).state();
    let listener = framed(Msg::ControlListener(wire::ControlListener {}));
    let nonce = HelloNonce::from_bytes(NONCE_C);
    // Only the coordinator takes it, from the agent on its own host; from a server it has no place.
    let (mut opening, _) = ControlClient::new(member_config(), nonce, ms(0), &state);
    let (mut local, _) = ControlClient::new(local_config(), nonce, ms(0), &state);
    let mut signing = opening_challenged(&state);
    let mut authenticating = authenticating(&state);
    let phases = [
        (&mut opening, Phase::AwaitingAnswer),
        (&mut local, Phase::AwaitingAnswer),
        (&mut signing, Phase::AwaitingSignature),
        (&mut authenticating, Phase::Authenticating),
    ];
    for (client, phase) in phases {
        let out = client.step(ms(1), ControlIn::Received(&listener), &state);
        let source = Violation::Unexpected {
            phase,
            got: MessageKind::ControlListener,
        };
        assert_eq!(out, [ControlOut::Closed(CloseReason::Protocol { source })]);
    }

    let (mut answered, _) = ControlClient::new(local_config(), nonce, ms(0), &state);
    let hello = framed(Msg::Hello(wire::Hello::default()));
    answered.step(ms(0), ControlIn::Received(&hello), &state);
    let newcomer = newcomer_state(&scene_at(1));
    let sessions = [
        (established(&state, ms(0)), &state),
        (answered, &state),
        (enrolment_established(&newcomer, ms(0)), &newcomer),
    ];
    for (mut client, state) in sessions {
        assert_eq!(client.phase(), Phase::Established);
        let mut bytes = listener.clone();
        bytes.extend(framed(Msg::Ping(wire::Ping {})));
        let out = client.step(ms(1), ControlIn::Received(&bytes), state);
        // Skipped and counted; the ping after it is answered as ever.
        assert_eq!(kinds(&sent(&out)), [MessageKind::Pong]);
        assert_eq!(client.stats().skipped, 1);
        assert_eq!(client.phase(), Phase::Established);
    }
}

#[test]
fn the_serial_the_server_holds_rises_with_the_rosters_that_go_either_way() {
    // The client holds rosters 1 and 2; the server's heads name roster 1.
    let mut state = scene_at(1).state();
    let _ok = state
        .apply_roster(authority().sign(&validated(&scene_at(2).roster)))
        .expect("serial 2");
    let (mut client, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    assert_eq!(client.server_serial(), None, "no heads before the challenge");
    let heads = wire::Heads {
        roster_serial: 1,
        roster_hash: roster_hash(&validated(&scene_at(1).roster)).into(),
        record_seqs: Vec::new(),
        crl_number: 0,
    };
    let challenge = framed(Msg::Challenge(wire::Challenge {
        nonce_s: NONCE_S.to_vec(),
        server_time: 0,
        heads: Some(heads),
    }));
    let out = client.step(ms(1), ControlIn::Received(&challenge), &state);
    let [ControlOut::SignHello(hello)] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!(client.server_serial(), Some(Serial::from(1)));

    // The client sends roster 2 with its `Auth`.
    let signature = identity(BOX).sign_hello(mesh(), hello);
    let out = client
        .authenticate(signature, &state)
        .expect("the identity key signs");
    let sent = messages(&sent(&out));
    assert!(
        matches!(sent.as_slice(), [Msg::Auth(_), Msg::Update(update), ..] if update.roster_path.len() == 1),
        "{sent:?}"
    );
    assert_eq!(client.server_serial(), Some(Serial::from(2)));

    // The server sends roster 3. The client reads no payload, so the serial counts once the driver has
    // applied the roster and said so.
    let mut server = scene_at(1).state();
    for serial in [2, 3] {
        let _ok = server
            .apply_roster(authority().sign(&validated(&scene_at(serial).roster)))
            .expect("next roster");
    }
    let push = framed(Msg::Update(wire::Update {
        roster_path: server
            .rosters_since(Serial::from(3))
            .map(Verified::to_wire)
            .collect(),
        ..Default::default()
    }));
    let out = client.step(ms(2), ControlIn::Received(&push), &state);
    let [ControlOut::Established, ControlOut::Received(batch)] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!(client.server_serial(), Some(Serial::from(2)));
    let applied = state.apply_batch(batch.clone());
    assert_eq!(state.serial(), Some(Serial::from(3)), "{applied:?}");
    let out = client.step(ms(3), ControlIn::StateChanged, &state);
    assert_eq!(out, [], "roster 3 came from the server");
    assert_eq!(client.server_serial(), Some(Serial::from(3)));
}

#[test]
fn the_serial_the_server_holds_stays_at_its_heads_on_an_enrolment_stream() {
    let scene = scene_at(1);
    let mut server = Server::new(scene.state());
    let mut driver = Driver::new(
        enrolment_config(),
        newcomer_state(&scene),
        HelloKey::Credential(credential(NEWBOX)),
    );
    assert_eq!(driver.client.server_serial(), None);
    driver.converse(&mut server);
    assert_eq!(driver.state.serial(), Some(Serial::from(1)));
    assert_eq!(driver.client.server_serial(), Some(Serial::from(1)));

    // The coordinator pushes roster 2. The newcomer applies it, but its stream sends nothing back and keeps
    // no memory of what arrived, so what it believes the server holds stays at the server's heads.
    let _ok = server
        .state
        .apply_roster(authority().sign(&validated(&scene_at(2).roster)))
        .expect("serial 2");
    let push = framed(Msg::Update(wire::Update {
        roster_path: server
            .state
            .rosters_since(Serial::from(2))
            .map(Verified::to_wire)
            .collect(),
        ..Default::default()
    }));
    driver.step(ControlIn::Received(&push));
    assert_eq!(driver.state.serial(), Some(Serial::from(2)));
    assert_eq!(driver.to_server, []);
    assert_eq!(driver.client.server_serial(), Some(Serial::from(1)));
}

#[test]
fn a_ping_from_the_server_is_answered_in_every_phase() {
    let state = scene_at(1).state();
    let ping = framed(Msg::Ping(wire::Ping {}));
    let (mut opening, _) =
        ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    let mut signing = opening_challenged(&state);
    let mut authenticating = authenticating(&state);
    let mut established = established(&state, ms(0));
    for client in [&mut opening, &mut signing, &mut authenticating, &mut established] {
        let out = client.step(ms(1), ControlIn::Received(&ping), &state);
        assert_eq!(kinds(&sent(&out)), [MessageKind::Pong], "{:?}", client.phase());
    }
}

/// A member client that was challenged and has not signed yet.
fn opening_challenged(state: &TrustState) -> ControlClient {
    let (mut client, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), state);
    let out = client.step(ms(0), ControlIn::Received(&challenge(NONCE_S.to_vec())), state);
    assert!(matches!(out.as_slice(), [ControlOut::SignHello(_)]), "{out:?}");
    client
}

#[test]
fn a_length_prefix_over_256_kib_ends_the_stream_and_nothing_after_it_is_read() {
    let state = scene_at(1).state();
    let mut client = established(&state, ms(0));
    let over = u32::try_from(MAX_FRAME_LEN + 1).expect("fits");
    let mut bytes = over.to_be_bytes().to_vec();
    bytes.extend(framed(Msg::Ping(wire::Ping {})));
    let out = client.step(ms(1), ControlIn::Received(&bytes), &state);
    let source = FrameError::TooLong {
        len: MAX_FRAME_LEN + 1,
    };
    assert_eq!(out, [ControlOut::Closed(CloseReason::Framing { source })]);
    let ping = framed(Msg::Ping(wire::Ping {}));
    assert_eq!(client.step(ms(2), ControlIn::Received(&ping), &state), []);
}

#[test]
fn a_length_prefix_at_256_kib_is_a_frame_like_any_other() {
    let state = scene_at(1).state();
    let mut client = established(&state, ms(0));
    // A frame of exactly the limit: an envelope with an unknown field of 256 KiB less its own header.
    let field = MAX_FRAME_LEN - 1 - 3;
    let mut body = vec![0x7A];
    body.extend(varint(field));
    assert_eq!(body.len(), 4, "a tag and three bytes of length");
    body.resize(MAX_FRAME_LEN, 0);
    let mut bytes = u32::try_from(body.len()).expect("fits").to_be_bytes().to_vec();
    bytes.extend(body);
    bytes.extend(framed(Msg::Ping(wire::Ping {})));
    let out = client.step(ms(1), ControlIn::Received(&bytes), &state);
    assert_eq!(kinds(&sent(&out)), [MessageKind::Pong]);
    assert_eq!(client.stats().skipped, 1, "the envelope holds no known message");
}

#[test]
fn an_update_of_more_than_1024_objects_is_refused_before_it_is_decoded_and_the_stream_goes_on() {
    let state = scene_at(1).state();
    let mut client = established(&state, ms(0));
    // An `Update` (envelope field 4) of 1025 empty `Signed` in `roster_path`, written by hand: the encoder
    // refuses to write it.
    let objects: Vec<u8> = [0x0A, 0x00].repeat(1025);
    let len = objects.len();
    let mut body = vec![0x22];
    body.extend(varint(len));
    body.extend(objects);
    assert!(matches!(
        decode_envelope(&body),
        Err(FrameError::TooManyObjects { got: 1025 })
    ));
    let mut bytes = u32::try_from(body.len()).expect("fits").to_be_bytes().to_vec();
    bytes.extend(body);
    bytes.extend(framed(Msg::Ping(wire::Ping {})));
    let out = client.step(ms(1), ControlIn::Received(&bytes), &state);
    assert_eq!(
        kinds(&sent(&out)),
        [MessageKind::Pong],
        "no batch, and the next frame is read"
    );
    // The challenge and the empty update that established the session, then the two frames here.
    let counted = client.stats();
    assert_eq!(
        (counted.frames_in, counted.skipped, counted.updates_in),
        (4, 1, 1)
    );
}

#[test]
fn a_stream_that_ends_says_whether_it_ended_inside_a_frame() {
    let state = scene_at(1).state();
    let mut between = established(&state, ms(0));
    let out = between.step(ms(1), ControlIn::Ended, &state);
    assert_eq!(out, [ControlOut::Closed(CloseReason::Ended { mid_frame: false })]);
    let mut inside = established(&state, ms(0));
    assert_eq!(
        inside.step(ms(1), ControlIn::Received(&[0, 0, 0, 9, 1]), &state),
        []
    );
    let out = inside.step(ms(2), ControlIn::Ended, &state);
    assert_eq!(out, [ControlOut::Closed(CloseReason::Ended { mid_frame: true })]);
}

/// One thing that happens to an enrolment stream in the property test below.
#[derive(Debug, Clone)]
enum Event {
    Advance(u64),
    Tick,
    StateChanged,
    ServerUpdate,
    ServerPing,
    ServerChallenge,
    ServerConflict,
    Enrol,
    Bytes(Vec<u8>),
}

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (0_u64..100_000).prop_map(Event::Advance),
        Just(Event::Tick),
        Just(Event::StateChanged),
        Just(Event::ServerUpdate),
        Just(Event::ServerPing),
        Just(Event::ServerChallenge),
        Just(Event::ServerConflict),
        Just(Event::Enrol),
        proptest::collection::vec(any::<u8>(), 0..64).prop_map(Event::Bytes),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever its state holds and whatever arrives, an enrolment stream sends its hello, its auth, at
    /// most one enrol, and keep-alives; and the member form, for the same events, never an enrol.
    #[test]
    fn an_enrolment_stream_sends_nothing_but_hello_auth_enrol_and_keepalives(
        events in proptest::collection::vec(event(), 0..24),
    ) {
        let scene = scene_at(1);
        let full = state_of(&scene, &[(BOX, T0 + 3)]);
        let update = framed(Msg::Update(wire::Update {
            roster_path: full.rosters_since(Serial::from(0)).map(Verified::to_wire).collect(),
            records: full.records().map(Verified::to_wire).collect(),
            ..Default::default()
        }));
        let conflict = framed(Msg::Conflict(wire::Conflict {
            roster: full.roster().map(Verified::to_wire),
        }));
        let mut driver = Driver::new(enrolment_config(), full, HelloKey::Credential(credential(NEWBOX)));
        let mut written = std::mem::take(&mut driver.to_server);
        let mut answered = false;
        for event in events {
            match event {
                Event::Advance(millis) => {
                    driver.now = driver.now.saturating_add(Duration::from_millis(millis));
                }
                Event::Tick => driver.step(ControlIn::Tick),
                Event::StateChanged => driver.step(ControlIn::StateChanged),
                Event::ServerUpdate => driver.step(ControlIn::Received(&update)),
                Event::ServerPing => driver.step(ControlIn::Received(&framed(Msg::Ping(wire::Ping {})))),
                Event::ServerChallenge if !answered => {
                    answered = true;
                    driver.step(ControlIn::Received(&challenge(NONCE_S.to_vec())));
                }
                Event::ServerChallenge => driver.step(ControlIn::Received(&challenge(vec![2; 32]))),
                Event::ServerConflict => driver.step(ControlIn::Received(&conflict)),
                Event::Enrol => {
                    let (redemption, record) = enrolment_objects();
                    if let Ok(out) = driver.client.enrol(redemption, record) {
                        driver.run(out);
                    }
                }
                Event::Bytes(bytes) => driver.step(ControlIn::Received(&bytes)),
            }
            written.extend(std::mem::take(&mut driver.to_server));
        }
        let sent = kinds(&written);
        let count = |kind| sent.iter().filter(|sent| **sent == kind).count();
        let allowed = [
            MessageKind::Hello, MessageKind::Auth, MessageKind::Enrol, MessageKind::Ping, MessageKind::Pong,
        ];
        prop_assert!(sent.iter().all(|kind| allowed.contains(kind)), "{:?}", sent);
        prop_assert_eq!(count(MessageKind::Hello), 1);
        prop_assert!(count(MessageKind::Auth) <= 1 && count(MessageKind::Enrol) <= 1, "{:?}", sent);
        prop_assert!(
            !driver.batches.iter().any(|batch| !batch.records.is_empty() || !batch.freshness.is_empty()),
            "only rosters reach the driver"
        );
        prop_assert!(
            !driver.events.iter().any(|out| matches!(out, ControlOut::Conflict(_) | ControlOut::Presence(_))),
            "{:?}", driver.events
        );
    }

    /// Arbitrary bytes, in arbitrary pieces, into a client of each form in each phase never panic, never
    /// make it write a partial frame, and after the session closed make it say nothing at all.
    #[test]
    fn arbitrary_bytes_into_the_client_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        piece in 1_usize..300,
        which in 0_usize..5,
    ) {
        let state = scene_at(1).state();
        let nonce = HelloNonce::from_bytes(NONCE_C);
        let mut client = match which {
            0 => ControlClient::new(member_config(), nonce, ms(0), &state).0,
            1 => ControlClient::new(local_config(), nonce, ms(0), &state).0,
            2 => opening_challenged(&state),
            3 => authenticating(&state),
            _ => established(&state, ms(0)),
        };
        let mut closed = false;
        for (n, chunk) in bytes.chunks(piece).enumerate() {
            let now = ms(u64::try_from(n).unwrap_or(u64::MAX));
            let out = client.step(now, ControlIn::Received(chunk), &state);
            if closed {
                prop_assert_eq!(out, Vec::new());
                continue;
            }
            for output in &out {
                if let ControlOut::Send(written) = output {
                    // Whole frames only: `messages` asserts it.
                    let _ = messages(written);
                }
            }
            closed = matches!(out.last(), Some(ControlOut::Closed(_)));
            prop_assert_eq!(closed, client.phase() == Phase::Closed);
            prop_assert_eq!(client.next_deadline().is_none(), closed);
        }
    }

    /// A driver that ticks at every deadline the client names always gets either an output or a later
    /// deadline, so it never spins; and the session ends in the end.
    #[test]
    fn ticking_at_each_deadline_makes_progress(start in 0_u64..1_000_000, which in 0_usize..4) {
        let state = scene_at(1).state();
        let nonce = HelloNonce::from_bytes(NONCE_C);
        let mut client = match which {
            0 => ControlClient::new(member_config(), nonce, ms(start), &state).0,
            1 => ControlClient::new(enrolment_config(), nonce, ms(start), &state).0,
            2 => established(&state, ms(start)),
            _ => enrolment_established(&newcomer_state(&scene_at(1)), ms(start)),
        };
        let mut steps = 0;
        while let Some(deadline) = client.next_deadline() {
            let out = client.step(deadline, ControlIn::Tick, &state);
            let next = client.next_deadline();
            prop_assert!(!out.is_empty() || next.is_none_or(|next| next > deadline), "{:?}", out);
            steps += 1;
            prop_assert!(steps < 10, "the session ends after the silence limit");
        }
    }
}

#[test]
fn a_step_that_ends_the_session_asks_for_no_signature() {
    let state = scene_at(1).state();
    let (mut client, _) = ControlClient::new(member_config(), HelloNonce::from_bytes(NONCE_C), ms(0), &state);
    // A challenge, then in the same piece a message that has no place before the `Auth`.
    let mut bytes = challenge(NONCE_S.to_vec());
    bytes.extend(framed(Msg::Update(wire::Update::default())));
    let out = client.step(ms(1), ControlIn::Received(&bytes), &state);
    let source = Violation::Unexpected {
        phase: Phase::AwaitingSignature,
        got: MessageKind::Update,
    };
    assert_eq!(out, [ControlOut::Closed(CloseReason::Protocol { source })]);
    let late = client.authenticate(identity(BOX).sign_hello(mesh(), &hello_of(BOX)), &state);
    assert!(
        matches!(late, Err(ControlError::NoSignatureAsked { .. })),
        "{late:?}"
    );
}

/// The loop of the fuzz target `control` (`crates/hopak-core/fuzz/fuzz_targets/control.rs`), so that its
/// seeds run with the gate: the first byte chooses the form, the second the size of the pieces, the third
/// the seconds between them.
fn replay(data: &[u8]) {
    let Some((&[form, piece, step], stream)) = data.split_first_chunk::<3>() else {
        return;
    };
    // Test data, the key of the fuzz target: it never configured a device.
    let key = CredentialSecretKey::from_bytes(&[0x81; 32]);
    let state = TrustState::new(
        mesh(),
        Anchor::AuthorityKey {
            key: key.public_key(),
        },
    );
    let wg = |fill| hopak_trust::WgSecretKey::from_bytes(&[fill; 32]).public_key();
    let auth = AuthParams {
        coordinator: node(HUB),
        binding: ChannelBinding::from_wg_keys(&wg(0x41), &wg(0x5E)),
        signer: key.public_key(),
    };
    let form = match form % 3 {
        0 => Form::Member(auth),
        1 => Form::Enrolment(auth),
        _ => Form::Unauthenticated,
    };
    let enrolment = matches!(form, Form::Enrolment(_));
    let config = ClientConfig {
        mesh: mesh(),
        node: node(NEWBOX),
        cap: 1,
        form,
    };
    let mut now = Mono::ZERO;
    let (mut client, mut pending) = ControlClient::new(config, HelloNonce::from_bytes(NONCE_C), now, &state);
    for chunk in stream.chunks(usize::from(piece).max(1)) {
        now = now.saturating_add(Duration::from_secs(u64::from(step)));
        pending.extend(client.step(now, ControlIn::Tick, &state));
        let was_closed = client.phase() == Phase::Closed;
        let out = client.step(now, ControlIn::Received(chunk), &state);
        assert!(
            !was_closed || out.is_empty(),
            "a closed session said more: {out:?}"
        );
        pending.extend(out);
        while let Some(output) = (!pending.is_empty()).then(|| pending.remove(0)) {
            match output {
                ControlOut::Send(bytes) => {
                    for kind in kinds(&bytes) {
                        let allowed = [
                            MessageKind::Hello,
                            MessageKind::Auth,
                            MessageKind::Enrol,
                            MessageKind::Ping,
                            MessageKind::Pong,
                        ];
                        assert!(!enrolment || allowed.contains(&kind), "{kind}");
                    }
                }
                ControlOut::SignHello(hello) => {
                    let signature = key.sign_hello(mesh(), &hello);
                    pending.extend(
                        client
                            .authenticate(signature, &state)
                            .expect("the form's key signs"),
                    );
                }
                ControlOut::Received(batch) => {
                    assert!(!enrolment || (batch.records.is_empty() && batch.freshness.is_empty()));
                    pending.extend(client.step(now, ControlIn::StateChanged, &state));
                }
                ControlOut::Presence(_) | ControlOut::Conflict(_) => assert!(!enrolment),
                ControlOut::Closed(_) => assert_eq!(client.phase(), Phase::Closed),
                ControlOut::Established
                | ControlOut::ServerTime(_)
                | ControlOut::Ack(_)
                | ControlOut::Notice(_) => {}
            }
        }
        assert_eq!(client.next_deadline().is_none(), client.phase() == Phase::Closed);
    }
}

#[test]
fn the_seeds_of_the_fuzz_target_replay_without_a_failure() {
    let seeds: [&[u8]; 3] = [
        include_bytes!("../fuzz/corpus/control/member-challenge-update-ping"),
        include_bytes!("../fuzz/corpus/control/enrolment-challenge-update"),
        include_bytes!("../fuzz/corpus/control/local-hello-notice"),
    ];
    for seed in seeds {
        replay(seed);
        // Every piece size and form over the same frames.
        let (head, frames) = seed.split_at(3);
        for form in 0..3 {
            for piece in 1..=u8::try_from(frames.len().min(64)).expect("short") {
                let mut input = vec![form, piece, head[2]];
                input.extend(frames);
                replay(&input);
            }
        }
    }
}
