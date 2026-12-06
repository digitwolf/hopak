//! Hostile input on the TCP control stream (DESIGN.md sections 4.2 and 12.4), as property tests: arbitrary
//! hellos and peer addresses never admit a stream that the roster and the source do not name, and arbitrary
//! bytes before an `Auth` never open a session, never store anything and never end anything but the session.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use common::{BOX, HUB_NODE, Join, NEWBOX, T0, anchor, app, box_record, db, join_roster, mesh, node, now};
use hopak_coord::control::{
    self, ControlContext, ControlEnd, ControlLimits, Handshakes, Nonces, Presence, StreamForm,
};
use hopak_coord::{Origin, SessionError, Store, StoreService};
use hopak_proto::frame::{FrameDecoder, decode_envelope, encode};
use hopak_proto::wire::envelope::Msg;
use hopak_proto::wire::{self, Envelope};
use hopak_trust::{HelloNonce, TrustState};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

fn clock() -> hopak_proto::WallTime {
    now()
}

/// The verified state of the join mesh: the hub, the box and the invite, with the records of the hub and the
/// box. Built once for the test binary.
fn state() -> &'static TrustState {
    static STATE: OnceLock<TrustState> = OnceLock::new();
    STATE.get_or_init(|| {
        let mut state = TrustState::new(mesh(), anchor());
        let report = state.apply_batch(hopak_trust::Batch {
            rosters: vec![join_roster(1, Join::Invited)],
            records: vec![common::signed_record(T0), box_record(T0)],
            freshness: Vec::new(),
            crls: Vec::new(),
        });
        assert_eq!(report.refused(), 0);
        state
    })
}

/// A peer address: a node's app address, its IPv4-mapped form, loopback, or any IPv6 address.
fn peer() -> impl Strategy<Value = SocketAddr> {
    prop_oneof![
        (1_u16..=40).prop_map(app),
        any::<[u8; 16]>().prop_map(|bytes| SocketAddr::new(IpAddr::V6(Ipv6Addr::from(bytes)), 40_000)),
        any::<[u8; 4]>().prop_map(|bytes| SocketAddr::new(IpAddr::from(bytes), 40_000)),
    ]
}

/// A hello: the mesh or other bytes, a node id near the fixture's or any, and a nonce of any length.
fn hello() -> impl Strategy<Value = wire::Hello> {
    let mesh_id = prop_oneof![
        Just(Vec::from(mesh())),
        proptest::collection::vec(any::<u8>(), 0..40)
    ];
    let node_id = prop_oneof![0_u32..=40, any::<u32>()];
    let nonce = proptest::collection::vec(any::<u8>(), 0..40);
    (mesh_id, node_id, nonce).prop_map(|(mesh_id, node_id, nonce_c)| wire::Hello {
        cap: 1,
        mesh_id,
        node_id,
        heads: None,
        nonce_c,
    })
}

proptest! {
    #[test]
    fn a_hello_is_admitted_only_from_the_app_address_of_a_member_or_an_open_invite(
        hello in hello(),
        peer in peer(),
        offset in 0_u64..2_000,
    ) {
        let state = state();
        let at = hopak_proto::WallTime::from(T0 + offset);
        if let Ok(admission) = control::admit(&hello, peer, Some(state), at) {
            prop_assert_eq!(peer.ip(), app(admission.node.get()).ip());
            prop_assert_eq!(hello.mesh_id.clone(), Vec::from(mesh()));
            prop_assert_eq!(hello.nonce_c.len(), HelloNonce::LEN);
            prop_assert_eq!(admission.coordinator, node(HUB_NODE));
            match admission.form {
                StreamForm::Member { identity } => {
                    let member = state.member(admission.node).expect("a member");
                    prop_assert_eq!(member.identity_key(), identity);
                }
                StreamForm::Enrolment { credential } => {
                    prop_assert_eq!(admission.node, node(NEWBOX));
                    prop_assert!(at < hopak_proto::WallTime::from(common::INVITE_CLOSES));
                    prop_assert_eq!(credential, common::credential().public_key());
                }
            }
        }
    }
}

/// A frame of an arbitrary body, with a length prefix that fits it.
fn framed_body(body: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

fn hello_frame(node: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    let hello = wire::Hello {
        cap: 1,
        mesh_id: mesh().into(),
        node_id: u32::from(node),
        heads: None,
        nonce_c: vec![1; 32],
    };
    encode(&Envelope::from(Msg::Hello(hello)), &mut frame).unwrap();
    frame
}

/// What a client sends: raw bytes, arbitrary frames, or a valid hello of the box followed by arbitrary
/// frames, which reach the step that waits for the `Auth`.
fn stream() -> impl Strategy<Value = Vec<u8>> {
    let bodies = proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..96), 0..6);
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..512),
        bodies
            .clone()
            .prop_map(|bodies| bodies.iter().flat_map(|body| framed_body(body)).collect()),
        bodies.clone().prop_map(|bodies| {
            let mut bytes = hello_frame(BOX);
            bytes.extend(bodies.iter().flat_map(|body| framed_body(body)));
            bytes
        }),
        // A hello of the box and an Auth of arbitrary bytes, which no key signed.
        (proptest::collection::vec(any::<u8>(), 0..80), bodies).prop_map(|(sig, bodies)| {
            let mut bytes = hello_frame(BOX);
            encode(&Envelope::from(Msg::Auth(wire::Auth { sig })), &mut bytes).unwrap();
            bytes.extend(bodies.iter().flat_map(|body| framed_body(body)));
            bytes
        }),
    ]
}

#[test]
fn arbitrary_bytes_before_an_auth_never_open_a_stream_or_store_anything() {
    // Paused time: a session that waits for more runs into its handshake time-out at once.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (service, owner, stop) = runtime.block_on(async {
        let mut store = Store::open(db(dir.path()), now()).unwrap();
        store.init_mesh(mesh(), anchor(), now()).unwrap();
        store
            .submit_roster(join_roster(1, Join::Invited), Origin::AdminSocket, now())
            .unwrap();
        for record in [common::signed_record(T0), box_record(T0)] {
            store.publish_record(record, Origin::AgentSocket, now()).unwrap();
        }
        let (service, owner) = StoreService::new(store, clock, Duration::from_secs(5));
        let (stop, _) = watch::channel(false);
        (service, tokio::spawn(owner.run()), stop)
    });
    let before = service.snapshot();
    let mut runner = TestRunner::new(Config {
        cases: 128,
        ..Config::default()
    });
    // The box's own address half the time, so that its hello is admitted and the Auth step is reached.
    let peers = prop_oneof![Just(app(BOX)), peer()];
    let result = runner.run(&(stream(), peers), |(bytes, peer)| {
        runtime.block_on(async {
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let ctx = ControlContext {
                store: service.clone(),
                nonces: Nonces::from_fn(|| HelloNonce::from_bytes([9; 32])),
                presence: Presence::new(),
                handshakes: Handshakes::new(),
                limits: ControlLimits::default(),
                stop: stop.subscribe(),
            };
            let session = tokio::spawn(control::serve(server, peer, ctx));
            client.write_all(&bytes).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            let ended = session.await.unwrap();
            match ended {
                Ok((ControlEnd::Closed | ControlEnd::ClosedMidFrame | ControlEnd::Refused(_), _))
                | Err(SessionError::Framing { .. } | SessionError::HandshakeTimedOut { .. }) => {}
                other => panic!("the session ended as no unauthenticated one may: {other:?}"),
            }
            let mut input = answer.as_slice();
            let mut decoder = FrameDecoder::new();
            while let Some(frame) = decoder.next_frame(&mut input).unwrap() {
                let msg = decode_envelope(&frame).unwrap();
                assert!(
                    matches!(msg, Msg::Challenge(_) | Msg::Notice(_)),
                    "an unauthenticated client is sent a challenge or a notice: {msg:?}"
                );
            }
        });
        Ok(())
    });
    result.unwrap();
    assert_eq!(*service.snapshot(), *before, "nothing was stored");
    drop(service);
    runtime.block_on(async {
        stop.send_replace(true);
        owner.await.unwrap().unwrap();
    });
}
