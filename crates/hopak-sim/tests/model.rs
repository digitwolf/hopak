//! The model WireGuard device against the list of DESIGN.md section 14, the same list the namespace rig
//! checks on the kernel and the engine: contract rows C1 to C7 of section 5.2, the counters of both
//! flavours, the keepalive timers and the pacing of handshakes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test"
)]

use std::net::SocketAddr;
use std::time::Duration;

use hopak_core::{IpNet, Mono, PeerOp, WgBackend};
use hopak_proto::NodeId;
use hopak_sim::rand::Rng;
use hopak_sim::scenario::{A, B, RELAY, Scenario, key};
use hopak_sim::wg::{Delivery, Flavour, ModelDevice, MsgKind, Outgoing, Payload, Wire, now_or_never};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn device(node: NodeId, flavour: Flavour) -> ModelDevice {
    let plan = Scenario::plan().unwrap();
    ModelDevice::new(
        node,
        key(node),
        51_821,
        flavour,
        plan,
        vec![RELAY],
        Rng::new(7, u64::from(node.get())),
    )
}

fn apply(dev: &mut ModelDevice, ops: &[PeerOp]) {
    now_or_never(WgBackend::apply(dev, ops)).unwrap().unwrap();
}

/// Adds `peer` to `dev` with these allowed addresses, keepalive and endpoint.
fn add(
    dev: &mut ModelDevice,
    peer: NodeId,
    allowed: Vec<IpNet>,
    keepalive_s: u16,
    endpoint: Option<SocketAddr>,
) {
    dev.know(peer, key(peer));
    apply(
        dev,
        &[PeerOp::Upsert {
            key: key(peer),
            psk: None,
            allowed_ips: allowed,
            keepalive_s,
            initial_endpoint: endpoint,
        }],
    );
}

fn stats(dev: &mut ModelDevice, peer: NodeId) -> hopak_core::PeerStats {
    let all = now_or_never(WgBackend::snapshot(dev)).unwrap().unwrap();
    all.into_iter().find(|s| s.key == key(peer)).unwrap()
}

/// Hands every datagram `from` sent to `to`, as if it came from `src`.
fn carry(from: &mut ModelDevice, to: &mut ModelDevice, src: SocketAddr) -> Vec<Outgoing> {
    let out = from.take_out();
    for datagram in &out {
        to.receive(Wire {
            src,
            dst: datagram.dst,
            msg: datagram.msg.clone(),
        });
    }
    out
}

/// `a` and `b` with a session, `a` at 192.0.2.1 and `b` at 192.0.2.2.
fn pair(flavour: Flavour) -> (ModelDevice, ModelDevice) {
    let (mut a, mut b) = (device(A, flavour), device(B, flavour));
    add(&mut a, B, Vec::new(), 0, Some(addr("192.0.2.2:51821")));
    add(&mut b, A, Vec::new(), 0, Some(addr("192.0.2.1:51821")));
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 0,
            len: 84,
        },
    );
    carry(&mut a, &mut b, addr("192.0.2.1:51821"));
    carry(&mut b, &mut a, addr("192.0.2.2:51821"));
    carry(&mut a, &mut b, addr("192.0.2.1:51821"));
    assert!(a.has_session(B) && b.has_session(A));
    (a, b)
}

#[test]
fn c1_every_authenticated_message_moves_the_endpoint_in_arrival_order() {
    let (mut a, mut b) = pair(Flavour::Kernel);
    // Two paths with different delays: the late datagram from the slow path arrives last and wins.
    b.send(
        A,
        Payload::App {
            flow: 1,
            seq: 0,
            len: 84,
        },
    );
    b.send(
        A,
        Payload::App {
            flow: 1,
            seq: 1,
            len: 84,
        },
    );
    let out = b.take_out();
    let [fast, slow] = out.as_slice() else {
        panic!("{out:?}")
    };
    a.receive(Wire {
        src: addr("198.51.100.7:4000"),
        dst: fast.dst,
        msg: fast.msg.clone(),
    });
    assert_eq!(a.endpoint(B), Some(addr("198.51.100.7:4000")));
    a.receive(Wire {
        src: addr("203.0.113.9:5000"),
        dst: slow.dst,
        msg: slow.msg.clone(),
    });
    assert_eq!(a.endpoint(B), Some(addr("203.0.113.9:5000")));
    // A message that does not authenticate (another receiver's key) moves nothing.
    let mut forged = slow.msg.clone();
    forged.to = key(RELAY);
    a.receive(Wire {
        src: addr("192.0.2.66:1"),
        dst: slow.dst,
        msg: forged,
    });
    assert_eq!(a.endpoint(B), Some(addr("203.0.113.9:5000")));
}

#[test]
fn c2_and_c3_a_written_endpoint_keeps_the_session_and_the_snapshot_shows_it() {
    let (mut a, mut b) = pair(Flavour::Kernel);
    let written = addr("198.51.100.20:6000");
    apply(
        &mut a,
        &[PeerOp::SetEndpoint {
            key: key(B),
            endpoint: written,
        }],
    );
    assert!(a.has_session(B));
    assert_eq!(stats(&mut a, B).endpoint, Some(written));
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 1,
            len: 84,
        },
    );
    let out = carry(&mut a, &mut b, addr("192.0.2.1:51821"));
    assert!(
        out.iter()
            .all(|o| o.dst == written && matches!(o.msg.kind, MsgKind::Data(_))),
        "{out:?}"
    );
    // SetEndpointIf writes only over the endpoint it expects.
    apply(
        &mut a,
        &[PeerOp::SetEndpointIf {
            key: key(B),
            expect: addr("192.0.2.99:1"),
            endpoint: addr("192.0.2.2:51821"),
        }],
    );
    assert_eq!(a.endpoint(B), Some(written));
    apply(
        &mut a,
        &[PeerOp::SetEndpointIf {
            key: key(B),
            expect: written,
            endpoint: addr("192.0.2.2:51821"),
        }],
    );
    assert_eq!(a.endpoint(B), Some(addr("192.0.2.2:51821")));
}

#[test]
fn c4_queued_data_starts_one_handshake_per_5_s_to_the_current_endpoint() {
    let mut a = device(A, Flavour::Kernel);
    add(&mut a, B, Vec::new(), 0, Some(addr("192.0.2.2:51821")));
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 0,
            len: 84,
        },
    );
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 1,
            len: 84,
        },
    );
    let out = a.take_out();
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(matches!(out[0].msg.kind, MsgKind::Init) && out[0].dst == addr("192.0.2.2:51821"));
    // The retry comes 5 s plus at most 333 ms later, and not before.
    a.set_now(Mono::from_millis(4_999));
    a.timers();
    assert_eq!(a.take_out(), []);
    let retry = a.next_timer().unwrap();
    assert!(
        retry >= Mono::from_millis(5_000) && retry <= Mono::from_millis(5_333),
        "{retry}"
    );
    a.set_now(retry);
    a.timers();
    let out = a.take_out();
    assert!(
        matches!(out.as_slice(), [o] if matches!(o.msg.kind, MsgKind::Init)),
        "{out:?}"
    );
    // The answer releases the staged queue in order.
    let mut b = device(B, Flavour::Kernel);
    add(&mut b, A, Vec::new(), 0, None);
    b.set_now(retry);
    b.receive(Wire {
        src: addr("192.0.2.1:51821"),
        dst: out[0].dst,
        msg: out[0].msg.clone(),
    });
    carry(&mut b, &mut a, addr("192.0.2.2:51821"));
    carry(&mut a, &mut b, addr("192.0.2.1:51821"));
    assert_eq!(
        b.take_delivered(),
        [
            Delivery::App { flow: 0, seq: 0 },
            Delivery::App { flow: 0, seq: 1 }
        ]
    );
}

#[test]
fn c5_and_the_counters_of_both_flavours() {
    for flavour in [Flavour::Kernel, Flavour::Engine] {
        let (mut a, mut b) = pair(flavour);
        let before = (stats(&mut a, B), stats(&mut b, A));
        // tx counts every message; the handshake and the data of `pair` are in it.
        assert_eq!(before.0.tx_bytes, 148 + 32 + 96);
        a.send(
            B,
            Payload::App {
                flow: 0,
                seq: 1,
                len: 84,
            },
        );
        carry(&mut a, &mut b, addr("192.0.2.1:51821"));
        assert_eq!(
            stats(&mut b, A).rx_bytes,
            before.1.rx_bytes + 128,
            "{flavour:?}: data rises rx"
        );
        apply(
            &mut a,
            &[PeerOp::SetKeepalive {
                key: key(B),
                keepalive_s: 25,
            }],
        );
        let out = carry(&mut a, &mut b, addr("192.0.2.1:51821"));
        assert!(
            matches!(out.as_slice(), [o] if o.msg.kind == MsgKind::Keepalive),
            "a change from 0 sends one"
        );
        let keepalive_rx = stats(&mut b, A).rx_bytes - before.1.rx_bytes - 128;
        let expected = match flavour {
            Flavour::Kernel => 32,
            Flavour::Engine => 0,
        };
        assert_eq!(keepalive_rx, expected, "{flavour:?}");
        assert_eq!(stats(&mut a, B).tx_bytes, before.0.tx_bytes + 128 + 32);
    }
}

#[test]
fn the_persistent_keepalive_follows_any_message_and_the_reply_keepalive_follows_data_only() {
    let (mut a, mut b) = pair(Flavour::Kernel);
    apply(
        &mut a,
        &[PeerOp::SetKeepalive {
            key: key(B),
            keepalive_s: 25,
        }],
    );
    a.take_out();
    // A message received at 20 s re-arms the persistent keepalive: the next is due at 45 s, not 25 s.
    b.set_now(Mono::from_millis(20_000));
    a.set_now(Mono::from_millis(20_000));
    apply(
        &mut b,
        &[PeerOp::SetKeepalive {
            key: key(A),
            keepalive_s: 1,
        }],
    );
    carry(&mut b, &mut a, addr("192.0.2.2:51821"));
    apply(
        &mut b,
        &[PeerOp::SetKeepalive {
            key: key(A),
            keepalive_s: 0,
        }],
    );
    a.set_now(Mono::from_millis(44_999));
    a.timers();
    assert_eq!(a.take_out(), []);
    a.set_now(Mono::from_millis(45_000));
    a.timers();
    assert!(matches!(a.take_out().as_slice(), [o] if o.msg.kind == MsgKind::Keepalive));
    // b received a keepalive only: no reply keepalive. After data it sends one 10 s later.
    b.set_now(Mono::from_millis(60_000));
    b.timers();
    assert_eq!(b.take_out(), []);
    a.set_now(Mono::from_millis(60_000));
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 9,
            len: 84,
        },
    );
    carry(&mut a, &mut b, addr("192.0.2.1:51821"));
    assert_eq!(b.next_timer(), Some(Mono::from_millis(70_000)));
    b.set_now(Mono::from_millis(70_000));
    b.timers();
    assert!(matches!(b.take_out().as_slice(), [o] if o.msg.kind == MsgKind::Keepalive));
}

/// `a`, the relay and `b`, with sessions to the relay, `a` holding `b` on its relay handle.
fn relayed() -> (ModelDevice, ModelDevice, ModelDevice, SocketAddr) {
    let plan = Scenario::plan().unwrap();
    let (mut a, mut r, mut b) = (
        device(A, Flavour::Kernel),
        device(RELAY, Flavour::Kernel),
        device(B, Flavour::Kernel),
    );
    let prefix = IpNet::from(plan.ula().transport_prefix(RELAY).unwrap());
    let handle_b = SocketAddr::new(plan.ula().transport(RELAY, B).unwrap().into(), 51_821);
    add(&mut a, RELAY, vec![prefix], 0, Some(addr("203.0.113.1:51821")));
    add(&mut b, RELAY, vec![prefix], 0, Some(addr("203.0.113.1:51821")));
    add(
        &mut r,
        A,
        vec![IpNet::from(plan.ula().transport(RELAY, A).unwrap())],
        0,
        Some(addr("192.0.2.1:51821")),
    );
    add(
        &mut r,
        B,
        vec![IpNet::from(plan.ula().transport(RELAY, B).unwrap())],
        0,
        Some(addr("192.0.2.2:51821")),
    );
    add(&mut a, B, Vec::new(), 0, Some(handle_b));
    add(&mut b, A, Vec::new(), 0, None);
    (a, r, b, handle_b)
}

/// Carries everything until nothing moves: `a` and `b` reach only the relay, which reaches both.
fn settle(a: &mut ModelDevice, r: &mut ModelDevice, b: &mut ModelDevice) {
    for _ in 0..10 {
        for o in a.take_out() {
            r.receive(Wire {
                src: addr("192.0.2.1:51821"),
                dst: o.dst,
                msg: o.msg,
            });
        }
        for o in b.take_out() {
            r.receive(Wire {
                src: addr("192.0.2.2:51821"),
                dst: o.dst,
                msg: o.msg,
            });
        }
        for o in r.take_out() {
            let src = addr("203.0.113.1:51821");
            let wire = Wire {
                src,
                dst: o.dst,
                msg: o.msg,
            };
            if o.dst == addr("192.0.2.1:51821") {
                a.receive(wire);
            } else {
                b.receive(wire);
            }
        }
    }
}

#[test]
fn c6_an_endpoint_in_the_relays_prefix_nests_and_the_receiver_roams_to_the_senders_handle() {
    let plan = Scenario::plan().unwrap();
    let (mut a, mut r, mut b, _) = relayed();
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 0,
            len: 84,
        },
    );
    let out = a.take_out();
    // The initiation to b goes to the relay, nested.
    assert!(
        matches!(out.as_slice(), [o] if o.dst == addr("203.0.113.1:51821")),
        "{out:?}"
    );
    for o in out {
        r.receive(Wire {
            src: addr("192.0.2.1:51821"),
            dst: o.dst,
            msg: o.msg,
        });
    }
    settle(&mut a, &mut r, &mut b);
    assert!(a.has_session(B) && b.has_session(A));
    assert_eq!(b.take_delivered(), [Delivery::App { flow: 0, seq: 0 }]);
    let handle_a = SocketAddr::new(plan.ula().transport(RELAY, A).unwrap().into(), 51_821);
    assert_eq!(b.endpoint(A), Some(handle_a));
}

#[test]
fn c7_a_pinned_peers_nested_datagrams_move_nothing_and_the_pin_lapses_after_2_s() {
    let plan = Scenario::plan().unwrap();
    let (mut a, mut r, mut b, _) = relayed();
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 0,
            len: 84,
        },
    );
    settle(&mut a, &mut r, &mut b);
    b.take_delivered();
    let direct = addr("198.51.100.1:51821");
    apply(
        &mut b,
        &[PeerOp::SetEndpoint {
            key: key(A),
            endpoint: direct,
        }],
    );
    b.pin(A);
    assert!(b.pinned(A));
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 1,
            len: 84,
        },
    );
    settle(&mut a, &mut r, &mut b);
    assert_eq!(b.endpoint(A), Some(direct), "the pin keeps the endpoint");
    assert_eq!(b.take_delivered(), [], "and drops the datagram before the socket");
    // The dead-man limit: 2 s after the pin, the nested datagrams move the endpoint again.
    for dev in [&mut a, &mut r, &mut b] {
        dev.set_now(Mono::ZERO.saturating_add(Duration::from_secs(2)));
    }
    assert!(!b.pinned(A));
    a.send(
        B,
        Payload::App {
            flow: 0,
            seq: 2,
            len: 84,
        },
    );
    settle(&mut a, &mut r, &mut b);
    let handle_a = SocketAddr::new(plan.ula().transport(RELAY, A).unwrap().into(), 51_821);
    assert_eq!(b.endpoint(A), Some(handle_a));
    assert_eq!(b.take_delivered(), [Delivery::App { flow: 0, seq: 2 }]);
}
