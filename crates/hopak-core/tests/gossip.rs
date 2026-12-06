//! Roster gossip (DESIGN.md sections 4.3, 4.6 and 10.3, decision-log row 129) with time as a value: when a
//! `Head` goes out and to whom, when a received one makes the node sync, and the bounds a peer that claims
//! what it cannot deliver meets.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::time::Duration;

use common::{BOX, HUB, NAS, PHONE, Scene, T0, mesh, node, validated};
use hopak_core::Mono;
use hopak_core::gossip::{
    ANSWER_PAUSE, Gossip, GossipIn, GossipOut, HEAD_INTERVAL, MAX_SYNC_PAUSE, MAX_UNOPENED_PAUSE, PeerGossip,
    PeerView, RosterHead, SYNC_PAUSE, head, reached, rival_heads,
};
use hopak_proto::inband::InBand;
use hopak_proto::signed::encode_payload;
use hopak_proto::{CrlNumber, NodeId, RevocationList, RosterHash, Serial, WallTime, wire};
use hopak_trust::{TrustState, roster_hash};
use proptest::prelude::*;

/// The monotonic time `secs` seconds after the origin.
fn s(secs: u64) -> Mono {
    Mono::from_millis(secs * 1000)
}

/// The home scene at `serial`, with a tag on the box for each serial so that every roster differs.
fn scene_at(serial: u64) -> Scene {
    let mut scene = Scene::home();
    scene.roster.serial = serial;
    scene.roster.issued_at = T0 + serial;
    scene.member_mut(BOX).tags = (1..serial).map(|n| format!("t{n}")).collect();
    scene
}

/// A state that holds the rosters of serials `1..=serial`.
fn state_at(serial: u64) -> TrustState {
    let mut state = scene_at(1).state();
    advance(&mut state, serial);
    state
}

/// Applies the rosters after the state's serial up to `serial`.
fn advance(state: &mut TrustState, serial: u64) {
    let from = state.serial().map(Serial::get).unwrap_or(1) + 1;
    for next in from..=serial {
        let roster = common::authority().sign(&validated(&scene_at(next).roster));
        state.apply_roster(roster).expect("the next roster");
    }
}

/// The head of the scene's roster at `serial`.
fn head_at(serial: u64) -> RosterHead {
    RosterHead {
        serial: Serial::from(serial),
        hash: roster_hash(&validated(&scene_at(serial).roster)),
    }
}

/// The `Head` datagram that names `head`.
fn datagram(head: RosterHead) -> InBand {
    InBand::Head {
        serial: head.serial,
        roster_hash: head.hash,
        fresh_time: WallTime::from(0),
        crl_number: CrlNumber::from(0),
    }
}

/// The end of a sync with the box whose stream opened: a session that ran.
fn ran() -> GossipIn<'static> {
    GossipIn::SyncEnded {
        peer: node(BOX),
        opened: true,
    }
}

/// Peers, all live or all not.
fn views(ids: &[u8], live: bool) -> Vec<PeerView> {
    ids.iter()
        .map(|id| PeerView {
            node: node(*id),
            live,
        })
        .collect()
}

/// The peers a step sends a `Head` to, in order, and the serial each names.
fn heads_to(out: &[GossipOut]) -> Vec<(NodeId, u64)> {
    out.iter()
        .filter_map(|out| match out {
            GossipOut::SendInBand {
                to,
                msg: InBand::Head { serial, .. },
            } => Some((*to, serial.get())),
            GossipOut::SendInBand { .. } | GossipOut::Sync { .. } => None,
        })
        .collect()
}

/// The peers a step syncs with, in order.
fn syncs(out: &[GossipOut]) -> Vec<NodeId> {
    out.iter()
        .filter_map(|out| match out {
            GossipOut::Sync { peer } => Some(*peer),
            GossipOut::SendInBand { .. } => None,
        })
        .collect()
}

#[test]
fn a_session_start_sends_one_head_at_once_and_nothing_goes_to_a_peer_without_one() {
    let state = state_at(2);
    let mut gossip = Gossip::new();
    let out = gossip.step(s(0), GossipIn::Peers(&views(&[BOX, NAS], false)), &state);
    assert_eq!(out, []);
    assert_eq!(
        gossip.next_deadline(),
        None,
        "nothing is due for peers without a session"
    );
    let listed = [
        PeerView {
            node: node(BOX),
            live: true,
        },
        PeerView {
            node: node(NAS),
            live: false,
        },
    ];
    let out = gossip.step(s(5), GossipIn::Peers(&listed), &state);
    assert_eq!(heads_to(&out), [(node(BOX), 2)]);
    // The same list again starts nothing.
    assert_eq!(gossip.step(s(6), GossipIn::Peers(&listed), &state), []);
    assert_eq!(gossip.next_deadline(), Some(s(65)));
    // A session that ends and starts again is a new start.
    gossip.step(s(10), GossipIn::Peers(&views(&[BOX], false)), &state);
    let out = gossip.step(s(20), GossipIn::Peers(&views(&[BOX], true)), &state);
    assert_eq!(heads_to(&out), [(node(BOX), 2)]);
    assert_eq!(gossip.next_deadline(), Some(s(80)));
    // A node without a roster has no head to send.
    let mut empty = Gossip::new();
    let none = TrustState::new(
        mesh(),
        hopak_trust::Anchor::AuthorityKey {
            key: common::authority().public_key(),
        },
    );
    assert_eq!(empty.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &none), []);
}

#[test]
fn each_live_peer_gets_a_head_every_60_s_in_the_phase_of_its_session_start() {
    let state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let both = views(&[BOX, NAS], true);
    gossip.step(s(25), GossipIn::Peers(&both), &state);
    let mut sent = Vec::new();
    for second in 26..=200 {
        let out = gossip.step(s(second), GossipIn::Tick, &state);
        sent.extend(heads_to(&out).into_iter().map(|(to, _)| (second, to)));
    }
    assert_eq!(
        sent,
        [
            (60, node(BOX)),
            (85, node(NAS)),
            (120, node(BOX)),
            (145, node(NAS)),
            (180, node(BOX)),
        ]
    );
    // A late tick sends once to each, and keeps each peer's phase.
    let out = gossip.step(s(301), GossipIn::Tick, &state);
    assert_eq!(heads_to(&out), [(node(BOX), 1), (node(NAS), 1)]);
    assert_eq!(gossip.next_deadline(), Some(s(325)));
    let out = gossip.step(s(325), GossipIn::Tick, &state);
    assert_eq!(heads_to(&out), [(node(NAS), 1)]);
    assert_eq!(gossip.next_deadline(), Some(s(360)));
}

#[test]
fn a_new_head_goes_out_at_once_to_live_peers_only_and_does_not_move_the_timer() {
    let mut state = state_at(1);
    let mut gossip = Gossip::new();
    let listed = [
        PeerView {
            node: node(BOX),
            live: true,
        },
        PeerView {
            node: node(NAS),
            live: false,
        },
        PeerView {
            node: node(PHONE),
            live: true,
        },
    ];
    gossip.step(s(0), GossipIn::Peers(&listed), &state);
    // A record changes nothing of the head.
    assert_eq!(gossip.step(s(10), GossipIn::StateChanged, &state), []);
    advance(&mut state, 2);
    let out = gossip.step(s(30), GossipIn::StateChanged, &state);
    assert_eq!(heads_to(&out), [(node(BOX), 2), (node(PHONE), 2)]);
    // Once only, and the periodic head stays at 60 s.
    assert_eq!(gossip.step(s(31), GossipIn::StateChanged, &state), []);
    assert_eq!(gossip.next_deadline(), Some(s(60)));
    let out = gossip.step(s(60), GossipIn::Tick, &state);
    assert_eq!(heads_to(&out), [(node(BOX), 2), (node(PHONE), 2)]);
    // The peer whose session starts later gets the new head at its start.
    let out = gossip.step(s(70), GossipIn::Peers(&views(&[BOX, NAS, PHONE], true)), &state);
    assert_eq!(heads_to(&out), [(node(NAS), 2)]);
}

#[test]
fn a_higher_head_starts_one_sync_and_no_second_while_it_runs_nor_before_the_pause() {
    let mut state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let claim = datagram(head_at(3));
    let out = gossip.step(
        s(1),
        GossipIn::InBand {
            from: node(BOX),
            msg: &claim,
        },
        &state,
    );
    assert_eq!(syncs(&out), [node(BOX)]);
    assert_eq!(heads_to(&out), []);
    // Repeated while the sync runs: nothing.
    for second in 2..9 {
        let out = gossip.step(
            s(second),
            GossipIn::InBand {
                from: node(BOX),
                msg: &claim,
            },
            &state,
        );
        assert_eq!(out, []);
    }
    // The sync brought roster 3: reached, and the next is at least 10 s later.
    advance(&mut state, 3);
    assert!(reached(&state, head_at(3)));
    gossip.step(s(9), GossipIn::StateChanged, &state);
    assert_eq!(gossip.step(s(9), ran(), &state), []);
    assert_eq!(gossip.peer(node(BOX)).unwrap().failures(), 0);
    let higher = datagram(head_at(4));
    let out = gossip.step(
        s(12),
        GossipIn::InBand {
            from: node(BOX),
            msg: &higher,
        },
        &state,
    );
    assert_eq!(out, [], "within the pause");
    assert_eq!(gossip.next_deadline(), Some(s(19)));
    let out = gossip.step(s(19), GossipIn::Tick, &state);
    assert_eq!(syncs(&out), [node(BOX)]);
    assert_eq!(gossip.peer(node(BOX)).unwrap().syncs(), 2);
}

#[test]
fn the_nodes_serial_with_a_hash_it_does_not_hold_starts_a_sync_and_an_equal_head_nothing() {
    let state = state_at(2);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX, NAS], true)), &state);
    let rival = InBand::Head {
        serial: Serial::from(2),
        roster_hash: RosterHash::from_bytes([0xAB; 32]),
        fresh_time: WallTime::from(0),
        crl_number: CrlNumber::from(0),
    };
    let out = gossip.step(
        s(1),
        GossipIn::InBand {
            from: node(BOX),
            msg: &rival,
        },
        &state,
    );
    assert_eq!(syncs(&out), [node(BOX)]);
    let equal = head(&state).unwrap();
    let out = gossip.step(
        s(1),
        GossipIn::InBand {
            from: node(NAS),
            msg: &equal,
        },
        &state,
    );
    assert_eq!(
        heads_to(&out),
        [(node(NAS), 2)],
        "the first head of the session is answered"
    );
    let again = GossipIn::InBand {
        from: node(NAS),
        msg: &equal,
    };
    assert_eq!(
        gossip.step(s(2), again, &state),
        [],
        "an equal head after it is not"
    );
    let (_, received, _) = gossip.peer(node(NAS)).unwrap().head_received().unwrap();
    assert_eq!(received, head_at(2));
    // Another datagram type is not taken.
    let probe = InBand::Probe {
        txid: 1,
        round: 0,
        step: 0,
    };
    assert_eq!(
        gossip.step(
            s(2),
            GossipIn::InBand {
                from: node(NAS),
                msg: &probe
            },
            &state
        ),
        []
    );
}

#[test]
fn a_head_the_node_is_past_is_answered_at_once_and_at_most_every_10_s() {
    let state = state_at(3);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let lower = datagram(head_at(2));
    let out = gossip.step(
        s(5),
        GossipIn::InBand {
            from: node(BOX),
            msg: &lower,
        },
        &state,
    );
    assert_eq!(heads_to(&out), [(node(BOX), 3)]);
    assert_eq!(syncs(&out), []);
    let out = gossip.step(
        s(14),
        GossipIn::InBand {
            from: node(BOX),
            msg: &lower,
        },
        &state,
    );
    assert_eq!(out, [], "within {ANSWER_PAUSE:?}");
    let out = gossip.step(
        s(15),
        GossipIn::InBand {
            from: node(BOX),
            msg: &lower,
        },
        &state,
    );
    assert_eq!(heads_to(&out), [(node(BOX), 3)]);
    // The answers do not move the periodic head.
    assert_eq!(gossip.next_deadline(), Some(s(60)));
}

#[test]
fn a_peer_that_leaves_the_list_is_forgotten_with_its_claim() {
    let state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX, NAS], true)), &state);
    let claim = datagram(head_at(2));
    gossip.step(
        s(1),
        GossipIn::InBand {
            from: node(BOX),
            msg: &claim,
        },
        &state,
    );
    gossip.step(s(2), GossipIn::Peers(&views(&[NAS], true)), &state);
    assert!(gossip.peer(node(BOX)).is_none());
    assert_eq!(
        gossip.peers().map(|(node, _)| node).collect::<Vec<_>>(),
        [node(NAS)]
    );
    // A sync that ends for a forgotten peer changes nothing.
    assert_eq!(gossip.step(s(3), ran(), &state), []);
    assert_eq!(gossip.next_deadline(), Some(s(60)));
}

#[test]
fn a_peer_that_claims_a_new_serial_every_second_causes_six_syncs_in_ten_minutes_then_one_each_ten() {
    let state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let mut started = Vec::new();
    // The liar delivers nothing: each sync ends a second after it starts, short of the claim.
    let mut ends_at = None;
    for second in 1..=3600 {
        if ends_at == Some(second) {
            ends_at = None;
            gossip.step(s(second), ran(), &state);
        }
        let claim = InBand::Head {
            serial: Serial::from(1 + second),
            roster_hash: RosterHash::from_bytes([0x11; 32]),
            fresh_time: WallTime::from(0),
            crl_number: CrlNumber::from(0),
        };
        let out = gossip.step(
            s(second),
            GossipIn::InBand {
                from: node(BOX),
                msg: &claim,
            },
            &state,
        );
        if !syncs(&out).is_empty() {
            started.push(second);
            ends_at = Some(second + 1);
        }
    }
    // 10, 20, 40, 80, 160, 320 s of pause after each failure, then 600 s.
    assert_eq!(started, [1, 12, 33, 74, 155, 316, 637, 1238, 1839, 2440, 3041]);
    assert_eq!(gossip.peer(node(BOX)).unwrap().failures(), 11);
    assert_eq!(MAX_SYNC_PAUSE, Duration::from_secs(600));
}

#[test]
fn one_claim_repeated_every_second_is_tried_at_the_doubling_pause_and_never_given_up() {
    let state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let claim = datagram(head_at(5));
    let mut started = Vec::new();
    for second in 1..=3600 {
        let out = gossip.step(
            s(second),
            GossipIn::InBand {
                from: node(BOX),
                msg: &claim,
            },
            &state,
        );
        if !syncs(&out).is_empty() {
            started.push(second);
            gossip.step(s(second), ran(), &state);
        }
    }
    // As for a peer that claims a new serial every second: 10, 20, 40, 80, 160, 320 s, then 600 s.
    assert_eq!(started, [1, 11, 31, 71, 151, 311, 631, 1231, 1831, 2431, 3031]);
    let peer = gossip.peer(node(BOX)).unwrap();
    assert_eq!(peer.claim(), Some(head_at(5)), "still claimed, and tried again");
    assert_eq!(peer.failures(), 11);
    assert_eq!(gossip.next_deadline(), Some(s(3631)));
}

/// A liar claims roster 99 every second, and while the sync it caused runs (2 s), it takes the claim back
/// with `mid`, a head the node has reached. Returns the seconds the syncs started at, in ten minutes.
fn taken_back(state: &TrustState, mid: &InBand) -> (Vec<u64>, u32) {
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), state);
    let claim = InBand::Head {
        serial: Serial::from(99),
        roster_hash: RosterHash::from_bytes([0x11; 32]),
        fresh_time: WallTime::from(0),
        crl_number: CrlNumber::from(0),
    };
    let mut started = Vec::new();
    let mut ends_at = None;
    for second in 1..=600 {
        if ends_at == Some(second) {
            ends_at = None;
            gossip.step(s(second), ran(), state);
        }
        if ends_at.is_some() {
            continue;
        }
        let out = gossip.step(
            s(second),
            GossipIn::InBand {
                from: node(BOX),
                msg: &claim,
            },
            state,
        );
        if !syncs(&out).is_empty() {
            started.push(second);
            ends_at = Some(second + 2);
            let back = gossip.step(
                s(second),
                GossipIn::InBand {
                    from: node(BOX),
                    msg: mid,
                },
                state,
            );
            assert_eq!(syncs(&back), [], "no second sync while one runs");
            assert_eq!(
                gossip.peer(node(BOX)).unwrap().claim(),
                None,
                "the claim is taken back"
            );
        }
    }
    (started, gossip.peer(node(BOX)).unwrap().failures())
}

#[test]
fn a_claim_taken_back_while_its_sync_runs_does_not_reset_the_pause() {
    let state = state_at(2);
    // The liar's own head, equal to the node's, or a lower one: either drops the claim, and the sync that
    // runs is still judged by roster 99, which it did not bring.
    for mid in [datagram(head_at(2)), datagram(head_at(1))] {
        let (started, failures) = taken_back(&state, &mid);
        assert_eq!(started, [1, 13, 35, 77, 159, 321], "{mid:?}");
        assert_eq!(failures, 6, "{mid:?}");
    }
}

#[test]
fn a_sync_whose_head_arrived_by_another_path_meanwhile_resets_the_pause() {
    let mut state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let genuine = datagram(head_at(2));
    let from_box = |msg| GossipIn::InBand { from: node(BOX), msg };
    // The first sync brings nothing.
    assert_eq!(syncs(&gossip.step(s(1), from_box(&genuine), &state)), [node(BOX)]);
    gossip.step(s(1), ran(), &state);
    assert_eq!(gossip.peer(node(BOX)).unwrap().failures(), 1);
    // The second runs while the coordinator brings roster 2, and the box says it holds it.
    assert_eq!(syncs(&gossip.step(s(11), GossipIn::Tick, &state)), [node(BOX)]);
    advance(&mut state, 2);
    gossip.step(s(11), GossipIn::StateChanged, &state);
    gossip.step(s(11), from_box(&genuine), &state);
    gossip.step(s(12), ran(), &state);
    let peer = gossip.peer(node(BOX)).unwrap();
    assert_eq!((peer.failures(), peer.claim()), (0, None));
    assert_eq!(peer.next_sync(), s(22));
    // A new genuine claim waits for the pause after a success, no longer.
    let newer = datagram(head_at(3));
    assert_eq!(gossip.step(s(13), from_box(&newer), &state), []);
    assert_eq!(syncs(&gossip.step(s(22), GossipIn::Tick, &state)), [node(BOX)]);
}

/// The box announces roster 2 every 60 s for three hours; its first syncs fail, one for each entry of
/// `failed`, which says whether that sync's stream opened, and the next reaches it. Returns the seconds the
/// syncs started at.
fn fetched_after(failed: &[bool]) -> Vec<u64> {
    let mut state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let genuine = datagram(head_at(2));
    let mut started = Vec::new();
    for second in 1..=3 * 3600 {
        let mut out = gossip.step(s(second), GossipIn::Tick, &state);
        if second % 60 == 1 {
            out.extend(gossip.step(
                s(second),
                GossipIn::InBand {
                    from: node(BOX),
                    msg: &genuine,
                },
                &state,
            ));
        }
        if !syncs(&out).is_empty() {
            let opened = failed.get(started.len()).copied().unwrap_or(true);
            if started.len() >= failed.len() {
                advance(&mut state, 2);
            }
            started.push(second);
            let ended = GossipIn::SyncEnded {
                peer: node(BOX),
                opened,
            };
            gossip.step(s(second), ended, &state);
        }
    }
    assert!(reached(&state, head_at(2)));
    let peer = gossip.peer(node(BOX)).unwrap();
    assert_eq!((peer.failures(), peer.claim()), (0, None));
    started
}

#[test]
fn a_genuine_head_whose_syncs_failed_is_fetched_once_the_peers_sync_port_serves() {
    // Refused or timed out, as while nothing listens on the port: the pause stops growing at 60 s. It runs
    // from the end of the attempt, so the head is fetched within a minute of the port serving when the
    // connections were refused, and within a minute plus the driver's connect time-out when they timed out.
    assert_eq!(MAX_UNOPENED_PAUSE, Duration::from_secs(60));
    assert_eq!(fetched_after(&[false; 5]), [1, 11, 31, 71, 131, 191]);
    // Opened and short, as when another program's listener holds the port: the full doubled pause.
    assert_eq!(fetched_after(&[true; 5]), [1, 11, 31, 71, 151, 311]);
    // The refusals count: a stream that opens after five of them and falls short is followed by the pause
    // of six failures, 320 s.
    let mixed = [false, false, false, false, false, true];
    assert_eq!(fetched_after(&mixed), [1, 11, 31, 71, 131, 191, 511]);
}

/// A liar repeats one claim every second for an hour and serves none of the syncs it causes; `refuses` says
/// which of them, counted from 0, it refuses to connect. Returns the seconds of the syncs whose stream
/// opened, and of every sync.
fn liar_syncs(refuses: impl Fn(usize) -> bool) -> (Vec<u64>, Vec<u64>) {
    let state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let claim = datagram(head_at(5));
    let (mut opened, mut all) = (Vec::new(), Vec::new());
    for second in 1..=3600 {
        let from_box = GossipIn::InBand {
            from: node(BOX),
            msg: &claim,
        };
        if !syncs(&gossip.step(s(second), from_box, &state)).is_empty() {
            let served = !refuses(all.len());
            all.push(second);
            if served {
                opened.push(second);
            }
            let ended = GossipIn::SyncEnded {
                peer: node(BOX),
                opened: served,
            };
            gossip.step(s(second), ended, &state);
        }
    }
    (opened, all)
}

/// A name, and which syncs a liar refuses to connect, counted from 0.
type Refusals = (&'static str, fn(usize) -> bool);

#[test]
fn a_liar_that_refuses_some_connections_gets_no_more_syncs_that_open_a_stream() {
    let (served, _) = liar_syncs(|_| false);
    assert_eq!(served, [1, 11, 31, 71, 151, 311, 631, 1231, 1831, 2431, 3031]);
    let patterns: [Refusals; 5] = [
        ("every other", |n| n % 2 == 0),
        ("every other, from the second", |n| n % 2 == 1),
        ("every third", |n| n % 3 == 0),
        ("the first ten", |n| n < 10),
        ("all but every fourth", |n| n % 4 != 3),
    ];
    for (name, refuses) in patterns {
        let (opened, _) = liar_syncs(refuses);
        // The n-th sync whose stream opened comes no earlier than the n-th of a liar that serves them all,
        // so there are no more of them in any time from the start.
        assert!(opened.len() <= served.len(), "{name}: {opened:?}");
        for (mixed, all) in opened.iter().zip(&served) {
            assert!(mixed >= all, "{name}: {opened:?} against {served:?}");
        }
    }
    // A liar that refuses every connection is tried again every 60 s once the pause reaches it: twelve
    // connections in ten minutes, none of which reads anything.
    let (opened, all) = liar_syncs(|_| true);
    assert_eq!(opened, Vec::<u64>::new());
    let first_ten_minutes: Vec<u64> = all.into_iter().filter(|second| *second <= 600).collect();
    assert_eq!(
        first_ten_minutes,
        [1, 11, 31, 71, 131, 191, 251, 311, 371, 431, 491, 551]
    );
}

#[test]
fn a_peer_whose_agent_restarts_inside_its_session_is_not_answered_and_has_the_next_periodic_head() {
    let state = state_at(1);
    let mut gossip = Gossip::new();
    gossip.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state);
    let equal = datagram(head_at(1));
    let from_box = GossipIn::InBand {
        from: node(BOX),
        msg: &equal,
    };
    assert_eq!(heads_to(&gossip.step(s(1), from_box, &state)), [(node(BOX), 1)]);
    // The box's agent restarts at 21 s; its WireGuard session stays up, so the driver lists no new session,
    // and its session-start head is one more equal head (ISSUES #75).
    assert_eq!(gossip.step(s(21), from_box, &state), []);
    // It has this node's head with the next periodic one.
    assert_eq!(gossip.next_deadline(), Some(s(0).saturating_add(HEAD_INTERVAL)));
    assert_eq!(
        heads_to(&gossip.step(s(60), GossipIn::Tick, &state)),
        [(node(BOX), 1)]
    );
}

#[test]
fn the_head_carries_the_newest_statement_about_the_roster_in_force() {
    let mut scene = scene_at(1);
    scene.statements = vec![(HUB, T0 + 100), (NAS, T0 + 300)];
    let state = scene.state();
    assert!(state.statements().count() >= 1, "the nas is a witness");
    let Some(InBand::Head {
        fresh_time,
        serial,
        roster_hash,
        crl_number,
    }) = head(&state)
    else {
        panic!("a head");
    };
    assert_eq!(crl_number, CrlNumber::from(0));
    assert_eq!((serial, roster_hash), (Serial::from(1), head_at(1).hash));
    assert_eq!(fresh_time, WallTime::from(T0 + 300));
    // Without a statement, the epoch.
    let Some(InBand::Head { fresh_time, .. }) = head(&state_at(1)) else {
        panic!("a head");
    };
    assert_eq!(fresh_time, WallTime::from(0));
}

/// One event of a property run.
#[derive(Debug, Clone)]
enum Event {
    Advance(u64),
    Peers(Vec<(u8, bool)>),
    Head { from: u8, serial: u64, other_hash: bool },
    Gained,
    SyncEnded(u8, bool),
    Tick,
}

fn event() -> impl Strategy<Value = Event> {
    let peer = prop_oneof![Just(BOX), Just(NAS), Just(PHONE)];
    prop_oneof![
        (0_u64..30_000).prop_map(Event::Advance),
        proptest::collection::vec((peer.clone(), any::<bool>()), 0..4).prop_map(Event::Peers),
        (peer.clone(), 0_u64..6, any::<bool>()).prop_map(|(from, serial, other_hash)| Event::Head {
            from,
            serial,
            other_hash
        }),
        Just(Event::Gained),
        (peer, any::<bool>()).prop_map(|(id, opened)| Event::SyncEnded(id, opened)),
        Just(Event::Tick),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever arrives: never two syncs with one peer at once, two syncs with one peer that stayed listed
    /// at least [`SYNC_PAUSE`] apart, the back-off reset by a sync that ended at the head it was started
    /// for and by no other, never lowered by a sync whose stream did not open, and the pause after a sync
    /// whose stream opened the whole doubled one.
    #[test]
    fn syncs_are_one_at_a_time_and_paced_whatever_arrives(
        events in proptest::collection::vec(event(), 0..64),
    ) {
        let mut state = state_at(1);
        let mut gossip = Gossip::new();
        let mut now = s(0);
        let mut running: std::collections::BTreeMap<NodeId, RosterHead> = std::collections::BTreeMap::new();
        let mut last_start: std::collections::BTreeMap<NodeId, Mono> = std::collections::BTreeMap::new();
        for event in events {
            let out = match event {
                Event::Advance(millis) => {
                    now = now.saturating_add(Duration::from_millis(millis));
                    Vec::new()
                }
                Event::Peers(list) => {
                    let views: Vec<PeerView> =
                        list.iter().map(|(id, live)| PeerView { node: node(*id), live: *live }).collect();
                    let listed: Vec<NodeId> = views.iter().map(|view| view.node).collect();
                    // A peer that leaves the list is forgotten, its pacing with it: it leaves only with the
                    // netmap, which signed state alone changes.
                    running.retain(|peer, _| listed.contains(peer));
                    last_start.retain(|peer, _| listed.contains(peer));
                    gossip.step(now, GossipIn::Peers(&views), &state)
                }
                Event::Head { from, serial, other_hash } => {
                    let msg = InBand::Head {
                        serial: Serial::from(serial),
                        roster_hash: if other_hash {
                            RosterHash::from_bytes([0x77; 32])
                        } else {
                            head_at(serial.max(1)).hash
                        },
                        fresh_time: WallTime::from(0),
                        crl_number: CrlNumber::from(0),
                    };
                    gossip.step(now, GossipIn::InBand { from: node(from), msg: &msg }, &state)
                }
                Event::Gained => {
                    let next = state.serial().map(Serial::get).unwrap_or(1) + 1;
                    if next <= 5 {
                        advance(&mut state, next);
                    }
                    gossip.step(now, GossipIn::StateChanged, &state)
                }
                Event::SyncEnded(id, opened) => {
                    let before = gossip.peer(node(id)).map(PeerGossip::failures);
                    let ended = GossipIn::SyncEnded { peer: node(id), opened };
                    let out = gossip.step(now, ended, &state);
                    if let (Some(started), Some(before)) = (running.remove(&node(id)), before) {
                        let peer = gossip.peer(node(id)).unwrap();
                        let reset = reached(&state, started);
                        let want = if reset { 0 } else { before + 1 };
                        prop_assert_eq!(peer.failures(), want, "the back-off of {} after {:?}", id, started);
                        // The whole doubled pause after a stream that opened and fell short, at most 60 s
                        // after one that did not open.
                        let full = SYNC_PAUSE
                            .saturating_mul(1 << want.saturating_sub(1).min(16))
                            .min(MAX_SYNC_PAUSE);
                        let pause = match (reset, opened) {
                            (true, _) => SYNC_PAUSE,
                            (false, true) => full,
                            (false, false) => full.min(MAX_UNOPENED_PAUSE),
                        };
                        prop_assert_eq!(peer.next_sync(), now.saturating_add(pause), "the pause of {}", id);
                    }
                    out
                }
                Event::Tick => gossip.step(now, GossipIn::Tick, &state),
            };
            for output in out {
                if let GossipOut::Sync { peer } = output {
                    prop_assert!(!running.contains_key(&peer), "a second sync with {} while one runs", peer);
                    if let Some(last) = last_start.get(&peer) {
                        prop_assert!(now.since(*last) >= SYNC_PAUSE, "syncs with {} too close", peer);
                    }
                    // A sync starts at the end of a step, for the claim the step left.
                    let claim = gossip.peer(peer).and_then(PeerGossip::claim);
                    prop_assert!(claim.is_some(), "a sync with {} for no claim", peer);
                    running.insert(peer, claim.unwrap());
                    last_start.insert(peer, now);
                }
            }
            // Nothing due is left behind: a deadline in the past is served by the next step.
            if let Some(deadline) = gossip.next_deadline() {
                prop_assert!(deadline > now || deadline.since(now) == Duration::ZERO);
            }
        }
    }
}

#[test]
fn equivocation_rival_rosters_and_standalone_crl_propagate_via_gossip() {
    let mut state_a = state_at(1);
    let mut state_b = state_at(1);
    // Sign two rival rosters at serial 2 with the same authority key (equivocation).
    let mut scene_r1 = scene_at(2);
    scene_r1.member_mut(BOX).tags = vec!["branch-a".to_owned()];
    let r1 = validated(&scene_r1.roster);
    let mut scene_r2 = scene_at(2);
    scene_r2.member_mut(BOX).tags = vec!["branch-b".to_owned()];
    let r2 = validated(&scene_r2.roster);

    let (r_low, r_high) = if roster_hash(&r1) < roster_hash(&r2) {
        (r1, r2)
    } else {
        (r2, r1)
    };
    let h_low = roster_hash(&r_low);
    let h_high = roster_hash(&r_high);

    state_a
        .apply_roster(common::authority().sign(&r_low))
        .expect("low roster");
    state_b
        .apply_roster(common::authority().sign(&r_low))
        .expect("low roster on B");

    let mut gossip_a = Gossip::new();
    let mut gossip_b = Gossip::new();
    let _ = gossip_a.step(s(0), GossipIn::Peers(&views(&[BOX], true)), &state_a);
    let _ = gossip_b.step(s(0), GossipIn::Peers(&views(&[HUB], true)), &state_b);

    // Now node A learns the rival roster r_high -> equivocation active on A.
    state_a
        .apply_roster(common::authority().sign(&r_high))
        .expect("rival roster");
    assert!(state_a.equivocation().is_some());
    assert_eq!(rival_heads(&state_a).len(), 1);

    let out_a = gossip_a.step(s(5), GossipIn::StateChanged, &state_a);
    let sent_hashes: Vec<RosterHash> = out_a
        .iter()
        .filter_map(|o| match o {
            GossipOut::SendInBand {
                msg: InBand::Head { roster_hash, .. },
                ..
            } => Some(*roster_hash),
            _ => None,
        })
        .collect();
    assert!(
        sent_hashes.contains(&h_low) && sent_hashes.contains(&h_high),
        "StateChanged must announce both primary and rival roster heads: {sent_hashes:?}"
    );

    // Feeding A's rival Head to B (which only holds r_low) must trigger Sync on B!
    let mut b_syncs = Vec::new();
    for out in &out_a {
        if let GossipOut::SendInBand { msg, .. } = out {
            let res = gossip_b.step(s(6), GossipIn::InBand { from: node(HUB), msg }, &state_b);
            b_syncs.extend(syncs(&res));
        }
    }
    assert_eq!(
        b_syncs,
        [node(HUB)],
        "peer holding only r_low must open Sync to pull r_high"
    );

    // Now apply a standalone emergency CRL on node A (without advancing roster serial):
    // GossipIn::StateChanged must trigger a two-way Sync with live peers to push the CRL.
    let raw_crl = wire::RevocationList {
        format: RevocationList::FORMAT,
        mesh_id: mesh().into(),
        crl_number: 1,
        issued_at: T0 + 10,
        next_update: T0 + 30 * 86_400,
        entries: Vec::new(),
    };
    let crl = RevocationList::from_payload(encode_payload(&raw_crl).expect("encode crl")).expect("valid crl");
    state_a
        .apply_crl(common::authority().sign_crl(&crl))
        .expect("apply standalone crl");
    let crl_out = gossip_a.step(s(20), GossipIn::StateChanged, &state_a);
    assert_eq!(
        syncs(&crl_out),
        [node(BOX)],
        "standalone emergency CRL must trigger a sync with live peers"
    );
    // Once the sync stream opens and completes, no duplicate sync is scheduled for the same CRL.
    let _ = gossip_a.step(
        s(21),
        GossipIn::SyncEnded {
            peer: node(BOX),
            opened: true,
        },
        &state_a,
    );
    assert_eq!(
        syncs(&gossip_a.step(s(35), GossipIn::Tick, &state_a)),
        [],
        "completed CRL push must not loop"
    );
}

#[test]
fn inband_head_advertises_crl_number_and_triggers_sync_on_mismatch() {
    let mut state_a = state_at(2);
    let mut state_b = state_at(2);

    // Apply CRL #3 on node A without advancing the roster serial.
    let raw_crl = wire::RevocationList {
        format: RevocationList::FORMAT,
        mesh_id: mesh().into(),
        crl_number: 3,
        issued_at: T0 + 20,
        next_update: T0 + 30 * 86_400,
        entries: Vec::new(),
    };
    let crl = RevocationList::from_payload(encode_payload(&raw_crl).expect("encode crl")).expect("valid crl");
    state_a
        .apply_crl(common::authority().sign_crl(&crl))
        .expect("apply crl on A");

    // Node A's advertised Head carries crl_number == 3.
    let head_a = head(&state_a).expect("head on A");
    assert!(
        matches!(head_a, InBand::Head { crl_number, .. } if crl_number == CrlNumber::from(3)),
        "head must carry active CRL number: {head_a:?}"
    );

    // Node B holds the exact same roster serial & hash, but no CRL (0): receiving A's Head must trigger Sync.
    let mut gossip_b = Gossip::new();
    let _ = gossip_b.step(s(0), GossipIn::Peers(&views(&[HUB], true)), &state_b);
    let out = gossip_b.step(
        s(1),
        GossipIn::InBand {
            from: node(HUB),
            msg: &head_a,
        },
        &state_b,
    );
    assert_eq!(
        syncs(&out),
        [node(HUB)],
        "differing non-zero crl_number on same roster must trigger sync"
    );

    // Once B applies CRL #3 and sync ends, failures stay 0 and no repeat sync triggers.
    state_b
        .apply_crl(common::authority().sign_crl(&crl))
        .expect("apply crl on B");
    let _ = gossip_b.step(s(2), GossipIn::StateChanged, &state_b);
    let _ = gossip_b.step(
        s(2),
        GossipIn::SyncEnded {
            peer: node(HUB),
            opened: true,
        },
        &state_b,
    );
    assert_eq!(gossip_b.peer(node(HUB)).unwrap().failures(), 0);
    assert_eq!(syncs(&gossip_b.step(s(30), GossipIn::Tick, &state_b)), []);

    // A lying peer advertising bogus crl_number 999 without delivering it backs off exponentially.
    let bogus = InBand::Head {
        serial: Serial::from(2),
        roster_hash: head_at(2).hash,
        fresh_time: WallTime::from(0),
        crl_number: CrlNumber::from(999),
    };
    let out = gossip_b.step(
        s(31),
        GossipIn::InBand {
            from: node(HUB),
            msg: &bogus,
        },
        &state_b,
    );
    assert_eq!(syncs(&out), [node(HUB)]);
    let _ = gossip_b.step(
        s(32),
        GossipIn::SyncEnded {
            peer: node(HUB),
            opened: true,
        },
        &state_b,
    );
    assert_eq!(gossip_b.peer(node(HUB)).unwrap().failures(), 1);
}
