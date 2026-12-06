//! The path manager (DESIGN.md section 6, decision-log rows 101 and 150 to 156) with time as a value: the
//! transitions of the section 6.6 table, the upgrade exchange of section 6.4 with the corrections of row
//! 101, the probe round of section 6.5, the timers, network changes and wakes, and the configuration taken
//! from a real netmap. A small model of the mesh device beside the manager applies what it writes and
//! checks the two rules of section 6.4 on every action.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test"
)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{BOX, HUB, PHONE, Scene, T0, VPS, mesh_key, node};
use hopak_core::path::{
    Action, Event, FIRST_HANDSHAKE, HUB_ROTATE, LocalAddr, LocalNet, OwnPath, PIN_SETTLE, PROBE_WAIT,
    PathConfig, PathManager, PathPeer, PathRelay, PathState, RELAY_LIVE, ROUND_BACKOFF, SUSPECT_WAIT,
    SiteKey, T_PIN_MAX,
};
use hopak_core::{Mono, PeerStats, Seed};
use hopak_proto::{AddressPlan, Candidate, CandidateClass, InBand, Mesh4, MeshId, NodeId, WgPublicKey};

/// This node: a higher node id than the peer, so the peer's offer stands when both offer.
const ME: u16 = 5;
const PEER: u16 = 3;
const RELAY: u16 = 1;
const RELAY2: u16 = 2;
/// The peer's reflexive address, its candidate in the round's one step.
const PEER_REFLEXIVE: &str = "198.51.100.30:4000";
/// What the first relay observes of this node.
const MY_REFLEXIVE: &str = "198.51.100.50:5000";

fn id(n: u16) -> NodeId {
    NodeId::new(n).unwrap()
}

fn key(n: u16) -> WgPublicKey {
    WgPublicKey::from_bytes([u8::try_from(n).unwrap(); 32])
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A time before another, for "just before" in the tests.
trait Before {
    fn saturating_sub(self, earlier: Duration) -> Self;
}

impl Before for Mono {
    fn saturating_sub(self, earlier: Duration) -> Self {
        Mono::from_origin(self.since_origin().saturating_sub(earlier))
    }
}

fn plan() -> AddressPlan {
    AddressPlan::new(
        "100.80.7.0/24".parse::<Mesh4>().unwrap(),
        &MeshId::from_bytes([7; 32]),
    )
}

fn handle(relay: u16, peer: u16) -> SocketAddr {
    SocketAddr::new(
        plan().ula().transport(id(relay), id(peer)).unwrap().into(),
        51_821,
    )
}

fn relay_addr(relay: u16) -> SocketAddr {
    addr(&format!("203.0.113.{relay}:51821"))
}

fn is_real(endpoint: SocketAddr) -> bool {
    !plan().contains(endpoint.ip())
}

/// Whether an action sends a `Probe` without a step to `peer`.
fn is_plain_probe_to(action: &Action, peer: u16) -> bool {
    matches!(action, Action::SendInBand { to, msg: InBand::Probe { step: 0, .. } } if to.get() == peer)
}

fn send(to: u16, msg: InBand) -> Action {
    Action::SendInBand { to: id(to), msg }
}

fn set(peer: u16, endpoint: SocketAddr) -> Action {
    Action::SetEndpoint {
        peer: id(peer),
        key: key(peer),
        endpoint,
    }
}

fn set_if(peer: u16, expect: SocketAddr, endpoint: SocketAddr) -> Action {
    Action::SetEndpointIf {
        peer: id(peer),
        key: key(peer),
        expect,
        endpoint,
    }
}

fn keepalive(peer: u16, keepalive_s: u16) -> Action {
    Action::SetKeepalive {
        peer: id(peer),
        key: key(peer),
        keepalive_s,
    }
}

fn peer_candidates() -> Vec<Candidate> {
    vec![
        Candidate {
            class: CandidateClass::Local,
            addr: addr("192.168.30.2:51821"),
        },
        Candidate {
            class: CandidateClass::Reflexive,
            addr: addr(PEER_REFLEXIVE),
        },
    ]
}

fn path_peer(n: u16, statics: Vec<SocketAddr>) -> PathPeer {
    PathPeer {
        node: id(n),
        key: key(n),
        wg_port: 51_821,
        mobile: false,
        statics,
        named: false,
        locals: Vec::new(),
    }
}

fn config(relays: &[u16], mobile: bool) -> PathConfig {
    let mut peers = vec![path_peer(PEER, Vec::new())];
    peers.extend(relays.iter().map(|r| path_peer(*r, vec![relay_addr(*r)])));
    PathConfig {
        me: id(ME),
        plan: plan(),
        own: OwnPath {
            wg_port: 51_821,
            mobile,
            statics: Vec::new(),
        },
        relays: relays
            .iter()
            .map(|r| PathRelay {
                node: id(*r),
                key: key(*r),
            })
            .collect(),
        peers,
    }
}

fn lan(ip: &str, site: u64) -> LocalNet {
    LocalNet {
        addrs: vec![LocalAddr {
            addr: ip.parse().unwrap(),
            prefix_len: 24,
        }],
        gateways: Vec::new(),
        site: Some(SiteKey::from_bits(site)),
        portmapped: None,
    }
}

/// One node's path manager beside a small model of its mesh device: the endpoints the actions wrote, the
/// pin, and counters that grow by the rates the test sets. Relays answer each `Probe` at once while
/// `relays_answer` is set.
struct Harness {
    pm: PathManager,
    now: Mono,
    log: Vec<(Mono, Action)>,
    endpoints: BTreeMap<u16, Option<SocketAddr>>,
    pinned: bool,
    counters: BTreeMap<u16, (u64, u64)>,
    /// Bytes per second received from and sent to each peer.
    rates: BTreeMap<u16, (u64, u64)>,
    handshake: Option<Duration>,
    relays: Vec<u16>,
    relays_answer: bool,
}

impl Harness {
    /// This node at 192.168.10.2 with the peer created on the handle the manager gives.
    fn new(relays: &[u16], mobile: bool, relays_answer: bool) -> Self {
        let mut h = Self {
            pm: PathManager::new(&Seed::from_bytes([9; 32]), Mono::ZERO, T0),
            now: Mono::ZERO,
            log: Vec::new(),
            endpoints: BTreeMap::new(),
            pinned: false,
            counters: BTreeMap::new(),
            rates: BTreeMap::new(),
            handshake: Some(secs(1)),
            relays: relays.to_vec(),
            relays_answer,
        };
        for relay in relays {
            h.endpoints.insert(*relay, Some(relay_addr(*relay)));
        }
        h.endpoints.insert(PEER, None);
        h.step(Event::NetChanged(lan("192.168.10.2", 10)));
        h.step(Event::Peers(config(relays, mobile)));
        h.endpoints.insert(PEER, h.pm.initial_endpoint(h.now, id(PEER)));
        h
    }

    /// A relayed pair that carries traffic, on its first stats tick that saw it active: its offer is out.
    fn active() -> Self {
        Self::active_through(&[RELAY])
    }

    /// The same with these relays, all live.
    fn active_through(relays: &[u16]) -> Self {
        let mut h = Self::new(relays, false, true);
        h.rates.insert(PEER, (2_000, 2_000));
        for relay in relays {
            h.rates.insert(*relay, (2_100, 2_100));
        }
        h.run_to(Mono::from_millis(5_000));
        assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
        h
    }

    fn mark(&self) -> usize {
        self.log.len()
    }

    /// The actions logged since a mark.
    fn since(&self, mark: usize) -> Vec<Action> {
        self.log[mark..].iter().map(|(_, a)| a.clone()).collect()
    }

    fn step(&mut self, event: Event) {
        let actions = self.pm.step(self.now, event);
        let mut answers = Vec::new();
        for action in actions {
            self.apply(&action);
            if let Action::SendInBand {
                to,
                msg: InBand::Probe { txid, step: 0, .. },
            } = action
                && self.relays_answer
                && self.relays.contains(&to.get())
            {
                let observed = (to.get() == RELAY).then(|| addr(MY_REFLEXIVE));
                answers.push((to, InBand::ProbeAck { txid, observed }));
            }
            self.log.push((self.now, action));
        }
        for (from, msg) in answers {
            self.step(Event::InBand { from, msg });
        }
    }

    fn apply(&mut self, action: &Action) {
        match action {
            Action::SetEndpoint { peer, endpoint, .. } => {
                assert!(
                    is_real(*endpoint) || !self.pinned,
                    "a relay handle written while pinned: {action:?}"
                );
                self.endpoints.insert(peer.get(), Some(*endpoint));
            }
            Action::SetEndpointIf {
                peer,
                expect,
                endpoint,
                ..
            } => {
                assert!(
                    is_real(*endpoint) || !self.pinned,
                    "a relay handle written while pinned: {action:?}"
                );
                if self.endpoints.get(&peer.get()).copied().flatten() == Some(*expect) {
                    self.endpoints.insert(peer.get(), Some(*endpoint));
                }
            }
            Action::Pin { .. } => self.pinned = true,
            Action::Unpin { .. } => self.pinned = false,
            Action::SendInBand { msg, .. } => {
                let proof = matches!(
                    msg,
                    InBand::Probe { step: 1.., .. } | InBand::Commit { .. } | InBand::CommitAck { .. }
                );
                let real = self.endpoints.get(&PEER).copied().flatten().is_some_and(is_real);
                assert!(
                    !proof || (self.pinned && real),
                    "{msg:?} without a pin on a real endpoint"
                );
            }
            Action::SetKeepalive { .. } | Action::Resolve { .. } => {}
        }
    }

    fn snapshot(&self) -> Vec<PeerStats> {
        self.endpoints
            .iter()
            .map(|(n, endpoint)| {
                let (rx, tx) = self.counters.get(n).copied().unwrap_or_default();
                PeerStats {
                    key: key(*n),
                    endpoint: *endpoint,
                    handshake_age: self.handshake,
                    rx_bytes: rx,
                    tx_bytes: tx,
                }
            })
            .collect()
    }

    /// Moves the clock to `to`, delivering a tick at every deadline on the way; after each tick the next
    /// deadline lies ahead.
    fn run_to(&mut self, to: Mono) {
        let mut guard = 0;
        while let Some(at) = self.pm.next_deadline().filter(|at| *at <= to) {
            guard += 1;
            assert!(guard < 100_000, "the deadline does not move at {at}");
            self.advance_counters(at);
            self.now = self.now.max(at);
            self.step(Event::Tick(self.snapshot()));
            let next = self.pm.next_deadline();
            assert!(
                next.is_none_or(|next| next > self.now),
                "a deadline stays at {}",
                self.now
            );
        }
        self.advance_counters(to);
        self.now = self.now.max(to);
    }

    fn run_for(&mut self, d: Duration) {
        self.run_to(self.now.saturating_add(d));
    }

    fn advance_counters(&mut self, to: Mono) {
        let millis = u64::try_from(to.since(self.now).as_millis()).unwrap();
        for (n, (rx_rate, tx_rate)) in &self.rates {
            let c = self.counters.entry(*n).or_default();
            c.0 += rx_rate * millis / 1000;
            c.1 += tx_rate * millis / 1000;
        }
    }

    fn state(&self) -> PathState {
        self.pm.state(id(PEER)).unwrap()
    }

    /// The probes with a step this node sent: when, txid and step.
    fn stepped(&self) -> Vec<(Mono, u64, u32)> {
        self.log
            .iter()
            .filter_map(|(at, a)| match a {
                Action::SendInBand {
                    msg:
                        InBand::Probe {
                            txid,
                            step: step @ 1..,
                            ..
                        },
                    ..
                } => Some((*at, *txid, *step)),
                _ => None,
            })
            .collect()
    }

    /// The txid of the last `Probe` with step 0 to the peer.
    fn last_probe(&self) -> u64 {
        self.log
            .iter()
            .rev()
            .find_map(|(_, a)| match a {
                Action::SendInBand {
                    to,
                    msg: InBand::Probe { txid, step: 0, .. },
                } if to.get() == PEER => Some(*txid),
                _ => None,
            })
            .expect("a Probe to the peer")
    }

    /// The offers this node sent: when, and their ids.
    fn offers(&self) -> Vec<(Mono, u64)> {
        self.log
            .iter()
            .filter_map(|(at, a)| match a {
                Action::SendInBand {
                    msg: InBand::PathOffer { offer_id, .. },
                    ..
                } => Some((*at, *offer_id)),
                _ => None,
            })
            .collect()
    }

    /// The peer offers; this side answers and the round starts.
    fn peer_offers(&mut self) -> u64 {
        let offer_id = 0xABCD;
        self.peer_says(InBand::PathOffer {
            offer_id,
            epoch: 7,
            candidates: peer_candidates(),
        });
        offer_id
    }

    fn peer_says(&mut self, msg: InBand) {
        self.step(Event::InBand { from: id(PEER), msg });
    }

    /// The endpoint goes real outside a round, the `Suspect` probe is answered: the pair is direct.
    fn make_direct(&mut self) {
        self.endpoints.insert(PEER, Some(addr(PEER_REFLEXIVE)));
        self.run_for(secs(1));
        assert_eq!(self.state(), PathState::Suspect);
        let txid = self.last_probe();
        self.peer_says(InBand::ProbeAck { txid, observed: None });
        self.run_for(ms(1));
        assert_eq!(self.state(), PathState::Direct);
    }
}

#[test]
fn a_peer_starts_static_passive_relayed_or_unreachable() {
    // No live relay yet: unreachable, created on the first relay's handle, and the relay is probed.
    let mut h = Harness::new(&[RELAY], false, false);
    assert_eq!(h.state(), PathState::Unreachable);
    assert_eq!(h.pm.state(id(RELAY)), Some(PathState::Static));
    assert_eq!(h.endpoints[&PEER], Some(handle(RELAY, PEER)));
    let txid = h
        .log
        .iter()
        .find_map(|(_, a)| match a {
            Action::SendInBand {
                to,
                msg: InBand::Probe { txid, .. },
            } if to.get() == RELAY => Some(*txid),
            _ => None,
        })
        .expect("the relay is probed");
    // Its answer makes the relay live, and the next stats tick takes the peer to the relay.
    h.step(Event::InBand {
        from: id(RELAY),
        msg: InBand::ProbeAck { txid, observed: None },
    });
    assert!(h.pm.relay_live(h.now, id(RELAY)));
    h.run_for(secs(5));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    assert_eq!(h.pm.initial_endpoint(h.now, id(RELAY)), Some(relay_addr(RELAY)));
    // A node with a static endpoint sees a peer without one as passive, and creates it without one.
    let mut cfg = config(&[RELAY], false);
    cfg.own.statics = vec![addr("192.0.2.3:51821")];
    let mut pm = PathManager::new(&Seed::from_bytes([1; 32]), Mono::ZERO, T0);
    pm.step(Mono::ZERO, Event::Peers(cfg));
    assert_eq!(pm.state(id(PEER)), Some(PathState::Passive));
    assert_eq!(pm.initial_endpoint(Mono::ZERO, id(PEER)), None);
}

#[test]
fn an_active_relayed_pair_offers_and_an_unanswered_offer_is_sent_three_times_then_backs_off() {
    let mut h = Harness::active();
    let [(first, offer)] = h.offers()[..] else {
        panic!("{:?}", h.offers());
    };
    let sent = h
        .log
        .iter()
        .find_map(|(_, a)| match a {
            Action::SendInBand {
                msg: InBand::PathOffer { candidates, .. },
                ..
            } => Some(candidates.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        sent,
        [
            Candidate {
                class: CandidateClass::Local,
                addr: addr("192.168.10.2:51821")
            },
            Candidate {
                class: CandidateClass::Reflexive,
                addr: addr(MY_REFLEXIVE)
            },
        ]
    );
    // OFFER_TIMEOUT: the same offer at 3 s and 6 s, and nothing more until ROUND_BACKOFF after the third
    // time-out.
    h.run_to(
        first
            .saturating_add(secs(9))
            .saturating_add(ROUND_BACKOFF[0])
            .saturating_sub(ms(1)),
    );
    let times: Vec<Duration> = h.offers().iter().map(|(at, _)| at.since(first)).collect();
    assert_eq!(times, [Duration::ZERO, secs(3), secs(6)]);
    assert!(h.offers().iter().all(|(_, id)| *id == offer));
    h.run_for(secs(2));
    let later: Vec<(Mono, u64)> = h.offers().into_iter().filter(|(_, id)| *id != offer).collect();
    assert_eq!(later.len(), 1, "{later:?}");
}

#[test]
fn the_lower_node_ids_offer_stands_and_a_new_offer_is_taken_once_per_10_s() {
    let mut h = Harness::active();
    assert_eq!(h.offers().len(), 1);
    // The peer (node 3) offered at the same time as this side (node 5): its offer is answered.
    let mark = h.mark();
    let round = h.peer_offers();
    let answered = match &h.since(mark)[0] {
        Action::SendInBand {
            msg:
                InBand::PathAnswer {
                    offer_id,
                    declined: false,
                    ..
                },
            ..
        } => Some(*offer_id),
        _ => None,
    };
    assert_eq!(answered, Some(round));
    // A retry of that offer gets the same answer again and starts nothing.
    let mark = h.mark();
    h.peer_offers();
    assert!(matches!(
        &h.since(mark)[..],
        [Action::SendInBand {
            msg: InBand::PathAnswer { .. },
            ..
        }]
    ));
    // Another new offer within 10 s is not taken.
    let mark = h.mark();
    h.peer_says(InBand::PathOffer {
        offer_id: 99,
        epoch: 8,
        candidates: peer_candidates(),
    });
    assert_eq!(h.since(mark), []);
}

#[test]
fn an_attempt_pins_settles_writes_with_set_endpoint_if_and_a_commit_makes_the_prober_direct() {
    let mut h = Harness::active();
    let mark = h.mark();
    let round = h.peer_offers();
    // The round starts with the answer; its first attempt pins at once.
    assert_eq!(h.since(mark)[1], Action::Pin { peer: id(PEER) });
    assert_eq!(
        h.state(),
        PathState::Probing {
            via: id(RELAY),
            round
        }
    );
    // PIN_SETTLE later: SetEndpointIf, not SetEndpoint (row 101, correction 3), and the Probe.
    let mark = h.mark();
    h.run_for(PIN_SETTLE);
    let (_, txid, step) = h.stepped()[0];
    assert_eq!(
        h.since(mark),
        [
            set_if(PEER, handle(RELAY, PEER), addr(PEER_REFLEXIVE)),
            send(PEER, InBand::Probe { txid, round, step }),
        ]
    );
    // The Commit comes back inside the hold: CommitAck and direct, under the pin.
    h.run_for(ms(2));
    let mark = h.mark();
    h.peer_says(InBand::Commit { txid });
    assert_eq!(h.state(), PathState::Direct);
    // The commit writes `SetEndpointIf{expect: relay handle}` as section 6.4 has it; the endpoint is the
    // candidate already, so it writes nothing.
    assert_eq!(
        h.since(mark),
        [
            set_if(PEER, handle(RELAY, PEER), addr(PEER_REFLEXIVE)),
            keepalive(PEER, 25),
            send(PEER, InBand::CommitAck { txid }),
        ]
    );
    assert!(h.pinned);
    // The pin ends T_PIN later: 1 s, since this side answered the offer and measured no round trip through
    // the relay. No relay handle is written.
    h.run_for(T_PIN_MAX.saturating_sub(ms(1)));
    assert!(h.pinned);
    let mark = h.mark();
    h.run_for(ms(1));
    assert_eq!(h.since(mark), [Action::Unpin { peer: id(PEER) }]);
    assert_eq!(h.endpoints[&PEER], Some(addr(PEER_REFLEXIVE)));
}

#[test]
fn a_hold_ends_once_tx_advanced_and_4_ms_passed_or_at_20_ms() {
    for (tx_rate, hold) in [(1_000_000, ms(4)), (0, ms(20))] {
        let mut h = Harness::active();
        h.rates.insert(PEER, (0, tx_rate));
        h.peer_offers();
        h.run_for(PIN_SETTLE.saturating_add(hold).saturating_sub(ms(2)));
        assert!(h.pinned, "{tx_rate}: the hold runs");
        let mark = h.mark();
        h.run_for(ms(2));
        // The pin is lifted before the relay handle is written back, the candidate expected.
        assert_eq!(
            h.since(mark),
            [
                Action::Unpin { peer: id(PEER) },
                set_if(PEER, addr(PEER_REFLEXIVE), handle(RELAY, PEER)),
            ],
            "{tx_rate}"
        );
    }
}

#[test]
fn a_responder_pins_settles_writes_the_candidate_commits_and_a_commit_ack_makes_it_direct() {
    let mut h = Harness::active();
    let round = h.peer_offers();
    h.run_for(ms(30));
    assert!(!h.pinned);
    assert_eq!(h.endpoints[&PEER], Some(handle(RELAY, PEER)));
    // The peer's Probe of the step, which WireGuard roamed to.
    h.endpoints.insert(PEER, Some(addr("198.51.100.30:4444")));
    let mark = h.mark();
    h.peer_says(InBand::Probe {
        txid: 77,
        round,
        step: 1,
    });
    assert_eq!(h.since(mark), [Action::Pin { peer: id(PEER) }]);
    let mark = h.mark();
    h.run_for(PIN_SETTLE);
    // SetEndpointIf keeps the address WireGuard roamed to, the better one (section 6.4).
    assert_eq!(
        h.since(mark),
        [
            set_if(PEER, handle(RELAY, PEER), addr(PEER_REFLEXIVE)),
            send(PEER, InBand::Commit { txid: 77 }),
        ]
    );
    assert_eq!(h.endpoints[&PEER], Some(addr("198.51.100.30:4444")));
    let mark = h.mark();
    h.peer_says(InBand::CommitAck { txid: 77 });
    assert_eq!(h.state(), PathState::Direct);
    assert_eq!(h.since(mark), [keepalive(PEER, 25)]);
}

#[test]
fn a_responder_without_a_commit_ack_falls_back_once_and_never_renews_its_pin() {
    let mut h = Harness::active();
    let round = h.peer_offers();
    h.run_for(ms(30));
    let first = h.now;
    h.peer_says(InBand::Probe {
        txid: 81,
        round,
        step: 1,
    });
    h.run_for(PIN_SETTLE);
    // This side answered the offer and measured no round trip through the relay: T_PIN is 1 s.
    let t_pin = T_PIN_MAX;
    // A later Probe of the step is answered while the pin runs, and the pin is not renewed (row 101).
    h.run_for(ms(200));
    let mark = h.mark();
    h.peer_says(InBand::Probe {
        txid: 82,
        round,
        step: 1,
    });
    assert_eq!(h.since(mark), [send(PEER, InBand::Commit { txid: 82 })]);
    // At the first pin's end, without a CommitAck: unpin, handle, Probe naming the prober's first txid.
    let end = first.saturating_add(PIN_SETTLE).saturating_add(t_pin);
    h.run_to(end.saturating_sub(ms(1)));
    assert!(h.pinned);
    let mark = h.mark();
    h.run_to(end);
    assert_eq!(
        h.since(mark),
        [
            Action::Unpin { peer: id(PEER) },
            set(PEER, handle(RELAY, PEER)),
            send(
                PEER,
                InBand::Probe {
                    txid: 81,
                    round,
                    step: 0
                }
            ),
        ]
    );
    // Once more T_PIN later; and a later Probe of the step is ignored.
    let mark = h.mark();
    h.run_to(end.saturating_add(t_pin));
    assert!(h.since(mark).contains(&send(
        PEER,
        InBand::Probe {
            txid: 81,
            round,
            step: 0
        }
    )));
    let mark = h.mark();
    h.peer_says(InBand::Probe {
        txid: 83,
        round,
        step: 1,
    });
    assert_eq!(h.since(mark), []);
}

#[test]
fn the_prober_skips_a_step_its_peer_gave_up() {
    let mut h = Harness::active();
    let round = h.peer_offers();
    h.run_for(ms(30));
    let (_, txid, step) = h.stepped()[0];
    // The peer's fallback names this side's probe: the step is not attempted again.
    h.peer_says(InBand::Probe { txid, round, step: 0 });
    h.run_for(secs(2));
    let attempts = h.stepped().iter().filter(|(_, _, s)| *s == step).count();
    assert_eq!(attempts, 1, "{:?}", h.stepped());
}

#[test]
fn a_round_without_success_ends_after_its_steps_and_the_back_off_grows() {
    let mut h = Harness::active();
    let start = h.now;
    let round = h.peer_offers();
    // One step: attempts at 0, 300, 700 and 1100 ms, each writing PIN_SETTLE after its pin.
    h.run_to(start.saturating_add(ms(1499)));
    assert_eq!(
        h.state(),
        PathState::Probing {
            via: id(RELAY),
            round
        }
    );
    let instants: Vec<Duration> = h.stepped().iter().map(|(at, _, _)| at.since(start)).collect();
    assert_eq!(instants, [ms(2), ms(302), ms(702), ms(1102)]);
    h.run_for(ms(1));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    // ROUND_BACKOFF[0]: no offer for 30 s, then one.
    let failed = h.now;
    let offers = h.offers().len();
    h.run_to(failed.saturating_add(ROUND_BACKOFF[0]).saturating_sub(ms(1)));
    assert_eq!(h.offers().len(), offers);
    h.run_for(secs(2));
    assert_eq!(h.offers().len(), offers + 1);
}

#[test]
fn a_network_change_or_a_newer_offer_ends_a_round() {
    let mut h = Harness::active();
    h.peer_offers();
    h.run_for(PIN_SETTLE.saturating_add(ms(1)));
    assert!(h.pinned);
    // A network change: unpin, the candidate written back to the handle, relayed.
    h.step(Event::NetChanged(lan("192.168.77.2", 77)));
    let mark = h.mark();
    h.run_for(secs(1));
    let reaction = h.since(mark);
    assert_eq!(reaction[0], Action::Unpin { peer: id(PEER) });
    assert_eq!(
        reaction[1],
        set_if(PEER, addr(PEER_REFLEXIVE), handle(RELAY, PEER))
    );
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
}

#[test]
fn a_real_endpoint_outside_a_round_makes_a_relayed_peer_suspect_and_its_answer_direct() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    h.make_direct();
    // The keepalive of a direct path between two nodes that are no phones.
    assert!(h.log.iter().any(|(_, a)| *a == keepalive(PEER, 25)));
}

#[test]
fn trust_lapses_after_6_5_s_of_unanswered_tx_and_suspect_falls_back_after_1_5_s() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    h.make_direct();
    // The peer goes silent while this side sends: TRUST counts from the stats tick before the first
    // unanswered one, so the lapse shows at the stats tick 7 s after the silence began.
    h.rates.insert(PEER, (0, 2_000));
    let silent = h.now;
    h.run_to(silent.saturating_add(secs(7)).saturating_sub(ms(500)));
    assert_eq!(h.state(), PathState::Direct);
    h.run_for(ms(600));
    assert_eq!(h.state(), PathState::Suspect);
    let mark = h.mark();
    let suspect = h
        .log
        .iter()
        .rev()
        .find(|(_, a)| matches!(a, Action::SendInBand { to, msg: InBand::Probe { .. } } if to.get() == PEER))
        .unwrap()
        .0;
    // SUSPECT_WAIT: the second Probe at 500 ms, then the handle and a Probe through the relay.
    h.run_to(suspect.saturating_add(SUSPECT_WAIT));
    let after = h.since(mark);
    let probes = after.iter().filter(|a| is_plain_probe_to(a, PEER)).count();
    assert_eq!(
        probes, 2,
        "the second probe and the one through the relay: {after:?}"
    );
    assert!(after.contains(&set(PEER, handle(RELAY, PEER))), "{after:?}");
    assert!(after.contains(&keepalive(PEER, 0)), "{after:?}");
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
}

#[test]
fn a_direct_peer_whose_snapshot_shows_a_handle_is_relayed_and_a_silent_relay_leaves_it_unreachable() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    h.make_direct();
    h.endpoints.insert(PEER, Some(handle(RELAY, PEER)));
    h.run_for(secs(1));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    // RELAY_LIVE: the relay goes silent and stops answering; 60 s after it was last heard, no relay.
    h.rates.insert(RELAY, (0, 0));
    h.relays_answer = false;
    h.run_for(secs(55));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    h.run_for(secs(10));
    assert_eq!(h.state(), PathState::Unreachable);
}

#[test]
fn a_relayed_pair_that_sends_without_receiving_moves_to_the_next_live_relay() {
    let mut h = Harness::new(&[RELAY, RELAY2], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.rates.insert(RELAY2, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    h.rates.insert(PEER, (0, 2_000));
    h.run_for(secs(12));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY2) });
    assert!(h.log.iter().any(|(_, a)| *a == set(PEER, handle(RELAY2, PEER))));
}

#[test]
fn without_a_relay_the_cached_candidates_rotate_and_a_handshake_makes_the_pair_direct() {
    let mut h = Harness::new(&[RELAY], false, false);
    h.handshake = None;
    // The peer's offer leaves a global candidate in the cache; the relay never answers.
    h.peer_says(InBand::PathOffer {
        offer_id: 5,
        epoch: 1,
        candidates: vec![Candidate {
            class: CandidateClass::Global,
            addr: addr("203.0.113.50:51821"),
        }],
    });
    h.run_for(secs(6));
    assert_eq!(h.state(), PathState::Unreachable);
    assert_eq!(h.endpoints[&PEER], Some(addr("203.0.113.50:51821")));
    let rotated = h
        .log
        .iter()
        .position(|(_, a)| *a == set(PEER, addr("203.0.113.50:51821")))
        .unwrap();
    assert!(h.pm.next_deadline().unwrap() <= h.log[rotated].0.saturating_add(HUB_ROTATE));
    // A handshake completes on it: direct.
    h.handshake = Some(Duration::ZERO);
    h.run_for(secs(5));
    assert_eq!(h.state(), PathState::Direct);
}

#[test]
fn a_network_change_takes_a_direct_pair_to_the_relay_and_reselects_a_static_peer() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    h.make_direct();
    // An event that changes nothing is no change.
    h.step(Event::NetChanged(lan("192.168.10.2", 10)));
    h.run_for(secs(2));
    assert_eq!(h.state(), PathState::Direct);
    // A new address is, after the 1 s debounce.
    h.step(Event::NetChanged(lan("192.168.77.2", 77)));
    let changed = h.now;
    h.run_to(changed.saturating_add(ms(999)));
    assert_eq!(h.state(), PathState::Direct);
    let mark = h.mark();
    h.run_for(ms(1));
    let reaction = h.since(mark);
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    let to_handle = reaction
        .iter()
        .position(|a| *a == set(PEER, handle(RELAY, PEER)))
        .unwrap();
    let probe = reaction.iter().position(
        |a| matches!(a, Action::SendInBand { to, msg: InBand::Probe { step: 0, .. } } if to.get() == PEER),
    );
    assert!(probe.is_some_and(|probe| probe > to_handle), "{reaction:?}");
    // The static relay is reselected at once: its candidate written and probed.
    assert!(reaction.contains(&set(RELAY, relay_addr(RELAY))));
}

#[test]
fn a_static_peer_tries_its_candidates_probe_wait_each_and_remembers_the_winner_per_site() {
    let mut h = Harness::new(&[RELAY], false, false);
    let mut cfg = config(&[RELAY], false);
    cfg.peers[1].statics = vec![relay_addr(RELAY), addr("198.51.100.1:51821")];
    cfg.peers[1].locals = vec![addr("192.168.10.1:51821")];
    h.step(Event::Peers(cfg));
    h.run_for(secs(1));
    let mark = h.mark();
    let woke = h.now;
    h.step(Event::Wake { slept: secs(60) });
    h.run_for(secs(4));
    let writes: Vec<(Duration, SocketAddr)> = h.log[mark..]
        .iter()
        .filter_map(|(at, a)| match a {
            Action::SetEndpoint { peer, endpoint, .. } if peer.get() == RELAY => {
                Some((at.since(woke), *endpoint))
            }
            _ => None,
        })
        .collect();
    // The on-link local address first, then the statics in order, PROBE_WAIT each.
    assert_eq!(
        writes,
        [
            (Duration::ZERO, addr("192.168.10.1:51821")),
            (PROBE_WAIT, relay_addr(RELAY)),
            (PROBE_WAIT * 2, addr("198.51.100.1:51821")),
        ]
    );
    // The second candidate answers: next time at this site it comes first.
    let answered = h
        .log
        .iter()
        .rev()
        .find_map(|(_, a)| match a {
            Action::SendInBand {
                to,
                msg: InBand::Probe { txid, .. },
            } if to.get() == RELAY => Some(*txid),
            _ => None,
        })
        .unwrap();
    h.step(Event::InBand {
        from: id(RELAY),
        msg: InBand::ProbeAck {
            txid: answered,
            observed: None,
        },
    });
    let mark = h.mark();
    h.step(Event::Wake { slept: secs(60) });
    assert!(h.since(mark).contains(&set(RELAY, addr("198.51.100.1:51821"))));
}

#[test]
fn a_phone_keeps_no_keepalive_and_returns_an_idle_direct_pair_to_the_relay_after_45_s() {
    let mut h = Harness::new(&[RELAY], true, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.rates.insert(PEER, (2_000, 2_000));
    h.run_to(Mono::from_millis(5_000));
    h.make_direct();
    assert!(!h.log.iter().any(|(_, a)| *a == keepalive(PEER, 25)));
    h.rates.insert(PEER, (0, 0));
    let idle = h.now;
    h.run_to(idle.saturating_add(secs(43)));
    assert_eq!(h.state(), PathState::Direct);
    let mark = h.mark();
    h.run_for(secs(4));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    let back = h.since(mark);
    let at = back
        .iter()
        .position(|a| *a == set(PEER, handle(RELAY, PEER)))
        .unwrap();
    assert!(
        matches!(
            back[at + 1],
            Action::SendInBand {
                msg: InBand::Probe { step: 0, .. },
                ..
            }
        ),
        "{back:?}"
    );
}

#[test]
fn a_phone_declines_a_round_for_an_idle_peer() {
    let mut h = Harness::new(&[RELAY], true, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    let mark = h.mark();
    h.peer_offers();
    assert!(matches!(
        &h.since(mark)[..],
        [Action::SendInBand {
            msg: InBand::PathAnswer { declined: true, .. },
            ..
        }]
    ));
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
}

#[test]
fn a_short_wake_probes_the_static_peers_and_the_active_ones() {
    let mut h = Harness::active();
    let mark = h.mark();
    h.step(Event::Wake { slept: secs(5) });
    let probed: Vec<u16> = h
        .since(mark)
        .iter()
        .filter_map(|a| match a {
            Action::SendInBand {
                to,
                msg: InBand::Probe { step: 0, .. },
            } => Some(to.get()),
            _ => None,
        })
        .collect();
    assert_eq!(probed, [RELAY, PEER]);
}

#[test]
fn the_configuration_comes_from_a_real_netmap() {
    let scene = Scene::home();
    let netmap = scene.netmap(BOX, &[], T0 + 100);
    let own = OwnPath {
        wg_port: 51_821,
        mobile: false,
        statics: Vec::new(),
    };
    let cfg = PathConfig::from_netmap(&netmap, own);
    assert_eq!(cfg.me, node(BOX));
    let relays: Vec<NodeId> = cfg.relays.iter().map(|r| r.node).collect();
    assert_eq!(relays, [node(HUB), node(VPS)]);
    let hub = cfg.peers.iter().find(|p| p.node == node(HUB)).unwrap();
    assert!(hub.named && hub.statics == [addr("192.0.2.1:51821")], "{hub:?}");
    let phone = cfg.peers.iter().find(|p| p.node == node(PHONE)).unwrap();
    assert!(phone.mobile && !phone.is_static(), "{phone:?}");
    assert_eq!(phone.key, mesh_key(PHONE));
    // The hub is static; the phone starts on the hub's handle, the first relay of the roster.
    let mut pm = PathManager::new(&Seed::from_bytes([3; 32]), Mono::ZERO, T0);
    pm.step(Mono::ZERO, Event::Peers(cfg));
    assert_eq!(pm.state(node(HUB)), Some(PathState::Static));
    assert_eq!(pm.state(node(PHONE)), Some(PathState::Unreachable));
    let transport = netmap
        .address_plan()
        .ula()
        .transport(node(HUB), node(PHONE))
        .unwrap();
    assert_eq!(
        pm.initial_endpoint(Mono::ZERO, node(PHONE)),
        Some(SocketAddr::new(transport.into(), 51_821))
    );
}

#[test]
fn an_answer_starts_the_offerers_round_and_t_pin_is_twice_the_round_trip_within_300_ms_and_1_s() {
    for (rtt, t_pin) in [(100, 300), (200, 400), (700, 1_000)] {
        let mut h = Harness::active();
        let [(sent, round)] = h.offers()[..] else {
            panic!("{:?}", h.offers());
        };
        h.run_to(sent.saturating_add(ms(rtt)));
        let mark = h.mark();
        h.peer_says(InBand::PathAnswer {
            offer_id: round,
            epoch: 7,
            candidates: peer_candidates(),
            declined: false,
        });
        assert_eq!(
            h.state(),
            PathState::Probing {
                via: id(RELAY),
                round
            }
        );
        assert_eq!(h.since(mark), [Action::Pin { peer: id(PEER) }]);
        // This side commits to the peer's Probe; without a CommitAck its pin ends T_PIN later.
        h.run_for(ms(30));
        let first = h.now;
        h.peer_says(InBand::Probe {
            txid: 90,
            round,
            step: 1,
        });
        let end = first.saturating_add(PIN_SETTLE).saturating_add(ms(t_pin));
        h.run_to(end.saturating_sub(ms(1)));
        assert!(h.pinned, "{rtt} ms");
        let mark = h.mark();
        h.run_to(end);
        assert_eq!(
            h.since(mark).first(),
            Some(&Action::Unpin { peer: id(PEER) }),
            "{rtt} ms"
        );
    }
}

#[test]
fn a_declined_answer_starts_no_round_and_the_next_offer_waits_for_the_back_off() {
    let mut h = Harness::active();
    let [(_, offer)] = h.offers()[..] else {
        panic!("{:?}", h.offers());
    };
    h.run_for(ms(100));
    let mark = h.mark();
    h.peer_says(InBand::PathAnswer {
        offer_id: offer,
        epoch: 7,
        candidates: peer_candidates(),
        declined: true,
    });
    assert_eq!(h.since(mark), []);
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    let answered = h.now;
    h.run_to(answered.saturating_add(ROUND_BACKOFF[0]).saturating_sub(ms(1)));
    assert_eq!(h.offers().len(), 1);
    h.run_for(secs(2));
    assert_eq!(h.offers().len(), 2);
}

#[test]
fn unanswered_rounds_back_off_30_s_then_2_min() {
    let mut h = Harness::active();
    let first = h.offers()[0].0;
    h.run_to(first.saturating_add(secs(9 + 30 + 9 + 120 + 2)));
    let mut starts: Vec<Mono> = Vec::new();
    let mut ids: Vec<u64> = Vec::new();
    for (at, offer) in h.offers() {
        if !ids.contains(&offer) {
            ids.push(offer);
            starts.push(at);
        }
    }
    let [a, b, c] = starts[..] else {
        panic!("{starts:?}");
    };
    // Each round's three tries take 9 s; the next waits ROUND_BACKOFF from there, to the next stats tick.
    let gap = |from: Mono, to: Mono| to.since(from);
    assert!(gap(a, b) >= secs(39) && gap(a, b) < secs(41), "{:?}", gap(a, b));
    assert!(gap(b, c) >= secs(129) && gap(b, c) < secs(131), "{:?}", gap(b, c));
}

#[test]
fn a_newer_offer_ends_the_round_and_starts_its_own() {
    let mut h = Harness::active();
    let [(_, offer)] = h.offers()[..] else {
        panic!("{:?}", h.offers());
    };
    h.run_for(ms(100));
    h.peer_says(InBand::PathAnswer {
        offer_id: offer,
        epoch: 7,
        candidates: peer_candidates(),
        declined: false,
    });
    h.run_for(PIN_SETTLE.saturating_add(ms(1)));
    assert!(h.pinned, "the first attempt holds");
    let mark = h.mark();
    h.peer_says(InBand::PathOffer {
        offer_id: 0x77,
        epoch: 8,
        candidates: peer_candidates(),
    });
    let reaction = h.since(mark);
    assert!(
        matches!(
            &reaction[0],
            Action::SendInBand {
                msg: InBand::PathAnswer { offer_id: 0x77, .. },
                ..
            }
        ),
        "{reaction:?}"
    );
    assert_eq!(
        reaction[1..3],
        [
            Action::Unpin { peer: id(PEER) },
            set_if(PEER, addr(PEER_REFLEXIVE), handle(RELAY, PEER))
        ]
    );
    assert_eq!(
        h.state(),
        PathState::Probing {
            via: id(RELAY),
            round: 0x77
        }
    );
}

#[test]
fn a_suspect_peer_without_a_live_relay_becomes_unreachable_and_keeps_its_endpoint() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    h.rates.insert(PEER, (2_000, 2_000));
    h.make_direct();
    // The relay falls silent and stops answering: 60 s later it is not live.
    h.rates.insert(RELAY, (0, 0));
    h.relays_answer = false;
    h.run_for(secs(65));
    assert!(!h.pm.relay_live(h.now, id(RELAY)));
    assert_eq!(h.state(), PathState::Direct);
    // The direct path stops answering: suspect, and SUSPECT_WAIT later unreachable, the endpoint kept.
    h.rates.insert(PEER, (0, 2_000));
    let mark = h.mark();
    h.run_for(secs(8));
    assert_eq!(h.state(), PathState::Suspect);
    h.run_for(secs(2));
    assert_eq!(h.state(), PathState::Unreachable);
    assert_eq!(h.endpoints[&PEER], Some(addr(PEER_REFLEXIVE)));
    let after = h.since(mark);
    assert!(
        !after
            .iter()
            .any(|a| matches!(a, Action::SetEndpoint { peer, .. } if peer.get() == PEER)),
        "{after:?}"
    );
    // The relays are asked whether they are back.
    assert!(
        after
            .iter()
            .any(|a| matches!(a, Action::SendInBand { to, msg: InBand::Probe { .. } } if to.get() == RELAY))
    );
}

#[test]
fn the_timers_are_those_of_the_table_of_section_6_6() {
    use hopak_core::path::{
        ACTIVE_RATE, ACTIVE_WINDOW, ATTEMPTS, DIRECT_KEEPALIVE_S, HOLD_MAX, HOLD_MIN, HOLD_POLL, IDLE,
        KEEPALIVE_BYTES, MAX_DIRECT_MOBILE, MAX_STEPS, NET_DEBOUNCE, OFFER_PAUSE, OFFER_TIMEOUT, OFFER_TRIES,
        REFLEXIVE_AGE, RELAY_FAILOVER, RELAY_QUIET, SESSION_LIMIT, STATS_TICK_BUSY, STATS_TICK_IDLE,
        STEP_LEN, SUSPECT_BACKOFF, SUSPECT_REPROBE, T_PIN_MIN, TRUST, WAKE_GAP,
    };
    assert_eq!((STATS_TICK_BUSY, STATS_TICK_IDLE), (secs(1), secs(5)));
    assert_eq!(
        (PIN_SETTLE, HOLD_POLL, HOLD_MIN, HOLD_MAX),
        (ms(2), ms(2), ms(4), ms(20))
    );
    assert_eq!((T_PIN_MIN, T_PIN_MAX), (ms(300), secs(1)));
    assert_eq!((OFFER_TIMEOUT, OFFER_TRIES, OFFER_PAUSE), (secs(3), 3, secs(10)));
    assert_eq!(ROUND_BACKOFF, [secs(30), secs(120), secs(600), secs(3600)]);
    assert_eq!(
        (STEP_LEN, ATTEMPTS, MAX_STEPS),
        (ms(1500), [ms(0), ms(300), ms(700), ms(1100)], 6)
    );
    assert_eq!((TRUST, KEEPALIVE_BYTES), (ms(6500), 32));
    assert_eq!(
        (SUSPECT_WAIT, SUSPECT_REPROBE, SUSPECT_BACKOFF),
        (ms(1500), ms(500), secs(5))
    );
    assert_eq!((PROBE_WAIT, HUB_ROTATE), (ms(1500), ms(5500)));
    assert_eq!((RELAY_LIVE, RELAY_QUIET), (secs(60), secs(30)));
    assert_eq!(RELAY_FAILOVER, TRUST + SUSPECT_WAIT);
    assert_eq!(FIRST_HANDSHAKE, ms(5500));
    assert_eq!(
        (IDLE, NET_DEBOUNCE, WAKE_GAP, REFLEXIVE_AGE),
        (secs(45), secs(1), secs(10), secs(30))
    );
    assert_eq!(
        (ACTIVE_RATE, ACTIVE_WINDOW, MAX_DIRECT_MOBILE),
        (1000, secs(10), 4)
    );
    assert_eq!((SESSION_LIMIT, DIRECT_KEEPALIVE_S), (secs(180), 25));
}

#[test]
fn a_new_offer_is_taken_again_10_s_after_the_last_one_taken() {
    let mut h = Harness::active();
    h.peer_offers();
    let taken = h.now;
    h.run_to(taken.saturating_add(ms(9_900)));
    let mark = h.mark();
    h.peer_says(InBand::PathOffer {
        offer_id: 100,
        epoch: 8,
        candidates: peer_candidates(),
    });
    assert_eq!(h.since(mark), []);
    h.run_to(taken.saturating_add(secs(10)));
    let mark = h.mark();
    h.peer_says(InBand::PathOffer {
        offer_id: 101,
        epoch: 8,
        candidates: peer_candidates(),
    });
    assert!(
        matches!(
            &h.since(mark)[0],
            Action::SendInBand {
                msg: InBand::PathAnswer { offer_id: 101, .. },
                ..
            }
        ),
        "{:?}",
        h.since(mark)
    );
}

#[test]
fn a_suspect_peer_is_probed_at_0_and_500_ms_and_its_next_round_comes_5_s_after_the_fallback() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.run_to(Mono::from_millis(5_000));
    h.make_direct();
    h.rates.insert(PEER, (0, 2_000));
    while h.state() == PathState::Direct {
        h.run_for(ms(100));
    }
    let probes = |h: &Harness| -> Vec<Mono> {
        h.log
            .iter()
            .filter(|(_, a)| is_plain_probe_to(a, PEER))
            .map(|(at, _)| *at)
            .collect()
    };
    let suspect = *probes(&h).last().unwrap();
    h.run_to(suspect.saturating_add(SUSPECT_WAIT));
    let after: Vec<Duration> = probes(&h)
        .iter()
        .filter(|at| **at >= suspect)
        .map(|at| at.since(suspect))
        .collect();
    // At 0 and 500 ms on the direct path, and at SUSPECT_WAIT the one through the relay.
    assert_eq!(after, [Duration::ZERO, ms(500), SUSPECT_WAIT]);
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    let fallback = h.now;
    h.run_to(fallback.saturating_add(ms(4_999)));
    assert_eq!(h.offers(), []);
    h.run_to(fallback.saturating_add(secs(6)));
    assert_eq!(h.offers().len(), 1);
}

#[test]
fn a_peer_counts_as_active_for_10_s_after_its_traffic_and_a_short_wake_judges_it_before_the_sleep() {
    let mut h = Harness::active();
    h.rates.insert(PEER, (0, 0));
    let quiet = h.now;
    let probed_after_wake = |h: &mut Harness, at: Mono, slept: Duration| {
        h.run_to(at);
        let mark = h.mark();
        h.step(Event::Wake { slept });
        h.since(mark).iter().any(|a| is_plain_probe_to(a, PEER))
    };
    // Asleep from 3 s after the traffic stopped: active before the sleep.
    assert!(probed_after_wake(&mut h, quiet.saturating_add(secs(12)), secs(9)));
    // Asleep from 24 s after: not.
    assert!(!probed_after_wake(
        &mut h,
        quiet.saturating_add(secs(25)),
        secs(1)
    ));
}

#[test]
fn a_relay_in_use_is_probed_after_30_s_of_silence() {
    let mut h = Harness::active();
    h.rates.insert(RELAY, (0, 0));
    let silent = h.now;
    h.run_to(silent.saturating_add(secs(33)));
    let first = h
        .log
        .iter()
        .find(|(at, a)| *at > silent && matches!(a, Action::SendInBand { to, .. } if to.get() == RELAY))
        .map(|(at, _)| at.since(silent));
    assert!(first.is_some_and(|d| d >= secs(29) && d <= secs(31)), "{first:?}");
}

#[test]
fn a_relayed_pair_without_a_first_handshake_moves_to_the_next_relay_after_5_5_s() {
    let mut h = Harness::new(&[RELAY, RELAY2], false, true);
    h.handshake = None;
    h.rates.insert(RELAY, (2_100, 2_100));
    h.rates.insert(RELAY2, (2_100, 2_100));
    h.rates.insert(PEER, (0, 2_000));
    h.run_to(Mono::from_millis(7_900));
    let moved = h
        .log
        .iter()
        .find(|(_, a)| *a == set(PEER, handle(RELAY2, PEER)))
        .map(|(at, _)| at.since(Mono::ZERO));
    // Before RELAY_FAILOVER (8 s) could have moved it.
    assert!(moved.is_some_and(|d| d >= FIRST_HANDSHAKE), "{moved:?}");
}

#[test]
fn an_active_phone_takes_an_offer() {
    let mut h = Harness::new(&[RELAY], true, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.rates.insert(PEER, (2_000, 2_000));
    h.run_to(Mono::from_millis(5_000));
    let mark = h.mark();
    h.peer_offers();
    assert!(
        matches!(
            &h.since(mark)[0],
            Action::SendInBand {
                msg: InBand::PathAnswer { declined: false, .. },
                ..
            }
        ),
        "{:?}",
        h.since(mark)
    );
}

#[test]
fn a_direct_side_joins_an_offered_round_as_responder_only_and_falls_back_without_a_commit_ack() {
    let mut h = Harness::new(&[RELAY], false, true);
    h.rates.insert(RELAY, (2_100, 2_100));
    h.rates.insert(PEER, (2_000, 2_000));
    h.run_to(Mono::from_millis(5_000));
    h.make_direct();
    // The peer believes the pair relayed and offers: answered, no attempt, still direct.
    let mark = h.mark();
    let round = h.peer_offers();
    let answer = h.since(mark);
    assert!(
        matches!(
            &answer[..],
            [Action::SendInBand {
                msg: InBand::PathAnswer { declined: false, .. },
                ..
            }]
        ),
        "{answer:?}"
    );
    h.run_for(ms(30));
    assert_eq!(h.state(), PathState::Direct);
    // Its Probe is answered under a pin with a Commit, which writes nothing over the real endpoint.
    let first = h.now;
    let mark = h.mark();
    h.peer_says(InBand::Probe {
        txid: 55,
        round,
        step: 1,
    });
    h.run_for(PIN_SETTLE);
    assert_eq!(
        h.since(mark),
        [
            Action::Pin { peer: id(PEER) },
            set_if(PEER, handle(RELAY, PEER), addr(PEER_REFLEXIVE)),
            send(PEER, InBand::Commit { txid: 55 }),
        ]
    );
    // No CommitAck: the peer is not direct, so this side goes to the relay as well.
    let end = first.saturating_add(PIN_SETTLE).saturating_add(T_PIN_MAX);
    let mark = h.mark();
    h.run_to(end);
    let fallback = h.since(mark);
    assert_eq!(h.state(), PathState::Relayed { via: id(RELAY) });
    assert_eq!(
        fallback[..],
        [
            keepalive(PEER, 0),
            Action::Unpin { peer: id(PEER) },
            set(PEER, handle(RELAY, PEER)),
            send(
                PEER,
                InBand::Probe {
                    txid: 55,
                    round,
                    step: 0
                }
            ),
        ]
    );
    assert_eq!(h.stepped(), [], "this side made no attempt");
}

/// One event of a random stream, read against the state the manager is in.
fn random_event(h: &mut Harness, choice: u8, value: u8) {
    let current_round = match h.state() {
        PathState::Probing { round, .. } => Some(round),
        _ => None,
    };
    let own_probe = |h: &Harness| {
        h.stepped()
            .get(usize::from(value) % h.stepped().len().max(1))
            .copied()
    };
    match choice % 12 {
        0 | 1 => {
            let waits = [1, 2, 3, 5, 20, 300, 1_000, 5_000];
            h.run_for(ms(waits[usize::from(value) % waits.len()]));
        }
        2 => h.peer_says(InBand::PathOffer {
            offer_id: u64::from(value) + 1,
            epoch: u64::from(value / 16),
            candidates: peer_candidates(),
        }),
        3 => {
            if let Some(round) = current_round {
                h.peer_says(InBand::Probe {
                    txid: 1_000 + u64::from(value),
                    round,
                    step: 1,
                });
            }
        }
        4 => {
            if let Some((_, txid, _)) = own_probe(h) {
                h.peer_says(InBand::Commit { txid });
            }
        }
        5 => {
            let committed = h.log.iter().rev().find_map(|(_, a)| match a {
                Action::SendInBand {
                    msg: InBand::Commit { txid },
                    ..
                } => Some(*txid),
                _ => None,
            });
            if let Some(txid) = committed {
                h.peer_says(InBand::CommitAck { txid });
            }
        }
        6 => {
            if let (Some(round), Some((_, txid, _))) = (current_round, own_probe(h)) {
                h.peer_says(InBand::Probe { txid, round, step: 0 });
            }
        }
        7 => {
            // WireGuard roams to whatever authenticated packet arrives last, except that a pin keeps the
            // relayed ones away (C7).
            let endpoint = match value % 4 {
                0 => addr(PEER_REFLEXIVE),
                1 => handle(RELAY, PEER),
                2 => handle(RELAY2, PEER),
                _ => addr("198.51.100.31:999"),
            };
            if is_real(endpoint) || !h.pinned {
                h.endpoints.insert(PEER, Some(endpoint));
            }
        }
        8 => h.step(Event::NetChanged(lan(
            &format!("192.168.{value}.2"),
            u64::from(value),
        ))),
        9 => {
            let rates = [(0, 0), (2_000, 2_000), (0, 2_000), (200_000, 200_000)];
            h.rates.insert(PEER, rates[usize::from(value) % rates.len()]);
        }
        10 => {
            let txid = h.log.iter().rev().find_map(|(_, a)| match a {
                Action::SendInBand {
                    to,
                    msg: InBand::Probe { txid, step: 0, .. },
                } if to.get() == PEER => Some(*txid),
                _ => None,
            });
            if let Some(txid) = txid {
                h.peer_says(InBand::ProbeAck { txid, observed: None });
            }
        }
        _ => h.step(Event::Wake {
            slept: secs(u64::from(value % 20)),
        }),
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(96))]

    /// Whatever arrives in whatever order, with one relay or two: no relay handle is written while a pin is
    /// in force, a stepped
    /// `Probe`, a `Commit` and a `CommitAck` leave only under a pin on a real endpoint (the harness's
    /// `apply`), and after every tick the next deadline lies ahead (its `run_to`).
    #[test]
    fn the_pin_rules_hold_and_no_deadline_stays_behind_for_any_event_stream(
        two_relays in proptest::bool::ANY,
        events in proptest::collection::vec((0_u8..=255, 0_u8..=255), 1..80),
    ) {
        let relays: &[u16] = if two_relays { &[RELAY, RELAY2] } else { &[RELAY] };
        let mut h = Harness::active_through(relays);
        for (choice, value) in events {
            random_event(&mut h, choice, value);
        }
        h.run_for(secs(10));
        let pinned_at_end = h.pinned;
        h.run_for(secs(10));
        // A pin never outlives its round: T_PIN is at most 1 s and a hold at most 20 ms.
        proptest::prop_assert!(!h.pinned || !pinned_at_end, "a pin stayed for 10 s");
    }
}

#[test]
fn malicious_mesh_and_private_global_candidates_are_sanitised_and_never_wedge_probing() {
    let mut h = Harness::active_through(&[RELAY]);
    let mark = h.mark();
    let round_id = 0xBEEF;
    // Peer advertises a mesh IP (100.80.7.3:51821), a private IP mislabelled as Global, and our own LAN IP.
    h.peer_says(InBand::PathOffer {
        offer_id: round_id,
        epoch: 1,
        candidates: vec![
            Candidate {
                class: CandidateClass::Reflexive,
                addr: addr("100.80.7.3:51821"),
            },
            Candidate {
                class: CandidateClass::Global,
                addr: addr("192.168.1.99:51821"),
            },
            Candidate {
                class: CandidateClass::Local,
                addr: addr("192.168.10.2:51821"),
            },
        ],
    });
    // Every hostile candidate was dropped on ingestion; peer_probe_candidates must be empty.
    assert_eq!(h.pm.peer_probe_candidates(id(PEER)), Some((round_id, &[][..])));

    // Even if the peer sends a stepped Probe for step 1, no mesh or private-as-Global endpoint is written.
    h.peer_says(InBand::Probe {
        txid: 77,
        round: round_id,
        step: 1,
    });
    h.run_for(PIN_SETTLE);
    let actions = h.since(mark);
    for action in &actions {
        if let Action::SetEndpoint { endpoint, .. } | Action::SetEndpointIf { endpoint, .. } = action {
            assert_ne!(*endpoint, addr("100.80.7.3:51821"), "mesh IP written as endpoint");
            assert_ne!(*endpoint, addr("192.168.1.99:51821"), "private-as-Global written");
            assert_ne!(*endpoint, addr("192.168.10.2:51821"), "own IP written");
        }
    }
    assert!(!h.pinned, "pin must not remain wedged after rejected probe");

    // Advance past OFFER_PAUSE and verify a legitimate offer still succeeds (no permanent pin.until wedge).
    h.run_for(secs(11));
    let good_round = h.peer_offers();
    h.run_for(PIN_SETTLE);
    assert!(
        !h.stepped().is_empty(),
        "probing must not be wedged after a hostile offer"
    );
    let (_, txid, _) = *h.stepped().last().expect("stepped probe emitted");
    assert_eq!(
        h.state(),
        PathState::Probing {
            via: id(RELAY),
            round: good_round
        }
    );
    h.peer_says(InBand::Commit { txid });
    h.run_for(PIN_SETTLE);
    assert_eq!(h.state(), PathState::Direct);
}

#[test]
fn responder_caps_commit_txids_at_16_during_t_pin() {
    let mut h = Harness::active_through(&[RELAY]);
    let round_id = h.peer_offers();
    h.run_for(ms(25));
    let mark = h.mark();
    // First stepped probe creates the commitment (1 Commit).
    h.peer_says(InBand::Probe {
        txid: 1,
        round: round_id,
        step: 1,
    });
    h.run_for(PIN_SETTLE);
    // Flood 25 more distinct stepped probes during T_PIN: only 15 more Commits should be sent (16 total).
    for txid in 2..=26 {
        h.peer_says(InBand::Probe {
            txid,
            round: round_id,
            step: 1,
        });
    }
    let commits: Vec<u64> = h
        .since(mark)
        .into_iter()
        .filter_map(|a| match a {
            Action::SendInBand {
                msg: InBand::Commit { txid },
                ..
            } => Some(txid),
            _ => None,
        })
        .collect();
    assert_eq!(
        commits.len(),
        16,
        "Commit responses must be capped at MAX_COMMIT_TXIDS=16: {commits:?}"
    );
}
