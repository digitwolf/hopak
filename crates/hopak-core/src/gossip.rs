//! Roster gossip: when an agent sends its `Head` to which peer, and when a `Head` it receives makes it sync
//! with that peer (DESIGN.md sections 4.3, 4.6 and 10.3, decision-log row 129).
//!
//! A [`Gossip`] is one value per agent, fed events and the monotonic time, as the control client is. It
//! opens no socket, reads no clock and draws no randomness: the driver reads which peers have a live
//! WireGuard session, carries the datagrams on UDP 8766 between app addresses, opens the sync streams, and
//! hands back what happened. Its outputs are in the order of the peers' node ids, so one seed of the
//! simulator gives one trace.
//!
//! # When a `Head` goes out
//!
//! The `Head` is `Head{serial, roster_hash, fresh_time}` of the roster the node acts on ([`head`]). It goes
//! to every peer the driver lists as live ([`PeerView`]), and only to those:
//!
//! - **At session start**, the step of a peer from not live to live in the driver's list, and at once.
//! - **Every [`HEAD_INTERVAL`]** after that, in the phase of the peer's session start, without jitter.
//! - **At once when the node's own head changes** ([`GossipIn::StateChanged`]): a roster from the command
//!   line, which section 4.6 asks for, and any roster from elsewhere, to each live peer that was not sent
//!   that head yet. This does not move the periodic timer, so a lost datagram is followed by the next
//!   periodic `Head` less than [`HEAD_INTERVAL`] later. A new record does not change the head.
//! - **As an answer** to a `Head` the node has reached and that is not its own (a lower serial, or another
//!   roster of its serial), at most once in [`ANSWER_PAUSE`] per peer, so that a peer whose last `Head` from
//!   this node was lost learns of the newer roster at once; and to the first `Head` the node has reached of
//!   each session of a peer, so that two agents that start one after the other have each other's head at
//!   once although the first one's session-start `Head` found no socket. A session is the driver's: a peer
//!   whose agent restarts while its WireGuard session stays up starts none here, so its session-start
//!   `Head`, when equal, is not answered, and it has this node's `Head` with the next periodic one, at most
//!   [`HEAD_INTERVAL`] later (ISSUES #75). Nothing in a `Head` tells a restart, and an answer to every
//!   `Head` that comes out of its period would answer the answers.
//!
//! # When a `Head` makes the node sync
//!
//! A peer's `Head` with a higher serial, or with the node's serial and the hash of no roster the node holds,
//! is a claim: the node opens a sync stream to that peer's sync port, never the coordinator's
//! ([`GossipOut::Sync`]). An equal or lower `Head` drops a claim the peer made before.
//!
//! A peer may claim what it cannot deliver, so the syncs one peer can cause are bounded:
//!
//! - one sync with a peer at a time, until [`GossipIn::SyncEnded`];
//! - a sync is judged by the head it was started for, whatever the peer said while it ran: when its end
//!   leaves the state at that head, or past it, the next waits [`SYNC_PAUSE`];
//! - after a sync that did not reach it, the next waits twice as long as the one before, from
//!   [`SYNC_PAUSE`] up to [`MAX_SYNC_PAUSE`]. The doubling is the peer's, not the claim's: neither a new
//!   claim nor a `Head` that drops the claim resets it, and only a sync that reached the head it was started
//!   for does;
//! - a sync whose stream did not open (the connection was refused or timed out, or the sync could not
//!   start) counts as one that did not reach its head, but the next waits at most [`MAX_UNOPENED_PAUSE`]:
//!   it cost the node no signature check, since nothing was read.
//!
//! A peer that claims a new serial every second, or repeats one claim, or takes its claim back while the
//! sync runs, therefore causes at most six syncs that open a stream in its first ten minutes and one every
//! ten minutes after that. Refusing some connections gets it no more of them: a refusal adds to the count,
//! and a sync that opened a stream and fell short is followed by the whole doubled pause. The connections it
//! refuses are tried again at most every [`MAX_UNOPENED_PAUSE`]. A claim is never given up: a genuine head
//! whose syncs failed while the peer's sync port was out of reach is fetched at the next sync the pause
//! allows. The pause runs from the end of the attempt that failed, so the head is fetched within
//! [`MAX_UNOPENED_PAUSE`] of the port serving again when the connections were refused, and within
//! [`MAX_UNOPENED_PAUSE`] plus the driver's connect time-out when they timed out: `hopakd`'s
//! `CONNECT_TIMEOUT` is 10 s, so under 70 s there, about 63 s over TCP with Linux's retries of a SYN. When
//! streams opened and fell short, as with another program's listener on the port, it is fetched at most
//! [`MAX_SYNC_PAUSE`] later. That pause outlasts the claim: a new head of the peer, also a genuine one
//! after the claim was reached by another path, waits for it. The bounds hold for a peer as long as the
//! driver lists it: a peer that leaves the list is forgotten, and the driver lists the members of the
//! netmap, which only signed state changes.
//!
//! # What it does not do
//!
//! `fresh_time` goes out, and a received one is kept for `status`; nothing acts on it before milestone 5
//! (ISSUES #6). The sync with one active peer every 10 minutes and the sync after failing handshakes to a
//! static peer (section 4.3) are not built.

use std::collections::BTreeMap;
use std::time::Duration;

use hopak_proto::inband::InBand;
use hopak_proto::{CrlNumber, FreshnessStmt, NodeId, RosterHash, Serial, WallTime};
use hopak_trust::{TrustState, Verified, roster_hash};

use crate::time::Mono;

/// How often a live peer is sent the node's `Head`: 60 s (DESIGN.md section 10.3).
pub const HEAD_INTERVAL: Duration = Duration::from_secs(60);
/// The handshake age at which a WireGuard session counts as gone, for the driver's [`PeerView::live`]: 180 s,
/// when WireGuard rejects a session's keys (DESIGN.md sections 5.7 and 6.6).
pub const SESSION_LIMIT: Duration = Duration::from_secs(180);
/// The shortest pause between two syncs with one peer.
pub const SYNC_PAUSE: Duration = Duration::from_secs(10);
/// The longest pause between two syncs with one peer whose syncs keep failing.
pub const MAX_SYNC_PAUSE: Duration = Duration::from_secs(600);
/// The longest pause after a sync whose stream did not open: 60 s, the period of a peer's `Head`.
pub const MAX_UNOPENED_PAUSE: Duration = Duration::from_secs(60);
/// How often a peer whose `Head` is lower than the node's is answered with the node's `Head`, at most.
pub const ANSWER_PAUSE: Duration = Duration::from_secs(10);

/// The serial and the hash of a roster, as a `Head` names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterHead {
    /// The serial.
    pub serial: Serial,
    /// The hash: the lowest while rosters of one serial disagree (`TrustState::hash`, ISSUES #15).
    pub hash: RosterHash,
}

/// A peer as the driver sees it: a member with full access, which alone may use the in-band port (DESIGN.md
/// section 8.3), and whether its WireGuard session is live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerView {
    /// The peer.
    pub node: NodeId,
    /// Whether its session is live: a handshake less than [`SESSION_LIMIT`] ago.
    pub live: bool,
}

/// What happened, as the driver tells the gossip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipIn<'a> {
    /// The peers that may gossip, with their sessions: the whole list, which replaces the one before. A
    /// peer that is not in it is forgotten.
    Peers(&'a [PeerView]),
    /// A datagram arrived from `from`'s app address and port 8766, decoded. Only a `Head` is taken, and only
    /// from a peer of the last [`GossipIn::Peers`].
    InBand {
        /// The peer it came from.
        from: NodeId,
        /// What it said.
        msg: &'a InBand,
    },
    /// The node's state changed: its head may be new, and a claim may be reached.
    StateChanged,
    /// The sync with `peer` that [`GossipOut::Sync`] asked for ended, and what it brought is applied.
    SyncEnded {
        /// The peer.
        peer: NodeId,
        /// Whether the stream to the peer's sync port opened: `false` when the connection was refused or
        /// timed out, or the sync could not start, so that nothing was read from the peer.
        opened: bool,
    },
    /// A deadline the gossip named ([`Gossip::next_deadline`]) has come, or may have.
    Tick,
}

/// What the driver does, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GossipOut {
    /// Send `msg` to `to`'s app address and port 8766.
    SendInBand {
        /// The peer.
        to: NodeId,
        /// The datagram's message.
        msg: InBand,
    },
    /// Open a sync stream to `peer`'s sync port, and feed [`GossipIn::SyncEnded`] when it is over, also
    /// when it could not be opened.
    Sync {
        /// The peer.
        peer: NodeId,
    },
}

/// Why a peer sync was initiated, so [`Gossip::sync_ended`] can judge completion accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SyncGoal {
    claim: Option<RosterHead>,
    crl_claim: Option<CrlNumber>,
    crl: Option<CrlNumber>,
}

/// What the gossip knows of one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerGossip {
    live: bool,
    /// When the next periodic `Head` is due, while the session is live.
    next_head: Option<Mono>,
    sent: Option<(Mono, RosterHead)>,
    /// Rival roster heads last sent to this peer while equivocation is active.
    sent_rivals: Vec<RosterHead>,
    /// CRL number last advertised to this peer in a `Head` (`None` when zero / no CRL).
    sent_crl: Option<CrlNumber>,
    /// Last non-zero CRL number advertised by this peer in a `Head`.
    received_crl: Option<CrlNumber>,
    received: Option<(Mono, RosterHead, WallTime)>,
    answered: Option<Mono>,
    /// Whether a `Head` of the peer arrived since its session started here.
    greeted: bool,
    /// The head the peer last claimed that the node has not reached.
    claim: Option<RosterHead>,
    /// A non-zero CRL number advertised by the peer that differs from this node's held CRL.
    crl_claim: Option<CrlNumber>,
    /// Highest standalone CRL number already synced to this peer on an opened sync stream.
    pushed_crl: Option<CrlNumber>,
    /// Standalone CRL number awaiting a two-way sync stream with this peer.
    crl_sync_wanted: Option<CrlNumber>,
    /// The goal the running sync was started for: the sync is judged by it when it ends, whatever the
    /// peer's `Head`s said meanwhile.
    syncing: Option<SyncGoal>,
    /// Syncs in a row that did not reach the head they were started for.
    failures: u32,
    next_sync: Mono,
    syncs: u64,
}

impl PeerGossip {
    const fn new() -> Self {
        Self {
            live: false,
            next_head: None,
            sent: None,
            sent_rivals: Vec::new(),
            sent_crl: None,
            received_crl: None,
            received: None,
            answered: None,
            greeted: false,
            claim: None,
            crl_claim: None,
            pushed_crl: None,
            crl_sync_wanted: None,
            syncing: None,
            failures: 0,
            next_sync: Mono::ZERO,
            syncs: 0,
        }
    }

    /// Whether the driver last listed the peer's session as live.
    #[inline]
    pub fn live(&self) -> bool {
        self.live
    }

    /// The last `Head` sent to the peer, and when.
    #[inline]
    pub fn head_sent(&self) -> Option<(Mono, RosterHead)> {
        self.sent
    }

    /// The last `Head` the peer sent, with its `fresh_time`, and when it arrived.
    #[inline]
    pub fn head_received(&self) -> Option<(Mono, RosterHead, WallTime)> {
        self.received
    }

    /// The head the peer claims that the node has not reached, while a sync for it is due or runs.
    #[inline]
    pub fn claim(&self) -> Option<RosterHead> {
        self.claim
    }

    /// Whether a sync with the peer runs.
    #[inline]
    pub fn syncing(&self) -> bool {
        self.syncing.is_some()
    }

    /// Syncs with the peer in a row that did not reach the head they were started for.
    #[inline]
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Syncs with the peer started since the gossip began.
    #[inline]
    pub fn syncs(&self) -> u64 {
        self.syncs
    }

    /// The earliest time the next sync with the peer may start.
    #[inline]
    pub fn next_sync(&self) -> Mono {
        self.next_sync
    }
}

/// The gossip of one node (see the [module documentation](self)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gossip {
    peers: BTreeMap<NodeId, PeerGossip>,
}

impl Gossip {
    /// No peers yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// What the gossip knows of `node`, if it is a peer.
    pub fn peer(&self, node: NodeId) -> Option<&PeerGossip> {
        self.peers.get(&node)
    }

    /// Every peer, in the order of their node ids.
    pub fn peers(&self) -> impl Iterator<Item = (NodeId, &PeerGossip)> {
        self.peers.iter().map(|(node, peer)| (*node, peer))
    }

    /// The latest time at which the driver feeds a [`GossipIn::Tick`]: the next periodic `Head`, or the
    /// next sync a claim waits for. `None` when nothing is due.
    pub fn next_deadline(&self) -> Option<Mono> {
        let heads = self.peers.values().filter_map(|peer| peer.next_head);
        let syncs = self
            .peers
            .values()
            .filter(|peer| {
                (peer.claim.is_some() || peer.crl_claim.is_some() || peer.crl_sync_wanted.is_some())
                    && peer.syncing.is_none()
            })
            .map(|peer| peer.next_sync);
        heads.chain(syncs).min()
    }

    /// Takes one event at `now`. `state` is the node's verified state, which gives its head and says
    /// whether a claim is reached; it is read and never kept.
    pub fn step(&mut self, now: Mono, input: GossipIn<'_>, state: &TrustState) -> Vec<GossipOut> {
        let mut out = Vec::new();
        let ours = head(state);
        let rivals = rival_heads(state);
        let crl = state.crl_number();
        match input {
            GossipIn::Peers(views) => self.peers_seen(now, views, ours.as_ref(), &rivals, crl, &mut out),
            GossipIn::InBand { from, msg } => {
                self.in_band(now, from, msg, ours.as_ref(), &rivals, state, &mut out);
            }
            GossipIn::StateChanged => self.changed(now, ours.as_ref(), &rivals, crl, state, &mut out),
            GossipIn::SyncEnded { peer, opened } => self.sync_ended(now, peer, opened, state),
            GossipIn::Tick => {}
        }
        // Whatever the event, what is due now goes out: a periodic head, and a sync a claim waits for.
        self.due(now, ours.as_ref(), &rivals, &mut out);
        out
    }

    /// Takes the driver's list of peers: a session that starts is sent the head at once, and a peer that
    /// left the list is forgotten.
    fn peers_seen(
        &mut self,
        now: Mono,
        views: &[PeerView],
        ours: Option<&InBand>,
        rivals: &[InBand],
        crl: Option<CrlNumber>,
        out: &mut Vec<GossipOut>,
    ) {
        let listed: BTreeMap<NodeId, bool> = views.iter().map(|view| (view.node, view.live)).collect();
        self.peers.retain(|node, _| listed.contains_key(node));
        for (node, live) in listed {
            let peer = self.peers.entry(node).or_insert_with(PeerGossip::new);
            match (peer.live, live) {
                (false, true) => {
                    peer.live = true;
                    peer.greeted = false;
                    peer.next_head = Some(now.saturating_add(HEAD_INTERVAL));
                    send_heads(now, node, peer, ours, rivals, out);
                    if let Some(num) = crl
                        && peer.pushed_crl != Some(num)
                        && peer.received_crl != Some(num)
                    {
                        peer.crl_sync_wanted = Some(num);
                    }
                }
                (true, false) => {
                    peer.live = false;
                    peer.next_head = None;
                    peer.crl_sync_wanted = None;
                }
                (true, true) | (false, false) => {}
            }
        }
    }

    /// Takes a datagram from a peer: a `Head` is kept, and judged.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal event dispatch carrying precomputed head, rival heads, and trust state"
    )]
    fn in_band(
        &mut self,
        now: Mono,
        from: NodeId,
        msg: &InBand,
        ours: Option<&InBand>,
        rivals: &[InBand],
        state: &TrustState,
        out: &mut Vec<GossipOut>,
    ) {
        let InBand::Head {
            serial,
            roster_hash,
            fresh_time,
            crl_number,
        } = *msg
        else {
            return;
        };
        let theirs = RosterHead {
            serial,
            hash: roster_hash,
        };
        // A datagram of a peer the driver has not listed is not taken: its claims would start a sync
        // outside the pacing of a listed peer.
        let Some(peer) = self.peers.get_mut(&from) else {
            return;
        };
        peer.received = Some((now, theirs, fresh_time));
        peer.received_crl = (crl_number.get() > 0).then_some(crl_number);
        let first = !peer.greeted;
        peer.greeted = true;
        let our_crl = state.crl_number().unwrap_or(CrlNumber::from(0));
        if crl_number.get() > 0 && crl_number == our_crl {
            peer.pushed_crl = Some(crl_number);
            if peer.crl_sync_wanted == Some(crl_number) {
                peer.crl_sync_wanted = None;
            }
        }
        // A peer advertising a different non-zero CRL number may hold a newer or rank-0-override CRL
        // that we lack; schedule a paced two-way sync to reconcile.
        peer.crl_claim = (crl_number.get() > 0 && crl_number != our_crl).then_some(crl_number);
        let mine = ours.and_then(roster_head);
        if !reached(state, theirs) {
            peer.claim = Some(theirs);
            return;
        }
        // The node is at the peer's head or past it: nothing to fetch for rosters. If the peer advertises
        // a different non-zero CRL number, let `due()` open a paced sync rather than only answering.
        peer.claim = None;
        if peer.crl_claim.is_some() {
            return;
        }
        let behind = mine.is_some_and(|mine| mine != theirs)
            || rivals.iter().filter_map(roster_head).any(|r| r != theirs)
            || our_crl != crl_number;
        let may_answer = peer
            .answered
            .is_none_or(|at| now >= at.saturating_add(ANSWER_PAUSE));
        if first || (behind && may_answer) {
            peer.answered = Some(now);
            send_heads(now, from, peer, ours, rivals, out);
        }
    }

    /// The node's state changed: a new head (or newly observed rival roster) goes to every live peer not
    /// yet sent it, a standalone CRL update schedules a sync, and a claim the state now reaches is dropped.
    fn changed(
        &mut self,
        now: Mono,
        ours: Option<&InBand>,
        rivals: &[InBand],
        crl: Option<CrlNumber>,
        state: &TrustState,
        out: &mut Vec<GossipOut>,
    ) {
        let mine = ours.and_then(roster_head);
        let rival_list: Vec<RosterHead> = rivals.iter().filter_map(roster_head).collect();
        for (node, peer) in &mut self.peers {
            if peer.claim.is_some_and(|claim| reached(state, claim)) {
                peer.claim = None;
            }
            if peer.crl_claim.is_some_and(|claim| crl == Some(claim)) {
                peer.crl_claim = None;
            }
            let sent = peer.sent.map(|(_, head)| head);
            if peer.live
                && mine.is_some()
                && (sent != mine || peer.sent_rivals != rival_list || peer.sent_crl != crl)
            {
                send_heads(now, *node, peer, ours, rivals, out);
            }
            if peer.live
                && let Some(num) = crl
                && peer.pushed_crl != Some(num)
                && peer.received_crl != Some(num)
            {
                peer.crl_sync_wanted = Some(num);
            }
        }
    }

    /// The sync with `peer` ended: the back-off is reset if the state reached the head the sync was started
    /// for (and any CRL push stream opened), and doubled if not, with the pause at most
    /// [`MAX_UNOPENED_PAUSE`] when the stream did not open.
    fn sync_ended(&mut self, now: Mono, peer: NodeId, opened: bool, state: &TrustState) {
        let Some(peer) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(started) = peer.syncing.take() else {
            return;
        };
        if opened && let Some(num) = started.crl {
            peer.pushed_crl = Some(num);
            if peer.crl_sync_wanted == Some(num) {
                peer.crl_sync_wanted = None;
            }
        }
        if opened
            && let Some(claim) = started.crl_claim
            && state.crl_number() == Some(claim)
        {
            peer.pushed_crl = Some(claim);
            if peer.crl_sync_wanted == Some(claim) {
                peer.crl_sync_wanted = None;
            }
        }
        let claim_ok = started.claim.is_none_or(|claim| reached(state, claim));
        let crl_claim_ok = started
            .crl_claim
            .is_none_or(|claim| state.crl_number() == Some(claim));
        let crl_ok = started.crl.is_none() || opened;
        if claim_ok && crl_claim_ok && crl_ok {
            peer.failures = 0;
            peer.next_sync = now.saturating_add(SYNC_PAUSE);
        } else {
            peer.failures = peer.failures.saturating_add(1);
            let pause = pause(peer.failures);
            let pause = if opened {
                pause
            } else {
                pause.min(MAX_UNOPENED_PAUSE)
            };
            peer.next_sync = now.saturating_add(pause);
        }
        if peer.claim.is_some_and(|claim| reached(state, claim)) {
            peer.claim = None;
        }
        if peer
            .crl_claim
            .is_some_and(|claim| state.crl_number() == Some(claim))
        {
            peer.crl_claim = None;
        }
    }

    /// Sends what is due at `now`: the periodic heads, and the syncs claims or CRL pushes wait for.
    fn due(&mut self, now: Mono, ours: Option<&InBand>, rivals: &[InBand], out: &mut Vec<GossipOut>) {
        for (node, peer) in &mut self.peers {
            if let Some(at) = peer.next_head
                && now >= at
            {
                // The next in the phase of the session start: a late tick sends once and skips the missed.
                let missed = now.since(at).as_millis() / HEAD_INTERVAL.as_millis();
                let intervals = u32::try_from(missed.saturating_add(1)).unwrap_or(u32::MAX);
                peer.next_head = Some(at.saturating_add(HEAD_INTERVAL.saturating_mul(intervals)));
                send_heads(now, *node, peer, ours, rivals, out);
            }
            if (peer.claim.is_some() || peer.crl_claim.is_some() || peer.crl_sync_wanted.is_some())
                && peer.syncing.is_none()
                && now >= peer.next_sync
            {
                peer.syncing = Some(SyncGoal {
                    claim: peer.claim,
                    crl_claim: peer.crl_claim,
                    crl: peer.crl_sync_wanted,
                });
                peer.syncs = peer.syncs.saturating_add(1);
                out.push(GossipOut::Sync { peer: *node });
            }
        }
    }
}

/// The `Head` of the roster `state` acts on: its serial, its hash (the lowest while rosters of one serial
/// disagree, ISSUES #15), the time of the newest freshness statement about it (or the epoch when the node
/// holds none), and the active CRL number (or `0` when none is held). `None` before the first roster.
pub fn head(state: &TrustState) -> Option<InBand> {
    let (serial, hash) = (state.serial()?, state.hash()?);
    let fresh_time = state
        .statements()
        .map(Verified::object)
        .filter(|statement| statement.serial() == serial && statement.roster_hash() == hash)
        .map(FreshnessStmt::time)
        .max()
        .unwrap_or(WallTime::from(0));
    let crl_number = state.crl_number().unwrap_or(CrlNumber::from(0));
    Some(InBand::Head {
        serial,
        roster_hash: hash,
        fresh_time,
        crl_number,
    })
}

/// Additional `Head` announcements for rival rosters held at the current serial during equivocation,
/// excluding the primary [`head`].
///
/// Advertising rival hashes ensures peers holding only the lower-hash roster see an unreached hash
/// and open a sync stream to pull the rival roster, propagating equivocation across the mesh.
pub fn rival_heads(state: &TrustState) -> Vec<InBand> {
    let Some(serial) = state.serial() else {
        return Vec::new();
    };
    let Some(primary) = state.hash() else {
        return Vec::new();
    };
    let fresh_time = state
        .statements()
        .map(Verified::object)
        .filter(|statement| statement.serial() == serial)
        .map(FreshnessStmt::time)
        .max()
        .unwrap_or(WallTime::from(0));
    let crl_number = state.crl_number().unwrap_or(CrlNumber::from(0));
    let mut out = Vec::new();
    for roster in state.rosters_since(serial) {
        if roster.object().serial() != serial {
            continue;
        }
        let hash = roster_hash(roster.object());
        if hash != primary {
            out.push(InBand::Head {
                serial,
                roster_hash: hash,
                fresh_time,
                crl_number,
            });
        }
    }
    out
}

/// Whether `state` holds the roster `head` names, or a later serial.
pub fn reached(state: &TrustState, head: RosterHead) -> bool {
    match state.serial() {
        Some(serial) if serial > head.serial => true,
        Some(serial) if serial == head.serial => state
            .rosters_since(head.serial)
            .filter(|roster| roster.object().serial() == head.serial)
            .any(|roster| roster_hash(roster.object()) == head.hash),
        Some(_) | None => false,
    }
}

/// The serial and the hash a `Head` names.
fn roster_head(msg: &InBand) -> Option<RosterHead> {
    match *msg {
        InBand::Head {
            serial, roster_hash, ..
        } => Some(RosterHead {
            serial,
            hash: roster_hash,
        }),
        InBand::Probe { .. }
        | InBand::ProbeAck { .. }
        | InBand::PathOffer { .. }
        | InBand::PathAnswer { .. }
        | InBand::Commit { .. }
        | InBand::CommitAck { .. } => None,
    }
}

/// Sends the node's primary head (and any rival equivocation heads at the same serial) to `node`.
fn send_heads(
    now: Mono,
    node: NodeId,
    peer: &mut PeerGossip,
    ours: Option<&InBand>,
    rivals: &[InBand],
    out: &mut Vec<GossipOut>,
) {
    let Some(msg) = ours else {
        return;
    };
    if let Some(head) = roster_head(msg) {
        peer.sent = Some((now, head));
    }
    if let InBand::Head { crl_number, .. } = *msg {
        peer.sent_crl = (crl_number.get() > 0).then_some(crl_number);
    }
    out.push(GossipOut::SendInBand {
        to: node,
        msg: msg.clone(),
    });
    peer.sent_rivals = rivals.iter().filter_map(roster_head).collect();
    for rival in rivals {
        out.push(GossipOut::SendInBand {
            to: node,
            msg: rival.clone(),
        });
    }
}

/// The pause before the next sync after `failures` syncs in a row that did not reach the head they were
/// started for: [`SYNC_PAUSE`], doubled for each failure after the first, at most [`MAX_SYNC_PAUSE`].
fn pause(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    SYNC_PAUSE.saturating_mul(1_u32 << doublings).min(MAX_SYNC_PAUSE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pause_doubles_from_ten_seconds_to_ten_minutes() {
        let pauses: Vec<u64> = (0..=9).map(|failures| pause(failures).as_secs()).collect();
        assert_eq!(pauses, [10, 10, 20, 40, 80, 160, 320, 600, 600, 600]);
        assert_eq!(pause(u32::MAX), MAX_SYNC_PAUSE);
    }
}
