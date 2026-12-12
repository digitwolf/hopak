//! The newcomer's half of the join (DESIGN.md sections 3.3, 3.4, 4.2 and 13.6; decision-log rows 103, 105,
//! 106 and 111): the checks of a token, the invite's keys, the enrolment's state machine and the bootstrap
//! tunnel. Everything here is a value or a pure function of its inputs; the wall clock is a parameter, so
//! the rules are tested with chosen times. The driver ([`crate::Agent`]) executes what follows.
//!
//! # The enrolment
//!
//! ```text
//! enrolling ──Ack──▶ waiting_for_confirmation ──roster lists the node + member session──▶ member
//!     │                        │
//!     │                        └──the deadline, then its last call, while no roster lists the node──▶ failed
//!     ├──Notice (code 0) to an Enrol, or the lapse, while no redemption may be held──▶ failed
//!     └──the deadline (then its last call, if a redemption may be held), while no roster lists it──▶ failed
//! ```
//!
//! - **Enrolling.** `hpk0` holds the invite's WireGuard key; each enrolment session sends one `Enrol` once
//!   the state holds the roster that lists the invite open. A session or an attempt that ends before an
//!   `Ack` is followed by another enrolment attempt after the back-off.
//! - **An `Enrol` that may be held.** Once a session ended after its `Enrol` went out and before the answer
//!   came, the coordinator may hold the redemption, and the owner may confirm it: the `Ack` may be what was
//!   lost. From then on the join fails only at the end of the last call after its deadline and does not
//!   wait on the invite alone: member attempts with the mesh key take turns with the enrolment attempts
//!   while the invite is open, and go on alone after it lapsed, as an acknowledged join's do; a refusal is
//!   shown, not taken as the end, because the coordinator's notice that a confirming roster took the invite
//!   away reads the same.
//! - **Waiting.** The `Ack` came. When the enrolment session that took it ends (8 s of silence or closed),
//!   `hpk0` takes the mesh key and a member attempt follows at once. While member attempts fail, the invite
//!   is open by the roster in force and the clock, and the invite's keys are held, the attempts alternate
//!   between the member form and the enrolment form, with the back-off between any two (row 103).
//! - **Confirmed.** A roster in force that lists the node as a member with its identity key ends the
//!   enrolment, from whichever stream it came: the invite's keys are dropped, and the member form is used
//!   at once. The state is `member` once a member session is established.
//! - **Failed.** A `Notice` of code 0 that answers an `Enrol` while the coordinator holds no redemption of
//!   this join: every rule it applies (an identity key that is held, an invite redeemed by another identity,
//!   a lapsed or unknown invite, a first record whose key is held) refuses the same token and keys again.
//!   The text is shown, never interpreted (section 13.3). An invite that lapses before any `Enrol` went out
//!   fails too. `hpk0` goes back to the mesh key, without peers, and the join file records the failure.
//! - **The deadline** ([`join_deadline`]). Every join that no roster in force has confirmed ends once the
//!   agent's wall clock reaches the invite's `not_after` plus the coordinator's [`REDEMPTION_HOLD`] plus
//!   [`JOIN_CLOCK_MARGIN`]: by then the coordinator holds no redemption of it that no roster confirmed, and
//!   a newcomer whose invite was revoked, which never hears so (the hub drops the invite peer before the
//!   coordinator's last notice can cross), stops too. A join of which no `Enrol` can be held fails there.
//!   One that the owner may have confirmed without the node hearing of it (an `Ack` came, or an `Enrol`
//!   may be held) gets a last call first: its attempts go on as before for [`LAST_CALL`], counted from the
//!   first reading of the clock past the deadline in this run of the agent, at start too, and it fails at
//!   the end of it unless a roster that lists it came. A confirmation settles the redemption: the
//!   coordinator stores the first record, from which the hub builds the member's peer, and a member attempt
//!   in that time finds it, unless the record rules refused that record (row 107). A reading before the
//!   deadline again, as when the time service corrects a clock that ran ahead, takes the last call back. The
//!   join fails as above, waiting or enrolling, with the invite's keys or without, restored or not. A join
//!   that a roster in force confirmed has no deadline.
//!
//! An agent restarted before the confirmation holds no invite keys: they live in memory only (row 103). It
//! takes the join up from the join file: waiting, if the `Ack` was recorded, and otherwise enrolling, in
//! case its `Enrol` was stored and the `Ack` lost; in both it tries its mesh key alone as a member. Given
//! the same token again, it derives the invite's keys again and goes on as before the restart. A join the
//! file records as failed stays failed: no tunnel, no stream, and the same token resumes nothing. A join
//! restored past its deadline starts its last call at once, and makes its member attempts in it.
//!
//! The bootstrap tunnel ([`Bootstrap::wanted`]) is held while the join neither failed nor is over, the node
//! holds no record of the coordinator host, and the roster in force, if any, lists the node as this join's
//! invite or as a member: a node revoked before it held the host's record holds none.

use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use hopak_core::{IpNet, KEEPALIVE_S, PeerOp};
use hopak_host::BootstrapHost;
use hopak_proto::{
    JoinToken, NodeId, Params, QuicSpkiCommit, SigPublicKey, Ula, WallTime, WgPublicKey, wire,
};
use hopak_trust::{
    CredentialSecretKey, EnrolFingerprint, InviteQuicSeed, InviteSeed, TrustState, WgSecretKey,
};

use crate::error::JoinError;
use crate::state::{JoinAnchor, JoinProgress};
use crate::text;

/// The control port before a roster gives the parameters (DESIGN.md section 13.2).
pub(crate) const DEFAULT_CONTROL_PORT: u16 = hopak_host::DEFAULT_CONTROL_PORT;
/// The mesh MTU before a roster gives it: the default of DESIGN.md section 5.6, and the least a roster may
/// set.
const DEFAULT_MTU: u16 = 1280;
/// What nesting adds to the mesh MTU on `hpk0`: the WireGuard data header and tag, UDP and IPv6 (section
/// 5.6).
const NESTING_OVERHEAD: u16 = 80;

/// How long the coordinator keeps a redemption that no roster has confirmed: 24 hours from the moment it
/// stored it, which its clock put before the invite lapsed (DESIGN.md section 3.4). It is the coordinator's
/// `hopak_coord::REDEMPTION_HOLD`, which the agent does not link; the command line takes this one, and its
/// tests hold the two equal.
pub const REDEMPTION_HOLD: Duration = Duration::from_hours(24);

/// What the agent waits beyond the coordinator's hold before it gives a join up (DESIGN.md section 3.4,
/// decision-log row 120). The coordinator judges the hold, and the owner's `confirm` its last chance, by
/// the coordinator host's clock; the agent judges the deadline by its own. A newcomer whose clock runs
/// ahead would otherwise give up while the owner can still confirm, and one that was offline when the owner
/// confirmed at the last moment needs time to come back and hear of it. Waiting too long costs a tunnel to
/// the coordinator host's control port and a handshake a minute; giving up too early leaves a member that
/// never comes, which the owner must revoke and invite again.
pub const JOIN_CLOCK_MARGIN: Duration = Duration::from_hours(1);

/// How long a join that the owner may have confirmed goes on past its deadline before it fails: its last
/// call (DESIGN.md section 3.4, decision-log row 120), counted from the first reading of the wall clock past
/// the deadline in this run of the agent. A newcomer that was off or cut off when the owner confirmed it
/// learns of it only from a member session, which the hub then accepts: a node that boots after its
/// deadline makes its attempts in this time, while its network comes up, at the back-off's 60 s at most
/// apart. It is also the time a clock that ran ahead at boot has for the time service to set it back,
/// which takes the last call back. One that nobody confirmed costs five more minutes of attempts.
pub const LAST_CALL: Duration = Duration::from_mins(5);

/// The first wall-clock second at which a join of an invite that lapses at `not_after` ends unless a roster
/// in force lists the node as a member (DESIGN.md section 3.4): the lapse, plus the coordinator's
/// [`REDEMPTION_HOLD`], plus [`JOIN_CLOCK_MARGIN`]. By then the coordinator holds no redemption of the
/// invite that no roster confirmed. A join of which no `Enrol` went out fails there; one that the owner may
/// have confirmed fails at the end of the [`LAST_CALL`] that starts there. The sum saturates: a `not_after`
/// near the end of time gives a deadline that never comes.
pub fn join_deadline(not_after: WallTime) -> WallTime {
    let wait = REDEMPTION_HOLD
        .as_secs()
        .saturating_add(JOIN_CLOCK_MARGIN.as_secs());
    WallTime::from(not_after.as_secs().saturating_add(wait))
}

/// Checks the text of a join token at the agent's wall clock `now` (DESIGN.md sections 3.3 and 13.2): it
/// decodes, its fields hold the rules of section 13.2, and [`check_token_fields`] takes it.
///
/// # Errors
///
/// A [`JoinError`]; none of them holds any part of the text.
#[cfg(test)]
pub(crate) fn check_token(text: &str, now: WallTime) -> Result<JoinToken, JoinError> {
    let token: JoinToken = text.parse().map_err(|source| JoinError::Token { source })?;
    check_token_fields(token, now)
}

/// Checks what a decoded join token says, at the agent's wall clock `now`: it has not lapsed, its
/// introducer is the coordinator host, and it is not a dial-out token, which this version does not build
/// (DESIGN.md section 3.3).
///
/// # Errors
///
/// A [`JoinError`]; none of them holds any part of the token.
pub(crate) fn check_token_fields(token: JoinToken, now: WallTime) -> Result<JoinToken, JoinError> {
    if token.is_expired(now) {
        return Err(JoinError::Lapsed {
            not_after: token.not_after(),
        });
    }
    let (introducer, coordinator) = (token.introducer().node_id(), token.coordinator().node_id());
    // The token rules give the two one node id exactly when they have one key (section 13.2).
    if introducer != coordinator {
        return Err(JoinError::Introducer {
            introducer,
            coordinator,
        });
    }
    if token.is_dial_out() {
        return Err(JoinError::DialOut);
    }
    Ok(token)
}

/// The invite's keys, derived from the seed of its token (DESIGN.md section 13.1): the credential key, which
/// signs the enrolment stream's hello and the redemption, and the WireGuard key `hpk0` holds while the node
/// enrols.
///
/// They live in the agent's memory only and wipe themselves when dropped (decision-log row 103); the seed is
/// dropped, and wiped, as soon as they are derived. `Debug` shows nothing of them, not even a fingerprint.
pub(crate) struct InviteKeys {
    credential: CredentialSecretKey,
    wg: WgSecretKey,
    quic_seed: InviteQuicSeed,
}

impl InviteKeys {
    /// The keys of the invite `token` holds.
    pub(crate) fn derive(token: &JoinToken) -> Result<Self, JoinError> {
        let seed = InviteSeed::from_bytes(token.expose_invite_seed());
        let (mesh, node) = (token.mesh_id(), token.node_id());
        let credential = seed
            .credential_key(mesh, node)
            .map_err(|source| JoinError::Keys { source })?;
        let wg = seed
            .wg_key(mesh, node)
            .map_err(|source| JoinError::Keys { source })?;
        let quic_seed = seed
            .quic_identity_seed(mesh, node)
            .map_err(|source| JoinError::Keys { source })?;
        Ok(Self {
            credential,
            wg,
            quic_seed,
        })
    }

    /// The credential key.
    pub(crate) fn credential(&self) -> &CredentialSecretKey {
        &self.credential
    }

    /// The invite's WireGuard key.
    pub(crate) fn wg(&self) -> &WgSecretKey {
        &self.wg
    }

    /// The invite's deterministic bootstrap QUIC identity seed (DESIGN.md section 10.4).
    #[cfg(feature = "backend-quinn")]
    pub(crate) fn quic_seed(&self) -> &InviteQuicSeed {
        &self.quic_seed
    }

    /// The two public keys: the credential key and the WireGuard key, as the roster's `Invite` entry lists
    /// them.
    pub(crate) fn public(&self) -> InvitePublic {
        InvitePublic {
            credential: self.credential.public_key(),
            wg: self.wg.public_key(),
        }
    }
}

impl fmt::Debug for InviteKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteKeys(<held>)")
    }
}

/// The public halves of the invite's keys: what tells one token from another, and what the roster's `Invite`
/// entry must list for the `Enrol` to be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvitePublic {
    /// The credential key's public half: the entry's `cred_pub`.
    pub(crate) credential: SigPublicKey,
    /// The WireGuard key's public half: the entry's `invite_wg_pub`.
    pub(crate) wg: WgPublicKey,
}

/// Which key `hpk0` holds for an attempt, and with it the form of the attempt: the invite's key for the
/// enrolment form, the mesh key for the member form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyInUse {
    /// The invite's WireGuard key: the enrolment form.
    Invite,
    /// The node's mesh key: the member form.
    Mesh,
}

impl KeyInUse {
    /// The name `status` shows.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::Mesh => "mesh",
        }
    }
}

/// Where the enrolment stands; `status` shows it as `enrolment.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinPhase {
    /// No `Enrol` was acknowledged yet.
    Enrolling,
    /// The coordinator acknowledged the `Enrol`; no roster lists the node as a member yet.
    WaitingForConfirmation,
    /// A roster in force lists the node as a member with its identity key, and a member session is
    /// established.
    Member,
    /// The coordinator refused an `Enrol` while it could hold no redemption of this join, the invite lapsed
    /// before any `Enrol` went out, or the join's deadline, and the last call after it where it had one,
    /// ended before a roster listed the node ([`join_deadline`], [`LAST_CALL`]).
    Failed,
}

impl JoinPhase {
    /// The name `status` shows.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Enrolling => "enrolling",
            Self::WaitingForConfirmation => "waiting_for_confirmation",
            Self::Member => "member",
            Self::Failed => "failed",
        }
    }
}

/// What a reading of the wall clock did to the join's deadline ([`Enrolment::expire`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expiry {
    /// Nothing changed: no deadline applies, it has not come, or the last call goes on.
    Nothing,
    /// The deadline came, and the join's last call starts: it fails at `until` unless a roster that lists
    /// the node comes first.
    LastCall {
        /// When the last call ends.
        until: WallTime,
    },
    /// The clock reads before the deadline again: the last call is taken back.
    Withdrawn,
    /// The join failed here.
    Failed,
}

/// What comes after an attempt or a session of the join ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Next {
    /// The key, and so the form, of the next attempt.
    pub(crate) key: KeyInUse,
    /// Whether it starts at once, without the back-off's pause: the first member attempt after an
    /// acknowledged enrolment stream ended (decision-log row 103).
    pub(crate) at_once: bool,
}

/// Where the `Enrol` of the session that runs stands. A session is named by the generation of the agent's
/// control link, which rises with every session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnrolSent {
    /// None on this session.
    No,
    /// Sent on the session of this generation, and not answered yet.
    Unanswered(u64),
    /// Acknowledged on the session of this generation.
    Acknowledged(u64),
}

/// A join in progress, or how it ended in this run of the agent (see the [module documentation](self)).
#[derive(Debug)]
pub(crate) struct Enrolment {
    node: NodeId,
    coordinator: NodeId,
    not_after: WallTime,
    fingerprint: EnrolFingerprint,
    /// The invite's keys, while they are held.
    invite: Option<InviteKeys>,
    /// The node's first record, signed at the join, which every `Enrol` carries (row 105).
    first_record: Option<wire::Signed>,
    phase: JoinPhase,
    since: WallTime,
    last_error: Option<String>,
    /// The key of the attempt or session that runs, or of the next.
    key: KeyInUse,
    confirmed: bool,
    enrol: EnrolSent,
    /// The coordinator may hold a redemption of this join that no `Ack` told of: a session ended after its
    /// `Enrol` went out and before the answer came, or the agent restarted without a recorded `Ack`.
    maybe_held: bool,
    /// When this run of the agent first read its wall clock past the deadline, for a join that the owner may
    /// have confirmed: its last call runs from then ([`LAST_CALL`]).
    last_call: Option<WallTime>,
}

impl Enrolment {
    /// A join that starts at `now` with the invite's keys and the node's first record: enrolling, with the
    /// invite's key on `hpk0`.
    pub(crate) fn start(
        anchor: &JoinAnchor,
        identity: &SigPublicKey,
        invite: InviteKeys,
        first_record: wire::Signed,
        now: WallTime,
    ) -> Self {
        Self {
            node: anchor.node,
            coordinator: anchor.coordinator,
            not_after: anchor.not_after,
            fingerprint: EnrolFingerprint::of(anchor.mesh, anchor.node, identity),
            invite: Some(invite),
            first_record: Some(first_record),
            phase: JoinPhase::Enrolling,
            since: now,
            last_error: None,
            key: KeyInUse::Invite,
            confirmed: false,
            enrol: EnrolSent::No,
            maybe_held: false,
            last_call: None,
        }
    }

    /// The join of an agent that restarted before a roster listed it, as far as its join file says it went
    /// (decision-log row 103): it holds no invite keys, so it tries its mesh key alone, as a member. Waiting
    /// when the file records the `Ack`; enrolling otherwise, with a redemption the coordinator may hold;
    /// failed when the file records the failure, which nothing undoes. `None` for a join that is over.
    pub(crate) fn restored(anchor: &JoinAnchor, identity: &SigPublicKey) -> Option<Self> {
        let (phase, since, last_error) = match anchor.progress {
            JoinProgress::Enrolling { since } => (JoinPhase::Enrolling, since, None),
            JoinProgress::Acknowledged { since } => (JoinPhase::WaitingForConfirmation, since, None),
            JoinProgress::Failed { since } => (
                JoinPhase::Failed,
                since,
                Some(String::from("the join failed before the agent restarted")),
            ),
            JoinProgress::Joined { .. } => return None,
        };
        Some(Self {
            node: anchor.node,
            coordinator: anchor.coordinator,
            not_after: anchor.not_after,
            fingerprint: EnrolFingerprint::of(anchor.mesh, anchor.node, identity),
            invite: None,
            first_record: None,
            phase,
            since,
            last_error,
            key: KeyInUse::Mesh,
            confirmed: false,
            enrol: EnrolSent::No,
            maybe_held: phase != JoinPhase::Failed,
            last_call: None,
        })
    }

    /// Whether the join still runs: neither a member nor failed.
    pub(crate) fn is_active(&self) -> bool {
        matches!(
            self.phase,
            JoinPhase::Enrolling | JoinPhase::WaitingForConfirmation
        )
    }

    /// Whether the invite's keys would be taken again ([`Self::resume`]): the join runs, nothing confirmed
    /// it, and the keys are not held, as after a restart.
    pub(crate) fn can_resume(&self) -> bool {
        self.is_active() && !self.confirmed && self.invite.is_none()
    }

    /// Takes the invite's keys again, derived from the token of this join given again, and a first record
    /// signed again: the next attempt is an enrolment attempt. `false`, and nothing taken, unless
    /// [`Self::can_resume`].
    pub(crate) fn resume(&mut self, invite: InviteKeys, first_record: wire::Signed) -> bool {
        if !self.can_resume() {
            return false;
        }
        self.invite = Some(invite);
        self.first_record = Some(first_record);
        self.key = KeyInUse::Invite;
        self.enrol = EnrolSent::No;
        true
    }

    /// Where the join stands.
    pub(crate) fn phase(&self) -> JoinPhase {
        self.phase
    }

    /// The key of the attempt or session that runs, or of the next.
    pub(crate) fn key(&self) -> KeyInUse {
        self.key
    }

    /// The invite's keys, while they are held.
    pub(crate) fn invite(&self) -> Option<&InviteKeys> {
        self.invite.as_ref()
    }

    /// The node's first record, while an `Enrol` may still need it.
    pub(crate) fn first_record(&self) -> Option<&wire::Signed> {
        self.first_record.as_ref()
    }

    /// Whether the session of `generation`, an enrolment session, is to send its `Enrol`: the join runs,
    /// the invite's keys are held, nothing confirmed it yet, and this session has sent none.
    pub(crate) fn enrol_due(&self, generation: u64) -> bool {
        let sent_here = matches!(
            self.enrol,
            EnrolSent::Unanswered(sent) | EnrolSent::Acknowledged(sent) if sent == generation
        );
        self.is_active()
            && self.invite.is_some()
            && !self.confirmed
            && self.key == KeyInUse::Invite
            && !sent_here
    }

    /// The `Enrol` went out on the session of `generation`.
    pub(crate) fn enrol_sent(&mut self, generation: u64) {
        self.enrol = EnrolSent::Unanswered(generation);
    }

    /// Whether the session of `generation` waits for the answer to its `Enrol`.
    pub(crate) fn awaits_answer(&self, generation: u64) -> bool {
        self.enrol == EnrolSent::Unanswered(generation)
    }

    /// The coordinator acknowledged the `Enrol` of the session of `generation` at `now`: the node waits for
    /// the owner's confirmation. `true` when the join turned to waiting here, which the join file records;
    /// `false` when no `Enrol` of that session waited for an answer, or the join waited already.
    pub(crate) fn acknowledged(&mut self, generation: u64, now: WallTime) -> bool {
        if !self.awaits_answer(generation) {
            return false;
        }
        self.enrol = EnrolSent::Acknowledged(generation);
        if self.phase != JoinPhase::Enrolling {
            return false;
        }
        self.phase = JoinPhase::WaitingForConfirmation;
        self.since = now;
        self.last_error = None;
        true
    }

    /// The coordinator refused the `Enrol` of the session of `generation` with a `Notice` of code 0 at
    /// `now`, for the reason `text`: the join has failed, and the invite's keys are dropped. `false` when no
    /// `Enrol` of that session waited for an answer, as for a notice that a session ends with; once an
    /// `Enrol` was acknowledged, because the coordinator keeps the redemption it acknowledged; and while the
    /// coordinator may hold one that no `Ack` told of. In the last two a code-0 notice that meets a later
    /// `Enrol` may be the one that ends a stream whose invite the confirming roster took away, which the
    /// coordinator can send before it reads that `Enrol`.
    pub(crate) fn refused(&mut self, generation: u64, text: &str, now: WallTime) -> bool {
        if !self.awaits_answer(generation) || self.phase != JoinPhase::Enrolling || self.maybe_held {
            return false;
        }
        self.fail(&format!("the coordinator refused the enrolment: {text}"), now);
        true
    }

    /// Notes a reason why an attempt or a session did not get further, for `status`; a text from the
    /// coordinator is cut short and cleaned first ([`text::shown`]).
    pub(crate) fn note(&mut self, why: &str) {
        if self.is_active() {
            self.last_error = Some(text::shown(why));
        }
    }

    /// The attempt or session that ran with [`Self::key`] ended at `now`, and `generation` was its
    /// session's: what comes next, or `None` when the join is over, or failed here, at its deadline or the
    /// end of its last call ([`Self::expire`]) or at a lapse before any `Enrol`. `invite_open` says whether
    /// the roster in force lists the invite with its keys and the clock has not reached its `not_after`.
    pub(crate) fn ended(&mut self, generation: u64, now: WallTime, invite_open: bool) -> Option<Next> {
        if !self.is_active() {
            return None;
        }
        // Past the deadline, or its last call, nothing can confirm the join any more: no attempt follows.
        if self.expire(now) == Expiry::Failed {
            return None;
        }
        let acknowledged_here = self.enrol == EnrolSent::Acknowledged(generation);
        // An `Enrol` whose answer never came may be stored: its `Ack` may be what was lost.
        if self.enrol == EnrolSent::Unanswered(generation) {
            self.maybe_held = true;
        }
        self.enrol = EnrolSent::No;
        let next = match (self.key, self.phase) {
            // An enrolment that may be stored takes turns with a member attempt: the owner may have
            // confirmed it, and the hub then holds the member's peer and no longer the invite's.
            (KeyInUse::Invite, JoinPhase::Enrolling) if self.maybe_held => Next {
                key: KeyInUse::Mesh,
                at_once: false,
            },
            // An enrolment that the coordinator cannot hold tries again, unless the invite has lapsed.
            (KeyInUse::Invite, JoinPhase::Enrolling) => {
                if now >= self.not_after {
                    let text = "the invite lapsed before an enrolment reached the coordinator";
                    self.fail(text, now);
                    return None;
                }
                Next {
                    key: KeyInUse::Invite,
                    at_once: false,
                }
            }
            // An acknowledged enrolment turns to the mesh key: at once when this session took the `Ack`.
            (KeyInUse::Invite, _) => Next {
                key: KeyInUse::Mesh,
                at_once: acknowledged_here,
            },
            // A member attempt that failed goes back to the invite while it is open and its keys are held.
            (KeyInUse::Mesh, _) => {
                let back = self.invite.is_some() && !self.confirmed && invite_open;
                let key = if back { KeyInUse::Invite } else { KeyInUse::Mesh };
                Next { key, at_once: false }
            }
        };
        self.key = next.key;
        Some(next)
    }

    /// A roster in force lists the node as a member with its identity key: the enrolment is over, from
    /// whichever stream the roster came. The invite's keys are dropped and the mesh key is used from now on.
    /// `true` the first time.
    pub(crate) fn confirm(&mut self) -> bool {
        if self.confirmed || !self.is_active() {
            return false;
        }
        self.confirmed = true;
        self.invite = None;
        self.first_record = None;
        self.key = KeyInUse::Mesh;
        self.enrol = EnrolSent::No;
        true
    }

    /// When the join ends unless a roster in force lists the node as a member first ([`join_deadline`]):
    /// `None` once it is over, failed or confirmed, when no deadline applies.
    pub(crate) fn deadline(&self) -> Option<WallTime> {
        (self.is_active() && !self.confirmed).then(|| join_deadline(self.not_after))
    }

    /// When the driver looks at the deadline again ([`Self::expire`]): the deadline, or the end of the last
    /// call while one runs; `None` when no deadline applies.
    pub(crate) fn deadline_check_at(&self) -> Option<WallTime> {
        let deadline = self.deadline()?;
        Some(self.last_call.map(last_call_end).unwrap_or(deadline))
    }

    /// Whether the owner may have confirmed the join without the node hearing of it: the coordinator
    /// acknowledged an `Enrol`, or may hold one whose answer never came. Of any other join the coordinator
    /// holds nothing to confirm.
    fn may_be_confirmed(&self) -> bool {
        self.phase == JoinPhase::WaitingForConfirmation || self.maybe_held || self.enrol != EnrolSent::No
    }

    /// Looks at the deadline at the wall clock `now` ([`Self::deadline`]; DESIGN.md section 3.4), whatever
    /// the join's state, keys or past. A join that the owner may have confirmed starts its last call at the
    /// first reading past the deadline and fails at the first reading [`LAST_CALL`] after that; a reading
    /// before the deadline takes the last call back. Any other join fails at the deadline. A failure drops
    /// the invite's keys, and `hpk0` goes back to the mesh key. Nothing changes for a join that is over,
    /// failed or confirmed.
    pub(crate) fn expire(&mut self, now: WallTime) -> Expiry {
        let Some(deadline) = self.deadline() else {
            return Expiry::Nothing;
        };
        if now < deadline {
            return match self.last_call.take() {
                Some(_) => Expiry::Withdrawn,
                None => Expiry::Nothing,
            };
        }
        let hold = REDEMPTION_HOLD.as_secs() / 3600;
        let margin = JOIN_CLOCK_MARGIN.as_secs() / 3600;
        let text = if self.may_be_confirmed() {
            let Some(since) = self.last_call else {
                self.last_call = Some(now);
                return Expiry::LastCall {
                    until: last_call_end(now),
                };
            };
            if now < last_call_end(since) {
                return Expiry::Nothing;
            }
            format!(
                "no roster confirmed the join by {deadline}, {hold} h after the invite lapsed, when the \
                 coordinator drops a redemption that no roster confirmed, and {margin} h more for the \
                 clocks, nor in the {} min of member attempts that followed",
                LAST_CALL.as_secs() / 60
            )
        } else {
            format!(
                "no roster confirmed the join by {deadline}, {hold} h after the invite lapsed and {margin} h \
                 more for the clocks, and no Enrol of it went out"
            )
        };
        self.fail(&text, now);
        Expiry::Failed
    }

    /// A member session is established at `now`: once the node is confirmed, it is a member.
    pub(crate) fn member_established(&mut self, now: WallTime) {
        if self.confirmed && self.is_active() {
            self.phase = JoinPhase::Member;
            self.since = now;
            self.last_error = None;
        }
    }

    /// Ends the join at `now` for the reason `text`: the invite's keys are dropped, and `hpk0` goes back to
    /// the mesh key.
    fn fail(&mut self, text: &str, now: WallTime) {
        self.phase = JoinPhase::Failed;
        self.since = now;
        self.last_error = Some(text::shown(text));
        self.invite = None;
        self.first_record = None;
        self.key = KeyInUse::Mesh;
        self.enrol = EnrolSent::No;
    }

    /// What `status` shows of the join.
    pub(crate) fn view(&self) -> EnrolmentView<'_> {
        EnrolmentView {
            state: self.phase.as_str(),
            node: self.node,
            coordinator: self.coordinator,
            not_after: self.not_after,
            fingerprint: self.fingerprint,
            key_in_use: self.key.as_str(),
            seed_held: self.invite.is_some(),
            last_error: self.last_error.as_deref(),
            since: self.since,
        }
    }
}

/// The end of a last call that started at `since` ([`LAST_CALL`]).
fn last_call_end(since: WallTime) -> WallTime {
    WallTime::from(since.as_secs().saturating_add(LAST_CALL.as_secs()))
}

/// What `status` shows of a join: the object `enrolment` (see [`crate::status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrolmentView<'a> {
    /// `enrolling`, `waiting_for_confirmation`, `member` or `failed`.
    pub(crate) state: &'static str,
    /// The node id of the invite.
    pub(crate) node: NodeId,
    /// The coordinator host the token names.
    pub(crate) coordinator: NodeId,
    /// When the invite lapses.
    pub(crate) not_after: WallTime,
    /// The enrolment fingerprint of the node's identity key.
    pub(crate) fingerprint: EnrolFingerprint,
    /// `invite` or `mesh`.
    pub(crate) key_in_use: &'static str,
    /// Whether the agent holds the invite's keys, which it derived from the seed.
    pub(crate) seed_held: bool,
    /// Why the last attempt or session ended, or why the join failed.
    pub(crate) last_error: Option<&'a str>,
    /// When the state last changed.
    pub(crate) since: WallTime,
}

/// The MTU of `hpk0` for a newcomer: the roster's mesh MTU `mtu`, or the default before a roster, with the
/// nesting overhead.
pub(crate) fn device_mtu(mtu: Option<u16>) -> u16 {
    mtu.unwrap_or(DEFAULT_MTU).saturating_add(NESTING_OVERHEAD)
}

/// The one peer of the bootstrap tunnel: the coordinator host as the join token names it (DESIGN.md section
/// 3.4, ISSUES #43).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BootstrapPeer {
    /// The coordinator host's WireGuard key.
    pub(crate) key: WgPublicKey,
    /// Optional 32-byte commitment to the coordinator host's QUIC TLS SPKI from the join token.
    pub(crate) spki_commit: Option<QuicSpkiCommit>,
    /// The coordinator host's app IPv6 address, as a /128: its only allowed address.
    pub(crate) allowed: IpNet,
    /// The first introducer endpoint that is an address.
    pub(crate) endpoint: Option<SocketAddr>,
    /// The persistent keepalive, 25 s: the newcomer is taken to be behind NAT (section 5.7).
    pub(crate) keepalive_s: u16,
}

impl BootstrapPeer {
    /// The operation that creates the peer, or brings it to this configuration; the endpoint applies only
    /// when it creates it (DESIGN.md section 5.2).
    pub(crate) fn upsert(&self) -> PeerOp {
        PeerOp::Upsert {
            key: self.key,
            psk: None,
            allowed_ips: vec![self.allowed],
            keepalive_s: self.keepalive_s,
            initial_endpoint: self.endpoint,
        }
    }
}

/// What `hpk0` holds while the netmap has no peer for the coordinator host (DESIGN.md section 3.4): the key
/// in use, this node's app IPv6 address, one peer for the coordinator host, and a route for that host's app
/// address through `hpk0`; and the host's half of it, with the filter that lets the control stream out and
/// its replies in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bootstrap {
    /// This node's app IPv6 address, from the mesh id and the node id (section 7.1).
    pub(crate) address: Ipv6Addr,
    /// The device MTU: the roster's mesh MTU, or the default before a roster, with the nesting overhead.
    pub(crate) mtu: u16,
    /// The coordinator host's peer.
    pub(crate) peer: BootstrapPeer,
    /// The address, the route and the filter on the host, under the roster's mesh MTU and control port, or
    /// the defaults before a roster, as the control stream takes them ([`crate::upstream::join_target`]).
    pub(crate) host: BootstrapHost,
}

impl Bootstrap {
    /// The tunnel a node whose join file is `anchor` holds by `state`, the verified state it holds, and
    /// `failed`, whether its join failed in this run (DESIGN.md section 3.4, ISSUES #43): [`Self::of`]
    /// under the parameters of the roster in force, or the defaults before a roster, while
    ///
    /// - the join has not failed, here or before a restart, and is not over;
    /// - the node holds no record of the coordinator host the token names; and
    /// - the roster in force, if one is held, lists the node: as this join's invite, by the public halves
    ///   of its keys, or as a member, whose netmap keeps the tunnel's peer beside its own.
    ///
    /// A node that the roster in force lists as neither, as one revoked before it held the host's record,
    /// gets none: it is no member, and its devices are emptied as any other's are.
    #[cfg(test)]
    pub(crate) fn wanted(anchor: &JoinAnchor, state: Option<&TrustState>, failed: bool) -> Option<Self> {
        Self::wanted_at(anchor, state, failed, 0)
    }

    /// Like [`Self::wanted`], selecting the introducer endpoint candidate at `endpoint_index`
    /// (wrapping around [`JoinAnchor::endpoint_candidates`]) so a newcomer on a non-hairpinning LAN
    /// can rotate from an unreachable static WAN endpoint to a local LAN endpoint across retries.
    pub(crate) fn wanted_at(
        anchor: &JoinAnchor,
        state: Option<&TrustState>,
        failed: bool,
        endpoint_index: usize,
    ) -> Option<Self> {
        if failed || state.is_some_and(|state| state.record(anchor.coordinator).is_some()) {
            return None;
        }
        let Some(state) = state.filter(|state| state.roster().is_some()) else {
            return Self::of_at(anchor, None, endpoint_index);
        };
        let public = anchor.invite();
        let invite = state
            .invite(anchor.node)
            .is_some_and(|invite| invite.cred_key() == public.credential && invite.wg_key() == public.wg);
        if !invite && state.member(anchor.node).is_none() {
            return None;
        }
        Self::of_at(
            anchor,
            state.roster().map(|roster| roster.object().params()),
            endpoint_index,
        )
    }

    /// The tunnel of the node `anchor` names, under the roster parameters `params` if a roster is held;
    /// `None` once the join is over or failed, when the token's key of the coordinator host is not used
    /// again ([`JoinAnchor::token_coordinator_key`]).
    #[cfg(test)]
    pub(crate) fn of(anchor: &JoinAnchor, params: Option<&Params>) -> Option<Self> {
        Self::of_at(anchor, params, 0)
    }

    /// Like [`Self::of`], picking the introducer endpoint candidate at `endpoint_index`.
    pub(crate) fn of_at(anchor: &JoinAnchor, params: Option<&Params>, endpoint_index: usize) -> Option<Self> {
        let key = anchor.token_coordinator_key()?;
        let ula = Ula::from_mesh_id(&anchor.mesh);
        Some(Self {
            address: ula.app(anchor.node),
            mtu: device_mtu(params.map(Params::mtu)),
            peer: BootstrapPeer {
                key,
                spki_commit: anchor.coordinator_spki,
                allowed: IpNet::from(ula.app(anchor.coordinator)),
                endpoint: anchor.endpoint_at(endpoint_index),
                keepalive_s: KEEPALIVE_S,
            },
            host: BootstrapHost::new(ula, anchor.node, anchor.coordinator, params),
        })
    }

    /// The route through `hpk0`: the coordinator host's app address.
    pub(crate) fn route(&self) -> IpNet {
        self.peer.allowed
    }
}

#[cfg(test)]
mod tests {
    use hopak_proto::MeshId;
    use hopak_proto::token::{IntroducerEndpoint, encode};
    use hopak_trust::IdentitySecretKey;

    use super::*;

    const T0: u64 = 1_800_000_000;
    const NOT_AFTER: u64 = T0 + 900;

    fn at(secs: u64) -> WallTime {
        WallTime::from(secs)
    }

    fn message(seed: u8) -> wire::Token {
        let key = |byte: u8| {
            WgSecretKey::from_bytes(&[byte; 32])
                .public_key()
                .as_bytes()
                .to_vec()
        };
        wire::Token {
            mesh_id: vec![0x4D; 32],
            authority_pub: IdentitySecretKey::from_bytes(&[0xA0; 32]).public_key().to_wire(),
            roster_serial: 2,
            roster_hash: vec![0x11; 32],
            introducer: Some(wire::token::Introducer {
                node_id: 1,
                wg_pub: key(0xC1),
                endpoints: vec![
                    wire::token::Endpoint {
                        class: 2,
                        endpoint: "hub.example.net:51821".into(),
                    },
                    wire::token::Endpoint {
                        class: 1,
                        endpoint: "192.0.2.1:51821".into(),
                    },
                ],
                quic_spki_commit: Vec::new(),
            }),
            coordinator: Some(wire::token::Coordinator {
                node_id: 1,
                wg_pub: key(0xC1),
            }),
            node_id: 5,
            invite_seed: vec![seed; 32],
            not_after: NOT_AFTER,
            dial_out: false,
            authority_pub_sha384: Vec::new(),
        }
    }

    fn text(message: &wire::Token) -> String {
        encode(message).unwrap().expose_str().to_owned()
    }

    fn anchor() -> JoinAnchor {
        JoinAnchor::from_token(&check_token(&text(&message(0x5E)), at(T0)).unwrap(), at(T0)).unwrap()
    }

    #[test]
    fn a_token_is_refused_when_lapsed_through_another_introducer_or_dialling_out() {
        let good = message(0x5E);
        let _ok = check_token(&text(&good), at(NOT_AFTER - 1)).unwrap();
        // `not_after` is the first second at which it no longer holds.
        let lapsed = check_token(&text(&good), at(NOT_AFTER)).unwrap_err();
        assert!(matches!(lapsed, JoinError::Lapsed { .. }), "{lapsed:?}");

        let mut relay = message(0x5E);
        let other = WgSecretKey::from_bytes(&[0xC2; 32]).public_key();
        relay.introducer = Some(wire::token::Introducer {
            node_id: 2,
            wg_pub: other.as_bytes().to_vec(),
            endpoints: vec![wire::token::Endpoint {
                class: 2,
                endpoint: "relay.example.net:51821".into(),
            }],
            quic_spki_commit: Vec::new(),
        });
        let error = check_token(&text(&relay), at(T0)).unwrap_err();
        assert!(matches!(error, JoinError::Introducer { .. }), "{error:?}");

        let mut dial = message(0x5E);
        dial.dial_out = true;
        let error = check_token(&text(&dial), at(T0)).unwrap_err();
        assert!(matches!(error, JoinError::DialOut), "{error:?}");
        assert_eq!(error.to_string(), "dial-out invites are not built yet");
    }

    #[test]
    fn the_invite_keys_are_those_of_the_seed_and_print_nothing() {
        let token = check_token(&text(&message(0x5E)), at(T0)).unwrap();
        let keys = InviteKeys::derive(&token).unwrap();
        let seed = InviteSeed::from_bytes(&[0x5E; 32]);
        let mesh = MeshId::from_bytes([0x4D; 32]);
        let node = NodeId::new(5).unwrap();
        let credential = seed.credential_key(mesh, node).unwrap().public_key();
        assert_eq!(keys.credential().public_key(), credential);
        assert_eq!(
            keys.wg().public_key(),
            seed.wg_key(mesh, node).unwrap().public_key()
        );
        let debug = format!("{keys:?}");
        assert_eq!(debug, "InviteKeys(<held>)");
        let other = InviteKeys::derive(&check_token(&text(&message(0x5F)), at(T0)).unwrap()).unwrap();
        assert_ne!(other.public(), keys.public());
    }

    #[test]
    fn the_bootstrap_tunnel_reaches_the_coordinators_app_address_alone_at_the_first_address_endpoint() {
        let mut anchor = anchor();
        let plan = Bootstrap::of(&anchor, None).unwrap();
        let ula = Ula::from_mesh_id(&anchor.mesh);
        assert_eq!(plan.address, ula.app(anchor.node));
        assert_eq!(plan.mtu, 1360);
        assert_eq!(plan.peer.allowed, IpNet::from(ula.app(NodeId::new(1).unwrap())));
        assert_eq!(plan.route(), plan.peer.allowed);
        // The host's half names the same two addresses, under the defaults before a roster.
        assert_eq!(plan.host.address(), plan.address);
        assert_eq!(IpNet::from(plan.host.coordinator()), plan.route());
        assert_eq!((plan.host.mtu(), plan.host.control_port()), (1280, 8765));
        // Under a roster, its mesh MTU and control port, as the control stream takes them.
        let roster = crate::upstream::tests::roster_with(1, &[(1, hopak_proto::Roles::ALL, &[])], 1400, 9765);
        let plan = Bootstrap::of(&anchor, Some(roster.params())).unwrap();
        assert_eq!(plan.mtu, 1480);
        assert_eq!((plan.host.mtu(), plan.host.control_port()), (1400, 9765));
        assert_eq!(plan.peer.keepalive_s, 25);
        // The first endpoint is a name, which needs resolving: the first address is taken.
        assert!(matches!(
            anchor.endpoints.first(),
            Some(IntroducerEndpoint::Static(_))
        ));
        assert_eq!(plan.peer.endpoint, Some("192.0.2.1:51821".parse().unwrap()));
        assert_eq!(plan.peer.key, WgSecretKey::from_bytes(&[0xC1; 32]).public_key());
        let PeerOp::Upsert {
            allowed_ips,
            keepalive_s,
            initial_endpoint,
            psk,
            ..
        } = plan.peer.upsert()
        else {
            panic!("an upsert");
        };
        assert_eq!(allowed_ips, [plan.peer.allowed]);
        assert_eq!((keepalive_s, initial_endpoint), (25, plan.peer.endpoint));
        assert!(psk.is_none());
        // Once the join is over, the token's key of the coordinator host is used for nothing.
        anchor.progress = JoinProgress::Joined { since: at(T0 + 60) };
        assert_eq!(anchor.token_coordinator_key(), None);
        assert_eq!(Bootstrap::of(&anchor, None), None);
    }

    /// The invite of the join `anchor` describes, as a roster lists it.
    fn listed_invite(anchor: &JoinAnchor) -> wire::Invite {
        wire::Invite {
            node_id: anchor.node.into(),
            name: "box5".into(),
            cred_pub: anchor.credential.to_wire(),
            invite_wg_pub: anchor.invite_key.as_bytes().to_vec(),
            not_after: NOT_AFTER,
            ..wire::Invite::default()
        }
    }

    #[test]
    fn the_tunnel_is_held_while_the_roster_lists_the_invite_or_the_member_and_takes_its_parameters() {
        use hopak_proto::{Roles, Roster};

        use crate::upstream::tests::{
            MemberSpec, apply_record, authority, empty, identity, mesh_key, roster_inviting,
        };

        let take = |state: &mut TrustState, roster: Roster| {
            state.apply_roster(authority().sign(&roster)).unwrap();
        };
        let hub: MemberSpec<'_> = (1, Roles::ALL, &[]);
        let anchor = anchor();
        // Before a roster: the defaults, the port the control stream takes then.
        let plan = Bootstrap::wanted(&anchor, None, false).unwrap();
        assert_eq!(
            (plan.mtu, plan.host.mtu(), plan.host.control_port()),
            (1360, 1280, 8765)
        );
        assert_eq!(Bootstrap::wanted(&anchor, Some(&empty()), false), Some(plan));

        // A roster lists the invite: its mesh MTU and control port, which the control stream goes to in
        // either form.
        let mut state = empty();
        take(
            &mut state,
            roster_inviting(2, &[hub], vec![listed_invite(&anchor)], 1400, 9765),
        );
        let plan = Bootstrap::wanted(&anchor, Some(&state), false).unwrap();
        assert_eq!(
            (plan.mtu, plan.host.mtu(), plan.host.control_port()),
            (1480, 1400, 9765)
        );
        for key in [KeyInUse::Invite, KeyInUse::Mesh] {
            let target = crate::upstream::join_target(
                &anchor,
                Some(&state),
                key,
                mesh_key(5),
                identity(5).public_key(),
            )
            .unwrap();
            let to = target.target.destination();
            assert_eq!(
                (*to.ip(), to.port()),
                (plan.host.coordinator(), plan.host.control_port())
            );
        }
        // Not once the join failed.
        assert_eq!(Bootstrap::wanted(&anchor, Some(&state), true), None);
        // An invite of the node id with other keys is another join's.
        let mut other = listed_invite(&anchor);
        other.invite_wg_pub = mesh_key(9).as_bytes().to_vec();
        let mut elsewhere = empty();
        take(
            &mut elsewhere,
            roster_inviting(2, &[hub], vec![other], 1400, 9765),
        );
        assert_eq!(Bootstrap::wanted(&anchor, Some(&elsewhere), false), None);

        // Confirmed: a member without the hub's record keeps the tunnel beside its netmap.
        let member: MemberSpec<'_> = (5, Roles::NONE, &[]);
        take(
            &mut state,
            roster_inviting(3, &[hub, member], Vec::new(), 1400, 9765),
        );
        assert_eq!(Bootstrap::wanted(&anchor, Some(&state), false), Some(plan));
        let mut held = state.clone();
        apply_record(&mut held, 1, &[]);
        assert_eq!(Bootstrap::wanted(&anchor, Some(&held), false), None);
        // Revoked before the hub's record came: listed as neither, so no tunnel, and the devices are
        // emptied as any non-member's.
        take(&mut state, roster_inviting(4, &[hub], Vec::new(), 1400, 9765));
        assert_eq!(Bootstrap::wanted(&anchor, Some(&state), false), None);
    }

    fn started() -> Enrolment {
        let token = check_token(&text(&message(0x5E)), at(T0)).unwrap();
        let identity = IdentitySecretKey::from_bytes(&[0xB5; 32]).public_key();
        let keys = InviteKeys::derive(&token).unwrap();
        Enrolment::start(&anchor(), &identity, keys, wire::Signed::default(), at(T0))
    }

    #[test]
    fn an_enrolment_that_never_went_out_tries_again_with_the_invite_key_until_the_invite_lapses() {
        let mut join = started();
        assert_eq!(join.phase(), JoinPhase::Enrolling);
        assert_eq!(join.key(), KeyInUse::Invite);
        assert!(join.enrol_due(1));
        // A session that ends before its Enrol went out: the coordinator holds nothing.
        let next = join.ended(1, at(T0 + 5), true).unwrap();
        assert_eq!(
            next,
            Next {
                key: KeyInUse::Invite,
                at_once: false
            }
        );
        assert!(join.enrol_due(2));
        // The invite lapses before any Enrol went out: the join fails, drops the keys and turns hpk0 back to
        // the mesh key.
        assert_eq!(join.ended(2, at(NOT_AFTER), true), None);
        assert_eq!(join.phase(), JoinPhase::Failed);
        assert!(join.invite().is_none());
        assert_eq!(join.key(), KeyInUse::Mesh);
        assert_eq!(join.view().key_in_use, "mesh");
        assert!(join.view().last_error.unwrap().contains("lapsed"));
    }

    #[test]
    fn an_enrol_whose_answer_never_came_takes_turns_with_member_attempts_and_fails_only_at_the_deadline() {
        let mut join = started();
        join.enrol_sent(1);
        assert!(!join.enrol_due(1), "one Enrol per session");
        // The session ends before the answer: the Ack may be what was lost, and the owner may confirm.
        let next = join.ended(1, at(T0 + 5), true).unwrap();
        assert_eq!(
            next,
            Next {
                key: KeyInUse::Mesh,
                at_once: false
            }
        );
        assert_eq!(join.phase(), JoinPhase::Enrolling);
        // The member attempt fails while the invite is open: back to the invite's key, which sends again.
        assert_eq!(join.ended(2, at(T0 + 7), true).unwrap().key, KeyInUse::Invite);
        assert!(join.enrol_due(3));
        join.enrol_sent(3);
        // A code-0 notice to it may be the one that ends the stream of a confirmed invite: no failure.
        assert!(!join.refused(3, "node 5 is no longer listed", at(T0 + 8)));
        assert_eq!(join.phase(), JoinPhase::Enrolling);
        assert_eq!(join.ended(3, at(T0 + 9), true).unwrap().key, KeyInUse::Mesh);
        // The invite lapses: the mesh key alone, and still no failure.
        assert_eq!(join.ended(4, at(NOT_AFTER), false).unwrap().key, KeyInUse::Mesh);
        assert_eq!(
            join.ended(5, at(NOT_AFTER + 600), false).unwrap().key,
            KeyInUse::Mesh
        );
        assert_eq!(join.phase(), JoinPhase::Enrolling);
        assert!(join.view().seed_held);
        // An Ack on a later session makes it wait.
        assert_eq!(
            join.ended(6, at(NOT_AFTER + 601), true).unwrap().key,
            KeyInUse::Invite
        );
        join.enrol_sent(7);
        assert!(join.acknowledged(7, at(NOT_AFTER + 602)));
        assert_eq!(join.phase(), JoinPhase::WaitingForConfirmation);
    }

    #[test]
    fn an_acknowledged_enrolment_switches_at_once_then_alternates_while_the_invite_is_open() {
        let mut join = started();
        join.enrol_sent(1);
        assert!(
            !join.acknowledged(2, at(T0 + 1)),
            "an Ack of another session answers nothing"
        );
        assert!(join.acknowledged(1, at(T0 + 1)));
        assert_eq!(join.phase(), JoinPhase::WaitingForConfirmation);
        assert_eq!(join.view().since, at(T0 + 1));
        // The stream that took the Ack ends: the mesh key, at once.
        let first = join.ended(1, at(T0 + 30), true).unwrap();
        assert_eq!(
            first,
            Next {
                key: KeyInUse::Mesh,
                at_once: true
            }
        );
        // The member attempt fails while the invite is open: back to the invite, after the back-off.
        let back = join.ended(2, at(T0 + 31), true).unwrap();
        assert_eq!(
            back,
            Next {
                key: KeyInUse::Invite,
                at_once: false
            }
        );
        // An enrolment attempt that never got its session established turns to the mesh key after the
        // back-off, not at once.
        let member = join.ended(3, at(T0 + 33), true).unwrap();
        assert_eq!(
            member,
            Next {
                key: KeyInUse::Mesh,
                at_once: false
            }
        );
        // A closed invite leaves the mesh key alone.
        let alone = join.ended(4, at(T0 + 40), false).unwrap();
        assert_eq!(
            alone,
            Next {
                key: KeyInUse::Mesh,
                at_once: false
            }
        );
        // The acknowledged state outlives the invite's lapse: no failure.
        let late = join.ended(5, at(NOT_AFTER + 10), false).unwrap();
        assert_eq!(late.key, KeyInUse::Mesh);
        assert_eq!(join.phase(), JoinPhase::WaitingForConfirmation);
    }

    #[test]
    fn a_refused_enrol_fails_the_join_and_a_later_notice_does_not() {
        let mut join = started();
        join.enrol_sent(1);
        assert!(join.acknowledged(1, at(T0 + 1)));
        // A notice after the Ack, such as the one a session ends with, is no refusal.
        assert!(!join.refused(1, "no longer listed", at(T0 + 2)));
        assert_eq!(join.phase(), JoinPhase::WaitingForConfirmation);

        // An acknowledged join sends its Enrol again on a later enrolment session; a code-0 notice there,
        // such as the one that ends the stream when the confirming roster drops the invite, fails nothing.
        assert_eq!(join.ended(1, at(T0 + 9), true).unwrap().key, KeyInUse::Mesh);
        assert_eq!(join.ended(2, at(T0 + 10), true).unwrap().key, KeyInUse::Invite);
        assert!(join.enrol_due(3));
        join.enrol_sent(3);
        assert!(!join.refused(3, "invite 5 is no longer listed", at(T0 + 11)));
        assert_eq!(join.phase(), JoinPhase::WaitingForConfirmation);
        assert!(join.invite().is_some());

        let mut refused = started();
        refused.enrol_sent(7);
        assert!(refused.refused(7, "invite 5 was redeemed with another identity key", at(T0 + 3)));
        assert_eq!(refused.phase(), JoinPhase::Failed);
        assert!(!refused.view().seed_held);
        assert_eq!(
            refused.view().key_in_use,
            "mesh",
            "hpk0 goes back to the mesh key"
        );
        assert_eq!(refused.ended(7, at(T0 + 4), true), None);
        assert!(!refused.enrol_due(8));
    }

    #[test]
    fn a_text_from_the_coordinator_is_cut_short_and_cleaned_before_it_is_kept() {
        let mut join = started();
        let long = format!("invite 5 {}", "\u{7}".repeat(200_000));
        join.note(&long);
        let kept = join.view().last_error.unwrap();
        assert!(kept.len() <= text::MAX_SHOWN, "{} bytes", kept.len());
        assert!(kept.starts_with("invite 5 "), "{kept}");
        assert!(!kept.contains('\u{7}'), "{kept:?}");
        join.enrol_sent(1);
        assert!(join.refused(1, &long, at(T0 + 1)));
        let kept = join.view().last_error.unwrap();
        assert!(kept.len() <= text::MAX_SHOWN, "{} bytes", kept.len());
        assert!(
            kept.starts_with("the coordinator refused the enrolment: invite 5"),
            "{kept}"
        );
    }

    #[test]
    fn a_confirmation_drops_the_keys_and_the_member_session_makes_the_node_a_member() {
        let mut join = started();
        join.enrol_sent(1);
        join.member_established(at(T0 + 2));
        assert_eq!(
            join.phase(),
            JoinPhase::Enrolling,
            "no member before a roster lists it"
        );
        assert!(join.confirm());
        assert!(!join.confirm());
        assert_eq!(join.key(), KeyInUse::Mesh);
        assert!(join.invite().is_none());
        assert!(!join.enrol_due(2));
        // A member attempt that fails after the confirmation stays with the mesh key.
        let next = join.ended(2, at(T0 + 3), true).unwrap();
        assert_eq!(next.key, KeyInUse::Mesh);
        join.member_established(at(T0 + 9));
        assert_eq!(join.phase(), JoinPhase::Member);
        assert_eq!(join.view().since, at(T0 + 9));
        assert_eq!(join.ended(3, at(T0 + 10), true), None, "the join is over");
        assert!(!join.can_resume());
    }

    fn invite_keys() -> InviteKeys {
        InviteKeys::derive(&check_token(&text(&message(0x5E)), at(T0)).unwrap()).unwrap()
    }

    #[test]
    fn a_restarted_join_takes_up_where_its_file_says_with_the_mesh_key_alone() {
        let identity = IdentitySecretKey::from_bytes(&[0xB5; 32]).public_key();
        let mut anchor = anchor();
        anchor.progress = JoinProgress::Acknowledged { since: at(T0 + 3) };
        let mut join = Enrolment::restored(&anchor, &identity).unwrap();
        assert_eq!(join.phase(), JoinPhase::WaitingForConfirmation);
        assert_eq!(join.view().since, at(T0 + 3), "the time of the Ack");
        assert_eq!(join.key(), KeyInUse::Mesh);
        assert!(!join.view().seed_held);
        assert!(!join.enrol_due(1));
        for generation in 1..5 {
            let next = join.ended(generation, at(T0 + generation), true).unwrap();
            assert_eq!(
                next,
                Next {
                    key: KeyInUse::Mesh,
                    at_once: false
                }
            );
        }
        assert_eq!(
            join.view().fingerprint,
            EnrolFingerprint::of(anchor.mesh, anchor.node, &identity)
        );

        // Without a recorded Ack it enrols, and its redemption may be held: no failure at the lapse.
        anchor.progress = JoinProgress::Enrolling { since: at(T0) };
        let mut join = Enrolment::restored(&anchor, &identity).unwrap();
        assert_eq!(join.phase(), JoinPhase::Enrolling);
        assert_eq!(join.view().since, at(T0));
        assert_eq!(join.key(), KeyInUse::Mesh);
        assert_eq!(
            join.ended(1, at(NOT_AFTER + 1), false).unwrap().key,
            KeyInUse::Mesh
        );
        assert_eq!(join.phase(), JoinPhase::Enrolling);
        // The same token given again: the invite's keys, and an enrolment attempt next.
        assert!(join.can_resume());
        assert!(join.resume(invite_keys(), wire::Signed::default()));
        assert_eq!(join.key(), KeyInUse::Invite);
        assert!(join.view().seed_held);
        assert!(join.enrol_due(2));
        assert!(
            !join.resume(invite_keys(), wire::Signed::default()),
            "held already"
        );

        // A join that is over is not taken up.
        anchor.progress = JoinProgress::Joined { since: at(T0 + 9) };
        assert!(Enrolment::restored(&anchor, &identity).is_none());
    }

    /// The deadline of the test invite: 25 hours after it lapses.
    const DEADLINE: u64 = NOT_AFTER + 25 * 3600;
    /// The last call: five minutes.
    const LAST_CALL_S: u64 = 300;

    #[test]
    fn the_deadline_is_the_lapse_the_coordinators_hold_and_an_hour_and_never_overflows() {
        assert_eq!(REDEMPTION_HOLD, Duration::from_hours(24));
        assert_eq!(JOIN_CLOCK_MARGIN, Duration::from_hours(1));
        assert_eq!(LAST_CALL, Duration::from_secs(LAST_CALL_S));
        assert_eq!(join_deadline(at(NOT_AFTER)), at(DEADLINE));
        // At the end of time it stays there, a deadline that never comes.
        assert_eq!(join_deadline(at(u64::MAX)), at(u64::MAX));
        assert_eq!(join_deadline(at(u64::MAX - 25 * 3600)), at(u64::MAX));
        assert_eq!(join_deadline(at(u64::MAX - 25 * 3600 - 1)), at(u64::MAX - 1));
        assert_eq!(join_deadline(at(0)), at(25 * 3600));
        assert_eq!(last_call_end(at(u64::MAX - 1)), at(u64::MAX));
    }

    proptest::proptest! {
        #[test]
        fn the_deadline_follows_the_lapse_by_25_hours_or_saturates(not_after: u64) {
            let deadline = join_deadline(at(not_after)).as_secs();
            proptest::prop_assert_eq!(deadline, not_after.saturating_add(25 * 3600));
            proptest::prop_assert!(deadline >= not_after);
        }
    }

    /// A join that the owner may have confirmed without the node hearing of it, of kind 0 to 3: waiting
    /// after an `Ack`, enrolling with an `Enrol` that may be held, and restored from the join file enrolling
    /// or acknowledged.
    fn confirmable_join(kind: usize) -> (&'static str, Enrolment) {
        let identity = IdentitySecretKey::from_bytes(&[0xB5; 32]).public_key();
        let mut anchor = anchor();
        match kind {
            0 => {
                let mut waiting = started();
                waiting.enrol_sent(1);
                assert!(waiting.acknowledged(1, at(T0 + 1)));
                ("waiting", waiting)
            }
            1 => {
                let mut maybe_held = started();
                maybe_held.enrol_sent(1);
                assert_eq!(maybe_held.ended(1, at(T0 + 5), true).unwrap().key, KeyInUse::Mesh);
                ("maybe held", maybe_held)
            }
            2 => {
                anchor.progress = JoinProgress::Enrolling { since: at(T0) };
                (
                    "restored enrolling",
                    Enrolment::restored(&anchor, &identity).unwrap(),
                )
            }
            _ => {
                anchor.progress = JoinProgress::Acknowledged { since: at(T0 + 3) };
                (
                    "restored waiting",
                    Enrolment::restored(&anchor, &identity).unwrap(),
                )
            }
        }
    }

    /// The four of [`confirmable_join`].
    fn confirmable_joins() -> Vec<(&'static str, Enrolment)> {
        (0..4).map(confirmable_join).collect()
    }

    /// Every kind of active join: one started with the invite's keys, of which no `Enrol` went out, and
    /// those of [`confirmable_joins`].
    fn active_joins() -> Vec<(&'static str, Enrolment)> {
        let mut joins = vec![("started", started())];
        joins.extend(confirmable_joins());
        joins
    }

    /// The join failed at `since` by its deadline, with the reason that starts with `reason`: the mesh key,
    /// no seed; and for good: no second failure, no deadline, no attempt, no resumption.
    fn check_failed_for_good(join: &mut Enrolment, since: u64, reason: &str, what: &str) {
        assert_eq!(join.phase(), JoinPhase::Failed, "{what}");
        let view = join.view();
        assert_eq!(view.since, at(since), "{what}");
        assert_eq!((view.key_in_use, view.seed_held), ("mesh", false), "{what}");
        let error = view.last_error.unwrap();
        assert!(
            error.starts_with("no roster confirmed the join by 1800090900, 24 h after the invite lapsed"),
            "{what}: {error}"
        );
        assert!(error.contains(reason), "{what}: {error}");
        assert!(error.len() <= text::MAX_SHOWN, "{what}: {error}");
        assert_eq!(join.expire(at(since + 60)), Expiry::Nothing, "{what}");
        assert_eq!(join.view().since, at(since), "{what}");
        assert_eq!(
            (join.deadline(), join.deadline_check_at()),
            (None, None),
            "{what}"
        );
        assert_eq!(join.ended(9, at(since + 61), false), None, "{what}");
        assert!(!join.enrol_due(10), "{what}");
        assert!(!join.can_resume(), "{what}");
    }

    #[test]
    fn a_join_of_which_no_enrol_went_out_fails_at_its_deadline_and_not_a_second_before() {
        let mut join = started();
        assert_eq!(join.deadline_check_at(), Some(at(DEADLINE)));
        assert_eq!(join.expire(at(DEADLINE - 1)), Expiry::Nothing);
        assert!(join.is_active());
        assert_eq!(join.expire(at(DEADLINE)), Expiry::Failed);
        check_failed_for_good(&mut join, DEADLINE, "no Enrol of it went out", "started");
        // At the end of an attempt as well: nothing follows it.
        let mut join = started();
        assert_eq!(join.ended(7, at(DEADLINE), true), None);
        check_failed_for_good(&mut join, DEADLINE, "no Enrol of it went out", "started, ended");
    }

    #[test]
    fn a_join_the_owner_may_have_confirmed_gets_a_last_call_at_its_deadline_and_fails_at_its_end() {
        for (what, mut join) in confirmable_joins() {
            let phase = join.phase();
            assert_eq!(join.deadline_check_at(), Some(at(DEADLINE)), "{what}");
            assert_eq!(join.expire(at(DEADLINE - 1)), Expiry::Nothing, "{what}");
            assert_eq!(
                join.expire(at(DEADLINE)),
                Expiry::LastCall {
                    until: at(DEADLINE + LAST_CALL_S)
                },
                "{what}"
            );
            // The last call changes nothing but the time the join is looked at next.
            assert_eq!((join.phase(), join.is_active()), (phase, true), "{what}");
            assert_eq!(join.deadline(), Some(at(DEADLINE)), "{what}");
            assert_eq!(
                join.deadline_check_at(),
                Some(at(DEADLINE + LAST_CALL_S)),
                "{what}"
            );
            assert_eq!(join.expire(at(DEADLINE)), Expiry::Nothing, "{what}");
            // Its attempts go on, with the mesh key: the invite lapsed a day ago.
            let next = join.ended(9, at(DEADLINE + LAST_CALL_S - 1), false);
            assert_eq!(next.map(|next| next.key), Some(KeyInUse::Mesh), "{what}");
            assert_eq!(
                join.expire(at(DEADLINE + LAST_CALL_S - 1)),
                Expiry::Nothing,
                "{what}"
            );
            assert_eq!(join.expire(at(DEADLINE + LAST_CALL_S)), Expiry::Failed, "{what}");
            let reason = "nor in the 5 min of member attempts that followed";
            check_failed_for_good(&mut join, DEADLINE + LAST_CALL_S, reason, what);
        }
    }

    #[test]
    fn the_last_call_counts_from_the_first_reading_past_the_deadline_at_start_or_at_an_attempts_end() {
        let late = DEADLINE + 3600;
        for (what, mut join) in confirmable_joins() {
            // Restored an hour past the deadline, as after the node was off: the last call starts now.
            let until = at(late + LAST_CALL_S);
            assert_eq!(join.expire(at(late)), Expiry::LastCall { until }, "{what}");
            assert_eq!(join.expire(at(late + LAST_CALL_S - 1)), Expiry::Nothing, "{what}");
            // An attempt that ends in it is followed by another; one that ends at its end is not.
            assert!(
                join.ended(4, at(late + LAST_CALL_S - 1), false).is_some(),
                "{what}"
            );
            assert_eq!(join.ended(5, at(late + LAST_CALL_S), false), None, "{what}");
            let reason = "nor in the 5 min";
            check_failed_for_good(&mut join, late + LAST_CALL_S, reason, what);
        }
        for (what, mut join) in confirmable_joins() {
            // The end of an attempt past the deadline starts the last call too: another attempt follows.
            assert!(join.ended(4, at(late), false).is_some(), "{what}");
            assert_eq!(join.deadline_check_at(), Some(at(late + LAST_CALL_S)), "{what}");
            assert_eq!(join.ended(5, at(late + LAST_CALL_S), false), None, "{what}");
            assert_eq!(join.view().since, at(late + LAST_CALL_S), "{what}");
        }
    }

    #[test]
    fn a_clock_that_comes_back_before_the_deadline_takes_the_last_call_back() {
        for (what, mut join) in confirmable_joins() {
            // A clock three hours ahead at boot reads past the deadline...
            let ahead = DEADLINE + 3 * 3600;
            let until = at(ahead + LAST_CALL_S);
            assert_eq!(join.expire(at(ahead)), Expiry::LastCall { until }, "{what}");
            // ...until the time service sets it back, within the last call.
            assert_eq!(join.expire(at(DEADLINE - 2 * 3600)), Expiry::Withdrawn, "{what}");
            assert_eq!(join.deadline_check_at(), Some(at(DEADLINE)), "{what}");
            assert_eq!(join.expire(at(DEADLINE - 1)), Expiry::Nothing, "{what}");
            assert!(join.is_active(), "{what}");
            // The deadline itself starts a last call of its own.
            let until = at(DEADLINE + LAST_CALL_S);
            assert_eq!(join.expire(at(DEADLINE)), Expiry::LastCall { until }, "{what}");
            assert_eq!(join.expire(at(DEADLINE + LAST_CALL_S)), Expiry::Failed, "{what}");
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        /// Over any rising readings of the clock around the deadline, a join that the owner may have
        /// confirmed fails at the first reading a last call after the first reading past the deadline, and
        /// at no other.
        #[test]
        fn a_last_call_ends_at_the_first_reading_five_minutes_after_the_first_past_the_deadline(
            kind in 0..4_usize,
            first in (DEADLINE - 900)..(DEADLINE + 900),
            steps in proptest::collection::vec(0..200_u64, 1..24),
        ) {
            let (what, mut join) = confirmable_join(kind);
            let mut reading = first;
            let mut past: Option<u64> = None;
            let mut failed: Option<u64> = None;
            for step in std::iter::once(0).chain(steps) {
                reading += step;
                let expiry = join.expire(at(reading));
                // Past readings are never before the deadline: the readings rise.
                let expected = match (failed, past) {
                    (None, None) if reading >= DEADLINE => {
                        past = Some(reading);
                        Expiry::LastCall { until: at(reading + LAST_CALL_S) }
                    }
                    (None, Some(since)) if reading >= since + LAST_CALL_S => {
                        failed = Some(reading);
                        Expiry::Failed
                    }
                    _ => Expiry::Nothing,
                };
                proptest::prop_assert_eq!(expiry, expected, "{} at {}", what, reading);
            }
            proptest::prop_assert_eq!(join.phase() == JoinPhase::Failed, failed.is_some());
            if let Some(since) = failed {
                proptest::prop_assert_eq!(join.view().since, at(since));
            }
        }
    }

    #[test]
    fn a_join_that_a_roster_confirmed_has_no_deadline() {
        for (what, mut join) in active_joins() {
            assert!(join.confirm(), "{what}");
            assert_eq!(
                (join.deadline(), join.deadline_check_at()),
                (None, None),
                "{what}"
            );
            // The member session comes after the deadline: still a member, never failed.
            assert_eq!(join.expire(at(DEADLINE + 3600)), Expiry::Nothing, "{what}");
            assert!(join.ended(3, at(DEADLINE + 3600), false).is_some(), "{what}");
            assert_ne!(join.phase(), JoinPhase::Failed, "{what}");
            join.member_established(at(DEADLINE + 3601));
            assert_eq!(join.phase(), JoinPhase::Member, "{what}");
            assert_eq!(join.expire(at(DEADLINE + 3602)), Expiry::Nothing, "{what}");
        }
        // A roster that comes in the last call ends it: the join no longer fails by the clock.
        for (what, mut join) in confirmable_joins() {
            assert!(
                matches!(join.expire(at(DEADLINE)), Expiry::LastCall { .. }),
                "{what}"
            );
            assert!(join.confirm(), "{what}");
            assert_eq!(join.deadline_check_at(), None, "{what}");
            assert_eq!(join.expire(at(DEADLINE + 3600)), Expiry::Nothing, "{what}");
            assert!(join.ended(3, at(DEADLINE + 3600), false).is_some(), "{what}");
            join.member_established(at(DEADLINE + 3601));
            assert_eq!(join.phase(), JoinPhase::Member, "{what}");
        }
        // A join restored as failed keeps its own reason and time.
        let identity = IdentitySecretKey::from_bytes(&[0xB5; 32]).public_key();
        let mut anchor = anchor();
        anchor.progress = JoinProgress::Failed { since: at(T0 + 9) };
        let mut failed = Enrolment::restored(&anchor, &identity).unwrap();
        assert_eq!(failed.deadline(), None);
        assert_eq!(failed.expire(at(DEADLINE)), Expiry::Nothing);
        assert_eq!(failed.view().since, at(T0 + 9));
    }

    #[test]
    fn the_join_file_knows_its_token_by_the_invites_public_keys() {
        let anchor = anchor();
        let public = invite_keys().public();
        assert_eq!(anchor.invite(), public);
        assert!(anchor.is_token(anchor.mesh, anchor.node, &public));
        let other = InviteKeys::derive(&check_token(&text(&message(0x5F)), at(T0)).unwrap())
            .unwrap()
            .public();
        assert!(!anchor.is_token(anchor.mesh, anchor.node, &other));
        assert!(!anchor.is_token(anchor.mesh, NodeId::new(6).unwrap(), &public));
    }
}
