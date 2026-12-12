//! The agent's side of a join (DESIGN.md sections 3.4, 4.2 and 13.6; decision-log rows 103, 105 and 106):
//! `LocalJoin`, the stream to the coordinator host the token names, the `Enrol`, and the switch to the mesh
//! key. The rules are [`crate::join`]'s; this is where the driver executes them.

use hopak_core::NetmapBuilder;
use hopak_core::control::{ControlOut, Form, NoticeKind, Phase, Stored};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, local_reply::Reply};
use hopak_proto::{JoinToken, NodeRecord, Redemption, WallTime, chain};
use hopak_trust::{Signed, TrustState};
use tokio::time::Instant;

use super::{Agent, Anchored, Upstream, lists_member};
use crate::control::Connector;
use crate::defense::DefenseBackend;
use crate::error::JoinError;
use crate::join::{self, Enrolment, Expiry, InviteKeys, KeyInUse, Next};
use crate::listen::notice;
use crate::path::PinDriver;
use crate::peers::PeerNet;
use crate::record;
use crate::state::{JoinAnchor, JoinProgress, NodeKeys};
use crate::upstream::{self, RemoteTarget};

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    /// `LocalJoin` (DESIGN.md sections 3.4 and 13.6, decision-log row 106): checks the token, makes the
    /// node's keys, writes them and the join file, and starts the enrolment. The answer is
    /// `LocalJoinStarted` with the new identity key, or a `Notice` of code 0 that holds nothing of the
    /// token.
    ///
    /// A repeat of the token of the join that runs, known by the public halves of the invite's keys in the
    /// join file, is answered with `LocalJoinStarted` again, after a restart too; then an agent that no
    /// longer holds the invite's keys, as after a restart, takes them again from the token, unless it
    /// lapsed, and goes on enrolling (decision-log row 103). Any other token, and any token on a node that
    /// belongs to a mesh, is answered with a `Notice`.
    pub(super) async fn join(&mut self, request: wire::LocalJoin) -> wire::LocalReply {
        // A node that belongs to a mesh and runs no join reads no token.
        if let (Some(anchor), None) = (self.anchor.as_ref(), &self.enrolment) {
            return already(anchor);
        }
        let parsed = request.token.parse::<JoinToken>();
        // The text is wiped here, whatever comes next.
        drop(request);
        let token = match parsed {
            Ok(token) => token,
            Err(source) => {
                let error = JoinError::Token { source };
                return notice(&chain(&error).to_string());
            }
        };
        let invite = match InviteKeys::derive(&token) {
            Ok(invite) => invite,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        let (mesh, node) = (token.mesh_id(), token.node_id());
        let now = self.wall();
        if self
            .join_anchor
            .as_ref()
            .is_some_and(|join| join.is_token(mesh, node, &invite.public()))
        {
            if !token.is_expired(now) {
                self.resume_join(invite, now);
            }
            return started(&self.keys);
        }
        if let Some(anchor) = self.anchor.as_ref() {
            return already(anchor);
        }
        let token = match join::check_token_fields(token, now) {
            Ok(token) => token,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        let anchor = match JoinAnchor::from_token(&token, now) {
            Ok(anchor) => anchor,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        // The seed goes with the token; the invite's keys stay in memory only (row 103).
        drop(token);
        let keys = match NodeKeys::for_join(&self.keys.gateway, &self.random) {
            Ok(keys) => keys,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        // The first record publishes no local endpoints: no roster gives the node roles yet (row 111).
        let first = match self.sign_initial_record(Some(&keys), mesh, node, now) {
            Ok(signed) => signed,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        let (dir, file, random) = (self.dir.clone(), anchor.clone(), self.random.clone());
        // The keys first and the join file last: a crash in between leaves a node that belongs to no mesh.
        // The task gives back the keys the files hold afterwards, and the write's failure: after a failure
        // the keys are read back, so that what the agent holds is what a restart reads. A key file may have
        // been replaced, and `init` signs with what the agent holds.
        let stored = tokio::task::spawn_blocking(move || {
            match keys.store_for_join(&dir).and_then(|()| file.store(&dir)) {
                Ok(()) => (Ok(keys), None),
                Err(error) => (
                    NodeKeys::load_or_create(&dir, &random).map(|(keys, _)| keys),
                    Some(error),
                ),
            }
        })
        .await;
        let (held, failed) = match stored {
            Ok(outcome) => outcome,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        if let Some(error) = failed {
            let text = chain(&error).to_string();
            tracing::error!(error = text, "join: the keys or the join file not written");
            match held {
                Ok(on_disk) => self.keys = on_disk,
                Err(error) => tracing::error!(
                    error = %chain(&error),
                    "join: the keys not read back; the agent holds those it started with"
                ),
            }
            return notice(&format!("the keys or the join file could not be written: {text}"));
        }
        self.keys = match held {
            Ok(keys) => keys,
            Err(error) => return notice(&chain(&error).to_string()),
        };
        let identity = self.keys.identity.public_key();
        tracing::info!(
            %mesh,
            %node,
            coordinator = %anchor.coordinator,
            "joining: keys and join file written, enrolling"
        );
        let trust = anchor.trust();
        self.anchor = Some(Anchored::of_join(&anchor));
        self.state = Some(TrustState::new(mesh, trust));
        self.builder = Some(NetmapBuilder::new(node).with_gateway_backend(self.tunnel.gw_backend));
        self.own_record = Some(first.clone());
        self.enrolment = Some(Enrolment::start(&anchor, &identity, invite, first, now));
        self.join_anchor = Some(anchor);
        self.join_saved = true;
        self.bootstrap_endpoint_index = 0;
        self.follow_upstream();
        self.reconcile(false).await;
        started(&self.keys)
    }

    /// The invite's keys given again, from the token of this join, at `now`: an agent that no longer holds
    /// them, as after a restart, takes them, with a first record signed again, and the next attempt is an
    /// enrolment attempt, at once. A second `Enrol` of the same identity key is acknowledged again (decision-
    /// log row 106).
    fn resume_join(&mut self, invite: InviteKeys, now: WallTime) {
        let Some((mesh, node)) = self.anchor.as_ref().map(|a| (a.mesh, a.node)) else {
            return;
        };
        if !self.enrolment.as_ref().is_some_and(Enrolment::can_resume) {
            return;
        }
        let first = match self.sign_initial_record(None, mesh, node, now) {
            Ok(signed) => signed,
            Err(error) => {
                tracing::error!(error = %chain(&error), "first node record not signed again");
                return;
            }
        };
        let Some(enrolment) = self.enrolment.as_mut() else {
            return;
        };
        if !enrolment.resume(invite, first.clone()) {
            return;
        }
        tracing::info!(%node, "the token was given again: enrolling with the invite's keys");
        self.own_record = Some(first);
        if matches!(self.upstream, Upstream::Joining { .. }) {
            let target = self.join_target();
            self.control.retarget(target, Instant::now());
        }
    }

    /// Signs an initial enrolment `NodeRecord` with no local endpoints and this node's `QuicSpkiCommit`.
    fn sign_initial_record(
        &mut self,
        override_keys: Option<&NodeKeys>,
        mesh: hopak_proto::MeshId,
        node: hopak_proto::NodeId,
        now: WallTime,
    ) -> Result<wire::Signed, hopak_proto::ValidationError> {
        let wg_pub = override_keys.unwrap_or(&self.keys).mesh.public_key();
        let gw_pub = override_keys.unwrap_or(&self.keys).gateway.public_key();
        let quic_spki_commit = self.local_quic_spki_commit(wg_pub);
        let gw_quic_spki_commit = self.local_gw_quic_spki_commit(gw_pub);
        let advertised = self.advertised_ports();
        let keys = override_keys.unwrap_or(&self.keys);
        record::sign_with_lifecycle(
            keys,
            mesh,
            node,
            advertised,
            &[],
            None,
            now,
            Some(now),
            None,
            quic_spki_commit,
            gw_quic_spki_commit,
        )
        .map(hopak_trust::Signed::into_wire)
    }

    /// The stream of the join's next attempt, in the form its key gives ([`upstream::join_target`]).
    pub(super) fn join_target(&self) -> Option<RemoteTarget> {
        let anchor = self.join_anchor.as_ref()?;
        upstream::join_target(
            anchor,
            self.state.as_ref(),
            self.key_in_use(),
            self.keys.mesh.public_key(),
            self.keys.identity.public_key(),
        )
    }

    /// Whether the join's session runs in the enrolment form.
    fn enrolment_session(&self) -> bool {
        matches!(self.upstream, Upstream::Joining { .. })
            && self
                .control
                .target()
                .is_some_and(|target| matches!(target.form, Form::Enrolment(_)))
    }

    /// A session was established: on a member session of a confirmed join, the node is a member.
    pub(super) fn join_established(&mut self) {
        let member = self
            .control
            .target()
            .is_some_and(|target| matches!(target.form, Form::Member(_)));
        let now = self.wall();
        if member && let Some(enrolment) = self.enrolment.as_mut() {
            enrolment.member_established(now);
        }
    }

    /// An `Ack` on the join's enrolment session: the `Enrol` is stored, and the join file records it the
    /// first time (DESIGN.md section 4.4), so that a restart waits instead of enrolling. `true` when it
    /// answered an `Enrol`.
    pub(super) async fn join_acknowledged(&mut self, stored: Stored) -> bool {
        if stored != Stored::Nothing || !self.enrolment_session() {
            return false;
        }
        let (generation, now) = (self.control.generation(), self.wall());
        let Some(enrolment) = self.enrolment.as_mut() else {
            return false;
        };
        let answered = enrolment.awaits_answer(generation);
        if enrolment.acknowledged(generation, now) {
            tracing::info!("enrolment acknowledged: waiting for the owner's confirmation");
            if let Some(join) = self.join_anchor.as_mut()
                && matches!(join.progress, JoinProgress::Enrolling { .. })
            {
                join.progress = JoinProgress::Acknowledged { since: now };
                self.join_saved = false;
            }
            self.save_join().await;
        }
        answered
    }

    /// A `Notice` of `kind` on the join's session, whose `text` is cut short and cleaned already. One of code
    /// 0 that answers the `Enrol` is the coordinator's refusal, which fails the join: `true` then, and the
    /// devices are brought back from the bootstrap tunnel at once. Any other is a reason for `status`.
    pub(super) fn join_notice(&mut self, kind: NoticeKind, text: &str) -> bool {
        if !matches!(self.upstream, Upstream::Joining { .. }) {
            return false;
        }
        let enrolment_session = self.enrolment_session();
        let (generation, now) = (self.control.generation(), self.wall());
        let Some(enrolment) = self.enrolment.as_mut() else {
            return false;
        };
        let refusal = enrolment_session && kind == NoticeKind::Refused;
        if refusal && enrolment.refused(generation, text, now) {
            tracing::error!(text, "the coordinator refused the enrolment: the join has failed");
            self.record_failure(now);
            return true;
        }
        enrolment.note(text);
        false
    }

    /// Looks at the deadline of the join that runs at the wall clock `now` ([`Enrolment::expire`], DESIGN.md
    /// section 3.4): the lapse plus the coordinator's hold and the margin for the clocks, then, for a join
    /// that the owner may have confirmed, a last call of the attempts that run anyway. A failure is recorded
    /// in the join file, and the bootstrap tunnel goes at the rebuild that follows; the caller then follows
    /// the upstream, which takes the stream away, unless it ends an attempt that does so. The driver looks at
    /// every wake before an attempt can start, the first of which comes at once at start, at the end of
    /// every attempt, and at the deadline and the end of the last call themselves
    /// ([`Enrolment::deadline_check_at`]); a connection is never needed for it. `true` when the join failed
    /// here.
    pub(super) fn check_join_deadline(&mut self, now: WallTime) -> bool {
        let Some(enrolment) = self.enrolment.as_mut() else {
            return false;
        };
        match enrolment.expire(now) {
            Expiry::Nothing => false,
            Expiry::LastCall { until } => {
                tracing::warn!(
                    %until,
                    "the join's deadline has passed: its attempts go on until then, in case the owner \
                     confirmed it, and it fails after that unless a roster lists this node"
                );
                false
            }
            Expiry::Withdrawn => {
                tracing::warn!(
                    "the wall clock reads before the join's deadline again: the last call is taken back"
                );
                false
            }
            Expiry::Failed => {
                tracing::error!(
                    error = enrolment.view().last_error.unwrap_or_default(),
                    "the join has failed"
                );
                self.record_failure(now);
                true
            }
        }
    }

    /// The join failed at `now`: the join file records it, so that a restart does not take the join up
    /// again (DESIGN.md section 4.4), and the devices come back from the bootstrap tunnel at once. The
    /// rebuild that follows writes the file first ([`Agent::save_join`]).
    fn record_failure(&mut self, now: WallTime) {
        if let Some(join) = self.join_anchor.as_mut()
            && matches!(
                join.progress,
                JoinProgress::Enrolling { .. } | JoinProgress::Acknowledged { .. }
            )
        {
            join.progress = JoinProgress::Failed { since: now };
            self.join_saved = false;
        }
        self.rebuild_at = Instant::now();
    }

    /// The `Enrol` of the join's enrolment session, once it is due (DESIGN.md section 3.4): the session is
    /// established, the state holds a roster in force that lists the invite with the invite's keys and the
    /// clock has not reached its `not_after`, and this session sent none. It carries the redemption, signed
    /// by the credential key at the wall clock, and the node's first record (row 105).
    pub(super) fn enrol_outputs(&mut self) -> Option<Vec<ControlOut>> {
        if !self.enrolment_session() {
            return None;
        }
        let (generation, now) = (self.control.generation(), self.wall());
        let (mesh, node) = self.anchor.as_ref().map(|a| (a.mesh, a.node))?;
        let enrolment = self.enrolment.as_mut()?;
        if !enrolment.enrol_due(generation) {
            return None;
        }
        let invite = enrolment.invite()?;
        let public = invite.public();
        let listed = self.state.as_ref()?.invite(node)?;
        if listed.cred_key() != public.credential || listed.wg_key() != public.wg || listed.is_expired(now) {
            return None;
        }
        let session = self.control.session_mut()?;
        if session.client.phase() != Phase::Established {
            return None;
        }
        let message = wire::Redemption {
            mesh_id: mesh.into(),
            node_id: node.into(),
            identity_pub: self.keys.identity.public_key().to_wire(),
            time: now.as_secs(),
        };
        let payload = match encode_payload(&message) {
            Ok(payload) => payload,
            Err(error) => {
                tracing::error!(error = %chain(&error), "redemption not encoded");
                return None;
            }
        };
        let redemption = match Redemption::from_payload(payload) {
            Ok(redemption) => invite.credential().sign(&redemption),
            Err(error) => {
                tracing::error!(error = %chain(&error), "redemption not signed");
                return None;
            }
        };
        let first = enrolment.first_record()?.clone();
        let record = match Signed::<NodeRecord>::from_wire(first) {
            Ok(record) => record,
            Err(error) => {
                tracing::error!(error = %chain(&error), "first node record not sent");
                return None;
            }
        };
        match session.client.enrol(redemption, record) {
            Ok(outs) => {
                enrolment.enrol_sent(generation);
                tracing::info!(%node, "enrolment sent");
                Some(outs)
            }
            Err(error) => {
                tracing::warn!(error = %chain(&error), "enrolment not sent");
                None
            }
        }
    }

    /// The join's session or attempt ended for the reason `why`: what comes next, or `None` when the stream
    /// is not the join's or the join is over.
    pub(super) fn join_ended(&mut self, why: &str) -> Option<Next> {
        if !matches!(self.upstream, Upstream::Joining { .. }) {
            return None;
        }
        let (generation, now) = (self.control.generation(), self.wall());
        // A deadline or a last call that is over fails the join here, before any next attempt; a last call
        // may start here too, which is told once.
        self.check_join_deadline(now);
        let open = self.invite_open(now);
        let enrolment = self.enrolment.as_mut()?;
        enrolment.note(why);
        let was_active = enrolment.is_active();
        let next = enrolment.ended(generation, now, open);
        match next {
            Some(Next {
                key: KeyInUse::Mesh,
                at_once: true,
            }) => tracing::info!("the enrolment stream ended after its Ack: connecting with the mesh key"),
            Some(Next { key, .. }) => tracing::debug!(key = key.as_str(), "the join's next attempt"),
            None if was_active && !enrolment.is_active() => {
                tracing::error!(
                    error = enrolment.view().last_error.unwrap_or_default(),
                    "the join has failed"
                );
                self.record_failure(now);
            }
            None => {}
        }
        next
    }

    /// Whether the invite of the join is open: the roster in force lists it with the invite's keys, and the
    /// wall clock `now` has not reached its `not_after`. Before the agent holds any roster, as after a
    /// restart before the pinned one reached it, the token's `not_after` alone says it.
    fn invite_open(&self, now: WallTime) -> bool {
        let Some(join) = self.join_anchor.as_ref() else {
            return false;
        };
        let Some(state) = self.state.as_ref().filter(|state| state.roster().is_some()) else {
            return now < join.not_after;
        };
        let public = join.invite();
        state.invite(join.node).is_some_and(|invite| {
            invite.cred_key() == public.credential && invite.wg_key() == public.wg && !invite.is_expired(now)
        })
    }

    /// Ends the enrolment once a roster in force lists the node as a member with its identity key, from
    /// whichever stream it came (DESIGN.md section 3.4): the invite's keys are dropped, and a session of the
    /// enrolment form gives way at once to a member attempt.
    pub(super) fn check_confirmation(&mut self) {
        let Some(node) = self.anchor.as_ref().map(|a| a.node) else {
            return;
        };
        if !lists_member(self.state.as_ref(), node, &self.keys.identity.public_key()) {
            return;
        }
        let Some(enrolment) = self.enrolment.as_mut() else {
            return;
        };
        if !enrolment.confirm() {
            return;
        }
        tracing::info!(%node, "a roster lists this node as a member: the enrolment is over");
        if matches!(self.upstream, Upstream::Joining { .. }) {
            // The same member target leaves a member session that runs as it is.
            let target = self.join_target();
            self.control.retarget(target, Instant::now());
        }
        if self.control.connected_at().is_some() {
            self.join_established();
        }
    }
}

/// The answer to a `LocalJoin` on a node that belongs to a mesh (decision-log row 106).
fn already(anchor: &Anchored) -> wire::LocalReply {
    notice(&format!(
        "this node is already initialised as node {} of mesh {}",
        anchor.node, anchor.mesh
    ))
}

/// The answer that a join has started: the node's identity key, from which the command line shows the
/// enrolment fingerprint.
fn started(keys: &NodeKeys) -> wire::LocalReply {
    wire::LocalReply::from(Reply::JoinStarted(wire::LocalJoinStarted {
        identity_pub: keys.identity.public_key().to_wire(),
    }))
}
