//! The agent's side of the coordinator choice and of the TCP control stream (DESIGN.md sections 4.2 and
//! 4.3): which stream the state points to, and the driver of the control client on the TCP stream.
//!
//! The client is fed one event at a time; the driver executes the outputs of each in order, and only then
//! feeds `StateChanged` once, when a batch it applied or a change of the agent's own (a roster from the
//! command line, a record it signed again) may have left the server lacking something. A newcomer's
//! enrolment session is driven the same way, with the join's hooks of [`super::enrol`].

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;
use wgmesh_core::control::{ClientConfig, CloseReason, ControlClient, ControlIn, ControlOut, Form};
use wgmesh_proto::{WgPublicKey, chain};
use wgmesh_trust::{Batch, HelloAuth, HelloNonce};

use super::{Agent, Origin, Upstream, Via, Wgm0};
use crate::control::{self, Connector, LinkEvent, Session};
use crate::coord;
use crate::join::Enrolment;
use crate::peers::PeerNet;
use crate::record;
use crate::text;
use crate::upstream;

impl<C: Connector, P: PeerNet> Agent<C, P> {
    /// Points the agent at the coordinator its state names now, and follows a change: the stream to the
    /// coordinator of this host when this node holds the role, the TCP stream when another does, none
    /// before a roster. A stream that no longer fits is closed, and the first attempt at the new one is
    /// due at once.
    pub(super) fn follow_upstream(&mut self) {
        let chosen = match self.anchor {
            Some(anchor) => upstream::choose(
                self.state.as_ref(),
                anchor.node,
                anchor.mesh,
                self.keys.mesh.public_key(),
                self.keys.identity.public_key(),
            ),
            None => Upstream::NoRoster,
        };
        let joining = self.enrolment.as_ref().is_some_and(Enrolment::is_active);
        let chosen = upstream::follow_join(chosen, self.join_anchor.as_ref(), joining);
        if chosen == self.upstream {
            return;
        }
        let now = Instant::now();
        let was_local = self.upstream == Upstream::Local;
        let is_local = chosen == Upstream::Local;
        if was_local && !is_local {
            self.coord.link = None;
            self.coord.heads = None;
            self.coord.heads_at = None;
            self.coord.asked.clear();
            self.coord.connected_at = None;
        }
        if is_local && !was_local {
            self.coord.retry_at = now;
            self.coord.backoff = coord::MIN_BACKOFF;
            self.handover.on_new_stream();
        }
        let remote = match chosen {
            Upstream::Remote(remote) => Some(remote),
            Upstream::Joining { .. } => self.join_target(),
            Upstream::NoRoster
            | Upstream::NotAMember
            | Upstream::Unnamed
            | Upstream::Local
            | Upstream::NoRecord { .. } => None,
        };
        self.control.retarget(remote, now);
        tracing::info!(coordinator = %chosen, "coordinator chosen");
        self.upstream = chosen;
    }

    /// Whether the TCP control stream may be opened with `key` on `wgm0` ([`control_ready`]).
    pub(super) fn control_ready(&self, key: WgPublicKey) -> bool {
        control_ready(self.devices.is_some(), self.wgm0, key)
    }

    /// What is due on the TCP stream at `now`: an attempt, or a deadline of the client. An attempt that is
    /// due before `wgm0` holds the netmap, or a newcomer's bootstrap tunnel with the attempt's key, waits as
    /// long as a failed apply does. A newcomer whose next attempt uses the other key brings `wgm0` to it
    /// first, so that the switch costs no wait (DESIGN.md section 3.4); a node that is to hold no tunnel, as
    /// one revoked while it joined, is not rebuilt for it at every retry.
    pub(super) async fn control_timer(&mut self, now: Instant) {
        if self.control.is_due(now)
            && let Some(target) = self.control.target()
        {
            let key = target.target.device_key();
            let joining = self.netmap.is_none() && self.bootstrap().is_some();
            if joining && self.devices.is_some() && !self.control_ready(key) {
                self.rebuild(false).await;
            }
            if self.control_ready(key) {
                self.control_connect();
            } else {
                let why = if joining {
                    "waiting for wgm0 to hold the bootstrap tunnel"
                } else {
                    "waiting for wgm0 to hold the netmap"
                };
                self.control.defer(now + super::RETRY_AFTER_FAILURE, why);
            }
        }
        let due = self.control.wake(self.origin).is_some_and(|at| at <= now);
        if due && self.control.session().is_some() {
            self.control_step(ControlIn::Tick).await;
        }
    }

    /// Starts an attempt at the target, which the connector gets [`control::CONNECT_TIMEOUT`] for.
    fn control_connect(&mut self) {
        let Some(target) = self.control.target() else {
            return;
        };
        let connecting = self.connector.connect(&target.target);
        self.control.start(Box::pin(async move {
            tokio::time::timeout(control::CONNECT_TIMEOUT, connecting)
                .await
                .unwrap_or_else(|_| Err(std::io::Error::from(std::io::ErrorKind::TimedOut)))
        }));
    }

    /// What happened on the TCP stream.
    pub(super) async fn on_control(&mut self, event: LinkEvent<C::Stream>) {
        match event {
            LinkEvent::Connected(Ok(stream)) => self.control_opened(stream).await,
            LinkEvent::Connected(Err(error)) => {
                self.control_closed(format!("connecting: {}", chain(&error)), None);
            }
            LinkEvent::Read(Ok(read)) => {
                let now = control::mono(self.origin, Instant::now());
                let (Some(state), Some(session)) = (self.state.as_ref(), self.control.session_mut()) else {
                    return;
                };
                let Session { client, buffer, .. } = session;
                let input = match buffer.get(..read) {
                    Some([]) | None => ControlIn::Ended,
                    Some(bytes) => ControlIn::Received(bytes),
                };
                let outs = client.step(now, input, state);
                self.drive(outs).await;
            }
            LinkEvent::Read(Err(error)) => {
                self.control_closed(format!("reading: {}", chain(&error)), None);
            }
        }
    }

    /// A connection opened: the session's client writes its `Hello`.
    async fn control_opened(&mut self, stream: C::Stream) {
        let (Some(target), Some(anchor), Some(state)) =
            (self.control.target(), self.anchor, self.state.as_ref())
        else {
            return;
        };
        let mut nonce = [0_u8; HelloNonce::LEN];
        if let Err(error) = self.random.fill(&mut nonce, "hello nonce") {
            self.control_closed(chain(&error).to_string(), None);
            return;
        }
        let config = ClientConfig {
            mesh: anchor.mesh,
            node: target.node,
            cap: record::CAP,
            form: target.form,
        };
        let now = control::mono(self.origin, Instant::now());
        let (client, outs) = ControlClient::new(config, HelloNonce::from_bytes(nonce), now, state);
        self.control.open(stream, client);
        tracing::info!(
            coordinator = %target.target.coordinator(),
            address = %target.target.destination(),
            "control stream connected"
        );
        self.drive(outs).await;
    }

    /// Feeds the client one event that carries no bytes.
    async fn control_step(&mut self, input: ControlIn<'static>) {
        let now = control::mono(self.origin, Instant::now());
        let (Some(state), Some(session)) = (self.state.as_ref(), self.control.session_mut()) else {
            return;
        };
        let outs = session.client.step(now, input, state);
        self.drive(outs).await;
    }

    /// Tells the client the state changed, if it did since the client was last told.
    pub(super) async fn flush_control(&mut self) {
        if self.control.dirty && self.control.session().is_some() {
            self.drive(Vec::new()).await;
        }
    }

    /// Executes the outputs of one step in order (decision-log row 102), then feeds `StateChanged` once if
    /// the state gained something meanwhile, and executes what that gives. Outputs of a session that ended
    /// on the way are dropped.
    async fn drive(&mut self, outs: Vec<ControlOut>) {
        let generation = self.control.generation();
        let mut queue = VecDeque::from(outs);
        let mut changed = false;
        loop {
            if self.control.generation() != generation {
                return;
            }
            let Some(out) = queue.pop_front() else {
                // An enrolment session sends its `Enrol` once it is established and the state holds the
                // roster that lists the invite open.
                if let Some(outs) = self.enrol_outputs() {
                    queue.extend(outs);
                    continue;
                }
                if !(changed || self.control.dirty) {
                    return;
                }
                changed = false;
                self.control.dirty = false;
                let now = control::mono(self.origin, Instant::now());
                let (Some(state), Some(session)) = (self.state.as_ref(), self.control.session_mut()) else {
                    return;
                };
                queue.extend(session.client.step(now, ControlIn::StateChanged, state));
                continue;
            };
            match out {
                ControlOut::Send(bytes) => {
                    if let Err(error) = self.control.write(&bytes).await {
                        self.control_closed(format!("writing: {}", chain(&error)), None);
                        return;
                    }
                }
                ControlOut::SignHello(hello) => match self.authenticate(&hello) {
                    Some(more) => more.into_iter().rev().for_each(|out| queue.push_front(out)),
                    None => return,
                },
                ControlOut::Established => {
                    let now = self.wall();
                    self.control.established(now);
                    tracing::info!("control stream established");
                    self.join_established();
                }
                ControlOut::ServerTime(time) => self.control.server_time(time),
                ControlOut::Received(batch) => {
                    let origin = self.control_origin();
                    self.take(batch, origin, 0).await;
                    changed = true;
                }
                ControlOut::Presence(online) => {
                    tracing::debug!(online = online.len(), "presence from the coordinator");
                }
                ControlOut::Ack(stored) => {
                    if !self.join_acknowledged(stored).await {
                        tracing::debug!(?stored, "the coordinator stored an object");
                    }
                }
                ControlOut::Conflict(roster) => {
                    // The winning roster goes through the trust rules like any other (section 3.2).
                    tracing::warn!("the coordinator holds another roster at that serial");
                    let batch = Batch {
                        rosters: vec![roster],
                        records: Vec::new(),
                        freshness: Vec::new(),
                    };
                    let origin = self.control_origin();
                    self.take(batch, origin, 0).await;
                    changed = true;
                }
                ControlOut::Notice(notice) => {
                    // The text is the coordinator's, as long as a frame: kept short and clean.
                    let text = text::shown(&notice.text);
                    tracing::warn!(kind = ?notice.kind, text, "notice from the coordinator");
                    let refused = self.join_notice(notice.kind, &text);
                    self.control.notice(text);
                    if refused {
                        // The join failed: its stream goes.
                        self.follow_upstream();
                        return;
                    }
                }
                ControlOut::Closed(reason) => {
                    let retry_after = match reason {
                        CloseReason::Refused { retry_after } => retry_after,
                        CloseReason::Framing { .. }
                        | CloseReason::Encode { .. }
                        | CloseReason::Protocol { .. }
                        | CloseReason::HandshakeTimedOut { .. }
                        | CloseReason::Silent { .. }
                        | CloseReason::Ended { .. } => None,
                    };
                    self.control_closed(chain(&reason).to_string(), retry_after);
                    return;
                }
            }
        }
    }

    /// The origin of what the TCP control stream brings: the coordinator host it goes to.
    fn control_origin(&self) -> Origin {
        Origin::Coordinator {
            via: Via::Control,
            host: self.control.target().map(|target| target.target.coordinator()),
        }
    }

    /// Signs the hello of the session with the key of its form, the identity key or, on a newcomer's
    /// enrolment stream, the invite's credential key, and hands the signature to the client: the outputs
    /// that follow, or `None` when the session was closed instead.
    fn authenticate(&mut self, hello: &HelloAuth) -> Option<Vec<ControlOut>> {
        let (target, anchor) = (self.control.target()?, self.anchor?);
        let invite = self.enrolment.as_ref().and_then(Enrolment::invite);
        let signature = match (target.form, invite) {
            (Form::Member(_), _) => self.keys.identity.sign_hello(anchor.mesh, hello),
            (Form::Enrolment(_), Some(invite)) => invite.credential().sign_hello(anchor.mesh, hello),
            // An enrolment stream without the invite's keys has nothing to sign with, and an
            // unauthenticated stream asks for no signature.
            (Form::Enrolment(_), None) | (Form::Unauthenticated, _) => {
                let why = "no key of this agent signs this stream's hello";
                self.control_closed(why.into(), None);
                return None;
            }
        };
        let (Some(state), Some(session)) = (self.state.as_ref(), self.control.session_mut()) else {
            return None;
        };
        match session.client.authenticate(signature, state) {
            Ok(more) => Some(more),
            Err(error) => {
                tracing::error!(error = %chain(&error), "the hello's signature was refused");
                self.control_closed(chain(&error).to_string(), None);
                None
            }
        }
    }

    /// Ends the session or the attempt, and schedules the next by the back-off: 1 to 60 s with jitter, and
    /// never less than a `Notice` asked for (section 4.2). A newcomer's next attempt follows its join: the
    /// first member attempt after an acknowledged enrolment stream ended starts at once, and the forms
    /// alternate after that (section 3.4).
    fn control_closed(&mut self, why: String, retry_after: Option<Duration>) {
        // The first failure of a run of them, or the end of a session, is worth a warning; the attempts
        // that follow are not.
        let loud = self.control.session().is_some() || self.control.last_error().is_none();
        let now = Instant::now();
        let next = self.join_ended(&why);
        let pause = if next.is_some_and(|next| next.at_once) {
            self.control.close_at_once(why, now);
            Duration::ZERO
        } else {
            self.control
                .close(why, retry_after, control::jitter(&self.random), now)
        };
        if next.is_some()
            && let Some(target) = self.join_target()
        {
            self.control.alternate(target);
        }
        let error = self.control.last_error().unwrap_or_default();
        let retry_in_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX);
        if loud {
            tracing::warn!(
                error,
                retry_in_ms,
                "no control stream to the coordinator; retrying"
            );
        } else {
            tracing::debug!(
                error,
                retry_in_ms,
                "no control stream to the coordinator; retrying"
            );
        }
        // A join that failed takes its stream with it.
        self.follow_upstream();
    }
}

/// Whether a control stream may be opened with `key` on `wgm0`: an agent without devices has nothing to wait
/// for; one with devices waits until the last apply succeeded and left `key` on `wgm0`, the netmap's mesh key
/// or a newcomer's bootstrap tunnel with the key of the attempt, so that the stream has its address and its
/// route through the tunnel (DESIGN.md sections 3.4 and 4.2).
pub(super) fn control_ready(devices: bool, wgm0: Wgm0, key: WgPublicKey) -> bool {
    match wgm0 {
        _ if !devices => true,
        Wgm0::Netmap { key: held } | Wgm0::Bootstrap { key: held } => held == key,
        Wgm0::Unknown => false,
    }
}

#[cfg(test)]
mod tests {
    use wgmesh_trust::WgSecretKey;

    use super::*;

    #[test]
    fn a_newcomer_may_connect_once_its_bootstrap_tunnel_holds_the_attempts_key() {
        let invite = WgSecretKey::from_bytes(&[0x1A; 32]).public_key();
        let mesh = WgSecretKey::from_bytes(&[0x1B; 32]).public_key();
        // A newcomer has no netmap: the bootstrap tunnel applied without an error is what it waits for.
        assert!(control_ready(true, Wgm0::Bootstrap { key: invite }, invite));
        // Not with the other key, which the switch puts on wgm0 first, and not before any apply succeeded.
        assert!(!control_ready(true, Wgm0::Bootstrap { key: invite }, mesh));
        assert!(!control_ready(true, Wgm0::Unknown, invite));
        // A member waits for its netmap, with its mesh key.
        assert!(control_ready(true, Wgm0::Netmap { key: mesh }, mesh));
        assert!(!control_ready(true, Wgm0::Netmap { key: mesh }, invite));
        // An agent without devices has nothing to wait for.
        assert!(control_ready(false, Wgm0::Unknown, invite));
    }
}
