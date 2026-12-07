//! The control client: one session of a control or sync stream, as a state machine over the bytes of the
//! stream (DESIGN.md sections 4.2, 4.3 and 13.3); and the sync server, the answering end of a peer-sync
//! session ([`SyncServer`]).
//!
//! It opens no socket, reads no clock and draws no randomness. The driver owns the stream (a kernel TCP
//! socket on Linux, a `smoltcp` socket inside the engine on iOS, a Unix socket to the coordinator on the
//! hub), reads the clock, draws the nonce and the jitter, and holds the keys. It hands the client what
//! happened as a [`ControlIn`] and executes the [`ControlOut`]s that come back, in order, before it feeds the
//! next event (section 12.2). One client is one session: after [`ControlOut::Closed`] the driver drops it,
//! waits as its [`Backoff`] says, connects again and makes a new one.
//!
//! # The three forms
//!
//! | Form | Opening | The client sends | The client takes |
//! |---|---|---|---|
//! | [`Form::Member`] | `Hello`, `Challenge`, `Auth` by the identity key | `Update`, `PublishRecord` | all |
//! | [`Form::Enrolment`] | the same, by the invite credential key | one `Enrol` | rosters, `Ack`, `Notice` |
//! | [`Form::Unauthenticated`] | `Hello`, answered by a `Hello` | `Update`, `PublishRecord` | all |
//!
//! The member form is the TCP control stream to the coordinator. The enrolment form is the same stream from
//! the address of an invite (section 4.2): it may only receive rosters and send one `Enrol`, and the client
//! holds itself to that as the server does: it sends no `Update` and no `PublishRecord` whatever its state
//! holds, refuses an `Enrol` on any other form, and drops (and counts) the records, statements, presence
//! lists and `Conflict`s a server sends it. `Ping` and `Pong` flow on every form: they carry nothing and keep
//! the session from the server's idle limit. The unauthenticated form is the agent's socket to the
//! coordinator on the same host (row 81) and peer sync (section 4.3), where the stream needs no `Auth`. On
//! every form but enrolment the node's own record goes out as `PublishRecord` (row 93), so a sync server
//! takes it as the coordinator does (row 102).
//!
//! # The sync server
//!
//! A peer-sync session is a [`ControlClient`] in the unauthenticated form on one agent and a
//! [`SyncServer`] on the other (DESIGN.md section 4.3): `Hello` both ways, at least one `Update` from the
//! server, then `Update` both ways. Both reckon what the other end lacks the same way, from its heads and
//! from what went either way since; the server sends its own record in an `Update` and answers the client's
//! `PublishRecord` with `Ack` or `Notice` once the driver has judged it ([`SyncServer::published`]).
//!
//! # The handshake
//!
//! 1. [`ControlClient::new`] writes the `Hello`: the capability, the mesh, the node id (the invite's on an
//!    enrolment stream), the heads of the caller's state and the driver's nonce.
//! 2. The `Challenge` gives the server's nonce, its clock and its heads. The client builds the
//!    [`HelloAuth`] of section 13.1 (both node ids, both nonces, the channel binding) and asks the driver to
//!    sign it ([`ControlOut::SignHello`]). The driver signs with the key of the form and hands the signature
//!    back to [`ControlClient::authenticate`], which checks it against the public key the form names before
//!    it sends the `Auth`. No secret enters the core, so the key can stay in the iOS Keychain, or in a
//!    secure element later, and an identity key cannot sign an enrolment stream's hello unnoticed.
//! 3. With the `Auth` the client sends what the server's heads lack. The server sends what the `Hello`'s
//!    heads lacked, at least one `Update`, empty if the client lacks nothing (decision-log row 102). The
//!    first `Update`, `Ack` or `Conflict` after the `Auth` shows that the server took it: the session is
//!    established ([`ControlOut::Established`]), and the driver resets its back-off. A server that sends
//!    nothing leaves the handshake to time out.
//!
//! One `Hello` and one `Auth` go out per session. A second `Challenge` is counted and skipped, never signed.
//! Later changes of the state go out as `Update` and `PublishRecord`, never as a new `Hello`, which on this
//! stream would ask for a second `Auth` (decision-log row 102).
//!
//! # Reconciliation, both ways
//!
//! The client reads the caller's `TrustState` by reference and never holds it (ISSUES #23: the control
//! client takes what it needs from the state beside the netmap). It keeps what it believes the server holds,
//! from the server's heads and from what went either way since, and on [`ControlIn::StateChanged`] sends
//! what the server lacks (section 4.3). What the server sends arrives as a [`ControlOut::Received`] batch,
//! unverified: the driver applies it to its state (`TrustState::apply_batch`, which verifies every object
//! before it decodes it), then feeds [`ControlIn::StateChanged`]. The client remembers the signatures of the
//! objects the server sent until then, so that it does not send them back.
//!
//! # Time
//!
//! Each step takes the monotonic time; [`ControlClient::next_deadline`] says when the driver must feed a
//! [`ControlIn::Tick`] at the latest. The handshake has [`HANDSHAKE_TIMEOUT`] on every form. Once
//! established the client sends a `Ping` every [`PING_INTERVAL`], and ends the session when nothing has
//! arrived for [`SILENCE_LIMIT`], three missed pings, as the coordinator does for its clients (decision-log
//! row 102). An enrolment stream pings every [`ENROL_PING_INTERVAL`] and ends after [`ENROL_SILENCE_LIMIT`]:
//! the hub removes the invite peer once the owner confirms the newcomer, and the newcomer, which then
//! connects as a member, learns within seconds that its invite session is gone (DESIGN.md section 3.4,
//! decision-log row 103).
//!
//! # Hostile input
//!
//! The bytes come through [`FrameDecoder`] and [`decode_envelope`] of `hopak-proto`: a length prefix over
//! 256 KiB ends the session without buffering anything for it, and an `Update` that lists more than 1024
//! objects is refused before it is decoded. Every other frame the decoder refuses, and every message that
//! has no place on this stream once it is established, is counted and skipped (section 4.2). A message that
//! has no place in the handshake ends the session. Nothing the server sends can make a step panic, and no
//! signed payload is decoded here.
//!
//! # Example
//!
//! The opening of a member stream, against a server played by hand:
//!
//! ```
//! use hopak_core::Mono;
//! use hopak_core::control::{AuthParams, ClientConfig, ControlClient, ControlOut, Form, Phase};
//! use hopak_proto::frame::{self, FrameDecoder, decode_envelope};
//! use hopak_proto::wire::{self, Envelope, envelope::Msg};
//! use hopak_proto::{MeshId, NodeId};
//! use hopak_trust::{Anchor, AuthoritySecretKey, ChannelBinding, HelloNonce, IdentitySecretKey};
//! use hopak_trust::{TrustState, WgSecretKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Every key is made up for the example.
//! let mesh = MeshId::from_bytes([7; 32]);
//! let identity = IdentitySecretKey::from_bytes(&[0xB3; 32]);
//! let (hub_wg, my_wg) = (WgSecretKey::from_bytes(&[0x51; 32]), WgSecretKey::from_bytes(&[0x53; 32]));
//! let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]).public_key();
//! let state = TrustState::new(mesh, Anchor::AuthorityKey { key: authority });
//! let auth = AuthParams {
//!     coordinator: NodeId::try_from(1_u32)?,
//!     binding: ChannelBinding::from_wg_keys(&hub_wg.public_key(), &my_wg.public_key()),
//!     signer: identity.public_key(),
//! };
//! let config = ClientConfig { mesh, node: NodeId::try_from(3_u32)?, cap: 1, form: Form::Member(auth) };
//! let now = Mono::from_millis(1_000);
//! let (mut client, out) = ControlClient::new(config, HelloNonce::from_bytes([0xC0; 32]), now, &state);
//! let [ControlOut::Send(hello)] = out.as_slice() else { return Err("a hello".into()) };
//! let mut input = hello.as_slice();
//! let body = FrameDecoder::new().next_frame(&mut input)?.ok_or("one frame")?;
//! assert!(matches!(decode_envelope(&body)?, Msg::Hello(hello) if hello.node_id == 3));
//!
//! // The server's challenge asks for a signature, which the driver makes with the identity key.
//! let challenge = wire::Challenge { nonce_s: vec![0x5E; 32], server_time: 0, heads: None };
//! let mut bytes = Vec::new();
//! frame::encode(&Envelope::from(Msg::Challenge(challenge)), &mut bytes)?;
//! let out = client.step(now, hopak_core::control::ControlIn::Received(&bytes), &state);
//! let [ControlOut::SignHello(hello)] = out.as_slice() else { return Err("a hello to sign".into()) };
//! let signature = identity.sign_hello(mesh, hello);
//! let out = client.authenticate(signature, &state)?;
//! assert!(matches!(out.as_slice(), [ControlOut::Send(_)]));
//! assert_eq!(client.phase(), Phase::Authenticating);
//! # Ok(())
//! # }
//! ```

mod backoff;
mod reconcile;
mod server;

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use hopak_proto::frame::{self, FrameDecoder, decode_envelope};
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{CrlNumber, MeshId, NodeId, NodeRecord, NoticeCode, RecordSeq, Redemption, Serial};
use hopak_proto::{SigPublicKey, WallTime};
use hopak_trust::{Batch, ChannelBinding, HelloAuth, HelloNonce, Signature, Signed, TrustState};

pub use self::backoff::{Backoff, Jitter, MAX_BACKOFF, MIN_BACKOFF, backoff_delay};
pub use self::reconcile::{MAX_HELLO_RECORD_HEADS, heads};
pub use self::server::{Published, ServerConfig, ServerOut, ServerPhase, ServerStats, SyncServer};
pub use crate::error::{CloseReason, ControlError, ServerClose, Violation};

use self::reconcile::{PeerHeld, roster_heads};
use crate::time::Mono;

/// How often an established session of the member or the unauthenticated form sends a `Ping`: 55 s
/// (DESIGN.md section 4.2).
pub const PING_INTERVAL: Duration = Duration::from_secs(55);
/// How long a session of the member or the unauthenticated form may go without receiving a byte: three ping
/// intervals, the idle limit the coordinator applies to its clients (decision-log row 102).
pub const SILENCE_LIMIT: Duration = Duration::from_secs(3 * 55);
/// How often an established enrolment stream sends a `Ping`: 2 s (DESIGN.md section 4.2, decision-log row
/// 103).
pub const ENROL_PING_INTERVAL: Duration = Duration::from_secs(2);
/// How long an enrolment stream may go without receiving a byte: 8 s, so that the newcomer notices within
/// seconds that the invite peer is gone and connects as a member (DESIGN.md section 3.4, decision-log row
/// 103).
pub const ENROL_SILENCE_LIMIT: Duration = Duration::from_secs(8);
/// How long the handshake may take, from the `Hello` to the first message that shows the server took the
/// `Auth`: as long as the agent gives a connect or a write (decision-log row 102).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The most signatures of objects from the server the client remembers between two
/// [`ControlIn::StateChanged`]. Past it the client forgets nothing it knew and remembers no more, and may
/// send an object back to the server that sent it, which costs bytes and nothing else.
const MAX_REMEMBERED: usize = 4 * frame::MAX_UPDATE_OBJECTS;

/// What the client proves in its `Auth`, and to whom (DESIGN.md sections 4.2 and 13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthParams {
    /// The node id of the coordinator host, the member that serves the stream.
    pub coordinator: NodeId,
    /// The channel binding: in version one [`ChannelBinding::from_wg_keys`] over the coordinator host's
    /// WireGuard key and the key of the client's end of the tunnel, which on an enrolment stream is the
    /// invite's WireGuard key.
    pub binding: ChannelBinding,
    /// The public key the driver signs the hello with: the node's identity key in the member form, the
    /// invite's credential key in the enrolment form. [`ControlClient::authenticate`] refuses a signature
    /// that does not verify under it.
    pub signer: SigPublicKey,
}

/// Which stream a session is, and so what it may send and take (see the [module documentation](self)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Form {
    /// The control stream of a member: `Auth` with the identity key, then reconciliation both ways.
    Member(AuthParams),
    /// The control stream of a newcomer: `Auth` with the invite credential key, then rosters in and one
    /// `Enrol` out.
    Enrolment(AuthParams),
    /// A stream that the transport authenticates and that carries no `Auth`: the agent's socket to the
    /// coordinator on its own host, or peer sync. The server answers the `Hello` with its own.
    Unauthenticated,
}

/// What a session is opened with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// The mesh.
    pub mesh: MeshId,
    /// The client's node id: the member's own, or the invite's on an enrolment stream.
    pub node: NodeId,
    /// The capability of the client's software, which its `Hello` states.
    pub cap: u32,
    /// The form of the stream.
    pub form: Form,
}

/// Where a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The `Hello` is sent; the client waits for the `Challenge`, or for the server's `Hello` on an
    /// unauthenticated stream.
    AwaitingAnswer,
    /// The client asked the driver to sign the hello ([`ControlOut::SignHello`]).
    AwaitingSignature,
    /// The `Auth` is sent; the client waits for the server to show that it took it.
    Authenticating,
    /// Objects flow both ways.
    Established,
    /// The session is over.
    Closed,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AwaitingAnswer => "awaiting the server's answer",
            Self::AwaitingSignature => "awaiting the hello signature",
            Self::Authenticating => "authenticating",
            Self::Established => "established",
            Self::Closed => "closed",
        })
    }
}

/// Which message of the control stream arrived, for a [`Violation`] and the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// `Hello`.
    Hello,
    /// `Challenge`.
    Challenge,
    /// `Auth`.
    Auth,
    /// `Update`.
    Update,
    /// `Enrol`.
    Enrol,
    /// `PublishRecord`.
    PublishRecord,
    /// `SubmitRoster`.
    SubmitRoster,
    /// `Ack`.
    Ack,
    /// `Conflict`.
    Conflict,
    /// `Ping`.
    Ping,
    /// `Pong`.
    Pong,
    /// `Notice`.
    Notice,
    /// `Init`.
    Init,
    /// `ControlListener`.
    ControlListener,
    /// `SubmitCrl`.
    SubmitCrl,
}

impl MessageKind {
    /// The kind of a message.
    pub const fn of(msg: &Msg) -> Self {
        match msg {
            Msg::Hello(_) => Self::Hello,
            Msg::Challenge(_) => Self::Challenge,
            Msg::Auth(_) => Self::Auth,
            Msg::Update(_) => Self::Update,
            Msg::Enrol(_) => Self::Enrol,
            Msg::PublishRecord(_) => Self::PublishRecord,
            Msg::SubmitRoster(_) => Self::SubmitRoster,
            Msg::SubmitCrl(_) => Self::SubmitCrl,
            Msg::Ack(_) => Self::Ack,
            Msg::Conflict(_) => Self::Conflict,
            Msg::Ping(_) => Self::Ping,
            Msg::Pong(_) => Self::Pong,
            Msg::Notice(_) => Self::Notice,
            Msg::Init(_) => Self::Init,
            Msg::ControlListener(_) => Self::ControlListener,
        }
    }
}

impl fmt::Display for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// What happened, as the driver tells the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlIn<'a> {
    /// Bytes arrived on the stream, in whatever pieces the transport gave them.
    Received(&'a [u8]),
    /// A deadline the client named ([`ControlClient::next_deadline`]) has come, or may have.
    Tick,
    /// The caller's state changed, or the driver applied the last [`ControlOut::Received`] batch: the
    /// client sends the server what it now lacks.
    StateChanged,
    /// The server closed the stream.
    Ended,
}

/// The object a server's `Ack` names as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// A roster with this serial.
    Roster(Serial),
    /// This record of this node.
    Record {
        /// The node.
        node: NodeId,
        /// The record's sequence number.
        seq: RecordSeq,
    },
    /// A mesh CRL with this sequence number.
    Crl(CrlNumber),
    /// No object: the answer to a request that stores none, such as `Enrol`.
    Nothing,
}

/// What a `Notice` says the reason is (DESIGN.md section 13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// Code 0: the server refused the client's object, and the text says why (decision-log row 78, ISSUES
    /// #25).
    Refused,
    /// One of the codes this version knows.
    Code(NoticeCode),
    /// A code this version does not know, kept as it came.
    Unknown(u32),
}

/// A `Notice` from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The reason.
    pub kind: NoticeKind,
    /// How long the server asked the client to wait, if it said. The server chooses it, so
    /// [`Backoff::next`] holds it to [`MAX_BACKOFF`].
    pub retry_after: Option<Duration>,
    /// A line for the log and for `status`. It is never interpreted.
    pub text: String,
}

/// What the driver does, in order, before it feeds the next event.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlOut {
    /// Write these bytes to the stream: one or more whole frames.
    Send(Vec<u8>),
    /// Sign this hello with the key of the form and hand the signature to [`ControlClient::authenticate`]:
    /// `IdentitySecretKey::sign_hello` in the member form, `CredentialSecretKey::sign_hello` in the
    /// enrolment form. A step that ends the session asks for none.
    SignHello(HelloAuth),
    /// The server took the client's `Auth`, or answered its `Hello` on an unauthenticated stream: reset the
    /// back-off.
    Established,
    /// The server's wall clock, from its `Challenge` or an `Update`; for the log and `status`, and never
    /// for a decision.
    ServerTime(WallTime),
    /// Signed objects from the server, unverified, for `TrustState::apply_batch`; then feed
    /// [`ControlIn::StateChanged`]. On an enrolment stream it holds rosters only.
    Received(Batch),
    /// The nodes with a live control stream, by the coordinator; the list replaces the one before. Entries
    /// that are no node id are left out.
    Presence(Vec<NodeId>),
    /// The server stored an object.
    Ack(Stored),
    /// The server lost the compare-and-swap of a roster the client sent; this is the winning roster,
    /// unverified, for `TrustState::apply_roster`; then feed [`ControlIn::StateChanged`].
    Conflict(wire::Signed),
    /// The server said why it cannot serve a request.
    Notice(Notice),
    /// The session is over. Close the stream, then call [`Backoff::next`].
    Closed(CloseReason),
}

/// What a session counted, for its last log line and for `status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientStats {
    /// Frames that arrived.
    pub frames_in: u64,
    /// Frames that were counted and skipped: refused by the decoder short of a length over the limit, of
    /// no message this version knows, or of a message that has no place on this stream.
    pub skipped: u64,
    /// Objects, presence lists and `Conflict`s an enrolment stream dropped, because it takes rosters only.
    pub dropped: u64,
    /// `Update` frames that arrived.
    pub updates_in: u64,
    /// `Update` frames that were sent.
    pub updates_out: u64,
}

/// One session of a control or sync stream (see the [module documentation](self)).
#[derive(Debug)]
pub struct ControlClient {
    config: ClientConfig,
    nonce_c: HelloNonce,
    /// The server's nonce, once its `Challenge` arrived.
    nonce_s: Option<HelloNonce>,
    phase: Phase,
    decoder: FrameDecoder,
    /// When the `Hello` went out.
    opened: Mono,
    /// When a byte last arrived.
    last_rx: Mono,
    /// When the next `Ping` is due, once established.
    next_ping: Mono,
    /// What the server holds, once its heads arrived.
    server: Option<PeerHeld>,
    /// The signatures of the objects the server sent since the last [`ControlIn::StateChanged`].
    from_server: BTreeSet<Vec<u8>>,
    enrolled: bool,
    stats: ClientStats,
}

impl ControlClient {
    /// Opens a session on a stream that has just connected, at `now`: the client and the bytes of its
    /// `Hello`, which the driver writes first.
    ///
    /// `nonce_c` is 32 random bytes the driver draws for this session. `state` gives the heads: those of
    /// the roster and of the records on a member's or an unauthenticated stream, those of the roster alone
    /// on an enrolment stream.
    pub fn new(
        config: ClientConfig,
        nonce_c: HelloNonce,
        now: Mono,
        state: &TrustState,
    ) -> (Self, Vec<ControlOut>) {
        let mut client = Self {
            config,
            nonce_c,
            nonce_s: None,
            phase: Phase::AwaitingAnswer,
            decoder: FrameDecoder::new(),
            opened: now,
            last_rx: now,
            next_ping: now,
            server: None,
            from_server: BTreeSet::new(),
            enrolled: false,
            stats: ClientStats::default(),
        };
        let heads = match client.config.form {
            Form::Enrolment(_) => roster_heads(state),
            Form::Member(_) | Form::Unauthenticated => heads(state),
        };
        let hello = wire::Hello {
            cap: client.config.cap,
            mesh_id: client.config.mesh.into(),
            node_id: u32::from(client.config.node),
            heads: Some(heads),
            nonce_c: nonce_c.into(),
        };
        let mut out = Outputs::default();
        client.send(Msg::Hello(hello), &mut out);
        (client, out.finish())
    }

    /// Where the session is.
    #[inline]
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// What the session counted so far.
    #[inline]
    pub fn stats(&self) -> ClientStats {
        self.stats
    }

    /// The highest roster serial the client believes the server holds, for `status`: `None` until the
    /// server's heads arrived (its `Challenge`, or its `Hello` on an unauthenticated stream), then the serial
    /// of those heads, 0 for a server without a roster.
    ///
    /// It rises with every roster that went either way since: one the client sent, and one the server sent
    /// once the driver applied it and fed [`ControlIn::StateChanged`], because the client reads no signed
    /// payload. It is a belief: a roster the server refused still counts as held until the session ends. On
    /// an enrolment stream, which sends nothing and keeps no memory of what arrived, it stays at the
    /// server's heads.
    pub fn server_serial(&self) -> Option<Serial> {
        self.server.as_ref().map(PeerHeld::floor)
    }

    /// The latest time at which the driver feeds a [`ControlIn::Tick`]: the end of the handshake's
    /// time-out, or once established the next `Ping` or the end of the silence limit, whichever comes first
    /// ([`PING_INTERVAL`] and [`SILENCE_LIMIT`], or on an enrolment stream [`ENROL_PING_INTERVAL`] and
    /// [`ENROL_SILENCE_LIMIT`]). `None` once the session is closed.
    pub fn next_deadline(&self) -> Option<Mono> {
        match self.phase {
            Phase::AwaitingAnswer | Phase::AwaitingSignature | Phase::Authenticating => {
                Some(self.opened.saturating_add(HANDSHAKE_TIMEOUT))
            }
            Phase::Established => Some(self.next_ping.min(self.silent_at())),
            Phase::Closed => None,
        }
    }

    /// Takes one event at `now`. `state` is the caller's verified state, which the client reads for what
    /// the server lacks and never keeps. Once the session is closed every event gives nothing.
    pub fn step(&mut self, now: Mono, input: ControlIn<'_>, state: &TrustState) -> Vec<ControlOut> {
        let mut out = Outputs::default();
        if self.phase == Phase::Closed {
            return out.finish();
        }
        match input {
            ControlIn::Received(bytes) => self.receive(now, bytes, state, &mut out),
            ControlIn::Tick => self.tick(now, &mut out),
            ControlIn::StateChanged => {
                if matches!(self.phase, Phase::Authenticating | Phase::Established) {
                    self.reconcile(state, &mut out);
                }
            }
            ControlIn::Ended => {
                let mid_frame = !self.decoder.is_idle();
                self.close(CloseReason::Ended { mid_frame }, &mut out);
            }
        }
        out.finish()
    }

    /// Takes the driver's signature of the hello that [`ControlOut::SignHello`] asked for, checks it under
    /// the form's key, and sends the `Auth`; in the member form also what the server's heads lack.
    ///
    /// # Errors
    ///
    /// [`ControlError::NoSignatureAsked`] when the client asked for none, and [`ControlError::Signature`]
    /// when it does not verify under [`AuthParams::signer`]. Neither changes the session: the driver may
    /// hand in the right signature.
    pub fn authenticate(
        &mut self,
        signature: Signature,
        state: &TrustState,
    ) -> Result<Vec<ControlOut>, ControlError> {
        let phase = self.phase;
        let (Phase::AwaitingSignature, Some(auth), Some(hello)) = (phase, self.auth(), self.hello_auth())
        else {
            return Err(ControlError::NoSignatureAsked { phase });
        };
        hello
            .verify(self.config.mesh, &auth.signer, &signature)
            .map_err(|source| ControlError::Signature { source })?;
        let mut out = Outputs::default();
        self.phase = Phase::Authenticating;
        let sig = Vec::from(signature);
        self.send(Msg::Auth(wire::Auth { sig }), &mut out);
        self.reconcile(state, &mut out);
        Ok(out.finish())
    }

    /// Sends the newcomer's `Enrol`: its redemption, signed by the invite credential key, and its first
    /// node record, signed by its new identity key (DESIGN.md section 3.4). The client checks neither; the
    /// coordinator does, through `hopak-trust`.
    ///
    /// # Errors
    ///
    /// [`ControlError::NotEnrolment`] on a stream of another form, [`ControlError::NotEstablished`] before
    /// the session is established or after it closed, and [`ControlError::EnrolSent`] the second time.
    pub fn enrol(
        &mut self,
        redemption: Signed<Redemption>,
        record: Signed<NodeRecord>,
    ) -> Result<Vec<ControlOut>, ControlError> {
        if !matches!(self.config.form, Form::Enrolment(_)) {
            return Err(ControlError::NotEnrolment);
        }
        if self.phase != Phase::Established {
            return Err(ControlError::NotEstablished { phase: self.phase });
        }
        if self.enrolled {
            return Err(ControlError::EnrolSent);
        }
        self.enrolled = true;
        let enrol = wire::Enrol {
            redemption: Some(redemption.into_wire()),
            record: Some(record.into_wire()),
        };
        let mut out = Outputs::default();
        self.send(Msg::Enrol(enrol), &mut out);
        Ok(out.finish())
    }

    /// The parameters of the `Auth`, on a form that has one.
    fn auth(&self) -> Option<&AuthParams> {
        match &self.config.form {
            Form::Member(auth) | Form::Enrolment(auth) => Some(auth),
            Form::Unauthenticated => None,
        }
    }

    /// The hello to sign, once the server's nonce is known.
    fn hello_auth(&self) -> Option<HelloAuth> {
        let auth = self.auth()?;
        let nonce_s = self.nonce_s?;
        Some(HelloAuth {
            coordinator: auth.coordinator,
            client: self.config.node,
            nonce_s,
            nonce_c: self.nonce_c,
            binding: auth.binding,
        })
    }

    /// How often the established session sends a `Ping`, by its form.
    fn ping_interval(&self) -> Duration {
        match self.config.form {
            Form::Enrolment(_) => ENROL_PING_INTERVAL,
            Form::Member(_) | Form::Unauthenticated => PING_INTERVAL,
        }
    }

    /// How long the established session may go without receiving a byte, by its form.
    fn silence_limit(&self) -> Duration {
        match self.config.form {
            Form::Enrolment(_) => ENROL_SILENCE_LIMIT,
            Form::Member(_) | Form::Unauthenticated => SILENCE_LIMIT,
        }
    }

    /// When the session counts as dead if nothing arrives first.
    fn silent_at(&self) -> Mono {
        self.last_rx.saturating_add(self.silence_limit())
    }

    /// Takes bytes from the stream: every whole frame in them, until the session closes.
    fn receive(&mut self, now: Mono, mut bytes: &[u8], state: &TrustState, out: &mut Outputs) {
        if !bytes.is_empty() {
            self.last_rx = now;
        }
        while self.phase != Phase::Closed {
            match self.decoder.next_frame(&mut bytes) {
                Ok(Some(body)) => {
                    self.stats.frames_in = self.stats.frames_in.saturating_add(1);
                    match decode_envelope(&body) {
                        Ok(msg) => self.handle(now, msg, state, out),
                        // The decoder's verdict is plain data: the frame is counted and the stream goes on.
                        Err(_) => self.skip(),
                    }
                }
                Ok(None) => break,
                Err(source) => self.close(CloseReason::Framing { source }, out),
            }
        }
    }

    /// Acts on one message from the server.
    fn handle(&mut self, now: Mono, msg: Msg, state: &TrustState, out: &mut Outputs) {
        let kind = MessageKind::of(&msg);
        match (self.phase, msg) {
            // A pong needs no answer: that bytes arrived is what it proves.
            (Phase::Closed, _) | (_, Msg::Pong(_)) => {}
            // Keep-alives flow in every phase and on every form.
            (_, Msg::Ping(_)) => self.send(Msg::Pong(wire::Pong {}), out),
            (Phase::AwaitingAnswer, Msg::Challenge(challenge)) if self.auth().is_some() => {
                self.challenge(&challenge, out);
            }
            (Phase::AwaitingAnswer, Msg::Hello(hello)) if self.auth().is_none() => {
                self.answer(now, &hello, state, out);
            }
            // One hello is signed per session.
            (Phase::AwaitingSignature | Phase::Authenticating | Phase::Established, Msg::Challenge(_)) => {
                self.skip();
            }
            (
                Phase::AwaitingAnswer | Phase::AwaitingSignature | Phase::Authenticating,
                Msg::Notice(notice),
            ) => {
                let notice = Self::notice(notice);
                let retry_after = notice.retry_after;
                out.push(ControlOut::Notice(notice));
                self.close(CloseReason::Refused { retry_after }, out);
            }
            (Phase::Authenticating, msg @ (Msg::Update(_) | Msg::Ack(_) | Msg::Conflict(_))) => {
                self.establish(now, out);
                self.established(msg, out);
            }
            (Phase::Established, msg) => self.established(msg, out),
            (
                phase @ (Phase::AwaitingAnswer | Phase::AwaitingSignature | Phase::Authenticating),
                Msg::Hello(_)
                | Msg::Challenge(_)
                | Msg::Auth(_)
                | Msg::Update(_)
                | Msg::Enrol(_)
                | Msg::PublishRecord(_)
                | Msg::SubmitRoster(_)
                | Msg::SubmitCrl(_)
                | Msg::Ack(_)
                | Msg::Conflict(_)
                | Msg::Init(_)
                | Msg::ControlListener(_),
            ) => {
                let source = Violation::Unexpected { phase, got: kind };
                self.close(CloseReason::Protocol { source }, out);
            }
        }
    }

    /// Takes the `Challenge` and asks the driver to sign the hello.
    fn challenge(&mut self, challenge: &wire::Challenge, out: &mut Outputs) {
        let Ok(nonce_s) = HelloNonce::try_from(challenge.nonce_s.as_slice()) else {
            let source = Violation::Nonce {
                got: challenge.nonce_s.len(),
            };
            return self.close(CloseReason::Protocol { source }, out);
        };
        self.nonce_s = Some(nonce_s);
        self.server = Some(PeerHeld::from_heads(challenge.heads.as_ref()));
        if challenge.server_time != 0 {
            out.push(ControlOut::ServerTime(WallTime::from(challenge.server_time)));
        }
        if let Some(hello) = self.hello_auth() {
            self.phase = Phase::AwaitingSignature;
            out.push(ControlOut::SignHello(hello));
        }
    }

    /// Takes the server's `Hello` on an unauthenticated stream: the session is established, and the client
    /// sends what the server's heads lack.
    fn answer(&mut self, now: Mono, hello: &wire::Hello, state: &TrustState, out: &mut Outputs) {
        if !hello.mesh_id.is_empty() && hello.mesh_id.as_slice() != self.config.mesh.as_bytes() {
            let source = Violation::OtherMesh;
            return self.close(CloseReason::Protocol { source }, out);
        }
        self.server = Some(PeerHeld::from_heads(hello.heads.as_ref()));
        self.establish(now, out);
        self.reconcile(state, out);
    }

    /// Marks the session established and starts the ping timer.
    fn establish(&mut self, now: Mono, out: &mut Outputs) {
        self.phase = Phase::Established;
        self.next_ping = now.saturating_add(self.ping_interval());
        out.push(ControlOut::Established);
    }

    /// Acts on a message of an established session.
    fn established(&mut self, msg: Msg, out: &mut Outputs) {
        let enrolment = matches!(self.config.form, Form::Enrolment(_));
        match msg {
            Msg::Update(update) => self.update(update, enrolment, out),
            Msg::Ack(ack) => {
                let stored = match ack.stored {
                    None => Some(Stored::Nothing),
                    Some(wire::ack::Stored::RosterSerial(serial)) => {
                        Some(Stored::Roster(Serial::from(serial)))
                    }
                    Some(wire::ack::Stored::Record(head)) => {
                        NodeId::try_from(head.node_id).ok().map(|node| Stored::Record {
                            node,
                            seq: RecordSeq::from(head.seq),
                        })
                    }
                    Some(wire::ack::Stored::CrlNumber(number)) => Some(Stored::Crl(CrlNumber::from(number))),
                };
                match stored {
                    Some(stored) => out.push(ControlOut::Ack(stored)),
                    None => self.skip(),
                }
            }
            Msg::Conflict(conflict) => match conflict.roster {
                Some(_) if enrolment => self.drop_objects(1),
                Some(roster) => {
                    self.remember(&roster);
                    out.push(ControlOut::Conflict(roster));
                }
                None => self.skip(),
            },
            Msg::Notice(notice) => out.push(ControlOut::Notice(Self::notice(notice))),
            Msg::Ping(_) => self.send(Msg::Pong(wire::Pong {}), out),
            Msg::Pong(_) => {}
            Msg::Hello(_)
            | Msg::Challenge(_)
            | Msg::Auth(_)
            | Msg::Enrol(_)
            | Msg::PublishRecord(_)
            | Msg::SubmitRoster(_)
            | Msg::SubmitCrl(_)
            | Msg::Init(_)
            | Msg::ControlListener(_) => self.skip(),
        }
    }

    /// Hands the objects of an `Update` to the driver; on an enrolment stream the rosters alone.
    fn update(&mut self, update: wire::Update, enrolment: bool, out: &mut Outputs) {
        self.stats.updates_in = self.stats.updates_in.saturating_add(1);
        let wire::Update {
            roster_path,
            records,
            freshness,
            presence,
            server_time,
            crls,
        } = update;
        let batch = if enrolment {
            let others = records
                .len()
                .saturating_add(freshness.len())
                .saturating_add(crls.len())
                .saturating_add(usize::from(presence.is_some()));
            self.drop_objects(others);
            Batch {
                rosters: roster_path,
                records: Vec::new(),
                freshness: Vec::new(),
                crls: Vec::new(),
            }
        } else {
            if let Some(presence) = presence {
                let online = presence.online.into_iter();
                let online = online.filter_map(|node| NodeId::try_from(node).ok()).collect();
                out.push(ControlOut::Presence(online));
            }
            Batch {
                rosters: roster_path,
                records,
                freshness,
                crls,
            }
        };
        if server_time != 0 {
            out.push(ControlOut::ServerTime(WallTime::from(server_time)));
        }
        let lists = [&batch.rosters, &batch.records, &batch.freshness, &batch.crls];
        lists
            .into_iter()
            .flatten()
            .for_each(|signed| self.remember(signed));
        if !(batch.rosters.is_empty()
            && batch.records.is_empty()
            && batch.freshness.is_empty()
            && batch.crls.is_empty())
        {
            out.push(ControlOut::Received(batch));
        }
    }

    /// Notes that the server holds an object it sent, so that it is not sent back.
    ///
    /// The memory is bounded in count and in bytes: a signature longer than any algorithm's is not one and
    /// is not kept, and an enrolment stream, which sends nothing back, keeps none.
    fn remember(&mut self, signed: &wire::Signed) {
        let enrolment = matches!(self.config.form, Form::Enrolment(_));
        if !enrolment && signed.sig.len() <= Signature::LEN && self.from_server.len() < MAX_REMEMBERED {
            self.from_server.insert(signed.sig.clone());
        }
    }

    /// Sends the server what it lacks of `state`; nothing on an enrolment stream.
    fn reconcile(&mut self, state: &TrustState, out: &mut Outputs) {
        if matches!(self.config.form, Form::Enrolment(_)) {
            return;
        }
        let me = self.config.node;
        let Some(server) = self.server.as_mut() else {
            return;
        };
        let lacking = server.lacking(state, Some(me), &self.from_server);
        self.from_server.clear();
        if lacking.is_empty() {
            return;
        }
        match lacking.encode(&mut out.bytes, false) {
            Ok(frames) => self.stats.updates_out = self.stats.updates_out.saturating_add(frames),
            Err(source) => self.close(CloseReason::Encode { source }, out),
        }
    }

    /// Sends a `Ping` when one is due, and ends a session that timed out.
    fn tick(&mut self, now: Mono, out: &mut Outputs) {
        match self.phase {
            Phase::AwaitingAnswer | Phase::AwaitingSignature | Phase::Authenticating => {
                if now >= self.opened.saturating_add(HANDSHAKE_TIMEOUT) {
                    let secs = HANDSHAKE_TIMEOUT.as_secs();
                    self.close(CloseReason::HandshakeTimedOut { secs }, out);
                }
            }
            Phase::Established => {
                if now >= self.silent_at() {
                    let secs = self.silence_limit().as_secs();
                    self.close(CloseReason::Silent { secs }, out);
                } else if now >= self.next_ping {
                    self.next_ping = now.saturating_add(self.ping_interval());
                    self.send(Msg::Ping(wire::Ping {}), out);
                }
            }
            Phase::Closed => {}
        }
    }

    /// Appends one frame to the bytes of this step; a frame that cannot be encoded ends the session.
    fn send(&mut self, msg: Msg, out: &mut Outputs) {
        if let Err(source) = frame::encode(&Envelope::from(msg), &mut out.bytes) {
            self.close(CloseReason::Encode { source }, out);
        }
    }

    /// Ends the session.
    fn close(&mut self, reason: CloseReason, out: &mut Outputs) {
        if self.phase != Phase::Closed {
            self.phase = Phase::Closed;
            out.closed = Some(reason);
        }
    }

    /// Counts a frame that is skipped.
    fn skip(&mut self) {
        self.stats.skipped = self.stats.skipped.saturating_add(1);
    }

    /// Counts what an enrolment stream drops.
    fn drop_objects(&mut self, count: usize) {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.stats.dropped = self.stats.dropped.saturating_add(count);
    }

    /// The typed form of a `Notice`.
    fn notice(notice: wire::Notice) -> Notice {
        let kind = match notice.code {
            0 => NoticeKind::Refused,
            code => NoticeCode::try_from(code).map_or(NoticeKind::Unknown(code), NoticeKind::Code),
        };
        let retry_after =
            (notice.retry_after_s != 0).then(|| Duration::from_secs(u64::from(notice.retry_after_s)));
        Notice {
            kind,
            retry_after,
            text: notice.text,
        }
    }
}

/// The outputs of one step as they accumulate: the events in order, the bytes of every frame, and the end
/// of the session if it came.
#[derive(Debug, Default)]
struct Outputs {
    events: Vec<ControlOut>,
    bytes: Vec<u8>,
    closed: Option<CloseReason>,
}

impl Outputs {
    /// Appends an event.
    fn push(&mut self, event: ControlOut) {
        self.events.push(event);
    }

    /// The outputs in the order the driver executes them: the events, the bytes to write, and the end. A
    /// step that ends the session asks for no signature: there is no `Auth` left to send.
    fn finish(self) -> Vec<ControlOut> {
        let Self {
            mut events,
            bytes,
            closed,
        } = self;
        if closed.is_some() {
            events.retain(|event| !matches!(event, ControlOut::SignHello(_)));
        }
        if !bytes.is_empty() {
            events.push(ControlOut::Send(bytes));
        }
        events.extend(closed.map(ControlOut::Closed));
        events
    }
}

// The client is owned by the task that owns its stream, and may move between threads with it.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<ControlClient>();
    shared::<ControlOut>();
};

#[cfg(test)]
mod tests {
    use hopak_trust::{Anchor, CredentialSecretKey, WgSecretKey};

    use super::*;

    /// A frame of one message.
    fn framed(msg: Msg) -> Vec<u8> {
        let mut bytes = Vec::new();
        frame::encode(&Envelope::from(msg), &mut bytes).unwrap();
        bytes
    }

    /// An `Update` and a `Conflict` whose objects carry a "signature" of `sig_len` bytes.
    fn objects(sig_len: usize, fill: u8) -> Vec<u8> {
        let signed = |n: u8| wire::Signed {
            kind: 1,
            payload: vec![n],
            key_id: vec![0; 8],
            alg: 1,
            sig: vec![fill ^ n; sig_len],
        };
        let mut bytes = framed(Msg::Update(wire::Update {
            roster_path: vec![signed(1)],
            records: vec![signed(2), signed(3)],
            ..wire::Update::default()
        }));
        bytes.extend(framed(Msg::Conflict(wire::Conflict {
            roster: Some(signed(4)),
        })));
        bytes
    }

    fn state(key: &CredentialSecretKey) -> TrustState {
        TrustState::new(
            MeshId::from_bytes([7; 32]),
            Anchor::AuthorityKey {
                key: key.public_key(),
            },
        )
    }

    fn established(form: Form, key: &CredentialSecretKey, state: &TrustState) -> ControlClient {
        let is_unauth = matches!(form, Form::Unauthenticated);
        let config = ClientConfig {
            mesh: MeshId::from_bytes([7; 32]),
            node: NodeId::try_from(30_u32).unwrap(),
            cap: 1,
            form,
        };
        let (mut client, _) = ControlClient::new(config, HelloNonce::from_bytes([1; 32]), Mono::ZERO, state);
        let answer = if is_unauth {
            framed(Msg::Hello(wire::Hello::default()))
        } else {
            framed(Msg::Challenge(wire::Challenge {
                nonce_s: vec![2; 32],
                ..wire::Challenge::default()
            }))
        };
        let out = client.step(Mono::ZERO, ControlIn::Received(&answer), state);
        if let [ControlOut::SignHello(hello)] = out.as_slice() {
            let signature = key.sign_hello(MeshId::from_bytes([7; 32]), hello);
            client.authenticate(signature, state).unwrap();
            let update = framed(Msg::Update(wire::Update::default()));
            client.step(Mono::ZERO, ControlIn::Received(&update), state);
        }
        assert_eq!(client.phase(), Phase::Established);
        client
    }

    #[test]
    fn the_signatures_remembered_are_bounded_in_bytes_and_none_on_an_enrolment_stream() {
        let key = CredentialSecretKey::from_bytes(&[0x81; 32]);
        let state = state(&key);
        let wg = WgSecretKey::from_bytes(&[0x41; 32]).public_key();
        let auth = AuthParams {
            coordinator: NodeId::try_from(1_u32).unwrap(),
            binding: ChannelBinding::from_wg_keys(&wg, &wg),
            signer: key.public_key(),
        };

        let mut local = established(Form::Unauthenticated, &key, &state);
        // Long "signatures" are no signatures and are not kept, without a `StateChanged` in between.
        for fill in 0..8 {
            local.step(Mono::ZERO, ControlIn::Received(&objects(60_000, fill)), &state);
        }
        assert_eq!(local.from_server.len(), 0);
        for fill in 0..8 {
            local.step(
                Mono::ZERO,
                ControlIn::Received(&objects(Signature::LEN, fill * 16)),
                &state,
            );
        }
        assert_eq!(
            local.from_server.len(),
            8 * 4,
            "three objects and a conflict each time"
        );
        local.step(Mono::ZERO, ControlIn::StateChanged, &state);
        assert_eq!(local.from_server.len(), 0);

        let mut enrolment = established(Form::Enrolment(auth), &key, &state);
        for fill in 0..8 {
            enrolment.step(
                Mono::ZERO,
                ControlIn::Received(&objects(Signature::LEN, fill)),
                &state,
            );
        }
        assert_eq!(enrolment.from_server.len(), 0);
    }
}
