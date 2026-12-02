//! A coordinator that lies (DESIGN.md sections 2.2, 4.6, 10.3 and 14): stand-ins in front of the real
//! coordinator's sockets that pass every frame both ways, unless told otherwise.
//!
//! - **The agent socket.** In front of `coord-agent.sock`, which the hub's agent connects to. When told, it
//!   writes a frame of its own to the agent as if the coordinator sent it ([`Liar::inject`]); with
//!   [`crate::net::SimNet::inject`] on the newcomer's stream, it is the coordinator that pushes forged
//!   rosters to both agents.
//! - **The admin socket.** In front of `admin.sock`, which the owner's command line connects to.
//! - **Withholding** ([`Withhold`]): from [`Withhold::above`] on, the coordinator acknowledges a roster
//!   above that serial and forwards it to nobody (section 10.3). On the admin socket the stand-in answers
//!   the command line's `SubmitRoster` with `Ack` itself and keeps it; on the agent socket it takes such
//!   rosters out of the `Update`s the hub's agent sends, and drops an `Update` left empty, which gets no
//!   answer anyway; [`crate::net::SimNet`] does the same on box2's control streams. `Hello`,
//!   `PublishRecord` and every other frame pass as they are, so the hub's status, which waits for the
//!   coordinator's answer to a `Hello`, is never held up. The real coordinator thus never holds the roster.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use prost::Message as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use wgmesh_proto::frame::{self, FrameDecoder, decode_envelope};
use wgmesh_proto::wire::{self, envelope::Msg};

use crate::net::name;
use crate::trace::Trace;

/// How many forged frames may wait for the agent's stream; [`Liar::inject`] refuses one more.
const INJECT_QUEUE: usize = 8;
/// The read buffer of each way.
const BUFFER: usize = 512 * 1024;

/// What the coordinator withholds: every roster above a serial, from the moment it is told. Shared by the
/// stand-ins and the simulated network to box2, so that no way into the coordinator carries such a roster.
#[derive(Debug, Clone, Default)]
pub(crate) struct Withhold(Arc<Mutex<Withheld>>);

#[derive(Debug, Default)]
struct Withheld {
    /// Rosters above this serial are kept from the coordinator.
    above: Option<u64>,
    /// The rosters the trace was told of, once for each stand-in.
    told: BTreeSet<(&'static str, u64)>,
}

impl Withhold {
    /// Withholds every roster above `serial` from now on.
    pub(crate) fn above(&self, serial: u64) {
        self.0.lock().unwrap().above = Some(serial);
    }

    /// Whether a roster of `serial` is withheld.
    fn holds_back(&self, serial: u64) -> bool {
        self.0.lock().unwrap().above.is_some_and(|above| serial > above)
    }

    /// Takes the withheld rosters out of `update`: their serials, read from their payloads, which nothing
    /// verifies here.
    pub(crate) fn strip(&self, update: &mut wire::Update) -> Vec<u64> {
        let mut withheld = Vec::new();
        update.roster_path.retain(|signed| {
            let serial = roster_serial(signed);
            let keep = !self.holds_back(serial);
            if !keep {
                withheld.push(serial);
            }
            keep
        });
        withheld
    }

    /// Writes `what` about `serial` to the trace the first time the stand-in `who` says it: the hub's agent
    /// sends what the coordinator lacks at each of its `Hello`s, which every look at its status makes. Each
    /// stand-in is an observer of its own in the trace, so that the order of its lines does not depend on
    /// which of them runs first.
    fn tell_once(&self, who: &'static str, serial: u64, what: &str, trace: &Trace) {
        if self.0.lock().unwrap().told.insert((who, serial)) {
            trace.record(format!("liar {who}: {what}"));
        }
    }
}

/// The serial of a signed roster, from its payload, unverified; 0 for one that does not decode.
pub(crate) fn roster_serial(signed: &wire::Signed) -> u64 {
    wire::Roster::decode(signed.payload.as_slice()).map_or(0, |roster| roster.serial)
}

/// The stand-ins.
pub(crate) struct Liar {
    /// Where frames for the agent go into its newest stream.
    inject: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Liar {
    /// Listens at `agent` and passes every stream to the coordinator's agent socket at `agent_upstream`, and
    /// at `admin` to its admin socket at `admin_upstream`; a stream the coordinator does not take is closed,
    /// as the coordinator's socket would close it. `withhold` says what to keep from the coordinator.
    pub(crate) fn start(
        (agent, agent_upstream): (&Path, PathBuf),
        (admin, admin_upstream): (&Path, PathBuf),
        withhold: Withhold,
        trace: Trace,
    ) -> Self {
        let listener = UnixListener::bind(agent).unwrap();
        let inject: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::default();
        let slot = Arc::clone(&inject);
        let (held, told) = (withhold.clone(), trace.clone());
        let agent_task = tokio::spawn(async move {
            while let Ok((agent, _)) = listener.accept().await {
                let Ok(coordinator) = UnixStream::connect(&agent_upstream).await else {
                    drop(agent);
                    continue;
                };
                let (sender, receiver) = mpsc::channel(INJECT_QUEUE);
                *slot.lock().unwrap() = Some(sender);
                tokio::spawn(pass(agent, coordinator, receiver, held.clone(), told.clone()));
            }
        });
        let listener = UnixListener::bind(admin).unwrap();
        let admin_task = tokio::spawn(async move {
            while let Ok((owner, _)) = listener.accept().await {
                let Ok(coordinator) = UnixStream::connect(&admin_upstream).await else {
                    drop(owner);
                    continue;
                };
                tokio::spawn(pass_admin(owner, coordinator, withhold.clone(), trace.clone()));
            }
        });
        Self {
            inject,
            tasks: vec![agent_task, admin_task],
        }
    }

    /// Writes `frame`, a whole frame, to the hub's agent on its newest stream. `false` when none runs, or
    /// [`INJECT_QUEUE`] frames wait already.
    pub(crate) fn inject(&self, frame: Vec<u8>) -> bool {
        self.inject
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|inject| inject.try_send(frame).is_ok())
    }

    pub(crate) fn stop(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Writes one frame of `body` to `to`; `false` once the stream is gone.
async fn write_frame(to: &mut (impl AsyncWriteExt + Unpin), body: &[u8]) -> bool {
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    to.write_all(&len).await.is_ok() && to.write_all(body).await.is_ok()
}

/// Passes one stream of the agent socket both ways until either end closes it, in whole frames: up to the
/// coordinator without the rosters it withholds, down to the agent with the forged frames between the
/// coordinator's.
async fn pass(
    agent: UnixStream,
    coordinator: UnixStream,
    mut forged: mpsc::Receiver<Vec<u8>>,
    withhold: Withhold,
    trace: Trace,
) {
    let (mut from_agent, mut to_agent) = agent.into_split();
    let (mut from_coordinator, mut to_coordinator) = coordinator.into_split();
    let up_trace = trace.clone();
    let up = async move {
        let mut buffer = vec![0_u8; BUFFER];
        let mut frames = FrameDecoder::new();
        loop {
            let read = from_agent.read(&mut buffer).await.unwrap_or(0);
            if read == 0 {
                let _ = to_coordinator.shutdown().await;
                return;
            }
            let mut input = &buffer[..read];
            while let Ok(Some(body)) = frames.next_frame(&mut input) {
                let Some(body) = keep_from_coordinator(body, &withhold, &up_trace) else {
                    continue;
                };
                if !write_frame(&mut to_coordinator, &body).await {
                    return;
                }
            }
        }
    };
    let down = async move {
        let mut buffer = vec![0_u8; BUFFER];
        let mut frames = FrameDecoder::new();
        loop {
            tokio::select! {
                // One order, so that two runs of a seed take the same branch.
                biased;
                read = from_coordinator.read(&mut buffer) => {
                    let read = read.unwrap_or(0);
                    if read == 0 {
                        let _ = to_agent.shutdown().await;
                        return;
                    }
                    let mut input = &buffer[..read];
                    while let Ok(Some(body)) = frames.next_frame(&mut input) {
                        if !write_frame(&mut to_agent, &body).await {
                            return;
                        }
                    }
                }
                Some(frame) = forged.recv() => {
                    let mut decoder = FrameDecoder::new();
                    let mut input = frame.as_slice();
                    let what = match decoder.next_frame(&mut input) {
                        Ok(Some(body)) => decode_envelope(&body).map_or("undecodable", |msg| name(&msg)),
                        _ => "part of a frame",
                    };
                    trace.record(format!("coord -> hub: {what} (forged)"));
                    if to_agent.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            }
        }
    };
    tokio::join!(up, down);
}

/// The frame `body` as the coordinator gets it from `who`: an `Update` without the rosters withheld, or
/// nothing once none of it is left; every other frame as it is.
fn keep_from_coordinator(body: Vec<u8>, withhold: &Withhold, trace: &Trace) -> Option<Vec<u8>> {
    let Ok(Msg::Update(mut update)) = decode_envelope(&body) else {
        return Some(body);
    };
    let kept = withhold.strip(&mut update);
    if kept.is_empty() {
        return Some(body);
    }
    for serial in &kept {
        let what = format!("keeps roster {serial} from the hub's agent and forwards it to nobody");
        withhold.tell_once("agent.sock", *serial, &what, trace);
    }
    let empty = update.roster_path.is_empty() && update.records.is_empty() && update.freshness.is_empty();
    if empty {
        return None;
    }
    let mut bytes = Vec::new();
    frame::encode(&wire::Envelope::from(Msg::Update(update)), &mut bytes).unwrap();
    // The frame without its length prefix.
    Some(bytes.split_off(4))
}

/// Passes one stream of the admin socket both ways until either end closes it, in whole frames, but for a
/// `SubmitRoster` of a roster withheld: the stand-in answers it with `Ack` of its serial, as a coordinator
/// that took it would, and the coordinator never sees it.
async fn pass_admin(owner: UnixStream, coordinator: UnixStream, withhold: Withhold, trace: Trace) {
    let (mut from_owner, mut to_owner) = owner.into_split();
    let (mut from_coordinator, mut to_coordinator) = coordinator.into_split();
    let (acks, mut acked) = mpsc::channel::<Vec<u8>>(INJECT_QUEUE);
    let up = async move {
        let mut buffer = vec![0_u8; BUFFER];
        let mut frames = FrameDecoder::new();
        loop {
            let read = from_owner.read(&mut buffer).await.unwrap_or(0);
            if read == 0 {
                let _ = to_coordinator.shutdown().await;
                return;
            }
            let mut input = &buffer[..read];
            while let Ok(Some(body)) = frames.next_frame(&mut input) {
                let serial = match decode_envelope(&body) {
                    Ok(Msg::SubmitRoster(submit)) => submit.roster.as_ref().map(roster_serial),
                    _ => None,
                };
                if let Some(serial) = serial.filter(|serial| withhold.holds_back(*serial)) {
                    let what = format!(
                        "acknowledges roster {serial} to the owner's command line and forwards it to nobody"
                    );
                    withhold.tell_once("admin.sock", serial, &what, &trace);
                    let ack = Msg::Ack(wire::Ack {
                        stored: Some(wire::ack::Stored::RosterSerial(serial)),
                    });
                    let mut bytes = Vec::new();
                    frame::encode(&wire::Envelope::from(ack), &mut bytes).unwrap();
                    if acks.send(bytes).await.is_err() {
                        return;
                    }
                    continue;
                }
                if !write_frame(&mut to_coordinator, &body).await {
                    return;
                }
            }
        }
    };
    let down = async move {
        let mut buffer = vec![0_u8; BUFFER];
        let mut frames = FrameDecoder::new();
        loop {
            tokio::select! {
                // One order, so that two runs of a seed take the same branch.
                biased;
                read = from_coordinator.read(&mut buffer) => {
                    let read = read.unwrap_or(0);
                    if read == 0 {
                        let _ = to_owner.shutdown().await;
                        return;
                    }
                    let mut input = &buffer[..read];
                    while let Ok(Some(body)) = frames.next_frame(&mut input) {
                        if !write_frame(&mut to_owner, &body).await {
                            return;
                        }
                    }
                }
                Some(ack) = acked.recv() => {
                    if to_owner.write_all(&ack).await.is_err() {
                        return;
                    }
                }
            }
        }
    };
    tokio::join!(up, down);
}
