//! `hopak join` (DESIGN.md sections 3.3, 3.4 and 13.6, decision-log rows 103 and 106): the new node's half
//! of joining.
//!
//! 1. **The token** is read from `--token-file`, else from standard input when that is no terminal, else
//!    from a prompt without echo; never from the argument list, where the sudo log and `/proc` would show
//!    it. One line end at its end is dropped. It is held in buffers that wipe themselves, checked by the
//!    rules of section 13.2, and never written anywhere but to the local agent.
//! 2. **The agent** is handed its text in `LocalJoin`. It checks the token, makes the node's keys and answers
//!    `LocalJoinStarted` with the new identity key, of which this command prints the enrolment fingerprint
//!    for the owner to compare on the hub; or it answers a `Notice`, which ends the command with its text.
//! 3. **The wait**, unless `--no-wait`: the agent's status every second, each change of the enrolment's
//!    state printed, until the node is a member with a stream to the coordinator (exit 0), the enrolment
//!    failed (exit 1), or the invite lapsed by the runner's clock while the node was still enrolling
//!    (exit 1). A node that waits for its confirmation goes on waiting past the lapse: a redemption verified
//!    in time stays good until the owner confirms it (section 3.4), and until the coordinator drops it,
//!    [`REDEMPTION_HOLD`] after the lapse at the latest. The agent gives the join up at its deadline, an
//!    hour for the clocks after that ([`hopakd::join_deadline`]), or, if the owner may have confirmed it,
//!    at the end of a last call of [`LAST_CALL`] from the first reading of its clock past the deadline, and
//!    says so as `failed`, which ends the wait with exit 1 and the agent's reason. The wait's own bound is
//!    for an agent that never says so: [`AGENT_GRACE`] after a last call from the first reading of its own
//!    clock past the deadline. Its message says what the agent last showed: no answer, a roster that lists
//!    the node as a member, which the agent goes on joining, or neither. The token, and its invite seed, are
//!    wiped before the wait: it needs the token's mesh, node and lapse alone.
//!
//! The status contract it reads (the agent's document, section 13.6): `enrolment` is null or
//! `{"state": "enrolling" | "waiting_for_confirmation" | "member" | "failed", "node_id", "coordinator",
//! "not_after", "fingerprint", "key_in_use": "invite" | "mesh", "seed_held", "last_error", "since"}`, beside
//! `node.node_id`, `node.mesh_id` (upper-case hex), `node.name` (the member's name, null while the roster in
//! force lists the node as no member), `roster.mesh4`, `coordinator.connected`, `coordinator.transport` and
//! `coordinator.reason`. A null enrolment of the token's node and mesh that the roster names is a member:
//! the agent restores no enrolment when it restarts after the confirmation. A null enrolment of another node
//! or mesh means the agent dropped this join. Every string of the document is printed escaped
//! ([`printable`]): a coordinator's notice reaches it as `last_error`.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use hopak_proto::token::MAX_TOKEN_TEXT_LEN;
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{AddressPlan, JoinToken, Mesh4, MeshId, NodeId, SigPublicKey, Ula, WallTime};
use hopak_trust::EnrolFingerprint;
use hopakd::text::parse_hex;
use hopakd::{JOIN_CLOCK_MARGIN, LAST_CALL, LocalClient, REDEMPTION_HOLD, join_deadline};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::args::{JoinArgs, Paths};
use crate::runner::{Clock, Runner, read_bounded};
use crate::status;
use crate::untrusted::printable;

/// How often the wait asks the agent for its status.
pub const POLL: Duration = Duration::from_secs(1);
/// How long the wait goes on past the end of the agent's last call ([`LAST_CALL`]) for the agent to say
/// that the join failed: it looks at the deadline and at the end of the last call when its clock reaches
/// them, and at least once a minute besides, so its own verdict, with its reason, comes first.
pub const AGENT_GRACE: Duration = Duration::from_secs(120);
/// The longest token text read, with a line end: `\r\n`.
const MAX_TEXT: usize = MAX_TOKEN_TEXT_LEN + 2;
/// The prompt for the token on a terminal.
const PROMPT: &str = "join token (not shown as you type it): ";
/// The enrolment state of a node that enrols with its invite key.
const ENROLLING: &str = "enrolling";
/// The enrolment state of a node that is a member.
const MEMBER: &str = "member";
/// The enrolment state of a node whose enrolment cannot go on.
const FAILED: &str = "failed";

/// What the wait needs of the token: no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Joining {
    /// The mesh.
    mesh: MeshId,
    /// The node the invite makes.
    node: NodeId,
    /// When the invite lapses.
    not_after: WallTime,
}

impl Joining {
    fn of(token: &JoinToken) -> Self {
        Self {
            mesh: token.mesh_id(),
            node: token.node_id(),
            not_after: token.not_after(),
        }
    }

    /// Whether the invite has lapsed at `now`, as [`JoinToken::is_expired`] has it.
    fn lapsed(&self, now: WallTime) -> bool {
        now >= self.not_after
    }

    /// When the coordinator drops a redemption of the invite that no roster confirmed: [`REDEMPTION_HOLD`]
    /// after the lapse.
    fn dropped_at(&self) -> WallTime {
        WallTime::from(self.not_after.as_secs().saturating_add(REDEMPTION_HOLD.as_secs()))
    }

    /// The join's deadline, at which the agent gives up a join that no roster confirmed, or starts its last
    /// call ([`join_deadline`]).
    fn deadline(&self) -> WallTime {
        join_deadline(self.not_after)
    }
}

/// When the wait gives up on an agent that did not say the join failed, if its own clock first read past
/// the deadline at `past`: a last call later, as the agent counts it from its own first reading, and
/// [`AGENT_GRACE`] more.
fn gives_up_at(past: WallTime) -> WallTime {
    let wait = LAST_CALL.as_secs().saturating_add(AGENT_GRACE.as_secs());
    WallTime::from(past.as_secs().saturating_add(wait))
}

/// The error of a wait that gave up on its own ([`gives_up_at`]), by what the agent last showed: `silent`,
/// why the last poll got no answer; `listed`, the name under which the roster in force lists the node as a
/// member.
fn gave_up(joining: Joining, silent: Option<&str>, listed: Option<&str>) -> anyhow::Error {
    if let Some(error) = silent {
        return anyhow!(
            "the local agent does not answer ({}), and the join's deadline {} has passed: hopak status \
             shows how the join stands once the agent runs",
            printable(error),
            joining.deadline()
        );
    }
    if let Some(name) = listed {
        return anyhow!(
            "the roster in force lists this node as member {:?}, and the local agent has no member session \
             yet; it goes on trying: hopak status shows when it is connected",
            printable(name)
        );
    }
    anyhow!(
        "no confirmation by {}: the coordinator dropped any redemption that no roster confirmed at {}, {} \
         hours after the invite lapsed, the local agent's deadline came {} hour later for the clocks, and \
         its last call of {} minutes is over, yet the agent does not say the join failed (DESIGN.md section \
         3.4): hopak status shows what it holds; once it shows the join failed, ask the owner for a new \
         invite",
        joining.deadline(),
        joining.dropped_at(),
        REDEMPTION_HOLD.as_secs() / 3600,
        JOIN_CLOCK_MARGIN.as_secs() / 3600,
        LAST_CALL.as_secs() / 60
    )
}

/// `hopak join` (DESIGN.md section 3.4, steps 2 and 5).
pub async fn join(
    paths: &Paths,
    args: &JoinArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let (joining, fingerprint) = {
        let buffer = read_token(args.token_file.as_deref(), runner)?;
        // The error says nothing of what the bytes were.
        let text = std::str::from_utf8(&buffer)
            .map_err(|_err| anyhow!("the token is no text: a join token is hpk1. and base64url"))?;
        let token: JoinToken = text.parse().context("the token cannot be used")?;
        let mut agent = LocalClient::connect(&paths.agent_socket)
            .await
            .context("the local agent is not reachable: start hopakd first")?;
        // The message wipes its copy of the text when it is dropped.
        let request = wire::LocalRequest::from(Req::Join(wire::LocalJoin {
            token: text.to_owned(),
        }));
        let reply = agent.request(&request).await;
        drop(request);
        let reply = reply.context("handing the token to the local agent")?;
        let identity = match reply.reply {
            Some(Reply::JoinStarted(started)) => SigPublicKey::try_from(started.identity_pub.as_slice())
                .context("the identity key the local agent made")?,
            Some(Reply::Notice(notice)) => {
                bail!("the local agent refused the token: {}", printable(&notice.text))
            }
            other => bail!("the local agent answered the token with {other:?}"),
        };
        let joining = Joining::of(&token);
        // The token, with the invite seed, and the buffer of its text are wiped here, before the wait, which
        // needs neither: the agent has its own copy.
        (
            joining,
            EnrolFingerprint::of(joining.mesh, joining.node, &identity),
        )
    };
    writeln!(out, "enrolment fingerprint: {fingerprint}")?;
    writeln!(
        out,
        "compare it with the one hopak admin invite or hopak admin confirm <name> shows on the hub"
    )?;
    out.flush()?;
    if args.no_wait {
        return Ok(());
    }
    wait(paths, joining, &runner.clock, out).await
}

/// Reads the token's text: from `file`, else from standard input when it is no terminal, else from a prompt
/// without echo. One line end at its end is dropped.
fn read_token(file: Option<&Path>, runner: &mut Runner<'_>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut text = if let Some(path) = file {
        let mut file =
            File::open(path).with_context(|| format!("opening the token file {}", path.display()))?;
        read_bounded(&mut file, MAX_TEXT)
            .with_context(|| format!("reading the token file {}", path.display()))?
    } else if runner.console.is_terminal() {
        runner.console.read_hidden(PROMPT, MAX_TEXT)?
    } else {
        runner
            .console
            .read_to_end(MAX_TEXT)
            .context("reading the token from standard input")?
    };
    if text.last() == Some(&b'\n') {
        text.pop();
        if text.last() == Some(&b'\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        bail!(
            "no token: give it with --token-file, on standard input, or at the prompt; never as an argument"
        );
    }
    Ok(text)
}

/// Where the join stands by the agent's status.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    /// The agent's enrolment, in this state: one of the four the contract names, or one of a newer agent.
    Enrolment(String),
    /// No enrolment, and the roster in force lists the node as this member: the agent restarted after the
    /// confirmation, and restores no enrolment then (DESIGN.md section 3.4).
    Listed(String),
    /// No enrolment, and no roster in force lists the node: nothing moves the join on.
    Stalled,
}

impl Stage {
    /// Whether the node is a member.
    fn member(&self) -> bool {
        match self {
            Self::Enrolment(state) => state == MEMBER,
            Self::Listed(_) => true,
            Self::Stalled => false,
        }
    }

    /// Whether the join ends when the invite lapses: nothing was redeemed in time that could still be
    /// confirmed.
    fn ends_at_the_lapse(&self) -> bool {
        match self {
            Self::Enrolment(state) => state == ENROLLING,
            Self::Listed(_) => false,
            Self::Stalled => true,
        }
    }
}

/// What the agent's status says of the join, for the wait.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// Where it stands.
    stage: Stage,
    /// The line that reports it.
    line: String,
}

impl Seen {
    /// What `status` says of `joining`; an error when the agent holds no enrolment and is another node.
    fn of(status: &Value, joining: Joining) -> anyhow::Result<Self> {
        let enrolment = &status["enrolment"];
        if enrolment.is_object() {
            let field = |name: &str| enrolment.get(name).and_then(Value::as_str);
            let state = field("state").unwrap_or("-");
            let mut line = format!("enrolment: {}", printable(state));
            // Writing to a `String` does not fail.
            if let Some(key) = field("key_in_use") {
                let _infallible = write!(line, ", key in use: {}", printable(key));
            }
            if let Some(error) = field("last_error") {
                let _infallible = write!(line, ", last error: {}", printable(error));
            }
            return Ok(Self {
                stage: Stage::Enrolment(state.to_owned()),
                line,
            });
        }
        let node = &status["node"];
        let mesh = node["mesh_id"].as_str().and_then(parse_hex);
        let ours = mesh.as_deref() == Some(joining.mesh.as_bytes().as_slice())
            && node["node_id"].as_u64() == Some(u64::from(u16::from(joining.node)));
        if !ours {
            bail!(
                "the local agent holds no enrolment, and is not node {} of mesh {}: it dropped this join",
                joining.node,
                joining.mesh
            );
        }
        Ok(match node["name"].as_str() {
            Some(name) => Self {
                stage: Stage::Listed(name.to_owned()),
                line: format!(
                    "enrolment: over: the roster lists this node as member {:?}",
                    printable(name)
                ),
            },
            None => Self {
                stage: Stage::Stalled,
                line: "enrolment: none: the local agent holds no enrolment, and no roster lists this node"
                    .to_owned(),
            },
        })
    }
}

/// Polls the agent's status every [`POLL`] until the node is a member with a stream to the coordinator, the
/// enrolment failed, which the agent says at the end of the join's last call at the latest, or the invite
/// lapsed by `clock` while the node was still enrolling; or, for an agent that never says the join failed,
/// at [`gives_up_at`].
async fn wait(paths: &Paths, joining: Joining, clock: &Clock, out: &mut impl Write) -> anyhow::Result<()> {
    let mut shown: Option<Seen> = None;
    let mut unreachable: Option<String> = None;
    let mut listed: Option<String> = None;
    let mut past: Option<WallTime> = None;
    loop {
        match status::fetch(&paths.agent_socket).await {
            Ok(document) => {
                unreachable = None;
                listed = document
                    .pointer("/node/name")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let seen = Seen::of(&document, joining)?;
                if shown.as_ref() != Some(&seen) {
                    writeln!(out, "{}", seen.line)?;
                    out.flush()?;
                }
                let stage = seen.stage.clone();
                shown = Some(seen);
                let connected = document.pointer("/coordinator/connected") == Some(&Value::Bool(true));
                if stage.member() && connected {
                    return joined(&document, joining, out);
                }
                if stage == Stage::Enrolment(FAILED.to_owned()) {
                    let error = document
                        .pointer("/enrolment/last_error")
                        .and_then(Value::as_str)
                        .unwrap_or("no reason given");
                    bail!("the enrolment failed: {}", printable(error));
                }
            }
            Err(error) => {
                let text = format!("{error:#}");
                if unreachable.as_deref() != Some(text.as_str()) {
                    writeln!(out, "agent: {}", printable(&text))?;
                    out.flush()?;
                    unreachable = Some(text);
                }
            }
        }
        let now = clock.now();
        // Before the agent answered at all, the node is taken to be enrolling.
        let stage = shown.as_ref().map(|seen| &seen.stage);
        if stage.is_none_or(Stage::ends_at_the_lapse) && joining.lapsed(now) {
            bail!(
                "the invite lapsed at {} while the node was still enrolling: ask the owner for a new invite",
                joining.not_after
            );
        }
        // The agent counts its last call from its first reading past the deadline; the wait counts its own
        // bound from its own.
        if now >= joining.deadline() {
            let past = *past.get_or_insert(now);
            if !stage.is_some_and(Stage::member) && now >= gives_up_at(past) {
                return Err(gave_up(joining, unreachable.as_deref(), listed.as_deref()));
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

/// The last lines of a join: the node's mesh addresses and the coordinator's stream.
fn joined(status: &Value, joining: Joining, out: &mut impl Write) -> anyhow::Result<()> {
    let Joining { mesh, node, .. } = joining;
    let mesh4 = status
        .pointer("/roster/mesh4")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<Mesh4>().ok());
    let addresses = match mesh4 {
        Some(mesh4) => {
            let (v4, v6) = AddressPlan::new(mesh4, &mesh)
                .app(node)
                .context("the node's addresses")?;
            format!("{v4} and {v6}")
        }
        None => Ula::from_mesh_id(&mesh).app(node).to_string(),
    };
    let transport = status
        .pointer("/coordinator/transport")
        .and_then(Value::as_str)
        .map_or_else(String::new, |transport| format!(" over {}", printable(transport)));
    writeln!(
        out,
        "joined: node {node} of mesh {mesh}, mesh addresses {addresses}; coordinator connected{transport}"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_line_names_the_key_in_use_and_the_last_error() {
        let status = serde_json::json!({
            "enrolment": { "state": "enrolling", "key_in_use": "invite", "last_error": "no handshake yet" },
        });
        let joining = Joining {
            mesh: MeshId::from_bytes([0x4D; 32]),
            node: NodeId::new(2).unwrap(),
            not_after: WallTime::from(1_800_000_900),
        };
        let seen = Seen::of(&status, joining).unwrap();
        assert_eq!(seen.stage, Stage::Enrolment("enrolling".into()));
        assert_eq!(
            seen.line,
            "enrolment: enrolling, key in use: invite, last error: no handshake yet"
        );
        // No enrolment: the node of the token and mesh, named by the roster or not; another node is an error.
        let node = |name: Value, id: u16| {
            serde_json::json!({
                "enrolment": null,
                "node": { "node_id": id, "mesh_id": "4d".repeat(32), "name": name },
            })
        };
        let listed = Seen::of(&node(serde_json::json!("box2"), 2), joining).unwrap();
        assert_eq!(listed.stage, Stage::Listed("box2".into()));
        assert!(listed.stage.member() && !listed.stage.ends_at_the_lapse());
        let stalled = Seen::of(&node(Value::Null, 2), joining).unwrap();
        assert_eq!(stalled.stage, Stage::Stalled);
        assert!(!stalled.stage.member() && stalled.stage.ends_at_the_lapse());
        let _err = Seen::of(&node(serde_json::json!("box7"), 7), joining).unwrap_err();
        let _err = Seen::of(&serde_json::json!({ "enrolment": null }), joining).unwrap_err();
        // The lapse is the first second at which the invite no longer holds.
        assert!(!joining.lapsed(WallTime::from(1_800_000_899)));
        assert!(joining.lapsed(WallTime::from(1_800_000_900)));
        // The coordinator drops an unconfirmed redemption 24 hours after the lapse; the agent's deadline is
        // an hour later; the wait gives the agent its last call of five minutes from the wait's own first
        // reading past the deadline, and two minutes more.
        let deadline = 1_800_000_900 + 25 * 3600;
        assert_eq!(joining.dropped_at(), WallTime::from(1_800_000_900 + 24 * 3600));
        assert_eq!(joining.deadline(), WallTime::from(deadline));
        assert_eq!(
            gives_up_at(WallTime::from(deadline)),
            WallTime::from(deadline + 300 + 120)
        );
        assert_eq!(
            gives_up_at(WallTime::from(deadline + 7)),
            WallTime::from(deadline + 427)
        );
        assert_eq!(
            gives_up_at(WallTime::from(u64::MAX - 1)),
            WallTime::from(u64::MAX)
        );
    }

    #[test]
    fn a_wait_that_gives_up_says_what_the_agent_last_showed_and_names_each_time() {
        let joining = Joining {
            mesh: MeshId::from_bytes([0x4D; 32]),
            node: NodeId::new(2).unwrap(),
            not_after: WallTime::from(1_800_000_900),
        };
        // Neither: the drop beside the 24 hours, the deadline beside the confirmation it waited for.
        let error = gave_up(joining, None, None).to_string();
        assert!(error.starts_with("no confirmation by 1800090900: "), "{error}");
        assert!(
            error.contains("at 1800087300, 24 hours after the invite lapsed"),
            "{error}"
        );
        assert!(error.contains("came 1 hour later for the clocks"), "{error}");
        assert!(error.contains("last call of 5 minutes"), "{error}");
        assert!(error.ends_with("ask the owner for a new invite"), "{error}");
        // A roster lists the node: no new invite, the agent goes on.
        let error = gave_up(joining, None, Some("box2")).to_string();
        assert!(error.contains("member \"box2\""), "{error}");
        assert!(error.contains("goes on trying"), "{error}");
        assert!(!error.contains("new invite"), "{error}");
        // No answer: nothing is said of the join but its deadline.
        let error = gave_up(joining, Some("connection refused\x1b[2K"), Some("box2")).to_string();
        assert!(
            error.contains("does not answer (connection refused\\u{1b}[2K)"),
            "{error}"
        );
        assert!(error.contains("deadline 1800090900 has passed"), "{error}");
        assert!(!error.contains("new invite"), "{error}");
    }
}
