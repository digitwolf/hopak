//! `hopak join` in process (DESIGN.md sections 3.4 and 13.6, decision-log row 106), against a fake agent
//! socket that answers `LocalJoin` as it is told and the status with a scripted sequence of documents: the
//! fingerprint in the form the rigs search for, the exit at membership, at a failure, at a lapse and at a
//! `Notice`, and the token read from a file, from standard input and from a prompt, never from the
//! arguments.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopak::args::{JoinArgs, Paths};
use hopak::join;
use hopak::runner::{Clock, Random, Runner, Scripted};
use hopak_proto::token::{self, TokenText};
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{CandidateClass, JoinToken, MeshId, WallTime};
use hopak_trust::{AuthoritySecretKey, EnrolFingerprint, IdentitySecretKey, WgSecretKey};
use hopakd::local::{FrameReader, write};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

/// When the test token's invite lapses.
const NOT_AFTER: u64 = 1_800_000_900;
/// How long a join may take in these tests: a few polls of a second.
const PATIENCE: Duration = Duration::from_secs(30);

/// A join token for node 2 of a mesh of the documentation ranges, written as `hopak admin invite` writes
/// one.
fn token_text() -> TokenText {
    let hub = WgSecretKey::from_bytes(&[0x1A; 32]).public_key();
    let message = wire::Token {
        mesh_id: vec![0x4D; 32],
        authority_pub: AuthoritySecretKey::from_bytes(&[0xA0; 32]).public_key().to_wire(),
        roster_serial: 2,
        roster_hash: vec![0x22; 32],
        introducer: Some(wire::token::Introducer {
            node_id: 1,
            wg_pub: hub.into(),
            endpoints: vec![wire::token::Endpoint {
                class: CandidateClass::Local.into(),
                endpoint: "192.0.2.1:51821".into(),
            }],
            quic_spki_commit: Vec::new(),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: 1,
            wg_pub: hub.into(),
        }),
        node_id: 2,
        invite_seed: vec![0x5E; 32],
        not_after: NOT_AFTER,
        dial_out: false,
        authority_pub_sha384: Vec::new(),
    };
    token::encode(&message).unwrap()
}

/// The identity key the fake agent makes.
fn identity() -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[0x21; 32])
}

/// A status document of the joining node.
fn status(state: &str, connected: bool) -> Value {
    let key = if state == "member" { "mesh" } else { "invite" };
    let error = if state == "failed" {
        json!("the invite was withdrawn")
    } else {
        Value::Null
    };
    json!({
        "node": { "initialised": state == "member", "node_id": 2, "mesh_id": "4D".repeat(32) },
        "roster": { "mesh4": "100.80.7.0/24" },
        "enrolment": {
            "state": state, "node_id": 2, "coordinator": 1, "not_after": NOT_AFTER,
            "fingerprint": null, "key_in_use": key, "seed_held": true, "last_error": error,
            "since": 1_800_000_000_u64,
        },
        "coordinator": { "connected": connected, "transport": "tcp", "reason": null },
    })
}

/// What the fake agent does with a status request when its document is this string: it closes the stream
/// without an answer, as an agent that stopped.
const HANG_UP: &str = "hang up";

/// The fake agent: it answers `LocalJoin` with `join` and each status request with the next document of
/// `statuses`, the last one again once they are spent, or hangs up at [`HANG_UP`]. It keeps every token
/// text it was handed.
struct FakeAgent {
    tokens: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl FakeAgent {
    fn start(path: &Path, join: Reply, statuses: Vec<Value>) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let statuses = Arc::new(Mutex::new(statuses));
        let kept = Arc::clone(&tokens);
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let tokens = Arc::clone(&kept);
                let statuses = Arc::clone(&statuses);
                let join = join.clone();
                tokio::spawn(async move {
                    let mut reader = FrameReader::new();
                    while let Ok(Some(request)) = reader.next::<wire::LocalRequest, _>(&mut stream).await {
                        let reply = match request.req {
                            Some(Req::Join(asked)) => {
                                tokens.lock().unwrap().push(asked.token.clone());
                                join.clone()
                            }
                            Some(Req::Status(_)) => {
                                let mut statuses = statuses.lock().unwrap();
                                let document = if statuses.len() > 1 {
                                    statuses.remove(0)
                                } else {
                                    statuses[0].clone()
                                };
                                if document == HANG_UP {
                                    break;
                                }
                                Reply::Status(wire::LocalStatusReply {
                                    json: document.to_string(),
                                })
                            }
                            other => panic!("the fake agent was asked {other:?}"),
                        };
                        write(&mut stream, &wire::LocalReply::from(reply)).await.unwrap();
                    }
                });
            }
        });
        Self { tokens, task }
    }

    fn tokens(&self) -> Vec<String> {
        self.tokens.lock().unwrap().clone()
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn started() -> Reply {
    Reply::JoinStarted(wire::LocalJoinStarted {
        identity_pub: identity().public_key().to_wire(),
    })
}

fn paths(dir: &Path) -> Paths {
    Paths {
        agent_socket: dir.join("agent.sock"),
        coord_socket: dir.join("admin.sock"),
        admin_dir: dir.join("admin"),
    }
}

/// A clock before the lapse.
fn clock() -> Clock {
    Clock::from_fn(|| WallTime::from(NOT_AFTER - 600))
}

/// Runs `join` with `args` and standard input `stdin`: its result and its output.
async fn run_join(
    dir: &Path,
    args: &JoinArgs,
    stdin: &mut Scripted,
    clock: Clock,
) -> (anyhow::Result<()>, String) {
    let mut runner = Runner {
        clock,
        console: stdin,
        random: Random::system(),
    };
    let mut out = Vec::new();
    // A join that should end and does not fails the test instead of hanging it.
    let result = tokio::time::timeout(PATIENCE, join::join(&paths(dir), args, &mut runner, &mut out))
        .await
        .expect("join returns");
    (result, String::from_utf8(out).unwrap())
}

/// The fingerprints in `text` that the rigs' `\b[A-Z2-7]{4}( [A-Z2-7]{4}){5} [A-Z2-7]{2}\b` finds.
fn fingerprints(text: &str) -> Vec<String> {
    let base32 = |c: u8| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c);
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for start in 0..bytes.len() {
        let Some(candidate) = bytes.get(start..start + 32) else {
            break;
        };
        let shaped = candidate.iter().enumerate().all(
            |(index, c)| {
                if index % 5 == 4 { *c == b' ' } else { base32(*c) }
            },
        );
        let before = start
            .checked_sub(1)
            .and_then(|at| bytes.get(at))
            .is_none_or(|c| !word(*c));
        let after = bytes.get(start + 32).is_none_or(|c| !word(*c));
        if shaped && before && after {
            found.push(String::from_utf8(candidate.to_vec()).unwrap());
        }
    }
    found
}

fn token_file(dir: &Path, text: &TokenText) -> PathBuf {
    let path = dir.join("box2.token");
    std::fs::write(&path, format!("{}\n", text.expose_str())).unwrap();
    path
}

#[tokio::test(flavor = "current_thread")]
async fn join_prints_the_fingerprint_and_returns_once_a_member_with_a_coordinator() {
    let dir = tempfile::tempdir().unwrap();
    let statuses = vec![
        status("enrolling", false),
        status("waiting_for_confirmation", false),
        status("member", false),
        status("member", true),
    ];
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), statuses);
    let text = token_text();
    let args = JoinArgs {
        token_file: Some(token_file(dir.path(), &text)),
        no_wait: false,
    };
    let (result, out) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock()).await;
    result.unwrap();

    let token: JoinToken = text.expose_str().parse().unwrap();
    let expected = EnrolFingerprint::of(token.mesh_id(), token.node_id(), &identity().public_key());
    assert_eq!(fingerprints(&out), [expected.to_string()], "{out}");
    assert!(
        out.starts_with(&format!("enrolment fingerprint: {expected}\n")),
        "{out}"
    );
    assert!(
        out.contains(
            "compare it with the one hopak admin invite or hopak admin confirm <name> shows on the hub\n"
        ),
        "{out}"
    );
    // Each change of state once, then the addresses.
    for line in [
        "enrolment: enrolling, key in use: invite\n",
        "enrolment: waiting_for_confirmation, key in use: invite\n",
        "enrolment: member, key in use: mesh\n",
    ] {
        assert_eq!(out.matches(line).count(), 1, "{line:?} in {out}");
    }
    let mesh = MeshId::from_bytes([0x4D; 32]);
    assert!(
        out.ends_with(&format!(
            "joined: node 2 of mesh {mesh}, mesh addresses 100.80.7.2 and {}; coordinator connected over \
             tcp\n",
            hopak_proto::Ula::from_mesh_id(&mesh).app(token.node_id())
        )),
        "{out}"
    );
    // The agent was handed the token's text without the line end, and nothing else holds it.
    assert_eq!(agent.tokens(), [text.expose_str().to_owned()]);
    assert!(!out.contains(text.expose_str()), "{out}");
}

#[tokio::test(flavor = "current_thread")]
async fn join_ends_with_exit_status_1_on_a_failure_a_notice_or_a_lapse() {
    let dir = tempfile::tempdir().unwrap();
    let text = token_text();
    let piped = || Scripted::piped(format!("{}\n", text.expose_str()).into_bytes());
    let args = JoinArgs {
        token_file: None,
        no_wait: false,
    };

    // The enrolment failed: its last error is the message.
    let agent = FakeAgent::start(
        &dir.path().join("agent.sock"),
        started(),
        vec![status("enrolling", false), status("failed", false)],
    );
    let (result, out) = run_join(dir.path(), &args, &mut piped(), clock()).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(
        err.contains("the enrolment failed: the invite was withdrawn"),
        "{err}"
    );
    assert_eq!(fingerprints(&out).len(), 1, "{out}");
    assert_eq!(
        agent.tokens(),
        [text.expose_str().to_owned()],
        "read from standard input"
    );
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // A notice: its text.
    let notice = Reply::Notice(wire::Notice {
        code: 0,
        retry_after_s: 0,
        text: "this node belongs to a mesh already".into(),
    });
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), notice, vec![Value::Null]);
    let (result, out) = run_join(dir.path(), &args, &mut piped(), clock()).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("this node belongs to a mesh already"), "{err}");
    assert!(!err.contains(text.expose_str()));
    assert_eq!(out, "", "no fingerprint without an identity key");
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // Still enrolling when the invite lapses by the runner's clock: the clock moves a minute per reading.
    let agent = FakeAgent::start(
        &dir.path().join("agent.sock"),
        started(),
        vec![status("enrolling", false)],
    );
    let readings = Arc::new(AtomicU64::new(0));
    let moving = {
        let readings = Arc::clone(&readings);
        Clock::from_fn(move || {
            WallTime::from(NOT_AFTER - 120 + 60 * readings.fetch_add(1, Ordering::Relaxed))
        })
    };
    let (result, _) = run_join(dir.path(), &args, &mut piped(), moving).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(
        err.contains("lapsed at 1800000900 while the node was still enrolling"),
        "{err}"
    );
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // Waiting for the confirmation outlasts the lapse: a redemption taken in time stays good.
    let agent = FakeAgent::start(
        &dir.path().join("agent.sock"),
        started(),
        vec![
            status("waiting_for_confirmation", false),
            status("waiting_for_confirmation", false),
            status("waiting_for_confirmation", false),
            status("member", true),
        ],
    );
    let late = Clock::from_fn(|| WallTime::from(NOT_AFTER + 3600));
    let (result, out) = run_join(dir.path(), &args, &mut piped(), late).await;
    result.unwrap();
    assert!(out.contains("joined: node 2"), "{out}");
    drop(agent);
}

#[tokio::test(flavor = "current_thread")]
async fn the_token_comes_from_a_prompt_on_a_terminal_and_no_wait_returns_after_the_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let text = token_text();
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), vec![Value::Null]);
    let mut terminal = Scripted::terminal(format!("{}\n", text.expose_str()).into_bytes());
    let args = JoinArgs {
        token_file: None,
        no_wait: true,
    };
    let (result, out) = run_join(dir.path(), &args, &mut terminal, clock()).await;
    result.unwrap();
    assert_eq!(agent.tokens(), [text.expose_str().to_owned()]);
    assert_eq!(fingerprints(&out).len(), 1, "{out}");
    assert_eq!(out.lines().count(), 2, "nothing after the fingerprint: {out}");

    // What is not a token is refused before the agent hears of it, with nothing of it in the error.
    let args = JoinArgs {
        token_file: None,
        no_wait: true,
    };
    let mut garbage = Scripted::piped(b"hpk1.not-a-token-at-all\n".to_vec());
    let (result, _) = run_join(dir.path(), &args, &mut garbage, clock()).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("the token cannot be used"), "{err}");
    assert!(!err.contains("not-a-token"), "{err}");
    let mut empty = Scripted::piped(Vec::new());
    let (result, _) = run_join(dir.path(), &args, &mut empty, clock()).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("no token"));
    assert_eq!(agent.tokens().len(), 1);
    // A file that holds more than a token is refused without being read further.
    let big = dir.path().join("big.token");
    std::fs::write(&big, vec![b'A'; 4096]).unwrap();
    let args = JoinArgs {
        token_file: Some(big),
        no_wait: true,
    };
    let (result, _) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock()).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("more than"));
}

/// The status of the node once its agent restarted after the roster that lists it: no enrolment, the node of
/// the token, named by the roster (DESIGN.md section 3.4; the agent restores an enrolment only while no
/// roster lists the node).
fn restarted_member(connected: bool) -> Value {
    json!({
        "node": { "initialised": true, "node_id": 2, "mesh_id": "4D".repeat(32), "name": "box2" },
        "roster": { "mesh4": "100.80.7.0/24" },
        "enrolment": null,
        "coordinator": { "connected": connected, "transport": "tcp", "reason": null },
    })
}

#[tokio::test(flavor = "current_thread")]
async fn a_join_whose_agent_restarted_after_the_confirmation_ends_as_a_member_past_the_lapse() {
    let dir = tempfile::tempdir().unwrap();
    let text = token_text();
    let args = JoinArgs {
        token_file: Some(token_file(dir.path(), &text)),
        no_wait: false,
    };
    // Confirmed an hour after the lapse; the agent restarts before join sees the state "member".
    let agent = FakeAgent::start(
        &dir.path().join("agent.sock"),
        started(),
        vec![
            status("waiting_for_confirmation", false),
            restarted_member(false),
            restarted_member(false),
            restarted_member(true),
        ],
    );
    let late = Clock::from_fn(|| WallTime::from(NOT_AFTER + 3600));
    let (result, out) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), late).await;
    result.unwrap();
    assert!(out.contains("joined: node 2"), "{out}");
    assert!(out.contains("member \"box2\""), "{out}");
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // An agent that holds no enrolment and is another node has dropped this join: exit status 1 at once.
    let mut other = restarted_member(true);
    other["node"]["node_id"] = json!(7);
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), vec![other]);
    let (result, _) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock()).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("holds no enrolment"), "{err}");
    drop(agent);
}

/// The join's deadline: the lapse, the coordinator's 24 hours and an hour for the clocks (DESIGN.md section
/// 3.4, row 120).
const DEADLINE: u64 = NOT_AFTER + 25 * 3600;
/// When the wait gives up on its own if its clock first read past the deadline at the deadline: the agent's
/// last call of five minutes and two more.
const GIVES_UP: u64 = DEADLINE + 300 + 120;

/// A clock that reads `times` in turn, the last again once they are spent, and counts its readings.
fn clock_of(times: Vec<u64>) -> (Clock, Arc<AtomicU64>) {
    let reads = Arc::new(AtomicU64::new(0));
    let read = Arc::clone(&reads);
    let clock = Clock::from_fn(move || {
        let index = usize::try_from(read.fetch_add(1, Ordering::Relaxed)).unwrap();
        WallTime::from(*times.get(index).or(times.last()).unwrap())
    });
    (clock, reads)
}

#[tokio::test(flavor = "current_thread")]
async fn a_join_waits_through_its_agents_last_call_and_then_gives_up_on_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let text = token_text();
    let args = JoinArgs {
        token_file: Some(token_file(dir.path(), &text)),
        no_wait: false,
    };
    let agent = FakeAgent::start(
        &dir.path().join("agent.sock"),
        started(),
        vec![status("waiting_for_confirmation", false)],
    );
    // Past the coordinator's 24 hours the wait goes on, and past the deadline too: the agent's last call
    // counts from its first reading past it, and the wait gives it as long from its own, and two minutes
    // more. An agent that never says the join failed is given up on then.
    let times = vec![
        NOT_AFTER + 24 * 3600,
        DEADLINE - 1,
        DEADLINE,
        GIVES_UP - 1,
        GIVES_UP,
    ];
    let (clock, reads) = clock_of(times);
    let (result, _) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock).await;
    let err = format!("{:#}", result.unwrap_err());
    assert_eq!(reads.load(Ordering::Relaxed), 5, "{err}");
    // Each time beside what it is.
    let dropped = NOT_AFTER + 24 * 3600;
    assert!(
        err.starts_with(&format!("no confirmation by {DEADLINE}: ")),
        "{err}"
    );
    assert!(
        err.contains(&format!("at {dropped}, 24 hours after the invite lapsed")),
        "{err}"
    );
    assert!(err.contains("came 1 hour later for the clocks"), "{err}");
    assert!(err.contains("last call of 5 minutes is over"), "{err}");
    drop(agent);
}

#[tokio::test(flavor = "current_thread")]
async fn a_join_that_gives_up_on_its_own_says_whether_a_roster_lists_the_node_or_the_agent_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    let text = token_text();
    let args = JoinArgs {
        token_file: Some(token_file(dir.path(), &text)),
        no_wait: false,
    };
    // The roster lists the node: the agent confirmed the join, which has no deadline, and goes on to a
    // member session; no new invite is asked for.
    let mut listed = status("waiting_for_confirmation", false);
    listed["node"]["name"] = json!("box2");
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), vec![listed]);
    let (clock, _) = clock_of(vec![DEADLINE, GIVES_UP]);
    let (result, _) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("lists this node as member \"box2\""), "{err}");
    assert!(err.contains("goes on trying"), "{err}");
    assert!(!err.contains("new invite"), "{err}");
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // The agent stopped answering: nothing is said of the join but its deadline.
    let statuses = vec![status("waiting_for_confirmation", false), json!(HANG_UP)];
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), statuses);
    let (clock, _) = clock_of(vec![DEADLINE, GIVES_UP]);
    let (result, out) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(out.contains("agent: "), "{out}");
    assert!(err.contains("the local agent does not answer ("), "{err}");
    assert!(err.contains(&format!("deadline {DEADLINE} has passed")), "{err}");
    assert!(!err.contains("new invite"), "{err}");
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // The agent's own verdict comes first, with its reason.
    let mut failed = status("failed", false);
    failed["enrolment"]["last_error"] = json!("no roster confirmed the join by 1800090900, …");
    let statuses = vec![status("waiting_for_confirmation", false), failed];
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), statuses);
    let (clock, _) = clock_of(vec![DEADLINE, DEADLINE + 300]);
    let (result, _) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(
        err.starts_with("the enrolment failed: no roster confirmed the join by 1800090900"),
        "{err}"
    );
    drop(agent);
}

#[tokio::test(flavor = "current_thread")]
async fn text_from_the_agent_and_the_coordinator_reaches_the_output_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let text = token_text();
    let args = JoinArgs {
        token_file: Some(token_file(dir.path(), &text)),
        no_wait: false,
    };
    // A coordinator's notice, passed on as the last error, that would move the cursor up and write a
    // fingerprint of its own over the one join printed.
    let forged = "\x1b[3A\r\x1b[2Kenrolment fingerprint: AAAA AAAA AAAA AAAA AAAA AAAA AA\x1b[3B\nmore";
    let mut enrolling = status("enrolling", false);
    enrolling["enrolment"]["last_error"] = json!(forged);
    let mut failed = status("failed", false);
    failed["enrolment"]["last_error"] = json!(forged);
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), started(), vec![enrolling, failed]);
    let (result, out) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock()).await;
    let err = format!("{:#}", result.unwrap_err());
    for shown in [&out, &err] {
        assert!(!shown.contains('\x1b') && !shown.contains('\r'), "{shown:?}");
    }
    assert!(!err.contains('\n'), "{err:?}");
    assert!(
        !out.lines()
            .any(|line| line.starts_with("enrolment fingerprint: AAAA")),
        "{out}"
    );
    let token: JoinToken = text.expose_str().parse().unwrap();
    let expected = EnrolFingerprint::of(token.mesh_id(), token.node_id(), &identity().public_key());
    assert_eq!(fingerprints(&out).first(), Some(&expected.to_string()), "{out}");
    drop(agent);
    std::fs::remove_file(dir.path().join("agent.sock")).unwrap();

    // The agent's notice as well.
    let notice = Reply::Notice(wire::Notice {
        code: 0,
        retry_after_s: 0,
        text: "refused\n\x1b[8m".into(),
    });
    let agent = FakeAgent::start(&dir.path().join("agent.sock"), notice, vec![Value::Null]);
    let (result, _) = run_join(dir.path(), &args, &mut Scripted::piped(Vec::new()), clock()).await;
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("refused\\n\\u{1b}[8m"), "{err:?}");
    drop(agent);
}

#[test]
fn the_fingerprint_search_is_the_rigs_regex() {
    let line = "enrolment fingerprint: RMZV G6AR OZEG 3JWM KFHQ 7HZP Z4\n";
    assert_eq!(fingerprints(line), ["RMZV G6AR OZEG 3JWM KFHQ 7HZP Z4"]);
    assert_eq!(
        fingerprints("XRMZV G6AR OZEG 3JWM KFHQ 7HZP Z4"),
        Vec::<String>::new()
    );
    assert_eq!(
        fingerprints("RMZV G6AR OZEG 3JWM KFHQ 7HZP Z41"),
        Vec::<String>::new()
    );
    assert_eq!(
        fingerprints("rmzv g6ar ozeg 3jwm kfhq 7hzp z4"),
        Vec::<String>::new()
    );
    assert_eq!(
        fingerprints("RMZV G6AR OZEG 3JWM KFHQ 7HZP 18"),
        Vec::<String>::new()
    );
}
