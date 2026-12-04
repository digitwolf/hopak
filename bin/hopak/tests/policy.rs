//! `hopak admin policy check`, `plan` and `apply` in process (DESIGN.md sections 4.6 and 8.2), against the
//! real hub agent (its driver without kernel devices) and the real coordinator of the rig: the tests of a
//! text and of the roster in force, the difference and the plan hash, the apply and what it refuses.
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{AgentTask, CoordTask, Rig};
use hopak::args::{PolicyApplyArgs, PolicyCheckArgs, PolicyPlanArgs, RevokeArgs, SignArgs};
use hopak::authority::AdminDir;
use hopak::policy::{self, PlanHash, Proposal};
use hopak::roster::{self, Base};
use hopak_host::{FilterParams, HostState};
use hopak_policy::{Policy, PortRange, PortSpec, compile};
use hopak_proto::signed::decode_payload;
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{MeshId, NodeId};
use hopak_trust::{AuthoritySecretKey, IdentitySecretKey, Passphrase, Psk, roster_hash};
use hopakd::{LocalClient, wall_now};

/// The policy of `init` with SSH on the hub taken from the spokes, and a test that says so.
const NO_SSH: &str = r#"version = 1

[[allow]]                # nodes reach everything
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]                # spokes reach one another on everything
src   = ["kind:spoke"]
dst   = ["kind:spoke"]
ports = ["*"]

[[allow]]                # and the hub on everything but SSH
src   = ["kind:spoke"]
dst   = ["hub"]
ports = ["icmp", "tcp/1-21", "tcp/23-65535", "udp/1-65535"]

[[test]]
src   = "phone-stock"
allow = ["hub:icmp", "hub:tcp/443", "tablet:tcp/22"]
deny  = ["hub:tcp/22"]
"#;

/// The policy of `init` with the test of [`NO_SSH`], which it fails: it lets the spokes reach SSH on the hub.
fn failing() -> String {
    let tests = NO_SSH.get(NO_SSH.find("[[test]]").unwrap()..).unwrap();
    format!("{}\n{tests}", Policy::INIT)
}

/// A text that cannot be used: a rule names `printer`, which the roster does not hold.
fn unusable() -> String {
    NO_SSH.replace(r#"dst   = ["hub"]"#, r#"dst   = ["printer"]"#)
}

/// The key that the rig's `init` sealed.
fn authority(rig: &Rig) -> AuthoritySecretKey {
    let passphrase = Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap()
}

/// The hub's state as its agent holds it, verified under the authority key.
async fn hub_base(rig: &Rig) -> (MeshId, Base) {
    let mut client = LocalClient::connect(&rig.paths.agent_socket).await.unwrap();
    let reply = client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("a state, not {reply:?}");
    };
    let mesh = MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let base = Base::verify(mesh, authority(rig).public_key(), state.update.unwrap()).unwrap();
    (mesh, base)
}

/// The roster serial the hub's agent holds.
async fn serial(rig: &Rig) -> u64 {
    rig.status().await["roster"]["serial"].as_u64().unwrap()
}

/// Signs the roster after the agent's with `edit` made to it, as an admin command would, and hands it to the
/// agent: for a change that no command makes yet, a rename or a member without an enrolment. Its serial.
async fn sign_edit(rig: &Rig, edit: impl FnOnce(&mut wire::Roster)) -> u64 {
    let (_, base) = hub_base(rig).await;
    let mut message = base.message().unwrap();
    edit(&mut message);
    let roster = roster::successor(base.roster(), message, wall_now()).unwrap();
    let signed = authority(rig).sign(&roster).into_wire();
    let mut client = LocalClient::connect(&rig.paths.agent_socket).await.unwrap();
    let request = wire::LocalRequest::from(Req::SubmitRoster(wire::SubmitRoster { roster: Some(signed) }));
    let reply = client.request(&request).await.unwrap();
    assert!(matches!(reply.reply, Some(Reply::Ack(_))), "{reply:?}");
    roster.serial().get()
}

/// Writes a policy text into the rig's directory.
fn write(rig: &Rig, name: &str, text: &str) -> PathBuf {
    let path = rig.path().join(name);
    fs::write(&path, text).unwrap();
    path
}

/// `policy check`, its output and its result.
async fn check(rig: &Rig, file: Option<&Path>) -> (anyhow::Result<()>, String) {
    check_with(rig, file, &rig.passphrase).await
}

/// `policy check` given the passphrase in the file `passphrase`.
async fn check_with(rig: &Rig, file: Option<&Path>, passphrase: &Path) -> (anyhow::Result<()>, String) {
    let args = PolicyCheckArgs {
        file: file.map(Path::to_path_buf),
        passphrase_file: Some(passphrase.to_path_buf()),
    };
    let mut out = Vec::new();
    let result = Box::pin(policy::check(&rig.paths, &args, &mut out)).await;
    (result, String::from_utf8(out).unwrap())
}

/// `policy plan`, its output and its result.
async fn plan(rig: &Rig, file: &Path) -> (anyhow::Result<()>, String) {
    plan_with(rig, file, &rig.passphrase).await
}

/// `policy plan` given the passphrase in the file `passphrase`.
async fn plan_with(rig: &Rig, file: &Path, passphrase: &Path) -> (anyhow::Result<()>, String) {
    let args = PolicyPlanArgs {
        file: file.to_path_buf(),
        passphrase_file: Some(passphrase.to_path_buf()),
    };
    let mut out = Vec::new();
    let result = Box::pin(policy::plan(&rig.paths, &args, &mut out)).await;
    (result, String::from_utf8(out).unwrap())
}

/// The plan hash a successful `policy plan` printed.
fn hash_of(out: &str) -> PlanHash {
    let line = out
        .lines()
        .find_map(|line| line.strip_prefix("plan: "))
        .unwrap_or_else(|| panic!("no plan line in:\n{out}"));
    line.parse().unwrap()
}

/// The lines of the difference a plan printed.
fn changes(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|line| line.starts_with("- ") || line.starts_with("+ "))
        .collect()
}

/// `policy apply`, its output and its result.
async fn apply(rig: &Rig, file: &Path, plan: PlanHash, force: bool) -> (anyhow::Result<()>, String) {
    apply_with(rig, file, plan, force, &rig.passphrase).await
}

/// `policy apply` given the passphrase in the file `passphrase`.
async fn apply_with(
    rig: &Rig,
    file: &Path,
    plan: PlanHash,
    force: bool,
    passphrase: &Path,
) -> (anyhow::Result<()>, String) {
    let args = PolicyApplyArgs {
        file: file.to_path_buf(),
        plan,
        sign: SignArgs {
            force,
            passphrase_file: Some(passphrase.to_path_buf()),
        },
    };
    let mut out = Vec::new();
    let result = Box::pin(policy::apply(&rig.paths, &args, &mut out)).await;
    (result, String::from_utf8(out).unwrap())
}

/// A passphrase file that does not open the rig's authority key.
fn wrong_passphrase(rig: &Rig) -> PathBuf {
    write(rig, "wrong-passphrase", "not the passphrase of the test\n")
}

/// Signs roster 4 after the agent's roster 3, with the renewal count of `phone-stock` raised, and keeps it as
/// a signing command does (`last-signed` and its copy), without handing it to the agent: a roster signed
/// here that the agent then lost. Its serial.
async fn sign_and_keep_only(rig: &Rig) -> u64 {
    let (_, base) = hub_base(rig).await;
    let mut message = base.message().unwrap();
    message.spokes[0].renewals += 1;
    let roster = roster::successor(base.roster(), message, wall_now()).unwrap();
    let signed = authority(rig).sign(&roster).into_wire();
    AdminDir::new(&rig.paths.admin_dir)
        .record_signed(roster.serial(), roster_hash(&roster), &signed)
        .unwrap();
    roster.serial().get()
}

/// The plan hash of `text` against the roster the hub's agent holds, as `plan` would print it if it printed
/// one: for the refusals that `plan` gives no hash for.
async fn hash_for(rig: &Rig, text: &str) -> PlanHash {
    let (_, base) = hub_base(rig).await;
    Proposal::new(&base, text).unwrap().hash()
}

/// The hub's agent with `init`, the spokes `phone-stock` (node 2) and `tablet` (node 3): roster 3.
async fn hub() -> (Rig, CoordTask, AgentTask) {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone-stock", None).await.unwrap();
    rig.spoke_add("tablet", None).await.unwrap();
    assert_eq!(serial(&rig).await, 3);
    (rig, coord, agent)
}

/// The table `inet hopak` that the hub's agent writes for the roster it holds, derived as the agent derives
/// it: the netmap of its verified state with the spokes' preshared keys it keeps, and the host state of that
/// netmap. The agent of the rig has no devices and shows no filter, so the test makes it from the same state.
async fn hub_filter(rig: &Rig) -> String {
    let (_, base) = hub_base(rig).await;
    let mut psks = BTreeMap::new();
    for spoke in base.roster().spokes() {
        let file = rig
            .path()
            .join(format!("agent-state/spokes/{}.psk", spoke.node_id()));
        let bytes: [u8; 32] = fs::read(file).unwrap().try_into().unwrap();
        psks.insert(spoke.node_id(), Psk::from_bytes(&bytes));
    }
    let (netmap, _) = hopak_core::build_netmap(base.state(), roster::HUB, &psks, wall_now()).unwrap();
    let wg_port = u16::try_from(rig.status().await["node"]["wg_port"].as_u64().unwrap()).unwrap();
    let params = FilterParams::new(base.roster().params(), wg_port);
    HostState::from_netmap(&netmap, params)
        .filter()
        .as_str()
        .to_owned()
}

/// What the hub's compiled policy lets node `src` reach on the hub.
async fn hub_ingress_from(rig: &Rig, src: u16) -> hopak_policy::Ports {
    let (_, base) = hub_base(rig).await;
    let compiled = compile(base.roster(), roster::HUB).unwrap();
    let src = NodeId::new(src).unwrap();
    compiled
        .ingress()
        .iter()
        .find(|rule| rule.src().node() == src)
        .map(|rule| rule.ports().clone())
        .unwrap_or_default()
}

fn tcp(port: u16) -> PortSpec {
    PortSpec::Tcp(PortRange::single(port).unwrap())
}

#[tokio::test(flavor = "current_thread")]
async fn check_runs_the_tests_of_a_text_or_of_the_roster_in_force_and_signs_nothing() {
    let (rig, coord, agent) = hub().await;
    let last_signed = fs::read(rig.paths.admin_dir.join("last-signed")).unwrap();

    // The policy of `init` has no test.
    let (result, out) = check(&rig, None).await;
    result.unwrap();
    assert!(out.contains("base: roster 3 from the local agent\n"), "{out}");
    assert!(
        out.ends_with("policy: the text of roster 3\ntests: the policy in force has none\n"),
        "{out}"
    );

    // A text whose tests hold.
    let good = write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = check(&rig, Some(&good)).await;
    result.unwrap();
    assert!(out.contains(", against roster 3\n"), "{out}");
    assert!(
        out.ends_with("tests: 1 case(s) with 4 entries: all hold\n"),
        "{out}"
    );

    // A text whose test fails: the entry, the rule that decided it, and exit status 1.
    let bad = write(&rig, "failing.toml", &failing());
    let (result, out) = check(&rig, Some(&bad)).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        out.contains(
            "fail: test[0] line 16: phone-stock -> hub tcp/22 must be denied, but allow[1] on line 8 allows \
             tcp/22\n"
        ),
        "{out}"
    );
    assert!(out.ends_with("tests: 1 of 4 entries fail\n"), "{out}");
    assert!(
        error.contains("1 of 4 entries of the tests of the text fail"),
        "{error}"
    );

    // A text that cannot be used: the line, the table and the key.
    let broken = write(&rig, "broken.toml", &unusable());
    let (result, out) = check(&rig, Some(&broken)).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains("the text cannot be used")
            && error.contains("policy line 15: allow[2]: dst[0] names \"printer\""),
        "{error}"
    );
    assert!(!out.contains("tests:"), "{out}");

    // A file that is no text, or too long for a roster's policy, is refused before anything is judged.
    let binary = rig.path().join("binary.toml");
    fs::write(&binary, [0xFF, 0xFE, 0x00]).unwrap();
    let (result, _) = check(&rig, Some(&binary)).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("no UTF-8 text"));
    let long = write(&rig, "long.toml", &"#".repeat(Policy::MAX_LEN + 1));
    let (result, _) = check(&rig, Some(&long)).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("longer than 131072 bytes"), "{error}");

    // `last-signed` names a roster the agent lacks, and the copy kept beside it is another: the next signing
    // command refuses to sign anything, so there is no base to check against either.
    let last_signed_path = rig.paths.admin_dir.join("last-signed");
    fs::write(&last_signed_path, format!("serial 9\nhash {}\n", "AB".repeat(32))).unwrap();
    for file in [None, Some(good.as_path())] {
        let (result, out) = check(&rig, file).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("holds roster 3, not roster 9 that last-signed names"),
            "{error}"
        );
        assert!(!out.contains("tests:"), "{out}");
    }
    let (result, out) = plan(&rig, &good).await;
    assert!(
        format!("{:#}", result.unwrap_err()).contains("not roster 9 that last-signed names"),
        "{out}"
    );
    assert!(!out.contains("plan: "), "{out}");
    fs::write(&last_signed_path, &last_signed).unwrap();

    // Nothing was signed or handed on.
    assert_eq!(serial(&rig).await, 3);
    assert_eq!(rig.coordinator_serial().await, 3);
    assert_eq!(
        fs::read(rig.paths.admin_dir.join("last-signed")).unwrap(),
        last_signed
    );
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn plan_shows_the_difference_and_apply_signs_the_text_and_nothing_else() {
    let (rig, coord, agent) = hub().await;
    let filter_before = hub_filter(&rig).await;
    assert!(hub_ingress_from(&rig, 2).await.covers(tcp(22)));
    let (_, before) = hub_base(&rig).await;

    let file = write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    // A line for each pair that loses, in the order of the node ids, then the tests and the hash.
    assert_eq!(
        changes(&out),
        ["- phone-stock -> hub: tcp/22", "- tablet -> hub: tcp/22"]
    );
    assert!(
        out.contains("policy: roster 4 with the text of ") && out.contains(", and nothing else changed:\n"),
        "{out}"
    );
    assert!(
        out.contains("tests: 1 case(s) with 4 entries: all hold\nplan: "),
        "{out}"
    );
    assert!(!out.contains("--force"), "a hub alone wants no --force: {out}");
    let hash = hash_of(&out);
    let apply_line = format!(
        "apply with: hopak admin policy apply {} --plan {hash}\n",
        file.display()
    );
    assert!(out.ends_with(&apply_line), "{out}");
    // A plan signs nothing, and the same plan again gives the same hash.
    assert_eq!(serial(&rig).await, 3);
    let (_, again) = plan(&rig, &file).await;
    assert_eq!(hash_of(&again), hash);

    // Apply: the agent first, then the coordinator.
    let signed_from = wall_now();
    let (result, out) = apply(&rig, &file, hash, false).await;
    let signed_until = wall_now();
    result.unwrap();
    let agent_holds = common::position(&out, "agent: holds roster 4");
    let coordinator_holds = common::position(&out, "coordinator: holds roster 4");
    assert!(common::position(&out, "plan: ") < agent_holds, "{out}");
    assert!(agent_holds < coordinator_holds, "{out}");
    assert_eq!(
        changes(&out),
        ["- phone-stock -> hub: tcp/22", "- tablet -> hub: tcp/22"]
    );
    assert_eq!(serial(&rig).await, 4);
    assert_eq!(rig.coordinator_serial().await, 4);

    // The roster holds the text of the file, and nothing else changed but the serial, the time and the
    // writer.
    let (_, after) = hub_base(&rig).await;
    assert_eq!(after.roster().policy_toml(), NO_SSH);
    // Signed at the time of the apply, not at the issue time 0 of the roster the plan hash covers: a roster's
    // age, and so its freshness, counts from it.
    let issued = after.roster().issued_at();
    assert!(
        signed_from <= issued && issued <= signed_until && before.roster().issued_at() <= issued,
        "issued at {issued:?}, applied from {signed_from:?} to {signed_until:?}"
    );
    let mut was: wire::Roster = decode_payload(before.roster().payload()).unwrap();
    let mut is: wire::Roster = decode_payload(after.roster().payload()).unwrap();
    assert_eq!(is.serial, 4);
    for message in [&mut was, &mut is] {
        message.serial = 0;
        message.issued_at = 0;
        message.policy_toml.clear();
    }
    assert_eq!(is, was);

    // The hub's compiled policy no longer lets a spoke reach SSH on it, and its table says so.
    let from_phone = hub_ingress_from(&rig, 2).await;
    assert!(!from_phone.covers(tcp(22)), "{from_phone}");
    assert!(from_phone.covers(tcp(21)) && from_phone.covers(tcp(23)) && from_phone.covers(PortSpec::Icmp));
    assert_eq!(
        from_phone.to_string(),
        "icmp, tcp/1-21, tcp/23-65535, udp/1-65535"
    );
    let filter_after = hub_filter(&rig).await;
    assert_ne!(filter_after, filter_before);
    assert!(
        filter_after.contains("tcp dport { 1-21, 23-65535 }"),
        "{filter_after}"
    );
    assert!(
        !filter_before.contains("tcp dport { 1-21, 23-65535 }"),
        "{filter_before}"
    );

    // The tests are now those of the roster in force.
    let (result, out) = check(&rig, None).await;
    result.unwrap();
    assert!(
        out.ends_with("tests: 1 case(s) with 4 entries: all hold\n"),
        "{out}"
    );
    // And the same text again is nothing to sign: plan gives no hash, and apply refuses it with its own.
    let (result, out) = plan(&rig, &file).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("holds the policy of roster 4 already"));
    assert!(!out.contains("plan: "), "{out}");
    let own = hash_for(&rig, NO_SSH).await;
    let (result, out) = apply(&rig, &file, own, false).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("holds the policy of roster 4 already"), "{error}");
    assert!(!out.contains("signed:"), "{out}");
    assert_eq!(serial(&rig).await, 4);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn apply_refuses_a_stale_plan_a_changed_file_a_failing_test_and_a_text_that_cannot_be_used() {
    let (rig, coord, agent) = hub().await;
    let file = write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    let stale = hash_of(&out);

    // Another change signed after the plan: the base moved.
    rig.spoke_add("watch", None).await.unwrap();
    assert_eq!(serial(&rig).await, 4);
    let (result, out) = apply(&rig, &file, stale, false).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains(&format!("plan {stale} is not the plan of this change"))
            && error.contains("(roster 4)")
            && error.contains("run hopak admin policy plan again"),
        "{error}"
    );
    assert!(!out.contains("signed:"), "{out}");
    assert_eq!(serial(&rig).await, 4);

    // A plan against the new base, and a file changed after it, by a comment alone.
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    let fresh = hash_of(&out);
    assert_ne!(fresh, stale);
    write(&rig, "no-ssh.toml", &format!("{NO_SSH}# reviewed\n"));
    let (result, _) = apply(&rig, &file, fresh, false).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("is not the plan of this change"));
    assert_eq!(serial(&rig).await, 4);

    // A text whose test fails gets no hash from plan, and is refused by apply even with its own hash.
    let bad = write(&rig, "failing.toml", &failing());
    let (result, out) = plan(&rig, &bad).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("entries of the tests of the text fail"));
    assert!(
        out.contains("fail: test[0] line 16: phone-stock -> hub tcp/22 must be denied"),
        "{out}"
    );
    assert!(!out.contains("plan: "), "{out}");
    let own = hash_for(&rig, &failing()).await;
    let (result, out) = apply(&rig, &bad, own, false).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains("1 of 4 entries of the tests of the text fail"),
        "{error}"
    );
    assert!(
        out.contains("fail: test[0] line 16:") && !out.contains("signed:"),
        "{out}"
    );
    assert_eq!(serial(&rig).await, 4);

    // A text that cannot be used: no plan, and no apply even with its own hash.
    let broken = write(&rig, "broken.toml", &unusable());
    let (result, out) = plan(&rig, &broken).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("the new text cannot be used"));
    assert!(!out.contains("plan: "), "{out}");
    let own = hash_for(&rig, &unusable()).await;
    let (result, out) = apply(&rig, &broken, own, false).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains("the new text cannot be used") && error.contains("names \"printer\""),
        "{error}"
    );
    assert!(!out.contains("signed:"), "{out}");
    assert_eq!(serial(&rig).await, 4);

    // The file as it was planned applies.
    write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = apply(&rig, &file, fresh, false).await;
    result.unwrap();
    assert!(out.contains("signed: roster 5\n"), "{out}");
    assert_eq!(serial(&rig).await, 5);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_renamed_node_is_followed_by_its_id_and_a_text_with_its_old_name_is_refused() {
    let (rig, coord, agent) = hub().await;
    let file = write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    let planned = hash_of(&out);

    // `phone-stock` (node 2) becomes `zz-phone`, a name that sorts after `tablet` (node 3).
    let renamed = sign_edit(&rig, |message| message.spokes[0].name = "zz-phone".into()).await;
    assert_eq!(renamed, 4);
    // The text planned before names `phone-stock` in its test, which the roster no longer holds.
    let (result, _) = apply(&rig, &file, planned, false).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains("the new text cannot be used") && error.contains("\"phone-stock\""),
        "{error}"
    );
    assert_eq!(serial(&rig).await, 4);

    // Under the new name, the lines follow the node ids and show the name in force.
    let file = write(&rig, "no-ssh.toml", &NO_SSH.replace("phone-stock", "zz-phone"));
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    assert_eq!(
        changes(&out),
        ["- zz-phone -> hub: tcp/22", "- tablet -> hub: tcp/22"]
    );
    let (result, _) = apply(&rig, &file, hash_of(&out), false).await;
    result.unwrap();
    assert_eq!(serial(&rig).await, 5);
    assert!(!hub_ingress_from(&rig, 2).await.covers(tcp(22)));
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn apply_wants_force_once_the_roster_lists_another_agent_node() {
    let (rig, coord, agent) = hub().await;
    // A second member, as a confirmed `box2` would stand in the roster (DESIGN.md section 4.6, ISSUES #53).
    let key = hopak_trust::IdentitySecretKey::from_bytes(&[0xB2; 32]).public_key();
    sign_edit(&rig, |message| {
        message.members.push(wire::Member {
            node_id: 4,
            name: "box2".into(),
            identity_pub: key.to_wire(),
            ..wire::Member::default()
        });
    })
    .await;
    let file = write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    // The agent of the rig gossips with nobody, so it has exchanged no Head with box2.
    assert!(
        out.contains(
            "note: apply asks before it signs now, or wants --force without a terminal: \"box2\" (node 4) \
             has not been heard from: the local agent has received no Head from it since it started"
        ),
        "{out}"
    );
    let hash = hash_of(&out);
    let (result, _) = apply(&rig, &file, hash, false).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.ends_with("or with --force"), "{error}");
    assert_eq!(serial(&rig).await, 4);
    let (result, _) = apply(&rig, &file, hash, true).await;
    result.unwrap();
    assert_eq!(serial(&rig).await, 5);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_policy_in_force_that_cannot_be_used_is_planned_from_no_flow_and_repaired() {
    let (rig, coord, agent) = hub().await;
    // A rule about `tablet`, then `tablet` revoked: the roster in force names a node it does not hold.
    let about_tablet = NO_SSH.replace(r#"dst   = ["kind:spoke"]"#, r#"dst   = ["tablet"]"#);
    let file = write(&rig, "about-tablet.toml", &about_tablet);
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    apply(&rig, &file, hash_of(&out), false).await.0.unwrap();
    // Pre-sign policy safety (ISSUES #11) refuses revoking `tablet` while the policy names it.
    let mut out = Vec::new();
    let args = RevokeArgs {
        names: vec!["tablet".into()],
        prune_policy: false,
        sign: rig.sign(),
    };
    let err = common::revoke(&rig.paths, &args, &mut out).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("breaks policy compilation"),
        "{err:#}"
    );
    // Simulate a roster signed by an older CLI before #11 that revoked `tablet` without editing the policy.
    common::sign_edited(&rig, |message, _| {
        hopak::roster::remove(message, &["tablet".into()], hopak::roster::HUB).unwrap();
    })
    .await;
    assert_eq!(serial(&rig).await, 5);
    let (result, _) = check(&rig, None).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("the policy in force cannot be used"));

    // The plan of a repair says so, and opens everything the repair allows, from no flow.
    let repair = write(&rig, "init.toml", Policy::INIT);
    let (result, out) = plan(&rig, &repair).await;
    result.unwrap();
    assert!(
        out.contains(
            "note: the policy of roster 5 cannot be used (policy line 10: allow[1]: dst[0] names \"tablet\""
        ),
        "{out}"
    );
    assert_eq!(
        changes(&out),
        ["+ hub -> phone-stock: *", "+ phone-stock -> hub: *"]
    );
    let (result, _) = apply(&rig, &repair, hash_of(&out), false).await;
    result.unwrap();
    assert_eq!(serial(&rig).await, 6);
    assert!(hub_ingress_from(&rig, 2).await.covers(tcp(22)));
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn check_and_plan_verify_under_the_kept_public_key_and_never_unseal_the_authority_key() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    // `init` kept the authority's public key beside the sealed key, in its wire form, mode 0600.
    let kept = rig.paths.admin_dir.join("authority.pub");
    let public = authority(&rig).public_key();
    assert_eq!(fs::read(&kept).unwrap(), public.to_wire());
    assert_eq!(fs::metadata(&kept).unwrap().permissions().mode() & 0o777, 0o600);
    rig.spoke_add("phone-stock", None).await.unwrap();
    rig.spoke_add("tablet", None).await.unwrap();

    // A passphrase that does not open the key does not matter to the commands that sign nothing.
    let wrong = wrong_passphrase(&rig);
    let file = write(&rig, "no-ssh.toml", NO_SSH);
    let (result, out) = check_with(&rig, Some(&file), &wrong).await;
    result.unwrap();
    assert!(
        out.ends_with("tests: 1 case(s) with 4 entries: all hold\n"),
        "{out}"
    );
    let (result, out) = plan_with(&rig, &file, &wrong).await;
    result.unwrap();
    let hash = hash_of(&out);
    // apply signs, so it unseals the key, and the wrong passphrase stops it before anything is signed.
    let (result, out) = apply_with(&rig, &file, hash, false, &wrong).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("authority.key"), "{error}");
    assert!(!out.contains("signed:"), "{out}");
    assert_eq!(serial(&rig).await, 3);

    // An admin directory from before the public key was kept: the passphrase once, and it is kept.
    fs::remove_file(&kept).unwrap();
    let (result, _) = check_with(&rig, None, &wrong).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("authority.key"), "{error}");
    assert!(!kept.exists());
    let (result, out) = check(&rig, None).await;
    result.unwrap();
    assert!(
        out.starts_with(&format!(
            "admin: kept the authority's public key in {}; policy check and plan read it from now on, \
             without the passphrase\n",
            kept.display()
        )),
        "{out}"
    );
    assert_eq!(fs::read(&kept).unwrap(), public.to_wire());
    let (result, _) = plan_with(&rig, &file, &wrong).await;
    result.unwrap();

    // A kept key that is not the authority's: the agent's roster does not verify under it, and the next
    // signing command, which unseals the key, keeps the right one again.
    let stranger = IdentitySecretKey::from_bytes(&[0x5A; 32]).public_key();
    fs::write(&kept, stranger.to_wire()).unwrap();
    let (result, _) = check_with(&rig, None, &wrong).await;
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains("under the authority key kept in") && error.contains("authority.pub"),
        "{error}"
    );
    let (result, _) = apply(&rig, &file, hash, false).await;
    result.unwrap();
    assert_eq!(fs::read(&kept).unwrap(), public.to_wire());
    assert_eq!(serial(&rig).await, 4);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_text_is_read_first_and_only_from_a_regular_file() {
    let (rig, coord, agent) = hub().await;
    let wrong = wrong_passphrase(&rig);
    let any: PlanHash = "00".repeat(32).parse().unwrap();
    let missing = rig.path().join("missing.toml");
    let cases = [
        (missing.as_path(), "opening the policy text"),
        (Path::new("/dev/null"), "is no regular file"),
        (rig.path(), "is no regular file"),
    ];
    for (file, why) in cases {
        let name = file.display().to_string();
        // apply reads the text before it connects to the agent or asks for the passphrase: a wrong one is
        // never read, and nothing is written.
        let (result, out) = apply_with(&rig, file, any, false, &wrong).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(&name) && error.contains(why), "{error}");
        assert_eq!(out, "");
        let (result, out) = plan(&rig, file).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(&name) && error.contains(why), "{error}");
        assert_eq!(out, "");
        let (result, out) = check(&rig, Some(file)).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(&name) && error.contains(why), "{error}");
        assert_eq!(out, "");
    }
    assert_eq!(serial(&rig).await, 3);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_roster_signed_here_that_the_agent_lost_is_the_base_of_check_plan_and_apply() {
    let (rig, coord, agent) = hub().await;
    assert_eq!(sign_and_keep_only(&rig).await, 4);
    let file = write(&rig, "no-ssh.toml", NO_SSH);

    // check and plan build on roster 4, as the next signing command will once it hands it again; they hand
    // nothing on themselves.
    let note = "agent: holds roster 3; roster 4 was signed here and did not reach it: the next signing \
                command hands it again and builds on it\nbase: roster 4 as signed here\n";
    let (result, out) = check(&rig, Some(&file)).await;
    result.unwrap();
    assert!(out.starts_with(note), "{out}");
    assert!(out.contains(", against roster 4\n"), "{out}");
    let (result, out) = plan(&rig, &file).await;
    result.unwrap();
    assert!(out.starts_with(note), "{out}");
    assert!(out.contains("policy: roster 5 with the text of "), "{out}");
    assert_eq!(serial(&rig).await, 3);
    assert_eq!(rig.coordinator_serial().await, 3);

    // apply hands roster 4 again, and the plan holds against it.
    let (result, out) = apply(&rig, &file, hash_of(&out), false).await;
    result.unwrap();
    assert!(
        common::position(&out, "handing it again") < common::position(&out, "signed: roster 5"),
        "{out}"
    );
    assert_eq!(serial(&rig).await, 5);
    let (_, base) = hub_base(&rig).await;
    assert_eq!(base.roster().policy_toml(), NO_SSH);
    assert_eq!(base.roster().spokes()[0].renewals(), 1);
    agent.stop().await;
    coord.stop().await;
}
