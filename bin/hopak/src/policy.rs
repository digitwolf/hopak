//! `hopak admin policy check`, `plan` and `apply` (DESIGN.md sections 4.6, 8.1 and 8.2): the tests of a
//! policy text, what the text opens and closes, and the roster that puts it in force.
//!
//! | Command | Signs | Exit status 1 when |
//! |---|---|---|
//! | `check [FILE]` | nothing | an entry of a `[[test]]` fails, or the text cannot be used |
//! | `plan FILE` | nothing | the same, or FILE holds the policy in force already |
//! | `apply FILE --plan HASH` | base + 1 with the text of FILE | the same, or the plan hash differs |
//!
//! All three read FILE first, before anything else, and only from a regular file, so that `plan` and
//! `apply` read the same text from the path the plan prints. Then they read the base from the local agent
//! and verify it under the authority key. `check` and `plan` sign nothing: they verify under the public key
//! kept beside the sealed key, which stays sealed, and hand nothing to the agent or the coordinator; their
//! base is the one the next signing command builds on, which is the roster `last-signed` names when the
//! agent lost it (`admin::read_base`). `apply` unseals the key and follows the sequence of section 4.6:
//! the base, base + 1 signed and handed to the agent first, then to the coordinator, then the report;
//! `--force` as every signing command takes it: while the local agent has received no `Head` from another
//! agent node the roster lists, or one announced a roster the base is not (`admin::PeerHeads`).
//!
//! **The plan hash** ([`PlanHash`]) names one change: from this roster in force to the roster with this
//! text. It is SHA-256 over the label `hopak/v1/policy-plan`, the roster hash of the roster in force and the
//! roster hash of the roster that `apply` signs, with its issue time set to 0 (decision-log row 121). The
//! difference that `plan` prints is a function of those two rosters, so an `apply` that computes the same
//! hash signs the change that `plan` showed. Any other change signed in between gives another base, and any
//! byte changed in the file another roster, so either refuses the apply. The issue time is left out because
//! `apply` signs at its own time; nothing that a roster's reachability depends on is left out.

use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, bail};
use hopak_policy::{Policy, PolicyError, ReachDiff, Reachability, Selector, TestFailure};
use hopak_proto::signed::{decode_payload, encode_payload};
use hopak_proto::{NodeId, Roster, Serial, WallTime, chain, wire};
use hopak_trust::roster_hash;
use hopakd::text::{hex, parse_hex};
use sha2::{Digest, Sha256};

use crate::admin::{self, Session};
use crate::args::{Paths, PolicyApplyArgs, PolicyCheckArgs, PolicyPlanArgs};
use crate::roster::{self, Base};
use crate::runner::{Clock, SystemConsole};
use crate::untrusted::printable;

/// The text a policy that cannot be used is enforced as: no rule (DESIGN.md section 8.2).
const WITHOUT_RULES: &str = "version = 1\n";

/// The hash that `policy plan` prints and `policy apply --plan` takes: SHA-256 over the label
/// `hopak/v1/policy-plan`, the roster hash of the roster in force and the roster hash of the roster that
/// `apply` signs, with its issue time set to 0 (decision-log row 121). It is written as 64 hexadecimal
/// digits in upper case and read in either case.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlanHash([u8; 32]);

impl PlanHash {
    /// The label that opens the hashed bytes.
    const LABEL: &[u8] = b"hopak/v1/policy-plan";

    /// The hash of the change from `base` to `proposed`, a roster issued at time 0.
    pub fn of(base: &Roster, proposed: &Roster) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(Self::LABEL);
        hasher.update(roster_hash(base).as_bytes());
        hasher.update(roster_hash(proposed).as_bytes());
        Self(hasher.finalize().into())
    }
}

impl fmt::Display for PlanHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for PlanHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PlanHash({self})")
    }
}

impl FromStr for PlanHash {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        parse_hex(text)
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Self)
            .ok_or_else(|| {
                "a plan hash is the 64 hexadecimal digits that `hopak admin policy plan` prints".to_owned()
            })
    }
}

/// A policy text proposed for the roster after a base, with nothing else changed: the roster `apply` signs,
/// issued at time 0, and the [`PlanHash`] of the change.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// The base's message with the new text, before `successor` gives it its serial, time and writer.
    message: wire::Roster,
    /// The roster that follows the base with the new text, issued at time 0.
    roster: Roster,
    hash: PlanHash,
}

impl Proposal {
    /// The roster that follows `base` with the policy text `text` in place of its own. The text is not
    /// judged here: a roster may carry a policy that cannot be used (DESIGN.md section 8.2).
    ///
    /// # Errors
    ///
    /// The base holds fields this version does not know, or the new roster breaks a rule of section 13.2,
    /// such as the size limit of a roster.
    pub fn new(base: &Base, text: &str) -> anyhow::Result<Self> {
        let mut message = base.message()?;
        text.clone_into(&mut message.policy_toml);
        let roster = roster::successor(base.roster(), message.clone(), WallTime::from(0))?;
        let hash = PlanHash::of(base.roster(), &roster);
        Ok(Self {
            message,
            roster,
            hash,
        })
    }

    /// The roster that `apply` signs, issued at time 0 instead of the time it is signed at.
    #[inline]
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    /// The plan hash of the change.
    #[inline]
    pub fn hash(&self) -> PlanHash {
        self.hash
    }

    /// Consumes the proposal and returns its editable `wire::Roster` message.
    pub(crate) fn into_message(self) -> wire::Roster {
        self.message
    }
}

/// The reachability difference from `before` to `after`, as `policy plan` prints it (DESIGN.md section 8.2):
/// a line per pair and direction of change, in the order of the node ids, a node followed by its id and
/// shown under its name in `after`.
///
/// A policy in force that cannot be used enforces no rule (section 8.2), so the difference then starts from
/// no flow, and the fault comes back beside it: the plan of a text that repairs it shows everything the
/// text opens.
///
/// # Errors
///
/// The policy of `after` cannot be used.
pub fn difference(before: &Roster, after: &Roster) -> anyhow::Result<(ReachDiff, Option<PolicyError>)> {
    let after = Reachability::of(after).map_err(|error| unusable(error, "the new text"))?;
    let (before, fault) = match Reachability::of(before) {
        Ok(reach) => (reach, None),
        Err(fault) => {
            let mut message: wire::Roster =
                decode_payload(before.payload()).context("decoding the roster in force")?;
            WITHOUT_RULES.clone_into(&mut message.policy_toml);
            let payload = encode_payload(&message).context("encoding the roster without rules")?;
            let without = Roster::from_payload(payload).context("the roster without rules")?;
            let reach = Reachability::of(&without).context("the reachability without rules")?;
            (reach, Some(fault))
        }
    };
    Ok((before.diff(&after), fault))
}

/// The error for a policy that cannot be used, with the fault as its cause.
fn unusable(error: PolicyError, what: &str) -> anyhow::Error {
    anyhow::Error::new(error).context(format!("{what} cannot be used"))
}

/// Runs the `[[test]]` cases of a roster's policy, writes each entry that fails and a summary line, and
/// fails when an entry fails or the policy cannot be used. `what` names the text in the summary.
pub(crate) fn run_tests(roster: &Roster, what: &str, out: &mut impl Write) -> anyhow::Result<()> {
    let failures = hopak_policy::check(roster).map_err(|error| unusable(error, what))?;
    let policy = Policy::parse(roster.policy_toml()).map_err(|error| unusable(error, what))?;
    let cases = policy.tests().len();
    let entries: usize = policy
        .tests()
        .iter()
        .map(|case| case.allow().chain(case.deny()).count())
        .sum();
    for failure in &failures {
        writeln!(out, "{}", failure_line(failure))?;
    }
    if cases == 0 {
        writeln!(out, "tests: {what} has none")?;
    } else if failures.is_empty() {
        writeln!(out, "tests: {cases} case(s) with {entries} entries: all hold")?;
    } else {
        let failed = failures.len();
        writeln!(out, "tests: {failed} of {entries} entries fail")?;
        bail!("{failed} of {entries} entries of the tests of {what} fail");
    }
    Ok(())
}

/// One failing entry for the terminal. Its names are roster names, which hold no control character, and
/// it is escaped all the same, since the roster's text came from elsewhere.
fn failure_line(failure: &TestFailure) -> String {
    format!("fail: {}", printable(&failure.to_string()))
}

/// Reads a policy text from a regular file: at most the size limit of a policy text, and UTF-8. A pipe, a
/// device or a directory is refused before it is opened: `apply` must read from the path the text that
/// `plan` read, and opening a pipe can wait without end.
fn read_text(path: &Path) -> anyhow::Result<String> {
    let opening = || format!("opening the policy text {}", path.display());
    if !fs::metadata(path).with_context(opening)?.is_file() {
        bail!(
            "the policy text {} is no regular file: plan and apply read the same text from it",
            path.display()
        );
    }
    let limit = u64::try_from(Policy::MAX_LEN).unwrap_or(u64::MAX);
    let file = File::open(path).with_context(opening)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading the policy text {}", path.display()))?;
    if bytes.len() > Policy::MAX_LEN {
        bail!(
            "{} is longer than {} bytes, the limit of a policy text (DESIGN.md section 8.1)",
            path.display(),
            Policy::MAX_LEN
        );
    }
    String::from_utf8(bytes).with_context(|| format!("{} is no UTF-8 text", path.display()))
}

/// A path as one word of a shell command line: as it is when no shell treats a character of it specially,
/// in single quotes otherwise; escaped for the terminal as any text.
fn shell_word(path: &Path) -> String {
    let text = path.display().to_string();
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+,:=@%".contains(c));
    let word = if plain {
        text
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    };
    printable(&word).into_owned()
}

/// Refuses a text that is the policy in force already: a roster that changes nothing is not signed.
fn refuse_unchanged(base: &Base, text: &str, file: &Path) -> anyhow::Result<()> {
    if base.roster().policy_toml() == text {
        bail!(
            "{} holds the policy of roster {} already: there is nothing to sign",
            file.display(),
            base.roster().serial()
        );
    }
    Ok(())
}

/// Writes the difference of a plan, with a note when the policy in force cannot be used.
fn write_difference(
    base: &Base,
    changes: &ReachDiff,
    fault: Option<&PolicyError>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some(fault) = fault {
        writeln!(
            out,
            "note: the policy of roster {} cannot be used ({}), so nodes enforce no rule; the difference \
             starts from no flow",
            base.roster().serial(),
            printable(&chain(fault).to_string())
        )?;
    }
    writeln!(out, "{changes}")?;
    Ok(())
}

/// `hopak admin policy check [FILE]`: the `[[test]]` cases of the text of FILE, or of the base's own,
/// against the base: the roster in force, or the roster signed here that the agent lost
/// (`admin::read_base`; DESIGN.md section 8.2). It signs nothing and hands nothing on.
///
/// # Errors
///
/// FILE cannot be read, an entry of a test fails, the text cannot be used, or the base cannot be read and
/// verified.
pub async fn check(paths: &Paths, args: &PolicyCheckArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let file = match &args.file {
        Some(file) => Some((file, read_text(file)?)),
        None => None,
    };
    let (base, _) = admin::read_base(paths, args.passphrase_file.clone(), out).await?;
    let serial = base.roster().serial();
    let Some((file, text)) = file else {
        writeln!(out, "policy: the text of roster {serial}")?;
        return run_tests(base.roster(), "the policy in force", out);
    };
    let proposal = Proposal::new(&base, &text)?;
    writeln!(
        out,
        "policy: the text of {}, against roster {serial}",
        printable(&file.display().to_string())
    )?;
    run_tests(proposal.roster(), "the text", out)
}

/// `hopak admin policy plan FILE`: the reachability difference between the base and the roster after it
/// with the text of FILE, the result of the text's tests, and the [`PlanHash`] that `apply` must be given
/// (DESIGN.md section 8.2). The base is the one `apply` builds on: the roster in force, or the roster signed
/// here that the agent lost (`admin::read_base`). It signs nothing and hands nothing on. A text whose tests
/// fail gets no hash.
///
/// # Errors
///
/// FILE cannot be read, the text cannot be used, an entry of its tests fails, it is the policy of the base
/// already, or the base cannot be read and verified.
pub async fn plan(paths: &Paths, args: &PolicyPlanArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let text = read_text(&args.file)?;
    let (base, me) = admin::read_base(paths, args.passphrase_file.clone(), out).await?;
    refuse_unchanged(&base, &text, &args.file)?;
    let proposal = Proposal::new(&base, &text)?;
    let file = printable(&args.file.display().to_string()).into_owned();
    writeln!(
        out,
        "policy: roster {} with the text of {file}, and nothing else changed:",
        proposal.roster().serial()
    )?;
    let (changes, fault) = difference(base.roster(), proposal.roster())?;
    write_difference(&base, &changes, fault.as_ref(), out)?;
    run_tests(proposal.roster(), "the text", out)?;
    // The stale-base check that apply makes, on what the agent shows now.
    let heads = match crate::status::fetch(&paths.agent_socket).await {
        Ok(status) => admin::PeerHeads::from_status(&status),
        Err(_) => admin::PeerHeads::default(),
    };
    if let Some(stale) = heads.stale(base.roster(), me) {
        let then = match stale {
            admin::StaleBase::NoHead { .. } => {
                "apply asks before it signs now, or wants --force without a terminal"
            }
            admin::StaleBase::Announced { .. } => "apply wants --force now",
        };
        writeln!(out, "note: {then}: {stale}")?;
    }
    let hash = proposal.hash();
    writeln!(out, "plan: {hash}")?;
    writeln!(
        out,
        "apply with: hopak admin policy apply {} --plan {hash}",
        shell_word(&args.file)
    )?;
    Ok(())
}

/// `hopak admin policy apply FILE --plan HASH` (DESIGN.md sections 4.6 and 8.2): reads the text of FILE,
/// then the base again with the key unsealed, and signs base + 1 with that text and nothing else changed, if
/// the text can be used, every entry of its tests holds, and the change has the plan hash `HASH`; then the
/// agent first, the coordinator, the report, which says so when this host's devices did not take the roster
/// ([`filter_behind`]). Rollback is an older text applied the same way, under a new serial.
///
/// # Errors
///
/// Any of those does not hold, the base may be stale and `--force` was not given, or a step of the sequence
/// fails.
pub async fn apply(paths: &Paths, args: &PolicyApplyArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let text = read_text(&args.file)?;
    let mut session = Session::open(paths, &args.sign, out, Clock::system()).await?;
    session.fresh_enough(&args.sign, &mut SystemConsole::new(), out)?;
    refuse_unchanged(&session.base, &text, &args.file)?;
    let proposal = Proposal::new(&session.base, &text)?;
    let refused = "nothing is signed";
    let (changes, fault) = difference(session.base.roster(), proposal.roster()).context(refused)?;
    run_tests(proposal.roster(), "the text", out).context(refused)?;
    if proposal.hash() != args.plan {
        bail!(
            "plan {} is not the plan of this change: the roster in force (roster {}) or the text of {} \
             changed since it was made; run hopak admin policy plan again and read its difference; nothing \
             is signed",
            args.plan,
            session.base.roster().serial(),
            printable(&args.file.display().to_string())
        );
    }
    writeln!(out, "plan: {} holds", args.plan)?;
    let roster = session.successor(proposal.message)?;
    let signed = session.sign_roster(&roster, out).await?;
    writeln!(
        out,
        "policy: roster {} carries the text of {}:",
        roster.serial(),
        printable(&args.file.display().to_string())
    )?;
    write_difference(&session.base, &changes, fault.as_ref(), out)?;
    session
        .finish_saying(paths, &signed, roster.serial(), filter_behind, out)
        .await?;
    Ok(())
}

/// The report line for an agent whose devices did not take the roster of a policy change, from its status
/// document: a device or the host state failed, the agent keeps trying, and until it is through, this host
/// may enforce the filter of an older roster, without the change (DESIGN.md section 8.3: the table is
/// replaced at once or not at all).
pub fn filter_behind(status: &serde_json::Value, serial: Serial) -> Option<String> {
    let error = printable(status.get("apply_error")?.as_str()?);
    Some(format!(
        "agent: its devices are not at roster {serial} yet, and it keeps trying: {error}; until they are, \
         this host may still enforce the filter of an older roster, without the change above (hopak status \
         shows when they are)"
    ))
}

/// Checks that a candidate roster's policy still compiles and passes its `[[test]]` cases before the
/// authority key signs it (ISSUES #11, DESIGN.md section 8.2).
///
/// Signing a roster whose policy does not compile causes every node to enforce no rules and drop all mesh
/// flows. When `prune_hint` is true (commands that remove entries such as `revoke` and `device rm`), the
/// error mentions `--prune-policy` beside `hopak admin policy plan` / `apply`.
pub fn verify_candidate(roster: &Roster, me: NodeId, prune_hint: bool) -> anyhow::Result<()> {
    let guidance = if prune_hint {
        "signing this roster would leave an unusable policy and cut all mesh flows (DESIGN.md section 8.2); \
         update the policy with `hopak admin policy plan` / `apply` first, or pass `--prune-policy` to \
         remove direct references to the removed entry"
    } else {
        "signing this roster would leave an unusable policy and cut all mesh flows (DESIGN.md section 8.2); \
         update the policy with `hopak admin policy plan` / `apply` first"
    };
    if let Err(error) = hopak_policy::compile(roster, me) {
        return Err(anyhow::Error::new(error)
            .context(format!("candidate roster breaks policy compilation: {guidance}")));
    }
    let failures = hopak_policy::check(roster).map_err(|error| {
        anyhow::Error::new(error).context(format!("candidate roster breaks policy compilation: {guidance}"))
    })?;
    if !failures.is_empty() {
        let details: Vec<String> = failures.iter().map(failure_line).collect();
        bail!(
            "candidate roster fails {} policy test(s):\n{}\nupdate the policy with `hopak admin policy \
             plan` / `apply` first; nothing was signed",
            failures.len(),
            details.join("\n")
        );
    }
    Ok(())
}

/// Removes direct name references to `removed` from `policy_toml`, returning `(new_text, changed)`.
///
/// Rules whose `src` or `dst` list becomes empty, and `[[test]]` cases whose `src` is removed or whose
/// `allow` and `deny` lists both become empty, are dropped cleanly. When no entry references any name in
/// `removed`, the original text is returned unchanged.
pub fn prune_names(policy_toml: &str, removed: &[&str]) -> anyhow::Result<(String, bool)> {
    use std::fmt::Write as _;

    let policy = Policy::parse(policy_toml).map_err(|error| unusable(error, "the current policy text"))?;
    let is_removed = |name: &str| removed.contains(&name);
    let keep_selector = |selector: &&Selector| match selector {
        Selector::Name(name) => !is_removed(name.as_str()),
        Selector::Any | Selector::Tag(_) | Selector::Kind(_) => true,
    };

    let mut changed = false;
    let mut kept_rules: Vec<(Vec<String>, Vec<String>, Vec<String>)> = Vec::new();
    for rule in policy.rules() {
        let orig_src = rule.src().len();
        let orig_dst = rule.dst().len();
        let src: Vec<String> = rule
            .src()
            .filter(keep_selector)
            .map(ToString::to_string)
            .collect();
        let dst: Vec<String> = rule
            .dst()
            .filter(keep_selector)
            .map(ToString::to_string)
            .collect();
        if src.len() != orig_src || dst.len() != orig_dst {
            changed = true;
        }
        if src.is_empty() || dst.is_empty() {
            changed = true;
            continue;
        }
        let ports: Vec<String> = rule.ports().iter().map(ToString::to_string).collect();
        kept_rules.push((src, dst, ports));
    }

    let mut kept_tests: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    for case in policy.tests() {
        if is_removed(case.src().as_str()) {
            changed = true;
            continue;
        }
        let orig_allow = case.allow().len();
        let orig_deny = case.deny().len();
        let allow: Vec<String> = case
            .allow()
            .filter(|target| !is_removed(target.dst().as_str()))
            .map(ToString::to_string)
            .collect();
        let deny: Vec<String> = case
            .deny()
            .filter(|target| !is_removed(target.dst().as_str()))
            .map(ToString::to_string)
            .collect();
        if allow.len() != orig_allow || deny.len() != orig_deny {
            changed = true;
        }
        if allow.is_empty() && deny.is_empty() {
            changed = true;
            continue;
        }
        kept_tests.push((case.src().to_string(), allow, deny));
    }

    if !changed {
        return Ok((policy_toml.to_owned(), false));
    }

    let quote_list = |items: &[String]| -> String {
        let quoted: Vec<String> = items.iter().map(|item| format!("{item:?}")).collect();
        format!("[{}]", quoted.join(", "))
    };
    let mut rendered = String::from("version = 1\n");
    for (src, dst, ports) in &kept_rules {
        let _infallible = writeln!(rendered);
        let _infallible = writeln!(rendered, "[[allow]]");
        let _infallible = writeln!(rendered, "src   = {}", quote_list(src));
        let _infallible = writeln!(rendered, "dst   = {}", quote_list(dst));
        let _infallible = writeln!(rendered, "ports = {}", quote_list(ports));
    }
    for (src, allow, deny) in &kept_tests {
        let _infallible = writeln!(rendered);
        let _infallible = writeln!(rendered, "[[test]]");
        let _infallible = writeln!(rendered, "src   = {src:?}");
        if !allow.is_empty() {
            let _infallible = writeln!(rendered, "allow = {}", quote_list(allow));
        }
        if !deny.is_empty() {
            let _infallible = writeln!(rendered, "deny  = {}", quote_list(deny));
        }
    }
    Ok((rendered, true))
}

#[cfg(test)]
mod tests {
    use hopak_proto::{Endpoint, Mesh4, MeshId};
    use hopak_trust::{AuthoritySecretKey, IdentitySecretKey, Psk, WgSecretKey};

    use super::*;

    const T0: u64 = 1_800_000_000;

    fn authority() -> AuthoritySecretKey {
        AuthoritySecretKey::from_bytes(&[0xA0; 32])
    }

    fn mesh() -> MeshId {
        MeshId::from_bytes([0x4D; 32])
    }

    /// Roster 1 of `init`, with a second member `box2` (node 3) and the spokes `phone-stock` (node 2) and
    /// `tablet` (node 4) of the hub, under the policy `text`; `edit` changes the message before it is
    /// signed.
    fn roster(serial: u64, text: &str, edit: impl FnOnce(&mut wire::Roster)) -> wire::Signed {
        let identity = IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let endpoint: Endpoint = "home.example.net:51820".parse().unwrap();
        let mesh4: Mesh4 = "100.80.7.0/24".parse().unwrap();
        let mut message = roster::init_roster(
            mesh(),
            &authority().public_key(),
            mesh4,
            "hub",
            &identity.public_key(),
            &endpoint,
            WallTime::from(T0),
        );
        message.serial = serial;
        message.members.push(wire::Member {
            node_id: 3,
            name: "box2".into(),
            identity_pub: IdentitySecretKey::from_bytes(&[0xB3; 32]).public_key().to_wire(),
            ..wire::Member::default()
        });
        for (node, name, key) in [(2_u16, "phone-stock", 0xD2_u8), (4, "tablet", 0xD4)] {
            let node = NodeId::new(node).unwrap();
            let psk = Psk::from_bytes(&[key; 32]);
            let key = WgSecretKey::from_bytes(&[key; 32]).public_key();
            roster::add_spoke(
                &mut message,
                node,
                name,
                key,
                roster::HUB,
                psk.commit(mesh(), node),
                0,
            );
        }
        text.clone_into(&mut message.policy_toml);
        edit(&mut message);
        let roster = Roster::from_payload(encode_payload(&message).unwrap()).unwrap();
        authority().sign(&roster).into_wire()
    }

    /// The verified base of the agent that holds the rosters `path`, the last one in force.
    fn verified(path: Vec<wire::Signed>) -> Base {
        let update = wire::Update {
            roster_path: path,
            ..wire::Update::default()
        };
        Base::verify(mesh(), authority().public_key(), update).unwrap()
    }

    /// The policy that takes SSH on the hub from the spokes.
    const NO_SSH_TO_HUB: &str = r#"version = 1

[[allow]]
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]
src   = ["kind:spoke"]
dst   = ["box2", "kind:spoke"]
ports = ["*"]

[[allow]]
src   = ["kind:spoke"]
dst   = ["hub"]
ports = ["icmp", "tcp/1-21", "tcp/23-65535", "udp/1-65535"]

[[test]]
src   = "phone-stock"
allow = ["hub:icmp", "box2:tcp/22"]
deny  = ["hub:tcp/22"]
"#;

    #[test]
    fn the_plan_hash_follows_the_base_and_every_byte_of_the_text_and_not_the_clock() {
        let base = verified(vec![roster(1, Policy::INIT, |_| {})]);
        let first = Proposal::new(&base, NO_SSH_TO_HUB).unwrap();
        assert_eq!(first.hash(), Proposal::new(&base, NO_SSH_TO_HUB).unwrap().hash());
        assert_eq!(first.roster().serial().get(), 2);
        assert_eq!(first.roster().issued_at(), WallTime::from(0));
        assert_eq!(first.roster().policy_toml(), NO_SSH_TO_HUB);

        // One byte more in the text, even a comment, is another change.
        let commented = format!("{NO_SSH_TO_HUB}# a comment\n");
        assert_ne!(first.hash(), Proposal::new(&base, &commented).unwrap().hash());

        // Another roster in force, here one more spoke renewal signed in between, is another change too,
        // although the policy and its reachability are the same.
        let renewed = roster(2, Policy::INIT, |message| message.spokes[0].renewals = 1);
        let later = verified(vec![roster(1, Policy::INIT, |_| {}), renewed]);
        assert_ne!(first.hash(), Proposal::new(&later, NO_SSH_TO_HUB).unwrap().hash());

        // So is a rival roster of the same serial that differs only in what the new text replaces: the
        // difference shown would be another.
        let rival = verified(vec![roster(1, NO_SSH_TO_HUB, |_| {})]);
        let from_rival = Proposal::new(&rival, Policy::INIT).unwrap();
        let from_base = Proposal::new(&base, Policy::INIT).unwrap();
        assert_eq!(from_rival.roster().payload(), from_base.roster().payload());
        assert_ne!(from_rival.hash(), from_base.hash());
    }

    #[test]
    fn the_proposal_changes_the_policy_text_and_nothing_else() {
        let base = verified(vec![roster(1, Policy::INIT, |_| {})]);
        let proposal = Proposal::new(&base, NO_SSH_TO_HUB).unwrap();
        let mut before: wire::Roster = decode_payload(base.roster().payload()).unwrap();
        let after: wire::Roster = decode_payload(proposal.roster().payload()).unwrap();
        before.serial = 2;
        before.issued_at = 0;
        NO_SSH_TO_HUB.clone_into(&mut before.policy_toml);
        assert_eq!(after, before);
    }

    #[test]
    fn a_plan_hash_reads_back_in_either_case_and_nothing_else_reads() {
        let base = verified(vec![roster(1, Policy::INIT, |_| {})]);
        let hash = Proposal::new(&base, NO_SSH_TO_HUB).unwrap().hash();
        let text = hash.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(text, text.to_uppercase());
        assert_eq!(text.parse::<PlanHash>(), Ok(hash));
        assert_eq!(text.to_lowercase().parse::<PlanHash>(), Ok(hash));
        let too_long = format!("{text}00");
        let not_hex = format!("{}G", text.get(..63).unwrap());
        let spaces = " ".repeat(64);
        for bad in ["", "00", text.get(..62).unwrap(), &too_long, &not_hex, &spaces] {
            assert!(bad.parse::<PlanHash>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_difference_follows_node_ids_and_shows_the_names_of_the_newer_roster() {
        // Node 2 is renamed `zz-phone` in the newer roster, which sorts after `tablet` by name and before
        // it by id; the lines follow the ids, and the renamed node is one node, under its new name.
        let before = verified(vec![roster(1, Policy::INIT, |_| {})]);
        let renamed = |message: &mut wire::Roster| message.spokes[0].name = "zz-phone".into();
        let after = verified(vec![roster(
            1,
            NO_SSH_TO_HUB.replace("phone-stock", "zz-phone").as_str(),
            renamed,
        )]);
        let (changes, fault) = difference(before.roster(), after.roster()).unwrap();
        assert_eq!(fault, None);
        assert_eq!(
            changes.to_string(),
            "- zz-phone -> hub: tcp/22\n- tablet -> hub: tcp/22"
        );
        // And back: what was closed opens again, under the names of the roster it opens in.
        let (back, _) = difference(after.roster(), before.roster()).unwrap();
        assert_eq!(
            back.to_string(),
            "+ phone-stock -> hub: tcp/22\n+ tablet -> hub: tcp/22"
        );
    }

    #[test]
    fn a_policy_in_force_that_cannot_be_used_is_planned_from_no_flow_and_a_new_one_is_refused() {
        // `printer` is no name in the roster, so the policy in force cannot be used: nodes enforce no rule.
        let broken = NO_SSH_TO_HUB.replace(r#"dst   = ["box2", "kind:spoke"]"#, r#"dst   = ["printer"]"#);
        let before = verified(vec![roster(1, &broken, |_| {})]);
        let repair = Proposal::new(&before, NO_SSH_TO_HUB).unwrap();
        let (changes, fault) = difference(before.roster(), repair.roster()).unwrap();
        assert!(matches!(fault, Some(PolicyError::Invalid { .. })), "{fault:?}");
        assert!(changes.closed().is_empty(), "{changes}");
        // Every flow the repair allows opens: four ends, of which the two nodes reach the three others on
        // everything, and the two spokes reach three ends on something.
        let opened = changes.opened();
        assert_eq!(opened.len(), 12, "{changes}");
        assert!(
            changes.to_string().lines().all(|line| line.starts_with("+ ")),
            "{changes}"
        );

        // A new text that cannot be used is refused, with its line.
        let fixed = verified(vec![roster(1, Policy::INIT, |_| {})]);
        let refused = Proposal::new(&fixed, &broken).unwrap();
        let error = difference(fixed.roster(), refused.roster()).unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("the new text cannot be used") && text.contains("policy line 10"),
            "{text}"
        );
    }

    #[test]
    fn a_filter_the_devices_did_not_take_is_reported_and_a_clean_apply_is_not() {
        let failed = serde_json::json!({
            "apply_error": "the host's addresses, routes or filter: nft -f - exited with status 1"
        });
        let line = filter_behind(&failed, Serial::from(5)).unwrap();
        assert!(
            line.contains("not at roster 5")
                && line.contains("nft -f - exited")
                && line.contains(
                    "this host may still enforce the filter of an older roster, without the change"
                ),
            "{line}"
        );
        assert!(!line.contains("peer"), "{line}");
        for clean in [serde_json::json!({ "apply_error": null }), serde_json::json!({})] {
            assert_eq!(filter_behind(&clean, Serial::from(5)), None);
        }
    }

    #[test]
    fn the_path_in_the_apply_line_is_one_shell_word() {
        assert_eq!(
            shell_word(Path::new("/etc/hopak/policy.toml")),
            "/etc/hopak/policy.toml"
        );
        assert_eq!(shell_word(Path::new("my policy.toml")), "'my policy.toml'");
        assert_eq!(shell_word(Path::new("it's.toml")), r"'it'\''s.toml'");
        assert_eq!(shell_word(Path::new("a\nb $x")), r"'a\nb $x'");
    }

    #[test]
    fn the_tests_of_a_text_are_run_and_a_failure_is_written_with_its_cause() {
        let base = verified(vec![roster(1, Policy::INIT, |_| {})]);
        let mut out = Vec::new();
        run_tests(
            Proposal::new(&base, NO_SSH_TO_HUB).unwrap().roster(),
            "the text",
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "tests: 1 case(s) with 3 entries: all hold\n"
        );

        // The same tests against the policy of `init`, which lets the spokes reach SSH on the hub.
        let tests = NO_SSH_TO_HUB
            .get(NO_SSH_TO_HUB.find("[[test]]").unwrap()..)
            .unwrap();
        let failing = format!("{}\n{tests}", Policy::INIT);
        let mut out = Vec::new();
        let error = run_tests(
            Proposal::new(&base, &failing).unwrap().roster(),
            "the text",
            &mut out,
        )
        .unwrap_err();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out,
            "fail: test[0] line 16: phone-stock -> hub tcp/22 must be denied, but allow[1] on line 8 allows \
             tcp/22\ntests: 1 of 3 entries fail\n"
        );
        assert!(error.to_string().contains("1 of 3 entries"), "{error:#}");

        let mut out = Vec::new();
        run_tests(base.roster(), "the policy in force", &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "tests: the policy in force has none\n"
        );
    }

    #[test]
    fn verify_candidate_catches_dangling_names_and_prune_names_repairs_them() {
        let before = verified(vec![roster(1, NO_SSH_TO_HUB, |_| {})]);
        verify_candidate(before.roster(), roster::HUB, false).unwrap();

        // Removing `box2` breaks both `allow[1]` and `test[0]` which name `box2`.
        let mut msg = before.message().unwrap();
        roster::remove(&mut msg, &["box2".to_owned()], roster::HUB).unwrap();
        let broken = roster::successor(before.roster(), msg.clone(), WallTime::from(T0 + 1)).unwrap();
        let err = verify_candidate(&broken, roster::HUB, true).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("breaks policy compilation")
                && text.contains("--prune-policy")
                && text.contains("box2"),
            "{text}"
        );

        // Pruning `box2` keeps `kind:spoke` in `allow[1]` and drops `box2:tcp/22` from `test[0]`.
        let (pruned, changed) = prune_names(&msg.policy_toml, &["box2"]).unwrap();
        assert!(changed);
        msg.policy_toml = pruned;
        let repaired = roster::successor(before.roster(), msg, WallTime::from(T0 + 2)).unwrap();
        verify_candidate(&repaired, roster::HUB, true).unwrap();

        // Pruning a name not mentioned leaves the original text untouched.
        let (same, changed) = prune_names(Policy::INIT, &["tablet"]).unwrap();
        assert!(!changed);
        assert_eq!(same, Policy::INIT);
    }
}
