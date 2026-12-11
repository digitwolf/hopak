//! `hopak admin invite` and `hopak admin confirm` (DESIGN.md sections 3.3, 3.4, 4.2 and 4.6, decision-log
//! rows 103, 106 and 107): the hub's half of joining a headless node.
//!
//! - **Invite.** On the base from the local agent, an `Invite` entry with the next node id, a credential key
//!   and a WireGuard key derived from a fresh invite seed, signed as roster n+1 and handed to the agent
//!   first, then to the coordinator, each step reported (section 4.6). The join token names the roster it
//!   pins, the coordinator host as introducer with its static and then its local endpoints, and the seed.
//!   It is made and checked before anything is signed, printed once on a line of its own, and wiped.
//! - **The wait.** A `Hello` on `admin.sock` subscribes to every redemption the coordinator holds and every
//!   one it stores later (row 106). The `Enrol` of this invite is picked by the key that signed its
//!   redemption, verified through `hopak-trust` against the state of roster n+1, and its enrolment
//!   fingerprint shown. On a terminal the owner is asked whether it matches the one `join` printed; a yes
//!   signs roster n+2 as `confirm` does. Elsewhere the command says how to confirm and ends.
//! - **Confirm.** The base must list the invite; the coordinator's `Enrol` for it is collected for 3 s,
//!   verified at the clock's now, and compared with `--fingerprint` or, on a terminal, shown and asked
//!   about. Roster n+2 replaces the invite with a `Member` entry of the redeemer's identity key.
//!
//! **A redemption verified in time stays good** when its invite lapses, until the owner confirms it or the
//! coordinator drops it (section 3.4). The coordinator stores a redemption only while its invite is open by
//! its clock, and drops one that no roster confirmed [`REDEMPTION_HOLD`] after it stored it. So a
//! redemption of an invite that has lapsed since is verified here by every other rule as of the invite's
//! last open second, and the owner is told so, until [`REDEMPTION_HOLD`] after the lapse; one the
//! coordinator still sends after that was not taken while the invite was open, and is refused.
//!
//! **An invite holds its name** until a roster drops it, lapsed or not (section 13.2): `hopak admin revoke
//! <name>` withdraws it, voids its token and any redemption of it, and tombstones its node id. The messages
//! that end an invite unconfirmed say so.
//!
//! The token never reaches a file, a log, `last-signed` or an error: it is held as a `TokenText`, which
//! wipes itself, and the wire message that holds the seed wipes it when dropped. Text the coordinator wrote
//! is printed escaped ([`printable`]), so that it cannot add a line, such as a forged token line, or move
//! the cursor. Without a terminal to ask on, `invite` lets go of the authority key before it waits.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_core::PqSig;
use hopak_proto::token::{self, TokenText};
use hopak_proto::wire::{self, envelope::Msg};
use hopak_proto::{
    CandidateClass, Invite, JoinToken, MAX_ENDPOINTS, Member, MeshId, NodeId, NodeRecord, QuicSpkiCommit,
    Redemption, Roles, Roster, Serial, WallTime, WgPublicKey, chain,
};
use hopak_trust::{Applied, EnrolFingerprint, EnrolRejection, Enrolment, InviteSeed, Signed, TrustState};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::admin::{self, Session};
use crate::args::{ConfirmArgs, InviteArgs, Paths};
use crate::coord::CoordClient;
use crate::roster::{self, Base, NewInvite};
use crate::runner::{Clock, Random, Runner};
use crate::untrusted::printable;

/// How often a wait reads the clock again.
const TICK: Duration = Duration::from_secs(1);
/// How often a session on `admin.sock` pings: the coordinator closes one that sent nothing for three
/// times this (DESIGN.md section 4.6).
const PING_INTERVAL: Duration = Duration::from_secs(55);
/// How long `confirm` collects the coordinator's `Enrol` frames.
pub const COLLECT: Duration = Duration::from_secs(3);
/// What the owner types to confirm.
const YES: &str = "yes";
// How long the coordinator keeps a redemption that no roster has confirmed, from the moment it stored it,
// which is before the invite lapsed (DESIGN.md section 3.4): the agent's constant, which its join deadline
// counts from, so that the command line and the agent cannot disagree; `tests/invite.rs` holds it equal to
// `hopak_coord::REDEMPTION_HOLD`.
pub use hopakd::REDEMPTION_HOLD;
/// How the coordinator host comes to have an endpoint for a token.
const ENDPOINT_FIX: &str = "the coordinator host publishes its local endpoints in its node record within a \
                            minute of becoming the coordinator host (DESIGN.md section 13.2), or a static \
                            endpoint in the roster gives it one; run this again once hopak status on it \
                            shows a record";

/// `hopak admin invite` (DESIGN.md sections 3.3 and 3.4, step 1). It returns once the redemption is shown
/// and, on a terminal, confirmed or not; an error when none arrived before the invite lapsed.
pub async fn invite(
    paths: &Paths,
    args: &InviteArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    // Each step is boxed: the future of the command holds no more than the step it is at. The session holds
    // the verified base, and the signing holds the roster, its message and the token as well.
    let mut session = Box::pin(Session::open(paths, &args.sign, out, runner.clock.clone())).await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    let mesh = session.mesh;
    let name = args.name.as_str();
    let (state, invite) = Box::pin(sign_invite(paths, args, &mut session, &runner.random, out)).await?;
    let not_after = invite.not_after();
    // Only a terminal can answer the question at the end of the wait. Without one, nothing more is signed,
    // and the authority key is let go of now rather than held, unsealed, for as long as the invite is open.
    let session = if runner.console.is_terminal() {
        Some(session)
    } else {
        drop(session);
        None
    };
    writeln!(
        out,
        "waiting for the redemption until {not_after}; hopak join prints the fingerprint to compare"
    )?;
    out.flush()?;
    let (enrolment, late) = Box::pin(wait_for_redemption(paths, &state, &invite, &runner.clock, out)).await?;
    show_redemption(mesh, &invite, &enrolment, late, out)?;
    let Some(mut session) = session else {
        // The fingerprint is not filled in: pasted, it would compare the redemption with itself.
        writeln!(
            out,
            "to confirm: check that the fingerprint above is the one hopak join printed on the new node, \
             then run hopak admin confirm {name} --fingerprint '<the fingerprint hopak join printed>', or \
             hopak admin confirm {name} on a terminal to be asked"
        )?;
        return Ok(());
    };
    if !ask(runner, out)? {
        bail!(
            "not confirmed: nothing was signed; the invite stays open until {not_after}, and hopak admin \
             confirm {name} confirms it later"
        );
    }
    Box::pin(session.reload(paths, &args.sign, &mut *runner.console, out)).await?;
    Box::pin(sign_member(&mut session, paths, &invite, &enrolment, out)).await
}

/// Refuses an invite before anything is made for it: a name that a member, a spoke or an invite holds, and
/// the coordinator role beside a coordinator host. A lapsed invite holds its name too (section 13.2), so the
/// refusal names the command that withdraws it.
fn check_invite(base: &Roster, name: &str, roles: Roles, now: WallTime) -> anyhow::Result<()> {
    if let Some(held) = base.invite_by_name(name) {
        let lapse = if held.is_expired(now) { "lapsed" } else { "lapses" };
        bail!(
            "the name {name:?} is taken by the invite of node {} that {lapse} at {}: hopak admin confirm \
             {name} confirms a redemption of it, and hopak admin revoke {name} withdraws it and frees the \
             name",
            held.node_id(),
            held.not_after()
        );
    }
    if roster::name_taken(base, name) {
        bail!("the name {name:?} is taken");
    }
    if roles.contains(Roles::COORDINATOR)
        && let Some(host) = base.coordinator()
    {
        bail!(
            "{:?} holds the coordinator role, and a roster has one coordinator host (DESIGN.md section 13.2)",
            host.name().as_str()
        );
    }
    Ok(())
}

/// Signs roster n+1 with the invite, hands it to the agent and then the coordinator, and prints the join
/// token once, on a line of its own. The state of roster n+1, which a redemption is verified against, and
/// the invite as it holds it.
async fn sign_invite(
    paths: &Paths,
    args: &InviteArgs,
    session: &mut Session,
    random: &Random,
    out: &mut impl Write,
) -> anyhow::Result<(TrustState, Invite)> {
    let mesh = session.mesh;
    let name = args.name.as_str();
    let now = session.clock.now();
    let roles = args.roles.iter().fold(Roles::NONE, |roles, role| roles | role.0);
    check_invite(session.base.roster(), name, roles, now)?;
    let host = introducer(&session.base)?;
    let node = roster::next_node_id(session.base.roster())?;
    let (v4, v6) = session
        .base
        .roster()
        .address_plan()
        .app(node)
        .context("the new node's addresses")?;
    let seed = new_seed(random)?;
    let not_after = now
        .checked_add_secs(args.expires.secs())
        .context("the expiry is too far")?;
    let pq_sig = agent_pq_sig(paths).await;
    let wg_key = seed
        .wg_key(mesh, node)
        .context("deriving the invite WireGuard key")?
        .public_key();
    let quic_spki_commit = derive_invite_spki_commit(&seed, mesh, node, wg_key, pq_sig)?;
    let mut message = session.base.message()?;
    roster::add_invite(
        &mut message,
        &NewInvite {
            node,
            name,
            credential: seed
                .credential_key(mesh, node)
                .context("deriving the invite credential key")?
                .public_key(),
            wg_key,
            tags: &args.tags,
            roles,
            not_after,
            quic_spki_commit,
        },
    );
    let roster = session.successor(message)?;
    let serial = roster.serial();
    // The token is made and checked before the roster is signed, so that no roster holds an invite whose
    // token could not be made. Once the roster is signed it exists, and the next admin command hands it to
    // the agent if this one could not: an invite whose token was never shown is withdrawn with revoke.
    let text = join_token(mesh, session, &roster, &host, node, &seed, not_after)?;
    drop(seed);
    let signed = session.sign_and_record(&roster, out).await?;
    let withdraw = || {
        format!(
            "roster {serial} lists the invite {name:?}, whose token was not shown: once the local agent \
             holds roster {serial}, hopak admin revoke {name} withdraws it and frees the name"
        )
    };
    session
        .hand_signed(&signed, serial, out)
        .await
        .with_context(withdraw)?;
    session.finish(paths, &signed, serial, out).await?;

    writeln!(
        out,
        "\ninvite {name:?}: node {node}, {v4} and {v6}, lapses at {not_after} (in {} min)",
        args.expires.secs() / 60
    )?;
    writeln!(
        out,
        "join token, shown once: give it to sudo hopak join on the new node through a channel you trust"
    )?;
    writeln!(out, "{}", text.expose_str())?;
    out.flush()?;
    drop(text);

    let state = state_after(session.base.state(), signed)?;
    let invite = state
        .invite(node)
        .cloned()
        .context("the signed roster lists no invite")?;
    Ok((state, invite))
}

/// Signs a join invite into the roster and returns `(node_id, serial, token_text, not_after)` without
/// blocking for the newcomer's redemption (used by `hopak web`).
pub(crate) async fn sign_invite_for_web(
    paths: &Paths,
    args: &InviteArgs,
    session: &mut Session,
    out: &mut impl Write,
) -> anyhow::Result<(NodeId, Serial, String, WallTime)> {
    let mesh = session.mesh;
    let name = args.name.as_str();
    let now = session.clock.now();
    let roles = args.roles.iter().fold(Roles::NONE, |roles, role| roles | role.0);
    check_invite(session.base.roster(), name, roles, now)?;
    let host = introducer(&session.base)?;
    let node = roster::next_node_id(session.base.roster())?;
    let seed = new_seed(&Random::system())?;
    let not_after = now
        .checked_add_secs(args.expires.secs())
        .context("the expiry is too far")?;
    let pq_sig = agent_pq_sig(paths).await;
    let wg_key = seed
        .wg_key(mesh, node)
        .context("deriving the invite WireGuard key")?
        .public_key();
    let quic_spki_commit = derive_invite_spki_commit(&seed, mesh, node, wg_key, pq_sig)?;
    let mut message = session.base.message()?;
    roster::add_invite(
        &mut message,
        &NewInvite {
            node,
            name,
            credential: seed
                .credential_key(mesh, node)
                .context("deriving the invite credential key")?
                .public_key(),
            wg_key,
            tags: &args.tags,
            roles,
            not_after,
            quic_spki_commit,
        },
    );
    let roster = session.successor(message)?;
    let serial = roster.serial();
    let text = join_token(mesh, session, &roster, &host, node, &seed, not_after)?;
    drop(seed);
    let signed = session.sign_and_record(&roster, out).await?;
    session.hand_signed(&signed, serial, out).await?;
    session.finish(paths, &signed, serial, out).await?;
    let token_str = text.expose_str().to_owned();
    Ok((node, serial, token_str, not_after))
}

/// Lists all valid unconfirmed redemptions currently held by the coordinator for open or lapsed invites.
pub(crate) async fn pending_redemptions_for_web(
    paths: &Paths,
    base: &crate::roster::Base,
    now: WallTime,
) -> anyhow::Result<Vec<(String, NodeId, String, u64, bool)>> {
    let state = base.state();
    let mesh = state.mesh_id();
    let invites: Vec<Invite> = base.roster().invites().to_vec();
    if invites.is_empty() {
        return Ok(Vec::new());
    }
    let mut watch = Watch::open(paths, mesh)
        .await
        .context("the coordinator, which holds the redemptions, is not reachable")?;
    let deadline = Instant::now() + COLLECT;
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(enrol) = watch
        .next_enrol(deadline.saturating_duration_since(Instant::now()))
        .await?
    {
        for inv in &invites {
            if seen.contains(&inv.node_id()) {
                continue;
            }
            if let Pushed::Valid { enrolment, late } = judge(state, enrol.clone(), inv, now) {
                let identity_key = enrolment.redemption().object().identity_key();
                let fp = hopak_trust::EnrolFingerprint::of(mesh, inv.node_id(), &identity_key).to_string();
                seen.insert(inv.node_id());
                out.push((
                    inv.name().as_str().to_owned(),
                    inv.node_id(),
                    fp,
                    inv.not_after().as_secs(),
                    late,
                ));
                break;
            }
        }
    }
    Ok(out)
}

/// Confirms a pending redemption using an already-opened [`Session`] and an explicit fingerprint match.
pub(crate) async fn confirm_for_web(
    paths: &Paths,
    name: &str,
    fingerprint_given: &str,
    session: &mut Session,
    out: &mut impl Write,
) -> anyhow::Result<Serial> {
    let given = compact_given(fingerprint_given)?;
    let mesh = session.mesh;
    let invite = session
        .base
        .roster()
        .invite_by_name(name)
        .cloned()
        .with_context(|| format!("no open invite named {name:?}"))?;
    let pushed = collect(paths, session.base.state(), &invite, &session.clock)
        .await?
        .with_context(|| format!("no redemption for {name:?} yet"))?;
    let (enrolment, late) = match pushed {
        Pushed::Valid { enrolment, late } => (*enrolment, late),
        Pushed::Refused(rejection) => bail!(
            "the coordinator holds a redemption of {name} that does not verify: {}",
            printable(&chain(&rejection).to_string())
        ),
        Pushed::Other => bail!("no redemption for {name:?} yet"),
    };
    let fp = show_redemption(mesh, &invite, &enrolment, late, out)?;
    if given != compact(fp) {
        bail!("the fingerprint given does not match the redemption's ({fp}); nothing was signed");
    }
    let next_serial = session
        .base
        .roster()
        .serial()
        .next()
        .context("roster serial overflow")?;
    sign_member(session, paths, &invite, &enrolment, out).await?;
    Ok(next_serial)
}

/// `hopak admin confirm` (DESIGN.md section 3.4, step 4). An error when the base lists no invite of that
/// name and no member, when the coordinator holds no redemption for it, or when the fingerprint does not
/// match: nothing is signed then.
pub async fn confirm(
    paths: &Paths,
    args: &ConfirmArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    // A malformed fingerprint is refused before the passphrase is asked for.
    let given = args.fingerprint.as_deref().map(compact_given).transpose()?;
    let mut session = Session::open(paths, &args.sign, out, runner.clock.clone()).await?;
    let mesh = session.mesh;
    let Some(invite) = session.base.roster().invite_by_name(&args.name).cloned() else {
        return member_already(paths, &session, &args.name, given.as_deref(), out).await;
    };
    // Checked once the command knows that it may sign: a member needs no confirmation, whoever else is.
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    let name = invite.name().as_str();
    let found = collect(paths, session.base.state(), &invite, &session.clock).await?;
    let Some(pushed) = found else {
        let now = session.clock.now();
        if invite.is_expired(now) {
            bail!(
                "no redemption for {name} yet, and the invite lapsed at {}: it can no longer be redeemed; \
                 hopak admin revoke {name} withdraws it and frees the name for a new invite",
                invite.not_after()
            );
        }
        bail!(
            "no redemption for {name} yet: run this again once hopak join on the new node printed its \
             fingerprint"
        );
    };
    let (enrolment, late) = match pushed {
        Pushed::Valid { enrolment, late } => (*enrolment, late),
        Pushed::Refused(EnrolRejection::InviteLapsed { not_after, .. }) => bail!(
            "the invite lapsed at {not_after}, {} hours or more ago, when the coordinator dropped every \
             redemption of it that no roster confirmed: the one it sends now was not taken while the \
             invite was open; nothing was signed; hopak admin revoke {name} withdraws the invite and frees \
             the name",
            REDEMPTION_HOLD.as_secs() / 3600
        ),
        Pushed::Refused(rejection) => bail!(
            "the coordinator holds a redemption of {name} that does not verify here: {}; nothing was signed",
            printable(&chain(&rejection).to_string())
        ),
        Pushed::Other => bail!("no redemption for {name} yet"),
    };
    let fingerprint = show_redemption(mesh, &invite, &enrolment, late, out)?;
    match given {
        Some(given) => {
            if given != compact(fingerprint) {
                bail!(
                    "the fingerprint given is not the redemption's ({fingerprint}): nothing was signed; if \
                     hopak join printed the one given, someone else redeemed the token"
                );
            }
        }
        None if runner.console.is_terminal() => {
            if !ask(runner, out)? {
                bail!("not confirmed: nothing was signed");
            }
        }
        None => bail!(
            "standard input is no terminal to ask on: pass --fingerprint with the fingerprint hopak join \
             printed on the new node; nothing was signed"
        ),
    }
    sign_member(&mut session, paths, &invite, &enrolment, out).await
}

/// `confirm` for a name the base lists as a member and not as an invite: nothing to sign. It says whether
/// the coordinator still holds the member's redemption, and why: as confirmed, waiting for a first record
/// the record rules refuse (`HeldRedemption::is_confirmed`, decision-log row 107), or as unconfirmed,
/// because it does not hold the roster that lists the member yet. It refuses a `--fingerprint` that is not
/// the member's.
async fn member_already(
    paths: &Paths,
    session: &Session,
    name: &str,
    given: Option<&str>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let Some(member) = session.base.roster().member_by_name(name) else {
        bail!("there is no invite {name:?}: the roster lists no invite and no member of that name");
    };
    let node = member.node_id();
    let fingerprint = EnrolFingerprint::of(session.mesh, node, &member.identity_key());
    writeln!(
        out,
        "{name:?} is a member already (node {node}, enrolment fingerprint {fingerprint}): there is nothing \
         to sign"
    )?;
    let serial = session.base.roster().serial();
    match held_redemption(paths, session.mesh, member, serial).await {
        Ok(MemberRedemption::Gone) => {}
        Ok(MemberRedemption::WaitsForRecord) => writeln!(
            out,
            "coordinator: it holds the redemption of {name:?} as confirmed and waits for its first record, \
             which the record rules refuse for now; it tries the record again with every roster and record \
             (DESIGN.md section 3.4, decision-log row 107)"
        )?,
        Ok(MemberRedemption::Behind { held }) => writeln!(
            out,
            "coordinator: it holds roster {}, older than roster {serial} that lists {name:?} as a member: it \
             is behind or withholding (DESIGN.md section 4.6), and holds the redemption as unconfirmed \
             until it takes that roster, which the local agent sends it",
            held.map_or_else(|| "-".to_owned(), |held| held.to_string())
        )?,
        Err(error) => writeln!(
            out,
            "coordinator: not asked whether it holds the redemption of {name:?}: {}",
            printable(&format!("{error:#}"))
        )?,
    }
    if let Some(given) = given
        && given != compact(fingerprint)
    {
        bail!("the member's fingerprint is {fingerprint}, not the one given");
    }
    Ok(())
}

/// What the coordinator holds of a member's redemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberRedemption {
    /// Nothing: it confirmed the redemption and stored the record, or never held it.
    Gone,
    /// The redemption, confirmed by the roster it holds, whose first record the record rules refuse
    /// (decision-log row 107).
    WaitsForRecord,
    /// The redemption, unconfirmed: it holds no roster as new as the one that lists the member. `held` is
    /// the serial its `Hello` named.
    Behind {
        /// The serial of the roster it holds, if its `Hello` said.
        held: Option<u64>,
    },
}

/// What the coordinator holds of `member`'s redemption, from what it pushes within [`COLLECT`]: an `Enrol`
/// whose first record `member` signed for its node. The record is picked by the key id of its envelope
/// and verified under the member's identity key before its node is read. Such a redemption is confirmed at
/// the coordinator only when the roster it holds is at least `listed`, the roster in force here, which lists
/// the member; a coordinator behind that roster holds it as unconfirmed, and the wire does not say which.
async fn held_redemption(
    paths: &Paths,
    mesh: MeshId,
    member: &Member,
    listed: Serial,
) -> anyhow::Result<MemberRedemption> {
    let identity = member.identity_key();
    let mut watch = Watch::open(paths, mesh).await?;
    let deadline = Instant::now() + COLLECT;
    while let Some(enrol) = watch
        .next_enrol(deadline.saturating_duration_since(Instant::now()))
        .await?
    {
        let Some(Ok(record)) = enrol.record.map(Signed::<NodeRecord>::from_wire) else {
            continue;
        };
        if record.key_id() != identity.key_id() {
            continue;
        }
        if let Ok(record) = record.verify(mesh, identity.clone())
            && record.object().node_id() == member.node_id()
        {
            return Ok(match watch.held {
                Some(held) if held >= listed.get() => MemberRedemption::WaitsForRecord,
                held => MemberRedemption::Behind { held },
            });
        }
    }
    Ok(MemberRedemption::Gone)
}

/// The coordinator host as a join token names it: introducer and coordinator in shape 1 (DESIGN.md section
/// 3.3).
#[derive(Debug)]
struct Host {
    node: NodeId,
    wg_key: WgPublicKey,
    endpoints: Vec<wire::token::Endpoint>,
    quic_spki_commit: Option<QuicSpkiCommit>,
}

/// The member with the coordinator role, its WireGuard key from its record in force, and its endpoints: the
/// roster's static endpoints (class static), then its record's local endpoints (class local), at most
/// [`MAX_ENDPOINTS`]. Refused when it has no record or no endpoint at all, before anything is signed.
fn introducer(base: &Base) -> anyhow::Result<Host> {
    let member = base
        .roster()
        .coordinator()
        .context("the roster names no coordinator host for the new node to enrol with")?;
    let node = member.node_id();
    let name = member.name().as_str();
    let record = base.state().record(node).with_context(|| {
        format!(
            "the coordinator host {name:?} (node {node}) has no node record, so the token could name neither \
             its key nor its endpoints; {ENDPOINT_FIX}"
        )
    })?;
    let statics = member
        .static_endpoints()
        .iter()
        .map(|endpoint| wire::token::Endpoint {
            class: CandidateClass::Static.into(),
            endpoint: endpoint.to_string(),
        });
    let locals = record
        .object()
        .local_endpoints()
        .iter()
        .map(|endpoint| wire::token::Endpoint {
            class: CandidateClass::Local.into(),
            endpoint: endpoint.to_string(),
        });
    let endpoints: Vec<_> = statics.chain(locals).take(MAX_ENDPOINTS).collect();
    if endpoints.is_empty() {
        bail!(
            "the coordinator host {name:?} (node {node}) has neither a static endpoint nor a local endpoint \
             in its record, so the new node could not reach it; {ENDPOINT_FIX}"
        );
    }
    Ok(Host {
        node,
        wg_key: record.object().wg_key(),
        endpoints,
        quic_spki_commit: record.object().quic_spki_commit(),
    })
}

/// Reads the local agent's configured QUIC `ML-DSA` signature algorithm so the invite's bootstrap SPKI
/// commitment matches the mesh's `SelfIssued` certificate parameters; defaults to [`PqSig::MlDsa87`].
pub(crate) async fn agent_pq_sig(paths: &Paths) -> PqSig {
    let Ok(status) = crate::status::fetch(&paths.agent_socket).await else {
        return PqSig::MlDsa87;
    };
    match status
        .get("tunnel")
        .and_then(|t| t.get("pq_sig"))
        .and_then(serde_json::Value::as_str)
    {
        Some("mldsa65") => PqSig::MlDsa65,
        _ => PqSig::MlDsa87,
    }
}

/// Derives the deterministic 32-byte `QuicSpkiCommit` for an invite's bootstrap PQC QUIC certificate from
/// `seed`, `mesh`, `node`, `wg_key`, and `pq_sig` (DESIGN.md section 10.4).
#[cfg(feature = "backend-quinn")]
fn derive_invite_spki_commit(
    seed: &InviteSeed,
    mesh: MeshId,
    node: NodeId,
    wg_key: WgPublicKey,
    pq_sig: PqSig,
) -> anyhow::Result<Option<QuicSpkiCommit>> {
    let invite_quic = seed
        .quic_identity_seed(mesh, node)
        .context("deriving the invite QUIC identity seed")?;
    let quic_seed = hopak_quinn::QuicIdentitySeed::from_bytes(invite_quic.expose_bytes());
    let spki = hopak_quinn::derive_participant_spki_from_seed(&quic_seed, wg_key, pq_sig)
        .context("deriving the invite QUIC SPKI commitment")?;
    Ok(Some(QuicSpkiCommit::from(hopak_quinn::QuicSpkiCommit::compute(
        &spki,
    ))))
}

#[cfg(not(feature = "backend-quinn"))]
fn derive_invite_spki_commit(
    _seed: &InviteSeed,
    _mesh: MeshId,
    _node: NodeId,
    _wg_key: WgPublicKey,
    _pq_sig: PqSig,
) -> anyhow::Result<Option<QuicSpkiCommit>> {
    Ok(None)
}

/// A new invite seed from `random`, the runner's source.
fn new_seed(random: &Random) -> anyhow::Result<InviteSeed> {
    let mut bytes = [0_u8; InviteSeed::LEN];
    random.fill(&mut bytes, "the invite seed")?;
    let seed = InviteSeed::from_bytes(&bytes);
    bytes.zeroize();
    Ok(seed)
}

/// The join token of the invite of node `node` in `roster`, which is not signed yet (DESIGN.md section
/// 3.3), checked by the rules of section 13.2 and written in its text form.
fn join_token(
    mesh: MeshId,
    session: &Session,
    roster: &Roster,
    host: &Host,
    node: NodeId,
    seed: &InviteSeed,
    not_after: WallTime,
) -> anyhow::Result<TokenText> {
    let (authority_pub, authority_pub_sha384) =
        hopak_proto::TokenAuthority::encode_key_fields(session.authority.public_key());
    let message = wire::Token {
        mesh_id: mesh.into(),
        authority_pub,
        roster_serial: roster.serial().get(),
        roster_hash: hopak_trust::roster_hash(roster).into(),
        introducer: Some(wire::token::Introducer {
            node_id: host.node.into(),
            wg_pub: host.wg_key.into(),
            endpoints: host.endpoints.clone(),
            quic_spki_commit: host
                .quic_spki_commit
                .map_or_else(Vec::new, |commit| commit.as_bytes().to_vec()),
        }),
        coordinator: Some(wire::token::Coordinator {
            node_id: host.node.into(),
            wg_pub: host.wg_key.into(),
        }),
        node_id: node.into(),
        // Wiped with the message.
        invite_seed: seed.expose_bytes().to_vec(),
        not_after: not_after.as_secs(),
        dial_out: false,
        authority_pub_sha384,
    };
    drop(JoinToken::try_from(&message).context("the join token breaks a rule; nothing was signed")?);
    token::encode(&message).context("the join token cannot be written; nothing was signed")
}

/// The state of `base` with the roster just signed applied to it: what a redemption of its invite is
/// verified against.
fn state_after(base: &TrustState, signed: wire::Signed) -> anyhow::Result<TrustState> {
    let mut state = base.clone();
    let roster = Signed::<Roster>::from_wire(signed).context("the roster just signed")?;
    match state.apply_roster(roster) {
        Ok(Applied::Changed(_)) => Ok(state),
        Ok(Applied::Unchanged) => bail!("the roster just signed changed nothing in the base"),
        Err(rejection) => bail!("the roster just signed is refused: {}", chain(&rejection)),
    }
}

/// What an `Enrol` the coordinator pushed is to the invite at hand.
#[derive(Debug)]
enum Pushed {
    /// The redemption of another invite.
    Other,
    /// This invite's, verified. `late`: the invite has lapsed, and the redemption was verified by every
    /// other rule as of the invite's last open second (see the module documentation).
    Valid {
        /// The redemption and the first record.
        enrolment: Box<Enrolment>,
        /// Whether the invite had lapsed at the time of verification.
        late: bool,
    },
    /// This invite's, refused by the rules of `hopak-trust`.
    Refused(EnrolRejection),
}

/// Judges an `Enrol` against `invite` in `state` at `now`. It is the invite's when the redemption's envelope
/// names the invite's credential key; nothing in it is read before that, and nothing before it verifies.
/// A redemption of a lapsed invite is verified as of the invite's last open second until
/// [`REDEMPTION_HOLD`] after the lapse, when the coordinator has dropped every redemption it took in time
/// and did not see confirmed; after that the lapse refuses it.
fn judge(state: &TrustState, enrol: wire::Enrol, invite: &Invite, now: WallTime) -> Pushed {
    let (Some(redemption), Some(record)) = (enrol.redemption, enrol.record) else {
        return Pushed::Other;
    };
    let Ok(typed) = Signed::<Redemption>::from_wire(redemption.clone()) else {
        return Pushed::Other;
    };
    if typed.key_id() != invite.cred_key().key_id() {
        return Pushed::Other;
    }
    let node = invite.node_id();
    let verify = |redemption: wire::Signed, record: wire::Signed, at: WallTime| {
        let redemption = Signed::<Redemption>::from_wire(redemption)
            .map_err(|source| EnrolRejection::NotVerified { source })?;
        let record = Signed::<NodeRecord>::from_wire(record)
            .map_err(|source| EnrolRejection::Record { node, source })?;
        state.verify_enrolment(redemption, record, at)
    };
    match verify(redemption.clone(), record.clone(), now) {
        Ok(enrolment) => Pushed::Valid {
            enrolment: Box::new(enrolment),
            late: false,
        },
        Err(lapsed @ EnrolRejection::InviteLapsed { .. }) => {
            let held_until = invite
                .not_after()
                .as_secs()
                .saturating_add(REDEMPTION_HOLD.as_secs());
            if now.as_secs() >= held_until {
                return Pushed::Refused(lapsed);
            }
            let last_open = WallTime::from(invite.not_after().as_secs().saturating_sub(1));
            match verify(redemption, record, last_open) {
                Ok(enrolment) => Pushed::Valid {
                    enrolment: Box::new(enrolment),
                    late: true,
                },
                Err(rejection) => Pushed::Refused(rejection),
            }
        }
        Err(rejection) => Pushed::Refused(rejection),
    }
}

/// A session on `admin.sock` after a `Hello`: what the coordinator pushes, read until an `Enrol` comes
/// (decision-log row 106). It pings, so that the coordinator does not close it as idle.
#[derive(Debug)]
struct Watch {
    coord: CoordClient,
    pinged: Instant,
    /// The serial of the roster the coordinator holds, as its `Hello` named it; it answers before it sends
    /// any `Enrol`.
    held: Option<u64>,
}

impl Watch {
    /// Connects and sends the `Hello` that subscribes. Empty heads: the coordinator sends its state, which
    /// is read past, and then every redemption it holds.
    async fn open(paths: &Paths, mesh: MeshId) -> anyhow::Result<Self> {
        let mut coord = CoordClient::connect(&paths.coord_socket).await?;
        coord
            .send(Msg::Hello(wire::Hello {
                cap: hopakd::record::CAP,
                mesh_id: mesh.into(),
                node_id: 0,
                heads: None,
                nonce_c: Vec::new(),
            }))
            .await?;
        Ok(Self {
            coord,
            pinged: Instant::now(),
            held: None,
        })
    }

    /// The next `Enrol` within `within`, or `None`. A `Notice` ends the session with its text as the error.
    async fn next_enrol(&mut self, within: Duration) -> anyhow::Result<Option<wire::Enrol>> {
        let deadline = Instant::now() + within;
        loop {
            let ping_at = self.pinged + PING_INTERVAL;
            if Instant::now() >= ping_at {
                self.coord.send(Msg::Ping(wire::Ping {})).await?;
                self.pinged = Instant::now();
                continue;
            }
            let Ok(received) = tokio::time::timeout_at(deadline.min(ping_at), self.coord.receive()).await
            else {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                continue;
            };
            match received? {
                Msg::Enrol(enrol) => return Ok(Some(enrol)),
                Msg::Notice(notice) => bail!("the coordinator sent a notice: {}", printable(&notice.text)),
                Msg::Hello(hello) => self.held = hello.heads.map(|heads| heads.roster_serial),
                // Its `Update` frames and its `Pong`s say nothing about redemptions, and the rest is not
                // sent to a client of this socket.
                Msg::Challenge(_)
                | Msg::Auth(_)
                | Msg::Update(_)
                | Msg::PublishRecord(_)
                | Msg::SubmitRoster(_)
                | Msg::SubmitCrl(_)
                | Msg::Ack(_)
                | Msg::Conflict(_)
                | Msg::Ping(_)
                | Msg::Pong(_)
                | Msg::Init(_)
                | Msg::ControlListener(_) => {}
            }
        }
    }
}

/// Waits for the redemption of `invite` until it lapses by `clock`, connecting to `admin.sock` again when
/// the session ends. Each problem is reported once, when it changes.
async fn wait_for_redemption(
    paths: &Paths,
    state: &TrustState,
    invite: &Invite,
    clock: &Clock,
    out: &mut impl Write,
) -> anyhow::Result<(Enrolment, bool)> {
    let mut watch: Option<Watch> = None;
    let mut problem: Option<String> = None;
    let mut refused_shown = false;
    loop {
        if invite.is_expired(clock.now()) {
            let name = invite.name().as_str();
            bail!(
                "no redemption of invite {name:?} (node {}) arrived before it lapsed at {}: nothing was \
                 confirmed; hopak admin revoke {name} withdraws the invite and frees the name for a new one",
                invite.node_id(),
                invite.not_after()
            );
        }
        let Some(open) = watch.as_mut() else {
            match Watch::open(paths, state.mesh_id()).await {
                Ok(opened) => {
                    watch = Some(opened);
                    if problem.take().is_some() {
                        writeln!(out, "coordinator: reachable again; waiting")?;
                    }
                }
                Err(error) => {
                    note(&mut problem, format!("{error:#}"), out)?;
                    tokio::time::sleep(TICK).await;
                }
            }
            continue;
        };
        match open.next_enrol(TICK).await {
            Ok(None) => {}
            Ok(Some(enrol)) => match judge(state, enrol, invite, clock.now()) {
                Pushed::Other => {}
                Pushed::Valid { enrolment, late } => return Ok((*enrolment, late)),
                Pushed::Refused(rejection) => {
                    if !refused_shown {
                        writeln!(
                            out,
                            "coordinator: it holds a redemption of this invite that does not verify \
                             here: {}",
                            printable(&chain(&rejection).to_string())
                        )?;
                        out.flush()?;
                        refused_shown = true;
                    }
                }
            },
            Err(error) => {
                watch = None;
                note(&mut problem, format!("{error:#}"), out)?;
                tokio::time::sleep(TICK).await;
            }
        }
    }
}

/// Reports a problem of the wait on `admin.sock` once, when it is new.
fn note(problem: &mut Option<String>, text: String, out: &mut impl Write) -> anyhow::Result<()> {
    if problem.as_deref() != Some(text.as_str()) {
        writeln!(
            out,
            "coordinator: cannot wait on it now ({}); trying again",
            printable(&text)
        )?;
        out.flush()?;
        *problem = Some(text);
    }
    Ok(())
}

/// Collects what the coordinator pushes on `admin.sock` for [`COLLECT`], until the `Enrol` of `invite`
/// comes, and judges it at `clock`'s now.
async fn collect(
    paths: &Paths,
    state: &TrustState,
    invite: &Invite,
    clock: &Clock,
) -> anyhow::Result<Option<Pushed>> {
    let mut watch = Watch::open(paths, state.mesh_id())
        .await
        .context("the coordinator, which holds the redemptions, is not reachable")?;
    let deadline = Instant::now() + COLLECT;
    while let Some(enrol) = watch
        .next_enrol(deadline.saturating_duration_since(Instant::now()))
        .await?
    {
        match judge(state, enrol, invite, clock.now()) {
            Pushed::Other => {}
            pushed @ (Pushed::Valid { .. } | Pushed::Refused(_)) => return Ok(Some(pushed)),
        }
    }
    Ok(None)
}

/// Shows a verified redemption: who redeemed which invite, and the enrolment fingerprint to compare.
fn show_redemption(
    mesh: MeshId,
    invite: &Invite,
    enrolment: &Enrolment,
    late: bool,
    out: &mut impl Write,
) -> anyhow::Result<EnrolFingerprint> {
    let identity = enrolment.redemption().object().identity_key();
    let node = invite.node_id();
    let fingerprint = EnrolFingerprint::of(mesh, node, &identity);
    writeln!(
        out,
        "redemption: invite {:?} (node {node}) was redeemed with identity key {identity}",
        invite.name().as_str()
    )?;
    if late {
        writeln!(
            out,
            "  the invite lapsed at {}; the coordinator took this redemption while it was open, and a \
             redemption verified in time stays good until it is confirmed (DESIGN.md section 3.4)",
            invite.not_after()
        )?;
    }
    writeln!(out, "enrolment fingerprint: {fingerprint}")?;
    out.flush()?;
    Ok(fingerprint)
}

/// Asks on the terminal whether the fingerprint shown matches the one `hopak join` printed.
fn ask(runner: &mut Runner<'_>, out: &mut impl Write) -> anyhow::Result<bool> {
    write!(
        out,
        "is it the fingerprint hopak join printed on the new node? type {YES} to confirm: "
    )?;
    out.flush()?;
    let answer = runner.console.read_answer().context("reading the answer")?;
    Ok(answer == YES)
}

/// A fingerprint as the owner gave it, without its spaces and in upper case, if it is one: 26 characters
/// of the base32 alphabet.
fn compact_given(text: &str) -> anyhow::Result<String> {
    let compact: String = text
        .chars()
        .filter(|c| *c != ' ')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let base32 = |c: char| c.is_ascii_uppercase() || ('2'..='7').contains(&c);
    if compact.chars().count() != 26 || !compact.chars().all(base32) {
        bail!(
            "{text:?} is no enrolment fingerprint: 26 characters of A to Z and 2 to 7, as hopak join prints \
             it, with or without its spaces"
        );
    }
    Ok(compact)
}

/// A fingerprint without its spaces.
fn compact(fingerprint: EnrolFingerprint) -> String {
    fingerprint.to_string().replace(' ', "")
}

/// Signs roster n+2 (DESIGN.md section 3.4, step 4), as `confirm` does and `invite` does on a yes: the
/// invite of the redemption replaced by a `Member` entry with the identity key it presents, handed to the
/// agent first, then to the coordinator, each step reported.
async fn sign_member(
    session: &mut Session,
    paths: &Paths,
    invite: &Invite,
    enrolment: &Enrolment,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let node = invite.node_id();
    let redemption = enrolment.redemption();
    let identity = redemption.object().identity_key();
    // The base, which may have been read again since, still lists the invite with the key that signed the
    // redemption.
    let listed = session
        .base
        .roster()
        .invite(node)
        .is_some_and(|held| held.cred_key() == redemption.signer());
    if !listed {
        bail!(
            "the roster no longer lists the invite {:?} that this redemption redeems: it was confirmed or \
             withdrawn meanwhile; nothing was signed",
            invite.name().as_str()
        );
    }
    let mut message = session.base.message()?;
    let name = roster::confirm_invite(&mut message, node, &identity)?;
    let roster = session.successor(message)?;
    let signed = session.sign_roster(&roster, out).await?;
    writeln!(
        out,
        "confirmed: {name:?} is member {node}, identity key {identity}"
    )?;
    session.finish(paths, &signed, roster.serial(), out).await?;
    let (v4, v6) = roster
        .address_plan()
        .app(node)
        .context("the member's addresses")?;
    writeln!(out, "\nmember {name:?}: node {node}, {v4} and {v6}")?;
    admin::print_reach(&roster, node, out)?;
    writeln!(
        out,
        "the new node takes its mesh key and connects as a member about 10 s from now (DESIGN.md section 3.4)"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use hopak_proto::signed::encode_payload;
    use hopak_trust::{AuthoritySecretKey, IdentitySecretKey, WgSecretKey};

    use super::*;

    const T0: u64 = 1_800_000_000;

    fn mesh() -> MeshId {
        MeshId::from_bytes([0x4D; 32])
    }

    #[test]
    fn an_invite_seed_is_drawn_from_the_runners_source() {
        let node = NodeId::new(2).unwrap();
        let key = |seed: InviteSeed| seed.wg_key(mesh(), node).unwrap().public_key();
        let given = Random::from_fn(|bytes| bytes.fill(0x5E));
        let expect = key(InviteSeed::from_bytes(&[0x5E; InviteSeed::LEN]));
        assert_eq!(key(new_seed(&given).unwrap()), expect);
        assert_eq!(key(new_seed(&given).unwrap()), expect);
        // The system's source gives a new seed every time.
        assert_ne!(
            key(new_seed(&Random::system()).unwrap()),
            key(new_seed(&Random::system()).unwrap())
        );
    }

    /// A base whose hub has the static endpoints `statics` in roster 1 and the local endpoints `locals` in
    /// its record, if `locals` is given.
    fn base(statics: &[&str], locals: Option<&[&str]>) -> Base {
        let authority = AuthoritySecretKey::from_bytes(&[0xA0; 32]);
        let identity = IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let spoke_endpoint = "home.example.net:51820".parse().unwrap();
        let mut message = roster::init_roster(
            mesh(),
            &authority.public_key(),
            "100.80.7.0/24".parse().unwrap(),
            "hub",
            &identity.public_key(),
            &spoke_endpoint,
            WallTime::from(T0),
        );
        message.members[0].static_endpoints = statics.iter().map(|text| (*text).to_owned()).collect();
        let roster = Roster::from_payload(encode_payload(&message).unwrap()).unwrap();
        let records = locals.map(|locals| {
            let record = wire::NodeRecord {
                mesh_id: mesh().into(),
                node_id: 1,
                seq: T0,
                wg_pub: WgSecretKey::from_bytes(&[0xC1; 32]).public_key().into(),
                wg_port: 51_821,
                cap: 1,
                local_endpoints: locals.iter().map(|text| (*text).to_owned()).collect(),
                issued_at: T0,
                not_after: T0 + 86_400,
                ..wire::NodeRecord::default()
            };
            let record = NodeRecord::from_payload(encode_payload(&record).unwrap()).unwrap();
            identity.sign(&record).into_wire()
        });
        let update = wire::Update {
            roster_path: vec![authority.sign(&roster).into_wire()],
            records: records.into_iter().collect(),
            ..wire::Update::default()
        };
        Base::verify(mesh(), authority.public_key(), update).unwrap()
    }

    #[test]
    fn the_introducer_lists_static_then_local_endpoints_at_most_eight_and_needs_one() {
        let locals: Vec<String> = (1..=7).map(|host| format!("192.0.2.{host}:51821")).collect();
        let locals: Vec<&str> = locals.iter().map(String::as_str).collect();
        let host = introducer(&base(
            &["hub.example.net:51821", "198.51.100.7:51821"],
            Some(&locals),
        ))
        .unwrap();
        let shown: Vec<(u32, &str)> = host
            .endpoints
            .iter()
            .map(|endpoint| (endpoint.class, endpoint.endpoint.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                (2, "hub.example.net:51821"),
                (2, "198.51.100.7:51821"),
                (1, "192.0.2.1:51821"),
                (1, "192.0.2.2:51821"),
                (1, "192.0.2.3:51821"),
                (1, "192.0.2.4:51821"),
                (1, "192.0.2.5:51821"),
                (1, "192.0.2.6:51821"),
            ],
            "static first, then local, cut at eight"
        );
        assert_eq!(u16::from(host.node), 1);
        assert_eq!(host.wg_key, WgSecretKey::from_bytes(&[0xC1; 32]).public_key());

        // A static endpoint alone will do; neither a record without endpoints nor no record at all will.
        let _ok = introducer(&base(&["hub.example.net:51821"], Some(&[]))).unwrap();
        let err = introducer(&base(&[], Some(&[]))).unwrap_err();
        assert!(
            err.to_string()
                .contains("neither a static endpoint nor a local endpoint"),
            "{err:#}"
        );
        let err = introducer(&base(&["hub.example.net:51821"], None)).unwrap_err();
        assert!(err.to_string().contains("has no node record"), "{err:#}");
    }

    #[test]
    fn a_fingerprint_is_compared_without_its_spaces_in_any_case() {
        let fingerprint = EnrolFingerprint::of(
            MeshId::from_bytes([0x4D; 32]),
            NodeId::MIN,
            &hopak_trust::IdentitySecretKey::from_bytes(&[0x0B; 32]).public_key(),
        );
        let shown = fingerprint.to_string();
        assert_eq!(compact_given(&shown).unwrap(), compact(fingerprint));
        assert_eq!(
            compact_given(&shown.to_lowercase()).unwrap(),
            compact(fingerprint)
        );
        assert_eq!(
            compact_given(&compact(fingerprint)).unwrap(),
            compact(fingerprint)
        );
        for bad in [
            "",
            "ABCD",
            &format!("{shown}A"),
            &shown.replace('A', "1"),
            "ABCD-EFGH",
        ] {
            assert!(compact_given(bad).is_err(), "{bad:?}");
        }
    }
}
