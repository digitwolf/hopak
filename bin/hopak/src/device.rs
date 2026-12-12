//! `hopak device prepare` (DESIGN.md section 9.1, shape 2; decision-log rows 160 to 163): a device of a
//! gateway that holds no authority key.
//!
//! 1. On the gateway, without the authority key, the command makes the device's preshared key, and its key
//!    pair unless `--pubkey` gives the app's public key, from the [`Runner`]'s random source. It hands the
//!    preshared key and the public key to the local agent, which holds the preshared key in memory and
//!    answers with the commitment bound to the public key ([`hopak_trust::Psk::commit_to_key`]).
//! 2. It prints the one command line the owner runs on the computer with the authority key:
//!    `sudo hopak admin device add NAME --gateway ME --pubkey K --psk-commit C`, with `--exit --dns …` when
//!    asked for, and waits, looking at the agent every second.
//! 3. Once the agent holds a verified roster entry of this gateway with that key and commitment, it keeps
//!    the preshared key as that spoke's and installs it; the command prints the configuration and its QR
//!    code, with a second one for `--lan-endpoint`, and returns, which wipes both keys.
//!
//! An interrupt (`SIGINT`, `SIGTERM` or `SIGHUP`, as when the ssh session to the gateway drops) cancels the
//! device at the agent first, which wipes its preshared key, and only then returns; a command killed
//! outright stops looking, and the agent lets the key go when its lease runs out ([`hopakd::PREPARE_LEASE`]).
//! The private key lives in this process alone, which no core dump takes (`runner::no_core_dumps`), and is
//! never written anywhere. The preshared key leaves this computer only in the configuration.
//!
//! What the configuration needs besides the keys comes from the local agent's signed state, which that agent
//! verified; the command reads it as root on root's socket and decodes it without verifying it again, since
//! this host holds no authority key to verify it with.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{
    AddressPlan, Endpoint, NodeId, NodeName, NodeRecord, PskCommit, Roster, Serial, Spoke, WgPublicKey,
};
use hopak_trust::{Psk, WgSecretKey};
use hopakd::{LocalClient, PENDING_GONE, PENDING_INSTALLED, PENDING_WAITING, PREPARE_LEASE, PREPARE_TTL};
use zeroize::Zeroize;

use crate::admin::{self, endpoint_with_default};
use crate::args::{Paths, PrepareArgs};
use crate::runner::{Random, Runner};
use crate::stock::{self, Resolvers, StockConfig};
use crate::untrusted::printable;

/// How often the waiting command looks at the agent: well within its lease.
pub const LOOK_EVERY: Duration = Duration::from_secs(1);

/// What a look at the agent found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Installed from the entry of node `node` in roster `serial`.
    Installed { node: NodeId, serial: Serial },
    /// Cancelled here, by an interrupt.
    Cancelled,
}

/// The line the owner runs on the computer with the authority key (DESIGN.md section 9.1, shape 2, step
/// 2): every value in it is a name, a key or hex, which a shell takes as it is.
pub fn hub_command(
    name: &str,
    gateway: &str,
    key: WgPublicKey,
    commit: PskCommit,
    exit: Option<&Resolvers>,
) -> String {
    let mut line = format!(
        "sudo hopak admin device add {name} --gateway {gateway} --pubkey {key} --psk-commit {commit}"
    );
    if let Some(resolvers) = exit {
        line.push_str(" --exit");
        for address in resolvers.as_slice() {
            line.push_str(" --dns ");
            line.push_str(&address.to_string());
        }
    }
    line
}

/// The interrupts that cancel a waiting `device prepare`: `SIGINT` (Ctrl-C), `SIGTERM` and `SIGHUP`, which
/// a terminal or an ssh session that closes sends. They are watched from here on, before any key is made,
/// so that none of them ends the process with a device still prepared at the agent.
pub fn interrupts() -> anyhow::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let watch = |kind: SignalKind, what: &str| {
        signal(kind).with_context(|| format!("watching for {what}, which must cancel the device"))
    };
    let mut interrupt = watch(SignalKind::interrupt(), "Ctrl-C")?;
    let mut terminate = watch(SignalKind::terminate(), "SIGTERM")?;
    let mut hangup = watch(SignalKind::hangup(), "a closed terminal")?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hangup.recv() => {}
        }
    })
}

/// `hopak device prepare` (see the [module documentation](self)). `cancel` ends the wait as an interrupt
/// does: the binary gives [`interrupts`], a test a future of its own. Keys come from `runner`'s source.
pub async fn prepare(
    paths: &Paths,
    args: &PrepareArgs,
    runner: &mut Runner<'_>,
    cancel: impl Future<Output = ()>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    // Everything that can be refused is refused before a key is made.
    let exit = admin::add_resolvers(args.exit, &args.dns)?;
    if exit.is_some() {
        let status = crate::status::fetch(&paths.agent_socket)
            .await
            .context("asking the local agent whether it knows the internet exit")?;
        if !admin::agent_knows_the_exit(&status) {
            bail!(
                "the local agent runs a hopak that ignores the exit: its status shows no internet exit; \
                 restart hopakd after the upgrade"
            );
        }
    }
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let (held, update) = admin::fetch(&mut agent).await?;
    let Some((mesh, me)) = held else {
        bail!("this computer belongs to no mesh yet: run hopak join first");
    };
    let here = Gateway::read(&update, me)?;
    let lan = args
        .lan_endpoint
        .as_deref()
        .map(|text| endpoint_with_default(text, here.port))
        .transpose()?;

    let keys = Keys::new(args.pubkey, &runner.random)?;
    let key = keys.key;
    let (commit, waits) = hand_prepare(&mut agent, &args.name, key, &keys.psk).await?;
    if commit != keys.psk.commit_to_key(mesh, key) {
        // The agent computes what it will match; one that answers otherwise is not this version's.
        cancel_at(paths, key).await;
        bail!(
            "the local agent answered with another commitment than this command computes: nothing is \
             prepared"
        );
    }
    let line = hub_command(&args.name, here.name.as_str(), key, commit, exit.as_ref());
    announce(&args.name, &here, (key, commit), &line, waits, out)?;

    let deadline = tokio::time::Instant::now() + waits + PREPARE_LEASE;
    let (node, serial) = match wait(paths, &mut agent, key, cancel, deadline).await {
        Ok(Outcome::Installed { node, serial }) => (node, serial),
        Ok(Outcome::Cancelled) => bail!(
            "cancelled: the local agent forgot the device and its preshared key, and no key was kept \
             here; if the authority machine signed it meanwhile, remove it there with hopak admin device rm \
             {}",
            args.name
        ),
        Err(error) => {
            // Whatever ended the wait, the agent keeps nothing of it.
            cancel_at(paths, key).await;
            return Err(error);
        }
    };

    // The roster that holds the entry, as the agent verified it.
    let (_, update) = admin::fetch(&mut agent).await?;
    let installed = Installed::read(&update, me, node, serial)?;
    if installed.spoke.wg_key() != key {
        bail!(
            "the agent installed node {node}, whose entry carries another public key: remove it with \
             hopak admin device rm"
        );
    }
    writeln!(
        out,
        "agent: installed device {:?} (node {node}) from roster {serial}; its preshared key stays here",
        printable(installed.spoke.name().as_str())
    )?;
    print_installed(&installed, &args.name, &keys, lan.as_ref(), exit.as_ref(), out)
    // The private key and the preshared key are wiped when `keys` goes out of scope here.
}

/// The device's keys, made here: its key pair unless the app made one, and its preshared key. Both secrets
/// are wiped when this is dropped.
struct Keys {
    private_key: Option<WgSecretKey>,
    key: WgPublicKey,
    psk: Psk,
}

impl Keys {
    /// New keys from `random`, the pair only when `pubkey`, the app's public key, is not given.
    fn new(pubkey: Option<WgPublicKey>, random: &Random) -> anyhow::Result<Self> {
        let (private_key, key) = if let Some(key) = pubkey {
            (None, key)
        } else {
            let private_key = new_wg_key(random)?;
            let key = private_key.public_key();
            (Some(private_key), key)
        };
        Ok(Self {
            private_key,
            key,
            psk: new_psk(random)?,
        })
    }
}

/// Prints what was prepared and the line for the computer with the authority key, and how long it waits.
fn announce(
    name: &str,
    here: &Gateway,
    (key, commit): (WgPublicKey, PskCommit),
    line: &str,
    waits: Duration,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    writeln!(
        out,
        "prepared: device {name:?} on {} (this computer); its preshared key stays in this computer's agent",
        here.name
    )?;
    writeln!(out, "public key: {key}")?;
    writeln!(out, "commitment: {commit}")?;
    writeln!(
        out,
        "\nOn the computer with the authority key (where hopak admin init ran), run:\n"
    )?;
    writeln!(out, "  {line}\n")?;
    writeln!(
        out,
        "Waiting up to {} min for the signed roster; Ctrl-C forgets both keys.",
        waits.as_secs().div_ceil(60)
    )?;
    out.flush()?;
    Ok(())
}

/// Prints the device as `installed` holds it, prepared as `asked` with `keys`: its addresses, gateway and
/// reach, and its configurations, the second one for `lan`.
fn print_installed(
    installed: &Installed,
    asked: &str,
    keys: &Keys,
    lan: Option<&Endpoint>,
    exit: Option<&Resolvers>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let spoke = &installed.spoke;
    let node = spoke.node_id();
    let (v4, v6) = installed.plan.app(node).context("the device's addresses")?;
    writeln!(
        out,
        "\ndevice {:?}: node {node}, {v4} and {v6}, {}, connects through {}",
        spoke.name().as_str(),
        admin::expiry_text(spoke.not_after().map(hopak_proto::WallTime::as_secs).unwrap_or(0),),
        installed.gateway.name
    )?;
    if spoke.name().as_str() != asked {
        writeln!(
            out,
            "the authority machine signed it as {:?}, not {asked:?}: the roster's name is the one shown",
            spoke.name().as_str(),
        )?;
    }
    admin::print_reach(&installed.roster, node, out)?;
    let exit = exit_profile(spoke, exit, installed, out)?;
    let outside = installed.gateway.endpoint.port();
    let mut endpoints = vec![("", installed.gateway.endpoint.clone(), lan)];
    endpoints.extend(lan.map(|lan| (" for the home network", lan.clone(), None)));
    for (which, endpoint, lan_ep) in &endpoints {
        let config = StockConfig {
            private_key: keys.private_key.as_ref(),
            v4,
            v6,
            mtu: installed.mtu,
            gateway_key: installed.gateway.key,
            psk: Some(&keys.psk),
            quic_seed: None,
            gateway_spki: None,
            endpoint,
            lan_endpoint: *lan_ep,
            plan: installed.plan,
            exit,
        };
        admin::print_config(&config, which, out)?;
    }
    admin::print_next_steps(
        spoke.name().as_str(),
        (outside, installed.gateway.port),
        lan.is_some(),
        exit.is_some(),
        out,
    )?;
    Ok(())
}

/// The resolvers the configuration routes everything for: those of `--dns` when the entry grants the
/// internet exit too, else none, with a line that says why when the two disagree (decision-log row 138).
fn exit_profile<'a>(
    spoke: &Spoke,
    asked: Option<&'a Resolvers>,
    installed: &Installed,
    out: &mut impl Write,
) -> anyhow::Result<Option<&'a Resolvers>> {
    let name = spoke.name().as_str();
    match (spoke.exit(), asked) {
        (true, Some(resolvers)) => {
            writeln!(
                out,
                "it reaches the internet through {}, IPv4 only, and asks {resolvers} for names",
                installed.gateway.name
            )?;
            Ok(Some(resolvers))
        }
        (true, None) => {
            writeln!(
                out,
                "the roster grants it the internet exit, but this command had no --dns: its configuration \
                 reaches the mesh only; to use the exit, set in its WireGuard app DNS = <a resolver> and \
                 AllowedIPs = {}",
                stock::allowed_ips(installed.plan, true)
            )?;
            Ok(None)
        }
        (false, Some(resolvers)) => {
            let dns: Vec<String> = resolvers
                .as_slice()
                .iter()
                .map(|address| format!("--dns {address}"))
                .collect();
            writeln!(
                out,
                "the roster entry has no internet exit (the command signed had no --exit): its configuration \
                 reaches the mesh only; `sudo hopak admin device exit {name} on {}` grants it on the \
                 authority machine and prints the two lines to change",
                dns.join(" ")
            )?;
            Ok(None)
        }
        (false, None) => Ok(None),
    }
}

/// Hands the device to the local agent and wipes the copy of its preshared key in the request: the
/// commitment the agent answered with, and how long it waits.
async fn hand_prepare(
    agent: &mut LocalClient,
    name: &str,
    key: WgPublicKey,
    psk: &Psk,
) -> anyhow::Result<(PskCommit, Duration)> {
    // The message wipes its key when dropped, here and in the agent.
    let request = wire::LocalRequest::from(Req::SpokePrepare(wire::SpokePrepare {
        name: name.to_owned(),
        wg_pub: key.into(),
        psk: psk.expose_bytes().to_vec(),
    }));
    let reply = agent.request(&request).await;
    drop(request);
    match reply.context("handing the device to the local agent")?.reply {
        Some(Reply::SpokePrepared(prepared)) => {
            let commit = PskCommit::try_from(prepared.psk_commit.as_slice())
                .context("the local agent's commitment")?;
            let waits = Duration::from_secs(prepared.expires_in_s).min(PREPARE_TTL);
            Ok((commit, waits))
        }
        Some(Reply::Notice(notice)) => {
            bail!(
                "the local agent did not prepare the device: {}",
                printable(&notice.text)
            )
        }
        other => bail!("the local agent answered the device with {other:?}"),
    }
}

/// Looks every [`LOOK_EVERY`] until the agent has installed the device, the agent says it is gone, `cancel`
/// ends, or `deadline` passes. An agent that stops answering is asked once more on a new connection, which
/// tells a restart, after which nothing is prepared, from a stream that ended.
async fn wait(
    paths: &Paths,
    agent: &mut LocalClient,
    key: WgPublicKey,
    cancel: impl Future<Output = ()>,
    deadline: tokio::time::Instant,
) -> anyhow::Result<Outcome> {
    let mut cancel = std::pin::pin!(cancel);
    let mut tick = tokio::time::interval(LOOK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = &mut cancel => {
                cancel_at(paths, key).await;
                return Ok(Outcome::Cancelled);
            }
            _ = tick.tick() => {}
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "the local agent never said whether the device was installed: nothing is prepared any \
                 more"
            );
        }
        let looked = tokio::select! {
            biased;
            () = &mut cancel => {
                cancel_at(paths, key).await;
                return Ok(Outcome::Cancelled);
            }
            looked = look(agent, key) => looked,
        };
        // One connection that broke is opened again, once per look.
        let state = if let Ok(state) = looked {
            state
        } else {
            *agent = LocalClient::connect(&paths.agent_socket)
                .await
                .context("the local agent stopped answering")?;
            look(agent, key)
                .await
                .context("the local agent stopped answering")?
        };
        match state.state {
            PENDING_WAITING => {}
            PENDING_INSTALLED => {
                let node = NodeId::try_from(state.node_id).context("the installed device's node id")?;
                let serial = Serial::from(state.serial);
                return Ok(Outcome::Installed { node, serial });
            }
            PENDING_GONE => bail!(
                "the local agent no longer waits for the device: {}",
                printable(&state.text)
            ),
            other => bail!("the local agent answered the look with state {other}"),
        }
    }
}

/// One look at the prepared device.
async fn look(agent: &mut LocalClient, key: WgPublicKey) -> anyhow::Result<wire::SpokePendingState> {
    let request = wire::LocalRequest::from(Req::SpokePending(wire::SpokePending {
        wg_pub: key.into(),
        cancel: false,
    }));
    match agent.request(&request).await?.reply {
        Some(Reply::SpokePendingState(state)) => Ok(state),
        Some(Reply::Notice(notice)) => bail!("{}", printable(&notice.text)),
        other => bail!("the local agent answered the look with {other:?}"),
    }
}

/// Cancels the device at the agent, on a connection of its own, since the waiting one may be inside a
/// request; an agent that is gone holds nothing prepared, and one that does not answer lets the device go
/// when its lease runs out.
async fn cancel_at(paths: &Paths, key: WgPublicKey) {
    let request = wire::LocalRequest::from(Req::SpokePending(wire::SpokePending {
        wg_pub: key.into(),
        cancel: true,
    }));
    if let Ok(mut agent) = LocalClient::connect(&paths.agent_socket).await {
        drop(agent.request(&request).await);
    }
}

/// This gateway as the configuration of its devices needs it.
#[derive(Debug, Clone)]
struct Gateway {
    /// Its name in the roster.
    name: NodeName,
    /// Where its devices reach it: its `spoke_endpoint`.
    endpoint: Endpoint,
    /// The public key of its `hpk-gw0`, from its node record.
    key: WgPublicKey,
    /// The port its `hpk-gw0` listens on, from its node record.
    port: u16,
}

impl Gateway {
    /// Gateway `me` in the newest roster of `update` and its node record there. Its role, its address for
    /// devices and its record are asked for here, so that a gateway that lacks one is told before a key is
    /// made; the agent judges the roster again when it prepares.
    fn read(update: &wire::Update, me: NodeId) -> anyhow::Result<Self> {
        let roster = newest_roster(update).context("the local agent holds no roster yet")?;
        Self::of(&roster, update, me)
    }

    fn of(roster: &Roster, update: &wire::Update, me: NodeId) -> anyhow::Result<Self> {
        let member = roster.member(me).with_context(|| {
            format!(
                "this computer (node {me}) is no member of roster {}",
                roster.serial()
            )
        })?;
        if !member.roles().contains(hopak_proto::Roles::GATEWAY) {
            bail!(
                "this computer, {:?} (node {me}), has no gateway role in roster {}: only a gateway takes \
                 devices, and a computer gets the role when it is invited with --role gateway",
                member.name().as_str(),
                roster.serial()
            );
        }
        let endpoint = member.spoke_endpoint().cloned().with_context(|| {
            format!(
                "this gateway has no address for devices in roster {}: on the computer with the authority \
                 key, run sudo hopak admin node set {} --device-endpoint followed by its public name or \
                 address",
                roster.serial(),
                member.name()
            )
        })?;
        let gw = update
            .records
            .iter()
            .filter_map(|signed| NodeRecord::from_payload(signed.payload.clone()).ok())
            .find(|record| record.node_id() == me)
            .and_then(|record| record.gateway())
            .context("this gateway has published no node record with its gateway key yet")?;
        Ok(Self {
            name: member.name().clone(),
            endpoint,
            key: gw.key(),
            port: gw.port(),
        })
    }
}

/// What the configuration of an installed device is made of: the roster that holds its entry, the entry,
/// this gateway, the mesh's prefixes and MTU.
#[derive(Debug)]
struct Installed {
    roster: Roster,
    spoke: Spoke,
    gateway: Gateway,
    plan: AddressPlan,
    mtu: u16,
}

impl Installed {
    /// The entry of node `node` in roster `serial` of `update`, which must name gateway `me`.
    fn read(update: &wire::Update, me: NodeId, node: NodeId, serial: Serial) -> anyhow::Result<Self> {
        let roster = rosters(update)
            .filter(|roster| roster.serial() >= serial)
            .find(|roster| roster.spoke(node).is_some_and(|spoke| spoke.gateway() == me))
            .with_context(|| {
                format!("the local agent holds no roster from {serial} on with device {node}")
            })?;
        let spoke = roster
            .spoke(node)
            .cloned()
            .with_context(|| format!("roster {} holds no device {node}", roster.serial()))?;
        let gateway = Gateway::of(&roster, update, me)?;
        let plan = roster.address_plan();
        let mtu = roster.params().mtu();
        Ok(Self {
            roster,
            spoke,
            gateway,
            plan,
            mtu,
        })
    }
}

/// The rosters of `update` that decode, newest first.
fn rosters(update: &wire::Update) -> impl Iterator<Item = Roster> + '_ {
    update
        .roster_path
        .iter()
        .rev()
        .filter_map(|signed| Roster::from_payload(signed.payload.clone()).ok())
}

/// The newest roster of `update`.
fn newest_roster(update: &wire::Update) -> Option<Roster> {
    rosters(update).next()
}

/// A new WireGuard key from `random`.
fn new_wg_key(random: &Random) -> anyhow::Result<WgSecretKey> {
    let mut bytes = [0_u8; 32];
    random.fill(&mut bytes, "the device's key")?;
    let key = WgSecretKey::from_bytes(&bytes);
    bytes.zeroize();
    Ok(key)
}

/// A new preshared key from `random`.
fn new_psk(random: &Random) -> anyhow::Result<Psk> {
    let mut bytes = [0_u8; 32];
    random.fill(&mut bytes, "the device's preshared key")?;
    let psk = Psk::from_bytes(&bytes);
    bytes.zeroize();
    Ok(psk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hub_command_names_the_gateway_the_key_and_the_commitment_and_the_exit_when_asked() {
        let key = WgSecretKey::from_bytes(&[0x21; 32]).public_key();
        let commit = PskCommit::from_bytes([0xC0; 32]);
        let line = hub_command("phone-stock", "box2", key, commit, None);
        assert_eq!(
            line,
            format!(
                "sudo hopak admin device add phone-stock --gateway box2 --pubkey {key} --psk-commit {}",
                "C0".repeat(32)
            )
        );
        let resolvers = Resolvers::new(&[
            std::net::Ipv4Addr::new(198, 51, 100, 53),
            std::net::Ipv4Addr::new(192, 0, 2, 53),
        ])
        .unwrap();
        let line = hub_command("phone", "box2", key, commit, Some(&resolvers));
        assert!(
            line.ends_with(" --exit --dns 198.51.100.53 --dns 192.0.2.53"),
            "{line}"
        );
        // Every word is one a shell takes as it is: no quote, space or expansion inside a value.
        for word in line.split(' ') {
            assert!(
                word.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+/=.-".contains(c)),
                "{word}"
            );
        }
    }
}
