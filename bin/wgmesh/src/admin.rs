//! The admin commands and the sequence every one of them follows (DESIGN.md sections 4.6, 9.1, 9.3, 3.6 and
//! 15.1):
//!
//! 1. Read the base roster from the local agent and verify it against this CLI's authority key, with the
//!    re-encoding guard of section 3.2.
//! 2. Sign base + 1 here, refuse to sign at or below `last-signed` with other content, record it in
//!    `last-signed` with a copy beside it, and hand it to the local agent first; the agent verifies,
//!    applies and caches it. When the agent holds less than `last-signed` names, the copy is handed to it
//!    again before anything is signed, and no second roster is ever signed for one serial (section 3.2).
//! 3. Submit it to the coordinator.
//! 4. Report each step on its own: the agent holds the serial; the coordinator took it, is behind or
//!    refuses; how many online peers answer with that serial.
//!
//! Signing happens in this process only. The daemons never load the authority key.

use std::io::Write;
use std::str::FromStr;

use anyhow::{Context, bail};
use wgmesh_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use wgmesh_proto::{
    Endpoint, MeshId, NodeId, NodeRecord, NoticeCode, Roles, Roster, Serial, SigPublicKey, WgPublicKey,
};
use wgmesh_trust::{AuthoritySecretKey, Psk, Signed, WgSecretKey, roster_hash};
use wgmeshd::{LocalClient, random, wall_now};
use zeroize::Zeroize;

use crate::args::{InitArgs, Paths, RevokeArgs, SignArgs, SpokeAddArgs, SpokeRenewArgs, SpokeRmArgs};
use crate::authority::{AdminDir, PassphraseSource};
use crate::coord::CoordClient;
use crate::roster::{self, Base};
use crate::stock::{self, StockConfig};

/// The prompt for the passphrase of the authority key.
const PROMPT: &str = "passphrase of the authority key: ";

/// What the local agent said about a roster handed to it.
async fn hand_to_agent(agent: &mut LocalClient, signed: &wire::Signed, serial: Serial) -> anyhow::Result<()> {
    let request = wire::LocalRequest::from(Req::SubmitRoster(wire::SubmitRoster {
        roster: Some(signed.clone()),
    }));
    let reply = agent
        .request(&request)
        .await
        .context("handing the roster to the local agent")?;
    match reply.reply {
        Some(Reply::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::RosterSerial(held)),
        })) if held == serial.get() => Ok(()),
        Some(Reply::Ack(ack)) => bail!("the local agent answered roster {serial} with {ack:?}"),
        Some(Reply::Notice(notice)) if notice.code == u32::from(NoticeCode::StoreUnwritable) => {
            bail!("the local agent could not keep roster {serial}: {}", notice.text)
        }
        Some(Reply::Notice(notice)) => bail!("the local agent refused roster {serial}: {}", notice.text),
        other => bail!("the local agent answered roster {serial} with {other:?}"),
    }
}

/// The local agent's signed state: its mesh, its node id and its rosters and records.
async fn fetch(agent: &mut LocalClient) -> anyhow::Result<(Option<(MeshId, NodeId)>, wire::Update)> {
    let request = wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {}));
    let reply = agent
        .request(&request)
        .await
        .context("asking the local agent for its state")?;
    let Some(Reply::State(state)) = reply.reply else {
        bail!("the local agent did not answer with its state");
    };
    let mesh = if state.mesh_id.is_empty() {
        None
    } else {
        let mesh = MeshId::try_from(state.mesh_id.as_slice()).context("the agent's mesh id")?;
        let node = NodeId::try_from(state.node_id).context("the agent's node id")?;
        Some((mesh, node))
    };
    Ok((mesh, state.update.unwrap_or_default()))
}

/// How the coordinator answered a submitted roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordVerdict {
    /// It holds the roster.
    Accepted,
    /// It holds an older roster than the one submitted: behind, or withholding.
    Behind {
        /// The serial it holds.
        held: u64,
    },
    /// It holds another roster at or above that serial: the compare-and-swap was lost.
    Conflict {
        /// The serial of the roster it holds, if that roster verifies.
        held: Option<Serial>,
    },
    /// It refused, with this text.
    Refused(String),
    /// It could not be reached.
    Unreachable(String),
}

/// Submits a signed roster to the coordinator and says how it answered (step 3).
async fn submit_to_coordinator(
    paths: &Paths,
    signed: &wire::Signed,
    serial: Serial,
    mesh: MeshId,
    authority: SigPublicKey,
) -> CoordVerdict {
    let asked = async {
        let mut coord = CoordClient::connect(&paths.coord_socket).await?;
        coord
            .ask(Msg::SubmitRoster(wire::SubmitRoster {
                roster: Some(signed.clone()),
            }))
            .await
    };
    match asked.await {
        Err(error) => CoordVerdict::Unreachable(format!("{error:#}")),
        Ok(Msg::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::RosterSerial(held)),
        })) => {
            if held >= serial.get() {
                CoordVerdict::Accepted
            } else {
                CoordVerdict::Behind { held }
            }
        }
        Ok(Msg::Conflict(conflict)) => {
            let held = conflict
                .roster
                .and_then(|roster| Signed::<Roster>::from_wire(roster).ok())
                .and_then(|roster| roster.verify(mesh, authority).ok())
                .map(|roster| roster.object().serial());
            CoordVerdict::Conflict { held }
        }
        Ok(Msg::Notice(notice)) => CoordVerdict::Refused(notice.text),
        Ok(other) => CoordVerdict::Refused(format!("an answer of no use: {other:?}")),
    }
}

/// Writes the coordinator's part of the report (step 4).
fn report_coordinator(out: &mut impl Write, verdict: &CoordVerdict, serial: Serial) -> anyhow::Result<()> {
    match verdict {
        CoordVerdict::Accepted => writeln!(out, "coordinator: holds roster {serial}")?,
        CoordVerdict::Behind { held } => writeln!(
            out,
            "coordinator: holds roster {held}, older than {serial}: it is behind or withholding; \
             submit again with the same command once it is reachable"
        )?,
        CoordVerdict::Conflict { held } => writeln!(
            out,
            "coordinator: lost the compare-and-swap; it holds roster {}",
            held.map_or_else(|| "that does not verify".to_owned(), |held| held.to_string())
        )?,
        CoordVerdict::Refused(text) => writeln!(out, "coordinator: refused roster {serial}: {text}")?,
        CoordVerdict::Unreachable(text) => writeln!(
            out,
            "coordinator: unreachable ({text}); the local agent holds roster {serial} and sends it to the \
             coordinator when it is back"
        )?,
    }
    Ok(())
}

/// An open admin change: the agent's connection, the unsealed authority key and the verified base.
struct Session {
    agent: LocalClient,
    admin: AdminDir,
    authority: AuthoritySecretKey,
    mesh: MeshId,
    me: NodeId,
    base: Base,
}

impl Session {
    /// Step 1: connects to the agent, unseals the authority key and verifies the agent's roster.
    async fn open(paths: &Paths, sign: &SignArgs, out: &mut impl Write) -> anyhow::Result<Self> {
        let mut agent = LocalClient::connect(&paths.agent_socket)
            .await
            .context("the local agent is not reachable")?;
        let (mesh, update) = fetch(&mut agent).await?;
        let Some((mesh, me)) = mesh else {
            bail!("the local agent belongs to no mesh yet: run wgmesh admin init");
        };
        let admin = AdminDir::new(&paths.admin_dir);
        let passphrase = PassphraseSource::from_option(sign.passphrase_file.clone()).read(PROMPT, false)?;
        let authority = admin.open_key(&passphrase)?;
        let mut base = Base::verify(mesh, authority.public_key(), update)?;
        let held = base.roster().serial();
        if let Some((serial, signed)) =
            hand_again(&mut agent, &admin, mesh, authority.public_key(), held, out).await?
        {
            let (_, update) = fetch(&mut agent).await?;
            base = Base::verify(mesh, authority.public_key(), update)?;
            let verdict = submit_to_coordinator(paths, &signed, serial, mesh, authority.public_key()).await;
            report_coordinator(out, &verdict, serial)?;
        }
        let others = base
            .roster()
            .members()
            .iter()
            .filter(|member| member.node_id() != me)
            .count();
        if others > 0 && !sign.force {
            bail!(
                "the roster lists {others} other agent node(s), and in milestone 1 this agent exchanges no \
                 head with them, so the base may be stale (DESIGN.md section 4.6): run again with --force"
            );
        }
        writeln!(
            out,
            "base: roster {} from the local agent",
            base.roster().serial()
        )?;
        Ok(Self {
            agent,
            admin,
            authority,
            mesh,
            me,
            base,
        })
    }

    /// Step 2: signs base + 1 with the edits of `message` and hands it to the local agent.
    async fn sign_and_hand(
        &mut self,
        message: wire::Roster,
        out: &mut impl Write,
    ) -> anyhow::Result<(Roster, wire::Signed)> {
        let roster = roster::successor(self.base.roster(), message, wall_now())?;
        let serial = roster.serial();
        let hash = roster_hash(&roster);
        if let Some((last, last_hash)) = self.admin.last_signed()?
            && serial <= last
            && hash != last_hash
        {
            bail!(
                "roster {last} was signed here already, and the local agent holds only {}: it is behind; \
                 refusing to sign serial {serial} with other content (DESIGN.md section 3.2)",
                self.base.roster().serial()
            );
        }
        let signed = self.authority.sign(&roster).into_wire();
        self.admin.record_signed(serial, hash, &signed)?;
        writeln!(out, "signed: roster {serial}")?;
        hand_to_agent(&mut self.agent, &signed, serial).await?;
        writeln!(out, "agent: holds roster {serial}")?;
        Ok((roster, signed))
    }

    /// Steps 3 and 4.
    async fn finish(
        &self,
        paths: &Paths,
        signed: &wire::Signed,
        serial: Serial,
        out: &mut impl Write,
    ) -> anyhow::Result<CoordVerdict> {
        // The agent answers once its devices took the roster or failed to; a failure is retried, and the
        // owner of a `spoke rm` or a `revoke` needs to know that the peer may still be installed.
        if let Ok(status) = crate::status::fetch(&paths.agent_socket).await
            && let Some(line) = devices_behind(&status, serial)
        {
            writeln!(out, "{line}")?;
        }
        let verdict =
            submit_to_coordinator(paths, signed, serial, self.mesh, self.authority.public_key()).await;
        report_coordinator(out, &verdict, serial)?;
        writeln!(
            out,
            "peers: no other agent node answers with roster {serial} (milestone 1 has none)"
        )?;
        Ok(verdict)
    }
}

/// Hands the local agent the roster that `last-signed` names, from the copy kept beside it, when the agent
/// holds an older serial (`held`): the roster was signed here and did not reach it, or it could not keep
/// it. The copy is handed exactly as it was signed, after it verifies under the authority key and matches
/// the serial and hash in `last-signed`; nothing new is signed for that serial (DESIGN.md section 3.2,
/// decision-log row 99). The serial and the roster, when the agent took it.
async fn hand_again(
    agent: &mut LocalClient,
    admin: &AdminDir,
    mesh: MeshId,
    authority: SigPublicKey,
    held: Serial,
    out: &mut impl Write,
) -> anyhow::Result<Option<(Serial, wire::Signed)>> {
    let Some((last, last_hash)) = admin.last_signed()? else {
        return Ok(None);
    };
    if held >= last {
        return Ok(None);
    }
    let path = admin.signed_roster_path();
    let Some(signed) = admin.signed_roster()? else {
        bail!(
            "roster {last} was signed here already, and the local agent holds only {held}: it is behind, and \
             no copy of roster {last} is kept in {} to hand it again; refusing to sign serial {last} with \
             other content (DESIGN.md section 3.2)",
            path.display()
        );
    };
    let copy = Signed::<Roster>::from_wire(signed.clone())
        .and_then(|roster| roster.verify(mesh, authority))
        .with_context(|| format!("the copy of roster {last} in {} does not verify", path.display()))?;
    if copy.object().serial() != last || roster_hash(copy.object()) != last_hash {
        bail!(
            "{} holds roster {}, not roster {last} that last-signed names; refusing to sign anything",
            path.display(),
            copy.object().serial()
        );
    }
    writeln!(
        out,
        "agent: holds roster {held}; roster {last} was signed here and did not reach it: handing it again"
    )?;
    hand_to_agent(agent, &signed, last).await?;
    writeln!(out, "agent: holds roster {last}")?;
    Ok(Some((last, signed)))
}

/// The report line for an agent whose devices did not take the roster it holds, from its status document.
pub fn devices_behind(status: &serde_json::Value, serial: Serial) -> Option<String> {
    let error = status["apply_error"].as_str()?;
    Some(format!(
        "agent: its devices are not at roster {serial} yet, and it keeps trying: {error}; until they are, a \
         removed peer may still be installed (wgmesh status shows when they are)"
    ))
}

/// Reads `host[:port]`, with `default_port` where the port is left out.
pub fn endpoint_with_default(text: &str, default_port: u16) -> anyhow::Result<Endpoint> {
    if let Ok(endpoint) = Endpoint::from_str(text) {
        return Ok(endpoint);
    }
    let with_port = if text.contains(':') && !text.starts_with('[') {
        format!("[{text}]:{default_port}")
    } else {
        format!("{text}:{default_port}")
    };
    Endpoint::from_str(&with_port).with_context(|| format!("{text:?} is no host[:port]"))
}

/// `wgmesh admin init` (DESIGN.md section 15.1, step 3).
pub async fn init(paths: &Paths, args: &InitArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let admin = AdminDir::new(&paths.admin_dir);
    if admin.has_key() {
        bail!(
            "an authority key exists at {}: this host has created a mesh already",
            admin.key_path().display()
        );
    }
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable; start wgmeshd first")?;
    if let (Some((mesh, node)), _) = fetch(&mut agent).await? {
        bail!("the local agent belongs to mesh {mesh} as node {node} already");
    }
    let passphrase = PassphraseSource::from_option(args.passphrase_file.clone()).read(PROMPT, true)?;

    let mut secret = [0_u8; 32];
    random(&mut secret, "the authority key")?;
    let authority = AuthoritySecretKey::from_bytes(&secret);
    secret.zeroize();
    let mut mesh_id = [0_u8; 32];
    random(&mut mesh_id, "the mesh id")?;
    let mesh = MeshId::from_bytes(mesh_id);
    let mut prefix = [0_u8; 2];
    random(&mut prefix, "the mesh prefix")?;
    let mesh4 = roster::mesh4_from(prefix)?;
    // The agent takes its anchor once and for good, and the authority key exists only in this process
    // until it is sealed below: whatever can refuse the arguments or the admin directory runs before the
    // agent is told the mesh, or a typo would leave an agent bound to a mesh whose key is gone.
    preflight(mesh, &authority, mesh4, args)?;
    admin.prepare()?;

    let request = wire::LocalRequest::from(Req::Init(wire::LocalInit {
        mesh_id: mesh.into(),
        node_id: roster::HUB.into(),
        authority_pub: authority.public_key().to_wire(),
    }));
    let reply = agent
        .request(&request)
        .await
        .context("giving the local agent its mesh")?;
    let done = match reply.reply {
        Some(Reply::InitDone(done)) => done,
        Some(Reply::Notice(notice)) => bail!("the local agent refused init: {}", notice.text),
        other => bail!("the local agent answered init with {other:?}"),
    };
    let identity =
        SigPublicKey::try_from(done.identity_pub.as_slice()).context("the agent's identity key")?;
    let record_wire = done.record.context("the local agent sent no node record")?;
    let record = Signed::<NodeRecord>::from_wire(record_wire.clone())
        .and_then(|record| record.verify(mesh, identity))
        .context("the agent's node record does not verify under its identity key")?;
    let gateway = record
        .object()
        .gateway()
        .context("the agent's record has no gateway key")?;
    let endpoint = endpoint_with_default(&args.endpoint, gateway.port())?;
    writeln!(
        out,
        "agent: node {} of mesh {mesh}, identity {}",
        roster::HUB,
        identity.key_id()
    )?;

    let message = roster::init_roster(
        mesh,
        authority.public_key(),
        mesh4,
        &args.name,
        identity,
        &endpoint,
        wall_now(),
    );
    let payload = wgmesh_proto::signed::encode_payload(&message).context("encoding roster 1")?;
    let roster = Roster::from_payload(payload).context("roster 1 breaks a rule")?;
    admin.create_key(&authority, &passphrase)?;
    writeln!(out, "authority key: sealed in {}", admin.key_path().display())?;
    let signed = authority.sign(&roster).into_wire();
    let serial = roster.serial();
    admin.record_signed(serial, roster_hash(&roster), &signed)?;
    writeln!(
        out,
        "signed: roster {serial}: mesh4 {mesh4}, hub {:?} with every role, spokes reach it at {endpoint}",
        args.name
    )?;
    hand_to_agent(&mut agent, &signed, serial).await?;
    writeln!(out, "agent: holds roster {serial}")?;

    give_coordinator_the_mesh(paths, mesh, &authority, &signed, &record_wire, out).await;
    writeln!(
        out,
        "\nCopy {} off this machine and write the passphrase down: without both, nothing can be signed \
         and the only recovery is a new mesh (DESIGN.md section 3.6).",
        admin.key_path().display()
    )?;
    Ok(())
}

/// Checks the arguments of `init` as roster 1 will use them, with a stand-in for the agent's identity key
/// and the default gateway port: the name, the endpoint and the roster's rules.
fn preflight(
    mesh: MeshId,
    authority: &AuthoritySecretKey,
    mesh4: wgmesh_proto::Mesh4,
    args: &InitArgs,
) -> anyhow::Result<()> {
    let endpoint = endpoint_with_default(&args.endpoint, wgmeshd::record::Ports::default().gw)?;
    let stand_in = wgmesh_trust::IdentitySecretKey::from_bytes(&[0x01; 32]).public_key();
    let message = roster::init_roster(
        mesh,
        authority.public_key(),
        mesh4,
        &args.name,
        stand_in,
        &endpoint,
        wall_now(),
    );
    let payload = wgmesh_proto::signed::encode_payload(&message).context("encoding roster 1")?;
    Roster::from_payload(payload).context("roster 1 breaks a rule")?;
    Ok(())
}

/// The coordinator's part of `init`: its anchor through the admin socket, then roster 1, then the hub's
/// record, which the roster lets it judge (DESIGN.md section 15.1, ISSUES #27). Each step is reported; none
/// fails the command, because the agent holds the roster and gives it to the coordinator when it can.
async fn give_coordinator_the_mesh(
    paths: &Paths,
    mesh: MeshId,
    authority: &AuthoritySecretKey,
    signed: &wire::Signed,
    record: &wire::Signed,
    out: &mut impl Write,
) {
    let serial = Serial::from(1);
    let mut write = |line: String| drop(writeln!(out, "{line}"));
    let anchored = async {
        let mut coord = CoordClient::connect(&paths.coord_socket).await?;
        let answer = coord
            .ask(Msg::Init(wire::Init {
                mesh_id: mesh.into(),
                authority_pub: authority.public_key().to_wire(),
            }))
            .await?;
        match answer {
            Msg::Ack(_) => anyhow::Ok(()),
            Msg::Notice(notice) => bail!("it refused the mesh: {}", notice.text),
            other => bail!("it answered the mesh with {other:?}"),
        }
    };
    match anchored.await {
        Err(error) => {
            write(format!("coordinator: the mesh was not recorded: {error:#}"));
            write(format!(
                "coordinator: once it runs, record the mesh as its user: runuser -u wgmesh-coord -- \
                 wgmesh-coord init --mesh-id {mesh} --authority-key {}",
                authority.public_key()
            ));
        }
        Ok(()) => write(format!("coordinator: holds mesh {mesh} and its authority key")),
    }
    let verdict = submit_to_coordinator(paths, signed, serial, mesh, authority.public_key()).await;
    let mut report = Vec::new();
    drop(report_coordinator(&mut report, &verdict, serial));
    write(String::from_utf8_lossy(&report).trim_end().to_owned());
    if verdict != CoordVerdict::Accepted {
        return;
    }
    let published = async {
        let mut coord = CoordClient::connect(&paths.coord_socket).await?;
        coord
            .ask(Msg::PublishRecord(wire::PublishRecord {
                record: Some(record.clone()),
            }))
            .await
    };
    match published.await {
        Ok(Msg::Ack(_)) => write("coordinator: holds the hub's node record".to_owned()),
        Ok(other) => write(format!("coordinator: the hub's record: {other:?}")),
        Err(error) => write(format!("coordinator: the hub's record was not sent: {error:#}")),
    }
}

/// `wgmesh admin spoke add` (DESIGN.md section 9.1, shape 1).
pub async fn spoke_add(paths: &Paths, args: &SpokeAddArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut session = Session::open(paths, &args.sign, out).await?;
    let base = session.base.roster();
    let me = session.me;
    if roster::name_taken(base, &args.name) {
        bail!("the name {:?} is taken", args.name);
    }
    let gateway = base
        .member(me)
        .filter(|member| member.roles().contains(Roles::GATEWAY))
        .context("this host is no gateway; the split flow for a gateway elsewhere is not in milestone 1")?;
    let spoke_endpoint = gateway
        .spoke_endpoint()
        .cloned()
        .context("this gateway has no spoke endpoint in the roster")?;
    let record = session
        .base
        .state()
        .record(me)
        .context("this gateway has published no node record yet")?;
    let gw = record
        .object()
        .gateway()
        .context("this gateway's record has no gateway key")?;
    let node = roster::next_node_id(base)?;
    let plan = base.address_plan();
    let (v4, v6) = plan.app(node).context("the spoke's addresses")?;
    let mtu = base.params().mtu();

    let private_key = if args.pubkey.is_some() {
        None
    } else {
        Some(new_wg_key()?)
    };
    let key: WgPublicKey = match (&private_key, args.pubkey) {
        (Some(private_key), _) => private_key.public_key(),
        (None, Some(key)) => key,
        (None, None) => bail!("no key for the spoke"),
    };
    let psk = new_psk()?;
    let not_after = roster::not_after(args.expires, wall_now())?;
    let lan = args
        .lan_endpoint
        .as_deref()
        .map(|text| endpoint_with_default(text, gw.port()))
        .transpose()?;

    let mut message = session.base.message()?;
    let commit = psk.commit(session.mesh, node);
    roster::add_spoke(&mut message, node, &args.name, key, me, commit, not_after);
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    hand_psk(&mut session.agent, node, &psk).await?;
    writeln!(out, "agent: holds the preshared key of spoke {node}")?;
    session.finish(paths, &signed, roster.serial(), out).await?;

    writeln!(
        out,
        "\nspoke {:?}: node {node}, {v4} and {v6}, {}",
        args.name,
        expiry_text(not_after)
    )?;
    print_reach(&roster, node, out)?;
    let mut endpoints = vec![("", spoke_endpoint)];
    endpoints.extend(lan.map(|lan| (" for the home network", lan)));
    for (which, endpoint) in &endpoints {
        let config = StockConfig {
            private_key: private_key.as_ref(),
            v4,
            v6,
            mtu,
            gateway_key: gw.key(),
            psk: &psk,
            endpoint,
            plan,
        };
        print_config(&config, which, out)?;
    }
    // The private key and the preshared key are wiped when they go out of scope here.
    Ok(())
}

/// Hands a spoke's preshared key to the local agent (DESIGN.md section 9.1, step 3) and wipes the copy in
/// the request.
async fn hand_psk(agent: &mut LocalClient, node: NodeId, psk: &Psk) -> anyhow::Result<()> {
    let mut request = wire::LocalRequest::from(Req::SpokePsk(wire::SpokePsk {
        node_id: node.into(),
        psk: psk.expose_bytes().to_vec(),
    }));
    let reply = agent.request(&request).await;
    if let Some(Req::SpokePsk(spoke)) = request.req.as_mut() {
        spoke.psk.zeroize();
    }
    match reply
        .context("handing the preshared key to the local agent")?
        .reply
    {
        Some(Reply::Ack(_)) => Ok(()),
        Some(Reply::Notice(notice)) => bail!("the local agent refused the preshared key: {}", notice.text),
        other => bail!("the local agent answered the preshared key with {other:?}"),
    }
}

/// What the new spoke reaches under the roster's policy (DESIGN.md section 8.1).
fn print_reach(roster: &Roster, node: NodeId, out: &mut impl Write) -> anyhow::Result<()> {
    match wgmesh_policy::Reachability::of(roster) {
        Ok(reach) => {
            let flows: Vec<_> = reach.flows().filter(|flow| flow.src() == node).collect();
            if flows.is_empty() {
                writeln!(out, "it reaches nothing under the current policy")?;
            }
            for flow in flows {
                writeln!(out, "it reaches {}: {}", flow.dst_name(), flow.ports())?;
            }
        }
        Err(error) => writeln!(out, "the policy cannot be used: {error}")?,
    }
    Ok(())
}

/// Prints one configuration as text and as a QR code. The text is wiped when this returns.
fn print_config(config: &StockConfig<'_>, which: &str, out: &mut impl Write) -> anyhow::Result<()> {
    let text = stock::render(config);
    writeln!(out, "\nConfiguration{which}, shown once:\n")?;
    if config.private_key.is_none() {
        writeln!(out, "(add the PrivateKey line of the key made in the app)")?;
    }
    out.write_all(text.as_bytes())?;
    writeln!(out)?;
    out.write_all(stock::qr(&text)?.as_bytes())?;
    writeln!(out)?;
    Ok(())
}

/// A new WireGuard key from the operating system's random source.
fn new_wg_key() -> anyhow::Result<WgSecretKey> {
    let mut bytes = [0_u8; 32];
    random(&mut bytes, "the spoke's key")?;
    let key = WgSecretKey::from_bytes(&bytes);
    bytes.zeroize();
    Ok(key)
}

/// A new preshared key from the operating system's random source.
fn new_psk() -> anyhow::Result<Psk> {
    let mut bytes = [0_u8; 32];
    random(&mut bytes, "the spoke's preshared key")?;
    let psk = Psk::from_bytes(&bytes);
    bytes.zeroize();
    Ok(psk)
}

/// What an entry's `not_after` means.
fn expiry_text(not_after: u64) -> String {
    if not_after == 0 {
        "never lapses".to_owned()
    } else {
        format!("lapses at {not_after}")
    }
}

/// `wgmesh admin spoke renew` (DESIGN.md section 9.3).
pub async fn spoke_renew(paths: &Paths, args: &SpokeRenewArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut session = Session::open(paths, &args.sign, out).await?;
    let mut message = session.base.message()?;
    let not_after = roster::not_after(args.expires, wall_now())?;
    let node = roster::renew_spoke(&mut message, &args.name, not_after)?;
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    writeln!(
        out,
        "spoke {:?} (node {node}) {}",
        args.name,
        expiry_text(not_after)
    )?;
    session.finish(paths, &signed, roster.serial(), out).await?;
    Ok(())
}

/// `wgmesh admin spoke rm`.
pub async fn spoke_rm(paths: &Paths, args: &SpokeRmArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut session = Session::open(paths, &args.sign, out).await?;
    if session.base.roster().spoke_by_name(&args.name).is_none() {
        bail!("the roster lists no spoke {:?}", args.name);
    }
    let mut message = session.base.message()?;
    let removed = roster::remove(&mut message, std::slice::from_ref(&args.name), session.me)?;
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    for (name, node) in removed {
        writeln!(out, "removed: spoke {name:?}, node {node}, never issued again")?;
    }
    session.finish(paths, &signed, roster.serial(), out).await?;
    Ok(())
}

/// `wgmesh admin revoke` (DESIGN.md section 3.6).
pub async fn revoke(paths: &Paths, args: &RevokeArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut session = Session::open(paths, &args.sign, out).await?;
    let mut message = session.base.message()?;
    let removed = roster::remove(&mut message, &args.names, session.me)?;
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    for (name, node) in removed {
        writeln!(out, "revoked: {name:?}, node {node}, never issued again")?;
    }
    session.finish(paths, &signed, roster.serial(), out).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_the_roster_did_not_reach_is_reported_and_a_clean_apply_is_not() {
        let failed =
            serde_json::json!({ "apply_error": "device wgm-gw0: the WireGuard device does not exist" });
        let line = devices_behind(&failed, Serial::from(3)).unwrap();
        assert!(
            line.contains("not at roster 3") && line.contains("does not exist"),
            "{line}"
        );
        let clean = serde_json::json!({ "apply_error": null });
        assert_eq!(devices_behind(&clean, Serial::from(3)), None);
    }
}
