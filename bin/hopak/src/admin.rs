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

use std::fmt;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_keystore::{AuthoritySigner, SoftwareAuthoritySigner};
use hopak_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{
    Endpoint, MAX_ENDPOINTS, Member, MeshId, NodeId, NodeRecord, NoticeCode, PskCommit, QuicSpkiCommit,
    Roles, Roster, RosterHash, Serial, SigPublicKey, Tag, WallTime, WgPublicKey,
};
use hopak_trust::{Psk, SealParams, Signed, WgSecretKey, roster_hash};
use hopakd::text::hex;
use hopakd::{LocalClient, random};
use zeroize::{Zeroize, Zeroizing};

use crate::args::{
    ExitState, InitArgs, NodeSetArgs, Paths, RevokeArgs, SignArgs, SpokeAddArgs, SpokeExitArgs,
    SpokeRenewArgs, SpokeRmArgs,
};
use crate::authority::{
    AdminDir, CustodyMode, LocalAuthoritySigner, PassphraseSource, adaptive_seal_params, inspect_signer_file,
    provision_tpm_signer,
};
use crate::coord::CoordClient;
use crate::roster::{self, Base, Removed};
use crate::runner::{Clock, Console, Random, Runner, SystemConsole};
use crate::secret_file::write_atomic_0600;
use crate::signerd::SignerClient;
use crate::stock::{self, Resolvers, StockConfig};
use crate::untrusted::printable;

/// The prompt for the passphrase of the authority key.
pub(crate) const PROMPT: &str = "passphrase of the authority key: ";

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
            bail!(
                "the local agent could not keep roster {serial}: {}",
                printable(&notice.text)
            )
        }
        Some(Reply::Notice(notice)) => bail!(
            "the local agent refused roster {serial}: {}",
            printable(&notice.text)
        ),
        other => bail!("the local agent answered roster {serial} with {other:?}"),
    }
}

/// The local agent's signed state: its mesh, its node id and its rosters and records.
pub(crate) async fn fetch(
    agent: &mut LocalClient,
) -> anyhow::Result<(Option<(MeshId, NodeId)>, wire::Update)> {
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
    authority: &SigPublicKey,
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
                .and_then(|roster| roster.verify(mesh, authority.clone()).ok())
                .map(|roster| roster.object().serial());
            CoordVerdict::Conflict { held }
        }
        Ok(Msg::Notice(notice)) => CoordVerdict::Refused(notice.text),
        Ok(other) => CoordVerdict::Refused(format!("an answer of no use: {other:?}")),
    }
}

/// Writes the coordinator's part of the report (step 4). Its text is escaped: a coordinator that lies could
/// otherwise print lines of its own, such as a forged token line ahead of the real one.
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
        CoordVerdict::Refused(text) => {
            writeln!(out, "coordinator: refused roster {serial}: {}", printable(text))?;
        }
        CoordVerdict::Unreachable(text) => writeln!(
            out,
            "coordinator: unreachable ({}); the local agent holds roster {serial} and sends it to the \
             coordinator when it is back",
            printable(text)
        )?,
    }
    Ok(())
}

/// Where [`Session`] signs rosters: in-process (`Local`) or via `hopak-signerd` (`Remote`).
pub(crate) enum SessionSigner {
    /// In-process software or TPM authority signer.
    Local(LocalAuthoritySigner),
    /// In-process signer checked out from `HopakAdminBackend`'s per-scope local vault (returned on drop).
    Leased(Box<crate::web_backend::LocalSignerLease>),
    /// Out-of-process `hopak-signerd` over `AF_UNIX`.
    Remote {
        /// IPC client connected to `signer.sock`.
        client: SignerClient,
        /// Principal-scoped vault lease identifier (`web:...` or `mcp:...`).
        scope: String,
        /// Public key reported by `hopak-signerd`.
        public_key: SigPublicKey,
    },
}

impl SessionSigner {
    /// Returns the public key of the active authority signer.
    pub(crate) fn public_key(&self) -> &SigPublicKey {
        match self {
            Self::Local(s) => s.public_key(),
            Self::Leased(s) => s.public_key(),
            Self::Remote { public_key, .. } => public_key,
        }
    }
}

/// An open admin change: the agent's connection, the unsealed authority key and the verified base.
pub(crate) struct Session {
    pub(crate) agent: LocalClient,
    admin: AdminDir,
    /// The anchor authority key used to verify the local agent's roster path.
    anchor: SigPublicKey,
    pub(crate) authority: SessionSigner,
    pub(crate) mesh: MeshId,
    pub(crate) me: NodeId,
    pub(crate) base: Base,
    /// The `Head`s the local agent exchanged with other agent nodes, read after the base.
    heads: PeerHeads,
    /// The wall clock every roster of this change is signed at.
    pub(crate) clock: Clock,
    /// Whether the owner said yes on the terminal to signing though the other agent nodes were silent
    /// (decision-log row 142): asked once per command.
    go_on: bool,
}

impl Session {
    /// Step 1: connects to the agent, unseals the authority key and verifies the agent's roster, then reads
    /// which `Head`s the agent exchanged with other agent nodes.
    pub(crate) async fn open(
        paths: &Paths,
        sign: &SignArgs,
        out: &mut impl Write,
        clock: Clock,
    ) -> anyhow::Result<Self> {
        Self::open_with_key_file(paths, sign, None, out, clock).await
    }

    /// Step 1 using an explicit sealed authority key file when `key_file` is `Some`, or the default
    /// `<admin_dir>/authority.key` when `None`.
    pub(crate) async fn open_with_key_file(
        paths: &Paths,
        sign: &SignArgs,
        key_file: Option<&Path>,
        out: &mut impl Write,
        clock: Clock,
    ) -> anyhow::Result<Self> {
        let (mut agent, admin, mut anchor, signer, mesh, me) =
            connect_and_unseal(paths, sign.passphrase_file.clone(), key_file).await?;
        let base = load_base(
            &mut agent,
            paths,
            &admin,
            &mut anchor,
            signer.public_key(),
            key_file.is_none(),
            mesh,
            out,
        )
        .await?;
        let heads = PeerHeads::read_for(paths, base.roster(), me).await;
        Ok(Self {
            agent,
            admin,
            anchor,
            authority: SessionSigner::Local(signer),
            mesh,
            me,
            base,
            heads,
            clock,
            go_on: false,
        })
    }

    /// Step 1 using a leased local authority signer checked out from `hopak web`'s per-scope vault.
    pub(crate) async fn open_with_leased_signer(
        paths: &Paths,
        signer: crate::web_backend::LocalSignerLease,
        out: &mut impl Write,
        clock: Clock,
    ) -> anyhow::Result<Self> {
        let mut agent = LocalClient::connect(&paths.agent_socket)
            .await
            .context("the local agent is not reachable")?;
        let (mesh, _) = fetch(&mut agent).await?;
        let Some((mesh, me)) = mesh else {
            bail!("the local agent belongs to no mesh yet: run hopak admin init");
        };
        let admin = AdminDir::new(&paths.admin_dir);
        let mut anchor = admin
            .public_key()
            .ok()
            .flatten()
            .unwrap_or_else(|| signer.public_key().clone());
        if admin.public_key().ok().flatten().is_none() {
            let _kept = admin.keep_public_key(&anchor);
        }
        let base = load_base(
            &mut agent,
            paths,
            &admin,
            &mut anchor,
            signer.public_key(),
            true,
            mesh,
            out,
        )
        .await?;
        let heads = PeerHeads::read_for(paths, base.roster(), me).await;
        Ok(Self {
            agent,
            admin,
            anchor,
            authority: SessionSigner::Leased(Box::new(signer)),
            mesh,
            me,
            base,
            heads,
            clock,
            go_on: false,
        })
    }

    /// Step 1 delegating roster signing over `AF_UNIX` to `hopak-signerd` so `hopak-web` and
    /// `hopak-mcp` never load `authority.key` into their address space.
    pub(crate) async fn open_with_remote(
        paths: &Paths,
        client: SignerClient,
        scope: String,
        public_key: SigPublicKey,
        out: &mut impl Write,
        clock: Clock,
    ) -> anyhow::Result<Self> {
        let mut agent = LocalClient::connect(&paths.agent_socket)
            .await
            .context("the local agent is not reachable")?;
        let (mesh, _) = fetch(&mut agent).await?;
        let Some((mesh, me)) = mesh else {
            bail!("the local agent belongs to no mesh yet: run hopak admin init");
        };
        let admin = AdminDir::new(&paths.admin_dir);
        let mut anchor = admin
            .public_key()
            .ok()
            .flatten()
            .unwrap_or_else(|| public_key.clone());
        let base = load_base(
            &mut agent,
            paths,
            &admin,
            &mut anchor,
            &public_key,
            false,
            mesh,
            out,
        )
        .await?;
        let heads = PeerHeads::read_for(paths, base.roster(), me).await;
        Ok(Self {
            agent,
            admin,
            anchor,
            authority: SessionSigner::Remote {
                client,
                scope,
                public_key,
            },
            mesh,
            me,
            base,
            heads,
            clock,
            go_on: false,
        })
    }

    /// Step 1 again, with the key already unsealed: a new connection to the agent and its roster verified
    /// once more, for a change signed long after [`Self::open`], such as the confirmation at the end of an
    /// invite's wait.
    pub(crate) async fn reload(
        &mut self,
        paths: &Paths,
        sign: &SignArgs,
        console: &mut dyn Console,
        out: &mut impl Write,
    ) -> anyhow::Result<()> {
        let mut agent = LocalClient::connect(&paths.agent_socket)
            .await
            .context("the local agent is not reachable")?;
        let base = load_base(
            &mut agent,
            paths,
            &self.admin,
            &mut self.anchor,
            self.authority.public_key(),
            false,
            self.mesh,
            out,
        )
        .await?;
        self.agent = agent;
        self.base = base;
        self.heads = PeerHeads::read_for(paths, self.base.roster(), self.me).await;
        self.fresh_enough(sign, console, out)
    }

    /// The stale-base check of section 4.6, before anything is signed: a base that lists other agent nodes
    /// wants `--force` while the local agent has received no `Head` from any of them since it started, or
    /// while one of them announced a roster the base is not ([`PeerHeads::stale`]). On a terminal, nodes
    /// that were only silent are named and the owner is asked instead; a yes holds for the rest of the
    /// command (decision-log row 142). A node that announced another roster is never asked about.
    pub(crate) fn fresh_enough(
        &mut self,
        sign: &SignArgs,
        console: &mut dyn Console,
        out: &mut impl Write,
    ) -> anyhow::Result<()> {
        if sign.force {
            return Ok(());
        }
        let Some(stale) = self.heads.stale(self.base.roster(), self.me) else {
            return Ok(());
        };
        if matches!(stale, StaleBase::NoHead { .. }) && (self.go_on || go_on_anyway(&stale, console, out)?) {
            self.go_on = true;
            return Ok(());
        }
        bail!("{stale}: {}", stale.advice());
    }

    /// The roster that follows the base once `message` holds its edits, not yet signed.
    pub(crate) fn successor(&self, message: wire::Roster) -> anyhow::Result<Roster> {
        roster::successor(self.base.roster(), message, self.clock.now())
    }

    /// Step 2: signs base + 1 with the edits of `message` and hands it to the local agent.
    pub(crate) async fn sign_and_hand(
        &mut self,
        message: wire::Roster,
        out: &mut impl Write,
    ) -> anyhow::Result<(Roster, wire::Signed)> {
        let roster = self.successor(message)?;
        let signed = self.sign_roster(&roster, out).await?;
        Ok((roster, signed))
    }

    /// Step 2 for a roster [`Self::successor`] made: [`Self::sign_and_record`], then
    /// [`Self::hand_signed`].
    pub(crate) async fn sign_roster(
        &mut self,
        roster: &Roster,
        out: &mut impl Write,
    ) -> anyhow::Result<wire::Signed> {
        let signed = self.sign_and_record(roster, out).await?;
        self.hand_signed(&signed, roster.serial(), out).await?;
        Ok(signed)
    }

    /// The first half of step 2: refuses a serial `last-signed` holds with other content, signs, and
    /// records the roster in `last-signed`. From here on the roster exists: the next admin command hands it
    /// to the agent again if the agent did not take it.
    pub(crate) async fn sign_and_record(
        &mut self,
        roster: &Roster,
        out: &mut impl Write,
    ) -> anyhow::Result<wire::Signed> {
        let serial = roster.serial();
        let signed = match &mut self.authority {
            SessionSigner::Remote { client, scope, .. } => client.sign_roster(scope, roster).await?,
            SessionSigner::Local(local_signer) => {
                sign_local_and_record(&self.admin, self.base.roster().serial(), local_signer, roster)?
            }
            SessionSigner::Leased(leased_signer) => sign_local_and_record(
                &self.admin,
                self.base.roster().serial(),
                &mut **leased_signer,
                roster,
            )?,
        };
        writeln!(out, "signed: roster {serial}")?;
        Ok(signed)
    }

    /// The second half of step 2: hands a roster signed here to the local agent.
    pub(crate) async fn hand_signed(
        &mut self,
        signed: &wire::Signed,
        serial: Serial,
        out: &mut impl Write,
    ) -> anyhow::Result<()> {
        hand_to_agent(&mut self.agent, signed, serial).await?;
        writeln!(out, "agent: holds roster {serial}")?;
        Ok(())
    }

    /// Steps 3 and 4.
    pub(crate) async fn finish(
        &self,
        paths: &Paths,
        signed: &wire::Signed,
        serial: Serial,
        out: &mut impl Write,
    ) -> anyhow::Result<CoordVerdict> {
        self.finish_saying(paths, signed, serial, devices_behind, out)
            .await
    }

    /// Steps 3 and 4, with `behind` for the line about an agent whose devices did not take the roster: what
    /// the owner of this change needs to know then, such as that a removed peer may still be installed
    /// ([`devices_behind`]).
    pub(crate) async fn finish_saying(
        &self,
        paths: &Paths,
        signed: &wire::Signed,
        serial: Serial,
        behind: fn(&serde_json::Value, Serial) -> Option<String>,
        out: &mut impl Write,
    ) -> anyhow::Result<CoordVerdict> {
        // The agent answers once its devices took the roster or failed to; a failure is retried, and the
        // owner of the change needs to know what it leaves in place until then.
        if let Ok(status) = crate::status::fetch(&paths.agent_socket).await
            && let Some(line) = behind(&status, serial)
        {
            writeln!(out, "{line}")?;
        }
        let verdict =
            submit_to_coordinator(paths, signed, serial, self.mesh, self.authority.public_key()).await;
        report_coordinator(out, &verdict, serial)?;
        let roster = Roster::from_payload(signed.payload.clone()).context("the roster signed here")?;
        writeln!(out, "{}", self.peers_answer(paths, &roster).await)?;
        Ok(verdict)
    }

    /// The peers' part of step 4: how many other agent nodes of `roster` announce it in their `Head`. The
    /// agent sent its `Head` at once to every peer with a live session (section 4.6, step 2), and each of
    /// them syncs and announces the roster it took, so the answer waits up to [`ANSWER_WAIT`] for the peers
    /// that were live when the change began, and for no other. It looks first after [`ANSWER_LOOK`]: a
    /// look at once would race the peers' answers.
    async fn peers_answer(&self, paths: &Paths, roster: &Roster) -> String {
        let others = other_nodes(roster, self.me);
        if others.is_empty() {
            return "peers: the roster lists no other agent node".to_owned();
        }
        let awaited: Vec<NodeId> = self.heads.live().filter(|node| others.contains(node)).collect();
        let deadline = tokio::time::Instant::now() + ANSWER_WAIT;
        let heads = loop {
            if !awaited.is_empty() {
                tokio::time::sleep(ANSWER_LOOK).await;
            }
            let heads = PeerHeads::read(paths).await;
            let all = awaited.iter().all(|node| heads.announces(*node, roster));
            if all || tokio::time::Instant::now() >= deadline {
                break heads;
            }
        };
        let answered = others
            .iter()
            .filter(|node| heads.announces(**node, roster))
            .count();
        format!(
            "peers: {answered} of {} other agent node(s) announce roster {}",
            others.len(),
            roster.serial()
        )
    }
}

/// How long step 4 waits for the peers that were live to announce the new roster.
const ANSWER_WAIT: Duration = Duration::from_secs(3);

fn sign_local_and_record(
    admin: &AdminDir,
    base_serial: Serial,
    signer: &mut impl AuthoritySigner,
    roster: &Roster,
) -> anyhow::Result<wire::Signed> {
    let serial = roster.serial();
    let hash = roster_hash(roster);
    if let Some((last, last_hash)) = admin.last_signed()?
        && serial <= last
        && hash != last_hash
    {
        bail!(
            "roster {last} was signed here already, and the local agent holds only {base_serial}: it is \
             behind; refusing to sign serial {serial} with other content (DESIGN.md section 3.2)"
        );
    }
    let signed_wire = signer.sign_roster(roster).context("signing roster")?.into_wire();
    admin.record_signed(serial, hash, &signed_wire)?;
    Ok(signed_wire)
}
/// How often it looks.
const ANSWER_LOOK: Duration = Duration::from_millis(250);

/// The first part of step 1: a connection to the local agent, the mesh and node id it holds, and the
/// authority key unsealed with the passphrase. Its public key is kept beside it, for the commands that sign
/// nothing ([`read_base`]).
async fn connect_and_unseal(
    paths: &Paths,
    passphrase_file: Option<PathBuf>,
    key_file: Option<&Path>,
) -> anyhow::Result<(
    LocalClient,
    AdminDir,
    SigPublicKey,
    LocalAuthoritySigner,
    MeshId,
    NodeId,
)> {
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let (mesh, _) = fetch(&mut agent).await?;
    let Some((mesh, me)) = mesh else {
        bail!("the local agent belongs to no mesh yet: run hopak admin init");
    };
    let admin = AdminDir::new(&paths.admin_dir);
    let custody = if let Some(path) = key_file {
        inspect_signer_file(path)
    } else {
        admin.custody_info()
    };
    let passphrase = if custody.mode == CustodyMode::TpmPcrOnly {
        None
    } else {
        Some(PassphraseSource::from_option(passphrase_file).read(custody.mode.unlock_prompt(), false)?)
    };
    let (anchor, authority) = if let Some(path) = key_file {
        let authority = crate::authority::open_signer_file(path, passphrase.as_ref(), Some(mesh))?;
        let anchor = admin
            .public_key()?
            .unwrap_or_else(|| authority.public_key().clone());
        (anchor, authority)
    } else {
        let authority = admin.open_signer(passphrase.as_ref(), Some(mesh))?;
        let anchor = if let Ok(Some(kept)) = admin.public_key() {
            kept
        } else {
            let pub_key = authority.public_key().clone();
            admin.keep_public_key(&pub_key)?;
            pub_key
        };
        (anchor, authority)
    };
    Ok((agent, admin, anchor, authority, mesh, me))
}

/// The authority's public key for a command that signs nothing: the one kept beside the sealed key, or, in
/// an admin directory from before it was kept there, the sealed key's, which is then kept, so that the
/// passphrase is asked for once (decision-log row 121).
pub(crate) fn kept_public_key(
    admin: &AdminDir,
    passphrase_file: Option<PathBuf>,
    out: &mut impl Write,
) -> anyhow::Result<SigPublicKey> {
    if let Some(key) = admin.public_key()? {
        return Ok(key);
    }
    let custody = admin.custody_info();
    let passphrase = if custody.mode == CustodyMode::TpmPcrOnly {
        None
    } else {
        Some(PassphraseSource::from_option(passphrase_file).read(custody.mode.unlock_prompt(), false)?)
    };
    let key = admin.open_signer(passphrase.as_ref(), None)?.public_key().clone();
    admin.keep_public_key(&key)?;
    writeln!(
        out,
        "admin: kept the authority's public key in {}; policy check and plan read it from now on, without \
         the passphrase",
        admin.public_key_path().display()
    )?;
    Ok(key)
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(items: &[String]) -> String {
    match items.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// On a terminal, for a base whose other agent nodes were only silent: says so, says when going on is safe,
/// and asks (decision-log row 142). `false` unless standard input and output are both terminals, which then
/// wants `--force`.
fn go_on_anyway(stale: &StaleBase, console: &mut dyn Console, out: &mut impl Write) -> anyhow::Result<bool> {
    if !console.can_ask() {
        return Ok(false);
    }
    writeln!(out, "{stale}.")?;
    write!(
        out,
        "It may be off or asleep. Going on is safe unless another computer also signs changes to this mesh, \
         with a copy of the authority key. Go on anyway? type yes: "
    )?;
    out.flush()?;
    let answer = console.read_answer().context("reading the answer")?;
    Ok(answer == "yes")
}

/// The members of `roster` besides `me`: the other agent nodes of section 4.6.
fn other_nodes(roster: &Roster, me: NodeId) -> Vec<NodeId> {
    roster
        .members()
        .iter()
        .map(Member::node_id)
        .filter(|node| *node != me)
        .collect()
}

/// One other agent node as the local agent's gossip shows it (decision-log row 131).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerHead {
    node: NodeId,
    /// Its name in the agent's roster, as the agent wrote it.
    name: Option<String>,
    /// Whether its WireGuard session is live, so that the agent sends it its `Head`.
    live: bool,
    /// The serial and the hash, in hex, of the last `Head` the agent received from it since it started.
    head: Option<(Serial, String)>,
}

/// The `Head`s the local agent exchanged with other agent nodes since it started, as its status shows them
/// (`gossip.peers`, decision-log row 131): the evidence of the stale-base check of DESIGN.md section 4.6. A
/// status that cannot be read, or shows no gossip, shows no `Head`, so the check then wants `--force`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerHeads(Vec<PeerHead>);

impl PeerHeads {
    /// What the status document `status` shows. An entry it cannot read is left out.
    pub fn from_status(status: &serde_json::Value) -> Self {
        let peers = status
            .get("gossip")
            .and_then(|gossip| gossip.get("peers"))
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        Self(peers.iter().filter_map(PeerHead::from_status).collect())
    }

    /// The local agent's, for a change built on `base`: none when `base` lists no other agent node, which
    /// needs no `Head`, so that a hub alone reads no status.
    async fn read_for(paths: &Paths, base: &Roster, me: NodeId) -> Self {
        if other_nodes(base, me).is_empty() {
            return Self::default();
        }
        Self::read(paths).await
    }

    /// The local agent's, or none when its status cannot be read.
    async fn read(paths: &Paths) -> Self {
        crate::status::fetch(&paths.agent_socket)
            .await
            .map(|status| Self::from_status(&status))
            .unwrap_or_default()
    }

    /// Why a change built on `base` may be stale (DESIGN.md section 4.6), or `None`: the base lists other
    /// agent nodes and the agent received a `Head` from none of them since it started, or one of them
    /// announced a higher serial than the base's, or another roster of its serial. A `Head` of a node the
    /// base does not list counts for nothing.
    pub fn stale(&self, base: &Roster, me: NodeId) -> Option<StaleBase> {
        let others = other_nodes(base, me);
        if others.is_empty() {
            return None;
        }
        let hash = hex(roster_hash(base).as_bytes());
        let heard: Vec<(&PeerHead, Serial, &str)> = self
            .0
            .iter()
            .filter(|peer| others.contains(&peer.node))
            .filter_map(|peer| {
                peer.head
                    .as_ref()
                    .map(|(serial, hash)| (peer, *serial, hash.as_str()))
            })
            .collect();
        let newer = heard.iter().find(|(_, serial, theirs)| {
            *serial > base.serial() || (*serial == base.serial() && !theirs.eq_ignore_ascii_case(&hash))
        });
        if let Some((peer, serial, _)) = newer {
            return Some(StaleBase::Announced {
                name: peer.name.clone(),
                node: peer.node,
                serial: *serial,
                base: base.serial(),
            });
        }
        heard.is_empty().then(|| StaleBase::NoHead {
            silent: others
                .iter()
                .map(|node| {
                    let name = base.members().iter().find(|member| member.node_id() == *node);
                    (name.map(|member| member.name().to_string()), *node)
                })
                .collect(),
        })
    }

    /// The nodes whose sessions are live.
    fn live(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.0.iter().filter(|peer| peer.live).map(|peer| peer.node)
    }

    /// Whether `node`'s last `Head` names `roster`.
    fn announces(&self, node: NodeId, roster: &Roster) -> bool {
        let hash = hex(roster_hash(roster).as_bytes());
        self.0.iter().any(|peer| {
            peer.node == node
                && peer.head.as_ref().is_some_and(|(serial, theirs)| {
                    *serial == roster.serial() && theirs.eq_ignore_ascii_case(&hash)
                })
        })
    }
}

impl PeerHead {
    /// One entry of `gossip.peers`.
    fn from_status(peer: &serde_json::Value) -> Option<Self> {
        let node = peer.get("node_id")?.as_u64()?;
        let node = NodeId::try_from(u16::try_from(node).ok()?).ok()?;
        let received = peer.get("head_received_at").is_some_and(|at| !at.is_null());
        let head = received
            .then(|| {
                let serial = peer.get("serial")?.as_u64()?;
                let hash = peer.get("hash")?.as_str()?;
                Some((Serial::from(serial), hash.to_owned()))
            })
            .flatten();
        Some(Self {
            node,
            name: peer
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            live: peer.get("live").and_then(serde_json::Value::as_bool) == Some(true),
            head,
        })
    }
}

/// Why a base may be stale (DESIGN.md section 4.6): a signing command then wants `--force`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleBase {
    /// The base lists other agent nodes, and the local agent received a `Head` from none of them since it
    /// started.
    NoHead {
        /// Each of them: its name in the base, and its node id.
        silent: Vec<(Option<String>, NodeId)>,
    },
    /// An agent node the base lists announced roster `serial`, above the base's, or another roster of its
    /// serial.
    Announced {
        /// Its name, as the local agent's status gives it.
        name: Option<String>,
        /// Its node id.
        node: NodeId,
        /// The serial it announced.
        serial: Serial,
        /// The base's serial.
        base: Serial,
    },
}

impl StaleBase {
    /// What to do about it.
    pub const fn advice(&self) -> &'static str {
        match self {
            Self::NoHead { .. } => {
                "it may be off or asleep; run again once the local agent has received a Head from one of \
                 them, which a peer with a live session sends at least every 60 s, also after this agent \
                 restarted (hopak status shows its gossip), or with --force"
            }
            Self::Announced { .. } => "the local agent syncs with it: run again in a moment, or with --force",
        }
    }
}

impl fmt::Display for StaleBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHead { silent } => {
                let names: Vec<String> = silent
                    .iter()
                    .map(|(name, node)| match name {
                        Some(name) => format!("\"{}\" (node {node})", printable(name)),
                        None => format!("node {node}"),
                    })
                    .collect();
                let (verb, them) = if names.len() == 1 {
                    ("has", "it")
                } else {
                    ("have", "any of them")
                };
                write!(
                    f,
                    "{} {verb} not been heard from: the local agent has received no Head from {them} since \
                     it started, so the base may be stale (DESIGN.md section 4.6)",
                    and_list(&names)
                )
            }
            Self::Announced {
                name,
                node,
                serial,
                base,
            } => {
                let name = name
                    .as_deref()
                    .map_or_else(|| "a node".to_owned(), |name| format!("\"{}\"", printable(name)));
                let which = if serial == base {
                    format!("another roster of serial {serial} than the base's")
                } else {
                    format!("roster {serial}, newer than the base, roster {base}")
                };
                write!(
                    f,
                    "{name} (node {node}) announced {which}, so the base is stale (DESIGN.md section 4.6)"
                )
            }
        }
    }
}

/// Step 1 for a command that signs nothing (`policy check` and `policy plan`): the base that the next
/// signing command builds on, with the node id of this host. The agent's rosters are verified under the
/// authority's public key kept beside the sealed key ([`kept_public_key`]), which stays sealed. When the
/// agent holds less than `last-signed` names, the base is the roster kept beside it after the agent's, the
/// copy checked as [`hand_again`] checks it: the next signing command hands that roster again and builds on
/// it. Nothing is handed to the agent or the coordinator (decision-log row 121).
pub(crate) async fn read_base(
    paths: &Paths,
    passphrase_file: Option<PathBuf>,
    out: &mut impl Write,
) -> anyhow::Result<(Base, NodeId)> {
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let (held_mesh, mut update) = fetch(&mut agent).await?;
    drop(agent);
    let Some((mesh, me)) = held_mesh else {
        bail!("the local agent belongs to no mesh yet: run hopak admin init");
    };
    let admin = AdminDir::new(&paths.admin_dir);
    let authority = kept_public_key(&admin, passphrase_file, out)?;
    let base = Base::verify(mesh, authority.clone(), update.clone()).with_context(|| {
        format!(
            "verifying the local agent's roster under the authority key kept in {}",
            admin.public_key_path().display()
        )
    })?;
    let held = base.roster().serial();
    let Some((last, last_hash)) = admin.last_signed()?.filter(|(last, _)| held < *last) else {
        writeln!(out, "base: roster {held} from the local agent")?;
        return Ok((base, me));
    };
    let mut signers = vec![authority.clone()];
    signers.extend_from_slice(base.roster().authorities());
    update
        .roster_path
        .push(kept_copy(&admin, mesh, &signers, held, last, last_hash)?);
    let follows = || {
        format!(
            "roster {last} as kept in {} does not follow the local agent's roster {held}",
            admin.signed_roster_path().display()
        )
    };
    let base = Base::verify(mesh, authority, update).with_context(follows)?;
    if base.roster().serial() != last {
        bail!("{}", follows());
    }
    writeln!(
        out,
        "agent: holds roster {held}; roster {last} was signed here and did not reach it: the next signing \
         command hands it again and builds on it"
    )?;
    writeln!(out, "base: roster {} as signed here", base.roster().serial())?;
    Ok((base, me))
}

/// The verified base from the local agent (step 1): its roster checked against the authority key, and the
/// roster `last-signed` names handed to it again if it lost it. The stale-base check of section 4.6 is
/// [`Session::fresh_enough`], which every command makes before it signs.
#[expect(
    clippy::too_many_arguments,
    reason = "base loading threads agent, paths, admin dir, anchor repair flag, signer key, mesh, and output"
)]
async fn load_base(
    agent: &mut LocalClient,
    paths: &Paths,
    admin: &AdminDir,
    anchor: &mut SigPublicKey,
    signer_pub: &SigPublicKey,
    repair_kept: bool,
    mesh: MeshId,
    out: &mut impl Write,
) -> anyhow::Result<Base> {
    let (held_mesh, update) = fetch(agent).await?;
    if held_mesh.map(|(held, _)| held) != Some(mesh) {
        bail!("the local agent no longer belongs to mesh {mesh}");
    }
    let mut base = match Base::verify(mesh, anchor.clone(), update.clone()) {
        Ok(base) => base,
        Err(anchor_err) if anchor != signer_pub => {
            if let Ok(base) = Base::verify(mesh, signer_pub.clone(), update) {
                if repair_kept {
                    admin.keep_public_key(signer_pub)?;
                }
                *anchor = signer_pub.clone();
                base
            } else {
                return Err(anchor_err);
            }
        }
        Err(err) => return Err(err),
    };
    let held = base.roster().serial();
    let mut signers = vec![anchor.clone(), signer_pub.clone()];
    signers.extend_from_slice(base.roster().authorities());
    // In remote `hopak-signerd` mode, `admin_dir` may only be readable by `hopak-signer`; ignore a
    // permission error on `last-signed` when no local copy is accessible.
    let re_handed = match admin.last_signed() {
        Ok(_) => hand_again(agent, admin, mesh, &signers, held, out).await?,
        Err(_) => None,
    };
    if let Some((serial, signed)) = re_handed {
        let (_, update) = fetch(agent).await?;
        base = Base::verify(mesh, anchor.clone(), update)?;
        let verdict = submit_to_coordinator(paths, &signed, serial, mesh, signer_pub).await;
        report_coordinator(out, &verdict, serial)?;
    }
    writeln!(
        out,
        "base: roster {} from the local agent",
        base.roster().serial()
    )?;
    Ok(base)
}

/// Hands the local agent the roster that `last-signed` names, from the copy kept beside it, when the agent
/// holds an older serial (`held`): the roster was signed here and did not reach it, or it could not keep
/// it. The copy is handed exactly as it was signed, after it verifies under one of `authorities` and matches
/// the serial and hash in `last-signed`; nothing new is signed for that serial (DESIGN.md section 3.2,
/// decision-log row 99). The serial and the roster, when the agent took it.
async fn hand_again(
    agent: &mut LocalClient,
    admin: &AdminDir,
    mesh: MeshId,
    authorities: &[SigPublicKey],
    held: Serial,
    out: &mut impl Write,
) -> anyhow::Result<Option<(Serial, wire::Signed)>> {
    let Some((last, last_hash)) = admin.last_signed()? else {
        return Ok(None);
    };
    if held >= last {
        return Ok(None);
    }
    let signed = kept_copy(admin, mesh, authorities, held, last, last_hash)?;
    writeln!(
        out,
        "agent: holds roster {held}; roster {last} was signed here and did not reach it: handing it again"
    )?;
    hand_to_agent(agent, &signed, last).await?;
    writeln!(out, "agent: holds roster {last}")?;
    Ok(Some((last, signed)))
}

/// The copy of roster `last` kept beside `last-signed`, for an agent that holds only `held`: refused unless
/// it verifies under one of `authorities` and has the serial and the hash `last-signed` names (`last_hash`),
/// and returned exactly as it was signed.
fn kept_copy(
    admin: &AdminDir,
    mesh: MeshId,
    authorities: &[SigPublicKey],
    held: Serial,
    last: Serial,
    last_hash: RosterHash,
) -> anyhow::Result<wire::Signed> {
    let path = admin.signed_roster_path();
    let Some(signed) = admin.signed_roster()? else {
        bail!(
            "roster {last} was signed here already, and the local agent holds only {held}: it is behind, and \
             no copy of roster {last} is kept in {} to hand it again; refusing to sign serial {last} with \
             other content (DESIGN.md section 3.2)",
            path.display()
        );
    };
    let parsed = Signed::<Roster>::from_wire(signed.clone())
        .with_context(|| format!("the copy of roster {last} in {} does not verify", path.display()))?;
    let authority_key = authorities
        .iter()
        .find(|key| key.key_id() == parsed.key_id())
        .or_else(|| authorities.first())
        .with_context(|| format!("no authority key to verify {}", path.display()))?;
    let copy = parsed
        .verify(mesh, authority_key.clone())
        .with_context(|| format!("the copy of roster {last} in {} does not verify", path.display()))?;
    if copy.object().serial() != last || roster_hash(copy.object()) != last_hash {
        bail!(
            "{} holds roster {}, not roster {last} that last-signed names; refusing to sign anything",
            path.display(),
            copy.object().serial()
        );
    }
    Ok(signed)
}

/// The report line for an agent whose devices did not take the roster it holds, from its status document.
pub fn devices_behind(status: &serde_json::Value, serial: Serial) -> Option<String> {
    let error = printable(status.get("apply_error")?.as_str()?);
    Some(format!(
        "agent: its devices are not at roster {serial} yet, and it keeps trying: {error}; until they are, a \
         removed peer may still be installed (hopak status shows when they are)"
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

/// `hopak admin init` (DESIGN.md section 15.1, step 3). Roster 1 is signed at `runner`'s clock, and the
/// authority key, the mesh id and the mesh prefix are drawn from its random source; the salt and the nonce
/// that seal the key in its file come from the operating system ([`AdminDir::create_key`]).
const TPM_INIT_PIN_PROMPT: &str = "owner PIN for the TPM 2.0 authority key (min 8 chars): ";

/// Desired authority key custody when initializing a new mesh (`hopak admin init` and `hopak-web`).
pub(crate) enum InitCustody {
    /// Hardware TPM 2.0 `HybridP256MlDsa87` bound to PCR `[0, 2, 7]` (PIN-less when `pin` is `None`).
    Tpm {
        pin: Option<hopak_trust::Passphrase>,
        seal_params: SealParams,
        mock_tpm_state: bool,
    },
    /// Software post-quantum `HybridEd25519MlDsa87` sealed in `hpkseal` v2 (`authority.key`).
    SoftwareHybrid {
        passphrase: hopak_trust::Passphrase,
        seal_params: SealParams,
    },
    /// Legacy software `Ed25519` sealed in `hpkseal` v2 (`authority.key`; for compatibility/tests).
    LegacyEd25519 {
        passphrase: hopak_trust::Passphrase,
        seal_params: SealParams,
    },
}

/// `hopak admin init`: creates a new mesh and initializes its authority key (TPM 2.0 +
/// `HybridP256MlDsa87` PCR-only by default when `/dev/tpmrm0` is available, falling back to
/// `HybridEd25519MlDsa87` sealed in `hpkseal` v2).
pub async fn init(
    paths: &Paths,
    args: &InitArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let admin = AdminDir::new(&paths.admin_dir);
    if admin.has_key() {
        bail!(
            "an authority key exists in {}: this host has created a mesh already",
            paths.admin_dir.display()
        );
    }
    let mut agent_precheck = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable; start hopakd first")?;
    if let (Some((mesh, node)), _) = fetch(&mut agent_precheck).await? {
        bail!("the local agent belongs to mesh {mesh} as node {node} already");
    }
    drop(agent_precheck);

    let use_tpm = if args.legacy_ed25519 || args.software {
        false
    } else if args.mock_tpm_state || args.tpm_pin {
        true
    } else if args.passphrase_file.is_some() {
        false
    } else {
        hopak_keystore::tpm_hardware_available()
    };

    let custody = if use_tpm {
        let want_pin = args.tpm_pin || args.passphrase_file.is_some();
        if want_pin {
            let source = PassphraseSource::from_option(args.passphrase_file.clone());
            let seal_params = adaptive_seal_params(&source);
            let pin = source.read_for_tpm_pin(TPM_INIT_PIN_PROMPT, true)?;
            InitCustody::Tpm {
                pin: Some(pin),
                seal_params,
                mock_tpm_state: args.mock_tpm_state,
            }
        } else {
            InitCustody::Tpm {
                pin: None,
                seal_params: SealParams::RFC9106_SECOND,
                mock_tpm_state: args.mock_tpm_state,
            }
        }
    } else {
        let source = PassphraseSource::from_option(args.passphrase_file.clone());
        let seal_params = adaptive_seal_params(&source);
        let passphrase = source.read_for_software_seal(PROMPT, false)?;
        if args.legacy_ed25519 {
            InitCustody::LegacyEd25519 {
                passphrase,
                seal_params,
            }
        } else {
            InitCustody::SoftwareHybrid {
                passphrase,
                seal_params,
            }
        }
    };

    let is_tpm = matches!(custody, InitCustody::Tpm { .. });
    let _created = init_with_custody(paths, args, custody, &runner.random, &runner.clock, out).await?;
    if is_tpm {
        writeln!(
            out,
            "\nTPM 2.0 hardware custody is active in {}: keep an offline backup root key via \
             `hopak admin authority add` + `split-recovery` so hardware replacement or BIOS/PCR changes \
             never lock you out.",
            admin.tpm_bundle_path().display()
        )?;
    } else {
        writeln!(
            out,
            "\nCopy {} off this machine and write the passphrase down: without both, nothing can be signed \
             and the only recovery is a new mesh.",
            admin.key_path().display()
        )?;
    }
    writeln!(
        out,
        "\nNext steps:\n  \
         1. Check firewall & forwarding:  sudo hopak doctor   (and: sudo hopak setup --ufw --nm)\n  \
         2. Add a phone or laptop (QR):   sudo hopak admin device add my-phone\n  \
         3. Open the terminal dashboard:  sudo hopak dash"
    )?;
    Ok(())
}

/// Core `init` workflow shared by `hopak admin init` and `hopak-web` (`POST /api/v1/hub/init`).
///
/// Seals `authority.key` or provisions `authority.tpm` inside `spawn_blocking` so Argon2id, TPM
/// ESAPI calls, and `fsync` never block Tokio workers.
pub(crate) async fn init_with_custody(
    paths: &Paths,
    args: &InitArgs,
    custody: InitCustody,
    random_src: &Random,
    clock: &Clock,
    out: &mut impl Write,
) -> anyhow::Result<(LocalAuthoritySigner, MeshId, hopak_proto::Mesh4, Endpoint, Serial)> {
    let admin = AdminDir::new(&paths.admin_dir);
    if admin.has_key() {
        bail!(
            "an authority key exists in {}: this host has created a mesh already",
            paths.admin_dir.display()
        );
    }
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable; start hopakd first")?;
    if let (Some((mesh, node)), _) = fetch(&mut agent).await? {
        bail!("the local agent belongs to mesh {mesh} as node {node} already");
    }

    let (mesh, mesh4) = new_mesh_ids(random_src)?;
    let now = clock.now();
    admin.prepare()?;

    let (mut signer, sealed_artifact) = prepare_init_signer(&admin, custody, mesh, random_src).await?;
    let pub_key = signer.public_key().clone();
    preflight(mesh, &pub_key, mesh4, args, now)?;

    let request = wire::LocalRequest::from(Req::Init(wire::LocalInit {
        mesh_id: mesh.into(),
        node_id: roster::HUB.into(),
        authority_pub: pub_key.to_wire(),
    }));
    let reply = agent
        .request(&request)
        .await
        .context("giving the local agent its mesh")?;
    let done = match reply.reply {
        Some(Reply::InitDone(done)) => done,
        Some(Reply::Notice(notice)) => bail!("the local agent refused init: {}", printable(&notice.text)),
        other => bail!("the local agent answered init with {other:?}"),
    };
    let identity =
        SigPublicKey::try_from(done.identity_pub.as_slice()).context("the agent's identity key")?;
    let record_wire = done.record.context("the local agent sent no node record")?;
    let record = Signed::<NodeRecord>::from_wire(record_wire.clone())
        .and_then(|record| record.verify(mesh, identity.clone()))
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

    let message = roster::init_roster(mesh, &pub_key, mesh4, &args.name, &identity, &endpoint, now);
    let payload = hopak_proto::signed::encode_payload(&message).context("encoding roster 1")?;
    let roster = Roster::from_payload(payload).context("roster 1 breaks a rule")?;
    let signed_wire = signer
        .sign_roster(&roster)
        .context("signing roster 1 with the new authority key")?
        .into_wire();
    let serial = roster.serial();
    let hash = roster_hash(&roster);
    persist_init_authority(
        &admin,
        sealed_artifact,
        mesh,
        &pub_key,
        serial,
        hash,
        &signed_wire,
        signer.custody_mode(),
        out,
    )
    .await?;
    writeln!(
        out,
        "signed: roster {serial}: mesh4 {mesh4}, hub {:?} with every role, devices reach it at {endpoint}",
        args.name
    )?;
    hand_to_agent(&mut agent, &signed_wire, serial).await?;
    writeln!(out, "agent: holds roster {serial}")?;

    give_coordinator_the_mesh(paths, mesh, &pub_key, &signed_wire, &record_wire, out).await;
    Ok((signer, mesh, mesh4, endpoint, serial))
}

#[expect(
    clippy::too_many_arguments,
    reason = "persisting init authority needs admin dir, artifact, mesh, pubkey, serial, hash, wire, mode, out"
)]
async fn persist_init_authority(
    admin: &AdminDir,
    sealed_artifact: InitSealedArtifact,
    mesh: MeshId,
    pub_key: &SigPublicKey,
    serial: Serial,
    hash: RosterHash,
    signed_wire: &wire::Signed,
    custody_mode: CustodyMode,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let admin_for_save = admin.clone();
    let pub_for_save = pub_key.clone();
    let signed_for_save = signed_wire.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        match sealed_artifact {
            InitSealedArtifact::TpmBundle(bytes) => {
                write_atomic_0600(&admin_for_save.tpm_bundle_path(), &bytes)?;
            }
            InitSealedArtifact::Software {
                signer: sw,
                passphrase,
                seal_params,
            } => {
                admin_for_save.create_software_signer(&sw, &passphrase, Some(mesh), seal_params)?;
            }
        }
        admin_for_save.keep_public_key(&pub_for_save)?;
        admin_for_save.record_signed(serial, hash, &signed_for_save)?;
        Ok(())
    })
    .await
    .context("saving authority key task panicked")??;

    match custody_mode {
        CustodyMode::TpmPcrOnly => writeln!(
            out,
            "authority key: TPM 2.0 {} (PCR [0, 2, 7], PIN-less) saved in {}",
            pub_key.alg(),
            admin.tpm_bundle_path().display()
        )?,
        CustodyMode::TpmPin => writeln!(
            out,
            "authority key: TPM 2.0 {} (PCR [0, 2, 7] + owner PIN) saved in {}",
            pub_key.alg(),
            admin.tpm_bundle_path().display()
        )?,
        CustodyMode::SoftwareV2 | CustodyMode::SoftwareV1 | CustodyMode::None => writeln!(
            out,
            "authority key: sealed {} (hpkseal v2) in {}",
            pub_key.alg(),
            admin.key_path().display()
        )?,
    }
    Ok(())
}

enum InitSealedArtifact {
    TpmBundle(Vec<u8>),
    Software {
        signer: SoftwareAuthoritySigner,
        passphrase: hopak_trust::Passphrase,
        seal_params: SealParams,
    },
}

async fn prepare_init_signer(
    admin: &AdminDir,
    custody: InitCustody,
    mesh: MeshId,
    random_src: &Random,
) -> anyhow::Result<(LocalAuthoritySigner, InitSealedArtifact)> {
    match custody {
        InitCustody::Tpm {
            pin,
            seal_params,
            mock_tpm_state,
        } => {
            let admin_clone = admin.clone();
            let (signer, encoded) = tokio::task::spawn_blocking(move || {
                provision_tpm_signer(&admin_clone, pin, Some(mesh), seal_params, mock_tpm_state)
            })
            .await
            .context("TPM provisioning worker panicked")??;
            Ok((signer, InitSealedArtifact::TpmBundle(encoded)))
        }
        InitCustody::SoftwareHybrid {
            passphrase,
            seal_params,
        } => {
            let mut ed_seed = [0_u8; 32];
            let mut pq_seed = [0_u8; 32];
            random_src.fill(&mut ed_seed, "the hybrid Ed25519 authority seed")?;
            random_src.fill(&mut pq_seed, "the hybrid ML-DSA-87 authority seed")?;
            let signer = SoftwareAuthoritySigner::from_hybrid_ed25519_mldsa87_seeds(ed_seed, pq_seed)
                .context("generating HybridEd25519MlDsa87 authority key")?;
            let signer_copy = SoftwareAuthoritySigner::from_hybrid_ed25519_mldsa87_seeds(ed_seed, pq_seed)
                .context("cloning HybridEd25519MlDsa87 authority key for sealing")?;
            ed_seed.zeroize();
            pq_seed.zeroize();
            Ok((
                LocalAuthoritySigner::Software(signer),
                InitSealedArtifact::Software {
                    signer: signer_copy,
                    passphrase,
                    seal_params,
                },
            ))
        }
        InitCustody::LegacyEd25519 {
            passphrase,
            seal_params,
        } => {
            let mut secret = [0_u8; 32];
            random_src.fill(&mut secret, "the authority key")?;
            let signer = SoftwareAuthoritySigner::from_ed25519_seed(secret)
                .context("generating Ed25519 authority key")?;
            let signer_copy = SoftwareAuthoritySigner::from_ed25519_seed(secret)
                .context("cloning Ed25519 authority key for sealing")?;
            secret.zeroize();
            Ok((
                LocalAuthoritySigner::Software(signer),
                InitSealedArtifact::Software {
                    signer: signer_copy,
                    passphrase,
                    seal_params,
                },
            ))
        }
    }
}

/// The mesh id and the mesh prefix of a new mesh, drawn from `random` in that order.
fn new_mesh_ids(random: &Random) -> anyhow::Result<(MeshId, hopak_proto::Mesh4)> {
    let mut mesh_id = [0_u8; 32];
    random.fill(&mut mesh_id, "the mesh id")?;
    let mesh = MeshId::from_bytes(mesh_id);
    let mut prefix = [0_u8; 2];
    random.fill(&mut prefix, "the mesh prefix")?;
    let mesh4 = roster::mesh4_from(prefix)?;
    Ok((mesh, mesh4))
}

/// Checks the arguments of `init` as roster 1 will use them at `now`, with a stand-in for the agent's
/// identity key and the default gateway port: the name, the endpoint and the roster's rules.
fn preflight(
    mesh: MeshId,
    authority_pub: &SigPublicKey,
    mesh4: hopak_proto::Mesh4,
    args: &InitArgs,
    now: hopak_proto::WallTime,
) -> anyhow::Result<()> {
    let endpoint = endpoint_with_default(&args.endpoint, hopakd::record::Ports::default().gw)?;
    let stand_in = hopak_trust::IdentitySecretKey::from_bytes(&[0x01; 32]).public_key();
    let message = roster::init_roster(mesh, authority_pub, mesh4, &args.name, &stand_in, &endpoint, now);
    let payload = hopak_proto::signed::encode_payload(&message).context("encoding roster 1")?;
    Roster::from_payload(payload).context("roster 1 breaks a rule")?;
    Ok(())
}

/// The coordinator's part of `init`: its anchor through the admin socket, then roster 1, then the hub's
/// record, which the roster lets it judge (DESIGN.md section 15.1, ISSUES #27). Each step is reported; none
/// fails the command, because the agent holds the roster and gives it to the coordinator when it can.
async fn give_coordinator_the_mesh(
    paths: &Paths,
    mesh: MeshId,
    authority_pub: &SigPublicKey,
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
                authority_pub: authority_pub.to_wire(),
            }))
            .await?;
        match answer {
            Msg::Ack(_) => anyhow::Ok(()),
            Msg::Notice(notice) => bail!("it refused the mesh: {}", printable(&notice.text)),
            other => bail!("it answered the mesh with {other:?}"),
        }
    };
    match anchored.await {
        Err(error) => {
            write(format!("coordinator: the mesh was not recorded: {error:#}"));
            write(format!(
                "coordinator: once it runs, record the mesh as its user: runuser -u hopak-coord -- \
                 hopak-coord init --mesh-id {mesh} --authority-key {authority_pub}"
            ));
        }
        Ok(()) => write(format!("coordinator: holds mesh {mesh} and its authority key")),
    }
    let verdict = submit_to_coordinator(paths, signed, serial, mesh, authority_pub).await;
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

/// `hopak admin spoke add` (DESIGN.md section 9.1, shape 1). With `--exit` the entry carries the internet
/// exit (decision-log row 138) and the configuration routes everything into the tunnel, with the resolvers
/// of `--dns`; those, the local agent's status and the gateway's node record are judged before the
/// passphrase is asked for. Without it, the command and its output are those of a device of the mesh alone.
pub async fn spoke_add(paths: &Paths, args: &SpokeAddArgs, out: &mut impl Write) -> anyhow::Result<()> {
    spoke_add_with_console(paths, args, &mut SystemConsole::new(), out).await
}

/// [`spoke_add`] with an explicit [`Console`] for hermetic tests and simulations.
pub async fn spoke_add_with_console(
    paths: &Paths,
    args: &SpokeAddArgs,
    console: &mut dyn Console,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let exit = add_resolvers(args.exit, &args.dns)?;
    if let Some(prepared) = Prepared::of(args)? {
        return add_prepared(paths, args, &prepared, exit.as_ref(), console, out).await;
    }
    if exit.is_some() {
        exit_preflight(paths, None).await?;
    }
    let mut session = Session::open(paths, &args.sign, out, Clock::system()).await?;
    session.fresh_enough(&args.sign, console, out)?;
    let base = session.base.roster();
    let me = session.me;
    if roster::name_taken(base, &args.name) {
        bail!("the name {:?} is taken", args.name);
    }
    let (gateway_name, spoke_endpoint) = this_gateway(base, me, args)?;
    if exit.is_some() {
        gateway_knows_the_exit(&session.base, me)?;
    }
    let record = session
        .base
        .state()
        .record(me)
        .context("this gateway has published no node record yet")?;
    let gw = record
        .object()
        .gateway()
        .context("this gateway's record has no gateway key")?;
    let gw_quic_spki = record.object().gw_quic_spki_commit();
    let node = roster::next_node_id(base)?;
    let plan = base.address_plan();
    let (v4, v6) = plan.app(node).context("the device's addresses")?;
    let mtu = base.params().mtu();

    let private_key = if args.pubkey.is_some() {
        None
    } else {
        Some(new_wg_key()?)
    };
    let key: WgPublicKey = match (&private_key, args.pubkey) {
        (Some(private_key), _) => private_key.public_key(),
        (None, Some(key)) => key,
        (None, None) => bail!("no key for the device"),
    };
    let pq_sig = crate::enrol::agent_pq_sig(paths).await;
    let quic_identity = match private_key {
        Some(_) => generate_spoke_quic_identity(key, pq_sig)?,
        None => None,
    };
    let psk = new_psk()?;
    let not_after = roster::not_after(args.expires, session.clock.now())?;
    let lan = args
        .lan_endpoint
        .as_deref()
        .map(|text| endpoint_with_default(text, gw.port()))
        .transpose()?;

    let mut message = session.base.message()?;
    let commit = psk.commit(session.mesh, node);
    roster::add_spoke(&mut message, node, &args.name, key, me, commit, not_after);
    if let Some(quic_commit) = quic_identity.as_ref().map(|q| q.commit)
        && let Some(spoke) = message.spokes.iter_mut().find(|s| s.name == args.name)
    {
        spoke.quic_spki_commit = quic_commit.as_bytes().to_vec();
    }
    if exit.is_some() {
        roster::set_spoke_exit(&mut message, &args.name, true)?;
    }
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    hand_psk(&mut session.agent, node, &psk).await?;
    writeln!(out, "agent: holds the preshared key of device {node}")?;
    session.finish(paths, &signed, roster.serial(), out).await?;

    writeln!(
        out,
        "\ndevice {:?}: node {node}, {v4} and {v6}, {}",
        args.name,
        expiry_text(not_after)
    )?;
    print_reach(&roster, node, out)?;
    if let Some(resolvers) = &exit {
        writeln!(
            out,
            "it reaches the internet through {gateway_name}, IPv4 only, and asks {resolvers} for names"
        )?;
    }
    let primary = StockConfig {
        private_key: private_key.as_ref(),
        v4,
        v6,
        mtu,
        gateway_key: gw.key(),
        psk: Some(&psk),
        quic_seed: quic_identity.as_ref().map(|q| &*q.seed),
        gateway_spki: gw_quic_spki,
        endpoint: &spoke_endpoint,
        lan_endpoint: lan.as_ref(),
        plan,
        exit: exit.as_ref(),
    };
    print_spoke_configs(&args.name, &primary, lan.as_ref(), gw.port(), out)?;
    // The private key and the preshared key are wiped when they go out of scope here.
    Ok(())
}

/// Prints the primary (and optional LAN) spoke configurations and next-step instructions.
fn print_spoke_configs(
    name: &str,
    primary: &StockConfig<'_>,
    lan: Option<&Endpoint>,
    gw_port: u16,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let outside = primary.endpoint.port();
    print_config(primary, "", out)?;
    if let Some(lan_ep) = lan {
        let lan_cfg = StockConfig {
            endpoint: lan_ep,
            lan_endpoint: None,
            ..*primary
        };
        print_config(&lan_cfg, " for the home network", out)?;
    }
    print_next_steps(
        name,
        (outside, gw_port),
        lan.is_some(),
        primary.exit.is_some(),
        out,
    )
}

/// The node-record capability from which a gateway installs a device prepared on it, whose entry commits
/// to the preshared key bound to the device's public key (DESIGN.md sections 9.1 and 13.2, decision-log
/// rows 160 and 162). An older gateway holds no prepared key and matches only the node-bound commitment, so
/// it would never install the device.
pub const PREPARED_CAP: u32 = 3;

/// A device that `hopak device prepare` made on its gateway, as `device add` names it (DESIGN.md section
/// 9.1, shape 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// The member it connects through, by name.
    pub gateway: String,
    /// Its public key.
    pub key: WgPublicKey,
    /// The commitment to its preshared key, bound to that key.
    pub commit: PskCommit,
}

impl Prepared {
    /// The prepared device of `args`, or `None` for one whose keys are made here: `--psk-commit` comes with
    /// `--gateway` and `--pubkey`, as `device prepare` prints them, and without `--lan-endpoint`, since the
    /// configurations are printed on the gateway.
    pub fn of(args: &SpokeAddArgs) -> anyhow::Result<Option<Self>> {
        let Some(commit) = args.psk_commit else {
            return Ok(None);
        };
        let (Some(gateway), Some(key)) = (args.gateway.clone(), args.pubkey) else {
            bail!(
                "--psk-commit comes with --gateway and --pubkey: run the whole line that hopak device \
                 prepare printed on the device's gateway"
            );
        };
        if args.lan_endpoint.is_some() {
            bail!(
                "--lan-endpoint belongs to hopak device prepare on {gateway:?}, which prints the \
                 configurations: give it there"
            );
        }
        Ok(Some(Self { gateway, key, commit }))
    }
}

/// Whether a device named `name` with key `key` may be signed for the gateway named `gateway` on `base`
/// (DESIGN.md section 9.1, shape 2): the name is free, the gateway is a member with the gateway role and an
/// address for devices, its node record has a capability of [`PREPARED_CAP`] or more (and so knows the
/// exit), and no entry holds the key. The gateway's node id and its name.
pub(crate) fn prepared_gateway(
    base: &Base,
    name: &str,
    gateway: &str,
    key: WgPublicKey,
) -> anyhow::Result<(NodeId, String)> {
    let roster = base.roster();
    let serial = roster.serial();
    if roster::name_taken(roster, name) {
        bail!("the name {name:?} is taken in roster {serial}");
    }
    let Some(member) = roster.member_by_name(gateway) else {
        if let Some(spoke) = roster.spoke_by_name(gateway) {
            bail!(
                "{gateway:?} is a device (node {}), not a member: a device connects through a member with \
                 the gateway role",
                spoke.node_id()
            );
        }
        if let Some(invite) = roster.invite_by_name(gateway) {
            bail!(
                "{gateway:?} is an invite (node {}), not a member yet: confirm it first",
                invite.node_id()
            );
        }
        bail!("roster {serial} lists no member {gateway:?}: hopak status lists the members");
    };
    let node = member.node_id();
    if !member.roles().contains(Roles::GATEWAY) {
        bail!(
            "{gateway:?} (node {node}) has no gateway role in roster {serial}: a device connects through a \
             gateway, and a member gets the role when it is invited with --role gateway"
        );
    }
    if member.spoke_endpoint().is_none() {
        bail!(
            "gateway {gateway:?} has no address for devices in roster {serial}: give it one first, with sudo \
             hopak admin node set {gateway} --device-endpoint followed by its public name or address"
        );
    }
    let Some(record) = base.state().record(node) else {
        bail!(
            "gateway {gateway:?} has published no node record, so nothing shows that its hopak takes a \
             device prepared there: start its agent and try again"
        );
    };
    let cap = record.object().cap();
    if cap < PREPARED_CAP {
        bail!(
            "gateway {gateway:?} runs a hopak that cannot take a device prepared there: its node record has \
             capability {cap}, and this needs {PREPARED_CAP}; upgrade hopak there and restart its agent, \
             which then signs a new record"
        );
    }
    if let Some(spoke) = roster.spokes().iter().find(|spoke| spoke.wg_key() == key) {
        bail!(
            "device {:?} has this public key already: each device needs a key of its own; run hopak device \
             prepare on {gateway:?} again",
            spoke.name().as_str()
        );
    }
    if roster.invites().iter().any(|invite| invite.wg_key() == key) {
        bail!("an invite holds this public key: run hopak device prepare on {gateway:?} again");
    }
    Ok((node, member.name().to_string()))
}

/// Whether an error chain ends at an OS permission error (e.g. reading `/var/lib/hopak-admin` without
/// `sudo`), which should fail fast rather than deferring to a passphrase prompt.
fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

/// The base for the checks a command makes before the passphrase is asked for: the local agent's state,
/// verified under the authority's public key kept beside the sealed key (decision-log row 121), or `None`
/// when `authority.pub` is absent, malformed, or does not verify the agent's roster, so the signing command
/// proceeds to [`Session::open`] to unseal the authority key and repair `authority.pub` (DESIGN.md section
/// 3.1).
pub(crate) async fn preflight_base(paths: &Paths) -> anyhow::Result<Option<(Base, NodeId)>> {
    let admin = AdminDir::new(&paths.admin_dir);
    let authority = match admin.public_key() {
        Ok(Some(key)) => key,
        Err(err) if is_permission_denied(&err) => return Err(err),
        Ok(None) | Err(_) => return Ok(None),
    };
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let (held, update) = fetch(&mut agent).await?;
    drop(agent);
    let Some((mesh, me)) = held else {
        bail!("the local agent belongs to no mesh yet: run hopak admin init");
    };
    let Ok(base) = Base::verify(mesh, authority, update) else {
        return Ok(None);
    };
    if admin
        .last_signed()
        .ok()
        .flatten()
        .is_some_and(|(last, _)| base.roster().serial() < last)
    {
        return Ok(None);
    }
    Ok(Some((base, me)))
}

/// This computer, `me`, as the gateway of a device added here (DESIGN.md section 9.1, shape 1): its name and
/// its address for devices. A `--gateway` that names another member is refused, pointing to `device
/// prepare` on that member, as is a computer without the gateway role or an address for devices.
pub(crate) fn this_gateway(
    base: &Roster,
    me: NodeId,
    args: &SpokeAddArgs,
) -> anyhow::Result<(String, Endpoint)> {
    if let Some(named) = args.gateway.as_deref()
        && base
            .member(me)
            .is_none_or(|member| member.name().as_str() != named)
    {
        bail!(
            "a device of {named:?} gets its keys there, where its preshared key stays: run sudo hopak device \
             prepare {} on {named:?}, then the command it prints here",
            args.name
        );
    }
    let gateway = base
        .member(me)
        .filter(|member| member.roles().contains(Roles::GATEWAY))
        .context(
            "this computer is no gateway: a device connects through a member with the gateway role; run sudo \
             hopak device prepare NAME on that member, then the command it prints here",
        )?;
    let spoke_endpoint = gateway.spoke_endpoint().cloned().context(
        "this gateway has no address for devices in the roster: set one with hopak admin node set",
    )?;
    Ok((gateway.name().to_string(), spoke_endpoint))
}

/// `hopak admin device add NAME --gateway G --pubkey K --psk-commit C` (DESIGN.md section 9.1, shape 2):
/// signs the entry of a device whose keys `hopak device prepare` made on gateway `G`, which holds its
/// preshared key. The gateway is judged before the passphrase is asked for ([`prepared_gateway`]), and again
/// on the base the roster is signed on; then the usual sequence of section 4.6, the stale-base check and its
/// question included, without a preshared key to hand on: the gateway's agent installs the device once it
/// holds the roster, and its waiting command prints the configuration.
async fn add_prepared(
    paths: &Paths,
    args: &SpokeAddArgs,
    prepared: &Prepared,
    exit: Option<&Resolvers>,
    console: &mut dyn Console,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some((base, _)) = preflight_base(paths).await? {
        prepared_gateway(&base, &args.name, &prepared.gateway, prepared.key)?;
    }
    let mut session = Session::open(paths, &args.sign, out, Clock::system()).await?;
    session.fresh_enough(&args.sign, console, out)?;
    let (gateway, gateway_name) =
        prepared_gateway(&session.base, &args.name, &prepared.gateway, prepared.key)?;
    let base = session.base.roster();
    let node = roster::next_node_id(base)?;
    let (v4, v6) = base.address_plan().app(node).context("the device's addresses")?;
    let not_after = roster::not_after(args.expires, session.clock.now())?;

    let mut message = session.base.message()?;
    roster::add_spoke(
        &mut message,
        node,
        &args.name,
        prepared.key,
        gateway,
        prepared.commit,
        not_after,
    );
    if exit.is_some() {
        roster::set_spoke_exit(&mut message, &args.name, true)?;
    }
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    let serial = roster.serial();
    if gateway == session.me {
        writeln!(
            out,
            "agent: this computer prepared the device, and its agent installs it from roster {serial}"
        )?;
    } else {
        writeln!(
            out,
            "agent: the preshared key stays on {gateway_name:?}, whose agent installs the device once it \
             holds roster {serial}"
        )?;
    }
    session.finish(paths, &signed, serial, out).await?;

    writeln!(
        out,
        "\ndevice {:?}: node {node}, {v4} and {v6}, {}, connects through {gateway_name}",
        args.name,
        expiry_text(not_after)
    )?;
    print_reach(&roster, node, out)?;
    if let Some(resolvers) = exit {
        writeln!(
            out,
            "it reaches the internet through {gateway_name}, IPv4 only, and asks {resolvers} for names"
        )?;
    }
    writeln!(out, "Next:")?;
    writeln!(
        out,
        "  On {gateway_name}, hopak device prepare shows the QR code once its agent holds roster {serial}: \
         scan it there. Nothing to scan here."
    )?;
    writeln!(
        out,
        "  If that command had stopped already, the device cannot connect: remove it with sudo hopak admin \
         device rm {} and prepare it again.",
        args.name
    )?;
    Ok(())
}

/// The node-record capability from which a gateway acts on the internet exit (DESIGN.md section 13.2,
/// decision-log row 138). An older gateway takes the roster and ignores the grant, so its device would send
/// everything into a tunnel that forwards none of it.
pub const EXIT_CAP: u32 = 2;

/// The resolvers of `device add`: none without `--exit`, and `--dns` refused without it; with it, those of
/// `--dns` as [`Resolvers::new`] judges them. The parser refuses either option alone too; this holds for a
/// caller that builds the arguments in code.
pub(crate) fn add_resolvers(exit: bool, dns: &[Ipv4Addr]) -> anyhow::Result<Option<Resolvers>> {
    match (exit, dns.is_empty()) {
        (false, true) => Ok(None),
        (false, false) => {
            bail!("--dns goes with --exit: a device of the mesh alone asks its own network for names")
        }
        (true, _) => Resolvers::new(dns).map(Some),
    }
}

/// Whether the local agent's status document has the `exit` object of an agent that knows the internet
/// exit (DESIGN.md section 9.2). A record keeps its `cap` until its agent signs a new one, so after a
/// rollback the record can still claim the exit that the running agent ignores; the status shows what runs.
pub(crate) fn agent_knows_the_exit(status: &serde_json::Value) -> bool {
    status.get("exit").is_some_and(serde_json::Value::is_object)
}

/// The quoted name of member `node`, or its node id when the roster names no such member.
fn member_label(roster: &Roster, node: NodeId) -> String {
    roster.member(node).map_or_else(
        || format!("node {node}"),
        |member| format!("{:?}", member.name().as_str()),
    )
}

/// Refuses the internet exit for the devices of gateway `gateway` unless its node record in `base` has a
/// `cap` of [`EXIT_CAP`] or more (DESIGN.md sections 9.1 and 13.2, decision-log row 138). Only the gateway
/// acts on the grant, so only its record is asked, not the lowest `cap` of the mesh; a gateway whose record
/// the base does not hold is refused too, since nothing shows what it runs.
pub(crate) fn gateway_knows_the_exit(base: &Base, gateway: NodeId) -> anyhow::Result<()> {
    let name = member_label(base.roster(), gateway);
    let Some(record) = base.state().record(gateway) else {
        bail!(
            "gateway {name} has published no node record, so nothing shows that it runs a hopak that knows \
             the internet exit: start its agent and try again"
        );
    };
    let cap = record.object().cap();
    if cap < EXIT_CAP {
        bail!(
            "gateway {name} runs a hopak that ignores the exit: its node record has capability {cap}, and \
             the internet exit needs {EXIT_CAP}; upgrade hopak there and restart its agent, which then \
             signs a new record"
        );
    }
    Ok(())
}

/// The checks of the internet exit that read the local agent, before the passphrase is asked for (DESIGN.md
/// section 9.1, decision-log row 138): its status has the `exit` object ([`agent_knows_the_exit`]), and the
/// gateway of the device named `device`, or of a new device of this host (`None`), has a node record of
/// [`EXIT_CAP`] or more ([`gateway_knows_the_exit`]). The record is read from the agent's state, verified
/// under the authority's public key kept beside the sealed key (row 121). In an admin directory that keeps
/// none yet, or for a name the agent's roster does not list, the gateway is judged once the key is unsealed,
/// on the base the change is signed on, as it is always judged again there.
pub(crate) async fn exit_preflight(paths: &Paths, device: Option<&str>) -> anyhow::Result<()> {
    let status = crate::status::fetch(&paths.agent_socket)
        .await
        .context("asking the local agent whether it knows the internet exit")?;
    if !agent_knows_the_exit(&status) {
        bail!(
            "the local agent runs a hopak that ignores the exit: its status shows no internet exit; restart \
             hopakd after the upgrade"
        );
    }
    let Some((base, me)) = preflight_base(paths).await? else {
        return Ok(());
    };
    let gateway = match device {
        None => Some(me),
        Some(name) => base.roster().spoke_by_name(name).map(hopak_proto::Spoke::gateway),
    };
    if let Some(gateway) = gateway {
        gateway_knows_the_exit(&base, gateway)?;
    }
    Ok(())
}

/// What to do on the device after `admin device add`, for a person who has not done it before. `ports` are
/// the port of the configuration's endpoint, which the router forwards, and the one `hpk-gw0` listens on;
/// `lan` says whether a second configuration was printed, and `exit` whether the device has the internet
/// exit, whose needs on this computer `doctor` checks.
pub(crate) fn print_next_steps(
    name: &str,
    ports: (u16, u16),
    lan: bool,
    exit: bool,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    writeln!(out, "Next, on the device:")?;
    writeln!(
        out,
        "  1. In the WireGuard app tap +, then \"Create from QR code\" (iOS) or \"Scan from QR code\" \
         (Android), and scan the code above."
    )?;
    writeln!(out, "  2. Give the tunnel a name and switch it on.")?;
    if lan {
        writeln!(
            out,
            "  3. Add the second code too, as another tunnel: use it at home, and the first one away."
        )?;
    }
    writeln!(out, "Tips:")?;
    let (outside, listen) = ports;
    let to = if outside == listen {
        String::new()
    } else {
        format!(", to its UDP port {listen}")
    };
    writeln!(
        out,
        "  - Away from home, your router must forward UDP port {outside} to this computer{to}."
    )?;
    writeln!(
        out,
        "  - `sudo hopak status` or `sudo hopak dash` shows when {:?} last connected.",
        printable(name)
    )?;
    writeln!(
        out,
        "  - The codes hold the device's private key: don't photograph them or send them by mail or chat."
    )?;
    if exit {
        writeln!(
            out,
            "  - The device's internet traffic leaves with this computer's address, which sees it as a VPN \
             provider would. `sudo hopak doctor` checks what that needs here: the default route, its \
             forwarding and the firewall's route rule."
        )?;
    }
    Ok(())
}

/// Hands a spoke's preshared key to the local agent (DESIGN.md section 9.1, step 3) and wipes the copy in
/// the request.
pub(crate) async fn hand_psk(agent: &mut LocalClient, node: NodeId, psk: &Psk) -> anyhow::Result<()> {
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
        Some(Reply::Notice(notice)) => bail!(
            "the local agent refused the preshared key: {}",
            printable(&notice.text)
        ),
        other => bail!("the local agent answered the preshared key with {other:?}"),
    }
}

/// What the new spoke or member reaches under the roster's policy (DESIGN.md section 8.1).
pub(crate) fn print_reach(roster: &Roster, node: NodeId, out: &mut impl Write) -> anyhow::Result<()> {
    match hopak_policy::Reachability::of(roster) {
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
pub(crate) fn print_config(
    config: &StockConfig<'_>,
    which: &str,
    out: &mut impl Write,
) -> anyhow::Result<()> {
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
pub(crate) fn new_wg_key() -> anyhow::Result<WgSecretKey> {
    let mut bytes = [0_u8; 32];
    random(&mut bytes, "the device's key")?;
    let key = WgSecretKey::from_bytes(&bytes);
    bytes.zeroize();
    Ok(key)
}

/// A new preshared key from the operating system's random source.
pub(crate) fn new_psk() -> anyhow::Result<Psk> {
    let mut bytes = [0_u8; 32];
    random(&mut bytes, "the device's preshared key")?;
    let psk = Psk::from_bytes(&bytes);
    bytes.zeroize();
    Ok(psk)
}

/// Independent 32-byte post-quantum QUIC identity seed and its derived `ML-DSA` SPKI commitment
/// for a spoke created on this gateway (`CRYPTO-01`, `CRYPTO-02`).
struct SpokeQuicIdentity {
    seed: Zeroizing<[u8; 32]>,
    commit: QuicSpkiCommit,
}

#[cfg(feature = "backend-quinn")]
fn generate_spoke_quic_identity(
    wg_pub: WgPublicKey,
    pq_sig: hopak_core::PqSig,
) -> anyhow::Result<Option<SpokeQuicIdentity>> {
    let mut seed_bytes = Zeroizing::new([0_u8; 32]);
    random(seed_bytes.as_mut_slice(), "the device's QUIC identity seed")?;
    let quic_seed = hopak_quinn::QuicIdentitySeed::from_bytes(&seed_bytes);
    let spki = hopak_quinn::derive_participant_spki_from_seed(&quic_seed, wg_pub, pq_sig)
        .context("deriving the device's ML-DSA X.509 SPKI")?;
    let commit = QuicSpkiCommit::from(hopak_quinn::QuicSpkiCommit::compute(&spki));
    Ok(Some(SpokeQuicIdentity {
        seed: seed_bytes,
        commit,
    }))
}

#[cfg(not(feature = "backend-quinn"))]
fn generate_spoke_quic_identity(
    _wg_pub: WgPublicKey,
    _pq_sig: hopak_core::PqSig,
) -> anyhow::Result<Option<SpokeQuicIdentity>> {
    Ok(None)
}

/// What an entry's `not_after` means.
pub(crate) fn expiry_text(not_after: u64) -> String {
    if not_after == 0 {
        "never lapses".to_owned()
    } else {
        format!("lapses at {not_after}")
    }
}

/// `hopak admin spoke renew` (DESIGN.md section 9.3).
pub async fn spoke_renew(paths: &Paths, args: &SpokeRenewArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut session = Session::open(paths, &args.sign, out, Clock::system()).await?;
    session.fresh_enough(&args.sign, &mut SystemConsole::new(), out)?;
    let mut message = session.base.message()?;
    let not_after = roster::not_after(args.expires, session.clock.now())?;
    let node = roster::renew_spoke(&mut message, &args.name, not_after)?;
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    writeln!(
        out,
        "device {:?} (node {node}) {}; nothing changes on the device",
        args.name,
        expiry_text(not_after)
    )?;
    session.finish(paths, &signed, roster.serial(), out).await?;
    Ok(())
}

/// Result of building and policy-checking a candidate removal roster (`device rm` or `revoke`).
pub(crate) struct PreparedRemoval {
    pub(crate) candidate: Roster,
    pub(crate) removed: Vec<(String, NodeId, Removed)>,
    pub(crate) pruned: bool,
}

/// `hopak admin spoke rm`.
///
/// Before prompting for the authority passphrase, validates that the resulting roster's policy still
/// compiles and passes its tests (ISSUES #11). With `--prune-policy`, direct references to the removed
/// device are pruned from the policy text before verification and signing.
pub async fn spoke_rm(paths: &Paths, args: &SpokeRmArgs, out: &mut impl Write) -> anyhow::Result<()> {
    if let Some((base, me)) = preflight_base(paths).await?
        && base.roster().spoke_by_name(&args.name).is_some()
    {
        let _ = prepare_spoke_rm(&base, me, args, WallTime::from(0))?;
    }
    let mut session = Session::open(paths, &args.sign, out, Clock::system()).await?;
    session.fresh_enough(&args.sign, &mut SystemConsole::new(), out)?;
    let PreparedRemoval {
        candidate,
        removed,
        pruned,
    } = prepare_spoke_rm(&session.base, session.me, args, session.clock.now())?;
    let signed = session.sign_roster(&candidate, out).await?;
    if pruned {
        writeln!(
            out,
            "policy: pruned references to {:?} from the policy text",
            args.name
        )?;
    }
    for (name, node, _) in removed {
        writeln!(
            out,
            "removed: device {name:?}, node {node}: it can't connect any more"
        )?;
    }
    session.finish(paths, &signed, candidate.serial(), out).await?;
    Ok(())
}

/// Builds and policy-checks the candidate roster for `device rm` (ISSUES #11).
pub(crate) fn prepare_spoke_rm(
    base: &Base,
    me: NodeId,
    args: &SpokeRmArgs,
    now: WallTime,
) -> anyhow::Result<PreparedRemoval> {
    if base.roster().spoke_by_name(&args.name).is_none() {
        bail!(
            "the roster lists no device {:?}: `hopak admin device ls` lists them",
            args.name
        );
    }
    let mut message = base.message()?;
    let removed = roster::remove(&mut message, std::slice::from_ref(&args.name), me)?;
    let pruned = if args.prune_policy {
        let names = [args.name.as_str()];
        let (text, changed) = crate::policy::prune_names(&message.policy_toml, &names)?;
        if changed {
            message.policy_toml = text;
        }
        changed
    } else {
        false
    };
    let candidate = roster::successor(base.roster(), message, now)?;
    crate::policy::verify_candidate(&candidate, me, !args.prune_policy)?;
    Ok(PreparedRemoval {
        candidate,
        removed,
        pruned,
    })
}

/// `hopak admin device exit NAME on --dns … | off` (DESIGN.md section 9.1, decision-log row 138): grants or
/// withdraws the internet exit of one device and changes nothing else in the roster, which is signed at
/// `runner`'s clock. `on` judges its resolvers, the local agent's status and the node record of the device's
/// gateway before the passphrase is asked for, and the record again on the base it signs on, as
/// [`spoke_add`] does with `--exit`. A device that holds the value asked for signs nothing (row 122).
/// Neither prints a configuration: the device's private key is not kept, and the preshared key never leaves
/// the gateway's agent; the lines to change in its WireGuard app are printed instead.
pub async fn spoke_exit(
    paths: &Paths,
    args: &SpokeExitArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let name = &args.name;
    let resolvers = match args.state {
        ExitState::On => Some(Resolvers::new(&args.dns)?),
        ExitState::Off if args.dns.is_empty() => None,
        ExitState::Off => {
            bail!("`off` takes no --dns: a device without the internet exit asks its own network for names")
        }
    };
    if resolvers.is_some() {
        exit_preflight(paths, Some(name)).await?;
    }
    let mut session = Session::open(paths, &args.sign, out, runner.clock.clone()).await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    let base = session.base.roster();
    let Some(spoke) = base.spoke_by_name(name) else {
        bail!("the roster lists no device {name:?}: `hopak admin device ls` lists them");
    };
    let gateway = spoke.gateway();
    let through = member_label(base, gateway);
    let plan = base.address_plan();
    if spoke.exit() == resolvers.is_some() {
        if resolvers.is_some() {
            writeln!(
                out,
                "device {name:?}: internet exit already on in roster {}: nothing to sign",
                base.serial()
            )?;
        } else {
            writeln!(out, "{name:?} does not have the internet exit: nothing to sign")?;
        }
        return Ok(());
    }
    if resolvers.is_some() {
        gateway_knows_the_exit(&session.base, gateway)?;
    }
    let mut message = session.base.message()?;
    let (node, _) = roster::set_spoke_exit(&mut message, name, resolvers.is_some())?;
    let (roster, signed) = session.sign_and_hand(message, out).await?;
    if resolvers.is_some() {
        writeln!(
            out,
            "device {name:?} (node {node}): internet exit on, through {through}"
        )?;
    } else {
        writeln!(out, "device {name:?} (node {node}): internet exit off")?;
    }
    session.finish(paths, &signed, roster.serial(), out).await?;
    print_exit_lines(name, plan, resolvers.as_ref(), out)?;
    if let Some(resolvers) = &resolvers {
        let dns: Vec<String> = resolvers
            .as_slice()
            .iter()
            .map(|address| format!("--dns {address}"))
            .collect();
        writeln!(
            out,
            "A device of the hopak app is added again instead, with a new QR code: `sudo hopak admin \
             device rm {name}`, then `sudo hopak admin device add {name} --exit {}`.",
            dns.join(" ")
        )?;
        if gateway == session.me {
            writeln!(
                out,
                "`sudo hopak doctor` checks what the internet exit needs on this computer: the default \
                 route, its forwarding and the firewall's route rule."
            )?;
        } else {
            writeln!(
                out,
                "{name:?} is a device of {through}: its agent acts on the grant once it holds roster {}, and \
                 `sudo hopak doctor` there checks what the internet exit needs.",
                roster.serial()
            )?;
        }
    }
    Ok(())
}

/// The lines to change in the WireGuard app of device `name` once its internet exit is on (`resolvers`) or
/// off: a configuration cannot be printed again, since its private key is not kept and the preshared key
/// never leaves the gateway's agent (DESIGN.md section 9.1). The values are those `device add` writes.
fn print_exit_lines(
    name: &str,
    plan: hopak_proto::AddressPlan,
    resolvers: Option<&Resolvers>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some(resolvers) = resolvers {
        writeln!(
            out,
            "\nNo new QR code: the device's private key is not kept, and the preshared key never leaves the \
             gateway's agent. In the WireGuard app, edit the tunnel of {name:?} and set two lines:"
        )?;
        writeln!(out, "  in [Interface]:  DNS = {resolvers}")?;
        writeln!(
            out,
            "  in [Peer]:       AllowedIPs = {}",
            stock::allowed_ips(plan, true)
        )?;
    } else {
        writeln!(
            out,
            "\nIf {name:?} still has a configuration that sends all its traffic to the hub, it has no \
             internet while its tunnel is on, until that configuration changes. In the WireGuard app, edit \
             its tunnel:"
        )?;
        writeln!(out, "  in [Interface]:  remove the DNS line")?;
        writeln!(
            out,
            "  in [Peer]:       AllowedIPs = {}",
            stock::allowed_ips(plan, false)
        )?;
    }
    Ok(())
}

/// Signs `node set` using an already-opened [`Session`], returning the new serial if anything changed.
pub(crate) async fn node_set_with_session(
    paths: &Paths,
    args: &NodeSetArgs,
    session: &mut Session,
    out: &mut impl Write,
) -> anyhow::Result<Option<Serial>> {
    validate_node_set_args(args)?;
    let prepared = prepare_node_set(&session.base, session.me, args, session.clock.now())?;
    let Some(candidate) = prepared.candidate else {
        return Ok(None);
    };
    let signed = session.sign_roster(&candidate, out).await?;
    session.finish(paths, &signed, candidate.serial(), out).await?;
    Ok(Some(candidate.serial()))
}

/// `hopak admin node set` (DESIGN.md sections 4.6, 9.1 and 13.2): changes one member's entry (roles, tags,
/// static endpoints, and/or a gateway's device endpoint) and nothing else in the roster.
///
/// Argument syntax, roster rules, and policy safety (ISSUES #11) are checked before the passphrase is asked
/// for. A request that leaves every field unchanged signs nothing. The roster is signed at `runner`'s clock.
pub async fn node_set(
    paths: &Paths,
    args: &NodeSetArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    validate_node_set_args(args)?;
    if let Some((base, me)) = preflight_base(paths).await? {
        let _ = prepare_node_set(&base, me, args, WallTime::from(0))?;
    }
    let mut session = Session::open(paths, &args.sign, out, runner.clock.clone()).await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    let serial = session.base.roster().serial();
    let prepared = prepare_node_set(&session.base, session.me, args, session.clock.now())?;
    let name = &args.name;
    let Some(candidate) = prepared.candidate else {
        if is_spoke_endpoint_only(args)
            && let Some(endpoint) = prepared.resolved_spoke_endpoint
        {
            writeln!(
                out,
                "device address of {name:?}: {endpoint} in roster {serial} already: nothing to sign"
            )?;
        } else {
            writeln!(
                out,
                "member {name:?}: already matches the requested settings in roster {serial}: nothing to sign"
            )?;
        }
        return Ok(());
    };

    let signed = session.sign_roster(&candidate, out).await?;
    let diff = &prepared.diff;
    if let Some((old, new)) = diff.roles {
        writeln!(out, "roles of {name:?}: {old} -> {new}")?;
    }
    if let Some((old, new)) = &diff.tags {
        writeln!(
            out,
            "tags of {name:?}: {} -> {}",
            list_or_none(old),
            list_or_none(new)
        )?;
    }
    if let Some((old, new)) = &diff.static_endpoints {
        writeln!(
            out,
            "static endpoints of {name:?}: {} -> {}",
            list_or_none(old),
            list_or_none(new)
        )?;
    }
    if let Some((old, new)) = &diff.spoke_endpoint {
        let old = if old.is_empty() { "none" } else { old.as_str() };
        let new = if new.is_empty() { "none" } else { new.as_str() };
        writeln!(out, "device address of {name:?}: {old} -> {new}")?;
    }
    if let Some((old, new)) = &diff.allowed_exits {
        let fmt_ids = |ids: &[u32]| -> String {
            if ids.is_empty() {
                String::from("none")
            } else {
                ids.iter()
                    .map(|id| format!("node:{id}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        writeln!(
            out,
            "allowed exits of {name:?}: {} -> {}",
            fmt_ids(old),
            fmt_ids(new)
        )?;
    }
    session.finish(paths, &signed, candidate.serial(), out).await?;
    if args.spoke_endpoint.is_some()
        && let Some((_, new)) = &diff.spoke_endpoint
    {
        writeln!(
            out,
            "\nDevices added before keep their own Endpoint line ({} device(s) of {name:?} were added \
             before this change): only devices added from now on, by hopak admin device add, get {new}. \
             To move a device now, edit the Endpoint of its tunnel in the WireGuard app.",
            prepared.gateway_spokes
        )?;
    }
    Ok(())
}

/// Whether `args` modifies only `--device-endpoint`.
fn is_spoke_endpoint_only(args: &NodeSetArgs) -> bool {
    args.spoke_endpoint.is_some()
        && args.add_roles.is_empty()
        && args.rm_roles.is_empty()
        && args.add_tags.is_empty()
        && args.rm_tags.is_empty()
        && args.static_endpoints.is_empty()
        && !args.clear_static_endpoints
        && args.allow_exits.is_empty()
        && !args.clear_allowed_exits
}

/// Formats a list of strings as comma-separated text, or `"none"` when empty.
fn list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

/// Validates `NodeSetArgs` syntax and mutual-exclusion constraints before any I/O or passphrase prompt.
fn validate_node_set_args(args: &NodeSetArgs) -> anyhow::Result<()> {
    let has_change = args.spoke_endpoint.is_some()
        || !args.add_roles.is_empty()
        || !args.rm_roles.is_empty()
        || !args.add_tags.is_empty()
        || !args.rm_tags.is_empty()
        || !args.static_endpoints.is_empty()
        || args.clear_static_endpoints
        || !args.allow_exits.is_empty()
        || args.clear_allowed_exits;
    if !has_change {
        bail!(
            "nothing to change for {:?}: give at least one of --device-endpoint, --add-role, --rm-role, \
             --add-tag, --rm-tag, --static-endpoint, --clear-static-endpoints, --allow-exit, or \
             --clear-allowed-exits",
            args.name
        );
    }
    if args.clear_static_endpoints && !args.static_endpoints.is_empty() {
        bail!("--clear-static-endpoints cannot be combined with --static-endpoint");
    }
    if args.clear_allowed_exits && !args.allow_exits.is_empty() {
        bail!("--clear-allowed-exits cannot be combined with --allow-exit");
    }
    let add_roles = args.add_roles.iter().fold(Roles::NONE, |acc, role| acc | role.0);
    let rm_roles = args.rm_roles.iter().fold(Roles::NONE, |acc, role| acc | role.0);
    let conflict_bits = add_roles.bits() & rm_roles.bits();
    if conflict_bits != 0 {
        let conflict_roles = Roles::try_from(conflict_bits).unwrap_or(Roles::NONE);
        bail!("conflicting role change: {conflict_roles} given in both --add-role and --rm-role");
    }
    for tag in &args.add_tags {
        Tag::from_str(tag).with_context(|| format!("invalid tag {tag:?}"))?;
        if args.rm_tags.iter().any(|rm| rm == tag) {
            bail!("conflicting tag change: {tag:?} given in both --add-tag and --rm-tag");
        }
    }
    for tag in &args.rm_tags {
        Tag::from_str(tag).with_context(|| format!("invalid tag {tag:?}"))?;
    }
    if let Some(text) = args.spoke_endpoint.as_deref() {
        endpoint_with_default(text, hopakd::record::Ports::default().gw)?;
    }
    if args.static_endpoints.len() > MAX_ENDPOINTS {
        bail!(
            "too many --static-endpoint values: {} given, at most {MAX_ENDPOINTS} allowed",
            args.static_endpoints.len()
        );
    }
    for text in &args.static_endpoints {
        endpoint_with_default(text, hopakd::record::Ports::default().wg)?;
    }
    Ok(())
}

/// The resolved and policy-checked result of `node set`.
struct PreparedNodeSet {
    diff: roster::MemberDiff,
    candidate: Option<Roster>,
    resolved_spoke_endpoint: Option<Endpoint>,
    gateway_spokes: usize,
}

/// Resolves member edits against `base`, validates roster rules and policy safety (ISSUES #11).
fn prepare_node_set(
    base: &Base,
    me: NodeId,
    args: &NodeSetArgs,
    now: WallTime,
) -> anyhow::Result<PreparedNodeSet> {
    let roster = base.roster();
    let name = &args.name;
    let member = member_target(roster, name)?;
    let node = member.node_id();

    let add_roles = args.add_roles.iter().fold(Roles::NONE, |acc, role| acc | role.0);
    let rm_roles = args.rm_roles.iter().fold(Roles::NONE, |acc, role| acc | role.0);
    let new_roles = Roles::try_from((member.roles() | add_roles).bits() & !rm_roles.bits())
        .context("computing member roles")?;

    if add_roles.contains(Roles::COORDINATOR)
        && let Some(current) = roster.coordinator()
        && current.node_id() != node
    {
        bail!(
            "cannot add coordinator role to {name:?}: {:?} (node {}) is already the coordinator; remove its \
             coordinator role first",
            current.name().as_str(),
            current.node_id()
        );
    }

    let gateway_spokes = roster
        .spokes()
        .iter()
        .filter(|spoke| spoke.gateway() == node)
        .count();
    if rm_roles.contains(Roles::GATEWAY) && gateway_spokes > 0 {
        bail!(
            "cannot remove gateway role from {name:?} (node {node}): {gateway_spokes} device(s) still \
             connect through it; remove or revoke those devices first"
        );
    }

    let allowed_exits = resolve_allowed_exits(roster, node, name, rm_roles, args)?;

    let spoke_endpoint = if let Some(text) = args.spoke_endpoint.as_deref() {
        if !new_roles.contains(Roles::GATEWAY) {
            bail!(
                "{name:?} (node {node}) has no gateway role, and only a gateway has an address for devices \
                 (DESIGN.md section 13.2): nothing was signed"
            );
        }
        let endpoint = if let Ok(endpoint) = Endpoint::from_str(text) {
            endpoint
        } else {
            let port = base
                .state()
                .record(node)
                .and_then(|record| record.object().gateway())
                .map(|gw| gw.port())
                .with_context(|| {
                    format!(
                        "the local agent holds no node record of {name:?} (node {node}) that gives the port \
                         of its hpk-gw0: give the endpoint as host:port"
                    )
                })?;
            endpoint_with_default(text, port)?
        };
        Some(endpoint)
    } else {
        None
    };

    let static_endpoints = resolve_static_endpoints(base, node, args)?;

    let edits = roster::MemberEdits {
        add_roles,
        rm_roles,
        add_tags: args.add_tags.clone(),
        rm_tags: args.rm_tags.clone(),
        static_endpoints,
        spoke_endpoint: spoke_endpoint.clone(),
        allowed_exits,
    };
    let mut message = base.message()?;
    let diff = roster::edit_member(&mut message, node, &edits)?;
    if diff.is_empty() {
        return Ok(PreparedNodeSet {
            diff,
            candidate: None,
            resolved_spoke_endpoint: spoke_endpoint,
            gateway_spokes,
        });
    }
    let candidate = roster::successor(roster, message, now)?;
    crate::policy::verify_candidate(&candidate, me, false)?;
    Ok(PreparedNodeSet {
        diff,
        candidate: Some(candidate),
        resolved_spoke_endpoint: spoke_endpoint,
        gateway_spokes,
    })
}

fn resolve_static_endpoints(
    base: &Base,
    node: NodeId,
    args: &NodeSetArgs,
) -> anyhow::Result<Option<Vec<Endpoint>>> {
    if args.clear_static_endpoints {
        return Ok(Some(Vec::new()));
    }
    if args.static_endpoints.is_empty() {
        return Ok(None);
    }
    let default_port = base
        .state()
        .record(node)
        .map(|record| record.object().wg_port())
        .unwrap_or_else(|| hopakd::record::Ports::default().wg);
    let mut parsed = Vec::with_capacity(args.static_endpoints.len());
    for text in &args.static_endpoints {
        parsed.push(endpoint_with_default(text, default_port)?);
    }
    Ok(Some(parsed))
}

fn resolve_allowed_exits(
    roster: &Roster,
    node: NodeId,
    name: &str,
    rm_roles: Roles,
    args: &NodeSetArgs,
) -> anyhow::Result<Option<Vec<NodeId>>> {
    if rm_roles.contains(Roles::EXIT) {
        let dependents: Vec<&str> = roster
            .members()
            .iter()
            .filter(|m| m.node_id() != node && m.allowed_exits().contains(&node))
            .map(|m| m.name().as_str())
            .collect();
        if !dependents.is_empty() {
            bail!(
                "cannot remove exit role from {name:?} (node {node}): still authorized as an exit by {}",
                dependents.join(", ")
            );
        }
    }
    if args.clear_allowed_exits {
        return Ok(Some(Vec::new()));
    }
    if args.allow_exits.is_empty() {
        return Ok(None);
    }
    let mut resolved = Vec::with_capacity(args.allow_exits.len());
    for exit_name in &args.allow_exits {
        let target = member_target(roster, exit_name)?;
        if target.node_id() == node {
            bail!("member {name:?} cannot authorize itself as an exit: nothing was signed");
        }
        if !target.roles().contains(Roles::EXIT) {
            bail!(
                "{exit_name:?} (node {}) does not hold the `exit` role: add `--add-role exit` first",
                target.node_id()
            );
        }
        resolved.push(target.node_id());
    }
    Ok(Some(resolved))
}

/// The member named `name` for `node set`, with distinct errors when `name` is a device, invite, or absent.
fn member_target<'a>(roster: &'a Roster, name: &str) -> anyhow::Result<&'a Member> {
    if let Some(member) = roster.member_by_name(name) {
        return Ok(member);
    }
    if let Some(spoke) = roster.spoke_by_name(name) {
        bail!(
            "{name:?} is a device (node {}), not a member: nothing was signed",
            spoke.node_id()
        );
    }
    if let Some(invite) = roster.invite_by_name(name) {
        bail!(
            "{name:?} is an invite (node {}), not a member yet: nothing was signed",
            invite.node_id()
        );
    }
    bail!("the roster lists no member {name:?}: nothing was signed");
}

/// `hopak admin revoke` (DESIGN.md section 3.6): members, spokes and invites. Withdrawing an invite, open
/// or lapsed, voids its token and any redemption of it and frees its name; its node id is never issued again.
///
/// Before prompting for the authority passphrase, checks that the resulting roster's policy still compiles
/// and passes its tests (ISSUES #11). With `--prune-policy`, direct references to the revoked names are
/// pruned from the policy text before verification and signing. The roster is signed at `runner`'s clock.
pub async fn revoke(
    paths: &Paths,
    args: &RevokeArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some((base, me)) = preflight_base(paths).await?
        && let Ok(mut message) = base.message()
        && roster::remove(&mut message, &args.names, me).is_ok()
    {
        let _ = prepare_revoke(&base, me, args, WallTime::from(0))?;
    }
    let mut session = Session::open(paths, &args.sign, out, runner.clock.clone()).await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    let PreparedRemoval {
        candidate,
        removed,
        pruned,
    } = prepare_revoke(&session.base, session.me, args, session.clock.now())?;
    let signed = session.sign_roster(&candidate, out).await?;
    if pruned {
        writeln!(
            out,
            "policy: pruned references to {} from the policy text",
            args.names.join(", ")
        )?;
    }
    for (name, node, kind) in removed {
        match kind {
            Removed::Member | Removed::Spoke => {
                writeln!(out, "revoked: {name:?}, node {node}, never issued again")?;
            }
            Removed::Invite => writeln!(
                out,
                "withdrawn: invite {name:?}, node {node}, never issued again; its token and any redemption \
                 of it are void, and the name is free"
            )?,
        }
    }
    session.finish(paths, &signed, candidate.serial(), out).await?;
    Ok(())
}

/// Builds and policy-checks the candidate roster for `revoke` (ISSUES #11).
pub(crate) fn prepare_revoke(
    base: &Base,
    me: NodeId,
    args: &RevokeArgs,
    now: WallTime,
) -> anyhow::Result<PreparedRemoval> {
    let mut message = base.message()?;
    let removed = roster::remove(&mut message, &args.names, me)?;
    let pruned = if args.prune_policy {
        let names: Vec<&str> = removed.iter().map(|(name, _, _)| name.as_str()).collect();
        let (text, changed) = crate::policy::prune_names(&message.policy_toml, &names)?;
        if changed {
            message.policy_toml = text;
        }
        changed
    } else {
        false
    };
    let candidate = roster::successor(base.roster(), message, now)?;
    crate::policy::verify_candidate(&candidate, me, !args.prune_policy)?;
    Ok(PreparedRemoval {
        candidate,
        removed,
        pruned,
    })
}

#[cfg(test)]
mod tests {
    use hopak_trust::AuthoritySecretKey;

    use super::*;

    #[test]
    fn a_new_mesh_is_drawn_from_the_runners_source() {
        let next = std::sync::atomic::AtomicU8::new(0x10);
        let counting = Random::from_fn(move |bytes| {
            bytes.fill(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        });
        let (mesh, mesh4) = new_mesh_ids(&counting).unwrap();
        assert_eq!(mesh, MeshId::from_bytes([0x10; 32]));
        assert_eq!(mesh4, roster::mesh4_from([0x11, 0x11]).unwrap());
        // The system's source, which the binary gives, never makes one mesh twice.
        let (one, two) = (
            new_mesh_ids(&Random::system()).unwrap(),
            new_mesh_ids(&Random::system()).unwrap(),
        );
        assert_ne!(one.0, two.0);
    }

    #[test]
    fn a_device_the_roster_did_not_reach_is_reported_and_a_clean_apply_is_not() {
        let failed =
            serde_json::json!({ "apply_error": "device hpk-gw0: the WireGuard device does not exist" });
        let line = devices_behind(&failed, Serial::from(3)).unwrap();
        assert!(
            line.contains("not at roster 3") && line.contains("does not exist"),
            "{line}"
        );
        let clean = serde_json::json!({ "apply_error": null });
        assert_eq!(devices_behind(&clean, Serial::from(3)), None);
    }

    /// Roster `serial` of a mesh with the hub (node 1) and, with `box2`, a second agent node (node 2).
    fn roster_of(serial: u64, box2: bool, issued_at: u64) -> Roster {
        let identity = hopak_trust::IdentitySecretKey::from_bytes(&[0xB1; 32]);
        let endpoint: Endpoint = "home.example.net:51820".parse().unwrap();
        let mut message = roster::init_roster(
            MeshId::from_bytes([0x4D; 32]),
            &AuthoritySecretKey::from_bytes(&[0xA0; 32]).public_key(),
            "100.80.7.0/24".parse().unwrap(),
            "hub",
            &identity.public_key(),
            &endpoint,
            hopak_proto::WallTime::from(issued_at),
        );
        message.serial = serial;
        if box2 {
            message.members.push(wire::Member {
                node_id: 2,
                name: "box2".into(),
                identity_pub: hopak_trust::IdentitySecretKey::from_bytes(&[0xB2; 32])
                    .public_key()
                    .to_wire(),
                ..wire::Member::default()
            });
        }
        Roster::from_payload(hopak_proto::signed::encode_payload(&message).unwrap()).unwrap()
    }

    /// One peer of a status's gossip: its node id, whether it is live, and the last `Head` received from it,
    /// serial and hash.
    type Gossiped = (u16, bool, Option<(u64, String)>);

    /// A status whose gossip shows `peers`.
    fn gossip(peers: &[Gossiped]) -> serde_json::Value {
        let peers: Vec<serde_json::Value> = peers
            .iter()
            .map(|(node, live, head)| {
                serde_json::json!({
                    "node_id": node,
                    "name": "box2",
                    "live": live,
                    "head_received_at": head.as_ref().map(|_| 1_900_000_000_u64),
                    "serial": head.as_ref().map(|(serial, _)| serial),
                    "hash": head.as_ref().map(|(_, hash)| hash),
                })
            })
            .collect();
        serde_json::json!({ "gossip": { "since": 1_900_000_000_u64, "peers": peers } })
    }

    fn hash_of(roster: &Roster) -> String {
        hex(roster_hash(roster).as_bytes())
    }

    /// The stale-base check of section 4.6 (ISSUES #53): a base with a second agent node is fresh enough once
    /// a `Head` of that node arrived since the agent started and names no roster the base is not.
    #[test]
    fn a_base_with_another_agent_node_is_fresh_once_its_head_arrived_and_names_nothing_newer() {
        let hub = NodeId::new(1).unwrap();
        let base = roster_of(4, true, 1_900_000_000);
        let same = hash_of(&base);
        let box2 = (Some("box2".to_owned()), NodeId::new(2).unwrap());
        let no_head = Some(StaleBase::NoHead {
            silent: vec![box2.clone()],
        });

        // A hub alone wants nothing, whatever the status shows.
        let alone = roster_of(4, false, 1_900_000_000);
        assert_eq!(PeerHeads::default().stale(&alone, hub), None);
        // No status, no gossip, a peer with no Head received, a Head from a node the base does not list,
        // or an entry that cannot be read: no exchange.
        assert_eq!(PeerHeads::default().stale(&base, hub), no_head);
        for status in [
            serde_json::json!({}),
            serde_json::json!({ "gossip": null }),
            gossip(&[(2, true, None)]),
            gossip(&[(9, true, Some((4, same.clone())))]),
            serde_json::json!({ "gossip": { "peers": [{ "node_id": "two", "head_received_at": 1 }] } }),
            serde_json::json!({ "gossip": { "peers": [{ "node_id": 2, "head_received_at": 1 }] } }),
        ] {
            assert_eq!(
                PeerHeads::from_status(&status).stale(&base, hub),
                no_head,
                "{status}"
            );
        }
        // Its Head of the base, in either case, or of an older roster: fresh enough.
        for head in [(4, same.clone()), (4, same.to_lowercase()), (3, "00".repeat(32))] {
            let heads = PeerHeads::from_status(&gossip(&[(2, false, Some(head.clone()))]));
            assert_eq!(heads.stale(&base, hub), None, "{head:?}");
        }
        // A newer serial, or another roster of the base's serial: stale, with the node and the serial.
        let newer = PeerHeads::from_status(&gossip(&[(2, true, Some((5, same)))]));
        let stale = newer.stale(&base, hub).unwrap();
        assert_eq!(
            stale,
            StaleBase::Announced {
                name: Some("box2".into()),
                node: NodeId::new(2).unwrap(),
                serial: Serial::from(5),
                base: Serial::from(4),
            }
        );
        let text = format!("{stale}: {}", stale.advice());
        assert!(
            text.contains("\"box2\" (node 2) announced roster 5, newer than the base, roster 4"),
            "{text}"
        );
        assert!(text.ends_with("or with --force"), "{text}");
        let rival = roster_of(4, true, 1_900_000_001);
        let heads = PeerHeads::from_status(&gossip(&[(2, true, Some((4, hash_of(&rival))))]));
        let text = heads.stale(&base, hub).unwrap().to_string();
        assert!(text.contains("announced another roster of serial 4"), "{text}");
        let text = StaleBase::NoHead {
            silent: vec![box2.clone()],
        }
        .to_string();
        assert!(
            text.starts_with(
                "\"box2\" (node 2) has not been heard from: the local agent has received no Head from it \
                 since it started"
            ),
            "{text}"
        );
        let two = StaleBase::NoHead {
            silent: vec![box2.clone(), (None, NodeId::new(3).unwrap())],
        };
        assert!(
            two.to_string()
                .starts_with("\"box2\" (node 2) and node 3 have not been heard from"),
            "{two}"
        );
        // The advice gives the gossip's period, and says that it holds after a restart of this agent too,
        // which waits for the next periodic Head (ISSUES #75).
        let advice = StaleBase::NoHead { silent: vec![box2] }.advice();
        assert!(advice.starts_with("it may be off or asleep"), "{advice}");
        let period = hopak_core::gossip::HEAD_INTERVAL.as_secs();
        assert!(advice.contains(&format!("at least every {period} s")), "{advice}");
        assert!(advice.contains("also after this agent restarted"), "{advice}");
        assert!(advice.ends_with("or with --force"), "{advice}");
    }

    /// Row 142: on a terminal, silent nodes are named and the owner is asked; a yes goes on, anything else
    /// and standard input that is no terminal do not, and the latter is asked nothing.
    #[test]
    fn silent_nodes_are_asked_about_on_a_terminal_only() {
        let stale = StaleBase::NoHead {
            silent: vec![(Some("box2".to_owned()), NodeId::new(2).unwrap())],
        };
        let mut out = Vec::new();
        let mut yes = crate::runner::Scripted::terminal(b"yes\n".to_vec());
        assert!(go_on_anyway(&stale, &mut yes, &mut out).unwrap());
        let asked = String::from_utf8(out).unwrap();
        assert!(
            asked.starts_with("\"box2\" (node 2) has not been heard from"),
            "{asked}"
        );
        assert!(asked.ends_with("Go on anyway? type yes: "), "{asked}");
        let mut out = Vec::new();
        let mut no = crate::runner::Scripted::terminal(b"y\n".to_vec());
        assert!(!go_on_anyway(&stale, &mut no, &mut out).unwrap());
        let mut out = Vec::new();
        let mut piped = crate::runner::Scripted::piped(b"yes\n".to_vec());
        assert!(!go_on_anyway(&stale, &mut piped, &mut out).unwrap());
        assert!(out.is_empty(), "nothing is asked without a terminal");
        let mut out = Vec::new();
        let mut to_file = crate::runner::Scripted::terminal_output_redirected(b"yes\n".to_vec());
        assert!(!go_on_anyway(&stale, &mut to_file, &mut out).unwrap());
        assert!(
            out.is_empty(),
            "nothing is asked when no one would see the question"
        );
        assert_eq!(and_list(&[]), "");
        assert_eq!(
            and_list(&["a".to_owned(), "b".to_owned(), "c".to_owned()]),
            "a, b and c"
        );
    }

    /// A node record of `node` of the test mesh with capability `cap`, signed by `identity` at `issued_at`.
    fn record_of(
        identity: &hopak_trust::IdentitySecretKey,
        node: u16,
        cap: u32,
        issued_at: u64,
    ) -> wire::Signed {
        // Each node's WireGuard keys are its own.
        let fill = u8::try_from(node).unwrap();
        let message = wire::NodeRecord {
            mesh_id: MeshId::from_bytes([0x4D; 32]).into(),
            node_id: node.into(),
            seq: issued_at,
            wg_pub: WgSecretKey::from_bytes(&[0x20 ^ fill; 32]).public_key().into(),
            gw_pub: WgSecretKey::from_bytes(&[0x40 ^ fill; 32]).public_key().into(),
            wg_port: 51_821,
            gw_port: 51_820,
            cap,
            issued_at,
            not_after: issued_at + 7 * 86_400,
            ..wire::NodeRecord::default()
        };
        let payload = hopak_proto::signed::encode_payload(&message).unwrap();
        identity
            .sign(&NodeRecord::from_payload(payload).unwrap())
            .into_wire()
    }

    /// The internet exit asks the record of the device's gateway (DESIGN.md sections 9.1 and 13.2,
    /// decision-log row 138): capability 2 or more serves it, 1 ignores the grant, and a gateway that
    /// published no record is not known to serve it.
    #[test]
    fn the_exit_wants_the_record_of_the_devices_gateway_at_capability_2() {
        const T: u64 = 1_900_000_000;
        let mesh = MeshId::from_bytes([0x4D; 32]);
        let authority = AuthoritySecretKey::from_bytes(&[0xA0; 32]);
        let identity = |fill| hopak_trust::IdentitySecretKey::from_bytes(&[fill; 32]);
        let endpoint: Endpoint = "home.example.net:51820".parse().unwrap();
        let mut message = roster::init_roster(
            mesh,
            &authority.public_key(),
            "100.80.7.0/24".parse().unwrap(),
            "hub",
            &identity(0xB1).public_key(),
            &endpoint,
            hopak_proto::WallTime::from(T),
        );
        for (node, name, fill) in [(5, "box2", 0xB5), (6, "vps", 0xB6)] {
            message.members.push(wire::Member {
                node_id: node,
                name: name.into(),
                identity_pub: identity(fill).public_key().to_wire(),
                roles: Roles::GATEWAY.bits(),
                ..wire::Member::default()
            });
        }
        let roster = Roster::from_payload(hopak_proto::signed::encode_payload(&message).unwrap()).unwrap();
        let base_with = |vps_cap: u32| {
            let update = wire::Update {
                roster_path: vec![authority.sign(&roster).into_wire()],
                records: vec![
                    record_of(&identity(0xB1), 1, EXIT_CAP, T),
                    record_of(&identity(0xB6), 6, vps_cap, T),
                ],
                ..wire::Update::default()
            };
            Base::verify(mesh, authority.public_key(), update).unwrap()
        };
        let node = |id| NodeId::new(id).unwrap();

        let base = base_with(1);
        gateway_knows_the_exit(&base, node(1)).unwrap();
        let err = format!("{:#}", gateway_knows_the_exit(&base, node(6)).unwrap_err());
        assert!(
            err.starts_with(
                "gateway \"vps\" runs a hopak that ignores the exit: its node record has capability 1, and \
                 the internet exit needs 2"
            ),
            "{err}"
        );
        let err = format!("{:#}", gateway_knows_the_exit(&base, node(5)).unwrap_err());
        assert!(
            err.starts_with("gateway \"box2\" has published no node record"),
            "{err}"
        );
        let err = format!("{:#}", gateway_knows_the_exit(&base, node(9)).unwrap_err());
        assert!(
            err.starts_with("gateway node 9 has published no node record"),
            "{err}"
        );
        for cap in [EXIT_CAP, EXIT_CAP + 1] {
            gateway_knows_the_exit(&base_with(cap), node(6)).unwrap();
        }
    }

    /// The local agent knows the exit when its status has the `exit` object (DESIGN.md section 9.2).
    #[test]
    fn an_agent_knows_the_exit_by_the_exit_object_of_its_status() {
        let status = serde_json::json!({ "exit": { "spokes": [], "uplinks": null, "flags": null } });
        assert!(agent_knows_the_exit(&status));
        for older in [
            serde_json::json!({ "forwarding": {} }),
            serde_json::json!({ "exit": null }),
            serde_json::json!({ "exit": [] }),
            serde_json::json!([]),
        ] {
            assert!(!agent_knows_the_exit(&older), "{older}");
        }
    }

    /// `device add` takes `--dns` with `--exit` alone, also from arguments built in code.
    #[test]
    fn device_add_takes_resolvers_with_the_exit_alone() {
        let resolver = Ipv4Addr::new(198, 51, 100, 53);
        assert_eq!(add_resolvers(false, &[]).unwrap(), None);
        assert_eq!(
            add_resolvers(true, &[resolver]).unwrap().unwrap().as_slice(),
            [resolver]
        );
        let err = format!("{:#}", add_resolvers(false, &[resolver]).unwrap_err());
        assert!(err.starts_with("--dns goes with --exit"), "{err}");
        let err = format!("{:#}", add_resolvers(true, &[]).unwrap_err());
        assert!(err.starts_with("the internet exit needs --dns"), "{err}");
    }

    /// Step 4 counts a peer as answering only with a `Head` of the roster signed, and waits only for the
    /// peers whose sessions are live.
    #[test]
    fn a_peer_announces_a_roster_only_with_its_serial_and_hash() {
        let base = roster_of(4, true, 1_900_000_000);
        let node = NodeId::new(2).unwrap();
        let heads = PeerHeads::from_status(&gossip(&[(2, true, Some((4, hash_of(&base))))]));
        assert!(heads.announces(node, &base));
        assert_eq!(heads.live().collect::<Vec<_>>(), [node]);
        let rival = roster_of(4, true, 1_900_000_001);
        assert!(!heads.announces(node, &rival));
        assert!(!heads.announces(NodeId::new(1).unwrap(), &base));
        let quiet = PeerHeads::from_status(&gossip(&[(2, false, None)]));
        assert!(!quiet.announces(node, &base));
        assert_eq!(quiet.live().count(), 0);
    }

    /// CORE-01: `validate_node_set_args` must accept standalone `--allow-exit` and
    /// `--clear-allowed-exits`, and reject their combination.
    #[test]
    fn node_set_validation_accepts_allowed_exit_flags_and_enforces_mutual_exclusion() {
        let base_args = || NodeSetArgs {
            name: "edge-gw".to_owned(),
            spoke_endpoint: None,
            add_roles: Vec::new(),
            rm_roles: Vec::new(),
            add_tags: Vec::new(),
            rm_tags: Vec::new(),
            static_endpoints: Vec::new(),
            clear_static_endpoints: false,
            allow_exits: Vec::new(),
            clear_allowed_exits: false,
            sign: SignArgs {
                force: false,
                passphrase_file: None,
            },
        };

        let _err = validate_node_set_args(&base_args()).unwrap_err();

        let mut allow_only = base_args();
        allow_only.allow_exits = vec!["exit-de".to_owned()];
        validate_node_set_args(&allow_only).unwrap();

        let mut clear_only = base_args();
        clear_only.clear_allowed_exits = true;
        validate_node_set_args(&clear_only).unwrap();

        let mut conflict = base_args();
        conflict.allow_exits = vec!["exit-de".to_owned()];
        conflict.clear_allowed_exits = true;
        let err = format!("{:#}", validate_node_set_args(&conflict).unwrap_err());
        assert!(
            err.contains("--clear-allowed-exits") && err.contains("--allow-exit"),
            "{err}"
        );
    }
}
