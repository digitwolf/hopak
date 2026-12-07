//! Live [`AdminBackend`] implementation wiring `hopak-web` to `hopakd` (`agent.sock`),
//! `hopak-coord` (`admin.sock`), and `/var/lib/hopak-admin/authority.key`.
//!
//! Roster-mutating operations borrow the unsealed authority key from the zeroized
//! [`AuthorityVault`] and run the exact same verified-base, anti-equivocation (`last-signed`),
//! policy safety, PSK hand-off, and coordinator submission sequence as `hopak admin`.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use hopak_core::defense::BanKey;
use hopak_host::doctor::Status as HostStatus;
use hopak_policy::Policy;
use hopak_proto::{AddressPlan, Mesh4, MeshId, NodeId};
use hopak_trust::{AuthoritySecretKey, Passphrase};
use hopak_web::backend::{
    ActionOutcome, AdminBackend, AuthorityStatus, DefenseBanRequest, DeviceAddRequest, DeviceAddResult,
    DeviceExitRequest, DeviceRenewRequest, DoctorCheck, DoctorReport, EdgeBypassActionRequest,
    EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest, EdgeFailModeSetRequest,
    EdgeFeedsActionRequest, HubConfigSnapshot, HubEdgeSetupRequest, HubInitRequest, HubInitResult,
    HubJoinRequest, HubJoinResult, HubNetcheckRequest, HubRekeyRequest, HubTunnelUpdateRequest,
    InviteConfirmRequest, InviteCreateRequest, InviteCreateResult, NodeSetRequest, PendingRedemption,
    PolicyApplyRequest, PolicyCheckResult, PolicyDocument, PolicyPlanResult, RosterLogEntry,
    UpdateApplyRequest, UpdateStatus,
};
use hopak_web::error::BackendError;
use hopak_web::perms::VaultScope;
use hopak_web::pki::render_qr_svg;
use hopak_web::session::AuthorityVault;
use hopakd::text::hex;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::admin::{self, Session};
use crate::args::{
    BanTtl, DefenseBanArgs, DefenseUnbanArgs, Expiry, InviteArgs, InviteExpiry, NodeSetArgs, Paths,
    RevokeArgs, RoleName, SignArgs, SpokeAddArgs, SpokeRmArgs,
};
use crate::authority::AdminDir;
use crate::policy::{self, PlanHash, Proposal};
use crate::runner::{Clock, SystemConsole};
use crate::signerd::{DEFAULT_SIGNER_SOCKET, SignerClient, SignerdClientError};
use crate::stock::{self, StockConfig};
use crate::{defense, doctor, enrol, log, metrics, roster, status};

/// Live administration backend driving a local Hopak hub.
#[derive(Debug)]
pub struct HopakAdminBackend {
    paths: Paths,
    state_dir: PathBuf,
    signer_socket: Option<PathBuf>,
    vault: AuthorityVault,
}

impl HopakAdminBackend {
    /// Creates a new live backend bound to `paths` with an authority vault idle timeout.
    pub fn new(paths: Paths, vault_idle: Duration) -> Self {
        Self {
            paths,
            state_dir: PathBuf::from("/var/lib/hopak"),
            signer_socket: None,
            vault: AuthorityVault::new(vault_idle),
        }
    }

    /// Overrides the agent state directory holding `settings`, `edge.json`, and `ext-exits/`.
    #[must_use]
    pub fn with_state_dir(mut self, state_dir: PathBuf) -> Self {
        self.state_dir = state_dir;
        self
    }

    /// Routes all authority unlock/lock/signing calls through `hopak-signerd` at `signer_socket` so
    /// this process never loads `authority.key` into memory.
    #[must_use]
    pub fn with_signer_socket(mut self, signer_socket: PathBuf) -> Self {
        self.signer_socket = Some(signer_socket);
        self
    }

    /// Returns the hub socket and admin directory paths configured on this backend.
    pub(crate) const fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Returns the agent state directory configured on this backend.
    pub(crate) fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Returns the session-scoped authority key vault.
    pub(crate) const fn vault(&self) -> &AuthorityVault {
        &self.vault
    }

    /// Returns `true` if the local in-process [`AuthorityVault`] currently holds an unsealed key
    /// for `scope` (always `false` when `hopak-signerd` is active).
    pub fn has_local_vault_key(&self, scope: &VaultScope) -> bool {
        self.vault.status(scope, None, Instant::now()).unlocked
    }

    async fn authority_pub_fingerprint(&self) -> Option<String> {
        let dir = self.paths.admin_dir.clone();
        tokio::task::spawn_blocking(move || {
            AdminDir::new(&dir)
                .public_key()
                .ok()
                .flatten()
                .map(|k| k.key_id().to_string())
        })
        .await
        .ok()
        .flatten()
    }

    /// Returns a [`SignerClient`] when configured explicitly via [`Self::with_signer_socket`] or
    /// when a live `signer.sock` is present in `<admin_dir>/signer.sock` (or the default production
    /// `/run/hopak-signer/signer.sock` for `/var/lib/hopak-admin`).
    fn signer_client(&self) -> Option<SignerClient> {
        if let Some(ref explicit) = self.signer_socket {
            return Some(SignerClient::new(explicit));
        }
        let dir_sock = AdminDir::new(&self.paths.admin_dir).signer_socket_path();
        if dir_sock.exists() {
            return Some(SignerClient::new(dir_sock));
        }
        if self.paths.admin_dir == Path::new("/var/lib/hopak-admin")
            && Path::new(DEFAULT_SIGNER_SOCKET).exists()
        {
            return Some(SignerClient::new(DEFAULT_SIGNER_SOCKET));
        }
        None
    }

    fn remote_scope_id(scope: &VaultScope) -> String {
        match scope {
            VaultScope::Session(id) => format!("web:session:{id}"),
            VaultScope::ClientCert(id) => format!("web:cert:{id}"),
            VaultScope::Mcp(id) => format!("mcp:{id}"),
        }
    }

    async fn current_mesh_id(&self) -> Option<MeshId> {
        let mut agent = hopakd::LocalClient::connect(&self.paths.agent_socket)
            .await
            .ok()?;
        let (mesh, _) = admin::fetch(&mut agent).await.ok()?;
        mesh.map(|(mid, _)| mid)
    }

    /// Borrows a short-lived zeroize-on-drop copy of `scope`'s unlocked authority key for one signing call.
    fn borrow_authority_key(&self, scope: &VaultScope) -> Result<AuthoritySecretKey, BackendError> {
        self.vault.with_key(scope, Instant::now(), |k| {
            AuthoritySecretKey::from_bytes(k.expose_bytes())
        })
    }

    async fn open_session(&self, scope: &VaultScope, out: &mut Vec<u8>) -> Result<Session, BackendError> {
        if let Some(client) = self.signer_client() {
            let scope_str = Self::remote_scope_id(scope);
            let (status, pub_opt) = client.status(&scope_str).await?;
            if !status.unlocked {
                return Err(BackendError::AuthorityLocked);
            }
            let pub_key = if let Some(pk) = pub_opt {
                pk
            } else {
                let dir = self.paths.admin_dir.clone();
                tokio::task::spawn_blocking(move || AdminDir::new(&dir).public_key())
                    .await
                    .map_err(|err| BackendError::Internal {
                        message: err.to_string(),
                    })?
                    .map_err(map_anyhow)?
                    .ok_or(BackendError::AuthorityLocked)?
            };
            return Session::open_with_remote(&self.paths, client, scope_str, pub_key, out, Clock::system())
                .await
                .map_err(map_anyhow);
        }
        let key = self.borrow_authority_key(scope)?;
        Session::open_with_unsealed(&self.paths, key, out, Clock::system())
            .await
            .map_err(map_anyhow)
    }

    pub(crate) async fn read_verified_base(
        &self,
    ) -> Result<(roster::Base, hopak_proto::NodeId), BackendError> {
        let dir = self.paths.admin_dir.clone();
        let pub_key = tokio::task::spawn_blocking(move || AdminDir::new(&dir).public_key())
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?
            .map_err(map_anyhow)?
            .ok_or_else(|| BackendError::Unavailable {
                message: "authority.pub is missing; unlock the authority key once first".to_owned(),
            })?;
        let mut agent = hopakd::LocalClient::connect(&self.paths.agent_socket)
            .await
            .map_err(|err| BackendError::Unavailable {
                message: format!("local agent unreachable: {err:#}"),
            })?;
        let (mesh, update) = admin::fetch(&mut agent).await.map_err(map_anyhow)?;
        let Some((mesh, me)) = mesh else {
            return Err(BackendError::Unavailable {
                message: "hub agent has not been initialized yet".to_owned(),
            });
        };
        let base = roster::Base::verify(mesh, pub_key, update).map_err(map_anyhow)?;
        Ok((base, me))
    }
}

impl AdminBackend for HopakAdminBackend {
    async fn status(&self) -> Result<Value, BackendError> {
        let mut doc =
            status::fetch(&self.paths.agent_socket)
                .await
                .map_err(|err| BackendError::Unavailable {
                    message: format!("{err:#}"),
                })?;
        status::attach_cached_update(
            &mut doc,
            std::path::Path::new(hopak_update::state::DEFAULT_STATE_DIR),
        );
        enrich_status_for_web(&mut doc);
        Ok(doc)
    }

    async fn doctor(&self) -> Result<DoctorReport, BackendError> {
        let doc = status::fetch(&self.paths.agent_socket).await;
        let facts = match &doc {
            Ok(d) => doctor::NodeFacts::from_status(d),
            Err(_) => doctor::NodeFacts::from_status(&Value::Null),
        };
        let findings = doctor::host_findings(facts).await;
        let mut checks = Vec::new();
        let mut pass = 0_usize;
        let mut warn = 0_usize;
        let mut fail = 0_usize;

        for f in findings {
            let status_str = match f.status {
                HostStatus::Ok | HostStatus::Info => {
                    pass += 1;
                    "pass"
                }
                HostStatus::Unknown | HostStatus::Warn => {
                    warn += 1;
                    "warn"
                }
                HostStatus::Fail => {
                    fail += 1;
                    "fail"
                }
            };
            checks.push(DoctorCheck {
                status: status_str.to_owned(),
                message: f.summary,
                advice: f.remedy,
            });
        }

        match doc {
            Ok(ref d) => {
                for (st, line) in doctor::agent_findings(d) {
                    let s = match st {
                        HostStatus::Ok | HostStatus::Info => {
                            pass += 1;
                            "pass"
                        }
                        HostStatus::Unknown | HostStatus::Warn => {
                            warn += 1;
                            "warn"
                        }
                        HostStatus::Fail => {
                            fail += 1;
                            "fail"
                        }
                    };
                    checks.push(DoctorCheck {
                        status: s.to_owned(),
                        message: format!("agent: {line}"),
                        advice: None,
                    });
                }
            }
            Err(err) => {
                fail += 1;
                checks.push(DoctorCheck {
                    status: "fail".to_owned(),
                    message: format!("agent unreachable: {err:#}"),
                    advice: Some("Check that hopakd.service is running.".to_owned()),
                });
            }
        }

        Ok(DoctorReport {
            pass,
            warn,
            fail,
            checks,
        })
    }

    async fn metrics(&self) -> Result<String, BackendError> {
        let doc = self.status().await?;
        let mut buf = Vec::new();
        metrics::prometheus(&doc, &mut buf).map_err(map_anyhow)?;
        String::from_utf8(buf).map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })
    }

    async fn roster_log(&self, limit: usize) -> Result<Vec<RosterLogEntry>, BackendError> {
        let entries = log::collect_entries_for_web(&self.paths, limit)
            .await
            .map_err(map_anyhow)?;
        Ok(entries
            .into_iter()
            .map(|e| RosterLogEntry {
                serial: e.serial.get(),
                hash: hex(e.hash.as_bytes()),
                issued_at: e.issued_at,
                signer_key_id: e.signer.to_string(),
                writer: e.writer,
                members: e.members,
                spokes: e.spokes,
                invites: e.invites,
            })
            .collect())
    }

    async fn authority_status(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        if let Some(client) = self.signer_client() {
            let (st, _pk) = client.status(&Self::remote_scope_id(scope)).await?;
            return Ok(st);
        }
        let fp = self.authority_pub_fingerprint().await;
        Ok(self.vault.status(scope, fp, Instant::now()))
    }

    async fn authority_unlock(
        &self,
        scope: &VaultScope,
        passphrase: Passphrase,
    ) -> Result<AuthorityStatus, BackendError> {
        if let Some(client) = self.signer_client() {
            let expected_mesh = self.current_mesh_id().await;
            let st = client
                .unlock(&Self::remote_scope_id(scope), &passphrase, expected_mesh)
                .await?;
            return Ok(st);
        }
        let admin_dir = AdminDir::new(&self.paths.admin_dir);
        let opened = tokio::task::spawn_blocking(move || {
            let key = admin_dir.open_key(&passphrase)?;
            let _kept = admin_dir.keep_public_key(&key.public_key());
            Ok::<_, anyhow::Error>(key)
        })
        .await
        .map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })?
        .map_err(|_err| BackendError::InvalidPassphrase)?;
        Ok(self.vault.unlock(scope, opened, Instant::now()))
    }

    async fn authority_lock(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        if let Some(client) = self.signer_client() {
            return Ok(client.lock(&Self::remote_scope_id(scope)).await?);
        }
        let fp = self.authority_pub_fingerprint().await;
        Ok(self.vault.lock(scope, fp))
    }

    async fn defense_status(&self) -> Result<Value, BackendError> {
        let doc = defense::fetch_status(&self.paths.agent_socket)
            .await
            .map_err(|err| BackendError::Unavailable {
                message: format!("{err:#}"),
            })?;
        Ok(doc.get("defense").cloned().unwrap_or(doc))
    }

    async fn defense_bans(&self, limit: u32) -> Result<Value, BackendError> {
        let reply = defense::fetch_bans(&self.paths.agent_socket, limit)
            .await
            .map_err(|err| BackendError::Unavailable {
                message: format!("{err:#}"),
            })?;
        Ok(defense::bans_json(&reply))
    }

    async fn defense_ban(&self, req: DefenseBanRequest) -> Result<ActionOutcome, BackendError> {
        let target = BanKey::from_str(req.target.trim()).map_err(|msg| BackendError::InvalidRequest {
            message: msg.to_string(),
        })?;
        let ttl = req
            .ttl
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(BanTtl::from_str)
            .transpose()
            .map_err(|msg| BackendError::InvalidRequest { message: msg })?;
        let args = DefenseBanArgs {
            target,
            ttl,
            reason: req.reason,
        };
        let mut buf = Vec::new();
        defense::ban(&self.paths.agent_socket, &args, &mut buf)
            .await
            .map_err(map_anyhow)?;
        let lines = split_lines(&buf);
        Ok(ActionOutcome {
            message: lines
                .first()
                .cloned()
                .unwrap_or_else(|| format!("banned {}", req.target)),
            roster_serial: None,
            details: lines,
        })
    }

    async fn defense_unban(&self, target: String) -> Result<ActionOutcome, BackendError> {
        let parsed = BanKey::from_str(target.trim()).map_err(|msg| BackendError::InvalidRequest {
            message: msg.to_string(),
        })?;
        let args = DefenseUnbanArgs { target: parsed };
        let mut buf = Vec::new();
        defense::unban(&self.paths.agent_socket, &args, &mut buf)
            .await
            .map_err(map_anyhow)?;
        let lines = split_lines(&buf);
        Ok(ActionOutcome {
            message: lines
                .first()
                .cloned()
                .unwrap_or_else(|| format!("unbanned {target}")),
            roster_serial: None,
            details: lines,
        })
    }

    async fn device_add(
        &self,
        scope: &VaultScope,
        req: DeviceAddRequest,
    ) -> Result<DeviceAddResult, BackendError> {
        let (dns, expires, exit) = parse_device_add_inputs(&req)?;
        if exit.is_some() {
            admin::exit_preflight(&self.paths, None)
                .await
                .map_err(map_anyhow)?;
        }

        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;

        let cli_args = SpokeAddArgs {
            name: req.name.clone(),
            pubkey: None,
            expires,
            lan_endpoint: req.lan_endpoint.clone(),
            exit: req.exit,
            dns,
            gateway: req.gateway.clone(),
            psk_commit: None,
            sign,
        };

        let (spoke_endpoint, gw_key, gw_port, node, v4, v6, mtu, plan) =
            resolve_device_add_target(&session, &req, &cli_args, exit.is_some())?;
        let private_key = admin::new_wg_key().map_err(map_anyhow)?;
        let psk = admin::new_psk().map_err(map_anyhow)?;
        let not_after = roster::not_after(expires, session.clock.now()).map_err(map_anyhow)?;
        let lan = req
            .lan_endpoint
            .as_deref()
            .map(|text| admin::endpoint_with_default(text, gw_port))
            .transpose()
            .map_err(map_anyhow)?;

        let mut message = session.base.message().map_err(map_anyhow)?;
        let commit = psk.commit(session.mesh, node);
        roster::add_spoke(
            &mut message,
            node,
            &req.name,
            private_key.public_key(),
            session.me,
            commit,
            not_after,
        );
        if !req.tags.is_empty()
            && let Some(sp) = message.spokes.iter_mut().find(|s| s.name == req.name)
        {
            sp.tags = req.tags;
        }
        if exit.is_some() {
            roster::set_spoke_exit(&mut message, &req.name, true).map_err(map_anyhow)?;
        }
        let (new_roster, signed) = session
            .sign_and_hand(message, &mut out)
            .await
            .map_err(map_anyhow)?;
        admin::hand_psk(&mut session.agent, node, &psk)
            .await
            .map_err(map_anyhow)?;
        session
            .finish(&self.paths, &signed, new_roster.serial(), &mut out)
            .await
            .map_err(map_anyhow)?;

        let (config_str, qr_svg, lan_config, lan_qr_svg) = render_spoke_configs(
            &StockConfig {
                private_key: Some(&private_key),
                v4,
                v6,
                mtu,
                gateway_key: gw_key,
                psk: &psk,
                endpoint: &spoke_endpoint,
                plan,
                exit: exit.as_ref(),
            },
            lan.as_ref(),
        )?;

        Ok(DeviceAddResult {
            name: req.name,
            roster_serial: new_roster.serial().get(),
            config: config_str,
            qr_svg,
            lan_config,
            lan_qr_svg,
            details: split_lines(&out),
        })
    }

    async fn device_renew(
        &self,
        scope: &VaultScope,
        req: DeviceRenewRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let expires_str = req.days.map_or_else(|| "180d".to_owned(), |d| format!("{d}d"));
        let expires =
            Expiry::from_str(&expires_str).map_err(|msg| BackendError::InvalidRequest { message: msg })?;
        let mut message = session.base.message().map_err(map_anyhow)?;
        let not_after = roster::not_after(expires, session.clock.now()).map_err(map_anyhow)?;
        let _node = roster::renew_spoke(&mut message, &req.name, not_after).map_err(map_anyhow)?;
        let (new_roster, signed) = session
            .sign_and_hand(message, &mut out)
            .await
            .map_err(map_anyhow)?;
        session
            .finish(&self.paths, &signed, new_roster.serial(), &mut out)
            .await
            .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("renewed device {} (roster #{})", req.name, new_roster.serial()),
            roster_serial: Some(new_roster.serial().get()),
            details: split_lines(&out),
        })
    }

    async fn device_exit(
        &self,
        scope: &VaultScope,
        req: DeviceExitRequest,
    ) -> Result<ActionOutcome, BackendError> {
        if req.enabled {
            admin::exit_preflight(&self.paths, Some(&req.name))
                .await
                .map_err(map_anyhow)?;
        }
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let mut message = session.base.message().map_err(map_anyhow)?;
        roster::set_spoke_exit(&mut message, &req.name, req.enabled).map_err(map_anyhow)?;
        let (new_roster, signed) = session
            .sign_and_hand(message, &mut out)
            .await
            .map_err(map_anyhow)?;
        session
            .finish(&self.paths, &signed, new_roster.serial(), &mut out)
            .await
            .map_err(map_anyhow)?;
        let mode = if req.enabled { "enabled" } else { "disabled" };
        Ok(ActionOutcome {
            message: format!(
                "internet exit {mode} for {} (roster #{})",
                req.name,
                new_roster.serial()
            ),
            roster_serial: Some(new_roster.serial().get()),
            details: split_lines(&out),
        })
    }

    async fn device_rm(
        &self,
        scope: &VaultScope,
        name: String,
        force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let args = SpokeRmArgs {
            name: name.clone(),
            prune_policy: true,
            sign,
        };
        let prepared = admin::prepare_spoke_rm(&session.base, session.me, &args, session.clock.now())
            .map_err(map_anyhow)?;
        let signed = session
            .sign_roster(&prepared.candidate, &mut out)
            .await
            .map_err(map_anyhow)?;
        let serial = prepared.candidate.serial();
        session
            .finish(&self.paths, &signed, serial, &mut out)
            .await
            .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("revoked device {name} (roster #{serial})"),
            roster_serial: Some(serial.get()),
            details: split_lines(&out),
        })
    }

    async fn invite_create(
        &self,
        scope: &VaultScope,
        req: InviteCreateRequest,
    ) -> Result<InviteCreateResult, BackendError> {
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let roles: Vec<RoleName> = req
            .roles
            .iter()
            .map(|r| {
                RoleName::from_str(r.trim()).map_err(|msg| BackendError::InvalidRequest { message: msg })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let expires = InviteExpiry::from_str(req.expires.as_deref().unwrap_or("15m"))
            .map_err(|msg| BackendError::InvalidRequest { message: msg })?;
        let args = InviteArgs {
            name: req.name.clone(),
            tags: req.tags,
            roles,
            expires,
            sign,
        };
        let (node, serial, token, not_after) =
            enrol::sign_invite_for_web(&self.paths, &args, &mut session, &mut out)
                .await
                .map_err(map_anyhow)?;
        let token = Zeroizing::new(token);
        let qr_svg = Zeroizing::new(render_qr_svg(&token).map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })?);
        Ok(InviteCreateResult {
            name: req.name,
            node_id: node.get(),
            roster_serial: serial.get(),
            token,
            qr_svg,
            not_after: not_after.as_secs(),
            details: split_lines(&out),
        })
    }

    async fn invite_pending(&self) -> Result<Vec<PendingRedemption>, BackendError> {
        let (base, _me) = self.read_verified_base().await?;
        let now = Clock::system().now();
        let list = enrol::pending_redemptions_for_web(&self.paths, &base, now)
            .await
            .map_err(map_anyhow)?;
        Ok(list
            .into_iter()
            .map(|(name, node, fingerprint, not_after, lapsed)| PendingRedemption {
                name,
                node_id: node.get(),
                fingerprint,
                not_after,
                lapsed,
            })
            .collect())
    }

    async fn invite_confirm(
        &self,
        scope: &VaultScope,
        req: InviteConfirmRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let serial = enrol::confirm_for_web(&self.paths, &req.name, &req.fingerprint, &mut session, &mut out)
            .await
            .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("confirmed member {} (roster #{serial})", req.name),
            roster_serial: Some(serial.get()),
            details: split_lines(&out),
        })
    }

    async fn node_set(&self, scope: &VaultScope, req: NodeSetRequest) -> Result<ActionOutcome, BackendError> {
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let parse_roles = |list: &[String]| -> Result<Vec<RoleName>, BackendError> {
            list.iter()
                .map(|r| {
                    RoleName::from_str(r.trim()).map_err(|msg| BackendError::InvalidRequest { message: msg })
                })
                .collect()
        };
        let (static_endpoints, clear_static_endpoints) = match req.static_endpoints {
            Some(v) if v.is_empty() => (Vec::new(), true),
            Some(v) => (v, false),
            None => (Vec::new(), false),
        };
        let (allow_exits, clear_allowed_exits) = match req.allow_exits {
            Some(v) if v.is_empty() => (Vec::new(), true),
            Some(v) => (v, false),
            None => (Vec::new(), false),
        };
        let args = NodeSetArgs {
            name: req.name.clone(),
            spoke_endpoint: req.spoke_endpoint,
            add_roles: parse_roles(&req.add_roles)?,
            rm_roles: parse_roles(&req.rm_roles)?,
            add_tags: req.add_tags,
            rm_tags: req.rm_tags,
            static_endpoints,
            clear_static_endpoints,
            allow_exits,
            clear_allowed_exits,
            sign,
        };
        let serial = admin::node_set_with_session(&self.paths, &args, &mut session, &mut out)
            .await
            .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: match serial {
                Some(s) => format!("updated member {} (roster #{s})", req.name),
                None => format!("member {} already matches requested settings", req.name),
            },
            roster_serial: serial.map(hopak_proto::Serial::get),
            details: split_lines(&out),
        })
    }

    async fn revoke(
        &self,
        scope: &VaultScope,
        names: Vec<String>,
        force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        if names.is_empty() {
            return Err(BackendError::InvalidRequest {
                message: "at least one name is required to revoke".to_owned(),
            });
        }
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let args = RevokeArgs {
            names: names.clone(),
            prune_policy: true,
            sign,
        };
        let prepared = admin::prepare_revoke(&session.base, session.me, &args, session.clock.now())
            .map_err(map_anyhow)?;
        let signed = session
            .sign_roster(&prepared.candidate, &mut out)
            .await
            .map_err(map_anyhow)?;
        let serial = prepared.candidate.serial();
        session
            .finish(&self.paths, &signed, serial, &mut out)
            .await
            .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("revoked {} (roster #{serial})", names.join(", ")),
            roster_serial: Some(serial.get()),
            details: split_lines(&out),
        })
    }

    async fn policy_get(&self) -> Result<PolicyDocument, BackendError> {
        let (base, _me) = self.read_verified_base().await?;
        let r = base.roster();
        Ok(PolicyDocument {
            roster_serial: r.serial().get(),
            toml: r.policy_toml().to_owned(),
        })
    }

    async fn policy_check(&self, toml: String) -> Result<PolicyCheckResult, BackendError> {
        let (base, _me) = self.read_verified_base().await?;
        let proposal = Proposal::new(&base, &toml).map_err(map_anyhow)?;
        let mut out = Vec::new();
        let res = policy::run_tests(proposal.roster(), "candidate policy", &mut out);
        let parsed = Policy::parse(&toml).ok();
        let tests_run = parsed
            .as_ref()
            .map(|p| p.tests().iter().map(|c| c.allow().chain(c.deny()).count()).sum())
            .unwrap_or(0);
        let lines = split_lines(&out);
        match res {
            Ok(()) => Ok(PolicyCheckResult {
                ok: true,
                tests_run,
                tests_passed: tests_run,
                lines,
            }),
            Err(err) => {
                let mut all_lines = lines;
                all_lines.push(format!("{err:#}"));
                Ok(PolicyCheckResult {
                    ok: false,
                    tests_run,
                    tests_passed: 0,
                    lines: all_lines,
                })
            }
        }
    }

    async fn policy_plan(&self, toml: String) -> Result<PolicyPlanResult, BackendError> {
        let (base, _me) = self.read_verified_base().await?;
        let proposal = Proposal::new(&base, &toml).map_err(map_anyhow)?;
        let (changes, fault) = policy::difference(base.roster(), proposal.roster()).map_err(map_anyhow)?;
        let mut test_out = Vec::new();
        let tests_ok = policy::run_tests(proposal.roster(), "candidate policy", &mut test_out);
        let mut warnings = Vec::new();
        if let Some(f) = fault {
            warnings.push(format!("existing policy fault: {f}"));
        }
        if let Err(err) = &tests_ok {
            warnings.push(format!("policy test failure: {err:#}"));
        }
        let added = changes.opened().iter().map(ToString::to_string).collect();
        let removed = changes.closed().iter().map(ToString::to_string).collect();
        Ok(PolicyPlanResult {
            ok: tests_ok.is_ok(),
            plan_hash: proposal.hash().to_string(),
            added,
            removed,
            warnings,
        })
    }

    async fn policy_apply(
        &self,
        scope: &VaultScope,
        req: PolicyApplyRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let expected_hash = PlanHash::from_str(req.plan_hash.trim())
            .map_err(|msg| BackendError::InvalidRequest { message: msg })?;
        let mut out = Vec::new();
        let mut session = self.open_session(scope, &mut out).await?;
        let sign = sign_args(req.force);
        session
            .fresh_enough(&sign, &mut SystemConsole::new(), &mut out)
            .map_err(map_anyhow)?;
        let proposal = Proposal::new(&session.base, &req.toml).map_err(map_anyhow)?;
        let _diff = policy::difference(session.base.roster(), proposal.roster()).map_err(map_anyhow)?;
        policy::run_tests(proposal.roster(), "candidate policy", &mut out).map_err(map_anyhow)?;
        if proposal.hash() != expected_hash {
            return Err(BackendError::Conflict {
                message: format!(
                    "plan hash {} does not match current candidate ({}); run plan again",
                    req.plan_hash,
                    proposal.hash()
                ),
            });
        }
        let new_roster = session.successor(proposal.into_message()).map_err(map_anyhow)?;
        let signed = session
            .sign_roster(&new_roster, &mut out)
            .await
            .map_err(map_anyhow)?;
        session
            .finish_saying(
                &self.paths,
                &signed,
                new_roster.serial(),
                policy::filter_behind,
                &mut out,
            )
            .await
            .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("applied policy in roster #{}", new_roster.serial()),
            roster_serial: Some(new_roster.serial().get()),
            details: split_lines(&out),
        })
    }

    async fn update_status(&self) -> Result<UpdateStatus, BackendError> {
        let cfg = hopak_update::UpdateConfig::host();
        let report = hopak_update::build_status_report(&cfg).await;
        Ok(to_web_update_status(report))
    }

    async fn update_check(&self, include_prerelease: bool) -> Result<UpdateStatus, BackendError> {
        let cfg = hopak_update::UpdateConfig::host();
        let client = hopak_update::http::PqcGitHubClient::official(&cfg.current_version).map_err(|err| {
            BackendError::Unavailable {
                message: format!("initializing PQC TLS 1.3 GitHub client: {err}"),
            }
        })?;
        let _outcome = hopak_update::check_with_client(&cfg, &client, include_prerelease, None)
            .await
            .map_err(|err| BackendError::Unavailable {
                message: format!("{err:#}"),
            })?;
        let report = hopak_update::build_status_report(&cfg).await;
        Ok(to_web_update_status(report))
    }

    async fn update_apply(&self, req: UpdateApplyRequest) -> Result<ActionOutcome, BackendError> {
        let is_root = rustix::process::geteuid().is_root();
        // UPD-02: unprivileged hopak-web (ProtectSystem=strict) never writes directly into
        // /usr/bin. Non-dry-run installs are decoupled to hopak-update.service (or operator CLI).
        if !is_root && !req.dry_run {
            return trigger_unprivileged_update_apply(&req).await;
        }

        let mut cfg = hopak_update::UpdateConfig::host();
        let _dry_run_stage = if !is_root && req.dry_run {
            let mut nonce = [0_u8; 8];
            let _ok = getrandom::fill(&mut nonce);
            let dir = std::env::temp_dir().join(format!("hopak-web-update-dryrun-{}", hex(&nonce)));
            let dir_for_create = dir.clone();
            let _created =
                tokio::task::spawn_blocking(move || std::fs::create_dir_all(&dir_for_create)).await;
            cfg.state_dir.clone_from(&dir);
            Some(TempDirGuard(dir))
        } else {
            None
        };
        let client = hopak_update::http::PqcGitHubClient::official(&cfg.current_version).map_err(|err| {
            BackendError::Unavailable {
                message: format!("initializing PQC TLS 1.3 GitHub client: {err}"),
            }
        })?;
        let mode = if req.dry_run {
            hopak_update::ApplyMode::DryRun
        } else {
            hopak_update::ApplyMode::Install {
                restart_services: true,
            }
        };
        let opts = hopak_update::ApplyOptions {
            requested_version: req.version,
            include_prerelease: req.include_prerelease,
            method_override: None,
            mode,
            allow_downgrade: false,
        };
        let agent_socket = self.paths.agent_socket.clone();
        let probe = move || {
            let sock = agent_socket.clone();
            async move { status::fetch(&sock).await.is_ok() }
        };
        let outcome = hopak_update::apply_with_client(&cfg, &client, &opts, Some(probe))
            .await
            .map_err(|err| BackendError::Internal {
                message: format!("{err:#}"),
            })?;
        let message = if !outcome.updated {
            format!(
                "hopak {} is already up to date (latest: {})",
                outcome.previous_version, outcome.tag
            )
        } else if outcome.dry_run {
            format!(
                "dry-run PQC verified {} -> {} ({})",
                outcome.previous_version, outcome.installed_version, outcome.asset_name
            )
        } else {
            format!(
                "updated hopak {} -> {} via {}",
                outcome.previous_version,
                outcome.installed_version,
                outcome.method.as_str()
            )
        };
        let mut details = vec![
            format!("tls: {}", outcome.pqc_tls_posture),
            format!("ml-dsa-87 key: {}", outcome.signing_key_fingerprint),
            format!("sha-384: {}", outcome.sha384),
        ];
        if let Some(ver) = outcome.verified_binary_version {
            details.push(format!("health: {ver}"));
        }
        Ok(ActionOutcome {
            message,
            roster_serial: None,
            details,
        })
    }

    async fn update_rollback(&self) -> Result<ActionOutcome, BackendError> {
        if !rustix::process::geteuid().is_root() {
            return Err(BackendError::Unavailable {
                message: "hopak-web runs unprivileged with ProtectSystem=strict and cannot \
                          modify /usr/bin directly; run `sudo hopak update rollback` on the host"
                    .to_owned(),
            });
        }
        let cfg = hopak_update::UpdateConfig::host();
        let outcome = hopak_update::rollback_in(&cfg, false)
            .await
            .map_err(|err| BackendError::Internal {
                message: format!("{err:#}"),
            })?;
        Ok(ActionOutcome {
            message: format!(
                "rolled back hopak {} -> {}",
                outcome.replaced_version, outcome.restored_version
            ),
            roster_serial: None,
            details: outcome.restored_binaries,
        })
    }

    async fn hub_config(&self) -> Result<HubConfigSnapshot, BackendError> {
        self.hub_config_impl().await
    }

    async fn hub_init(&self, scope: &VaultScope, req: HubInitRequest) -> Result<HubInitResult, BackendError> {
        self.hub_init_impl(scope, req).await
    }

    async fn hub_join(&self, req: HubJoinRequest) -> Result<HubJoinResult, BackendError> {
        self.hub_join_impl(req).await
    }

    async fn hub_rekey(&self, req: HubRekeyRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_rekey_impl(req).await
    }

    async fn hub_tunnel_set(&self, req: HubTunnelUpdateRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_tunnel_set_impl(req).await
    }

    async fn hub_netcheck(&self, req: HubNetcheckRequest) -> Result<Value, BackendError> {
        self.hub_netcheck_impl(req).await
    }

    async fn hub_edge_setup(&self, req: HubEdgeSetupRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_setup_impl(req).await
    }

    async fn hub_edge_ext_add(&self, req: EdgeExtAddRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_ext_add_impl(req).await
    }

    async fn hub_edge_ext_rm(&self, name: String) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_ext_rm_impl(name).await
    }

    async fn hub_edge_exit_select(&self, req: EdgeExitSelectRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_exit_select_impl(req).await
    }

    async fn hub_edge_fail_mode(&self, req: EdgeFailModeSetRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_fail_mode_impl(req).await
    }

    async fn hub_edge_dns(&self, req: EdgeDnsActionRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_dns_impl(req).await
    }

    async fn hub_edge_bypass(&self, req: EdgeBypassActionRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_bypass_impl(req).await
    }

    async fn hub_edge_feeds(&self, req: EdgeFeedsActionRequest) -> Result<ActionOutcome, BackendError> {
        self.hub_edge_feeds_impl(req).await
    }
}

/// Decouples unprivileged `hopak-web` update apply from `/usr/bin` writes by triggering the
/// privileged `hopak-update.service` unit (UPD-02).
async fn trigger_unprivileged_update_apply(req: &UpdateApplyRequest) -> Result<ActionOutcome, BackendError> {
    if req.version.is_none() && !req.include_prerelease {
        return match hopak_update::install::trigger_update_service().await {
            Ok(()) => Ok(ActionOutcome {
                message: "triggered privileged hopak-update.service to apply official PQC update".to_owned(),
                roster_serial: None,
                details: vec![
                    "unit: hopak-update.service (asynchronous)".to_owned(),
                    "check `hopak update status` or journalctl -u hopak-update.service".to_owned(),
                ],
            }),
            Err(err) => Err(BackendError::Unavailable {
                message: format!(
                    "hopak-web runs unprivileged with ProtectSystem=strict and cannot write /usr/bin \
                     directly (systemctl trigger failed: {err}); run `sudo systemctl start \
                     hopak-update.service` or `sudo hopak update apply`"
                ),
            }),
        };
    }
    Err(BackendError::Unavailable {
        message: "hopak-web runs unprivileged with ProtectSystem=strict; run `sudo hopak update apply` on \
                  the host to install a specific version or pre-release"
            .to_owned(),
    })
}

fn to_web_update_status(r: hopak_update::UpdateStatusReport) -> UpdateStatus {
    UpdateStatus {
        current_version: r.current_version,
        repository: r.repository,
        pqc_suite: r.pqc_suite,
        trusted_key_count: r.trusted_key_count,
        install_method: r.install_method.as_str().to_owned(),
        timer_enabled: r.timer_enabled,
        latest_version: r.latest_version,
        latest_tag: r.latest_tag,
        update_available: r.update_available,
        signature_status: r.signature_status.map(|s| s.as_str().to_owned()),
        signing_key_fingerprint: r.signing_key_fingerprint,
        pqc_tls_posture: r.pqc_tls_posture,
        release_url: r.release_url,
        published_at: r.published_at,
        last_checked_at: r.last_checked_at,
        last_applied_at: r.last_applied_at,
        last_outcome: r.last_outcome,
        rollback_version: r.rollback_version,
    }
}

const fn sign_args(force: bool) -> SignArgs {
    SignArgs {
        force,
        passphrase_file: None,
    }
}

pub(crate) fn split_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_device_add_inputs(
    req: &DeviceAddRequest,
) -> Result<(Vec<Ipv4Addr>, Expiry, Option<stock::Resolvers>), BackendError> {
    let dns: Vec<Ipv4Addr> = req
        .dns
        .iter()
        .map(|s| {
            Ipv4Addr::from_str(s.trim()).map_err(|_err| BackendError::InvalidRequest {
                message: format!("invalid IPv4 DNS resolver {s:?}"),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let expires_str = req.days.map_or_else(|| "180d".to_owned(), |d| format!("{d}d"));
    let expires =
        Expiry::from_str(&expires_str).map_err(|msg| BackendError::InvalidRequest { message: msg })?;
    let exit = admin::add_resolvers(req.exit, &dns).map_err(map_anyhow)?;
    Ok((dns, expires, exit))
}

type DeviceAddTarget = (
    hopak_proto::Endpoint,
    hopak_proto::WgPublicKey,
    u16,
    hopak_proto::NodeId,
    Ipv4Addr,
    std::net::Ipv6Addr,
    u16,
    hopak_proto::AddressPlan,
);

fn resolve_device_add_target(
    session: &Session,
    req: &DeviceAddRequest,
    cli_args: &SpokeAddArgs,
    wants_exit: bool,
) -> Result<DeviceAddTarget, BackendError> {
    let base = session.base.roster();
    let me = session.me;
    if roster::name_taken(base, &req.name) {
        return Err(BackendError::Conflict {
            message: format!("device or member name {:?} is already taken", req.name),
        });
    }
    let (_gw_name, spoke_endpoint) = admin::this_gateway(base, me, cli_args).map_err(map_anyhow)?;
    if wants_exit {
        admin::gateway_knows_the_exit(&session.base, me).map_err(map_anyhow)?;
    }
    let record = session
        .base
        .state()
        .record(me)
        .ok_or_else(|| BackendError::Unavailable {
            message: "gateway has not published a node record yet".to_owned(),
        })?;
    let gw = record
        .object()
        .gateway()
        .ok_or_else(|| BackendError::Unavailable {
            message: "gateway record has no gateway key".to_owned(),
        })?;
    let node = roster::next_node_id(base).map_err(map_anyhow)?;
    let plan = base.address_plan();
    let (v4, v6) = plan.app(node).map_err(|err| BackendError::Internal {
        message: err.to_string(),
    })?;
    Ok((
        spoke_endpoint,
        gw.key(),
        gw.port(),
        node,
        v4,
        v6,
        base.params().mtu(),
        plan,
    ))
}

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

type RenderedSpokeConfigs = (
    Zeroizing<String>,
    Zeroizing<String>,
    Option<Zeroizing<String>>,
    Option<Zeroizing<String>>,
);

fn render_spoke_configs(
    primary: &StockConfig<'_>,
    lan_endpoint: Option<&hopak_proto::Endpoint>,
) -> Result<RenderedSpokeConfigs, BackendError> {
    let config_str = stock::render(primary);
    let qr_svg = Zeroizing::new(render_qr_svg(&config_str).map_err(|err| BackendError::Internal {
        message: err.to_string(),
    })?);
    let (lan_config, lan_qr_svg) = if let Some(lan_ep) = lan_endpoint {
        let lstr = stock::render(&StockConfig {
            private_key: primary.private_key,
            v4: primary.v4,
            v6: primary.v6,
            mtu: primary.mtu,
            gateway_key: primary.gateway_key,
            psk: primary.psk,
            endpoint: lan_ep,
            plan: primary.plan,
            exit: primary.exit,
        });
        let lqr = Zeroizing::new(render_qr_svg(&lstr).map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })?);
        (Some(lstr), Some(lqr))
    } else {
        (None, None)
    };
    Ok((config_str, qr_svg, lan_config, lan_qr_svg))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "signature matches `.map_err(map_anyhow)` conversion sites cleanly"
)]
pub(crate) fn map_anyhow(err: anyhow::Error) -> BackendError {
    for cause in err.chain() {
        if let Some(signerd_err) = cause.downcast_ref::<SignerdClientError>() {
            return match signerd_err {
                SignerdClientError::AuthorityLocked => BackendError::AuthorityLocked,
                SignerdClientError::InvalidPassphrase => BackendError::InvalidPassphrase,
                SignerdClientError::PolicyDenied(msg) => {
                    BackendError::InvalidRequest { message: msg.clone() }
                }
                SignerdClientError::Unavailable(msg) => BackendError::Unavailable { message: msg.clone() },
                SignerdClientError::Rejected(msg) => BackendError::Internal { message: msg.clone() },
            };
        }
    }
    let text = format!("{err:#}");
    let lower = text.to_ascii_lowercase();
    if lower.contains("not found") || lower.contains("no device") || lower.contains("no open invite") {
        BackendError::NotFound { message: text }
    } else if lower.contains("already") || lower.contains("is taken") || lower.contains("conflict") {
        BackendError::Conflict { message: text }
    } else if lower.contains("unreachable") || lower.contains("no mesh yet") {
        BackendError::Unavailable { message: text }
    } else {
        BackendError::InvalidRequest { message: text }
    }
}

fn split_role_list(val: Option<&Value>) -> Vec<Value> {
    match val {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty() && *part != "-" && *part != "none")
            .map(|part| Value::String(part.to_owned()))
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn build_address_plan(doc: &Value) -> Option<AddressPlan> {
    let mesh4_str = doc.pointer("/roster/mesh4").and_then(Value::as_str)?;
    let mesh4 = Mesh4::from_str(mesh4_str).ok()?;
    let mesh_id_hex = doc.pointer("/node/mesh_id").and_then(Value::as_str)?;
    let mesh_bytes = hopakd::text::parse_hex(mesh_id_hex)?;
    let mesh_id = MeshId::try_from(mesh_bytes.as_slice()).ok()?;
    Some(AddressPlan::new(mesh4, &mesh_id))
}

pub(crate) fn app_ips_for(
    plan: Option<&AddressPlan>,
    raw_id: Option<u64>,
) -> (Option<String>, Option<String>) {
    let Some(plan) = plan else {
        return (None, None);
    };
    let Some((v4, v6)) = raw_id
        .and_then(|n| u16::try_from(n).ok())
        .and_then(NodeId::new)
        .and_then(|id| plan.app(id).ok())
    else {
        return (None, None);
    };
    (Some(v4.to_string()), Some(v6.to_string()))
}

fn enrich_node_and_spokes(doc: &mut Value, plan: Option<&AddressPlan>, mesh4: Option<String>) {
    let hub_id = doc.pointer("/node/node_id").and_then(Value::as_u64);
    let (hub_v4, hub_v6) = app_ips_for(plan, hub_id);
    if let Some(node_obj) = doc.get_mut("node").and_then(Value::as_object_mut) {
        let roles = split_role_list(node_obj.get("roles"));
        node_obj.insert("roles".to_owned(), Value::Array(roles));
        if !node_obj.contains_key("mesh4")
            && let Some(m4) = mesh4
        {
            node_obj.insert("mesh4".to_owned(), Value::String(m4));
        }
        if !node_obj.contains_key("app4")
            && let Some(v4) = hub_v4
        {
            node_obj.insert("app4".to_owned(), Value::String(v4));
        }
        if !node_obj.contains_key("app6")
            && let Some(v6) = hub_v6
        {
            node_obj.insert("app6".to_owned(), Value::String(v6));
        }
    }
    if let Some(spokes) = doc.get_mut("spokes").and_then(Value::as_array_mut) {
        for spoke in spokes {
            let sid = spoke.get("node_id").and_then(Value::as_u64);
            let (sv4, sv6) = app_ips_for(plan, sid);
            if let Some(obj) = spoke.as_object_mut() {
                if !obj.contains_key("app4")
                    && let Some(v4) = sv4
                {
                    obj.insert("app4".to_owned(), Value::String(v4));
                }
                if !obj.contains_key("app6")
                    && let Some(v6) = sv6
                {
                    obj.insert("app6".to_owned(), Value::String(v6));
                }
            }
        }
    }
}

/// Enriches `hopakd`'s raw status JSON with normalized `roles` arrays, derived `AddressPlan`
/// mesh IPs (`app4`/`app6`), and top-level `peers`/`invites` views expected by `hopak-web` and
/// mobile mTLS admin clients.
fn enrich_status_for_web(doc: &mut Value) {
    let plan = build_address_plan(doc);
    let mesh4 = doc
        .pointer("/roster/mesh4")
        .and_then(Value::as_str)
        .map(str::to_owned);
    enrich_node_and_spokes(doc, plan.as_ref(), mesh4);

    let mut members = Vec::new();
    let mut invites = Vec::new();
    let live_hpk0: Vec<Value> = doc
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|dev| dev.get("device").and_then(Value::as_str) == Some("hpk0"))
        .flat_map(|dev| dev.get("peers").and_then(Value::as_array).into_iter().flatten())
        .cloned()
        .collect();

    if let Some(netmap_peers) = doc.pointer("/netmap/peers").and_then(Value::as_array) {
        for peer in netmap_peers {
            let kind = peer.get("kind").and_then(Value::as_str);
            if kind == Some("member") {
                let pid = peer.get("node_id").and_then(Value::as_u64);
                let (pv4, pv6) = app_ips_for(plan.as_ref(), pid);
                let key = peer.get("key").and_then(Value::as_str);
                let live = key.and_then(|k| {
                    live_hpk0
                        .iter()
                        .find(|lp| lp.get("key").and_then(Value::as_str) == Some(k))
                });
                let endpoint = live
                    .and_then(|lp| lp.get("endpoint"))
                    .filter(|v| !v.is_null())
                    .or_else(|| peer.get("first_endpoint"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let hs_age = live
                    .and_then(|lp| lp.get("handshake_age_s"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let rx = live
                    .and_then(|lp| lp.get("rx_bytes"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let tx = live
                    .and_then(|lp| lp.get("tx_bytes"))
                    .cloned()
                    .unwrap_or(Value::Null);
                members.push(serde_json::json!({
                    "name": peer.get("name").cloned().unwrap_or(Value::Null),
                    "node_id": peer.get("node_id").cloned().unwrap_or(Value::Null),
                    "app4": pv4,
                    "app6": pv6,
                    "endpoint": endpoint,
                    "handshake_age_s": hs_age,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "roles": split_role_list(peer.get("roles")),
                    "tags": split_role_list(peer.get("tags")),
                }));
            } else if kind == Some("invite") {
                invites.push(serde_json::json!({
                    "name": peer.get("name").cloned().unwrap_or(Value::Null),
                    "node_id": peer.get("node_id").cloned().unwrap_or(Value::Null),
                    "not_after": peer.get("not_after").cloned().unwrap_or(Value::Null),
                }));
            }
        }
    }
    if let Some(root) = doc.as_object_mut() {
        if !root.contains_key("peers") {
            root.insert("peers".to_owned(), Value::Array(members));
        }
        if !root.contains_key("invites") {
            root.insert("invites".to_owned(), Value::Array(invites));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrich_status_populates_mesh_ips_roles_peers_and_invites() {
        let mesh_id = MeshId::from_bytes([0x42_u8; 32]);
        let mut doc = serde_json::json!({
            "node": {
                "initialised": true,
                "name": "hub",
                "node_id": 1,
                "roles": "coordinator, gateway",
                "mesh_id": hex(mesh_id.as_bytes()),
            },
            "roster": { "serial": 3, "mesh4": "100.80.7.0/24" },
            "netmap": {
                "peers": [
                    {
                        "device": "hpk0",
                        "kind": "member",
                        "node_id": 2,
                        "name": "box2",
                        "key": "k-box2",
                        "roles": "relay, witness",
                        "first_endpoint": "198.51.100.7:51821",
                    },
                    {
                        "device": "hpk0",
                        "kind": "invite",
                        "node_id": 3,
                        "name": "laptop-linux",
                        "not_after": 1_800_000_000_u64,
                    }
                ]
            },
            "devices": [{
                "device": "hpk0",
                "peers": [{
                    "key": "k-box2",
                    "endpoint": "203.0.113.9:51821",
                    "handshake_age_s": 12,
                    "rx_bytes": 4096,
                    "tx_bytes": 8192,
                }]
            }],
            "spokes": [{
                "node_id": 4,
                "name": "my-phone",
                "standing": "active",
                "exit": false,
            }]
        });

        enrich_status_for_web(&mut doc);

        assert_eq!(doc["node"]["app4"], "100.80.7.1");
        assert_eq!(doc["node"]["mesh4"], "100.80.7.0/24");
        assert_eq!(
            doc["node"]["roles"],
            serde_json::json!(["coordinator", "gateway"])
        );
        assert_eq!(doc["spokes"][0]["app4"], "100.80.7.4");
        assert_eq!(doc["peers"][0]["name"], "box2");
        assert_eq!(doc["peers"][0]["app4"], "100.80.7.2");
        assert_eq!(doc["peers"][0]["endpoint"], "203.0.113.9:51821");
        assert_eq!(doc["peers"][0]["roles"], serde_json::json!(["relay", "witness"]));
        assert_eq!(doc["invites"][0]["name"], "laptop-linux");
    }
}
