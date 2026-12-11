//! Privilege-separated authority signing daemon (`hopak admin signerd`) and its `AF_UNIX` client
//! ([`SignerClient`]; `DESIGN.md` sections 3.6, 4.6, and decision-log row 171).
//!
//! Isolates `authority.key` / `authority.tpm` and `last-signed{,.roster}` into a dedicated
//! networkless daemon (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `LimitCORE=0`) so
//! `hopak-web` and `hopak-mcp` never map the authority key into their address space.
//!
//! # Guarantees
//!
//! - **Principal-scoped leases:** Every `scope` must prove knowledge of the passphrase/PIN via
//!   `Unlock`, receives an isolated idle-timeout lease, and when the last lease expires or locks,
//!   the in-memory [`LocalAuthoritySigner`] is immediately dropped and zeroized.
//! - **Remote rank-0 guard:** Scopes starting with `web:` or `mcp:` are strictly forbidden from
//!   mutating `roster.authorities`, even if the hub's key happens to sit at rank 0.
//! - **Crash-consistent anti-equivocation:** `SignRoster` enforces `AdminDir::last_signed` and
//!   persists `last-signed.roster` + `last-signed` before returning the signature.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use hopak_keystore::AuthoritySigner;
use hopak_proto::{MeshId, RevocationList, Roster, SigPublicKey, wire};
use hopak_trust::{Passphrase, roster_hash};
use hopak_web::backend::AuthorityStatus;
use hopak_web::error::BackendError;
use hopakd::text::{hex, parse_hex};
use prost::Message as _;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use zeroize::Zeroizing;

use crate::authority::{AdminDir, CustodyInfo, CustodyMode, LocalAuthoritySigner};

/// Default `AF_UNIX` socket path for `hopak-signerd`.
pub const DEFAULT_SIGNER_SOCKET: &str = "/run/hopak-signer/signer.sock";
/// Maximum wire frame size accepted on `signer.sock` (`256` KiB; matches `DESIGN.md` section 4.2).
pub const MAX_SIGNERD_FRAME_LEN: usize = 262_144;
/// Maximum concurrent principal leases tracked by `hopak-signerd`.
const MAX_LEASES: usize = 16;
/// Bounded actor command queue depth.
const ACTOR_QUEUE_CAP: usize = 32;
/// Per-RPC client/server I/O timeout so neither side hangs indefinitely.
const IPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Interval at which idle leases are swept even if no new RPC arrives.
const SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Structured error returned by [`SignerClient`] operations.
#[derive(Debug)]
pub enum SignerdClientError {
    /// Target scope is not unlocked or its idle lease expired.
    AuthorityLocked,
    /// Passphrase or TPM PIN rejected.
    InvalidPassphrase,
    /// Policy guard refused the signing operation (e.g. remote authority-set mutation).
    PolicyDenied(String),
    /// Signing daemon socket could not be reached.
    Unavailable(String),
    /// Signing daemon rejected the request or encountered an internal failure.
    Rejected(String),
}

impl std::fmt::Display for SignerdClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthorityLocked => f.write_str("authority signer is locked for this session"),
            Self::InvalidPassphrase => f.write_str("invalid authority passphrase or TPM PIN"),
            Self::PolicyDenied(msg) => write!(f, "signer policy refused request: {msg}"),
            Self::Unavailable(msg) => write!(f, "authority signer daemon unreachable: {msg}"),
            Self::Rejected(msg) => write!(f, "authority signer refused request: {msg}"),
        }
    }
}

impl std::error::Error for SignerdClientError {}

impl From<SignerdClientError> for BackendError {
    fn from(err: SignerdClientError) -> Self {
        match err {
            SignerdClientError::AuthorityLocked => Self::AuthorityLocked,
            SignerdClientError::InvalidPassphrase => Self::InvalidPassphrase,
            SignerdClientError::PolicyDenied(message) => Self::InvalidRequest { message },
            SignerdClientError::Unavailable(message) => Self::Unavailable { message },
            SignerdClientError::Rejected(message) => Self::Internal { message },
        }
    }
}

enum WireRequest {
    Status {
        scope: String,
    },
    Unlock {
        scope: String,
        passphrase_hex: Zeroizing<String>,
        expected_mesh_hex: Option<String>,
    },
    Lock {
        scope: String,
    },
    SignRoster {
        scope: String,
        roster_payload_hex: String,
    },
    SignCrl {
        scope: String,
        crl_payload_hex: String,
    },
}

impl WireRequest {
    fn to_json(&self) -> Value {
        match self {
            Self::Status { scope } => json!({ "op": "status", "scope": scope }),
            Self::Unlock {
                scope,
                passphrase_hex,
                expected_mesh_hex,
            } => json!({
                "op": "unlock",
                "scope": scope,
                "passphrase_hex": passphrase_hex.as_str(),
                "expected_mesh_hex": expected_mesh_hex,
            }),
            Self::Lock { scope } => json!({ "op": "lock", "scope": scope }),
            Self::SignRoster {
                scope,
                roster_payload_hex,
            } => json!({
                "op": "sign_roster",
                "scope": scope,
                "roster_payload_hex": roster_payload_hex,
            }),
            Self::SignCrl {
                scope,
                crl_payload_hex,
            } => json!({
                "op": "sign_crl",
                "scope": scope,
                "crl_payload_hex": crl_payload_hex,
            }),
        }
    }

    fn from_json(val: &Value) -> anyhow::Result<Self> {
        let op = val
            .get("op")
            .and_then(Value::as_str)
            .context("missing op field")?;
        let scope = val
            .get("scope")
            .and_then(Value::as_str)
            .context("missing scope field")?
            .to_owned();
        match op {
            "status" => Ok(Self::Status { scope }),
            "lock" => Ok(Self::Lock { scope }),
            "unlock" => {
                let pass = val
                    .get("passphrase_hex")
                    .and_then(Value::as_str)
                    .context("missing passphrase_hex")?;
                let expected_mesh_hex = val
                    .get("expected_mesh_hex")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Ok(Self::Unlock {
                    scope,
                    passphrase_hex: Zeroizing::new(pass.to_owned()),
                    expected_mesh_hex,
                })
            }
            "sign_roster" => {
                let payload = val
                    .get("roster_payload_hex")
                    .and_then(Value::as_str)
                    .context("missing roster_payload_hex")?;
                Ok(Self::SignRoster {
                    scope,
                    roster_payload_hex: payload.to_owned(),
                })
            }
            "sign_crl" => {
                let payload = val
                    .get("crl_payload_hex")
                    .and_then(Value::as_str)
                    .context("missing crl_payload_hex")?;
                Ok(Self::SignCrl {
                    scope,
                    crl_payload_hex: payload.to_owned(),
                })
            }
            other => bail!("unknown op {other:?}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireErrorCode {
    AuthorityLocked,
    InvalidPassphrase,
    PolicyDenied,
    Rejected,
}

impl WireErrorCode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorityLocked => "authority_locked",
            Self::InvalidPassphrase => "invalid_passphrase",
            Self::PolicyDenied => "policy_denied",
            Self::Rejected => "rejected",
        }
    }

    fn from_str_code(s: &str) -> Self {
        match s {
            "authority_locked" => Self::AuthorityLocked,
            "invalid_passphrase" => Self::InvalidPassphrase,
            "policy_denied" => Self::PolicyDenied,
            _ => Self::Rejected,
        }
    }
}

enum WireReply {
    Status {
        unlocked: bool,
        remaining_secs: u64,
        idle_timeout_secs: u64,
        key_fingerprint: Option<String>,
        public_key_hex: Option<String>,
        custody_mode: String,
        algorithm: Option<String>,
        requires_secret: bool,
    },
    Signed {
        signed_wire_hex: String,
    },
    Error {
        code: WireErrorCode,
        message: String,
    },
}

impl WireReply {
    fn to_json(&self) -> Value {
        match self {
            Self::Status {
                unlocked,
                remaining_secs,
                idle_timeout_secs,
                key_fingerprint,
                public_key_hex,
                custody_mode,
                algorithm,
                requires_secret,
            } => json!({
                "result": "status",
                "unlocked": unlocked,
                "remaining_secs": remaining_secs,
                "idle_timeout_secs": idle_timeout_secs,
                "key_fingerprint": key_fingerprint,
                "public_key_hex": public_key_hex,
                "custody_mode": custody_mode,
                "algorithm": algorithm,
                "requires_secret": requires_secret,
            }),
            Self::Signed { signed_wire_hex } => json!({
                "result": "signed",
                "signed_wire_hex": signed_wire_hex,
            }),
            Self::Error { code, message } => json!({
                "result": "error",
                "code": code.as_str(),
                "message": message,
            }),
        }
    }

    fn from_json(val: &Value) -> anyhow::Result<Self> {
        let result = val
            .get("result")
            .and_then(Value::as_str)
            .context("missing result field")?;
        match result {
            "status" => Ok(Self::Status {
                unlocked: val.get("unlocked").and_then(Value::as_bool).unwrap_or(false),
                remaining_secs: val.get("remaining_secs").and_then(Value::as_u64).unwrap_or(0),
                idle_timeout_secs: val.get("idle_timeout_secs").and_then(Value::as_u64).unwrap_or(0),
                key_fingerprint: val
                    .get("key_fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                public_key_hex: val
                    .get("public_key_hex")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                custody_mode: val
                    .get("custody_mode")
                    .and_then(Value::as_str)
                    .unwrap_or("software_v2")
                    .to_owned(),
                algorithm: val.get("algorithm").and_then(Value::as_str).map(str::to_owned),
                requires_secret: val
                    .get("requires_secret")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            }),
            "signed" => {
                let hex_str = val
                    .get("signed_wire_hex")
                    .and_then(Value::as_str)
                    .context("missing signed_wire_hex")?;
                Ok(Self::Signed {
                    signed_wire_hex: hex_str.to_owned(),
                })
            }
            "error" => {
                let code = val
                    .get("code")
                    .and_then(Value::as_str)
                    .map(WireErrorCode::from_str_code)
                    .unwrap_or(WireErrorCode::Rejected);
                let message = val
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("signer error")
                    .to_owned();
                Ok(Self::Error { code, message })
            }
            other => bail!("unknown reply result {other:?}"),
        }
    }
}

enum ActorCmd {
    Handle {
        req: WireRequest,
        reply: oneshot::Sender<WireReply>,
    },
}

struct DaemonState {
    admin_dir: AdminDir,
    idle_timeout: Duration,
    signer: Option<LocalAuthoritySigner>,
    leases: BTreeMap<String, Instant>,
}

impl DaemonState {
    fn new(admin_dir: AdminDir, idle_timeout: Duration) -> Self {
        Self {
            admin_dir,
            idle_timeout,
            signer: None,
            leases: BTreeMap::new(),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let timeout = self.idle_timeout;
        self.leases
            .retain(|_scope, last_used| now.saturating_duration_since(*last_used) < timeout);
        if self.leases.is_empty() {
            self.signer = None;
        }
    }

    fn insert_lease(&mut self, scope: String, now: Instant) {
        self.prune_expired(now);
        if !self.leases.contains_key(&scope)
            && self.leases.len() >= MAX_LEASES
            && let Some(oldest) = self
                .leases
                .iter()
                .min_by_key(|(_k, v)| **v)
                .map(|(k, _v)| k.clone())
        {
            self.leases.remove(&oldest);
        }
        self.leases.insert(scope, now);
    }

    fn check_and_touch_lease(&mut self, scope: &str, now: Instant) -> bool {
        self.prune_expired(now);
        let Some(last_used) = self.leases.get_mut(scope) else {
            return false;
        };
        if self.signer.is_none() {
            self.leases.clear();
            return false;
        }
        *last_used = now;
        true
    }
}

/// Configuration for running `hopak-signerd`.
#[derive(Debug, Clone)]
pub struct SignerdConfig {
    /// Path to the `AF_UNIX` socket to bind (`0660` permissions).
    pub socket_path: PathBuf,
    /// Admin state directory holding `authority.key` / `authority.tpm` and `last-signed`.
    pub admin_dir: PathBuf,
    /// Idle timeout before an unlocked principal lease expires and wipes the signer.
    pub idle_timeout: Duration,
}

/// Runs `hopak-signerd` until `SIGINT`/`SIGTERM` arrives.
pub async fn run_daemon(config: SignerdConfig) -> anyhow::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut signals = JoinSet::new();
    signals.spawn(async move {
        let _sig = tokio::signal::ctrl_c().await;
        let _sent = shutdown_tx.send(true);
    });
    let res = serve_until(config, shutdown_rx).await;
    signals.abort_all();
    res
}

/// Binds `config.socket_path` and serves signing requests until `shutdown` signals `true`.
pub async fn serve_until(config: SignerdConfig, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    let sock_for_prep = config.socket_path.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        if let Some(parent) = sock_for_prep.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating socket directory {}", parent.display()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&sock_for_prep) {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to unlink symlink at signer socket {}",
                    sock_for_prep.display()
                );
            }
            let _removed = fs::remove_file(&sock_for_prep);
        }
        Ok(())
    })
    .await
    .context("preparing signer socket path")??;

    let listener = UnixListener::bind(&config.socket_path)
        .with_context(|| format!("binding signer socket {}", config.socket_path.display()))?;
    let sock_for_perm = config.socket_path.clone();
    tokio::task::spawn_blocking(move || {
        fs::set_permissions(&sock_for_perm, fs::Permissions::from_mode(0o660))
            .with_context(|| format!("setting 0660 on {}", sock_for_perm.display()))
    })
    .await
    .context("setting signer socket permissions")??;

    let (cmd_tx, cmd_rx) = mpsc::channel(ACTOR_QUEUE_CAP);
    let actor_shutdown = shutdown.clone();
    let admin_dir = AdminDir::new(&config.admin_dir);
    let mut tasks = JoinSet::new();
    tasks.spawn(run_actor(
        DaemonState::new(admin_dir, config.idle_timeout),
        cmd_rx,
        actor_shutdown,
    ));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(_done) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, _addr) = accepted.context("accepting signer connection")?;
                let tx = cmd_tx.clone();
                tasks.spawn(async move {
                    let _handled = tokio::time::timeout(IPC_TIMEOUT, handle_connection(stream, tx)).await;
                });
            }
        }
    }

    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let sock_for_cleanup = config.socket_path;
    let _cleaned = tokio::task::spawn_blocking(move || fs::remove_file(&sock_for_cleanup)).await;
    Ok(())
}

async fn handle_connection(mut stream: UnixStream, cmd_tx: mpsc::Sender<ActorCmd>) -> anyhow::Result<()> {
    let raw_req = read_frame(&mut stream).await?;
    let parsed_json: Result<Value, _> = serde_json::from_slice(&raw_req);
    drop(raw_req);
    let reply = match parsed_json
        .map_err(anyhow::Error::from)
        .and_then(|v| WireRequest::from_json(&v))
    {
        Ok(req) => {
            let (reply_tx, reply_rx) = oneshot::channel();
            if cmd_tx
                .send(ActorCmd::Handle { req, reply: reply_tx })
                .await
                .is_err()
            {
                WireReply::Error {
                    code: WireErrorCode::Rejected,
                    message: "signer daemon shutting down".to_owned(),
                }
            } else {
                reply_rx.await.unwrap_or(WireReply::Error {
                    code: WireErrorCode::Rejected,
                    message: "signer actor dropped request".to_owned(),
                })
            }
        }
        Err(err) => WireReply::Error {
            code: WireErrorCode::Rejected,
            message: format!("malformed request frame: {err}"),
        },
    };
    let encoded = serde_json::to_vec(&reply.to_json()).context("encoding signer reply")?;
    write_frame(&mut stream, &encoded).await
}

async fn run_actor(
    mut state: DaemonState,
    mut rx: mpsc::Receiver<ActorCmd>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    state.leases.clear();
                    state.signer = None;
                    break;
                }
            }
            _ = ticker.tick() => {
                state.prune_expired(Instant::now());
            }
            maybe_cmd = rx.recv() => {
                let Some(ActorCmd::Handle { req, reply }) = maybe_cmd else {
                    state.leases.clear();
                    state.signer = None;
                    break;
                };
                let resp = process_request(&mut state, req).await;
                let _sent = reply.send(resp);
            }
        }
    }
}

async fn process_request(state: &mut DaemonState, req: WireRequest) -> WireReply {
    match req {
        WireRequest::Status { scope } => build_status_reply(state, &scope).await,
        WireRequest::Lock { scope } => {
            state.leases.remove(&scope);
            state.prune_expired(Instant::now());
            build_status_reply(state, &scope).await
        }
        WireRequest::Unlock {
            scope,
            passphrase_hex,
            expected_mesh_hex,
        } => handle_unlock(state, scope, &passphrase_hex, expected_mesh_hex).await,
        WireRequest::SignRoster {
            scope,
            roster_payload_hex,
        } => handle_sign_roster(state, &scope, &roster_payload_hex).await,
        WireRequest::SignCrl {
            scope,
            crl_payload_hex,
        } => handle_sign_crl(state, &scope, &crl_payload_hex).await,
    }
}

async fn read_custody_and_pub(state: &DaemonState) -> (CustodyInfo, Option<SigPublicKey>) {
    let unlocked_pub = state.signer.as_ref().map(|s| s.public_key().clone());
    let admin_dir = state.admin_dir.clone();
    let (custody, disk_pub) = tokio::task::spawn_blocking(move || {
        let custody = admin_dir.custody_info();
        let disk_pub = admin_dir.public_key().ok().flatten();
        (custody, disk_pub)
    })
    .await
    .unwrap_or((
        CustodyInfo {
            mode: CustodyMode::None,
            algorithm: None,
        },
        None,
    ));
    let pub_key = unlocked_pub.or(disk_pub);
    let alg = pub_key.as_ref().map(SigPublicKey::alg).or(custody.algorithm);
    (
        CustodyInfo {
            mode: custody.mode,
            algorithm: alg,
        },
        pub_key,
    )
}

async fn build_status_reply(state: &mut DaemonState, scope: &str) -> WireReply {
    let now = Instant::now();
    state.prune_expired(now);
    let (custody, pub_key) = read_custody_and_pub(state).await;
    let key_fingerprint = pub_key.as_ref().map(|k| k.key_id().to_string());
    let public_key_hex = pub_key.as_ref().map(|k| hex(&k.to_wire()));
    let custody_mode = custody.mode.as_str().to_owned();
    let algorithm = custody.algorithm_name();
    let requires_secret = custody.requires_secret();
    if let Some(last_used) = state.leases.get(scope)
        && state.signer.is_some()
    {
        let elapsed = now.saturating_duration_since(*last_used);
        let remaining = state.idle_timeout.saturating_sub(elapsed).as_secs();
        return WireReply::Status {
            unlocked: true,
            remaining_secs: remaining,
            idle_timeout_secs: state.idle_timeout.as_secs(),
            key_fingerprint,
            public_key_hex,
            custody_mode,
            algorithm,
            requires_secret,
        };
    }
    WireReply::Status {
        unlocked: false,
        remaining_secs: 0,
        idle_timeout_secs: state.idle_timeout.as_secs(),
        key_fingerprint,
        public_key_hex,
        custody_mode,
        algorithm,
        requires_secret,
    }
}

async fn handle_unlock(
    state: &mut DaemonState,
    scope: String,
    passphrase_hex: &str,
    expected_mesh_hex: Option<String>,
) -> WireReply {
    if scope.trim().is_empty() || scope.len() > 128 {
        return WireReply::Error {
            code: WireErrorCode::Rejected,
            message: "invalid signer scope".to_owned(),
        };
    }
    let Some(raw_pass) = parse_hex(passphrase_hex).map(Zeroizing::new) else {
        return WireReply::Error {
            code: WireErrorCode::Rejected,
            message: "malformed passphrase hex".to_owned(),
        };
    };
    let expected_mesh = match expected_mesh_hex {
        Some(ref mhex) => {
            let Some(bytes) = parse_hex(mhex) else {
                return WireReply::Error {
                    code: WireErrorCode::Rejected,
                    message: "malformed mesh id hex".to_owned(),
                };
            };
            let Ok(mid) = MeshId::try_from(bytes.as_slice()) else {
                return WireReply::Error {
                    code: WireErrorCode::Rejected,
                    message: "expected_mesh must be 32 bytes".to_owned(),
                };
            };
            Some(mid)
        }
        None => None,
    };
    let passphrase = (!raw_pass.is_empty()).then(|| Passphrase::from_bytes(raw_pass.to_vec()));
    let admin_dir = state.admin_dir.clone();
    // Always run `open_signer` even if another scope already unlocked the daemon so no principal can
    // piggyback on an existing unlock without proving knowledge of the passphrase/PIN (or PCR match).
    let unsealed = tokio::task::spawn_blocking(move || {
        let signer = admin_dir.open_signer(passphrase.as_ref(), expected_mesh)?;
        if admin_dir.public_key().ok().flatten().is_none() {
            let _kept = admin_dir.keep_public_key(signer.public_key());
        }
        Ok::<LocalAuthoritySigner, anyhow::Error>(signer)
    })
    .await;

    match unsealed {
        Ok(Ok(signer)) => {
            state.insert_lease(scope.clone(), Instant::now());
            state.signer = Some(signer);
            build_status_reply(state, &scope).await
        }
        Ok(Err(_err)) => WireReply::Error {
            code: WireErrorCode::InvalidPassphrase,
            message: "invalid passphrase or TPM PIN".to_owned(),
        },
        Err(join_err) => WireReply::Error {
            code: WireErrorCode::Rejected,
            message: format!("unlock worker failed: {join_err}"),
        },
    }
}

fn is_remote_scope(scope: &str) -> bool {
    scope.starts_with("web:") || scope.starts_with("mcp:")
}

async fn ensure_lease_or_pcr_auto_unlock(state: &mut DaemonState, scope: &str) -> Result<(), WireReply> {
    if state.check_and_touch_lease(scope, Instant::now()) {
        return Ok(());
    }
    let admin_dir = state.admin_dir.clone();
    let auto_opened = tokio::task::spawn_blocking(move || {
        if admin_dir.custody_info().mode != CustodyMode::TpmPcrOnly {
            return Ok(None);
        }
        let signer = admin_dir.open_signer(None, None)?;
        if admin_dir.public_key().ok().flatten().is_none() {
            let _kept = admin_dir.keep_public_key(signer.public_key());
        }
        Ok::<Option<LocalAuthoritySigner>, anyhow::Error>(Some(signer))
    })
    .await;
    match auto_opened {
        Ok(Ok(Some(signer))) => {
            state.insert_lease(scope.to_owned(), Instant::now());
            state.signer = Some(signer);
            Ok(())
        }
        Ok(Ok(None)) => Err(WireReply::Error {
            code: WireErrorCode::AuthorityLocked,
            message: "authority key is locked for this scope".to_owned(),
        }),
        Ok(Err(err)) => Err(WireReply::Error {
            code: WireErrorCode::Rejected,
            message: format!("TPM PCR-only auto-unlock failed: {err:#}"),
        }),
        Err(join_err) => Err(WireReply::Error {
            code: WireErrorCode::Rejected,
            message: format!("TPM auto-unlock worker failed: {join_err}"),
        }),
    }
}

async fn handle_sign_roster(state: &mut DaemonState, scope: &str, payload_hex: &str) -> WireReply {
    if let Err(reply) = ensure_lease_or_pcr_auto_unlock(state, scope).await {
        return reply;
    }
    let Some(payload) = parse_hex(payload_hex) else {
        return WireReply::Error {
            code: WireErrorCode::Rejected,
            message: "malformed roster payload hex".to_owned(),
        };
    };
    let roster = match Roster::from_payload(payload) {
        Ok(r) => r,
        Err(err) => {
            return WireReply::Error {
                code: WireErrorCode::Rejected,
                message: format!("invalid roster payload: {err}"),
            };
        }
    };
    let Some(mut signer) = state.signer.take() else {
        return WireReply::Error {
            code: WireErrorCode::AuthorityLocked,
            message: "authority key is locked".to_owned(),
        };
    };
    let admin_dir = state.admin_dir.clone();
    let remote = is_remote_scope(scope);

    let outcome = tokio::task::spawn_blocking(move || {
        let res = sign_and_persist_roster(&admin_dir, &mut signer, &roster, remote);
        (signer, res)
    })
    .await;

    match outcome {
        Ok((returned_signer, result)) => {
            state.signer = Some(returned_signer);
            match result {
                Ok(signed_wire) => WireReply::Signed {
                    signed_wire_hex: hex(&signed_wire.encode_to_vec()),
                },
                Err((code, message)) => WireReply::Error { code, message },
            }
        }
        Err(join_err) => WireReply::Error {
            code: WireErrorCode::Rejected,
            message: format!("roster signing worker panicked: {join_err}"),
        },
    }
}

fn sign_and_persist_roster(
    admin_dir: &AdminDir,
    signer: &mut LocalAuthoritySigner,
    roster: &Roster,
    remote_scope: bool,
) -> Result<wire::Signed, (WireErrorCode, String)> {
    if remote_scope {
        let prev_signed = admin_dir
            .signed_roster()
            .map_err(|err| (WireErrorCode::Rejected, format!("{err:#}")))?;
        match prev_signed {
            Some(prev_wire) => {
                let prev_roster = Roster::from_payload(prev_wire.payload).map_err(|err| {
                    (
                        WireErrorCode::Rejected,
                        format!("stored last-signed.roster is unreadable: {err}"),
                    )
                })?;
                if prev_roster.authorities() != roster.authorities() {
                    return Err((
                        WireErrorCode::PolicyDenied,
                        "remote web/mcp sessions may not modify the authority key list; run `hopak admin \
                         authority` on the host console"
                            .to_owned(),
                    ));
                }
            }
            None if roster.serial().get() > 1 => {
                return Err((
                    WireErrorCode::PolicyDenied,
                    "cannot verify authority-list continuity without last-signed.roster".to_owned(),
                ));
            }
            None => {}
        }
    }

    let serial = roster.serial();
    let hash = roster_hash(roster);
    if let Some((last, last_hash)) = admin_dir
        .last_signed()
        .map_err(|err| (WireErrorCode::Rejected, format!("{err:#}")))?
    {
        if serial <= last && hash != last_hash {
            return Err((
                WireErrorCode::Rejected,
                format!(
                    "roster {last} was signed here already; refusing to sign serial {serial} with different \
                     content (DESIGN.md section 3.2)"
                ),
            ));
        }
        if serial == last
            && hash == last_hash
            && let Some(existing) = admin_dir
                .signed_roster()
                .map_err(|err| (WireErrorCode::Rejected, format!("{err:#}")))?
        {
            return Ok(existing);
        }
    }

    let signed_wire = signer
        .sign_roster(roster)
        .map_err(|err| (WireErrorCode::Rejected, format!("signing roster failed: {err}")))?
        .into_wire();
    admin_dir
        .record_signed(serial, hash, &signed_wire)
        .map_err(|err| {
            (
                WireErrorCode::Rejected,
                format!("recording last-signed failed: {err:#}"),
            )
        })?;
    Ok(signed_wire)
}

async fn handle_sign_crl(state: &mut DaemonState, scope: &str, payload_hex: &str) -> WireReply {
    if let Err(reply) = ensure_lease_or_pcr_auto_unlock(state, scope).await {
        return reply;
    }
    let Some(payload) = parse_hex(payload_hex) else {
        return WireReply::Error {
            code: WireErrorCode::Rejected,
            message: "malformed CRL payload hex".to_owned(),
        };
    };
    let crl = match RevocationList::from_payload(payload) {
        Ok(c) => c,
        Err(err) => {
            return WireReply::Error {
                code: WireErrorCode::Rejected,
                message: format!("invalid CRL payload: {err}"),
            };
        }
    };
    let Some(mut signer) = state.signer.take() else {
        return WireReply::Error {
            code: WireErrorCode::AuthorityLocked,
            message: "authority key is locked".to_owned(),
        };
    };

    let outcome = tokio::task::spawn_blocking(move || {
        let res = signer.sign_crl(&crl).map(hopak_trust::Signed::into_wire);
        (signer, res)
    })
    .await;

    match outcome {
        Ok((returned_signer, Ok(signed_wire))) => {
            state.signer = Some(returned_signer);
            WireReply::Signed {
                signed_wire_hex: hex(&signed_wire.encode_to_vec()),
            }
        }
        Ok((returned_signer, Err(err))) => {
            state.signer = Some(returned_signer);
            WireReply::Error {
                code: WireErrorCode::Rejected,
                message: format!("signing CRL failed: {err}"),
            }
        }
        Err(join_err) => WireReply::Error {
            code: WireErrorCode::Rejected,
            message: format!("CRL signing worker panicked: {join_err}"),
        },
    }
}

async fn read_frame(stream: &mut UnixStream) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut len_buf = [0_u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("reading signer frame length")?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_SIGNERD_FRAME_LEN {
        bail!("signer frame length {len} outside 1..={MAX_SIGNERD_FRAME_LEN}");
    }
    let mut buf = Zeroizing::new(vec![0_u8; len]);
    stream
        .read_exact(buf.as_mut_slice())
        .await
        .context("reading signer frame body")?;
    Ok(buf)
}

async fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> anyhow::Result<()> {
    let len = u32::try_from(payload.len()).context("signer frame exceeds u32")?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .context("writing signer frame length")?;
    stream
        .write_all(payload)
        .await
        .context("writing signer frame body")?;
    stream.flush().await.context("flushing signer stream")
}

/// Async `AF_UNIX` client talking to `hopak-signerd`.
#[derive(Debug, Clone)]
pub struct SignerClient {
    socket_path: PathBuf,
}

impl SignerClient {
    /// Connects to `hopak-signerd` at `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Socket path configured on this client.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    async fn rpc(&self, req: &WireRequest) -> Result<WireReply, SignerdClientError> {
        let encoded = Zeroizing::new(
            serde_json::to_vec(&req.to_json())
                .map_err(|err| SignerdClientError::Rejected(err.to_string()))?,
        );
        let fut = async {
            let mut stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|err| SignerdClientError::Unavailable(format!("{err}")))?;
            write_frame(&mut stream, &encoded)
                .await
                .map_err(|err| SignerdClientError::Unavailable(format!("{err:#}")))?;
            let raw_reply = read_frame(&mut stream)
                .await
                .map_err(|err| SignerdClientError::Unavailable(format!("{err:#}")))?;
            let val: Value = serde_json::from_slice(&raw_reply)
                .map_err(|err| SignerdClientError::Rejected(format!("malformed reply JSON: {err}")))?;
            WireReply::from_json(&val)
                .map_err(|err| SignerdClientError::Rejected(format!("malformed reply: {err:#}")))
        };
        tokio::time::timeout(IPC_TIMEOUT, fut)
            .await
            .map_err(|_elapsed| SignerdClientError::Unavailable("signer RPC timed out".to_owned()))?
    }

    fn map_error(code: WireErrorCode, message: String) -> SignerdClientError {
        match code {
            WireErrorCode::AuthorityLocked => SignerdClientError::AuthorityLocked,
            WireErrorCode::InvalidPassphrase => SignerdClientError::InvalidPassphrase,
            WireErrorCode::PolicyDenied => SignerdClientError::PolicyDenied(message),
            WireErrorCode::Rejected => SignerdClientError::Rejected(message),
        }
    }

    /// Queries the current lock state and public key metadata for `scope`.
    pub async fn status(
        &self,
        scope: &str,
    ) -> Result<(AuthorityStatus, Option<SigPublicKey>), SignerdClientError> {
        let reply = self
            .rpc(&WireRequest::Status {
                scope: scope.to_owned(),
            })
            .await?;
        match reply {
            WireReply::Status {
                unlocked,
                remaining_secs,
                idle_timeout_secs,
                key_fingerprint,
                public_key_hex,
                custody_mode,
                algorithm,
                requires_secret,
            } => {
                let pub_key = match public_key_hex {
                    Some(h) => {
                        let bytes = parse_hex(&h).ok_or_else(|| {
                            SignerdClientError::Rejected("invalid public_key_hex from signerd".to_owned())
                        })?;
                        Some(SigPublicKey::try_from(bytes.as_slice()).map_err(|err| {
                            SignerdClientError::Rejected(format!("invalid public key from signerd: {err}"))
                        })?)
                    }
                    None => None,
                };
                Ok((
                    AuthorityStatus {
                        unlocked,
                        remaining_secs,
                        idle_timeout_secs,
                        key_fingerprint,
                        custody_mode,
                        algorithm,
                        via_signerd: true,
                        requires_secret,
                    },
                    pub_key,
                ))
            }
            WireReply::Error { code, message } => Err(Self::map_error(code, message)),
            WireReply::Signed { .. } => {
                Err(SignerdClientError::Rejected("unexpected signed reply".to_owned()))
            }
        }
    }

    /// Unlocks `scope` in `hopak-signerd` using `passphrase`, returning the updated [`AuthorityStatus`].
    pub async fn unlock(
        &self,
        scope: &str,
        passphrase: &Passphrase,
        expected_mesh: Option<MeshId>,
    ) -> Result<AuthorityStatus, SignerdClientError> {
        let req = WireRequest::Unlock {
            scope: scope.to_owned(),
            passphrase_hex: Zeroizing::new(hex(passphrase.expose_bytes())),
            expected_mesh_hex: expected_mesh.map(|m| hex(m.as_bytes())),
        };
        let reply = self.rpc(&req).await?;
        match reply {
            WireReply::Status {
                unlocked,
                remaining_secs,
                idle_timeout_secs,
                key_fingerprint,
                custody_mode,
                algorithm,
                requires_secret,
                ..
            } => Ok(AuthorityStatus {
                unlocked,
                remaining_secs,
                idle_timeout_secs,
                key_fingerprint,
                custody_mode,
                algorithm,
                via_signerd: true,
                requires_secret,
            }),
            WireReply::Error { code, message } => Err(Self::map_error(code, message)),
            WireReply::Signed { .. } => {
                Err(SignerdClientError::Rejected("unexpected signed reply".to_owned()))
            }
        }
    }

    /// Immediately locks `scope`'s lease inside `hopak-signerd`.
    pub async fn lock(&self, scope: &str) -> Result<AuthorityStatus, SignerdClientError> {
        let reply = self
            .rpc(&WireRequest::Lock {
                scope: scope.to_owned(),
            })
            .await?;
        match reply {
            WireReply::Status {
                unlocked,
                remaining_secs,
                idle_timeout_secs,
                key_fingerprint,
                custody_mode,
                algorithm,
                requires_secret,
                ..
            } => Ok(AuthorityStatus {
                unlocked,
                remaining_secs,
                idle_timeout_secs,
                key_fingerprint,
                custody_mode,
                algorithm,
                via_signerd: true,
                requires_secret,
            }),
            WireReply::Error { code, message } => Err(Self::map_error(code, message)),
            WireReply::Signed { .. } => {
                Err(SignerdClientError::Rejected("unexpected signed reply".to_owned()))
            }
        }
    }

    /// Signs and records `roster` inside `hopak-signerd` on behalf of `scope`.
    pub async fn sign_roster(
        &self,
        scope: &str,
        roster: &Roster,
    ) -> Result<wire::Signed, SignerdClientError> {
        let reply = self
            .rpc(&WireRequest::SignRoster {
                scope: scope.to_owned(),
                roster_payload_hex: hex(roster.payload()),
            })
            .await?;
        match reply {
            WireReply::Signed { signed_wire_hex } => {
                let bytes = parse_hex(&signed_wire_hex).ok_or_else(|| {
                    SignerdClientError::Rejected("invalid hex in signed roster reply".to_owned())
                })?;
                wire::Signed::decode(bytes.as_slice()).map_err(|err| {
                    SignerdClientError::Rejected(format!("malformed wire::Signed from signerd: {err}"))
                })
            }
            WireReply::Error { code, message } => Err(Self::map_error(code, message)),
            WireReply::Status { .. } => {
                Err(SignerdClientError::Rejected("unexpected status reply".to_owned()))
            }
        }
    }

    /// Signs `crl` inside `hopak-signerd` on behalf of `scope`.
    pub async fn sign_crl(
        &self,
        scope: &str,
        crl: &RevocationList,
    ) -> Result<wire::Signed, SignerdClientError> {
        let reply = self
            .rpc(&WireRequest::SignCrl {
                scope: scope.to_owned(),
                crl_payload_hex: hex(crl.payload()),
            })
            .await?;
        match reply {
            WireReply::Signed { signed_wire_hex } => {
                let bytes = parse_hex(&signed_wire_hex).ok_or_else(|| {
                    SignerdClientError::Rejected("invalid hex in signed CRL reply".to_owned())
                })?;
                wire::Signed::decode(bytes.as_slice()).map_err(|err| {
                    SignerdClientError::Rejected(format!("malformed wire::Signed from signerd: {err}"))
                })
            }
            WireReply::Error { code, message } => Err(Self::map_error(code, message)),
            WireReply::Status { .. } => {
                Err(SignerdClientError::Rejected("unexpected status reply".to_owned()))
            }
        }
    }
}
