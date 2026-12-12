//! `hopakd`: the hopak agent daemon (DESIGN.md section 11.1, `designs/quinn-pqc-backend.md`).
//!
//! The binary is the composition root: it reads the command line, `<state_dir>/settings`, and systemd's
//! variables, installs the log subscriber (standard error, for journald), builds the one current-thread
//! runtime, opens the tunnel devices (`KernelBackend` or `QuinnBackend` for `hpk0` and `hpk-gw0`) and the
//! host adapter, binds the local socket and runs [`hopakd::Agent`] until SIGTERM or SIGINT. Stopping it
//! leaves the interfaces up (section 11.1) and, with `--resolvectl`, takes the mesh's names back from
//! systemd-resolved (section 7.4).
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use hopak_core::defense::{DefenseMode, NotrackPolicy};
use hopak_core::{
    BackendKind, CertMode, CongestionKind, IpNet, PqKem, PqSig, SupportedProtocols, TcpFallbackMode,
};
use hopak_host::{LinkMonitor, Nft, Resolvectl};
use hopak_proto::chain;
use hopakd::defense::{
    DefenseOverrides, MAX_BAN_THRESHOLD, MAX_BAN_TTL_S, MAX_FLOOD_SOURCES, MIN_BAN_THRESHOLD, MIN_BAN_TTL_S,
    MIN_FLOOD_SOURCES, NetlinkDefenseBackend, parse_cidr,
};
use hopakd::record::Ports;
use hopakd::{
    Agent, AgentConfig, AgentError, AgentFiles, Devices, NetlinkPinDriver, Notifier, SpvPreset, StateDir,
    TunnelOverrides, TunnelSettings, listen, notify,
};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tracing::Level;

/// The blocking threads the runtime may start: cache and key writes, one at a time.
const BLOCKING_THREADS: usize = 4;
/// How long the accept loop gets to end once the driver has stopped.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// The hopak agent: post-quantum QUIC (X.509 mTLS primary) and WireGuard (fallback) devices, host state
/// and the signed state of the mesh.
#[derive(Debug, Parser)]
#[command(name = "hopakd", version, about)]
struct Args {
    /// The state directory; systemd's `STATE_DIRECTORY`, else /var/lib/hopak.
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// The runtime directory, which holds the local socket agent.sock; systemd's `RUNTIME_DIRECTORY`,
    /// else /run/hopak.
    #[arg(long, value_name = "DIR")]
    runtime_dir: Option<PathBuf>,
    /// The coordinator's agent socket.
    #[arg(long, value_name = "PATH", default_value = "/run/hopak-coord/agent.sock")]
    coord_socket: PathBuf,
    /// The nft program that replaces table inet hopak.
    #[arg(long, value_name = "PATH", default_value = "nft")]
    nft: PathBuf,
    /// The resolvectl program that makes systemd-resolved send the mesh's names to this agent. Without it
    /// the agent still answers them on its mesh addresses, and leaves the host's resolver alone; the unit
    /// passes /usr/bin/resolvectl.
    #[arg(long, value_name = "PATH")]
    resolvectl: Option<PathBuf>,
    /// Where systemd-resolved keeps its runtime files; a host without the directory has no
    /// systemd-resolved. Only tests set another.
    #[arg(long, value_name = "DIR", default_value = hopak_host::RESOLVED_RUNTIME_DIR, hide = true)]
    resolved_dir: PathBuf,
    /// The UDP port of hpk0, which the node record announces.
    #[arg(long, value_name = "PORT", default_value_t = Ports::default().wg, value_parser = port())]
    wg_port: u16,
    /// The UDP port of hpk-gw0: 51820, or a development port beside the interim star (section 15.1).
    #[arg(long, value_name = "PORT", default_value_t = Ports::default().gw, value_parser = port())]
    gw_port: u16,
    /// Dedicated UDP port of the post-quantum QUIC mesh backend (`hpk0`), separate from `--wg-port`
    /// (default: 51822, or `quic_port` in `<state_dir>/settings`).
    #[arg(long, value_name = "PORT", value_parser = port())]
    quic_port: Option<u16>,
    /// Dedicated UDP port of the post-quantum QUIC spoke gateway (`hpk-gw0`), separate from `--gw-port`
    /// (default: 51823, or `gw_quic_port` in `<state_dir>/settings`).
    #[arg(long, value_name = "PORT", value_parser = port())]
    gw_quic_port: Option<u16>,
    /// Mesh tunnel backend for `hpk0`: `quinn` (PQC QUIC + X.509 mTLS, default) or `kernel`
    /// (WireGuard fallback). Overrides `backend` in `<state_dir>/settings`.
    #[arg(long, value_name = "BACKEND")]
    backend: Option<BackendKind>,
    /// Spoke-gateway tunnel backend for `hpk-gw0`: `quinn` (PQC QUIC + X.509 mTLS, default) or `kernel`
    /// (WireGuard fallback for stock WireGuard apps). Overrides `gw_backend` in `<state_dir>/settings`.
    #[arg(long, value_name = "BACKEND")]
    gw_backend: Option<BackendKind>,
    /// Tunnel protocols supported by this hub or device: `both` (default: QUIC PQC + WireGuard fallback),
    /// `quinn`, or `wireguard`. Overrides `protocols` in `<state_dir>/settings`.
    #[arg(long, value_name = "PROTOCOLS")]
    protocols: Option<SupportedProtocols>,
    /// QUIC X.509 certificate identity mode: `self-issued` (default, Roster SPKI-pinned ML-DSA X.509) or
    /// `owner-ca` (Multi-Root / offline Owner CA ML-DSA chain).
    #[arg(long, value_name = "MODE")]
    cert_mode: Option<CertMode>,
    /// Post-quantum TLS 1.3 KEM group for `--backend quinn`: `mlkem1024` (default) or `x25519-mlkem768`.
    #[arg(long, value_name = "KEM")]
    quic_kem: Option<PqKem>,
    /// Post-quantum X.509 & TLS 1.3 signature algorithm for `--backend quinn`: `mldsa87` or `mldsa65`.
    #[arg(long, value_name = "SIG")]
    quic_sig: Option<PqSig>,
    /// Outer QUIC congestion controller for `--backend quinn`: `unconstrained` or `bbr`.
    #[arg(long, value_name = "CC")]
    quic_congestion: Option<CongestionKind>,
    /// Automatic UDP-to-TCP/443 TLS 1.3 fallback policy (`--backend quinn`): `auto` (default),
    /// `off`, or `force`. Overrides `tcp_fallback` in `<state_dir>/settings`.
    #[arg(long, value_name = "MODE")]
    tcp_fallback: Option<TcpFallbackMode>,
    /// TCP port for TLS 1.3 + HTTP/1.1 Upgrade fallback (default: 443, or `tcp_fallback_port` in
    /// `<state_dir>/settings`).
    #[arg(long, value_name = "PORT", value_parser = port())]
    tcp_fallback_port: Option<u16>,
    /// Explicitly enable (`true`, fail if unavailable) or disable (`false`, client-only) the
    /// inbound TCP/443 fallback listener on `hpk0`. Default is best-effort listen when enabled.
    #[arg(long, value_name = "BOOL")]
    tcp_fallback_listen: Option<bool>,
    /// TLS SNI and HTTP `Host` header presented on TCP/443 fallback connections.
    #[arg(long, value_name = "HOST")]
    tcp_fallback_sni: Option<String>,
    /// Path to DER-encoded Owner Root CA certificate (optional when trusting hardcoded official roots).
    #[arg(long, value_name = "PATH")]
    owner_ca_cert: Option<PathBuf>,
    /// Path to DER or multi-cert PEM participant chain signed by Owner/Sub CA (`--cert-mode owner-ca`).
    #[arg(long, value_name = "PATH")]
    participant_cert: Option<PathBuf>,
    /// Root CA trust policy (`official-only`, `official+custom`, or `custom-only`).
    #[arg(long, value_name = "POLICY")]
    ca_trust: Option<String>,
    /// Guarded directory of custom Root CA `.crt`/`.pem` files (`/etc/hopak/trusted-roots.d`).
    #[arg(long, value_name = "DIR")]
    trusted_roots_dir: Option<PathBuf>,
    /// SPV preference preset: `permissive`, `hardware-rot`, or `cnsa2-strict`; the fine-grained
    /// `--spv-*` flags below apply on top of it.
    #[arg(long, value_name = "PRESET")]
    spv_preset: Option<SpvPreset>,
    /// SPV preference: require every connecting peer to back its key with a hardware Root of Trust.
    #[arg(long, value_name = "BOOL")]
    spv_require_hardware_rot: Option<bool>,
    /// SPV preference: require hardware-attested security posture from connecting peers.
    #[arg(long, value_name = "BOOL")]
    spv_require_attestation: Option<bool>,
    /// SPV preference: comma-separated allowlist of Hardware `RoT` kinds (`tpm2,secure-enclave,strongbox`).
    #[arg(long, value_name = "ROTS")]
    spv_allowed_rots: Option<String>,
    /// SPV preference: comma-separated minimum OS versions (`ios>=18.0,android>=14,linux>=6.6`).
    #[arg(long, value_name = "SPECS")]
    spv_min_os: Option<String>,
    /// Adaptive UDP port defense posture: `enforce` (default), `monitor`, or `off`.
    /// Overrides `defense` in `<state_dir>/settings`.
    #[arg(long, value_name = "MODE")]
    defense: Option<DefenseMode>,
    /// Per-port symmetric `notrack` policy: `auto` (default), `always`, or `never`.
    /// Overrides `defense_notrack` in `<state_dir>/settings`.
    #[arg(long, value_name = "POLICY")]
    defense_notrack: Option<NotrackPolicy>,
    /// Whether to include RFC 1918 LAN prefixes in the non-bannable defense allowlist (`true` or `false`).
    /// Overrides `defense_allow_lan` in `<state_dir>/settings`.
    #[arg(long, value_name = "BOOL")]
    defense_allow_lan: Option<bool>,
    /// Repeatable IPv4/IPv6 CIDR prefix added to the non-bannable defense allowlist.
    #[arg(long, value_name = "CIDR", value_parser = parse_cidr)]
    defense_allow: Vec<IpNet>,
    /// Initial strike auto-ban TTL in seconds (`15..=3600`, default `60`).
    /// Overrides `defense_ban_ttl_s` in `<state_dir>/settings`.
    #[arg(
        long,
        alias = "defense-ban-ttl-s",
        value_name = "SECS",
        value_parser = clap::value_parser!(u32).range(i64::from(MIN_BAN_TTL_S)..=i64::from(MAX_BAN_TTL_S))
    )]
    defense_ban_ttl: Option<u32>,
    /// Score threshold triggering an automatic ban (`10..=1000`, default `30`).
    #[arg(long, value_name = "SCORE", value_parser = defense_threshold())]
    defense_ban_threshold: Option<u32>,
    /// Unique unknown offending sources in 5 s triggering Flood Mode (`16..=4096`, default `128`).
    #[arg(long, value_name = "COUNT", value_parser = defense_flood_sources())]
    defense_flood_sources: Option<u32>,
    /// The uid the local socket serves: root's, 0. Only tests set another.
    #[arg(long, value_name = "UID", default_value_t = 0, hide = true)]
    cli_uid: u32,
    /// How much is logged: error, warn, info, debug or trace.
    #[arg(long, value_name = "LEVEL", default_value = "info")]
    log_level: Level,
}

/// A UDP port: 1 to 65535.
fn port() -> clap::builder::RangedI64ValueParser<u16> {
    clap::value_parser!(u16).range(1..)
}

/// Validated defense ban score threshold (`10..=1000`).
fn defense_threshold() -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(i64::from(MIN_BAN_THRESHOLD)..=i64::from(MAX_BAN_THRESHOLD))
}

/// Validated defense Flood Mode unique-source threshold (`16..=4096`).
fn defense_flood_sources() -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(i64::from(MIN_FLOOD_SOURCES)..=i64::from(MAX_FLOOD_SOURCES))
}

fn main() -> ExitCode {
    let args = Args::parse();
    install_logging(args.log_level);
    if let Err(error) = hopakd::no_core_dumps() {
        tracing::error!(error = %chain(&error), "core dumps could not be disabled");
        return ExitCode::FAILURE;
    }
    let dir = |given: &Option<PathBuf>, variable: &str, default: &str| {
        given
            .clone()
            .or_else(|| first_dir(std::env::var_os(variable)))
            .unwrap_or_else(|| PathBuf::from(default))
    };
    let state_dir = dir(&args.state_dir, "STATE_DIRECTORY", "/var/lib/hopak");
    let runtime_dir = dir(&args.runtime_dir, "RUNTIME_DIRECTORY", "/run/hopak");
    let cli_tunnel = TunnelOverrides {
        backend: args.backend,
        gw_backend: args.gw_backend,
        protocols: args.protocols,
        quic_port: args.quic_port,
        gw_quic_port: args.gw_quic_port,
        cert_mode: args.cert_mode,
        pq_kem: args.quic_kem,
        pq_sig: args.quic_sig,
        congestion: args.quic_congestion,
        owner_ca_cert: args.owner_ca_cert,
        participant_cert: args.participant_cert,
        ca_trust: args.ca_trust,
        trusted_roots_dir: args.trusted_roots_dir,
        defense: DefenseOverrides {
            mode: args.defense,
            notrack: args.defense_notrack,
            allow_lan: args.defense_allow_lan,
            allow: args.defense_allow,
            ban_ttl_s: args.defense_ban_ttl,
            ban_threshold: args.defense_ban_threshold,
            flood_sources: args.defense_flood_sources,
        },
        tcp_fallback: args.tcp_fallback,
        tcp_fallback_port: args.tcp_fallback_port,
        tcp_fallback_listen: args.tcp_fallback_listen,
        tcp_fallback_sni: args.tcp_fallback_sni,
        spv_preset: args.spv_preset,
        spv_require_hardware_rot: args.spv_require_hardware_rot,
        spv_require_attestation: args.spv_require_attestation,
        spv_allowed_rots: args.spv_allowed_rots,
        spv_min_os: args.spv_min_os,
    };
    let state_handle = StateDir::new(&state_dir);
    // Files and persistent settings are read before the runtime serves anything.
    let tunnel = match TunnelSettings::resolve(&state_handle, &cli_tunnel) {
        Ok(tunnel) => tunnel,
        Err(error) => {
            tracing::error!(error = %chain(&error), "invalid tunnel settings");
            return ExitCode::FAILURE;
        }
    };
    let config = AgentConfig {
        state_dir,
        coord_socket: args.coord_socket.clone(),
        ports: Ports {
            wg: args.wg_port,
            gw: args.gw_port,
            quic: tunnel.quic_port,
            gw_quic: tunnel.gw_quic_port,
        },
    };
    let files = match AgentFiles::load(state_handle) {
        Ok(files) => files,
        Err(error) => {
            tracing::error!(error = %chain(&error), "agent not started");
            return ExitCode::FAILURE;
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(BLOCKING_THREADS)
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(error = %chain(&error), "no runtime");
            return ExitCode::FAILURE;
        }
    };
    let socket = runtime_dir.join("agent.sock");
    let resolvectl = args
        .resolvectl
        .map(|program| Resolvectl::new(program).with_runtime_dir(args.resolved_dir));
    let host = Host {
        nft: Nft::new(args.nft),
        resolvectl,
    };
    let outcome = runtime.block_on(run(files, config, tunnel, socket, host, args.cli_uid));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %chain(&error), "agent stopped");
            ExitCode::FAILURE
        }
    }
}

/// The first directory of a systemd directory variable, which may list several separated by colons.
fn first_dir(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let value = value?;
    let first = value.to_str()?.split(':').next()?;
    (!first.is_empty()).then(|| PathBuf::from(first))
}

/// Logs to standard error without timestamps, which journald adds.
fn install_logging(level: Level) {
    let installed = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level)
        .without_time()
        .with_target(false)
        .try_init();
    if let Err(error) = installed {
        let _best_effort = writeln!(std::io::stderr(), "hopakd: no log subscriber: {error}");
    }
}

/// The host's programs the agent runs.
struct Host {
    /// Replaces table inet hopak.
    nft: Nft,
    /// Points systemd-resolved at the DNS responder, when given (DESIGN.md section 7.4).
    resolvectl: Option<Resolvectl>,
}

async fn run(
    files: AgentFiles,
    config: AgentConfig,
    tunnel: TunnelSettings,
    socket: PathBuf,
    host: Host,
    cli_uid: u32,
) -> Result<(), AgentError> {
    let devices = Devices::open_with(host.nft, &StateDir::new(&config.state_dir), &tunnel)?;
    let agent = Agent::new(files, &config, Some(devices))
        .with_tunnel_settings(tunnel)
        .with_pin_driver(NetlinkPinDriver::new())
        .with_defense_backend(NetlinkDefenseBackend::new());
    let mut agent = match LinkMonitor::connect(agent.address_plan()) {
        Ok((monitor, connection)) => agent.with_link_monitor(monitor, tokio::spawn(connection)),
        Err(error) => {
            tracing::warn!(
                error = %chain(&error),
                "rtnetlink link monitor unavailable; falling back to periodic interface scans"
            );
            agent
        }
    };
    if let Some(resolvectl) = host.resolvectl {
        agent = agent.with_resolvectl(resolvectl);
    }
    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir).map_err(|source| AgentError::Bind {
            path: dir.to_owned(),
            source,
        })?;
    }
    let listener = listen::bind(&socket)?;
    let (calls, inbox) = mpsc::channel(listen::CALL_QUEUE);
    let (stop, stopped) = watch::channel(false);
    let accept = tokio::spawn(listen::serve(listener, cli_uid, calls, stop.subscribe()));

    let mut terminate = signal(SignalKind::terminate()).map_err(|source| AgentError::Signal { source })?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|source| AgentError::Signal { source })?;
    let on_signal = stop.clone();
    let signals = tokio::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        tracing::info!("stopping");
        on_signal.send_replace(true);
    });

    let notifier = Notifier::from_env(std::env::var_os("NOTIFY_SOCKET").as_deref());
    let watchdog = notify::watchdog_interval(
        std::env::var_os("WATCHDOG_USEC").as_deref(),
        std::env::var_os("WATCHDOG_PID").as_deref(),
        std::process::id(),
    );
    // The driver's future holds the agent for the life of the process: on the heap, not on this stack.
    let agent = Box::pin(agent.run(inbox, stopped, notifier, watchdog)).await;
    stop.send_replace(true);
    signals.abort();
    if tokio::time::timeout(SHUTDOWN_GRACE, accept).await.is_err() {
        tracing::warn!("local connections still open at shutdown");
    }
    drop(agent);
    drop(std::fs::remove_file(&socket));
    Ok(())
}
