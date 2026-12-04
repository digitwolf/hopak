//! `hopakd`: the hopak agent daemon (DESIGN.md section 11.1).
//!
//! The binary is the composition root: it reads the command line and systemd's variables, installs the log
//! subscriber (standard error, for journald), builds the one current-thread runtime, opens the kernel
//! devices and the host adapter, binds the local socket and runs [`hopakd::Agent`] until SIGTERM or
//! SIGINT. Stopping it leaves the interfaces up (section 11.1) and, with `--resolvectl`, takes the mesh's
//! names back from systemd-resolved (section 7.4).
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use hopak_host::{Nft, Resolvectl};
use hopak_proto::chain;
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentError, AgentFiles, Devices, Notifier, StateDir, listen, notify};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tracing::Level;

/// The blocking threads the runtime may start: cache and key writes, one at a time.
const BLOCKING_THREADS: usize = 4;
/// How long the accept loop gets to end once the driver has stopped.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// The hopak agent: kernel WireGuard devices, host state and the signed state of the mesh.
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

fn main() -> ExitCode {
    let args = Args::parse();
    install_logging(args.log_level);
    let dir = |given: &Option<PathBuf>, variable: &str, default: &str| {
        given
            .clone()
            .or_else(|| first_dir(std::env::var_os(variable)))
            .unwrap_or_else(|| PathBuf::from(default))
    };
    let state_dir = dir(&args.state_dir, "STATE_DIRECTORY", "/var/lib/hopak");
    let runtime_dir = dir(&args.runtime_dir, "RUNTIME_DIRECTORY", "/run/hopak");
    let config = AgentConfig {
        state_dir,
        coord_socket: args.coord_socket.clone(),
        ports: Ports {
            wg: args.wg_port,
            gw: args.gw_port,
        },
    };
    // The files are read before the runtime serves anything: this blocks, and nothing else runs yet.
    let files = match AgentFiles::load(StateDir::new(&config.state_dir)) {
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
    match runtime.block_on(run(files, config, socket, host, args.cli_uid)) {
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
        eprintln!("hopakd: no log subscriber: {error}");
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
    socket: PathBuf,
    host: Host,
    cli_uid: u32,
) -> Result<(), AgentError> {
    let devices = Devices::open(host.nft, &StateDir::new(&config.state_dir))?;
    let mut agent = Agent::new(files, &config, Some(devices));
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
