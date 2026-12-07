//! `hopak-coord`: the coordinator daemon, and `hopak-coord init`, which records its mesh.
//!
//! The binary is the composition root: it reads the command line and the environment, installs the log
//! subscriber (standard error, for journald), builds the runtime and runs [`hopak_coord::daemon::run`]
//! until SIGTERM or SIGINT. Everything else is in the library.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::time::Duration;

use hopak_coord::backup;
use hopak_coord::config::{
    self, BackupConfig, Command, Environment, InitConfig, LogLevel, RestoreConfig, RestoreSource, RunConfig,
};
use hopak_coord::daemon::{self, Daemon, REQUEST_TIMEOUT};
use hopak_coord::listen::{ADMIN_MODE, AGENT_MODE, MAX_LOCAL_SESSIONS, Peer, SocketSpec};
use hopak_coord::session::{SessionLimits, Socket};
use hopak_coord::{Clock, Notifier, RunError, Store, chain, system_clock};
use tokio::signal::unix::{SignalKind, signal};
use tracing::Level;

/// The blocking threads the runtime may start: SQLite runs one request at a time, so few are needed.
const BLOCKING_THREADS: usize = 4;

fn main() -> ExitCode {
    let env = Environment {
        state_directory: std::env::var_os("STATE_DIRECTORY"),
        runtime_directory: std::env::var_os("RUNTIME_DIRECTORY"),
    };
    let command = match config::parse(std::env::args_os().skip(1), &env) {
        Ok(command) => command,
        Err(error) => {
            let _best_effort = writeln!(std::io::stderr(), "hopak-coord: {error}\n{}", config::USAGE);
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            let _best_effort = write!(std::io::stdout(), "{}", config::USAGE);
            ExitCode::SUCCESS
        }
        Command::Version => {
            let _best_effort = writeln!(
                std::io::stdout(),
                "hopak-coord {} (database schema {})",
                env!("CARGO_PKG_VERSION"),
                hopak_coord::SCHEMA_VERSION
            );
            ExitCode::SUCCESS
        }
        Command::Init(init) => {
            install_logging(init.log);
            run_init(&init)
        }
        Command::Backup(backup_cfg) => {
            install_logging(backup_cfg.log);
            run_backup(&backup_cfg)
        }
        Command::Restore(restore_cfg) => {
            install_logging(restore_cfg.log);
            run_restore(&restore_cfg)
        }
        Command::Run(run) => {
            install_logging(run.log);
            run_daemon(run)
        }
    }
}

/// Logs to standard error without timestamps, which journald adds.
fn install_logging(level: LogLevel) {
    let level = match level {
        LogLevel::Error => Level::ERROR,
        LogLevel::Warn => Level::WARN,
        LogLevel::Info => Level::INFO,
        LogLevel::Debug => Level::DEBUG,
        LogLevel::Trace => Level::TRACE,
    };
    let installed = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level)
        .without_time()
        .with_target(false)
        .try_init();
    if let Err(error) = installed {
        let _best_effort = writeln!(std::io::stderr(), "hopak-coord: no log subscriber: {error}");
    }
}

/// `hopak-coord init`: records the mesh and its authority key.
fn run_init(init: &InitConfig) -> ExitCode {
    let now = system_clock();
    let done =
        Store::open(&init.db, now).and_then(|mut store| store.init_mesh(init.mesh, init.anchor.clone(), now));
    match done {
        Ok(()) => {
            tracing::info!(path = %init.db.display(), mesh = %init.mesh, "mesh recorded");
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(error = %chain(&error), "init failed");
            ExitCode::FAILURE
        }
    }
}

/// `hopak-coord backup --output <path>`: writes an atomic `VACUUM INTO` snapshot with mode `0600`.
fn run_backup(cfg: &BackupConfig) -> ExitCode {
    match backup::backup_file(&cfg.db, &cfg.output) {
        Ok(report) => {
            tracing::info!(
                source = %cfg.db.display(),
                output = %report.output.display(),
                bytes = report.bytes,
                mesh = ?report.mesh,
                serial = ?report.serial,
                "backup created"
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(error = %chain(&error), "backup failed");
            ExitCode::FAILURE
        }
    }
}

/// `hopak-coord restore (--from-cache | --from-backup)`: verifies signed objects and rebuilds the database.
fn run_restore(cfg: &RestoreConfig) -> ExitCode {
    let now = system_clock();
    let options = backup::RestoreOptions {
        force_new_anchor: cfg.force_new_anchor,
        allow_rollback: cfg.allow_rollback,
    };
    let result = match &cfg.source {
        RestoreSource::Cache(path) => {
            backup::restore_from_cache_with_options(path, &cfg.db, cfg.mesh, cfg.anchor.clone(), now, options)
        }
        RestoreSource::Backup(path) => backup::restore_from_backup_with_options(
            path,
            &cfg.db,
            cfg.mesh,
            cfg.anchor.clone(),
            now,
            options,
        ),
    };
    match result {
        Ok(report) => {
            tracing::info!(
                target = %report.target.display(),
                mesh = %report.mesh,
                serial = ?report.serial,
                issued_at = ?report.issued_at,
                rosters = report.rosters,
                records = report.records,
                freshness = report.freshness,
                redemptions = report.redemptions,
                rejected = ?report.rejected,
                "coordinator database restored"
            );
            // DESIGN.md section 15.2: print serial and date of the restored roster and warn that later
            // changes (including revocations) exist only on other nodes until peers reconnect.
            let serial_text = report
                .serial
                .map_or_else(|| "none".to_owned(), |s| s.get().to_string());
            let issued_text = report
                .issued_at
                .map_or_else(|| "unknown".to_owned(), |t| format!("unix:{}", t.as_secs()));
            let _best_effort = writeln!(
                std::io::stdout(),
                "restored mesh {} (roster serial {}, issued {}); warning: later changes, revocations \
                 included, exist only on other nodes and will return as peers reconnect",
                report.mesh,
                serial_text,
                issued_text
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(error = %chain(&error), "restore failed");
            ExitCode::FAILURE
        }
    }
}

/// Runs the daemon on a current-thread runtime until SIGTERM or SIGINT.
fn run_daemon(run: RunConfig) -> ExitCode {
    let notifier = match Notifier::from_env(std::env::var_os("NOTIFY_SOCKET").as_deref()) {
        Ok(notifier) => notifier,
        Err(error) => {
            tracing::warn!(error = %chain(&error), "NOTIFY_SOCKET ignored");
            None
        }
    };
    let admin_group = run.admin_group.as_deref().and_then(|name| {
        let gid = std::fs::read_to_string("/etc/group")
            .ok()
            .and_then(|text| config::group_id(name, &text));
        if gid.is_none() {
            // Fail closed: the socket keeps the service's own group, which lets fewer users in, not more.
            tracing::warn!(
                group = name,
                "admin group not found; the admin socket keeps the service's group"
            );
        }
        gid
    });
    let daemon = Daemon {
        db: run.db,
        admin: SocketSpec {
            path: run.admin_socket,
            mode: ADMIN_MODE,
            group: admin_group,
            peer: Peer::ByMode,
            socket: Socket::Admin,
            max_sessions: MAX_LOCAL_SESSIONS,
        },
        agent: SocketSpec {
            path: run.agent_socket,
            mode: AGENT_MODE,
            group: None,
            peer: Peer::Uid(run.agent_uid),
            socket: Socket::Agent,
            max_sessions: MAX_LOCAL_SESSIONS,
        },
        limits: SessionLimits::default(),
        request_timeout: REQUEST_TIMEOUT,
        notifier,
        clock: Clock::system(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(BLOCKING_THREADS)
        .thread_keep_alive(Duration::from_secs(10))
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(error = %chain(&error), "no runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let mut terminate = signal(SignalKind::terminate()).map_err(|source| RunError::Signal { source })?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(|source| RunError::Signal { source })?;
        let shutdown = async move {
            // Cancel-safe: `Signal::recv()` is cancel-safe; whichever OS signal arrives first
            // triggers graceful daemon shutdown.
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        };
        daemon::run(daemon, shutdown).await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %chain(&error), "coordinator stopped");
            ExitCode::FAILURE
        }
    }
}
