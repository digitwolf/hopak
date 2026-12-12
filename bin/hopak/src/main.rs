//! `hopak`: the command line of hopak (DESIGN.md sections 4.6, 9, 11.1 and 15.5).
//!
//! The binary parses the arguments, builds a current-thread runtime and runs one command of the library.
//! Its output is the command's report on standard output; an error goes to standard error with its causes,
//! escaped (`hopak::untrusted`). A command that holds a secret runs out of reach of core dumps
//! (`hopak::runner::no_core_dumps`).
#![forbid(unsafe_code)]

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;
#[cfg(feature = "backend-quinn")]
use hopak::args::QuicCaCommand;
use hopak::args::{
    AdminArgs, AdminCommand, AuthorityCommand, BackupCommand, Cli, Command, DashArgs, DeviceCommand, McpArgs,
    NodeCommand, Paths, PolicyCommand, SpokeCommand, WebCommand,
};
#[cfg(feature = "backend-quinn")]
use hopak::quic_ca;
use hopak::runner::{self, Clock, Random, Runner, SystemConsole};
use hopak::untrusted::printable;
use hopak::{
    admin, authority_custody, authority_ops, backup, bugreport, crl, dash, defense, device, doctor, edge,
    enrol, join, log, mcp, metrics, netcheck, policy, rekey, status, update, web,
};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let use_multi_thread = matches!(
        cli.command,
        Command::Web(WebCommand::Serve(_)) | Command::Mcp(McpArgs { http: Some(_), .. })
    );
    let runtime = if use_multi_thread {
        tokio::runtime::Builder::new_multi_thread().enable_all().build()
    } else {
        tokio::runtime::Builder::new_current_thread().enable_all().build()
    };
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            let _best_effort = writeln!(std::io::stderr(), "hopak: no runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    // The dashboard owns the terminal and the runtime, which it drives from a thread of its own. `hopak
    // admin` without a command opens it with its menu open.
    let start = match &cli.command {
        Command::Dash(args) => Some((*args, dash::Start::Overview)),
        Command::Admin(AdminArgs { command: None }) => Some((DashArgs::default(), dash::Start::AdminMenu)),
        _ => None,
    };
    if let Some((args, start)) = start {
        return match dash::run(runtime, &cli.paths, args, start) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let _best_effort = writeln!(std::io::stderr(), "hopak: {}", printable(&format!("{error:#}")));
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Mcp(args) = cli.command {
        let result = runtime.block_on(async {
            runner::no_core_dumps()?;
            mcp::run(&cli.paths, &args).await
        });
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let _best_effort = writeln!(std::io::stderr(), "hopak: {}", printable(&format!("{error:#}")));
                ExitCode::FAILURE
            }
        };
    }
    let mut out = std::io::stdout().lock();
    let result = runtime.block_on(run(cli, &mut out));
    let _best_effort = out.flush();
    match result {
        Ok(code) => code,
        Err(error) => {
            let _best_effort = writeln!(std::io::stderr(), "hopak: {}", printable(&format!("{error:#}")));
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, out: &mut impl Write) -> anyhow::Result<ExitCode> {
    let paths = &cli.paths;
    // Every admin command unseals the authority key, join holds a token, and device prepare a device's
    // private and preshared keys.
    if matches!(
        cli.command,
        Command::Join(_)
            | Command::Admin(_)
            | Command::Device(_)
            | Command::Web(_)
            | Command::Edge(_)
            | Command::Update(_)
    ) {
        runner::no_core_dumps()?;
    }
    // The system's clock, standard input and random source: the seam a test or a simulation replaces
    // (`hopak::runner`). Nothing the binary reads chooses another.
    let mut console = SystemConsole::new();
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut console,
        random: Random::system(),
    };
    match cli.command {
        Command::Status { json } => {
            let mut document = status::fetch(&paths.agent_socket).await?;
            status::attach_cached_update(
                &mut document,
                std::path::Path::new(hopak_update::state::DEFAULT_STATE_DIR),
            );
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
            } else {
                status::render(&document, out)?;
            }
        }
        Command::Metrics => {
            let document = status::fetch(&paths.agent_socket).await?;
            metrics::prometheus(&document, out)?;
        }
        Command::Doctor => {
            let document = status::fetch(&paths.agent_socket).await;
            let facts = match &document {
                Ok(document) => doctor::NodeFacts::from_status(document),
                Err(error) => {
                    writeln!(out, "agent [fail]: {error:#}")?;
                    doctor::NodeFacts::from_status(&serde_json::Value::Null)
                }
            };
            let findings = doctor::host_findings(facts).await;
            for finding in &findings {
                writeln!(out, "{finding}")?;
            }
            let mut worst = hopak_host::doctor::worst(&findings);
            if let Ok(document) = &document {
                for (status, line) in doctor::agent_findings(document) {
                    writeln!(out, "agent [{status}]: {}", printable(&line))?;
                    worst = worst.max(status);
                }
            }
            if document.is_err() || worst == hopak_host::doctor::Status::Fail {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Setup(args) => {
            let document = status::fetch(&paths.agent_socket).await?;
            let facts = doctor::NodeFacts::from_status(&document);
            let ufw = hopak_host::read_ufw_status(std::path::Path::new("ufw")).await?;
            let plan = doctor::setup_plan(args, &ufw, &doctor::setup_rules(&facts).await);
            let interactive = std::io::stdin().is_terminal();
            let confirmed = doctor::confirm(&plan, args, interactive, &mut std::io::stdin().lock(), out)?;
            if confirmed {
                doctor::apply(&plan, out).await?;
            }
        }
        // `main` hands the dashboard and MCP server the runtime before it gets here.
        Command::Dash(_) | Command::Admin(AdminArgs { command: None }) | Command::Mcp(_) => {
            anyhow::bail!("hopak dash/mcp cannot run inside the standard output command loop")
        }
        Command::Bugreport(args) => bugreport::run(paths, &args, out).await?,
        Command::Netcheck(args) => netcheck::run(paths, &args, out).await?,
        Command::Defense(command) => defense::run(paths, command, out).await?,
        Command::Edge(command) => edge::run(paths, command, out).await?,
        Command::Join(args) => join::join(paths, &args, &mut runner, out).await?,
        Command::Rekey(args) => rekey::run(paths, &args, out).await?,
        Command::Device(DeviceCommand::Prepare(args)) => {
            // The interrupts are watched before any key is made (DESIGN.md section 9.1, shape 2).
            let cancel = device::interrupts()?;
            Box::pin(device::prepare(paths, &args, &mut runner, cancel, out)).await?;
        }
        Command::Admin(AdminArgs {
            command: Some(command),
        }) => admin_command(paths, command, &mut runner, out).await?,
        Command::Web(command) => web::run(paths, command, out).await?,
        Command::Update(command) => update::run(paths, command, out).await?,
    }
    Ok(ExitCode::SUCCESS)
}

/// Runs one of the commands that change the mesh.
async fn admin_command(
    paths: &Paths,
    command: AdminCommand,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        AdminCommand::Init(args) => admin::init(paths, &args, runner, out).await,
        AdminCommand::Invite(args) => enrol::invite(paths, &args, runner, out).await,
        AdminCommand::Confirm(args) => enrol::confirm(paths, &args, runner, out).await,
        AdminCommand::Revoke(args) => admin::revoke(paths, &args, runner, out).await,
        AdminCommand::Node(NodeCommand::Set(args)) => admin::node_set(paths, &args, runner, out).await,
        AdminCommand::Spoke(SpokeCommand::Add(args)) => admin::spoke_add(paths, &args, out).await,
        AdminCommand::Spoke(SpokeCommand::Renew(args)) => admin::spoke_renew(paths, &args, out).await,
        AdminCommand::Spoke(SpokeCommand::Rm(args)) => admin::spoke_rm(paths, &args, out).await,
        AdminCommand::Spoke(SpokeCommand::Exit(args)) => {
            Box::pin(admin::spoke_exit(paths, &args, runner, out)).await
        }
        AdminCommand::Spoke(SpokeCommand::Ls) => {
            let document = status::fetch(&paths.agent_socket).await?;
            status::spokes(&document, out)
        }
        AdminCommand::Policy(PolicyCommand::Check(args)) => policy::check(paths, &args, out).await,
        AdminCommand::Policy(PolicyCommand::Plan(args)) => policy::plan(paths, &args, out).await,
        AdminCommand::Policy(PolicyCommand::Apply(args)) => policy::apply(paths, &args, out).await,
        AdminCommand::Authority(AuthorityCommand::Add(args)) => {
            Box::pin(authority_ops::add(paths, &args, runner, out)).await
        }
        AdminCommand::Authority(AuthorityCommand::Rm(args)) => {
            Box::pin(authority_ops::rm(paths, &args, runner, out)).await
        }
        AdminCommand::Authority(AuthorityCommand::Ls(args)) => authority_ops::ls(paths, &args, out).await,
        AdminCommand::Authority(AuthorityCommand::Passwd(args)) => {
            authority_custody::passwd(paths, &args, out).await
        }
        AdminCommand::Authority(AuthorityCommand::InitTpm(args)) => {
            authority_custody::init_tpm(paths, &args, runner, out).await
        }
        AdminCommand::Authority(AuthorityCommand::SplitRecovery(args)) => {
            authority_custody::split_recovery(paths, &args, runner, out)
        }
        AdminCommand::Authority(AuthorityCommand::Recover(args)) => {
            authority_custody::recover(paths, &args, out).await
        }
        AdminCommand::Authority(AuthorityCommand::MigratePq(args)) => {
            Box::pin(authority_custody::migrate_pq(paths, &args, runner, out)).await
        }
        AdminCommand::Signerd(args) => authority_custody::signerd(paths, &args, out).await,
        AdminCommand::Log(args) => log::run(paths, &args, out).await,
        AdminCommand::Backup(BackupCommand::Create(args)) => {
            backup::create(paths, &args, &runner.clock, out).await
        }
        AdminCommand::Backup(BackupCommand::Restore(args)) => backup::restore(paths, &args, out),
        AdminCommand::Crl(cmd) => crl::run(paths, cmd, runner, out).await,
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::Init(args)) => quic_ca::init(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::InitIntermediate(args)) => quic_ca::init_intermediate(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::Csr(args)) => quic_ca::csr(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::ExportSpki(args)) => quic_ca::export_spki(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::Issue(args)) => quic_ca::issue(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::Crl(args)) => quic_ca::crl(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::Roots(args)) => quic_ca::roots(&args, out),
        #[cfg(feature = "backend-quinn")]
        AdminCommand::QuicCa(QuicCaCommand::Bootstrap(args)) => quic_ca::bootstrap(&args, out),
    }
}
