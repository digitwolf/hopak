//! `wgmesh`: the command line of wgmesh (DESIGN.md sections 4.6, 9, 11.1 and 15.5).
//!
//! The binary parses the arguments, builds a current-thread runtime and runs one command of the library.
//! Its output is the command's report on standard output; an error goes to standard error with its causes.
#![forbid(unsafe_code)]

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;
use wgmesh::args::{AdminCommand, Cli, Command, SpokeCommand};
use wgmesh::{admin, doctor, status};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("wgmesh: no runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut out = std::io::stdout().lock();
    let result = runtime.block_on(run(cli, &mut out));
    let _ = out.flush();
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("wgmesh: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, out: &mut impl Write) -> anyhow::Result<ExitCode> {
    let paths = &cli.paths;
    match cli.command {
        Command::Status { json } => {
            let document = status::fetch(&paths.agent_socket).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
            } else {
                status::render(&document, out)?;
            }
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
            let mut worst = wgmesh_host::doctor::worst(&findings);
            if let Ok(document) = &document {
                for (status, line) in doctor::agent_findings(document) {
                    writeln!(out, "agent [{status}]: {line}")?;
                    worst = worst.max(status);
                }
            }
            if document.is_err() || worst == wgmesh_host::doctor::Status::Fail {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Setup(args) => {
            let document = status::fetch(&paths.agent_socket).await?;
            let facts = doctor::NodeFacts::from_status(&document);
            let ufw = wgmesh_host::read_ufw_status(std::path::Path::new("ufw")).await?;
            let plan = doctor::setup_plan(args, &ufw, &facts.ufw_rules());
            let interactive = std::io::stdin().is_terminal();
            let confirmed = doctor::confirm(&plan, args, interactive, &mut std::io::stdin().lock(), out)?;
            if confirmed {
                doctor::apply(&plan, out).await?;
            }
        }
        Command::Admin(AdminCommand::Init(args)) => admin::init(paths, &args, out).await?,
        Command::Admin(AdminCommand::Revoke(args)) => admin::revoke(paths, &args, out).await?,
        Command::Admin(AdminCommand::Spoke(SpokeCommand::Add(args))) => {
            admin::spoke_add(paths, &args, out).await?;
        }
        Command::Admin(AdminCommand::Spoke(SpokeCommand::Renew(args))) => {
            admin::spoke_renew(paths, &args, out).await?;
        }
        Command::Admin(AdminCommand::Spoke(SpokeCommand::Rm(args))) => {
            admin::spoke_rm(paths, &args, out).await?;
        }
        Command::Admin(AdminCommand::Spoke(SpokeCommand::Ls)) => {
            let document = status::fetch(&paths.agent_socket).await?;
            status::spokes(&document, out)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
