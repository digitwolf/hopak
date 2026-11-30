//! The command line of `wgmesh` (DESIGN.md sections 4.6, 9, 11.1 and 15.5), with `clap`.
//!
//! Secrets never come from the argument list, where the sudo log and `/proc` would show them (section 3.4):
//! the passphrase of the authority key is read from the terminal without echo, or, for tests only, from a
//! file that `--passphrase-file` names.

use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Parser, Subcommand};
use wgmesh_proto::WgPublicKey;

/// A day in seconds.
pub const DAY: u64 = 86_400;

/// The command line of wgmesh, the managed WireGuard mesh.
#[derive(Debug, Parser)]
#[command(name = "wgmesh", version, about)]
pub struct Cli {
    /// Where the commands find the agent, the coordinator and the authority key.
    #[command(flatten)]
    pub paths: Paths,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// The sockets and directories, settable so that tests and the namespace rig need no real `/run` or
/// `/var/lib` (DESIGN.md section 11.1).
#[derive(Debug, Clone, Args)]
pub struct Paths {
    /// The local agent's socket.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/run/wgmesh/agent.sock"
    )]
    pub agent_socket: PathBuf,
    /// The coordinator's admin socket.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/run/wgmesh-coord/admin.sock"
    )]
    pub coord_socket: PathBuf,
    /// The directory of the sealed authority key and `last-signed`.
    #[arg(
        long,
        global = true,
        value_name = "DIR",
        default_value = "/var/lib/wgmesh-admin"
    )]
    pub admin_dir: PathBuf,
}

/// The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// The node, its peers, its roster and its spokes.
    Status {
        /// Print the agent's status document as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check the host for what the node's roles need: kernel, forwarding, ufw, nft, IPv6, LAN address.
    Doctor,
    /// Apply what `doctor` finds missing, after confirmation: ufw rules and a `NetworkManager` drop-in.
    Setup(SetupArgs),
    /// Change the mesh: everything that is signed with the authority key.
    #[command(subcommand)]
    Admin(AdminCommand),
}

/// What `setup` applies.
#[derive(Debug, Clone, Copy, Args)]
pub struct SetupArgs {
    /// The ufw rules the node's roles need.
    #[arg(long)]
    pub ufw: bool,
    /// The `NetworkManager` drop-in that leaves the wgm interfaces unmanaged.
    #[arg(long)]
    pub nm: bool,
    /// Apply without asking. Without it, `setup` needs a terminal to ask on.
    #[arg(long)]
    pub yes: bool,
}

/// The admin commands (DESIGN.md section 4.6). Each signs one roster in this process, hands it to the local
/// agent first and then to the coordinator, and reports each step.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Create the mesh: the authority key, roster 1 with this host as hub, the coordinator's anchor.
    Init(InitArgs),
    /// Stock WireGuard app spokes of this gateway.
    #[command(subcommand)]
    Spoke(SpokeCommand),
    /// Remove members and spokes, for good: their node ids are never issued again.
    Revoke(RevokeArgs),
}

/// `admin init`.
#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// The hub's name in the mesh.
    #[arg(long, value_name = "NAME")]
    pub name: String,
    /// Where spokes reach the hub from outside: `host[:port]`, by default on the port of wgm-gw0.
    #[arg(long, value_name = "HOST[:PORT]")]
    pub endpoint: String,
    /// Read the passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// The options every signing command shares.
#[derive(Debug, Clone, Args)]
pub struct SignArgs {
    /// Sign even though the base may be stale: the roster lists agent nodes this agent has exchanged no
    /// head with (DESIGN.md section 4.6).
    #[arg(long)]
    pub force: bool,
    /// Read the passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin spoke`.
#[derive(Debug, Subcommand)]
pub enum SpokeCommand {
    /// Add a stock app spoke: keys and preshared key made here, the configuration printed once.
    Add(SpokeAddArgs),
    /// Move a spoke's expiry; its keys stay, so the phone needs no new configuration.
    Renew(SpokeRenewArgs),
    /// Remove a spoke; its node id is never issued again.
    Rm(SpokeRmArgs),
    /// List the spokes and their expiry.
    Ls,
}

/// `admin spoke add`.
#[derive(Debug, Clone, Args)]
pub struct SpokeAddArgs {
    /// The spoke's name.
    pub name: String,
    /// The spoke's public key, for a key made in the app; without it a key pair is made here and its
    /// private half printed once.
    #[arg(long, value_name = "KEY")]
    pub pubkey: Option<WgPublicKey>,
    /// How long the spoke holds: a number of days (`180d`) or hours (`12h`), or `never`.
    #[arg(long, value_name = "DURATION", default_value = "180d")]
    pub expires: Expiry,
    /// The gateway's LAN address, for a second configuration to use at home when the router has no
    /// hairpin: `address[:port]`.
    #[arg(long, value_name = "ADDR")]
    pub lan_endpoint: Option<String>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin spoke renew`.
#[derive(Debug, Clone, Args)]
pub struct SpokeRenewArgs {
    /// The spoke's name.
    pub name: String,
    /// The new expiry, from now.
    #[arg(long, value_name = "DURATION", default_value = "180d")]
    pub expires: Expiry,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin spoke rm`.
#[derive(Debug, Clone, Args)]
pub struct SpokeRmArgs {
    /// The spoke's name.
    pub name: String,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin revoke`.
#[derive(Debug, Clone, Args)]
pub struct RevokeArgs {
    /// The names of the members and spokes to remove.
    #[arg(required = true)]
    pub names: Vec<String>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// When a spoke lapses, counted from the moment its roster is signed (DESIGN.md section 9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// After this many seconds.
    After(u64),
    /// Never; `status` flags such a spoke.
    Never,
}

impl FromStr for Expiry {
    type Err = String;

    /// `never`, or a whole number of days (`180d`) or hours (`12h`), at least one hour and at most ten
    /// years.
    fn from_str(text: &str) -> Result<Self, String> {
        if text == "never" {
            return Ok(Self::Never);
        }
        let refused = || format!("{text:?} is no duration: write days as 180d, hours as 12h, or never");
        let (number, unit) = text
            .split_at_checked(text.len().saturating_sub(1))
            .ok_or_else(refused)?;
        let unit_s = match unit {
            "d" => DAY,
            "h" => 3600,
            _ => return Err(refused()),
        };
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) || number.starts_with('0') {
            return Err(refused());
        }
        let secs = number
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(unit_s))
            .filter(|secs| (3600..=3650 * DAY).contains(secs))
            .ok_or_else(|| format!("{text:?} is outside one hour to ten years"))?;
        Ok(Self::After(secs))
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("wgmesh").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn durations_are_days_hours_or_never() {
        assert_eq!("180d".parse(), Ok(Expiry::After(180 * DAY)));
        assert_eq!("12h".parse(), Ok(Expiry::After(12 * 3600)));
        assert_eq!("never".parse(), Ok(Expiry::Never));
        for bad in ["", "d", "0d", "07d", "1m", "-1d", "1.5d", "3651d", "1 d", "Never"] {
            assert!(bad.parse::<Expiry>().is_err(), "{bad:?}");
        }
        assert_eq!("1h".parse(), Ok(Expiry::After(3600)));
        assert_eq!("3650d".parse(), Ok(Expiry::After(3650 * DAY)));
    }

    #[test]
    fn spoke_add_takes_its_options_and_defaults() {
        let cli = parse(&["admin", "spoke", "add", "phone-stock"]).unwrap();
        let Command::Admin(AdminCommand::Spoke(SpokeCommand::Add(add))) = cli.command else {
            panic!("spoke add");
        };
        assert_eq!(add.name, "phone-stock");
        assert_eq!(add.expires, Expiry::After(180 * DAY));
        assert_eq!(add.pubkey, None);
        assert_eq!(add.lan_endpoint, None);
        assert!(!add.sign.force);
        assert_eq!(cli.paths.agent_socket, PathBuf::from("/run/wgmesh/agent.sock"));

        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let cli = parse(&[
            "--agent-socket",
            "/tmp/a.sock",
            "admin",
            "spoke",
            "add",
            "tablet",
            "--pubkey",
            key,
            "--expires",
            "never",
            "--lan-endpoint",
            "192.0.2.10",
            "--force",
        ])
        .unwrap();
        let Command::Admin(AdminCommand::Spoke(SpokeCommand::Add(add))) = cli.command else {
            panic!("spoke add");
        };
        assert_eq!(add.pubkey.map(|key| key.to_string()).as_deref(), Some(key));
        assert_eq!(add.expires, Expiry::Never);
        assert_eq!(add.lan_endpoint.as_deref(), Some("192.0.2.10"));
        assert!(add.sign.force);
        assert_eq!(cli.paths.agent_socket, PathBuf::from("/tmp/a.sock"));
    }

    #[test]
    fn a_malformed_key_or_a_missing_name_is_refused() {
        assert!(parse(&["admin", "spoke", "add", "x", "--pubkey", "not-a-key"]).is_err());
        assert!(parse(&["admin", "spoke", "add"]).is_err());
        assert!(parse(&["admin", "revoke"]).is_err());
        assert!(parse(&["admin", "init", "--name", "hub"]).is_err());
        let cli = parse(&["admin", "revoke", "phone", "phone-stock"]).unwrap();
        let Command::Admin(AdminCommand::Revoke(revoke)) = cli.command else {
            panic!("revoke");
        };
        assert_eq!(revoke.names, ["phone", "phone-stock"]);
    }

    /// Every argument id of a command and its subcommands, with the command's name.
    fn arguments(command: &clap::Command) -> Vec<(String, String)> {
        let own = command
            .get_arguments()
            .map(|arg| (command.get_name().to_owned(), arg.get_id().to_string()));
        let nested = command.get_subcommands().flat_map(arguments);
        own.chain(nested).collect()
    }

    #[test]
    fn no_option_takes_a_passphrase_or_a_key_secret() {
        let all = arguments(&Cli::command());
        assert!(
            all.iter().any(|(name, arg)| name == "add" && arg == "pubkey"),
            "{all:?}"
        );
        for (name, arg) in &all {
            let passphrase = arg.contains("passphrase") && !arg.ends_with("_file");
            assert!(!passphrase, "{name}: {arg}");
            assert!(!arg.contains("private") && !arg.contains("psk"), "{name}: {arg}");
        }
        let help = Cli::command().render_long_help().to_string();
        assert!(
            !help.contains("passphrase-file"),
            "the test-only option is hidden"
        );
    }
}
