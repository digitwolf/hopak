//! The command line of `hopak` (DESIGN.md sections 4.6, 9, 11.1 and 15.5), with `clap`.
//!
//! Secrets never come from the argument list, where the sudo log and `/proc` would show them (section 3.4):
//! the passphrase of the authority key is read from the terminal without echo, or, for tests only, from a
//! file that `--passphrase-file` names.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
#[cfg(feature = "backend-quinn")]
use hopak_core::PqSig;
use hopak_core::defense::BanKey;
#[cfg(feature = "backend-quinn")]
use hopak_proto::{CertRole, HardwareRot, OsPosture};
use hopak_proto::{KeyId, PskCommit, Roles, SigPublicKey, WgPublicKey};

use crate::policy::PlanHash;

/// A day in seconds.
pub const DAY: u64 = 86_400;

/// The words a user meets, and where to start: shown under `hopak --help`.
const GLOSSARY: &str = "\
Why Hopak:
  Connect your Linux servers, laptops, iPhones, and Android devices into one post-quantum private mesh.
  Primary transport: CNSA 2.0 Post-Quantum QUIC (ML-KEM-1024 + ML-DSA-87 X.509 mTLS certificates);
  WireGuard remains built in as a selectable fallback (`--backend kernel`).
  You hold the passphrase-sealed authority key; the coordinator and relays hold zero private keys.

Create or Join a Network (3 Steps):
  1. Create your hub:   sudo hopak admin init --name hub --endpoint home.example.net
  2. Check firewall:    sudo hopak doctor   (then: sudo hopak setup --ufw --nm)
  3. Add your phone:    sudo hopak admin device add my-phone   (Hopak PQC QUIC default; WG fallback)

Grow & Manage Visually:
  Join a 2nd Linux box: sudo hopak admin invite box2   (on hub) -> sudo hopak join   (on box2)
  Terminal dashboard:   sudo hopak dash   (press Space for all actions)
  HTTPS Web Console:    sudo hopak web init && sudo hopak web serve --listen-mesh

Words:
  member   a Linux computer running hopakd (such as your home hub or a cloud server)
  device   a phone, tablet, or laptop connecting via Hopak PQC QUIC (or WireGuard fallback) from a QR code
  roster   the signed list of members, devices, and access rules; only your authority key can sign it";

/// What `hopak admin --help` prints under its subcommands.
const ADMIN_TIPS: &str = "\
Workflow:
  1. Create a new mesh on your hub:    sudo hopak admin init --name hub --endpoint home.example.net
  2. Connect a phone or laptop (QR):   sudo hopak admin device add my-phone
  3. Invite another Linux computer:    sudo hopak admin invite box2   ->   sudo hopak admin confirm box2
  4. Preview & apply access rules:     sudo hopak admin policy plan policy.toml
  5. Back up your authority key:       sudo hopak admin backup create --out ./hopak-backup.tar

Tip: Running `sudo hopak admin` with no subcommand opens `hopak dash` with the interactive action menu.";

/// What `hopak join --help` prints under its options.
const JOIN_TIPS: &str = "\
How Joining Works (3 Steps):
  1. On your hub, mint a 15-minute token:   sudo hopak admin invite box2
  2. On this new Linux computer, run:       sudo hopak join
     Paste the `hpk1....` token at the hidden prompt (nothing echoes on screen), or pass `--token-file`.
  3. Compare the 26-character fingerprint shown here with the hub, and confirm on the hub:
     sudo hopak admin confirm box2";

/// What `admin device add` prints under its help.
const DEVICE_ADD_TIPS: &str = "\
Tips:
  In the Hopak app (PQC QUIC + X.509 mTLS default) or WireGuard fallback app: tap +, then scan the QR code.
  Away from home, forward UDP 51823 (PQC QUIC gateway default) or UDP 51820 (if using WireGuard fallback).
  The QR code is shown once and holds the device's private key: don't photograph or send it.
  Before it expires: `hopak admin device renew NAME`; nothing changes on the device.
  With --exit --dns ADDRESS it also reaches the internet through this hub (IPv4 only), and the hub sees
  that traffic; `sudo hopak doctor` checks what this computer needs for it.
  A device that connects through another member: run `sudo hopak device prepare NAME` on that member;
  it prints the command for this computer, with --gateway, --pubkey and --psk-commit.";

/// What `device prepare` prints under its help.
const DEVICE_PREPARE_TIPS: &str = "\
Tips:
  Run it on the member the device connects through (a gateway), as root; the authority key stays on the
  hub. Copy the command it prints to the hub and run it there: this one waits, then shows the QR code.
  The preshared key never leaves this computer, and the private key is shown once, in the QR code.
  Ctrl-C, or closing the terminal, forgets both keys; after 15 minutes the wait ends by itself.
  Away from home, forward UDP 51823 (PQC QUIC default) or UDP 51820 (WireGuard fallback) to this computer.";

/// Short one-line summary shown at the top of `hopak --help`.
const CLI_ABOUT: &str = "Self-hosted post-quantum QUIC mesh VPN (X.509 mTLS primary, WireGuard fallback) \
     with zero keys on the coordinator";

/// The command line of hopak, the self-hosted zero-trust mesh VPN.
#[derive(Debug, Parser)]
#[command(name = "hopak", version, about = CLI_ABOUT, after_help = GLOSSARY)]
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
        hide_short_help = true,
        help_heading = "Socket & Directory Paths",
        value_name = "PATH",
        default_value = "/run/hopak/agent.sock"
    )]
    pub agent_socket: PathBuf,
    /// The coordinator's admin socket.
    #[arg(
        long,
        global = true,
        hide_short_help = true,
        help_heading = "Socket & Directory Paths",
        value_name = "PATH",
        default_value = "/run/hopak-coord/admin.sock"
    )]
    pub coord_socket: PathBuf,
    /// The directory of the sealed authority key and `last-signed`.
    #[arg(
        long,
        global = true,
        hide_short_help = true,
        help_heading = "Socket & Directory Paths",
        value_name = "DIR",
        default_value = "/var/lib/hopak-admin"
    )]
    pub admin_dir: PathBuf,
}

/// The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// A dashboard on the terminal: overview, members, devices, doctor checks, topology graph, and admin
    /// actions one key away (run as root: `sudo hopak dash`).
    #[command(next_help_heading = "Everyday & Onboarding")]
    Dash(DashArgs),
    /// Show this computer's view of the mesh: its members, its devices and the roster.
    Status {
        /// Print the agent's status document as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check this computer for what its roles need: kernel, forwarding, ufw, nft, IPv6, LAN address.
    Doctor,
    /// Apply what `doctor` finds missing, after confirmation: ufw rules and a `NetworkManager` drop-in.
    Setup(SetupArgs),
    /// Join a mesh with a join token from `hopak admin invite` (as root, on the new node).
    Join(JoinArgs),
    /// Change the mesh: create a hub (`init`), add phones (`device add`), invite nodes, edit policy, or back
    /// up keys. Without a subcommand, opens `hopak dash` with the action menu up.
    #[command(next_help_heading = "Manage Your Mesh")]
    Admin(AdminArgs),
    /// Devices that connect through this computer when the authority key is on another one: `prepare`
    /// makes a device's keys here and shows its QR code once the other computer has signed it.
    #[command(subcommand, name = "device", alias = "spoke")]
    Device(DeviceCommand),
    /// Router-style HTTPS web administration UI and mobile mTLS admin certificate management.
    #[command(subcommand)]
    Web(WebCommand),
    /// Rotate, stage (`--announce`), or commit (`--commit`) this node's `hpk0` mesh key (90d / 360d max).
    Rekey(RekeyArgs),
    /// Inspect and manage the adaptive UDP port defense firewall (`status`, `bans`, `ban`, `unban`).
    #[command(subcommand, next_help_heading = "Security & Home Edge")]
    Defense(DefenseCommand),
    /// Configure, monitor, and manage Home Edge Shield (firewall, Threat-IP feeds, exit failover, DNS).
    #[command(subcommand)]
    Edge(EdgeCommand),
    /// Probe local interfaces, IPv4/IPv6 reachability, MTU, and UDP NAT/endpoint diagnostics.
    #[command(next_help_heading = "Diagnostics, Automation & Updates")]
    Netcheck(NetcheckArgs),
    /// Print how long the agent's steps take, and its counts, in Prometheus' text format: for a node
    /// exporter's textfile collector, or a look by hand (as root, like `status`). Nothing listens.
    Metrics,
    /// Collect a redacted diagnostic bundle (`status`, `doctor`, `metrics`, system info) with zero secrets.
    Bugreport(BugreportArgs),
    /// Check for, verify (PQC `ML-DSA-87` + `SHA-384`), install, or roll back official GitHub releases.
    #[command(subcommand)]
    Update(UpdateCommand),
    /// Run a local Model Context Protocol (MCP) server for AI-assisted hub management (e.g. Claude).
    Mcp(McpArgs),
}

/// `rekey`: rotate this node's `hpk0` mesh WireGuard key (90-day periodic rotation / 360-day max).
#[derive(Debug, Clone, Copy, Args)]
#[command(group(
    ArgGroup::new("rekey_phase")
        .args(["announce", "commit"])
        .multiple(false)
))]
pub struct RekeyArgs {
    /// Stage a fresh `next_mesh.key` and publish it in `NodeRecord.next_wg_pub` without switching keys yet.
    #[arg(long)]
    pub announce: bool,
    /// Promote the staged `next_mesh.key` into active `mesh.key` and reconfigure `hpk0`.
    #[arg(long)]
    pub commit: bool,
    /// Rotate immediately even on a relay, gateway, or coordinator host.
    #[arg(long)]
    pub force: bool,
}

/// `device` (`spoke` in DESIGN.md): what a gateway does for its devices without the authority key
/// (DESIGN.md section 9.1, shape 2).
#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Make a phone's, tablet's or laptop's keys on this gateway, print the command that signs it on the
    /// computer with the authority key, wait for it, and show the configuration once, as a QR code.
    #[command(after_help = DEVICE_PREPARE_TIPS)]
    Prepare(PrepareArgs),
}

/// `device prepare` (DESIGN.md section 9.1, shape 2; decision-log rows 160 to 163).
#[derive(Debug, Clone, Args)]
pub struct PrepareArgs {
    /// A name for the device, such as `my-phone`.
    pub name: String,
    /// The device's public key, if the app made the key pair; without it the pair is made here, and its
    /// private half is shown once, in the configuration.
    #[arg(long, value_name = "KEY")]
    pub pubkey: Option<WgPublicKey>,
    /// This computer's LAN address, for a second configuration to use at home when the router cannot reach
    /// its own public address from inside (no hairpin): `address[:port]`.
    #[arg(long, value_name = "ADDR")]
    pub lan_endpoint: Option<String>,
    /// Let the device reach the internet through this computer too, IPv4 only. The command printed for the
    /// authority machine carries it, and the configuration then sends all the device's traffic here.
    #[arg(long, requires = "dns")]
    pub exit: bool,
    /// With --exit: an IPv4 DNS resolver this computer forwards to (e.g. `--dns 198.51.100.53`). Repeat for
    /// up to 4.
    #[arg(long = "dns", value_name = "ADDRESS", value_parser = resolver, requires = "exit")]
    pub dns: Vec<Ipv4Addr>,
}

/// `admin`: one of its commands, or none for the dashboard with its menu open.
#[derive(Debug, Args)]
#[command(after_help = ADMIN_TIPS)]
pub struct AdminArgs {
    /// The command; none opens `hopak dash` with its menu open.
    #[command(subcommand)]
    pub command: Option<AdminCommand>,
}

/// `dash`.
#[derive(Debug, Clone, Copy, Args)]
pub struct DashArgs {
    /// Seconds between two questions to the agent.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DashArgs::INTERVAL_S,
        value_parser = clap::value_parser!(u64).range(1..=60)
    )]
    pub interval: u64,
}

impl DashArgs {
    /// The seconds between two questions to the agent unless `--interval` says otherwise.
    pub const INTERVAL_S: u64 = 2;
}

impl Default for DashArgs {
    /// The options of `hopak dash` without any given, as `hopak admin` opens it.
    fn default() -> Self {
        Self {
            interval: Self::INTERVAL_S,
        }
    }
}

/// `bugreport` (DESIGN.md section 15.5): redacted diagnostic bundle.
#[derive(Debug, Clone, Args)]
pub struct BugreportArgs {
    /// Write the diagnostic bundle to this file (mode 0600) instead of standard output.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Emit the bundle as a single JSON document instead of plain text.
    #[arg(long)]
    pub json: bool,
}

/// `netcheck` (DESIGN.md section 15.5): local interfaces, IPv4/IPv6 reachability, MTU and UDP probes.
#[derive(Debug, Clone, Args)]
pub struct NetcheckArgs {
    /// Print the probe results as JSON.
    #[arg(long)]
    pub json: bool,
    /// Per-probe timeout in seconds (1 to 10).
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = NetcheckArgs::TIMEOUT_S,
        value_parser = clap::value_parser!(u64).range(1..=10)
    )]
    pub timeout: u64,
    /// Additional UDP endpoint to probe (`host:port`); repeat for several.
    #[arg(long = "probe", value_name = "HOST:PORT")]
    pub probes: Vec<String>,
}

impl NetcheckArgs {
    /// Default per-probe timeout in seconds.
    pub const TIMEOUT_S: u64 = 2;
}

/// `defense` (`designs/udp-port-defense-firewall.md` section 3.3): inspect and control the agent's
/// adaptive UDP port defense firewall.
#[derive(Debug, Clone, Subcommand)]
pub enum DefenseCommand {
    /// Show UDP defense posture, active ban counts, flood mode ports, and drop counters.
    Status(DefenseStatusArgs),
    /// List active UDP defense bans (bounded page, up to 256 entries).
    Bans(DefenseBansArgs),
    /// Manually ban an IPv4 address, IPv6 address, or IPv6 `/64` prefix (refuses allowlisted and
    /// active known-peer IPs).
    Ban(DefenseBanArgs),
    /// Immediately remove an active ban from userspace and kernel sets.
    Unban(DefenseUnbanArgs),
}

/// `defense status`.
#[derive(Debug, Clone, Copy, Args)]
pub struct DefenseStatusArgs {
    /// Print the agent's defense status document as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `defense bans`.
#[derive(Debug, Clone, Copy, Args)]
pub struct DefenseBansArgs {
    /// Print the active bans page as JSON.
    #[arg(long)]
    pub json: bool,
    /// Maximum number of active bans to return (capped at 256 per page).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub limit: Option<u32>,
}

/// `defense ban`.
#[derive(Debug, Clone, Args)]
pub struct DefenseBanArgs {
    /// Target IPv4 address, IPv6 address, or IPv6 `/64` CIDR prefix to ban.
    #[arg(value_name = "IP_OR_CIDR")]
    pub target: BanKey,
    /// How long the manual ban lasts: seconds (`60s`), minutes (`10m`), hours (`1h`), or `1d`
    /// (1 s to 24 h; omit for the agent default).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<BanTtl>,
    /// Optional human note printed with the confirmation (not stored in kernel sets).
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,
}

/// `defense unban`.
#[derive(Debug, Clone, Copy, Args)]
pub struct DefenseUnbanArgs {
    /// Target IPv4 address, IPv6 address, or IPv6 `/64` CIDR prefix to unban.
    #[arg(value_name = "IP_OR_CIDR")]
    pub target: BanKey,
}

/// `hopak edge` (`DESIGN.md` section 5.10): Home Edge Shield home-perimeter router management.
#[derive(Debug, Subcommand)]
pub enum EdgeCommand {
    /// Write or update `/var/lib/hopak/edge.json` for Home Edge Shield (upstream WAN <-> downstream LAN).
    Setup(EdgeSetupArgs),
    /// Show Home Edge Shield status, active exit, failover counts, DNS ad/threat totals, and firewall
    /// counters.
    Status(EdgeStatusArgs),
    /// List or select the active encrypted exit endpoint (Hopak exit node or `ext:<profile>`).
    #[command(subcommand)]
    Exit(EdgeExitCommand),
    /// Change failover posture (`open`, `closed`, or timed `emergency --ttl 30m`).
    FailMode(EdgeFailModeArgs),
    /// Show recent Home Edge Shield threat monitoring events.
    Threats(EdgeThreatsArgs),
    /// Show active LAN client risk scores, DNS stats, and quarantine state.
    Clients(EdgeClientsArgs),
    /// Inspect or control Edge DNS ad-blocking and allow/block domain overrides.
    #[command(subcommand)]
    Dns(EdgeDnsCommand),
    /// Manually quarantine a compromised LAN client IPv4 address (Bridge Mode only).
    Quarantine(EdgeQuarantineArgs),
    /// Release a quarantined LAN client IPv4 address.
    Unquarantine(EdgeUnquarantineArgs),
    /// Manage per-device exit tunnel bypass IPv4 addresses or CIDRs.
    #[command(subcommand)]
    Bypass(EdgeBypassCommand),
    /// Show or reload local DNS ad-block and threat feed lists.
    #[command(subcommand)]
    Feeds(EdgeFeedsCommand),
    /// Manage isolated third-party WireGuard VPN provider exit profiles (`hpk-ext0`).
    #[command(subcommand)]
    Ext(EdgeExtCommand),
}

/// CLI choice for Edge Shield enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EdgeModeArg {
    /// Disabled (zero host side effects).
    Off,
    /// Log/telemetry only (no drops or blocks).
    Monitor,
    /// Full firewall, exit routing, DNS ad/threat blocking, and containment enforcement.
    Enforce,
}

/// CLI choice for downstream Wi-Fi/LAN router topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EdgeTopologyArg {
    /// Downstream Wi-Fi router in Bridge Mode (per-device LAN visibility and client quarantine).
    Bridge,
    /// Downstream Wi-Fi router in Router/NAT Mode (transit subnet; source-IP quarantine disabled).
    NatDownstream,
}

/// CLI choice for Edge Shield failover posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EdgeFailModeArg {
    /// Default: fall back to direct ISP WAN if all exits stay down past grace (keeps firewall + DNS active).
    Open,
    /// Strict zero-leak kill switch: block LAN->WAN traffic whenever no exit is healthy.
    Closed,
}

/// CLI choice for Edge Shield IPv6 handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EdgeIpv6Arg {
    /// Default: block LAN IPv6 leaks when the active exit only tunnels IPv4.
    BlockLanLeak,
    /// Tunnel LAN IPv6 traffic through the active exit alongside IPv4.
    Tunnel,
}

/// `edge setup`.
#[derive(Debug, Clone, Args)]
pub struct EdgeSetupArgs {
    /// Upstream WAN interface connected to ISP modem/ONT (e.g., `eth0`).
    #[arg(long)]
    pub wan: Option<String>,
    /// Downstream LAN interface connected to home switch or Wi-Fi AP (e.g., `eth1`).
    #[arg(long)]
    pub lan: Option<String>,
    /// Home LAN IPv4 prefix (e.g., `192.0.2.0/24`).
    #[arg(long)]
    pub lan_cidr: Option<String>,
    /// Router LAN gateway IPv4 address (e.g., `192.0.2.1`).
    #[arg(long)]
    pub lan_gw: Option<std::net::Ipv4Addr>,
    /// Downstream Wi-Fi router topology (`bridge` or `nat-downstream`).
    #[arg(long, value_enum)]
    pub topology: Option<EdgeTopologyArg>,
    /// Enforcement posture (`enforce`, `monitor`, or `off`).
    #[arg(long, value_enum)]
    pub mode: Option<EdgeModeArg>,
    /// Failover posture (`open` default, or `closed` kill switch).
    #[arg(long, value_enum)]
    pub fail_mode: Option<EdgeFailModeArg>,
    /// IPv6 handling (`block-lan-leak` default, or `tunnel`).
    #[arg(long, value_enum)]
    pub ipv6: Option<EdgeIpv6Arg>,
    /// Intercept hardcoded LAN port-53 DNS and block `DoT`/`DoH` bypasses.
    #[arg(long)]
    pub enforce_dns: Option<bool>,
    /// Optional upstream modem status page IPv4 reachable only from admin LAN hosts (e.g., `198.51.100.1`).
    #[arg(long)]
    pub modem_ui: Option<std::net::Ipv4Addr>,
    /// State directory holding `edge.json` (defaults to `/var/lib/hopak`).
    #[arg(long, default_value = "/var/lib/hopak")]
    pub state_dir: PathBuf,
}

/// `edge status`.
#[derive(Debug, Clone, Copy, Args)]
pub struct EdgeStatusArgs {
    /// Print raw Edge Shield status JSON.
    #[arg(long)]
    pub json: bool,
}

/// `edge exit`.
#[derive(Debug, Subcommand)]
pub enum EdgeExitCommand {
    /// List authorized Hopak exits and local `ext:<profile>` exits with health and RTT.
    Ls {
        /// Print raw JSON exit list.
        #[arg(long)]
        json: bool,
    },
    /// Pin an exit (`node:<id>` or `ext:<name>`) or restore automatic priority failover (`--auto`).
    Select {
        /// Exit target (`node:<id>`, `ext:<name>`, or `auto`).
        target: Option<String>,
        /// Restore automatic priority failover.
        #[arg(long)]
        auto: bool,
    },
}

/// `edge fail-mode`.
#[derive(Debug, Clone, Args)]
pub struct EdgeFailModeArgs {
    /// Failover mode (`open`, `closed`, or `emergency`).
    pub mode: String,
    /// Duration for `emergency` fail-open window (e.g., `30m`).
    #[arg(long)]
    pub ttl: Option<BanTtl>,
}

/// `edge threats`.
#[derive(Debug, Clone, Args)]
pub struct EdgeThreatsArgs {
    /// Maximum threat events to return (`1..=512`, default `50`).
    #[arg(long, default_value_t = 50)]
    pub limit: u32,
    /// Minimum severity filter (`info`, `low`, `medium`, `high`, `critical`).
    #[arg(long)]
    pub severity: Option<String>,
    /// Print raw JSON.
    #[arg(long)]
    pub json: bool,
}

/// `edge clients`.
#[derive(Debug, Clone, Args)]
pub struct EdgeClientsArgs {
    /// Maximum LAN clients to return (`1..=256`, default `64`).
    #[arg(long, default_value_t = 64)]
    pub limit: u32,
    /// Print raw JSON.
    #[arg(long)]
    pub json: bool,
}

/// `edge dns`.
#[derive(Debug, Subcommand)]
pub enum EdgeDnsCommand {
    /// Show Edge DNS query, ad-block, threat-block, CNAME-cloak, and rebinding statistics.
    Stats,
    /// Temporarily pause ad/tracker blocking (malware/phishing/C2 blocking stays active).
    Pause {
        /// Pause duration (e.g., `10m`, `1h`).
        #[arg(long, default_value = "10m")]
        ttl: BanTtl,
    },
    /// Resume ad/tracker blocking immediately.
    Resume,
    /// Add a domain to the local Edge DNS allowlist.
    Allow {
        /// Domain name (e.g., `example.net`).
        domain: String,
    },
    /// Add a domain to the local Edge DNS blocklist.
    Block {
        /// Domain name (e.g., `ads.example.net`).
        domain: String,
    },
    /// Remove a domain from the local allowlist.
    Unallow {
        /// Domain name.
        domain: String,
    },
    /// Remove a domain from the local blocklist.
    Unblock {
        /// Domain name.
        domain: String,
    },
}

/// `edge quarantine`.
#[derive(Debug, Clone, Copy, Args)]
pub struct EdgeQuarantineArgs {
    /// LAN client IPv4 address to quarantine (Bridge Mode only).
    pub ip: std::net::Ipv4Addr,
    /// Quarantine duration (default `1h`).
    #[arg(long)]
    pub ttl: Option<BanTtl>,
}

/// `edge unquarantine`.
#[derive(Debug, Clone, Copy, Args)]
pub struct EdgeUnquarantineArgs {
    /// LAN client IPv4 address to release from quarantine.
    pub ip: std::net::Ipv4Addr,
}

/// `edge bypass`.
#[derive(Debug, Subcommand)]
pub enum EdgeBypassCommand {
    /// Add a LAN IPv4 address or CIDR that bypasses the exit tunnel directly to WAN.
    Add {
        /// IPv4 address or CIDR.
        target: String,
    },
    /// Remove a LAN IPv4 bypass entry.
    Rm {
        /// IPv4 address or CIDR.
        target: String,
    },
    /// List configured LAN bypass entries.
    Ls,
}

/// `edge feeds`.
#[derive(Debug, Subcommand)]
pub enum EdgeFeedsCommand {
    /// Show loaded feed sources, CIDR counts, staleness, and compiled filter memory usage.
    Status,
    /// Reload all configured local feeds into RAM and kernel nftables sets atomically.
    Reload,
    /// List built-in Tier-1 and Tier-2 Threat-IP feed presets, enabled state, CIDR counts, and staleness.
    List {
        /// State directory holding `edge.json` and `feeds/` (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
        /// Print raw JSON.
        #[arg(long)]
        json: bool,
    },
    /// Enable a built-in Threat-IP preset (`tier1` enables Tier-1 defaults) or a validated local feed.
    Enable {
        /// Preset ID (`spamhaus-drop`, `spamhaus-dropv6`, `feodo-c2`, `firehol-l1`, `et-compromised`,
        /// `cins-army`), `tier1`, or custom slug when `--path` is passed.
        preset: String,
        /// Optional validated absolute local file path for a custom Threat-IP feed.
        #[arg(long)]
        path: Option<PathBuf>,
        /// State directory holding `edge.json` and `feeds/` (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
    },
    /// Disable a configured Threat-IP feed preset or local feed in `edge.json`.
    Disable {
        /// Preset ID or configured feed name.
        preset: String,
        /// State directory holding `edge.json` (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
    },
    /// Download enabled Threat-IP presets over TLS 1.3, validate, atomically swap, and reload `hopakd`.
    Update {
        /// Update only a single built-in preset ID.
        #[arg(long)]
        preset: Option<String>,
        /// Skip notifying `hopakd` over `agent.sock` after updating files on disk.
        #[arg(long)]
        no_reload: bool,
        /// State directory holding `edge.json` and `feeds/` (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
    },
}

/// `edge ext`: manage isolated third-party WireGuard VPN provider exit profiles (`hpk-ext0`).
#[derive(Debug, Subcommand)]
pub enum EdgeExtCommand {
    /// Import a standard WireGuard `.conf` file into `/var/lib/hopak/ext-exits/<name>.key` (`0600`).
    Add {
        /// Short profile name (`1..=32` lowercase alphanumerics/`-`/`_`, e.g., `provider-sea`).
        name: String,
        /// Path to standard WireGuard `.conf` file.
        #[arg(long)]
        conf: PathBuf,
        /// State directory holding `edge.json` and `ext-exits/` (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
    },
    /// Remove an external WireGuard exit profile and wipe its key file.
    Rm {
        /// Profile name.
        name: String,
        /// State directory (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
    },
    /// List configured external WireGuard exit profiles (public metadata only).
    Ls {
        /// State directory (defaults to `/var/lib/hopak`).
        #[arg(long, default_value = "/var/lib/hopak")]
        state_dir: PathBuf,
    },
}

/// Manual UDP defense ban lifetime (`1 s` to `24 h`, matching `hopak_core::defense::MAX_MANUAL_BAN_TTL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanTtl(u64);

impl BanTtl {
    /// Minimum manual ban lifetime in seconds (`1 s`).
    pub const MIN_S: u64 = 1;
    /// Maximum manual ban lifetime in seconds (`24 h`).
    pub const MAX_S: u64 = DAY;

    /// The duration in seconds.
    pub const fn secs(self) -> u64 {
        self.0
    }
}

impl FromStr for BanTtl {
    type Err = String;

    /// A whole number of seconds (`60s`), minutes (`10m`), hours (`1h`), or days (`1d`), from 1 s to 24 h.
    fn from_str(text: &str) -> Result<Self, String> {
        let refused =
            || format!("{text:?} is no duration: write seconds (60s), minutes (10m), hours (1h), or 1d");
        let (number, unit) = text
            .split_at_checked(text.len().saturating_sub(1))
            .ok_or_else(refused)?;
        let unit_s = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => DAY,
            _ => return Err(refused()),
        };
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) || number.starts_with('0') {
            return Err(refused());
        }
        let secs = number
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(unit_s))
            .filter(|secs| (Self::MIN_S..=Self::MAX_S).contains(secs))
            .ok_or_else(|| format!("{text:?} is outside 1s to 24h"))?;
        Ok(Self(secs))
    }
}

/// What `setup` applies.
#[derive(Debug, Clone, Copy, Args)]
pub struct SetupArgs {
    /// The ufw rules the node's roles need.
    #[arg(long)]
    pub ufw: bool,
    /// The `NetworkManager` drop-in that leaves the hpk interfaces unmanaged.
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
    /// Create a mesh with this computer as its hub: seals a new authority key under a passphrase you choose
    /// and signs roster 1.
    #[command(next_help_heading = "Create & Grow Your Mesh")]
    Init(InitArgs),
    /// Phones, tablets and laptops that connect through a gateway with the Hopak or WireGuard app, each from
    /// a one-time QR code.
    #[command(subcommand, name = "device", alias = "spoke")]
    Spoke(SpokeCommand),
    /// Invite a computer that runs hopak to join as a member: print its join token for `hopak join`, and
    /// wait for it to be used.
    Invite(InviteArgs),
    /// Confirm a computer that used its join token, once its fingerprint matches the one `hopak join`
    /// printed: it becomes a member.
    Confirm(ConfirmArgs),
    /// Remove members, devices and invites, for good: they can't connect any more, and their node ids are
    /// never issued again. Withdrawing an invite voids its token and frees its name.
    Revoke(RevokeArgs),
    /// The access policy in the roster: run its tests, show what a new text changes, sign it.
    #[command(subcommand, next_help_heading = "Access Policy & Member Settings")]
    Policy(PolicyCommand),
    /// Change members' entries in the roster (roles, tags, endpoints, allowed exits).
    #[command(subcommand)]
    Node(NodeCommand),
    /// List verified roster history from the coordinator, local agent, admin directory, or cache.
    Log(LogArgs),
    /// Create or restore an encrypted backup archive of the authority key and hub state.
    #[command(subcommand, next_help_heading = "Keys, Backups & PKI")]
    Backup(BackupCommand),
    /// Manage the authority signing keys listed in the roster (add, remove, list, custody, PQC, TPM).
    #[command(subcommand)]
    Authority(AuthorityCommand),
    /// Run the privilege-separated `AF_UNIX` authority signing daemon (`hopak-signerd`).
    Signerd(SignerdArgs),
    /// Inspect, publish, or export the authority-signed mesh Certificate Revocation List (`RevocationList`).
    #[command(subcommand)]
    Crl(CrlCommand),
    /// Offline Owner Root CA tooling for post-quantum QUIC (`owner-ca` mode, `ML-DSA`).
    #[cfg(feature = "backend-quinn")]
    #[command(subcommand)]
    QuicCa(QuicCaCommand),
}

/// `admin crl`: authority-signed mesh Certificate Revocation List management.
#[derive(Debug, Clone, Subcommand)]
pub enum CrlCommand {
    /// Show the active signed mesh CRL held by the local agent.
    Ls {
        /// Print the CRL as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add one or more revoked keys/serials to the mesh CRL, sign it, and distribute to agent & coordinator.
    Revoke(CrlRevokeArgs),
    /// Export the signed mesh CRL protobuf bytes (`Signed<RevocationList>`).
    Export(CrlExportArgs),
}

/// `admin crl revoke`.
#[derive(Debug, Clone, Args)]
pub struct CrlRevokeArgs {
    /// WireGuard public key (base64) to revoke across all members and spokes.
    #[arg(long, value_name = "KEY")]
    pub wg_key: Option<WgPublicKey>,
    /// 8-byte signing identity key ID (16 hex chars) to revoke.
    #[arg(long, value_name = "HEX16")]
    pub sig_key_id: Option<String>,
    /// X.509 certificate serial number (hex, 1..=20 bytes) to revoke.
    #[arg(long, value_name = "HEX")]
    pub cert_serial: Option<String>,
    /// Member or spoke name in the current roster whose active keys should be revoked.
    #[arg(long, value_name = "NAME")]
    pub node: Option<String>,
    /// RFC 5280 revocation reason (`unspecified`, `key-compromise`, `ca-compromise`,
    /// `affiliation-changed`, `superseded`, `cessation-of-operation`, `certificate-hold`).
    #[arg(long, value_name = "REASON", default_value = "key-compromise")]
    pub reason: String,
    /// CRL validity window in days (`1..=360`, default 30).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..=360)
    )]
    pub validity_days: u64,
    /// Read the passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin crl export`.
#[derive(Debug, Clone, Args)]
pub struct CrlExportArgs {
    /// Optional output file path for raw protobuf bytes (omitting prints hex to stdout).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// `admin quic-ca`: offline Multi-Root / Intermediate CA initialization, CSR generation, and issuance.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Subcommand)]
pub enum QuicCaCommand {
    /// Generate a new Owner Root CA key (`0600`, optionally Argon2id `hpkseal`-sealed) and Root CA cert.
    Init(QuicCaInitArgs),
    /// Mint a 3-tier Intermediate Issuing CA (`pathLen=0`, optional critical mesh `NameConstraints`).
    InitIntermediate(QuicCaInitIntermediateArgs),
    /// Generate a signed PKCS#10 CSR from `<state_dir>` without exposing private keys.
    Csr(QuicCaCsrArgs),
    /// Export a node's deterministic `ML-DSA` SPKI DER from its `<state_dir>` without copying its secret.
    ExportSpki(QuicCaExportArgs),
    /// Sign a participant X.509 v3 certificate or `[leaf, intermediate]` chain from a CSR or SPKI.
    Issue(QuicCaIssueArgs),
    /// Sign an RFC 5280 X.509 v2 CRL revoking participant leaves or Intermediate CAs.
    Crl(QuicCaCrlArgs),
    /// Show or export Hopak's compiled-in official Root CA trust anchors (`G1`, `G2`, `E1`).
    Roots(QuicCaRootsArgs),
    /// Guided one-command 3-tier PKI bootstrap (`RootCa` -> `IssuingCa` + `NameConstraints` + CRL +
    /// optional leaf).
    Bootstrap(QuicCaBootstrapArgs),
}

/// `admin quic-ca init`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaInitArgs {
    /// Output path for the Root CA private key or seed (`0600`; Argon2id-sealed when
    /// `--passphrase-file` is set).
    #[arg(long, value_name = "PATH")]
    pub ca_seed: PathBuf,
    /// Output path for the self-signed Owner Root CA certificate (DER, or PEM with `--pem`).
    #[arg(long, value_name = "PATH")]
    pub ca_cert: PathBuf,
    /// Optional passphrase file sealing `--ca-seed` with Argon2id (`hpkseal`).
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Optional Root CA Common Name (defaults to `hopak-mesh-root-ca`).
    #[arg(long, value_name = "CN")]
    pub cn: Option<String>,
    /// Write PEM (`-----BEGIN CERTIFICATE-----`) instead of raw DER.
    #[arg(long)]
    pub pem: bool,
    /// Post-quantum signature algorithm (`mldsa87` default CNSA 2.0, or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin quic-ca init-intermediate`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaInitIntermediateArgs {
    /// Path to the offline Root CA private key or seed.
    #[arg(long, value_name = "PATH")]
    pub root_key: PathBuf,
    /// Path to the offline Root CA certificate (PEM or DER).
    #[arg(long, value_name = "PATH")]
    pub root_cert: PathBuf,
    /// Optional passphrase file decrypting `--root-key` (`hpkseal`).
    #[arg(long, value_name = "PATH")]
    pub root_passphrase_file: Option<PathBuf>,
    /// Output path for the new Intermediate CA private key (`0600`).
    #[arg(long, value_name = "PATH")]
    pub out_key: PathBuf,
    /// Optional passphrase file sealing `--out-key` with Argon2id (`hpkseal`).
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Output path for the signed Intermediate CA certificate (PEM with `--pem`, otherwise DER).
    #[arg(long, value_name = "PATH")]
    pub out_cert: PathBuf,
    /// Intermediate CA Common Name.
    #[arg(long, value_name = "CN", default_value = "Hopak Mesh Issuing CA")]
    pub cn: String,
    /// Optional 64-hex `MeshId` adding critical `NameConstraints` (`Option C` Delegated Mesh Sub-CA).
    #[arg(long, value_name = "HEX64")]
    pub mesh_id: Option<String>,
    /// Optional IPv4/IPv6 CIDR subtree (`100.80.7.0/24`, `fd5e:1c2b:3a49::/48`) permitted under `--mesh-id`.
    #[arg(long = "subnet", value_name = "CIDR")]
    pub subnets: Vec<String>,
    /// Intermediate CA lifetime in days (`1..=3650`, default 1095 = 3 years).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 1095,
        value_parser = clap::value_parser!(u64).range(1..=3650)
    )]
    pub lifetime_days: u64,
    /// Write PEM (`-----BEGIN CERTIFICATE-----`) instead of raw DER.
    #[arg(long)]
    pub pem: bool,
    /// Post-quantum signature algorithm (`mldsa87` default CNSA 2.0, or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin quic-ca csr`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaCsrArgs {
    /// Node state directory holding `mesh.key` and `quic.seed` (`/var/lib/hopak`).
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak")]
    pub state_dir: PathBuf,
    /// Output path for the signed PKCS#10 CSR (PEM by default, or DER with `--der`).
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Optional 64-hex `MeshId` requesting mesh-scoped SANs for a Name-Constrained Mesh Sub-CA.
    #[arg(long, value_name = "HEX64")]
    pub mesh_id: Option<String>,
    /// Write raw DER instead of PEM (`-----BEGIN CERTIFICATE REQUEST-----`).
    #[arg(long)]
    pub der: bool,
    /// Post-quantum signature algorithm (`mldsa87` or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin quic-ca export-spki`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaExportArgs {
    /// Node state directory holding `mesh.key` (`/var/lib/hopak`).
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak")]
    pub state_dir: PathBuf,
    /// Output path for the DER-encoded `SubjectPublicKeyInfo`.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Post-quantum signature algorithm (`mldsa87` or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin quic-ca issue`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaIssueArgs {
    /// Path to the Tier-1 Issuing CA private key (or legacy 32-byte seed when `--ca-cert` is omitted).
    #[arg(long, value_name = "PATH")]
    pub ca_seed: PathBuf,
    /// Tier-1 Issuing CA certificate (`cA=true, pathLen=0`; required for 3-tier issuance—Root CAs are
    /// rejected).
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,
    /// Optional passphrase file decrypting `--ca-seed` (`hpkseal`).
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Optional signed PKCS#10 CSR file generated by `admin quic-ca csr` (Proof-of-Possession verified).
    #[arg(long, value_name = "PATH")]
    pub csr: Option<PathBuf>,
    /// Optional local node state directory holding `mesh.key` (alternative to `--csr` or `--spki`).
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Optional exported participant `SubjectPublicKeyInfo` DER (paired with `--peer-key`).
    #[arg(long, value_name = "PATH")]
    pub spki: Option<PathBuf>,
    /// Optional participant WireGuard public key (base64, paired with `--spki` or checked with `--csr`).
    #[arg(long, value_name = "PUB")]
    pub peer_key: Option<WgPublicKey>,
    /// Optional 64-hex `MeshId` embedding `<peer>.<mesh>.mesh.hopak.internal` DNS SAN and
    /// `urn:hopak:mesh:<HEX64>`.
    #[arg(long, value_name = "HEX64")]
    pub mesh_id: Option<String>,
    /// Optional operational role authorized in the Tier-2 leaf certificate (`hub`, `spoke`, `gateway`,
    /// `exit`, `relay`, `authority`, `admin`, or `server`); repeat for several.
    #[arg(long = "role", value_name = "ROLE")]
    pub roles: Vec<CertRole>,
    /// Optional policy tag authorized in the Tier-2 leaf certificate (`urn:hopak:tag:<tag>`); repeat
    /// for several.
    #[arg(long = "tag", value_name = "TAG")]
    pub tags: Vec<String>,
    /// Optional verified Hardware Root of Trust (`tpm2`, `secure-enclave`, `strongbox`, `android-tee`,
    /// `hsm`, or `software`) embedded for SPV (paired with `--os`).
    #[arg(long, value_name = "ROT")]
    pub rot: Option<HardwareRot>,
    /// Optional OS posture (`<family>:<major.minor.patch>[:<detail>]`, e.g. `linux:6.12.4`,
    /// `ios:18.2.0`) embedded for SPV (paired with `--rot`).
    #[arg(long, value_name = "OS")]
    pub os: Option<OsPosture>,
    /// Optional monotonic SPV/permission rotation epoch (`>= 1`, defaults to `1` when `--rot` and
    /// `--os` are set).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    pub epoch: Option<u64>,
    /// Output path for the signed participant certificate (or full PEM chain with `--pem-chain`).
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Write PEM bundle `[leaf, ca_cert]` instead of single raw DER.
    #[arg(long)]
    pub pem_chain: bool,
    /// Certificate lifetime in days (`1..=360`, default 90).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 90,
        value_parser = clap::value_parser!(u64).range(1..=360)
    )]
    pub lifetime_days: u64,
    /// Post-quantum signature algorithm (`mldsa87` or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin quic-ca crl`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaCrlArgs {
    /// Path to the Issuing CA or Root CA private key/seed.
    #[arg(long, value_name = "PATH")]
    pub ca_seed: PathBuf,
    /// Optional Issuing CA or Root CA certificate (PEM or DER, used with sealed/intermediate CAs).
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,
    /// Optional passphrase file decrypting `--ca-seed` (`hpkseal`).
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Output path for the signed RFC 5280 X.509 v2 CRL (DER by default, or PEM with `--pem`).
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Monotonically increasing RFC 5280 `cRLNumber` (`>= 1`).
    #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..))]
    pub crl_number: u64,
    /// CRL `nextUpdate` validity span in days (`1..=360`, default 30).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..=360)
    )]
    pub validity_days: u64,
    /// Path to a DER/PEM participant or Intermediate CA certificate to revoke (repeatable).
    #[arg(long = "revoke-cert", value_name = "PATH")]
    pub revoke_certs: Vec<PathBuf>,
    /// Hexadecimal certificate serial number (1..=20 positive bytes) to revoke (repeatable).
    #[arg(long = "revoke-serial", value_name = "HEX")]
    pub revoke_serials: Vec<String>,
    /// Optional RFC 5280 `CRLReason` (`key-compromise`, `ca-compromise`, `superseded`, etc.).
    #[arg(long, value_name = "REASON")]
    pub reason: Option<String>,
    /// Write PEM (`-----BEGIN X509 CRL-----`) instead of raw DER.
    #[arg(long)]
    pub pem: bool,
    /// Post-quantum signature algorithm (`mldsa87` or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin quic-ca roots`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaRootsArgs {
    /// Optional directory where each compiled-in official Root CA PEM file will be written.
    #[arg(long, value_name = "DIR")]
    pub export_dir: Option<PathBuf>,
    /// Print compiled-in Root CA metadata as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `admin quic-ca bootstrap`.
#[cfg(feature = "backend-quinn")]
#[derive(Debug, Clone, Args)]
pub struct QuicCaBootstrapArgs {
    /// 64-hex `MeshId` scoping the Tier-1 Issuing CA's critical `NameConstraints`.
    #[arg(long, value_name = "HEX64")]
    pub mesh_id: String,
    /// Output directory where `root-ca.{crt,key}`, `issuing-ca.{crt,key,crl}`, and optional leaf
    /// artifacts are written.
    #[arg(long, value_name = "DIR")]
    pub out_dir: PathBuf,
    /// Optional node label included in Common Names and next-step instructions.
    #[arg(long, value_name = "NAME")]
    pub node_name: Option<String>,
    /// Optional local node `<state_dir>` (e.g. `/var/lib/hopak`) whose `quic.key`-derived SPKI
    /// and WireGuard public key will be signed into `leaf.crt` and `chain.pem` (`[leaf, issuing_ca]`).
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Optional PKCS#10 CSR produced by `hopak admin quic-ca csr` for the first Tier-2 leaf.
    #[arg(long, value_name = "PATH")]
    pub csr: Option<PathBuf>,
    /// Optional raw SPKI DER exported by `hopak admin quic-ca export-spki` (requires `--peer-key`).
    #[arg(long, value_name = "PATH")]
    pub spki: Option<PathBuf>,
    /// Peer WireGuard public key (base64): required with `--spki`, or optionally checked against
    /// `--state-dir` / `--csr`.
    #[arg(long, value_name = "B64")]
    pub peer_key: Option<WgPublicKey>,
    /// Optional operational role stamped on the bootstrapped Tier-2 leaf (`hub`, `spoke`, `gateway`,
    /// `exit`, `relay`, `authority`, `admin`, or `server`); repeat for several.
    #[arg(long = "role", value_name = "ROLE")]
    pub roles: Vec<CertRole>,
    /// Optional IPv4/IPv6 CIDR subtree permitted under the Issuing CA's critical `NameConstraints`.
    #[arg(long = "subnet", value_name = "CIDR")]
    pub subnets: Vec<String>,
    /// Optional passphrase file sealing `root-ca.key` and `issuing-ca.key` in `hpkseal` v2.
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Post-quantum signature algorithm (`mldsa87` default CNSA 2.0, or `mldsa65`).
    #[arg(long, value_name = "SIG", default_value_t = PqSig::MlDsa87)]
    pub sig: PqSig,
}

/// `admin init`.
#[derive(Debug, Clone, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap CLI flags for independent init custody overrides"
)]
pub struct InitArgs {
    /// The hub's name in the mesh.
    #[arg(long, value_name = "NAME")]
    pub name: String,
    /// Where devices reach the hub from outside: a DNS name or public IP address, `host[:port]`; the port
    /// is that of hpk-gw0 (51820) unless given.
    #[arg(long, value_name = "HOST[:PORT]")]
    pub endpoint: String,
    /// Force software post-quantum (`HybridEd25519MlDsa87`, `hpkseal` v2) instead of auto-detecting TPM 2.0.
    #[arg(long)]
    pub software: bool,
    /// Require an interactive 8+ character TPM 2.0 owner PIN in addition to PCR `[0, 2, 7]` (by default
    /// TPM 2.0 initialization uses PIN-less PCR-only unlock).
    #[arg(long)]
    pub tpm_pin: bool,
    /// Generate a legacy `Ed25519` authority key instead of post-quantum hybrid (for compatibility/tests).
    #[arg(long, hide = true)]
    pub legacy_ed25519: bool,
    /// Use an in-process mock TPM 2.0 state in `<admin-dir>/mock-tpm.srk`. For tests only.
    #[arg(long, hide = true)]
    pub mock_tpm_state: bool,
    /// Read the passphrase or TPM PIN from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// The options every signing command shares.
#[derive(Debug, Clone, Args)]
pub struct SignArgs {
    /// Sign even if another mesh member has not reported its current roster version yet or announced a newer
    /// version. On an interactive terminal, hopak names silent members and asks for confirmation instead.
    #[arg(long)]
    pub force: bool,
    /// Read the passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin invite` (DESIGN.md sections 3.3 and 3.4).
#[derive(Debug, Clone, Args)]
pub struct InviteArgs {
    /// The new node's name in the mesh.
    pub name: String,
    /// A tag the new node's member entry carries; repeat for several.
    #[arg(long = "tag", value_name = "TAG")]
    pub tags: Vec<String>,
    /// A role the new node's member entry carries (`coordinator`, `relay`, `gateway`, `witness`, `exit`, or
    /// `edge`); repeat for several.
    #[arg(long = "role", value_name = "ROLE")]
    pub roles: Vec<RoleName>,
    /// How long the token can be redeemed: minutes (`15m`) or hours (`2h`), at most a day.
    #[arg(long, value_name = "DURATION", default_value = "15m")]
    pub expires: InviteExpiry,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin confirm` (DESIGN.md section 3.4).
#[derive(Debug, Clone, Args)]
pub struct ConfirmArgs {
    /// The name of the invite.
    pub name: String,
    /// The enrolment fingerprint `hopak join` printed, with or without its spaces, in any case: confirm
    /// without asking if the redemption shows it, refuse if not.
    #[arg(long, value_name = "FINGERPRINT")]
    pub fingerprint: Option<String>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `join` (DESIGN.md section 3.4). The token is read from `--token-file`, from standard input when that is
/// no terminal, or from a prompt without echo; never from the argument list, where the sudo log and `/proc`
/// would show it.
#[derive(Debug, Clone, Args)]
#[command(after_help = JOIN_TIPS)]
pub struct JoinArgs {
    /// Read the token from this file; one line end at its end is ignored.
    #[arg(long, value_name = "FILE")]
    pub token_file: Option<PathBuf>,
    /// Return once the agent has started the enrolment, without waiting for the confirmation.
    #[arg(long)]
    pub no_wait: bool,
}

/// One role by its name, for `--role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleName(pub Roles);

impl FromStr for RoleName {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let role = match text {
            "coordinator" => Roles::COORDINATOR,
            "relay" => Roles::RELAY,
            "gateway" => Roles::GATEWAY,
            "witness" => Roles::WITNESS,
            "exit" => Roles::EXIT,
            "edge" => Roles::EDGE,
            _ => {
                return Err(format!(
                    "{text:?} is no role: coordinator, relay, gateway, witness, exit or edge"
                ));
            }
        };
        Ok(Self(role))
    }
}

/// How long an invite can be redeemed, counted from the moment its roster is signed (DESIGN.md section
/// 3.3): 15 minutes unless the owner says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InviteExpiry(u64);

impl InviteExpiry {
    /// The shortest: a minute.
    pub const MIN_S: u64 = 60;
    /// The longest: a day, as long as the coordinator keeps an unconfirmed redemption (section 3.4).
    pub const MAX_S: u64 = DAY;

    /// The duration in seconds.
    pub const fn secs(self) -> u64 {
        self.0
    }
}

impl FromStr for InviteExpiry {
    type Err = String;

    /// A whole number of minutes (`15m`) or hours (`2h`), from a minute to a day.
    fn from_str(text: &str) -> Result<Self, String> {
        let refused = || format!("{text:?} is no duration: write minutes as 15m or hours as 2h");
        let (number, unit) = text
            .split_at_checked(text.len().saturating_sub(1))
            .ok_or_else(refused)?;
        let unit_s = match unit {
            "m" => 60,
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
            .filter(|secs| (Self::MIN_S..=Self::MAX_S).contains(secs))
            .ok_or_else(|| format!("{text:?} is outside a minute to a day"))?;
        Ok(Self(secs))
    }
}

/// `admin node` (DESIGN.md section 4.6).
#[derive(Debug, Subcommand)]
pub enum NodeCommand {
    /// Change a member's entry: roles, tags, static endpoints, or a gateway's device address. Only what is
    /// given changes; nothing is signed when it holds those values already.
    Set(NodeSetArgs),
}

/// `admin node set`: each option changes one field of the member's entry, and at least one is given
/// (DESIGN.md section 4.6).
#[derive(Debug, Clone, Args)]
#[command(group(ArgGroup::new("change").required(true).multiple(true)))]
pub struct NodeSetArgs {
    /// The member's name.
    pub name: String,
    /// Where the gateway's devices reach it from outside: `host[:port]`, by default on the port of its
    /// hpk-gw0. The host is a DNS name, an IPv4 address or an IPv6 address, in brackets when a port follows.
    /// Devices added from now on get it; devices added before keep the address they were given.
    #[arg(
        long = "device-endpoint",
        alias = "spoke-endpoint",
        value_name = "HOST[:PORT]",
        group = "change"
    )]
    pub spoke_endpoint: Option<String>,
    /// Add a role to the member (`coordinator`, `relay`, `gateway`, `witness`, `exit`, or `edge`); repeat for
    /// several.
    #[arg(long = "add-role", value_name = "ROLE", group = "change")]
    pub add_roles: Vec<RoleName>,
    /// Remove a role from the member (`coordinator`, `relay`, `gateway`, `witness`, `exit`, or `edge`);
    /// repeat for several.
    #[arg(long = "rm-role", value_name = "ROLE", group = "change")]
    pub rm_roles: Vec<RoleName>,
    /// Add a policy tag to the member; repeat for several.
    #[arg(long = "add-tag", value_name = "TAG", group = "change")]
    pub add_tags: Vec<String>,
    /// Remove a policy tag from the member; repeat for several.
    #[arg(long = "rm-tag", value_name = "TAG", group = "change")]
    pub rm_tags: Vec<String>,
    /// Replace the member's static endpoints (`host[:port]`, default port 51821); repeat for up to 8.
    #[arg(
        long = "static-endpoint",
        value_name = "HOST[:PORT]",
        group = "change",
        conflicts_with = "clear_static_endpoints"
    )]
    pub static_endpoints: Vec<String>,
    /// Clear all static endpoints from the member's entry.
    #[arg(
        long = "clear-static-endpoints",
        group = "change",
        conflicts_with = "static_endpoints"
    )]
    pub clear_static_endpoints: bool,
    /// Authorize Hopak exit nodes for this member in failover priority order; repeat for multiple exits.
    #[arg(
        long = "allow-exit",
        value_name = "MEMBER",
        group = "change",
        conflicts_with = "clear_allowed_exits"
    )]
    pub allow_exits: Vec<String>,
    /// Clear all authorized Hopak exit nodes from the member's entry.
    #[arg(
        long = "clear-allowed-exits",
        group = "change",
        conflicts_with = "allow_exits"
    )]
    pub clear_allowed_exits: bool,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin device` (`admin spoke`): the stock app spokes of DESIGN.md section 9, called devices where a
/// user reads them (decision-log row 136).
#[derive(Debug, Subcommand)]
pub enum SpokeCommand {
    /// Add a phone, tablet or laptop: its keys are made here, and its configuration is shown once, as a QR
    /// code to scan in the WireGuard app.
    #[command(after_help = DEVICE_ADD_TIPS)]
    Add(SpokeAddArgs),
    /// Let a device connect for longer. It keeps its keys, so nothing changes on the device.
    Renew(SpokeRenewArgs),
    /// Remove a device for good: it can't connect any more, and its node id is never issued again.
    Rm(SpokeRmArgs),
    /// List the devices and when they expire.
    Ls,
    /// Let a device reach the internet through its hub, IPv4 only (`on --dns ADDRESS`), or stop it (`off`).
    /// No new QR code: this prints the two lines to change in the device's WireGuard app.
    Exit(SpokeExitArgs),
}

/// `admin device add`.
#[derive(Debug, Clone, Args)]
pub struct SpokeAddArgs {
    /// A name for the device, such as `my-phone`.
    pub name: String,
    /// The device's public key, if the app made the key pair; without it the pair is made here, and its
    /// private half is shown once, in the configuration.
    #[arg(long, value_name = "KEY")]
    pub pubkey: Option<WgPublicKey>,
    /// How long the device may connect: a number of days (`180d`) or hours (`12h`), or `never`.
    #[arg(long, value_name = "DURATION", default_value = "180d")]
    pub expires: Expiry,
    /// This hub's LAN address, for a second configuration to use at home when the router cannot reach its
    /// own public address from inside (no hairpin): `address[:port]`.
    #[arg(long, value_name = "ADDR")]
    pub lan_endpoint: Option<String>,
    /// Let the device reach the internet through this hub too, IPv4 only: its configuration then sends
    /// all its traffic into the tunnel. Needs --dns.
    #[arg(long, requires = "dns")]
    pub exit: bool,
    /// With --exit: an IPv4 DNS resolver the hub forwards to (e.g. `--dns 198.51.100.53`), not a private LAN
    /// address, which the exit blocks. Repeat for up to 4.
    #[arg(long = "dns", value_name = "ADDRESS", value_parser = resolver, requires = "exit")]
    pub dns: Vec<Ipv4Addr>,
    /// The member the device connects through, when that is not this computer: a gateway on which
    /// `hopak device prepare` made the device's keys. Comes with --pubkey and --psk-commit, which that
    /// command printed.
    #[arg(long, value_name = "MEMBER")]
    pub gateway: Option<String>,
    /// The commitment `hopak device prepare` printed on the device's gateway: 64 hex digits. The preshared
    /// key itself stays there.
    #[arg(long, value_name = "HEX", value_parser = psk_commit)]
    pub psk_commit: Option<PskCommit>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// One `--psk-commit`: the 64 hex digits of a commitment, in either case (DESIGN.md section 13.1).
fn psk_commit(text: &str) -> Result<PskCommit, String> {
    hopakd::text::parse_hex(text)
        .and_then(|bytes| PskCommit::try_from(bytes.as_slice()).ok())
        .ok_or_else(|| format!("{text:?} is no commitment: 64 hex digits, as hopak device prepare prints it"))
}

/// `admin device exit` (DESIGN.md section 9.1, decision-log row 138): the grant of one device, and nothing
/// else in the roster.
#[derive(Debug, Clone, Args)]
pub struct SpokeExitArgs {
    /// The device's name.
    pub name: String,
    /// `on` lets the device reach the internet through its hub; `off` ends that.
    #[arg(value_enum)]
    pub state: ExitState,
    /// With `on`: a resolver the device asks for names, an IPv4 address the hub forwards to, such as a
    /// public DNS service's. Repeat for up to 4. `off` takes none.
    #[arg(
        long = "dns",
        value_name = "ADDRESS",
        value_parser = resolver,
        required_if_eq("state", "on")
    )]
    pub dns: Vec<Ipv4Addr>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// Whether a device may reach the internet through its hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExitState {
    /// It may: everything it sends goes through the hub.
    On,
    /// It reaches the mesh alone.
    Off,
}

/// One `--dns` address: an IPv4 address, since the internet exit carries IPv4 alone (DESIGN.md section
/// 9.1). Whether the exit forwards to it is checked with the others, before the passphrase is asked for.
fn resolver(text: &str) -> Result<Ipv4Addr, String> {
    if let Ok(address) = text.parse::<Ipv4Addr>() {
        return Ok(address);
    }
    if text.parse::<Ipv6Addr>().is_ok() {
        return Err(format!(
            "{text} is an IPv6 address: the internet exit carries IPv4 alone, so the resolver needs an IPv4 \
             address"
        ));
    }
    Err(format!("{text:?} is no IPv4 address"))
}

/// `admin device renew`.
#[derive(Debug, Clone, Args)]
pub struct SpokeRenewArgs {
    /// The device's name.
    pub name: String,
    /// The new expiry, from now.
    #[arg(long, value_name = "DURATION", default_value = "180d")]
    pub expires: Expiry,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin device rm`.
#[derive(Debug, Clone, Args)]
pub struct SpokeRmArgs {
    /// The device's name.
    pub name: String,
    /// Automatically prune direct references to this device from the roster's policy text before signing.
    #[arg(long)]
    pub prune_policy: bool,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin revoke`.
#[derive(Debug, Clone, Args)]
pub struct RevokeArgs {
    /// The names of the members, devices and invites to remove.
    #[arg(required = true)]
    pub names: Vec<String>,
    /// Automatically prune direct references to the revoked names from the roster's policy text before
    /// signing.
    #[arg(long)]
    pub prune_policy: bool,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin policy` (DESIGN.md sections 4.6 and 8.2). Each command verifies the roster in force under the
/// authority key. `check` and `plan` sign nothing and hand nothing on: they use the public key kept beside
/// the sealed key and ask for no passphrase, but once in an admin directory that keeps none yet; `apply`
/// unseals the key to sign.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Run the `[[test]]` cases of a policy text, or of the roster in force, against the current roster.
    /// Exit status 1 when an entry fails or the text cannot be used.
    Check(PolicyCheckArgs),
    /// Show what a policy text changes: the reachability difference against the roster in force, the result
    /// of its tests, and the plan hash that `apply` must be given.
    Plan(PolicyPlanArgs),
    /// Sign the roster in force with a new policy text and nothing else changed, if the plan hash still
    /// matches and every test of the text holds.
    Apply(PolicyApplyArgs),
}

/// `admin policy check`.
#[derive(Debug, Clone, Args)]
pub struct PolicyCheckArgs {
    /// The policy text to check, against the roster in force; without it, the roster's own policy.
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Read the passphrase from this file instead of the terminal, when it is asked for: once, in an admin
    /// directory that keeps no public key yet. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin policy plan`.
#[derive(Debug, Clone, Args)]
pub struct PolicyPlanArgs {
    /// The new policy text.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Read the passphrase from this file instead of the terminal, when it is asked for: once, in an admin
    /// directory that keeps no public key yet. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin policy apply`.
#[derive(Debug, Clone, Args)]
pub struct PolicyApplyArgs {
    /// The new policy text, as `plan` read it.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// The plan hash that `hopak admin policy plan FILE` printed: nothing is signed unless the roster in
    /// force and the text still give it.
    #[arg(long, value_name = "HASH")]
    pub plan: PlanHash,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin authority` (DESIGN.md sections 3.6, 4.6, 13.1 and row 171): manage authority signing keys,
/// passphrase sealing (`hpkseal` v2), TPM 2.0 custody, Shamir $k$-of-$n$ recovery, and PQC migration.
#[derive(Debug, Clone, Subcommand)]
pub enum AuthorityCommand {
    /// Add an authority key to the roster (with `--offline`, generates a new rank-0 offline root key).
    Add(AuthorityAddArgs),
    /// Remove an authority key from the roster by its public key or 16-hex key id.
    Rm(AuthorityRmArgs),
    /// List the authorities in the current roster, in rank order.
    Ls(AuthorityLsArgs),
    /// Rotate the passphrase protecting `authority.key` and upgrade it to `hpkseal` v2.
    Passwd(AuthorityPasswdArgs),
    /// Provision a non-exportable `HybridP256MlDsa87` authority key inside TPM 2.0 (`authority.tpm`).
    InitTpm(AuthorityInitTpmArgs),
    /// Split an offline/software authority key into $k$-of-$n$ `SHA-384`-committed Shamir shares.
    SplitRecovery(AuthoritySplitRecoveryArgs),
    /// Reconstruct and re-seal an authority key from $\ge k$ Shamir recovery shares.
    Recover(AuthorityRecoverArgs),
    /// Live-migrate the mesh Rank-0 authority key to post-quantum `HybridEd25519MlDsa87` or `MlDsa87`.
    MigratePq(AuthorityMigratePqArgs),
}

/// Identifies an authority key in `admin authority rm`, by full public key or by key id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthoritySelector {
    /// Full signature public key (`<Alg>:<HEX>`).
    PublicKey(SigPublicKey),
    /// Key id (16 hex digits, as printed by `admin authority ls`).
    KeyId(KeyId),
}

impl AuthoritySelector {
    /// Whether `key` matches this selector.
    pub fn matches(&self, key: &SigPublicKey) -> bool {
        match self {
            Self::PublicKey(wanted) => key == wanted,
            Self::KeyId(wanted) => key.key_id() == *wanted,
        }
    }
}

/// Parses a signature public key written as `<Alg>:<HEX>` (any supported classical, PQC, or hybrid
/// algorithm) and verifies canonical cryptographic key validity.
pub fn parse_sig_public_key(text: &str) -> Result<SigPublicKey, String> {
    let trimmed = text.trim();
    let key = trimmed
        .parse::<SigPublicKey>()
        .map_err(|err| format!("{text:?} is no authority public key: {err}"))?;
    hopak_trust::check_signature_key(&key)
        .map_err(|error| format!("invalid authority public key: {error}"))?;
    Ok(key)
}

/// Parses an authority key selector: either `<Alg>:<HEX>` or a 16-hex-digit key id.
pub fn parse_authority_selector(text: &str) -> Result<AuthoritySelector, String> {
    let trimmed = text.trim();
    if trimmed.contains(':') {
        return parse_sig_public_key(trimmed).map(AuthoritySelector::PublicKey);
    }
    let bytes = hopakd::text::parse_hex(trimmed)
        .and_then(|bytes| KeyId::try_from(bytes.as_slice()).ok())
        .ok_or_else(|| {
            format!("{text:?} is neither an authority key (<Alg>:<HEX>) nor a key id (16 hex digits)")
        })?;
    Ok(AuthoritySelector::KeyId(bytes))
}

/// `admin authority add` (DESIGN.md section 3.6).
#[derive(Debug, Clone, Args)]
#[command(group(ArgGroup::new("source").required(true).multiple(false)))]
pub struct AuthorityAddArgs {
    /// Generate a new offline root authority key, print it once for paper storage, and place it first in
    /// rank (demoting the current working key to second).
    #[arg(long, group = "source")]
    pub offline: bool,
    /// Add an existing authority public key (`Ed25519:<64 hex>`) to the roster.
    #[arg(long, value_name = "KEY", value_parser = parse_sig_public_key, group = "source")]
    pub key: Option<SigPublicKey>,
    /// With `--key`: place the new key first in rank (rank 0) instead of appending it at the end.
    #[arg(long, requires = "key")]
    pub first: bool,
    /// With `--offline`: also write the new offline key sealed under its own passphrase to this path (0600).
    #[arg(long, value_name = "FILE", requires = "offline")]
    pub out: Option<PathBuf>,
    /// Read the passphrase for sealing `--out` from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true, requires = "out")]
    pub export_passphrase_file: Option<PathBuf>,
    /// Sign with a sealed authority key file other than `<admin-dir>/authority.key`.
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin authority rm` (DESIGN.md section 4.6).
#[derive(Debug, Clone, Args)]
pub struct AuthorityRmArgs {
    /// The authority public key (`Ed25519:<64 hex>`) or 16-hex key id to remove.
    #[arg(value_name = "KEY", value_parser = parse_authority_selector)]
    pub key: AuthoritySelector,
    /// Sign with a sealed authority key file other than `<admin-dir>/authority.key` (e.g., an exported
    /// offline root key).
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// The signing options.
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin authority ls`.
#[derive(Debug, Clone, Args)]
pub struct AuthorityLsArgs {
    /// Print the authority list as JSON.
    #[arg(long)]
    pub json: bool,
    /// Read the passphrase from this file if `authority.pub` is absent. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin authority passwd`: rotate `authority.key` passphrase and upgrade to `hpkseal` v2.
#[derive(Debug, Clone, Args)]
pub struct AuthorityPasswdArgs {
    /// Optional explicit authority key file path (defaults to `<admin-dir>/authority.key`).
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// Read the current passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub old_passphrase_file: Option<PathBuf>,
    /// Read the new passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub new_passphrase_file: Option<PathBuf>,
}

/// `admin authority init-tpm`: provision a `HybridP256MlDsa87` TPM 2.0 authority bundle.
#[derive(Debug, Clone, Args)]
pub struct AuthorityInitTpmArgs {
    /// Optional output path for the TPM authority bundle (defaults to `<admin-dir>/authority.tpm`).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Replace an existing TPM authority bundle at `--out` / `authority.tpm`.
    #[arg(long)]
    pub force: bool,
    /// Require an interactive 8+ character TPM 2.0 owner PIN in addition to PCR `[0, 2, 7]` (default is
    /// PIN-less PCR-only unlock).
    #[arg(long)]
    pub pin: bool,
    /// Use an in-process mock TPM 2.0 state in `<admin-dir>/mock-tpm.srk`. For tests only.
    #[arg(long, hide = true)]
    pub mock_tpm_state: bool,
    /// Read the TPM owner PIN from this file instead of the terminal (implies `--pin`). For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin authority split-recovery`: split a software authority key into Shamir $k$-of-$n$ shares.
#[derive(Debug, Clone, Args)]
pub struct AuthoritySplitRecoveryArgs {
    /// Minimum number of shares $k$ (`2..=16`) required to reconstruct the authority key.
    #[arg(
        long,
        value_name = "K",
        default_value_t = 3,
        value_parser = clap::value_parser!(u8).range(2..=16)
    )]
    pub threshold: u8,
    /// Total number of shares $n$ (`2..=16`) to generate.
    #[arg(
        long,
        value_name = "N",
        default_value_t = 5,
        value_parser = clap::value_parser!(u8).range(2..=16)
    )]
    pub shares: u8,
    /// Output directory where `share-<i>-of-<n>.txt` files (`0600`) will be written.
    #[arg(long, value_name = "DIR")]
    pub out_dir: PathBuf,
    /// Optional explicit software authority key file (defaults to `<admin-dir>/authority.key`).
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// Overwrite existing share files in `--out-dir`.
    #[arg(long)]
    pub force: bool,
    /// Read the passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin authority recover`: reconstruct an authority key from $\ge k$ Shamir shares.
#[derive(Debug, Clone, Args)]
pub struct AuthorityRecoverArgs {
    /// Path to an armored `hpkshare1:...` share file; repeat for at least $k$ shares.
    #[arg(long = "share-file", value_name = "FILE", required = true)]
    pub share_files: Vec<PathBuf>,
    /// Destination path for the recovered `hpkseal` v2 authority key (defaults to `<admin-dir>/authority.key`).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Overwrite an existing destination key file.
    #[arg(long)]
    pub force: bool,
    /// Read the new passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub new_passphrase_file: Option<PathBuf>,
}

/// Post-quantum signature algorithm selectable for `admin authority migrate-pq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum AuthorityPqAlgArg {
    /// Composite `Ed25519 + ML-DSA-87` (`SigAlg::HybridEd25519MlDsa87`, recommended default).
    #[default]
    #[value(name = "hybrid", alias = "hybrid-ed25519-mldsa87")]
    HybridEd25519MlDsa87,
    /// Pure CNSA 2.0 `ML-DSA-87` (`SigAlg::MlDsa87`).
    #[value(name = "mldsa87")]
    MlDsa87,
}

/// `admin authority migrate-pq`: live-migrate the mesh Rank-0 authority key to post-quantum security.
#[derive(Debug, Clone, Args)]
pub struct AuthorityMigratePqArgs {
    /// Post-quantum signature algorithm (`hybrid` default = `Ed25519 + ML-DSA-87`, or `mldsa87`).
    #[arg(long, value_enum, default_value_t = AuthorityPqAlgArg::HybridEd25519MlDsa87)]
    pub alg: AuthorityPqAlgArg,
    /// Also sign a second roster immediately retiring the old classical `Ed25519` authority key.
    #[arg(long)]
    pub retire_old: bool,
    /// Read the new passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub new_passphrase_file: Option<PathBuf>,
    /// Common signing options (`--force`, `--passphrase-file`).
    #[command(flatten)]
    pub sign: SignArgs,
}

/// `admin signerd`: privilege-separated `AF_UNIX` authority signing daemon.
#[derive(Debug, Clone, Args)]
pub struct SignerdArgs {
    /// `AF_UNIX` socket path to bind (`0660`).
    #[arg(long, value_name = "PATH", default_value = "/run/hopak-signer/signer.sock")]
    pub socket: PathBuf,
    /// Idle timeout in minutes before an unlocked principal lease expires and wipes the signer.
    #[arg(
        long,
        value_name = "MINUTES",
        default_value_t = 15,
        value_parser = clap::value_parser!(u64).range(1..=60)
    )]
    pub idle_timeout_mins: u64,
}

/// Parses a positive non-zero count for `--limit`.
fn positive_usize(text: &str) -> Result<usize, String> {
    let value: usize = text
        .parse()
        .map_err(|_parse_err| format!("{text:?} is not a positive integer"))?;
    if value == 0 {
        return Err("limit must be at least 1".to_owned());
    }
    Ok(value)
}

/// `admin log` (DESIGN.md section 4.6).
#[derive(Debug, Clone, Args)]
pub struct LogArgs {
    /// Show at most the newest N roster entries.
    #[arg(long, value_name = "N", value_parser = positive_usize)]
    pub limit: Option<usize>,
    /// Print the roster log as JSON.
    #[arg(long)]
    pub json: bool,
    /// Also read roster history from a local agent cache file (e.g. `/var/lib/hopak/cache.bin`).
    #[arg(long, value_name = "FILE")]
    pub cache: Option<PathBuf>,
    /// Read the passphrase from this file if `authority.pub` is absent. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin backup` (DESIGN.md section 15.2): create or restore an encrypted backup archive.
#[derive(Debug, Clone, Subcommand)]
pub enum BackupCommand {
    /// Create a passphrase-sealed archive of authority metadata, `last-signed.roster`, and hub state files.
    Create(BackupCreateArgs),
    /// Verify and restore a sealed backup archive into the target state directories with mode 0600.
    Restore(BackupRestoreArgs),
}

/// `admin backup create`.
#[derive(Debug, Clone, Args)]
pub struct BackupCreateArgs {
    /// Output path for the encrypted backup archive (written atomically with mode 0600).
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Local agent state directory to include if present.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak")]
    pub agent_dir: PathBuf,
    /// Coordinator state directory to include if present.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-coord")]
    pub coord_dir: PathBuf,
    /// Read the backup archive passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
}

/// `admin backup restore`.
#[derive(Debug, Clone, Args)]
pub struct BackupRestoreArgs {
    /// Path to the encrypted backup archive created by `hopak admin backup create`.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Target agent state directory.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak")]
    pub agent_dir: PathBuf,
    /// Target coordinator state directory.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-coord")]
    pub coord_dir: PathBuf,
    /// Overwrite existing files in the target directories.
    #[arg(long)]
    pub force: bool,
    /// Decrypt and validate the archive without writing any files.
    #[arg(long)]
    pub verify_only: bool,
    /// Read the backup archive passphrase from this file instead of the terminal. For tests only.
    #[arg(long, value_name = "PATH", hide = true)]
    pub passphrase_file: Option<PathBuf>,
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

/// `hopak web`: router-style HTTPS web administration server and iOS mTLS admin certificates.
#[derive(Debug, Clone, Subcommand)]
pub enum WebCommand {
    /// Initialize the Hub Admin CA, server TLS certificate, and initial router login account.
    Init(WebInitArgs),
    /// Serve the HTTPS web interface and mTLS iOS admin API.
    Serve(WebServeArgs),
    /// Manage web login accounts (`add`, `passwd`, `rm`, `ls`).
    #[command(subcommand)]
    User(WebUserCommand),
    /// Issue, edit, list, and revoke iOS spoke admin mTLS certificates.
    #[command(subcommand)]
    Cert(WebCertCommand),
    /// Inspect the Hub Admin CA certificate and fingerprint.
    #[command(subcommand)]
    Ca(WebCaCommand),
    /// Inspect, refresh, or export the Hub Admin CA RFC 5280 X.509 v2 CRL.
    Crl(WebCrlArgs),
}

/// `hopak web init`.
#[derive(Debug, Clone, Args)]
pub struct WebInitArgs {
    /// Directory storing `web.db` (mode `0700`).
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Initial web administrator username.
    #[arg(long, value_name = "USER", default_value = "admin")]
    pub username: String,
    /// Permissions granted to the initial user (`full`, `operator`, `viewer`, or comma list).
    #[arg(long, value_name = "PERMS", default_value = "full")]
    pub perms: String,
    /// Additional IP addresses or DNS names included in the HTTPS server certificate SANs.
    #[arg(long = "san", value_name = "HOST_OR_IP")]
    pub sans: Vec<String>,
    /// Read the password from this file instead of the terminal (for automated setups/tests).
    #[arg(long, value_name = "PATH", hide = true)]
    pub password_file: Option<PathBuf>,
}

/// `hopak web serve`.
#[derive(Debug, Clone, Args)]
pub struct WebServeArgs {
    /// Directory storing `web.db` (mode `0700`).
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Agent state directory holding persistent `settings` and `edge.json` (defaults to `/var/lib/hopak`).
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak")]
    pub state_dir: PathBuf,
    /// Address and port to bind the HTTPS/mTLS server on (defaults to loopback `127.0.0.1:8443`).
    #[arg(long, value_name = "ADDR:PORT", default_value = "127.0.0.1:8443")]
    pub listen: SocketAddr,
    /// Also bind the node's Hopak mesh IPv4 address (on the same port) when discovered from `hopakd`.
    #[arg(long)]
    pub listen_mesh: bool,
    /// Explicitly allow binding an unspecified address (`0.0.0.0` / `::`) exposed on all interfaces.
    #[arg(long)]
    pub unsafe_expose_wan: bool,
    /// Explicit Hub Admin URL embedded into newly issued iOS admin bundles (`https://...`).
    #[arg(long, value_name = "URL")]
    pub hub_url: Option<String>,
    /// Additional IP addresses or DNS names included in the HTTPS server certificate SANs.
    #[arg(long = "san", value_name = "HOST_OR_IP")]
    pub sans: Vec<String>,
    /// Idle timeout in minutes before an unlocked authority key is automatically wiped from memory.
    #[arg(
        long,
        value_name = "MINUTES",
        default_value_t = 15,
        value_parser = clap::value_parser!(u64).range(1..=60)
    )]
    pub vault_timeout_mins: u64,
    /// Optional `AF_UNIX` socket of `hopak-signerd` so `hopak-web` delegates signing without ever
    /// loading `authority.key` into memory.
    #[arg(long, value_name = "PATH")]
    pub signer_socket: Option<PathBuf>,
    /// Optional public DNS domain(s) to provision via RFC 8555 `ACMEv2` (`TLS-ALPN-01` / `HTTP-01`).
    #[arg(long = "acme-domain", value_name = "FQDN")]
    pub acme_domains: Vec<String>,
    /// Optional ACME account contact email (`mailto:<email>`).
    #[arg(long, value_name = "EMAIL")]
    pub acme_email: Option<String>,
    /// `ACMEv2` directory URL (defaults to Let's Encrypt v2 production directory).
    #[arg(
        long,
        value_name = "URL",
        default_value = "https://acme-v02.api.letsencrypt.org/directory"
    )]
    pub acme_directory: String,
}

/// `hopak web user`.
#[derive(Debug, Clone, Subcommand)]
pub enum WebUserCommand {
    /// Create a new web login account.
    Add(WebUserAddArgs),
    /// Rotate a web user's password.
    Passwd(WebUserPasswdArgs),
    /// Delete a web login account.
    Rm(WebUserRmArgs),
    /// List configured web login accounts.
    Ls {
        /// Directory storing `web.db`.
        #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
        web_dir: PathBuf,
    },
}

/// `hopak web user add`.
#[derive(Debug, Clone, Args)]
pub struct WebUserAddArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Username to create.
    pub username: String,
    /// Permissions (`viewer`, `operator`, `full`, or comma list:
    /// `read,devices,invites,nodes,policy,defense,certs`).
    #[arg(long, value_name = "PERMS", default_value = "operator")]
    pub perms: String,
    /// Read password from this file instead of the terminal.
    #[arg(long, value_name = "PATH", hide = true)]
    pub password_file: Option<PathBuf>,
}

/// `hopak web user passwd`.
#[derive(Debug, Clone, Args)]
pub struct WebUserPasswdArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Username whose password is updated.
    pub username: String,
    /// Read new password from this file instead of the terminal.
    #[arg(long, value_name = "PATH", hide = true)]
    pub password_file: Option<PathBuf>,
}

/// `hopak web user rm`.
#[derive(Debug, Clone, Args)]
pub struct WebUserRmArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Username to delete.
    pub username: String,
}

/// `hopak web cert`.
#[derive(Debug, Clone, Subcommand)]
pub enum WebCertCommand {
    /// Create a private-key-free `hpkadm2.` CSR enrollment token (client generates P-521 key in Keychain).
    Invite(WebCertInviteArgs),
    /// Issue a scoped ECDSA P-521 mTLS client certificate and legacy `hpkadm1` iOS admin bundle.
    Issue(WebCertIssueArgs),
    /// Update an active client certificate's granted permissions live.
    Perms(WebCertPermsArgs),
    /// Immediately revoke an issued client certificate by ID or device name (and rebuild the CRL).
    Revoke(WebCertRevokeArgs),
    /// Rotate an issued client certificate (mints a fresh cert, revokes the old one, rebuilds the CRL).
    Rotate(WebCertRotateArgs),
    /// List issued client admin certificates and their permissions.
    Ls {
        /// Directory storing `web.db`.
        #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
        web_dir: PathBuf,
    },
}

/// `hopak web cert invite`.
#[derive(Debug, Clone, Args)]
pub struct WebCertInviteArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Human-readable label for the admin device (e.g. `owner-iphone`).
    pub name: String,
    /// Optional mesh spoke name this iOS device connects as.
    #[arg(long, value_name = "SPOKE")]
    pub spoke: Option<String>,
    /// Granted permissions (`full`, `operator`, `viewer`, or comma-separated list).
    #[arg(long, value_name = "PERMS", default_value = "full")]
    pub perms: String,
    /// Resulting client certificate validity in days (`1..=360`, default 90).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 90,
        value_parser = clap::value_parser!(u32).range(1..=360)
    )]
    pub days: u32,
    /// One-time enrollment invite TTL in minutes (`1..=1440`, default 15).
    #[arg(
        long,
        value_name = "MINUTES",
        default_value_t = 15,
        value_parser = clap::value_parser!(u64).range(1..=1440)
    )]
    pub ttl_mins: u64,
    /// Explicit Hub HTTPS URL embedded into the enrollment token (`https://...`).
    #[arg(long, value_name = "URL")]
    pub hub_url: Option<String>,
    /// Render a terminal QR code of the `hpkadm2.` enrollment token.
    #[arg(long)]
    pub qr: bool,
    /// Write the `hpkadm2.` token to this file (`0600`).
    #[arg(long, value_name = "PATH")]
    pub out_file: Option<PathBuf>,
}

/// `hopak web cert issue`.
#[derive(Debug, Clone, Args)]
pub struct WebCertIssueArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Human-readable label for the admin device (e.g. `owner-iphone`).
    pub name: String,
    /// Optional mesh spoke name this iOS device connects as.
    #[arg(long, value_name = "SPOKE")]
    pub spoke: Option<String>,
    /// Scoped permissions (`viewer`, `operator`, `full`, or comma list e.g. `read,devices,defense`).
    #[arg(long, value_name = "PERMS", default_value = "operator")]
    pub perms: String,
    /// Certificate validity in days (1 to 360; 90-day soft rotation, 360-day mandatory cap).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 90,
        value_parser = clap::value_parser!(u32).range(1..=360)
    )]
    pub days: u32,
    /// Hub HTTPS URL reachable by the iOS spoke (defaults to hub mesh IPv4 on port 8443).
    #[arg(long, value_name = "URL")]
    pub hub_url: Option<String>,
    /// Print the `hpkadm1` bundle as a terminal QR code for scanning in the iOS Hopak app.
    #[arg(long)]
    pub qr: bool,
    /// Optional output file path for the `hpkadm1` bundle (written with mode `0600`).
    #[arg(long = "out", value_name = "FILE")]
    pub out_file: Option<PathBuf>,
}

/// `hopak web cert perms`.
#[derive(Debug, Clone, Args)]
pub struct WebCertPermsArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Certificate ID (`adm-...`) or device name.
    pub id: String,
    /// Replacement permissions (`viewer`, `operator`, `full`, or comma list).
    #[arg(long, value_name = "PERMS")]
    pub perms: String,
}

/// `hopak web cert revoke`.
#[derive(Debug, Clone, Args)]
pub struct WebCertRevokeArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Certificate ID (`adm-...`) or device name to revoke immediately.
    pub id: String,
}

/// `hopak web cert rotate`.
#[derive(Debug, Clone, Args)]
pub struct WebCertRotateArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Certificate ID (`adm-...`) or device name to rotate.
    pub id: String,
    /// Replacement certificate validity in days (`1..=360`, default 90).
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 90,
        value_parser = clap::value_parser!(u32).range(1..=360)
    )]
    pub days: u32,
    /// Optional Hub HTTPS URL override.
    #[arg(long, value_name = "URL")]
    pub hub_url: Option<String>,
    /// Print the replacement `hpkadm1` bundle as a terminal QR code.
    #[arg(long)]
    pub qr: bool,
    /// Optional output file path for the replacement `hpkadm1` bundle (mode `0600`).
    #[arg(long = "out", value_name = "FILE")]
    pub out_file: Option<PathBuf>,
}

/// Output format for `hopak web crl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WebCrlFormat {
    /// RFC 5280 PEM (`-----BEGIN X509 CRL-----`).
    Pem,
    /// Raw RFC 5280 DER bytes.
    Der,
    /// JSON metadata plus PEM text.
    Json,
}

/// `hopak web crl`.
#[derive(Debug, Clone, Args)]
pub struct WebCrlArgs {
    /// Directory storing `web.db`.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
    pub web_dir: PathBuf,
    /// Output format (`pem`, `der`, or `json`).
    #[arg(long, value_enum, default_value_t = WebCrlFormat::Pem)]
    pub format: WebCrlFormat,
    /// Force re-signing a fresh CRL with an incremented `cRLNumber`.
    #[arg(long)]
    pub refresh: bool,
    /// Optional output file path (writes to stdout if omitted).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// `hopak web ca`.
#[derive(Debug, Clone, Subcommand)]
pub enum WebCaCommand {
    /// Show the Hub Admin CA fingerprint, server SANs, and PEM certificate.
    Show {
        /// Directory storing `web.db`.
        #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
        web_dir: PathBuf,
    },
    /// Seal `<web_dir>/admin-ca.key` at rest in `hpkseal` v2 (`SealPurpose::WebAdminCa`).
    Seal {
        /// Directory storing `web.db` and `admin-ca.key`.
        #[arg(long, value_name = "DIR", default_value = "/var/lib/hopak-web")]
        web_dir: PathBuf,
        /// Read the CA passphrase from this file instead of the terminal. For tests only.
        #[arg(long, value_name = "PATH", hide = true)]
        passphrase_file: Option<PathBuf>,
    },
}

/// `hopak mcp`: local Model Context Protocol (MCP) server for hub administration.
#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    /// Granted RBAC permissions (`viewer`, `operator`, `full`, or comma list e.g. `read,defense`).
    /// Defaults to `viewer` (read-only) so mutating tools require explicit opt-in.
    #[arg(long, value_name = "PERMS", default_value = "viewer")]
    pub perms: String,
    /// Run localhost Streamable HTTP transport at `127.0.0.1:PORT` or `[::1]:PORT` instead of stdio.
    /// Non-loopback bind addresses are always refused.
    #[arg(long, value_name = "LOOPBACK_ADDR")]
    pub http: Option<SocketAddr>,
    /// Optional mode-0600 file containing a bearer token required on `--http` requests.
    #[arg(long, value_name = "PATH", requires = "http")]
    pub token_file: Option<PathBuf>,
    /// Optional mode-0600 file containing the authority key passphrase to unseal into the zeroized
    /// vault at startup (keeps the passphrase out of model conversation context).
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Idle timeout in minutes before a cached authority key auto-locks and zeroes itself (`1..=1440`).
    #[arg(
        long,
        value_name = "MINUTES",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..=1440)
    )]
    pub vault_timeout_mins: u64,
    /// Opt-in flag exposing the `hopak_authority_unlock` tool (disabled by default to keep the
    /// authority passphrase out of model context).
    #[arg(long)]
    pub allow_vault_unlock_tool: bool,
    /// Print ready-to-use `claude mcp add` and `.mcp.json` configuration snippets and exit.
    #[arg(long)]
    pub print_claude_config: bool,
}

/// `hopak update`: CNSA 2.0 post-quantum official GitHub release updater.
#[derive(Debug, Clone, Subcommand)]
pub enum UpdateCommand {
    /// Show current version, cached release check, PQC posture, timer state, and rollback status.
    Status(UpdateStatusArgs),
    /// Query official GitHub Releases over PQC TLS 1.3 and verify the `ML-DSA-87` manifest signature.
    Check(UpdateCheckArgs),
    /// Download, verify (`ML-DSA-87` + `SHA-384`), install, and health-check an official release.
    Apply(UpdateApplyArgs),
    /// Restore the previous Hopak version from the local rollback snapshot.
    Rollback(UpdateRollbackArgs),
    /// Enable, disable, or inspect the opt-in `hopak-update.timer` systemd schedule.
    Timer {
        /// Action to perform on `hopak-update.timer`.
        #[arg(value_enum)]
        action: UpdateTimerAction,
    },
    /// Generate a CNSA 2.0 `ML-DSA-87` (FIPS 204 Level 5) release signing keypair.
    Keygen(UpdateKeygenArgs),
    /// Sign a `SHA384SUMS` manifest bound to a release tag using `ML-DSA-87`.
    Sign(UpdateSignArgs),
    /// Verify a `SHA384SUMS` manifest and `SHA384SUMS.mldsa87.sig` offline.
    Verify(UpdateVerifyArgs),
}

/// Package installation strategy selectable via `hopak update apply --method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum UpdateMethodArg {
    /// Auto-detect `.deb` (via `dpkg-query`) vs `.tar.gz` atomic binary swap.
    #[default]
    Auto,
    /// Force Debian `.deb` installation via `dpkg -i`.
    Deb,
    /// Force cross-distro `.tar.gz` atomic binary replacement.
    Tarball,
}

/// Action for `hopak update timer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateTimerAction {
    /// Enable and start `hopak-update.timer` for daily PQC auto-updates.
    Enable,
    /// Disable and stop `hopak-update.timer`.
    Disable,
    /// Print whether `hopak-update.timer` is enabled.
    Status,
}

/// `hopak update status`.
#[derive(Debug, Clone, Args)]
pub struct UpdateStatusArgs {
    /// Print status as JSON.
    #[arg(long)]
    pub json: bool,
    /// Override state directory holding `update-state.json` (default: `/var/lib/hopak`).
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
}

/// `hopak update check`.
#[derive(Debug, Clone, Args)]
pub struct UpdateCheckArgs {
    /// Print check outcome as JSON.
    #[arg(long)]
    pub json: bool,
    /// Consider GitHub pre-releases in addition to stable releases.
    #[arg(long)]
    pub include_prerelease: bool,
    /// Additional trusted `ML-DSA-87` release public key file (`hopak-mldsa87-pub-v1:...`).
    #[arg(long, value_name = "PATH")]
    pub release_pubkey: Option<PathBuf>,
    /// Override state directory holding `update-state.json` (default: `/var/lib/hopak`).
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
}

/// `hopak update apply`.
#[derive(Debug, Clone, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent boolean CLI flags parsed by clap"
)]
pub struct UpdateApplyArgs {
    /// Install a specific release tag or version (e.g. `v0.2.0` or `0.2.0`); defaults to latest.
    #[arg(long, value_name = "VERSION")]
    pub version: Option<String>,
    /// Consider GitHub pre-releases when selecting latest.
    #[arg(long)]
    pub include_prerelease: bool,
    /// Package installation method (`auto`, `deb`, or `tarball`).
    #[arg(long, value_enum, default_value_t = UpdateMethodArg::Auto)]
    pub method: UpdateMethodArg,
    /// Download and cryptographically verify everything without modifying binaries or packages.
    #[arg(long)]
    pub dry_run: bool,
    /// Skip `systemctl try-restart hopakd.service hopak-coord.service` after installing.
    #[arg(long)]
    pub no_restart: bool,
    /// Allow installing a version equal to or older than the currently running binary.
    #[arg(long)]
    pub allow_downgrade: bool,
    /// Run non-interactively (for `hopak-update.service` and scripts).
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Additional trusted `ML-DSA-87` release public key file (`hopak-mldsa87-pub-v1:...`).
    #[arg(long, value_name = "PATH")]
    pub release_pubkey: Option<PathBuf>,
    /// Override state directory holding update staging and rollback snapshots.
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
}

/// `hopak update rollback`.
#[derive(Debug, Clone, Args)]
pub struct UpdateRollbackArgs {
    /// Skip `systemctl try-restart` after restoring the previous binaries.
    #[arg(long)]
    pub no_restart: bool,
    /// Override state directory holding rollback snapshots.
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
}

/// `hopak update keygen`.
#[derive(Debug, Clone, Args)]
pub struct UpdateKeygenArgs {
    /// Output directory where `release.seed` (mode `0600`) and `release.pub` are written.
    #[arg(long = "out", value_name = "DIR")]
    pub out_dir: PathBuf,
    /// Overwrite existing `release.seed` / `release.pub` files in `--out`.
    #[arg(long)]
    pub force: bool,
}

/// `hopak update sign`.
#[derive(Debug, Clone, Args)]
pub struct UpdateSignArgs {
    /// Release tag bound into the `ML-DSA-87` signature transcript (e.g. `v0.2.0`).
    #[arg(long, value_name = "TAG")]
    pub tag: String,
    /// Path to the `SHA384SUMS` manifest file to sign.
    #[arg(long, value_name = "PATH")]
    pub sums: PathBuf,
    /// Path to the `ML-DSA-87` secret seed file (`0600`); if omitted, reads `HOPAK_RELEASE_MLDSA87_SEED`.
    #[arg(long, value_name = "PATH")]
    pub key_file: Option<PathBuf>,
    /// Destination path for the armored signature (e.g. `SHA384SUMS.mldsa87.sig`).
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
}

/// `hopak update verify`.
#[derive(Debug, Clone, Args)]
pub struct UpdateVerifyArgs {
    /// Release tag bound into the `ML-DSA-87` signature transcript (e.g. `v0.2.0`).
    #[arg(long, value_name = "TAG")]
    pub tag: String,
    /// Path to the `SHA384SUMS` manifest file.
    #[arg(long, value_name = "PATH")]
    pub sums: PathBuf,
    /// Path to the `SHA384SUMS.mldsa87.sig` signature file.
    #[arg(long, value_name = "PATH")]
    pub sig: PathBuf,
    /// Additional trusted `ML-DSA-87` public key file (`hopak-mldsa87-pub-v1:...`).
    #[arg(long, value_name = "PATH")]
    pub pubkey: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("hopak").chain(args.iter().copied()))
    }

    /// The admin command of a command line that has one.
    fn admin(command: Command) -> AdminCommand {
        match command {
            Command::Admin(AdminArgs { command: Some(admin) }) => admin,
            other => panic!("no admin command: {other:?}"),
        }
    }

    #[test]
    fn admin_without_a_command_opens_the_dashboard_and_every_command_still_parses() {
        let cli = parse(&["admin"]).unwrap();
        assert!(
            matches!(cli.command, Command::Admin(AdminArgs { command: None })),
            "{:?}",
            cli.command
        );
        let cli = parse(&["--agent-socket", "/tmp/a.sock", "admin"]).unwrap();
        assert_eq!(cli.paths.agent_socket, PathBuf::from("/tmp/a.sock"));
        let rm = admin(parse(&["admin", "device", "rm", "phone"]).unwrap().command);
        assert!(matches!(rm, AdminCommand::Spoke(SpokeCommand::Rm(rm)) if rm.name == "phone"));
        assert!(
            parse(&["admin", "nothing"]).is_err(),
            "an unknown command is still refused"
        );
        assert_eq!(DashArgs::default().interval, 2);
        let Command::Dash(dash) = parse(&["dash"]).unwrap().command else {
            panic!("dash");
        };
        assert_eq!(dash.interval, DashArgs::default().interval);
    }

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    /// Decision-log row 136: the help says "device", and the word of DESIGN.md still works.
    #[test]
    fn devices_are_called_devices_and_the_old_words_still_parse() {
        for word in ["device", "spoke"] {
            let cli = parse(&["admin", word, "renew", "phone"]).unwrap();
            assert!(
                matches!(admin(cli.command), AdminCommand::Spoke(SpokeCommand::Renew(_))),
                "{word}"
            );
        }
        for option in ["--device-endpoint", "--spoke-endpoint"] {
            let cli = parse(&["admin", "node", "set", "hub", option, "192.0.2.1:51820"]).unwrap();
            let AdminCommand::Node(NodeCommand::Set(set)) = admin(cli.command) else {
                panic!("node set");
            };
            assert_eq!(set.spoke_endpoint.as_deref(), Some("192.0.2.1:51820"), "{option}");
        }
        let mut cli = Cli::command();
        let admin = cli.find_subcommand_mut("admin").unwrap();
        let help = admin.render_help().to_string();
        assert!(help.contains("  device "), "{help}");
        assert!(!help.contains("spoke "), "{help}");
        let set = admin
            .find_subcommand_mut("node")
            .and_then(|node| node.find_subcommand_mut("set"))
            .unwrap()
            .render_help()
            .to_string();
        assert!(
            set.contains("--device-endpoint") && !set.contains("--spoke-endpoint"),
            "{set}"
        );
        let add = admin
            .find_subcommand_mut("device")
            .and_then(|device| device.find_subcommand_mut("add"))
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(
            add.contains("scan the QR code")
                && add.contains("PQC QUIC")
                && add.contains("WireGuard fallback"),
            "{add}"
        );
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
    fn invite_durations_are_minutes_or_hours_up_to_a_day() {
        assert_eq!("15m".parse::<InviteExpiry>().map(InviteExpiry::secs), Ok(900));
        assert_eq!("2h".parse::<InviteExpiry>().map(InviteExpiry::secs), Ok(7200));
        assert_eq!("1m".parse::<InviteExpiry>().map(InviteExpiry::secs), Ok(60));
        assert_eq!("24h".parse::<InviteExpiry>().map(InviteExpiry::secs), Ok(DAY));
        for bad in [
            "", "m", "0m", "015m", "25h", "1441m", "1d", "never", "15", "-1m", "1.5h",
        ] {
            assert!(bad.parse::<InviteExpiry>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn invite_confirm_and_join_take_their_options() {
        let cli = parse(&[
            "admin",
            "invite",
            "box2",
            "--tag",
            "server",
            "--tag",
            "lab",
            "--role",
            "relay",
            "--expires",
            "30m",
        ])
        .unwrap();
        let AdminCommand::Invite(invite) = admin(cli.command) else {
            panic!("invite");
        };
        assert_eq!(invite.name, "box2");
        assert_eq!(invite.tags, ["server", "lab"]);
        assert_eq!(invite.roles, [RoleName(Roles::RELAY)]);
        assert_eq!(invite.expires.secs(), 1800);
        let cli = parse(&["admin", "invite", "box2"]).unwrap();
        let AdminCommand::Invite(invite) = admin(cli.command) else {
            panic!("invite");
        };
        assert_eq!(invite.expires.secs(), 900, "15 minutes by default");
        assert!(invite.tags.is_empty() && invite.roles.is_empty());
        let _err = parse(&["admin", "invite", "box2", "--role", "king"]).unwrap_err();

        let cli = parse(&[
            "admin",
            "confirm",
            "box2",
            "--fingerprint",
            "ABCD EFGH",
            "--force",
        ])
        .unwrap();
        let AdminCommand::Confirm(confirm) = admin(cli.command) else {
            panic!("confirm");
        };
        assert_eq!(confirm.fingerprint.as_deref(), Some("ABCD EFGH"));
        assert!(confirm.sign.force);

        let cli = parse(&["join", "--token-file", "/tmp/t", "--no-wait"]).unwrap();
        let Command::Join(join) = cli.command else {
            panic!("join");
        };
        assert_eq!(join.token_file, Some(PathBuf::from("/tmp/t")));
        assert!(join.no_wait);
        // The token never comes from the argument list.
        let _err = parse(&["join", "hpk1.AAAA"]).unwrap_err();
        let _err = parse(&["join", "--token", "hpk1.AAAA"]).unwrap_err();
    }

    #[test]
    fn spoke_add_takes_its_options_and_defaults() {
        let cli = parse(&["admin", "spoke", "add", "phone-stock"]).unwrap();
        let AdminCommand::Spoke(SpokeCommand::Add(add)) = admin(cli.command) else {
            panic!("spoke add");
        };
        assert_eq!(add.name, "phone-stock");
        assert_eq!(add.expires, Expiry::After(180 * DAY));
        assert_eq!(add.pubkey, None);
        assert_eq!(add.lan_endpoint, None);
        assert!(!add.exit && add.dns.is_empty());
        assert!(!add.sign.force);
        assert_eq!(cli.paths.agent_socket, PathBuf::from("/run/hopak/agent.sock"));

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
        let AdminCommand::Spoke(SpokeCommand::Add(add)) = admin(cli.command) else {
            panic!("spoke add");
        };
        assert_eq!(add.pubkey.map(|key| key.to_string()).as_deref(), Some(key));
        assert_eq!(add.expires, Expiry::Never);
        assert_eq!(add.lan_endpoint.as_deref(), Some("192.0.2.10"));
        assert!(add.sign.force);
        assert_eq!(cli.paths.agent_socket, PathBuf::from("/tmp/a.sock"));
        assert_eq!((add.gateway, add.psk_commit), (None, None));
    }

    /// The split flow (DESIGN.md section 9.1, shape 2): `device prepare` on the gateway, without `admin`,
    /// and `admin device add --gateway --pubkey --psk-commit` on the authority machine, which takes the
    /// commitment as `prepare` prints it, in either case, and nothing else.
    #[test]
    fn the_split_flow_takes_prepare_on_the_gateway_and_the_commitment_on_the_hub() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        for word in ["device", "spoke"] {
            let cli = parse(&[
                word,
                "prepare",
                "phone",
                "--pubkey",
                key,
                "--lan-endpoint",
                "192.0.2.2",
            ])
            .unwrap();
            let Command::Device(DeviceCommand::Prepare(prepare)) = cli.command else {
                panic!("device prepare: {word}");
            };
            assert_eq!(prepare.name, "phone");
            assert_eq!(prepare.pubkey.map(|key| key.to_string()).as_deref(), Some(key));
            assert_eq!(prepare.lan_endpoint.as_deref(), Some("192.0.2.2"));
            assert!(!prepare.exit && prepare.dns.is_empty());
        }
        let cli = parse(&["device", "prepare", "phone", "--exit", "--dns", "198.51.100.53"]).unwrap();
        let Command::Device(DeviceCommand::Prepare(prepare)) = cli.command else {
            panic!("device prepare");
        };
        assert!(prepare.exit && prepare.dns == [Ipv4Addr::new(198, 51, 100, 53)]);
        parse(&["device", "prepare", "phone", "--exit"]).unwrap_err();
        parse(&["device", "prepare"]).unwrap_err();

        let commit = "0123456789abcdefABCDEF0123456789abcdef0123456789ABCDEF0123456789";
        let cli = parse(&[
            "admin",
            "device",
            "add",
            "phone",
            "--gateway",
            "box2",
            "--pubkey",
            key,
            "--psk-commit",
            commit,
        ])
        .unwrap();
        let AdminCommand::Spoke(SpokeCommand::Add(add)) = admin(cli.command) else {
            panic!("device add");
        };
        assert_eq!(add.gateway.as_deref(), Some("box2"));
        assert_eq!(
            add.psk_commit.map(|commit| commit.to_string()),
            Some(commit.to_uppercase())
        );
        let short = commit.get(1..).unwrap();
        for bad in [short, "zz", &format!("{commit}00")] {
            let err = parse(&["admin", "device", "add", "phone", "--psk-commit", bad])
                .unwrap_err()
                .to_string();
            assert!(err.contains("is no commitment: 64 hex digits"), "{err}");
        }
        let help = Cli::command()
            .find_subcommand_mut("device")
            .and_then(|device| device.find_subcommand_mut("prepare"))
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(
            help.contains("The preshared key never leaves this computer"),
            "{help}"
        );
    }

    /// The internet exit (DESIGN.md section 9.1, decision-log row 138): `--exit` and `--dns` come together,
    /// each `--dns` is an IPv4 address, and `device exit NAME on` wants one.
    #[test]
    fn the_exit_takes_its_resolvers_and_neither_option_comes_alone() {
        let add = |extra: &[&str]| {
            let args = [&["admin", "device", "add", "phone"], extra].concat();
            parse(&args).map(|cli| match admin(cli.command) {
                AdminCommand::Spoke(SpokeCommand::Add(add)) => add,
                other => panic!("device add: {other:?}"),
            })
        };
        let plain = add(&[]).unwrap();
        assert!(!plain.exit && plain.dns.is_empty(), "{plain:?}");
        let exit = add(&["--exit", "--dns", "198.51.100.53", "--dns", "192.0.2.53"]).unwrap();
        assert!(exit.exit, "{exit:?}");
        assert_eq!(
            exit.dns,
            [Ipv4Addr::new(198, 51, 100, 53), Ipv4Addr::new(192, 0, 2, 53)]
        );
        for alone in [&["--exit"][..], &["--dns", "198.51.100.53"]] {
            let err = add(alone).unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{alone:?}: {err}"
            );
        }
        let err = add(&["--exit", "--dns", "2001:db8::53"]).unwrap_err().to_string();
        assert!(err.contains("2001:db8::53 is an IPv6 address"), "{err}");
        let err = add(&["--exit", "--dns", "resolver.example.net"])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("\"resolver.example.net\" is no IPv4 address"),
            "{err}"
        );

        for word in ["device", "spoke"] {
            let cli = parse(&[
                "admin",
                word,
                "exit",
                "phone",
                "on",
                "--dns",
                "192.0.2.53",
                "--force",
            ])
            .unwrap();
            let AdminCommand::Spoke(SpokeCommand::Exit(on)) = admin(cli.command) else {
                panic!("{word} exit");
            };
            assert_eq!(on.name, "phone");
            assert_eq!(on.state, ExitState::On);
            assert_eq!(on.dns, [Ipv4Addr::new(192, 0, 2, 53)]);
            assert!(on.sign.force);
        }
        let cli = parse(&["admin", "device", "exit", "phone", "off"]).unwrap();
        let AdminCommand::Spoke(SpokeCommand::Exit(off)) = admin(cli.command) else {
            panic!("device exit off");
        };
        assert_eq!(off.state, ExitState::Off);
        assert!(off.dns.is_empty() && !off.sign.force, "{off:?}");
        let err = parse(&["admin", "device", "exit", "phone", "on"]).unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::MissingRequiredArgument,
            "{err}"
        );
        for bad in [
            &["admin", "device", "exit", "phone"][..],
            &["admin", "device", "exit", "phone", "yes"],
            &["admin", "device", "exit", "on", "--dns", "192.0.2.53"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // clap cannot refuse an option for one value of another argument: `off --dns` parses, and the command
        // refuses it before the passphrase is asked for (`admin::spoke_exit`).
        let cli = parse(&["admin", "device", "exit", "phone", "off", "--dns", "192.0.2.53"]).unwrap();
        assert!(matches!(
            admin(cli.command),
            AdminCommand::Spoke(SpokeCommand::Exit(_))
        ));

        let mut cli = Cli::command();
        let device = cli
            .find_subcommand_mut("admin")
            .and_then(|admin| admin.find_subcommand_mut("device"))
            .unwrap();
        let help = device.render_help().to_string();
        assert!(help.contains("  exit "), "{help}");
        let add = device
            .find_subcommand_mut("add")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(add.contains("--exit") && add.contains("--dns <ADDRESS>"), "{add}");
        assert!(add.contains("With --exit --dns ADDRESS"), "{add}");
    }

    #[test]
    fn policy_commands_take_a_file_and_apply_a_plan_hash() {
        let cli = parse(&["admin", "policy", "check"]).unwrap();
        let AdminCommand::Policy(PolicyCommand::Check(check)) = admin(cli.command) else {
            panic!("policy check");
        };
        assert_eq!(check.file, None);
        let cli = parse(&["admin", "policy", "plan", "policy.toml"]).unwrap();
        let AdminCommand::Policy(PolicyCommand::Plan(plan)) = admin(cli.command) else {
            panic!("policy plan");
        };
        assert_eq!(plan.file, PathBuf::from("policy.toml"));
        assert!(parse(&["admin", "policy", "plan"]).is_err(), "plan wants a file");

        let hash = "AB".repeat(32);
        let cli = parse(&[
            "admin",
            "policy",
            "apply",
            "policy.toml",
            "--plan",
            &hash,
            "--force",
        ])
        .unwrap();
        let AdminCommand::Policy(PolicyCommand::Apply(apply)) = admin(cli.command) else {
            panic!("policy apply");
        };
        assert_eq!(apply.plan.to_string(), hash);
        assert!(apply.sign.force);
        // A plan hash is required, and is 64 hexadecimal digits.
        let _err = parse(&["admin", "policy", "apply", "policy.toml"]).unwrap_err();
        let short = "AB".repeat(31);
        let _err = parse(&["admin", "policy", "apply", "policy.toml", "--plan", &short]).unwrap_err();
    }

    #[test]
    fn node_set_takes_a_name_and_at_least_one_change() {
        let cli = parse(&[
            "admin",
            "node",
            "set",
            "hub",
            "--spoke-endpoint",
            "hub.example.org:51820",
            "--force",
        ])
        .unwrap();
        let AdminCommand::Node(NodeCommand::Set(set)) = admin(cli.command) else {
            panic!("node set");
        };
        assert_eq!(set.name, "hub");
        assert_eq!(set.spoke_endpoint.as_deref(), Some("hub.example.org:51820"));
        assert!(set.sign.force);
        // A change that changes nothing is a usage error, and so is a missing name or value.
        let _err = parse(&["admin", "node", "set", "hub"]).unwrap_err();
        let _err = parse(&["admin", "node", "set", "--spoke-endpoint", "192.0.2.1"]).unwrap_err();
        let _err = parse(&["admin", "node", "set", "hub", "--spoke-endpoint"]).unwrap_err();
    }

    #[test]
    fn a_malformed_key_or_a_missing_name_is_refused() {
        let _err = parse(&["admin", "spoke", "add", "x", "--pubkey", "not-a-key"]).unwrap_err();
        let _err = parse(&["admin", "spoke", "add"]).unwrap_err();
        let _err = parse(&["admin", "revoke"]).unwrap_err();
        let _err = parse(&["admin", "init", "--name", "hub"]).unwrap_err();
        let cli = parse(&["admin", "revoke", "phone", "phone-stock"]).unwrap();
        let AdminCommand::Revoke(revoke) = admin(cli.command) else {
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
            // A commitment is public: a hash that the roster carries (DESIGN.md section 13.1).
            let secret = arg.contains("psk") && arg != "psk_commit";
            assert!(!arg.contains("private") && !secret, "{name}: {arg}");
            let token = arg.contains("token") && arg != "token_file";
            assert!(!token, "{name}: {arg}");
        }
        let help = Cli::command().render_long_help().to_string();
        assert!(
            !help.contains("passphrase-file"),
            "the test-only option is hidden"
        );
    }

    #[test]
    fn node_set_takes_roles_tags_and_static_endpoints() {
        let cli = parse(&[
            "admin",
            "node",
            "set",
            "box2",
            "--add-role",
            "relay",
            "--add-role",
            "witness",
            "--rm-role",
            "gateway",
            "--add-tag",
            "prod",
            "--rm-tag",
            "staging",
            "--static-endpoint",
            "192.0.2.10:51821",
            "--static-endpoint",
            "[2001:db8::10]:51821",
        ])
        .unwrap();
        let AdminCommand::Node(NodeCommand::Set(set)) = admin(cli.command) else {
            panic!("node set");
        };
        assert_eq!(set.name, "box2");
        assert_eq!(set.add_roles, [RoleName(Roles::RELAY), RoleName(Roles::WITNESS)]);
        assert_eq!(set.rm_roles, [RoleName(Roles::GATEWAY)]);
        assert_eq!(set.add_tags, ["prod"]);
        assert_eq!(set.rm_tags, ["staging"]);
        assert_eq!(set.static_endpoints, ["192.0.2.10:51821", "[2001:db8::10]:51821"]);
        assert!(!set.clear_static_endpoints);

        let cli = parse(&["admin", "node", "set", "box2", "--clear-static-endpoints"]).unwrap();
        let AdminCommand::Node(NodeCommand::Set(set)) = admin(cli.command) else {
            panic!("node set");
        };
        assert!(set.clear_static_endpoints && set.static_endpoints.is_empty());

        let _err = parse(&[
            "admin",
            "node",
            "set",
            "box2",
            "--static-endpoint",
            "192.0.2.10:51821",
            "--clear-static-endpoints",
        ])
        .unwrap_err();
        let _err = parse(&["admin", "node", "set", "box2", "--add-role", "boss"]).unwrap_err();
    }

    #[test]
    fn revoke_and_device_rm_accept_prune_policy() {
        let cli = parse(&["admin", "revoke", "box2", "--prune-policy"]).unwrap();
        let AdminCommand::Revoke(revoke) = admin(cli.command) else {
            panic!("revoke");
        };
        assert!(revoke.prune_policy);
        assert_eq!(revoke.names, ["box2"]);

        let cli = parse(&["admin", "device", "rm", "phone", "--prune-policy"]).unwrap();
        let AdminCommand::Spoke(SpokeCommand::Rm(rm)) = admin(cli.command) else {
            panic!("device rm");
        };
        assert!(rm.prune_policy);
        assert_eq!(rm.name, "phone");
    }

    #[test]
    fn authority_log_backup_bugreport_and_netcheck_parse() {
        let sample = hopak_trust::AuthoritySecretKey::from_bytes(&[0x55; 32]).public_key();
        let sample_text = sample.to_string();
        let sample_id = sample.key_id().to_string();

        let cli = parse(&["admin", "authority", "add", "--offline", "--out", "/tmp/root.key"]).unwrap();
        let AdminCommand::Authority(AuthorityCommand::Add(add)) = admin(cli.command) else {
            panic!("authority add");
        };
        assert!(add.offline && add.key.is_none());
        assert_eq!(add.out, Some(PathBuf::from("/tmp/root.key")));

        let cli = parse(&["admin", "authority", "add", "--key", &sample_text, "--first"]).unwrap();
        let AdminCommand::Authority(AuthorityCommand::Add(add)) = admin(cli.command) else {
            panic!("authority add --key");
        };
        assert!(!add.offline && add.first && add.key == Some(sample.clone()));
        let _err = parse(&["admin", "authority", "add"]).unwrap_err();
        let _err = parse(&["admin", "authority", "add", "--offline", "--key", &sample_text]).unwrap_err();

        let cli = parse(&["admin", "authority", "rm", &sample_id]).unwrap();
        let AdminCommand::Authority(AuthorityCommand::Rm(rm)) = admin(cli.command) else {
            panic!("authority rm");
        };
        assert_eq!(rm.key, AuthoritySelector::KeyId(sample.key_id()));
        let cli = parse(&["admin", "authority", "rm", &sample_text]).unwrap();
        let AdminCommand::Authority(AuthorityCommand::Rm(rm)) = admin(cli.command) else {
            panic!("authority rm");
        };
        assert_eq!(rm.key, AuthoritySelector::PublicKey(sample));
        let _err = parse(&["admin", "authority", "rm", "not-a-key"]).unwrap_err();

        let cli = parse(&["admin", "authority", "ls", "--json"]).unwrap();
        assert!(matches!(
            admin(cli.command),
            AdminCommand::Authority(AuthorityCommand::Ls(AuthorityLsArgs { json: true, .. }))
        ));

        let cli = parse(&["admin", "log", "--limit", "5", "--json", "--cache", "/tmp/c.bin"]).unwrap();
        let AdminCommand::Log(log) = admin(cli.command) else {
            panic!("admin log");
        };
        assert_eq!(log.limit, Some(5));
        assert!(log.json);
        assert_eq!(log.cache, Some(PathBuf::from("/tmp/c.bin")));
        let _err = parse(&["admin", "log", "--limit", "0"]).unwrap_err();

        let cli = parse(&["admin", "backup", "create", "--out", "/tmp/b.hpk"]).unwrap();
        let AdminCommand::Backup(BackupCommand::Create(create)) = admin(cli.command) else {
            panic!("backup create");
        };
        assert_eq!(create.out, PathBuf::from("/tmp/b.hpk"));
        let cli = parse(&[
            "admin",
            "backup",
            "restore",
            "/tmp/b.hpk",
            "--verify-only",
            "--force",
        ])
        .unwrap();
        let AdminCommand::Backup(BackupCommand::Restore(restore)) = admin(cli.command) else {
            panic!("backup restore");
        };
        assert_eq!(restore.file, PathBuf::from("/tmp/b.hpk"));
        assert!(restore.verify_only && restore.force);

        let cli = parse(&["bugreport", "--json", "--out", "/tmp/report.json"]).unwrap();
        let Command::Bugreport(report) = cli.command else {
            panic!("bugreport");
        };
        assert!(report.json && report.out == Some(PathBuf::from("/tmp/report.json")));

        let cli = parse(&[
            "netcheck",
            "--json",
            "--timeout",
            "3",
            "--probe",
            "192.0.2.1:51820",
        ])
        .unwrap();
        let Command::Netcheck(net) = cli.command else {
            panic!("netcheck");
        };
        assert!(net.json && net.timeout == 3 && net.probes == ["192.0.2.1:51820"]);
        let _err = parse(&["netcheck", "--timeout", "0"]).unwrap_err();
        let _err = parse(&["netcheck", "--timeout", "11"]).unwrap_err();
    }

    #[test]
    fn defense_subcommands_validate_targets_limits_and_ttls() {
        let cli = parse(&["defense", "status", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Defense(DefenseCommand::Status(DefenseStatusArgs { json: true }))
        ));

        let cli = parse(&["defense", "bans", "--json", "--limit", "50"]).unwrap();
        let Command::Defense(DefenseCommand::Bans(bans)) = cli.command else {
            panic!("defense bans");
        };
        assert!(bans.json && bans.limit == Some(50));
        let _err = parse(&["defense", "bans", "--limit", "0"]).unwrap_err();

        let cli = parse(&[
            "defense",
            "ban",
            "198.51.100.42",
            "--ttl",
            "10m",
            "--reason",
            "udp flood",
        ])
        .unwrap();
        let Command::Defense(DefenseCommand::Ban(ban)) = cli.command else {
            panic!("defense ban");
        };
        assert_eq!(ban.target, BanKey::V4(Ipv4Addr::new(198, 51, 100, 42)));
        assert_eq!(ban.ttl.map(BanTtl::secs), Some(600));
        assert_eq!(ban.reason.as_deref(), Some("udp flood"));

        let cli = parse(&["defense", "ban", "2001:db8:cafe:1::99/64", "--ttl", "1h"]).unwrap();
        let Command::Defense(DefenseCommand::Ban(v6_net_ban)) = cli.command else {
            panic!("defense ban /64");
        };
        assert_eq!(v6_net_ban.target.to_string(), "2001:db8:cafe:1::/64");
        assert_eq!(v6_net_ban.ttl.map(BanTtl::secs), Some(3600));

        let cli = parse(&["defense", "ban", "2001:db8::99", "--ttl", "60s"]).unwrap();
        let Command::Defense(DefenseCommand::Ban(v6_host_ban)) = cli.command else {
            panic!("defense ban v6");
        };
        assert_eq!(v6_host_ban.target.to_string(), "2001:db8::99");
        assert_eq!(v6_host_ban.ttl.map(BanTtl::secs), Some(60));

        let cli = parse(&["defense", "ban", "198.51.100.42", "--ttl", "1d"]).unwrap();
        let Command::Defense(DefenseCommand::Ban(full_day_ban)) = cli.command else {
            panic!("defense ban 1d");
        };
        assert_eq!(full_day_ban.ttl.map(BanTtl::secs), Some(DAY));

        for bad_target in ["198.51.100.0/24", "2001:db8::/48", "not-an-ip"] {
            assert!(
                parse(&["defense", "ban", bad_target]).is_err(),
                "expected invalid target rejection for {bad_target}"
            );
            assert!(
                parse(&["defense", "unban", bad_target]).is_err(),
                "expected invalid unban target rejection for {bad_target}"
            );
        }

        for bad_ttl in ["0s", "0m", "25h", "2d", "86401s", "05m", "10x", "abc", ""] {
            assert!(
                parse(&["defense", "ban", "198.51.100.42", "--ttl", bad_ttl]).is_err(),
                "expected invalid ttl rejection for {bad_ttl:?}"
            );
        }

        let cli = parse(&["defense", "unban", "2001:db8:cafe:1::/64"]).unwrap();
        let Command::Defense(DefenseCommand::Unban(unban)) = cli.command else {
            panic!("defense unban");
        };
        assert_eq!(unban.target.to_string(), "2001:db8:cafe:1::/64");
    }

    #[test]
    fn update_subcommands_parse_cleanly() {
        let cli = parse(&["update", "status", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Update(UpdateCommand::Status(UpdateStatusArgs { json: true, .. }))
        ));

        let cli = parse(&["update", "check", "--include-prerelease"]).unwrap();
        let Command::Update(UpdateCommand::Check(chk)) = cli.command else {
            panic!("update check");
        };
        assert!(chk.include_prerelease);

        let cli = parse(&[
            "update",
            "apply",
            "--version",
            "v0.2.0",
            "--method",
            "tarball",
            "--dry-run",
            "--yes",
        ])
        .unwrap();
        let Command::Update(UpdateCommand::Apply(apply)) = cli.command else {
            panic!("update apply");
        };
        assert_eq!(apply.version.as_deref(), Some("v0.2.0"));
        assert_eq!(apply.method, UpdateMethodArg::Tarball);
        assert!(apply.dry_run && apply.yes);

        let cli = parse(&["update", "timer", "enable"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Update(UpdateCommand::Timer {
                action: UpdateTimerAction::Enable
            })
        ));

        let cli = parse(&["update", "rollback", "--no-restart"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Update(UpdateCommand::Rollback(UpdateRollbackArgs {
                no_restart: true,
                ..
            }))
        ));

        let cli = parse(&["update", "keygen", "--out", "/tmp/keys"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Update(UpdateCommand::Keygen(UpdateKeygenArgs { .. }))
        ));
    }

    #[test]
    fn web_serve_defaults_to_loopback_and_supports_mesh_and_wan_opt_in() {
        let cli = parse(&["web", "serve"]).unwrap();
        let Command::Web(WebCommand::Serve(serve)) = cli.command else {
            panic!("web serve");
        };
        assert_eq!(serve.listen, SocketAddr::from(([127, 0, 0, 1], 8443)));
        assert!(!serve.listen_mesh);
        assert!(!serve.unsafe_expose_wan);

        let cli = parse(&[
            "web",
            "serve",
            "--listen",
            "0.0.0.0:8443",
            "--listen-mesh",
            "--unsafe-expose-wan",
        ])
        .unwrap();
        let Command::Web(WebCommand::Serve(serve)) = cli.command else {
            panic!("web serve flags");
        };
        assert!(serve.listen.ip().is_unspecified());
        assert!(serve.listen_mesh);
        assert!(serve.unsafe_expose_wan);
    }

    #[cfg(feature = "backend-quinn")]
    #[test]
    fn quic_ca_issue_parses_spv_and_authz_claim_flags() {
        let cli = parse(&[
            "admin",
            "quic-ca",
            "issue",
            "--ca-seed",
            "/tmp/ica.key",
            "--ca-cert",
            "/tmp/ica.pem",
            "--csr",
            "/tmp/node.csr",
            "--out",
            "/tmp/node.pem",
            "--pem-chain",
            "--role",
            "hub",
            "--role",
            "gateway",
            "--tag",
            "prod",
            "--tag",
            "home",
            "--rot",
            "tpm2",
            "--os",
            "linux:6.12.4:arch",
            "--epoch",
            "3",
        ])
        .unwrap();
        let AdminCommand::QuicCa(QuicCaCommand::Issue(issue)) = admin(cli.command) else {
            panic!("quic-ca issue");
        };
        assert_eq!(issue.roles, [CertRole::Hub, CertRole::Gateway]);
        assert_eq!(issue.tags, ["prod", "home"]);
        assert_eq!(issue.rot, Some(HardwareRot::Tpm2));
        assert_eq!(
            issue.os.as_ref().map(OsPosture::to_claim_value).as_deref(),
            Some("linux:6.12.4:arch")
        );
        assert_eq!(issue.epoch, Some(3));
        assert!(issue.pem_chain);

        let _err = parse(&[
            "admin",
            "quic-ca",
            "issue",
            "--ca-seed",
            "/tmp/ica.key",
            "--out",
            "/tmp/node.pem",
            "--role",
            "superuser",
        ])
        .unwrap_err();
        let _err = parse(&[
            "admin",
            "quic-ca",
            "issue",
            "--ca-seed",
            "/tmp/ica.key",
            "--out",
            "/tmp/node.pem",
            "--rot",
            "magic-chip",
        ])
        .unwrap_err();
        let _err = parse(&[
            "admin",
            "quic-ca",
            "issue",
            "--ca-seed",
            "/tmp/ica.key",
            "--out",
            "/tmp/node.pem",
            "--epoch",
            "0",
        ])
        .unwrap_err();
    }

    #[cfg(feature = "backend-quinn")]
    #[test]
    fn quic_ca_bootstrap_parses_flags() {
        let mesh_hex = "11".repeat(32);
        let cli = parse(&[
            "admin",
            "quic-ca",
            "bootstrap",
            "--mesh-id",
            &mesh_hex,
            "--out-dir",
            "/tmp/pki",
            "--node-name",
            "hub",
            "--state-dir",
            "/var/lib/hopak",
            "--role",
            "hub",
            "--role",
            "gateway",
        ])
        .unwrap();
        let AdminCommand::QuicCa(QuicCaCommand::Bootstrap(boot)) = admin(cli.command) else {
            panic!("quic-ca bootstrap");
        };
        assert_eq!(boot.mesh_id, mesh_hex);
        assert_eq!(boot.out_dir, PathBuf::from("/tmp/pki"));
        assert_eq!(boot.node_name.as_deref(), Some("hub"));
        assert_eq!(
            boot.state_dir.as_deref(),
            Some(std::path::Path::new("/var/lib/hopak"))
        );
        assert!(boot.peer_key.is_none());
        assert_eq!(boot.roles, [CertRole::Hub, CertRole::Gateway]);
    }
}
