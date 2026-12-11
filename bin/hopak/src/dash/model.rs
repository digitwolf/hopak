//! What `hopak dash` shows, read from the agent's status document (DESIGN.md section 15.5).
//!
//! The reading is a pure function of the document. Like `hopak status`, it takes every field as optional
//! and shows `-` for one that is missing, so that an agent of another version still gets a dashboard. Every
//! string that reaches the screen is escaped ([`printable`]): the coordinator's notices reach the document,
//! and the coordinator is trusted for availability alone. Names are kept as the agent sent them as well,
//! because the commands the dashboard runs take them as arguments.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use hopak_host::doctor::Status;
use hopak_proto::{Mesh4, MeshId, NodeId, Ula};
use hopakd::text::parse_hex;
use serde_json::Value;

use crate::defense::DefenseView;
use crate::doctor;
use crate::untrusted::printable;

/// The handshake age up to which a session is fresh, in seconds: WireGuard's `REJECT_AFTER_TIME`, 3
/// minutes (shared with [`hopak_admin::snapshot::FRESH_HANDSHAKE_SECS`]).
pub const FRESH_S: u64 = hopak_admin::snapshot::FRESH_HANDSHAKE_SECS;

/// How a value reads; the theme gives each tone its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// An ordinary value.
    Plain,
    /// Absent, or of little weight.
    Dim,
    /// A number or an address.
    Accent,
    /// As it should be.
    Good,
    /// Worth a look.
    Warn,
    /// About to need a hand: a spoke near its expiry.
    Soon,
    /// Wrong.
    Bad,
}

/// One line of a card: a label and its value, escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// What the value is.
    pub label: &'static str,
    /// The value as shown.
    pub value: String,
    /// How it reads.
    pub tone: Tone,
}

impl Field {
    fn new(label: &'static str, value: impl Into<String>, tone: Tone) -> Self {
        Self {
            label,
            value: value.into(),
            tone,
        }
    }
}

/// What a row of the members table stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    /// The node the dashboard runs on.
    This,
    /// Another member of the roster.
    Member,
    /// An invite that has not been confirmed.
    Invite,
}

/// A member of the mesh, or an open invite, with how its peer on `hpk0` is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// What the row stands for.
    pub kind: MemberKind,
    /// The name in the roster, as the agent sent it; none for an invite the status does not name.
    pub name: Option<String>,
    /// The node id.
    pub node_id: Option<u64>,
    /// Its roles, such as `coordinator,gateway`; none from an agent that does not send them.
    pub roles: Option<String>,
    /// The WireGuard public key of its peer.
    pub key: Option<String>,
    /// The addresses its peer is allowed.
    pub allowed_ips: Vec<String>,
    /// Where its peer was last heard from, or the endpoint it is created with.
    pub endpoint: Option<String>,
    /// Seconds since its last handshake; none before the first.
    pub handshake_age_s: Option<u64>,
    /// Bytes received from it.
    pub rx_bytes: Option<u64>,
    /// Bytes sent to it.
    pub tx_bytes: Option<u64>,
    /// Whether its peer-sync session is live; none when the status says nothing of it.
    pub session: Option<bool>,
    /// The roster serial its last `Head` announced.
    pub head_serial: Option<u64>,
}

/// When a spoke lapses (DESIGN.md section 9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lapse {
    /// Never; `status` flags such a spoke.
    Never,
    /// In this many whole days; `soon` within the warning time.
    In {
        /// Whole days left.
        days: u64,
        /// Whether that is within the warning time.
        soon: bool,
    },
    /// It has lapsed, or the status does not say.
    Past,
}

/// A stock app spoke of the roster, with how its peer on `hpk-gw0` is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpokeRow {
    /// The name in the roster, as the agent sent it.
    pub name: Option<String>,
    /// The node id.
    pub node_id: Option<u64>,
    /// The gateway it connects to.
    pub gateway: Option<u64>,
    /// That gateway's name in the roster, as the agent sent it.
    pub gateway_name: Option<String>,
    /// `active`, `lapsed` or `withheld`.
    pub standing: String,
    /// When it lapses, in days.
    pub lapse: Lapse,
    /// When it lapses, in seconds since the epoch.
    pub not_after: Option<u64>,
    /// How often it was renewed.
    pub renewals: Option<u64>,
    /// Whether this gateway holds its preshared key.
    pub psk_held: bool,
    /// Whether its peer is on this gateway's `hpk-gw0`.
    pub installed: bool,
    /// Whether it may reach the internet through its gateway (DESIGN.md row 138).
    pub exit: bool,
    /// Its WireGuard public key.
    pub key: Option<String>,
    /// The addresses its peer is allowed on this gateway's `hpk-gw0`; empty when it is not a peer here.
    pub allowed_ips: Vec<String>,
    /// Where it was last heard from.
    pub endpoint: Option<String>,
    /// Seconds since its last handshake; none before the first.
    pub handshake_age_s: Option<u64>,
    /// Bytes received from it.
    pub rx_bytes: Option<u64>,
    /// Bytes sent to it.
    pub tx_bytes: Option<u64>,
}

/// A device's peers, as the agent read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peers {
    /// This many.
    Count(usize),
    /// The device could not be read, for this reason, escaped.
    Unreadable(String),
}

/// One device's peers, counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    /// `hpk0` or `hpk-gw0`.
    pub device: String,
    /// How many peers it has, or why it could not be read.
    pub peers: Peers,
    /// Bytes received over all its peers.
    pub rx_bytes: u64,
    /// Bytes sent over all its peers.
    pub tx_bytes: u64,
}

/// One step the agent times, as its status gives it (decision-log row 137).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRow {
    /// The step's name, escaped.
    pub name: String,
    /// What the step is, in words, escaped.
    pub about: String,
    /// How often it ran since the agent started.
    pub count: u64,
    /// How long the last one took, in microseconds.
    pub last_us: Option<u64>,
    /// The bound the median is under, in microseconds.
    pub p50_us: Option<u64>,
    /// The bound the 95th percentile is under, in microseconds.
    pub p95_us: Option<u64>,
    /// The longest, in microseconds.
    pub max_us: Option<u64>,
}

/// The agent's timings and counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Performance {
    /// Seconds since the agent started.
    pub uptime_s: u64,
    /// The steps, in the agent's order.
    pub steps: Vec<StepRow>,
    /// The counts: name, escaped, and value.
    pub counts: Vec<(String, u64)>,
}

impl Performance {
    /// Reads the `metrics` object of a status document; `None` from an agent that predates them.
    pub fn read(status: &Value) -> Option<Self> {
        let metrics = status.get("metrics").filter(|metrics| metrics.is_object())?;
        let steps = metrics["timings"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, timing)| StepRow {
                name: printable(name).into_owned(),
                about: text(&timing["about"]),
                count: timing["count"].as_u64().unwrap_or(0),
                last_us: timing["last_us"]
                    .as_u64()
                    .filter(|_| timing["count"].as_u64() > Some(0)),
                p50_us: timing["p50_us"].as_u64(),
                p95_us: timing["p95_us"].as_u64(),
                max_us: timing["max_us"]
                    .as_u64()
                    .filter(|_| timing["count"].as_u64() > Some(0)),
            })
            .collect();
        let counts = metrics["counts"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, value)| (printable(name).into_owned(), value.as_u64().unwrap_or(0)))
            .collect();
        Some(Self {
            uptime_s: metrics["uptime_s"].as_u64().unwrap_or(0),
            steps,
            counts,
        })
    }
}

/// A duration in microseconds as a person reads it: `850 µs`, `12.3 ms`, `1.2 s`.
pub fn micros(us: u64) -> String {
    match us {
        0..1000 => format!("{us} µs"),
        1000..1_000_000 => format!("{}.{} ms", us / 1000, us % 1000 / 100),
        _ => format!("{}.{} s", us / 1_000_000, us % 1_000_000 / 100_000),
    }
}

/// The dashboard's reading of one status document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Whether the node is in a mesh: `admin init` or `join` has run.
    pub initialised: bool,
    /// The node's name, as the agent sent it.
    pub name: Option<String>,
    /// The node's id.
    pub node_id: Option<u64>,
    /// The node's roles, escaped.
    pub roles: String,
    /// The serial of the roster in force.
    pub roster_serial: Option<u64>,
    /// Whether the agent's stream to the coordinator is open.
    pub coordinator_connected: bool,
    /// The node id of the coordinator host, as the agent knows it.
    pub coordinator_node: Option<u64>,
    /// The mesh IPv4 prefix of the roster, from which every node's IPv4 address follows (DESIGN.md section
    /// 7.1).
    pub mesh4: Option<Mesh4>,
    /// The mesh's IPv6 prefix, which follows from its id.
    pub ula: Option<Ula>,
    /// The UDP port `hpk-gw0` listens on.
    pub gw_port: Option<u64>,
    /// The port of the address devices connect to, which the router forwards; it may differ from
    /// `gw_port`.
    pub outside_port: Option<u64>,
    /// The agent's time, in seconds since the epoch.
    pub now: u64,
    /// The node card.
    pub node: Vec<Field>,
    /// The roster card.
    pub roster: Vec<Field>,
    /// The coordinator card.
    pub coordinator: Vec<Field>,
    /// The enrolment of a joining node; empty when there is none.
    pub enrolment: Vec<Field>,
    /// What `hopak doctor` says of the agent, then the alarms of the document, escaped.
    pub health: Vec<(Status, String)>,
    /// This node, then the other members and the open invites.
    pub members: Vec<MemberRow>,
    /// The spokes of the roster.
    pub spokes: Vec<SpokeRow>,
    /// The devices prepared on this gateway that wait for the authority machine to sign them (DESIGN.md
    /// section 9.1, shape 2): each one's name, and the seconds until it is forgotten.
    pub prepared: Vec<(String, Option<u64>)>,
    /// The two devices.
    pub devices: Vec<DeviceSummary>,
    /// The agent's timings and counts; `None` from an agent that predates them.
    pub performance: Option<Performance>,
    /// Adaptive UDP port defense summary; `None` when absent from status JSON.
    pub defense: Option<DefenseSummary>,
    /// Home Edge Shield summary; `None` when absent or `mode == off`.
    pub edge: Option<EdgeSummary>,
    /// Cached official GitHub PQC update summary; `None` when absent from status JSON.
    pub update: Option<UpdateSummary>,
}

/// Cached official GitHub PQC update summary surfaced in `hopak dash` Overview and Tips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSummary {
    /// Currently running version, escaped.
    pub current_version: String,
    /// Latest official release version, escaped, if known.
    pub latest_version: Option<String>,
    /// Whether an update is available.
    pub update_available: bool,
    /// Short PQC signature verification label, escaped.
    pub signature_status: String,
    /// Whether the latest release passed `ML-DSA-87` verification.
    pub verified: bool,
}

impl UpdateSummary {
    /// Reads `status["update"]`; returns `None` when absent or not an object.
    pub fn read(status: &Value) -> Option<Self> {
        let obj = status.get("update")?.as_object()?;
        let current_version = obj
            .get("current_version")
            .and_then(Value::as_str)
            .map_or_else(|| "-".to_owned(), |s| printable(s).into_owned());
        let latest_version = obj
            .get("latest_version")
            .and_then(Value::as_str)
            .map(|s| printable(s).into_owned());
        let update_available = obj
            .get("update_available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw_sig = obj
            .get("signature_status")
            .and_then(Value::as_str)
            .unwrap_or("unchecked");
        let verified = raw_sig == "verified";
        let signature_status = match raw_sig {
            "verified" => "ML-DSA-87 verified".to_owned(),
            "unconfigured_key" => "key unconfigured".to_owned(),
            "missing_signature" => "unsigned".to_owned(),
            "invalid_signature" => "INVALID signature".to_owned(),
            other => printable(other).into_owned(),
        };
        Some(Self {
            current_version,
            latest_version,
            update_available,
            signature_status,
            verified,
        })
    }
}

/// Home Edge Shield summary surfaced in the dashboard top bar and Overview card
/// (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSummary {
    /// Enforcement posture (`enforce`, `monitor`, `off`), escaped.
    pub mode: String,
    /// Active exit target label (e.g., `node:2`, `ext:mullvad-sea`), if any.
    pub active_exit: Option<String>,
    /// Exit state label (`active:...`, `fail_open_degraded`, `fail_closed`, `emergency_fail_open`).
    pub exit_state: String,
    /// Fields rendered in the Overview `Home Edge Shield` card.
    pub fields: Vec<Field>,
}

impl EdgeSummary {
    /// Reads `status["edge"]`; returns `None` when absent or `mode == "off"`.
    pub fn read(status: &Value) -> Option<Self> {
        let obj = status.get("edge")?.as_object()?;
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .map_or_else(|| "off".to_owned(), |t| printable(t).into_owned());
        if mode == "off" {
            return None;
        }
        let exit_state = obj
            .get("exit_state")
            .and_then(Value::as_str)
            .map_or_else(|| "-".to_owned(), |t| printable(t).into_owned());
        let active_exit = obj
            .get("active_exit")
            .and_then(Value::as_str)
            .map(|t| printable(t).into_owned());
        let fail_mode = obj
            .get("fail_mode")
            .and_then(Value::as_str)
            .map_or_else(|| "open".to_owned(), |t| printable(t).into_owned());
        let topology = obj
            .get("lan_topology")
            .and_then(Value::as_str)
            .map_or_else(|| "bridge".to_owned(), |t| printable(t).into_owned());

        let exit_tone = if active_exit.is_some() {
            Tone::Good
        } else if exit_state == "fail_closed" {
            Tone::Bad
        } else {
            Tone::Warn
        };
        let exit_text = match &active_exit {
            Some(t) => format!("{t} (fail_mode: {fail_mode})"),
            None => format!("{exit_state} (fail_mode: {fail_mode})"),
        };
        let mut fields = vec![
            Field::new("posture", format!("{mode} ({topology})"), Tone::Good),
            Field::new("exit", exit_text, exit_tone),
        ];
        if let Some(dns) = obj.get("dns").and_then(Value::as_object) {
            let u = |k: &str| dns.get(k).and_then(Value::as_u64).unwrap_or(0);
            let ads = u("ads_blocked");
            let threats = u("threats_blocked");
            let total = u("total_queries");
            let dns_tone = if threats > 0 { Tone::Warn } else { Tone::Accent };
            fields.push(Field::new(
                "dns shield",
                format!("{ads} ads, {threats} threats / {total} queries"),
                dns_tone,
            ));
        }
        if let Some(k) = obj.get("kernel").and_then(Value::as_object) {
            let u = |key: &str| k.get(key).and_then(Value::as_u64).unwrap_or(0);
            let wan = u("wan_in_drop").saturating_add(u("wan_fwd_drop"));
            let threat_ip = u("threat_ip_drop");
            let quar = u("quarantine_drop");
            let ks = u("killswitch_drop");
            fields.push(Field::new(
                "firewall",
                format!("wan {wan}, threat-ip {threat_ip}, quar {quar}, ks {ks}"),
                Tone::Accent,
            ));
        }
        Some(Self {
            mode,
            active_exit,
            exit_state,
            fields,
        })
    }
}

/// Adaptive UDP port defense summary surfaced in the dashboard bar and overview card
/// (`designs/udp-port-defense-firewall.md` section 3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenseSummary {
    /// Enforcement posture (`enforce`, `monitor`, `off`), escaped.
    pub mode: String,
    /// Ports currently in Flood Mode.
    pub flood_ports: Vec<u16>,
    /// Total active bans across IPv4, IPv6, and IPv6 `/64`.
    pub active_bans: u64,
    /// Fields rendered in the Overview `Defense` card.
    pub fields: Vec<Field>,
}

impl DefenseSummary {
    /// Reads `status["defense"]`; returns `None` when absent or not an object.
    pub fn read(status: &Value) -> Option<Self> {
        let view = DefenseView::parse(&status["defense"])?;
        let (posture_text, posture_tone) = if let Some(ports) = view.flood_ports_label() {
            (format!("{} (FLOOD MODE: {ports})", view.mode), Tone::Bad)
        } else {
            let tone = match view.mode.as_str() {
                "enforce" => Tone::Good,
                "monitor" => Tone::Warn,
                _ => Tone::Dim,
            };
            (view.mode.clone(), tone)
        };
        let mut fields = vec![Field::new("mode", posture_text, posture_tone)];
        if let Some(notrack) = &view.notrack {
            fields.push(Field::new("notrack", notrack.clone(), Tone::Plain));
        }
        let bans_text = match view.bans_by_scope {
            Some((v4, v6, v6_net)) => {
                format!("{} (v4 {v4}, v6 {v6}, v6/64 {v6_net})", view.active_bans)
            }
            None => view.active_bans.to_string(),
        };
        let bans_tone = if view.active_bans > 0 {
            Tone::Warn
        } else {
            Tone::Accent
        };
        fields.push(Field::new("active bans", bans_text, bans_tone));
        let mut traffic_summary = format!("{} dropped", view.total_drops);
        if let Some(tracked) = view.tracked_sources {
            let _infallible = write!(traffic_summary, ", {tracked} tracked");
        }
        fields.push(Field::new("traffic", traffic_summary, Tone::Accent));
        Some(Self {
            mode: view.mode,
            flood_ports: view.flood_ports,
            active_bans: view.active_bans,
            fields,
        })
    }

    /// Comma-separated Flood Mode ports, if any.
    pub fn flood_ports_label(&self) -> Option<String> {
        if self.flood_ports.is_empty() {
            return None;
        }
        let ports: Vec<String> = self.flood_ports.iter().map(u16::to_string).collect();
        Some(ports.join(", "))
    }
}

/// A field's text, escaped, or `-`.
fn text(value: &Value) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::String(text) => printable(text).into_owned(),
        other => printable(&other.to_string()).into_owned(),
    }
}

fn string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn is_true(value: &Value) -> bool {
    *value == Value::Bool(true)
}

/// A WireGuard key or a hash, cut to its first `n` characters.
pub fn short(text: &str, n: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(n).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// A duration in seconds, in its largest whole unit.
pub fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min", secs / 60),
        3600..86_400 => format!("{} h", secs / 3600),
        _ => format!("{} d", secs / 86_400),
    }
}

/// A count of bytes in binary units.
pub fn bytes(count: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = count;
    let mut tenths = 0;
    let mut unit = 0;
    while value >= 1024 && unit + 1 < UNITS.len() {
        tenths = (value % 1024) * 10 / 1024;
        value /= 1024;
        unit += 1;
    }
    let name = UNITS.get(unit).copied().unwrap_or("B");
    if unit == 0 {
        format!("{value} {name}")
    } else {
        format!("{value}.{tenths} {name}")
    }
}

/// The UTC date of a time in seconds since the epoch, as `YYYY-MM-DD`.
pub fn date(secs: u64) -> String {
    // The civil date of a day number (H. Hinnant, "chrono-Compatible Low-Level Date Algorithms"), for days
    // from 1970 on, so that every step stays in unsigned numbers.
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// How long ago `at` was, from `now`, or `-`.
fn ago(at: &Value, now: u64) -> String {
    at.as_u64().map_or_else(
        || "-".to_owned(),
        |at| format!("{} ago", duration(now.saturating_sub(at))),
    )
}

impl Snapshot {
    /// Reads a status document.
    pub fn read(status: &Value) -> Self {
        let node = &status["node"];
        let now = status["now"].as_u64().unwrap_or(0);
        let roster = &status["roster"];
        let coord = &status["coordinator"];
        let mesh4 = roster["mesh4"].as_str().and_then(|text| text.parse().ok());
        let ula = node["mesh_id"]
            .as_str()
            .and_then(parse_hex)
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(|bytes| Ula::from_mesh_id(&MeshId::from_bytes(bytes)));
        Self {
            initialised: is_true(&node["initialised"]),
            name: string(&node["name"]),
            node_id: node["node_id"].as_u64(),
            roles: text(&node["roles"]),
            roster_serial: roster["serial"].as_u64(),
            coordinator_connected: is_true(&coord["connected"]),
            coordinator_node: coord["node_id"].as_u64(),
            mesh4,
            ula,
            gw_port: node["gateway_port"].as_u64().or_else(|| node["gw_port"].as_u64()),
            outside_port: node["spoke_endpoint"]
                .as_str()
                .and_then(|endpoint| endpoint.rsplit_once(':'))
                .and_then(|(_, port)| port.parse().ok()),
            now,
            node: node_card(status, mesh4, ula.as_ref()),
            roster: roster_card(status, now),
            coordinator: coordinator_card(coord, now),
            enrolment: enrolment_card(&status["enrolment"], now),
            health: health(status),
            members: members(status, mesh4, ula.as_ref()),
            spokes: spokes(status),
            prepared: prepared(status),
            devices: devices(status),
            performance: Performance::read(status),
            defense: DefenseSummary::read(status),
            edge: EdgeSummary::read(status),
            update: UpdateSummary::read(status),
        }
    }
}

impl Snapshot {
    /// The app addresses of node `id` by the address plan (DESIGN.md section 7.1), as far as the status
    /// gives what the plan needs: the roster's IPv4 prefix and the mesh id.
    pub fn plan_addresses(&self, id: Option<u64>) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        let Some(node) = id.and_then(|id| u16::try_from(id).ok()).and_then(NodeId::new) else {
            return (None, None);
        };
        (
            self.mesh4.and_then(|mesh4| mesh4.app(node).ok()),
            self.ula.map(|ula| ula.app(node)),
        )
    }
}

fn own_plan_ips(
    node_id: Option<u64>,
    mesh4: Option<hopak_proto::Mesh4>,
    ula: Option<&Ula>,
) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let Some(id) = node_id
        .and_then(|id| u16::try_from(id).ok())
        .and_then(NodeId::new)
    else {
        return (None, None);
    };
    (
        mesh4.and_then(|m4| m4.app(id).ok()),
        ula.map(|prefix| prefix.app(id)),
    )
}

fn node_card(status: &Value, mesh4: Option<hopak_proto::Mesh4>, ula: Option<&Ula>) -> Vec<Field> {
    let node = &status["node"];
    let (own_v4, _) = own_plan_ips(node["node_id"].as_u64(), mesh4, ula);
    let mesh_addr = match (
        own_v4,
        node["name"].as_str(),
        status.pointer("/dns/suffix").and_then(Value::as_str),
    ) {
        (Some(v4), Some(name), Some(suffix)) => {
            format!("{v4} ({}.{})", printable(name), printable(suffix))
        }
        (Some(v4), _, _) => v4.to_string(),
        (None, _, _) => "-".to_owned(),
    };
    let key = |value: &Value| {
        value
            .as_str()
            .map_or_else(|| "-".to_owned(), |key| short(&printable(key), 16))
    };
    let ports = format!(
        "mesh {}, devices {}",
        text(if node["mesh_port"].is_null() {
            &node["wg_port"]
        } else {
            &node["mesh_port"]
        }),
        text(if node["gateway_port"].is_null() {
            &node["gw_port"]
        } else {
            &node["gateway_port"]
        })
    );
    let tunnel_field = {
        let tun = &status["tunnel"];
        match tun["backend"].as_str() {
            Some("quinn") => {
                let cert = tun["cert_mode"].as_str().unwrap_or("self-issued");
                let kem = tun["pq_kem"].as_str().unwrap_or("mlkem1024");
                let sig = tun["pq_sig"].as_str().unwrap_or("mldsa87");
                Field::new(
                    "tunnel",
                    format!(
                        "QUIC PQC ({} / {}, cert: {})",
                        printable(kem),
                        printable(sig),
                        printable(cert)
                    ),
                    Tone::Good,
                )
            }
            Some("kernel") => Field::new("tunnel", "WireGuard (fallback)".to_owned(), Tone::Warn),
            Some(other) => Field::new("tunnel", printable(other).into_owned(), Tone::Plain),
            None => Field::new("tunnel", "-".to_owned(), Tone::Dim),
        }
    };
    let software_field = match UpdateSummary::read(status) {
        Some(upd) if upd.update_available => {
            let target = upd.latest_version.as_deref().unwrap_or("new");
            let tone = if upd.verified { Tone::Soon } else { Tone::Warn };
            Field::new(
                "software",
                format!("{} -> {} ({})", upd.current_version, target, upd.signature_status),
                tone,
            )
        }
        Some(upd) => Field::new(
            "software",
            format!("{} (up to date)", upd.current_version),
            Tone::Good,
        ),
        None => Field::new("software", text(&status["version"]), Tone::Dim),
    };
    vec![
        Field::new("name", text(&node["name"]), Tone::Plain),
        Field::new("node", text(&node["node_id"]), Tone::Accent),
        Field::new("mesh IP", mesh_addr, Tone::Accent),
        Field::new("roles", text(&node["roles"]), Tone::Plain),
        Field::new(
            "mesh",
            node["mesh_id"]
                .as_str()
                .map_or_else(|| "-".to_owned(), |id| short(&printable(id), 16)),
            Tone::Dim,
        ),
        Field::new("identity", key(&node["identity"]), Tone::Dim),
        Field::new("mesh key", key(&node["mesh_key"]), Tone::Dim),
        Field::new("ports", ports, Tone::Accent),
        tunnel_field,
        Field::new("device address", text(&node["spoke_endpoint"]), Tone::Plain),
        software_field,
    ]
}

fn roster_card(status: &Value, now: u64) -> Vec<Field> {
    let roster = &status["roster"];
    if roster.is_null() {
        return vec![Field::new("roster", "none", Tone::Warn)];
    }
    let from = &roster["from"];
    let from = if from.is_null() {
        "-".to_owned()
    } else {
        let mut line = text(&from["source"]);
        if let Some(node) = from["node_id"].as_u64() {
            let _infallible = write!(line, " node {node}");
        }
        if let Some(via) = from["via"].as_str() {
            let _infallible = write!(line, " over {}", printable(via));
        }
        if from["at"].is_u64() {
            let _infallible = write!(line, ", {}", ago(&from["at"], now));
        }
        line
    };
    let record = &status["record"];
    let record = match (record["seq"].as_u64(), record["not_after"].as_u64()) {
        (Some(seq), Some(at)) if at > now => {
            format!("#{seq}, valid for {}", duration(at.saturating_sub(now)))
        }
        (Some(seq), Some(_)) => format!("#{seq}, expired"),
        _ => "-".to_owned(),
    };
    let mut fields = vec![
        Field::new("version", text(&roster["serial"]), Tone::Accent),
        Field::new("signed", ago(&roster["issued_at"], now), Tone::Plain),
        Field::new("from", from, Tone::Plain),
        Field::new(
            "hash",
            roster["hash"]
                .as_str()
                .map_or_else(|| "-".to_owned(), |hash| short(&printable(hash), 16)),
            Tone::Dim,
        ),
        Field::new(
            "holds",
            format!(
                "{} member(s), {} device(s)",
                text(&roster["members"]),
                text(&roster["spokes"])
            ),
            Tone::Accent,
        ),
        Field::new("IPv4 range", text(&roster["mesh4"]), Tone::Accent),
        Field::new("MTU", text(&roster["mtu"]), Tone::Accent),
        Field::new("own record", record, Tone::Plain),
    ];
    if !roster["equivocation"].is_null() {
        fields.push(Field::new("ALARM", text(&roster["equivocation"]), Tone::Bad));
    }
    fields
}

fn coordinator_card(coord: &Value, now: u64) -> Vec<Field> {
    let connected = is_true(&coord["connected"]);
    let state = if connected {
        Field::new(
            "link",
            format!("connected, {}", ago(&coord["connected_at"], now)),
            Tone::Good,
        )
    } else {
        let reason = coord["reason"]
            .as_str()
            .or_else(|| coord["last_error"].as_str())
            .unwrap_or("-");
        Field::new("link", format!("down: {}", printable(reason)), Tone::Bad)
    };
    let mut fields = vec![
        state,
        Field::new("transport", text(&coord["transport"]), Tone::Plain),
        Field::new("address", text(&coord["address"]), Tone::Accent),
        Field::new("host", text(&coord["node_id"]), Tone::Accent),
        Field::new("has version", text(&coord["roster_serial"]), Tone::Accent),
    ];
    if connected && !coord["last_error"].is_null() {
        fields.push(Field::new("last error", text(&coord["last_error"]), Tone::Warn));
    }
    if !coord["last_notice"].is_null() {
        fields.push(Field::new("notice", text(&coord["last_notice"]), Tone::Warn));
    }
    fields
}

fn enrolment_card(enrolment: &Value, now: u64) -> Vec<Field> {
    if !enrolment.is_object() {
        return Vec::new();
    }
    let lapse = match enrolment["not_after"].as_u64() {
        Some(at) if at > now => format!("expires in {}", duration(at.saturating_sub(now))),
        Some(_) => "expired".to_owned(),
        None => "-".to_owned(),
    };
    let mut fields = vec![
        Field::new("state", text(&enrolment["state"]), Tone::Warn),
        Field::new("node", text(&enrolment["node_id"]), Tone::Accent),
        Field::new("fingerprint", text(&enrolment["fingerprint"]), Tone::Plain),
        Field::new("invite", lapse, Tone::Plain),
        Field::new("since", ago(&enrolment["since"], now), Tone::Plain),
    ];
    if !enrolment["last_error"].is_null() {
        fields.push(Field::new(
            "last error",
            text(&enrolment["last_error"]),
            Tone::Bad,
        ));
    }
    fields
}

/// What `hopak doctor` reports of the agent, then what else the document holds that wants a look.
fn health(status: &Value) -> Vec<(Status, String)> {
    let mut lines: Vec<(Status, String)> = doctor::agent_findings(status)
        .into_iter()
        .map(|(status, line)| (status, printable(&line).into_owned()))
        .collect();
    if let Some(alarm) = status
        .pointer("/roster/equivocation")
        .filter(|alarm| !alarm.is_null())
    {
        lines.push((
            Status::Fail,
            format!(
                "two different rosters carry the same version: is the authority key safe? {}",
                text(alarm)
            ),
        ));
    }
    for alarm in status["upgrade_required"].as_array().into_iter().flatten() {
        lines.push((Status::Warn, format!("upgrade required: {}", text(alarm))));
    }
    if let Some(error) = status
        .pointer("/cache/write_error")
        .filter(|error| !error.is_null())
    {
        lines.push((
            Status::Warn,
            format!("the agent could not save its copy of the roster: {}", text(error)),
        ));
    }
    for part in ["in_band", "sync"] {
        let holder = status
            .pointer(&format!("/gossip/{part}/holder"))
            .unwrap_or(&Value::Null);
        if !holder.is_null() {
            lines.push((
                Status::Warn,
                format!("gossip: the {part} port is held by {}", text(holder)),
            ));
        }
    }
    let refused = status["refused"].as_u64().unwrap_or(0);
    if refused > 0 {
        lines.push((
            Status::Info,
            format!("{refused} change(s) refused since the agent started: journalctl -u hopakd says why"),
        ));
    }
    lines
}

/// The live peers of a device, by key.
fn live_peers<'a>(status: &'a Value, device: &str) -> impl Iterator<Item = &'a Value> {
    status["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |entry| entry["device"] == device)
        .flat_map(|entry| entry["peers"].as_array().into_iter().flatten())
}

fn live_peer<'a>(status: &'a Value, device: &str, key: Option<&str>) -> Option<&'a Value> {
    let key = key?;
    live_peers(status, device).find(|peer| peer["key"] == key)
}

fn members(status: &Value, mesh4: Option<hopak_proto::Mesh4>, ula: Option<&Ula>) -> Vec<MemberRow> {
    let node = &status["node"];
    let mut rows = Vec::new();
    if is_true(&node["initialised"]) {
        let node_id = node["node_id"].as_u64();
        let (own_v4, own_v6) = own_plan_ips(node_id, mesh4, ula);
        let mut allowed_ips = Vec::new();
        if let Some(v4) = own_v4 {
            allowed_ips.push(format!("{v4}/32"));
        }
        if let Some(v6) = own_v6 {
            allowed_ips.push(format!("{v6}/128"));
        }
        rows.push(MemberRow {
            kind: MemberKind::This,
            name: string(&node["name"]),
            node_id,
            roles: string(&node["roles"]),
            key: string(&node["mesh_key"]),
            allowed_ips,
            endpoint: None,
            handshake_age_s: None,
            rx_bytes: None,
            tx_bytes: None,
            session: None,
            head_serial: None,
        });
    }
    let gossip = status.pointer("/gossip/peers").and_then(Value::as_array);
    let peers = status.pointer("/netmap/peers").and_then(Value::as_array);
    for peer in peers
        .into_iter()
        .flatten()
        .filter(|peer| peer["device"] == "hpk0")
    {
        let kind = match peer["kind"].as_str() {
            Some("member") => MemberKind::Member,
            Some("invite") => MemberKind::Invite,
            _ => continue,
        };
        let node_id = peer["node_id"].as_u64();
        let key = peer["key"].as_str();
        let live = live_peer(status, "hpk0", key);
        let sync = gossip
            .into_iter()
            .flatten()
            .find(|entry| node_id.is_some() && entry["node_id"].as_u64() == node_id);
        rows.push(MemberRow {
            kind,
            name: string(&peer["name"]),
            node_id,
            roles: string(&peer["roles"]),
            key: key.map(str::to_owned),
            allowed_ips: peer["allowed_ips"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            endpoint: live
                .and_then(|live| string(&live["endpoint"]))
                .or_else(|| string(&peer["first_endpoint"])),
            handshake_age_s: live.and_then(|live| live["handshake_age_s"].as_u64()),
            rx_bytes: live.and_then(|live| live["rx_bytes"].as_u64()),
            tx_bytes: live.and_then(|live| live["tx_bytes"].as_u64()),
            session: sync.and_then(|sync| sync["live"].as_bool()),
            head_serial: sync.and_then(|sync| sync["serial"].as_u64()),
        });
    }
    rows
}

/// The addresses the netmap allows a peer of `device` with `key`.
fn allowed_ips(status: &Value, device: &str, key: Option<&str>) -> Vec<String> {
    let Some(key) = key else {
        return Vec::new();
    };
    status
        .pointer("/netmap/peers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|peer| peer["device"] == device && peer["key"] == key)
        .flat_map(|peer| peer["allowed_ips"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn spokes(status: &Value) -> Vec<SpokeRow> {
    status["spokes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|spoke| {
            let key = spoke["key"].as_str();
            let live = live_peer(status, "hpk-gw0", key);
            SpokeRow {
                name: string(&spoke["name"]),
                node_id: spoke["node_id"].as_u64(),
                gateway: spoke["gateway"].as_u64(),
                gateway_name: string(&spoke["gateway_name"]),
                standing: text(&spoke["standing"]),
                lapse: match (is_true(&spoke["never_expires"]), spoke["days_left"].as_u64()) {
                    (true, _) => Lapse::Never,
                    (false, Some(days)) => Lapse::In {
                        days,
                        soon: is_true(&spoke["expiry_soon"]),
                    },
                    (false, None) => Lapse::Past,
                },
                not_after: spoke["not_after"].as_u64(),
                renewals: spoke["renewals"].as_u64(),
                psk_held: is_true(&spoke["psk_held"]),
                installed: is_true(&spoke["installed"]),
                exit: is_true(&spoke["exit"]),
                key: key.map(str::to_owned),
                allowed_ips: allowed_ips(status, "hpk-gw0", key),
                endpoint: live.and_then(|live| string(&live["endpoint"])),
                handshake_age_s: live.and_then(|live| live["handshake_age_s"].as_u64()),
                rx_bytes: live.and_then(|live| live["rx_bytes"].as_u64()),
                tx_bytes: live.and_then(|live| live["tx_bytes"].as_u64()),
            }
        })
        .collect()
}

/// The devices prepared here that still wait, escaped.
fn prepared(status: &Value) -> Vec<(String, Option<u64>)> {
    status["prepared"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|device| device["state"] == "waiting")
        .map(|device| (text(&device["name"]), device["expires_in_s"].as_u64()))
        .collect()
}

fn devices(status: &Value) -> Vec<DeviceSummary> {
    status["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            let peers = entry["peers"].as_array();
            let sum = |key: &str| {
                peers
                    .into_iter()
                    .flatten()
                    .filter_map(|peer| peer[key].as_u64())
                    .fold(0_u64, u64::saturating_add)
            };
            DeviceSummary {
                device: text(&entry["device"]),
                peers: peers.map_or_else(
                    || Peers::Unreadable(text(&entry["error"])),
                    |peers| Peers::Count(peers.len()),
                ),
                rx_bytes: sum("rx_bytes"),
                tx_bytes: sum("tx_bytes"),
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    /// A hub's status as an agent of this version writes it: a member peer with a live session and a
    /// handshake, an invite, two spokes of which one lapses soon, and a coordinator stream.
    pub(crate) fn hub() -> Value {
        json!({
            "version": "0.1.0",
            "now": 1_800_000_000_u64,
            "node": {
                "initialised": true, "mesh_id": "00112233445566778899AABBCCDDEEFF", "node_id": 1,
                "name": "hub", "roles": "coordinator,gateway", "roles_bits": 5,
                "identity": "aWRlbnRpdHkga2V5IG9mIHRoZSBodWIgICAgICAgIA==",
                "mesh_key": "bWVzaCBrZXkgb2YgdGhlIGh1YiAgICAgICAgICAgIA==",
                "gateway_key": "Z2F0ZXdheSBrZXkgb2YgdGhlIGh1YiAgICAgICAgIA==",
                "wg_port": 51_821, "gw_port": 51_820, "spoke_endpoint": "home.example.net:51820"
            },
            "roster": {
                "serial": 7, "hash": "ABCDEF0123456789ABCDEF", "issued_at": 1_799_996_400_u64,
                "members": 2, "spokes": 2, "mesh4": "100.64.0.0/24", "mtu": 1380, "equivocation": null,
                "from": { "source": "admin", "node_id": null, "via": null, "at": 1_799_996_400_u64 }
            },
            "record": { "seq": 3, "issued_at": 1_799_990_000_u64, "not_after": 1_800_086_400_u64 },
            "cache": { "state": "written", "write_error": null },
            "coordinator": {
                "transport": "unix", "address": null, "node_id": 1, "connected": true,
                "connected_at": 1_799_999_000_u64, "roster_serial": 7, "reason": null,
                "last_error": null, "last_notice": null
            },
            "netmap": {
                "built": true, "error": null,
                "peers": [
                    { "device": "hpk0", "key": "Ym94MiBtZXNoIGtleSAgICAgICAgICAgICAgICAgIA==", "node_id": 2,
                      "name": "box2", "kind": "member", "allowed_ips": ["fd00::2/128", "100.64.0.2/32"],
                      "first_endpoint": "192.0.2.10:51821" },
                    { "device": "hpk0", "key": "aW52aXRlIGtleSAgICAgICAgICAgICAgICAgICAgIA==", "node_id": 3,
                      "name": null, "kind": "invite", "allowed_ips": ["fd00::3/128"],
                      "first_endpoint": null },
                    { "device": "hpk-gw0", "key": "cGhvbmUga2V5ICAgICAgICAgICAgICAgICAgICAgIA==",
                      "node_id": 10, "name": "phone", "kind": "spoke", "allowed_ips": ["100.64.0.10/32"],
                      "first_endpoint": null }
                ]
            },
            "apply_error": null,
            "forwarding": { "wanted": [], "kept": [], "refused": null, "faults": [], "resets": 0 },
            "devices": [
                { "device": "hpk0", "peers": [
                    { "key": "Ym94MiBtZXNoIGtleSAgICAgICAgICAgICAgICAgIA==", "node_id": 2, "name": "box2",
                      "kind": "member", "endpoint": "198.51.100.7:51821", "handshake_age_s": 42,
                      "rx_bytes": 2048, "tx_bytes": 1024, "gateway_visible": false }
                ] },
                { "device": "hpk-gw0", "peers": [
                    { "key": "cGhvbmUga2V5ICAgICAgICAgICAgICAgICAgICAgIA==", "node_id": 10, "name": "phone",
                      "kind": "spoke", "endpoint": "203.0.113.5:40000", "handshake_age_s": 900,
                      "rx_bytes": 5_000_000, "tx_bytes": 70_000, "gateway_visible": true }
                ] }
            ],
            "spokes": [
                { "node_id": 10, "name": "phone", "gateway": 1,
                  "key": "cGhvbmUga2V5ICAgICAgICAgICAgICAgICAgICAgIA==", "not_after": 1_815_552_000_u64,
                  "days_left": 180, "expiry_soon": false, "never_expires": false, "renewals": 1,
                  "standing": "active", "psk_held": true, "installed": true },
                { "node_id": 11, "name": "tablet", "gateway": 1,
                  "key": "dGFibGV0IGtleSAgICAgICAgICAgICAgICAgICAgIA==", "not_after": 1_800_864_000_u64,
                  "days_left": 10, "expiry_soon": true, "never_expires": false, "renewals": 0,
                  "standing": "active", "psk_held": true, "installed": false }
            ],
            "refused": 0,
            "metrics": {
                "uptime_s": 3600,
                "bounds_us": [1, 2, 4],
                "timings": {
                    "apply": { "about": "bring this computer to the roster (all of it)", "count": 12,
                               "sum_us": 40_000, "max_us": 9000, "last_us": 3200, "p50_us": 4096,
                               "p95_us": 8192, "buckets": [] },
                    "host": { "about": "update addresses, routes and the firewall", "count": 0, "sum_us": 0,
                              "max_us": 0, "last_us": 0, "p50_us": null, "p95_us": null, "buckets": [] }
                },
                "counts": { "apply_failed": 1, "peer_ops": 7 }
            },
            "gossip": {
                "in_band": { "address": "[fd00::1]:8766", "error": null, "holder": null },
                "sync": { "address": "[fd00::1]:8767", "error": null, "holder": null },
                "peers": [ { "node_id": 2, "name": "box2", "live": true, "serial": 7 } ]
            }
        })
    }

    #[test]
    fn the_agents_timings_read_as_rows_and_an_agent_without_them_has_none() {
        let performance = Snapshot::read(&hub()).performance.unwrap();
        assert_eq!(performance.uptime_s, 3600);
        let apply = &performance.steps[0];
        assert_eq!(apply.name, "apply");
        assert_eq!(apply.about, "bring this computer to the roster (all of it)");
        assert_eq!(
            (apply.count, apply.last_us, apply.p50_us),
            (12, Some(3200), Some(4096))
        );
        let host = &performance.steps[1];
        assert_eq!(
            (host.count, host.last_us, host.p50_us, host.max_us),
            (0, None, None, None)
        );
        assert_eq!(
            performance.counts,
            [("apply_failed".to_owned(), 1), ("peer_ops".to_owned(), 7)]
        );

        let mut old = hub();
        old.as_object_mut().unwrap().remove("metrics");
        assert_eq!(Snapshot::read(&old).performance, None);
    }

    #[test]
    fn addresses_follow_from_the_plan_when_the_status_gives_the_prefix_and_the_mesh_id() {
        let mut status = hub();
        status["node"]["mesh_id"] = json!("AB".repeat(32));
        let snapshot = Snapshot::read(&status);
        let (v4, v6) = snapshot.plan_addresses(Some(1));
        assert_eq!(v4, Some(Ipv4Addr::new(100, 64, 0, 1)));
        let v6 = v6.unwrap();
        assert_eq!((v6.segments()[0] >> 8, v6.segments()[7]), (0xFD, 1), "{v6}");
        assert_eq!(snapshot.plan_addresses(None), (None, None));
        assert_eq!(snapshot.plan_addresses(Some(70_000)), (None, None), "no node id");
        status["roster"]["mesh4"] = json!("192.0.2.0/24");
        assert_eq!(
            Snapshot::read(&status).plan_addresses(Some(1)).0,
            None,
            "a prefix outside 100.64.0.0/10 gives no address"
        );
    }

    #[test]
    fn durations_read_as_a_person_says_them() {
        assert_eq!(micros(0), "0 µs");
        assert_eq!(micros(850), "850 µs");
        assert_eq!(micros(12_345), "12.3 ms");
        assert_eq!(micros(1_234_567), "1.2 s");
        assert_eq!(micros(u64::MAX), "18446744073709.5 s");
    }

    #[test]
    fn a_hub_reads_as_its_members_invites_and_spokes_with_their_live_peers() {
        let snapshot = Snapshot::read(&hub());
        assert!(snapshot.initialised);
        assert_eq!(snapshot.name.as_deref(), Some("hub"));
        assert_eq!(snapshot.roster_serial, Some(7));
        assert!(snapshot.coordinator_connected);

        let kinds: Vec<MemberKind> = snapshot.members.iter().map(|row| row.kind).collect();
        assert_eq!(kinds, [MemberKind::This, MemberKind::Member, MemberKind::Invite]);
        let box2 = &snapshot.members[1];
        assert_eq!(box2.name.as_deref(), Some("box2"));
        assert_eq!(
            box2.endpoint.as_deref(),
            Some("198.51.100.7:51821"),
            "the live endpoint wins"
        );
        assert_eq!(box2.handshake_age_s, Some(42));
        assert_eq!((box2.rx_bytes, box2.tx_bytes), (Some(2048), Some(1024)));
        assert_eq!((box2.session, box2.head_serial), (Some(true), Some(7)));
        assert_eq!(box2.allowed_ips, ["fd00::2/128", "100.64.0.2/32"]);
        assert_eq!(snapshot.members[2].name, None, "the status names no invite");

        let names: Vec<Option<&str>> = snapshot.spokes.iter().map(|row| row.name.as_deref()).collect();
        assert_eq!(names, [Some("phone"), Some("tablet")]);
        let phone = &snapshot.spokes[0];
        assert_eq!(phone.handshake_age_s, Some(900));
        assert_eq!(
            phone.allowed_ips,
            ["100.64.0.10/32"],
            "from the netmap of hpk-gw0"
        );
        assert_eq!(
            snapshot.spokes[1].allowed_ips,
            Vec::<String>::new(),
            "not a peer here"
        );
        assert_eq!(snapshot.coordinator_node, Some(1));
        assert_eq!(
            snapshot.plan_addresses(Some(10)),
            (Some(Ipv4Addr::new(100, 64, 0, 10)), None),
            "the fixture's mesh id is too short for an IPv6 prefix"
        );
        assert_eq!(phone.rx_bytes, Some(5_000_000));
        assert!(phone.installed && phone.psk_held);
        assert_eq!(
            phone.lapse,
            Lapse::In {
                days: 180,
                soon: false
            }
        );
        let tablet = &snapshot.spokes[1];
        assert_eq!(
            (tablet.lapse, tablet.handshake_age_s),
            (Lapse::In { days: 10, soon: true }, None)
        );

        let hpk0 = &snapshot.devices[0];
        assert_eq!(
            (hpk0.device.as_str(), hpk0.peers.clone()),
            ("hpk0", Peers::Count(1))
        );
        assert!(
            snapshot
                .health
                .iter()
                .any(|(status, line)| *status == Status::Warn && line.contains("tablet")),
            "{:?}",
            snapshot.health
        );
    }

    #[test]
    fn an_empty_or_foreign_document_reads_without_a_mesh_and_shows_dashes() {
        for status in [
            Value::Null,
            json!({}),
            json!({"node": 5, "devices": "x", "spokes": {}}),
        ] {
            let snapshot = Snapshot::read(&status);
            assert!(!snapshot.initialised);
            assert_eq!(snapshot.members, []);
            assert_eq!(snapshot.spokes, []);
            assert_eq!(snapshot.roster, [Field::new("roster", "none", Tone::Warn)]);
            assert!(
                snapshot
                    .node
                    .iter()
                    .all(|field| field.value.contains('-') && !field.value.contains(char::is_numeric)),
                "{:?}",
                snapshot.node
            );
        }
    }

    #[test]
    fn text_from_the_document_is_escaped() {
        let mut status = hub();
        status["coordinator"]["last_notice"] = json!("upgrade\n\u{1b}[2Jnow");
        status["coordinator"]["connected"] = json!(false);
        status["coordinator"]["reason"] = json!("down\rnow");
        let snapshot = Snapshot::read(&status);
        let shown: Vec<&str> = snapshot
            .coordinator
            .iter()
            .map(|field| field.value.as_str())
            .collect();
        assert!(shown.contains(&"down: down\\rnow"), "{shown:?}");
        assert!(shown.contains(&"upgrade\\n\\u{1b}[2Jnow"), "{shown:?}");
        for (_, line) in &snapshot.health {
            assert!(!line.chars().any(char::is_control), "{line:?}");
        }
    }

    #[test]
    fn units_are_read_the_way_a_person_says_them() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(5_000_000), "4.7 MiB");
        assert_eq!(bytes(u64::MAX), "16777215.9 TiB");
        assert_eq!(duration(59), "59 s");
        assert_eq!(duration(60), "1 min");
        assert_eq!(duration(7200), "2 h");
        assert_eq!(duration(3 * 86_400 + 5), "3 d");
        assert_eq!(short("abcdef", 3), "abc…");
        assert_eq!(short("abc", 3), "abc");
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_800_000_000), "2027-01-15");
        assert_eq!(date(4_107_542_399), "2100-02-28");
    }
}
