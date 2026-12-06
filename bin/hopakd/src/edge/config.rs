//! Persistent Edge Shield configuration (`/var/lib/hopak/edge.json`), third-party WireGuard exit
//! secret storage (`/var/lib/hopak/ext-exits/<name>.key`, `ZeroizeOnDrop`, 0600 root), and WireGuard
//! `.conf` importer (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §1, §3.2).

use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hopak_core::IpNet;
use hopak_core::edge::{
    DEFAULT_FAILOVER_GRACE, DEFAULT_RECOVERY_HOLD, DEFAULT_SUSPECT_MISSES, EdgeConfig, EdgeMode, ExitTarget,
    FailMode, Ipv6Mode, LanTopology,
};
use hopak_host::{DEFAULT_DOH_V4, DEFAULT_DOH_V6};
use hopak_proto::WgPublicKey;
use hopak_trust::{Psk, WgSecretKey};
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::files::{self, Bounded};

/// Default Edge Shield settings file name inside `/var/lib/hopak`.
pub const EDGE_CONFIG_FILE: &str = "edge.json";

/// Directory storing root-only third-party WireGuard private keys inside `/var/lib/hopak`.
pub const EXT_EXITS_DIR: &str = "ext-exits";

/// Directory storing local DNS and Threat-IP feed lists inside `/var/lib/hopak`.
pub const FEEDS_DIR: &str = "feeds";

/// Maximum accepted size of `edge.json` or an imported `.conf` file (`256 KiB`).
pub const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

/// Errors raised while loading, saving, or importing Edge Shield configuration or external WG secrets.
#[derive(Debug, thiserror::Error)]
pub enum EdgeFilesError {
    /// Failed reading or writing a file on disk.
    #[error("edge file I/O at {path}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Configuration file exceeded [`MAX_CONFIG_FILE_BYTES`].
    #[error("edge config {path} exceeds {MAX_CONFIG_FILE_BYTES} bytes")]
    TooLarge {
        /// File path.
        path: PathBuf,
    },
    /// Invalid JSON or field value inside `edge.json` or WireGuard `.conf`.
    #[error("invalid edge configuration: {reason}")]
    Parse {
        /// Human-readable reason (never includes secret bytes).
        reason: &'static str,
    },
}

/// Public (non-secret) metadata of a locally registered third-party WireGuard exit profile (`hpk-ext0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalExitProfile {
    /// Profile slug (`1..=32` lowercase alphanumerics/`-`/`_`).
    pub name: String,
    /// Provider WireGuard endpoint (`host:port` or `ip:port`).
    pub endpoint: String,
    /// Provider WireGuard peer public key.
    pub peer_public_key: WgPublicKey,
    /// Assigned local IPv4 address on `hpk-ext0` (e.g., `10.64.12.34/32`).
    pub address_v4: Ipv4Addr,
    /// Optional assigned local IPv6 address on `hpk-ext0`.
    pub address_v6: Option<Ipv6Addr>,
}

/// Root-only secret key material for one third-party WireGuard exit profile (`hpk-ext0`).
///
/// Wipes all secret bytes on drop and redacts [`fmt::Debug`] to public fingerprints only (`AGENTS.md`).
pub struct ExternalWgSecret {
    private_key: WgSecretKey,
    preshared_key: Option<Psk>,
}

impl ExternalWgSecret {
    /// Builds a secret bundle from validated key types.
    pub const fn new(private_key: WgSecretKey, preshared_key: Option<Psk>) -> Self {
        Self {
            private_key,
            preshared_key,
        }
    }

    /// The provider-assigned WireGuard private key for `hpk-ext0`.
    #[inline]
    pub const fn private_key(&self) -> &WgSecretKey {
        &self.private_key
    }

    /// Optional preshared key for `hpk-ext0`.
    #[inline]
    pub const fn preshared_key(&self) -> Option<&Psk> {
        self.preshared_key.as_ref()
    }

    /// Consumes this secret bundle, moving its non-cloneable key material into a netlink configure call.
    #[inline]
    pub fn into_parts(self) -> (WgSecretKey, Option<Psk>) {
        (self.private_key, self.preshared_key)
    }
}

impl fmt::Debug for ExternalWgSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalWgSecret")
            .field("public_key", &self.private_key.public_key())
            .field("has_psk", &self.preshared_key.is_some())
            .finish()
    }
}

/// One local threat or ad-block feed source path + category label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedSource {
    /// Short identifier (e.g., `"hagezi-multi"`, `"urlhaus"`).
    pub name: String,
    /// Local path on disk inside `/var/lib/hopak/feeds/` (updated out-of-band or via CLI).
    pub path: PathBuf,
    /// Category string (`"ads"`, `"trackers"`, `"telemetry"`, `"malware"`, `"phishing"`, `"c2"`,
    /// `"threat_ip"`).
    pub category: String,
}

/// Complete local Edge Shield settings persisted in `/var/lib/hopak/edge.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSettings {
    /// Operating posture (`off`, `monitor`, or `enforce`).
    pub mode: EdgeMode,
    /// Upstream ISP WAN interface name (e.g., `"eth0"`).
    pub wan_if: String,
    /// Downstream home LAN interface name (e.g., `"eth1"`).
    pub lan_if: String,
    /// Home LAN IPv4 prefix (e.g., `192.168.50.0/24` or `172.16.87.0/30`).
    pub lan_cidr: IpNet,
    /// Router's own IPv4 gateway address on `lan_if`.
    pub lan_gw_ip: Ipv4Addr,
    /// Eero topology (`bridge` or `nat_downstream`).
    pub lan_topology: LanTopology,
    /// Outage posture (`open` default, or `closed` hard kill switch).
    pub fail_mode: FailMode,
    /// IPv6 handling (`block_lan_leak` default, or `tunnel`).
    pub ipv6_mode: Ipv6Mode,
    /// Whether to intercept hardcoded LAN port-53 DNS and block `DoT`/`DoH` bypasses.
    pub enforce_dns: bool,
    /// Whether LAN clients can reach Hopak mesh prefixes (`false` = zero-trust isolation).
    pub allow_lan_to_mesh: bool,
    /// Optional Xfinity cable modem diagnostics UI IPv4 (e.g., `192.168.100.1`).
    pub modem_ui_ip: Option<Ipv4Addr>,
    /// Upstream DNS servers queried through the active exit tunnel (or WAN in fail-open).
    pub upstream_dns: Vec<SocketAddr>,
    /// Explicit per-device LAN IPv4 WAN bypass entries.
    pub bypass_v4: Vec<IpNet>,
    /// Explicit LAN IPv4 admin entries.
    pub admin_v4: Vec<IpNet>,
    /// Explicit LAN IPv4 entries exempt from transparent port-53 DNS interception.
    pub dns_bypass_v4: Vec<IpNet>,
    /// Explicit LAN IPv6 entries exempt from transparent port-53 DNS interception.
    pub dns_bypass_v6: Vec<IpNet>,
    /// Known public `DoH` resolver IPv4 addresses blocked when `enforce_dns == true`.
    pub doh_v4: Vec<Ipv4Addr>,
    /// Known public `DoH` resolver IPv6 addresses blocked when `enforce_dns == true`.
    pub doh_v6: Vec<Ipv6Addr>,
    /// Domain suffixes permitted to return private/LAN IPs despite DNS rebinding guard.
    pub rebind_allow: Vec<String>,
    /// Operator allowlisted domains (highest precedence in `DomainFilter`).
    pub allowlist_domains: Vec<String>,
    /// Operator manually blocked domains.
    pub blocklist_domains: Vec<String>,
    /// Registered third-party WireGuard exit profiles (`hpk-ext0`).
    pub ext_exits: Vec<ExternalExitProfile>,
    /// Local threat and ad-block feed files.
    pub feeds: Vec<FeedSource>,
}

impl Default for EdgeSettings {
    fn default() -> Self {
        Self {
            mode: EdgeMode::Off,
            wan_if: String::from("eth0"),
            lan_if: String::from("eth1"),
            lan_cidr: IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 24).unwrap_or(IpNet::DEFAULT_V4),
            lan_gw_ip: Ipv4Addr::new(192, 168, 50, 1),
            lan_topology: LanTopology::Bridge,
            fail_mode: FailMode::Open,
            ipv6_mode: Ipv6Mode::BlockLanLeak,
            enforce_dns: true,
            allow_lan_to_mesh: false,
            modem_ui_ip: None,
            upstream_dns: vec![
                SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
                SocketAddr::from((Ipv4Addr::new(9, 9, 9, 9), 53)),
            ],
            bypass_v4: Vec::new(),
            admin_v4: Vec::new(),
            dns_bypass_v4: Vec::new(),
            dns_bypass_v6: Vec::new(),
            doh_v4: DEFAULT_DOH_V4.to_vec(),
            doh_v6: DEFAULT_DOH_V6.to_vec(),
            rebind_allow: Vec::new(),
            allowlist_domains: Vec::new(),
            blocklist_domains: Vec::new(),
            ext_exits: Vec::new(),
            feeds: Vec::new(),
        }
    }
}

impl EdgeSettings {
    /// Builds a Ring-1 [`EdgeConfig`] merging owner-signed Hopak exits with local third-party WG profiles.
    pub fn to_core_config(&self, hopak_exits: &[hopak_proto::NodeId]) -> EdgeConfig {
        let mut exits: Vec<ExitTarget> = hopak_exits.iter().copied().map(ExitTarget::Hopak).collect();
        for ext in &self.ext_exits {
            if let Ok(target) = ExitTarget::external(&ext.name) {
                exits.push(target);
            }
        }
        EdgeConfig {
            mode: self.mode,
            lan_topology: self.lan_topology,
            fail_mode: self.fail_mode,
            ipv6_mode: self.ipv6_mode,
            exits,
            bypass_v4: self.bypass_v4.clone(),
            admin_v4: self.admin_v4.clone(),
            dns_bypass_v4: self.dns_bypass_v4.clone(),
            modem_ui_ip: self.modem_ui_ip,
            suspect_misses: DEFAULT_SUSPECT_MISSES,
            failover_grace: DEFAULT_FAILOVER_GRACE,
            recovery_hold: DEFAULT_RECOVERY_HOLD,
        }
    }

    /// Loads `edge.json` from `state_dir`, returning [`EdgeSettings::default`] (mode `off`) when absent.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeFilesError`] if the file exists but cannot be read or parsed cleanly.
    pub fn load(state_dir: &Path) -> Result<Self, EdgeFilesError> {
        let path = state_dir.join(EDGE_CONFIG_FILE);
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => return Err(EdgeFilesError::Io { path, source }),
        };
        if meta.len() > MAX_CONFIG_FILE_BYTES {
            return Err(EdgeFilesError::TooLarge { path });
        }
        let text = fs::read_to_string(&path).map_err(|source| EdgeFilesError::Io {
            path: path.clone(),
            source,
        })?;
        let val: Value = serde_json::from_str(&text).map_err(|_err| EdgeFilesError::Parse {
            reason: "malformed JSON",
        })?;
        Self::from_json(&val)
    }

    /// Saves `edge.json` atomically (`0600`, CSPRNG temp file + `O_NOFOLLOW` + `sync_all` + `rename`).
    ///
    /// # Errors
    ///
    /// Returns [`EdgeFilesError::Io`] on write or rename failure.
    pub fn save(&self, state_dir: &Path) -> Result<(), EdgeFilesError> {
        let path = state_dir.join(EDGE_CONFIG_FILE);
        let bytes = serde_json::to_vec_pretty(&self.to_json()).map_err(|_err| EdgeFilesError::Parse {
            reason: "JSON encode failed",
        })?;
        files::write_atomic(&path, &bytes).map_err(|source| EdgeFilesError::Io { path, source })
    }

    /// Returns `true` if a `"threat_ip"` feed with exact identifier `name` is currently enabled.
    pub fn has_threat_feed(&self, name: &str) -> bool {
        self.feeds
            .iter()
            .any(|f| f.category == "threat_ip" && f.name == name)
    }

    /// Enables a curated Threat-IP preset by ID (`spamhaus-drop`, `spamhaus-dropv6`, `feodo-c2`,
    /// `firehol-l1`, `et-compromised`, `cins-army`), pointing it at `<state_dir>/feeds/<id>.netset`.
    ///
    /// Returns `Ok(true)` if newly added, or `Ok(false)` if already present (updating its path if needed).
    ///
    /// # Errors
    ///
    /// Returns [`EdgeFilesError::Parse`] if `preset_id` is not a known built-in preset.
    pub fn enable_threat_feed_preset(
        &mut self,
        state_dir: &Path,
        preset_id: &str,
    ) -> Result<bool, EdgeFilesError> {
        let preset = hopak_core::edge::find_preset(preset_id).ok_or(EdgeFilesError::Parse {
            reason: "unknown threat feed preset",
        })?;
        let target_path = state_dir.join(FEEDS_DIR).join(preset.filename);
        if let Some(existing) = self
            .feeds
            .iter_mut()
            .find(|f| f.category == "threat_ip" && f.name == preset.id)
        {
            existing.path = target_path;
            return Ok(false);
        }
        self.feeds.push(FeedSource {
            name: preset.id.to_owned(),
            path: target_path,
            category: String::from("threat_ip"),
        });
        Ok(true)
    }

    /// Enables all default-safe Tier-1 Threat-IP presets (`spamhaus-drop`, `spamhaus-dropv6`, `feodo-c2`),
    /// returning how many presets were newly added.
    pub fn enable_default_threat_feeds(&mut self, state_dir: &Path) -> usize {
        let mut added = 0_usize;
        for preset in hopak_core::edge::tier1_presets() {
            if self
                .enable_threat_feed_preset(state_dir, preset.id)
                .unwrap_or(false)
            {
                added = added.saturating_add(1);
            }
        }
        added
    }

    /// Enables a validated local Threat-IP feed file under a safe slug name and absolute non-traversal path.
    ///
    /// Returns `Ok(true)` if newly added or `Ok(false)` if updated in place.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeFilesError::Parse`] if `name` is not a valid lowercase slug or `path` is relative or
    /// contains `..` parent traversal segments.
    pub fn enable_local_threat_feed(&mut self, name: &str, path: &Path) -> Result<bool, EdgeFilesError> {
        if !is_valid_feed_name(name) {
            return Err(EdgeFilesError::Parse {
                reason: "invalid feed name (expected 1..=64 lowercase ASCII alphanumerics, '-', or '_')",
            });
        }
        if !is_safe_local_feed_path(path) {
            return Err(EdgeFilesError::Parse {
                reason: "local feed path must be absolute and contain no '..' components",
            });
        }
        if let Some(existing) = self
            .feeds
            .iter_mut()
            .find(|f| f.category == "threat_ip" && f.name == name)
        {
            existing.path = path.to_path_buf();
            return Ok(false);
        }
        self.feeds.push(FeedSource {
            name: name.to_owned(),
            path: path.to_path_buf(),
            category: String::from("threat_ip"),
        });
        Ok(true)
    }

    /// Disables a `"threat_ip"` feed by name. Returns `true` if an entry was removed.
    pub fn disable_threat_feed(&mut self, name: &str) -> bool {
        let before = self.feeds.len();
        self.feeds
            .retain(|f| !(f.category == "threat_ip" && f.name == name));
        self.feeds.len() < before
    }

    /// Serializes settings into a JSON value (contains zero private keys or secrets).
    pub fn to_json(&self) -> Value {
        let ext_json: Vec<Value> = self
            .ext_exits
            .iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "endpoint": e.endpoint,
                    "peer_public_key": e.peer_public_key.to_string(),
                    "address_v4": e.address_v4.to_string(),
                    "address_v6": e.address_v6.map(|v| v.to_string()),
                })
            })
            .collect();
        let feeds_json: Vec<Value> = self
            .feeds
            .iter()
            .map(|f| {
                json!({
                    "name": f.name,
                    "path": f.path.to_string_lossy(),
                    "category": f.category,
                })
            })
            .collect();
        json!({
            "mode": self.mode.to_string(),
            "wan_if": self.wan_if,
            "lan_if": self.lan_if,
            "lan_cidr": self.lan_cidr.to_string(),
            "lan_gw_ip": self.lan_gw_ip.to_string(),
            "lan_topology": self.lan_topology.to_string(),
            "fail_mode": self.fail_mode.to_string(),
            "ipv6_mode": self.ipv6_mode.to_string(),
            "enforce_dns": self.enforce_dns,
            "allow_lan_to_mesh": self.allow_lan_to_mesh,
            "modem_ui_ip": self.modem_ui_ip.map(|ip| ip.to_string()),
            "upstream_dns": self.upstream_dns.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "bypass_v4": self.bypass_v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "admin_v4": self.admin_v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "dns_bypass_v4": self.dns_bypass_v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "dns_bypass_v6": self.dns_bypass_v6.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "doh_v4": self.doh_v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "doh_v6": self.doh_v6.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "rebind_allow": self.rebind_allow,
            "allowlist_domains": self.allowlist_domains,
            "blocklist_domains": self.blocklist_domains,
            "ext_exits": ext_json,
            "feeds": feeds_json,
        })
    }

    fn from_json(val: &Value) -> Result<Self, EdgeFilesError> {
        let obj = val.as_object().ok_or(EdgeFilesError::Parse {
            reason: "root must be JSON object",
        })?;
        let mut s = Self::default();
        if let Some(m) = get_str(obj, "mode") {
            s.mode = match m {
                "off" => EdgeMode::Off,
                "monitor" => EdgeMode::Monitor,
                "enforce" => EdgeMode::Enforce,
                _ => {
                    return Err(EdgeFilesError::Parse {
                        reason: "unknown mode",
                    });
                }
            };
        }
        if let Some(w) = get_str(obj, "wan_if") {
            w.clone_into(&mut s.wan_if);
        }
        if let Some(l) = get_str(obj, "lan_if") {
            l.clone_into(&mut s.lan_if);
        }
        if let Some(c) = get_str(obj, "lan_cidr") {
            s.lan_cidr = parse_ipnet(c).ok_or(EdgeFilesError::Parse {
                reason: "invalid lan_cidr",
            })?;
        }
        if let Some(gw) = get_str(obj, "lan_gw_ip") {
            s.lan_gw_ip = gw.parse().map_err(|_err| EdgeFilesError::Parse {
                reason: "invalid lan_gw_ip",
            })?;
        }
        if let Some(t) = get_str(obj, "lan_topology") {
            s.lan_topology = match t {
                "bridge" => LanTopology::Bridge,
                "nat_downstream" => LanTopology::NatDownstream,
                _ => {
                    return Err(EdgeFilesError::Parse {
                        reason: "unknown lan_topology",
                    });
                }
            };
        }
        if let Some(f) = get_str(obj, "fail_mode") {
            s.fail_mode = match f {
                "open" => FailMode::Open,
                "closed" => FailMode::Closed,
                _ => {
                    return Err(EdgeFilesError::Parse {
                        reason: "unknown fail_mode",
                    });
                }
            };
        }
        if let Some(v6) = get_str(obj, "ipv6_mode") {
            s.ipv6_mode = match v6 {
                "block_lan_leak" => Ipv6Mode::BlockLanLeak,
                "tunnel" => Ipv6Mode::Tunnel,
                _ => {
                    return Err(EdgeFilesError::Parse {
                        reason: "unknown ipv6_mode",
                    });
                }
            };
        }
        if let Some(b) = obj.get("enforce_dns").and_then(Value::as_bool) {
            s.enforce_dns = b;
        }
        if let Some(b) = obj.get("allow_lan_to_mesh").and_then(Value::as_bool) {
            s.allow_lan_to_mesh = b;
        }
        if let Some(m) = get_str(obj, "modem_ui_ip") {
            s.modem_ui_ip = Some(m.parse().map_err(|_err| EdgeFilesError::Parse {
                reason: "invalid modem_ui_ip",
            })?);
        }
        parse_edge_lists(&mut s, obj)?;
        Ok(s)
    }
}

fn parse_edge_lists(s: &mut EdgeSettings, obj: &Map<String, Value>) -> Result<(), EdgeFilesError> {
    if let Some(arr) = obj.get("bypass_v4").and_then(Value::as_array) {
        s.bypass_v4 = parse_ipnet_array(arr)?;
    }
    if let Some(arr) = obj.get("admin_v4").and_then(Value::as_array) {
        s.admin_v4 = parse_ipnet_array(arr)?;
    }
    if let Some(arr) = obj.get("dns_bypass_v4").and_then(Value::as_array) {
        s.dns_bypass_v4 = parse_ipnet_array(arr)?;
    }
    if let Some(arr) = obj.get("dns_bypass_v6").and_then(Value::as_array) {
        s.dns_bypass_v6 = parse_ipnet_array(arr)?;
    }
    if let Some(arr) = obj.get("doh_v4").and_then(Value::as_array) {
        s.doh_v4 = parse_ipv4_array(arr)?;
    }
    if let Some(arr) = obj.get("doh_v6").and_then(Value::as_array) {
        s.doh_v6 = parse_ipv6_array(arr)?;
    }
    if let Some(arr) = obj.get("ext_exits").and_then(Value::as_array) {
        s.ext_exits = parse_ext_exits_array(arr)?;
    }
    if let Some(arr) = obj.get("allowlist_domains").and_then(Value::as_array) {
        s.allowlist_domains = parse_string_array(arr);
    }
    if let Some(arr) = obj.get("blocklist_domains").and_then(Value::as_array) {
        s.blocklist_domains = parse_string_array(arr);
    }
    if let Some(arr) = obj.get("rebind_allow").and_then(Value::as_array) {
        s.rebind_allow = parse_string_array(arr);
    }
    if let Some(arr) = obj.get("upstream_dns").and_then(Value::as_array) {
        let mut ups = Vec::new();
        for item in arr {
            if let Some(txt) = item.as_str()
                && let Ok(addr) = txt.parse::<SocketAddr>()
            {
                ups.push(addr);
            }
        }
        if !ups.is_empty() {
            s.upstream_dns = ups;
        }
    }
    if let Some(arr) = obj.get("feeds").and_then(Value::as_array) {
        for item in arr {
            if let Some(fobj) = item.as_object()
                && let (Some(name), Some(path), Some(category)) = (
                    get_str(fobj, "name"),
                    get_str(fobj, "path"),
                    get_str(fobj, "category"),
                )
            {
                s.feeds.push(FeedSource {
                    name: name.to_owned(),
                    path: PathBuf::from(path),
                    category: category.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Persists a third-party WireGuard profile's secret key (`32` bytes private key + optional `32` bytes PSK)
/// to `/var/lib/hopak/ext-exits/<name>.key` with mode `0600` atomically, wiping temporary buffers.
///
/// # Errors
///
/// Returns [`EdgeFilesError`] on invalid slug or disk failure.
pub fn save_external_wg_secret(
    state_dir: &Path,
    name: &str,
    secret: &ExternalWgSecret,
) -> Result<PathBuf, EdgeFilesError> {
    let _ = ExitTarget::external(name).map_err(|_err| EdgeFilesError::Parse {
        reason: "invalid external exit slug",
    })?;
    let dir = state_dir.join(EXT_EXITS_DIR);
    files::ensure_dir(&dir).map_err(|source| EdgeFilesError::Io {
        path: dir.clone(),
        source,
    })?;
    let path = dir.join(format!("{name}.key"));
    let mut raw = Zeroizing::new(Vec::with_capacity(64));
    raw.extend_from_slice(secret.private_key().expose_bytes());
    if let Some(psk) = secret.preshared_key() {
        raw.extend_from_slice(psk.expose_bytes());
    }
    files::write_atomic(&path, &raw).map_err(|source| EdgeFilesError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(path)
}

/// Loads a third-party WireGuard profile's secret key from `/var/lib/hopak/ext-exits/<name>.key`.
///
/// # Errors
///
/// Returns [`EdgeFilesError`] if missing, wrong length (neither 32 nor 64 bytes), or unreadable.
pub fn load_external_wg_secret(state_dir: &Path, name: &str) -> Result<ExternalWgSecret, EdgeFilesError> {
    let _ = ExitTarget::external(name).map_err(|_err| EdgeFilesError::Parse {
        reason: "invalid external exit slug",
    })?;
    let path = state_dir.join(EXT_EXITS_DIR).join(format!("{name}.key"));
    let read = files::read_bounded_secret(&path, 64).map_err(|source| EdgeFilesError::Io {
        path: path.clone(),
        source,
    })?;
    let raw = match read {
        Some(Bounded::Read(bytes)) => bytes,
        Some(Bounded::TooLong(_)) => {
            return Err(EdgeFilesError::Parse {
                reason: "external WG key file must be 32 or 64 bytes",
            });
        }
        None => {
            return Err(EdgeFilesError::Io {
                path,
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "external WG key missing"),
            });
        }
    };
    match raw.len() {
        32 => {
            let mut key = Zeroizing::new([0_u8; 32]);
            key.copy_from_slice(&raw);
            Ok(ExternalWgSecret::new(WgSecretKey::from_bytes(&key), None))
        }
        64 => {
            let (left, right) = raw.split_at(32);
            let mut key = Zeroizing::new([0_u8; 32]);
            let mut psk_bytes = Zeroizing::new([0_u8; 32]);
            key.copy_from_slice(left);
            psk_bytes.copy_from_slice(right);
            Ok(ExternalWgSecret::new(
                WgSecretKey::from_bytes(&key),
                Some(Psk::from_bytes(&psk_bytes)),
            ))
        }
        _ => Err(EdgeFilesError::Parse {
            reason: "external WG key file must be 32 or 64 bytes",
        }),
    }
}

/// Wipes and deletes `/var/lib/hopak/ext-exits/<name>.key` if present.
///
/// # Errors
///
/// Returns [`EdgeFilesError`] on invalid profile name or filesystem failure.
pub fn delete_external_wg_secret(state_dir: &Path, name: &str) -> Result<(), EdgeFilesError> {
    if hopak_core::edge::ExitTarget::external(name).is_err() {
        return Err(EdgeFilesError::Parse {
            reason: "invalid external exit name",
        });
    }
    let path = state_dir.join(EXT_EXITS_DIR).join(format!("{name}.key"));
    if !path.exists() {
        return Ok(());
    }
    let _ignored = fs::write(&path, [0_u8; 64]);
    fs::remove_file(&path).map_err(|source| EdgeFilesError::Io { path, source })
}

/// Parses a standard WireGuard `.conf` file (`[Interface]` + `[Peer]`) into public
/// [`ExternalExitProfile`] metadata and a zeroizing [`ExternalWgSecret`] bundle.
///
/// # Errors
///
/// Returns [`EdgeFilesError::Parse`] if any required WireGuard key, endpoint, or address is missing
/// or malformed (error text never includes private key bytes).
pub fn import_wireguard_conf(
    name: &str,
    text: &str,
) -> Result<(ExternalExitProfile, ExternalWgSecret), EdgeFilesError> {
    if hopak_core::edge::ExitTarget::external(name).is_err() {
        return Err(EdgeFilesError::Parse {
            reason: "invalid external exit name",
        });
    }
    if text.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(EdgeFilesError::Parse {
            reason: "WireGuard config exceeds maximum size",
        });
    }
    let parsed = parse_wg_conf_fields(text)?;
    let profile = ExternalExitProfile {
        name: name.to_owned(),
        endpoint: parsed.endpoint,
        peer_public_key: parsed.peer_public_key,
        address_v4: parsed.address_v4,
        address_v6: parsed.address_v6,
    };
    Ok((profile, ExternalWgSecret::new(parsed.private_key, parsed.psk)))
}

struct ParsedWgConf {
    private_key: WgSecretKey,
    psk: Option<Psk>,
    peer_public_key: WgPublicKey,
    endpoint: String,
    address_v4: Ipv4Addr,
    address_v6: Option<Ipv6Addr>,
}

fn parse_wg_conf_fields(text: &str) -> Result<ParsedWgConf, EdgeFilesError> {
    let mut section = "";
    let mut private_key: Option<WgSecretKey> = None;
    let mut psk: Option<Psk> = None;
    let mut peer_public_key: Option<WgPublicKey> = None;
    let mut endpoint: Option<String> = None;
    let mut address_v4: Option<Ipv4Addr> = None;
    let mut address_v6: Option<Ipv6Addr> = None;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']).trim();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section.to_ascii_lowercase().as_str(), key.as_str()) {
            ("interface", "privatekey") => {
                let mut raw = decode_wg_b64_32(val).ok_or(EdgeFilesError::Parse {
                    reason: "invalid Interface.PrivateKey",
                })?;
                let sk = WgSecretKey::from_bytes(&raw);
                raw.zeroize();
                private_key = Some(sk);
            }
            ("interface", "address") => {
                for item in val.split(',') {
                    let ip_part = item.trim().split('/').next().unwrap_or("").trim();
                    if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
                        address_v4 = Some(v4);
                    } else if let Ok(v6) = ip_part.parse::<Ipv6Addr>() {
                        address_v6 = Some(v6);
                    }
                }
            }
            ("peer", "publickey") => {
                peer_public_key = Some(val.parse::<WgPublicKey>().map_err(|_err| EdgeFilesError::Parse {
                    reason: "invalid Peer.PublicKey",
                })?);
            }
            ("peer", "presharedkey") => {
                let mut raw = decode_wg_b64_32(val).ok_or(EdgeFilesError::Parse {
                    reason: "invalid Peer.PresharedKey",
                })?;
                let parsed = Psk::from_bytes(&raw);
                raw.zeroize();
                psk = Some(parsed);
            }
            ("peer", "endpoint") if !val.is_empty() => {
                endpoint = Some(val.to_owned());
            }
            _ => {}
        }
    }
    Ok(ParsedWgConf {
        private_key: private_key.ok_or(EdgeFilesError::Parse {
            reason: "missing Interface.PrivateKey",
        })?,
        psk,
        peer_public_key: peer_public_key.ok_or(EdgeFilesError::Parse {
            reason: "missing Peer.PublicKey",
        })?,
        endpoint: endpoint.ok_or(EdgeFilesError::Parse {
            reason: "missing Peer.Endpoint",
        })?,
        address_v4: address_v4.ok_or(EdgeFilesError::Parse {
            reason: "missing IPv4 Interface.Address",
        })?,
        address_v6,
    })
}

fn decode_wg_b64_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 44 || bytes.get(43) != Some(&b'=') {
        return None;
    }
    let mut out = [0_u8; 32];
    let mut out_idx = 0_usize;
    let (chunks, rem) = bytes.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    for &[c0, c1, c2, c3] in chunks {
        let a = b64_val(c0)?;
        let b = b64_val(c1)?;
        let c = b64_val(c2)?;
        if c3 == b'=' {
            if out_idx != 30 || (c & 0x03) != 0 {
                return None;
            }
            *out.get_mut(30)? = (a << 2) | (b >> 4);
            *out.get_mut(31)? = (b << 4) | (c >> 2);
            return Some(out);
        }
        let d = b64_val(c3)?;
        *out.get_mut(out_idx)? = (a << 2) | (b >> 4);
        *out.get_mut(out_idx.checked_add(1)?)? = (b << 4) | (c >> 2);
        *out.get_mut(out_idx.checked_add(2)?)? = (c << 6) | d;
        out_idx = out_idx.checked_add(3)?;
    }
    None
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn get_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn parse_ipv4_array(arr: &[Value]) -> Result<Vec<Ipv4Addr>, EdgeFilesError> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let txt = item.as_str().ok_or(EdgeFilesError::Parse {
            reason: "invalid doh_v4 entry",
        })?;
        let ip: Ipv4Addr = txt.parse().map_err(|_err| EdgeFilesError::Parse {
            reason: "invalid doh_v4 entry",
        })?;
        out.push(ip);
    }
    Ok(out)
}

fn parse_ipv6_array(arr: &[Value]) -> Result<Vec<Ipv6Addr>, EdgeFilesError> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let txt = item.as_str().ok_or(EdgeFilesError::Parse {
            reason: "invalid doh_v6 entry",
        })?;
        let ip: Ipv6Addr = txt.parse().map_err(|_err| EdgeFilesError::Parse {
            reason: "invalid doh_v6 entry",
        })?;
        out.push(ip);
    }
    Ok(out)
}

fn parse_ext_exits_array(arr: &[Value]) -> Result<Vec<ExternalExitProfile>, EdgeFilesError> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or(EdgeFilesError::Parse {
            reason: "ext_exits item must be object",
        })?;
        let name = get_str(obj, "name").ok_or(EdgeFilesError::Parse {
            reason: "ext_exits entry missing name",
        })?;
        let _ = ExitTarget::external(name).map_err(|_err| EdgeFilesError::Parse {
            reason: "invalid ext_exits name",
        })?;
        let endpoint = get_str(obj, "endpoint").ok_or(EdgeFilesError::Parse {
            reason: "ext_exits entry missing endpoint",
        })?;
        if endpoint.is_empty() {
            return Err(EdgeFilesError::Parse {
                reason: "empty ext_exits endpoint",
            });
        }
        let pk_str = get_str(obj, "peer_public_key").ok_or(EdgeFilesError::Parse {
            reason: "ext_exits entry missing peer_public_key",
        })?;
        let peer_public_key: WgPublicKey = pk_str.parse().map_err(|_err| EdgeFilesError::Parse {
            reason: "invalid ext_exits peer_public_key",
        })?;
        let addr4_str = get_str(obj, "address_v4").ok_or(EdgeFilesError::Parse {
            reason: "ext_exits entry missing address_v4",
        })?;
        let address_v4: Ipv4Addr = addr4_str.parse().map_err(|_err| EdgeFilesError::Parse {
            reason: "invalid ext_exits address_v4",
        })?;
        let address_v6 = match obj.get("address_v6") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.parse::<Ipv6Addr>().map_err(|_err| EdgeFilesError::Parse {
                reason: "invalid ext_exits address_v6",
            })?),
            Some(_) => {
                return Err(EdgeFilesError::Parse {
                    reason: "invalid ext_exits address_v6",
                });
            }
        };
        out.push(ExternalExitProfile {
            name: name.to_owned(),
            endpoint: endpoint.to_owned(),
            peer_public_key,
            address_v4,
            address_v6,
        });
    }
    Ok(out)
}

/// Parses an IPv4 or IPv6 CIDR string (`addr/prefix_len`) into an [`IpNet`].
pub(crate) fn parse_ipnet(text: &str) -> Option<IpNet> {
    let (addr_str, len_str) = text.split_once('/')?;
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix_len: u8 = len_str.parse().ok()?;
    IpNet::new(addr, prefix_len).ok()
}

fn parse_ipnet_array(arr: &[Value]) -> Result<Vec<IpNet>, EdgeFilesError> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(txt) = item.as_str() else {
            continue;
        };
        let net = parse_ipnet(txt).ok_or(EdgeFilesError::Parse {
            reason: "invalid CIDR entry",
        })?;
        out.push(net);
    }
    Ok(out)
}

fn parse_string_array(arr: &[Value]) -> Vec<String> {
    arr.iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

fn is_valid_feed_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

fn is_safe_local_feed_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    !path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// Default emergency fail-open duration when CLI omits `--ttl` (`30 min`).
pub const DEFAULT_CLI_EMERGENCY_TTL: Duration = Duration::from_mins(30);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_external_wg_secret_roundtrip_without_leaking_key_in_debug() {
        let dir = tempfile::tempdir().unwrap();
        let settings = EdgeSettings {
            mode: EdgeMode::Enforce,
            fail_mode: FailMode::Open,
            allowlist_domains: vec![String::from("safe.example")],
            ..Default::default()
        };
        settings.save(dir.path()).unwrap();

        let loaded = EdgeSettings::load(dir.path()).unwrap();
        assert_eq!(loaded, settings);

        let sk = WgSecretKey::from_bytes(&[0x42; 32]);
        let psk = Psk::from_bytes(&[0x99; 32]);
        let secret = ExternalWgSecret::new(sk, Some(psk));
        let dbg = format!("{secret:?}");
        assert!(
            !dbg.contains("4242"),
            "Debug must never expose raw key bytes: {dbg}"
        );
        assert!(dbg.contains("has_psk: true"));

        save_external_wg_secret(dir.path(), "mullvad-sea", &secret).unwrap();
        let reloaded = load_external_wg_secret(dir.path(), "mullvad-sea").unwrap();
        assert_eq!(
            reloaded.private_key().public_key(),
            secret.private_key().public_key()
        );
        assert!(reloaded.preshared_key().is_some());
    }

    #[test]
    fn settings_json_roundtrips_doh_v4_doh_v6_and_ext_exits() {
        let dir = tempfile::tempdir().unwrap();
        let peer_pk = WgSecretKey::from_bytes(&[0x33; 32]).public_key();
        let settings = EdgeSettings {
            mode: EdgeMode::Enforce,
            fail_mode: FailMode::Closed,
            ipv6_mode: Ipv6Mode::Tunnel,
            doh_v4: vec![Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2)],
            doh_v6: vec!["2001:db8::53".parse().unwrap()],
            dns_bypass_v6: vec![IpNet::new(IpAddr::V6("2001:db8:2::".parse().unwrap()), 64).unwrap()],
            ext_exits: vec![ExternalExitProfile {
                name: String::from("mullvad-sea"),
                endpoint: String::from("198.51.100.20:51820"),
                peer_public_key: peer_pk,
                address_v4: Ipv4Addr::new(10, 64, 12, 34),
                address_v6: Some("fc00:bbbb::1".parse().unwrap()),
            }],
            feeds: vec![FeedSource {
                name: String::from("feodo"),
                path: PathBuf::from("/var/lib/hopak/feeds/feodo.txt"),
                category: String::from("threat_ip"),
            }],
            ..Default::default()
        };
        settings.save(dir.path()).unwrap();
        let loaded = EdgeSettings::load(dir.path()).unwrap();
        assert_eq!(loaded, settings);

        // Missing doh_v4/doh_v6 keys in legacy edge.json inherit curated defaults.
        let legacy = json!({ "mode": "enforce" });
        let parsed = EdgeSettings::from_json(&legacy).unwrap();
        assert_eq!(parsed.doh_v4, DEFAULT_DOH_V4.to_vec());
        assert_eq!(parsed.doh_v6, DEFAULT_DOH_V6.to_vec());
    }

    #[test]
    fn threat_feed_preset_management_and_roundtrip_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = EdgeSettings::default();

        // Enable Tier-1 defaults idempotently.
        assert_eq!(settings.enable_default_threat_feeds(dir.path()), 3);
        assert_eq!(settings.enable_default_threat_feeds(dir.path()), 0);
        assert!(settings.has_threat_feed("spamhaus-drop"));
        assert!(settings.has_threat_feed("spamhaus-dropv6"));
        assert!(settings.has_threat_feed("feodo-c2"));
        assert!(!settings.has_threat_feed("firehol-l1"));

        // Enable Tier-2 preset and reject unknown presets.
        assert!(
            settings
                .enable_threat_feed_preset(dir.path(), "firehol-l1")
                .unwrap()
        );
        assert!(
            !settings
                .enable_threat_feed_preset(dir.path(), "firehol-l1")
                .unwrap()
        );
        let _err = settings
            .enable_threat_feed_preset(dir.path(), "https://evil.invalid/list")
            .unwrap_err();

        // Local feed validation rejects relative paths and `..` traversal.
        let _err = settings
            .enable_local_threat_feed("custom", Path::new("relative/list.txt"))
            .unwrap_err();
        let _err = settings
            .enable_local_threat_feed("custom", Path::new("/var/lib/hopak/../etc/passwd"))
            .unwrap_err();
        let _err = settings
            .enable_local_threat_feed("../bad", Path::new("/var/lib/hopak/feeds/ok.txt"))
            .unwrap_err();
        assert!(
            settings
                .enable_local_threat_feed("custom-local", Path::new("/var/lib/hopak/feeds/custom.netset"))
                .unwrap()
        );

        // Save and reload from disk.
        settings.save(dir.path()).unwrap();
        let mut loaded = EdgeSettings::load(dir.path()).unwrap();
        assert_eq!(loaded, settings);

        // Disable works cleanly and persists.
        assert!(loaded.disable_threat_feed("firehol-l1"));
        assert!(!loaded.disable_threat_feed("firehol-l1"));
        assert!(!loaded.has_threat_feed("firehol-l1"));
        loaded.save(dir.path()).unwrap();
        let reloaded = EdgeSettings::load(dir.path()).unwrap();
        assert!(!reloaded.has_threat_feed("firehol-l1"));
        assert!(reloaded.has_threat_feed("spamhaus-drop"));
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: None,
                ..proptest::test_runner::Config::default()
            })]

            #[test]
            fn edge_settings_json_round_trip(
                enforce in any::<bool>(),
                fail_closed in any::<bool>(),
                tunnel_v6 in any::<bool>(),
                doh_v4_octets in prop::collection::vec(any::<[u8; 4]>(), 0..6),
                doh_v6_octets in prop::collection::vec(any::<[u8; 16]>(), 0..4),
                ext_key_bytes in prop::collection::vec(any::<[u8; 32]>(), 0..3),
            ) {
                let ext_exits: Vec<ExternalExitProfile> = ext_key_bytes
                    .into_iter()
                    .enumerate()
                    .map(|(i, kb)| ExternalExitProfile {
                        name: format!("ext-{i}"),
                        endpoint: format!("198.51.100.{}:51820", i + 1),
                        peer_public_key: WgPublicKey::from_bytes(kb),
                        address_v4: Ipv4Addr::new(10, 64, 0, u8::try_from(i + 1).unwrap()),
                        address_v6: None,
                    })
                    .collect();
                let settings = EdgeSettings {
                    mode: if enforce { EdgeMode::Enforce } else { EdgeMode::Monitor },
                    fail_mode: if fail_closed { FailMode::Closed } else { FailMode::Open },
                    ipv6_mode: if tunnel_v6 { Ipv6Mode::Tunnel } else { Ipv6Mode::BlockLanLeak },
                    doh_v4: doh_v4_octets.into_iter().map(Ipv4Addr::from).collect(),
                    doh_v6: doh_v6_octets.into_iter().map(Ipv6Addr::from).collect(),
                    ext_exits,
                    ..Default::default()
                };
                let encoded = settings.to_json();
                let decoded = EdgeSettings::from_json(&encoded).unwrap();
                prop_assert_eq!(decoded, settings);
            }
        }
    }
}
