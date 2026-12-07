//! Privilege-separated CLI Threat-IP CIDR feed manager (`hopak edge feeds ...`, Ring 3).
//!
//! Keeps `hopakd` strictly sans-HTTP: this CLI module (and the hardened `hopak-edge-feeds.timer`
//! systemd unit) downloads enabled curated Threat-IP presets over TLS 1.3 (`rustls` + `aws-lc-rs`
//! `prefer-post-quantum`), enforces the built-in preset URL/host allowlist (zero SSRF), validates
//! every feed via Ring-1 [`parse_threat_ip_list`] (`>= 1` valid CIDR), atomically swaps
//! `/var/lib/hopak/feeds/<id>.netset` (`0644`, `O_NOFOLLOW`, `fsync` + `rename`) alongside its
//! `.meta.json` `ETag` sidecar, and notifies `hopakd` via `Req::EdgeFeedsCmd { action: "reload" }`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use hopak_core::edge::{
    MAX_THREAT_FEED_FILE_BYTES, THREAT_FEED_PRESETS, THREAT_FEED_STALE_SECS, ThreatFeedPreset, find_preset,
    parse_threat_ip_list,
};
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_update::CURRENT_VERSION;
use hopak_update::http::{ConditionalFetch, FeedHttpClient, load_system_roots};
use hopakd::LocalClient;
use hopakd::edge::config::{EdgeSettings, FEEDS_DIR};
use serde_json::{Value, json};

use crate::args::EdgeFeedsCommand;
use crate::untrusted::printable;

/// Hard per-preset HTTPS download timeout (`15 s`).
///
/// Prevents stalled upstream feed mirrors from blocking timer runs or interactive CLI updates.
pub const FEED_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Directory permission mode for `/var/lib/hopak/feeds` (`0755` so diagnostics and `hopakd` read cleanly).
const FEEDS_DIR_MODE: u32 = 0o755;

/// File permission mode for `/var/lib/hopak/feeds/<id>.netset` and `<id>.meta.json` (`0644`).
const FEED_FILE_MODE: u32 = 0o644;

/// Maximum sidecar `.meta.json` size read from disk (`16 KiB`).
const MAX_META_FILE_BYTES: u64 = 16 * 1024;

/// Linux `O_NOFOLLOW` flag matching `include/uapi/asm-generic/fcntl.h` and per-arch overrides.
#[cfg(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "m68k"
))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(not(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "m68k"
)))]
const O_NOFOLLOW: i32 = 0x20000;

/// Outcome of updating a single Threat-IP preset on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedUpdateOutcome {
    /// Upstream returned `304 Not Modified`; local `.netset` preserved and verified fresh.
    NotModified {
        /// Negotiated TLS 1.3 protocol and key-exchange group.
        tls_posture: String,
    },
    /// Upstream returned a validated feed that was atomically swapped onto disk.
    Updated {
        /// Valid IPv4 CIDRs parsed from the downloaded feed.
        cidr_v4: usize,
        /// Valid IPv6 CIDRs parsed from the downloaded feed.
        cidr_v6: usize,
        /// Rejected malformed/broad lines ignored during parsing.
        rejected_lines: usize,
        /// Negotiated TLS 1.3 protocol and key-exchange group.
        tls_posture: String,
    },
}

/// Dispatches `hopak edge feeds <subcommand>`.
///
/// # Errors
///
/// Returns an error if arguments are invalid, disk persistence fails, TLS 1.3 download/validation
/// fails, or `hopakd` rejects the reload RPC.
pub async fn run(sock: &Path, sub: EdgeFeedsCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match sub {
        EdgeFeedsCommand::Status => run_rpc(sock, "status", out).await,
        EdgeFeedsCommand::Reload => run_rpc(sock, "reload", out).await,
        EdgeFeedsCommand::List { state_dir, json } => run_list(&state_dir, json, out),
        EdgeFeedsCommand::Enable {
            preset,
            path,
            state_dir,
        } => run_enable(&state_dir, &preset, path.as_deref(), out),
        EdgeFeedsCommand::Disable { preset, state_dir } => run_disable(&state_dir, &preset, out),
        EdgeFeedsCommand::Update {
            preset,
            no_reload,
            state_dir,
        } => run_update(sock, &state_dir, preset.as_deref(), no_reload, out).await,
    }
}

async fn run_rpc(sock: &Path, action: &str, out: &mut impl Write) -> anyhow::Result<()> {
    let val = call_feeds_rpc(sock, action).await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

/// Collects the curated Tier-1 and Tier-2 Threat-IP feed preset metadata and local file stats.
pub(crate) fn collect_preset_rows(state_dir: &Path) -> Vec<Value> {
    let settings = EdgeSettings::load(state_dir).unwrap_or_default();
    let now = SystemTime::now();
    let mut rows = Vec::with_capacity(THREAT_FEED_PRESETS.len());

    for preset in THREAT_FEED_PRESETS {
        let enabled = settings.has_threat_feed(preset.id);
        let file_path = settings
            .feeds
            .iter()
            .find(|f| f.category == "threat_ip" && f.name == preset.id)
            .map_or_else(
                || state_dir.join(FEEDS_DIR).join(preset.filename),
                |f| f.path.clone(),
            );
        let stats = inspect_local_feed(&file_path, now);
        rows.push(json!({
            "id": preset.id,
            "name": preset.name,
            "tier": preset.tier.as_str(),
            "url": preset.url,
            "enabled": enabled,
            "path": file_path.to_string_lossy(),
            "exists": stats.exists,
            "cidr_v4": stats.cidr_v4,
            "cidr_v6": stats.cidr_v6,
            "age_secs": stats.age_secs,
            "stale": stats.stale,
            "description": preset.description,
        }));
    }
    rows
}

/// Enables a curated Threat-IP preset (`tier1` or a built-in preset ID) without accepting local paths.
pub(crate) fn enable_curated_preset(
    state_dir: &Path,
    preset: &str,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    run_enable(state_dir, preset, None, out)
}

/// Disables a configured Threat-IP preset in `edge.json`.
pub(crate) fn disable_preset(state_dir: &Path, preset: &str, out: &mut impl Write) -> anyhow::Result<()> {
    run_disable(state_dir, preset, out)
}

/// Downloads enabled (or single curated) Threat-IP presets over TLS 1.3 and reloads `hopakd`.
pub(crate) async fn update_presets(
    sock: &Path,
    state_dir: &Path,
    only_preset: Option<&str>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    run_update(sock, state_dir, only_preset, false, out).await
}

/// Triggers an atomic Threat-IP and DNS feed reload in `hopakd`.
pub(crate) async fn reload_feeds(sock: &Path) -> anyhow::Result<Value> {
    call_feeds_rpc(sock, "reload").await
}

fn run_list(state_dir: &Path, as_json: bool, out: &mut impl Write) -> anyhow::Result<()> {
    let rows = collect_preset_rows(state_dir);

    if as_json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({ "presets": rows }))?
        )?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<18} {:<6} {:<8} {:>7} {:>7} {:<8} DESCRIPTION",
        "PRESET", "TIER", "ENABLED", "CIDR_V4", "CIDR_V6", "STATE"
    )?;
    for row in &rows {
        let id = row.get("id").and_then(Value::as_str).unwrap_or("-");
        let tier = row.get("tier").and_then(Value::as_str).unwrap_or("-");
        let enabled = row.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        let exists = row.get("exists").and_then(Value::as_bool).unwrap_or(false);
        let c4 = row.get("cidr_v4").and_then(Value::as_u64).unwrap_or(0);
        let c6 = row.get("cidr_v6").and_then(Value::as_u64).unwrap_or(0);
        let stale = row.get("stale").and_then(Value::as_bool).unwrap_or(false);
        let desc = row.get("description").and_then(Value::as_str).unwrap_or("");
        let freshness = if !exists {
            "missing"
        } else if stale {
            "STALE"
        } else {
            "fresh"
        };
        writeln!(
            out,
            "{:<18} {:<6} {:<8} {:>7} {:>7} {:<8} {}",
            printable(id),
            tier,
            if enabled { "yes" } else { "no" },
            c4,
            c6,
            freshness,
            desc
        )?;
    }
    Ok(())
}

fn run_enable(
    state_dir: &Path,
    preset: &str,
    local_path: Option<&Path>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let mut settings = EdgeSettings::load(state_dir).unwrap_or_default();
    if let Some(path) = local_path {
        let added = settings
            .enable_local_threat_feed(preset, path)
            .with_context(|| format!("validating local threat feed {preset:?}"))?;
        settings
            .save(state_dir)
            .with_context(|| format!("saving edge.json in {}", state_dir.display()))?;
        let verb = if added { "Enabled" } else { "Updated" };
        writeln!(
            out,
            "{verb} local threat_ip feed {} -> {}.\nRun `hopak edge feeds reload` to apply.",
            printable(preset),
            printable(&path.to_string_lossy()),
        )?;
        return Ok(());
    }

    if preset.eq_ignore_ascii_case("tier1") {
        let added = settings.enable_default_threat_feeds(state_dir);
        settings
            .save(state_dir)
            .with_context(|| format!("saving edge.json in {}", state_dir.display()))?;
        writeln!(
            out,
            "Enabled Tier-1 Threat-IP presets (spamhaus-drop, spamhaus-dropv6, feodo-c2; {added} added).\n\
             Run `hopak edge feeds update` to download and activate them."
        )?;
        return Ok(());
    }

    let Some(meta) = find_preset(preset) else {
        let valid: Vec<&str> = THREAT_FEED_PRESETS.iter().map(|p| p.id).collect();
        bail!(
            "unknown preset {:?}; expected 'tier1', one of [{}], or pass --path for a local file",
            printable(preset),
            valid.join(", ")
        );
    };
    let added = settings
        .enable_threat_feed_preset(state_dir, meta.id)
        .with_context(|| format!("enabling preset {}", meta.id))?;
    settings
        .save(state_dir)
        .with_context(|| format!("saving edge.json in {}", state_dir.display()))?;
    if added {
        writeln!(
            out,
            "Enabled preset {} ({}, {}).\nRun `hopak edge feeds update --preset {}` to fetch and load it.",
            meta.id, meta.name, meta.tier, meta.id
        )?;
    } else {
        writeln!(out, "Preset {} is already enabled.", meta.id)?;
    }
    Ok(())
}

fn run_disable(state_dir: &Path, preset: &str, out: &mut impl Write) -> anyhow::Result<()> {
    let mut settings = EdgeSettings::load(state_dir).unwrap_or_default();
    let removed = settings.disable_threat_feed(preset);
    if !removed {
        writeln!(out, "Threat-IP feed {} was not enabled.", printable(preset))?;
        return Ok(());
    }
    settings
        .save(state_dir)
        .with_context(|| format!("saving edge.json in {}", state_dir.display()))?;
    writeln!(
        out,
        "Disabled threat_ip feed {}.\nRun `hopak edge feeds reload` to update hopakd.",
        printable(preset)
    )?;
    Ok(())
}

async fn run_update(
    sock: &Path,
    state_dir: &Path,
    only_preset: Option<&str>,
    no_reload: bool,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let settings = EdgeSettings::load(state_dir).unwrap_or_default();
    let targets: Vec<&'static ThreatFeedPreset> = if let Some(id) = only_preset {
        let Some(p) = find_preset(id) else {
            let valid: Vec<&str> = THREAT_FEED_PRESETS.iter().map(|p| p.id).collect();
            bail!(
                "unknown preset {:?}; allowed presets: {}",
                printable(id),
                valid.join(", ")
            );
        };
        vec![p]
    } else {
        THREAT_FEED_PRESETS
            .iter()
            .filter(|p| settings.has_threat_feed(p.id))
            .collect()
    };

    if targets.is_empty() {
        writeln!(
            out,
            "No curated Threat-IP presets are enabled.\n\
             Enable Tier-1 defaults with `hopak edge feeds enable tier1`."
        )?;
        return Ok(());
    }

    let roots = load_system_roots().context("loading system TLS CA certificates for Threat-IP feeds")?;

    let mut updated_any = false;
    let mut failures = 0_usize;
    for preset in targets {
        // Scope each preset's allowlist strictly to its own exact host so a compromised mirror cannot
        // redirect across presets (e.g., to multi-tenant `raw.githubusercontent.com`).
        let client = FeedHttpClient::with_roots(roots.clone(), vec![preset.host.to_owned()], CURRENT_VERSION)
            .with_context(|| format!("initializing TLS 1.3 client for {}", preset.id))?;
        match update_preset_with_client(&client, preset, preset.url, state_dir).await {
            Ok(FeedUpdateOutcome::Updated {
                cidr_v4,
                cidr_v6,
                rejected_lines,
                tls_posture,
            }) => {
                updated_any = true;
                writeln!(
                    out,
                    "updated {:<16} v4={:<6} v6={:<6} rejected={} tls={}",
                    preset.id,
                    cidr_v4,
                    cidr_v6,
                    rejected_lines,
                    printable(&tls_posture),
                )?;
            }
            Ok(FeedUpdateOutcome::NotModified { tls_posture }) => {
                writeln!(
                    out,
                    "unchanged {:<14} (304 Not Modified) tls={}",
                    preset.id,
                    printable(&tls_posture),
                )?;
            }
            Err(err) => {
                failures = failures.saturating_add(1);
                writeln!(out, "FAILED  {:<16} {err:#}", preset.id)?;
            }
        }
    }

    if !no_reload && updated_any {
        if sock.exists() {
            let reply = call_feeds_rpc(sock, "reload")
                .await
                .context("notifying hopakd to reload feeds")?;
            let c4 = reply.get("cidr_v4").and_then(Value::as_u64).unwrap_or(0);
            let c6 = reply.get("cidr_v6").and_then(Value::as_u64).unwrap_or(0);
            writeln!(out, "hopakd reloaded: active threat CIDRs v4={c4} v6={c6}")?;
        } else {
            writeln!(
                out,
                "note: hopakd socket {} not found; feeds saved on disk for next start",
                sock.display()
            )?;
        }
    }

    if failures > 0 {
        bail!("{failures} threat-IP feed update(s) failed");
    }
    Ok(())
}

/// Fetches one curated preset using `client`, validates it with [`parse_threat_ip_list`] (`>= 1` CIDR),
/// and atomically swaps `<state_dir>/feeds/<id>.netset` (`0644`) plus `<id>.meta.json`.
///
/// Exposed for integration testing against local TLS 1.3 mock servers; production callers always pass
/// `preset.url` from [`THREAT_FEED_PRESETS`].
///
/// # Errors
///
/// Returns an error if the TLS 1.3 download fails, the body is not valid UTF-8, zero valid CIDRs are
/// parsed, or atomic disk persistence fails.
pub async fn update_preset_with_client(
    client: &FeedHttpClient,
    preset: &'static ThreatFeedPreset,
    url: &str,
    state_dir: &Path,
) -> anyhow::Result<FeedUpdateOutcome> {
    let dir_buf = state_dir.to_path_buf();
    let (netset_path, meta_path, cached_etag) =
        tokio::task::spawn_blocking(move || prepare_preset_paths(&dir_buf, preset))
            .await
            .context("joining preset preparation task")??;

    let max_bytes = usize::try_from(MAX_THREAT_FEED_FILE_BYTES).unwrap_or(16 * 1024 * 1024);
    let fetched = client
        .get_conditional(url, cached_etag.as_deref(), max_bytes, FEED_FETCH_TIMEOUT)
        .await
        .with_context(|| format!("fetching {} from {}", preset.id, preset.host))?;

    tokio::task::spawn_blocking(move || commit_fetched_preset(preset, &netset_path, &meta_path, fetched))
        .await
        .context("joining preset persistence task")?
}

fn prepare_preset_paths(
    state_dir: &Path,
    preset: &ThreatFeedPreset,
) -> anyhow::Result<(PathBuf, PathBuf, Option<String>)> {
    let feeds_dir = state_dir.join(FEEDS_DIR);
    ensure_feeds_dir(&feeds_dir)
        .with_context(|| format!("preparing feeds directory {}", feeds_dir.display()))?;
    let netset_path = feeds_dir.join(preset.filename);
    let meta_path = feeds_dir.join(format!("{}.meta.json", preset.id));

    // Reject symlinks or non-regular files BEFORE fetching so `304 Not Modified` cannot silently pass
    // against a tampered symlink target.
    let netset_exists_regular = match fs::symlink_metadata(&netset_path) {
        Ok(meta) if meta.file_type().is_file() => true,
        Ok(_) => bail!(
            "destination feed path {} is not a regular file",
            netset_path.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting destination feed path {}", netset_path.display()));
        }
    };
    if let Ok(meta) = fs::symlink_metadata(&meta_path)
        && !meta.file_type().is_file()
    {
        bail!(
            "destination metadata path {} is not a regular file",
            meta_path.display()
        );
    }

    let cached_etag = if netset_exists_regular {
        read_cached_etag(&meta_path)
    } else {
        None
    };
    Ok((netset_path, meta_path, cached_etag))
}

fn commit_fetched_preset(
    preset: &ThreatFeedPreset,
    netset_path: &Path,
    meta_path: &Path,
    fetched: ConditionalFetch,
) -> anyhow::Result<FeedUpdateOutcome> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    match fetched {
        ConditionalFetch::NotModified { etag, tls_posture } => {
            refresh_netset_mtime(netset_path);
            let meta_json = json!({
                "preset": preset.id,
                "url": preset.url,
                "etag": etag,
                "checked_at_unix": now_unix,
                "tls_posture": tls_posture,
            });
            let bytes = serde_json::to_vec_pretty(&meta_json)?;
            write_atomic_0644(meta_path, &bytes)
                .with_context(|| format!("writing metadata {}", meta_path.display()))?;
            Ok(FeedUpdateOutcome::NotModified { tls_posture })
        }
        ConditionalFetch::Modified {
            bytes,
            etag,
            tls_posture,
        } => {
            let text = std::str::from_utf8(&bytes)
                .with_context(|| format!("preset {} body is not valid UTF-8", preset.id))?;
            let parsed = parse_threat_ip_list(text);
            if parsed.total_entries() == 0 {
                bail!(
                    "preset {} parsed 0 valid CIDRs (rejected {} lines); refusing to overwrite existing file",
                    preset.id,
                    parsed.rejected_lines
                );
            }
            write_atomic_0644(netset_path, &bytes)
                .with_context(|| format!("writing feed {}", netset_path.display()))?;
            let meta_json = json!({
                "preset": preset.id,
                "url": preset.url,
                "etag": etag,
                "updated_at_unix": now_unix,
                "checked_at_unix": now_unix,
                "cidr_v4": parsed.v4.len(),
                "cidr_v6": parsed.v6.len(),
                "rejected_lines": parsed.rejected_lines,
                "truncated": parsed.truncated,
                "tls_posture": tls_posture,
            });
            let meta_bytes = serde_json::to_vec_pretty(&meta_json)?;
            write_atomic_0644(meta_path, &meta_bytes)
                .with_context(|| format!("writing metadata {}", meta_path.display()))?;
            Ok(FeedUpdateOutcome::Updated {
                cidr_v4: parsed.v4.len(),
                cidr_v6: parsed.v6.len(),
                rejected_lines: parsed.rejected_lines,
                tls_posture,
            })
        }
    }
}

async fn call_feeds_rpc(sock: &Path, action: &str) -> anyhow::Result<Value> {
    let mut client = LocalClient::connect(sock)
        .await
        .with_context(|| format!("connecting to agent socket {}", sock.display()))?;
    let reply = client
        .request(&wire::LocalRequest::from(Req::EdgeFeedsCmd(wire::EdgeFeedsCmd {
            action: action.to_owned(),
        })))
        .await
        .context("edge feeds RPC failed")?;
    match reply.reply {
        Some(Reply::EdgeJson(body)) => {
            serde_json::from_str(&body.json).context("invalid JSON returned by hopakd edge feeds RPC")
        }
        Some(Reply::Notice(n)) => bail!("{}", printable(&n.text)),
        other => bail!("unexpected reply from hopakd: {other:?}"),
    }
}

struct LocalFeedStats {
    exists: bool,
    cidr_v4: usize,
    cidr_v6: usize,
    age_secs: Option<u64>,
    stale: bool,
}

fn inspect_local_feed(path: &Path, now: SystemTime) -> LocalFeedStats {
    let Ok(file) = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path) else {
        return LocalFeedStats {
            exists: false,
            cidr_v4: 0,
            cidr_v6: 0,
            age_secs: None,
            stale: false,
        };
    };
    let Ok(meta) = file.metadata() else {
        return LocalFeedStats {
            exists: false,
            cidr_v4: 0,
            cidr_v6: 0,
            age_secs: None,
            stale: false,
        };
    };
    if !meta.file_type().is_file() || meta.len() > MAX_THREAT_FEED_FILE_BYTES {
        return LocalFeedStats {
            exists: true,
            cidr_v4: 0,
            cidr_v6: 0,
            age_secs: None,
            stale: false,
        };
    }
    let age_secs = meta
        .modified()
        .ok()
        .and_then(|mtime| now.duration_since(mtime).ok())
        .map(|d| d.as_secs());
    let stale = age_secs.is_some_and(|age| age > THREAT_FEED_STALE_SECS);
    let mut bytes = Vec::new();
    let limit = MAX_THREAT_FEED_FILE_BYTES.saturating_add(1);
    let mut reader = std::io::Read::take(file, limit);
    if std::io::Read::read_to_end(&mut reader, &mut bytes).is_err() {
        return LocalFeedStats {
            exists: true,
            cidr_v4: 0,
            cidr_v6: 0,
            age_secs,
            stale,
        };
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return LocalFeedStats {
            exists: true,
            cidr_v4: 0,
            cidr_v6: 0,
            age_secs,
            stale,
        };
    };
    let parsed = parse_threat_ip_list(text);
    LocalFeedStats {
        exists: true,
        cidr_v4: parsed.v4.len(),
        cidr_v6: parsed.v6.len(),
        age_secs,
        stale,
    }
}

fn read_cached_etag(meta_path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(meta_path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_META_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_META_FILE_BYTES + 1), &mut buf).ok()?;
    let val: Value = serde_json::from_slice(&buf).ok()?;
    val.get("etag").and_then(Value::as_str).map(str::to_owned)
}

fn refresh_netset_mtime(path: &Path) {
    if let Ok(file) = OpenOptions::new().write(true).custom_flags(O_NOFOLLOW).open(path) {
        let _ignored = file.set_modified(SystemTime::now());
    }
}

fn ensure_feeds_dir(dir: &Path) -> std::io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(FEEDS_DIR_MODE)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "feeds path is not a real directory",
                ));
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn write_atomic_0644(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Reject symlink destination before swapping.
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination feed path is not a regular file",
        ));
    }
    let tmp = temporary_random(path)?;
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FEED_FILE_MODE)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(FEED_FILE_MODE))?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(err) = write_res {
        let _ignored = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ignored = fs::remove_file(&tmp);
        return Err(err);
    }
    sync_parent_dir(path)
}

fn temporary_random(path: &Path) -> std::io::Result<PathBuf> {
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|err| std::io::Error::other(format!("CSPRNG failed for feed temp file: {err}")))?;
    let mut suffix = String::with_capacity(21);
    suffix.push_str(".tmp.");
    for byte in nonce {
        let _ignored = std::fmt::Write::write_fmt(&mut suffix, format_args!("{byte:02x}"));
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    Ok(path.with_file_name(name))
}

fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(dir)?
        .sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_list_and_disable_presets_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        run_enable(dir.path(), "tier1", None, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("3 added"), "{text}");

        let mut list_out = Vec::new();
        run_list(dir.path(), true, &mut list_out).unwrap();
        let val: Value = serde_json::from_slice(&list_out).unwrap();
        let presets = val["presets"].as_array().unwrap();
        assert_eq!(presets.len(), THREAT_FEED_PRESETS.len());
        assert_eq!(presets[0]["id"], "spamhaus-drop");
        assert_eq!(presets[0]["enabled"], true);
        assert_eq!(presets[3]["id"], "firehol-l1");
        assert_eq!(presets[3]["enabled"], false);

        let mut dis_out = Vec::new();
        run_disable(dir.path(), "feodo-c2", &mut dis_out).unwrap();
        let settings = EdgeSettings::load(dir.path()).unwrap();
        assert!(!settings.has_threat_feed("feodo-c2"));
        assert!(settings.has_threat_feed("spamhaus-drop"));
    }

    #[test]
    fn write_atomic_0644_sets_mode_and_refuses_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("spamhaus-drop.netset");
        write_atomic_0644(&target, b"198.51.100.0/24\n").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let link = dir.path().join("link.netset");
        symlink(&target, &link).unwrap();
        assert!(write_atomic_0644(&link, b"203.0.113.0/24\n").is_err());
    }

    #[test]
    fn cli_parses_all_edge_feeds_subcommands_and_inspect_detects_staleness() {
        use clap::Parser as _;

        use crate::args::{Cli, Command, EdgeCommand};

        let parsed = Cli::try_parse_from(["hopak", "edge", "feeds", "list", "--json"]).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Edge(EdgeCommand::Feeds(EdgeFeedsCommand::List { json: true, .. }))
        ));

        let parsed = Cli::try_parse_from(["hopak", "edge", "feeds", "enable", "tier1"]).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Edge(EdgeCommand::Feeds(EdgeFeedsCommand::Enable {
                ref preset,
                ..
            })) if preset == "tier1"
        ));

        let parsed = Cli::try_parse_from([
            "hopak",
            "edge",
            "feeds",
            "update",
            "--preset",
            "spamhaus-drop",
            "--no-reload",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::Edge(EdgeCommand::Feeds(EdgeFeedsCommand::Update {
                preset: Some(ref p),
                no_reload: true,
                ..
            })) if p == "spamhaus-drop"
        ));

        let parsed = Cli::try_parse_from(["hopak", "edge", "feeds", "disable", "feodo-c2"]).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Edge(EdgeCommand::Feeds(EdgeFeedsCommand::Disable {
                ref preset,
                ..
            })) if preset == "feodo-c2"
        ));

        // Inspect local feed reports CIDR counts and flags >7d files as stale.
        let dir = tempfile::tempdir().unwrap();
        let feed_path = dir.path().join("spamhaus-drop.netset");
        fs::write(&feed_path, "198.51.100.0/24 ; SBL1\n2001:db8:abcd::/48 ; SBL2\n").unwrap();
        let fresh = inspect_local_feed(&feed_path, SystemTime::now());
        assert!(fresh.exists);
        assert_eq!(fresh.cidr_v4, 1);
        assert_eq!(fresh.cidr_v6, 1);
        assert!(!fresh.stale);

        let future = SystemTime::now() + Duration::from_secs(THREAT_FEED_STALE_SECS + 60);
        let stale = inspect_local_feed(&feed_path, future);
        assert!(stale.stale);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn update_preset_rejects_symlink_destination_before_fetch() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let feeds_dir = dir.path().join(FEEDS_DIR);
        fs::create_dir(&feeds_dir).unwrap();
        let target = dir.path().join("outside.txt");
        fs::write(&target, b"198.51.100.0/24\n").unwrap();
        let preset = find_preset("spamhaus-drop").unwrap();
        symlink(&target, feeds_dir.join(preset.filename)).unwrap();

        let client = FeedHttpClient::with_roots(
            hopak_update::http::load_system_roots().unwrap_or_else(|_| {
                // Fallback only if test host lacks CA bundle; symlink check runs before TLS connect.
                panic!("system roots unavailable");
            }),
            vec![preset.host.to_owned()],
            CURRENT_VERSION,
        )
        .unwrap();
        let err = update_preset_with_client(&client, preset, preset.url, dir.path())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "expected symlink rejection before fetch, got: {err:#}"
        );
    }
}
