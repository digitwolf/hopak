//! `hopak-update`: CNSA 2.0 post-quantum official GitHub auto-updater for Hopak (`digitwolf/hopak`,
//! `DESIGN.md` decision-log row 169; Ring 3).
//!
//! # Security & Architecture
//!
//! - **Sandboxed daemon separation:** `hopakd` keeps `ProtectSystem=strict` and never pulls updates or
//!   rewrites executables. Updates run exclusively through `hopak update` (interactively, from `hopak
//!   dash` / `hopak-web`, or via the opt-in `hopak-update.timer` systemd unit).
//! - **End-to-end CNSA 2.0 PQC:**
//!   1. **Transport:** TLS 1.3 only (`rustls` + `aws-lc-rs` `prefer-post-quantum` -> `X25519MLKEM768`
//!      / `MLKEM1024`), restricted to official GitHub release hosts.
//!   2. **Signatures:** `ML-DSA-87` (FIPS 204 Level 5) detached signature (`SHA384SUMS.mldsa87.sig`)
//!      bound to `(domain, release_tag, raw_SHA384SUMS)` verified **before** parsing `SHA384SUMS`.
//!   3. **Digests:** `SHA-384` streaming verification over downloaded `.deb` or `.tar.gz` artifacts
//!      matched in constant time against the verified manifest.
//! - **Crash-consistent install & automatic rollback:** snapshots existing binaries before upgrading,
//!   auto-detects `.deb` (`dpkg`) vs `.tar.gz` (atomic `fsync` + `rename`), restarts `hopakd` and
//!   `hopak-coord` (kernel WireGuard sessions stay up), and automatically rolls back if health checks
//!   fail.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests may panic to pinpoint assertion failures"
    )
)]

pub mod crypto;
pub mod http;
pub mod install;
pub mod state;

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use self::crypto::{
    CryptoError, MANIFEST_STALE_WARN_SECS, ReleasePublicKey, ReleaseSignature, SemVer,
    load_trusted_release_keys, verify_and_parse_manifest,
};
use self::http::{
    GitHubRelease, HttpError, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, OFFICIAL_REPO,
    PqcGitHubClient,
};
use self::install::{
    HOPAKD_UNIT, InstallError, ReleaseArch, detect_bin_dir, detect_install_method, install_deb,
    install_deb_downgrade, install_tarball, is_service_active, restart_services, timer_is_enabled,
    verify_post_update_health,
};
use self::state::{
    CachedUpdateState, DEFAULT_STATE_DIR, InstallMethodKind, RollbackRecord, SignatureStatus, StateError,
    UpdateLock, cache_installed_deb, capture_rollback_snapshot, ensure_private_dir, random_hex_nonce,
    read_cached_state, read_rollback_record, restore_rollback_snapshot, staging_dir_in,
    verified_rollback_deb, write_cached_state,
};

/// Filename of the CNSA 2.0 `SHA-384` release checksum manifest attached to every official release.
pub const SHA384SUMS_ASSET: &str = "SHA384SUMS";

/// Filename of the `ML-DSA-87` detached signature over `(tag, SHA384SUMS)` attached to every release.
pub const SHA384SUMS_SIG_ASSET: &str = "SHA384SUMS.mldsa87.sig";

/// Environment variable read by `hopak update sign` when `--key-file` is omitted (for CI secrets).
pub const SIGNING_SEED_ENV: &str = "HOPAK_RELEASE_MLDSA87_SEED";

/// Current compiled package version of Hopak.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Structured error enum returned by [`hopak-update`](crate) operations.
#[derive(Debug, Error)]
pub enum UpdateError {
    /// Post-quantum cryptographic verification, key parsing, or version comparison failed.
    #[error("PQC release verification failed")]
    Crypto {
        /// Underlying cryptographic error.
        #[from]
        source: CryptoError,
    },
    /// TLS 1.3 GitHub HTTPS transport or API error.
    #[error("GitHub release transport failed")]
    Http {
        /// Underlying HTTP/TLS error.
        #[from]
        source: HttpError,
    },
    /// Local state or rollback snapshot error.
    #[error("update state error")]
    State {
        /// Underlying state error.
        #[from]
        source: StateError,
    },
    /// Package installation, extraction, systemd, or health-check error.
    #[error("update installation error")]
    Install {
        /// Underlying install error.
        #[from]
        source: InstallError,
    },
    /// Required release asset was absent from the GitHub release.
    #[error("release {tag} is missing required asset {asset}")]
    MissingAsset {
        /// Release tag.
        tag: String,
        /// Missing asset filename.
        asset: String,
    },
    /// Release asset declared size exceeded the hard safety cap.
    #[error("release asset {asset} size {size} exceeds hard limit {limit} bytes")]
    AssetTooLarge {
        /// Asset filename.
        asset: String,
        /// Declared size in bytes.
        size: u64,
        /// Hard ceiling in bytes.
        limit: u64,
    },
    /// GitHub API returned a release tag that did not match the requested canonical tag.
    #[error("requested release tag {requested:?}, but API returned {returned:?}")]
    TagMismatch {
        /// Canonical tag requested by the caller.
        requested: String,
        /// Tag returned by the GitHub API.
        returned: String,
    },
    /// Refused downgrade below the monotonic highest verified version observed on this host.
    #[error(
        "refusing downgrade to {target} below highest previously verified version {high_water}; \
         pass both --version and --allow-downgrade to override"
    )]
    DowngradeBlocked {
        /// Candidate target version.
        target: String,
        /// Monotonic high-water version.
        high_water: String,
    },
    /// Refused a signed manifest carrying an older `# hopak-issued-at` timestamp than previously seen.
    #[error(
        "refusing manifest with issued-at timestamp {issued_at} older than highest seen {highest_issued_at}"
    )]
    ManifestRollback {
        /// Manifest timestamp offered by the server.
        issued_at: u64,
        /// Monotonic high-water manifest timestamp.
        highest_issued_at: u64,
    },
    /// Upgrade failed during install or post-update health check and triggered automatic rollback.
    #[error("upgrade to {target} failed; {rollback_note}")]
    RolledBack {
        /// Version that failed to install or pass health checks.
        target: String,
        /// Whether automatic rollback succeeded or also failed.
        rollback_note: String,
        /// Underlying install or health-check failure.
        #[source]
        source: InstallError,
    },
}

const _: () = {
    const fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<UpdateError>();
};

/// Runtime configuration for update operations (injectable for integration tests).
#[derive(Debug, Clone)]
pub struct UpdateConfig {
    /// Directory storing `update-state.json` and `updates/` staging & rollback snapshots.
    pub state_dir: PathBuf,
    /// Directory where `hopak`, `hopakd`, and `hopak-coord` binaries are installed.
    pub bin_dir: PathBuf,
    /// Optional explicit `ML-DSA-87` public key file in addition to compiled-in and system keys.
    pub release_pubkey: Option<PathBuf>,
    /// System directory containing additional trusted `*.pub` release keys.
    pub release_keys_dir: PathBuf,
    /// Current installed version string (defaults to [`CURRENT_VERSION`]).
    pub current_version: String,
    /// Override CPU architecture (defaults to host [`ReleaseArch::current`]).
    pub arch: Option<ReleaseArch>,
    /// Skip `systemctl` restarts and live service detection (used in offline/tempdir tests).
    pub skip_systemd: bool,
}

impl UpdateConfig {
    /// Constructs default host configuration.
    pub fn host() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            bin_dir: detect_bin_dir(),
            release_pubkey: None,
            release_keys_dir: PathBuf::from(crypto::SYSTEM_RELEASE_KEYS_DIR),
            current_version: CURRENT_VERSION.to_owned(),
            arch: None,
            skip_systemd: false,
        }
    }

    /// Returns the path to `update-state.json`.
    pub fn state_path(&self) -> PathBuf {
        CachedUpdateState::path_in(&self.state_dir)
    }
}

/// Complete update status snapshot returned to CLI `--json`, `hopak status`, `hopak dash`, and
/// `hopak-web`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatusReport {
    /// Running Hopak version.
    pub current_version: String,
    /// Official GitHub repository (`digitwolf/hopak`).
    pub repository: String,
    /// PQC verification suite summary.
    pub pqc_suite: String,
    /// Number of trusted `ML-DSA-87` release public keys currently configured.
    pub trusted_key_count: usize,
    /// Detected install method on this host (`deb` or `tarball`).
    pub install_method: InstallMethodKind,
    /// Whether `hopak-update.timer` is enabled (`None` when systemd is unavailable).
    pub timer_enabled: Option<bool>,
    /// Cached latest release version (without leading `v`), if previously checked.
    pub latest_version: Option<String>,
    /// Cached latest release tag (e.g. `v0.2.0`), if previously checked.
    pub latest_tag: Option<String>,
    /// Whether a newer release is available than `current_version`.
    pub update_available: bool,
    /// Verification status of the latest release manifest.
    pub signature_status: Option<SignatureStatus>,
    /// Verified `ML-DSA-87` signing key fingerprint, if verified.
    pub signing_key_fingerprint: Option<String>,
    /// Negotiated TLS 1.3 PQC key exchange group from the last GitHub contact.
    pub pqc_tls_posture: Option<String>,
    /// GitHub release HTML URL.
    pub release_url: Option<String>,
    /// Release publication timestamp (RFC 3339).
    pub published_at: Option<String>,
    /// Unix timestamp of the last check.
    pub last_checked_at: Option<u64>,
    /// Unix timestamp of the last install or rollback.
    pub last_applied_at: Option<u64>,
    /// Human-readable summary of the last update outcome.
    pub last_outcome: Option<String>,
    /// Previous version available for `hopak update rollback`.
    pub rollback_version: Option<String>,
    /// Monotonic highest verified version ever observed on this host.
    #[serde(default)]
    pub highest_seen_version: Option<String>,
    /// Signed `# hopak-issued-at` Unix timestamp of the most recently verified manifest.
    #[serde(default)]
    pub manifest_issued_at: Option<u64>,
    /// Whether the most recently verified manifest is older than 30 days (possible freeze attack).
    #[serde(default)]
    pub manifest_stale: bool,
}

/// Result of `hopak update check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOutcome {
    /// Current running version.
    pub current_version: String,
    /// Latest release version discovered on GitHub.
    pub latest_version: String,
    /// GitHub release tag (e.g. `v0.2.0`).
    pub tag: String,
    /// Whether `latest_version > current_version`.
    pub update_available: bool,
    /// `ML-DSA-87` verification status of the release manifest.
    pub signature_status: SignatureStatus,
    /// Verified signing key fingerprint when `signature_status == Verified`.
    pub signing_key_fingerprint: Option<String>,
    /// Negotiated TLS 1.3 PQC posture.
    pub pqc_tls_posture: String,
    /// Expected asset filename for this host's arch and install method.
    pub asset_name: String,
    /// Whether the expected asset is attached to the release.
    pub asset_present: bool,
    /// Release HTML URL.
    pub release_url: Option<String>,
    /// Release publication timestamp.
    pub published_at: Option<String>,
    /// Signed `# hopak-issued-at` Unix timestamp from `SHA384SUMS`, if present.
    #[serde(default)]
    pub manifest_issued_at: Option<u64>,
    /// Whether the signed manifest timestamp is older than 30 days (possible freeze attack).
    #[serde(default)]
    pub manifest_stale: bool,
}

/// Execution mode for [`apply_with_client`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    /// Download, PQC-verify, install, and optionally restart Hopak systemd services.
    Install {
        /// Whether to run `systemctl try-restart hopakd.service hopak-coord.service` after install.
        restart_services: bool,
    },
    /// Download and PQC-verify everything without modifying installed binaries or packages.
    DryRun,
}

impl Default for ApplyMode {
    fn default() -> Self {
        Self::Install {
            restart_services: true,
        }
    }
}

/// Options controlling [`apply_with_client`].
#[derive(Debug, Clone, Default)]
pub struct ApplyOptions {
    /// Optional specific version or tag (defaults to latest).
    pub requested_version: Option<String>,
    /// Consider GitHub pre-releases when selecting latest.
    pub include_prerelease: bool,
    /// Explicit package install method override (`None` auto-detects).
    pub method_override: Option<InstallMethodKind>,
    /// Execution mode (`Install` vs `DryRun`).
    pub mode: ApplyMode,
    /// Allow installing a version equal to or older than the current version.
    pub allow_downgrade: bool,
}

/// Result of `hopak update apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyOutcome {
    /// Version installed before the update.
    pub previous_version: String,
    /// Newly installed (or targeted, for dry-run) version.
    pub installed_version: String,
    /// Release tag applied.
    pub tag: String,
    /// Asset filename verified and installed.
    pub asset_name: String,
    /// Verified `SHA-384` hex digest of the installed asset.
    pub sha384: String,
    /// Trusted `ML-DSA-87` key fingerprint that signed `SHA384SUMS`.
    pub signing_key_fingerprint: String,
    /// Negotiated TLS 1.3 PQC posture.
    pub pqc_tls_posture: String,
    /// Install method used (`deb` or `tarball`).
    pub method: InstallMethodKind,
    /// Whether `--dry-run` verified everything without modifying binaries or packages.
    pub dry_run: bool,
    /// Whether an update was actually needed (false when already up to date).
    pub updated: bool,
    /// Version string reported by post-update `hopak --version` check (when applied).
    pub verified_binary_version: Option<String>,
}

/// Result of `hopak update rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    /// Version restored onto disk.
    pub restored_version: String,
    /// Version that was replaced by the rollback.
    pub replaced_version: String,
    /// Binaries restored.
    pub restored_binaries: Vec<String>,
}

/// Builds a live [`UpdateStatusReport`] combining local state, trusted keys, install method, and
/// systemd timer status without making any network requests.
pub async fn build_status_report(cfg: &UpdateConfig) -> UpdateStatusReport {
    let cached = read_cached_state(&cfg.state_path());
    let rollback = read_rollback_record(&cfg.state_dir).ok().flatten();
    let trusted_key_count =
        load_trusted_release_keys(cfg.release_pubkey.as_deref(), Some(&cfg.release_keys_dir))
            .map_or_else(|_| 0, |keys| keys.len());
    let install_method = match cached.as_ref().and_then(|c| c.install_method) {
        Some(m) => m,
        None => detect_install_method().await,
    };
    let timer_enabled = if cfg.skip_systemd {
        None
    } else {
        timer_is_enabled().await
    };

    let current_semver = cfg.current_version.parse::<SemVer>().ok();
    let update_available = match (
        current_semver.as_ref(),
        cached
            .as_ref()
            .and_then(|c| c.latest_version.as_deref())
            .and_then(|v| v.parse::<SemVer>().ok()),
    ) {
        (Some(cur), Some(lat)) => lat > *cur,
        _ => cached.as_ref().is_some_and(|c| c.update_available),
    };

    let now = unix_now();
    let manifest_issued_at = cached.as_ref().and_then(|c| c.manifest_issued_at);
    let manifest_stale = is_manifest_stale(manifest_issued_at, now);

    UpdateStatusReport {
        current_version: cfg.current_version.clone(),
        repository: cached
            .as_ref()
            .map_or_else(|| OFFICIAL_REPO.to_owned(), |c| c.repository.clone()),
        pqc_suite: "TLS 1.3 (X25519MLKEM768) + ML-DSA-87 + SHA-384".to_owned(),
        trusted_key_count,
        install_method,
        timer_enabled,
        latest_version: cached.as_ref().and_then(|c| c.latest_version.clone()),
        latest_tag: cached.as_ref().and_then(|c| c.latest_tag.clone()),
        update_available,
        signature_status: cached.as_ref().map(|c| c.signature_status),
        signing_key_fingerprint: cached.as_ref().and_then(|c| c.signing_key_fingerprint.clone()),
        pqc_tls_posture: cached.as_ref().and_then(|c| c.pqc_tls_posture.clone()),
        release_url: cached.as_ref().and_then(|c| c.release_url.clone()),
        published_at: cached.as_ref().and_then(|c| c.published_at.clone()),
        last_checked_at: cached.as_ref().and_then(|c| c.last_checked_at),
        last_applied_at: cached.as_ref().and_then(|c| c.last_applied_at),
        last_outcome: cached.as_ref().and_then(|c| c.last_outcome.clone()),
        rollback_version: rollback
            .map(|r| r.previous_version)
            .or_else(|| cached.as_ref().and_then(|c| c.rollback_version.clone())),
        highest_seen_version: cached.and_then(|c| c.highest_seen_version),
        manifest_issued_at,
        manifest_stale,
    }
}

/// Checks GitHub for the latest release using `client`, verifies its `ML-DSA-87` manifest signature
/// when available, and updates the cached state file.
pub async fn check_with_client(
    cfg: &UpdateConfig,
    client: &PqcGitHubClient,
    include_prerelease: bool,
    method_override: Option<InstallMethodKind>,
) -> Result<CheckOutcome, UpdateError> {
    let arch = match cfg.arch {
        Some(a) => a,
        None => ReleaseArch::current()?,
    };
    let method = match method_override {
        Some(m) => m,
        None => detect_install_method().await,
    };
    let current_ver: SemVer = cfg.current_version.parse()?;

    let (release, tls_posture) = client.fetch_release(None, include_prerelease).await?;
    let latest_ver: SemVer = release.tag_name.parse()?;
    let latest_version = latest_ver.to_version_string();
    let update_available = latest_ver > current_ver;
    let asset_name = select_asset_name(arch, method, &latest_version);
    let asset_present = release.asset(&asset_name).is_some();

    let trusted_keys = load_trusted_release_keys(cfg.release_pubkey.as_deref(), Some(&cfg.release_keys_dir))?;

    let (signature_status, signing_key_fingerprint, manifest_issued_at) =
        inspect_release_signature(client, &release, &trusted_keys).await;

    let now = unix_now();
    let manifest_stale = is_manifest_stale(manifest_issued_at, now);
    if manifest_stale {
        tracing::warn!(
            tag = %release.tag_name,
            manifest_issued_at = ?manifest_issued_at,
            "verified release manifest is older than 30 days (possible freeze attack)"
        );
    }
    let prev = read_cached_state(&cfg.state_path());
    let verified_ver = (signature_status == SignatureStatus::Verified).then_some(&latest_ver);
    let highest_seen_version = Some(compute_highest_version(&current_ver, prev.as_ref(), verified_ver));
    let verified_ts = if signature_status == SignatureStatus::Verified {
        manifest_issued_at
    } else {
        None
    };
    let highest_manifest_issued_at = compute_highest_issued_at(prev.as_ref(), verified_ts);
    let rollback_version = read_rollback_record(&cfg.state_dir)
        .ok()
        .flatten()
        .map(|r| r.previous_version);
    let cached = CachedUpdateState {
        schema: CachedUpdateState::SCHEMA,
        repository: client.repository().to_owned(),
        current_version: cfg.current_version.clone(),
        latest_version: Some(latest_version.clone()),
        latest_tag: Some(release.tag_name.clone()),
        highest_seen_version,
        highest_manifest_issued_at,
        manifest_issued_at,
        update_available,
        signature_status,
        signing_key_fingerprint: signing_key_fingerprint.clone(),
        pqc_tls_posture: Some(tls_posture.clone()),
        release_url: release.html_url.clone(),
        published_at: release.published_at.clone(),
        last_checked_at: Some(now),
        last_applied_at: prev.as_ref().and_then(|p| p.last_applied_at),
        last_outcome: Some(if update_available {
            format!(
                "update {} available ({})",
                release.tag_name,
                signature_status.as_str()
            )
        } else {
            format!("up to date ({})", cfg.current_version)
        }),
        install_method: Some(method),
        rollback_version,
    };
    if let Err(err) = write_cached_state(&cfg.state_path(), &cached) {
        tracing::debug!(error = %err, "could not persist cached update state (non-root check)");
    }

    Ok(CheckOutcome {
        current_version: cfg.current_version.clone(),
        latest_version,
        tag: release.tag_name,
        update_available,
        signature_status,
        signing_key_fingerprint,
        pqc_tls_posture: tls_posture,
        asset_name,
        asset_present,
        release_url: release.html_url,
        published_at: release.published_at,
        manifest_issued_at,
        manifest_stale,
    })
}

/// Downloads, PQC-verifies (`ML-DSA-87` + `SHA-384`), and installs an official GitHub release with
/// automatic rollback on installation or post-restart health check failure.
pub async fn apply_with_client<F, Fut>(
    cfg: &UpdateConfig,
    client: &PqcGitHubClient,
    opts: &ApplyOptions,
    agent_health_probe: Option<F>,
) -> Result<ApplyOutcome, UpdateError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let arch = match cfg.arch {
        Some(a) => a,
        None => ReleaseArch::current()?,
    };
    let method = match opts.method_override {
        Some(m) => m,
        None => detect_install_method().await,
    };
    let current_ver: SemVer = cfg.current_version.parse()?;

    // UPD-02: Acquire non-blocking exclusive flock on updates/.lock to prevent concurrent staging
    // or installation races across processes or in-process callers.
    let _update_lock = UpdateLock::try_acquire(&cfg.state_dir)?;

    // Fail closed BEFORE downloading any executable if no trusted ML-DSA-87 key is configured.
    let trusted_keys = load_trusted_release_keys(cfg.release_pubkey.as_deref(), Some(&cfg.release_keys_dir))?;
    if trusted_keys.is_empty() {
        return Err(CryptoError::NoTrustedKeys.into());
    }

    // UPD-03: Parse requested_version as strict SemVer BEFORE constructing the GitHub API URL.
    let requested_tag = parse_canonical_requested_tag(opts.requested_version.as_deref())?;
    let (release, api_tls_posture) = client
        .fetch_release(requested_tag.as_deref(), opts.include_prerelease)
        .await?;
    if let Some(ref expected_tag) = requested_tag
        && release.tag_name != *expected_tag
    {
        return Err(UpdateError::TagMismatch {
            requested: expected_tag.clone(),
            returned: release.tag_name,
        });
    }
    let target_ver: SemVer = release.tag_name.parse()?;
    let target_version = target_ver.to_version_string();

    // UPD-01: Enforce monotonic high-water mark against superseded-`latest` downgrades.
    let prev_state = read_cached_state(&cfg.state_path());
    let high_water_ver = effective_high_water_version(&current_ver, prev_state.as_ref());
    let high_water_issued_at = prev_state.as_ref().and_then(|p| p.highest_manifest_issued_at);
    let explicit_downgrade = opts.requested_version.is_some() && opts.allow_downgrade;

    if !explicit_downgrade && target_ver < high_water_ver {
        return Err(UpdateError::DowngradeBlocked {
            target: target_version,
            high_water: high_water_ver.to_version_string(),
        });
    }

    if !opts.allow_downgrade && target_ver <= current_ver {
        return Ok(up_to_date_outcome(
            cfg,
            release.tag_name,
            select_asset_name(arch, method, &target_version),
            api_tls_posture,
            method,
            matches!(opts.mode, ApplyMode::DryRun),
        ));
    }

    let verified = download_and_verify_artifact(
        cfg,
        client,
        &release,
        &trusted_keys,
        &select_asset_name(arch, method, &target_version),
        high_water_issued_at,
        explicit_downgrade,
    )
    .await?;

    let restart = match opts.mode {
        ApplyMode::DryRun => {
            let _cleanup = fs::remove_file(&verified.artifact_path);
            return Ok(ApplyOutcome {
                previous_version: cfg.current_version.clone(),
                installed_version: target_version,
                tag: release.tag_name,
                asset_name: verified.asset_name,
                sha384: verified.sha384,
                signing_key_fingerprint: verified.signing_key_fingerprint,
                pqc_tls_posture: verified.tls_posture,
                method,
                dry_run: true,
                updated: true,
                verified_binary_version: None,
            });
        }
        ApplyMode::Install { restart_services } => restart_services,
    };

    install_and_verify_with_rollback(
        cfg,
        client.repository(),
        &release,
        &current_ver,
        &target_ver,
        target_version,
        method,
        restart,
        verified,
        prev_state.as_ref(),
        agent_health_probe,
    )
    .await
}

struct VerifiedDownload {
    asset_name: String,
    staging_dir: PathBuf,
    artifact_path: PathBuf,
    sha384: String,
    signing_key_fingerprint: String,
    tls_posture: String,
    manifest_issued_at: Option<u64>,
}

async fn download_and_verify_artifact(
    cfg: &UpdateConfig,
    client: &PqcGitHubClient,
    release: &GitHubRelease,
    trusted_keys: &[ReleasePublicKey],
    asset_name: &str,
    high_water_issued_at: Option<u64>,
    explicit_downgrade: bool,
) -> Result<VerifiedDownload, UpdateError> {
    // Fetch SHA384SUMS + SHA384SUMS.mldsa87.sig and verify ML-DSA-87 signature BEFORE parsing sums.
    let sums_asset = release
        .asset(SHA384SUMS_ASSET)
        .ok_or_else(|| UpdateError::MissingAsset {
            tag: release.tag_name.clone(),
            asset: SHA384SUMS_ASSET.to_owned(),
        })?;
    let sig_asset = release
        .asset(SHA384SUMS_SIG_ASSET)
        .ok_or_else(|| UpdateError::MissingAsset {
            tag: release.tag_name.clone(),
            asset: SHA384SUMS_SIG_ASSET.to_owned(),
        })?;

    let sums_fetched = client
        .get_bytes(
            &sums_asset.browser_download_url,
            "application/octet-stream",
            MAX_MANIFEST_BYTES,
        )
        .await?;
    let sig_fetched = client
        .get_bytes(
            &sig_asset.browser_download_url,
            "application/octet-stream",
            MAX_SIGNATURE_BYTES,
        )
        .await?;
    let sig_text = std::str::from_utf8(&sig_fetched.bytes).map_err(|_err| CryptoError::MalformedFormat {
        what: "ML-DSA-87 signature",
        reason: "signature file is not valid UTF-8",
    })?;
    let signature = ReleaseSignature::from_armored(sig_text)?;

    let manifest =
        verify_and_parse_manifest(&release.tag_name, &sums_fetched.bytes, &signature, trusted_keys)?;
    if !explicit_downgrade
        && let (Some(issued_at), Some(prev_ts)) = (manifest.issued_at, high_water_issued_at)
        && issued_at < prev_ts
    {
        return Err(UpdateError::ManifestRollback {
            issued_at,
            highest_issued_at: prev_ts,
        });
    }
    if is_manifest_stale(manifest.issued_at, unix_now()) {
        tracing::warn!(
            tag = %release.tag_name,
            manifest_issued_at = ?manifest.issued_at,
            "verified release manifest is older than 30 days (possible freeze attack)"
        );
    }
    let expected_digest = manifest.digest_for(asset_name)?;
    let asset = release
        .asset(asset_name)
        .ok_or_else(|| UpdateError::MissingAsset {
            tag: release.tag_name.clone(),
            asset: asset_name.to_owned(),
        })?;
    if asset.size > MAX_ARTIFACT_BYTES {
        return Err(UpdateError::AssetTooLarge {
            asset: asset_name.to_owned(),
            size: asset.size,
            limit: MAX_ARTIFACT_BYTES,
        });
    }

    // UPD-02 + UPD-04: Private 0700 staging directory with 64-bit CSPRNG hex nonce per download.
    let staging_dir = staging_dir_in(&cfg.state_dir);
    ensure_private_dir(&staging_dir)?;
    let nonce = random_hex_nonce()?;
    let artifact_path = staging_dir.join(format!("{asset_name}.{nonce}"));

    let downloaded = client
        .download_to_file_sha384(&asset.browser_download_url, &artifact_path, MAX_ARTIFACT_BYTES)
        .await?;
    if !downloaded.sha384.ct_eq(&expected_digest) {
        let _cleanup = fs::remove_file(&artifact_path);
        return Err(CryptoError::DigestMismatch {
            asset: asset_name.to_owned(),
            expected: expected_digest,
            actual: downloaded.sha384,
        }
        .into());
    }

    Ok(VerifiedDownload {
        asset_name: asset_name.to_owned(),
        staging_dir,
        artifact_path,
        sha384: downloaded.sha384.to_hex(),
        signing_key_fingerprint: manifest.verified_by_fingerprint,
        tls_posture: downloaded.tls_posture,
        manifest_issued_at: manifest.issued_at,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper bundling verified download state and rollback context"
)]
async fn install_and_verify_with_rollback<F, Fut>(
    cfg: &UpdateConfig,
    repository: &str,
    release: &GitHubRelease,
    current_ver: &SemVer,
    target_ver: &SemVer,
    target_version: String,
    method: InstallMethodKind,
    restart: bool,
    verified: VerifiedDownload,
    prev_state: Option<&CachedUpdateState>,
    agent_health_probe: Option<F>,
) -> Result<ApplyOutcome, UpdateError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let now = unix_now();
    let hopakd_was_active = !cfg.skip_systemd && is_service_active(HOPAKD_UNIT).await;
    let _snapshot = capture_rollback_snapshot(
        &cfg.state_dir,
        &cfg.bin_dir,
        &cfg.current_version,
        &target_version,
        method,
        now,
    )?;

    let install_result = match method {
        InstallMethodKind::Deb => install_deb(&verified.artifact_path).await.map(|()| Vec::new()),
        InstallMethodKind::Tarball => {
            install_tarball(&verified.artifact_path, &verified.staging_dir, &cfg.bin_dir).await
        }
    };

    let post_install = match install_result {
        Ok(_) if restart && !cfg.skip_systemd => match restart_services().await {
            Ok(()) => {
                let probe = if hopakd_was_active {
                    agent_health_probe
                } else {
                    None
                };
                verify_post_update_health(&cfg.bin_dir.join("hopak"), &target_version, probe).await
            }
            Err(err) => Err(err),
        },
        Ok(_) => verify_post_update_health::<F, Fut>(&cfg.bin_dir.join("hopak"), &target_version, None).await,
        Err(err) => Err(err),
    };

    match post_install {
        Ok(verified_version_line) => {
            // UPD-04: Retain the newly installed .deb for clean future dpkg rollback.
            if method == InstallMethodKind::Deb {
                let _cached = cache_installed_deb(&cfg.state_dir, &verified.artifact_path);
            }
            let _cleanup = fs::remove_file(&verified.artifact_path);
            record_update_state(
                cfg,
                repository,
                release,
                current_ver,
                target_ver,
                &target_version,
                method,
                &verified,
                prev_state,
                now,
                false,
                format!(
                    "updated {} -> {} (ML-DSA-87 verified)",
                    cfg.current_version, target_version
                ),
            );
            Ok(ApplyOutcome {
                previous_version: cfg.current_version.clone(),
                installed_version: target_version,
                tag: release.tag_name.clone(),
                asset_name: verified.asset_name,
                sha384: verified.sha384,
                signing_key_fingerprint: verified.signing_key_fingerprint,
                pqc_tls_posture: verified.tls_posture,
                method,
                dry_run: false,
                updated: true,
                verified_binary_version: Some(verified_version_line),
            })
        }
        Err(err) => {
            let _cleanup = fs::remove_file(&verified.artifact_path);
            let rollback_note = handle_failed_install(
                cfg,
                repository,
                release,
                current_ver,
                target_ver,
                &target_version,
                method,
                restart,
                &verified,
                prev_state,
                now,
                &err,
            )
            .await;
            Err(UpdateError::RolledBack {
                target: target_version,
                rollback_note,
                source: err,
            })
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper executing automatic rollback and recording failure state"
)]
async fn handle_failed_install(
    cfg: &UpdateConfig,
    repository: &str,
    release: &GitHubRelease,
    current_ver: &SemVer,
    target_ver: &SemVer,
    target_version: &str,
    method: InstallMethodKind,
    restart: bool,
    verified: &VerifiedDownload,
    prev_state: Option<&CachedUpdateState>,
    now: u64,
    err: &InstallError,
) -> String {
    tracing::error!(
        error = %err,
        previous = %cfg.current_version,
        target = %target_version,
        "upgrade failed; initiating automatic rollback"
    );
    let rollback_status = restore_rollback_media(&cfg.state_dir).await;
    if rollback_status.is_ok() && restart && !cfg.skip_systemd {
        let _restart = restart_services().await;
    }
    let rollback_note = match rollback_status {
        Ok(_) => format!("automatically rolled back to {}", cfg.current_version),
        Err(rb_err) => format!("automatic rollback also failed: {rb_err}"),
    };
    record_update_state(
        cfg,
        repository,
        release,
        current_ver,
        target_ver,
        target_version,
        method,
        verified,
        prev_state,
        now,
        true,
        format!("upgrade failed ({err}); {rollback_note}"),
    );
    rollback_note
}

fn parse_canonical_requested_tag(raw: Option<&str>) -> Result<Option<String>, CryptoError> {
    raw.map(|value| {
        let parsed: SemVer = value.parse()?;
        Ok(format!("v{}", parsed.to_version_string()))
    })
    .transpose()
}

fn up_to_date_outcome(
    cfg: &UpdateConfig,
    tag: String,
    asset_name: String,
    pqc_tls_posture: String,
    method: InstallMethodKind,
    dry_run: bool,
) -> ApplyOutcome {
    ApplyOutcome {
        previous_version: cfg.current_version.clone(),
        installed_version: cfg.current_version.clone(),
        tag,
        asset_name,
        sha384: String::new(),
        signing_key_fingerprint: String::new(),
        pqc_tls_posture,
        method,
        dry_run,
        updated: false,
        verified_binary_version: None,
    }
}

async fn restore_rollback_media(state_dir: &std::path::Path) -> Result<RollbackRecord, UpdateError> {
    let Some(record) = read_rollback_record(state_dir)? else {
        return Err(StateError::NoRollback {
            dir: state::rollback_dir_in(state_dir),
        }
        .into());
    };
    if record.method == InstallMethodKind::Deb
        && let Some(prev_deb) = verified_rollback_deb(state_dir, &record)?
    {
        install_deb_downgrade(&prev_deb).await?;
        let _re_cached = cache_installed_deb(state_dir, &prev_deb);
        return Ok(record);
    }
    Ok(restore_rollback_snapshot(state_dir)?)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper assembling CachedUpdateState after install or rollback"
)]
fn record_update_state(
    cfg: &UpdateConfig,
    repository: &str,
    release: &GitHubRelease,
    current_ver: &SemVer,
    target_ver: &SemVer,
    target_version: &str,
    method: InstallMethodKind,
    verified: &VerifiedDownload,
    prev_state: Option<&CachedUpdateState>,
    now: u64,
    failed: bool,
    last_outcome: String,
) {
    let highest_seen_version = Some(compute_highest_version(current_ver, prev_state, Some(target_ver)));
    let highest_manifest_issued_at = compute_highest_issued_at(prev_state, verified.manifest_issued_at);
    let cached = CachedUpdateState {
        schema: CachedUpdateState::SCHEMA,
        repository: repository.to_owned(),
        current_version: if failed {
            cfg.current_version.clone()
        } else {
            target_version.to_owned()
        },
        latest_version: Some(target_version.to_owned()),
        latest_tag: Some(release.tag_name.clone()),
        highest_seen_version,
        highest_manifest_issued_at,
        manifest_issued_at: verified.manifest_issued_at,
        update_available: failed,
        signature_status: SignatureStatus::Verified,
        signing_key_fingerprint: Some(verified.signing_key_fingerprint.clone()),
        pqc_tls_posture: Some(verified.tls_posture.clone()),
        release_url: release.html_url.clone(),
        published_at: release.published_at.clone(),
        last_checked_at: Some(now),
        last_applied_at: Some(now),
        last_outcome: Some(last_outcome),
        install_method: Some(method),
        rollback_version: Some(cfg.current_version.clone()),
    };
    let _saved = write_cached_state(&cfg.state_path(), &cached);
}

/// Restores the previously backed-up Hopak package/binaries (verifying `SHA-384` digests and
/// `MANAGED_BINARIES` allowlist) and restarts services.
pub async fn rollback_in(cfg: &UpdateConfig, no_restart: bool) -> Result<RollbackOutcome, UpdateError> {
    let _update_lock = UpdateLock::try_acquire(&cfg.state_dir)?;
    let record = restore_rollback_media(&cfg.state_dir).await?;
    if !no_restart && !cfg.skip_systemd {
        restart_services().await?;
    }
    let now = unix_now();
    if let Some(mut cached) = read_cached_state(&cfg.state_path()) {
        cached.current_version.clone_from(&record.previous_version);
        cached.last_applied_at = Some(now);
        cached.last_outcome = Some(format!(
            "rolled back {} -> {}",
            record.target_version, record.previous_version
        ));
        let _saved = write_cached_state(&cfg.state_path(), &cached);
    }
    Ok(RollbackOutcome {
        restored_version: record.previous_version,
        replaced_version: record.target_version,
        restored_binaries: record.saved_binaries,
    })
}

async fn inspect_release_signature(
    client: &PqcGitHubClient,
    release: &GitHubRelease,
    trusted_keys: &[ReleasePublicKey],
) -> (SignatureStatus, Option<String>, Option<u64>) {
    let (Some(sums_asset), Some(sig_asset)) = (
        release.asset(SHA384SUMS_ASSET),
        release.asset(SHA384SUMS_SIG_ASSET),
    ) else {
        return (SignatureStatus::MissingSignature, None, None);
    };
    let Ok(sums_fetched) = client
        .get_bytes(
            &sums_asset.browser_download_url,
            "application/octet-stream",
            MAX_MANIFEST_BYTES,
        )
        .await
    else {
        return (SignatureStatus::MissingSignature, None, None);
    };
    let Ok(sig_fetched) = client
        .get_bytes(
            &sig_asset.browser_download_url,
            "application/octet-stream",
            MAX_SIGNATURE_BYTES,
        )
        .await
    else {
        return (SignatureStatus::MissingSignature, None, None);
    };
    let Ok(sig_text) = std::str::from_utf8(&sig_fetched.bytes) else {
        return (SignatureStatus::InvalidSignature, None, None);
    };
    let Ok(signature) = ReleaseSignature::from_armored(sig_text) else {
        return (SignatureStatus::InvalidSignature, None, None);
    };
    if trusted_keys.is_empty() {
        return (
            SignatureStatus::UnconfiguredKey,
            Some(signature.fingerprint().to_owned()),
            None,
        );
    }
    match verify_and_parse_manifest(&release.tag_name, &sums_fetched.bytes, &signature, trusted_keys) {
        Ok(verified) => (
            SignatureStatus::Verified,
            Some(verified.verified_by_fingerprint),
            verified.issued_at,
        ),
        Err(_) => (
            SignatureStatus::InvalidSignature,
            Some(signature.fingerprint().to_owned()),
            None,
        ),
    }
}

fn effective_high_water_version(current: &SemVer, prev: Option<&CachedUpdateState>) -> SemVer {
    let mut best = current.clone();
    if let Some(prev_str) = prev.and_then(|p| p.highest_seen_version.as_deref())
        && let Ok(parsed) = prev_str.parse::<SemVer>()
        && parsed > best
    {
        best = parsed;
    }
    best
}

fn compute_highest_version(
    current: &SemVer,
    prev: Option<&CachedUpdateState>,
    observed: Option<&SemVer>,
) -> String {
    let mut best = effective_high_water_version(current, prev);
    if let Some(obs) = observed
        && *obs > best
    {
        best = obs.clone();
    }
    best.to_version_string()
}

fn compute_highest_issued_at(prev: Option<&CachedUpdateState>, observed: Option<u64>) -> Option<u64> {
    match (prev.and_then(|p| p.highest_manifest_issued_at), observed) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

const fn is_manifest_stale(manifest_issued_at: Option<u64>, now_unix: u64) -> bool {
    match manifest_issued_at {
        Some(ts) => now_unix.saturating_sub(ts) > MANIFEST_STALE_WARN_SECS,
        None => false,
    }
}

fn select_asset_name(arch: ReleaseArch, method: InstallMethodKind, version: &str) -> String {
    match method {
        InstallMethodKind::Deb => arch.deb_asset_name(version),
        InstallMethodKind::Tarball => arch.tarball_asset_name(version),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or_else(|_| 0, |d| d.as_secs())
}
