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
    CryptoError, ReleasePublicKey, ReleaseSignature, SemVer, load_trusted_release_keys,
    verify_and_parse_manifest,
};
use self::http::{
    GitHubRelease, HttpError, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, OFFICIAL_REPO,
    PqcGitHubClient,
};
use self::install::{
    HOPAKD_UNIT, InstallError, ReleaseArch, detect_bin_dir, detect_install_method, install_deb,
    install_tarball, is_service_active, restart_services, timer_is_enabled, verify_post_update_health,
};
use self::state::{
    CachedUpdateState, DEFAULT_STATE_DIR, InstallMethodKind, SignatureStatus, StateError, UPDATES_SUBDIR,
    capture_rollback_snapshot, read_cached_state, read_rollback_record, restore_rollback_snapshot,
    write_cached_state,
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
            .or_else(|| cached.and_then(|c| c.rollback_version)),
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

    let (signature_status, signing_key_fingerprint) =
        inspect_release_signature(client, &release, &trusted_keys).await;

    let now = unix_now();
    let prev = read_cached_state(&cfg.state_path());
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

    // Fail closed BEFORE downloading any executable if no trusted ML-DSA-87 key is configured.
    let trusted_keys = load_trusted_release_keys(cfg.release_pubkey.as_deref(), Some(&cfg.release_keys_dir))?;
    if trusted_keys.is_empty() {
        return Err(CryptoError::NoTrustedKeys.into());
    }

    let requested_tag = opts.requested_version.as_deref().map(normalize_tag);
    let (release, api_tls_posture) = client
        .fetch_release(requested_tag.as_deref(), opts.include_prerelease)
        .await?;
    let target_ver: SemVer = release.tag_name.parse()?;
    let target_version = target_ver.to_version_string();

    if !opts.allow_downgrade && target_ver <= current_ver {
        return Ok(ApplyOutcome {
            previous_version: cfg.current_version.clone(),
            installed_version: cfg.current_version.clone(),
            tag: release.tag_name,
            asset_name: select_asset_name(arch, method, &target_version),
            sha384: String::new(),
            signing_key_fingerprint: String::new(),
            pqc_tls_posture: api_tls_posture,
            method,
            dry_run: matches!(opts.mode, ApplyMode::DryRun),
            updated: false,
            verified_binary_version: None,
        });
    }

    let verified = download_and_verify_artifact(
        cfg,
        client,
        &release,
        &trusted_keys,
        &select_asset_name(arch, method, &target_version),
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
        target_version,
        method,
        restart,
        verified,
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
}

async fn download_and_verify_artifact(
    cfg: &UpdateConfig,
    client: &PqcGitHubClient,
    release: &GitHubRelease,
    trusted_keys: &[ReleasePublicKey],
    asset_name: &str,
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

    let staging_dir = cfg.state_dir.join(UPDATES_SUBDIR).join("staging");
    fs::create_dir_all(&staging_dir).map_err(|source| StateError::Dir {
        path: staging_dir.clone(),
        source,
    })?;
    let artifact_path = staging_dir.join(asset_name);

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
    target_version: String,
    method: InstallMethodKind,
    restart: bool,
    verified: VerifiedDownload,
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
    let _cleanup = fs::remove_file(&verified.artifact_path);

    let post_install = match install_result {
        Ok(_) if restart && !cfg.skip_systemd => match restart_services().await {
            Ok(()) => {
                let probe = if hopakd_was_active {
                    agent_health_probe
                } else {
                    None
                };
                verify_post_update_health(&cfg.bin_dir.join("hopak"), probe).await
            }
            Err(err) => Err(err),
        },
        Ok(_) => verify_post_update_health::<F, Fut>(&cfg.bin_dir.join("hopak"), None).await,
        Err(err) => Err(err),
    };

    match post_install {
        Ok(verified_version_line) => {
            record_update_state(
                cfg,
                repository,
                release,
                &target_version,
                method,
                &verified,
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
            tracing::error!(
                error = %err,
                previous = %cfg.current_version,
                target = %target_version,
                "upgrade failed; initiating automatic rollback"
            );
            let rollback_status = restore_rollback_snapshot(&cfg.state_dir);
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
                &target_version,
                method,
                &verified,
                now,
                true,
                format!("upgrade failed ({err}); {rollback_note}"),
            );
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
    reason = "internal helper assembling CachedUpdateState after install or rollback"
)]
fn record_update_state(
    cfg: &UpdateConfig,
    repository: &str,
    release: &GitHubRelease,
    target_version: &str,
    method: InstallMethodKind,
    verified: &VerifiedDownload,
    now: u64,
    failed: bool,
    last_outcome: String,
) {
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

/// Restores the previously backed-up Hopak binaries and restarts services.
pub async fn rollback_in(cfg: &UpdateConfig, no_restart: bool) -> Result<RollbackOutcome, UpdateError> {
    let record = restore_rollback_snapshot(&cfg.state_dir)?;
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
) -> (SignatureStatus, Option<String>) {
    let (Some(sums_asset), Some(sig_asset)) = (
        release.asset(SHA384SUMS_ASSET),
        release.asset(SHA384SUMS_SIG_ASSET),
    ) else {
        return (SignatureStatus::MissingSignature, None);
    };
    let Ok(sums_fetched) = client
        .get_bytes(
            &sums_asset.browser_download_url,
            "application/octet-stream",
            MAX_MANIFEST_BYTES,
        )
        .await
    else {
        return (SignatureStatus::MissingSignature, None);
    };
    let Ok(sig_fetched) = client
        .get_bytes(
            &sig_asset.browser_download_url,
            "application/octet-stream",
            MAX_SIGNATURE_BYTES,
        )
        .await
    else {
        return (SignatureStatus::MissingSignature, None);
    };
    let Ok(sig_text) = std::str::from_utf8(&sig_fetched.bytes) else {
        return (SignatureStatus::InvalidSignature, None);
    };
    let Ok(signature) = ReleaseSignature::from_armored(sig_text) else {
        return (SignatureStatus::InvalidSignature, None);
    };
    if trusted_keys.is_empty() {
        return (
            SignatureStatus::UnconfiguredKey,
            Some(signature.fingerprint().to_owned()),
        );
    }
    match verify_and_parse_manifest(&release.tag_name, &sums_fetched.bytes, &signature, trusted_keys) {
        Ok(verified) => (SignatureStatus::Verified, Some(verified.verified_by_fingerprint)),
        Err(_) => (
            SignatureStatus::InvalidSignature,
            Some(signature.fingerprint().to_owned()),
        ),
    }
}

fn select_asset_name(arch: ReleaseArch, method: InstallMethodKind, version: &str) -> String {
    match method {
        InstallMethodKind::Deb => arch.deb_asset_name(version),
        InstallMethodKind::Tarball => arch.tarball_asset_name(version),
    }
}

fn normalize_tag(version_or_tag: &str) -> String {
    let trimmed = version_or_tag.trim();
    if trimmed.starts_with('v') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or_else(|_| 0, |d| d.as_secs())
}
