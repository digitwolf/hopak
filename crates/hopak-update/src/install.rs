//! Linux installation, atomic binary swapping, systemd service/timer management, and post-update
//! health checks with automatic rollback.
//!
//! `hopakd` stays strictly sandboxed (`ProtectSystem=strict`): only `hopak update` (run interactively
//! by an operator or on a schedule via `hopak-update.timer`) touches binaries or `dpkg`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;
use tokio::process::Command;

use super::state::{
    InstallMethodKind, MANAGED_BINARIES, StateError, atomic_install_binary, ensure_private_dir,
    random_hex_nonce, verify_elf_file,
};

/// Systemd unit name for the Hopak agent daemon.
pub const HOPAKD_UNIT: &str = "hopakd.service";

/// Systemd unit name for the Hopak coordinator daemon.
pub const HOPAK_COORD_UNIT: &str = "hopak-coord.service";

/// Systemd unit name for the Hopak HTTPS/mTLS web admin console.
pub const HOPAK_WEB_UNIT: &str = "hopak-web.service";

/// Systemd one-shot service unit that executes privileged updates.
pub const HOPAK_UPDATE_SERVICE_UNIT: &str = "hopak-update.service";

/// Systemd timer unit name for opt-in scheduled auto-updates.
pub const UPDATE_TIMER_UNIT: &str = "hopak-update.timer";

/// How long post-update verification waits for `hopakd` to answer `Status` on `agent.sock`.
pub const HEALTH_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

/// Poll interval while waiting for `hopakd` to come back after `systemctl try-restart`.
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Supported Linux CPU architectures for official GitHub releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseArch {
    /// 64-bit x86 (`amd64` / `x86_64-unknown-linux-gnu`).
    X86_64,
    /// 64-bit ARM (`arm64` / `aarch64-unknown-linux-gnu`).
    Aarch64,
}

impl ReleaseArch {
    /// Detects the running binary's compiled target architecture.
    pub fn current() -> Result<Self, InstallError> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            other => Err(InstallError::UnsupportedArch {
                arch: other.to_owned(),
            }),
        }
    }

    /// Debian architecture label (`amd64` or `arm64`).
    pub const fn deb_arch(self) -> &'static str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
        }
    }

    /// Rust target triple used in `.tar.gz` release archive names.
    pub const fn target_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-gnu",
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }

    /// Official `.deb` asset filename for `version` (without leading `v`).
    pub fn deb_asset_name(self, version: &str) -> String {
        format!("hopak_{version}_{}.deb", self.deb_arch())
    }

    /// Official `.tar.gz` asset filename for `version` (without leading `v`).
    pub fn tarball_asset_name(self, version: &str) -> String {
        format!("hopak-{version}-{}.tar.gz", self.target_triple())
    }
}

/// Errors returned during package/tarball installation, service restart, or health verification.
#[derive(Debug, Error)]
pub enum InstallError {
    /// Running on a CPU architecture without official Linux release builds.
    #[error("unsupported CPU architecture {arch:?}; official releases ship x86_64 and aarch64")]
    UnsupportedArch {
        /// `std::env::consts::ARCH` string.
        arch: String,
    },
    /// Underlying filesystem or rollback snapshot error.
    #[error("rollback or binary state error")]
    State {
        /// Underlying state error.
        #[from]
        source: StateError,
    },
    /// An external system command (`tar`, `dpkg`, `systemctl`, or `hopak --version`) failed to launch.
    #[error("running {program}")]
    Spawn {
        /// Program name.
        program: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// An external system command exited with a non-zero status.
    #[error("{program} exited with status {code}: {stderr}")]
    CommandFailed {
        /// Program name.
        program: String,
        /// Exit code (or `-1` if killed by a signal).
        code: i32,
        /// Captured stderr excerpt.
        stderr: String,
    },
    /// An extracted `.tar.gz` archive failed safety checks (symlink, missing binary, or non-ELF).
    #[error("extracted release archive invalid: {reason}")]
    InvalidArchive {
        /// Safety or structural reason.
        reason: String,
    },
    /// Post-update verification failed after installing the new version.
    #[error("post-update health check failed: {reason}")]
    HealthCheckFailed {
        /// Health check failure summary.
        reason: String,
    },
}

const _: () = {
    const fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<InstallError>();
};

/// Auto-detects whether `hopak` is currently managed by `dpkg` on Debian/Ubuntu, falling back to
/// [`InstallMethodKind::Tarball`] on other Linux distributions.
pub async fn detect_install_method() -> InstallMethodKind {
    let output = Command::new("dpkg-query")
        .args(["-W", "-f=${Status}", "hopak"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    match output {
        Ok(out) if out.status.success() => {
            let status = String::from_utf8_lossy(&out.stdout);
            if status.contains("install ok installed") {
                InstallMethodKind::Deb
            } else {
                InstallMethodKind::Tarball
            }
        }
        Ok(_) | Err(_) => InstallMethodKind::Tarball,
    }
}

/// Resolves the directory containing installed Hopak executables (defaults to `/usr/bin` when the
/// current executable's parent cannot be determined).
pub fn detect_bin_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/usr/bin"))
}

/// Installs a verified `.deb` package non-interactively via `dpkg -i`.
pub async fn install_deb(deb_path: &Path) -> Result<(), InstallError> {
    run_dpkg(deb_path, false).await
}

/// Restores a verified prior `.deb` package non-interactively via `dpkg -i --force-downgrade` so
/// `/var/lib/dpkg/status` and packaged systemd units stay synchronized on rollback.
pub async fn install_deb_downgrade(deb_path: &Path) -> Result<(), InstallError> {
    run_dpkg(deb_path, true).await
}

async fn run_dpkg(deb_path: &Path, allow_downgrade: bool) -> Result<(), InstallError> {
    let mut cmd = Command::new("dpkg");
    cmd.env("DEBIAN_FRONTEND", "noninteractive").arg("-i");
    if allow_downgrade {
        cmd.arg("--force-downgrade");
    }
    let output = cmd
        .arg(deb_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|source| InstallError::Spawn {
            program: "dpkg".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(InstallError::CommandFailed {
            program: "dpkg".to_owned(),
            code: output.status.code().unwrap_or(-1),
            stderr: trim_stderr(&output.stderr),
        });
    }
    Ok(())
}

/// Safely extracts a verified `.tar.gz` release bundle into a private `0700` CSPRNG-suffixed
/// staging directory, rejects symlinks and non-ELF binaries, and atomically swaps `hopak`,
/// `hopakd`, and `hopak-coord` into `bin_dir`.
pub async fn install_tarball(
    tarball_path: &Path,
    staging_root: &Path,
    bin_dir: &Path,
) -> Result<Vec<String>, InstallError> {
    let root_buf = staging_root.to_owned();
    let stage = tokio::task::spawn_blocking(move || -> Result<PathBuf, StateError> {
        ensure_private_dir(&root_buf)?;
        let nonce = random_hex_nonce()?;
        let stage = root_buf.join(format!("extract-{nonce}"));
        ensure_private_dir(&stage)?;
        Ok(stage)
    })
    .await
    .map_err(|err| StateError::Io {
        op: "joining blocking task",
        path: staging_root.to_owned(),
        source: std::io::Error::other(err),
    })??;

    let result = extract_and_swap(&stage, tarball_path, bin_dir).await;
    let _cleanup = tokio::fs::remove_dir_all(&stage).await;
    result
}

async fn extract_and_swap(
    stage: &Path,
    tarball_path: &Path,
    bin_dir: &Path,
) -> Result<Vec<String>, InstallError> {
    let output = Command::new("tar")
        .arg("-xzf")
        .arg(tarball_path)
        .arg("-C")
        .arg(stage)
        .arg("--no-same-owner")
        .arg("--no-same-permissions")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|source| InstallError::Spawn {
            program: "tar".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(InstallError::CommandFailed {
            program: "tar".to_owned(),
            code: output.status.code().unwrap_or(-1),
            stderr: trim_stderr(&output.stderr),
        });
    }

    let stage_buf = stage.to_owned();
    let bin_dir_buf = bin_dir.to_owned();
    tokio::task::spawn_blocking(move || validate_and_install_stage(&stage_buf, &bin_dir_buf))
        .await
        .map_err(|err| StateError::Io {
            op: "joining blocking task",
            path: stage.to_owned(),
            source: std::io::Error::other(err),
        })?
}

fn validate_and_install_stage(stage: &Path, bin_dir: &Path) -> Result<Vec<String>, InstallError> {
    // Validate every extracted entry recursively: reject symlinks/special files anywhere in stage.
    validate_stage_tree(stage)?;

    // Locate the three Hopak binaries either at archive root or one top-level directory deep.
    let bin_root = find_binary_root(stage).ok_or_else(|| InstallError::InvalidArchive {
        reason: "archive does not contain hopak binary".to_owned(),
    })?;

    let mut validated: Vec<(&'static str, PathBuf)> = Vec::new();
    for bin_name in MANAGED_BINARIES {
        let candidate = bin_root.join(bin_name);
        if candidate.exists() {
            let meta = fs::symlink_metadata(&candidate).map_err(|source| StateError::Io {
                op: "stat",
                path: candidate.clone(),
                source,
            })?;
            if !meta.file_type().is_file() {
                return Err(InstallError::InvalidArchive {
                    reason: format!("{bin_name} inside archive is not a regular file"),
                });
            }
            verify_elf_file(&candidate)?;
            validated.push((bin_name, candidate));
        }
    }
    if !validated.iter().any(|(name, _)| *name == "hopak") {
        return Err(InstallError::InvalidArchive {
            reason: "archive missing required 'hopak' ELF executable".to_owned(),
        });
    }

    let mut installed = Vec::with_capacity(validated.len());
    for (bin_name, src) in validated {
        let dst = bin_dir.join(bin_name);
        atomic_install_binary(&src, &dst)?;
        installed.push(bin_name.to_owned());
    }
    Ok(installed)
}

fn validate_stage_tree(dir: &Path) -> Result<(), InstallError> {
    let entries = fs::read_dir(dir).map_err(|source| StateError::Dir {
        path: dir.to_owned(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| StateError::Dir {
            path: dir.to_owned(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| StateError::Io {
            op: "lstat",
            path: path.clone(),
            source,
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(InstallError::InvalidArchive {
                reason: format!("symlink refused in release archive: {}", path.display()),
            });
        }
        if ft.is_dir() {
            validate_stage_tree(&path)?;
        } else if !ft.is_file() {
            return Err(InstallError::InvalidArchive {
                reason: format!("non-regular file refused in release archive: {}", path.display()),
            });
        }
    }
    Ok(())
}

fn find_binary_root(stage: &Path) -> Option<PathBuf> {
    if stage.join("hopak").is_file() {
        return Some(stage.to_owned());
    }
    let entries = fs::read_dir(stage).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() && p.join("hopak").is_file() {
            return Some(p);
        }
    }
    None
}

/// Returns `true` when systemd is the active init system on this host.
pub fn systemd_available() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Returns `true` if `hopakd.service` is currently active under systemd.
pub async fn is_service_active(unit: &str) -> bool {
    if !systemd_available() {
        return false;
    }
    let out = Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    matches!(out, Ok(s) if s.success())
}

/// Reloads systemd unit files, runs `systemctl try-restart hopakd.service hopak-coord.service`,
/// and schedules a clean non-blocking restart of `hopak-web.service` when active.
pub async fn restart_services() -> Result<(), InstallError> {
    if !systemd_available() {
        return Ok(());
    }
    let _reload = Command::new("systemctl")
        .arg("daemon-reload")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    let output = Command::new("systemctl")
        .args(["try-restart", HOPAKD_UNIT, HOPAK_COORD_UNIT])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|source| InstallError::Spawn {
            program: "systemctl".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(InstallError::CommandFailed {
            program: "systemctl".to_owned(),
            code: output.status.code().unwrap_or(-1),
            stderr: trim_stderr(&output.stderr),
        });
    }
    if is_service_active(HOPAK_WEB_UNIT).await {
        let web_out = Command::new("systemctl")
            .args(["try-restart", "--no-block", HOPAK_WEB_UNIT])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await;
        if let Ok(out) = web_out
            && !out.status.success()
        {
            tracing::warn!(
                stderr = %trim_stderr(&out.stderr),
                "non-blocking restart of hopak-web.service returned non-zero status"
            );
        }
    }
    Ok(())
}

/// Triggers the privileged `hopak-update.service` one-shot unit asynchronously (`--no-block`),
/// allowing an unprivileged `hopak-web.service` (`ProtectSystem=strict`) to request an update
/// without direct write access to `/usr/bin` or `/var/lib/dpkg`.
pub async fn trigger_update_service() -> Result<(), InstallError> {
    if !systemd_available() {
        return Err(InstallError::HealthCheckFailed {
            reason: "systemd is not active on this host".to_owned(),
        });
    }
    let output = Command::new("systemctl")
        .args(["start", "--no-block", HOPAK_UPDATE_SERVICE_UNIT])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|source| InstallError::Spawn {
            program: "systemctl".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(InstallError::CommandFailed {
            program: "systemctl".to_owned(),
            code: output.status.code().unwrap_or(-1),
            stderr: trim_stderr(&output.stderr),
        });
    }
    Ok(())
}

/// Queries whether `hopak-update.timer` is enabled under systemd (`Some(true/false)` or `None` when
/// systemd or the unit file is unavailable).
pub async fn timer_is_enabled() -> Option<bool> {
    if !systemd_available() {
        return None;
    }
    let output = Command::new("systemctl")
        .args(["is-enabled", UPDATE_TIMER_UNIT])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    match text.trim() {
        "enabled" | "enabled-runtime" => Some(true),
        "disabled" | "static" | "masked" | "indirect" => Some(false),
        _ => None,
    }
}

/// Enables or disables `hopak-update.timer` via `systemctl enable --now` / `disable --now`.
pub async fn set_timer_enabled(enable: bool) -> Result<(), InstallError> {
    if !systemd_available() {
        return Err(InstallError::HealthCheckFailed {
            reason: "systemd is not active on this host".to_owned(),
        });
    }
    let verb = if enable { "enable" } else { "disable" };
    let output = Command::new("systemctl")
        .args([verb, "--now", UPDATE_TIMER_UNIT])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|source| InstallError::Spawn {
            program: "systemctl".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(InstallError::CommandFailed {
            program: "systemctl".to_owned(),
            code: output.status.code().unwrap_or(-1),
            stderr: trim_stderr(&output.stderr),
        });
    }
    Ok(())
}

/// Verifies that the installed `hopak` binary executes `--version` cleanly, confirms its stdout
/// reports `expected_version`, and — when `probe_agent` is provided — polls it until it returns
/// `true` within [`HEALTH_WAIT_TIMEOUT`].
pub async fn verify_post_update_health<F, Fut>(
    hopak_bin: &Path,
    expected_version: &str,
    mut probe_agent: Option<F>,
) -> Result<String, InstallError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let out = Command::new(hopak_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|source| InstallError::Spawn {
            program: hopak_bin.display().to_string(),
            source,
        })?;
    if !out.status.success() {
        return Err(InstallError::HealthCheckFailed {
            reason: format!(
                "{} --version exited with {}: {}",
                hopak_bin.display(),
                out.status.code().unwrap_or(-1),
                trim_stderr(&out.stderr)
            ),
        });
    }
    let version_line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !expected_version.is_empty() && !version_line.contains(expected_version) {
        return Err(InstallError::HealthCheckFailed {
            reason: format!(
                "{} --version reported {version_line:?}, expected version {expected_version:?}",
                hopak_bin.display()
            ),
        });
    }

    if let Some(ref mut probe) = probe_agent {
        let deadline = tokio::time::Instant::now() + HEALTH_WAIT_TIMEOUT;
        loop {
            if probe().await {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(InstallError::HealthCheckFailed {
                    reason: format!(
                        "hopakd did not answer Status within {}s after restart",
                        HEALTH_WAIT_TIMEOUT.as_secs()
                    ),
                });
            }
            tokio::time::sleep(HEALTH_POLL_INTERVAL).await;
        }
    }
    Ok(version_line)
}

fn trim_stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() > 240 {
        format!("{}...", trimmed.chars().take(240).collect::<String>())
    } else {
        trimmed.to_owned()
    }
}
