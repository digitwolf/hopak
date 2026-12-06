//! Thin CLI adapter for `hopak update` backed by [`hopak_update`] (Ring 3).

use std::fs;
use std::path::Path;

use anyhow::{Context, bail};
use hopak_update::crypto::{
    ReleaseSignature, ReleaseSigningSeed, load_trusted_release_keys, parse_sha384sums,
    verify_and_parse_manifest,
};
use hopak_update::http::PqcGitHubClient;
use hopak_update::install::{set_timer_enabled, timer_is_enabled};
use hopak_update::state::{InstallMethodKind, atomic_write_file};
use hopak_update::{
    ApplyMode, ApplyOptions, SIGNING_SEED_ENV, UpdateConfig, apply_with_client, build_status_report,
    check_with_client, rollback_in,
};
use zeroize::Zeroizing;

use crate::args::{
    Paths, UpdateApplyArgs, UpdateCheckArgs, UpdateCommand, UpdateKeygenArgs, UpdateMethodArg,
    UpdateRollbackArgs, UpdateSignArgs, UpdateStatusArgs, UpdateTimerAction, UpdateVerifyArgs,
};
use crate::secret_file::write_atomic_0600;
use crate::untrusted::printable;

/// Dispatches `hopak update <subcommand>`.
pub async fn run(paths: &Paths, command: UpdateCommand, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    match command {
        UpdateCommand::Status(args) => run_status(&args, out).await,
        UpdateCommand::Check(args) => run_check(&args, out).await,
        UpdateCommand::Apply(args) => run_apply(paths, &args, out).await,
        UpdateCommand::Rollback(args) => run_rollback(&args, out).await,
        UpdateCommand::Timer { action } => run_timer(action, out).await,
        UpdateCommand::Keygen(args) => run_keygen(&args, out),
        UpdateCommand::Sign(args) => run_sign(&args, out),
        UpdateCommand::Verify(args) => run_verify(&args, out),
    }
}

async fn run_status(args: &UpdateStatusArgs, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    let mut cfg = UpdateConfig::host();
    if let Some(dir) = &args.state_dir {
        cfg.state_dir = dir.clone();
    }
    let report = build_status_report(&cfg).await;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
        return Ok(());
    }
    writeln!(out, "current version: {}", printable(&report.current_version))?;
    writeln!(out, "repository: {}", printable(&report.repository))?;
    writeln!(out, "pqc suite: {}", report.pqc_suite)?;
    writeln!(out, "trusted release keys: {}", report.trusted_key_count)?;
    writeln!(out, "install method: {}", report.install_method.as_str())?;
    let timer_text = match report.timer_enabled {
        Some(true) => "enabled (hopak-update.timer)",
        Some(false) => "disabled (opt-in; enable with `sudo hopak update timer enable`)",
        None => "unavailable (systemd inactive or unit not installed)",
    };
    writeln!(out, "auto-update timer: {timer_text}")?;
    match (&report.latest_version, &report.latest_tag) {
        (Some(ver), Some(tag)) => {
            let state_word = if report.update_available {
                "update available"
            } else {
                "up to date"
            };
            writeln!(
                out,
                "latest release: {} ({}, {})",
                printable(ver),
                printable(tag),
                state_word
            )?;
        }
        _ => writeln!(out, "latest release: never checked (run `hopak update check`)")?,
    }
    if let Some(sig) = report.signature_status {
        let fp = report
            .signing_key_fingerprint
            .as_deref()
            .map_or_else(String::new, |f| format!(" (key {})", printable(f)));
        writeln!(out, "pqc signature: {}{fp}", sig.as_str())?;
    }
    if let Some(tls) = &report.pqc_tls_posture {
        writeln!(out, "last tls transport: {}", printable(tls))?;
    }
    if let Some(highest) = &report.highest_seen_version {
        writeln!(out, "highest seen version: {}", printable(highest))?;
    }
    if report.manifest_stale {
        writeln!(
            out,
            "warning: signed release manifest is older than 30 days (possible freeze/stale release)"
        )?;
    }
    if let Some(rb) = &report.rollback_version {
        writeln!(out, "rollback snapshot: {} available", printable(rb))?;
    }
    if let Some(outcome) = &report.last_outcome {
        writeln!(out, "last outcome: {}", printable(outcome))?;
    }
    Ok(())
}

async fn run_check(args: &UpdateCheckArgs, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    let mut cfg = UpdateConfig::host();
    if let Some(dir) = &args.state_dir {
        cfg.state_dir = dir.clone();
    }
    cfg.release_pubkey = args.release_pubkey.clone();
    let client =
        PqcGitHubClient::official(&cfg.current_version).context("initializing PQC TLS 1.3 GitHub client")?;
    let outcome = check_with_client(&cfg, &client, args.include_prerelease, None)
        .await
        .context("checking official GitHub releases")?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&outcome)?)?;
        return Ok(());
    }
    writeln!(out, "current version: {}", printable(&outcome.current_version))?;
    writeln!(
        out,
        "latest release:  {} ({})",
        printable(&outcome.latest_version),
        printable(&outcome.tag)
    )?;
    writeln!(out, "tls transport:   {}", printable(&outcome.pqc_tls_posture))?;
    let fp = outcome
        .signing_key_fingerprint
        .as_deref()
        .map_or_else(String::new, |f| format!(" (key {})", printable(f)));
    writeln!(out, "pqc signature:   {}{fp}", outcome.signature_status.as_str())?;
    writeln!(
        out,
        "release asset:   {} ({})",
        printable(&outcome.asset_name),
        if outcome.asset_present {
            "available"
        } else {
            "missing"
        }
    )?;
    if outcome.manifest_stale {
        writeln!(
            out,
            "warning:         signed release manifest is older than 30 days"
        )?;
    }
    if outcome.update_available {
        writeln!(
            out,
            "status:          update available — run `sudo hopak update apply`"
        )?;
    } else {
        writeln!(out, "status:          up to date")?;
    }
    Ok(())
}

async fn run_apply(
    paths: &Paths,
    args: &UpdateApplyArgs,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let mut cfg = UpdateConfig::host();
    if let Some(dir) = &args.state_dir {
        cfg.state_dir = dir.clone();
    }
    cfg.release_pubkey = args.release_pubkey.clone();
    let method_override = match args.method {
        UpdateMethodArg::Auto => None,
        UpdateMethodArg::Deb => Some(InstallMethodKind::Deb),
        UpdateMethodArg::Tarball => Some(InstallMethodKind::Tarball),
    };
    let client =
        PqcGitHubClient::official(&cfg.current_version).context("initializing PQC TLS 1.3 GitHub client")?;
    let mode = if args.dry_run {
        ApplyMode::DryRun
    } else {
        ApplyMode::Install {
            restart_services: !args.no_restart,
        }
    };
    let opts = ApplyOptions {
        requested_version: args.version.clone(),
        include_prerelease: args.include_prerelease,
        method_override,
        mode,
        allow_downgrade: args.allow_downgrade,
    };
    let agent_socket = paths.agent_socket.clone();
    let probe = move || {
        let sock = agent_socket.clone();
        async move { crate::status::fetch(&sock).await.is_ok() }
    };
    let outcome = apply_with_client(&cfg, &client, &opts, Some(probe))
        .await
        .context("applying official PQC GitHub release")?;
    if !outcome.updated {
        writeln!(
            out,
            "hopak {} is already up to date (latest official release: {})",
            printable(&outcome.previous_version),
            printable(&outcome.tag)
        )?;
        return Ok(());
    }
    if outcome.dry_run {
        writeln!(
            out,
            "dry-run verified: {} -> {} ({})",
            printable(&outcome.previous_version),
            printable(&outcome.installed_version),
            printable(&outcome.asset_name)
        )?;
    } else {
        writeln!(
            out,
            "updated hopak: {} -> {} via {}",
            printable(&outcome.previous_version),
            printable(&outcome.installed_version),
            outcome.method.as_str()
        )?;
    }
    writeln!(out, "tls transport:  {}", printable(&outcome.pqc_tls_posture))?;
    writeln!(
        out,
        "ml-dsa-87 key:  {}",
        printable(&outcome.signing_key_fingerprint)
    )?;
    writeln!(out, "sha-384 digest: {}", printable(&outcome.sha384))?;
    if let Some(ver) = &outcome.verified_binary_version {
        writeln!(out, "health check:   passed ({})", printable(ver))?;
    }
    Ok(())
}

async fn run_rollback(args: &UpdateRollbackArgs, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    let mut cfg = UpdateConfig::host();
    if let Some(dir) = &args.state_dir {
        cfg.state_dir = dir.clone();
    }
    let outcome = rollback_in(&cfg, args.no_restart)
        .await
        .context("rolling back hopak update")?;
    writeln!(
        out,
        "rolled back hopak: {} -> {} ({})",
        printable(&outcome.replaced_version),
        printable(&outcome.restored_version),
        outcome.restored_binaries.join(", ")
    )?;
    Ok(())
}

async fn run_timer(action: UpdateTimerAction, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    match action {
        UpdateTimerAction::Enable => {
            set_timer_enabled(true).await?;
            writeln!(
                out,
                "enabled and started hopak-update.timer (daily PQC auto-updates)"
            )?;
        }
        UpdateTimerAction::Disable => {
            set_timer_enabled(false).await?;
            writeln!(out, "disabled and stopped hopak-update.timer")?;
        }
        UpdateTimerAction::Status => {
            let state = match timer_is_enabled().await {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unavailable (systemd inactive or unit not installed)",
            };
            writeln!(out, "hopak-update.timer: {state}")?;
        }
    }
    Ok(())
}

fn run_keygen(args: &UpdateKeygenArgs, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    crate::runner::no_core_dumps()?;
    fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("creating key directory {}", args.out_dir.display()))?;
    let seed_path = args.out_dir.join("release.seed");
    let pub_path = args.out_dir.join("release.pub");
    if !args.force && (fs::symlink_metadata(&seed_path).is_ok() || fs::symlink_metadata(&pub_path).is_ok()) {
        bail!(
            "refusing to overwrite existing key files in {} (pass --force to overwrite)",
            args.out_dir.display()
        );
    }
    let seed = ReleaseSigningSeed::generate().context("generating ML-DSA-87 signing seed")?;
    let pub_key = seed.public_key().context("deriving ML-DSA-87 public key")?;
    let armored_seed = seed.to_armored();
    let armored_pub = format!(
        "# Hopak CNSA 2.0 ML-DSA-87 release public key (fingerprint {})\n{}\n",
        pub_key.fingerprint(),
        pub_key.to_armored()
    );
    write_secret_file(&seed_path, armored_seed.as_bytes())?;
    atomic_write_file(&pub_path, armored_pub.as_bytes(), 0o644).context("writing ML-DSA-87 public key")?;
    writeln!(
        out,
        "generated ML-DSA-87 (FIPS 204 Level 5) release signing keypair:"
    )?;
    writeln!(out, "  fingerprint: {}", pub_key.fingerprint())?;
    writeln!(
        out,
        "  secret seed: {} (mode 0600 — store in GitHub secret {SIGNING_SEED_ENV})",
        seed_path.display()
    )?;
    writeln!(
        out,
        "  public key:  {} (install to /etc/hopak/release-keys.d/ or OFFICIAL_RELEASE_KEYS)",
        pub_path.display()
    )?;
    Ok(())
}

fn run_sign(args: &UpdateSignArgs, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    crate::runner::no_core_dumps()?;
    let seed_text: Zeroizing<String> = if let Some(path) = &args.key_file {
        Zeroizing::new(
            fs::read_to_string(path)
                .with_context(|| format!("reading ML-DSA-87 seed from {}", path.display()))?,
        )
    } else if let Ok(env_val) = std::env::var(SIGNING_SEED_ENV) {
        Zeroizing::new(env_val)
    } else {
        bail!(
            "provide --key-file <PATH> or set environment variable {SIGNING_SEED_ENV} \
             (secrets are never accepted on the command line)"
        );
    };
    let seed =
        ReleaseSigningSeed::from_armored(&seed_text).context("parsing ML-DSA-87 release signing seed")?;
    let raw_sums = fs::read(&args.sums)
        .with_context(|| format!("reading SHA384SUMS manifest {}", args.sums.display()))?;
    let sums_str = std::str::from_utf8(&raw_sums).context("SHA384SUMS is not valid UTF-8")?;
    let parsed = parse_sha384sums(sums_str).context("validating SHA384SUMS before signing")?;
    let sig = seed
        .sign_manifest(&args.tag, &raw_sums)
        .context("signing SHA384SUMS with ML-DSA-87")?;
    let armored = sig.to_armored();
    atomic_write_file(&args.out, armored.as_bytes(), 0o644).context("writing ML-DSA-87 signature file")?;
    writeln!(
        out,
        "signed {} ({} asset(s)) for tag {} with ML-DSA-87 key {} -> {}",
        args.sums.display(),
        parsed.len(),
        printable(&args.tag),
        sig.fingerprint(),
        args.out.display()
    )?;
    Ok(())
}

fn run_verify(args: &UpdateVerifyArgs, out: &mut impl std::io::Write) -> anyhow::Result<()> {
    let keys = load_trusted_release_keys(
        args.pubkey.as_deref(),
        Some(Path::new(hopak_update::crypto::SYSTEM_RELEASE_KEYS_DIR)),
    )
    .context("loading trusted ML-DSA-87 release public keys")?;
    let raw_sums = fs::read(&args.sums)
        .with_context(|| format!("reading SHA384SUMS manifest {}", args.sums.display()))?;
    let sig_text = fs::read_to_string(&args.sig)
        .with_context(|| format!("reading ML-DSA-87 signature {}", args.sig.display()))?;
    let sig = ReleaseSignature::from_armored(&sig_text).context("parsing ML-DSA-87 signature")?;
    let verified = verify_and_parse_manifest(&args.tag, &raw_sums, &sig, &keys)
        .context("verifying ML-DSA-87 release signature")?;
    writeln!(
        out,
        "verified tag {} ({} asset(s)) with ML-DSA-87 key {}",
        printable(&verified.tag),
        verified.digests.len(),
        verified.verified_by_fingerprint
    )?;
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut with_newline = Zeroizing::new(Vec::with_capacity(bytes.len().saturating_add(1)));
    with_newline.extend_from_slice(bytes);
    with_newline.push(b'\n');
    write_atomic_0600(path, &with_newline)
}
