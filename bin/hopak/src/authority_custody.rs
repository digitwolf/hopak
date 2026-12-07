//! Authority key custody, hardware TPM 2.0 provisioning, Shamir $k$-of-$n$ offline recovery,
//! post-quantum live migration, and `hopak-signerd` CLI entry points (`DESIGN.md` sections 3.6,
//! 4.6, 13.1, and decision-log row 171).

use std::fs;
use std::io::Write;
use std::time::Duration;

use anyhow::{Context, bail};
#[cfg(target_os = "linux")]
use hopak_keystore::TssTpmBackend;
use hopak_keystore::{
    AuthoritySigner, DEFAULT_PCR_SLOTS, MockTpmBackend, RecoveryShare, SoftwareAuthoritySigner,
    TpmHybridAuthoritySigner, TpmProvisionEntropy, combine_shares, split_secret,
};
use hopak_proto::MeshId;
use hopak_trust::seal::{NONCE_LEN, SALT_LEN};
use hopak_trust::{check_signature_key, roster_hash};
use hopakd::LocalClient;
use zeroize::Zeroizing;

use crate::admin::{self, PROMPT, Session};
use crate::args::{
    AuthorityInitTpmArgs, AuthorityMigratePqArgs, AuthorityPasswdArgs, AuthorityPqAlgArg,
    AuthorityRecoverArgs, AuthoritySelector, AuthoritySplitRecoveryArgs, Paths, SignerdArgs,
};
use crate::authority::{
    AdminDir, LocalAuthoritySigner, PassphraseSource, adaptive_seal_params, open_signer_file,
    seal_software_signer_to,
};
use crate::authority_ops::ensure_rank_zero;
use crate::roster;
use crate::runner::Runner;
use crate::secret_file::write_atomic_0600;
use crate::signerd::{SignerdConfig, run_daemon};

const OLD_PROMPT: &str = "current passphrase of the authority key: ";
const NEW_PROMPT: &str = "new passphrase for the authority key (min 16 chars): ";
const TPM_PIN_PROMPT: &str = "owner PIN for the TPM 2.0 authority key (min 8 chars): ";
const RECOVER_PROMPT: &str = "new passphrase for the recovered authority key (min 16 chars): ";

async fn best_effort_mesh_id(paths: &Paths) -> Option<MeshId> {
    let mut agent = LocalClient::connect(&paths.agent_socket).await.ok()?;
    let (mesh, _) = admin::fetch(&mut agent).await.ok()?;
    mesh.map(|(mid, _)| mid)
}

/// `hopak admin authority passwd`: re-seals `authority.key` in `hpkseal` v2 under a new strong
/// passphrase, bound to `SealPurpose::AuthorityKey` and the local mesh ID when available.
pub async fn passwd(paths: &Paths, args: &AuthorityPasswdArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let admin = AdminDir::new(&paths.admin_dir);
    let key_path = args.key_file.clone().unwrap_or_else(|| admin.key_path());
    if !key_path.exists() {
        bail!("no authority key file at {}", key_path.display());
    }
    let mesh_id = best_effort_mesh_id(paths).await;
    let old_pass = PassphraseSource::from_option(args.old_passphrase_file.clone()).read(OLD_PROMPT, false)?;
    let opened = open_signer_file(&key_path, &old_pass, mesh_id)?;
    let LocalAuthoritySigner::Software(signer) = opened else {
        bail!(
            "{} is a hardware TPM bundle; rotate it with `hopak admin authority init-tpm` instead",
            key_path.display()
        );
    };
    let new_source = PassphraseSource::from_option(args.new_passphrase_file.clone());
    // `authority passwd` always enforces the 16-byte / 6-distinct-byte / non-sequential floor.
    let new_pass = new_source.read_for_software_seal(NEW_PROMPT, true)?;
    let params = adaptive_seal_params(&new_source);
    seal_software_signer_to(&key_path, &signer, &new_pass, mesh_id, params, true)?;
    if args.key_file.is_none() && admin.public_key().ok().flatten().is_none() {
        admin.keep_public_key(signer.public_key())?;
    }
    writeln!(
        out,
        "authority key: re-sealed {} in hpkseal v2 (key id {}, memory {} KiB, {} pass(es))",
        key_path.display(),
        signer.public_key().key_id(),
        params.memory_kib(),
        params.passes()
    )?;
    Ok(())
}

/// `hopak admin authority init-tpm`: provisions a non-exportable `HybridP256MlDsa87` authority key
/// bound to TPM 2.0 PCR `[0, 2, 7]` + owner PIN (`authority.tpm`).
pub async fn init_tpm(
    paths: &Paths,
    args: &AuthorityInitTpmArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let admin = AdminDir::new(&paths.admin_dir);
    admin.prepare()?;
    let bundle_path = args.out.clone().unwrap_or_else(|| admin.tpm_bundle_path());
    if bundle_path.exists() && !args.force {
        bail!(
            "TPM authority bundle {} already exists (pass --force to replace)",
            bundle_path.display()
        );
    }
    let mesh_id = best_effort_mesh_id(paths).await;
    let pin_source = PassphraseSource::from_option(args.passphrase_file.clone());
    let pin = pin_source.read_for_tpm_pin(TPM_PIN_PROMPT, true)?;
    let params = adaptive_seal_params(&pin_source);

    let mut kek = Zeroizing::new([0_u8; 32]);
    let mut pq_seed = Zeroizing::new([0_u8; 32]);
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    runner.random.fill(kek.as_mut_slice(), "TPM KEK")?;
    runner.random.fill(pq_seed.as_mut_slice(), "TPM ML-DSA-87 seed")?;
    runner.random.fill(&mut salt, "hpkseal v2 salt")?;
    runner.random.fill(&mut nonce, "hpkseal v2 nonce")?;
    let entropy = TpmProvisionEntropy {
        kek: *kek,
        mldsa87_seed: *pq_seed,
        seal_salt: salt,
        seal_nonce: nonce,
    };
    let pcr_slots = DEFAULT_PCR_SLOTS;

    let (pub_key, encoded_bundle) = if args.mock_tpm_state {
        let srk_path = admin.mock_tpm_srk_path();
        let srk: [u8; 32] = if srk_path.exists() {
            let srk_read_path = srk_path.clone();
            let raw = tokio::task::spawn_blocking(move || {
                fs::read(&srk_read_path)
                    .context("reading mock-tpm.srk")
                    .map(Zeroizing::new)
            })
            .await
            .context("mock TPM SRK read worker")??;
            raw.as_slice()
                .try_into()
                .map_err(|_err| anyhow::anyhow!("mock-tpm.srk must be 32 bytes"))?
        } else {
            let mut fresh = [0_u8; 32];
            runner.random.fill(&mut fresh, "mock TPM SRK")?;
            let srk_write_path = srk_path.clone();
            tokio::task::spawn_blocking(move || write_atomic_0600(&srk_write_path, &fresh))
                .await
                .context("mock TPM SRK write worker")??;
            fresh
        };
        let backend = MockTpmBackend::new(srk);
        let (signer, bundle) =
            TpmHybridAuthoritySigner::provision(backend, pin, mesh_id, pcr_slots, params, &entropy)
                .context("provisioning mock-TPM HybridP256MlDsa87 authority key")?;
        (
            signer.public_key().clone(),
            bundle.encode().context("encoding TPM authority bundle")?,
        )
    } else {
        #[cfg(target_os = "linux")]
        {
            let backend = TssTpmBackend::from_env_or_default().context("opening /dev/tpmrm0")?;
            let (signer, bundle) =
                TpmHybridAuthoritySigner::provision(backend, pin, mesh_id, pcr_slots, params, &entropy)
                    .context("provisioning TPM 2.0 HybridP256MlDsa87 authority key")?;
            (
                signer.public_key().clone(),
                bundle.encode().context("encoding TPM authority bundle")?,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _unused = (pin, mesh_id, pcr_slots, params, entropy);
            bail!("hardware TPM 2.0 provisioning requires Linux (/dev/tpmrm0)");
        }
    };

    write_atomic_0600(&bundle_path, &encoded_bundle)?;
    if args.out.is_none() && !admin.key_path().exists() {
        admin.keep_public_key(&pub_key)?;
    }
    writeln!(
        out,
        "tpm authority key: provisioned {} in {} (key id {}, PCRs {:?})",
        pub_key.alg(),
        bundle_path.display(),
        pub_key.key_id(),
        pcr_slots
    )?;
    writeln!(out, "  public key: {pub_key}")?;
    Ok(())
}

/// `hopak admin authority split-recovery`: splits a software authority key into $k$-of-$n$
/// `SHA-384`-committed Shamir shares (`hpkshare1:...`) for distributed offline custody.
pub fn split_recovery(
    paths: &Paths,
    args: &AuthoritySplitRecoveryArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if args.threshold < 2 || args.threshold > args.shares {
        bail!(
            "invalid threshold {} for {} share(s): require 2 <= threshold <= shares",
            args.threshold,
            args.shares
        );
    }
    let admin = AdminDir::new(&paths.admin_dir);
    let key_path = args.key_file.clone().unwrap_or_else(|| admin.key_path());
    let pass = PassphraseSource::from_option(args.passphrase_file.clone()).read(PROMPT, false)?;
    let opened = open_signer_file(&key_path, &pass, None)?;
    let LocalAuthoritySigner::Software(signer) = opened else {
        bail!("Shamir secret splitting applies to software authority keys (offline Rank-0 roots)");
    };
    let exported = signer.export_secret_bytes();
    let coeff_len = exported
        .len()
        .checked_mul(usize::from(args.threshold.saturating_sub(1)))
        .context("Shamir entropy length overflow")?;
    let mut coeff_entropy = Zeroizing::new(vec![0_u8; coeff_len]);
    runner
        .random
        .fill(coeff_entropy.as_mut_slice(), "Shamir polynomial coefficients")?;
    let shares = split_secret(&exported, args.threshold, args.shares, &coeff_entropy)
        .context("splitting authority key into Shamir shares")?;

    fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("creating share output directory {}", args.out_dir.display()))?;
    for share in &shares {
        let filename = format!("share-{}-of-{}.txt", share.index(), share.total());
        let dst = args.out_dir.join(filename);
        if dst.exists() && !args.force {
            bail!("{} already exists (pass --force to overwrite)", dst.display());
        }
        let mut armored = share.to_armored_string();
        armored.push('\n');
        write_atomic_0600(&dst, armored.as_bytes())?;
    }
    writeln!(
        out,
        "shamir recovery: split {} authority key (key id {}) into {}-of-{} shares in {}",
        signer.public_key().alg(),
        signer.public_key().key_id(),
        args.threshold,
        args.shares,
        args.out_dir.display()
    )?;
    Ok(())
}

/// `hopak admin authority recover`: reconstructs a software authority key from $\ge k$ Shamir
/// recovery shares (`--share-file`), verifies its commitment, and seals it in `hpkseal` v2.
pub async fn recover(paths: &Paths, args: &AuthorityRecoverArgs, out: &mut impl Write) -> anyhow::Result<()> {
    if args.share_files.len() < 2 {
        bail!("provide at least 2 `--share-file <FILE>` arguments to reconstruct an authority key");
    }
    let share_paths = args.share_files.clone();
    let shares = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<RecoveryShare>> {
        let mut parsed = Vec::with_capacity(share_paths.len());
        for path in &share_paths {
            let raw = Zeroizing::new(
                fs::read_to_string(path)
                    .with_context(|| format!("reading recovery share {}", path.display()))?,
            );
            let share = raw
                .parse::<RecoveryShare>()
                .with_context(|| format!("verifying recovery share {}", path.display()))?;
            parsed.push(share);
        }
        Ok(parsed)
    })
    .await
    .context("reading Shamir shares")??;
    let secret = combine_shares(&shares).context("reconstructing authority key from Shamir shares")?;
    let signer = SoftwareAuthoritySigner::from_exported_secret_bytes(&secret)
        .context("rebuilding software authority signer from recovered secret")?;
    check_signature_key(signer.public_key()).context("verifying recovered authority public key")?;

    let admin = AdminDir::new(&paths.admin_dir);
    let out_path = if let Some(p) = &args.out {
        p.clone()
    } else {
        admin.prepare()?;
        admin.key_path()
    };
    if out_path.exists() && !args.force {
        bail!("{} already exists (pass --force to replace)", out_path.display());
    }
    let mesh_id = if args.out.is_none() {
        best_effort_mesh_id(paths).await
    } else {
        None
    };
    let pass_src = PassphraseSource::from_option(args.new_passphrase_file.clone());
    let pass = pass_src.read_for_software_seal(RECOVER_PROMPT, true)?;
    let params = adaptive_seal_params(&pass_src);
    seal_software_signer_to(&out_path, &signer, &pass, mesh_id, params, args.force)?;
    if args.out.is_none() {
        admin.keep_public_key(signer.public_key())?;
    }
    writeln!(
        out,
        "recovered {} authority key (key id {}) and sealed in {}",
        signer.public_key().alg(),
        signer.public_key().key_id(),
        out_path.display()
    )?;
    Ok(())
}

fn generate_pq_signer(
    alg: AuthorityPqAlgArg,
    random_src: &crate::runner::Random,
) -> anyhow::Result<SoftwareAuthoritySigner> {
    match alg {
        AuthorityPqAlgArg::HybridEd25519MlDsa87 => {
            let mut ed_seed = Zeroizing::new([0_u8; 32]);
            let mut pq_seed = Zeroizing::new([0_u8; 32]);
            random_src.fill(ed_seed.as_mut_slice(), "hybrid Ed25519 seed")?;
            random_src.fill(pq_seed.as_mut_slice(), "hybrid ML-DSA-87 seed")?;
            SoftwareAuthoritySigner::from_hybrid_ed25519_mldsa87_seeds(*ed_seed, *pq_seed)
                .context("generating HybridEd25519MlDsa87 authority key")
        }
        AuthorityPqAlgArg::MlDsa87 => {
            let mut pq_seed = Zeroizing::new([0_u8; 32]);
            random_src.fill(pq_seed.as_mut_slice(), "ML-DSA-87 seed")?;
            SoftwareAuthoritySigner::from_mldsa87_seed(*pq_seed).context("generating MlDsa87 authority key")
        }
    }
}

/// `hopak admin authority migrate-pq`: zero-downtime live transition of an existing mesh's Rank-0
/// authority key to `HybridEd25519MlDsa87` (default) or `MlDsa87`.
pub async fn migrate_pq(
    paths: &Paths,
    args: &AuthorityMigratePqArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let new_pass_source = PassphraseSource::from_option(
        args.new_passphrase_file
            .clone()
            .or_else(|| args.sign.passphrase_file.clone()),
    );
    let enforce_policy =
        args.new_passphrase_file.is_some() || matches!(new_pass_source, PassphraseSource::Terminal);
    let new_pass = if enforce_policy {
        new_pass_source.read_for_software_seal(NEW_PROMPT, true)?
    } else {
        new_pass_source.read(PROMPT, false)?
    };
    let seal_params = adaptive_seal_params(&new_pass_source);

    let mut session = Session::open(paths, &args.sign, out, runner.clock.clone()).await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    let old_pub = session.authority.public_key().clone();
    ensure_rank_zero(session.base.roster(), &old_pub)?;

    let mut new_signer = generate_pq_signer(args.alg, &runner.random)?;
    let new_pub = new_signer.public_key().clone();

    // Step 1: Sign bridge roster S+1 with the existing Rank-0 key, placing `new_pub` at Rank 0.
    let mut msg1 = session.base.message()?;
    let rank = roster::add_authority(&mut msg1, &new_pub, true)?;
    debug_assert_eq!(rank, 0);
    let candidate1 = session.successor(msg1)?;
    crate::policy::verify_candidate(&candidate1, session.me, false)?;
    let signed1 = session.sign_roster(&candidate1, out).await?;
    session.finish(paths, &signed1, candidate1.serial(), out).await?;

    // Persist backup of previous key file before swapping `authority.key` to the new Rank-0 PQ key.
    let admin = AdminDir::new(&paths.admin_dir);
    let key_path = admin.key_path();
    let admin_dir_clone = paths.admin_dir.clone();
    let key_path_for_backup = key_path.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        if key_path_for_backup.exists() {
            let backup_path = admin_dir_clone.join("authority.key.pre-pq");
            let prev_bytes = fs::read(&key_path_for_backup)
                .with_context(|| format!("reading {}", key_path_for_backup.display()))?;
            write_atomic_0600(&backup_path, &prev_bytes)?;
        }
        Ok(())
    })
    .await
    .context("backing up pre-PQ authority key")??;
    seal_software_signer_to(
        &key_path,
        &new_signer,
        &new_pass,
        Some(session.mesh),
        seal_params,
        true,
    )?;
    if admin.public_key().ok().flatten().is_none() {
        admin.keep_public_key(&new_pub)?;
    }

    // Step 2 (optional `--retire-old`): sign S+2 with `new_signer` removing `old_pub`.
    if args.retire_old {
        let mut msg2: hopak_proto::wire::Roster = hopak_proto::signed::decode_payload(candidate1.payload())
            .context("decoding bridge roster for old-key retirement")?;
        roster::remove_authority(&mut msg2, &AuthoritySelector::PublicKey(old_pub.clone()))?;
        let candidate2 = roster::successor(&candidate1, msg2, runner.clock.now())?;
        crate::policy::verify_candidate(&candidate2, session.me, false)?;
        let signed2 = new_signer
            .sign_roster(&candidate2)
            .context("signing S+2 roster with new PQ authority key")?
            .into_wire();
        let serial2 = candidate2.serial();
        admin.record_signed(serial2, roster_hash(&candidate2), &signed2)?;
        writeln!(out, "signed: roster {serial2}")?;
        session.hand_signed(&signed2, serial2, out).await?;
        session.authority = crate::admin::SessionSigner::Local(LocalAuthoritySigner::Software(new_signer));
        session.finish(paths, &signed2, serial2, out).await?;
    }

    writeln!(
        out,
        "authority: migrated Rank-0 authority to {} (key id {}) in {}",
        new_pub.alg(),
        new_pub.key_id(),
        key_path.display()
    )?;
    Ok(())
}

/// `hopak admin signerd`: runs the privilege-separated `AF_UNIX` authority signing daemon.
pub async fn signerd(paths: &Paths, args: &SignerdArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let config = SignerdConfig {
        socket_path: args.socket.clone(),
        admin_dir: paths.admin_dir.clone(),
        idle_timeout: Duration::from_secs(args.idle_timeout_mins.saturating_mul(60)),
    };
    writeln!(
        out,
        "hopak-signerd listening on {} (admin_dir={}, idle_timeout={}m)",
        config.socket_path.display(),
        config.admin_dir.display(),
        args.idle_timeout_mins
    )?;
    out.flush()?;
    run_daemon(config).await
}
