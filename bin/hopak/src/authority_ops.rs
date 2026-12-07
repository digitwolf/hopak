//! `hopak admin authority add | rm | ls` (DESIGN.md sections 3.6 and 4.6): manage the authority signing
//! keys listed in the roster.
//!
//! Only the rank-0 authority key (first in `roster.authorities`) may sign a roster that changes the
//! authority list (DESIGN.md section 3.2). With `--offline`, `authority add` generates a fresh Ed25519 key,
//! prints it once for paper storage (and optionally seals it to `--out`), and places it at rank 0 so the
//! working key on the hub becomes rank 1 and can no longer change the authority set.

use std::io::Write;

use anyhow::{Context, bail};
use hopak_proto::{Roster, SigPublicKey};
use hopak_trust::AuthoritySecretKey;
use hopakd::text::hex;
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{self, Session};
use crate::args::{AuthorityAddArgs, AuthorityLsArgs, AuthorityRmArgs, Paths};
use crate::authority::{self, AdminDir, PassphraseSource};
use crate::roster;
use crate::runner::Runner;

/// The prompt for the passphrase protecting an exported offline authority key.
const EXPORT_PROMPT: &str = "passphrase for the offline authority key: ";

/// Verifies that `signer` is rank 0 in `roster.authorities()`.
pub(crate) fn ensure_rank_zero(roster: &Roster, signer: &SigPublicKey) -> anyhow::Result<()> {
    match roster.authority(signer.key_id()) {
        Some((0, listed)) if listed == *signer => Ok(()),
        Some((rank, _)) => bail!(
            "signing key {} (key id {}) is rank {rank} in roster {}: only rank 0 (the first authority key) \
             may change the authority list (DESIGN.md section 3.2)",
            signer,
            signer.key_id(),
            roster.serial()
        ),
        None => bail!(
            "signing key {} (key id {}) is not an authority in roster {}",
            signer,
            signer.key_id(),
            roster.serial()
        ),
    }
}

/// Formats a 32-byte offline authority seed as 8 space-separated groups of 8 uppercase hex digits for
/// paper storage, held in a wiping buffer.
fn format_paper_seed(key: &AuthoritySecretKey) -> Zeroizing<String> {
    let raw = Zeroizing::new(hex(key.expose_bytes()));
    let mut grouped = Zeroizing::new(String::with_capacity(raw.len().saturating_add(8)));
    for (index, chunk) in raw.as_bytes().chunks(8).enumerate() {
        if index > 0 {
            grouped.push(' ');
        }
        if let Ok(part) = std::str::from_utf8(chunk) {
            grouped.push_str(part);
        }
    }
    grouped
}

/// `hopak admin authority add` (DESIGN.md sections 3.6 and 4.6).
pub async fn add(
    paths: &Paths,
    args: &AuthorityAddArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if !args.offline && args.key.is_none() {
        bail!("give either --offline or --key Ed25519:<HEX>");
    }
    if args.offline && args.key.is_some() {
        bail!("--offline cannot be combined with --key");
    }
    if let Some(ref key) = args.key {
        hopak_trust::check_signature_key(key).context("invalid authority public key")?;
    }
    if let Some(export_path) = &args.out
        && export_path.exists()
    {
        bail!(
            "{} already exists: refusing to overwrite an existing key file",
            export_path.display()
        );
    }

    // Pre-passphrase check when signing with the default admin key and `authority.pub` is present.
    if args.key_file.is_none()
        && let Some((base, _)) = admin::preflight_base(paths).await?
    {
        let admin_dir = AdminDir::new(&paths.admin_dir);
        if let Some(local_pub) = admin_dir.public_key()? {
            ensure_rank_zero(base.roster(), &local_pub)?;
        }
        if let Some(ref key) = args.key {
            let mut message = base.message()?;
            roster::add_authority(&mut message, key, args.first)?;
        }
    }

    let export_passphrase = if args.offline && args.out.is_some() {
        Some(PassphraseSource::from_option(args.export_passphrase_file.clone()).read(EXPORT_PROMPT, true)?)
    } else {
        None
    };

    let mut session = Session::open_with_key_file(
        paths,
        &args.sign,
        args.key_file.as_deref(),
        out,
        runner.clock.clone(),
    )
    .await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    ensure_rank_zero(session.base.roster(), session.authority.public_key())?;

    let generated = if args.offline {
        let mut raw = [0_u8; 32];
        runner.random.fill(&mut raw, "the offline authority key")?;
        let key = AuthoritySecretKey::from_bytes(&raw);
        raw.zeroize();
        Some(key)
    } else {
        None
    };

    let (new_pub, first) = match (&generated, &args.key) {
        (Some(key), None) => (key.public_key(), true),
        (None, Some(key)) => (key.clone(), args.first),
        _ => bail!("give either --offline or --key <Alg>:<HEX>"),
    };

    let mut message = session.base.message()?;
    let rank = roster::add_authority(&mut message, &new_pub, first)?;
    let candidate = session.successor(message)?;
    crate::policy::verify_candidate(&candidate, session.me, false)?;

    if let (Some(key), Some(export_path), Some(passphrase)) = (&generated, &args.out, &export_passphrase) {
        authority::seal_key_to(export_path, key, passphrase)?;
        writeln!(
            out,
            "offline authority key: sealed in {} (mode 0600)",
            export_path.display()
        )?;
    }

    let signed = session.sign_roster(&candidate, out).await?;
    writeln!(
        out,
        "authority: added {new_pub} (key id {}) at rank {rank} ({} authority key(s) in roster {})",
        new_pub.key_id(),
        candidate.authorities().len(),
        candidate.serial()
    )?;
    session.finish(paths, &signed, candidate.serial(), out).await?;

    if let Some(key) = &generated {
        let paper = format_paper_seed(key);
        writeln!(
            out,
            "\nOffline rank-0 authority key, shown once for paper storage:"
        )?;
        writeln!(out, "  public key: {new_pub}")?;
        writeln!(out, "  key id:     {}", new_pub.key_id())?;
        writeln!(out, "  seed (hex): {}", paper.as_str())?;
        writeln!(
            out,
            "\nStore this offline key safely off this machine. The working key on this hub is now rank 1 \
             and can still sign member/device/policy changes, but can no longer modify the authority list \
             (DESIGN.md section 3.6)."
        )?;
    }
    Ok(())
}

/// `hopak admin authority rm` (DESIGN.md section 4.6).
pub async fn rm(
    paths: &Paths,
    args: &AuthorityRmArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if args.key_file.is_none()
        && let Some((base, _)) = admin::preflight_base(paths).await?
    {
        let admin_dir = AdminDir::new(&paths.admin_dir);
        if let Some(local_pub) = admin_dir.public_key()? {
            ensure_rank_zero(base.roster(), &local_pub)?;
        }
        let mut message = base.message()?;
        roster::remove_authority(&mut message, &args.key)?;
    }

    let mut session = Session::open_with_key_file(
        paths,
        &args.sign,
        args.key_file.as_deref(),
        out,
        runner.clock.clone(),
    )
    .await?;
    session.fresh_enough(&args.sign, &mut *runner.console, out)?;
    ensure_rank_zero(session.base.roster(), session.authority.public_key())?;

    let mut message = session.base.message()?;
    let (old_rank, removed) = roster::remove_authority(&mut message, &args.key)?;
    let candidate = session.successor(message)?;
    crate::policy::verify_candidate(&candidate, session.me, false)?;

    let signed = session.sign_roster(&candidate, out).await?;
    writeln!(
        out,
        "authority: removed {removed} (key id {}, was rank {old_rank}); {} authority key(s) remain in \
         roster {}",
        removed.key_id(),
        candidate.authorities().len(),
        candidate.serial()
    )?;
    session.finish(paths, &signed, candidate.serial(), out).await?;
    Ok(())
}

/// `hopak admin authority ls` (DESIGN.md section 4.6): lists authorities in rank order without unsealing
/// the authority key.
pub async fn ls(paths: &Paths, args: &AuthorityLsArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut notes = Vec::new();
    let (base, _) = admin::read_base(paths, args.passphrase_file.clone(), &mut notes).await?;
    let roster = base.roster();
    if args.json {
        let entries: Vec<serde_json::Value> = roster
            .authorities()
            .iter()
            .enumerate()
            .map(|(rank, key)| {
                serde_json::json!({
                    "rank": rank,
                    "key_id": key.key_id().to_string(),
                    "public_key": key.to_string(),
                    "can_change_authorities": rank == 0,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "roster_serial": roster.serial().get(),
            "authorities": entries,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
        return Ok(());
    }
    out.write_all(&notes)?;
    writeln!(
        out,
        "authorities in roster {} ({} key(s), rank order):",
        roster.serial(),
        roster.authorities().len()
    )?;
    for (rank, key) in roster.authorities().iter().enumerate() {
        let role = if rank == 0 {
            "rank 0 (may change authorities)"
        } else {
            "working key"
        };
        writeln!(out, "  [{rank}] {}  {}  ({role})", key.key_id(), key)?;
    }
    Ok(())
}
