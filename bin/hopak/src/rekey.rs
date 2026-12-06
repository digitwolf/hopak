//! `hopak rekey`: rotate, stage (`--announce`), or commit (`--commit`) this node's `hpk0` mesh
//! WireGuard key via the local agent's Unix socket (`DESIGN.md` section 3.6).

use std::io::Write;

use anyhow::{Context, bail};
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{KEY_MAX_LIFETIME_SECS, KEY_ROTATION_SECS, WgPublicKey};
use hopakd::LocalClient;

use crate::args::{Paths, RekeyArgs};
use crate::untrusted::printable;

/// Runs `hopak rekey`.
pub async fn run(paths: &Paths, args: &RekeyArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mode = if args.announce {
        1
    } else if args.commit {
        2
    } else {
        0
    };
    let mut client = LocalClient::connect(&paths.agent_socket)
        .await
        .with_context(|| format!("connecting to local agent at {}", paths.agent_socket.display()))?;
    let request = wire::LocalRequest::from(Req::Rekey(wire::LocalRekey {
        mode,
        force: args.force,
    }));
    let reply = client
        .request(&request)
        .await
        .context("requesting mesh key rotation from local agent")?;
    match reply.reply {
        Some(Reply::Rekey(info)) => {
            let old_key = WgPublicKey::try_from(info.old_wg_pub.as_slice())
                .map(|k| k.to_string())
                .unwrap_or_else(|_| "<invalid>".to_owned());
            let active_key = WgPublicKey::try_from(info.active_wg_pub.as_slice())
                .map(|k| k.to_string())
                .unwrap_or_else(|_| "<invalid>".to_owned());
            writeln!(
                out,
                "mesh key {}: record seq {}",
                printable(&info.action),
                info.record_seq
            )?;
            writeln!(out, "  previous key:   {old_key}")?;
            writeln!(out, "  active key:     {active_key}")?;
            if !info.next_wg_pub.is_empty()
                && let Ok(next_key) = WgPublicKey::try_from(info.next_wg_pub.as_slice())
            {
                writeln!(out, "  announced next: {next_key}")?;
            }
            if info.key_issued_at > 0 {
                let due = info.key_issued_at.saturating_add(KEY_ROTATION_SECS);
                let exp = info.key_issued_at.saturating_add(KEY_MAX_LIFETIME_SECS);
                writeln!(
                    out,
                    "  key issued at:  {} (rotate at {due}, expires at {exp})",
                    info.key_issued_at
                )?;
            }
            Ok(())
        }
        Some(Reply::Notice(notice)) => bail!("{}", printable(&notice.text)),
        other => bail!("unexpected reply from local agent: {other:?}"),
    }
}
