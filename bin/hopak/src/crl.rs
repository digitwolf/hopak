//! `hopak admin crl`: inspect, sign, distribute, and export authority-signed mesh Certificate
//! Revocation Lists (`RevocationList`, `SignedKind::Crl`).

use std::fs;
use std::io::Write;
use std::str::FromStr;

use anyhow::{Context, bail};
use hopak_keystore::AuthoritySigner;
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{
    CrlNumber, KeyId, NodeId, NoticeCode, RevocationList, RevocationReason, RevocationTarget, WallTime,
};
use hopakd::LocalClient;
use hopakd::text::{hex, parse_hex};
use prost::Message as _;

use crate::admin::fetch;
use crate::args::{CrlCommand, CrlExportArgs, CrlRevokeArgs, DAY, Paths};
use crate::authority::{AdminDir, CustodyMode, PassphraseSource};
use crate::coord::CoordClient;
use crate::roster::Base;
use crate::runner::Runner;
use crate::untrusted::printable;

/// Dispatches `hopak admin crl <subcommand>`.
pub async fn run(
    paths: &Paths,
    command: CrlCommand,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        CrlCommand::Ls { json } => ls(paths, runner.clock.now(), json, out).await,
        CrlCommand::Revoke(args) => revoke(paths, &args, runner, out).await,
        CrlCommand::Export(args) => export(paths, &args, out).await,
    }
}

async fn ls(paths: &Paths, now: WallTime, as_json: bool, out: &mut impl Write) -> anyhow::Result<()> {
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .with_context(|| format!("connecting to local agent at {}", paths.agent_socket.display()))?;
    let (Some((mesh, _)), update) = fetch(&mut agent).await? else {
        bail!("the local agent belongs to no mesh yet");
    };
    let dir = AdminDir::new(&paths.admin_dir);
    let authority = dir
        .public_key()
        .context("reading the authority public key")?
        .context("no authority key found; run `hopak admin init` first")?;
    let base = Base::verify(mesh, authority, update)?;
    let Some(verified) = base.state().crl() else {
        if as_json {
            writeln!(out, "{{\"crl\":null}}")?;
        } else {
            writeln!(out, "no mesh CRL has been published yet")?;
        }
        return Ok(());
    };
    let crl = verified.object();
    if as_json {
        let entries: Vec<serde_json::Value> = crl
            .entries()
            .iter()
            .map(|e| {
                serde_json::json!({
                    "kind": e.target().kind().to_string(),
                    "target": format_target(e.target()),
                    "revoked_at": e.revoked_at().as_secs(),
                    "reason": e.reason().to_string(),
                    "node_id": e.node_id().map(u16::from),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "crl_number": crl.crl_number().get(),
            "issued_at": crl.issued_at().as_secs(),
            "next_update": crl.next_update().as_secs(),
            "stale": crl.is_stale(now),
            "entries": entries,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
        return Ok(());
    }
    writeln!(
        out,
        "mesh CRL #{} (issued {}, next_update {}, stale: {}, {} entries)",
        crl.crl_number().get(),
        crl.issued_at().as_secs(),
        crl.next_update().as_secs(),
        crl.is_stale(now),
        crl.entries().len()
    )?;
    for entry in crl.entries() {
        let node = entry
            .node_id()
            .map(|id| format!(" node={id}"))
            .unwrap_or_default();
        writeln!(
            out,
            "  {:<20} {:<44} reason={:<22} at={}{}",
            entry.target().kind().to_string(),
            format_target(entry.target()),
            entry.reason().to_string(),
            entry.revoked_at().as_secs(),
            node,
        )?;
    }
    Ok(())
}

fn collect_revoke_targets(
    args: &CrlRevokeArgs,
    base: &Base,
) -> anyhow::Result<Vec<(RevocationTarget, Option<NodeId>)>> {
    let mut targets = Vec::new();
    if let Some(wg_key) = args.wg_key {
        targets.push((RevocationTarget::WgKey(wg_key), None));
    }
    if let Some(sig_hex) = &args.sig_key_id {
        let raw = parse_hex(sig_hex).context("--sig-key-id must be 16 hex characters (8 bytes)")?;
        let id = KeyId::try_from(raw.as_slice()).context("--sig-key-id must be 8 bytes")?;
        targets.push((RevocationTarget::SigKeyId(id), None));
    }
    if let Some(serial_hex) = &args.cert_serial {
        let raw = parse_hex(serial_hex).context("--cert-serial must be valid hexadecimal")?;
        if raw.is_empty() || raw.len() > 20 || raw.iter().all(|&b| b == 0) {
            bail!("--cert-serial must be 1..=20 positive non-zero bytes");
        }
        targets.push((RevocationTarget::CertSerial(raw), None));
    }
    if let Some(node_name) = &args.node {
        let mut matched = false;
        if let Some(member) = base
            .roster()
            .members()
            .iter()
            .find(|m| m.name().as_str() == node_name)
        {
            matched = true;
            if let Some(rec) = base.state().record(member.node_id()) {
                targets.push((
                    RevocationTarget::WgKey(rec.object().wg_key()),
                    Some(member.node_id()),
                ));
            }
            targets.push((
                RevocationTarget::SigKeyId(member.identity_key().key_id()),
                Some(member.node_id()),
            ));
        }
        if let Some(spoke) = base
            .roster()
            .spokes()
            .iter()
            .find(|s| s.name().as_str() == node_name)
        {
            matched = true;
            targets.push((RevocationTarget::WgKey(spoke.wg_key()), Some(spoke.node_id())));
        }
        if !matched {
            bail!("no member or device named {node_name:?} found in the current roster");
        }
    }
    if targets.is_empty() {
        bail!("specify at least one of --wg-key, --sig-key-id, --cert-serial, or --node");
    }
    Ok(targets)
}

fn verify_base_with_repair(
    dir: &AdminDir,
    mesh: hopak_proto::MeshId,
    signer_pub: &hopak_proto::SigPublicKey,
    update: wire::Update,
) -> anyhow::Result<Base> {
    let anchor = dir
        .public_key()
        .ok()
        .flatten()
        .unwrap_or_else(|| signer_pub.clone());
    match Base::verify(mesh, anchor.clone(), update.clone()) {
        Ok(base) => Ok(base),
        Err(anchor_err) if anchor != *signer_pub => match Base::verify(mesh, signer_pub.clone(), update) {
            Ok(base) => {
                dir.keep_public_key(signer_pub)?;
                Ok(base)
            }
            Err(_) => Err(anchor_err),
        },
        Err(err) => Err(err),
    }
}

async fn revoke(
    paths: &Paths,
    args: &CrlRevokeArgs,
    runner: &mut Runner<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reason = RevocationReason::from_str(&args.reason)
        .map_err(|_err| anyhow::anyhow!("unknown revocation reason {:?}", args.reason))?;
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .with_context(|| format!("connecting to local agent at {}", paths.agent_socket.display()))?;
    let (Some((mesh, _)), update) = fetch(&mut agent).await? else {
        bail!("the local agent belongs to no mesh yet");
    };
    let dir = AdminDir::new(&paths.admin_dir);
    let custody = dir.custody_info();
    let passphrase = if custody.mode == CustodyMode::TpmPcrOnly {
        None
    } else {
        Some(
            PassphraseSource::from_option(args.passphrase_file.clone())
                .read(custody.mode.unlock_prompt(), false)?,
        )
    };
    let mut local_signer = dir
        .open_signer(passphrase.as_ref(), Some(mesh))
        .context("opening the sealed authority key")?;
    let base = verify_base_with_repair(&dir, mesh, local_signer.public_key(), update)?;
    let now = runner.clock.now();
    let new_targets = collect_revoke_targets(args, &base)?;

    let mut wire_entries: Vec<wire::RevocationEntry> = base
        .state()
        .crl()
        .map(|v| {
            v.object()
                .entries()
                .iter()
                .map(|e| wire::RevocationEntry {
                    target_kind: u32::from(e.target().kind()),
                    target: e.target().as_bytes().to_vec(),
                    revoked_at: e.revoked_at().as_secs(),
                    reason: u32::from(e.reason()),
                    node_id: e.node_id().map(u32::from).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();

    let mut added = 0_usize;
    for (target, node_id) in new_targets {
        let kind_wire = u32::from(target.kind());
        let bytes = target.as_bytes();
        if wire_entries
            .iter()
            .any(|e| e.target_kind == kind_wire && e.target.as_slice() == bytes)
        {
            continue;
        }
        wire_entries.push(wire::RevocationEntry {
            target_kind: kind_wire,
            target: bytes.to_vec(),
            revoked_at: now.as_secs(),
            reason: u32::from(reason),
            node_id: node_id.map(u32::from).unwrap_or(0),
        });
        added = added.saturating_add(1);
    }

    let next_num = base
        .state()
        .crl_number()
        .map(|n| CrlNumber::from(n.get().saturating_add(1)))
        .unwrap_or(CrlNumber::from(1));
    let next_update = WallTime::from(
        now.as_secs()
            .saturating_add(args.validity_days.saturating_mul(DAY)),
    );
    let msg = wire::RevocationList {
        format: RevocationList::FORMAT,
        mesh_id: mesh.into(),
        crl_number: next_num.get(),
        issued_at: now.as_secs(),
        next_update: next_update.as_secs(),
        entries: wire_entries,
    };
    let total_entries = msg.entries.len();
    let crl = RevocationList::from_payload(encode_payload(&msg)?)?;
    let signed = local_signer
        .sign_crl(&crl)
        .context("signing mesh CRL")?
        .into_wire();

    submit_crl_everywhere(paths, &mut agent, signed, next_num, total_entries, added, out).await
}

async fn submit_crl_everywhere(
    paths: &Paths,
    agent: &mut LocalClient,
    signed: wire::Signed,
    next_num: CrlNumber,
    total_entries: usize,
    added: usize,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let agent_reply = agent
        .request(&wire::LocalRequest::from(Req::SubmitCrl(wire::SubmitCrl {
            crl: Some(signed.clone()),
        })))
        .await
        .context("handing signed CRL to local agent")?;
    match agent_reply.reply {
        Some(Reply::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::CrlNumber(held)),
        })) if held == next_num.get() => {}
        Some(Reply::Notice(notice)) if notice.code == u32::from(NoticeCode::StoreUnwritable) => {
            bail!(
                "local agent applied CRL #{} but could not write cache: {}",
                next_num.get(),
                printable(&notice.text)
            );
        }
        Some(Reply::Notice(notice)) => {
            bail!(
                "local agent refused CRL #{}: {}",
                next_num.get(),
                printable(&notice.text)
            );
        }
        other => bail!("local agent answered CRL #{} with {other:?}", next_num.get()),
    }
    writeln!(
        out,
        "agent: applied mesh CRL #{} ({total_entries} entries, {added} added)",
        next_num.get(),
    )?;

    let coord_res = async {
        let mut coord = CoordClient::connect(&paths.coord_socket).await?;
        coord
            .ask(Msg::SubmitCrl(wire::SubmitCrl { crl: Some(signed) }))
            .await
    }
    .await;
    match coord_res {
        Ok(Msg::Ack(wire::Ack {
            stored: Some(wire::ack::Stored::CrlNumber(held)),
        })) => {
            writeln!(out, "coordinator: stored mesh CRL #{held}")?;
        }
        Ok(Msg::Notice(notice)) => {
            writeln!(out, "coordinator: refused: {}", printable(&notice.text))?;
        }
        Ok(other) => {
            writeln!(out, "coordinator: unexpected reply {other:?}")?;
        }
        Err(err) => {
            writeln!(
                out,
                "coordinator: unreachable ({})",
                printable(&format!("{err:#}"))
            )?;
        }
    }
    Ok(())
}

async fn export(paths: &Paths, args: &CrlExportArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut agent = LocalClient::connect(&paths.agent_socket)
        .await
        .with_context(|| format!("connecting to local agent at {}", paths.agent_socket.display()))?;
    let (Some((mesh, _)), update) = fetch(&mut agent).await? else {
        bail!("the local agent belongs to no mesh yet");
    };
    let dir = AdminDir::new(&paths.admin_dir);
    let authority = dir
        .public_key()
        .context("reading the authority public key")?
        .context("no authority key found; run `hopak admin init` first")?;
    let base = Base::verify(mesh, authority, update)?;
    let Some(verified) = base.state().crl() else {
        bail!("no mesh CRL is held by the local agent");
    };
    let bytes = verified.to_wire().encode_to_vec();
    if let Some(path) = &args.out {
        fs::write(path, &bytes).with_context(|| format!("writing CRL to {}", path.display()))?;
        writeln!(
            out,
            "exported signed mesh CRL #{} ({} bytes) to {}",
            verified.object().crl_number().get(),
            bytes.len(),
            path.display()
        )?;
    } else {
        writeln!(out, "{}", hex(&bytes))?;
    }
    Ok(())
}

fn format_target(target: &RevocationTarget) -> String {
    match target {
        RevocationTarget::WgKey(key) => key.to_string(),
        RevocationTarget::SigKeyId(id) => hex(id.as_bytes()),
        RevocationTarget::CertSerial(serial) => hex(serial),
    }
}
