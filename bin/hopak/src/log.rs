//! `hopak admin log` (DESIGN.md section 4.6): fetches and displays verified roster history from the
//! coordinator, local agent, admin directory (`last-signed.roster`), and an optional local cache file.
//!
//! Every roster is verified against the authority chain rooted at this admin directory's authority key
//! before its payload is decoded (DESIGN.md sections 3.2 and 12.2). Unverified envelopes are counted and
//! skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_proto::wire::{self, envelope::Msg};
use hopak_proto::{MeshId, Roster, RosterHash, Serial, SigPublicKey};
use hopak_trust::{Anchor, Batch, Signed, TrustState, Verified, roster_hash};
use hopakd::LocalClient;
use hopakd::text::hex;

use crate::admin;
use crate::args::{LogArgs, Paths};
use crate::authority::AdminDir;
use crate::coord::CoordClient;
use crate::untrusted::printable;

/// Maximum number of `Update` frames drained from the coordinator during one `log` call.
const MAX_UPDATE_FRAMES: usize = 64;
/// How long to wait for a follow-up `Update` frame after the first one arrived.
const DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

/// One verified roster entry collected by [`run`].
#[derive(Debug, Clone)]
pub struct LogEntry {
    /// Verified roster serial.
    pub serial: Serial,
    /// SHA-256 of the signed roster payload.
    pub hash: RosterHash,
    /// When the roster was signed, as Unix seconds.
    pub issued_at: u64,
    /// Key id of the authority that signed this roster.
    pub signer: hopak_proto::KeyId,
    /// Writer software version recorded in the roster.
    pub writer: String,
    /// Counts of roster items.
    pub authorities: usize,
    /// Member count.
    pub members: usize,
    /// Device (spoke) count.
    pub spokes: usize,
    /// Open/lapsed invite count.
    pub invites: usize,
    /// Tombstoned node id count.
    pub tombstones: usize,
    /// Which sources held this roster (`coordinator`, `agent`, `admin-dir`, `cache`).
    pub sources: BTreeSet<&'static str>,
}

/// Fetches roster envelopes from the coordinator admin socket by sending a `Hello` with empty heads.
async fn fetch_from_coordinator(coord_socket: &Path) -> anyhow::Result<(Option<MeshId>, Vec<wire::Signed>)> {
    let mut coord = CoordClient::connect(coord_socket).await?;
    let answer = coord
        .ask(Msg::Hello(wire::Hello {
            cap: 1,
            mesh_id: Vec::new(),
            node_id: 0,
            heads: None,
            nonce_c: Vec::new(),
        }))
        .await?;
    let Msg::Hello(hello) = answer else {
        bail!("the coordinator answered Hello with {answer:?}");
    };
    let mesh = if hello.mesh_id.is_empty() {
        None
    } else {
        Some(MeshId::try_from(hello.mesh_id.as_slice()).context("the coordinator's mesh id")?)
    };
    let mut rosters = Vec::new();
    let mut got_update = false;
    for _ in 0..MAX_UPDATE_FRAMES {
        let wait = if got_update {
            DRAIN_TIMEOUT
        } else {
            crate::coord::TIMEOUT
        };
        let Ok(Ok(frame)) = tokio::time::timeout(wait, coord.receive()).await else {
            break;
        };
        match frame {
            Msg::Update(update) => {
                got_update = true;
                rosters.extend(update.roster_path);
            }
            Msg::Enrol(_) => {
                // `admin.sock` sends stored redemptions after the initial `Update` burst.
                if got_update {
                    break;
                }
            }
            _ => {
                if got_update {
                    break;
                }
            }
        }
    }
    Ok((mesh, rosters))
}

/// Reads signed rosters from a local agent cache file (`cache.bin`).
fn read_cache_rosters(path: &Path) -> anyhow::Result<Vec<wire::Signed>> {
    let limit = u64::try_from(hopakd::cache::MAX_CACHE_LEN).unwrap_or(u64::MAX);
    let file = File::open(path).with_context(|| format!("opening cache {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading cache {}", path.display()))?;
    if bytes.len() > hopakd::cache::MAX_CACHE_LEN {
        bail!(
            "cache {} exceeds the {} byte limit",
            path.display(),
            hopakd::cache::MAX_CACHE_LEN
        );
    }
    let batch =
        hopakd::cache::decode(&bytes, path).with_context(|| format!("decoding cache {}", path.display()))?;
    Ok(batch.rosters)
}

/// Verified candidate rosters indexed by `(Serial, RosterHash)`, with every source tag that supplied them.
type CandidateMap = BTreeMap<(Serial, RosterHash), (Verified<Roster>, Vec<&'static str>)>;

/// Verifies collected raw signed rosters against the authority chain rooted at `anchor` using
/// [`TrustState::restore`], enforcing DESIGN.md section 3.2 (verify-before-decode and the rank-0 rule for
/// authority changes). Returns `(verified_entries, unverified_count)`.
fn verify_collected(
    mesh: MeshId,
    anchor: SigPublicKey,
    collected: Vec<(&'static str, wire::Signed)>,
) -> (Vec<LogEntry>, usize) {
    let mut trusted_keys: BTreeSet<SigPublicKey> = BTreeSet::new();
    trusted_keys.insert(anchor.clone());

    let mut remaining: Vec<(&'static str, Signed<Roster>)> = Vec::with_capacity(collected.len());
    let mut unverified = 0_usize;
    for (source, raw) in collected {
        match Signed::<Roster>::from_wire(raw) {
            Ok(signed) => remaining.push((source, signed)),
            Err(_) => unverified = unverified.saturating_add(1),
        }
    }

    let mut candidates: CandidateMap = BTreeMap::new();
    let trust_anchor = Anchor::AuthorityKey { key: anchor };

    let final_report = loop {
        let mut next_remaining = Vec::new();
        for (source, signed) in remaining {
            let key = trusted_keys
                .iter()
                .find(|candidate| candidate.key_id() == signed.key_id())
                .cloned();
            let Some(signer_key) = key else {
                next_remaining.push((source, signed));
                continue;
            };
            match signed.verify(mesh, signer_key) {
                Ok(verified) => {
                    let key = (verified.object().serial(), roster_hash(verified.object()));
                    candidates
                        .entry(key)
                        .and_modify(|(_, sources)| sources.push(source))
                        .or_insert_with(|| (verified, vec![source]));
                }
                Err(_) => {
                    unverified = unverified.saturating_add(1);
                }
            }
        }
        remaining = next_remaining;

        let batch = Batch {
            rosters: candidates
                .values()
                .map(|(verified, _)| verified.to_wire())
                .collect(),
            records: Vec::new(),
            freshness: Vec::new(),
            crls: Vec::new(),
        };
        let (state, report) = TrustState::restore(mesh, trust_anchor.clone(), batch);

        let mut discovered_new_key = false;
        for roster in state.rosters_since(Serial::from(0)) {
            for authority in roster.object().authorities() {
                if trusted_keys.insert(authority.clone()) {
                    discovered_new_key = true;
                }
            }
        }
        if !discovered_new_key {
            break report;
        }
    };

    let mut entries: Vec<LogEntry> = Vec::new();
    for ((verified, sources), outcome) in candidates.into_values().zip(final_report.rosters) {
        if outcome.is_ok() {
            entries.push(build_entry(&verified, sources));
        } else {
            unverified = unverified.saturating_add(sources.len());
        }
    }
    unverified = unverified.saturating_add(remaining.len());
    (entries, unverified)
}

/// Builds a [`LogEntry`] from a roster accepted by [`TrustState::restore`].
fn build_entry(verified: &Verified<Roster>, sources: Vec<&'static str>) -> LogEntry {
    let roster = verified.object();
    LogEntry {
        serial: roster.serial(),
        hash: roster_hash(roster),
        issued_at: roster.issued_at().as_secs(),
        signer: verified.signer().key_id(),
        writer: roster.writer().to_owned(),
        authorities: roster.authorities().len(),
        members: roster.members().len(),
        spokes: roster.spokes().len(),
        invites: roster.invites().len(),
        tombstones: roster.tombstones().len(),
        sources: sources.into_iter().collect(),
    }
}

/// Collects verified roster history entries without prompting for a passphrase (used by `hopak web`).
pub(crate) async fn collect_entries_for_web(paths: &Paths, limit: usize) -> anyhow::Result<Vec<LogEntry>> {
    let admin_dir = AdminDir::new(&paths.admin_dir);
    let Some(anchor) = admin_dir.public_key()? else {
        return Ok(Vec::new());
    };
    let mut mesh: Option<MeshId> = None;
    let mut collected: Vec<(&'static str, wire::Signed)> = Vec::new();
    if let Ok((coord_mesh, rosters)) = fetch_from_coordinator(&paths.coord_socket).await {
        if mesh.is_none() {
            mesh = coord_mesh;
        }
        for roster in rosters {
            collected.push(("coordinator", roster));
        }
    }
    if let Ok(mut agent) = LocalClient::connect(&paths.agent_socket).await
        && let Ok((agent_mesh, update)) = admin::fetch(&mut agent).await
    {
        if mesh.is_none() {
            mesh = agent_mesh.map(|(m, _)| m);
        }
        for roster in update.roster_path {
            collected.push(("agent", roster));
        }
    }
    if let Ok(Some(signed)) = admin_dir.signed_roster() {
        collected.push(("admin-dir", signed));
    }
    let Some(mesh) = mesh else {
        return Ok(Vec::new());
    };
    let (mut entries, _unverified) = verify_collected(mesh, anchor, collected);
    entries.sort_by_key(|a| std::cmp::Reverse(a.serial));
    entries.truncate(limit);
    Ok(entries)
}

/// `hopak admin log` (DESIGN.md section 4.6).
pub async fn run(paths: &Paths, args: &LogArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let admin_dir = AdminDir::new(&paths.admin_dir);
    let mut notes = Vec::new();
    let anchor = admin::kept_public_key(&admin_dir, args.passphrase_file.clone(), &mut notes)?;

    let mut mesh: Option<MeshId> = None;
    let mut collected: Vec<(&'static str, wire::Signed)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    match fetch_from_coordinator(&paths.coord_socket).await {
        Ok((coord_mesh, rosters)) => {
            if mesh.is_none() {
                mesh = coord_mesh;
            }
            for roster in rosters {
                collected.push(("coordinator", roster));
            }
        }
        Err(error) => {
            warnings.push(format!("coordinator unreachable: {error:#}"));
        }
    }

    match LocalClient::connect(&paths.agent_socket).await {
        Ok(mut agent) => match admin::fetch(&mut agent).await {
            Ok((held, update)) => {
                if let Some((agent_mesh, _)) = held
                    && mesh.is_none()
                {
                    mesh = Some(agent_mesh);
                }
                for roster in update.roster_path {
                    collected.push(("agent", roster));
                }
            }
            Err(error) => warnings.push(format!("local agent fetch failed: {error:#}")),
        },
        Err(error) => warnings.push(format!("local agent unreachable: {error:#}")),
    }

    if let Some(last_roster) = admin_dir.signed_roster()? {
        collected.push(("admin-dir", last_roster));
    }

    if let Some(cache_path) = &args.cache {
        for roster in read_cache_rosters(cache_path)? {
            collected.push(("cache", roster));
        }
    }

    let Some(mesh) = mesh else {
        let detail = if warnings.is_empty() {
            "neither coordinator nor local agent holds a mesh yet".to_owned()
        } else {
            warnings.join("; ")
        };
        bail!("cannot determine mesh id for roster log: {detail}");
    };

    let (mut entries, unverified) = verify_collected(mesh, anchor, collected);
    if let Some(limit) = args.limit
        && entries.len() > limit
    {
        let start = entries.len().saturating_sub(limit);
        entries = entries.split_off(start);
    }

    if args.json {
        return render_json(mesh, &entries, unverified, &warnings, out);
    }
    out.write_all(&notes)?;
    render_text(mesh, &entries, unverified, &warnings, out)
}

/// Renders the verified roster log as JSON.
fn render_json(
    mesh: MeshId,
    entries: &[LogEntry],
    unverified: usize,
    warnings: &[String],
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let json_entries: Vec<serde_json::Value> = entries
        .iter()
        .map(|entry| {
            let sources: Vec<&str> = entry.sources.iter().copied().collect();
            serde_json::json!({
                "serial": entry.serial.get(),
                "issued_at": entry.issued_at,
                "hash": hex(entry.hash.as_bytes()),
                "signer": entry.signer.to_string(),
                "writer": entry.writer,
                "authorities": entry.authorities,
                "members": entry.members,
                "devices": entry.spokes,
                "invites": entry.invites,
                "tombstones": entry.tombstones,
                "sources": sources,
            })
        })
        .collect();
    let doc = serde_json::json!({
        "mesh_id": mesh.to_string(),
        "note": "roster log is a convenience, not evidence (DESIGN.md section 4.6)",
        "unverified_skipped": unverified,
        "warnings": warnings,
        "entries": json_entries,
    });
    writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

/// Renders the verified roster log as human-readable text.
fn render_text(
    mesh: MeshId,
    entries: &[LogEntry],
    unverified: usize,
    warnings: &[String],
    out: &mut impl Write,
) -> anyhow::Result<()> {
    writeln!(
        out,
        "roster log for mesh {mesh} (convenience, not evidence; DESIGN.md section 4.6):"
    )?;
    for warning in warnings {
        writeln!(out, "  note: {}", printable(warning))?;
    }
    if entries.is_empty() {
        writeln!(out, "  (no verified rosters found)")?;
    }
    for entry in entries {
        let hash_full = hex(entry.hash.as_bytes());
        let hash_short = hash_full.get(..16).unwrap_or(&hash_full);
        let sources: Vec<&str> = entry.sources.iter().copied().collect();
        writeln!(
            out,
            "  serial {}  issued_at {}  hash {hash_short}  signer {}  auth {}  members {}  devices {}  \
             invites {}  tombstones {}  writer {:?}  [{}]",
            entry.serial,
            entry.issued_at,
            entry.signer,
            entry.authorities,
            entry.members,
            entry.spokes,
            entry.invites,
            entry.tombstones,
            printable(&entry.writer),
            sources.join(", ")
        )?;
    }
    if unverified > 0 {
        writeln!(out, "  skipped {unverified} unverified roster envelope(s)")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use hopak_proto::signed::encode_payload;
    use hopak_proto::{Endpoint, WallTime};
    use hopak_trust::{AuthoritySecretKey, IdentitySecretKey};

    use super::*;

    fn signed_roster(
        mesh: MeshId,
        serial: u64,
        authorities: &[SigPublicKey],
        member_id: &IdentitySecretKey,
        signer: &AuthoritySecretKey,
    ) -> wire::Signed {
        let mesh4 = crate::roster::mesh4_from([0x10, 0x20]).unwrap();
        let endpoint = Endpoint::from_str("hub.example.net:51820").unwrap();
        let mut msg = crate::roster::init_roster(
            mesh,
            &signer.public_key(),
            mesh4,
            "hub",
            &member_id.public_key(),
            &endpoint,
            WallTime::from(1_800_000_000 + serial),
        );
        msg.serial = serial;
        msg.authorities = authorities.iter().map(SigPublicKey::to_wire).collect();
        msg.writer = format!("hopak 0.1.0 #{serial}");
        let roster = Roster::from_payload(encode_payload(&msg).unwrap()).unwrap();
        signer.sign(&roster).into_wire()
    }

    #[test]
    fn rank_one_cannot_inject_rogue_authority_into_log() {
        let mesh = MeshId::try_from([0x11_u8; 32].as_slice()).unwrap();
        let hub_member = IdentitySecretKey::from_bytes(&[0x01; 32]);
        let anchor_key = AuthoritySecretKey::from_bytes(&[0x10; 32]);
        let offline_rank0 = AuthoritySecretKey::from_bytes(&[0x20; 32]);
        let rogue_key = AuthoritySecretKey::from_bytes(&[0x30; 32]);

        // Serial 1: anchor (rank 0 initially) places offline_rank0 at rank 0 and itself at rank 1.
        let r1 = signed_roster(
            mesh,
            1,
            &[offline_rank0.public_key(), anchor_key.public_key()],
            &hub_member,
            &anchor_key,
        );
        // Serial 2: anchor (now rank 1) illegally tries to add rogue_key to authorities.
        let r2_rogue = signed_roster(
            mesh,
            2,
            &[
                offline_rank0.public_key(),
                anchor_key.public_key(),
                rogue_key.public_key(),
            ],
            &hub_member,
            &anchor_key,
        );
        // Serial 3: rogue_key signs a follow-up roster.
        let r3_forged = signed_roster(
            mesh,
            3,
            &[
                offline_rank0.public_key(),
                anchor_key.public_key(),
                rogue_key.public_key(),
            ],
            &hub_member,
            &rogue_key,
        );

        let (entries, unverified) = verify_collected(
            mesh,
            anchor_key.public_key(),
            vec![
                ("coordinator", r3_forged),
                ("coordinator", r2_rogue),
                ("coordinator", r1),
            ],
        );
        let serials: Vec<u64> = entries.iter().map(|e| e.serial.get()).collect();
        assert_eq!(serials, vec![1], "only serial 1 may be trusted");
        assert_eq!(
            unverified, 2,
            "rank-1 authority change and rogue roster must be skipped"
        );
    }

    #[test]
    fn rank_zero_rotates_authority_and_removed_authority_is_rejected() {
        let mesh = MeshId::try_from([0x22_u8; 32].as_slice()).unwrap();
        let hub_member = IdentitySecretKey::from_bytes(&[0x02; 32]);
        let anchor_key = AuthoritySecretKey::from_bytes(&[0x11; 32]);
        let offline_rank0 = AuthoritySecretKey::from_bytes(&[0x21; 32]);
        let next_rank0 = AuthoritySecretKey::from_bytes(&[0x31; 32]);

        let r1 = signed_roster(
            mesh,
            1,
            &[offline_rank0.public_key(), anchor_key.public_key()],
            &hub_member,
            &anchor_key,
        );
        // Serial 2: rank-1 anchor signs a normal change with identical authorities.
        let r2 = signed_roster(
            mesh,
            2,
            &[offline_rank0.public_key(), anchor_key.public_key()],
            &hub_member,
            &anchor_key,
        );
        // Serial 3: rank-0 offline key rotates to next_rank0 and removes anchor_key.
        let r3 = signed_roster(
            mesh,
            3,
            &[next_rank0.public_key(), offline_rank0.public_key()],
            &hub_member,
            &offline_rank0,
        );
        // Serial 4: next_rank0 signs with the new authority list.
        let r4 = signed_roster(
            mesh,
            4,
            &[next_rank0.public_key(), offline_rank0.public_key()],
            &hub_member,
            &next_rank0,
        );
        // Serial 5: removed anchor_key tries to sign after removal.
        let r5_revoked = signed_roster(
            mesh,
            5,
            &[next_rank0.public_key(), offline_rank0.public_key()],
            &hub_member,
            &anchor_key,
        );

        let (entries, unverified) = verify_collected(
            mesh,
            anchor_key.public_key(),
            vec![
                ("coordinator", r5_revoked),
                ("agent", r4),
                ("coordinator", r3),
                ("last-signed", r2),
                ("cache", r1),
            ],
        );
        let serials: Vec<u64> = entries.iter().map(|e| e.serial.get()).collect();
        assert_eq!(serials, vec![1, 2, 3, 4]);
        assert_eq!(unverified, 1, "revoked authority signature must be skipped");
    }
}
