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
use hopak_trust::{Signed, Verified, roster_hash};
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

/// Verifies collected raw signed rosters against the authority chain rooted at `anchor` before decoding
/// payloads. Returns `(verified_entries, unverified_count)`.
fn verify_collected(
    mesh: MeshId,
    anchor: SigPublicKey,
    collected: Vec<(&'static str, wire::Signed)>,
) -> (Vec<LogEntry>, usize) {
    let mut known_authorities: BTreeSet<SigPublicKey> = BTreeSet::new();
    known_authorities.insert(anchor);

    let mut remaining: Vec<(&'static str, Signed<Roster>)> = Vec::with_capacity(collected.len());
    let mut unverified = 0_usize;
    for (source, raw) in collected {
        match Signed::<Roster>::from_wire(raw) {
            Ok(signed) => remaining.push((source, signed)),
            Err(_) => unverified = unverified.saturating_add(1),
        }
    }

    let mut entries: BTreeMap<(Serial, RosterHash), LogEntry> = BTreeMap::new();
    // Fixpoint verification: each verified roster may introduce successor authority keys.
    loop {
        let mut progressed = false;
        let mut next_remaining = Vec::new();
        for (source, signed) in remaining {
            let key = known_authorities
                .iter()
                .copied()
                .find(|candidate| candidate.key_id() == signed.key_id());
            let Some(signer_key) = key else {
                next_remaining.push((source, signed));
                continue;
            };
            match signed.verify(mesh, signer_key) {
                Ok(verified) => {
                    progressed = true;
                    for &auth in verified.object().authorities() {
                        known_authorities.insert(auth);
                    }
                    record_verified(&mut entries, source, &verified);
                }
                Err(_) => {
                    unverified = unverified.saturating_add(1);
                }
            }
        }
        remaining = next_remaining;
        if !progressed {
            break;
        }
    }
    unverified = unverified.saturating_add(remaining.len());
    (entries.into_values().collect(), unverified)
}

/// Inserts or merges a verified roster into `entries`.
fn record_verified(
    entries: &mut BTreeMap<(Serial, RosterHash), LogEntry>,
    source: &'static str,
    verified: &Verified<Roster>,
) {
    let roster = verified.object();
    let serial = roster.serial();
    let hash = roster_hash(roster);
    entries
        .entry((serial, hash))
        .and_modify(|entry| {
            entry.sources.insert(source);
        })
        .or_insert_with(|| {
            let mut sources = BTreeSet::new();
            sources.insert(source);
            LogEntry {
                serial,
                hash,
                issued_at: roster.issued_at().as_secs(),
                signer: verified.signer().key_id(),
                writer: roster.writer().to_owned(),
                authorities: roster.authorities().len(),
                members: roster.members().len(),
                spokes: roster.spokes().len(),
                invites: roster.invites().len(),
                tombstones: roster.tombstones().len(),
                sources,
            }
        });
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
