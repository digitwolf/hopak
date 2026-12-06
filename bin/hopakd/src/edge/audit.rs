//! Bounded rotating local JSONL threat audit writer (`/var/lib/hopak/edge-events.jsonl`, mode `0600`,
//! max `16 MiB` x 2 rotations) (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §6.3).
//!
//! Ordinary allowed DNS queries are **never** logged to disk; only security threats, containment actions,
//! and exit failover transitions are persisted.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use hopak_core::threat::ThreatEvent;
use serde_json::json;

/// Primary audit log filename inside `/var/lib/hopak`.
pub const EDGE_AUDIT_FILE: &str = "edge-events.jsonl";
/// Rotated backup audit log filename (`max 2 * 16 MiB = 32 MiB` worst-case disk).
const EDGE_AUDIT_PREV: &str = "edge-events.jsonl.1";
/// Maximum bytes before rotating the primary JSONL file (`16 MiB`).
pub const MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;

/// Bounded, rotating local audit sink for [`ThreatEvent`]s.
#[derive(Debug, Clone)]
pub struct EdgeAuditLog {
    path: PathBuf,
    prev: PathBuf,
}

impl EdgeAuditLog {
    /// Creates an audit log handle rooted at `state_dir`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(EDGE_AUDIT_FILE),
            prev: state_dir.join(EDGE_AUDIT_PREV),
        }
    }

    /// Appends one [`ThreatEvent`] as a single JSONL line (rotating cleanly at [`MAX_AUDIT_BYTES`]).
    ///
    /// Runs synchronously on a blocking thread or best-effort local disk path; I/O errors are returned
    /// to the caller and never terminate the daemon.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if the file cannot be opened or written.
    pub fn append(&self, ev: &ThreatEvent) -> std::io::Result<()> {
        if let Ok(meta) = fs::metadata(&self.path)
            && meta.len() >= MAX_AUDIT_BYTES
        {
            let _ignored = fs::rename(&self.path, &self.prev);
        }
        let line = serde_json::to_string(&json!({
            "at_ms": ev.at.since_origin().as_millis(),
            "severity": ev.severity.as_str(),
            "kind": ev.kind.as_str(),
            "client_ip": ev.client_ip.map(|ip| ip.to_string()),
            "target": ev.target,
            "detail": ev.detail,
            "action": ev.action,
        }))
        .map_err(std::io::Error::other)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        Ok(())
    }
}
