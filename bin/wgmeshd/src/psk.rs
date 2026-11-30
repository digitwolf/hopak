//! The spokes' preshared keys on a gateway (DESIGN.md sections 3.1, 9.1 and 9.2):
//! `/var/lib/wgmesh/spokes/<node_id>.psk`, 32 bytes, mode 0600.
//!
//! A key reaches the store only over the agent's own socket and only when it matches the `psk_commit` of a
//! verified spoke entry that names this node as its gateway (`TrustState::admit_spoke`); the agent checks
//! that before it calls [`PskStore::store`]. A key read back at start is not believed either: the netmap
//! builder installs a spoke only if `admit_spoke` takes the key held for it. The functions here block.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use wgmesh_proto::NodeId;
use wgmesh_trust::Psk;

use crate::error::PskError;
use crate::files::{self, Bounded};

/// The suffix of a key file.
const SUFFIX: &str = ".psk";

/// The directory of the spokes' keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PskStore {
    dir: PathBuf,
}

impl PskStore {
    /// The store in `dir`, normally the state directory's `spokes`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The file of one spoke's key.
    pub fn path(&self, node: NodeId) -> PathBuf {
        self.dir.join(format!("{node}{SUFFIX}"))
    }

    /// Every key in the store, by spoke. A file whose name is no node id or whose content is no key of 32
    /// bytes is left alone, logged and skipped.
    pub fn load(&self) -> Result<BTreeMap<NodeId, Psk>, PskError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(source) => {
                return Err(PskError::Dir {
                    path: self.dir.clone(),
                    source,
                });
            }
        };
        let mut keys = BTreeMap::new();
        for entry in entries {
            let entry = entry.map_err(|source| PskError::Dir {
                path: self.dir.clone(),
                source,
            })?;
            let name = entry.file_name();
            let Some(node) = name
                .to_str()
                .and_then(|name| name.strip_suffix(SUFFIX))
                .and_then(|id| id.parse::<u16>().ok())
                .and_then(NodeId::new)
            else {
                continue;
            };
            let path = entry.path();
            let read = files::read_bounded(&path, Psk::LEN).map_err(|source| PskError::Io {
                action: "reading",
                node,
                path: path.clone(),
                source,
            })?;
            match read.as_ref() {
                Some(Bounded::Read(bytes)) => {
                    if let Ok(psk) = Psk::try_from(bytes.as_slice()) {
                        keys.insert(node, psk);
                    } else {
                        tracing::warn!(path = %path.display(), "spoke key file is no key; skipped");
                    }
                }
                Some(Bounded::TooLong(_)) => {
                    tracing::warn!(path = %path.display(), "spoke key file is no key; skipped");
                }
                None => {}
            }
        }
        Ok(keys)
    }

    /// Writes one spoke's key, crash-consistently, with mode 0600; the directory is created with mode 0700.
    pub fn store(&self, node: NodeId, psk: &Psk) -> Result<(), PskError> {
        files::ensure_dir(&self.dir).map_err(|source| PskError::Dir {
            path: self.dir.clone(),
            source,
        })?;
        let path = self.path(node);
        files::write_atomic(&path, psk.expose_bytes()).map_err(|source| PskError::Io {
            action: "writing",
            node,
            path,
            source,
        })
    }

    /// Removes one spoke's key. A key that is not there is no error.
    pub fn remove(&self, node: NodeId) -> Result<(), PskError> {
        let path = self.path(node);
        match fs::remove_file(&path) {
            Ok(()) => files::sync_dir(&path).map_err(|source| PskError::Io {
                action: "removing",
                node,
                path,
                source,
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(PskError::Io {
                action: "removing",
                node,
                path,
                source,
            }),
        }
    }
}
