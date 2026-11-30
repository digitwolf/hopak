//! The agent's state directory (DESIGN.md sections 3.1, 4.4, 9.1 and 11.1): the three keys, the anchor, the
//! cache with its previous generation, and the spokes' preshared keys.
//!
//! ```text
//! /var/lib/wgmesh/            0700, StateDirectory=wgmesh
//!   identity.key              0600  Ed25519 identity key: signs the node record and the hello
//!   mesh.key                  0600  X25519 key of wgm0
//!   gateway.key               0600  X25519 key of wgm-gw0
//!   anchor                    0600  the mesh, the node id and the authority key, from `wgmesh admin init`
//!   cache.bin, cache.bin.prev 0600  the signed state, newest and previous generation
//!   spokes/<node_id>.psk      0600  a spoke's preshared key, on a gateway
//! ```
//!
//! The keys are created at first start and never replaced: a key file of the wrong length is an error, not
//! a reason for a new key. The functions here block; the agent calls them at start, before it serves
//! anything, or on `spawn_blocking`.

use std::fmt;
use std::path::{Path, PathBuf};

use wgmesh_proto::{MeshId, NodeId, SigPublicKey};
use wgmesh_trust::{IdentitySecretKey, WgSecretKey};
use zeroize::Zeroizing;

use crate::cache::Generation;
use crate::error::StateError;
use crate::files::{self, Bounded};
use crate::text::{hex, parse_hex};

/// The length of every key file.
const KEY_LEN: usize = 32;
/// The largest anchor file the agent reads.
const MAX_ANCHOR_LEN: usize = 1024;
/// The first line of the anchor file: its format and version.
const ANCHOR_HEADER: &str = "wgmesh-anchor 1";

/// The agent's state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    /// The state directory at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The directory itself.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The identity key.
    pub fn identity_key(&self) -> PathBuf {
        self.root.join("identity.key")
    }

    /// The key of `wgm0`.
    pub fn mesh_key(&self) -> PathBuf {
        self.root.join("mesh.key")
    }

    /// The key of `wgm-gw0`.
    pub fn gateway_key(&self) -> PathBuf {
        self.root.join("gateway.key")
    }

    /// The anchor.
    pub fn anchor(&self) -> PathBuf {
        self.root.join("anchor")
    }

    /// The newest cache generation.
    pub fn cache(&self) -> PathBuf {
        self.root.join(Generation::Newest.file_name())
    }

    /// The previous cache generation.
    pub fn previous_cache(&self) -> PathBuf {
        self.root.join(Generation::Previous.file_name())
    }

    /// The directory of the spokes' preshared keys.
    pub fn spokes(&self) -> PathBuf {
        self.root.join("spokes")
    }

    /// Creates the directory with mode 0700 if it is absent. systemd's `StateDirectory=` does this for the
    /// unit; a test or a hand-started agent may not have it.
    pub fn ensure(&self) -> Result<(), StateError> {
        files::ensure_dir(&self.root).map_err(|source| StateError::Io {
            action: "creating the directory",
            path: self.root.clone(),
            source,
        })
    }
}

/// The node's three keys (DESIGN.md section 3.1).
pub struct NodeKeys {
    /// Signs the node record and the hello.
    pub identity: IdentitySecretKey,
    /// The WireGuard key of `wgm0`.
    pub mesh: WgSecretKey,
    /// The WireGuard key of `wgm-gw0`, which every spoke's configuration pins.
    pub gateway: WgSecretKey,
}

impl fmt::Debug for NodeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Each key's `Debug` prints its fingerprint.
        f.debug_struct("NodeKeys")
            .field("identity", &self.identity)
            .field("mesh", &self.mesh)
            .field("gateway", &self.gateway)
            .finish()
    }
}

impl NodeKeys {
    /// Reads the three keys, creating each one that is absent from fresh random bytes, with mode 0600. The
    /// second value says which were created.
    pub fn load_or_create(dir: &StateDir) -> Result<(Self, Vec<&'static str>), StateError> {
        let mut created = Vec::new();
        let mut key = |path: PathBuf, what: &'static str| -> Result<Zeroizing<[u8; KEY_LEN]>, StateError> {
            let (bytes, new) = load_or_create_key(&path, what)?;
            if new {
                created.push(what);
            }
            Ok(bytes)
        };
        let identity = key(dir.identity_key(), "identity key")?;
        let mesh = key(dir.mesh_key(), "mesh key")?;
        let gateway = key(dir.gateway_key(), "gateway key")?;
        let keys = Self {
            identity: IdentitySecretKey::from_bytes(&identity),
            mesh: WgSecretKey::from_bytes(&mesh),
            gateway: WgSecretKey::from_bytes(&gateway),
        };
        Ok((keys, created))
    }
}

/// Fills `bytes` from the operating system's random source.
pub fn random(bytes: &mut [u8], what: &'static str) -> Result<(), StateError> {
    getrandom::fill(bytes).map_err(|source| StateError::Random { what, source })
}

/// Reads one key file, or creates it. `true` when it was created.
fn load_or_create_key(
    path: &Path,
    what: &'static str,
) -> Result<(Zeroizing<[u8; KEY_LEN]>, bool), StateError> {
    let read = files::read_bounded(path, KEY_LEN).map_err(|source| StateError::Io {
        action: "reading",
        path: path.to_owned(),
        source,
    })?;
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    match read {
        Some(Bounded::Read(content)) => {
            let Ok(bytes) = <&[u8; KEY_LEN]>::try_from(content.as_slice()) else {
                return Err(StateError::KeyLength {
                    path: path.to_owned(),
                    len: u64::try_from(content.len()).unwrap_or(u64::MAX),
                });
            };
            key.copy_from_slice(bytes);
            Ok((key, false))
        }
        Some(Bounded::TooLong(len)) => Err(StateError::KeyLength {
            path: path.to_owned(),
            len,
        }),
        None => {
            random(key.as_mut_slice(), what)?;
            files::write_atomic(path, key.as_slice()).map_err(|source| StateError::Io {
                action: "writing",
                path: path.to_owned(),
                source,
            })?;
            Ok((key, true))
        }
    }
}

/// What the agent believes without a signature: the mesh it belongs to, its node id there and the authority
/// key the first roster is judged by (DESIGN.md sections 3.2 and 4.4). `wgmesh admin init` gives it once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAnchor {
    /// The mesh.
    pub mesh: MeshId,
    /// This node's id in it.
    pub node: NodeId,
    /// The authority key the first roster must be signed by.
    pub authority: SigPublicKey,
}

impl LocalAnchor {
    /// The anchor of the state directory, or `None` before `init`.
    pub fn load(dir: &StateDir) -> Result<Option<Self>, StateError> {
        let path = dir.anchor();
        let io = |source| StateError::Io {
            action: "reading",
            path: path.clone(),
            source,
        };
        let content = match files::read_bounded(&path, MAX_ANCHOR_LEN).map_err(io)? {
            None => return Ok(None),
            Some(Bounded::TooLong(_)) => return Err(StateError::AnchorSyntax { path, line: 1 }),
            Some(Bounded::Read(content)) => content,
        };
        let text = std::str::from_utf8(&content).map_err(|_| StateError::AnchorSyntax {
            path: path.clone(),
            line: 1,
        })?;
        Self::from_text(text)
            .map(Some)
            .map_err(|line| StateError::AnchorSyntax { path, line })
    }

    /// Writes the anchor, crash-consistently, with mode 0600.
    pub fn store(&self, dir: &StateDir) -> Result<(), StateError> {
        let path = dir.anchor();
        files::write_atomic(&path, self.to_text().as_bytes()).map_err(|source| StateError::Io {
            action: "writing",
            path,
            source,
        })
    }

    /// The file's text: a header line and one `key value` line each for the mesh, the node and the key.
    pub fn to_text(&self) -> String {
        format!(
            "{ANCHOR_HEADER}\nmesh {}\nnode {}\nauthority {}\n",
            hex(self.mesh.as_bytes()),
            self.node,
            hex(&self.authority.to_wire()),
        )
    }

    /// Reads the text [`Self::to_text`] writes, and nothing else. The error is the number of the first line
    /// at fault.
    pub fn from_text(text: &str) -> Result<Self, usize> {
        let mut lines = text.split_terminator('\n');
        if lines.next() != Some(ANCHOR_HEADER) {
            return Err(1);
        }
        let mut field = |line: usize, key: &str| -> Result<&str, usize> {
            lines
                .next()
                .and_then(|text| text.strip_prefix(key))
                .and_then(|text| text.strip_prefix(' '))
                .ok_or(line)
        };
        let mesh = parse_hex(field(2, "mesh")?)
            .and_then(|bytes| MeshId::try_from(bytes.as_slice()).ok())
            .ok_or(2_usize)?;
        let node = field(3, "node")?
            .parse::<u16>()
            .ok()
            .and_then(NodeId::new)
            .ok_or(3_usize)?;
        let authority = parse_hex(field(4, "authority")?)
            .and_then(|bytes| SigPublicKey::try_from(bytes.as_slice()).ok())
            .ok_or(4_usize)?;
        if lines.next().is_some() {
            return Err(5);
        }
        Ok(Self {
            mesh,
            node,
            authority,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn anchor() -> LocalAnchor {
        LocalAnchor {
            mesh: MeshId::from_bytes([0x4D; 32]),
            node: NodeId::new(1).unwrap(),
            authority: SigPublicKey::ed25519([0xA0; 32]),
        }
    }

    #[test]
    fn keys_are_created_once_with_mode_0600_and_read_back_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        let (first, created) = NodeKeys::load_or_create(&state).unwrap();
        assert_eq!(created, ["identity key", "mesh key", "gateway key"]);
        for path in [state.identity_key(), state.mesh_key(), state.gateway_key()] {
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{}", path.display());
            assert_eq!(meta.len(), 32);
        }
        let (second, created) = NodeKeys::load_or_create(&state).unwrap();
        assert_eq!(created, Vec::<&str>::new());
        assert_eq!(first.identity.public_key(), second.identity.public_key());
        assert_eq!(first.mesh.public_key(), second.mesh.public_key());
        assert_eq!(first.gateway.public_key(), second.gateway.public_key());
        assert_ne!(first.mesh.public_key(), first.gateway.public_key());
    }

    #[test]
    fn a_key_file_of_the_wrong_length_is_an_error_and_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        std::fs::write(state.mesh_key(), [7_u8; 31]).unwrap();
        let err = NodeKeys::load_or_create(&state).unwrap_err();
        assert!(matches!(err, StateError::KeyLength { len: 31, .. }), "{err:?}");
        assert_eq!(std::fs::read(state.mesh_key()).unwrap(), [7_u8; 31]);
        std::fs::write(state.mesh_key(), [7_u8; 33]).unwrap();
        let err = NodeKeys::load_or_create(&state).unwrap_err();
        assert!(matches!(err, StateError::KeyLength { len: 33, .. }), "{err:?}");
    }

    #[test]
    fn the_anchor_reads_back_and_a_changed_line_is_refused_by_its_number() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        assert_eq!(LocalAnchor::load(&state).unwrap(), None);
        anchor().store(&state).unwrap();
        assert_eq!(LocalAnchor::load(&state).unwrap(), Some(anchor()));

        let text = anchor().to_text();
        assert_eq!(LocalAnchor::from_text(&text), Ok(anchor()));
        assert_eq!(
            LocalAnchor::from_text(&text.replace("wgmesh-anchor 1", "wgmesh-anchor 2")),
            Err(1)
        );
        assert_eq!(LocalAnchor::from_text(&text.replace("4D4D", "4D4")), Err(2));
        assert_eq!(LocalAnchor::from_text(&text.replace("node 1", "node 0")), Err(3));
        assert_eq!(
            LocalAnchor::from_text(&text.replace("authority 01", "authority 07")),
            Err(4)
        );
        assert_eq!(LocalAnchor::from_text(&format!("{text}extra\n")), Err(5));
    }
}
