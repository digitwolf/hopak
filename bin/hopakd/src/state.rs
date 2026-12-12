//! The agent's state directory (DESIGN.md sections 3.1, 4.4, 9.1 and 11.1): the three keys, the anchor or
//! the join file, the cache with its previous generation, and the spokes' preshared keys.
//!
//! ```text
//! /var/lib/hopak/             0700, StateDirectory=hopak
//!   identity.key              0600  Ed25519 identity key: signs the node record and the hello
//!   mesh.key                  0600  X25519 key of hpk0
//!   gateway.key               0600  X25519 key of hpk-gw0
//!   quic.key                  0600  independent 32-byte ML-DSA identity seed for PQC QUIC (CRYPTO-01)
//!   anchor                    0600  the mesh, the node id and the authority key, from `hopak admin init`
//!   join                      0600  or: the mesh, the node id, the pinned roster, the coordinator host, the
//!                                   invite's public keys and how far the join went, from `hopak join`
//!   cache.bin, cache.bin.prev 0600  the signed state, newest and previous generation
//!   spokes/<node_id>.psk      0600  a spoke's preshared key, on a gateway
//! ```
//!
//! The keys are created at first start and never replaced, with one exception: `hopak join` makes a new
//! identity key and a new mesh key for the mesh it joins, while the node belongs to none (it has neither an
//! anchor nor a join file), and writes them before the join file. A key file of the wrong length is an
//! error, not a reason for a new key. No secret of the invite (its seed and the two keys derived from it)
//! is ever written here (decision-log row 103); the join file holds the public halves of those keys, which
//! the roster lists, so that a restarted agent knows the token of its join when it is given again. The
//! functions here block; the agent calls them at start, before it serves anything, or on `spawn_blocking`.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hopak_proto::token::IntroducerEndpoint;
use hopak_proto::{
    AuthorityKeyCommit, JoinToken, MAX_ENDPOINTS, MeshId, NodeId, QuicSpkiCommit, RosterHash, Serial,
    SigPublicKey, TokenAuthority, WallTime, WgPublicKey,
};
use hopak_trust::{Anchor, IdentitySecretKey, WgSecretKey};
use zeroize::Zeroizing;

use crate::cache::Generation;
use crate::error::{JoinError, StateError};
use crate::files::{self, Bounded};
use crate::join::{InviteKeys, InvitePublic};
use crate::text::{hex, parse_hex};

/// The length of every key file.
const KEY_LEN: usize = 32;
/// The largest anchor file the agent reads.
const MAX_ANCHOR_LEN: usize = 8192;
/// The first line of the anchor file: its format and version.
const ANCHOR_HEADER: &str = "hopak-anchor 1";
/// The largest join file the agent reads: eight endpoints of the longest spelling and the fixed lines.
const MAX_JOIN_LEN: usize = 8192;
/// The first line of the join file: its format and version.
const JOIN_HEADER: &str = "hopak-join 1";
/// The first line of the mesh key metadata file.
const KEY_META_HEADER: &str = "hopak-key-meta 1";
/// The largest key metadata file the agent reads.
const MAX_KEY_META_LEN: usize = 128;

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

    /// The key of `hpk0`.
    pub fn mesh_key(&self) -> PathBuf {
        self.root.join("mesh.key")
    }

    /// Metadata file recording when `mesh.key` was issued (`created_at` Unix seconds).
    pub fn mesh_key_meta(&self) -> PathBuf {
        self.root.join("mesh.key.meta")
    }

    /// Optional staged next WireGuard key of `hpk0` for two-phase (`announce` -> `commit`) rotation.
    pub fn next_mesh_key(&self) -> PathBuf {
        self.root.join("next_mesh.key")
    }

    /// The key of `hpk-gw0`.
    pub fn gateway_key(&self) -> PathBuf {
        self.root.join("gateway.key")
    }

    /// Independent 32-byte post-quantum `ML-DSA` identity seed for `QuinnBackend` (`CRYPTO-01`).
    pub fn quic_key(&self) -> PathBuf {
        self.root.join("quic.key")
    }

    /// The anchor.
    pub fn anchor(&self) -> PathBuf {
        self.root.join("anchor")
    }

    /// The join file, which a node that joined with a token holds in place of the anchor.
    pub fn join(&self) -> PathBuf {
        self.root.join("join")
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
    /// The WireGuard key of `hpk0`.
    pub mesh: WgSecretKey,
    /// The WireGuard key of `hpk-gw0`, which every spoke's configuration pins.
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
    /// Reads the three keys, creating each one that is absent from fresh bytes of `random`, with mode 0600.
    /// The second value says which were created.
    pub fn load_or_create(dir: &StateDir, random: &Random) -> Result<(Self, Vec<&'static str>), StateError> {
        let mut created = Vec::new();
        let mut key = |path: PathBuf, what: &'static str| -> Result<Zeroizing<[u8; KEY_LEN]>, StateError> {
            let (bytes, new) = load_or_create_key(&path, what, random)?;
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

    /// A new identity key and a new mesh key from fresh bytes of `random`, for a node that joins a mesh,
    /// beside a copy of the gateway key, which stays because spoke configurations pin it (DESIGN.md sections
    /// 3.1 and 3.4). Nothing is written; [`Self::store_for_join`] does that.
    pub fn for_join(gateway: &WgSecretKey, random: &Random) -> Result<Self, StateError> {
        let mut identity = Zeroizing::new([0_u8; KEY_LEN]);
        let mut mesh = Zeroizing::new([0_u8; KEY_LEN]);
        random.fill(identity.as_mut_slice(), "identity key")?;
        random.fill(mesh.as_mut_slice(), "mesh key")?;
        Ok(Self {
            identity: IdentitySecretKey::from_bytes(&identity),
            mesh: WgSecretKey::from_bytes(&mesh),
            gateway: WgSecretKey::from_bytes(gateway.expose_bytes()),
        })
    }

    /// Writes the identity key and the mesh key over those of the directory, each crash-consistently with
    /// mode 0600, for a node that joins a mesh.
    ///
    /// Only for a node that belongs to no mesh: one with neither an anchor nor a join file, whose keys were
    /// never in a roster or a record. The caller writes the join file after it. A crash between the writes
    /// leaves a node that still belongs to no mesh, and the next join makes both keys again.
    pub fn store_for_join(&self, dir: &StateDir) -> Result<(), StateError> {
        for (path, bytes) in [
            (dir.identity_key(), self.identity.expose_bytes()),
            (dir.mesh_key(), self.mesh.expose_bytes()),
        ] {
            files::write_atomic(&path, bytes).map_err(|source| StateError::Io {
                action: "writing",
                path: path.clone(),
                source,
            })?;
        }
        Ok(())
    }
}

/// Reads or creates the independent 32-byte `quic.key` seed with mode `0600` (`CRYPTO-01`),
/// never derived from `mesh.key` (`WgSecretKey`). Returns `true` when created.
pub fn load_or_create_quic_key(
    dir: &StateDir,
    random: &Random,
) -> Result<(Zeroizing<[u8; KEY_LEN]>, bool), StateError> {
    load_or_create_key(&dir.quic_key(), "QUIC identity key", random)
}

/// Reads the independent post-quantum [`hopak_quinn::QuicIdentitySeed`] persisted at
/// `<state_dir>/quic.key` if present, without creating it (`CRYPTO-01`).
#[cfg(feature = "backend-quinn")]
pub(crate) fn load_quic_seed(dir: &StateDir) -> Result<Option<hopak_quinn::QuicIdentitySeed>, StateError> {
    let path = dir.quic_key();
    let read = files::read_bounded_secret(&path, KEY_LEN).map_err(|source| StateError::Io {
        action: "reading",
        path: path.clone(),
        source,
    })?;
    match read {
        None => Ok(None),
        Some(Bounded::Read(content)) => {
            let Ok(bytes) = <&[u8; KEY_LEN]>::try_from(content.as_slice()) else {
                return Err(StateError::KeyLength {
                    path,
                    len: u64::try_from(content.len()).unwrap_or(u64::MAX),
                });
            };
            let mut buf = Zeroizing::new([0_u8; KEY_LEN]);
            buf.copy_from_slice(bytes);
            Ok(Some(hopak_quinn::QuicIdentitySeed::from_bytes(&buf)))
        }
        Some(Bounded::TooLong(len)) => Err(StateError::KeyLength { path, len }),
    }
}

/// Reads or creates the independent post-quantum [`hopak_quinn::QuicIdentitySeed`] persisted at
/// `<state_dir>/quic.key` with mode `0600` (`CRYPTO-01`). Returns `true` when created.
#[cfg(feature = "backend-quinn")]
pub fn load_or_create_quic_seed(
    dir: &StateDir,
    random: &Random,
) -> Result<(hopak_quinn::QuicIdentitySeed, bool), StateError> {
    let (bytes, created) = load_or_create_quic_key(dir, random)?;
    Ok((hopak_quinn::QuicIdentitySeed::from_bytes(&bytes), created))
}

/// Reads the persisted issuance timestamp of `mesh.key` from `mesh.key.meta`, if present and valid.
pub(crate) fn load_mesh_key_issued_at(dir: &StateDir) -> Result<Option<WallTime>, StateError> {
    let path = dir.mesh_key_meta();
    let read = files::read_bounded(&path, MAX_KEY_META_LEN).map_err(|source| StateError::Io {
        action: "reading",
        path: path.clone(),
        source,
    })?;
    let Some(Bounded::Read(content)) = read else {
        return Ok(None);
    };
    let Ok(text) = std::str::from_utf8(&content) else {
        return Ok(None);
    };
    let mut lines = text.split_terminator('\n');
    if lines.next() != Some(KEY_META_HEADER) {
        return Ok(None);
    }
    let Some(secs) = lines
        .next()
        .and_then(|line| line.strip_prefix("created_at "))
        .and_then(decimal)
    else {
        return Ok(None);
    };
    Ok(Some(WallTime::from(secs)))
}

/// Persists `issued_at` for `mesh.key` crash-consistently with mode 0600.
pub(crate) fn store_mesh_key_issued_at(dir: &StateDir, issued_at: WallTime) -> Result<(), StateError> {
    let path = dir.mesh_key_meta();
    let content = format!("{KEY_META_HEADER}\ncreated_at {}\n", issued_at.as_secs());
    files::write_atomic(&path, content.as_bytes()).map_err(|source| StateError::Io {
        action: "writing",
        path,
        source,
    })
}

/// Reads an optional staged `next_mesh.key`, if present.
pub(crate) fn load_next_mesh_key(dir: &StateDir) -> Result<Option<WgSecretKey>, StateError> {
    let path = dir.next_mesh_key();
    let read = files::read_bounded_secret(&path, KEY_LEN).map_err(|source| StateError::Io {
        action: "reading",
        path: path.clone(),
        source,
    })?;
    match read {
        None => Ok(None),
        Some(Bounded::Read(content)) => {
            let Ok(bytes) = <&[u8; KEY_LEN]>::try_from(content.as_slice()) else {
                return Err(StateError::KeyLength {
                    path,
                    len: u64::try_from(content.len()).unwrap_or(u64::MAX),
                });
            };
            let mut buf = Zeroizing::new([0_u8; KEY_LEN]);
            buf.copy_from_slice(bytes);
            Ok(Some(WgSecretKey::from_bytes(&buf)))
        }
        Some(Bounded::TooLong(len)) => Err(StateError::KeyLength { path, len }),
    }
}

/// Atomically writes a staged `next_mesh.key` with mode 0600.
pub(crate) fn store_next_mesh_key(dir: &StateDir, key: &WgSecretKey) -> Result<(), StateError> {
    let path = dir.next_mesh_key();
    files::write_atomic(&path, key.expose_bytes()).map_err(|source| StateError::Io {
        action: "writing",
        path,
        source,
    })
}

/// Removes a staged `next_mesh.key` if it exists.
pub(crate) fn remove_next_mesh_key(dir: &StateDir) -> Result<(), StateError> {
    let path = dir.next_mesh_key();
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StateError::Io {
            action: "removing",
            path,
            source,
        }),
    }
}

/// Atomically replaces `mesh.key` with `new_key`, updates `mesh.key.meta` to `issued_at`, and clears
/// any staged `next_mesh.key`.
pub(crate) fn replace_mesh_key(
    dir: &StateDir,
    new_key: &WgSecretKey,
    issued_at: WallTime,
) -> Result<(), StateError> {
    let path = dir.mesh_key();
    files::write_atomic(&path, new_key.expose_bytes()).map_err(|source| StateError::Io {
        action: "writing",
        path,
        source,
    })?;
    store_mesh_key_issued_at(dir, issued_at)?;
    remove_next_mesh_key(dir)?;
    Ok(())
}

/// Fills `bytes` from the operating system's random source.
pub fn random(bytes: &mut [u8], what: &'static str) -> Result<(), StateError> {
    getrandom::fill(bytes).map_err(|source| StateError::Random { what, source })
}

/// Where the agent and the command line draw their random bytes: the node's keys, the hello nonces and the
/// back-off jitter of the agent; the authority key, the mesh id, the mesh prefix and the invite seeds of the
/// command line. [`Self::system`] is the operating system's source, which the daemon and the command line
/// use; a test or the simulator gives its own with [`Self::from_fn`], so that a run of one seed draws the
/// same bytes every time (DESIGN.md sections 12.2 and 14). Only code chooses it: no configuration file,
/// environment variable or argument of `hopakd` or `hopak` reaches it.
///
/// What is drawn from it goes through the constructors the system's bytes go through (`from_bytes` of each
/// key type), and a buffer that held a secret's bytes wipes itself as before.
///
/// ```
/// use std::sync::atomic::{AtomicU8, Ordering};
///
/// use hopakd::Random;
///
/// // A source that counts: every byte it gives is one more than the last.
/// let next = AtomicU8::new(0);
/// let random = Random::from_fn(move |bytes| {
///     for byte in bytes {
///         *byte = next.fetch_add(1, Ordering::Relaxed);
///     }
/// });
/// let mut drawn = [0_u8; 4];
/// random.fill(&mut drawn, "an example").unwrap();
/// assert_eq!(drawn, [0, 1, 2, 3]);
/// ```
#[derive(Clone)]
pub struct Random(Arc<Fill>);

/// What fills a [`Random`]'s requests.
type Fill = dyn Fn(&mut [u8]) -> Result<(), getrandom::Error> + Send + Sync;

impl Random {
    /// The operating system's random source ([`random`]).
    pub fn system() -> Self {
        Self(Arc::new(getrandom::fill))
    }

    /// A source that fills each request with `fill`: a test's or the simulator's, such as a generator
    /// seeded per host. It cannot fail.
    pub fn from_fn(fill: impl Fn(&mut [u8]) + Send + Sync + 'static) -> Self {
        Self(Arc::new(move |bytes: &mut [u8]| {
            fill(bytes);
            Ok(())
        }))
    }

    /// Fills `bytes`, which are for `what`.
    ///
    /// # Errors
    ///
    /// [`StateError::Random`] when the operating system gives no random bytes.
    pub fn fill(&self, bytes: &mut [u8], what: &'static str) -> Result<(), StateError> {
        (self.0)(bytes).map_err(|source| StateError::Random { what, source })
    }
}

impl Default for Random {
    /// The operating system's random source.
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for Random {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Random(..)")
    }
}

/// Reads one key file, or creates it from `random`. `true` when it was created.
fn load_or_create_key(
    path: &Path,
    what: &'static str,
    random: &Random,
) -> Result<(Zeroizing<[u8; KEY_LEN]>, bool), StateError> {
    let read = files::read_bounded_secret(path, KEY_LEN).map_err(|source| StateError::Io {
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
            random.fill(key.as_mut_slice(), what)?;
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
/// key the first roster is judged by (DESIGN.md sections 3.2 and 4.4). `hopak admin init` gives it once.
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let text = std::str::from_utf8(&content).map_err(|_err| StateError::AnchorSyntax {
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

/// How far a join went, as the join file records it (DESIGN.md sections 3.4 and 4.4): what a restarted agent
/// needs to take the join up where it stood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinProgress {
    /// The join started, and no `Ack` of an `Enrol` was recorded: the coordinator may hold the redemption
    /// or not.
    Enrolling {
        /// When the join started, by the agent's wall clock.
        since: WallTime,
    },
    /// The coordinator acknowledged an `Enrol`: it holds the redemption, and the node waits for the owner.
    Acknowledged {
        /// When the agent took the `Ack`.
        since: WallTime,
    },
    /// The join is over: the roster in force listed the node as a member with its identity key, and the node
    /// held the record of the coordinator host that roster names, or was that host. The token's key and
    /// endpoints of the coordinator host are never used again (ISSUES #43).
    Joined {
        /// When the agent saw it.
        since: WallTime,
    },
    /// The join failed while the coordinator could hold no redemption of it: a code-0 `Notice` answered its
    /// `Enrol`, the invite lapsed before any `Enrol` went out, or no roster listed the node by the join's
    /// deadline, the lapse plus the coordinator's hold and a margin for the clocks, or by the end of the last
    /// call after it (DESIGN.md section 3.4, [`crate::join_deadline`], [`crate::LAST_CALL`]). It stays
    /// failed after a restart, and the token's key and endpoints of the coordinator host are never used
    /// again.
    Failed {
        /// When the agent saw it.
        since: WallTime,
    },
}

/// What a node that joined with a token believes without a signature, and what it needs to reach the
/// coordinator host again after a restart (DESIGN.md sections 3.3, 3.4 and 4.4): the mesh, its node id there,
/// the roster the token pins, the coordinator host as the token names it, the public halves of the invite's
/// keys, the invite's `not_after`, how far the join went, and the introducer's endpoints. `hopak join`
/// writes it, the agent writes it again when the join goes further, and it takes the place of the anchor of
/// `hopak admin init`.
///
/// It is public data: nothing of the invite's seed or of the secret keys derived from it is in it. The
/// public halves are those the roster's `Invite` entry lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinAnchor {
    /// The mesh.
    pub mesh: MeshId,
    /// This node's id in it: the invite's.
    pub node: NodeId,
    /// The authority key or `SHA-384` commitment that signed the roster the token pins.
    pub signer: TokenAuthority,
    /// The serial of that roster.
    pub serial: Serial,
    /// The hash of that roster.
    pub hash: RosterHash,
    /// The coordinator host's node id.
    pub coordinator: NodeId,
    /// The coordinator host's WireGuard key as the token gives it: the key of the bootstrap tunnel's one
    /// peer, and of the member stream's binding, until the node holds the host's record, and never once the
    /// join is over (ISSUES #43, [`Self::token_coordinator_key`]).
    pub coordinator_key: WgPublicKey,
    /// Optional 32-byte commitment to the coordinator host's QUIC TLS SPKI carried in the join token so
    /// `SelfIssued` PQC QUIC bootstrap fails closed without TOFU (DESIGN.md section 10.4).
    pub coordinator_spki: Option<QuicSpkiCommit>,
    /// The public half of the invite's credential key: the `Invite` entry's `cred_pub`. With
    /// [`Self::invite_key`] it tells the token of this join from another.
    pub credential: SigPublicKey,
    /// The public half of the invite's WireGuard key: the `Invite` entry's `invite_wg_pub`.
    pub invite_key: WgPublicKey,
    /// When the invite lapses.
    pub not_after: WallTime,
    /// How far the join went.
    pub progress: JoinProgress,
    /// The introducer's endpoints, in the order of the token. In version one the introducer is the
    /// coordinator host, so they are where the bootstrap tunnel's peer is.
    pub endpoints: Vec<IntroducerEndpoint>,
}

impl JoinAnchor {
    /// The public part of a checked join token, with the public halves of the invite's keys, for a join that
    /// starts at `now`.
    ///
    /// # Errors
    ///
    /// [`JoinError::Keys`] when the invite's keys cannot be derived from the token's seed.
    pub fn from_token(token: &JoinToken, now: WallTime) -> Result<Self, JoinError> {
        let invite = InviteKeys::derive(token)?.public();
        let coordinator = token.coordinator();
        Ok(Self {
            mesh: token.mesh_id(),
            node: token.node_id(),
            signer: token.authority().clone(),
            serial: token.roster_serial(),
            hash: token.roster_hash(),
            coordinator: coordinator.node_id(),
            coordinator_key: coordinator.wg_key(),
            coordinator_spki: token.introducer().quic_spki_commit(),
            credential: invite.credential,
            invite_key: invite.wg,
            not_after: token.not_after(),
            progress: JoinProgress::Enrolling { since: now },
            endpoints: token.introducer().endpoints().to_vec(),
        })
    }

    /// The anchor the node's state is judged from: the roster the token pins (`Anchor::from_token`).
    pub fn trust(&self) -> Anchor {
        match &self.signer {
            TokenAuthority::Key(key) => Anchor::PinnedRoster {
                signer: key.clone(),
                serial: self.serial,
                hash: self.hash,
            },
            TokenAuthority::Commit(commit) => Anchor::PinnedRosterCommit {
                signer_commit: *commit,
                serial: self.serial,
                hash: self.hash,
            },
        }
    }

    /// The coordinator host's WireGuard key as the token gives it, while the join is not over: the key of
    /// the bootstrap tunnel's peer and of the member stream's binding until the node holds that host's
    /// record (ISSUES #43). `None` once [`JoinProgress::Joined`] is recorded, so that a key the owner revoked
    /// later, by changing the host's identity key or its minimum sequence number, is never used again; and
    /// once [`JoinProgress::Failed`] is, so that a failed join calls nobody, after a restart too.
    pub fn token_coordinator_key(&self) -> Option<WgPublicKey> {
        match self.progress {
            JoinProgress::Enrolling { .. } | JoinProgress::Acknowledged { .. } => Some(self.coordinator_key),
            JoinProgress::Joined { .. } | JoinProgress::Failed { .. } => None,
        }
    }

    /// The public halves of the invite's keys.
    pub(crate) fn invite(&self) -> InvitePublic {
        InvitePublic {
            credential: self.credential.clone(),
            wg: self.invite_key,
        }
    }

    /// Whether a token of mesh `mesh` and node `node`, whose seed gives the keys `invite`, is the token of
    /// this join.
    pub(crate) fn is_token(&self, mesh: MeshId, node: NodeId, invite: &InvitePublic) -> bool {
        self.mesh == mesh && self.node == node && self.invite() == *invite
    }

    /// Every literal address among the introducer's endpoints, in token order and deduplicated.
    /// Empty when every endpoint in the token is a DNS name.
    pub fn endpoint_candidates(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for endpoint in &self.endpoints {
            let addr = match endpoint {
                IntroducerEndpoint::Local(addr) => Some(*addr),
                IntroducerEndpoint::Static(endpoint) => endpoint.socket_addr(),
            };
            if let Some(addr) = addr
                && !out.contains(&addr)
            {
                out.push(addr);
            }
        }
        out
    }

    /// The introducer endpoint candidate at `index` (wrapping across [`Self::endpoint_candidates`]).
    /// `None` when every endpoint is a DNS name.
    pub fn endpoint_at(&self, index: usize) -> Option<SocketAddr> {
        let candidates = self.endpoint_candidates();
        if candidates.is_empty() {
            return None;
        }
        candidates.get(index % candidates.len()).copied()
    }

    /// The endpoint the bootstrap tunnel's peer starts at: the first of the introducer's endpoints that is
    /// an address and needs no resolving, as the differ takes a member's first static candidate
    /// (`Peer::initial_endpoint`). `None` when every endpoint is a name.
    pub fn first_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint_at(0)
    }

    /// The join file of the state directory, or `None` before a join.
    pub fn load(dir: &StateDir) -> Result<Option<Self>, StateError> {
        let path = dir.join();
        let io = |source| StateError::Io {
            action: "reading",
            path: path.clone(),
            source,
        };
        let content = match files::read_bounded(&path, MAX_JOIN_LEN).map_err(io)? {
            None => return Ok(None),
            Some(Bounded::TooLong(_)) => return Err(StateError::JoinSyntax { path, line: 1 }),
            Some(Bounded::Read(content)) => content,
        };
        let text = std::str::from_utf8(&content).map_err(|_err| StateError::JoinSyntax {
            path: path.clone(),
            line: 1,
        })?;
        Self::from_text(text)
            .map(Some)
            .map_err(|line| StateError::JoinSyntax { path, line })
    }

    /// Writes the join file, crash-consistently, with mode 0600.
    pub fn store(&self, dir: &StateDir) -> Result<(), StateError> {
        let path = dir.join();
        files::write_atomic(&path, self.to_text().as_bytes()).map_err(|source| StateError::Io {
            action: "writing",
            path,
            source,
        })
    }

    /// The file's text: a header line, one `key value` line for each field (the coordinator host's with
    /// its node id and key, the invite's with its credential key and its WireGuard key, the progress as
    /// `enrolling`, `acknowledged`, `joined` or `failed` with the time), then one `endpoint <class>
    /// <host:port>` line per endpoint, `local` or `static`.
    pub fn to_text(&self) -> String {
        let (stage, since) = match self.progress {
            JoinProgress::Enrolling { since } => ("enrolling", since),
            JoinProgress::Acknowledged { since } => ("acknowledged", since),
            JoinProgress::Joined { since } => ("joined", since),
            JoinProgress::Failed { since } => ("failed", since),
        };
        let signer_text = match &self.signer {
            TokenAuthority::Key(key) => hex(&key.to_wire()),
            TokenAuthority::Commit(commit) => format!("commit:{}", hex(commit.as_bytes())),
        };
        let mut text = format!(
            "{JOIN_HEADER}\nmesh {}\nnode {}\nsigner {}\nserial {}\nhash {}\ncoordinator {} {}\n\
             invite {} {}\nnot_after {}\nprogress {stage} {}\n",
            hex(self.mesh.as_bytes()),
            self.node,
            signer_text,
            self.serial.get(),
            hex(self.hash.as_bytes()),
            self.coordinator,
            hex(self.coordinator_key.as_bytes()),
            hex(&self.credential.to_wire()),
            hex(self.invite_key.as_bytes()),
            self.not_after.as_secs(),
            since.as_secs(),
        );
        if let Some(commit) = self.coordinator_spki {
            text.push_str("coordinator_spki ");
            text.push_str(&hex(commit.as_bytes()));
            text.push('\n');
        }
        for endpoint in &self.endpoints {
            let line = match endpoint {
                IntroducerEndpoint::Local(addr) => format!("endpoint local {addr}\n"),
                IntroducerEndpoint::Static(endpoint) => format!("endpoint static {endpoint}\n"),
            };
            text.push_str(&line);
        }
        text
    }

    /// Reads the text [`Self::to_text`] writes, and nothing else: a join file that anyone with write access
    /// to the state directory may have changed. The error is the number of the first line at fault.
    pub fn from_text(text: &str) -> Result<Self, usize> {
        let lines: Vec<&str> = text.split_terminator('\n').collect();
        if lines.first().copied() != Some(JOIN_HEADER) {
            return Err(1);
        }
        // The value of line `number`, counted from 1, which must be `key`, a space and the value.
        let value = |number: usize, key: &str| {
            lines
                .get(number.saturating_sub(1))
                .and_then(|line| line.strip_prefix(key))
                .and_then(|rest| rest.strip_prefix(' '))
                .ok_or(number)
        };
        let bytes =
            |number: usize, key: &str| value(number, key).and_then(|text| parse_hex(text).ok_or(number));
        let mesh = MeshId::try_from(bytes(2, "mesh")?.as_slice()).map_err(|_err| 2_usize)?;
        let node = node_id(value(3, "node")?).ok_or(3_usize)?;
        let signer_raw = value(4, "signer")?;
        let signer = if let Some(commit_hex) = signer_raw.strip_prefix("commit:") {
            let raw = parse_hex(commit_hex).ok_or(4_usize)?;
            let commit = AuthorityKeyCommit::try_from(raw.as_slice()).map_err(|_err| 4_usize)?;
            TokenAuthority::Commit(commit)
        } else {
            let raw = parse_hex(signer_raw).ok_or(4_usize)?;
            let key = SigPublicKey::try_from(raw.as_slice()).map_err(|_err| 4_usize)?;
            TokenAuthority::Key(key)
        };
        let serial = decimal(value(5, "serial")?)
            .filter(|serial| *serial > 0)
            .ok_or(5_usize)?;
        let hash = RosterHash::try_from(bytes(6, "hash")?.as_slice()).map_err(|_err| 6_usize)?;
        let (id, key) = value(7, "coordinator")?.split_once(' ').ok_or(7_usize)?;
        let coordinator = node_id(id).ok_or(7_usize)?;
        let coordinator_key = parse_hex(key)
            .and_then(|key| WgPublicKey::try_from(key.as_slice()).ok())
            .ok_or(7_usize)?;
        let (credential, invite_key) = value(8, "invite")?.split_once(' ').ok_or(8_usize)?;
        let credential = parse_hex(credential)
            .and_then(|key| SigPublicKey::try_from(key.as_slice()).ok())
            .ok_or(8_usize)?;
        let invite_key = parse_hex(invite_key)
            .and_then(|key| WgPublicKey::try_from(key.as_slice()).ok())
            .ok_or(8_usize)?;
        let not_after = decimal(value(9, "not_after")?)
            .filter(|at| *at > 0)
            .ok_or(9_usize)?;
        let (stage, since) = value(10, "progress")?.split_once(' ').ok_or(10_usize)?;
        let since = WallTime::from(decimal(since).ok_or(10_usize)?);
        let progress = match stage {
            "enrolling" => JoinProgress::Enrolling { since },
            "acknowledged" => JoinProgress::Acknowledged { since },
            "joined" => JoinProgress::Joined { since },
            "failed" => JoinProgress::Failed { since },
            _ => return Err(10),
        };
        let (coordinator_spki, endpoint_start) = match lines
            .get(10)
            .and_then(|line| line.strip_prefix("coordinator_spki "))
        {
            Some(spki_hex) => {
                let raw = parse_hex(spki_hex).ok_or(11_usize)?;
                let commit = QuicSpkiCommit::try_from(raw.as_slice()).map_err(|_err| 11_usize)?;
                (Some(commit), 11_usize)
            }
            None => (None, 10_usize),
        };
        let mut endpoints = Vec::new();
        for (index, line) in lines.iter().enumerate().skip(endpoint_start) {
            let number = index.saturating_add(1);
            if endpoints.len() >= MAX_ENDPOINTS {
                return Err(number);
            }
            let endpoint = match line
                .strip_prefix("endpoint ")
                .and_then(|rest| rest.split_once(' '))
            {
                Some(("local", addr)) => addr.parse().ok().map(IntroducerEndpoint::Local),
                Some(("static", endpoint)) => endpoint.parse().ok().map(IntroducerEndpoint::Static),
                _ => None,
            };
            endpoints.push(endpoint.ok_or(number)?);
        }
        Ok(Self {
            mesh,
            node,
            signer,
            serial: Serial::from(serial),
            hash,
            coordinator,
            coordinator_key,
            coordinator_spki,
            credential,
            invite_key,
            not_after: WallTime::from(not_after),
            progress,
            endpoints,
        })
    }
}

/// A number written in decimal digits alone: no sign, no space.
fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A node id written in decimal.
fn node_id(text: &str) -> Option<NodeId> {
    decimal(text)
        .and_then(|id| u16::try_from(id).ok())
        .and_then(NodeId::new)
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
        let (first, created) = NodeKeys::load_or_create(&state, &Random::system()).unwrap();
        assert_eq!(created, ["identity key", "mesh key", "gateway key"]);
        for path in [state.identity_key(), state.mesh_key(), state.gateway_key()] {
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{}", path.display());
            assert_eq!(meta.len(), 32);
        }
        let (second, created) = NodeKeys::load_or_create(&state, &Random::system()).unwrap();
        assert_eq!(created, Vec::<&str>::new());
        assert_eq!(first.identity.public_key(), second.identity.public_key());
        assert_eq!(first.mesh.public_key(), second.mesh.public_key());
        assert_eq!(first.gateway.public_key(), second.gateway.public_key());
        assert_ne!(first.mesh.public_key(), first.gateway.public_key());
    }

    /// A source that gives `byte`, then `byte + 1`, and so on, one byte a request.
    fn counting(byte: u8) -> Random {
        let next = std::sync::atomic::AtomicU8::new(byte);
        Random::from_fn(move |bytes| bytes.fill(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)))
    }

    #[test]
    fn a_given_random_source_makes_the_keys_and_the_systems_never_repeats() {
        // At first start: the three keys, in their order, from the source's three requests.
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        let (keys, _) = NodeKeys::load_or_create(&state, &counting(0x40)).unwrap();
        let expect = |byte: u8| IdentitySecretKey::from_bytes(&[byte; KEY_LEN]).public_key();
        assert_eq!(keys.identity.public_key(), expect(0x40));
        assert_eq!(
            keys.mesh.public_key(),
            WgSecretKey::from_bytes(&[0x41; KEY_LEN]).public_key()
        );
        assert_eq!(
            keys.gateway.public_key(),
            WgSecretKey::from_bytes(&[0x42; KEY_LEN]).public_key()
        );
        // Read back, nothing is drawn: a source that would give other bytes changes nothing.
        let (again, created) = NodeKeys::load_or_create(&state, &counting(0x90)).unwrap();
        assert_eq!(created, Vec::<&str>::new());
        assert_eq!(again.identity.public_key(), expect(0x40));

        // For a join: the identity key and then the mesh key, the gateway key kept.
        let one = NodeKeys::for_join(&keys.gateway, &counting(0x50)).unwrap();
        let two = NodeKeys::for_join(&keys.gateway, &counting(0x50)).unwrap();
        assert_eq!(one.identity.public_key(), expect(0x50));
        assert_eq!(
            one.mesh.public_key(),
            WgSecretKey::from_bytes(&[0x51; KEY_LEN]).public_key()
        );
        assert_eq!(one.identity.public_key(), two.identity.public_key());
        assert_eq!(one.gateway.public_key(), keys.gateway.public_key());
        // The system's source, which the daemon uses, gives other keys every time.
        let system = Random::system();
        let first = NodeKeys::for_join(&keys.gateway, &system).unwrap();
        let second = NodeKeys::for_join(&keys.gateway, &system).unwrap();
        assert_ne!(first.identity.public_key(), second.identity.public_key());
        assert_ne!(first.mesh.public_key(), second.mesh.public_key());
        assert_eq!(format!("{system:?}"), "Random(..)");
    }

    #[test]
    fn quic_key_is_created_independent_with_mode_0600_and_rejects_wrong_length() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        let (keys, _) = NodeKeys::load_or_create(&state, &Random::system()).unwrap();
        let (first, created) = load_or_create_quic_key(&state, &Random::system()).unwrap();
        assert!(created);
        assert_ne!(
            first.as_slice(),
            keys.mesh.expose_bytes(),
            "quic.key must be independent CSPRNG, never equal to mesh.key"
        );
        let meta = std::fs::metadata(state.quic_key()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 32);

        let (second, created_again) = load_or_create_quic_key(&state, &Random::system()).unwrap();
        assert!(!created_again);
        assert_eq!(first.as_slice(), second.as_slice());

        std::fs::write(state.quic_key(), [0x5A_u8; 31]).unwrap();
        let err = load_or_create_quic_key(&state, &Random::system()).unwrap_err();
        assert!(matches!(err, StateError::KeyLength { len: 31, .. }), "{err:?}");
    }

    #[test]
    fn a_key_file_of_the_wrong_length_is_an_error_and_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        std::fs::write(state.mesh_key(), [7_u8; 31]).unwrap();
        let err = NodeKeys::load_or_create(&state, &Random::system()).unwrap_err();
        assert!(matches!(err, StateError::KeyLength { len: 31, .. }), "{err:?}");
        assert_eq!(std::fs::read(state.mesh_key()).unwrap(), [7_u8; 31]);
        std::fs::write(state.mesh_key(), [7_u8; 33]).unwrap();
        let err = NodeKeys::load_or_create(&state, &Random::system()).unwrap_err();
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
            LocalAnchor::from_text(&text.replace("hopak-anchor 1", "hopak-anchor 2")),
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

    fn join_anchor(progress: JoinProgress) -> JoinAnchor {
        JoinAnchor {
            mesh: MeshId::from_bytes([0x4D; 32]),
            node: NodeId::new(5).unwrap(),
            signer: TokenAuthority::Key(SigPublicKey::ed25519([0xA0; 32])),
            serial: Serial::from(2),
            hash: RosterHash::try_from([0x11_u8; 32].as_slice()).unwrap(),
            coordinator: NodeId::new(1).unwrap(),
            coordinator_key: WgPublicKey::try_from([0xC1_u8; 32].as_slice()).unwrap(),
            coordinator_spki: None,
            credential: SigPublicKey::ed25519([0xE5; 32]),
            invite_key: WgPublicKey::try_from([0xE6_u8; 32].as_slice()).unwrap(),
            not_after: WallTime::from(1_800_000_900),
            progress,
            endpoints: vec![IntroducerEndpoint::Local("192.0.2.1:51821".parse().unwrap())],
        }
    }

    #[test]
    fn the_join_file_reads_back_with_its_progress_and_a_changed_line_is_refused_by_its_number() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        assert_eq!(JoinAnchor::load(&state).unwrap(), None);
        let since = WallTime::from(1_800_000_007);
        for progress in [
            JoinProgress::Enrolling { since },
            JoinProgress::Acknowledged { since },
            JoinProgress::Joined { since },
            JoinProgress::Failed { since },
        ] {
            let anchor = join_anchor(progress);
            anchor.store(&state).unwrap();
            assert_eq!(JoinAnchor::load(&state).unwrap(), Some(anchor));
            let mode = std::fs::metadata(state.join()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let text = join_anchor(JoinProgress::Acknowledged { since }).to_text();
        assert!(text.contains("\nprogress acknowledged 1800000007\n"), "{text}");
        assert_eq!(
            JoinAnchor::from_text(&text.replace("invite ", "invitee ")),
            Err(8)
        );
        assert_eq!(
            JoinAnchor::from_text(&text.replace(&hex(&[0xE6; 32]), &hex(&[0xE6; 31]))),
            Err(8)
        );
        assert_eq!(
            JoinAnchor::from_text(&text.replace("not_after 1", "not_after x")),
            Err(9)
        );
        assert_eq!(
            JoinAnchor::from_text(&text.replace("acknowledged", "confirmed")),
            Err(10)
        );
        assert_eq!(
            JoinAnchor::from_text(&text.replace("acknowledged 1800000007", "acknowledged -1")),
            Err(10)
        );
        assert_eq!(JoinAnchor::from_text(&format!("{text}extra\n")), Err(12));
        // The token's key of the coordinator host is in use until the join is over.
        assert!(
            join_anchor(JoinProgress::Acknowledged { since })
                .token_coordinator_key()
                .is_some()
        );
        assert_eq!(
            join_anchor(JoinProgress::Joined { since }).token_coordinator_key(),
            None
        );
        let failed = join_anchor(JoinProgress::Failed { since });
        assert!(failed.to_text().contains("\nprogress failed 1800000007\n"));
        assert_eq!(failed.token_coordinator_key(), None);

        let mut pinned = join_anchor(JoinProgress::Enrolling { since });
        pinned.coordinator_spki = Some(QuicSpkiCommit::from_bytes([0x7B; 32]));
        let pinned_text = pinned.to_text();
        assert!(
            pinned_text.contains(&format!("\ncoordinator_spki {}\n", hex(&[0x7B; 32]))),
            "{pinned_text}"
        );
        assert_eq!(JoinAnchor::from_text(&pinned_text), Ok(pinned));
        assert_eq!(
            JoinAnchor::from_text(&pinned_text.replace(&hex(&[0x7B; 32]), &hex(&[0x7B; 31]))),
            Err(11)
        );
    }

    #[test]
    fn join_anchor_endpoint_candidates_deduplicates_skips_names_and_wraps() {
        let mut anchor = join_anchor(JoinProgress::Enrolling {
            since: WallTime::from(1_800_000_000),
        });
        let wan: SocketAddr = "198.51.100.10:51822".parse().unwrap();
        let lan: SocketAddr = "192.0.2.10:51822".parse().unwrap();
        let lan6: SocketAddr = "[2001:db8::10]:51822".parse().unwrap();
        anchor.endpoints = vec![
            IntroducerEndpoint::Static(wan.to_string().parse().unwrap()),
            IntroducerEndpoint::Static("hub.example.net:51822".parse().unwrap()),
            IntroducerEndpoint::Local(lan),
            IntroducerEndpoint::Local(lan),
            IntroducerEndpoint::Local(lan6),
        ];
        assert_eq!(anchor.endpoint_candidates(), vec![wan, lan, lan6]);
        assert_eq!(anchor.first_endpoint(), Some(wan));
        assert_eq!(anchor.endpoint_at(0), Some(wan));
        assert_eq!(anchor.endpoint_at(1), Some(lan));
        assert_eq!(anchor.endpoint_at(2), Some(lan6));
        assert_eq!(anchor.endpoint_at(3), Some(wan));

        anchor.endpoints = vec![IntroducerEndpoint::Static(
            "hub.example.net:51822".parse().unwrap(),
        )];
        assert_eq!(anchor.endpoint_candidates(), []);
        assert_eq!(anchor.endpoint_at(0), None);
    }
}
