//! The offline cache (DESIGN.md section 4.4): the signed objects the agent holds, written after every
//! verified change and applied at start before anyone is contacted.
//!
//! ```text
//! offset  size  field
//!      0     8  magic "hpkcache"
//!      8     1  format version, 1
//!      9     3  reserved, zero
//!     12     4  length of the content, big-endian
//!     16    32  SHA-256 of the content
//!     48     n  content: a `hopak.v1.Update` with the rosters, the records and the freshness statements
//! ```
//!
//! The content holds the signed objects as they were signed and nothing derived from them, so nothing in
//! the file is believed: it is read back through `TrustState::restore`, which verifies every object again
//! from the anchor on. The last good endpoints and the winners per site key of section 4.4 belong to the
//! path manager (M3) and are not written yet.
//!
//! A generation is written to `cache.bin.tmp`, synced, the newest generation is renamed to
//! `cache.bin.prev` if it can be read, the new one renamed to `cache.bin`, and the directory synced. A crash
//! at any point leaves a readable newest generation or a readable previous one. A newest generation that
//! cannot be read is overwritten instead of kept, so that after a restore from `cache.bin.prev` that good
//! generation is not replaced by the damaged one.

use std::fs;
use std::path::{Path, PathBuf};

use hopak_proto::wire;
use hopak_trust::Batch;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::error::CacheError;
use crate::files::{self, Bounded};
use crate::state::StateDir;

/// The first bytes of every cache file.
pub const MAGIC: &[u8; 8] = b"hpkcache";
/// The format version this agent writes and reads.
pub const VERSION: u8 = 1;
/// The length of the header.
pub const HEADER_LEN: usize = 48;
/// The largest cache file the agent writes or reads: far above a mesh at its limits (128 KiB of roster,
/// 4 KiB for each of 900 records, a few rosters of the path).
pub const MAX_CACHE_LEN: usize = 16 * 1024 * 1024;

/// The bytes of one cache generation that holds `batch`.
pub fn encode(batch: &Batch) -> Result<Vec<u8>, CacheError> {
    let content = wire::Update {
        roster_path: batch.rosters.clone(),
        records: batch.records.clone(),
        freshness: batch.freshness.clone(),
        presence: None,
        server_time: 0,
        crls: batch.crls.clone(),
    }
    .encode_to_vec();
    let len = HEADER_LEN.saturating_add(content.len());
    let too_long = CacheError::StateTooLong {
        len,
        max: MAX_CACHE_LEN,
    };
    if len > MAX_CACHE_LEN {
        return Err(too_long);
    }
    let content_len = u32::try_from(content.len()).map_err(|_err| too_long)?;
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&[0; 3]);
    bytes.extend_from_slice(&content_len.to_be_bytes());
    bytes.extend_from_slice(&Sha256::digest(&content));
    bytes.extend_from_slice(&content);
    Ok(bytes)
}

/// The signed objects of one cache generation. `path` names the file in errors.
///
/// The checks run in this order, each with an error of its own: the magic, the version, the length the
/// header gives, the checksum, the content. Nothing after the version is judged in a file of another
/// version.
pub fn decode(bytes: &[u8], path: &Path) -> Result<Batch, CacheError> {
    let path = || path.to_owned();
    let Some((magic, rest)) = bytes.split_first_chunk::<8>() else {
        return Err(CacheError::NotACache { path: path() });
    };
    if magic != MAGIC {
        return Err(CacheError::NotACache { path: path() });
    }
    let Some((&version, rest)) = rest.split_first() else {
        return Err(CacheError::NotACache { path: path() });
    };
    if version != VERSION {
        return Err(CacheError::UnknownVersion {
            path: path(),
            got: version,
            known: VERSION,
        });
    }
    let length = |expected: usize| CacheError::Length {
        path: path(),
        expected,
        got: bytes.len(),
    };
    let Some((_reserved, rest)) = rest.split_first_chunk::<3>() else {
        return Err(length(HEADER_LEN));
    };
    let Some((content_len, rest)) = rest.split_first_chunk::<4>() else {
        return Err(length(HEADER_LEN));
    };
    let Some((checksum, content)) = rest.split_first_chunk::<32>() else {
        return Err(length(HEADER_LEN));
    };
    let content_len = usize::try_from(u32::from_be_bytes(*content_len)).unwrap_or(usize::MAX);
    if content.len() != content_len {
        return Err(length(HEADER_LEN.saturating_add(content_len)));
    }
    if Sha256::digest(content).as_slice() != checksum {
        return Err(CacheError::Checksum { path: path() });
    }
    let update =
        wire::Update::decode(content).map_err(|source| CacheError::Decode { path: path(), source })?;
    Ok(Batch {
        rosters: update.roster_path,
        records: update.records,
        freshness: update.freshness,
        crls: update.crls,
    })
}

/// Writes one generation, keeping the one it replaces as the previous generation. It blocks. `true` when
/// the replaced generation is now `cache.bin.prev`; `false` when there was none, or when it could not be
/// read: then it is overwritten and `cache.bin.prev` stays as it was, because after a restore from the
/// previous generation that one is the only good copy.
pub fn write(dir: &StateDir, bytes: &[u8]) -> Result<bool, CacheError> {
    let newest = dir.cache();
    let temporary = files::temporary(&newest);
    let failed = |path: &Path| {
        let path = path.to_owned();
        move |source| CacheError::Write { path, source }
    };
    files::write_synced(&temporary, bytes).map_err(failed(&temporary))?;
    let kept = match read_one(&newest) {
        Ok(Some(_)) => {
            fs::rename(&newest, dir.previous_cache()).map_err(failed(&newest))?;
            true
        }
        Ok(None) | Err(_) => false,
    };
    fs::rename(&temporary, &newest).map_err(failed(&newest))?;
    files::sync_dir(&newest).map_err(failed(dir.root()))?;
    Ok(kept)
}

/// Which generation a state was read from, or which file holds the newest one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// `cache.bin`.
    Newest,
    /// `cache.bin.prev`, because the newest could not be read.
    Previous,
}

impl Generation {
    /// The file's name in the state directory.
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Newest => "cache.bin",
            Self::Previous => "cache.bin.prev",
        }
    }
}

/// What reading the cache found.
#[derive(Debug)]
pub enum Loaded {
    /// Neither generation exists: a node that has never applied a roster.
    Absent,
    /// A generation was read. `newest` is why the newest was not used, when the previous one was.
    Read {
        /// The signed objects.
        batch: Batch,
        /// Which generation they came from.
        from: Generation,
        /// What was wrong with the newest generation, if the previous one was read.
        newest: Option<CacheError>,
    },
    /// No generation that exists can be read (DESIGN.md section 4.4): the agent keeps the kernel state,
    /// accepts nothing and says so in `status`.
    Unreadable {
        /// What was wrong with the newest generation.
        newest: Option<CacheError>,
        /// What was wrong with the previous one.
        previous: Option<CacheError>,
    },
}

/// Reads the newest generation, or the previous one if the newest cannot be read. It blocks.
pub fn read(dir: &StateDir) -> Loaded {
    let newest = read_one(&dir.cache());
    let newest = match newest {
        Ok(Some(batch)) => {
            return Loaded::Read {
                batch,
                from: Generation::Newest,
                newest: None,
            };
        }
        Ok(None) => None,
        Err(error) => Some(error),
    };
    match read_one(&dir.previous_cache()) {
        Ok(Some(batch)) => Loaded::Read {
            batch,
            from: Generation::Previous,
            newest,
        },
        Ok(None) if newest.is_none() => Loaded::Absent,
        Ok(None) => Loaded::Unreadable {
            newest,
            previous: None,
        },
        Err(previous) => Loaded::Unreadable {
            newest,
            previous: Some(previous),
        },
    }
}

/// Reads one generation, or `None` if the file does not exist.
fn read_one(path: &Path) -> Result<Option<Batch>, CacheError> {
    let path_buf = || PathBuf::from(path);
    let read = files::read_bounded(path, MAX_CACHE_LEN).map_err(|source| CacheError::Read {
        path: path_buf(),
        source,
    })?;
    match read {
        None => Ok(None),
        Some(Bounded::TooLong(len)) => Err(CacheError::TooLong {
            path: path_buf(),
            len,
            max: MAX_CACHE_LEN,
        }),
        Some(Bounded::Read(bytes)) => decode(&bytes, path).map(Some),
    }
}
