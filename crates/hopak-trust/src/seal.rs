//! Sealed files (DESIGN.md section 13.1): a secret under a passphrase, for the authority key and for
//! backups.
//!
//! [`seal`] and [`open`] work on byte slices and touch no file. Salt and nonce come in as arguments, so
//! the same inputs give the same file.
//!
//! # Format, version 1
//!
//! Numbers are big-endian. The first 72 bytes are the header.
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 7 | magic, the ASCII string `hpkseal` |
//! | 7 | 1 | version, 1 |
//! | 8 | 4 | Argon2id memory in KiB |
//! | 12 | 4 | Argon2id passes |
//! | 16 | 4 | Argon2id lanes |
//! | 20 | 16 | salt |
//! | 36 | 24 | nonce |
//! | 60 | 4 | length of the plaintext in bytes |
//! | 64 | 8 | header check: the first 8 bytes of SHA-256 over `hopak/v1/seal` and bytes 0 to 63 |
//! | 72 | n | ciphertext, as long as the plaintext |
//! | 72 + n | 16 | authentication tag |
//!
//! - **Key:** 32 bytes of Argon2id, version 0x13, over the passphrase and the salt, with the header's
//!   memory, passes and lanes, no secret value and no associated data.
//! - **Cipher:** XChaCha20-Poly1305 with that key and the nonce. The associated data is the whole header,
//!   bytes 0 to 71, so a file opens only with the header it was written with.
//! - **Header check:** it tells a damaged header from a wrong passphrase, which the tag alone cannot: both
//!   make the tag fail. It is no defence, since anyone can compute it; the defence is the tag over the
//!   header. A header that was changed with its check brought up to date fails as a wrong passphrase does.
//! - **Length:** the header says how long the plaintext is, so a file cut short anywhere is known as
//!   truncated before any work is spent on it.
//!
//! # Parameters
//!
//! [`SealParams`] holds what Argon2id costs. It is never below RFC 9106's second recommended option, 64 MiB
//! with 3 passes and 4 lanes, and [`open`] refuses a file whose header says less. The tool that seals uses
//! the first option, 2 GiB with 1 pass, where the machine has the memory (DESIGN.md section 13.1). The
//! argon2 crate's own defaults, 19 MiB and 2 passes, are too low for a key that can be attacked offline,
//! and nothing here uses them.
//!
//! A [`Passphrase`] is whatever bytes the owner typed. How long it must be is the business of the tool
//! that asks for it.

use std::fmt;

use argon2::{Algorithm, Argon2, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::SealError;
use crate::hash::sha256_prefix;

/// The version of the format that [`seal`] writes and [`open`] reads.
pub const VERSION: u8 = 1;
/// The length of the salt in bytes.
pub const SALT_LEN: usize = 16;
/// The length of the nonce in bytes.
pub const NONCE_LEN: usize = 24;
/// The length of the header in bytes.
pub const HEADER_LEN: usize = PREFIX_LEN + 3 * 4 + SALT_LEN + NONCE_LEN + 4 + CHECK_LEN;
/// The length of the authentication tag in bytes.
pub const TAG_LEN: usize = 16;

/// The bytes every sealed file starts with.
const MAGIC: &[u8; 7] = b"hpkseal";
/// The magic and the version byte.
const PREFIX_LEN: usize = MAGIC.len() + 1;
/// The label that opens the hash input of the header check.
const CHECK_LABEL: &[u8] = b"hopak/v1/seal";
/// The length of the header check in bytes.
const CHECK_LEN: usize = 8;
/// The header without its check: what the check is computed over.
const CHECKED_LEN: usize = HEADER_LEN - CHECK_LEN;
/// The length of the shortest sealed file, one with an empty plaintext.
const MIN_LEN: usize = HEADER_LEN + TAG_LEN;
/// The length of the cipher's key in bytes.
const KEY_LEN: usize = 32;

const _: () = assert!(HEADER_LEN == 72, "the header of format version 1 has 72 bytes");

/// What Argon2id costs for one sealed file: memory, passes and lanes.
///
/// A value is always within the bounds of a sealed file. The floor is RFC 9106's second recommended option
/// (DESIGN.md section 13.1): at least [`Self::RFC9106_SECOND`]'s memory with at least 3 passes, or at least
/// [`Self::RFC9106_FIRST`]'s memory with any number of passes. The ceiling, [`Self::MAX_MEMORY_KIB`] and
/// [`Self::MAX_PASSES`], bounds what the header of a file can make [`open`] spend. The lanes are always
/// [`Self::LANES`], as in both of the RFC's options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealParams {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl SealParams {
    /// RFC 9106's first recommended option: 2 GiB of memory, 1 pass, 4 lanes. The choice wherever the
    /// machine has the memory.
    pub const RFC9106_FIRST: Self = Self {
        memory_kib: 2 * 1024 * 1024,
        passes: 1,
        lanes: Self::LANES,
    };
    /// RFC 9106's second recommended option: 64 MiB of memory, 3 passes, 4 lanes. The floor.
    pub const RFC9106_SECOND: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: Self::LANES,
    };
    /// The number of lanes of every sealed file.
    pub const LANES: u32 = 4;
    /// The most memory a sealed file may ask for, in KiB: 4 GiB.
    pub const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    /// The most passes a sealed file may ask for.
    pub const MAX_PASSES: u32 = 16;

    /// Parameters with this memory in KiB, this number of passes and this number of lanes.
    ///
    /// # Errors
    ///
    /// [`SealError::WeakParams`] below the floor and [`SealError::HeavyParams`] above the ceiling.
    pub const fn new(memory_kib: u32, passes: u32, lanes: u32) -> Result<Self, SealError> {
        let first = Self::RFC9106_FIRST;
        let second = Self::RFC9106_SECOND;
        let as_first = memory_kib >= first.memory_kib && passes >= first.passes;
        let as_second = memory_kib >= second.memory_kib && passes >= second.passes;
        if lanes < Self::LANES || !(as_first || as_second) {
            return Err(SealError::WeakParams {
                memory_kib,
                passes,
                lanes,
            });
        }
        if lanes > Self::LANES || memory_kib > Self::MAX_MEMORY_KIB || passes > Self::MAX_PASSES {
            return Err(SealError::HeavyParams {
                memory_kib,
                passes,
                lanes,
            });
        }
        Ok(Self {
            memory_kib,
            passes,
            lanes,
        })
    }

    /// The memory in KiB.
    #[inline]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// The number of passes.
    #[inline]
    pub const fn passes(self) -> u32 {
        self.passes
    }

    /// The number of lanes.
    #[inline]
    pub const fn lanes(self) -> u32 {
        self.lanes
    }
}

/// The passphrase of a sealed file, as the owner typed it.
///
/// It is a secret: it wipes itself when dropped and can be neither copied nor compared. Its `Debug` shows
/// nothing of it, not even the fingerprint other secrets show: a few bytes of a fast hash of a passphrase
/// would let whoever reads a log test guesses without paying for Argon2id.
///
/// It is a type of its own, and not a byte slice, so that [`seal`] cannot be handed the passphrase and the
/// plaintext the wrong way round.
pub struct Passphrase(Zeroizing<Vec<u8>>);

impl Passphrase {
    /// Takes over the bytes the owner typed, without the line end. The vector is moved, not copied, so the
    /// buffer the caller filled is the one that is wiped.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl From<String> for Passphrase {
    /// Takes over a line read from a prompt, standard input or a file. The text is moved, not copied.
    fn from(text: String) -> Self {
        Self::from_bytes(text.into_bytes())
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<secret>)")
    }
}

/// The content of a sealed file that was opened: the authority key, or a backup.
///
/// It is a secret. It wipes itself when dropped, `Debug` shows its length only, and it can be neither
/// copied nor compared.
pub struct Unsealed(Zeroizing<Vec<u8>>);

impl Unsealed {
    /// The content itself, for the one call that turns it into what was sealed, a key or a backup.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Unsealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unsealed(<{} secret bytes>)", self.0.len())
    }
}

/// Seals `plaintext` under `passphrase`.
///
/// `salt` and `nonce` are fresh random bytes from the caller, new for every file: a nonce that is used
/// twice with one passphrase and salt gives away the difference of the two plaintexts. The result is the
/// whole file.
///
/// # Errors
///
/// [`SealError::TooLong`] for a plaintext of 4 GiB or more, [`SealError::OutOfMemory`] when the memory that
/// `params` asks for cannot be had, and [`SealError::Kdf`] for a passphrase of 4 GiB or more.
pub fn seal(
    passphrase: &Passphrase,
    plaintext: &[u8],
    params: SealParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, SealError> {
    let too_long = SealError::TooLong { len: plaintext.len() };
    let Ok(len) = u32::try_from(plaintext.len()) else {
        return Err(too_long);
    };
    let key = derive_key(passphrase, params, &salt)?;

    let mut sealed = Vec::with_capacity(MIN_LEN.saturating_add(plaintext.len()));
    sealed.extend_from_slice(MAGIC);
    sealed.push(VERSION);
    sealed.extend_from_slice(&params.memory_kib.to_be_bytes());
    sealed.extend_from_slice(&params.passes.to_be_bytes());
    sealed.extend_from_slice(&params.lanes.to_be_bytes());
    sealed.extend_from_slice(&salt);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&len.to_be_bytes());
    let check = header_check(&sealed);
    sealed.extend_from_slice(&check);

    // The plaintext is encrypted in a buffer of its own, which is wiped whatever happens. `sealed` is the
    // header at this point, and the header is the associated data.
    let mut body = Zeroizing::new(plaintext.to_vec());
    let tag = cipher(&key)
        .encrypt_inout_detached(&XNonce::from(nonce), &sealed, body.as_mut_slice().into())
        // The cipher refuses only what is too long for it, which is far more than the length field holds.
        .map_err(|_overflow| too_long)?;
    sealed.extend_from_slice(&body);
    sealed.extend_from_slice(&tag);
    Ok(sealed)
}

/// Opens a sealed file with `passphrase`.
///
/// The checks that cost nothing come first, in this order: the magic, the version, the length of the
/// header, the header check, the bounds of the Argon2id parameters, the length the header announces. Only
/// a file that passes them all is worth the memory and time of Argon2id.
///
/// # Errors
///
/// - [`SealError::NotSealed`]: the bytes do not start with the magic.
/// - [`SealError::UnknownVersion`]: a version other than [`VERSION`]. Nothing else was judged.
/// - [`SealError::Truncated`]: the file ends before its header, or before the content its header announces.
/// - [`SealError::HeaderChanged`]: the header check does not match the header.
/// - [`SealError::WeakParams`], [`SealError::HeavyParams`]: the header asks for Argon2id parameters outside
///   the bounds of [`SealParams`].
/// - [`SealError::TrailingBytes`]: the file is longer than its header announces.
/// - [`SealError::OutOfMemory`], [`SealError::Kdf`]: Argon2id could not run.
/// - [`SealError::WrongPassphrase`]: the tag does not verify. The passphrase is wrong, or the content after
///   the header was changed.
pub fn open(passphrase: &Passphrase, sealed: &[u8]) -> Result<Unsealed, SealError> {
    let file = SealedFile::read(sealed)?;
    let key = derive_key(passphrase, file.params, file.salt)?;
    // The cipher checks the tag before it decrypts, so on a failure this buffer holds ciphertext.
    let mut content = Unsealed(Zeroizing::new(file.ciphertext.to_vec()));
    cipher(&key)
        .decrypt_inout_detached(
            &XNonce::from(*file.nonce),
            file.header,
            content.0.as_mut_slice().into(),
            &(*file.tag).into(),
        )
        .map_err(|_aead| SealError::WrongPassphrase)?;
    Ok(content)
}

/// The parts of a sealed file whose header has passed every check short of the tag.
struct SealedFile<'a> {
    /// The header, which is the associated data.
    header: &'a [u8],
    params: SealParams,
    salt: &'a [u8; SALT_LEN],
    nonce: &'a [u8; NONCE_LEN],
    ciphertext: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

/// A sealed file cut into its fields, with nothing judged but that it is long enough to have them.
struct Layout<'a> {
    header: &'a [u8],
    checked: &'a [u8],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: &'a [u8; SALT_LEN],
    nonce: &'a [u8; NONCE_LEN],
    len: u32,
    check: &'a [u8; CHECK_LEN],
    ciphertext: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

impl<'a> Layout<'a> {
    /// Cuts a file of format version 1 into its fields, or returns `None` for one shorter than
    /// [`MIN_LEN`].
    fn split(sealed: &'a [u8]) -> Option<Self> {
        let (header, body) = sealed.split_at_checked(HEADER_LEN)?;
        let (checked, _) = header.split_at_checked(CHECKED_LEN)?;
        let (_, rest) = header.split_first_chunk::<PREFIX_LEN>()?;
        let (memory_kib, rest) = rest.split_first_chunk()?;
        let (passes, rest) = rest.split_first_chunk()?;
        let (lanes, rest) = rest.split_first_chunk()?;
        let (salt, rest) = rest.split_first_chunk()?;
        let (nonce, rest) = rest.split_first_chunk()?;
        let (len, rest) = rest.split_first_chunk()?;
        let (check, _) = rest.split_first_chunk()?;
        let (ciphertext, tag) = body.split_last_chunk()?;
        Some(Self {
            header,
            checked,
            memory_kib: u32::from_be_bytes(*memory_kib),
            passes: u32::from_be_bytes(*passes),
            lanes: u32::from_be_bytes(*lanes),
            salt,
            nonce,
            len: u32::from_be_bytes(*len),
            check,
            ciphertext,
            tag,
        })
    }
}

impl<'a> SealedFile<'a> {
    /// Reads the header of a sealed file and judges everything that needs no key.
    fn read(sealed: &'a [u8]) -> Result<Self, SealError> {
        // The magic is judged on as many bytes as there are: the start of a sealed file is a truncated
        // sealed file, and any other bytes are no sealed file at all.
        if sealed.iter().zip(MAGIC).any(|(found, magic)| found != magic) {
            return Err(SealError::NotSealed);
        }
        let Some(&version) = sealed.get(MAGIC.len()) else {
            return Err(SealError::Truncated {
                len: sealed.len(),
                need: PREFIX_LEN,
            });
        };
        // The version comes before everything a later version may lay out differently.
        if version != VERSION {
            return Err(SealError::UnknownVersion { got: version });
        }
        let Some(layout) = Layout::split(sealed) else {
            return Err(SealError::Truncated {
                len: sealed.len(),
                need: MIN_LEN,
            });
        };
        // The check is public, like the header it covers, so a plain comparison gives nothing away.
        if header_check(layout.checked) != *layout.check {
            return Err(SealError::HeaderChanged);
        }
        let params = SealParams::new(layout.memory_kib, layout.passes, layout.lanes)?;
        // A length that does not fit a `usize` is longer than any slice.
        let announced = usize::try_from(layout.len).unwrap_or(usize::MAX);
        let held = layout.ciphertext.len();
        if held < announced {
            return Err(SealError::Truncated {
                len: sealed.len(),
                need: MIN_LEN.saturating_add(announced),
            });
        }
        if held > announced {
            return Err(SealError::TrailingBytes {
                extra: held.abs_diff(announced),
            });
        }
        Ok(Self {
            header: layout.header,
            params,
            salt: layout.salt,
            nonce: layout.nonce,
            ciphertext: layout.ciphertext,
            tag: layout.tag,
        })
    }
}

/// The header check: the first [`CHECK_LEN`] bytes of SHA-256 over the label and the header before the
/// check.
fn header_check(checked: &[u8]) -> [u8; CHECK_LEN] {
    sha256_prefix(&[CHECK_LABEL, checked])
}

/// The key of a sealed file: Argon2id, version 0x13, over the passphrase and the salt.
fn derive_key(
    passphrase: &Passphrase,
    params: SealParams,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, SealError> {
    let refused = move |source: argon2::Error| match source {
        argon2::Error::OutOfMemory => SealError::OutOfMemory {
            memory_kib: params.memory_kib,
        },
        // `SealParams` and the fixed lengths of salt and key rule out every refusal but that of a
        // passphrase too long for Argon2id's 32-bit length field.
        other => SealError::Kdf {
            source: Box::new(other),
        },
    };
    let cost = argon2::Params::new(params.memory_kib, params.passes, params.lanes, Some(KEY_LEN))
        .map_err(refused)?;
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
        .hash_password_into(&passphrase.0, salt, key.as_mut_slice())
        .map_err(refused)?;
    Ok(key)
}

/// XChaCha20-Poly1305 under `key`. The cipher wipes its copy of the key when dropped.
fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

// The cipher holds a copy of the key and must wipe it, which it does only when its `zeroize` feature is on.
const _: () = {
    const fn wipes_itself<T: zeroize::ZeroizeOnDrop>() {}
    wipes_itself::<XChaCha20Poly1305>();
};

// A passphrase and the content of an opened file wipe themselves when dropped. A plain vector frees its
// buffer and leaves the bytes in it, and nothing a test can see would tell, so the fields are checked here:
// this fails to compile if either loses its wiping wrapper. The closure is never called.
const _: fn(&Passphrase, &Unsealed) = |passphrase, unsealed| {
    fn wipes_itself<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    wipes_itself(&passphrase.0);
    wipes_itself(&unsealed.0);
};

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector of draft-irtf-cfrg-xchacha-03, appendix A.3.1: the key is 0x80 to 0x9F, the nonce 0x40
    /// to 0x57.
    const DRAFT_PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only \
        one tip for the future, sunscreen would be it.";
    const DRAFT_AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
    ];
    const DRAFT_CIPHERTEXT_START: [u8; 16] = [
        0xBD, 0x6D, 0x17, 0x9D, 0x3E, 0x83, 0xD4, 0x3B, 0x95, 0x76, 0x57, 0x94, 0x93, 0xC0, 0xE9, 0x39,
    ];
    const DRAFT_TAG: [u8; 16] = [
        0xC0, 0x87, 0x59, 0x24, 0xC1, 0xC7, 0x98, 0x79, 0x47, 0xDE, 0xAF, 0xD8, 0x78, 0x0A, 0xCF, 0x49,
    ];

    #[test]
    fn the_cipher_is_the_xchacha20_poly1305_of_the_draft() {
        let key: [u8; KEY_LEN] = std::array::from_fn(|i| 0x80 + u8::try_from(i).expect("below 32"));
        let nonce: [u8; NONCE_LEN] = std::array::from_fn(|i| 0x40 + u8::try_from(i).expect("below 24"));
        let mut body = DRAFT_PLAINTEXT.to_vec();
        let tag = cipher(&key)
            .encrypt_inout_detached(&XNonce::from(nonce), &DRAFT_AAD, body.as_mut_slice().into())
            .expect("the plaintext is short");
        assert_eq!(body[..16], DRAFT_CIPHERTEXT_START);
        assert_eq!(tag.as_slice(), DRAFT_TAG);

        cipher(&key)
            .decrypt_inout_detached(&XNonce::from(nonce), &DRAFT_AAD, body.as_mut_slice().into(), &tag)
            .expect("the tag verifies");
        assert_eq!(body, DRAFT_PLAINTEXT);
    }

    #[test]
    fn the_layout_reads_each_field_at_its_offset() {
        // A header whose every byte is its own offset, an empty body and a tag of 0xEE.
        let mut sealed: Vec<u8> = (0..72).collect();
        sealed.extend([0xEE; TAG_LEN]);
        let layout = Layout::split(&sealed).expect("88 bytes are a whole file");
        assert_eq!(layout.header, &sealed[..72]);
        assert_eq!(layout.checked, &sealed[..64]);
        assert_eq!(layout.memory_kib, 0x0809_0A0B);
        assert_eq!(layout.passes, 0x0C0D_0E0F);
        assert_eq!(layout.lanes, 0x1011_1213);
        assert_eq!(layout.salt.as_slice(), &sealed[20..36]);
        assert_eq!(layout.nonce.as_slice(), &sealed[36..60]);
        assert_eq!(layout.len, 0x3C3D_3E3F);
        assert_eq!(layout.check.as_slice(), &sealed[64..72]);
        assert_eq!(layout.ciphertext, [0_u8; 0]);
        assert_eq!(layout.tag, &[0xEE; TAG_LEN]);
        assert!(Layout::split(&sealed[..87]).is_none(), "87 bytes are too few");
    }
}
