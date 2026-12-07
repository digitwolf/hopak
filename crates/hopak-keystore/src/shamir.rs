//! Sans-IO GF(256) Shamir $k$-of-$n$ threshold secret sharing with `SHA-384` commitment and per-share
//! integrity tags for offline `Rank 0` authority recovery (`DESIGN.md` row 171).

use std::fmt;
use std::str::FromStr;

use sha2::{Digest as _, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::KeystoreError;

/// Maximum secret byte length accepted for Shamir splitting.
pub const MAX_SHAMIR_SECRET_LEN: usize = 256;

/// Maximum share count `n` supported for human-custodied recovery splits.
pub const MAX_SHAMIR_SHARES: u8 = 16;

/// Prefix of human-readable armored recovery shares (`hpkshare1:<k>:<n>:<idx>:<HEX>`).
pub const SHARE_ARMOR_PREFIX: &str = "hpkshare1";

const COMMIT_DOMAIN: &[u8] = b"hopak/v2/shamir-commit\x00";
const SHARE_MAC_DOMAIN: &[u8] = b"hopak/v2/shamir-share\x00";
const TAG_LEN: usize = 16;

/// One Shamir recovery share holding an X coordinate (`1..=n`), `y = f(x)` evaluations over GF(256), a
/// 16-byte `SHA-384` secret commitment, and a 16-byte per-share `SHA-384` integrity tag.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryShare {
    threshold: u8,
    total: u8,
    index: u8,
    secret_commit: [u8; TAG_LEN],
    y_bytes: Vec<u8>,
    share_mac: [u8; TAG_LEN],
}

impl fmt::Debug for RecoveryShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = self
            .secret_commit
            .split_first_chunk::<4>()
            .map(|(head, _)| u32::from_be_bytes(*head))
            .unwrap_or(0);
        write!(
            f,
            "RecoveryShare({}/{}, index={}, commit={prefix:08X})",
            self.threshold, self.total, self.index
        )
    }
}

impl RecoveryShare {
    /// Required share threshold `k`.
    #[inline]
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Total shares `n` minted in this split.
    #[inline]
    pub const fn total(&self) -> u8 {
        self.total
    }

    /// 1-based X coordinate (`1..=n`) of this share.
    #[inline]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Formats this share into uppercase ASCII armor (`hpkshare1:<k>:<n>:<index>:<HEX>`), wrapped in
    /// [`Zeroizing`] so callers do not leave share text in heap memory.
    pub fn to_armored_string(&self) -> Zeroizing<String> {
        let payload_len = TAG_LEN + self.y_bytes.len() + TAG_LEN;
        let mut out = String::with_capacity(24 + payload_len * 2);
        out.push_str(SHARE_ARMOR_PREFIX);
        out.push(':');
        out.push_str(&self.threshold.to_string());
        out.push(':');
        out.push_str(&self.total.to_string());
        out.push(':');
        out.push_str(&self.index.to_string());
        out.push(':');
        for &byte in self
            .secret_commit
            .iter()
            .chain(self.y_bytes.iter())
            .chain(self.share_mac.iter())
        {
            let hi = char::from_digit(u32::from(byte >> 4), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            let lo = char::from_digit(u32::from(byte & 0x0F), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            out.push(hi);
            out.push(lo);
        }
        Zeroizing::new(out)
    }
}

impl FromStr for RecoveryShare {
    type Err = KeystoreError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        let mut parts = trimmed.split(':');
        let Some(prefix) = parts.next() else {
            return Err(KeystoreError::MalformedShare {
                reason: "empty share string",
            });
        };
        if prefix != SHARE_ARMOR_PREFIX {
            return Err(KeystoreError::MalformedShare {
                reason: "unrecognized share prefix (expected `hpkshare1`)",
            });
        }
        let threshold: u8 =
            parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or(KeystoreError::MalformedShare {
                    reason: "invalid threshold field",
                })?;
        let total: u8 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or(KeystoreError::MalformedShare {
                reason: "invalid total share count field",
            })?;
        let index: u8 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or(KeystoreError::MalformedShare {
                reason: "invalid share index field",
            })?;
        let Some(hex_body) = parts.next() else {
            return Err(KeystoreError::MalformedShare {
                reason: "missing hex payload",
            });
        };
        if parts.next().is_some() {
            return Err(KeystoreError::MalformedShare {
                reason: "unexpected trailing colon-separated field",
            });
        }
        if threshold < 2 || threshold > total || total > MAX_SHAMIR_SHARES {
            return Err(KeystoreError::InvalidShamirParams {
                threshold,
                shares: total,
            });
        }
        if index == 0 || index > total {
            return Err(KeystoreError::MalformedShare {
                reason: "share index out of range 1..=n",
            });
        }
        let decoded = Zeroizing::new(decode_hex(hex_body)?);
        let min_len = TAG_LEN + 1 + TAG_LEN;
        let max_len = TAG_LEN + MAX_SHAMIR_SECRET_LEN + TAG_LEN;
        if decoded.len() < min_len || decoded.len() > max_len {
            return Err(KeystoreError::MalformedShare {
                reason: "decoded share payload length out of bounds",
            });
        }
        let Some((commit_ref, after_commit)) = decoded.split_first_chunk::<TAG_LEN>() else {
            return Err(KeystoreError::MalformedShare {
                reason: "truncated commitment tag",
            });
        };
        let Some((y_slice, mac_ref)) = after_commit.split_last_chunk::<TAG_LEN>() else {
            return Err(KeystoreError::MalformedShare {
                reason: "truncated integrity tag",
            });
        };
        let expected_mac = compute_share_mac(threshold, total, index, commit_ref, y_slice);
        if !constant_time_eq_16(&expected_mac, mac_ref) {
            return Err(KeystoreError::ShareIntegrityFailed { index });
        }
        Ok(Self {
            threshold,
            total,
            index,
            secret_commit: *commit_ref,
            y_bytes: y_slice.to_vec(),
            share_mac: *mac_ref,
        })
    }
}

/// Returns the exact random byte count required by [`split_secret`] (`(threshold - 1) * secret_len`).
pub fn required_split_entropy_len(
    secret_len: usize,
    threshold: u8,
    total: u8,
) -> Result<usize, KeystoreError> {
    if threshold < 2 || threshold > total || total > MAX_SHAMIR_SHARES {
        return Err(KeystoreError::InvalidShamirParams {
            threshold,
            shares: total,
        });
    }
    if secret_len == 0 || secret_len > MAX_SHAMIR_SECRET_LEN {
        return Err(KeystoreError::InvalidShamirSecretLen { len: secret_len });
    }
    Ok(usize::from(threshold - 1) * secret_len)
}

/// Splits `secret` into `total` GF(256) Shamir shares requiring any `threshold` shares to reconstruct.
///
/// `entropy` supplies `(threshold - 1) * secret.len()` random polynomial coefficients from the caller's OS
/// CSPRNG so this module remains deterministic and property-testable.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
    entropy: &[u8],
) -> Result<Vec<RecoveryShare>, KeystoreError> {
    let needed_entropy = required_split_entropy_len(secret.len(), threshold, total)?;
    if entropy.len() != needed_entropy {
        return Err(KeystoreError::InvalidShamirEntropyLen {
            expected: needed_entropy,
            got: entropy.len(),
        });
    }
    let degree = usize::from(threshold - 1);
    let secret_commit = compute_secret_commit(threshold, total, secret);
    let mut shares = Vec::with_capacity(usize::from(total));

    for index in 1..=total {
        let mut y_bytes = Vec::with_capacity(secret.len());
        for (byte_pos, &s0) in secret.iter().enumerate() {
            // Horner's method: f(x) = a_{k-1}*x^{k-1} + ... + a_1*x + s0 over GF(2^8).
            let mut acc = 0_u8;
            for coeff_idx in (0..degree).rev() {
                let offset = coeff_idx * secret.len() + byte_pos;
                let coeff = entropy.get(offset).copied().unwrap_or(0);
                acc = gf256_add(gf256_mul(acc, index), coeff);
            }
            let y = gf256_add(gf256_mul(acc, index), s0);
            y_bytes.push(y);
        }
        let share_mac = compute_share_mac(threshold, total, index, &secret_commit, &y_bytes);
        shares.push(RecoveryShare {
            threshold,
            total,
            index,
            secret_commit,
            y_bytes,
            share_mac,
        });
    }
    Ok(shares)
}

/// Reconstructs the original secret from at least `k` [`RecoveryShare`]s, verifying every share's integrity
/// tag and the reconstructed secret's `SHA-384` commitment.
pub fn combine_shares(shares: &[RecoveryShare]) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let Some(first) = shares.first() else {
        return Err(KeystoreError::InsufficientShares { needed: 2, got: 0 });
    };
    let threshold = first.threshold;
    let total = first.total;
    if threshold < 2 || threshold > total || total > MAX_SHAMIR_SHARES {
        return Err(KeystoreError::InvalidShamirParams {
            threshold,
            shares: total,
        });
    }
    if shares.len() < usize::from(threshold) {
        return Err(KeystoreError::InsufficientShares {
            needed: threshold,
            got: shares.len(),
        });
    }
    let secret_len = first.y_bytes.len();
    if secret_len == 0 || secret_len > MAX_SHAMIR_SECRET_LEN {
        return Err(KeystoreError::InvalidShamirSecretLen { len: secret_len });
    }

    let mut seen_mask = 0_u32;
    for share in shares {
        if share.threshold != threshold || share.total != total {
            return Err(KeystoreError::MismatchedShares {
                reason: "threshold or total count differs across shares",
            });
        }
        if share.y_bytes.len() != secret_len {
            return Err(KeystoreError::MismatchedShares {
                reason: "secret byte length differs across shares",
            });
        }
        if !constant_time_eq_16(&share.secret_commit, &first.secret_commit) {
            return Err(KeystoreError::MismatchedShares {
                reason: "secret commitment differs across shares",
            });
        }
        if share.index == 0 || share.index > total {
            return Err(KeystoreError::MalformedShare {
                reason: "share index out of range 1..=n",
            });
        }
        let expected_mac = compute_share_mac(
            share.threshold,
            share.total,
            share.index,
            &share.secret_commit,
            &share.y_bytes,
        );
        if !constant_time_eq_16(&expected_mac, &share.share_mac) {
            return Err(KeystoreError::ShareIntegrityFailed { index: share.index });
        }
        let bit = 1_u32 << u32::from(share.index);
        if (seen_mask & bit) != 0 {
            return Err(KeystoreError::DuplicateShareIndex { index: share.index });
        }
        seen_mask |= bit;
    }

    let active = shares
        .get(..usize::from(threshold))
        .ok_or(KeystoreError::InsufficientShares {
            needed: threshold,
            got: shares.len(),
        })?;
    let mut secret = Zeroizing::new(vec![0_u8; secret_len]);

    // Precompute Lagrange basis weights L_i(0) = \prod_{j != i} x_j / (x_j + x_i) in GF(2^8).
    let mut weights = Zeroizing::new(vec![0_u8; active.len()]);
    for (i, share_i) in active.iter().enumerate() {
        let mut num = 1_u8;
        let mut den = 1_u8;
        for (j, share_j) in active.iter().enumerate() {
            if i != j {
                num = gf256_mul(num, share_j.index);
                den = gf256_mul(den, gf256_add(share_j.index, share_i.index));
            }
        }
        if let Some(slot) = weights.get_mut(i) {
            *slot = gf256_mul(num, gf256_inv(den));
        }
    }

    for (pos, out_byte) in secret.iter_mut().enumerate() {
        let mut acc = 0_u8;
        for (share, &weight) in active.iter().zip(weights.iter()) {
            let y = share.y_bytes.get(pos).copied().unwrap_or(0);
            acc = gf256_add(acc, gf256_mul(y, weight));
        }
        *out_byte = acc;
    }

    let actual_commit = compute_secret_commit(threshold, total, &secret);
    if !constant_time_eq_16(&actual_commit, &first.secret_commit) {
        return Err(KeystoreError::ReconstructionCommitMismatch);
    }
    Ok(secret)
}

#[inline]
const fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Constant-time GF($2^8$) multiplication modulo $x^8 + x^4 + x^3 + x + 1$ (`0x11B`).
#[inline]
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0_u8;
    let mut i = 0_u8;
    while i < 8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
        i += 1;
    }
    p
}

/// Constant-time GF($2^8$) multiplicative inverse via Fermat's Little Theorem ($a^{254}$).
#[inline]
const fn gf256_inv(a: u8) -> u8 {
    let a2 = gf256_mul(a, a);
    let a3 = gf256_mul(a2, a);
    let a6 = gf256_mul(a3, a3);
    let a12 = gf256_mul(a6, a6);
    let a15 = gf256_mul(a12, a3);
    let a30 = gf256_mul(a15, a15);
    let a60 = gf256_mul(a30, a30);
    let a63 = gf256_mul(a60, a3);
    let a126 = gf256_mul(a63, a63);
    let a127 = gf256_mul(a126, a);
    gf256_mul(a127, a127)
}

fn compute_secret_commit(threshold: u8, total: u8, secret: &[u8]) -> [u8; TAG_LEN] {
    let mut hasher = Sha384::new();
    hasher.update(COMMIT_DOMAIN);
    hasher.update([threshold, total]);
    hasher.update(secret);
    let full: [u8; 48] = hasher.finalize().into();
    let mut out = [0_u8; TAG_LEN];
    if let Some((prefix, _)) = full.split_first_chunk::<TAG_LEN>() {
        out = *prefix;
    }
    out
}

fn compute_share_mac(
    threshold: u8,
    total: u8,
    index: u8,
    commit: &[u8; TAG_LEN],
    y_bytes: &[u8],
) -> [u8; TAG_LEN] {
    let mut hasher = Sha384::new();
    hasher.update(SHARE_MAC_DOMAIN);
    hasher.update([threshold, total, index]);
    hasher.update(commit);
    hasher.update(y_bytes);
    let full: [u8; 48] = hasher.finalize().into();
    let mut out = [0_u8; TAG_LEN];
    if let Some((prefix, _)) = full.split_first_chunk::<TAG_LEN>() {
        out = *prefix;
    }
    out
}

fn constant_time_eq_16(lhs: &[u8; TAG_LEN], rhs: &[u8; TAG_LEN]) -> bool {
    let mut diff = 0_u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, KeystoreError> {
    if !hex.len().is_multiple_of(2) {
        return Err(KeystoreError::MalformedShare {
            reason: "hex payload has odd character count",
        });
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut bytes = hex.bytes();
    while let Some(hi) = bytes.next() {
        let Some(lo) = bytes.next() else {
            return Err(KeystoreError::MalformedShare {
                reason: "hex payload has odd character count",
            });
        };
        let h = hex_val(hi)?;
        let l = hex_val(lo)?;
        out.push((h << 4) | l);
    }
    Ok(out)
}

const fn hex_val(b: u8) -> Result<u8, KeystoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KeystoreError::MalformedShare {
            reason: "non-hex character in share payload",
        }),
    }
}
