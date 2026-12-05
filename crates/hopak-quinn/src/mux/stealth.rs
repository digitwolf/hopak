//! Static-DH outer stealth header (`masked_seq[8] || auth_tag[16]`) and sliding anti-replay window.
//!
//! Uses hardware-accelerated CNSA 2.0 `AES-256-GCM` GMAC (`aws-lc-rs`, AES-NI + PCLMULQDQ) with
//! directional keys derived via HKDF-SHA256 from `X25519(local_secret, peer_public)` so scanners,
//! forged packets, reflections, and replays are silently dropped before reaching `quinn` while keeping
//! per-packet CPU overhead minimal.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use hkdf::Hkdf;
use hopak_proto::WgPublicKey;
use hopak_trust::WgSecretKey;
use sha2::Sha256;
use x25519_dalek::x25519;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::settings::SECRET_LEN;

/// Outer 24-byte stealth header (`masked_seq[8] || auth_tag[16]`), carrying no fixed magic or static
/// peer identifier (`DESIGN.md` section 5.8).
pub const WIRE_HEADER_LEN: usize = 24;

/// HKDF salt for deriving directional outer stealth keys from a static X25519 shared secret.
const STEALTH_HKDF_SALT: &[u8] = b"hopak/v1/quic-dh-stealth";
/// Domain-separation label for the 32-byte AES-256-GMAC packet authentication key.
const PKT_MAC_LABEL: &[u8] = b"hopak/v1/quic-pkt-gmac";
/// Domain-separation label for the 32-byte AES-256 sequence-masking key.
const SEQ_MASK_LABEL: &[u8] = b"hopak/v1/quic-seq-mask";
/// Fixed 4-byte domain prefix for the 96-bit AES-256-GMAC nonce (`"HPK\x01" || seq_be[8]`).
const GMAC_NONCE_PREFIX: [u8; 4] = *b"HPK\x01";
/// Width of the sliding anti-replay bitmap in packets (RFC 6479).
const REPLAY_WINDOW_BITS: u64 = 128;

/// Pre-expanded hardware AES-256-GMAC + single-block AES-256 sequence-mask cipher pair for one
/// direction of a peer link.
pub(crate) struct PeerStealthCipher {
    mac_key: LessSafeKey,
    mask_key: EncryptingKey,
}

impl fmt::Debug for PeerStealthCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerStealthCipher(..redacted..)")
    }
}

/// Leading bytes of a 1-RTT Short-Header QUIC packet bound into the fast outer GMAC commitment
/// (QUIC flags, DCID, packet number, and start of ciphertext).
const SHORT_HDR_HEAD_LEN: usize = 32;
/// Trailing 16-byte QUIC `AES-256-GCM` authentication tag cryptographically committing to every byte
/// of a 1-RTT packet.
const SHORT_HDR_TAG_LEN: usize = 16;
/// Compact commitment buffer length for Short-Header 1-RTT outer GMAC (`len[2] || head[32] || tag[16]`).
const SHORT_HDR_COMMIT_LEN: usize = 2 + SHORT_HDR_HEAD_LEN + SHORT_HDR_TAG_LEN;

impl PeerStealthCipher {
    fn new(mac_bytes: &[u8; SECRET_LEN], mask_bytes: &[u8; SECRET_LEN]) -> Option<Self> {
        let mac_unbound = UnboundKey::new(&AES_256_GCM, mac_bytes).ok()?;
        let mask_unbound = UnboundCipherKey::new(&AES_256, mask_bytes).ok()?;
        let mask_key = EncryptingKey::ecb(mask_unbound).ok()?;
        Some(Self {
            mac_key: LessSafeKey::new(mac_unbound),
            mask_key,
        })
    }

    fn compute_pkt_tag(&self, seq: u64, quic_payload: &[u8]) -> [u8; 16] {
        let mut nonce_bytes = [0_u8; 12];
        if let Some((prefix, tail)) = nonce_bytes.split_at_mut_checked(4) {
            prefix.copy_from_slice(&GMAC_NONCE_PREFIX);
            tail.copy_from_slice(&seq.to_be_bytes());
        }
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut empty = [];

        // Long-Header (`Initial`/`Handshake`/`0-RTT`) packets authenticate every byte of `quic_payload`.
        // Short-Header 1-RTT packets (`(first & 0x80) == 0`) already carry QUIC's full-packet 128-bit
        // AES-256-GCM tag in their last 16 bytes; authenticating `len || head[..32] || tail[len-16..]`
        // binds the entire packet to the outer stealth tag in 4 GHASH blocks (~20x faster).
        let is_short_hdr = quic_payload.first().is_some_and(|b| (b & 0x80) == 0);
        let result = if is_short_hdr
            && quic_payload.len() >= SHORT_HDR_HEAD_LEN + SHORT_HDR_TAG_LEN
            && let Ok(pkt_len) = u16::try_from(quic_payload.len())
            && let Some(head) = quic_payload.get(..SHORT_HDR_HEAD_LEN)
            && let Some(tail) = quic_payload.get(quic_payload.len() - SHORT_HDR_TAG_LEN..)
        {
            let mut commit = [0_u8; SHORT_HDR_COMMIT_LEN];
            if let Some((len_dst, rest)) = commit.split_at_mut_checked(2)
                && let Some((head_dst, tail_dst)) = rest.split_at_mut_checked(SHORT_HDR_HEAD_LEN)
            {
                len_dst.copy_from_slice(&pkt_len.to_be_bytes());
                head_dst.copy_from_slice(head);
                tail_dst.copy_from_slice(tail);
            }
            self.mac_key
                .seal_in_place_separate_tag(nonce, Aad::from(&commit), &mut empty)
        } else {
            self.mac_key
                .seal_in_place_separate_tag(nonce, Aad::from(quic_payload), &mut empty)
        };

        match result {
            Ok(tag) => {
                let mut out = [0_u8; 16];
                out.copy_from_slice(tag.as_ref());
                out
            }
            Err(_) => [0_u8; 16],
        }
    }

    /// Derives the 8-byte sequence mask by encrypting the 16-byte GMAC tag with a single pre-expanded
    /// hardware AES-256 block (RFC 9001 §5.4.3 style header-protection PRF, avoiding full AEAD/GHASH
    /// overhead while preserving zero-fingerprint stealth).
    fn compute_seq_mask(&self, tag: &[u8; 16]) -> [u8; 8] {
        let mut block = *tag;
        let mut mask = [0_u8; 8];
        if self
            .mask_key
            .less_safe_encrypt(&mut block, EncryptionContext::None)
            .is_ok()
        {
            for (dst, &src) in mask.iter_mut().zip(block.iter()) {
                *dst = src;
            }
        }
        mask
    }

    /// Seals the 24-byte outer stealth header (`masked_seq[8] || auth_tag[16]`).
    pub(crate) fn seal_header(&self, seq: u64, quic_payload: &[u8]) -> [u8; WIRE_HEADER_LEN] {
        let tag = self.compute_pkt_tag(seq, quic_payload);
        let mask = self.compute_seq_mask(&tag);
        let raw_seq = seq.to_be_bytes();
        let mut header = [0_u8; WIRE_HEADER_LEN];
        for ((dst, &s), &m) in header.iter_mut().zip(raw_seq.iter()).zip(mask.iter()) {
            *dst = s ^ m;
        }
        if let Some(tag_dst) = header.get_mut(8..WIRE_HEADER_LEN) {
            tag_dst.copy_from_slice(&tag);
        }
        header
    }

    /// Unmasks the sequence number from `header` without yet verifying the full-payload GMAC.
    pub(crate) fn unmask_seq(&self, header: &[u8; WIRE_HEADER_LEN]) -> Option<(u64, [u8; 16])> {
        let masked_seq = header.get(..8)?;
        let got_tag: [u8; 16] = header.get(8..WIRE_HEADER_LEN)?.try_into().ok()?;
        let mask = self.compute_seq_mask(&got_tag);
        let mut raw_seq = [0_u8; 8];
        for ((dst, &s), &m) in raw_seq.iter_mut().zip(masked_seq.iter()).zip(mask.iter()) {
            *dst = s ^ m;
        }
        Some((u64::from_be_bytes(raw_seq), got_tag))
    }

    /// Verifies `got_tag` against `seq` and `quic_payload` in constant time.
    pub(crate) fn verify_tag(&self, seq: u64, got_tag: &[u8; 16], quic_payload: &[u8]) -> bool {
        let expected_tag = self.compute_pkt_tag(seq, quic_payload);
        ct_eq(got_tag, &expected_tag)
    }

    /// Full open helper (unmask + constant-time tag verification).
    #[cfg(test)]
    pub(crate) fn open_header(&self, header: &[u8; WIRE_HEADER_LEN], quic_payload: &[u8]) -> Option<u64> {
        let (seq, got_tag) = self.unmask_seq(header)?;
        self.verify_tag(seq, &got_tag, quic_payload).then_some(seq)
    }
}

/// Directional outer stealth ciphers derived from `X25519(local_secret, peer_public)`.
#[derive(Clone)]
pub(crate) struct PeerStealthKeys {
    pub(crate) tx: Arc<PeerStealthCipher>,
    pub(crate) rx: Arc<PeerStealthCipher>,
}

impl fmt::Debug for PeerStealthKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerStealthKeys(..redacted..)")
    }
}

const _: () = {
    const fn wipes<T: ZeroizeOnDrop>() {}
    wipes::<Zeroizing<[u8; SECRET_LEN]>>();
    assert!(
        std::mem::needs_drop::<PeerStealthKeys>(),
        "PeerStealthKeys must wipe directional DH keys on drop"
    );
};

impl PeerStealthKeys {
    /// Derives directional `tx` and `rx` hardware AES-256-GMAC ciphers from static X25519 DH,
    /// returning `None` if `peer_key` is a low-order point (RFC 7748 section 6.1).
    pub(crate) fn derive(local_secret: &WgSecretKey, peer_key: WgPublicKey) -> Option<Self> {
        let shared = Zeroizing::new(x25519(*local_secret.expose_bytes(), *peer_key.as_bytes()));
        let mut nonzero = 0_u8;
        for &byte in shared.iter() {
            nonzero |= byte;
        }
        if nonzero == 0 {
            return None;
        }
        let local_pub = local_secret.public_key();
        let tx_mac = derive_key(&shared, PKT_MAC_LABEL, local_pub, peer_key);
        let tx_mask = derive_key(&shared, SEQ_MASK_LABEL, local_pub, peer_key);
        let rx_mac = derive_key(&shared, PKT_MAC_LABEL, peer_key, local_pub);
        let rx_mask = derive_key(&shared, SEQ_MASK_LABEL, peer_key, local_pub);
        Some(Self {
            tx: Arc::new(PeerStealthCipher::new(&tx_mac, &tx_mask)?),
            rx: Arc::new(PeerStealthCipher::new(&rx_mac, &rx_mask)?),
        })
    }
}

fn derive_key(
    shared: &[u8; SECRET_LEN],
    label: &[u8],
    sender: WgPublicKey,
    receiver: WgPublicKey,
) -> Zeroizing<[u8; SECRET_LEN]> {
    let mut out = Zeroizing::new([0_u8; SECRET_LEN]);
    let hk = Hkdf::<Sha256>::new(Some(STEALTH_HKDF_SALT), shared);
    let mut info = Vec::with_capacity(label.len() + 64);
    info.extend_from_slice(label);
    info.extend_from_slice(sender.as_bytes());
    info.extend_from_slice(receiver.as_bytes());
    let _infallible = hk.expand(&info, out.as_mut_slice());
    out
}

/// 128-packet sliding anti-replay window (RFC 6479) for outer stealth sequence numbers.
#[derive(Debug, Default, Clone)]
pub(crate) struct ReplayWindow {
    highest: u64,
    bitmap: u128,
}

impl ReplayWindow {
    /// Returns `true` if `seq` is non-zero, within the window, and has not been seen yet.
    pub(crate) const fn accepts(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            return true;
        }
        let diff = self.highest - seq;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let mask = 1_u128 << diff;
        (self.bitmap & mask) == 0
    }

    /// Records `seq` as seen after authentication succeeds (returns `true` iff fresh).
    pub(crate) fn record(&mut self, seq: u64) -> bool {
        if !self.accepts(seq) {
            return false;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= REPLAY_WINDOW_BITS {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            self.bitmap |= 1_u128 << diff;
        }
        true
    }
}

/// Constant-time equality over two byte slices of identical length.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_dh_aes_gmac_envelope_roundtrips_resists_reflection_and_hides_seq() {
        let sk_a = WgSecretKey::from_bytes(&[0x11; 32]);
        let sk_b = WgSecretKey::from_bytes(&[0x22; 32]);
        let keys_a = PeerStealthKeys::derive(&sk_a, sk_b.public_key()).expect("valid DH");
        let keys_b = PeerStealthKeys::derive(&sk_b, sk_a.public_key()).expect("valid DH");

        let payload = b"encrypted quic datagram payload";
        let h1 = keys_a.tx.seal_header(42, payload);
        let h2 = keys_a.tx.seal_header(43, payload);
        assert_ne!(h1[..8], 42_u64.to_be_bytes(), "seq must be masked on wire");
        assert_ne!(h1[..8], h2[..8], "consecutive masked seqs must look random");

        assert_eq!(keys_b.rx.open_header(&h1, payload), Some(42));
        assert_eq!(keys_b.rx.open_header(&h2, payload), Some(43));
        // Reflection back to sender must fail (directional keys).
        assert_eq!(keys_a.rx.open_header(&h1, payload), None);
        // Any bit flip in payload or header must fail (Long-Header full-payload authentication).
        let mut long_hdr = vec![0xC0_u8; 120];
        let lh = keys_a.tx.seal_header(44, &long_hdr);
        assert_eq!(keys_b.rx.open_header(&lh, &long_hdr), Some(44));
        long_hdr[60] ^= 0x01;
        assert_eq!(keys_b.rx.open_header(&lh, &long_hdr), None);

        // Short-Header 1-RTT authentication binds header, length, and trailing 16-byte QUIC AEAD tag.
        let mut short_hdr = vec![0x40_u8; 1280];
        let sh = keys_a.tx.seal_header(45, &short_hdr);
        assert_eq!(keys_b.rx.open_header(&sh, &short_hdr), Some(45));
        let mut short_tag_flip = short_hdr.clone();
        short_tag_flip[1279] ^= 0x80;
        assert_eq!(keys_b.rx.open_header(&sh, &short_tag_flip), None);
        short_hdr.push(0x00);
        assert_eq!(keys_b.rx.open_header(&sh, &short_hdr), None);
    }

    #[test]
    fn replay_window_accepts_reordered_and_rejects_duplicates_and_stale() {
        let mut win = ReplayWindow::default();
        assert!(!win.record(0));
        assert!(win.record(100));
        assert!(!win.record(100));
        assert!(win.record(99));
        assert!(win.record(1));
        assert!(!win.record(99));
        assert!(win.record(300));
        assert!(!win.record(172));
        assert!(win.record(173));
        assert!(!win.record(173));
    }
}
