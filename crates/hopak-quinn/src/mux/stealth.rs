//! Static-DH outer stealth header (`masked_seq[8] || auth_tag[16]`), nonce-misuse-resistant
//! RFC 8452 `AES-256-GCM-SIV` full-payload authentication, per-carrier epoch-aware 2048-bit sliding
//! anti-replay window, and AES-256 sequence masking (`CRYPTO-03`, `CRYPTO-06`).
//!
//! Authenticates the entire `quic_payload` as AAD with empty plaintext under `AES-256-GCM-SIV`
//! (`aws_lc_rs::aead::AES_256_GCM_SIV`, 12-byte nonce `b"HPK2" || seq_be`) using independent
//! directional keys for UDP and TCP carriers derived via HKDF-SHA256 from
//! `X25519(local_secret, peer_public)`. Repeating a sequence number across an RTC-less boot, clock
//! rollback, or VM snapshot restore reveals zero key or POLYVAL authentication material.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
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
const STEALTH_HKDF_SALT: &[u8] = b"hopak/v2/quic-dh-stealth";
/// Domain-separation label for the 32-byte UDP `AES-256-GCM-SIV` packet authentication key.
const PKT_MAC_UDP_LABEL: &[u8] = b"hopak/v2/quic-pkt-gcmsiv-udp";
/// Domain-separation label for the 32-byte UDP `AES-256` sequence-masking key.
const SEQ_MASK_UDP_LABEL: &[u8] = b"hopak/v2/quic-seq-mask-udp";
/// Domain-separation label for the 32-byte TCP `AES-256-GCM-SIV` packet authentication key.
const PKT_MAC_TCP_LABEL: &[u8] = b"hopak/v2/quic-pkt-gcmsiv-tcp";
/// Domain-separation label for the 32-byte TCP `AES-256` sequence-masking key.
const SEQ_MASK_TCP_LABEL: &[u8] = b"hopak/v2/quic-seq-mask-tcp";
/// 4-byte wire domain prefix for the 12-byte RFC 8452 `AES-256-GCM-SIV` nonce (`b"HPK2" || seq_be`);
/// changing this prefix breaks wire interoperability with peers.
const STEALTH_NONCE_PREFIX: [u8; 4] = *b"HPK2";

/// Number of 64-bit words in [`ReplayWindow`] (`32 * 64 = 2048` packets, absorbing multi-batch
/// GSO/GRO bursts and carrier reordering without false replay drops, `CRYPTO-03`).
const REPLAY_WINDOW_WORDS: usize = 32;
/// Width of the sliding anti-replay bitmap in packets (RFC 6479).
pub(crate) const REPLAY_WINDOW_BITS: u64 = 2048;

/// Bit shift placing the 24-bit CSPRNG boot epoch in the upper 24 bits of a wire `u64` sequence.
const EPOCH_SHIFT: u32 = 40;
/// Bit mask extracting the 24-bit boot epoch (`1..=0x00FF_FFFF` for CSPRNG epochs).
const EPOCH_MASK: u32 = 0x00FF_FFFF;
/// Bit mask extracting the 40-bit per-epoch monotonic packet counter (`1..=0xFF_FFFF_FFFF`).
const COUNTER_MASK: u64 = (1_u64 << EPOCH_SHIFT) - 1;
/// Bounded ring of retired boot epochs kept per carrier to block cross-epoch Long-Header replay.
const MAX_RETIRED_EPOCHS: usize = 16;

/// Fallback atomic epoch counter used only if OS CSPRNG fails.
static FALLBACK_EPOCH: AtomicU32 = AtomicU32::new(1);

/// Packs a 24-bit `epoch` and 40-bit `counter` into one 64-bit wire sequence number.
#[inline]
pub(crate) fn pack_epoch_seq(epoch: u32, counter: u64) -> u64 {
    ((u64::from(epoch & EPOCH_MASK)) << EPOCH_SHIFT) | (counter & COUNTER_MASK)
}

/// Unpacks a 64-bit wire sequence number into `(epoch_24bit, counter_40bit)`.
#[inline]
pub(crate) const fn unpack_epoch_seq(seq: u64) -> (u32, u64) {
    let epoch = ((seq >> EPOCH_SHIFT) as u32) & EPOCH_MASK;
    let counter = seq & COUNTER_MASK;
    (epoch, counter)
}

/// Draws a non-zero random 24-bit boot epoch from the OS CSPRNG, completely independent of wall
/// clock so RTC-less boots and NTP rollbacks always start a fresh sequence epoch (`CRYPTO-03`).
fn random_boot_epoch(avoid: Option<u32>) -> u32 {
    let mut raw = [0_u8; 4];
    for _ in 0..4 {
        let candidate = if aws_lc_rs::rand::fill(&mut raw).is_ok() {
            u32::from_be_bytes(raw) & EPOCH_MASK
        } else {
            FALLBACK_EPOCH.fetch_add(1, Ordering::Relaxed) & EPOCH_MASK
        };
        let nonzero = if candidate == 0 { 1 } else { candidate };
        if Some(nonzero) != avoid {
            return nonzero;
        }
    }
    let next = avoid.map(|prev| prev.wrapping_add(1) & EPOCH_MASK).unwrap_or(1);
    if next == 0 { 1 } else { next }
}

/// Per-carrier monotonic sequence generator carrying a CSPRNG 24-bit boot epoch (`CRYPTO-03`).
#[derive(Debug, Clone)]
pub(crate) struct EpochSeq {
    epoch: u32,
    counter: u64,
}

impl EpochSeq {
    /// Initializes a new sequence space with a fresh CSPRNG 24-bit boot epoch and counter `0`.
    pub(crate) fn new_random() -> Self {
        Self {
            epoch: random_boot_epoch(None),
            counter: 0,
        }
    }

    /// Initializes a sequence space with an explicit epoch (for deterministic unit tests).
    #[cfg(test)]
    pub(crate) const fn with_epoch(epoch: u32) -> Self {
        Self {
            epoch: epoch & EPOCH_MASK,
            counter: 0,
        }
    }

    /// Reserves `count` (`>= 1`) consecutive sequence numbers within the same boot epoch, rolling
    /// to a fresh CSPRNG epoch if the 40-bit counter would wrap.
    pub(crate) fn reserve(&mut self, count: u64) -> u64 {
        let step = count.max(1);
        if self.counter.saturating_add(step) > COUNTER_MASK {
            self.epoch = random_boot_epoch(Some(self.epoch));
            self.counter = 0;
        }
        let first = self.counter + 1;
        self.counter += step;
        pack_epoch_seq(self.epoch, first)
    }
}

/// Pre-expanded RFC 8452 `AES-256-GCM-SIV` + single-block `AES-256` sequence-mask cipher pair for
/// one direction and carrier of a peer link (`CRYPTO-03`, `CRYPTO-06`).
pub(crate) struct PeerStealthCipher {
    mac_key: LessSafeKey,
    mask_key: EncryptingKey,
}

impl fmt::Debug for PeerStealthCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerStealthCipher(..redacted..)")
    }
}

#[inline]
fn build_nonce(seq: u64) -> Nonce {
    let [p0, p1, p2, p3] = STEALTH_NONCE_PREFIX;
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seq.to_be_bytes();
    Nonce::assume_unique_for_key([p0, p1, p2, p3, s0, s1, s2, s3, s4, s5, s6, s7])
}

impl PeerStealthCipher {
    fn new(mac_bytes: &[u8; SECRET_LEN], mask_bytes: &[u8; SECRET_LEN]) -> Option<Self> {
        let mac_unbound = UnboundKey::new(&AES_256_GCM_SIV, mac_bytes).ok()?;
        let mac_key = LessSafeKey::new(mac_unbound);
        let mask_unbound = UnboundCipherKey::new(&AES_256, mask_bytes).ok()?;
        let mask_key = EncryptingKey::ecb(mask_unbound).ok()?;
        Some(Self { mac_key, mask_key })
    }

    /// Computes the 16-byte RFC 8452 `AES-256-GCM-SIV` tag over empty plaintext with full
    /// `Aad::from(quic_payload)` and 12-byte nonce `b"HPK2" || seq_be` (`CRYPTO-03`, `CRYPTO-06`).
    /// Nonce-misuse-resistant and authenticates every single byte of `quic_payload`.
    fn compute_pkt_tag(&self, seq: u64, quic_payload: &[u8]) -> Option<[u8; 16]> {
        let mut empty = [];
        let tag = self
            .mac_key
            .seal_in_place_separate_tag(build_nonce(seq), Aad::from(quic_payload), &mut empty)
            .ok()?;
        tag.as_ref().try_into().ok()
    }

    /// Derives the 8-byte sequence mask by encrypting the 16-byte authentication tag with a single
    /// pre-expanded hardware AES-256 block (RFC 9001 §5.4.3 style header-protection PRF).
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
        let tag = self.compute_pkt_tag(seq, quic_payload).unwrap_or([0_u8; 16]);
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

    /// Unmasks the sequence number from `header` without yet verifying the full-payload tag.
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

    /// Verifies `got_tag` against `seq` and the full `quic_payload` in constant time.
    pub(crate) fn verify_tag(&self, seq: u64, got_tag: &[u8; 16], quic_payload: &[u8]) -> bool {
        let Some(expected_tag) = self.compute_pkt_tag(seq, quic_payload) else {
            return false;
        };
        ct_eq(got_tag, &expected_tag)
    }

    /// Full open helper (unmask + constant-time tag verification).
    #[cfg(test)]
    pub(crate) fn open_header(&self, header: &[u8; WIRE_HEADER_LEN], quic_payload: &[u8]) -> Option<u64> {
        let (seq, got_tag) = self.unmask_seq(header)?;
        self.verify_tag(seq, &got_tag, quic_payload).then_some(seq)
    }
}

/// Directional, carrier-separated outer stealth ciphers derived from `X25519(local_secret, peer_public)`.
#[derive(Clone)]
pub(crate) struct PeerStealthKeys {
    pub(crate) udp_tx: Arc<PeerStealthCipher>,
    pub(crate) udp_rx: Arc<PeerStealthCipher>,
    pub(crate) tcp_tx: Arc<PeerStealthCipher>,
    pub(crate) tcp_rx: Arc<PeerStealthCipher>,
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
    /// Derives directional, UDP/TCP domain-separated `AES-256-GCM-SIV` + `AES-256` mask ciphers
    /// from static X25519 DH, returning `None` if `peer_key` is a low-order point (RFC 7748 §6.1).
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
        let (udp_tx, udp_rx) = derive_carrier_ciphers(
            &shared,
            PKT_MAC_UDP_LABEL,
            SEQ_MASK_UDP_LABEL,
            local_pub,
            peer_key,
        )?;
        let (tcp_tx, tcp_rx) = derive_carrier_ciphers(
            &shared,
            PKT_MAC_TCP_LABEL,
            SEQ_MASK_TCP_LABEL,
            local_pub,
            peer_key,
        )?;
        Some(Self {
            udp_tx,
            udp_rx,
            tcp_tx,
            tcp_rx,
        })
    }
}

fn derive_carrier_ciphers(
    shared: &[u8; SECRET_LEN],
    mac_label: &[u8],
    mask_label: &[u8],
    local_pub: WgPublicKey,
    peer_key: WgPublicKey,
) -> Option<(Arc<PeerStealthCipher>, Arc<PeerStealthCipher>)> {
    let out_mac = derive_key(shared, mac_label, local_pub, peer_key);
    let out_mask = derive_key(shared, mask_label, local_pub, peer_key);
    let in_mac = derive_key(shared, mac_label, peer_key, local_pub);
    let in_mask = derive_key(shared, mask_label, peer_key, local_pub);
    Some((
        Arc::new(PeerStealthCipher::new(&out_mac, &out_mask)?),
        Arc::new(PeerStealthCipher::new(&in_mac, &in_mask)?),
    ))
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

/// 2048-packet sliding anti-replay window (RFC 6479) for outer stealth sequence counters (`CRYPTO-03`).
#[derive(Debug, Default, Clone)]
pub(crate) struct ReplayWindow {
    highest: u64,
    bitmap: [u64; REPLAY_WINDOW_WORDS],
}

impl ReplayWindow {
    /// Returns `true` if `counter` is non-zero, within the 2048-packet window, and unseen.
    pub(crate) fn accepts(&self, counter: u64) -> bool {
        if counter == 0 {
            return false;
        }
        if counter > self.highest {
            return true;
        }
        let diff = self.highest - counter;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let Ok(word_idx) = usize::try_from(diff / 64) else {
            return false;
        };
        let bit = diff % 64;
        self.bitmap
            .get(word_idx)
            .is_some_and(|word| (word & (1_u64 << bit)) == 0)
    }

    /// Records `counter` as seen after HMAC verification succeeds (returns `true` iff fresh).
    pub(crate) fn record(&mut self, counter: u64) -> bool {
        if !self.accepts(counter) {
            return false;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= REPLAY_WINDOW_BITS {
                self.bitmap = [0_u64; REPLAY_WINDOW_WORDS];
                if let Some(first) = self.bitmap.first_mut() {
                    *first = 1;
                }
            } else {
                let word_shift = usize::try_from(shift / 64).unwrap_or(REPLAY_WINDOW_WORDS);
                let bit_shift = u32::try_from(shift % 64).unwrap_or(0);
                for dst in (0..REPLAY_WINDOW_WORDS).rev() {
                    let next_word = if dst < word_shift {
                        0
                    } else {
                        let src = dst - word_shift;
                        let mut val = self.bitmap.get(src).copied().unwrap_or(0) << bit_shift;
                        if bit_shift > 0 && src > 0 {
                            val |= self.bitmap.get(src - 1).copied().unwrap_or(0) >> (64 - bit_shift);
                        }
                        val
                    };
                    if let Some(slot) = self.bitmap.get_mut(dst) {
                        *slot = next_word;
                    }
                }
                if let Some(first) = self.bitmap.first_mut() {
                    *first |= 1;
                }
            }
            self.highest = counter;
        } else {
            let diff = self.highest - counter;
            let Ok(word_idx) = usize::try_from(diff / 64) else {
                return false;
            };
            let bit = diff % 64;
            if let Some(word) = self.bitmap.get_mut(word_idx) {
                *word |= 1_u64 << bit;
            }
        }
        true
    }
}

/// Epoch-aware per-carrier anti-replay state (`CRYPTO-03`).
///
/// Tracks an active `(boot_epoch, 2048-bit ReplayWindow)`, an optional pending boot epoch opened
/// strictly by an authenticated Long-Header handshake (so an incomplete reconnect never disturbs
/// the active 1-RTT session), and a bounded ring of retired epochs to prevent epoch-rollback
/// replay across reboots or RTC-less boots.
#[derive(Debug, Default, Clone)]
pub(crate) struct CarrierReplayState {
    active_epoch: Option<u32>,
    active_window: ReplayWindow,
    pending_epoch: Option<(u32, ReplayWindow)>,
    retired_epochs: VecDeque<u32>,
}

impl CarrierReplayState {
    /// Returns `true` if `seq` is eligible for acceptance (before computing the full-payload HMAC).
    ///
    /// `allow_new_epoch` should be `true` ONLY for QUIC Long-Header packets or TCP/443 Upgrade
    /// handshakes; Short-Header 1-RTT packets may never open a brand-new unseen epoch.
    pub(crate) fn accepts(&self, seq: u64, allow_new_epoch: bool) -> bool {
        let (epoch, counter) = unpack_epoch_seq(seq);
        if counter == 0 {
            return false;
        }
        match self.active_epoch {
            None => true,
            Some(active) if active == epoch => self.active_window.accepts(counter),
            Some(_) => {
                if self.retired_epochs.contains(&epoch) {
                    return false;
                }
                if let Some((pend, pend_win)) = &self.pending_epoch
                    && *pend == epoch
                {
                    return pend_win.accepts(counter);
                }
                allow_new_epoch
            }
        }
    }

    /// Records `seq` after full-payload HMAC verification succeeds.
    ///
    /// When `promote_immediately` is `true` (used by authenticated TCP/443 Upgrades), a fresh
    /// unseen epoch immediately retires the previous active epoch. When `false` (UDP Long-Header
    /// handshakes), the fresh epoch is staged in `pending_epoch` until [`Self::promote_pending`]
    /// is called upon mTLS handshake completion.
    pub(crate) fn record(&mut self, seq: u64, allow_new_epoch: bool, promote_immediately: bool) -> bool {
        let (epoch, counter) = unpack_epoch_seq(seq);
        if counter == 0 {
            return false;
        }
        match self.active_epoch {
            None => {
                self.active_epoch = Some(epoch);
                self.active_window.record(counter)
            }
            Some(active) if active == epoch => self.active_window.record(counter),
            Some(_) => {
                if self.retired_epochs.contains(&epoch) {
                    return false;
                }
                if let Some((pend, pend_win)) = self.pending_epoch.as_mut()
                    && *pend == epoch
                {
                    let ok = pend_win.record(counter);
                    if ok && promote_immediately {
                        self.promote_pending();
                    }
                    return ok;
                }
                if !allow_new_epoch {
                    return false;
                }
                let mut fresh_win = ReplayWindow::default();
                if !fresh_win.record(counter) {
                    return false;
                }
                if promote_immediately {
                    self.retire_active_and_install(epoch, fresh_win);
                } else {
                    self.pending_epoch = Some((epoch, fresh_win));
                }
                true
            }
        }
    }

    /// Promotes any staged `pending_epoch` to active upon mTLS handshake completion, retiring the
    /// previous boot epoch into the bounded ring.
    pub(crate) fn promote_pending(&mut self) {
        if let Some((new_epoch, new_win)) = self.pending_epoch.take() {
            self.retire_active_and_install(new_epoch, new_win);
        }
    }

    fn retire_active_and_install(&mut self, new_epoch: u32, new_win: ReplayWindow) {
        if let Some(old_epoch) = self.active_epoch.replace(new_epoch)
            && old_epoch != new_epoch
            && !self.retired_epochs.contains(&old_epoch)
        {
            if self.retired_epochs.len() >= MAX_RETIRED_EPOCHS {
                let _ = self.retired_epochs.pop_front();
            }
            self.retired_epochs.push_back(old_epoch);
        }
        self.active_window = new_win;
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
    fn static_dh_hmac_envelope_roundtrips_separates_carriers_and_authenticates_full_payload() {
        let sk_a = WgSecretKey::from_bytes(&[0x11; 32]);
        let sk_b = WgSecretKey::from_bytes(&[0x22; 32]);
        let keys_a = PeerStealthKeys::derive(&sk_a, sk_b.public_key()).expect("valid DH");
        let keys_b = PeerStealthKeys::derive(&sk_b, sk_a.public_key()).expect("valid DH");

        let payload = b"encrypted quic datagram payload";
        let h1 = keys_a.udp_tx.seal_header(42, payload);
        let h2 = keys_a.udp_tx.seal_header(43, payload);
        assert_ne!(h1[..8], 42_u64.to_be_bytes(), "seq must be masked on wire");
        assert_ne!(h1[..8], h2[..8], "consecutive masked seqs must look random");

        assert_eq!(keys_b.udp_rx.open_header(&h1, payload), Some(42));
        assert_eq!(keys_b.udp_rx.open_header(&h2, payload), Some(43));
        // Reflection back to sender must fail (directional keys).
        assert_eq!(keys_a.udp_rx.open_header(&h1, payload), None);
        // Cross-carrier replay (UDP -> TCP) must fail (carrier domain separation).
        assert_eq!(keys_b.tcp_rx.open_header(&h1, payload), None);

        // CRYPTO-06: Short-Header 1-RTT MUST authenticate EVERY byte, including offset 32 and
        // middle bytes between offset 32 and len - 16.
        let mut short_hdr = vec![0x40_u8; 1280];
        let sh = keys_a.udp_tx.seal_header(45, &short_hdr);
        assert_eq!(keys_b.udp_rx.open_header(&sh, &short_hdr), Some(45));

        let mut offset32_flip = short_hdr.clone();
        offset32_flip[32] ^= 0x01;
        assert_eq!(
            keys_b.udp_rx.open_header(&sh, &offset32_flip),
            None,
            "byte-32 tampering in Short-Header payload must be rejected"
        );

        let mut mid_flip = short_hdr.clone();
        mid_flip[500] ^= 0x01;
        assert_eq!(
            keys_b.udp_rx.open_header(&sh, &mid_flip),
            None,
            "middle-byte tampering in Short-Header payload must be rejected"
        );

        let mut tail_flip = short_hdr.clone();
        tail_flip[1279] ^= 0x80;
        assert_eq!(keys_b.udp_rx.open_header(&sh, &tail_flip), None);
        short_hdr.push(0x00);
        assert_eq!(keys_b.udp_rx.open_header(&sh, &short_hdr), None);

        // CRYPTO-03: RFC 8452 AES-256-GCM-SIV deterministic nonce-misuse resistance — repeating
        // the exact same sequence number with identical or distinct payloads never panics, is
        // deterministic for identical inputs, and produces distinct tags for distinct payloads.
        let repeat_a1 = keys_a.udp_tx.seal_header(99, b"payload-alpha");
        let repeat_a2 = keys_a.udp_tx.seal_header(99, b"payload-alpha");
        let repeat_b = keys_a.udp_tx.seal_header(99, b"payload-beta!");
        assert_eq!(repeat_a1, repeat_a2);
        assert_ne!(repeat_a1[8..], repeat_b[8..]);
        assert_eq!(keys_b.udp_rx.open_header(&repeat_a1, b"payload-alpha"), Some(99));
        assert_eq!(keys_b.udp_rx.open_header(&repeat_b, b"payload-beta!"), Some(99));
        assert_eq!(keys_b.udp_rx.open_header(&repeat_a1, b"payload-beta!"), None);
    }

    #[test]
    fn replay_window_2048_accepts_wide_reordering_and_rejects_duplicates_and_stale() {
        let mut win = ReplayWindow::default();
        assert!(!win.record(0));
        assert!(win.record(100));
        assert!(!win.record(100));
        assert!(win.record(99));
        assert!(win.record(1));
        assert!(!win.record(99));

        // Advance past 2048 window edge.
        assert!(win.record(3000));
        // 3000 - 2048 = 952 is outside the 2048-bit window -> rejected.
        assert!(!win.record(952));
        // 3000 - 2047 = 953 is inside the 2048-bit window -> accepted once.
        assert!(win.record(953));
        assert!(!win.record(953));
        // Boundary around word transitions (63, 64, 65, 128, 1024).
        for delta in [1_u64, 63, 64, 65, 127, 128, 512, 1024, 2046] {
            let seq = 3000 - delta;
            assert!(win.record(seq), "delta {delta} must be accepted once");
            assert!(!win.record(seq), "delta {delta} duplicate must be rejected");
        }
    }

    #[test]
    fn carrier_replay_handles_rtc_less_reboot_epoch_switch_and_blocks_retired_epoch_replay() {
        let mut state = CarrierReplayState::default();
        let mut boot1 = EpochSeq::with_epoch(0xAB_CDEF);
        let s1 = boot1.reserve(1);
        let s2 = boot1.reserve(1);
        assert!(state.record(s1, true, false));
        assert!(state.record(s2, false, false));
        assert!(
            !state.record(s2, false, false),
            "duplicate in active epoch rejected"
        );

        // Peer reboots with a numerically SMALLER random epoch (e.g. clock rollback / RTC-less boot).
        let mut boot2 = EpochSeq::with_epoch(0x00_0042);
        let r1 = boot2.reserve(1);
        let r2 = boot2.reserve(1);

        // Short-Header packet cannot open an unseen epoch.
        assert!(!state.accepts(r1, false));
        assert!(!state.record(r1, false, false));

        // Long-Header Initial opens pending_epoch without clobbering active boot1 window.
        assert!(state.accepts(r1, true));
        assert!(state.record(r1, true, false));
        assert!(
            !state.record(r1, true, false),
            "replay of pending Initial rejected"
        );

        // Active boot1 session still works until handshake completes!
        let s3 = boot1.reserve(1);
        assert!(state.record(s3, false, false));

        // Handshake completes -> promote pending boot2 epoch, retiring boot1.
        state.promote_pending();
        assert!(state.record(r2, false, false));

        // Replaying old boot1 epoch (even with higher counter or Long-Header) is rejected!
        let s4 = boot1.reserve(1);
        assert!(!state.accepts(s4, true));
        assert!(!state.record(s4, true, false));
    }
}
