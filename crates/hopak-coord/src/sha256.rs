//! Pure-Rust FIPS 180-4 SHA-256 for non-secret framing checks and audit row deduplication.
//!
//! Cryptographic verification of signed Hopak objects always runs through `hopak-trust`. This helper
//! computes SHA-256 digests solely to verify the `hpkcache` header checksum (DESIGN.md section 4.4) before
//! [`hopak_trust::TrustState::restore`] checks every signature, and to fingerprint stored envelopes for
//! audit deduplication (ISSUES #28).

/// Initial hash values `H0..H7` from FIPS 180-4 section 5.3.3.
const INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Round constants `K0..K63` from FIPS 180-4 section 4.2.2.
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes the SHA-256 digest over the concatenation of `parts`.
pub(crate) fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = INIT;
    let mut buffer = [0_u8; 64];
    let mut buffered = 0_usize;
    let mut total_bytes = 0_u64;

    for &part in parts {
        total_bytes = total_bytes.wrapping_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
        let mut rest = part;
        if buffered > 0 {
            let need = 64 - buffered;
            let take = need.min(rest.len());
            if let (Some(dst), Some(src)) = (buffer.get_mut(buffered..buffered + take), rest.get(..take)) {
                dst.copy_from_slice(src);
            }
            buffered += take;
            rest = rest.get(take..).unwrap_or(&[]);
            if buffered == 64 {
                compress(&mut state, &buffer);
                buffered = 0;
            }
        }
        let (blocks, tail) = rest.as_chunks::<64>();
        for block in blocks {
            compress(&mut state, block);
        }
        if !tail.is_empty() {
            if let Some(dst) = buffer.get_mut(..tail.len()) {
                dst.copy_from_slice(tail);
            }
            buffered = tail.len();
        }
    }

    // Pad with 0x80, zero bytes to 56 mod 64, then the 64-bit big-endian bit length.
    if let Some(slot) = buffer.get_mut(buffered) {
        *slot = 0x80;
    }
    buffered += 1;
    if buffered > 56 {
        if let Some(zeros) = buffer.get_mut(buffered..) {
            zeros.fill(0);
        }
        compress(&mut state, &buffer);
        buffered = 0;
    }
    if let Some(zeros) = buffer.get_mut(buffered..56) {
        zeros.fill(0);
    }
    let bit_len = total_bytes.wrapping_mul(8);
    if let Some(len_slot) = buffer.get_mut(56..64) {
        len_slot.copy_from_slice(&bit_len.to_be_bytes());
    }
    compress(&mut state, &buffer);

    let mut out = [0_u8; 32];
    let (words, _) = out.as_chunks_mut::<4>();
    for (chunk, word) in words.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// Runs one SHA-256 compression round over a 64-byte block.
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0_u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (slot, word) in schedule.iter_mut().zip(words) {
        *slot = u32::from_be_bytes(*word);
    }
    for idx in 16..64 {
        let w15 = schedule.get(idx - 15).copied().unwrap_or(0);
        let w2 = schedule.get(idx - 2).copied().unwrap_or(0);
        let w16 = schedule.get(idx - 16).copied().unwrap_or(0);
        let w7 = schedule.get(idx - 7).copied().unwrap_or(0);
        let sig0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let sig1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        if let Some(slot) = schedule.get_mut(idx) {
            *slot = w16.wrapping_add(sig0).wrapping_add(w7).wrapping_add(sig1);
        }
    }

    let [mut va, mut vb, mut vc, mut vd, mut ve, mut vf, mut vg, mut vh] = *state;
    for (rc, word) in K.iter().zip(schedule) {
        let sum1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
        let choice = (ve & vf) ^ ((!ve) & vg);
        let temp1 = vh
            .wrapping_add(sum1)
            .wrapping_add(choice)
            .wrapping_add(*rc)
            .wrapping_add(word);
        let sum0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
        let majority = (va & vb) ^ (va & vc) ^ (vb & vc);
        let temp2 = sum0.wrapping_add(majority);

        vh = vg;
        vg = vf;
        vf = ve;
        ve = vd.wrapping_add(temp1);
        vd = vc;
        vc = vb;
        vb = va;
        va = temp1.wrapping_add(temp2);
    }

    for (dst, add) in state.iter_mut().zip([va, vb, vc, vd, ve, vf, vg, vh]) {
        *dst = dst.wrapping_add(add);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: [u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for byte in bytes {
            use std::fmt::Write as _;
            let _infallible = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn fips_180_4_test_vectors() {
        assert_eq!(
            hex(digest(&[b""])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(digest(&[b"abc"])),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(digest(&[
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ])),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Chunked input across block boundaries must match contiguous input.
        assert_eq!(
            digest(&[
                b"abcdbcdecdef",
                b"defgefghfghighij",
                b"hijkijkljklmklmnlmnomnopnopq"
            ]),
            digest(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"])
        );
        // 56-byte message forces the two-block padding path.
        let fifty_six = [b'a'; 56];
        assert_eq!(
            hex(digest(&[&fifty_six])),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
    }
}
