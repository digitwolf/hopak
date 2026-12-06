//! Spike S4: one C function that runs an AEAD test vector through `ring`.
//!
//! The vector is RFC 8439 section 2.8.2 (ChaCha20-Poly1305, the AEAD WireGuard uses).
//! `hpk_probe_aead` seals the plaintext, compares ciphertext and tag with the RFC, opens it
//! again and compares the plaintext. It returns 0 on success and a distinct positive code
//! for the step that failed, so the extension's log says which step broke.
//!
//! `hpk_probe_runtime_start` starts the runtime the engine will use (DESIGN.md section 11.2: one
//! tokio multi-thread runtime with two workers) with one idle timer task and keeps it for the
//! life of the process, so the extension can log its idle `phys_footprint` (S4's second question).

use std::sync::OnceLock;
use std::time::Duration;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

const KEY: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90,
    0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
const NONCE: [u8; 12] = [
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];
const AAD: [u8; 12] = [
    0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
];
const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const CIPHERTEXT: [u8; 114] = [
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2, 0xa4,
    0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe,
    0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde,
    0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f,
    0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa,
    0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b,
    0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
];
const TAG: [u8; 16] = [
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
];

/// Outcome of the probe, as the C function reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ProbeResult {
    /// Seal and open both matched the RFC.
    Ok = 0,
    /// `ring` rejected the key.
    Key = 1,
    /// Sealing failed.
    Seal = 2,
    /// The ciphertext differs from the RFC.
    Ciphertext = 3,
    /// The tag differs from the RFC.
    Tag = 4,
    /// Opening failed or returned a different plaintext.
    Open = 5,
    /// A defensive FFI boundary caught an unexpected Rust panic instead of unwinding across C ABI.
    InternalPanic = -1,
}

/// Runs the RFC 8439 vector through `ring`'s ChaCha20-Poly1305.
pub fn run_aead_vector() -> ProbeResult {
    let Ok(unbound) = UnboundKey::new(&CHACHA20_POLY1305, &KEY) else {
        return ProbeResult::Key;
    };
    let key = LessSafeKey::new(unbound);

    let mut buf = PLAINTEXT.to_vec();
    let Ok(tag) =
        key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(NONCE), Aad::from(AAD), &mut buf)
    else {
        return ProbeResult::Seal;
    };
    if buf != CIPHERTEXT {
        return ProbeResult::Ciphertext;
    }
    if tag.as_ref() != TAG {
        return ProbeResult::Tag;
    }

    buf.extend_from_slice(tag.as_ref());
    match key.open_in_place(Nonce::assume_unique_for_key(NONCE), Aad::from(AAD), &mut buf) {
        Ok(plain) if plain == PLAINTEXT => ProbeResult::Ok,
        _ => ProbeResult::Open,
    }
}

/// C entry point: 0 when the vector passes, otherwise the [`ProbeResult`] code of the failed step.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_probe_aead() -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_aead_vector() as i32))
        .unwrap_or(ProbeResult::InternalPanic as i32)
}

/// The runtime started by [`hpk_probe_runtime_start`]; it lives until the process exits.
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// C entry point: starts a tokio multi-thread runtime with two worker threads and one idle task
/// that wakes every 10 s. Returns 0 when the runtime runs (also on a second call), 1 when tokio
/// could not build it, or -1 if an unexpected panic is caught.
#[unsafe(no_mangle)]
pub extern "C" fn hpk_probe_runtime_start() -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if RUNTIME.get().is_some() {
            return 0;
        }
        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("hpk-probe")
            .enable_time()
            .build()
        else {
            return 1;
        };
        runtime.spawn(async {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        // A concurrent first call may win the race; the losing runtime is dropped here, outside any runtime.
        let _ = RUNTIME.set(runtime);
        0
    }))
    .unwrap_or(ProbeResult::InternalPanic as i32)
}

#[cfg(test)]
mod tests {
    use super::{ProbeResult, hpk_probe_aead, hpk_probe_runtime_start, run_aead_vector};

    #[test]
    fn runtime_starts_once_and_again() {
        assert_eq!(hpk_probe_runtime_start(), 0);
        assert_eq!(hpk_probe_runtime_start(), 0);
    }

    #[test]
    fn rfc8439_vector_passes() {
        assert_eq!(run_aead_vector(), ProbeResult::Ok);
        assert_eq!(hpk_probe_aead(), 0);
    }
}
