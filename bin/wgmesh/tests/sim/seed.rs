//! The seed of a run and the random sources it gives: one stream per consumer, so that what one host draws
//! does not move what another draws, and one per incarnation of a host, so that a restarted agent or
//! coordinator does not draw its earlier nonces again (DESIGN.md sections 12.2 and 14).
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicU64, Ordering};

use wgmesh::runner::Random;
use wgmesh_coord::control::Nonces;
use wgmesh_trust::HelloNonce;

/// Who draws from a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Drawer {
    /// The hub's agent.
    Hub,
    /// The newcomer's agent.
    Box2,
    /// The owner's command line on the hub.
    Cli,
    /// The coordinator's server nonces.
    Coordinator,
    /// Whoever else redeems the newcomer's token.
    Rival,
    /// The keys of a forger.
    Forger,
    /// The newcomer's WireGuard device: the jitter of its handshake retransmissions. The device outlives the
    /// agent, so one stream serves every incarnation of it.
    Wg,
}

impl Drawer {
    const fn number(self) -> u64 {
        match self {
            Self::Hub => 1,
            Self::Box2 => 2,
            Self::Cli => 3,
            Self::Coordinator => 4,
            Self::Rival => 5,
            Self::Forger => 6,
            Self::Wg => 7,
        }
    }
}

/// The bytes of one stream: `SplitMix64` over a counter, from a state of the seed, the drawer and the
/// incarnation.
#[derive(Debug)]
struct Stream {
    base: u64,
    drawn: AtomicU64,
}

impl Stream {
    fn new(seed: u64, drawer: Drawer, incarnation: u32) -> Self {
        let base = splitmix64(seed ^ splitmix64(drawer.number() << 32 | u64::from(incarnation)));
        Self {
            base,
            drawn: AtomicU64::new(0),
        }
    }

    fn fill(&self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            let word = self.drawn.fetch_add(1, Ordering::Relaxed);
            let value = splitmix64(self.base.wrapping_add(word.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
            let value = value.to_be_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
    }
}

/// The random source of `drawer` in its `incarnation`, from `seed`.
pub(crate) fn random(seed: u64, drawer: Drawer, incarnation: u32) -> Random {
    let stream = Stream::new(seed, drawer, incarnation);
    Random::from_fn(move |bytes| stream.fill(bytes))
}

/// 32 bytes of `drawer`'s stream in its first incarnation: a key's bytes.
pub(crate) fn bytes32(seed: u64, drawer: Drawer, which: u32) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    Stream::new(seed, drawer, which).fill(&mut bytes);
    bytes
}

/// The coordinator's server nonces in its `incarnation`: a fresh one for every session.
pub(crate) fn nonces(seed: u64, incarnation: u32) -> Nonces {
    let stream = Stream::new(seed, Drawer::Coordinator, incarnation);
    Nonces::from_fn(move || {
        let mut bytes = [0_u8; HelloNonce::LEN];
        stream.fill(&mut bytes);
        HelloNonce::from_bytes(bytes)
    })
}

/// One step of `SplitMix64`.
fn splitmix64(state: u64) -> u64 {
    let mut z = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
