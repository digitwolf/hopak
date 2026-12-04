//! The path manager's random numbers: the ids of offers and probes, drawn from the [`Seed`] it was made
//! with (DESIGN.md sections 12.2 and 14).
//!
//! The ids name rounds and probes and guard nothing: an id a peer could guess lets it answer a probe it
//! received anyway, inside a session WireGuard authenticated. `SplitMix64` is enough for that, and it makes
//! the same seed give the same ids on every platform and in the simulator.

use crate::time::Seed;

/// A `SplitMix64` generator seeded from a [`Seed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rng(u64);

impl Rng {
    /// The generator of `seed`: its 32 bytes folded into one state.
    pub(super) fn new(seed: &Seed) -> Self {
        let state = seed
            .as_bytes()
            .as_chunks::<8>()
            .0
            .iter()
            .fold(0_u64, |state, chunk| mix(state ^ u64::from_be_bytes(*chunk)));
        Self(state)
    }

    /// The next 64 random bits.
    pub(super) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix(self.0)
    }

    /// The next id: never 0, which the wire uses for "no round".
    pub(super) fn id(&mut self) -> u64 {
        self.next_u64().max(1)
    }
}

/// The output function of `SplitMix64`.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_seed_gives_one_sequence_and_another_seed_another() {
        let draw = |byte: u8| {
            let mut rng = Rng::new(&Seed::from_bytes([byte; Seed::LEN]));
            [rng.id(), rng.id(), rng.id()]
        };
        assert_eq!(draw(1), draw(1));
        assert_ne!(draw(1), draw(2));
        assert!(draw(1).iter().all(|id| *id != 0));
    }
}
