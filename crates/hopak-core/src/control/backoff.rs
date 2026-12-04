//! The pause before a control or sync stream is opened again (DESIGN.md section 4.2): from 1 to 60 s, with
//! jitter, so that the nodes of a mesh whose hub restarted do not all knock at once.
//!
//! The pause after the `n`-th failure in a row (`n` from 0) lies in `[c / 2, c)`, where `c` is `2^(n + 1)`
//! seconds and at most 60 s: 1 to 2 s, then 2 to 4 s, 4 to 8 s, 8 to 16 s, 16 to 32 s, and from the sixth
//! failure on 30 to 60 s. Where in that range it lies is the jitter, a random number the driver draws; the
//! core draws none (DESIGN.md section 12.2). Half the range is jitter, so a herd spreads over at least half a
//! pause, and no pause is shorter than 1 s or as long as 60 s.

use std::time::Duration;

/// The shortest pause, after the first failure: the lower end of its range.
pub const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// The ceiling of every pause. No pause reaches it.
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// A random number from the driver that places a pause in its range: 0 gives the lower end, and the
/// largest value the upper end, short of it by less than a millisecond.
///
/// The driver draws it from the operating system's random source for each pause; the simulator derives it
/// from the seed of its run. It is a type of its own so that it cannot be swapped with a count of failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Jitter(u32);

impl Jitter {
    /// Wraps 32 random bits.
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// The bits.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// The pause after `failures` failures in a row, counting from 0, placed in its range by `jitter`.
///
/// # Example
///
/// ```
/// use std::time::Duration;
///
/// use hopak_core::control::{Jitter, backoff_delay};
///
/// assert_eq!(backoff_delay(0, Jitter::from_bits(0)), Duration::from_secs(1));
/// assert_eq!(backoff_delay(3, Jitter::from_bits(0)), Duration::from_secs(8));
/// assert_eq!(backoff_delay(3, Jitter::from_bits(u32::MAX / 2 + 1)), Duration::from_secs(12));
/// assert_eq!(backoff_delay(40, Jitter::from_bits(0)), Duration::from_secs(30));
/// assert!(backoff_delay(40, Jitter::from_bits(u32::MAX)) < Duration::from_secs(60));
/// ```
pub fn backoff_delay(failures: u32, jitter: Jitter) -> Duration {
    let max_ms = u64::try_from(MAX_BACKOFF.as_millis()).unwrap_or(u64::MAX);
    let min_ms = u64::try_from(MIN_BACKOFF.as_millis()).unwrap_or(u64::MAX);
    // 2^(n + 1) seconds; from n = 5 on the ceiling is the one that applies, and the shift stays small.
    let ceiling_ms = 1_u64
        .checked_shl(failures.saturating_add(1).min(16))
        .map(|secs| secs.saturating_mul(min_ms))
        .unwrap_or(max_ms)
        .min(max_ms);
    let half = ceiling_ms / 2;
    // The jitter as a fraction of 2^32, times half the ceiling: below `half`, so the pause stays below the
    // ceiling.
    let spread = u64::from(jitter.bits()).saturating_mul(half) >> 32;
    Duration::from_millis(half.saturating_add(spread))
}

/// The failures of one stream in a row, and the pause before the next attempt (DESIGN.md section 4.2).
///
/// It outlives the [`ControlClient`](crate::control::ControlClient) of each attempt. The driver calls
/// [`Self::next`] when a session ends or a connection fails, waits that long, connects again, and calls
/// [`Self::reset`] when a session reaches
/// [`ControlOut::Established`](crate::control::ControlOut::Established): a connection that the server
/// refuses after accepting it, or a handshake that times out, counts as a failure.
///
/// # Example
///
/// ```
/// use std::time::Duration;
///
/// use hopak_core::control::{Backoff, Jitter};
///
/// let mut backoff = Backoff::new();
/// let low = Jitter::from_bits(0);
/// assert_eq!(backoff.next(low, None), Duration::from_secs(1));
/// assert_eq!(backoff.next(low, None), Duration::from_secs(2));
/// // A server that asked for 20 s gets them, and one that asked for an hour gets the ceiling.
/// assert_eq!(backoff.next(low, Some(Duration::from_secs(20))), Duration::from_secs(20));
/// assert_eq!(backoff.next(low, Some(Duration::from_secs(3600))), Duration::from_secs(60));
/// backoff.reset();
/// assert_eq!(backoff.next(low, None), Duration::from_secs(1));
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backoff {
    failures: u32,
}

impl Backoff {
    /// No failure yet.
    pub const fn new() -> Self {
        Self { failures: 0 }
    }

    /// The failures counted since the last [`Self::reset`].
    #[inline]
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    /// Counts one more failure and gives the pause before the next attempt.
    ///
    /// `retry_after` is what a server's `Notice` asked for, if it did. The pause is then at least that
    /// long, and never longer than [`MAX_BACKOFF`]: the server chooses the number, and a large one must not
    /// keep a node away from its coordinator.
    pub fn next(&mut self, jitter: Jitter, retry_after: Option<Duration>) -> Duration {
        let delay = backoff_delay(self.failures, jitter);
        self.failures = self.failures.saturating_add(1);
        retry_after
            .map(|asked| delay.max(asked.min(MAX_BACKOFF)))
            .unwrap_or(delay)
    }

    /// Forgets the failures: a session was established.
    pub fn reset(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ranges_double_from_one_second_up_to_the_ceiling() {
        let low = Jitter::from_bits(0);
        let lows: Vec<u64> = (0..8).map(|n| backoff_delay(n, low).as_secs()).collect();
        assert_eq!(lows, [1, 2, 4, 8, 16, 30, 30, 30]);
        let high = Jitter::from_bits(u32::MAX);
        let highs: Vec<u128> = (0..8).map(|n| backoff_delay(n, high).as_millis()).collect();
        assert_eq!(
            highs,
            [1_999, 3_999, 7_999, 15_999, 31_999, 59_999, 59_999, 59_999]
        );
        assert_eq!(backoff_delay(u32::MAX, high).as_millis(), 59_999);
    }

    #[test]
    fn a_hint_of_zero_or_below_the_pause_changes_nothing() {
        let mut backoff = Backoff::new();
        assert_eq!(
            backoff.next(Jitter::from_bits(0), Some(Duration::ZERO)),
            MIN_BACKOFF
        );
        assert_eq!(backoff.failures(), 1);
    }
}
