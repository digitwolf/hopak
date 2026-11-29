//! Monotonic time and seeds: the two inputs that stand where other code reads a clock or draws randomness
//! (DESIGN.md section 12.2).
//!
//! Nothing in this crate reads a clock. The driver reads one and passes the value in, so the agent, the
//! engine and the simulator run the same state machines, and every rule about time is tested with chosen
//! times. Wall-clock time is `WallTime` of `wgmesh-proto`; it is compared with signed dates and nothing
//! else. The two are different types, so one cannot be compared with the other.

use std::fmt;
use std::time::Duration;

/// Monotonic time as the driver measures it: what has passed since an origin of the driver's choosing,
/// such as the boot of the machine.
///
/// It orders events and measures intervals: timers, back-off, the age of a probe. The clock behind it
/// counts sleep (`CLOCK_BOOTTIME` on Linux, `mach_continuous_time` on iOS), so a jump shows a wake
/// (DESIGN.md section 6.8). It is the project's own type and not `std::time::Instant`, which cannot be made
/// from a number: the simulator invents its time.
///
/// # Example
///
/// ```
/// use std::time::Duration;
///
/// use wgmesh_core::Mono;
///
/// let now = Mono::from_millis(1_500);
/// let deadline = now.saturating_add(Duration::from_millis(300));
/// assert_eq!(deadline.since(now), Duration::from_millis(300));
/// // A deadline that has passed is no time to wait at all.
/// assert_eq!(now.since(deadline), Duration::ZERO);
/// assert_eq!(now.checked_since(deadline), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Mono(Duration);

impl Mono {
    /// The origin of the clock.
    pub const ZERO: Self = Self(Duration::ZERO);

    /// The time `elapsed` after the origin.
    #[inline]
    pub const fn from_origin(elapsed: Duration) -> Self {
        Self(elapsed)
    }

    /// The time `millis` milliseconds after the origin.
    #[inline]
    pub const fn from_millis(millis: u64) -> Self {
        Self(Duration::from_millis(millis))
    }

    /// What has passed since the origin.
    #[inline]
    pub const fn since_origin(self) -> Duration {
        self.0
    }

    /// The time `later` after this one, or `None` past the last time the type can hold.
    #[inline]
    pub fn checked_add(self, later: Duration) -> Option<Self> {
        self.0.checked_add(later).map(Self)
    }

    /// The time `later` after this one, or the last time the type can hold: a deadline that never comes.
    #[inline]
    #[must_use]
    pub fn saturating_add(self, later: Duration) -> Self {
        Self(self.0.saturating_add(later))
    }

    /// What has passed from `earlier` to this time, and nothing if `earlier` is in fact later: the time
    /// still to wait for a deadline, or the age of an event.
    #[inline]
    pub fn since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    /// What has passed from `earlier` to this time, or `None` if `earlier` is in fact later.
    #[inline]
    pub fn checked_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }
}

impl fmt::Display for Mono {
    /// Writes the seconds since the origin with their milliseconds, for example `12.345s`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:03}s", self.0.as_secs(), self.0.subsec_millis())
    }
}

/// The 32 random bytes a state machine is given when it is made, from which it draws everything it needs
/// at random: the ids of offers and probes, the jitter of its timers.
///
/// The driver draws the bytes once from the operating system; the simulator derives them from the seed of
/// its run, so that the same seed gives the same run (DESIGN.md section 14). A seed makes a run repeatable
/// and guards nothing: no key is ever derived from one, which is why it can be compared and printed. Keys
/// come from the driver's random source as bytes for the secret types of `wgmesh-trust`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Seed([u8; Self::LEN]);

impl Seed {
    /// The length in bytes.
    pub const LEN: usize = 32;

    /// Wraps bytes that the driver drew at random.
    #[inline]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The bytes, for the generator that is seeded with them.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for Seed {
    /// Writes the bytes as upper-case hex, the form in which a failing simulator run names its seed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Seed({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_time_is_ordered_by_what_has_passed_since_the_origin() {
        let (early, late) = (Mono::from_millis(999), Mono::from_origin(Duration::from_secs(1)));
        assert!(Mono::ZERO < early && early < late, "{early} {late}");
        assert_eq!(Mono::default(), Mono::ZERO);
        assert_eq!(late.since_origin(), Duration::from_secs(1));
    }

    #[test]
    fn an_interval_is_never_negative() {
        let (early, late) = (Mono::from_millis(2), Mono::from_millis(5));
        assert_eq!(late.since(early), Duration::from_millis(3));
        assert_eq!(early.since(late), Duration::ZERO);
        assert_eq!(late.checked_since(early), Some(Duration::from_millis(3)));
        assert_eq!(early.checked_since(late), None);
        assert_eq!(early.checked_since(early), Some(Duration::ZERO));
    }

    #[test]
    fn adding_past_the_last_time_is_refused_or_saturates() {
        let last = Mono::from_origin(Duration::MAX);
        assert_eq!(last.checked_add(Duration::from_nanos(1)), None);
        assert_eq!(last.saturating_add(Duration::from_secs(1)), last);
        assert_eq!(
            Mono::from_millis(1).checked_add(Duration::from_millis(2)),
            Some(Mono::from_millis(3))
        );
    }

    #[test]
    fn monotonic_time_prints_seconds_and_milliseconds() {
        assert_eq!(Mono::from_millis(12_345).to_string(), "12.345s");
        assert_eq!(Mono::ZERO.to_string(), "0.000s");
        assert_eq!(
            Mono::from_origin(Duration::from_micros(1_999)).to_string(),
            "0.001s"
        );
    }

    #[test]
    fn a_seed_keeps_its_bytes_and_prints_them_as_hex() {
        let mut bytes = [0; Seed::LEN];
        bytes[0] = 0xAB;
        bytes[31] = 0x01;
        let seed = Seed::from_bytes(bytes);
        assert_eq!(seed.as_bytes(), &bytes);
        assert_eq!(seed, seed.clone());
        assert_ne!(seed, Seed::from_bytes([0; Seed::LEN]));
        let text = seed.to_string();
        assert_eq!(text.len(), 64);
        assert!(text.starts_with("AB00") && text.ends_with("0001"), "{text}");
        assert_eq!(format!("{seed:?}"), format!("Seed({text})"));
    }
}
