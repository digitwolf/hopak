//! The age of a peer's last handshake, from the wall-clock stamp the kernel reports (DESIGN.md section 5.2,
//! "Handshake time").

use std::time::Duration;

use netlink_packet_wireguard::WireguardTimeSpec;

/// The earliest stamp taken for real: 2020-01-01T00:00:00Z, in seconds since the epoch.
///
/// A machine without a battery-backed clock starts near 1970 and steps forward once NTP answers. A handshake
/// stamped before that step would show an age of decades, so a stamp before this date is not believed.
pub(crate) const EARLIEST_STAMP_S: i64 = 1_577_836_800;

/// Nanoseconds in a second, the bound of a well-formed `tv_nsec`.
const NANOS_PER_SEC: i64 = 1_000_000_000;

/// How long ago the handshake stamped `stamp` completed, read at `wall_now` (the time since the epoch).
///
/// `None` when no handshake has completed (the kernel reports a zero stamp), and when the age cannot be
/// believed: a malformed stamp, one before [`EARLIEST_STAMP_S`], or one after `wall_now`, which a wall clock
/// that stepped back since the handshake gives. The stamp and the reading come from the same clock, so an
/// age is never negative while that clock runs steadily.
pub(crate) fn handshake_age(stamp: WireguardTimeSpec, wall_now: Duration) -> Option<Duration> {
    if stamp.seconds == 0 && stamp.nano_seconds == 0 {
        return None;
    }
    if stamp.seconds < EARLIEST_STAMP_S || !(0..NANOS_PER_SEC).contains(&stamp.nano_seconds) {
        return None;
    }
    let seconds = u64::try_from(stamp.seconds).ok()?;
    let nanos = u32::try_from(stamp.nano_seconds).ok()?;
    wall_now.checked_sub(Duration::new(seconds, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(seconds: i64, nano_seconds: i64) -> WireguardTimeSpec {
        WireguardTimeSpec {
            seconds,
            nano_seconds,
        }
    }

    const NOW: Duration = Duration::new(1_800_000_000, 500_000_000);

    #[test]
    fn a_zero_stamp_means_no_handshake() {
        assert_eq!(handshake_age(stamp(0, 0), NOW), None);
    }

    #[test]
    fn an_age_is_the_time_since_the_stamp() {
        assert_eq!(
            handshake_age(stamp(1_800_000_000, 0), NOW),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            handshake_age(stamp(1_799_999_820, 500_000_000), NOW),
            Some(Duration::from_secs(180))
        );
        assert_eq!(
            handshake_age(stamp(1_800_000_000, 500_000_000), NOW),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn a_stamp_after_the_reading_is_unknown() {
        assert_eq!(handshake_age(stamp(1_800_000_000, 500_000_001), NOW), None);
        assert_eq!(handshake_age(stamp(1_800_000_001, 0), NOW), None);
    }

    #[test]
    fn a_stamp_before_the_clock_was_set_is_unknown() {
        assert_eq!(handshake_age(stamp(EARLIEST_STAMP_S - 1, 999_999_999), NOW), None);
        assert_eq!(handshake_age(stamp(120, 0), NOW), None);
        assert!(handshake_age(stamp(EARLIEST_STAMP_S, 0), NOW).is_some());
    }

    #[test]
    fn a_malformed_stamp_is_unknown() {
        assert_eq!(handshake_age(stamp(1_800_000_000, NANOS_PER_SEC), NOW), None);
        assert_eq!(handshake_age(stamp(1_800_000_000, -1), NOW), None);
        assert_eq!(handshake_age(stamp(-1_800_000_000, 0), NOW), None);
    }
}
