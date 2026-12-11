//! Outer QUIC congestion control for L3 tunnel datagrams (`Unconstrained` vs. `Bbr`).

use std::any::Any;
use std::sync::Arc;
use std::time::Instant;

use quinn::congestion::{Controller, ControllerFactory};

/// Minimum window allowed by [`UnconstrainedTunnelConfig::with_window`] (`64 KiB`), comfortably
/// covering one full CNSA 2.0 `ML-KEM-1024 + ML-DSA-87` handshake flight (~45 KiB) while satisfying
/// `quinn-proto`'s non-zero pacer invariant (`pacing.rs`).
const MIN_TUNNEL_WINDOW_BYTES: u64 = 64 * 1024;

/// Maximum window allowed by [`UnconstrainedTunnelConfig::with_window`] (`64 MiB`), well below
/// `u32::MAX` so `quinn-proto`'s token-bucket pacer stays enabled and `PacketSpace::sent_packets`
/// memory stays bounded during a silent blackhole.
const MAX_TUNNEL_WINDOW_BYTES: u64 = 64 * 1024 * 1024;

/// Default unacknowledged in-flight ceiling for [`UnconstrainedTunnelConfig`] on desktop and server
/// targets (`16 MiB`): sustains >1.28 Gbps at 100 ms RTT (>2.56 Gbps at 50 ms RTT) without
/// loss-triggered cwnd halving, keeps `quinn-proto`'s pacer active for ~45 KiB PQC handshake and
/// GSO bursts, and caps `PacketSpace::sent_packets` to ~12k entries (~1.5 MiB) per blackholed peer.
#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "android")))]
const DEFAULT_TUNNEL_WINDOW_BYTES: u64 = 16 * 1024 * 1024;

/// Default unacknowledged in-flight ceiling for [`UnconstrainedTunnelConfig`] on mobile/Apple
/// targets (`4 MiB`): sustains >320 Mbps at 100 ms RTT (>640 Mbps at 50 ms RTT) while capping
/// `PacketSpace::sent_packets` to ~3k entries (~370 KiB) per blackholed peer to respect iOS's
/// 50 MiB `NEPacketTunnelProvider` memory budget (`DESIGN.md` section 11.2).
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "android"))]
const DEFAULT_TUNNEL_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

/// Factory building bounded-window, non-backing-off tunnel congestion controllers for
/// `quinn::TransportConfig`.
///
/// Inner TCP/QUIC flows react to packet drops end-to-end without outer cwnd halving (matching
/// WireGuard L3 tunnel semantics), while the finite window ceiling prevents unbounded
/// `PacketSpace::sent_packets` growth on silently blackholed peers and keeps `quinn-proto`'s
/// token-bucket pacer active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnconstrainedTunnelConfig {
    window_bytes: u64,
}

impl UnconstrainedTunnelConfig {
    /// Platform-default ceiling on unacknowledged in-flight bytes (`16 MiB` on Linux/servers,
    /// `4 MiB` on Apple/Android).
    pub const DEFAULT_WINDOW_BYTES: u64 = DEFAULT_TUNNEL_WINDOW_BYTES;

    /// Builds a factory with [`Self::DEFAULT_WINDOW_BYTES`].
    pub const fn new() -> Self {
        Self {
            window_bytes: Self::DEFAULT_WINDOW_BYTES,
        }
    }

    /// Builds a factory with a custom in-flight window ceiling clamped to `64 KiB..=64 MiB`.
    pub const fn with_window(window_bytes: u64) -> Self {
        let clamped = if window_bytes < MIN_TUNNEL_WINDOW_BYTES {
            MIN_TUNNEL_WINDOW_BYTES
        } else if window_bytes > MAX_TUNNEL_WINDOW_BYTES {
            MAX_TUNNEL_WINDOW_BYTES
        } else {
            window_bytes
        };
        Self {
            window_bytes: clamped,
        }
    }

    /// Returns the configured in-flight byte ceiling.
    pub const fn window_bytes(self) -> u64 {
        self.window_bytes
    }
}

impl Default for UnconstrainedTunnelConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ControllerFactory for UnconstrainedTunnelConfig {
    fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(UnconstrainedTunnelController {
            window_bytes: self.window_bytes,
        })
    }
}

/// Congestion controller with a fixed bounded window for L3 IP-over-QUIC datagram tunneling.
#[derive(Debug, Clone, Copy)]
struct UnconstrainedTunnelController {
    window_bytes: u64,
}

impl Controller for UnconstrainedTunnelController {
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        // Inner TCP/QUIC transports react to packet drops end-to-end; halving the outer tunnel window
        // here causes double backoff and cross-flow head-of-line stalls.
    }

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        self.window_bytes
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(*self)
    }

    fn initial_window(&self) -> u64 {
        self.window_bytes
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_window_is_bounded_below_u32_max_and_ignores_loss_halving() {
        let cfg = UnconstrainedTunnelConfig::default();
        assert_eq!(
            cfg.window_bytes(),
            UnconstrainedTunnelConfig::DEFAULT_WINDOW_BYTES
        );
        assert!(cfg.window_bytes() >= MIN_TUNNEL_WINDOW_BYTES);
        assert!(cfg.window_bytes() <= MAX_TUNNEL_WINDOW_BYTES);
        let _ = u32::try_from(cfg.window_bytes())
            .expect("default tunnel window fits in u32 so quinn-proto pacer stays enabled");

        let now = Instant::now();
        let mut ctrl = Arc::new(cfg).build(now, 1408);
        assert_eq!(ctrl.initial_window(), cfg.window_bytes());
        assert_eq!(ctrl.window(), cfg.window_bytes());

        // Packet loss and persistent congestion must not halve the tunnel window.
        ctrl.on_congestion_event(now, now, true, 128 * 1024);
        assert_eq!(ctrl.window(), cfg.window_bytes());
    }

    #[test]
    fn with_window_clamps_extremes_to_safe_bounds() {
        assert_eq!(
            UnconstrainedTunnelConfig::with_window(0).window_bytes(),
            MIN_TUNNEL_WINDOW_BYTES
        );
        assert_eq!(
            UnconstrainedTunnelConfig::with_window(1024).window_bytes(),
            MIN_TUNNEL_WINDOW_BYTES
        );
        assert_eq!(
            UnconstrainedTunnelConfig::with_window(1_u64 << 32).window_bytes(),
            MAX_TUNNEL_WINDOW_BYTES
        );
        assert_eq!(
            UnconstrainedTunnelConfig::with_window(2 * 1024 * 1024).window_bytes(),
            2 * 1024 * 1024
        );
    }
}
