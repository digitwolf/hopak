//! Outer QUIC congestion control for L3 tunnel datagrams (`Unconstrained` vs. `Bbr`).

use std::any::Any;
use std::sync::Arc;
use std::time::Instant;

use quinn::congestion::{Controller, ControllerFactory};

/// Window above `u32::MAX` (`4 GiB + 1`) for `UnconstrainedTunnelController`, which disables
/// `quinn-proto`'s token-bucket pacer (`pacing.rs`) and prevents cwnd halving alongside inner TCP
/// congestion controllers, matching WireGuard's unpaced L3 tunnel behavior.
const UNCONSTRAINED_WINDOW_BYTES: u64 = 1_u64 << 32;

/// Factory building unconstrained tunnel congestion controllers for `quinn::TransportConfig`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconstrainedTunnelConfig;

impl ControllerFactory for UnconstrainedTunnelConfig {
    fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(UnconstrainedTunnelController)
    }
}

/// Congestion controller with a constant window for L3 IP-over-QUIC datagram tunneling.
#[derive(Debug, Clone, Copy)]
struct UnconstrainedTunnelController;

impl Controller for UnconstrainedTunnelController {
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        // Inner TCP/QUIC transports react to packet drops end-to-end; halving the outer tunnel window
        // here causes double backoff and artificial latency spikes.
    }

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        UNCONSTRAINED_WINDOW_BYTES
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(*self)
    }

    fn initial_window(&self) -> u64 {
        UNCONSTRAINED_WINDOW_BYTES
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
