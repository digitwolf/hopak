//! Per-peer physical path, virtual slot, and stealth authentication table for [`super::PeerMuxSocket`].

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hopak_core::IpNet;
use hopak_core::defense::RejectReason;
use hopak_proto::WgPublicKey;
use hopak_trust::WgSecretKey;
use quinn::{Connection, ConnectionStats};
use tokio::sync::mpsc;

use crate::defense::validate_quic_header;
use crate::mux::stealth::{PeerStealthCipher, PeerStealthKeys, ReplayWindow, WIRE_HEADER_LEN};
use crate::mux::tcp::{
    TcpFallbackCounters, fallback_target_addr, is_unspecified_or_multicast, upgrade_auth_payload,
};
use crate::settings::{PeerCarrier, TcpFallbackMode, TcpFallbackSettings};

/// Bounded ring of recently removed `(slot, last_physical_addr)` pairs so an in-flight `Incoming`
/// ignored right after `PeerOp::Remove` can still attribute `RejectReason::UnknownPeer` telemetry.
const MAX_REMOVED_SLOT_HINTS: usize = 32;
/// Maximum exponential backoff exponent (`1s << 4 = 16s`, clamped to 15 s) between failed TCP dials.
const MAX_TCP_BACKOFF_EXP: u8 = 4;
/// Upper cap on reconnect backoff between failed TCP/443 fallback dial attempts.
const MAX_TCP_BACKOFF: Duration = Duration::from_secs(15);

/// Which physical carrier delivered an inbound stealth-wrapped QUIC datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundCarrier {
    /// Primary UDP socket (`sendmmsg`/`recvmmsg`).
    Udp,
    /// Fallback TLS 1.3 + HTTP/1.1 Upgrade TCP/443 session.
    Tcp,
}

/// Action returned by [`PeerMuxState::prepare_outbound`] telling [`super::PeerMuxSocket::try_send`]
/// which physical carrier to transmit on.
pub(crate) enum OutboundPlan {
    /// Transmit directly over the primary UDP socket (zero-regression fast path).
    Udp {
        dest: SocketAddr,
        cipher: Arc<PeerStealthCipher>,
        base_seq: u64,
    },
    /// Transmit over the peer's active TCP/443 fallback session, optionally dual-sending a single
    /// UDP recovery probe when `udp_probe_dest` is `Some`.
    Tcp {
        tx: mpsc::Sender<Bytes>,
        cipher: Arc<PeerStealthCipher>,
        base_seq: u64,
        udp_probe_dest: Option<SocketAddr>,
    },
}

/// Token identifying an installed TCP fallback session so stale cleanups never remove a newer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpSessionHandle {
    pub(crate) id: u64,
}

/// Work item returned by [`PeerMuxState::poll_tcp_actions`] to initiate an outbound TCP/443 fallback dial.
pub(crate) struct TcpDialPlan {
    pub(crate) peer_key: WgPublicKey,
    pub(crate) target_addr: SocketAddr,
    pub(crate) cipher: Arc<PeerStealthCipher>,
    pub(crate) upgrade_seq: u64,
}

#[derive(Debug, Clone)]
struct ActiveTcpSession {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    initiated_by_us: bool,
    last_udp_probe: Instant,
    udp_probe_pending: bool,
    /// Set on the responder when UDP recovery begins so in-flight TCP frames drain cleanly while
    /// the initiator receives our UDP reply and closes the TCP stream.
    draining_since: Option<Instant>,
}

/// Result of [`PeerMuxState::confirm_authenticated_rx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConfirmRxOutcome {
    /// Current endpoint of the peer after checking for a roam promotion.
    pub(crate) current: Option<SocketAddr>,
    /// Newly promoted roamed endpoint, set only on the transition that committed the roam.
    pub(crate) promoted: Option<SocketAddr>,
}

/// Synthetic `SocketAddr` inside `quinn` for peer slot `slot` (`[fd00:4850:4b00::slot]:1`).
pub(crate) const fn virtual_peer_addr(slot: u32) -> SocketAddr {
    let [b0, b1, b2, b3] = slot.to_be_bytes();
    let hi = u16::from_be_bytes([b0, b1]);
    let lo = u16::from_be_bytes([b2, b3]);
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0xFD00, 0x4850, 0x4B00, 0, 0, 0, hi, lo),
        1,
        0,
        0,
    ))
}

/// Extracts `slot` back from `[fd00:4850:4b00::slot]:1`.
const fn slot_from_virtual(addr: SocketAddr) -> Option<u32> {
    let SocketAddr::V6(v6) = addr else {
        return None;
    };
    if v6.port() != 1 {
        return None;
    }
    let [0xFD00, 0x4850, 0x4B00, 0, 0, 0, hi, lo] = v6.ip().segments() else {
        return None;
    };
    let [b0, b1] = hi.to_be_bytes();
    let [b2, b3] = lo.to_be_bytes();
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

/// Counts AEAD-authenticated, replay-checked QUIC frames received on a connection.
pub(crate) fn authenticated_rx_frames(stats: &ConnectionStats) -> u64 {
    let f = &stats.frame_rx;
    f.datagram
        .saturating_add(f.acks)
        .saturating_add(f.ping)
        .saturating_add(f.crypto)
        .saturating_add(u64::from(f.handshake_done))
        .saturating_add(f.new_connection_id)
        .saturating_add(f.path_challenge)
        .saturating_add(f.path_response)
}

fn initial_epoch_seq() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX >> 1).max(1))
}

/// Per-peer physical path and static-DH stealth state tracked by [`PeerMuxState`].
#[derive(Debug, Clone)]
struct MuxPeer {
    key: WgPublicKey,
    slot: u32,
    stealth: Option<PeerStealthKeys>,
    tx_seq: u64,
    replay: ReplayWindow,
    endpoint: Option<SocketAddr>,
    conn: Option<Connection>,
    /// `(src_addr, frames_at_arrival)` of the latest inbound outer UDP packet that passed per-peer
    /// static-DH MAC + anti-replay from a new address; promoted once `quinn`'s AEAD `frame_rx` advances.
    pending_roam: Option<(SocketAddr, u64)>,
    /// Lock-free fast-path indicator mirroring `pending_roam.is_some()` so steady-state datagram reads
    /// avoid acquiring the `PeerMuxState` mutex completely.
    has_pending_roam: Arc<AtomicBool>,
    /// Source address of an in-flight inbound QUIC `Initial`/`Handshake` flight that passed the
    /// static-DH tag check, allowing the responder to return `ServerHello` before mTLS completes.
    pending_handshake: Option<SocketAddr>,
    /// Allowed tunnel IP prefixes routed through this peer (used to detect nested ULA relay handles).
    allowed_ips: Vec<IpNet>,
    /// Active physical carrier (`Udp` or `Tcp`).
    carrier: PeerCarrier,
    /// Installed TCP/443 fallback session when `carrier == PeerCarrier::Tcp`.
    tcp_session: Option<ActiveTcpSession>,
    /// True while an outbound TCP/443 dial task is in flight for this peer.
    tcp_dialing: bool,
    /// Earliest instant at which the next outbound TCP/443 dial attempt is permitted.
    tcp_next_dial_at: Option<Instant>,
    /// Exponential backoff step for failed outbound TCP/443 dials.
    tcp_backoff_exp: u8,
    /// Timestamp of the first outbound UDP packet sent since the last authenticated UDP reply.
    udp_unanswered_since: Option<Instant>,
    /// Last outbound QUIC Long-Header Initial cached for instant replay when TCP/443 connects.
    cached_initial: Option<Bytes>,
}

/// Mutable routing and stealth-authentication table shared between [`super::PeerMuxSocket`] and
/// [`crate::QuinnBackend`].
#[derive(Debug)]
pub(crate) struct PeerMuxState {
    local_secret: WgSecretKey,
    next_slot: u32,
    next_tcp_session_id: u64,
    tcp_mode: TcpFallbackMode,
    counters: Arc<TcpFallbackCounters>,
    by_key: BTreeMap<WgPublicKey, MuxPeer>,
    by_slot: BTreeMap<u32, WgPublicKey>,
    /// Fast endpoint index mapping normalized active physical endpoints back to their `WgPublicKey`.
    by_addr: BTreeMap<SocketAddr, WgPublicKey>,
    /// Bounded recent `(slot, physical_addr)` hints retained briefly after `remove()` so `Incoming::ignore`
    /// can still report the physical source address in `UnknownPeer` defense telemetry.
    removed_slots: VecDeque<(u32, SocketAddr)>,
}

impl PeerMuxState {
    #[cfg(test)]
    pub(crate) fn new(local_secret: &WgSecretKey) -> Self {
        Self::with_tcp_fallback(
            local_secret,
            TcpFallbackMode::Off,
            Arc::new(TcpFallbackCounters::default()),
        )
    }

    pub(crate) fn with_tcp_fallback(
        local_secret: &WgSecretKey,
        tcp_mode: TcpFallbackMode,
        counters: Arc<TcpFallbackCounters>,
    ) -> Self {
        Self {
            local_secret: WgSecretKey::from_bytes(local_secret.expose_bytes()),
            next_slot: 1,
            next_tcp_session_id: 1,
            tcp_mode,
            counters,
            by_key: BTreeMap::new(),
            by_slot: BTreeMap::new(),
            by_addr: BTreeMap::new(),
            removed_slots: VecDeque::new(),
        }
    }

    fn set_peer_endpoint(&mut self, key: WgPublicKey, new_ep: Option<SocketAddr>) {
        let old_ep = self.by_key.get(&key).and_then(|peer| peer.endpoint);
        if let Some(old) = old_ep
            && self.by_addr.get(&old) == Some(&key)
        {
            self.by_addr.remove(&old);
        }
        if let Some(peer) = self.by_key.get_mut(&key) {
            let ip_changed = match (old_ep, new_ep) {
                (Some(a), Some(b)) => a.ip() != b.ip(),
                (Some(_), None) => true,
                _ => false,
            };
            peer.endpoint = new_ep;
            if ip_changed {
                // Close any TCP fallback session pinned to the previous physical IP so failover
                // targets the new endpoint immediately.
                peer.tcp_session = None;
                peer.carrier = PeerCarrier::Udp;
                peer.tcp_backoff_exp = 0;
                peer.tcp_next_dial_at = None;
            }
        }
        if let Some(ep) = new_ep {
            self.by_addr.insert(ep, key);
        }
    }

    /// Registers `key` if absent (applying `initial_endpoint` only on creation) and returns its slot
    /// and lock-free pending-roam flag.
    pub(crate) fn upsert(
        &mut self,
        key: WgPublicKey,
        initial_endpoint: Option<SocketAddr>,
    ) -> (u32, Arc<AtomicBool>) {
        if let Some(existing) = self.by_key.get(&key) {
            return (existing.slot, Arc::clone(&existing.has_pending_roam));
        }
        let slot = self.next_slot;
        self.next_slot = self.next_slot.saturating_add(1);
        let stealth = PeerStealthKeys::derive(&self.local_secret, key);
        let has_pending_roam = Arc::new(AtomicBool::new(false));
        self.by_slot.insert(slot, key);
        if let Some(ep) = initial_endpoint {
            self.by_addr.insert(ep, key);
        }
        self.by_key.insert(
            key,
            MuxPeer {
                key,
                slot,
                stealth,
                tx_seq: initial_epoch_seq(),
                replay: ReplayWindow::default(),
                endpoint: initial_endpoint,
                conn: None,
                pending_roam: None,
                has_pending_roam: Arc::clone(&has_pending_roam),
                pending_handshake: None,
                allowed_ips: Vec::new(),
                carrier: PeerCarrier::Udp,
                tcp_session: None,
                tcp_dialing: false,
                tcp_next_dial_at: None,
                tcp_backoff_exp: 0,
                udp_unanswered_since: None,
                cached_initial: None,
            },
        );
        (slot, has_pending_roam)
    }

    /// Updates a peer's `allowed_ips` snapshot so nested relay transport addresses routed via `hpk0`
    /// are excluded from physical TCP/443 fallback dialing.
    pub(crate) fn set_peer_allowed_ips(&mut self, key: WgPublicKey, allowed_ips: &[IpNet]) {
        if let Some(peer) = self.by_key.get_mut(&key) {
            peer.allowed_ips.clear();
            peer.allowed_ips.extend_from_slice(allowed_ips);
        }
    }

    /// Returns `true` when `ip` falls inside any configured peer's `allowed_ips` (indicating a
    /// nested relay transport address inside `hpk0` rather than a physical uplink IP).
    fn is_nested_tunnel_ip(&self, ip: IpAddr) -> bool {
        self.by_key
            .values()
            .any(|peer| peer.allowed_ips.iter().any(|net| net.contains(ip)))
    }

    /// Returns the number of peers currently routed over TCP/443 fallback.
    pub(crate) fn active_tcp_peer_count(&self) -> usize {
        self.by_key
            .values()
            .filter(|peer| peer.carrier == PeerCarrier::Tcp && peer.tcp_session.is_some())
            .count()
    }

    /// Returns the active physical carrier for `key`, if configured.
    pub(crate) fn peer_carrier(&self, key: &WgPublicKey) -> Option<PeerCarrier> {
        self.by_key.get(key).map(|peer| peer.carrier)
    }

    pub(crate) fn pending_roam_flag(&self, key: &WgPublicKey) -> Option<Arc<AtomicBool>> {
        self.by_key
            .get(key)
            .map(|peer| Arc::clone(&peer.has_pending_roam))
    }

    pub(crate) fn set_endpoint(&mut self, key: WgPublicKey, endpoint: SocketAddr) -> bool {
        if !self.by_key.contains_key(&key) {
            return false;
        }
        self.set_peer_endpoint(key, Some(endpoint));
        if let Some(peer) = self.by_key.get_mut(&key) {
            peer.pending_roam = None;
            peer.has_pending_roam.store(false, Ordering::Release);
            peer.pending_handshake = None;
        }
        true
    }

    pub(crate) fn set_endpoint_if(
        &mut self,
        key: WgPublicKey,
        expect: SocketAddr,
        endpoint: SocketAddr,
    ) -> bool {
        let matches = self
            .by_key
            .get(&key)
            .and_then(|peer| peer.endpoint)
            .is_some_and(|current| same_endpoint(current, expect));
        if matches {
            self.set_endpoint(key, endpoint);
        }
        matches
    }

    pub(crate) fn remove(&mut self, key: &WgPublicKey) {
        if let Some(removed) = self.by_key.remove(key) {
            self.by_slot.remove(&removed.slot);
            if let Some(ep) = removed.endpoint
                && self.by_addr.get(&ep) == Some(key)
            {
                self.by_addr.remove(&ep);
            }
            if let Some(last_phys) = removed.pending_handshake.or(removed.endpoint) {
                if self.removed_slots.len() >= MAX_REMOVED_SLOT_HINTS {
                    let _ = self.removed_slots.pop_front();
                }
                self.removed_slots.push_back((removed.slot, last_phys));
            }
            removed.has_pending_roam.store(false, Ordering::Release);
        }
    }

    pub(crate) fn endpoint_of(&self, key: &WgPublicKey) -> Option<SocketAddr> {
        self.by_key.get(key).and_then(|peer| peer.endpoint)
    }

    pub(crate) fn virtual_addr_of(&self, key: &WgPublicKey) -> Option<SocketAddr> {
        self.by_key.get(key).map(|peer| virtual_peer_addr(peer.slot))
    }

    pub(crate) fn is_known_virtual_addr(&self, addr: SocketAddr) -> bool {
        slot_from_virtual(addr).is_some_and(|slot| self.by_slot.contains_key(&slot))
    }

    /// Resolves a synthetic virtual peer address back to its latest physical `SocketAddr` (checking
    /// `pending_handshake`, active `endpoint`, and recently removed slot hints).
    pub(crate) fn physical_addr_for_virtual(&self, addr: SocketAddr) -> Option<SocketAddr> {
        let slot = slot_from_virtual(addr)?;
        if let Some(key) = self.by_slot.get(&slot)
            && let Some(peer) = self.by_key.get(key)
        {
            return peer.pending_handshake.or(peer.endpoint);
        }
        self.removed_slots
            .iter()
            .rev()
            .find_map(|&(removed_slot, phys)| (removed_slot == slot).then_some(phys))
    }

    pub(crate) fn clear_pending_handshake(&mut self, key: &WgPublicKey) {
        if let Some(peer) = self.by_key.get_mut(key) {
            peer.pending_handshake = None;
        }
    }

    /// Reserves `count` consecutive monotonic sequence numbers and returns the carrier plan
    /// (`Udp` fast path or `Tcp` fallback with optional dual-sent UDP recovery probe).
    pub(crate) fn prepare_outbound(
        &mut self,
        virtual_dst: SocketAddr,
        is_long_header: bool,
        count: u64,
        first_payload_for_cache: Option<&[u8]>,
    ) -> Option<OutboundPlan> {
        let slot = slot_from_virtual(virtual_dst)?;
        let peer_key = *self.by_slot.get(&slot)?;

        let tcp_mode = self.tcp_mode;
        let peer = self.by_key.get_mut(&peer_key)?;
        let stealth = peer.stealth.as_ref()?;
        let cipher = Arc::clone(&stealth.tx);
        let step = count.max(1);

        if peer.carrier == PeerCarrier::Tcp
            && let Some(session) = peer.tcp_session.as_mut()
        {
            if !session.tx.is_closed() {
                let udp_probe_dest = if session.udp_probe_pending && tcp_mode == TcpFallbackMode::Auto {
                    session.udp_probe_pending = false;
                    peer.endpoint
                } else {
                    None
                };
                let extra = u64::from(udp_probe_dest.is_some());
                let first_seq = peer.tx_seq.saturating_add(1);
                peer.tx_seq = peer.tx_seq.saturating_add(step.saturating_add(extra));
                return Some(OutboundPlan::Tcp {
                    tx: session.tx.clone(),
                    cipher,
                    base_seq: first_seq,
                    udp_probe_dest,
                });
            }
            peer.tcp_session = None;
            peer.carrier = PeerCarrier::Udp;
        }

        let dest = if is_long_header {
            peer.pending_handshake.or(peer.endpoint)?
        } else {
            peer.endpoint?
        };
        if tcp_mode.is_enabled() {
            if peer.udp_unanswered_since.is_none() {
                peer.udp_unanswered_since = Some(Instant::now());
            }
            if is_long_header
                && peer.conn.is_none()
                && let Some(payload) = first_payload_for_cache
                && payload.len() <= crate::mux::MAX_UDP_DATAGRAM
            {
                peer.cached_initial = Some(Bytes::copy_from_slice(payload));
            }
        }
        let first_seq = peer.tx_seq.saturating_add(1);
        peer.tx_seq = peer.tx_seq.saturating_add(step);
        Some(OutboundPlan::Udp {
            dest,
            cipher,
            base_seq: first_seq,
        })
    }

    /// Authenticates an inbound HTTP/1.1 Upgrade `Authorization` static-DH stealth token bound to
    /// `ws_key_raw` against all configured peers and their anti-replay windows.
    pub(crate) fn authenticate_tcp_upgrade(
        &mut self,
        ws_key_raw: &[u8; 16],
        header: &[u8; WIRE_HEADER_LEN],
    ) -> Result<WgPublicKey, RejectReason> {
        let payload = upgrade_auth_payload(ws_key_raw);
        let mut saw_replay = false;
        for (key, peer) in &mut self.by_key {
            let Some(stealth) = peer.stealth.as_ref() else {
                continue;
            };
            let Some((seq, got_tag)) = stealth.rx.unmask_seq(header) else {
                continue;
            };
            if !peer.replay.accepts(seq) {
                if stealth.rx.verify_tag(seq, &got_tag, &payload) {
                    saw_replay = true;
                }
                continue;
            }
            if !stealth.rx.verify_tag(seq, &got_tag, &payload) {
                continue;
            }
            if !peer.replay.record(seq) {
                saw_replay = true;
                continue;
            }
            return Ok(*key);
        }
        if saw_replay {
            Err(RejectReason::Replay)
        } else {
            Err(RejectReason::BadStealthTag)
        }
    }

    /// Installs an authenticated TCP/443 fallback session for `key` and switches its carrier to `Tcp`.
    pub(crate) fn install_tcp_session(
        &mut self,
        key: WgPublicKey,
        tx: mpsc::Sender<Bytes>,
        initiated_by_us: bool,
        now: Instant,
    ) -> Option<TcpSessionHandle> {
        let id = self.next_tcp_session_id;
        self.next_tcp_session_id = self.next_tcp_session_id.saturating_add(1);
        let peer = self.by_key.get_mut(&key)?;
        peer.carrier = PeerCarrier::Tcp;
        peer.tcp_session = Some(ActiveTcpSession {
            id,
            tx,
            initiated_by_us,
            last_udp_probe: now,
            udp_probe_pending: false,
            draining_since: None,
        });
        peer.tcp_dialing = false;
        peer.tcp_backoff_exp = 0;
        peer.tcp_next_dial_at = None;
        peer.udp_unanswered_since = None;
        Some(TcpSessionHandle { id })
    }

    /// Consumes a cached outbound QUIC Long-Header Initial for immediate replay over a newly
    /// connected TCP/443 fallback stream.
    pub(crate) fn take_cached_initial_for_tcp(
        &mut self,
        key: WgPublicKey,
    ) -> Option<(Arc<PeerStealthCipher>, u64, Bytes)> {
        let peer = self.by_key.get_mut(&key)?;
        if peer.conn.is_some() {
            peer.cached_initial = None;
            return None;
        }
        let payload = peer.cached_initial.take()?;
        let stealth = peer.stealth.as_ref()?;
        peer.tx_seq = peer.tx_seq.saturating_add(1);
        Some((Arc::clone(&stealth.tx), peer.tx_seq, payload))
    }

    /// Removes `session_id` on TCP stream close, leaving any newer replacement session untouched.
    pub(crate) fn remove_tcp_session(&mut self, key: WgPublicKey, session_id: u64, now: Instant) {
        let Some(peer) = self.by_key.get_mut(&key) else {
            return;
        };
        if peer
            .tcp_session
            .as_ref()
            .is_some_and(|session| session.id == session_id)
        {
            peer.tcp_session = None;
            peer.carrier = PeerCarrier::Udp;
            peer.tcp_next_dial_at = Some(now + Duration::from_secs(1));
        }
    }

    /// Records a failed outbound TCP/443 dial attempt with bounded exponential backoff.
    pub(crate) fn on_tcp_dial_failed(&mut self, key: WgPublicKey, now: Instant) {
        let Some(peer) = self.by_key.get_mut(&key) else {
            return;
        };
        peer.tcp_dialing = false;
        let secs = 1_u64
            .checked_shl(u32::from(peer.tcp_backoff_exp.min(MAX_TCP_BACKOFF_EXP)))
            .unwrap_or(15);
        let delay = Duration::from_secs(secs).min(MAX_TCP_BACKOFF);
        peer.tcp_backoff_exp = peer.tcp_backoff_exp.saturating_add(1).min(MAX_TCP_BACKOFF_EXP);
        peer.tcp_next_dial_at = Some(now + delay);
    }

    /// Evaluates failover timeouts and UDP recovery probe schedules across all configured peers.
    pub(crate) fn poll_tcp_actions(
        &mut self,
        now: Instant,
        settings: &TcpFallbackSettings,
    ) -> Vec<TcpDialPlan> {
        if !settings.mode.is_enabled() {
            return Vec::new();
        }
        let peer_keys: Vec<WgPublicKey> = self.by_key.keys().copied().collect();
        let mut plans = Vec::new();

        for key in peer_keys {
            let Some(endpoint) = self.by_key.get(&key).and_then(|p| p.endpoint) else {
                continue;
            };
            if is_unspecified_or_multicast(endpoint.ip()) || self.is_nested_tunnel_ip(endpoint.ip()) {
                continue;
            }
            let Some(peer) = self.by_key.get_mut(&key) else {
                continue;
            };

            if peer.carrier == PeerCarrier::Udp
                && let Some(session) = peer.tcp_session.as_ref()
                && session
                    .draining_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= Duration::from_secs(2))
            {
                peer.tcp_session = None;
            }

            if peer.carrier == PeerCarrier::Tcp
                && let Some(session) = peer.tcp_session.as_mut()
            {
                if settings.mode == TcpFallbackMode::Auto
                    && session.initiated_by_us
                    && now.saturating_duration_since(session.last_udp_probe) >= settings.udp_probe_interval
                {
                    session.last_udp_probe = now;
                    session.udp_probe_pending = true;
                }
                continue;
            }

            if peer.tcp_dialing {
                continue;
            }
            if peer.tcp_next_dial_at.is_some_and(|next| now < next) {
                continue;
            }

            let should_dial = match settings.mode {
                TcpFallbackMode::Off => false,
                TcpFallbackMode::Force => peer.udp_unanswered_since.is_some() || peer.conn.is_some(),
                TcpFallbackMode::Auto => peer
                    .udp_unanswered_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= settings.failover_timeout),
            };
            if !should_dial {
                continue;
            }
            let Some(stealth) = peer.stealth.as_ref() else {
                continue;
            };
            peer.tcp_dialing = true;
            peer.tx_seq = peer.tx_seq.saturating_add(1);
            plans.push(TcpDialPlan {
                peer_key: key,
                target_addr: fallback_target_addr(endpoint, settings.port),
                cipher: Arc::clone(&stealth.tx),
                upgrade_seq: peer.tx_seq,
            });
        }
        plans
    }

    /// Authenticates an inbound UDP or TCP/443 packet against authorized peers' static-DH keys,
    /// anti-replay window, and pre-`quinn` QUIC header sanity checks
    /// (`designs/udp-port-defense-firewall.md` §2.3, `designs/tcp-443-fallback.md` §3).
    ///
    /// Uses the `by_addr` index for `O(log n)` steady-state UDP lookup, falling back to remaining
    /// authorized peers only on cold handshakes, address roams, or TCP/443 carrier arrivals.
    pub(crate) fn authenticate_inbound(
        &mut self,
        src_addr: SocketAddr,
        header: &[u8; WIRE_HEADER_LEN],
        quic_payload: &[u8],
        carrier: InboundCarrier,
    ) -> Result<SocketAddr, RejectReason> {
        let fast_key = if carrier == InboundCarrier::Udp {
            self.by_addr.get(&src_addr).copied().or_else(|| {
                self.by_key
                    .values()
                    .find(|p| p.pending_handshake.is_some_and(|ep| same_endpoint(ep, src_addr)))
                    .map(|p| p.key)
            })
        } else {
            None
        };

        let tcp_mode = self.tcp_mode;
        if let Some(key) = fast_key
            && let Some(peer) = self.by_key.get_mut(&key)
        {
            match try_verify_and_record(
                peer,
                src_addr,
                header,
                quic_payload,
                true,
                carrier,
                tcp_mode,
                &self.counters,
            ) {
                VerifyOutcome::Accepted => return Ok(virtual_peer_addr(peer.slot)),
                VerifyOutcome::Replay => return Err(RejectReason::Replay),
                VerifyOutcome::MalformedInitial => return Err(RejectReason::MalformedInitial),
                VerifyOutcome::BadTag => {}
            }
        }

        for (key, peer) in &mut self.by_key {
            if Some(*key) == fast_key {
                continue;
            }
            match try_verify_and_record(
                peer,
                src_addr,
                header,
                quic_payload,
                false,
                carrier,
                tcp_mode,
                &self.counters,
            ) {
                VerifyOutcome::Accepted => return Ok(virtual_peer_addr(peer.slot)),
                VerifyOutcome::MalformedInitial => return Err(RejectReason::MalformedInitial),
                VerifyOutcome::Replay | VerifyOutcome::BadTag => {}
            }
        }
        Err(RejectReason::BadStealthTag)
    }

    /// Commits a pending inbound roam once `conn`'s AEAD-authenticated `frame_rx` has risen past the
    /// baseline sampled when the packet arrived (`C1`).
    pub(crate) fn confirm_authenticated_rx(&mut self, key: WgPublicKey) -> ConfirmRxOutcome {
        let promoted = {
            let Some(peer) = self.by_key.get_mut(&key) else {
                return ConfirmRxOutcome {
                    current: None,
                    promoted: None,
                };
            };
            if let (Some(conn), Some((roamed, baseline))) = (&peer.conn, peer.pending_roam)
                && authenticated_rx_frames(&conn.stats()) > baseline
            {
                peer.pending_roam = None;
                peer.has_pending_roam.store(false, Ordering::Release);
                Some(roamed)
            } else {
                None
            }
        };
        if let Some(roamed) = promoted {
            self.set_peer_endpoint(key, Some(roamed));
            tracing::debug!(peer = %key, endpoint = %roamed, "committed authenticated peer roam");
        }
        ConfirmRxOutcome {
            current: self.by_key.get(&key).and_then(|peer| peer.endpoint),
            promoted,
        }
    }

    /// Installs the live mTLS `quinn::Connection` into `MuxPeer` upon handshake completion and
    /// returns the confirmed physical peer endpoint, if known.
    pub(crate) fn on_handshake_complete(
        &mut self,
        key: WgPublicKey,
        conn: Connection,
        initiated_by_peer: bool,
    ) -> Option<SocketAddr> {
        let new_ep = {
            let peer = self.by_key.get_mut(&key)?;
            let handshake_src = peer.pending_handshake.take();
            let roam_src = peer.pending_roam.take().map(|(addr, _)| addr);
            peer.has_pending_roam.store(false, Ordering::Release);
            let chosen = if initiated_by_peer {
                handshake_src.or(roam_src)
            } else if authenticated_rx_frames(&conn.stats()) > 0 {
                roam_src
            } else {
                None
            };
            peer.conn = Some(conn);
            peer.cached_initial = None;
            chosen
        };
        if let Some(addr) = new_ep {
            self.set_peer_endpoint(key, Some(addr));
        }
        self.by_key.get(&key).and_then(|peer| peer.endpoint)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyOutcome {
    Accepted,
    BadTag,
    Replay,
    MalformedInitial,
}

#[expect(
    clippy::too_many_arguments,
    reason = "hot-path packet authentication avoids allocating a wrapper struct per datagram"
)]
fn try_verify_and_record(
    peer: &mut MuxPeer,
    src_addr: SocketAddr,
    header: &[u8; WIRE_HEADER_LEN],
    quic_payload: &[u8],
    check_replay_tag: bool,
    carrier: InboundCarrier,
    tcp_mode: TcpFallbackMode,
    counters: &TcpFallbackCounters,
) -> VerifyOutcome {
    let Some(stealth) = peer.stealth.as_ref() else {
        return VerifyOutcome::BadTag;
    };
    let Some((seq, got_tag)) = stealth.rx.unmask_seq(header) else {
        return VerifyOutcome::BadTag;
    };
    // Fast-path replay rejection before full-payload AES-256-GMAC; `replay.record` runs ONLY after
    // constant-time tag verification succeeds below. On a `fast_key` endpoint hit, verify the tag
    // once so genuine replays are classified as `RejectReason::Replay` instead of `BadStealthTag`
    // while random garbage from that endpoint stays `BadStealthTag` (§2.3).
    if !peer.replay.accepts(seq) {
        if check_replay_tag && stealth.rx.verify_tag(seq, &got_tag, quic_payload) {
            return VerifyOutcome::Replay;
        }
        return VerifyOutcome::BadTag;
    }
    if !stealth.rx.verify_tag(seq, &got_tag, quic_payload) {
        return VerifyOutcome::BadTag;
    }
    if !peer.replay.record(seq) {
        return VerifyOutcome::Replay;
    }
    if !validate_quic_header(quic_payload) {
        return VerifyOutcome::MalformedInitial;
    }

    match carrier {
        InboundCarrier::Udp => {
            peer.udp_unanswered_since = None;
            if peer.carrier == PeerCarrier::Tcp && tcp_mode != TcpFallbackMode::Force {
                // Hitless UDP recovery (`designs/tcp-443-fallback.md` §3): switch outbound traffic
                // back to UDP immediately. Initiators close the superseded TCP stream at once;
                // responders drain briefly so in-flight frames finish and our UDP reply reaches
                // the initiator before any TCP FIN.
                peer.carrier = PeerCarrier::Udp;
                if let Some(session) = peer.tcp_session.as_mut() {
                    if session.initiated_by_us {
                        peer.tcp_session = None;
                    } else {
                        session.draining_since = Some(Instant::now());
                    }
                }
                peer.tcp_backoff_exp = 0;
                peer.tcp_next_dial_at = None;
                counters.udp_recoveries.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    peer = %peer.key,
                    endpoint = %src_addr,
                    "recovered peer hitlessly from TCP/443 fallback back to UDP"
                );
            }
            if quic_payload.first().is_some_and(|b| (b & 0x80) != 0) {
                peer.pending_handshake = Some(src_addr);
            }
            if peer.endpoint.is_none_or(|ep| !same_endpoint(ep, src_addr)) {
                let baseline = peer
                    .conn
                    .as_ref()
                    .map(|c| authenticated_rx_frames(&c.stats()))
                    .unwrap_or(0);
                peer.pending_roam = Some((src_addr, baseline));
                peer.has_pending_roam.store(true, Ordering::Release);
            } else if peer.pending_roam.take().is_some() {
                peer.has_pending_roam.store(false, Ordering::Release);
            }
        }
        InboundCarrier::Tcp => {
            // TCP/443 arrivals never overwrite `peer.endpoint` with the ephemeral TCP source port,
            // preserving the real UDP endpoint for `PathManager` and periodic UDP recovery probes.
        }
    }
    VerifyOutcome::Accepted
}

fn same_endpoint(a: SocketAddr, b: SocketAddr) -> bool {
    match (a, b) {
        (SocketAddr::V4(x), SocketAddr::V4(y)) => x == y,
        (SocketAddr::V6(x), SocketAddr::V6(y)) => {
            x.ip() == y.ip() && x.port() == y.port() && x.scope_id() == y.scope_id()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn virtual_addr_slot_roundtrip() {
        for slot in [1_u32, 42, 65_535, 0x0102_0304] {
            let vaddr = virtual_peer_addr(slot);
            assert_eq!(slot_from_virtual(vaddr), Some(slot));
        }
    }

    #[test]
    fn authenticate_inbound_classifies_bad_tag_replay_and_malformed_initial() {
        let local_sk = WgSecretKey::from_bytes(&[0x11; 32]);
        let peer_secret = WgSecretKey::from_bytes(&[0x22; 32]);
        let peer_pub = peer_secret.public_key();
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51_822);
        let unknown_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 44_444);

        let mut mux = PeerMuxState::new(&local_sk);
        let (slot, _) = mux.upsert(peer_pub, Some(peer_addr));
        let peer_keys = PeerStealthKeys::derive(&peer_secret, local_sk.public_key()).expect("dh");

        // Valid 1-RTT Short Header (>= 18 bytes) succeeds.
        let valid_short = [0x40_u8; 48];
        let hdr_1 = peer_keys.tx.seal_header(10, &valid_short);
        assert_eq!(
            mux.authenticate_inbound(peer_addr, &hdr_1, &valid_short, InboundCarrier::Udp),
            Ok(virtual_peer_addr(slot))
        );

        // Exact replay from known endpoint (`fast_key` match) -> Replay.
        assert_eq!(
            mux.authenticate_inbound(peer_addr, &hdr_1, &valid_short, InboundCarrier::Udp),
            Err(RejectReason::Replay)
        );

        // Random garbage from known endpoint -> BadStealthTag (never misclassified as Replay).
        let garbage_hdr = [0xFF_u8; WIRE_HEADER_LEN];
        assert_eq!(
            mux.authenticate_inbound(peer_addr, &garbage_hdr, &valid_short, InboundCarrier::Udp),
            Err(RejectReason::BadStealthTag)
        );

        // Replay from an unknown IP -> BadStealthTag (avoids O(N) tag work for unknown-IP replays).
        assert_eq!(
            mux.authenticate_inbound(unknown_addr, &hdr_1, &valid_short, InboundCarrier::Udp),
            Err(RejectReason::BadStealthTag)
        );

        // Valid stealth tag wrapping an unsupported-version QUIC Long Header -> MalformedInitial.
        let malformed_initial = [0xC0, 0xDE, 0xAD, 0xBE, 0xEF, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
        let hdr_2 = peer_keys.tx.seal_header(11, &malformed_initial);
        assert_eq!(
            mux.authenticate_inbound(peer_addr, &hdr_2, &malformed_initial, InboundCarrier::Udp),
            Err(RejectReason::MalformedInitial)
        );
    }
}
