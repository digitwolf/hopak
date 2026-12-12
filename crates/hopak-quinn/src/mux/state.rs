//! Per-peer physical path, virtual slot, and stealth authentication table for [`super::PeerMuxSocket`].

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hopak_core::IpNet;
use hopak_core::defense::RejectReason;
use hopak_proto::WgPublicKey;
use hopak_trust::WgSecretKey;
use quinn::{Connection, ConnectionStats};
use tokio::sync::mpsc;

use crate::defense::validate_quic_header;
use crate::mux::stealth::{
    CarrierReplayState, EpochSeq, PeerStealthCipher, PeerStealthKeys, WIRE_HEADER_LEN,
};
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

/// Which physical carrier delivered an inbound stealth-wrapped QUIC datagram (used by unit tests).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundCarrier {
    /// Primary UDP socket (`sendmmsg`/`recvmmsg`).
    Udp,
    /// Fallback TLS 1.3 + HTTP/1.1 Upgrade TCP/443 session bound to its Upgrade-authenticated
    /// `peer_key` (`CRYPTO-02`).
    Tcp { peer_key: WgPublicKey },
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
    /// UDP recovery probe using the peer's independent UDP cipher and sequence space (`CRYPTO-03`).
    Tcp {
        tx: mpsc::Sender<Bytes>,
        cipher: Arc<PeerStealthCipher>,
        base_seq: u64,
        udp_probe: Option<(SocketAddr, Arc<PeerStealthCipher>, u64)>,
    },
}

/// Immutable snapshot of a peer's identity, virtual slot, and inbound stealth cipher captured
/// under a brief [`PeerMuxState`] lock so full-payload `AES-256-GCM-SIV` authentication runs
/// lock-free (`Opt 2`).
pub(crate) struct RxPeerSnapshot {
    pub(crate) key: WgPublicKey,
    pub(crate) slot: u32,
    pub(crate) cipher: Arc<PeerStealthCipher>,
}

/// Failure modes when committing a lock-free pre-verified UDP packet back into [`PeerMuxState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitPreVerifiedErr {
    /// Peer was removed, re-upserted into a new slot, or rotated stealth keys between snapshot and commit.
    StaleSnapshot,
    /// Sequence number failed the peer's epoch-aware 2048-bit anti-replay window (`CRYPTO-03`).
    Replay,
    /// Outer stealth tag succeeded, but the inner QUIC header failed pre-`quinn` validation.
    MalformedInitial,
}

/// Verifies `header` and full `quic_payload` against `cipher` completely outside [`PeerMuxState`]'s
/// mutex, returning `(seq, is_long_header, quic_header_ok)` when the outer `AES-256-GCM-SIV` tag
/// is authentic (`CRYPTO-03`, `CRYPTO-06`).
pub(crate) fn verify_rx_lock_free(
    cipher: &PeerStealthCipher,
    header: &[u8; WIRE_HEADER_LEN],
    quic_payload: &[u8],
) -> Option<(u64, bool, bool)> {
    let (seq, got_tag) = cipher.unmask_seq(header)?;
    if !cipher.verify_tag(seq, &got_tag, quic_payload) {
        return None;
    }
    let is_long_header = quic_payload.first().is_some_and(|b| (b & 0x80) != 0);
    let quic_header_ok = validate_quic_header(quic_payload);
    Some((seq, is_long_header, quic_header_ok))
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

/// Arrival-time inner AEAD `frame_rx` baseline for pending roam / UDP confirmation (`CRYPTO-06`).
///
/// Sampled outside the `PeerMuxState` lock to avoid AB-BA lock inversion with `quinn::Connection`'s
/// internal state mutex (which `quinn`'s driver holds when invoking `PeerMuxSocket::try_send`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxBaseline {
    /// Needs `conn.stats()` sampled outside the `PeerMuxState` lock before `poll_recv` returns.
    Unsampled,
    /// Snapshot of `authenticated_rx_frames(&conn.stats())` taken when the outer UDP packet arrived.
    Sampled(u64),
}

impl RxBaseline {
    const fn advanced_past(self, current: u64) -> bool {
        match self {
            Self::Unsampled => false,
            Self::Sampled(base) => current > base,
        }
    }
}

/// Per-peer physical path and static-DH stealth state tracked by [`PeerMuxState`].
#[derive(Debug, Clone)]
struct MuxPeer {
    key: WgPublicKey,
    slot: u32,
    stealth: Option<PeerStealthKeys>,
    /// Independent outbound epoch+counter sequence generator for the UDP carrier (`CRYPTO-03`).
    udp_tx_seq: EpochSeq,
    /// Independent outbound epoch+counter sequence generator for the TCP/443 carrier (`CRYPTO-03`).
    tcp_tx_seq: EpochSeq,
    /// Independent 2048-bit epoch-aware anti-replay state for the UDP carrier (`CRYPTO-03`).
    udp_replay: CarrierReplayState,
    /// Independent 2048-bit epoch-aware anti-replay state for the TCP/443 carrier (`CRYPTO-03`).
    tcp_replay: CarrierReplayState,
    endpoint: Option<SocketAddr>,
    conn: Option<Connection>,
    /// `(src_addr, frames_at_arrival)` of the latest inbound outer UDP packet that passed per-peer
    /// static-DH MAC + anti-replay from a new address; promoted once `quinn`'s AEAD `frame_rx` advances.
    pending_roam: Option<(SocketAddr, RxBaseline)>,
    /// Set on inbound outer-authenticated UDP arrival while on `PeerCarrier::Udp`; cleared on the
    /// periodic TCP fallback supervisor tick once inner QUIC AEAD `frame_rx` advances past
    /// `last_confirmed_udp_rx_frames` (`CRYPTO-06`), avoiding per-burst `conn.stats()` / mutex
    /// ping-pong on steady-state UDP traffic.
    saw_udp_rx_since_poll: bool,
    /// Last inner AEAD `authenticated_rx_frames` count confirmed over UDP (`CRYPTO-06`).
    last_confirmed_udp_rx_frames: u64,
    /// `(src_addr, frames_at_arrival)` recorded when an inbound UDP packet arrives while on TCP;
    /// promotes `Tcp -> Udp` carrier recovery only once `quinn`'s inner AEAD `frame_rx` advances
    /// (`CRYPTO-06`).
    pending_udp_recovery: Option<(SocketAddr, RxBaseline)>,
    /// Lock-free fast-path indicator mirroring whether any pending roam or `Tcp -> Udp` recovery
    /// awaits `confirm_authenticated_rx`, so steady-state UDP datagram reads avoid locking
    /// `PeerMuxState`.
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

impl MuxPeer {
    const fn has_pending_confirm(&self) -> bool {
        self.pending_roam.is_some() || self.pending_udp_recovery.is_some()
    }

    fn sync_pending_flag(&self) {
        let want = self.has_pending_confirm();
        if self.has_pending_roam.load(Ordering::Relaxed) != want {
            self.has_pending_roam.store(want, Ordering::Release);
        }
    }
}

/// Mutable routing and stealth-authentication table shared between [`super::PeerMuxSocket`] and
/// [`crate::QuinnBackend`].
#[derive(Debug)]
pub(crate) struct PeerMuxState {
    local_secret: WgSecretKey,
    local_key: WgPublicKey,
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
    /// True when at least one peer has an `RxBaseline::Unsampled` pending entry awaiting sampling
    /// outside the `PeerMuxState` lock.
    has_unsampled_baselines: bool,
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
        let local_key = local_secret.public_key();
        Self {
            local_secret: WgSecretKey::from_bytes(local_secret.expose_bytes()),
            local_key,
            next_slot: 1,
            next_tcp_session_id: 1,
            tcp_mode,
            counters,
            by_key: BTreeMap::new(),
            by_slot: BTreeMap::new(),
            by_addr: BTreeMap::new(),
            removed_slots: VecDeque::new(),
            has_unsampled_baselines: false,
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
                udp_tx_seq: EpochSeq::new_random(),
                tcp_tx_seq: EpochSeq::new_random(),
                udp_replay: CarrierReplayState::default(),
                tcp_replay: CarrierReplayState::default(),
                endpoint: initial_endpoint,
                conn: None,
                pending_roam: None,
                saw_udp_rx_since_poll: false,
                last_confirmed_udp_rx_frames: 0,
                pending_udp_recovery: None,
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
            peer.sync_pending_flag();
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

    /// Returns the `WgPublicKey` assigned to synthetic virtual peer address `addr` (`CRYPTO-02`).
    pub(crate) fn peer_key_for_virtual(&self, addr: SocketAddr) -> Option<WgPublicKey> {
        let slot = slot_from_virtual(addr)?;
        self.by_slot.get(&slot).copied()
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
        let step = count.max(1);

        if peer.carrier == PeerCarrier::Tcp
            && let Some(session) = peer.tcp_session.as_mut()
        {
            if !session.tx.is_closed() {
                let udp_probe = if session.udp_probe_pending && tcp_mode == TcpFallbackMode::Auto {
                    session.udp_probe_pending = false;
                    peer.endpoint.map(|dest| {
                        let udp_seq = peer.udp_tx_seq.reserve(1);
                        (dest, Arc::clone(&stealth.udp_tx), udp_seq)
                    })
                } else {
                    None
                };
                let first_tcp_seq = peer.tcp_tx_seq.reserve(step);
                return Some(OutboundPlan::Tcp {
                    tx: session.tx.clone(),
                    cipher: Arc::clone(&stealth.tcp_tx),
                    base_seq: first_tcp_seq,
                    udp_probe,
                });
            }
            peer.tcp_session = None;
            peer.carrier = PeerCarrier::Udp;
            peer.saw_udp_rx_since_poll = false;
        }

        let dest = if is_long_header {
            peer.pending_handshake.or(peer.endpoint)?
        } else {
            // Keep an established peer's confirmed endpoint sticky for 1-RTT traffic, while allowing
            // a cold inbound responder (`endpoint == None`) to send `HANDSHAKE_DONE` / `NEW_CONNECTION_ID`
            // Short-Header packets to the static-DH-authenticated handshake peer before
            // `on_handshake_complete` runs.
            peer.endpoint.or(peer.pending_handshake)?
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
        let first_udp_seq = peer.udp_tx_seq.reserve(step);
        Some(OutboundPlan::Udp {
            dest,
            cipher: Arc::clone(&stealth.udp_tx),
            base_seq: first_udp_seq,
        })
    }

    /// Authenticates an inbound HTTP/1.1 Upgrade `Authorization` static-DH stealth token bound to
    /// `ws_key_raw` against all configured peers and their independent TCP anti-replay windows.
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
            let Some((seq, got_tag)) = stealth.tcp_rx.unmask_seq(header) else {
                continue;
            };
            if !peer.tcp_replay.accepts(seq, true) {
                if stealth.tcp_rx.verify_tag(seq, &got_tag, &payload) {
                    saw_replay = true;
                }
                continue;
            }
            if !stealth.tcp_rx.verify_tag(seq, &got_tag, &payload) {
                continue;
            }
            if !peer.tcp_replay.record(seq, true, true) {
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
    ///
    /// Applies the deterministic `local_key < peer_key` simultaneous-open tie-breaker when both
    /// peers dial each other concurrently (`CRYPTO-10`).
    pub(crate) fn install_tcp_session(
        &mut self,
        key: WgPublicKey,
        tx: mpsc::Sender<Bytes>,
        initiated_by_us: bool,
        now: Instant,
    ) -> Option<TcpSessionHandle> {
        let local_key = self.local_key;
        let peer = self.by_key.get_mut(&key)?;
        if peer.carrier == PeerCarrier::Tcp
            && let Some(existing) = &peer.tcp_session
            && !existing.tx.is_closed()
            && existing.draining_since.is_none()
            && existing.initiated_by_us != initiated_by_us
        {
            let keep_new = if initiated_by_us {
                local_key < key
            } else {
                key < local_key
            };
            if !keep_new {
                peer.tcp_dialing = false;
                return None;
            }
        }
        let id = self.next_tcp_session_id;
        self.next_tcp_session_id = self.next_tcp_session_id.saturating_add(1);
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
        peer.saw_udp_rx_since_poll = false;
        peer.pending_udp_recovery = None;
        peer.sync_pending_flag();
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
        let seq = peer.tcp_tx_seq.reserve(1);
        Some((Arc::clone(&stealth.tcp_tx), seq, payload))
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
            peer.saw_udp_rx_since_poll = false;
            peer.tcp_next_dial_at = Some(now.checked_add(Duration::from_secs(1)).unwrap_or(now));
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
        peer.tcp_next_dial_at = Some(now.checked_add(delay).unwrap_or(now));
    }

    /// Returns live connections for peers that currently have a pending UDP liveness check or
    /// `Tcp -> Udp` recovery awaiting an inner AEAD `frame_rx` sample, so callers can sample
    /// `conn.stats()` outside the `PeerMuxState` lock.
    pub(crate) fn peers_needing_udp_confirm(&self) -> Vec<(WgPublicKey, Connection)> {
        self.by_key
            .values()
            .filter(|peer| {
                (peer.carrier == PeerCarrier::Udp
                    && peer.udp_unanswered_since.is_some()
                    && peer.saw_udp_rx_since_poll)
                    || peer.pending_udp_recovery.is_some()
            })
            .filter_map(|peer| Some((peer.key, peer.conn.clone()?)))
            .collect()
    }

    /// Returns whether any peer recorded an `RxBaseline::Unsampled` entry during this RX batch.
    #[inline]
    pub(crate) const fn has_unsampled_baselines(&self) -> bool {
        self.has_unsampled_baselines
    }

    /// Collects `(peer_key, conn)` for peers with `RxBaseline::Unsampled` entries so `poll_recv`
    /// can sample `conn.stats()` after releasing the `PeerMuxState` lock.
    pub(crate) fn take_unsampled_baselines(&mut self) -> Vec<(WgPublicKey, Connection)> {
        self.has_unsampled_baselines = false;
        self.by_key
            .values()
            .filter(|peer| {
                matches!(peer.pending_roam, Some((_, RxBaseline::Unsampled)))
                    || matches!(peer.pending_udp_recovery, Some((_, RxBaseline::Unsampled)))
            })
            .filter_map(|peer| Some((peer.key, peer.conn.clone()?)))
            .collect()
    }

    /// Fills in `RxBaseline::Unsampled` entries with arrival baselines sampled outside the lock.
    pub(crate) fn apply_rx_baselines(&mut self, samples: &[(WgPublicKey, u64)]) {
        for &(key, baseline) in samples {
            let Some(peer) = self.by_key.get_mut(&key) else {
                continue;
            };
            if let Some((_, b @ RxBaseline::Unsampled)) = peer.pending_roam.as_mut() {
                *b = RxBaseline::Sampled(baseline);
            }
            if let Some((_, b @ RxBaseline::Unsampled)) = peer.pending_udp_recovery.as_mut() {
                *b = RxBaseline::Sampled(baseline);
            }
        }
    }

    /// Evaluates failover timeouts and UDP recovery probe schedules across all configured peers.
    ///
    /// `rx_samples` carries `(peer_key, authenticated_rx_frames(&conn.stats()))` sampled outside
    /// the `PeerMuxState` lock to avoid AB-BA lock inversion with `quinn::Connection`.
    pub(crate) fn poll_tcp_actions(
        &mut self,
        now: Instant,
        settings: &TcpFallbackSettings,
        rx_samples: &[(WgPublicKey, u64)],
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

            // Advance any pending UDP recovery / unanswered-timer confirmation once `quinn`'s
            // inner AEAD `frame_rx` counter moves past the arrival baseline (`CRYPTO-06`), even
            // when the confirming UDP reply carried only QUIC ACK/PING frames.
            if let Some(&(_, rx_frames)) = rx_samples.iter().find(|&&(k, _)| k == key) {
                confirm_peer_udp_state(peer, rx_frames, settings.mode, &self.counters);
            }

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
            let upgrade_seq = peer.tcp_tx_seq.reserve(1);
            plans.push(TcpDialPlan {
                peer_key: key,
                target_addr: fallback_target_addr(endpoint, settings.port),
                cipher: Arc::clone(&stealth.tcp_tx),
                upgrade_seq,
            });
        }
        plans
    }

    /// Snapshots the fast-path UDP peer candidate matching `src_addr` (`by_addr` index or active
    /// `pending_handshake`) so callers can run `AES-256-GCM-SIV` tag verification lock-free.
    pub(crate) fn lookup_udp_rx_peer(&self, src_addr: SocketAddr) -> Option<RxPeerSnapshot> {
        let key = self.by_addr.get(&src_addr).copied().or_else(|| {
            self.by_key
                .values()
                .find(|p| p.pending_handshake.is_some_and(|ep| same_endpoint(ep, src_addr)))
                .map(|p| p.key)
        })?;
        let peer = self.by_key.get(&key)?;
        let stealth = peer.stealth.as_ref()?;
        Some(RxPeerSnapshot {
            key,
            slot: peer.slot,
            cipher: Arc::clone(&stealth.udp_rx),
        })
    }

    /// Snapshots the channel-bound TCP/443 peer candidate (`CRYPTO-02`) for lock-free verification.
    pub(crate) fn lookup_tcp_rx_peer(&self, peer_key: WgPublicKey) -> Option<RxPeerSnapshot> {
        let peer = self.by_key.get(&peer_key)?;
        let stealth = peer.stealth.as_ref()?;
        Some(RxPeerSnapshot {
            key: peer_key,
            slot: peer.slot,
            cipher: Arc::clone(&stealth.tcp_rx),
        })
    }

    /// Commits a lock-free pre-verified UDP packet after re-validating that `hint`'s peer slot and
    /// `Arc<PeerStealthCipher>` identity have not changed (eliminating TOCTOU races on peer removal,
    /// re-upsert, or key rotation), then advancing `udp_replay` and roam/recovery state.
    pub(crate) fn commit_verified_udp(
        &mut self,
        hint: &RxPeerSnapshot,
        src_addr: SocketAddr,
        seq: u64,
        is_long_header: bool,
        quic_header_ok: bool,
    ) -> Result<SocketAddr, CommitPreVerifiedErr> {
        let Some(peer) = self.by_key.get_mut(&hint.key) else {
            return Err(CommitPreVerifiedErr::StaleSnapshot);
        };
        if peer.slot != hint.slot
            || !peer
                .stealth
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&s.udp_rx, &hint.cipher))
        {
            return Err(CommitPreVerifiedErr::StaleSnapshot);
        }
        if !peer.udp_replay.accepts(seq, is_long_header) {
            return Err(CommitPreVerifiedErr::Replay);
        }
        if !quic_header_ok {
            return Err(CommitPreVerifiedErr::MalformedInitial);
        }
        if !peer.udp_replay.record(seq, is_long_header, false) {
            return Err(CommitPreVerifiedErr::Replay);
        }
        let mut needs_sample = false;
        record_accepted_udp_state(peer, src_addr, is_long_header, self.tcp_mode, &mut needs_sample);
        let slot = peer.slot;
        if needs_sample {
            self.has_unsampled_baselines = true;
        }
        Ok(virtual_peer_addr(slot))
    }

    /// Commits a lock-free pre-verified TCP/443 frame after re-validating channel-bound peer slot
    /// and cipher identity (`CRYPTO-02`) and advancing `tcp_replay`.
    pub(crate) fn commit_verified_tcp(
        &mut self,
        hint: &RxPeerSnapshot,
        seq: u64,
        is_long_header: bool,
        quic_header_ok: bool,
    ) -> Result<SocketAddr, RejectReason> {
        let Some(peer) = self.by_key.get_mut(&hint.key) else {
            return Err(RejectReason::UnknownPeer);
        };
        if peer.slot != hint.slot
            || !peer
                .stealth
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&s.tcp_rx, &hint.cipher))
        {
            return Err(RejectReason::BadStealthTag);
        }
        if !peer.tcp_replay.accepts(seq, is_long_header) {
            return Err(RejectReason::Replay);
        }
        if !quic_header_ok {
            return Err(RejectReason::MalformedInitial);
        }
        if !peer.tcp_replay.record(seq, is_long_header, false) {
            return Err(RejectReason::Replay);
        }
        Ok(virtual_peer_addr(peer.slot))
    }

    /// Fallback UDP authentication scan across remaining authorized peers when a packet arrived
    /// from an unknown/roamed source address or failed the fast-path `skip_hint` peer's tag.
    pub(crate) fn authenticate_udp_fallback(
        &mut self,
        src_addr: SocketAddr,
        header: &[u8; WIRE_HEADER_LEN],
        quic_payload: &[u8],
        skip_hint: Option<&RxPeerSnapshot>,
    ) -> Result<SocketAddr, RejectReason> {
        let tcp_mode = self.tcp_mode;
        let mut needs_sample = false;
        let mut matched_slot = None;
        let mut malformed = false;
        for (key, peer) in &mut self.by_key {
            if let Some(skip) = skip_hint
                && *key == skip.key
                && peer.slot == skip.slot
                && peer
                    .stealth
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(&s.udp_rx, &skip.cipher))
            {
                continue;
            }
            match try_verify_and_record_udp(
                peer,
                src_addr,
                header,
                quic_payload,
                false,
                tcp_mode,
                &mut needs_sample,
            ) {
                VerifyOutcome::Accepted => {
                    matched_slot = Some(peer.slot);
                    break;
                }
                VerifyOutcome::MalformedInitial => {
                    malformed = true;
                    break;
                }
                VerifyOutcome::Replay | VerifyOutcome::BadTag => {}
            }
        }
        if needs_sample {
            self.has_unsampled_baselines = true;
        }
        if let Some(slot) = matched_slot {
            return Ok(virtual_peer_addr(slot));
        }
        if malformed {
            return Err(RejectReason::MalformedInitial);
        }
        Err(RejectReason::BadStealthTag)
    }

    /// Authenticates an inbound UDP or TCP/443 packet against authorized peers' static-DH keys,
    /// anti-replay window, and pre-`quinn` QUIC header sanity checks
    /// (`designs/udp-port-defense-firewall.md` §2.3, `designs/tcp-443-fallback.md` §3).
    ///
    /// Uses the `by_addr` index for `O(log n)` steady-state UDP lookup, falling back to remaining
    /// authorized peers only on cold handshakes, address roams, or TCP/443 carrier arrivals.
    #[cfg(test)]
    pub(crate) fn authenticate_inbound(
        &mut self,
        src_addr: SocketAddr,
        header: &[u8; WIRE_HEADER_LEN],
        quic_payload: &[u8],
        carrier: InboundCarrier,
    ) -> Result<SocketAddr, RejectReason> {
        let tcp_mode = self.tcp_mode;
        // Strict TCP/443 frame channel binding (`CRYPTO-02`): a frame arriving on a TCP session
        // authenticated for `peer_key` may ONLY match `peer_key`'s slot and TCP stealth key.
        if let InboundCarrier::Tcp { peer_key } = carrier {
            let Some(peer) = self.by_key.get_mut(&peer_key) else {
                return Err(RejectReason::UnknownPeer);
            };
            return match try_verify_and_record_tcp(peer, header, quic_payload) {
                VerifyOutcome::Accepted => Ok(virtual_peer_addr(peer.slot)),
                VerifyOutcome::Replay => Err(RejectReason::Replay),
                VerifyOutcome::MalformedInitial => Err(RejectReason::MalformedInitial),
                VerifyOutcome::BadTag => Err(RejectReason::BadStealthTag),
            };
        }

        let fast_key = self.by_addr.get(&src_addr).copied().or_else(|| {
            self.by_key
                .values()
                .find(|p| p.pending_handshake.is_some_and(|ep| same_endpoint(ep, src_addr)))
                .map(|p| p.key)
        });

        if let Some(key) = fast_key
            && let Some(peer) = self.by_key.get_mut(&key)
        {
            let mut needs_sample = false;
            let outcome = try_verify_and_record_udp(
                peer,
                src_addr,
                header,
                quic_payload,
                true,
                tcp_mode,
                &mut needs_sample,
            );
            let slot = peer.slot;
            if needs_sample {
                self.has_unsampled_baselines = true;
            }
            match outcome {
                VerifyOutcome::Accepted => return Ok(virtual_peer_addr(slot)),
                VerifyOutcome::Replay => return Err(RejectReason::Replay),
                VerifyOutcome::MalformedInitial => return Err(RejectReason::MalformedInitial),
                VerifyOutcome::BadTag => {}
            }
        }

        let mut needs_sample = false;
        let mut matched_slot = None;
        let mut malformed = false;
        for (key, peer) in &mut self.by_key {
            if Some(*key) == fast_key {
                continue;
            }
            match try_verify_and_record_udp(
                peer,
                src_addr,
                header,
                quic_payload,
                false,
                tcp_mode,
                &mut needs_sample,
            ) {
                VerifyOutcome::Accepted => {
                    matched_slot = Some(peer.slot);
                    break;
                }
                VerifyOutcome::MalformedInitial => {
                    malformed = true;
                    break;
                }
                VerifyOutcome::Replay | VerifyOutcome::BadTag => {}
            }
        }
        if needs_sample {
            self.has_unsampled_baselines = true;
        }
        if let Some(slot) = matched_slot {
            return Ok(virtual_peer_addr(slot));
        }
        if malformed {
            return Err(RejectReason::MalformedInitial);
        }
        Err(RejectReason::BadStealthTag)
    }

    /// Commits a pending inbound roam and any pending `Tcp -> Udp` carrier recovery /
    /// `udp_unanswered_since` reset once `conn`'s AEAD-authenticated `frame_rx` (`rx_frames`,
    /// sampled outside the `PeerMuxState` lock) has risen past the arrival baseline (`C1`, `CRYPTO-06`).
    pub(crate) fn confirm_authenticated_rx(&mut self, key: WgPublicKey, rx_frames: u64) -> ConfirmRxOutcome {
        let tcp_mode = self.tcp_mode;
        let promoted = {
            let Some(peer) = self.by_key.get_mut(&key) else {
                return ConfirmRxOutcome {
                    current: None,
                    promoted: None,
                };
            };
            confirm_peer_udp_state(peer, rx_frames, tcp_mode, &self.counters);
            let roam = if peer.conn.is_some()
                && let Some((roamed, baseline)) = peer.pending_roam
                && baseline.advanced_past(rx_frames)
            {
                peer.pending_roam = None;
                Some(roamed)
            } else {
                None
            };
            peer.sync_pending_flag();
            roam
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

    /// Installs the live mTLS `quinn::Connection` into `MuxPeer` upon handshake completion,
    /// promotes any staged boot epoch (`CRYPTO-03`), and returns the confirmed physical peer
    /// endpoint, if known. `rx_frames` must be sampled from `conn.stats()` outside the lock.
    pub(crate) fn on_handshake_complete(
        &mut self,
        key: WgPublicKey,
        conn: Connection,
        initiated_by_peer: bool,
        rx_frames: u64,
    ) -> Option<SocketAddr> {
        let tcp_mode = self.tcp_mode;
        let new_ep = {
            let peer = self.by_key.get_mut(&key)?;
            peer.udp_replay.promote_pending();
            peer.tcp_replay.promote_pending();
            let handshake_src = peer.pending_handshake.take();
            let roam_src = peer.pending_roam.take().map(|(addr, _)| addr);
            peer.saw_udp_rx_since_poll = false;
            peer.last_confirmed_udp_rx_frames = rx_frames;
            if peer.carrier == PeerCarrier::Udp {
                peer.udp_unanswered_since = None;
            } else if let Some((recovery_addr, _)) = peer.pending_udp_recovery.take()
                && tcp_mode != TcpFallbackMode::Force
                && rx_frames > 0
            {
                promote_tcp_to_udp(peer, recovery_addr, rx_frames, &self.counters);
            }
            peer.sync_pending_flag();
            let chosen = if initiated_by_peer {
                handshake_src.or(roam_src)
            } else if rx_frames > 0 {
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

    /// Detaches every cached [`Connection`] handle from `PeerMuxState` and returns them so the
    /// caller can drop them outside the `PeerMuxState` lock and before detaching `PeerMuxSocket`
    /// from Quinn's `ConnectionDriver` tasks (avoiding a reference cycle and mutex re-entry in
    /// `ConnectionDriver::poll`).
    pub(crate) fn clear_all_connections(&mut self) -> Vec<Connection> {
        let mut conns = Vec::new();
        for peer in self.by_key.values_mut() {
            if let Some(conn) = peer.conn.take() {
                conns.push(conn);
            }
            peer.pending_roam = None;
            peer.pending_udp_recovery = None;
            peer.saw_udp_rx_since_poll = false;
            peer.sync_pending_flag();
        }
        self.has_unsampled_baselines = false;
        conns
    }
}

/// Switches a peer hitlessly from `PeerCarrier::Tcp` back to `PeerCarrier::Udp` once inner QUIC
/// AEAD authentication confirms live UDP delivery (`CRYPTO-06`).
fn promote_tcp_to_udp(
    peer: &mut MuxPeer,
    src_addr: SocketAddr,
    confirmed_rx_frames: u64,
    counters: &TcpFallbackCounters,
) {
    peer.udp_unanswered_since = None;
    peer.saw_udp_rx_since_poll = false;
    peer.last_confirmed_udp_rx_frames = confirmed_rx_frames;
    peer.pending_udp_recovery = None;
    if peer.carrier != PeerCarrier::Tcp {
        return;
    }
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

/// Checks whether `peer.conn`'s inner AEAD `frame_rx` (`frames`, sampled outside the `PeerMuxState`
/// lock) has advanced past the last confirmed UDP count or any pending `Tcp -> Udp` recovery
/// baseline (`CRYPTO-06`).
fn confirm_peer_udp_state(
    peer: &mut MuxPeer,
    frames: u64,
    tcp_mode: TcpFallbackMode,
    counters: &TcpFallbackCounters,
) {
    if peer.conn.is_none() {
        return;
    }
    if peer.carrier == PeerCarrier::Udp && peer.saw_udp_rx_since_poll {
        peer.saw_udp_rx_since_poll = false;
        if frames > peer.last_confirmed_udp_rx_frames {
            peer.last_confirmed_udp_rx_frames = frames;
            peer.udp_unanswered_since = None;
        }
    }
    if let Some((src_addr, baseline)) = peer.pending_udp_recovery
        && baseline.advanced_past(frames)
    {
        if peer.carrier == PeerCarrier::Tcp && tcp_mode != TcpFallbackMode::Force {
            promote_tcp_to_udp(peer, src_addr, frames, counters);
        } else {
            peer.pending_udp_recovery = None;
        }
    }
    peer.sync_pending_flag();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyOutcome {
    Accepted,
    BadTag,
    Replay,
    MalformedInitial,
}

fn try_verify_and_record_udp(
    peer: &mut MuxPeer,
    src_addr: SocketAddr,
    header: &[u8; WIRE_HEADER_LEN],
    quic_payload: &[u8],
    check_replay_tag: bool,
    tcp_mode: TcpFallbackMode,
    needs_sample: &mut bool,
) -> VerifyOutcome {
    let Some(stealth) = peer.stealth.as_ref() else {
        return VerifyOutcome::BadTag;
    };
    let is_long_header = quic_payload.first().is_some_and(|b| (b & 0x80) != 0);
    let cipher = &stealth.udp_rx;
    let replay = &mut peer.udp_replay;
    let Some((seq, got_tag)) = cipher.unmask_seq(header) else {
        return VerifyOutcome::BadTag;
    };
    // Fast-path replay rejection before full-payload `AES-256-GCM-SIV`; `replay.record` runs ONLY
    // after constant-time tag verification and QUIC header sanity validation succeed.
    if !replay.accepts(seq, is_long_header) {
        if check_replay_tag && cipher.verify_tag(seq, &got_tag, quic_payload) {
            return VerifyOutcome::Replay;
        }
        return VerifyOutcome::BadTag;
    }
    if !cipher.verify_tag(seq, &got_tag, quic_payload) {
        return VerifyOutcome::BadTag;
    }
    if !validate_quic_header(quic_payload) {
        return VerifyOutcome::MalformedInitial;
    }
    if !replay.record(seq, is_long_header, false) {
        return VerifyOutcome::Replay;
    }
    record_accepted_udp_state(peer, src_addr, is_long_header, tcp_mode, needs_sample);
    VerifyOutcome::Accepted
}

#[cfg(test)]
fn try_verify_and_record_tcp(
    peer: &mut MuxPeer,
    header: &[u8; WIRE_HEADER_LEN],
    quic_payload: &[u8],
) -> VerifyOutcome {
    let Some(stealth) = peer.stealth.as_ref() else {
        return VerifyOutcome::BadTag;
    };
    let is_long_header = quic_payload.first().is_some_and(|b| (b & 0x80) != 0);
    let cipher = &stealth.tcp_rx;
    let replay = &mut peer.tcp_replay;
    let Some((seq, got_tag)) = cipher.unmask_seq(header) else {
        return VerifyOutcome::BadTag;
    };
    if !replay.accepts(seq, is_long_header) {
        if cipher.verify_tag(seq, &got_tag, quic_payload) {
            return VerifyOutcome::Replay;
        }
        return VerifyOutcome::BadTag;
    }
    if !cipher.verify_tag(seq, &got_tag, quic_payload) {
        return VerifyOutcome::BadTag;
    }
    if !validate_quic_header(quic_payload) {
        return VerifyOutcome::MalformedInitial;
    }
    if !replay.record(seq, is_long_header, false) {
        return VerifyOutcome::Replay;
    }
    VerifyOutcome::Accepted
}

fn record_accepted_udp_state(
    peer: &mut MuxPeer,
    src_addr: SocketAddr,
    is_long_header: bool,
    tcp_mode: TcpFallbackMode,
    needs_sample: &mut bool,
) {
    if peer.conn.is_some() {
        // Record outer-authenticated UDP arrival on the hot path without sampling `conn.stats()`;
        // `poll_tcp_actions` confirms inner QUIC AEAD `frame_rx` advancement every supervisor tick
        // before clearing `udp_unanswered_since` (`CRYPTO-06`), eliminating per-burst lock/alloc
        // ping-pong when `tcp_fallback = auto`.
        if peer.carrier == PeerCarrier::Udp {
            peer.saw_udp_rx_since_poll = true;
        } else if tcp_mode != TcpFallbackMode::Force && peer.pending_udp_recovery.is_none() {
            peer.pending_udp_recovery = Some((src_addr, RxBaseline::Unsampled));
            *needs_sample = true;
        }
    }
    if is_long_header {
        peer.pending_handshake = Some(src_addr);
    }
    if peer.endpoint.is_none_or(|ep| !same_endpoint(ep, src_addr)) {
        let baseline = if peer.conn.is_some() {
            *needs_sample = true;
            RxBaseline::Unsampled
        } else {
            RxBaseline::Sampled(0)
        };
        peer.pending_roam = Some((src_addr, baseline));
    } else {
        peer.pending_roam = None;
    }
    peer.sync_pending_flag();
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
        let hdr_1 = peer_keys.udp_tx.seal_header(10, &valid_short);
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
        let hdr_2 = peer_keys.udp_tx.seal_header(11, &malformed_initial);
        assert_eq!(
            mux.authenticate_inbound(peer_addr, &hdr_2, &malformed_initial, InboundCarrier::Udp),
            Err(RejectReason::MalformedInitial)
        );
    }

    #[test]
    fn tcp_carrier_frame_is_strictly_bound_to_upgrade_peer_key() {
        let local_secret = WgSecretKey::from_bytes(&[0x11; 32]);
        let victim_secret = WgSecretKey::from_bytes(&[0x22; 32]);
        let rogue_secret = WgSecretKey::from_bytes(&[0x33; 32]);
        let victim_pub = victim_secret.public_key();
        let rogue_pub = rogue_secret.public_key();
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 443);

        let mut mux = PeerMuxState::new(&local_secret);
        let (victim_slot, _) = mux.upsert(victim_pub, None);
        let (_rogue_slot, _) = mux.upsert(rogue_pub, None);
        let victim_keys = PeerStealthKeys::derive(&victim_secret, local_secret.public_key()).expect("dh vic");
        let rogue_keys = PeerStealthKeys::derive(&rogue_secret, local_secret.public_key()).expect("dh rogue");

        let payload = [0x40_u8; 48];
        let victim_hdr = victim_keys.tcp_tx.seal_header(1, &payload);
        // Frame sealed by victim arriving on rogue's TCP session MUST fail channel binding!
        assert_eq!(
            mux.authenticate_inbound(
                src,
                &victim_hdr,
                &payload,
                InboundCarrier::Tcp { peer_key: rogue_pub },
            ),
            Err(RejectReason::BadStealthTag)
        );
        // Same frame arriving on victim's own TCP session succeeds and maps to victim_slot.
        assert_eq!(
            mux.authenticate_inbound(
                src,
                &victim_hdr,
                &payload,
                InboundCarrier::Tcp { peer_key: victim_pub },
            ),
            Ok(virtual_peer_addr(victim_slot))
        );
        // Frame sealed by rogue on victim's TCP session also fails.
        let rogue_hdr = rogue_keys.tcp_tx.seal_header(1, &payload);
        assert_eq!(
            mux.authenticate_inbound(
                src,
                &rogue_hdr,
                &payload,
                InboundCarrier::Tcp { peer_key: victim_pub },
            ),
            Err(RejectReason::BadStealthTag)
        );
    }

    #[test]
    fn install_tcp_session_applies_deterministic_simultaneous_open_tie_breaker() {
        let alpha_secret = WgSecretKey::from_bytes(&[0x11; 32]);
        let beta_secret = WgSecretKey::from_bytes(&[0x22; 32]);
        let alpha_pub = alpha_secret.public_key();
        let beta_pub = beta_secret.public_key();
        let (low_secret, high_pub) = if alpha_pub < beta_pub {
            (alpha_secret, beta_pub)
        } else {
            (beta_secret, alpha_pub)
        };
        let (high_secret, low_pub) = if alpha_pub < beta_pub {
            (WgSecretKey::from_bytes(&[0x22; 32]), alpha_pub)
        } else {
            (WgSecretKey::from_bytes(&[0x11; 32]), beta_pub)
        };

        let now = Instant::now();
        // On the node with smaller local_key: outbound (initiated_by_us = true) wins over inbound.
        let mut mux_low = PeerMuxState::new(&low_secret);
        mux_low.upsert(high_pub, None);
        let (outbound_low, _rx_out_low) = mpsc::channel(4);
        let (inbound_low, _rx_in_low) = mpsc::channel(4);
        assert!(
            mux_low
                .install_tcp_session(high_pub, outbound_low, true, now)
                .is_some()
        );
        assert!(
            mux_low
                .install_tcp_session(high_pub, inbound_low, false, now)
                .is_none(),
            "inbound must lose tie-breaker when local_key < peer_key"
        );

        // On the node with larger local_key: inbound (initiated_by_us = false) wins over outbound.
        let mut mux_high = PeerMuxState::new(&high_secret);
        mux_high.upsert(low_pub, None);
        let (outbound_high, _rx_out_high) = mpsc::channel(4);
        let (inbound_high, _rx_in_high) = mpsc::channel(4);
        assert!(
            mux_high
                .install_tcp_session(low_pub, outbound_high, true, now)
                .is_some()
        );
        assert!(
            mux_high
                .install_tcp_session(low_pub, inbound_high, false, now)
                .is_some(),
            "inbound must supersede outbound when peer_key < local_key"
        );
    }

    #[test]
    fn lock_free_commit_rejects_same_batch_replay_and_toctou_peer_removal_or_reupsert() {
        let local_sk = WgSecretKey::from_bytes(&[0x11; 32]);
        let peer_sk = WgSecretKey::from_bytes(&[0x22; 32]);
        let peer_pub = peer_sk.public_key();
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51_822);

        let mut mux = PeerMuxState::new(&local_sk);
        let (slot1, _) = mux.upsert(peer_pub, Some(peer_addr));
        let peer_keys = PeerStealthKeys::derive(&peer_sk, local_sk.public_key()).expect("dh");
        let payload = [0x40_u8; 64];

        // 1. Two identical copies verified lock-free in the same batch: first commits, second is Replay.
        let hdr1 = peer_keys.udp_tx.seal_header(100, &payload);
        let snap1 = mux.lookup_udp_rx_peer(peer_addr).expect("snapshot 1");
        assert_eq!(snap1.slot, slot1);
        let (seq, is_lh, hdr_ok) = verify_rx_lock_free(&snap1.cipher, &hdr1, &payload).expect("valid");
        assert_eq!(
            mux.commit_verified_udp(&snap1, peer_addr, seq, is_lh, hdr_ok),
            Ok(virtual_peer_addr(slot1))
        );
        assert_eq!(
            mux.commit_verified_udp(&snap1, peer_addr, seq, is_lh, hdr_ok),
            Err(CommitPreVerifiedErr::Replay)
        );

        // 2. Peer removed between Lock #1 snapshot and Lock #2 commit -> StaleSnapshot (rejected).
        let hdr2 = peer_keys.udp_tx.seal_header(101, &payload);
        let snap2 = mux.lookup_udp_rx_peer(peer_addr).expect("snapshot 2");
        let (seq2, is_lh2, hdr_ok2) = verify_rx_lock_free(&snap2.cipher, &hdr2, &payload).expect("valid");
        mux.remove(&peer_pub);
        assert_eq!(
            mux.commit_verified_udp(&snap2, peer_addr, seq2, is_lh2, hdr_ok2),
            Err(CommitPreVerifiedErr::StaleSnapshot)
        );

        // 3. Peer re-upserted (fresh slot + fresh cipher) between Lock #1 and Lock #2 -> StaleSnapshot.
        let (slot2, _) = mux.upsert(peer_pub, Some(peer_addr));
        assert_ne!(slot1, slot2);
        assert_eq!(
            mux.commit_verified_udp(&snap2, peer_addr, seq2, is_lh2, hdr_ok2),
            Err(CommitPreVerifiedErr::StaleSnapshot)
        );

        // Fresh snapshot for the new slot commits cleanly.
        let snap3 = mux.lookup_udp_rx_peer(peer_addr).expect("snapshot 3");
        assert_eq!(snap3.slot, slot2);
        assert_eq!(
            mux.commit_verified_udp(&snap3, peer_addr, seq2, is_lh2, hdr_ok2),
            Ok(virtual_peer_addr(slot2))
        );
    }
}
