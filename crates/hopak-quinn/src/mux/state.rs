//! Per-peer physical path, virtual slot, and stealth authentication table for [`super::PeerMuxSocket`].

use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hopak_proto::WgPublicKey;
use hopak_trust::WgSecretKey;
use quinn::{Connection, ConnectionStats};

use crate::mux::stealth::{PeerStealthCipher, PeerStealthKeys, ReplayWindow, WIRE_HEADER_LEN};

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
}

/// Mutable routing and stealth-authentication table shared between [`super::PeerMuxSocket`] and
/// [`crate::QuinnBackend`].
#[derive(Debug)]
pub(crate) struct PeerMuxState {
    local_secret: WgSecretKey,
    next_slot: u32,
    by_key: BTreeMap<WgPublicKey, MuxPeer>,
    by_slot: BTreeMap<u32, WgPublicKey>,
    /// Fast endpoint index mapping normalized active physical endpoints back to their `WgPublicKey`.
    by_addr: BTreeMap<SocketAddr, WgPublicKey>,
}

impl PeerMuxState {
    pub(crate) fn new(local_secret: &WgSecretKey) -> Self {
        Self {
            local_secret: WgSecretKey::from_bytes(local_secret.expose_bytes()),
            next_slot: 1,
            by_key: BTreeMap::new(),
            by_slot: BTreeMap::new(),
            by_addr: BTreeMap::new(),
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
            peer.endpoint = new_ep;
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
            },
        );
        (slot, has_pending_roam)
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

    pub(crate) fn clear_pending_handshake(&mut self, key: &WgPublicKey) {
        if let Some(peer) = self.by_key.get_mut(key) {
            peer.pending_handshake = None;
        }
    }

    /// Reserves `count` consecutive monotonic sequence numbers and returns the starting `seq`,
    /// destination, and pre-expanded stealth TX cipher in one lock with zero syscalls.
    pub(crate) fn prepare_outbound(
        &mut self,
        virtual_dst: SocketAddr,
        is_long_header: bool,
        count: u64,
    ) -> Option<(SocketAddr, Arc<PeerStealthCipher>, u64)> {
        let slot = slot_from_virtual(virtual_dst)?;
        let peer_key = *self.by_slot.get(&slot)?;
        let peer = self.by_key.get_mut(&peer_key)?;
        let dest = if is_long_header {
            peer.pending_handshake.or(peer.endpoint)?
        } else {
            peer.endpoint?
        };
        let stealth = peer.stealth.as_ref()?;
        let step = count.max(1);
        let first_seq = peer.tx_seq.saturating_add(1);
        peer.tx_seq = peer.tx_seq.saturating_add(step);
        Some((dest, Arc::clone(&stealth.tx), first_seq))
    }

    /// Authenticates an inbound UDP packet against authorized peers' static-DH keys + anti-replay.
    ///
    /// Uses the `by_addr` index for `O(log n)` steady-state lookup, falling back to remaining
    /// authorized peers only on cold handshakes or address roams.
    pub(crate) fn authenticate_inbound(
        &mut self,
        src_addr: SocketAddr,
        header: &[u8; WIRE_HEADER_LEN],
        quic_payload: &[u8],
    ) -> Option<SocketAddr> {
        let fast_key = self.by_addr.get(&src_addr).copied().or_else(|| {
            self.by_key
                .values()
                .find(|p| p.pending_handshake.is_some_and(|ep| same_endpoint(ep, src_addr)))
                .map(|p| p.key)
        });

        if let Some(key) = fast_key
            && let Some(peer) = self.by_key.get_mut(&key)
            && try_verify_and_record(peer, src_addr, header, quic_payload)
        {
            return Some(virtual_peer_addr(peer.slot));
        }

        for (key, peer) in &mut self.by_key {
            if Some(*key) == fast_key {
                continue;
            }
            if try_verify_and_record(peer, src_addr, header, quic_payload) {
                return Some(virtual_peer_addr(peer.slot));
            }
        }
        None
    }

    /// Commits a pending inbound roam once `conn`'s AEAD-authenticated `frame_rx` has risen past the
    /// baseline sampled when the packet arrived (`C1`).
    pub(crate) fn confirm_authenticated_rx(&mut self, key: WgPublicKey) -> Option<SocketAddr> {
        let promoted = {
            let peer = self.by_key.get_mut(&key)?;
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
        self.by_key.get(&key).and_then(|peer| peer.endpoint)
    }

    /// Installs the live mTLS `quinn::Connection` into `MuxPeer` upon handshake completion.
    pub(crate) fn on_handshake_complete(
        &mut self,
        key: WgPublicKey,
        conn: Connection,
        initiated_by_peer: bool,
    ) {
        let new_ep = {
            let Some(peer) = self.by_key.get_mut(&key) else {
                return;
            };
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
            chosen
        };
        if let Some(addr) = new_ep {
            self.set_peer_endpoint(key, Some(addr));
        }
    }
}

fn try_verify_and_record(
    peer: &mut MuxPeer,
    src_addr: SocketAddr,
    header: &[u8; WIRE_HEADER_LEN],
    quic_payload: &[u8],
) -> bool {
    let Some(stealth) = peer.stealth.as_ref() else {
        return false;
    };
    let Some((seq, got_tag)) = stealth.rx.unmask_seq(header) else {
        return false;
    };
    // Fast-path replay rejection before full-payload AES-256-GMAC; `replay.record` runs ONLY after
    // constant-time tag verification succeeds below.
    if !peer.replay.accepts(seq) {
        return false;
    }
    if !stealth.rx.verify_tag(seq, &got_tag, quic_payload) {
        return false;
    }
    if !peer.replay.record(seq) {
        return false;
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
    true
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
    use super::*;

    #[test]
    fn virtual_addr_slot_roundtrip() {
        for slot in [1_u32, 42, 65_535, 0x0102_0304] {
            let vaddr = virtual_peer_addr(slot);
            assert_eq!(slot_from_virtual(vaddr), Some(slot));
        }
    }
}
