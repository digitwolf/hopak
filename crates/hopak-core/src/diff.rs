//! The netmap differ (DESIGN.md sections 5.2 and 12.2): from two netmaps to the ordered list of peer
//! operations that turns a device holding the first into one holding the second.

use hopak_proto::WgPublicKey;
use hopak_trust::Psk;

use crate::backend::{DeviceId, PeerOp, PeerStats};
use crate::net::IpNet;
use crate::netmap::{Device, Keepalive, Netmap, Peer};

/// The operations that bring device `dev` from what `old` says to what `new` says, in the order in which
/// they must be applied (DESIGN.md sections 5.2 and 12.2).
///
/// `old` is the netmap the device was last brought to, or `None` when nothing is known of the device: at
/// start, every peer of `new` is then upserted. A device that `new` does not have (the spoke device of a
/// node that is no gateway any more) loses every peer.
///
/// # The order
///
/// An address is the allowed address of one peer at a time, and a backend need not take a prefix away
/// from the peer that holds it (GotaTun does not). The list is therefore in three parts, each in the order
/// of the peers' keys:
///
/// 1. [`PeerOp::Remove`] for every peer of `old` that `new` does not hold.
/// 2. The shrinking [`PeerOp::Upsert`] of every peer that loses an address. A peer that also gains one is
///    first cut to the addresses it keeps, and gets the rest in part 3.
/// 3. Everything that takes nothing away: the [`PeerOp::Upsert`] that creates a peer or gives one more
///    addresses or another preshared key, and the [`PeerOp::SetKeepalive`] of a peer of which only the
///    keepalive changed.
///
/// After part 2 no peer holds an address it does not also hold in `new`, and during part 3 every peer
/// holds only addresses that `new` gives it. So at no point of the list is an address on two peers,
/// whichever way addresses move between them: a rekeyed node, an invite that became a member, a spoke
/// that changed its gateway.
///
/// # Endpoints and keepalives
///
/// The differ knows no paths. It never writes the endpoint of an existing peer: it emits no
/// [`PeerOp::SetEndpoint`], and only an `Upsert` that creates a peer carries an `initial_endpoint`, the
/// peer's first static candidate that is an address ([`Peer::initial_endpoint`]). With `old` as `None` it
/// cannot tell which peers exist, so every `Upsert` carries one, and the backend ignores it for a peer it
/// already holds. That is the restart of section 5.2; [`prune`] gives its other half.
///
/// The list is meant to pass through the path manager, which owns what the differ lacks: it fills the
/// `initial_endpoint` of a new peer without a usable static candidate (a relay handle, a resolved name or
/// the cached endpoint; section 6.1, case a) and the keepalive of a peer whose keepalive follows its path
/// ([`Keepalive::ByPath`]), for which the differ writes 0. One shape of the list must not reach a kernel
/// device as it is: a creating `Upsert` with a keepalive and no endpoint, which the differ emits for a
/// static peer whose candidates are all names. Such a peer would build a handshake initiation, drop it and
/// be rate-limited for 5 s (section 5.2), so the path manager gives it an endpoint first.
pub fn diff(dev: DeviceId, old: Option<&Netmap>, new: &Netmap) -> Vec<PeerOp> {
    let old = old.and_then(|netmap| netmap.device(dev));
    let new = new.device(dev);
    let was = |key: WgPublicKey| old.and_then(|device| device.peer(&key));
    let stays = |key: WgPublicKey| new.is_some_and(|device| device.peer(&key).is_some());
    let old_peers = old.map(Device::peers).unwrap_or(&[]);
    let new_peers = new.map(Device::peers).unwrap_or(&[]);

    let gone = old_peers.iter().filter(|peer| !stays(peer.key()));
    let mut ops: Vec<PeerOp> = gone.map(|peer| PeerOp::Remove { key: peer.key() }).collect();
    for peer in new_peers {
        if let Some(before) = was(peer.key())
            && loses(before, peer)
        {
            // Every address the peer keeps, and none that it only gains: those may still be on the peer
            // that loses them further down this part of the list.
            let kept = peer.allowed_ips().iter().filter(|net| holds(before, **net));
            ops.push(upsert(peer, kept.copied().collect(), false));
        }
    }
    for peer in new_peers {
        let Some(before) = was(peer.key()) else {
            ops.push(upsert(peer, peer.allowed_ips().to_vec(), true));
            continue;
        };
        if gains(before, peer)
            || (!loses(before, peer) && before.spoke_auth_state() != peer.spoke_auth_state())
        {
            ops.push(upsert(peer, peer.allowed_ips().to_vec(), false));
        } else if !loses(before, peer) && writes_keepalive(before.keepalive(), peer.keepalive()) {
            ops.push(PeerOp::SetKeepalive {
                key: peer.key(),
                keepalive_s: peer.keepalive().initial_s(),
            });
        }
    }
    ops
}

/// The removals that begin a restart beside a live device (DESIGN.md section 5.2): one
/// [`PeerOp::Remove`] for every peer in the snapshot `live` of device `dev` that `netmap` does not hold,
/// in the order of the keys.
///
/// An agent that starts beside a device whose sessions outlived it configures the device, applies this
/// list and then `diff(dev, None, netmap)`, which upserts the peers of the netmap and writes no endpoint
/// of a peer that exists. The kernel, the one backend whose devices outlive the agent, moves a prefix to
/// the peer that is given it, so the order of those upserts does not matter there.
pub fn prune(dev: DeviceId, live: &[PeerStats], netmap: &Netmap) -> Vec<PeerOp> {
    let wanted = netmap.device(dev);
    let foreign = live
        .iter()
        .map(|stats| stats.key)
        .filter(|key| wanted.is_none_or(|device| device.peer(key).is_none()));
    let mut foreign: Vec<WgPublicKey> = foreign.collect();
    foreign.sort_unstable();
    foreign.dedup();
    foreign.into_iter().map(|key| PeerOp::Remove { key }).collect()
}

/// Whether `net` is among the allowed addresses of `peer`, which are in rising order.
fn holds(peer: &Peer, net: IpNet) -> bool {
    peer.allowed_ips().binary_search(&net).is_ok()
}

/// Whether the peer has an allowed address before that it does not have after.
fn loses(before: &Peer, after: &Peer) -> bool {
    before.allowed_ips().iter().any(|net| !holds(after, *net))
}

/// Whether the peer has an allowed address after that it did not have before.
fn gains(before: &Peer, after: &Peer) -> bool {
    after.allowed_ips().iter().any(|net| !holds(before, *net))
}

/// Whether the keepalive of an existing peer must be written when nothing else about it changed.
///
/// A fixed interval is on the device as the netmap named it, so only another number is written. An
/// interval that followed the path is whatever the path manager made it, so a fixed one that replaces it
/// is always written.
fn writes_keepalive(before: Keepalive, after: Keepalive) -> bool {
    match (before, after) {
        (Keepalive::Fixed { keepalive_s }, after) => keepalive_s != after.initial_s(),
        (Keepalive::ByPath, Keepalive::Fixed { .. }) => true,
        (Keepalive::ByPath, Keepalive::ByPath) => false,
    }
}

/// The `Upsert` that gives `peer` these allowed addresses, with the peer's preshared key and keepalive.
fn upsert(peer: &Peer, allowed_ips: Vec<IpNet>, creates: bool) -> PeerOp {
    PeerOp::Upsert {
        key: peer.key(),
        // The backend is handed a key of its own, which it wipes when the operation is dropped.
        psk: peer.psk().map(|psk| Psk::from_bytes(psk.expose_bytes())),
        allowed_ips,
        keepalive_s: peer.keepalive().initial_s(),
        initial_endpoint: if creates { peer.initial_endpoint() } else { None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn fixed(keepalive_s: u16) -> Keepalive {
        Keepalive::Fixed { keepalive_s }
    }

    #[test]
    fn a_fixed_keepalive_is_written_when_its_number_changes() {
        assert!(writes_keepalive(fixed(0), fixed(25)));
        assert!(writes_keepalive(fixed(25), fixed(0)));
        assert!(!writes_keepalive(fixed(25), fixed(25)));
        assert!(!writes_keepalive(fixed(0), fixed(0)));
    }

    #[test]
    fn a_keepalive_that_starts_to_follow_the_path_starts_from_none() {
        assert!(writes_keepalive(fixed(25), Keepalive::ByPath));
        assert!(!writes_keepalive(fixed(0), Keepalive::ByPath));
    }

    #[test]
    fn a_keepalive_that_followed_the_path_is_always_overwritten_by_a_fixed_one() {
        // The device may hold whatever the path manager last set.
        assert!(writes_keepalive(Keepalive::ByPath, fixed(0)));
        assert!(writes_keepalive(Keepalive::ByPath, fixed(25)));
        assert!(!writes_keepalive(Keepalive::ByPath, Keepalive::ByPath));
    }
}
