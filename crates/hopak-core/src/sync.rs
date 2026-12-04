//! Keeping one device in step with the netmap when an `apply` fails (DESIGN.md sections 5.2 and 12.2).
//!
//! [`diff`] gives the operations for a device that holds the old netmap. The port does not promise what a
//! list that failed left behind, and a snapshot shows which peers exist but not their allowed addresses, so
//! after a failure no difference starts from the truth. [`DeviceSync`] is the driver's record of what it
//! knows about one device, and the one source of the lists it applies there.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hopak_proto::WgPublicKey;
use hopak_trust::Psk;

use crate::backend::{DeviceId, PeerOp, PeerStats};
use crate::diff::{diff, prune};
use crate::error::WgError;
use crate::net::IpNet;
use crate::netmap::{Device, Netmap};

/// For each peer, every address it may hold on the device.
type Possible = BTreeMap<WgPublicKey, BTreeSet<IpNet>>;

/// What the driver knows of one WireGuard device, and the operations that bring it to the netmap
/// (DESIGN.md section 12.2).
///
/// The driver asks it for each list it applies to the device and tells it how the `apply` ended:
///
/// 1. [`Self::ops`] with the netmap the device is to hold and, when the driver has one, a fresh snapshot
///    of the device.
/// 2. The driver applies the list, after the path manager has filled in what the differ leaves to it.
/// 3. [`Self::applied`] with the outcome.
///
/// While every `apply` succeeds the lists are those of [`diff`] from the netmap applied last. A snapshot
/// that shows a peer the netmap applied last does not hold, as after a `Remove` that was lost without an
/// error, adds its removal to the front of the list ([`prune`]).
///
/// After an `apply` that failed the device counts as unknown, and the next list brings it back as at a
/// restart (section 5.2): it needs a snapshot, and it is [`prune`] of that snapshot, then the shrinking
/// `Upsert` of every peer that may still hold an address another peer is to get, then
/// `diff(dev, None, netmap)`. The middle part is what a backend that takes no prefix from another peer
/// needs, such as GotaTun's (section 5.2): the helper remembers every address it ever gave a peer since the
/// device was last known, so it can take those away first. A snapshot that lacks a peer the netmap applied
/// last, or shows one the netmap holds that the device should not have, makes the device unknown as well.
///
/// At start nothing is known, and the first list is the restart of section 5.2: [`prune`] and then
/// `diff(dev, None, netmap)`. The kernel, whose devices outlive the agent, moves a prefix to the peer that
/// is given it, so that list needs no shrinking part; the userspace engine starts empty. A snapshot in
/// which every peer is one the list removes, as that of an empty device, leaves nothing unknown: if the
/// list fails, the record knows what each peer may hold from the list itself.
///
/// The lists keep the differ's promises: no list puts an address on two peers at any point, given a
/// device that holds no more than the helper believes it may, and no list writes the endpoint of a peer
/// that exists. The helper assumes that it is the only writer of the device's peers, their endpoints and
/// keepalives aside.
///
/// # Example
///
/// ```
/// use std::sync::Arc;
///
/// use hopak_core::{DeviceId, DeviceSync, Netmap, PeerOp, PeerStats, WgError};
///
/// /// One step of a driver: `apply` and `snapshot` stand for the backend's methods.
/// fn step(
///     sync: &mut DeviceSync,
///     netmap: &Arc<Netmap>,
///     snapshot: impl Fn() -> Vec<PeerStats>,
///     apply: impl Fn(&[PeerOp]) -> Result<(), WgError>,
/// ) {
///     // An unknown device needs a snapshot before anything is applied to it.
///     let ops = match sync.ops(netmap, None) {
///         Some(ops) => ops,
///         None => sync.ops(netmap, Some(&snapshot())).unwrap_or_default(),
///     };
///     let outcome = apply(&ops);
///     sync.applied(&outcome);
/// }
///
/// // At start nothing is known of the device.
/// let sync = DeviceSync::new(DeviceId::Mesh);
/// assert!(!sync.is_known());
/// ```
#[derive(Debug, Clone)]
pub struct DeviceSync {
    dev: DeviceId,
    known: Known,
    pending: Option<Pending>,
}

/// What is known of the device.
#[derive(Debug, Clone)]
enum Known {
    /// The device holds this netmap's device: the last list was applied without an error.
    Applied(Arc<Netmap>),
    /// The device is unknown. With `Some`, every address each peer may hold is known; with `None`
    /// nothing is, as at start.
    Unknown(Option<Possible>),
}

/// A list handed out and not yet reported on.
#[derive(Debug, Clone)]
struct Pending {
    /// The netmap the list brings the device to.
    netmap: Arc<Netmap>,
    /// What each peer may hold if the list fails, applied in part or not at all.
    possible: Option<Possible>,
}

impl DeviceSync {
    /// The record of device `dev` at start, when nothing is known of it: the first list needs a snapshot.
    pub fn new(dev: DeviceId) -> Self {
        Self {
            dev,
            known: Known::Unknown(None),
            pending: None,
        }
    }

    /// The device this record is about.
    #[inline]
    pub fn device(&self) -> DeviceId {
        self.dev
    }

    /// Whether the device is known to hold the netmap applied last. When it is not, the next list needs a
    /// snapshot.
    pub fn is_known(&self) -> bool {
        matches!(self.known, Known::Applied(_)) && self.pending.is_none()
    }

    /// The operations that bring the device to `netmap`, in the order in which they must be applied, or
    /// `None` when the device is unknown and `live` holds no snapshot: the driver takes one and asks again.
    ///
    /// `live` is a snapshot of the device taken after the last list was applied, if the driver has one.
    /// The list passes through the path manager as the differ's does ([`diff`]). A list that was handed out
    /// and not reported on with [`Self::applied`] counts as failed.
    pub fn ops(&mut self, netmap: &Arc<Netmap>, live: Option<&[PeerStats]>) -> Option<Vec<PeerOp>> {
        if self.pending.is_some() {
            self.applied(&Err(WgError::Busy));
        }
        let dev = self.dev;
        let ops = match (&self.known, live) {
            (Known::Applied(old), None) => diff(dev, Some(old), netmap),
            (Known::Applied(old), Some(live)) => {
                if diverged(old.device(dev), netmap.device(dev), live) {
                    restart(dev, Some(&possible_of(old.device(dev))), live, netmap)
                } else {
                    let mut ops = prune(dev, live, netmap);
                    let removed: BTreeSet<WgPublicKey> = ops.iter().map(PeerOp::key).collect();
                    let rest = diff(dev, Some(old), netmap);
                    let rest = rest.into_iter();
                    ops.extend(rest.filter(|op| !(is_remove(op) && removed.contains(&op.key()))));
                    ops
                }
            }
            (Known::Unknown(_), None) => return None,
            (Known::Unknown(possible), Some(live)) => restart(dev, possible.as_ref(), live, netmap),
        };
        if ops.is_empty() {
            self.known = Known::Applied(Arc::clone(netmap));
            return Some(ops);
        }
        let before = match (&self.known, live) {
            (Known::Applied(old), _) => Some(possible_of(old.device(dev))),
            (Known::Unknown(Some(possible)), _) => Some(possible.clone()),
            // Nothing is known of what the peers hold, but a snapshot in which every peer is one the list
            // removes leaves nothing to know: the device holds what the list gives it, in part or whole.
            (Known::Unknown(None), Some(live)) if prune(dev, live, netmap).len() == distinct(live) => {
                Some(Possible::new())
            }
            (Known::Unknown(None), _) => None,
        };
        self.pending = Some(Pending {
            netmap: Arc::clone(netmap),
            possible: before.map(|possible| with_upserts(possible, &ops)),
        });
        Some(ops)
    }

    /// Records how the `apply` of the list [`Self::ops`] gave last ended. Nothing happens if no list is
    /// pending, as after an empty one.
    ///
    /// An `Err` of any kind makes the device unknown: the port does not promise whether a list that failed
    /// was applied in part (DESIGN.md section 5.2), and the next list brings the device back from what it
    /// may hold.
    pub fn applied(&mut self, outcome: &Result<(), WgError>) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        self.known = match outcome {
            Ok(()) => Known::Applied(pending.netmap),
            Err(_) => Known::Unknown(pending.possible),
        };
    }
}

/// Whether a snapshot shows a device that is not the one `old` describes, in a way a removal does not
/// mend: a peer of `old` is missing, or a peer that `new` holds and `old` does not exists.
fn diverged(old: Option<&Device>, new: Option<&Device>, live: &[PeerStats]) -> bool {
    let old_peers = old.map(Device::peers).unwrap_or(&[]);
    let present: BTreeSet<WgPublicKey> = live.iter().map(|stats| stats.key).collect();
    let lost = old_peers.iter().any(|peer| !present.contains(&peer.key()));
    let in_old = |key: &WgPublicKey| old.is_some_and(|device| device.peer(key).is_some());
    let in_new = |key: &WgPublicKey| new.is_some_and(|device| device.peer(key).is_some());
    let stray = present.iter().any(|key| in_new(key) && !in_old(key));
    lost || stray
}

/// Every address each peer of a device that holds `device` holds.
fn possible_of(device: Option<&Device>) -> Possible {
    let peers = device.map(Device::peers).unwrap_or(&[]).iter();
    let possible = peers.map(|peer| (peer.key(), peer.allowed_ips().iter().copied().collect()));
    possible.collect()
}

/// What each peer may hold once `ops` was applied in any part: what it may hold now, and every address an
/// `Upsert` of the list gives it.
fn with_upserts(mut possible: Possible, ops: &[PeerOp]) -> Possible {
    for op in ops {
        if let PeerOp::Upsert { key, allowed_ips, .. } = op {
            possible.entry(*key).or_default().extend(allowed_ips);
        }
    }
    possible
}

/// The number of peers a snapshot shows.
fn distinct(live: &[PeerStats]) -> usize {
    live.iter().map(|stats| stats.key).collect::<BTreeSet<_>>().len()
}

fn is_remove(op: &PeerOp) -> bool {
    match op {
        PeerOp::Remove { .. } => true,
        PeerOp::Upsert { .. }
        | PeerOp::SetKeepalive { .. }
        | PeerOp::SetEndpoint { .. }
        | PeerOp::SetEndpointIf { .. } => false,
    }
}

/// The list that brings an unknown device to `netmap` (DESIGN.md sections 5.2 and 12.2): the removals of
/// [`prune`], the shrinking `Upsert` of every peer that may hold an address it is not to keep, and
/// `diff(dev, None, netmap)`.
///
/// A peer that exists and may hold an address it is not to keep is cut to the addresses of its own in
/// the netmap that no other peer of the device may hold. That takes nothing from another peer, and once
/// every such peer is cut, each peer holds addresses of its own only, so the upserts of the differ put no
/// address on two peers. With `possible` absent, or silent about a peer the snapshot shows, nothing is
/// known to shrink, and the list is the restart's.
fn restart(dev: DeviceId, possible: Option<&Possible>, live: &[PeerStats], netmap: &Netmap) -> Vec<PeerOp> {
    let mut ops = prune(dev, live, netmap);
    let wanted = netmap.device(dev);
    let staying: BTreeSet<WgPublicKey> = live
        .iter()
        .map(|stats| stats.key)
        .filter(|key| wanted.is_some_and(|device| device.peer(key).is_some()))
        .collect();
    let known = possible.filter(|possible| staying.iter().all(|key| possible.contains_key(key)));
    if let (Some(possible), Some(device)) = (known, wanted) {
        // How many of the peers that stay may hold each address.
        let mut holders: BTreeMap<IpNet, usize> = BTreeMap::new();
        let held = staying.iter().filter_map(|key| possible.get(key));
        for net in held.flatten() {
            *holders.entry(*net).or_default() += 1;
        }
        for peer in device.peers().iter().filter(|peer| staying.contains(&peer.key())) {
            let Some(may_hold) = possible.get(&peer.key()) else {
                continue;
            };
            if may_hold
                .iter()
                .all(|net| peer.allowed_ips().binary_search(net).is_ok())
            {
                continue;
            }
            // Its own addresses that it may hold and that no other peer may.
            let alone = |net: &&IpNet| may_hold.contains(*net) && holders.get(*net) == Some(&1);
            let kept = peer.allowed_ips().iter().filter(alone).copied().collect();
            ops.push(PeerOp::Upsert {
                key: peer.key(),
                // The backend is handed a key of its own, which it wipes when the operation is dropped.
                psk: peer.psk().map(|psk| Psk::from_bytes(psk.expose_bytes())),
                allowed_ips: kept,
                keepalive_s: peer.keepalive().initial_s(),
                initial_endpoint: None,
            });
        }
    }
    ops.extend(diff(dev, None, netmap));
    ops
}

// A record travels with the task that owns the device.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<DeviceSync>();
};
