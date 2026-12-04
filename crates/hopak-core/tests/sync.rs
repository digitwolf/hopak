//! The record a driver keeps of one device (DESIGN.md sections 5.2 and 12.2, ISSUES #21): the lists it
//! hands out while every `apply` succeeds, and how it brings a device back after one that failed.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use common::model::{Fault, ModelDevice, ModelError, now};
use common::{BOX, GW2, HUB, NAS, STOCK, Scene, T0, TABLET, mesh_key};
use hopak_core::{DeviceId, DeviceSync, Netmap, PeerOp, WgBackend, WgError, diff, prune};

/// The netmap of the box in the fixture mesh, and in one where the hub and the second gateway have
/// swapped a spoke each: an address moves each way between two peers.
fn swapped() -> (Arc<Netmap>, Arc<Netmap>) {
    let mut scene = Scene::home();
    let old = Arc::new(scene.netmap(BOX, &[], T0));
    scene.spoke_mut(STOCK).gateway = u32::from(GW2);
    scene.spoke_mut(TABLET).gateway = u32::from(HUB);
    scene.roster.serial = 2;
    (old, Arc::new(scene.netmap(BOX, &[], T0)))
}

/// A record and a model of the mesh device that holds `netmap`, brought there through the record, with
/// every peer roamed to an endpoint of its own.
fn holding(netmap: &Arc<Netmap>) -> (DeviceSync, ModelDevice) {
    let mut sync = DeviceSync::new(DeviceId::Mesh);
    let mut device = ModelDevice::default();
    let ops = sync.ops(netmap, Some(&[])).expect("an empty device was shown");
    sync.applied(&now(device.apply(&ops)));
    assert!(sync.is_known());
    let keys: Vec<_> = device.peers.keys().copied().collect();
    for (port, key) in (40_000..).zip(keys) {
        device.roam(key, SocketAddr::from(([198, 51, 100, 9], port)));
    }
    (sync, device)
}

/// Applies a list to the model, and tells the record how it went.
fn apply(sync: &mut DeviceSync, device: &mut ModelDevice, ops: &[PeerOp]) -> Result<(), WgError> {
    let outcome = now(device.apply(ops));
    sync.applied(&outcome);
    outcome
}

/// Whether the model holds what the netmap says, apart from endpoints.
fn holds(device: &ModelDevice, netmap: &Netmap) -> bool {
    device.settings() == ModelDevice::holding(netmap.device(DeviceId::Mesh)).settings()
}

#[test]
fn at_start_nothing_is_known_and_the_first_list_needs_a_snapshot() {
    let (_, netmap) = swapped();
    let mut sync = DeviceSync::new(DeviceId::Mesh);
    assert_eq!(sync.device(), DeviceId::Mesh);
    assert!(!sync.is_known());
    assert!(sync.ops(&netmap, None).is_none());
    // Beside an empty device the list is that of the restart: every peer is created.
    let ops = sync.ops(&netmap, Some(&[])).expect("a snapshot was given");
    assert_eq!(ops.len(), diff(DeviceId::Mesh, None, &netmap).len());
    // It is pending until it is reported on.
    assert!(!sync.is_known());
    let mut device = ModelDevice::default();
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()));
    assert!(sync.is_known() && holds(&device, &netmap));
    // Once the device holds the netmap, nothing is left to do, with or without a snapshot.
    let live = now(device.snapshot()).expect("the model reads");
    assert!(sync.ops(&netmap, Some(&live)).expect("known").is_empty());
    assert!(sync.ops(&netmap, None).expect("known").is_empty());
}

#[test]
fn while_every_apply_succeeds_the_lists_are_those_of_the_differ() {
    let (old, new) = swapped();
    let (mut sync, mut device) = holding(&old);
    let ops = sync.ops(&new, None).expect("the device is known");
    assert_eq!(
        format!("{ops:?}"),
        format!("{:?}", diff(DeviceId::Mesh, Some(&old), &new))
    );
    let live = now(device.snapshot()).expect("the model reads");
    let mut again = DeviceSync::new(DeviceId::Mesh);
    let _ = again.ops(&old, Some(&[]));
    again.applied(&Ok(()));
    let with_snapshot = again.ops(&new, Some(&live)).expect("the device is known");
    assert_eq!(format!("{with_snapshot:?}"), format!("{ops:?}"));
    let endpoints = device.endpoints();
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()));
    assert!(holds(&device, &new));
    assert_eq!(device.endpoints(), endpoints);
}

#[test]
fn after_an_apply_that_failed_the_device_is_brought_back_from_a_snapshot() {
    let (old, new) = swapped();
    for applied in 0..=4 {
        let (mut sync, mut device) = holding(&old);
        let endpoints = device.endpoints();
        let ops = sync.ops(&new, None).expect("the device is known");
        assert_eq!(ops.len(), 4, "two shrinking upserts and two growing ones");
        device.fault = Some(Fault::After { applied });
        assert_eq!(apply(&mut sync, &mut device, &ops), Err(WgError::Busy));
        // The device is unknown now, even where the whole list took effect.
        assert!(!sync.is_known(), "{applied}");
        assert!(sync.ops(&new, None).is_none(), "{applied}");
        let live = now(device.snapshot()).expect("the model reads");
        let ops = sync.ops(&new, Some(&live)).expect("a snapshot was given");
        // No endpoint is written, and the model takes every operation: no address is on two peers.
        assert!(
            ops.iter()
                .all(|op| !matches!(op, PeerOp::SetEndpoint { .. } | PeerOp::SetEndpointIf { .. })),
            "{ops:?}"
        );
        assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()), "{applied}: {ops:?}");
        assert!(sync.is_known() && holds(&device, &new), "{applied}");
        assert_eq!(device.endpoints(), endpoints, "{applied}");
    }
}

#[test]
fn the_restart_list_alone_would_put_an_address_on_two_peers_where_the_shrinking_part_does_not() {
    // A backend that takes no prefix from another peer, as GotaTun's does, is what the model stands
    // for. After a list that failed before it changed anything, the device still holds the old netmap:
    // prune and `diff(dev, None, netmap)` alone give one gateway the spoke the other still holds.
    let (old, new) = swapped();
    let (mut sync, mut device) = holding(&old);
    let ops = sync.ops(&new, None).expect("the device is known");
    device.fault = Some(Fault::After { applied: 0 });
    assert_eq!(apply(&mut sync, &mut device, &ops), Err(WgError::Busy));
    let live = now(device.snapshot()).expect("the model reads");
    let mut plain = device.clone();
    let mut restart = prune(DeviceId::Mesh, &live, &new);
    restart.extend(diff(DeviceId::Mesh, None, &new));
    let refused = plain.apply_all(&restart);
    assert!(matches!(refused, Err(ModelError::TwoPeers { .. })), "{refused:?}");
    // The record's list cuts both gateways first.
    let ops = sync.ops(&new, Some(&live)).expect("a snapshot was given");
    let shrinking = ops.iter().take_while(|op| {
        let PeerOp::Upsert { key, allowed_ips, .. } = op else {
            return false;
        };
        let new_peer = new.mesh().peer(key).expect("a peer of the netmap");
        allowed_ips.len() < new_peer.allowed_ips().len()
    });
    let cut: BTreeSet<_> = shrinking.map(PeerOp::key).collect();
    assert_eq!(cut, BTreeSet::from([mesh_key(HUB), mesh_key(GW2)]));
    assert_eq!(device.apply_all(&ops), Ok(()), "{ops:?}");
    assert!(holds(&device, &new));
}

#[test]
fn a_list_applied_in_an_unknown_part_is_mended_as_well() {
    let (old, new) = swapped();
    // Every part of the four operations that the model takes, in every order of failure.
    for mask in 0..16_usize {
        let (mut sync, mut device) = holding(&old);
        let ops = sync.ops(&new, None).expect("the device is known");
        let applied = (0..4).filter(|bit| mask & (1 << bit) != 0).collect();
        device.fault = Some(Fault::Partly { applied });
        assert_eq!(apply(&mut sync, &mut device, &ops), Err(WgError::Busy));
        let live = now(device.snapshot()).expect("the model reads");
        let ops = sync.ops(&new, Some(&live)).expect("a snapshot was given");
        assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()), "{mask}: {ops:?}");
        assert!(holds(&device, &new), "{mask}");
        // And back again, from the record of a device that is known.
        let ops = sync.ops(&old, None).expect("the device is known");
        assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()), "{mask}: {ops:?}");
        assert!(holds(&device, &old), "{mask}");
    }
}

#[test]
fn a_device_that_failed_on_its_way_is_brought_back_to_where_it_came_from() {
    // A gateway that an `Upsert` of the failed list gave a spoke may still hold it, though the netmap the
    // device came from does not give it one: the record remembers what it handed out.
    let (old, new) = swapped();
    for mask in 0..16_usize {
        let (mut sync, mut device) = holding(&old);
        let ops = sync.ops(&new, None).expect("the device is known");
        let applied = (0..4).filter(|bit| mask & (1 << bit) != 0).collect();
        device.fault = Some(Fault::Partly { applied });
        assert_eq!(apply(&mut sync, &mut device, &ops), Err(WgError::Busy));
        let live = now(device.snapshot()).expect("the model reads");
        let ops = sync.ops(&old, Some(&live)).expect("a snapshot was given");
        assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()), "{mask}: {ops:?}");
        assert!(holds(&device, &old), "{mask}");
    }
}

#[test]
fn a_remove_that_was_lost_without_an_error_is_caught_by_the_next_snapshot() {
    let old = Arc::new(Scene::home().netmap(BOX, &[], T0));
    let new = Arc::new(Scene::home().without_member(NAS).netmap(BOX, &[], T0));
    let (mut sync, mut device) = holding(&old);
    let ops = sync.ops(&new, None).expect("the device is known");
    assert!(matches!(ops.as_slice(), [PeerOp::Remove { .. }]), "{ops:?}");
    device.fault = Some(Fault::Lose { index: 0 });
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()));
    // The record cannot know without looking; a snapshot shows the peer, and it is removed.
    assert!(sync.ops(&new, None).expect("the device is known").is_empty());
    let live = now(device.snapshot()).expect("the model reads");
    let ops = sync.ops(&new, Some(&live)).expect("the device is known");
    let [PeerOp::Remove { key }] = ops.as_slice() else {
        panic!("{ops:?}");
    };
    assert_eq!(*key, mesh_key(NAS));
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()));
    assert!(holds(&device, &new));
}

#[test]
fn a_peer_that_a_snapshot_lacks_makes_the_device_unknown_and_is_created_again() {
    let old = Arc::new(Scene::home().without_member(NAS).netmap(BOX, &[], T0));
    let new = Arc::new(Scene::home().netmap(BOX, &[], T0));
    let (mut sync, mut device) = holding(&old);
    let ops = sync.ops(&new, None).expect("the device is known");
    assert!(matches!(ops.as_slice(), [PeerOp::Upsert { .. }]), "{ops:?}");
    device.fault = Some(Fault::Lose { index: 0 });
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()));
    let live = now(device.snapshot()).expect("the model reads");
    let ops = sync.ops(&new, Some(&live)).expect("the device is known");
    let created = ops.iter().filter(|op| op.key() == mesh_key(NAS));
    assert!(
        created.clone().any(|op| matches!(
            op,
            PeerOp::Upsert {
                initial_endpoint: None,
                ..
            }
        )),
        "{ops:?}"
    );
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()));
    assert!(holds(&device, &new));
}

#[test]
fn a_list_that_was_handed_out_and_not_reported_on_counts_as_failed() {
    let (old, new) = swapped();
    let (mut sync, mut device) = holding(&old);
    let ops = sync.ops(&new, None).expect("the device is known");
    // The driver applied part of it and lost track of the outcome.
    device.fault = Some(Fault::After { applied: 1 });
    let _ignored = now(device.apply(&ops));
    assert!(sync.ops(&new, None).is_none());
    let live = now(device.snapshot()).expect("the model reads");
    let ops = sync.ops(&new, Some(&live)).expect("a snapshot was given");
    assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()), "{ops:?}");
    assert!(holds(&device, &new));
    // A report with no list pending changes nothing.
    sync.applied(&Err(WgError::Busy));
    assert!(sync.is_known());
}

#[test]
fn a_first_list_that_failed_beside_an_empty_device_leaves_nothing_unknown() {
    // At start nothing is known of what the peers of a device hold. A snapshot that shows no peer the
    // netmap keeps settles it: whatever part of the first list took effect, the record knows what the
    // device may hold, and the next list takes from one gateway what the other is to get.
    let (old, new) = swapped();
    for applied in [1, 2, 6] {
        let mut sync = DeviceSync::new(DeviceId::Mesh);
        let mut device = ModelDevice::default();
        let ops = sync.ops(&old, Some(&[])).expect("an empty device was shown");
        device.fault = Some(Fault::After { applied });
        assert_eq!(apply(&mut sync, &mut device, &ops), Err(WgError::Busy));
        let live = now(device.snapshot()).expect("the model reads");
        let ops = sync.ops(&new, Some(&live)).expect("a snapshot was given");
        assert_eq!(apply(&mut sync, &mut device, &ops), Ok(()), "{applied}: {ops:?}");
        assert!(holds(&device, &new), "{applied}");
    }
}
