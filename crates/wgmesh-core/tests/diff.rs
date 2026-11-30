//! The netmap differ through the public interface (DESIGN.md sections 5.2 and 12.2): what it emits for
//! each kind of change, in which order, and what a model device holds after applying it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::SocketAddr;

use common::model::{ModelDevice, ModelError, now};
use common::{
    BOX, DAY, GW2, HUB, INVITE_CLOSES, KIOSK, NAS, NEWBOX, PHONE, SPOKES_LAPSE, STOCK, Scene, T0, TABLET,
    VPS, app, invite, member, mesh, mesh_key, mesh_peer, net, node, psk, rekeyed, spoke, transport,
};
use wgmesh_core::{
    DeviceId, DeviceSpec, Keepalive, Netmap, PeerOp, PeerStats, WgBackend, WgError, diff, prune,
};
use wgmesh_proto::{Roles, WgPublicKey};
use wgmesh_trust::WgSecretKey;

/// A peer operation in a form that can be compared: a preshared key as its bytes, which are test data.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Upsert {
        key: WgPublicKey,
        psk: Option<[u8; 32]>,
        allowed: Vec<String>,
        keepalive_s: u16,
        initial_endpoint: Option<SocketAddr>,
    },
    SetKeepalive {
        key: WgPublicKey,
        keepalive_s: u16,
    },
    SetEndpoint {
        key: WgPublicKey,
    },
    Remove {
        key: WgPublicKey,
    },
}

fn seen(op: &PeerOp) -> Seen {
    match op {
        PeerOp::Upsert {
            key,
            psk,
            allowed_ips,
            keepalive_s,
            initial_endpoint,
        } => Seen::Upsert {
            key: *key,
            psk: psk.as_ref().map(|psk| *psk.expose_bytes()),
            allowed: allowed_ips.iter().map(ToString::to_string).collect(),
            keepalive_s: *keepalive_s,
            initial_endpoint: *initial_endpoint,
        },
        PeerOp::SetKeepalive { key, keepalive_s } => Seen::SetKeepalive {
            key: *key,
            keepalive_s: *keepalive_s,
        },
        PeerOp::SetEndpoint { key, .. } | PeerOp::SetEndpointIf { key, .. } => {
            Seen::SetEndpoint { key: *key }
        }
        PeerOp::Remove { key } => Seen::Remove { key: *key },
    }
}

fn all_seen(ops: &[PeerOp]) -> Vec<Seen> {
    ops.iter().map(seen).collect()
}

/// An `Upsert` of an existing member peer, as the differ writes it: no preshared key and no endpoint.
fn update(key: WgPublicKey, allowed: &[&str], keepalive_s: u16) -> Seen {
    Seen::Upsert {
        key,
        psk: None,
        allowed: allowed.iter().map(|net| (*net).to_owned()).collect(),
        keepalive_s,
        initial_endpoint: None,
    }
}

fn endpoint(text: &str) -> SocketAddr {
    text.parse().expect("a test endpoint")
}

/// Applies the difference between two netmaps to a model that holds the first, checking after every
/// operation that no address is on two peers, and returns the model.
fn applied(device: DeviceId, old: &Netmap, new: &Netmap) -> ModelDevice {
    let mut model = ModelDevice::holding(old.device(device));
    let ops = diff(device, Some(old), new);
    assert_eq!(model.apply_all(&ops), Ok(()), "{ops:?}");
    assert_eq!(
        model.settings(),
        ModelDevice::holding(new.device(device)).settings(),
        "{ops:?}"
    );
    model
}

// Creation.

#[test]
fn every_peer_of_a_first_netmap_is_created_with_its_first_static_address() {
    let netmap = Scene::home().netmap(BOX, &[], T0);
    let ops = diff(DeviceId::Mesh, None, &netmap);
    // One Upsert for each peer, in the order of the keys.
    let keys: Vec<_> = ops.iter().map(PeerOp::key).collect();
    let peers: Vec<_> = netmap.mesh().peers().iter().map(wgmesh_core::Peer::key).collect();
    assert_eq!(keys, peers);
    let created = |id: u8| {
        let op = ops
            .iter()
            .find(|op| op.key() == mesh_key(id))
            .expect("the peer is created");
        seen(op)
    };
    // The hub: the name among its static endpoints needs resolving, so the first address is taken. The
    // keepalive towards a static peer is in the creating operation, with the endpoint (section 5.2).
    assert_eq!(
        created(HUB),
        Seen::Upsert {
            key: mesh_key(HUB),
            psk: None,
            allowed: [
                "100.80.7.1/32",
                "100.80.7.20/32",
                "100.80.7.21/32",
                "fd63:dcd:2966::1/128",
                "fd63:dcd:2966::14/128",
                "fd63:dcd:2966::15/128",
                "fd63:dcd:2966:1001::/64"
            ]
            .map(String::from)
            .into(),
            keepalive_s: 25,
            initial_endpoint: Some(endpoint("192.0.2.1:51821")),
        }
    );
    assert_eq!(
        created(VPS),
        Seen::Upsert {
            key: mesh_key(VPS),
            psk: None,
            allowed: ["100.80.7.2/32", "fd63:dcd:2966::2/128", "fd63:dcd:2966:1002::/64"]
                .map(String::from)
                .into(),
            keepalive_s: 25,
            initial_endpoint: Some(endpoint("198.51.100.2:51821")),
        }
    );
    // A peer without a static endpoint is created without one and without a keepalive: the path manager
    // gives it a relay handle.
    assert_eq!(
        created(NAS),
        Seen::Upsert {
            key: mesh_key(NAS),
            psk: None,
            allowed: ["100.80.7.4/32", "fd63:dcd:2966::4/128"].map(String::from).into(),
            keepalive_s: 0,
            initial_endpoint: None,
        }
    );
    // A model that starts empty ends up holding the netmap, each peer at its initial endpoint.
    let mut model = ModelDevice::default();
    assert_eq!(model.apply_all(&ops), Ok(()));
    assert_eq!(
        model.settings(),
        ModelDevice::holding(Some(netmap.mesh())).settings()
    );
    assert_eq!(
        model.endpoints().into_values().collect::<Vec<_>>().len(),
        3,
        "the three static peers have an endpoint"
    );
    assert_eq!(
        model.peers[&mesh_key(HUB)].endpoint,
        Some(endpoint("192.0.2.1:51821"))
    );
}

#[test]
fn a_static_peer_known_by_name_alone_is_created_without_an_endpoint_for_the_path_manager_to_fill() {
    let mut scene = Scene::home();
    scene.member_mut(HUB).static_endpoints = vec!["home.example.net:51821".into()];
    let netmap = scene.netmap(BOX, &[], T0);
    let ops = diff(DeviceId::Mesh, None, &netmap);
    let hub = ops
        .iter()
        .find(|op| op.key() == mesh_key(HUB))
        .expect("the hub is created");
    // The differ cannot resolve a name. The keepalive is the one the netmap fixes, and the operation is
    // not fit for a kernel device until an endpoint stands in it (section 5.2).
    let Seen::Upsert {
        keepalive_s,
        initial_endpoint,
        ..
    } = seen(hub)
    else {
        panic!("{hub:?}");
    };
    assert_eq!((keepalive_s, initial_endpoint), (25, None));
    let candidates = common::mesh_peer(&netmap, HUB).static_endpoints();
    assert_eq!(
        candidates.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["home.example.net:51821"]
    );
}

#[test]
fn a_spoke_is_created_with_its_preshared_key_and_no_endpoint() {
    let netmap = Scene::home().netmap(HUB, &[STOCK], T0);
    let ops = diff(DeviceId::Gateway, None, &netmap);
    assert_eq!(
        all_seen(&ops),
        [Seen::Upsert {
            key: mesh_key(STOCK),
            psk: Some(*psk(STOCK).expose_bytes()),
            allowed: ["100.80.7.20/32", "fd63:dcd:2966::14/128"]
                .map(String::from)
                .into(),
            keepalive_s: 0,
            initial_endpoint: None,
        }]
    );
    // The operation prints the key's fingerprint, never the key.
    let debug = format!("{ops:?}");
    assert!(debug.contains("Psk(#"), "{debug}");
    assert!(
        !debug.contains(&format!("{:?}", psk(STOCK).expose_bytes())),
        "{debug}"
    );
    // A node without the gateway role has no spoke device, so there is nothing to do for it.
    let ordinary = Scene::home().netmap(BOX, &[], T0);
    assert_eq!(all_seen(&diff(DeviceId::Gateway, None, &ordinary)), []);
}

// Nothing to do.

#[test]
fn two_equal_netmaps_differ_in_nothing() {
    let scene = Scene::home();
    for (me, held) in [
        (BOX, &[][..]),
        (VPS, &[]),
        (HUB, &[STOCK, KIOSK]),
        (GW2, &[TABLET]),
    ] {
        let (old, new) = (scene.netmap(me, held, T0), scene.netmap(me, held, T0));
        for device in [DeviceId::Mesh, DeviceId::Gateway] {
            assert_eq!(all_seen(&diff(device, Some(&old), &new)), [], "{me} {device}");
        }
    }
}

// Removal.

#[test]
fn a_peer_that_the_new_netmap_lacks_is_removed() {
    let mut scene = Scene::home();
    scene.record_mut(NAS).not_after = T0 + 10 * DAY;
    let state = scene.state();
    let (old, new) = (
        common::netmap(&state, BOX, &[], T0),
        common::netmap(&state, BOX, &[], T0 + 10 * DAY),
    );
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    assert_eq!(all_seen(&ops), [Seen::Remove { key: mesh_key(NAS) }]);
    applied(DeviceId::Mesh, &old, &new);
}

#[test]
fn a_lapsed_spoke_is_removed_from_its_gateway_and_taken_off_the_gateways_entry_elsewhere() {
    let mut scene = Scene::home();
    for record in &mut scene.records {
        // A record is valid for 90 days at most (DESIGN.md section 13.2), so the renewed one is issued later.
        record.issued_at = SPOKES_LAPSE + DAY - 90 * DAY;
        record.not_after = SPOKES_LAPSE + DAY;
    }
    let state = scene.state();
    let held = [STOCK, KIOSK];
    // On the gateway the spoke's peer goes.
    let (old, new) = (
        common::netmap(&state, HUB, &held, SPOKES_LAPSE - 1),
        common::netmap(&state, HUB, &held, SPOKES_LAPSE),
    );
    let ops = diff(DeviceId::Gateway, Some(&old), &new);
    assert_eq!(all_seen(&ops), [Seen::Remove { key: mesh_key(STOCK) }]);
    applied(DeviceId::Gateway, &old, &new);
    // On every other node the gateways' entries shrink: one Upsert each, with the addresses that stay,
    // and no endpoint, since the peers exist.
    let (old, new) = (
        common::netmap(&state, BOX, &[], SPOKES_LAPSE - 1),
        common::netmap(&state, BOX, &[], SPOKES_LAPSE),
    );
    let mut ops = all_seen(&diff(DeviceId::Mesh, Some(&old), &new));
    ops.sort_by_key(|op| match op {
        Seen::Upsert { allowed, .. } => allowed.len(),
        other => panic!("{other:?}"),
    });
    assert_eq!(
        ops,
        [
            update(mesh_key(GW2), &["100.80.7.6/32", "fd63:dcd:2966::6/128"], 25),
            update(
                mesh_key(HUB),
                &[
                    "100.80.7.1/32",
                    "100.80.7.21/32",
                    "fd63:dcd:2966::1/128",
                    "fd63:dcd:2966::15/128",
                    "fd63:dcd:2966:1001::/64"
                ],
                25
            ),
        ]
    );
    applied(DeviceId::Mesh, &old, &new);
}

#[test]
fn a_node_that_lost_the_gateway_role_loses_every_spoke_peer() {
    let old_scene = Scene::home();
    let mut new_scene = Scene::home();
    new_scene.member_mut(HUB).roles = (Roles::COORDINATOR | Roles::RELAY | Roles::WITNESS).bits();
    new_scene.member_mut(HUB).spoke_endpoint = String::new();
    new_scene
        .roster
        .spokes
        .retain(|spoke| spoke.gateway != u32::from(HUB));
    new_scene.roster.serial = 2;
    let (old, new) = (
        old_scene.netmap(HUB, &[STOCK, KIOSK], T0),
        new_scene.netmap(HUB, &[STOCK, KIOSK], T0),
    );
    assert!(new.gateway().is_none());
    let mut ops = all_seen(&diff(DeviceId::Gateway, Some(&old), &new));
    ops.sort_by_key(|op| *op != Seen::Remove { key: mesh_key(STOCK) });
    assert_eq!(
        ops,
        [
            Seen::Remove { key: mesh_key(STOCK) },
            Seen::Remove { key: mesh_key(KIOSK) }
        ]
    );
    applied(DeviceId::Gateway, &old, &new);
}

// Addresses that move between peers.

#[test]
fn a_rekeyed_peer_is_removed_under_its_old_key_before_it_is_created_under_the_new_one() {
    let mut scene = Scene::home();
    let old = scene.netmap(BOX, &[], T0);
    scene.record_mut(NAS).wg_pub = rekeyed(NAS).into();
    scene.record_mut(NAS).seq = T0 + 1;
    let new = scene.netmap(BOX, &[], T0);
    let create = |key: WgPublicKey| Seen::Upsert {
        key,
        psk: None,
        allowed: ["100.80.7.4/32", "fd63:dcd:2966::4/128"].map(String::from).into(),
        keepalive_s: 0,
        initial_endpoint: None,
    };
    // Whichever of the two keys sorts first, the removal comes first: both entries allow the same
    // addresses. The way there and the way back cover both orders of the two keys.
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    assert_eq!(
        all_seen(&ops),
        [Seen::Remove { key: mesh_key(NAS) }, create(rekeyed(NAS))]
    );
    applied(DeviceId::Mesh, &old, &new);
    let back = diff(DeviceId::Mesh, Some(&new), &old);
    assert_eq!(
        all_seen(&back),
        [Seen::Remove { key: rekeyed(NAS) }, create(mesh_key(NAS))]
    );
    applied(DeviceId::Mesh, &new, &old);
}

#[test]
fn an_invite_that_became_a_member_gives_up_its_addresses_before_the_member_takes_them() {
    let mut scene = Scene::home();
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "")];
    let old = scene.netmap(HUB, &[], T0);
    scene.roster.invites.clear();
    scene
        .roster
        .members
        .push(member(NEWBOX, "newbox", Roles::NONE, &[]));
    scene.roster.serial = 2;
    let mut record = common::record(NEWBOX);
    record.wg_pub = rekeyed(NEWBOX).into();
    scene.records.push(record);
    let new = scene.netmap(HUB, &[], T0);
    let ops = all_seen(&diff(DeviceId::Mesh, Some(&old), &new));
    let [nb4, nb6] = app(NEWBOX).map(|net| net.to_string());
    assert_eq!(
        ops,
        [
            Seen::Remove {
                key: mesh_key(NEWBOX)
            },
            Seen::Upsert {
                key: rekeyed(NEWBOX),
                psk: None,
                allowed: vec![nb4, nb6, transport(HUB, NEWBOX).to_string()],
                keepalive_s: 0,
                initial_endpoint: None,
            }
        ]
    );
    applied(DeviceId::Mesh, &old, &new);
}

#[test]
fn two_gateways_that_swap_spokes_shrink_before_either_grows() {
    let old_scene = Scene::home();
    let mut new_scene = Scene::home();
    new_scene.spoke_mut(STOCK).gateway = u32::from(GW2);
    new_scene.spoke_mut(TABLET).gateway = u32::from(HUB);
    new_scene.roster.serial = 2;
    let (old, new) = (old_scene.netmap(BOX, &[], T0), new_scene.netmap(BOX, &[], T0));
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    let (hub_kept, hub_final, gw2_kept, gw2_final) = (
        update(
            mesh_key(HUB),
            &[
                "100.80.7.1/32",
                "100.80.7.21/32",
                "fd63:dcd:2966::1/128",
                "fd63:dcd:2966::15/128",
                "fd63:dcd:2966:1001::/64",
            ],
            25,
        ),
        update(
            mesh_key(HUB),
            &[
                "100.80.7.1/32",
                "100.80.7.21/32",
                "100.80.7.22/32",
                "fd63:dcd:2966::1/128",
                "fd63:dcd:2966::15/128",
                "fd63:dcd:2966::16/128",
                "fd63:dcd:2966:1001::/64",
            ],
            25,
        ),
        update(mesh_key(GW2), &["100.80.7.6/32", "fd63:dcd:2966::6/128"], 25),
        update(
            mesh_key(GW2),
            &[
                "100.80.7.6/32",
                "100.80.7.20/32",
                "fd63:dcd:2966::6/128",
                "fd63:dcd:2966::14/128",
            ],
            25,
        ),
    );
    // Both entries are first cut to what they keep, then given what they gain; within each half the
    // order is that of the keys.
    let expected = if mesh_key(HUB) < mesh_key(GW2) {
        [hub_kept, gw2_kept, hub_final.clone(), gw2_final.clone()]
    } else {
        [gw2_kept, hub_kept, gw2_final.clone(), hub_final.clone()]
    };
    assert_eq!(all_seen(&ops), expected);
    applied(DeviceId::Mesh, &old, &new);
    // The two final operations alone would put an address on two peers, and the model says so: each
    // gateway would be given the spoke the other still holds.
    let mut model = ModelDevice::holding(Some(old.mesh()));
    let naive = &ops[2..];
    let refused = model.apply_all(naive);
    assert!(matches!(refused, Err(ModelError::TwoPeers { .. })), "{refused:?}");
    let Err(ModelError::TwoPeers { net: taken, .. }) = refused else {
        panic!("{refused:?}");
    };
    assert!(
        taken == net("100.80.7.20/32") || taken == net("100.80.7.22/32"),
        "{taken}"
    );
}

#[test]
fn a_gateway_that_gains_a_spoke_is_upserted_once_with_every_address() {
    let old_scene = Scene::home();
    let mut new_scene = Scene::home();
    new_scene.roster.spokes.push(spoke(NEWBOX, "guest", GW2, 0));
    new_scene.roster.serial = 2;
    let (old, new) = (old_scene.netmap(BOX, &[], T0), new_scene.netmap(BOX, &[], T0));
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    // Nothing is taken away, so the list has no shrinking half: one Upsert names the addresses the entry
    // had and the two it gains, with no endpoint, since the peer exists.
    assert_eq!(
        all_seen(&ops),
        [update(
            mesh_key(GW2),
            &[
                "100.80.7.6/32",
                "100.80.7.22/32",
                "100.80.7.30/32",
                "fd63:dcd:2966::6/128",
                "fd63:dcd:2966::16/128",
                "fd63:dcd:2966::1e/128",
            ],
            25,
        )]
    );
    applied(DeviceId::Mesh, &old, &new);
}

// Keepalives and preshared keys.

#[test]
fn a_change_of_the_keepalive_alone_is_a_set_keepalive() {
    let old_scene = Scene::home();
    // The NAS gets a static endpoint: its keepalive no longer follows its path.
    let mut new_scene = Scene::home();
    new_scene.member_mut(NAS).static_endpoints = vec!["198.51.100.4:51821".into()];
    new_scene.roster.serial = 2;
    let (old, new) = (old_scene.netmap(BOX, &[], T0), new_scene.netmap(BOX, &[], T0));
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    assert_eq!(
        all_seen(&ops),
        [Seen::SetKeepalive {
            key: mesh_key(NAS),
            keepalive_s: 25
        }]
    );
    applied(DeviceId::Mesh, &old, &new);
    // And back: the path manager takes it over from no keepalive.
    let back = diff(DeviceId::Mesh, Some(&new), &old);
    assert_eq!(
        all_seen(&back),
        [Seen::SetKeepalive {
            key: mesh_key(NAS),
            keepalive_s: 0
        }]
    );
    // This node gets a static endpoint itself: its static peers need no keepalive from it any more.
    let mut static_scene = Scene::home();
    static_scene.member_mut(BOX).static_endpoints = vec!["198.51.100.3:51821".into()];
    static_scene.roster.serial = 2;
    let newer = static_scene.netmap(BOX, &[], T0);
    let mut ops = all_seen(&diff(DeviceId::Mesh, Some(&old), &newer));
    ops.sort_by_key(|op| {
        [HUB, VPS, GW2]
            .iter()
            .position(|id| seen_key(op) == mesh_key(*id))
    });
    let off = |id: u8| Seen::SetKeepalive {
        key: mesh_key(id),
        keepalive_s: 0,
    };
    assert_eq!(ops, [off(HUB), off(VPS), off(GW2)]);
    applied(DeviceId::Mesh, &old, &newer);
}

fn seen_key(op: &Seen) -> WgPublicKey {
    match op {
        Seen::Upsert { key, .. }
        | Seen::SetKeepalive { key, .. }
        | Seen::SetEndpoint { key }
        | Seen::Remove { key } => *key,
    }
}

#[test]
fn a_keepalive_that_stops_following_the_path_is_written_whatever_its_number() {
    // Seen from the hub, which has a static endpoint itself, the NAS gets one: its keepalive was the path
    // manager's to set and is now fixed, at none.
    let old_scene = Scene::home();
    let mut new_scene = Scene::home();
    new_scene.member_mut(NAS).static_endpoints = vec!["198.51.100.4:51821".into()];
    new_scene.roster.serial = 2;
    let (old, new) = (old_scene.netmap(HUB, &[], T0), new_scene.netmap(HUB, &[], T0));
    assert_eq!(mesh_peer(&old, NAS).keepalive(), Keepalive::ByPath);
    assert_eq!(
        mesh_peer(&new, NAS).keepalive(),
        Keepalive::Fixed { keepalive_s: 0 }
    );
    // Both netmaps say 0 for the entry, and the write is made all the same.
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    assert_eq!(
        all_seen(&ops),
        [Seen::SetKeepalive {
            key: mesh_key(NAS),
            keepalive_s: 0
        }]
    );
    // The device holds what the path manager last set, here the 25 s of a direct path, and the write
    // takes it back.
    let mut model = ModelDevice::holding(Some(old.mesh()));
    let by_path = PeerOp::SetKeepalive {
        key: mesh_key(NAS),
        keepalive_s: 25,
    };
    assert_eq!(model.apply_one(&by_path), Ok(()));
    assert_eq!(model.apply_all(&ops), Ok(()));
    assert_eq!(
        model.settings(),
        ModelDevice::holding(Some(new.mesh())).settings()
    );
    // The other way nothing is written: the fixed 0 is where a keepalive that follows the path starts.
    assert_eq!(all_seen(&diff(DeviceId::Mesh, Some(&new), &old)), []);
}

#[test]
fn a_peer_that_shrinks_gets_its_new_keepalive_in_the_same_upsert() {
    // In one roster a spoke of the hub goes and this node gets a static endpoint, which ends its
    // keepalive towards every static peer.
    let old_scene = Scene::home();
    let mut new_scene = Scene::home();
    new_scene
        .roster
        .spokes
        .retain(|spoke| spoke.node_id != u32::from(STOCK));
    new_scene.member_mut(BOX).static_endpoints = vec!["198.51.100.3:51821".into()];
    new_scene.roster.serial = 2;
    let (old, new) = (old_scene.netmap(BOX, &[], T0), new_scene.netmap(BOX, &[], T0));
    let ops = all_seen(&diff(DeviceId::Mesh, Some(&old), &new));
    // The hub's entry loses addresses, so its one Upsert stands in the shrinking half, ahead of the rest,
    // and carries the keepalive of the new netmap: nothing else is written for the hub.
    let hub = update(
        mesh_key(HUB),
        &[
            "100.80.7.1/32",
            "100.80.7.21/32",
            "fd63:dcd:2966::1/128",
            "fd63:dcd:2966::15/128",
            "fd63:dcd:2966:1001::/64",
        ],
        0,
    );
    let off = |id: u8| Seen::SetKeepalive {
        key: mesh_key(id),
        keepalive_s: 0,
    };
    let (first, rest) = ops.split_first().expect("the hub is upserted");
    assert_eq!(*first, hub);
    let mut rest = rest.to_vec();
    rest.sort_by_key(|op| seen_key(op) != mesh_key(VPS));
    assert_eq!(rest, [off(VPS), off(GW2)]);
    applied(DeviceId::Mesh, &old, &new);
}

#[test]
fn a_spoke_with_a_new_preshared_key_is_upserted_with_it() {
    let old_scene = Scene::home();
    // The spoke was removed and added again with the key it had and a new preshared key.
    let mut new_scene = Scene::home();
    new_scene.spoke_mut(STOCK).psk_commit = psk(TABLET).commit(mesh(), node(STOCK)).into();
    new_scene.roster.serial = 2;
    let old = old_scene.netmap(HUB, &[STOCK], T0);
    let mut held = common::psks(&[]);
    held.insert(node(STOCK), psk(TABLET));
    let (new, _) = wgmesh_core::build_netmap(&new_scene.state(), node(HUB), &held, common::at(T0)).unwrap();
    let ops = diff(DeviceId::Gateway, Some(&old), &new);
    assert_eq!(
        all_seen(&ops),
        [Seen::Upsert {
            key: mesh_key(STOCK),
            psk: Some(*psk(TABLET).expose_bytes()),
            allowed: ["100.80.7.20/32", "fd63:dcd:2966::14/128"]
                .map(String::from)
                .into(),
            keepalive_s: 0,
            initial_endpoint: None,
        }]
    );
    assert_ne!(old, new);
    applied(DeviceId::Gateway, &old, &new);
}

// Endpoints.

#[test]
fn the_endpoint_of_an_existing_peer_is_never_written() {
    let mut scene = Scene::home();
    let old = scene.netmap(BOX, &[], T0);
    // Much changes at once: a spoke moves, a peer is rekeyed, one gets a static endpoint, one goes.
    scene.spoke_mut(STOCK).gateway = u32::from(GW2);
    scene.record_mut(NAS).wg_pub = rekeyed(NAS).into();
    scene.record_mut(NAS).seq = T0 + 1;
    scene.member_mut(PHONE).static_endpoints = vec!["203.0.113.5:51821".into()];
    scene.roster.serial = 2;
    let new = scene.clone().without_record(VPS).netmap(BOX, &[], T0);
    let ops = diff(DeviceId::Mesh, Some(&old), &new);
    for op in &ops {
        match op {
            PeerOp::Upsert {
                key,
                initial_endpoint,
                ..
            } => {
                let existed = old.mesh().peer(key).is_some();
                assert!(!existed || initial_endpoint.is_none(), "{op:?}");
            }
            PeerOp::SetKeepalive { .. } | PeerOp::Remove { .. } => {}
            PeerOp::SetEndpoint { .. } | PeerOp::SetEndpointIf { .. } => panic!("{op:?}"),
        }
    }
    // A model whose peers have roamed keeps every endpoint of a peer that stays.
    let mut model = ModelDevice::holding(Some(old.mesh()));
    for (index, peer) in old.mesh().peers().iter().enumerate() {
        let port = 40_000 + u16::try_from(index).expect("a handful of peers");
        model.roam(peer.key(), SocketAddr::from(([203, 0, 113, 77], port)));
    }
    let roamed = model.endpoints();
    assert_eq!(model.apply_all(&ops), Ok(()));
    for peer in new.mesh().peers() {
        let before = roamed.get(&peer.key()).copied();
        let after = model.peers[&peer.key()].endpoint;
        if before.is_some() {
            assert_eq!(after, before, "{peer:?}");
        }
    }
    // The rekeyed peer is new under its key and has no static address: it starts without an endpoint.
    assert_eq!(model.peers[&rekeyed(NAS)].endpoint, None);
}

#[test]
fn a_restart_beside_a_live_device_removes_foreign_peers_and_keeps_the_endpoints_of_the_rest() {
    let netmap = Scene::home().netmap(BOX, &[], T0);
    // The device outlived the agent: it holds the hub at a roamed endpoint, the NAS, and two peers the
    // netmap does not know, one of which the dump lists twice.
    let foreign = [rekeyed(GW2), rekeyed(VPS)];
    let roamed = endpoint("203.0.113.99:40000");
    let mut live = ModelDevice::holding(Some(netmap.mesh()));
    live.peers
        .retain(|key, _| [mesh_key(HUB), mesh_key(NAS)].contains(key));
    live.roam(mesh_key(HUB), roamed);
    for (key, address) in foreign.into_iter().zip(["100.80.7.98/32", "100.80.7.99/32"]) {
        let op = PeerOp::Upsert {
            key,
            psk: None,
            allowed_ips: vec![net(address)],
            keepalive_s: 0,
            initial_endpoint: None,
        };
        assert_eq!(live.apply_one(&op), Ok(()));
    }
    let mut snapshot = now(live.snapshot()).expect("the model answers");
    snapshot.push(PeerStats {
        key: foreign[0],
        endpoint: None,
        handshake_age: None,
        rx_bytes: 0,
        tx_bytes: 0,
    });
    let removals = prune(DeviceId::Mesh, &snapshot, &netmap);
    // One removal for each foreign peer, in the order of the keys, however often the dump lists it.
    let mut expected = foreign.map(|key| Seen::Remove { key });
    expected.sort_by_key(seen_key);
    assert_eq!(all_seen(&removals), expected);
    assert_eq!(live.apply_all(&removals), Ok(()));
    // Then everything the netmap holds is upserted; the initial endpoint counts for new peers only.
    assert_eq!(live.apply_all(&diff(DeviceId::Mesh, None, &netmap)), Ok(()));
    assert_eq!(
        live.settings(),
        ModelDevice::holding(Some(netmap.mesh())).settings()
    );
    assert_eq!(live.peers[&mesh_key(HUB)].endpoint, Some(roamed));
    assert_eq!(
        live.peers[&mesh_key(VPS)].endpoint,
        Some(endpoint("198.51.100.2:51821"))
    );
    assert_eq!(live.peers[&mesh_key(NAS)].endpoint, None);
    // A device the netmap does not have is emptied.
    let spokes = [PeerStats {
        key: mesh_key(STOCK),
        endpoint: None,
        handshake_age: None,
        rx_bytes: 0,
        tx_bytes: 0,
    }];
    assert_eq!(
        all_seen(&prune(DeviceId::Gateway, &spokes, &netmap)),
        [Seen::Remove { key: mesh_key(STOCK) }]
    );
    assert_eq!(all_seen(&prune(DeviceId::Mesh, &[], &netmap)), []);
}

// The port, with the model as its implementation.

/// Guarantee C3, written once for any backend: `snapshot` returns the endpoint that `SetEndpoint` wrote,
/// and the write keeps the peer.
fn snapshot_returns_the_written_endpoint<B: WgBackend>(backend: &mut B) -> Result<(), WgError> {
    let key = WgSecretKey::from_bytes(&[7; 32]).public_key();
    let written = SocketAddr::from(([192, 0, 2, 7], 51_821));
    let ops = [
        PeerOp::Upsert {
            key,
            psk: None,
            allowed_ips: vec![net("100.80.7.7/32")],
            keepalive_s: 0,
            initial_endpoint: None,
        },
        PeerOp::SetEndpoint {
            key,
            endpoint: written,
        },
    ];
    now(backend.apply(&ops))?;
    let stats = now(backend.snapshot())?;
    let found = stats
        .iter()
        .find(|peer| peer.key == key)
        .and_then(|peer| peer.endpoint);
    if found == Some(written) {
        Ok(())
    } else {
        Err(WgError::Other(format!("the endpoint is {found:?}")))
    }
}

/// Written once for any backend: an operation that sets one thing of a peer creates no peer (DESIGN.md
/// section 5.2). Whether a backend reports such an operation as a failure is open (ISSUES #21), so the
/// outcome of `apply` is not judged here.
fn a_set_operation_creates_no_peer<B: WgBackend>(backend: &mut B) -> Result<(), WgError> {
    let key = WgSecretKey::from_bytes(&[8; 32]).public_key();
    let endpoint = SocketAddr::from(([192, 0, 2, 8], 51_821));
    let ops = [
        PeerOp::SetKeepalive { key, keepalive_s: 25 },
        PeerOp::SetEndpoint { key, endpoint },
        PeerOp::SetEndpointIf {
            key,
            expect: endpoint,
            endpoint,
        },
    ];
    for op in &ops {
        let _ = now(backend.apply(std::slice::from_ref(op)));
    }
    let stats = now(backend.snapshot())?;
    if stats.iter().any(|peer| peer.key == key) {
        Err(WgError::Other(format!("the device holds a peer {key}")))
    } else {
        Ok(())
    }
}

#[test]
fn the_model_meets_the_port_as_a_backend_would() {
    let mut model = ModelDevice::default();
    let spec = DeviceSpec {
        device: DeviceId::Mesh,
        private_key: WgSecretKey::from_bytes(&[9; 32]),
        listen_port: 51_821,
        mtu: 1360,
    };
    assert_eq!(now(model.configure(&spec)), Ok(()));
    assert_eq!(model.listen_port, Some(51_821));
    assert!(!model.caps().survives_agent_restart && model.caps().poll_only);
    assert_eq!(a_set_operation_creates_no_peer(&mut model), Ok(()));
    assert_eq!(snapshot_returns_the_written_endpoint(&mut model), Ok(()));
    // The remaining operations: a compare-and-write that matches, one that does not, and a keepalive.
    let key = WgSecretKey::from_bytes(&[7; 32]).public_key();
    let (first, second) = (endpoint("192.0.2.7:51821"), endpoint("198.51.100.7:51821"));
    let ops = [
        PeerOp::SetEndpointIf {
            key,
            expect: first,
            endpoint: second,
        },
        PeerOp::SetEndpointIf {
            key,
            expect: first,
            endpoint: first,
        },
        PeerOp::SetKeepalive { key, keepalive_s: 25 },
    ];
    assert_eq!(now(model.apply(&ops)), Ok(()));
    assert_eq!(model.peers[&key].endpoint, Some(second));
    assert_eq!(model.peers[&key].keepalive_s, 25);
    // An operation the model refuses reaches the caller as the port's error.
    let clash = PeerOp::Upsert {
        key: mesh_key(HUB),
        psk: None,
        allowed_ips: vec![net("100.80.7.0/24")],
        keepalive_s: 0,
        initial_endpoint: None,
    };
    let refused = now(model.apply(&[clash]));
    assert!(matches!(refused, Err(WgError::Other(_))), "{refused:?}");
    let missing = now(model.apply(&[PeerOp::SetKeepalive {
        key: mesh_key(NAS),
        keepalive_s: 0,
    }]));
    assert!(matches!(missing, Err(WgError::Other(_))), "{missing:?}");
    assert_eq!(
        now(model.apply(&[PeerOp::Remove { key }, PeerOp::Remove { key }])),
        Ok(())
    );
    assert_eq!(now(model.snapshot()), Ok(Vec::new()));
}
