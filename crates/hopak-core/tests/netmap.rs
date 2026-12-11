//! The netmap builder through the public interface (DESIGN.md sections 3.2, 5.7, 7, 8.3, 9.2, 10.3 and
//! 12.2): the examples of sections 7.1 to 7.3 as fixtures, and what the wall clock takes out of a netmap.
//!
//! The fixture mesh has the IPv4 prefix of the design's examples, `100.80.7.0/24`, and the ULA prefix that
//! follows from its mesh id, `fd63:dcd:2966::/48`, where the design writes `fd5e:1c2b:3a49::/48`.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::BTreeMap;

use common::{
    BOX, DAY, GW2, HUB, INVITE_CLOSES, KIOSK, NAS, NEWBOX, PHONE, RECORDS_LAPSE, SPOKES_LAPSE, STOCK, Scene,
    T0, TABLET, TTL, VPS, allowed, app, as_member, at, gateway_key, invite, member, mesh_key, mesh_peer, net,
    netmap, next_change, node, peer, peer_ids, plan, psk, psks, rekeyed, spoke, transport, transport_prefix,
    usable_policy,
};
use hopak_core::{
    Access, DeviceId, IpNet, KEEPALIVE_S, Keepalive, Netmap, NetmapBuilder, NetmapError, PeerKind, Route,
    build_netmap, diff,
};
use hopak_policy::{PolicyError, compile};
use hopak_proto::{NodeId, Roles, Serial};
use hopak_trust::Psk;

/// A route as `ip route` would show it, which is how DESIGN.md section 7.3 lists them.
fn shown(route: &Route) -> String {
    let attributes = [
        ("src", route.src().map(|src| src.to_string())),
        ("mtu", route.mtu().map(|mtu| mtu.to_string())),
        ("advmss", route.advmss().map(|advmss| advmss.to_string())),
    ];
    let attributes = attributes
        .into_iter()
        .filter_map(|(name, value)| Some(format!(" {name} {}", value?)));
    let attributes: String = attributes.collect();
    format!("{} dev {}{attributes}", route.dst(), route.device())
}

fn routes(netmap: &Netmap) -> Vec<String> {
    netmap.routes().iter().map(shown).collect()
}

fn addresses(netmap: &Netmap, device: DeviceId) -> Vec<String> {
    let device = netmap.device(device).expect("the netmap has that device");
    device.addresses().iter().map(ToString::to_string).collect()
}

/// The node ids the compiled policy of a netmap names as sources of an ingress rule.
fn ingress_sources(netmap: &Netmap) -> Vec<u16> {
    let policy = usable_policy(netmap);
    policy
        .ingress()
        .iter()
        .map(|rule| rule.src().node().get())
        .collect()
}

fn visible(netmap: &Netmap) -> Vec<u16> {
    let policy = usable_policy(netmap);
    policy.visible().iter().map(|node| node.get()).collect()
}

/// A policy under which only the hub and the box, and the NAS and the phone, have a flow.
const NARROW: &str = concat!(
    "version = 1\n",
    "[[allow]]\nsrc = [\"box\"]\ndst = [\"hub\"]\nports = [\"tcp/22\"]\n",
    "[[allow]]\nsrc = [\"nas\"]\ndst = [\"phone\"]\nports = [\"udp/53\"]\n",
);

// The examples of sections 7.1 to 7.3.

#[test]
fn an_ordinary_node_allows_each_peer_the_addresses_of_its_kind() {
    let netmap = Scene::home().netmap(BOX, &[], T0);
    assert_eq!(netmap.me(), node(BOX));
    assert_eq!(netmap.roles(), Roles::NONE);
    assert_eq!(netmap.address_plan(), plan());
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 4, 5, 6]);
    // An ordinary node: its two app addresses.
    assert_eq!(
        allowed(mesh_peer(&netmap, NAS)),
        ["100.80.7.4/32", "fd63:dcd:2966::4/128"]
    );
    // A relay: its app addresses and its transport /64.
    assert_eq!(
        allowed(mesh_peer(&netmap, VPS)),
        ["100.80.7.2/32", "fd63:dcd:2966::2/128", "fd63:dcd:2966:1002::/64"]
    );
    // A gateway: its app addresses and those of its unexpired spokes.
    assert_eq!(
        allowed(mesh_peer(&netmap, GW2)),
        [
            "100.80.7.6/32",
            "100.80.7.22/32",
            "fd63:dcd:2966::6/128",
            "fd63:dcd:2966::16/128"
        ]
    );
    // The hub is both.
    assert_eq!(
        allowed(mesh_peer(&netmap, HUB)),
        [
            "100.80.7.1/32",
            "100.80.7.20/32",
            "100.80.7.21/32",
            "fd63:dcd:2966::1/128",
            "fd63:dcd:2966::14/128",
            "fd63:dcd:2966::15/128",
            "fd63:dcd:2966:1001::/64"
        ]
    );
    for id in [HUB, VPS, NAS, PHONE, GW2] {
        let peer = mesh_peer(&netmap, id);
        assert_eq!(peer.key(), mesh_key(id));
        assert_eq!(peer.psk().map(Psk::fingerprint), None);
        assert_eq!(as_member(peer).access(), Access::Full);
        assert_eq!(
            netmap.mesh().peer(&mesh_key(id)).map(hopak_core::Peer::node),
            Some(node(id))
        );
    }
    // A node that is no gateway has no spoke device.
    assert_eq!(netmap.gateway().map(hopak_core::Device::id), None);
    assert_eq!(netmap.device(DeviceId::Gateway).map(hopak_core::Device::id), None);
}

#[test]
fn an_ordinary_node_has_the_addresses_and_routes_of_section_7() {
    let netmap = Scene::home().netmap(BOX, &[], T0);
    // Section 7.1: the app IPv4 as /32, the app IPv6 as /128 and one transport address per relay as /128.
    assert_eq!(
        addresses(&netmap, DeviceId::Mesh),
        [
            "100.80.7.3/32",
            "fd63:dcd:2966::3/128",
            "fd63:dcd:2966:1001::3/128",
            "fd63:dcd:2966:1002::3/128"
        ]
    );
    // Section 7.3, without the spoke routes of a gateway.
    assert_eq!(
        routes(&netmap),
        [
            "100.80.7.0/24 dev hpk0 mtu 1280 advmss 1160",
            "fd63:dcd:2966::/64 dev hpk0 mtu 1280 advmss 1140",
            "fd63:dcd:2966:1001::/64 dev hpk0",
            "fd63:dcd:2966:1002::/64 dev hpk0"
        ]
    );
    // Section 5.6: the device MTU leaves room for a nested datagram of a packet of the mesh MTU.
    assert_eq!(netmap.mesh().mtu(), 1360);
    assert_eq!(netmap.mesh().id(), DeviceId::Mesh);
}

#[test]
fn a_node_knows_its_relays_in_the_order_of_the_roster() {
    let netmap = Scene::home().netmap(BOX, &[], T0);
    let relays = netmap.relays();
    assert_eq!(
        relays.iter().map(hopak_core::Relay::node).collect::<Vec<_>>(),
        [node(HUB), node(VPS)]
    );
    let [hub, vps] = relays else {
        panic!("{relays:?}");
    };
    assert_eq!(hub.key(), mesh_key(HUB));
    assert_eq!(hub.prefix().to_string(), "fd63:dcd:2966:1001::/64");
    assert_eq!(hub.local().to_string(), "fd63:dcd:2966:1001::3");
    assert_eq!(vps.prefix().to_string(), "fd63:dcd:2966:1002::/64");
    assert_eq!(vps.local().to_string(), "fd63:dcd:2966:1002::3");
    // The relay handle of the NAS through the VPS is made of the plan and the port of its record.
    let handle = netmap.address_plan().ula().transport(vps.node(), node(NAS));
    assert_eq!(
        handle.map(|addr| addr.to_string()).as_deref(),
        Ok("fd63:dcd:2966:1002::4")
    );
    assert_eq!(as_member(mesh_peer(&netmap, NAS)).wg_port(), 51_821);
}

#[test]
fn a_relay_allows_each_node_its_transport_address_in_the_relays_prefix() {
    let netmap = Scene::home().netmap(VPS, &[], T0);
    assert_eq!(netmap.roles(), Roles::RELAY);
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 3, 4, 5, 6]);
    // Node N, on relay R: N's app addresses and N's transport address in R's prefix.
    assert_eq!(
        allowed(mesh_peer(&netmap, BOX)),
        [
            "100.80.7.3/32",
            "fd63:dcd:2966::3/128",
            "fd63:dcd:2966:1002::3/128"
        ]
    );
    // The hub is a node to this relay, and a relay and a gateway to everyone.
    assert_eq!(
        allowed(mesh_peer(&netmap, HUB)),
        [
            "100.80.7.1/32",
            "100.80.7.20/32",
            "100.80.7.21/32",
            "fd63:dcd:2966::1/128",
            "fd63:dcd:2966::14/128",
            "fd63:dcd:2966::15/128",
            "fd63:dcd:2966:1001::/64",
            "fd63:dcd:2966:1002::1/128"
        ]
    );
    // The relay carries a transport address for the other relay, and none in its own prefix: a relay
    // never uses a relay handle through itself.
    assert_eq!(
        addresses(&netmap, DeviceId::Mesh),
        [
            "100.80.7.2/32",
            "fd63:dcd:2966::2/128",
            "fd63:dcd:2966:1001::2/128"
        ]
    );
    // It routes its own transport prefix to the mesh device, where each address in it is one peer's.
    assert_eq!(
        routes(&netmap),
        [
            "100.80.7.0/24 dev hpk0 mtu 1280 advmss 1160",
            "fd63:dcd:2966::/64 dev hpk0 mtu 1280 advmss 1140",
            "fd63:dcd:2966:1002::/64 dev hpk0",
            "fd63:dcd:2966:1001::/64 dev hpk0"
        ]
    );
    assert_eq!(
        netmap
            .relays()
            .iter()
            .map(hopak_core::Relay::node)
            .collect::<Vec<_>>(),
        [node(HUB)]
    );
    // The pairs it forwards between are those of the policy: every two of the five other nodes.
    let pairs = usable_policy(&netmap).relay_pairs();
    assert_eq!(pairs.len(), 10);
}

#[test]
fn a_gateway_installs_its_spokes_on_the_spoke_device_with_their_preshared_keys() {
    let netmap = Scene::home().netmap(HUB, &[STOCK, KIOSK], T0);
    assert_eq!(netmap.roles(), Roles::ALL);
    let device = netmap.gateway().expect("a gateway has a spoke device");
    assert_eq!(device.id(), DeviceId::Gateway);
    assert_eq!(peer_ids(&netmap, DeviceId::Gateway), [20, 21]);
    // Spoke, on hpk-gw0: its two app addresses.
    let stock = peer(&netmap, DeviceId::Gateway, STOCK);
    assert_eq!(allowed(stock), ["100.80.7.20/32", "fd63:dcd:2966::14/128"]);
    assert_eq!(stock.key(), mesh_key(STOCK));
    assert_eq!(
        stock.psk().map(Psk::expose_bytes),
        Some(psk(STOCK).expose_bytes())
    );
    assert_eq!(stock.keepalive(), Keepalive::Fixed { keepalive_s: 0 });
    assert_eq!(stock.static_endpoints(), []);
    let PeerKind::Spoke(entry) = stock.kind() else {
        panic!("{stock:?}");
    };
    assert_eq!(entry.psk_commit(), psk(STOCK).commit(common::mesh(), node(STOCK)));
    let kiosk = peer(&netmap, DeviceId::Gateway, KIOSK);
    assert_eq!(
        kiosk.psk().map(Psk::expose_bytes),
        Some(psk(KIOSK).expose_bytes())
    );
    // Section 7.1: hpk-gw0 carries no address, and its MTU is the mesh MTU.
    assert_eq!(addresses(&netmap, DeviceId::Gateway), [] as [&str; 0]);
    assert_eq!(device.mtu(), 1280);
    // Section 7.3: one pair of routes per spoke, each naming the gateway's app address as its source.
    assert_eq!(
        routes(&netmap),
        [
            "100.80.7.0/24 dev hpk0 mtu 1280 advmss 1160",
            "fd63:dcd:2966::/64 dev hpk0 mtu 1280 advmss 1140",
            "fd63:dcd:2966:1001::/64 dev hpk0",
            "fd63:dcd:2966:1002::/64 dev hpk0",
            "100.80.7.20/32 dev hpk-gw0 src 100.80.7.1",
            "fd63:dcd:2966::14/128 dev hpk-gw0 src fd63:dcd:2966::1",
            "100.80.7.21/32 dev hpk-gw0 src 100.80.7.1",
            "fd63:dcd:2966::15/128 dev hpk-gw0 src fd63:dcd:2966::1"
        ]
    );
    // On the mesh device the hub is a relay to every node, and the other gateway carries its own spoke.
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [2, 3, 4, 5, 6]);
    assert_eq!(
        allowed(mesh_peer(&netmap, BOX)),
        [
            "100.80.7.3/32",
            "fd63:dcd:2966::3/128",
            "fd63:dcd:2966:1001::3/128"
        ]
    );
    assert_eq!(
        allowed(mesh_peer(&netmap, GW2)),
        [
            "100.80.7.6/32",
            "100.80.7.22/32",
            "fd63:dcd:2966::6/128",
            "fd63:dcd:2966::16/128",
            "fd63:dcd:2966:1001::6/128"
        ]
    );
    // The spokes' own addresses are on no entry of the mesh device.
    let on_mesh = netmap
        .mesh()
        .peers()
        .iter()
        .flat_map(hopak_core::Peer::allowed_ips);
    assert!(
        on_mesh.clone().all(|net| !app(STOCK).contains(net)),
        "{:?}",
        netmap.mesh()
    );
    // The gateway's forward chain has the flows of its two spokes.
    let policy = usable_policy(&netmap);
    assert!(
        policy
            .forward()
            .iter()
            .any(|rule| rule.src().node() == node(STOCK))
    );
    assert!(
        policy
            .forward()
            .iter()
            .any(|rule| rule.src().node() == node(KIOSK))
    );
}

#[test]
fn a_gateway_without_spokes_still_has_its_spoke_device() {
    let mut scene = Scene::home();
    scene.roster.spokes.clear();
    let netmap = scene.netmap(GW2, &[], T0);
    let device = netmap.gateway().expect("the gateway role gives the device");
    assert_eq!(device.peers().len(), 0);
    assert_eq!(
        routes(&netmap)
            .iter()
            .filter(|route| route.contains("hpk-gw0"))
            .count(),
        0
    );
}

#[test]
fn a_gateway_installs_a_spoke_only_with_the_preshared_key_its_entry_commits_to() {
    let state = Scene::home().state();
    // The key of the kiosk is not held, and the one held for the stock phone is another spoke's.
    let mut held = BTreeMap::new();
    held.insert(node(STOCK), psk(TABLET));
    let (netmap, _) = build_netmap(&state, node(HUB), &held, at(T0)).expect("the hub has a netmap");
    assert_eq!(peer_ids(&netmap, DeviceId::Gateway), [] as [u16; 0]);
    assert_eq!(
        routes(&netmap)
            .iter()
            .filter(|route| route.contains("hpk-gw0"))
            .count(),
        0
    );
    // A spoke that is not installed has no rule on its gateway either.
    let policy = usable_policy(&netmap);
    let names = |id: NodeId| {
        policy.ingress().iter().any(|rule| rule.src().node() == id)
            || policy
                .forward()
                .iter()
                .any(|rule| rule.src().node() == id || rule.dst().node() == id)
    };
    assert!(!names(node(STOCK)) && !names(node(KIOSK)), "{policy:?}");
    // The spoke of the other gateway is carried by that gateway, whatever this one holds.
    assert!(names(node(TABLET)), "{policy:?}");
    // A key for a spoke of another gateway installs nothing here.
    let netmap = netmap_with(&state, GW2, &[STOCK, KIOSK]);
    assert_eq!(peer_ids(&netmap, DeviceId::Gateway), [] as [u16; 0]);
    let netmap = netmap_with(&state, GW2, &[TABLET]);
    assert_eq!(peer_ids(&netmap, DeviceId::Gateway), [22]);
}

fn netmap_with(state: &hopak_trust::TrustState, me: u8, held: &[u8]) -> Netmap {
    netmap(state, me, held, T0)
}

// What the wall clock takes out.

#[test]
fn a_spoke_past_its_not_after_is_dropped_by_every_node() {
    let state = Scene::home().state();
    let (before, at_lapse) = (SPOKES_LAPSE - 1, SPOKES_LAPSE);
    // Its gateway holds no peer and no route for it.
    let hub = netmap(&state, HUB, &[STOCK, KIOSK], before);
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [20, 21]);
    let hub = netmap(&state, HUB, &[STOCK, KIOSK], at_lapse);
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [21]);
    assert_eq!(
        routes(&hub)[4..],
        [
            "100.80.7.21/32 dev hpk-gw0 src 100.80.7.1",
            "fd63:dcd:2966::15/128 dev hpk-gw0 src fd63:dcd:2966::1"
        ]
    );
    let forwards = usable_policy(&hub).forward();
    assert!(
        forwards
            .iter()
            .all(|rule| rule.src().node() != node(STOCK) && rule.dst().node() != node(STOCK))
    );
    // Every other node stops routing its addresses to the gateway and stops accepting it as a source.
    let (records_before, records_at) = (Scene::home(), Scene::home());
    for (scene, now, expect) in [(records_before, before, true), (records_at, at_lapse, false)] {
        // The records are renewed here, so that only the spoke lapses.
        let mut scene = scene;
        for record in &mut scene.records {
            // A record is valid for 90 days at most (DESIGN.md section 13.2), so the renewed one is issued
            // later.
            record.issued_at = SPOKES_LAPSE + DAY - 90 * DAY;
            record.not_after = SPOKES_LAPSE + DAY;
        }
        let netmap = scene.netmap(BOX, &[], now);
        let carried = allowed(mesh_peer(&netmap, HUB)).contains(&"100.80.7.20/32".to_owned());
        assert_eq!(carried, expect, "at {now}");
        assert_eq!(ingress_sources(&netmap).contains(&20), expect, "at {now}");
        // The spoke that never lapses stays.
        assert!(allowed(mesh_peer(&netmap, HUB)).contains(&"100.80.7.21/32".to_owned()));
        assert!(ingress_sources(&netmap).contains(&21));
    }
}

#[test]
fn a_member_whose_record_has_expired_is_dropped_by_ordinary_nodes() {
    let mut scene = Scene::home();
    let lapses = T0 + 10 * DAY;
    scene.record_mut(NAS).not_after = lapses;
    let state = scene.state();
    let before = netmap(&state, BOX, &[], lapses - 1);
    assert_eq!(peer_ids(&before, DeviceId::Mesh), [1, 2, 4, 5, 6]);
    assert_eq!(ingress_sources(&before), [1, 2, 4, 5, 6, 20, 21, 22]);
    let after = netmap(&state, BOX, &[], lapses);
    assert_eq!(peer_ids(&after, DeviceId::Mesh), [1, 2, 5, 6]);
    // No peer, no rule: the filter does not name the node any more.
    assert_eq!(ingress_sources(&after), [1, 2, 5, 6, 20, 21, 22]);
    assert_eq!(visible(&after), [1, 2, 5, 6]);
}

#[test]
fn a_relay_and_the_coordinator_host_keep_an_expired_member_on_the_control_and_sync_ports() {
    let mut scene = Scene::home();
    let lapses = T0 + 10 * DAY;
    scene.record_mut(NAS).not_after = lapses;
    let state = scene.state();
    for static_host in [HUB, VPS] {
        let netmap = netmap(&state, static_host, &[], lapses);
        // The entry stays, with the last key known and the addresses of its kind.
        let nas = mesh_peer(&netmap, NAS);
        assert_eq!(nas.key(), mesh_key(NAS));
        assert_eq!(as_member(nas).access(), Access::ControlOnly);
        assert_eq!(
            allowed(nas),
            [app(NAS)[0], app(NAS)[1], transport(static_host, NAS)].map(|net| net.to_string())
        );
        // It is in no rule: not as a source, not as a visible peer, not in a relayed pair.
        assert!(!ingress_sources(&netmap).contains(&4), "{static_host}");
        assert!(!visible(&netmap).contains(&4), "{static_host}");
        let pairs = usable_policy(&netmap).relay_pairs();
        assert!(
            pairs
                .iter()
                .all(|pair| pair.nodes().0 != node(NAS) && pair.nodes().1 != node(NAS))
        );
        // Everyone else is as before.
        assert_eq!(as_member(mesh_peer(&netmap, BOX)).access(), Access::Full);
    }
}

#[test]
fn a_node_keeps_a_relay_and_the_coordinator_host_whose_record_has_expired() {
    let mut scene = Scene::home();
    let lapses = T0 + 10 * DAY;
    scene.record_mut(HUB).not_after = lapses;
    scene.record_mut(GW2).not_after = lapses;
    let state = scene.state();
    let netmap = netmap(&state, BOX, &[], lapses);
    // The exception holds in both directions: the hub stays, restricted. The second gateway is neither a
    // relay nor the coordinator host and goes.
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 4, 5]);
    let hub = mesh_peer(&netmap, HUB);
    assert_eq!(as_member(hub).access(), Access::ControlOnly);
    assert_eq!(hub.key(), mesh_key(HUB));
    // A restricted gateway carries no spoke, and the relay keeps its transport prefix: what arrives
    // through it is authenticated end to end.
    assert_eq!(
        allowed(hub),
        ["100.80.7.1/32", "fd63:dcd:2966::1/128", "fd63:dcd:2966:1001::/64"]
    );
    assert_eq!(
        netmap
            .relays()
            .iter()
            .map(hopak_core::Relay::node)
            .collect::<Vec<_>>(),
        [node(HUB), node(VPS)]
    );
    // Neither the restricted hub, nor its spokes, nor the gateway that went, nor its spoke, has a rule.
    assert_eq!(ingress_sources(&netmap), [2, 4, 5]);
    assert_eq!(visible(&netmap), [2, 4, 5]);
}

#[test]
fn a_member_without_a_record_has_no_peer_entry() {
    let netmap = Scene::home().without_record(GW2).netmap(BOX, &[], T0);
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 4, 5]);
    // Without its gateway as a peer, a spoke has no route to this node and no rule on it.
    assert_eq!(ingress_sources(&netmap), [1, 2, 4, 5, 20, 21]);
    // A relay without a record is no relay to this node: no entry, no transport address, no route.
    let netmap = Scene::home().without_record(VPS).netmap(BOX, &[], T0);
    assert_eq!(
        netmap
            .relays()
            .iter()
            .map(hopak_core::Relay::node)
            .collect::<Vec<_>>(),
        [node(HUB)]
    );
    assert_eq!(addresses(&netmap, DeviceId::Mesh).len(), 3);
    assert_eq!(routes(&netmap).len(), 3);
}

#[test]
fn a_node_whose_own_record_is_missing_or_expired_still_has_its_netmap() {
    // Its own record decides what others hold of it, not what it holds of others.
    let with = Scene::home().netmap(BOX, &[], T0);
    let without = Scene::home().without_record(BOX).netmap(BOX, &[], T0);
    assert_eq!(with, without);
}

#[test]
fn a_stale_roster_under_enforce_cuts_an_ordinary_node_down_to_relays_and_the_coordinator_host() {
    let mut scene = Scene::home();
    scene.params_mut().freshness_mode = 2;
    scene.params_mut().freshness_quorum = 2;
    let state = scene.state();
    let stale_from = T0 + TTL + 1;
    let fresh = netmap(&state, BOX, &[], stale_from - 1);
    assert_eq!(peer_ids(&fresh, DeviceId::Mesh), [1, 2, 4, 5, 6]);
    let cut = netmap(&state, BOX, &[], stale_from);
    assert_eq!(peer_ids(&cut, DeviceId::Mesh), [1, 2]);
    assert_eq!(as_member(mesh_peer(&cut, HUB)).access(), Access::Full);
    assert_eq!(as_member(mesh_peer(&cut, VPS)).access(), Access::Full);
    // The second gateway went, and its spoke with it; the hub's spokes stay.
    assert_eq!(ingress_sources(&cut), [1, 2, 20, 21]);
    assert_eq!(next_change(&state, BOX, &[], stale_from - 1), Some(stale_from));
}

#[test]
fn a_stale_relay_under_enforce_keeps_the_other_members_restricted_and_a_gateway_its_spokes() {
    let mut scene = Scene::home();
    scene.params_mut().freshness_mode = 2;
    scene.params_mut().freshness_quorum = 2;
    let state = scene.state();
    let stale_from = T0 + TTL + 1;
    let cut = netmap(&state, HUB, &[STOCK, KIOSK], stale_from);
    assert_eq!(peer_ids(&cut, DeviceId::Mesh), [2, 3, 4, 5, 6]);
    assert_eq!(as_member(mesh_peer(&cut, VPS)).access(), Access::Full);
    for id in [BOX, NAS, PHONE, GW2] {
        assert_eq!(
            as_member(mesh_peer(&cut, id)).access(),
            Access::ControlOnly,
            "{id}"
        );
    }
    // A gateway keeps its spokes until their not_after.
    assert_eq!(peer_ids(&cut, DeviceId::Gateway), [20, 21]);
    assert_eq!(ingress_sources(&cut), [2, 20, 21]);
}

#[test]
fn a_warning_roster_that_goes_stale_changes_nothing() {
    let state = Scene::home().state();
    let stale_from = T0 + TTL + 1;
    assert_eq!(
        netmap(&state, BOX, &[], stale_from - 1),
        netmap(&state, BOX, &[], stale_from)
    );
    // So the next change is the first record to expire, not the moment the roster goes stale.
    assert_eq!(next_change(&state, BOX, &[], T0), Some(RECORDS_LAPSE));
}

#[test]
fn a_cut_that_takes_nothing_from_a_node_is_no_change_for_it() {
    // Under a policy without a rule the box holds the hub and the VPS alone: the coordinator host and a
    // relay, which a node keeps as they are when its roster goes stale under `enforce` (section 10.3).
    let mut scene = Scene::home().without_member(GW2).with_policy("version = 1\n");
    scene
        .roster
        .spokes
        .retain(|spoke| spoke.gateway != u32::from(GW2));
    scene.params_mut().freshness_mode = 2;
    scene.params_mut().freshness_quorum = 2;
    let state = scene.state();
    let stale_from = T0 + TTL + 1;
    let fresh = netmap(&state, BOX, &[], stale_from - 1);
    assert_eq!(peer_ids(&fresh, DeviceId::Mesh), [1, 2]);
    assert_eq!(netmap(&state, BOX, &[], stale_from), fresh);
    // So the box is not woken at that moment: its next change is the first record to expire.
    assert_eq!(next_change(&state, BOX, &[], T0), Some(RECORDS_LAPSE));
    assert_eq!(next_change(&state, BOX, &[], stale_from - 1), Some(RECORDS_LAPSE));
    // The relay is woken: at that moment it restricts every member that is no relay itself.
    assert_eq!(next_change(&state, VPS, &[], T0), Some(stale_from));
    let cut = netmap(&state, VPS, &[], stale_from);
    assert_eq!(as_member(mesh_peer(&cut, HUB)).access(), Access::Full);
    assert_eq!(as_member(mesh_peer(&cut, BOX)).access(), Access::ControlOnly);
}

// Visibility.

#[test]
fn a_node_holds_a_peer_entry_only_for_nodes_it_has_a_flow_with_and_for_infrastructure() {
    let scene = Scene::home().with_policy(NARROW);
    // The box has a flow with the hub alone. Relays, the coordinator host and gateways are always peers.
    let netmap = scene.netmap(BOX, &[], T0);
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 6]);
    assert_eq!(visible(&netmap), [1, 2, 6]);
    assert_eq!(ingress_sources(&netmap), [] as [u16; 0]);
    // The NAS and the phone have a flow, in one direction, and an entry at both ends.
    assert_eq!(
        peer_ids(&scene.netmap(NAS, &[], T0), DeviceId::Mesh),
        [1, 2, 5, 6]
    );
    let phone = scene.netmap(PHONE, &[], T0);
    assert_eq!(peer_ids(&phone, DeviceId::Mesh), [1, 2, 4, 6]);
    assert_eq!(ingress_sources(&phone), [4]);
    // A relay holds every node.
    assert_eq!(
        peer_ids(&scene.netmap(VPS, &[], T0), DeviceId::Mesh),
        [1, 3, 4, 5, 6]
    );
}

#[test]
fn a_policy_that_cannot_be_used_leaves_the_peers_that_need_no_flow_and_allows_nothing() {
    let broken = "version = 1\n[[allow]]\nsrc = [\"nobody\"]\ndst = [\"*\"]\nports = [\"*\"]\n";
    let scene = Scene::home().with_policy(broken);
    let state = scene.state();
    let netmap = netmap(&state, BOX, &[], T0);
    // The netmap says why, with the compiler's own error, and enforces the text without a rule.
    let fault = netmap
        .policy()
        .fault()
        .expect("the policy names a node the roster does not hold");
    assert!(matches!(fault, PolicyError::Invalid { line: 3, .. }), "{fault:?}");
    let roster = state.roster().expect("a roster is held").object();
    assert_eq!(Some(fault), compile(roster, node(BOX)).as_ref().err());
    let compiled = netmap.policy().compiled();
    assert_eq!(compiled.ingress(), []);
    assert_eq!(compiled.forward(), []);
    // An ordinary node keeps relays, the coordinator host and gateways, through which the roster that
    // repairs the policy arrives, with the addresses of their kinds.
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 6]);
    assert_eq!(allowed(mesh_peer(&netmap, VPS)).len(), 3);
    assert_eq!(as_member(mesh_peer(&netmap, HUB)).access(), Access::Full);
    // A relay, the coordinator host and a gateway keep every member.
    for id in [HUB, VPS, GW2] {
        let ids = peer_ids(&netmap_with(&state, id, &[]), DeviceId::Mesh);
        assert_eq!(ids.len(), 5, "{id}: {ids:?}");
    }
    // A gateway still installs its spokes: the roster entry admits them, not the policy.
    let hub = netmap_with(&state, HUB, &[STOCK, KIOSK]);
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [20, 21]);
    // A text that is no TOML, and one of a later version, are faults of the same kind.
    for (text, kind) in [("version = 1\n[[allow\n", "syntax"), ("version = 2\n", "version")] {
        let netmap = Scene::home().with_policy(text).netmap(BOX, &[], T0);
        let fault = netmap.policy().fault().expect("the text cannot be used");
        match kind {
            "syntax" => assert!(matches!(fault, PolicyError::Syntax { .. }), "{fault:?}"),
            _ => assert!(matches!(fault, PolicyError::Invalid { line: 1, .. }), "{fault:?}"),
        }
        assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 6], "{kind}");
    }
}

#[test]
fn an_unusable_policy_is_enforced_as_the_text_without_a_rule() {
    // DESIGN.md section 8.2: the node enforces the text `version = 1`, whatever the text says. This pins
    // the whole netmap to the one of that text, for every node of the fixture mesh, apart from the fault.
    let broken = Scene::home().with_policy("version = 2\n").state();
    let empty = Scene::home().with_policy("version = 1\n").state();
    for id in [HUB, VPS, BOX, NAS, PHONE, GW2] {
        let without_rule = netmap_with(&empty, id, &[]);
        assert_eq!(visible(&without_rule), peer_ids(&without_rule, DeviceId::Mesh));
        let unusable = netmap_with(&broken, id, &[]);
        assert!(unusable.policy().fault().is_some(), "{id}");
        assert_eq!(
            peer_ids(&unusable, DeviceId::Mesh),
            peer_ids(&without_rule, DeviceId::Mesh),
            "{id}"
        );
        assert_eq!(unusable.mesh(), without_rule.mesh(), "{id}");
        assert_eq!(unusable.routes(), without_rule.routes(), "{id}");
        assert_eq!(unusable.policy().compiled(), usable_policy(&without_rule), "{id}");
    }
}

#[test]
fn a_relay_under_an_unusable_policy_keeps_the_pairs_that_hold_infrastructure() {
    // ISSUES #20: under a text that cannot be used the relay of the fixture mesh still forwards between
    // the nodes and the coordinator host or a gateway, so a node behind NAT reaches the hub through it.
    let state = Scene::home().with_policy("version = 2\n").state();
    let relay = netmap_with(&state, VPS, &[]);
    let policy = relay.policy();
    assert!(
        matches!(policy.fault(), Some(PolicyError::Invalid { line: 1, .. })),
        "{policy:?}"
    );
    let pairs: Vec<(u16, u16)> = policy
        .compiled()
        .relay_pairs()
        .iter()
        .map(|pair| (pair.nodes().0.get(), pair.nodes().1.get()))
        .collect();
    // The box, the NAS and the phone have no flow with each other; each has one with the hub and with
    // the second gateway, and the hub with the second gateway.
    assert_eq!(pairs, [(1, 3), (1, 4), (1, 5), (1, 6), (3, 6), (4, 6), (5, 6)]);
    // The same as the compiler gives for the text without a rule.
    let roster = state.roster().expect("a roster is held").object();
    let without_rules = hopak_policy::Compiled::without_rules(roster, node(VPS)).expect("a member");
    assert_eq!(policy.compiled(), &without_rules);
}

// Invites.

#[test]
fn the_coordinator_host_and_every_relay_hold_an_open_invite_as_a_peer() {
    let mut scene = Scene::home();
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "")];
    let state = scene.state();
    // The coordinator host: the invite's app addresses, for its control port.
    let hub = netmap_with(&state, HUB, &[]);
    let peer = mesh_peer(&hub, NEWBOX);
    assert_eq!(peer.key(), mesh_key(NEWBOX));
    assert_eq!(*peer.kind(), PeerKind::Invite);
    assert_eq!(allowed(peer), ["100.80.7.30/32", "fd63:dcd:2966::1e/128"]);
    assert_eq!(peer.keepalive(), Keepalive::Fixed { keepalive_s: 0 });
    assert_eq!(peer.initial_endpoint(), None);
    assert_eq!(peer.psk().map(Psk::fingerprint), None);
    // A relay that is not the coordinator host: the invite's transport address in its prefix, between
    // which and the coordinator host's it forwards as the introducer.
    let vps = netmap_with(&state, VPS, &[]);
    assert_eq!(allowed(mesh_peer(&vps, NEWBOX)), ["fd63:dcd:2966:1002::1e/128"]);
    // Nobody else holds it: other nodes add a newcomer only from a member entry.
    for id in [BOX, NAS, PHONE, GW2] {
        let ids = peer_ids(&netmap_with(&state, id, &[]), DeviceId::Mesh);
        assert!(!ids.contains(&30), "{id}: {ids:?}");
    }
    // An invite is no end of a flow: no rule names it.
    assert!(!ingress_sources(&hub).contains(&30));
    assert!(!visible(&hub).contains(&30));
}

#[test]
fn a_coordinator_host_that_is_no_relay_allows_an_open_invite_its_app_addresses() {
    // The roles lie apart, as with an introducer other than the coordinator host (section 3.3): the hub
    // coordinates and the VPS alone relays.
    let mut scene = Scene::home();
    let roles = Roles::COORDINATOR | Roles::GATEWAY | Roles::WITNESS;
    scene.member_mut(HUB).roles = roles.bits();
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "")];
    let state = scene.state();
    let hub = netmap_with(&state, HUB, &[]);
    assert_eq!(hub.roles(), roles);
    // The coordinator host owns no transport prefix. The invite reaches its control port from its app
    // addresses, and nothing of a transport prefix is on its entry.
    let peer = mesh_peer(&hub, NEWBOX);
    assert_eq!(*peer.kind(), PeerKind::Invite);
    assert_eq!(allowed(peer), ["100.80.7.30/32", "fd63:dcd:2966::1e/128"]);
    // The relay holds the invite at its transport address, and the coordinator host at its own, between
    // which it forwards.
    let vps = netmap_with(&state, VPS, &[]);
    assert_eq!(allowed(mesh_peer(&vps, NEWBOX)), ["fd63:dcd:2966:1002::1e/128"]);
    assert!(allowed(mesh_peer(&vps, HUB)).contains(&"fd63:dcd:2966:1002::1/128".to_owned()));
    assert_eq!(next_change(&state, HUB, &[], T0), Some(INVITE_CLOSES));
}

#[test]
fn an_invite_peer_is_removed_when_the_invite_closes() {
    let mut scene = Scene::home();
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "")];
    let state = scene.state();
    for id in [HUB, VPS] {
        assert!(peer_ids(&netmap(&state, id, &[], INVITE_CLOSES - 1), DeviceId::Mesh).contains(&30));
        assert!(!peer_ids(&netmap(&state, id, &[], INVITE_CLOSES), DeviceId::Mesh).contains(&30));
        assert_eq!(next_change(&state, id, &[], T0), Some(INVITE_CLOSES));
    }
    // A node that holds no invite peer is not woken for it.
    assert_eq!(next_change(&state, BOX, &[], T0), Some(RECORDS_LAPSE));
}

#[test]
fn a_dial_out_invite_is_created_at_the_newcomers_endpoint_with_a_keepalive() {
    let mut scene = Scene::home();
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "203.0.113.30:51821")];
    let netmap = scene.netmap(HUB, &[], T0);
    let peer = mesh_peer(&netmap, NEWBOX);
    assert_eq!(
        peer.keepalive(),
        Keepalive::Fixed {
            keepalive_s: KEEPALIVE_S
        }
    );
    assert_eq!(
        peer.initial_endpoint(),
        Some("203.0.113.30:51821".parse().unwrap())
    );
    // A name is kept as a candidate and resolved by the host.
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "vps.example.net:51821")];
    let netmap = scene.netmap(HUB, &[], T0);
    let peer = mesh_peer(&netmap, NEWBOX);
    assert_eq!(
        peer.static_endpoints()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["vps.example.net:51821"]
    );
    assert_eq!(peer.initial_endpoint(), None);
    assert_eq!(
        peer.keepalive(),
        Keepalive::Fixed {
            keepalive_s: KEEPALIVE_S
        }
    );
    // An endpoint inside the mesh is no endpoint: the invite then dials in or not at all.
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "100.80.7.9:51821")];
    let netmap = scene.netmap(HUB, &[], T0);
    let peer = mesh_peer(&netmap, NEWBOX);
    assert_eq!(peer.static_endpoints(), []);
    assert_eq!(peer.keepalive(), Keepalive::Fixed { keepalive_s: 0 });
}

#[test]
fn an_invite_that_became_a_member_is_a_member_peer_with_its_mesh_key() {
    let mut scene = Scene::home();
    scene.roster.invites = vec![invite(NEWBOX, "newbox", INVITE_CLOSES, "")];
    let invited = scene.netmap(HUB, &[], T0);
    assert_eq!(*mesh_peer(&invited, NEWBOX).kind(), PeerKind::Invite);
    // The roster that confirms the newcomer lists it as a member, and its first record gives its mesh key.
    scene.roster.invites.clear();
    scene
        .roster
        .members
        .push(member(NEWBOX, "newbox", Roles::NONE, &[]));
    let mut record = common::record(NEWBOX);
    record.wg_pub = rekeyed(NEWBOX).into();
    scene.records.push(record);
    let joined = scene.netmap(HUB, &[], T0);
    let peer = mesh_peer(&joined, NEWBOX);
    assert_eq!(peer.key(), rekeyed(NEWBOX));
    assert_eq!(as_member(peer).access(), Access::Full);
    assert_eq!(
        allowed(peer),
        [
            "100.80.7.30/32",
            "fd63:dcd:2966::1e/128",
            "fd63:dcd:2966:1001::1e/128"
        ]
    );
}

// Keepalives and candidates.

#[test]
fn the_keepalive_is_fixed_where_the_signed_state_fixes_it() {
    let state = Scene::home().state();
    // A relay or other static peer, from a node that has no static endpoint itself: 25 s.
    let from_box = netmap_with(&state, BOX, &[]);
    for id in [HUB, VPS, GW2] {
        assert_eq!(
            mesh_peer(&from_box, id).keepalive(),
            Keepalive::Fixed { keepalive_s: 25 },
            "{id}"
        );
    }
    // A member without a static endpoint starts on a relay handle, and its keepalive follows its path.
    for id in [NAS, PHONE] {
        assert_eq!(mesh_peer(&from_box, id).keepalive(), Keepalive::ByPath, "{id}");
        assert_eq!(mesh_peer(&from_box, id).keepalive().initial_s(), 0);
    }
    // Between two static peers neither end is behind a mapping that would close.
    let from_hub = netmap_with(&state, HUB, &[]);
    for id in [VPS, GW2] {
        assert_eq!(
            mesh_peer(&from_hub, id).keepalive(),
            Keepalive::Fixed { keepalive_s: 0 },
            "{id}"
        );
    }
    // The relay's view of a NAT-ed node: the node keeps the mapping open, not the relay.
    assert_eq!(mesh_peer(&from_hub, BOX).keepalive(), Keepalive::ByPath);
    assert_eq!(KEEPALIVE_S, 25);
}

#[test]
fn a_peer_carries_what_the_path_manager_needs_from_the_signed_state() {
    let mut scene = Scene::home();
    scene.record_mut(HUB).local_endpoints = vec![
        "100.100.1.10:51821".into(),
        "[fd00:1:2:3::10]:51821".into(),
        "127.0.0.1:51821".into(),
        "100.80.7.1:51821".into(),
    ];
    scene.record_mut(PHONE).wg_port = 40_000;
    let netmap = scene.netmap(BOX, &[], T0);
    let hub = mesh_peer(&netmap, HUB);
    assert_eq!(as_member(hub).roles(), Roles::ALL);
    assert!(!as_member(hub).is_mobile());
    // The interface addresses a relay publishes are local candidates: private ones pass, and a loopback
    // address and one inside the mesh do not.
    assert_eq!(
        as_member(hub)
            .local_endpoints()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["100.100.1.10:51821", "[fd00:1:2:3::10]:51821"]
    );
    // The static candidates are those of the roster, in its order, names included.
    assert_eq!(
        hub.static_endpoints()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["home.example.net:51821", "192.0.2.1:51821"]
    );
    // The peer is created at the first candidate that is an address.
    assert_eq!(hub.initial_endpoint(), Some("192.0.2.1:51821".parse().unwrap()));
    let phone = mesh_peer(&netmap, PHONE);
    assert!(as_member(phone).is_mobile());
    assert_eq!(as_member(phone).wg_port(), 40_000);
    assert_eq!(phone.static_endpoints(), []);
    assert_eq!(phone.initial_endpoint(), None);
}

#[test]
fn a_member_whose_record_is_below_the_min_cap_stays_a_peer_marked_for_an_upgrade() {
    // DESIGN.md section 3.2 and ISSUES #16: the record is taken and the peer kept; the netmap says which
    // peers need an upgrade, as `TrustState::upgrade_required` does.
    let mut scene = Scene::home();
    scene.params_mut().min_cap = 2;
    for id in [HUB, VPS, NAS, PHONE, GW2] {
        scene.record_mut(id).cap = 2;
    }
    let state = scene.state();
    let netmap = netmap_with(&state, HUB, &[]);
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [2, 3, 4, 5, 6]);
    let marked: Vec<u16> = [VPS, BOX, NAS, PHONE, GW2]
        .into_iter()
        .filter(|id| as_member(mesh_peer(&netmap, *id)).upgrade_required())
        .map(u16::from)
        .collect();
    assert_eq!(marked, [3]);
    assert_eq!(as_member(mesh_peer(&netmap, BOX)).access(), Access::Full);
    // Under a roster that asks for nothing more, no peer is marked.
    let netmap = Scene::home().netmap(HUB, &[], T0);
    let peers = netmap.mesh().peers().iter();
    assert!(
        peers
            .filter_map(|peer| match peer.kind() {
                PeerKind::Member(member) => Some(member),
                PeerKind::Spoke(_) | PeerKind::Invite => None,
            })
            .all(|member| !member.upgrade_required())
    );
}

#[test]
fn a_static_endpoint_that_the_sanitiser_drops_is_no_candidate() {
    let mut scene = Scene::home();
    // Inside the mesh prefix, loopback, port-less by being unspecified, private, and one good address.
    scene.member_mut(VPS).static_endpoints = vec![
        "100.80.7.9:51821".into(),
        "127.0.0.1:51821".into(),
        "[fd63:dcd:2966:1001::9]:51821".into(),
        "100.100.0.2:51821".into(),
        "198.51.100.2:51821".into(),
    ];
    let netmap = scene.netmap(BOX, &[], T0);
    let vps = mesh_peer(&netmap, VPS);
    assert_eq!(
        vps.static_endpoints()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["198.51.100.2:51821"]
    );
    assert_eq!(
        vps.initial_endpoint(),
        Some("198.51.100.2:51821".parse().unwrap())
    );
    // A member none of whose static endpoints can be used is no static peer.
    scene.member_mut(VPS).static_endpoints = vec!["100.80.7.9:51821".into()];
    let netmap = scene.netmap(BOX, &[], T0);
    let vps = mesh_peer(&netmap, VPS);
    assert_eq!(vps.static_endpoints(), []);
    assert_eq!(vps.keepalive(), Keepalive::ByPath);
    // And a node whose own static endpoints cannot be used counts as one behind NAT.
    let from_vps = scene.netmap(VPS, &[], T0);
    assert_eq!(
        mesh_peer(&from_vps, HUB).keepalive(),
        Keepalive::Fixed { keepalive_s: 25 }
    );
}

#[test]
fn a_rekeyed_member_is_a_peer_under_its_new_key() {
    let mut scene = Scene::home();
    let before = scene.netmap(BOX, &[], T0);
    scene.record_mut(NAS).wg_pub = rekeyed(NAS).into();
    scene.record_mut(NAS).seq = T0 + 1;
    let after = scene.netmap(BOX, &[], T0);
    assert_eq!(mesh_peer(&before, NAS).key(), mesh_key(NAS));
    assert_eq!(mesh_peer(&after, NAS).key(), rekeyed(NAS));
    assert_eq!(allowed(mesh_peer(&before, NAS)), allowed(mesh_peer(&after, NAS)));
    assert_eq!(
        after.mesh().peer(&mesh_key(NAS)).map(hopak_core::Peer::node),
        None
    );
    // The gateway key of a record is the key of hpk-gw0, which spokes pin: it is no peer key of the mesh.
    assert_eq!(
        after.mesh().peer(&gateway_key(HUB)).map(hopak_core::Peer::node),
        None
    );
}

#[test]
fn another_mesh_mtu_moves_the_device_mtu_and_the_tcp_limit_with_it() {
    let mut scene = Scene::home();
    scene.params_mut().mtu = 1400;
    let netmap = scene.netmap(HUB, &[STOCK], T0);
    assert_eq!(netmap.mesh().mtu(), 1480);
    assert_eq!(netmap.gateway().map(hopak_core::Device::mtu), Some(1400));
    assert_eq!(
        routes(&netmap)[..2],
        [
            "100.80.7.0/24 dev hpk0 mtu 1400 advmss 1280",
            "fd63:dcd:2966::/64 dev hpk0 mtu 1400 advmss 1260"
        ]
    );
}

// Entries that are not in force.

#[test]
fn an_entry_that_two_rosters_of_one_serial_disagree_about_is_not_in_the_netmap() {
    let mut scene = Scene::home();
    // A second roster of the same serial, signed by the same authority, without the NAS and with the
    // kiosk bound to the other gateway.
    let mut rival = scene.roster.clone();
    rival.members.retain(|member| member.node_id != u32::from(NAS));
    for entry in &mut rival.spokes {
        if entry.node_id == u32::from(KIOSK) {
            entry.gateway = u32::from(GW2);
        }
    }
    scene.rival = Some(rival);
    let state = scene.state();
    assert!(state.equivocation().is_some(), "the fixture is contested");
    assert!(state.withheld().contains(&node(NAS)) && state.withheld().contains(&node(KIOSK)));
    let netmap = netmap_with(&state, BOX, &[]);
    assert_eq!(peer_ids(&netmap, DeviceId::Mesh), [1, 2, 5, 6]);
    // Whichever roster has the lower hash, no gateway carries the kiosk and no rule names it or the NAS.
    let carried: Vec<String> = [HUB, GW2]
        .iter()
        .flat_map(|id| allowed(mesh_peer(&netmap, *id)))
        .collect();
    assert!(!carried.contains(&"100.80.7.21/32".to_owned()), "{carried:?}");
    assert!(carried.contains(&"100.80.7.20/32".to_owned()), "{carried:?}");
    assert_eq!(ingress_sources(&netmap), [1, 2, 5, 6, 20, 22]);
    // The gateway does not install it either, though it holds the key.
    let hub = netmap_with(&state, HUB, &[STOCK, KIOSK]);
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [20]);
    // A node that is itself contested has no netmap, and it is told so apart from a revoked node.
    let refused = build_netmap(&state, node(NAS), &psks(&[]), at(T0));
    let contested = NetmapError::Contested {
        node: node(NAS),
        serial: Serial::from(1),
    };
    assert_eq!(refused.err(), Some(contested));
    assert_eq!(
        contested.to_string(),
        "the rosters of serial 1 disagree about the entry of node 4"
    );
    // So is a member that only the roster with the higher hash lists.
    let mut scene = Scene::home();
    let mut rival = scene.roster.clone();
    rival.members.push(member(7, "late", Roles::NONE, &[]));
    scene.rival = Some(rival);
    let state = scene.state();
    let refused = build_netmap(&state, node(7), &psks(&[]), at(T0));
    assert!(
        matches!(refused, Err(NetmapError::Contested { .. })),
        "{refused:?}"
    );
}

/// The fixture mesh without its rented relay, and a second roster of its serial that lists the hub with
/// one static endpoint fewer, as after a restore of the authority machine: in shape 1 the hub is the only
/// relay and the coordinator host.
fn contested_hub() -> hopak_trust::TrustState {
    let mut scene = Scene::home().without_member(VPS);
    let mut rival = scene.roster.clone();
    for entry in &mut rival.members {
        if entry.node_id == u32::from(HUB) {
            entry.static_endpoints.truncate(1);
        }
    }
    scene.rival = Some(rival);
    scene.state()
}

#[test]
fn a_hub_that_two_rosters_of_one_serial_disagree_about_stays_a_restricted_peer_in_both_directions() {
    // ISSUES #22. The hub's entry is withheld in both versions, and its spokes go with it.
    let state = contested_hub();
    assert!(state.equivocation().is_some(), "the fixture is contested");
    assert_eq!(
        state.withheld().iter().map(|id| id.get()).collect::<Vec<_>>(),
        [1, 20, 21]
    );
    // Every node keeps the hub as a peer restricted to the control and sync ports, on the hub's last
    // known key, with the addresses of its kind: it is where the roster that settles the serial comes
    // from. Its spokes stay withheld: the hub's entry carries none.
    for id in [BOX, NAS, PHONE, GW2] {
        let netmap = netmap_with(&state, id, &[]);
        let hub = mesh_peer(&netmap, HUB);
        assert_eq!(hub.key(), mesh_key(HUB), "{id}");
        assert_eq!(as_member(hub).access(), Access::ControlOnly, "{id}");
        let mut expected: Vec<String> = app(HUB).iter().map(ToString::to_string).collect();
        expected.push(transport_prefix(HUB).to_string());
        assert_eq!(allowed(hub), expected, "{id}");
        // It is still the relay, and in no rule of the policy.
        assert_eq!(
            netmap
                .relays()
                .iter()
                .map(|relay| relay.node().get())
                .collect::<Vec<_>>(),
            [1],
            "{id}"
        );
        assert!(!ingress_sources(&netmap).contains(&1), "{id}");
        assert!(!visible(&netmap).contains(&1), "{id}");
        assert!(!ingress_sources(&netmap).contains(&20), "{id}");
        // Nothing but a new object changes that.
        assert_eq!(next_change(&state, id, &[], T0), Some(RECORDS_LAPSE), "{id}");
    }
    // The hub has its netmap, and holds every member restricted in turn. Its spokes are not installed.
    let (hub, _) = build_netmap(&state, node(HUB), &psks(&[STOCK, KIOSK]), at(T0)).expect("a netmap");
    assert_eq!(peer_ids(&hub, DeviceId::Mesh), [3, 4, 5, 6]);
    for id in [BOX, NAS, PHONE, GW2] {
        assert_eq!(
            as_member(mesh_peer(&hub, id)).access(),
            Access::ControlOnly,
            "{id}"
        );
    }
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [] as [u16; 0]);
    assert_eq!(usable_policy(&hub).ingress(), []);
    assert_eq!(usable_policy(&hub).relay_pairs(), []);
}

// Errors.

#[test]
fn there_is_no_netmap_without_a_roster_or_for_a_node_that_is_no_member() {
    let empty = hopak_trust::TrustState::new(
        common::mesh(),
        hopak_trust::Anchor::AuthorityKey {
            key: common::authority().public_key(),
        },
    );
    let no_roster = build_netmap(&empty, node(BOX), &psks(&[]), at(T0));
    assert_eq!(no_roster.as_ref().err(), Some(&NetmapError::NoRoster));
    assert_eq!(NetmapError::NoRoster.to_string(), "no roster is held yet");

    let state = Scene::home().state();
    // A node id the roster does not hold, a spoke's and a revoked member's.
    let revoked = Scene::home().without_member(BOX).state();
    for (state, id) in [(&state, 99), (&state, STOCK), (&revoked, BOX)] {
        let refused = build_netmap(state, node(id), &psks(&[]), at(T0));
        let expected = NetmapError::NotAMember {
            node: node(id),
            serial: Serial::from(1),
        };
        assert_eq!(refused.err(), Some(expected), "{id}");
        assert_eq!(
            expected.to_string(),
            format!("node {id} is no member in force of roster 1")
        );
    }
}

// The next change.

#[test]
fn the_next_change_is_the_earliest_lapse_of_something_in_the_netmap() {
    let mut scene = Scene::home();
    scene.record_mut(NAS).not_after = T0 + 10 * DAY;
    scene.record_mut(HUB).not_after = T0 + 20 * DAY;
    let state = scene.state();
    // The box holds the NAS, then loses it; then the hub's entry is restricted; then the other records
    // expire, the last of which also takes the last spoke the box knew; after that only a new object
    // changes anything.
    assert_eq!(next_change(&state, BOX, &[], T0), Some(T0 + 10 * DAY));
    assert_eq!(
        next_change(&state, BOX, &[], T0 + 10 * DAY - 1),
        Some(T0 + 10 * DAY)
    );
    assert_eq!(next_change(&state, BOX, &[], T0 + 10 * DAY), Some(T0 + 20 * DAY));
    assert_eq!(next_change(&state, BOX, &[], T0 + 20 * DAY), Some(RECORDS_LAPSE));
    assert_eq!(next_change(&state, BOX, &[], RECORDS_LAPSE), None);
    // The gateway's own spoke lapses later than every record, and the gateway is told.
    assert_eq!(
        next_change(&state, HUB, &[STOCK], RECORDS_LAPSE),
        Some(SPOKES_LAPSE)
    );
    assert_eq!(next_change(&state, HUB, &[STOCK], SPOKES_LAPSE), None);
    // Without the key the spoke is not installed, so its lapse changes nothing for the gateway.
    assert_eq!(next_change(&state, HUB, &[], RECORDS_LAPSE), None);
}

#[test]
fn the_lapse_of_something_that_is_not_in_the_netmap_is_no_change() {
    let mut scene = Scene::home().with_policy(NARROW);
    // The NAS is no peer of the box under this policy, so its record is none of the box's business.
    scene.record_mut(NAS).not_after = T0 + 10 * DAY;
    let state = scene.state();
    assert_eq!(next_change(&state, BOX, &[], T0), Some(RECORDS_LAPSE));
    assert_eq!(next_change(&state, PHONE, &[], T0), Some(T0 + 10 * DAY));
}

// The builder that is kept.

#[test]
fn a_builder_that_is_kept_gives_what_a_fresh_one_gives_across_roster_changes() {
    let mut builder = NetmapBuilder::new(node(BOX));
    assert_eq!(builder.me(), node(BOX));
    let mut scene = Scene::home();
    let no_psks = psks(&[]);
    for (policy, now) in [
        (hopak_policy::Policy::INIT, T0),
        (hopak_policy::Policy::INIT, T0 + 10 * DAY),
        (NARROW, T0 + 10 * DAY),
        ("version = 9\n", T0 + 11 * DAY),
        (NARROW, RECORDS_LAPSE),
        (hopak_policy::Policy::INIT, T0),
    ] {
        scene.roster.policy_toml = policy.into();
        let state = scene.state();
        let kept = builder.build(&state, &no_psks, at(now));
        let fresh = build_netmap(&state, node(BOX), &no_psks, at(now));
        assert_eq!(kept, fresh, "{policy:?} at {now}");
        assert!(kept.is_ok(), "{kept:?}");
    }
    // It reports the errors of a fresh one too.
    let revoked = Scene::home().without_member(BOX).state();
    assert_eq!(
        builder.build(&revoked, &no_psks, at(T0)).err(),
        build_netmap(&revoked, node(BOX), &no_psks, at(T0)).err()
    );
}

#[test]
fn the_same_inputs_give_the_same_netmap() {
    let scene = Scene::home();
    let (first, second) = (
        scene.netmap(HUB, &[STOCK, KIOSK], T0),
        scene.netmap(HUB, &[STOCK, KIOSK], T0),
    );
    assert_eq!(first, second);
    // The order of the roster's lists reaches the netmap only where the design gives it meaning: the
    // order of relays. Peers are in the order of their keys.
    let keys: Vec<_> = first.mesh().peers().iter().map(hopak_core::Peer::key).collect();
    assert!(keys.is_sorted(), "{keys:?}");
    // A netmap prints no preshared key: a fingerprint stands in its place.
    let debug = format!("{first:?}");
    assert!(debug.contains("Psk(#"), "{debug}");
    let secret = format!("{:?}", psk(STOCK).expose_bytes());
    assert!(!debug.contains(&secret), "{debug}");
    // The prefixes of the fixtures, for the reader of the expected values above.
    assert_eq!(transport_prefix(HUB), net("fd63:dcd:2966:1001::/64"));
    assert_eq!(app(STOCK), [net("100.80.7.20/32"), net("fd63:dcd:2966::14/128")]);
    assert_eq!(spoke(STOCK, "phone-stock", HUB, 0).gateway, 1);
}

// The internet exit.

/// The node ids of a netmap's exit spokes, in the order of the netmap.
fn exit_ids(netmap: &Netmap) -> Vec<u16> {
    netmap.exits().iter().map(|exit| exit.node().get()).collect()
}

/// The fixture mesh with the grant of the internet exit on these spokes.
fn granted(ids: &[u8]) -> Scene {
    let mut scene = Scene::home();
    for id in ids {
        scene.spoke_mut(*id).exit = true;
    }
    scene
}

#[test]
fn a_gateway_lists_the_installed_spokes_with_the_grant_as_its_exits() {
    // DESIGN.md row 138. Only the kiosk has the grant: it is the one exit, with its two app addresses.
    let hub = granted(&[KIOSK]).netmap(HUB, &[STOCK, KIOSK], T0);
    let [exit] = hub.exits() else {
        panic!("one exit: {:?}", hub.exits());
    };
    assert_eq!(exit.node(), node(KIOSK));
    assert_eq!([IpNet::from(exit.v4()), IpNet::from(exit.v6())], app(KIOSK));
    assert_eq!(exit.v4().to_string(), "100.80.7.21");
    assert_eq!(exit.v6().to_string(), "fd63:dcd:2966::15");
    // Both spokes are installed, with the grant or without.
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [20, 21]);
    // The exits are in the order of their node ids, whatever the order of the roster.
    let mut scene = granted(&[STOCK, KIOSK]);
    scene.roster.spokes.reverse();
    let order: Vec<u32> = scene.roster.spokes.iter().map(|spoke| spoke.node_id).collect();
    assert_eq!(order, [22, 21, 20]);
    assert_eq!(exit_ids(&scene.netmap(HUB, &[STOCK, KIOSK], T0)), [20, 21]);
    // Without a grant no node has an exit, whatever keys it holds.
    let state = Scene::home().state();
    for id in [HUB, VPS, BOX, NAS, PHONE, GW2] {
        let netmap = netmap(&state, id, &[STOCK, KIOSK, TABLET], T0);
        assert_eq!(exit_ids(&netmap), [] as [u16; 0], "{id}");
    }
}

#[test]
fn a_spoke_with_the_grant_is_an_exit_only_where_it_is_installed() {
    let state = granted(&[STOCK, KIOSK, TABLET]).state();
    // Each gateway lists its own, with the keys it holds.
    assert_eq!(exit_ids(&netmap(&state, HUB, &[STOCK, KIOSK], T0)), [20, 21]);
    assert_eq!(exit_ids(&netmap(&state, GW2, &[TABLET], T0)), [22]);
    // Without the stock phone's key, or with another spoke's key in its place, it is not installed.
    assert_eq!(exit_ids(&netmap(&state, HUB, &[KIOSK], T0)), [21]);
    let mut held = BTreeMap::new();
    held.insert(node(STOCK), psk(TABLET));
    let (hub, _) = build_netmap(&state, node(HUB), &held, at(T0)).expect("the hub has a netmap");
    assert_eq!(exit_ids(&hub), [] as [u16; 0]);
    // The key of a spoke of another gateway makes no exit here.
    assert_eq!(exit_ids(&netmap(&state, HUB, &[TABLET], T0)), [] as [u16; 0]);
    assert_eq!(
        exit_ids(&netmap(&state, GW2, &[STOCK, KIOSK], T0)),
        [] as [u16; 0]
    );
    // The exit lapses with its spoke, at the time the builder names; the kiosk never lapses.
    assert_eq!(
        next_change(&state, HUB, &[STOCK, KIOSK], RECORDS_LAPSE),
        Some(SPOKES_LAPSE)
    );
    let before = netmap(&state, HUB, &[STOCK, KIOSK], SPOKES_LAPSE - 1);
    assert_eq!(exit_ids(&before), [20, 21]);
    let lapsed = netmap(&state, HUB, &[STOCK, KIOSK], SPOKES_LAPSE);
    assert_eq!(exit_ids(&lapsed), [21]);
    // A node that is no gateway lists none, even with every key.
    for id in [VPS, BOX, NAS, PHONE] {
        let netmap = netmap(&state, id, &[STOCK, KIOSK, TABLET], T0);
        assert_eq!(exit_ids(&netmap), [] as [u16; 0], "{id}");
    }
}

#[test]
fn rosters_of_one_serial_that_disagree_about_a_grant_leave_the_spoke_out() {
    // Section 3.2: the grant is part of the entry, so the spoke is withheld and its gateway installs
    // nothing for it. The kiosk has the grant in both rosters and stays an exit.
    let mut scene = granted(&[KIOSK]);
    let mut rival = scene.roster.clone();
    let stock = rival
        .spokes
        .iter_mut()
        .find(|spoke| spoke.node_id == u32::from(STOCK));
    stock.expect("the rival lists the stock phone").exit = true;
    scene.rival = Some(rival);
    let state = scene.state();
    assert!(state.equivocation().is_some(), "the fixture is contested");
    let withheld: Vec<u16> = state.withheld().iter().map(|id| id.get()).collect();
    assert_eq!(withheld, [20]);
    let hub = netmap(&state, HUB, &[STOCK, KIOSK], T0);
    assert_eq!(peer_ids(&hub, DeviceId::Gateway), [21]);
    assert_eq!(exit_ids(&hub), [21]);
}

#[test]
fn a_grant_changes_the_netmap_but_no_peer_route_or_rule() {
    // A grant that comes or goes touches the filter and the uplink flags alone: no WireGuard operation,
    // no route and no compiled rule, so no device of the gateway is disturbed.
    let plain = Scene::home().netmap(HUB, &[STOCK, KIOSK], T0);
    let exit = granted(&[STOCK]).netmap(HUB, &[STOCK, KIOSK], T0);
    assert_ne!(plain, exit);
    assert_eq!((exit_ids(&plain), exit_ids(&exit)), (vec![], vec![20]));
    for (from, to) in [(&plain, &exit), (&exit, &plain)] {
        for device in [DeviceId::Mesh, DeviceId::Gateway] {
            let ops = diff(device, Some(from), to);
            assert!(ops.is_empty(), "{device}: {ops:?}");
        }
    }
    assert_eq!(plain.mesh(), exit.mesh());
    assert_eq!(plain.gateway(), exit.gateway());
    assert_eq!(plain.routes(), exit.routes());
    assert_eq!(plain.relays(), exit.relays());
    assert_eq!(plain.policy(), exit.policy());
    // Every other node's netmap is the same: the grant is the gateway's business.
    for id in [VPS, BOX, NAS, PHONE, GW2] {
        let plain = Scene::home().netmap(id, &[TABLET], T0);
        assert_eq!(plain, granted(&[STOCK]).netmap(id, &[TABLET], T0), "{id}");
    }
    // A builder that is kept gives what a fresh one gives as the grant comes and goes.
    let mut builder = NetmapBuilder::new(node(HUB));
    let held = psks(&[STOCK, KIOSK]);
    for scene in [Scene::home(), granted(&[STOCK]), Scene::home()] {
        let state = scene.state();
        let kept = builder.build(&state, &held, at(T0));
        assert_eq!(kept, build_netmap(&state, node(HUB), &held, at(T0)));
    }
}

#[test]
fn an_exit_spoke_keeps_its_exit_while_its_spoke_stays_in_force() {
    // Row 138: under a policy text that cannot be used, the grant still holds, as spokes stay in force
    // (section 8.2), while no flow of the mesh is allowed.
    let hub = granted(&[STOCK])
        .with_policy("version = 2\n")
        .netmap(HUB, &[STOCK, KIOSK], T0);
    assert!(hub.policy().fault().is_some(), "{:?}", hub.policy());
    assert_eq!(hub.policy().compiled().forward(), []);
    assert_eq!(exit_ids(&hub), [20]);
    // Section 10.3: a gateway cut down under `enforce` keeps its spokes until their not_after, and so their
    // exits.
    let mut scene = granted(&[STOCK]);
    scene.params_mut().freshness_mode = 2;
    scene.params_mut().freshness_quorum = 2;
    let cut = scene.netmap(HUB, &[STOCK, KIOSK], T0 + TTL + 1);
    assert_eq!(as_member(mesh_peer(&cut, BOX)).access(), Access::ControlOnly);
    assert_eq!(peer_ids(&cut, DeviceId::Gateway), [20, 21]);
    assert_eq!(exit_ids(&cut), [20]);
}

#[test]
fn contested_policy_invalidates_cached_netmap_and_fails_closed() {
    // CRYPTO-13: even after NetmapBuilder caches the lower-hash roster's permissive policy,
    // receiving an equal-serial rival roster with a different policy_toml must invalidate
    // the cache and fail closed to Compiled::without_rules (zero user flows allowed).
    let permissive =
        "version = 1\n[[allow]]\nsrc = [\"phone-stock\"]\ndst = [\"nas\"]\nports = [\"tcp/443\"]\n";
    let stricter = "version = 1\n[[allow]]\nsrc = [\"phone-stock\"]\ndst = [\"nas\"]\nports = [\"tcp/22\"]\n";

    let mut scene = Scene::home().with_policy(permissive);
    let mut state = scene.state();
    let held = psks(&[STOCK, KIOSK]);
    let mut builder = NetmapBuilder::new(node(HUB));

    let (before, _) = builder.build(&state, &held, at(T0)).expect("initial netmap");
    assert!(before.policy().fault().is_none(), "{:?}", before.policy());
    assert!(
        !before.policy().compiled().forward().is_empty(),
        "initial permissive policy must allow traffic"
    );

    // Sign a rival roster at the same serial with a different policy_toml.
    let mut rival = scene.roster.clone();
    rival.policy_toml = stricter.to_owned();
    scene.rival = Some(rival.clone());
    let rival_validated =
        hopak_proto::Roster::from_payload(hopak_proto::signed::encode_payload(&rival).expect("encode rival"))
            .expect("valid rival");
    state
        .apply_roster(common::authority().sign(&rival_validated))
        .expect("apply rival roster");
    assert!(state.has_contested_policy(), "rival policies must be contested");

    let (after, _) = builder.build(&state, &held, at(T0)).expect("contested netmap");
    assert_eq!(
        after.policy().compiled().forward(),
        [],
        "contested policy must fail closed with zero forward rules even when cached"
    );
    assert_eq!(
        after,
        build_netmap(&state, node(HUB), &held, at(T0))
            .expect("fresh builder")
            .0
    );
}

#[test]
fn quinn_gateway_admits_x509_spoke_without_local_psk_while_kernel_gateway_refuses() {
    let mut scene = Scene::home();
    let commit = [0x7E; 32];
    scene.spoke_mut(STOCK).quic_spki_commit = commit.to_vec();
    scene.spoke_mut(STOCK).exit = true;
    let state = scene.state();
    let empty_psks = psks(&[]);

    // Kernel WireGuard gateway MUST NOT install a spoke without a matching local PSK.
    let (kernel_nm, _) = NetmapBuilder::new(node(HUB))
        .with_gateway_backend(hopak_core::BackendKind::Kernel)
        .build(&state, &empty_psks, at(T0))
        .expect("kernel netmap");
    assert!(
        kernel_nm
            .gateway()
            .expect("gateway device")
            .peer_of(node(STOCK))
            .is_none(),
        "WireGuard gateway must not admit spoke without PSK"
    );
    assert_eq!(kernel_nm.exits(), []);

    // PQC QUIC gateway admits the spoke via its authority-signed `quic_spki_commit`, installs it
    // on `hpk-gw0` with `psk == None`, routes its addresses, and honors its exit grant.
    let (quinn_nm, _) = NetmapBuilder::new(node(HUB))
        .with_gateway_backend(hopak_core::BackendKind::Quinn)
        .build(&state, &empty_psks, at(T0))
        .expect("quinn netmap");
    let peer = quinn_nm
        .gateway()
        .expect("gateway device")
        .peer_of(node(STOCK))
        .expect("quinn gateway installs X.509 spoke");
    assert!(peer.psk().is_none(), "X.509-only spoke carries no WireGuard PSK");
    assert!(
        matches!(
            peer.kind(),
            PeerKind::Spoke(sp) if sp.quic_spki_commit().map(|c| *c.as_bytes()) == Some(commit)
        ),
        "{peer:?}"
    );
    assert_eq!(quinn_nm.exits().len(), 1);
    assert_eq!(quinn_nm.exits()[0].node(), node(STOCK));
}
