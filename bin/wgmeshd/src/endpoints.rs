//! The addresses a node publishes in its own record, and the endpoint a member peer without a static
//! candidate starts at (DESIGN.md sections 6.1, 6.2 and 13.2).
//!
//! A relay or a gateway publishes its interface addresses as `local_endpoints`, each with the port of
//! `wgm0`, so that a second host can reach it without a static endpoint in the roster; until the path
//! manager exists, so does the coordinator host, which every member must reach for its control stream.
//! Until the path manager exists (milestone 3), the agent gives a member peer that has no static candidate
//! the first local endpoint of its record: the interim rule of [`interim_endpoint`]. It is the endpoint the
//! peer is created with, and the one written to a peer that exists without any endpoint, as when the
//! record gained its local endpoints after the peer was created. Section 6.1 lists neither case; the path
//! manager replaces both with a relay handle or a probed candidate.

use std::net::{IpAddr, SocketAddr};

use wgmesh_core::{Netmap, Peer, PeerKind, PeerOp, PeerStats, sanitise};
use wgmesh_proto::{AddressPlan, CandidateClass, MAX_ENDPOINTS, Roles};

/// Whether a node with these roles publishes its local endpoints: relays and gateways do (DESIGN.md
/// section 13.2), because other nodes reach them first, and until the path manager exists the coordinator
/// host does, because every member opens its control stream to it (the interim rule of this module).
pub(crate) fn publishes(roles: Roles) -> bool {
    roles.contains(Roles::RELAY) || roles.contains(Roles::GATEWAY) || roles.contains(Roles::COORDINATOR)
}

/// The local endpoints of a node with interface addresses `addresses` and `wgm0` on `port`: each address
/// that passes [`sanitise`] as a local candidate (no loopback, link-local, multicast, unspecified or
/// broadcast address, and none inside the mesh), with the port, in the order given, without duplicates, and
/// at most [`MAX_ENDPOINTS`] of them.
///
/// The order is the caller's, since the first endpoint is the one a join token and the interim rule use
/// ([`interim_endpoint`]): the agent asks the host adapter, which leaves out down links and those of
/// containers and puts the addresses of the default route's interface first, each group in rising order
/// (decision-log row 139). So the list is a function of the set and of that interface, and a record is
/// signed again only when one of them changes.
pub(crate) fn local_endpoints(plan: AddressPlan, addresses: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    let mut endpoints: Vec<SocketAddr> = Vec::with_capacity(addresses.len().min(MAX_ENDPOINTS));
    for endpoint in addresses
        .iter()
        .filter_map(|addr| sanitise(plan, CandidateClass::Local, SocketAddr::new(*addr, port)).ok())
    {
        if endpoints.len() == MAX_ENDPOINTS {
            break;
        }
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    endpoints
}

/// The endpoint the interim rule gives `peer`: for a member without any static candidate, the first local
/// endpoint of its record.
///
/// It is the interim rule until the path manager (ISSUES, "the first endpoint of a member without a static
/// candidate"): "first" is the order of the member's host adapter, the addresses of its default route's
/// interface first (decision-log row 139), not a judgement of reachability. A member with a static
/// candidate is left to the differ, which creates it at its first static address, and a name to the path
/// manager, which resolves it.
pub(crate) fn interim_endpoint(peer: &Peer) -> Option<SocketAddr> {
    match peer.kind() {
        PeerKind::Member(member) if peer.static_endpoints().is_empty() => {
            member.local_endpoints().first().copied()
        }
        PeerKind::Member(_) | PeerKind::Spoke(_) | PeerKind::Invite => None,
    }
}

/// The endpoint the agent creates `peer` with: its first static candidate that is an address, as the
/// differ has it ([`Peer::initial_endpoint`]), or else the interim rule's ([`interim_endpoint`]).
pub(crate) fn first_endpoint(peer: &Peer) -> Option<SocketAddr> {
    peer.initial_endpoint().or_else(|| interim_endpoint(peer))
}

/// Fills the `initial_endpoint` of every `Upsert` of a member of `wgm0` that the differ left without one and
/// whose record publishes local endpoints ([`first_endpoint`]); `ops` are a list for `wgm0` from its
/// `DeviceSync`. The number of operations patched comes back.
///
/// By the backend contract (DESIGN.md section 5.2) the field applies only when the operation creates the
/// peer, so a peer that exists keeps its endpoint, a restart beside a live device included. A peer that
/// exists without any endpoint gets one from [`first_endpoint_writes`] instead.
pub(crate) fn fill_first_endpoints(netmap: &Netmap, ops: &mut [PeerOp]) -> usize {
    let mut patched = 0_usize;
    for op in ops {
        let PeerOp::Upsert {
            key,
            initial_endpoint,
            ..
        } = op
        else {
            continue;
        };
        if initial_endpoint.is_some() {
            continue;
        }
        let Some(endpoint) = netmap.mesh().peer(key).and_then(first_endpoint) else {
            continue;
        };
        *initial_endpoint = Some(endpoint);
        patched = patched.saturating_add(1);
    }
    patched
}

/// Whether a member of `wgm0` that the interim rule gives an endpoint may lack one on the device, by `live`,
/// a snapshot that may be older than the last list: it shows the peer without an endpoint, or does not show
/// it. The driver then reads the device again and writes what [`first_endpoint_writes`] gives.
pub(crate) fn may_lack_endpoint(netmap: &Netmap, live: &[PeerStats]) -> bool {
    netmap
        .mesh()
        .peers()
        .iter()
        .filter(|peer| interim_endpoint(peer).is_some())
        .any(|peer| {
            live.iter()
                .find(|stats| stats.key == peer.key())
                .is_none_or(|stats| stats.endpoint.is_none())
        })
}

/// A `SetEndpoint` for each member of `wgm0` that `live`, a snapshot taken just now, shows without any
/// endpoint, and that the interim rule gives one ([`interim_endpoint`]): a peer created before its record
/// published local endpoints, which neither side could reach otherwise.
///
/// A peer with an endpoint, written or roamed to, is left alone (DESIGN.md section 6.1, point 3). Between the
/// snapshot and the write an authenticated packet may still give the peer an endpoint, which the write then
/// replaces; the peer's next packet moves it back (guarantee C1).
pub(crate) fn first_endpoint_writes(netmap: &Netmap, live: &[PeerStats]) -> Vec<PeerOp> {
    live.iter()
        .filter(|stats| stats.endpoint.is_none())
        .filter_map(|stats| {
            let endpoint = netmap.mesh().peer(&stats.key).and_then(interim_endpoint)?;
            Some(PeerOp::SetEndpoint {
                key: stats.key,
                endpoint,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use wgmesh_core::{DeviceId, Keepalive, diff};
    use wgmesh_proto::{Mesh4, Ula};

    use super::*;
    use crate::upstream::tests::{apply_record, apply_roster, empty, mesh, mesh_key, netmap, node};

    fn plan() -> AddressPlan {
        AddressPlan::new("100.80.7.0/24".parse::<Mesh4>().unwrap(), &mesh())
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn local_endpoints_are_the_usable_addresses_with_the_port_in_the_given_order_and_unique() {
        let ula = Ula::from_mesh_id(&mesh());
        let foreign_ula: Ipv6Addr = "fd00:1::5".parse().unwrap();
        assert!(
            !ula.prefix().contains(foreign_ula),
            "the test's ULA lies outside the mesh"
        );
        let mut found = ips(&[
            "198.51.100.7",
            "192.0.2.1",
            "10.0.0.5",
            "fd00:1::5",
            "2001:db8::7",
            "192.0.2.1",
            "::ffff:192.0.2.9",
            // None of these is a candidate.
            "127.0.0.1",
            "::1",
            "fe80::1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "100.80.7.3",
        ]);
        found.push(IpAddr::V6(ula.app(node(3))));
        let endpoints = local_endpoints(plan(), &found, 51_821);
        let expected = addrs(&[
            "198.51.100.7:51821",
            "192.0.2.1:51821",
            "10.0.0.5:51821",
            "[fd00:1::5]:51821",
            "[2001:db8::7]:51821",
            "192.0.2.9:51821",
        ]);
        assert_eq!(endpoints, expected);
        // The order is the host adapter's (the default route's interface first), so another order of the
        // same addresses gives another list: the first endpoint is the one a token names.
        found.reverse();
        assert_eq!(
            local_endpoints(plan(), &found, 51_821),
            addrs(&[
                "192.0.2.9:51821",
                "192.0.2.1:51821",
                "[2001:db8::7]:51821",
                "[fd00:1::5]:51821",
                "10.0.0.5:51821",
                "198.51.100.7:51821",
            ]),
            "a duplicate keeps its first place"
        );
    }

    #[test]
    fn a_record_publishes_at_most_eight_local_endpoints() {
        let many: Vec<IpAddr> = (1..=12_u8).map(|n| IpAddr::from([192, 0, 2, n])).collect();
        let endpoints = local_endpoints(plan(), &many, 51_821);
        assert_eq!(endpoints.len(), MAX_ENDPOINTS);
        assert_eq!(endpoints.first(), Some(&"192.0.2.1:51821".parse().unwrap()));
        assert_eq!(endpoints.last(), Some(&"192.0.2.8:51821".parse().unwrap()));
    }

    #[test]
    fn relays_gateways_and_the_coordinator_host_publish_and_other_nodes_do_not() {
        assert!(publishes(Roles::ALL));
        assert!(publishes(Roles::RELAY));
        assert!(publishes(Roles::GATEWAY));
        // Every member opens its control stream to the coordinator host (the interim rule).
        assert!(publishes(Roles::COORDINATOR));
        assert!(!publishes(Roles::WITNESS));
        assert!(!publishes(Roles::NONE));
    }

    #[test]
    fn a_member_without_a_static_candidate_is_created_at_its_first_local_endpoint() {
        let mut state = empty();
        let members = [
            (1, Roles::ALL, &[][..]),
            (3, Roles::NONE, &[][..]),
            (4, Roles::NONE, &["198.51.100.40:51821"][..]),
            (5, Roles::NONE, &["box5.example.net:51821"][..]),
        ];
        apply_roster(&mut state, 1, &members);
        apply_record(&mut state, 1, &["192.0.2.1:51821", "[2001:db8::1]:51821"]);
        apply_record(&mut state, 3, &[]);
        apply_record(&mut state, 4, &["192.0.2.4:51821"]);
        apply_record(&mut state, 5, &["192.0.2.5:51821"]);
        let netmap = netmap(&state, 3);

        // Nothing is known of the device, so every peer is upserted.
        let mut ops = diff(DeviceId::Mesh, None, &netmap);
        let before = ops.len();
        assert_eq!(fill_first_endpoints(&netmap, &mut ops), 1);
        assert_eq!(ops.len(), before, "the Upserts are patched, nothing is added");
        let initial = |id: u8| {
            ops.iter()
                .find_map(|op| match op {
                    PeerOp::Upsert {
                        key,
                        initial_endpoint,
                        ..
                    } if *key == mesh_key(id) => Some(*initial_endpoint),
                    PeerOp::Upsert { .. }
                    | PeerOp::SetKeepalive { .. }
                    | PeerOp::SetEndpoint { .. }
                    | PeerOp::SetEndpointIf { .. }
                    | PeerOp::Remove { .. } => None,
                })
                .unwrap()
        };
        // The hub has no static endpoint: it starts at the first of its local endpoints.
        assert_eq!(initial(1), Some("192.0.2.1:51821".parse().unwrap()));
        // A static address wins over the record's local endpoints.
        assert_eq!(initial(4), Some("198.51.100.40:51821".parse().unwrap()));
        // A static name is the path manager's to resolve: the interim rule leaves it alone.
        assert_eq!(initial(5), None);

        // The status shows the same first endpoints.
        let hub = netmap.mesh().peer(&mesh_key(1)).unwrap();
        assert_eq!(first_endpoint(hub), Some("192.0.2.1:51821".parse().unwrap()));

        // Once the device holds the netmap no operation is left, so nothing writes an endpoint again.
        let mut again = diff(DeviceId::Mesh, Some(&netmap), &netmap);
        assert_eq!(fill_first_endpoints(&netmap, &mut again), 0);
        assert!(again.is_empty(), "{again:?}");
    }

    fn stats(id: u8, endpoint: Option<&str>) -> PeerStats {
        PeerStats {
            key: mesh_key(id),
            endpoint: endpoint.map(|text| text.parse().unwrap()),
            handshake_age: None,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    #[test]
    fn a_member_that_exists_without_an_endpoint_is_given_its_first_local_endpoint() {
        // Box 3 holds peers for the hub (1), a relay (2) that published nothing when its peer was created
        // and has since, a member with a static address (4), and a member that publishes nothing (5).
        let mut state = empty();
        let members = [
            (1, Roles::ALL, &[][..]),
            (2, Roles::RELAY, &[][..]),
            (3, Roles::NONE, &[][..]),
            (4, Roles::NONE, &["198.51.100.40:51821"][..]),
            (5, Roles::NONE, &[][..]),
        ];
        apply_roster(&mut state, 1, &members);
        apply_record(&mut state, 1, &["192.0.2.1:51821"]);
        apply_record(&mut state, 2, &["192.0.2.2:51821", "[2001:db8::2]:51821"]);
        apply_record(&mut state, 3, &[]);
        apply_record(&mut state, 4, &["192.0.2.4:51821"]);
        apply_record(&mut state, 5, &[]);
        let netmap = netmap(&state, 3);

        let live = [
            // WireGuard roamed the hub's endpoint; it stays.
            stats(1, Some("203.0.113.9:40000")),
            // No endpoint: the relay's first local endpoint is written.
            stats(2, None),
            // The static peer is the differ's and the path manager's, whatever it holds.
            stats(4, None),
            // Nothing to give.
            stats(5, None),
        ];
        assert!(may_lack_endpoint(&netmap, &live));
        let writes = first_endpoint_writes(&netmap, &live);
        assert_eq!(writes.len(), 1, "{writes:?}");
        let Some(PeerOp::SetEndpoint { key, endpoint }) = writes.first() else {
            panic!("a SetEndpoint: {writes:?}");
        };
        assert_eq!(*key, mesh_key(2));
        assert_eq!(*endpoint, "192.0.2.2:51821".parse::<SocketAddr>().unwrap());

        // Once the device shows the endpoint, nothing is read or written again.
        let settled = [
            stats(1, Some("203.0.113.9:40000")),
            stats(2, Some("192.0.2.2:51821")),
            stats(4, None),
            stats(5, None),
        ];
        assert!(!may_lack_endpoint(&netmap, &settled));
        assert!(first_endpoint_writes(&netmap, &settled).is_empty());

        // A peer that an older snapshot does not show may lack one: the device is read again, and a peer
        // the fresh snapshot does not show either is not written, because a SetEndpoint creates nothing.
        let old = [stats(1, Some("192.0.2.1:51821"))];
        assert!(may_lack_endpoint(&netmap, &old));
        assert!(first_endpoint_writes(&netmap, &old).is_empty());
    }

    #[test]
    fn neither_end_keeps_the_pair_alive_so_the_hub_learns_the_member_from_its_first_packet() {
        // DESIGN.md section 5.7: without a static endpoint on either side both entries follow the path, and
        // the differ writes a keepalive of 0 for each.
        let mut state = empty();
        apply_roster(&mut state, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
        apply_record(&mut state, 1, &["192.0.2.1:51821"]);
        apply_record(&mut state, 3, &[]);

        let on_box = netmap(&state, 3);
        let hub = on_box.mesh().peer(&mesh_key(1)).unwrap();
        assert_eq!(hub.keepalive(), Keepalive::ByPath);
        assert_eq!(hub.keepalive().initial_s(), 0);

        let on_hub = netmap(&state, 1);
        let member = on_hub.mesh().peer(&mesh_key(3)).unwrap();
        assert_eq!(member.keepalive(), Keepalive::ByPath);
        // The member publishes nothing, so the hub creates it without an endpoint, and learns one only from
        // the member's own first authenticated packet (guarantee C1 of section 5.2).
        assert_eq!(first_endpoint(member), None);
    }
}
