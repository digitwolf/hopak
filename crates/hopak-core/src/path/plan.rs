//! A node's own candidates, and the plan of a probe round (DESIGN.md sections 6.2 and 6.5, decision-log
//! row 151).
//!
//! Both ends of a round compute one plan from the same two candidate lists, the ones the offer and the
//! answer carried, so that an attempt of one side and the other side's answer to it name the same pair.
//! Nothing a side alone knows enters the plan: neither its interfaces, nor which of the peer's candidates
//! fail the sanitiser. Such a judgement only decides whether the side attempts a step, never which steps
//! there are.

use std::net::{IpAddr, SocketAddr};

use hopak_proto::{AddressPlan, Candidate, CandidateClass, NodeId};

use super::config::{LocalNet, OwnPath, same_prefix};
use crate::candidate::sanitise;

/// The most steps a plan has: nine seconds of attempts.
pub const MAX_STEPS: usize = 6;
/// The most candidates an offer carries (DESIGN.md section 6.2).
pub(crate) const MAX_OWN: usize = hopak_proto::inband::MAX_CANDIDATES;
/// How many candidates of each class a node offers at most, in the order of the classes in an offer:
/// local, static, port-mapped, global, reflexive. They add up to [`MAX_OWN`], so no class crowds out
/// another; a static node runs no rounds, so one static endpoint is enough.
const PER_CLASS: [(CandidateClass, usize); 5] = [
    (CandidateClass::Local, 2),
    (CandidateClass::Static, 1),
    (CandidateClass::Portmapped, 1),
    (CandidateClass::Global, 2),
    (CandidateClass::Reflexive, 2),
];
/// The prefix two local candidates of IPv4 must share to be paired in step 1.
const LAN_V4: u8 = 24;
/// The prefix two local candidates of IPv6 must share to be paired in step 1.
const LAN_V6: u8 = 64;

/// One step of a plan, as one side sees it: one pair of candidates, tried for 1.5 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The peer's candidate: what this side writes when it attempts the step, and as the responder to the
    /// peer's attempt. `None` when the peer offered nothing for the pair.
    pub to_peer: Option<SocketAddr>,
    /// This side's candidate, which the peer writes. `None` when this side offered nothing for the pair.
    pub to_me: Option<SocketAddr>,
}

/// The candidates a node offers, in the order of their classes and at most [`MAX_OWN`] of them: its
/// private interface addresses as `Local`, its own static endpoints, its port mapping, its other interface
/// addresses as `Global`, and what relays observed of it as `Reflexive`.
///
/// Every candidate has passed [`sanitise`] in its class, so a private address is offered only as `Local`
/// and a mesh address never; an address stands once, in its first class.
pub(crate) fn own_candidates(
    plan: AddressPlan,
    own: &OwnPath,
    local: Option<&LocalNet>,
    reflexive: &[SocketAddr],
) -> Vec<Candidate> {
    let addrs: Vec<IpAddr> = local.map_or_else(Vec::new, |net| net.addrs.iter().map(|a| a.addr).collect());
    let at_port = |ip: &IpAddr| SocketAddr::new(*ip, own.wg_port);
    let interface: Vec<SocketAddr> = addrs.iter().map(at_port).collect();
    let mut out: Vec<Candidate> = Vec::new();
    for (class, most) in PER_CLASS {
        let from: Vec<SocketAddr> = match class {
            CandidateClass::Local | CandidateClass::Global => interface.clone(),
            CandidateClass::Static => own.statics.clone(),
            CandidateClass::Portmapped => local.and_then(|net| net.portmapped).into_iter().collect(),
            CandidateClass::Reflexive => reflexive.to_vec(),
        };
        let mut taken = 0;
        for addr in from {
            if taken == most {
                break;
            }
            let Ok(addr) = sanitise(plan, class, addr) else {
                continue;
            };
            // An interface address is `Local` when it is private and `Global` otherwise, never both.
            let private = is_private(addr.ip());
            if (class == CandidateClass::Local && !private) || (class == CandidateClass::Global && private) {
                continue;
            }
            if out.iter().any(|known| known.addr == addr) {
                continue;
            }
            out.push(Candidate { class, addr });
            taken += 1;
        }
    }
    out.truncate(MAX_OWN);
    out
}

/// Whether an address is private in the sense of DESIGN.md section 6.2: RFC 1918, the shared space
/// 100.64.0.0/10, or an IPv6 unique local address.
pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || (u32::from(v4) & 0xFFC0_0000) == 0x6440_0000,
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

/// The plan of a round between `me` and `peer` from the candidates each offered (DESIGN.md section 6.5):
///
/// 1. every `Local` of the lower node id with every `Local` of the higher of the same family that shares
///    its /24 (IPv4) or /64 (IPv6), in the order of the lists;
/// 2. for IPv6, then IPv4: each side's first `Static`, `Portmapped` or `Global` candidate of the family,
///    or its first `Reflexive` one, or nothing; a pair of two nothings is no step;
/// 3. for IPv6, then IPv4: the first `Reflexive` of each side, when both have one.
///
/// A pair stands once, at its first place, and the plan is cut at [`MAX_STEPS`]. The lists are ordered by
/// the two node ids and not by who offered, so both sides compute the same steps; each side then reads a
/// step from its own end ([`Step`]).
pub fn plan(me: NodeId, peer: NodeId, mine: &[Candidate], theirs: &[Candidate]) -> Vec<Step> {
    plan_with_classes(me, peer, mine, theirs)
        .into_iter()
        .map(|(step, _)| step)
        .collect()
}

/// Same as [`plan`], paired with the [`CandidateClass`] of `Step::to_peer` when present so the round
/// state machine can re-validate each peer candidate under its own class.
pub(super) fn plan_with_classes(
    me: NodeId,
    peer: NodeId,
    mine: &[Candidate],
    theirs: &[Candidate],
) -> Vec<(Step, Option<CandidateClass>)> {
    let me_low = me < peer;
    let (low, high) = if me_low { (mine, theirs) } else { (theirs, mine) };
    let mut pairs: Vec<(Option<Candidate>, Option<Candidate>)> = Vec::new();
    let mut push = |pair: (Option<Candidate>, Option<Candidate>)| {
        let addrs = (pair.0.map(|c| c.addr), pair.1.map(|c| c.addr));
        if (addrs.0.is_some() || addrs.1.is_some())
            && !pairs
                .iter()
                .any(|p| (p.0.map(|c| c.addr), p.1.map(|c| c.addr)) == addrs)
        {
            pairs.push(pair);
        }
    };
    for l in low.iter().filter(|c| c.class == CandidateClass::Local) {
        for h in high.iter().filter(|c| c.class == CandidateClass::Local) {
            if same_lan(l.addr.ip(), h.addr.ip()) {
                push((Some(*l), Some(*h)));
            }
        }
    }
    for v6 in [true, false] {
        push((reachable(low, v6), reachable(high, v6)));
    }
    for v6 in [true, false] {
        let reflexive = |list| first(list, v6, &[CandidateClass::Reflexive]);
        if let (Some(l), Some(h)) = (reflexive(low), reflexive(high)) {
            push((Some(l), Some(h)));
        }
    }
    pairs.truncate(MAX_STEPS);
    pairs
        .into_iter()
        .map(|(low, high)| {
            let (to_peer, to_me) = if me_low { (high, low) } else { (low, high) };
            (
                Step {
                    to_peer: to_peer.map(|c| c.addr),
                    to_me: to_me.map(|c| c.addr),
                },
                to_peer.map(|c| c.class),
            )
        })
        .collect()
}

/// A side's candidate of step 2 for one family: its first static, port-mapped or global address, or else
/// its first reflexive one.
fn reachable(list: &[Candidate], v6: bool) -> Option<Candidate> {
    first(
        list,
        v6,
        &[
            CandidateClass::Static,
            CandidateClass::Portmapped,
            CandidateClass::Global,
        ],
    )
    .or_else(|| first(list, v6, &[CandidateClass::Reflexive]))
}

/// The first candidate of `list` in one of `classes` whose address is of the family.
fn first(list: &[Candidate], v6: bool, classes: &[CandidateClass]) -> Option<Candidate> {
    list.iter()
        .find(|c| classes.contains(&c.class) && c.addr.is_ipv6() == v6)
        .copied()
}

/// Whether two local candidates are paired in step 1: one family, and one /24 or /64.
fn same_lan(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(_), IpAddr::V4(_)) => same_prefix(a, b, LAN_V4),
        (IpAddr::V6(_), IpAddr::V6(_)) => same_prefix(a, b, LAN_V6),
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use hopak_proto::{Mesh4, MeshId};
    use proptest::prelude::*;

    use super::*;
    use crate::path::config::LocalAddr;

    fn node(id: u16) -> NodeId {
        NodeId::new(id).unwrap()
    }

    fn cand(class: CandidateClass, addr: &str) -> Candidate {
        Candidate {
            class,
            addr: addr.parse().unwrap(),
        }
    }

    fn mesh_plan() -> AddressPlan {
        AddressPlan::new(
            "100.80.7.0/24".parse::<Mesh4>().unwrap(),
            &MeshId::from_bytes([7; 32]),
        )
    }

    #[test]
    fn a_node_offers_its_classes_in_order_and_never_a_private_address_as_global() {
        let own = OwnPath {
            wg_port: 51_821,
            mobile: false,
            statics: vec!["198.51.100.9:51821".parse().unwrap()],
        };
        let net = LocalNet {
            addrs: [
                "192.168.1.10",
                "2001:db8:1::10",
                "fd00::10",
                "100.80.7.3",
                "fe80::1",
            ]
            .map(|addr| LocalAddr {
                addr: addr.parse().unwrap(),
                prefix_len: 24,
            })
            .into(),
            ..LocalNet::default()
        };
        let reflexive = ["203.0.113.5:40000".parse().unwrap()];
        let list = own_candidates(mesh_plan(), &own, Some(&net), &reflexive);
        let text: Vec<String> = list.iter().map(|c| format!("{} {}", c.class, c.addr)).collect();
        assert_eq!(
            text,
            [
                "local 192.168.1.10:51821",
                "local [fd00::10]:51821",
                "static 198.51.100.9:51821",
                "global [2001:db8:1::10]:51821",
                "reflexive 203.0.113.5:40000",
            ]
        );
    }

    #[test]
    fn a_lan_pair_comes_first_then_the_reachable_pairs_then_the_reflexive_ones() {
        let a = [
            cand(CandidateClass::Local, "192.168.1.10:51821"),
            cand(CandidateClass::Reflexive, "198.51.100.1:1000"),
        ];
        let b = [
            cand(CandidateClass::Local, "192.168.1.20:51821"),
            cand(CandidateClass::Local, "10.0.0.20:51821"),
            cand(CandidateClass::Global, "[2001:db8::20]:51821"),
            cand(CandidateClass::Reflexive, "198.51.100.2:2000"),
        ];
        let steps = plan(node(3), node(5), &a, &b);
        let addr = |text: &str| Some(text.parse::<SocketAddr>().unwrap());
        assert_eq!(
            steps,
            [
                Step {
                    to_peer: addr("192.168.1.20:51821"),
                    to_me: addr("192.168.1.10:51821")
                },
                Step {
                    to_peer: addr("[2001:db8::20]:51821"),
                    to_me: None
                },
                Step {
                    to_peer: addr("198.51.100.2:2000"),
                    to_me: addr("198.51.100.1:1000")
                },
            ]
        );
    }

    fn any_candidate() -> impl Strategy<Value = Candidate> {
        let class = prop::sample::select(vec![
            CandidateClass::Local,
            CandidateClass::Static,
            CandidateClass::Portmapped,
            CandidateClass::Global,
            CandidateClass::Reflexive,
        ]);
        let v4 = (prop::sample::select(vec![192_u8, 10, 198, 203]), 0_u8..3, 1_u8..4)
            .prop_map(|(a, c, d)| IpAddr::from([a, 168, c, d]));
        let v6 = (0_u16..3, 1_u16..4).prop_map(|(s, h)| IpAddr::from([0x2001, 0xDB8, 0, s, 0, 0, 0, h]));
        (class, prop_oneof![v4, v6], 1_u16..4).prop_map(|(class, ip, port)| Candidate {
            class,
            addr: SocketAddr::new(ip, port),
        })
    }

    proptest! {
        #[test]
        fn both_ends_compute_one_plan(
            mine in prop::collection::vec(any_candidate(), 0..=8),
            theirs in prop::collection::vec(any_candidate(), 0..=8),
            (a, b) in (1_u16..100, 100_u16..200),
        ) {
            let here = plan(node(a), node(b), &mine, &theirs);
            let there = plan(node(b), node(a), &theirs, &mine);
            prop_assert!(here.len() <= MAX_STEPS);
            prop_assert_eq!(here.len(), there.len());
            for (h, t) in here.iter().zip(&there) {
                prop_assert_eq!(h.to_peer, t.to_me);
                prop_assert_eq!(h.to_me, t.to_peer);
                prop_assert!(h.to_peer.is_some() || h.to_me.is_some());
                prop_assert!(h.to_peer.is_none_or(|x| theirs.iter().any(|c| c.addr == x)));
                prop_assert!(h.to_me.is_none_or(|x| mine.iter().any(|c| c.addr == x)));
            }
            for (i, step) in here.iter().enumerate() {
                prop_assert!(!here.iter().skip(i + 1).any(|later| later == step), "{here:?}");
            }
        }
    }
}
