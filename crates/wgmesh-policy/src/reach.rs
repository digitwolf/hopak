//! Reachability under a policy, and its difference between two rosters: what `policy plan` prints before
//! the owner signs (DESIGN.md section 8.2).
//!
//! Reachability is what the `[[allow]]` rules say of every ordered pair of members and spokes. Two rosters
//! differ in it when their policy texts differ, and also when an entry was added, removed or retagged
//! under one text: the difference is taken over the flows, not over the texts.
//!
//! An end is followed by its node id, which the roster never reuses (DESIGN.md section 7.1), so a renamed
//! node is the same node, and it is shown under the name of the newer roster.

use std::collections::BTreeMap;
use std::fmt;

use wgmesh_proto::{NodeId, NodeName, Roster};

use crate::error::PolicyError;
use crate::ports::{Ports, SharedKey};
use crate::resolve::Bound;

/// What every member and spoke of a roster may reach under its policy: what the `[[allow]]` tables say of
/// every ordered pair, before the implicit infrastructure rules of DESIGN.md section 8.1.
///
/// The difference of two is what `policy plan` prints (section 8.2). It is taken over the flows, not over
/// the texts: a new entry, a removed one and a changed tag show in it under an unchanged text. An end is
/// followed by its node id, which a roster never reuses, so a renamed node is the same node.
///
/// ```
/// # use wgmesh_policy::{PolicyError, Reachability};
/// # use wgmesh_proto::Roster;
/// /// What `policy plan` prints for the roster it is about to sign.
/// fn plan(current: &Roster, proposed: &Roster) -> Result<String, PolicyError> {
///     let difference = Reachability::of(current)?.diff(&Reachability::of(proposed)?);
///     Ok(difference.to_string())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachability {
    names: BTreeMap<NodeId, NodeName>,
    /// The pairs between which something is allowed, source first.
    flows: BTreeMap<(NodeId, NodeId), Ports>,
}

impl Reachability {
    /// Computes the reachability of a roster from its policy.
    ///
    /// Spokes that have lapsed by some clock are in it like any other: this crate is given no clock.
    ///
    /// # Errors
    ///
    /// The errors of [`compile`](crate::compile) for a policy that cannot be used.
    pub fn of(roster: &Roster) -> Result<Self, PolicyError> {
        let bound = Bound::new(roster)?;
        let ends = bound.ends();
        let names = ends.iter().map(|who| (who.node(), who.name.clone())).collect();
        let mut flows = BTreeMap::new();
        for src in ends {
            for dst in ends {
                let ports = bound.ports(src, dst);
                if !ports.is_empty() {
                    flows.insert((src.node(), dst.node()), ports);
                }
            }
        }
        Ok(Self { names, flows })
    }

    /// What `src` may reach on `dst`. Empty for a pair without a rule, for a node and itself, and for a
    /// node id that is neither a member nor a spoke.
    pub fn ports(&self, src: NodeId, dst: NodeId) -> Ports {
        self.flows.get(&(src, dst)).cloned().unwrap_or_default()
    }

    /// Every pair between which something is allowed, in the order of source and destination node id.
    pub fn flows(&self) -> impl Iterator<Item = Flow> + '_ {
        self.flows
            .iter()
            .filter_map(|(&(src, dst), ports)| self.flow(src, dst, ports.clone()))
    }

    /// The flows that become allowed and those that stop being allowed when `newer` replaces this.
    pub fn diff(&self, newer: &Self) -> ReachDiff {
        // A node that only one side holds has its name from that side.
        let name = |node| newer.names.get(&node).or_else(|| self.names.get(&node)).cloned();
        let flow = |(src, dst), ports: Ports| {
            let flow = Flow {
                src,
                src_name: name(src)?,
                dst,
                dst_name: name(dst)?,
                ports,
            };
            (!flow.ports.is_empty()).then_some(flow)
        };
        let mut differences = Differences::default();
        let opened = newer.flows.iter();
        let opened = opened
            .filter_map(|(pair, ports)| flow(*pair, differences.minus(ports, self.flows.get(pair))))
            .collect();
        let closed = self.flows.iter();
        let closed = closed
            .filter_map(|(pair, ports)| flow(*pair, differences.minus(ports, newer.flows.get(pair))))
            .collect();
        ReachDiff { opened, closed }
    }

    fn flow(&self, src: NodeId, dst: NodeId, ports: Ports) -> Option<Flow> {
        Some(Flow {
            src,
            src_name: self.names.get(&src)?.clone(),
            dst,
            dst_name: self.names.get(&dst)?.clone(),
            ports,
        })
    }
}

/// The differences of port sets that [`Reachability::diff`] has taken, by the shared ranges of the two
/// sets.
///
/// Every pair that the same rules name holds the same shared set, so a roster has few distinct sets and
/// many pairs. Each difference is taken once for each two sets and not once for each pair: under a long
/// `ports` list that every pair has, the pairs times the length of the list would be billions of steps
/// (ISSUES #12). The keys stand for their sets while both reachabilities live, which is as long as this.
#[derive(Default)]
struct Differences {
    taken: BTreeMap<(SharedKey, SharedKey), Ports>,
}

impl Differences {
    /// What `ports` allows and `other` does not; all of `ports` if there is no other set.
    fn minus(&mut self, ports: &Ports, other: Option<&Ports>) -> Ports {
        let Some(other) = other else {
            return ports.clone();
        };
        self.taken
            .entry((ports.shared_key(), other.shared_key()))
            .or_insert_with(|| ports.minus(other))
            .clone()
    }
}

/// What one member or spoke may reach on another. `Display` writes `src -> dst: ports`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    src: NodeId,
    src_name: NodeName,
    dst: NodeId,
    dst_name: NodeName,
    ports: Ports,
}

impl Flow {
    /// The node id of the source.
    #[inline]
    pub fn src(&self) -> NodeId {
        self.src
    }

    /// The name of the source.
    #[inline]
    pub fn src_name(&self) -> &NodeName {
        &self.src_name
    }

    /// The node id of the destination.
    #[inline]
    pub fn dst(&self) -> NodeId {
        self.dst
    }

    /// The name of the destination.
    #[inline]
    pub fn dst_name(&self) -> &NodeName {
        &self.dst_name
    }

    /// The ports. Never empty.
    #[inline]
    pub fn ports(&self) -> &Ports {
        &self.ports
    }
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}: {}", self.src_name, self.dst_name, self.ports)
    }
}

/// The reachability difference between two rosters: the result of [`Reachability::diff`].
///
/// `Display` writes one line per pair and direction of change, in the order of source and destination node
/// id, `-` for what stops being allowed and `+` for what becomes allowed; for one pair the `-` line comes
/// first. Without a difference it writes `no change in reachability`.
///
/// ```text
/// - phone-stock -> box2: icmp, tcp/1-21, tcp/23-65535, udp/1-65535
/// + laptop -> box2: tcp/22
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachDiff {
    opened: Vec<Flow>,
    closed: Vec<Flow>,
}

impl ReachDiff {
    /// What becomes allowed, in the order of source and destination node id. A pair is listed with the
    /// ports that open, not with all it may reach afterwards.
    #[inline]
    pub fn opened(&self) -> &[Flow] {
        &self.opened
    }

    /// What stops being allowed, in the order of source and destination node id.
    #[inline]
    pub fn closed(&self) -> &[Flow] {
        &self.closed
    }

    /// Whether the two rosters allow exactly the same flows.
    pub fn is_empty(&self) -> bool {
        self.opened.is_empty() && self.closed.is_empty()
    }
}

impl fmt::Display for ReachDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("no change in reachability");
        }
        let closed = self.closed.iter().map(|flow| ('-', flow));
        let opened = self.opened.iter().map(|flow| ('+', flow));
        let mut lines: Vec<(char, &Flow)> = closed.chain(opened).collect();
        // The sort is stable and the closed flows were put first, so a pair's `-` line precedes its `+`.
        lines.sort_by_key(|(_, flow)| (flow.src, flow.dst));
        for (position, (sign, flow)) in lines.into_iter().enumerate() {
            if position > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{sign} {flow}")?;
        }
        Ok(())
    }
}
