//! A policy bound to the roster that carries it: every name is resolved, and the one question everything
//! else is built from, "what may this end send to that end", has one answer in one place.
//!
//! The ends of a flow are the members and the spokes of the roster. An open invite is in the roster and is
//! no end yet: its name is known, and it selects nobody until the invite has become a member (DESIGN.md
//! section 8.1).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use hopak_proto::{AddressError, NodeId, NodeName, Roles, Roster, Tag};

use crate::compile::{Party, peers_with_everyone};
use crate::cost::{self, MAX_MERGE_STEPS, MergeBudget};
use crate::error::{Fault, Place, PolicyError};
use crate::ports::{PortSpec, Ports};
use crate::text::{At, Kind, Policy, Selector, TestTarget};

/// Maximum number of rule-combination union entries cached in [`Bound`].
///
/// Bounding the memoization table prevents an adversarial roster with bit-plane tag combinations from
/// growing the cache to O(ends^2) entries and gigabytes of heap memory.
pub(crate) const MAX_UNION_CACHE_ENTRIES: usize = 4_096;

/// Maximum total `PortRange` elements retained across all interned [`Ports`] values (4 bytes per range =
/// 16 MiB ceiling), keeping policy compilation well inside iOS's 50 MiB `NEPacketTunnelProvider` limit.
pub(crate) const MAX_INTERNED_RANGES: usize = 4_194_304;

/// Bounded deterministic memoization table from rule-index combinations to merged [`Ports`], capped by both
/// entry count ([`MAX_UNION_CACHE_ENTRIES`]) and total retained ranges ([`MAX_INTERNED_RANGES`], 16 MiB).
#[derive(Debug, Default)]
struct UnionCache {
    entries: BTreeMap<Vec<usize>, Ports>,
    total_ranges: usize,
}

impl UnionCache {
    fn get(&self, combination: &[usize]) -> Option<&Ports> {
        self.entries.get(combination)
    }

    fn insert(&mut self, combination: Vec<usize>, ports: Ports) {
        let ranges = ports.range_count();
        if self.entries.len() < MAX_UNION_CACHE_ENTRIES
            && self.total_ranges.saturating_add(ranges) <= MAX_INTERNED_RANGES
        {
            self.total_ranges = self.total_ranges.saturating_add(ranges);
            self.entries.insert(combination, ports);
        }
    }
}

/// Bounded deterministic interner of canonical [`Ports`] values so distinct rule combinations that produce
/// identical port sets share a single `Arc<[PortRange]>` allocation.
#[derive(Debug, Default)]
struct InternedPorts {
    sets: BTreeSet<Ports>,
    total_ranges: usize,
}

impl InternedPorts {
    /// Returns a shared canonical [`Ports`] equal to `ports`, inserting it into the pool if bounds allow.
    fn intern(&mut self, ports: Ports) -> Ports {
        if let Some(existing) = self.sets.get(&ports) {
            return existing.clone();
        }
        let ranges = ports.range_count();
        if self.sets.len() < MAX_UNION_CACHE_ENTRIES
            && self.total_ranges.saturating_add(ranges) <= MAX_INTERNED_RANGES
        {
            self.total_ranges = self.total_ranges.saturating_add(ranges);
            self.sets.insert(ports.clone());
        }
        ports
    }
}

/// The tag of a member that `*` and `kind:node` leave out (DESIGN.md section 8.1): a rented relay. Such a
/// node is selected only by its name or by a tag.
pub(crate) const INFRA_TAG: &str = "infra";

/// One end of a flow, with what the selectors look at.
#[derive(Debug)]
pub(crate) struct Who<'r> {
    /// The position among the ends, which are in the order of their node ids.
    at: usize,
    /// The node id and the addresses.
    pub(crate) party: Party,
    /// The name of the roster entry.
    pub(crate) name: &'r NodeName,
    /// The roles of a member; a spoke has none.
    pub(crate) roles: Roles,
    /// The tags of the roster entry.
    tags: &'r [Tag],
    /// Whether this is a member tagged `infra`.
    infra: bool,
}

impl Who<'_> {
    /// The node id.
    pub(crate) fn node(&self) -> NodeId {
        self.party.node()
    }

    /// Whether this is a spoke.
    pub(crate) fn is_spoke(&self) -> bool {
        self.party.is_spoke()
    }

    /// Whether this end is a peer of every node and holds every node as a peer: a relay, the coordinator
    /// host or a gateway (DESIGN.md section 8.3). A spoke has no role and never is.
    pub(crate) fn is_always_visible(&self) -> bool {
        peers_with_everyone(self.roles)
    }
}

/// A selector with its name resolved.
#[derive(Debug)]
enum Matcher {
    /// `*`.
    Any,
    /// `kind:node`.
    Nodes,
    /// `kind:spoke`.
    Spokes,
    /// `tag:x`.
    Tag(Tag),
    /// The name of a member or a spoke.
    Is(NodeId),
    /// The name of an open invite, which is no end of a flow yet.
    Nobody,
}

impl Matcher {
    fn matches(&self, who: &Who<'_>) -> bool {
        cost::add(1);
        match self {
            Self::Any => who.is_spoke() || !who.infra,
            Self::Nodes => !who.is_spoke() && !who.infra,
            Self::Spokes => who.is_spoke(),
            Self::Tag(tag) => who.tags.contains(tag),
            Self::Is(node) => who.node() == *node,
            Self::Nobody => false,
        }
    }
}

/// What a name of the policy text names in the roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named {
    /// A member or a spoke.
    End(NodeId),
    /// An open invite.
    Invite,
}

/// An `[[allow]]` rule with its names resolved and its ports as one set.
#[derive(Debug)]
pub(crate) struct BoundRule {
    /// The line of the table in the text.
    pub(crate) line: usize,
    /// What the rule allows.
    pub(crate) ports: Ports,
    src: Vec<Matcher>,
    dst: Vec<Matcher>,
}

/// A set of rules, one bit for each rule in the order of the text.
///
/// Every end has two: the rules whose `src` selects it and those whose `dst` does. Which rules name a pair
/// is then the common bits of two sets, so a question about a pair costs a word for every 64 rules and
/// not a look at every selector of every rule (ISSUES #12).
#[derive(Debug, Clone)]
struct RuleSet {
    words: Vec<u64>,
}

impl RuleSet {
    /// The set of no rule, sized for `rules` rules.
    fn empty(rules: usize) -> Self {
        Self {
            words: vec![0; rules.div_ceil(64)],
        }
    }

    /// Adds the rule at `index`, which is below the size the set was made for.
    fn insert(&mut self, index: usize) {
        if let Some(word) = self.words.get_mut(index / 64) {
            *word |= 1 << (index % 64);
        }
    }

    /// The rules in both sets, in the order of the text.
    fn common<'s>(&'s self, other: &'s Self) -> Common<'s> {
        Common {
            left: &self.words,
            right: &other.words,
            next: 0,
            base: 0,
            bits: 0,
        }
    }
}

/// The positions of the rules that two sets share, in rising order.
struct Common<'s> {
    left: &'s [u64],
    right: &'s [u64],
    /// The position of the first rule of the next word.
    next: usize,
    /// The position of the first rule of the word in `bits`.
    base: usize,
    /// The common bits of the current word that are not yet given out.
    bits: u64,
}

impl Iterator for Common<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while self.bits == 0 {
            let (&left, rest_left) = self.left.split_first()?;
            let (&right, rest_right) = self.right.split_first()?;
            cost::add(1);
            (self.left, self.right) = (rest_left, rest_right);
            (self.base, self.bits) = (self.next, left & right);
            self.next = self.next.saturating_add(64);
        }
        // A bit is set, so it has fewer than 64 zeros below it.
        let below = usize::try_from(self.bits.trailing_zeros()).unwrap_or(0);
        self.bits &= self.bits - 1;
        Some(self.base + below)
    }
}

/// One entry of a test's `allow` or `deny` list with its destination resolved.
#[derive(Debug)]
pub(crate) struct BoundTarget<'p> {
    /// The line of the entry in the text.
    pub(crate) line: usize,
    /// The name of the destination.
    pub(crate) name: &'p NodeName,
    /// What the name names.
    pub(crate) dst: Named,
    /// The ports asked about.
    pub(crate) ports: PortSpec,
}

/// A `[[test]]` case with its names resolved.
#[derive(Debug)]
pub(crate) struct BoundTest<'p> {
    /// The name of the source.
    pub(crate) name: &'p NodeName,
    /// What the name names.
    pub(crate) src: Named,
    /// What the source must reach.
    pub(crate) allow: Vec<BoundTarget<'p>>,
    /// What the source must not reach.
    pub(crate) deny: Vec<BoundTarget<'p>>,
}

/// The policy of one roster, ready to be asked.
#[derive(Debug)]
pub(crate) struct Bound<'r> {
    roster: &'r Roster,
    policy: Policy,
    /// The members and the spokes, in the order of their node ids.
    ends: Vec<Who<'r>>,
    rules: Vec<BoundRule>,
    /// For each end, at its position in `ends`: the rules whose `src` selects it.
    as_src: Vec<RuleSet>,
    /// For each end, at its position in `ends`: the rules whose `dst` selects it.
    as_dst: Vec<RuleSet>,
    /// The union of the ports of each combination of two or more rules that named a pair so far, by the
    /// rules' positions, capped at [`MAX_UNION_CACHE_ENTRIES`] entries and [`MAX_INTERNED_RANGES`] retained
    /// ranges (16 MiB). Every pair that the same rules name shares one set, so a long `ports` list costs its
    /// length once per combination and not once per pair (ISSUES #12).
    unions: RefCell<UnionCache>,
    /// Deduplicated pool of merged [`Ports`] values so distinct rule combinations yielding identical port
    /// sets share one `Arc<[PortRange]>`, bounded by [`MAX_UNION_CACHE_ENTRIES`] and
    /// [`MAX_INTERNED_RANGES`].
    interned: RefCell<InternedPorts>,
    /// Production worst-case port-union merge step budget.
    budget: MergeBudget,
}

impl<'r> Bound<'r> {
    /// Parses the policy text of a roster and resolves every name in it, those of the tests included: a
    /// policy is usable as a whole or not at all, and that is the same verdict on every node and in the
    /// admin tool.
    pub(crate) fn new(roster: &'r Roster) -> Result<Self, PolicyError> {
        let policy = Policy::parse(roster.policy_toml())?;
        let rules = policy
            .rules()
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let place = Place::Allow { index };
                Ok(BoundRule {
                    line: rule.line(),
                    ports: rule.ports().iter().copied().collect(),
                    src: matchers(roster, place, "src", rule.src_entries())?,
                    dst: matchers(roster, place, "dst", rule.dst_entries())?,
                })
            })
            .collect::<Result<_, PolicyError>>()?;
        let bound = Self::with_rules(roster, policy, rules)?;
        // The names of the tests are checked here and resolved again by whoever runs them.
        bound.tests()?;
        Ok(bound)
    }

    /// The roster under a policy without a rule and without a test, whatever its text says: what a node
    /// enforces when the text cannot be used (DESIGN.md section 8.2). The text is not read.
    pub(crate) fn without_rules(roster: &'r Roster) -> Result<Self, AddressError> {
        Self::with_rules(roster, Policy::without_rules(), Vec::new())
    }

    /// Resolves each rule once to the ends it selects.
    fn with_rules(roster: &'r Roster, policy: Policy, rules: Vec<BoundRule>) -> Result<Self, AddressError> {
        let ends = ends(roster)?;
        let (mut as_src, mut as_dst) = (Vec::with_capacity(ends.len()), Vec::with_capacity(ends.len()));
        for who in &ends {
            let (mut src, mut dst) = (RuleSet::empty(rules.len()), RuleSet::empty(rules.len()));
            for (index, rule) in rules.iter().enumerate() {
                if rule.src.iter().any(|matcher| matcher.matches(who)) {
                    src.insert(index);
                }
                if rule.dst.iter().any(|matcher| matcher.matches(who)) {
                    dst.insert(index);
                }
            }
            as_src.push(src);
            as_dst.push(dst);
        }
        Ok(Self {
            roster,
            policy,
            ends,
            rules,
            as_src,
            as_dst,
            unions: RefCell::new(UnionCache::default()),
            interned: RefCell::new(InternedPorts::default()),
            budget: MergeBudget::new(MAX_MERGE_STEPS),
        })
    }

    /// The members and the spokes, in the order of their node ids.
    pub(crate) fn ends(&self) -> &[Who<'r>] {
        &self.ends
    }

    /// The members, in the order of their node ids.
    pub(crate) fn members(&self) -> impl Iterator<Item = &Who<'r>> {
        self.ends.iter().filter(|who| !who.is_spoke())
    }

    /// The member or the spoke with this node id.
    pub(crate) fn end(&self, node: NodeId) -> Option<&Who<'r>> {
        let index = self.ends.binary_search_by_key(&node, Who::node).ok()?;
        self.ends.get(index)
    }

    /// The rules that allow their ports from `src` to `dst`, with their positions, in the order of the
    /// text: those whose `src` selects `src` and whose `dst` selects `dst`. None from an end to itself.
    pub(crate) fn applying<'b>(
        &'b self,
        src: &Who<'_>,
        dst: &Who<'_>,
    ) -> impl Iterator<Item = (usize, &'b BoundRule)> + 'b {
        let sets = if src.node() == dst.node() {
            None
        } else {
            self.as_src.get(src.at).zip(self.as_dst.get(dst.at))
        };
        sets.into_iter()
            .flat_map(|(as_src, as_dst)| as_src.common(as_dst))
            .filter_map(|index| Some((index, self.rules.get(index)?)))
    }

    /// What `src` may send to `dst`: the ports of every rule that names both. Nothing by default, and
    /// nothing to itself.
    ///
    /// The set is shared with every other pair that the same rules name (or whose union yields the same
    /// canonical port set). Returns [`PolicyError::TooComplex`] if cumulative merge steps exceed
    /// [`MAX_MERGE_STEPS`].
    pub(crate) fn ports(&self, src: &Who<'_>, dst: &Who<'_>) -> Result<Ports, PolicyError> {
        let mut applying = self.applying(src, dst);
        let Some((first, rule)) = applying.next() else {
            return Ok(Ports::none());
        };
        let Some((second, _)) = applying.next() else {
            return Ok(rule.ports.clone());
        };
        let combination: Vec<usize> = [first, second]
            .into_iter()
            .chain(applying.map(|(index, _)| index))
            .collect();
        if let Ok(unions) = self.unions.try_borrow()
            && let Some(union) = unions.get(&combination)
        {
            return Ok(union.clone());
        }
        // Charge the input range count (plus 1 per rule) against the hard complexity budget BEFORE
        // allocating or sorting merged vectors so adversarial rosters abort cleanly with TooComplex.
        let merge_work: usize = combination
            .iter()
            .filter_map(|&index| self.rules.get(index))
            .map(|rule| rule.ports.range_count().saturating_add(1))
            .fold(0, usize::saturating_add);
        self.budget.charge(merge_work)?;

        let sets = combination.iter().filter_map(|&index| self.rules.get(index));
        let raw_union = Ports::union_of(sets.map(|rule| &rule.ports));
        let union = match self.interned.try_borrow_mut() {
            Ok(mut interned) => interned.intern(raw_union),
            Err(_) => raw_union,
        };
        // The cache is borrowed nowhere else while this runs; cap entries and retained ranges so cache
        // growth stays strictly bounded (<= 16 MiB) even under 0% cache hit rates.
        if let Ok(mut unions) = self.unions.try_borrow_mut() {
            unions.insert(combination, union.clone());
        }
        Ok(union)
    }

    /// Whether any rule allows anything between the two, in either direction.
    pub(crate) fn connects(&self, a: &Who<'_>, b: &Who<'_>) -> bool {
        self.applying(a, b).next().is_some() || self.applying(b, a).next().is_some()
    }

    /// The tests with their names resolved, in the order of the text.
    pub(crate) fn tests(&self) -> Result<Vec<BoundTest<'_>>, PolicyError> {
        let tests = self.policy.tests().iter().enumerate();
        tests
            .map(|(index, test)| {
                let place = Place::Test { index };
                let src = test.src_entry();
                Ok(BoundTest {
                    name: &src.value,
                    src: named(self.roster, place, "src", None, src.line, &src.value)?,
                    allow: self.targets(place, "allow", test.allow_entries())?,
                    deny: self.targets(place, "deny", test.deny_entries())?,
                })
            })
            .collect()
    }

    /// Resolves the destinations of one list of a test.
    fn targets<'p>(
        &self,
        place: Place,
        key: &'static str,
        entries: &'p [At<TestTarget>],
    ) -> Result<Vec<BoundTarget<'p>>, PolicyError> {
        let entries = entries.iter().enumerate();
        entries
            .map(|(item, entry)| {
                let name = entry.value.dst();
                Ok(BoundTarget {
                    line: entry.line,
                    name,
                    dst: named(self.roster, place, key, Some(item), entry.line, name)?,
                    ports: entry.value.ports(),
                })
            })
            .collect()
    }
}

/// The members and the spokes of a roster as the ends of flows, in the order of their node ids.
fn ends(roster: &Roster) -> Result<Vec<Who<'_>>, AddressError> {
    let plan = roster.address_plan();
    let members = roster.members().iter().map(|member| {
        let (v4, v6) = plan.app(member.node_id())?;
        Ok(Who {
            at: 0,
            party: Party::new(member.node_id(), None, v4, v6),
            name: member.name(),
            roles: member.roles(),
            tags: member.tags(),
            infra: member.has_tag(INFRA_TAG),
        })
    });
    let spokes = roster.spokes().iter().map(|spoke| {
        let (v4, v6) = plan.app(spoke.node_id())?;
        Ok(Who {
            at: 0,
            party: Party::new(spoke.node_id(), Some(spoke.gateway()), v4, v6),
            name: spoke.name(),
            roles: Roles::NONE,
            tags: spoke.tags(),
            infra: false,
        })
    });
    let mut ends = members.chain(spokes).collect::<Result<Vec<_>, AddressError>>()?;
    // The order of the output follows the node ids, not the order of the roster's lists.
    ends.sort_unstable_by_key(Who::node);
    for (at, who) in ends.iter_mut().enumerate() {
        who.at = at;
    }
    Ok(ends)
}

/// Resolves the selectors of one list of a rule.
fn matchers(
    roster: &Roster,
    place: Place,
    key: &'static str,
    selectors: &[At<Selector>],
) -> Result<Vec<Matcher>, PolicyError> {
    let selectors = selectors.iter().enumerate();
    selectors
        .map(|(item, selector)| {
            Ok(match &selector.value {
                Selector::Any => Matcher::Any,
                Selector::Kind(Kind::Node) => Matcher::Nodes,
                Selector::Kind(Kind::Spoke) => Matcher::Spokes,
                Selector::Tag(tag) => Matcher::Tag(tag.clone()),
                Selector::Name(name) => match named(roster, place, key, Some(item), selector.line, name)? {
                    Named::End(node) => Matcher::Is(node),
                    Named::Invite => Matcher::Nobody,
                },
            })
        })
        .collect()
}

/// What a name names in the roster. A name the roster does not hold is an error: a rule or a test about a
/// node that does not exist is a mistake, and skipping it would hide the mistake.
fn named(
    roster: &Roster,
    place: Place,
    key: &'static str,
    item: Option<usize>,
    line: usize,
    name: &NodeName,
) -> Result<Named, PolicyError> {
    let text = name.as_str();
    if let Some(member) = roster.member_by_name(text) {
        Ok(Named::End(member.node_id()))
    } else if let Some(spoke) = roster.spoke_by_name(text) {
        Ok(Named::End(spoke.node_id()))
    } else if roster.invite_by_name(text).is_some() {
        Ok(Named::Invite)
    } else {
        let name = name.clone();
        Err(PolicyError::Invalid {
            line,
            place,
            fault: Fault::UnknownName { key, item, name },
        })
    }
}
