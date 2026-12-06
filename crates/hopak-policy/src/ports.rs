//! What a rule allows between two ends: the `ports` of DESIGN.md section 8.1.
//!
//! ```text
//! ports = "*" | "icmp" | "tcp/" range | "udp/" range
//! range = port | port "-" port
//! port  = 1 to 65535, in decimal without a sign or a leading zero
//! ```
//!
//! A [`PortSpec`] is one such entry. [`Ports`] is a set of them in one canonical form, so that two lists
//! that allow the same traffic are equal values and compile to the same filter on every node.
//!
//! `*` stands for ICMP, every TCP port and every UDP port. No form names another IP protocol, so none is
//! ever allowed: the default is deny.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use crate::cost;
use crate::error::PortError;

/// A run of TCP or UDP ports, both ends included.
///
/// Port 0 is in no range, and the first port is never above the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    first: u16,
    last: u16,
}

impl PortRange {
    /// Every port, 1 to 65535.
    pub const ALL: Self = Self {
        first: 1,
        last: u16::MAX,
    };

    /// The ports from `first` to `last`, or `None` if `first` is 0 or above `last`.
    pub const fn new(first: u16, last: u16) -> Option<Self> {
        if first == 0 || first > last {
            None
        } else {
            Some(Self { first, last })
        }
    }

    /// The one port `port`, or `None` for port 0.
    pub const fn single(port: u16) -> Option<Self> {
        Self::new(port, port)
    }

    /// The lowest port of the range.
    #[inline]
    pub const fn first(self) -> u16 {
        self.first
    }

    /// The highest port of the range.
    #[inline]
    pub const fn last(self) -> u16 {
        self.last
    }

    /// Whether `port` lies in the range.
    #[inline]
    pub const fn contains(self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }

    /// The ports from `first` to `last`, given as wider numbers so that a neighbour of 65535 can be written.
    /// `None` for an empty run and for one that leaves the port numbers.
    fn from_wide(first: u32, last: u32) -> Option<Self> {
        Self::new(u16::try_from(first).ok()?, u16::try_from(last).ok()?)
    }
}

impl FromStr for PortRange {
    type Err = PortError;

    /// Reads `N` or `N-M`.
    fn from_str(text: &str) -> Result<Self, PortError> {
        let (first, last) = text.split_once('-').unwrap_or((text, text));
        let (first, last) = (port_number(first)?, port_number(last)?);
        Self::new(first, last).ok_or(PortError::Backwards { first, last })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// Reads a port: 1 to 65535 in decimal, without a sign or a leading zero.
fn port_number(text: &str) -> Result<u16, PortError> {
    // `u16::from_str` alone would also take a sign and leading zeros. A number that starts with a digit
    // other than 0 is not 0.
    let plain = text.bytes().all(|byte| byte.is_ascii_digit()) && !text.starts_with('0');
    if !plain {
        return Err(PortError::Port);
    }
    text.parse().map_err(|_overflow| PortError::Port)
}

/// One entry of a `ports` list (DESIGN.md section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortSpec {
    /// `*`: ICMP, every TCP port and every UDP port.
    Any,
    /// `icmp`: ICMP, on IPv4 and on IPv6. An echo request alone starts a flow ([`IcmpMessage`]).
    Icmp,
    /// `tcp/N` or `tcp/N-M`: TCP to these destination ports.
    Tcp(PortRange),
    /// `udp/N` or `udp/N-M`: UDP to these destination ports.
    Udp(PortRange),
}

impl FromStr for PortSpec {
    type Err = PortError;

    /// Reads one entry: lower case, no spaces.
    fn from_str(text: &str) -> Result<Self, PortError> {
        match text.split_once('/') {
            None if text == "*" => Ok(Self::Any),
            None if text == "icmp" => Ok(Self::Icmp),
            Some(("tcp", range)) => range.parse().map(Self::Tcp),
            Some(("udp", range)) => range.parse().map(Self::Udp),
            Some(_) | None => Err(PortError::Form),
        }
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Icmp => f.write_str("icmp"),
            Self::Tcp(range) => write!(f, "tcp/{range}"),
            Self::Udp(range) => write!(f, "udp/{range}"),
        }
    }
}

/// An ICMP message that may start a flow where a rule allows `icmp` (DESIGN.md section 8.1).
///
/// `icmp`, and the ICMP part of `*`, allow echo requests and nothing else: ICMP type 8 on IPv4 and
/// `ICMPv6` type 128 on IPv6. The reply and the error messages about a flow pass as part of that flow, by the
/// stateful rule of section 8.3, and no other message can start one. Both filters, the Linux table and the
/// engine's, read the types from here, so they cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IcmpMessage {
    /// An echo request, what `ping` sends.
    EchoRequest,
}

impl IcmpMessage {
    /// Every message that `icmp` lets start a flow.
    pub const ALL: [Self; 1] = [Self::EchoRequest];

    /// The ICMP type of the message on IPv4.
    #[inline]
    pub const fn v4_type(self) -> u8 {
        match self {
            Self::EchoRequest => 8,
        }
    }

    /// The `ICMPv6` type of the message on IPv6.
    #[inline]
    pub const fn v6_type(self) -> u8 {
        match self {
            Self::EchoRequest => 128,
        }
    }
}

/// A set of ports of one protocol: ranges in rising order that neither overlap nor touch.
///
/// The ranges are shared: a set is copied by its reference count, so the thousands of rules and flows that
/// one long `ports` list reaches hold it once (ISSUES #12).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct PortSet {
    ranges: Arc<[PortRange]>,
}

impl PortSet {
    /// Every port.
    fn full() -> Self {
        Self {
            ranges: Arc::new([PortRange::ALL]),
        }
    }

    /// Whether the set holds every port.
    fn is_full(&self) -> bool {
        *self.ranges == [PortRange::ALL]
    }

    /// Whether the set holds every port of `range`. A run of ports lies in one range of the set or in none,
    /// because the ranges of a set do not touch.
    fn covers(&self, range: PortRange) -> bool {
        self.ranges
            .iter()
            .any(|own| own.first <= range.first && range.last <= own.last)
    }

    /// The set of the ports of these ranges, which may come in any order and overlap: sorted and merged once.
    fn from_ranges(mut ranges: Vec<PortRange>) -> Self {
        cost::add(ranges.len());
        ranges.sort_unstable();
        let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                // The ranges are sorted by their first port, so `range` starts inside `run`, right after
                // it, or further on. Only the last case starts a new run.
                Some(run) if u32::from(range.first) <= u32::from(run.last).saturating_add(1) => {
                    run.last = run.last.max(range.last);
                }
                Some(_) | None => merged.push(range),
            }
        }
        Self {
            ranges: merged.into(),
        }
    }

    /// Adds the ports of `more`.
    fn extend(&mut self, more: &[PortRange]) {
        let ranges = [&self.ranges[..], more].concat();
        *self = Self::from_ranges(ranges);
    }

    /// The ports of this set that `other` does not hold. One pass over both sets.
    fn minus(&self, other: &Self) -> Self {
        cost::add(self.ranges.len() + other.ranges.len());
        let mut ranges = Vec::new();
        let mut cuts = &other.ranges[..];
        for range in self.ranges.iter() {
            // The lowest port of `range` that no cut has removed yet.
            let mut start = u32::from(range.first);
            let end = u32::from(range.last);
            // Both sets rise, so a cut that ends below this range ends below every later one as well.
            while let [cut, rest @ ..] = cuts
                && u32::from(cut.last) < start
            {
                cuts = rest;
            }
            // The cuts that reach into this range. The last of them may reach into the next range too, so
            // it stays in `cuts`.
            for cut in cuts {
                let (cut_first, cut_last) = (u32::from(cut.first), u32::from(cut.last));
                if cut_first > end {
                    break;
                }
                // A cut that starts at `start` leaves nothing before it: the run below is empty then.
                ranges.extend(PortRange::from_wide(start, cut_first.saturating_sub(1)));
                start = cut_last.saturating_add(1);
            }
            ranges.extend(PortRange::from_wide(start, end));
        }
        Self {
            ranges: ranges.into(),
        }
    }
}

/// What may pass between two ends: ICMP or not, a set of TCP ports and a set of UDP ports.
///
/// The value is canonical: the ranges of a protocol are in rising order and neither overlap nor touch, so two
/// sets that allow the same traffic are equal. `Display` writes the set as a `ports` list would, `*` for
/// everything and `nothing` for the empty set.
///
/// ```
/// use hopak_policy::{PortSpec, Ports};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let ports: Ports = ["tcp/80", "tcp/22", "tcp/81-90", "icmp"]
///     .into_iter()
///     .map(str::parse)
///     .collect::<Result<_, _>>()?;
/// assert_eq!(ports.to_string(), "icmp, tcp/22, tcp/80-90");
/// assert!(ports.covers("tcp/85".parse()?));
/// assert!(!ports.covers(PortSpec::Any));
/// # Ok(())
/// # }
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ports {
    icmp: bool,
    tcp: PortSet,
    udp: PortSet,
}

impl Ports {
    /// The empty set, which a pair without a matching rule has: default deny.
    pub fn none() -> Self {
        Self::default()
    }

    /// The set that `*` stands for: ICMP, every TCP port and every UDP port.
    pub fn all() -> Self {
        Self {
            icmp: true,
            tcp: PortSet::full(),
            udp: PortSet::full(),
        }
    }

    /// Whether nothing is allowed.
    pub fn is_empty(&self) -> bool {
        !self.icmp && self.tcp.ranges.is_empty() && self.udp.ranges.is_empty()
    }

    /// Whether everything the policy language can name is allowed, as `*` allows it.
    pub fn is_all(&self) -> bool {
        self.icmp && self.tcp.is_full() && self.udp.is_full()
    }

    /// Whether ICMP is allowed, on IPv4 and on IPv6: whether the messages of [`Self::icmp_messages`] may
    /// start a flow.
    #[inline]
    pub fn icmp(&self) -> bool {
        self.icmp
    }

    /// The ICMP messages that may start a flow: [`IcmpMessage::ALL`], echo requests alone, where ICMP is
    /// allowed, and none where it is not (DESIGN.md section 8.1). A filter that admits ICMP admits these
    /// types and no other.
    #[inline]
    pub fn icmp_messages(&self) -> &'static [IcmpMessage] {
        if self.icmp { &IcmpMessage::ALL } else { &[] }
    }

    /// The allowed TCP destination ports: ranges in rising order that neither overlap nor touch.
    #[inline]
    pub fn tcp(&self) -> &[PortRange] {
        &self.tcp.ranges[..]
    }

    /// The allowed UDP destination ports: ranges in rising order that neither overlap nor touch.
    #[inline]
    pub fn udp(&self) -> &[PortRange] {
        &self.udp.ranges[..]
    }

    /// Total number of TCP and UDP ranges held by this set, used for memory/merge budgeting.
    #[inline]
    pub(crate) fn range_count(&self) -> usize {
        self.tcp.ranges.len().saturating_add(self.udp.ranges.len())
    }

    /// Whether everything `spec` names is allowed.
    pub fn covers(&self, spec: PortSpec) -> bool {
        match spec {
            PortSpec::Any => self.is_all(),
            PortSpec::Icmp => self.icmp,
            PortSpec::Tcp(range) => self.tcp.covers(range),
            PortSpec::Udp(range) => self.udp.covers(range),
        }
    }

    /// The set as the shortest `ports` list: `*` alone for everything, otherwise `icmp`, then the TCP ranges,
    /// then the UDP ranges. An empty set has no entry.
    pub fn specs(&self) -> impl Iterator<Item = PortSpec> + '_ {
        let all = self.is_all();
        let icmp = self.icmp.then_some(PortSpec::Icmp);
        let tcp = self.tcp.ranges.iter().copied().map(PortSpec::Tcp);
        let udp = self.udp.ranges.iter().copied().map(PortSpec::Udp);
        let listed = icmp.into_iter().chain(tcp).chain(udp).filter(move |_| !all);
        all.then_some(PortSpec::Any).into_iter().chain(listed)
    }

    /// Adds what `spec` names. The set is put back into its one form after each call, so a whole list is
    /// better collected: `FromIterator` does that once.
    pub fn insert(&mut self, spec: PortSpec) {
        match spec {
            PortSpec::Any => *self = Self::all(),
            PortSpec::Icmp => self.icmp = true,
            PortSpec::Tcp(range) => self.tcp.extend(&[range]),
            PortSpec::Udp(range) => self.udp.extend(&[range]),
        }
    }

    /// Everything that any of `sets` allows.
    ///
    /// The ranges of a protocol are merged once, however many sets there are. Adding the sets one by one
    /// would merge after each: for a pair of ends that thousands of rules name, that is the square of the
    /// work, for every such pair.
    pub(crate) fn union_of<'a>(sets: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut icmp = false;
        let (mut tcp, mut udp) = (Vec::new(), Vec::new());
        for set in sets {
            icmp |= set.icmp;
            tcp.extend_from_slice(&set.tcp.ranges);
            udp.extend_from_slice(&set.udp.ranges);
        }
        Self {
            icmp,
            tcp: PortSet::from_ranges(tcp),
            udp: PortSet::from_ranges(udp),
        }
    }

    /// Which shared ranges the value is made of. Two values with equal keys are equal as long as both
    /// live, so a key can stand for its value in a cache whose values outlive it not.
    pub(crate) fn shared_key(&self) -> SharedKey {
        SharedKey {
            icmp: self.icmp,
            tcp: self.tcp.ranges.as_ptr().addr(),
            udp: self.udp.ranges.as_ptr().addr(),
        }
    }

    /// What this set allows and `other` does not.
    pub(crate) fn minus(&self, other: &Self) -> Self {
        Self {
            icmp: self.icmp && !other.icmp,
            tcp: self.tcp.minus(&other.tcp),
            udp: self.udp.minus(&other.udp),
        }
    }

    /// What both sets allow.
    pub(crate) fn common(&self, other: &Self) -> Self {
        self.minus(&self.minus(other))
    }
}

/// The identity of the shared ranges of a [`Ports`] value: see [`Ports::shared_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SharedKey {
    icmp: bool,
    tcp: usize,
    udp: usize,
}

impl From<PortSpec> for Ports {
    fn from(spec: PortSpec) -> Self {
        let mut ports = Self::none();
        ports.insert(spec);
        ports
    }
}

impl FromIterator<PortSpec> for Ports {
    /// Collects the entries of a `ports` list into one set.
    ///
    /// The ranges of a protocol are put in order and merged once, at the end. Inserting the entries one by
    /// one gives the same set and merges after each: for a list that fills a policy text, about fourteen
    /// thousand entries, that is the square of the work, on every node that compiles the policy.
    fn from_iter<I: IntoIterator<Item = PortSpec>>(specs: I) -> Self {
        let mut icmp = false;
        let (mut tcp, mut udp) = (Vec::new(), Vec::new());
        for spec in specs {
            match spec {
                PortSpec::Any => {
                    icmp = true;
                    tcp.push(PortRange::ALL);
                    udp.push(PortRange::ALL);
                }
                PortSpec::Icmp => icmp = true,
                PortSpec::Tcp(range) => tcp.push(range),
                PortSpec::Udp(range) => udp.push(range),
            }
        }
        Self {
            icmp,
            tcp: PortSet::from_ranges(tcp),
            udp: PortSet::from_ranges(udp),
        }
    }
}

impl fmt::Display for Ports {
    /// Writes the entries of [`Ports::specs`] joined by `, `, or `nothing` for the empty set.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("nothing");
        }
        for (position, spec) in self.specs().enumerate() {
            if position > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{spec}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ports({self})")
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;

    /// The ports the model tracks: both ends of the port numbers and a stretch in the middle, mapped to a
    /// dense index.
    const MODEL_PORTS: [u16; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 65_533, 65_534, 65_535];

    fn range(first: u16, last: u16) -> PortRange {
        PortRange::new(first, last).expect("a test range")
    }

    /// A range whose ends are model ports.
    fn model_range() -> impl Strategy<Value = PortRange> {
        (0..MODEL_PORTS.len(), 0..MODEL_PORTS.len()).prop_map(|(a, b)| {
            let (low, high) = (a.min(b), a.max(b));
            range(MODEL_PORTS[low], MODEL_PORTS[high])
        })
    }

    fn model_set() -> impl Strategy<Value = Vec<PortRange>> {
        vec(model_range(), 0..5)
    }

    /// Up to eight single model ports: a set of many short ranges, where [`model_set`] mostly gives few
    /// long ones.
    fn sparse_set() -> impl Strategy<Value = Vec<PortRange>> {
        vec(
            (0..MODEL_PORTS.len()).prop_map(|at| range(MODEL_PORTS[at], MODEL_PORTS[at])),
            0..9,
        )
    }

    fn any_set() -> impl Strategy<Value = Vec<PortRange>> {
        prop_oneof![model_set(), sparse_set()]
    }

    /// An entry of a `ports` list over the model ports. The star is rare, or most lists would be everything.
    fn model_spec() -> impl Strategy<Value = PortSpec> {
        prop_oneof![
            1 => Just(PortSpec::Any),
            2 => Just(PortSpec::Icmp),
            6 => model_range().prop_map(PortSpec::Tcp),
            6 => model_range().prop_map(PortSpec::Udp),
        ]
    }

    fn set_of(ranges: &[PortRange]) -> PortSet {
        let mut set = PortSet::default();
        set.extend(ranges);
        set
    }

    /// Which model ports a list of ranges holds, one flag per port.
    fn members(ranges: &[PortRange]) -> Vec<bool> {
        MODEL_PORTS
            .iter()
            .map(|&port| ranges.iter().any(|range| range.contains(port)))
            .collect()
    }

    /// A set is canonical when its ranges rise and leave at least one port free between them.
    fn is_canonical(set: &PortSet) -> bool {
        set.ranges
            .array_windows::<2>()
            .all(|[low, high]| u32::from(low.last) + 1 < u32::from(high.first))
    }

    #[test]
    fn ranges_that_overlap_or_touch_merge_into_one() {
        let set = set_of(&[
            range(80, 90),
            range(22, 22),
            range(91, 100),
            range(85, 95),
            range(23, 23),
        ]);
        assert_eq!(set.ranges[..], [range(22, 23), range(80, 100)]);
        // A free port between two ranges keeps them apart.
        assert_eq!(
            set_of(&[range(1, 3), range(5, 9)]).ranges[..],
            [range(1, 3), range(5, 9)]
        );
    }

    #[test]
    fn the_last_port_merges_without_an_overflow() {
        let set = set_of(&[range(65_535, 65_535), range(1, 65_534)]);
        assert_eq!(set.ranges[..], [PortRange::ALL]);
        assert!(set.is_full());
        assert_eq!(
            set.minus(&set_of(&[range(65_535, 65_535)])).ranges[..],
            [range(1, 65_534)]
        );
        assert_eq!(set.minus(&set_of(&[range(1, 1)])).ranges[..], [range(2, 65_535)]);
        assert_eq!(set.minus(&PortSet::full()).ranges[..], []);
    }

    #[test]
    fn a_cut_in_the_middle_leaves_both_sides() {
        let all_but_ssh = PortSet::full().minus(&set_of(&[range(22, 22)]));
        assert_eq!(all_but_ssh.ranges[..], [range(1, 21), range(23, 65_535)]);
        assert!(all_but_ssh.covers(range(23, 80)) && !all_but_ssh.covers(range(21, 23)));
    }

    #[test]
    fn minus_cuts_every_range_a_cut_reaches_in_one_pass_over_both_sets() {
        // One cut over two ranges, three cuts in one range, a cut between two ranges and one past them all.
        let set = set_of(&[range(1, 3), range(5, 7), range(9, 20), range(30, 40)]);
        let cuts = set_of(&[
            range(2, 6),
            range(8, 8),
            range(10, 11),
            range(13, 13),
            range(19, 35),
            range(50, 60),
        ]);
        assert_eq!(
            set.minus(&cuts).ranges[..],
            [
                range(1, 1),
                range(7, 7),
                range(9, 9),
                range(12, 12),
                range(14, 18),
                range(36, 40)
            ]
        );
        assert_eq!(set.minus(&PortSet::default()), set);
        assert_eq!(set.minus(&set).ranges[..], []);
        assert_eq!(PortSet::default().minus(&set).ranges[..], []);
    }

    #[test]
    fn a_list_that_fills_a_policy_text_is_merged_once() {
        // About fourteen thousand entries fit a policy text. Inserting them one by one merges after each,
        // some hundred million range steps (`cost`); collecting merges once.
        let specs: Vec<PortSpec> = (1..=14_000_u16)
            .rev()
            .map(|step| PortSpec::Tcp(range(2 * step, 2 * step)))
            .collect();
        crate::cost::take();
        let ports: Ports = specs.iter().copied().collect();
        let steps = crate::cost::take();
        assert_eq!(ports.tcp().len(), 14_000);
        assert!(steps <= 2 * 14_000, "{steps}");
        // So is the union of what fourteen thousand rules allow between one pair of ends.
        let one_each: Vec<Ports> = specs.iter().map(|&spec| Ports::from(spec)).collect();
        crate::cost::take();
        let union = Ports::union_of(&one_each);
        let steps = crate::cost::take();
        assert_eq!(union, ports);
        assert!(steps <= 2 * 14_000, "{steps}");
    }

    #[test]
    fn collecting_the_star_with_anything_else_is_the_star() {
        let tcp = PortSpec::Tcp(range(22, 22));
        for specs in [
            vec![PortSpec::Any],
            vec![tcp, PortSpec::Any],
            vec![PortSpec::Any, PortSpec::Icmp, tcp],
        ] {
            let ports: Ports = specs.iter().copied().collect();
            assert!(ports.is_all() && ports.icmp(), "{ports:?} from {specs:?}");
            assert_eq!(ports, Ports::all());
        }
        let empty: Ports = std::iter::empty().collect();
        assert_eq!(empty, Ports::none());
    }

    proptest! {
        #[test]
        fn collecting_a_list_gives_the_set_of_inserting_its_entries_one_by_one(
            specs in vec(model_spec(), 0..12),
        ) {
            let collected: Ports = specs.iter().copied().collect();
            let mut inserted = Ports::none();
            for &spec in &specs {
                inserted.insert(spec);
            }
            prop_assert_eq!(&collected, &inserted, "{:?}", specs);
            prop_assert!(is_canonical(&collected.tcp) && is_canonical(&collected.udp), "{:?}", collected);
            // Every entry is in the set, and the set is the same in any order of the list.
            prop_assert!(specs.iter().all(|&spec| collected.covers(spec)), "{:?}", collected);
            let reversed: Ports = specs.iter().rev().copied().collect();
            prop_assert_eq!(&reversed, &collected);
        }

        #[test]
        fn a_union_holds_exactly_what_any_of_its_sets_allows(
            lists in vec(vec(model_spec(), 0..4), 0..5),
        ) {
            let sets: Vec<Ports> = lists.iter().map(|list| list.iter().copied().collect()).collect();
            let union = Ports::union_of(&sets);
            // The union of the sets is the set of all their entries in one list.
            let flat: Ports = lists.iter().flatten().copied().collect();
            prop_assert_eq!(&union, &flat, "{:?}", sets);
            prop_assert!(is_canonical(&union.tcp) && is_canonical(&union.udp), "{:?}", union);
            for set in &sets {
                prop_assert!(set.minus(&union).is_empty(), "{:?} of {:?}", set, union);
            }
        }

        #[test]
        fn a_set_holds_exactly_the_ports_of_its_ranges(ranges in any_set()) {
            let set = set_of(&ranges);
            prop_assert!(is_canonical(&set), "{set:?}");
            prop_assert_eq!(members(&set.ranges[..]), members(&ranges));
        }

        #[test]
        fn minus_removes_exactly_the_ports_of_the_other_set(a in any_set(), b in any_set()) {
            let difference = set_of(&a).minus(&set_of(&b));
            prop_assert!(is_canonical(&difference), "{difference:?}");
            let expected: Vec<bool> = members(&a).iter().zip(members(&b)).map(|(a, b)| *a && !b).collect();
            prop_assert_eq!(members(&difference.ranges[..]), expected);
            // Nothing outside the model ports appears either: every range of the difference lies in `a`.
            let whole = set_of(&a);
            prop_assert!(difference.ranges.iter().all(|range| whole.covers(*range)));
        }

        #[test]
        fn covers_holds_exactly_when_no_port_of_the_range_is_missing(
            a in model_set(),
            probe in model_range(),
        ) {
            let set = set_of(&a);
            let missing = set_of(&[probe]).minus(&set);
            prop_assert_eq!(set.covers(probe), missing.ranges.is_empty());
        }

        #[test]
        fn common_keeps_exactly_what_both_sets_allow(
            a in model_set(),
            b in model_set(),
            icmp in any::<(bool, bool)>(),
        ) {
            let left = Ports { icmp: icmp.0, tcp: set_of(&a), udp: set_of(&b) };
            let right = Ports { icmp: icmp.1, tcp: set_of(&b), udp: set_of(&b) };
            let common = left.common(&right);
            prop_assert_eq!(common.icmp, icmp.0 && icmp.1);
            let both: Vec<bool> = members(&a).iter().zip(members(&b)).map(|(a, b)| *a && b).collect();
            prop_assert_eq!(members(common.tcp()), both);
            prop_assert_eq!(common.udp(), right.udp());
            // A set is what it shares with another plus what it has alone.
            let rebuilt = Ports::union_of([&common, &left.minus(&right)]);
            prop_assert_eq!(rebuilt, left);
        }
    }
}
