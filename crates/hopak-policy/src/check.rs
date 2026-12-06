//! The test runner of the admin pipeline, `policy check` (DESIGN.md section 8.2): the `[[test]]` cases of a
//! policy, run against the rules of the same policy and the roster that carries both.
//!
//! A case names a source and lists what it must reach (`allow`) and what it must not (`deny`). An `allow`
//! entry holds when every port it names is allowed; a `deny` entry holds when none is. A failure says which
//! rule decided it, or that no rule did.
//!
//! The runner judges an entry as the destination's filter does, in its order. First the implicit rule of
//! section 8.1 that closes a node's DNS port and its agents' ports to spokes before any compiled rule,
//! then the `[[allow]]` rules. The other implicit rules, which accept the agents' channel from nodes,
//! nested WireGuard and echo requests from visible peers, are the filter generator's and are not asked.

use std::fmt;

use hopak_proto::{NodeName, Roster, inband};

use crate::error::PolicyError;
use crate::ports::{PortRange, PortSpec, Ports};
use crate::resolve::{Bound, BoundTarget, BoundTest, Named, Who};

/// The DNS port, which a node answers on its loopback interface alone (DESIGN.md section 8.3).
const DNS_PORT: u16 = 53;

/// The DNS port alone (TCP and UDP 53), which every node's input chain drops for all remote mesh peers —
/// members and spokes alike — because nodes answer DNS only on loopback/sentinel (DESIGN.md section 8.3).
fn dns_ports() -> Ports {
    PortRange::single(DNS_PORT)
        .into_iter()
        .flat_map(|range| [PortSpec::Tcp(range), PortSpec::Udp(range)])
        .collect()
}

/// The ports of a node that the implicit rules of DESIGN.md section 8.1 close to spokes before the
/// compiled rules run: TCP and UDP to the DNS port, the control port, the in-band port and the sync port
/// (the outline of section 8.3: "drop anything else to 8765, 8766, 8767 or port 53"). No `[[allow]]` rule
/// opens them to a spoke, and a test that asks for them is told so.
fn reserved(roster: &Roster) -> Ports {
    let params = roster.params();
    let ports = [DNS_PORT, params.control_port(), inband::PORT, params.sync_port()];
    let ranges = ports.into_iter().filter_map(PortRange::single);
    ranges
        .flat_map(|range| [PortSpec::Tcp(range), PortSpec::Udp(range)])
        .collect()
}

/// Runs the `[[test]]` cases of a roster's policy and returns the entries that do not hold: `policy check`
/// (DESIGN.md section 8.2). An empty list means that every test passes, or that the policy has none.
///
/// An `allow` entry holds when every port it names is allowed from the test's source to the entry's
/// destination, a `deny` entry when none is. An open invite is no end of a flow yet: an `allow` entry about
/// one fails, a `deny` entry holds. The failures come in the order of the text, and within a test the
/// `allow` entries before the `deny` entries.
///
/// The entries are judged as the destination's filter judges them. A node's DNS port and its agents'
/// ports (TCP and UDP to 53, the control port, 8766 and the sync port) are closed to spokes by an implicit
/// rule of section 8.1 before the compiled rules run, so no rule opens them to a spoke: an `allow` entry
/// from a spoke that asks for one of them on a node fails with [`Cause::Implicit`], and a `deny` entry
/// holds for them. The rest is judged by the `[[allow]]` tables. A spoke as the destination has no such
/// rule: its gateway forwards by the compiled rules alone.
///
/// # Errors
///
/// The errors of [`compile`](crate::compile) for a policy that cannot be used: a failing test is a value in
/// the list, never an error.
pub fn check(roster: &Roster) -> Result<Vec<TestFailure>, PolicyError> {
    let bound = Bound::new(roster)?;
    let spoke_reserved = reserved(roster);
    let mesh_dns = dns_ports();
    let mut failures = Vec::new();
    for (test, case) in bound.tests()?.iter().enumerate() {
        let wanted = [(Expectation::Allow, &case.allow), (Expectation::Deny, &case.deny)];
        for (expected, targets) in wanted {
            for target in targets {
                if let Some(cause) = judge(&bound, &spoke_reserved, &mesh_dns, case, target, expected)? {
                    failures.push(TestFailure {
                        test,
                        line: target.line,
                        src: case.name.clone(),
                        dst: target.name.clone(),
                        ports: target.ports,
                        expected,
                        cause,
                    });
                }
            }
        }
    }
    Ok(failures)
}

/// Why one entry of a test does not hold, or `None` if it does.
fn judge(
    bound: &Bound<'_>,
    spoke_reserved: &Ports,
    mesh_dns: &Ports,
    case: &BoundTest<'_>,
    target: &BoundTarget<'_>,
    expected: Expectation,
) -> Result<Option<Cause>, PolicyError> {
    let asked = Ports::from(target.ports);
    let ends = match (end(bound, case.src), end(bound, target.dst)) {
        (Some(src), Some(dst)) => Some((src, dst)),
        (None, _) | (_, None) => None,
    };
    // What the implicit rules close on the destination, ahead of the compiled rules:
    // - from a spoke to a node: DNS port 53 plus the agent ports (control, in-band, sync);
    // - from a member to a node: DNS port 53 (dropped mesh-wide on every node's input chain, DESIGN.md §8.3);
    // - to a spoke: none (passes its gateway's forward chain, which has no node input rule).
    let implicit_set = |src: &Who<'_>, dst: &Who<'_>| -> Option<&Ports> {
        if dst.is_spoke() {
            None
        } else if src.is_spoke() {
            Some(spoke_reserved)
        } else {
            Some(mesh_dns)
        }
    };
    let closed = |src: &Who<'_>, dst: &Who<'_>| {
        implicit_set(src, dst)
            .map(|set| (asked.common(set), set))
            .unwrap_or((Ports::none(), mesh_dns))
    };
    match expected {
        Expectation::Allow => {
            let Some((src, dst)) = ends else {
                let name = if case.src == Named::Invite {
                    case.name
                } else {
                    target.name
                };
                return Ok(Some(Cause::OpenInvite { name: name.clone() }));
            };
            let (closed, reserved_set) = closed(src, dst);
            if !closed.is_empty() {
                return Ok(Some(Cause::Implicit {
                    closed,
                    reserved: reserved_set.clone(),
                }));
            }
            let allowed = bound.ports(src, dst)?;
            let missing = asked.minus(&allowed);
            Ok((!missing.is_empty()).then_some(Cause::NoRule { missing, allowed }))
        }
        Expectation::Deny => {
            // An invite reaches nothing and nothing reaches it, so what must be denied is; so are the ports
            // the implicit rules close.
            let Some((src, dst)) = ends else {
                return Ok(None);
            };
            let (closed, _) = closed(src, dst);
            let open = asked.minus(&closed);
            Ok(bound.applying(src, dst).find_map(|(rule, bound_rule)| {
                let ports = open.common(&bound_rule.ports);
                (!ports.is_empty()).then_some(Cause::Rule {
                    rule,
                    line: bound_rule.line,
                    ports,
                })
            }))
        }
    }
}

/// The end of a flow that a name stands for, or `None` for an open invite.
fn end<'b, 'r>(bound: &'b Bound<'r>, named: Named) -> Option<&'b Who<'r>> {
    match named {
        Named::End(node) => bound.end(node),
        Named::Invite => None,
    }
}

/// What a test entry says about a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Expectation {
    /// The entry stands in `allow`: every port it names must be allowed.
    Allow,
    /// The entry stands in `deny`: no port it names may be allowed.
    Deny,
}

/// What decided a test entry against its expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// An `allow` entry failed because no rule allows part of what it names.
    NoRule {
        /// The ports of the entry that no rule allows.
        missing: Ports,
        /// Everything the rules do allow from the source to the destination, which shows how far off the
        /// policy is: nothing at all, or other ports.
        allowed: Ports,
    },
    /// A `deny` entry failed because a rule allows part of what it names. The first such rule in the order
    /// of the text is given; later ones may allow the same.
    Rule {
        /// The position of the rule among the `[[allow]]` tables, counted from 0.
        rule: usize,
        /// The line of that table in the policy text, counted from 1.
        line: usize,
        /// The ports of the entry that the rule allows.
        ports: Ports,
    },
    /// An `allow` entry failed because one end is an open invite: it reaches nothing and nothing reaches
    /// it until the invite has become a member.
    OpenInvite {
        /// The name of the invite.
        name: NodeName,
    },
    /// An `allow` entry from a spoke failed because it asks for a node's DNS port or one of its agents'
    /// ports, which the implicit rule of DESIGN.md section 8.1 closes to spokes before any `[[allow]]` rule
    /// is asked. No policy text can open them to a spoke.
    Implicit {
        /// The ports of the entry that the implicit rule closes.
        closed: Ports,
        /// Every port that the rule closes to spokes on a node, under the ports of this roster.
        reserved: Ports,
    },
}

/// One entry of a `[[test]]` case that does not hold under the policy.
///
/// `Display` writes one line for the terminal, such as
/// `test[0] line 15: phone-stock -> box2 tcp/22 must be allowed, but no rule allows tcp/22`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFailure {
    test: usize,
    line: usize,
    src: NodeName,
    dst: NodeName,
    ports: PortSpec,
    expected: Expectation,
    cause: Cause,
}

impl TestFailure {
    /// The position of the case among the `[[test]]` tables, counted from 0.
    #[inline]
    pub fn test(&self) -> usize {
        self.test
    }

    /// The line of the failing entry in the policy text, counted from 1.
    #[inline]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The source of the case.
    #[inline]
    pub fn src(&self) -> &NodeName {
        &self.src
    }

    /// The destination of the failing entry.
    #[inline]
    pub fn dst(&self) -> &NodeName {
        &self.dst
    }

    /// The ports of the failing entry.
    #[inline]
    pub fn ports(&self) -> PortSpec {
        self.ports
    }

    /// What the entry expected.
    #[inline]
    pub fn expected(&self) -> Expectation {
        self.expected
    }

    /// The rule, or the absence of one, that decided otherwise.
    #[inline]
    pub fn cause(&self) -> &Cause {
        &self.cause
    }
}

impl fmt::Display for TestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            test,
            line,
            src,
            dst,
            ports,
            expected,
            cause,
        } = self;
        let must = match expected {
            Expectation::Allow => "must be allowed",
            Expectation::Deny => "must be denied",
        };
        write!(f, "test[{test}] line {line}: {src} -> {dst} {ports} {must}, but ")?;
        match cause {
            Cause::NoRule { missing, allowed } if allowed.is_empty() => {
                write!(f, "no rule allows {missing}: {src} reaches nothing on {dst}")
            }
            Cause::NoRule { missing, allowed } => {
                write!(
                    f,
                    "no rule allows {missing}: {src} reaches {dst} on {allowed} only"
                )
            }
            Cause::Rule { rule, line, ports } => write!(f, "allow[{rule}] on line {line} allows {ports}"),
            Cause::OpenInvite { name } => write!(f, "{name} is an open invite and no node yet"),
            Cause::Implicit { closed, reserved } => {
                if *reserved == dns_ports() {
                    write!(
                        f,
                        "the implicit rule that closes {reserved} on every node to mesh peers before any \
                         allow rule closes {closed} on {dst} (DESIGN.md section 8.3)"
                    )
                } else {
                    write!(
                        f,
                        "the implicit rule that closes {reserved} of every node to spokes before any allow \
                         rule closes {closed} on {dst} (DESIGN.md section 8.1)"
                    )
                }
            }
        }
    }
}
