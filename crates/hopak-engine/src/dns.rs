//! In-tunnel Mesh DNS responder wrapping `hopak_core::dns::Zone` (DESIGN.md sections 7.4 and 11.2).
//!
//! On iOS the network extension configures `NEDNSSettings` with `matchDomains = ["<dns_suffix>"]` and the
//! mesh DNS sentinel (`ula:ffff::53`) as the DNS server. Outbound UDP packets destined for port 53 on the
//! sentinel (or this node's own app addresses) are intercepted before encryption, answered from the
//! verified roster's [`Zone`], and returned as complete IPv4/IPv6 + UDP packets to inject back into utun.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopak_core::dns::{self, Answer, MAX_MESSAGE_LEN, Zone};
use hopak_proto::{AddressPlan, NodeId};
use hopak_trust::TrustState;

use crate::packet::{L4Info, build_udp_ip_packet, parse_ip_packet};

/// Counters maintained by [`MeshDns`] for bounded status snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsStats {
    /// Total queries processed by the responder.
    pub queries: u64,
    /// Queries answered with an `A`, `AAAA`, or `PTR` record.
    pub records: u64,
    /// Queries answered with `NOERROR` and no record.
    pub nodata: u64,
    /// Queries answered with `NXDOMAIN`.
    pub nxdomain: u64,
    /// Queries answered with `REFUSED`.
    pub refused: u64,
    /// Malformed, unsupported, or bad-EDNS queries.
    pub malformed: u64,
}

/// In-tunnel Mesh DNS responder.
#[derive(Debug, Clone)]
pub struct MeshDns {
    zone: Option<Zone>,
    sentinel: Option<Ipv6Addr>,
    own_v4: Option<Ipv4Addr>,
    own_v6: Option<Ipv6Addr>,
    stats: DnsStats,
}

impl Default for MeshDns {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshDns {
    /// Creates an empty DNS responder with no zone loaded yet.
    pub fn new() -> Self {
        Self {
            zone: None,
            sentinel: None,
            own_v4: None,
            own_v6: None,
            stats: DnsStats::default(),
        }
    }

    /// Rebuilds the zone and responder addresses from `state` and `me`.
    pub fn refresh(&mut self, state: &TrustState, me: NodeId) {
        self.zone = Zone::from_state(state);
        if let Some(roster) = state.roster() {
            let plan: AddressPlan = roster.object().address_plan();
            self.sentinel = Some(plan.ula().dns_sentinel());
            if let Ok((v4, v6)) = plan.app(me) {
                self.own_v4 = Some(v4);
                self.own_v6 = Some(v6);
            }
        } else {
            self.clear();
        }
    }

    /// Clears the loaded zone and responder addresses (used on stop or revocation).
    pub fn clear(&mut self) {
        self.zone = None;
        self.sentinel = None;
        self.own_v4 = None;
        self.own_v6 = None;
    }

    /// Returns the DNS sentinel IPv6 address (`ula:ffff::53`) if a roster is loaded.
    pub const fn sentinel(&self) -> Option<Ipv6Addr> {
        self.sentinel
    }

    /// Returns the number of node names currently loaded in the zone.
    pub fn zone_name_count(&self) -> usize {
        self.zone.as_ref().map(Zone::len).unwrap_or(0)
    }

    /// Returns a copy of the responder counters.
    pub const fn stats(&self) -> DnsStats {
        self.stats
    }

    /// Returns a reference to the underlying [`Zone`], if loaded.
    pub const fn zone(&self) -> Option<&Zone> {
        self.zone.as_ref()
    }

    /// Answers a raw DNS wire datagram directly using the loaded [`Zone`].
    ///
    /// Returns `None` if no zone is loaded or if `hopak_core::dns::Zone::respond` silently drops the
    /// datagram (too short, too long, or response bit set).
    pub fn respond_raw(&mut self, query: &[u8]) -> Option<(Vec<u8>, Answer)> {
        let zone = self.zone.as_ref()?;
        let mut reply = Vec::with_capacity(MAX_MESSAGE_LEN);
        if let Ok(answer) = zone.respond(query, &mut reply) {
            self.record_answer(answer);
            Some((reply, answer))
        } else {
            self.stats.queries = self.stats.queries.saturating_add(1);
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            None
        }
    }

    /// Intercepts an outbound IPv4 or IPv6 UDP packet targeting port 53 on the mesh DNS sentinel (or this
    /// node's own app addresses) and returns a complete IP+UDP reply packet ready for utun injection.
    ///
    /// Returns `None` if the packet is not a local Mesh DNS query or if no zone is loaded.
    pub fn handle_outbound_packet(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let parsed = parse_ip_packet(packet)?;
        let L4Info::Udp {
            src_port,
            dst_port,
            payload,
        } = parsed.l4
        else {
            return None;
        };
        if dst_port != dns::PORT || !self.is_dns_target(parsed.dst) {
            return None;
        }
        let (dns_reply, _) = self.respond_raw(payload)?;
        build_udp_ip_packet(parsed.dst, dst_port, parsed.src, src_port, &dns_reply)
    }

    fn is_dns_target(&self, dst: IpAddr) -> bool {
        match dst {
            IpAddr::V6(v6) => self.sentinel == Some(v6) || self.own_v6 == Some(v6),
            IpAddr::V4(v4) => self.own_v4 == Some(v4),
        }
    }

    fn record_answer(&mut self, answer: Answer) {
        self.stats.queries = self.stats.queries.saturating_add(1);
        match answer {
            Answer::Record => self.stats.records = self.stats.records.saturating_add(1),
            Answer::NoData => self.stats.nodata = self.stats.nodata.saturating_add(1),
            Answer::NxDomain => self.stats.nxdomain = self.stats.nxdomain.saturating_add(1),
            Answer::Refused => self.stats.refused = self.stats.refused.saturating_add(1),
            Answer::NotImplemented | Answer::BadVersion | Answer::Malformed(_) => {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
            }
        }
    }
}
