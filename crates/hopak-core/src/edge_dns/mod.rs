//! Sans-IO Edge DNS ad-blocking, tracker blocking, malware sinkholing, CNAME-cloaking defense, and DNS
//! rebinding guard (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §5).

mod inspect;
mod trie;

pub use inspect::{
    DnsQueryInfo, EdgeDnsError, ExpectedResponse, InspectContext, MAX_DNS_PACKET_LEN, MAX_INSPECTED_RRS,
    QCLASS_IN, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, QTYPE_HTTPS, QTYPE_SVCB, QTYPE_TXT, RCODE_NOERROR,
    RCODE_NXDOMAIN, RCODE_REFUSED, ResponseInspection, SinkholeMode, build_sinkhole_reply,
    inspect_upstream_response, is_truncated_response, packet_txid, parse_query,
};
pub use trie::{
    CategoryBits, DOH_CANARY_DOMAIN, DnsVerdict, DomainFilter, DomainFilterBuilder, MAX_BLOCKLIST_DOMAINS,
    MAX_DOMAIN_LEN,
};
