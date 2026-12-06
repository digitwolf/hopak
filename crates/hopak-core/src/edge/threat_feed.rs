//! Curated external Threat-IP CIDR preset catalog, bounded parser, coalescer, and mandatory
//! protected-prefix subtractor (`DESIGN.md` section 5.10, `designs/home-edge-shield.md`).
//!
//! This module is strictly sans-IO: zero sockets, zero files, zero clocks, zero randomness, and zero
//! panics on untrusted input. External feed text is parsed with strict prefix-length floors and entry
//! caps, coalesced into minimal disjoint CIDRs, and filtered through mandatory set subtraction against
//! all RFC 1918, CGNAT, loopback, link-local, ULA, unspecified, multicast, reserved, and caller-supplied
//! infrastructure prefixes (LAN, mesh, WAN connected, Coordinator, Relays, Exits, and upstream DNS).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{EXIT_BLOCKED_V4, EXIT_BLOCKED_V6, IpNet};

/// Hard ceiling on parsed or compiled threat-IP CIDR entries per set (`65,536`).
///
/// Chosen to match `MAX_EDGE_THREAT_SET_SIZE` so kernel `nftables` interval sets and daemon RAM remain
/// strictly bounded even if an upstream feed unexpectedly explodes in size.
pub const MAX_THREAT_CIDR_ENTRIES: usize = 65_536;

/// Minimum allowed IPv4 prefix length accepted from an external threat feed (`/8`).
///
/// Rejects overly broad prefixes (`0.0.0.0/0`, `1.0.0.0/1`, `/2`..`/7`) that could blackhole large
/// portions of the IPv4 internet due to upstream typos or feed poisoning.
pub const MIN_THREAT_PREFIX_V4: u8 = 8;

/// Minimum allowed IPv6 prefix length accepted from an external threat feed (`/19`).
///
/// Rejects overly broad prefixes (`::/0`, `2000::/3`, `/12` RIR allocations) so a single malformed or
/// poisoned IPv6 entry cannot disable IPv6 connectivity.
pub const MIN_THREAT_PREFIX_V6: u8 = 19;

/// Maximum local or downloaded threat-IP feed file size (`16 MiB`).
///
/// Chosen as a safe upper bound well above all curated threat lists (typically `< 1 MiB`) while
/// bounding memory usage during CLI downloads and `hopakd` reloads.
pub const MAX_THREAT_FEED_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum age (`7 days` in seconds) before a local threat-IP feed file is flagged as stale.
///
/// Curated threat lists rotate frequently (every few hours to days); a file older than 7 days indicates
/// the `hopak-edge-feeds.timer` updater is disabled or failing and should surface a warning.
pub const THREAT_FEED_STALE_SECS: u64 = 7 * 24 * 60 * 60;

/// False-positive risk tier for a curated Threat-IP preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThreatFeedTier {
    /// Default-safe, ultra-low false-positive lists (hijacked netblocks, active botnet C2).
    Tier1,
    /// Opt-in stricter lists with broader scanner/compromised-host coverage.
    Tier2,
}

impl ThreatFeedTier {
    /// Lowercase identifier (`"tier1"` or `"tier2"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1 => "tier1",
            Self::Tier2 => "tier2",
        }
    }
}

impl fmt::Display for ThreatFeedTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One curated external Threat-IP CIDR blocklist preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ThreatFeedPreset {
    /// Stable lowercase slug used in CLI commands, `edge.json`, and local filenames.
    pub id: &'static str,
    /// Human-readable preset title.
    pub name: &'static str,
    /// False-positive risk tier.
    pub tier: ThreatFeedTier,
    /// Exact curated HTTPS source URL (allowlisted by the CLI updater).
    pub url: &'static str,
    /// Exact hostname of [`Self::url`] enforced on initial fetch and redirect hops.
    pub host: &'static str,
    /// Local filename inside `/var/lib/hopak/feeds/`.
    pub filename: &'static str,
    /// Concise summary of what this feed blocks.
    pub description: &'static str,
}

/// Curated built-in Threat-IP CIDR preset catalog, ordered from Tier 1 (default-safe) to Tier 2 (opt-in).
pub const THREAT_FEED_PRESETS: [ThreatFeedPreset; 6] = [
    ThreatFeedPreset {
        id: "spamhaus-drop",
        name: "Spamhaus DROP IPv4",
        tier: ThreatFeedTier::Tier1,
        url: "https://www.spamhaus.org/drop/drop.txt",
        host: "www.spamhaus.org",
        filename: "spamhaus-drop.netset",
        description: "Hijacked IPv4 netblocks controlled by cybercrime operations (ultra-low FP)",
    },
    ThreatFeedPreset {
        id: "spamhaus-dropv6",
        name: "Spamhaus DROPv6",
        tier: ThreatFeedTier::Tier1,
        url: "https://www.spamhaus.org/drop/dropv6.txt",
        host: "www.spamhaus.org",
        filename: "spamhaus-dropv6.netset",
        description: "Hijacked IPv6 netblocks controlled by cybercrime operations (ultra-low FP)",
    },
    ThreatFeedPreset {
        id: "feodo-c2",
        name: "Abuse.ch Feodo Tracker Recommended C2",
        tier: ThreatFeedTier::Tier1,
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        host: "feodotracker.abuse.ch",
        filename: "feodo-c2.netset",
        description: "Active botnet Command-and-Control IPv4 endpoints (ultra-low FP)",
    },
    ThreatFeedPreset {
        id: "firehol-l1",
        name: "FireHOL Level 1",
        tier: ThreatFeedTier::Tier2,
        url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        host: "raw.githubusercontent.com",
        filename: "firehol-l1.netset",
        description: "Aggregated high-confidence attack and hijacked IPv4 netsets (opt-in stricter)",
    },
    ThreatFeedPreset {
        id: "et-compromised",
        name: "Emerging Threats Compromised IPs",
        tier: ThreatFeedTier::Tier2,
        url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        host: "rules.emergingthreats.net",
        filename: "et-compromised.netset",
        description: "Known compromised IPv4 hosts observed attacking networks (opt-in stricter)",
    },
    ThreatFeedPreset {
        id: "cins-army",
        name: "CINS Army Badguys",
        tier: ThreatFeedTier::Tier2,
        url: "https://cinsscore.com/list/ci-badguys.txt",
        host: "cinsscore.com",
        filename: "cins-army.netset",
        description: "Persistent automated scanner and attack source IPv4 addresses (opt-in stricter)",
    },
];

/// Looks up a curated preset by its exact lowercase slug (`id`).
pub fn find_preset(id: &str) -> Option<&'static ThreatFeedPreset> {
    THREAT_FEED_PRESETS.iter().find(|p| p.id == id)
}

/// Returns an iterator over all Tier-1 (default-safe) curated presets.
pub fn tier1_presets() -> impl Iterator<Item = &'static ThreatFeedPreset> {
    THREAT_FEED_PRESETS
        .iter()
        .filter(|p| p.tier == ThreatFeedTier::Tier1)
}

/// Result of parsing a raw Threat-IP text list (`Spamhaus`, `Feodo`, `FireHOL`, `ET`, `CINS`, etc.).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedThreatFeed {
    /// Accepted IPv4 CIDRs (`prefix_len` in `8..=32`, host bits cleared).
    pub v4: Vec<IpNet>,
    /// Accepted IPv6 CIDRs (`prefix_len` in `19..=128`, host bits cleared; IPv4-mapped promoted to `v4`).
    pub v6: Vec<IpNet>,
    /// Number of non-comment, non-empty lines rejected as invalid or overly broad.
    pub rejected_lines: usize,
    /// `true` if parsing stopped early after hitting [`MAX_THREAT_CIDR_ENTRIES`].
    pub truncated: bool,
}

impl ParsedThreatFeed {
    /// Total valid CIDR entries parsed across IPv4 and IPv6.
    #[inline]
    pub fn total_entries(&self) -> usize {
        self.v4.len().saturating_add(self.v6.len())
    }
}

/// Coalesced, sorted, disjoint IPv4 and IPv6 threat CIDRs with every protected prefix subtracted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledThreatCidrs {
    /// Minimal sorted disjoint IPv4 CIDRs safe to load into `@edge_threat_cidr_v4`.
    pub v4: Vec<IpNet>,
    /// Minimal sorted disjoint IPv6 CIDRs safe to load into `@edge_threat_cidr_v6`.
    pub v6: Vec<IpNet>,
}

/// Parses a Threat-IP text list supporting CIDRs (`198.51.100.0/24`, `2001:db8::/32`), single host IPs
/// (`/32`, `/128`), blank lines, and `#` / `;` full-line and inline comments (e.g., Spamhaus
/// `198.51.100.0/24 ; SBL123456`).
///
/// Rejects malformed lines, CIDRs with non-zero host bits, and overly broad prefixes
/// (`prefix_len < 8` IPv4 or `< 19` IPv6), and stops at [`MAX_THREAT_CIDR_ENTRIES`].
pub fn parse_threat_ip_list(text: &str) -> ParsedThreatFeed {
    let mut out = ParsedThreatFeed::default();
    for raw_line in text.lines() {
        let trimmed = strip_comment(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        if out.total_entries() >= MAX_THREAT_CIDR_ENTRIES {
            out.truncated = true;
            break;
        }
        match parse_single_entry(trimmed) {
            Some(net) => match net.addr() {
                IpAddr::V4(_) => out.v4.push(net),
                IpAddr::V6(_) => out.v6.push(net),
            },
            None => {
                out.rejected_lines = out.rejected_lines.saturating_add(1);
            }
        }
    }
    out
}

/// Coalesces overlapping/adjacent IPv4 and IPv6 threat CIDRs and subtracts ALL mandatory built-in
/// protected ranges (RFC 1918 `10/8`, `172.16/12`, `192.168/16`, CGNAT `100.64/10`, loopback `127/8` &
/// `::1/128`, link-local `169.254/16` & `fe80::/10`, ULA `fc00::/7`, unspecified, multicast, reserved,
/// NAT64, 6to4, IPv4-mapped) plus every caller-supplied `protected_v4` and `protected_v6` prefix
/// (`lan_cidr`, `lan_gw_ip`, `mesh4`, `mesh_ula`, `wan_connected`, Coordinator/Relay/Exit endpoints, and
/// `upstream_dns`).
///
/// Output lists are strictly sorted, disjoint, minimal, and bounded by [`MAX_THREAT_CIDR_ENTRIES`].
pub fn compile_threat_cidrs(
    raw_v4: &[IpNet],
    raw_v6: &[IpNet],
    protected_v4: &[IpNet],
    protected_v6: &[IpNet],
) -> CompiledThreatCidrs {
    let mut raw_iv_v4: Vec<(u32, u32)> = Vec::with_capacity(raw_v4.len());
    for net in raw_v4 {
        if let IpAddr::V4(addr) = net.addr()
            && net.prefix_len() >= MIN_THREAT_PREFIX_V4
            && let Some(iv) = v4_interval(addr, net.prefix_len())
        {
            raw_iv_v4.push(iv);
        }
    }

    let mut prot_iv_v4: Vec<(u32, u32)> = Vec::with_capacity(EXIT_BLOCKED_V4.len() + protected_v4.len());
    for (addr, len) in EXIT_BLOCKED_V4 {
        if let Some(iv) = v4_interval_allow_zero(addr, len) {
            prot_iv_v4.push(iv);
        }
    }
    for net in protected_v4 {
        if let IpAddr::V4(addr) = net.addr()
            && let Some(iv) = v4_interval_allow_zero(addr, net.prefix_len())
        {
            prot_iv_v4.push(iv);
        }
    }
    // Also subtract IPv4 counterparts of any IPv4-mapped IPv6 entries in `protected_v6`.
    for net in protected_v6 {
        if let IpAddr::V6(v6) = net.addr()
            && let Some((v4, v4_len)) = extract_ipv4_mapped_prefix(v6, net.prefix_len())
            && let Some(iv) = v4_interval_allow_zero(v4, v4_len)
        {
            prot_iv_v4.push(iv);
        }
    }

    let merged_raw_v4 = merge_u32_intervals(raw_iv_v4);
    let merged_prot_v4 = merge_u32_intervals(prot_iv_v4);
    let surviving_v4 = subtract_u32_intervals(&merged_raw_v4, &merged_prot_v4);
    let v4 = decompose_u32_intervals(&surviving_v4, MAX_THREAT_CIDR_ENTRIES);

    let mut raw_iv_v6: Vec<(u128, u128)> = Vec::with_capacity(raw_v6.len());
    for net in raw_v6 {
        if let IpAddr::V6(addr) = net.addr()
            && net.prefix_len() >= MIN_THREAT_PREFIX_V6
            && let Some(iv) = v6_interval(addr, net.prefix_len())
        {
            raw_iv_v6.push(iv);
        }
    }

    let mut prot_iv_v6: Vec<(u128, u128)> = Vec::with_capacity(EXIT_BLOCKED_V6.len() + protected_v6.len());
    for (addr, len) in EXIT_BLOCKED_V6 {
        if let Some(iv) = v6_interval_allow_zero(addr, len) {
            prot_iv_v6.push(iv);
        }
    }
    for net in protected_v6 {
        if let IpAddr::V6(addr) = net.addr()
            && let Some(iv) = v6_interval_allow_zero(addr, net.prefix_len())
        {
            prot_iv_v6.push(iv);
        }
    }

    let merged_raw_v6 = merge_u128_intervals(raw_iv_v6);
    let merged_prot_v6 = merge_u128_intervals(prot_iv_v6);
    let surviving_v6 = subtract_u128_intervals(&merged_raw_v6, &merged_prot_v6);
    let v6 = decompose_u128_intervals(&surviving_v6, MAX_THREAT_CIDR_ENTRIES);

    CompiledThreatCidrs { v4, v6 }
}

fn strip_comment(line: &str) -> &str {
    match line.find(['#', ';']) {
        Some(idx) => line.get(..idx).unwrap_or(""),
        None => line,
    }
    .trim()
}

fn parse_single_entry(token: &str) -> Option<IpNet> {
    if token.chars().any(char::is_whitespace) {
        return None;
    }
    if let Some((addr_str, len_str)) = token.split_once('/') {
        let addr: IpAddr = addr_str.parse().ok()?;
        let prefix_len: u8 = len_str.parse().ok()?;
        match addr {
            IpAddr::V4(v4) => {
                if !(MIN_THREAT_PREFIX_V4..=32).contains(&prefix_len) {
                    return None;
                }
                IpNet::new(IpAddr::V4(v4), prefix_len).ok()
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return None;
                }
                // Canonicalize IPv4-mapped IPv6 prefixes (`::ffff:0:0/96`..`/128`) into IPv4.
                if let Some((v4, v4_len)) = extract_ipv4_mapped_prefix(v6, prefix_len) {
                    if v4_len < MIN_THREAT_PREFIX_V4 {
                        return None;
                    }
                    return IpNet::new(IpAddr::V4(v4), v4_len).ok();
                }
                if prefix_len < MIN_THREAT_PREFIX_V6 {
                    return None;
                }
                IpNet::new(IpAddr::V6(v6), prefix_len).ok()
            }
        }
    } else {
        let addr: IpAddr = token.parse().ok()?;
        match addr {
            IpAddr::V4(v4) => Some(IpNet::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Some(IpNet::from(v4)),
                None => Some(IpNet::from(v6)),
            },
        }
    }
}

/// If `v6/prefix_len` lies inside `::ffff:0:0/96` with `prefix_len >= 96`, returns its canonical IPv4
/// network address and IPv4 prefix length (`prefix_len - 96`).
fn extract_ipv4_mapped_prefix(v6: Ipv6Addr, prefix_len: u8) -> Option<(Ipv4Addr, u8)> {
    if !(96..=128).contains(&prefix_len) {
        return None;
    }
    let v4 = v6.to_ipv4_mapped()?;
    Some((v4, prefix_len - 96))
}

fn v4_interval(addr: Ipv4Addr, prefix_len: u8) -> Option<(u32, u32)> {
    if prefix_len == 0 || prefix_len > 32 {
        return None;
    }
    v4_interval_allow_zero(addr, prefix_len)
}

fn v4_interval_allow_zero(addr: Ipv4Addr, prefix_len: u8) -> Option<(u32, u32)> {
    if prefix_len > 32 {
        return None;
    }
    if prefix_len == 0 {
        return Some((0, u32::MAX));
    }
    let shift = 32_u32.saturating_sub(u32::from(prefix_len));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    let start = u32::from(addr) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn v6_interval(addr: Ipv6Addr, prefix_len: u8) -> Option<(u128, u128)> {
    if prefix_len == 0 || prefix_len > 128 {
        return None;
    }
    v6_interval_allow_zero(addr, prefix_len)
}

fn v6_interval_allow_zero(addr: Ipv6Addr, prefix_len: u8) -> Option<(u128, u128)> {
    if prefix_len > 128 {
        return None;
    }
    if prefix_len == 0 {
        return Some((0, u128::MAX));
    }
    let shift = 128_u32.saturating_sub(u32::from(prefix_len));
    let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
    let start = u128::from(addr) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn merge_u32_intervals(mut intervals: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = merged.last_mut()
            && u64::from(start) <= u64::from(*last_end).saturating_add(1)
        {
            if end > *last_end {
                *last_end = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn subtract_u32_intervals(raw: &[(u32, u32)], prot: &[(u32, u32)]) -> Vec<(u32, u32)> {
    if raw.is_empty() {
        return Vec::new();
    }
    if prot.is_empty() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut j = 0_usize;
    for &(start, end) in raw {
        let mut cur = start;
        let mut consumed = false;
        while let Some(&(p_start, p_end)) = prot.get(j) {
            if p_end < cur {
                j += 1;
                continue;
            }
            if p_start > end {
                break;
            }
            if p_start > cur {
                out.push((cur, p_start - 1));
            }
            if p_end >= end {
                consumed = true;
                break;
            }
            cur = p_end + 1;
            j += 1;
        }
        if !consumed && cur <= end {
            out.push((cur, end));
        }
    }
    out
}

fn decompose_u32_intervals(intervals: &[(u32, u32)], cap: usize) -> Vec<IpNet> {
    let mut cidrs = Vec::with_capacity(intervals.len().min(cap));
    for &(start, end) in intervals {
        let mut cur = u64::from(start);
        let limit = u64::from(end);
        while cur <= limit {
            if cidrs.len() >= cap {
                return cidrs;
            }
            let max_align = if cur == 0 {
                31
            } else {
                cur.trailing_zeros().min(31)
            };
            let remaining = limit - cur + 1;
            let max_size = 63_u32.saturating_sub(remaining.leading_zeros());
            let host_bits = max_align.min(max_size).min(31);
            let prefix_len = u8::try_from(32_u32.saturating_sub(host_bits)).unwrap_or(32);
            let network = Ipv4Addr::from(u32::try_from(cur).unwrap_or(u32::MAX));
            if let Ok(net) = IpNet::new(IpAddr::V4(network), prefix_len) {
                cidrs.push(net);
            }
            cur = cur.saturating_add(1_u64 << host_bits);
        }
    }
    cidrs
}

fn merge_u128_intervals(mut intervals: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = merged.last_mut()
            && start <= last_end.saturating_add(1)
        {
            if end > *last_end {
                *last_end = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn subtract_u128_intervals(raw: &[(u128, u128)], prot: &[(u128, u128)]) -> Vec<(u128, u128)> {
    if raw.is_empty() {
        return Vec::new();
    }
    if prot.is_empty() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut j = 0_usize;
    for &(start, end) in raw {
        let mut cur = start;
        let mut consumed = false;
        while let Some(&(p_start, p_end)) = prot.get(j) {
            if p_end < cur {
                j += 1;
                continue;
            }
            if p_start > end {
                break;
            }
            if p_start > cur {
                out.push((cur, p_start - 1));
            }
            if p_end >= end {
                consumed = true;
                break;
            }
            cur = p_end + 1;
            j += 1;
        }
        if !consumed && cur <= end {
            out.push((cur, end));
        }
    }
    out
}

fn decompose_u128_intervals(intervals: &[(u128, u128)], cap: usize) -> Vec<IpNet> {
    let mut cidrs = Vec::with_capacity(intervals.len().min(cap));
    for &(start, end) in intervals {
        let mut cur = start;
        loop {
            if cidrs.len() >= cap {
                return cidrs;
            }
            let max_align = if cur == 0 {
                127
            } else {
                cur.trailing_zeros().min(127)
            };
            let span = end.saturating_sub(cur);
            let max_size = if span == u128::MAX {
                127
            } else {
                let remaining = span.saturating_add(1);
                127_u32.saturating_sub(remaining.leading_zeros())
            };
            let host_bits = max_align.min(max_size).min(127);
            let prefix_len = u8::try_from(128_u32.saturating_sub(host_bits)).unwrap_or(128);
            if let Ok(net) = IpNet::new(IpAddr::V6(Ipv6Addr::from(cur)), prefix_len) {
                cidrs.push(net);
            }
            let step = 1_u128 << host_bits;
            match cur.checked_add(step) {
                Some(next) if next <= end => cur = next,
                _ => break,
            }
        }
    }
    cidrs
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn catalog_presets_have_unique_ids_https_urls_and_matching_hosts() {
        let mut ids = BTreeSet::new();
        let mut filenames = BTreeSet::new();
        for p in THREAT_FEED_PRESETS {
            assert!(ids.insert(p.id), "duplicate preset id: {}", p.id);
            assert!(filenames.insert(p.filename), "duplicate filename: {}", p.filename);
            let expected_prefix = format!("https://{}/", p.host);
            assert!(
                p.url.starts_with(&expected_prefix),
                "preset {} url {} does not match host {}",
                p.id,
                p.url,
                p.host
            );
            assert_eq!(find_preset(p.id), Some(&p));
        }
        let tier1_ids: Vec<&str> = tier1_presets().map(|p| p.id).collect();
        assert_eq!(tier1_ids, vec!["spamhaus-drop", "spamhaus-dropv6", "feodo-c2"]);
    }

    #[test]
    fn parses_spamhaus_feodo_and_firehol_formats_cleanly() {
        let spamhaus_drop = "\
; Spamhaus DROP List 2026/12/06 - (c) 2026 The Spamhaus Project
; https://www.spamhaus.org/drop/drop.txt
; Last-Modified: Sun, 06 Dec 2026 00:00:00 GMT

198.51.100.0/24 ; SBL123456
203.0.113.0/25 ; SBL654321
2001:db8:abcd::/48 ; SBL999000
";
        let p = parse_threat_ip_list(spamhaus_drop);
        assert_eq!(p.rejected_lines, 0);
        assert!(!p.truncated);
        assert_eq!(
            p.v4,
            vec![
                IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap(),
                IpNet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 25).unwrap(),
            ]
        );
        assert_eq!(
            p.v6,
            vec![IpNet::new(IpAddr::V6("2001:db8:abcd::".parse().unwrap()), 48).unwrap()]
        );

        let feodo_and_firehol = "\
# Abuse.ch Feodo Tracker Recommended IP Blocklist
# Last updated: 2026-12-06
198.51.100.44
198.51.100.45/32 # inline hash comment
2001:db8::99
2001:db8::100/128
::ffff:198.51.100.77
not-an-ip
198.51.100.5/24
198.51.100.1 trailing-garbage
";
        let p2 = parse_threat_ip_list(feodo_and_firehol);
        assert_eq!(p2.rejected_lines, 3);
        assert_eq!(
            p2.v4,
            vec![
                IpNet::from(Ipv4Addr::new(198, 51, 100, 44)),
                IpNet::from(Ipv4Addr::new(198, 51, 100, 45)),
                IpNet::from(Ipv4Addr::new(198, 51, 100, 77)),
            ]
        );
        assert_eq!(
            p2.v6,
            vec![
                IpNet::from("2001:db8::99".parse::<Ipv6Addr>().unwrap()),
                IpNet::from("2001:db8::100".parse::<Ipv6Addr>().unwrap()),
            ]
        );
    }

    #[test]
    fn rejects_broad_prefixes_v4_and_v6() {
        let hostile = "\
0.0.0.0/0
0.0.0.0/1
1.0.0.0/1
128.0.0.0/1
192.0.0.0/7
::/0
::/1
2000::/3
2001::/18
198.51.100.0/24
2001:db8::/32
";
        let parsed = parse_threat_ip_list(hostile);
        assert_eq!(parsed.rejected_lines, 9, "{parsed:?}");
        assert_eq!(
            parsed.v4,
            vec![IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap()]
        );
        assert_eq!(
            parsed.v6,
            vec![IpNet::new(IpAddr::V6("2001:db8::".parse().unwrap()), 32).unwrap()]
        );

        // Defense-in-depth: even bypassing the parser, compile_threat_cidrs ignores broad prefixes.
        let compiled = compile_threat_cidrs(
            &[
                IpNet::DEFAULT_V4,
                IpNet::new(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1).unwrap(),
            ],
            &[
                IpNet::DEFAULT_V6,
                IpNet::new(IpAddr::V6("2000::".parse().unwrap()), 3).unwrap(),
            ],
            &[],
            &[],
        );
        assert!(compiled.v4.is_empty(), "{compiled:?}");
        assert!(compiled.v6.is_empty(), "{compiled:?}");
    }

    #[test]
    fn hard_cap_stops_parsing_at_max_threat_cidr_entries() {
        let mut text = String::new();
        for i in 0..(MAX_THREAT_CIDR_ENTRIES + 50) {
            let b1 = (i >> 16) & 0xFF;
            let b2 = (i >> 8) & 0xFF;
            let b3 = i & 0xFF;
            std::fmt::Write::write_fmt(&mut text, format_args!("198.{b1}.{b2}.{b3}\n")).unwrap();
        }
        let parsed = parse_threat_ip_list(&text);
        assert!(parsed.truncated);
        assert_eq!(parsed.total_entries(), MAX_THREAT_CIDR_ENTRIES);
    }

    #[test]
    fn poisoned_feed_never_blocks_rfc1918_lan_mesh_ula_coordinator_or_dns() {
        let poisoned = "\
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
198.51.100.0/24
1.1.1.0/24
203.0.113.0/24
fc00::/7
fd5e:1c2b:3a49::/48
fe80::/10
::1/128
2001:db8:1::/48
";
        let parsed = parse_threat_ip_list(poisoned);
        let protected_v4 = vec![
            IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 24).unwrap(),
            IpNet::from(Ipv4Addr::new(192, 168, 50, 1)),
            IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            IpNet::from(Ipv4Addr::new(1, 1, 1, 1)),
            IpNet::from(Ipv4Addr::new(203, 0, 113, 10)), // Coordinator IP
            IpNet::from(Ipv4Addr::new(198, 51, 100, 53)), // Upstream DNS
        ];
        let protected_v6 = vec![
            IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
            IpNet::from("2001:db8:1::10".parse::<Ipv6Addr>().unwrap()), // Coordinator IPv6
        ];
        let compiled = compile_threat_cidrs(&parsed.v4, &parsed.v6, &protected_v4, &protected_v6);

        let must_never_block_v4 = [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 50, 1),
            Ipv4Addr::new(100, 80, 7, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        for ip in must_never_block_v4 {
            assert!(
                !compiled.v4.iter().any(|n| n.contains(IpAddr::V4(ip))),
                "protected IPv4 {ip} leaked into compiled set: {:?}",
                compiled.v4
            );
        }
        // Adjacent non-protected IPs in the same /24 remain blocked!
        assert!(
            compiled
                .v4
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 52))))
        );
        assert!(
            compiled
                .v4
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 54))))
        );
        assert!(
            compiled
                .v4
                .iter()
                .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))))
        );

        let must_never_block_v6: [Ipv6Addr; 4] = [
            Ipv6Addr::LOCALHOST,
            "fd5e:1c2b:3a49::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "2001:db8:1::10".parse().unwrap(),
        ];
        for ip in must_never_block_v6 {
            assert!(
                !compiled.v6.iter().any(|n| n.contains(IpAddr::V6(ip))),
                "protected IPv6 {ip} leaked into compiled set: {:?}",
                compiled.v6
            );
        }
        assert!(
            compiled
                .v6
                .iter()
                .any(|n| n.contains(IpAddr::V6("2001:db8:1::11".parse().unwrap())))
        );
    }

    fn arb_v4_net(min_len: u8) -> impl Strategy<Value = IpNet> {
        (any::<u32>(), min_len..=32_u8).prop_map(|(raw, len)| {
            let (start, _) = v4_interval_allow_zero(Ipv4Addr::from(raw), len).unwrap();
            IpNet::new(IpAddr::V4(Ipv4Addr::from(start)), len).unwrap()
        })
    }

    fn arb_v6_net(min_len: u8) -> impl Strategy<Value = IpNet> {
        (any::<u128>(), min_len..=128_u8).prop_map(|(raw, len)| {
            let (start, _) = v6_interval_allow_zero(Ipv6Addr::from(raw), len).unwrap();
            IpNet::new(IpAddr::V6(Ipv6Addr::from(start)), len).unwrap()
        })
    }

    proptest! {
        #![proptest_config(proptest::test_runner::Config {
            failure_persistence: None,
            ..proptest::test_runner::Config::default()
        })]

        #[test]
        fn compiled_v4_exact_set_difference_and_never_contains_protected(
            raw in prop::collection::vec(arb_v4_net(8), 0..20),
            protected in prop::collection::vec(arb_v4_net(8), 0..10),
            probes in prop::collection::vec(any::<u32>(), 1..32),
        ) {
            let compiled = compile_threat_cidrs(&raw, &[], &protected, &[]);

            // Output must be strictly sorted and disjoint.
            for win in compiled.v4.windows(2) {
                let (s0, e0) = match win[0].addr() {
                    IpAddr::V4(a) => v4_interval(a, win[0].prefix_len()).unwrap(),
                    IpAddr::V6(_) => unreachable!(),
                };
                let (s1, _e1) = match win[1].addr() {
                    IpAddr::V4(a) => v4_interval(a, win[1].prefix_len()).unwrap(),
                    IpAddr::V6(_) => unreachable!(),
                };
                prop_assert!(s0 <= e0);
                prop_assert!(e0 < s1, "non-disjoint or unsorted: {:?} vs {:?}", win[0], win[1]);
            }

            // No protected prefix or built-in blocked range may ever overlap output.
            for p in &protected {
                for out in &compiled.v4 {
                    prop_assert!(!out.overlaps(*p), "output {out} overlaps protected {p}");
                }
            }
            for (addr, len) in EXIT_BLOCKED_V4 {
                let blocked = IpNet::new(IpAddr::V4(addr), len).unwrap();
                for out in &compiled.v4 {
                    prop_assert!(!out.overlaps(blocked), "output {out} overlaps built-in {blocked}");
                }
            }

            // Exact membership equivalence on random probe IPs plus boundary IPs from raw/protected.
            let mut all_probes: Vec<Ipv4Addr> = probes.into_iter().map(Ipv4Addr::from).collect();
            for n in raw.iter().chain(protected.iter()) {
                if let IpAddr::V4(a) = n.addr() {
                    all_probes.push(a);
                }
            }
            for ip in all_probes {
                let ip_addr = IpAddr::V4(ip);
                let in_raw = raw.iter().any(|n| n.contains(ip_addr));
                let in_prot = protected.iter().any(|n| n.contains(ip_addr))
                    || !crate::exit_forwards_to(ip);
                let expected = in_raw && !in_prot;
                let actual = compiled.v4.iter().any(|n| n.contains(ip_addr));
                prop_assert_eq!(actual, expected, "mismatch for IPv4 {}", ip);
            }
        }

        #[test]
        fn compiled_v6_exact_set_difference_and_never_contains_protected(
            raw in prop::collection::vec(arb_v6_net(19), 0..16),
            protected in prop::collection::vec(arb_v6_net(19), 0..8),
            probes in prop::collection::vec(any::<u128>(), 1..24),
        ) {
            let compiled = compile_threat_cidrs(&[], &raw, &[], &protected);

            // Output must be strictly sorted and disjoint.
            for win in compiled.v6.windows(2) {
                let (s0, e0) = match win[0].addr() {
                    IpAddr::V6(a) => v6_interval(a, win[0].prefix_len()).unwrap(),
                    IpAddr::V4(_) => unreachable!(),
                };
                let (s1, _e1) = match win[1].addr() {
                    IpAddr::V6(a) => v6_interval(a, win[1].prefix_len()).unwrap(),
                    IpAddr::V4(_) => unreachable!(),
                };
                prop_assert!(s0 <= e0);
                prop_assert!(e0 < s1, "non-disjoint or unsorted: {:?} vs {:?}", win[0], win[1]);
            }

            // No protected prefix or built-in blocked range may ever overlap output.
            for p in &protected {
                for out in &compiled.v6 {
                    prop_assert!(!out.overlaps(*p), "output {out} overlaps protected {p}");
                }
            }
            for (addr, len) in EXIT_BLOCKED_V6 {
                let blocked = IpNet::new(IpAddr::V6(addr), len).unwrap();
                for out in &compiled.v6 {
                    prop_assert!(!out.overlaps(blocked), "output {out} overlaps built-in {blocked}");
                }
            }

            let mut all_probes: Vec<Ipv6Addr> = probes.into_iter().map(Ipv6Addr::from).collect();
            for n in raw.iter().chain(protected.iter()) {
                if let IpAddr::V6(a) = n.addr() {
                    all_probes.push(a);
                }
            }
            for ip in all_probes {
                let ip_addr = IpAddr::V6(ip);
                let in_raw = raw.iter().any(|n| n.contains(ip_addr));
                let in_prot = protected.iter().any(|n| n.contains(ip_addr))
                    || !crate::exit_forwards_to_v6(ip);
                let expected = in_raw && !in_prot;
                let actual = compiled.v6.iter().any(|n| n.contains(ip_addr));
                prop_assert_eq!(actual, expected, "mismatch for IPv6 {}", ip);
            }
        }
    }
}
