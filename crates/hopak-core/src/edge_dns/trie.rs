//! Packed reverse-label suffix-arena [`DomainFilter`] for network-wide DNS ad-blocking, tracker
//! blocking, `IoT` telemetry blocking, and malware/phishing/C2 sinkholing
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §5).
//!
//! Domains are normalized to lowercase ASCII, reversed by label (`ads.tracker.example` ->
//! `example\0tracker\0ads`), sorted lexicographically, and packed into a contiguous byte arena with a
//! parallel `(offset, len, CategoryBits)` index. Lookups walk parent suffixes from TLD downward with zero
//! heap allocations in `O(labels * log N)`.

use std::cmp::Ordering;
use std::fmt;

/// Hard compile-time ceiling on total domains stored in one [`DomainFilter`] (`~12 MiB` worst case).
pub const MAX_BLOCKLIST_DOMAINS: usize = 500_000;

/// Maximum DNS domain length accepted by the filter (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Firefox / browser RFC-standard `DoH` canary domain (`NXDOMAIN` tells browsers to honor local Edge DNS).
pub const DOH_CANARY_DOMAIN: &str = "use-application-dns.net";

/// Category bitmask tagging each domain rule in [`DomainFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CategoryBits(u16);

impl CategoryBits {
    /// No category set.
    pub const NONE: Self = Self(0);
    /// Explicit operator allowlist (highest precedence — always overrides all block categories).
    pub const ALLOWLIST: Self = Self(1 << 0);
    /// Known malware distribution domain.
    pub const MALWARE: Self = Self(1 << 1);
    /// Known phishing / credential-harvesting domain.
    pub const PHISHING: Self = Self(1 << 2);
    /// Known Command-and-Control (C2) callback domain.
    pub const C2: Self = Self(1 << 3);
    /// Known cryptojacking / miner pool domain.
    pub const CRYPTOMINER: Self = Self(1 << 4);
    /// Advertising network domain.
    pub const ADS: Self = Self(1 << 5);
    /// Cross-site web/app analytics and tracker domain.
    pub const TRACKERS: Self = Self(1 << 6);
    /// Smart TV, `IoT`, and OS background telemetry domain.
    pub const TELEMETRY: Self = Self(1 << 7);
    /// Social media tracking pixels and widgets.
    pub const SOCIAL: Self = Self(1 << 8);
    /// Opt-in adult content category.
    pub const ADULT: Self = Self(1 << 9);

    /// Union of all high-priority security categories (never paused by `hopak edge dns pause`).
    pub const SECURITY_MASK: Self =
        Self(Self::MALWARE.0 | Self::PHISHING.0 | Self::C2.0 | Self::CRYPTOMINER.0);

    /// Union of all ad/tracker/telemetry privacy categories (temporarily pauseable for household UX).
    pub const PRIVACY_MASK: Self = Self(Self::ADS.0 | Self::TRACKERS.0 | Self::TELEMETRY.0 | Self::SOCIAL.0);

    /// Raw bit representation.
    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Reconstructs category bits from raw integer representation.
    #[inline]
    pub const fn from_bits_truncate(bits: u16) -> Self {
        Self(bits & 0x03FF)
    }

    /// Combines two bitsets.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Intersection of two bitsets.
    #[inline]
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether any bit in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Whether no bit is set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Short canonical label for the highest-priority category set in `self`.
    pub const fn primary_label(self) -> &'static str {
        if self.intersects(Self::ALLOWLIST) {
            "allowlist"
        } else if self.intersects(Self::C2) {
            "c2"
        } else if self.intersects(Self::MALWARE) {
            "malware"
        } else if self.intersects(Self::PHISHING) {
            "phishing"
        } else if self.intersects(Self::CRYPTOMINER) {
            "cryptominer"
        } else if self.intersects(Self::ADS) {
            "ads"
        } else if self.intersects(Self::TRACKERS) {
            "trackers"
        } else if self.intersects(Self::TELEMETRY) {
            "telemetry"
        } else if self.intersects(Self::SOCIAL) {
            "social"
        } else if self.intersects(Self::ADULT) {
            "adult"
        } else {
            "none"
        }
    }
}

impl fmt::Display for CategoryBits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.primary_label())
    }
}

/// Evaluation verdict returned by [`DomainFilter::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsVerdict {
    /// Domain is permitted to resolve normally.
    Allow,
    /// Domain matched a privacy/ad/tracker/telemetry category (sinkholed; counted in ad stats only).
    BlockAd {
        /// Matched category bits.
        category: CategoryBits,
    },
    /// Domain matched a high-priority security category (`malware`, `phishing`, `c2`, `cryptominer`).
    BlockThreat {
        /// Matched security category bits.
        category: CategoryBits,
    },
    /// Domain is the browser `DoH` canary (`use-application-dns.net`) and must answer `NXDOMAIN`.
    BlockDohCanary,
}

#[derive(Debug, Clone, Copy)]
struct EntryMeta {
    offset: u32,
    len: u16,
    cats: CategoryBits,
}

/// Mutable builder for compiling a packed immutable [`DomainFilter`].
#[derive(Debug, Default)]
pub struct DomainFilterBuilder {
    raw: Vec<(Vec<u8>, CategoryBits)>,
    truncated: usize,
}

impl DomainFilterBuilder {
    /// Creates an empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts one domain rule (exact domain + all subdomains) under `cats`.
    ///
    /// Invalid or overly long domains are ignored; entries past [`MAX_BLOCKLIST_DOMAINS`] are counted in
    /// [`Self::truncated_count`].
    pub fn insert(&mut self, domain: &str, cats: CategoryBits) -> bool {
        if cats.is_empty() {
            return false;
        }
        let Some(rev) = normalize_reversed(domain) else {
            return false;
        };
        if self.raw.len() >= MAX_BLOCKLIST_DOMAINS {
            self.truncated = self.truncated.saturating_add(1);
            return false;
        }
        self.raw.push((rev, cats));
        true
    }

    /// Parses standard hosts-file (`0.0.0.0 ads.example.com`) or plain domain-per-line blocklist text,
    /// skipping comments (`#`), blank lines, `localhost`, and invalid entries.
    pub fn parse_list(&mut self, text: &str, cats: CategoryBits) -> usize {
        let mut added: usize = 0;
        for line in text.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            let candidate = match first {
                "0.0.0.0" | "127.0.0.1" | "::" | "::1" => {
                    let Some(host) = parts.next() else {
                        continue;
                    };
                    host
                }
                _ => first,
            };
            if matches!(
                candidate,
                "localhost" | "localhost.localdomain" | "broadcasthost" | "ip6-localhost" | "ip6-loopback"
            ) {
                continue;
            }
            if self.insert(candidate, cats) {
                added = added.saturating_add(1);
            }
        }
        added
    }

    /// Number of entries dropped because [`MAX_BLOCKLIST_DOMAINS`] was reached.
    #[inline]
    pub const fn truncated_count(&self) -> usize {
        self.truncated
    }

    /// Compiles all inserted rules into a compact, sorted, zero-allocation [`DomainFilter`].
    pub fn build(mut self) -> DomainFilter {
        self.raw.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut arena = Vec::with_capacity(self.raw.len().saturating_mul(20));
        let mut index: Vec<EntryMeta> = Vec::with_capacity(self.raw.len());
        for (rev, cats) in self.raw {
            if let Some(last) = index.last_mut() {
                let start = usize::try_from(last.offset).unwrap_or(0);
                let end = start.saturating_add(usize::from(last.len));
                if arena.get(start..end) == Some(rev.as_slice()) {
                    last.cats = last.cats.union(cats);
                    continue;
                }
            }
            let Ok(offset) = u32::try_from(arena.len()) else {
                break;
            };
            let Ok(len) = u16::try_from(rev.len()) else {
                continue;
            };
            arena.extend_from_slice(&rev);
            index.push(EntryMeta { offset, len, cats });
        }
        DomainFilter { arena, index }
    }
}

/// Immutable, compact, zero-allocation suffix matcher for Edge DNS ad-blocking and malware sinkholing.
#[derive(Debug, Default)]
pub struct DomainFilter {
    arena: Vec<u8>,
    index: Vec<EntryMeta>,
}

impl DomainFilter {
    /// Total distinct normalized domain entries compiled into this filter.
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether this filter holds zero entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Approximate heap memory consumed by the packed arena and offset table, in bytes.
    #[inline]
    pub fn memory_bytes(&self) -> usize {
        self.arena
            .len()
            .saturating_add(self.index.len().saturating_mul(std::mem::size_of::<EntryMeta>()))
    }

    /// Evaluates `qname` against this filter with zero heap allocations.
    ///
    /// Precedence:
    /// 1. Browser `DoH` canary (`use-application-dns.net`) when `enforce_dns == true` -> `BlockDohCanary`.
    /// 2. `CategoryBits::ALLOWLIST` (exact or parent suffix) -> `Allow`.
    /// 3. `CategoryBits::SECURITY_MASK` (`MALWARE | PHISHING | C2 | CRYPTOMINER`) -> `BlockThreat`
    ///    (always enforced, even while `paused_privacy == true`!).
    /// 4. Enabled privacy/ad categories (`enabled_mask` masked off when `paused_privacy == true`) ->
    ///    `BlockAd`.
    pub fn evaluate(
        &self,
        qname: &str,
        enabled_mask: CategoryBits,
        paused_privacy: bool,
        enforce_dns: bool,
    ) -> DnsVerdict {
        let trimmed = qname.trim_end_matches('.');
        if trimmed.is_empty() {
            return DnsVerdict::Allow;
        }
        // Walk parent suffixes from the right (TLD leftward) so non-LDH child labels (e.g.,
        // `id+1.evil-c2.example` or `sub~1.tracker.example`) still match blocked parent suffixes
        // rather than failing open with `Allow` (`CORE-03`).
        let mut buf = [0_u8; MAX_DOMAIN_LEN];
        let mut cursor: usize = 0;
        let mut first = true;
        let mut full_match = true;
        let mut matched = CategoryBits::NONE;

        for label in trimmed.rsplit('.') {
            let lb = label.as_bytes();
            if lb.is_empty()
                || lb.len() > 63
                || !lb
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            {
                full_match = false;
                break;
            }
            if !first {
                let Some(sep) = buf.get_mut(cursor) else {
                    full_match = false;
                    break;
                };
                *sep = 0;
                cursor = cursor.saturating_add(1);
            }
            first = false;
            let Some(end) = cursor.checked_add(lb.len()) else {
                full_match = false;
                break;
            };
            let Some(dst) = buf.get_mut(cursor..end) else {
                full_match = false;
                break;
            };
            for (slot, &b) in dst.iter_mut().zip(lb.iter()) {
                *slot = b.to_ascii_lowercase();
            }
            cursor = end;
            if let Some(prefix) = buf.get(..cursor)
                && let Some(cats) = self.lookup_exact(prefix)
            {
                matched = matched.union(cats);
            }
        }

        // Check Firefox/browser DoH canary (`net\0use-application-dns`) on exact match.
        if enforce_dns && full_match && buf.get(..cursor) == Some(b"net\0use-application-dns".as_slice()) {
            return DnsVerdict::BlockDohCanary;
        }

        if matched.intersects(CategoryBits::ALLOWLIST) {
            return DnsVerdict::Allow;
        }
        let sec = matched.intersection(CategoryBits::SECURITY_MASK);
        if !sec.is_empty() {
            return DnsVerdict::BlockThreat { category: sec };
        }
        let active_privacy = if paused_privacy {
            enabled_mask.intersection(CategoryBits::ADULT)
        } else {
            enabled_mask
        };
        let ad = matched.intersection(active_privacy);
        if !ad.is_empty() {
            return DnsVerdict::BlockAd { category: ad };
        }
        DnsVerdict::Allow
    }

    fn lookup_exact(&self, rev_key: &[u8]) -> Option<CategoryBits> {
        let idx = self
            .index
            .binary_search_by(|meta| {
                let start = usize::try_from(meta.offset).unwrap_or(0);
                let end = start.saturating_add(usize::from(meta.len));
                match self.arena.get(start..end) {
                    Some(entry) => entry.cmp(rev_key),
                    None => Ordering::Less,
                }
            })
            .ok()?;
        self.index.get(idx).map(|m| m.cats)
    }
}

/// Normalizes `domain` to lowercase ASCII and reverses its labels with NUL (`0x00`) separators into `out`.
fn normalize_reversed_into(domain: &str, out: &mut [u8; MAX_DOMAIN_LEN]) -> Option<usize> {
    let trimmed = domain.trim_end_matches('.');
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
        return None;
    }
    let mut cursor: usize = 0;
    let mut first = true;
    for label in trimmed.rsplit('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return None;
        }
        if !lb
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        if !first {
            *out.get_mut(cursor)? = 0;
            cursor = cursor.checked_add(1)?;
        }
        first = false;
        let end = cursor.checked_add(lb.len())?;
        let dst = out.get_mut(cursor..end)?;
        for (slot, &b) in dst.iter_mut().zip(lb.iter()) {
            *slot = b.to_ascii_lowercase();
        }
        cursor = end;
    }
    Some(cursor)
}

fn normalize_reversed(domain: &str) -> Option<Vec<u8>> {
    let mut buf = [0_u8; MAX_DOMAIN_LEN];
    let len = normalize_reversed_into(domain, &mut buf)?;
    Some(buf.get(..len)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matching_allowlist_precedence_and_pause_keeps_malware_active() {
        let mut b = DomainFilterBuilder::new();
        b.insert("doubleclick.net", CategoryBits::ADS);
        b.insert("evil-c2.example", CategoryBits::C2);
        b.insert("safe.doubleclick.net", CategoryBits::ALLOWLIST);
        let filter = b.build();

        let all = CategoryBits::PRIVACY_MASK.union(CategoryBits::SECURITY_MASK);

        // Subdomain of blocked ad network is blocked as ad.
        assert_eq!(
            filter.evaluate("ad1.doubleclick.net", all, false, true),
            DnsVerdict::BlockAd {
                category: CategoryBits::ADS
            }
        );
        // Operator allowlist overrides parent ad block.
        assert_eq!(
            filter.evaluate("sub.safe.doubleclick.net", all, false, true),
            DnsVerdict::Allow
        );
        // Pausing ad-block allows ads...
        assert_eq!(
            filter.evaluate("ad1.doubleclick.net", all, true, true),
            DnsVerdict::Allow
        );
        // ...but NEVER pauses malware / C2!
        assert_eq!(
            filter.evaluate("beacon.evil-c2.example", all, true, true),
            DnsVerdict::BlockThreat {
                category: CategoryBits::C2
            }
        );
        // Browser DoH canary triggers NXDOMAIN when enforce_dns is on.
        assert_eq!(
            filter.evaluate(DOH_CANARY_DOMAIN, all, false, true),
            DnsVerdict::BlockDohCanary
        );
    }

    #[test]
    fn hosts_and_domain_lists_parse_cleanly_with_dedup_and_merge() {
        let hosts = "\
# comment
0.0.0.0 ads.example.net
127.0.0.1 localhost
::1 ip6-localhost
tracker.example.net # inline comment
";
        let mut b = DomainFilterBuilder::new();
        let n1 = b.parse_list(hosts, CategoryBits::ADS);
        let n2 = b.parse_list("ADS.EXAMPLE.NET\n", CategoryBits::TRACKERS);
        assert_eq!((n1, n2), (2, 1));
        let filter = b.build();
        assert_eq!(filter.len(), 2);
        let all = CategoryBits::PRIVACY_MASK;
        assert_eq!(
            filter.evaluate("pixel.ads.example.net.", all, false, false),
            DnsVerdict::BlockAd {
                category: CategoryBits::ADS.union(CategoryBits::TRACKERS)
            }
        );
    }

    #[test]
    fn non_ldh_child_labels_still_match_blocked_parent_suffixes() {
        let mut b = DomainFilterBuilder::new();
        b.insert("evil-c2.example", CategoryBits::C2);
        b.insert("tracker.example", CategoryBits::TRACKERS);
        b.insert("safe.tracker.example", CategoryBits::ALLOWLIST);
        let filter = b.build();
        let all = CategoryBits::PRIVACY_MASK.union(CategoryBits::SECURITY_MASK);

        // `id+1.evil-c2.example` must still match `evil-c2.example` instead of failing open!
        assert_eq!(
            filter.evaluate("id+1.evil-c2.example", all, false, true),
            DnsVerdict::BlockThreat {
                category: CategoryBits::C2,
            }
        );
        // `sub~1.tracker.example` must still match `tracker.example`!
        assert_eq!(
            filter.evaluate("sub~1.tracker.example", all, false, true),
            DnsVerdict::BlockAd {
                category: CategoryBits::TRACKERS,
            }
        );
        // Operator allowlist on parent still takes precedence over parent block.
        assert_eq!(
            filter.evaluate("x!y.safe.tracker.example", all, false, true),
            DnsVerdict::Allow
        );
    }
}
