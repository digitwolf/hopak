//! `hopak bugreport` (DESIGN.md section 15.5, `designs/udp-port-defense-firewall.md` section 3.3):
//! collects a redacted diagnostic bundle (`status --json`, `defense`, `doctor`, `metrics`, system/kernel
//! info, and admin directory metadata) with strictly zero secrets and privacy-preserving external IP
//! redaction.
//!
//! No key file (`authority.key`, `identity.key`, `mesh.key`, `gateway.key`, `*.psk`) or passphrase file is
//! ever read. Every collected JSON value and text line passes through [`redact_json_with_salt`] and
//! [`redact_text_with_salt`] before leaving this module, truncating external IPv4 addresses to `/24` and
//! IPv6 addresses to `/48` with a per-bundle ephemeral salted correlation tag.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use hopak_core::DeviceId;
use hopak_core::defense::{BanKey, redact_ban_key_for_bugreport, redact_ip_for_bugreport};
use hopak_host::Proc;
use hopak_proto::wire::MAX_DEFENSE_BANS_PAGE;
use serde_json::{Value, json};

use crate::args::{BugreportArgs, Paths};
use crate::authority::{AdminDir, write_synced};
use crate::untrusted::printable;
use crate::{defense, doctor, metrics, status};

/// Maximum number of redacted top ban entries included in the bugreport `"defense"` section
/// (`designs/udp-port-defense-firewall.md` section 3.3).
const TOP_BANS_LIMIT: usize = 5;

/// Keys in `/etc/os-release` that carry non-identifying distribution metadata.
const SAFE_OS_RELEASE_KEYS: &[&str] = &["NAME", "VERSION", "ID", "VERSION_ID", "PRETTY_NAME"];

/// Substrings that identify JSON keys whose values must always be redacted.
const SECRET_KEY_PATTERNS: &[&str] = &[
    "private",
    "secret",
    "preshared",
    "passphrase",
    "password",
    "invite_seed",
    "auth_key",
    "signing_key",
    "token",
];

/// Returns true if a JSON key name could hold secret material (excluding public key/boolean flags such as
/// `psk_held`, `psk_commit`, or `seed_held`).
fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "psk_held" | "psk_commit" | "seed_held" | "public_key" | "key_id" | "gateway_key" | "key_in_use"
    ) {
        return false;
    }
    if lower == "psk" || lower.ends_with("_psk") || lower.starts_with("psk_") || lower == "seed" {
        return true;
    }
    SECRET_KEY_PATTERNS.iter().any(|pattern| lower.contains(pattern))
}

/// Redacts secrets from a single line of text and escapes control characters.
fn redact_line(line: &str) -> String {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();

    // Redact WireGuard / key / seed lines of the form `Key = <value>` or `Key: <value>`.
    for prefix in [
        "privatekey",
        "presharedkey",
        "passphrase",
        "seed (hex)",
        "invite_seed",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let sep_trimmed = rest.trim_start();
            if sep_trimmed.starts_with('=') || sep_trimmed.starts_with(':') {
                let indent_len = line.len().saturating_sub(trimmed.len());
                let indent = line.get(..indent_len).unwrap_or("");
                let sep = if sep_trimmed.starts_with('=') { " = " } else { ": " };
                let label = trimmed.get(..prefix.len()).unwrap_or(prefix);
                return printable(&format!("{indent}{label}{sep}[REDACTED]")).into_owned();
            }
        }
    }

    // Redact inline `hpk1.<base64url>` join tokens anywhere on the line.
    let redacted = redact_tokens(line);
    // Redact inline `key=value` secret assignments (e.g. `token=...`, `passphrase=...`, `secret=...`).
    let redacted = redact_inline_kv(&redacted);
    printable(&redacted).into_owned()
}

/// Armored secret token prefixes redacted everywhere in bugreport output (CORE-12).
const REDACTED_TOKEN_PREFIXES: &[&str] = &["hpk1.", "hpkadm1.", "hopak-mldsa87-seed-v1:"];

/// Replaces every occurrence of `prefix<token>` in `text` with `prefix[REDACTED]` (idempotent).
fn redact_prefixed_token(text: &str, prefix: &str) -> String {
    const REDACTED: &str = "[REDACTED]";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        if let Some(before) = rest.get(..pos) {
            out.push_str(before);
        }
        out.push_str(prefix);
        out.push_str(REDACTED);
        let after_prefix = rest.get(pos + prefix.len()..).unwrap_or("");
        if let Some(after_redacted) = after_prefix.strip_prefix(REDACTED) {
            rest = after_redacted;
            continue;
        }
        let token_len = after_prefix
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'=' | b'+' | b'/'))
            .count();
        rest = after_prefix.get(token_len..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Replaces armored Hopak join tokens (`hpk1.`), iOS admin mTLS bundles (`hpkadm1.`), and
/// `ML-DSA-87` signing seeds (`hopak-mldsa87-seed-v1:`) anywhere in `text`.
fn redact_tokens(text: &str) -> String {
    let mut current = text.to_owned();
    for prefix in REDACTED_TOKEN_PREFIXES {
        current = redact_prefixed_token(&current, prefix);
    }
    current
}

/// Consumes a single- or double-quoted value (handling escaped quotes), an already-redacted
/// `[REDACTED]` marker, or an unquoted non-whitespace value from the front of `text`, returning
/// the remaining tail.
fn skip_secret_value(text: &str) -> &str {
    if let Some(after_redacted) = text.strip_prefix("[REDACTED]") {
        return after_redacted;
    }
    let mut chars = text.char_indices();
    let Some((_, first)) = chars.next() else {
        return "";
    };
    if first == '"' || first == '\'' {
        let mut escaped = false;
        for (idx, ch) in chars {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == first {
                return text.get(idx + ch.len_utf8()..).unwrap_or("");
            }
        }
        return "";
    }
    let end = text
        .char_indices()
        .find(|(_, ch)| ch.is_whitespace())
        .map(|(idx, _)| idx)
        .unwrap_or(text.len());
    text.get(end..).unwrap_or("")
}

/// Redacts inline `passphrase=<val>`, `secret="multi word"`, `token\t=\t...`, and
/// `passphrase:<val>` occurrences while preserving exact whitespace (spaces and tabs).
fn redact_inline_kv(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest
            .char_indices()
            .find(|(_, ch)| !ch.is_whitespace())
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());
        if ws_len > 0 {
            if let Some(ws) = rest.get(..ws_len) {
                out.push_str(ws);
            }
            rest = rest.get(ws_len..).unwrap_or("");
            if rest.is_empty() {
                break;
            }
        }

        let word_len = rest
            .char_indices()
            .find(|(_, ch)| ch.is_whitespace())
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());
        let word = rest.get(..word_len).unwrap_or("");

        // Case 1: `key=value` or `key="multi word value"` (single or double quotes).
        if let Some((key, _)) = word.split_once('=')
            && is_secret_key(key)
        {
            out.push_str(key);
            out.push_str("=[REDACTED]");
            let after_eq = rest.get(key.len() + 1..).unwrap_or("");
            rest = skip_secret_value(after_eq);
            continue;
        }

        // Case 2: `passphrase:value` or `passphrase:"multi word value"`.
        let lower_word = word.to_ascii_lowercase();
        if let Some(pos) = lower_word.find("passphrase:") {
            let prefix_end = pos + "passphrase:".len();
            let prefix = rest.get(..prefix_end).unwrap_or("passphrase:");
            out.push_str(prefix);
            out.push_str("[REDACTED]");
            let after_colon = rest.get(prefix_end..).unwrap_or("");
            rest = skip_secret_value(after_colon);
            continue;
        }

        // Case 3: `key <spaces/tabs> = <spaces/tabs> <value>` (e.g. tabbed or spaced assignment).
        let after_word = rest.get(word_len..).unwrap_or("");
        if is_secret_key(word) {
            let eq_ws = after_word
                .char_indices()
                .find(|(_, ch)| !matches!(*ch, ' ' | '\t'))
                .map(|(idx, _)| idx)
                .unwrap_or(after_word.len());
            if let Some(after_eq_ws) = after_word.get(eq_ws..)
                && let Some(after_eq) = after_eq_ws.strip_prefix('=')
            {
                let val_ws = after_eq
                    .char_indices()
                    .find(|(_, ch)| !matches!(*ch, ' ' | '\t'))
                    .map(|(idx, _)| idx)
                    .unwrap_or(after_eq.len());
                let val_start = after_eq.get(val_ws..).unwrap_or("");
                out.push_str(word);
                out.push_str("=[REDACTED]");
                rest = skip_secret_value(val_start);
                continue;
            }
        }

        out.push_str(word);
        rest = after_word;
    }
    out
}

/// Redacts secrets from multi-line text while preserving line breaks.
pub fn redact_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let clean = line.strip_suffix('\r').unwrap_or(line);
        out.push_str(&redact_line(clean));
    }
    out
}

/// Redacts secrets and external IP addresses from multi-line text using a per-bundle ephemeral `salt`.
pub fn redact_text_with_salt(text: &str, salt: &[u8; 32]) -> String {
    let secrets_stripped = redact_text(text);
    redact_external_ips(&secrets_stripped, salt)
}

/// Recursively redacts secret keys and secret patterns in a JSON value in place.
pub fn redact_json(value: &mut Value) {
    match value {
        Value::String(text) => {
            *text = redact_text(text);
        }
        Value::Array(items) => {
            for item in items {
                redact_json(item);
            }
        }
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_secret_key(key) {
                    *val = Value::String("[REDACTED]".to_owned());
                } else {
                    redact_json(val);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Recursively redacts secret keys, secret patterns, and external IP addresses in a JSON value in place,
/// using one ephemeral `salt` so repeated occurrences of the same IP correlate within a single report.
pub fn redact_json_with_salt(value: &mut Value, salt: &[u8; 32]) {
    match value {
        Value::String(text) => {
            *text = redact_text_with_salt(text, salt);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_with_salt(item, salt);
            }
        }
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_secret_key(key) {
                    *val = Value::String("[REDACTED]".to_owned());
                } else {
                    redact_json_with_salt(val, salt);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Returns `true` when `ip` is an external (non-loopback, non-LAN, non-link-local, non-mesh) address
/// that must be truncated and hash-tagged before leaving the host in a bugreport.
fn is_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_shared_cgnat_or_mesh = a == 100 && (b & 0xC0) == 64;
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_private()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_shared_cgnat_or_mesh)
        }
        IpAddr::V6(v6) => {
            let [first, ..] = v6.segments();
            let is_link_local = (first & 0xFFC0) == 0xFE80;
            let is_ula = (first & 0xFE00) == 0xFC00;
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_link_local || is_ula)
        }
    }
}

/// Returns `true` for separator characters that cannot appear inside an IP, CIDR, or `host:port` token.
fn is_token_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            ',' | ';'
                | '('
                | ')'
                | '{'
                | '}'
                | '<'
                | '>'
                | '"'
                | '\''
                | '|'
                | '='
                | '?'
                | '!'
                | '*'
                | '+'
                | '\\'
        )
}

/// Redacts external IPv4/IPv6 addresses, CIDRs, and `ip:port` endpoints inside arbitrary text using
/// [`redact_ip_for_bugreport`] and [`redact_ban_key_for_bugreport`]. Idempotent on already-redacted
/// `/24#<TAG>` and `/48#<TAG>` strings.
pub fn redact_external_ips(text: &str, salt: &[u8; 32]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let sep_len = rest
            .char_indices()
            .find(|(_, c)| !is_token_separator(*c))
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());
        if sep_len > 0 {
            if let Some(seps) = rest.get(..sep_len) {
                out.push_str(seps);
            }
            rest = rest.get(sep_len..).unwrap_or("");
        }
        let tok_len = rest
            .char_indices()
            .find(|(_, c)| is_token_separator(*c))
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());
        if tok_len > 0 {
            if let Some(tok) = rest.get(..tok_len) {
                out.push_str(&redact_ip_token(tok, salt));
            }
            rest = rest.get(tok_len..).unwrap_or("");
        }
    }
    out
}

/// Parses an IPv6 address with an optional `%<zone_id>` suffix (e.g. `2001:db8::1%eth0`).
fn parse_ipv6_with_zone(text: &str) -> Option<(Ipv6Addr, Option<&str>)> {
    if let Some((addr_str, zone)) = text.split_once('%') {
        if !zone.is_empty()
            && zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && let Ok(v6) = addr_str.parse::<Ipv6Addr>()
        {
            return Some((v6, Some(zone)));
        }
        return None;
    }
    text.parse::<Ipv6Addr>().ok().map(|v6| (v6, None))
}

/// Redacts external IPs inside a `scheme://[userinfo@]host[:port][/path...]` URL token.
fn redact_url_token(scheme: &str, after_scheme: &str, trailing: &str, salt: &[u8; 32]) -> String {
    let (authority, path_rest) = match after_scheme.find('/') {
        Some(slash) => (
            after_scheme.get(..slash).unwrap_or(""),
            after_scheme.get(slash..).unwrap_or(""),
        ),
        None => (after_scheme, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (Some(ui), hp),
        None => (None, authority),
    };
    let redacted_host = redact_ip_token(hostport, salt);
    let redacted_path = if path_rest.is_empty() {
        String::new()
    } else {
        let mut out_path = String::with_capacity(path_rest.len());
        for (idx, seg) in path_rest.split('/').enumerate() {
            if idx > 0 {
                out_path.push('/');
            }
            if !seg.is_empty() {
                out_path.push_str(&redact_ip_token(seg, salt));
            }
        }
        out_path
    };
    match userinfo {
        Some(ui) => format!("{scheme}://{ui}@{redacted_host}{redacted_path}{trailing}"),
        None => format!("{scheme}://{redacted_host}{redacted_path}{trailing}"),
    }
}

/// Redacts a single whitespace/delimiter-bounded token if it represents an external IP, CIDR,
/// URL authority, bracketed list item, IPv6 zone-ID address, or `ip:port` endpoint.
fn redact_ip_token(token: &str, salt: &[u8; 32]) -> String {
    // Strip trailing sentence punctuation (`.` or `:`) while preserving it in the output.
    let trimmed = token.trim_end_matches(['.', ':']);
    let trailing = token.get(trimmed.len()..).unwrap_or("");

    // Idempotency: leave already-redacted `/24#<8HEX>` and `/48#<8HEX>` tokens untouched.
    if is_already_redacted(trimmed) {
        return token.to_owned();
    }

    // 0. URLs (`https://198.51.100.42:8443/path`, `https://[2001:db8:cafe:1::99]:8443/api`).
    if let Some((scheme, after_scheme)) = trimmed.split_once("://")
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return redact_url_token(scheme, after_scheme, trailing, salt);
    }

    // 0b. Unmatched list brackets (e.g. `[198.51.100.42` or `203.0.113.5]` in `[a, b]`).
    if let Some(inner) = trimmed.strip_prefix('[')
        && !inner.contains(']')
    {
        return format!("[{}{trailing}", redact_ip_token(inner, salt));
    }
    if let Some(inner) = trimmed.strip_suffix(']')
        && !inner.contains('[')
    {
        return format!("{}]{trailing}", redact_ip_token(inner, salt));
    }

    // 1. Bracketed IPv6 (including zone IDs: `[2001:db8:cafe:1::99%eth0]:51821`) or single-item
    //    bracketed IPv4 (`[198.51.100.42]`).
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some((inner, after_close)) = after_open.split_once(']')
    {
        if let Some((v6, zone)) = parse_ipv6_with_zone(inner) {
            if is_external_ip(IpAddr::V6(v6)) {
                let redacted = redact_ip_for_bugreport(IpAddr::V6(v6), salt);
                let zone_suffix = zone.map_or_else(String::new, |z| format!("%{z}"));
                return format!("[{redacted}{zone_suffix}]{after_close}{trailing}");
            }
            return token.to_owned();
        }
        if after_close.is_empty() {
            let redacted_inner = redact_ip_token(inner, salt);
            if redacted_inner != inner {
                return format!("[{redacted_inner}]{trailing}");
            }
        }
    }

    // 2. CIDR notation (`198.51.100.42/32`, `2001:db8:cafe:1::/64`, `2001:db8:cafe:1::99/128`).
    if let Some((addr_str, len_str)) = trimmed.split_once('/')
        && let Ok(prefix_len) = len_str.parse::<u8>()
        && let Ok(ip) = addr_str.parse::<IpAddr>()
    {
        if !is_external_ip(ip) {
            return token.to_owned();
        }
        let redacted = match (ip, prefix_len) {
            (IpAddr::V6(v6), 64) => redact_ban_key_for_bugreport(BanKey::v6_net(v6), salt),
            (IpAddr::V4(_), 25..=32) | (IpAddr::V6(_), 49..=128) => redact_ip_for_bugreport(ip, salt),
            _ => return token.to_owned(),
        };
        return format!("{redacted}{trailing}");
    }

    // 3. IPv4 with port (`198.51.100.42:41928`) or `prefix:IPv4` (`src:198.51.100.42`).
    if let Some((left, right)) = trimmed.split_once(':')
        && !right.contains(':')
    {
        if let Ok(v4) = left.parse::<Ipv4Addr>()
            && right.parse::<u16>().is_ok()
        {
            if is_external_ip(IpAddr::V4(v4)) {
                let redacted = redact_ip_for_bugreport(IpAddr::V4(v4), salt);
                return format!("{redacted}:{right}{trailing}");
            }
            return token.to_owned();
        }
        if let Ok(v4) = right.parse::<Ipv4Addr>() {
            if is_external_ip(IpAddr::V4(v4)) {
                let redacted = redact_ip_for_bugreport(IpAddr::V4(v4), salt);
                return format!("{left}:{redacted}{trailing}");
            }
            return token.to_owned();
        }
    }

    // 4. Bare IPv6 with optional zone ID (`2001:db8:cafe:1::99%eth0`).
    if let Some((v6, zone)) = parse_ipv6_with_zone(trimmed) {
        if is_external_ip(IpAddr::V6(v6)) {
            let redacted = redact_ip_for_bugreport(IpAddr::V6(v6), salt);
            let zone_suffix = zone.map_or_else(String::new, |z| format!("%{z}"));
            return format!("{redacted}{zone_suffix}{trailing}");
        }
        return token.to_owned();
    }

    // 5. Bare IPv4 address.
    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        if is_external_ip(IpAddr::V4(v4)) {
            let redacted = redact_ip_for_bugreport(IpAddr::V4(v4), salt);
            return format!("{redacted}{trailing}");
        }
        return token.to_owned();
    }

    token.to_owned()
}

/// Checks whether `token` already carries a `/24#<HEX>` or `/48#<HEX>` bugreport redaction tag.
fn is_already_redacted(token: &str) -> bool {
    let check = |marker: &str| {
        token.find(marker).is_some_and(|pos| {
            let tag = token.get(pos + marker.len()..).unwrap_or("");
            tag.len() >= 8 && tag.bytes().take(8).all(|b| b.is_ascii_hexdigit())
        })
    };
    check("/24#") || check("/48#")
}

/// Redacts a ban key string unconditionally (used for `defense.top_bans` even in RFC 1918 labs).
fn redact_ban_target(raw: &str, salt: &[u8; 32]) -> String {
    if let Ok(key) = raw.parse::<BanKey>() {
        redact_ban_key_for_bugreport(key, salt)
    } else if let Ok(ip) = raw.parse::<IpAddr>() {
        redact_ip_for_bugreport(ip, salt)
    } else {
        redact_external_ips(&printable(raw), salt)
    }
}

/// Draws a fresh 32-byte per-bundle ephemeral salt from OS randomness.
fn ephemeral_salt() -> [u8; 32] {
    let mut salt = [0_u8; 32];
    if getrandom::fill(&mut salt).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u128, |elapsed| elapsed.as_nanos());
        let bytes = nanos.to_be_bytes();
        for (idx, slot) in salt.iter_mut().enumerate() {
            *slot = bytes.get(idx % bytes.len()).copied().unwrap_or(0);
        }
    }
    salt
}

/// Collects the redacted `"defense"` summary section (mode, counters, flood state, and redacted top-5
/// active bans) for `hopak bugreport` (`designs/udp-port-defense-firewall.md` section 3.3).
async fn collect_defense(agent_socket: &Path, status_doc: Option<&Value>, salt: &[u8; 32]) -> Option<Value> {
    let summary = match defense::fetch_status(agent_socket).await {
        Ok(doc) if doc.is_object() => Some(doc),
        _ => status_doc
            .and_then(|doc| doc.get("defense"))
            .filter(|val| val.is_object())
            .cloned(),
    };
    let page_limit = u32::try_from(MAX_DEFENSE_BANS_PAGE).unwrap_or(256);
    let bans_page = defense::fetch_bans(agent_socket, page_limit).await.ok();

    if summary.is_none() && bans_page.is_none() {
        return None;
    }

    let mut section = match summary {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    if let Some(page) = bans_page {
        let mut entries = page.bans;
        entries.sort_by(|a, b| {
            (Reverse(a.hits), Reverse(a.strikes), &a.key).cmp(&(Reverse(b.hits), Reverse(b.strikes), &b.key))
        });
        let top_bans: Vec<Value> = entries
            .into_iter()
            .take(TOP_BANS_LIMIT)
            .map(|entry| {
                json!({
                    "target": redact_ban_target(&entry.key, salt),
                    "scope": printable(&entry.scope),
                    "origin": printable(&entry.origin),
                    "mode": defense::ban_mode_label(&entry.origin),
                    "strikes": entry.strikes,
                    "remaining_s": entry.remaining_s,
                    "hits": entry.hits,
                })
            })
            .collect();
        section.insert("total_active_bans".to_owned(), Value::from(page.total));
        section.insert("top_bans".to_owned(), Value::Array(top_bans));
    }
    Some(Value::Object(section))
}

/// Reads safe distribution metadata from `/etc/os-release`, if readable.
fn read_os_release() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(text) = fs::read_to_string(Path::new("/etc/os-release")) else {
        return out;
    };
    for line in text.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if !SAFE_OS_RELEASE_KEYS.contains(&key) {
            continue;
        }
        let unquoted = val
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val.trim());
        out.insert(key.to_owned(), printable(unquoted).into_owned());
    }
    out
}

/// Collects non-secret metadata about the admin directory (never reading `authority.key`).
fn admin_dir_summary(admin_dir: &Path) -> Value {
    let dir = AdminDir::new(admin_dir);
    let last_serial = dir.last_signed().ok().flatten().map(|(serial, _)| serial.get());
    json!({
        "exists": admin_dir.is_dir(),
        "authority_key_present": dir.has_key(),
        "authority_pub_present": dir.public_key_path().is_file(),
        "last_signed_serial": last_serial,
        "last_signed_roster_present": dir.signed_roster_path().is_file(),
    })
}

/// Collects the redacted diagnostic bundle as a JSON object.
pub async fn collect(paths: &Paths) -> Value {
    let salt = ephemeral_salt();
    let proc = Proc::default();
    let kernel = proc
        .kernel_release()
        .unwrap_or_else(|error| format!("unreadable: {error}"));
    let forwarding = proc.forwarding(&[DeviceId::Mesh, DeviceId::Gateway]);

    let status_res = status::fetch(&paths.agent_socket).await;
    let facts = match &status_res {
        Ok(doc) => doctor::NodeFacts::from_status(doc),
        Err(_) => doctor::NodeFacts::from_status(&Value::Null),
    };
    let host_findings: Vec<String> = doctor::host_findings(facts)
        .await
        .into_iter()
        .map(|finding| redact_text_with_salt(&finding.to_string(), &salt))
        .collect();
    let agent_findings: Vec<String> = match &status_res {
        Ok(doc) => doctor::agent_findings(doc)
            .into_iter()
            .map(|(level, line)| format!("agent [{level}]: {}", redact_text_with_salt(&line, &salt)))
            .collect(),
        Err(error) => vec![format!(
            "agent [fail]: {}",
            redact_text_with_salt(&format!("{error:#}"), &salt)
        )],
    };

    let defense_section = collect_defense(&paths.agent_socket, status_res.as_ref().ok(), &salt).await;

    let metrics_text = match &status_res {
        Ok(doc) => {
            let mut buf = Vec::new();
            match metrics::prometheus(doc, &mut buf) {
                Ok(()) => Value::String(redact_text_with_salt(&String::from_utf8_lossy(&buf), &salt)),
                Err(error) => json!({ "error": redact_text_with_salt(&format!("{error:#}"), &salt) }),
            }
        }
        Err(error) => json!({ "error": redact_text_with_salt(&format!("{error:#}"), &salt) }),
    };

    let status_value = match status_res {
        Ok(doc) => doc,
        Err(error) => json!({ "error": format!("{error:#}") }),
    };

    let mut bundle = json!({
        "version": {
            "hopak": env!("CARGO_PKG_VERSION"),
            "compiled_backends": hopakd::compiled_backends().to_string(),
            "default_backend": hopakd::default_backend().to_string(),
        },
        "system": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "kernel": kernel,
            "os_release": read_os_release(),
        },
        "network": {
            "ipv4_forward": format!("{:?}", forwarding.ipv4),
            "ipv6_forward": format!("{:?}", forwarding.ipv6),
            "bridges": forwarding.bridges,
            "hpk0_ipv6_disabled": format!("{:?}", proc.ipv6_disabled(DeviceId::Mesh)),
        },
        "admin_dir": admin_dir_summary(&paths.admin_dir),
        "status": status_value,
        "doctor": {
            "host": host_findings,
            "agent": agent_findings,
        },
        "metrics": metrics_text,
    });
    if let Some(defense_value) = defense_section
        && let Some(map) = bundle.as_object_mut()
    {
        map.insert("defense".to_owned(), defense_value);
    }
    redact_json_with_salt(&mut bundle, &salt);
    bundle
}

/// Renders a collected diagnostic bundle as plain text with section headers.
pub fn render_text(bundle: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let str_at = |ptr: &str| bundle.pointer(ptr).and_then(Value::as_str).unwrap_or("-");
    writeln!(out, "=== hopak bugreport (redacted, zero secrets) ===")?;
    writeln!(
        out,
        "version: {} (default backend: {})",
        str_at("/version/hopak"),
        str_at("/version/default_backend")
    )?;
    writeln!(
        out,
        "system:  {} / {} / kernel {}",
        str_at("/system/os"),
        str_at("/system/arch"),
        str_at("/system/kernel")
    )?;
    if let Some(pretty) = bundle
        .pointer("/system/os_release/PRETTY_NAME")
        .and_then(Value::as_str)
    {
        writeln!(out, "distro:  {pretty}")?;
    }

    writeln!(out, "\n=== admin_dir ===")?;
    writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(bundle.get("admin_dir").unwrap_or(&Value::Null))?
    )?;

    writeln!(out, "\n=== network ===")?;
    writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(bundle.get("network").unwrap_or(&Value::Null))?
    )?;

    writeln!(out, "\n=== doctor ===")?;
    for ptr in ["/doctor/host", "/doctor/agent"] {
        for line in bundle
            .pointer(ptr)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(text) = line.as_str() {
                writeln!(out, "{text}")?;
            }
        }
    }

    writeln!(out, "\n=== status (json) ===")?;
    writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(bundle.get("status").unwrap_or(&Value::Null))?
    )?;

    if let Some(defense_val) = bundle.get("defense").filter(|val| val.is_object()) {
        writeln!(out, "\n=== defense ===")?;
        writeln!(out, "{}", serde_json::to_string_pretty(defense_val)?)?;
    }

    writeln!(out, "\n=== metrics ===")?;
    match bundle.get("metrics").unwrap_or(&Value::Null) {
        Value::String(text) => write!(out, "{text}")?,
        other => writeln!(out, "{}", serde_json::to_string_pretty(other)?)?,
    }
    Ok(())
}

/// `hopak bugreport` (DESIGN.md section 15.5).
pub async fn run(paths: &Paths, args: &BugreportArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let bundle = collect(paths).await;
    let mut rendered = Vec::new();
    if args.json {
        writeln!(rendered, "{}", serde_json::to_string_pretty(&bundle)?)?;
    } else {
        render_text(&bundle, &mut rendered)?;
    }
    if let Some(path) = &args.out {
        write_synced(path, &rendered)?;
        writeln!(
            out,
            "bugreport: wrote {} ({} bytes, mode 0600, redacted)",
            path.display(),
            rendered.len()
        )?;
    } else {
        out.write_all(&rendered)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_strips_wireguard_keys_tokens_and_secret_json_fields() {
        let sample_text = concat!(
            "[Interface]\n",
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "PresharedKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
            "join token: hpk1.SGVsbG9Xb3JsZDEyMzQ1Njc4OTA-_abc done\n",
            "seed (hex): DEADBEEF 01234567\n",
            "env passphrase=super-secret-value ok\n",
        );
        let cleaned = redact_text(sample_text);
        for leaked in [
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "SGVsbG9Xb3JsZDEyMzQ1Njc4OTA",
            "DEADBEEF",
            "super-secret-value",
        ] {
            assert!(
                !cleaned.contains(leaked),
                "secret leaked ({leaked}) in:\n{cleaned}"
            );
        }
        assert!(cleaned.contains("PrivateKey = [REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("PresharedKey = [REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("hpk1.[REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("passphrase=[REDACTED]"), "{cleaned}");

        let mut doc = json!({
            "node": { "name": "hub", "gateway_key": "public-wg-key" },
            "private_key": "secret-1",
            "preshared_key": "secret-2",
            "psk": "secret-3",
            "invite_seed": "secret-4",
            "psk_held": true,
            "nested": { "passphrase": "secret-5", "note": "saw hpk1.ABCDEF12345" }
        });
        redact_json(&mut doc);
        let serialized = serde_json::to_string(&doc).unwrap();
        for leaked in [
            "secret-1",
            "secret-2",
            "secret-3",
            "secret-4",
            "secret-5",
            "ABCDEF12345",
        ] {
            assert!(!serialized.contains(leaked), "{leaked} in {serialized}");
        }
        assert_eq!(doc["psk_held"], Value::Bool(true));
        assert_eq!(doc["node"]["gateway_key"], "public-wg-key");
        assert_eq!(doc["private_key"], "[REDACTED]");
        assert_eq!(doc["nested"]["passphrase"], "[REDACTED]");
    }

    #[test]
    fn external_ip_redaction_truncates_correlates_and_preserves_internal_addresses() {
        let salt_a = [0x11; 32];
        let salt_b = [0x22; 32];
        let sample = concat!(
            "attacker 198.51.100.42:41928 and repeat 198.51.100.42 ",
            "v6 [2001:db8:cafe:1234::99]:51822 net64 2001:db8:cafe:1234::/64 ",
            "local 127.0.0.1:8765 mesh 100.80.7.1/32 lan 192.168.1.50 ",
            "ula fd5e:1c2b:3a49::1 ll fe80::1 ver 0.1.0",
        );

        let redacted_a = redact_external_ips(sample, &salt_a);
        let redacted_b = redact_external_ips(sample, &salt_b);

        // Raw external host bits must never appear.
        for leaked in [
            "198.51.100.42",
            "2001:db8:cafe:1234::99",
            "2001:db8:cafe:1234::/64",
        ] {
            assert!(!redacted_a.contains(leaked), "leaked {leaked} in:\n{redacted_a}");
            assert!(!redacted_b.contains(leaked), "leaked {leaked} in:\n{redacted_b}");
        }

        // Same external IP gets identical correlation tag within one report, different across reports.
        let expected_v4 = redact_ip_for_bugreport(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), &salt_a);
        let expected_v4_b = redact_ip_for_bugreport(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), &salt_b);
        assert_ne!(expected_v4, expected_v4_b);
        assert!(
            redacted_a.contains(&format!("{expected_v4}:41928")),
            "{redacted_a}"
        );
        assert_eq!(redacted_a.matches(&expected_v4).count(), 2, "{redacted_a}");

        let expected_v6 = redact_ip_for_bugreport(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x1234, 0, 0, 0, 0x99)),
            &salt_a,
        );
        assert!(
            redacted_a.contains(&format!("[{expected_v6}]:51822")),
            "{redacted_a}"
        );

        // Internal/loopback/mesh/LAN/ULA/version values stay intact.
        for kept in [
            "127.0.0.1:8765",
            "100.80.7.1/32",
            "192.168.1.50",
            "fd5e:1c2b:3a49::1",
            "fe80::1",
            "ver 0.1.0",
        ] {
            assert!(redacted_a.contains(kept), "lost {kept} in:\n{redacted_a}");
        }

        // Idempotent when run a second time on already-redacted text.
        assert_eq!(redact_external_ips(&redacted_a, &salt_a), redacted_a);
    }

    #[test]
    fn core12_redacts_admin_bundles_mldsa_seeds_quoted_tabbed_secrets_and_url_zone_bracket_ips() {
        let salt = [0x33; 32];
        let sample = concat!(
            "ios bundle: hpkadm1.eyJjZXJ0Ijoic2VjcmV0LW10bHMta2V5In0_abc done\n",
            "seed: hopak-mldsa87-seed-v1:0123456789abcdefABCDEF+/= end\n",
            "cmd\tpassphrase=\"correct horse battery staple\"\tsecret='alpha beta'\ttoken\t=\tmy-secret-tok ok\n",
            "hub https://198.51.100.42:8443/api/v1 and https://[2001:db8:cafe:1234::99]:8443/health\n",
            "peers [198.51.100.42, 203.0.113.5] single [203.0.113.9]\n",
            "zone 2001:db8:cafe:1234::99%eth0 and [2001:db8:cafe:1234::99%eth0]:51821\n",
            "safe https://127.0.0.1:8443/health and [100.80.7.1, 192.168.1.5] and fe80::1%eth0\n",
        );

        let cleaned = redact_text_with_salt(sample, &salt);
        for leaked in [
            "eyJjZXJ0Ijoic2VjcmV0LW10bHMta2V5In0_abc",
            "0123456789abcdefABCDEF+/=",
            "correct",
            "horse",
            "battery",
            "staple",
            "alpha",
            "beta",
            "my-secret-tok",
            "198.51.100.42",
            "203.0.113.5",
            "203.0.113.9",
            "2001:db8:cafe:1234::99",
        ] {
            assert!(!cleaned.contains(leaked), "leaked {leaked:?} in:\n{cleaned}");
        }

        assert!(cleaned.contains("hpkadm1.[REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("hopak-mldsa87-seed-v1:[REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("passphrase=[REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("secret=[REDACTED]"), "{cleaned}");
        assert!(cleaned.contains("ok"), "{cleaned}");
        assert!(cleaned.contains("https://127.0.0.1:8443/health"), "{cleaned}");
        assert!(cleaned.contains("[100.80.7.1, 192.168.1.5]"), "{cleaned}");
        assert!(cleaned.contains("fe80::1%eth0"), "{cleaned}");

        // Idempotent on second pass.
        assert_eq!(redact_text_with_salt(&cleaned, &salt), cleaned);
    }
}
