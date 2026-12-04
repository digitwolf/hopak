//! `hopak bugreport` (DESIGN.md section 15.5): collects a redacted diagnostic bundle (`status --json`,
//! `doctor`, `metrics`, system/kernel info, and admin directory metadata) with strictly zero secrets.
//!
//! No key file (`authority.key`, `identity.key`, `mesh.key`, `gateway.key`, `*.psk`) or passphrase file is
//! ever read. Every collected JSON value and text line passes through [`redact_json`] and [`redact_text`]
//! before leaving this module.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use hopak_core::DeviceId;
use hopak_host::Proc;
use serde_json::{Value, json};

use crate::args::{BugreportArgs, Paths};
use crate::authority::{AdminDir, write_synced};
use crate::untrusted::printable;
use crate::{doctor, metrics, status};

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

/// Replaces every `hpk1.<base64url>` join token in `text` with `hpk1.[REDACTED]`.
fn redact_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("hpk1.") {
        if let Some(before) = rest.get(..pos) {
            out.push_str(before);
        }
        out.push_str("hpk1.[REDACTED]");
        let after_prefix = rest.get(pos + 5..).unwrap_or("");
        let token_len = after_prefix
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'=')
            .count();
        rest = after_prefix.get(token_len..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Redacts inline `passphrase=<val>`, `secret=<val>`, `token=<val>`, `presharedkey=<val>` occurrences.
fn redact_inline_kv(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut first = true;
    for word in text.split(' ') {
        if !first {
            out.push(' ');
        }
        first = false;
        let lower = word.to_ascii_lowercase();
        if let Some((key, _val)) = word.split_once('=')
            && is_secret_key(key)
        {
            out.push_str(key);
            out.push_str("=[REDACTED]");
            continue;
        }
        if let Some(pos) = lower.find("passphrase:") {
            let prefix = word.get(..pos + "passphrase:".len()).unwrap_or("passphrase:");
            out.push_str(prefix);
            out.push_str("[REDACTED]");
            continue;
        }
        out.push_str(word);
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
        .map(|finding| redact_text(&finding.to_string()))
        .collect();
    let agent_findings: Vec<String> = match &status_res {
        Ok(doc) => doctor::agent_findings(doc)
            .into_iter()
            .map(|(level, line)| format!("agent [{level}]: {}", redact_text(&line)))
            .collect(),
        Err(error) => vec![format!("agent [fail]: {}", redact_text(&format!("{error:#}")))],
    };

    let metrics_text = match &status_res {
        Ok(doc) => {
            let mut buf = Vec::new();
            match metrics::prometheus(doc, &mut buf) {
                Ok(()) => Value::String(redact_text(&String::from_utf8_lossy(&buf))),
                Err(error) => json!({ "error": redact_text(&format!("{error:#}")) }),
            }
        }
        Err(error) => json!({ "error": redact_text(&format!("{error:#}")) }),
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
    redact_json(&mut bundle);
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
}
