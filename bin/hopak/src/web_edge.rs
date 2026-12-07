//! Live Home Edge Shield, external WireGuard exit/trunk (`hpk-ext0`), runtime exit failover,
//! DNS override, LAN split-tunnel bypass, and curated Threat-IP feed handlers for `hopak-web`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::str::FromStr as _;

use hopak_core::edge::{EdgeMode, ExitTarget, FailMode, Ipv6Mode, LanTopology};
use hopak_proto::wire::{self, local_request::Req};
use hopak_web::backend::{
    ActionOutcome, EdgeBypassActionRequest, EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest,
    EdgeFailModeSetRequest, EdgeFeedsActionRequest, HubEdgeSetupRequest,
};
use hopak_web::error::BackendError;
use hopakd::edge::config::{
    EdgeSettings, ExternalExitProfile, delete_external_wg_secret, import_wireguard_conf,
    save_external_wg_secret,
};
use serde_json::Value;

use crate::args::BanTtl;
use crate::untrusted::printable;
use crate::web_backend::{HopakAdminBackend, map_anyhow, split_lines};
use crate::{edge, edge_feeds};

impl HopakAdminBackend {
    pub(crate) async fn hub_edge_setup_impl(
        &self,
        req: HubEdgeSetupRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let state_dir = self.state_dir().to_path_buf();
        tokio::task::spawn_blocking(move || apply_and_save_edge(&state_dir, &req))
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?
    }

    pub(crate) async fn hub_edge_ext_add_impl(
        &self,
        req: EdgeExtAddRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let state_dir = self.state_dir().to_path_buf();
        tokio::task::spawn_blocking(move || import_and_save_ext(&state_dir, &req))
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?
    }

    pub(crate) async fn hub_edge_ext_rm_impl(&self, name: String) -> Result<ActionOutcome, BackendError> {
        let state_dir = self.state_dir().to_path_buf();
        tokio::task::spawn_blocking(move || remove_ext(&state_dir, name.trim()))
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?
    }

    pub(crate) async fn hub_edge_exit_select_impl(
        &self,
        req: EdgeExitSelectRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let raw = req.target.trim();
        let target = if raw.is_empty() || raw.eq_ignore_ascii_case("auto") {
            "auto".to_owned()
        } else if let Some(rest) = raw.strip_prefix("node:") {
            let id: u16 = rest.trim().parse().map_err(|_err| BackendError::InvalidRequest {
                message: format!("invalid node exit target {raw:?}"),
            })?;
            format!("hopak:{id}")
        } else if let Some(rest) = raw.strip_prefix("hopak:") {
            let trimmed = rest.trim();
            if let Ok(id) = trimmed.parse::<u16>() {
                format!("hopak:{id}")
            } else {
                let id = self.resolve_member_node_id(trimmed).await?;
                format!("hopak:{}", u16::from(id))
            }
        } else if let Some(rest) = raw.strip_prefix("ext:") {
            let ext = ExitTarget::external(rest.trim()).map_err(|_err| BackendError::InvalidRequest {
                message: format!("invalid external exit target {raw:?}"),
            })?;
            ext.to_string()
        } else {
            return Err(BackendError::InvalidRequest {
                message: "exit target must be 'auto', 'hopak:<hub>', 'node:<id>', or 'ext:<profile>'"
                    .to_owned(),
            });
        };

        let val = edge::call_edge_json(
            &self.paths().agent_socket,
            Req::EdgeExitSelect(wire::EdgeExitSelect {
                target: target.clone(),
            }),
        )
        .await
        .map_err(map_anyhow)?;
        let active = val.get("active_exit").and_then(Value::as_str).unwrap_or("none");
        Ok(ActionOutcome {
            message: format!("exit target set to {target} (active: {})", printable(active)),
            roster_serial: None,
            details: vec![val.to_string()],
        })
    }

    pub(crate) async fn hub_edge_fail_mode_impl(
        &self,
        req: EdgeFailModeSetRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let mode = match req.mode.trim() {
            "open" => "open",
            "closed" => "closed",
            "emergency_open" | "emergency" => "emergency_open",
            other => {
                return Err(BackendError::InvalidRequest {
                    message: format!("invalid fail mode {other:?}; expected open, closed, or emergency_open"),
                });
            }
        };
        let ttl_s = req
            .ttl
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(BanTtl::from_str)
            .transpose()
            .map_err(|msg| BackendError::InvalidRequest { message: msg })?
            .map(BanTtl::secs)
            .unwrap_or(0);
        let val = edge::call_edge_json(
            &self.paths().agent_socket,
            Req::EdgeFailMode(wire::EdgeFailMode {
                mode: mode.to_owned(),
                ttl_s,
            }),
        )
        .await
        .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("Edge Shield failover mode set to {mode}"),
            roster_serial: None,
            details: vec![val.to_string()],
        })
    }

    pub(crate) async fn hub_edge_dns_impl(
        &self,
        req: EdgeDnsActionRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let action = req.action.trim();
        let domain = req.domain.as_deref().map(str::trim).unwrap_or_default();
        let pause_s = match action {
            "pause" => req
                .ttl
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(BanTtl::from_str)
                .transpose()
                .map_err(|msg| BackendError::InvalidRequest { message: msg })?
                .map(BanTtl::secs)
                .unwrap_or(600),
            "resume" => 0,
            "allow" | "block" | "unallow" | "unblock" => {
                if domain.is_empty() {
                    return Err(BackendError::InvalidRequest {
                        message: format!("domain is required for DNS action {action:?}"),
                    });
                }
                0
            }
            other => {
                return Err(BackendError::InvalidRequest {
                    message: format!(
                        "invalid DNS action {other:?}; expected pause, resume, allow, block, \
                         unallow, or unblock"
                    ),
                });
            }
        };
        let val = edge::call_edge_json(
            &self.paths().agent_socket,
            Req::EdgeDnsCmd(wire::EdgeDnsCmd {
                action: action.to_owned(),
                domain: domain.to_owned(),
                pause_s,
            }),
        )
        .await
        .map_err(map_anyhow)?;
        let summary = if domain.is_empty() {
            format!("Edge DNS {action} applied")
        } else {
            format!("Edge DNS {action} applied for {}", printable(domain))
        };
        Ok(ActionOutcome {
            message: summary,
            roster_serial: None,
            details: vec![val.to_string()],
        })
    }

    pub(crate) async fn hub_edge_bypass_impl(
        &self,
        req: EdgeBypassActionRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let action = match req.action.trim() {
            "add" => "add",
            "rm" => "rm",
            other => {
                return Err(BackendError::InvalidRequest {
                    message: format!("invalid bypass action {other:?}; expected add or rm"),
                });
            }
        };
        let target = req.target.trim();
        let parsed = edge::parse_cidr_arg(target).map_err(map_anyhow)?;
        let val = edge::call_edge_json(
            &self.paths().agent_socket,
            Req::EdgeBypass(wire::EdgeBypass {
                action: action.to_owned(),
                target: parsed.to_string(),
                reason: "hopak-web".to_owned(),
            }),
        )
        .await
        .map_err(map_anyhow)?;
        Ok(ActionOutcome {
            message: format!("LAN exit bypass {action}: {parsed}"),
            roster_serial: None,
            details: vec![val.to_string()],
        })
    }

    pub(crate) async fn hub_edge_feeds_impl(
        &self,
        req: EdgeFeedsActionRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let action = req.action.trim();
        let preset = req
            .preset
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        match action {
            "enable" => toggle_feed_preset(self.state_dir().to_path_buf(), preset, true).await,
            "disable" => toggle_feed_preset(self.state_dir().to_path_buf(), preset, false).await,
            "update" => {
                let mut buf = Vec::new();
                edge_feeds::update_presets(
                    &self.paths().agent_socket,
                    self.state_dir(),
                    preset.as_deref(),
                    &mut buf,
                )
                .await
                .map_err(map_anyhow)?;
                let lines = split_lines(&buf);
                Ok(ActionOutcome {
                    message: lines
                        .last()
                        .cloned()
                        .unwrap_or_else(|| "updated Threat-IP feeds".to_owned()),
                    roster_serial: None,
                    details: lines,
                })
            }
            "reload" => {
                let reply = edge_feeds::reload_feeds(&self.paths().agent_socket)
                    .await
                    .map_err(map_anyhow)?;
                let c4 = reply.get("cidr_v4").and_then(Value::as_u64).unwrap_or(0);
                let c6 = reply.get("cidr_v6").and_then(Value::as_u64).unwrap_or(0);
                Ok(ActionOutcome {
                    message: format!("reloaded Edge feeds (v4={c4}, v6={c6})"),
                    roster_serial: None,
                    details: vec![reply.to_string()],
                })
            }
            other => Err(BackendError::InvalidRequest {
                message: format!(
                    "unknown feed action {other:?}; expected enable, disable, update, or reload"
                ),
            }),
        }
    }
}

async fn toggle_feed_preset(
    state_dir: std::path::PathBuf,
    preset: Option<String>,
    enable: bool,
) -> Result<ActionOutcome, BackendError> {
    let verb = if enable { "enabling" } else { "disabling" };
    let Some(id) = preset else {
        return Err(BackendError::InvalidRequest {
            message: format!("preset is required when {verb} a Threat-IP feed"),
        });
    };
    let lines = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<String>> {
        ensure_state_dir(&state_dir)?;
        let mut buf = Vec::new();
        if enable {
            edge_feeds::enable_curated_preset(&state_dir, &id, &mut buf)?;
        } else {
            edge_feeds::disable_preset(&state_dir, &id, &mut buf)?;
        }
        Ok(split_lines(&buf))
    })
    .await
    .map_err(|e| BackendError::Internal {
        message: e.to_string(),
    })?
    .map_err(map_anyhow)?;
    let fallback = if enable {
        "enabled Threat-IP preset"
    } else {
        "disabled Threat-IP preset"
    };
    Ok(ActionOutcome {
        message: lines.first().cloned().unwrap_or_else(|| fallback.to_owned()),
        roster_serial: None,
        details: lines,
    })
}

fn ensure_state_dir(state_dir: &Path) -> anyhow::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir)?;
    Ok(())
}

fn validate_ifname(label: &str, raw: &str) -> Result<String, BackendError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 15
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(BackendError::InvalidRequest {
            message: format!("invalid {label} interface name {raw:?}"),
        });
    }
    Ok(trimmed.to_owned())
}

fn parse_upstream_dns(items: &[String]) -> Result<Vec<SocketAddr>, BackendError> {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let addr = if let Ok(sa) = trimmed.parse::<SocketAddr>() {
            sa
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            return Err(BackendError::InvalidRequest {
                message: format!("invalid upstream DNS resolver {raw:?}; expected IP or IP:PORT"),
            });
        };
        out.push(addr);
    }
    if out.is_empty() {
        return Err(BackendError::InvalidRequest {
            message: "at least one upstream DNS resolver is required".to_owned(),
        });
    }
    Ok(out)
}

fn apply_and_save_edge(state_dir: &Path, req: &HubEdgeSetupRequest) -> Result<ActionOutcome, BackendError> {
    ensure_state_dir(state_dir).map_err(map_anyhow)?;
    let mut s = EdgeSettings::load(state_dir).unwrap_or_default();
    let bad = |msg: &str| BackendError::InvalidRequest {
        message: msg.to_owned(),
    };

    if let Some(m) = &req.mode {
        s.mode = match m.trim() {
            "off" => EdgeMode::Off,
            "monitor" => EdgeMode::Monitor,
            "enforce" => EdgeMode::Enforce,
            _ => return Err(bad("mode must be off, monitor, or enforce")),
        };
    }
    if let Some(wan) = &req.wan_if {
        s.wan_if = validate_ifname("wan_if", wan)?;
    }
    if let Some(lan) = &req.lan_if {
        s.lan_if = validate_ifname("lan_if", lan)?;
    }
    if let Some(cidr) = &req.lan_cidr {
        s.lan_cidr = edge::parse_cidr_arg(cidr.trim()).map_err(map_anyhow)?;
    }
    if let Some(gw) = &req.lan_gw_ip {
        s.lan_gw_ip = gw
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_err| bad("invalid lan_gw_ip IPv4 address"))?;
    }
    if let Some(topo) = &req.lan_topology {
        s.lan_topology = match topo.trim() {
            "bridge" => LanTopology::Bridge,
            "nat_downstream" | "nat-downstream" => LanTopology::NatDownstream,
            _ => return Err(bad("lan_topology must be bridge or nat_downstream")),
        };
    }
    if let Some(fm) = &req.fail_mode {
        s.fail_mode = match fm.trim() {
            "open" => FailMode::Open,
            "closed" => FailMode::Closed,
            _ => return Err(bad("fail_mode must be open or closed")),
        };
    }
    if let Some(v6) = &req.ipv6_mode {
        s.ipv6_mode = match v6.trim() {
            "block_lan_leak" | "block-lan-leak" => Ipv6Mode::BlockLanLeak,
            "tunnel" => Ipv6Mode::Tunnel,
            _ => return Err(bad("ipv6_mode must be block_lan_leak or tunnel")),
        };
    }
    if let Some(edns) = req.enforce_dns {
        s.enforce_dns = edns;
    }
    if let Some(l2m) = req.allow_lan_to_mesh {
        s.allow_lan_to_mesh = l2m;
    }
    if let Some(modem) = &req.modem_ui_ip {
        let t = modem.trim();
        s.modem_ui_ip = if t.is_empty() {
            None
        } else {
            Some(
                t.parse::<Ipv4Addr>()
                    .map_err(|_err| bad("invalid modem_ui_ip IPv4 address"))?,
            )
        };
    }
    if let Some(dns) = &req.upstream_dns {
        s.upstream_dns = parse_upstream_dns(dns)?;
    }

    s.save(state_dir).map_err(|err| BackendError::Internal {
        message: format!("saving edge.json: {err}"),
    })?;
    Ok(ActionOutcome {
        message: format!(
            "saved Edge Shield settings (mode={}, wan={}, lan={}, lan_cidr={}, fail_mode={}); \
             restart hopakd to apply interface or mode changes",
            s.mode,
            printable(&s.wan_if),
            printable(&s.lan_if),
            s.lan_cidr,
            s.fail_mode
        ),
        roster_serial: None,
        details: vec![format!("path: {}/edge.json", state_dir.display())],
    })
}

fn import_and_save_ext(state_dir: &Path, req: &EdgeExtAddRequest) -> Result<ActionOutcome, BackendError> {
    ensure_state_dir(state_dir).map_err(map_anyhow)?;
    let (profile, secret) =
        import_wireguard_conf(req.name.trim(), &req.config).map_err(|err| BackendError::InvalidRequest {
            message: format!("invalid WireGuard .conf: {err}"),
        })?;
    save_external_wg_secret(state_dir, &profile.name, &secret).map_err(|err| BackendError::Internal {
        message: format!("sealing external WireGuard secret: {err}"),
    })?;
    let mut settings = EdgeSettings::load(state_dir).unwrap_or_default();
    settings.ext_exits.retain(|e| e.name != profile.name);
    let summary = format!(
        "imported external WireGuard exit ext:{} (endpoint={}, address={}/32)",
        printable(&profile.name),
        printable(&profile.endpoint),
        profile.address_v4
    );
    settings.ext_exits.push(ExternalExitProfile { ..profile });
    settings.save(state_dir).map_err(|err| BackendError::Internal {
        message: format!("saving edge.json: {err}"),
    })?;
    Ok(ActionOutcome {
        message: summary,
        roster_serial: None,
        details: vec![format!(
            "sealed 0600 key under {}/ext-exits/",
            state_dir.display()
        )],
    })
}

fn remove_ext(state_dir: &Path, name: &str) -> Result<ActionOutcome, BackendError> {
    let _validated = ExitTarget::external(name).map_err(|_err| BackendError::InvalidRequest {
        message: format!("invalid external exit profile name {name:?}"),
    })?;
    let mut settings = EdgeSettings::load(state_dir).unwrap_or_default();
    let before = settings.ext_exits.len();
    settings.ext_exits.retain(|e| e.name != name);
    delete_external_wg_secret(state_dir, name).map_err(|err| BackendError::Internal {
        message: format!("removing external WireGuard secret: {err}"),
    })?;
    if settings.ext_exits.len() < before {
        settings.save(state_dir).map_err(|err| BackendError::Internal {
            message: format!("saving edge.json: {err}"),
        })?;
        Ok(ActionOutcome {
            message: format!("removed external WireGuard exit ext:{}", printable(name)),
            roster_serial: None,
            details: vec![],
        })
    } else {
        Err(BackendError::NotFound {
            message: format!("external exit ext:{} was not configured", printable(name)),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    use hopak_proto::write_wg_key;
    use hopak_trust::WgSecretKey;
    use hopak_web::backend::{AdminBackend as _, HubTunnelUpdateRequest};
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    use super::*;
    use crate::args::Paths;

    fn test_backend(dir: &Path) -> HopakAdminBackend {
        let paths = Paths {
            agent_socket: dir.join("agent.sock"),
            coord_socket: dir.join("coord.sock"),
            admin_dir: dir.join("admin"),
        };
        HopakAdminBackend::new(paths, Duration::from_mins(5)).with_state_dir(dir.join("state"))
    }

    fn wg_b64(bytes: &[u8; 32]) -> String {
        let mut s = String::new();
        write_wg_key(bytes, &mut s);
        s
    }

    #[tokio::test]
    async fn tunnel_edge_ext_wg_and_feeds_persist_atomically_without_secret_leaks() {
        let tmp = tempdir().unwrap();
        let backend = test_backend(tmp.path());

        // 1. Tunnel settings round-trip and validation.
        let out = backend
            .hub_tunnel_set(HubTunnelUpdateRequest {
                quic_port: Some(52_822),
                pq_kem: Some("mlkem1024".to_owned()),
                tcp_fallback: Some("auto".to_owned()),
                tcp_fallback_listen_mode: Some("on".to_owned()),
                defense_mode: Some("enforce".to_owned()),
                defense_allow: Some(vec!["192.0.2.0/24".to_owned()]),
                ..HubTunnelUpdateRequest::default()
            })
            .await
            .unwrap();
        assert!(out.message.contains("saved tunnel settings"), "{out:?}");
        let saved_settings = fs::read_to_string(backend.state_dir().join("settings")).unwrap();
        assert!(saved_settings.contains("quic_port = 52822"), "{saved_settings}");
        assert!(
            saved_settings.contains("tcp_fallback_listen = true"),
            "{saved_settings}"
        );
        assert!(saved_settings.contains("192.0.2.0/24"), "{saved_settings}");

        // Port 0 must fail validation without corrupting existing file.
        assert!(
            backend
                .hub_tunnel_set(HubTunnelUpdateRequest {
                    quic_port: Some(0),
                    ..HubTunnelUpdateRequest::default()
                })
                .await
                .is_err(),
            "port 0 must fail"
        );

        // 2. Edge setup persists `edge.json` cleanly.
        let edge_out = backend
            .hub_edge_setup(HubEdgeSetupRequest {
                mode: Some("enforce".to_owned()),
                wan_if: Some("eth0".to_owned()),
                lan_if: Some("eth1".to_owned()),
                lan_cidr: Some("192.0.2.0/24".to_owned()),
                lan_gw_ip: Some("192.0.2.1".to_owned()),
                fail_mode: Some("closed".to_owned()),
                upstream_dns: Some(vec!["198.51.100.53".to_owned()]),
                ..HubEdgeSetupRequest::default()
            })
            .await
            .unwrap();
        assert!(edge_out.message.contains("mode=enforce"), "{edge_out:?}");

        // 3. External WireGuard `.conf` import seals key at 0600 and omits secret from edge.json.
        let client_sk = WgSecretKey::from_bytes(&[0x21; 32]);
        let peer_pk = WgSecretKey::from_bytes(&[0x42; 32]).public_key();
        let sk_b64 = wg_b64(client_sk.expose_bytes());
        let pk_b64 = wg_b64(peer_pk.as_bytes());
        let conf = format!(
            "[Interface]\nPrivateKey = {sk_b64}\nAddress = 198.51.100.77/32\n\
             [Peer]\nPublicKey = {pk_b64}\nEndpoint = 203.0.113.88:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let ext_res = backend
            .hub_edge_ext_add(EdgeExtAddRequest {
                name: "trunk-eu".to_owned(),
                config: Zeroizing::new(conf),
            })
            .await
            .unwrap();
        assert!(ext_res.message.contains("ext:trunk-eu"), "{ext_res:?}");

        let key_file = backend.state_dir().join("ext-exits/trunk-eu.key");
        let meta = fs::symlink_metadata(&key_file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let edge_json_text = fs::read_to_string(backend.state_dir().join("edge.json")).unwrap();
        assert!(edge_json_text.contains("trunk-eu"), "{edge_json_text}");
        assert!(
            !edge_json_text.contains(&sk_b64),
            "private key must never appear in edge.json"
        );

        // 4. Curated Threat-IP preset enable/disable works; unknown preset rejected.
        let feed_on = backend
            .hub_edge_feeds(EdgeFeedsActionRequest {
                action: "enable".to_owned(),
                preset: Some("tier1".to_owned()),
            })
            .await
            .unwrap();
        assert!(feed_on.message.contains("Tier-1"), "{feed_on:?}");

        assert!(
            backend
                .hub_edge_feeds(EdgeFeedsActionRequest {
                    action: "enable".to_owned(),
                    preset: Some("evil-ssrf-feed".to_owned()),
                })
                .await
                .is_err(),
            "unknown preset must fail"
        );

        // 5. Removing external WG exit deletes key file and removes profile.
        backend.hub_edge_ext_rm("trunk-eu".to_owned()).await.unwrap();
        assert!(!key_file.exists());
    }
}
