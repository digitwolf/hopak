//! Live hub configuration, onboarding (`init` / `join`), peer-hub member inspection, `hpk0` key
//! rotation (`rekey`), persistent tunnel/PQC settings, and UDP `netcheck` probes for `hopak-web`.

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::time::Instant;

use hopak_core::edge::EdgeMode;
use hopak_keystore::AuthoritySigner as _;
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopak_proto::{JoinToken, NodeId, Roles, SigPublicKey};
use hopak_trust::{EnrolFingerprint, Passphrase, SealParams};
use hopak_web::backend::{
    ActionOutcome, HubConfigSnapshot, HubEdgeConfig, HubInitRequest, HubInitResult, HubJoinRequest,
    HubJoinResult, HubMemberConfig, HubNetcheckRequest, HubRekeyRequest, HubTunnelConfig,
    HubTunnelUpdateRequest,
};
use hopak_web::error::BackendError;
use hopak_web::perms::VaultScope;
use hopakd::defense::parse_allow_list;
use hopakd::edge::config::EdgeSettings;
use hopakd::text::hex;
use hopakd::{DefenseOverrides, LocalClient, StateDir, TunnelOverrides, TunnelSettings, compiled_backends};
use serde_json::Value;

use crate::args::{InitArgs, NetcheckArgs, RekeyArgs};
use crate::authority::AdminDir;
use crate::roster::Base;
use crate::runner::{Clock, Random};
use crate::untrusted::printable;
use crate::web_backend::{HopakAdminBackend, app_ips_for, build_address_plan, map_anyhow, split_lines};
use crate::{admin, edge, edge_feeds, netcheck, rekey, status};

struct DiskHubState {
    has_authority_key: bool,
    custody: crate::authority::CustodyInfo,
    tpm_available: bool,
    pub_key: Option<SigPublicKey>,
    tunnel: TunnelSettings,
    has_disk_tunnel_settings: bool,
    edge: EdgeSettings,
    feed_presets: Vec<Value>,
}

fn load_disk_hub_state(admin_dir: &Path, state_dir: &Path) -> DiskHubState {
    let adir = AdminDir::new(admin_dir);
    let sdir = StateDir::new(state_dir);
    DiskHubState {
        has_authority_key: adir.has_key(),
        custody: adir.custody_info(),
        tpm_available: hopak_keystore::tpm_hardware_available(),
        pub_key: adir.public_key().ok().flatten(),
        has_disk_tunnel_settings: fs::File::open(state_dir.join("settings")).is_ok(),
        tunnel: TunnelSettings::resolve(&sdir, &TunnelOverrides::default()).unwrap_or_default(),
        edge: EdgeSettings::load(state_dir).unwrap_or_default(),
        feed_presets: edge_feeds::collect_preset_rows(state_dir),
    }
}

impl HopakAdminBackend {
    pub(crate) async fn hub_config_impl(&self) -> Result<HubConfigSnapshot, BackendError> {
        let status_doc =
            status::fetch(&self.paths().agent_socket)
                .await
                .map_err(|err| BackendError::Unavailable {
                    message: format!("local agent unreachable: {err:#}"),
                })?;

        let admin_dir = self.paths().admin_dir.clone();
        let state_dir = self.state_dir().to_path_buf();
        let disk = tokio::task::spawn_blocking(move || load_disk_hub_state(&admin_dir, &state_dir))
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?;

        let (has_authority_key, authority_custody, authority_algorithm, pub_key) =
            self.merge_signer_authority_meta(&disk).await;

        let initialised = status_doc
            .pointer("/node/initialised")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let members = match pub_key.filter(|_| initialised) {
            Some(pk) => match self.verified_members(pk, &status_doc).await {
                Some(list) => list,
                None => fallback_members_from_status(&status_doc),
            },
            None => fallback_members_from_status(&status_doc),
        };

        let edge_live = if disk.edge.mode != EdgeMode::Off || status_doc.get("edge").is_some() {
            edge::call_edge_json(&self.paths().agent_socket, Req::EdgeStatus(wire::EdgeStatus {}))
                .await
                .ok()
                .or_else(|| status_doc.get("edge").cloned())
        } else {
            None
        };

        Ok(HubConfigSnapshot {
            initialised,
            has_authority_key,
            tpm_available: disk.tpm_available,
            authority_custody,
            authority_algorithm,
            node_id: status_doc
                .pointer("/node/node_id")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok()),
            hub_name: status_doc
                .pointer("/node/name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            mesh_id: status_doc
                .pointer("/node/mesh_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            mesh4: status_doc
                .pointer("/roster/mesh4")
                .and_then(Value::as_str)
                .map(str::to_owned),
            dns_suffix: status_doc
                .pointer("/dns/suffix")
                .and_then(Value::as_str)
                .unwrap_or("mesh.internal")
                .to_owned(),
            roster_serial: status_doc.pointer("/roster/serial").and_then(Value::as_u64),
            enrolment: status_doc.get("enrolment").filter(|v| !v.is_null()).cloned(),
            coordinator: status_doc.get("coordinator").filter(|v| !v.is_null()).cloned(),
            members,
            tunnel: build_tunnel_config(&disk.tunnel, disk.has_disk_tunnel_settings, &status_doc),
            edge: HubEdgeConfig {
                settings: disk.edge.to_json(),
                live: edge_live,
                feed_presets: disk.feed_presets,
            },
        })
    }

    async fn merge_signer_authority_meta(
        &self,
        disk: &DiskHubState,
    ) -> (bool, Option<String>, Option<String>, Option<SigPublicKey>) {
        let signer_meta = if let Some(client) = self.signer_client() {
            client.status("web:hub-config").await.ok()
        } else {
            None
        };
        if let Some((st, signer_pk)) = signer_meta {
            let has_key = disk.has_authority_key || st.custody_mode != "none" || signer_pk.is_some();
            let custody_mode = if st.custody_mode == "none" {
                Some(disk.custody.mode.as_str().to_owned())
            } else {
                Some(st.custody_mode)
            };
            let algorithm = st.algorithm.or_else(|| disk.custody.algorithm_name());
            (
                has_key,
                custody_mode,
                algorithm,
                signer_pk.or_else(|| disk.pub_key.clone()),
            )
        } else {
            (
                disk.has_authority_key,
                Some(disk.custody.mode.as_str().to_owned()),
                disk.custody.algorithm_name(),
                disk.pub_key.clone(),
            )
        }
    }

    async fn verified_members(
        &self,
        pub_key: SigPublicKey,
        status_doc: &Value,
    ) -> Option<Vec<HubMemberConfig>> {
        let mut agent = LocalClient::connect(&self.paths().agent_socket).await.ok()?;
        let (mesh_pair, update) = admin::fetch(&mut agent).await.ok()?;
        let (mesh, me) = mesh_pair?;
        let base = Base::verify(mesh, pub_key, update).ok()?;
        let roster = base.roster();
        let plan = roster.address_plan();

        Some(
            roster
                .members()
                .iter()
                .map(|m| {
                    let id = m.node_id();
                    let raw_id = u16::from(id);
                    let (app4, app6) = match plan.app(id) {
                        Ok((v4, v6)) => (Some(v4.to_string()), Some(v6.to_string())),
                        Err(_) => (None, None),
                    };
                    let allowed_exits = m
                        .allowed_exits()
                        .iter()
                        .map(|&exit_id| {
                            roster
                                .members()
                                .iter()
                                .find(|cand| cand.node_id() == exit_id)
                                .map_or_else(
                                    || format!("node:{}", u16::from(exit_id)),
                                    |cand| cand.name().to_string(),
                                )
                        })
                        .collect();
                    let tele = lookup_peer_telemetry(status_doc, raw_id);
                    let rec = base.state().record(id).map(hopak_trust::Verified::object);
                    HubMemberConfig {
                        node_id: raw_id,
                        name: m.name().to_string(),
                        is_self: id == me,
                        app4,
                        app6,
                        roles: role_names(m.roles()),
                        tags: m.tags().iter().map(ToString::to_string).collect(),
                        static_endpoints: m.static_endpoints().iter().map(ToString::to_string).collect(),
                        spoke_endpoint: m.spoke_endpoint().map(ToString::to_string),
                        allowed_exits,
                        path: tele.path,
                        path_detail: tele.path_detail,
                        live_endpoint: tele.live_endpoint,
                        handshake_age_s: tele.handshake_age_s,
                        rx_bytes: tele.rx_bytes,
                        tx_bytes: tele.tx_bytes,
                        gossip_live: if id == me { true } else { tele.gossip_live },
                        gossip_serial: if id == me {
                            Some(roster.serial().get())
                        } else {
                            tele.gossip_serial
                        },
                        has_gateway_record: rec.is_some_and(|r| r.gateway().is_some()),
                        has_gw_quic_spki: rec.is_some_and(|r| r.gw_quic_spki_commit().is_some()),
                    }
                })
                .collect(),
        )
    }

    pub(crate) async fn hub_init_impl(
        &self,
        scope: &VaultScope,
        req: HubInitRequest,
    ) -> Result<HubInitResult, BackendError> {
        let mock_tpm = AdminDir::new(&self.paths().admin_dir)
            .mock_tpm_srk_path()
            .exists();
        let tpm_avail = if mock_tpm {
            true
        } else {
            tokio::task::spawn_blocking(hopak_keystore::tpm_hardware_available)
                .await
                .unwrap_or(false)
        };
        let custody = resolve_hub_init_custody(&req, tpm_avail, mock_tpm)?;
        let args = InitArgs {
            name: req.name.trim().to_owned(),
            endpoint: req.endpoint.trim().to_owned(),
            software: matches!(custody, admin::InitCustody::SoftwareHybrid { .. }),
            tpm_pin: matches!(custody, admin::InitCustody::Tpm { pin: Some(_), .. }),
            legacy_ed25519: false,
            mock_tpm_state: mock_tpm,
            passphrase_file: None,
        };
        let mut out = Vec::new();
        let clock = Clock::system();
        let (signer, mesh, mesh4, endpoint, serial) =
            admin::init_with_custody(self.paths(), &args, custody, &Random::system(), &clock, &mut out)
                .await
                .map_err(map_anyhow)?;
        let custody_info = crate::authority::CustodyInfo {
            mode: signer.custody_mode(),
            algorithm: Some(signer.public_key().alg()),
        };
        let authority = self
            .local_vault()
            .unlock(scope, signer, custody_info, Instant::now());
        Ok(HubInitResult {
            name: args.name,
            mesh_id: hex(mesh.as_bytes()),
            mesh4: mesh4.to_string(),
            endpoint: endpoint.to_string(),
            roster_serial: serial.get(),
            authority,
            details: split_lines(&out),
        })
    }

    pub(crate) async fn hub_join_impl(&self, req: HubJoinRequest) -> Result<HubJoinResult, BackendError> {
        let trimmed = req.token.trim();
        // `TokenError` never contains any bytes or substrings of the secret token (`hopak-proto::token`).
        let token: JoinToken = trimmed.parse().map_err(|err| BackendError::InvalidRequest {
            message: format!("invalid join token: {err}"),
        })?;
        let mut agent = LocalClient::connect(&self.paths().agent_socket)
            .await
            .map_err(|err| BackendError::Unavailable {
                message: format!("local agent unreachable: {err:#}"),
            })?;
        let wire_req = wire::LocalRequest::from(Req::Join(wire::LocalJoin {
            token: trimmed.to_owned(),
        }));
        let reply = agent.request(&wire_req).await;
        drop(wire_req);
        let reply = reply.map_err(|err| BackendError::Unavailable {
            message: format!("handing join token to local agent: {err:#}"),
        })?;
        let identity = match reply.reply {
            Some(Reply::JoinStarted(started)) => SigPublicKey::try_from(started.identity_pub.as_slice())
                .map_err(|err| BackendError::Internal {
                    message: format!("invalid agent identity key: {err}"),
                })?,
            Some(Reply::Notice(notice)) => {
                return Err(BackendError::InvalidRequest {
                    message: format!("local agent refused token: {}", printable(&notice.text)),
                });
            }
            other => {
                return Err(BackendError::Internal {
                    message: format!("unexpected reply from local agent: {other:?}"),
                });
            }
        };
        let fingerprint = EnrolFingerprint::of(token.mesh_id(), token.node_id(), &identity);
        Ok(HubJoinResult {
            node_id: token.node_id().get(),
            coordinator_id: token.coordinator().node_id().get(),
            mesh_id: hex(token.mesh_id().as_bytes()),
            fingerprint: fingerprint.to_string(),
            not_after: token.not_after().as_secs(),
            details: vec![
                format!("enrolment fingerprint: {fingerprint}"),
                "confirm this fingerprint on your primary hub (`Members` tab or `hopak admin confirm`)"
                    .to_owned(),
            ],
        })
    }

    pub(crate) async fn hub_rekey_impl(&self, req: HubRekeyRequest) -> Result<ActionOutcome, BackendError> {
        let (announce, commit) = match req.phase.as_deref().map(str::trim) {
            None | Some("" | "rotate") => (false, false),
            Some("announce") => (true, false),
            Some("commit") => (false, true),
            Some(other) => {
                return Err(BackendError::InvalidRequest {
                    message: format!("unknown rekey phase {other:?}; expected rotate, announce, or commit"),
                });
            }
        };
        let mut out = Vec::new();
        rekey::run(
            self.paths(),
            &RekeyArgs {
                announce,
                commit,
                force: req.force,
            },
            &mut out,
        )
        .await
        .map_err(map_anyhow)?;
        let lines = split_lines(&out);
        Ok(ActionOutcome {
            message: lines
                .first()
                .cloned()
                .unwrap_or_else(|| "mesh key rotation completed".to_owned()),
            roster_serial: None,
            details: lines,
        })
    }

    pub(crate) async fn hub_tunnel_set_impl(
        &self,
        req: HubTunnelUpdateRequest,
    ) -> Result<ActionOutcome, BackendError> {
        let state_dir = self.state_dir().to_path_buf();
        tokio::task::spawn_blocking(move || apply_and_store_tunnel(&state_dir, req))
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?
    }

    pub(crate) async fn hub_netcheck_impl(&self, req: HubNetcheckRequest) -> Result<Value, BackendError> {
        let timeout = req.timeout_s.unwrap_or(NetcheckArgs::TIMEOUT_S).clamp(1, 10);
        let probes: Vec<String> = req
            .probes
            .into_iter()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect();
        Ok(netcheck::collect(
            self.paths(),
            &NetcheckArgs {
                json: true,
                timeout,
                probes,
            },
        )
        .await)
    }
}

#[derive(Default)]
struct PeerTelemetry {
    path: Option<String>,
    path_detail: Option<String>,
    live_endpoint: Option<String>,
    handshake_age_s: Option<u64>,
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
    gossip_live: bool,
    gossip_serial: Option<u64>,
}

fn lookup_peer_telemetry(status_doc: &Value, node_id: u16) -> PeerTelemetry {
    let id_u64 = u64::from(node_id);
    let mut out = PeerTelemetry::default();
    if let Some(dev_peer) = status_doc
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|d| d.get("device").and_then(Value::as_str) == Some("hpk0"))
        .flat_map(|d| d.get("peers").and_then(Value::as_array).into_iter().flatten())
        .find(|p| p.get("node_id").and_then(Value::as_u64) == Some(id_u64))
    {
        out.live_endpoint = dev_peer
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.handshake_age_s = dev_peer.get("handshake_age_s").and_then(Value::as_u64);
        out.rx_bytes = dev_peer.get("rx_bytes").and_then(Value::as_u64);
        out.tx_bytes = dev_peer.get("tx_bytes").and_then(Value::as_u64);
        out.path = dev_peer.get("path").and_then(Value::as_str).map(str::to_owned);
        out.path_detail = dev_peer
            .get("path_detail")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    if out.path.is_none()
        && let Some(path_peer) = status_doc
            .pointer("/paths/peers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|p| p.get("node_id").and_then(Value::as_u64) == Some(id_u64))
    {
        out.path = path_peer
            .get("state")
            .or_else(|| path_peer.get("path"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.path_detail = path_peer.get("detail").and_then(Value::as_str).map(str::to_owned);
    }
    if let Some(gp) = status_doc
        .pointer("/gossip/peers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|p| p.get("node_id").and_then(Value::as_u64) == Some(id_u64))
    {
        out.gossip_live = gp.get("live").and_then(Value::as_bool).unwrap_or(false);
        out.gossip_serial = gp.get("serial").and_then(Value::as_u64);
    }
    out
}

fn parse_role_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split([',', '+']))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) => parse_role_str(Some(s)),
        _ => Vec::new(),
    }
}

fn parse_string_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn member_from_roster_entry(
    entry: &Value,
    self_id: Option<u16>,
    roster_serial: Option<u64>,
    plan: Option<&hopak_proto::AddressPlan>,
    status_doc: &Value,
) -> Option<HubMemberConfig> {
    let id = entry
        .get("node_id")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())?;
    let is_self = self_id == Some(id);
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .map_or_else(|| format!("node:{id}"), str::to_owned);
    let (app4, app6) = app_ips_for(plan, Some(u64::from(id)));
    let tele = lookup_peer_telemetry(status_doc, id);
    Some(HubMemberConfig {
        node_id: id,
        name,
        is_self,
        app4,
        app6,
        roles: parse_role_list(entry.get("roles")),
        tags: parse_string_list(entry.get("tags")),
        static_endpoints: parse_string_list(entry.get("static_endpoints")),
        spoke_endpoint: entry
            .get("spoke_endpoint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        allowed_exits: parse_string_list(entry.get("allowed_exits")),
        path: tele.path,
        path_detail: tele.path_detail,
        live_endpoint: tele.live_endpoint,
        handshake_age_s: tele.handshake_age_s,
        rx_bytes: tele.rx_bytes,
        tx_bytes: tele.tx_bytes,
        gossip_live: if is_self { true } else { tele.gossip_live },
        gossip_serial: if is_self {
            roster_serial
        } else {
            tele.gossip_serial
        },
        has_gateway_record: entry
            .get("has_gateway_record")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_gw_quic_spki: entry
            .get("has_gw_quic_spki")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn fallback_members_from_status(status_doc: &Value) -> Vec<HubMemberConfig> {
    let plan = build_address_plan(status_doc);
    let self_id = status_doc
        .pointer("/node/node_id")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    let roster_serial = status_doc.pointer("/roster/serial").and_then(Value::as_u64);

    // Prefer the full verified roster member list exported by `hopakd` so every member (including
    // newly confirmed hubs without a NodeRecord yet) retains exact roles, tags, static endpoints,
    // spoke endpoint, and allowed exits even when `hopak-web` has no local `authority.pub`.
    if let Some(entries) = status_doc
        .pointer("/roster/member_entries")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
    {
        return entries
            .iter()
            .filter_map(|entry| {
                member_from_roster_entry(entry, self_id, roster_serial, plan.as_ref(), status_doc)
            })
            .collect();
    }

    let mut out = Vec::new();
    if let Some(self_id) = self_id
        && let Some(name) = status_doc.pointer("/node/name").and_then(Value::as_str)
    {
        let (app4, app6) = app_ips_for(plan.as_ref(), Some(u64::from(self_id)));
        out.push(HubMemberConfig {
            node_id: self_id,
            name: name.to_owned(),
            is_self: true,
            app4,
            app6,
            roles: parse_role_list(status_doc.pointer("/node/roles")),
            tags: parse_string_list(status_doc.pointer("/node/tags")),
            static_endpoints: parse_string_list(status_doc.pointer("/node/static_endpoints")),
            spoke_endpoint: status_doc
                .pointer("/node/spoke_endpoint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            allowed_exits: parse_string_list(status_doc.pointer("/node/allowed_exits")),
            path: None,
            path_detail: None,
            live_endpoint: None,
            handshake_age_s: None,
            rx_bytes: None,
            tx_bytes: None,
            gossip_live: true,
            gossip_serial: roster_serial,
            has_gateway_record: status_doc
                .pointer("/node/gateway_key")
                .and_then(Value::as_str)
                .is_some(),
            has_gw_quic_spki: false,
        });
    }
    for peer in status_doc
        .pointer("/netmap/peers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(member) = member_from_netmap_peer(peer, plan.as_ref(), status_doc) {
            out.push(member);
        }
    }
    out
}

fn member_from_netmap_peer(
    peer: &Value,
    plan: Option<&hopak_proto::AddressPlan>,
    status_doc: &Value,
) -> Option<HubMemberConfig> {
    if peer.get("kind").and_then(Value::as_str) != Some("member") {
        return None;
    }
    let pid = peer
        .get("node_id")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())?;
    let name = peer
        .get("name")
        .and_then(Value::as_str)
        .map_or_else(|| format!("node:{pid}"), str::to_owned);
    let (app4, app6) = app_ips_for(plan, Some(u64::from(pid)));
    let tele = lookup_peer_telemetry(status_doc, pid);
    Some(HubMemberConfig {
        node_id: pid,
        name,
        is_self: false,
        app4,
        app6,
        roles: parse_role_list(peer.get("roles")),
        tags: parse_string_list(peer.get("tags")),
        static_endpoints: parse_string_list(peer.get("static_endpoints")),
        spoke_endpoint: peer
            .get("spoke_endpoint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        allowed_exits: parse_string_list(peer.get("allowed_exits")),
        path: tele.path,
        path_detail: tele.path_detail,
        live_endpoint: tele.live_endpoint,
        handshake_age_s: tele.handshake_age_s,
        rx_bytes: tele.rx_bytes,
        tx_bytes: tele.tx_bytes,
        gossip_live: tele.gossip_live,
        gossip_serial: tele.gossip_serial,
        has_gateway_record: false,
        has_gw_quic_spki: false,
    })
}

fn role_names(roles: Roles) -> Vec<String> {
    parse_role_str(Some(&roles.to_string()))
}

fn parse_role_str(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split([',', '+'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
        .map(str::to_owned)
        .collect()
}

fn build_tunnel_config(ts: &TunnelSettings, has_disk_settings: bool, status_doc: &Value) -> HubTunnelConfig {
    let u16_at = |ptr: &str, fallback: u16| -> u16 {
        status_doc
            .pointer(ptr)
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(fallback)
    };
    let live_str = |ptr: &str, disk: String| -> String {
        if has_disk_settings {
            disk
        } else {
            status_doc
                .pointer(ptr)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or(disk)
        }
    };
    let live_u16 = |ptr: &str, disk: u16| -> u16 {
        if has_disk_settings {
            disk
        } else {
            u16_at(ptr, disk)
        }
    };
    let live_bool = |ptr: &str, disk: bool| -> bool {
        if has_disk_settings {
            disk
        } else {
            status_doc.pointer(ptr).and_then(Value::as_bool).unwrap_or(disk)
        }
    };
    let listen_mode = match ts.tcp_fallback_listen {
        None => "auto",
        Some(true) => "on",
        Some(false) => "off",
    };
    HubTunnelConfig {
        compiled_backends: live_str("/tunnel/compiled_backends", compiled_backends().to_string()),
        backend: live_str("/tunnel/backend", ts.backend.to_string()),
        gw_backend: live_str("/tunnel/gw_backend", ts.gw_backend.to_string()),
        protocols: live_str("/tunnel/protocols", ts.protocols.to_string()),
        wg_port: u16_at("/node/wg_port", 51_821),
        gw_port: u16_at("/node/gw_port", 51_820),
        quic_port: live_u16("/tunnel/quic_port", ts.quic_port),
        gw_quic_port: live_u16("/tunnel/gw_quic_port", ts.gw_quic_port),
        cert_mode: live_str("/tunnel/cert_mode", ts.cert_mode.to_string()),
        owner_ca_configured: live_bool("/tunnel/owner_ca_configured", ts.owner_ca_configured()),
        pq_kem: live_str("/tunnel/pq_kem", ts.pq_kem.to_string()),
        pq_sig: live_str("/tunnel/pq_sig", ts.pq_sig.to_string()),
        congestion: live_str("/tunnel/congestion", ts.congestion.to_string()),
        tcp_fallback: live_str("/tunnel/tcp_fallback", ts.tcp_fallback.to_string()),
        tcp_fallback_port: live_u16("/tunnel/tcp_fallback_port", ts.tcp_fallback_port),
        tcp_fallback_listen_mode: listen_mode.to_owned(),
        tcp_fallback_sni: live_str("/tunnel/tcp_fallback_sni", ts.tcp_fallback_sni.clone()),
        defense_mode: live_str("/defense/mode", ts.defense.mode.to_string()),
        defense_notrack: live_str("/defense/notrack", ts.defense.notrack.to_string()),
        defense_allow_lan: live_bool("/defense/allow_lan", ts.defense.allow_lan),
        defense_allow: ts.defense.allow.iter().map(ToString::to_string).collect(),
        defense_ban_ttl_s: ts.defense.ban_ttl_s,
        defense_ban_threshold: ts.defense.ban_threshold,
        defense_flood_sources: ts.defense.flood_sources,
        mesh_key: status_doc
            .pointer("/node/mesh_key")
            .and_then(Value::as_str)
            .map(str::to_owned),
        next_mesh_key: status_doc
            .pointer("/node/next_mesh_key")
            .and_then(Value::as_str)
            .map(str::to_owned),
        mesh_key_lifecycle: status_doc
            .pointer("/node/mesh_key_lifecycle")
            .and_then(Value::as_str)
            .map(str::to_owned),
        mesh_key_issued_at: status_doc
            .pointer("/node/mesh_key_issued_at")
            .and_then(Value::as_u64),
        mesh_key_rotation_due_at: status_doc
            .pointer("/node/mesh_key_rotation_due_at")
            .and_then(Value::as_u64),
        mesh_key_expires_at: status_doc
            .pointer("/node/mesh_key_expires_at")
            .and_then(Value::as_u64),
    }
}

fn build_tunnel_overrides(
    base: &TunnelSettings,
    req: HubTunnelUpdateRequest,
    ca_path: Option<std::path::PathBuf>,
    leaf_path: Option<std::path::PathBuf>,
) -> Result<TunnelOverrides, BackendError> {
    let invalid = |msg: String| BackendError::InvalidRequest { message: msg };
    let listen_override = match req.tcp_fallback_listen_mode.as_deref().map(str::trim) {
        None => base.tcp_fallback_listen,
        Some("auto" | "") => None,
        Some("on" | "true") => Some(true),
        Some("off" | "false") => Some(false),
        Some(other) => {
            return Err(invalid(format!(
                "invalid tcp_fallback_listen_mode {other:?}; expected auto, on, or off"
            )));
        }
    };
    let allow_entries = match &req.defense_allow {
        Some(items) => parse_allow_list(&items.join(",")).map_err(|e| invalid(e.to_string()))?,
        None => base.defense.allow.clone(),
    };
    let pick = |opt: &Option<String>, cur: String| -> String {
        match opt {
            Some(s) => s.trim().to_owned(),
            None => cur,
        }
    };
    Ok(TunnelOverrides {
        backend: Some(
            pick(&req.backend, base.backend.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        gw_backend: Some(
            pick(&req.gw_backend, base.gw_backend.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        protocols: Some(
            pick(&req.protocols, base.protocols.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        quic_port: Some(req.quic_port.unwrap_or(base.quic_port)),
        gw_quic_port: Some(req.gw_quic_port.unwrap_or(base.gw_quic_port)),
        cert_mode: Some(
            pick(&req.cert_mode, base.cert_mode.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        pq_kem: Some(
            pick(&req.pq_kem, base.pq_kem.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        pq_sig: Some(
            pick(&req.pq_sig, base.pq_sig.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        congestion: Some(
            pick(&req.congestion, base.congestion.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        owner_ca_cert: ca_path,
        participant_cert: leaf_path,
        ca_trust: None,
        trusted_roots_dir: None,
        defense: build_defense_overrides(base, &req, allow_entries)?,
        tcp_fallback: Some(
            pick(&req.tcp_fallback, base.tcp_fallback.to_string())
                .parse()
                .map_err(|e: hopak_core::TunnelSettingError| invalid(e.to_string()))?,
        ),
        tcp_fallback_port: Some(req.tcp_fallback_port.unwrap_or(base.tcp_fallback_port)),
        tcp_fallback_listen: listen_override,
        tcp_fallback_sni: Some(
            req.tcp_fallback_sni
                .unwrap_or_else(|| base.tcp_fallback_sni.clone()),
        ),
        ..TunnelOverrides::default()
    })
}

fn build_defense_overrides(
    base: &TunnelSettings,
    req: &HubTunnelUpdateRequest,
    allow: Vec<hopak_core::IpNet>,
) -> Result<DefenseOverrides, BackendError> {
    let invalid = |msg: String| BackendError::InvalidRequest { message: msg };
    Ok(DefenseOverrides {
        mode: Some(match &req.defense_mode {
            Some(s) => s
                .trim()
                .parse()
                .map_err(|e: hopak_core::defense::DefenseSettingError| invalid(e.to_string()))?,
            None => base.defense.mode,
        }),
        notrack: Some(match &req.defense_notrack {
            Some(s) => s
                .trim()
                .parse()
                .map_err(|e: hopak_core::defense::DefenseSettingError| invalid(e.to_string()))?,
            None => base.defense.notrack,
        }),
        allow_lan: Some(req.defense_allow_lan.unwrap_or(base.defense.allow_lan)),
        allow,
        ban_ttl_s: Some(req.defense_ban_ttl_s.unwrap_or(base.defense.ban_ttl_s)),
        ban_threshold: Some(req.defense_ban_threshold.unwrap_or(base.defense.ban_threshold)),
        flood_sources: Some(req.defense_flood_sources.unwrap_or(base.defense.flood_sources)),
    })
}

fn apply_and_store_tunnel(
    state_root: &Path,
    req: HubTunnelUpdateRequest,
) -> Result<ActionOutcome, BackendError> {
    let dir = StateDir::new(state_root);
    let (ca_path, leaf_path) = TunnelSettings::read_cert_paths(&dir);
    let base = TunnelSettings::resolve(&dir, &TunnelOverrides::default()).unwrap_or_default();
    let ov = build_tunnel_overrides(&base, req, ca_path.clone(), leaf_path.clone())?;

    let scratch_dir = StateDir::new(state_root.join(".hopak-web-validate-nonexistent"));
    let validated =
        TunnelSettings::resolve(&scratch_dir, &ov).map_err(|err| BackendError::InvalidRequest {
            message: format!("{err}"),
        })?;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_root)
        .map_err(|err| BackendError::Internal {
            message: format!("creating state directory {}: {err}", state_root.display()),
        })?;
    let cert_refs = match (&ca_path, &leaf_path) {
        (Some(ca), Some(leaf)) => Some((ca.as_path(), leaf.as_path())),
        _ => None,
    };
    validated
        .store(&dir, cert_refs)
        .map_err(|err| BackendError::Internal {
            message: format!("saving tunnel settings: {err}"),
        })?;

    Ok(ActionOutcome {
        message: format!(
            "saved tunnel settings (backend={}, gw_backend={}, protocols={}, pq_kem={}); \
             restart hopakd to apply listener/backend changes",
            validated.backend, validated.gw_backend, validated.protocols, validated.pq_kem
        ),
        roster_serial: None,
        details: vec![format!("path: {}/settings", state_root.display())],
    })
}

impl HopakAdminBackend {
    /// Resolves a member name to its numeric [`NodeId`] via verified roster or live status JSON.
    pub(crate) async fn resolve_member_node_id(&self, name: &str) -> Result<NodeId, BackendError> {
        if let Ok((base, _me)) = self.read_verified_base().await
            && let Some(member) = base.roster().member_by_name(name)
        {
            return Ok(member.node_id());
        }
        let doc =
            status::fetch(&self.paths().agent_socket)
                .await
                .map_err(|err| BackendError::Unavailable {
                    message: format!("local agent unreachable: {err:#}"),
                })?;
        if doc.pointer("/node/name").and_then(Value::as_str) == Some(name)
            && let Some(raw) = doc.pointer("/node/node_id").and_then(Value::as_u64)
            && let Some(id) = u16::try_from(raw).ok().and_then(NodeId::new)
        {
            return Ok(id);
        }
        for peer in doc
            .pointer("/netmap/peers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if peer.get("kind").and_then(Value::as_str) == Some("member")
                && peer.get("name").and_then(Value::as_str) == Some(name)
                && let Some(raw) = peer.get("node_id").and_then(Value::as_u64)
                && let Some(id) = u16::try_from(raw).ok().and_then(NodeId::new)
            {
                return Ok(id);
            }
        }
        Err(BackendError::NotFound {
            message: format!("member {name:?} not found in roster"),
        })
    }
}

fn resolve_hub_init_custody(
    req: &HubInitRequest,
    tpm_avail: bool,
    mock_tpm: bool,
) -> Result<admin::InitCustody, BackendError> {
    let mode_str = req.custody.as_deref().map(str::trim).unwrap_or("auto");
    match mode_str {
        "tpm_pcr_only" => Ok(admin::InitCustody::Tpm {
            pin: None,
            seal_params: SealParams::RFC9106_SECOND,
            mock_tpm_state: mock_tpm,
        }),
        "tpm_pin" => {
            let pin = Passphrase::from_bytes(req.passphrase.as_bytes().to_vec());
            pin.validate_hardware_pin()
                .map_err(|err| BackendError::InvalidRequest {
                    message: format!("invalid TPM owner PIN: {err}"),
                })?;
            Ok(admin::InitCustody::Tpm {
                pin: Some(pin),
                seal_params: SealParams::RFC9106_SECOND,
                mock_tpm_state: mock_tpm,
            })
        }
        "software" => {
            let passphrase = Passphrase::from_bytes(req.passphrase.as_bytes().to_vec());
            if passphrase.len() < 8 {
                return Err(BackendError::InvalidRequest {
                    message: "authority passphrase must be at least 8 characters".to_owned(),
                });
            }
            Ok(admin::InitCustody::SoftwareHybrid {
                passphrase,
                seal_params: SealParams::RFC9106_SECOND,
            })
        }
        "auto" => {
            if tpm_avail && req.passphrase.is_empty() {
                Ok(admin::InitCustody::Tpm {
                    pin: None,
                    seal_params: SealParams::RFC9106_SECOND,
                    mock_tpm_state: mock_tpm,
                })
            } else {
                let passphrase = Passphrase::from_bytes(req.passphrase.as_bytes().to_vec());
                if passphrase.len() < 8 {
                    return Err(BackendError::InvalidRequest {
                        message: "no hardware TPM 2.0 detected; provide a software authority passphrase \
                                  (min 16 characters recommended)"
                            .to_owned(),
                    });
                }
                Ok(admin::InitCustody::SoftwareHybrid {
                    passphrase,
                    seal_params: SealParams::RFC9106_SECOND,
                })
            }
        }
        other => Err(BackendError::InvalidRequest {
            message: format!("unknown custody mode {other:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use hopak_proto::MeshId;
    use serde_json::json;

    use super::*;

    #[test]
    fn fallback_members_reads_full_roster_member_entries_and_live_telemetry() {
        let mesh_id = MeshId::from_bytes([0x55_u8; 32]);
        let doc = json!({
            "node": {
                "initialised": true,
                "node_id": 1,
                "name": "hub",
                "mesh_id": hex(mesh_id.as_bytes()),
                "roles": "coordinator, gateway",
            },
            "roster": {
                "serial": 7,
                "mesh4": "100.80.7.0/24",
                "member_entries": [
                    {
                        "node_id": 1,
                        "name": "hub",
                        "roles": "coordinator+gateway",
                        "tags": ["core", "home"],
                        "static_endpoints": ["198.51.100.10:51821"],
                        "spoke_endpoint": "198.51.100.10:51820",
                        "allowed_exits": ["hub-eu"],
                    },
                    {
                        "node_id": 2,
                        "name": "hub-eu",
                        "roles": "relay+exit",
                        "tags": ["eu"],
                        "static_endpoints": ["203.0.113.20:51821", "[2001:db8::20]:51821"],
                        "spoke_endpoint": null,
                        "allowed_exits": [],
                    }
                ]
            },
            "devices": [{
                "device": "hpk0",
                "peers": [{
                    "node_id": 2,
                    "endpoint": "203.0.113.20:51822",
                    "path": "direct",
                    "handshake_age_s": 5,
                    "rx_bytes": 1000,
                    "tx_bytes": 2000,
                }]
            }]
        });

        let members = fallback_members_from_status(&doc);
        assert_eq!(members.len(), 2);
        let self_m = &members[0];
        assert!(self_m.is_self);
        assert_eq!(self_m.name, "hub");
        assert_eq!(self_m.roles, ["coordinator", "gateway"]);
        assert_eq!(self_m.tags, ["core", "home"]);
        assert_eq!(self_m.static_endpoints, ["198.51.100.10:51821"]);
        assert_eq!(self_m.spoke_endpoint.as_deref(), Some("198.51.100.10:51820"));
        assert_eq!(self_m.allowed_exits, ["hub-eu"]);

        let peer = &members[1];
        assert!(!peer.is_self);
        assert_eq!(peer.name, "hub-eu");
        assert_eq!(peer.roles, ["relay", "exit"]);
        assert_eq!(peer.tags, ["eu"]);
        assert_eq!(
            peer.static_endpoints,
            ["203.0.113.20:51821", "[2001:db8::20]:51821"]
        );
        assert_eq!(peer.live_endpoint.as_deref(), Some("203.0.113.20:51822"));
        assert_eq!(peer.path.as_deref(), Some("direct"));
    }

    #[test]
    fn fallback_members_without_member_entries_does_not_treat_dynamic_first_endpoint_as_static() {
        let mesh_id = MeshId::from_bytes([0x66_u8; 32]);
        let doc = json!({
            "node": {
                "initialised": true,
                "node_id": 1,
                "name": "hub",
                "mesh_id": hex(mesh_id.as_bytes()),
                "roles": "coordinator",
                "tags": ["primary"],
                "static_endpoints": [],
                "allowed_exits": [],
            },
            "roster": { "serial": 2, "mesh4": "100.80.7.0/24" },
            "netmap": {
                "peers": [{
                    "kind": "member",
                    "node_id": 2,
                    "name": "nat-box",
                    "roles": "relay",
                    "tags": ["branch"],
                    "static_endpoints": [],
                    "first_endpoint": "198.51.100.99:44123",
                }]
            }
        });

        let members = fallback_members_from_status(&doc);
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].tags, ["primary"]);
        assert!(members[1].static_endpoints.is_empty(), "{:?}", members[1]);
        assert_eq!(members[1].tags, ["branch"]);
    }

    #[test]
    fn build_tunnel_config_overlays_live_status_when_disk_settings_absent() {
        let doc = json!({
            "tunnel": {
                "backend": "kernel",
                "gw_backend": "kernel",
                "protocols": "wireguard",
                "quic_port": 51900,
                "gw_quic_port": 51901,
                "cert_mode": "owner-ca",
                "owner_ca_configured": true,
                "pq_kem": "x25519-mlkem768",
                "pq_sig": "mldsa65",
                "congestion": "bbr",
                "tcp_fallback": "off",
                "tcp_fallback_port": 8443,
                "tcp_fallback_sni": "edge.example.net",
            },
            "defense": {
                "mode": "monitor",
                "notrack": "never",
                "allow_lan": false,
            }
        });
        let defaults = TunnelSettings::default();
        let live_cfg = build_tunnel_config(&defaults, false, &doc);
        assert_eq!(live_cfg.backend, "kernel");
        assert_eq!(live_cfg.gw_backend, "kernel");
        assert_eq!(live_cfg.protocols, "wireguard");
        assert_eq!(live_cfg.quic_port, 51900);
        assert_eq!(live_cfg.pq_kem, "x25519-mlkem768");
        assert_eq!(live_cfg.defense_mode, "monitor");
        assert!(!live_cfg.defense_allow_lan);

        let disk_cfg = build_tunnel_config(&defaults, true, &doc);
        assert_eq!(disk_cfg.backend, defaults.backend.to_string());
        assert_eq!(disk_cfg.quic_port, defaults.quic_port);
    }
}
