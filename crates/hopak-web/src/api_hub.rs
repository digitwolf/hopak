//! Axum REST API endpoints for configuring the local Hopak hub, its tunnel/PQC data plane,
//! Home Edge Shield, and its connections to peer hubs (`/api/v1/hub/*`).

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::Value;

use crate::api::{ARGON2_BUSY_RETRY_SECS, ApiResult, AppState, audit, authenticate};
use crate::backend::{
    ActionOutcome, AdminBackend, EdgeBypassActionRequest, EdgeDnsActionRequest, EdgeExitSelectRequest,
    EdgeExtAddRequest, EdgeFailModeSetRequest, EdgeFeedsActionRequest, HubConfigSnapshot,
    HubEdgeSetupRequest, HubInitRequest, HubInitResult, HubJoinRequest, HubJoinResult, HubNetcheckRequest,
    HubRekeyRequest, HubTunnelUpdateRequest,
};
use crate::error::{RateLimitKind, WebError};
use crate::perms::{Permission, Principal};
use crate::tls::PeerTlsInfo;

/// Minimum passphrase length accepted when sealing a brand-new `authority.key` via `hub_init`.
const MIN_AUTHORITY_PASSPHRASE_BYTES: usize = 8;

/// Maximum number of custom UDP endpoints accepted by a single `hub_netcheck` call.
const MAX_NETCHECK_PROBES: usize = 8;

/// Attaches `/api/v1/hub/*` routes to the application router.
pub(crate) fn register_hub_routes<B: AdminBackend>(
    router: Router<Arc<AppState<B>>>,
) -> Router<Arc<AppState<B>>> {
    router
        .route("/api/v1/hub/config", get(hub_config::<B>))
        .route("/api/v1/hub/init", post(hub_init::<B>))
        .route("/api/v1/hub/join", post(hub_join::<B>))
        .route("/api/v1/hub/rekey", post(hub_rekey::<B>))
        .route("/api/v1/hub/tunnel", put(hub_tunnel_set::<B>))
        .route("/api/v1/hub/netcheck", post(hub_netcheck::<B>))
        .route("/api/v1/hub/edge", put(hub_edge_setup::<B>))
        .route("/api/v1/hub/edge/ext", post(hub_edge_ext_add::<B>))
        .route("/api/v1/hub/edge/ext/{name}", delete(hub_edge_ext_rm::<B>))
        .route("/api/v1/hub/edge/exit", post(hub_edge_exit_select::<B>))
        .route("/api/v1/hub/edge/fail-mode", post(hub_edge_fail_mode::<B>))
        .route("/api/v1/hub/edge/dns", post(hub_edge_dns::<B>))
        .route("/api/v1/hub/edge/bypass", post(hub_edge_bypass::<B>))
        .route("/api/v1/hub/edge/feeds", post(hub_edge_feeds::<B>))
}

/// Requires either `Permission::Nodes` (hub administrator) or `Permission::Defense` (runtime
/// Edge/defense operator) for runtime exit, failover, DNS, bypass, and Threat-IP feed actions.
fn require_nodes_or_defense(principal: &Principal) -> Result<(), WebError> {
    let perms = principal.permissions();
    if perms.contains(Permission::Nodes) || perms.contains(Permission::Defense) {
        Ok(())
    } else {
        Err(WebError::Forbidden {
            actor: principal.actor_label(),
            required: Permission::Nodes,
        })
    }
}

async fn hub_config<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<HubConfigSnapshot>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.hub_config().await?))
}

async fn hub_init<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<HubInitRequest>,
) -> ApiResult<Json<HubInitResult>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    if req.name.trim().is_empty() || req.endpoint.trim().is_empty() {
        return Err(WebError::InvalidInput {
            message: "hub name and spoke endpoint must not be empty".to_owned(),
        }
        .into());
    }
    let custody = req.custody.as_deref().map(str::trim).unwrap_or("auto");
    let needs_min_len = match custody {
        "tpm_pcr_only" => false,
        "tpm_pin" | "software" => true,
        "auto" => !req.passphrase.is_empty(),
        other => {
            return Err(WebError::InvalidInput {
                message: format!(
                    "unknown custody mode {other:?}; expected auto, tpm_pcr_only, tpm_pin, or software"
                ),
            }
            .into());
        }
    };
    if needs_min_len && req.passphrase.len() < MIN_AUTHORITY_PASSPHRASE_BYTES {
        return Err(WebError::InvalidInput {
            message: format!(
                "authority passphrase or TPM PIN must be at least {MIN_AUTHORITY_PASSPHRASE_BYTES} characters"
            ),
        }
        .into());
    }
    let Ok(_argon2_permit) = Arc::clone(&state.argon2_permits).try_acquire_owned() else {
        return Err(WebError::RateLimited {
            kind: RateLimitKind::KeyDerivationBusy,
            retry_after_secs: ARGON2_BUSY_RETRY_SECS,
        }
        .into());
    };
    let target = req.name.trim().to_owned();
    let scope = principal.vault_scope();
    match state.backend.hub_init(&scope, req).await {
        Ok(res) => {
            audit(
                &state,
                &principal,
                "hub.init",
                &target,
                "ok",
                &format!("mesh4={} serial={}", res.mesh4, res.roster_serial),
            )
            .await;
            Ok(Json(res))
        }
        Err(err) => {
            audit(&state, &principal, "hub.init", &target, "error", &err.to_string()).await;
            Err(err.into())
        }
    }
}

async fn hub_join<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<HubJoinRequest>,
) -> ApiResult<Json<HubJoinResult>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    if req.token.trim().is_empty() {
        return Err(WebError::InvalidInput {
            message: "join token must not be empty".to_owned(),
        }
        .into());
    }
    match state.backend.hub_join(req).await {
        Ok(res) => {
            let target = format!("node:{}", res.node_id);
            audit(
                &state,
                &principal,
                "hub.join",
                &target,
                "ok",
                &format!("coordinator=node:{}", res.coordinator_id),
            )
            .await;
            Ok(Json(res))
        }
        Err(err) => {
            audit(
                &state,
                &principal,
                "hub.join",
                "enrolment",
                "error",
                &err.to_string(),
            )
            .await;
            Err(err.into())
        }
    }
}

async fn hub_rekey<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<HubRekeyRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let target = req.phase.as_deref().unwrap_or("rotate").to_owned();
    let res = state.backend.hub_rekey(req).await?;
    audit(&state, &principal, "hub.rekey", &target, "ok", &res.message).await;
    Ok(Json(res))
}

async fn hub_tunnel_set<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<HubTunnelUpdateRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let res = state.backend.hub_tunnel_set(req).await?;
    audit(&state, &principal, "hub.tunnel", "settings", "ok", &res.message).await;
    Ok(Json(res))
}

async fn hub_netcheck<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<HubNetcheckRequest>,
) -> ApiResult<Json<Value>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    if req.probes.len() > MAX_NETCHECK_PROBES {
        return Err(WebError::InvalidInput {
            message: format!("at most {MAX_NETCHECK_PROBES} custom probe endpoints are allowed per netcheck"),
        }
        .into());
    }
    let count = req.probes.len();
    let res = state.backend.hub_netcheck(req).await?;
    audit(
        &state,
        &principal,
        "hub.netcheck",
        &format!("{count} probe(s)"),
        "ok",
        "completed",
    )
    .await;
    Ok(Json(res))
}

async fn hub_edge_setup<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<HubEdgeSetupRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let res = state.backend.hub_edge_setup(req).await?;
    audit(
        &state,
        &principal,
        "hub.edge.setup",
        "edge.json",
        "ok",
        &res.message,
    )
    .await;
    Ok(Json(res))
}

async fn hub_edge_ext_add<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<EdgeExtAddRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let target = req.name.trim().to_owned();
    if target.is_empty() || req.config.trim().is_empty() {
        return Err(WebError::InvalidInput {
            message: "external exit name and WireGuard configuration must not be empty".to_owned(),
        }
        .into());
    }
    let res = state.backend.hub_edge_ext_add(req).await?;
    audit(
        &state,
        &principal,
        "hub.edge.ext.add",
        &target,
        "ok",
        &res.message,
    )
    .await;
    Ok(Json(res))
}

async fn hub_edge_ext_rm<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let res = state.backend.hub_edge_ext_rm(name.clone()).await?;
    audit(&state, &principal, "hub.edge.ext.rm", &name, "ok", &res.message).await;
    Ok(Json(res))
}

async fn hub_edge_exit_select<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<EdgeExitSelectRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    require_nodes_or_defense(&principal)?;
    let target = req.target.clone();
    let res = state.backend.hub_edge_exit_select(req).await?;
    audit(&state, &principal, "hub.edge.exit", &target, "ok", &res.message).await;
    Ok(Json(res))
}

async fn hub_edge_fail_mode<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<EdgeFailModeSetRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    require_nodes_or_defense(&principal)?;
    let target = req.mode.clone();
    let res = state.backend.hub_edge_fail_mode(req).await?;
    audit(
        &state,
        &principal,
        "hub.edge.fail_mode",
        &target,
        "ok",
        &res.message,
    )
    .await;
    Ok(Json(res))
}

async fn hub_edge_dns<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<EdgeDnsActionRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    require_nodes_or_defense(&principal)?;
    let target = req.action.clone();
    let res = state.backend.hub_edge_dns(req).await?;
    audit(&state, &principal, "hub.edge.dns", &target, "ok", &res.message).await;
    Ok(Json(res))
}

async fn hub_edge_bypass<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<EdgeBypassActionRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    require_nodes_or_defense(&principal)?;
    let target = format!("{}:{}", req.action, req.target);
    let res = state.backend.hub_edge_bypass(req).await?;
    audit(&state, &principal, "hub.edge.bypass", &target, "ok", &res.message).await;
    Ok(Json(res))
}

async fn hub_edge_feeds<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<EdgeFeedsActionRequest>,
) -> ApiResult<Json<ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    require_nodes_or_defense(&principal)?;
    let target = match &req.preset {
        Some(p) => format!("{}:{p}", req.action),
        None => req.action.clone(),
    };
    let res = state.backend.hub_edge_feeds(req).await?;
    audit(&state, &principal, "hub.edge.feeds", &target, "ok", &res.message).await;
    Ok(Json(res))
}
