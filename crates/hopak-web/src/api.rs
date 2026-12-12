//! Axum REST API router with dual authentication (router login cookies + iOS mTLS client certs),
//! granular RBAC enforcement, CSRF validation, and audit logging.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use hopak_admin::error::AdminError;
use hopak_admin::graph::MeshGraph;
use hopak_admin::ops::AdminCatalog;
use hopak_admin::snapshot::{AdminOverview, AdminSnapshot};
use hopak_admin::types::AuthorityCustodyView;
use hopak_pki::{CertRole, HardwareRot, OsFamily, OsVersion, PosturePolicy};
use hopak_trust::Passphrase;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::acme::AcmeChallengeRegistry;
use crate::backend::{
    AdminBackend, AuthorityStatus, DefenseBanRequest, DeviceAddRequest, DeviceExitRequest,
    DeviceRenewRequest, InviteConfirmRequest, InviteCreateRequest, NodeSetRequest, PolicyApplyRequest,
    UpdateApplyRequest, UpdateStatus, serde_zeroizing,
};
use crate::error::{BackendError, RateLimitKind, WebError};
use crate::perms::{Permission, PermissionSet, Principal, VaultScope};
use crate::pki::{
    AdminCa, DEFAULT_CLIENT_CERT_DAYS, DEFAULT_CRL_VALIDITY_SECS, MAX_CLIENT_CERT_DAYS, MIN_CLIENT_CERT_DAYS,
    SignedWebCrl, parse_enroll_token, unix_now,
};
use crate::session::{LoginRateLimiter, MAX_CONCURRENT_ARGON2, SessionManager, VaultUnlockRateLimiter};
use crate::store::{
    AuditEntry, ClientCertRecord, ClientCertSummary, DEFAULT_CERT_INVITE_TTL_SECS, WebStore, WebUserRecord,
};
use crate::tls::{LiveCrlHandle, LivePosturePolicyHandle, PeerTlsInfo};
use crate::ui;

/// Name of the `HttpOnly; Secure; SameSite=Strict` browser login session cookie.
pub const SESSION_COOKIE_NAME: &str = "hopak_session";

/// Header carrying the session-bound CSRF token on mutating browser requests.
pub const CSRF_HEADER_NAME: &str = "x-hopak-csrf";

/// Custom non-CORS-safelisted header required on ALL mutating API requests (including mTLS)
/// to defeat cross-origin browser CSRF against client-certificate sessions.
pub const REQUEST_HEADER_NAME: &str = "x-hopak-request";

/// Expected value of [`REQUEST_HEADER_NAME`].
pub const REQUEST_HEADER_VALUE: &str = "1";

/// Maximum HTTP request body size accepted by the admin API (256 KiB).
const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Retry-After hint (seconds) returned when the bounded Argon2id semaphore is saturated.
pub(crate) const ARGON2_BUSY_RETRY_SECS: u64 = 2;

/// Shared application state injected into every Axum route handler.
pub struct AppState<B: AdminBackend> {
    /// Durable SQLite store for users, certificates, PKI, and audit logs.
    pub store: Arc<WebStore>,
    /// Hub Admin CA used to mint new iOS/client mTLS admin certificates.
    pub ca: Arc<AdminCa>,
    /// In-memory browser login session store.
    pub sessions: Arc<SessionManager>,
    /// Login brute-force rate limiter (keyed by source IP and username).
    pub rate_limiter: Arc<LoginRateLimiter>,
    /// Exponential-backoff rate limiter for `/api/v1/authority/unlock`.
    pub vault_rate_limiter: Arc<VaultUnlockRateLimiter>,
    /// Bounded semaphore capping concurrent Argon2id derivations across login and vault unlock.
    pub argon2_permits: Arc<Semaphore>,
    /// Live or test Hopak administration backend.
    pub backend: Arc<B>,
    /// Default hub URL embedded into newly issued iOS admin certificate bundles.
    pub default_hub_url: String,
    /// Shared live CRL handle pushed into the mTLS verifier whenever certificates are revoked/rotated.
    pub live_crl: LiveCrlHandle,
}

impl<B: AdminBackend> AppState<B> {
    /// Builds the default bounded Argon2id concurrency semaphore (`2` permits).
    pub fn default_argon2_semaphore() -> Arc<Semaphore> {
        Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2))
    }
}

impl<B: AdminBackend> std::fmt::Debug for AppState<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("default_hub_url", &self.default_hub_url)
            .finish_non_exhaustive()
    }
}

/// Builds the complete `hopak-web` Axum router (embedded UI + `/api/v1/*` endpoints).
pub fn build_router<B: AdminBackend>(state: Arc<AppState<B>>) -> Router {
    build_router_with_acme(state, AcmeChallengeRegistry::new())
}

/// Builds the complete `hopak-web` Axum router with a shared [`AcmeChallengeRegistry`] for
/// `HTTP-01` (`GET /.well-known/acme-challenge/{token}`) validation.
pub fn build_router_with_acme<B: AdminBackend>(
    state: Arc<AppState<B>>,
    acme_challenges: AcmeChallengeRegistry,
) -> Router {
    build_router_with_acme_and_posture(
        state,
        acme_challenges,
        Arc::new(RwLock::new(PosturePolicy::permissive())),
    )
}

/// Builds the complete `hopak-web` Axum router sharing both [`AcmeChallengeRegistry`] and the
/// live [`LivePosturePolicyHandle`] enforced on incoming mTLS admin connections.
pub fn build_router_with_acme_and_posture<B: AdminBackend>(
    state: Arc<AppState<B>>,
    acme_challenges: AcmeChallengeRegistry,
    posture_policy: LivePosturePolicyHandle,
) -> Router {
    let policy_for_get = Arc::clone(&posture_policy);
    let policy_for_patch = posture_policy;
    let base = Router::new()
        // Embedded router Web UI
        .route("/", get(ui::index_html))
        .route("/assets/app.css", get(ui::app_css))
        .route("/assets/graph.js", get(ui::graph_js))
        .route("/assets/app.js", get(ui::app_js))
        .route(
            "/.well-known/acme-challenge/{token}",
            get(move |Path(token): Path<String>| {
                let reg = acme_challenges.clone();
                async move { acme_http01_challenge(&reg, &token) }
            }),
        )
        // Public health + CA cert & CRL downloads + login
        .route("/api/v1/health", get(health))
        .route("/api/v1/ca.pem", get(download_ca_pem::<B>))
        .route("/api/v1/crl.pem", get(download_crl_pem::<B>))
        .route("/api/v1/crl.der", get(download_crl_der::<B>))
        .route("/api/v1/auth/login", post(login::<B>))
        .route("/api/v1/auth/logout", post(logout::<B>))
        .route("/api/v1/auth/me", get(auth_me::<B>))
        // Authority key session vault
        .route("/api/v1/authority/status", get(authority_status::<B>))
        .route("/api/v1/authority/unlock", post(authority_unlock::<B>))
        .route("/api/v1/authority/lock", post(authority_lock::<B>))
        // Common hopak-admin unified endpoints (shared across Web, iOS, and Android)
        .route("/api/v1/admin/catalog", get(admin_catalog::<B>))
        .route("/api/v1/admin/graph", get(admin_graph::<B>))
        .route("/api/v1/admin/overview", get(admin_overview::<B>))
        // Overview, diagnostics, logs
        .route("/api/v1/status", get(mesh_status::<B>))
        .route("/api/v1/doctor", get(mesh_doctor::<B>))
        .route("/api/v1/metrics", get(mesh_metrics::<B>))
        .route("/api/v1/roster/log", get(roster_log::<B>))
        .route("/api/v1/audit", get(audit_log::<B>))
        // Devices (spokes)
        .route("/api/v1/devices", post(device_add::<B>))
        .route("/api/v1/devices/{name}/renew", post(device_renew::<B>))
        .route("/api/v1/devices/{name}/exit", post(device_exit::<B>))
        .route("/api/v1/devices/{name}", delete(device_rm::<B>))
        // Members & invites
        .route("/api/v1/invites", post(invite_create::<B>))
        .route("/api/v1/invites/pending", get(invite_pending::<B>))
        .route("/api/v1/invites/{name}/confirm", post(invite_confirm::<B>))
        .route("/api/v1/nodes/{name}", patch(node_set::<B>))
        .route("/api/v1/revoke", post(revoke_entities::<B>))
        // Access policy
        .route("/api/v1/policy", get(policy_get::<B>))
        .route("/api/v1/policy/check", post(policy_check::<B>))
        .route("/api/v1/policy/plan", post(policy_plan::<B>))
        .route("/api/v1/policy/apply", post(policy_apply::<B>))
        // Adaptive UDP port defense
        .route("/api/v1/defense/status", get(defense_status::<B>))
        .route("/api/v1/defense/bans", get(defense_bans::<B>))
        .route("/api/v1/defense/ban", post(defense_ban::<B>))
        .route("/api/v1/defense/unban", post(defense_unban::<B>))
        // CNSA 2.0 PQC official GitHub software updates
        .route("/api/v1/update/status", get(update_status::<B>))
        .route("/api/v1/update/check", post(update_check::<B>))
        .route("/api/v1/update/apply", post(update_apply::<B>))
        .route("/api/v1/update/rollback", post(update_rollback::<B>))
        // Admin access management (web users & iOS mTLS certificates)
        .route("/api/v1/admin/users", get(list_users::<B>).post(create_user::<B>))
        .route(
            "/api/v1/admin/users/{username}",
            patch(update_user::<B>).delete(delete_user::<B>),
        )
        .route(
            "/api/v1/admin/users/{username}/password",
            post(set_user_password::<B>),
        )
        .route("/api/v1/admin/certs", get(list_certs::<B>).post(issue_cert::<B>))
        .route("/api/v1/admin/certs/invite", post(create_cert_invite::<B>))
        .route("/api/v1/admin/certs/enroll", post(enroll_cert_csr::<B>))
        .route("/api/v1/admin/certs/{id}", patch(update_cert_perms::<B>))
        .route("/api/v1/admin/certs/{id}/revoke", post(revoke_cert::<B>))
        .route("/api/v1/admin/certs/{id}/rotate", post(rotate_cert::<B>))
        .route("/api/v1/admin/crl", get(get_admin_crl::<B>))
        .route("/api/v1/admin/crl/refresh", post(refresh_admin_crl::<B>))
        .route(
            "/api/v1/admin/posture-policy",
            get(
                move |state: State<Arc<AppState<B>>>,
                      peer: Option<Extension<PeerTlsInfo>>,
                      headers: HeaderMap| {
                    let handle = Arc::clone(&policy_for_get);
                    async move { get_posture_policy(state, peer, headers, handle).await }
                },
            )
            .patch(
                move |state: State<Arc<AppState<B>>>,
                      peer: Option<Extension<PeerTlsInfo>>,
                      headers: HeaderMap,
                      body: Json<UpdatePosturePolicyBody>| {
                    let handle = Arc::clone(&policy_for_patch);
                    async move { update_posture_policy(state, peer, headers, body, handle).await }
                },
            ),
        );
    crate::api_hub::register_hub_routes(base)
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn(csrf_origin_guard))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// Validates that an HTTP `Origin` header matches the request's `Host` header over `https://`.
fn origin_matches_host(origin: &str, host: Option<&str>) -> bool {
    let Some(host_raw) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let trimmed = origin.trim();
    let Some(origin_authority) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
    else {
        return false;
    };
    if origin_authority.is_empty() || origin_authority.contains('/') {
        return false;
    }
    normalize_https_authority(origin_authority).eq_ignore_ascii_case(normalize_https_authority(host_raw))
}

fn normalize_https_authority(authority: &str) -> &str {
    authority.strip_suffix(":443").unwrap_or(authority)
}

/// Rejects cross-origin browser CSRF attempts on ALL mutating HTTP requests (including mTLS
/// client-certificate sessions where browsers attach certificates automatically).
async fn csrf_origin_guard(req: axum::extract::Request, next: Next) -> Response {
    if is_mutating_method(req.method()) {
        let headers = req.headers();
        for raw in headers.get_all("sec-fetch-site") {
            let Ok(sfs_str) = raw.to_str() else {
                return ApiError::csrf("malformed Sec-Fetch-Site header rejected").into_response();
            };
            let sfs = sfs_str.trim().to_ascii_lowercase();
            if sfs != "same-origin" && sfs != "none" {
                return ApiError::csrf("cross-site mutating request rejected").into_response();
            }
        }
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        for origin_val in headers.get_all(header::ORIGIN) {
            let Ok(origin) = origin_val.to_str() else {
                return ApiError::csrf("malformed Origin header rejected").into_response();
            };
            if !origin_matches_host(origin, host) {
                return ApiError::csrf("mismatched Origin header rejected").into_response();
            }
        }
        let custom_ok = headers
            .get(REQUEST_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == REQUEST_HEADER_VALUE);
        if !custom_ok {
            return ApiError::csrf("missing required X-Hopak-Request: 1 header").into_response();
        }
    }
    next.run(req).await
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'",
        ),
    );
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// Unified HTTP JSON error response.
#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    required_permission: Option<Permission>,
    retry_after_secs: Option<u64>,
    log_detail: Option<String>,
}

impl ApiError {
    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: message.into(),
            required_permission: None,
            retry_after_secs: None,
            log_detail: None,
        }
    }

    fn csrf(message: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "csrf_rejected",
            message: message.to_owned(),
            required_permission: None,
            retry_after_secs: None,
            log_detail: None,
        }
    }

    fn from_web(err: WebError) -> Self {
        match err {
            WebError::Unauthorized { reason } => Self {
                status: StatusCode::UNAUTHORIZED,
                code: "unauthorized",
                message: reason.to_owned(),
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            WebError::Forbidden { actor, required } => Self {
                status: StatusCode::FORBIDDEN,
                code: "forbidden",
                message: format!("{actor} lacks `{required}` permission"),
                required_permission: Some(required),
                retry_after_secs: None,
                log_detail: None,
            },
            WebError::InvalidInput { message } => Self {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_input",
                message,
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            WebError::NotFound { kind, id } => Self {
                status: StatusCode::NOT_FOUND,
                code: "not_found",
                message: format!("{kind} `{id}` not found"),
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            WebError::Conflict { kind, id } => Self {
                status: StatusCode::CONFLICT,
                code: "conflict",
                message: format!("{kind} `{id}` already exists"),
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            WebError::RateLimited {
                kind,
                retry_after_secs,
            } => Self {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "rate_limited",
                message: format!("{kind}; retry in {retry_after_secs}s"),
                required_permission: None,
                retry_after_secs: Some(retry_after_secs),
                log_detail: None,
            },
            other => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal_error",
                message: "internal server error".to_owned(),
                required_permission: None,
                retry_after_secs: None,
                log_detail: Some(crate::error::format_chain(&other)),
            },
        }
    }

    fn from_backend(err: BackendError) -> Self {
        match err {
            BackendError::AuthorityLocked => Self {
                status: StatusCode::LOCKED,
                code: "authority_locked",
                message: "authority key is locked; unlock with the authority passphrase first".to_owned(),
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            BackendError::InvalidPassphrase => Self {
                status: StatusCode::UNAUTHORIZED,
                code: "invalid_passphrase",
                message: "invalid authority key passphrase".to_owned(),
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            BackendError::InvalidRequest { message } => Self {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_request",
                message,
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            BackendError::NotFound { message } => Self {
                status: StatusCode::NOT_FOUND,
                code: "not_found",
                message,
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            BackendError::Conflict { message } => Self {
                status: StatusCode::CONFLICT,
                code: "conflict",
                message,
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            BackendError::Unavailable { message } => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "backend_unavailable",
                message,
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
            BackendError::Internal { message } => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "backend_error",
                message,
                required_permission: None,
                retry_after_secs: None,
                log_detail: None,
            },
        }
    }
}

impl From<WebError> for ApiError {
    fn from(err: WebError) -> Self {
        Self::from_web(err)
    }
}

impl From<AdminError> for ApiError {
    fn from(err: AdminError) -> Self {
        Self::from_web(err.into())
    }
}

impl From<BackendError> for ApiError {
    fn from(err: BackendError) -> Self {
        Self::from_backend(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            let detail = self.log_detail.as_deref().unwrap_or(&self.message);
            tracing::error!(
                http_status = self.status.as_u16(),
                error_code = self.code,
                error = %detail,
                "hopak-web internal error response"
            );
        } else if matches!(
            self.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
        ) {
            tracing::warn!(
                http_status = self.status.as_u16(),
                error_code = self.code,
                required_permission = ?self.required_permission,
                "hopak-web access control rejection"
            );
        }
        let body = json!({
            "error": self.code,
            "message": self.message,
            "required_permission": self.required_permission,
        });
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

/// Authenticates the incoming request via mTLS client certificate or browser session cookie.
pub(crate) async fn authenticate<B: AdminBackend>(
    state: &Arc<AppState<B>>,
    peer: Option<&PeerTlsInfo>,
    headers: &HeaderMap,
    require_csrf: bool,
) -> ApiResult<Principal> {
    if let Some(peer_info) = peer
        && let Some(fp) = peer_info.client_cert_fingerprint.clone()
    {
        return authenticate_mtls_cert(state, peer_info, fp).await;
    }

    let Some(token) = extract_session_cookie(headers) else {
        return Err(WebError::Unauthorized {
            reason: "authentication required",
        }
        .into());
    };
    let (maybe_info, expired_sid) = state.sessions.validate_evicting(&token, Instant::now());
    if let Some(sid) = expired_sid {
        let _locked = state.backend.authority_lock(&VaultScope::Session(sid)).await;
    }
    let Some(info) = maybe_info else {
        return Err(WebError::Unauthorized {
            reason: "session expired or invalid",
        }
        .into());
    };
    // Re-verify account liveness, permissions, and `updated_at` against SQLite so CLI edits
    // (`hopak web user rm|passwd` or role downgrades) and concurrent login races take effect immediately.
    let store = Arc::clone(&state.store);
    let session_user = info.username.clone();
    let db_user = tokio::task::spawn_blocking(move || store.get_user(&session_user))
        .await
        .map_err(|_err| ApiError::internal("session user verification task failed"))??;
    let user_valid = db_user.as_ref().is_some_and(|u| {
        !u.disabled && u.permissions == info.permissions && u.updated_at == info.user_updated_at
    });
    if !user_valid {
        let _revoked = state.sessions.revoke(&token);
        let _locked = state
            .backend
            .authority_lock(&VaultScope::Session(info.session_id))
            .await;
        return Err(WebError::Unauthorized {
            reason: "session expired or invalid",
        }
        .into());
    }
    if require_csrf {
        let provided = headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_str_eq(provided, &info.csrf_token) {
            return Err(WebError::Unauthorized {
                reason: "missing or invalid CSRF token",
            }
            .into());
        }
    }
    Ok(Principal::WebUser {
        session_id: info.session_id,
        username: info.username,
        permissions: info.permissions,
        csrf_token: info.csrf_token,
    })
}

/// Fail-closed mTLS client certificate authentication and certificate-bound `AuthZ` verification.
async fn authenticate_mtls_cert<B: AdminBackend>(
    state: &Arc<AppState<B>>,
    peer_info: &PeerTlsInfo,
    fingerprint: String,
) -> ApiResult<Principal> {
    // Enforce fail-closed certificate-bound AuthN/AuthZ (P1-2): reject missing claims,
    // non-admin roles, missing/unparseable `urn:hopak:perms:`, superseded serials, and
    // `admin_id` mismatches instead of ever falling back to SQLite `rec.permissions`.
    let Some(claims) = peer_info.client_claims.as_ref() else {
        return Err(WebError::Unauthorized {
            reason: "client certificate is missing required Hopak claims",
        }
        .into());
    };
    if !claims.roles.contains(&CertRole::Admin) {
        return Err(WebError::Unauthorized {
            reason: "client certificate lacks required admin role",
        }
        .into());
    }
    if claims.perms.is_empty() {
        return Err(WebError::Unauthorized {
            reason: "client certificate is missing required permission claims",
        }
        .into());
    }
    let mut csv = String::new();
    for (idx, perm) in claims.perms.iter().enumerate() {
        if idx > 0 {
            csv.push(',');
        }
        csv.push_str(perm);
    }
    let cert_perms = PermissionSet::parse_spec(&csv).map_err(|_err| WebError::Unauthorized {
        reason: "client certificate carries invalid permission claims",
    })?;
    let presented_serial = claims.serial.clone();
    let store = Arc::clone(&state.store);
    let now = unix_now();
    let rec = tokio::task::spawn_blocking(move || {
        store.authenticate_client_cert_with_serial(&fingerprint, &presented_serial, now)
    })
    .await
    .map_err(|_err| ApiError::internal("certificate authentication task failed"))??;
    if claims.admin_id.as_deref() != Some(rec.cert_id.as_str()) {
        return Err(WebError::Unauthorized {
            reason: "client certificate admin ID does not match registered record",
        }
        .into());
    }
    let effective_perms =
        PermissionSet::from_bits(rec.permissions.bits() & cert_perms.bits()).map_err(|_err| {
            WebError::Unauthorized {
                reason: "client certificate has invalid effective permission bitmask",
            }
        })?;
    if effective_perms.is_empty() {
        return Err(WebError::Unauthorized {
            reason: "client certificate has no effective permissions",
        }
        .into());
    }
    Ok(Principal::ClientCert {
        cert_id: rec.cert_id,
        name: rec.name,
        spoke_name: rec.spoke_name,
        fingerprint: rec.fingerprint,
        permissions: effective_perms,
    })
}

/// Enforces strict RBAC attenuation: every permission in `target` must already be held by
/// `principal`. Prevents delegated `Permission::Certs` operators from minting, escalating,
/// resetting, or revoking principals whose privileges exceed their own.
fn require_attenuation(principal: &Principal, target: PermissionSet) -> ApiResult<()> {
    let missing = target.difference(principal.permissions());
    if let Some(first_missing) = missing.list().into_iter().next() {
        return Err(WebError::Forbidden {
            actor: principal.actor_label(),
            required: first_missing,
        }
        .into());
    }
    Ok(())
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let trimmed = pair.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
                && !val.is_empty()
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) async fn audit<B: AdminBackend>(
    state: &AppState<B>,
    principal: &Principal,
    action: &'static str,
    target: &str,
    outcome: &'static str,
    detail: &str,
) {
    audit_raw(
        state,
        principal.actor_label(),
        principal.auth_kind(),
        action,
        target.to_owned(),
        outcome,
        detail.to_owned(),
    )
    .await;
}

async fn audit_raw<B: AdminBackend>(
    state: &AppState<B>,
    actor: String,
    auth_kind: &'static str,
    action: &'static str,
    target: String,
    outcome: &'static str,
    detail: String,
) {
    let store = Arc::clone(&state.store);
    let _done = tokio::task::spawn_blocking(move || {
        store.record_audit(&actor, auth_kind, action, &target, outcome, &detail);
    })
    .await;
}

// ---------------------------------------------------------------------------
// Public & Authentication Endpoints
// ---------------------------------------------------------------------------

async fn health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "hopak-web",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn acme_http01_challenge(registry: &AcmeChallengeRegistry, token: &str) -> Response {
    match registry.get_http01(token) {
        Some(key_auth) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            key_auth,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "unknown acme challenge token").into_response(),
    }
}

async fn download_ca_pem<B: AdminBackend>(State(state): State<Arc<AppState<B>>>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"hopak-admin-ca.pem\"",
            ),
        ],
        state.ca.cert_pem(),
    )
        .into_response()
}

async fn ensure_and_sync_crl<B: AdminBackend>(state: &Arc<AppState<B>>) -> ApiResult<SignedWebCrl> {
    let store = Arc::clone(&state.store);
    let ca = Arc::clone(&state.ca);
    let crl = tokio::task::spawn_blocking(move || store.ensure_crl(&ca))
        .await
        .map_err(|_err| ApiError::internal("loading CRL task failed"))??;
    update_live_crl(&state.live_crl, &crl);
    Ok(crl)
}

fn update_live_crl(handle: &LiveCrlHandle, crl: &SignedWebCrl) {
    let mut guard = handle.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(crl.crl_der.clone());
}

async fn download_crl_pem<B: AdminBackend>(State(state): State<Arc<AppState<B>>>) -> ApiResult<Response> {
    let crl = ensure_and_sync_crl(&state).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"hopak-admin-ca.crl.pem\"",
            ),
        ],
        crl.crl_pem,
    )
        .into_response())
}

async fn download_crl_der<B: AdminBackend>(State(state): State<Arc<AppState<B>>>) -> ApiResult<Response> {
    let crl = ensure_and_sync_crl(&state).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/pkix-crl"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"hopak-admin-ca.crl\"",
            ),
        ],
        crl.crl_der,
    )
        .into_response())
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    #[serde(with = "serde_zeroizing")]
    password: Zeroizing<String>,
}

#[derive(Serialize)]
struct AuthMeResponse {
    auth_kind: &'static str,
    actor: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spoke_name: Option<String>,
    permissions: PermissionSet,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
    authority: AuthorityStatus,
    ca_fingerprint: String,
    default_hub_url: String,
}

async fn login<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let remote_ip = peer.as_ref().map(|Extension(p)| p.remote_addr.ip());
    let remote_label = remote_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".to_owned());
    let now = Instant::now();
    state.rate_limiter.check_login(remote_ip, &req.username, now)?;

    let Ok(_argon2_permit) = Arc::clone(&state.argon2_permits).try_acquire_owned() else {
        return Err(WebError::RateLimited {
            kind: RateLimitKind::KeyDerivationBusy,
            retry_after_secs: ARGON2_BUSY_RETRY_SECS,
        }
        .into());
    };

    let store = Arc::clone(&state.store);
    let username = req.username.clone();
    let password = req.password;
    let verified = tokio::task::spawn_blocking(move || store.verify_user_login(&username, &password))
        .await
        .map_err(|_err| ApiError::internal("login verification task failed"))?;

    let user = match verified {
        Ok(user) => {
            state.rate_limiter.record_login_success(remote_ip, &req.username);
            user
        }
        Err(err) => {
            state
                .rate_limiter
                .record_login_failure(remote_ip, &req.username, Instant::now());
            audit_raw(
                &state,
                format!("web:{}", req.username.trim()),
                "web-session",
                "auth.login",
                remote_label,
                "denied",
                "invalid credentials".to_owned(),
            )
            .await;
            return Err(err.into());
        }
    };

    let (cookie_token, session_info, evicted_sids) = state.sessions.create_evicting(
        user.username.clone(),
        user.permissions,
        user.updated_at,
        Instant::now(),
    )?;
    for sid in evicted_sids {
        let _locked = state.backend.authority_lock(&VaultScope::Session(sid)).await;
    }
    let principal = Principal::WebUser {
        session_id: session_info.session_id,
        username: user.username.clone(),
        permissions: user.permissions,
        csrf_token: session_info.csrf_token.clone(),
    };
    audit(
        &state,
        &principal,
        "auth.login",
        &remote_label,
        "ok",
        "web session created",
    )
    .await;

    let scope = principal.vault_scope();
    let authority = state.backend.authority_status(&scope).await.unwrap_or_default();
    let body = AuthMeResponse {
        auth_kind: principal.auth_kind(),
        actor: principal.actor_label(),
        name: user.username,
        cert_id: None,
        spoke_name: None,
        permissions: user.permissions,
        csrf_token: Some(session_info.csrf_token),
        authority,
        ca_fingerprint: state.ca.fingerprint(),
        default_hub_url: state.default_hub_url.clone(),
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; HttpOnly; Secure; SameSite=Strict; Path=/",
        cookie_token.as_str()
    );
    let mut resp = Json(body).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
}

async fn logout<B: AdminBackend>(State(state): State<Arc<AppState<B>>>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_session_cookie(&headers)
        && let Some(info) = state.sessions.revoke_session(&token)
    {
        let _locked = state
            .backend
            .authority_lock(&VaultScope::Session(info.session_id))
            .await;
        audit_raw(
            &state,
            format!("web:{}", info.username),
            "web-session",
            "auth.logout",
            "-".to_owned(),
            "ok",
            "signed out".to_owned(),
        )
        .await;
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    let clear = format!("{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
    if let Ok(val) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn auth_me<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<AuthMeResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    let scope = principal.vault_scope();
    let authority = state.backend.authority_status(&scope).await.unwrap_or_default();
    let resp = match &principal {
        Principal::WebUser {
            username,
            permissions,
            csrf_token,
            ..
        } => AuthMeResponse {
            auth_kind: principal.auth_kind(),
            actor: principal.actor_label(),
            name: username.clone(),
            cert_id: None,
            spoke_name: None,
            permissions: *permissions,
            csrf_token: Some(csrf_token.clone()),
            authority,
            ca_fingerprint: state.ca.fingerprint(),
            default_hub_url: state.default_hub_url.clone(),
        },
        Principal::ClientCert {
            cert_id,
            name,
            spoke_name,
            permissions,
            ..
        } => AuthMeResponse {
            auth_kind: principal.auth_kind(),
            actor: principal.actor_label(),
            name: name.clone(),
            cert_id: Some(cert_id.clone()),
            spoke_name: spoke_name.clone(),
            permissions: *permissions,
            csrf_token: None,
            authority,
            ca_fingerprint: state.ca.fingerprint(),
            default_hub_url: state.default_hub_url.clone(),
        },
    };
    Ok(Json(resp))
}

// ---------------------------------------------------------------------------
// Authority Vault Endpoints
// ---------------------------------------------------------------------------

async fn authority_status<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<AuthorityStatus>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let scope = principal.vault_scope();
    Ok(Json(state.backend.authority_status(&scope).await?))
}

#[derive(Deserialize)]
struct UnlockRequest {
    #[serde(default, with = "serde_zeroizing")]
    passphrase: Zeroizing<String>,
}

async fn authority_unlock<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<UnlockRequest>,
) -> ApiResult<Json<AuthorityStatus>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    if !principal.permissions().can_sign_authority() {
        return Err(WebError::Forbidden {
            actor: principal.actor_label(),
            required: Permission::Devices,
        }
        .into());
    }
    let actor = principal.actor_label();
    state.vault_rate_limiter.check(&actor, Instant::now())?;
    let Ok(_argon2_permit) = Arc::clone(&state.argon2_permits).try_acquire_owned() else {
        return Err(WebError::RateLimited {
            kind: RateLimitKind::KeyDerivationBusy,
            retry_after_secs: ARGON2_BUSY_RETRY_SECS,
        }
        .into());
    };

    let scope = principal.vault_scope();
    let mut raw_pass = req.passphrase;
    let passphrase = Passphrase::from_bytes(std::mem::take(&mut *raw_pass).into_bytes());
    match state.backend.authority_unlock(&scope, passphrase).await {
        Ok(status) => {
            state.vault_rate_limiter.record_success(&actor);
            audit(
                &state,
                &principal,
                "authority.unlock",
                "vault",
                "ok",
                &format!("unlocked for {}s", status.idle_timeout_secs),
            )
            .await;
            Ok(Json(status))
        }
        Err(err) => {
            if matches!(err, BackendError::InvalidPassphrase) {
                state.vault_rate_limiter.record_failure(&actor, Instant::now());
            }
            audit(
                &state,
                &principal,
                "authority.unlock",
                "vault",
                "denied",
                "failed",
            )
            .await;
            Err(err.into())
        }
    }
}

async fn authority_lock<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<AuthorityStatus>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    let scope = principal.vault_scope();
    let is_unlocking_principal = state
        .backend
        .authority_status(&scope)
        .await
        .is_ok_and(|s| s.unlocked);
    if !principal.permissions().can_sign_authority() && !is_unlocking_principal {
        return Err(WebError::Forbidden {
            actor: principal.actor_label(),
            required: Permission::Devices,
        }
        .into());
    }
    let status = state.backend.authority_lock(&scope).await?;
    audit(
        &state,
        &principal,
        "authority.lock",
        "vault",
        "ok",
        "locked & zeroized",
    )
    .await;
    Ok(Json(status))
}

// ---------------------------------------------------------------------------
// Unified hopak-admin Common Module Endpoints
// ---------------------------------------------------------------------------

async fn admin_catalog<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<AdminCatalog>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    Ok(Json(AdminCatalog::for_permissions(principal.permissions())))
}

async fn admin_graph<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<MeshGraph>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let raw = state.backend.status().await?;
    let snapshot = AdminSnapshot::from_status_json(&raw);
    Ok(Json(MeshGraph::build(&snapshot, None, principal.permissions())))
}

async fn admin_overview<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<AdminOverview>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let raw = state.backend.status().await?;
    let snapshot = AdminSnapshot::from_status_json(&raw);
    let perms = principal.permissions();
    let graph = MeshGraph::build(&snapshot, None, perms);
    let scope = principal.vault_scope();
    let authority = state.backend.authority_status(&scope).await.unwrap_or_default();
    let custody = AuthorityCustodyView::from_status(&authority);
    let catalog = AdminCatalog::for_permissions(perms);
    Ok(Json(AdminOverview {
        snapshot,
        graph,
        authority,
        custody,
        catalog,
    }))
}

// ---------------------------------------------------------------------------
// Overview, Diagnostics & Logs
// ---------------------------------------------------------------------------

async fn mesh_status<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.status().await?))
}

async fn mesh_doctor<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::backend::DoctorReport>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.doctor().await?))
}

async fn mesh_metrics<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let text = state.backend.metrics().await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        text,
    )
        .into_response())
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn roster_log<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Query(query): Query<LimitQuery>,
) -> ApiResult<Json<Vec<crate::backend::RosterLogEntry>>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    Ok(Json(state.backend.roster_log(limit).await?))
}

async fn audit_log<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Query(query): Query<LimitQuery>,
) -> ApiResult<Json<Vec<AuditEntry>>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let store = Arc::clone(&state.store);
    let entries = tokio::task::spawn_blocking(move || store.list_audit(limit))
        .await
        .map_err(|_err| ApiError::internal("audit query failed"))??;
    Ok(Json(entries))
}

// ---------------------------------------------------------------------------
// Devices (Spokes)
// ---------------------------------------------------------------------------

async fn device_add<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<DeviceAddRequest>,
) -> ApiResult<Json<crate::backend::DeviceAddResult>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Devices)?;
    let target = req.name.clone();
    let scope = principal.vault_scope();
    match state.backend.device_add(&scope, req).await {
        Ok(res) => {
            audit(
                &state,
                &principal,
                "device.add",
                &target,
                "ok",
                &format!("roster serial {}", res.roster_serial),
            )
            .await;
            Ok(Json(res))
        }
        Err(err) => {
            audit(
                &state,
                &principal,
                "device.add",
                &target,
                "error",
                &err.to_string(),
            )
            .await;
            Err(err.into())
        }
    }
}

#[derive(Deserialize, Default)]
struct RenewBody {
    days: Option<u32>,
    #[serde(default)]
    force: bool,
}

async fn device_renew<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<RenewBody>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Devices)?;
    let scope = principal.vault_scope();
    let res = state
        .backend
        .device_renew(
            &scope,
            DeviceRenewRequest {
                name: name.clone(),
                days: body.days,
                force: body.force,
            },
        )
        .await?;
    audit(&state, &principal, "device.renew", &name, "ok", &res.message).await;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct ExitBody {
    enabled: bool,
    #[serde(default)]
    force: bool,
}

async fn device_exit<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<ExitBody>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Devices)?;
    let scope = principal.vault_scope();
    let res = state
        .backend
        .device_exit(
            &scope,
            DeviceExitRequest {
                name: name.clone(),
                enabled: body.enabled,
                force: body.force,
            },
        )
        .await?;
    audit(&state, &principal, "device.exit", &name, "ok", &res.message).await;
    Ok(Json(res))
}

#[derive(Deserialize, Default)]
struct ForceQuery {
    #[serde(default)]
    force: bool,
}

async fn device_rm<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<ForceQuery>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Devices)?;
    let scope = principal.vault_scope();
    let res = state.backend.device_rm(&scope, name.clone(), query.force).await?;
    audit(&state, &principal, "device.rm", &name, "ok", &res.message).await;
    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Members & Invites
// ---------------------------------------------------------------------------

async fn invite_create<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<InviteCreateRequest>,
) -> ApiResult<Json<crate::backend::InviteCreateResult>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Invites)?;
    let name = req.name.clone();
    let scope = principal.vault_scope();
    let res = state.backend.invite_create(&scope, req).await?;
    audit(
        &state,
        &principal,
        "invite.create",
        &name,
        "ok",
        &format!("roster serial {}", res.roster_serial),
    )
    .await;
    Ok(Json(res))
}

async fn invite_pending<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<crate::backend::PendingRedemption>>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.invite_pending().await?))
}

#[derive(Deserialize)]
struct ConfirmBody {
    fingerprint: String,
    #[serde(default)]
    force: bool,
}

async fn invite_confirm<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<ConfirmBody>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Invites)?;
    let scope = principal.vault_scope();
    let res = state
        .backend
        .invite_confirm(
            &scope,
            InviteConfirmRequest {
                name: name.clone(),
                fingerprint: body.fingerprint,
                force: body.force,
            },
        )
        .await?;
    audit(&state, &principal, "invite.confirm", &name, "ok", &res.message).await;
    Ok(Json(res))
}

#[derive(Deserialize, Default)]
struct NodeSetBody {
    #[serde(default)]
    add_roles: Vec<String>,
    #[serde(default)]
    rm_roles: Vec<String>,
    #[serde(default)]
    add_tags: Vec<String>,
    #[serde(default)]
    rm_tags: Vec<String>,
    #[serde(default)]
    static_endpoints: Option<Vec<String>>,
    #[serde(default)]
    spoke_endpoint: Option<String>,
    #[serde(default)]
    allow_exits: Option<Vec<String>>,
    #[serde(default)]
    force: bool,
}

async fn node_set<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<NodeSetBody>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let scope = principal.vault_scope();
    let res = state
        .backend
        .node_set(
            &scope,
            NodeSetRequest {
                name: name.clone(),
                add_roles: body.add_roles,
                rm_roles: body.rm_roles,
                add_tags: body.add_tags,
                rm_tags: body.rm_tags,
                static_endpoints: body.static_endpoints,
                spoke_endpoint: body.spoke_endpoint,
                allow_exits: body.allow_exits,
                force: body.force,
            },
        )
        .await?;
    audit(&state, &principal, "node.set", &name, "ok", &res.message).await;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct RevokeBody {
    names: Vec<String>,
    #[serde(default)]
    force: bool,
}

async fn revoke_entities<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Nodes)?;
    let target = body.names.join(",");
    let scope = principal.vault_scope();
    let res = state.backend.revoke(&scope, body.names, body.force).await?;
    audit(&state, &principal, "roster.revoke", &target, "ok", &res.message).await;
    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Policy Endpoints
// ---------------------------------------------------------------------------

async fn policy_get<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::backend::PolicyDocument>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.policy_get().await?))
}

#[derive(Deserialize)]
struct PolicyTomlBody {
    toml: String,
}

async fn policy_check<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<PolicyTomlBody>,
) -> ApiResult<Json<crate::backend::PolicyCheckResult>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Policy)?;
    Ok(Json(state.backend.policy_check(body.toml).await?))
}

async fn policy_plan<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<PolicyTomlBody>,
) -> ApiResult<Json<crate::backend::PolicyPlanResult>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Policy)?;
    Ok(Json(state.backend.policy_plan(body.toml).await?))
}

async fn policy_apply<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<PolicyApplyRequest>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Policy)?;
    let hash = req.plan_hash.clone();
    let scope = principal.vault_scope();
    let res = state.backend.policy_apply(&scope, req).await?;
    audit(&state, &principal, "policy.apply", &hash, "ok", &res.message).await;
    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Adaptive UDP Port Defense Endpoints
// ---------------------------------------------------------------------------

async fn defense_status<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.defense_status().await?))
}

#[derive(Deserialize)]
struct BansQuery {
    limit: Option<u32>,
}

async fn defense_bans<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Query(query): Query<BansQuery>,
) -> ApiResult<Json<Value>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let limit = query.limit.unwrap_or(256).clamp(1, 256);
    Ok(Json(state.backend.defense_bans(limit).await?))
}

async fn defense_ban<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<DefenseBanRequest>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Defense)?;
    let target = req.target.clone();
    let res = state.backend.defense_ban(req).await?;
    audit(&state, &principal, "defense.ban", &target, "ok", &res.message).await;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct UnbanBody {
    target: String,
}

async fn defense_unban<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<UnbanBody>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Defense)?;
    let target = body.target.clone();
    let res = state.backend.defense_unban(body.target).await?;
    audit(&state, &principal, "defense.unban", &target, "ok", &res.message).await;
    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Software Update (PQC GitHub Releases) Endpoints
// ---------------------------------------------------------------------------

async fn update_status<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<UpdateStatus>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    Ok(Json(state.backend.update_status().await?))
}

#[derive(Deserialize, Default)]
struct UpdateCheckBody {
    #[serde(default)]
    include_prerelease: bool,
}

async fn update_check<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    body: Option<Json<UpdateCheckBody>>,
) -> ApiResult<Json<UpdateStatus>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Updates)?;
    let include_prerelease = body.is_some_and(|b| b.0.include_prerelease);
    let res = state.backend.update_check(include_prerelease).await?;
    let target = res.latest_tag.as_deref().unwrap_or("latest");
    let detail = if res.update_available {
        format!("update available: {target}")
    } else {
        format!("up to date ({})", res.current_version)
    };
    audit(&state, &principal, "update.check", target, "ok", &detail).await;
    Ok(Json(res))
}

async fn update_apply<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(req): Json<UpdateApplyRequest>,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Updates)?;
    let target = req.version.as_deref().unwrap_or("latest").to_owned();
    let res = state.backend.update_apply(req).await?;
    audit(&state, &principal, "update.apply", &target, "ok", &res.message).await;
    Ok(Json(res))
}

async fn update_rollback<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::backend::ActionOutcome>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Updates)?;
    let res = state.backend.update_rollback().await?;
    audit(
        &state,
        &principal,
        "update.rollback",
        "previous",
        "ok",
        &res.message,
    )
    .await;
    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Admin Users & iOS mTLS Certificate Management
// ---------------------------------------------------------------------------

async fn list_users<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<WebUserRecord>>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Certs)?;
    let store = Arc::clone(&state.store);
    let users = tokio::task::spawn_blocking(move || store.list_users())
        .await
        .map_err(|_err| ApiError::internal("listing users failed"))??;
    Ok(Json(users))
}

#[derive(Deserialize)]
struct CreateUserBody {
    username: String,
    #[serde(with = "serde_zeroizing")]
    password: Zeroizing<String>,
    permissions: PermissionSet,
}

async fn create_user<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<CreateUserBody>,
) -> ApiResult<Json<WebUserRecord>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    require_attenuation(&principal, body.permissions)?;
    let store = Arc::clone(&state.store);
    let username = body.username.clone();
    let password = body.password;
    let perms = body.permissions;
    let rec = tokio::task::spawn_blocking(move || store.create_user(&username, &password, perms))
        .await
        .map_err(|_err| ApiError::internal("creating user failed"))??;
    audit(
        &state,
        &principal,
        "user.create",
        &rec.username,
        "ok",
        &format!("perms={}", rec.permissions.to_csv()),
    )
    .await;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct UpdateUserBody {
    permissions: Option<PermissionSet>,
    disabled: Option<bool>,
}

async fn update_user<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(body): Json<UpdateUserBody>,
) -> ApiResult<Json<WebUserRecord>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    if let Some(new_perms) = body.permissions {
        require_attenuation(&principal, new_perms)?;
    }
    let store = Arc::clone(&state.store);
    let lookup_target = username.clone();
    let existing = tokio::task::spawn_blocking(move || store.get_user(&lookup_target))
        .await
        .map_err(|_err| ApiError::internal("loading user failed"))??
        .ok_or_else(|| WebError::NotFound {
            kind: "user",
            id: username.clone(),
        })?;
    require_attenuation(&principal, existing.permissions)?;

    let store = Arc::clone(&state.store);
    let target = existing.username.clone();
    let rec =
        tokio::task::spawn_blocking(move || store.update_user(&target, body.permissions, body.disabled))
            .await
            .map_err(|_err| ApiError::internal("updating user failed"))??;
    for sid in state.sessions.invalidate_user(&rec.username) {
        let _locked = state.backend.authority_lock(&VaultScope::Session(sid)).await;
    }
    audit(
        &state,
        &principal,
        "user.update",
        &rec.username,
        "ok",
        &format!("perms={} disabled={}", rec.permissions.to_csv(), rec.disabled),
    )
    .await;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct PasswordBody {
    #[serde(with = "serde_zeroizing")]
    password: Zeroizing<String>,
}

async fn set_user_password<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(body): Json<PasswordBody>,
) -> ApiResult<Json<Value>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    let store = Arc::clone(&state.store);
    let lookup_target = username.clone();
    let existing = tokio::task::spawn_blocking(move || store.get_user(&lookup_target))
        .await
        .map_err(|_err| ApiError::internal("loading user failed"))??
        .ok_or_else(|| WebError::NotFound {
            kind: "user",
            id: username.clone(),
        })?;
    require_attenuation(&principal, existing.permissions)?;

    let canonical_username = existing.username;
    let store = Arc::clone(&state.store);
    let target = canonical_username.clone();
    let pw = body.password;
    tokio::task::spawn_blocking(move || store.set_user_password(&target, &pw))
        .await
        .map_err(|_err| ApiError::internal("updating password failed"))??;
    for sid in state.sessions.invalidate_user(&canonical_username) {
        let _locked = state.backend.authority_lock(&VaultScope::Session(sid)).await;
    }
    audit(
        &state,
        &principal,
        "user.passwd",
        &canonical_username,
        "ok",
        "password rotated",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_user<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    let trimmed_username = username.trim();
    if matches!(&principal, Principal::WebUser { username: me, .. } if me == trimmed_username) {
        return Err(WebError::InvalidInput {
            message: "cannot delete your own active admin account".to_owned(),
        }
        .into());
    }
    let store = Arc::clone(&state.store);
    let lookup_target = username.clone();
    let existing = tokio::task::spawn_blocking(move || store.get_user(&lookup_target))
        .await
        .map_err(|_err| ApiError::internal("loading user failed"))??
        .ok_or_else(|| WebError::NotFound {
            kind: "user",
            id: username.clone(),
        })?;
    require_attenuation(&principal, existing.permissions)?;

    let canonical_username = existing.username;
    let store = Arc::clone(&state.store);
    let target = canonical_username.clone();
    tokio::task::spawn_blocking(move || store.delete_user(&target))
        .await
        .map_err(|_err| ApiError::internal("deleting user failed"))??;
    for sid in state.sessions.invalidate_user(&canonical_username) {
        let _locked = state.backend.authority_lock(&VaultScope::Session(sid)).await;
    }
    audit(
        &state,
        &principal,
        "user.delete",
        &canonical_username,
        "ok",
        "deleted",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn list_certs<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<ClientCertSummary>>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Certs)?;
    let store = Arc::clone(&state.store);
    let certs = tokio::task::spawn_blocking(move || store.list_client_certs_with_metadata())
        .await
        .map_err(|_err| ApiError::internal("listing certificates failed"))??;
    Ok(Json(certs))
}

#[derive(Debug, Clone, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON response mirrors PosturePolicy's independent SPV boolean flags"
)]
struct PosturePolicyResponse {
    preset: &'static str,
    require_posture_claims: bool,
    require_hardware_rot: bool,
    require_hardware_attestation: bool,
    allowed_rots: Option<Vec<String>>,
    min_os_specs: String,
    min_os_versions: BTreeMap<String, String>,
    has_constraints: bool,
}

impl PosturePolicyResponse {
    fn from_policy(policy: &PosturePolicy) -> Self {
        let preset = classify_posture_preset(policy);
        let allowed_rots = policy
            .allowed_rots
            .as_ref()
            .map(|set| set.iter().map(|r| r.as_str().to_owned()).collect());
        let min_os_specs = format_min_os_map(&policy.min_os_versions);
        let min_os_versions = policy
            .min_os_versions
            .iter()
            .map(|(fam, ver)| (fam.as_str().to_owned(), ver.to_string()))
            .collect();
        Self {
            preset,
            require_posture_claims: policy.require_posture_claims,
            require_hardware_rot: policy.require_hardware_rot,
            require_hardware_attestation: policy.require_hardware_attestation,
            allowed_rots,
            min_os_specs,
            min_os_versions,
            has_constraints: policy.has_constraints(),
        }
    }
}

#[derive(Deserialize)]
struct UpdatePosturePolicyBody {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    require_posture_claims: Option<bool>,
    #[serde(default)]
    require_hardware_rot: Option<bool>,
    #[serde(default)]
    require_hardware_attestation: Option<bool>,
    #[serde(default)]
    allowed_rots: Option<Vec<String>>,
    #[serde(default)]
    min_os_specs: Option<String>,
}

fn classify_posture_preset(policy: &PosturePolicy) -> &'static str {
    if !policy.has_constraints() {
        return "permissive";
    }
    let plain_shape = policy.allowed_rots.is_none()
        && policy.min_os_versions.is_empty()
        && policy.required_roles.is_empty()
        && policy.allowed_roles.is_none()
        && policy.required_tags.is_empty()
        && policy.min_posture_epoch.is_none();
    if plain_shape && policy.require_hardware_rot && policy.require_hardware_attestation {
        "cnsa2-strict"
    } else if plain_shape && policy.require_hardware_rot && !policy.require_hardware_attestation {
        "hardware-rot"
    } else {
        "custom"
    }
}

fn parse_min_os_map(raw: &str) -> Result<BTreeMap<OsFamily, OsVersion>, WebError> {
    let mut out = BTreeMap::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (fam_raw, ver_raw) = item
            .split_once(">=")
            .or_else(|| item.split_once(':'))
            .ok_or_else(|| WebError::InvalidInput {
                message: format!("invalid min_os_specs entry `{item}` (expected `<family>>=<version>`)"),
            })?;
        let family: OsFamily = fam_raw.parse().map_err(|err| WebError::InvalidInput {
            message: format!("invalid OS family in min_os_specs: {err}"),
        })?;
        let version: OsVersion = ver_raw.parse().map_err(|err| WebError::InvalidInput {
            message: format!("invalid OS version in min_os_specs: {err}"),
        })?;
        out.insert(family, version);
    }
    Ok(out)
}

fn format_min_os_map(specs: &BTreeMap<OsFamily, OsVersion>) -> String {
    let mut out = String::new();
    for (idx, (family, ver)) in specs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _infallible = write!(out, "{family}>={ver}");
    }
    out
}

fn build_updated_posture_policy(
    current: &PosturePolicy,
    body: &UpdatePosturePolicyBody,
) -> Result<PosturePolicy, WebError> {
    let mut next = if let Some(preset_raw) = body.preset.as_deref() {
        match preset_raw.trim().to_ascii_lowercase().as_str() {
            "permissive" | "permissive-byod" => PosturePolicy::permissive(),
            "hardware-rot" => PosturePolicy::require_hardware_rot(),
            "cnsa2-strict" | "strict" => PosturePolicy::strict_hardware_attested(),
            other => {
                return Err(WebError::InvalidInput {
                    message: format!(
                        "unknown SPV posture preset `{other}` \
                         (expected permissive, hardware-rot, or cnsa2-strict)"
                    ),
                });
            }
        }
    } else {
        current.clone()
    };

    if let Some(req_rot) = body.require_hardware_rot {
        next.require_hardware_rot = req_rot;
        if !req_rot {
            next.require_hardware_attestation = false;
        }
    }
    if let Some(req_att) = body.require_hardware_attestation {
        next.require_hardware_attestation = req_att;
        if req_att {
            next.require_hardware_rot = true;
        }
    }
    if let Some(rots_raw) = &body.allowed_rots {
        if rots_raw.is_empty() {
            next.allowed_rots = None;
        } else {
            let mut set = BTreeSet::new();
            for item in rots_raw {
                let parsed: HardwareRot = item.parse().map_err(|err| WebError::InvalidInput {
                    message: format!("invalid allowed_rots entry `{item}`: {err}"),
                })?;
                set.insert(parsed);
            }
            next.allowed_rots = Some(set);
        }
    }
    if let Some(min_os_raw) = body.min_os_specs.as_deref() {
        if min_os_raw.trim().is_empty() {
            next.min_os_versions.clear();
        } else {
            next.min_os_versions = parse_min_os_map(min_os_raw)?;
        }
    }
    let implies_claims = next.require_hardware_rot
        || next.require_hardware_attestation
        || next.allowed_rots.is_some()
        || !next.min_os_versions.is_empty();
    if let Some(req_claims) = body.require_posture_claims {
        next.require_posture_claims = req_claims || implies_claims;
    } else {
        next.require_posture_claims = implies_claims;
    }
    Ok(next)
}

async fn get_posture_policy<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    posture_policy: LivePosturePolicyHandle,
) -> ApiResult<Json<PosturePolicyResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let resp = {
        let guard = posture_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        PosturePolicyResponse::from_policy(&guard)
    };
    Ok(Json(resp))
}

async fn update_posture_policy<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<UpdatePosturePolicyBody>,
    posture_policy: LivePosturePolicyHandle,
) -> ApiResult<Json<PosturePolicyResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    let next = {
        let guard = posture_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        build_updated_posture_policy(&guard, &body)?
    };
    let store = Arc::clone(&state.store);
    let to_persist = next.clone();
    tokio::task::spawn_blocking(move || store.save_posture_policy(&to_persist))
        .await
        .map_err(|_err| ApiError::internal("persisting SPV posture policy failed"))??;
    {
        let mut guard = posture_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = next.clone();
    }
    let resp = PosturePolicyResponse::from_policy(&next);
    audit(
        &state,
        &principal,
        "spv.policy.update",
        "admin-mtls",
        "ok",
        &format!(
            "preset={} hw_rot={} hw_attest={} min_os={}",
            resp.preset,
            resp.require_hardware_rot,
            resp.require_hardware_attestation,
            if resp.min_os_specs.is_empty() {
                "none"
            } else {
                resp.min_os_specs.as_str()
            }
        ),
    )
    .await;
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct IssueCertBody {
    name: String,
    #[serde(default)]
    spoke_name: Option<String>,
    permissions: PermissionSet,
    #[serde(default)]
    valid_days: Option<u32>,
    #[serde(default)]
    hub_url: Option<String>,
}

#[derive(Serialize)]
struct IssueCertResponse {
    record: ClientCertRecord,
    #[serde(with = "serde_zeroizing")]
    ios_bundle: Zeroizing<String>,
    #[serde(with = "serde_zeroizing")]
    qr_svg: Zeroizing<String>,
    cert_pem: String,
    #[serde(with = "serde_zeroizing")]
    key_pem: Zeroizing<String>,
    ca_pem: String,
}

async fn issue_cert<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<IssueCertBody>,
) -> ApiResult<Json<IssueCertResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    require_attenuation(&principal, body.permissions)?;
    let ca = Arc::clone(&state.ca);
    let store = Arc::clone(&state.store);
    let hub_url = body
        .hub_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| state.default_hub_url.clone());
    let days = body.valid_days.unwrap_or(DEFAULT_CLIENT_CERT_DAYS);
    let issued_and_rec = tokio::task::spawn_blocking(move || {
        let now = unix_now();
        let issued = ca.issue_client_cert(
            &body.name,
            body.spoke_name.as_deref(),
            body.permissions,
            &hub_url,
            days,
            now,
        )?;
        let record = store.record_client_cert(&issued)?;
        Ok::<_, WebError>((issued, record))
    })
    .await
    .map_err(|_err| ApiError::internal("issuing certificate failed"))??;

    let (issued, record) = issued_and_rec;
    audit(
        &state,
        &principal,
        "cert.issue",
        &record.cert_id,
        "ok",
        &format!("name={} perms={}", record.name, record.permissions.to_csv()),
    )
    .await;
    Ok(Json(IssueCertResponse {
        record,
        ios_bundle: issued.ios_bundle,
        qr_svg: issued.qr_svg,
        cert_pem: issued.cert_pem,
        key_pem: issued.key_pem,
        ca_pem: issued.ca_pem,
    }))
}

#[derive(Deserialize)]
struct UpdateCertPermsBody {
    permissions: PermissionSet,
}

#[derive(Serialize)]
struct RotatedCertResponse {
    #[serde(flatten)]
    record: ClientCertRecord,
    new_epoch: u64,
    revoked_serial_hex: Option<String>,
    reissued_cert_pem: Option<String>,
    crl_number: u64,
    re_enroll_invite_id: String,
    re_enroll_expires_at: u64,
    #[serde(with = "serde_zeroizing")]
    re_enroll_token: Zeroizing<String>,
    #[serde(with = "serde_zeroizing")]
    re_enroll_qr_svg: Zeroizing<String>,
}

async fn update_cert_perms<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateCertPermsBody>,
) -> ApiResult<Json<RotatedCertResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    require_attenuation(&principal, body.permissions)?;
    let store = Arc::clone(&state.store);
    let lookup_id = id.clone();
    let existing = tokio::task::spawn_blocking(move || store.get_client_cert(&lookup_id))
        .await
        .map_err(|_err| ApiError::internal("loading certificate failed"))??
        .ok_or_else(|| WebError::NotFound {
            kind: "certificate",
            id: id.clone(),
        })?;
    require_attenuation(&principal, existing.permissions)?;

    let store = Arc::clone(&state.store);
    let ca = Arc::clone(&state.ca);
    let target = existing.cert_id.clone();
    let hub_url = state.default_hub_url.clone();
    let now = unix_now();
    let (rotated, invite) = tokio::task::spawn_blocking(move || {
        let rotated = store.rotate_client_cert_on_permission_change(&ca, &target, body.permissions, now)?;
        let remaining_secs = rotated.record.not_after.saturating_sub(now);
        let valid_days = u32::try_from(remaining_secs.div_ceil(86_400))
            .unwrap_or(DEFAULT_CLIENT_CERT_DAYS)
            .clamp(MIN_CLIENT_CERT_DAYS, MAX_CLIENT_CERT_DAYS);
        let invite = store.create_cert_invite(
            &ca,
            &rotated.record.name,
            rotated.record.spoke_name.as_deref(),
            rotated.record.permissions,
            valid_days,
            DEFAULT_CERT_INVITE_TTL_SECS,
            &hub_url,
            now,
        )?;
        Ok::<_, WebError>((rotated, invite))
    })
    .await
    .map_err(|_err| ApiError::internal("rotating certificate on permission change failed"))??;

    // Immediately publish the newly signed CRL into the live TLS 1.3 mTLS verifier so the
    // superseded certificate with the old permissions is rejected on the spot.
    {
        let mut crl_guard = state
            .live_crl
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *crl_guard = Some(rotated.crl.crl_der.clone());
    }

    let rec = rotated.record;
    if !rec.permissions.can_sign_authority() || rec.permissions != existing.permissions {
        let _locked = state
            .backend
            .authority_lock(&VaultScope::ClientCert(rec.cert_id.clone()))
            .await;
    }
    audit(
        &state,
        &principal,
        "cert.perms",
        &rec.cert_id,
        "ok",
        &format!(
            "perms={} epoch={} crl={} re_enroll={}",
            rec.permissions.to_csv(),
            rotated.new_epoch,
            rotated.crl.crl_number,
            invite.invite_id,
        ),
    )
    .await;
    Ok(Json(RotatedCertResponse {
        record: rec,
        new_epoch: rotated.new_epoch,
        revoked_serial_hex: rotated.revoked_serial_hex,
        reissued_cert_pem: rotated.reissued_cert_pem,
        crl_number: rotated.crl.crl_number,
        re_enroll_invite_id: invite.invite_id,
        re_enroll_expires_at: invite.expires_at,
        re_enroll_token: invite.enroll_token,
        re_enroll_qr_svg: invite.qr_svg,
    }))
}

async fn revoke_cert<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<ClientCertRecord>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    let store = Arc::clone(&state.store);
    let lookup_id = id.clone();
    let existing = tokio::task::spawn_blocking(move || store.get_client_cert(&lookup_id))
        .await
        .map_err(|_err| ApiError::internal("loading certificate failed"))??
        .ok_or_else(|| WebError::NotFound {
            kind: "certificate",
            id: id.clone(),
        })?;
    require_attenuation(&principal, existing.permissions)?;

    let store = Arc::clone(&state.store);
    let ca = Arc::clone(&state.ca);
    let target = existing.cert_id.clone();
    let (rec, crl) =
        tokio::task::spawn_blocking(move || store.revoke_client_cert_and_rebuild_crl(&ca, &target))
            .await
            .map_err(|_err| ApiError::internal("revoking certificate failed"))??;
    update_live_crl(&state.live_crl, &crl);
    let _locked = state
        .backend
        .authority_lock(&VaultScope::ClientCert(rec.cert_id.clone()))
        .await;
    audit(
        &state,
        &principal,
        "cert.revoke",
        &rec.cert_id,
        "ok",
        &format!("name={} crl=#{}", rec.name, crl.crl_number),
    )
    .await;
    Ok(Json(rec))
}

#[derive(Deserialize, Default)]
struct RotateCertBody {
    #[serde(default)]
    valid_days: Option<u32>,
    #[serde(default)]
    hub_url: Option<String>,
}

async fn rotate_cert<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<RotateCertBody>>,
) -> ApiResult<Json<IssueCertResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    let store = Arc::clone(&state.store);
    let lookup_id = id.clone();
    let existing = tokio::task::spawn_blocking(move || store.get_client_cert(&lookup_id))
        .await
        .map_err(|_err| ApiError::internal("loading certificate failed"))??
        .ok_or_else(|| WebError::NotFound {
            kind: "certificate",
            id: id.clone(),
        })?;
    require_attenuation(&principal, existing.permissions)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let hub_url = req
        .hub_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| state.default_hub_url.clone());
    let days = req.valid_days.unwrap_or(DEFAULT_CLIENT_CERT_DAYS);
    let store = Arc::clone(&state.store);
    let ca = Arc::clone(&state.ca);
    let target = existing.cert_id.clone();
    let (old_id, issued, record, crl) = tokio::task::spawn_blocking(move || {
        let old = store
            .get_client_cert(&target)?
            .ok_or_else(|| WebError::NotFound {
                kind: "certificate",
                id: target.clone(),
            })?;
        let now = unix_now();
        let issued = ca.issue_client_cert(
            &old.name,
            old.spoke_name.as_deref(),
            old.permissions,
            &hub_url,
            days,
            now,
        )?;
        let record = store.record_client_cert(&issued)?;
        let (_revoked, crl) = store.revoke_client_cert_and_rebuild_crl(&ca, &old.cert_id)?;
        Ok::<_, WebError>((old.cert_id, issued, record, crl))
    })
    .await
    .map_err(|_err| ApiError::internal("rotating certificate failed"))??;
    update_live_crl(&state.live_crl, &crl);
    let _locked = state
        .backend
        .authority_lock(&VaultScope::ClientCert(old_id.clone()))
        .await;
    audit(
        &state,
        &principal,
        "cert.rotate",
        &record.cert_id,
        "ok",
        &format!("replaced={old_id} crl=#{}", crl.crl_number),
    )
    .await;
    Ok(Json(IssueCertResponse {
        record,
        ios_bundle: issued.ios_bundle,
        qr_svg: issued.qr_svg,
        cert_pem: issued.cert_pem,
        key_pem: issued.key_pem,
        ca_pem: issued.ca_pem,
    }))
}

async fn get_admin_crl<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<SignedWebCrl>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, false).await?;
    principal.require(Permission::Read)?;
    let crl = ensure_and_sync_crl(&state).await?;
    Ok(Json(crl))
}

async fn refresh_admin_crl<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
) -> ApiResult<Json<SignedWebCrl>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    let store = Arc::clone(&state.store);
    let ca = Arc::clone(&state.ca);
    let crl = tokio::task::spawn_blocking(move || store.rebuild_crl(&ca, DEFAULT_CRL_VALIDITY_SECS))
        .await
        .map_err(|_err| ApiError::internal("rebuilding CRL failed"))??;
    update_live_crl(&state.live_crl, &crl);
    audit(
        &state,
        &principal,
        "crl.refresh",
        "admin-ca",
        "ok",
        &format!("crl=#{} entries={}", crl.crl_number, crl.entries_count),
    )
    .await;
    Ok(Json(crl))
}

#[derive(Deserialize)]
struct CreateCertInviteBody {
    name: String,
    #[serde(default)]
    spoke_name: Option<String>,
    permissions: PermissionSet,
    #[serde(default)]
    valid_days: Option<u32>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    hub_url: Option<String>,
}

#[derive(Serialize)]
struct CreateCertInviteResponse {
    invite_id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    spoke_name: Option<String>,
    permissions: PermissionSet,
    valid_days: u32,
    expires_at: u64,
    enroll_token: String,
    qr_svg: String,
}

async fn create_cert_invite<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    headers: HeaderMap,
    Json(body): Json<CreateCertInviteBody>,
) -> ApiResult<Json<CreateCertInviteResponse>> {
    let principal = authenticate(&state, peer.as_ref().map(|e| &e.0), &headers, true).await?;
    principal.require(Permission::Certs)?;
    require_attenuation(&principal, body.permissions)?;
    let ca = Arc::clone(&state.ca);
    let store = Arc::clone(&state.store);
    let hub_url = body
        .hub_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| state.default_hub_url.clone());
    let valid_days = body.valid_days.unwrap_or(DEFAULT_CLIENT_CERT_DAYS);
    let ttl_secs = body.ttl_secs.unwrap_or(DEFAULT_CERT_INVITE_TTL_SECS);

    let invite = tokio::task::spawn_blocking(move || {
        store.create_cert_invite(
            &ca,
            &body.name,
            body.spoke_name.as_deref(),
            body.permissions,
            valid_days,
            ttl_secs,
            &hub_url,
            unix_now(),
        )
    })
    .await
    .map_err(|_err| ApiError::internal("creating certificate invite failed"))??;

    audit(
        &state,
        &principal,
        "cert.invite",
        &invite.invite_id,
        "ok",
        &format!("name={} perms={}", invite.name, invite.permissions.to_csv()),
    )
    .await;

    Ok(Json(CreateCertInviteResponse {
        invite_id: invite.invite_id,
        name: invite.name,
        spoke_name: invite.spoke_name,
        permissions: invite.permissions,
        valid_days: invite.valid_days,
        expires_at: invite.expires_at,
        enroll_token: invite.enroll_token.as_str().to_owned(),
        qr_svg: invite.qr_svg.as_str().to_owned(),
    }))
}

#[derive(Deserialize)]
struct EnrollCertCsrBody {
    #[serde(default)]
    enroll_token: Option<String>,
    #[serde(default)]
    invite_id: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    csr_pem: String,
}

#[derive(Serialize)]
struct EnrollCertCsrResponse {
    record: ClientCertRecord,
    cert_pem: String,
    cert_der_b64: String,
    ca_pem: String,
    ca_cert_der_b64: String,
    official_roots_pem: String,
}

async fn enroll_cert_csr<B: AdminBackend>(
    State(state): State<Arc<AppState<B>>>,
    peer: Option<Extension<PeerTlsInfo>>,
    Json(body): Json<EnrollCertCsrBody>,
) -> ApiResult<Json<EnrollCertCsrResponse>> {
    let remote_ip = peer.as_ref().map(|Extension(p)| p.remote_addr.ip());
    state
        .rate_limiter
        .check_login(remote_ip, "cert-enroll", Instant::now())?;

    let (invite_id, secret) = if let Some(tok) = &body.enroll_token {
        let parsed = parse_enroll_token(tok)?;
        (parsed.invite_id, parsed.secret)
    } else if let (Some(id), Some(sec)) = (body.invite_id, body.secret) {
        (id, Zeroizing::new(sec))
    } else {
        return Err(WebError::InvalidInput {
            message: "supply either `enroll_token` or (`invite_id` + `secret`)".to_owned(),
        }
        .into());
    };

    let store = Arc::clone(&state.store);
    let ca = Arc::clone(&state.ca);
    let csr_raw = body.csr_pem.into_bytes();
    let inv_for_audit = invite_id.clone();
    let redeemed = tokio::task::spawn_blocking(move || {
        store.redeem_cert_invite_with_csr(&ca, &invite_id, &secret, &csr_raw, unix_now())
    })
    .await
    .map_err(|_err| ApiError::internal("CSR enrollment task failed"))?;

    let (record, artifact) = match redeemed {
        Ok(pair) => {
            state.rate_limiter.record_login_success(remote_ip, "cert-enroll");
            pair
        }
        Err(err) => {
            state
                .rate_limiter
                .record_login_failure(remote_ip, "cert-enroll", Instant::now());
            audit_raw(
                &state,
                format!("invite:{inv_for_audit}"),
                "enroll-token",
                "cert.enroll",
                inv_for_audit,
                "denied",
                err.to_string(),
            )
            .await;
            return Err(err.into());
        }
    };

    let cert_der_b64 = B64_STD.encode(&artifact.cert_der);
    let ca_cert_der_b64 = B64_STD.encode(&state.ca.cert_der);
    audit_raw(
        &state,
        format!("invite:{inv_for_audit}"),
        "enroll-token",
        "cert.enroll",
        record.cert_id.clone(),
        "ok",
        format!("name={} perms={}", record.name, record.permissions.to_csv()),
    )
    .await;

    Ok(Json(EnrollCertCsrResponse {
        record,
        cert_pem: artifact.cert_pem,
        cert_der_b64,
        ca_pem: artifact.ca_pem,
        ca_cert_der_b64,
        official_roots_pem: artifact.official_roots_pem,
    }))
}
