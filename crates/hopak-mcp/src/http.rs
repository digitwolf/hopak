//! Localhost-only MCP Streamable HTTP transport (`POST /mcp`, `DELETE /mcp`, `GET /health`).
//!
//! # Security Controls
//!
//! - **Loopback only:** [`serve_http`] refuses any non-loopback [`SocketAddr`] before binding.
//! - **Origin guard:** rejects browser DNS-rebinding attempts by allowing only loopback `Origin`
//!   values (`http://localhost`, `http://127.0.0.1`, `http://[::1]` with optional `:port`) when
//!   an `Origin` header is present.
//! - **Optional bearer authentication:** when configured with a file-backed token, validates
//!   `Authorization: Bearer <token>` in constant time.
//! - **Bounded sessions & bodies:** caps request bodies at [`MAX_MCP_MESSAGE_BYTES`] (256 KiB)
//!   and caps active `Mcp-Session-Id` entries at [`MAX_HTTP_SESSIONS`] (32) with idle expiry.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use hopak_web::perms::VaultScope;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::backend::McpBackend;
use crate::error::McpError;
use crate::protocol::{
    ERR_INVALID_REQUEST, ERR_PARSE, JsonRpcRequest, JsonRpcResponse, MAX_MCP_MESSAGE_BYTES,
};
use crate::server::McpServer;

/// HTTP header carrying the MCP Streamable HTTP session identifier.
pub const MCP_SESSION_HEADER: &str = "mcp-session-id";

/// Maximum concurrent HTTP MCP sessions tracked in memory (prevents memory exhaustion).
pub const MAX_HTTP_SESSIONS: usize = 32;

/// Idle expiry for an HTTP MCP session (2 hours).
const HTTP_SESSION_IDLE: Duration = Duration::from_hours(2);

/// Number of random bytes encoded into each `Mcp-Session-Id` (128 bits of entropy).
const SESSION_ID_BYTES: usize = 16;

/// Shared state held by the localhost Streamable HTTP router.
pub struct HttpMcpState<B: McpBackend> {
    server: Arc<McpServer<B>>,
    bearer_token: Option<Zeroizing<String>>,
    sessions: Mutex<BTreeMap<String, Instant>>,
}

impl<B: McpBackend> std::fmt::Debug for HttpMcpState<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpMcpState")
            .field("server", &self.server)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .finish_non_exhaustive()
    }
}

impl<B: McpBackend> HttpMcpState<B> {
    /// Creates shared state for [`build_http_router`].
    pub fn new(server: Arc<McpServer<B>>, bearer_token: Option<Zeroizing<String>>) -> Self {
        Self {
            server,
            bearer_token,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    fn create_session(&self, now: Instant) -> Result<String, McpError> {
        let session_id = generate_session_id()?;
        let mut guard = self.sessions.lock().map_err(|_err| McpError::InvalidConfig {
            message: "HTTP session lock poisoned".to_owned(),
        })?;
        prune_sessions(&mut guard, now);
        if guard.len() >= MAX_HTTP_SESSIONS
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, last)| **last)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(session_id.clone(), now);
        Ok(session_id)
    }

    fn touch_session(&self, id: &str, now: Instant) -> bool {
        let Ok(mut guard) = self.sessions.lock() else {
            return false;
        };
        prune_sessions(&mut guard, now);
        if let Some(last_seen) = guard.get_mut(id) {
            *last_seen = now;
            true
        } else {
            false
        }
    }

    fn remove_session(&self, id: &str) -> bool {
        let Ok(mut guard) = self.sessions.lock() else {
            return false;
        };
        guard.remove(id).is_some()
    }

    fn drain_all_sessions(&self) -> Vec<String> {
        let Ok(mut guard) = self.sessions.lock() else {
            return Vec::new();
        };
        let ids: Vec<String> = guard.keys().cloned().collect();
        guard.clear();
        ids
    }
}

/// Validates that `addr` is strictly a loopback address (`127.0.0.0/8` or `::1`).
pub const fn validate_loopback(addr: SocketAddr) -> Result<(), McpError> {
    if !addr.ip().is_loopback() {
        return Err(McpError::NonLoopbackBind { addr });
    }
    Ok(())
}

/// Builds the Axum router serving `/mcp` (Streamable HTTP) and `/health`.
pub fn build_http_router<B: McpBackend>(state: Arc<HttpMcpState<B>>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route(
            "/mcp",
            post(handle_mcp_post::<B>)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete::<B>),
        )
        .layer(DefaultBodyLimit::max(MAX_MCP_MESSAGE_BYTES))
        .with_state(state)
}

/// Binds a strictly-loopback TCP listener at `addr` and serves MCP Streamable HTTP until
/// `shutdown` completes.
///
/// Returns the actual bound [`SocketAddr`] only internally; callers that need the ephemeral port
/// (such as tests) can bind a loopback [`TcpListener`] and call [`serve_http_listener`].
pub async fn serve_http<B, F>(
    server: Arc<McpServer<B>>,
    addr: SocketAddr,
    bearer_token: Option<Zeroizing<String>>,
    shutdown: F,
) -> Result<(), McpError>
where
    B: McpBackend,
    F: Future<Output = ()> + Send + 'static,
{
    validate_loopback(addr)?;
    let listener = TcpListener::bind(addr).await.map_err(|source| McpError::Io {
        context: "binding localhost MCP HTTP listener",
        source,
    })?;
    serve_http_listener(server, listener, bearer_token, shutdown).await
}

/// Serves MCP Streamable HTTP on an already-bound loopback [`TcpListener`].
pub async fn serve_http_listener<B, F>(
    server: Arc<McpServer<B>>,
    listener: TcpListener,
    bearer_token: Option<Zeroizing<String>>,
    shutdown: F,
) -> Result<(), McpError>
where
    B: McpBackend,
    F: Future<Output = ()> + Send + 'static,
{
    let bound = listener.local_addr().map_err(|source| McpError::Io {
        context: "reading bound MCP HTTP listener address",
        source,
    })?;
    validate_loopback(bound)?;

    let state = Arc::new(HttpMcpState::new(Arc::clone(&server), bearer_token));
    let router = build_http_router(Arc::clone(&state));

    let serve_result = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|source| McpError::Io {
            context: "serving localhost MCP HTTP requests",
            source,
        });

    // Wipe every session-scoped and startup-shared authority vault entry on shutdown.
    for session_id in state.drain_all_sessions() {
        server.lock_vault_scope(&VaultScope::Mcp(session_id)).await;
    }
    server.lock_shared_vault().await;

    serve_result
}

async fn health() -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "server": "hopak-mcp",
            "version": env!("CARGO_PKG_VERSION")
        })),
    )
}

async fn handle_mcp_get() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, HeaderValue::from_static("POST, DELETE"))],
        "GET SSE stream is not offered; use POST /mcp for JSON-RPC requests",
    )
}

async fn handle_mcp_delete<B: McpBackend>(
    State(state): State<Arc<HttpMcpState<B>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = check_origin_and_auth(&state, &headers) {
        return resp;
    }
    let Some(session_id) = header_str(&headers, MCP_SESSION_HEADER) else {
        return (StatusCode::BAD_REQUEST, "missing Mcp-Session-Id header").into_response();
    };
    if !state.remove_session(session_id) {
        return (StatusCode::NOT_FOUND, "unknown MCP session").into_response();
    }
    state
        .server
        .lock_vault_scope(&VaultScope::Mcp(session_id.to_owned()))
        .await;
    StatusCode::OK.into_response()
}

async fn handle_mcp_post<B: McpBackend>(
    State(state): State<Arc<HttpMcpState<B>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_origin_and_auth(&state, &headers) {
        return resp;
    }
    if body.len() > MAX_MCP_MESSAGE_BYTES {
        return json_rpc_http(
            StatusCode::PAYLOAD_TOO_LARGE,
            &JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                format!("message exceeds maximum size of {MAX_MCP_MESSAGE_BYTES} bytes"),
            ),
            None,
        );
    }

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_rpc_http(
                StatusCode::BAD_REQUEST,
                &JsonRpcResponse::err(Value::Null, ERR_PARSE, format!("invalid JSON-RPC payload: {err}")),
                None,
            );
        }
    };

    let now = Instant::now();
    let incoming_session = header_str(&headers, MCP_SESSION_HEADER).map(ToOwned::to_owned);
    let session_id = if req.method == "initialize" {
        match incoming_session {
            Some(existing) if state.touch_session(&existing, now) => existing,
            _ => match state.create_session(now) {
                Ok(new_id) => new_id,
                Err(err) => {
                    tracing::error!(error = %err, "failed to allocate MCP HTTP session");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            },
        }
    } else if let Some(existing) = incoming_session {
        if !state.touch_session(&existing, now) {
            return (StatusCode::NOT_FOUND, "unknown or expired MCP session").into_response();
        }
        existing
    } else {
        // Allow stateless single-shot MCP clients that omit Mcp-Session-Id to still work
        // cleanly, isolating them to a fresh ephemeral scope that is immediately locked.
        let ephemeral = VaultScope::Mcp("ephemeral".to_owned());
        let resp = state
            .server
            .handle_request(req, &ephemeral, "mcp:http:stateless")
            .await;
        state.server.lock_vault_scope(&ephemeral).await;
        return match resp {
            Some(rpc) => json_rpc_http(StatusCode::OK, &rpc, None),
            None => StatusCode::ACCEPTED.into_response(),
        };
    };

    let scope = VaultScope::Mcp(session_id.clone());
    let actor = format!("mcp:http:{session_id}");
    if let Some(rpc) = state.server.handle_request(req, &scope, &actor).await {
        json_rpc_http(StatusCode::OK, &rpc, Some(&session_id))
    } else {
        let mut resp = StatusCode::ACCEPTED.into_response();
        attach_session_header(&mut resp, &session_id);
        resp
    }
}

fn check_origin_and_auth<B: McpBackend>(state: &HttpMcpState<B>, headers: &HeaderMap) -> Option<Response> {
    if let Some(origin) = header_str(headers, "origin")
        && !is_loopback_origin(origin)
    {
        tracing::warn!(origin, "rejected non-loopback Origin on MCP HTTP endpoint");
        return Some((StatusCode::FORBIDDEN, "non-loopback Origin rejected").into_response());
    }
    if let Some(expected) = &state.bearer_token {
        let provided = header_str(headers, "authorization")
            .and_then(|val| val.strip_prefix("Bearer "))
            .unwrap_or("");
        if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
            return Some(
                (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
                    "missing or invalid bearer token",
                )
                    .into_response(),
            );
        }
    }
    None
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn json_rpc_http(status: StatusCode, rpc: &JsonRpcResponse, session_id: Option<&str>) -> Response {
    let mut resp = (status, axum::Json(rpc)).into_response();
    if let Some(sid) = session_id {
        attach_session_header(&mut resp, sid);
    }
    resp
}

fn attach_session_header(resp: &mut Response, session_id: &str) {
    if let Ok(val) = HeaderValue::from_str(session_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static(MCP_SESSION_HEADER), val);
    }
}

/// Checks whether an HTTP `Origin` header targets localhost (`http://localhost[:port]`,
/// `http://127.0.0.1[:port]`, or `http://[::1][:port]`).
pub fn is_loopback_origin(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    if let Some(after_v6) = rest.strip_prefix("[::1]") {
        return after_v6.is_empty() || is_valid_port_suffix(after_v6);
    }
    let (host, port_suffix) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    let port_ok = port_suffix.is_none_or(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    host_ok && port_ok
}

fn is_valid_port_suffix(suffix: &str) -> bool {
    suffix
        .strip_prefix(':')
        .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok())
}

/// Constant-time byte slice equality over the expected secret's length to prevent timing oracles.
fn constant_time_eq(expected: &[u8], provided: &[u8]) -> bool {
    let mut diff = usize::from(expected.len() != provided.len());
    for (idx, &exp_byte) in expected.iter().enumerate() {
        let prov_byte = provided.get(idx).copied().unwrap_or(0);
        diff |= usize::from(exp_byte ^ prov_byte);
    }
    diff == 0
}

fn generate_session_id() -> Result<String, McpError> {
    let mut bytes = [0_u8; SESSION_ID_BYTES];
    getrandom::fill(&mut bytes).map_err(|err| McpError::InvalidConfig {
        message: format!("OS randomness unavailable for MCP session ID: {err}"),
    })?;
    Ok(format!("mcp-{}", B64_URL.encode(bytes)))
}

fn prune_sessions(map: &mut BTreeMap<String, Instant>, now: Instant) {
    map.retain(|_, last_seen| now.saturating_duration_since(*last_seen) < HTTP_SESSION_IDLE);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_origin_validation_blocks_dns_rebinding() {
        assert!(is_loopback_origin("http://localhost"));
        assert!(is_loopback_origin("http://localhost:8765"));
        assert!(is_loopback_origin("http://127.0.0.1:8765"));
        assert!(is_loopback_origin("http://[::1]:8765"));
        assert!(is_loopback_origin("https://localhost:3000"));

        assert!(!is_loopback_origin("http://evil.example"));
        assert!(!is_loopback_origin("http://localhost.evil.example"));
        assert!(!is_loopback_origin("http://127.0.0.1.evil.example"));
        assert!(!is_loopback_origin("http://192.0.2.10:8765"));
        assert!(!is_loopback_origin("http://localhost@evil.example"));
        assert!(!is_loopback_origin("http://localhost:99999"));
        assert!(!is_loopback_origin("null"));
    }

    #[test]
    fn constant_time_eq_checks_exact_match() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-12"));
        assert!(!constant_time_eq(b"secret-token-123", b""));
    }
}
