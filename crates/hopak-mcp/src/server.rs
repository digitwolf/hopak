//! Transport-agnostic MCP JSON-RPC 2.0 server dispatcher (`McpServer`).
//!
//! Handles protocol negotiation (`initialize`), `ping`, `tools/list`, `tools/call`,
//! `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, and notifications across
//! both the stdio and localhost Streamable HTTP transports.

use std::sync::Arc;

use hopak_web::error::ErrorChain;
use hopak_web::perms::{PermissionSet, VaultScope};
use hopak_web::session::{MAX_CONCURRENT_ARGON2, VaultUnlockRateLimiter};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use crate::backend::McpBackend;
use crate::protocol::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE, JsonRpcRequest,
    JsonRpcResponse, MAX_MCP_MESSAGE_BYTES, ToolCallResult, negotiate_protocol_version,
};
use crate::resources::ResourceReadError;
use crate::tools::ToolCallContext;
use crate::{prompts, resources, tools};

/// Configuration governing an [`McpServer`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfig {
    /// RBAC permissions granted to MCP callers (defaults to [`PermissionSet::VIEWER`], read-only).
    pub permissions: PermissionSet,
    /// Whether the opt-in `hopak_authority_unlock` tool is exposed (disabled by default to keep
    /// passphrases out of model context; prefer `--passphrase-file` at startup or pass
    /// `--allow-vault-unlock-tool`).
    pub allow_passphrase_tool: bool,
    /// Optional startup-unlocked authority vault scope shared across requests (set when the
    /// operator unlocked the vault via `--passphrase-file` before serving).
    pub shared_vault_scope: Option<VaultScope>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            permissions: PermissionSet::VIEWER,
            allow_passphrase_tool: false,
            shared_vault_scope: None,
        }
    }
}

/// Transport-agnostic Hopak MCP server wrapping a generic [`McpBackend`].
pub struct McpServer<B: McpBackend> {
    backend: Arc<B>,
    config: McpConfig,
    vault_rate_limiter: VaultUnlockRateLimiter,
    argon2_permits: Semaphore,
}

impl<B: McpBackend> std::fmt::Debug for McpServer<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServer")
            .field("permissions", &self.config.permissions.to_csv())
            .field("allow_passphrase_tool", &self.config.allow_passphrase_tool)
            .field(
                "has_shared_vault_scope",
                &self.config.shared_vault_scope.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl<B: McpBackend> McpServer<B> {
    /// Creates a new MCP server bound to `backend` with `config`.
    pub fn new(backend: Arc<B>, config: McpConfig) -> Self {
        Self {
            backend,
            config,
            vault_rate_limiter: VaultUnlockRateLimiter::new(),
            argon2_permits: Semaphore::new(MAX_CONCURRENT_ARGON2),
        }
    }

    /// Returns the active configuration.
    pub const fn config(&self) -> &McpConfig {
        &self.config
    }

    /// Returns a reference to the underlying backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Resolves the [`VaultScope`] used for authority operations in `session_scope`.
    pub fn effective_vault_scope<'a>(&'a self, session_scope: &'a VaultScope) -> &'a VaultScope {
        self.config.shared_vault_scope.as_ref().unwrap_or(session_scope)
    }

    /// Immediately locks and zeroizes the authority key cached under `scope`.
    pub async fn lock_vault_scope(&self, scope: &VaultScope) {
        if let Err(err) = self.backend.authority_lock(scope).await {
            tracing::warn!(
                error = %ErrorChain(&err),
                "failed to lock MCP authority vault scope on shutdown"
            );
        }
    }

    /// Locks the startup-shared authority vault scope, if one was configured.
    pub async fn lock_shared_vault(&self) {
        if let Some(scope) = &self.config.shared_vault_scope {
            self.lock_vault_scope(scope).await;
        }
    }

    /// Parses and handles one raw JSON-RPC 2.0 UTF-8 message.
    ///
    /// Returns `Ok(Some(response))` for requests, `Ok(None)` for notifications (which must not
    /// receive a reply per JSON-RPC 2.0), or an error response for malformed JSON / oversized input.
    pub async fn handle_raw(
        &self,
        raw: &str,
        session_scope: &VaultScope,
        actor_label: &str,
    ) -> Option<JsonRpcResponse> {
        if raw.len() > MAX_MCP_MESSAGE_BYTES {
            return Some(JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                format!("message exceeds maximum size of {MAX_MCP_MESSAGE_BYTES} bytes"),
            ));
        }
        let req: JsonRpcRequest = match serde_json::from_str(raw) {
            Ok(req) => req,
            Err(err) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE,
                    format!("invalid JSON-RPC payload: {err}"),
                ));
            }
        };
        self.handle_request(req, session_scope, actor_label).await
    }

    /// Handles a parsed JSON-RPC 2.0 request or notification.
    pub async fn handle_request(
        &self,
        req: JsonRpcRequest,
        session_scope: &VaultScope,
        actor_label: &str,
    ) -> Option<JsonRpcResponse> {
        self.handle_request_for_principal(req, session_scope, actor_label, actor_label)
            .await
    }

    /// Handles a parsed JSON-RPC 2.0 request with a stable `rate_limit_key` distinct from the
    /// per-session audit `actor_label` (used by Streamable HTTP to prevent session-ID churn from
    /// bypassing `VaultUnlockRateLimiter`).
    pub(crate) async fn handle_request_for_principal(
        &self,
        req: JsonRpcRequest,
        session_scope: &VaultScope,
        actor_label: &str,
        rate_limit_key: &str,
    ) -> Option<JsonRpcResponse> {
        if req.jsonrpc != "2.0" {
            let id = req.id.unwrap_or(Value::Null);
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                "jsonrpc field must be \"2.0\"",
            ));
        }

        // JSON-RPC 2.0 notifications omit `id` and never receive a response.
        let Some(id) = req.id else {
            tracing::debug!(method = %req.method, actor = actor_label, "received MCP notification");
            return None;
        };

        let response = match req.method.as_str() {
            "initialize" => self.handle_initialize(id, req.params.as_ref()),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => {
                let list = tools::list_tools(self.config.permissions, self.config.allow_passphrase_tool);
                JsonRpcResponse::ok(id, json!({ "tools": list }))
            }
            "tools/call" => {
                self.handle_tools_call(id, req.params, session_scope, actor_label, rate_limit_key)
                    .await
            }
            "resources/list" => {
                let list = resources::list(self.config.permissions);
                JsonRpcResponse::ok(id, json!({ "resources": list }))
            }
            "resources/templates/list" => JsonRpcResponse::ok(id, json!({ "resourceTemplates": [] })),
            "resources/read" => self.handle_resources_read(id, req.params).await,
            "prompts/list" => JsonRpcResponse::ok(id, json!({ "prompts": prompts::list() })),
            "prompts/get" => Self::handle_prompts_get(id, req.params),
            other => JsonRpcResponse::err(id, ERR_METHOD_NOT_FOUND, format!("unknown method {other:?}")),
        };
        Some(response)
    }

    fn handle_initialize(&self, id: Value, params: Option<&Value>) -> JsonRpcResponse {
        let requested_version = params
            .and_then(|v| v.get("protocolVersion"))
            .and_then(Value::as_str);
        let negotiated = negotiate_protocol_version(requested_version);
        let perms_csv = self.config.permissions.to_csv();
        let instructions = format!(
            "Hopak local hub MCP server (granted permissions: {perms_csv}). \
             Use read-only tools (`hopak_status`, `hopak_doctor`, `hopak_netcheck`, `hopak_policy_get`, \
             `hopak_defense_status`, `hopak_edge_status`) to inspect the mesh before mutating state. \
             For access policy changes, run `hopak_policy_check` and `hopak_policy_plan`, confirm the \
             reachability diff with the operator, then pass `plan_hash` to `hopak_policy_apply`. \
             Signing mutations require an unlocked authority key; check `hopak_authority_status` first."
        );
        JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "hopak-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": instructions
            }),
        )
    }

    async fn handle_tools_call(
        &self,
        id: Value,
        params: Option<Value>,
        session_scope: &VaultScope,
        actor_label: &str,
        rate_limit_key: &str,
    ) -> JsonRpcResponse {
        let Some(params_val) = params else {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "missing tools/call params");
        };
        let parsed: ToolCallParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid tools/call params: {err}"),
                );
            }
        };
        let vault_scope = self.effective_vault_scope(session_scope);
        let ctx = ToolCallContext {
            permissions: self.config.permissions,
            allow_passphrase_tool: self.config.allow_passphrase_tool,
            vault_rate_limiter: &self.vault_rate_limiter,
            argon2_permits: &self.argon2_permits,
            scope: vault_scope,
            actor_label,
            rate_limit_key,
        };
        let Some(result) = tools::call_tool(
            self.backend.as_ref(),
            &ctx,
            &parsed.name,
            parsed.arguments.unwrap_or(Value::Null),
        )
        .await
        else {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, format!("unknown tool {:?}", parsed.name));
        };
        serialize_result(id, &result)
    }

    async fn handle_resources_read(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params_val) = params else {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "missing resources/read params");
        };
        let parsed: ResourceReadParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid resources/read params: {err}"),
                );
            }
        };
        match resources::read(self.backend.as_ref(), self.config.permissions, &parsed.uri).await {
            Ok(content) => JsonRpcResponse::ok(id, json!({ "contents": [content] })),
            Err(ResourceReadError::Forbidden) => JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                "permission denied: reading resources requires `read` permission",
            ),
            Err(ResourceReadError::NotFound { uri }) => {
                JsonRpcResponse::err(id, ERR_INVALID_PARAMS, format!("unknown resource URI {uri:?}"))
            }
            Err(ResourceReadError::Backend(err)) => JsonRpcResponse::err(id, ERR_INTERNAL, err.to_string()),
            Err(ResourceReadError::Serialize(err)) => JsonRpcResponse::err(
                id,
                ERR_INTERNAL,
                format!("failed to serialize resource payload: {err}"),
            ),
        }
    }

    fn handle_prompts_get(id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params_val) = params else {
            return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "missing prompts/get params");
        };
        let parsed: PromptGetParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid prompts/get params: {err}"),
                );
            }
        };
        match prompts::get(&parsed.name, parsed.arguments.as_ref()) {
            Ok((description, messages)) => JsonRpcResponse::ok(
                id,
                json!({
                    "description": description,
                    "messages": messages
                }),
            ),
            Err(err) => JsonRpcResponse::err(id, ERR_INVALID_PARAMS, err.to_string()),
        }
    }
}

fn serialize_result(id: Value, result: &ToolCallResult) -> JsonRpcResponse {
    match serde_json::to_value(result) {
        Ok(val) => JsonRpcResponse::ok(id, val),
        Err(err) => JsonRpcResponse::err(
            id,
            ERR_INTERNAL,
            format!("failed to serialize tool result: {err}"),
        ),
    }
}

#[derive(Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[derive(Deserialize)]
struct ResourceReadParams {
    uri: String,
}

#[derive(Deserialize)]
struct PromptGetParams {
    name: String,
    #[serde(default)]
    arguments: Option<Map<String, Value>>,
}
