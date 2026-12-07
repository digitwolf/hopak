//! JSON-RPC 2.0 and Model Context Protocol (MCP) wire types and constants.
//!
//! Supports MCP protocol revisions `"2025-03-26"` and `"2024-11-05"`. All incoming messages
//! are bounded to [`MAX_MCP_MESSAGE_BYTES`] (256 KiB) before deserialization.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Preferred MCP protocol version advertised during `initialize`.
pub const LATEST_PROTOCOL_VERSION: &str = "2025-03-26";

/// MCP protocol versions accepted from clients during version negotiation.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];

/// Maximum byte length of a single incoming JSON-RPC message over stdio or HTTP (256 KiB,
/// matching Hopak's control frame and admin API limits).
pub const MAX_MCP_MESSAGE_BYTES: usize = 256 * 1024;

/// JSON-RPC 2.0 error code: invalid JSON received by the server.
pub const ERR_PARSE: i32 = -32_700;

/// JSON-RPC 2.0 error code: the JSON sent is not a valid request object.
pub const ERR_INVALID_REQUEST: i32 = -32_600;

/// JSON-RPC 2.0 error code: the requested method does not exist.
pub const ERR_METHOD_NOT_FOUND: i32 = -32_601;

/// JSON-RPC 2.0 error code: invalid method parameters.
pub const ERR_INVALID_PARAMS: i32 = -32_602;

/// JSON-RPC 2.0 error code: internal JSON-RPC error.
pub const ERR_INTERNAL: i32 = -32_603;

/// Incoming JSON-RPC 2.0 request or notification envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Request identifier; absent (`None`) for notifications.
    #[serde(default)]
    pub id: Option<Value>,
    /// Method name (e.g. `"initialize"`, `"tools/list"`, `"tools/call"`).
    pub method: String,
    /// Optional parameters object or array.
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: &'static str,
    /// Echoed request identifier (or `Value::Null` for parse/invalid-request errors).
    pub id: Value,
    /// Present on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Present on protocol-level error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a successful JSON-RPC 2.0 response for `id`.
    pub const fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds a JSON-RPC 2.0 error response for `id`.
    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Standard JSON-RPC 2.0 numeric error code.
    pub code: i32,
    /// Concise error message.
    pub message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// MCP 2025-03-26 behavioral hints attached to a tool definition so clients can distinguish
/// read-only queries from destructive or state-changing mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "MCP 2025-03-26 ToolAnnotations wire schema defines four boolean hints"
)]
pub struct ToolAnnotations {
    /// Tool does not modify hub, mesh, or firewall state.
    pub read_only_hint: bool,
    /// Tool may revoke, remove, or disrupt access or connectivity.
    pub destructive_hint: bool,
    /// Calling the tool repeatedly with the same arguments has the same effect.
    pub idempotent_hint: bool,
    /// Tool may contact external hosts (e.g., GitHub Releases or UDP probe targets).
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    /// Read-only local hub inspection tool.
    pub const READ_ONLY: Self = Self {
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    };

    /// Read-only tool that may contact external network endpoints (probes / release metadata).
    pub const READ_ONLY_OPEN: Self = Self {
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: true,
    };

    /// Non-destructive state mutation (e.g. creating a device or invite, renewing, toggling settings).
    pub const MUTATING: Self = Self {
        read_only_hint: false,
        destructive_hint: false,
        idempotent_hint: false,
        open_world_hint: false,
    };

    /// Idempotent state mutation (e.g. unban, lock vault, select exit, set fail mode).
    pub const MUTATING_IDEMPOTENT: Self = Self {
        read_only_hint: false,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    };

    /// Destructive state mutation (e.g. revoking nodes/spokes, banning IPs, quarantining clients,
    /// applying policy or software updates).
    pub const DESTRUCTIVE: Self = Self {
        read_only_hint: false,
        destructive_hint: true,
        idempotent_hint: false,
        open_world_hint: false,
    };

    /// Destructive mutation that also contacts external endpoints (software update install).
    pub const DESTRUCTIVE_OPEN: Self = Self {
        read_only_hint: false,
        destructive_hint: true,
        idempotent_hint: false,
        open_world_hint: true,
    };
}

/// MCP tool descriptor returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    /// Unique tool name (`hopak_*`).
    pub name: String,
    /// Concise human- and model-readable description.
    pub description: String,
    /// JSON Schema for tool arguments.
    pub input_schema: Value,
    /// Safety and idempotency hints.
    pub annotations: ToolAnnotations,
}

/// Single content block returned inside a `tools/call` or `prompts/get` message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ContentBlock {
    /// Plain or JSON-formatted UTF-8 text block.
    Text {
        /// Text payload.
        text: String,
    },
}

/// Result returned by `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    /// Output content blocks.
    pub content: Vec<ContentBlock>,
    /// `true` when the tool failed with a domain/permission/backend error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl ToolCallResult {
    /// Builds a successful text result.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::Text { text: text.into() }],
            is_error: None,
        }
    }

    /// Builds a successful pretty-printed JSON text result.
    pub fn json<T: Serialize>(value: &T) -> Self {
        match serde_json::to_string_pretty(value) {
            Ok(rendered) => Self::text(rendered),
            Err(err) => Self::error(format!("failed to serialize tool output: {err}")),
        }
    }

    /// Builds a tool-level error result (`isError: true`).
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::Text { text: message.into() }],
            is_error: Some(true),
        }
    }
}

/// MCP resource descriptor returned by `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDefinition {
    /// Canonical `hopak://…` resource URI.
    pub uri: String,
    /// Short human-readable resource name.
    pub name: String,
    /// Description of what the resource contains.
    pub description: String,
    /// MIME type (`application/json` or `text/plain`).
    pub mime_type: String,
}

/// Resource contents returned by `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContent {
    /// Canonical resource URI.
    pub uri: String,
    /// MIME type.
    pub mime_type: String,
    /// UTF-8 text payload.
    pub text: String,
}

/// Prompt argument descriptor returned by `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptArgument {
    /// Argument name.
    pub name: String,
    /// Argument description.
    pub description: String,
    /// Whether callers must supply this argument.
    pub required: bool,
}

/// MCP prompt descriptor returned by `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptDefinition {
    /// Unique prompt name.
    pub name: String,
    /// Concise prompt description.
    pub description: String,
    /// Declared prompt arguments.
    pub arguments: Vec<PromptArgument>,
}

/// Single prompt message returned by `prompts/get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptMessage {
    /// Message role (`"user"` or `"assistant"`).
    pub role: String,
    /// Text content block.
    pub content: ContentBlock,
}

/// Negotiates the MCP protocol version from a client's requested version string.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(version) = requested {
        for &supported in SUPPORTED_PROTOCOL_VERSIONS {
            if supported == version {
                return supported;
            }
        }
    }
    LATEST_PROTOCOL_VERSION
}
