//! Declarative MCP tool catalog, access rules, and JSON Schemas for `hopak-mcp`.

use hopak_web::perms::{Permission, PermissionSet};
use serde_json::{Value, json};

use crate::protocol::{ToolAnnotations, ToolDefinition};

/// Access policy governing whether a tool is exposed and callable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolAccess {
    /// Requires a specific Hopak RBAC [`Permission`].
    Perm(Permission),
    /// Requires any roster-signing permission (`devices`, `invites`, `nodes`, or `policy`).
    AuthorityLock,
    /// Requires a roster-signing permission AND explicit `--allow-passphrase-tool` opt-in.
    AuthorityUnlock,
}

impl ToolAccess {
    /// Returns `true` when `perms` and `allow_passphrase_tool` permit this tool.
    pub(crate) const fn is_allowed(self, perms: PermissionSet, allow_passphrase_tool: bool) -> bool {
        match self {
            Self::Perm(p) => perms.contains(p),
            Self::AuthorityLock => perms.can_sign_authority(),
            Self::AuthorityUnlock => perms.can_sign_authority() && allow_passphrase_tool,
        }
    }

    /// Human-readable denial reason returned when a caller lacks access.
    pub(crate) fn denial_reason(self, tool_name: &str) -> String {
        match self {
            Self::Perm(p) => format!(
                "permission denied: tool `{tool_name}` requires `{p}` permission (restart hopak mcp with \
                 `--perms` granting `{p}`)"
            ),
            Self::AuthorityLock => format!(
                "permission denied: tool `{tool_name}` requires a signing permission (`devices`, `invites`, \
                 `nodes`, or `policy`)"
            ),
            Self::AuthorityUnlock => format!(
                "tool `{tool_name}` is disabled by default to keep the authority passphrase out of model \
                 context; start hopak mcp with `--passphrase-file <PATH>` or pass `--allow-vault-unlock-tool`"
            ),
        }
    }
}

/// Metadata entry for one registered MCP tool.
pub(crate) struct ToolSpec {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) access: ToolAccess,
    pub(crate) annotations: ToolAnnotations,
    pub(crate) schema: fn() -> Value,
}

/// Returns all tool definitions permitted under `perms` and `allow_passphrase_tool`.
pub(crate) fn permitted_definitions(
    perms: PermissionSet,
    allow_passphrase_tool: bool,
) -> Vec<ToolDefinition> {
    ALL_TOOLS
        .iter()
        .filter(|spec| spec.access.is_allowed(perms, allow_passphrase_tool))
        .map(|spec| ToolDefinition {
            name: spec.name.to_owned(),
            description: spec.description.to_owned(),
            input_schema: (spec.schema)(),
            annotations: spec.annotations,
        })
        .collect()
}

/// Looks up the static [`ToolSpec`] for `name`.
pub(crate) fn find_spec(name: &str) -> Option<&'static ToolSpec> {
    ALL_TOOLS.iter().find(|spec| spec.name == name)
}

fn empty_object_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

fn schema_netcheck() -> Value {
    json!({
        "type": "object",
        "properties": {
            "timeout_s": {
                "type": "integer",
                "minimum": 1,
                "maximum": 10,
                "description": "Per-probe timeout in seconds (1..=10, default 2)."
            },
            "probes": {
                "type": "array",
                "items": { "type": "string" },
                "maxItems": 16,
                "description": "Optional UDP endpoints (host:port) to probe for NAT mapping consistency."
            }
        },
        "additionalProperties": false
    })
}

fn schema_roster_log() -> Value {
    json!({
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 200,
                "description": "Maximum number of verified roster entries to return (default 20, max 200)."
            }
        },
        "additionalProperties": false
    })
}

fn schema_authority_unlock() -> Value {
    json!({
        "type": "object",
        "properties": {
            "passphrase": {
                "type": "string",
                "minLength": 1,
                "description": "Passphrase to unseal local authority.key into the zeroized vault."
            }
        },
        "required": ["passphrase"],
        "additionalProperties": false
    })
}

fn schema_policy_toml() -> Value {
    json!({
        "type": "object",
        "properties": {
            "toml": {
                "type": "string",
                "minLength": 1,
                "description": "Candidate Hopak access policy TOML text."
            }
        },
        "required": ["toml"],
        "additionalProperties": false
    })
}

fn schema_policy_apply() -> Value {
    json!({
        "type": "object",
        "properties": {
            "toml": {
                "type": "string",
                "minLength": 1,
                "description": "Candidate Hopak access policy TOML text."
            },
            "plan_hash": {
                "type": "string",
                "minLength": 1,
                "description": "SHA-256 plan_hash returned by hopak_policy_plan for this exact policy."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning when other peers are offline (default false)."
            }
        },
        "required": ["toml", "plan_hash"],
        "additionalProperties": false
    })
}

fn schema_defense_bans() -> Value {
    json!({
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 256,
                "description": "Maximum number of active bans to return (default 50, max 256)."
            }
        },
        "additionalProperties": false
    })
}

fn schema_defense_ban() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "description": "IPv4 address, IPv6 address, or IPv6 /64 CIDR prefix to ban."
            },
            "ttl": {
                "type": "string",
                "description": "Optional ban duration (e.g. '60s', '10m', '1h', '1d')."
            },
            "reason": {
                "type": "string",
                "description": "Optional operator reason recorded with the ban."
            }
        },
        "required": ["target"],
        "additionalProperties": false
    })
}

fn schema_defense_unban() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "description": "IPv4 address, IPv6 address, or IPv6 /64 CIDR prefix to unban."
            }
        },
        "required": ["target"],
        "additionalProperties": false
    })
}

fn schema_device_add() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Unique spoke device name (e.g. 'my-iphone')."
            },
            "gateway": {
                "type": "string",
                "description": "Optional gateway member name (defaults to local hub)."
            },
            "tags": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Policy tags assigned to this device."
            },
            "days": {
                "type": "integer",
                "minimum": 1,
                "maximum": 3650,
                "description": "Validity duration in days (default 180)."
            },
            "lan_endpoint": {
                "type": "string",
                "description": "Optional LAN endpoint override (host[:port]) for a second home Wi-Fi profile."
            },
            "exit": {
                "type": "boolean",
                "description": "Allow this device to use its gateway as an IPv4 internet exit (requires dns)."
            },
            "dns": {
                "type": "array",
                "items": { "type": "string" },
                "description": "IPv4 DNS resolver addresses required when exit is true (up to 4)."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            },
            "include_qr_svg": {
                "type": "boolean",
                "description": "Include SVG QR code strings in the response (default false to save tokens)."
            }
        },
        "required": ["name"],
        "additionalProperties": false
    })
}

fn schema_device_renew() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Existing spoke device name."
            },
            "days": {
                "type": "integer",
                "minimum": 1,
                "maximum": 3650,
                "description": "New lifetime in days from now (default 180)."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            }
        },
        "required": ["name"],
        "additionalProperties": false
    })
}

fn schema_device_exit() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Existing spoke device name."
            },
            "enabled": {
                "type": "boolean",
                "description": "true to grant IPv4 internet exit, false to revoke it."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            }
        },
        "required": ["name", "enabled"],
        "additionalProperties": false
    })
}

fn schema_device_remove() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Spoke device name to revoke."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            }
        },
        "required": ["name"],
        "additionalProperties": false
    })
}

fn schema_invite_create() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Unique mesh name for the invited member."
            },
            "tags": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Policy tags assigned to the new member."
            },
            "roles": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": ["coordinator", "relay", "gateway", "witness"]
                },
                "description": "Optional mesh roles for the invited member."
            },
            "expires": {
                "type": "string",
                "description": "Invite validity duration (e.g. '15m', '2h'; default '15m')."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            },
            "include_qr_svg": {
                "type": "boolean",
                "description": "Include SVG QR code string in the response (default false)."
            }
        },
        "required": ["name"],
        "additionalProperties": false
    })
}

fn schema_invite_confirm() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Invited member name."
            },
            "fingerprint": {
                "type": "string",
                "minLength": 1,
                "description": "16-byte base32 enrolment fingerprint shown on the joining host."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            }
        },
        "required": ["name", "fingerprint"],
        "additionalProperties": false
    })
}

fn schema_node_set() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "description": "Mesh member name to update."
            },
            "add_roles": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Roles to add (coordinator, relay, gateway, witness)."
            },
            "rm_roles": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Roles to remove."
            },
            "add_tags": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Policy tags to add."
            },
            "rm_tags": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Policy tags to remove."
            },
            "static_endpoints": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Replacement static endpoints (host:port). When provided, replaces the list."
            },
            "spoke_endpoint": {
                "type": "string",
                "description": "Gateway spoke endpoint (host[:port])."
            },
            "allow_exits": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Replacement list of allowed exit member names for this node."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            }
        },
        "required": ["name"],
        "additionalProperties": false
    })
}

fn schema_revoke() -> Value {
    json!({
        "type": "object",
        "properties": {
            "names": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 },
                "minItems": 1,
                "description": "One or more member, spoke, or open invite names to revoke."
            },
            "force": {
                "type": "boolean",
                "description": "Bypass stale-base warning (default false)."
            }
        },
        "required": ["names"],
        "additionalProperties": false
    })
}

fn schema_edge_threats() -> Value {
    json!({
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 500,
                "description": "Maximum threat events to return (default 50, max 500)."
            },
            "min_severity": {
                "type": "string",
                "enum": ["low", "medium", "high", "critical"],
                "description": "Optional minimum severity filter."
            },
            "client_ip": {
                "type": "string",
                "description": "Optional LAN client IP filter."
            }
        },
        "additionalProperties": false
    })
}

fn schema_edge_clients() -> Value {
    json!({
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 500,
                "description": "Maximum observed LAN clients to return (default 50, max 500)."
            }
        },
        "additionalProperties": false
    })
}

fn schema_edge_exit_select() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "minLength": 1,
                "description": "Exit target: 'auto', 'mesh:<node>', or 'ext:<name>'."
            }
        },
        "required": ["target"],
        "additionalProperties": false
    })
}

fn schema_edge_fail_mode() -> Value {
    json!({
        "type": "object",
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["open", "closed"],
                "description": "Failover mode when all encrypted exits are unhealthy."
            },
            "ttl_s": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional auto-revert TTL in seconds (0 or omitted for persistent)."
            }
        },
        "required": ["mode"],
        "additionalProperties": false
    })
}

fn schema_edge_dns() -> Value {
    json!({
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["stats", "pause", "resume", "allow", "block", "unallow", "unblock"],
                "description": "DNS filtering control action."
            },
            "domain": {
                "type": "string",
                "description": "Domain name for allow, block, unallow, or unblock actions."
            },
            "pause_s": {
                "type": "integer",
                "minimum": 1,
                "description": "Pause duration in seconds for the 'pause' action."
            }
        },
        "required": ["action"],
        "additionalProperties": false
    })
}

fn schema_edge_quarantine() -> Value {
    json!({
        "type": "object",
        "properties": {
            "client_ip": {
                "type": "string",
                "minLength": 1,
                "description": "LAN client IP address."
            },
            "active": {
                "type": "boolean",
                "description": "true to quarantine the client; false to lift quarantine."
            },
            "ttl_s": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional quarantine TTL in seconds (0 or omitted for indefinite)."
            },
            "reason": {
                "type": "string",
                "description": "Optional audit reason."
            }
        },
        "required": ["client_ip", "active"],
        "additionalProperties": false
    })
}

fn schema_edge_bypass() -> Value {
    json!({
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["add", "rm"],
                "description": "Add or remove a Home Edge Shield exit-bypass entry."
            },
            "target": {
                "type": "string",
                "minLength": 1,
                "description": "Target IP, CIDR, or domain."
            },
            "reason": {
                "type": "string",
                "description": "Optional reason when adding a bypass entry."
            }
        },
        "required": ["action", "target"],
        "additionalProperties": false
    })
}

fn schema_update_check() -> Value {
    json!({
        "type": "object",
        "properties": {
            "include_prerelease": {
                "type": "boolean",
                "description": "Include pre-release versions when querying GitHub Releases (default false)."
            }
        },
        "additionalProperties": false
    })
}

fn schema_update_apply() -> Value {
    json!({
        "type": "object",
        "properties": {
            "version": {
                "type": "string",
                "description": "Specific release version or tag to install (defaults to latest release)."
            },
            "include_prerelease": {
                "type": "boolean",
                "description": "Consider pre-releases when selecting latest (default false)."
            },
            "dry_run": {
                "type": "boolean",
                "description": "Download and PQC-verify without modifying installed binaries (default false)."
            }
        },
        "additionalProperties": false
    })
}

/// Complete registry of all Hopak MCP tools.
pub(crate) const ALL_TOOLS: &[ToolSpec] = &[
    // --- Read-only inspection & diagnostics (`Permission::Read`) ---
    ToolSpec {
        name: "hopak_status",
        description: "Show live hub mesh status: members, spoke devices, interfaces, \
                      handshakes, and roster serial.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_doctor",
        description: "Run host and agent diagnostic checks (kernel, IP forwarding, ufw, \
                      nftables, IPv6, LAN addresses).",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_metrics",
        description: "Return agent step timings and operational counters in Prometheus text format.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_netcheck",
        description: "Probe local interfaces, IPv4/IPv6 reachability, MTUs, and optional UDP \
                      endpoints for NAT diagnostics.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY_OPEN,
        schema: schema_netcheck,
    },
    ToolSpec {
        name: "hopak_bugreport",
        description: "Collect a redacted diagnostic bundle (status, doctor, defense, metrics, \
                      OS/kernel) with zero secrets.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_roster_log",
        description: "List recent verified signed roster history entries (serial, hash, signer \
                      key ID, member/spoke/invite counts).",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: schema_roster_log,
    },
    ToolSpec {
        name: "hopak_authority_status",
        description: "Check whether the hub's sealed authority key is currently unlocked in the \
                      zeroized session vault.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_invite_pending",
        description: "List pending unconfirmed member enrolment redemptions waiting on the coordinator.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_policy_get",
        description: "Read the current verified access policy TOML from the active signed roster.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_policy_check",
        description: "Syntax-check, compile, and run embedded [[test]] cases on candidate policy \
                      TOML without modifying the mesh.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: schema_policy_toml,
    },
    ToolSpec {
        name: "hopak_policy_plan",
        description: "Compute reachability diff (added/removed flows) and required plan_hash for \
                      candidate policy TOML.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: schema_policy_toml,
    },
    ToolSpec {
        name: "hopak_defense_status",
        description: "Inspect adaptive UDP port defense posture, flood mode ports, active ban \
                      count, and drop counters.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_defense_bans",
        description: "List active adaptive UDP port defense bans (bounded page, up to 256 entries).",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: schema_defense_bans,
    },
    ToolSpec {
        name: "hopak_edge_status",
        description: "Inspect Home Edge Shield status (mode, WAN/LAN interfaces, active exit, \
                      DNS stats, firewall counters).",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_edge_threats",
        description: "Query recent Home Edge Shield behavioral threat events with optional \
                      severity and client IP filters.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: schema_edge_threats,
    },
    ToolSpec {
        name: "hopak_edge_clients",
        description: "List observed Home Edge Shield LAN clients, risk scores, DNS block counts, \
                      and quarantine state.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: schema_edge_clients,
    },
    ToolSpec {
        name: "hopak_edge_bypass_list",
        description: "List active Home Edge Shield exit-bypass targets.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_edge_feeds_status",
        description: "Show status of Home Edge Shield adblock and threat intelligence feeds.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_update_status",
        description: "Show cached CNSA 2.0 PQC software update status, trusted key count, timer \
                      state, and rollback availability.",
        access: ToolAccess::Perm(Permission::Read),
        annotations: ToolAnnotations::READ_ONLY,
        schema: empty_object_schema,
    },
    // --- Authority vault controls ---
    ToolSpec {
        name: "hopak_authority_lock",
        description: "Immediately lock and zeroize the cached authority signing key in memory.",
        access: ToolAccess::AuthorityLock,
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: empty_object_schema,
    },
    ToolSpec {
        name: "hopak_authority_unlock",
        description: "Unseal the hub's authority.key into the zeroized vault using a passphrase \
                      (opt-in only; prefer --passphrase-file).",
        access: ToolAccess::AuthorityUnlock,
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: schema_authority_unlock,
    },
    // --- Spoke / device management (`Permission::Devices`) ---
    ToolSpec {
        name: "hopak_device_add",
        description: "Sign a new mobile/laptop spoke into the roster (Hopak QUIC PQC primary or \
                      WireGuard fallback; requires unlocked authority key). Returns one-time QR config.",
        access: ToolAccess::Perm(Permission::Devices),
        annotations: ToolAnnotations::MUTATING,
        schema: schema_device_add,
    },
    ToolSpec {
        name: "hopak_device_renew",
        description: "Renew an existing spoke device's expiry in the signed roster (requires \
                      unlocked authority key).",
        access: ToolAccess::Perm(Permission::Devices),
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: schema_device_renew,
    },
    ToolSpec {
        name: "hopak_device_exit",
        description: "Enable or disable a spoke device's IPv4 internet exit grant (requires \
                      unlocked authority key).",
        access: ToolAccess::Perm(Permission::Devices),
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: schema_device_exit,
    },
    ToolSpec {
        name: "hopak_device_remove",
        description: "Revoke a spoke device from the signed roster (requires unlocked authority key).",
        access: ToolAccess::Perm(Permission::Devices),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: schema_device_remove,
    },
    // --- Member invitations (`Permission::Invites`) ---
    ToolSpec {
        name: "hopak_invite_create",
        description: "Sign a new mesh member join invitation into the roster (requires unlocked \
                      authority key). Returns one-time hpk1 join token.",
        access: ToolAccess::Perm(Permission::Invites),
        annotations: ToolAnnotations::MUTATING,
        schema: schema_invite_create,
    },
    ToolSpec {
        name: "hopak_invite_confirm",
        description: "Confirm a pending member enrolment after verifying its 16-byte base32 \
                      fingerprint (requires unlocked authority key).",
        access: ToolAccess::Perm(Permission::Invites),
        annotations: ToolAnnotations::MUTATING,
        schema: schema_invite_confirm,
    },
    // --- Mesh member & revocation management (`Permission::Nodes`) ---
    ToolSpec {
        name: "hopak_node_set",
        description: "Update a mesh member's roles, tags, static endpoints, gateway spoke \
                      endpoint, or allowed exits (requires unlocked authority key).",
        access: ToolAccess::Perm(Permission::Nodes),
        annotations: ToolAnnotations::MUTATING,
        schema: schema_node_set,
    },
    ToolSpec {
        name: "hopak_revoke",
        description: "Revoke one or more mesh members, spokes, or open invites from the signed \
                      roster (requires unlocked authority key).",
        access: ToolAccess::Perm(Permission::Nodes),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: schema_revoke,
    },
    // --- Access policy signing (`Permission::Policy`) ---
    ToolSpec {
        name: "hopak_policy_apply",
        description: "Sign and apply a planned access policy TOML matching plan_hash from \
                      hopak_policy_plan (requires unlocked authority key).",
        access: ToolAccess::Perm(Permission::Policy),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: schema_policy_apply,
    },
    // --- Runtime defense & Home Edge Shield mutations (`Permission::Defense`) ---
    ToolSpec {
        name: "hopak_defense_ban",
        description: "Manually ban an IPv4 address, IPv6 address, or IPv6 /64 prefix in adaptive \
                      UDP port defense.",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: schema_defense_ban,
    },
    ToolSpec {
        name: "hopak_defense_unban",
        description: "Remove an active ban from adaptive UDP port defense userspace and kernel sets.",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: schema_defense_unban,
    },
    ToolSpec {
        name: "hopak_edge_exit_select",
        description: "Select the active Home Edge Shield encrypted exit ('auto', 'mesh:<node>', \
                      or 'ext:<name>').",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: schema_edge_exit_select,
    },
    ToolSpec {
        name: "hopak_edge_fail_mode",
        description: "Set Home Edge Shield fail mode ('open' or 'closed') with optional auto-revert TTL.",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: schema_edge_fail_mode,
    },
    ToolSpec {
        name: "hopak_edge_dns",
        description: "Control Home Edge Shield ad/malware DNS filtering (stats, pause, resume, \
                      allow, block, unallow, unblock).",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::MUTATING,
        schema: schema_edge_dns,
    },
    ToolSpec {
        name: "hopak_edge_quarantine",
        description: "Quarantine or unquarantine a LAN client IP in Home Edge Shield.",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: schema_edge_quarantine,
    },
    ToolSpec {
        name: "hopak_edge_bypass",
        description: "Add or remove a Home Edge Shield exit-bypass target.",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::MUTATING,
        schema: schema_edge_bypass,
    },
    ToolSpec {
        name: "hopak_edge_feeds_reload",
        description: "Reload Home Edge Shield adblock and threat intelligence feeds.",
        access: ToolAccess::Perm(Permission::Defense),
        annotations: ToolAnnotations::MUTATING_IDEMPOTENT,
        schema: empty_object_schema,
    },
    // --- CNSA 2.0 PQC software updates (`Permission::Updates`) ---
    ToolSpec {
        name: "hopak_update_check",
        description: "Query official GitHub Releases over PQC TLS 1.3 and verify the ML-DSA-87 manifest.",
        access: ToolAccess::Perm(Permission::Updates),
        annotations: ToolAnnotations::READ_ONLY_OPEN,
        schema: schema_update_check,
    },
    ToolSpec {
        name: "hopak_update_apply",
        description: "Download, PQC-verify (ML-DSA-87 + SHA-384), and install an official Hopak \
                      release (supports dry_run).",
        access: ToolAccess::Perm(Permission::Updates),
        annotations: ToolAnnotations::DESTRUCTIVE_OPEN,
        schema: schema_update_apply,
    },
    ToolSpec {
        name: "hopak_update_rollback",
        description: "Restore the previous Hopak version from the local rollback snapshot.",
        access: ToolAccess::Perm(Permission::Updates),
        annotations: ToolAnnotations::DESTRUCTIVE,
        schema: empty_object_schema,
    },
];
