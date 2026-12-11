//! Canonical admin operation specifications, HTTP request builder, permission catalog, and
//! shared input validators used identically across Web, TUI, CLI, MCP, iOS, and Android.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::AdminError;
use crate::hub_types::{
    EdgeBypassActionRequest, EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest,
    EdgeFailModeSetRequest, EdgeFeedsActionRequest, HubEdgeSetupRequest, HubInitRequest, HubJoinRequest,
    HubNetcheckRequest, HubRekeyRequest, HubTunnelUpdateRequest,
};
use crate::perms::{AdminSection, Permission, PermissionSet, SectionCapability};
use crate::types::{
    DefenseBanRequest, DeviceAddRequest, DeviceExitRequest, DeviceRenewRequest, InviteConfirmRequest,
    InviteCreateRequest, NodeSetRequest, PolicyApplyRequest, UpdateApplyRequest,
};

/// Maximum number of custom UDP endpoints accepted by a single `hub_netcheck` call.
pub const MAX_NETCHECK_PROBES: usize = 8;

/// HTTP method for a serialized [`HttpRequestSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
    /// HTTP `PATCH`.
    Patch,
    /// HTTP `DELETE`.
    Delete,
}

impl HttpMethod {
    /// Returns `true` when this HTTP method mutates state and requires `X-Hopak-Request: 1`.
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::Get)
    }
}

/// Canonical validated HTTP request specification for an [`AdminOperation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestSpec {
    /// HTTP verb.
    pub method: HttpMethod,
    /// Relative `/api/v1/...` request path with strictly validated path segments.
    pub path: String,
    /// Optional JSON request payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    /// Primary permission checked by the server (runtime Edge actions accept `nodes` or `defense`).
    pub required_permission: Permission,
    /// Whether `Permission::Defense` also satisfies this request (for runtime Edge actions).
    pub allow_defense_permission: bool,
    /// Whether this operation signs a roster and may return HTTP `423 Locked`.
    pub requires_authority_unlock: bool,
    /// Whether UIs should prompt for confirmation before executing this operation.
    pub requires_confirmation: bool,
}

/// Complete catalog of every Hopak administrative REST operation shared across Web, iOS, and Android.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminOperation {
    /// `GET /api/v1/auth/me`
    AuthMe,
    /// `GET /api/v1/admin/catalog`
    AdminCatalog,
    /// `GET /api/v1/admin/overview`
    AdminOverview,
    /// `GET /api/v1/admin/graph`
    AdminGraph,
    /// `GET /api/v1/authority/status`
    AuthorityStatus,
    /// `POST /api/v1/authority/unlock`
    AuthorityUnlock {
        /// Authority passphrase or TPM PIN (empty for PIN-less TPM PCR-only).
        passphrase: String,
    },
    /// `POST /api/v1/authority/lock`
    AuthorityLock,
    /// `GET /api/v1/status`
    MeshStatus,
    /// `GET /api/v1/doctor`
    Doctor,
    /// `GET /api/v1/roster/log`
    RosterLog {
        /// Maximum entries (`1..=200`).
        limit: Option<usize>,
    },
    /// `GET /api/v1/audit`
    AuditLog {
        /// Maximum entries (`1..=500`).
        limit: Option<usize>,
    },
    /// `GET /api/v1/hub/config`
    HubConfig,
    /// `POST /api/v1/hub/init`
    HubInit(Box<HubInitRequest>),
    /// `POST /api/v1/hub/join`
    HubJoin(Box<HubJoinRequest>),
    /// `POST /api/v1/hub/rekey`
    HubRekey(HubRekeyRequest),
    /// `PUT /api/v1/hub/tunnel`
    HubTunnelSet(Box<HubTunnelUpdateRequest>),
    /// `POST /api/v1/hub/netcheck`
    HubNetcheck(HubNetcheckRequest),
    /// `PUT /api/v1/hub/edge`
    HubEdgeSetup(Box<HubEdgeSetupRequest>),
    /// `POST /api/v1/hub/edge/ext`
    HubEdgeExtAdd(Box<EdgeExtAddRequest>),
    /// `DELETE /api/v1/hub/edge/ext/{name}`
    HubEdgeExtRm {
        /// External WireGuard profile slug.
        name: String,
    },
    /// `POST /api/v1/hub/edge/exit`
    HubEdgeExitSelect(EdgeExitSelectRequest),
    /// `POST /api/v1/hub/edge/fail-mode`
    HubEdgeFailMode(EdgeFailModeSetRequest),
    /// `POST /api/v1/hub/edge/dns`
    HubEdgeDns(EdgeDnsActionRequest),
    /// `POST /api/v1/hub/edge/bypass`
    HubEdgeBypass(EdgeBypassActionRequest),
    /// `POST /api/v1/hub/edge/feeds`
    HubEdgeFeeds(EdgeFeedsActionRequest),
    /// `POST /api/v1/devices`
    DeviceAdd(Box<DeviceAddRequest>),
    /// `POST /api/v1/devices/{name}/renew`
    DeviceRenew(DeviceRenewRequest),
    /// `POST /api/v1/devices/{name}/exit`
    DeviceExit(DeviceExitRequest),
    /// `DELETE /api/v1/devices/{name}`
    DeviceRemove {
        /// Spoke device name.
        name: String,
        /// Optional `--force` stale-base bypass.
        #[serde(default)]
        force: bool,
    },
    /// `POST /api/v1/invites`
    InviteCreate(InviteCreateRequest),
    /// `GET /api/v1/invites/pending`
    InvitePending,
    /// `POST /api/v1/invites/{name}/confirm`
    InviteConfirm(InviteConfirmRequest),
    /// `PATCH /api/v1/nodes/{name}`
    NodeSet(Box<NodeSetRequest>),
    /// `POST /api/v1/revoke`
    Revoke {
        /// Names of members, devices, or invites to revoke.
        names: Vec<String>,
        /// Optional `--force` stale-base bypass.
        #[serde(default)]
        force: bool,
    },
    /// `GET /api/v1/policy`
    PolicyGet,
    /// `POST /api/v1/policy/check`
    PolicyCheck {
        /// Candidate policy TOML.
        toml: String,
    },
    /// `POST /api/v1/policy/plan`
    PolicyPlan {
        /// Candidate policy TOML.
        toml: String,
    },
    /// `POST /api/v1/policy/apply`
    PolicyApply(PolicyApplyRequest),
    /// `GET /api/v1/defense/status`
    DefenseStatus,
    /// `GET /api/v1/defense/bans`
    DefenseBans {
        /// Maximum entries (`1..=256`).
        limit: Option<u32>,
    },
    /// `POST /api/v1/defense/ban`
    DefenseBan(DefenseBanRequest),
    /// `POST /api/v1/defense/unban`
    DefenseUnban {
        /// IPv4, IPv6, or IPv6 `/64` target.
        target: String,
    },
    /// `GET /api/v1/update/status`
    UpdateStatus,
    /// `POST /api/v1/update/check`
    UpdateCheck {
        /// Include prerelease builds.
        #[serde(default)]
        include_prerelease: bool,
    },
    /// `POST /api/v1/update/apply`
    UpdateApply(UpdateApplyRequest),
    /// `POST /api/v1/update/rollback`
    UpdateRollback,
    /// `GET /api/v1/admin/users`
    UsersList,
    /// `POST /api/v1/admin/users`
    UserCreate {
        /// Login username.
        username: String,
        /// Password (min 8 chars).
        password: String,
        /// Granted permissions.
        permissions: PermissionSet,
    },
    /// `PATCH /api/v1/admin/users/{username}`
    UserUpdate {
        /// Login username.
        username: String,
        /// Optional replacement permission set.
        permissions: Option<PermissionSet>,
        /// Optional account disable toggle.
        disabled: Option<bool>,
    },
    /// `POST /api/v1/admin/users/{username}/password`
    UserSetPassword {
        /// Login username.
        username: String,
        /// Replacement password (min 8 chars).
        password: String,
    },
    /// `DELETE /api/v1/admin/users/{username}`
    UserDelete {
        /// Login username.
        username: String,
    },
    /// `GET /api/v1/admin/certs`
    CertsList,
    /// `POST /api/v1/admin/certs`
    CertIssue {
        /// Device label.
        name: String,
        /// Optional spoke name.
        spoke_name: Option<String>,
        /// Granted permissions.
        permissions: PermissionSet,
        /// Validity in days (`1..=360`).
        valid_days: Option<u32>,
        /// Optional Hub URL override.
        hub_url: Option<String>,
    },
    /// `POST /api/v1/admin/certs/invite`
    CertInviteCreate {
        /// Device label.
        name: String,
        /// Optional spoke name.
        spoke_name: Option<String>,
        /// Granted permissions.
        permissions: PermissionSet,
        /// Validity in days (`1..=360`).
        valid_days: Option<u32>,
        /// Invite TTL in seconds.
        ttl_secs: Option<u64>,
        /// Optional Hub URL override.
        hub_url: Option<String>,
    },
    /// `PATCH /api/v1/admin/certs/{id}`
    CertUpdatePerms {
        /// Certificate ID (`adm-...`).
        cert_id: String,
        /// Replacement permissions.
        permissions: PermissionSet,
    },
    /// `POST /api/v1/admin/certs/{id}/revoke`
    CertRevoke {
        /// Certificate ID (`adm-...`).
        cert_id: String,
    },
    /// `POST /api/v1/admin/certs/{id}/rotate`
    CertRotate {
        /// Certificate ID (`adm-...`).
        cert_id: String,
        /// Optional validity in days.
        valid_days: Option<u32>,
        /// Optional Hub URL override.
        hub_url: Option<String>,
    },
    /// `GET /api/v1/admin/crl`
    CrlGet,
    /// `POST /api/v1/admin/crl/refresh`
    CrlRefresh,
}

impl AdminOperation {
    /// Validates parameters and produces the exact [`HttpRequestSpec`] for this operation.
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive single-source-of-truth dispatch table for every admin REST operation"
    )]
    pub fn http_spec(&self) -> Result<HttpRequestSpec, AdminError> {
        match self {
            Self::AuthMe => Ok(get_spec("/api/v1/auth/me", Permission::Read)),
            Self::AdminCatalog => Ok(get_spec("/api/v1/admin/catalog", Permission::Read)),
            Self::AdminOverview => Ok(get_spec("/api/v1/admin/overview", Permission::Read)),
            Self::AdminGraph => Ok(get_spec("/api/v1/admin/graph", Permission::Read)),
            Self::AuthorityStatus => Ok(get_spec("/api/v1/authority/status", Permission::Read)),
            Self::AuthorityUnlock { passphrase } => Ok(HttpRequestSpec {
                method: HttpMethod::Post,
                path: "/api/v1/authority/unlock".to_owned(),
                body: Some(json!({ "passphrase": passphrase })),
                required_permission: Permission::Devices,
                allow_defense_permission: false,
                requires_authority_unlock: false,
                requires_confirmation: false,
            }),
            Self::AuthorityLock => Ok(HttpRequestSpec {
                method: HttpMethod::Post,
                path: "/api/v1/authority/lock".to_owned(),
                body: Some(json!({})),
                required_permission: Permission::Devices,
                allow_defense_permission: false,
                requires_authority_unlock: false,
                requires_confirmation: false,
            }),
            Self::MeshStatus => Ok(get_spec("/api/v1/status", Permission::Read)),
            Self::Doctor => Ok(get_spec("/api/v1/doctor", Permission::Read)),
            Self::RosterLog { limit } => {
                let n = limit.unwrap_or(50).clamp(1, 200);
                Ok(get_spec(
                    &format!("/api/v1/roster/log?limit={n}"),
                    Permission::Read,
                ))
            }
            Self::AuditLog { limit } => {
                let n = limit.unwrap_or(100).clamp(1, 500);
                Ok(get_spec(&format!("/api/v1/audit?limit={n}"), Permission::Read))
            }
            Self::HubConfig => Ok(get_spec("/api/v1/hub/config", Permission::Read)),
            Self::HubInit(req) => {
                if req.name.trim().is_empty() || req.endpoint.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "hub name and spoke endpoint must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/hub/init",
                    to_json(req)?,
                    Permission::Nodes,
                    false,
                    false,
                ))
            }
            Self::HubJoin(req) => {
                if req.token.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "join token must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/hub/join",
                    to_json(req)?,
                    Permission::Nodes,
                    false,
                    false,
                ))
            }
            Self::HubRekey(req) => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/hub/rekey",
                to_json(req)?,
                Permission::Nodes,
                false,
                req.phase.as_deref().unwrap_or("rotate") == "rotate",
            )),
            Self::HubTunnelSet(req) => Ok(mut_spec(
                HttpMethod::Put,
                "/api/v1/hub/tunnel",
                to_json(req)?,
                Permission::Nodes,
                false,
                false,
            )),
            Self::HubNetcheck(req) => {
                if req.probes.len() > MAX_NETCHECK_PROBES {
                    return Err(AdminError::InvalidInput {
                        message: format!("at most {MAX_NETCHECK_PROBES} custom probe endpoints are allowed"),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/hub/netcheck",
                    to_json(req)?,
                    Permission::Nodes,
                    false,
                    false,
                ))
            }
            Self::HubEdgeSetup(req) => Ok(mut_spec(
                HttpMethod::Put,
                "/api/v1/hub/edge",
                to_json(req)?,
                Permission::Nodes,
                false,
                false,
            )),
            Self::HubEdgeExtAdd(req) => {
                validate_path_segment(req.name.trim())?;
                if req.config.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "external WireGuard configuration must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/hub/edge/ext",
                    to_json(req)?,
                    Permission::Nodes,
                    false,
                    false,
                ))
            }
            Self::HubEdgeExtRm { name } => {
                let seg = validate_path_segment(name)?;
                Ok(HttpRequestSpec {
                    method: HttpMethod::Delete,
                    path: format!("/api/v1/hub/edge/ext/{seg}"),
                    body: None,
                    required_permission: Permission::Nodes,
                    allow_defense_permission: false,
                    requires_authority_unlock: false,
                    requires_confirmation: true,
                })
            }
            Self::HubEdgeExitSelect(req) => Ok(edge_runtime_spec("/api/v1/hub/edge/exit", to_json(req)?)),
            Self::HubEdgeFailMode(req) => Ok(edge_runtime_spec("/api/v1/hub/edge/fail-mode", to_json(req)?)),
            Self::HubEdgeDns(req) => Ok(edge_runtime_spec("/api/v1/hub/edge/dns", to_json(req)?)),
            Self::HubEdgeBypass(req) => Ok(edge_runtime_spec("/api/v1/hub/edge/bypass", to_json(req)?)),
            Self::HubEdgeFeeds(req) => Ok(edge_runtime_spec("/api/v1/hub/edge/feeds", to_json(req)?)),
            Self::DeviceAdd(req) => {
                validate_path_segment(req.name.trim())?;
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/devices",
                    to_json(req)?,
                    Permission::Devices,
                    true,
                    false,
                ))
            }
            Self::DeviceRenew(req) => {
                let seg = validate_path_segment(req.name.trim())?;
                Ok(mut_spec(
                    HttpMethod::Post,
                    &format!("/api/v1/devices/{seg}/renew"),
                    json!({ "days": req.days, "force": req.force }),
                    Permission::Devices,
                    true,
                    false,
                ))
            }
            Self::DeviceExit(req) => {
                let seg = validate_path_segment(req.name.trim())?;
                Ok(mut_spec(
                    HttpMethod::Post,
                    &format!("/api/v1/devices/{seg}/exit"),
                    json!({ "enabled": req.enabled, "force": req.force }),
                    Permission::Devices,
                    true,
                    false,
                ))
            }
            Self::DeviceRemove { name, force } => {
                let seg = validate_path_segment(name.trim())?;
                let path = if *force {
                    format!("/api/v1/devices/{seg}?force=true")
                } else {
                    format!("/api/v1/devices/{seg}")
                };
                Ok(HttpRequestSpec {
                    method: HttpMethod::Delete,
                    path,
                    body: None,
                    required_permission: Permission::Devices,
                    allow_defense_permission: false,
                    requires_authority_unlock: true,
                    requires_confirmation: true,
                })
            }
            Self::InviteCreate(req) => {
                validate_path_segment(req.name.trim())?;
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/invites",
                    to_json(req)?,
                    Permission::Invites,
                    true,
                    false,
                ))
            }
            Self::InvitePending => Ok(get_spec("/api/v1/invites/pending", Permission::Read)),
            Self::InviteConfirm(req) => {
                let seg = validate_path_segment(req.name.trim())?;
                if req.fingerprint.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "enrolment fingerprint must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    &format!("/api/v1/invites/{seg}/confirm"),
                    json!({ "fingerprint": req.fingerprint, "force": req.force }),
                    Permission::Invites,
                    true,
                    false,
                ))
            }
            Self::NodeSet(req) => {
                let seg = validate_path_segment(req.name.trim())?;
                Ok(mut_spec(
                    HttpMethod::Patch,
                    &format!("/api/v1/nodes/{seg}"),
                    json!({
                        "add_roles": req.add_roles,
                        "rm_roles": req.rm_roles,
                        "add_tags": req.add_tags,
                        "rm_tags": req.rm_tags,
                        "static_endpoints": req.static_endpoints,
                        "spoke_endpoint": req.spoke_endpoint,
                        "allow_exits": req.allow_exits,
                        "force": req.force,
                    }),
                    Permission::Nodes,
                    true,
                    false,
                ))
            }
            Self::Revoke { names, force } => {
                if names.is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "at least one name is required for revocation".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/revoke",
                    json!({ "names": names, "force": force }),
                    Permission::Nodes,
                    true,
                    true,
                ))
            }
            Self::PolicyGet => Ok(get_spec("/api/v1/policy", Permission::Read)),
            Self::PolicyCheck { toml } => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/policy/check",
                json!({ "toml": toml }),
                Permission::Policy,
                false,
                false,
            )),
            Self::PolicyPlan { toml } => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/policy/plan",
                json!({ "toml": toml }),
                Permission::Policy,
                false,
                false,
            )),
            Self::PolicyApply(req) => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/policy/apply",
                to_json(req)?,
                Permission::Policy,
                true,
                false,
            )),
            Self::DefenseStatus => Ok(get_spec("/api/v1/defense/status", Permission::Read)),
            Self::DefenseBans { limit } => {
                let n = limit.unwrap_or(256).clamp(1, 256);
                Ok(get_spec(
                    &format!("/api/v1/defense/bans?limit={n}"),
                    Permission::Read,
                ))
            }
            Self::DefenseBan(req) => {
                if req.target.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "ban target must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/defense/ban",
                    to_json(req)?,
                    Permission::Defense,
                    false,
                    false,
                ))
            }
            Self::DefenseUnban { target } => {
                if target.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "unban target must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/defense/unban",
                    json!({ "target": target }),
                    Permission::Defense,
                    false,
                    false,
                ))
            }
            Self::UpdateStatus => Ok(get_spec("/api/v1/update/status", Permission::Read)),
            Self::UpdateCheck { include_prerelease } => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/update/check",
                json!({ "include_prerelease": include_prerelease }),
                Permission::Updates,
                false,
                false,
            )),
            Self::UpdateApply(req) => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/update/apply",
                to_json(req)?,
                Permission::Updates,
                false,
                !req.dry_run,
            )),
            Self::UpdateRollback => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/update/rollback",
                json!({}),
                Permission::Updates,
                false,
                true,
            )),
            Self::UsersList => Ok(get_spec("/api/v1/admin/users", Permission::Certs)),
            Self::UserCreate {
                username,
                password,
                permissions,
            } => {
                validate_path_segment(username.trim())?;
                if password.len() < 8 {
                    return Err(AdminError::InvalidInput {
                        message: "password must be at least 8 characters".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/admin/users",
                    json!({ "username": username, "password": password, "permissions": permissions }),
                    Permission::Certs,
                    false,
                    false,
                ))
            }
            Self::UserUpdate {
                username,
                permissions,
                disabled,
            } => {
                let seg = validate_path_segment(username.trim())?;
                Ok(mut_spec(
                    HttpMethod::Patch,
                    &format!("/api/v1/admin/users/{seg}"),
                    json!({ "permissions": permissions, "disabled": disabled }),
                    Permission::Certs,
                    false,
                    false,
                ))
            }
            Self::UserSetPassword { username, password } => {
                let seg = validate_path_segment(username.trim())?;
                if password.len() < 8 {
                    return Err(AdminError::InvalidInput {
                        message: "password must be at least 8 characters".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    &format!("/api/v1/admin/users/{seg}/password"),
                    json!({ "password": password }),
                    Permission::Certs,
                    false,
                    false,
                ))
            }
            Self::UserDelete { username } => {
                let seg = validate_path_segment(username.trim())?;
                Ok(HttpRequestSpec {
                    method: HttpMethod::Delete,
                    path: format!("/api/v1/admin/users/{seg}"),
                    body: None,
                    required_permission: Permission::Certs,
                    allow_defense_permission: false,
                    requires_authority_unlock: false,
                    requires_confirmation: true,
                })
            }
            Self::CertsList => Ok(get_spec("/api/v1/admin/certs", Permission::Certs)),
            Self::CertIssue {
                name,
                spoke_name,
                permissions,
                valid_days,
                hub_url,
            } => {
                if name.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "certificate label must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/admin/certs",
                    json!({
                        "name": name,
                        "spoke_name": spoke_name,
                        "permissions": permissions,
                        "valid_days": valid_days,
                        "hub_url": hub_url,
                    }),
                    Permission::Certs,
                    false,
                    false,
                ))
            }
            Self::CertInviteCreate {
                name,
                spoke_name,
                permissions,
                valid_days,
                ttl_secs,
                hub_url,
            } => {
                if name.trim().is_empty() {
                    return Err(AdminError::InvalidInput {
                        message: "certificate invite label must not be empty".to_owned(),
                    });
                }
                Ok(mut_spec(
                    HttpMethod::Post,
                    "/api/v1/admin/certs/invite",
                    json!({
                        "name": name,
                        "spoke_name": spoke_name,
                        "permissions": permissions,
                        "valid_days": valid_days,
                        "ttl_secs": ttl_secs,
                        "hub_url": hub_url,
                    }),
                    Permission::Certs,
                    false,
                    false,
                ))
            }
            Self::CertUpdatePerms { cert_id, permissions } => {
                let seg = validate_path_segment(cert_id.trim())?;
                Ok(mut_spec(
                    HttpMethod::Patch,
                    &format!("/api/v1/admin/certs/{seg}"),
                    json!({ "permissions": permissions }),
                    Permission::Certs,
                    false,
                    false,
                ))
            }
            Self::CertRevoke { cert_id } => {
                let seg = validate_path_segment(cert_id.trim())?;
                Ok(mut_spec(
                    HttpMethod::Post,
                    &format!("/api/v1/admin/certs/{seg}/revoke"),
                    json!({}),
                    Permission::Certs,
                    false,
                    true,
                ))
            }
            Self::CertRotate {
                cert_id,
                valid_days,
                hub_url,
            } => {
                let seg = validate_path_segment(cert_id.trim())?;
                Ok(mut_spec(
                    HttpMethod::Post,
                    &format!("/api/v1/admin/certs/{seg}/rotate"),
                    json!({ "valid_days": valid_days, "hub_url": hub_url }),
                    Permission::Certs,
                    false,
                    true,
                ))
            }
            Self::CrlGet => Ok(get_spec("/api/v1/admin/crl", Permission::Read)),
            Self::CrlRefresh => Ok(mut_spec(
                HttpMethod::Post,
                "/api/v1/admin/crl/refresh",
                json!({}),
                Permission::Certs,
                false,
                false,
            )),
        }
    }
}

/// Permission-filtered administration capability catalog returned by `GET /api/v1/admin/catalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCatalog {
    /// Granted permissions for the caller.
    pub permissions: PermissionSet,
    /// Whether the caller holds any roster-signing permission.
    pub can_sign_authority: bool,
    /// Whether the caller may execute runtime Edge Shield actions (`nodes` or `defense`).
    pub can_manage_runtime_edge: bool,
    /// All 9 canonical admin sections with accessibility & mutation flags.
    pub sections: Vec<SectionCapability>,
}

impl AdminCatalog {
    /// Builds the canonical 9-section capability catalog for `permissions`.
    pub fn for_permissions(permissions: PermissionSet) -> Self {
        Self {
            permissions,
            can_sign_authority: permissions.can_sign_authority(),
            can_manage_runtime_edge: permissions.can_manage_runtime_edge(),
            sections: AdminSection::ALL
                .into_iter()
                .map(|section| SectionCapability::for_section(section, permissions))
                .collect(),
        }
    }
}

/// Validates a single URL path segment (`^[A-Za-z0-9._-]+$`, rejecting empty, `.`, and `..`)
/// so untrusted identifiers can never traverse across `/api/v1/*` routes.
pub fn validate_path_segment(raw: &str) -> Result<&str, AdminError> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AdminError::InvalidInput {
            message: "invalid identifier in request path (allowed: ASCII letters, digits, '.', '_', '-')"
                .to_owned(),
        });
    }
    Ok(raw)
}

/// Returns `true` only when `input` matches either the full base32 enrolment fingerprint or its
/// final 2 groups (case-insensitive, space- or hyphen-separated; DESIGN.md sections 3.4 and 13.1).
pub fn matches_enrolment_fingerprint(input: &str, expected: &str) -> bool {
    let split_groups = |text: &str| -> Vec<String> {
        text.split(|c: char| c.is_whitespace() || c == '-')
            .filter(|part| !part.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()
    };
    let in_groups = split_groups(input);
    let exp_groups = split_groups(expected);
    if in_groups.is_empty() || exp_groups.is_empty() {
        return false;
    }
    if in_groups == exp_groups {
        return true;
    }
    if exp_groups.len() >= 2
        && in_groups.len() == 2
        && let Some(tail) = exp_groups.get(exp_groups.len() - 2..)
    {
        return tail == in_groups.as_slice();
    }
    false
}

/// Computed set diff between a previous and next string list (used for `NodeSetRequest` roles/tags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDiff {
    /// Items present in `next` but absent from `prev`.
    pub added: Vec<String>,
    /// Items present in `prev` but absent from `next`.
    pub removed: Vec<String>,
}

/// Computes deterministic added/removed sets between `prev` and `next`.
pub fn compute_list_diff(prev: &[String], next: &[String]) -> ListDiff {
    let added = next
        .iter()
        .filter(|item| !prev.contains(*item))
        .cloned()
        .collect();
    let removed = prev
        .iter()
        .filter(|item| !next.contains(*item))
        .cloned()
        .collect();
    ListDiff { added, removed }
}

fn get_spec(path: &str, required_permission: Permission) -> HttpRequestSpec {
    HttpRequestSpec {
        method: HttpMethod::Get,
        path: path.to_owned(),
        body: None,
        required_permission,
        allow_defense_permission: false,
        requires_authority_unlock: false,
        requires_confirmation: false,
    }
}

fn mut_spec(
    method: HttpMethod,
    path: &str,
    body: Value,
    required_permission: Permission,
    requires_authority_unlock: bool,
    requires_confirmation: bool,
) -> HttpRequestSpec {
    HttpRequestSpec {
        method,
        path: path.to_owned(),
        body: Some(body),
        required_permission,
        allow_defense_permission: false,
        requires_authority_unlock,
        requires_confirmation,
    }
}

fn edge_runtime_spec(path: &str, body: Value) -> HttpRequestSpec {
    HttpRequestSpec {
        method: HttpMethod::Post,
        path: path.to_owned(),
        body: Some(body),
        required_permission: Permission::Nodes,
        allow_defense_permission: true,
        requires_authority_unlock: false,
        requires_confirmation: false,
    }
}

fn to_json<T: Serialize>(value: &T) -> Result<Value, AdminError> {
    serde_json::to_value(value).map_err(|err| AdminError::InvalidInput {
        message: format!("failed encoding admin request: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_validator_blocks_traversal() {
        assert_eq!(validate_path_segment("my-iphone_1.0").unwrap(), "my-iphone_1.0");
        for bad in ["", ".", "..", "a/b", "a?b=1", "a#frag", "a%2Fb", "space name"] {
            let _err = validate_path_segment(bad).unwrap_err();
        }
    }

    #[test]
    fn fingerprint_matcher_accepts_full_and_last_two_groups() {
        let expected = "ABCD EFGH IJKL MNOP QRST UVWX";
        assert!(matches_enrolment_fingerprint(expected, expected));
        assert!(matches_enrolment_fingerprint(
            "abcd-efgh-ijkl-mnop-qrst-uvwx",
            expected
        ));
        assert!(matches_enrolment_fingerprint("qrst uvwx", expected));
        assert!(matches_enrolment_fingerprint("QRST-UVWX", expected));
        assert!(!matches_enrolment_fingerprint("UVWX", expected));
        assert!(!matches_enrolment_fingerprint("ABCD EFGH", expected));
        assert!(!matches_enrolment_fingerprint("", expected));
    }

    #[test]
    fn operation_spec_builds_exact_routes_and_rejects_bad_ids() {
        let op = AdminOperation::DeviceRenew(DeviceRenewRequest {
            name: "ipad-pro".to_owned(),
            days: Some(90),
            force: false,
        });
        let spec = op.http_spec().unwrap();
        assert_eq!(spec.method, HttpMethod::Post);
        assert_eq!(spec.path, "/api/v1/devices/ipad-pro/renew");
        assert!(spec.requires_authority_unlock);
        assert!(!spec.requires_confirmation);

        let bad = AdminOperation::DeviceRemove {
            name: "../etc".to_owned(),
            force: false,
        };
        let _err = bad.http_spec().unwrap_err();
    }

    #[test]
    fn catalog_contains_all_nine_sections() {
        let cat = AdminCatalog::for_permissions(PermissionSet::OPERATOR);
        assert_eq!(cat.sections.len(), 9);
        assert!(cat.can_sign_authority);
        assert!(cat.can_manage_runtime_edge);
        let access = cat
            .sections
            .iter()
            .find(|s| s.section == AdminSection::Access)
            .unwrap();
        assert!(!access.accessible);
    }
}
