//! MCP tool dispatch, argument validation, RBAC enforcement, and secret-safe result rendering.

use std::time::Instant;

use hopak_trust::Passphrase;
use hopak_web::backend::{
    DefenseBanRequest, DeviceAddRequest, DeviceExitRequest, DeviceRenewRequest, InviteConfirmRequest,
    InviteCreateRequest, NodeSetRequest, PolicyApplyRequest, UpdateApplyRequest,
};
use hopak_web::error::BackendError;
use hopak_web::perms::{PermissionSet, VaultScope};
use hopak_web::session::VaultUnlockRateLimiter;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::backend::{
    EdgeBypassRequest, EdgeDnsRequest, EdgeFailModeRequest, EdgeQuarantineRequest, EdgeThreatsRequest,
    McpBackend, NetcheckRequest,
};
use crate::protocol::{ToolCallResult, ToolDefinition};
use crate::tool_defs;

/// Default and maximum bounds for paginated / probed MCP tool inputs.
const DEFAULT_ROSTER_LOG_LIMIT: usize = 20;
const MAX_ROSTER_LOG_LIMIT: usize = 200;
const DEFAULT_DEFENSE_BANS_LIMIT: u32 = 50;
const MAX_DEFENSE_BANS_LIMIT: u32 = 256;
const DEFAULT_EDGE_LIMIT: u32 = 50;
const MAX_EDGE_LIMIT: u32 = 500;
const MAX_NETCHECK_PROBES: usize = 16;
const MIN_NETCHECK_TIMEOUT_S: u64 = 1;
const MAX_NETCHECK_TIMEOUT_S: u64 = 10;

/// Returns the list of MCP tools visible under `perms` and `allow_passphrase_tool`.
pub fn list_tools(perms: PermissionSet, allow_passphrase_tool: bool) -> Vec<ToolDefinition> {
    tool_defs::permitted_definitions(perms, allow_passphrase_tool)
}

/// Per-invocation security and rate-limiting context passed to [`call_tool`].
#[derive(Debug)]
pub struct ToolCallContext<'a> {
    /// Permissions granted to the MCP server instance.
    pub permissions: PermissionSet,
    /// Whether the opt-in `hopak_authority_unlock` tool is enabled.
    pub allow_passphrase_tool: bool,
    /// Exponential-backoff rate limiter guarding `hopak_authority_unlock`.
    pub vault_rate_limiter: &'a VaultUnlockRateLimiter,
    /// Bounded concurrency semaphore guarding `2 GiB` Argon2id authority unsealing.
    pub argon2_permits: &'a Semaphore,
    /// Authority vault scope owning any unsealed key for this invocation.
    pub scope: &'a VaultScope,
    /// Actor identifier recorded in structured audit logs.
    pub actor_label: &'a str,
    /// Stable principal identifier used as the `VaultUnlockRateLimiter` bucket key.
    pub rate_limit_key: &'a str,
}

/// Validates permissions and executes a single MCP `tools/call` invocation.
///
/// Unknown tools return `None` so the caller can report an invalid-params error; all permission,
/// validation, and backend failures are returned as `Some(ToolCallResult)` with `is_error: Some(true)`
/// and zero secret leakage.
pub async fn call_tool<B: McpBackend>(
    backend: &B,
    ctx: &ToolCallContext<'_>,
    name: &str,
    raw_args: Value,
) -> Option<ToolCallResult> {
    let spec = tool_defs::find_spec(name)?;
    if !spec.access.is_allowed(ctx.permissions, ctx.allow_passphrase_tool) {
        tracing::warn!(
            tool = name,
            actor = ctx.actor_label,
            "MCP tool denied by permissions"
        );
        return Some(ToolCallResult::error(spec.access.denial_reason(name)));
    }

    let args = match raw_args {
        Value::Null => json!({}),
        other => other,
    };

    tracing::info!(tool = name, actor = ctx.actor_label, "invoking MCP tool");
    let result = dispatch(
        backend,
        ctx.vault_rate_limiter,
        ctx.argon2_permits,
        ctx.scope,
        ctx.rate_limit_key,
        name,
        args,
    )
    .await;
    Some(result)
}

#[expect(
    clippy::too_many_lines,
    reason = "single exhaustive dispatch table over Hopak MCP tools keeps routing auditable"
)]
async fn dispatch<B: McpBackend>(
    backend: &B,
    vault_rate_limiter: &VaultUnlockRateLimiter,
    argon2_permits: &Semaphore,
    scope: &VaultScope,
    rate_limit_key: &str,
    name: &str,
    args: Value,
) -> ToolCallResult {
    match name {
        "hopak_status" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.status().await)
        }
        "hopak_doctor" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.doctor().await)
        }
        "hopak_metrics" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            match backend.metrics().await {
                Ok(text) => ToolCallResult::text(text),
                Err(err) => backend_err(&err),
            }
        }
        "hopak_netcheck" => {
            let input: NetcheckInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if let Some(t) = input.timeout_s
                && !(MIN_NETCHECK_TIMEOUT_S..=MAX_NETCHECK_TIMEOUT_S).contains(&t)
            {
                return ToolCallResult::error(format!(
                    "timeout_s must be between {MIN_NETCHECK_TIMEOUT_S} and {MAX_NETCHECK_TIMEOUT_S}"
                ));
            }
            if input.probes.len() > MAX_NETCHECK_PROBES {
                return ToolCallResult::error(format!(
                    "at most {MAX_NETCHECK_PROBES} UDP probes are allowed per call"
                ));
            }
            map_json(
                backend
                    .netcheck(NetcheckRequest {
                        timeout_s: input.timeout_s,
                        probes: input.probes,
                    })
                    .await,
            )
        }
        "hopak_bugreport" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.bugreport().await)
        }
        "hopak_roster_log" => {
            let input: LimitUsizeArgs = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let limit = input
                .limit
                .unwrap_or(DEFAULT_ROSTER_LOG_LIMIT)
                .clamp(1, MAX_ROSTER_LOG_LIMIT);
            map_json(backend.roster_log(limit).await)
        }
        "hopak_authority_status" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.authority_status(scope).await)
        }
        "hopak_authority_lock" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.authority_lock(scope).await)
        }
        "hopak_authority_unlock" => {
            let input: AuthorityUnlockInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let mut passphrase = input.passphrase;
            if passphrase.is_empty() {
                return ToolCallResult::error("passphrase must not be empty");
            }
            let now = Instant::now();
            if let Err(rate_err) = vault_rate_limiter.check(rate_limit_key, now) {
                return ToolCallResult::error(rate_err.to_string());
            }
            let Ok(_permit) = argon2_permits.try_acquire() else {
                return ToolCallResult::error("key derivation is busy; retry in 2s");
            };
            let secret = Passphrase::from_bytes(std::mem::take(&mut *passphrase).into_bytes());
            match backend.authority_unlock(scope, secret).await {
                Ok(status) => {
                    vault_rate_limiter.record_success(rate_limit_key);
                    ToolCallResult::json(&status)
                }
                Err(BackendError::InvalidPassphrase) => {
                    vault_rate_limiter.record_failure(rate_limit_key, Instant::now());
                    ToolCallResult::error("invalid authority key passphrase")
                }
                Err(err) => backend_err(&err),
            }
        }
        "hopak_invite_pending" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.invite_pending().await)
        }
        "hopak_policy_get" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.policy_get().await)
        }
        "hopak_policy_check" => {
            let input: PolicyTomlInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(backend.policy_check(input.toml).await)
        }
        "hopak_policy_plan" => {
            let input: PolicyTomlInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(backend.policy_plan(input.toml).await)
        }
        "hopak_policy_apply" => {
            let input: PolicyApplyInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .policy_apply(
                        scope,
                        PolicyApplyRequest {
                            toml: input.toml,
                            plan_hash: input.plan_hash,
                            force: input.force,
                        },
                    )
                    .await,
            )
        }
        "hopak_defense_status" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.defense_status().await)
        }
        "hopak_defense_bans" => {
            let input: LimitU32Args = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let limit = input
                .limit
                .unwrap_or(DEFAULT_DEFENSE_BANS_LIMIT)
                .clamp(1, MAX_DEFENSE_BANS_LIMIT);
            map_json(backend.defense_bans(limit).await)
        }
        "hopak_defense_ban" => {
            let input: DefenseBanInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .defense_ban(DefenseBanRequest {
                        target: input.target,
                        ttl: input.ttl,
                        reason: input.reason,
                    })
                    .await,
            )
        }
        "hopak_defense_unban" => {
            let input: DefenseUnbanInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(backend.defense_unban(input.target).await)
        }
        "hopak_device_add" => {
            let input: DeviceAddInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let include_qr = input.include_qr_svg;
            let req = DeviceAddRequest {
                name: input.name,
                gateway: input.gateway,
                tags: input.tags,
                days: input.days,
                lan_endpoint: input.lan_endpoint,
                exit: input.exit,
                dns: input.dns,
                force: input.force,
            };
            match backend.device_add(scope, req).await {
                Ok(res) => {
                    let mut payload = json!({
                        "name": res.name,
                        "roster_serial": res.roster_serial,
                        "gateway": res.gateway,
                        "x509_authenticated": res.x509_authenticated,
                        "config": res.config.as_str(),
                        "details": res.details,
                        "warning": "One-time secret: contains device PrivateKey (and QUIC identity seed / \
                                    optional PresharedKey); store safely and do not share."
                    });
                    if let Some(obj) = payload.as_object_mut() {
                        if let Some(lan) = &res.lan_config {
                            obj.insert("lan_config".to_owned(), Value::String(lan.as_str().to_owned()));
                        }
                        if include_qr {
                            obj.insert("qr_svg".to_owned(), Value::String(res.qr_svg.as_str().to_owned()));
                            if let Some(lan_qr) = &res.lan_qr_svg {
                                obj.insert(
                                    "lan_qr_svg".to_owned(),
                                    Value::String(lan_qr.as_str().to_owned()),
                                );
                            }
                        }
                    }
                    ToolCallResult::json(&payload)
                }
                Err(err) => backend_err(&err),
            }
        }
        "hopak_device_renew" => {
            let input: DeviceRenewInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .device_renew(
                        scope,
                        DeviceRenewRequest {
                            name: input.name,
                            days: input.days,
                            force: input.force,
                        },
                    )
                    .await,
            )
        }
        "hopak_device_exit" => {
            let input: DeviceExitInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .device_exit(
                        scope,
                        DeviceExitRequest {
                            name: input.name,
                            enabled: input.enabled,
                            force: input.force,
                        },
                    )
                    .await,
            )
        }
        "hopak_device_remove" => {
            let input: DeviceRemoveInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(backend.device_rm(scope, input.name, input.force).await)
        }
        "hopak_invite_create" => {
            let input: InviteCreateInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let include_qr = input.include_qr_svg;
            let req = InviteCreateRequest {
                name: input.name,
                tags: input.tags,
                roles: input.roles,
                expires: input.expires,
                force: input.force,
            };
            match backend.invite_create(scope, req).await {
                Ok(res) => {
                    let mut payload = json!({
                        "name": res.name,
                        "node_id": res.node_id,
                        "roster_serial": res.roster_serial,
                        "token": res.token.as_str(),
                        "not_after": res.not_after,
                        "details": res.details,
                        "warning": "One-time secret join token; deliver securely to the new host \
                                    and run `hopak join`."
                    });
                    if include_qr && let Some(obj) = payload.as_object_mut() {
                        obj.insert("qr_svg".to_owned(), Value::String(res.qr_svg.as_str().to_owned()));
                    }
                    ToolCallResult::json(&payload)
                }
                Err(err) => backend_err(&err),
            }
        }
        "hopak_invite_confirm" => {
            let input: InviteConfirmInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .invite_confirm(
                        scope,
                        InviteConfirmRequest {
                            name: input.name,
                            fingerprint: input.fingerprint,
                            force: input.force,
                        },
                    )
                    .await,
            )
        }
        "hopak_node_set" => {
            let input: NodeSetInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .node_set(
                        scope,
                        NodeSetRequest {
                            name: input.name,
                            add_roles: input.add_roles,
                            rm_roles: input.rm_roles,
                            add_tags: input.add_tags,
                            rm_tags: input.rm_tags,
                            static_endpoints: input.static_endpoints,
                            spoke_endpoint: input.spoke_endpoint,
                            allow_exits: input.allow_exits,
                            force: input.force,
                        },
                    )
                    .await,
            )
        }
        "hopak_revoke" => {
            let input: RevokeInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if input.names.is_empty() {
                return ToolCallResult::error("at least one name is required");
            }
            map_json(backend.revoke(scope, input.names, input.force).await)
        }
        "hopak_edge_status" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.edge_status().await)
        }
        "hopak_edge_threats" => {
            let input: EdgeThreatsInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let limit = input.limit.unwrap_or(DEFAULT_EDGE_LIMIT).clamp(1, MAX_EDGE_LIMIT);
            map_json(
                backend
                    .edge_threats(EdgeThreatsRequest {
                        limit: Some(limit),
                        min_severity: input.min_severity,
                        client_ip: input.client_ip,
                    })
                    .await,
            )
        }
        "hopak_edge_clients" => {
            let input: LimitU32Args = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let limit = input.limit.unwrap_or(DEFAULT_EDGE_LIMIT).clamp(1, MAX_EDGE_LIMIT);
            map_json(backend.edge_clients(limit).await)
        }
        "hopak_edge_bypass_list" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(
                backend
                    .edge_bypass(EdgeBypassRequest {
                        action: "ls".to_owned(),
                        target: None,
                        reason: None,
                    })
                    .await,
            )
        }
        "hopak_edge_feeds_status" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.edge_feeds("status".to_owned()).await)
        }
        "hopak_edge_exit_select" => {
            let input: EdgeExitSelectInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(backend.edge_exit_select(input.target).await)
        }
        "hopak_edge_fail_mode" => {
            let input: EdgeFailModeInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if !matches!(input.mode.as_str(), "open" | "closed") {
                return ToolCallResult::error("mode must be \"open\" or \"closed\"");
            }
            map_json(
                backend
                    .edge_fail_mode(EdgeFailModeRequest {
                        mode: input.mode,
                        ttl_s: input.ttl_s,
                    })
                    .await,
            )
        }
        "hopak_edge_dns" => {
            let input: EdgeDnsInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if !matches!(
                input.action.as_str(),
                "stats" | "pause" | "resume" | "allow" | "block" | "unallow" | "unblock"
            ) {
                return ToolCallResult::error(
                    "action must be one of stats, pause, resume, allow, block, unallow, unblock",
                );
            }
            map_json(
                backend
                    .edge_dns(EdgeDnsRequest {
                        action: input.action,
                        domain: input.domain,
                        pause_s: input.pause_s,
                    })
                    .await,
            )
        }
        "hopak_edge_quarantine" => {
            let input: EdgeQuarantineInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .edge_quarantine(EdgeQuarantineRequest {
                        client_ip: input.client_ip,
                        active: input.active,
                        ttl_s: input.ttl_s,
                        reason: input.reason,
                    })
                    .await,
            )
        }
        "hopak_edge_bypass" => {
            let input: EdgeBypassMutateInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if !matches!(input.action.as_str(), "add" | "rm") {
                return ToolCallResult::error("action must be \"add\" or \"rm\"");
            }
            map_json(
                backend
                    .edge_bypass(EdgeBypassRequest {
                        action: input.action,
                        target: Some(input.target),
                        reason: input.reason,
                    })
                    .await,
            )
        }
        "hopak_edge_feeds_reload" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.edge_feeds("reload".to_owned()).await)
        }
        "hopak_update_status" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.update_status().await)
        }
        "hopak_update_check" => {
            let input: UpdateCheckInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(backend.update_check(input.include_prerelease).await)
        }
        "hopak_update_apply" => {
            let input: UpdateApplyInput = match parse_args(args) {
                Ok(v) => v,
                Err(err) => return err,
            };
            map_json(
                backend
                    .update_apply(UpdateApplyRequest {
                        version: input.version,
                        include_prerelease: input.include_prerelease,
                        dry_run: input.dry_run,
                    })
                    .await,
            )
        }
        "hopak_update_rollback" => {
            if let Err(err) = parse_args::<EmptyArgs>(args) {
                return err;
            }
            map_json(backend.update_rollback().await)
        }
        other => ToolCallResult::error(format!("unknown tool `{other}`")),
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(value: Value) -> Result<T, ToolCallResult> {
    serde_json::from_value(value).map_err(|err| ToolCallResult::error(format!("invalid arguments: {err}")))
}

fn map_json<T: serde::Serialize>(res: Result<T, BackendError>) -> ToolCallResult {
    match res {
        Ok(val) => ToolCallResult::json(&val),
        Err(err) => backend_err(&err),
    }
}

fn backend_err(err: &BackendError) -> ToolCallResult {
    ToolCallResult::error(hopak_web::error::format_chain(err))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitUsizeArgs {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitU32Args {
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetcheckInput {
    #[serde(default)]
    timeout_s: Option<u64>,
    #[serde(default)]
    probes: Vec<String>,
}

fn deserialize_zeroizing_string<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityUnlockInput {
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    passphrase: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyTomlInput {
    toml: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyApplyInput {
    toml: String,
    plan_hash: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefenseBanInput {
    target: String,
    #[serde(default)]
    ttl: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefenseUnbanInput {
    target: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceAddInput {
    name: String,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    days: Option<u32>,
    #[serde(default)]
    lan_endpoint: Option<String>,
    #[serde(default)]
    exit: bool,
    #[serde(default)]
    dns: Vec<String>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    include_qr_svg: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRenewInput {
    name: String,
    #[serde(default)]
    days: Option<u32>,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceExitInput {
    name: String,
    enabled: bool,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRemoveInput {
    name: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteCreateInput {
    name: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    expires: Option<String>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    include_qr_svg: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteConfirmInput {
    name: String,
    fingerprint: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeSetInput {
    name: String,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInput {
    names: Vec<String>,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeThreatsInput {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    client_ip: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeExitSelectInput {
    target: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeFailModeInput {
    mode: String,
    #[serde(default)]
    ttl_s: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeDnsInput {
    action: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    pause_s: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeQuarantineInput {
    client_ip: String,
    active: bool,
    #[serde(default)]
    ttl_s: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeBypassMutateInput {
    action: String,
    target: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateCheckInput {
    #[serde(default)]
    include_prerelease: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateApplyInput {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    include_prerelease: bool,
    #[serde(default)]
    dry_run: bool,
}
