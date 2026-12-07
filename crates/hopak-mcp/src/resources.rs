//! Live read-only MCP resources (`hopak://…`) exposing hub state, diagnostics, policy, metrics,
//! defense posture, Home Edge Shield status, and roster history.

use hopak_web::perms::{Permission, PermissionSet};

use crate::backend::McpBackend;
use crate::protocol::{ResourceContent, ResourceDefinition};

/// Default number of recent roster log entries returned by `hopak://roster/log`.
const DEFAULT_ROSTER_LOG_LIMIT: usize = 25;

/// Lists all MCP resources permitted by `perms`.
pub fn list(perms: PermissionSet) -> Vec<ResourceDefinition> {
    if !perms.contains(Permission::Read) {
        return Vec::new();
    }
    vec![
        ResourceDefinition {
            uri: "hopak://status".to_owned(),
            name: "Mesh Status".to_owned(),
            description:
                "Live hub mesh status including members, devices/spokes, handshakes, and roster serial."
                    .to_owned(),
            mime_type: "application/json".to_owned(),
        },
        ResourceDefinition {
            uri: "hopak://doctor".to_owned(),
            name: "Hub Doctor Report".to_owned(),
            description: "Host and agent health diagnostics (kernel, forwarding, ufw, nftables, IPv6, LAN)."
                .to_owned(),
            mime_type: "application/json".to_owned(),
        },
        ResourceDefinition {
            uri: "hopak://policy".to_owned(),
            name: "Access Policy TOML".to_owned(),
            description: "Current verified mesh access policy TOML from the active signed roster.".to_owned(),
            mime_type: "text/plain".to_owned(),
        },
        ResourceDefinition {
            uri: "hopak://metrics".to_owned(),
            name: "Prometheus Metrics".to_owned(),
            description: "Agent step timings and counters in Prometheus text exposition format.".to_owned(),
            mime_type: "text/plain".to_owned(),
        },
        ResourceDefinition {
            uri: "hopak://defense/status".to_owned(),
            name: "UDP Port Defense Status".to_owned(),
            description:
                "Adaptive UDP port defense posture, flood state, active bans count, and drop counters."
                    .to_owned(),
            mime_type: "application/json".to_owned(),
        },
        ResourceDefinition {
            uri: "hopak://edge/status".to_owned(),
            name: "Home Edge Shield Status".to_owned(),
            description:
                "Home Edge Shield perimeter firewall, exit failover, DNS filtering, and threat status."
                    .to_owned(),
            mime_type: "application/json".to_owned(),
        },
        ResourceDefinition {
            uri: "hopak://roster/log".to_owned(),
            name: "Roster History".to_owned(),
            description: "Recent verified signed roster history entries (newest first).".to_owned(),
            mime_type: "application/json".to_owned(),
        },
    ]
}

/// Reads one `hopak://…` resource if `perms` grants [`Permission::Read`].
pub async fn read<B: McpBackend>(
    backend: &B,
    perms: PermissionSet,
    uri: &str,
) -> Result<ResourceContent, ResourceReadError> {
    if !perms.contains(Permission::Read) {
        return Err(ResourceReadError::Forbidden);
    }
    match uri {
        "hopak://status" => {
            let val = backend.status().await.map_err(ResourceReadError::Backend)?;
            render_json(uri, &val)
        }
        "hopak://doctor" => {
            let report = backend.doctor().await.map_err(ResourceReadError::Backend)?;
            render_json(uri, &report)
        }
        "hopak://policy" => {
            let doc = backend.policy_get().await.map_err(ResourceReadError::Backend)?;
            Ok(ResourceContent {
                uri: uri.to_owned(),
                mime_type: "text/plain".to_owned(),
                text: format!("# roster_serial = {}\n{}", doc.roster_serial, doc.toml),
            })
        }
        "hopak://metrics" => {
            let text = backend.metrics().await.map_err(ResourceReadError::Backend)?;
            Ok(ResourceContent {
                uri: uri.to_owned(),
                mime_type: "text/plain".to_owned(),
                text,
            })
        }
        "hopak://defense/status" => {
            let val = backend
                .defense_status()
                .await
                .map_err(ResourceReadError::Backend)?;
            render_json(uri, &val)
        }
        "hopak://edge/status" => {
            let val = backend.edge_status().await.map_err(ResourceReadError::Backend)?;
            render_json(uri, &val)
        }
        "hopak://roster/log" => {
            let entries = backend
                .roster_log(DEFAULT_ROSTER_LOG_LIMIT)
                .await
                .map_err(ResourceReadError::Backend)?;
            render_json(uri, &entries)
        }
        _ => Err(ResourceReadError::NotFound { uri: uri.to_owned() }),
    }
}

/// Error returned while reading an MCP resource.
#[derive(Debug)]
pub enum ResourceReadError {
    /// Caller lacks [`Permission::Read`].
    Forbidden,
    /// Resource URI is unknown.
    NotFound {
        /// Requested URI.
        uri: String,
    },
    /// Backend failed while producing the resource.
    Backend(hopak_web::error::BackendError),
    /// Serializing the backend value to JSON failed.
    Serialize(serde_json::Error),
}

fn render_json<T: serde::Serialize>(uri: &str, value: &T) -> Result<ResourceContent, ResourceReadError> {
    let text = serde_json::to_string_pretty(value).map_err(ResourceReadError::Serialize)?;
    Ok(ResourceContent {
        uri: uri.to_owned(),
        mime_type: "application/json".to_owned(),
        text,
    })
}
