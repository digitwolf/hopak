//! `hopak mcp`: local Model Context Protocol (MCP) server wiring [`hopak_mcp`] to the live
//! [`HopakAdminBackend`] (agent socket, coordinator admin socket, Home Edge Shield RPCs,
//! `netcheck`, `bugreport`, and the zeroized authority vault).

use std::fmt::Write as _;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_mcp::backend::{
    EdgeBypassRequest, EdgeDnsRequest, EdgeFailModeRequest, EdgeQuarantineRequest, EdgeThreatsRequest,
    McpBackend, NetcheckRequest,
};
use hopak_mcp::http::{serve_http, validate_loopback};
use hopak_mcp::server::{McpConfig, McpServer};
use hopak_mcp::stdio::serve_stdio;
use hopak_proto::wire::{self, local_request::Req};
use hopak_web::backend::AdminBackend as _;
use hopak_web::error::BackendError;
use hopak_web::perms::{PermissionSet, VaultScope};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::args::{McpArgs, NetcheckArgs, Paths};
use crate::authority::PassphraseSource;
use crate::web_backend::HopakAdminBackend;
use crate::{bugreport, edge, netcheck};

/// Maximum bearer token file size accepted by `--token-file` (1 KiB).
const MAX_HTTP_TOKEN_BYTES: usize = 1024;

impl McpBackend for HopakAdminBackend {
    async fn netcheck(&self, req: NetcheckRequest) -> Result<Value, BackendError> {
        let args = NetcheckArgs {
            json: true,
            timeout: req.timeout_s.unwrap_or(NetcheckArgs::TIMEOUT_S).clamp(1, 10),
            probes: req.probes,
        };
        Ok(netcheck::collect(self.paths(), &args).await)
    }

    async fn bugreport(&self) -> Result<Value, BackendError> {
        Ok(bugreport::collect(self.paths()).await)
    }

    async fn edge_status(&self) -> Result<Value, BackendError> {
        call_edge(self.paths(), Req::EdgeStatus(wire::EdgeStatus {})).await
    }

    async fn edge_threats(&self, req: EdgeThreatsRequest) -> Result<Value, BackendError> {
        call_edge(
            self.paths(),
            Req::EdgeThreats(wire::EdgeThreats {
                limit: req.limit.unwrap_or(50),
                min_severity: req.min_severity.unwrap_or_default(),
                client_ip: req.client_ip.unwrap_or_default(),
            }),
        )
        .await
    }

    async fn edge_clients(&self, limit: u32) -> Result<Value, BackendError> {
        call_edge(self.paths(), Req::EdgeClients(wire::EdgeClients { limit })).await
    }

    async fn edge_exit_select(&self, target: String) -> Result<Value, BackendError> {
        call_edge(self.paths(), Req::EdgeExitSelect(wire::EdgeExitSelect { target })).await
    }

    async fn edge_fail_mode(&self, req: EdgeFailModeRequest) -> Result<Value, BackendError> {
        call_edge(
            self.paths(),
            Req::EdgeFailMode(wire::EdgeFailMode {
                mode: req.mode,
                ttl_s: req.ttl_s.unwrap_or(0),
            }),
        )
        .await
    }

    async fn edge_dns(&self, req: EdgeDnsRequest) -> Result<Value, BackendError> {
        call_edge(
            self.paths(),
            Req::EdgeDnsCmd(wire::EdgeDnsCmd {
                action: req.action,
                domain: req.domain.unwrap_or_default(),
                pause_s: req.pause_s.unwrap_or(0),
            }),
        )
        .await
    }

    async fn edge_quarantine(&self, req: EdgeQuarantineRequest) -> Result<Value, BackendError> {
        let parsed_ip =
            IpAddr::from_str(req.client_ip.trim()).map_err(|err| BackendError::InvalidRequest {
                message: format!("invalid client_ip {:?}: {err}", req.client_ip),
            })?;
        call_edge(
            self.paths(),
            Req::EdgeQuarantine(wire::EdgeQuarantine {
                client_ip: parsed_ip.to_string(),
                active: req.active,
                ttl_s: req.ttl_s.unwrap_or(0),
                reason: req.reason.unwrap_or_else(|| "MCP operator".to_owned()),
            }),
        )
        .await
    }

    async fn edge_bypass(&self, req: EdgeBypassRequest) -> Result<Value, BackendError> {
        call_edge(
            self.paths(),
            Req::EdgeBypass(wire::EdgeBypass {
                action: req.action,
                target: req.target.unwrap_or_default(),
                reason: req.reason.unwrap_or_else(|| "MCP operator".to_owned()),
            }),
        )
        .await
    }

    async fn edge_feeds(&self, action: String) -> Result<Value, BackendError> {
        call_edge(self.paths(), Req::EdgeFeedsCmd(wire::EdgeFeedsCmd { action })).await
    }
}

async fn call_edge(paths: &Paths, req: Req) -> Result<Value, BackendError> {
    edge::call_edge_json(&paths.agent_socket, req)
        .await
        .map_err(|err| BackendError::Unavailable {
            message: format!("{err:#}"),
        })
}

/// Runs `hopak mcp` (either printing Claude MCP setup instructions, serving stdio, or serving
/// localhost Streamable HTTP).
pub async fn run(paths: &Paths, args: &McpArgs) -> anyhow::Result<()> {
    let permissions = PermissionSet::parse_spec(&args.perms)
        .with_context(|| format!("parsing --perms {:?}", args.perms))?;
    if let Some(addr) = args.http {
        validate_loopback(addr).context("validating --http loopback address")?;
    }

    if args.print_claude_config {
        let mut out = std::io::stdout().lock();
        print_claude_config(paths, args, permissions, &mut out)?;
        out.flush()?;
        return Ok(());
    }

    // Route all diagnostic logs strictly to stderr so stdio JSON-RPC frames on stdout stay pure.
    let _subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    let bearer_token = match &args.token_file {
        Some(path) => Some(read_token_file(path)?),
        None => None,
    };

    let vault_idle = Duration::from_secs(args.vault_timeout_mins.saturating_mul(60));
    let backend = Arc::new(HopakAdminBackend::new(paths.clone(), vault_idle));

    let shared_vault_scope = if let Some(pass_path) = &args.passphrase_file {
        warn_if_broad_permissions(pass_path, "passphrase");
        let passphrase = PassphraseSource::File(pass_path.clone())
            .read("authority passphrase: ", false)
            .with_context(|| format!("reading --passphrase-file {}", pass_path.display()))?;
        let scope = VaultScope::Mcp("startup".to_owned());
        let status = backend
            .authority_unlock(&scope, passphrase)
            .await
            .context("unlocking authority key from --passphrase-file")?;
        tracing::info!(
            key_fingerprint = status.key_fingerprint.as_deref().unwrap_or("unknown"),
            idle_timeout_secs = status.idle_timeout_secs,
            "authority key unsealed into zeroized MCP vault from --passphrase-file"
        );
        Some(scope)
    } else {
        None
    };

    let config = McpConfig {
        permissions,
        allow_passphrase_tool: args.allow_vault_unlock_tool,
        shared_vault_scope,
    };
    let server = Arc::new(McpServer::new(backend, config));

    if let Some(addr) = args.http {
        tracing::info!(
            listen = %addr,
            perms = %permissions,
            token_required = bearer_token.is_some(),
            "starting hopak-mcp localhost Streamable HTTP server"
        );
        serve_http(server, addr, bearer_token, shutdown_signal())
            .await
            .context("running hopak-mcp HTTP server")?;
    } else {
        tracing::info!(
            perms = %permissions,
            allow_vault_unlock_tool = args.allow_vault_unlock_tool,
            "starting hopak-mcp stdio server"
        );
        let reader = tokio::io::BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        serve_stdio(
            &server,
            VaultScope::Mcp("stdio".to_owned()),
            reader,
            writer,
            shutdown_signal(),
        )
        .await
        .context("running hopak-mcp stdio server")?;
    }
    Ok(())
}

/// Prints ready-to-use `claude mcp add` and `.mcp.json` configuration snippets for this hub.
pub fn print_claude_config(
    paths: &Paths,
    args: &McpArgs,
    permissions: PermissionSet,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let perms_csv = permissions.to_csv();
    if let Some(addr) = args.http {
        let url = format!("http://{addr}/mcp");
        writeln!(
            out,
            "# 1. Start hopak-mcp on localhost (as root / hub admin user):"
        )?;
        let mut serve_cmd = format!("hopak mcp --http {addr} --perms {perms_csv}");
        if let Some(token_path) = &args.token_file {
            let _wrote = write!(serve_cmd, " --token-file {}", token_path.display());
        }
        if let Some(pass_path) = &args.passphrase_file {
            let _wrote = write!(serve_cmd, " --passphrase-file {}", pass_path.display());
        }
        writeln!(out, "  {serve_cmd}\n")?;
        writeln!(out, "# 2. Register in Claude Code:")?;
        if args.token_file.is_some() {
            writeln!(
                out,
                "  claude mcp add --transport http hopak {url} --header \"Authorization: Bearer <TOKEN>\""
            )?;
        } else {
            writeln!(out, "  claude mcp add --transport http hopak {url}")?;
        }
        let snippet = json!({
            "mcpServers": {
                "hopak": {
                    "type": "http",
                    "url": url
                }
            }
        });
        writeln!(
            out,
            "\n# Or add to .mcp.json:\n{}",
            serde_json::to_string_pretty(&snippet)?
        )?;
        return Ok(());
    }

    let mut cli_tokens = vec!["mcp".to_owned(), "--perms".to_owned(), perms_csv];
    if paths.agent_socket != Path::new("/run/hopak/agent.sock") {
        cli_tokens.push("--agent-socket".to_owned());
        cli_tokens.push(paths.agent_socket.display().to_string());
    }
    if paths.coord_socket != Path::new("/run/hopak-coord/admin.sock") {
        cli_tokens.push("--coord-socket".to_owned());
        cli_tokens.push(paths.coord_socket.display().to_string());
    }
    if paths.admin_dir != Path::new("/var/lib/hopak-admin") {
        cli_tokens.push("--admin-dir".to_owned());
        cli_tokens.push(paths.admin_dir.display().to_string());
    }
    if let Some(pass_path) = &args.passphrase_file {
        cli_tokens.push("--passphrase-file".to_owned());
        cli_tokens.push(pass_path.display().to_string());
    }
    if args.allow_vault_unlock_tool {
        cli_tokens.push("--allow-vault-unlock-tool".to_owned());
    }

    writeln!(out, "# Register in Claude Code on this hub:")?;
    writeln!(out, "  claude mcp add hopak -- hopak {}\n", cli_tokens.join(" "))?;
    let snippet = json!({
        "mcpServers": {
            "hopak": {
                "command": "hopak",
                "args": cli_tokens
            }
        }
    });
    writeln!(
        out,
        "# Or add to .mcp.json:\n{}",
        serde_json::to_string_pretty(&snippet)?
    )?;
    Ok(())
}

fn read_token_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    warn_if_broad_permissions(path, "HTTP bearer token");
    let raw = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading --token-file {}", path.display()))?,
    );
    let first_line = raw.lines().next().unwrap_or("").trim();
    if first_line.is_empty() {
        bail!("--token-file {} is empty", path.display());
    }
    if first_line.len() > MAX_HTTP_TOKEN_BYTES {
        bail!(
            "--token-file {} exceeds {MAX_HTTP_TOKEN_BYTES} bytes",
            path.display()
        );
    }
    Ok(Zeroizing::new(first_line.to_owned()))
}

fn warn_if_broad_permissions(path: &Path, kind: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{mode:04o}"),
                    kind,
                    "secret file is group- or world-accessible; recommend chmod 0600"
                );
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _res = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _res = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    use super::*;

    fn default_paths() -> Paths {
        Paths {
            agent_socket: PathBuf::from("/run/hopak/agent.sock"),
            coord_socket: PathBuf::from("/run/hopak-coord/admin.sock"),
            admin_dir: PathBuf::from("/var/lib/hopak-admin"),
        }
    }

    #[test]
    fn print_claude_config_stdio_and_http() {
        let paths = default_paths();
        let stdio_args = McpArgs {
            perms: "operator".to_owned(),
            http: None,
            token_file: None,
            passphrase_file: Some(PathBuf::from("/run/credentials/hopak-pass")),
            vault_timeout_mins: 60,
            allow_vault_unlock_tool: false,
            print_claude_config: true,
        };
        let mut buf = Vec::new();
        print_claude_config(&paths, &stdio_args, PermissionSet::OPERATOR, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("claude mcp add hopak -- hopak mcp --perms read,devices,invites,defense"));
        assert!(text.contains("--passphrase-file /run/credentials/hopak-pass"));

        let http_args = McpArgs {
            perms: "viewer".to_owned(),
            http: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765)),
            token_file: Some(PathBuf::from("/etc/hopak/mcp.token")),
            passphrase_file: None,
            vault_timeout_mins: 60,
            allow_vault_unlock_tool: false,
            print_claude_config: true,
        };
        let mut http_buf = Vec::new();
        print_claude_config(&paths, &http_args, PermissionSet::VIEWER, &mut http_buf).unwrap();
        let http_text = String::from_utf8(http_buf).unwrap();
        assert!(http_text.contains("http://127.0.0.1:8765/mcp"));
        assert!(http_text.contains("Authorization: Bearer <TOKEN>"));
    }

    #[test]
    fn read_token_file_trims_and_rejects_empty() {
        let dir = tempfile::tempdir().unwrap();
        let ok_path = dir.path().join("token");
        std::fs::write(&ok_path, "  super-secret-token \nsecond-line\n").unwrap();
        assert_eq!(read_token_file(&ok_path).unwrap().as_str(), "super-secret-token");

        let empty_path = dir.path().join("empty");
        std::fs::write(&empty_path, "   \n").unwrap();
        let _err = read_token_file(&empty_path).unwrap_err();
    }
}
