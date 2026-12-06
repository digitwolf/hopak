//! `hopak web`: CLI commands for initializing, serving, and managing the router-style HTTPS web
//! interface and iOS mTLS admin certificates.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_web::api::{AppState, build_router};
use hopak_web::perms::PermissionSet;
use hopak_web::pki::{DEFAULT_CRL_VALIDITY_SECS, unix_now};
use hopak_web::session::{LoginRateLimiter, SessionManager};
use hopak_web::store::WebStore;
use hopak_web::tls::{build_tls_acceptor_with_crl, serve_https};
use qrcode::QrCode;
use qrcode::render::unicode;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::args::{
    Paths, WebCaCommand, WebCertCommand, WebCertIssueArgs, WebCertPermsArgs, WebCertRevokeArgs,
    WebCertRotateArgs, WebCommand, WebCrlArgs, WebCrlFormat, WebInitArgs, WebServeArgs, WebUserAddArgs,
    WebUserCommand, WebUserPasswdArgs, WebUserRmArgs,
};
use crate::authority::read_terminal;
use crate::status;
use crate::web_backend::HopakAdminBackend;

/// Dispatches `hopak web <subcommand>`.
pub async fn run(paths: &Paths, command: WebCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match command {
        WebCommand::Init(args) => init(paths, &args, out).await,
        WebCommand::Serve(args) => serve(paths, &args, out).await,
        WebCommand::User(cmd) => user_cmd(cmd, out),
        WebCommand::Cert(cmd) => cert_cmd(paths, cmd, out).await,
        WebCommand::Ca(WebCaCommand::Show { web_dir }) => ca_show(&web_dir, out),
        WebCommand::Crl(args) => crl_cmd(&args, out),
    }
}

/// Initializes `<web_dir>/web.db`, generates the Hub Admin CA & server TLS cert, and creates the
/// initial router login account.
async fn init(paths: &Paths, args: &WebInitArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(&args.web_dir).context("opening hopak-web store")?;
    let sans = collect_server_sans(paths, &args.sans).await;
    let (ca, server) = store
        .ensure_pki(&sans)
        .context("initializing Hub Admin CA and server TLS certificate")?;

    let password = read_password(args.password_file.as_deref(), "router web admin password: ", true)?;
    let perms = PermissionSet::parse_spec(&args.perms).context("parsing permissions")?;
    let user = store
        .create_user(&args.username, &password, perms)
        .context("creating initial router admin user")?;
    store.record_audit(
        "cli",
        "cli",
        "web.init",
        &user.username,
        "ok",
        &format!("ca_fp={}", ca.fingerprint()),
    );

    writeln!(out, "hopak-web initialized in {}", args.web_dir.display())?;
    writeln!(out, "hub admin CA fingerprint: {}", ca.fingerprint())?;
    writeln!(out, "server TLS SANs: {}", server.sans.join(", "))?;
    writeln!(
        out,
        "admin user {:?} created with permissions: {}",
        user.username,
        user.permissions.to_csv()
    )?;
    writeln!(
        out,
        "\nStart the web console with:\n  sudo hopak web serve --web-dir {} --listen 0.0.0.0:8443",
        args.web_dir.display()
    )?;
    Ok(())
}

/// Runs the HTTPS + mTLS router web UI and iOS admin API server until SIGINT/SIGTERM.
async fn serve(paths: &Paths, args: &WebServeArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let _subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    let store = Arc::new(WebStore::open_dir(&args.web_dir).context("opening hopak-web store")?);
    let sans = collect_server_sans(paths, &args.sans).await;
    let (ca, server) = store
        .ensure_pki(&sans)
        .context("loading or initializing Hub Admin PKI")?;
    let ca = Arc::new(ca);
    let initial_crl = store
        .ensure_crl(&ca)
        .context("initializing Hub Admin CA RFC 5280 CRL")?;
    let live_crl = Arc::new(RwLock::new(Some(initial_crl.crl_der)));
    let acceptor = build_tls_acceptor_with_crl(&ca, &server, Arc::clone(&live_crl))
        .context("building HTTPS/mTLS TLS acceptor")?;

    let default_hub_url = match &args.hub_url {
        Some(url) => url.clone(),
        None => infer_hub_url(paths, args.listen).await,
    };

    let vault_idle = Duration::from_secs(args.vault_timeout_mins.saturating_mul(60));
    let backend = Arc::new(HopakAdminBackend::new(paths.clone(), vault_idle));
    let state = Arc::new(AppState {
        store,
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        backend,
        default_hub_url: default_hub_url.clone(),
        live_crl,
    });
    let router = build_router(state);
    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding HTTPS listener on {}", args.listen))?;

    writeln!(
        out,
        "hopak-web listening on https://{} (hub URL: {default_hub_url}, CA: {})",
        listener.local_addr()?,
        ca.fingerprint()
    )?;
    out.flush()?;

    let shutdown = async {
        #[cfg(unix)]
        {
            let ctrl_c = tokio::signal::ctrl_c();
            let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            match sigterm.as_mut() {
                Some(term) => {
                    // CANCELLATION SAFETY: both signal futures are stateless wait handles; dropping
                    // whichever signal did not fire loses no data and proceeds directly to shutdown.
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
    };

    serve_https(listener, acceptor, router, shutdown)
        .await
        .context("running HTTPS/mTLS server")?;
    Ok(())
}

fn user_cmd(cmd: WebUserCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match cmd {
        WebUserCommand::Add(WebUserAddArgs {
            web_dir,
            username,
            perms,
            password_file,
        }) => {
            let store = WebStore::open_dir(&web_dir)?;
            let permissions = PermissionSet::parse_spec(&perms)?;
            let pw = read_password(password_file.as_deref(), "new user password: ", true)?;
            let rec = store.create_user(&username, &pw, permissions)?;
            store.record_audit("cli", "cli", "user.create", &rec.username, "ok", &perms);
            writeln!(
                out,
                "user {:?} created (permissions: {})",
                rec.username,
                rec.permissions.to_csv()
            )?;
        }
        WebUserCommand::Passwd(WebUserPasswdArgs {
            web_dir,
            username,
            password_file,
        }) => {
            let store = WebStore::open_dir(&web_dir)?;
            let pw = read_password(password_file.as_deref(), "new password: ", true)?;
            store.set_user_password(&username, &pw)?;
            store.record_audit("cli", "cli", "user.passwd", &username, "ok", "rotated via CLI");
            writeln!(out, "password updated for {username:?}")?;
        }
        WebUserCommand::Rm(WebUserRmArgs { web_dir, username }) => {
            let store = WebStore::open_dir(&web_dir)?;
            store.delete_user(&username)?;
            store.record_audit("cli", "cli", "user.delete", &username, "ok", "removed via CLI");
            writeln!(out, "user {username:?} removed")?;
        }
        WebUserCommand::Ls { web_dir } => {
            let store = WebStore::open_dir(&web_dir)?;
            let users = store.list_users()?;
            if users.is_empty() {
                writeln!(out, "no web users configured (run `hopak web init`)")?;
                return Ok(());
            }
            for u in users {
                let state = if u.disabled { "disabled" } else { "active" };
                writeln!(out, "{:<16} {:<10} {}", u.username, state, u.permissions.to_csv())?;
            }
        }
    }
    Ok(())
}

async fn cert_cmd(paths: &Paths, cmd: WebCertCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match cmd {
        WebCertCommand::Issue(args) => cert_issue(paths, args, out).await?,
        WebCertCommand::Perms(WebCertPermsArgs { web_dir, id, perms }) => {
            let store = WebStore::open_dir(&web_dir)?;
            let permissions = PermissionSet::parse_spec(&perms)?;
            let rec = store.update_client_cert_permissions(&id, permissions)?;
            store.record_audit("cli", "cli", "cert.perms", &rec.cert_id, "ok", &perms);
            writeln!(
                out,
                "updated permissions for {} ({}): {}",
                rec.name,
                rec.cert_id,
                rec.permissions.to_csv()
            )?;
        }
        WebCertCommand::Revoke(WebCertRevokeArgs { web_dir, id }) => {
            let store = WebStore::open_dir(&web_dir)?;
            let (rec, crl_note) = if let Some((ca, _)) = store.load_pki()? {
                let (rec, crl) = store.revoke_client_cert_and_rebuild_crl(&ca, &id)?;
                (rec, format!(" (CRL #{} updated)", crl.crl_number))
            } else {
                (store.revoke_client_cert(&id)?, String::new())
            };
            store.record_audit("cli", "cli", "cert.revoke", &rec.cert_id, "ok", "revoked via CLI");
            writeln!(
                out,
                "revoked certificate {} ({}){crl_note}",
                rec.name, rec.cert_id
            )?;
        }
        WebCertCommand::Rotate(args) => cert_rotate(paths, args, out).await?,
        WebCertCommand::Ls { web_dir } => {
            let store = WebStore::open_dir(&web_dir)?;
            let certs = store.list_client_certs()?;
            if certs.is_empty() {
                writeln!(out, "no iOS admin certificates issued yet")?;
                return Ok(());
            }
            let now = unix_now();
            for c in certs {
                let st = if c.revoked_at.is_some() {
                    "revoked"
                } else if now > c.not_after {
                    "expired"
                } else if c.is_rotation_due(now) {
                    "rotate-due"
                } else {
                    "active"
                };
                let spoke = c.spoke_name.as_deref().unwrap_or("-");
                writeln!(
                    out,
                    "{:<20} {:<16} {:<14} {:<8} {}",
                    c.cert_id,
                    c.name,
                    spoke,
                    st,
                    c.permissions.to_csv()
                )?;
            }
        }
    }
    Ok(())
}

async fn cert_issue(paths: &Paths, args: WebCertIssueArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(&args.web_dir)?;
    let sans = collect_server_sans(paths, &[]).await;
    let (ca, _server) = store.ensure_pki(&sans)?;
    let permissions = PermissionSet::parse_spec(&args.perms)?;
    let url = match args.hub_url {
        Some(u) => u,
        None => infer_hub_url(paths, SocketAddr::from(([0, 0, 0, 0], 8443))).await,
    };
    let issued = ca.issue_client_cert(
        &args.name,
        args.spoke.as_deref(),
        permissions,
        &url,
        args.days,
        unix_now(),
    )?;
    let rec = store.record_client_cert(&issued)?;
    store.record_audit(
        "cli",
        "cli",
        "cert.issue",
        &rec.cert_id,
        "ok",
        &format!("name={} perms={}", rec.name, rec.permissions.to_csv()),
    );

    writeln!(out, "issued iOS admin certificate:")?;
    writeln!(out, "  cert id:     {}", rec.cert_id)?;
    writeln!(out, "  name:        {}", rec.name)?;
    if let Some(sp) = &rec.spoke_name {
        writeln!(out, "  spoke:       {sp}")?;
    }
    writeln!(out, "  hub url:     {url}")?;
    writeln!(out, "  permissions: {}", rec.permissions.to_csv())?;
    writeln!(out, "  fingerprint: {}", rec.fingerprint)?;
    writeln!(out, "  expires at:  {} (unix)", rec.not_after)?;

    if let Some(file_path) = &args.out_file {
        write_secret_file(file_path, issued.ios_bundle.as_bytes())?;
        writeln!(out, "  bundle file: {} (mode 0600)", file_path.display())?;
    }
    if args.qr {
        let code = QrCode::new(issued.ios_bundle.as_bytes()).context("rendering iOS admin bundle QR code")?;
        let rendered = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();
        writeln!(out, "\nScan in the Hopak iOS app (Admin tab):\n{rendered}")?;
    }
    writeln!(
        out,
        "\niOS admin bundle (shown once; private key is not stored on the hub):\n{}",
        issued.ios_bundle.as_str()
    )?;
    Ok(())
}

fn ca_show(web_dir: &Path, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(web_dir)?;
    let Some((ca, server)) = store.load_pki()? else {
        bail!("hopak-web PKI is not initialized yet (run `hopak web init`)");
    };
    writeln!(out, "Hub Admin CA SHA-256: {}", ca.fingerprint())?;
    writeln!(out, "Server TLS SANs:      {}", server.sans.join(", "))?;
    writeln!(out, "\n{}", ca.cert_pem())?;
    Ok(())
}

async fn cert_rotate(paths: &Paths, args: WebCertRotateArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(&args.web_dir)?;
    let Some((ca, _server)) = store.load_pki()? else {
        bail!("hopak-web PKI is not initialized yet (run `hopak web init`)");
    };
    let Some(old) = store.get_client_cert(&args.id)? else {
        bail!("certificate {:?} not found", args.id);
    };
    let url = match args.hub_url {
        Some(u) => u,
        None => infer_hub_url(paths, SocketAddr::from(([0, 0, 0, 0], 8443))).await,
    };
    let issued = ca.issue_client_cert(
        &old.name,
        old.spoke_name.as_deref(),
        old.permissions,
        &url,
        args.days,
        unix_now(),
    )?;
    let rec = store.record_client_cert(&issued)?;
    let (_revoked, crl) = store.revoke_client_cert_and_rebuild_crl(&ca, &old.cert_id)?;
    store.record_audit(
        "cli",
        "cli",
        "cert.rotate",
        &rec.cert_id,
        "ok",
        &format!("replaced={} crl=#{}", old.cert_id, crl.crl_number),
    );
    writeln!(
        out,
        "rotated certificate {} -> {} (old {} revoked in CRL #{})",
        old.cert_id, rec.cert_id, old.cert_id, crl.crl_number
    )?;
    if let Some(file_path) = &args.out_file {
        write_secret_file(file_path, issued.ios_bundle.as_bytes())?;
        writeln!(out, "  bundle file: {} (mode 0600)", file_path.display())?;
    }
    if args.qr {
        let code = QrCode::new(issued.ios_bundle.as_bytes()).context("rendering iOS admin bundle QR code")?;
        let rendered = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();
        writeln!(out, "\nScan in the Hopak iOS app (Admin tab):\n{rendered}")?;
    }
    writeln!(
        out,
        "\nreplacement iOS admin bundle (shown once):\n{}",
        issued.ios_bundle.as_str()
    )?;
    Ok(())
}

fn crl_cmd(args: &WebCrlArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(&args.web_dir)?;
    let Some((ca, _server)) = store.load_pki()? else {
        bail!("hopak-web PKI is not initialized yet (run `hopak web init`)");
    };
    let crl = if args.refresh {
        store.rebuild_crl(&ca, DEFAULT_CRL_VALIDITY_SECS)?
    } else {
        store.ensure_crl(&ca)?
    };
    match args.format {
        WebCrlFormat::Pem => {
            if let Some(path) = &args.out {
                std::fs::write(path, crl.crl_pem.as_bytes())
                    .with_context(|| format!("writing PEM CRL to {}", path.display()))?;
                writeln!(
                    out,
                    "wrote Admin-CA PEM CRL #{} ({} revoked) to {}",
                    crl.crl_number,
                    crl.entries_count,
                    path.display()
                )?;
            } else {
                write!(out, "{}", crl.crl_pem)?;
            }
        }
        WebCrlFormat::Der => {
            if let Some(path) = &args.out {
                std::fs::write(path, &crl.crl_der)
                    .with_context(|| format!("writing DER CRL to {}", path.display()))?;
                writeln!(
                    out,
                    "wrote Admin-CA DER CRL #{} ({} bytes, {} revoked) to {}",
                    crl.crl_number,
                    crl.crl_der.len(),
                    crl.entries_count,
                    path.display()
                )?;
            } else {
                out.write_all(&crl.crl_der)?;
            }
        }
        WebCrlFormat::Json => {
            let text = serde_json::to_string_pretty(&crl)?;
            if let Some(path) = &args.out {
                std::fs::write(path, text.as_bytes())
                    .with_context(|| format!("writing JSON CRL to {}", path.display()))?;
            } else {
                writeln!(out, "{text}")?;
            }
        }
    }
    Ok(())
}

async fn collect_server_sans(paths: &Paths, extra: &[String]) -> Vec<String> {
    let mut sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned(), "::1".to_owned()];
    for s in extra {
        let t = s.trim();
        if !t.is_empty() && !sans.iter().any(|x| x == t) {
            sans.push(t.to_owned());
        }
    }
    if let Ok(doc) = status::fetch(&paths.agent_socket).await {
        if let Some(app4) = doc.pointer("/node/app4").and_then(serde_json::Value::as_str)
            && !sans.iter().any(|x| x == app4)
        {
            sans.push(app4.to_owned());
        }
        if let Some(app6) = doc.pointer("/node/app6").and_then(serde_json::Value::as_str)
            && !sans.iter().any(|x| x == app6)
        {
            sans.push(app6.to_owned());
        }
        if let Some(name) = doc.pointer("/node/name").and_then(serde_json::Value::as_str) {
            let suffix = doc
                .pointer("/roster/dns_suffix")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("mesh.internal");
            let fqdn = format!("{name}.{suffix}");
            if !sans.iter().any(|x| x == &fqdn) {
                sans.push(fqdn);
            }
        }
    }
    sans
}

async fn infer_hub_url(paths: &Paths, listen: SocketAddr) -> String {
    let port = listen.port();
    if let Ok(doc) = status::fetch(&paths.agent_socket).await
        && let Some(app4) = doc.pointer("/node/app4").and_then(serde_json::Value::as_str)
    {
        return format!("https://{app4}:{port}");
    }
    let host = if listen.ip().is_unspecified() {
        "127.0.0.1".to_owned()
    } else if listen.ip().is_ipv6() {
        format!("[{}]", listen.ip())
    } else {
        listen.ip().to_string()
    };
    format!("https://{host}:{port}")
}

fn read_password(file: Option<&Path>, prompt: &str, confirm: bool) -> anyhow::Result<Zeroizing<String>> {
    let bytes = if let Some(path) = file {
        let raw = Zeroizing::new(
            std::fs::read(path).with_context(|| format!("reading password file {}", path.display()))?,
        );
        let first_line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
        Zeroizing::new(first_line.to_vec())
    } else {
        let first = read_terminal(prompt, 256)?;
        if confirm {
            let again = read_terminal("again: ", 256)?;
            if first != again {
                bail!("the two passwords differ");
            }
        }
        first
    };
    let text = String::from_utf8(bytes.to_vec()).context("password must be valid UTF-8")?;
    Ok(Zeroizing::new(text))
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
