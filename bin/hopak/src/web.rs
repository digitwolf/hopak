//! `hopak web`: CLI commands for initializing, serving, and managing the router-style HTTPS web
//! interface and iOS mTLS admin certificates.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr as _;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_pki::{OFFICIAL_ROOT_CAS, cert_sha256_hex};
use hopak_proto::{AddressPlan, Mesh4, MeshId, NodeId};
use hopak_web::acme::{AcmeChallengeRegistry, AcmeConfig, order_acme_certificate};
use hopak_web::api::{AppState, build_router_with_acme_and_posture};
use hopak_web::perms::PermissionSet;
use hopak_web::pki::{DEFAULT_CRL_VALIDITY_SECS, unix_now};
use hopak_web::session::{LoginRateLimiter, SessionManager, VaultUnlockRateLimiter};
use hopak_web::store::WebStore;
use hopak_web::tls::{
    build_tls_acceptor_live_full, new_extra_crls_handle, run_maintenance_loop, serve_https_listeners,
};
use serde_json::Value;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::args::{
    Paths, WebCaCommand, WebCertCommand, WebCertInviteArgs, WebCertIssueArgs, WebCertPermsArgs,
    WebCertRevokeArgs, WebCertRotateArgs, WebCommand, WebCrlArgs, WebCrlFormat, WebInitArgs, WebServeArgs,
    WebUserAddArgs, WebUserCommand, WebUserPasswdArgs, WebUserRmArgs,
};
use crate::authority::read_terminal;
use crate::secret_file::write_atomic_0600;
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
        WebCommand::Ca(WebCaCommand::Seal {
            web_dir,
            passphrase_file,
        }) => ca_seal(&web_dir, passphrase_file, out),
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
    let dir_arg = if args.web_dir == Path::new("/var/lib/hopak-web") {
        String::new()
    } else {
        format!(" --web-dir {}", args.web_dir.display())
    };
    writeln!(
        out,
        "\nStart the web console with:\n  sudo hopak web serve{dir_arg} --listen-mesh"
    )?;
    Ok(())
}

/// Validates `--listen` policy before binding (WEB-01): refuses unspecified wildcard addresses
/// unless `--unsafe-expose-wan` is explicitly passed.
fn validate_listen_addr(listen: SocketAddr, unsafe_expose_wan: bool) -> anyhow::Result<()> {
    if listen.ip().is_unspecified() && !unsafe_expose_wan {
        bail!(
            "refusing to bind hopak-web on unspecified address {listen} without --unsafe-expose-wan; \
             use --listen 127.0.0.1:{} (optionally with --listen-mesh) or pass --unsafe-expose-wan",
            listen.port()
        );
    }
    Ok(())
}

/// Runs the HTTPS + mTLS router web UI and iOS admin API server until SIGINT/SIGTERM.
async fn serve(paths: &Paths, args: &WebServeArgs, out: &mut impl Write) -> anyhow::Result<()> {
    validate_listen_addr(args.listen, args.unsafe_expose_wan)?;

    let _subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    let store = Arc::new(WebStore::open_dir(&args.web_dir).context("opening hopak-web store")?);
    if store.list_users()?.is_empty() {
        writeln!(
            out,
            "warning: no web login users exist yet; create one first with `sudo hopak web init`"
        )?;
    }
    let agent_doc = status::fetch(&paths.agent_socket).await.ok();
    let sans = collect_server_sans_from_doc(agent_doc.as_ref(), &args.sans);
    let (ca, server) = store
        .ensure_pki(&sans)
        .context("loading or initializing Hub Admin PKI")?;
    let ca = Arc::new(ca);
    let initial_crl = store
        .ensure_crl(&ca)
        .context("initializing Hub Admin CA RFC 5280 CRL")?;
    let live_crl = Arc::new(RwLock::new(Some(initial_crl.crl_der)));
    let extra_crls = new_extra_crls_handle();
    let initial_policy = store
        .load_posture_policy()
        .context("loading persisted SPV posture policy")?;
    let posture_policy = Arc::new(RwLock::new(initial_policy));
    let acme_challenges = AcmeChallengeRegistry::new();
    if let Ok(Some(cached_acme)) = store.load_acme_cert() {
        let _installed = acme_challenges.install_acme_bundle_default(&cached_acme);
    }
    let (acceptor, live_cert) = build_tls_acceptor_live_full(
        &ca,
        &server,
        Arc::clone(&live_crl),
        extra_crls,
        acme_challenges.clone(),
        Arc::clone(&posture_policy),
    )
    .context("building HTTPS/mTLS TLS acceptor")?;

    let default_hub_url = match &args.hub_url {
        Some(url) => url.clone(),
        None => infer_hub_url_from_doc(agent_doc.as_ref(), args.listen),
    };

    let vault_idle = Duration::from_secs(args.vault_timeout_mins.saturating_mul(60));
    let mut backend_builder =
        HopakAdminBackend::new(paths.clone(), vault_idle).with_state_dir(args.state_dir.clone());
    if let Some(ref sock) = args.signer_socket {
        backend_builder = backend_builder.with_signer_socket(sock.clone());
    }
    let backend = Arc::new(backend_builder);
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<HopakAdminBackend>::default_argon2_semaphore(),
        backend,
        default_hub_url: default_hub_url.clone(),
        live_crl: Arc::clone(&live_crl),
    });
    let router = build_router_with_acme_and_posture(state, acme_challenges.clone(), posture_policy);

    let (listeners, bound_addrs) = bind_web_listeners(args, agent_doc.as_ref()).await?;
    let bound_list: Vec<String> = bound_addrs.iter().map(|addr| format!("https://{addr}")).collect();
    writeln!(
        out,
        "hopak-web listening on {} (hub URL: {default_hub_url}, CA: {})",
        bound_list.join(", "),
        ca.fingerprint()
    )?;
    out.flush()?;

    // WEB-05: background task reloads revocations from web.db every 60s, re-signs the CRL every
    // 24h, and auto-renews the server TLS certificate 30 days before expiry without restarts.
    let (maint_stop_tx, maint_stop_rx) = tokio::sync::watch::channel(false);
    let acme_handle = spawn_acme_supervisor(args, &store, acme_challenges, &maint_stop_rx);
    let maint_handle = tokio::spawn(run_maintenance_loop(
        store,
        ca,
        sans,
        live_crl,
        live_cert,
        maint_stop_rx,
    ));

    let serve_res = serve_https_listeners(listeners, acceptor, router, shutdown_signal())
        .await
        .context("running HTTPS/mTLS server");
    let _sent = maint_stop_tx.send(true);
    let _joined = maint_handle.await;
    if let Some(h) = acme_handle {
        let _acme_done = h.await;
    }
    serve_res?;
    Ok(())
}

fn spawn_acme_supervisor(
    args: &WebServeArgs,
    store: &Arc<WebStore>,
    acme_challenges: AcmeChallengeRegistry,
    maint_stop_rx: &tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if args.acme_domains.is_empty() {
        return None;
    }
    let acme_cfg = AcmeConfig {
        directory_url: args.acme_directory.clone(),
        domains: args.acme_domains.clone(),
        contact_email: args.acme_email.clone(),
        extra_roots_der: Vec::new(),
    };
    Some(tokio::spawn(run_acme_supervisor(
        Arc::clone(store),
        acme_cfg,
        acme_challenges,
        maint_stop_rx.clone(),
    )))
}

async fn run_acme_supervisor(
    store: Arc<WebStore>,
    cfg: AcmeConfig,
    registry: AcmeChallengeRegistry,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(Duration::from_hours(12));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let now = unix_now();
                let fresh = store
                    .load_acme_cert()
                    .ok()
                    .flatten()
                    .is_some_and(|b| b.is_fresh_for(&cfg.domains, now));
                if fresh {
                    continue;
                }
                let Ok(acct) = store.load_or_create_acme_account_key() else {
                    continue;
                };
                match order_acme_certificate(&acct, &cfg, &registry, now).await {
                    Ok(bundle) => {
                        if acme_challenges_or_reg(&registry, &bundle) {
                            let _saved = store.save_acme_cert(&bundle);
                            tracing::info!(
                                domains = ?bundle.domains,
                                "installed renewed ACME TLS certificate"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "ACME certificate order/renewal attempt failed");
                    }
                }
            }
        }
    }
}

fn acme_challenges_or_reg(
    registry: &AcmeChallengeRegistry,
    bundle: &hopak_web::acme::AcmeCertBundle,
) -> bool {
    registry.install_acme_bundle_default(bundle).is_ok()
}

/// Binds the primary `--listen` socket plus the optional `--listen-mesh` IPv4 socket.
async fn bind_web_listeners(
    args: &WebServeArgs,
    agent_doc: Option<&Value>,
) -> anyhow::Result<(Vec<TcpListener>, Vec<SocketAddr>)> {
    let mut listeners = Vec::with_capacity(2);
    let primary_listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding HTTPS listener on {}", args.listen))?;
    let mut bound_addrs = vec![primary_listener.local_addr()?];
    listeners.push(primary_listener);

    if args.listen_mesh
        && !args.listen.ip().is_unspecified()
        && let Some(doc) = agent_doc
        && let (Some(app4), _) = extract_node_mesh_ips(doc)
        && IpAddr::V4(app4) != args.listen.ip()
    {
        let mesh_addr = SocketAddr::new(IpAddr::V4(app4), args.listen.port());
        match TcpListener::bind(mesh_addr).await {
            Ok(mesh_listener) => {
                bound_addrs.push(mesh_listener.local_addr()?);
                listeners.push(mesh_listener);
            }
            Err(err) => {
                tracing::warn!(
                    %mesh_addr,
                    error = %err,
                    "hopak-web could not bind optional --listen-mesh address; continuing on primary listener"
                );
            }
        }
    }
    Ok((listeners, bound_addrs))
}

async fn shutdown_signal() {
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
        WebCertCommand::Invite(args) => cert_invite(paths, args, out).await?,
        WebCertCommand::Issue(args) => cert_issue(paths, args, out).await?,
        WebCertCommand::Perms(WebCertPermsArgs { web_dir, id, perms }) => {
            let store = WebStore::open_dir(&web_dir)?;
            let permissions = PermissionSet::parse_spec(&perms)?;
            if let Some((ca, _)) = store.load_pki()? {
                let rotated =
                    store.rotate_client_cert_on_permission_change(&ca, &id, permissions, unix_now())?;
                let rec = rotated.record;
                store.record_audit(
                    "cli",
                    "cli",
                    "cert.perms",
                    &rec.cert_id,
                    "ok",
                    &format!(
                        "perms={} epoch={} crl={}",
                        rec.permissions.to_csv(),
                        rotated.new_epoch,
                        rotated.crl.crl_number
                    ),
                );
                writeln!(
                    out,
                    "rotated certificate {} ({}) to epoch {} (CRL #{} revoked old serial): {}",
                    rec.name,
                    rec.cert_id,
                    rotated.new_epoch,
                    rotated.crl.crl_number,
                    rec.permissions.to_csv()
                )?;
                if let Some(pem) = rotated.reissued_cert_pem {
                    writeln!(out, "{pem}")?;
                }
            } else {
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
        write_atomic_0600(file_path, issued.ios_bundle.as_bytes())?;
        writeln!(out, "  bundle file: {} (mode 0600)", file_path.display())?;
    }
    if args.qr {
        let rendered = crate::stock::qr_or_dense(issued.ios_bundle.as_str())
            .context("rendering mobile admin bundle QR code")?;
        writeln!(out, "\nScan in the Hopak mobile app (Admin tab):\n{}", *rendered)?;
    }
    writeln!(
        out,
        "\niOS admin bundle (shown once; private key is not stored on the hub):\n{}",
        issued.ios_bundle.as_str()
    )?;
    Ok(())
}

async fn cert_invite(paths: &Paths, args: WebCertInviteArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(&args.web_dir)?;
    let sans = collect_server_sans(paths, &[]).await;
    let (ca, _server) = store.ensure_pki(&sans)?;
    let permissions = PermissionSet::parse_spec(&args.perms)?;
    let url = match args.hub_url {
        Some(u) => u,
        None => infer_hub_url(paths, SocketAddr::from(([0, 0, 0, 0], 8443))).await,
    };
    let invite = store.create_cert_invite(
        &ca,
        &args.name,
        args.spoke.as_deref(),
        permissions,
        args.days,
        args.ttl_mins.saturating_mul(60),
        &url,
        unix_now(),
    )?;
    store.record_audit(
        "cli",
        "cli",
        "cert.invite",
        &invite.invite_id,
        "ok",
        &format!("name={} perms={}", invite.name, invite.permissions.to_csv()),
    );
    writeln!(out, "created private-key-free CSR enrollment invite:")?;
    writeln!(out, "  invite id:   {}", invite.invite_id)?;
    writeln!(out, "  name:        {}", invite.name)?;
    writeln!(out, "  hub url:     {url}")?;
    writeln!(out, "  permissions: {}", invite.permissions.to_csv())?;
    writeln!(out, "  expires at:  {} (unix)", invite.expires_at)?;
    if let Some(file_path) = &args.out_file {
        write_atomic_0600(file_path, invite.enroll_token.as_bytes())?;
        writeln!(out, "  token file:  {} (mode 0600)", file_path.display())?;
    }
    if args.qr {
        let rendered = crate::stock::qr_or_dense(invite.enroll_token.as_str())
            .context("rendering CSR enrollment QR code")?;
        writeln!(out, "\nScan in the Hopak mobile app (Admin tab):\n{}", *rendered)?;
    }
    writeln!(
        out,
        "\nCSR enrollment token (one-time; device generates its own ECDSA P-521 key in Keychain):\n{}",
        invite.enroll_token.as_str()
    )?;
    Ok(())
}

fn ca_show(web_dir: &Path, out: &mut impl Write) -> anyhow::Result<()> {
    let store = WebStore::open_dir(web_dir)?;
    let Some((ca, server)) = store.load_pki()? else {
        bail!("hopak-web PKI is not initialized yet (run `hopak web init`)");
    };
    writeln!(out, "Hub Admin CA SHA-256: {} ({:?})", ca.fingerprint(), ca.curve)?;
    writeln!(out, "Server TLS SANs:      {}", server.sans.join(", "))?;
    writeln!(out, "Hardcoded Hopak Root CAs:")?;
    for root in OFFICIAL_ROOT_CAS {
        writeln!(
            out,
            "  - {} ({}): {}",
            root.id,
            root.alg,
            cert_sha256_hex(root.cert_der)
        )?;
    }
    writeln!(out, "\n{}", ca.cert_pem())?;
    Ok(())
}

fn ca_seal(
    web_dir: &Path,
    passphrase_file: Option<std::path::PathBuf>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let store = WebStore::open_dir(web_dir).context("opening hopak-web store")?;
    let source = crate::authority::PassphraseSource::from_option(passphrase_file);
    let pass = source.read_for_software_seal("passphrase for Hub Admin CA key (min 16 chars): ", true)?;
    let params = crate::authority::adaptive_seal_params(&source);
    store
        .seal_admin_ca_key(&pass, params)
        .context("sealing Hub Admin CA private key in hpkseal v2")?;
    writeln!(
        out,
        "sealed Hub Admin CA key {} in hpkseal v2 (SealPurpose::WebAdminCa)",
        store.ca_key_path().display()
    )?;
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
        write_atomic_0600(file_path, issued.ios_bundle.as_bytes())?;
        writeln!(out, "  bundle file: {} (mode 0600)", file_path.display())?;
    }
    if args.qr {
        let rendered = crate::stock::qr_or_dense(issued.ios_bundle.as_str())
            .context("rendering mobile admin bundle QR code")?;
        writeln!(out, "\nScan in the Hopak mobile app (Admin tab):\n{}", *rendered)?;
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

/// Extracts the node's Hopak mesh application IPv4 and IPv6 addresses from a `hopakd` status
/// document by deriving `AddressPlan::new(mesh4, &mesh_id).app(node_id)` (CORE-11), falling back
/// to `/node/app4` and `/node/app6` if a future agent exposes them directly.
fn extract_node_mesh_ips(doc: &Value) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let derived = (|| -> Option<(Ipv4Addr, Ipv6Addr)> {
        let mesh4_str = doc.pointer("/roster/mesh4").and_then(Value::as_str)?;
        let mesh4 = Mesh4::from_str(mesh4_str).ok()?;
        let mesh_id_hex = doc.pointer("/node/mesh_id").and_then(Value::as_str)?;
        let mesh_id_bytes = hopakd::text::parse_hex(mesh_id_hex)?;
        let mesh_id = MeshId::try_from(mesh_id_bytes.as_slice()).ok()?;
        let raw_node_id = doc.pointer("/node/node_id").and_then(Value::as_u64)?;
        let node_id = NodeId::new(u16::try_from(raw_node_id).ok()?)?;
        AddressPlan::new(mesh4, &mesh_id).app(node_id).ok()
    })();
    if let Some((v4, v6)) = derived {
        return (Some(v4), Some(v6));
    }
    let app4 = doc
        .pointer("/node/app4")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let app6 = doc
        .pointer("/node/app6")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Ipv6Addr>().ok());
    (app4, app6)
}

async fn collect_server_sans(paths: &Paths, extra: &[String]) -> Vec<String> {
    let doc = status::fetch(&paths.agent_socket).await.ok();
    collect_server_sans_from_doc(doc.as_ref(), extra)
}

fn collect_server_sans_from_doc(doc: Option<&Value>, extra: &[String]) -> Vec<String> {
    let mut sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned(), "::1".to_owned()];
    for s in extra {
        let t = s.trim();
        if !t.is_empty() && !sans.iter().any(|x| x == t) {
            sans.push(t.to_owned());
        }
    }
    if let Some(doc) = doc {
        let (app4, app6) = extract_node_mesh_ips(doc);
        if let Some(v4) = app4 {
            let s = v4.to_string();
            if !sans.iter().any(|x| x == &s) {
                sans.push(s);
            }
        }
        if let Some(v6) = app6 {
            let s = v6.to_string();
            if !sans.iter().any(|x| x == &s) {
                sans.push(s);
            }
        }
        if let Some(name) = doc.pointer("/node/name").and_then(Value::as_str) {
            let suffix = doc
                .pointer("/roster/dns_suffix")
                .and_then(Value::as_str)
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
    let doc = status::fetch(&paths.agent_socket).await.ok();
    infer_hub_url_from_doc(doc.as_ref(), listen)
}

fn infer_hub_url_from_doc(doc: Option<&Value>, listen: SocketAddr) -> String {
    let port = listen.port();
    if let Some(doc) = doc
        && let (Some(app4), _) = extract_node_mesh_ips(doc)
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
        let raw = crate::secret_file::read_bounded_0600(path, 4096, "web admin password")?;
        let first_line = raw
            .split(|b| *b == b'\n')
            .next()
            .unwrap_or_default()
            .strip_suffix(b"\r")
            .unwrap_or_else(|| raw.split(|b| *b == b'\n').next().unwrap_or_default());
        Zeroizing::new(first_line.to_vec())
    } else {
        let first = read_terminal(prompt, 256)?;
        if first.is_empty() {
            bail!("password must not be empty");
        }
        if confirm {
            let again = read_terminal("again: ", 256)?;
            if first != again {
                bail!("the two passwords differ");
            }
        }
        first
    };
    let text_ref = std::str::from_utf8(&bytes).context("password must be valid UTF-8")?;
    Ok(Zeroizing::new(text_ref.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sans_and_hub_url_derive_mesh_ips_via_address_plan() {
        let mesh_id = MeshId::try_from([0x24_u8; 32].as_slice()).unwrap();
        let mesh4 = Mesh4::from_str("100.80.7.0/24").unwrap();
        let node_id = NodeId::new(1).unwrap();
        let (expected_v4, expected_v6) = AddressPlan::new(mesh4, &mesh_id).app(node_id).unwrap();

        let status_doc = serde_json::json!({
            "node": {
                "name": "hub",
                "node_id": 1,
                "mesh_id": hopakd::text::hex(mesh_id.as_bytes()),
            },
            "roster": {
                "mesh4": "100.80.7.0/24",
                "dns_suffix": "mesh.internal",
            }
        });

        let sans = collect_server_sans_from_doc(Some(&status_doc), &["hub.example.test".to_owned()]);
        assert!(
            sans.contains(&expected_v4.to_string()),
            "missing v4 SAN: {sans:?}"
        );
        assert!(
            sans.contains(&expected_v6.to_string()),
            "missing v6 SAN: {sans:?}"
        );
        assert!(
            sans.contains(&"hub.mesh.internal".to_owned()),
            "missing fqdn SAN: {sans:?}"
        );
        assert!(
            sans.contains(&"hub.example.test".to_owned()),
            "missing extra SAN: {sans:?}"
        );

        let hub_url = infer_hub_url_from_doc(Some(&status_doc), SocketAddr::from(([127, 0, 0, 1], 8443)));
        assert_eq!(hub_url, format!("https://{expected_v4}:8443"));
    }

    #[test]
    fn validate_listen_addr_refuses_wildcard_without_explicit_opt_in() {
        validate_listen_addr(SocketAddr::from(([127, 0, 0, 1], 8443)), false).unwrap();
        let _err = validate_listen_addr(SocketAddr::from(([0, 0, 0, 0], 8443)), false).unwrap_err();
        validate_listen_addr(SocketAddr::from(([0, 0, 0, 0], 8443)), true).unwrap();
    }
}
