//! Integration tests for `hopak-web` 90d/360d X.509 lifecycle, RFC 5280 ECDSA CRLs,
//! HTTP CRL endpoints, certificate rotation, and live TLS-layer mTLS CRL rejection.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unused_async_trait_impl,
    clippy::too_many_lines,
    reason = "integration tests use concise assertions and sync stub async-trait methods"
)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use hopak_trust::Passphrase;
use hopak_web::api::{AppState, CSRF_HEADER_NAME, REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE, build_router};
use hopak_web::backend::{
    ActionOutcome, AdminBackend, AuthorityStatus, DefenseBanRequest, DeviceAddRequest, DeviceAddResult,
    DeviceExitRequest, DeviceRenewRequest, DoctorReport, EdgeBypassActionRequest, EdgeDnsActionRequest,
    EdgeExitSelectRequest, EdgeExtAddRequest, EdgeFailModeSetRequest, EdgeFeedsActionRequest,
    HubConfigSnapshot, HubEdgeSetupRequest, HubInitRequest, HubInitResult, HubJoinRequest, HubJoinResult,
    HubNetcheckRequest, HubRekeyRequest, HubTunnelUpdateRequest, InviteConfirmRequest, InviteCreateRequest,
    InviteCreateResult, NodeSetRequest, PendingRedemption, PolicyApplyRequest, PolicyCheckResult,
    PolicyDocument, PolicyPlanResult, RosterLogEntry, UpdateApplyRequest, UpdateStatus,
};
use hopak_web::error::BackendError;
use hopak_web::perms::{PermissionSet, VaultScope};
use hopak_web::pki::{
    AdminCa, MAX_CLIENT_CERT_DAYS, SERVER_ROTATION_SECS, extract_cert_serial, unix_now,
    verify_leaf_cert_with_crl,
};
use hopak_web::session::{LoginRateLimiter, SessionManager, VaultUnlockRateLimiter};
use hopak_web::store::WebStore;
use hopak_web::tls::{
    CRL_RESIGN_INTERVAL_SECS, build_tls_acceptor_live, build_tls_acceptor_with_crl, refresh_pki_and_crl_at,
    serve_https,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

struct NoopBackend;

impl AdminBackend for NoopBackend {
    async fn authority_status(&self, _scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        Ok(AuthorityStatus {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: 900,
            key_fingerprint: None,
            ..AuthorityStatus::default()
        })
    }
    async fn authority_unlock(
        &self,
        scope: &VaultScope,
        _passphrase: Passphrase,
    ) -> Result<AuthorityStatus, BackendError> {
        self.authority_status(scope).await
    }
    async fn authority_lock(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        self.authority_status(scope).await
    }
    async fn status(&self) -> Result<Value, BackendError> {
        Ok(json!({ "ok": true }))
    }
    async fn doctor(&self) -> Result<DoctorReport, BackendError> {
        Ok(DoctorReport {
            pass: 1,
            warn: 0,
            fail: 0,
            checks: vec![],
        })
    }
    async fn metrics(&self) -> Result<String, BackendError> {
        Ok(String::new())
    }
    async fn roster_log(&self, _limit: usize) -> Result<Vec<RosterLogEntry>, BackendError> {
        Ok(vec![])
    }
    async fn device_add(
        &self,
        _scope: &VaultScope,
        _req: DeviceAddRequest,
    ) -> Result<DeviceAddResult, BackendError> {
        Err(BackendError::Unavailable {
            message: "unused".to_owned(),
        })
    }
    async fn device_renew(
        &self,
        _scope: &VaultScope,
        _req: DeviceRenewRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn device_exit(
        &self,
        _scope: &VaultScope,
        _req: DeviceExitRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn device_rm(
        &self,
        _scope: &VaultScope,
        _name: String,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn invite_create(
        &self,
        _scope: &VaultScope,
        _req: InviteCreateRequest,
    ) -> Result<InviteCreateResult, BackendError> {
        Err(BackendError::Unavailable {
            message: "unused".to_owned(),
        })
    }
    async fn invite_pending(&self) -> Result<Vec<PendingRedemption>, BackendError> {
        Ok(vec![])
    }
    async fn invite_confirm(
        &self,
        _scope: &VaultScope,
        _req: InviteConfirmRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn node_set(
        &self,
        _scope: &VaultScope,
        _req: NodeSetRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn revoke(
        &self,
        _scope: &VaultScope,
        _names: Vec<String>,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn policy_get(&self) -> Result<PolicyDocument, BackendError> {
        Ok(PolicyDocument {
            roster_serial: 1,
            toml: String::new(),
        })
    }
    async fn policy_check(&self, _source: String) -> Result<PolicyCheckResult, BackendError> {
        Ok(PolicyCheckResult {
            ok: true,
            tests_run: 0,
            tests_passed: 0,
            lines: vec![],
        })
    }
    async fn policy_plan(&self, _source: String) -> Result<PolicyPlanResult, BackendError> {
        Ok(PolicyPlanResult {
            ok: true,
            plan_hash: String::new(),
            added: vec![],
            removed: vec![],
            warnings: vec![],
        })
    }
    async fn policy_apply(
        &self,
        _scope: &VaultScope,
        _req: PolicyApplyRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn defense_status(&self) -> Result<Value, BackendError> {
        Ok(json!({}))
    }
    async fn defense_bans(&self, _limit: u32) -> Result<Value, BackendError> {
        Ok(json!({}))
    }
    async fn defense_ban(&self, _req: DefenseBanRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn defense_unban(&self, _key: String) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn update_status(&self) -> Result<UpdateStatus, BackendError> {
        Ok(UpdateStatus {
            current_version: "0.0.0".to_owned(),
            repository: "test/test".to_owned(),
            pqc_suite: "test".to_owned(),
            trusted_key_count: 0,
            install_method: "test".to_owned(),
            timer_enabled: None,
            latest_version: None,
            latest_tag: None,
            update_available: false,
            signature_status: None,
            signing_key_fingerprint: None,
            pqc_tls_posture: None,
            release_url: None,
            published_at: None,
            last_checked_at: None,
            last_applied_at: None,
            last_outcome: None,
            rollback_version: None,
        })
    }
    async fn update_check(&self, _include_prerelease: bool) -> Result<UpdateStatus, BackendError> {
        self.update_status().await
    }
    async fn update_apply(&self, _req: UpdateApplyRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn update_rollback(&self) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_config(&self) -> Result<HubConfigSnapshot, BackendError> {
        Ok(HubConfigSnapshot::default())
    }
    async fn hub_init(&self, scope: &VaultScope, req: HubInitRequest) -> Result<HubInitResult, BackendError> {
        Ok(HubInitResult {
            name: req.name,
            mesh_id: "00".repeat(32),
            mesh4: "100.80.7.0/24".to_owned(),
            endpoint: req.endpoint,
            roster_serial: 1,
            authority: self.authority_status(scope).await?,
            details: vec![],
        })
    }
    async fn hub_join(&self, _req: HubJoinRequest) -> Result<HubJoinResult, BackendError> {
        Ok(HubJoinResult {
            node_id: 2,
            coordinator_id: 1,
            mesh_id: "00".repeat(32),
            fingerprint: "AAAA BBBB CCCC DDDD EEEE FFFF GG".to_owned(),
            not_after: 1_800_000_900,
            details: vec![],
        })
    }
    async fn hub_rekey(&self, _req: HubRekeyRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_tunnel_set(&self, _req: HubTunnelUpdateRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_netcheck(&self, _req: HubNetcheckRequest) -> Result<Value, BackendError> {
        Ok(json!({}))
    }
    async fn hub_edge_setup(&self, _req: HubEdgeSetupRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_ext_add(&self, _req: EdgeExtAddRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_ext_rm(&self, _name: String) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_exit_select(&self, _req: EdgeExitSelectRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_fail_mode(&self, _req: EdgeFailModeSetRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_dns(&self, _req: EdgeDnsActionRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_bypass(&self, _req: EdgeBypassActionRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
    async fn hub_edge_feeds(&self, _req: EdgeFeedsActionRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: String::new(),
            roster_serial: None,
            details: vec![],
        })
    }
}

fn tls_client(ca: &AdminCa, client_cert: Option<(&[u8], &[u8])>) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match client_cert {
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(cfg))
}

async fn https_raw(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String, Vec<u8>), std::io::Error> {
    use std::fmt::Write as _;

    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await?;

    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        let _infallible = write!(req, "{k}: {v}\r\n");
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        let _infallible = write!(req, "Content-Length: {}\r\n", body_bytes.len());
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        tls.write_all(body_bytes).await?;
    }
    tls.flush().await?;

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let head_str = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body_vec = if split + 4 <= raw.len() {
        raw[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, head_str, body_vec))
}

#[test]
fn enforces_360_day_cap_and_90_day_server_auto_rotation() {
    let dir = tempdir().unwrap();
    let store = WebStore::open_dir(dir.path()).unwrap();
    let t0 = 1_780_000_000;
    let (ca, srv1) = store.ensure_pki_at(&["127.0.0.1".to_owned()], t0).unwrap();

    // 361 days rejected; 360 days accepted.
    let _too_long = ca
        .issue_client_cert(
            "too-long",
            None,
            PermissionSet::VIEWER,
            "https://127.0.0.1:8443",
            MAX_CLIENT_CERT_DAYS + 1,
            t0,
        )
        .unwrap_err();
    let cert_max = ca
        .issue_client_cert(
            "max-360",
            None,
            PermissionSet::VIEWER,
            "https://127.0.0.1:8443",
            MAX_CLIENT_CERT_DAYS,
            t0,
        )
        .unwrap();
    assert_eq!(
        extract_cert_serial(&cert_max.cert_der).unwrap(),
        cert_max.cert_serial
    );

    // Before 90 days: server cert is reused.
    let (_ca2, srv_same) = store
        .ensure_pki_at(&["127.0.0.1".to_owned()], t0 + SERVER_ROTATION_SECS - 60)
        .unwrap();
    assert_eq!(srv_same.cert_der, srv1.cert_der);

    // At 90 days: server cert auto-rotates under the same Admin CA.
    let (ca3, srv_rot) = store
        .ensure_pki_at(&["127.0.0.1".to_owned()], t0 + SERVER_ROTATION_SECS)
        .unwrap();
    assert_eq!(ca3.cert_der, ca.cert_der);
    assert_ne!(srv_rot.cert_der, srv1.cert_der);
}

#[tokio::test]
async fn crl_endpoints_cert_rotation_and_live_tls_revocation() {
    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    store
        .create_user("admin", "router-secret-99", PermissionSet::FULL)
        .unwrap();

    let initial_crl = store.ensure_crl(&ca).unwrap();
    let live_crl = Arc::new(RwLock::new(Some(initial_crl.crl_der)));
    let acceptor = build_tls_acceptor_with_crl(&ca, &server_cert, Arc::clone(&live_crl)).unwrap();

    let issued = ca
        .issue_client_cert(
            "ops-iphone",
            Some("iphone-1"),
            PermissionSet::parse_spec("read,devices").unwrap(),
            "https://127.0.0.1:8443",
            90,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&issued).unwrap();

    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<NoopBackend>::default_argon2_semaphore(),
        backend: Arc::new(NoopBackend),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl: Arc::clone(&live_crl),
    });
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        serve_https(listener, acceptor, router, async {
            let _closed = rx.await;
        })
        .await
        .unwrap();
    });

    let browser = tls_client(&ca, None);
    let client_old = tls_client(&ca, Some((&issued.cert_der, &issued.key_pkcs8)));

    // 1. Before rotation, mTLS client connects cleanly.
    let (st, _, _) = https_raw(addr, &client_old, "GET", "/api/v1/status", &[], None)
        .await
        .unwrap();
    assert_eq!(st, 200);

    // 2. Public CRL PEM & DER endpoints return valid RFC 5280 CRLs.
    let (st, _, pem_bytes) = https_raw(addr, &browser, "GET", "/api/v1/crl.pem", &[], None)
        .await
        .unwrap();
    assert_eq!(st, 200);
    let pem_text = String::from_utf8(pem_bytes).unwrap();
    assert!(pem_text.starts_with("-----BEGIN X509 CRL-----\n"));

    let (st, _, der_bytes) = https_raw(addr, &browser, "GET", "/api/v1/crl.der", &[], None)
        .await
        .unwrap();
    assert_eq!(st, 200);
    verify_leaf_cert_with_crl(
        &issued.cert_der,
        &ca.cert_der,
        Some(&der_bytes),
        webpki::KeyUsage::client_auth(),
        unix_now(),
    )
    .unwrap();

    // 3. Log in as browser admin and rotate the client certificate.
    let (st, head, body) = https_raw(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"admin","password":"router-secret-99"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let login_json: Value = serde_json::from_slice(&body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();
    let cookie = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        .unwrap();

    let (st, _, rot_body) = https_raw(
        addr,
        &browser,
        "POST",
        &format!("/api/v1/admin/certs/{}/rotate", issued.cert_id),
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"valid_days":90}"#),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "rotate body: {}", String::from_utf8_lossy(&rot_body));
    let rot_json: Value = serde_json::from_slice(&rot_body).unwrap();
    assert_ne!(rot_json["record"]["cert_id"].as_str().unwrap(), issued.cert_id);

    // 4. Updated DER CRL now revokes the old certificate.
    let (st, _, der_after) = https_raw(addr, &browser, "GET", "/api/v1/crl.der", &[], None)
        .await
        .unwrap();
    assert_eq!(st, 200);
    let _revoked_err = verify_leaf_cert_with_crl(
        &issued.cert_der,
        &ca.cert_der,
        Some(&der_after),
        webpki::KeyUsage::client_auth(),
        unix_now(),
    )
    .unwrap_err();

    // 5. Live mTLS TLS-layer handshake MUST reject the old revoked client certificate!
    let _tls_err = https_raw(addr, &client_old, "GET", "/api/v1/status", &[], None)
        .await
        .unwrap_err();

    // 6. Authenticated admin CRL metadata & manual refresh increment crl_number.
    let (st, _, crl_meta) = https_raw(
        addr,
        &browser,
        "GET",
        "/api/v1/admin/crl",
        &[("Cookie", &cookie)],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let meta_json: Value = serde_json::from_slice(&crl_meta).unwrap();
    let num_before = meta_json["crl_number"].as_u64().unwrap();
    assert_eq!(meta_json["entries_count"].as_u64().unwrap(), 1);

    let (st, _, refreshed) = https_raw(
        addr,
        &browser,
        "POST",
        "/api/v1/admin/crl/refresh",
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let refreshed_json: Value = serde_json::from_slice(&refreshed).unwrap();
    assert_eq!(refreshed_json["crl_number"].as_u64().unwrap(), num_before + 1);

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn tls13_only_and_background_crl_and_server_cert_refresh() {
    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let t0 = unix_now();
    let (ca, server_cert) = store.ensure_pki_at(&["127.0.0.1".to_owned()], t0).unwrap();
    let ca = Arc::new(ca);

    let initial_crl = store.ensure_crl(&ca).unwrap();
    let live_crl = Arc::new(RwLock::new(Some(initial_crl.crl_der.clone())));
    let (acceptor, live_cert) = build_tls_acceptor_live(&ca, &server_cert, Arc::clone(&live_crl)).unwrap();

    let issued = ca
        .issue_client_cert(
            "cli-revoked-iphone",
            None,
            PermissionSet::VIEWER,
            "https://127.0.0.1:8443",
            90,
            t0,
        )
        .unwrap();
    store.record_client_cert(&issued).unwrap();

    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<NoopBackend>::default_argon2_semaphore(),
        backend: Arc::new(NoopBackend),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl: Arc::clone(&live_crl),
    });
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        serve_https(listener, acceptor, router, async {
            let _closed = rx.await;
        })
        .await
        .unwrap();
    });

    // 1. WEB-05: TLS 1.2-only client MUST be rejected by TLS 1.3-only server.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
    let tls12_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls12_connector = TlsConnector::from(Arc::new(tls12_cfg));
    let _tls12_err = https_raw(addr, &tls12_connector, "GET", "/api/v1/health", &[], None)
        .await
        .unwrap_err();

    // 2. WEB-05: CLI revocation persisted to web.db is picked up on next 60s refresh tick.
    let _rev = store.revoke_client_cert(&issued.cert_id).unwrap();
    let outcome1 = refresh_pki_and_crl_at(
        &store,
        &ca,
        &["127.0.0.1".to_owned()],
        &live_crl,
        Some(&live_cert),
        t0 + 60,
    )
    .unwrap();
    assert!(outcome1.crl_updated && outcome1.crl_resigned);
    assert!(!outcome1.server_cert_renewed);

    let revoked_client = tls_client(&ca, Some((&issued.cert_der, &issued.key_pkcs8)));
    let _revoked_tls = https_raw(addr, &revoked_client, "GET", "/api/v1/status", &[], None)
        .await
        .unwrap_err();

    // 3. WEB-05: After 24h, refresh re-signs CRL so it never hits 7-day CrlExpired.
    let crl_before = store.load_crl().unwrap().unwrap();
    let outcome2 = refresh_pki_and_crl_at(
        &store,
        &ca,
        &["127.0.0.1".to_owned()],
        &live_crl,
        Some(&live_cert),
        t0 + 60 + CRL_RESIGN_INTERVAL_SECS,
    )
    .unwrap();
    assert!(outcome2.crl_resigned && outcome2.crl_updated);
    let crl_after = store.load_crl().unwrap().unwrap();
    assert_eq!(crl_after.crl_number, crl_before.crl_number + 1);
    assert!(crl_after.next_update > crl_before.next_update);

    // 4. WEB-05: Server cert auto-renews at rotation/renewal window and hot-swaps LiveServerCertHandle.
    let old_leaf = live_cert.read().unwrap().cert[0].as_ref().to_vec();
    let outcome3 = refresh_pki_and_crl_at(
        &store,
        &ca,
        &["127.0.0.1".to_owned()],
        &live_crl,
        Some(&live_cert),
        t0 + SERVER_ROTATION_SECS,
    )
    .unwrap();
    assert!(outcome3.server_cert_renewed);
    let new_leaf = live_cert.read().unwrap().cert[0].as_ref().to_vec();
    assert_ne!(old_leaf, new_leaf);

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}
