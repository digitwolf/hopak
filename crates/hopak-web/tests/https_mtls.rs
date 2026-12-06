//! End-to-end HTTPS + mutual TLS integration tests for `hopak-web`.
//!
//! Spins up a real `serve_https` listener on loopback and exercises both:
//! - Router-style browser login (`POST /api/v1/auth/login`), cookie + CSRF enforcement, and
//!   authority vault lock/unlock (`423 Locked` -> unlock -> mutate -> lock).
//! - iOS-style mTLS client certificate authentication with scoped permissions, `403 Forbidden`
//!   enforcement on ungranted scopes, live permission narrowing, and immediate revocation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests may panic and run multi-step end-to-end scenarios"
)]
#![expect(
    clippy::unused_async_trait_impl,
    reason = "FakeBackend implements async AdminBackend trait methods synchronously in tests"
)]

use std::fmt::Write as _;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN};
use hopak_trust::{AuthoritySecretKey, Passphrase, SealParams};
use hopak_web::api::{AppState, CSRF_HEADER_NAME, REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE, build_router};
use hopak_web::backend::{
    ActionOutcome, AdminBackend, AuthorityStatus, DefenseBanRequest, DeviceAddRequest, DeviceAddResult,
    DeviceExitRequest, DeviceRenewRequest, DoctorCheck, DoctorReport, InviteConfirmRequest,
    InviteCreateRequest, InviteCreateResult, NodeSetRequest, PendingRedemption, PolicyApplyRequest,
    PolicyCheckResult, PolicyDocument, PolicyPlanResult, RosterLogEntry, UpdateApplyRequest, UpdateStatus,
};
use hopak_web::error::BackendError;
use hopak_web::perms::{PermissionSet, VaultScope};
use hopak_web::pki::{AdminCa, render_qr_svg, unix_now};
use hopak_web::session::{AuthorityVault, LoginRateLimiter, SessionManager, VaultUnlockRateLimiter};
use hopak_web::store::WebStore;
use hopak_web::tls::{build_tls_acceptor, serve_https};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

struct FakeBackend {
    vault: AuthorityVault,
    sealed_key: Vec<u8>,
}

impl FakeBackend {
    fn new(expected_pass: &str) -> Self {
        let key = AuthoritySecretKey::from_bytes(&[9_u8; 32]);
        let pass = Passphrase::from_bytes(expected_pass.as_bytes().to_vec());
        let sealed_key = seal::seal(
            &pass,
            key.expose_bytes(),
            SealParams::RFC9106_SECOND,
            [1_u8; SALT_LEN],
            [2_u8; NONCE_LEN],
        )
        .expect("seal test authority key");
        Self {
            vault: AuthorityVault::new(Duration::from_mins(5)),
            sealed_key,
        }
    }
}

impl AdminBackend for FakeBackend {
    async fn status(&self) -> Result<Value, BackendError> {
        Ok(json!({
            "node": { "name": "hub", "initialised": true, "app4": "100.80.7.1" },
            "roster": { "serial": 7 },
            "peers": [],
            "spokes": [],
        }))
    }

    async fn doctor(&self) -> Result<DoctorReport, BackendError> {
        Ok(DoctorReport {
            pass: 1,
            warn: 0,
            fail: 0,
            checks: vec![DoctorCheck {
                status: "pass".to_owned(),
                message: "kernel wireguard ok".to_owned(),
                advice: None,
            }],
        })
    }

    async fn metrics(&self) -> Result<String, BackendError> {
        Ok("hopak_up 1\n".to_owned())
    }

    async fn roster_log(&self, _limit: usize) -> Result<Vec<RosterLogEntry>, BackendError> {
        Ok(vec![])
    }

    async fn authority_status(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        Ok(self
            .vault
            .status(scope, Some("KEY1234".to_owned()), Instant::now()))
    }

    async fn authority_unlock(
        &self,
        scope: &VaultScope,
        passphrase: Passphrase,
    ) -> Result<AuthorityStatus, BackendError> {
        let opened =
            seal::open(&passphrase, &self.sealed_key).map_err(|_err| BackendError::InvalidPassphrase)?;
        let key = AuthoritySecretKey::try_from(opened.expose_bytes())
            .map_err(|_err| BackendError::InvalidPassphrase)?;
        Ok(self.vault.unlock(scope, key, Instant::now()))
    }

    async fn authority_lock(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        Ok(self.vault.lock(scope, Some("KEY1234".to_owned())))
    }

    async fn defense_status(&self) -> Result<Value, BackendError> {
        Ok(json!({ "mode": "enforce", "active_bans": 0, "total_drops": 0 }))
    }

    async fn defense_bans(&self, _limit: u32) -> Result<Value, BackendError> {
        Ok(json!({ "bans": [] }))
    }

    async fn defense_ban(&self, req: DefenseBanRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("banned {}", req.target),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn defense_unban(&self, target: String) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("unbanned {target}"),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn device_add(
        &self,
        scope: &VaultScope,
        req: DeviceAddRequest,
    ) -> Result<DeviceAddResult, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        let cfg = format!("[Interface]\n# device {}\n", req.name);
        let qr_svg = render_qr_svg(&cfg).expect("qr svg");
        Ok(DeviceAddResult {
            name: req.name,
            roster_serial: 8,
            config: Zeroizing::new(cfg),
            qr_svg: Zeroizing::new(qr_svg),
            lan_config: None,
            lan_qr_svg: None,
            details: vec!["agent: holds roster 8".to_owned()],
        })
    }

    async fn device_renew(
        &self,
        scope: &VaultScope,
        req: DeviceRenewRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: format!("renewed {}", req.name),
            roster_serial: Some(9),
            details: vec![],
        })
    }

    async fn device_exit(
        &self,
        scope: &VaultScope,
        req: DeviceExitRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: format!("exit {}={}", req.name, req.enabled),
            roster_serial: Some(10),
            details: vec![],
        })
    }

    async fn device_rm(
        &self,
        scope: &VaultScope,
        name: String,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: format!("removed {name}"),
            roster_serial: Some(11),
            details: vec![],
        })
    }

    async fn invite_create(
        &self,
        scope: &VaultScope,
        req: InviteCreateRequest,
    ) -> Result<InviteCreateResult, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        let token = "hpk1.testtoken".to_owned();
        Ok(InviteCreateResult {
            name: req.name,
            node_id: 2,
            roster_serial: 12,
            qr_svg: Zeroizing::new(render_qr_svg(&token).expect("qr")),
            token: Zeroizing::new(token),
            not_after: unix_now() + 900,
            details: vec![],
        })
    }

    async fn invite_pending(&self) -> Result<Vec<PendingRedemption>, BackendError> {
        Ok(vec![])
    }

    async fn invite_confirm(
        &self,
        scope: &VaultScope,
        req: InviteConfirmRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: format!("confirmed {}", req.name),
            roster_serial: Some(13),
            details: vec![],
        })
    }

    async fn node_set(&self, scope: &VaultScope, req: NodeSetRequest) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: format!("updated {}", req.name),
            roster_serial: Some(14),
            details: vec![],
        })
    }

    async fn revoke(
        &self,
        scope: &VaultScope,
        names: Vec<String>,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: format!("revoked {}", names.join(",")),
            roster_serial: Some(15),
            details: vec![],
        })
    }

    async fn policy_get(&self) -> Result<PolicyDocument, BackendError> {
        Ok(PolicyDocument {
            roster_serial: 7,
            toml: "version = 1\n".to_owned(),
        })
    }

    async fn policy_check(&self, _toml: String) -> Result<PolicyCheckResult, BackendError> {
        Ok(PolicyCheckResult {
            ok: true,
            tests_run: 1,
            tests_passed: 1,
            lines: vec!["ok".to_owned()],
        })
    }

    async fn policy_plan(&self, _toml: String) -> Result<PolicyPlanResult, BackendError> {
        Ok(PolicyPlanResult {
            ok: true,
            plan_hash: "ABCD".to_owned(),
            added: vec![],
            removed: vec![],
            warnings: vec![],
        })
    }

    async fn policy_apply(
        &self,
        scope: &VaultScope,
        _req: PolicyApplyRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.vault.with_key(scope, Instant::now(), |_| ())?;
        Ok(ActionOutcome {
            message: "policy applied".to_owned(),
            roster_serial: Some(16),
            details: vec![],
        })
    }

    async fn update_status(&self) -> Result<UpdateStatus, BackendError> {
        Ok(UpdateStatus {
            current_version: "0.1.0".to_owned(),
            repository: "digitwolf/hopak".to_owned(),
            pqc_suite: "TLS 1.3 (X25519MLKEM768) + ML-DSA-87 + SHA-384".to_owned(),
            trusted_key_count: 1,
            install_method: "deb".to_owned(),
            timer_enabled: Some(false),
            latest_version: Some("0.2.0".to_owned()),
            latest_tag: Some("v0.2.0".to_owned()),
            update_available: true,
            signature_status: Some("ml-dsa-87 verified".to_owned()),
            signing_key_fingerprint: Some("ABCD1234ABCD1234ABCD1234ABCD1234".to_owned()),
            pqc_tls_posture: Some("TLSv1.3 / X25519MLKEM768".to_owned()),
            release_url: Some("https://github.com/digitwolf/hopak/releases/tag/v0.2.0".to_owned()),
            published_at: Some("2026-12-05T00:00:00Z".to_owned()),
            last_checked_at: Some(1_800_000_000),
            last_applied_at: None,
            last_outcome: Some("update available".to_owned()),
            rollback_version: None,
        })
    }

    async fn update_check(&self, _include_prerelease: bool) -> Result<UpdateStatus, BackendError> {
        self.update_status().await
    }

    async fn update_apply(&self, req: UpdateApplyRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: if req.dry_run {
                "dry-run PQC verified 0.1.0 -> 0.2.0".to_owned()
            } else {
                "updated hopak 0.1.0 -> 0.2.0".to_owned()
            },
            roster_serial: None,
            details: vec!["ml-dsa-87 verified".to_owned()],
        })
    }

    async fn update_rollback(&self) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: "rolled back hopak 0.2.0 -> 0.1.0".to_owned(),
            roster_serial: None,
            details: vec!["hopak".to_owned()],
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
        Some((cert_der, key_pkcs8)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(cert_der.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8.to_vec())),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(cfg))
}

async fn https_request(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut stream = connector.connect(server_name, tcp).await.unwrap();
    let body_bytes = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in extra_headers {
        let _infallible = write!(req, "{k}: {v}\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body_bytes);
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), resp_body.to_owned())
}

#[tokio::test]
async fn web_login_csrf_authority_vault_and_ios_mtls_scoped_permissions_end_to_end() {
    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    store
        .create_user("admin", "router-secret-99", PermissionSet::FULL)
        .unwrap();

    let issued_ios = ca
        .issue_client_cert(
            "owner-iphone",
            Some("phone-stock"),
            PermissionSet::parse_spec("read,devices").unwrap(),
            "https://127.0.0.1:8443",
            30,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&issued_ios).unwrap();

    let acceptor = build_tls_acceptor(&ca, &server_cert).unwrap();
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<FakeBackend>::default_argon2_semaphore(),
        backend: Arc::new(FakeBackend::new("authority-pass-42")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl: Arc::new(std::sync::RwLock::new(None)),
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

    // 1. Browser HTTPS client (no client cert): embedded UI + unauthenticated rejection.
    let browser = tls_client(&ca, None);
    let (st, head, html) = https_request(addr, &browser, "GET", "/", &[], None).await;
    assert_eq!(st, 200);
    assert!(html.contains("Hopak Admin"));
    assert!(head.to_ascii_lowercase().contains("x-frame-options: deny"));

    let (st, _, _) = https_request(addr, &browser, "GET", "/api/v1/status", &[], None).await;
    assert_eq!(st, 401);

    // 2. Router login -> session cookie + CSRF token (requires X-Hopak-Request: 1).
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(r#"{"username":"admin","password":"router-secret-99"}"#),
    )
    .await;
    assert_eq!(st, 403, "POST without X-Hopak-Request: 1 must be rejected");

    let (st, head, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"admin","password":"router-secret-99"}"#),
    )
    .await;
    assert_eq!(st, 200, "login body: {body}");
    let login_json: Value = serde_json::from_str(&body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();
    let cookie = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        .unwrap();

    // Missing CSRF header must be rejected on mutating requests.
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/devices",
        &[("Cookie", &cookie), (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"name":"ipad"}"#),
    )
    .await;
    assert_eq!(st, 401);

    // With CSRF header but authority key still locked -> 423 Locked.
    let (st, _, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/devices",
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"name":"ipad"}"#),
    )
    .await;
    assert_eq!(st, 423, "expected 423 locked: {body}");

    // Unlock authority key -> device add succeeds with QR SVG.
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/authority/unlock",
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"passphrase":"authority-pass-42"}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/devices",
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"name":"ipad"}"#),
    )
    .await;
    assert_eq!(st, 200, "device add failed: {body}");
    assert!(body.contains("<svg"));

    // 3. iOS mTLS client with scoped permissions (`read,devices`).
    let ios_client = tls_client(&ca, Some((&issued_ios.cert_der, &issued_ios.key_pkcs8)));

    // `/api/v1/auth/me` identifies the iOS certificate with exact granted permissions.
    let (st, _, body) = https_request(addr, &ios_client, "GET", "/api/v1/auth/me", &[], None).await;
    assert_eq!(st, 200, "ios auth/me failed: {body}");
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["auth_kind"], "mtls-cert");
    assert_eq!(me["name"], "owner-iphone");
    assert_eq!(me["spoke_name"], "phone-stock");
    // WEB-01: Browser admin unlocked the vault, NOT the iOS cert -> iOS cert MUST see locked!
    assert_eq!(me["authority"]["unlocked"], false);

    // WEB-03: mTLS mutating POST without X-Hopak-Request: 1 MUST be rejected (403).
    let (st, _, _) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/devices",
        &[],
        Some(r#"{"name":"csrf-phone"}"#),
    )
    .await;
    assert_eq!(st, 403, "mTLS POST without X-Hopak-Request must be rejected");

    // WEB-01: iOS cert cannot borrow the browser session's unlocked authority key -> 423 Locked!
    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/devices",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"name":"guest-phone"}"#),
    )
    .await;
    assert_eq!(st, 423, "iOS cert must unlock its own vault scope: {body}");

    // iOS cert unlocks its own vault scope -> device add succeeds.
    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/authority/unlock",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"passphrase":"authority-pass-42"}"#),
    )
    .await;
    assert_eq!(st, 200, "ios vault unlock failed: {body}");

    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/devices",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"name":"guest-phone"}"#),
    )
    .await;
    assert_eq!(st, 200, "ios device add failed: {body}");

    // Ungranted scopes: `defense` and `certs` return 403 Forbidden.
    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/defense/ban",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"target":"203.0.113.9"}"#),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for defense: {body}");
    assert!(body.contains("defense"));

    let (st, _, _) = https_request(addr, &ios_client, "GET", "/api/v1/admin/certs", &[], None).await;
    assert_eq!(st, 403);

    // Live permission narrowing: narrow the iOS cert to `read` only -> `devices` immediately 403s!
    let (st, _, body) = https_request(
        addr,
        &browser,
        "PATCH",
        &format!("/api/v1/admin/certs/{}", issued_ios.cert_id),
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"permissions":["read"]}"#),
    )
    .await;
    assert_eq!(st, 200, "narrowing cert perms failed: {body}");

    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/devices",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"name":"blocked-phone"}"#),
    )
    .await;
    assert_eq!(st, 403, "expected 403 after live narrowing: {body}");

    // Update API: iOS cert with Read can read /api/v1/update/status, but lacks `updates` for check/apply.
    let (st, _, upd_body) = https_request(addr, &ios_client, "GET", "/api/v1/update/status", &[], None).await;
    assert_eq!(st, 200, "update status failed: {upd_body}");
    assert!(upd_body.contains("ML-DSA-87"), "{upd_body}");

    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/update/check",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"include_prerelease":false}"#),
    )
    .await;
    assert_eq!(st, 403, "expected 403 without updates permission: {body}");

    // Full-admin browser session (with CSRF) can run check, dry-run apply, and rollback.
    let (st, _, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/update/check",
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"include_prerelease":false}"#),
    )
    .await;
    assert_eq!(st, 200, "admin update check failed: {body}");

    let (st, _, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/update/apply",
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"dry_run":true}"#),
    )
    .await;
    assert_eq!(st, 200, "admin update dry-run apply failed: {body}");
    assert!(body.contains("dry-run PQC verified"), "{body}");

    // Revoke the iOS cert from the Web Admin console -> next mTLS request is immediately 401!
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        &format!("/api/v1/admin/certs/{}/revoke", issued_ios.cert_id),
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, body) = https_request(addr, &ios_client, "GET", "/api/v1/status", &[], None).await;
    assert_eq!(st, 401, "revoked cert must be rejected immediately: {body}");

    // Brute-force login protection: 5 failures trigger 429 Too Many Requests on the 6th try.
    for _ in 0..5 {
        let (st, _, _) = https_request(
            addr,
            &browser,
            "POST",
            "/api/v1/auth/login",
            &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
            Some(r#"{"username":"attacker","password":"wrong-password"}"#),
        )
        .await;
        assert_eq!(st, 401);
    }
    let (st, _, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"attacker","password":"wrong-password"}"#),
    )
    .await;
    assert_eq!(st, 429, "expected 429 rate limit: {body}");

    // Audit log recorded login, device.add, cert.perms, and cert.revoke.
    let (st, _, audit_body) = https_request(
        addr,
        &browser,
        "GET",
        "/api/v1/audit?limit=50",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st, 200, "audit fetch failed: {audit_body}");
    assert!(audit_body.contains("auth.login"));
    assert!(audit_body.contains("device.add"));
    assert!(audit_body.contains("cert.perms"));
    assert!(audit_body.contains("cert.revoke"));

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn security_regressions_web01_web02_web03_web04_web06() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);

    // WEB-06: AdminCa private key lives in dedicated 0600 admin-ca.key outside web.db.
    let ca_key_path = store.ca_key_path();
    let key_meta = std::fs::symlink_metadata(&ca_key_path).unwrap();
    assert!(key_meta.is_file());
    assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    // Verify UI app.js sends X-Hopak-Request and requires out-of-band fingerprint input.
    let js = include_str!("../ui/app.js");
    assert!(js.contains("X-Hopak-Request"));
    assert!(js.contains("data-inv-fp-input"));
    assert!(!js.contains("data-fp="));

    store
        .create_user("owner", "owner-secret-pass-99", PermissionSet::FULL)
        .unwrap();
    store
        .create_user(
            "cert-mgr",
            "certmgr-secret-pass-99",
            PermissionSet::parse_spec("read,certs").unwrap(),
        )
        .unwrap();
    store
        .create_user("viewer", "viewer-secret-pass-99", PermissionSet::VIEWER)
        .unwrap();

    let full_cert = ca
        .issue_client_cert(
            "owner-cert",
            None,
            PermissionSet::FULL,
            "https://127.0.0.1:8443",
            30,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&full_cert).unwrap();

    let cert_mgr_mtls = ca
        .issue_client_cert(
            "delegated-cert-mgr",
            None,
            PermissionSet::parse_spec("read,certs").unwrap(),
            "https://127.0.0.1:8443",
            30,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&cert_mgr_mtls).unwrap();

    let viewer_cert = ca
        .issue_client_cert(
            "readonly-iphone",
            None,
            PermissionSet::VIEWER,
            "https://127.0.0.1:8443",
            30,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&viewer_cert).unwrap();

    let argon2_permits = AppState::<FakeBackend>::default_argon2_semaphore();
    let acceptor = build_tls_acceptor(&ca, &server_cert).unwrap();
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: Arc::clone(&argon2_permits),
        backend: Arc::new(FakeBackend::new("authority-pass-42")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl: Arc::new(std::sync::RwLock::new(None)),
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
    let owner_mtls = tls_client(&ca, Some((&full_cert.cert_der, &full_cert.key_pkcs8)));
    let mgr_mtls = tls_client(&ca, Some((&cert_mgr_mtls.cert_der, &cert_mgr_mtls.key_pkcs8)));
    let viewer_mtls = tls_client(&ca, Some((&viewer_cert.cert_der, &viewer_cert.key_pkcs8)));

    // WEB-01: Read-only viewer cannot lock the authority vault (403).
    let (st, _, _) = https_request(
        addr,
        &viewer_mtls,
        "POST",
        "/api/v1/authority/lock",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        None,
    )
    .await;
    assert_eq!(st, 403, "read-only viewer must not be able to lock vault");

    // WEB-03: Sec-Fetch-Site: cross-site and mismatched Origin rejected even with X-Hopak-Request.
    let (st, _, _) = https_request(
        addr,
        &owner_mtls,
        "POST",
        "/api/v1/authority/lock",
        &[
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        None,
    )
    .await;
    assert_eq!(st, 403, "cross-site Sec-Fetch-Site must be rejected");

    let (st, _, _) = https_request(
        addr,
        &owner_mtls,
        "POST",
        "/api/v1/authority/lock",
        &[
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
            ("Origin", "https://evil.example"),
        ],
        None,
    )
    .await;
    assert_eq!(st, 403, "mismatched Origin must be rejected");

    // Same-origin Origin + Sec-Fetch-Site: same-origin + X-Hopak-Request: 1 succeeds.
    let (st, _, body) = https_request(
        addr,
        &owner_mtls,
        "POST",
        "/api/v1/authority/lock",
        &[
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
            ("Sec-Fetch-Site", "same-origin"),
            ("Origin", "https://localhost"),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200, "same-origin mTLS POST failed: {body}");

    // WEB-02: Delegated `read,certs` principal CANNOT escalate privileges or touch `owner`.
    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "POST",
        "/api/v1/admin/users",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"pwn","password":"long-password-123","permissions":["read","nodes"]}"#),
    )
    .await;
    assert_eq!(st, 403, "creating user with unheld permission must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "POST",
        "/api/v1/admin/certs",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"name":"pwn-cert","permissions":["read","policy"]}"#),
    )
    .await;
    assert_eq!(st, 403, "issuing cert with unheld permission must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "POST",
        "/api/v1/admin/users/owner/password",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"password":"hijacked-password-99"}"#),
    )
    .await;
    assert_eq!(st, 403, "resetting higher-privileged user password must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "PATCH",
        "/api/v1/admin/users/owner",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"disabled":true}"#),
    )
    .await;
    assert_eq!(st, 403, "disabling higher-privileged user must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "DELETE",
        "/api/v1/admin/users/owner",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        None,
    )
    .await;
    assert_eq!(st, 403, "deleting higher-privileged user must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "POST",
        &format!("/api/v1/admin/certs/{}/revoke", full_cert.cert_id),
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        None,
    )
    .await;
    assert_eq!(st, 403, "revoking higher-privileged cert must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "POST",
        &format!("/api/v1/admin/certs/{}/rotate", full_cert.cert_id),
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"valid_days":30}"#),
    )
    .await;
    assert_eq!(st, 403, "rotating higher-privileged cert must be 403");

    let (st, _, _) = https_request(
        addr,
        &mgr_mtls,
        "PATCH",
        &format!("/api/v1/admin/certs/{}", viewer_cert.cert_id),
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"permissions":["read","updates"]}"#),
    )
    .await;
    assert_eq!(st, 403, "widening cert beyond caller perms must be 403");

    // Delegated `read,certs` CAN create a `read`-only user and rotate a `read`-only cert.
    let (st, _, body) = https_request(
        addr,
        &mgr_mtls,
        "POST",
        "/api/v1/admin/users",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"sub-viewer","password":"viewer-pass-123","permissions":["read"]}"#),
    )
    .await;
    assert_eq!(st, 200, "attenuated user creation should succeed: {body}");

    // WEB-01 + WEB-04: Bounded Argon2id semaphore (2 permits) rejects 3rd concurrent op with 429.
    let p1 = Arc::clone(&argon2_permits).try_acquire_owned().unwrap();
    let p2 = Arc::clone(&argon2_permits).try_acquire_owned().unwrap();
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"owner","password":"owner-secret-pass-99"}"#),
    )
    .await;
    assert_eq!(st, 429, "login must return 429 when Argon2id semaphore is full");
    let (st, _, _) = https_request(
        addr,
        &owner_mtls,
        "POST",
        "/api/v1/authority/unlock",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"passphrase":"authority-pass-42"}"#),
    )
    .await;
    assert_eq!(
        st, 429,
        "vault unlock must return 429 when Argon2id semaphore is full"
    );
    drop(p1);
    drop(p2);

    // WEB-01: Wrong passphrase on /authority/unlock triggers immediate exponential backoff (429).
    let (st, _, _) = https_request(
        addr,
        &owner_mtls,
        "POST",
        "/api/v1/authority/unlock",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"passphrase":"wrong-authority-pass"}"#),
    )
    .await;
    assert_eq!(st, 401);
    let (st, _, _) = https_request(
        addr,
        &owner_mtls,
        "POST",
        "/api/v1/authority/unlock",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"passphrase":"authority-pass-42"}"#),
    )
    .await;
    assert_eq!(
        st, 429,
        "second immediate vault unlock attempt must be backed off"
    );

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}
