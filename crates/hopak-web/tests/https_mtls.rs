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
    DeviceExitRequest, DeviceRenewRequest, DoctorCheck, DoctorReport, EdgeBypassActionRequest,
    EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest, EdgeFailModeSetRequest,
    EdgeFeedsActionRequest, HubConfigSnapshot, HubEdgeSetupRequest, HubInitRequest, HubInitResult,
    HubJoinRequest, HubJoinResult, HubMemberConfig, HubNetcheckRequest, HubRekeyRequest,
    HubTunnelUpdateRequest, InviteConfirmRequest, InviteCreateRequest, InviteCreateResult, NodeSetRequest,
    PendingRedemption, PolicyApplyRequest, PolicyCheckResult, PolicyDocument, PolicyPlanResult,
    RosterLogEntry, UpdateApplyRequest, UpdateStatus,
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
            gateway: req.gateway.or_else(|| Some("hub".to_owned())),
            x509_authenticated: true,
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
        let exits = req
            .allow_exits
            .as_ref()
            .map_or_else(String::new, |v| format!(" exits={}", v.join(",")));
        Ok(ActionOutcome {
            message: format!("updated {}{exits}", req.name),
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

    async fn hub_config(&self) -> Result<HubConfigSnapshot, BackendError> {
        let mut snap = HubConfigSnapshot::default();
        snap.members.push(HubMemberConfig {
            node_id: 1,
            name: "hub".to_owned(),
            is_self: true,
            app4: Some("100.80.7.1".to_owned()),
            app6: Some("fd00::1".to_owned()),
            roles: vec!["coordinator".to_owned(), "relay".to_owned(), "gateway".to_owned()],
            tags: vec!["core".to_owned()],
            static_endpoints: vec!["198.51.100.10:51821".to_owned()],
            spoke_endpoint: Some("198.51.100.10:51820".to_owned()),
            allowed_exits: vec!["hub-eu".to_owned()],
            path: None,
            path_detail: None,
            live_endpoint: None,
            handshake_age_s: None,
            rx_bytes: None,
            tx_bytes: None,
            gossip_live: true,
            gossip_serial: Some(7),
            has_gateway_record: true,
            has_gw_quic_spki: true,
        });
        snap.members.push(HubMemberConfig {
            node_id: 2,
            name: "hub-eu".to_owned(),
            is_self: false,
            app4: Some("100.80.7.2".to_owned()),
            app6: Some("fd00::2".to_owned()),
            roles: vec!["relay".to_owned(), "exit".to_owned()],
            tags: vec!["eu".to_owned()],
            static_endpoints: vec!["203.0.113.20:51821".to_owned()],
            spoke_endpoint: None,
            allowed_exits: Vec::new(),
            path: Some("direct".to_owned()),
            path_detail: Some("203.0.113.20:51821".to_owned()),
            live_endpoint: Some("203.0.113.20:51821".to_owned()),
            handshake_age_s: Some(12),
            rx_bytes: Some(4096),
            tx_bytes: Some(8192),
            gossip_live: true,
            gossip_serial: Some(7),
            has_gateway_record: true,
            has_gw_quic_spki: true,
        });
        Ok(snap)
    }

    async fn hub_init(&self, scope: &VaultScope, req: HubInitRequest) -> Result<HubInitResult, BackendError> {
        let key = AuthoritySecretKey::from_bytes(&[9_u8; 32]);
        let authority = self.vault.unlock(scope, key, Instant::now());
        Ok(HubInitResult {
            name: req.name,
            mesh_id: "4D".repeat(32),
            mesh4: "100.80.7.0/24".to_owned(),
            endpoint: req.endpoint,
            roster_serial: 1,
            authority,
            details: vec!["signed: roster 1".to_owned()],
        })
    }

    async fn hub_join(&self, _req: HubJoinRequest) -> Result<HubJoinResult, BackendError> {
        Ok(HubJoinResult {
            node_id: 3,
            coordinator_id: 1,
            mesh_id: "4D".repeat(32),
            fingerprint: "ABCD EFGH IJKL MNOP QRST UVWX YZ".to_owned(),
            not_after: 1_800_000_900,
            details: vec!["enrolment started".to_owned()],
        })
    }

    async fn hub_rekey(&self, req: HubRekeyRequest) -> Result<ActionOutcome, BackendError> {
        let phase = req.phase.unwrap_or_else(|| "rotate".to_owned());
        Ok(ActionOutcome {
            message: format!("mesh key {phase} completed"),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_tunnel_set(&self, req: HubTunnelUpdateRequest) -> Result<ActionOutcome, BackendError> {
        let backend = req.backend.unwrap_or_else(|| "quinn".to_owned());
        Ok(ActionOutcome {
            message: format!("saved tunnel settings (backend={backend})"),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_netcheck(&self, req: HubNetcheckRequest) -> Result<Value, BackendError> {
        Ok(json!({
            "probes": req.probes,
            "ipv4": true,
            "ipv6": true,
        }))
    }

    async fn hub_edge_setup(&self, req: HubEdgeSetupRequest) -> Result<ActionOutcome, BackendError> {
        let mode = req.mode.unwrap_or_else(|| "enforce".to_owned());
        Ok(ActionOutcome {
            message: format!("saved edge.json (mode={mode})"),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_ext_add(&self, req: EdgeExtAddRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("imported ext:{}", req.name),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_ext_rm(&self, name: String) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("removed ext:{name}"),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_exit_select(&self, req: EdgeExitSelectRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("selected exit {}", req.target),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_fail_mode(&self, req: EdgeFailModeSetRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("fail-mode set to {}", req.mode),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_dns(&self, req: EdgeDnsActionRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("edge dns {}", req.action),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_bypass(&self, req: EdgeBypassActionRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("edge bypass {} {}", req.action, req.target),
            roster_serial: None,
            details: vec![],
        })
    }

    async fn hub_edge_feeds(&self, req: EdgeFeedsActionRequest) -> Result<ActionOutcome, BackendError> {
        Ok(ActionOutcome {
            message: format!("edge feeds {}", req.action),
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
    assert!(html.contains("id=\"nav-tab-hub\""));
    assert!(html.contains("id=\"tab-hub\""));
    assert!(html.contains("id=\"node-edit-modal\""));
    assert!(html.contains("id=\"node-edit-editor\""));
    assert!(html.contains("id=\"node-edit-error\""));
    assert!(html.contains("id=\"node-edit-changes\""));
    assert!(html.contains("id=\"hub-self-editor\""));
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
    let rotated_doc: serde_json::Value = serde_json::from_str(&body).expect("rotated json");
    assert_eq!(
        rotated_doc["new_epoch"], 2,
        "epoch must bump on perm change: {body}"
    );
    let reissued_pem = rotated_doc["reissued_cert_pem"]
        .as_str()
        .expect("reissued_cert_pem must be returned on permission change");
    let reissued_der = hopak_pki::decode_pem_or_der(reissued_pem.as_bytes(), "CERTIFICATE")
        .expect("decode rotated leaf cert DER");
    // Superseded certificate with old permissions MUST be rejected immediately.
    let (old_st, _, old_body) = https_request(addr, &ios_client, "GET", "/api/v1/status", &[], None).await;
    assert_eq!(
        old_st, 401,
        "superseded certificate must be rejected immediately after permission rotation: {old_body}"
    );
    // Switch iOS client to the freshly re-issued leaf certificate over the SAME private key!
    let ios_client = tls_client(&ca, Some((&reissued_der, issued_ios.key_pkcs8.as_slice())));

    let (st, _, body) = https_request(
        addr,
        &ios_client,
        "POST",
        "/api/v1/devices",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"name":"blocked-phone"}"#),
    )
    .await;
    assert_eq!(
        st, 403,
        "expected 403 after live narrowing + cert rotation: {body}"
    );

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

#[tokio::test]
async fn hub_config_peer_hubs_onboarding_tunnel_and_edge_end_to_end() {
    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);

    store
        .create_user("admin", "router-secret-99", PermissionSet::FULL)
        .unwrap();

    let viewer_cert = ca
        .issue_client_cert(
            "viewer-pad",
            None,
            PermissionSet::VIEWER,
            "https://127.0.0.1:8443",
            30,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&viewer_cert).unwrap();

    let defense_cert = ca
        .issue_client_cert(
            "edge-operator",
            None,
            PermissionSet::OPERATOR,
            "https://127.0.0.1:8443",
            30,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&defense_cert).unwrap();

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

    let browser = tls_client(&ca, None);
    let viewer = tls_client(&ca, Some((&viewer_cert.cert_der, &viewer_cert.key_pkcs8)));
    let operator = tls_client(&ca, Some((&defense_cert.cert_der, &defense_cert.key_pkcs8)));

    // 1. Unauthenticated /api/v1/hub/config is rejected (401); Read-only viewer succeeds (200).
    let (st, _, _) = https_request(addr, &browser, "GET", "/api/v1/hub/config", &[], None).await;
    assert_eq!(st, 401);

    let (st, _, cfg_body) = https_request(addr, &viewer, "GET", "/api/v1/hub/config", &[], None).await;
    assert_eq!(st, 200, "viewer hub_config failed: {cfg_body}");
    let cfg_json: Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["hub_name"], "hub");
    assert_eq!(cfg_json["members"].as_array().unwrap().len(), 2);
    assert_eq!(cfg_json["members"][1]["name"], "hub-eu");
    assert_eq!(
        cfg_json["members"][1]["static_endpoints"][0],
        "203.0.113.20:51821"
    );

    // 2. Viewer and Operator (`read,defense`) lack `nodes` -> onboarding, tunnel, ext-wg rejected (403).
    for path_and_body in [
        (
            "/api/v1/hub/init",
            r#"{"name":"hub","endpoint":"198.51.100.10:51820","passphrase":"secret-init-pass-99"}"#,
        ),
        ("/api/v1/hub/join", r#"{"token":"hpk1.secret-join-token-value"}"#),
        ("/api/v1/hub/rekey", r#"{"phase":"announce"}"#),
        ("/api/v1/hub/netcheck", r#"{"probes":["203.0.113.20:51821"]}"#),
        (
            "/api/v1/hub/edge/ext",
            r#"{"name":"mullvad","config":"[Interface]\nPrivateKey = SECRETWGKEY999\n"}"#,
        ),
    ] {
        let (st, _, _) = https_request(
            addr,
            &operator,
            "POST",
            path_and_body.0,
            &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
            Some(path_and_body.1),
        )
        .await;
        assert_eq!(st, 403, "operator without nodes must 403 on {}", path_and_body.0);
    }

    // 3. Operator (`read,defense`) CAN manage runtime exit pinning, fail-mode, DNS, bypass, and feeds;
    //    Viewer (`read` only) is rejected with 403.
    let (st, _, _) = https_request(
        addr,
        &viewer,
        "POST",
        "/api/v1/hub/edge/exit",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"target":"hopak:hub-eu"}"#),
    )
    .await;
    assert_eq!(st, 403);

    for (path, payload) in [
        ("/api/v1/hub/edge/exit", r#"{"target":"hopak:hub-eu"}"#),
        (
            "/api/v1/hub/edge/fail-mode",
            r#"{"mode":"emergency_open","ttl":"15m"}"#,
        ),
        (
            "/api/v1/hub/edge/dns",
            r#"{"action":"block","domain":"ads.example.net"}"#,
        ),
        (
            "/api/v1/hub/edge/bypass",
            r#"{"action":"add","target":"192.0.2.55"}"#,
        ),
        (
            "/api/v1/hub/edge/feeds",
            r#"{"action":"enable","preset":"tier1"}"#,
        ),
    ] {
        let (st, _, body) = https_request(
            addr,
            &operator,
            "POST",
            path,
            &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
            Some(payload),
        )
        .await;
        assert_eq!(st, 200, "operator failed on {path}: {body}");
    }

    // 4. Browser admin logs in and exercises onboarding, node allow_exits, tunnel, netcheck, and ext WG.
    let (st, head, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"admin","password":"router-secret-99"}"#),
    )
    .await;
    assert_eq!(st, 200, "admin login: {body}");
    let login_json: Value = serde_json::from_str(&body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();
    let cookie = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        .unwrap();
    let auth_hdrs = [
        ("Cookie", cookie.as_str()),
        (CSRF_HEADER_NAME, csrf.as_str()),
        (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
    ];

    // Short passphrase rejected with 400 on /api/v1/hub/init.
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/init",
        &auth_hdrs,
        Some(r#"{"name":"hub","endpoint":"198.51.100.10:51820","passphrase":"short"}"#),
    )
    .await;
    assert_eq!(st, 400, "passphrase under 8 chars must be 400");

    // Valid /api/v1/hub/init unlocks the caller's authority vault scope automatically!
    let (st, _, init_body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/init",
        &auth_hdrs,
        Some(
            r#"{"name":"hub","endpoint":"198.51.100.10:51820","passphrase":"UltraSecretInitPassphrase-77"}"#,
        ),
    )
    .await;
    assert_eq!(st, 200, "hub init failed: {init_body}");
    let init_json: Value = serde_json::from_str(&init_body).unwrap();
    assert_eq!(init_json["authority"]["unlocked"], true);

    // Because hub_init unlocked this session's vault scope, PATCH /api/v1/nodes/hub with allow_exits
    // succeeds immediately without a separate /authority/unlock call.
    let node_payload = json!({
        "static_endpoints": ["198.51.100.10:51821"],
        "spoke_endpoint": "198.51.100.10:51820",
        "allow_exits": ["hub-eu", "hub-us"],
    })
    .to_string();
    let (st, _, node_body) = https_request(
        addr,
        &browser,
        "PATCH",
        "/api/v1/nodes/hub",
        &auth_hdrs,
        Some(&node_payload),
    )
    .await;
    assert_eq!(st, 200, "PATCH /api/v1/nodes/hub failed: {node_body}");
    assert!(node_body.contains("exits=hub-eu,hub-us"), "{node_body}");

    // Join existing hub returns 26-char fingerprint.
    let (st, _, join_body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/join",
        &auth_hdrs,
        Some(r#"{"token":"hpk1.UltraSecretJoinTokenValue999"}"#),
    )
    .await;
    assert_eq!(st, 200, "hub join failed: {join_body}");
    assert!(join_body.contains("ABCD EFGH"), "{join_body}");

    // Tunnel settings, rekey, netcheck (with >8 probes bound check), Edge setup, and ext WG import/rm.
    let (st, _, _) = https_request(
        addr,
        &browser,
        "PUT",
        "/api/v1/hub/tunnel",
        &auth_hdrs,
        Some(r#"{"backend":"quinn","pq_kem":"mlkem1024","tcp_fallback":"auto"}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/rekey",
        &auth_hdrs,
        Some(r#"{"phase":"announce"}"#),
    )
    .await;
    assert_eq!(st, 200);

    let nine_probes = json!({
        "probes": [
            "198.51.100.1:51821", "198.51.100.2:51821", "198.51.100.3:51821",
            "198.51.100.4:51821", "198.51.100.5:51821", "198.51.100.6:51821",
            "198.51.100.7:51821", "198.51.100.8:51821", "198.51.100.9:51821",
        ]
    })
    .to_string();
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/netcheck",
        &auth_hdrs,
        Some(&nine_probes),
    )
    .await;
    assert_eq!(st, 400, "more than 8 netcheck probes must return 400");

    let (st, _, nc_body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/netcheck",
        &auth_hdrs,
        Some(r#"{"probes":["203.0.113.20:51821"]}"#),
    )
    .await;
    assert_eq!(st, 200, "netcheck failed: {nc_body}");

    let edge_payload = json!({
        "mode": "enforce",
        "wan_if": "eth0",
        "lan_if": "eth1",
        "lan_cidr": "192.0.2.0/24",
        "lan_gw_ip": "192.0.2.1",
    })
    .to_string();
    let (st, _, _) = https_request(
        addr,
        &browser,
        "PUT",
        "/api/v1/hub/edge",
        &auth_hdrs,
        Some(&edge_payload),
    )
    .await;
    assert_eq!(st, 200);

    let ext_payload = json!({
        "name": "trunk-ch",
        "config": concat!(
            "[Interface]\nPrivateKey = UltraSecretWireGuardPrivKey888\n",
            "Address = 198.51.100.50/32\n[Peer]\nPublicKey = PeerPubKey\n",
            "Endpoint = 203.0.113.99:51820\n"
        ),
    })
    .to_string();
    let (st, _, _) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/hub/edge/ext",
        &auth_hdrs,
        Some(&ext_payload),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, _) = https_request(
        addr,
        &browser,
        "DELETE",
        "/api/v1/hub/edge/ext/trunk-ch",
        &auth_hdrs,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 5. Secret redaction audit check: passphrase, join token, and WG PrivateKey MUST NOT appear in /audit!
    let (st, _, audit_body) = https_request(
        addr,
        &browser,
        "GET",
        "/api/v1/audit?limit=100",
        &[("Cookie", cookie.as_str())],
        None,
    )
    .await;
    assert_eq!(st, 200, "audit log failed: {audit_body}");
    assert!(audit_body.contains("hub.init"));
    assert!(audit_body.contains("hub.join"));
    assert!(audit_body.contains("hub.edge.ext.add"));
    assert!(!audit_body.contains("UltraSecretInitPassphrase-77"));
    assert!(!audit_body.contains("UltraSecretJoinTokenValue999"));
    assert!(!audit_body.contains("UltraSecretWireGuardPrivKey888"));

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn network_graph_ui_assets_are_served_with_csp() {
    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);

    let acceptor = build_tls_acceptor(&ca, &server_cert).unwrap();
    let app_state = Arc::new(AppState {
        store,
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<FakeBackend>::default_argon2_semaphore(),
        backend: Arc::new(FakeBackend::new("graph-test-pass-99")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl: Arc::new(std::sync::RwLock::new(None)),
    });
    let router = build_router(app_state);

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

    let (st, hdrs, index_body) = https_request(addr, &browser, "GET", "/", &[], None).await;
    assert_eq!(st, 200);
    assert!(hdrs.to_ascii_lowercase().contains("content-security-policy:"));
    assert!(index_body.contains("id=\"nav-tab-graph\""));
    assert!(index_body.contains("id=\"tab-graph\""));
    assert!(index_body.contains("id=\"overview-graph-canvas\""));
    assert!(index_body.contains("src=\"/assets/graph.js\""));

    let (st, hdrs, graph_js) = https_request(addr, &browser, "GET", "/assets/graph.js", &[], None).await;
    assert_eq!(st, 200);
    assert!(hdrs.to_ascii_lowercase().contains("application/javascript"));
    assert!(graph_js.contains("window.HopakGraph"));
    assert!(graph_js.contains("buildGraph"));
    assert!(graph_js.contains("layoutGraph"));

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn unified_admin_common_module_endpoints_serve_catalog_graph_and_overview_over_mtls() {
    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);

    let issued = ca
        .issue_client_cert(
            "mobile-operator",
            Some("my-phone"),
            PermissionSet::OPERATOR,
            "https://127.0.0.1:8443",
            90,
            unix_now(),
        )
        .unwrap();
    let _rec = store.record_client_cert(&issued).unwrap();

    let acceptor = build_tls_acceptor(&ca, &server_cert).unwrap();
    let app_state = Arc::new(AppState {
        store,
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<FakeBackend>::default_argon2_semaphore(),
        backend: Arc::new(FakeBackend::new("common-admin-pass-42")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl: Arc::new(std::sync::RwLock::new(None)),
    });
    let router = build_router(app_state);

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

    let client = tls_client(&ca, Some((&issued.cert_der, &issued.key_pkcs8)));

    let (st, _, cat_body) = https_request(addr, &client, "GET", "/api/v1/admin/catalog", &[], None).await;
    assert_eq!(st, 200, "{cat_body}");
    let cat: Value = serde_json::from_str(&cat_body).unwrap();
    assert_eq!(cat["sections"].as_array().unwrap().len(), 9);
    assert_eq!(cat["can_sign_authority"], Value::Bool(true));
    let access_sec = cat["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "access")
        .unwrap();
    assert_eq!(access_sec["accessible"], Value::Bool(false));

    let (st, _, graph_body) = https_request(addr, &client, "GET", "/api/v1/admin/graph", &[], None).await;
    assert_eq!(st, 200, "{graph_body}");
    let graph: Value = serde_json::from_str(&graph_body).unwrap();
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(graph["nodes"][0]["label"], "hub");

    let (st, _, ov_body) = https_request(addr, &client, "GET", "/api/v1/admin/overview", &[], None).await;
    assert_eq!(st, 200, "{ov_body}");
    let ov: Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov["snapshot"]["hub_name"], "hub");
    assert_eq!(ov["snapshot"]["roster_serial"], 7);
    assert_eq!(ov["catalog"]["sections"].as_array().unwrap().len(), 9);
    assert!(ov["custody"]["custody_badge"].is_string());

    // Embedded Web UI includes the first-class Entry Point (Gateway) <select id="dev-gateway">.
    let (st, _, html) = https_request(addr, &client, "GET", "/", &[], None).await;
    assert_eq!(st, 200);
    assert!(html.contains("<select id=\"dev-gateway\" name=\"gateway\""));

    // Hub config surfaces gateway record and X.509 SPKI readiness for entry-point selection.
    let (st, _, cfg_body) = https_request(addr, &client, "GET", "/api/v1/hub/config", &[], None).await;
    assert_eq!(st, 200, "{cfg_body}");
    let cfg: Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg["members"][0]["has_gateway_record"], Value::Bool(true));
    assert_eq!(cfg["members"][0]["has_gw_quic_spki"], Value::Bool(true));

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn mtls_authz_fails_closed_on_missing_or_malformed_claims_role_and_admin_id() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use hopak_pki::{CertRole, LeafClaims};
    use hopak_web::tls::PeerTlsInfo;
    use tower::ServiceExt as _;

    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, _server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    let now = unix_now();
    let issued = ca
        .issue_client_cert(
            "failclosed-iphone",
            None,
            PermissionSet::FULL,
            "https://127.0.0.1:8443",
            30,
            now,
        )
        .unwrap();
    let rec = store.record_client_cert(&issued).unwrap();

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
    let remote: SocketAddr = "127.0.0.1:44444".parse().unwrap();

    let send_with_peer = |peer_info: PeerTlsInfo| {
        let app = router.clone();
        async move {
            let mut req = Request::builder()
                .method("GET")
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(peer_info);
            app.oneshot(req).await.unwrap().status()
        }
    };

    // 1. Missing client_claims MUST fail closed with 401 (never fall back to DB permissions).
    let st = send_with_peer(PeerTlsInfo {
        remote_addr: remote,
        client_cert_fingerprint: Some(rec.fingerprint.clone()),
        client_claims: None,
    })
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Malformed `urn:hopak:perms:` MUST fail closed with 401 (never fall back to rec.permissions).
    let mut malformed_perms = LeafClaims::new()
        .with_admin_id(rec.cert_id.clone())
        .with_role(CertRole::Admin)
        .with_perm("totally_invalid_perm");
    malformed_perms.serial = issued.cert_serial.clone();
    let st = send_with_peer(PeerTlsInfo {
        remote_addr: remote,
        client_cert_fingerprint: Some(rec.fingerprint.clone()),
        client_claims: Some(malformed_perms),
    })
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. Missing CertRole::Admin MUST fail closed with 401.
    let mut wrong_role = LeafClaims::new()
        .with_admin_id(rec.cert_id.clone())
        .with_role(CertRole::Spoke)
        .with_perm("read");
    wrong_role.serial = issued.cert_serial.clone();
    let st = send_with_peer(PeerTlsInfo {
        remote_addr: remote,
        client_cert_fingerprint: Some(rec.fingerprint.clone()),
        client_claims: Some(wrong_role),
    })
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Mismatched `admin_id` MUST fail closed with 401.
    let mut wrong_admin_id = LeafClaims::new()
        .with_admin_id("adm-different-id")
        .with_role(CertRole::Admin)
        .with_perm("read");
    wrong_admin_id.serial = issued.cert_serial.clone();
    let st = send_with_peer(PeerTlsInfo {
        remote_addr: remote,
        client_cert_fingerprint: Some(rec.fingerprint.clone()),
        client_claims: Some(wrong_admin_id),
    })
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 5. Empty perms MUST fail closed with 401.
    let mut empty_perms = LeafClaims::new()
        .with_admin_id(rec.cert_id.clone())
        .with_role(CertRole::Admin);
    empty_perms.serial = issued.cert_serial.clone();
    let st = send_with_peer(PeerTlsInfo {
        remote_addr: remote,
        client_cert_fingerprint: Some(rec.fingerprint.clone()),
        client_claims: Some(empty_perms),
    })
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 6. Valid claims with CertRole::Admin, matching admin_id, valid perms, and matching serial succeed.
    let mut valid_claims = LeafClaims::new()
        .with_admin_id(rec.cert_id.clone())
        .with_role(CertRole::Admin)
        .with_perm("read");
    valid_claims.serial = issued.cert_serial.clone();
    let st = send_with_peer(PeerTlsInfo {
        remote_addr: remote,
        client_cert_fingerprint: Some(rec.fingerprint),
        client_claims: Some(valid_claims),
    })
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn permission_rotation_returns_re_enroll_qr_and_blocks_open_keepalive_mtls_connection() {
    use hopak_web::pki::{ADMIN_ENROLL_PREFIX, parse_enroll_token};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;

    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    store
        .create_user("admin", "router-secret-99", PermissionSet::FULL)
        .unwrap();

    let issued = ca
        .issue_client_cert(
            "keepalive-iphone",
            Some("phone-ka"),
            PermissionSet::OPERATOR,
            "https://127.0.0.1:8443",
            90,
            unix_now(),
        )
        .unwrap();
    store.record_client_cert(&issued).unwrap();

    let live_crl = Arc::new(std::sync::RwLock::new(None));
    let acceptor =
        hopak_web::tls::build_tls_acceptor_with_crl(&ca, &server_cert, Arc::clone(&live_crl)).unwrap();
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<FakeBackend>::default_argon2_semaphore(),
        backend: Arc::new(FakeBackend::new("authority-pass-42")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl,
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

    // 1. Open a persistent HTTP/1.1 keep-alive mTLS connection with the initial cert.
    let ios_connector = tls_client(&ca, Some((&issued.cert_der, &issued.key_pkcs8)));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = ios_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    let conn_task = tokio::spawn(async move {
        let _done = conn.await;
    });

    let req1 = hyper::Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header("Host", "localhost")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp1 = sender.send_request(req1).await.unwrap();
    assert_eq!(resp1.status(), hyper::StatusCode::OK);
    let _ = axum::body::to_bytes(axum::body::Body::new(resp1.into_body()), 64 * 1024)
        .await
        .unwrap();

    // 2. Browser admin logs in and narrows permissions via PATCH /api/v1/admin/certs/{id}.
    let browser = tls_client(&ca, None);
    let (st, head, body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/auth/login",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"username":"admin","password":"router-secret-99"}"#),
    )
    .await;
    assert_eq!(st, 200, "login failed: {body}");
    let login_json: Value = serde_json::from_str(&body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();
    let cookie = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        .unwrap();

    let (st, _, body) = https_request(
        addr,
        &browser,
        "PATCH",
        &format!("/api/v1/admin/certs/{}", issued.cert_id),
        &[
            ("Cookie", &cookie),
            (CSRF_HEADER_NAME, &csrf),
            (REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE),
        ],
        Some(r#"{"permissions":["read"]}"#),
    )
    .await;
    assert_eq!(st, 200, "permission rotation failed: {body}");
    let rotated: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rotated["new_epoch"], 2);
    assert!(rotated["reissued_cert_pem"].as_str().is_some());
    let re_enroll_token = rotated["re_enroll_token"]
        .as_str()
        .expect("re_enroll_token must be included in RotatedCertResponse");
    assert!(
        re_enroll_token.starts_with(ADMIN_ENROLL_PREFIX),
        "re_enroll_token must be an hpkadm2 invite: {re_enroll_token}"
    );
    let parsed_invite = parse_enroll_token(re_enroll_token).expect("valid hpkadm2 invite");
    assert_eq!(parsed_invite.v, 2);
    assert_eq!(parsed_invite.name, "keepalive-iphone");
    let re_enroll_qr_svg = rotated["re_enroll_qr_svg"]
        .as_str()
        .expect("re_enroll_qr_svg must be included in RotatedCertResponse");
    assert!(re_enroll_qr_svg.contains("<svg"), "expected SVG QR payload");

    // 3. Reusing the ALREADY-OPEN HTTP/1.1 keep-alive connection with the superseded cert MUST
    //    immediately return 401 Unauthorized without waiting for a new TLS handshake!
    let req2 = hyper::Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header("Host", "localhost")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp2 = sender.send_request(req2).await.unwrap();
    assert_eq!(
        resp2.status(),
        hyper::StatusCode::UNAUTHORIZED,
        "superseded cert on open keep-alive connection must immediately 401"
    );
    conn_task.abort();

    // 4. Mobile admin can redeem `re_enroll_token` with a fresh CSR for the updated `read` scope.
    let recovery_key = hopak_pki::PkiKeyPair::generate(hopak_pki::PkiSigAlg::EcdsaP521Sha512).unwrap();
    let recovery_csr = hopak_pki::build_csr(&recovery_key, "keepalive-iphone", &[]).unwrap();
    let enroll_payload = json!({
        "enroll_token": re_enroll_token,
        "csr_pem": recovery_csr.csr_pem,
    })
    .to_string();
    let (st, _, enroll_body) = https_request(
        addr,
        &browser,
        "POST",
        "/api/v1/admin/certs/enroll",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(&enroll_payload),
    )
    .await;
    assert_eq!(st, 200, "recovery CSR enrollment failed: {enroll_body}");
    let enrolled: Value = serde_json::from_str(&enroll_body).unwrap();
    assert_eq!(enrolled["record"]["permissions"], json!(["read"]));

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn posture_policy_api_rbac_presets_explicit_fields_and_cert_list_spv_metadata() {
    use hopak_pki::{
        AttestationLevel, HardwareRot, OsFamily, OsPosture, OsVersion, PosturePolicy, SecurityPosture,
    };
    use hopak_web::acme::AcmeChallengeRegistry;
    use hopak_web::api::build_router_with_acme_and_posture;
    use hopak_web::tls::build_tls_acceptor_live_with_acme_and_posture;

    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    let now = unix_now();

    let viewer_cert = ca
        .issue_client_cert(
            "viewer-spv",
            None,
            PermissionSet::VIEWER,
            "https://127.0.0.1:8443",
            30,
            now,
        )
        .unwrap();
    store.record_client_cert(&viewer_cert).unwrap();

    let admin_cert = ca
        .issue_client_cert(
            "admin-spv",
            Some("hub-admin-phone"),
            PermissionSet::FULL,
            "https://127.0.0.1:8443",
            30,
            now,
        )
        .unwrap();
    let admin_rec = store.record_client_cert(&admin_cert).unwrap();
    let admin_posture = SecurityPosture::new(
        OsPosture::new(OsFamily::Ios, OsVersion::new(18, 3, 0)),
        HardwareRot::SecureEnclave,
        AttestationLevel::HardwareAttested,
        1,
    )
    .with_attestation_digest([0x5A_u8; 32]);
    store
        .set_client_cert_posture(&admin_rec.cert_id, &admin_posture)
        .unwrap();

    let live_crl = Arc::new(std::sync::RwLock::new(None));
    let live_posture = Arc::new(std::sync::RwLock::new(PosturePolicy::permissive()));
    let acme = AcmeChallengeRegistry::new();
    let (acceptor, _live_cert) = build_tls_acceptor_live_with_acme_and_posture(
        &ca,
        &server_cert,
        Arc::clone(&live_crl),
        acme.clone(),
        Arc::clone(&live_posture),
    )
    .unwrap();
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<FakeBackend>::default_argon2_semaphore(),
        backend: Arc::new(FakeBackend::new("authority-pass-42")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl,
    });
    let router = build_router_with_acme_and_posture(state, acme, Arc::clone(&live_posture));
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

    let viewer = tls_client(&ca, Some((&viewer_cert.cert_der, &viewer_cert.key_pkcs8)));
    let admin = tls_client(&ca, Some((&admin_cert.cert_der, &admin_cert.key_pkcs8)));

    // 1. Read-only mTLS cert can GET posture policy (starts permissive), but gets 403 on PATCH.
    let (st, _, body) = https_request(addr, &viewer, "GET", "/api/v1/admin/posture-policy", &[], None).await;
    assert_eq!(st, 200, "viewer GET posture-policy failed: {body}");
    let pol: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pol["preset"], "permissive");
    assert_eq!(pol["require_hardware_rot"], false);
    assert_eq!(pol["has_constraints"], false);

    let (st, _, _) = https_request(
        addr,
        &viewer,
        "PATCH",
        "/api/v1/admin/posture-policy",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"preset":"hardware-rot"}"#),
    )
    .await;
    assert_eq!(st, 403, "read-only viewer must get 403 on PATCH posture-policy");

    // 2. Admin cert updates live posture policy via named presets and explicit fields.
    //    Use a browser session (no client cert) to update after raising SPV constraints so
    //    we can also verify live_posture transitions without locking out our test client.
    let (st, _, body) = https_request(
        addr,
        &admin,
        "PATCH",
        "/api/v1/admin/posture-policy",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"preset":"hardware-rot"}"#),
    )
    .await;
    assert_eq!(st, 200, "admin PATCH hardware-rot failed: {body}");
    let pol: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pol["preset"], "hardware-rot");
    assert_eq!(pol["require_hardware_rot"], true);
    assert_eq!(pol["require_hardware_attestation"], false);
    assert!(live_posture.read().unwrap().require_hardware_rot);

    // Reset live_posture to permissive via handle so the unattested test admin_cert can test
    // cnsa2-strict + explicit custom overrides over fresh TLS connections too.
    *live_posture.write().unwrap() = PosturePolicy::permissive();

    let (st, _, body) = https_request(
        addr,
        &admin,
        "PATCH",
        "/api/v1/admin/posture-policy",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"preset":"cnsa2-strict"}"#),
    )
    .await;
    assert_eq!(st, 200, "admin PATCH cnsa2-strict failed: {body}");
    let pol: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pol["preset"], "cnsa2-strict");
    assert_eq!(pol["require_hardware_rot"], true);
    assert_eq!(pol["require_hardware_attestation"], true);
    assert!(live_posture.read().unwrap().require_hardware_attestation);

    *live_posture.write().unwrap() = PosturePolicy::permissive();

    let (st, _, body) = https_request(
        addr,
        &admin,
        "PATCH",
        "/api/v1/admin/posture-policy",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(concat!(
            r#"{"require_hardware_rot":true,"allowed_rots":["tpm2","secure-enclave"],"#,
            r#""min_os_specs":"ios>=18.0,linux>=6.6"}"#
        )),
    )
    .await;
    assert_eq!(st, 200, "admin PATCH custom posture failed: {body}");
    let pol: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pol["preset"], "custom");
    assert_eq!(pol["allowed_rots"], json!(["tpm2", "secure-enclave"]));
    assert_eq!(pol["min_os_specs"], "linux>=6.6.0,ios>=18.0.0");
    assert_eq!(pol["min_os_versions"]["ios"], "18.0.0");
    assert_eq!(pol["min_os_versions"]["linux"], "6.6.0");

    // Invalid preset fails with 400 without corrupting live policy.
    *live_posture.write().unwrap() = PosturePolicy::permissive();
    let (st, _, _) = https_request(
        addr,
        &admin,
        "PATCH",
        "/api/v1/admin/posture-policy",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"preset":"bogus-preset"}"#),
    )
    .await;
    assert_eq!(st, 400);

    // 3. GET /api/v1/admin/certs exposes cert_epoch, rot_kind, os_posture, spv_level, and revoked_at.
    let (st, _, certs_body) = https_request(addr, &admin, "GET", "/api/v1/admin/certs", &[], None).await;
    assert_eq!(st, 200, "GET admin/certs failed: {certs_body}");
    let certs: Vec<Value> = serde_json::from_str(&certs_body).unwrap();
    let admin_entry = certs
        .iter()
        .find(|c| c["cert_id"] == admin_rec.cert_id)
        .expect("admin cert in listing");
    assert_eq!(admin_entry["cert_epoch"], 1);
    assert_eq!(admin_entry["rot_kind"], "secure-enclave");
    assert_eq!(admin_entry["os_posture"], "ios:18.3.0");
    assert_eq!(admin_entry["spv_level"], "hardware-attested");
    assert!(admin_entry["revoked_at"].is_null());

    // 4. Embedded UI includes SPV policy panel, presets, CRL badge, and SPV rejections view.
    let html = include_str!("../ui/index.html");
    let js = include_str!("../ui/app.js");
    assert!(html.contains("id=\"spv-policy-card\""));
    assert!(html.contains("data-spv-preset=\"permissive\""));
    assert!(html.contains("data-spv-preset=\"hardware-rot\""));
    assert!(html.contains("data-spv-preset=\"cnsa2-strict\""));
    assert!(html.contains("id=\"certs-crl-badge\""));
    assert!(html.contains("id=\"overview-spv-card\""));
    assert!(js.contains("/api/v1/admin/posture-policy"));
    assert!(js.contains("posture_rejections"));
    assert!(!js.contains("data-fp="));

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn posture_policy_persists_across_reopen_and_enforces_on_live_tls_acceptor() {
    use hopak_pki::PosturePolicy;
    use hopak_web::acme::AcmeChallengeRegistry;
    use hopak_web::api::build_router_with_acme_and_posture;
    use hopak_web::tls::{build_tls_acceptor_live_full, new_extra_crls_handle};

    let dir = tempdir().unwrap();
    let store = Arc::new(WebStore::open_dir(dir.path()).unwrap());
    let (ca, server_cert) = store.ensure_pki(&["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    let now = unix_now();

    let soft_admin = ca
        .issue_client_cert(
            "soft-admin",
            None,
            PermissionSet::FULL,
            "https://127.0.0.1:8443",
            30,
            now,
        )
        .unwrap();
    store.record_client_cert(&soft_admin).unwrap();

    // Load initial policy from SQLite (defaults to permissive) and share one handle across
    // BOTH `build_tls_acceptor_live_full` and `build_router_with_acme_and_posture`.
    let initial_policy = store.load_posture_policy().unwrap();
    assert_eq!(initial_policy, PosturePolicy::permissive());
    let live_posture = Arc::new(std::sync::RwLock::new(initial_policy));
    let live_crl = Arc::new(std::sync::RwLock::new(None));
    let extra_crls = new_extra_crls_handle();
    let acme = AcmeChallengeRegistry::new();

    let (acceptor, _live_cert) = build_tls_acceptor_live_full(
        &ca,
        &server_cert,
        Arc::clone(&live_crl),
        extra_crls,
        acme.clone(),
        Arc::clone(&live_posture),
    )
    .unwrap();
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<FakeBackend>::default_argon2_semaphore(),
        backend: Arc::new(FakeBackend::new("authority-pass-42")),
        default_hub_url: "https://127.0.0.1:8443".to_owned(),
        live_crl,
    });
    let router = build_router_with_acme_and_posture(state, acme, Arc::clone(&live_posture));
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

    let client = tls_client(&ca, Some((&soft_admin.cert_der, &soft_admin.key_pkcs8)));

    // 1. Under permissive policy, the unattested client authenticates and switches live policy
    //    to `hardware-rot`.
    let (st, _, body) = https_request(
        addr,
        &client,
        "PATCH",
        "/api/v1/admin/posture-policy",
        &[(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE)],
        Some(r#"{"preset":"hardware-rot"}"#),
    )
    .await;
    assert_eq!(st, 200, "PATCH posture-policy failed: {body}");

    // 2. Immediately after PATCH, a new TLS 1.3 handshake from the same unattested client MUST
    //    be rejected at the TLS layer by the shared `LivePosturePolicyHandle`!
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls_res = client.connect(server_name, tcp).await;
    match tls_res {
        Err(_tls_err) => {
            // Rejected during TLS 1.3 handshake as expected.
        }
        Ok(mut stream) => {
            // In TLS 1.3, server alert after client Finished may surface on the first read.
            let _write = stream
                .write_all(b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let read_res = stream.read_to_end(&mut buf).await;
            assert!(
                read_res.is_err() || buf.is_empty(),
                "unattested client must be rejected at TLS 1.3 layer after hardware-rot PATCH, got: {:?}",
                String::from_utf8_lossy(&buf)
            );
        }
    }

    // 3. Reopening a fresh `WebStore::open_dir` on the same directory loads the persisted policy!
    let reopened = WebStore::open_dir(dir.path()).unwrap();
    let persisted = reopened.load_posture_policy().unwrap();
    assert_eq!(persisted, PosturePolicy::require_hardware_rot());

    let _sent = tx.send(());
    srv_handle.await.unwrap();
}
