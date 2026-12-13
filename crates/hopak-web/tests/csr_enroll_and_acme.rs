//! Integration tests for `hopak-web` `ECDSA P-521 + SHA-512` PKI, private-key-free `hpkadm2.`
//! PKCS#10 CSR enrollment, RFC 8737 `TLS-ALPN-01`, `HTTP-01`, and SNI dual-certificate routing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests assert end-to-end invariants by panicking"
)]
#![expect(
    clippy::unused_async_trait_impl,
    reason = "StubBackend implements async AdminBackend trait methods synchronously in tests"
)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use hopak_pki::{
    CaSigner, DEFAULT_ROOT_CA_LIFETIME_SECS, LeafUsage, PkiKeyPair, PkiSigAlg, SubjectAltName, build_csr,
};
use hopak_trust::Passphrase;
use hopak_web::acme::{
    ACME_TLS_ALPN_PROTO, AcmeAccountKey, AcmeCertBundle, AcmeChallengeRegistry,
    build_tls_alpn_01_certified_key,
};
use hopak_web::api::{AppState, REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE, build_router_with_acme};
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
use hopak_web::pki::{ADMIN_ENROLL_PREFIX, AdminCurve, parse_enroll_token, unix_now};
use hopak_web::session::{LoginRateLimiter, SessionManager, VaultUnlockRateLimiter};
use hopak_web::store::WebStore;
use hopak_web::tls::{build_tls_acceptor_live_with_acme, serve_https};
use hyper::client::conn::http1;
use hyper::header::{CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

struct StubBackend;

impl AdminBackend for StubBackend {
    async fn status(&self) -> Result<Value, BackendError> {
        Ok(json!({ "node": { "name": "hub" } }))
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
        _scope: &VaultScope,
        _pass: Passphrase,
    ) -> Result<AuthorityStatus, BackendError> {
        Err(BackendError::InvalidPassphrase)
    }
    async fn authority_lock(&self, _scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn defense_status(&self) -> Result<Value, BackendError> {
        Ok(json!({}))
    }
    async fn defense_bans(&self, _limit: u32) -> Result<Value, BackendError> {
        Ok(json!({}))
    }
    async fn defense_ban(&self, _req: DefenseBanRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn defense_unban(&self, _target: String) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn device_add(
        &self,
        _scope: &VaultScope,
        _req: DeviceAddRequest,
    ) -> Result<DeviceAddResult, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn device_renew(
        &self,
        _scope: &VaultScope,
        _req: DeviceRenewRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn device_exit(
        &self,
        _scope: &VaultScope,
        _req: DeviceExitRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn device_rm(
        &self,
        _scope: &VaultScope,
        _name: String,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn invite_create(
        &self,
        _scope: &VaultScope,
        _req: InviteCreateRequest,
    ) -> Result<InviteCreateResult, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn invite_pending(&self) -> Result<Vec<PendingRedemption>, BackendError> {
        Ok(vec![])
    }
    async fn invite_confirm(
        &self,
        _scope: &VaultScope,
        _req: InviteConfirmRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn node_set(
        &self,
        _scope: &VaultScope,
        _req: NodeSetRequest,
    ) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn revoke(
        &self,
        _scope: &VaultScope,
        _names: Vec<String>,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn policy_get(&self) -> Result<PolicyDocument, BackendError> {
        Ok(PolicyDocument {
            roster_serial: 1,
            toml: "version = 1\n".to_owned(),
        })
    }
    async fn policy_check(&self, _src: String) -> Result<PolicyCheckResult, BackendError> {
        Ok(PolicyCheckResult {
            ok: true,
            tests_run: 0,
            tests_passed: 0,
            lines: vec![],
        })
    }
    async fn policy_plan(&self, _src: String) -> Result<PolicyPlanResult, BackendError> {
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
        Err(BackendError::AuthorityLocked)
    }
    async fn update_status(&self) -> Result<UpdateStatus, BackendError> {
        Ok(UpdateStatus {
            current_version: "0.4.0".to_owned(),
            repository: "digitwolf/hopak".to_owned(),
            pqc_suite: "TLS 1.3 (X25519MLKEM768) + ML-DSA-87 + SHA-384".to_owned(),
            trusted_key_count: 1,
            install_method: "deb".to_owned(),
            timer_enabled: Some(false),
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
        Err(BackendError::AuthorityLocked)
    }
    async fn update_rollback(&self) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn hub_config(&self) -> Result<HubConfigSnapshot, BackendError> {
        Ok(HubConfigSnapshot::default())
    }
    async fn hub_init(
        &self,
        _scope: &VaultScope,
        _req: HubInitRequest,
    ) -> Result<HubInitResult, BackendError> {
        Err(BackendError::AuthorityLocked)
    }
    async fn hub_join(&self, _req: HubJoinRequest) -> Result<HubJoinResult, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_tunnel_set(&self, _req: HubTunnelUpdateRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_rekey(&self, _req: HubRekeyRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_netcheck(&self, _req: HubNetcheckRequest) -> Result<Value, BackendError> {
        Ok(json!({}))
    }
    async fn hub_edge_setup(&self, _req: HubEdgeSetupRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_ext_add(&self, _req: EdgeExtAddRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_ext_rm(&self, _name: String) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_exit_select(&self, _req: EdgeExitSelectRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_fail_mode(&self, _req: EdgeFailModeSetRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_dns(&self, _req: EdgeDnsActionRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_bypass(&self, _req: EdgeBypassActionRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
    async fn hub_edge_feeds(&self, _req: EdgeFeedsActionRequest) -> Result<ActionOutcome, BackendError> {
        Err(BackendError::Unavailable {
            message: "stub".to_owned(),
        })
    }
}

async fn https_json(
    addr: SocketAddr,
    sni: &str,
    root_der: &[u8],
    mtls: Option<(Vec<u8>, Vec<u8>)>,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(root_der.to_vec()))
        .expect("add root");
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots);
    let cfg = match mtls {
        Some((cert_der, key_pkcs8)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)),
            )
            .expect("client mtls"),
        None => builder.with_no_client_auth(),
    };
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let sn = ServerName::try_from(sni.to_owned()).expect("sni");
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(sn, tcp)
        .await
        .expect("tls connect");
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await.expect("http1");
    let task = tokio::spawn(async move {
        let _done = conn.await;
    });
    let payload = body
        .map(|v| serde_json::to_vec(&v).expect("json"))
        .unwrap_or_default();
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, sni)
        .header(REQUEST_HEADER_NAME, REQUEST_HEADER_VALUE);
    if !payload.is_empty() {
        req = req.header(CONTENT_TYPE, "application/json");
    }
    let resp = sender
        .send_request(req.body(Body::from(payload)).expect("req"))
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = axum::body::to_bytes(Body::new(resp.into_body()), 64 * 1024)
        .await
        .expect("body")
        .to_vec();
    task.abort();
    (status, bytes)
}

#[tokio::test]
async fn p521_csr_enrollment_token_issues_mtls_cert_without_private_keys_and_blocks_replay() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(WebStore::open_dir(dir.path()).expect("open store"));
    let (ca, server_cert) = store
        .ensure_pki(&["localhost".to_owned()])
        .expect("ensure P-521 PKI");
    assert_eq!(ca.curve, AdminCurve::P521);
    let ca = Arc::new(ca);
    let crl = store.ensure_crl(&ca).expect("crl");
    let live_crl = Arc::new(RwLock::new(Some(crl.crl_der)));
    let acme = AcmeChallengeRegistry::new();
    let (acceptor, _live_cert) =
        build_tls_acceptor_live_with_acme(&ca, &server_cert, Arc::clone(&live_crl), acme.clone())
            .expect("acceptor");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hub_url = format!("https://localhost:{}", addr.port());
    let invite = store
        .create_cert_invite(
            &ca,
            "owner-iphone",
            Some("iphone-spoke"),
            PermissionSet::OPERATOR,
            90,
            900,
            &hub_url,
            unix_now(),
        )
        .expect("create invite");
    assert!(invite.enroll_token.starts_with(ADMIN_ENROLL_PREFIX));
    assert!(
        invite.enroll_token.len() < 1500,
        "hpkadm2 enrollment QR payload with embedded CA DER should stay < 1500 chars, got {}",
        invite.enroll_token.len()
    );
    let parsed_tok = parse_enroll_token(&invite.enroll_token).expect("parse hpkadm2");
    assert_eq!(parsed_tok.v, 2);
    assert_eq!(parsed_tok.name, "owner-iphone");
    assert_eq!(parsed_tok.ca_fingerprint, ca.fingerprint());
    assert_eq!(
        parsed_tok.ca_cert_der,
        base64::engine::general_purpose::STANDARD.encode(&ca.cert_der)
    );

    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<StubBackend>::default_argon2_semaphore(),
        backend: Arc::new(StubBackend),
        default_hub_url: hub_url,
        live_crl,
    });
    let router = build_router_with_acme(state, acme);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        serve_https(listener, acceptor, router, async {
            let _closed = stop_rx.await;
        })
        .await
        .expect("serve");
    });

    // Client generates its own non-shared ECDSA P-521 keypair locally and submits only a CSR.
    let client_key = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("client P-521 key");
    let csr = build_csr(&client_key, "owner-iphone", &[]).expect("build CSR");

    // 1. Tampered CSR fails Proof-of-Possession without consuming the one-time token!
    let mut bad_csr_der = csr.csr_der.clone();
    let last = bad_csr_der.len() - 4;
    bad_csr_der[last] ^= 0x01;
    let bad_pem = hopak_pki::encode_pem("CERTIFICATE REQUEST", &bad_csr_der);
    let (bad_status, _) = https_json(
        addr,
        "localhost",
        &ca.cert_der,
        None,
        Method::POST,
        "/api/v1/admin/certs/enroll",
        Some(json!({
            "enroll_token": invite.enroll_token.as_str(),
            "csr_pem": bad_pem,
        })),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    // 2. Valid CSR succeeds and returns signed P-521 client cert (with zero private keys!).
    let (ok_status, ok_bytes) = https_json(
        addr,
        "localhost",
        &ca.cert_der,
        None,
        Method::POST,
        "/api/v1/admin/certs/enroll",
        Some(json!({
            "enroll_token": invite.enroll_token.as_str(),
            "csr_pem": csr.csr_pem,
        })),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    let enrolled: Value = serde_json::from_slice(&ok_bytes).expect("enroll json");
    assert!(enrolled.get("key_pem").is_none());
    let cert_der = B64_STD
        .decode(enrolled["cert_der_b64"].as_str().expect("cert_der_b64"))
        .expect("decode cert");
    let client_pkcs8 = client_key.to_pkcs8_der().expect("pkcs8");

    // 3. Replaying the same one-time enrollment token MUST fail with 401 Unauthorized!
    let (replay_status, _) = https_json(
        addr,
        "localhost",
        &ca.cert_der,
        None,
        Method::POST,
        "/api/v1/admin/certs/enroll",
        Some(json!({
            "enroll_token": invite.enroll_token.as_str(),
            "csr_pem": csr.csr_pem,
        })),
    )
    .await;
    assert_eq!(replay_status, StatusCode::UNAUTHORIZED);

    // 4. Enrolled P-521 client certificate authenticates over real TLS 1.3 mTLS!
    let (me_status, me_bytes) = https_json(
        addr,
        "localhost",
        &ca.cert_der,
        Some((cert_der, client_pkcs8.secret_pkcs8_der().to_vec())),
        Method::GET,
        "/api/v1/auth/me",
        None,
    )
    .await;
    assert_eq!(me_status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&me_bytes).expect("me json");
    assert_eq!(me["auth_kind"], "mtls-cert");
    assert_eq!(me["name"], "owner-iphone");

    let _sent = stop_tx.send(());
    let _joined = srv_handle.await;
}

#[derive(Debug)]
struct CaptureCertVerifier(Arc<RwLock<Vec<Vec<u8>>>>);

impl ServerCertVerifier for CaptureCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP521_SHA512]
    }
}

#[tokio::test]
async fn acme_es512_jws_tls_alpn_01_http_01_and_sni_dual_cert_routing() {
    let now = unix_now();
    let acct = AcmeAccountKey::generate().expect("ES512 account key");
    let jws_raw = acct
        .sign_flattened_jws(
            "https://acme.example.net/new-acct",
            "nonce-1234",
            None,
            Some(&json!({ "termsOfServiceAgreed": true })),
        )
        .expect("sign ES512 JWS");
    let jws_val: Value = serde_json::from_slice(&jws_raw).expect("jws json");
    let sig_bytes = B64_URL
        .decode(jws_val["signature"].as_str().expect("sig"))
        .expect("b64 sig");
    assert_eq!(sig_bytes.len(), 132, "ES512 JWS signature must be 132 bytes");

    let dir = tempdir().expect("tempdir");
    let store = Arc::new(WebStore::open_dir(dir.path()).expect("store"));
    let (ca, server_cert) = store.ensure_pki(&["localhost".to_owned()]).expect("pki");
    let ca = Arc::new(ca);
    let acme = AcmeChallengeRegistry::new();

    // Mint a simulated WebPKI ACME certificate chain for `hub.example.net`.
    let webpki_root = CaSigner::new_root(
        PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("webpki root key"),
        "Simulated WebPKI Root",
        now - 3600,
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .expect("webpki root");
    let acme_srv_key = PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("acme srv key");
    let acme_leaf = webpki_root
        .issue_leaf_for_spki(
            acme_srv_key.spki_der(),
            "hub.example.net",
            &[SubjectAltName::Dns("hub.example.net".to_owned())],
            LeafUsage::ServerAuth,
            now - 60,
            90 * 86_400,
        )
        .expect("acme leaf");
    let bundle = AcmeCertBundle {
        chain_der: vec![acme_leaf.clone(), webpki_root.cert_der().to_vec()],
        key_pkcs8: Zeroizing::new(
            acme_srv_key
                .to_pkcs8_der()
                .expect("pkcs8")
                .secret_pkcs8_der()
                .to_vec(),
        ),
        domains: vec!["hub.example.net".to_owned()],
        issued_at: now,
        not_after: now + 90 * 86_400,
    };
    store.save_acme_cert(&bundle).expect("save acme");
    let reloaded = store.load_acme_cert().expect("load acme").expect("present");
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    acme.install_acme_bundle(&reloaded, &provider)
        .expect("install acme");

    // Register both HTTP-01 and TLS-ALPN-01 challenges.
    let key_auth = acct.key_authorization("tok-xyz");
    acme.set_http01("tok-xyz".to_owned(), key_auth.clone());
    let alpn_ck =
        build_tls_alpn_01_certified_key("alpn.example.net", &key_auth, now, &provider).expect("alpn ck");
    acme.set_tls_alpn01("alpn.example.net", alpn_ck);

    let live_crl = Arc::new(RwLock::new(None));
    let (acceptor, _) =
        build_tls_acceptor_live_with_acme(&ca, &server_cert, Arc::clone(&live_crl), acme.clone())
            .expect("acceptor");
    let state = Arc::new(AppState {
        store,
        ca: Arc::clone(&ca),
        sessions: Arc::new(SessionManager::default()),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        vault_rate_limiter: Arc::new(VaultUnlockRateLimiter::new()),
        argon2_permits: AppState::<StubBackend>::default_argon2_semaphore(),
        backend: Arc::new(StubBackend),
        default_hub_url: "https://hub.example.net".to_owned(),
        live_crl,
    });
    let router = build_router_with_acme(state, acme);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        serve_https(listener, acceptor, router, async {
            let _closed = stop_rx.await;
        })
        .await
        .expect("serve");
    });

    // 1. SNI `hub.example.net` receives the WebPKI ACME certificate AND serves HTTP-01!
    let (h_status, h_body) = https_json(
        addr,
        "hub.example.net",
        webpki_root.cert_der(),
        None,
        Method::GET,
        "/.well-known/acme-challenge/tok-xyz",
        None,
    )
    .await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(h_body, key_auth.as_bytes());

    // 2. SNI `localhost` on the SAME listener still receives the Hopak Hub Admin CA certificate!
    let (l_status, _) = https_json(
        addr,
        "localhost",
        &ca.cert_der,
        None,
        Method::GET,
        "/api/v1/health",
        None,
    )
    .await;
    assert_eq!(l_status, StatusCode::OK);

    // 3. ALPN `acme-tls/1` for `alpn.example.net` returns the self-signed validation cert
    //    containing SHA-256(keyAuthorization)!
    let captured = Arc::new(RwLock::new(Vec::new()));
    let mut alpn_cli = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureCertVerifier(Arc::clone(&captured))))
        .with_no_client_auth();
    alpn_cli.alpn_protocols = vec![ACME_TLS_ALPN_PROTO.to_vec()];
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let tls = TlsConnector::from(Arc::new(alpn_cli))
        .connect(ServerName::try_from("alpn.example.net").expect("sn"), tcp)
        .await
        .expect("acme-tls/1 handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN_PROTO));
    let expected_digest = Sha256::digest(key_auth.as_bytes());
    {
        let seen_certs = captured.read().expect("r");
        assert_eq!(seen_certs.len(), 1);
        assert!(
            seen_certs[0]
                .windows(expected_digest.len())
                .any(|w| w == expected_digest.as_slice()),
            "TLS-ALPN-01 cert must embed SHA-256(keyAuthorization)"
        );
    }

    let _sent = stop_tx.send(());
    let _joined = srv_handle.await;
    tokio::time::sleep(Duration::from_millis(20)).await;
}
