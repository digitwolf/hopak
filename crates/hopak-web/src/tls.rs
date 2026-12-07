//! HTTPS + optional mutual TLS (mTLS) server acceptor built on `rustls`, `tokio-rustls`, and
//! `hyper`.
//!
//! A single HTTPS listener accepts both:
//! - LAN/mesh browsers (no client certificate -> web login session cookie + CSRF), and
//! - iOS / CLI admin clients presenting a Hub-Admin-CA-signed ECDSA P-256 client certificate
//!   (`WebPkiClientVerifier::allow_unauthenticated()`).
//!
//! Each accepted connection extracts the verified leaf client certificate's SHA-256 fingerprint
//! from the TLS session and attaches [`PeerTlsInfo`] as a request extension before dispatching to
//! `axum`.
//!
//! Protocol policy: **TLS 1.3 only** (`rustls::version::TLS13`), zero session resumption tickets
//! (`send_tls13_tickets = 0`, `NoServerSessionStorage`), hot-reloadable RFC 5280 CRL
//! ([`LiveCrlHandle`]), and hot-reloadable server TLS leaf certificate ([`LiveServerCertHandle`]).

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use hopak_pki::HOPAK_ROOT_E1_P521_DER;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, UnixTime};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;
use tracing::{debug, info, warn};

use crate::acme::{ACME_TLS_ALPN_PROTO, AcmeChallengeRegistry};
use crate::error::WebError;
use crate::pki::{
    AdminCa, DEFAULT_CRL_VALIDITY_SECS, ServerCertBundle, cert_fingerprint, server_rustls_credentials,
    unix_now, verify_leaf_cert_webpki,
};
use crate::store::WebStore;

/// Shared live DER-encoded RFC 5280 CRL handle consulted by the mTLS verifier on every handshake.
pub type LiveCrlHandle = Arc<RwLock<Option<Vec<u8>>>>;

/// Shared live server [`CertifiedKey`] handle consulted on every TLS handshake so automatic
/// server certificate renewal takes effect without restarting `hopak-web`.
pub type LiveServerCertHandle = Arc<RwLock<Arc<CertifiedKey>>>;

/// Background polling interval for reloading CLI revocations from `web.db` (60 seconds).
pub const REVOCATION_RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// Periodic RFC 5280 CRL re-signing cadence (24 hours, well ahead of the 7-day `nextUpdate`).
pub const CRL_RESIGN_INTERVAL_SECS: u64 = 24 * 3_600;

/// Maximum simultaneous HTTPS connections accepted by the admin server.
const MAX_CONCURRENT_CONNS: usize = 128;

/// Maximum time allowed for a client to complete the TLS handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time allowed for an idle HTTP/1.1 connection before closing.
const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Verified TLS peer metadata injected into every Axum request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTlsInfo {
    /// Remote socket address of the TCP peer.
    pub remote_addr: SocketAddr,
    /// Uppercase SHA-256 fingerprint of the client's verified X.509 certificate, when mTLS was
    /// presented and accepted by `rustls`.
    pub client_cert_fingerprint: Option<String>,
}

/// Summary of actions taken during one background PKI/CRL maintenance tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MaintenanceOutcome {
    /// Whether `live_crl` was updated from `web.db` or freshly re-signed.
    pub crl_updated: bool,
    /// Whether the CRL was re-signed with a new `cRLNumber` and `nextUpdate`.
    pub crl_resigned: bool,
    /// Whether the server TLS leaf certificate was renewed and hot-swapped.
    pub server_cert_renewed: bool,
}

/// Builds a `tokio_rustls::TlsAcceptor` supporting both browser HTTPS and Hub-CA mTLS client certs.
pub fn build_tls_acceptor(ca: &AdminCa, server: &ServerCertBundle) -> Result<TlsAcceptor, WebError> {
    build_tls_acceptor_with_crl(ca, server, Arc::new(RwLock::new(None)))
}

/// Builds a `tokio_rustls::TlsAcceptor` that enforces a hot-reloadable RFC 5280 X.509 v2 CRL
/// (`live_crl`) during mTLS client certificate handshakes without requiring a server restart.
pub fn build_tls_acceptor_with_crl(
    ca: &AdminCa,
    server: &ServerCertBundle,
    live_crl: LiveCrlHandle,
) -> Result<TlsAcceptor, WebError> {
    let (acceptor, _live_cert) = build_tls_acceptor_live(ca, server, live_crl)?;
    Ok(acceptor)
}

/// Builds a TLS 1.3-only `tokio_rustls::TlsAcceptor` with both a hot-reloadable RFC 5280 CRL
/// (`live_crl`) and a hot-reloadable server certificate handle ([`LiveServerCertHandle`]).
pub fn build_tls_acceptor_live(
    ca: &AdminCa,
    server: &ServerCertBundle,
    live_crl: LiveCrlHandle,
) -> Result<(TlsAcceptor, LiveServerCertHandle), WebError> {
    build_tls_acceptor_live_with_acme(ca, server, live_crl, AcmeChallengeRegistry::new())
}

/// Builds a TLS 1.3-only `tokio_rustls::TlsAcceptor` with hot-reloadable CRL, hot-reloadable Hopak
/// server certificate, and live SNI / `TLS-ALPN-01` ACME certificate resolution.
pub fn build_tls_acceptor_live_with_acme(
    ca: &AdminCa,
    server: &ServerCertBundle,
    live_crl: LiveCrlHandle,
    acme_challenges: AcmeChallengeRegistry,
) -> Result<(TlsAcceptor, LiveServerCertHandle), WebError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der.clone()))
        .map_err(|err| WebError::Tls {
            what: "adding Hub Admin CA to mTLS root store",
            source: Box::new(err),
        })?;
    let _official = roots.add(CertificateDer::from(HOPAK_ROOT_E1_P521_DER));
    let base_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .allow_unauthenticated()
        .build()
        .map_err(|err| WebError::Tls {
            what: "building mTLS client certificate verifier",
            source: Box::new(err),
        })?;
    let client_verifier = Arc::new(CrlAwareClientVerifier {
        inner: base_verifier,
        ca_cert_der: ca.cert_der.clone(),
        live_crl,
    });
    let initial_cert = build_certified_key(&provider, ca, server)?;
    let live_cert: LiveServerCertHandle = Arc::new(RwLock::new(Arc::new(initial_cert)));
    let cert_resolver = Arc::new(LiveServerCertResolver {
        live_cert: Arc::clone(&live_cert),
        acme_challenges,
    });

    // Pin strictly to TLS 1.3 (never negotiate TLS 1.2).
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| WebError::Tls {
            what: "configuring TLS 1.3 protocol version",
            source: Box::new(err),
        })?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(cert_resolver);
    config.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_TLS_ALPN_PROTO.to_vec()];
    // Disable TLS session resumption so every new connection re-validates client certificates
    // against the live RFC 5280 CRL (revocation takes effect at the TLS layer immediately).
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok((TlsAcceptor::from(Arc::new(config)), live_cert))
}

/// Builds a `rustls::sign::CertifiedKey` for `server` chained to `ca`.
pub fn build_certified_key(
    provider: &CryptoProvider,
    ca: &AdminCa,
    server: &ServerCertBundle,
) -> Result<CertifiedKey, WebError> {
    let (chain, key_der) = server_rustls_credentials(&server.cert_der, &ca.cert_der, &server.key_pkcs8);
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|err| WebError::Tls {
            what: "loading server TLS private key",
            source: Box::new(err),
        })?;
    Ok(CertifiedKey::new(chain, signing_key))
}

/// Executes one deterministic PKI & CRL maintenance pass at wall-clock timestamp `now`:
///
/// 1. Reloads the persisted RFC 5280 CRL from `web.db` so CLI-issued revocations take effect
///    within 60 seconds without restarting `hopak-web`.
/// 2. Re-signs the CRL whenever none exists, `now >= next_update`, `now - this_update >= 24h`,
///    or the count of revoked serials in `web.db` differs from `entries_count` (preventing the
///    7-day `CrlExpired` lockout).
/// 3. Renews the server TLS leaf certificate when SANs change, at 90-day soft rotation, or within
///    30 days of expiry, and hot-swaps it into `live_cert`.
pub fn refresh_pki_and_crl_at(
    store: &WebStore,
    ca: &AdminCa,
    desired_sans: &[String],
    live_crl: &LiveCrlHandle,
    live_cert: Option<&LiveServerCertHandle>,
    now: u64,
) -> Result<MaintenanceOutcome, WebError> {
    let mut outcome = MaintenanceOutcome::default();

    let revoked_count = store.revoked_serial_count()?;
    let existing_crl = store.load_crl()?;
    let needs_resign = match &existing_crl {
        None => true,
        Some(crl) => {
            now >= crl.next_update
                || now.saturating_sub(crl.this_update) >= CRL_RESIGN_INTERVAL_SECS
                || crl.entries_count != revoked_count
        }
    };
    let latest_crl = if needs_resign {
        let crl = store.rebuild_crl_at(ca, DEFAULT_CRL_VALIDITY_SECS, now)?;
        outcome.crl_resigned = true;
        crl
    } else {
        match existing_crl {
            Some(crl) => crl,
            None => store.rebuild_crl_at(ca, DEFAULT_CRL_VALIDITY_SECS, now)?,
        }
    };
    {
        let mut guard = live_crl
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = guard.as_deref() != Some(latest_crl.crl_der.as_slice());
        if changed {
            *guard = Some(latest_crl.crl_der);
            outcome.crl_updated = true;
        }
    }

    if let Some(cert_handle) = live_cert {
        let (refreshed_ca, server) = store.ensure_pki_at(desired_sans, now)?;
        let current_leaf_der = {
            let guard = cert_handle
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.cert.first().map(|c| c.as_ref().to_vec())
        };
        if current_leaf_der.as_deref() != Some(server.cert_der.as_slice()) {
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let new_key = build_certified_key(&provider, &refreshed_ca, &server)?;
            let mut guard = cert_handle
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Arc::new(new_key);
            outcome.server_cert_renewed = true;
        }
    }

    Ok(outcome)
}

/// Runs the periodic background PKI & CRL refresh loop every [`REVOCATION_RELOAD_INTERVAL`] (60s)
/// until `shutdown` resolves.
pub async fn run_maintenance_loop(
    store: Arc<WebStore>,
    ca: Arc<AdminCa>,
    desired_sans: Vec<String>,
    live_crl: LiveCrlHandle,
    live_cert: LiveServerCertHandle,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(REVOCATION_RELOAD_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // First tick fires immediately; skip it because startup already ran ensure_pki + ensure_crl.
    ticker.tick().await;

    loop {
        // CANCELLATION SAFETY: `ticker.tick()` and `shutdown.changed()` are cancel-safe.
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let store_bg = Arc::clone(&store);
                let ca_bg = Arc::clone(&ca);
                let sans_bg = desired_sans.clone();
                let crl_bg = Arc::clone(&live_crl);
                let cert_bg = Arc::clone(&live_cert);
                let res = tokio::task::spawn_blocking(move || {
                    refresh_pki_and_crl_at(
                        &store_bg,
                        &ca_bg,
                        &sans_bg,
                        &crl_bg,
                        Some(&cert_bg),
                        unix_now(),
                    )
                })
                .await;
                match res {
                    Ok(Ok(outcome)) => {
                        if outcome.crl_resigned || outcome.crl_updated || outcome.server_cert_renewed {
                            info!(
                                crl_updated = outcome.crl_updated,
                                crl_resigned = outcome.crl_resigned,
                                server_cert_renewed = outcome.server_cert_renewed,
                                "hopak-web background PKI/CRL refresh applied updates"
                            );
                        }
                    }
                    Ok(Err(err)) => {
                        warn!(
                            error = %crate::error::ErrorChain(&err),
                            "hopak-web background PKI/CRL refresh failed"
                        );
                    }
                    Err(err) => {
                        warn!(error = %err, "hopak-web background PKI/CRL refresh task panicked");
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct LiveServerCertResolver {
    live_cert: LiveServerCertHandle,
    acme_challenges: AcmeChallengeRegistry,
}

impl ResolvesServerCert for LiveServerCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let wants_acme_alpn = client_hello
                .alpn()
                .is_some_and(|mut protos| protos.any(|p| p == ACME_TLS_ALPN_PROTO));
            if wants_acme_alpn && let Some(alpn_cert) = self.acme_challenges.get_tls_alpn01(sni) {
                return Some(alpn_cert);
            }
            if let Some(acme_cert) = self.acme_challenges.get_domain_cert(sni) {
                return Some(acme_cert);
            }
        }
        let guard = self
            .live_cert
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(Arc::clone(&guard))
    }
}

#[derive(Debug)]
struct CrlAwareClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    ca_cert_der: Vec<u8>,
    live_crl: LiveCrlHandle,
}

impl ClientCertVerifier for CrlAwareClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        let crl_guard = self
            .live_crl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(crl_der) = crl_guard.as_deref() {
            verify_leaf_cert_webpki(
                end_entity.as_ref(),
                &self.ca_cert_der,
                Some(crl_der),
                webpki::KeyUsage::client_auth(),
                now,
            )
            .map_err(|err| match err {
                webpki::Error::CertRevoked => rustls::Error::InvalidCertificate(CertificateError::Revoked),
                webpki::Error::CertExpired { .. } | webpki::Error::CrlExpired { .. } => {
                    rustls::Error::InvalidCertificate(CertificateError::Expired)
                }
                webpki::Error::CertNotValidYet { .. } => {
                    rustls::Error::InvalidCertificate(CertificateError::NotValidYet)
                }
                _ => rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
            })?;
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Serves `router` over HTTPS/mTLS on `listener` until `shutdown` resolves.
///
/// Tracks all connection tasks in a [`JoinSet`] and drains gracefully when `shutdown` fires.
pub async fn serve_https(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> Result<(), WebError> {
    serve_https_listeners(vec![listener], acceptor, router, shutdown).await
}

/// Serves `router` over HTTPS/mTLS on one or more bound TCP `listeners` (e.g., `127.0.0.1:8443`
/// plus the node's Hopak mesh IP) until `shutdown` resolves.
pub async fn serve_https_listeners(
    listeners: Vec<TcpListener>,
    acceptor: TlsAcceptor,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> Result<(), WebError> {
    if listeners.is_empty() {
        return Err(WebError::InvalidInput {
            message: "at least one TCP listener is required".to_owned(),
        });
    }
    let mut bound_addrs = Vec::with_capacity(listeners.len());
    for listener in &listeners {
        let local_addr = listener.local_addr().map_err(|err| WebError::Tls {
            what: "reading local listener address",
            source: Box::new(err),
        })?;
        info!(%local_addr, "hopak-web HTTPS/mTLS admin server listening");
        bound_addrs.push(local_addr);
    }

    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut accept_tasks = JoinSet::new();
    for listener in listeners {
        let acceptor = acceptor.clone();
        let router = router.clone();
        let permits = Arc::clone(&permits);
        let rx = stop_rx.clone();
        accept_tasks.spawn(async move {
            accept_loop(listener, acceptor, router, permits, rx).await;
        });
    }

    shutdown.await;
    info!(addrs = ?bound_addrs, "hopak-web shutting down");
    let _sent = stop_tx.send(true);
    let drain = async { while accept_tasks.join_next().await.is_some() {} };
    let _timeout = tokio::time::timeout(Duration::from_secs(4), drain).await;
    accept_tasks.abort_all();
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    permits: Arc<Semaphore>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut tasks = JoinSet::new();
    loop {
        // CANCELLATION SAFETY: `stop_rx.changed()`, `JoinSet::join_next`, and
        // `TcpListener::accept` are all cancel-safe in Tokio.
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = done {
                    debug!(error = %err, "connection task ended abnormally");
                }
            }
            accepted = listener.accept() => {
                let (tcp, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "accepting TCP connection failed");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    warn!(%remote_addr, "connection limit reached; dropping incoming connection");
                    drop(tcp);
                    continue;
                };
                let _ignore = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let router = router.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    handle_connection(tcp, remote_addr, acceptor, router).await;
                });
            }
        }
    }
    let drain = async { while tasks.join_next().await.is_some() {} };
    let _timeout = tokio::time::timeout(Duration::from_secs(3), drain).await;
    tasks.abort_all();
}

async fn handle_connection(
    tcp: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    acceptor: TlsAcceptor,
    router: Router,
) {
    let Ok(handshake) = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else {
        debug!(%remote_addr, "TLS handshake timed out");
        return;
    };
    let tls_stream = match handshake {
        Ok(stream) => stream,
        Err(err) => {
            debug!(%remote_addr, error = %err, "TLS handshake rejected");
            return;
        }
    };
    // RFC 8737 §4: TLS-ALPN-01 validation connections complete the TLS handshake and close
    // immediately without exchanging HTTP application data.
    if tls_stream.get_ref().1.alpn_protocol() == Some(ACME_TLS_ALPN_PROTO) {
        return;
    }
    let client_cert_fingerprint = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert_fingerprint(cert.as_ref()));

    let peer_info = PeerTlsInfo {
        remote_addr,
        client_cert_fingerprint,
    };

    let io = TokioIo::new(tls_stream);
    let svc = service_fn(move |mut req: hyper::Request<Incoming>| {
        let router = router.clone();
        let peer_info = peer_info.clone();
        async move {
            req.extensions_mut().insert(peer_info);
            let axum_req = req.map(axum::body::Body::new);
            router.oneshot(axum_req).await
        }
    });

    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .keep_alive(true)
        .serve_connection(io, svc);
    let _result = tokio::time::timeout(CONN_IDLE_TIMEOUT, conn).await;
}
