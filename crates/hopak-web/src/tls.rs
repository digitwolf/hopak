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

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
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

use crate::error::WebError;
use crate::pki::{
    AdminCa, ServerCertBundle, cert_fingerprint, server_rustls_credentials, verify_leaf_cert_webpki,
};

/// Shared live DER-encoded RFC 5280 CRL handle consulted by the mTLS verifier on every handshake.
pub type LiveCrlHandle = Arc<RwLock<Option<Vec<u8>>>>;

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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der.clone()))
        .map_err(|err| WebError::Tls {
            what: "adding Hub Admin CA to mTLS root store",
            source: Box::new(err),
        })?;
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
    let (chain, key) = server_rustls_credentials(&server.cert_der, &ca.cert_der, &server.key_pkcs8);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| WebError::Tls {
            what: "configuring TLS protocol versions",
            source: Box::new(err),
        })?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(chain, key)
        .map_err(|err| WebError::Tls {
            what: "configuring server certificate chain",
            source: Box::new(err),
        })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Disable TLS session resumption so every new connection re-validates client certificates
    // against the live RFC 5280 CRL (revocation takes effect at the TLS layer immediately).
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(TlsAcceptor::from(Arc::new(config)))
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
    let local_addr = listener.local_addr().map_err(|err| WebError::Tls {
        what: "reading local listener address",
        source: Box::new(err),
    })?;
    info!(%local_addr, "hopak-web HTTPS/mTLS admin server listening");

    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        // CANCELLATION SAFETY: `shutdown` is pinned across iterations; `JoinSet::join_next` and
        // `TcpListener::accept` are both documented cancel-safe in Tokio and drop no accepted
        // socket or completed task when another branch wins.
        tokio::select! {
            () = &mut shutdown => {
                info!(%local_addr, "hopak-web shutting down");
                break;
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

    // Give active in-flight HTTP requests a brief window to finish cleanly.
    let drain = async { while tasks.join_next().await.is_some() {} };
    let _timeout = tokio::time::timeout(Duration::from_secs(3), drain).await;
    tasks.abort_all();
    Ok(())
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
