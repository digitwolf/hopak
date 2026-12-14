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
use hopak_pki::{
    CERT_MAX_LIFETIME_SECS, CertValidityError, ChainVerifyError, HOPAK_ROOT_E1_P521_DER, LeafClaims,
    LeafUsage, PkiError, PosturePolicy, TrustStore, extract_leaf_claims, verify_cert_validity_window,
};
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
///
/// Holds the Hub Admin CA's own CRL (signed by `AdminCa`). CRLs signed by other CAs on a 3-tier
/// `E1 -> IssuingCa -> Leaf` path live in the plural [`LiveExtraCrlsHandle`].
pub type LiveCrlHandle = Arc<RwLock<Option<Vec<u8>>>>;

/// Shared live set of additional DER-encoded RFC 5280 CRLs (for example an `E1` Root CRL plus an
/// Issuing CA CRL) handed to `TrustStore::verify_chain` together with the [`LiveCrlHandle`] CRL.
///
/// `TrustStore::verify_chain` accepts a CRL set only when at least one CRL is authoritative for an
/// issuer on the verified path, so a 3-tier chain needs every tier's CRL available at once.
pub type LiveExtraCrlsHandle = Arc<RwLock<Vec<Vec<u8>>>>;

/// Maximum number of additional CRLs retained in a [`LiveExtraCrlsHandle`].
///
/// A 3-tier chain needs at most one CRL per tier (Root + Issuing CA); eight leaves room for a
/// backup Root (`G1`/`G2`/`E1`) rotation window while keeping every handshake's CRL parse bounded.
pub const MAX_EXTRA_CRLS: usize = 8;

/// Maximum DER size of one additional CRL (1 MiB, far above a CRL for a few thousand serials).
const MAX_EXTRA_CRL_BYTES: usize = 1 << 20;

/// Creates an empty [`LiveExtraCrlsHandle`].
pub fn new_extra_crls_handle() -> LiveExtraCrlsHandle {
    Arc::new(RwLock::new(Vec::new()))
}

/// Atomically replaces every additional CRL in `handle` with `crls` after validating that each one
/// is a well-formed, size-bounded DER `CertificateList`.
///
/// # Errors
///
/// Returns [`WebError::InvalidInput`] (leaving `handle` untouched) when more than
/// [`MAX_EXTRA_CRLS`] CRLs are supplied or any CRL is oversized or malformed.
pub fn replace_extra_crls(handle: &LiveExtraCrlsHandle, crls: Vec<Vec<u8>>) -> Result<(), WebError> {
    if crls.len() > MAX_EXTRA_CRLS {
        return Err(WebError::InvalidInput {
            message: format!("at most {MAX_EXTRA_CRLS} additional CRLs are supported"),
        });
    }
    for der in &crls {
        if der.len() > MAX_EXTRA_CRL_BYTES {
            return Err(WebError::InvalidInput {
                message: "additional CRL exceeds the 1 MiB size limit".to_owned(),
            });
        }
        webpki::BorrowedCertRevocationList::from_der(der).map_err(|_err| WebError::InvalidInput {
            message: "additional CRL is not a well-formed DER CertificateList".to_owned(),
        })?;
    }
    let mut guard = handle.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = crls;
    Ok(())
}

/// Combines the Hub Admin CA CRL and the additional CRLs into the set passed to
/// `TrustStore::verify_chain` (primary first, additional CRLs in insertion order).
fn chain_crls(primary: Option<&[u8]>, extra: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(extra.len().saturating_add(1));
    if let Some(der) = primary {
        out.push(der.to_vec());
    }
    out.extend(extra.iter().cloned());
    out
}

/// Shared live Security Posture Verification (SPV) policy handle enforced on incoming mTLS admin
/// client certificates on every TLS 1.3 handshake.
pub type LivePosturePolicyHandle = Arc<RwLock<PosturePolicy>>;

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
    /// Extracted structured `AuthN`/`AuthZ`/SPV claims from the verified client certificate, when
    /// mTLS was presented.
    pub client_claims: Option<LeafClaims>,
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
    build_tls_acceptor_live_with_acme_and_posture(
        ca,
        server,
        live_crl,
        acme_challenges,
        Arc::new(RwLock::new(PosturePolicy::permissive())),
    )
}

/// Builds a TLS 1.3-only `tokio_rustls::TlsAcceptor` with hot-reloadable CRL, hot-reloadable Hopak
/// server certificate, live ACME resolution, and live Security Posture Verification (SPV) policy
/// enforcement on incoming mTLS client certificates.
pub fn build_tls_acceptor_live_with_acme_and_posture(
    ca: &AdminCa,
    server: &ServerCertBundle,
    live_crl: LiveCrlHandle,
    acme_challenges: AcmeChallengeRegistry,
    posture_policy: LivePosturePolicyHandle,
) -> Result<(TlsAcceptor, LiveServerCertHandle), WebError> {
    build_tls_acceptor_live_full(
        ca,
        server,
        live_crl,
        new_extra_crls_handle(),
        acme_challenges,
        posture_policy,
    )
}

/// Builds a TLS 1.3-only `tokio_rustls::TlsAcceptor` with every live handle: the Hub Admin CA CRL
/// (`live_crl`), plural additional CRLs for 3-tier `E1` chains (`extra_crls`), the server
/// certificate, ACME resolution, and the SPV policy (`posture_policy`).
pub fn build_tls_acceptor_live_full(
    ca: &AdminCa,
    server: &ServerCertBundle,
    live_crl: LiveCrlHandle,
    extra_crls: LiveExtraCrlsHandle,
    acme_challenges: AcmeChallengeRegistry,
    posture_policy: LivePosturePolicyHandle,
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
    let trust_store = TrustStore::official()
        .map_err(|err| WebError::Tls {
            what: "loading official Hopak trust store for 3-tier mTLS chains",
            source: Box::new(err),
        })?
        .with_p256_leaf_compat(true);
    let client_verifier = Arc::new(CrlAwareClientVerifier {
        inner: base_verifier,
        ca_cert_der: ca.cert_der.clone(),
        trust_store,
        live_crl,
        extra_crls,
        posture_policy,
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
    trust_store: TrustStore,
    live_crl: LiveCrlHandle,
    extra_crls: LiveExtraCrlsHandle,
    posture_policy: LivePosturePolicyHandle,
}

impl CrlAwareClientVerifier {
    /// Verifies a 3-tier `Root -> IssuingCa -> Leaf` client chain against `self.trust_store` using
    /// the Hub Admin CA CRL plus every additional live CRL (for example `E1` Root + Issuing CA).
    fn verify_three_tier(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        let crls = {
            let primary = self
                .live_crl
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let extra = self
                .extra_crls
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            chain_crls(primary.as_deref(), &extra)
        };
        self.trust_store
            .verify_chain(end_entity, intermediates, &crls, LeafUsage::ClientAuth, None, now)
            .map_err(|err| map_pki_error_to_rustls(&err))
    }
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
        // Enforce mandatory <= 360-day leaf lifetime and validity window on every mTLS client
        // certificate (P0-5 / Invariant 3).
        verify_cert_validity_window(end_entity.as_ref(), now.as_secs(), CERT_MAX_LIFETIME_SECS).map_err(
            |reason| match reason {
                CertValidityError::Expired => rustls::Error::InvalidCertificate(CertificateError::Expired),
                CertValidityError::NotValidYet => {
                    rustls::Error::InvalidCertificate(CertificateError::NotValidYet)
                }
                CertValidityError::ExceedsMaxLifetime | CertValidityError::Malformed => {
                    rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
                }
            },
        )?;

        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;

        {
            // OpenSSL 3.5+ attaches the self-signed Hub Admin CA as a sole intermediate when
            // `--cacert` matches the leaf issuer, and iOS `URLCredential(identity:certificates:)`
            // may duplicate `end_entity` in `intermediates`. Treat chains whose intermediates
            // contain only `self.ca_cert_der` and/or `end_entity` as a local 2-tier Hub Admin CA
            // chain; any other intermediate chain routes fail-closed through `verify_three_tier`.
            let is_local_admin_ca_chain = intermediates.iter().all(|cert| {
                cert.as_ref() == self.ca_cert_der.as_slice() || cert.as_ref() == end_entity.as_ref()
            });
            if is_local_admin_ca_chain {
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
                        webpki::Error::CertRevoked => {
                            rustls::Error::InvalidCertificate(CertificateError::Revoked)
                        }
                        webpki::Error::CertExpired { .. } | webpki::Error::CrlExpired { .. } => {
                            rustls::Error::InvalidCertificate(CertificateError::Expired)
                        }
                        webpki::Error::CertNotValidYet { .. } => {
                            rustls::Error::InvalidCertificate(CertificateError::NotValidYet)
                        }
                        _ => rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
                    })?;
                }
            } else {
                // 3-tier `E1 -> IssuingCa -> Leaf` chain: verify via the official Hopak TrustStore
                // (with P-256 leaf compatibility) and every live CRL (Admin CA CRL plus additional
                // Root / Issuing CA CRLs) instead of forcing 2-tier verification against
                // `self.ca_cert_der` alone.
                self.verify_three_tier(end_entity, intermediates, now)?;
            }
        }

        // Unconditionally parse and validate Hopak URI SAN claims during the TLS 1.3 handshake so
        // malformed claims fail closed immediately instead of being silently dropped (P1-2).
        let claims = extract_leaf_claims(end_entity.as_ref())
            .map_err(|_err| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;

        // Enforce hub's Security Posture Verification (SPV) & Cert-AuthZ preferences on mTLS admin clients.
        let policy = self
            .posture_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if policy.has_constraints()
            && let Err(violation) = policy.evaluate(claims.posture.as_ref(), &claims.roles, &claims.tags)
        {
            warn!(
                violation = %violation,
                "rejected admin mTLS client certificate failing local SPV policy"
            );
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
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

fn map_pki_error_to_rustls(err: &PkiError) -> rustls::Error {
    match err {
        PkiError::Validity {
            reason: CertValidityError::Expired,
        }
        | PkiError::Chain {
            kind: ChainVerifyError::CertExpired | ChainVerifyError::CrlExpired,
        } => rustls::Error::InvalidCertificate(CertificateError::Expired),
        PkiError::Validity {
            reason: CertValidityError::NotValidYet,
        }
        | PkiError::Chain {
            kind: ChainVerifyError::CertNotValidYet,
        } => rustls::Error::InvalidCertificate(CertificateError::NotValidYet),
        PkiError::Chain {
            kind: ChainVerifyError::Revoked,
        } => rustls::Error::InvalidCertificate(CertificateError::Revoked),
        PkiError::Chain {
            kind:
                ChainVerifyError::UnknownIssuer
                | ChainVerifyError::UnembeddedRoot
                | ChainVerifyError::InvalidOrMissingCrl,
        } => rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
        PkiError::Chain {
            kind: ChainVerifyError::NotValidForName | ChainVerifyError::NameConstraintViolation,
        } => rustls::Error::InvalidCertificate(CertificateError::NotValidForName),
        PkiError::Chain {
            kind: ChainVerifyError::PostureRejected,
        }
        | PkiError::Posture { .. } => {
            rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        }
        _ => rustls::Error::InvalidCertificate(CertificateError::BadEncoding),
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
    let leaf_cert = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first());
    let client_cert_fingerprint = leaf_cert.map(|cert| cert_fingerprint(cert.as_ref()));
    let client_claims = match leaf_cert {
        Some(cert) => match extract_leaf_claims(cert.as_ref()) {
            Ok(claims) => Some(claims),
            Err(err) => {
                warn!(
                    %remote_addr,
                    error = %crate::error::ErrorChain(&err),
                    "closing mTLS connection: failed to parse verified client certificate claims"
                );
                return;
            }
        },
        None => None,
    };

    let peer_info = PeerTlsInfo {
        remote_addr,
        client_cert_fingerprint,
        client_claims,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perms::PermissionSet;
    use crate::pki::MAX_CLIENT_CERT_DAYS;

    fn make_verifier(ca: &AdminCa, live_crl: LiveCrlHandle) -> CrlAwareClientVerifier {
        let store = TrustStore::official()
            .expect("official trust store")
            .with_p256_leaf_compat(true);
        make_verifier_with(ca, live_crl, new_extra_crls_handle(), store)
    }

    fn make_verifier_with(
        ca: &AdminCa,
        live_crl: LiveCrlHandle,
        extra_crls: LiveExtraCrlsHandle,
        trust_store: TrustStore,
    ) -> CrlAwareClientVerifier {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.cert_der.clone()))
            .expect("add Hub Admin CA");
        let _official = roots.add(CertificateDer::from(HOPAK_ROOT_E1_P521_DER));
        let base = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .expect("build base verifier");
        CrlAwareClientVerifier {
            inner: base,
            ca_cert_der: ca.cert_der.clone(),
            trust_store,
            live_crl,
            extra_crls,
            posture_policy: Arc::new(RwLock::new(PosturePolicy::permissive())),
        }
    }

    #[test]
    fn rejects_client_cert_exceeding_360_day_lifetime_cap_and_accepts_360d() {
        let now = unix_now();
        let ca = AdminCa::generate(now).expect("generate AdminCa");
        let verifier = make_verifier(&ca, Arc::new(RwLock::new(None)));
        let now_ts = UnixTime::since_unix_epoch(Duration::from_secs(now));

        // A valid 360-day cert issued by AdminCa MUST pass (including the 5-min clock-skew clamp).
        let ok_cert = ca
            .issue_client_cert(
                "max-360d",
                None,
                PermissionSet::VIEWER,
                "https://127.0.0.1:8443",
                MAX_CLIENT_CERT_DAYS,
                now,
            )
            .expect("issue 360d client cert");
        let ok_der = CertificateDer::from(ok_cert.cert_der);
        verifier
            .verify_client_cert(&ok_der, &[], now_ts)
            .expect("360d client cert must pass");

        // A 361-day client cert signed by the same AdminCa MUST be rejected with BadEncoding.
        let (over_der, _key) = ca
            .issue_raw_client_cert_for_test(
                now,
                now + CERT_MAX_LIFETIME_SECS + 86_400,
                &[
                    "urn:hopak:admin:adm-over360",
                    "urn:hopak:role:admin",
                    "urn:hopak:perms:read",
                ],
            )
            .expect("mint >360d test cert");
        let err = verifier
            .verify_client_cert(&CertificateDer::from(over_der), &[], now_ts)
            .unwrap_err();
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
            ),
            "expected BadEncoding for >360d cert, got {err:?}"
        );
    }

    #[test]
    fn rejects_malformed_hopak_san_claims_at_tls_handshake_even_under_permissive_policy() {
        let now = unix_now();
        let ca = AdminCa::generate(now).expect("generate AdminCa");
        let verifier = make_verifier(&ca, Arc::new(RwLock::new(None)));
        let now_ts = UnixTime::since_unix_epoch(Duration::from_secs(now));

        let (bad_san_der, _key) = ca
            .issue_raw_client_cert_for_test(
                now.saturating_sub(60),
                now + 30 * 86_400,
                &[
                    "urn:hopak:admin:adm-bad",
                    "urn:hopak:role:nonexistent-role",
                    "urn:hopak:perms:read",
                ],
            )
            .expect("mint malformed SAN cert");
        let err = verifier
            .verify_client_cert(&CertificateDer::from(bad_san_der), &[], now_ts)
            .unwrap_err();
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
            ),
            "expected BadEncoding for malformed Hopak SAN, got {err:?}"
        );
    }

    #[test]
    fn three_tier_intermediates_verify_via_official_trust_store_fail_closed() {
        let now = unix_now();
        let ca = AdminCa::generate(now).expect("generate AdminCa");
        let verifier = make_verifier(&ca, Arc::new(RwLock::new(None)));
        let now_ts = UnixTime::since_unix_epoch(Duration::from_secs(now));

        // Build a 3-tier chain anchored to an untrusted test Root (not E1): must fail closed.
        let rogue_root_key =
            hopak_pki::PkiKeyPair::generate(hopak_pki::PkiSigAlg::EcdsaP521Sha512).expect("root key");
        let rogue_root = hopak_pki::CaSigner::new_root(
            rogue_root_key,
            "Untrusted Test Root",
            now.saturating_sub(60),
            hopak_pki::DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .expect("rogue root");
        let inter_key =
            hopak_pki::PkiKeyPair::generate(hopak_pki::PkiSigAlg::EcdsaP521Sha512).expect("inter key");
        let inter = rogue_root
            .issue_intermediate(
                inter_key,
                "Untrusted Issuing CA",
                None,
                now.saturating_sub(60),
                hopak_pki::DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("rogue inter");
        let leaf_key =
            hopak_pki::PkiKeyPair::generate(hopak_pki::PkiSigAlg::EcdsaP521Sha512).expect("leaf key");
        let leaf_der = inter
            .issue_leaf_for_spki(
                leaf_key.spki_der(),
                "hopak-admin:rogue",
                &[
                    hopak_pki::SubjectAltName::Uri("urn:hopak:admin:adm-rogue".to_owned()),
                    hopak_pki::SubjectAltName::Uri("urn:hopak:role:admin".to_owned()),
                    hopak_pki::SubjectAltName::Uri("urn:hopak:perms:read".to_owned()),
                ],
                LeafUsage::ClientAuth,
                now.saturating_sub(60),
                30 * 86_400,
            )
            .expect("rogue leaf");

        let err = verifier
            .verify_client_cert(
                &CertificateDer::from(leaf_der),
                &[CertificateDer::from(inter.cert_der().to_vec())],
                now_ts,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
            ),
            "expected UnknownIssuer for non-E1 3-tier chain, got {err:?}"
        );
    }

    #[test]
    fn local_admin_ca_included_as_sole_intermediate_verifies_and_enforces_crl() {
        let now = unix_now();
        let ca = AdminCa::generate(now).expect("generate AdminCa");
        let issued = ca
            .issue_client_cert(
                "openssl-cli",
                None,
                PermissionSet::OPERATOR,
                "https://192.0.2.1:8443",
                30,
                now,
            )
            .expect("issue client cert");
        let empty_crl = ca
            .issue_crl(1, now, 7 * 86_400, &[])
            .expect("issue empty CRL")
            .crl_der;
        let live_crl = Arc::new(RwLock::new(Some(empty_crl)));
        let verifier = make_verifier(&ca, Arc::clone(&live_crl));
        let now_ts = UnixTime::since_unix_epoch(Duration::from_secs(now));

        // Presenting [leaf, ca.cert_der] (OpenSSL 3.5 `--cacert`) or [leaf, leaf] (iOS
        // URLCredential duplicate leaf) must verify cleanly against the local Hub Admin CA.
        verifier
            .verify_client_cert(
                &CertificateDer::from(issued.cert_der.clone()),
                &[CertificateDer::from(ca.cert_der.clone())],
                now_ts,
            )
            .expect("valid leaf with sole Hub Admin CA intermediate must pass");
        verifier
            .verify_client_cert(
                &CertificateDer::from(issued.cert_der.clone()),
                &[CertificateDer::from(issued.cert_der.clone())],
                now_ts,
            )
            .expect("valid leaf with duplicated leaf intermediate must pass");

        // Revoking the leaf in live_crl must still reject both forms immediately.
        let revoked_crl = ca
            .issue_crl(
                2,
                now,
                7 * 86_400,
                &[crate::pki::RevokedCertEntry {
                    serial: crate::pki::extract_cert_serial(&issued.cert_der).expect("extract serial"),
                    revoked_at: now,
                    reason: Some(1),
                }],
            )
            .expect("issue revoking CRL")
            .crl_der;
        *live_crl.write().expect("write live crl") = Some(revoked_crl);
        let err = verifier
            .verify_client_cert(
                &CertificateDer::from(issued.cert_der.clone()),
                &[CertificateDer::from(ca.cert_der)],
                now_ts,
            )
            .unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(CertificateError::Revoked)),
            "expected Revoked when leaf revoked in live CRL, got {err:?}"
        );
        let err_dup = verifier
            .verify_client_cert(
                &CertificateDer::from(issued.cert_der.clone()),
                &[CertificateDer::from(issued.cert_der)],
                now_ts,
            )
            .unwrap_err();
        assert!(
            matches!(
                err_dup,
                rustls::Error::InvalidCertificate(CertificateError::Revoked)
            ),
            "expected Revoked for duplicated-leaf chain when revoked in live CRL, got {err_dup:?}"
        );
    }

    #[test]
    fn replace_extra_crls_validates_bounds_and_replaces_atomically() {
        let now = unix_now();
        let ca = AdminCa::generate(now).expect("generate AdminCa");
        let good = ca
            .issue_crl(1, now, 7 * 86_400, &[])
            .expect("issue empty CRL")
            .crl_der;
        let handle = new_extra_crls_handle();

        replace_extra_crls(&handle, vec![good.clone(), good.clone()]).expect("valid CRLs accepted");
        assert_eq!(handle.read().expect("read").len(), 2);

        // Malformed DER is rejected and the previous set is preserved.
        let err = replace_extra_crls(&handle, vec![vec![0x30, 0x01, 0x00]]).unwrap_err();
        assert!(matches!(err, WebError::InvalidInput { .. }), "{err:?}");
        assert_eq!(handle.read().expect("read").len(), 2);

        // More than MAX_EXTRA_CRLS CRLs are rejected and the previous set is preserved.
        let err = replace_extra_crls(&handle, vec![good; MAX_EXTRA_CRLS + 1]).unwrap_err();
        assert!(matches!(err, WebError::InvalidInput { .. }), "{err:?}");
        assert_eq!(handle.read().expect("read").len(), 2);

        replace_extra_crls(&handle, Vec::new()).expect("clearing is allowed");
        assert!(handle.read().expect("read").is_empty());
    }

    #[test]
    fn plural_crls_cover_root_and_issuing_tiers_simultaneously_for_three_tier_chains() {
        use hopak_pki::{
            CaSigner, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS, DEFAULT_ROOT_CA_LIFETIME_SECS, PkiKeyPair,
            PkiSigAlg, RevokedSerialEntry, SubjectAltName, TrustPolicy, extract_cert_serial,
        };

        let now = unix_now();
        let ca = AdminCa::generate(now).expect("generate AdminCa");
        let new_key = || PkiKeyPair::generate(PkiSigAlg::EcdsaP521Sha512).expect("keypair");
        let root = CaSigner::new_root(
            new_key(),
            "Test Plural Root",
            now - 600,
            DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .expect("root");
        let ica = root
            .issue_intermediate(
                new_key(),
                "Test Plural Issuing CA",
                None,
                now - 600,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("issuing ca");
        let sans = [
            SubjectAltName::Uri("urn:hopak:admin:adm-plural".to_owned()),
            SubjectAltName::Uri("urn:hopak:role:admin".to_owned()),
        ];
        let issue_leaf = |cn: &str| {
            ica.issue_leaf_for_spki(
                new_key().spki_der(),
                cn,
                &sans,
                LeafUsage::ClientAuth,
                now - 60,
                30 * 86_400,
            )
            .expect("leaf")
        };
        let (leaf_ok, leaf_revoked) = (issue_leaf("hopak-admin:ok"), issue_leaf("hopak-admin:revoked"));

        let next = now + 7 * 86_400;
        let rev_entry = |cert: &[u8], reason| RevokedSerialEntry {
            serial: extract_cert_serial(cert).expect("serial"),
            revoked_at: now,
            reason: Some(reason),
        };
        let ica_crl = ica
            .issue_crl(1, now, next, &[rev_entry(&leaf_revoked, 1)])
            .expect("ica CRL")
            .crl_der;
        let root_crl_clean = root.issue_crl(1, now, next, &[]).expect("clean root CRL").crl_der;
        let root_crl_rev_ica = root
            .issue_crl(2, now, next, &[rev_entry(ica.cert_der(), 2)])
            .expect("root CRL")
            .crl_der;
        // An unrelated Hub Admin CA CRL in the primary slot must never break 3-tier verification.
        let admin_crl = ca.issue_crl(1, now, 7 * 86_400, &[]).expect("admin CRL").crl_der;

        let store = TrustStore::from_policy(&TrustPolicy::Explicit {
            roots_der: vec![root.cert_der().to_vec()],
        })
        .expect("explicit trust store")
        .with_p256_leaf_compat(true);
        let primary: LiveCrlHandle = Arc::new(RwLock::new(Some(admin_crl)));
        let extra = new_extra_crls_handle();
        let verifier = make_verifier_with(&ca, primary, Arc::clone(&extra), store);
        let now_ts = UnixTime::since_unix_epoch(Duration::from_secs(now + 10));
        let chain = [CertificateDer::from(ica.cert_der().to_vec())];
        let check =
            |leaf: &[u8]| verifier.verify_three_tier(&CertificateDer::from(leaf.to_vec()), &chain, now_ts);

        // Both tiers' CRLs together: unrevoked leaf passes, revoked leaf is rejected.
        replace_extra_crls(&extra, vec![root_crl_clean, ica_crl.clone()]).expect("set plural CRLs");
        check(&leaf_ok).expect("unrevoked leaf passes with Root + Issuing CRLs");
        assert!(matches!(
            check(&leaf_revoked).unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::Revoked)
        ));

        // Root CRL revoking the Issuing CA plus the Issuing CA CRL: every leaf under it is rejected.
        replace_extra_crls(&extra, vec![root_crl_rev_ica, ica_crl]).expect("set plural CRLs");
        assert!(matches!(
            check(&leaf_ok).unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::Revoked)
        ));

        // With no additional CRL covering the path, only the unrelated Admin CA CRL remains -> fail closed.
        replace_extra_crls(&extra, Vec::new()).expect("clear CRLs");
        assert!(matches!(
            check(&leaf_ok).unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
        ));
    }
}
