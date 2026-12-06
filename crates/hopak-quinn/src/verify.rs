//! Custom `rustls` mutual-TLS certificate verifiers for both `SelfIssued` and `OwnerCa` modes.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use hopak_proto::WgPublicKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::EndEntityCert;

use crate::certs::{extract_peer_key, verify_owner_ca_chain_webpki};
use crate::settings::{CertMode, PqSig, QuicSpkiCommit};

/// How a `SelfIssued` peer's `ML-DSA` SPKI is authorized in the live peer table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpkiPolicy {
    /// Strict Roster-anchored pin: only this exact 32-byte SPKI commitment is accepted.
    Pinned(QuicSpkiCommit),
    /// Side-by-side WireGuard-roster compatibility mode: accepts a valid `ML-DSA` certificate whose
    /// `urn:hopak:peer:<HEX64>` matches the configured `WgPublicKey` and pins its SPKI on first session.
    BindOnFirstSession(Option<QuicSpkiCommit>),
}

/// Shared peer-authorization state consulted during TLS 1.3 handshakes.
#[derive(Debug, Default)]
pub(crate) struct AuthorizedPeers {
    peers: BTreeMap<WgPublicKey, SpkiPolicy>,
}

impl AuthorizedPeers {
    pub(crate) fn upsert(&mut self, key: WgPublicKey, pin: Option<QuicSpkiCommit>) {
        match (self.peers.get(&key).copied(), pin) {
            (_, Some(commit)) => {
                self.peers.insert(key, SpkiPolicy::Pinned(commit));
            }
            (Some(existing), None) => {
                self.peers.insert(key, existing);
            }
            (None, None) => {
                self.peers.insert(key, SpkiPolicy::BindOnFirstSession(None));
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &WgPublicKey) {
        self.peers.remove(key);
    }

    fn check_and_record(&mut self, key: WgPublicKey, spki_commit: QuicSpkiCommit) -> bool {
        let Some(policy) = self.peers.get_mut(&key) else {
            return false;
        };
        match *policy {
            SpkiPolicy::Pinned(expected) => expected == spki_commit,
            SpkiPolicy::BindOnFirstSession(Some(bound)) => bound == spki_commit,
            SpkiPolicy::BindOnFirstSession(None) => {
                *policy = SpkiPolicy::BindOnFirstSession(Some(spki_commit));
                true
            }
        }
    }

    fn contains(&self, key: &WgPublicKey) -> bool {
        self.peers.contains_key(key)
    }
}

/// Mutual-TLS verifier shared between client and server roles of a [`crate::QuinnBackend`].
#[derive(Debug)]
pub(crate) struct HopakVerifier {
    mode: CertMode,
    sig_alg: PqSig,
    root_ca_der: Option<CertificateDer<'static>>,
    crls: Arc<RwLock<Vec<Vec<u8>>>>,
    authorized: Arc<RwLock<AuthorizedPeers>>,
    provider: Arc<CryptoProvider>,
    empty_hints: [DistinguishedName; 0],
}

impl HopakVerifier {
    pub(crate) fn new(
        mode: CertMode,
        sig_alg: PqSig,
        root_ca_der: Option<CertificateDer<'static>>,
        crls: Arc<RwLock<Vec<Vec<u8>>>>,
        authorized: Arc<RwLock<AuthorizedPeers>>,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            mode,
            sig_alg,
            root_ca_der,
            crls,
            authorized,
            provider,
            empty_hints: [],
        }
    }

    fn scheme(&self) -> SignatureScheme {
        match self.sig_alg {
            PqSig::MlDsa87 => SignatureScheme::ML_DSA_87,
            PqSig::MlDsa65 => SignatureScheme::ML_DSA_65,
        }
    }

    fn verify_peer_cert(&self, end_entity: &CertificateDer<'_>, now: UnixTime) -> Result<WgPublicKey, Error> {
        let parsed = EndEntityCert::try_from(end_entity)
            .map_err(|_err| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let peer_key =
            extract_peer_key(&parsed).ok_or(Error::InvalidCertificate(CertificateError::NotValidForName))?;
        let spki_der = parsed.subject_public_key_info();
        let spki_commit = QuicSpkiCommit::compute(spki_der.as_ref());

        match self.mode {
            CertMode::SelfIssued => {
                let mut guard = self
                    .authorized
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !guard.check_and_record(peer_key, spki_commit) {
                    return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
                }
            }
            CertMode::OwnerCa => {
                let root = self
                    .root_ca_der
                    .as_ref()
                    .ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
                let crl_ders = self
                    .crls
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                verify_owner_ca_chain_webpki(end_entity, root, &crl_ders, now).map_err(|err| match err {
                    webpki::Error::CertRevoked => Error::InvalidCertificate(CertificateError::Revoked),
                    webpki::Error::CertExpired { .. } | webpki::Error::CrlExpired { .. } => {
                        Error::InvalidCertificate(CertificateError::Expired)
                    }
                    webpki::Error::CertNotValidYet { .. } => {
                        Error::InvalidCertificate(CertificateError::NotValidYet)
                    }
                    _ => Error::InvalidCertificate(CertificateError::UnknownIssuer),
                })?;
                drop(crl_ders);
                let guard = self
                    .authorized
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !guard.contains(&peer_key) {
                    return Err(Error::InvalidCertificate(CertificateError::Revoked));
                }
            }
        }
        Ok(peer_key)
    }

    fn verify_sig(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != self.scheme() {
            return Err(Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for HopakVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let _peer = self.verify_peer_cert(end_entity, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme()]
    }
}

impl ClientCertVerifier for HopakVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.empty_hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let _peer = self.verify_peer_cert(end_entity, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme()]
    }
}
