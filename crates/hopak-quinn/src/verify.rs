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

use crate::certs::{
    CERT_MAX_LIFETIME_SECS, CertValidityError, extract_peer_key, parse_peer_server_name,
    verify_cert_validity_window, verify_owner_ca_chain_webpki,
};
use crate::settings::{CertMode, PqSig, QuicSpkiCommit};

/// How a peer's `ML-DSA` SPKI is authorized in the live peer table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpkiPolicy {
    /// Strict Roster-anchored pin: only this exact 32-byte SPKI commitment is accepted.
    Pinned(QuicSpkiCommit),
    /// Default fail-closed policy when no SPKI pin is configured (`CRYPTO-02`): rejects unpinned
    /// `SelfIssued` handshakes while still allowing `OwnerCa`-chained peers.
    RequireOwnerCa,
    /// Legacy opt-in WireGuard-roster compatibility mode (disabled by default): accepts a valid
    /// `ML-DSA` certificate whose `urn:hopak:peer:<HEX64>` matches the configured `WgPublicKey`
    /// and pins its SPKI on first session.
    BindOnFirstSession(Option<QuicSpkiCommit>),
}

/// Shared peer-authorization state consulted during TLS 1.3 handshakes.
#[derive(Debug, Default)]
pub(crate) struct AuthorizedPeers {
    allow_tofu: bool,
    peers: BTreeMap<WgPublicKey, SpkiPolicy>,
}

impl AuthorizedPeers {
    pub(crate) fn new(allow_tofu: bool) -> Self {
        Self {
            allow_tofu,
            peers: BTreeMap::new(),
        }
    }

    pub(crate) fn upsert(&mut self, key: WgPublicKey, pin: Option<QuicSpkiCommit>) {
        match (self.peers.get(&key).copied(), pin) {
            (_, Some(commit)) => {
                self.peers.insert(key, SpkiPolicy::Pinned(commit));
            }
            (Some(SpkiPolicy::Pinned(existing)), None) => {
                self.peers.insert(key, SpkiPolicy::Pinned(existing));
            }
            (Some(existing @ SpkiPolicy::BindOnFirstSession(_)), None) if self.allow_tofu => {
                self.peers.insert(key, existing);
            }
            (_, None) if self.allow_tofu => {
                self.peers.insert(key, SpkiPolicy::BindOnFirstSession(None));
            }
            (_, None) => {
                self.peers.insert(key, SpkiPolicy::RequireOwnerCa);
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
            SpkiPolicy::RequireOwnerCa => false,
            SpkiPolicy::BindOnFirstSession(Some(bound)) => bound == spki_commit,
            SpkiPolicy::BindOnFirstSession(None) => {
                *policy = SpkiPolicy::BindOnFirstSession(Some(spki_commit));
                true
            }
        }
    }

    fn check_read_only(&self, key: WgPublicKey, spki_commit: QuicSpkiCommit) -> bool {
        match self.peers.get(&key).copied() {
            Some(SpkiPolicy::Pinned(expected)) => expected == spki_commit,
            Some(SpkiPolicy::BindOnFirstSession(Some(bound))) => bound == spki_commit,
            Some(SpkiPolicy::RequireOwnerCa | SpkiPolicy::BindOnFirstSession(None)) | None => false,
        }
    }

    fn check_owner_ca(&self, key: WgPublicKey, spki_commit: QuicSpkiCommit) -> bool {
        match self.peers.get(&key).copied() {
            Some(SpkiPolicy::Pinned(expected)) => expected == spki_commit,
            Some(SpkiPolicy::RequireOwnerCa | SpkiPolicy::BindOnFirstSession(_)) => true,
            None => false,
        }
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

    fn verify_peer_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
        allow_tofu_bind: bool,
    ) -> Result<WgPublicKey, Error> {
        // Enforce mandatory <= 360-day validity span and current time window in BOTH SelfIssued
        // and OwnerCa modes (CRYPTO-07).
        verify_cert_validity_window(end_entity.as_ref(), now.as_secs(), CERT_MAX_LIFETIME_SECS).map_err(
            |err| match err {
                CertValidityError::Expired => Error::InvalidCertificate(CertificateError::Expired),
                CertValidityError::NotValidYet => Error::InvalidCertificate(CertificateError::NotValidYet),
                CertValidityError::ExceedsMaxLifetime | CertValidityError::Malformed => {
                    Error::InvalidCertificate(CertificateError::BadEncoding)
                }
            },
        )?;

        let parsed = EndEntityCert::try_from(end_entity)
            .map_err(|_err| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let peer_key =
            extract_peer_key(&parsed).ok_or(Error::InvalidCertificate(CertificateError::NotValidForName))?;
        let spki_der = parsed.subject_public_key_info();
        let spki_commit = QuicSpkiCommit::compute(spki_der.as_ref());

        match self.mode {
            CertMode::SelfIssued => {
                let ok = if allow_tofu_bind {
                    self.authorized
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .check_and_record(peer_key, spki_commit)
                } else {
                    self.authorized
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .check_read_only(peer_key, spki_commit)
                };
                if !ok {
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
                if !guard.check_owner_ca(peer_key, spki_commit) {
                    return Err(Error::InvalidCertificate(CertificateError::Revoked));
                }
            }
        }
        Ok(peer_key)
    }

    /// Re-verifies an already-established session's leaf certificate against the latest CRLs and
    /// SPKI pins without mutating authorization state (`CRYPTO-04`).
    pub(crate) fn reverify_active_peer(
        &self,
        expected_peer: WgPublicKey,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let verified_peer = self.verify_peer_cert(end_entity, now, false)?;
        if verified_peer != expected_peer {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        Ok(())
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
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let expected_peer = parse_peer_server_name(server_name)
            .ok_or(Error::InvalidCertificate(CertificateError::NotValidForName))?;
        let verified_peer = self.verify_peer_cert(end_entity, now, true)?;
        if verified_peer != expected_peer {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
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
        let _peer = self.verify_peer_cert(end_entity, now, true)?;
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

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use hopak_trust::WgSecretKey;

    use super::*;
    use crate::certs::{
        CERT_ROTATION_SECS, OwnerCaSigner, build_node_cert_with_seed, derive_participant_spki_from_seed,
        peer_server_name,
    };
    use crate::settings::{CaSecretSeed, OwnerCaMaterial, PqKem, QuicIdentitySeed, QuinnSettings};

    fn unix_now() -> UnixTime {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs))
    }

    #[test]
    fn server_cert_verifier_enforces_target_peer_server_name_and_fails_closed_without_pin() {
        let sk_b = WgSecretKey::from_bytes(&[0x21; 32]);
        let sk_c = WgSecretKey::from_bytes(&[0x22; 32]);
        let pk_b = sk_b.public_key();
        let pk_c = sk_c.public_key();
        let id_b = QuicIdentitySeed::from_bytes(&[0xB1; 32]);
        let id_c = QuicIdentitySeed::from_bytes(&[0xB2; 32]);

        let settings = QuinnSettings {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            ..QuinnSettings::default()
        };
        let bundle_b = build_node_cert_with_seed(pk_b, &id_b, &settings).expect("bundle B");
        let bundle_c = build_node_cert_with_seed(pk_c, &id_c, &settings).expect("bundle C");

        // 1. Default AuthorizedPeers (allow_tofu = false): unpinned SelfIssued peer FAILS CLOSED.
        let auth = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth.write().expect("w").upsert(pk_b, None);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            Arc::new(RwLock::new(Vec::new())),
            Arc::clone(&auth),
            Arc::clone(&provider),
        );
        let target_name_b = ServerName::try_from(peer_server_name(pk_b)).expect("sn B");
        let _err = verifier
            .verify_server_cert(&bundle_b.cert_der, &[], &target_name_b, &[], unix_now())
            .expect_err("unpinned SelfIssued peer must fail closed by default (CRYPTO-02)");

        // 2. Pin BOTH B and C: presenting C's valid pinned cert when dialing B's ServerName MUST fail!
        auth.write().expect("w").upsert(pk_b, Some(bundle_b.spki_commit));
        auth.write().expect("w").upsert(pk_c, Some(bundle_c.spki_commit));
        let _ok = verifier
            .verify_server_cert(&bundle_b.cert_der, &[], &target_name_b, &[], unix_now())
            .expect("matching pinned cert + matching ServerName must succeed");
        let _err = verifier
            .verify_server_cert(&bundle_c.cert_der, &[], &target_name_b, &[], unix_now())
            .expect_err("C's valid cert MUST be rejected when dialing B's ServerName (CRYPTO-02)");

        // 3. Same ServerName binding holds in OwnerCa mode.
        let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x71; 32]), PqSig::MlDsa87);
        let root = ca.root_ca_cert_der().expect("root");
        let now_s = unix_now().as_secs().saturating_sub(60);
        let spki_b = derive_participant_spki_from_seed(&id_b, pk_b, PqSig::MlDsa87).expect("spki B");
        let spki_c = derive_participant_spki_from_seed(&id_c, pk_c, PqSig::MlDsa87).expect("spki C");
        let leaf_b = ca
            .issue_participant_cert_at(pk_b, &spki_b, now_s, CERT_ROTATION_SECS)
            .expect("leaf B");
        let leaf_c = ca
            .issue_participant_cert_at(pk_c, &spki_c, now_s, CERT_ROTATION_SECS)
            .expect("leaf C");
        let ca_auth = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        ca_auth.write().expect("w").upsert(pk_b, None);
        ca_auth.write().expect("w").upsert(pk_c, None);
        let ca_verifier = HopakVerifier::new(
            CertMode::OwnerCa,
            PqSig::MlDsa87,
            Some(root.clone()),
            Arc::new(RwLock::new(Vec::new())),
            ca_auth,
            provider,
        );
        let _ok = ca_verifier
            .verify_server_cert(&leaf_b, &[], &target_name_b, &[], unix_now())
            .expect("matching OwnerCa cert must verify");
        let _err = ca_verifier
            .verify_server_cert(&leaf_c, &[], &target_name_b, &[], unix_now())
            .expect_err("OwnerCa peer C cert must be rejected when dialing peer B ServerName");
        let _keep_material_type_tested = OwnerCaMaterial {
            root_ca_cert_der: root.to_vec(),
            participant_cert_der: leaf_b.to_vec(),
        };
    }
}
