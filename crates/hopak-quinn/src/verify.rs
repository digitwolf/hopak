//! Custom `rustls` mutual-TLS certificate verifiers for both `SelfIssued` and `OwnerCa` modes.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use hopak_pki::{ChainVerifyError, LeafUsage, PkiError, TrustStore, peer_mesh_dns_name};
use hopak_proto::{MeshId, WgPublicKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::EndEntityCert;

use crate::certs::{
    CERT_MAX_LIFETIME_SECS, CertValidityError, extract_peer_key, parse_peer_server_name_with_mesh,
    verify_cert_validity_window,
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

    fn check_read_only(
        &self,
        key: WgPublicKey,
        spki_commit: QuicSpkiCommit,
        allow_unbound_tofu: bool,
    ) -> bool {
        match self.peers.get(&key).copied() {
            Some(SpkiPolicy::Pinned(expected) | SpkiPolicy::BindOnFirstSession(Some(expected))) => {
                expected == spki_commit
            }
            Some(SpkiPolicy::BindOnFirstSession(None)) => allow_unbound_tofu,
            Some(SpkiPolicy::RequireOwnerCa) | None => false,
        }
    }

    fn policy_of(&self, key: &WgPublicKey) -> Option<SpkiPolicy> {
        self.peers.get(key).copied()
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
    trust_store: Option<Arc<TrustStore>>,
    mesh_id: Option<MeshId>,
    crls: Arc<RwLock<Vec<Vec<u8>>>>,
    authorized: Arc<RwLock<AuthorizedPeers>>,
    provider: Arc<CryptoProvider>,
    empty_hints: [DistinguishedName; 0],
}

impl HopakVerifier {
    pub(crate) fn new(
        mode: CertMode,
        sig_alg: PqSig,
        trust_store: Option<Arc<TrustStore>>,
        mesh_id: Option<MeshId>,
        crls: Arc<RwLock<Vec<Vec<u8>>>>,
        authorized: Arc<RwLock<AuthorizedPeers>>,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            mode,
            sig_alg,
            trust_store,
            mesh_id,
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
        intermediates: &[CertificateDer<'_>],
        usage: LeafUsage,
        now: UnixTime,
        allow_unbound_tofu: bool,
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
                // Read-only check only: never mutate `BindOnFirstSession(None)` before TLS 1.3
                // `CertificateVerify` proves private-key possession in `verify_tls13_signature`.
                let ok = self
                    .authorized
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .check_read_only(peer_key, spki_commit, allow_unbound_tofu);
                if !ok {
                    return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
                }
            }
            CertMode::OwnerCa => {
                let store = self
                    .trust_store
                    .as_ref()
                    .ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
                let expected_mesh_sn = match self.mesh_id {
                    Some(mid) => Some(
                        ServerName::try_from(peer_mesh_dns_name(peer_key, mid))
                            .map_err(|_err| Error::InvalidCertificate(CertificateError::NotValidForName))?,
                    ),
                    None => None,
                };
                let crl_ders = self
                    .crls
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                store
                    .verify_chain(
                        end_entity,
                        intermediates,
                        &crl_ders,
                        usage,
                        expected_mesh_sn.as_ref(),
                        now,
                    )
                    .map_err(|err| match err {
                        PkiError::Chain {
                            kind: ChainVerifyError::Revoked,
                        } => Error::InvalidCertificate(CertificateError::Revoked),
                        PkiError::Chain {
                            kind: ChainVerifyError::CertExpired | ChainVerifyError::CrlExpired,
                        } => Error::InvalidCertificate(CertificateError::Expired),
                        PkiError::Chain {
                            kind: ChainVerifyError::CertNotValidYet,
                        } => Error::InvalidCertificate(CertificateError::NotValidYet),
                        PkiError::Chain {
                            kind:
                                ChainVerifyError::NameConstraintViolation | ChainVerifyError::NotValidForName,
                        } => Error::InvalidCertificate(CertificateError::NotValidForName),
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

    /// Re-verifies an already-established session's presented chain against the latest CRLs and
    /// SPKI pins without mutating authorization state (`CRYPTO-04`).
    pub(crate) fn reverify_active_peer(
        &self,
        expected_peer: WgPublicKey,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let verified_peer =
            self.verify_peer_cert(end_entity, intermediates, LeafUsage::MutualPeerAuth, now, false)?;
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
        let valid = verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )?;
        if self.mode == CertMode::SelfIssued {
            let parsed = EndEntityCert::try_from(cert)
                .map_err(|_err| Error::InvalidCertificate(CertificateError::BadEncoding))?;
            let peer_key = extract_peer_key(&parsed)
                .ok_or(Error::InvalidCertificate(CertificateError::NotValidForName))?;
            let spki_commit = QuicSpkiCommit::compute(parsed.subject_public_key_info().as_ref());
            let needs_tofu_bind = {
                let guard = self
                    .authorized
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match guard.policy_of(&peer_key) {
                    Some(SpkiPolicy::Pinned(expected) | SpkiPolicy::BindOnFirstSession(Some(expected))) => {
                        if expected != spki_commit {
                            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
                        }
                        false
                    }
                    Some(SpkiPolicy::BindOnFirstSession(None)) => true,
                    Some(SpkiPolicy::RequireOwnerCa) | None => {
                        return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
                    }
                }
            };
            if needs_tofu_bind {
                let ok = self
                    .authorized
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .check_and_record(peer_key, spki_commit);
                if !ok {
                    return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
                }
            }
        }
        Ok(valid)
    }
}

impl ServerCertVerifier for HopakVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (expected_peer, sn_mesh) = parse_peer_server_name_with_mesh(server_name)
            .ok_or(Error::InvalidCertificate(CertificateError::NotValidForName))?;
        if let Some(req_mesh) = self.mesh_id
            && sn_mesh != Some(req_mesh)
        {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        let verified_peer =
            self.verify_peer_cert(end_entity, intermediates, LeafUsage::ServerAuth, now, true)?;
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
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let _peer = self.verify_peer_cert(end_entity, intermediates, LeafUsage::ClientAuth, now, true)?;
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

    use hopak_pki::TrustPolicy;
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
        let ca_store = Arc::new(
            TrustStore::from_policy(&TrustPolicy::Explicit {
                roots_der: vec![root.to_vec()],
            })
            .expect("ca store"),
        );
        let ca_verifier = HopakVerifier::new(
            CertMode::OwnerCa,
            PqSig::MlDsa87,
            Some(ca_store),
            None,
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

    fn pump_tls_handshake(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            while client.wants_write() {
                buf.clear();
                let _ = client
                    .write_tls(&mut buf)
                    .map_err(|_err| rustls::Error::General("client write_tls".to_owned()))?;
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    let _ = server
                        .read_tls(&mut slice)
                        .map_err(|_err| rustls::Error::General("server read_tls".to_owned()))?;
                }
                server.process_new_packets()?;
            }
            while server.wants_write() {
                buf.clear();
                let _ = server
                    .write_tls(&mut buf)
                    .map_err(|_err| rustls::Error::General("server write_tls".to_owned()))?;
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    let _ = client
                        .read_tls(&mut slice)
                        .map_err(|_err| rustls::Error::General("client read_tls".to_owned()))?;
                }
                client.process_new_packets()?;
            }
        }
        Err(rustls::Error::General(
            "TLS 1.3 handshake did not settle within 32 flights".to_owned(),
        ))
    }

    #[derive(Debug)]
    struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for FixedCertResolver {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    impl rustls::client::ResolvesClientCert for FixedCertResolver {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    fn pqc_test_provider() -> Arc<CryptoProvider> {
        let mut raw_provider = rustls::crypto::aws_lc_rs::default_provider();
        raw_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
        raw_provider.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
        Arc::new(raw_provider)
    }

    fn test_client_cfg_with_bundle(
        provider: &Arc<CryptoProvider>,
        verifier: &Arc<HopakVerifier>,
        bundle: &crate::certs::NodeCertBundle,
    ) -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .dangerous()
                .with_custom_certificate_verifier(Arc::<HopakVerifier>::clone(verifier))
                .with_client_auth_cert(
                    bundle.chain_der.clone(),
                    rustls_pki_types::PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
                )
                .expect("client cfg"),
        )
    }

    fn test_server_cfg_with_bundle(
        provider: &Arc<CryptoProvider>,
        verifier: &Arc<HopakVerifier>,
        bundle: &crate::certs::NodeCertBundle,
    ) -> Arc<rustls::ServerConfig> {
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_client_cert_verifier(Arc::<HopakVerifier>::clone(verifier))
                .with_single_cert(
                    bundle.chain_der.clone(),
                    rustls_pki_types::PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
                )
                .expect("server cfg"),
        )
    }

    #[test]
    fn tofu_spki_binding_waits_for_valid_tls13_certificate_verify_signature() {
        let pk_a = WgSecretKey::from_bytes(&[0x30; 32]).public_key();
        let pk_b = WgSecretKey::from_bytes(&[0x31; 32]).public_key();
        let settings = QuinnSettings {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            allow_unpinned_self_issued_tofu: true,
            ..QuinnSettings::default()
        };
        let bundle_a = build_node_cert_with_seed(pk_a, &QuicIdentitySeed::from_bytes(&[0xA5; 32]), &settings)
            .expect("bundle A");
        let attacker_cert =
            build_node_cert_with_seed(pk_b, &QuicIdentitySeed::from_bytes(&[0xE1; 32]), &settings)
                .expect("attacker cert");
        let attacker_wrong_key =
            build_node_cert_with_seed(pk_b, &QuicIdentitySeed::from_bytes(&[0xE2; 32]), &settings)
                .expect("wrong key");
        let legit_bundle =
            build_node_cert_with_seed(pk_b, &QuicIdentitySeed::from_bytes(&[0xB5; 32]), &settings)
                .expect("legit");
        assert_ne!(attacker_cert.spki_commit, legit_bundle.spki_commit);

        let provider = pqc_test_provider();
        let auth_a = Arc::new(RwLock::new(AuthorizedPeers::new(true)));
        auth_a.write().expect("w").upsert(pk_b, None);
        let verifier_a = Arc::new(HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            Arc::clone(&auth_a),
            Arc::clone(&provider),
        ));
        let auth_peer = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_peer
            .write()
            .expect("w")
            .upsert(pk_a, Some(bundle_a.spki_commit));
        let verifier_peer = Arc::new(HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            auth_peer,
            Arc::clone(&provider),
        ));
        let target_name_b = ServerName::try_from(peer_server_name(pk_b)).expect("sn B");
        let target_name_a = ServerName::try_from(peer_server_name(pk_a)).expect("sn A");

        let _srv_ok = verifier_a
            .verify_server_cert(&attacker_cert.cert_der, &[], &target_name_b, &[], unix_now())
            .expect("pre-signature server cert check passes while unbound");
        let _cli_ok = verifier_a
            .verify_client_cert(&attacker_cert.cert_der, &[], unix_now())
            .expect("pre-signature client cert check passes while unbound");
        assert_eq!(
            auth_a.read().expect("r").policy_of(&pk_b),
            Some(SpkiPolicy::BindOnFirstSession(None))
        );

        let wrong_signing_key = provider
            .key_provider
            .load_private_key(rustls_pki_types::PrivateKeyDer::Pkcs8(
                attacker_wrong_key.pkcs8_der.clone_key(),
            ))
            .expect("load wrong ML-DSA-87 key");
        let forged_ck = Arc::new(rustls::sign::CertifiedKey::new(
            vec![attacker_cert.cert_der.clone()],
            wrong_signing_key,
        ));
        let client_cfg_a = test_client_cfg_with_bundle(&provider, &verifier_a, &bundle_a);
        let server_cfg_a = test_server_cfg_with_bundle(&provider, &verifier_a, &bundle_a);
        assert_forged_handshakes_leave_tofu_unbound(
            &provider,
            &verifier_peer,
            forged_ck,
            &client_cfg_a,
            server_cfg_a,
            &target_name_a,
            &target_name_b,
            &auth_a,
            pk_b,
        );

        // 2. Legitimate peer B completes a valid TLS 1.3 handshake and binds its SPKI.
        let legit_srv_cfg = test_server_cfg_with_bundle(&provider, &verifier_peer, &legit_bundle);
        let mut legit_cli =
            rustls::ClientConnection::new(client_cfg_a, target_name_b.clone()).expect("legit cli");
        let mut legit_srv = rustls::ServerConnection::new(legit_srv_cfg).expect("legit srv");
        pump_tls_handshake(&mut legit_cli, &mut legit_srv).expect("legitimate handshake must succeed");
        assert_eq!(
            auth_a.read().expect("r").policy_of(&pk_b),
            Some(SpkiPolicy::BindOnFirstSession(Some(legit_bundle.spki_commit)))
        );

        // 3. Once bound to the legitimate SPKI, attacker's certificate is rejected immediately.
        let _rejected = verifier_a
            .verify_server_cert(&attacker_cert.cert_der, &[], &target_name_b, &[], unix_now())
            .expect_err("bound TOFU slot must reject mismatched SPKI");
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper exercising both client and server forged CertificateVerify paths"
    )]
    fn assert_forged_handshakes_leave_tofu_unbound(
        provider: &Arc<CryptoProvider>,
        verifier_peer: &Arc<HopakVerifier>,
        forged_ck: Arc<rustls::sign::CertifiedKey>,
        client_cfg_a: &Arc<rustls::ClientConfig>,
        server_cfg_a: Arc<rustls::ServerConfig>,
        target_name_a: &ServerName<'static>,
        target_name_b: &ServerName<'static>,
        auth_a: &RwLock<AuthorizedPeers>,
        pk_b: WgPublicKey,
    ) {
        let forged_srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_client_cert_verifier(Arc::<HopakVerifier>::clone(verifier_peer))
                .with_cert_resolver(Arc::new(FixedCertResolver(Arc::clone(&forged_ck)))),
        );
        let mut cli =
            rustls::ClientConnection::new(Arc::clone(client_cfg_a), target_name_b.clone()).expect("cli");
        let mut srv = rustls::ServerConnection::new(forged_srv_cfg).expect("srv");
        let _err = pump_tls_handshake(&mut cli, &mut srv).expect_err("forged server sig must fail");
        assert_eq!(
            auth_a.read().expect("r").policy_of(&pk_b),
            Some(SpkiPolicy::BindOnFirstSession(None))
        );

        let forged_cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .dangerous()
                .with_custom_certificate_verifier(Arc::<HopakVerifier>::clone(verifier_peer))
                .with_client_cert_resolver(Arc::new(FixedCertResolver(forged_ck))),
        );
        let mut forged_cli =
            rustls::ClientConnection::new(forged_cli_cfg, target_name_a.clone()).expect("forged cli");
        let mut srv_a = rustls::ServerConnection::new(server_cfg_a).expect("srv A");
        let _err = pump_tls_handshake(&mut forged_cli, &mut srv_a).expect_err("forged client sig must fail");
        assert_eq!(
            auth_a.read().expect("r").policy_of(&pk_b),
            Some(SpkiPolicy::BindOnFirstSession(None))
        );
    }
}
