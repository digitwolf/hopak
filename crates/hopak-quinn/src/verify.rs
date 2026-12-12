//! Custom `rustls` mutual-TLS certificate verifiers for both `SelfIssued` and `OwnerCa` modes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use hopak_pki::{
    ChainVerifyError, LeafClaims, LeafUsage, PkiError, TrustStore, extract_leaf_claims, peer_mesh_dns_name,
};
use hopak_proto::{HardwareRot, MeshId, OsPosture, PosturePolicy, PostureViolation, WgPublicKey};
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

/// Maximum number of distinct peers retained in `HopakVerifier`'s SPV rejection diagnostics map.
///
/// Bounded to 64 entries (matching the engine's 64-peer ceiling in `DESIGN.md` section 11.2) so
/// hostile handshake floods cannot grow verifier memory without bound.
pub const MAX_POSTURE_REJECTIONS: usize = 64;

/// Bounded observability record describing the most recent Security Posture Verification (SPV)
/// or certificate-`AuthZ` policy rejection for a peer during a QUIC mTLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureRejection {
    /// Peer public key whose certificate failed the local [`PosturePolicy`].
    pub peer_key: WgPublicKey,
    /// Specific [`PostureViolation`] explaining why the handshake was rejected.
    pub violation: PostureViolation,
    /// Verified Hardware Root of Trust reported by the peer (`None` if omitted or untrusted
    /// `SelfIssued`).
    pub peer_rot: Option<HardwareRot>,
    /// Verified OS family and version reported by the peer (`None` if omitted or untrusted
    /// `SelfIssued`).
    pub peer_os: Option<OsPosture>,
    /// Unix timestamp (seconds) when the rejection was recorded.
    pub at_unix: u64,
}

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
    posture_policy: Arc<RwLock<PosturePolicy>>,
    peer_claims: Arc<RwLock<BTreeMap<WgPublicKey, LeafClaims>>>,
    posture_rejections: Arc<RwLock<BTreeMap<WgPublicKey, PostureRejection>>>,
    provider: Arc<CryptoProvider>,
    empty_hints: [DistinguishedName; 0],
}

impl HopakVerifier {
    #[expect(
        clippy::too_many_arguments,
        reason = "verifier binds mode, algorithm, trust store, mesh scope, live CRLs, peer pins, SPV policy, and provider"
    )]
    pub(crate) fn new(
        mode: CertMode,
        sig_alg: PqSig,
        trust_store: Option<Arc<TrustStore>>,
        mesh_id: Option<MeshId>,
        crls: Arc<RwLock<Vec<Vec<u8>>>>,
        authorized: Arc<RwLock<AuthorizedPeers>>,
        posture_policy: Arc<RwLock<PosturePolicy>>,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            mode,
            sig_alg,
            trust_store,
            mesh_id,
            crls,
            authorized,
            posture_policy,
            peer_claims: Arc::new(RwLock::new(BTreeMap::new())),
            posture_rejections: Arc::new(RwLock::new(BTreeMap::new())),
            provider,
            empty_hints: [],
        }
    }

    /// Returns the most recently verified [`LeafClaims`] (including SPV OS & `RoT`) for `peer`.
    pub(crate) fn peer_posture(&self, peer: &WgPublicKey) -> Option<LeafClaims> {
        self.peer_claims
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .cloned()
    }

    /// Returns a snapshot of verified [`LeafClaims`] for all authenticated peers.
    pub(crate) fn all_peer_postures(&self) -> BTreeMap<WgPublicKey, LeafClaims> {
        self.peer_claims
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns bounded per-peer SPV policy rejection diagnostics, ordered newest-first (with
    /// deterministic `peer_key` tie-breaking).
    pub(crate) fn posture_rejections(&self) -> Vec<PostureRejection> {
        let mut out: Vec<PostureRejection> = self
            .posture_rejections
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.at_unix
                .cmp(&a.at_unix)
                .then_with(|| a.peer_key.cmp(&b.peer_key))
        });
        out
    }

    /// Removes cached posture claims for an evicted peer (retaining any SPV rejection record).
    pub(crate) fn clear_peer_posture(&self, peer: &WgPublicKey) {
        self.peer_claims
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(peer);
    }

    /// Removes both cached posture claims and SPV rejection history for a removed peer.
    pub(crate) fn clear_peer_state(&self, peer: &WgPublicKey) {
        self.clear_peer_posture(peer);
        self.posture_rejections
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(peer);
    }

    fn record_posture_rejection(&self, rejection: PostureRejection) {
        let mut map = self
            .posture_rejections
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&rejection.peer_key)
            && map.len() >= MAX_POSTURE_REJECTIONS
            && let Some(oldest_key) = map.iter().min_by_key(|(k, v)| (v.at_unix, **k)).map(|(k, _)| *k)
        {
            map.remove(&oldest_key);
        }
        map.insert(rejection.peer_key, rejection);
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
        sn_mesh: Option<MeshId>,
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
        let claims = extract_leaf_claims(end_entity.as_ref())
            .map_err(|_err| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if claims.peer_key != Some(peer_key) {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        // Reject cross-mesh claim mismatch on any leaf whenever `urn:hopak:mesh:` is present.
        if let Some(leaf_mesh) = claims.mesh_id {
            if let Some(local_mesh) = self.mesh_id
                && leaf_mesh != local_mesh
            {
                return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
            }
            if let Some(target_mesh) = sn_mesh
                && leaf_mesh != target_mesh
            {
                return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
            }
        }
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
                self.verify_owner_ca_peer(
                    end_entity,
                    intermediates,
                    usage,
                    peer_key,
                    &claims,
                    spki_commit,
                    now,
                )?;
            }
        }

        // Evaluate local SPV / AuthZ policy without mutating `self.peer_claims` before TLS 1.3
        // `CertificateVerify` succeeds in `verify_sig` (P1-1).
        self.check_posture(peer_key, &claims, now)?;
        Ok(peer_key)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal OwnerCa verification step checking chain, mesh binding, CRLs, and SPKI pins"
    )]
    fn verify_owner_ca_peer(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        usage: LeafUsage,
        peer_key: WgPublicKey,
        claims: &LeafClaims,
        spki_commit: QuicSpkiCommit,
        now: UnixTime,
    ) -> Result<(), Error> {
        let store = self
            .trust_store
            .as_ref()
            .ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let expected_mesh_sn = match self.mesh_id {
            Some(mid) => {
                if claims.mesh_id != Some(mid) {
                    return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
                }
                Some(
                    ServerName::try_from(peer_mesh_dns_name(peer_key, mid))
                        .map_err(|_err| Error::InvalidCertificate(CertificateError::NotValidForName))?,
                )
            }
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
                    kind: ChainVerifyError::NameConstraintViolation | ChainVerifyError::NotValidForName,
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
        Ok(())
    }

    fn check_posture(&self, peer_key: WgPublicKey, claims: &LeafClaims, now: UnixTime) -> Result<(), Error> {
        // In `SelfIssued` mode, self-signed SPV/role/tag URI SANs are attacker-controlled and
        // MUST NEVER be trusted: evaluate policy against `(None, empty_roles, empty_tags)` so any
        // non-permissive SPV/AuthZ policy rejects `SelfIssued` peers fail-closed (P0-2).
        let empty_roles = BTreeSet::new();
        let empty_tags = BTreeSet::new();
        let (effective_posture, effective_roles, effective_tags) = match self.mode {
            CertMode::SelfIssued => (None, &empty_roles, &empty_tags),
            CertMode::OwnerCa => (claims.posture.as_ref(), &claims.roles, &claims.tags),
        };

        let eval_res = {
            let policy = self
                .posture_policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            policy.evaluate(effective_posture, effective_roles, effective_tags)
        };
        if let Err(violation) = eval_res {
            let peer_rot = effective_posture.map(|p| p.rot);
            let peer_os = effective_posture.map(|p| p.os.clone());
            tracing::warn!(
                peer = %peer_key,
                rot = ?peer_rot,
                os = ?peer_os.as_ref().map(OsPosture::to_claim_value),
                violation = %violation,
                "rejected peer certificate failing local SPV / AuthZ posture policy"
            );
            self.record_posture_rejection(PostureRejection {
                peer_key,
                violation,
                peer_rot,
                peer_os,
                at_unix: now.as_secs(),
            });
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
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
        let verified_peer = self.verify_peer_cert(
            end_entity,
            intermediates,
            LeafUsage::MutualPeerAuth,
            None,
            now,
            false,
        )?;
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
        let parsed = EndEntityCert::try_from(cert)
            .map_err(|_err| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let peer_key =
            extract_peer_key(&parsed).ok_or(Error::InvalidCertificate(CertificateError::NotValidForName))?;
        if self.mode == CertMode::SelfIssued {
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
        // Only record verified `LeafClaims` AFTER `verify_tls13_signature` proves private-key
        // possession so forged `CertificateVerify` handshakes cannot poison `peer_posture` (P1-1).
        let mut claims = extract_leaf_claims(cert.as_ref())
            .map_err(|_err| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if claims.peer_key != Some(peer_key) {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        if self.mode == CertMode::SelfIssued {
            claims.posture = None;
            claims.roles.clear();
            claims.tags.clear();
            claims.perms.clear();
        }
        self.peer_claims
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer_key, claims);
        self.posture_rejections
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&peer_key);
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
        let verified_peer = self.verify_peer_cert(
            end_entity,
            intermediates,
            LeafUsage::ServerAuth,
            sn_mesh,
            now,
            true,
        )?;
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
        let _peer =
            self.verify_peer_cert(end_entity, intermediates, LeafUsage::ClientAuth, None, now, true)?;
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
            Arc::new(RwLock::new(PosturePolicy::permissive())),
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
            .expect("ca store")
            .with_require_three_tier(false),
        );
        let ca_verifier = HopakVerifier::new(
            CertMode::OwnerCa,
            PqSig::MlDsa87,
            Some(ca_store),
            None,
            Arc::new(RwLock::new(Vec::new())),
            ca_auth,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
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
                    server.process_new_packets()?;
                }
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
                    client.process_new_packets()?;
                }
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
            Arc::new(RwLock::new(PosturePolicy::permissive())),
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
            Arc::new(RwLock::new(PosturePolicy::permissive())),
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

    #[test]
    fn self_issued_spv_forgery_rejected_by_any_non_permissive_policy() {
        use hopak_proto::{AttestationLevel, CertRole, OsFamily, OsVersion, SecurityPosture};

        let pk_a = WgSecretKey::from_bytes(&[0x40; 32]).public_key();
        let pk_b = WgSecretKey::from_bytes(&[0x41; 32]).public_key();
        let forged_posture = SecurityPosture::new(
            OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            9,
        )
        .with_attestation_digest([0xEE; 32]);
        let settings = QuinnSettings {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            local_posture: Some(forged_posture),
            ..QuinnSettings::default()
        };
        let bundle_a = build_node_cert_with_seed(pk_a, &QuicIdentitySeed::from_bytes(&[0xC1; 32]), &settings)
            .expect("bundle A");
        let bundle_b = build_node_cert_with_seed(pk_b, &QuicIdentitySeed::from_bytes(&[0xC2; 32]), &settings)
            .expect("bundle B");

        let provider = pqc_test_provider();
        let auth = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth.write().expect("w").upsert(pk_b, Some(bundle_b.spki_commit));

        // Even though bundle_b self-signed TPM2 + MeasuredBoot + Linux 6.12.4, ANY non-permissive
        // SPV policy MUST reject SelfIssued fail-closed (P0-2) and record an untrusted rejection.
        let strict_verifier = HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            Arc::clone(&auth),
            Arc::new(RwLock::new(PosturePolicy::require_hardware_rot())),
            Arc::clone(&provider),
        );
        let sn_b = ServerName::try_from(peer_server_name(pk_b)).expect("sn B");
        let _err = strict_verifier
            .verify_server_cert(&bundle_b.cert_der, &[], &sn_b, &[], unix_now())
            .expect_err("SelfIssued peer MUST NOT pass require_hardware_rot via forged SANs");
        let rejs = strict_verifier.posture_rejections();
        assert_eq!(rejs.len(), 1);
        assert_eq!(rejs[0].peer_key, pk_b);
        assert_eq!(rejs[0].violation, PostureViolation::MissingPosture);
        assert_eq!(rejs[0].peer_rot, None);
        assert_eq!(rejs[0].peer_os, None);

        // Role-based policy also rejects SelfIssued fail-closed.
        let role_verifier = HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            Arc::clone(&auth),
            Arc::new(RwLock::new(
                PosturePolicy::permissive().with_required_role(CertRole::Hub),
            )),
            Arc::clone(&provider),
        );
        let _role_err = role_verifier
            .verify_client_cert(&bundle_b.cert_der, &[], unix_now())
            .expect_err("SelfIssued peer MUST fail required_role policy");

        // Permissive policy accepts SelfIssued, but after TLS 1.3 handshake cached peer_posture
        // MUST strip untrusted self-signed posture/roles/tags.
        let perm_verifier_a = Arc::new(HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            Arc::clone(&auth),
            Arc::new(RwLock::new(PosturePolicy::permissive())),
            Arc::clone(&provider),
        ));
        let auth_b = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_b
            .write()
            .expect("w")
            .upsert(pk_a, Some(bundle_a.spki_commit));
        let perm_verifier_b = Arc::new(HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            auth_b,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
            Arc::clone(&provider),
        ));
        let cli_cfg = test_client_cfg_with_bundle(&provider, &perm_verifier_a, &bundle_a);
        let srv_cfg = test_server_cfg_with_bundle(&provider, &perm_verifier_b, &bundle_b);
        let mut cli = rustls::ClientConnection::new(cli_cfg, sn_b).expect("cli");
        let mut srv = rustls::ServerConnection::new(srv_cfg).expect("srv");
        pump_tls_handshake(&mut cli, &mut srv).expect("permissive SelfIssued handshake");
        let recorded = perm_verifier_a
            .peer_posture(&pk_b)
            .expect("peer claims recorded after verify_sig");
        assert_eq!(recorded.posture, None, "SelfIssued posture MUST be stripped");
        assert!(recorded.roles.is_empty(), "SelfIssued roles MUST be stripped");
        assert!(recorded.tags.is_empty(), "SelfIssued tags MUST be stripped");
    }

    fn build_two_mesh_ca_fixture(
        mesh_a: MeshId,
        mesh_b: MeshId,
        now_s: u64,
    ) -> (
        hopak_pki::RootCa,
        hopak_pki::IssuingCa,
        hopak_pki::IssuingCa,
        Arc<TrustStore>,
    ) {
        use hopak_pki::{
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS, DEFAULT_ROOT_CA_LIFETIME_SECS, NameConstraintsSpec,
            PkiKeyPair, PkiSigAlg, RootCa,
        };

        let root = RootCa::new_root(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("root"),
            "Shared Official Root G1",
            now_s - 3600,
            DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .expect("root ca");
        let sub_a = root
            .issue_issuing_ca(
                PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("sub a"),
                "Mesh A Issuing CA",
                Some(&NameConstraintsSpec::for_mesh(mesh_a, Vec::new())),
                now_s - 600,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("sub a");
        let sub_b = root
            .issue_issuing_ca(
                PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("sub b"),
                "Mesh B Issuing CA",
                Some(&NameConstraintsSpec::for_mesh(mesh_b, Vec::new())),
                now_s - 600,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("sub b");
        let store = Arc::new(
            TrustStore::from_policy(&TrustPolicy::Explicit {
                roots_der: vec![root.cert_der().to_vec()],
            })
            .expect("store"),
        );
        (root, sub_a, sub_b, store)
    }

    #[test]
    fn owner_ca_cross_mesh_name_constraints_and_mesh_claim_mismatch_rejected() {
        use hopak_pki::SubjectAltName;

        let mesh_a = MeshId::from_bytes([0xA1; 32]);
        let mesh_b = MeshId::from_bytes([0xB2; 32]);
        let pk_victim = WgSecretKey::from_bytes(&[0x61; 32]).public_key();
        let seed_victim = QuicIdentitySeed::from_bytes(&[0x62; 32]);
        let spki_victim =
            derive_participant_spki_from_seed(&seed_victim, pk_victim, PqSig::MlDsa87).expect("spki");
        let now_s = unix_now().as_secs().saturating_sub(60);

        let (_root, sub_a, sub_b, store) = build_two_mesh_ca_fixture(mesh_a, mesh_b, now_s);
        let auth_b = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_b.write().expect("w").upsert(pk_victim, None);
        let verifier_b = HopakVerifier::new(
            CertMode::OwnerCa,
            PqSig::MlDsa87,
            Some(store),
            Some(mesh_b),
            Arc::new(RwLock::new(Vec::new())),
            auth_b,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
            pqc_test_provider(),
        );
        let sn_b = ServerName::try_from(peer_mesh_dns_name(pk_victim, mesh_b)).expect("sn b");

        // Attack 1: Mesh-A Sub-CA mints a leaf with Mesh-A DNS + victim peer + forged mesh_b URI.
        let rogue_from_a = sub_a
            .issue_operational_leaf(
                &spki_victim,
                "rogue-cross-mesh",
                &[SubjectAltName::Dns(peer_mesh_dns_name(pk_victim, mesh_a))],
                &LeafClaims::new().with_mesh_id(mesh_b).with_peer_key(pk_victim),
                LeafUsage::MutualPeerAuth,
                now_s,
                CERT_ROTATION_SECS,
            )
            .expect("rogue from A");
        let _err_cli = verifier_b
            .verify_client_cert(
                &CertificateDer::from(rogue_from_a.as_slice()),
                &[CertificateDer::from(sub_a.cert_der())],
                unix_now(),
            )
            .expect_err("Mesh-A leaf MUST be rejected on Mesh-B client auth via dNSName binding");
        let _err_srv = verifier_b
            .verify_server_cert(
                &CertificateDer::from(rogue_from_a.as_slice()),
                &[CertificateDer::from(sub_a.cert_der())],
                &sn_b,
                &[],
                unix_now(),
            )
            .expect_err("Mesh-A leaf MUST be rejected on Mesh-B server auth via dNSName binding");

        // Attack 2 & 3: Mesh-B DNS leaf missing urn:hopak:mesh or carrying wrong urn:hopak:mesh.
        for bad_claims in [
            LeafClaims::new().with_peer_key(pk_victim),
            LeafClaims::new().with_mesh_id(mesh_a).with_peer_key(pk_victim),
        ] {
            let bad_leaf = sub_b
                .issue_operational_leaf(
                    &spki_victim,
                    "bad-mesh-claim",
                    &[SubjectAltName::Dns(peer_mesh_dns_name(pk_victim, mesh_b))],
                    &bad_claims,
                    LeafUsage::MutualPeerAuth,
                    now_s,
                    CERT_ROTATION_SECS,
                )
                .expect("bad mesh leaf");
            let _err = verifier_b
                .verify_client_cert(
                    &CertificateDer::from(bad_leaf.as_slice()),
                    &[CertificateDer::from(sub_b.cert_der())],
                    unix_now(),
                )
                .expect_err("missing or mismatched urn:hopak:mesh MUST fail closed");
        }

        // Legitimate Mesh-B leaf passes both dNSName and urn:hopak:mesh checks.
        let valid_b = sub_b
            .issue_operational_leaf(
                &spki_victim,
                "valid-mesh-b",
                &[SubjectAltName::Dns(peer_mesh_dns_name(pk_victim, mesh_b))],
                &LeafClaims::new().with_mesh_id(mesh_b).with_peer_key(pk_victim),
                LeafUsage::MutualPeerAuth,
                now_s,
                CERT_ROTATION_SECS,
            )
            .expect("valid mesh b leaf");
        let _ok = verifier_b
            .verify_server_cert(
                &CertificateDer::from(valid_b.as_slice()),
                &[CertificateDer::from(sub_b.cert_der())],
                &sn_b,
                &[],
                unix_now(),
            )
            .expect("valid Mesh-B leaf must pass both dNSName and mesh_id claim checks");
    }

    fn mint_postured_owner_ca_leaf(
        issuing: &hopak_pki::IssuingCa,
        mesh: MeshId,
        pk: WgPublicKey,
        spki: &[u8],
        rot: HardwareRot,
        epoch: u64,
        now_s: u64,
    ) -> Vec<u8> {
        use hopak_pki::SubjectAltName;
        use hopak_proto::{AttestationLevel, CertRole, OsFamily, OsVersion, SecurityPosture};

        let mut posture = SecurityPosture::new(
            OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
            rot,
            if rot.is_hardware() {
                AttestationLevel::MeasuredBoot
            } else {
                AttestationLevel::SelfReported
            },
            epoch,
        );
        if rot.is_hardware() {
            posture = posture.with_attestation_digest([0x5A; 32]);
        }
        issuing
            .issue_operational_leaf(
                spki,
                "peer-leaf",
                &[SubjectAltName::Dns(peer_mesh_dns_name(pk, mesh))],
                &LeafClaims::new()
                    .with_mesh_id(mesh)
                    .with_peer_key(pk)
                    .with_role(CertRole::Hub)
                    .with_posture(posture),
                LeafUsage::MutualPeerAuth,
                now_s,
                CERT_ROTATION_SECS,
            )
            .expect("leaf")
    }

    fn owner_ca_test_bundle(
        root: &hopak_pki::RootCa,
        issuing: &hopak_pki::IssuingCa,
        mesh: MeshId,
        pk: WgPublicKey,
        seed: &QuicIdentitySeed,
        leaf: Vec<u8>,
    ) -> crate::certs::NodeCertBundle {
        let settings = QuinnSettings {
            cert_mode: CertMode::OwnerCa,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            participant_chain_der: vec![leaf, issuing.cert_der().to_vec()],
            ca_trust: TrustPolicy::Explicit {
                roots_der: vec![root.cert_der().to_vec()],
            },
            mesh_id: Some(mesh),
            ..QuinnSettings::default()
        };
        build_node_cert_with_seed(pk, seed, &settings).expect("bundle")
    }

    fn owner_ca_verifier_for_peer(
        store: Arc<TrustStore>,
        mesh: MeshId,
        peer: WgPublicKey,
        provider: Arc<CryptoProvider>,
    ) -> Arc<HopakVerifier> {
        let auth = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth.write().expect("w").upsert(peer, None);
        Arc::new(HopakVerifier::new(
            CertMode::OwnerCa,
            PqSig::MlDsa87,
            Some(store),
            Some(mesh),
            Arc::new(RwLock::new(Vec::new())),
            auth,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
            provider,
        ))
    }

    #[test]
    fn forged_certificate_verify_leaves_peer_posture_untouched() {
        let mesh = MeshId::from_bytes([0x77; 32]);
        let pk_a = WgSecretKey::from_bytes(&[0x71; 32]).public_key();
        let pk_b = WgSecretKey::from_bytes(&[0x72; 32]).public_key();
        let seed_a = QuicIdentitySeed::from_bytes(&[0x81; 32]);
        let seed_b = QuicIdentitySeed::from_bytes(&[0x82; 32]);
        let now_s = unix_now().as_secs().saturating_sub(60);

        let (root, issuing, _other, store) =
            build_two_mesh_ca_fixture(mesh, MeshId::from_bytes([0x78; 32]), now_s);
        let spki_a = derive_participant_spki_from_seed(&seed_a, pk_a, PqSig::MlDsa87).expect("spki a");
        let spki_b = derive_participant_spki_from_seed(&seed_b, pk_b, PqSig::MlDsa87).expect("spki b");

        let leaf_a = mint_postured_owner_ca_leaf(&issuing, mesh, pk_a, &spki_a, HardwareRot::Tpm2, 1, now_s);
        let leaf_b_ep1 =
            mint_postured_owner_ca_leaf(&issuing, mesh, pk_b, &spki_b, HardwareRot::Tpm2, 1, now_s);
        let leaf_b_ep9 =
            mint_postured_owner_ca_leaf(&issuing, mesh, pk_b, &spki_b, HardwareRot::Software, 9, now_s);

        let bundle_a = owner_ca_test_bundle(&root, &issuing, mesh, pk_a, &seed_a, leaf_a);
        let bundle_b_ep1 = owner_ca_test_bundle(&root, &issuing, mesh, pk_b, &seed_b, leaf_b_ep1);
        let wrong_bundle = build_node_cert_with_seed(
            pk_b,
            &QuicIdentitySeed::from_bytes(&[0x83; 32]),
            &QuinnSettings {
                cert_mode: CertMode::SelfIssued,
                ..QuinnSettings::default()
            },
        )
        .expect("wrong key bundle");

        let provider = pqc_test_provider();
        let verifier_a = owner_ca_verifier_for_peer(Arc::clone(&store), mesh, pk_b, Arc::clone(&provider));
        let verifier_b = owner_ca_verifier_for_peer(store, mesh, pk_a, Arc::clone(&provider));
        let sn_b = ServerName::try_from(peer_mesh_dns_name(pk_b, mesh)).expect("sn b");

        // Pre-CertificateVerify check alone MUST NOT populate peer_posture.
        let _ok = verifier_a
            .verify_server_cert(
                &CertificateDer::from(leaf_b_ep9.as_slice()),
                &[CertificateDer::from(issuing.cert_der())],
                &sn_b,
                &[],
                unix_now(),
            )
            .expect("pre-sig cert verify passes");
        assert!(verifier_a.peer_posture(&pk_b).is_none());

        let wrong_sk = provider
            .key_provider
            .load_private_key(rustls_pki_types::PrivateKeyDer::Pkcs8(
                wrong_bundle.pkcs8_der.clone_key(),
            ))
            .expect("wrong sk");
        let forged_ck = Arc::new(rustls::sign::CertifiedKey::new(
            vec![
                CertificateDer::from(leaf_b_ep9),
                CertificateDer::from(issuing.cert_der().to_vec()),
            ],
            wrong_sk,
        ));
        let cli_cfg_a = test_client_cfg_with_bundle(&provider, &verifier_a, &bundle_a);
        let build_forged_srv = |ck: Arc<rustls::sign::CertifiedKey>| {
            Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .expect("tls13")
                    .with_client_cert_verifier(Arc::<HopakVerifier>::clone(&verifier_b))
                    .with_cert_resolver(Arc::new(FixedCertResolver(ck))),
            )
        };

        let mut cli = rustls::ClientConnection::new(Arc::clone(&cli_cfg_a), sn_b.clone()).expect("cli");
        let mut forged_srv =
            rustls::ServerConnection::new(build_forged_srv(Arc::clone(&forged_ck))).expect("srv");
        let _err = pump_tls_handshake(&mut cli, &mut forged_srv).expect_err("forged sig must fail");
        assert!(verifier_a.peer_posture(&pk_b).is_none());

        let legit_srv_cfg = test_server_cfg_with_bundle(&provider, &verifier_b, &bundle_b_ep1);
        let mut cli2 = rustls::ClientConnection::new(Arc::clone(&cli_cfg_a), sn_b.clone()).expect("cli2");
        let mut legit_srv = rustls::ServerConnection::new(legit_srv_cfg).expect("legit srv");
        pump_tls_handshake(&mut cli2, &mut legit_srv).expect("legit handshake");
        assert_eq!(
            verifier_a
                .peer_posture(&pk_b)
                .and_then(|c| c.posture)
                .map(|p| (p.posture_epoch, p.rot)),
            Some((1, HardwareRot::Tpm2))
        );

        let mut cli3 = rustls::ClientConnection::new(cli_cfg_a, sn_b).expect("cli3");
        let mut forged_srv2 = rustls::ServerConnection::new(build_forged_srv(forged_ck)).expect("srv2");
        let _err2 = pump_tls_handshake(&mut cli3, &mut forged_srv2).expect_err("forged replay must fail");
        assert_eq!(
            verifier_a
                .peer_posture(&pk_b)
                .and_then(|c| c.posture)
                .map(|p| (p.posture_epoch, p.rot)),
            Some((1, HardwareRot::Tpm2)),
            "forged CertificateVerify MUST NOT overwrite existing verified peer_posture"
        );
    }

    #[test]
    fn posture_rejections_bounded_at_64_and_sorted_newest_first() {
        let verifier = HopakVerifier::new(
            CertMode::OwnerCa,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            Arc::new(RwLock::new(AuthorizedPeers::new(false))),
            Arc::new(RwLock::new(PosturePolicy::require_hardware_rot())),
            pqc_test_provider(),
        );
        for idx in 0_u64..70 {
            let mut key_bytes = [0_u8; 32];
            key_bytes[0] = u8::try_from(idx).expect("u8");
            key_bytes[1] = 0xAA;
            verifier.record_posture_rejection(PostureRejection {
                peer_key: WgPublicKey::from_bytes(key_bytes),
                violation: PostureViolation::NoHardwareRot {
                    got: HardwareRot::Software,
                },
                peer_rot: Some(HardwareRot::Software),
                peer_os: None,
                at_unix: 1_700_000_000 + idx,
            });
        }
        let rejs = verifier.posture_rejections();
        assert_eq!(rejs.len(), MAX_POSTURE_REJECTIONS);
        assert_eq!(rejs[0].at_unix, 1_700_000_069);
        assert_eq!(rejs[MAX_POSTURE_REJECTIONS - 1].at_unix, 1_700_000_006);
    }
}
