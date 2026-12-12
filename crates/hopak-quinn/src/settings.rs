//! Settings for the side-by-side backend selector and `hopak-quinn`'s PQC & X.509 modes.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hkdf::Hkdf;
pub use hopak_core::{
    BackendKind, CertMode, CongestionKind, DEFAULT_QUIC_PORT, DEFAULT_TCP_FALLBACK_PORT,
    DEFAULT_TCP_FALLBACK_SNI, PqKem, PqSig, SupportedProtocols, TcpFallbackMode,
};
pub use hopak_pki::{LeafClaims, TrustPolicy};
use hopak_proto::{CertRole, MeshId, PosturePolicy, SecurityPosture};
use hopak_trust::WgSecretKey;
use sha2::{Digest as _, Sha256, Sha384};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::QuinnError;

/// The length of a secret seed or SPKI commitment in bytes.
pub const SECRET_LEN: usize = 32;

/// Domain-separation label for `QuicSpkiCommit`.
const SPKI_COMMIT_LABEL: &[u8] = b"hopak/v1/quic-spki";
/// Domain-separation label for `CaSecretSeed` log fingerprints.
const FP_LABEL: &[u8] = b"hopak/v1/quic-ca-fp";
/// Domain-separation label for `QuicIdentitySeed` log fingerprints.
const IDENTITY_FP_LABEL: &[u8] = b"hopak/v2/quic-identity-fp";
/// HKDF-SHA384 salt deriving the X25519 WireGuard key from a never-exposed v2 master seed.
const MASTER_WG_SALT: &[u8] = b"hopak/v2/x25519-wg";
/// HKDF-SHA384 info deriving the X25519 WireGuard key from a v2 master seed.
const MASTER_WG_INFO: &[u8] = b"wg-secret";
/// HKDF-SHA384 salt deriving the independent post-quantum QUIC identity seed from a v2 master seed.
const MASTER_QUIC_SALT: &[u8] = b"hopak/v2/mldsa-quic";
/// HKDF-SHA384 info deriving the independent post-quantum QUIC identity seed from a v2 master seed.
const MASTER_QUIC_INFO: &[u8] = b"quic-identity-seed";

/// A 32-byte SHA-256 commitment over a participant's DER-encoded X.509 `SubjectPublicKeyInfo`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuicSpkiCommit([u8; SECRET_LEN]);

impl QuicSpkiCommit {
    /// Computes the commitment over `spki_der`.
    pub fn compute(spki_der: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SPKI_COMMIT_LABEL);
        hasher.update(spki_der);
        let digest: [u8; SECRET_LEN] = hasher.finalize().into();
        Self(digest)
    }

    /// Wraps raw 32-byte commitment bytes.
    pub const fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the 32 commitment bytes.
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Display for QuicSpkiCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for QuicSpkiCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QuicSpkiCommit({self})")
    }
}

impl From<hopak_proto::QuicSpkiCommit> for QuicSpkiCommit {
    fn from(commit: hopak_proto::QuicSpkiCommit) -> Self {
        Self(*commit.as_bytes())
    }
}

impl From<QuicSpkiCommit> for hopak_proto::QuicSpkiCommit {
    fn from(commit: QuicSpkiCommit) -> Self {
        Self::from_bytes(*commit.as_bytes())
    }
}

/// Secret 32-byte seed of an offline Owner Root CA (`ML-DSA`).
///
/// Wipes itself on drop and never formats its secret bytes in `Debug`.
pub struct CaSecretSeed(Zeroizing<[u8; SECRET_LEN]>);

impl CaSecretSeed {
    /// Wraps a 32-byte random seed.
    pub fn from_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// Exposes the raw seed bytes exclusively for `ML-DSA` keypair derivation.
    pub(crate) fn expose_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for CaSecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hasher = Sha256::new();
        hasher.update(FP_LABEL);
        hasher.update(self.0.as_slice());
        let digest = hasher.finalize();
        write!(f, "CaSecretSeed(#")?;
        for byte in digest.iter().take(4) {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

const _: () = {
    const fn wipes<T: ZeroizeOnDrop>() {}
    wipes::<Zeroizing<[u8; SECRET_LEN]>>();
    assert!(
        std::mem::needs_drop::<CaSecretSeed>(),
        "CaSecretSeed must wipe itself on drop"
    );
};

/// Independent 32-byte post-quantum signing identity seed for a node's `ML-DSA` QUIC certificate
/// (`CRYPTO-01`).
///
/// Never exposes a classical elliptic-curve public point derived from its bytes, ensuring that a
/// quantum adversary breaking a node's public `X25519` [`WgSecretKey`] learns zero information
/// about the node's `ML-DSA-87`/`ML-DSA-65` private key. Wipes itself on drop and redacts `Debug`
/// output to a 4-byte domain-separated fingerprint.
pub struct QuicIdentitySeed(Zeroizing<[u8; SECRET_LEN]>);

impl QuicIdentitySeed {
    /// Wraps a 32-byte independent CSPRNG seed.
    pub fn from_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// Generates a fresh 32-byte seed from the OS cryptographic RNG (`aws-lc-rs`).
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Crypto`] if OS randomness generation fails.
    pub fn generate() -> Result<Self, QuinnError> {
        let mut raw = Zeroizing::new([0_u8; SECRET_LEN]);
        aws_lc_rs::rand::fill(raw.as_mut_slice()).map_err(|_err| QuinnError::Crypto {
            what: "QUIC ML-DSA identity seed",
        })?;
        Ok(Self(raw))
    }

    /// One-way splits a never-exposed 32-byte master seed via `HKDF-SHA384` into an independent
    /// classical [`WgSecretKey`] and post-quantum [`QuicIdentitySeed`].
    ///
    /// Because `HKDF-SHA384` provides 192-bit quantum preimage resistance against Grover's
    /// algorithm, recovering the `X25519` [`WgSecretKey`] via Shor's algorithm reveals zero
    /// information about `master_seed` or the returned [`QuicIdentitySeed`].
    ///
    /// # Errors
    ///
    /// Returns [`QuinnError::Crypto`] if `HKDF-SHA384` expansion fails.
    pub fn derive_from_master(master_seed: &[u8; SECRET_LEN]) -> Result<(WgSecretKey, Self), QuinnError> {
        let mut wg_bytes = Zeroizing::new([0_u8; SECRET_LEN]);
        Hkdf::<Sha384>::new(Some(MASTER_WG_SALT), master_seed)
            .expand(MASTER_WG_INFO, wg_bytes.as_mut_slice())
            .map_err(|_err| QuinnError::Crypto {
                what: "master-seed X25519 key derivation",
            })?;

        let mut quic_bytes = Zeroizing::new([0_u8; SECRET_LEN]);
        Hkdf::<Sha384>::new(Some(MASTER_QUIC_SALT), master_seed)
            .expand(MASTER_QUIC_INFO, quic_bytes.as_mut_slice())
            .map_err(|_err| QuinnError::Crypto {
                what: "master-seed ML-DSA identity seed derivation",
            })?;

        Ok((WgSecretKey::from_bytes(&wg_bytes), Self(quic_bytes)))
    }

    /// Clones the secret seed explicitly without implementing `Copy` or silent `Clone`.
    #[must_use]
    pub fn clone_secret(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }

    /// Exposes the raw seed bytes exclusively for `ML-DSA` keypair derivation.
    pub(crate) fn expose_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for QuicIdentitySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hasher = Sha256::new();
        hasher.update(IDENTITY_FP_LABEL);
        hasher.update(self.0.as_slice());
        let digest = hasher.finalize();
        write!(f, "QuicIdentitySeed(#")?;
        for byte in digest.iter().take(4) {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

const _: () = {
    const fn wipes<T: ZeroizeOnDrop>() {}
    wipes::<Zeroizing<[u8; SECRET_LEN]>>();
    assert!(
        std::mem::needs_drop::<QuicIdentitySeed>(),
        "QuicIdentitySeed must wipe itself on drop"
    );
};

/// Public X.509 DER material configured on a mesh node when [`CertMode::OwnerCa`] is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCaMaterial {
    /// DER-encoded X.509 v3 Root CA certificate trusted for this mesh.
    pub root_ca_cert_der: Vec<u8>,
    /// DER-encoded X.509 v3 participant leaf certificate signed by the Owner Root CA for this node.
    pub participant_cert_der: Vec<u8>,
}

/// Default duration an outbound UDP flow may go unanswered before automatic TCP/443 failover
/// triggers (`designs/tcp-443-fallback.md` §3).
pub const DEFAULT_TCP_FAILOVER_TIMEOUT: Duration = Duration::from_secs(2);

/// Default interval between dual-sent UDP recovery probes while a peer runs on TCP/443 fallback
/// (`designs/tcp-443-fallback.md` §3).
pub const DEFAULT_UDP_RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// Active physical transport carrier currently carrying a peer's encrypted QUIC datagrams.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerCarrier {
    /// Primary UDP carrier (`sendmmsg`/`recvmmsg`).
    #[default]
    Udp,
    /// Fallback TLS 1.3 + HTTP/1.1 Upgrade over TCP/443 carrier.
    Tcp,
}

impl PeerCarrier {
    /// Canonical lowercase carrier name for status and structured logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

impl fmt::Display for PeerCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for automatic UDP-to-TCP/443 TLS 1.3 fallback (`designs/tcp-443-fallback.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFallbackSettings {
    /// Failover policy (`Auto`, `Off`, or `Force`). Defaults to [`TcpFallbackMode::Off`] in
    /// [`QuinnSettings::default`] so pure-UDP tests never open TCP sockets unless opted in.
    pub mode: TcpFallbackMode,
    /// Target remote TCP port dialed when failing over a peer from UDP (default `443`).
    pub port: u16,
    /// Optional local TCP port on which this node accepts inbound TLS 1.3 fallback connections
    /// (`Some(0)` chooses an ephemeral OS port; `None` disables the listener on client-only nodes).
    pub listen_port: Option<u16>,
    /// When `true` and binding `listen_port` fails with `AddrInUse` or `PermissionDenied`, log a
    /// warning and continue with UDP + outbound TCP dialing instead of failing `configure`.
    pub listen_best_effort: bool,
    /// TLS SNI and HTTP `Host` header presented on outer TCP/443 fallback connections.
    pub sni: String,
    /// Unanswered UDP duration before [`TcpFallbackMode::Auto`] dials TCP/443.
    pub failover_timeout: Duration,
    /// Interval between UDP recovery probes while a peer is active on TCP/443 in `Auto` mode.
    pub udp_probe_interval: Duration,
}

impl Default for TcpFallbackSettings {
    fn default() -> Self {
        Self {
            mode: TcpFallbackMode::Off,
            port: DEFAULT_TCP_FALLBACK_PORT,
            listen_port: None,
            listen_best_effort: false,
            sni: DEFAULT_TCP_FALLBACK_SNI.to_owned(),
            failover_timeout: DEFAULT_TCP_FAILOVER_TIMEOUT,
            udp_probe_interval: DEFAULT_UDP_RECOVERY_PROBE_INTERVAL,
        }
    }
}

/// Live observability snapshot of the TCP/443 fallback carrier inside [`crate::QuinnBackend`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TcpFallbackStats {
    /// Local TCP listener address if this node is accepting inbound TCP/443 fallback connections.
    pub listen_addr: Option<SocketAddr>,
    /// Number of peers currently routed over TCP/443 fallback.
    pub active_peers: usize,
    /// Total times a peer switched from UDP to TCP/443 fallback.
    pub failover_switches: u64,
    /// Total times a peer recovered hitlessly from TCP/443 back to UDP.
    pub udp_recoveries: u64,
    /// Total unauthenticated HTTP/TLS probes answered with the `404 Not Found` decoy.
    pub decoy_responses: u64,
    /// Total rejected upgrade/handshake attempts (timeout, TLS error, bad token, replay).
    pub rejected_upgrades: u64,
}

/// Complete configuration of a [`crate::QuinnBackend`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuinnSettings {
    /// Participant certificate issuance and verification mode (`self-issued` or `owner-ca`).
    pub cert_mode: CertMode,
    /// Post-quantum TLS 1.3 key-exchange group.
    pub pq_kem: PqKem,
    /// Post-quantum X.509 & TLS 1.3 signature algorithm.
    pub pq_sig: PqSig,
    /// Outer QUIC congestion controller.
    pub congestion: CongestionKind,
    /// Required certificate chain material when `cert_mode` is [`CertMode::OwnerCa`] in legacy
    /// single-root configurations.
    pub owner_ca: Option<OwnerCaMaterial>,
    /// Ordered DER certificate chain `[leaf_der, intermediate_der, ...]` presented in
    /// [`CertMode::OwnerCa`] for 3-tier `Root -> Intermediate -> Leaf` deployments. Takes
    /// precedence over `owner_ca.participant_cert_der` when non-empty.
    pub participant_chain_der: Vec<Vec<u8>>,
    /// Plural Root CA trust policy enforced in [`CertMode::OwnerCa`]. Defaults to
    /// [`TrustPolicy::OfficialOnly`] (compiled-in Hopak Root CAs `G1`, `G2`, `E1`), falling back
    /// to `owner_ca.root_ca_cert_der` only when `owner_ca` supplies a non-empty legacy root.
    pub ca_trust: TrustPolicy,
    /// Optional mesh identifier enforced on peer certificates in [`CertMode::OwnerCa`] (`Option C`
    /// Dual-Lock / Name-Constrained Mesh Sub-CA mode).
    pub mesh_id: Option<MeshId>,
    /// Optional DER-encoded RFC 5280 X.509 v2 CRLs signed by trusted Root or Intermediate CAs and
    /// enforced across the entire certificate chain during [`CertMode::OwnerCa`] mTLS handshakes.
    pub owner_ca_crls: Vec<Vec<u8>>,
    /// Local IP address on which the backend binds its UDP socket (`::` dual-stack by default, or
    /// `127.0.0.1` in isolated loopback tests).
    pub bind_ip: IpAddr,
    /// Automatic UDP-to-TCP/443 TLS 1.3 fallback carrier settings.
    pub tcp_fallback: TcpFallbackSettings,
    /// Legacy opt-in allowing unpinned [`CertMode::SelfIssued`] peers to bind their SPKI on first
    /// session (`TOFU`). Defaults to `false` (fail-closed, `CRYPTO-02`); MUST remain `false` in
    /// production so every `SelfIssued` peer requires an explicit [`QuicSpkiCommit`] pin.
    pub allow_unpinned_self_issued_tofu: bool,
    /// Require a Tier-1 Issuing CA intermediate between Root CA and leaf (`true` by default;
    /// rejects direct `Root -> Leaf` shortcuts). Set to `false` only for legacy 2-tier
    /// [`OwnerCaMaterial`] fixtures.
    pub require_three_tier: bool,
    /// Per-participant Security Posture Verification (SPV) and certificate-`AuthZ` preferences
    /// evaluated on every peer certificate during TLS 1.3 handshake and live session re-checks.
    pub posture_policy: PosturePolicy,
    /// Local device's reported [`SecurityPosture`] (OS version, hardware `RoT`, attestation
    /// level, epoch) stamped into local certificates and CSRs when available.
    pub local_posture: Option<SecurityPosture>,
}

impl QuinnSettings {
    /// Requires every peer certificate to carry `role` (`urn:hopak:role:<role>`), in addition to any
    /// roles already required by [`Self::posture_policy`].
    ///
    /// Roles are only trusted from CA-issued leaves: in [`CertMode::SelfIssued`] the verifier
    /// evaluates policy against empty roles, so a required role rejects every `SelfIssued` peer
    /// (fail-closed). Use this with [`CertMode::OwnerCa`].
    #[must_use]
    pub fn with_required_peer_role(mut self, role: CertRole) -> Self {
        self.posture_policy.required_roles.insert(role);
        self
    }

    /// Opt-in interface scope for the mesh device (`hpk0`): only peers whose leaf carries
    /// [`CertRole::Hub`] may connect, so a compromised `Spoke` certificate cannot pose as a hub.
    #[must_use]
    pub fn for_mesh_interface(self) -> Self {
        self.with_required_peer_role(CertRole::Hub)
    }

    /// Opt-in interface scope for the spoke-gateway device (`hpk-gw0`): only peers whose leaf
    /// carries [`CertRole::Spoke`] may connect as inbound clients.
    #[must_use]
    pub fn for_gateway_interface(self) -> Self {
        self.with_required_peer_role(CertRole::Spoke)
    }

    /// Opt-in scope for a spoke dialing its gateway: the dialed hub's leaf must carry
    /// [`CertRole::Gateway`].
    #[must_use]
    pub fn for_spoke_client(self) -> Self {
        self.with_required_peer_role(CertRole::Gateway)
    }
}

impl Default for QuinnSettings {
    fn default() -> Self {
        Self {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            congestion: CongestionKind::Unconstrained,
            owner_ca: None,
            participant_chain_der: Vec::new(),
            ca_trust: TrustPolicy::OfficialOnly,
            mesh_id: None,
            owner_ca_crls: Vec::new(),
            bind_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            tcp_fallback: TcpFallbackSettings::default(),
            allow_unpinned_self_issued_tofu: false,
            require_three_tier: true,
            posture_policy: PosturePolicy::permissive(),
            local_posture: None,
        }
    }
}
