//! Hardcoded official Hopak Root CA trust store (`OFFICIAL_ROOT_CAS`), guarded custom root
//! directory loader (`/etc/hopak/trusted-roots.d`), and 3-tier X.509 chain + CRL verifier.

use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use hopak_proto::{MeshId, PosturePolicy};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy, anchor_from_trusted_cert,
};

use crate::alg::{PkiSigAlg, WEBPKI_COMPAT_ALGS, WEBPKI_PKI_ALGS};
use crate::ca::{CERT_MAX_LIFETIME_SECS, LeafUsage, cert_sha256_hex};
use crate::claims::{LeafClaims, extract_leaf_claims};
use crate::der::{
    decode_pem_blocks, extract_basic_constraints, has_critical_name_constraints, verify_cert_validity_window,
};
use crate::error::{ChainVerifyError, PkiError};

/// Default Linux directory scanned for guarded custom Root CA certificates when explicitly opted in.
pub const DEFAULT_CUSTOM_ROOTS_DIR: &str = "/etc/hopak/trusted-roots.d";

/// Maximum file size permitted for a custom Root CA certificate file (64 KiB).
const MAX_CUSTOM_ROOT_FILE_BYTES: u64 = 64 * 1024;
/// Maximum number of custom Root CA certificates loaded from a guarded directory.
const MAX_CUSTOM_ROOTS: usize = 32;

/// Compiled-in Hopak Primary Post-Quantum Root CA (`ML-DSA-87`, `CN=Hopak Root CA G1`).
pub const HOPAK_ROOT_G1_MLDSA87_DER: &[u8] = include_bytes!("../roots/hopak-root-g1-mldsa87.der");
/// Compiled-in Hopak Backup Post-Quantum Root CA (`ML-DSA-87`, `CN=Hopak Root CA G2`).
pub const HOPAK_ROOT_G2_MLDSA87_DER: &[u8] = include_bytes!("../roots/hopak-root-g2-mldsa87.der");
/// Compiled-in Hopak Classical Root CA (`ECDSA P-521 + SHA-512`, `CN=Hopak Classical Root CA E1`).
pub const HOPAK_ROOT_E1_P521_DER: &[u8] = include_bytes!("../roots/hopak-root-e1-p521.der");

/// Metadata describing one compiled-in official Hopak Root CA certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficialRootInfo {
    /// Stable filename/CLI slug (e.g. `"hopak-root-g1-mldsa87"`).
    pub id: &'static str,
    /// X.509 `CommonName` of the Root CA.
    pub common_name: &'static str,
    /// Human-readable root label.
    pub label: &'static str,
    /// Cryptographic signature suite of the root.
    pub alg: PkiSigAlg,
    /// Raw X.509 v3 DER bytes compiled into the Hopak binary.
    pub cert_der: &'static [u8],
}

/// Complete set of trusted Hopak Root CAs compiled directly into the binary source code:
/// two independent `ML-DSA-87` roots (primary + cold backup) and one `ECDSA P-521 + SHA-512` root.
pub static OFFICIAL_ROOT_CAS: &[OfficialRootInfo; 3] = &[
    OfficialRootInfo {
        id: "hopak-root-g1-mldsa87",
        common_name: "Hopak Root CA G1",
        label: "Hopak Root CA G1 (ML-DSA-87)",
        alg: PkiSigAlg::MlDsa87,
        cert_der: HOPAK_ROOT_G1_MLDSA87_DER,
    },
    OfficialRootInfo {
        id: "hopak-root-g2-mldsa87",
        common_name: "Hopak Root CA G2",
        label: "Hopak Root CA G2 (ML-DSA-87 Backup)",
        alg: PkiSigAlg::MlDsa87,
        cert_der: HOPAK_ROOT_G2_MLDSA87_DER,
    },
    OfficialRootInfo {
        id: "hopak-root-e1-p521",
        common_name: "Hopak Classical Root CA E1",
        label: "Hopak Classical Root CA E1 (ECDSA P-521)",
        alg: PkiSigAlg::EcdsaP521Sha512,
        cert_der: HOPAK_ROOT_E1_P521_DER,
    },
];

/// Policy governing which Root CA certificates a Hopak daemon, CLI, or client trusts.
///
/// Defaults strictly to [`Self::OfficialOnly`] so dropping files into
/// `/etc/hopak/trusted-roots.d` has zero effect unless an administrator explicitly opts in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TrustPolicy {
    /// Trust only the compiled-in [`OFFICIAL_ROOT_CAS`] (default).
    #[default]
    OfficialOnly,
    /// Trust [`OFFICIAL_ROOT_CAS`] plus guarded custom root certificates in `dir`.
    OfficialPlusCustom {
        /// Directory holding root-owned `.crt`, `.pem`, or `.der` files.
        dir: PathBuf,
        /// Require `uid == 0` ownership on Unix (`true` in production daemons; configurable in
        /// unprivileged unit tests).
        require_root_owner: bool,
    },
    /// Trust *only* guarded custom root certificates in `dir` (air-gapped sovereign deployments).
    CustomOnly {
        /// Directory holding root-owned `.crt`, `.pem`, or `.der` files.
        dir: PathBuf,
        /// Require `uid == 0` ownership on Unix.
        require_root_owner: bool,
    },
    /// Explicit in-memory DER root list (used by tests, iOS custom pin sets, or CLI `--ca-cert`).
    Explicit {
        /// DER-encoded Root CA certificates.
        roots_der: Vec<Vec<u8>>,
    },
}

impl TrustPolicy {
    /// Canonical policy mode name for `hopak status` and `hopak doctor`.
    pub const fn mode_name(&self) -> &'static str {
        match self {
            Self::OfficialOnly => "official-only",
            Self::OfficialPlusCustom { .. } => "official+custom",
            Self::CustomOnly { .. } => "custom-only",
            Self::Explicit { .. } => "explicit",
        }
    }

    /// Whether non-default custom roots are enabled.
    pub const fn uses_custom_roots(&self) -> bool {
        !matches!(self, Self::OfficialOnly)
    }
}

/// Validated multi-root X.509 trust store supporting 3-tier chain verification (`Root ->
/// Intermediate -> Leaf`), `NameConstraints`, and multi-tier RFC 5280 CRL enforcement.
#[derive(Debug, Clone)]
pub struct TrustStore {
    mode: &'static str,
    roots_der: Vec<CertificateDer<'static>>,
    custom_fingerprints: Vec<String>,
    allow_p256_leaves: bool,
    require_three_tier: bool,
    require_issuing_ca_name_constraints: bool,
}

impl TrustStore {
    /// Builds a [`TrustStore`] containing only the compiled-in [`OFFICIAL_ROOT_CAS`].
    pub fn official() -> Result<Self, PkiError> {
        Self::from_policy(&TrustPolicy::OfficialOnly)
    }

    /// Builds a [`TrustStore`] from `policy`, enforcing filesystem ownership/permission checks on
    /// any custom root directory and validating every anchor with `rustls-webpki`.
    pub fn from_policy(policy: &TrustPolicy) -> Result<Self, PkiError> {
        let mut roots_der = Vec::new();
        let mut custom_fingerprints = Vec::new();

        match policy {
            TrustPolicy::OfficialOnly => {
                for root in OFFICIAL_ROOT_CAS {
                    validate_anchor_der(root.cert_der)?;
                    roots_der.push(CertificateDer::from(root.cert_der.to_vec()));
                }
            }
            TrustPolicy::OfficialPlusCustom {
                dir,
                require_root_owner,
            } => {
                for root in OFFICIAL_ROOT_CAS {
                    validate_anchor_der(root.cert_der)?;
                    roots_der.push(CertificateDer::from(root.cert_der.to_vec()));
                }
                let custom = load_guarded_custom_roots(dir, *require_root_owner)?;
                for cert in custom {
                    custom_fingerprints.push(cert_sha256_hex(&cert));
                    roots_der.push(CertificateDer::from(cert));
                }
            }
            TrustPolicy::CustomOnly {
                dir,
                require_root_owner,
            } => {
                let custom = load_guarded_custom_roots(dir, *require_root_owner)?;
                if custom.is_empty() {
                    return Err(PkiError::InvalidInput {
                        message: format!(
                            "custom-only trust mode requires at least one root certificate in {}",
                            dir.display()
                        ),
                    });
                }
                for cert in custom {
                    custom_fingerprints.push(cert_sha256_hex(&cert));
                    roots_der.push(CertificateDer::from(cert));
                }
            }
            TrustPolicy::Explicit { roots_der: raw } => {
                if raw.is_empty() {
                    return Err(PkiError::InvalidInput {
                        message: "Explicit TrustStore requires at least one root certificate".to_owned(),
                    });
                }
                for cert in raw {
                    validate_anchor_der(cert)?;
                    custom_fingerprints.push(cert_sha256_hex(cert));
                    roots_der.push(CertificateDer::from(cert.clone()));
                }
            }
        }

        Ok(Self {
            mode: policy.mode_name(),
            roots_der,
            custom_fingerprints,
            allow_p256_leaves: false,
            require_three_tier: true,
            require_issuing_ca_name_constraints: false,
        })
    }

    /// Enables compatibility verification for `ECDSA P-256 + SHA-256` leaf certificates (e.g.,
    /// Apple Secure Enclave hardware-bound client leaves or v1 migration).
    #[must_use]
    pub const fn with_p256_leaf_compat(mut self, allow: bool) -> Self {
        self.allow_p256_leaves = allow;
        self
    }

    /// Configures whether a Tier-1 Issuing CA intermediate is strictly required between Root CA
    /// and leaf (`true` by default; `false` permits legacy 2-tier `OwnerCaSigner` test fixtures).
    #[must_use]
    pub const fn with_require_three_tier(mut self, require: bool) -> Self {
        self.require_three_tier = require;
        self
    }

    /// Builds a strict [`TrustStore`] over the compiled-in [`OFFICIAL_ROOT_CAS`] that additionally
    /// requires every presented Tier-1 Issuing CA to carry a critical `NameConstraints` extension
    /// (see [`Self::with_require_issuing_ca_name_constraints`]).
    pub fn official_strict() -> Result<Self, PkiError> {
        Ok(Self::official()?.with_require_issuing_ca_name_constraints(true))
    }

    /// Requires every intermediate (Tier-1 Issuing CA) in a verified chain to carry a critical
    /// `NameConstraints` extension (`OID 2.5.29.30`, RFC 5280 §4.2.1.10), so a compromised
    /// delegated Issuing CA can never mint leaves outside its own mesh namespace.
    ///
    /// Defaults to `false` so legacy fixtures without constraints keep verifying; production
    /// strict deployments enable it (or use [`Self::official_strict`]).
    #[must_use]
    pub const fn with_require_issuing_ca_name_constraints(mut self, require: bool) -> Self {
        self.require_issuing_ca_name_constraints = require;
        self
    }

    /// Returns `true` when this store trusts exclusively the software-embedded [`OFFICIAL_ROOT_CAS`].
    pub fn is_official_embedded_only(&self) -> bool {
        self.mode == TrustPolicy::OfficialOnly.mode_name() && self.custom_fingerprints.is_empty()
    }

    /// Policy mode name (`"official-only"`, `"official+custom"`, `"custom-only"`, `"explicit"`).
    pub const fn mode(&self) -> &'static str {
        self.mode
    }

    /// Trusted Root CA DER certificates in this store.
    pub fn roots_der(&self) -> &[CertificateDer<'static>] {
        &self.roots_der
    }

    /// Uppercase SHA-256 hex fingerprints of all non-official/custom roots active in this store.
    pub fn custom_root_fingerprints(&self) -> &[String] {
        &self.custom_fingerprints
    }

    /// Verifies `end_entity` and `intermediates` against this multi-root `TrustStore` at `now`:
    ///
    /// 1. Enforces mandatory `<= 360-day` leaf certificate lifetime (`CERT_MAX_LIFETIME_SECS`).
    /// 2. Validates the full X.509 chain (`Root -> Intermediate(s) -> Leaf`), critical
    ///    `BasicConstraints` (`pathLenConstraint`), and critical `NameConstraints`.
    /// 3. Enforces multi-tier RFC 5280 CRLs with **`RevocationCheckDepth::Chain`** and
    ///    `ExpirationPolicy::Enforce` so revoking *either* an Intermediate CA (via a Root CRL) *or*
    ///    a leaf certificate (via an Intermediate/Root CRL) immediately rejects the handshake,
    ///    while rejecting forged or completely unrelated CRL sets.
    /// 4. Optionally checks `expected_server_name` (`dNSName` / `iPAddress`).
    pub fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        crl_ders: &[Vec<u8>],
        usage: LeafUsage,
        expected_server_name: Option<&ServerName<'_>>,
        now: UnixTime,
    ) -> Result<(), PkiError> {
        // Never permit a CA certificate (Root or Issuing CA) to be presented directly as an
        // operational leaf certificate.
        let (leaf_is_ca, _) = extract_basic_constraints(end_entity.as_ref())?;
        if leaf_is_ca {
            return Err(PkiError::Chain {
                kind: ChainVerifyError::CaCertUsedAsLeaf,
            });
        }
        verify_cert_validity_window(end_entity.as_ref(), now.as_secs(), CERT_MAX_LIFETIME_SECS)
            .map_err(|reason| PkiError::Validity { reason })?;

        // Enforce mandatory 3-tier `Root -> Issuing CA -> Leaf` hierarchy by default (rejecting
        // direct `Root -> Leaf` shortcuts).
        if self.require_three_tier && intermediates.is_empty() {
            return Err(PkiError::Chain {
                kind: ChainVerifyError::MissingIssuingCa,
            });
        }
        for inter in intermediates {
            let (inter_is_ca, _) = extract_basic_constraints(inter.as_ref())?;
            if !inter_is_ca {
                return Err(PkiError::Chain {
                    kind: ChainVerifyError::BadEncoding,
                });
            }
            if self.require_issuing_ca_name_constraints && !has_critical_name_constraints(inter.as_ref())? {
                return Err(PkiError::Chain {
                    kind: ChainVerifyError::NameConstraintViolation,
                });
            }
        }

        let anchors: Vec<TrustAnchor<'_>> = self
            .roots_der
            .iter()
            .map(anchor_from_trusted_cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_err| PkiError::Chain {
                kind: ChainVerifyError::BadEncoding,
            })?;

        let ee = EndEntityCert::try_from(end_entity).map_err(|_err| PkiError::Chain {
            kind: ChainVerifyError::BadEncoding,
        })?;

        let parsed_crls: Vec<CertRevocationList<'_>> = crl_ders
            .iter()
            .map(|der| BorrowedCertRevocationList::from_der(der).map(CertRevocationList::Borrowed))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_err| PkiError::Chain {
                kind: ChainVerifyError::InvalidOrMissingCrl,
            })?;
        let crl_refs: Vec<&CertRevocationList<'_>> = parsed_crls.iter().collect();

        let algs = if self.allow_p256_leaves {
            WEBPKI_COMPAT_ALGS
        } else {
            WEBPKI_PKI_ALGS
        };

        let usages: &[KeyUsage] = match usage {
            LeafUsage::ServerAuth => &[KeyUsage::server_auth()],
            LeafUsage::ClientAuth => &[KeyUsage::client_auth()],
            LeafUsage::MutualPeerAuth => &[KeyUsage::server_auth(), KeyUsage::client_auth()],
        };

        for ku in usages {
            let rev_opts = if crl_refs.is_empty() {
                None
            } else {
                let builder = RevocationOptionsBuilder::new(&crl_refs).map_err(|_err| PkiError::Chain {
                    kind: ChainVerifyError::InvalidOrMissingCrl,
                })?;
                // Allow missing CRLs at an offline tier (so an air-gapped Root CA does not need a
                // weekly CRL when an Intermediate CRL is present, and vice-versa), while verifying
                // below that at least one provided CRL is authoritative for an issuer on the
                // verified path!
                Some(
                    builder
                        .with_depth(RevocationCheckDepth::Chain)
                        .with_status_policy(UnknownStatusPolicy::Allow)
                        .with_expiration_policy(ExpirationPolicy::Enforce)
                        .build(),
                )
            };

            let verified_path = ee
                .verify_for_usage(algs, &anchors, intermediates, now, *ku, rev_opts, None)
                .map_err(|err| map_webpki_error(&err))?;

            if !crl_refs.is_empty() {
                let anchor_subject = verified_path.anchor().subject.as_ref();
                let matched_any = crl_refs.iter().any(|crl| {
                    crl.issuer() == anchor_subject
                        || verified_path
                            .intermediate_certificates()
                            .any(|inter| crl.issuer() == inter.subject())
                });
                if !matched_any {
                    return Err(PkiError::Chain {
                        kind: ChainVerifyError::InvalidOrMissingCrl,
                    });
                }
            }
        }

        if let Some(server_name) = expected_server_name {
            ee.verify_is_valid_for_subject_name(server_name)
                .map_err(|_err| PkiError::Chain {
                    kind: ChainVerifyError::NotValidForName,
                })?;
        }

        Ok(())
    }

    /// Full verification seam combining [`Self::verify_chain`] (3-tier chain, embedded/configured
    /// roots, `<= 360d` lifetime, `NameConstraints`, EKU, and `RevocationCheckDepth::Chain` CRLs)
    /// with structured `AuthN`/`AuthZ` + SPV [`LeafClaims`] extraction and [`PosturePolicy`]
    /// evaluation.
    #[expect(
        clippy::too_many_arguments,
        reason = "single authoritative chain + claims + SPV verification call"
    )]
    pub fn verify_chain_with_claims(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        crl_ders: &[Vec<u8>],
        usage: LeafUsage,
        expected_server_name: Option<&ServerName<'_>>,
        expected_mesh: Option<MeshId>,
        posture_policy: &PosturePolicy,
        now: UnixTime,
    ) -> Result<LeafClaims, PkiError> {
        self.verify_chain(
            end_entity,
            intermediates,
            crl_ders,
            usage,
            expected_server_name,
            now,
        )?;
        let claims = extract_leaf_claims(end_entity.as_ref())?;
        if let Some(want_mesh) = expected_mesh
            && claims.mesh_id != Some(want_mesh)
        {
            return Err(PkiError::Chain {
                kind: ChainVerifyError::NotValidForName,
            });
        }
        claims.evaluate_policy(posture_policy)?;
        Ok(claims)
    }
}

fn validate_anchor_der(cert_der: &[u8]) -> Result<(), PkiError> {
    let cert_ref = CertificateDer::from(cert_der);
    let _anchor = anchor_from_trusted_cert(&cert_ref).map_err(|_err| PkiError::Certificate {
        what: "root certificate DER failed webpki TrustAnchor validation",
    })?;
    Ok(())
}

fn map_webpki_error(err: &webpki::Error) -> PkiError {
    let kind = match err {
        webpki::Error::CertRevoked => ChainVerifyError::Revoked,
        webpki::Error::CertExpired { .. } => ChainVerifyError::CertExpired,
        webpki::Error::CertNotValidYet { .. } => ChainVerifyError::CertNotValidYet,
        webpki::Error::CrlExpired { .. } => ChainVerifyError::CrlExpired,
        webpki::Error::UnknownRevocationStatus
        | webpki::Error::InvalidCrlSignatureForPublicKey
        | webpki::Error::UnsupportedCrlSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedCrlSignatureAlgorithmForPublicKeyContext(_)
        | webpki::Error::IssuerNotCrlSigner => ChainVerifyError::InvalidOrMissingCrl,
        webpki::Error::NameConstraintViolation => ChainVerifyError::NameConstraintViolation,
        webpki::Error::UnknownIssuer => ChainVerifyError::UnknownIssuer,
        webpki::Error::CertNotValidForName(_) => ChainVerifyError::NotValidForName,
        _ => ChainVerifyError::BadEncoding,
    };
    PkiError::Chain { kind }
}

/// Loads custom Root CA `.crt`/`.pem`/`.der` files from `dir` with strict symlink, ownership,
/// world/group-writable, and byte-size checks.
pub fn load_guarded_custom_roots(dir: &Path, require_root_owner: bool) -> Result<Vec<Vec<u8>>, PkiError> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(PkiError::Io {
                path: dir.to_path_buf(),
                source: Box::new(source),
            });
        }
    };
    if !dir_meta.file_type().is_dir() {
        return Err(PkiError::UntrustedRootFile {
            path: dir.to_path_buf(),
            reason: "custom roots path must be a real directory (not a symlink or file)",
        });
    }
    check_unix_security(&dir_meta, dir, require_root_owner)?;

    let mut paths: Vec<PathBuf> = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| PkiError::Io {
        path: dir.to_path_buf(),
        source: Box::new(source),
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| PkiError::Io {
            path: dir.to_path_buf(),
            source: Box::new(source),
        })?;
        let path = entry.path();
        let is_cert_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| matches!(ext, "crt" | "pem" | "der"));
        if is_cert_ext {
            paths.push(path);
        }
    }
    paths.sort();

    let mut loaded = Vec::new();
    for path in paths {
        let bytes = read_guarded_root_file(&path, require_root_owner)?;
        if let Ok(text) = std::str::from_utf8(&bytes)
            && text.contains("-----BEGIN CERTIFICATE-----")
        {
            let blocks = decode_pem_blocks(text, "CERTIFICATE")?;
            for block in blocks {
                if loaded.len() >= MAX_CUSTOM_ROOTS {
                    return Err(PkiError::UntrustedRootFile {
                        path,
                        reason: "exceeded maximum of 32 custom Root CA certificates",
                    });
                }
                validate_anchor_der(&block)?;
                loaded.push(block);
            }
        } else {
            if loaded.len() >= MAX_CUSTOM_ROOTS {
                return Err(PkiError::UntrustedRootFile {
                    path,
                    reason: "exceeded maximum of 32 custom Root CA certificates",
                });
            }
            validate_anchor_der(&bytes)?;
            loaded.push(bytes);
        }
    }
    Ok(loaded)
}

fn read_guarded_root_file(path: &Path, require_root_owner: bool) -> Result<Vec<u8>, PkiError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(nix_o_nofollow());
    }
    let file = opts.open(path).map_err(|source| PkiError::Io {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;
    let meta = file.metadata().map_err(|source| PkiError::Io {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;
    if !meta.file_type().is_file() {
        return Err(PkiError::UntrustedRootFile {
            path: path.to_path_buf(),
            reason: "custom root entry is not a regular file",
        });
    }
    check_unix_security(&meta, path, require_root_owner)?;
    if meta.len() > MAX_CUSTOM_ROOT_FILE_BYTES {
        return Err(PkiError::UntrustedRootFile {
            path: path.to_path_buf(),
            reason: "custom root certificate exceeds 64 KiB limit",
        });
    }
    let mut buf = Vec::new();
    file.take(MAX_CUSTOM_ROOT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|source| PkiError::Io {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_CUSTOM_ROOT_FILE_BYTES || buf.is_empty() {
        return Err(PkiError::UntrustedRootFile {
            path: path.to_path_buf(),
            reason: "custom root certificate is empty or grew past 64 KiB",
        });
    }
    Ok(buf)
}

#[cfg(unix)]
fn check_unix_security(meta: &fs::Metadata, path: &Path, require_root_owner: bool) -> Result<(), PkiError> {
    use std::os::unix::fs::MetadataExt as _;
    if require_root_owner && meta.uid() != 0 {
        return Err(PkiError::UntrustedRootFile {
            path: path.to_path_buf(),
            reason: "custom root directory/file must be owned by root (uid 0)",
        });
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(PkiError::UntrustedRootFile {
            path: path.to_path_buf(),
            reason: "custom root directory/file must not be group- or world-writable",
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_unix_security(
    _meta: &fs::Metadata,
    _path: &Path,
    _require_root_owner: bool,
) -> Result<(), PkiError> {
    Ok(())
}

#[cfg(all(
    unix,
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    )
))]
const fn nix_o_nofollow() -> i32 {
    0x8000
}

#[cfg(all(
    unix,
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    ))
))]
const fn nix_o_nofollow() -> i32 {
    0x20000
}
