//! Linux hardware TPM 2.0 adapter backed by `tss-esapi` 7.7 (`libtss2-esys`; `DESIGN.md` row 171).

use std::fmt;
use std::str::FromStr;

use hopak_trust::Passphrase;
use sha2::{Digest as _, Sha256};
use tss_esapi::abstraction::pcr::PcrData;
use tss_esapi::attributes::{ObjectAttributes, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Auth, Digest, EccPoint, EccScheme, HashScheme, HashcheckTicket, KeyedHashScheme, PcrSelectionList,
    PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    PublicKeyedHashParameters, SensitiveData, Signature, SignatureScheme, SymmetricDefinition,
    SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::tss2_esys::{TPM2B_DIGEST, TPMT_TK_HASHCHECK};
use tss_esapi::{Context, Error as TssError};
use zeroize::Zeroizing;

use crate::error::KeystoreError;
use crate::tpm::{ProvisionedTpmObjects, TpmAuthMode, TpmBackend};

/// Linux TPM 2.0 ESAPI backend connecting via kernel resource manager (`/dev/tpmrm0`) or `TPM2TOOLS_TCTI`.
///
/// Stores the parsed [`TctiNameConf`] (`Send + Sync`) and opens a transient `ESYS_CONTEXT` for each
/// operation so no raw C pointer is held across `.await` points or threads (`#![forbid(unsafe_code)]`).
pub struct TssTpmBackend {
    conf: TctiNameConf,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TssTpmBackend>();
};

impl fmt::Debug for TssTpmBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TssTpmBackend(TctiNameConf)")
    }
}

impl TssTpmBackend {
    /// Opens a TPM 2.0 context from `TPM2TOOLS_TCTI` / `TCTI`, falling back to `device:/dev/tpmrm0`.
    pub fn from_env_or_default() -> Result<Self, KeystoreError> {
        let conf = match TctiNameConf::from_environment_variable() {
            Ok(c) => c,
            Err(_) => TctiNameConf::from_str("device:/dev/tpmrm0").map_err(|_err| {
                KeystoreError::TpmUnavailable {
                    reason: "neither TPM2TOOLS_TCTI nor /dev/tpmrm0 is available",
                }
            })?,
        };
        Self::new(conf)
    }

    /// Opens a TPM 2.0 context from an explicit TCTI configuration string (e.g. `"device:/dev/tpmrm0"` or
    /// `"swtpm:host=127.0.0.1,port=2321"`).
    pub fn from_tcti_str(tcti: &str) -> Result<Self, KeystoreError> {
        let conf = TctiNameConf::from_str(tcti).map_err(|e| KeystoreError::TpmOperation {
            op: "parse_tcti",
            source: Box::new(e),
        })?;
        Self::new(conf)
    }

    /// Returns `true` when a usable TPM 2.0 resource manager (`/dev/tpmrm0` or `TPM2TOOLS_TCTI`)
    /// can be opened on this host.
    pub fn is_available() -> bool {
        if TctiNameConf::from_environment_variable().is_err()
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tpmrm0")
                .is_err()
        {
            return false;
        }
        Self::from_env_or_default().is_ok()
    }

    /// Validates that a TPM 2.0 `ESYS_CONTEXT` can be opened with `conf`.
    pub fn new(conf: TctiNameConf) -> Result<Self, KeystoreError> {
        let _probe = Context::new(conf.clone()).map_err(|e| map_tss_err("esys_initialize", e))?;
        Ok(Self { conf })
    }

    fn open_session(&self) -> Result<EsysSession, KeystoreError> {
        let ctx = Context::new(self.conf.clone()).map_err(|e| map_tss_err("esys_initialize", e))?;
        Ok(EsysSession { ctx })
    }
}

struct EsysSession {
    ctx: Context,
}

impl EsysSession {
    fn best_effort_flush(&mut self, handle: ObjectHandle) {
        if let Err(_err) = self.ctx.flush_context(handle) {}
    }

    fn create_srk(&mut self) -> Result<KeyHandle, KeystoreError> {
        let ecc_params = PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build()
        .map_err(|e| map_tss_err("srk_ecc_params", e))?;
        let srk_pub = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(ObjectAttributes::new_fixed_parent_key())
            .with_ecc_parameters(ecc_params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| map_tss_err("srk_public_template", e))?;

        self.ctx.set_sessions((Some(AuthSession::Password), None, None));
        let primary = self
            .ctx
            .create_primary(Hierarchy::Owner, srk_pub, None, None, None, None)
            .map_err(|e| map_tss_err("create_primary_srk", e))?;
        self.ctx.clear_sessions();
        Ok(primary.key_handle)
    }

    fn read_pcr_digest(&mut self, slots: [u8; 3]) -> Result<(PcrSelectionList, Digest), KeystoreError> {
        let mut sorted = slots;
        sorted.sort_unstable();
        let [s0, s1, s2] = sorted;
        let tss_slots = [
            pcr_slot_from_u8(s0)?,
            pcr_slot_from_u8(s1)?,
            pcr_slot_from_u8(s2)?,
        ];
        let selection = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &tss_slots)
            .build()
            .map_err(|e| map_tss_err("pcr_selection_build", e))?;

        self.ctx.clear_sessions();
        let (_counter, read_sel, read_digests) = self
            .ctx
            .pcr_read(selection.clone())
            .map_err(|e| map_tss_err("pcr_read", e))?;
        let pcr_data =
            PcrData::create(&read_sel, &read_digests).map_err(|e| map_tss_err("pcr_data_parse", e))?;
        let bank = pcr_data
            .pcr_bank(HashingAlgorithm::Sha256)
            .ok_or(KeystoreError::TpmUnavailable {
                reason: "TPM does not expose an active SHA-256 PCR bank",
            })?;

        let mut hasher = Sha256::new();
        for &slot in &tss_slots {
            let digest = bank.get_digest(slot).ok_or(KeystoreError::TpmUnavailable {
                reason: "requested PCR slot missing from SHA-256 PCR bank",
            })?;
            hasher.update(digest.value());
        }
        let combined: [u8; 32] = hasher.finalize().into();
        let tss_digest =
            Digest::try_from(combined.as_slice()).map_err(|e| map_tss_err("pcr_digest_try_from", e))?;
        Ok((selection, tss_digest))
    }

    fn start_policy_session(&mut self, session_type: SessionType) -> Result<AuthSession, KeystoreError> {
        self.ctx.clear_sessions();
        let session = self
            .ctx
            .start_auth_session(
                None,
                None,
                None,
                session_type,
                SymmetricDefinition::AES_256_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(|e| map_tss_err("start_auth_session", e))?
            .ok_or(KeystoreError::TpmUnavailable {
                reason: "TPM returned null session handle",
            })?;
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .build();
        self.ctx
            .tr_sess_set_attributes(session, attrs, mask)
            .map_err(|e| map_tss_err("tr_sess_set_attributes", e))?;
        Ok(session)
    }

    fn compute_trial_policy_digest(
        &mut self,
        auth_mode: TpmAuthMode,
        pcr_slots: [u8; 3],
    ) -> Result<Digest, KeystoreError> {
        let (selection, pcr_digest) = self.read_pcr_digest(pcr_slots)?;
        let session = self.start_policy_session(SessionType::Trial)?;
        let policy_session =
            PolicySession::try_from(session).map_err(|e| map_tss_err("trial_policy_session", e))?;
        let res = (|| {
            self.ctx
                .policy_pcr(policy_session, pcr_digest, selection)
                .map_err(|e| map_tss_err("trial_policy_pcr", e))?;
            if auth_mode.requires_pin() {
                self.ctx
                    .policy_auth_value(policy_session)
                    .map_err(|e| map_tss_err("trial_policy_auth_value", e))?;
            }
            self.ctx
                .policy_get_digest(policy_session)
                .map_err(|e| map_tss_err("policy_get_digest", e))
        })();
        self.best_effort_flush(SessionHandle::from(session).into());
        res
    }

    fn prepare_live_policy_session(
        &mut self,
        auth_mode: TpmAuthMode,
        pcr_slots: [u8; 3],
    ) -> Result<AuthSession, KeystoreError> {
        let (selection, pcr_digest) = self.read_pcr_digest(pcr_slots)?;
        let session = self.start_policy_session(SessionType::Policy)?;
        let policy_session =
            PolicySession::try_from(session).map_err(|e| map_tss_err("live_policy_session", e))?;
        if let Err(err) = self.ctx.policy_pcr(policy_session, pcr_digest, selection) {
            self.best_effort_flush(SessionHandle::from(session).into());
            let _ = err;
            return Err(KeystoreError::TpmPcrMismatch);
        }
        if auth_mode.requires_pin()
            && let Err(err) = self.ctx.policy_auth_value(policy_session)
        {
            self.best_effort_flush(SessionHandle::from(session).into());
            return Err(map_tss_err("policy_auth_value", err));
        }
        Ok(session)
    }
}

fn pin_to_tss_auth(auth_mode: TpmAuthMode, pin: Option<&Passphrase>) -> Result<Option<Auth>, KeystoreError> {
    match auth_mode {
        TpmAuthMode::PcrOnly => Ok(None),
        TpmAuthMode::PcrAndPin => {
            let Some(p) = pin else {
                return Err(KeystoreError::TpmAuthFailed);
            };
            let digest = p.tpm_auth_digest();
            let auth = Auth::try_from(digest.as_slice()).map_err(|e| map_tss_err("auth_from_pin", e))?;
            Ok(Some(auth))
        }
    }
}

fn pad_be_32(coord: &[u8]) -> Result<[u8; 32], KeystoreError> {
    if coord.len() > 32 {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "P-256 coordinate exceeds 32 bytes",
        });
    }
    let mut out = [0_u8; 32];
    let start = 32 - coord.len();
    if let Some(dst) = out.get_mut(start..32) {
        dst.copy_from_slice(coord);
    }
    Ok(out)
}

fn extract_compressed_p256(public: &Public) -> Result<[u8; 33], KeystoreError> {
    let Public::Ecc { unique, .. } = public else {
        return Err(KeystoreError::TpmBundleMalformed {
            reason: "TPM public key is not an ECC object",
        });
    };
    let x = pad_be_32(unique.x().value())?;
    let y = pad_be_32(unique.y().value())?;
    let y_last = y.last().copied().unwrap_or(0);
    let mut compressed = [0_u8; 33];
    if let Some(prefix) = compressed.first_mut() {
        *prefix = if (y_last & 1) == 0 { 0x02 } else { 0x03 };
    }
    if let Some(dst) = compressed.get_mut(1..33) {
        dst.copy_from_slice(&x);
    }
    Ok(compressed)
}

const fn pcr_slot_from_u8(slot: u8) -> Result<PcrSlot, KeystoreError> {
    match slot {
        0 => Ok(PcrSlot::Slot0),
        1 => Ok(PcrSlot::Slot1),
        2 => Ok(PcrSlot::Slot2),
        3 => Ok(PcrSlot::Slot3),
        4 => Ok(PcrSlot::Slot4),
        5 => Ok(PcrSlot::Slot5),
        6 => Ok(PcrSlot::Slot6),
        7 => Ok(PcrSlot::Slot7),
        8 => Ok(PcrSlot::Slot8),
        9 => Ok(PcrSlot::Slot9),
        10 => Ok(PcrSlot::Slot10),
        11 => Ok(PcrSlot::Slot11),
        12 => Ok(PcrSlot::Slot12),
        13 => Ok(PcrSlot::Slot13),
        14 => Ok(PcrSlot::Slot14),
        15 => Ok(PcrSlot::Slot15),
        16 => Ok(PcrSlot::Slot16),
        17 => Ok(PcrSlot::Slot17),
        18 => Ok(PcrSlot::Slot18),
        19 => Ok(PcrSlot::Slot19),
        20 => Ok(PcrSlot::Slot20),
        21 => Ok(PcrSlot::Slot21),
        22 => Ok(PcrSlot::Slot22),
        23 => Ok(PcrSlot::Slot23),
        _ => Err(KeystoreError::TpmBundleMalformed {
            reason: "PCR slot index >= 24",
        }),
    }
}

fn map_tss_err(op: &'static str, err: TssError) -> KeystoreError {
    let text = err.to_string().to_ascii_lowercase();
    if text.contains("lockout") {
        KeystoreError::TpmLockedOut {
            failures: 5,
            max_tries: 5,
        }
    } else if text.contains("policy_fail") || text.contains("policy fail") {
        KeystoreError::TpmPcrMismatch
    } else if text.contains("auth_fail") || text.contains("bad_auth") || text.contains("authorization") {
        KeystoreError::TpmAuthFailed
    } else {
        KeystoreError::TpmOperation {
            op,
            source: Box::new(err),
        }
    }
}

impl TpmBackend for TssTpmBackend {
    fn provision_p256_and_kek(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        kek: &[u8; 32],
        pcr_slots: [u8; 3],
    ) -> Result<ProvisionedTpmObjects, KeystoreError> {
        let mut sess = self.open_session()?;
        let auth_policy = sess.compute_trial_policy_digest(auth_mode, pcr_slots)?;
        let pin_auth = pin_to_tss_auth(auth_mode, pin)?;
        let srk = sess.create_srk()?;

        let res = (|| {
            // 1. Non-exportable NIST P-256 signing key (`userWithAuth = false` so PolicyPCR cannot be
            // bypassed with a plain password session).
            let sign_attrs = ObjectAttributes::builder()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_sensitive_data_origin(true)
                .with_user_with_auth(false)
                .with_sign_encrypt(true)
                .build()
                .map_err(|e| map_tss_err("sign_object_attrs", e))?;
            let ecc_params = PublicEccParametersBuilder::new_unrestricted_signing_key(
                EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP256,
            )
            .build()
            .map_err(|e| map_tss_err("sign_ecc_params", e))?;
            let sign_pub = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::Ecc)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(sign_attrs)
                .with_auth_policy(auth_policy.clone())
                .with_ecc_parameters(ecc_params)
                .with_ecc_unique_identifier(EccPoint::default())
                .build()
                .map_err(|e| map_tss_err("sign_public_template", e))?;

            sess.ctx.set_sessions((Some(AuthSession::Password), None, None));
            let created_sign = sess
                .ctx
                .create(srk, sign_pub, pin_auth.clone(), None, None, None)
                .map_err(|e| map_tss_err("create_p256_signing_key", e))?;

            // 2. Sealed 32-byte KEK (`KEYEDHASH`, `userWithAuth = false`, `authPolicy = PCR [+ AuthValue]`).
            let seal_attrs = ObjectAttributes::builder()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_user_with_auth(false)
                .build()
                .map_err(|e| map_tss_err("seal_object_attrs", e))?;
            let seal_pub = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(seal_attrs)
                .with_auth_policy(auth_policy)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Digest::default())
                .build()
                .map_err(|e| map_tss_err("seal_public_template", e))?;
            let sensitive =
                SensitiveData::try_from(kek.as_slice()).map_err(|e| map_tss_err("kek_sensitive_data", e))?;
            let created_kek = sess
                .ctx
                .create(srk, seal_pub, pin_auth, Some(sensitive), None, None)
                .map_err(|e| map_tss_err("create_sealed_kek", e))?;
            sess.ctx.clear_sessions();

            let p256_compressed_pub = extract_compressed_p256(&created_sign.out_public)?;
            let p256_public_blob = created_sign
                .out_public
                .marshall()
                .map_err(|e| map_tss_err("marshall_p256_public", e))?;
            let kek_public_blob = created_kek
                .out_public
                .marshall()
                .map_err(|e| map_tss_err("marshall_kek_public", e))?;
            Ok(ProvisionedTpmObjects {
                p256_compressed_pub,
                p256_public_blob,
                p256_private_blob: created_sign.out_private.value().to_vec(),
                kek_public_blob,
                kek_private_blob: created_kek.out_private.value().to_vec(),
            })
        })();
        sess.best_effort_flush(ObjectHandle::from(srk));
        res
    }

    fn sign_p256_sha256(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        p256_public_blob: &[u8],
        p256_private_blob: &[u8],
        message: &[u8],
    ) -> Result<[u8; 64], KeystoreError> {
        let mut sess = self.open_session()?;
        let public =
            Public::unmarshall(p256_public_blob).map_err(|e| map_tss_err("unmarshall_p256_public", e))?;
        let private =
            Private::try_from(p256_private_blob).map_err(|e| map_tss_err("unmarshall_p256_private", e))?;
        let pin_auth = pin_to_tss_auth(auth_mode, pin)?;
        let srk = sess.create_srk()?;

        let res = (|| {
            sess.ctx.set_sessions((Some(AuthSession::Password), None, None));
            let key_handle = sess
                .ctx
                .load(srk, private, public)
                .map_err(|e| map_tss_err("load_p256_key", e))?;
            sess.ctx.clear_sessions();

            let sign_res = (|| {
                if let Some(auth) = pin_auth {
                    sess.ctx
                        .tr_set_auth(ObjectHandle::from(key_handle), auth)
                        .map_err(|e| map_tss_err("tr_set_auth_p256", e))?;
                }
                let policy_session = sess.prepare_live_policy_session(auth_mode, pcr_slots)?;
                sess.ctx.set_sessions((Some(policy_session), None, None));

                let sha256_bytes: [u8; 32] = Sha256::digest(message).into();
                let digest = Digest::try_from(sha256_bytes.as_slice())
                    .map_err(|e| map_tss_err("sign_digest_try_from", e))?;
                let validation = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
                    tag: TPM2_ST_HASHCHECK,
                    hierarchy: TPM2_RH_NULL,
                    digest: TPM2B_DIGEST::default(),
                })
                .map_err(|e| map_tss_err("hashcheck_ticket", e))?;

                let sig = sess
                    .ctx
                    .sign(key_handle, digest, SignatureScheme::Null, validation)
                    .map_err(|e| map_tss_err("tpm2_sign", e));
                sess.ctx.clear_sessions();
                sess.best_effort_flush(SessionHandle::from(policy_session).into());
                let Signature::EcDsa(ecc_sig) = sig? else {
                    return Err(KeystoreError::TpmBundleMalformed {
                        reason: "TPM returned non-ECDSA signature",
                    });
                };
                let r = pad_be_32(ecc_sig.signature_r().value())?;
                let s = pad_be_32(ecc_sig.signature_s().value())?;
                let mut out = [0_u8; 64];
                if let Some(r_dst) = out.get_mut(..32) {
                    r_dst.copy_from_slice(&r);
                }
                if let Some(s_dst) = out.get_mut(32..64) {
                    s_dst.copy_from_slice(&s);
                }
                Ok(out)
            })();
            sess.best_effort_flush(ObjectHandle::from(key_handle));
            sign_res
        })();
        sess.best_effort_flush(ObjectHandle::from(srk));
        res
    }

    fn unseal_kek(
        &mut self,
        auth_mode: TpmAuthMode,
        pin: Option<&Passphrase>,
        pcr_slots: [u8; 3],
        kek_public_blob: &[u8],
        kek_private_blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let mut sess = self.open_session()?;
        let public =
            Public::unmarshall(kek_public_blob).map_err(|e| map_tss_err("unmarshall_kek_public", e))?;
        let private =
            Private::try_from(kek_private_blob).map_err(|e| map_tss_err("unmarshall_kek_private", e))?;
        let pin_auth = pin_to_tss_auth(auth_mode, pin)?;
        let srk = sess.create_srk()?;

        let res = (|| {
            sess.ctx.set_sessions((Some(AuthSession::Password), None, None));
            let key_handle = sess
                .ctx
                .load(srk, private, public)
                .map_err(|e| map_tss_err("load_kek_object", e))?;
            sess.ctx.clear_sessions();

            let unseal_res = (|| {
                if let Some(auth) = pin_auth {
                    sess.ctx
                        .tr_set_auth(ObjectHandle::from(key_handle), auth)
                        .map_err(|e| map_tss_err("tr_set_auth_kek", e))?;
                }
                let policy_session = sess.prepare_live_policy_session(auth_mode, pcr_slots)?;
                sess.ctx.set_sessions((Some(policy_session), None, None));

                let unsealed = sess
                    .ctx
                    .unseal(ObjectHandle::from(key_handle))
                    .map_err(|e| map_tss_err("tpm2_unseal", e));
                sess.ctx.clear_sessions();
                sess.best_effort_flush(SessionHandle::from(policy_session).into());
                let data = unsealed?;
                let arr: [u8; 32] =
                    data.value()
                        .try_into()
                        .map_err(|_err| KeystoreError::TpmBundleMalformed {
                            reason: "unsealed TPM KEK is not 32 bytes",
                        })?;
                Ok(Zeroizing::new(arr))
            })();
            sess.best_effort_flush(ObjectHandle::from(key_handle));
            unseal_res
        })();
        sess.best_effort_flush(ObjectHandle::from(srk));
        res
    }
}
