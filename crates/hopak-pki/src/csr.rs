//! RFC 2986 PKCS#10 Certificate Signing Requests (`CertificationRequest`) with cryptographic
//! Proof-of-Possession verification for `ML-DSA-87`, `ML-DSA-65`, and `ECDSA P-521 + SHA-512`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::alg::{PkiKeyPair, verify_spki_signature};
use crate::der::{
    decode_pem_or_der, der_explicit_context, der_implicit_context, der_octet_string, der_oid, der_sequence,
    der_set, der_utf8_string, encode_der_u64, encode_pem, read_der_tlv,
};
use crate::error::PkiError;

/// OID `2.5.4.3` (`id-at-commonName`).
pub(crate) const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.17` (`id-ce-subjectAltName`).
pub(crate) const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `1.2.840.113549.1.9.14` (`pkcs-9-at-extensionRequest`).
const OID_EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];

/// Maximum accepted raw CSR DER byte length (32 KiB accommodates `ML-DSA-87` 2,592B key + 4,627B
/// signature comfortably while bounding hostile input).
pub const MAX_CSR_DER_BYTES: usize = 32 * 1024;

/// Subject Alternative Name entry carried in X.509 certificates and PKCS#10 CSRs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectAltName {
    /// RFC 5280 `dNSName` (`[2] IMPLICIT IA5String`).
    Dns(String),
    /// RFC 5280 `iPAddress` (`[7] IMPLICIT OCTET STRING`, 4 or 16 bytes).
    Ip(IpAddr),
    /// RFC 5280 `uniformResourceIdentifier` (`[6] IMPLICIT IA5String`).
    Uri(String),
}

impl SubjectAltName {
    /// Encodes this `GeneralName` into ASN.1 DER.
    pub fn to_der(&self) -> Result<Vec<u8>, PkiError> {
        match self {
            Self::Dns(name) => {
                if name.is_empty() || !name.is_ascii() {
                    return Err(PkiError::Certificate {
                        what: "DNS SAN must be non-empty ASCII",
                    });
                }
                Ok(der_implicit_context(2, name.as_bytes()))
            }
            Self::Uri(uri) => {
                if uri.is_empty() || !uri.is_ascii() {
                    return Err(PkiError::Certificate {
                        what: "URI SAN must be non-empty ASCII",
                    });
                }
                Ok(der_implicit_context(6, uri.as_bytes()))
            }
            Self::Ip(IpAddr::V4(v4)) => Ok(der_implicit_context(7, &v4.octets())),
            Self::Ip(IpAddr::V6(v6)) => Ok(der_implicit_context(7, &v6.octets())),
        }
    }
}

/// Signed PKCS#10 CSR generated on a client device without exposing its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCsr {
    /// Canonical DER-encoded `CertificationRequest`.
    pub csr_der: Vec<u8>,
    /// PEM-encoded `CertificationRequest` (`-----BEGIN CERTIFICATE REQUEST-----`).
    pub csr_pem: String,
}

/// Cryptographically verified PKCS#10 CSR whose Proof-of-Possession signature has been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCsr {
    common_name: String,
    spki_der: Vec<u8>,
    requested_sans: Vec<SubjectAltName>,
}

impl VerifiedCsr {
    /// Parses a DER- or PEM-encoded PKCS#10 `CertificationRequest` and verifies its self-signature
    /// (Proof of Possession) before returning the extracted public key and requested identity.
    pub fn parse_and_verify(raw_pem_or_der: &[u8]) -> Result<Self, PkiError> {
        if raw_pem_or_der.len() > MAX_CSR_DER_BYTES * 2 {
            return Err(PkiError::Csr {
                what: "PKCS#10 CSR exceeds maximum allowed size",
            });
        }
        let csr_der = decode_pem_or_der(raw_pem_or_der, "CERTIFICATE REQUEST")?;
        if csr_der.len() > MAX_CSR_DER_BYTES {
            return Err(PkiError::Csr {
                what: "PKCS#10 CSR DER exceeds 32 KiB limit",
            });
        }

        let (outer_tag, outer_body, outer_tail) = read_der_tlv(&csr_der)?;
        if outer_tag != 0x30 || !outer_tail.is_empty() {
            return Err(PkiError::Csr {
                what: "PKCS#10 CSR outer container must be a single SEQUENCE",
            });
        }

        // Capture exact raw CertificationRequestInfo TLV slice for signature verification.
        let (cri_tag, cri_body, after_cri) = read_der_tlv(outer_body)?;
        if cri_tag != 0x30 {
            return Err(PkiError::Csr {
                what: "CertificationRequestInfo must be SEQUENCE",
            });
        }
        let cri_total_len = outer_body.len().saturating_sub(after_cri.len());
        let cri_raw_tlv = outer_body.get(..cri_total_len).ok_or(PkiError::Csr {
            what: "CertificationRequestInfo slice bounds invalid",
        })?;

        let (sig_alg_tag, sig_alg_body, after_sig_alg) = read_der_tlv(after_cri)?;
        if sig_alg_tag != 0x30 {
            return Err(PkiError::Csr {
                what: "CSR signatureAlgorithm must be SEQUENCE",
            });
        }
        let (sig_tag, sig_bits, csr_end) = read_der_tlv(after_sig_alg)?;
        if sig_tag != 0x03 || !csr_end.is_empty() {
            return Err(PkiError::Csr {
                what: "CSR signature must be BIT STRING with no trailing bytes",
            });
        }
        let (&unused_bits, sig_bytes) = sig_bits.split_first().ok_or(PkiError::Csr {
            what: "CSR signature BIT STRING is empty",
        })?;
        if unused_bits != 0 {
            return Err(PkiError::Csr {
                what: "CSR signature BIT STRING must have 0 unused bits",
            });
        }

        let parsed_cri = parse_cri_header(cri_body)?;

        // Verify Proof-of-Possession signature BEFORE trusting any attribute or name.
        verify_spki_signature(
            parsed_cri.spki_alg_body,
            sig_alg_body,
            parsed_cri.pubkey_raw,
            cri_raw_tlv,
            sig_bytes,
        )?;

        let requested_sans = if parsed_cri.after_spki.is_empty() {
            Vec::new()
        } else {
            let (attr_tag, attr_body, attr_tail) = read_der_tlv(parsed_cri.after_spki)?;
            if attr_tag != 0xA0 || !attr_tail.is_empty() {
                return Err(PkiError::Csr {
                    what: "CSR attributes must be [0] IMPLICIT SET",
                });
            }
            parse_csr_attributes_sans(attr_body)?
        };

        Ok(Self {
            common_name: parsed_cri.common_name,
            spki_der: parsed_cri.spki_der,
            requested_sans,
        })
    }

    /// Subject Common Name (`CN`) from the verified CSR.
    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    /// Verified DER-encoded `SubjectPublicKeyInfo` (`SPKI`) to embed in the issued certificate.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Requested Subject Alternative Names extracted from PKCS#9 `extensionRequest`, if any.
    pub fn requested_sans(&self) -> &[SubjectAltName] {
        &self.requested_sans
    }
}

/// Builds and signs an RFC 2986 PKCS#10 CSR with `key_pair` for `common_name` and `sans`.
pub fn build_csr(
    key_pair: &PkiKeyPair,
    common_name: &str,
    sans: &[SubjectAltName],
) -> Result<SignedCsr, PkiError> {
    let trimmed_cn = common_name.trim();
    if trimmed_cn.is_empty() || trimmed_cn.len() > 128 {
        return Err(PkiError::InvalidInput {
            message: "CSR Common Name must be 1..=128 characters".to_owned(),
        });
    }
    let version = encode_der_u64(0);
    let subject = encode_common_name_dn(trimmed_cn);
    let spki = key_pair.spki_der();
    let attributes = if sans.is_empty() {
        der_explicit_context(0, &[])
    } else {
        let san_ext = encode_san_extension(sans)?;
        let exts_seq = der_sequence(&san_ext);
        let mut attr = der_oid(OID_EXTENSION_REQUEST);
        attr.extend_from_slice(&der_set(&exts_seq));
        der_explicit_context(0, &der_sequence(&attr))
    };

    let mut cri_inner = Vec::with_capacity(version.len() + subject.len() + spki.len() + attributes.len());
    cri_inner.extend_from_slice(&version);
    cri_inner.extend_from_slice(&subject);
    cri_inner.extend_from_slice(spki);
    cri_inner.extend_from_slice(&attributes);
    let cri_der = der_sequence(&cri_inner);

    let csr_der = key_pair.sign_asn1_container(&cri_der)?;
    let csr_pem = encode_pem("CERTIFICATE REQUEST", &csr_der);
    Ok(SignedCsr { csr_der, csr_pem })
}

pub(crate) fn encode_common_name_dn(cn: &str) -> Vec<u8> {
    let mut atv = der_oid(OID_COMMON_NAME);
    atv.extend_from_slice(&der_utf8_string(cn));
    der_sequence(&der_set(&der_sequence(&atv)))
}

pub(crate) fn encode_san_extension(sans: &[SubjectAltName]) -> Result<Vec<u8>, PkiError> {
    let mut gn_bytes = Vec::with_capacity(sans.len() * 32);
    for san in sans {
        gn_bytes.extend_from_slice(&san.to_der()?);
    }
    let san_value = der_sequence(&gn_bytes);
    let mut ext = der_oid(OID_SUBJECT_ALT_NAME);
    ext.extend_from_slice(&der_octet_string(&san_value));
    Ok(der_sequence(&ext))
}

fn parse_common_name(mut rdn_seq: &[u8]) -> Result<String, PkiError> {
    while !rdn_seq.is_empty() {
        let (set_tag, set_body, next_rdn) = read_der_tlv(rdn_seq)?;
        rdn_seq = next_rdn;
        if set_tag != 0x31 {
            return Err(PkiError::Csr {
                what: "X.509 RDN must be SET",
            });
        }
        let (atv_tag, atv_body, _) = read_der_tlv(set_body)?;
        if atv_tag != 0x30 {
            return Err(PkiError::Csr {
                what: "X.509 AttributeTypeAndValue must be SEQUENCE",
            });
        }
        let (oid_tag, oid_val, val_rest) = read_der_tlv(atv_body)?;
        if oid_tag == 0x06 && oid_val == OID_COMMON_NAME {
            let (str_tag, str_bytes, str_tail) = read_der_tlv(val_rest)?;
            if !str_tail.is_empty() || !matches!(str_tag, 0x0C | 0x13 | 0x16) {
                return Err(PkiError::Csr {
                    what: "unsupported Common Name ASN.1 string type",
                });
            }
            let cn = std::str::from_utf8(str_bytes).map_err(|_err| PkiError::Csr {
                what: "Common Name is not valid UTF-8",
            })?;
            if cn.is_empty() {
                return Err(PkiError::Csr {
                    what: "Common Name must not be empty",
                });
            }
            return Ok(cn.to_owned());
        }
    }
    Err(PkiError::Csr {
        what: "CSR subject lacks Common Name attribute",
    })
}

struct ParsedCriHeader<'a> {
    common_name: String,
    spki_der: Vec<u8>,
    spki_alg_body: &'a [u8],
    pubkey_raw: &'a [u8],
    after_spki: &'a [u8],
}

fn parse_cri_header(cri_body: &[u8]) -> Result<ParsedCriHeader<'_>, PkiError> {
    // CertificationRequestInfo ::= SEQUENCE { version INTEGER(0), subject Name,
    // subjectPKInfo SubjectPublicKeyInfo, attributes [0] IMPLICIT Attributes }
    let (ver_tag, ver_val, after_ver) = read_der_tlv(cri_body)?;
    if ver_tag != 0x02 || ver_val != [0x00] {
        return Err(PkiError::Csr {
            what: "PKCS#10 CSR version must be INTEGER 0",
        });
    }
    let (subj_tag, subj_body, after_subj) = read_der_tlv(after_ver)?;
    if subj_tag != 0x30 {
        return Err(PkiError::Csr {
            what: "CSR subject Name must be SEQUENCE",
        });
    }
    let common_name = parse_common_name(subj_body)?;

    let (spki_tag, spki_body, after_spki) = read_der_tlv(after_subj)?;
    if spki_tag != 0x30 {
        return Err(PkiError::Csr {
            what: "CSR SubjectPublicKeyInfo must be SEQUENCE",
        });
    }
    let spki_total_len = after_subj.len().saturating_sub(after_spki.len());
    let spki_der = after_subj
        .get(..spki_total_len)
        .ok_or(PkiError::Csr {
            what: "CSR SPKI slice out of bounds",
        })?
        .to_vec();

    let (spki_alg_tag, spki_alg_body, after_spki_alg) = read_der_tlv(spki_body)?;
    if spki_alg_tag != 0x30 {
        return Err(PkiError::Csr {
            what: "CSR SPKI AlgorithmIdentifier must be SEQUENCE",
        });
    }
    let (pk_tag, pk_bits, pk_tail) = read_der_tlv(after_spki_alg)?;
    if pk_tag != 0x03 || !pk_tail.is_empty() {
        return Err(PkiError::Csr {
            what: "CSR SPKI public key must be BIT STRING",
        });
    }
    let (&pk_unused, pubkey_raw) = pk_bits.split_first().ok_or(PkiError::Csr {
        what: "CSR SPKI BIT STRING is empty",
    })?;
    if pk_unused != 0 {
        return Err(PkiError::Csr {
            what: "CSR SPKI BIT STRING must have 0 unused bits",
        });
    }
    Ok(ParsedCriHeader {
        common_name,
        spki_der,
        spki_alg_body,
        pubkey_raw,
        after_spki,
    })
}

fn parse_csr_attributes_sans(mut attrs: &[u8]) -> Result<Vec<SubjectAltName>, PkiError> {
    let mut sans = Vec::new();
    while !attrs.is_empty() {
        let (attr_tag, attr_val, next_attr) = read_der_tlv(attrs)?;
        attrs = next_attr;
        if attr_tag != 0x30 {
            return Err(PkiError::Csr {
                what: "CSR Attribute must be SEQUENCE",
            });
        }
        let (oid_tag, oid_val, values_rest) = read_der_tlv(attr_val)?;
        if oid_tag == 0x06 && oid_val == OID_EXTENSION_REQUEST {
            let (vals_tag, vals_body, _) = read_der_tlv(values_rest)?;
            if vals_tag != 0x31 {
                return Err(PkiError::Csr {
                    what: "extensionRequest values must be SET",
                });
            }
            let (list_tag, mut list_body, _) = read_der_tlv(vals_body)?;
            if list_tag != 0x30 {
                return Err(PkiError::Csr {
                    what: "Extensions inside extensionRequest must be SEQUENCE",
                });
            }
            while !list_body.is_empty() {
                let (item_tag, item_body, next_item) = read_der_tlv(list_body)?;
                list_body = next_item;
                if item_tag != 0x30 {
                    return Err(PkiError::Csr {
                        what: "Extension must be SEQUENCE",
                    });
                }
                let (eoid_tag, eoid_val, mut after_eoid) = read_der_tlv(item_body)?;
                if eoid_tag == 0x06 && eoid_val == OID_SUBJECT_ALT_NAME {
                    if after_eoid.first() == Some(&0x01) {
                        let (_, _, skipped_bool) = read_der_tlv(after_eoid)?;
                        after_eoid = skipped_bool;
                    }
                    let (oct_tag, oct_val, _) = read_der_tlv(after_eoid)?;
                    if oct_tag != 0x04 {
                        return Err(PkiError::Csr {
                            what: "SAN extnValue must be OCTET STRING",
                        });
                    }
                    parse_general_names(oct_val, &mut sans)?;
                }
            }
        }
    }
    Ok(sans)
}

fn parse_general_names(san_der: &[u8], out: &mut Vec<SubjectAltName>) -> Result<(), PkiError> {
    let (seq_tag, mut gn_body, tail) = read_der_tlv(san_der)?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err(PkiError::Csr {
            what: "GeneralNames must be SEQUENCE",
        });
    }
    while !gn_body.is_empty() {
        let (tag, val, next) = read_der_tlv(gn_body)?;
        gn_body = next;
        match tag {
            0x82 => {
                let s = std::str::from_utf8(val).map_err(|_err| PkiError::Csr {
                    what: "DNS SAN is not valid ASCII/UTF-8",
                })?;
                out.push(SubjectAltName::Dns(s.to_owned()));
            }
            0x86 => {
                let s = std::str::from_utf8(val).map_err(|_err| PkiError::Csr {
                    what: "URI SAN is not valid ASCII/UTF-8",
                })?;
                out.push(SubjectAltName::Uri(s.to_owned()));
            }
            0x87 => match val.len() {
                4 => {
                    let octs: [u8; 4] = val.try_into().map_err(|_err| PkiError::Csr {
                        what: "invalid IPv4 SAN length",
                    })?;
                    out.push(SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::from(octs))));
                }
                16 => {
                    let octs: [u8; 16] = val.try_into().map_err(|_err| PkiError::Csr {
                        what: "invalid IPv6 SAN length",
                    })?;
                    out.push(SubjectAltName::Ip(IpAddr::V6(Ipv6Addr::from(octs))));
                }
                _ => {
                    return Err(PkiError::Csr {
                        what: "IP SAN must be 4 or 16 octets",
                    });
                }
            },
            _ => {
                return Err(PkiError::Csr {
                    what: "unsupported GeneralName choice in CSR SAN",
                });
            }
        }
    }
    Ok(())
}
