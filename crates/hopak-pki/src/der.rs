//! Canonical ITU-T X.690 ASN.1 DER encoders, minimal-length TLV readers, RFC 5280 `UTCTime` /
//! `GeneralizedTime` codecs, and PEM armor helpers.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;

use crate::error::{CertValidityError, PkiError};

/// Maximum RFC 5280 §4.1.2.2 certificate serial number length in octets.
pub const MAX_CERT_SERIAL_LEN: usize = 20;

/// Encodes a canonical DER TLV (`tag || minimal_len || value`).
pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(6 + len);
    out.push(tag);
    if let Ok(short) = u8::try_from(len)
        && short < 0x80
    {
        out.push(short);
    } else {
        let be = len.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let tail = be.get(first..).unwrap_or(&[]);
        let count = u8::try_from(tail.len()).unwrap_or(0);
        out.push(0x80 | count);
        out.extend_from_slice(tail);
    }
    out.extend_from_slice(value);
    out
}

/// Wraps `body` in an ASN.1 `SEQUENCE` (`0x30`).
pub fn der_sequence(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

/// Wraps `body` in an ASN.1 `SET` (`0x31`).
pub fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

/// Wraps `body` in an explicit context-specific constructed tag (`0xA0 | tag_num`).
pub fn der_explicit_context(tag_num: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | (tag_num & 0x1F), body)
}

/// Wraps `body` in an implicit context-specific primitive tag (`0x80 | tag_num`).
pub fn der_implicit_context(tag_num: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0x80 | (tag_num & 0x1F), body)
}

/// Wraps `oid_body` in an ASN.1 `OBJECT IDENTIFIER` (`0x06`).
pub fn der_oid(oid_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_body)
}

/// Wraps `bytes` in an ASN.1 `OCTET STRING` (`0x04`).
pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

/// Wraps `text` in an ASN.1 `UTF8String` (`0x0C`).
pub fn der_utf8_string(text: &str) -> Vec<u8> {
    der_tlv(0x0C, text.as_bytes())
}

/// Wraps `text` in an ASN.1 `IA5String` (`0x16`).
pub fn der_ia5_string(text: &str) -> Vec<u8> {
    der_tlv(0x16, text.as_bytes())
}

/// Wraps `val` in a canonical ASN.1 `BOOLEAN` (`0x01 0x01 0xFF` or `0x00`).
pub fn der_boolean(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
}

/// Encodes an ASN.1 `BIT STRING` (`0x03`) with `unused_bits` (`0..=7`).
pub fn der_bit_string(unused_bits: u8, payload: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + payload.len());
    inner.push(unused_bits);
    inner.extend_from_slice(payload);
    der_tlv(0x03, &inner)
}

/// Encodes a strictly positive integer (`1..=20` canonical bytes) as a minimal DER `INTEGER`.
pub fn encode_der_positive_int_bytes(raw: &[u8]) -> Result<Vec<u8>, PkiError> {
    let start = raw.iter().position(|&b| b != 0).ok_or(PkiError::Certificate {
        what: "DER positive integer must not be empty or zero",
    })?;
    let trimmed = raw.get(start..).ok_or(PkiError::Certificate {
        what: "DER positive integer slice out of bounds",
    })?;
    if trimmed.is_empty() || trimmed.len() > MAX_CERT_SERIAL_LEN {
        return Err(PkiError::Certificate {
            what: "DER serial integer exceeds 20-byte RFC 5280 maximum",
        });
    }
    let first = *trimmed.first().unwrap_or(&0);
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if (first & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    Ok(der_tlv(0x02, &body))
}

/// Encodes a non-negative `u64` (including `0`) as a minimal DER `INTEGER`.
pub fn encode_der_u64(val: u64) -> Vec<u8> {
    if val == 0 {
        return vec![0x02, 0x01, 0x00];
    }
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(7);
    let trimmed = be.get(start..).unwrap_or(&[0]);
    let first = *trimmed.first().unwrap_or(&0);
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if (first & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

/// Reads one canonical ITU-T X.690 §10.1 DER TLV element, returning `(tag, value, remaining)`.
///
/// Rejects indefinite-length BER (`0x80`), non-minimal multi-byte lengths (`len < 128` encoded in
/// long form), and leading `0x00` length padding.
pub fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), PkiError> {
    let (&tag, after_tag) = input.split_first().ok_or(PkiError::Certificate {
        what: "truncated ASN.1 DER tag",
    })?;
    let (&len_head, after_head) = after_tag.split_first().ok_or(PkiError::Certificate {
        what: "truncated ASN.1 DER length",
    })?;
    let (len, rest) = if (len_head & 0x80) == 0 {
        (usize::from(len_head), after_head)
    } else {
        let count = usize::from(len_head & 0x7F);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return Err(PkiError::Certificate {
                what: "unsupported or indefinite ASN.1 DER length",
            });
        }
        let (len_bytes, tail) = after_head.split_at_checked(count).ok_or(PkiError::Certificate {
            what: "truncated multi-byte ASN.1 DER length",
        })?;
        if len_bytes.first() == Some(&0) {
            return Err(PkiError::Certificate {
                what: "non-minimal leading zero in ASN.1 DER length",
            });
        }
        let mut acc = 0_usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 0x80 {
            return Err(PkiError::Certificate {
                what: "non-canonical long-form ASN.1 DER length < 128",
            });
        }
        (acc, tail)
    };
    let (val, tail) = rest.split_at_checked(len).ok_or(PkiError::Certificate {
        what: "ASN.1 DER value exceeds remaining buffer",
    })?;
    Ok((tag, val, tail))
}

/// Encodes `unix_secs` per RFC 5280 §4.1.2.5: `UTCTime` (`0x17`, `YYMMDDHHMMSSZ`) for years
/// `1970..=2049` and `GeneralizedTime` (`0x18`, `YYYYMMDDHHMMSSZ`) for years `2050..=9999`.
pub fn encode_x509_time(unix_secs: u64) -> Result<Vec<u8>, PkiError> {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days)?;
    if year <= 2049 {
        let yy = year % 100;
        let text = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x17, text.as_bytes()))
    } else if year <= 9999 {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, text.as_bytes()))
    } else {
        Err(PkiError::Certificate {
            what: "X.509 timestamp year exceeds 9999",
        })
    }
}

/// Encodes an RFC 5280 `Validity` `SEQUENCE { notBefore, notAfter }`.
pub fn encode_validity_window(not_before_unix: u64, not_after_unix: u64) -> Result<Vec<u8>, PkiError> {
    if not_after_unix <= not_before_unix {
        return Err(PkiError::Certificate {
            what: "certificate notAfter must be strictly after notBefore",
        });
    }
    let mut seq = encode_x509_time(not_before_unix)?;
    seq.extend_from_slice(&encode_x509_time(not_after_unix)?);
    Ok(der_sequence(&seq))
}

/// Parses a single DER `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) element into Unix seconds.
pub fn parse_x509_time_element(tag: u8, bytes: &[u8]) -> Result<u64, PkiError> {
    let (year, rest) = match tag {
        0x17 => {
            if bytes.len() != 13 || bytes.last() != Some(&b'Z') {
                return Err(PkiError::Certificate {
                    what: "malformed RFC 5280 UTCTime",
                });
            }
            let yy = parse_2digits(bytes, 0)?;
            let full = if yy >= 50 {
                1900 + u64::from(yy)
            } else {
                2000 + u64::from(yy)
            };
            (full, bytes.get(2..12).unwrap_or(&[]))
        }
        0x18 => {
            if bytes.len() != 15 || bytes.last() != Some(&b'Z') {
                return Err(PkiError::Certificate {
                    what: "malformed RFC 5280 GeneralizedTime",
                });
            }
            let hi = u64::from(parse_2digits(bytes, 0)?);
            let lo = u64::from(parse_2digits(bytes, 2)?);
            let full = hi * 100 + lo;
            if full < 2050 {
                return Err(PkiError::Certificate {
                    what: "RFC 5280 GeneralizedTime is forbidden for years before 2050",
                });
            }
            (full, bytes.get(4..14).unwrap_or(&[]))
        }
        _ => {
            return Err(PkiError::Certificate {
                what: "unexpected ASN.1 Time tag",
            });
        }
    };
    let month = u64::from(parse_2digits(rest, 0)?);
    let day = u64::from(parse_2digits(rest, 2)?);
    let hour = u64::from(parse_2digits(rest, 4)?);
    let minute = u64::from(parse_2digits(rest, 6)?);
    let second = u64::from(parse_2digits(rest, 8)?);
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(PkiError::Certificate {
            what: "X.509 timestamp field out of range",
        });
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day || year < 1970 {
        return Err(PkiError::Certificate {
            what: "X.509 calendar day out of range",
        });
    }
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or(PkiError::Certificate {
            what: "X.509 timestamp Unix seconds overflow",
        })
}

/// Extracts the canonical positive big-endian `serialNumber` bytes (without DER sign `0x00`) from
/// a DER-encoded X.509 certificate.
pub fn extract_cert_serial(cert_der: impl AsRef<[u8]>) -> Result<Vec<u8>, PkiError> {
    let (outer_tag, outer_val, outer_tail) = read_der_tlv(cert_der.as_ref())?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "X.509 outer container is not a single SEQUENCE",
        });
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 TBSCertificate is not SEQUENCE",
        });
    }
    let (first_tag, first_val, after_first) = read_der_tlv(tbs_val)?;
    let serial_bytes = if first_tag == 0xA0 {
        let (serial_tag, serial_val, _) = read_der_tlv(after_first)?;
        if serial_tag != 0x02 {
            return Err(PkiError::Certificate {
                what: "X.509 serialNumber is not INTEGER",
            });
        }
        serial_val
    } else if first_tag == 0x02 {
        first_val
    } else {
        return Err(PkiError::Certificate {
            what: "unexpected tag at start of TBSCertificate",
        });
    };
    let (&first_byte, rest) = serial_bytes.split_first().ok_or(PkiError::Certificate {
        what: "X.509 serialNumber is empty",
    })?;
    if (first_byte & 0x80) != 0 {
        return Err(PkiError::Certificate {
            what: "X.509 serialNumber must be positive",
        });
    }
    let trimmed = if first_byte == 0x00 {
        let Some(&second) = rest.first() else {
            return Err(PkiError::Certificate {
                what: "X.509 serialNumber is zero",
            });
        };
        if (second & 0x80) == 0 {
            return Err(PkiError::Certificate {
                what: "X.509 serialNumber has non-minimal DER leading zero",
            });
        }
        rest
    } else {
        serial_bytes
    };
    if trimmed.is_empty() || trimmed.len() > MAX_CERT_SERIAL_LEN {
        return Err(PkiError::Certificate {
            what: "X.509 serialNumber exceeds 20-byte maximum",
        });
    }
    Ok(trimmed.to_vec())
}

/// Extracts `(not_before_unix, not_after_unix)` from a DER-encoded X.509 certificate.
pub fn extract_cert_validity(cert_der: impl AsRef<[u8]>) -> Result<(u64, u64), PkiError> {
    let (outer_tag, outer_val, outer_tail) = read_der_tlv(cert_der.as_ref())?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "X.509 outer container is not a single SEQUENCE",
        });
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 TBSCertificate is not SEQUENCE",
        });
    }
    let (first_tag, _, after_first) = read_der_tlv(tbs_val)?;
    let after_serial = if first_tag == 0xA0 {
        let (serial_tag, _, rest) = read_der_tlv(after_first)?;
        if serial_tag != 0x02 {
            return Err(PkiError::Certificate {
                what: "X.509 serialNumber is not INTEGER",
            });
        }
        rest
    } else if first_tag == 0x02 {
        after_first
    } else {
        return Err(PkiError::Certificate {
            what: "unexpected tag at start of TBSCertificate",
        });
    };
    let (sig_tag, _, after_sig) = read_der_tlv(after_serial)?;
    if sig_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 signature AlgorithmIdentifier is not SEQUENCE",
        });
    }
    let (issuer_tag, _, after_issuer) = read_der_tlv(after_sig)?;
    if issuer_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 issuer is not SEQUENCE",
        });
    }
    let (val_tag, val_body, _) = read_der_tlv(after_issuer)?;
    if val_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 Validity is not SEQUENCE",
        });
    }
    let (start_tag, start_bytes, rest) = read_der_tlv(val_body)?;
    let (end_tag, end_bytes, val_tail) = read_der_tlv(rest)?;
    if !val_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "trailing data inside X.509 Validity SEQUENCE",
        });
    }
    let not_before = parse_x509_time_element(start_tag, start_bytes)?;
    let not_after = parse_x509_time_element(end_tag, end_bytes)?;
    if not_after <= not_before {
        return Err(PkiError::Certificate {
            what: "X.509 notAfter is not strictly after notBefore",
        });
    }
    Ok((not_before, not_after))
}

/// Validates a leaf certificate's `[notBefore, notAfter)` window and `max_lifetime_secs` cap at
/// `now_unix`.
pub fn verify_cert_validity_window(
    cert_der: &[u8],
    now_unix: u64,
    max_lifetime_secs: u64,
) -> Result<(), CertValidityError> {
    let (not_before, not_after) =
        extract_cert_validity(cert_der).map_err(|_err| CertValidityError::Malformed)?;
    if not_after.saturating_sub(not_before) > max_lifetime_secs {
        return Err(CertValidityError::ExceedsMaxLifetime);
    }
    if now_unix < not_before {
        return Err(CertValidityError::NotValidYet);
    }
    if now_unix >= not_after {
        return Err(CertValidityError::Expired);
    }
    Ok(())
}

/// OID `2.5.29.19` (`id-ce-basicConstraints`).
const OID_BASIC_CONSTRAINTS_DER: &[u8] = &[0x55, 0x1D, 0x13];
/// OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SAN_DER: &[u8] = &[0x55, 0x1D, 0x11];

/// Parsed `TBSCertificate` trailing fields after `validity` (`subject`, raw `spki_tlv`, and
/// optional `[3] EXPLICIT Extensions` body).
struct ParsedTbsTail<'a> {
    spki_tlv: &'a [u8],
    extensions_seq_body: Option<&'a [u8]>,
}

fn parse_tbs_tail(cert_der: &[u8]) -> Result<ParsedTbsTail<'_>, PkiError> {
    let (outer_tag, outer_val, outer_tail) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "X.509 outer container is not a single SEQUENCE",
        });
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 TBSCertificate is not SEQUENCE",
        });
    }
    let (first_tag, _, after_first) = read_der_tlv(tbs_val)?;
    let after_serial = if first_tag == 0xA0 {
        let (serial_tag, _, rest) = read_der_tlv(after_first)?;
        if serial_tag != 0x02 {
            return Err(PkiError::Certificate {
                what: "X.509 serialNumber is not INTEGER",
            });
        }
        rest
    } else if first_tag == 0x02 {
        after_first
    } else {
        return Err(PkiError::Certificate {
            what: "unexpected tag at start of TBSCertificate",
        });
    };
    let (_, _, after_sig) = read_der_tlv(after_serial)?;
    let (_, _, after_issuer) = read_der_tlv(after_sig)?;
    let (_, _, after_validity) = read_der_tlv(after_issuer)?;
    let (_, _, after_subject) = read_der_tlv(after_validity)?;
    let (spki_tag, _, mut tail) = read_der_tlv(after_subject)?;
    if spki_tag != 0x30 {
        return Err(PkiError::Certificate {
            what: "X.509 SubjectPublicKeyInfo is not SEQUENCE",
        });
    }
    let spki_len = after_subject.len().saturating_sub(tail.len());
    let spki_tlv = after_subject.get(..spki_len).ok_or(PkiError::Certificate {
        what: "X.509 SubjectPublicKeyInfo slice out of bounds",
    })?;

    let mut extensions_seq_body = None;
    while !tail.is_empty() {
        let (tag, body, next) = read_der_tlv(tail)?;
        tail = next;
        if tag == 0xA3 {
            if extensions_seq_body.is_some() {
                return Err(PkiError::Certificate {
                    what: "duplicate X.509 [3] extensions wrapper",
                });
            }
            let (ext_seq_tag, ext_seq_body, ext_tail) = read_der_tlv(body)?;
            if ext_seq_tag != 0x30 || !ext_tail.is_empty() {
                return Err(PkiError::Certificate {
                    what: "X.509 extensions wrapper is not SEQUENCE",
                });
            }
            extensions_seq_body = Some(ext_seq_body);
        }
    }
    Ok(ParsedTbsTail {
        spki_tlv,
        extensions_seq_body,
    })
}

/// Scans every X.509 v3 extension in `cert_der`, rejecting duplicate extension OIDs per
/// RFC 5280 §4.2, and returns the `extnValue` octets of `target_oid` if present.
pub(crate) fn find_cert_extension<'a>(
    cert_der: &'a [u8],
    target_oid: &[u8],
) -> Result<Option<&'a [u8]>, PkiError> {
    Ok(find_cert_extension_with_criticality(cert_der, target_oid)?.map(|(_critical, value)| value))
}

/// Like [`find_cert_extension`] but also returns the extension's `critical` flag (`false` when the
/// optional `BOOLEAN` is absent, per RFC 5280 `DEFAULT FALSE`).
pub(crate) fn find_cert_extension_with_criticality<'a>(
    cert_der: &'a [u8],
    target_oid: &[u8],
) -> Result<Option<(bool, &'a [u8])>, PkiError> {
    let parsed = parse_tbs_tail(cert_der)?;
    let Some(mut exts) = parsed.extensions_seq_body else {
        return Ok(None);
    };
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    let mut found: Option<(bool, &[u8])> = None;
    while !exts.is_empty() {
        let (ext_tag, ext_body, next) = read_der_tlv(exts)?;
        exts = next;
        if ext_tag != 0x30 {
            return Err(PkiError::Certificate {
                what: "X.509 Extension is not SEQUENCE",
            });
        }
        let (oid_tag, oid_val, mut after_oid) = read_der_tlv(ext_body)?;
        if oid_tag != 0x06 {
            return Err(PkiError::Certificate {
                what: "X.509 Extension OID is not OBJECT IDENTIFIER",
            });
        }
        if seen_oids.contains(&oid_val) {
            return Err(PkiError::Certificate {
                what: "X.509 certificate contains duplicate extension OID (RFC 5280 §4.2)",
            });
        }
        seen_oids.push(oid_val);
        let mut critical = false;
        if after_oid.first() == Some(&0x01) {
            let (_, bool_bytes, rest) = read_der_tlv(after_oid)?;
            critical = bool_bytes == [0xFF];
            after_oid = rest;
        }
        let (oct_tag, oct_val, oct_tail) = read_der_tlv(after_oid)?;
        if oct_tag != 0x04 || !oct_tail.is_empty() {
            return Err(PkiError::Certificate {
                what: "X.509 Extension extnValue is not OCTET STRING",
            });
        }
        if oid_val == target_oid {
            found = Some((critical, oct_val));
        }
    }
    Ok(found)
}

/// OID `2.5.29.30` (`id-ce-nameConstraints`).
const OID_NAME_CONSTRAINTS_DER: &[u8] = &[0x55, 0x1D, 0x1E];

/// Returns `true` when `cert_der` carries a **critical** `NameConstraints` extension
/// (RFC 5280 §4.2.1.10), as required on every Tier-1 Issuing CA in strict trust mode.
pub fn has_critical_name_constraints(cert_der: impl AsRef<[u8]>) -> Result<bool, PkiError> {
    Ok(
        find_cert_extension_with_criticality(cert_der.as_ref(), OID_NAME_CONSTRAINTS_DER)?
            .is_some_and(|(critical, _value)| critical),
    )
}

/// Extracts the DER-encoded `SubjectPublicKeyInfo` (`SPKI`) from an X.509 certificate.
pub fn extract_cert_spki(cert_der: impl AsRef<[u8]>) -> Result<Vec<u8>, PkiError> {
    Ok(parse_tbs_tail(cert_der.as_ref())?.spki_tlv.to_vec())
}

/// Extracts `(is_ca, path_len_constraint)` from an X.509 v3 certificate's `BasicConstraints`
/// extension (`RFC 5280 §4.2.1.9`). Returns `(false, None)` when the extension is absent.
pub fn extract_basic_constraints(cert_der: impl AsRef<[u8]>) -> Result<(bool, Option<u64>), PkiError> {
    let Some(bc_octets) = find_cert_extension(cert_der.as_ref(), OID_BASIC_CONSTRAINTS_DER)? else {
        return Ok((false, None));
    };
    let (seq_tag, mut body, tail) = read_der_tlv(bc_octets)?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "BasicConstraints value is not SEQUENCE",
        });
    }
    let mut is_ca = false;
    let mut path_len = None;
    if !body.is_empty() && body.first() == Some(&0x01) {
        let (_, bool_bytes, rest) = read_der_tlv(body)?;
        body = rest;
        is_ca = match bool_bytes {
            [0x00] => false,
            [0xFF] => true,
            _ => {
                return Err(PkiError::Certificate {
                    what: "BasicConstraints cA BOOLEAN is not canonical DER",
                });
            }
        };
    }
    if !body.is_empty() {
        let (int_tag, int_bytes, rest) = read_der_tlv(body)?;
        if int_tag != 0x02 || !rest.is_empty() || int_bytes.is_empty() || int_bytes.len() > 8 {
            return Err(PkiError::Certificate {
                what: "BasicConstraints pathLenConstraint is invalid",
            });
        }
        if int_bytes.first().is_some_and(|&b| (b & 0x80) != 0) {
            return Err(PkiError::Certificate {
                what: "BasicConstraints pathLenConstraint must be non-negative",
            });
        }
        let mut acc = 0_u64;
        for &b in int_bytes {
            acc = (acc << 8) | u64::from(b);
        }
        path_len = Some(acc);
    }
    Ok((is_ca, path_len))
}

/// Extracts all RFC 5280 `uniformResourceIdentifier` (`[6] IMPLICIT IA5String`) SAN entries from
/// an X.509 v3 certificate.
pub fn extract_cert_san_uris(cert_der: impl AsRef<[u8]>) -> Result<Vec<String>, PkiError> {
    let Some(san_octets) = find_cert_extension(cert_der.as_ref(), OID_SAN_DER)? else {
        return Ok(Vec::new());
    };
    let (seq_tag, mut gn_body, tail) = read_der_tlv(san_octets)?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err(PkiError::Certificate {
            what: "SubjectAltName value is not SEQUENCE",
        });
    }
    let mut uris = Vec::new();
    while !gn_body.is_empty() {
        let (tag, val, next) = read_der_tlv(gn_body)?;
        gn_body = next;
        if tag == 0x86 {
            let s = std::str::from_utf8(val).map_err(|_err| PkiError::Certificate {
                what: "URI SAN is not valid UTF-8/ASCII",
            })?;
            uris.push(s.to_owned());
        }
    }
    Ok(uris)
}

/// Encodes `der` bytes into RFC 7468 64-column PEM armor (`-----BEGIN {label}-----`).
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64_STD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decodes all PEM blocks matching `expected_label` from `text` into DER byte vectors.
pub fn decode_pem_blocks(text: &str, expected_label: &str) -> Result<Vec<Vec<u8>>, PkiError> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut blocks = Vec::new();
    let mut collecting: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == begin {
            if collecting.is_some() {
                return Err(PkiError::Certificate {
                    what: "nested PEM BEGIN header",
                });
            }
            collecting = Some(String::new());
        } else if line == end {
            let Some(b64) = collecting.take() else {
                return Err(PkiError::Certificate {
                    what: "unmatched PEM END footer",
                });
            };
            let der = B64_STD
                .decode(b64.as_bytes())
                .map_err(|_err| PkiError::Certificate {
                    what: "invalid base64 inside PEM block",
                })?;
            blocks.push(der);
        } else if let Some(buf) = collecting.as_mut() {
            buf.push_str(line);
        }
    }
    if collecting.is_some() {
        return Err(PkiError::Certificate {
            what: "unterminated PEM block",
        });
    }
    Ok(blocks)
}

/// Decodes one or more PEM `CERTIFICATE` blocks, or falls back to a single raw DER certificate.
pub fn decode_pem_cert_chain_or_der(bytes: &[u8]) -> Result<Vec<Vec<u8>>, PkiError> {
    if bytes.is_empty() {
        return Err(PkiError::Certificate {
            what: "certificate input is empty",
        });
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains("-----BEGIN ")
    {
        let blocks = decode_pem_blocks(text, "CERTIFICATE")?;
        if blocks.is_empty() {
            return Err(PkiError::Certificate {
                what: "PEM input contained zero CERTIFICATE blocks",
            });
        }
        return Ok(blocks);
    }
    Ok(vec![bytes.to_vec()])
}

/// Decodes either a single PEM block matching `expected_label` or raw DER bytes.
pub fn decode_pem_or_der(bytes: &[u8], expected_label: &str) -> Result<Vec<u8>, PkiError> {
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains("-----BEGIN ")
    {
        let mut blocks = decode_pem_blocks(text, expected_label)?;
        if blocks.len() != 1 {
            return Err(PkiError::Certificate {
                what: "expected exactly one PEM block",
            });
        }
        return blocks.pop().ok_or(PkiError::Certificate {
            what: "missing PEM block",
        });
    }
    Ok(bytes.to_vec())
}

fn parse_2digits(bytes: &[u8], offset: usize) -> Result<u8, PkiError> {
    let hi = *bytes.get(offset).ok_or(PkiError::Certificate {
        what: "truncated timestamp digits",
    })?;
    let lo = *bytes.get(offset + 1).ok_or(PkiError::Certificate {
        what: "truncated timestamp digits",
    })?;
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return Err(PkiError::Certificate {
            what: "non-digit byte in X.509 timestamp",
        });
    }
    Ok((hi - b'0') * 10 + (lo - b'0'))
}

const fn is_leap_year(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days algorithm converting Unix epoch days (`1970-01-01 = 0`) to
/// `(year, month, day)`.
fn civil_from_days(days_since_epoch: u64) -> Result<(u64, u64, u64), PkiError> {
    let z = days_since_epoch
        .checked_add(719_468)
        .ok_or(PkiError::Certificate {
            what: "timestamp days overflow",
        })?;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Ok((year, m, d))
}

/// Inverse civil-to-days conversion for `year >= 1970`.
fn days_from_civil(year: u64, month: u64, day: u64) -> Result<u64, PkiError> {
    let y = if month <= 2 {
        year.checked_sub(1).ok_or(PkiError::Certificate {
            what: "year underflow",
        })?
    } else {
        year
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let total = era * 146_097 + doe;
    total.checked_sub(719_468).ok_or(PkiError::Certificate {
        what: "date precedes 1970-01-01 Unix epoch",
    })
}
