//! The test vectors of DESIGN.md section 13.1, one for every construction of the crate.
//!
//! A vector pins a format: a change that makes one fail is a change of the format, which belongs in
//! DESIGN.md and its decision log, not in a new vector.
//!
//! Where a standard publishes vectors they are taken from it: RFC 8032 for Ed25519 and RFC 7748 for X25519.
//! The vectors of wgmesh's own constructions were computed by `tests/vectors/generate.py`, which shares no
//! code with the crate: Python's `hashlib` and `hmac`, the OpenSSL command line for Ed25519, X25519 and
//! Argon2id, and an XChaCha20-Poly1305 written from RFC 8439 and checked against that RFC's vector. Each
//! value below is therefore computed twice, there and by the crate. Every key and passphrase is test data.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{TestResult, hex, hex_array, run};
use wgmesh_proto::signed::Validated;
use wgmesh_proto::{
    FreshnessStmt, KeyId, MeshId, NodeId, NodeRecord, Redemption, Roster, SigAlg, SigPublicKey, WgPublicKey,
    wire,
};
use wgmesh_trust::seal::{self, SealParams};
use wgmesh_trust::{
    AuthoritySecretKey, ChannelBinding, CredentialSecretKey, EnrolFingerprint, Fingerprint, HelloAuth,
    HelloNonce, IdentitySecretKey, InviteSeed, KeyError, Passphrase, Psk, SealError, Signature, Signed,
    SignedError, WgSecretKey, check_signature_key, roster_hash,
};

// The inputs of generate.py.

/// The mesh id: 0x00 to 0x1F.
fn mesh() -> MeshId {
    MeshId::from_bytes(run(0x00))
}

/// The signing key, whose private bytes are 0x20 to 0x3F, as an identity key. The vectors sign with the
/// same bytes in each of the three roles, and the role changes no byte of a signature.
fn signer() -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&run(0x20))
}

/// The signing key as an authority key.
fn authority() -> AuthoritySecretKey {
    AuthoritySecretKey::from_bytes(&run(0x20))
}

/// The signing key as an invite credential key.
fn credential() -> CredentialSecretKey {
    CredentialSecretKey::from_bytes(&run(0x20))
}

/// The WireGuard key, whose private bytes are 0x40 to 0x5F.
fn wg_key() -> WgSecretKey {
    WgSecretKey::from_bytes(&run(0x40))
}

/// The preshared key: 0x60 to 0x7F.
fn psk() -> Psk {
    Psk::from_bytes(&run(0x60))
}

/// The invite seed: 0x80 to 0x9F.
fn invite_seed() -> InviteSeed {
    InviteSeed::from_bytes(&run(0x80))
}

/// Node 258, which is 0x0102: its two bytes differ, so their order shows.
fn node() -> NodeId {
    NodeId::new(0x0102).expect("258 is a node id")
}

/// The passphrase of the sealed vectors.
fn passphrase() -> Passphrase {
    Passphrase::from("correct horse battery staple".to_owned())
}

/// The public half of [`signer`], from OpenSSL.
const SIG_PUBLIC: &str = "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7";
/// The public half of [`wg_key`], from OpenSSL.
const WG_PUBLIC: &str = "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a";

// Published vectors.

#[test]
fn the_public_keys_of_rfc_7748_follow_from_its_private_keys() {
    // RFC 7748 section 6.1: Alice's and Bob's keys.
    let pairs = [
        (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ),
        (
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        ),
    ];
    for (private, public) in pairs {
        let key = WgSecretKey::from_bytes(&hex_array(private));
        assert_eq!(key.public_key(), WgPublicKey::from_bytes(hex_array(public)));
        // The private key is kept as it was given, unclamped.
        assert_eq!(key.expose_bytes(), &hex_array::<32>(private));
    }
}

#[test]
fn the_public_keys_of_rfc_8032_follow_from_its_private_keys() {
    // RFC 8032 section 7.1, TEST 1 to TEST 3. Their signatures are pinned beside the signing code, in
    // `src/sig.rs`, because this crate signs no bare message through its public interface.
    let pairs = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        ),
    ];
    for (private, public) in pairs {
        let key = IdentitySecretKey::from_bytes(&hex_array(private));
        assert_eq!(key.public_key(), SigPublicKey::ed25519(hex_array(public)));
        assert_eq!(check_signature_key(key.public_key()), Ok(()));
    }
}

// Keys and fingerprints.

#[test]
fn the_vector_keys_have_the_public_halves_openssl_computes() {
    assert_eq!(
        signer().public_key(),
        SigPublicKey::ed25519(hex_array(SIG_PUBLIC))
    );
    assert_eq!(
        signer().public_key().key_id(),
        KeyId::from_bytes(hex_array("b44f3af856a894a2"))
    );
    assert_eq!(
        wg_key().public_key(),
        WgPublicKey::from_bytes(hex_array(WG_PUBLIC))
    );
}

#[test]
fn a_fingerprint_is_four_bytes_of_sha_256_over_the_label_and_the_public_key_or_the_secret() {
    // SHA-256("wgmesh/v1/fp" || 0x01 || Ed25519 public key): the key as it travels, type byte first.
    assert_eq!(signer().fingerprint().to_string(), "F6B3DAE8");
    assert_eq!(
        Fingerprint::of_sig_key(&SigPublicKey::ed25519(hex_array(SIG_PUBLIC))).as_bytes(),
        &hex_array::<4>("f6b3dae8")
    );
    // SHA-256("wgmesh/v1/fp" || X25519 public key).
    assert_eq!(wg_key().fingerprint().to_string(), "F3DA9BE5");
    assert_eq!(
        Fingerprint::of_wg_key(&WgPublicKey::from_bytes(hex_array(WG_PUBLIC))).to_string(),
        "F3DA9BE5"
    );
    // SHA-256("wgmesh/v1/fp" || secret), for the symmetric ones.
    assert_eq!(psk().fingerprint().to_string(), "04E1C0CF");
    assert_eq!(invite_seed().fingerprint().to_string(), "36E0DD07");
}

#[test]
fn the_enrolment_fingerprint_is_sixteen_bytes_of_sha_256_in_base32() {
    // SHA-256("wgmesh/v1/enrol-fp" || mesh id || node id 258 as 0x0102 || 0x01 || Ed25519 public key),
    // its first 16 bytes in RFC 4648 base32, upper case, unpadded, in groups of four (generate.py).
    let node = NodeId::new(0x0102).expect("a node id");
    let fingerprint = EnrolFingerprint::of(mesh(), node, &signer().public_key());
    assert_eq!(
        fingerprint.as_bytes(),
        &hex_array::<16>("8b3353781176486da6cc514f0f9f2fcf")
    );
    assert_eq!(fingerprint.to_string(), "RMZV G6AR OZEG 3JWM KFHQ 7HZP Z4");
    assert_eq!(
        format!("{fingerprint:?}"),
        "EnrolFingerprint(RMZV G6AR OZEG 3JWM KFHQ 7HZP Z4)"
    );
    // The node id is bound in, byte order and all: node 513 is 0x0201.
    let swapped = EnrolFingerprint::of(
        mesh(),
        NodeId::new(0x0201).expect("a node id"),
        &signer().public_key(),
    );
    assert_eq!(swapped.to_string(), "2NS2 WIAN NDAQ 2UOX PKYY ZO2C CQ");
    // So is the mesh.
    let elsewhere = EnrolFingerprint::of(MeshId::from_bytes([0xEE; 32]), node, &signer().public_key());
    assert_ne!(elsewhere, fingerprint);
}

#[test]
fn debug_of_a_secret_is_its_type_and_its_fingerprint() {
    assert_eq!(format!("{:?}", signer()), "IdentitySecretKey(#F6B3DAE8)");
    assert_eq!(format!("{:?}", authority()), "AuthoritySecretKey(#F6B3DAE8)");
    assert_eq!(format!("{:?}", credential()), "CredentialSecretKey(#F6B3DAE8)");
    assert_eq!(format!("{:?}", wg_key()), "WgSecretKey(#F3DA9BE5)");
    assert_eq!(format!("{:?}", psk()), "Psk(#04E1C0CF)");
    assert_eq!(format!("{:?}", invite_seed()), "InviteSeed(#36E0DD07)");
    assert_eq!(format!("{:?}", signer().fingerprint()), "Fingerprint(#F6B3DAE8)");
}

// The signing input and the signatures over it.

/// A payload encoded by hand in generate.py, and the Ed25519 signature OpenSSL made with [`signer`] over
/// `"wgmesh/v1/sig" || kind || 0x01 || key id || mesh id || payload`.
struct ObjectVector {
    kind: u32,
    payload: &'static str,
    signature: &'static str,
    /// The encoded envelope of the vector, which seeds the fuzz target `signed`.
    seed: &'static [u8],
}

/// The smallest roster: format 1, the mesh id, serial 12, one authority and the parameters.
const ROSTER: ObjectVector = ObjectVector {
    kind: 1,
    payload: "08011220000102030405060708090a0b0c0d0e0f101112131415161718191a1b
              1c1d1e1f180c2080a4a7da062a210129acbae141bccaf0b22e1a94d34d0bc736
              1e526d0bfe12c89794bc9322966dd732310a0d3130302e38302e372e302f3234
              10800a1a0d6d6573682e696e7465726e616c200128013080ea49380148bd4450
              bf44",
    signature: "fb7f278a344d0235d372621520edf03ccf7531822ed7870e44f29c4ac3bcf69d
                4946ae2be64ec24cb16fd0d083850b666124bd955fa4f7a25fe92026311ade04",
    seed: include_bytes!("../fuzz/corpus/signed/roster"),
};

/// The record of node 258 with the mesh key [`wg_key`] and port 51821.
const NODE_RECORD: ObjectVector = ObjectVector {
    kind: 2,
    payload: "0a20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d
              1e1f1082021880a4a7da06222079a631eede1bf9c98f12032cdeadd0e7a07939
              8fc786b88cc846ec89af85a51a30ed940340015880a4a7da066080f281de06",
    signature: "8b43d662bc35581edce37f5d360f48e0e476587ead62ca313a0a821d7f74cad9
                46f64eed87b3a3dbed71f8341df86f59f0b64621ed9cf2739c6e09a19ef26f0a",
    seed: include_bytes!("../fuzz/corpus/signed/node-record"),
};

/// The redemption of node 258, which names [`signer`]'s public key as the new identity key.
const REDEMPTION: ObjectVector = ObjectVector {
    kind: 3,
    payload: "0a20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d
              1e1f1082021a210129acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c8
              9794bc9322966dd720aca6a7da06",
    signature: "40b4be59e56b21aabd351344eabc9b5e4ad78412a16f4fa1726a8bac5955e407
                54444ade6a85a1af8741da40ef0f3bee44f6ef7d0ef9d46bc6679de70d4c4600",
    seed: include_bytes!("../fuzz/corpus/signed/redemption"),
};

/// A freshness statement about serial 12.
const FRESHNESS: ObjectVector = ObjectVector {
    kind: 4,
    payload: "0a20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d
              1e1f100c1a206696b63a73cedd77778aaa80e2d4e31dc8b4de59346599e24016
              63648a1e04c02090c0a7da06",
    signature: "b5e8659e960bcd56ea39d9590b8afb128b4d2acd2685c5584722759186b6364d
                33bb69e75bacfe935117b84cd34f5d51d6154011ec4cc64a6502721bdbafd90c",
    seed: include_bytes!("../fuzz/corpus/signed/freshness"),
};

impl ObjectVector {
    /// The envelope of the vector, built from its constants alone.
    fn envelope(&self) -> wire::Signed {
        wire::Signed {
            kind: self.kind,
            payload: hex(self.payload),
            key_id: hex("b44f3af856a894a2"),
            alg: 1,
            sig: hex(self.signature),
        }
    }

    /// Signing the payload gives the vector's envelope, and the vector's envelope verifies.
    fn check<T: Validated + std::fmt::Debug>(&self, sign: impl Fn(&T) -> Signed<T>) -> TestResult {
        let object = T::from_payload(hex(self.payload))?;
        assert_eq!(sign(&object).into_wire(), self.envelope());

        let verified = Signed::<T>::from_wire(self.envelope())?.verify(mesh(), signer().public_key())?;
        assert_eq!(verified.object().payload(), hex(self.payload));
        assert_eq!(verified.signer(), signer().public_key());
        assert_eq!(verified.to_wire(), self.envelope());

        // The stored form is the seed of the fuzz corpus, and the seed verifies.
        assert_eq!(verified.encode()?, self.seed);
        let reloaded = Signed::<T>::decode(self.seed)?.verify(mesh(), signer().public_key())?;
        assert_eq!(reloaded.object().payload(), hex(self.payload));
        Ok(())
    }
}

#[test]
fn a_signed_roster_is_the_vector() -> TestResult {
    ROSTER.check::<Roster>(|roster| authority().sign(roster))
}

#[test]
fn a_signed_node_record_is_the_vector() -> TestResult {
    NODE_RECORD.check::<NodeRecord>(|record| signer().sign(record))
}

#[test]
fn a_signed_redemption_is_the_vector() -> TestResult {
    REDEMPTION.check::<Redemption>(|redemption| credential().sign(redemption))
}

#[test]
fn a_signed_freshness_statement_is_the_vector() -> TestResult {
    FRESHNESS.check::<FreshnessStmt>(|statement| signer().sign(statement))
}

#[test]
fn the_roster_hash_is_sha_256_of_the_payload() -> TestResult {
    let roster = Roster::from_payload(hex(ROSTER.payload))?;
    assert_eq!(
        roster_hash(&roster).as_bytes(),
        &hex_array::<32>("0f8834dc666522f44a92bd817b1480379c3dcf951bbe202b95b5740584bdc0e8")
    );
    Ok(())
}

// What strict verification refuses.

/// The neutral element of the curve in its canonical encoding: the point of order 1.
const NEUTRAL: &str = "0100000000000000000000000000000000000000000000000000000000000000";

/// The eight points of small order in their canonical encodings, with orders 1, 2, 4, 4, 8, 8, 8 and 8.
/// generate.py multiplies each by its order to check it.
const SMALL_ORDER: [&str; 8] = [
    NEUTRAL,
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

/// The vector's freshness statement in an envelope that names `key` and carries `signature`.
fn freshness_envelope(key: &SigPublicKey, signature: &[u8]) -> Signed<FreshnessStmt> {
    let envelope = wire::Signed {
        kind: 4,
        payload: hex(FRESHNESS.payload),
        key_id: key.key_id().into(),
        alg: 1,
        sig: signature.to_vec(),
    };
    Signed::from_wire(envelope).expect("the envelope is well formed")
}

#[test]
fn a_key_of_small_order_is_refused_whatever_the_signature() {
    // R is the neutral element and s is 0. Under the neutral element as key, [s]B = R + [k]A holds for
    // every message, so plain Ed25519 verification accepts this signature for anything.
    let forged = [hex(NEUTRAL), vec![0; 32]].concat();
    for encoded in SMALL_ORDER {
        let key = SigPublicKey::ed25519(hex_array(encoded));
        let key_id = key.key_id();
        assert_eq!(check_signature_key(key), Err(KeyError::SmallOrder { key_id }));

        let error = freshness_envelope(&key, &forged)
            .verify(mesh(), key)
            .expect_err("a weak key");
        let SignedError::Key { source, .. } = error else {
            panic!("{error:?}")
        };
        assert_eq!(source, KeyError::SmallOrder { key_id });
    }
}

/// The y coordinates from 0 to 18 that belong to a point of large order. Each of them plus the field prime
/// p = 2^255 - 19 still fits in 255 bits, which gives the point a second encoding that is not canonical. Of
/// the other y coordinates below 19, 0 and 1 belong to points of small order and the rest to no point.
/// generate.py finds the three groups with arithmetic of its own.
const LARGE_ORDER_BELOW_19: [u8; 10] = [3, 4, 5, 6, 9, 10, 14, 15, 16, 18];

/// The 32 bytes with the y coordinate `p + y` and the given sign bit, for a `y` up to 18. In little-endian
/// order `p` is 0xED, thirty times 0xFF and 0x7F, so adding `y` changes the first byte alone.
fn above_the_prime(y: u8, sign: bool) -> [u8; 32] {
    let mut encoded = [0xFF; 32];
    encoded[0] = 0xED + y;
    encoded[31] = if sign { 0xFF } else { 0x7F };
    encoded
}

#[test]
fn a_key_in_another_encoding_than_the_canonical_one_is_refused() {
    // Every byte string whose y coordinate is not below the prime: 19 values, each with either sign bit.
    // RFC 8032 section 5.1.3 decodes none of them. The library decodes them by the rules of ZIP-215, so
    // without a check of this crate's own, 20 of them would be second names of ordinary keys.
    for y in 0..=18_u8 {
        for sign in [false, true] {
            let key = SigPublicKey::ed25519(above_the_prime(y, sign));
            let key_id = key.key_id();
            let expected = match y {
                0 | 1 => KeyError::SmallOrder { key_id },
                _ if LARGE_ORDER_BELOW_19.contains(&y) => KeyError::NotCanonical { key_id },
                _ => KeyError::NotAPoint { key_id },
            };
            assert_eq!(
                check_signature_key(key),
                Err(expected),
                "y = p + {y}, sign bit {sign}"
            );
            // Verification refuses the key as well, before it looks at the signature.
            let error = freshness_envelope(&key, &hex(FRESHNESS.signature))
                .verify(mesh(), key)
                .expect_err("no key");
            let SignedError::Key { source, .. } = error else {
                panic!("{error:?}")
            };
            assert_eq!(source, expected, "y = p + {y}, sign bit {sign}");
        }
    }
    // The sign bit on x = 0, which no canonical encoding sets. The two points with x = 0 have small order.
    for encoded in [
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ] {
        let key = SigPublicKey::ed25519(hex_array(encoded));
        let key_id = key.key_id();
        assert_eq!(check_signature_key(key), Err(KeyError::SmallOrder { key_id }));
    }
    // The same ten points in their canonical encoding are keys like any other: what is refused above is
    // the encoding, not the point.
    for y in LARGE_ORDER_BELOW_19 {
        let mut encoded = [0_u8; 32];
        encoded[0] = y;
        assert_eq!(
            check_signature_key(SigPublicKey::ed25519(encoded)),
            Ok(()),
            "y = {y}"
        );
    }
}

#[test]
fn a_signature_whose_r_has_small_order_is_refused() {
    // R is the neutral element and s = k * a for the honest key's scalar a, so [s]B = R + [k]A holds and
    // plain verification accepts it. generate.py computes it from the private key.
    let forged = hex("0100000000000000000000000000000000000000000000000000000000000000
         1e053f23d87a7b452cf8899ff49e5b0257efd9585c54affb98c9c164bb1a5e06");
    let key = signer().public_key();
    let error = freshness_envelope(&key, &forged)
        .verify(mesh(), key)
        .expect_err("R has small order");
    assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
}

#[test]
fn a_signature_whose_s_is_not_reduced_is_refused() {
    // The honest signature of the freshness vector with the group order added to s: the same point
    // equation holds, and the encoding is another one.
    let malleated = hex("b5e8659e960bcd56ea39d9590b8afb128b4d2acd2685c5584722759186b6364d
         208f5f44760f11ec27b4afefb1493c66d6154011ec4cc64a6502721bdbafd91c");
    let key = signer().public_key();
    let error = freshness_envelope(&key, &malleated)
        .verify(mesh(), key)
        .expect_err("s is not reduced");
    assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
}

// The hello.

#[test]
fn a_hello_signature_is_the_vector() -> TestResult {
    // The coordinator host's WireGuard key is `wg_key`; the client's is the key whose private bytes are
    // 0x60 to 0x7F.
    let client_wg = WgSecretKey::from_bytes(&run(0x60));
    assert_eq!(
        client_wg.public_key().as_bytes(),
        &hex_array::<32>("675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f")
    );
    // SHA-256 over the coordinator host's key, then the client's.
    let binding = ChannelBinding::from_wg_keys(&wg_key().public_key(), &client_wg.public_key());
    assert_eq!(
        binding.as_bytes(),
        &hex_array::<32>("ed01a021ac73e02e5290b8db003fe67a4164ef7ce3148827abb5bb11f3c82910")
    );

    // The signed bytes are 0001 0304, the two nonces and the binding: 100 bytes, as payload of kind 5.
    let hello = HelloAuth {
        coordinator: NodeId::new(1).expect("a node id"),
        client: NodeId::new(0x0304).expect("a node id"),
        nonce_s: HelloNonce::from_bytes(run(0xA0)),
        nonce_c: HelloNonce::from_bytes(run(0xC0)),
        binding,
    };
    let expected = Signature::from_wire(
        SigAlg::Ed25519,
        &hex("d6c77d45610249b9d41b72834e82b03b5072b08f6c8ed60f5fb6952d727e1607
             c96c0dd9b63a637750b2214743547f8f297e08261d3cbb286b521389c4c60e0a"),
    )?;
    assert_eq!(signer().sign_hello(mesh(), &hello), expected);
    // On an enrolment stream the credential key signs the same construction.
    assert_eq!(credential().sign_hello(mesh(), &hello), expected);
    hello.verify(mesh(), signer().public_key(), &expected)?;
    Ok(())
}

// The derivations.

#[test]
fn a_psk_commitment_is_the_vector() {
    // SHA-256("wgmesh/v1/psk" || mesh id || 0x0102 || PSK).
    assert_eq!(
        psk().commit(mesh(), node()).as_bytes(),
        &hex_array::<32>("ac67d88643cc1bc5a806d5a70c5873eb35efa6a20ccc84337b886773be1eeb9c")
    );
}

#[test]
fn the_invite_keys_are_the_vector() -> TestResult {
    // HKDF-SHA256(IKM = seed, salt = mesh id, info = "wgmesh/v1/invite-cred" || 0x0102), 32 bytes, as an
    // Ed25519 private key; the public key is OpenSSL's.
    let credential = invite_seed().credential_key(mesh(), node())?;
    assert_eq!(
        credential.expose_bytes(),
        &hex_array::<32>("9d795271a62cfaf7b4a7c2027c04bb9eb868bea98fb5002603a54a7582ac13ff")
    );
    assert_eq!(
        credential.public_key().as_bytes(),
        &hex_array::<32>("d48fb48aa10262fb72183080dcfad9cfa2a2adebd6d72003c4e8d052681d499a")
    );
    // The same with the info "wgmesh/v1/invite-wg" || 0x0102, as an X25519 private key.
    let wg = invite_seed().wg_key(mesh(), node())?;
    assert_eq!(
        wg.expose_bytes(),
        &hex_array::<32>("3b2aefb207784339b7f479cdb528a8fa622110db3cde710fab9464c52cdb0731")
    );
    assert_eq!(
        wg.public_key().as_bytes(),
        &hex_array::<32>("9777c5dc3b271b2ba7c8ddf7f01225ee1fdd191f7753a2c3d1c7cd4861845730")
    );
    Ok(())
}

// Sealed files.

/// The salt of the sealed vectors: 0xE0 to 0xEF.
fn salt() -> [u8; seal::SALT_LEN] {
    run(0xE0)
}

/// The nonce of the sealed vectors: 0x10 to 0x27.
fn nonce() -> [u8; seal::NONCE_LEN] {
    run(0x10)
}

/// The private bytes of [`signer`] under [`passphrase`] with RFC 9106's second option. The 72-byte header
/// reads: `wgmseal`, version 1, 65536 KiB, 3 passes, 4 lanes, the salt, the nonce, 32 bytes of plaintext,
/// the header check. The key is OpenSSL's Argon2id; the ciphertext and tag are generate.py's.
const SEALED_SECOND: &str = "77676d7365616c01000100000000000300000004e0e1e2e3e4e5e6e7e8e9eaeb
                             ecedeeef101112131415161718191a1b1c1d1e1f202122232425262700000020
                             8085d5deb994b16c1fc2f792d8a7372dcdbc20e89ea6d8068c0b185e7a5d50ff
                             bb53908eb9eccc1e32b5e5605f434da42b47d1eababaf05b";

/// An empty plaintext under the same passphrase, parameters, salt and nonce: a header and a tag.
const SEALED_EMPTY: &str = "77676d7365616c01000100000000000300000004e0e1e2e3e4e5e6e7e8e9eaeb
                            ecedeeef101112131415161718191a1b1c1d1e1f202122232425262700000000
                            da04531effd60c99262304717f30a07195ca4c641c3e9b0f";

/// The private bytes of [`signer`] under parameters above the floor in both numbers: 66560 KiB (65 MiB) and
/// 4 passes. Every other vector that the gate runs is at the floor, where a reader or a writer that put the
/// floor in place of a file's own parameters would not show.
const SEALED_ABOVE_FLOOR: &str = "77676d7365616c01000104000000000400000004e0e1e2e3e4e5e6e7e8e9eaeb
                                  ecedeeef101112131415161718191a1b1c1d1e1f202122232425262700000020
                                  0adee4c93737e2f5c6604cc208ade339e8a36fa3151d1a0c6bc24c34cf6cb496
                                  c83fadf3ed7895c6e1710a0ae8a718db10d45fb09ec9509f";

/// The private bytes of [`signer`] under RFC 9106's first option: 2097152 KiB and 1 pass.
const SEALED_FIRST: &str = "77676d7365616c01002000000000000100000004e0e1e2e3e4e5e6e7e8e9eaeb
                            ecedeeef101112131415161718191a1b1c1d1e1f202122232425262700000020
                            7e928261016e313864b93cecc6894094f0e8e17625fc5b523e4f4139916c64b2
                            c9d0019a05fa26c2613cef41d9522640da52047f8bfc160d";

#[test]
fn a_sealed_file_is_the_vector() -> TestResult {
    let plaintext: [u8; 32] = run(0x20);
    let sealed = seal::seal(
        &passphrase(),
        &plaintext,
        SealParams::RFC9106_SECOND,
        salt(),
        nonce(),
    )?;
    assert_eq!(sealed, hex(SEALED_SECOND));
    assert_eq!(
        seal::open(&passphrase(), &hex(SEALED_SECOND))?.expose_bytes(),
        plaintext
    );
    Ok(())
}

#[test]
fn a_sealed_empty_plaintext_is_the_vector() -> TestResult {
    let sealed = seal::seal(&passphrase(), &[], SealParams::RFC9106_SECOND, salt(), nonce())?;
    assert_eq!(sealed, hex(SEALED_EMPTY));
    assert_eq!(seal::open(&passphrase(), &sealed)?.expose_bytes(), [0_u8; 0]);
    Ok(())
}

#[test]
fn a_file_sealed_above_the_floor_is_the_vector() -> TestResult {
    // The memory and the passes of the header are the ones Argon2id runs with, when a file is written and
    // when it is read: the key of this vector is OpenSSL's for 66560 KiB and 4 passes, and no other pair
    // of numbers gives it.
    let plaintext: [u8; 32] = run(0x20);
    let params = SealParams::new(66_560, 4, 4)?;
    let sealed = seal::seal(&passphrase(), &plaintext, params, salt(), nonce())?;
    assert_eq!(sealed, hex(SEALED_ABOVE_FLOOR));
    assert_eq!(
        seal::open(&passphrase(), &hex(SEALED_ABOVE_FLOOR))?.expose_bytes(),
        plaintext
    );
    Ok(())
}

#[test]
fn the_sealed_seeds_of_the_fuzz_corpus_pass_the_header_and_stop_before_the_key() {
    // The two seeds are the vectors with their length off by one byte.
    let truncated = include_bytes!("../fuzz/corpus/seal/truncated");
    let sealed = hex(SEALED_SECOND);
    assert_eq!(truncated.as_slice(), &sealed[..sealed.len() - 1]);
    let error = seal::open(&passphrase(), truncated).expect_err("a byte is missing");
    assert!(
        matches!(error, SealError::Truncated { len: 119, need: 120 }),
        "{error:?}"
    );

    let trailing = include_bytes!("../fuzz/corpus/seal/trailing");
    assert_eq!(trailing.as_slice(), [hex(SEALED_EMPTY), vec![0]].concat());
    let error = seal::open(&passphrase(), trailing).expect_err("a byte too many");
    assert!(
        matches!(error, SealError::TrailingBytes { extra: 1 }),
        "{error:?}"
    );
}

#[test]
#[ignore = "takes 2 GiB of memory: run with `cargo test -p wgmesh-trust --test vectors -- --ignored`"]
fn a_file_sealed_with_the_first_option_is_the_vector() -> TestResult {
    let plaintext: [u8; 32] = run(0x20);
    let sealed = seal::seal(
        &passphrase(),
        &plaintext,
        SealParams::RFC9106_FIRST,
        salt(),
        nonce(),
    )?;
    assert_eq!(sealed, hex(SEALED_FIRST));
    assert_eq!(seal::open(&passphrase(), &sealed)?.expose_bytes(), plaintext);
    Ok(())
}
