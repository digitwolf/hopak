//! The secret types through the public interface: what they show of themselves, what they cannot be made
//! to do, and what is derived from them.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use common::{TestResult, mesh, other_mesh};
use hopak_proto::{MeshId, NodeId, SigPublicKey, ValueError};
use hopak_trust::{
    AuthoritySecretKey, CredentialSecretKey, Fingerprint, IdentitySecretKey, InviteSeed, KeyError,
    Passphrase, Psk, Unsealed, WgSecretKey, check_signature_key,
};
use proptest::prelude::*;

/// Fails to compile when the type implements one of the traits.
///
/// Every type implements `Ambiguous<()>`, and a type with the trait implements `Ambiguous<Marker>` too.
/// The last line asks for "the" implementation: with one candidate the compiler infers it, with two it
/// stops.
macro_rules! assert_not_impl {
    ($type:ty: $($trait:path),+ $(,)?) => {
        const _: fn() = || {
            trait Ambiguous<A> {
                fn here() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            $({
                struct Marker;
                impl<T: ?Sized + $trait> Ambiguous<Marker> for T {}
            })+
            let _ = <$type as Ambiguous<_>>::here;
        };
    };
}

/// A secret cannot be duplicated, printed, compared, hashed, ordered or made from nothing, and gives its
/// bytes through `expose_bytes` alone: every trait here would be a second way to them, or a way to leak
/// them by accident.
macro_rules! assert_is_a_secret {
    ($($type:ty),+ $(,)?) => {
        $(assert_not_impl!(
            $type: Clone,
            Copy,
            Default,
            PartialEq,
            PartialOrd,
            std::hash::Hash,
            std::fmt::Display,
            std::fmt::LowerHex,
            std::fmt::UpperHex,
            std::ops::Deref,
            AsRef<[u8]>,
            std::borrow::Borrow<[u8]>,
            Into<Vec<u8>>,
            Into<[u8; 32]>,
        );)+
    };
}

assert_is_a_secret!(
    AuthoritySecretKey,
    IdentitySecretKey,
    CredentialSecretKey,
    WgSecretKey,
    Psk,
    InviteSeed,
    Passphrase,
    Unsealed
);

/// Whether `text` is `name`, `(#`, eight upper-case hex digits and `)`: a fingerprint and nothing else.
fn is_name_and_fingerprint(text: &str, name: &str) -> bool {
    let Some(digits) = text
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix("(#"))
        .and_then(|rest| rest.strip_suffix(")"))
    else {
        return false;
    };
    digits.len() == 8
        && digits
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
}

fn node(id: u16) -> NodeId {
    NodeId::new(id).expect("the tests use ids from 1 to 65534")
}

proptest! {
    #[test]
    fn debug_shows_a_fingerprint_and_nothing_of_the_secret(bytes in any::<[u8; 32]>()) {
        let sig = IdentitySecretKey::from_bytes(&bytes);
        let authority = AuthoritySecretKey::from_bytes(&bytes);
        let credential = CredentialSecretKey::from_bytes(&bytes);
        let wg = WgSecretKey::from_bytes(&bytes);
        let psk = Psk::from_bytes(&bytes);
        let seed = InviteSeed::from_bytes(&bytes);
        // Thirteen characters after the name cannot hold 32 bytes, in any encoding.
        prop_assert!(is_name_and_fingerprint(&format!("{sig:?}"), "IdentitySecretKey"), "{sig:?}");
        let (authority, credential) = (format!("{authority:?}"), format!("{credential:?}"));
        prop_assert!(is_name_and_fingerprint(&authority, "AuthoritySecretKey"), "{authority}");
        prop_assert!(is_name_and_fingerprint(&credential, "CredentialSecretKey"), "{credential}");
        prop_assert!(is_name_and_fingerprint(&format!("{wg:?}"), "WgSecretKey"), "{wg:?}");
        prop_assert!(is_name_and_fingerprint(&format!("{psk:?}"), "Psk"), "{psk:?}");
        prop_assert!(is_name_and_fingerprint(&format!("{seed:?}"), "InviteSeed"), "{seed:?}");
        // The alternate form, which `{:#?}` and a struct that holds a secret use, is the same.
        prop_assert_eq!(format!("{psk:#?}"), format!("{psk:?}"));
        prop_assert_eq!(format!("{:?}", Some(&sig)), format!("Some({sig:?})"));
    }

    #[test]
    fn a_key_pair_has_the_fingerprint_of_its_public_key(bytes in any::<[u8; 32]>()) {
        let sig = IdentitySecretKey::from_bytes(&bytes);
        let wg = WgSecretKey::from_bytes(&bytes);
        // The role does not enter the fingerprint: the key does.
        prop_assert_eq!(AuthoritySecretKey::from_bytes(&bytes).fingerprint(), sig.fingerprint());
        prop_assert_eq!(sig.fingerprint(), Fingerprint::of_sig_key(&sig.public_key()));
        prop_assert_eq!(wg.fingerprint(), Fingerprint::of_wg_key(&wg.public_key()));
        // The same 32 bytes as a signing key, a WireGuard key and a symmetric secret are three names.
        let psk = Psk::from_bytes(&bytes);
        prop_assert_ne!(sig.fingerprint(), wg.fingerprint());
        prop_assert_ne!(psk.fingerprint(), sig.fingerprint());
        prop_assert_ne!(psk.fingerprint(), wg.fingerprint());
        // A preshared key and an invite seed are both "the label and the secret".
        prop_assert_eq!(psk.fingerprint(), InviteSeed::from_bytes(&bytes).fingerprint());
    }

    #[test]
    fn a_secret_gives_back_the_bytes_it_was_made_of(bytes in any::<[u8; 32]>()) {
        let (sig, wg) = (IdentitySecretKey::from_bytes(&bytes), WgSecretKey::from_bytes(&bytes));
        let (psk, seed) = (Psk::from_bytes(&bytes), InviteSeed::from_bytes(&bytes));
        prop_assert_eq!(sig.expose_bytes(), &bytes);
        prop_assert_eq!(wg.expose_bytes(), &bytes);
        prop_assert_eq!(psk.expose_bytes(), &bytes);
        prop_assert_eq!(seed.expose_bytes(), &bytes);
    }

    #[test]
    fn a_secret_is_read_from_32_bytes_and_from_no_other_length(bytes in common::bytes(70)) {
        let wrong_length = |what| ValueError::Length { what, expected: 32, got: bytes.len() };
        let sig = IdentitySecretKey::try_from(bytes.as_slice());
        let wg = WgSecretKey::try_from(bytes.as_slice());
        let psk = Psk::try_from(bytes.as_slice());
        let seed = InviteSeed::try_from(bytes.as_slice());
        if let Ok(array) = <[u8; 32]>::try_from(bytes.as_slice()) {
            let (sig, wg) = (sig.expect("32 bytes are a key"), wg.expect("32 bytes are a key"));
            let (psk, seed) = (psk.expect("32 bytes are a key"), seed.expect("32 bytes are a seed"));
            prop_assert_eq!(sig.expose_bytes(), &array);
            prop_assert_eq!(wg.expose_bytes(), &array);
            prop_assert_eq!(psk.expose_bytes(), &array);
            prop_assert_eq!(seed.expose_bytes(), &array);
        } else {
            prop_assert_eq!(sig.expect_err("not 32 bytes"), wrong_length("identity key"));
            prop_assert_eq!(wg.expect_err("not 32 bytes"), wrong_length("WireGuard private key"));
            prop_assert_eq!(psk.expect_err("not 32 bytes"), wrong_length("preshared key"));
            prop_assert_eq!(seed.expect_err("not 32 bytes"), wrong_length("invite seed"));
        }
    }

    #[test]
    fn the_bits_that_x25519_clamps_do_not_change_the_public_key(bytes in any::<[u8; 32]>()) {
        // RFC 7748 section 5: the three lowest bits and the highest bit are cleared, the next one is set.
        let mut clamped = bytes;
        clamped[0] &= 0xF8;
        clamped[31] &= 0x7F;
        clamped[31] |= 0x40;
        let given = WgSecretKey::from_bytes(&bytes);
        prop_assert_eq!(given.public_key(), WgSecretKey::from_bytes(&clamped).public_key());
        prop_assert_eq!(given.expose_bytes(), &bytes);
    }

    #[test]
    fn every_honest_signing_key_has_a_public_key_that_passes_the_check(bytes in any::<[u8; 32]>()) {
        prop_assert_eq!(check_signature_key(&IdentitySecretKey::from_bytes(&bytes).public_key()), Ok(()));
    }

    #[test]
    fn a_psk_commitment_binds_the_mesh_the_node_and_the_key(
        key in any::<[u8; 32]>(),
        other_key in any::<[u8; 32]>(),
        id in 1_u16..=65_534,
        other_id in 1_u16..=65_534,
    ) {
        let psk = Psk::from_bytes(&key);
        let commit = psk.commit(mesh(), node(id));
        prop_assert_eq!(commit, Psk::from_bytes(&key).commit(mesh(), node(id)));
        prop_assert_ne!(commit, psk.commit(other_mesh(), node(id)));
        if other_id != id {
            prop_assert_ne!(commit, psk.commit(mesh(), node(other_id)));
        }
        if other_key != key {
            prop_assert_ne!(commit, Psk::from_bytes(&other_key).commit(mesh(), node(id)));
        }
    }

    /// The form of a device prepared on its gateway (decision-log row 160) binds the mesh, the device's
    /// public key and the preshared key, and never equals the node-bound form of the same key.
    #[test]
    fn a_psk_commitment_to_a_devices_key_binds_the_mesh_the_device_and_the_key(
        key in any::<[u8; 32]>(),
        other_key in any::<[u8; 32]>(),
        device in any::<[u8; 32]>(),
        other_device in any::<[u8; 32]>(),
        id in 1_u16..=65_534,
    ) {
        let psk = Psk::from_bytes(&key);
        let at = |bytes: &[u8; 32]| WgSecretKey::from_bytes(bytes).public_key();
        let commit = psk.commit_to_key(mesh(), at(&device));
        prop_assert_eq!(commit, Psk::from_bytes(&key).commit_to_key(mesh(), at(&device)));
        prop_assert_ne!(commit, psk.commit_to_key(other_mesh(), at(&device)));
        if at(&other_device) != at(&device) {
            prop_assert_ne!(commit, psk.commit_to_key(mesh(), at(&other_device)));
        }
        if other_key != key {
            prop_assert_ne!(commit, Psk::from_bytes(&other_key).commit_to_key(mesh(), at(&device)));
        }
        prop_assert_ne!(commit, psk.commit(mesh(), node(id)));
    }

    #[test]
    fn the_invite_keys_follow_from_the_seed_the_mesh_and_the_node(
        seed in any::<[u8; 32]>(),
        other_seed in any::<[u8; 32]>(),
        id in 1_u16..=65_534,
        other_id in 1_u16..=65_534,
    ) {
        let invite = InviteSeed::from_bytes(&seed);
        let credential = invite.credential_key(mesh(), node(id))?;
        let wg = invite.wg_key(mesh(), node(id))?;
        // Both sides of an invitation derive the same keys.
        let again = InviteSeed::from_bytes(&seed);
        prop_assert_eq!(again.credential_key(mesh(), node(id))?.public_key(), credential.public_key());
        prop_assert_eq!(again.wg_key(mesh(), node(id))?.public_key(), wg.public_key());
        // The two keys of one invitation share no bytes, and neither is the seed.
        prop_assert_ne!(credential.expose_bytes(), wg.expose_bytes());
        prop_assert_ne!(credential.expose_bytes(), &seed);
        prop_assert_ne!(wg.expose_bytes(), &seed);
        // Another mesh, node or seed gives other keys.
        prop_assert_ne!(
            invite.credential_key(other_mesh(), node(id))?.public_key(),
            credential.public_key()
        );
        prop_assert_ne!(invite.wg_key(other_mesh(), node(id))?.public_key(), wg.public_key());
        if other_id != id {
            let other = invite.credential_key(mesh(), node(other_id))?;
            prop_assert_ne!(other.public_key(), credential.public_key());
            prop_assert_ne!(invite.wg_key(mesh(), node(other_id))?.public_key(), wg.public_key());
        }
        if other_seed != seed {
            let other = InviteSeed::from_bytes(&other_seed);
            prop_assert_ne!(other.credential_key(mesh(), node(id))?.public_key(), credential.public_key());
            prop_assert_ne!(other.wg_key(mesh(), node(id))?.public_key(), wg.public_key());
        }
    }
}

#[test]
fn a_passphrase_shows_nothing_of_itself() {
    // Not its length either, and no fingerprint: a fast hash of a passphrase is a way around Argon2id.
    for typed in ["", "hunter2", "correct horse battery staple"] {
        assert_eq!(
            format!("{:?}", Passphrase::from(typed.to_owned())),
            "Passphrase(<secret>)"
        );
        let bytes = Passphrase::from_bytes(typed.as_bytes().to_vec());
        assert_eq!(format!("{bytes:#?}"), "Passphrase(<secret>)");
    }
}

#[test]
fn bytes_that_are_no_point_of_the_curve_are_no_signature_key() {
    // y = 2 has no x on the curve; `tests/vectors/generate.py` shows it with arithmetic of its own.
    let mut encoded = [0_u8; 32];
    encoded[0] = 2;
    let key = SigPublicKey::ed25519(encoded);
    assert_eq!(
        check_signature_key(&key),
        Err(KeyError::NotAPoint { key_id: key.key_id() })
    );
}

#[test]
fn a_key_error_names_the_key_by_its_id() {
    let key = SigPublicKey::ed25519([0; 32]);
    let error = check_signature_key(&key).expect_err("the point (x, 0) has order 4");
    assert_eq!(error, KeyError::SmallOrder { key_id: key.key_id() });
    assert_eq!(
        error.to_string(),
        format!("signature key {} has small order", key.key_id())
    );
    let mut encoded = [0_u8; 32];
    encoded[0] = 2;
    let key = SigPublicKey::ed25519(encoded);
    assert_eq!(
        check_signature_key(&key).expect_err("no point").to_string(),
        format!("signature key {} is not a point of the curve", key.key_id())
    );
    // y = 3 belongs to a point of large order; with the field prime added it is the same point in an
    // encoding that RFC 8032 refuses.
    let mut encoded = [0xFF_u8; 32];
    encoded[0] = 0xED + 3;
    encoded[31] = 0x7F;
    let key = SigPublicKey::ed25519(encoded);
    let error = check_signature_key(&key).expect_err("not canonical");
    assert_eq!(error, KeyError::NotCanonical { key_id: key.key_id() });
    assert_eq!(
        error.to_string(),
        format!(
            "signature key {} is not the canonical encoding of its point",
            key.key_id()
        )
    );
    assert_eq!(
        KeyError::Derivation.to_string(),
        "the key derivation produced no key"
    );
}

#[test]
fn an_invite_seed_moves_out_of_a_join_token() -> TestResult {
    use hopak_proto::{JoinToken, wire};

    // A token as `invite` would write it for node 5: the seed gives the keys of the roster's invite entry.
    let seed = InviteSeed::from_bytes(&[0x5E; 32]);
    let mut message = wire::Token::default();
    message.mesh_id = mesh().into();
    message.authority_pub = common::authority_key(0xA1).public_key().to_wire();
    message.roster_serial = 12;
    message.roster_hash = vec![0x33; 32];
    message.introducer = Some(wire::token::Introducer {
        node_id: 1,
        wg_pub: common::wg_key(0x11).public_key().into(),
        endpoints: vec![wire::token::Endpoint {
            class: 2,
            endpoint: "home.example.net:51821".into(),
        }],
        quic_spki_commit: Vec::new(),
    });
    message.coordinator = Some(wire::token::Coordinator {
        node_id: 1,
        wg_pub: common::wg_key(0x11).public_key().into(),
    });
    message.node_id = 5;
    message.invite_seed = seed.expose_bytes().to_vec();
    message.not_after = 1_800_000_900;
    let token = JoinToken::try_from(&message)?;

    let joined = InviteSeed::from_bytes(token.expose_invite_seed());
    let mesh: MeshId = token.mesh_id();
    assert_eq!(
        joined.credential_key(mesh, token.node_id())?.public_key(),
        seed.credential_key(mesh, node(5))?.public_key()
    );
    assert_eq!(
        joined.wg_key(mesh, token.node_id())?.public_key(),
        seed.wg_key(mesh, node(5))?.public_key()
    );
    Ok(())
}
