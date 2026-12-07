//! The hello signature of a control stream through the public interface (DESIGN.md section 4.2): what
//! verifies, and that every value the signature covers is bound.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use common::{TestResult, identity_key, mesh, other_mesh, raw_signed, wg_key};
use hopak_proto::{NodeId, SigAlg, SigPublicKey, SignedKind, ValueError};
use hopak_trust::{ChannelBinding, HelloAuth, HelloNonce, KeyError, Signature, SignedError};
use proptest::prelude::*;

fn node(id: u16) -> NodeId {
    NodeId::new(id).expect("the tests use ids from 1 to 65534")
}

/// The hello of node 3 towards the coordinator host, node 1.
fn hello() -> HelloAuth {
    HelloAuth {
        coordinator: node(1),
        client: node(3),
        nonce_s: HelloNonce::from_bytes([0x5A; 32]),
        nonce_c: HelloNonce::from_bytes([0xC5; 32]),
        binding: ChannelBinding::from_wg_keys(&wg_key(0x11).public_key(), &wg_key(0x33).public_key()),
    }
}

#[test]
fn a_hello_signature_verifies_against_the_clients_key() -> TestResult {
    let identity = identity_key(0xB3);
    let signature = identity.sign_hello(mesh(), &hello());
    assert_eq!(signature.alg(), SigAlg::Ed25519);
    hello().verify(mesh(), &identity.public_key(), &signature)?;

    // The signature travels bare in `Auth` and comes back through its wire form.
    let sent: Vec<u8> = signature.clone().into();
    assert_eq!(sent.len(), 64);
    let received = Signature::from_wire(identity.public_key().alg(), &sent)?;
    assert_eq!(received, signature);
    hello().verify(mesh(), &identity.public_key(), &received)?;
    Ok(())
}

#[test]
fn a_hello_signed_by_another_key_is_refused() {
    let signature = identity_key(0xB3).sign_hello(mesh(), &hello());
    let other = identity_key(0xB4).public_key();
    let error = hello()
        .verify(mesh(), &other, &signature)
        .expect_err("another key");
    let SignedError::Signature { kind, key_id } = &error else {
        panic!("{error:?}")
    };
    assert_eq!((*kind, *key_id), (SignedKind::Hello, other.key_id()));
    assert_eq!(
        error.to_string(),
        format!("hello signature does not verify under key {}", other.key_id())
    );
}

#[test]
fn a_hello_is_bound_to_its_mesh() {
    let identity = identity_key(0xB3);
    let signature = identity.sign_hello(mesh(), &hello());
    let error = hello()
        .verify(other_mesh(), &identity.public_key(), &signature)
        .expect_err("another mesh");
    assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
}

#[test]
fn a_hello_under_a_key_of_small_order_is_refused() {
    // The neutral element as key, as R and s = 0: plain Ed25519 verification accepts it for every hello.
    let mut neutral = [0_u8; 32];
    neutral[0] = 1;
    let key = SigPublicKey::ed25519(neutral);
    let forged = Signature::from_wire(SigAlg::Ed25519, &[neutral, [0; 32]].concat()).expect("64 bytes");
    let error = hello().verify(mesh(), &key, &forged).expect_err("a weak key");
    let SignedError::Key { kind, source } = error else {
        panic!("{error:?}")
    };
    assert_eq!(
        (kind, source),
        (SignedKind::Hello, KeyError::SmallOrder { key_id: key.key_id() })
    );
}

#[test]
fn a_signature_over_an_object_is_no_hello_signature() -> TestResult {
    // The 100 signed bytes of a hello, signed as a freshness statement by the same key: the kind byte of
    // the signing input keeps the two uses of one identity key apart.
    let identity = identity_key(0xB3);
    let honest = identity.sign_hello(mesh(), &hello());
    let mut signed_bytes = vec![0, 1, 0, 3];
    signed_bytes.extend([0x5A; 32]);
    signed_bytes.extend([0xC5; 32]);
    signed_bytes.extend(hello().binding.as_bytes());
    // The bytes are the hello's: signed as kind 5 by the test's own code they give the honest signature.
    let as_hello = raw_signed(&[0xB3; 32], SignedKind::Hello, mesh(), &signed_bytes);
    assert_eq!(as_hello.sig, honest.to_wire());

    let as_statement = raw_signed(&[0xB3; 32], SignedKind::Freshness, mesh(), &signed_bytes);
    let crossed = Signature::from_wire(SigAlg::Ed25519, &as_statement.sig)?;
    let error = hello()
        .verify(mesh(), &identity.public_key(), &crossed)
        .expect_err("signed as another kind");
    assert!(matches!(error, SignedError::Signature { .. }), "{error:?}");
    Ok(())
}

#[test]
fn the_binding_tells_the_two_ends_of_the_tunnel_apart() {
    let (hub, phone) = (wg_key(0x11).public_key(), wg_key(0x33).public_key());
    let binding = ChannelBinding::from_wg_keys(&hub, &phone);
    assert_eq!(binding, ChannelBinding::from_wg_keys(&hub, &phone));
    assert_ne!(binding, ChannelBinding::from_wg_keys(&phone, &hub));
    assert_ne!(
        binding,
        ChannelBinding::from_wg_keys(&hub, &wg_key(0x44).public_key())
    );
    assert_ne!(
        binding,
        ChannelBinding::from_wg_keys(&wg_key(0x44).public_key(), &phone)
    );
    assert!(
        format!("{binding:?}").starts_with("ChannelBinding("),
        "{binding:?}"
    );
}

#[test]
fn a_nonce_has_32_bytes() {
    let nonce = HelloNonce::try_from([0x5A_u8; 32].as_slice()).expect("32 bytes");
    assert_eq!(nonce, HelloNonce::from_bytes([0x5A; 32]));
    assert_eq!(nonce.as_bytes(), &[0x5A; 32]);
    assert_eq!(Vec::from(nonce), vec![0x5A; 32]);
    assert_eq!(format!("{nonce:?}"), format!("HelloNonce({})", "5A".repeat(32)));
    for len in [0, 16, 31, 33, 64] {
        let wrong = ValueError::Length {
            what: "hello nonce",
            expected: 32,
            got: len,
        };
        assert_eq!(HelloNonce::try_from(vec![0x5A; len].as_slice()), Err(wrong));
    }
}

#[test]
fn a_signature_has_64_bytes() {
    for len in [0, 32, 63, 65] {
        let wrong = ValueError::Length {
            what: "signature",
            expected: 64,
            got: len,
        };
        assert_eq!(Signature::from_wire(SigAlg::Ed25519, &vec![7; len]), Err(wrong));
    }
    let signature = Signature::from_wire(SigAlg::Ed25519, &[0xAB; 64]).expect("64 bytes");
    assert_eq!(signature.as_bytes(), &[0xAB; 64]);
    assert_eq!(signature.to_string(), format!("Ed25519:{}", "AB".repeat(64)));
    assert_eq!(
        format!("{signature:?}"),
        format!("Signature(Ed25519:{})", "AB".repeat(64))
    );
}

proptest! {
    #[test]
    fn a_hello_verifies_only_as_it_was_signed(
        seed in any::<[u8; 32]>(),
        ids in (1_u16..=65_534, 1_u16..=65_534),
        nonces in any::<([u8; 32], [u8; 32])>(),
        keys in any::<([u8; 32], [u8; 32])>(),
        field in 0_usize..5,
        position in 0_usize..32,
        bit in 0_u8..8,
    ) {
        let identity = hopak_trust::IdentitySecretKey::from_bytes(&seed);
        let (hub, phone) = (
            hopak_proto::WgPublicKey::from_bytes(keys.0),
            hopak_proto::WgPublicKey::from_bytes(keys.1),
        );
        let signed = HelloAuth {
            coordinator: node(ids.0),
            client: node(ids.1),
            nonce_s: HelloNonce::from_bytes(nonces.0),
            nonce_c: HelloNonce::from_bytes(nonces.1),
            binding: ChannelBinding::from_wg_keys(&hub, &phone),
        };
        let signature = identity.sign_hello(mesh(), &signed);
        signed.verify(mesh(), &identity.public_key(), &signature)?;

        // The server builds the value from what it saw. One difference in any field, and it is refused.
        let flip = |mut bytes: [u8; 32]| {
            bytes[position] ^= 1 << bit;
            bytes
        };
        let next = |id: u16| node(if id == 65_534 { 1 } else { id + 1 });
        let seen = match field {
            0 => HelloAuth { coordinator: next(ids.0), ..signed },
            1 => HelloAuth { client: next(ids.1), ..signed },
            2 => HelloAuth { nonce_s: HelloNonce::from_bytes(flip(nonces.0)), ..signed },
            3 => HelloAuth { nonce_c: HelloNonce::from_bytes(flip(nonces.1)), ..signed },
            _ => {
                let other = hopak_proto::WgPublicKey::from_bytes(flip(keys.1));
                HelloAuth { binding: ChannelBinding::from_wg_keys(&hub, &other), ..signed }
            }
        };
        prop_assert_ne!(seen, signed);
        let outcome = seen.verify(mesh(), &identity.public_key(), &signature);
        prop_assert!(matches!(outcome, Err(SignedError::Signature { .. })), "{outcome:?}");

        // Swapping the two nonces, or the two node ids, is a difference like any other.
        if nonces.0 != nonces.1 {
            let swapped = HelloAuth { nonce_s: signed.nonce_c, nonce_c: signed.nonce_s, ..signed };
            prop_assert!(swapped.verify(mesh(), &identity.public_key(), &signature).is_err());
        }
        if ids.0 != ids.1 {
            let swapped = HelloAuth { coordinator: signed.client, client: signed.coordinator, ..signed };
            prop_assert!(swapped.verify(mesh(), &identity.public_key(), &signature).is_err());
        }
    }
}
