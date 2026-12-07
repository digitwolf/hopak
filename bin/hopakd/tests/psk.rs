//! The spokes' preshared keys on a gateway (DESIGN.md sections 3.1, 9.1 and 9.2): the store, and the rule
//! that a key is kept only when it matches a verified commitment.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::{HUB, PHONE, authority, batch, mesh, node, psk};
use hopak_proto::WallTime;
use hopak_trust::{Anchor, Psk, SpokeRefusal, TrustState};
use hopakd::PskStore;

#[test]
fn a_key_is_stored_with_mode_0600_read_back_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let store = PskStore::new(dir.path().join("spokes"));
    assert_eq!(store.load().unwrap().len(), 0, "no directory, no keys");
    store.store(node(PHONE), &psk()).unwrap();
    let path = store.path(node(PHONE));
    assert_eq!(path, dir.path().join("spokes/20.psk"));
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(dir.path().join("spokes"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let keys = store.load().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[&node(PHONE)].expose_bytes(), psk().expose_bytes());

    store.remove(node(PHONE)).unwrap();
    assert!(!path.exists());
    store.remove(node(PHONE)).unwrap();
}

#[test]
fn files_that_are_no_key_are_skipped_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let spokes = dir.path().join("spokes");
    let store = PskStore::new(&spokes);
    store.store(node(PHONE), &psk()).unwrap();
    fs::write(spokes.join("21.psk"), [1_u8; 31]).unwrap();
    fs::write(spokes.join("0.psk"), [1_u8; 32]).unwrap();
    fs::write(spokes.join("x.psk"), [1_u8; 32]).unwrap();
    fs::write(spokes.join("22.key"), [1_u8; 32]).unwrap();
    fs::write(spokes.join("23.psk"), [1_u8; 64]).unwrap();
    let keys = store.load().unwrap();
    assert_eq!(keys.keys().copied().collect::<Vec<_>>(), [node(PHONE)]);
    assert!(spokes.join("21.psk").exists());
}

#[test]
fn only_the_key_a_verified_entry_of_this_gateway_commits_to_is_admitted() {
    let anchor = Anchor::AuthorityKey {
        key: authority().public_key(),
    };
    let (state, _) = TrustState::restore(mesh(), anchor.clone(), batch(2));
    let now = WallTime::from(common::T0 + 60);
    let _ok = state.admit_spoke(node(HUB), node(PHONE), &psk(), now).unwrap();
    let other = Psk::from_bytes(&[0xE1; 32]);
    assert!(matches!(
        state.admit_spoke(node(HUB), node(PHONE), &other, now),
        Err(SpokeRefusal::PskMismatch { .. })
    ));
    assert!(matches!(
        state.admit_spoke(node(2), node(PHONE), &psk(), now),
        Err(SpokeRefusal::OtherGateway { .. })
    ));
    let (without, _) = TrustState::restore(mesh(), anchor, batch(1));
    assert!(matches!(
        without.admit_spoke(node(HUB), node(PHONE), &psk(), now),
        Err(SpokeRefusal::NotASpoke { .. })
    ));
}
