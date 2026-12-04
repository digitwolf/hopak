//! The offline cache (DESIGN.md section 4.4): its format, its generations, and the rebuild of the state by
//! verifying every stored object again.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::{authority, batch, mesh};
use hopak_trust::{Anchor, TrustState};
use hopakd::cache::{self, Generation, HEADER_LEN, Loaded, MAGIC, VERSION};
use hopakd::{CacheError, StateDir};
use proptest::prelude::*;

fn anchor() -> Anchor {
    Anchor::AuthorityKey {
        key: authority().public_key(),
    }
}

fn path() -> std::path::PathBuf {
    std::path::PathBuf::from("/nonexistent/cache.bin")
}

#[test]
fn a_generation_decodes_to_the_objects_it_was_encoded_from() {
    let saved = batch(2);
    let bytes = cache::encode(&saved).unwrap();
    assert_eq!(&bytes[..8], MAGIC);
    assert_eq!(bytes[8], VERSION);
    assert_eq!(&bytes[9..12], [0, 0, 0]);
    let len = u32::from_be_bytes(bytes[12..16].try_into().unwrap());
    assert_eq!(usize::try_from(len).unwrap(), bytes.len() - HEADER_LEN);
    assert_eq!(cache::decode(&bytes, &path()).unwrap(), saved);
}

#[test]
fn each_fault_of_a_generation_has_its_own_error_in_the_order_of_the_checks() {
    let bytes = cache::encode(&batch(1)).unwrap();
    let decode = |bytes: &[u8]| cache::decode(bytes, &path()).unwrap_err();

    assert!(matches!(decode(b""), CacheError::NotACache { .. }));
    let mut magic = bytes.clone();
    magic[0] ^= 1;
    assert!(matches!(decode(&magic), CacheError::NotACache { .. }));
    // A version this agent does not read is refused before anything after it is judged.
    let mut version = bytes.clone();
    version[8] = 2;
    version.truncate(9);
    let err = decode(&version);
    assert!(
        matches!(err, CacheError::UnknownVersion { got: 2, known: 1, .. }),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "cache generation /nonexistent/cache.bin has format version 2; this agent reads version 1"
    );
    let err = decode(&bytes[..bytes.len() - 1]);
    assert!(matches!(err, CacheError::Length { .. }), "{err:?}");
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(matches!(decode(&longer), CacheError::Length { .. }));
    assert!(matches!(decode(&bytes[..20]), CacheError::Length { .. }));
    let mut flipped = bytes;
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(matches!(decode(&flipped), CacheError::Checksum { .. }));
}

#[test]
fn the_state_is_rebuilt_by_verifying_again_and_a_changed_object_is_dropped() {
    let saved = batch(2);
    let bytes = cache::encode(&saved).unwrap();
    let (state, report) = TrustState::restore(mesh(), anchor(), cache::decode(&bytes, &path()).unwrap());
    assert_eq!(report.refused(), 0);
    assert_eq!(state.serial().map(hopak_proto::Serial::get), Some(2));

    // A signature changed on the disk, with the checksum made to match: the checksum is no protection and
    // the roster is refused when the state is rebuilt, because nothing stored is believed.
    let mut forged = saved.clone();
    forged.rosters[0].sig[0] ^= 1;
    let (state, report) = TrustState::restore(mesh(), anchor(), forged);
    assert_eq!(
        report.refused(),
        2,
        "the roster, and the record it would have admitted"
    );
    assert_eq!(state.serial(), None);
    // Under another anchor nothing verifies either.
    let stranger = Anchor::AuthorityKey {
        key: hopak_trust::AuthoritySecretKey::from_bytes(&[0x01; 32]).public_key(),
    };
    let (state, _) = TrustState::restore(mesh(), stranger, saved);
    assert_eq!(state.serial(), None);
}

#[test]
fn a_write_keeps_the_previous_generation_and_a_damaged_newest_falls_back_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::new(dir.path());
    assert!(matches!(cache::read(&state), Loaded::Absent));

    cache::write(&state, &cache::encode(&batch(1)).unwrap()).unwrap();
    cache::write(&state, &cache::encode(&batch(2)).unwrap()).unwrap();
    for path in [state.cache(), state.previous_cache()] {
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(!dir.path().join("cache.bin.tmp").exists());
    let Loaded::Read {
        batch: read,
        from,
        newest,
    } = cache::read(&state)
    else {
        panic!("the newest generation reads");
    };
    assert_eq!((read, from), (batch(2), Generation::Newest));
    assert!(newest.is_none());

    // The newest generation is damaged: the previous one, roster 1, is used.
    let mut bytes = fs::read(state.cache()).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    fs::write(state.cache(), &bytes).unwrap();
    let Loaded::Read {
        batch: read,
        from,
        newest,
    } = cache::read(&state)
    else {
        panic!("the previous generation reads");
    };
    assert_eq!((read, from), (batch(1), Generation::Previous));
    assert!(matches!(newest, Some(CacheError::Checksum { .. })), "{newest:?}");

    // A crash between the two renames leaves only the previous generation.
    fs::remove_file(state.cache()).unwrap();
    assert!(matches!(
        cache::read(&state),
        Loaded::Read {
            from: Generation::Previous,
            ..
        }
    ));

    // Both unreadable: nothing is used.
    fs::write(state.cache(), b"hpkcache").unwrap();
    fs::write(state.previous_cache(), b"garbage").unwrap();
    let Loaded::Unreadable { newest, previous } = cache::read(&state) else {
        panic!("neither generation reads");
    };
    assert!(
        matches!(
            newest,
            Some(CacheError::Length { .. } | CacheError::NotACache { .. })
        ),
        "{newest:?}"
    );
    assert!(
        matches!(previous, Some(CacheError::NotACache { .. })),
        "{previous:?}"
    );
}

#[test]
fn a_write_after_a_restore_from_the_previous_generation_keeps_that_generation() {
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::new(dir.path());
    assert!(
        !cache::write(&state, &cache::encode(&batch(1)).unwrap()).unwrap(),
        "nothing to keep"
    );
    assert!(
        cache::write(&state, &cache::encode(&batch(2)).unwrap()).unwrap(),
        "roster 1 is kept"
    );
    // The newest is damaged: the agent restores roster 1 from the previous generation and writes again.
    fs::write(state.cache(), b"hpkcache damaged").unwrap();
    let kept = cache::write(&state, &cache::encode(&batch(2)).unwrap()).unwrap();
    assert!(!kept, "the damaged generation is not kept");
    let previous = cache::decode(&fs::read(state.previous_cache()).unwrap(), &path()).unwrap();
    assert_eq!(previous, batch(1), "the good previous generation stays");
    let Loaded::Read {
        batch: read, from, ..
    } = cache::read(&state)
    else {
        panic!("the newest generation reads");
    };
    assert_eq!((read, from), (batch(2), Generation::Newest));
}

#[test]
fn a_file_over_the_limit_is_refused_before_it_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::new(dir.path());
    let file = fs::File::create(state.cache()).unwrap();
    file.set_len(u64::try_from(cache::MAX_CACHE_LEN).unwrap() + 1)
        .unwrap();
    let Loaded::Unreadable { newest, .. } = cache::read(&state) else {
        panic!("a file over the limit is no generation");
    };
    assert!(matches!(newest, Some(CacheError::TooLong { .. })), "{newest:?}");
}

proptest! {
    #[test]
    fn any_bytes_decode_or_fail_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ignored = cache::decode(&bytes, &path());
    }

    #[test]
    fn a_valid_header_over_any_content_fails_its_checksum_or_decodes(content in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut bytes = Vec::from(&MAGIC[..]);
        bytes.push(VERSION);
        bytes.extend([0, 0, 0]);
        bytes.extend(u32::try_from(content.len()).unwrap().to_be_bytes());
        bytes.extend([0_u8; 32]);
        bytes.extend(&content);
        let checksum_fails = matches!(cache::decode(&bytes, &path()), Err(CacheError::Checksum { .. }));
        prop_assert!(checksum_fails);
    }
}
