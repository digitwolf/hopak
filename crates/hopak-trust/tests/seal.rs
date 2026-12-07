//! Sealed files through the public interface: what opens, and every way a file is refused, each with an
//! error of its own.
//!
//! Argon2id at the floor takes 64 MiB and about a second in a test build, so the tests that reach it are
//! few and share one sealed file. Everything else is judged from the header, before any key is derived.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use std::sync::LazyLock;

use common::{TestResult, run};
use hopak_trust::seal::{self, HEADER_LEN, NONCE_LEN, SALT_LEN, SealParams, TAG_LEN, VERSION};
use hopak_trust::{Passphrase, SealError, Unsealed};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const PASSPHRASE: &[u8] = b"correct horse battery staple";

/// The passphrase type around bytes of a test.
fn pass(bytes: &[u8]) -> Passphrase {
    Passphrase::from_bytes(bytes.to_vec())
}

/// What the shared file holds: 100 bytes, 0x80 upwards.
fn plaintext() -> [u8; 100] {
    run(0x80)
}

/// One file sealed at the floor, shared by the tests: 72 bytes of header, 100 of ciphertext, 16 of tag.
static SEALED: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let (salt, nonce) = (run::<SALT_LEN>(0x01), run::<NONCE_LEN>(0x41));
    seal::seal(
        &pass(PASSPHRASE),
        &plaintext(),
        SealParams::RFC9106_SECOND,
        salt,
        nonce,
    )
    .expect("the fixture seals")
});

/// The header check, computed a second time for the tests: the first 8 bytes of SHA-256 over the label and
/// the 64 header bytes before the check.
fn header_check(header: &[u8]) -> [u8; 8] {
    let digest = Sha256::new()
        .chain_update(b"hopak/v1/seal")
        .chain_update(&header[..64])
        .finalize();
    digest[..8].try_into().expect("8 bytes")
}

/// A copy of `sealed` with its header edited and the header check brought up to date, as someone would
/// leave it who changes a header on purpose.
fn with_header(sealed: &[u8], edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut changed = sealed.to_vec();
    edit(&mut changed[..64]);
    let check = header_check(&changed);
    changed[64..72].copy_from_slice(&check);
    changed
}

/// A copy of the shared file whose header asks for other Argon2id parameters, with a matching check.
fn with_params(memory_kib: u32, passes: u32, lanes: u32) -> Vec<u8> {
    with_header(&SEALED, |header| {
        header[8..12].copy_from_slice(&memory_kib.to_be_bytes());
        header[12..16].copy_from_slice(&passes.to_be_bytes());
        header[16..20].copy_from_slice(&lanes.to_be_bytes());
    })
}

/// Opens a file that must be refused, and returns why.
fn refused(passphrase: &[u8], sealed: &[u8]) -> SealError {
    seal::open(&pass(passphrase), sealed).expect_err("the file must not open")
}

// What opens.

#[test]
fn a_sealed_file_opens_with_its_passphrase() -> TestResult {
    assert_eq!(SEALED.len(), HEADER_LEN + 100 + TAG_LEN);
    assert_eq!(&SEALED[..7], b"hpkseal");
    assert_eq!(SEALED[7], VERSION);
    // Nothing of the plaintext stands in the file.
    assert!(!SEALED.windows(8).any(|window| window == &plaintext()[..8]));

    let opened = seal::open(&pass(PASSPHRASE), &SEALED)?;
    assert_eq!(opened.expose_bytes(), plaintext());
    Ok(())
}

#[test]
fn what_was_opened_shows_its_length_and_nothing_else() -> TestResult {
    let opened: Unsealed = seal::open(&pass(PASSPHRASE), &SEALED)?;
    assert_eq!(format!("{opened:?}"), "Unsealed(<100 secret bytes>)");
    Ok(())
}

// A wrong passphrase.

#[test]
fn another_passphrase_does_not_open_the_file() {
    for wrong in [
        b"correct horse battery stapl".as_slice(),
        b"Correct horse battery staple",
        b"",
    ] {
        let error = refused(wrong, &SEALED);
        assert!(matches!(error, SealError::WrongPassphrase), "{error:?}");
        assert_eq!(
            error.to_string(),
            "wrong passphrase, or the sealed content was changed"
        );
    }
}

#[test]
fn changed_content_fails_as_a_wrong_passphrase_does() {
    // One bit of the ciphertext, then one bit of the tag: the header is whole, so only the tag can tell.
    for index in [HEADER_LEN, SEALED.len() - 1] {
        let mut changed = SEALED.clone();
        changed[index] ^= 0x01;
        let error = refused(PASSPHRASE, &changed);
        assert!(matches!(error, SealError::WrongPassphrase), "{error:?}");
    }
}

#[test]
fn a_header_changed_on_purpose_does_not_open_either() {
    // The salt feeds the key and the nonce feeds the cipher. With the header check brought up to date, the
    // change passes every check of the header and still fails at the tag.
    for index in [20, 36] {
        let changed = with_header(&SEALED, |header| header[index] ^= 0x01);
        let error = refused(PASSPHRASE, &changed);
        assert!(matches!(error, SealError::WrongPassphrase), "{error:?}");
    }
}

// A truncated file.

#[test]
fn a_file_cut_short_anywhere_is_truncated() {
    for len in 0..SEALED.len() {
        let error = refused(PASSPHRASE, &SEALED[..len]);
        // Up to the version byte nothing is known of the layout; then the shortest file of version 1 is
        // 88 bytes; then the header says how many bytes follow it.
        let need = match len {
            0..8 => 8,
            8..88 => HEADER_LEN + TAG_LEN,
            _ => SEALED.len(),
        };
        let SealError::Truncated {
            len: found,
            need: needed,
        } = error
        else {
            panic!("{len} bytes: {error:?}")
        };
        assert_eq!((found, needed), (len, need), "{len} bytes");
    }
    assert_eq!(
        refused(PASSPHRASE, &SEALED[..150]).to_string(),
        "sealed file is truncated: it has 150 bytes and needs 188"
    );
}

#[test]
fn a_file_longer_than_its_header_says_is_refused() {
    for extra in [1, 16, 1000] {
        let mut longer = SEALED.clone();
        longer.extend(vec![0xAA; extra]);
        let error = refused(PASSPHRASE, &longer);
        let SealError::TrailingBytes { extra: found } = error else {
            panic!("{error:?}")
        };
        assert_eq!(found, extra);
    }
    let mut longer = SEALED.clone();
    longer.push(0);
    assert_eq!(
        refused(PASSPHRASE, &longer).to_string(),
        "sealed file has 1 bytes after its sealed content"
    );
}

#[test]
fn a_length_field_that_disagrees_with_the_file_is_refused_before_any_key_is_derived() {
    let with_len = |len: u32| {
        with_header(&SEALED, |header| {
            header[60..64].copy_from_slice(&len.to_be_bytes());
        })
    };
    let error = refused(PASSPHRASE, &with_len(101));
    assert!(
        matches!(error, SealError::Truncated { len: 188, need: 189 }),
        "{error:?}"
    );
    let error = refused(PASSPHRASE, &with_len(u32::MAX));
    assert!(
        matches!(
            error,
            SealError::Truncated {
                len: 188,
                need: 4_294_967_383
            }
        ),
        "{error:?}"
    );
    let error = refused(PASSPHRASE, &with_len(99));
    assert!(
        matches!(error, SealError::TrailingBytes { extra: 1 }),
        "{error:?}"
    );
    let error = refused(PASSPHRASE, &with_len(0));
    assert!(
        matches!(error, SealError::TrailingBytes { extra: 100 }),
        "{error:?}"
    );
}

// A changed header.

#[test]
fn every_bit_of_the_header_is_guarded() {
    for index in 0..HEADER_LEN {
        for bit in 0..8 {
            let mut changed = SEALED.clone();
            changed[index] ^= 1 << bit;
            let error = refused(PASSPHRASE, &changed);
            match index {
                // The magic.
                0..7 => assert!(matches!(error, SealError::NotSealed), "byte {index}: {error:?}"),
                // The version.
                7 => assert!(
                    matches!(error, SealError::UnknownVersion { got } if got == VERSION ^ (1 << bit)),
                    "byte {index}: {error:?}"
                ),
                // The parameters, the salt, the nonce, the length and the check itself.
                _ => assert!(
                    matches!(error, SealError::HeaderChanged),
                    "byte {index}: {error:?}"
                ),
            }
        }
    }
    let mut changed = SEALED.clone();
    changed[30] ^= 0x10;
    assert_eq!(
        refused(PASSPHRASE, &changed).to_string(),
        "the header of the sealed file was changed or damaged"
    );
}

// An unknown version.

#[test]
fn a_file_of_another_version_is_refused_whatever_follows() {
    for version in [0, 2, 3, 0x7F, 0xFF] {
        // The version byte alone, a file that would be whole in version 1, and one with a matching check.
        let bare = [b"hpkseal".as_slice(), &[version]].concat();
        let mut relabelled = SEALED.clone();
        relabelled[7] = version;
        let consistent = with_header(&SEALED, |header| header[7] = version);
        for sealed in [bare, relabelled, consistent] {
            let error = refused(PASSPHRASE, &sealed);
            let SealError::UnknownVersion { got } = error else {
                panic!("version {version}: {error:?}")
            };
            assert_eq!(got, version);
        }
    }
    assert_eq!(
        refused(PASSPHRASE, b"hpkseal\x02").to_string(),
        "sealed file has version 2 and this version reads version 1"
    );
}

// Bytes that are no sealed file.

#[test]
fn other_bytes_are_no_sealed_file() {
    let others: [&[u8]; 5] = [
        b"x",
        b"hpksea1",
        b"HPKSEAL\x01",
        b"-----BEGIN PRIVATE KEY-----",
        &[0; 200],
    ];
    for bytes in others {
        let error = refused(PASSPHRASE, bytes);
        assert!(matches!(error, SealError::NotSealed), "{error:?}");
        assert_eq!(error.to_string(), "not a sealed file");
    }
    // The start of the magic is the start of a sealed file: truncated, like an empty file.
    for bytes in [b"".as_slice(), b"h", b"hpksea", b"hpkseal"] {
        let error = refused(PASSPHRASE, bytes);
        assert!(matches!(error, SealError::Truncated { need: 8, .. }), "{error:?}");
    }
}

// The Argon2id parameters.

#[test]
fn parameters_are_never_below_the_second_option_of_rfc_9106() {
    assert_eq!(SealParams::RFC9106_SECOND.memory_kib(), 65_536);
    assert_eq!(SealParams::RFC9106_SECOND.passes(), 3);
    assert_eq!(SealParams::RFC9106_SECOND.lanes(), 4);
    assert_eq!(SealParams::RFC9106_FIRST.memory_kib(), 2_097_152);
    assert_eq!(SealParams::RFC9106_FIRST.passes(), 1);
    assert_eq!(SealParams::RFC9106_FIRST.lanes(), 4);

    let accepted = [
        (65_536, 3, 4),
        (65_536, 16, 4),
        (1_048_576, 3, 4),
        (2_097_151, 3, 4),
        (2_097_152, 1, 4),
        (2_097_152, 2, 4),
        (4_194_304, 1, 4),
        (4_194_304, 16, 4),
    ];
    for (memory_kib, passes, lanes) in accepted {
        let params = SealParams::new(memory_kib, passes, lanes).expect("within the bounds");
        assert_eq!(
            (params.memory_kib(), params.passes(), params.lanes()),
            (memory_kib, passes, lanes)
        );
    }
    assert_eq!(
        SealParams::new(65_536, 3, 4).ok(),
        Some(SealParams::RFC9106_SECOND)
    );
    assert_eq!(
        SealParams::new(2_097_152, 1, 4).ok(),
        Some(SealParams::RFC9106_FIRST)
    );

    // Below the floor: less memory, fewer passes than the memory allows, fewer lanes. The argon2 crate's
    // own default, 19 MiB with 2 passes and 1 lane, is among them.
    let weak = [
        (0, 0, 0),
        (19_456, 2, 1),
        (65_535, 3, 4),
        (65_535, 16, 4),
        (65_536, 2, 4),
        (65_536, 0, 4),
        (2_097_151, 1, 4),
        (2_097_151, 2, 4),
        (2_097_152, 0, 4),
        (65_536, 3, 3),
        (2_097_152, 1, 1),
        (4_194_304, 16, 0),
    ];
    for (memory_kib, passes, lanes) in weak {
        let error = SealParams::new(memory_kib, passes, lanes).expect_err("below the floor");
        assert!(
            matches!(error, SealError::WeakParams { memory_kib: m, passes: p, lanes: l }
                if (m, p, l) == (memory_kib, passes, lanes)),
            "{error:?}"
        );
    }
    // Above the ceiling: what a file's header may not make its reader spend.
    let heavy = [
        (4_194_305, 3, 4),
        (u32::MAX, 1, 4),
        (65_536, 17, 4),
        (2_097_152, u32::MAX, 4),
        (65_536, 3, 5),
        (65_536, 3, u32::MAX),
    ];
    for (memory_kib, passes, lanes) in heavy {
        let error = SealParams::new(memory_kib, passes, lanes).expect_err("above the ceiling");
        assert!(
            matches!(error, SealError::HeavyParams { memory_kib: m, passes: p, lanes: l }
                if (m, p, l) == (memory_kib, passes, lanes)),
            "{error:?}"
        );
    }
}

#[test]
fn a_header_with_parameters_below_the_floor_is_refused_before_any_key_is_derived() {
    // A header rewritten to make guessing cheap, with its check brought up to date.
    for (memory_kib, passes, lanes) in [(8, 1, 1), (19_456, 2, 1), (65_535, 3, 4), (65_536, 2, 4)] {
        let error = refused(PASSPHRASE, &with_params(memory_kib, passes, lanes));
        assert!(matches!(error, SealError::WeakParams { .. }), "{error:?}");
    }
    assert_eq!(
        refused(PASSPHRASE, &with_params(19_456, 2, 1)).to_string(),
        "Argon2id with 19456 KiB, 2 passes and 1 lanes is below the floor"
    );
}

#[test]
fn a_header_that_asks_for_too_much_is_refused_before_any_memory_is_taken() {
    // 4 TiB of memory, four billion passes, sixteen million lanes: none of it is tried.
    for (memory_kib, passes, lanes) in [(u32::MAX, 1, 4), (65_536, u32::MAX, 4), (4_194_305, 1, 4)] {
        let error = refused(PASSPHRASE, &with_params(memory_kib, passes, lanes));
        assert!(matches!(error, SealError::HeavyParams { .. }), "{error:?}");
    }
    let error = refused(PASSPHRASE, &with_params(u32::MAX, u32::MAX, 0x00FF_FFFF));
    assert!(matches!(error, SealError::HeavyParams { .. }), "{error:?}");
    assert_eq!(
        refused(PASSPHRASE, &with_params(4_194_305, 1, 4)).to_string(),
        "Argon2id with 4194305 KiB, 1 passes and 4 lanes is above the limit"
    );
}

// The errors no test can bring about: 4 GiB of plaintext, a machine without memory, 4 GiB of passphrase.

#[test]
fn the_errors_of_sizes_no_test_reaches_say_what_was_too_much() {
    let too_long = SealError::TooLong { len: 4_294_967_296 };
    assert_eq!(
        too_long.to_string(),
        "4294967296 bytes are too many to seal, the limit is 4294967295"
    );
    let no_memory = SealError::OutOfMemory {
        memory_kib: 2_097_152,
    };
    assert_eq!(no_memory.to_string(), "no memory for Argon2id with 2097152 KiB");
    assert!(std::error::Error::source(&no_memory).is_none());

    // The library's refusal is the cause and is not repeated in the message.
    let refused = SealError::Kdf {
        source: Box::new(argon2::Error::PwdTooLong),
    };
    assert_eq!(refused.to_string(), "deriving the key of the sealed file");
    let cause = std::error::Error::source(&refused).expect("the library's error is the cause");
    assert_eq!(cause.to_string(), argon2::Error::PwdTooLong.to_string());
}

// Properties. None of these reaches Argon2id: every file here is refused from its header.

/// Whether an error is one that the header alone brings about.
fn is_from_the_header(error: &SealError) -> bool {
    match error {
        SealError::NotSealed
        | SealError::Truncated { .. }
        | SealError::UnknownVersion { .. }
        | SealError::UnknownV2Version { .. }
        | SealError::UnknownPurpose { .. }
        | SealError::UnknownKdfMode { .. }
        | SealError::NonZeroFlags { .. }
        | SealError::PurposeMismatch { .. }
        | SealError::KdfModeMismatch { .. }
        | SealError::MeshMismatch
        | SealError::HeaderChanged
        | SealError::WeakParams { .. }
        | SealError::HeavyParams { .. }
        | SealError::TrailingBytes { .. } => true,
        SealError::TooLong { .. }
        | SealError::OutOfMemory { .. }
        | SealError::Kdf { .. }
        | SealError::WrongPassphrase
        | SealError::WeakPassphrase { .. } => false,
    }
}

/// Numbers around the bounds of the parameters, and any others.
fn cost(bounds: &'static [u32]) -> impl Strategy<Value = u32> {
    prop_oneof![proptest::sample::select(bounds), any::<u32>()]
}

proptest! {
    #[test]
    fn any_bytes_are_refused_without_a_panic_and_without_deriving_a_key(
        bytes in common::bytes(300),
        prefixed in any::<bool>(),
    ) {
        // Half of the inputs start as a sealed file of this version does, so that they reach the header.
        let sealed = if prefixed { [b"hpkseal\x01".as_slice(), &bytes].concat() } else { bytes };
        let error = seal::open(&pass(PASSPHRASE), &sealed).expect_err("nobody sealed these bytes");
        prop_assert!(is_from_the_header(&error), "{error:?}");
        if prefixed {
            let cut_or_changed = matches!(error, SealError::Truncated { .. } | SealError::HeaderChanged);
            prop_assert!(cut_or_changed, "{error:?}");
        }
    }

    #[test]
    fn a_header_is_judged_in_one_order(
        memory_kib in cost(&[0, 65_535, 65_536, 2_097_151, 2_097_152, 4_194_304, 4_194_305]),
        passes in cost(&[0, 1, 2, 3, 16, 17]),
        lanes in cost(&[0, 3, 4, 5]),
        held in 0_usize..40,
        announced in 0_u32..40,
        version in prop_oneof![Just(VERSION), any::<u8>()],
        check_matches in prop_oneof![9 => Just(true), 1 => Just(false)],
    ) {
        // A file with these header fields and `held` bytes of ciphertext. Whenever the header would pass,
        // the length is made to disagree, so that no key is derived.
        let params_pass = SealParams::new(memory_kib, passes, lanes).is_ok();
        let would_pass = version == VERSION && check_matches && params_pass;
        let announced = if would_pass && usize::try_from(announced).is_ok_and(|len| len == held) {
            announced + 1
        } else {
            announced
        };
        let mut sealed = SEALED[..HEADER_LEN].to_vec();
        sealed.extend(vec![0x5E; held + TAG_LEN]);
        let mut sealed = with_header(&sealed, |header| {
            header[7] = version;
            header[8..12].copy_from_slice(&memory_kib.to_be_bytes());
            header[12..16].copy_from_slice(&passes.to_be_bytes());
            header[16..20].copy_from_slice(&lanes.to_be_bytes());
            header[60..64].copy_from_slice(&announced.to_be_bytes());
        });
        if !check_matches {
            sealed[70] ^= 0x80;
        }

        let error = seal::open(&pass(PASSPHRASE), &sealed).expect_err("the file is made to be refused");
        let announced = usize::try_from(announced).expect("below 41");
        if version != VERSION {
            prop_assert!(matches!(error, SealError::UnknownVersion { got } if got == version), "{error:?}");
        } else if !check_matches {
            prop_assert!(matches!(error, SealError::HeaderChanged), "{error:?}");
        } else if !params_pass {
            let params = matches!(error, SealError::WeakParams { .. } | SealError::HeavyParams { .. });
            prop_assert!(params, "{error:?}");
        } else if held < announced {
            let need = HEADER_LEN + announced + TAG_LEN;
            prop_assert!(matches!(error, SealError::Truncated { need: n, .. } if n == need), "{error:?}");
        } else {
            let extra = held - announced;
            prop_assert!(matches!(error, SealError::TrailingBytes { extra: e } if e == extra), "{error:?}");
        }
    }
}
