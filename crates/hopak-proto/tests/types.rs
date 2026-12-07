//! The shared newtypes, the wire enums and the address plan through the public API: conversions from and to
//! the wire form, both sides of every bound, and the text forms.
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

use std::net::{IpAddr, Ipv4Addr};

use hopak_proto::{
    AddressError, AddressPlan, CandidateClass, FreshnessMode, InBandType, KeyId, MAX_RELAY_ID, Mesh4, MeshId,
    NodeId, NoticeCode, RecordSeq, Roles, RosterHash, Serial, SigAlg, SigPublicKey, SignedKind, Ula,
    ValueError, WallTime, WgPublicKey,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The bytes 0 to 31, a key that is easy to recognise.
fn counting() -> [u8; 32] {
    std::array::from_fn(|index| u8::try_from(index).expect("32 fits a byte"))
}

#[test]
fn a_node_id_is_a_number_from_1_to_65534() {
    assert_eq!(NodeId::try_from(1_u32).map(NodeId::get), Ok(1));
    assert_eq!(NodeId::try_from(65_534_u32), Ok(NodeId::MAX));
    assert_eq!(NodeId::try_from(1_u16), Ok(NodeId::MIN));
    assert_eq!(NodeId::try_from(0_u32), Err(ValueError::NodeId { got: 0 }));
    assert_eq!(
        NodeId::try_from(65_535_u32),
        Err(ValueError::NodeId { got: 65_535 })
    );
    assert_eq!(
        NodeId::try_from(65_536_u32),
        Err(ValueError::NodeId { got: 65_536 })
    );
    assert_eq!(
        NodeId::try_from(u32::MAX),
        Err(ValueError::NodeId { got: u32::MAX })
    );
    assert_eq!(NodeId::try_from(0_u16), Err(ValueError::NodeId { got: 0 }));
    assert_eq!(
        NodeId::try_from(u16::MAX),
        Err(ValueError::NodeId { got: 65_535 })
    );
    assert_eq!(NodeId::new(0), None);
    assert_eq!(NodeId::new(u16::MAX), None);
    assert_eq!(
        ValueError::NodeId { got: 0 }.to_string(),
        "node id 0 is outside 1 to 65534"
    );
}

#[test]
fn a_node_id_prints_as_its_number() -> TestResult {
    let node = NodeId::try_from(20_u32)?;
    assert_eq!(node.to_string(), "20");
    assert_eq!(format!("{node:?}"), "NodeId(20)");
    assert_eq!((u32::from(node), u16::from(node)), (20, 20));
    Ok(())
}

#[test]
fn a_byte_string_of_the_wrong_length_is_not_an_id() {
    let short = [0_u8; 31];
    let long = [0_u8; 33];
    assert_eq!(
        MeshId::try_from(&short[..]),
        Err(ValueError::Length {
            what: "mesh id",
            expected: 32,
            got: 31
        })
    );
    assert_eq!(
        RosterHash::try_from(&long[..]),
        Err(ValueError::Length {
            what: "roster hash",
            expected: 32,
            got: 33
        })
    );
    assert_eq!(
        WgPublicKey::try_from(&short[..]),
        Err(ValueError::Length {
            what: "WireGuard public key",
            expected: 32,
            got: 31
        })
    );
    assert_eq!(
        KeyId::try_from(&short[..9]),
        Err(ValueError::Length {
            what: "key id",
            expected: 8,
            got: 9
        })
    );
    assert_eq!(
        KeyId::try_from(&short[..0]),
        Err(ValueError::Length {
            what: "key id",
            expected: 8,
            got: 0
        })
    );
    assert_eq!(
        ValueError::Length {
            what: "key id",
            expected: 8,
            got: 9
        }
        .to_string(),
        "key id is 9 bytes long, expected 8"
    );
}

#[test]
fn ids_convert_from_the_wire_and_back_unchanged() -> TestResult {
    let bytes = counting();
    assert_eq!(Vec::from(MeshId::try_from(&bytes[..])?), bytes);
    assert_eq!(Vec::from(RosterHash::try_from(&bytes[..])?), bytes);
    assert_eq!(Vec::from(WgPublicKey::try_from(&bytes[..])?), bytes);
    assert_eq!(Vec::from(KeyId::try_from(&bytes[..8])?), &bytes[..8]);
    assert_eq!(MeshId::from_bytes(bytes).as_bytes(), &bytes);
    assert_eq!(MeshId::from_bytes(bytes).as_ref(), &bytes[..]);
    assert_eq!(
        (MeshId::LEN, KeyId::LEN, RosterHash::LEN, WgPublicKey::LEN),
        (32, 8, 32, 32)
    );
    Ok(())
}

#[test]
fn ids_print_as_upper_case_hex_and_wireguard_keys_as_wg_prints_them() {
    let key_id = KeyId::from_bytes([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, 0xFF]);
    assert_eq!(key_id.to_string(), "001A2B3C4D5E6FFF");
    assert_eq!(format!("{key_id:?}"), "KeyId(001A2B3C4D5E6FFF)");
    assert_eq!(
        MeshId::from_bytes(counting()).to_string(),
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
    );
    assert_eq!(RosterHash::from_bytes([0xAB; 32]).to_string(), "AB".repeat(32));
    // The expected texts come from Python's base64 module.
    assert_eq!(
        WgPublicKey::from_bytes(counting()).to_string(),
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    );
    assert_eq!(
        WgPublicKey::from_bytes([0xFF; 32]).to_string(),
        "//////////////////////////////////////////8="
    );
    assert_eq!(
        format!("{:?}", WgPublicKey::from_bytes([0; 32])),
        "WgPublicKey(AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=)"
    );
}

#[test]
fn a_signature_public_key_travels_as_its_type_byte_and_the_key() -> TestResult {
    let key = SigPublicKey::ed25519(counting());
    let wire = key.to_wire();
    assert_eq!(wire.len(), 33);
    assert_eq!(wire[0], 1);
    assert_eq!(&wire[1..], counting());
    assert_eq!(SigPublicKey::try_from(wire.as_slice())?, key);
    assert_eq!(Vec::from(key.clone()), wire);
    assert_eq!((key.alg(), key.as_bytes()), (SigAlg::Ed25519, &counting()[..]));
    assert_eq!(
        key.to_string(),
        "Ed25519:000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
    );
    assert_eq!(key.to_string().parse::<SigPublicKey>()?, key);

    let p256 = SigPublicKey::ecdsa_p256([0x02; 33]);
    assert_eq!(p256.to_wire().len(), 34);
    assert_eq!(SigPublicKey::try_from(p256.to_wire().as_slice())?, p256);
    assert_eq!(p256.to_string().parse::<SigPublicKey>()?, p256);

    let mldsa = SigPublicKey::mldsa87([0x33; 2592]);
    assert_eq!(mldsa.to_wire().len(), 2593);
    assert_eq!(SigPublicKey::try_from(mldsa.to_wire().as_slice())?, mldsa);
    assert_eq!(mldsa.to_string().parse::<SigPublicKey>()?, mldsa);

    let hyb_ed = SigPublicKey::hybrid_ed25519_mldsa87(counting(), &[0x44; 2592]);
    assert_eq!(hyb_ed.to_wire().len(), 2625);
    assert_eq!(SigPublicKey::try_from(hyb_ed.to_wire().as_slice())?, hyb_ed);
    assert_eq!(hyb_ed.to_string().parse::<SigPublicKey>()?, hyb_ed);

    let hyb_p256 = SigPublicKey::hybrid_p256_mldsa87([0x03; 33], &[0x55; 2592]);
    assert_eq!(hyb_p256.to_wire().len(), 2626);
    assert_eq!(SigPublicKey::try_from(hyb_p256.to_wire().as_slice())?, hyb_p256);
    assert_eq!(hyb_p256.to_string().parse::<SigPublicKey>()?, hyb_p256);
    assert_eq!(
        hyb_p256.commit(),
        hopak_proto::AuthorityKeyCommit::of_wire(&hyb_p256.to_wire())
    );
    Ok(())
}

#[test]
fn a_signature_public_key_with_an_unknown_type_or_a_wrong_length_is_rejected() {
    let what = "signature public key";
    let mut wire = SigPublicKey::ed25519(counting()).to_wire();
    assert_eq!(
        SigPublicKey::try_from(&wire[..0]),
        Err(ValueError::Length {
            what,
            expected: 33,
            got: 0
        })
    );
    assert_eq!(
        SigPublicKey::try_from(&wire[..32]),
        Err(ValueError::Length {
            what,
            expected: 33,
            got: 32
        })
    );
    // The bare 32 key bytes are not a signature key either: their first byte is read as the type.
    assert_eq!(
        SigPublicKey::try_from(&counting()[..]),
        Err(ValueError::Unknown {
            what: "signature algorithm",
            got: 0
        })
    );
    wire.push(0);
    assert_eq!(
        SigPublicKey::try_from(wire.as_slice()),
        Err(ValueError::Length {
            what,
            expected: 33,
            got: 34
        })
    );
    wire.truncate(33);
    wire[0] = 6;
    assert_eq!(
        SigPublicKey::try_from(wire.as_slice()),
        Err(ValueError::Unknown {
            what: "signature algorithm",
            got: 6
        })
    );
    assert_eq!(
        ValueError::Unknown {
            what: "signature algorithm",
            got: 6
        }
        .to_string(),
        "unknown signature algorithm 6"
    );
}

#[test]
fn the_key_id_is_the_first_8_bytes_of_sha_256_over_the_type_byte_and_the_key() {
    // Python: hashlib.sha256(b"\x01" + bytes(range(32))).hexdigest()[:16].
    let key = SigPublicKey::ed25519(counting());
    assert_eq!(key.key_id().to_string(), "491176B0F443C65A");
    // Without the type byte the hash would start 630DCD2966C43366.
    assert_ne!(key.key_id().to_string(), "630DCD2966C43366");
    assert_ne!(SigPublicKey::ed25519([0; 32]).key_id(), key.key_id());
}

#[test]
fn roles_are_the_four_bits_of_the_roster() -> TestResult {
    assert_eq!(
        [
            Roles::COORDINATOR,
            Roles::RELAY,
            Roles::GATEWAY,
            Roles::WITNESS,
            Roles::EXIT,
            Roles::EDGE,
        ]
        .map(Roles::bits),
        [1, 2, 4, 8, 16, 32]
    );
    assert_eq!(
        (
            Roles::NONE.bits(),
            Roles::ALL.bits(),
            Roles::KNOWN.bits(),
            Roles::default()
        ),
        (0, 15, 63, Roles::NONE)
    );
    let hub = Roles::try_from(15)?;
    assert_eq!(
        hub,
        Roles::COORDINATOR | Roles::RELAY | Roles::GATEWAY | Roles::WITNESS
    );
    let edge_exit = Roles::try_from(48)?;
    assert_eq!(edge_exit, Roles::EXIT | Roles::EDGE);
    assert_eq!(edge_exit.to_string(), "exit+edge");
    let vps = Roles::try_from(6)?;
    assert!(
        vps.contains(Roles::RELAY) && vps.contains(Roles::GATEWAY),
        "{vps}"
    );
    assert!(vps.contains(Roles::RELAY | Roles::GATEWAY), "{vps}");
    assert!(
        !vps.contains(Roles::COORDINATOR) && !vps.contains(Roles::WITNESS),
        "{vps}"
    );
    assert!(!vps.contains(Roles::RELAY | Roles::WITNESS), "{vps}");
    assert!(Roles::try_from(0)?.is_empty() && !vps.is_empty());
    assert_eq!(u32::from(vps), 6);
    Ok(())
}

#[test]
fn a_role_bit_that_names_no_role_is_rejected() {
    assert_eq!(Roles::try_from(64), Err(ValueError::Roles { got: 64 }));
    assert_eq!(
        Roles::try_from(0x8000_0001),
        Err(ValueError::Roles { got: 0x8000_0001 })
    );
    assert_eq!(Roles::try_from(127), Err(ValueError::Roles { got: 127 }));
    assert_eq!(
        ValueError::Roles { got: 64 }.to_string(),
        "role bits 0x40 go beyond the known roles 0x3F"
    );
}

#[test]
fn roles_print_as_their_names() -> TestResult {
    assert_eq!(Roles::NONE.to_string(), "none");
    assert_eq!(Roles::RELAY.to_string(), "relay");
    assert_eq!(Roles::try_from(6)?.to_string(), "relay+gateway");
    assert_eq!(Roles::ALL.to_string(), "coordinator+relay+gateway+witness");
    assert_eq!(format!("{:?}", Roles::try_from(9)?), "Roles(coordinator+witness)");
    Ok(())
}

#[test]
fn a_successor_serial_is_higher_by_1_to_2_pow_32() {
    let base = Serial::from(1000);
    assert!(base.accepts_successor(Serial::from(1001)));
    assert!(base.accepts_successor(Serial::from(1000 + Serial::MAX_STEP)));
    assert!(!base.accepts_successor(Serial::from(1000 + Serial::MAX_STEP + 1)));
    assert!(
        !base.accepts_successor(Serial::from(1000)),
        "an equal serial is a replay"
    );
    assert!(
        !base.accepts_successor(Serial::from(999)),
        "a lower serial is a rollback"
    );
    assert!(!base.accepts_successor(Serial::from(0)));
    assert_eq!(Serial::MAX_STEP, 4_294_967_296);
}

#[test]
fn serial_arithmetic_does_not_overflow_at_the_top() {
    let top = Serial::from(u64::MAX);
    assert_eq!(top.next(), None);
    assert!(!top.accepts_successor(Serial::from(0)));
    assert!(!top.accepts_successor(top));
    assert!(Serial::from(u64::MAX - 1).accepts_successor(top));
    assert!(!Serial::from(0).accepts_successor(top));
    assert_eq!(Serial::from(7).next(), Some(Serial::from(8)));
    assert_eq!(
        (
            Serial::from(7).get(),
            u64::from(Serial::from(7)),
            Serial::from(7).to_string()
        ),
        (7, 7, "7".into())
    );
}

#[test]
fn record_sequence_numbers_order_as_their_numbers() {
    assert!(RecordSeq::from(1_800_000_001) > RecordSeq::from(1_800_000_000));
    assert_eq!(u64::from(RecordSeq::from(5)), 5);
    assert_eq!(
        (RecordSeq::from(5).get(), RecordSeq::from(5).to_string()),
        (5, "5".into())
    );
}

#[test]
fn wall_time_adds_and_subtracts_without_wrapping() {
    let issued = WallTime::from(1_800_000_000);
    let ninety_days = 90 * 24 * 3600;
    assert_eq!(
        issued.checked_add_secs(ninety_days),
        Some(WallTime::from(1_807_776_000))
    );
    assert_eq!(WallTime::from(u64::MAX).checked_add_secs(1), None);
    assert_eq!(
        WallTime::from(u64::MAX - 1).checked_add_secs(1),
        Some(WallTime::from(u64::MAX))
    );
    assert_eq!(WallTime::from(1_800_000_010).secs_since(issued), Some(10));
    assert_eq!(issued.secs_since(issued), Some(0));
    assert_eq!(issued.secs_since(WallTime::from(1_800_000_001)), None);
    assert_eq!(
        (issued.as_secs(), u64::from(issued), issued.to_string()),
        (1_800_000_000, 1_800_000_000, "1800000000".into())
    );
}

#[test]
fn the_wire_numbers_of_the_closed_sets_are_those_of_the_design() {
    let kinds = [
        SignedKind::Roster,
        SignedKind::NodeRecord,
        SignedKind::Redemption,
        SignedKind::Freshness,
        SignedKind::Hello,
    ];
    assert_eq!(kinds.map(SignedKind::number), [1, 2, 3, 4, 5]);
    let algs = [
        SigAlg::Ed25519,
        SigAlg::EcdsaP256,
        SigAlg::MlDsa87,
        SigAlg::HybridEd25519MlDsa87,
        SigAlg::HybridP256MlDsa87,
    ];
    assert_eq!(algs.map(SigAlg::number), [1, 2, 3, 4, 5]);
    assert_eq!(algs.map(SigAlg::key_len), [32, 33, 2592, 2624, 2625]);
    assert_eq!(algs.map(SigAlg::sig_len), [64, 64, 4627, 4691, 4691]);
    assert_eq!(
        algs.map(SigAlg::uses_token_commit),
        [false, false, true, true, true]
    );
    assert_eq!(
        [FreshnessMode::Warn, FreshnessMode::Enforce].map(FreshnessMode::number),
        [1, 2]
    );
    let classes = [
        CandidateClass::Local,
        CandidateClass::Static,
        CandidateClass::Portmapped,
        CandidateClass::Global,
        CandidateClass::Reflexive,
    ];
    assert_eq!(classes.map(CandidateClass::number), [1, 2, 3, 4, 5]);
    assert!(classes.is_sorted(), "a round tries the classes in this order");
    let types = [
        InBandType::Probe,
        InBandType::ProbeAck,
        InBandType::PathOffer,
        InBandType::PathAnswer,
        InBandType::Head,
        InBandType::Commit,
        InBandType::CommitAck,
    ];
    assert_eq!(types.map(InBandType::number), [1, 2, 3, 4, 5, 6, 7]);
    let codes = [
        NoticeCode::Overload,
        NoticeCode::StoreUnwritable,
        NoticeCode::UpgradeRequired,
    ];
    assert_eq!(codes.map(NoticeCode::number), [1, 2, 3]);
}

#[test]
fn an_unknown_number_is_an_error_and_never_a_default() {
    assert_eq!(
        SignedKind::try_from(0),
        Err(ValueError::Unknown {
            what: "signed object kind",
            got: 0
        })
    );
    assert_eq!(SignedKind::try_from(6), Ok(SignedKind::Crl));
    assert_eq!(
        SignedKind::try_from(7),
        Err(ValueError::Unknown {
            what: "signed object kind",
            got: 7
        })
    );
    assert_eq!(
        SigAlg::try_from(0),
        Err(ValueError::Unknown {
            what: "signature algorithm",
            got: 0
        })
    );
    assert_eq!(SigAlg::try_from(2), Ok(SigAlg::EcdsaP256));
    assert_eq!(SigAlg::try_from(3), Ok(SigAlg::MlDsa87));
    assert_eq!(SigAlg::try_from(4), Ok(SigAlg::HybridEd25519MlDsa87));
    assert_eq!(SigAlg::try_from(5), Ok(SigAlg::HybridP256MlDsa87));
    assert_eq!(
        SigAlg::try_from(6),
        Err(ValueError::Unknown {
            what: "signature algorithm",
            got: 6
        })
    );
    assert_eq!(
        FreshnessMode::try_from(0),
        Err(ValueError::Unknown {
            what: "freshness mode",
            got: 0
        })
    );
    assert_eq!(
        FreshnessMode::try_from(3),
        Err(ValueError::Unknown {
            what: "freshness mode",
            got: 3
        })
    );
    assert_eq!(
        CandidateClass::try_from(0),
        Err(ValueError::Unknown {
            what: "candidate class",
            got: 0
        })
    );
    assert_eq!(
        CandidateClass::try_from(6),
        Err(ValueError::Unknown {
            what: "candidate class",
            got: 6
        })
    );
    assert_eq!(
        InBandType::try_from(0),
        Err(ValueError::Unknown {
            what: "in-band message type",
            got: 0
        })
    );
    assert_eq!(
        InBandType::try_from(8),
        Err(ValueError::Unknown {
            what: "in-band message type",
            got: 8
        })
    );
    assert_eq!(
        NoticeCode::try_from(0),
        Err(ValueError::Unknown {
            what: "notice code",
            got: 0
        })
    );
    assert_eq!(
        NoticeCode::try_from(4),
        Err(ValueError::Unknown {
            what: "notice code",
            got: 4
        })
    );
    // A number that only fits the wire's 32 bits does not wrap into a known one.
    assert_eq!(
        SignedKind::try_from(257),
        Err(ValueError::Unknown {
            what: "signed object kind",
            got: 257
        })
    );
}

#[test]
fn the_closed_sets_print_in_the_designs_words() {
    assert_eq!(SignedKind::NodeRecord.to_string(), "node record");
    assert_eq!(SignedKind::Freshness.to_string(), "freshness statement");
    assert_eq!(SigAlg::Ed25519.to_string(), "Ed25519");
    assert_eq!(FreshnessMode::Enforce.to_string(), "enforce");
    assert_eq!(CandidateClass::Portmapped.to_string(), "port-mapped");
    assert_eq!(InBandType::PathAnswer.to_string(), "PathAnswer");
    assert_eq!(NoticeCode::UpgradeRequired.to_string(), "upgrade required");
}

#[test]
fn a_mesh_prefix_reads_from_the_roster_text_and_writes_back() -> TestResult {
    let mesh4: Mesh4 = "100.80.7.0/24".parse()?;
    assert_eq!(
        (mesh4.network(), mesh4.prefix_len()),
        (Ipv4Addr::new(100, 80, 7, 0), 24)
    );
    assert_eq!(mesh4.to_string(), "100.80.7.0/24");
    assert_eq!("100.64.0.0/16".parse::<Mesh4>()?.max_node_id(), NodeId::MAX);
    assert_eq!(
        "100.127.255.0/24".parse::<Mesh4>()?.max_node_id(),
        NodeId::try_from(254_u32)?
    );
    assert_eq!((Mesh4::MIN_PREFIX_LEN, Mesh4::MAX_PREFIX_LEN), (16, 24));
    Ok(())
}

#[test]
fn a_mesh_prefix_in_another_spelling_is_rejected() {
    for text in [
        "",
        "100.80.7.0",
        "100.80.7.0/",
        "/24",
        "100.80.7.0/024",
        "100.80.7.0/+4",
        "100.80.7.0/2 ",
        " 100.80.7.0/24",
        "100.80.7.0/24\n",
        "100.080.7.0/24",
        "100.80.7/24",
        "100.80.7.0/24/24",
        "fd5e:1c2b:3a49::/48",
        "100.80.7.0/8",
    ] {
        assert_eq!(text.parse::<Mesh4>(), Err(AddressError::Syntax), "{text:?}");
    }
    assert_eq!(
        AddressError::Syntax.to_string(),
        "mesh IPv4 prefix is not written as address/length"
    );
}

#[test]
fn a_mesh_prefix_is_a_slash_16_to_slash_24_inside_the_shared_address_space() {
    assert_eq!(
        "100.64.0.0/15".parse::<Mesh4>(),
        Err(AddressError::PrefixLen { got: 15 })
    );
    assert_eq!(
        "100.80.7.0/25".parse::<Mesh4>(),
        Err(AddressError::PrefixLen { got: 25 })
    );
    assert_eq!(
        "100.80.7.0/32".parse::<Mesh4>(),
        Err(AddressError::PrefixLen { got: 32 })
    );
    assert_eq!(
        "100.80.7.0/99".parse::<Mesh4>(),
        Err(AddressError::PrefixLen { got: 99 })
    );
    let _ok = "100.64.0.0/16".parse::<Mesh4>().expect("valid /16");
    let _ok = "100.80.7.0/24".parse::<Mesh4>().expect("valid /24");

    let odd = Ipv4Addr::new(100, 80, 7, 1);
    assert_eq!(
        Mesh4::new(odd, 24),
        Err(AddressError::HostBits {
            network: odd,
            prefix_len: 24
        })
    );
    let low = Ipv4Addr::new(100, 80, 7, 0);
    assert_eq!(
        Mesh4::new(low, 16),
        Err(AddressError::HostBits {
            network: low,
            prefix_len: 16
        })
    );

    // The /24 below the shared space and the one above it are the two sides of its boundary; the others
    // are documentation ranges and the unspecified address. The first two lie outside the documentation
    // ranges that CLAUDE.md asks examples to use, and must: what is tested is the /10 mask, and only the
    // prefixes right next to 100.64.0.0/10 show that it neither takes one bit too many nor one too few. No
    // documentation range borders the shared space. They are prefixes refused as a mesh, not the address of
    // any host.
    for network in [
        [100, 63, 255, 0],
        [100, 128, 0, 0],
        [192, 0, 2, 0],
        [198, 51, 100, 0],
        [0, 0, 0, 0],
    ] {
        let network = Ipv4Addr::from(network);
        assert_eq!(
            Mesh4::new(network, 24),
            Err(AddressError::OutsideSharedSpace {
                network,
                prefix_len: 24
            }),
            "{network}"
        );
    }
    let _ok = Mesh4::new(Ipv4Addr::new(100, 64, 0, 0), 24).expect("lower bound");
    let _ok = Mesh4::new(Ipv4Addr::new(100, 127, 255, 0), 24).expect("upper bound");
}

#[test]
fn address_errors_say_which_bound_was_crossed() -> TestResult {
    let mesh4: Mesh4 = "100.80.7.0/24".parse()?;
    let node = NodeId::try_from(300_u32)?;
    let error = mesh4.app(node).unwrap_err();
    assert_eq!(
        error.to_string(),
        "node 300 has no IPv4 address: a /24 mesh holds the ids 1 to 254"
    );
    let ula = Ula::from_mesh_id(&MeshId::from_bytes([0; 32]));
    let error = ula.transport_prefix(NodeId::try_from(4096_u32)?).unwrap_err();
    assert_eq!(
        error.to_string(),
        "node 4096 cannot be a relay: relay ids end at 4095"
    );
    assert_eq!(
        AddressError::PrefixLen { got: 25 }.to_string(),
        "mesh IPv4 prefix length /25 is outside /16 to /24"
    );
    assert_eq!(
        "192.0.2.0/24".parse::<Mesh4>().unwrap_err().to_string(),
        "mesh IPv4 prefix 192.0.2.0/24 is outside 100.64.0.0/10"
    );
    assert_eq!(
        "100.80.7.1/24".parse::<Mesh4>().unwrap_err().to_string(),
        "mesh IPv4 prefix 100.80.7.1/24 has host bits set"
    );
    Ok(())
}

#[test]
fn the_ula_prefix_is_fd_and_the_first_40_bits_of_sha_256_over_the_mesh_id() {
    // Python: hashlib.sha256(bytes(32)).hexdigest()[:10] is 66687aadf8, and for 32 bytes of 7 it is
    // 4bb06f8e4e.
    assert_eq!(
        Ula::from_mesh_id(&MeshId::from_bytes([0; 32])).to_string(),
        "fd66:687a:adf8::/48"
    );
    assert_eq!(
        Ula::from_mesh_id(&MeshId::from_bytes([7; 32])).to_string(),
        "fd4b:b06f:8e4e::/48"
    );
    assert_eq!(
        Ula::from_mesh_id(&MeshId::from_bytes(counting())).to_string(),
        "fd63:dcd:2966::/48"
    );
}

#[test]
fn the_addresses_of_a_mesh_follow_from_its_id_and_prefix() -> TestResult {
    let plan = AddressPlan::new("100.80.7.0/24".parse()?, &MeshId::from_bytes([0; 32]));
    let (node, relay) = (NodeId::try_from(3_u32)?, NodeId::try_from(1_u32)?);
    let (v4, v6) = plan.app(node)?;
    assert_eq!(
        (v4.to_string(), v6.to_string()),
        ("100.80.7.3".into(), "fd66:687a:adf8::3".into())
    );
    assert_eq!(
        plan.ula().transport(relay, node)?.to_string(),
        "fd66:687a:adf8:1001::3"
    );
    assert_eq!(
        plan.ula().transport_prefix(relay)?.to_string(),
        "fd66:687a:adf8:1001::/64"
    );
    assert_eq!(plan.ula().dns_sentinel().to_string(), "fd66:687a:adf8:ffff::53");
    assert_eq!(plan.ula().app_prefix().to_string(), "fd66:687a:adf8::/64");
    assert_eq!(
        (
            plan.ula().prefix().prefix_len(),
            plan.ula().app_prefix().prefix_len()
        ),
        (48, 64)
    );
    assert_eq!(plan.ula().prefix().network().to_string(), "fd66:687a:adf8::");
    assert_eq!(plan.mesh4().to_string(), "100.80.7.0/24");
    assert_eq!(MAX_RELAY_ID.get(), 4095);
    Ok(())
}

/// A valid mesh prefix: any /16 to /24 inside 100.64.0.0/10.
fn mesh4() -> impl Strategy<Value = Mesh4> {
    (16_u8..=24, any::<u32>()).prop_map(|(prefix_len, bits)| {
        let inside = 0x6440_0000 | (bits & 0x003F_FFFF);
        let network = inside & (u32::MAX << (32 - u32::from(prefix_len)));
        Mesh4::new(Ipv4Addr::from(network), prefix_len).expect("built to be valid")
    })
}

fn node_id() -> impl Strategy<Value = NodeId> {
    (1_u16..=65_534).prop_map(|id| NodeId::new(id).expect("in range"))
}

proptest! {
    #[test]
    fn a_number_is_a_node_id_exactly_when_it_is_in_range(number in any::<u32>()) {
        let converted = NodeId::try_from(number);
        prop_assert_eq!(converted.is_ok(), (1..=65_534).contains(&number));
        if let Ok(node) = converted {
            prop_assert_eq!(u32::from(node), number);
        }
    }

    #[test]
    fn a_known_wire_number_converts_back_to_itself(number in 0_u32..12) {
        if let Ok(kind) = SignedKind::try_from(number) {
            prop_assert_eq!(u32::from(kind), number);
        }
        if let Ok(alg) = SigAlg::try_from(number) {
            prop_assert_eq!(u32::from(alg), number);
        }
        if let Ok(mode) = FreshnessMode::try_from(number) {
            prop_assert_eq!(u32::from(mode), number);
        }
        if let Ok(class) = CandidateClass::try_from(number) {
            prop_assert_eq!(u32::from(class), number);
        }
        if let Ok(kind) = InBandType::try_from(number) {
            prop_assert_eq!(u32::from(kind), number);
        }
        if let Ok(code) = NoticeCode::try_from(number) {
            prop_assert_eq!(u32::from(code), number);
        }
    }

    #[test]
    fn role_bits_convert_exactly_when_no_unknown_bit_is_set(bits in any::<u32>()) {
        let converted = Roles::try_from(bits);
        prop_assert_eq!(converted.is_ok(), bits <= 15);
        if let Ok(roles) = converted {
            prop_assert_eq!(roles.bits(), bits);
        }
    }

    #[test]
    fn a_signature_public_key_survives_the_wire(key in any::<[u8; 32]>()) {
        let key = SigPublicKey::ed25519(key);
        prop_assert_eq!(SigPublicKey::try_from(key.to_wire().as_slice()), Ok(key));
    }

    #[test]
    fn any_bytes_are_a_signature_public_key_or_an_error(
        wire in proptest::collection::vec(any::<u8>(), 0..40),
    ) {
        let type_byte = wire.first().copied().map(u32::from);
        match SigPublicKey::try_from(wire.as_slice()) {
            Ok(key) => prop_assert_eq!(key.to_wire(), wire),
            Err(ValueError::Length { got, .. }) => prop_assert_eq!(got, wire.len()),
            Err(ValueError::Unknown { got, .. }) => prop_assert_eq!(Some(got), type_byte),
            Err(other) => prop_assert!(false, "{other:?}"),
        }
    }

    #[test]
    fn a_successor_is_accepted_exactly_for_a_step_of_1_to_2_pow_32(
        base in any::<u64>(),
        next in any::<u64>(),
    ) {
        let step = i128::from(next) - i128::from(base);
        let expected = (1..=i128::from(Serial::MAX_STEP)).contains(&step);
        prop_assert_eq!(Serial::from(base).accepts_successor(Serial::from(next)), expected);
    }

    #[test]
    fn a_step_near_the_bound_is_judged_exactly(base in 0_u64..=u64::MAX - (1 << 33), over in 0_u64..3) {
        let next = Serial::from(base + Serial::MAX_STEP - 1 + over);
        prop_assert_eq!(Serial::from(base).accepts_successor(next), over <= 1);
    }

    #[test]
    fn a_mesh_prefix_survives_its_text(mesh4 in mesh4()) {
        prop_assert_eq!(mesh4.to_string().parse::<Mesh4>(), Ok(mesh4));
    }

    #[test]
    fn every_issuable_node_has_its_own_addresses_inside_the_mesh(
        mesh4 in mesh4(),
        mesh_id in any::<[u8; 32]>(),
        a in node_id(),
        b in node_id(),
        relay in 1_u16..=4095,
    ) {
        let plan = AddressPlan::new(mesh4, &MeshId::from_bytes(mesh_id));
        let ula = plan.ula();
        let relay = NodeId::new(relay).expect("in range");
        match plan.app(a) {
            Ok((v4, v6)) => {
                prop_assert!(a <= mesh4.max_node_id());
                prop_assert!(mesh4.contains(v4) && plan.contains(IpAddr::V4(v4)));
                prop_assert!(ula.app_prefix().contains(v6) && plan.contains(IpAddr::V6(v6)));
                prop_assert_ne!(v4, mesh4.network());
                if let Ok((other4, other6)) = plan.app(b) {
                    prop_assert_eq!(v4 == other4, a == b);
                    prop_assert_eq!(v6 == other6, a == b);
                }
            }
            Err(error) => {
                prop_assert!(a > mesh4.max_node_id());
                let (prefix_len, max) = (mesh4.prefix_len(), mesh4.max_node_id());
                prop_assert_eq!(error, AddressError::NoIpv4 { node: a, prefix_len, max });
            }
        }
        let transport = ula.transport(relay, a).expect("the relay id is in range");
        let prefix = ula.transport_prefix(relay).expect("the relay id is in range");
        prop_assert!(prefix.contains(transport) && plan.contains(IpAddr::V6(transport)));
        prop_assert!(!ula.app_prefix().contains(transport) && !prefix.contains(ula.dns_sentinel()));
        prop_assert_eq!(ula.transport(relay, b).expect("in range") == transport, a == b);
        prop_assert!(plan.contains(IpAddr::V6(ula.dns_sentinel())));
    }

    #[test]
    fn an_address_is_in_the_mesh_prefix_exactly_when_its_top_bits_match(
        mesh4 in mesh4(),
        addr in any::<u32>(),
    ) {
        let mask = u32::MAX << (32 - u32::from(mesh4.prefix_len()));
        let expected = addr & mask == u32::from(mesh4.network());
        prop_assert_eq!(mesh4.contains(Ipv4Addr::from(addr)), expected);
    }

    #[test]
    fn a_relay_id_has_a_transport_prefix_exactly_up_to_4095(
        relay in node_id(),
        mesh_id in any::<[u8; 32]>(),
    ) {
        let ula = Ula::from_mesh_id(&MeshId::from_bytes(mesh_id));
        match ula.transport_prefix(relay) {
            Ok(prefix) => {
                prop_assert!(relay <= MAX_RELAY_ID);
                prop_assert!(ula.prefix().contains(prefix.network()));
                prop_assert_eq!(prefix.network().segments()[3], 0x1000 + relay.get());
            }
            Err(error) => {
                prop_assert!(relay > MAX_RELAY_ID);
                prop_assert_eq!(error, AddressError::RelayId { relay });
            }
        }
    }
}
