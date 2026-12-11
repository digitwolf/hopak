//! Spokes through the public interface (DESIGN.md sections 9.1 to 9.3): when a gateway may install one,
//! when an entry lapses, and what a renewal changes.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use common::{
    BOX, DAY, HUB, T0, VPS, anchored, at, authority, member, mesh, mesh_key, mesh_roster, node, started, take,
};
use hopak_proto::{Roles, wire};
use hopak_trust::{Psk, SpokeRefusal, SpokeStanding, TrustState};

/// The stock phone, a spoke of the hub.
const PHONE: u8 = 20;
/// A spoke that never lapses.
const KIOSK: u8 = 21;
/// A spoke of the second gateway.
const TABLET: u8 = 22;
/// The first second at which the phone's entry no longer holds: 180 days after it was issued.
const LAPSES: u64 = T0 + 180 * DAY;

/// The preshared key of the spoke with this node id, as its gateway holds it.
fn psk(id: u8) -> Psk {
    Psk::from_bytes(&[0x90 + id; 32])
}

/// A spoke entry that commits to `psk`.
fn spoke(id: u8, name: &str, gateway: u8, psk: &Psk, not_after: u64) -> wire::Spoke {
    wire::Spoke {
        node_id: u32::from(id),
        name: name.into(),
        wg_pub: mesh_key(id).public_key().into(),
        gateway: u32::from(gateway),
        tags: vec!["spoke".into()],
        psk_commit: psk.commit(mesh(), node(id)).into(),
        not_after,
        renewals: 0,
        exit: false,
        quic_spki_commit: Vec::new(),
    }
}

/// The fixture roster with this serial, a second gateway (the relay) and three spokes.
fn with_spokes(serial: u64) -> wire::Roster {
    let mut message = mesh_roster(serial);
    message.members[2] = member(VPS, "vps", Roles::RELAY | Roles::GATEWAY);
    message.spokes = vec![
        spoke(PHONE, "phone-stock", HUB, &psk(PHONE), LAPSES),
        spoke(KIOSK, "kiosk", HUB, &psk(KIOSK), 0),
        spoke(TABLET, "tablet", VPS, &psk(TABLET), LAPSES),
    ];
    message
}

/// A state whose roster holds the spokes.
fn state() -> TrustState {
    started(&with_spokes(1))
}

#[test]
fn a_gateway_installs_a_spoke_from_an_unexpired_entry_whose_psk_it_holds() {
    let state = state();
    let entry = state
        .admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(T0))
        .expect("the entry holds and the key matches");
    assert_eq!(entry.node_id(), node(PHONE));
    assert_eq!(entry.wg_key(), mesh_key(PHONE).public_key());
    let _ok = state
        .admit_spoke(node(VPS), node(TABLET), &psk(TABLET), at(T0))
        .expect("tablet admitted");
}

#[test]
fn a_spoke_is_installed_from_a_verified_roster_only() {
    let empty = anchored();
    let refusal = empty.admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(T0));
    assert_eq!(refusal.err(), Some(SpokeRefusal::NoRoster));
    assert_eq!(empty.spoke_standing(node(PHONE), at(T0)), None);
}

#[test]
fn a_node_id_that_is_no_spoke_of_the_roster_is_refused() {
    let state = state();
    // A member, and a node id the roster does not hold.
    for id in [BOX, 77] {
        let refusal = state.admit_spoke(node(HUB), node(id), &psk(PHONE), at(T0));
        assert_eq!(refusal.err(), Some(SpokeRefusal::NotASpoke { node: node(id) }));
        assert_eq!(state.spoke_standing(node(id), at(T0)), None);
    }
}

#[test]
fn a_spoke_is_installed_by_its_own_gateway_only() {
    let state = state();
    let refusal = state.admit_spoke(node(VPS), node(PHONE), &psk(PHONE), at(T0));
    let expected = SpokeRefusal::OtherGateway {
        spoke: node(PHONE),
        gateway: node(HUB),
    };
    assert_eq!(refusal.err(), Some(expected));
    assert_eq!(expected.to_string(), "spoke 20 belongs to gateway 1");
}

#[test]
fn a_psk_that_the_entry_does_not_commit_to_is_refused() {
    let state = state();
    // Another key, and the key of another spoke of the same gateway: the commitment binds the node id.
    for wrong in [Psk::from_bytes(&[0x01; 32]), psk(KIOSK)] {
        let refusal = state.admit_spoke(node(HUB), node(PHONE), &wrong, at(T0));
        assert_eq!(
            refusal.err(),
            Some(SpokeRefusal::PskMismatch { spoke: node(PHONE) })
        );
    }
    // An error names the spoke and shows nothing of either key.
    let text = format!("{:?}", SpokeRefusal::PskMismatch { spoke: node(PHONE) });
    assert_eq!(text, "PskMismatch { spoke: NodeId(20) }");
}

/// A device prepared on its gateway (DESIGN.md section 9.1, shape 2; decision-log row 160): its entry
/// commits to the preshared key bound to the device's public key, because the gateway made the key before
/// the node id was chosen. The gateway installs it with that key, and only for an entry that carries the
/// device's own public key.
#[test]
fn an_entry_that_commits_to_the_devices_key_admits_its_psk_and_no_other() {
    let prepared = Psk::from_bytes(&[0x5A; 32]);
    let device = mesh_key(PHONE).public_key();
    let mut message = with_spokes(1);
    message.spokes[0].psk_commit = prepared.commit_to_key(mesh(), device).into();
    let state = started(&message);
    let entry = state
        .admit_spoke(node(HUB), node(PHONE), &prepared, at(T0))
        .expect("the entry commits to the key bound to the device");
    assert_eq!(entry.wg_key(), device);
    // The node-bound key of the old entry, another key, and the prepared key at another spoke's entry, or
    // at an entry that carries another device's public key: refused.
    let mismatch = |id| Some(SpokeRefusal::PskMismatch { spoke: node(id) });
    for wrong in [psk(PHONE), Psk::from_bytes(&[0x01; 32])] {
        let refusal = state.admit_spoke(node(HUB), node(PHONE), &wrong, at(T0));
        assert_eq!(refusal.err(), mismatch(PHONE));
    }
    let refusal = state.admit_spoke(node(HUB), node(KIOSK), &prepared, at(T0));
    assert_eq!(refusal.err(), mismatch(KIOSK));
    let mut swapped = with_spokes(1);
    swapped.spokes[0].psk_commit = prepared
        .commit_to_key(mesh(), mesh_key(KIOSK).public_key())
        .into();
    let state = started(&swapped);
    let refusal = state.admit_spoke(node(HUB), node(PHONE), &prepared, at(T0));
    assert_eq!(
        refusal.err(),
        mismatch(PHONE),
        "a commitment to another device's key"
    );
    // The node-bound form still admits the entries of the shape-1 flow beside it.
    state
        .admit_spoke(node(HUB), node(KIOSK), &psk(KIOSK), at(T0))
        .unwrap();
}

#[test]
fn a_spoke_lapses_at_its_not_after() {
    let state = state();
    let admit = |now| state.admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(now));
    let standing = |now| state.spoke_standing(node(PHONE), at(now));
    let active = SpokeStanding::Active {
        not_after: Some(at(LAPSES)),
    };
    let lapsed = SpokeStanding::Lapsed {
        not_after: at(LAPSES),
    };

    let _ok = admit(LAPSES - 1).expect("before lapse");
    assert_eq!(standing(LAPSES - 1), Some(active));
    for now in [LAPSES, LAPSES + 1] {
        let expected = SpokeRefusal::Lapsed {
            spoke: node(PHONE),
            not_after: at(LAPSES),
        };
        assert_eq!(admit(now).err(), Some(expected));
        assert_eq!(standing(now), Some(lapsed));
    }
    // Every node drops the spoke then by itself: the next thing to lapse after the roster's freshness.
    assert_eq!(state.next_expiry(at(LAPSES - 1)), Some(at(LAPSES)));
}

#[test]
fn a_spoke_with_not_after_zero_never_lapses() {
    let state = state();
    for now in [T0, LAPSES, u64::MAX] {
        let _ok = state
            .admit_spoke(node(HUB), node(KIOSK), &psk(KIOSK), at(now))
            .expect("not_after=0 never lapses");
        assert_eq!(
            state.spoke_standing(node(KIOSK), at(now)),
            Some(SpokeStanding::Active { not_after: None })
        );
    }
}

#[test]
fn a_renewal_admits_the_same_psk_again_also_after_the_entry_had_lapsed() {
    let mut state = state();
    let now = LAPSES + DAY;
    let _err = state
        .admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(now))
        .expect_err("lapsed");

    // `spoke renew` signs a new roster: a later `not_after`, one more renewal, key and commitment as
    // they were. The phone needs no new QR code and the gateway no new key.
    let mut renewed = with_spokes(2);
    renewed.spokes[0].not_after = LAPSES + 180 * DAY;
    renewed.spokes[0].renewals = 1;
    take(&mut state, authority(0), &renewed);
    let entry = state
        .admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(now))
        .expect("the renewed entry holds");
    assert_eq!(entry.renewals(), 1);
    assert_eq!(
        state.spoke_standing(node(PHONE), at(now)),
        Some(SpokeStanding::Active {
            not_after: Some(at(LAPSES + 180 * DAY))
        })
    );
}

#[test]
fn a_spoke_that_was_removed_and_added_again_needs_its_new_psk() {
    let mut state = state();
    let new_psk = Psk::from_bytes(&[0x42; 32]);
    let mut reissued = with_spokes(2);
    reissued.spokes[0] = spoke(PHONE, "phone-stock", HUB, &new_psk, LAPSES);
    take(&mut state, authority(0), &reissued);
    let refusal = state.admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(T0));
    assert_eq!(
        refusal.err(),
        Some(SpokeRefusal::PskMismatch { spoke: node(PHONE) })
    );
    let _ok = state
        .admit_spoke(node(HUB), node(PHONE), &new_psk, at(T0))
        .expect("new psk admitted");
}

#[test]
fn a_spoke_that_a_roster_removed_is_no_longer_installed() {
    let mut state = state();
    let mut removed = with_spokes(2);
    removed.spokes.remove(0);
    removed.tombstones = vec![u32::from(PHONE)];
    take(&mut state, authority(0), &removed);
    let refusal = state.admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(T0));
    assert_eq!(refusal.err(), Some(SpokeRefusal::NotASpoke { node: node(PHONE) }));
}

#[test]
fn a_spoke_that_two_rosters_of_one_serial_disagree_about_is_not_installed() {
    let mut state = state();
    take(&mut state, authority(0), &with_spokes(2));
    let mut other = with_spokes(2);
    other.spokes[0].not_after = LAPSES + 1;
    take(&mut state, authority(0), &other);
    let refusal = state.admit_spoke(node(HUB), node(PHONE), &psk(PHONE), at(T0));
    assert_eq!(refusal.err(), Some(SpokeRefusal::NotASpoke { node: node(PHONE) }));
    // The spokes both rosters hold as they are stay.
    let _ok = state
        .admit_spoke(node(HUB), node(KIOSK), &psk(KIOSK), at(T0))
        .expect("agreed spoke stays");
}

#[test]
fn admit_quic_spoke_accepts_authority_signed_spki_commit_on_target_gateway_only() {
    // Without a quic_spki_commit, admit_quic_spoke refuses with MissingQuicSpkiCommit.
    let mut state = state();
    assert_eq!(
        state.admit_quic_spoke(node(VPS), node(TABLET), at(T0)).err(),
        Some(SpokeRefusal::MissingQuicSpkiCommit { spoke: node(TABLET) })
    );

    // Add a quic_spki_commit on TABLET (bound to VPS) and sign Roster #2.
    let mut message = with_spokes(2);
    message.spokes[2].quic_spki_commit = vec![0x9B; 32];
    take(&mut state, authority(0), &message);

    // VPS admits TABLET purely from the authority-signed roster entry, with no local PSK.
    let admitted = state
        .admit_quic_spoke(node(VPS), node(TABLET), at(T0))
        .expect("vps admits tablet via authority-signed quic_spki_commit");
    assert_eq!(admitted.gateway(), node(VPS));
    assert_eq!(
        admitted.quic_spki_commit().map(|c| *c.as_bytes()),
        Some([0x9B; 32])
    );

    // HUB (not TABLET's gateway) is refused.
    assert_eq!(
        state.admit_quic_spoke(node(HUB), node(TABLET), at(T0)).err(),
        Some(SpokeRefusal::OtherGateway {
            spoke: node(TABLET),
            gateway: node(VPS),
        })
    );

    // After expiry, VPS refuses TABLET.
    assert_eq!(
        state.admit_quic_spoke(node(VPS), node(TABLET), at(LAPSES)).err(),
        Some(SpokeRefusal::Lapsed {
            spoke: node(TABLET),
            not_after: at(LAPSES),
        })
    );
}
