//! The mesh's names from the verified state (DESIGN.md section 7.4, decision-log row 145): which entries of
//! the fixture mesh get a name, that entries rosters of one serial disagree about do not, and what the
//! responder answers for them, in both families and both reverse zones.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test"
)]

mod common;

use std::net::Ipv6Addr;

use common::{BOX, HUB, KIOSK, NAS, NEWBOX, STOCK, Scene, T0, invite, plan};
use hopak_core::dns::{Answer, Zone};
use hopak_proto::NodeId;

/// A query with id 0x0102 for `name`, `qtype` and class IN, with the OPT record systemd-resolved adds:
/// version 0, 1232 bytes offered, the DO bit set.
fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = vec![0x01, 0x02, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]);
    out
}

/// The answer kind and the record's data, if the answer holds a record.
fn ask(zone: &Zone, name: &str, qtype: u16) -> (Answer, Vec<u8>) {
    let mut out = Vec::new();
    let answer = zone.respond(&query(name, qtype), &mut out).unwrap();
    if answer != Answer::Record {
        return (answer, Vec::new());
    }
    // Header, question, then the record: a pointer, type, class, TTL, data length and data; then the OPT
    // record of 11 bytes.
    let question = query(name, qtype).len() - 12 - 11;
    let record = &out[12 + question..out.len() - 11];
    let len = usize::from(u16::from_be_bytes([record[10], record[11]]));
    assert_eq!(record.len(), 12 + len, "one record");
    (answer, record[12..].to_vec())
}

fn node(id: u8) -> NodeId {
    NodeId::try_from(u32::from(id)).unwrap()
}

/// The reverse name of an IPv6 address under `ip6.arpa`.
fn reverse6(addr: Ipv6Addr) -> String {
    let nibbles: Vec<String> = addr
        .octets()
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0F])
        .rev()
        .map(|nibble| format!("{nibble:x}"))
        .collect();
    format!("{}.ip6.arpa", nibbles.join("."))
}

/// A name in wire form.
fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

#[test]
fn every_member_and_spoke_in_force_has_a_name_and_an_invite_has_none() {
    let mut scene = Scene::home();
    scene.roster.invites.push(invite(NEWBOX, "newbox", T0 + 900, ""));
    let zone = Zone::from_state(&scene.state()).unwrap();
    assert_eq!(zone.suffix().as_str(), "mesh.internal");
    // Six members and three spokes, the lapsing ones included; not the invite.
    assert_eq!(zone.len(), 9);
    assert_eq!(zone.node("hub"), Some(node(HUB)));
    assert_eq!(zone.node("phone-stock"), Some(node(STOCK)));
    assert_eq!(zone.node("newbox"), None);
    assert_eq!(ask(&zone, "newbox.mesh.internal", 1).0, Answer::NxDomain);

    let (v4, v6) = plan().app(node(BOX)).unwrap();
    assert_eq!(
        ask(&zone, "box.mesh.internal", 1),
        (Answer::Record, v4.octets().to_vec())
    );
    assert_eq!(
        ask(&zone, "box.mesh.internal", 28),
        (Answer::Record, v6.octets().to_vec())
    );
    assert_eq!(
        ask(&zone, "3.7.80.100.in-addr.arpa", 12),
        (Answer::Record, wire_name("box.mesh.internal"))
    );
    assert_eq!(
        ask(&zone, &reverse6(v6), 12),
        (Answer::Record, wire_name("box.mesh.internal"))
    );
    // A transport address of the node is in the ULA /48 and is no app address: no name.
    let transport = plan().ula().transport(node(HUB), node(BOX)).unwrap();
    assert_eq!(ask(&zone, &reverse6(transport), 12).0, Answer::NxDomain);
    // The engine's sentinel neither.
    assert_eq!(
        ask(&zone, &reverse6(plan().ula().dns_sentinel()), 12).0,
        Answer::NxDomain
    );
}

#[test]
fn an_entry_that_two_rosters_of_one_serial_disagree_about_has_no_name() {
    let mut scene = Scene::home();
    let mut rival = scene.roster.clone();
    rival.members.retain(|member| member.node_id != u32::from(NAS));
    for entry in &mut rival.spokes {
        if entry.node_id == u32::from(KIOSK) {
            entry.gateway = 6;
        }
    }
    scene.rival = Some(rival);
    let state = scene.state();
    assert!(state.equivocation().is_some(), "the fixture is contested");
    let zone = Zone::from_state(&state).unwrap();
    assert_eq!(zone.node("nas"), None);
    assert_eq!(zone.node("kiosk"), None);
    assert_eq!(ask(&zone, "nas.mesh.internal", 1).0, Answer::NxDomain);
    assert_eq!(ask(&zone, "4.7.80.100.in-addr.arpa", 12).0, Answer::NxDomain);
    assert_eq!(ask(&zone, "box.mesh.internal", 1).0, Answer::Record);
}

#[test]
fn the_suffix_and_the_prefixes_come_from_the_roster() {
    let mut scene = Scene::home();
    scene.params_mut().dns_suffix = "home.example.internal".into();
    scene.params_mut().mesh4 = "100.80.16.0/20".into();
    let zone = Zone::from_state(&scene.state()).unwrap();
    assert_eq!(ask(&zone, "box.mesh.internal", 1).0, Answer::Refused);
    let (answer, data) = ask(&zone, "box.home.example.internal", 1);
    assert_eq!((answer, data), (Answer::Record, vec![100, 80, 16, 3]));
    let domains = zone.routing_domains();
    assert_eq!(domains.len(), 1 + 16 + 1, "{domains:?}");
    assert_eq!(domains[0], "~home.example.internal");
    assert_eq!(domains[1], "~16.80.100.in-addr.arpa");
    assert_eq!(domains[16], "~31.80.100.in-addr.arpa");
    assert!(domains[17].ends_with(".ip6.arpa"), "{domains:?}");
}

#[test]
fn a_state_without_a_roster_has_no_zone() {
    let state = hopak_trust::TrustState::new(
        common::mesh(),
        hopak_trust::Anchor::AuthorityKey {
            key: common::authority().public_key(),
        },
    );
    assert_eq!(Zone::from_state(&state), None);
}
