//! Fuzzes the reader of the policy text and everything that is built on it (DESIGN.md section 8).
//!
//! The bytes are a policy text. It is parsed alone, and then used inside one fixed roster: compiled for
//! every member, run through the test runner, and turned into the reachability. A text is usable as a whole
//! or not at all, so all of these must give the same verdict, and a compiled policy keeps the order and the
//! shape that every node relies on.
#![no_main]

use std::sync::LazyLock;

use hopak_policy::{Policy, PolicyError, Reachability, check, compile};
use hopak_proto::signed::encode_payload;
use hopak_proto::{Roster, wire};
use libfuzzer_sys::fuzz_target;

/// A roster of five members, three spokes and one open invite, without a policy. The keys are made up.
static BASE: LazyLock<wire::Roster> = LazyLock::new(|| {
    let key = |fill: u8, id: u8| [vec![fill; 31], vec![id]].concat();
    let sig_key = |fill: u8, id: u8| [vec![1], key(fill, id)].concat();
    let member = |id: u8, name: &str, roles: u32, tags: &[&str]| wire::Member {
        node_id: u32::from(id),
        name: name.into(),
        identity_pub: sig_key(0xB0, id),
        tags: tags.iter().map(|&tag| tag.to_owned()).collect(),
        roles,
        ..Default::default()
    };
    let spoke = |id: u8, name: &str, gateway: u32| wire::Spoke {
        node_id: u32::from(id),
        name: name.into(),
        wg_pub: key(0xC0, id),
        gateway,
        tags: vec!["spoke".into()],
        psk_commit: key(0xD0, id),
        not_after: 0,
        renewals: 0,
        exit: false,
        ..Default::default()
    };
    wire::Roster {
        format: 1,
        mesh_id: vec![0x07; 32],
        serial: 1,
        authorities: vec![sig_key(0xA1, 0)],
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 1_209_600,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
            ..Default::default()
        }),
        members: vec![
            member(1, "hub", 15, &[]),
            member(2, "vps", 6, &["infra"]),
            member(3, "box2", 0, &["server", "linux"]),
            member(4, "laptop", 0, &["mobile"]),
            member(6, "nas", 0, &["server"]),
        ],
        spokes: vec![
            spoke(20, "phone-stock", 1),
            spoke(21, "tablet-stock", 2),
            spoke(22, "tv-stock", 1),
        ],
        invites: vec![wire::Invite {
            node_id: 5,
            name: "newbox".into(),
            cred_pub: sig_key(0xE0, 5),
            invite_wg_pub: key(0xF0, 5),
            tags: vec!["server".into()],
            roles: 0,
            not_after: 1_800_000_900,
            dial_endpoint: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    }
});

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let parsed = Policy::parse(text);
    if let Ok(policy) = &parsed {
        assert!(text.len() <= Policy::MAX_LEN);
        for rule in policy.rules() {
            assert!(rule.src().len() > 0 && rule.dst().len() > 0);
            assert_ne!(rule.ports(), []);
        }
        for test in policy.tests() {
            assert!(test.allow().len() + test.deny().len() > 0);
        }
    }

    let message = wire::Roster {
        policy_toml: text.to_owned(),
        ..BASE.clone()
    };
    // A text that fills the roster's size limit leaves no room for the entries: nothing to compile then.
    let Some(roster) = encode_payload(&message)
        .ok()
        .and_then(|payload| Roster::from_payload(payload).ok())
    else {
        return;
    };
    let verdicts: Vec<_> = roster
        .members()
        .iter()
        .map(|member| compile(&roster, member.node_id()))
        .collect();
    let refused = verdicts.iter().find_map(|verdict| verdict.as_ref().err());
    match refused {
        Some(error) => {
            // The same error for every member, for the tests and for the reachability.
            assert!(
                verdicts
                    .iter()
                    .all(|verdict| verdict.as_ref().err() == Some(error))
            );
            assert_eq!(check(&roster).as_ref().err(), Some(error));
            assert_eq!(Reachability::of(&roster).as_ref().err(), Some(error));
            assert!(!matches!(
                error,
                PolicyError::NotAMember { .. } | PolicyError::Address(_)
            ));
            // A text that does not parse fails with the parser's error; one that parses fails on a name.
            if let Err(parse_error) = &parsed {
                assert_eq!(error, parse_error);
            }
        }
        None => {
            assert!(parsed.is_ok());
            assert!(check(&roster).is_ok());
            let reach = Reachability::of(&roster).expect("a policy that compiles has a reachability");
            for compiled in verdicts.iter().flatten() {
                let me = compiled.me();
                assert!(!compiled.visible().contains(&me));
                assert!(compiled.ingress().is_sorted_by_key(|rule| rule.src().node()));
                assert!(
                    compiled
                        .forward()
                        .is_sorted_by_key(|rule| (rule.src().node(), rule.dst().node()))
                );
                assert!(compiled.relay_pairs().is_sorted());
                // The destination filter is the reachability, seen from the destination.
                for rule in compiled.ingress() {
                    assert_eq!(rule.ports(), &reach.ports(rule.src().node(), me));
                    assert!(!rule.ports().is_empty(), "{rule:?}");
                }
                for rule in compiled.forward() {
                    assert_eq!(rule.ports(), &reach.ports(rule.src().node(), rule.dst().node()));
                    assert!(!rule.ports().is_empty(), "{rule:?}");
                }
            }
        }
    }
});
