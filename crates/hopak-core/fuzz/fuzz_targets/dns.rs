//! Fuzzes the DNS responder (DESIGN.md section 7.4): the query decoder and the answer written from it.
//!
//! A datagram that decodes is at most 512 bytes and holds one question. Whatever arrives, the responder
//! writes nothing, or one answer of at most 512 bytes that repeats the query's id, has the response bit,
//! holds at most one record and, for a query that decoded, repeats its question byte for byte.
#![no_main]

use std::sync::OnceLock;

use hopak_core::dns::{self, MAX_MESSAGE_LEN, Zone};
use hopak_proto::signed::encode_payload;
use hopak_proto::{MeshId, Roster, wire};
use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, TrustState};
use libfuzzer_sys::fuzz_target;

/// The zone of a mesh of `100.80.7.0/24` under `mesh.internal` with `hub` (node 1) and `box` (node 3).
fn zone() -> Option<&'static Zone> {
    static ZONE: OnceLock<Option<Zone>> = OnceLock::new();
    ZONE.get_or_init(|| {
        // Test data: these keys never signed anything outside this target.
        let mesh = MeshId::from_bytes([7; 32]);
        let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
        let member = |node: u8, name: &str, roles: u32| wire::Member {
            node_id: node.into(),
            name: name.into(),
            identity_pub: IdentitySecretKey::from_bytes(&[0xB0 + node; 32])
                .public_key()
                .to_wire(),
            roles,
            ..Default::default()
        };
        let roster = wire::Roster {
            format: 1,
            mesh_id: mesh.into(),
            serial: 1,
            issued_at: 1_800_000_000,
            authorities: vec![authority.public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".into(),
                mtu: 1280,
                dns_suffix: "mesh.internal".into(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 14 * 24 * 3600,
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: vec![member(1, "hub", 15), member(3, "box", 0)],
            ..Default::default()
        };
        let roster = Roster::from_payload(encode_payload(&roster).ok()?).ok()?;
        let mut state = TrustState::new(
            mesh,
            Anchor::AuthorityKey {
                key: authority.public_key(),
            },
        );
        state.apply_roster(authority.sign(&roster)).ok()?;
        Zone::from_state(&state)
    })
    .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let decoded = dns::decode(data);
    if let Ok(query) = &decoded {
        assert!(data.len() <= MAX_MESSAGE_LEN);
        assert!(query.labels().count() <= 127);
    }
    let zone = zone().expect("the target's roster is valid");
    let mut out = Vec::new();
    match zone.respond(data, &mut out) {
        Ok(_) => {
            assert!((12..=MAX_MESSAGE_LEN).contains(&out.len()));
            assert_eq!(out.get(..2), data.get(..2));
            assert_eq!(out.get(2).map(|flags| flags & 0x80), Some(0x80));
            assert!(out.get(6..8).is_some_and(|count| count <= &[0, 1][..]));
            if let Ok(query) = decoded {
                let name = query.name();
                assert_eq!(out.get(12..12 + name.len()), Some(name));
            }
        }
        Err(error) => {
            assert!(!error.answered());
            assert_eq!(out, [0_u8; 0]);
            assert!(decoded.is_err());
        }
    }
});
