//! Fuzzes the agent's reading of the two requests of a device prepared on a gateway (DESIGN.md sections 9.1
//! and 13.6): the bytes of a local request, decoded as the listener decodes them, and a `SpokePrepare` or
//! `SpokePending` among them read as the agent reads it, against a roster in which this node, box2, is a
//! gateway with an address for devices and one device, `tablet`, is signed.
//!
//! No input may panic. What reads has a 32-byte key and preshared key, the name it was given, and neither a
//! name nor a key the roster holds; a `SpokePending` reads exactly when its key is 32 bytes long.
#![no_main]

use std::sync::OnceLock;

use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, local_request::Req};
use hopak_proto::{MeshId, NodeId, Roles, Roster};
use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, Psk, Signed, TrustState, WgSecretKey};
use hopakd::{read_pending, read_prepare};
use libfuzzer_sys::fuzz_target;
use prost::Message;

const MESH: [u8; 32] = [0x4D; 32];

fn member(id: u32, name: &str, endpoint: &str) -> wire::Member {
    wire::Member {
        node_id: id,
        name: name.into(),
        identity_pub: IdentitySecretKey::from_bytes(&[0xB0 ^ u8::try_from(id).unwrap_or(0); 32])
            .public_key()
            .to_wire(),
        roles: Roles::GATEWAY.bits(),
        spoke_endpoint: endpoint.into(),
        allowed_exits: Vec::new(),
        ..wire::Member::default()
    }
}

/// The state of box2 (node 2) once it took roster 1; `None` if the fixture does not build.
fn state() -> Option<&'static TrustState> {
    static STATE: OnceLock<Option<TrustState>> = OnceLock::new();
    STATE
        .get_or_init(|| {
            let mesh = MeshId::from_bytes(MESH);
            let authority = AuthoritySecretKey::from_bytes(&[0xA0; 32]);
            let tablet = WgSecretKey::from_bytes(&[0x21; 32]).public_key();
            let commit = Psk::from_bytes(&[1; 32]).commit(mesh, NodeId::try_from(20_u32).ok()?);
            let message = wire::Roster {
                format: Roster::FORMAT,
                mesh_id: mesh.as_bytes().to_vec(),
                serial: 1,
                issued_at: 1_900_000_000,
                authorities: vec![authority.public_key().to_wire()],
                params: Some(wire::Params {
                    mesh4: "100.80.7.0/24".into(),
                    mtu: 1280,
                    min_cap: 1,
                    freshness_mode: 1,
                    freshness_ttl_s: 14 * 86_400,
                    freshness_quorum: 1,
                    control_port: 8765,
                    sync_port: 8767,
                    ..wire::Params::default()
                }),
                members: vec![
                    member(1, "hub", "192.0.2.1:51820"),
                    member(2, "box2", "192.0.2.2:51820"),
                ],
                spokes: vec![wire::Spoke {
                    node_id: 20,
                    name: "tablet".into(),
                    wg_pub: tablet.as_bytes().to_vec(),
                    gateway: 1,
                    tags: vec!["spoke".into()],
                    psk_commit: commit.into(),
                    not_after: 1_900_000_000 + 180 * 86_400,
                    renewals: 0,
                    exit: false,
                    quic_spki_commit: Vec::new(),
                }],
                writer: "fuzz".into(),
                ..wire::Roster::default()
            };
            let roster = Roster::from_payload(encode_payload(&message).ok()?).ok()?;
            let signed = Signed::from_wire(authority.sign(&roster).into_wire()).ok()?;
            let mut state = TrustState::new(
                mesh,
                Anchor::AuthorityKey {
                    key: authority.public_key(),
                },
            );
            state.apply_roster(signed).ok()?;
            Some(state)
        })
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let (Some(state), Ok(me)) = (state(), NodeId::try_from(2_u32)) else {
        return;
    };
    let Ok(request) = wire::LocalRequest::decode(data) else {
        return;
    };
    match request.req {
        Some(Req::SpokePrepare(prepare)) => {
            if let Ok((name, key, psk)) = read_prepare(state, me, &prepare) {
                assert_eq!(name.as_str(), prepare.name);
                assert_eq!(key.as_bytes().as_slice(), prepare.wg_pub.as_slice());
                assert_eq!(psk.expose_bytes().as_slice(), prepare.psk.as_slice());
                assert!(!["hub", "box2", "tablet"].contains(&name.as_str()));
                assert_ne!(key, WgSecretKey::from_bytes(&[0x21; 32]).public_key());
            }
        }
        Some(Req::SpokePending(pending)) => {
            assert_eq!(read_pending(&pending).is_ok(), pending.wg_pub.len() == 32);
        }
        _ => {}
    }
});
