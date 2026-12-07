//! Fuzzes the handshake of the TCP control stream (DESIGN.md sections 4.2 and 13.3): what a node that reaches
//! the control port sends before it is authenticated.
//!
//! The first 16 input bytes are the peer's IPv6 address and the next two the minutes past the fixture's
//! clock; the rest is the stream. Every frame of it is decoded, every `Hello` judged by
//! `control::admit` against a state made up for this target, and every `Auth` after an admitted `Hello`
//! checked against the hello the admission names. Whatever arrives: nothing panics, a stream is admitted only
//! from the app address of the node it names, and no `Auth` from the input verifies, because the input holds
//! no secret key.
#![no_main]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use hopak_coord::control::{self, Admission};
use hopak_proto::frame::{FrameDecoder, decode_envelope};
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{self, envelope::Msg};
use hopak_proto::{MeshId, NodeRecord, Roles, Roster, Ula, WallTime};
use hopak_trust::{
    Anchor, AuthoritySecretKey, Batch, CredentialSecretKey, HelloNonce, IdentitySecretKey, Signature,
    TrustState, WgSecretKey,
};
use libfuzzer_sys::fuzz_target;

/// The clock of the target.
const T0: u64 = 1_800_000_000;

fn mesh() -> MeshId {
    MeshId::from_bytes([0x5A; 32])
}

/// The state the coordinator judges by: a hub with every role, a member and an open invite, and the
/// records of both members. Test data: these keys never configured a device.
fn state() -> Option<&'static TrustState> {
    static STATE: OnceLock<Option<TrustState>> = OnceLock::new();
    STATE
        .get_or_init(|| {
            let authority = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
            let identities = [
                IdentitySecretKey::from_bytes(&[0xB1; 32]),
                IdentitySecretKey::from_bytes(&[0xB3; 32]),
            ];
            let member = |node: u32, name: &str, identity: &IdentitySecretKey, roles: Roles| wire::Member {
                node_id: node,
                name: name.into(),
                identity_pub: identity.public_key().to_wire(),
                roles: roles.bits(),
                ..Default::default()
            };
            let roster = wire::Roster {
                format: 1,
                mesh_id: mesh().into(),
                serial: 1,
                issued_at: T0,
                authorities: vec![authority.public_key().to_wire()],
                params: Some(wire::Params {
                    mesh4: "100.80.7.0/24".into(),
                    mtu: 1280,
                    dns_suffix: "mesh.internal".into(),
                    min_cap: 1,
                    freshness_mode: 1,
                    freshness_ttl_s: 14 * 86_400,
                    freshness_quorum: 1,
                    pq_mode: 0,
                    control_port: 8765,
                    sync_port: 8767,
                }),
                members: vec![
                    member(1, "hub", &identities[0], Roles::ALL),
                    member(3, "box", &identities[1], Roles::NONE),
                ],
                invites: vec![wire::Invite {
                    node_id: 30,
                    name: "newbox".into(),
                    cred_pub: CredentialSecretKey::from_bytes(&[0x8E; 32])
                        .public_key()
                        .to_wire(),
                    invite_wg_pub: WgSecretKey::from_bytes(&[0x6E; 32]).public_key().into(),
                    not_after: T0 + 900,
                    ..Default::default()
                }],
                policy_toml: "version = 1\n".into(),
                writer: "hopak-coord-fuzz".into(),
                ..Default::default()
            };
            let roster = Roster::from_payload(encode_payload(&roster).ok()?).ok()?;
            let record = |node: u32, fill: u8, identity: &IdentitySecretKey| {
                let message = wire::NodeRecord {
                    mesh_id: mesh().into(),
                    node_id: node,
                    seq: T0,
                    wg_pub: WgSecretKey::from_bytes(&[fill; 32]).public_key().into(),
                    wg_port: 51_821,
                    cap: 1,
                    issued_at: T0,
                    not_after: T0 + 89 * 86_400,
                    ..Default::default()
                };
                let record = NodeRecord::from_payload(encode_payload(&message).ok()?).ok()?;
                Some(identity.sign(&record).into_wire())
            };
            let records = vec![record(1, 0x51, &identities[0])?, record(3, 0x53, &identities[1])?];
            let key = authority.public_key();
            let mut state = TrustState::new(mesh(), Anchor::AuthorityKey { key });
            let report = state.apply_batch(Batch {
                rosters: vec![authority.sign(&roster).into_wire()],
                records,
                freshness: Vec::new(),
                crls: Vec::new(),
            });
            (report.refused() == 0).then_some(state)
        })
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let Some((address, rest)) = data.split_first_chunk::<16>() else {
        return;
    };
    let Some((minutes, stream)) = rest.split_first_chunk::<2>() else {
        return;
    };
    let Some(state) = state() else {
        return;
    };
    let peer = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*address)), 40_000);
    let now = WallTime::from(T0 + u64::from(u16::from_be_bytes(*minutes)) * 60);
    let mut decoder = FrameDecoder::new();
    let mut input = stream;
    let mut admitted: Option<Admission> = None;
    while let Ok(Some(frame)) = decoder.next_frame(&mut input) {
        let Ok(msg) = decode_envelope(&frame) else {
            continue;
        };
        match msg {
            Msg::Hello(hello) => {
                admitted = control::admit(&hello, peer, Some(state), now).ok();
                if let Some(admission) = &admitted {
                    let app = Ula::from_mesh_id(&mesh()).app(admission.node);
                    assert_eq!(
                        peer.ip(),
                        IpAddr::V6(app),
                        "admitted only from the node's app address"
                    );
                    assert!(admission.still_listed(Some(state)));
                }
            }
            Msg::Auth(auth) => {
                if let Some(admission) = &admitted {
                    let signer = admission.signer();
                    let hello = admission.hello_auth(HelloNonce::from_bytes([0x5E; 32]));
                    if let Ok(signature) = Signature::from_wire(signer.alg(), &auth.sig) {
                        let verified = hello.verify(admission.mesh, signer, &signature);
                        assert!(verified.is_err(), "no input holds a key that signs");
                    }
                }
            }
            _ => {}
        }
    }
});
