//! Fuzzes the sync server (DESIGN.md sections 4.3 and 13.3): the bytes a peer sends to the agent's sync
//! port, which any member peer can choose. The first byte chooses whether a valid `Hello` comes first, so
//! that both the handshake and an established session meet the input; the rest arrives in pieces whose
//! lengths the input chooses too.
//!
//! No input may panic, every frame the server writes stays within the frame limit, and a closed session
//! gives nothing more.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmesh_core::Mono;
use wgmesh_core::control::{ControlIn, Published, ServerConfig, ServerOut, ServerPhase, SyncServer};
use wgmesh_proto::frame::{self, FrameDecoder, MAX_FRAME_LEN};
use wgmesh_proto::wire::{self, Envelope, envelope::Msg};
use wgmesh_proto::{MeshId, NodeId};
use wgmesh_trust::{Anchor, AuthoritySecretKey, TrustState};

fuzz_target!(|data: &[u8]| {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let (Ok(me), Ok(peer)) = (NodeId::try_from(1_u32), NodeId::try_from(3_u32)) else {
        return;
    };
    let mesh = MeshId::from_bytes([0x4D; 32]);
    // A state without a roster: the server's heads say nothing, and what it lacks is all the client sends.
    let key = AuthoritySecretKey::from_bytes(&[0xA0; 32]).public_key();
    let state = TrustState::new(mesh, Anchor::AuthorityKey { key });
    let config = ServerConfig { mesh, me, cap: 1, peer };
    let mut server = SyncServer::new(config, Mono::ZERO);
    let mut outputs = Vec::new();
    if first & 1 == 1 {
        let hello = wire::Hello {
            cap: 1,
            mesh_id: mesh.as_bytes().to_vec(),
            node_id: 3,
            heads: None,
            nonce_c: Vec::new(),
        };
        let mut bytes = Vec::new();
        if frame::encode(&Envelope::from(Msg::Hello(hello)), &mut bytes).is_ok() {
            outputs.extend(server.step(Mono::from_millis(1), ControlIn::Received(&bytes), &state));
        }
    }
    let mut now = 1_u64;
    while let Some((&len, tail)) = rest.split_first() {
        let take = usize::from(len).min(tail.len());
        let (piece, after) = tail.split_at(take);
        now = now.saturating_add(u64::from(len));
        outputs.extend(server.step(Mono::from_millis(now), ControlIn::Received(piece), &state));
        if len % 7 == 0 {
            outputs.extend(server.published(Published::Refused { text: String::new() }));
        }
        rest = after;
    }
    outputs.extend(server.step(Mono::from_millis(now.saturating_add(200_000)), ControlIn::Tick, &state));
    for output in outputs {
        if let ServerOut::Send(bytes) = output {
            let mut input = bytes.as_slice();
            let mut decoder = FrameDecoder::new();
            while let Ok(Some(body)) = decoder.next_frame(&mut input) {
                assert!(body.len() <= MAX_FRAME_LEN);
            }
            assert!(decoder.is_idle(), "the server writes whole frames");
        }
    }
    assert_eq!(server.phase(), ServerPhase::Closed, "the tick after the silence limit ends any session");
    assert_eq!(server.step(Mono::ZERO, ControlIn::StateChanged, &state), []);
});
