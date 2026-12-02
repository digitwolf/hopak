//! Fuzzes the control client (DESIGN.md sections 4.2 and 13.3): the bytes a server sends it, on each form.
//!
//! The first input byte chooses the form, the second the size of the pieces in which the rest is fed, and
//! the third how far the clock moves before each piece. A `SignHello` is answered with the signature of a
//! key made up for this target, which is the key the form names, so a `Challenge` in the input takes the
//! client past the handshake. Whatever arrives, the client writes whole frames that decode, an enrolment
//! stream writes nothing but its hello, its auth and keep-alives, and a closed session says nothing more.
#![no_main]

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use wgmesh_core::Mono;
use wgmesh_core::control::{AuthParams, ClientConfig, ControlClient, ControlIn, ControlOut, Form, Phase};
use wgmesh_proto::frame::{FrameDecoder, decode_envelope};
use wgmesh_proto::wire::envelope::Msg;
use wgmesh_proto::{MeshId, NodeId};
use wgmesh_trust::{Anchor, ChannelBinding, CredentialSecretKey, HelloNonce, TrustState, WgSecretKey};

fuzz_target!(|data: &[u8]| {
    let Some((&[form, piece, step], stream)) = data.split_first_chunk::<3>() else {
        return;
    };
    // Test data: these keys never configured a device.
    let key = CredentialSecretKey::from_bytes(&[0x81; 32]);
    let mesh = MeshId::from_bytes([7; 32]);
    // The state stays empty: the client reads heads from it, and what arrives is never applied.
    let state = TrustState::new(
        mesh,
        Anchor::AuthorityKey {
            key: key.public_key(),
        },
    );
    let (Ok(me), Ok(hub)) = (NodeId::try_from(30_u32), NodeId::try_from(1_u32)) else {
        return;
    };
    let wg = |fill| WgSecretKey::from_bytes(&[fill; 32]).public_key();
    let auth = AuthParams {
        coordinator: hub,
        binding: ChannelBinding::from_wg_keys(&wg(0x41), &wg(0x5E)),
        signer: key.public_key(),
    };
    let form = match form % 3 {
        0 => Form::Member(auth),
        1 => Form::Enrolment(auth),
        _ => Form::Unauthenticated,
    };
    let enrolment = matches!(form, Form::Enrolment(_));
    let config = ClientConfig {
        mesh,
        node: me,
        cap: 1,
        form,
    };
    let mut now = Mono::ZERO;
    let (mut client, out) = ControlClient::new(config, HelloNonce::from_bytes([0xC1; 32]), now, &state);
    let mut pending = out;
    for chunk in stream.chunks(usize::from(piece).max(1)) {
        now = now.saturating_add(Duration::from_millis(u64::from(step) * 1_000));
        pending.extend(client.step(now, ControlIn::Tick, &state));
        let was_closed = client.phase() == Phase::Closed;
        let out = client.step(now, ControlIn::Received(chunk), &state);
        assert!(
            !was_closed || out.is_empty(),
            "a closed session said more: {out:?}"
        );
        pending.extend(out);
        while let Some(output) = (!pending.is_empty()).then(|| pending.remove(0)) {
            match output {
                ControlOut::Send(bytes) => check_frames(&bytes, enrolment),
                ControlOut::SignHello(hello) => {
                    let signature = key.sign_hello(mesh, &hello);
                    let out = client.authenticate(signature, &state);
                    pending.extend(out.expect("the form's key signs"));
                }
                ControlOut::Received(batch) => {
                    assert!(!enrolment || (batch.records.is_empty() && batch.freshness.is_empty()));
                    pending.extend(client.step(now, ControlIn::StateChanged, &state));
                }
                ControlOut::Presence(_) | ControlOut::Conflict(_) => assert!(!enrolment),
                ControlOut::Closed(_) => assert_eq!(client.phase(), Phase::Closed),
                ControlOut::Established
                | ControlOut::ServerTime(_)
                | ControlOut::Ack(_)
                | ControlOut::Notice(_) => {}
            }
        }
        assert_eq!(client.next_deadline().is_none(), client.phase() == Phase::Closed);
    }
});

/// Checks that the client wrote whole frames of valid envelopes, and on an enrolment stream only the
/// messages that stream may send.
fn check_frames(mut bytes: &[u8], enrolment: bool) {
    let mut decoder = FrameDecoder::new();
    while let Some(body) = decoder
        .next_frame(&mut bytes)
        .expect("the client keeps the frame limit")
    {
        let msg = decode_envelope(&body).expect("the client writes valid envelopes");
        let allowed = matches!(
            msg,
            Msg::Hello(_) | Msg::Auth(_) | Msg::Enrol(_) | Msg::Ping(_) | Msg::Pong(_)
        );
        assert!(!enrolment || allowed, "an enrolment stream wrote {msg:?}");
    }
    assert!(decoder.is_idle(), "the client wrote a partial frame");
}
