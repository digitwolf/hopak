//! The types of the backend contract through the public interface (DESIGN.md section 5.2): what they say,
//! and what they keep to themselves.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use common::{mesh_key, net, psk};
use hopak_core::{BackendCaps, DeviceId, DeviceSpec, IpNetError, Keepalive, PeerOp, PeerStats, WgError};
use hopak_trust::WgSecretKey;

/// The bytes of a secret as a `Debug` of the array would print them.
fn printed(bytes: &[u8; 32]) -> String {
    format!("{bytes:?}")
}

#[test]
fn the_two_devices_have_the_interface_names_of_the_design() {
    assert_eq!(DeviceId::Mesh.interface(), "hpk0");
    assert_eq!(DeviceId::Gateway.interface(), "hpk-gw0");
    assert_eq!(DeviceId::Mesh.to_string(), "hpk0");
    assert_eq!(format!("{}", DeviceId::Gateway), "hpk-gw0");
    assert!(DeviceId::Mesh < DeviceId::Gateway);
}

#[test]
fn every_operation_names_its_peer() {
    let key = mesh_key(3);
    let endpoint = SocketAddr::from(([192, 0, 2, 3], 51_821));
    let ops = [
        PeerOp::Upsert {
            key,
            psk: None,
            allowed_ips: vec![net("100.80.7.3/32")],
            keepalive_s: 25,
            initial_endpoint: Some(endpoint),
        },
        PeerOp::SetKeepalive { key, keepalive_s: 0 },
        PeerOp::SetEndpoint { key, endpoint },
        PeerOp::SetEndpointIf {
            key,
            expect: endpoint,
            endpoint,
        },
        PeerOp::Remove { key },
    ];
    for op in &ops {
        assert_eq!(op.key(), key, "{op:?}");
    }
}

#[test]
fn an_operation_and_a_device_spec_print_a_fingerprint_in_place_of_a_secret() {
    let secret = psk(20);
    let op = PeerOp::Upsert {
        key: mesh_key(20),
        psk: Some(psk(20)),
        allowed_ips: vec![net("100.80.7.20/32")],
        keepalive_s: 0,
        initial_endpoint: None,
    };
    let debug = format!("{op:?}");
    assert!(
        debug.contains(&format!("Psk(#{})", secret.fingerprint())),
        "{debug}"
    );
    assert!(!debug.contains(&printed(secret.expose_bytes())), "{debug}");
    // The public parts are all there.
    assert!(
        debug.contains("100.80.7.20/32") && debug.contains("keepalive_s: 0"),
        "{debug}"
    );

    let private = [0x5A; 32];
    let spec = DeviceSpec {
        device: DeviceId::Gateway,
        private_key: WgSecretKey::from_bytes(&private),
        listen_port: 51_820,
        mtu: 1280,
    };
    let debug = format!("{spec:?}");
    assert!(
        debug.contains("WgSecretKey(#") && debug.contains("51820"),
        "{debug}"
    );
    assert!(
        !debug.contains(&printed(&private)) && !debug.contains("90, 90"),
        "{debug}"
    );
}

#[test]
fn a_backend_error_says_what_the_driver_can_act_on() {
    assert_eq!(
        WgError::NoDevice.to_string(),
        "the WireGuard device does not exist"
    );
    assert_eq!(
        WgError::Permission.to_string(),
        "not permitted to configure the WireGuard device"
    );
    assert_eq!(WgError::Busy.to_string(), "the WireGuard device is busy");
    // `Other` holds the rendered chain of the backend's own error, so it is the message and has no source.
    let other = WgError::Other("sending the netlink request: no buffer space available".into());
    assert_eq!(
        other.to_string(),
        "the WireGuard backend failed: sending the netlink request: no buffer space available"
    );
    assert!(other.source().is_none());
    assert_eq!(other.clone(), other);
    assert_ne!(other, WgError::Busy);
}

#[test]
fn a_prefix_error_names_what_was_wrong_with_the_prefix() {
    let too_long = IpNetError::PrefixLen { got: 33, max: 32 };
    assert_eq!(
        too_long.to_string(),
        "a prefix length of 33 is above 32, the bits of the address"
    );
    let host_bits = IpNetError::HostBits {
        addr: "100.80.7.3".parse().unwrap(),
        prefix_len: 24,
    };
    assert_eq!(host_bits.to_string(), "100.80.7.3/24 has host bits set");
}

#[test]
fn the_plain_data_of_the_port_is_copied_and_compared() {
    let stats = PeerStats {
        key: mesh_key(1),
        endpoint: None,
        handshake_age: Some(Duration::from_secs(120)),
        rx_bytes: 148,
        tx_bytes: 92,
    };
    let copy = stats;
    assert_eq!(copy, stats);
    let caps = BackendCaps {
        survives_agent_restart: true,
        poll_only: true,
    };
    assert_ne!(
        caps,
        BackendCaps {
            survives_agent_restart: false,
            ..caps
        }
    );
    assert_eq!(Keepalive::Fixed { keepalive_s: 25 }.initial_s(), 25);
    assert_eq!(Keepalive::ByPath.initial_s(), 0);
}
