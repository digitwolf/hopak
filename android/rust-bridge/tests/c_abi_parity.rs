//! Integration test verifying that both `hpk_spoke_*` and `hpk_member_*` C ABI entry points link
//! cleanly inside the unified `hopak-android-bridge` crate without symbol collisions.
#![expect(
    unsafe_code,
    reason = "integration test invokes raw extern C ABI entry points and frees returned C strings"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test assertions"
)]

use std::ffi::{CStr, CString};
use std::net::UdpSocket;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixDatagram;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use hopak_mobile::{
    hpk_free, hpk_member_free_string, hpk_member_join_token_summary, hpk_spoke_start_with_options,
    hpk_spoke_status, hpk_spoke_stop, hpk_spoke_summary,
};

static SPOKE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn spoke_and_member_c_abis_coexist_and_return_bounded_json() {
    let _guard = SPOKE_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let status_ptr = hpk_spoke_status();
    assert!(!status_ptr.is_null());
    // SAFETY: `status_ptr` was allocated by `hpk_spoke_status` and is freed immediately below.
    let status_text = unsafe { CStr::from_ptr(status_ptr) }
        .to_str()
        .expect("status JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `status_ptr` came from `hpk_spoke_status` and is freed once here.
    unsafe { hpk_free(status_ptr) };
    let status: serde_json::Value = serde_json::from_str(&status_text).expect("valid status JSON");
    assert_eq!(status["state"], "stopped");
    assert_eq!(status["compiled_backends"], "both");

    let valid_profile = c"[Interface]\n\
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
        Address = 100.80.7.20/32\n\
        MTU = 1380\n\
        [Peer]\n\
        PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
        Endpoint = 203.0.113.10:51820\n\
        AllowedIPs = 100.80.7.0/24\n\
        PersistentKeepalive = 25\n";
    // SAFETY: static NUL-terminated UTF-8 profile text.
    let summary_ptr = unsafe { hpk_spoke_summary(valid_profile.as_ptr()) };
    assert!(!summary_ptr.is_null());
    // SAFETY: `summary_ptr` was allocated by `hpk_spoke_summary`.
    let summary_text = unsafe { CStr::from_ptr(summary_ptr) }
        .to_str()
        .expect("summary JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `summary_ptr` is freed once here.
    unsafe { hpk_free(summary_ptr) };
    let summary: serde_json::Value = serde_json::from_str(&summary_text).expect("valid summary JSON");
    assert_eq!(summary["mtu"], 1380);
    assert_eq!(summary["full_tunnel"], false);
    assert_eq!(summary["endpoint"]["host"], "203.0.113.10");
    assert_eq!(summary["endpoint"]["port"], 51820);

    // SAFETY: static NUL-terminated invalid join token string.
    let tok_ptr = unsafe { hpk_member_join_token_summary(c"not-a-valid-token".as_ptr()) };
    assert!(!tok_ptr.is_null());
    // SAFETY: `tok_ptr` was allocated by `hpk_member_join_token_summary`.
    let tok_text = unsafe { CStr::from_ptr(tok_ptr) }
        .to_str()
        .expect("token summary JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `tok_ptr` is freed once here.
    unsafe { hpk_member_free_string(tok_ptr) };
    let tok: serde_json::Value = serde_json::from_str(&tok_text).expect("valid token error JSON");
    assert_eq!(tok["ok"], false);
}

#[test]
fn quinn_spoke_starts_and_dials_without_panicking() {
    let _guard = SPOKE_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (tun_engine, tun_peer) = UnixDatagram::pair().expect("unix datagram pair");
    let peer_udp = UdpSocket::bind("127.0.0.1:0").expect("bind loopback UDP peer");
    peer_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    let peer_addr = peer_udp.local_addr().expect("peer local_addr");
    let ep_cstr = CString::new(peer_addr.to_string()).expect("endpoint CString");
    let profile = CString::new(format!(
        "[Interface]\n\
         PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
         Address = 100.80.7.20/32\n\
         MTU = 1380\n\
         [Peer]\n\
         PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\
         Endpoint = {peer_addr}\n\
         AllowedIPs = 100.80.7.0/24\n\
         PersistentKeepalive = 25\n"
    ))
    .expect("profile CString");
    let options = CString::new(format!(
        "{{\"backend\":\"quinn\",\"protocols\":\"both\",\"quic_port\":{},\
         \"cert_mode\":\"self-issued\",\"pq_kem\":\"mlkem1024\",\"pq_sig\":\"mldsa87\",\
         \"congestion\":\"unconstrained\"}}",
        peer_addr.port(),
    ))
    .expect("options CString");

    // SAFETY: NUL-terminated UTF-8 strings live across the call; `tun_engine` stays open.
    let rc = unsafe {
        hpk_spoke_start_with_options(
            profile.as_ptr(),
            ep_cstr.as_ptr(),
            tun_engine.as_raw_fd(),
            options.as_ptr(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "hpk_spoke_start_with_options failed with code {rc}");

    // Inject an IPv4 packet into the TUN so the Quinn dataplane initiates a QUIC ClientConnection
    // (`quinn-proto` calls `rustls::quic::ClientConnection::new().unwrap()`) and emits an Initial
    // datagram to `peer_udp`.
    let mut pkt = [0_u8; 28];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&28_u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&[100, 80, 7, 20]);
    pkt[16..20].copy_from_slice(&[100, 80, 7, 1]);
    tun_peer.send(&pkt).expect("send synthetic IPv4 packet into TUN");

    let mut wire = [0_u8; 2048];
    let (n, _src) = peer_udp
        .recv_from(&mut wire)
        .expect("Quinn spoke engine should emit an Initial UDP datagram without panicking");
    assert!(n > 0, "expected non-empty QUIC Initial datagram");

    let status_ptr = hpk_spoke_status();
    assert!(!status_ptr.is_null());
    // SAFETY: `status_ptr` was allocated by `hpk_spoke_status`.
    let status_text = unsafe { CStr::from_ptr(status_ptr) }
        .to_str()
        .expect("status JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `status_ptr` is freed once here.
    unsafe { hpk_free(status_ptr) };
    let status: serde_json::Value = serde_json::from_str(&status_text).expect("valid status JSON");
    assert_eq!(status["state"], "running", "unexpected status: {status_text}");
    assert_eq!(status["backend"], "quinn");

    hpk_spoke_stop();
}
