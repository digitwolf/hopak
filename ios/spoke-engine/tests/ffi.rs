//! The C ABI end to end: a spoke started through `hpk_spoke_start` (plain framing on Linux) against a hub
//! engine started through the Rust API, both on loopback. Checks the status JSON, `set_endpoint`,
//! `net_changed`, sleep and wake, that `stop` returns within 2 s and ends the log callback, that a second
//! start is refused, that overlapping stops and a start that overlaps a stop keep the log callback right,
//! and that no log line holds a key; and the summary of an exit profile. Keys are generated at run time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test assertions"
)]
#![expect(unsafe_code, reason = "calls the C ABI")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hpk_spoke::config;
use hpk_spoke::ffi::{
    hpk_free, hpk_spoke_net_changed, hpk_spoke_set_endpoint, hpk_spoke_sleep, hpk_spoke_start,
    hpk_spoke_start_with_options, hpk_spoke_status, hpk_spoke_stop, hpk_spoke_summary, hpk_spoke_wake,
};
use hpk_spoke::{Engine, Framing, summary};
use serde_json::Value;
use zeroize::Zeroizing;

/// Serializes C ABI integration tests sharing the process-wide `ENGINE` slot.
static ABI_LOCK: Mutex<()> = Mutex::new(());

static LINES: Mutex<Vec<(i32, String)>> = Mutex::new(Vec::new());
static AFTER_STOP: Mutex<bool> = Mutex::new(false);
/// Set when `log` ran after a `hpk_spoke_stop` had returned; checked at the end (a panic in the callback
/// would abort the test process).
static LATE: AtomicBool = AtomicBool::new(false);
/// Makes each call into `log` take 100 ms, so that a stop is still delivering lines when another call
/// comes in.
static SLOW: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn log(ctx: *mut c_void, level: i32, line: *const c_char) {
    assert_eq!(ctx as usize, 0x5EED, "the context comes back unchanged");
    if *AFTER_STOP.lock().unwrap() {
        LATE.store(true, Ordering::SeqCst);
    }
    // SAFETY: the library passes a NUL-terminated line valid for this call.
    let line = unsafe { CStr::from_ptr(line) }.to_str().unwrap().to_owned();
    LINES.lock().unwrap().push((level, line));
    if SLOW.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Starts a WireGuard fallback spoke through the C ABI on a fresh descriptor pair; returns the test's end.
fn start_spoke(config: &[u8], endpoint: &CString) -> UnixDatagram {
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let wg_opts = CString::new(r#"{"backend": "wireguard"}"#).unwrap();
    // SAFETY: NUL-terminated strings and an open descriptor, valid for the call; `log` with its context
    // stays callable for the whole test.
    let rc = unsafe {
        hpk_spoke_start_with_options(
            config.as_ptr().cast(),
            endpoint.as_ptr(),
            spoke_end.as_raw_fd(),
            wg_opts.as_ptr(),
            Some(log),
            0x5EED as *mut c_void,
        )
    };
    assert_eq!(rc, 0);
    spoke_tun
}

fn random_key() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(bytes.as_mut_slice())
        .unwrap();
    Zeroizing::new(STANDARD.encode(bytes.as_slice()))
}

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null());
    // SAFETY: a string this library returned, freed right after.
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
    // SAFETY: as above.
    unsafe { hpk_free(ptr) };
    serde_json::from_str(&text).unwrap()
}

fn status() -> Value {
    take_json(hpk_spoke_status())
}

fn wait_for(what: &str, done: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let value = status();
        if done(&value) {
            return value;
        }
        assert!(Instant::now() < deadline, "{what}: {value}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read top to bottom"
)]
fn the_c_abi_runs_a_spoke() {
    let _serial = ABI_LOCK.lock().unwrap();
    let spoke_key = random_key();
    let hub_key = random_key();
    let psk = random_key();
    let public = |key: &str| {
        let text = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.1/32\n[Peer]\n\
             PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n"
        );
        summary::public_key_of(&config::parse(&text).unwrap())
            .unwrap()
            .to_string()
    };
    let hub_text = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.1/32\n[Peer]\nPublicKey = {}\n\
         PresharedKey = {}\nAllowedIPs = 100.80.7.20/32\n",
        hub_key.as_str(),
        public(&spoke_key),
        psk.as_str()
    ));
    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let wg_opts = hpk_spoke::TunnelOptions {
        backend: hpk_spoke::SpokeBackend::WireGuard,
        ..hpk_spoke::TunnelOptions::default()
    };
    let hub = Engine::start_with_options(
        &config::parse(&hub_text).unwrap(),
        None,
        OwnedFd::from(hub_end),
        Framing::Plain,
        hpk_spoke::NetChange::SwapSocket,
        wg_opts,
    )
    .unwrap();
    let hub_port = hub.status().local_port.unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, hub_port));

    let spoke_text = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\nMTU = 1280\n\n[Peer]\nPublicKey = {}\n\
         PresharedKey = {}\nEndpoint = {endpoint}\nAllowedIPs = 100.80.7.0/24\nPersistentKeepalive = 25\n",
        spoke_key.as_str(),
        public(&hub_key),
        psk.as_str()
    ));
    let c_config = Zeroizing::new(CString::new(spoke_text.as_str()).unwrap().into_bytes_with_nul());
    let c_endpoint = CString::new(endpoint.to_string()).unwrap();
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    // The summary Swift reads before it applies the network settings.
    // SAFETY: a NUL-terminated string valid for the call.
    let summary = take_json(unsafe { hpk_spoke_summary(c_config.as_ptr().cast()) });
    assert_eq!(summary["endpoint"]["port"], hub_port);
    assert_eq!(summary["public_key"], public(&spoke_key));

    let ctx = 0x5EED as *mut c_void;
    let c_wg_opts = CString::new(r#"{"backend": "wireguard"}"#).unwrap();
    // SAFETY: NUL-terminated strings and an open descriptor, valid for the call; `log` with `ctx` stays
    // callable until `hpk_spoke_stop` returns.
    let rc = unsafe {
        hpk_spoke_start_with_options(
            c_config.as_ptr().cast(),
            c_endpoint.as_ptr(),
            spoke_end.as_raw_fd(),
            c_wg_opts.as_ptr(),
            Some(log),
            ctx,
        )
    };
    assert_eq!(rc, 0);
    // The engine works on a duplicate: the caller's descriptor is still its own.
    drop(spoke_end);
    // SAFETY: as above.
    let again = unsafe {
        hpk_spoke_start(
            c_config.as_ptr().cast(),
            c_endpoint.as_ptr(),
            spoke_tun.as_raw_fd(),
            Some(log),
            ctx,
        )
    };
    assert_eq!(again, -5, "one engine per process");

    let running = wait_for("handshake", |s| s["handshake_age_s"].is_u64());
    assert_eq!(running["state"], "running");
    assert_eq!(running["endpoint"], endpoint.to_string());
    assert!(running["last_error"].is_null());

    // Data through the C-started engine (plain framing on Linux).
    let packet = {
        let mut p = vec![0_u8; 28];
        p[0] = 0x45;
        p[3] = 28;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[100, 80, 7, 20]);
        p[16..20].copy_from_slice(&[100, 80, 7, 1]);
        p
    };
    spoke_tun.send(&packet).unwrap();
    let mut buf = [0_u8; 2048];
    let n = hub_tun.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], packet.as_slice());

    let v6 = CString::new(format!("[::1]:{hub_port}")).unwrap();
    // SAFETY: a NUL-terminated string valid for the call.
    assert_eq!(unsafe { hpk_spoke_set_endpoint(v6.as_ptr()) }, 0);
    wait_for("IPv6 endpoint", |s| s["endpoint"] == format!("[::1]:{hub_port}"));
    hpk_spoke_net_changed();
    hpk_spoke_sleep();
    assert_eq!(status()["state"], "suspended");
    hpk_spoke_wake();
    wait_for("awake", |s| {
        s["state"] == "running" && s["handshake_age_s"].is_u64()
    });

    let start = Instant::now();
    hpk_spoke_stop();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "stop took {:?}",
        start.elapsed()
    );
    *AFTER_STOP.lock().unwrap() = true;
    assert_eq!(status()["state"], "stopped");
    // The engine's duplicate of the descriptor is closed: the test end of the pair has no peer any more.
    let err = spoke_tun.send(b"after stop").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ECONNREFUSED), "{err}");
    hpk_spoke_stop();

    // The extension starts again in the same process after a stop (on-demand, a re-import).
    *AFTER_STOP.lock().unwrap() = false;
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    // SAFETY: as for the first start.
    let rc = unsafe {
        hpk_spoke_start_with_options(
            c_config.as_ptr().cast(),
            c_endpoint.as_ptr(),
            spoke_end.as_raw_fd(),
            c_wg_opts.as_ptr(),
            Some(log),
            ctx,
        )
    };
    assert_eq!(rc, 0);
    drop(spoke_end);
    wait_for("handshake after a restart", |s| {
        s["state"] == "running" && s["handshake_age_s"].is_u64()
    });
    spoke_tun.send(&packet).unwrap();
    let n = hub_tun.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], packet.as_slice());

    // Regression (review): a second stop saw no engine and returned while the first was still stopping,
    // so `log` could run after a stop had returned. Two stops at once, with a slow callback.
    SLOW.store(true, Ordering::SeqCst);
    let stops: Vec<_> = (0..2)
        .map(|_| {
            std::thread::spawn(|| {
                hpk_spoke_stop();
                *AFTER_STOP.lock().unwrap() = true;
            })
        })
        .collect();
    for stop in stops {
        stop.join().unwrap();
    }
    SLOW.store(false, Ordering::SeqCst);
    assert!(
        !LATE.load(Ordering::SeqCst),
        "log called after a hpk_spoke_stop returned"
    );

    // Regression (review): a start that overlapped a stop installed its callback, and the stop then
    // removed it, so the new engine's lines (its fatal event among them) went nowhere.
    *AFTER_STOP.lock().unwrap() = false;
    let _first = start_spoke(&c_config, &c_endpoint);
    wait_for("handshake before the overlap", |s| s["handshake_age_s"].is_u64());
    SLOW.store(true, Ordering::SeqCst);
    let stopper = std::thread::spawn(|| hpk_spoke_stop());
    // The stop has taken the engine and is delivering its last lines, 100 ms each.
    wait_for("stop in progress", |s| s["state"] == "stopped");
    let _second = start_spoke(&c_config, &c_endpoint);
    stopper.join().unwrap();
    SLOW.store(false, Ordering::SeqCst);
    let mark = LINES.lock().unwrap().len();
    hpk_spoke_sleep();
    hpk_spoke_stop();
    *AFTER_STOP.lock().unwrap() = true;
    assert!(
        LINES.lock().unwrap()[mark..]
            .iter()
            .any(|(level, line)| *level == 3 && line == "engine suspended"),
        "the second engine's lines reach its callback: {:?}",
        &LINES.lock().unwrap()[mark..]
    );
    hub.stop();

    let lines = LINES.lock().unwrap();
    assert!(
        lines
            .iter()
            .any(|(level, line)| *level == 3 && line.starts_with("engine started")),
        "{lines:?}"
    );
    for (_, line) in lines.iter() {
        for secret in [&spoke_key, &hub_key, &psk] {
            assert!(!line.contains(secret.as_str()), "a key in a log line");
            assert!(!line.contains(&secret[..12]), "part of a key in a log line");
        }
    }
}

/// The summary of an exit profile through the C ABI: the resolvers and the full tunnel reach Swift, and a
/// full tunnel without `DNS` is refused with a message that names a line, not a value.
#[test]
fn the_summary_of_an_exit_profile_through_the_c_abi() {
    let key = random_key();
    let exit = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32, fdf8:261a:56bb::14/128\n\
         DNS = 198.51.100.53\nMTU = 1280\n\n[Peer]\n\
         PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nEndpoint = home.example.net:51820\n\
         AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
        key.as_str()
    ));
    let c_exit = Zeroizing::new(CString::new(exit.as_str()).unwrap().into_bytes_with_nul());
    // SAFETY: a NUL-terminated string valid for the call.
    let summary = take_json(unsafe { hpk_spoke_summary(c_exit.as_ptr().cast()) });
    assert_eq!(summary["full_tunnel"], true, "{summary}");
    assert_eq!(summary["dns"], serde_json::json!(["198.51.100.53"]), "{summary}");
    assert_eq!(summary["allowed_ips"][2]["address"], "0.0.0.0", "{summary}");
    assert_eq!(summary["allowed_ips"][3]["prefix"], 0, "{summary}");
    assert!(
        !summary.to_string().contains(key.as_str()),
        "the private key in the summary"
    );

    let no_dns = Zeroizing::new(exit.replace("DNS = 198.51.100.53\n", ""));
    let c_no_dns = Zeroizing::new(CString::new(no_dns.as_str()).unwrap().into_bytes_with_nul());
    // SAFETY: a NUL-terminated string valid for the call.
    let refused = take_json(unsafe { hpk_spoke_summary(c_no_dns.as_ptr().cast()) });
    assert_eq!(refused["code"], -3, "{refused}");
    assert_eq!(
        refused["error"],
        "line 9: AllowedIPs 0.0.0.0/0 and ::/0 need a DNS line in [Interface]"
    );
}

#[test]
fn start_with_options_checks_compiled_backends_and_json() {
    let _serial = ABI_LOCK.lock().unwrap();
    let key = random_key();
    let cfg = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\n[Peer]\n\
         PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n",
        key.as_str()
    ));
    let c_cfg = Zeroizing::new(CString::new(cfg.as_str()).unwrap().into_bytes_with_nul());
    let (fd_end, _fd_peer) = UnixDatagram::pair().unwrap();

    let bad_opts = CString::new(r#"{"backend": "nope"}"#).unwrap();
    // SAFETY: NUL-terminated strings and an open descriptor valid for the call.
    let bad_rc = unsafe {
        hpk_spoke_start_with_options(
            c_cfg.as_ptr().cast(),
            std::ptr::null(),
            fd_end.as_raw_fd(),
            bad_opts.as_ptr(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(bad_rc, -13, "invalid options return HPK_ERR_INVALID_OPTIONS");

    #[cfg(not(feature = "backend-quinn"))]
    {
        let quinn_opts = CString::new(r#"{"backend": "quinn"}"#).unwrap();
        // SAFETY: NUL-terminated strings and an open descriptor valid for the call.
        let rc = unsafe {
            hpk_spoke_start_with_options(
                c_cfg.as_ptr().cast(),
                std::ptr::null(),
                fd_end.as_raw_fd(),
                quinn_opts.as_ptr(),
                None,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            rc, -14,
            "missing backend-quinn returns HPK_ERR_BACKEND_UNAVAILABLE"
        );
    }

    #[cfg(not(feature = "backend-gotatun"))]
    {
        let wg_opts = CString::new(r#"{"backend": "wireguard"}"#).unwrap();
        // SAFETY: NUL-terminated strings and an open descriptor valid for the call.
        let rc = unsafe {
            hpk_spoke_start_with_options(
                c_cfg.as_ptr().cast(),
                std::ptr::null(),
                fd_end.as_raw_fd(),
                wg_opts.as_ptr(),
                None,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            rc, -14,
            "missing backend-gotatun returns HPK_ERR_BACKEND_UNAVAILABLE"
        );
    }
}

#[cfg(feature = "backend-quinn")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end OwnerCa C ABI scenario, read top to bottom"
)]
fn the_c_abi_runs_a_quinn_pqc_spoke_with_options() {
    use hopak_proto::WgPublicKey;
    use hopak_quinn::{CaSecretSeed, OwnerCaSigner};
    use hopak_trust::WgSecretKey;
    use hpk_spoke::options::{CertMode, PqKem, PqSig};
    use hpk_spoke::{NetChange, SpokeBackend, TunnelOptions};

    let _serial = ABI_LOCK.lock().unwrap();
    let spoke_key = random_key();
    let hub_key = random_key();
    let public = |key: &str| {
        let text = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.1/32\n[Peer]\n\
             PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n"
        );
        summary::public_key_of(&config::parse(&text).unwrap())
            .unwrap()
            .to_string()
    };
    let hub_text = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.1/32\n[Peer]\nPublicKey = {}\n\
         AllowedIPs = 100.80.7.20/32\n",
        hub_key.as_str(),
        public(&spoke_key),
    ));
    let hub_cfg = config::parse(&hub_text).unwrap();

    // Invalid options JSON returns HPK_ERR_INVALID_OPTIONS (-13).
    let (bad_end, _bad_tun) = UnixDatagram::pair().unwrap();
    let c_bad_cfg = Zeroizing::new(CString::new(hub_text.as_str()).unwrap().into_bytes_with_nul());
    let bad_opts = CString::new(r#"{"backend": "nope"}"#).unwrap();
    // SAFETY: NUL-terminated strings and an open descriptor valid for the call.
    let bad_rc = unsafe {
        hpk_spoke_start_with_options(
            c_bad_cfg.as_ptr().cast(),
            std::ptr::null(),
            bad_end.as_raw_fd(),
            bad_opts.as_ptr(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(bad_rc, -13);

    // OwnerCa CNSA 2.0 end-to-end through `hpk_spoke_start_with_options`.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60);
    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x77; 32]), PqSig::MlDsa87);
    let ca_cert = ca.root_ca_cert_der().unwrap();
    let spoke_cfg_tmp = config::parse(&format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\n[Peer]\n\
         PublicKey = {}\nAllowedIPs = 100.80.7.0/24\n",
        spoke_key.as_str(),
        public(&hub_key)
    ))
    .unwrap();
    let hub_sk = WgSecretKey::from_bytes(hub_cfg.private_key().unwrap().expose());
    let spoke_sk = WgSecretKey::from_bytes(spoke_cfg_tmp.private_key().unwrap().expose());
    let hub_seed = Zeroizing::new([0x71_u8; 32]);
    let spoke_seed = Zeroizing::new([0x72_u8; 32]);
    let hub_spki = hopak_quinn::derive_participant_spki_from_seed(
        &hopak_quinn::QuicIdentitySeed::from_bytes(&hub_seed),
        WgPublicKey::from_bytes(*hub_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let spoke_spki = hopak_quinn::derive_participant_spki_from_seed(
        &hopak_quinn::QuicIdentitySeed::from_bytes(&spoke_seed),
        WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let hub_leaf = ca
        .issue_participant_cert_at(
            WgPublicKey::from_bytes(*hub_sk.public_key().as_bytes()),
            &hub_spki,
            now_secs,
            hopak_quinn::CERT_ROTATION_SECS,
        )
        .unwrap();
    let spoke_leaf = ca
        .issue_participant_cert_at(
            WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
            &spoke_spki,
            now_secs,
            hopak_quinn::CERT_ROTATION_SECS,
        )
        .unwrap();

    let hub_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(ca_cert.as_ref().to_vec()),
        participant_cert_der: Some(hub_leaf.as_ref().to_vec()),
        quic_identity_seed: Some(hub_seed),
        ..TunnelOptions::default()
    };
    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hub = Engine::start_with_options(
        &hub_cfg,
        None,
        OwnedFd::from(hub_end),
        Framing::Plain,
        NetChange::SwapSocket,
        hub_opts,
    )
    .unwrap();
    let hub_port = hub.status().local_port.unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, hub_port));

    let spoke_text = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 100.80.7.20/32\nMTU = 1280\n\n[Peer]\nPublicKey = {}\n\
         Endpoint = {endpoint}\nAllowedIPs = 100.80.7.0/24\nPersistentKeepalive = 25\n",
        spoke_key.as_str(),
        public(&hub_key),
    ));
    let c_config = Zeroizing::new(CString::new(spoke_text.as_str()).unwrap().into_bytes_with_nul());
    let c_endpoint = CString::new(endpoint.to_string()).unwrap();
    let options_json = Zeroizing::new(
        serde_json::json!({
            "backend": "quinn",
            "cert_mode": "owner-ca",
            "pq_kem": "mlkem1024",
            "pq_sig": "mldsa87",
            "owner_ca_cert_base64": STANDARD.encode(ca_cert.as_ref()),
            "participant_cert_base64": STANDARD.encode(spoke_leaf.as_ref()),
            "quic_identity_seed_base64": STANDARD.encode(spoke_seed.as_slice()),
        })
        .to_string(),
    );
    let c_options = Zeroizing::new(CString::new(options_json.as_str()).unwrap().into_bytes_with_nul());
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    // SAFETY: NUL-terminated strings and an open descriptor valid for the call.
    let rc = unsafe {
        hpk_spoke_start_with_options(
            c_config.as_ptr().cast(),
            c_endpoint.as_ptr(),
            spoke_end.as_raw_fd(),
            c_options.as_ptr().cast(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);
    drop(spoke_end);

    let running = wait_for("QUIC C ABI handshake", |s| s["handshake_age_s"].is_u64());
    assert_eq!(running["backend"], "quinn");
    assert_eq!(running["cert_mode"], "owner-ca");
    assert_eq!(running["pq_kem"], "mlkem1024");
    assert_eq!(running["pq_sig"], "mldsa87");

    let mut packet = vec![0_u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[100, 80, 7, 20]);
    packet[16..20].copy_from_slice(&[100, 80, 7, 1]);
    spoke_tun.send(&packet).unwrap();
    let mut buf = [0_u8; 2048];
    let n = hub_tun.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], packet.as_slice());

    hpk_spoke_stop();
    hub.stop();
}
