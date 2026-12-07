//! TLS 1.3 + HTTP/1.1 WebSocket Upgrade TCP/443 fallback carrier (`designs/tcp-443-fallback.md`).
//!
//! Runs directly beneath [`super::PeerMuxSocket`] so `quinn::Endpoint` sees only stable synthetic
//! virtual peer addresses (`[fd00:4850:4b00::slot]:1`) and migrates hitlessly between UDP and
//! TCP/443 without dropping the inner CNSA 2.0 `ML-KEM-1024 + ML-DSA-87` QUIC session.
//!
//! Unauthenticated scanners, browsers, or active probers reaching the TCP/443 listener receive a
//! plain `HTTP/1.1 404 Not Found` decoy response and a clean close.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use bytes::{BufMut as _, Bytes, BytesMut};
use hopak_core::defense::RejectReason;
use hopak_proto::WgPublicKey;
use rustix::io::{FdFlags, fcntl_setfd, ioctl_fionbio};
use rustix::net::{
    AddressFamily, SocketAddrV4, SocketAddrV6 as RustixV6, SocketType, bind as rustix_bind,
    listen as rustix_listen, socket as rustix_socket, sockopt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::certs::build_tcp_cover_cert;
use crate::defense::{DefenseTelemetry, FastDropCache};
use crate::error::QuinnError;
use crate::mux::state::{PeerMuxState, TcpDialPlan, TcpSessionHandle};
use crate::mux::stealth::WIRE_HEADER_LEN;
use crate::mux::{MAX_UDP_DATAGRAM, normalize_addr};
use crate::settings::{DEFAULT_TCP_FALLBACK_SNI, TcpFallbackSettings, TcpFallbackStats};

/// Maximum concurrent unauthenticated TLS + HTTP/1.1 Upgrade handshakes in flight globally.
const MAX_CONCURRENT_TCP_HANDSHAKES: usize = 32;
/// Maximum concurrent unauthenticated TLS + HTTP/1.1 Upgrade handshakes from a single source IP
/// (`/32` IPv4 or `/64` IPv6 prefix, `CRYPTO-10`), preventing single-host slowloris starvation.
const MAX_PER_SOURCE_TCP_HANDSHAKES: usize = 2;
/// Maximum simultaneous authenticated TCP fallback peer sessions accepted on this node.
const MAX_ACTIVE_TCP_SESSIONS: usize = 128;
/// Maximum time allowed for TCP connect + TLS 1.3 handshake + HTTP/1.1 Upgrade exchange (`CRYPTO-10`).
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// Hard byte bound on the HTTP/1.1 Upgrade request or response header block.
const MAX_HTTP_UPGRADE_BYTES: usize = 4096;
/// Bounded per-peer outbound frame queue capacity (drop-tail prevents TCP-over-TCP bufferbloat).
pub(crate) const TCP_FRAME_TX_QUEUE: usize = 128;
/// Shared bounded inbound TCP frame ring buffer feeding [`super::PeerMuxSocket::poll_recv`].
const TCP_RX_QUEUE_CAP: usize = 256;
/// Interval for sending 2-byte `[0x00, 0x00]` heartbeat frames on idle TCP fallback sessions.
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Read idle timeout after which a silently blackholed TCP fallback connection is closed.
const TCP_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(45);
/// Tick period of the automatic UDP-to-TCP failover and UDP recovery supervisor task.
const TCP_SUPERVISOR_TICK: Duration = Duration::from_millis(250);
/// Listen backlog for the dual-stack TCP/443 fallback listener.
const TCP_LISTEN_BACKLOG: i32 = 128;

/// Domain-separation prefix bound with the 16-byte `Sec-WebSocket-Key` under static-DH GMAC.
pub(crate) const TCP_UPGRADE_DOMAIN: &[u8] = b"hopak/v1/tcp-upgrade";
/// Total length of the upgrade authentication payload (`20 + 16 = 36 < 48` so full-payload GMAC runs).
pub(crate) const TCP_UPGRADE_PAYLOAD_LEN: usize = TCP_UPGRADE_DOMAIN.len() + 16;
/// RFC 6455 section 1.3 WebSocket accept GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Standard HTTPS decoy response returned to unauthenticated scanners, browsers, and active probers.
pub(crate) const DECOY_404_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 404 Not Found\r\n",
    "Content-Type: text/plain; charset=utf-8\r\n",
    "Content-Length: 10\r\n",
    "Connection: close\r\n",
    "\r\n",
    "Not Found\n"
)
.as_bytes();

/// One framed datagram received over a TLS 1.3 TCP/443 fallback session, awaiting batch
/// authentication in [`super::PeerMuxSocket::poll_recv`].
#[derive(Debug, Clone)]
pub(crate) struct TcpRxFrame {
    /// Upgrade-authenticated peer identity bound to this TCP session (`CRYPTO-02`).
    pub(crate) peer_key: WgPublicKey,
    /// Physical remote TCP socket address (for telemetry attribution only; never overwrites UDP endpoint).
    pub(crate) src_addr: SocketAddr,
    /// Outer 24-byte static-DH `HMAC-SHA256-128` stealth header.
    pub(crate) header: [u8; WIRE_HEADER_LEN],
    /// Inner QUIC datagram payload bytes.
    pub(crate) payload: Bytes,
}

#[derive(Debug, Default)]
struct TcpRxInner {
    frames: VecDeque<TcpRxFrame>,
    waker: Option<Waker>,
}

/// Lock-free-checked bounded queue transferring inbound TCP/443 frames into `PeerMuxSocket::poll_recv`.
#[derive(Debug, Default)]
pub(crate) struct TcpRxQueue {
    has_data: AtomicBool,
    active_sessions: AtomicUsize,
    inner: Mutex<TcpRxInner>,
}

impl TcpRxQueue {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Single-instruction fast check used on the UDP hot path (`false` when no TCP frames wait).
    #[inline]
    pub(crate) fn has_data(&self) -> bool {
        self.has_data.load(Ordering::Acquire)
    }

    /// Returns `true` when at least one TCP fallback session or listener is live and may push frames.
    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.active_sessions.load(Ordering::Acquire) > 0
    }

    /// Marks the TCP carrier as active/inactive (for example while a listener or session runs).
    pub(crate) fn increment_active(&self) {
        self.active_sessions.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn decrement_active(&self) {
        let _best_effort = self
            .active_sessions
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
    }

    /// Pushes one framed datagram (drop-tail if full) and wakes `PeerMuxSocket::poll_recv`.
    pub(crate) fn push(&self, frame: TcpRxFrame) {
        let waker = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.frames.len() >= TCP_RX_QUEUE_CAP {
                return;
            }
            guard.frames.push_back(frame);
            self.has_data.store(true, Ordering::Release);
            guard.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Drains up to `max` frames into `out`.
    pub(crate) fn drain_into(&self, max: usize, out: &mut Vec<TcpRxFrame>) {
        if !self.has_data.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let take = guard.frames.len().min(max);
        for _ in 0..take {
            if let Some(frame) = guard.frames.pop_front() {
                out.push(frame);
            }
        }
        if guard.frames.is_empty() {
            self.has_data.store(false, Ordering::Release);
        }
    }

    /// Registers `cx.waker()` if the queue is still empty; returns `true` if data arrived in the race
    /// window so the caller should drain immediately instead of returning `Poll::Pending`.
    pub(crate) fn register_waker_if_empty(&self, cx: &Context<'_>) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.frames.is_empty() {
            self.has_data.store(true, Ordering::Release);
            return true;
        }
        let needs_update = guard
            .waker
            .as_ref()
            .is_none_or(|existing| !existing.will_wake(cx.waker()));
        if needs_update {
            guard.waker = Some(cx.waker().clone());
        }
        false
    }
}

/// Atomic telemetry counters shared across TCP listener, dialer, and `PeerMuxState`.
#[derive(Debug, Default)]
pub(crate) struct TcpFallbackCounters {
    pub(crate) failover_switches: AtomicU64,
    pub(crate) udp_recoveries: AtomicU64,
    pub(crate) decoy_responses: AtomicU64,
    pub(crate) rejected_upgrades: AtomicU64,
}

impl TcpFallbackCounters {
    pub(crate) fn snapshot(&self, listen_addr: Option<SocketAddr>, active_peers: usize) -> TcpFallbackStats {
        TcpFallbackStats {
            listen_addr,
            active_peers,
            failover_switches: self.failover_switches.load(Ordering::Relaxed),
            udp_recoveries: self.udp_recoveries.load(Ordering::Relaxed),
            decoy_responses: self.decoy_responses.load(Ordering::Relaxed),
            rejected_upgrades: self.rejected_upgrades.load(Ordering::Relaxed),
        }
    }
}

/// Encodes one sealed stealth datagram into a length-prefixed TCP fallback frame
/// (`[u16_be len][24B header][payload]`).
pub(crate) fn encode_tcp_frame(header: &[u8; WIRE_HEADER_LEN], payload: &[u8]) -> Option<Bytes> {
    let total = WIRE_HEADER_LEN.checked_add(payload.len())?;
    if total > MAX_UDP_DATAGRAM {
        return None;
    }
    let len_u16 = u16::try_from(total).ok()?;
    let mut buf = BytesMut::with_capacity(2 + total);
    buf.put_u16(len_u16);
    buf.put_slice(header);
    buf.put_slice(payload);
    Some(buf.freeze())
}

/// Builds the 36-byte upgrade authentication payload (`TCP_UPGRADE_DOMAIN || ws_key_raw`).
pub(crate) fn upgrade_auth_payload(ws_key_raw: &[u8; 16]) -> [u8; TCP_UPGRADE_PAYLOAD_LEN] {
    let mut out = [0_u8; TCP_UPGRADE_PAYLOAD_LEN];
    if let Some((prefix, tail)) = out.split_at_mut_checked(TCP_UPGRADE_DOMAIN.len()) {
        prefix.copy_from_slice(TCP_UPGRADE_DOMAIN);
        tail.copy_from_slice(ws_key_raw);
    }
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for `ws_key_b64`.
pub(crate) fn ws_accept_value(ws_key_b64: &str) -> String {
    let mut input = Vec::with_capacity(ws_key_b64.len() + WS_GUID.len());
    input.extend_from_slice(ws_key_b64.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64_STD.encode(sha1.as_ref())
}

/// Formats the client's HTTP/1.1 WebSocket Upgrade request carrying the static-DH stealth header.
pub(crate) fn format_upgrade_request(
    sni: &str,
    ws_key_raw: &[u8; 16],
    stealth_hdr: &[u8; WIRE_HEADER_LEN],
) -> (Vec<u8>, String) {
    let host = if sni.is_empty() {
        DEFAULT_TCP_FALLBACK_SNI
    } else {
        sni
    };
    let ws_key_b64 = BASE64_STD.encode(ws_key_raw);
    let auth_b64 = BASE64_URL.encode(stealth_hdr);
    let req = format!(
        "GET /ws HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {ws_key_b64}\r\n\
         Authorization: Bearer {auth_b64}\r\n\
         \r\n"
    );
    (req.into_bytes(), ws_key_b64)
}

/// Parsed fields of a valid client HTTP/1.1 Upgrade request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ParsedUpgradeRequest {
    pub(crate) ws_key_raw: [u8; 16],
    pub(crate) ws_key_b64: String,
    pub(crate) stealth_hdr: [u8; WIRE_HEADER_LEN],
}

/// Parses and validates an HTTP/1.1 Upgrade header block (excluding the trailing `\r\n\r\n`).
pub(crate) fn parse_upgrade_request(header_block: &[u8]) -> Option<ParsedUpgradeRequest> {
    let text = std::str::from_utf8(header_block).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next()?;
    let _path = parts.next()?;
    let version = parts.next()?;
    if method != "GET" || version != "HTTP/1.1" || parts.next().is_some() {
        return None;
    }

    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut has_version_13 = false;
    let mut ws_key: Option<([u8; 16], String)> = None;
    let mut stealth_hdr: Option<[u8; WIRE_HEADER_LEN]> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            if value.eq_ignore_ascii_case("websocket") {
                has_upgrade_ws = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_conn_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            if value == "13" {
                has_version_13 = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            let decoded = BASE64_STD.decode(value).ok()?;
            let arr: [u8; 16] = decoded.try_into().ok()?;
            ws_key = Some((arr, value.to_owned()));
        } else if name.eq_ignore_ascii_case("authorization")
            && let Some(token) = value.strip_prefix("Bearer ")
        {
            let decoded = BASE64_URL.decode(token.trim()).ok()?;
            let arr: [u8; WIRE_HEADER_LEN] = decoded.try_into().ok()?;
            stealth_hdr = Some(arr);
        }
    }

    if !(has_upgrade_ws && has_conn_upgrade && has_version_13) {
        return None;
    }
    let (ws_key_raw, ws_key_b64) = ws_key?;
    let stealth_hdr = stealth_hdr?;
    Some(ParsedUpgradeRequest {
        ws_key_raw,
        ws_key_b64,
        stealth_hdr,
    })
}

/// Formats the server's `HTTP/1.1 101 Switching Protocols` reply for an authenticated peer.
pub(crate) fn format_upgrade_response(ws_key_b64: &str) -> Vec<u8> {
    let accept = ws_accept_value(ws_key_b64);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         \r\n"
    )
    .into_bytes()
}

/// Verifies the server's `HTTP/1.1 101 Switching Protocols` response header block.
pub(crate) fn verify_upgrade_response(header_block: &[u8], expected_accept: &str) -> bool {
    let Ok(text) = std::str::from_utf8(header_block) else {
        return false;
    };
    let mut lines = text.split("\r\n");
    let Some(status_line) = lines.next() else {
        return false;
    };
    if !status_line.starts_with("HTTP/1.1 101 ") && status_line != "HTTP/1.1 101" {
        return false;
    }
    let mut accept_ok = false;
    let mut upgrade_ok = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("sec-websocket-accept") && value == expected_accept {
            accept_ok = true;
        } else if name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
            upgrade_ok = true;
        }
    }
    accept_ok && upgrade_ok
}

/// Camouflage-only outer TLS 1.3 certificate verifier for the TCP/443 carrier.
///
/// Security boundary (`designs/tcp-443-fallback.md` §2.1): the outer TLS 1.3 connection provides
/// HTTPS framing and DPI traversal only. Every peer is authenticated cryptographically by
/// `PeerStealthKeys` static-DH AES-256-GMAC (on both the HTTP Upgrade token and every frame) AND by
/// the inner `quinn` CNSA 2.0 `ML-KEM-1024 + ML-DSA-87` mutual TLS session anchored to the `Roster`
/// or `OwnerCa`.
#[derive(Debug)]
struct CoverTlsVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CoverTlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds the browser-like outer TLS 1.3 `ServerConfig` (`X25519MLKEM768` + `X25519`, `ALPN: http/1.1`,
/// ECDSA P-256 cover cert).
pub(crate) fn build_tcp_server_config(sni: &str) -> Result<Arc<rustls::ServerConfig>, QuinnError> {
    let (cert_der, pkcs8_der) = build_tcp_cover_cert(sni)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], PrivateKeyDer::Pkcs8(pkcs8_der))
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

/// Builds the browser-like outer TLS 1.3 `ClientConfig` (`X25519MLKEM768` + `X25519`, `ALPN: http/1.1`).
pub(crate) fn build_tcp_client_config() -> Result<Arc<rustls::ClientConfig>, QuinnError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    let provider = Arc::new(provider);
    let verifier = Arc::new(CoverTlsVerifier {
        provider: Arc::clone(&provider),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// Binds a non-blocking, close-on-exec dual-stack TCP listener (matching [`super::bind_udp_socket`]).
pub(crate) fn bind_tcp_listener(bind_addr: SocketAddr) -> io::Result<TcpListener> {
    let family = match bind_addr {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = rustix_socket(family, SocketType::STREAM, None).map_err(io::Error::from)?;
    fcntl_setfd(&fd, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    ioctl_fionbio(&fd, true).map_err(io::Error::from)?;
    let _best_effort = sockopt::set_socket_reuseaddr(&fd, true);
    if let SocketAddr::V6(v6) = bind_addr
        && v6.ip().is_unspecified()
        && let Err(err) = sockopt::set_ipv6_v6only(&fd, false)
    {
        tracing::warn!(
            %bind_addr,
            error = %err,
            "failed to disable IPV6_V6ONLY on dual-stack TCP fallback socket"
        );
    }
    match bind_addr {
        SocketAddr::V4(v4) => {
            let addr = SocketAddrV4::new(*v4.ip(), v4.port());
            rustix_bind(&fd, &addr).map_err(io::Error::from)?;
        }
        SocketAddr::V6(v6) => {
            let addr = RustixV6::new(*v6.ip(), v6.port(), v6.flowinfo(), v6.scope_id());
            rustix_bind(&fd, &addr).map_err(io::Error::from)?;
        }
    }
    rustix_listen(&fd, TCP_LISTEN_BACKLOG).map_err(io::Error::from)?;
    let std_listener = std::net::TcpListener::from(fd);
    TcpListener::from_std(std_listener)
}

/// Shared runtime context for the TCP/443 listener, dialer, and failover supervisor.
#[derive(Clone)]
pub(crate) struct TcpFallbackRuntime {
    pub(crate) runtime: Handle,
    pub(crate) settings: TcpFallbackSettings,
    pub(crate) mux: Arc<Mutex<PeerMuxState>>,
    pub(crate) rx_queue: Arc<TcpRxQueue>,
    pub(crate) fast_drop: FastDropCache,
    pub(crate) telemetry: Option<DefenseTelemetry>,
    pub(crate) counters: Arc<TcpFallbackCounters>,
    pub(crate) client_tls: Arc<rustls::ClientConfig>,
    pub(crate) local_tcp_port: u16,
}

/// Canonical per-source bucket (`/32` IPv4 or `/64` IPv6 prefix) for bounding concurrent
/// unauthenticated TCP/443 handshakes (`CRYPTO-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HandshakeSourceKey {
    V4(Ipv4Addr),
    V6Net(u64),
}

impl HandshakeSourceKey {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    Self::V4(mapped)
                } else {
                    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = v6.octets();
                    Self::V6Net(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
                }
            }
        }
    }
}

/// Bounded per-source-IP concurrent TCP/443 handshake limiter (`CRYPTO-10`).
#[derive(Debug, Default)]
struct SourceHandshakeLimiter {
    counts: Mutex<BTreeMap<HandshakeSourceKey, usize>>,
}

struct SourceHandshakeGuard {
    limiter: Arc<SourceHandshakeLimiter>,
    key: HandshakeSourceKey,
}

impl Drop for SourceHandshakeGuard {
    fn drop(&mut self) {
        let mut map = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.key) {
            if *count <= 1 {
                map.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

impl SourceHandshakeLimiter {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, max_per_source: usize) -> Option<SourceHandshakeGuard> {
        let key = HandshakeSourceKey::from_ip(ip);
        let mut map = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(key).or_insert(0);
        if *entry >= max_per_source {
            return None;
        }
        *entry += 1;
        Some(SourceHandshakeGuard {
            limiter: Arc::clone(self),
            key,
        })
    }
}

/// Spawns the inbound TLS 1.3 + HTTP/1.1 Upgrade TCP/443 listener task.
pub(crate) fn spawn_tcp_listener(
    ctx: TcpFallbackRuntime,
    listener: TcpListener,
    server_tls: Arc<rustls::ServerConfig>,
) -> JoinHandle<()> {
    let acceptor = TlsAcceptor::from(server_tls);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_HANDSHAKES));
    let source_limiter = Arc::new(SourceHandshakeLimiter::default());
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let handle = ctx.runtime.clone();
    ctx.rx_queue.increment_active();

    handle.spawn(async move {
        let mut sessions = JoinSet::new();
        loop {
            // CANCELLATION SAFETY: `listener.accept()` and `sessions.join_next()` are cancel-safe;
            // neither loses an accepted stream or completed task result when the other branch wins.
            tokio::select! {
                accept_res = listener.accept() => {
                    let Ok((stream, raw_peer)) = accept_res else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let peer_addr = normalize_addr(raw_peer);
                    if ctx.fast_drop.contains(peer_addr.ip()) {
                        ctx.fast_drop.record_drops(1);
                        drop(stream);
                        continue;
                    }
                    if active_sessions.load(Ordering::Acquire) >= MAX_ACTIVE_TCP_SESSIONS {
                        ctx.counters.rejected_upgrades.fetch_add(1, Ordering::Relaxed);
                        drop(stream);
                        continue;
                    }
                    let Some(source_guard) =
                        source_limiter.try_acquire(peer_addr.ip(), MAX_PER_SOURCE_TCP_HANDSHAKES)
                    else {
                        ctx.counters.rejected_upgrades.fetch_add(1, Ordering::Relaxed);
                        if let Some(telemetry) = &ctx.telemetry {
                            telemetry.emit_reject(
                                peer_addr.ip(),
                                peer_addr.port(),
                                ctx.local_tcp_port,
                                RejectReason::MalformedInitial,
                                1,
                            );
                        }
                        drop(stream);
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                        ctx.counters.rejected_upgrades.fetch_add(1, Ordering::Relaxed);
                        drop(source_guard);
                        drop(stream);
                        continue;
                    };
                    let _best_effort = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let conn_ctx = ctx.clone();
                    let active_ref = Arc::clone(&active_sessions);
                    let spawn_rt = ctx.runtime.clone();
                    sessions.spawn_on(
                        async move {
                            handle_inbound_tcp(
                                conn_ctx,
                                acceptor,
                                stream,
                                peer_addr,
                                permit,
                                source_guard,
                                active_ref,
                            )
                            .await;
                        },
                        &spawn_rt,
                    );
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
    })
}

async fn reject_with_decoy<S: AsyncWrite + Unpin>(
    ctx: &TcpFallbackRuntime,
    tls_stream: &mut S,
    peer_addr: SocketAddr,
    reason: Option<RejectReason>,
) {
    ctx.counters.rejected_upgrades.fetch_add(1, Ordering::Relaxed);
    ctx.counters.decoy_responses.fetch_add(1, Ordering::Relaxed);
    if let (Some(telemetry), Some(reason)) = (&ctx.telemetry, reason) {
        telemetry.emit_reject(peer_addr.ip(), peer_addr.port(), ctx.local_tcp_port, reason, 1);
    }
    let _best_effort = tokio::time::timeout(Duration::from_secs(1), write_decoy_404(tls_stream)).await;
}

async fn accept_and_authenticate_upgrade(
    ctx: &TcpFallbackRuntime,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
) -> Option<(tokio_rustls::server::TlsStream<TcpStream>, WgPublicKey, Vec<u8>)> {
    let Ok(Ok(mut tls_stream)) = tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
    else {
        ctx.counters.rejected_upgrades.fetch_add(1, Ordering::Relaxed);
        if let Some(telemetry) = &ctx.telemetry {
            telemetry.emit_reject(
                peer_addr.ip(),
                peer_addr.port(),
                ctx.local_tcp_port,
                RejectReason::MalformedInitial,
                1,
            );
        }
        return None;
    };

    let mut buf = Vec::with_capacity(512);
    let Ok(Ok(Some(header_end))) = tokio::time::timeout(
        TCP_HANDSHAKE_TIMEOUT,
        read_http_headers(&mut tls_stream, &mut buf),
    )
    .await
    else {
        reject_with_decoy(
            ctx,
            &mut tls_stream,
            peer_addr,
            Some(RejectReason::MalformedInitial),
        )
        .await;
        return None;
    };

    let header_bytes = buf.get(..header_end)?;
    let auth_result = parse_upgrade_request(header_bytes).map(|req| {
        let mut guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .authenticate_tcp_upgrade(&req.ws_key_raw, &req.stealth_hdr)
            .map(|peer_key| (peer_key, req.ws_key_b64))
    });

    let (peer_key, ws_key_b64) = match auth_result {
        Some(Ok(ok)) => ok,
        Some(Err(reason)) => {
            reject_with_decoy(ctx, &mut tls_stream, peer_addr, Some(reason)).await;
            return None;
        }
        None => {
            reject_with_decoy(ctx, &mut tls_stream, peer_addr, Some(RejectReason::BadStealthTag)).await;
            return None;
        }
    };

    let response = format_upgrade_response(&ws_key_b64);
    if tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, tls_stream.write_all(&response))
        .await
        .is_err()
        || tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, tls_stream.flush())
            .await
            .is_err()
    {
        return None;
    }

    let leftover = buf.get(header_end + 4..).unwrap_or(&[]).to_vec();
    Some((tls_stream, peer_key, leftover))
}

async fn handle_inbound_tcp(
    ctx: TcpFallbackRuntime,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
    permit: tokio::sync::OwnedSemaphorePermit,
    source_guard: SourceHandshakeGuard,
    active_sessions: Arc<AtomicUsize>,
) {
    let upgrade = accept_and_authenticate_upgrade(&ctx, acceptor, stream, peer_addr).await;
    // Handshake complete or rejected: release per-source and global handshake permits immediately.
    drop(source_guard);
    drop(permit);
    let Some((tls_stream, peer_key, leftover)) = upgrade else {
        return;
    };

    let (tx, rx) = mpsc::channel(TCP_FRAME_TX_QUEUE);
    let session = {
        let mut guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.install_tcp_session(peer_key, tx, false, Instant::now())
    };
    let Some(session) = session else {
        return;
    };

    active_sessions.fetch_add(1, Ordering::AcqRel);
    ctx.rx_queue.increment_active();
    ctx.counters.failover_switches.fetch_add(1, Ordering::Relaxed);
    tracing::info!(peer = %peer_key, remote = %peer_addr, "accepted TCP/443 fallback session");

    run_tcp_session(
        ctx.clone(),
        tls_stream,
        peer_addr,
        peer_key,
        session,
        rx,
        leftover,
    )
    .await;

    ctx.rx_queue.decrement_active();
    let _best_effort =
        active_sessions.try_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
}

/// Spawns the periodic automatic UDP-to-TCP failover & UDP recovery supervisor task.
pub(crate) fn spawn_tcp_supervisor(ctx: TcpFallbackRuntime) -> JoinHandle<()> {
    let handle = ctx.runtime.clone();
    handle.spawn(async move {
        let mut tick = tokio::time::interval(TCP_SUPERVISOR_TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let dial_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_HANDSHAKES));
        let mut dials = JoinSet::new();

        loop {
            // CANCELLATION SAFETY: `tick.tick()` and `dials.join_next()` are cancel-safe;
            // interval state and completed dial outcomes are preserved across `select!` iterations.
            tokio::select! {
                _ = tick.tick() => {
                    let now = Instant::now();
                    let to_sample = {
                        let guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.peers_needing_udp_confirm()
                    };
                    let rx_samples: Vec<(WgPublicKey, u64)> = to_sample
                        .into_iter()
                        .map(|(key, conn)| (key, crate::mux::authenticated_rx_frames(&conn.stats())))
                        .collect();
                    let plans = {
                        let mut guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.poll_tcp_actions(now, &ctx.settings, &rx_samples)
                    };

                    for plan in plans {
                        let Ok(permit) = Arc::clone(&dial_sem).try_acquire_owned() else {
                            let mut guard = ctx
                                .mux
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.on_tcp_dial_failed(plan.peer_key, Instant::now());
                            continue;
                        };
                        let dial_ctx = ctx.clone();
                        let spawn_rt = ctx.runtime.clone();
                        dials.spawn_on(
                            async move {
                                run_outbound_tcp_dial(dial_ctx, plan, permit).await;
                            },
                            &spawn_rt,
                        );
                    }
                }
                Some(_) = dials.join_next(), if !dials.is_empty() => {}
            }
        }
    })
}

async fn dial_and_upgrade_tls(
    ctx: &TcpFallbackRuntime,
    plan: &TcpDialPlan,
) -> Option<(tokio_rustls::client::TlsStream<TcpStream>, Vec<u8>)> {
    let stream = tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, TcpStream::connect(plan.target_addr))
        .await
        .ok()?
        .ok()?;
    let _best_effort = stream.set_nodelay(true);

    let sni_str = if ctx.settings.sni.is_empty() {
        DEFAULT_TCP_FALLBACK_SNI.to_owned()
    } else {
        ctx.settings.sni.clone()
    };
    let server_name = ServerName::try_from(sni_str.clone()).ok()?;
    let connector = TlsConnector::from(Arc::clone(&ctx.client_tls));
    let mut tls_stream = tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, connector.connect(server_name, stream))
        .await
        .ok()?
        .ok()?;

    let mut ws_key_raw = [0_u8; 16];
    SystemRandom::new().fill(&mut ws_key_raw).ok()?;
    let auth_payload = upgrade_auth_payload(&ws_key_raw);
    let stealth_hdr = plan.cipher.seal_header(plan.upgrade_seq, &auth_payload);
    let (req_bytes, ws_key_b64) = format_upgrade_request(&sni_str, &ws_key_raw, &stealth_hdr);

    tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, tls_stream.write_all(&req_bytes))
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(TCP_HANDSHAKE_TIMEOUT, tls_stream.flush())
        .await
        .ok()?
        .ok()?;

    let mut resp_buf = Vec::with_capacity(512);
    let header_end = tokio::time::timeout(
        TCP_HANDSHAKE_TIMEOUT,
        read_http_headers(&mut tls_stream, &mut resp_buf),
    )
    .await
    .ok()?
    .ok()??;
    let expected_accept = ws_accept_value(&ws_key_b64);
    let verified = resp_buf
        .get(..header_end)
        .is_some_and(|hdrs| verify_upgrade_response(hdrs, &expected_accept));
    if !verified {
        ctx.counters.rejected_upgrades.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let leftover = resp_buf.get(header_end + 4..).unwrap_or(&[]).to_vec();
    Some((tls_stream, leftover))
}

async fn run_outbound_tcp_dial(
    ctx: TcpFallbackRuntime,
    plan: TcpDialPlan,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let Some((tls_stream, leftover)) = dial_and_upgrade_tls(&ctx, &plan).await else {
        let mut guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.on_tcp_dial_failed(plan.peer_key, Instant::now());
        drop(permit);
        return;
    };

    drop(permit);
    let (tx, rx) = mpsc::channel(TCP_FRAME_TX_QUEUE);

    // Install the session and replay any cached QUIC Initial packet immediately so cold-start
    // handshakes complete in <100 ms instead of waiting for QUIC's next PTO timer.
    let (session, replay_initial) = {
        let mut guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = guard.install_tcp_session(plan.peer_key, tx.clone(), true, Instant::now());
        let replay = session
            .as_ref()
            .and_then(|_| guard.take_cached_initial_for_tcp(plan.peer_key));
        (session, replay)
    };
    let Some(session) = session else {
        return;
    };
    if let Some((cipher, seq, initial_payload)) = replay_initial {
        let hdr = cipher.seal_header(seq, &initial_payload);
        if let Some(frame) = encode_tcp_frame(&hdr, &initial_payload) {
            let _drop_tail = tx.try_send(frame);
        }
    }
    drop(tx);

    ctx.rx_queue.increment_active();
    ctx.counters.failover_switches.fetch_add(1, Ordering::Relaxed);
    tracing::info!(
        peer = %plan.peer_key,
        target = %plan.target_addr,
        mode = %ctx.settings.mode,
        "switched peer to TCP/443 fallback"
    );

    run_tcp_session(
        ctx.clone(),
        tls_stream,
        plan.target_addr,
        plan.peer_key,
        session,
        rx,
        leftover,
    )
    .await;

    ctx.rx_queue.decrement_active();
}

async fn run_tcp_session<S>(
    ctx: TcpFallbackRuntime,
    stream: S,
    remote_addr: SocketAddr,
    peer_key: WgPublicKey,
    session: TcpSessionHandle,
    mut tx_rx: mpsc::Receiver<Bytes>,
    leftover: Vec<u8>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut read_buf = leftover;
    let mut read_pos = 0_usize;
    let mut tmp = [0_u8; 4096];
    let mut keepalive = tokio::time::interval(TCP_KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut idle_deadline = next_tcp_idle_deadline();

    // Drain any complete frames already buffered right after the HTTP/1.1 headers.
    if !drain_buffered_frames(&mut read_buf, &mut read_pos, peer_key, remote_addr, &ctx.rx_queue) {
        cleanup_session(&ctx, peer_key, session.id);
        return;
    }

    loop {
        // CANCELLATION SAFETY: `tx_rx.recv()`, `reader.read(&mut tmp)`, `keepalive.tick()`, and
        // `sleep_until(idle_deadline)` are all cancel-safe; non-cancel-safe `write_all` and `flush`
        // calls execute strictly inside branch bodies after a branch wins.
        tokio::select! {
            maybe_frame = tx_rx.recv() => {
                let Some(frame) = maybe_frame else {
                    // Sender dropped (UDP recovery or peer removed): flush and close gracefully.
                    let _best_effort = writer.shutdown().await;
                    break;
                };
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
                // Drain any immediately queued frames before flushing to coalesce TCP writes.
                let mut drained = 0_usize;
                while drained < 31 {
                    match tx_rx.try_recv() {
                        Ok(more) => {
                            if writer.write_all(&more).await.is_err() {
                                cleanup_session(&ctx, peer_key, session.id);
                                return;
                            }
                            drained += 1;
                        }
                        Err(_) => break,
                    }
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
            read_res = reader.read(&mut tmp) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        idle_deadline = next_tcp_idle_deadline();
                        if let Some(slice) = tmp.get(..n) {
                            read_buf.extend_from_slice(slice);
                        }
                        if !drain_buffered_frames(
                            &mut read_buf,
                            &mut read_pos,
                            peer_key,
                            remote_addr,
                            &ctx.rx_queue,
                        ) {
                            break;
                        }
                    }
                }
            }
            _ = keepalive.tick() => {
                if writer.write_all(&[0_u8, 0_u8]).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
            () = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!(
                    peer = %peer_key,
                    remote = %remote_addr,
                    "TCP/443 fallback session idle timeout"
                );
                break;
            }
        }
    }

    cleanup_session(&ctx, peer_key, session.id);
}

fn next_tcp_idle_deadline() -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(TCP_IDLE_READ_TIMEOUT).unwrap_or(now)
}

fn cleanup_session(ctx: &TcpFallbackRuntime, peer_key: WgPublicKey, session_id: u64) {
    let mut guard = ctx.mux.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.remove_tcp_session(peer_key, session_id, Instant::now());
}

/// Parses all complete `[u16_be len][24B header][payload]` frames out of `buf[pos..]`.
/// Returns `false` if a protocol framing violation occurs (stream must close).
fn drain_buffered_frames(
    buf: &mut Vec<u8>,
    pos: &mut usize,
    peer_key: WgPublicKey,
    src_addr: SocketAddr,
    rx_queue: &TcpRxQueue,
) -> bool {
    loop {
        let Some(avail) = buf.get(*pos..) else {
            return false;
        };
        if avail.len() < 2 {
            break;
        }
        let (Some(&b0), Some(&b1)) = (avail.first(), avail.get(1)) else {
            break;
        };
        let frame_len = usize::from(u16::from_be_bytes([b0, b1]));
        if frame_len == 0 {
            // 2-byte heartbeat frame.
            *pos += 2;
            continue;
        }
        if frame_len <= WIRE_HEADER_LEN || frame_len > MAX_UDP_DATAGRAM {
            return false;
        }
        if avail.len() < 2 + frame_len {
            break;
        }
        let Some(hdr_slice) = avail.get(2..2 + WIRE_HEADER_LEN) else {
            return false;
        };
        let Ok(header) = <[u8; WIRE_HEADER_LEN]>::try_from(hdr_slice) else {
            return false;
        };
        let Some(payload_slice) = avail.get(2 + WIRE_HEADER_LEN..2 + frame_len) else {
            return false;
        };
        rx_queue.push(TcpRxFrame {
            peer_key,
            src_addr,
            header,
            payload: Bytes::copy_from_slice(payload_slice),
        });
        *pos += 2 + frame_len;
    }

    // Compact consumed prefix once empty or past 8 KiB so the buffer stays tiny and bounded.
    if *pos >= buf.len() {
        buf.clear();
        *pos = 0;
    } else if *pos >= 8192 {
        buf.drain(..*pos);
        *pos = 0;
    }
    true
}

/// Reads from `stream` until `\r\n\r\n` appears within [`MAX_HTTP_UPGRADE_BYTES`].
/// Returns the byte offset of `\r\n\r\n` (exclusive of the 4-byte terminator).
async fn read_http_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    let mut chunk = [0_u8; 512];
    loop {
        if let Some(pos) = find_header_end(buf) {
            return Ok(Some(pos));
        }
        if buf.len() >= MAX_HTTP_UPGRADE_BYTES {
            return Ok(None);
        }
        let room = MAX_HTTP_UPGRADE_BYTES.saturating_sub(buf.len()).min(chunk.len());
        let Some(dst) = chunk.get_mut(..room) else {
            return Ok(None);
        };
        let n = stream.read(dst).await?;
        if n == 0 {
            return Ok(None);
        }
        if let Some(read_bytes) = chunk.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_decoy_404<S: AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    stream.write_all(DECOY_404_RESPONSE).await?;
    stream.flush().await?;
    let _best_effort = stream.shutdown().await;
    Ok(())
}

/// Maps `dest` onto IPv4-mapped IPv6 if needed (unused helper avoided; keep address conversion pure).
pub(crate) fn fallback_target_addr(udp_endpoint: SocketAddr, tcp_port: u16) -> SocketAddr {
    match udp_endpoint {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(*v4.ip()), tcp_port),
        SocketAddr::V6(v6) => {
            if let Some(mapped) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(mapped), tcp_port)
            } else {
                SocketAddr::V6(SocketAddrV6::new(*v6.ip(), tcp_port, 0, v6.scope_id()))
            }
        }
    }
}

/// Returns `true` when `ip` is a loopback or standard physical address eligible for TCP fallback
/// (always returns `true` for IPv4; callers exclude nested relay handles via peer `allowed_ips`).
pub(crate) const fn is_unspecified_or_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Helper for tests: constructs a localhost bind address on an ephemeral port.
#[cfg(test)]
pub(crate) fn test_loopback_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use hopak_trust::WgSecretKey;

    use super::*;
    use crate::mux::stealth::PeerStealthKeys;

    #[test]
    fn http_upgrade_request_and_response_roundtrip_and_reject_tampering() {
        let sk_a = WgSecretKey::from_bytes(&[0x31; 32]);
        let sk_b = WgSecretKey::from_bytes(&[0x42; 32]);
        let keys_a = PeerStealthKeys::derive(&sk_a, sk_b.public_key()).expect("dh a");
        let keys_b = PeerStealthKeys::derive(&sk_b, sk_a.public_key()).expect("dh b");

        let ws_key = [0xAB_u8; 16];
        let payload = upgrade_auth_payload(&ws_key);
        let hdr = keys_a.tcp_tx.seal_header(77, &payload);
        let (req_bytes, ws_key_b64) = format_upgrade_request("edge.example.com", &ws_key, &hdr);

        let end = find_header_end(&req_bytes).expect("crlf crlf");
        let parsed = parse_upgrade_request(&req_bytes[..end]).expect("valid upgrade");
        assert_eq!(parsed.ws_key_raw, ws_key);
        assert_eq!(parsed.ws_key_b64, ws_key_b64);
        assert_eq!(parsed.stealth_hdr, hdr);

        let verify_payload = upgrade_auth_payload(&parsed.ws_key_raw);
        assert_eq!(
            keys_b.tcp_rx.open_header(&parsed.stealth_hdr, &verify_payload),
            Some(77)
        );

        // Tampering with Sec-WebSocket-Key invalidates the static-DH HMAC binding.
        let mut tampered_ws = parsed.ws_key_raw;
        tampered_ws[0] ^= 0x01;
        assert_eq!(
            keys_b
                .tcp_rx
                .open_header(&parsed.stealth_hdr, &upgrade_auth_payload(&tampered_ws)),
            None
        );

        // Response 101 verification.
        let resp = format_upgrade_response(&parsed.ws_key_b64);
        let resp_end = find_header_end(&resp).expect("resp crlf crlf");
        let expected_accept = ws_accept_value(&ws_key_b64);
        assert!(verify_upgrade_response(&resp[..resp_end], &expected_accept));
        assert!(!verify_upgrade_response(&resp[..resp_end], "wrong-accept"));

        // Plain browser GET / fails upgrade parse (triggers 404 decoy on server).
        assert_eq!(
            parse_upgrade_request(b"GET / HTTP/1.1\r\nHost: example.com"),
            None
        );
    }

    #[test]
    fn tcp_frame_drain_handles_partial_coalesced_heartbeats_and_oversized_rejection() {
        let queue = TcpRxQueue::new();
        let peer_key = WgPublicKey::from_bytes([0x12; 32]);
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let hdr = [0x5A_u8; WIRE_HEADER_LEN];
        let p1 = b"quic-packet-one-1234567890";
        let p2 = b"quic-packet-two-abcdefghij";
        let f1 = encode_tcp_frame(&hdr, p1).expect("f1");
        let f2 = encode_tcp_frame(&hdr, p2).expect("f2");

        let mut buf = Vec::new();
        buf.extend_from_slice(&[0, 0]); // heartbeat
        buf.extend_from_slice(&f1);
        buf.extend_from_slice(&f2[..10]); // partial f2
        let mut pos = 0;
        assert!(drain_buffered_frames(&mut buf, &mut pos, peer_key, src, &queue));
        let mut out = Vec::new();
        queue.drain_into(8, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].peer_key, peer_key);
        assert_eq!(out[0].payload.as_ref(), p1);

        // Complete f2.
        buf.extend_from_slice(&f2[10..]);
        assert!(drain_buffered_frames(&mut buf, &mut pos, peer_key, src, &queue));
        out.clear();
        queue.drain_into(8, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].peer_key, peer_key);
        assert_eq!(out[0].payload.as_ref(), p2);
        assert!(buf.is_empty(), "{buf:?}");

        // Oversized frame length (> MAX_UDP_DATAGRAM) must fail cleanly.
        let mut bad = (u16::try_from(MAX_UDP_DATAGRAM + 1).expect("u16"))
            .to_be_bytes()
            .to_vec();
        let mut bad_pos = 0;
        assert!(!drain_buffered_frames(
            &mut bad,
            &mut bad_pos,
            peer_key,
            src,
            &queue
        ));
    }

    #[test]
    fn per_source_handshake_limiter_caps_v4_and_v6_slash64_and_releases_on_drop() {
        let limiter = Arc::new(SourceHandshakeLimiter::default());
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

        let g1 = limiter.try_acquire(ip_a, MAX_PER_SOURCE_TCP_HANDSHAKES);
        let g2 = limiter.try_acquire(ip_a, MAX_PER_SOURCE_TCP_HANDSHAKES);
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert!(
            limiter.try_acquire(ip_a, MAX_PER_SOURCE_TCP_HANDSHAKES).is_none(),
            "3rd concurrent handshake from same IPv4 must be rejected"
        );
        let gb = limiter.try_acquire(ip_b, MAX_PER_SOURCE_TCP_HANDSHAKES);
        assert!(gb.is_some());
        drop(g1);
        assert!(limiter.try_acquire(ip_a, MAX_PER_SOURCE_TCP_HANDSHAKES).is_some());
        drop(g2);
        drop(gb);

        let v6_1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 1, 0, 0, 0, 1));
        let v6_2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 1, 0, 0, 0, 2));
        let v6_3 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 1, 0, 0, 0, 3));
        let gv1 = limiter.try_acquire(v6_1, MAX_PER_SOURCE_TCP_HANDSHAKES);
        let gv2 = limiter.try_acquire(v6_2, MAX_PER_SOURCE_TCP_HANDSHAKES);
        assert!(gv1.is_some());
        assert!(gv2.is_some());
        assert!(limiter.try_acquire(v6_3, MAX_PER_SOURCE_TCP_HANDSHAKES).is_none());
    }

    #[test]
    fn tls_cover_server_and_client_configs_build_cleanly() {
        let _srv = build_tcp_server_config("relay.hopak.internal").expect("server tls");
        let _cli = build_tcp_client_config().expect("client tls");
        assert_eq!(
            fallback_target_addr(test_loopback_v4(), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443)
        );
        assert!(!is_unspecified_or_multicast(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_unspecified_or_multicast(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }
}
