//! `rustls` PQC TLS 1.3 and `quinn` transport/endpoint builders for [`super::QuinnBackend`].

use std::sync::{Arc, RwLock};
use std::time::Duration;

use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, EndpointConfig, IdleTimeout, ServerConfig, TransportConfig, VarInt,
};
use rustls::version::TLS13;
use rustls_pki_types::PrivateKeyDer;
use zeroize::Zeroizing;

use crate::certs::{NodeCertBundle, resolve_owner_ca_trust_store};
use crate::congestion::UnconstrainedTunnelConfig;
use crate::error::QuinnError;
use crate::mux::{MAX_UDP_DATAGRAM, MacCidGenerator};
use crate::settings::{CertMode, CongestionKind, PqKem, QuinnSettings, SECRET_LEN};
use crate::verify::{AuthorizedPeers, HopakVerifier};

/// Worst-case QUIC 1-RTT header + AEAD + `DATAGRAM` frame headroom (`1` flags + up to `20` CID + `4`
/// packet number + `16` AES-256-GCM tag + `3` DATAGRAM frame header + `4` slack = `48 B`) added to
/// `DeviceSpec::mtu` so `quinn`'s conservative `max_datagram_size()` is always `>= spec.mtu` and
/// every packet up to `hpk0`'s full MTU fits in one RFC 9221 `DATAGRAM` (`DESIGN.md` section 5.8).
const QUIC_FRAMING_HEADROOM: u16 = 48;
/// Datagram buffer size per QUIC connection (`4 MiB` absorbs high-rate TCP bursts without head-of-line
/// drops).
const DATAGRAM_BUF_BYTES: usize = 4 * 1024 * 1024;
/// Out-of-order `CRYPTO` frame buffer accommodating large `ML-DSA-87` X.509 certificates.
const CRYPTO_BUF_BYTES: usize = 64 * 1024;
/// For unconstrained L3 tunneling, ask the peer to send one QUIC ACK per 32 datagrams instead of
/// every 2 (16× reduction in reverse ACK syscalls and outer-header crypto; inner TCP handles its own
/// fine-grained acknowledgements).
const TUNNEL_ACK_ELICITING_THRESHOLD: u32 = 31;

/// QUIC idle timeout matching WireGuard's 180 s session-reject horizon (`DESIGN.md` section 5.7).
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// Maximum concurrent pending [`quinn::Incoming`] connection attempts buffered by `ServerConfig`
/// (replaces `quinn`'s 65,536 default; `DESIGN.md` section 11.2 bounds an engine to 64 peers).
pub(crate) const MAX_CONCURRENT_SERVER_CONNECTIONS: usize = 256;

pub(crate) fn build_quic_configs(
    bundle: &NodeCertBundle,
    settings: &QuinnSettings,
    crls: Arc<RwLock<Vec<Vec<u8>>>>,
    authorized: Arc<RwLock<AuthorizedPeers>>,
    mtu: u16,
) -> Result<(ClientConfig, ServerConfig, Arc<HopakVerifier>), QuinnError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = match settings.pq_kem {
        PqKem::X25519MlKem768 => vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        PqKem::MlKem1024 => vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
    };
    provider.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    let provider = Arc::new(provider);

    let trust_store = match settings.cert_mode {
        CertMode::SelfIssued => None,
        CertMode::OwnerCa => Some(Arc::new(resolve_owner_ca_trust_store(settings)?)),
    };
    let verifier = Arc::new(HopakVerifier::new(
        settings.cert_mode,
        settings.pq_sig,
        trust_store,
        settings.mesh_id,
        crls,
        authorized,
        Arc::clone(&provider),
    ));

    let mut rustls_client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::<HopakVerifier>::clone(&verifier))
        .with_client_auth_cert(
            bundle.chain_der.clone(),
            PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
        )
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?;
    // Disable TLS 1.3 PSK session resumption so every reconnect runs HopakVerifier against live
    // CRLs and SPKI pins (CRYPTO-04).
    rustls_client.resumption = rustls::client::Resumption::disabled();

    let mut rustls_server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?
        .with_client_cert_verifier(Arc::<HopakVerifier>::clone(&verifier))
        .with_single_cert(
            bundle.chain_der.clone(),
            PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
        )
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?;
    rustls_server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    rustls_server.send_tls13_tickets = 0;

    let transport = Arc::new(build_transport_config(settings.congestion, mtu)?);

    // RFC 9001 section 5.2 mandates AES-128-GCM-SHA256 for QUIC Initial packet protection; passing it via
    // `with_initial` keeps TLS 1.3 handshake + 1-RTT traffic strictly on `TLS_AES_256_GCM_SHA384` (CNSA 2.0).
    let initial_suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(rustls::Tls13CipherSuite::quic_suite)
        .ok_or(QuinnError::Crypto {
            what: "QUIC RFC 9001 Initial cipher suite",
        })?;

    let quic_client =
        QuicClientConfig::with_initial(Arc::new(rustls_client), initial_suite).map_err(|source| {
            QuinnError::Tls {
                source: Box::new(source),
            }
        })?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(Arc::clone(&transport));

    let quic_server =
        QuicServerConfig::with_initial(Arc::new(rustls_server), initial_suite).map_err(|source| {
            QuinnError::Tls {
                source: Box::new(source),
            }
        })?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server));
    server_cfg.transport_config(transport);
    server_cfg.max_incoming(MAX_CONCURRENT_SERVER_CONNECTIONS);

    Ok((client_cfg, server_cfg, verifier))
}

pub(crate) fn build_endpoint_config() -> Result<EndpointConfig, QuinnError> {
    let mut raw_key = [0_u8; SECRET_LEN];
    aws_lc_rs::rand::fill(&mut raw_key).map_err(|_err| QuinnError::Crypto {
        what: "CID MAC secret",
    })?;
    let cid_key = Arc::new(Zeroizing::new(raw_key));
    let mut cfg = EndpointConfig::default();
    let max_payload = u16::try_from(MAX_UDP_DATAGRAM).unwrap_or(2048);
    cfg.max_udp_payload_size(max_payload)
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?;
    cfg.cid_generator(move || Box::new(MacCidGenerator::new(&cid_key)));
    Ok(cfg)
}

fn build_transport_config(congestion: CongestionKind, mtu: u16) -> Result<TransportConfig, QuinnError> {
    let mut transport = TransportConfig::default();
    let idle = IdleTimeout::try_from(SESSION_IDLE_TIMEOUT).map_err(|source| QuinnError::Tls {
        source: Box::new(source),
    })?;
    transport.max_idle_timeout(Some(idle));
    // Tunnel carries L3 IP packets strictly via RFC 9221 DATAGRAM frames; disable unused QUIC streams.
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    // Add QUIC 1-RTT framing headroom above `mtu` (`DeviceSpec::mtu` is `hpk0`'s inner device MTU) so
    // both direct 1280-byte packets and nested relayed packets fit in one RFC 9221 DATAGRAM frame.
    let quinn_mtu = mtu.saturating_add(QUIC_FRAMING_HEADROOM);
    transport.initial_mtu(quinn_mtu);
    transport.min_mtu(quinn_mtu);
    transport.mtu_discovery_config(None);
    transport.crypto_buffer_size(CRYPTO_BUF_BYTES);
    transport.allow_spin(false);
    // Enable `quinn` multi-segment transmits so `PeerMuxSocket::try_send` splits segments, seals
    // per-packet outer stealth headers, and submits the entire batch in one `sendmmsg` syscall on Linux.
    transport.enable_segmentation_offload(cfg!(target_os = "linux"));
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUF_BYTES));
    transport.datagram_send_buffer_size(DATAGRAM_BUF_BYTES);
    match congestion {
        CongestionKind::Unconstrained => {
            transport.congestion_controller_factory(Arc::new(UnconstrainedTunnelConfig));
            let mut ack_cfg = AckFrequencyConfig::default();
            ack_cfg.ack_eliciting_threshold(VarInt::from_u32(TUNNEL_ACK_ELICITING_THRESHOLD));
            transport.ack_frequency_config(Some(ack_cfg));
        }
        CongestionKind::Bbr => {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
    }
    Ok(transport)
}
