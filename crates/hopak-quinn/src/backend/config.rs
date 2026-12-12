//! `rustls` PQC TLS 1.3 and `quinn` transport/endpoint builders for [`super::QuinnBackend`].

use std::sync::{Arc, RwLock};
use std::time::Duration;

use hopak_proto::PosturePolicy;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, EndpointConfig, IdleTimeout, ServerConfig, TransportConfig, VarInt,
};
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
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
/// Outgoing RFC 9221 datagram queue budget per QUIC connection (`256 KiB` on Linux/servers,
/// `128 KiB` on mobile/Apple).
///
/// Sized to absorb 3–4 egress bursts without premature drops while preventing multi-second FIFO
/// bufferbloat under `CongestionKind::Bbr` or capped blackhole windows and keeping per-peer heap
/// small on iOS's 50 MiB `NEPacketTunnelProvider` ceiling.
#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "android")))]
const DATAGRAM_SEND_BUF_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "android"))]
const DATAGRAM_SEND_BUF_BYTES: usize = 128 * 1024;

/// Incoming RFC 9221 datagram queue budget per QUIC connection (`1 MiB` on Linux/servers,
/// `512 KiB` on mobile/Apple, matching `UDP_SOCKET_BUF_BYTES` on Apple extensions).
#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "android")))]
const DATAGRAM_RECV_BUF_BYTES: usize = 1024 * 1024;
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "android"))]
const DATAGRAM_RECV_BUF_BYTES: usize = 512 * 1024;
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

/// Hot-swappable handle to this node's active TLS 1.3 leaf [`CertifiedKey`] shared across both
/// inbound server and outbound client handshakes so certificate rotation takes effect immediately
/// without recreating the QUIC endpoint or TUN interface.
pub(crate) type LiveLeafKeyHandle = Arc<RwLock<Arc<CertifiedKey>>>;

/// Rejects QUIC/TLS `ClientHello`s that omit `TLS_AES_256_GCM_SHA384`, ensuring `TLS_AES_128_GCM_SHA256`
/// (present in `CryptoProvider::cipher_suites` solely for RFC 9001 Initial packet protection under
/// `rustls >= 0.23.47`) is never negotiated for handshake or 1-RTT traffic.
#[derive(Debug)]
struct Cnsa256ServerCertResolver {
    key: LiveLeafKeyHandle,
}

impl ResolvesServerCert for Cnsa256ServerCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !client_hello
            .cipher_suites()
            .contains(&rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        {
            return None;
        }
        Some(Arc::clone(
            &self.key.read().unwrap_or_else(std::sync::PoisonError::into_inner),
        ))
    }
}

/// Outbound client certificate resolver backed by [`LiveLeafKeyHandle`] so permission-change or
/// 90-day leaf rotation immediately takes effect on all newly dialed QUIC sessions.
#[derive(Debug)]
struct LiveClientCertResolver {
    key: LiveLeafKeyHandle,
}

impl ResolvesClientCert for LiveClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.key.read().unwrap_or_else(std::sync::PoisonError::into_inner),
        ))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

struct RustlsConfigs {
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    verifier: Arc<HopakVerifier>,
    live_leaf_key: LiveLeafKeyHandle,
    provider: Arc<CryptoProvider>,
}

fn build_rustls_configs(
    bundle: &NodeCertBundle,
    settings: &QuinnSettings,
    crls: Arc<RwLock<Vec<Vec<u8>>>>,
    authorized: Arc<RwLock<AuthorizedPeers>>,
    posture_policy: Arc<RwLock<PosturePolicy>>,
) -> Result<RustlsConfigs, QuinnError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = match settings.pq_kem {
        PqKem::X25519MlKem768 => vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        PqKem::MlKem1024 => vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
    };
    // RFC 9001 section 5.2 mandates AES-128-GCM-SHA256 for QUIC Initial packet protection, and
    // `rustls >= 0.23.47` requires it in `CryptoProvider::cipher_suites` inside
    // `quic::{Client,Server}Connection::new` (which `quinn-proto` unwraps). List
    // `TLS13_AES_256_GCM_SHA384` first, set `ignore_client_order = true`, and reject ClientHellos
    // omitting `TLS13_AES_256_GCM_SHA384` in `Cnsa256ServerCertResolver` so handshake and 1-RTT
    // traffic stay strictly on `TLS_AES_256_GCM_SHA384` (CNSA 2.0).
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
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
        posture_policy,
        Arc::clone(&provider),
    ));

    let certified_key = CertifiedKey::from_der(
        bundle.chain_der.clone(),
        PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
        &provider,
    )
    .map_err(|source| QuinnError::Tls {
        source: Box::new(source),
    })?;
    let live_leaf_key: LiveLeafKeyHandle = Arc::new(RwLock::new(Arc::new(certified_key)));

    let mut rustls_client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::<HopakVerifier>::clone(&verifier))
        .with_client_cert_resolver(Arc::new(LiveClientCertResolver {
            key: Arc::clone(&live_leaf_key),
        }));
    // Disable TLS 1.3 PSK session resumption so every reconnect runs HopakVerifier against live
    // CRLs, SPV posture policies, and SPKI pins (CRYPTO-04).
    rustls_client.resumption = rustls::client::Resumption::disabled();

    let mut rustls_server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?
        .with_client_cert_verifier(Arc::<HopakVerifier>::clone(&verifier))
        .with_cert_resolver(Arc::new(Cnsa256ServerCertResolver {
            key: Arc::clone(&live_leaf_key),
        }));
    rustls_server.ignore_client_order = true;
    rustls_server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    rustls_server.send_tls13_tickets = 0;

    Ok(RustlsConfigs {
        client: Arc::new(rustls_client),
        server: Arc::new(rustls_server),
        verifier,
        live_leaf_key,
        provider,
    })
}

pub(crate) struct BuiltQuicConfigs {
    pub(crate) client: ClientConfig,
    pub(crate) server: ServerConfig,
    pub(crate) verifier: Arc<HopakVerifier>,
    pub(crate) live_leaf_key: LiveLeafKeyHandle,
    pub(crate) provider: Arc<CryptoProvider>,
}

pub(crate) fn build_quic_configs(
    bundle: &NodeCertBundle,
    settings: &QuinnSettings,
    crls: Arc<RwLock<Vec<Vec<u8>>>>,
    authorized: Arc<RwLock<AuthorizedPeers>>,
    posture_policy: Arc<RwLock<PosturePolicy>>,
    mtu: u16,
) -> Result<BuiltQuicConfigs, QuinnError> {
    let RustlsConfigs {
        client: rustls_client,
        server: rustls_server,
        verifier,
        live_leaf_key,
        provider,
    } = build_rustls_configs(bundle, settings, crls, authorized, posture_policy)?;

    let transport = Arc::new(build_transport_config(settings.congestion, mtu)?);

    // RFC 9001 section 5.2 mandates AES-128-GCM-SHA256 for QUIC Initial packet protection.
    let initial_suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(rustls::Tls13CipherSuite::quic_suite)
        .ok_or(QuinnError::Crypto {
            what: "QUIC RFC 9001 Initial cipher suite",
        })?;

    let quic_client =
        QuicClientConfig::with_initial(rustls_client, initial_suite).map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(Arc::clone(&transport));

    let quic_server =
        QuicServerConfig::with_initial(rustls_server, initial_suite).map_err(|source| QuinnError::Tls {
            source: Box::new(source),
        })?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server));
    server_cfg.transport_config(transport);
    server_cfg.max_incoming(MAX_CONCURRENT_SERVER_CONNECTIONS);

    Ok(BuiltQuicConfigs {
        client: client_cfg,
        server: server_cfg,
        verifier,
        live_leaf_key,
        provider,
    })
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
    transport.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUF_BYTES));
    transport.datagram_send_buffer_size(DATAGRAM_SEND_BUF_BYTES);
    match congestion {
        CongestionKind::Unconstrained => {
            transport.congestion_controller_factory(Arc::new(UnconstrainedTunnelConfig::new()));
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

#[cfg(test)]
mod tests {
    use hopak_trust::WgSecretKey;
    use rustls::CipherSuite;
    use rustls::quic::{ClientConnection, ServerConnection, Version};
    use rustls_pki_types::ServerName;

    use super::*;
    use crate::certs::{build_node_cert_with_seed, peer_server_name};
    use crate::settings::{PqSig, QuicIdentitySeed};

    fn drive_quic_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            while client.write_hs(&mut buf).is_some() || !buf.is_empty() {
                if !buf.is_empty() {
                    server.read_hs(&buf)?;
                    buf.clear();
                }
                if client.write_hs(&mut buf).is_none() && buf.is_empty() {
                    break;
                }
            }
            while server.write_hs(&mut buf).is_some() || !buf.is_empty() {
                if !buf.is_empty() {
                    client.read_hs(&buf)?;
                    buf.clear();
                }
                if server.write_hs(&mut buf).is_none() && buf.is_empty() {
                    break;
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        Err(rustls::Error::General(
            "QUIC handshake did not complete within 16 flights".to_owned(),
        ))
    }

    #[test]
    fn datagram_buffers_stay_tightly_bounded_for_low_latency_and_mobile_ram() {
        const {
            assert!(DATAGRAM_SEND_BUF_BYTES <= 256 * 1024);
            assert!(DATAGRAM_SEND_BUF_BYTES >= 64 * 1024);
            assert!(DATAGRAM_RECV_BUF_BYTES <= 1024 * 1024);
            assert!(DATAGRAM_RECV_BUF_BYTES >= DATAGRAM_SEND_BUF_BYTES);
        }
        let _ = build_transport_config(CongestionKind::Unconstrained, 1360)
            .expect("unconstrained transport config builds");
        let _ = build_transport_config(CongestionKind::Bbr, 1360).expect("bbr transport config builds");
    }

    #[test]
    fn quic_connections_initialize_and_negotiate_aes_256_gcm_sha384() {
        let pk_a = WgSecretKey::from_bytes(&[0x11; 32]).public_key();
        let pk_b = WgSecretKey::from_bytes(&[0x22; 32]).public_key();
        let settings = QuinnSettings {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            ..QuinnSettings::default()
        };
        let bundle_a = build_node_cert_with_seed(pk_a, &QuicIdentitySeed::from_bytes(&[0xA1; 32]), &settings)
            .expect("bundle A");
        let bundle_b = build_node_cert_with_seed(pk_b, &QuicIdentitySeed::from_bytes(&[0xB2; 32]), &settings)
            .expect("bundle B");

        let auth_a = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_a
            .write()
            .expect("write auth_a")
            .upsert(pk_b, Some(bundle_b.spki_commit));
        let auth_b = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_b
            .write()
            .expect("write auth_b")
            .upsert(pk_a, Some(bundle_a.spki_commit));

        let client_cfg_a = build_rustls_configs(
            &bundle_a,
            &settings,
            Arc::new(RwLock::new(Vec::new())),
            auth_a,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
        )
        .expect("client A config")
        .client;
        let server_cfg_b = build_rustls_configs(
            &bundle_b,
            &settings,
            Arc::new(RwLock::new(Vec::new())),
            auth_b,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
        )
        .expect("server B config")
        .server;

        let sni = ServerName::try_from(peer_server_name(pk_b)).expect("valid SNI");
        let mut client = ClientConnection::new(client_cfg_a, Version::V1, sni, Vec::new())
            .expect("QUIC client connection must initialize under rustls >= 0.23.47");
        let mut server = ServerConnection::new(server_cfg_b, Version::V1, Vec::new())
            .expect("QUIC server connection must initialize under rustls >= 0.23.47");

        drive_quic_handshake(&mut client, &mut server).expect("PQC QUIC mTLS handshake succeeds");
        assert_eq!(
            client.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
        );
        assert_eq!(
            server.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
        );
    }

    fn build_suite_client_cfg(
        suites: Vec<rustls::SupportedCipherSuite>,
        bundle: &NodeCertBundle,
        auth: Arc<RwLock<AuthorizedPeers>>,
    ) -> Arc<rustls::ClientConfig> {
        let mut prov = rustls::crypto::aws_lc_rs::default_provider();
        prov.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
        prov.cipher_suites = suites;
        let prov = Arc::new(prov);
        let verifier = Arc::new(HopakVerifier::new(
            CertMode::SelfIssued,
            PqSig::MlDsa87,
            None,
            None,
            Arc::new(RwLock::new(Vec::new())),
            auth,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
            Arc::clone(&prov),
        ));
        Arc::new(
            rustls::ClientConfig::builder_with_provider(prov)
                .with_protocol_versions(&[&TLS13])
                .expect("tls13")
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(
                    bundle.chain_der.clone(),
                    PrivateKeyDer::Pkcs8(bundle.pkcs8_der.clone_key()),
                )
                .expect("client cfg"),
        )
    }

    #[test]
    fn server_prefers_aes_256_and_rejects_aes_128_only_clients() {
        let pk_a = WgSecretKey::from_bytes(&[0x33; 32]).public_key();
        let pk_b = WgSecretKey::from_bytes(&[0x44; 32]).public_key();
        let settings = QuinnSettings {
            cert_mode: CertMode::SelfIssued,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            ..QuinnSettings::default()
        };
        let bundle_a = build_node_cert_with_seed(pk_a, &QuicIdentitySeed::from_bytes(&[0xC1; 32]), &settings)
            .expect("bundle A");
        let bundle_b = build_node_cert_with_seed(pk_b, &QuicIdentitySeed::from_bytes(&[0xD2; 32]), &settings)
            .expect("bundle B");

        let auth_a = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_a
            .write()
            .expect("write auth_a")
            .upsert(pk_b, Some(bundle_b.spki_commit));
        let auth_b = Arc::new(RwLock::new(AuthorizedPeers::new(false)));
        auth_b
            .write()
            .expect("write auth_b")
            .upsert(pk_a, Some(bundle_a.spki_commit));

        let server_cfg_b = build_rustls_configs(
            &bundle_b,
            &settings,
            Arc::new(RwLock::new(Vec::new())),
            auth_b,
            Arc::new(RwLock::new(PosturePolicy::permissive())),
        )
        .expect("server B config")
        .server;

        let sni = ServerName::try_from(peer_server_name(pk_b)).expect("valid SNI");
        // Case 1: client lists AES-128 first, AES-256 second -> server still picks AES-256.
        let flipped_client_cfg = build_suite_client_cfg(
            vec![
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            ],
            &bundle_a,
            Arc::clone(&auth_a),
        );
        let mut client = ClientConnection::new(flipped_client_cfg, Version::V1, sni.clone(), Vec::new())
            .expect("flipped client");
        let mut server =
            ServerConnection::new(Arc::clone(&server_cfg_b), Version::V1, Vec::new()).expect("server");
        drive_quic_handshake(&mut client, &mut server).expect("handshake succeeds on AES-256");
        assert_eq!(
            server.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
        );

        // Case 2: client offers ONLY AES-128 -> Cnsa256ServerCertResolver rejects the ClientHello.
        let aes128_client_cfg = build_suite_client_cfg(
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            &bundle_a,
            auth_a,
        );
        let mut downgraded_client =
            ClientConnection::new(aes128_client_cfg, Version::V1, sni, Vec::new()).expect("aes128 client");
        let mut strict_server = ServerConnection::new(server_cfg_b, Version::V1, Vec::new()).expect("server");
        let err = drive_quic_handshake(&mut downgraded_client, &mut strict_server)
            .expect_err("AES-128-only client must be rejected by Cnsa256ServerCertResolver");
        assert!(
            err.to_string().contains("no server certificate chain resolved"),
            "unexpected rejection error: {err}",
        );
    }
}
