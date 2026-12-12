//! Post-quantum QUIC + `rustls` mTLS tunnel backend (`WgBackend` adapter, `designs/quinn-pqc-backend.md`).
//!
//! `hopak-quinn` implements [`hopak_core::WgBackend`] over UDP using `quinn` RFC 9221 unreliable
//! datagrams and `rustls` (`aws-lc-rs` crypto provider) so it can run side-by-side with
//! `hopak-kernel` (in-kernel WireGuard) on the exact same [`hopak_core::Netmap`], differ,
//! [`hopak_core::DeviceSync`], and `LinuxHost` firewall rules.
//!
//! # Guarantees
//!
//! - **Post-quantum confidentiality and authentication:** Negotiates TLS 1.3 (`TLS_AES_256_GCM_SHA384`)
//!   with hybrid `X25519MLKEM768` or pure `MLKEM1024` key exchange and mutual `ML-DSA-87` / `ML-DSA-65`
//!   X.509 v3 certificates.
//! - **Dual certificate modes selectable in settings ([`CertMode`]):** Supports both Roster-anchored
//!   deterministic self-issued participant certificates ([`CertMode::SelfIssued`]) and offline Owner
//!   Root CA participant certificates ([`CertMode::OwnerCa`]) with live peer-table revocation.
//! - **Contract parity (`C1`–`C5` directly, `C6`–`C7` with host routing):** `PeerMuxSocket` decouples
//!   `quinn`'s internal connection tuple from physical `SocketAddr`s so both initiator and responder
//!   can execute hitless `SetEndpoint` (`C2`) and spoof-proof authenticated inbound roaming (`C1`),
//!   while dropping unauthenticated UDP probes silently via a receiver-keyed `Mac1` header.
//! - **Safe, panic-free Rust:** Carries `#![forbid(unsafe_code)]` across the entire crate.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests assert invariants by panicking"
    )
)]

mod backend;
pub mod certs;
mod congestion;
pub mod defense;
mod error;
mod mux;
mod settings;
mod slab;
pub mod tun;
mod verify;

pub use backend::QuinnBackend;
pub use certs::{
    CERT_MAX_LIFETIME_SECS, CERT_ROTATION_SECS, MIN_CERT_LIFETIME_SECS, NodeCertBundle, OwnerCaSigner,
    RevokedCertEntry, SignedQuicCrl, build_node_cert, build_node_cert_with_seed, build_participant_csr,
    derive_participant_spki, derive_participant_spki_from_seed, extract_cert_serial, extract_cert_validity,
    peer_uri, verify_owner_ca_chain_with_crls,
};
pub use congestion::UnconstrainedTunnelConfig;
pub use defense::{
    DEFAULT_DEFENSE_CHANNEL_CAPACITY, DEFAULT_FAST_DROP_CAP, DefenseTelemetry, DefenseTelemetryReceiver,
    FastDropCache,
};
pub use error::{BoxError, QuinnError};
pub use mux::WIRE_HEADER_LEN;
pub use settings::{
    BackendKind, CaSecretSeed, CertMode, CongestionKind, DEFAULT_QUIC_PORT, DEFAULT_TCP_FAILOVER_TIMEOUT,
    DEFAULT_TCP_FALLBACK_PORT, DEFAULT_TCP_FALLBACK_SNI, DEFAULT_UDP_RECOVERY_PROBE_INTERVAL, LeafClaims,
    OwnerCaMaterial, PeerCarrier, PqKem, PqSig, QuicIdentitySeed, QuicSpkiCommit, QuinnSettings, SECRET_LEN,
    SupportedProtocols, TcpFallbackMode, TcpFallbackSettings, TcpFallbackStats, TrustPolicy,
};
pub use tun::{
    Framing, GroCoalescer, PacketTap, TunOpener, VIRTIO_NET_HDR_LEN, VirtioNetHdr, parse_ip_endpoints,
    utun_header,
};
pub use verify::{MAX_POSTURE_REJECTIONS, PostureRejection};
