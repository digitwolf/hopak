//! Optional concrete wiring of [`crate::MeshEngine`] over [`hopak_quinn::QuinnBackend`] (enabled via the
//! `backend-quinn` Cargo feature).

use std::fmt;

use hopak_core::{DeviceId, Mono, Seed};
use hopak_proto::NodeId;
use hopak_quinn::{PacketTap, QuinnBackend, QuinnError, QuinnSettings, TunOpener};
use hopak_trust::TrustState;

use crate::engine::{EngineConfig, MeshEngine};
use crate::enrol::MemberKeys;
use crate::error::EngineError;

/// A [`MeshEngine`] backed by the post-quantum QUIC + `rustls` mTLS [`QuinnBackend`].
pub type QuinnMeshEngine = MeshEngine<QuinnBackend>;

/// Backend parameters for opening a [`QuinnMeshEngine`].
pub struct QuinnOpenOptions {
    /// Post-quantum QUIC settings (certificate mode, KEM/signature suites, congestion control).
    pub settings: QuinnSettings,
    /// Optional platform TUN opener (`None` uses the default platform TUN path).
    pub tun_opener: Option<TunOpener>,
}

impl fmt::Debug for QuinnOpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnOpenOptions")
            .field("settings", &self.settings)
            .field("has_tun_opener", &self.tun_opener.is_some())
            .finish()
    }
}

/// Opens a [`QuinnMeshEngine`] bound to `options`.
///
/// Must be called inside an active Tokio runtime (as required by [`QuinnBackend::open`]).
pub fn open_quinn_engine(
    options: QuinnOpenOptions,
    config: EngineConfig,
    me: NodeId,
    keys: MemberKeys,
    trust: TrustState,
    seed: &Seed,
    now: Mono,
) -> Result<QuinnMeshEngine, QuinnEngineError> {
    let backend = QuinnBackend::open(DeviceId::Mesh, options.settings, options.tun_opener)?;
    let engine = MeshEngine::new(backend, config, me, keys, trust, seed, now)?;
    Ok(engine)
}

/// Opens an in-memory [`QuinnMeshEngine`] paired with a [`PacketTap`] for UDP + PQC mTLS tests without
/// root or `/dev/net/tun`.
///
/// Must be called inside an active Tokio runtime.
pub fn open_quinn_in_memory(
    settings: QuinnSettings,
    config: EngineConfig,
    me: NodeId,
    keys: MemberKeys,
    trust: TrustState,
    seed: &Seed,
    now: Mono,
) -> Result<(QuinnMeshEngine, PacketTap), QuinnEngineError> {
    let (backend, tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings)?;
    let engine = MeshEngine::new(backend, config, me, keys, trust, seed, now)?;
    Ok((engine, tap))
}

/// Errors returned while constructing a [`QuinnMeshEngine`].
#[derive(Debug, thiserror::Error)]
pub enum QuinnEngineError {
    /// Opening the `hopak-quinn` backend failed.
    #[error("opening QUIC tunnel backend")]
    Quinn(#[from] QuinnError),
    /// Initializing the mesh engine failed.
    #[error("initializing mesh engine")]
    Engine(#[from] EngineError),
}
