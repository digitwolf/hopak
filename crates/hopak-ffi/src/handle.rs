//! Safe opaque member handle backing `HpkMember` in the C ABI.
//!
//! All `MemoryBackend` futures complete immediately (`std::future::ready`), so `poll_ready` drives them
//! synchronously without spawning threads or invoking OS epoll/kqueue syscalls — keeping the entire C ABI
//! lifecycle executable under Miri (`-Zmiri-tree-borrows -Zmiri-strict-provenance`).

use std::pin::pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use hopak_core::{DeviceId, Mono};
use hopak_engine::{MemoryBackend, MeshEngine};
use hopak_proto::WallTime;
use hopak_trust::TrustState;

use crate::code::HpkCode;
use crate::config::{CreateMode, MemberConfig, current_wall_time, parse_local_net};

/// Internal guarded state of one `HpkMember` handle.
struct MemberInner {
    engine: MeshEngine<MemoryBackend>,
    started_at: Instant,
    wall_offset_base: WallTime,
    wall_mono_base: Mono,
}

impl MemberInner {
    fn mono_now(&self) -> Mono {
        Mono::from_origin(self.started_at.elapsed())
    }

    fn wall_now(&self) -> WallTime {
        let elapsed_s = self.mono_now().since(self.wall_mono_base).as_secs();
        let advanced = u64::from(self.wall_offset_base).saturating_add(elapsed_s);
        let live = u64::from(current_wall_time());
        WallTime::from(advanced.max(live))
    }
}

/// Opaque handle representing a full userspace Hopak mesh member engine.
///
/// Every C ABI function that takes `*mut HpkMember` borrows it immutably (`&HpkMember`) and acquires the
/// internal `Mutex` briefly, preventing aliasing UB under concurrent access while never holding a lock
/// across any foreign callback.
pub struct HpkMember {
    inner: Mutex<MemberInner>,
}

impl std::fmt::Debug for HpkMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkMember").finish_non_exhaustive()
    }
}

impl HpkMember {
    /// Builds a new [`HpkMember`] from validated [`MemberConfig`].
    pub(crate) fn create(cfg: MemberConfig) -> Result<Self, HpkCode> {
        let started_at = Instant::now();
        let now = Mono::ZERO;
        let backend = MemoryBackend::new(DeviceId::Mesh);
        let engine = match cfg.mode {
            CreateMode::JoinToken(token) => {
                let (engine, _fp) = MeshEngine::from_join_token(
                    backend,
                    cfg.engine,
                    token.as_str(),
                    cfg.keys,
                    &cfg.seed,
                    now,
                    cfg.wall_time,
                )
                .map_err(|err| HpkCode::from_engine(&err))?;
                engine
            }
            CreateMode::Anchored {
                mesh_id,
                node_id,
                anchor,
            } => {
                let trust = TrustState::new(mesh_id, anchor);
                MeshEngine::new(backend, cfg.engine, node_id, cfg.keys, trust, &cfg.seed, now)
                    .map_err(|err| HpkCode::from_engine(&err))?
            }
        };
        Ok(Self {
            inner: Mutex::new(MemberInner {
                engine,
                started_at,
                wall_offset_base: cfg.wall_time,
                wall_mono_base: now,
            }),
        })
    }

    /// Starts the underlying mesh engine.
    pub(crate) fn start(&self) -> HpkCode {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = guard.mono_now();
        let wall_now = guard.wall_now();
        match poll_ready(guard.engine.start(now, wall_now)) {
            Ok(Ok(_)) => HpkCode::Ok,
            Ok(Err(err)) => HpkCode::from_engine(&err),
            Err(code) => code,
        }
    }

    /// Applies a network path change from optional JSON.
    pub(crate) fn network_changed(&self, path_json: Option<&str>) -> HpkCode {
        let local = match path_json {
            None => hopak_core::path::LocalNet::default(),
            Some(text) => match parse_local_net(text) {
                Ok(local) => local,
                Err(code) => return code,
            },
        };
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = guard.mono_now();
        match poll_ready(guard.engine.network_changed(local, now)) {
            Ok(Ok(_)) => HpkCode::Ok,
            Ok(Err(err)) => HpkCode::from_engine(&err),
            Err(code) => code,
        }
    }

    /// Suspends the underlying mesh engine for OS sleep.
    pub(crate) fn sleep(&self) -> HpkCode {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.engine.sleep() {
            Ok(()) => HpkCode::Ok,
            Err(err) => HpkCode::from_engine(&err),
        }
    }

    /// Resumes the underlying mesh engine after sleep.
    pub(crate) fn wake(&self, slept_ms: u64) -> HpkCode {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = guard.mono_now();
        let wall_now = guard.wall_now();
        let slept = Duration::from_millis(slept_ms);
        match poll_ready(guard.engine.wake(slept, now, wall_now)) {
            Ok(Ok(_)) => HpkCode::Ok,
            Ok(Err(err)) => HpkCode::from_engine(&err),
            Err(code) => code,
        }
    }

    /// Returns the bounded secret-free JSON status snapshot.
    pub(crate) fn status_json(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.engine.status_snapshot().to_json()
    }

    /// Shrinks non-essential UDP defense tracking state under OS low-memory pressure (`< 8 MiB`
    /// headroom on iOS) while preserving active bans and known peers.
    pub(crate) fn shed_memory(&self) -> HpkCode {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = guard.mono_now();
        guard.engine.shed_memory(now);
        HpkCode::Ok
    }

    /// Stops the underlying mesh engine cleanly.
    pub(crate) fn stop(&self) -> HpkCode {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match poll_ready(guard.engine.stop()) {
            Ok(Ok(())) => HpkCode::Ok,
            Ok(Err(err)) => HpkCode::from_engine(&err),
            Err(code) => code,
        }
    }
}

/// Polls a [`MemoryBackend`]-backed future that resolves synchronously without OS I/O.
fn poll_ready<F: Future>(fut: F) -> Result<F::Output, HpkCode> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let pinned = pin!(fut);
    match pinned.poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err(HpkCode::Backend),
    }
}

// `HpkMember` is shared across FFI threads via its internal Mutex.
const _: fn() = || {
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<HpkMember>();
};
