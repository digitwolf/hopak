//! The host side of the agent: the two kernel WireGuard devices, each with its `DeviceSync`, and the host
//! adapter for addresses, routes and table `inet wgmesh` (DESIGN.md sections 5.2, 7.3, 8.3 and 12.2).
//!
//! The order of one apply is the one section 5.2 asks for: each device is configured (created down, with its
//! key, port and MTU) and given its peers, and only then does the host adapter bring the links up and set
//! their addresses, routes and filter. Every list a device is given comes from its `DeviceSync`, and the
//! outcome goes back to it, so a list that failed is followed by one that brings the device back from a
//! snapshot, as at a restart.

use std::sync::Arc;

use wgmesh_core::{DeviceId, DeviceSpec, DeviceSync, Netmap, PeerOp, PeerStats, WgBackend, WgError};
use wgmesh_host::{FilterParams, HostState, LinuxHost, Nft};
use wgmesh_kernel::KernelBackend;
use wgmesh_trust::WgSecretKey;

use crate::error::{AgentError, DeviceError};
use crate::record::Ports;
use crate::state::NodeKeys;

/// One WireGuard device, its backend and what the driver knows of it.
#[derive(Debug)]
struct Slot {
    backend: KernelBackend,
    sync: DeviceSync,
    /// The port and MTU it was configured with, once it was.
    configured: Option<(u16, u16)>,
    /// The last snapshot, for `status`.
    live: Vec<PeerStats>,
}

impl Slot {
    fn open(device: DeviceId) -> Result<Self, AgentError> {
        Ok(Self {
            backend: KernelBackend::open(device)?,
            sync: DeviceSync::new(device),
            configured: None,
            live: Vec::new(),
        })
    }

    /// Brings the device to `netmap`: configured, then given the list of its `DeviceSync`.
    ///
    /// After any failure the device is configured again by the next call. Configuring is idempotent and
    /// creates a link that is missing, so a device deleted behind the agent's back (`NoDevice` from every
    /// snapshot) comes back at the next retry instead of failing until the agent restarts.
    async fn apply(
        &mut self,
        netmap: &Arc<Netmap>,
        key: &WgSecretKey,
        port: u16,
        snapshot: bool,
    ) -> Result<usize, WgError> {
        let applied = self.try_apply(netmap, key, port, snapshot).await;
        if applied.is_err() {
            self.configured = None;
        }
        applied
    }

    async fn try_apply(
        &mut self,
        netmap: &Arc<Netmap>,
        key: &WgSecretKey,
        port: u16,
        snapshot: bool,
    ) -> Result<usize, WgError> {
        let device = self.sync.device();
        let Some(spec) = netmap.device(device) else {
            return Ok(0);
        };
        let wanted = (port, spec.mtu());
        if self.configured != Some(wanted) {
            let spec = DeviceSpec {
                device,
                private_key: WgSecretKey::from_bytes(key.expose_bytes()),
                listen_port: port,
                mtu: spec.mtu(),
            };
            self.backend.configure(&spec).await?;
            self.configured = Some(wanted);
        }
        let ops = if snapshot || !self.sync.is_known() {
            self.live = self.backend.snapshot().await?;
            self.sync.ops(netmap, Some(&self.live))
        } else {
            self.sync.ops(netmap, None)
        };
        let ops = if let Some(ops) = ops {
            ops
        } else {
            self.live = self.backend.snapshot().await?;
            self.sync.ops(netmap, Some(&self.live)).unwrap_or_default()
        };
        if ops.is_empty() {
            return Ok(0);
        }
        let outcome = self.backend.apply(&ops).await;
        self.sync.applied(&outcome);
        outcome.map(|()| ops.len())
    }

    /// Removes every peer of the device: for a node that is no member (DESIGN.md section 12.2).
    async fn empty(&mut self) -> Result<usize, WgError> {
        let live = match self.backend.snapshot().await {
            Ok(live) => live,
            // A device that does not exist holds no peer.
            Err(WgError::NoDevice) => return Ok(0),
            Err(error) => return Err(error),
        };
        let ops: Vec<PeerOp> = live.iter().map(|peer| PeerOp::Remove { key: peer.key }).collect();
        // Whatever the device holds afterwards, the next netmap starts from a snapshot.
        self.sync = DeviceSync::new(self.sync.device());
        self.live = Vec::new();
        if ops.is_empty() {
            return Ok(0);
        }
        self.backend.apply(&ops).await.map(|()| ops.len())
    }
}

/// What one apply did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Operations applied to `wgm0` and to `wgm-gw0`.
    pub ops: [usize; 2],
    /// Whether the host adapter changed anything.
    pub host_changed: bool,
}

/// The kernel devices and the host adapter.
#[derive(Debug)]
pub struct Devices {
    mesh: Slot,
    gateway: Slot,
    host: LinuxHost,
    /// The host adapter's netlink connection, which runs until the host is dropped.
    connection: tokio::task::JoinHandle<()>,
}

impl Drop for Devices {
    fn drop(&mut self) {
        self.connection.abort();
    }
}

impl Devices {
    /// Opens both backends and the host adapter, on the agent's runtime. Nothing on the host changes yet.
    pub fn open(nft: Nft) -> Result<Self, AgentError> {
        let (host, connection) = LinuxHost::connect(nft)?;
        Ok(Self {
            mesh: Slot::open(DeviceId::Mesh)?,
            gateway: Slot::open(DeviceId::Gateway)?,
            host,
            connection: tokio::spawn(connection),
        })
    }

    /// Brings both devices and the host to `netmap`. With `snapshot`, each device is read first, so that
    /// `prune` catches a peer that a lost `Remove` left (DESIGN.md section 12.2).
    ///
    /// # Errors
    ///
    /// The first step that failed. The devices that failed are unknown to their `DeviceSync` and are
    /// brought back from a snapshot by the next call.
    pub async fn apply(
        &mut self,
        netmap: &Arc<Netmap>,
        keys: &NodeKeys,
        ports: Ports,
        params: FilterParams,
        snapshot: bool,
    ) -> Result<Applied, DeviceError> {
        let mut applied = Applied::default();
        let mesh = self.mesh.apply(netmap, &keys.mesh, ports.wg, snapshot).await;
        let gateway = self
            .gateway
            .apply(netmap, &keys.gateway, ports.gw, snapshot)
            .await;
        let failed = |device| move |source| DeviceError::Device { device, source };
        applied.ops = [
            mesh.map_err(failed(DeviceId::Mesh))?,
            gateway.map_err(failed(DeviceId::Gateway))?,
        ];
        let state = HostState::from_netmap(netmap, params);
        let report = self
            .host
            .apply(&state)
            .await
            .map_err(|source| DeviceError::Host { source })?;
        applied.host_changed = !report.is_empty();
        Ok(applied)
    }

    /// Removes every peer of both devices; addresses, routes and the filter stay. The filter is written
    /// again by the next apply.
    pub async fn empty(&mut self) -> Result<usize, DeviceError> {
        let failed = |device| move |source| DeviceError::Device { device, source };
        let mesh = self.mesh.empty().await.map_err(failed(DeviceId::Mesh))?;
        let gateway = self.gateway.empty().await.map_err(failed(DeviceId::Gateway))?;
        self.host.forget_filter();
        Ok(mesh.saturating_add(gateway))
    }

    /// Fresh snapshots of both devices, for `status`: `wgm0`'s, then `wgm-gw0`'s.
    pub async fn snapshots(&mut self) -> crate::status::Snapshots {
        let read = async |slot: &mut Slot| match slot.backend.snapshot().await {
            Ok(live) => {
                slot.live.clone_from(&live);
                Ok(live)
            }
            Err(error) => Err(error),
        };
        let mesh = read(&mut self.mesh).await;
        let gateway = read(&mut self.gateway).await;
        [(DeviceId::Mesh, mesh), (DeviceId::Gateway, gateway)]
    }
}
