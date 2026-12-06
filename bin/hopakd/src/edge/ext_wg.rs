//! Isolated third-party WireGuard VPN provider interface driver (`hpk-ext0`, `DESIGN.md` section 5.10,
//! `designs/home-edge-shield.md` §3.2).
//!
//! Uses `hopak-kernel`'s zeroizing generic-netlink path (`KernelBackend::open_external`) with root-only
//! [`crate::edge::config::ExternalWgSecret`] keys from `/var/lib/hopak/ext-exits/<name>.key` so third-party VPN provider keys
//! never share an interface or key store with `hpk0` or `hpk-gw0`.

#[cfg(feature = "backend-kernel")]
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use hopak_core::edge::EXT_EXIT_INTERFACE;
use hopak_host::LinuxHost;

use crate::edge::config::ExternalExitProfile;

/// Maximum WireGuard handshake age before an external exit is treated as unhealthy (`180 s`).
pub const EXT_HANDSHAKE_MAX_AGE: Duration = Duration::from_secs(180);

/// Default MTU configured on `hpk-ext0` (matches `hpk0` / WireGuard outer overhead).
#[cfg(feature = "backend-kernel")]
const EXT_WG_MTU: u16 = 1360;

/// Persistent keepalive sent to third-party VPN providers so NAT state stays open (`25 s`).
#[cfg(feature = "backend-kernel")]
const EXT_WG_KEEPALIVE_S: u16 = 25;

/// Brings up and configures `hpk-ext0` for `profile` using its root-only key file in `state_dir`.
///
/// Returns `Ok(true)` if the interface was configured and brought UP, or `Ok(false)` when the
/// `backend-kernel` feature is disabled.
///
/// # Errors
///
/// Returns a human-readable error message (never containing key bytes) on key load, DNS resolution,
/// WireGuard netlink, or `rtnetlink` addressing failure.
#[cfg(feature = "backend-kernel")]
#[tracing::instrument(skip_all, fields(profile = %profile.name, iface = EXT_EXIT_INTERFACE))]
pub async fn bring_up_external_exit(
    state_dir: &Path,
    host: &LinuxHost,
    profile: &ExternalExitProfile,
) -> Result<bool, String> {
    use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend as _};
    use hopak_kernel::KernelBackend;

    use crate::edge::config::load_external_wg_secret;

    let dir_owned = state_dir.to_path_buf();
    let name_owned = profile.name.clone();
    let secret = tokio::task::spawn_blocking(move || load_external_wg_secret(&dir_owned, &name_owned))
        .await
        .map_err(|err| format!("external secret loader join error: {err}"))?
        .map_err(|err| format!("load external secret: {err}"))?;
    let (private_key, psk) = secret.into_parts();
    let endpoint = resolve_endpoint(&profile.endpoint)
        .await
        .ok_or_else(|| format!("cannot resolve external endpoint {}", profile.endpoint))?;
    let mut backend =
        KernelBackend::open_external().map_err(|err| format!("open {EXT_EXIT_INTERFACE}: {err}"))?;
    let spec = DeviceSpec {
        device: DeviceId::Mesh,
        private_key,
        listen_port: 0,
        mtu: EXT_WG_MTU,
    };
    backend
        .configure(&spec)
        .await
        .map_err(|err| format!("configure {EXT_EXIT_INTERFACE}: {err}"))?;
    let mut allowed = vec![IpNet::DEFAULT_V4];
    if profile.address_v6.is_some() {
        allowed.push(IpNet::DEFAULT_V6);
    }
    let op = PeerOp::Upsert {
        key: profile.peer_public_key,
        psk,
        allowed_ips: allowed,
        keepalive_s: EXT_WG_KEEPALIVE_S,
        initial_endpoint: Some(endpoint),
    };
    backend
        .apply(&[op])
        .await
        .map_err(|err| format!("apply peer on {EXT_EXIT_INTERFACE}: {err}"))?;
    host.configure_ext_link(EXT_EXIT_INTERFACE, profile.address_v4, profile.address_v6)
        .await
        .map_err(|err| format!("address {EXT_EXIT_INTERFACE}: {err}"))?;
    tracing::info!(addr_v4 = %profile.address_v4, "external exit interface configured");
    Ok(true)
}

/// Stub when compiled without `backend-kernel`.
#[cfg(not(feature = "backend-kernel"))]
pub async fn bring_up_external_exit(
    _state_dir: &Path,
    _host: &LinuxHost,
    _profile: &ExternalExitProfile,
) -> Result<bool, String> {
    Ok(false)
}

/// Tears down `hpk-ext0` cleanly if it exists.
pub async fn tear_down_external_exit(host: &LinuxHost) {
    if let Err(err) = host.delete_ext_link(EXT_EXIT_INTERFACE).await {
        tracing::debug!(error = %err, "delete {EXT_EXIT_INTERFACE} skipped");
    }
}

/// Checks whether the active peer on `hpk-ext0` has completed a WireGuard handshake within
/// [`EXT_HANDSHAKE_MAX_AGE`].
#[cfg(feature = "backend-kernel")]
pub async fn probe_external_exit_healthy(peer_key: hopak_proto::WgPublicKey) -> Option<bool> {
    use hopak_core::WgBackend as _;
    use hopak_kernel::KernelBackend;

    let mut backend = KernelBackend::open_external().ok()?;
    let stats = backend.snapshot().await.ok()?;
    let peer = stats.iter().find(|p| p.key == peer_key)?;
    Some(peer.handshake_age.is_some_and(|age| age <= EXT_HANDSHAKE_MAX_AGE))
}

/// Stub when compiled without `backend-kernel`.
#[cfg(not(feature = "backend-kernel"))]
pub async fn probe_external_exit_healthy(_peer_key: hopak_proto::WgPublicKey) -> Option<bool> {
    None
}

#[cfg(feature = "backend-kernel")]
async fn resolve_endpoint(text: &str) -> Option<SocketAddr> {
    if let Ok(sa) = text.parse::<SocketAddr>() {
        return Some(sa);
    }
    tokio::net::lookup_host(text).await.ok()?.next()
}
