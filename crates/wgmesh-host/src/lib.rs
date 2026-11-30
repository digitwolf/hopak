//! The Linux host adapter of wgmesh: what the agent configures on the host beside the WireGuard peers.
//!
//! The kernel backend owns the WireGuard devices, their MTU and their peers. This crate owns the rest of
//! what a netmap asks of a Linux host (DESIGN.md sections 7.1, 7.3, 8.3, 11.1 and 12.2): the up flag and
//! the addresses of `wgm0` and `wgm-gw0`, the routes of the main table, and table `inet wgmesh`; and the
//! checks of `wgmesh doctor` and the commands of `wgmesh setup` that milestone M1 needs (section 15.5). It
//! is ring 2, Linux only, and never built for Apple targets.
//!
//! | Need | Use |
//! |---|---|
//! | The host part of a netmap | [`HostState::from_netmap`], with the ports of [`FilterParams`] |
//! | Bring the host to it | [`LinuxHost::apply`], which reports an [`ApplyReport`] |
//! | The filter text alone | [`HostState::filter`], a [`FilterScript`] |
//! | Run `nft` | [`Nft`]: apply, check, list |
//! | Read what the doctor judges | [`Proc`], [`read_ufw_status`], [`read_nft_table`], [`LinuxHost`] |
//! | Judge it | the functions of [`doctor`], each giving a [`Finding`] |
//! | What `setup --ufw --nm` applies | [`setup::ufw_commands`], [`setup::nm_drop_in`] |
//!
//! # What milestone M1 leaves out
//!
//! - **Sysctls are read, never written.** The forwarding flags are written from M2, when a gateway
//!   forwards (DESIGN.md section 9.2); IPv6 on `wgm0` is checked by the doctor, and enabling it where the
//!   host disables it is the agent's from M2 as well. The forward chain is generated but sees no packet
//!   while forwarding is off.
//! - **Pins** (section 6.4) are elements of the `pinned` set written over the `nf_tables` netlink API in
//!   M3. The table declares the set; replacing the table empties it.
//! - **DNS** (`resolvectl`, section 7.4) is M2.
//! - **The link monitor** (section 6.8) is M2 and later. Nothing here watches the host.
//! - **The `HostNet` port** of section 12.2 waits for its second implementation, the iOS
//!   `apply_settings` callback of M4; until then [`LinuxHost`] is used as it is.
//!
//! # Guarantees
//!
//! - **Differences, never a flush.** An address or a route that is right is left alone; one whose
//!   attributes changed is replaced in place; a new one is added before a stale one is removed. Only
//!   routes under [`ROUTE_PROTOCOL`] in the main table are ever removed, and addresses only from the
//!   state's own interfaces.
//! - **One transaction for the filter.** `nft -f -` replaces table `inet wgmesh` whole or not at all.
//!   Every apply checks that the table is in the ruleset and writes it again if it is not, so a
//!   `nft flush ruleset` behind the agent opens the host for one apply interval at most.
//! - **Deterministic.** The same netmap and ports give the same filter text, byte for byte.
//! - **No secrets.** Nothing here reads, holds or logs a key: the netmap's preshared keys are never
//!   touched.
//! - **Panic-free and unsafe-free.** Every function returns a value or a typed error. No call waits
//!   without a time-out.
//! - **The doctor and setup change nothing.** They read and return values; the binary runs the commands
//!   after the user confirms.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod doctor;
mod error;
mod filter;
mod netlink;
mod nft;
mod plan;
mod probe;
pub mod setup;
mod state;

pub use doctor::{Check, Finding, Flag, ForwardingFlags, NftTable, Status, UfwNeeds, UfwRule, UfwStatus};
pub use error::{HostError, NetlinkError, NftError, ProbeError, Step};
pub use filter::{FilterScript, TABLE};
pub use netlink::{AddressChange, ApplyReport, LinuxHost, ROUTE_PROTOCOL, RouteChange};
pub use nft::Nft;
pub use plan::InterfaceAddress;
pub use probe::{Proc, read_nft_table, read_ufw_status};
pub use state::{
    DEFAULT_CONTROL_PORT, DEFAULT_SYNC_PORT, DEFAULT_WG_PORT, DNS_PORT, FilterParams, HostState, LinkState,
};
