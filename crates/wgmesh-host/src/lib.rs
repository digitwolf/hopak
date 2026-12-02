//! The Linux host adapter of wgmesh: what the agent configures on the host beside the WireGuard peers.
//!
//! The kernel backend owns the WireGuard devices, their MTU and their peers. This crate owns the rest of
//! what a netmap asks of a Linux host (DESIGN.md sections 6.7, 7.1, 7.3, 8.3, 9.2, 11.1 and 12.2): the up
//! flag and the addresses of `wgm0` and `wgm-gw0`, the routes of the main table, table `inet wgmesh`, and on
//! a gateway the forwarding flags of both interfaces; the same for a newcomer's bootstrap tunnel, which has
//! no netmap (section 3.4); and the checks of `wgmesh doctor` and the commands of `wgmesh setup` (section
//! 15.5). It is ring 2, Linux only, and never built for Apple targets.
//!
//! | Need | Use |
//! |---|---|
//! | The host part of a netmap | [`HostState::from_netmap`], with the ports of [`FilterParams`] |
//! | The host part of a newcomer's bootstrap tunnel | [`HostState::bootstrap`], with a [`BootstrapHost`] |
//! | The netmap's, with the bootstrap tunnel beside it | [`HostState::with_bootstrap`] |
//! | Bring the host to it | [`LinuxHost::apply`], which reports an [`ApplyReport`] |
//! | Take it all away, as after a failed join | [`LinuxHost::withdraw`] |
//! | The forwarding flags a state wants | [`HostState::forwarding`], each a [`ForwardFlag`] |
//! | How they stand: kept, faults, refusal, resets | [`LinuxHost::forwarding`], a [`Forwarding`] |
//! | The filter text alone | [`HostState::filter`], a [`FilterScript`] |
//! | Run `nft` | [`Nft`]: apply, check, list |
//! | Read what the doctor judges | [`Proc`], [`read_ufw_status`], [`read_nft_table`], [`LinuxHost`] |
//! | Judge it | the functions of [`doctor`], each giving a [`Finding`] |
//! | What `setup --ufw --nm` applies | [`setup::ufw_commands`], [`setup::nm_drop_in`] |
//!
//! # What is left out
//!
//! - **Sysctls other than the forwarding flags are read, never written.** A gateway sets
//!   `net.ipv4.conf.<if>.forwarding` and `net.ipv6.conf.<if>.force_forwarding` on `wgm0` and `wgm-gw0` from
//!   milestone M2 (DESIGN.md sections 6.7 and 9.2), and nothing else; the relay's flag is M3's. IPv6 on
//!   `wgm0` is checked by the doctor, and enabling it where the host disables it is not built.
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
//!   state's own interfaces, or by [`LinuxHost::withdraw`] from `wgm0` and `wgm-gw0`, the IPv6 link-local
//!   ones never.
//! - **Forwarding flags of the agent's interfaces alone, read before written.** Never `all`, `default`,
//!   `net.ipv4.ip_forward` or another interface's; a flag that is right already is not written; a wanted
//!   flag is set only under the state's own table, which the same apply listed or wrote, and last; one no
//!   longer wanted is cleared first; while no table of the agent's is known to be in force, the flags it
//!   keeps are off; a flag that cannot be written is a fault that stops nothing else ([`Forwarding`] has
//!   the rules).
//! - **One transaction for the filter.** `nft -f -` replaces table `inet wgmesh` whole or not at all.
//!   Every apply first checks that the table is in the ruleset and writes it again if it is not, so a
//!   `nft flush ruleset` behind the agent opens the host, and on a gateway lets the agent's flags forward
//!   without a forward chain, for one apply interval at most: when the table cannot be written again, the
//!   apply turns those flags off until it can. Only the table's presence is checked, not its rules.
//! - **The forward chain names both devices on every node.** What enters or leaves `wgm0` or `wgm-gw0` is
//!   the table's, so a node that lost the gateway role and kept `wgm-gw0` with its spokes and flags, as
//!   after a restart, still drops what they send (DESIGN.md section 8.3, ISSUES #55).
//! - **The table before the interfaces.** While no table of the agent's is known to be in force (the
//!   first apply, after a withdrawal, or after the table went missing), an apply writes it before it brings
//!   an interface up or adds an address or a route, so an `nft` that fails leaves them as they were.
//! - **Deterministic.** The same netmap and ports, or the same bootstrap tunnel, give the same filter text,
//!   byte for byte.
//! - **No secrets.** Nothing here reads, holds or logs a key: the netmap's preshared keys are never
//!   touched.
//! - **Panic-free and unsafe-free.** Every function returns a value or a typed error. No call waits
//!   without a time-out.
//! - **The doctor and setup change nothing.** They read and return values; the binary runs the commands
//!   after the user confirms.
//! - **The flags wait on a blocking thread.** [`LinuxHost`] reads and writes them through
//!   `spawn_blocking`, so it needs a Tokio runtime, as its netlink connection does.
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
mod forwarding;
mod netlink;
mod nft;
mod plan;
mod probe;
pub mod setup;
mod state;

pub use doctor::{
    AgentForwarding, Check, Finding, Flag, ForwardingFlags, NftTable, Status, UfwNeeds, UfwRule, UfwStatus,
};
pub use error::{HostError, NetlinkError, NftError, ProbeError, Step};
pub use filter::{FilterScript, TABLE};
pub use forwarding::{FlagChange, FlagFault, ForwardFlag, Forwarding, SysctlError};
pub use netlink::{AddressChange, ApplyReport, LinuxHost, ROUTE_PROTOCOL, RouteChange};
pub use nft::Nft;
pub use plan::InterfaceAddress;
pub use probe::{Proc, read_nft_table, read_ufw_status};
pub use state::{
    BootstrapHost, DEFAULT_CONTROL_PORT, DEFAULT_SYNC_PORT, DEFAULT_WG_PORT, DNS_PORT, FilterParams,
    HostState, LinkState,
};
