//! The host part of a netmap: what the Linux host configures beside the WireGuard peers (DESIGN.md
//! sections 7.1, 7.3, 8.3 and 12.2).

use wgmesh_core::{DeviceId, IpNet, Netmap, Route};
use wgmesh_proto::{Params, inband};

use crate::filter::{FilterScript, render};

/// The UDP port of a node's mesh device by default, as a node record states it (DESIGN.md section 8.3).
pub const DEFAULT_WG_PORT: u16 = 51_821;
/// The control port by default, a roster parameter (DESIGN.md section 8.3).
pub const DEFAULT_CONTROL_PORT: u16 = 8765;
/// The sync port by default, a roster parameter (DESIGN.md section 8.3).
pub const DEFAULT_SYNC_PORT: u16 = 8767;
/// The DNS port, which a node answers on its loopback interface alone (DESIGN.md section 7.4).
pub const DNS_PORT: u16 = 53;

/// The ports of the implicit infrastructure rules (DESIGN.md sections 8.1 and 8.3) that the netmap does not
/// carry: the roster's control and sync ports, and the UDP port of this node's own mesh device from its
/// node record. The in-band port is fixed by the wire format ([`inband::PORT`]) and the DNS port is 53.
///
/// The driver reads them from the same `TrustState` it built the netmap from (ISSUES #23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FilterParams {
    control: u16,
    sync: u16,
    wg: u16,
}

impl FilterParams {
    /// The ports of a roster's parameters and of this node's own record (`wg_port`).
    pub fn new(params: &Params, wg_port: u16) -> Self {
        Self::from_ports(params.control_port(), params.sync_port(), wg_port)
    }

    /// The ports given one by one, for a driver that holds them already.
    pub const fn from_ports(control_port: u16, sync_port: u16, wg_port: u16) -> Self {
        Self {
            control: control_port,
            sync: sync_port,
            wg: wg_port,
        }
    }

    /// The TCP port of the coordinator's control listener.
    #[inline]
    pub const fn control_port(self) -> u16 {
        self.control
    }

    /// The TCP port of peer sync.
    #[inline]
    pub const fn sync_port(self) -> u16 {
        self.sync
    }

    /// The UDP port of this node's mesh device, on which nested WireGuard arrives.
    #[inline]
    pub const fn wg_port(self) -> u16 {
        self.wg
    }

    /// The UDP port of the in-band channel between agents (DESIGN.md section 13.4).
    #[inline]
    pub const fn in_band_port(self) -> u16 {
        inband::PORT
    }
}

impl Default for FilterParams {
    /// The defaults of the record and parameter fields, which the outline of DESIGN.md section 8.3 shows.
    fn default() -> Self {
        Self::from_ports(DEFAULT_CONTROL_PORT, DEFAULT_SYNC_PORT, DEFAULT_WG_PORT)
    }
}

/// One interface the host configures: a WireGuard device of the netmap and its addresses. Its MTU is set
/// by the kernel backend, which creates the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    device: DeviceId,
    addresses: Vec<IpNet>,
}

impl LinkState {
    /// Which device this is; [`DeviceId::interface`] is its name.
    #[inline]
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// The addresses on the interface, each a host prefix (DESIGN.md section 7.1).
    #[inline]
    pub fn addresses(&self) -> &[IpNet] {
        &self.addresses
    }
}

/// What the Linux host must hold for one netmap, beside the WireGuard peers: `HostNet::apply(&HostState)`
/// of DESIGN.md section 12.2.
///
/// | Part | Read with | Applied as |
/// |---|---|---|
/// | Interfaces up, and their addresses | [`Self::links`] | a difference over rtnetlink |
/// | Routes of the main table | [`Self::routes`] | a difference, under [`ROUTE_PROTOCOL`] |
/// | Table `inet wgmesh` | [`Self::filter`] | one `nft -f -` transaction |
///
/// [`ROUTE_PROTOCOL`]: crate::ROUTE_PROTOCOL
///
/// The forwarding sysctls are read, never written, in milestone M1 (DESIGN.md section 9.2); mesh DNS is
/// M2. Neither is part of the value yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostState {
    links: Vec<LinkState>,
    routes: Vec<Route>,
    filter: FilterScript,
}

impl HostState {
    /// The host part of a netmap: the interfaces of its devices with their addresses, its routes,
    /// and the filter that enforces its policy with the implicit rules of DESIGN.md section 8.1.
    pub fn from_netmap(netmap: &Netmap, params: FilterParams) -> Self {
        let links = [Some(netmap.mesh()), netmap.gateway()]
            .into_iter()
            .flatten()
            .map(|device| LinkState {
                device: device.id(),
                addresses: device.addresses().to_vec(),
            })
            .collect();
        Self {
            links,
            routes: netmap.routes().to_vec(),
            filter: render(netmap, params),
        }
    }

    /// The interfaces: the mesh device, and the spoke device on a gateway.
    #[inline]
    pub fn links(&self) -> &[LinkState] {
        &self.links
    }

    /// The routes of the main table (DESIGN.md section 7.3).
    #[inline]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The filter (DESIGN.md section 8.3).
    #[inline]
    pub fn filter(&self) -> &FilterScript {
        &self.filter
    }
}
