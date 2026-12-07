//! The agent's DNS responder and what it tells systemd-resolved (DESIGN.md section 7.4, decision-log rows
//! 145 to 148).
//!
//! - **Zone.** Built from the verified state with `hopak_core::dns::Zone::from_state` whenever the roster
//!   in force changes; nothing else feeds it. The node's own name is in it, so the hub resolves its own
//!   name, and it answers from the cache with the hub down.
//! - **Sockets.** One UDP socket on each app address, port 53, while the agent holds a netmap: in the daemon
//!   once it drives devices, so after the apply that put the addresses on `hpk0`; at given addresses for a
//!   test ([`Agent::with_dns_at`]); never in an agent without either. The sockets are bound to no device:
//!   the kernel delivers a local query to an app address over `lo`, which is the one interface the filter
//!   admits the port from (section 8.3). `SO_REUSEADDR` lets a DNS server of the host that holds port 53
//!   on every address, such as a LAN's dnsmasq, start before or after the agent (row 147). An address that
//!   is not on the host yet is tried again after 2 s; a port held without `SO_REUSEADDR` is reported with
//!   the error, for the IPv6 address with its holder from the kernel's table, and tried again at each
//!   rebuild.
//! - **Answers.** One datagram at a time on the driver's thread, through `Zone::respond`, sent back from the
//!   address it arrived at without waiting; counted by kind, with nothing logged per query above debug.
//! - **systemd-resolved.** With a [`Resolvectl`] ([`Agent::with_resolvectl`], which only the daemon's
//!   `--resolvectl` gives), once a socket is bound: the bound addresses become `hpk0`'s DNS servers for the
//!   zone's routing-only domains. It runs again when the servers, the domains or `hpk0`'s interface index
//!   change, since systemd-resolved forgets a link that disappears, and after a failure at each rebuild; it
//!   is reverted when the sockets close and when the agent stops. A host without systemd-resolved's runtime
//!   directory gets nothing, and `status` says so.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;

use hopak_core::DeviceId;
use hopak_core::dns::{self, Answer, MAX_MESSAGE_LEN, Zone};
use hopak_host::Resolvectl;
use hopak_proto::{RosterHash, Ula, WallTime, chain};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::{Agent, RETRY_AFTER_FAILURE};
use crate::control::Connector;
use crate::defense::DefenseBackend;
use crate::path::PinDriver;
use crate::peers::{self as transport, PeerNet};
use crate::status::{DnsCounters, DnsView, ResolverView};

/// Where the responder binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsMode {
    /// On the app addresses, port 53, while the agent drives devices and holds a netmap. The daemon's.
    Devices,
    /// At these addresses while the agent holds a netmap: a test's ([`Agent::with_dns_at`]).
    Given(Vec<SocketAddr>),
}

/// One bound socket.
#[derive(Debug)]
struct Responder {
    socket: UdpSocket,
    /// Where it is bound, its port included when a test asked for port 0.
    at: SocketAddr,
}

/// A bind that failed, for `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BindFault {
    pub(crate) at: SocketAddr,
    pub(crate) error: String,
    pub(crate) holder: Option<String>,
}

/// What systemd-resolved was told about `hpk0`, or why nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolver {
    /// The agent has no `resolvectl` to run: a test's, or the daemon started without `--resolvectl`.
    Unmanaged,
    /// Nothing is set: no socket is bound, or the settings were reverted.
    Off,
    /// systemd-resolved does not run on this host: its runtime directory is missing. Looked at again at
    /// each rebuild while a socket is bound.
    Absent,
    /// The settings are in force since `at`.
    Set { link: LinkDns, at: WallTime },
    /// The last attempt failed at `at`; tried again at the next rebuild.
    Failed {
        link: LinkDns,
        error: String,
        at: WallTime,
    },
}

/// The settings of `hpk0` in systemd-resolved: they are written again when any of it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkDns {
    pub(crate) servers: Vec<SocketAddr>,
    pub(crate) domains: Vec<String>,
    /// `hpk0`'s interface index, in the daemon: a link made again is a new link to systemd-resolved.
    ifindex: Option<u32>,
}

/// What a datagram on one of the sockets brought.
pub(crate) struct DnsEvent {
    /// Which socket: 0 for the first bound, 1 for the second.
    index: usize,
    result: io::Result<(usize, SocketAddr)>,
}

/// The responder, its zone and what systemd-resolved was told.
#[derive(Debug)]
pub(crate) struct DnsState {
    mode: DnsMode,
    zone: Option<Zone>,
    /// The roster the zone was built from.
    zone_of: Option<RosterHash>,
    /// The addresses the sockets are for, once wanted.
    wanted: Option<Vec<SocketAddr>>,
    sockets: [Option<Responder>; 2],
    faults: Vec<BindFault>,
    resolvectl: Option<Resolvectl>,
    resolver: Resolver,
    counters: DnsCounters,
    buffers: [Box<[u8; MAX_MESSAGE_LEN + 1]>; 2],
    out: Vec<u8>,
}

impl DnsState {
    /// Nothing bound, in the daemon's mode, without a `resolvectl`.
    pub(super) fn new() -> Self {
        Self {
            mode: DnsMode::Devices,
            zone: None,
            zone_of: None,
            wanted: None,
            sockets: [None, None],
            faults: Vec::new(),
            resolvectl: None,
            resolver: Resolver::Unmanaged,
            counters: DnsCounters::default(),
            buffers: [
                Box::new([0; MAX_MESSAGE_LEN + 1]),
                Box::new([0; MAX_MESSAGE_LEN + 1]),
            ],
            out: Vec::with_capacity(MAX_MESSAGE_LEN),
        }
    }

    pub(super) fn set_mode(&mut self, mode: DnsMode) {
        self.mode = mode;
    }

    pub(super) fn set_resolvectl(&mut self, resolvectl: Resolvectl) {
        self.resolvectl = Some(resolvectl);
        self.resolver = Resolver::Off;
    }

    /// The next datagram on either socket; never, while none is bound. Cancel-safe: a datagram is taken
    /// only when ready. The first socket is read first, so that a run on paused time repeats.
    pub(super) async fn next_event(&mut self) -> DnsEvent {
        let Self {
            sockets: [first, second],
            buffers: [first_buffer, second_buffer],
            ..
        } = self;
        tokio::select! {
            biased;
            result = recv(first.as_ref(), &mut first_buffer[..]) => DnsEvent { index: 0, result },
            result = recv(second.as_ref(), &mut second_buffer[..]) => DnsEvent { index: 1, result },
        }
    }
}

/// The next datagram of a socket, or never.
async fn recv(responder: Option<&Responder>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match responder {
        Some(responder) => responder.socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

/// A UDP socket bound at `at` with `SO_REUSEADDR`, closed on exec, for the driver's runtime.
fn bind(at: SocketAddr) -> io::Result<UdpSocket> {
    let family = match at.ip() {
        IpAddr::V4(_) => rustix::net::AddressFamily::INET,
        IpAddr::V6(_) => rustix::net::AddressFamily::INET6,
    };
    // As the in-band socket (`crate::peers`): the flag at creation, so that no child the agent spawns,
    // `nft` or `resolvectl`, holds port 53.
    let fd: OwnedFd = rustix::net::socket_with(
        family,
        rustix::net::SocketType::DGRAM,
        rustix::net::SocketFlags::CLOEXEC,
        Some(rustix::net::ipproto::UDP),
    )?;
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &at)?;
    let socket = std::net::UdpSocket::from(fd);
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

impl<C: Connector, P: PeerNet, D: PinDriver, F: DefenseBackend> Agent<C, P, D, F> {
    /// After every rebuild: the zone follows the roster in force, the sockets the netmap and the mode, and
    /// systemd-resolved the sockets.
    pub(super) async fn dns_after_rebuild(&mut self) {
        let hash = self.state.as_ref().and_then(hopak_trust::TrustState::hash);
        if hash != self.dns.zone_of {
            self.dns.zone = self.state.as_ref().and_then(Zone::from_state);
            self.dns.zone_of = hash;
            if let Some(zone) = &self.dns.zone {
                tracing::debug!(names = zone.len(), suffix = %zone.suffix(), "mesh names");
            }
        }
        let wanted = self.dns_addresses();
        if wanted != self.dns.wanted {
            self.close_dns();
            self.dns.wanted.clone_from(&wanted);
        }
        if let Some(wanted) = wanted {
            self.bind_dns(&wanted).await;
        }
        self.follow_resolver().await;
    }

    /// Where the sockets belong now, if anywhere: the app addresses, or the given ones, once the agent
    /// holds a netmap and a zone.
    fn dns_addresses(&self) -> Option<Vec<SocketAddr>> {
        let anchor = self.anchor.as_ref()?;
        self.netmap.as_ref()?;
        self.dns.zone.as_ref()?;
        match &self.dns.mode {
            DnsMode::Given(at) => Some(at.clone()),
            DnsMode::Devices => {
                self.devices.as_ref()?;
                let plan = self.state.as_ref()?.roster()?.object().address_plan();
                let v4 = plan.mesh4().app(anchor.node).ok()?;
                let v6 = Ula::from_mesh_id(&anchor.mesh).app(anchor.node);
                Some(vec![
                    SocketAddr::new(v4.into(), dns::PORT),
                    SocketAddr::new(v6.into(), dns::PORT),
                ])
            }
        }
    }

    /// Binds what is not bound yet of `wanted`, at most two addresses.
    async fn bind_dns(&mut self, wanted: &[SocketAddr]) {
        let now = Instant::now();
        let mut faults = Vec::new();
        for (slot, at) in self.dns.sockets.iter_mut().zip(wanted) {
            if slot.is_some() {
                continue;
            }
            match bind(*at).and_then(|socket| Ok((socket.local_addr()?, socket))) {
                Ok((bound, socket)) => {
                    tracing::info!(at = %bound, "DNS responder bound");
                    *slot = Some(Responder { socket, at: bound });
                }
                Err(error) => {
                    let text = chain(&error).to_string();
                    let holder = match (error.kind(), *at) {
                        (io::ErrorKind::AddrInUse, SocketAddr::V6(at)) => {
                            Some(match transport::udp_holder_of(at).await {
                                crate::handover::Holder::Own => "a socket of the agent's own uid".to_owned(),
                                crate::handover::Holder::Other { uid } => format!("uid {uid}"),
                                crate::handover::Holder::Unseen => "unknown".to_owned(),
                            })
                        }
                        _ => None,
                    };
                    if error.kind() == io::ErrorKind::AddrNotAvailable {
                        self.rebuild_at = self.rebuild_at.min(now + RETRY_AFTER_FAILURE);
                    }
                    faults.push(BindFault {
                        at: *at,
                        error: text,
                        holder,
                    });
                }
            }
        }
        for fault in &faults {
            if !self.dns.faults.contains(fault) {
                tracing::warn!(
                    at = %fault.at,
                    error = fault.error,
                    holder = fault.holder.as_deref().unwrap_or("-"),
                    "DNS responder not bound: no mesh names on this address; tried again at each rebuild"
                );
            }
        }
        self.dns.faults = faults;
    }

    /// Closes the sockets: the netmap, the zone or the addresses they were bound for are gone.
    fn close_dns(&mut self) {
        let mut closed = false;
        for slot in &mut self.dns.sockets {
            closed |= slot.take().is_some();
        }
        if closed {
            tracing::info!("DNS responder closed");
        }
        self.dns.faults.clear();
    }

    /// Brings systemd-resolved to the sockets: sets `hpk0`'s settings when they changed or the last attempt
    /// failed, and reverts them once no socket is bound.
    async fn follow_resolver(&mut self) {
        let Some(resolvectl) = self.dns.resolvectl.clone() else {
            return;
        };
        let link = DeviceId::Mesh.interface();
        let servers: Vec<SocketAddr> = self
            .dns
            .sockets
            .iter()
            .flatten()
            .map(|responder| responder.at)
            .collect();
        let wanted = self
            .dns
            .zone
            .as_ref()
            .filter(|_| !servers.is_empty())
            .map(|zone| LinkDns {
                servers,
                domains: zone.routing_domains(),
                ifindex: match self.dns.mode {
                    DnsMode::Devices => transport::interface_index(link),
                    DnsMode::Given(_) => None,
                },
            });
        let Some(wanted) = wanted else {
            if matches!(self.dns.resolver, Resolver::Set { .. } | Resolver::Failed { .. }) {
                self.revert_resolver(&resolvectl).await;
            }
            return;
        };
        if matches!(&self.dns.resolver, Resolver::Set { link, .. } if *link == wanted) {
            return;
        }
        if !resolvectl.resolved_present().await {
            if self.dns.resolver != Resolver::Absent {
                tracing::info!(
                    dir = %resolvectl.runtime_dir().display(),
                    "no systemd-resolved on this host: mesh names are answered on the app addresses, but \
                     the host's resolver does not ask for them"
                );
            }
            self.dns.resolver = Resolver::Absent;
            return;
        }
        let at = self.wall();
        match resolvectl.set(link, &wanted.servers, &wanted.domains).await {
            Ok(()) => {
                tracing::info!(
                    link,
                    servers = ?wanted.servers,
                    domains = wanted.domains.len(),
                    "systemd-resolved sends the mesh's names to the responder"
                );
                self.dns.resolver = Resolver::Set { link: wanted, at };
            }
            Err(error) => {
                let text = chain(&error).to_string();
                let repeated = matches!(&self.dns.resolver, Resolver::Failed { error, .. } if *error == text);
                if !repeated {
                    tracing::warn!(
                        link,
                        error = text,
                        "systemd-resolved not set; tried again at each rebuild"
                    );
                }
                self.dns.resolver = Resolver::Failed {
                    link: wanted,
                    error: text,
                    at,
                };
            }
        }
    }

    /// `resolvectl revert hpk0`, after which nothing of the agent's is in systemd-resolved.
    async fn revert_resolver(&mut self, resolvectl: &Resolvectl) {
        let link = DeviceId::Mesh.interface();
        match resolvectl.revert(link).await {
            Ok(()) => {
                tracing::info!(link, "systemd-resolved reverted");
                self.dns.resolver = Resolver::Off;
            }
            Err(error) => {
                let text = chain(&error).to_string();
                tracing::warn!(link, error = text, "systemd-resolved not reverted");
                let at = self.wall();
                let link = match &self.dns.resolver {
                    Resolver::Set { link, .. } | Resolver::Failed { link, .. } => link.clone(),
                    Resolver::Unmanaged | Resolver::Off | Resolver::Absent => return,
                };
                self.dns.resolver = Resolver::Failed {
                    link,
                    error: text,
                    at,
                };
            }
        }
    }

    /// When the agent stops: the sockets close, and systemd-resolved is reverted (DESIGN.md section 7.4).
    pub(super) async fn dns_stop(&mut self) {
        self.close_dns();
        if let Some(resolvectl) = self.dns.resolvectl.clone()
            && matches!(self.dns.resolver, Resolver::Set { .. } | Resolver::Failed { .. })
        {
            self.revert_resolver(&resolvectl).await;
        }
    }

    /// Answers one datagram, without waiting: a reply the socket cannot take now is lost, as on the wire.
    pub(super) fn on_dns(&mut self, event: DnsEvent) {
        let DnsEvent { index, result } = event;
        let (len, from) = match result {
            Ok(received) => received,
            Err(error) => {
                tracing::debug!(error = %chain(&error), "DNS responder: receive failed");
                return;
            }
        };
        let counters = &mut self.dns.counters;
        counters.queries = counters.queries.saturating_add(1);
        let (Some(zone), Some(responder), Some(buffer)) = (
            self.dns.zone.as_ref(),
            self.dns.sockets.get(index).and_then(Option::as_ref),
            self.dns.buffers.get(index),
        ) else {
            return;
        };
        let datagram = buffer.get(..len).unwrap_or_default();
        let answer = match zone.respond(datagram, &mut self.dns.out) {
            Ok(answer) => answer,
            Err(error) => {
                counters.dropped = counters.dropped.saturating_add(1);
                tracing::debug!(%from, error = %error, "DNS datagram dropped");
                return;
            }
        };
        let count = match answer {
            Answer::Record => &mut counters.records,
            Answer::NoData => &mut counters.no_data,
            Answer::NxDomain => &mut counters.nxdomain,
            Answer::Refused => &mut counters.refused,
            Answer::NotImplemented | Answer::BadVersion | Answer::Malformed(_) => &mut counters.malformed,
        };
        *count = count.saturating_add(1);
        // Straight to the non-blocking socket, as the in-band socket sends (`crate::peers`).
        let sent = rustix::net::sendto(
            &responder.socket,
            &self.dns.out,
            rustix::net::SendFlags::empty(),
            &from,
        );
        match sent {
            Ok(_) => tracing::trace!(%from, ?answer, "DNS answer sent"),
            Err(error) => {
                counters.send_errors = counters.send_errors.saturating_add(1);
                tracing::debug!(%from, error = %error, "DNS answer not sent");
            }
        }
    }

    /// What `status` shows of the responder and of systemd-resolved.
    pub(super) fn dns_view(&self) -> DnsView<'_> {
        DnsView {
            zone: self.dns.zone.as_ref(),
            listen: self
                .dns
                .sockets
                .iter()
                .flatten()
                .map(|responder| responder.at)
                .collect(),
            faults: &self.dns.faults,
            resolver: match &self.dns.resolver {
                Resolver::Unmanaged => ResolverView::Unmanaged,
                Resolver::Off => ResolverView::Off,
                Resolver::Absent => ResolverView::Absent,
                Resolver::Set { link, at } => ResolverView::Set { link, at: *at },
                Resolver::Failed { link, error, at } => ResolverView::Failed { link, error, at: *at },
            },
            counters: self.dns.counters,
        }
    }
}
