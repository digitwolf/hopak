//! The Linux host over rtnetlink: the interfaces' MTU, up flag and addresses, and the routes of the main
//! table (DESIGN.md sections 7.1, 7.3 and 11.1); and, through [`LinuxHost`], the filter and the forwarding
//! flags beside them, with the uplinks of an internet exit and their table (section 9.2, row 138).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::TryStreamExt;
use hopak_core::defense::NotrackPolicy;
use hopak_core::path::LocalNet;
use hopak_core::{DeviceId, IpNet};
use hopak_proto::{AddressPlan, chain};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope,
};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
    RouteType,
};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

use crate::doctor::{UfwStatus, resolve_notrack_ports};
use crate::error::{EACCES, EEXIST, ENODEV, EPERM, HostError, NetlinkError, NftError, Step};
use crate::filter::{FilterScript, public_v4_prefixes};
use crate::filter_defense::defense_teardown_script;
use crate::filter_edge::{EdgeFilterScript, edge_teardown_script};
use crate::forwarding::{FlagChange, Forwarding};
use crate::monitor::read_local_net;
use crate::nft::Nft;
use crate::nft_batch::{DEFAULT_TABLE_NAME, chain_exists};
use crate::pin::{PinError, PinHandle};
use crate::plan::{self, InterfaceAddress, RouteSpec};
use crate::policy_route::{
    EdgeRouteTarget, apply_edge_policy_routes, configure_ext_link_addrs, delete_link_by_name,
    teardown_edge_policy_routes,
};
use crate::probe::{Proc, read_ufw_status};
use crate::state::HostState;
use crate::uplink::{EXIT_TABLE, IfName, UplinkChange, Uplinks, exit_table_text};

/// The route protocol number under which this agent adds its routes to the main table (DESIGN.md section
/// 7.3), so that it removes its own routes and no others. 87 is in no list of `/usr/share/iproute2/rt_protos`
/// on this machine; `ip route show proto 87` lists the routes.
pub const ROUTE_PROTOCOL: u8 = 87;

/// How long the kernel may take to answer one netlink request.
pub(crate) const NETLINK_TIMEOUT: Duration = Duration::from_secs(5);

/// What one [`LinuxHost::apply`] changed. Empty when the host already held the state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// Interfaces that were down and were brought up.
    pub brought_up: Vec<DeviceId>,
    /// Addresses added and removed, in the order of the changes.
    pub addresses: Vec<AddressChange>,
    /// Routes added, replaced and removed, in the order of the changes.
    pub routes: Vec<RouteChange>,
    /// Whether table `inet hopak` was replaced.
    pub filter_replaced: bool,
    /// Whether table `inet hopak` was removed, by [`LinuxHost::withdraw`].
    pub filter_removed: bool,
    /// Forwarding flags set, set again after a reset, cleared, and turned off while no table of the agent's
    /// is in force, in the order of the writes. A flag that could not be read or written is not here but in
    /// [`LinuxHost::forwarding`].
    pub forwarding: Vec<FlagChange>,
    /// Uplink flags set, set again after a reset, cleared, turned off, and given up, in the order of the
    /// changes (DESIGN.md section 9.2, row 138). What could not be read or written is in
    /// [`LinuxHost::uplinks`].
    pub uplinks: Vec<UplinkChange>,
    /// Table `inet hopak-exit` loaded or removed, in the order of the changes.
    pub exit_table: Vec<ExitTableChange>,
}

impl ApplyReport {
    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.brought_up.is_empty()
            && self.addresses.is_empty()
            && self.routes.is_empty()
            && !self.filter_replaced
            && !self.filter_removed
            && self.forwarding.is_empty()
            && self.uplinks.is_empty()
            && self.exit_table.is_empty()
    }
}

/// A change of table `inet hopak-exit` (DESIGN.md section 8.3, row 138).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitTableChange {
    /// The table was loaded, because the uplink flags the agent owns, or is about to own, changed, or the
    /// table was missing from the ruleset.
    Loaded,
    /// The table was removed: the agent owns no uplink flag any more.
    Removed,
}

/// An address change on an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressChange {
    /// The address was added.
    Added(DeviceId, InterfaceAddress),
    /// The address was removed.
    Removed(DeviceId, InterfaceAddress),
}

/// A route change in the main table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteChange {
    /// A route to the destination was added.
    Added(IpNet),
    /// This agent's route to the destination was replaced in place.
    Replaced(IpNet),
    /// This agent's route to the destination was removed.
    Removed(IpNet),
}

/// The Linux host: `HostNet` of DESIGN.md section 12.2 for the agent.
///
/// It configures interfaces that exist; creating and removing the WireGuard devices is the kernel
/// backend's work. Every change is a difference against what the kernel holds when [`Self::apply`] is
/// called, so the agent can start beside a host configured by an earlier run, or by a run that crashed
/// half-way, and converge without flushing anything.
#[derive(Debug)]
pub struct LinuxHost {
    handle: Handle,
    nft: Nft,
    /// The text of the table known to be in force, if one of the agent's is.
    filter: Option<FilterScript>,
    /// Where the forwarding flags are read and written: `/proc`, or a test's directory.
    proc: Proc,
    forwarding: Forwarding,
    /// The interface index of each device at the last apply that found it: one that changed was deleted and
    /// created again in between.
    indexes: BTreeMap<DeviceId, u32>,
    /// The uplink flags of an internet exit, the record of those the agent owns, and the exit table.
    uplinks: Uplinks,
    /// Lazy `NETLINK_NETFILTER` handle for `@pinned` updates (DESIGN.md section 6.4).
    pin: Option<PinHandle>,
    /// Whether the currently applied `inet hopak` table carries UDP defense chains (`None` before first
    /// inspection or after withdrawal/forget, so leftover defense chains from a previous run are torn down).
    defense_installed: Option<bool>,
    /// Cached probe of whether `nfnetlink_log` group 88 is accepted by this kernel (`Some(false)` degrades
    /// cleanly by omitting `log group 88` while keeping enforcement and `NFT_MSG_GETOBJ` counters active).
    nflog_available: Option<bool>,
}

impl LinuxHost {
    /// Opens a netlink socket in the current network namespace.
    ///
    /// The second value is the connection, which must be spawned on the runtime before the host is used,
    /// and runs until the host and every clone of its handle are dropped:
    ///
    /// ```no_run
    /// # async fn run() -> Result<(), hopak_host::HostError> {
    /// let (host, connection) = hopak_host::LinuxHost::connect(hopak_host::Nft::default())?;
    /// let task = tokio::spawn(connection);
    /// # drop((host, task));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`HostError::Connect`] if the socket cannot be opened.
    pub fn connect(nft: Nft) -> Result<(Self, impl Future<Output = ()> + Send + 'static), HostError> {
        let (connection, handle, _) =
            rtnetlink::new_connection().map_err(|source| HostError::Connect { source })?;
        let host = Self {
            handle,
            nft,
            filter: None,
            proc: Proc::default(),
            forwarding: Forwarding::default(),
            indexes: BTreeMap::new(),
            uplinks: Uplinks::default(),
            pin: None,
            defense_installed: None,
            nflog_available: None,
        };
        Ok((host, connection))
    }

    /// Reads and writes the forwarding flags under `proc` in place of `/proc`: for a test that gives the
    /// host a directory of its own.
    #[must_use]
    pub fn with_proc(mut self, proc: Proc) -> Self {
        self.proc = proc;
        self
    }

    /// Keeps the ownership of uplink flags in the record file at `path`, normally
    /// `/var/lib/hopak/uplink-forwarding` (DESIGN.md section 9.2, row 138), and reads it now, so that the
    /// first apply clears a flag a grant turned off while the agent was stopped. A host without a record
    /// file writes no uplink flag: [`UplinkFault::NoRecord`](crate::UplinkFault::NoRecord).
    ///
    /// Blocking: it reads the file, of a few hundred bytes at most. The agent builds its host before its
    /// runtime serves anything, as it reads its other files.
    #[must_use]
    pub fn with_uplink_record(mut self, path: impl Into<PathBuf>) -> Self {
        self.uplinks = Uplinks::load(path);
        for fault in self.uplinks.faults() {
            tracing::warn!(
                error = %chain(fault),
                "the uplinks' ownership record was not read: nothing it lists is owned"
            );
        }
        self
    }

    /// The forwarding flags as this host keeps them: which it keeps on, which it could not bring to their
    /// value, whether the kernel lacks `force_forwarding`, and how often one was reset behind it
    /// (DESIGN.md section 6.7).
    #[inline]
    pub fn forwarding(&self) -> &Forwarding {
        &self.forwarding
    }

    /// The uplink flags of the internet exit as this host keeps them: which it owns, which it found on, what
    /// could not be read or written, and how often an owned one was reset behind it (DESIGN.md section 9.2,
    /// row 138).
    #[inline]
    pub fn uplinks(&self) -> &Uplinks {
        &self.uplinks
    }

    /// Whether the kernel accepted `nfnetlink_log` group 88 on the last defense filter apply (`None`
    /// before a defense filter with `nflog` has been applied, `Some(false)` when degraded cleanly).
    #[inline]
    pub fn nflog_available(&self) -> Option<bool> {
        self.nflog_available
    }

    /// Resolves which active outer UDP tunnel ports may safely enter `@defense_notrack_ports` under
    /// `policy` (`designs/udp-port-defense-firewall.md` §1.5, §3.2).
    ///
    /// Under [`NotrackPolicy::Auto`], inspects `ufw status`: if `ufw` is active, only ports with an
    /// unrestricted allow rule (`ALLOW`/`ALLOW IN` from `Anywhere`) receive `notrack`, preventing
    /// outbound-initiated replies on NAT-ed hosts from being dropped as `UNTRACKED`. If `ufw` is
    /// unreadable, fails safe and returns an empty list.
    pub async fn detect_notrack_ports(policy: NotrackPolicy, active_ports: &[u16]) -> Vec<u16> {
        match policy {
            NotrackPolicy::Always | NotrackPolicy::Never => {
                resolve_notrack_ports(policy, active_ports, &UfwStatus::NotInstalled)
            }
            NotrackPolicy::Auto => {
                let ufw = read_ufw_status(Path::new("ufw"))
                    .await
                    .unwrap_or(UfwStatus::Unreadable);
                resolve_notrack_ports(policy, active_ports, &ufw)
            }
        }
    }

    /// Brings the host to `state`: the interfaces up, their addresses, the routes of this agent in the main
    /// table, table `inet hopak`, and the forwarding flags.
    ///
    /// The kernel backend creates the links down, with their MTU, and configures their peers first
    /// (DESIGN.md section 5.2, "Creation"); the driver calls this afterwards, which brings them up. The
    /// order inside is the one that never leaves a needed thing missing: interfaces first, then addresses
    /// (new ones before old ones go), then routes (new and replaced ones before stale ones go; a spoke
    /// route's `src` needs the address in place), then the filter. The filter is replaced on the first
    /// call, whenever its text changes, and whenever table `inet hopak` is missing from the ruleset, as
    /// after `nft flush ruleset`; otherwise it is left alone, so the pinned set keeps its elements.
    ///
    /// Whether a table of this agent's is still in force is checked first, with `nft list`, before the
    /// interfaces are read. While none is known to be (at the first call, after [`Self::withdraw`] and
    /// [`Self::forget_filter`], and when the table is missing or `nft list` fails), the filter goes first
    /// instead, after the interfaces are read and before any is brought up or given an address or route:
    /// ufw's `allow in on hpk0` would pass everything the table drops in between, and a failure to write it
    /// leaves the interfaces as they were. The script names interfaces and addresses as text, so it needs
    /// none of them in place.
    ///
    /// The forwarding flags are steps of their own, around the rest (DESIGN.md sections 6.7 and 9.2;
    /// [`crate::Forwarding`] has the rules). A flag that an earlier state of this run wanted and `state`
    /// does not is cleared first, before anything else changes and whatever fails below, so that no flag
    /// outlives the role that wanted it. A flag that `state` wants is set last, and only while its own table
    /// is in force, as this call listed or wrote it, whose forward chain decides what passes; that holds
    /// after a failure further on too, once the table was written first. While no table of the agent's is
    /// known to be in force when the call ends, the flags it keeps are turned off instead, and set again by
    /// the first call that has the table in force. Each flag is read first and written only if it differs.
    /// A flag that cannot be read or written stops nothing: it is a fault in [`Self::forwarding`], logged
    /// when it starts, and tried again by the next call.
    ///
    /// The uplink flags of an internet exit ([`HostState::uplinks`]) follow the forwarding flags, under rules
    /// of their own (DESIGN.md section 9.2, row 138; [`Uplinks`] has them): owned flags that `state` does not
    /// want are cleared first, with table `inet hopak-exit` and the ownership record brought to what is
    /// still owned; wanted ones that read 0 are written last, after the forwarding flags, only while the
    /// state's table is in force and the kernel does not refuse the gateway's flags, and only once the
    /// record lists them and table `inet hopak-exit` names them, which every such call checks is in the
    /// ruleset; while no table of the agent's is in force, owned ones are turned off. While the state's
    /// uplinks are not known ([`HostState::with_uplinks_unknown`]), or the host's interfaces cannot be read,
    /// no uplink flag is cleared or written: the owned ones stay as they are, and table `inet hopak-exit`
    /// is still checked for them and loaded again; while it cannot be, or no table of the agent's is in
    /// force, they are turned off. A state that wants no uplink, on a host that owns, records and finds on
    /// none and knows of no exit table, makes no call for them.
    ///
    /// # Errors
    ///
    /// [`HostError::LinkMissing`] for an interface that does not exist, before any address, route or table
    /// changes; [`HostError::Ipv6Disabled`], [`HostError::RouteTaken`], [`HostError::Permission`], and the
    /// netlink and `nft` failures. A failure stops the call where it happened; calling again with the same
    /// state continues from there. The forwarding flags give no error.
    pub async fn apply(&mut self, state: &HostState) -> Result<ApplyReport, HostError> {
        let mut report = ApplyReport::default();
        if !(state.forwarding().is_empty() && self.forwarding.is_idle()) {
            let wanted = state.forwarding().to_vec();
            self.forwarding_step(
                move |forwarding, proc| forwarding.clear(proc, &wanted),
                &mut report,
            )
            .await;
        }
        // The uplink steps run while an exit wants an uplink or the agent may own one, and read the
        // interfaces by name first; `None` from a read that failed. While the interfaces or the uplinks are
        // not known, no flag is cleared or written: those owned stay as they are, under the exit table.
        let links = if state.uplinks().is_empty() && self.uplinks.is_idle() {
            None
        } else {
            self.uplink_links().await
        };
        let uplinks_known = !state.uplinks_unknown();
        if let Some(links) = &links
            && uplinks_known
        {
            self.uplink_clear(state.uplinks(), links, &mut report).await;
        }
        let configured = self.configure(state, &mut report).await;
        // `configure` lists the table before anything else, so a filter it leaves behind is one this call
        // found in the ruleset or wrote.
        match &self.filter {
            Some(filter) if filter == state.filter() => {
                let wanted = state.forwarding().to_vec();
                self.forwarding_step(move |forwarding, proc| forwarding.set(proc, &wanted), &mut report)
                    .await;
                match &links {
                    // Last, and not on a kernel that refuses the gateway's flags (DESIGN.md section 9.2).
                    Some(links) if uplinks_known => {
                        if !state.uplinks().is_empty() && self.forwarding.refused().is_none() {
                            self.uplink_set(state.uplinks(), links, &mut report).await;
                        }
                    }
                    links => {
                        if !self.uplinks.is_idle() {
                            self.uplink_hold(links.as_ref(), &mut report).await;
                        }
                    }
                }
            }
            None => {
                if self.forwarding.kept().next().is_some() {
                    self.forwarding_step(Forwarding::suspend, &mut report).await;
                }
                if !self.uplinks.is_idle() {
                    self.uplink_suspend(links.as_ref(), &mut report).await;
                }
            }
            // The table of an earlier state is in force: the flags stay as that state left them.
            Some(_) => {}
        }
        configured.map(|()| report)
    }

    /// Everything [`Self::apply`] does but the forwarding flags, in its order.
    async fn configure(&mut self, state: &HostState, report: &mut ApplyReport) -> Result<(), HostError> {
        // Whether a table of the agent's is still in force, before anything else: a failure further on must
        // not leave the call trusting a table that `nft flush ruleset` removed (row 97).
        let (filter_first, listed_table) = match &self.filter {
            None => (true, None),
            Some(_) => match self.nft.list_table().await {
                Ok(Some(listed)) => (false, Some(listed)),
                Ok(None) => (true, None),
                Err(error) => {
                    // Whether the table is still in force is unknown: the next call writes it first.
                    self.filter = None;
                    return Err(error.into());
                }
            },
        };
        if filter_first {
            // Until it is written again, no table of the agent's is known to be in force.
            self.filter = None;
        }
        let mut found = Vec::with_capacity(state.links().len());
        for link in state.links() {
            let device = link.device();
            let Some(message) = self.find_link(device).await? else {
                return Err(HostError::LinkMissing { device });
            };
            found.push((device, message));
        }
        for (device, message) in &found {
            let index = message.header.index;
            if self
                .indexes
                .insert(*device, index)
                .is_some_and(|seen| seen != index)
            {
                // Deleted and created again since the last call: its flags start from `default`.
                self.forwarding.forget_on(*device);
            }
        }
        if filter_first {
            self.replace_filter(state, listed_table.as_deref(), report)
                .await?;
        }
        let mut indexes = BTreeMap::new();
        for (device, message) in &found {
            indexes.insert(*device, message.header.index);
            if self.bring_up(*device, message).await? {
                report.brought_up.push(*device);
            }
        }
        let addresses: Vec<(DeviceId, InterfaceAddress)> = state
            .links()
            .iter()
            .flat_map(|link| {
                link.addresses()
                    .iter()
                    .map(|net| (link.device(), InterfaceAddress::from(*net)))
            })
            .collect();
        self.addresses(&indexes, &addresses, report).await?;
        let routes: Vec<RouteSpec> = state.route_specs().collect();
        self.routes(&indexes, &routes, report).await?;
        // A table of ours with another text is in force: it is replaced last, as the order above wants.
        if !filter_first && self.filter.as_ref() != Some(state.filter()) {
            self.replace_filter(state, listed_table.as_deref(), report)
                .await?;
        }
        Ok(())
    }

    /// Runs one step on the forwarding flags, such as [`Forwarding::clear`], [`Forwarding::set`] or
    /// [`Forwarding::suspend`], on a blocking thread: the flags are files under `/proc/sys`, and a write may
    /// wait for the kernel's routing lock. Logs what changed, the faults that are new, and a refusal that is
    /// new.
    async fn forwarding_step(
        &mut self,
        step: impl FnOnce(&mut Forwarding, &Proc) -> Vec<FlagChange> + Send + 'static,
        report: &mut ApplyReport,
    ) {
        let proc = self.proc.clone();
        let mut forwarding = std::mem::take(&mut self.forwarding);
        let faulty = forwarding.fault_flags();
        let refused = forwarding.refused();
        let ran = tokio::task::spawn_blocking(move || {
            let changes = step(&mut forwarding, &proc);
            (forwarding, changes)
        })
        .await;
        let (forwarding, changes) = match ran {
            Ok(ran) => ran,
            Err(error) => {
                // Only a panic, which aborts a release build, or a runtime that shuts down gets here.
                tracing::error!(
                    error = %chain(&error),
                    "the forwarding flags were not read; what the agent kept of them is forgotten"
                );
                return;
            }
        };
        for change in &changes {
            match change {
                FlagChange::Set(flag) => tracing::info!(%flag, "forwarding flag set"),
                FlagChange::Reset(flag) => {
                    tracing::warn!(%flag, "forwarding flag was reset behind the agent; set again");
                }
                FlagChange::Cleared(flag) => {
                    tracing::info!(%flag, "forwarding flag cleared: no role of this node needs it");
                }
                FlagChange::Suspended(flag) => {
                    tracing::warn!(
                        %flag,
                        "forwarding flag turned off while no table of the agent's is in force; it goes on \
                         again with the table"
                    );
                }
            }
        }
        for fault in forwarding
            .faults()
            .filter(|fault| !faulty.contains(&fault.flag()))
        {
            tracing::warn!(error = %chain(fault), "forwarding flag not brought to its value; trying again");
        }
        if forwarding.refused() != refused
            && let Some(flag) = forwarding.refused()
        {
            tracing::error!(
                %flag,
                "the kernel has no force_forwarding, which Linux 6.17 added: the agent sets no forwarding \
                 flag for the gateway role, and what is forwarded follows the host's own switches"
            );
        }
        self.forwarding = forwarding;
        report.forwarding.extend(changes);
    }

    /// The host's interfaces by name, as the uplink steps compare them: `None`, logged, if they cannot be
    /// read, and the uplink steps of this call are skipped. Names that are no [`IfName`] are left out: no
    /// uplink has them.
    async fn uplink_links(&self) -> Option<BTreeMap<IfName, u32>> {
        match self.links().await {
            Ok(links) => Some(
                links
                    .iter()
                    .filter_map(|link| Some((IfName::new(link_name(link)?).ok()?, link.header.index)))
                    .collect(),
            ),
            Err(error) => {
                tracing::warn!(
                    error = %chain(&error),
                    "the interfaces were not read: the uplink flags wait for the next apply"
                );
                None
            }
        }
    }

    /// Every interface of the host.
    async fn links(&self) -> Result<Vec<LinkMessage>, HostError> {
        bounded(Step::ReadLinks, self.handle.link().get().execute().try_collect()).await
    }

    /// Clears the owned uplink flags that `wanted` lacks ([`Uplinks::clear`]), then brings the exit table and
    /// the record to what is still owned.
    async fn uplink_clear(
        &mut self,
        wanted: &[IfName],
        links: &BTreeMap<IfName, u32>,
        report: &mut ApplyReport,
    ) {
        let wanted_none = wanted.is_empty();
        let (wanted, links) = (wanted.to_vec(), links.clone());
        let Some(changes) = self
            .uplink_step(move |uplinks, proc| uplinks.clear(proc, &wanted, &links))
            .await
        else {
            return;
        };
        uplinks_changed(changes, report);
        // With no uplink wanted, a fault of an earlier load is over once the table is gone.
        if self.settle_uplinks(report).await && wanted_none {
            self.uplinks.table_settled();
        }
    }

    /// Sets the wanted uplink flags that read 0, the last step of an apply: the record lists them first,
    /// then table `inet hopak-exit` naming them is loaded, or found in the ruleset, and only then are they
    /// written. While the table cannot be loaded, the owned flags are off and none is written; while the
    /// record cannot be written, none is written.
    async fn uplink_set(
        &mut self,
        wanted: &[IfName],
        links: &BTreeMap<IfName, u32>,
        report: &mut ApplyReport,
    ) {
        let (wanted, read) = (wanted.to_vec(), links.clone());
        let Some(plan) = self
            .uplink_step(move |uplinks, proc| uplinks.plan(proc, &wanted, &read))
            .await
        else {
            return;
        };
        let planned: Vec<(IfName, u32)> = plan.writes().collect();
        let recorded = planned.is_empty()
            || self
                .uplink_step(move |uplinks, proc| uplinks.record(proc, planned))
                .await
                .unwrap_or(false);
        let table = if recorded {
            self.uplinks.table_wanted(&plan)
        } else {
            self.uplinks.owned().collect()
        };
        let in_force = self.exit_table_to(&table, true, report).await;
        if in_force {
            self.uplinks.table_settled();
        } else {
            let links = links.clone();
            if let Some(changes) = self
                .uplink_step(move |uplinks, proc| uplinks.suspend(proc, &links))
                .await
            {
                uplinks_changed(changes, report);
            }
        }
        let ready = recorded && in_force;
        if let Some(changes) = self
            .uplink_step(move |uplinks, proc| uplinks.commit(proc, plan, ready))
            .await
        {
            uplinks_changed(changes, report);
        }
        self.settle_uplinks(report).await;
    }

    /// Keeps the owned uplink flags as they are while the uplinks or the interfaces are not known (`links`
    /// is `None` if the interfaces could not be read): none is written or cleared, and table
    /// `inet hopak-exit` is checked, as at a set step, and loaded again if `nft list` no longer finds it,
    /// as after `nft flush ruleset`. While it cannot be, the owned flags go off ([`Self::uplink_suspend`]).
    async fn uplink_hold(&mut self, links: Option<&BTreeMap<IfName, u32>>, report: &mut ApplyReport) {
        // A record read at start is compared with this boot first, so that the flags owned are known.
        if self.uplink_step(Uplinks::reconcile).await.is_none() {
            return;
        }
        let owned: BTreeSet<IfName> = self.uplinks.owned().collect();
        if self.exit_table_to(&owned, true, report).await {
            self.uplinks.table_settled();
        } else {
            self.uplink_suspend(links, report).await;
        }
    }

    /// Turns the owned uplink flags off while no table of the agent's is in force ([`Uplinks::suspend`]),
    /// or without `links`, the interfaces, each on the interface it was written on
    /// ([`Uplinks::suspend_unread`]); then removes the exit table and writes the record.
    async fn uplink_suspend(&mut self, links: Option<&BTreeMap<IfName, u32>>, report: &mut ApplyReport) {
        let links = links.cloned();
        if let Some(changes) = self
            .uplink_step(move |uplinks, proc| match &links {
                Some(links) => uplinks.suspend(proc, links),
                None => uplinks.suspend_unread(proc),
            })
            .await
        {
            uplinks_changed(changes, report);
        }
        self.settle_uplinks(report).await;
    }

    /// Brings table `inet hopak-exit`, then the ownership record, to the uplink flags owned now. In this
    /// order a crash between the two leaves a record that lists more than is owned, which the next run reads
    /// and settles, never an exit table that no record accounts for. While the table cannot be brought to
    /// them, the record is left as it is: it may still name a flag the table names, and a restart before
    /// the next try then removes or loads the table again ([`Uplinks::load`]).
    /// `true` if the exit table names the flags owned now.
    async fn settle_uplinks(&mut self, report: &mut ApplyReport) -> bool {
        let owned: BTreeSet<IfName> = self.uplinks.owned().collect();
        let settled = self.exit_table_to(&owned, false, report).await;
        if settled {
            self.uplink_step(|uplinks, proc| uplinks.record(proc, [])).await;
        }
        settled
    }

    /// Brings table `inet hopak-exit` to `uplinks`: loaded when it names others or may be missing, and,
    /// with `check`, when `nft list` no longer finds it, as after `nft flush ruleset`; deleted when
    /// `uplinks` is empty. `true` if it now names `uplinks`, or is not in the ruleset for none. A failure
    /// is a fault of [`Self::uplinks`], logged when it starts.
    async fn exit_table_to(
        &mut self,
        uplinks: &BTreeSet<IfName>,
        check: bool,
        report: &mut ApplyReport,
    ) -> bool {
        let known = self.uplinks.table_names();
        if uplinks.is_empty() {
            if known.as_ref().is_some_and(BTreeSet::is_empty) {
                return true;
            }
            return match self.nft.delete(EXIT_TABLE).await {
                Ok(removed) => {
                    self.uplinks.table_is(BTreeSet::new());
                    if removed {
                        report.exit_table.push(ExitTableChange::Removed);
                        tracing::info!(table = EXIT_TABLE, "exit table removed");
                    }
                    true
                }
                Err(error) => {
                    self.exit_table_failed(error);
                    false
                }
            };
        }
        if known.as_ref() == Some(uplinks) {
            if !check {
                return true;
            }
            match self.nft.list(EXIT_TABLE).await {
                Ok(Some(_)) => return true,
                Ok(None) => {
                    tracing::warn!(table = EXIT_TABLE, "the exit table is missing; loading it again");
                }
                Err(error) => {
                    self.exit_table_failed(error);
                    return false;
                }
            }
        }
        match self.nft.load(&exit_table_text(uplinks)).await {
            Ok(()) => {
                self.uplinks.table_is(uplinks.clone());
                report.exit_table.push(ExitTableChange::Loaded);
                tracing::info!(table = EXIT_TABLE, uplinks = ?uplinks, "exit table loaded");
                true
            }
            Err(error) => {
                self.exit_table_failed(error);
                false
            }
        }
    }

    /// Notes a failed `nft` call about the exit table, and logs it if the last one did not fail.
    fn exit_table_failed(&mut self, error: NftError) {
        if !self.uplinks.table_faulty() {
            tracing::warn!(
                error = %chain(&error),
                table = EXIT_TABLE,
                "the exit table could not be brought to the uplinks; the agent's uplink flags stay off, \
                 trying again"
            );
        }
        self.uplinks.table_failed(error);
    }

    /// Runs one step on the uplink flags and the record on a blocking thread, as [`Self::forwarding_step`]
    /// does, and logs the faults that are new.
    async fn uplink_step<T: Send + 'static>(
        &mut self,
        step: impl FnOnce(&mut Uplinks, &Proc) -> T + Send + 'static,
    ) -> Option<T> {
        let proc = self.proc.clone();
        let forgotten = self.uplinks.forgotten();
        let mut uplinks = std::mem::replace(&mut self.uplinks, forgotten);
        let faulty = uplinks.fault_keys();
        let ran = tokio::task::spawn_blocking(move || {
            let out = step(&mut uplinks, &proc);
            (uplinks, out)
        })
        .await;
        match ran {
            Ok((uplinks, out)) => {
                for fault in uplinks.faults().filter(|fault| !faulty.contains(&fault.key())) {
                    tracing::warn!(error = %chain(fault), "uplink flag not brought to its value; retrying");
                }
                self.uplinks = uplinks;
                Some(out)
            }
            Err(error) => {
                // Only a panic, which aborts a release build, or a runtime that shuts down gets here.
                tracing::error!(
                    error = %chain(&error),
                    "the uplink flags were not read; what the agent kept of them is forgotten"
                );
                None
            }
        }
    }

    /// Writes the filter of `state` as table `inet hopak`, in one transaction, and remembers its text.
    ///
    /// [`Self::apply`] calls it when no table of ours is in force or one with another text is. The same text
    /// is not written again, which would empty the pinned set, but a table that is gone is: `nft flush
    /// ruleset`, which a restart of `nftables.service` runs, removes it, and ufw's `allow in on hpk0` would
    /// then pass everything the table drops.
    ///
    /// When `state` disables UDP defense (or is a bootstrap state) and the live kernel table holds leftover
    /// defense chains/sets from an earlier run, a one-shot atomic teardown removes only the defense objects
    /// before loading the clean table so `@pinned` survives untouched (§3.2 Note 3). When `nfnetlink_log`
    /// is missing from the kernel (`ENOENT` on `log group 88`), retries without `nflog` lines while keeping
    /// full kernel enforcement and `NFT_MSG_GETOBJ` counters active (§3.2 Note 5).
    async fn replace_filter(
        &mut self,
        state: &HostState,
        listed: Option<&str>,
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        if !state.has_defense() && self.defense_installed != Some(false) {
            let owned_listing = if listed.is_some() {
                None
            } else {
                // Check over direct NETLINK_NETFILTER first so non-defense hosts make zero extra `nft`
                // subprocess calls; only call `nft list table` when a leftover `raw_prerouting` chain
                // actually exists (e.g. after restarting with `defense = off`).
                let has_leftover = self.defense_installed == Some(true)
                    || chain_exists(DEFAULT_TABLE_NAME, "raw_prerouting")
                        .await
                        .unwrap_or(false);
                if has_leftover {
                    self.nft.list_table().await?
                } else {
                    None
                }
            };
            let live = listed.or(owned_listing.as_deref());
            if let Some(text) = live
                && let Some(teardown) = defense_teardown_script(text)
            {
                self.nft.load(&teardown).await?;
                tracing::info!(
                    table = crate::filter::TABLE,
                    "removed leftover UDP defense chains, sets, and counters"
                );
            }
        }

        if state.has_defense() && state.filter().has_nflog() {
            if self.nflog_available == Some(false) {
                let degraded = state.filter().without_nflog();
                self.nft.apply(&degraded).await?;
            } else {
                match self.nft.apply(state.filter()).await {
                    Ok(()) => {
                        self.nflog_available = Some(true);
                    }
                    Err(NftError::Failed {
                        program,
                        status,
                        stderr,
                    }) if stderr.contains("No such file or directory") => {
                        let degraded = state.filter().without_nflog();
                        if self.nft.apply(&degraded).await.is_ok() {
                            self.nflog_available = Some(false);
                            tracing::warn!(
                                table = crate::filter::TABLE,
                                "nfnetlink_log unavailable in kernel; UDP defense running without nflog \
                                 group 88 telemetry (enforcement and NFT_MSG_GETOBJ counters remain active)"
                            );
                        } else {
                            return Err(NftError::Failed {
                                program,
                                status,
                                stderr,
                            }
                            .into());
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        } else {
            self.nft.apply(state.filter()).await?;
        }

        self.filter = Some(state.filter().clone());
        self.defense_installed = Some(state.has_defense());
        report.filter_replaced = true;
        tracing::info!(table = crate::filter::TABLE, "filter replaced");
        Ok(())
    }

    /// Forgets which filter was applied, so the next [`Self::apply`] replaces the table even if its text has
    /// not changed: for a driver that learnt the table was changed or removed behind it.
    pub fn forget_filter(&mut self) {
        self.filter = None;
        self.defense_installed = None;
        self.nflog_available = None;
    }

    /// Pins `addr` in `@pinned` inside table `inet hopak` with timeout `ttl` over `nf_tables` netlink
    /// (DESIGN.md section 6.4).
    ///
    /// Lazily opens the `NETLINK_NETFILTER` socket on first use. Calling `pin_add` on an already-pinned
    /// address refreshes its timeout atomically.
    ///
    /// # Errors
    ///
    /// A [`PinError`] if the netlink socket cannot be opened or the kernel rejects the update.
    pub async fn pin_add(&mut self, addr: Ipv6Addr, ttl: Duration) -> Result<(), PinError> {
        self.pin_handle()?.pin_add(addr, ttl).await
    }

    /// Pins multiple transport IPv6 addresses in `@pinned` inside one atomic `nf_tables` batch
    /// (DESIGN.md section 6.4).
    ///
    /// # Errors
    ///
    /// As [`Self::pin_add`].
    pub async fn pin_add_many(&mut self, addrs: &[Ipv6Addr], ttl: Duration) -> Result<(), PinError> {
        self.pin_handle()?.pin_add_many(addrs, ttl).await
    }

    /// Removes `addr` from `@pinned` inside table `inet hopak` over `nf_tables` netlink (DESIGN.md
    /// section 6.4). Idempotent when `addr` is already absent or expired.
    ///
    /// # Errors
    ///
    /// A [`PinError`] if the netlink socket cannot be opened or the kernel rejects the update.
    pub async fn pin_del(&mut self, addr: Ipv6Addr) -> Result<(), PinError> {
        self.pin_handle()?.pin_del(addr).await
    }

    /// Removes multiple transport IPv6 addresses from `@pinned` inside one atomic `nf_tables` batch
    /// (DESIGN.md section 6.4). Idempotent when elements are already absent or expired.
    ///
    /// # Errors
    ///
    /// As [`Self::pin_del`].
    pub async fn pin_del_many(&mut self, addrs: &[Ipv6Addr]) -> Result<(), PinError> {
        self.pin_handle()?.pin_del_many(addrs).await
    }

    fn pin_handle(&mut self) -> Result<&mut PinHandle, PinError> {
        if self.pin.is_none() {
            self.pin = Some(PinHandle::open()?);
        }
        self.pin.as_mut().ok_or(PinError::NoRuntime)
    }

    /// Public IPv4 prefixes directly connected to interfaces other than `lo` and `hpk*` (ISSUES #82).
    ///
    /// Reads interface IPv4 addresses and main-table link-scope IPv4 routes over rtnetlink, excludes ranges
    /// already covered by `EXIT_BLOCKED_V4`, and returns minimal sorted disjoint prefixes suitable for
    /// [`HostState::with_exit_blocked`].
    ///
    /// # Errors
    ///
    /// The netlink failures of reading links, addresses, and routes.
    pub async fn connected_ipv4_prefixes(&self) -> Result<Vec<IpNet>, HostError> {
        let links = self.links().await?;
        let addrs: Vec<AddressMessage> = bounded(
            Step::ReadAddresses,
            self.handle.address().get().execute().try_collect(),
        )
        .await?;
        let routes: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        Ok(connected_ipv4_prefixes_from(&links, &addrs, &routes))
    }

    /// Current host [`LocalNet`] view over rtnetlink (DESIGN.md section 6.8), ready to feed into
    /// `PathManager::Event::NetChanged`.
    ///
    /// # Errors
    ///
    /// The netlink failures of reading links, addresses, and routes.
    pub async fn local_net(&self, plan: Option<AddressPlan>) -> Result<LocalNet, HostError> {
        let (net, _) = read_local_net(&self.handle, plan).await?;
        Ok(net)
    }

    /// Takes away what this agent holds on the host beside the WireGuard peers: the forwarding flags a state
    /// of this run wanted, the uplink flags it owns with table `inet hopak-exit` ([`Self::clear_uplinks`]),
    /// the routes under [`ROUTE_PROTOCOL`] in the main table, the addresses of `hpk0` and `hpk-gw0` but the
    /// IPv6 link-local ones, which the kernel owns, and table `inet hopak`. The host
    /// is then as an agent that holds no roster leaves it, which applies nothing (DESIGN.md section 3.4):
    /// for a node whose join failed, after its devices let go of their peers.
    ///
    /// The interfaces stay, up or down as they are, since the kernel backend owns them; one that does not
    /// exist is skipped. The flags are cleared first, as by [`Self::apply`]; a newcomer's states want none,
    /// so after a failed join there is none to clear. Routes go before addresses, the reverse of
    /// [`Self::apply`], since a route may name an address as its source. Calling it again changes nothing.
    ///
    /// # Errors
    ///
    /// [`HostError::Permission`] and the netlink and `nft` failures. A failure stops the call where it
    /// happened; calling again continues from there. The forwarding flags give no error.
    pub async fn withdraw(&mut self) -> Result<ApplyReport, HostError> {
        let mut report = ApplyReport::default();
        // Whatever happens below, the next apply writes its table.
        self.filter = None;
        self.defense_installed = None;
        if !self.forwarding.is_idle() {
            self.forwarding_step(|forwarding, proc| forwarding.clear(proc, &[]), &mut report)
                .await;
        }
        self.clear_uplinks_into(&mut report).await;
        let mut indexes = BTreeMap::new();
        for device in [DeviceId::Mesh, DeviceId::Gateway] {
            if let Some(message) = self.find_link(device).await? {
                indexes.insert(device, message.header.index);
            }
        }
        self.routes(&indexes, &[], &mut report).await?;
        self.addresses(&indexes, &[], &mut report).await?;
        if self.nft.remove_table().await? {
            report.filter_removed = true;
            tracing::info!(table = crate::filter::TABLE, "filter removed");
        }
        Ok(report)
    }

    /// Clears the uplink flags the agent owns, and with the last of them removes table `inet hopak-exit`,
    /// for a node that is no member (`NotAMember`, DESIGN.md sections 9.2 and 12.2): its devices keep their
    /// filter and the flags of `hpk0` and `hpk-gw0` (row 118), but nothing it forwards needs the uplink.
    /// While `net.ipv4.ip_forward` reads 1 a flag is given up instead ([`Uplinks::clear`]). The record is
    /// written again. A host that owns, records and knows of nothing does nothing.
    ///
    /// Nothing fails: a flag, the record or the table that cannot be brought to its value is a fault of
    /// [`Self::uplinks`], and the next apply or call tries again.
    pub async fn clear_uplinks(&mut self) -> ApplyReport {
        let mut report = ApplyReport::default();
        self.clear_uplinks_into(&mut report).await;
        report
    }

    async fn clear_uplinks_into(&mut self, report: &mut ApplyReport) {
        if self.uplinks.is_idle() {
            return;
        }
        if let Some(links) = self.uplink_links().await {
            self.uplink_clear(&[], &links, report).await;
        }
    }

    /// The uplinks of the internet exit (DESIGN.md section 9.2, row 138): the interfaces of the main table's
    /// IPv4 default route with the lowest metric, each nexthop's for a multipath one, in rising order, never
    /// `lo` or a `hpk` device. A second default route with a higher metric, such as a Wi-Fi beside Ethernet,
    /// is not an uplink. Routes of other tables are not read, nor a route that names a nexthop object alone,
    /// as with `net.ipv4.nexthop_compat_mode = 0` (ISSUES #81). An interface whose name is no [`IfName`] is
    /// left out and logged. Empty without an IPv4 default route.
    ///
    /// The agent reads it when it builds a netmap with an exit spoke, and gives it to
    /// [`HostState::with_uplinks`].
    ///
    /// # Errors
    ///
    /// The netlink failures of reading the routes and the interfaces.
    pub async fn default_route_interfaces(&self) -> Result<Vec<IfName>, HostError> {
        let routes: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        let indexes = default_route_indexes(&routes);
        if indexes.is_empty() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for link in self.links().await? {
            if !indexes.contains(&link.header.index) {
                continue;
            }
            let Some(name) = link_name(&link) else {
                continue;
            };
            if name == "lo" || name.starts_with("hpk") {
                continue;
            }
            match IfName::new(name) {
                Ok(name) => names.push(name),
                Err(error) => tracing::warn!(
                    index = link.header.index,
                    name = ?name,
                    %error,
                    "the default route's interface has a name the internet exit does not take: it gets no \
                     forwarding flag"
                ),
            }
        }
        names.sort_unstable();
        names.dedup();
        Ok(names)
    }

    /// The addresses of the host's other interfaces that a router could forward to: global unicast
    /// addresses outside the mesh, on every interface but loopback, the `hpk` devices, one that is down or
    /// has no carrier, and the bridges and links of containers and virtual machines (`is_virtual`). Those
    /// of the interfaces the main table's default route leaves by come first, then the rest; each group in
    /// rising order (decision-log row 139). That route is the IPv4 one the internet exit takes for its uplink
    /// (DESIGN.md section 9.2), or the IPv6 one on a host without it. A record publishes them as its local
    /// endpoints in this order, and a join token and a member without a static endpoint take the first
    /// (section 13.2), so Docker's `172.17.0.1` on a hub must not come before its LAN address: a newcomer's
    /// own `docker0` holds that address too. `doctor` compares them with the LAN address that was recorded
    /// (sections 1.5 and 15.5).
    ///
    /// # Errors
    ///
    /// The netlink failures of reading links, addresses and routes.
    pub async fn lan_addresses(&self, plan: Option<AddressPlan>) -> Result<Vec<IpAddr>, HostError> {
        let links: Vec<LinkMessage> = bounded(
            Step::ReadAddresses,
            self.handle.link().get().execute().try_collect(),
        )
        .await?;
        let usable: Vec<u32> = links
            .iter()
            .filter(|link| link_name(link).is_some_and(|name| name != "lo" && !name.starts_with("hpk")))
            .filter(|link| link_name(link).is_none_or(|name| !is_virtual(name)))
            .filter(|link| link.header.flags.contains(LinkFlags::Up | LinkFlags::Running))
            .map(|link| link.header.index)
            .collect();
        let messages: Vec<AddressMessage> = bounded(
            Step::ReadAddresses,
            self.handle.address().get().execute().try_collect(),
        )
        .await?;
        let found: Vec<(u32, IpAddr)> = messages
            .iter()
            .filter(|message| usable.contains(&message.header.index))
            .filter(|message| message.header.scope == AddressScope::Universe)
            .filter_map(|message| Some((message.header.index, address_of(message)?)))
            .filter(|(_, addr)| !addr.is_loopback() && !addr.is_multicast() && !addr.is_unspecified())
            .filter(|(_, addr)| plan.is_none_or(|plan| !plan.contains(*addr)))
            .collect();
        let lead = self.default_route_links().await?;
        Ok(lead_first(found, &lead))
    }

    /// Applies `table inet hopak-edge` atomically, falling back to `script.without_nflog()` if the kernel
    /// lacks `nfnetlink_log`. Returns `Ok(true)` when `nflog` group `89` rules were accepted.
    ///
    /// # Errors
    ///
    /// Returns [`NftError`] if both the full and no-nflog transactions fail.
    pub async fn apply_edge_table(&self, script: &EdgeFilterScript) -> Result<bool, NftError> {
        apply_edge_table_with(&self.nft, script).await
    }

    /// Removes `table inet hopak-edge` cleanly via an atomic `nft -f -` transaction.
    ///
    /// # Errors
    ///
    /// Returns [`NftError`] if `nft` fails.
    pub async fn teardown_edge_table(&self) -> Result<(), NftError> {
        let script = edge_teardown_script();
        self.nft.load(&script).await
    }

    /// Reconciles Edge Shield policy routing rules (`1000/1050/1100/1110`) and `table 87` routes.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if netlink reconciliation fails.
    pub async fn apply_edge_policy_routes(
        &self,
        lan_if: IfName,
        target: &EdgeRouteTarget,
    ) -> Result<(), HostError> {
        apply_edge_policy_routes(&self.handle, lan_if, target).await
    }

    /// Removes all Edge Shield policy routing rules and `table 87` routes.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if netlink teardown fails.
    pub async fn teardown_edge_policy_routes(&self) -> Result<(), HostError> {
        teardown_edge_policy_routes(&self.handle).await
    }

    /// Brings up and assigns provider addresses on the isolated external exit interface (`hpk-ext0`).
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if netlink address/link setup fails.
    pub async fn configure_ext_link(
        &self,
        ifname: &str,
        v4: Ipv4Addr,
        v6: Option<Ipv6Addr>,
    ) -> Result<(), HostError> {
        configure_ext_link_addrs(&self.handle, ifname, v4, v6).await
    }

    /// Deletes an isolated external exit interface (e.g., `hpk-ext0`) if present.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if deleting an existing link fails.
    pub async fn delete_ext_link(&self, ifname: &str) -> Result<(), HostError> {
        delete_link_by_name(&self.handle, ifname).await
    }

    /// The interfaces the main table's default route leaves by: those of the IPv4 default routes with the
    /// lowest metric, as for the internet exit's uplinks ([`default_route_indexes`]), or else those of the
    /// IPv6 ones; empty without one.
    async fn default_route_links(&self) -> Result<Vec<u32>, HostError> {
        let v4: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        let links = default_route_indexes(&v4);
        if !links.is_empty() {
            return Ok(links);
        }
        let v6: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        Ok(default_route_indexes_of(&v6, AddressFamily::Inet6))
    }

    /// Brings up the interface of `device`, which `message` read, if it is down: `true` if it was. Its MTU
    /// is the kernel backend's, which creates the link with it (DESIGN.md section 5.6); this adapter never
    /// sets it.
    async fn bring_up(&self, device: DeviceId, message: &LinkMessage) -> Result<bool, HostError> {
        if message.header.flags.contains(LinkFlags::Up) {
            return Ok(false);
        }
        let request = LinkUnspec::new_with_index(message.header.index).up().build();
        bounded(Step::SetLink(device), self.handle.link().set(request).execute()).await?;
        tracing::info!(%device, "interface brought up");
        Ok(true)
    }

    /// The interface of a device, or `None` if it does not exist.
    async fn find_link(&self, device: DeviceId) -> Result<Option<LinkMessage>, HostError> {
        let found = bounded(
            Step::ReadLink(device),
            self.handle
                .link()
                .get()
                .match_name(device.interface())
                .execute()
                .try_next(),
        )
        .await;
        match found {
            Ok(found) => Ok(found),
            Err(HostError::LinkMissing { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Brings the addresses of the interfaces in `indexes` to `wanted`.
    async fn addresses(
        &self,
        indexes: &BTreeMap<DeviceId, u32>,
        wanted: &[(DeviceId, InterfaceAddress)],
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        let messages: Vec<AddressMessage> = bounded(
            Step::ReadAddresses,
            self.handle.address().get().execute().try_collect(),
        )
        .await?;
        let mut live = Vec::new();
        let mut held = Vec::new();
        for message in messages {
            let Some(device) = device_of(indexes, message.header.index) else {
                continue;
            };
            // The kernel owns the link-local addresses of an interface.
            if message.header.scope == AddressScope::Link {
                continue;
            }
            let Some(addr) = address_of(&message) else {
                continue;
            };
            let net = InterfaceAddress::new(addr, message.header.prefix_len);
            live.push((device, net));
            held.push(((device, net), message));
        }
        let plan = plan::addresses(&live, wanted);
        for (device, net) in &plan.delete_first {
            self.delete_address(&held, *device, *net, report).await?;
        }
        for (device, net) in &plan.add {
            let Some(index) = indexes.get(device) else {
                continue;
            };
            let mut request = self.handle.address().add(*index, net.addr(), net.prefix_len());
            if net.addr().is_ipv6() {
                // WireGuard has no neighbour discovery, so duplicate address detection would only hold the
                // address tentative, unusable for a second.
                let message = request.message_mut();
                message.header.flags |= AddressHeaderFlags::Nodad;
                message
                    .attributes
                    .push(AddressAttribute::Flags(AddressFlags::Nodad));
            }
            bounded(Step::AddAddress(*device, *net), request.execute()).await?;
            tracing::info!(%device, address = %net, "address added");
            report.addresses.push(AddressChange::Added(*device, *net));
        }
        for (device, net) in &plan.delete {
            self.delete_address(&held, *device, *net, report).await?;
        }
        Ok(())
    }

    async fn delete_address(
        &self,
        held: &[((DeviceId, InterfaceAddress), AddressMessage)],
        device: DeviceId,
        net: InterfaceAddress,
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        let Some((_, message)) = held.iter().find(|(key, _)| *key == (device, net)) else {
            return Ok(());
        };
        let request = self.handle.address().del(message.clone());
        bounded(Step::DeleteAddress(device, net), request.execute()).await?;
        tracing::info!(%device, address = %net, "address removed");
        report.addresses.push(AddressChange::Removed(device, net));
        Ok(())
    }

    /// Brings the routes of this agent in the main table to `wanted`, on the interfaces in `indexes`.
    async fn routes(
        &self,
        indexes: &BTreeMap<DeviceId, u32>,
        wanted: &[RouteSpec],
        report: &mut ApplyReport,
    ) -> Result<(), HostError> {
        let mut messages: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        let v6: Vec<RouteMessage> = bounded(
            Step::ReadRoutes,
            self.handle
                .route()
                .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
                .execute()
                .try_collect(),
        )
        .await?;
        messages.extend(v6);
        let ours: Vec<(RouteSpec, RouteMessage)> = messages
            .into_iter()
            .filter(is_ours)
            .filter_map(|message| Some((spec_of(&message, indexes)?, message)))
            .collect();
        let live: Vec<RouteSpec> = ours.iter().map(|(spec, _)| *spec).collect();
        let plan = plan::routes(&live, wanted);
        for spec in &plan.add {
            let Some(message) = message_of(spec, indexes) else {
                continue;
            };
            bounded(
                Step::AddRoute(spec.dst),
                self.handle.route().add(message).execute(),
            )
            .await?;
            tracing::info!(route = %spec.dst, "route added");
            report.routes.push(RouteChange::Added(spec.dst));
        }
        for spec in &plan.replace {
            let Some(message) = message_of(spec, indexes) else {
                continue;
            };
            let request = self.handle.route().add(message).replace();
            bounded(Step::ReplaceRoute(spec.dst), request.execute()).await?;
            tracing::info!(route = %spec.dst, "route replaced");
            report.routes.push(RouteChange::Replaced(spec.dst));
        }
        for index in &plan.delete {
            let Some((spec, message)) = ours.get(*index) else {
                continue;
            };
            let request = self.handle.route().del(message.clone());
            bounded(Step::DeleteRoute(spec.dst), request.execute()).await?;
            tracing::info!(route = %spec.dst, "route removed");
            report.routes.push(RouteChange::Removed(spec.dst));
        }
        Ok(())
    }
}

async fn apply_edge_table_with(nft: &Nft, script: &EdgeFilterScript) -> Result<bool, NftError> {
    match nft.load(script.as_str()).await {
        Ok(()) => Ok(true),
        Err(NftError::Failed {
            program,
            status,
            stderr,
        }) if stderr.contains("No such file or directory") => {
            let stripped = script.without_nflog();
            if stripped.as_str() == script.as_str() {
                return Err(NftError::Failed {
                    program,
                    status,
                    stderr,
                });
            }
            nft.load(stripped.as_str()).await?;
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Runs one netlink request under [`NETLINK_TIMEOUT`] and gives its error the meaning the caller can act on.
pub(crate) async fn bounded<T>(
    step: Step,
    request: impl Future<Output = Result<T, rtnetlink::Error>>,
) -> Result<T, HostError> {
    match tokio::time::timeout(NETLINK_TIMEOUT, request).await {
        Err(_) => Err(HostError::NetlinkTimeout { step }),
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(classify(step, NetlinkError::new(error))),
    }
}

/// Extracts public IPv4 prefixes directly connected to non-`lo`, non-`hpk*` interfaces from link, address,
/// and route dumps (ISSUES #82).
fn connected_ipv4_prefixes_from(
    links: &[LinkMessage],
    addrs: &[AddressMessage],
    routes: &[RouteMessage],
) -> Vec<IpNet> {
    let external: BTreeSet<u32> = links
        .iter()
        .filter(|link| link_name(link).is_some_and(|name| name != "lo" && !name.starts_with("hpk")))
        .map(|link| link.header.index)
        .collect();
    let mut candidates = Vec::new();
    for msg in addrs {
        if !external.contains(&msg.header.index) || msg.header.family != AddressFamily::Inet {
            continue;
        }
        if let Some(IpAddr::V4(v4)) = address_of(msg)
            && (1..=32).contains(&msg.header.prefix_len)
        {
            candidates.push((v4, msg.header.prefix_len));
        }
    }
    for msg in routes {
        if msg.header.address_family != AddressFamily::Inet
            || msg.header.kind != RouteType::Unicast
            || msg.header.scope != RouteScope::Link
            || table_of(msg) != u32::from(RouteHeader::RT_TABLE_MAIN)
            || msg.header.protocol == RouteProtocol::from(ROUTE_PROTOCOL)
            || !(1..=32).contains(&msg.header.destination_prefix_length)
        {
            continue;
        }
        let oif_external = msg.attributes.iter().any(|attr| match attr {
            RouteAttribute::Oif(idx) => external.contains(idx),
            _ => false,
        });
        if !oif_external {
            continue;
        }
        for attr in &msg.attributes {
            if let RouteAttribute::Destination(RouteAddress::Inet(v4)) = attr {
                candidates.push((*v4, msg.header.destination_prefix_length));
            }
        }
    }
    public_v4_prefixes(&candidates)
}

fn classify(step: Step, source: NetlinkError) -> HostError {
    match (source.errno(), step) {
        (Some(EPERM), _) => HostError::Permission { step },
        (Some(ENODEV), Step::ReadLink(device)) => HostError::LinkMissing { device },
        (Some(EACCES), Step::AddAddress(device, net)) if net.addr().is_ipv6() => {
            HostError::Ipv6Disabled { device }
        }
        (Some(EEXIST), Step::AddRoute(dst)) => HostError::RouteTaken { dst },
        _ => HostError::Netlink { step, source },
    }
}

fn device_of(indexes: &BTreeMap<DeviceId, u32>, index: u32) -> Option<DeviceId> {
    indexes
        .iter()
        .find(|(_, found)| **found == index)
        .map(|(device, _)| *device)
}

pub(crate) fn link_name(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::IfName(name) => Some(name.as_str()),
        _ => None,
    })
}

/// Whether `name` is a bridge or link of containers or virtual machines, by the names their managers give:
/// Docker's `docker0` and `br-<hex>` networks and `veth<hex>` ends, libvirt's `virbr*`, CNI, Podman, LXC,
/// LXD, Flannel and Calico. No address on one is reachable from another host, and Docker gives every host
/// the same `172.17.0.1`. A name that only looks like these, such as `br-lan` or `veth-hub`, is a host's
/// own: by kind, a bridge can be a hub's LAN with its NIC enslaved for virtual machines.
pub(crate) fn is_virtual(name: &str) -> bool {
    let hex_after = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_hexdigit()))
    };
    name.starts_with("docker")
        || hex_after("br-")
        || hex_after("veth")
        || ["virbr", "cni", "podman", "lxcbr", "lxdbr", "flannel", "cali"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// The addresses of `found`, each with the index of its interface, those of the `lead` interfaces first and
/// then the rest, each group in rising order, an address that two interfaces hold in its first place only.
fn lead_first(mut found: Vec<(u32, IpAddr)>, lead: &[u32]) -> Vec<IpAddr> {
    found.sort_unstable_by_key(|&(index, addr)| (!lead.contains(&index), addr));
    let mut ordered: Vec<IpAddr> = Vec::with_capacity(found.len());
    for (_, addr) in found {
        if !ordered.contains(&addr) {
            ordered.push(addr);
        }
    }
    ordered
}

/// The interface's own address of an address message: `IFA_LOCAL` for IPv4, where `IFA_ADDRESS` is the peer
/// of a point-to-point link, and `IFA_ADDRESS` for IPv6.
pub(crate) fn address_of(message: &AddressMessage) -> Option<IpAddr> {
    let local = message.attributes.iter().find_map(|attribute| match attribute {
        AddressAttribute::Local(addr) => Some(*addr),
        _ => None,
    });
    let address = message.attributes.iter().find_map(|attribute| match attribute {
        AddressAttribute::Address(addr) => Some(*addr),
        _ => None,
    });
    local.or(address)
}

/// The table of a route: its `RTA_TABLE` attribute, which holds table numbers above 255, or its header's.
pub(crate) fn table_of(message: &RouteMessage) -> u32 {
    message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(message.header.table))
}

/// Whether a route is one of this agent's in the main table.
fn is_ours(message: &RouteMessage) -> bool {
    table_of(message) == u32::from(RouteHeader::RT_TABLE_MAIN)
        && message.header.protocol == RouteProtocol::from(ROUTE_PROTOCOL)
}

/// The interface indexes of the IPv4 default routes of the main table with the lowest metric, a missing
/// metric being 0: the `Oif` of each, and the interface of every nexthop of a multipath one. Unicast routes
/// alone, and none of this agent's. Sorted, without duplicates or 0.
fn default_route_indexes(routes: &[RouteMessage]) -> Vec<u32> {
    default_route_indexes_of(routes, AddressFamily::Inet)
}

/// [`default_route_indexes`] for the routes of `family`: `lan_addresses` asks for IPv6 too, on a host
/// without an IPv4 default route.
pub(crate) fn default_route_indexes_of(routes: &[RouteMessage], family: AddressFamily) -> Vec<u32> {
    let metric = |message: &RouteMessage| {
        message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Priority(metric) => Some(*metric),
                _ => None,
            })
            .unwrap_or(0)
    };
    let defaults: Vec<&RouteMessage> = routes
        .iter()
        .filter(|message| {
            message.header.address_family == family
                && message.header.destination_prefix_length == 0
                && message.header.kind == RouteType::Unicast
                && table_of(message) == u32::from(RouteHeader::RT_TABLE_MAIN)
                && message.header.protocol != RouteProtocol::from(ROUTE_PROTOCOL)
        })
        .collect();
    let Some(lowest) = defaults.iter().map(|message| metric(message)).min() else {
        return Vec::new();
    };
    let mut indexes: Vec<u32> = defaults
        .iter()
        .filter(|message| metric(message) == lowest)
        .flat_map(|message| &message.attributes)
        .flat_map(|attribute| match attribute {
            RouteAttribute::Oif(index) => vec![*index],
            RouteAttribute::MultiPath(hops) => hops.iter().map(|hop| hop.interface_index).collect(),
            _ => Vec::new(),
        })
        .filter(|index| *index != 0)
        .collect();
    indexes.sort_unstable();
    indexes.dedup();
    indexes
}

/// Logs what became of the uplink flags in a step and adds it to the report.
fn uplinks_changed(changes: Vec<UplinkChange>, report: &mut ApplyReport) {
    for change in &changes {
        let uplink = change.uplink();
        let key = uplink.forwarding_key();
        match change {
            UplinkChange::Set(_) => {
                tracing::info!(%uplink, %key, "uplink forwarding flag set for the internet exit");
            }
            UplinkChange::Reset(_) => {
                tracing::warn!(%uplink, %key, "uplink forwarding flag was reset behind the agent; set again");
            }
            UplinkChange::Cleared(_) => {
                tracing::info!(%uplink, %key, "uplink forwarding flag cleared: no exit spoke needs it");
            }
            UplinkChange::Suspended(_) => {
                tracing::warn!(
                    %uplink,
                    %key,
                    "uplink forwarding flag turned off while the agent's tables are not in force; it goes on \
                     again with them"
                );
            }
            UplinkChange::GivenUp(_) => {
                tracing::info!(
                    %uplink,
                    %key,
                    "uplink forwarding flag left on and no longer the agent's: net.ipv4.ip_forward is 1"
                );
            }
        }
    }
    report.uplinks.extend(changes);
}

/// A route of the kernel as this crate compares it. `None` for a route without a destination this crate
/// can read, which no state wants; it is left alone.
fn spec_of(message: &RouteMessage, indexes: &BTreeMap<DeviceId, u32>) -> Option<RouteSpec> {
    let mut dst = None;
    let mut device = None;
    let mut src = None;
    let mut mtu = None;
    let mut advmss = None;
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(address) => dst = ip_of(address),
            RouteAttribute::Oif(index) => device = device_of(indexes, *index),
            RouteAttribute::PrefSource(address) => src = ip_of(address),
            RouteAttribute::Metrics(metrics) => {
                for metric in metrics {
                    match metric {
                        RouteMetric::Mtu(value) => mtu = u16::try_from(*value).ok(),
                        RouteMetric::Advmss(value) => advmss = u16::try_from(*value).ok(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let dst = match dst {
        Some(addr) => IpNet::new(addr, message.header.destination_prefix_length).ok()?,
        // A default route has no destination attribute.
        None => match message.header.address_family {
            AddressFamily::Inet => IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).ok()?,
            AddressFamily::Inet6 => IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).ok()?,
            _ => return None,
        },
    };
    Some(RouteSpec {
        dst,
        device,
        src,
        mtu,
        advmss,
    })
}

pub(crate) fn ip_of(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(addr) => Some(IpAddr::V4(*addr)),
        RouteAddress::Inet6(addr) => Some(IpAddr::V6(*addr)),
        _ => None,
    }
}

/// The message that adds a route: the main table, this agent's protocol, link scope for IPv4 as `ip route`
/// sets it for a route without a gateway, and the MTU and TCP limit as route metrics.
fn message_of(spec: &RouteSpec, indexes: &BTreeMap<DeviceId, u32>) -> Option<RouteMessage> {
    let index = *indexes.get(&spec.device?)?;
    let mut message = match spec.dst.addr() {
        IpAddr::V4(addr) => {
            let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(addr, spec.dst.prefix_len())
                .output_interface(index)
                .scope(RouteScope::Link);
            if let Some(IpAddr::V4(src)) = spec.src {
                builder = builder.pref_source(src);
            }
            builder.build()
        }
        IpAddr::V6(addr) => {
            let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(addr, spec.dst.prefix_len())
                .output_interface(index);
            if let Some(IpAddr::V6(src)) = spec.src {
                builder = builder.pref_source(src);
            }
            builder.build()
        }
    };
    message.header.protocol = RouteProtocol::from(ROUTE_PROTOCOL);
    let metrics: Vec<RouteMetric> = [
        spec.mtu.map(|mtu| RouteMetric::Mtu(u32::from(mtu))),
        spec.advmss.map(|advmss| RouteMetric::Advmss(u32::from(advmss))),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !metrics.is_empty() {
        message.attributes.push(RouteAttribute::Metrics(metrics));
    }
    Some(message)
}

// The host is owned by the agent's one task; it must be able to live in that task.
const _: fn() = || {
    fn sendable<T: Send>() {}
    sendable::<LinuxHost>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_and_vm_links_are_virtual_and_a_hosts_own_names_are_not() {
        for name in [
            "docker0",
            "docker_gwbridge",
            "br-3f2a9c1e0b7d",
            "veth1a2b3c4",
            "virbr0",
            "cni0",
            "podman0",
            "lxcbr0",
            "lxdbr0",
            "flannel.1",
            "cali8d2f3a",
        ] {
            assert!(is_virtual(name), "{name}");
        }
        // The rigs' links and a hub that bridges its NIC for virtual machines keep their addresses.
        for name in [
            "eth0",
            "wlp1s0f0",
            "enp3s0",
            "br0",
            "br-lan",
            "veth-hub",
            "veth-phone",
            "lan-box2",
            "br-",
        ] {
            assert!(!is_virtual(name), "{name}");
        }
    }

    #[test]
    fn without_an_ipv4_default_route_the_ipv6_one_with_the_lowest_metric_leads() {
        use RouteAttribute::{Oif, Priority};
        let v6 = |attributes| {
            let mut message = route(0, attributes);
            message.header.address_family = AddressFamily::Inet6;
            message
        };
        let mut subnet = v6(vec![Oif(9)]);
        subnet.header.destination_prefix_length = 64;
        let mut other_table = v6(vec![Oif(5), Priority(10)]);
        other_table.header.table = 200;
        let routes = [
            subnet,
            other_table,
            v6(vec![Oif(3), Priority(1024)]),
            v6(vec![Oif(4), Priority(100)]),
        ];
        assert_eq!(
            default_route_indexes_of(&routes, AddressFamily::Inet6),
            [4],
            "not the subnet, nor another table's"
        );
        // The exit's uplinks stay IPv4's, and an IPv4 route is no IPv6 one.
        assert_eq!(default_route_indexes(&routes), Vec::<u32>::new());
        assert_eq!(
            default_route_indexes_of(&[route(0, vec![Oif(2)])], AddressFamily::Inet6),
            Vec::<u32>::new()
        );
    }

    #[test]
    fn the_default_routes_addresses_lead_each_group_rising_and_each_address_once() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        // The LAN with the default route on 2, a second LAN on 5 that sorts first, and an address both hold.
        let found = vec![
            (5, ip("10.0.0.2")),
            (2, ip("2001:db8::10")),
            (2, ip("192.0.2.10")),
            (5, ip("192.0.2.10")),
            (5, ip("198.51.100.20")),
        ];
        assert_eq!(
            lead_first(found.clone(), &[2]),
            [
                ip("192.0.2.10"),
                ip("2001:db8::10"),
                ip("10.0.0.2"),
                ip("198.51.100.20")
            ]
        );
        // Without a default route, and with a multipath one over both, rising order alone.
        let rising = [
            ip("10.0.0.2"),
            ip("192.0.2.10"),
            ip("198.51.100.20"),
            ip("2001:db8::10"),
        ];
        assert_eq!(lead_first(found.clone(), &[]), rising);
        assert_eq!(lead_first(found, &[2, 5]), rising);
    }

    #[test]
    fn the_protocol_number_reads_back_as_the_same_number() {
        assert_eq!(u8::from(RouteProtocol::from(ROUTE_PROTOCOL)), ROUTE_PROTOCOL);
        assert!(matches!(
            RouteProtocol::from(ROUTE_PROTOCOL),
            RouteProtocol::Other(_)
        ));
    }

    #[test]
    fn a_route_message_carries_the_attributes_of_its_spec_and_reads_back_as_it() {
        let indexes = BTreeMap::from([(DeviceId::Mesh, 7), (DeviceId::Gateway, 8)]);
        let spec = RouteSpec {
            dst: IpNet::new("100.80.7.20".parse().unwrap(), 32).unwrap(),
            device: Some(DeviceId::Gateway),
            src: Some("100.80.7.1".parse().unwrap()),
            mtu: Some(1280),
            advmss: Some(1160),
        };
        let message = message_of(&spec, &indexes).unwrap();
        assert!(is_ours(&message));
        assert_eq!(message.header.scope, RouteScope::Link);
        assert_eq!(spec_of(&message, &indexes), Some(spec));
    }

    /// A route message of the main table, IPv4, unicast, to `dst_len`, with the attributes given.
    fn route(dst_len: u8, attributes: Vec<RouteAttribute>) -> RouteMessage {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet;
        message.header.destination_prefix_length = dst_len;
        message.header.table = RouteHeader::RT_TABLE_MAIN;
        message.header.kind = RouteType::Unicast;
        message.header.protocol = RouteProtocol::Boot;
        message.attributes = attributes;
        message
    }

    fn hop(index: u32) -> rtnetlink::packet_route::route::RouteNextHop {
        let mut hop = rtnetlink::packet_route::route::RouteNextHop::default();
        hop.interface_index = index;
        hop
    }

    #[test]
    fn the_uplink_is_the_default_route_of_the_main_table_with_the_lowest_metric() {
        use RouteAttribute::{MultiPath, Oif, Priority, Table};
        // Ethernet at the default metric, Wi-Fi at 600 beside it: the Wi-Fi is no uplink.
        let ethernet = route(0, vec![Oif(2)]);
        let wifi = route(0, vec![Oif(3), Priority(600)]);
        assert_eq!(default_route_indexes(&[wifi.clone(), ethernet.clone()]), [2]);
        assert_eq!(default_route_indexes(std::slice::from_ref(&wifi)), [3]);
        // A multipath route: every nexthop, sorted, once each; a plain route of the same metric too.
        let multipath = route(0, vec![Priority(100), MultiPath(vec![hop(7), hop(4), hop(7)])]);
        let beside = route(0, vec![Priority(100), Oif(5)]);
        assert_eq!(
            default_route_indexes(&[wifi.clone(), multipath, beside]),
            [4, 5, 7]
        );
        // Not a default route, not the main table (by header or by attribute), not unicast, the agent's
        // own, or IPv6: none is an uplink.
        let mut others = vec![
            route(24, vec![Oif(8)]),
            route(0, vec![Oif(9), Table(51_820)]),
            route(0, vec![Oif(10)]),
            route(0, vec![Oif(11)]),
            route(0, vec![Oif(12)]),
            route(0, vec![Oif(13)]),
        ];
        others[2].header.table = 100;
        others[3].header.kind = RouteType::Unreachable;
        others[4].header.protocol = RouteProtocol::from(ROUTE_PROTOCOL);
        others[5].header.address_family = AddressFamily::Inet6;
        assert_eq!(default_route_indexes(&others), Vec::<u32>::new());
        others.push(wifi);
        assert_eq!(default_route_indexes(&others), [3]);
        // A route that names a nexthop object alone carries no interface.
        assert_eq!(default_route_indexes(&[route(0, vec![])]), Vec::<u32>::new());
        assert_eq!(default_route_indexes(&[ethernet, route(0, vec![Oif(0)])]), [2]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn errors_get_the_meaning_the_caller_acts_on() {
        let refusal = |errno: i32| {
            let mut message = rtnetlink::packet_core::ErrorMessage::default();
            message.code = std::num::NonZeroI32::new(-errno);
            NetlinkError::new(rtnetlink::Error::NetlinkError(message))
        };
        let v6: IpNet = IpNet::new("fd00::1".parse().unwrap(), 128).unwrap();
        let err = classify(Step::AddAddress(DeviceId::Mesh, v6.into()), refusal(EACCES));
        assert!(
            matches!(
                err,
                HostError::Ipv6Disabled {
                    device: DeviceId::Mesh
                }
            ),
            "{err:?}"
        );
        let err = classify(Step::ReadLink(DeviceId::Gateway), refusal(ENODEV));
        assert!(
            matches!(
                err,
                HostError::LinkMissing {
                    device: DeviceId::Gateway
                }
            ),
            "{err:?}"
        );
        let err = classify(Step::AddRoute(v6), refusal(EEXIST));
        assert!(matches!(err, HostError::RouteTaken { .. }), "{err:?}");
        let err = classify(Step::ReadRoutes, refusal(EPERM));
        assert!(matches!(err, HostError::Permission { .. }), "{err:?}");
        let err = classify(Step::ReadRoutes, refusal(22));
        assert_eq!(err.to_string(), "reading the routes of the main table");
        let source = std::error::Error::source(&err).map(ToString::to_string);
        assert_eq!(
            source.as_deref(),
            Some("the kernel refused the request with Invalid argument (os error 22)")
        );
    }

    #[test]
    fn connected_ipv4_prefixes_finds_external_public_prefixes_and_skips_lo_hopak_and_private() {
        let link = |index: u32, name: &str| {
            let mut msg = LinkMessage::default();
            msg.header.index = index;
            msg.attributes.push(LinkAttribute::IfName(name.to_owned()));
            msg
        };
        let make_v4_addr = |index: u32, ip: Ipv4Addr, prefix_len: u8| {
            let mut msg = AddressMessage::default();
            msg.header.index = index;
            msg.header.family = AddressFamily::Inet;
            msg.header.prefix_len = prefix_len;
            msg.attributes.push(AddressAttribute::Local(IpAddr::V4(ip)));
            msg
        };
        let link_route = |oif: u32, dst: Ipv4Addr, prefix_len: u8, proto: RouteProtocol| {
            let mut msg = route(
                prefix_len,
                vec![
                    RouteAttribute::Oif(oif),
                    RouteAttribute::Destination(RouteAddress::Inet(dst)),
                ],
            );
            msg.header.scope = RouteScope::Link;
            msg.header.protocol = proto;
            msg
        };
        let links = [
            link(1, "lo"),
            link(2, "up0"),
            link(3, "side0"),
            link(4, "hpk0"),
            link(5, "hpk-gw0"),
        ];
        let addrs = [
            make_v4_addr(1, Ipv4Addr::LOCALHOST, 8),
            make_v4_addr(2, Ipv4Addr::new(10, 77, 0, 1), 24),
            make_v4_addr(3, Ipv4Addr::new(192, 0, 2, 1), 24),
            make_v4_addr(4, Ipv4Addr::new(100, 80, 7, 1), 32),
            // Even a public IP on hpk0 is ignored because it is our own interface.
            make_v4_addr(4, Ipv4Addr::new(203, 0, 113, 1), 24),
        ];
        let routes = [
            // Public on-link route on side0 is included.
            link_route(3, Ipv4Addr::new(198, 51, 100, 0), 24, RouteProtocol::Static),
            // Agent's own route protocol is ignored.
            link_route(
                3,
                Ipv4Addr::new(203, 0, 113, 0),
                24,
                RouteProtocol::from(ROUTE_PROTOCOL),
            ),
            // Route on hpk-gw0 is ignored.
            link_route(5, Ipv4Addr::new(203, 0, 113, 0), 24, RouteProtocol::Boot),
        ];
        assert_eq!(
            connected_ipv4_prefixes_from(&links, &addrs, &routes),
            [
                IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).unwrap(),
                IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap(),
            ]
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn apply_edge_table_retries_without_nflog_only_on_no_such_file_or_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        use hopak_core::edge::{EdgeMode, Ipv6Mode, LanTopology};

        use crate::filter_edge::{EdgeFilterConfig, render_edge_table};

        let cfg = EdgeFilterConfig {
            wan_if: IfName::new("eth0").unwrap(),
            lan_if: IfName::new("eth1").unwrap(),
            lan_cidr: IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 24).unwrap(),
            lan_gw_ip: Ipv4Addr::new(192, 168, 50, 1),
            wan_connected_v4: None,
            mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            mesh6_ula: IpNet::new("fd5e:1c2b:3a49::".parse().unwrap(), 48).unwrap(),
            outer_tunnel_ports: vec![51_821],
            mode: EdgeMode::Enforce,
            lan_topology: LanTopology::Bridge,
            ipv6_mode: Ipv6Mode::BlockLanLeak,
            enforce_dns: true,
            bypass_v4: Vec::new(),
            admin_v4: Vec::new(),
            dns_bypass_v4: Vec::new(),
            dns_bypass_v6: Vec::new(),
            modem_ui_ip: None,
            allow_lan_to_mesh: false,
            doh_v4: Vec::new(),
            doh_v6: Vec::new(),
            threat_cidr_v4: Vec::new(),
            threat_cidr_v6: Vec::new(),
            emit_nflog: true,
        };
        let script = render_edge_table(&cfg);

        let dir = tempfile::tempdir().unwrap();
        let enoent_nft = dir.path().join("nft-enoent");
        let enoent_calls = dir.path().join("enoent-calls");
        std::fs::write(
            &enoent_nft,
            format!(
                "#!/bin/sh\n\
                 echo x >>'{}'\n\
                 if grep -q 'group 89' ; then\n\
                   echo 'Error: Could not process rule: No such file or directory' >&2\n\
                   exit 1\n\
                 fi\n",
                enoent_calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&enoent_nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nflog_ok = apply_edge_table_with(&Nft::new(&enoent_nft), &script)
            .await
            .unwrap();
        assert!(!nflog_ok);
        assert_eq!(std::fs::read_to_string(&enoent_calls).unwrap().lines().count(), 2);

        // Permission error does NOT retry with stripped script (invoked once only).
        let perm_nft = dir.path().join("nft-perm");
        let perm_calls = dir.path().join("perm-calls");
        std::fs::write(
            &perm_nft,
            format!(
                "#!/bin/sh\n\
                 cat >/dev/null\n\
                 echo x >>'{}'\n\
                 echo 'Error: Operation not permitted' >&2\n\
                 exit 1\n",
                perm_calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&perm_nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = apply_edge_table_with(&Nft::new(&perm_nft), &script)
            .await
            .unwrap_err();
        assert!(matches!(err, NftError::Permission { .. }), "{err:?}");
        assert_eq!(std::fs::read_to_string(&perm_calls).unwrap().lines().count(), 1);
    }
}
