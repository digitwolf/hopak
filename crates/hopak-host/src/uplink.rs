//! The internet exit's uplink (DESIGN.md sections 8.3 and 9.2, decision-log row 138): its name, its IPv4
//! forwarding flag, the record that keeps the agent's ownership of that flag across a restart, and the text
//! of table `inet hopak-exit`.
//!
//! The masqueraded replies to an exit spoke arrive on the uplink, and IPv4 asks the forwarding flag of the
//! interface a packet arrives on: `net.ipv4.conf.<uplink>.forwarding`. The uplink is not the agent's
//! interface, so the rules of [`crate::Forwarding`] for `hpk0` and `hpk-gw0` (row 118) do not hold for it.
//! These do, and [`LinuxHost::apply`](crate::LinuxHost::apply) follows them with an [`Uplinks`]:
//!
//! - **Classified at every apply.** A wanted flag that reads 0 is written and owned. One that reads 1 and is
//!   not owned is found on: it is used, and never written or cleared, as on a host whose
//!   `net.ipv4.ip_forward` is 1 (Docker, a router's configuration, the interim star). An owned flag whose
//!   interface now has another index belongs to an interface created again, and is no longer owned. An
//!   owned flag that reads 1 while `net.ipv4.ip_forward` reads 1, as once Docker has started during a
//!   grant, is given up as found on ([`UplinkChange::GivenUp`]), and the exit table and the record follow.
//! - **Only owned flags are cleared**: when no exit spoke wants them, when the node is no member
//!   ([`LinuxHost::clear_uplinks`](crate::LinuxHost::clear_uplinks)), and while no table of the agent's is in
//!   force ([`UplinkChange::Suspended`]). Never while `net.ipv4.ip_forward` reads 1: the flag is then given
//!   up as found on ([`UplinkChange::GivenUp`]), since clearing it would cut forwarding the host set up.
//! - **Recorded before it is written.** The ownership record holds the boot id and one `<ifname> <ifindex>`
//!   line per owned flag ([`UplinkRecord`]). It is written, synced and renamed before every write of a flag
//!   from 0 to 1, and again after every clear, so a crash between the two leaves a record of a flag that
//!   may still read 0, never a flag on that nobody owns. A clear drops a flag from it only once table
//!   `inet hopak-exit` no longer names that flag, so a record with a flag in it stands for every exit
//!   table that may be in the ruleset, and a restart removes or loads that table. It is read when the host
//!   is built ([`Uplinks::load`]). A record of another boot owns nothing; in the same boot a recorded flag
//!   is owned while it reads 1 on an interface of the recorded index, unless `net.ipv4.ip_forward` reads 1,
//!   which gives it up. Without a record file nothing is written.
//! - **Under both tables.** A flag is written last in an apply, only while the state's table `inet hopak`
//!   is in force, and only once table `inet hopak-exit` names it ([`exit_table_text`]): that table drops
//!   IPv4 that enters an owned uplink unless it leaves through `hpk-gw0` or the same uplink, so the flag
//!   lets the exit's replies in and routes nothing new for the LAN. While that table cannot be loaded, owned
//!   flags are off. No flag is written on a kernel that refuses the gateway's flags
//!   ([`crate::Forwarding::refused`]).
//! - **Kept while unknown.** While the uplinks or the host's interfaces cannot be read, an apply writes and
//!   clears no flag: the owned ones stay as they are, and table `inet hopak-exit` is still checked for
//!   them; without it, or without a table of the agent's in force, they go off, each on the interface it
//!   was written on ([`Uplinks::suspend_unread`]).
//! - **Resets are found.** An owned flag that this run saw on and that reads 0 on the same interface was
//!   reset behind the agent: it is set again and counted ([`Uplinks::resets`]).
//! - **A fault stops nothing else.** A flag, the record or the exit table that cannot be read or written is a
//!   [`UplinkFault`], and the next apply tries again.
//!
//! A host that wants no uplink, owns none, has none recorded or found on, and knows of no exit table makes
//! no call for them: no netlink dump, no `/proc` read and no `nft` run ([`Uplinks::is_idle`]).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use hopak_core::DeviceId;

use crate::doctor::Flag;
use crate::error::{NftError, ProbeError};
use crate::forwarding::SysctlError;
use crate::probe::Proc;

/// The family and name of the exit table (DESIGN.md section 8.3, row 138).
pub const EXIT_TABLE: &str = "inet hopak-exit";

/// The priority of the exit table's forward chain. A drop is final in any base chain, so the priority does
/// not matter (DESIGN.md section 8.3); this is the one of table `inet hopak`.
const EXIT_PRIORITY: &str = "filter - 10";

/// The most uplinks a state keeps: the nexthops of one multipath default route, which never come near it.
/// It bounds the ownership record below [`UplinkRecord::MAX_LEN`].
pub const MAX_UPLINKS: usize = 32;

/// The host's global IPv4 switch: while it reads 1, an owned flag that reads 1 is given up rather than
/// cleared, suspended or kept.
const IP_FORWARD: &str = "net.ipv4.ip_forward";

/// The longest interface name Linux allows, in bytes: `IFNAMSIZ` less its terminating zero.
const IFNAME_MAX: usize = 15;

/// The bytes an interface name may not hold beside the kernel's own rules: `/` and `:`, which the kernel
/// refuses too, `"` and `\`, which would end or escape the quoted name in an `nft` rule, and `*`, which
/// `nft` reads as a wildcard.
const IFNAME_REFUSED: &[u8] = b"/:\"\\*";

/// The name of a network interface that may be an uplink: 1 to 15 bytes of printable ASCII, as `ip link`
/// shows it.
///
/// Every name it holds is safe in the three places it goes: as one component of a path under
/// `/proc/sys/net/ipv4/conf`, as a quoted name in an `nft` rule, and as a word of the ownership record. So
/// it is never `.` or `..`, never holds `/`, `:`, `"`, `\`, `*`, a space or a control byte, and is never
/// `lo`, `all`, `default` or one of the agent's own `hpk` interfaces. Linux allows a few names it refuses,
/// such as ones with a space or a byte outside ASCII: an uplink of such a name gets no flag.
///
/// It orders by its bytes, as `nft list` prints a set of names.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IfName {
    len: u8,
    /// The name, then zeros.
    bytes: [u8; IFNAME_MAX],
}

impl IfName {
    /// Checks a name.
    ///
    /// # Errors
    ///
    /// An [`IfNameError`] that says which rule the name breaks.
    pub fn new(name: &str) -> Result<Self, IfNameError> {
        let raw = name.as_bytes();
        if raw.is_empty() || raw.len() > IFNAME_MAX {
            return Err(IfNameError::Length);
        }
        if name == "." || name == ".." {
            return Err(IfNameError::Dots);
        }
        if !raw
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !IFNAME_REFUSED.contains(byte))
        {
            return Err(IfNameError::Character);
        }
        if matches!(name, "lo" | "all" | "default") {
            return Err(IfNameError::Reserved);
        }
        if name.starts_with("hpk") {
            return Err(IfNameError::Ours);
        }
        let len = u8::try_from(raw.len()).map_err(|_err| IfNameError::Length)?;
        let mut bytes = [0; IFNAME_MAX];
        bytes
            .get_mut(..raw.len())
            .ok_or(IfNameError::Length)?
            .copy_from_slice(raw);
        Ok(Self { len, bytes })
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        // The constructor admits ASCII alone, so the bytes are always text.
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }

    /// The sysctl key of the interface's IPv4 forwarding flag as `sysctl` writes it, with `/` for a `.` in
    /// the name: `net.ipv4.conf.eth0/100.forwarding` for `eth0.100`.
    pub fn forwarding_key(self) -> String {
        format!("net.ipv4.conf.{}.forwarding", self.as_str().replace('.', "/"))
    }
}

impl Ord for IfName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for IfName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for IfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("IfName").field(&self.as_str()).finish()
    }
}

impl fmt::Display for IfName {
    /// Writes the name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IfName {
    type Err = IfNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::new(name)
    }
}

impl TryFrom<&str> for IfName {
    type Error = IfNameError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

/// Why a name is no [`IfName`]. It says which rule the name breaks, and does not repeat the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IfNameError {
    /// The name is empty or longer than 15 bytes.
    #[error("an interface name has 1 to 15 bytes")]
    Length,
    /// The name is `.` or `..`.
    #[error("an interface name is not \".\" or \"..\"")]
    Dots,
    /// The name holds a byte outside printable ASCII, or one of `/`, `:`, `"`, `\` and `*`.
    #[error("an interface name here holds printable ASCII other than / : \" \\ and *")]
    Character,
    /// The name is `lo`, `all` or `default`.
    #[error("lo, all and default are no uplinks")]
    Reserved,
    /// The name starts with `hpk`, as the agent's own interfaces do.
    #[error("the hpk interfaces are the agent's own")]
    Ours,
}

/// What became of the forwarding flag of one uplink in an apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UplinkChange {
    /// The flag read 0 and is on now, owned by the agent.
    Set(IfName),
    /// The flag was owned, seen on in this run, read 0 on the same interface, and is on again: something
    /// reset it behind the agent.
    Reset(IfName),
    /// The flag was owned, no exit spoke wants it any more, or the node is no member, and it is off now.
    Cleared(IfName),
    /// The flag was owned and is off now, because no table of the agent's is known to be in force, or table
    /// `inet hopak-exit` could not be loaded. It is no longer owned; the next apply that has both tables in
    /// force writes it again ([`Self::Set`]).
    Suspended(IfName),
    /// The flag was owned and would have been cleared, suspended or kept, but `net.ipv4.ip_forward` reads 1:
    /// it is left on, and no longer owned.
    GivenUp(IfName),
}

impl UplinkChange {
    /// The uplink whose flag changed.
    #[inline]
    pub const fn uplink(self) -> IfName {
        match self {
            Self::Set(uplink)
            | Self::Reset(uplink)
            | Self::Cleared(uplink)
            | Self::Suspended(uplink)
            | Self::GivenUp(uplink) => uplink,
        }
    }
}

/// Why something the uplink flags need could not be read or written. The next apply tries again.
#[derive(Debug, thiserror::Error)]
pub enum UplinkFault {
    /// The uplink's forwarding flag, or `net.ipv4.ip_forward` beside it, could not be read or written.
    #[error("forwarding flag of uplink {uplink}")]
    Flag {
        /// The uplink.
        uplink: IfName,
        /// Why.
        #[source]
        error: SysctlError,
    },
    /// The state names an uplink that has no interface: it went away after the default route was read.
    #[error("uplink {uplink} has no interface")]
    NoInterface {
        /// The uplink.
        uplink: IfName,
    },
    /// The host was built without a record file, so it writes no uplink flag: it could not clear one after
    /// a restart.
    #[error("no ownership record is kept, so no uplink flag is written")]
    NoRecord,
    /// The ownership record could not be read. Nothing it may list is owned.
    #[error("reading the ownership record {path}")]
    ReadRecord {
        /// The record file.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The ownership record is not one, and nothing it lists is owned; or the boot id it would name is
    /// none, and it is not written.
    #[error("the ownership record {path} cannot be read as one")]
    BadRecord {
        /// The record file.
        path: PathBuf,
        /// What is wrong with it.
        #[source]
        source: RecordError,
    },
    /// The ownership record could not be written, so no flag was written from 0 to 1.
    #[error("writing the ownership record {path}")]
    WriteRecord {
        /// The record file.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The boot id, which the record names, could not be read: nothing recorded is owned, and no flag is
    /// written from 0 to 1.
    #[error("reading the boot id")]
    BootId(#[source] ProbeError),
    /// Table `inet hopak-exit` could not be loaded, listed or deleted.
    #[error("table inet hopak-exit")]
    Table(#[source] NftError),
}

impl UplinkFault {
    /// What the fault is about, which tells a new fault from one that goes on.
    pub(crate) fn key(&self) -> FaultKey {
        match self {
            Self::Flag { uplink, .. } | Self::NoInterface { uplink } => FaultKey::Flag(*uplink),
            Self::NoRecord
            | Self::ReadRecord { .. }
            | Self::BadRecord { .. }
            | Self::WriteRecord { .. }
            | Self::BootId(_) => FaultKey::Record,
            Self::Table(_) => FaultKey::Table,
        }
    }
}

/// What an [`UplinkFault`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FaultKey {
    /// The flag or the interface of an uplink.
    Flag(IfName),
    /// The ownership record.
    Record,
    /// Table `inet hopak-exit`.
    Table,
}

/// What is wrong with the bytes of an ownership record. It names the line, never its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// The record is longer than [`UplinkRecord::MAX_LEN`] bytes.
    #[error("it is longer than {max} bytes", max = UplinkRecord::MAX_LEN)]
    TooLong,
    /// The record is not UTF-8 text.
    #[error("it is not text")]
    Text,
    /// The record does not end with a line end: it is empty, or was cut short.
    #[error("it does not end with a line end")]
    Unterminated,
    /// The first line is not a boot id.
    #[error("its first line is not a boot id")]
    BootId,
    /// A line is not `<ifname> <ifindex>`.
    #[error("line {line} is not `<ifname> <ifindex>`")]
    Line {
        /// The line, counted from 1.
        line: usize,
    },
    /// A line names an interface that an earlier line named.
    #[error("line {line} names an interface a second time")]
    Duplicate {
        /// The line, counted from 1.
        line: usize,
    },
}

/// The ownership record of the uplink flags (DESIGN.md section 9.2): the boot id of `/proc/sys/kernel/
/// random/boot_id` on the first line, then one `<ifname> <ifindex>` line per owned flag, in the order of
/// the names, each line ended by `\n`.
///
/// ```text
/// 3f0e4c2a-61b5-4c55-9e4f-2f61b0f1c0de
/// eth0 2
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkRecord {
    boot_id: String,
    flags: BTreeMap<IfName, u32>,
}

impl UplinkRecord {
    /// The most bytes a record may have. [`MAX_UPLINKS`] lines fit in well under a quarter of it.
    pub const MAX_LEN: usize = 4096;

    /// The record of `flags` in the boot `boot_id`.
    ///
    /// # Errors
    ///
    /// [`RecordError::BootId`] if `boot_id` is not 1 to 64 letters, digits and `-`, as a boot id is.
    pub fn new(boot_id: &str, flags: BTreeMap<IfName, u32>) -> Result<Self, RecordError> {
        if !is_boot_id(boot_id) {
            return Err(RecordError::BootId);
        }
        Ok(Self {
            boot_id: boot_id.to_owned(),
            flags,
        })
    }

    /// Reads a record.
    ///
    /// # Errors
    ///
    /// A [`RecordError`] that names what is wrong.
    pub fn parse(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > Self::MAX_LEN {
            return Err(RecordError::TooLong);
        }
        let text = std::str::from_utf8(bytes).map_err(|_err| RecordError::Text)?;
        let body = text.strip_suffix('\n').ok_or(RecordError::Unterminated)?;
        let mut lines = body.split('\n');
        let boot_id = lines.next().unwrap_or_default();
        if !is_boot_id(boot_id) {
            return Err(RecordError::BootId);
        }
        let mut flags = BTreeMap::new();
        for (line, text) in (2_usize..).zip(lines) {
            let (name, index) = text.split_once(' ').ok_or(RecordError::Line { line })?;
            let name = IfName::new(name).map_err(|_err| RecordError::Line { line })?;
            let index = parse_index(index).ok_or(RecordError::Line { line })?;
            if flags.insert(name, index).is_some() {
                return Err(RecordError::Duplicate { line });
            }
        }
        Ok(Self {
            boot_id: boot_id.to_owned(),
            flags,
        })
    }

    /// The record as its file holds it.
    pub fn to_text(&self) -> String {
        let mut text = format!("{}\n", self.boot_id);
        for (name, index) in &self.flags {
            // Writing to a String cannot fail.
            let _infallible = writeln!(text, "{name} {index}");
        }
        text
    }

    /// The boot in which the flags were written.
    #[inline]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// The owned flags: each uplink with the index its interface had.
    #[inline]
    pub fn flags(&self) -> &BTreeMap<IfName, u32> {
        &self.flags
    }
}

/// Whether a text is a boot id: 1 to 64 letters, digits and `-`. The kernel's is a UUID.
fn is_boot_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// An interface index as the record writes it: decimal digits alone, not 0.
fn parse_index(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|index| *index != 0)
}

/// What the agent knows of an uplink flag it owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owned {
    /// The index of the interface whose flag it wrote.
    index: u32,
    /// Whether this run saw it on: one found off later on the same interface was reset.
    on: bool,
}

/// What the host knows of table `inet hopak-exit`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExitTable {
    /// Not in the ruleset.
    Absent,
    /// It may be in the ruleset: an `nft` call about it failed, or a record of an earlier run listed flags.
    Unknown,
    /// In the ruleset as this host loaded it, naming these uplinks.
    Loaded(BTreeSet<IfName>),
}

/// The writes a set step plans after reading the wanted flags ([`Uplinks::plan`]), for
/// [`Uplinks::commit`], and the owned flags it gave up, which that call reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UplinkPlan {
    /// Each uplink to write, with its interface index and whether its write is a reset.
    writes: Vec<(IfName, u32, bool)>,
    /// The owned flags found on while `net.ipv4.ip_forward` reads 1, no longer owned.
    given_up: Vec<IfName>,
}

impl UplinkPlan {
    /// The uplinks whose flag reads 0 and is to be written, with their interface indexes.
    pub fn writes(&self) -> impl Iterator<Item = (IfName, u32)> + '_ {
        self.writes.iter().map(|(name, index, _)| (*name, *index))
    }

    /// The uplinks whose owned flag read 1 while `net.ipv4.ip_forward` read 1, and that the step gave up
    /// as found on ([`UplinkChange::GivenUp`]).
    pub fn given_up(&self) -> impl Iterator<Item = IfName> + '_ {
        self.given_up.iter().copied()
    }

    /// Whether nothing is to be written.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }
}

/// The uplink flags as the host adapter keeps them from one apply to the next: which it owns, which it
/// found on, what went wrong, and the record and the exit table beside them. The module documentation has
/// the rules; [`LinuxHost::uplinks`](crate::LinuxHost::uplinks) shows it.
///
/// [`LinuxHost::apply`](crate::LinuxHost::apply) drives it in this order, which the tests of
/// `tests/uplink.rs` follow too: [`Self::clear`] first; then, at the end, [`Self::plan`],
/// [`Self::record`] with the planned writes, the exit table loaded for [`Self::table_wanted`],
/// [`Self::commit`], the exit table brought to the flags owned, and [`Self::record`] again; or
/// [`Self::suspend`] while no table of the agent's is in force. While the uplinks or the interfaces are not
/// known it neither clears nor plans: the exit table is checked for the flags owned, and
/// [`Self::suspend`], or [`Self::suspend_unread`] without the interfaces, runs if it is not in force.
///
/// The methods that take a [`Proc`] read and write files under it, and the record, and block while they
/// do; the agent runs them on a blocking thread.
#[derive(Debug, Default)]
pub struct Uplinks {
    /// The record file; `None`: no flag is written.
    path: Option<PathBuf>,
    /// The record as its file holds it, as read or as last written.
    written: Option<UplinkRecord>,
    /// The flags of a record read at start, not compared with this boot yet.
    pending: BTreeMap<IfName, u32>,
    owned: BTreeMap<IfName, Owned>,
    found_on: BTreeSet<IfName>,
    flag_faults: BTreeMap<IfName, UplinkFault>,
    record_fault: Option<UplinkFault>,
    table_fault: Option<UplinkFault>,
    table: Option<ExitTable>,
    /// The boot id, read once.
    boot_id: Option<String>,
    resets: u64,
}

impl Uplinks {
    /// A tracker whose ownership is recorded in the file at `path`, read now. A missing file records
    /// nothing. A record that cannot be read or decoded owns nothing and is a fault, and the next record
    /// written replaces it. The record's flags are compared with the boot and the host at the first step
    /// that runs; until then they count as owned, so that step runs ([`Self::is_idle`]).
    ///
    /// Blocking: it reads the file, at most [`UplinkRecord::MAX_LEN`] bytes and one more.
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut uplinks = Self::default();
        match read_record(&path) {
            Ok(None) => {}
            Ok(Some(record)) => {
                uplinks.pending = record.flags.clone();
                if !uplinks.pending.is_empty() {
                    // An earlier run may have left its exit table behind.
                    uplinks.table = Some(ExitTable::Unknown);
                }
                uplinks.written = Some(record);
            }
            Err(fault) => uplinks.record_fault = Some(fault),
        }
        uplinks.path = Some(path);
        uplinks
    }

    /// A tracker of the same record file as this one that knows nothing else, for a host that lost what it
    /// kept, as when a blocking step did not come back. Its exit table may be in the ruleset.
    pub(crate) fn forgotten(&self) -> Self {
        Self {
            path: self.path.clone(),
            table: Some(ExitTable::Unknown),
            ..Self::default()
        }
    }

    /// The uplinks whose flag the agent owns, by name.
    pub fn owned(&self) -> impl Iterator<Item = IfName> + '_ {
        self.owned.keys().copied()
    }

    /// The wanted uplinks whose flag read 1 at the last set step without being owned: used, never written.
    /// One that is no longer wanted leaves the list at the next clear, which [`Self::is_idle`] asks for.
    pub fn found_on(&self) -> impl Iterator<Item = IfName> + '_ {
        self.found_on.iter().copied()
    }

    /// What could not be read or written at the last step that tried it: the flags in the order of their
    /// names, then the record, then the exit table.
    pub fn faults(&self) -> impl Iterator<Item = &UplinkFault> + '_ {
        self.flag_faults
            .values()
            .chain(&self.record_fault)
            .chain(&self.table_fault)
    }

    /// How often a set step found an owned flag reset behind the agent since the host was built.
    #[inline]
    pub fn resets(&self) -> u64 {
        self.resets
    }

    /// The record file, if the host keeps one.
    #[inline]
    pub fn record_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// What the faults now are about.
    pub(crate) fn fault_keys(&self) -> BTreeSet<FaultKey> {
        self.faults().map(UplinkFault::key).collect()
    }

    /// Whether the last `nft` call about the exit table failed.
    pub(crate) fn table_faulty(&self) -> bool {
        self.table_fault.is_some()
    }

    /// Whether table `inet hopak-exit` is in the ruleset as this host loaded it, as far as it knows.
    pub fn exit_table_loaded(&self) -> bool {
        matches!(self.table, Some(ExitTable::Loaded(_)))
    }

    /// Whether there is nothing to do for a state that wants no uplink: no flag owned, listed in the record
    /// file or found on, no exit table that may be in the ruleset, and no fault, which the next step would
    /// settle. Such a host makes no call for the uplinks. A flag found on asks for one clear, which forgets
    /// it, so that `status` stops showing an uplink of an exit that ended.
    pub fn is_idle(&self) -> bool {
        self.owned.is_empty()
            && self.pending.is_empty()
            && self.found_on.is_empty()
            && self
                .written
                .as_ref()
                .is_none_or(|written| written.flags.is_empty())
            && matches!(self.table, None | Some(ExitTable::Absent))
            && self.faults().next().is_none()
    }

    /// Clears every owned flag that `wanted` lacks, the first step of an apply: no exit spoke wants it, or
    /// the default route moved. A flag whose interface is gone or has another index than the one it was
    /// written on is not the agent's any more and is left alone; one that reads 0 needs no write. While
    /// `net.ipv4.ip_forward` reads 1 a flag that reads 1 is given up, not cleared. A flag that cannot be
    /// read or written stays owned, with its fault. Faults of uplinks neither wanted nor owned are dropped,
    /// and so are the flags found on that `wanted` lacks.
    ///
    /// `links` maps the host's interface names to their indexes. The caller then brings the exit table to
    /// the flags owned and writes the record ([`Self::record`]). With nothing wanted, this is the whole
    /// step, and a fault of the record from an earlier one is over unless that write fails again.
    ///
    /// Blocking: it reads and writes files under `proc`.
    pub fn clear(
        &mut self,
        proc: &Proc,
        wanted: &[IfName],
        links: &BTreeMap<IfName, u32>,
    ) -> Vec<UplinkChange> {
        if wanted.is_empty() {
            self.record_fault = None;
        }
        self.reconcile(proc);
        let gone: Vec<IfName> = self
            .owned
            .keys()
            .copied()
            .filter(|name| !wanted.contains(name))
            .collect();
        let changes = self.release(proc, &gone, links, UplinkChange::Cleared);
        let owned = &self.owned;
        self.flag_faults
            .retain(|name, _| wanted.contains(name) || owned.contains_key(name));
        self.found_on.retain(|name| wanted.contains(name));
        changes
    }

    /// Turns off every owned flag, because no table of the agent's is known to be in force, or table
    /// `inet hopak-exit` cannot be loaded: no chain would then hold back what the flag lets in. The flags
    /// are no longer owned, and the next set step writes them again as new ([`UplinkChange::Set`]). The
    /// rules of [`Self::clear`] hold: `net.ipv4.ip_forward` at 1 gives a flag up, and one of an interface
    /// created again is left alone.
    ///
    /// Blocking: it reads and writes files under `proc`.
    pub fn suspend(&mut self, proc: &Proc, links: &BTreeMap<IfName, u32>) -> Vec<UplinkChange> {
        self.reconcile(proc);
        let all: Vec<IfName> = self.owned.keys().copied().collect();
        self.release(proc, &all, links, UplinkChange::Suspended)
    }

    /// [`Self::suspend`] for a host whose interfaces could not be read: each owned flag is taken to be on the
    /// interface it was written on. A flag that would otherwise stay on with no table of the agent's holding
    /// back what it lets in goes off; the price is that the flag of an interface created again since, if it
    /// reads 1 while `net.ipv4.ip_forward` reads 0, goes off too.
    ///
    /// Blocking: it reads and writes files under `proc`.
    pub fn suspend_unread(&mut self, proc: &Proc) -> Vec<UplinkChange> {
        self.reconcile(proc);
        let written: BTreeMap<IfName, u32> = self
            .owned
            .iter()
            .map(|(name, owned)| (*name, owned.index))
            .collect();
        let all: Vec<IfName> = written.keys().copied().collect();
        self.release(proc, &all, &written, UplinkChange::Suspended)
    }

    /// Reads the flag of every wanted uplink and classifies it again, the first half of the last step of an
    /// apply. One that reads 1 is owned if the agent owns it on the same interface, and found on otherwise.
    /// An owned one that reads 1 while `net.ipv4.ip_forward` reads 1 is given up as found on, as
    /// [`Self::clear`] gives it up: the host forwards on every interface, as Docker has it once it starts,
    /// and the exit table that goes with an owned flag would drop what the host forwards from the uplink.
    /// Only then is `ip_forward` read; while it cannot be, the flag stays owned, with a fault. One that reads
    /// 0 is to be written, as a reset if this run saw it on, on the same interface. An uplink without an
    /// interface, or whose flag cannot be read, is a fault. A fault of the record from an earlier step is
    /// over: the record is written again in this one, and a failure there is its fault.
    ///
    /// Blocking: it reads files under `proc`.
    pub fn plan(&mut self, proc: &Proc, wanted: &[IfName], links: &BTreeMap<IfName, u32>) -> UplinkPlan {
        self.record_fault = None;
        self.reconcile(proc);
        let mut plan = UplinkPlan::default();
        let mut found_on = BTreeSet::new();
        for name in wanted {
            let Some(index) = links.get(name).copied() else {
                self.owned.remove(name);
                self.flag_faults
                    .insert(*name, UplinkFault::NoInterface { uplink: *name });
                continue;
            };
            let same = self.owned.get(name).filter(|owned| owned.index == index).copied();
            match read_flag(proc, *name) {
                Ok(Flag::On) if same.is_some() => match proc.flag(IP_FORWARD) {
                    Ok(Flag::On) => {
                        // The host forwards on every interface now: the flag is its own as well.
                        self.flag_faults.remove(name);
                        self.owned.remove(name);
                        found_on.insert(*name);
                        plan.given_up.push(*name);
                    }
                    Ok(Flag::Off | Flag::Missing) => {
                        self.flag_faults.remove(name);
                        self.owned.insert(*name, Owned { index, on: true });
                    }
                    Err(error) => {
                        self.owned.insert(*name, Owned { index, on: true });
                        self.flag_faults.insert(
                            *name,
                            UplinkFault::Flag {
                                uplink: *name,
                                error: SysctlError::Read(error),
                            },
                        );
                    }
                },
                Ok(Flag::On) => {
                    // Not the agent's: on before it looked, or on an interface created again.
                    self.flag_faults.remove(name);
                    self.owned.remove(name);
                    found_on.insert(*name);
                }
                Ok(Flag::Off) => {
                    // Owned again once it is written: an owned flag reads 1.
                    self.owned.remove(name);
                    let reset = same.is_some_and(|owned| owned.on);
                    plan.writes.push((*name, index, reset));
                }
                Ok(Flag::Missing) => {
                    self.owned.remove(name);
                    let path = proc.uplink_forwarding_path(*name);
                    self.flag_faults.insert(
                        *name,
                        UplinkFault::Flag {
                            uplink: *name,
                            error: SysctlError::Missing { path },
                        },
                    );
                }
                Err(error) => {
                    self.flag_faults
                        .insert(*name, UplinkFault::Flag { uplink: *name, error });
                }
            }
        }
        self.found_on = found_on;
        plan
    }

    /// The uplinks table `inet hopak-exit` must name before the flags of `plan` are written: those owned
    /// and those to be written.
    pub fn table_wanted(&self, plan: &UplinkPlan) -> BTreeSet<IfName> {
        self.owned
            .keys()
            .copied()
            .chain(plan.writes().map(|(name, _)| name))
            .collect()
    }

    /// The uplinks table `inet hopak-exit` names now as far as this host knows: `None` if it may be in the
    /// ruleset with names it does not know, and the empty set if it is not in the ruleset.
    pub(crate) fn table_names(&self) -> Option<BTreeSet<IfName>> {
        match &self.table {
            None | Some(ExitTable::Absent) => Some(BTreeSet::new()),
            Some(ExitTable::Unknown) => None,
            Some(ExitTable::Loaded(names)) => Some(names.clone()),
        }
    }

    /// Notes that the exit table naming `names` is in force, or, for none, not in the ruleset.
    pub(crate) fn table_is(&mut self, names: BTreeSet<IfName>) {
        self.table = Some(if names.is_empty() {
            ExitTable::Absent
        } else {
            ExitTable::Loaded(names)
        });
    }

    /// Notes that the exit table is as the wanted uplinks need it, or that no uplink wants it: a fault of an
    /// earlier `nft` call about it is over. Removing the table after a load failed is no such moment.
    pub(crate) fn table_settled(&mut self) {
        self.table_fault = None;
    }

    /// Notes that an `nft` call about the exit table failed: it may be in the ruleset or not.
    pub(crate) fn table_failed(&mut self, error: NftError) {
        self.table = Some(ExitTable::Unknown);
        self.table_fault = Some(UplinkFault::Table(error));
    }

    /// Writes the record, synced and renamed, if it would change: the boot id and the flags owned, with
    /// `planned` beside them, the flags about to be written from 0 to 1. `true` if the file holds them
    /// now. Without a record file, or without the boot id, nothing can be recorded: `true` only if nothing
    /// is owned or planned. A write that fails is a fault, and leaves the file as it was; a success clears
    /// no fault, which a step's first call settles ([`Self::clear`] with nothing wanted, [`Self::plan`]).
    ///
    /// Blocking: it reads the boot id under `proc` once, and writes the record file.
    pub fn record(&mut self, proc: &Proc, planned: impl IntoIterator<Item = (IfName, u32)>) -> bool {
        let mut flags: BTreeMap<IfName, u32> = self
            .owned
            .iter()
            .map(|(name, owned)| (*name, owned.index))
            .collect();
        flags.extend(planned);
        let Some(path) = self.path.clone() else {
            if flags.is_empty() {
                return true;
            }
            self.record_fault = Some(UplinkFault::NoRecord);
            return false;
        };
        // Nothing to record and nothing recorded: the file may stay as it is, and the boot id unread.
        if flags.is_empty()
            && self
                .written
                .as_ref()
                .is_none_or(|written| written.flags.is_empty())
        {
            return true;
        }
        let Some(boot_id) = self.boot_id(proc) else {
            return false;
        };
        let record = match UplinkRecord::new(&boot_id, flags) {
            Ok(record) => record,
            Err(source) => {
                self.record_fault = Some(UplinkFault::BadRecord { path, source });
                return false;
            }
        };
        if self.written.as_ref() == Some(&record) {
            return true;
        }
        match write_atomic(&path, record.to_text().as_bytes()) {
            Ok(()) => {
                self.written = Some(record);
                true
            }
            Err(source) => {
                self.record_fault = Some(UplinkFault::WriteRecord { path, source });
                false
            }
        }
    }

    /// Writes the flags `plan` holds, the second half of the last step of an apply, if `ready`: the record
    /// lists them and table `inet hopak-exit` naming them is in force. Each flag written is owned from now
    /// on. Not ready, nothing is written. A flag that cannot be written is a fault and not owned. The flags
    /// that [`Self::plan`] gave up come first in what it returns, ready or not.
    ///
    /// Blocking: it writes files under `proc`.
    pub fn commit(&mut self, proc: &Proc, plan: UplinkPlan, ready: bool) -> Vec<UplinkChange> {
        let mut changes: Vec<UplinkChange> = plan.given_up.into_iter().map(UplinkChange::GivenUp).collect();
        if !ready {
            return changes;
        }
        for (name, index, reset) in plan.writes {
            match write_flag(proc, name, true) {
                Ok(()) => {
                    self.flag_faults.remove(&name);
                    self.owned.insert(name, Owned { index, on: true });
                    if reset {
                        self.resets = self.resets.saturating_add(1);
                        changes.push(UplinkChange::Reset(name));
                    } else {
                        changes.push(UplinkChange::Set(name));
                    }
                }
                Err(error) => {
                    self.flag_faults
                        .insert(name, UplinkFault::Flag { uplink: name, error });
                }
            }
        }
        changes
    }

    /// Lets go of the owned flags of `names`, writing 0 to each that reads 1 on the interface it was written
    /// on, unless `net.ipv4.ip_forward` reads 1; `change` names what a write was.
    fn release(
        &mut self,
        proc: &Proc,
        names: &[IfName],
        links: &BTreeMap<IfName, u32>,
        change: fn(IfName) -> UplinkChange,
    ) -> Vec<UplinkChange> {
        let mut changes = Vec::new();
        for name in names {
            let Some(owned) = self.owned.get(name).copied() else {
                continue;
            };
            if links.get(name) != Some(&owned.index) {
                // Gone, or created again: the flag there is not the one the agent wrote.
                self.owned.remove(name);
                self.flag_faults.remove(name);
                continue;
            }
            let outcome = match read_flag(proc, *name) {
                // While the host forwards on every interface, clearing the flag would cut what it set up.
                Ok(Flag::On) => match proc.flag(IP_FORWARD) {
                    Ok(Flag::On) => Ok(Some(UplinkChange::GivenUp(*name))),
                    Ok(Flag::Off | Flag::Missing) => {
                        write_flag(proc, *name, false).map(|()| Some(change(*name)))
                    }
                    Err(error) => Err(SysctlError::Read(error)),
                },
                Ok(Flag::Off | Flag::Missing) => Ok(None),
                Err(error) => Err(error),
            };
            match outcome {
                Ok(change) => {
                    self.owned.remove(name);
                    self.flag_faults.remove(name);
                    changes.extend(change);
                }
                Err(error) => {
                    self.flag_faults
                        .insert(*name, UplinkFault::Flag { uplink: *name, error });
                }
            }
        }
        changes
    }

    /// Compares the flags of a record read at start with this boot: in the same boot they are owned, still
    /// to be compared with the host by the step that runs; a record of another boot, or a boot id that
    /// cannot be read, owns nothing. Every step runs it first; the host runs it alone before it checks the
    /// exit table for the flags owned while it cannot tell which uplinks are wanted.
    ///
    /// Blocking: it reads the boot id under `proc` once.
    pub(crate) fn reconcile(&mut self, proc: &Proc) {
        if self.pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending);
        let recorded = self.written.as_ref().map(|written| written.boot_id.clone());
        if self.boot_id(proc).is_some() && self.boot_id == recorded {
            for (name, index) in pending {
                self.owned.entry(name).or_insert(Owned { index, on: false });
            }
        }
    }

    /// The boot id, read once; `None`, with a fault, if it cannot be read.
    fn boot_id(&mut self, proc: &Proc) -> Option<String> {
        if self.boot_id.is_none() {
            match proc.boot_id() {
                Ok(boot_id) => self.boot_id = Some(boot_id),
                Err(error) => {
                    self.record_fault = Some(UplinkFault::BootId(error));
                    return None;
                }
            }
        }
        self.boot_id.clone()
    }
}

/// The text that `nft -f -` reads to replace table `inet hopak-exit` in one transaction (DESIGN.md section
/// 8.3, row 138): one forward base chain with one rule per uplink, in rising order, that drops IPv4 entering
/// it unless it leaves through `hpk-gw0` or through the same uplink. The flag at 0 kept the kernel from
/// routing IPv4 that entered there, so the hub routes no more for the LAN than before, but a packet sent
/// back out of the link it came from, which reaches nothing its sender could not reach on that link. The
/// masqueraded replies to the exit spokes leave through `hpk-gw0` and go on to `inet hopak`.
///
/// The uplink stands beside `hpk-gw0` for a bridge uplink, such as a hub's `br0` with its network card and
/// the taps of virtual machines enslaved: with `br_netfilter` loaded and `bridge-nf-call-iptables` at 1,
/// the kernel hands IPv4 bridged between the ports to the forward hook with the bridge as both interfaces,
/// whatever the flag, and dropping it would cut every guest's IPv4. IPv6 is left alone: the agent writes no
/// IPv6 flag of an uplink. The pair stands in a set in the order of its bytes, as `nft list` prints it; the
/// same uplinks give the same text.
pub fn exit_table_text(uplinks: &BTreeSet<IfName>) -> String {
    let spokes = DeviceId::Gateway.interface();
    let mesh = DeviceId::Mesh.interface();
    let rules = uplinks.iter().map(|uplink| {
        let mut leaving = vec![uplink.as_str(), spokes, mesh];
        leaving.sort_unstable();
        leaving.dedup();
        let set = leaving
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("\t\tmeta nfproto ipv4 iifname \"{uplink}\" oifname != {{ {set} }} drop")
    });
    [
        format!("# Table {EXIT_TABLE}, generated by hopak (DESIGN.md sections 8.3 and 9.2)."),
        format!("table {EXIT_TABLE}"),
        format!("delete table {EXIT_TABLE}"),
        format!("table {EXIT_TABLE} {{"),
        "\tchain forward {".to_owned(),
        format!("\t\ttype filter hook forward priority {EXIT_PRIORITY}; policy accept;"),
    ]
    .into_iter()
    .chain(rules)
    .chain(["\t}".to_owned(), "}".to_owned()])
    .fold(String::new(), |mut text, line| {
        text.push_str(&line);
        text.push('\n');
        text
    })
}

/// Reads the record file: `None` if there is none.
fn read_record(path: &Path) -> Result<Option<UplinkRecord>, UplinkFault> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(UplinkFault::ReadRecord {
                path: path.to_owned(),
                source,
            });
        }
    };
    let mut bytes = Vec::new();
    let limit = u64::try_from(UplinkRecord::MAX_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|source| UplinkFault::ReadRecord {
            path: path.to_owned(),
            source,
        })?;
    UplinkRecord::parse(&bytes)
        .map(Some)
        .map_err(|source| UplinkFault::BadRecord {
            path: path.to_owned(),
            source,
        })
}

/// Writes `bytes` to `path` so that a crash leaves the old content or the new, never a part: a temporary
/// file beside it with mode 0600, synced, renamed over `path`, then the directory synced.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

fn read_flag(proc: &Proc, uplink: IfName) -> Result<Flag, SysctlError> {
    proc.uplink_forwarding(uplink).map_err(SysctlError::Read)
}

/// Writes the uplink's flag: `1` for on, `0` for off. The file must exist: one that does not is never
/// created.
fn write_flag(proc: &Proc, uplink: IfName, on: bool) -> Result<(), SysctlError> {
    let path = proc.uplink_forwarding_path(uplink);
    let value: &[u8] = if on { b"1\n" } else { b"0\n" };
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .and_then(|mut file| file.write_all(value))
        .map_err(|source| SysctlError::Write { path, source })
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<UplinkFault>();
    is_error::<RecordError>();
    is_error::<IfNameError>();
    assert!(size_of::<UplinkFault>() <= 128, "keep the fault small");
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_order_by_their_bytes_and_pad_with_zeros() {
        let names: BTreeSet<IfName> = ["wlan0", "eth0.100", "eth0", "up0"]
            .into_iter()
            .map(|name| IfName::new(name).unwrap())
            .collect();
        let sorted: Vec<&str> = names.iter().map(IfName::as_str).collect();
        assert_eq!(sorted, ["eth0", "eth0.100", "up0", "wlan0"]);
        let long = IfName::new("enp3s0f1np1.100").unwrap();
        assert_eq!(long.as_str().len(), IFNAME_MAX);
        assert_eq!(format!("{long:?}"), "IfName(\"enp3s0f1np1.100\")");
    }
}
