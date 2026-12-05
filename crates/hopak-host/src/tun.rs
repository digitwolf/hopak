//! Opens a Linux Layer-3 TUN device (`/dev/net/tun`) with optional `IFF_VNET_HDR` GSO/GRO offload
//! (`TUNSETVNETHDRSZ` + `TUNSETOFFLOAD`) and `IFF_MULTI_QUEUE` queues, and sets its MTU for userspace
//! tunnel backends (`hopak-quinn`, `designs/quinn-pqc-backend.md` section 8.1).
#![expect(
    unsafe_code,
    reason = "Linux TUNSETIFF, TUNSETVNETHDRSZ, TUNSETOFFLOAD, SIOCSIFMTU lack safe rustix wrappers"
)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::OwnedFd;
use std::ptr;

use rustix::io::{Errno, ioctl_fioclex, ioctl_fionbio};
use rustix::ioctl::{IntegerSetter, Opcode, Setter, Updater, ioctl, opcode};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};

/// Maximum interface name bytes before the trailing NUL in `struct ifreq` (`IFNAMSIZ = 16`).
const MAX_IFNAME_LEN: usize = 15;
/// `IFF_TUN` (`0x0001`) from `<linux/if_tun.h>`: Layer-3 IP tunnel device.
const IFF_TUN: i16 = 0x0001;
/// `IFF_MULTI_QUEUE` (`0x0100`) from `<linux/if_tun.h>`: allow attaching multiple queue fds.
const IFF_MULTI_QUEUE: i16 = 0x0100;
/// `IFF_NO_PI` (`0x1000`) from `<linux/if_tun.h>`: omit the 4-byte packet-information prefix.
const IFF_NO_PI: i16 = 0x1000;
/// `IFF_VNET_HDR` (`0x4000`) from `<linux/if_tun.h>`: prepend `struct virtio_net_hdr` for offload.
const IFF_VNET_HDR: i16 = 0x4000;
/// `IFF_TUN | IFF_NO_PI` (`0x1001`): bare IPv4/IPv6 packets with no 4-byte packet-information prefix.
const IFF_TUN_NO_PI: i16 = IFF_TUN | IFF_NO_PI;

/// `TUNSETIFF` (`_IOW('T', 202, int)`) from `<linux/if_tun.h>`.
const TUNSETIFF: Opcode = opcode::write::<i32>(b'T', 202);
/// `TUNSETOFFLOAD` (`_IOW('T', 208, unsigned int)`) from `<linux/if_tun.h>`.
///
/// Linux passes the `TUN_F_*` bitmask directly as the integer `ioctl` argument (`unsigned long`),
/// not through a userspace pointer.
const TUNSETOFFLOAD: Opcode = opcode::write::<u32>(b'T', 208);
/// `TUNSETVNETHDRSZ` (`_IOW('T', 216, int)`) from `<linux/if_tun.h>`.
const TUNSETVNETHDRSZ: Opcode = opcode::write::<i32>(b'T', 216);
/// `SIOCSIFMTU` (`0x8922`) from `<linux/sockios.h>`.
const SIOCSIFMTU: Opcode = 0x8922;

/// `TUN_F_CSUM` (`0x01`) from `<linux/if_tun.h>`: partial checksum offload via `virtio_net_hdr`.
const TUN_F_CSUM: usize = 0x01;
/// `TUN_F_TSO4` (`0x02`) from `<linux/if_tun.h>`: IPv4 TCP segmentation offload.
const TUN_F_TSO4: usize = 0x02;
/// `TUN_F_TSO6` (`0x04`) from `<linux/if_tun.h>`: IPv6 TCP segmentation offload.
const TUN_F_TSO6: usize = 0x04;
/// Standard L3 checksum + IPv4/IPv6 TSO offload mask negotiated when `IFF_VNET_HDR` is active.
const DEFAULT_TUN_OFFLOAD: usize = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;

/// Size in bytes of Linux `struct virtio_net_hdr` v1 (`flags`, `gso_type`, `hdr_len`, `gso_size`,
/// `csum_start`, `csum_offset`).
///
/// Changing this value breaks framing agreement between `/dev/net/tun` (`TUNSETVNETHDRSZ`) and
/// userspace GSO/GRO codecs (`hopak-quinn` `Framing::VirtioNetV1`).
pub const VIRTIO_NET_HDR_LEN: usize = 10;
/// `c_int` byte length passed to `TUNSETVNETHDRSZ` matching [`VIRTIO_NET_HDR_LEN`].
const VIRTIO_NET_HDR_SZ: i32 = 10;
/// Upper bound on queues requested in [`open_linux_tun_with_offload`], matching Linux's
/// `MAX_TAP_QUEUES` (`256`) in `drivers/net/tun.c` so untrusted/large counts never trigger an
/// allocation abort under `panic = "abort"`.
pub const MAX_TUN_QUEUES: usize = 256;

/// Negotiated kernel offload and queue capabilities of an opened Linux TUN device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TunCapabilities {
    /// `true` when `IFF_VNET_HDR`, `TUNSETVNETHDRSZ = 10` (`struct virtio_net_hdr` v1), and
    /// `TUNSETOFFLOAD` (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`) are active on the device.
    pub vnet_hdr: bool,
    /// `true` when `IFF_MULTI_QUEUE` was negotiated and multiple queues are attached.
    pub multi_queue: bool,
}

/// An opened Linux Layer-3 TUN device with its non-blocking queue descriptors and negotiated kernel
/// capabilities.
#[derive(Debug)]
pub struct LinuxTun {
    /// Attached `/dev/net/tun` queue handles, each configured with `O_NONBLOCK` and `O_CLOEXEC`.
    pub queues: Vec<File>,
    /// Offload and multi-queue capabilities negotiated with the kernel.
    pub caps: TunCapabilities,
}

/// Kernel `struct ifreq` layout (`16`-byte NUL-terminated `ifr_name` + `24`-byte union, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy)]
struct IfReq {
    name: [u8; 16],
    union_bytes: [u8; 24],
}

impl IfReq {
    fn with_flags(ifname: &str, flags: i16) -> io::Result<Self> {
        let mut req = Self::named(ifname)?;
        if let Some(dst) = req.union_bytes.get_mut(..2) {
            dst.copy_from_slice(&flags.to_ne_bytes());
        }
        Ok(req)
    }

    fn with_mtu(ifname: &str, mtu: u16) -> io::Result<Self> {
        let mut req = Self::named(ifname)?;
        if let Some(dst) = req.union_bytes.get_mut(..4) {
            dst.copy_from_slice(&i32::from(mtu).to_ne_bytes());
        }
        Ok(req)
    }

    fn named(ifname: &str) -> io::Result<Self> {
        let bytes = ifname.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_IFNAME_LEN || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Linux TUN interface name",
            ));
        }
        let mut name = [0_u8; 16];
        if let Some(dst) = name.get_mut(..bytes.len()) {
            dst.copy_from_slice(bytes);
        }
        Ok(Self {
            name,
            union_bytes: [0_u8; 24],
        })
    }
}

/// Failure phase of a single TUN open attempt, used to drive deterministic capability fallback.
#[derive(Debug)]
enum AttemptError {
    /// Opening `/dev/net/tun` failed before any `ioctl`.
    Open(io::Error),
    /// Setting `O_CLOEXEC` or `O_NONBLOCK` on the opened descriptor failed.
    FdFlags(io::Error),
    /// `TUNSETIFF` failed on the first queue.
    SetIffFirst(io::Error),
    /// `TUNSETVNETHDRSZ` or `TUNSETOFFLOAD` failed after `TUNSETIFF` succeeded.
    Offload { step: &'static str, source: io::Error },
    /// Attaching an additional queue (`queue_idx >= 1`) failed.
    AttachQueue { queue_idx: usize, source: io::Error },
}

impl AttemptError {
    fn into_io_error(self) -> io::Error {
        match self {
            Self::Open(err)
            | Self::FdFlags(err)
            | Self::SetIffFirst(err)
            | Self::Offload { source: err, .. }
            | Self::AttachQueue { source: err, .. } => err,
        }
    }
}

const fn iff_flags_for(caps: TunCapabilities) -> i16 {
    let mut flags = IFF_TUN_NO_PI;
    if caps.vnet_hdr {
        flags |= IFF_VNET_HDR;
    }
    if caps.multi_queue {
        flags |= IFF_MULTI_QUEUE;
    }
    flags
}

fn is_flag_unsupported(err: &io::Error) -> bool {
    matches!(
        Errno::from_io_error(err),
        Some(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS | Errno::NOTTY | Errno::PROTONOSUPPORT)
    )
}

fn is_offload_fallback_error(err: &io::Error) -> bool {
    is_flag_unsupported(err) || matches!(Errno::from_io_error(err), Some(Errno::PERM | Errno::ACCESS))
}

fn is_multi_queue_fallback_error(err: &io::Error) -> bool {
    is_flag_unsupported(err)
        || matches!(
            Errno::from_io_error(err),
            Some(Errno::BUSY | Errno::MFILE | Errno::NFILE)
        )
}

fn configure_tun_fd_flags(file: &File) -> io::Result<()> {
    // `OpenOptions::open` already passes `O_CLOEXEC` atomically on Unix; `FIOCLEX` makes the
    // invariant explicit and `FIONBIO` sets `O_NONBLOCK` without arch-specific flag constants.
    ioctl_fioclex(file).map_err(io::Error::from)?;
    ioctl_fionbio(file, true).map_err(io::Error::from)?;
    Ok(())
}

fn set_tun_iff(file: &File, mut req: IfReq) -> io::Result<()> {
    // SAFETY: `TUNSETIFF` (`_IOW('T', 202, int)`) is the Linux `/dev/net/tun` ioctl that reads a
    // 40-byte `struct ifreq` (`ifr_name` + `ifr_flags` at offset 16) and writes the resolved
    // `struct ifreq` back to userspace via `copy_to_user`. `Updater` marks `IS_MUTATING = true`
    // so `rustix` emits a mutating syscall rather than `options(readonly)`.
    let set_iff = unsafe { Updater::<TUNSETIFF, IfReq>::new(&mut req) };
    // SAFETY: `file` is an open `/dev/net/tun` character device owned exclusively here, and
    // `set_iff` holds an exclusive mutable pointer to an initialized, 8-byte-aligned `IfReq`
    // valid for both kernel read and writeback for the duration of the syscall.
    unsafe { ioctl(file, set_iff) }.map_err(io::Error::from)
}

fn set_tun_vnet_hdr_sz(file: &File, hdr_sz: i32) -> io::Result<()> {
    // SAFETY: `TUNSETVNETHDRSZ` (`_IOW('T', 216, int)`) is the Linux `/dev/net/tun` ioctl that
    // reads a `c_int` (`i32`) `virtio_net_hdr` byte length from its pointer argument.
    let set_hdr_sz = unsafe { Setter::<TUNSETVNETHDRSZ, i32>::new(hdr_sz) };
    // SAFETY: `file` is an open `/dev/net/tun` descriptor bound via `TUNSETIFF`, and `set_hdr_sz`
    // points to an initialized `i32` valid for the duration of the syscall.
    unsafe { ioctl(file, set_hdr_sz) }.map_err(io::Error::from)
}

fn set_tun_offload(file: &File, offload_flags: usize) -> io::Result<()> {
    // SAFETY: `TUNSETOFFLOAD` (`_IOW('T', 208, unsigned int)`) is the Linux `/dev/net/tun` ioctl
    // whose third argument is an integer `TUN_F_*` bitmask passed by value (not a pointer).
    // `without_provenance_mut` preserves strict provenance when carrying the integer argument.
    let set_offload = unsafe {
        IntegerSetter::<TUNSETOFFLOAD>::new_pointer(ptr::without_provenance_mut::<c_void>(offload_flags))
    };
    // SAFETY: `file` is an open `/dev/net/tun` descriptor bound via `TUNSETIFF` with `IFF_VNET_HDR`,
    // and `set_offload` carries the integer `TUN_F_*` offload bitmask expected by the kernel.
    unsafe { ioctl(file, set_offload) }.map_err(io::Error::from)
}

fn set_interface_mtu(mtu_req: IfReq) -> io::Result<()> {
    let ctl_sock = socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
        .map_err(io::Error::from)?;

    // SAFETY: `SIOCSIFMTU` (`0x8922`) is the Linux socket ioctl that reads `struct ifreq` (`ifr_name`
    // + `ifr_mtu` `c_int` at offset 16) to set the link MTU.
    let set_mtu = unsafe { Setter::<SIOCSIFMTU, IfReq>::new(mtu_req) };
    // SAFETY: `ctl_sock` is a valid open `AF_INET` datagram socket and `set_mtu` holds a valid
    // NUL-terminated `IfReq` naming the TUN interface attached above.
    unsafe { ioctl(&ctl_sock, set_mtu) }.map_err(io::Error::from)
}

fn open_tun_file() -> Result<File, AttemptError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(AttemptError::Open)?;
    configure_tun_fd_flags(&file).map_err(AttemptError::FdFlags)?;
    Ok(file)
}

fn try_open_linux_tun_queues(
    ifname: &str,
    caps: TunCapabilities,
    queue_count: usize,
) -> Result<Vec<File>, AttemptError> {
    if queue_count == 0 || queue_count > MAX_TUN_QUEUES {
        return Err(AttemptError::Open(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN queue count out of supported range",
        )));
    }
    let flags = iff_flags_for(caps);
    let mut queues = Vec::with_capacity(queue_count);

    // Queue 0 creates and binds the TUN device.
    let first = open_tun_file()?;
    let tun_req = IfReq::with_flags(ifname, flags).map_err(AttemptError::SetIffFirst)?;
    set_tun_iff(&first, tun_req).map_err(AttemptError::SetIffFirst)?;

    if caps.vnet_hdr {
        set_tun_vnet_hdr_sz(&first, VIRTIO_NET_HDR_SZ).map_err(|source| AttemptError::Offload {
            step: "TUNSETVNETHDRSZ",
            source,
        })?;
        set_tun_offload(&first, DEFAULT_TUN_OFFLOAD).map_err(|source| AttemptError::Offload {
            step: "TUNSETOFFLOAD",
            source,
        })?;
    }
    queues.push(first);

    // Attach remaining queues when `IFF_MULTI_QUEUE` is active. Any failure drops `queues` (closing
    // queue 0 and removing the transient device) so the caller can cleanly fall back to 1 queue.
    for queue_idx in 1..queue_count {
        let queue_file = open_tun_file().map_err(|err| AttemptError::AttachQueue {
            queue_idx,
            source: err.into_io_error(),
        })?;
        let req = IfReq::with_flags(ifname, flags)
            .map_err(|source| AttemptError::AttachQueue { queue_idx, source })?;
        set_tun_iff(&queue_file, req).map_err(|source| AttemptError::AttachQueue { queue_idx, source })?;
        if caps.vnet_hdr {
            set_tun_vnet_hdr_sz(&queue_file, VIRTIO_NET_HDR_SZ)
                .map_err(|source| AttemptError::AttachQueue { queue_idx, source })?;
        }
        queues.push(queue_file);
    }

    Ok(queues)
}

fn open_without_vnet_hdr<Q, F>(
    ifname: &str,
    desired_queues: usize,
    try_open: &mut F,
) -> io::Result<(Vec<Q>, TunCapabilities)>
where
    F: FnMut(TunCapabilities, usize) -> Result<Vec<Q>, AttemptError>,
{
    let want_mq = desired_queues > 1;
    let caps = TunCapabilities {
        vnet_hdr: false,
        multi_queue: want_mq,
    };
    match try_open(caps, desired_queues) {
        Ok(queues) => Ok((queues, caps)),
        Err(AttemptError::SetIffFirst(source)) if want_mq && is_flag_unsupported(&source) => {
            tracing::warn!(
                ifname,
                desired_queues,
                error = %source,
                "Linux TUN IFF_MULTI_QUEUE unsupported; falling back to single queue"
            );
            let plain = TunCapabilities::default();
            try_open(plain, 1)
                .map(|queues| (queues, plain))
                .map_err(AttemptError::into_io_error)
        }
        Err(AttemptError::AttachQueue { queue_idx, source })
            if want_mq && is_multi_queue_fallback_error(&source) =>
        {
            tracing::warn!(
                ifname,
                queue_idx,
                desired_queues,
                error = %source,
                "Linux TUN multi-queue attach failed; falling back to single queue"
            );
            let plain = TunCapabilities::default();
            try_open(plain, 1)
                .map(|queues| (queues, plain))
                .map_err(AttemptError::into_io_error)
        }
        Err(other) => Err(other.into_io_error()),
    }
}

fn open_single_queue_with_vnet_fallback<Q, F>(
    ifname: &str,
    try_open: &mut F,
) -> io::Result<(Vec<Q>, TunCapabilities)>
where
    F: FnMut(TunCapabilities, usize) -> Result<Vec<Q>, AttemptError>,
{
    let single_vnet = TunCapabilities {
        vnet_hdr: true,
        multi_queue: false,
    };
    match try_open(single_vnet, 1) {
        Ok(queues) => Ok((queues, single_vnet)),
        Err(AttemptError::Offload { step, source }) if is_offload_fallback_error(&source) => {
            tracing::warn!(
                ifname,
                step,
                error = %source,
                "Linux TUN vnet offload unsupported on single-queue fallback; falling back to plain TUN"
            );
            let plain = TunCapabilities::default();
            try_open(plain, 1)
                .map(|queues| (queues, plain))
                .map_err(AttemptError::into_io_error)
        }
        Err(AttemptError::SetIffFirst(source)) if is_flag_unsupported(&source) => {
            tracing::warn!(
                ifname,
                error = %source,
                "Linux TUN IFF_VNET_HDR unsupported on single-queue fallback; falling back to plain TUN"
            );
            let plain = TunCapabilities::default();
            try_open(plain, 1)
                .map(|queues| (queues, plain))
                .map_err(AttemptError::into_io_error)
        }
        Err(other) => Err(other.into_io_error()),
    }
}

fn open_with_fallback<Q, F>(
    ifname: &str,
    desired_queues: usize,
    mut try_open: F,
) -> io::Result<(Vec<Q>, TunCapabilities)>
where
    F: FnMut(TunCapabilities, usize) -> Result<Vec<Q>, AttemptError>,
{
    let want_mq = desired_queues > 1;
    let initial = TunCapabilities {
        vnet_hdr: true,
        multi_queue: want_mq,
    };

    match try_open(initial, desired_queues) {
        Ok(queues) => Ok((queues, initial)),
        Err(AttemptError::Open(err) | AttemptError::FdFlags(err)) => Err(err),
        Err(AttemptError::Offload { step, source }) if is_offload_fallback_error(&source) => {
            tracing::warn!(
                ifname,
                step,
                error = %source,
                "Linux TUN vnet offload unsupported; falling back to plain IFF_TUN | IFF_NO_PI"
            );
            open_without_vnet_hdr(ifname, desired_queues, &mut try_open)
        }
        Err(AttemptError::AttachQueue { queue_idx, source })
            if want_mq && is_multi_queue_fallback_error(&source) =>
        {
            tracing::warn!(
                ifname,
                queue_idx,
                desired_queues,
                error = %source,
                "Linux TUN multi-queue attach failed; falling back to single queue"
            );
            open_single_queue_with_vnet_fallback(ifname, &mut try_open)
        }
        Err(AttemptError::SetIffFirst(source)) if is_flag_unsupported(&source) => {
            if want_mq {
                // Either `IFF_MULTI_QUEUE` or `IFF_VNET_HDR` (or both) was refused. Prefer keeping
                // `IFF_VNET_HDR` on a single queue first because GSO/GRO offload has the larger
                // throughput impact.
                let single_vnet = TunCapabilities {
                    vnet_hdr: true,
                    multi_queue: false,
                };
                match try_open(single_vnet, 1) {
                    Ok(queues) => {
                        tracing::warn!(
                            ifname,
                            desired_queues,
                            error = %source,
                            "Linux TUN IFF_MULTI_QUEUE unsupported; falling back to single queue + vnet_hdr"
                        );
                        Ok((queues, single_vnet))
                    }
                    Err(AttemptError::Offload {
                        step,
                        source: offload_err,
                    }) if is_offload_fallback_error(&offload_err) => {
                        tracing::warn!(
                            ifname,
                            desired_queues,
                            step,
                            set_iff_error = %source,
                            offload_error = %offload_err,
                            "Linux TUN multi-queue and offload unsupported; falling back to plain TUN"
                        );
                        let plain = TunCapabilities::default();
                        try_open(plain, 1)
                            .map(|queues| (queues, plain))
                            .map_err(AttemptError::into_io_error)
                    }
                    Err(AttemptError::SetIffFirst(vnet_err)) if is_flag_unsupported(&vnet_err) => {
                        tracing::warn!(
                            ifname,
                            error = %vnet_err,
                            "Linux TUN IFF_VNET_HDR unsupported; falling back to plain IFF_TUN | IFF_NO_PI"
                        );
                        open_without_vnet_hdr(ifname, desired_queues, &mut try_open)
                    }
                    Err(other) => Err(other.into_io_error()),
                }
            } else {
                tracing::warn!(
                    ifname,
                    error = %source,
                    "Linux TUN IFF_VNET_HDR unsupported; falling back to plain IFF_TUN | IFF_NO_PI"
                );
                let plain = TunCapabilities::default();
                try_open(plain, 1)
                    .map(|queues| (queues, plain))
                    .map_err(AttemptError::into_io_error)
            }
        }
        Err(other) => Err(other.into_io_error()),
    }
}

/// Opens `/dev/net/tun`, binds it to `ifname` (`IFF_TUN | IFF_NO_PI`), configures `O_NONBLOCK` and
/// `O_CLOEXEC`, sets the link's MTU to `mtu`, and returns its owned descriptor.
///
/// Leaving the interface administratively down matches `KernelBackend::configure` (`DESIGN.md` section
/// 5.2): [`crate::LinuxHost::apply`] brings it up after table `inet hopak` is in force.
///
/// # Errors
///
/// Returns an [`io::Error`] if `ifname` is invalid, `/dev/net/tun` cannot be opened, or the kernel
/// refuses `TUNSETIFF` or `SIOCSIFMTU` (for example without `CAP_NET_ADMIN`).
pub fn open_linux_tun(ifname: &str, mtu: u16) -> io::Result<OwnedFd> {
    let tun_req = IfReq::with_flags(ifname, IFF_TUN_NO_PI)?;
    let mtu_req = IfReq::with_mtu(ifname, mtu)?;

    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    configure_tun_fd_flags(&file)?;
    set_tun_iff(&file, tun_req)?;
    set_interface_mtu(mtu_req)?;

    Ok(OwnedFd::from(file))
}

/// Opens `/dev/net/tun` on `ifname` with `IFF_VNET_HDR` + `TUNSETVNETHDRSZ` (10-byte
/// `struct virtio_net_hdr` v1) + `TUNSETOFFLOAD` (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`) and
/// optional `IFF_MULTI_QUEUE` (`desired_queues > 1`), configures `O_NONBLOCK` and `O_CLOEXEC` on
/// every queue descriptor, and sets the link MTU to `mtu`.
///
/// If the kernel or container refuses `IFF_VNET_HDR`, `TUNSETVNETHDRSZ`, `TUNSETOFFLOAD`, or
/// `IFF_MULTI_QUEUE`, this function logs a structured `tracing::warn!` and falls back cleanly
/// (ultimately to a single plain `IFF_TUN | IFF_NO_PI` queue) rather than failing startup. The
/// actual negotiated capabilities are reported in [`LinuxTun::caps`].
///
/// Leaving the interface administratively down matches `KernelBackend::configure` (`DESIGN.md` section
/// 5.2): [`crate::LinuxHost::apply`] brings it up after table `inet hopak` is in force.
///
/// # Errors
///
/// Returns an [`io::Error`] if `ifname` is invalid, `desired_queues` is `0` or exceeds
/// [`MAX_TUN_QUEUES`], `/dev/net/tun` cannot be opened, or the kernel refuses even plain
/// `IFF_TUN | IFF_NO_PI` / `SIOCSIFMTU` (for example without `CAP_NET_ADMIN`).
pub fn open_linux_tun_with_offload(ifname: &str, mtu: u16, desired_queues: usize) -> io::Result<LinuxTun> {
    if desired_queues == 0 || desired_queues > MAX_TUN_QUEUES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "desired_queues must be between 1 and MAX_TUN_QUEUES (256)",
        ));
    }
    let mtu_req = IfReq::with_mtu(ifname, mtu)?;

    let (queues, caps) = open_with_fallback(ifname, desired_queues, |caps, count| {
        try_open_linux_tun_queues(ifname, caps, count)
    })?;

    set_interface_mtu(mtu_req)?;

    Ok(LinuxTun { queues, caps })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errno_io(errno: Errno) -> io::Error {
        io::Error::from(errno)
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn tun_ioctl_opcodes_and_flags_match_linux_uapi_constants() {
        assert_eq!(TUNSETIFF, 0x4004_54CA);
        assert_eq!(TUNSETOFFLOAD, 0x4004_54D0);
        assert_eq!(TUNSETVNETHDRSZ, 0x4004_54D8);
        assert_eq!(SIOCSIFMTU, 0x8922);
        assert_eq!(size_of::<IfReq>(), 40);
        assert_eq!(align_of::<IfReq>(), 8);
        assert_eq!(VIRTIO_NET_HDR_LEN, 10);
        assert_eq!(i32::try_from(VIRTIO_NET_HDR_LEN), Ok(VIRTIO_NET_HDR_SZ));
        assert_eq!(DEFAULT_TUN_OFFLOAD, 0x07);
    }

    #[test]
    fn iff_flags_for_encodes_all_capability_combinations() {
        assert_eq!(
            iff_flags_for(TunCapabilities {
                vnet_hdr: false,
                multi_queue: false,
            }),
            0x1001
        );
        assert_eq!(
            iff_flags_for(TunCapabilities {
                vnet_hdr: true,
                multi_queue: false,
            }),
            0x5001
        );
        assert_eq!(
            iff_flags_for(TunCapabilities {
                vnet_hdr: false,
                multi_queue: true,
            }),
            0x1101
        );
        assert_eq!(
            iff_flags_for(TunCapabilities {
                vnet_hdr: true,
                multi_queue: true,
            }),
            0x5101
        );
    }

    #[test]
    fn ifreq_encodes_name_flags_and_mtu_and_rejects_bad_names() {
        let flags_req = IfReq::with_flags("hpk0", IFF_TUN_NO_PI).expect("valid hpk0");
        assert_eq!(&flags_req.name[..5], b"hpk0\0");
        assert_eq!(
            i16::from_ne_bytes([flags_req.union_bytes[0], flags_req.union_bytes[1]]),
            0x1001
        );

        let vnet_mq_req = IfReq::with_flags(
            "hpk0",
            iff_flags_for(TunCapabilities {
                vnet_hdr: true,
                multi_queue: true,
            }),
        )
        .expect("valid vnet+mq");
        assert_eq!(
            i16::from_ne_bytes([vnet_mq_req.union_bytes[0], vnet_mq_req.union_bytes[1]]),
            0x5101
        );

        let mtu_req = IfReq::with_mtu("hpk0", 1420).expect("valid mtu");
        assert_eq!(
            i32::from_ne_bytes([
                mtu_req.union_bytes[0],
                mtu_req.union_bytes[1],
                mtu_req.union_bytes[2],
                mtu_req.union_bytes[3],
            ]),
            1420
        );

        let _err = IfReq::with_flags("", IFF_TUN_NO_PI).unwrap_err();
        let _err = IfReq::with_flags("0123456789abcdef", IFF_TUN_NO_PI).unwrap_err();
        let _err = IfReq::with_flags("hpk\0bad", IFF_TUN_NO_PI).unwrap_err();
    }

    #[test]
    fn out_of_range_desired_queues_is_rejected_before_opening_device() {
        for bad in [0, MAX_TUN_QUEUES + 1, usize::MAX] {
            let err = open_linux_tun_with_offload("hpk0", 1420, bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "bad={bad}");
        }
    }

    #[test]
    fn fallback_succeeds_immediately_when_vnet_and_mq_supported() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 2, |caps, count| {
            seen.push((caps, count));
            Ok((0..count).collect())
        })
        .expect("full offload + mq succeeds");

        assert_eq!(queues, vec![0, 1]);
        assert_eq!(
            caps,
            TunCapabilities {
                vnet_hdr: true,
                multi_queue: true,
            }
        );
        assert_eq!(seen, vec![(caps, 2)]);
    }

    #[test]
    fn fallback_degrades_vnet_offload_failure_to_plain_preserving_multi_queue() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 2, |caps, count| {
            seen.push((caps, count));
            if caps.vnet_hdr {
                return Err(AttemptError::Offload {
                    step: "TUNSETOFFLOAD",
                    source: errno_io(Errno::OPNOTSUPP),
                });
            }
            Ok((0..count).collect())
        })
        .expect("falls back to plain multi-queue");

        assert_eq!(queues, vec![0, 1]);
        assert_eq!(
            caps,
            TunCapabilities {
                vnet_hdr: false,
                multi_queue: true,
            }
        );
        assert_eq!(
            seen,
            vec![
                (
                    TunCapabilities {
                        vnet_hdr: true,
                        multi_queue: true,
                    },
                    2
                ),
                (
                    TunCapabilities {
                        vnet_hdr: false,
                        multi_queue: true,
                    },
                    2
                ),
            ]
        );
    }

    #[test]
    fn fallback_degrades_seccomp_eperm_on_vnet_hdr_sz_to_plain() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 1, |caps, count| {
            seen.push((caps, count));
            if caps.vnet_hdr {
                return Err(AttemptError::Offload {
                    step: "TUNSETVNETHDRSZ",
                    source: errno_io(Errno::PERM),
                });
            }
            Ok((0..count).collect())
        })
        .expect("seccomp EPERM on TUNSETVNETHDRSZ falls back cleanly");

        assert_eq!(queues, vec![0]);
        assert_eq!(caps, TunCapabilities::default());
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn fallback_degrades_unsupported_multi_queue_while_keeping_vnet_hdr() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 4, |caps, count| {
            seen.push((caps, count));
            if caps.multi_queue {
                return Err(AttemptError::SetIffFirst(errno_io(Errno::INVAL)));
            }
            Ok((0..count).collect())
        })
        .expect("falls back to single-queue vnet_hdr");

        assert_eq!(queues, vec![0]);
        assert_eq!(
            caps,
            TunCapabilities {
                vnet_hdr: true,
                multi_queue: false,
            }
        );
        assert_eq!(
            seen,
            vec![
                (
                    TunCapabilities {
                        vnet_hdr: true,
                        multi_queue: true,
                    },
                    4
                ),
                (
                    TunCapabilities {
                        vnet_hdr: true,
                        multi_queue: false,
                    },
                    1
                ),
            ]
        );
    }

    #[test]
    fn fallback_degrades_unsupported_vnet_hdr_in_set_iff_while_keeping_multi_queue() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 3, |caps, count| {
            seen.push((caps, count));
            if caps.vnet_hdr {
                return Err(AttemptError::SetIffFirst(errno_io(Errno::INVAL)));
            }
            Ok((0..count).collect())
        })
        .expect("falls back to plain multi-queue");

        assert_eq!(queues, vec![0, 1, 2]);
        assert_eq!(
            caps,
            TunCapabilities {
                vnet_hdr: false,
                multi_queue: true,
            }
        );
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn fallback_degrades_both_vnet_and_mq_rejected_to_plain_single_queue() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 2, |caps, count| {
            seen.push((caps, count));
            if caps.vnet_hdr || caps.multi_queue {
                return Err(AttemptError::SetIffFirst(errno_io(Errno::INVAL)));
            }
            Ok((0..count).collect())
        })
        .expect("falls back to plain single-queue");

        assert_eq!(queues, vec![0]);
        assert_eq!(caps, TunCapabilities::default());
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn fallback_degrades_secondary_queue_attach_failure_to_single_queue() {
        let mut seen = Vec::new();
        let (queues, caps) = open_with_fallback("hpk0", 2, |caps, count| {
            seen.push((caps, count));
            if count > 1 {
                return Err(AttemptError::AttachQueue {
                    queue_idx: 1,
                    source: errno_io(Errno::BUSY),
                });
            }
            Ok((0..count).collect())
        })
        .expect("secondary queue EBUSY falls back to single queue with vnet_hdr");

        assert_eq!(queues, vec![0]);
        assert_eq!(
            caps,
            TunCapabilities {
                vnet_hdr: true,
                multi_queue: false,
            }
        );
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn fallback_does_not_retry_fatal_eperm_on_set_iff() {
        let mut attempts = 0usize;
        let err = open_with_fallback::<usize, _>("hpk0", 2, |_caps, _count| {
            attempts += 1;
            Err(AttemptError::SetIffFirst(errno_io(Errno::PERM)))
        })
        .unwrap_err();

        assert_eq!(attempts, 1);
        assert_eq!(Errno::from_io_error(&err), Some(Errno::PERM));
    }

    #[test]
    fn setter_raw_pointer_layout_passes_strict_provenance_and_tree_borrows() {
        use rustix::ioctl::Ioctl as _;

        let mut flags_req = IfReq::with_flags(
            "hpk0",
            iff_flags_for(TunCapabilities {
                vnet_hdr: true,
                multi_queue: true,
            }),
        )
        .expect("valid hpk0");
        const {
            assert!(<Updater<'_, TUNSETIFF, IfReq> as rustix::ioctl::Ioctl>::IS_MUTATING);
        }
        {
            // SAFETY: `TUNSETIFF` reads and writes back a 40-byte `IfReq` value; exercised under Miri
            // without issuing the foreign `ioctl` syscall so Tree Borrows and Strict Provenance verify
            // mutable pointer validity, writeback soundness, and full byte initialization.
            let mut set_iff = unsafe { Updater::<TUNSETIFF, IfReq>::new(&mut flags_req) };
            let iff_ptr = set_iff.as_ptr().cast::<[u8; 40]>();
            assert!(!iff_ptr.is_null());
            assert_eq!(iff_ptr.align_offset(align_of::<IfReq>()), 0);
            // SAFETY: `set_iff` holds an exclusive mutable reference to an initialized 40-byte `IfReq`
            // (`[u8; 16]` + `[u8; 24]`, no padding bytes) alive for this scope.
            let mut raw_iff = unsafe { iff_ptr.read() };
            assert_eq!(&raw_iff[..5], b"hpk0\0");
            assert_eq!(i16::from_ne_bytes([raw_iff[16], raw_iff[17]]), 0x5101);
            // Simulate Linux `copy_to_user` writeback of the resolved interface name into `IfReq`.
            raw_iff[3] = b'1';
            // SAFETY: `iff_ptr` points to the exclusively borrowed `IfReq` with mutable provenance.
            unsafe { iff_ptr.write(raw_iff) };
        }
        assert_eq!(&flags_req.name[..5], b"hpk1\0");

        // SAFETY: `TUNSETVNETHDRSZ` reads a 4-byte `i32` header length.
        let mut set_hdr = unsafe { Setter::<TUNSETVNETHDRSZ, i32>::new(VIRTIO_NET_HDR_SZ) };
        let hdr_ptr = set_hdr.as_ptr().cast::<i32>();
        assert!(!hdr_ptr.is_null());
        assert_eq!(hdr_ptr.align_offset(align_of::<i32>()), 0);
        // SAFETY: `set_hdr` owns an initialized `i32` alive for this scope.
        assert_eq!(unsafe { hdr_ptr.read() }, 10);

        // SAFETY: `TUNSETOFFLOAD` passes the `TUN_F_*` integer bitmask directly by value.
        let mut set_offload = unsafe {
            IntegerSetter::<TUNSETOFFLOAD>::new_pointer(ptr::without_provenance_mut::<c_void>(
                DEFAULT_TUN_OFFLOAD,
            ))
        };
        assert_eq!(set_offload.opcode(), TUNSETOFFLOAD);
        assert_eq!(set_offload.as_ptr().addr(), DEFAULT_TUN_OFFLOAD);

        let mtu_req = IfReq::with_mtu("hpk0", 1382).expect("valid mtu");
        // SAFETY: `SIOCSIFMTU` reads a 40-byte `IfReq` value.
        let mut set_mtu = unsafe { Setter::<SIOCSIFMTU, IfReq>::new(mtu_req) };
        let mtu_ptr = set_mtu.as_ptr().cast::<[u8; 40]>();
        // SAFETY: `set_mtu` owns a fully initialized 40-byte `IfReq` alive for this scope.
        let raw_mtu = unsafe { mtu_ptr.read() };
        assert_eq!(
            i32::from_ne_bytes([raw_mtu[16], raw_mtu[17], raw_mtu[18], raw_mtu[19]]),
            1382
        );
    }
}
