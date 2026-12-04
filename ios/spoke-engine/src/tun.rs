//! The TUN side of the engine: GotaTun's `IpSend` and `IpRecv` over a file descriptor that the platform
//! hands in (DESIGN.md section 11.2), and the few system calls around it.
//!
//! Two framings: an iOS utun descriptor carries a 4-byte address-family header in network byte order before
//! each packet (2 for IPv4, 30 for IPv6, Darwin's values), a Linux TUN opened with `IFF_NO_PI` carries none.
//! The framing is a parameter rather than a `cfg`, so the utun path runs in the Linux tests over a datagram
//! socket pair.
//!
//! The transports never wait for GotaTun's sake (DESIGN.md section 5.5): a write that would block drops the
//! packet and counts it. Reads skip malformed packets instead of returning an error, because GotaTun ends
//! the device on `InvalidData` and retries other errors in a tight loop; a descriptor that is gone becomes
//! `BrokenPipe`, which GotaTun treats as fatal.
//!
//! Each packet is read into one buffer of the reader's and copied into a packet of its own size, instead
//! of into one of GotaTun's pooled 4 KiB buffers (spike S5, RESULTS.md section 7.4). GotaTun queues up to
//! 4000 packets read from the TUN, whatever their size: with pooled buffers a phone uploading at line rate
//! held 35 MiB of the extension's 50 MiB, and the pool kept 16 MiB until the next resume. The price is one
//! allocation and one copy per packet, which GotaTun pays on its own encryption path anyway.
//!
//! This module and the C ABI are the two places allowed `unsafe`: `fcntl` for `O_NONBLOCK`, `TUNSETIFF` for
//! the Linux test TUN, and on iOS the descriptor scan.
#![expect(
    unsafe_code,
    reason = "fcntl, ioctl and getpeername on file descriptors; each block has a SAFETY note"
)]

#[cfg(any(feature = "backend-gotatun", target_os = "linux"))]
use std::fs::File;
use std::io;
#[cfg(feature = "backend-gotatun")]
use std::io::{IoSlice, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
#[cfg(feature = "backend-gotatun")]
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
#[cfg(feature = "backend-gotatun")]
use std::sync::atomic::Ordering;

#[cfg(feature = "backend-gotatun")]
use gotatun::packet::{Ip, Packet, PacketBufPool};
#[cfg(feature = "backend-gotatun")]
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
#[cfg(feature = "backend-gotatun")]
use tokio::io::Interest;
#[cfg(feature = "backend-gotatun")]
use tokio::io::unix::AsyncFd;

/// Darwin's `AF_INET`, as the utun header carries it.
pub const DARWIN_AF_INET: u8 = 2;
/// Darwin's `AF_INET6`, as the utun header carries it (Linux's is 10, so it is spelled out).
pub const DARWIN_AF_INET6: u8 = 30;

/// At most this many packets are read per wake-up of the reader.
#[cfg(feature = "backend-gotatun")]
const MAX_BATCH: usize = 64;

/// The reader's buffer: the MTU is at most 1420 (DESIGN.md section 5.6), plus the 4-byte utun header.
#[cfg(feature = "backend-gotatun")]
const READ_BUFFER: usize = 4096;

/// How packets are framed on the descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Bare IP packets: a Linux TUN with `IFF_NO_PI`.
    Plain,
    /// A 4-byte address family in network byte order, then the packet: an iOS or macOS utun.
    Utun,
}

impl Framing {
    /// The framing of this platform's tunnel descriptor.
    pub const fn native() -> Framing {
        if cfg!(any(target_os = "ios", target_os = "macos")) {
            Framing::Utun
        } else {
            Framing::Plain
        }
    }
}

/// The utun header for an IP packet, from its version nibble; `None` for anything that is not IPv4 or IPv6.
pub fn utun_header(packet: &[u8]) -> Option<[u8; 4]> {
    match packet.first()? >> 4 {
        4 => Some([0, 0, 0, DARWIN_AF_INET]),
        6 => Some([0, 0, 0, DARWIN_AF_INET6]),
        _ => None,
    }
}

/// Whether `packet` is long enough for the IP header its version nibble names. The utun header is not
/// trusted: the nibble decides, as wireguard-go does.
pub fn is_ip_packet(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.len() >= 20,
        Some(6) => packet.len() >= 40,
        _ => false,
    }
}

/// Counters of the TUN side; only drops and errors are counted, so the fast path touches none of them.
#[derive(Debug, Default)]
pub struct TunCounters {
    /// Packets read that were too short or not IPv4 or IPv6.
    pub read_malformed: AtomicU64,
    /// Read errors other than "would block" and a gone descriptor.
    pub read_errors: AtomicU64,
    /// Packets dropped because the write would have blocked.
    pub write_dropped: AtomicU64,
    /// Write errors other than "would block" and a gone descriptor.
    pub write_errors: AtomicU64,
}

#[cfg(feature = "backend-gotatun")]
fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Whether an I/O error means the descriptor is gone for good.
#[cfg(feature = "backend-gotatun")]
fn is_dead(err: &io::Error) -> bool {
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    if code == libc::EBADFD {
        return true;
    }
    [
        libc::EBADF,
        libc::ENODEV,
        libc::ENXIO,
        libc::EIO,
        libc::EPIPE,
        libc::ECONNRESET,
        libc::ENOTCONN,
    ]
    .contains(&code)
}

#[cfg(feature = "backend-gotatun")]
fn gone(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, what)
}

/// Sets `O_NONBLOCK` on `fd`. The flag lives on the open file description, so on iOS the system's own
/// descriptor for the same utun becomes non-blocking too; WireGuardKit and Mullvad do the same.
pub fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is open for as long as `fd` is borrowed; F_GETFL takes no further argument.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above; F_SETFL takes an int of flags.
    let set = unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The descriptor, shared by the reader and the writer.
#[cfg(feature = "backend-gotatun")]
#[derive(Debug)]
struct Tun {
    fd: AsyncFd<File>,
    framing: Framing,
    counters: Arc<TunCounters>,
}

/// Creates the reader and the writer over `fd`, which must already be non-blocking. Must run inside the
/// engine's runtime, where the descriptor is registered with the reactor.
#[cfg(feature = "backend-gotatun")]
pub(crate) fn transports(
    fd: OwnedFd,
    framing: Framing,
    mtu: u16,
    counters: Arc<TunCounters>,
) -> io::Result<(TunWriter, TunReader)> {
    // SAFETY: the `File` owns the descriptor and the `AsyncFd` owns the `File`, so the descriptor stays
    // open and names the same open file description for the `AsyncFd`'s whole life, and `File::as_raw_fd`
    // always returns it. The caller runs this inside the runtime, so a reactor exists.
    let fd = unsafe { AsyncFd::register_with_interest(File::from(fd), Interest::READABLE) }?;
    let tun = Arc::new(Tun {
        fd,
        framing,
        counters,
    });
    Ok((
        TunWriter {
            tun: Arc::clone(&tun),
        },
        TunReader {
            tun,
            mtu,
            batch: Vec::with_capacity(MAX_BATCH),
            buffer: vec![0; READ_BUFFER].into_boxed_slice(),
        },
    ))
}

/// GotaTun's `IpRecv`: packets the system routes into the tunnel.
#[cfg(feature = "backend-gotatun")]
pub(crate) struct TunReader {
    tun: Arc<Tun>,
    mtu: u16,
    batch: Vec<Packet<Ip>>,
    /// Each read lands here and is copied into a packet of its own size (see the module documentation).
    buffer: Box<[u8]>,
}

#[cfg(feature = "backend-gotatun")]
impl std::fmt::Debug for TunReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunReader")
            .field("tun", &self.tun)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

/// Turns one read into an IP packet of its own size, or `None` for a packet to skip.
#[cfg(feature = "backend-gotatun")]
fn frame_in(read: &[u8], framing: Framing) -> Option<Packet<Ip>> {
    let ip = match framing {
        Framing::Plain => read,
        Framing::Utun => read.get(4..)?,
    };
    if !is_ip_packet(ip) {
        return None;
    }
    Packet::copy_from(ip).try_into_ip().ok()
}

#[cfg(feature = "backend-gotatun")]
impl IpRecv for TunReader {
    /// Ignores GotaTun's pool: a pooled buffer is 4 KiB whatever the packet's size.
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        // Cancel safety: the only await is the readiness wait; packets are read synchronously after it, so
        // a dropped future loses none.
        loop {
            let mut guard = self.tun.fd.readable().await?;
            for _ in 0..MAX_BATCH {
                let buffer = &mut self.buffer;
                let read = guard.try_io(|fd| {
                    let mut file: &File = fd.get_ref();
                    file.read(buffer)
                });
                match read {
                    Err(_would_block) => break,
                    Ok(Ok(0)) => return Err(gone("the tunnel descriptor reached its end")),
                    Ok(Ok(len)) => match self
                        .buffer
                        .get(..len)
                        .and_then(|read| frame_in(read, self.tun.framing))
                    {
                        Some(packet) => self.batch.push(packet),
                        None => bump(&self.tun.counters.read_malformed),
                    },
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(err)) if is_dead(&err) => return Err(gone("the tunnel descriptor is gone")),
                    Ok(Err(_)) => {
                        bump(&self.tun.counters.read_errors);
                        // Wait for the next readiness edge instead of spinning on a lasting error.
                        guard.clear_ready();
                        break;
                    }
                }
            }
            if !self.batch.is_empty() {
                return Ok(self.batch.drain(..));
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        // The MTU is fixed by the network settings (DESIGN.md section 5.6); GotaTun uses it only to pad.
        MtuWatcher::new(self.mtu)
    }
}

/// GotaTun's `IpSend`: decrypted packets for the system.
#[cfg(feature = "backend-gotatun")]
#[derive(Debug)]
pub(crate) struct TunWriter {
    tun: Arc<Tun>,
}

#[cfg(feature = "backend-gotatun")]
impl IpSend for TunWriter {
    fn send(&mut self, packet: Packet<Ip>) -> impl Future<Output = io::Result<()>> + Send {
        // GotaTun's trait returns a future; the write itself never waits.
        std::future::ready(self.write_now(packet))
    }
}

#[cfg(feature = "backend-gotatun")]
impl TunWriter {
    fn write_now(&self, packet: Packet<Ip>) -> io::Result<()> {
        let packet = packet.into_bytes();
        let data: &[u8] = &packet;
        let mut file: &File = self.tun.fd.get_ref();
        let written = match self.tun.framing {
            Framing::Plain => file.write(data),
            Framing::Utun => {
                let Some(header) = utun_header(data) else {
                    bump(&self.tun.counters.write_errors);
                    return Ok(());
                };
                file.write_vectored(&[IoSlice::new(&header), IoSlice::new(data)])
            }
        };
        match written {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                bump(&self.tun.counters.write_dropped);
                Ok(())
            }
            Err(err) if is_dead(&err) => Err(gone("the tunnel descriptor is gone")),
            Err(_) => {
                bump(&self.tun.counters.write_errors);
                Ok(())
            }
        }
    }
}

/// Opens a Linux TUN named `name` without packet information, for the Linux harness and tests, which run
/// inside an unprivileged user and network namespace. The descriptor is blocking; the engine sets
/// `O_NONBLOCK` itself.
#[cfg(target_os = "linux")]
pub fn open_linux_tun(name: &str) -> io::Result<OwnedFd> {
    /// The head of `struct ifreq` that `TUNSETIFF` reads, padded to the kernel's 40 bytes.
    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        pad: [u8; 22],
    }
    const _: () = assert!(size_of::<IfReq>() == 40);

    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a TUN name has 1 to 15 bytes",
        ));
    }
    let file = File::options().read(true).write(true).open("/dev/net/tun")?;
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: 0,
        pad: [0; 22],
    };
    for (dst, src) in req.name.iter_mut().zip(bytes) {
        *dst = libc::c_char::from_ne_bytes([*src]);
    }
    req.flags = libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI)
        .map_err(|_| io::Error::other("TUN flags out of range"))?;
    // SAFETY: the descriptor is open; TUNSETIFF reads a `struct ifreq`, whose 40-byte layout `IfReq`
    // reproduces, and `req` lives across the call.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from(file))
}

/// The utun descriptor of the packet-tunnel extension, found as WireGuardKit (MIT) finds it: the descriptor
/// whose peer is the kernel control `com.apple.net.utun_control`. The iOS SDK ships neither
/// `sys/kern_control.h` nor the `libc` definitions, so the layouts are declared here from the macOS headers.
/// Apple does not support reading the descriptor (DTS forum thread 13503); the WireGuard app and Mullvad do
/// it anyway. Returns `None` when no such descriptor is open.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn find_utun_fd() -> Option<std::os::fd::RawFd> {
    const AF_SYSTEM: u8 = 32;
    const CTLIOCGINFO: libc::c_ulong = 0xC064_4E03;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; 96],
    }
    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }
    const _: () = assert!(size_of::<CtlInfo>() == 100);
    const _: () = assert!(size_of::<SockaddrCtl>() == 32);

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (dst, src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME) {
        *dst = libc::c_char::from_ne_bytes([*src]);
    }
    for fd in 0..=1024 {
        let mut addr = SockaddrCtl {
            sc_len: 0,
            sc_family: 0,
            ss_sysaddr: 0,
            sc_id: 0,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };
        let mut len = libc::socklen_t::try_from(size_of::<SockaddrCtl>()).ok()?;
        // SAFETY: getpeername writes at most `len` bytes into `addr`, which is that large; a closed or
        // non-socket descriptor makes it fail without side effects.
        let rc = unsafe { libc::getpeername(fd, (&raw mut addr).cast::<libc::sockaddr>(), &raw mut len) };
        if rc != 0 || addr.sc_family != AF_SYSTEM {
            continue;
        }
        if info.ctl_id == 0 {
            // SAFETY: CTLIOCGINFO reads and writes a `struct ctl_info`, whose layout `CtlInfo` reproduces;
            // an AF_SYSTEM socket is needed for the call, and the sandbox allows no new one, so the
            // descriptor under test serves.
            let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &raw mut info) };
            if rc != 0 {
                continue;
            }
        }
        if addr.sc_id == info.ctl_id {
            return Some(fd);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "backend-gotatun")]
    use std::os::unix::net::UnixDatagram;
    #[cfg(feature = "backend-gotatun")]
    use std::time::Duration;

    use super::*;

    fn ipv4(len: usize) -> Vec<u8> {
        let mut p = vec![0_u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p
    }

    fn ipv6(len: usize) -> Vec<u8> {
        let mut p = vec![0_u8; len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
        p
    }

    #[test]
    fn utun_headers_are_darwin_families_in_network_order() {
        assert_eq!(utun_header(&ipv4(20)), Some([0, 0, 0, 2]));
        assert_eq!(utun_header(&ipv6(40)), Some([0, 0, 0, 30]));
        assert_eq!(utun_header(&[0x50]), None);
        assert_eq!(utun_header(&[]), None);
        assert!(is_ip_packet(&ipv4(20)) && !is_ip_packet(&ipv4(19)));
        assert!(is_ip_packet(&ipv6(40)) && !is_ip_packet(&ipv6(40)[..39]));
    }

    #[cfg(feature = "backend-gotatun")]
    async fn roundtrip(framing: Framing) {
        let (engine_end, test_end) = UnixDatagram::pair().unwrap();
        let fd = OwnedFd::from(engine_end);
        set_nonblocking(&fd).unwrap();
        let counters = Arc::new(TunCounters::default());
        let (mut writer, mut reader) = transports(fd, framing, 1280, Arc::clone(&counters)).unwrap();
        let pool = PacketBufPool::new(8);
        let frame = |p: &[u8]| match framing {
            Framing::Plain => p.to_vec(),
            // A packet that is not IP gets an IPv4 header; the reader trusts the version nibble anyway.
            Framing::Utun => [utun_header(p).unwrap_or([0, 0, 0, DARWIN_AF_INET]).as_slice(), p].concat(),
        };

        // In: a malformed packet and a short one are skipped, the good ones come through bare.
        test_end.send(&frame(&[0x50; 30])).unwrap();
        test_end.send(&frame(&ipv4(19))).unwrap();
        test_end.send(&frame(&ipv4(60))).unwrap();
        test_end.send(&frame(&ipv6(80))).unwrap();
        let mut got = Vec::new();
        let mut capacities = Vec::new();
        while got.len() < 2 {
            let mut pool = pool.clone();
            let batch = tokio::time::timeout(Duration::from_secs(2), reader.recv(&mut pool))
                .await
                .unwrap();
            for packet in batch.unwrap() {
                let mut bytes = packet.into_bytes();
                capacities.push(bytes.buf_mut().capacity());
                got.push(bytes.to_vec());
            }
        }
        assert_eq!(got, [ipv4(60), ipv6(80)]);
        assert_eq!(
            capacities,
            [60, 80],
            "exact-size buffers, not GotaTun's pooled 4 KiB ones"
        );
        assert_eq!(counters.read_malformed.load(Ordering::Relaxed), 2);

        // Out: framed as the platform expects.
        for p in [ipv4(48), ipv6(64)] {
            let packet = Packet::copy_from(p.as_slice()).try_into_ip().unwrap();
            writer.send(packet).await.unwrap();
            let mut buf = [0_u8; 2048];
            let n = test_end.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], frame(&p).as_slice());
        }
    }

    #[cfg(feature = "backend-gotatun")]
    #[tokio::test]
    async fn plain_framing_roundtrip() {
        roundtrip(Framing::Plain).await;
    }

    #[cfg(feature = "backend-gotatun")]
    #[tokio::test]
    async fn utun_framing_roundtrip() {
        roundtrip(Framing::Utun).await;
    }

    #[cfg(feature = "backend-gotatun")]
    #[tokio::test]
    async fn a_full_socket_drops_instead_of_waiting() {
        let (engine_end, _test_end) = UnixDatagram::pair().unwrap();
        let fd = OwnedFd::from(engine_end);
        set_nonblocking(&fd).unwrap();
        let counters = Arc::new(TunCounters::default());
        let (mut writer, _reader) = transports(fd, Framing::Plain, 1280, Arc::clone(&counters)).unwrap();
        // Nobody reads the test end, so its receive queue fills and writes would block.
        for _ in 0..10_000 {
            let packet = Packet::copy_from(ipv4(1280).as_slice()).try_into_ip().unwrap();
            tokio::time::timeout(Duration::from_millis(100), writer.send(packet))
                .await
                .unwrap()
                .unwrap();
        }
        assert!(counters.write_dropped.load(Ordering::Relaxed) > 0);
    }
}
