//! Opens a Linux Layer-3 TUN queue (`IFF_TUN | IFF_NO_PI`) on `/dev/net/tun` and sets its MTU for
//! userspace tunnel backends (`hopak-quinn`, `designs/quinn-pqc-backend.md` section 8.1).
#![expect(
    unsafe_code,
    reason = "Linux TUNSETIFF and SIOCSIFMTU ioctls on /dev/net/tun have no safe wrapper in rustix"
)]

use std::fs::OpenOptions;
use std::io;
use std::os::fd::OwnedFd;

use rustix::ioctl::{Opcode, Setter, ioctl, opcode};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};

/// Maximum interface name bytes before the trailing NUL in `struct ifreq` (`IFNAMSIZ = 16`).
const MAX_IFNAME_LEN: usize = 15;
/// `IFF_TUN (0x0001) | IFF_NO_PI (0x1000)` from `<linux/if_tun.h>`: bare IPv4/IPv6 packets with no
/// 4-byte packet-information prefix.
const IFF_TUN_NO_PI: i16 = 0x1001;
/// `TUNSETIFF` (`_IOW('T', 202, int)`) from `<linux/if_tun.h>`.
const TUNSETIFF: Opcode = opcode::write::<i32>(b'T', 202);
/// `SIOCSIFMTU` (`0x8922`) from `<linux/sockios.h>`.
const SIOCSIFMTU: Opcode = 0x8922;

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

/// Opens `/dev/net/tun`, binds it to `ifname` (`IFF_TUN | IFF_NO_PI`), sets the link's MTU to `mtu`,
/// and returns its owned descriptor.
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
    let tun_fd = OwnedFd::from(file);

    // SAFETY: `TUNSETIFF` (`_IOW('T', 202, int)`) is the Linux `/dev/net/tun` ioctl that reads a
    // 40-byte `struct ifreq` (`ifr_name` + `ifr_flags` at offset 16) from the pointer argument.
    let set_iff = unsafe { Setter::<TUNSETIFF, IfReq>::new(tun_req) };
    // SAFETY: `tun_fd` is an open `/dev/net/tun` character device owned exclusively here, and
    // `set_iff` points to an initialized, 8-byte-aligned `IfReq` for the duration of the syscall.
    unsafe { ioctl(&tun_fd, set_iff) }.map_err(io::Error::from)?;

    let ctl_sock = socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
        .map_err(io::Error::from)?;

    // SAFETY: `SIOCSIFMTU` (`0x8922`) is the Linux socket ioctl that reads `struct ifreq` (`ifr_name`
    // + `ifr_mtu` `c_int` at offset 16) to set the link MTU.
    let set_mtu = unsafe { Setter::<SIOCSIFMTU, IfReq>::new(mtu_req) };
    // SAFETY: `ctl_sock` is a valid open `AF_INET` datagram socket and `set_mtu` holds a valid
    // NUL-terminated `IfReq` naming the TUN interface just attached above.
    unsafe { ioctl(&ctl_sock, set_mtu) }.map_err(io::Error::from)?;

    Ok(tun_fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn tunsetiff_opcode_matches_linux_uapi_constant() {
        assert_eq!(TUNSETIFF, 0x4004_54CA);
        assert_eq!(size_of::<IfReq>(), 40);
        assert_eq!(align_of::<IfReq>(), 8);
    }

    #[test]
    fn ifreq_encodes_name_flags_and_mtu_and_rejects_bad_names() {
        let flags_req = IfReq::with_flags("hpk0", IFF_TUN_NO_PI).expect("valid hpk0");
        assert_eq!(&flags_req.name[..5], b"hpk0\0");
        assert_eq!(
            i16::from_ne_bytes([flags_req.union_bytes[0], flags_req.union_bytes[1]]),
            0x1001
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
    fn setter_raw_pointer_layout_passes_strict_provenance_and_tree_borrows() {
        use rustix::ioctl::Ioctl as _;

        let flags_req = IfReq::with_flags("hpk0", IFF_TUN_NO_PI).expect("valid hpk0");
        // SAFETY: `TUNSETIFF` reads a 40-byte `IfReq` value; exercised under Miri without issuing the
        // foreign `ioctl` syscall so Tree Borrows and Strict Provenance verify pointer validity and full
        // byte initialization.
        let mut set_iff = unsafe { Setter::<TUNSETIFF, IfReq>::new(flags_req) };
        let iff_ptr = set_iff.as_ptr().cast::<[u8; 40]>();
        assert!(!iff_ptr.is_null());
        assert_eq!(iff_ptr.align_offset(align_of::<IfReq>()), 0);
        // SAFETY: `set_iff` owns a fully initialized 40-byte `IfReq` (`[u8; 16]` + `[u8; 24]`, no
        // padding bytes) alive for this scope.
        let raw_iff = unsafe { iff_ptr.read() };
        assert_eq!(&raw_iff[..5], b"hpk0\0");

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
