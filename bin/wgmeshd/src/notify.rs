//! systemd's readiness and watchdog protocol, written by hand (DESIGN.md section 11.1): one datagram such as
//! `READY=1` or `WATCHDOG=1` to the socket that `NOTIFY_SOCKET` names, a path or, with a leading `@`, a
//! name in Linux's abstract namespace. `WATCHDOG_USEC` gives the watchdog's interval; the agent pings at
//! half of it, from its driver loop, so that a driver that hangs is restarted.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::time::Duration;

/// The service is ready: its socket listens and the cache is applied.
pub const READY: &str = "READY=1";
/// The service is stopping.
pub const STOPPING: &str = "STOPPING=1";
/// The watchdog's keep-alive.
pub const WATCHDOG: &str = "WATCHDOG=1";

/// Where the notifications go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notifier {
    /// A socket in the file system.
    Path(PathBuf),
    /// A socket in Linux's abstract namespace, by its name without the leading `@`.
    Abstract(Vec<u8>),
}

impl Notifier {
    /// The notifier for the value of `NOTIFY_SOCKET`, or `None` when it is unset or empty, as when the agent
    /// is not started by systemd.
    pub fn from_env(value: Option<&OsStr>) -> Option<Self> {
        let bytes = value?.as_bytes();
        match bytes.split_first() {
            None => None,
            Some((b'@', name)) => Some(Self::Abstract(name.to_vec())),
            Some(_) => value.map(|value| Self::Path(PathBuf::from(value))),
        }
    }

    /// Sends one state line.
    pub fn notify(&self, state: &str) -> io::Result<()> {
        let socket = UnixDatagram::unbound()?;
        match self {
            Self::Path(path) => socket.send_to(state.as_bytes(), path).map(drop),
            Self::Abstract(name) => {
                use std::os::linux::net::SocketAddrExt;

                let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
                socket.send_to_addr(state.as_bytes(), &address).map(drop)
            }
        }
    }
}

/// How often to ping the watchdog: half of `WATCHDOG_USEC`, or `None` when it is unset, zero or not a
/// number, or when `WATCHDOG_PID` names another process.
pub fn watchdog_interval(usec: Option<&OsStr>, pid: Option<&OsStr>, own_pid: u32) -> Option<Duration> {
    if let Some(pid) = pid
        && pid.to_str().and_then(|pid| pid.parse::<u32>().ok()) != Some(own_pid)
    {
        return None;
    }
    let usec = usec?.to_str()?.parse::<u64>().ok().filter(|usec| *usec > 0)?;
    Some(Duration::from_micros(usec) / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_variables_are_read_as_systemd_sets_them() {
        assert_eq!(Notifier::from_env(None), None);
        assert_eq!(Notifier::from_env(Some(OsStr::new(""))), None);
        assert_eq!(
            Notifier::from_env(Some(OsStr::new("@notify"))),
            Some(Notifier::Abstract(b"notify".to_vec()))
        );
        assert_eq!(
            watchdog_interval(Some(OsStr::new("30000000")), None, 7),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            watchdog_interval(Some(OsStr::new("30000000")), Some(OsStr::new("8")), 7),
            None
        );
        assert_eq!(
            watchdog_interval(Some(OsStr::new("30000000")), Some(OsStr::new("7")), 7),
            Some(Duration::from_secs(15))
        );
        assert_eq!(watchdog_interval(Some(OsStr::new("0")), None, 7), None);
        assert_eq!(watchdog_interval(None, None, 7), None);
    }

    #[test]
    fn a_state_line_arrives_as_one_datagram() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let receiver = UnixDatagram::bind(&path).unwrap();
        Notifier::Path(path).notify(READY).unwrap();
        let mut buffer = [0_u8; 32];
        let len = receiver.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"READY=1");
    }
}
