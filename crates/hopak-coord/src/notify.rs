//! The systemd readiness protocol, written by hand (DESIGN.md section 11.1): one datagram with a line such
//! as `READY=1` to the socket that `NOTIFY_SOCKET` names. A path, or on Linux a name in the abstract
//! namespace written with a leading `@`.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

use crate::error::NotifyError;

/// The service is ready: its sockets are listening.
pub const READY: &str = "READY=1";
/// The service is stopping.
pub const STOPPING: &str = "STOPPING=1";

/// Where the notifications go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notifier {
    /// A socket in the file system.
    Path(PathBuf),
    /// A socket in Linux's abstract namespace, by its name without the leading `@`.
    Abstract(Vec<u8>),
}

impl Notifier {
    /// The notifier for the value of `NOTIFY_SOCKET`, or `None` when the variable is not set, as when the
    /// daemon is not started by systemd.
    pub fn from_env(value: Option<&OsStr>) -> Result<Option<Self>, NotifyError> {
        let Some(value) = value else {
            return Ok(None);
        };
        let bytes = value.as_bytes();
        match bytes.split_first() {
            None => Err(NotifyError::Address { value: String::new() }),
            Some((b'@', name)) => Ok(Some(Self::Abstract(name.to_vec()))),
            Some(_) => Ok(Some(Self::Path(PathBuf::from(value)))),
        }
    }

    /// Sends one state line, such as [`READY`].
    pub fn notify(&self, state: &'static str) -> Result<(), NotifyError> {
        let send_failed = |source| NotifyError::Send { state, source };
        let socket = UnixDatagram::unbound().map_err(send_failed)?;
        match self {
            Self::Path(path) => socket
                .send_to(state.as_bytes(), path)
                .map(drop)
                .map_err(send_failed),
            Self::Abstract(name) => send_abstract(&socket, name, state),
        }
    }
}

/// Sends to a socket of the abstract namespace.
#[cfg(target_os = "linux")]
fn send_abstract(socket: &UnixDatagram, name: &[u8], state: &'static str) -> Result<(), NotifyError> {
    use std::os::linux::net::SocketAddrExt;

    let send_failed = |source| NotifyError::Send { state, source };
    let address = std::os::unix::net::SocketAddr::from_abstract_name(name).map_err(send_failed)?;
    socket
        .send_to_addr(state.as_bytes(), &address)
        .map(drop)
        .map_err(send_failed)
}

/// Other systems have no abstract namespace.
#[cfg(not(target_os = "linux"))]
fn send_abstract(_socket: &UnixDatagram, name: &[u8], _state: &'static str) -> Result<(), NotifyError> {
    Err(NotifyError::Address {
        value: format!("@{}", String::from_utf8_lossy(name)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unset_variable_means_no_notifications_and_an_empty_one_is_an_error() {
        assert_eq!(Notifier::from_env(None).unwrap(), None);
        let _err = Notifier::from_env(Some(OsStr::new(""))).unwrap_err();
        assert_eq!(
            Notifier::from_env(Some(OsStr::new("@sd-notify"))).unwrap(),
            Some(Notifier::Abstract(b"sd-notify".to_vec()))
        );
        assert_eq!(
            Notifier::from_env(Some(OsStr::new("/run/systemd/notify"))).unwrap(),
            Some(Notifier::Path(PathBuf::from("/run/systemd/notify")))
        );
    }

    #[test]
    fn the_ready_line_arrives_as_one_datagram() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let receiver = UnixDatagram::bind(&path).unwrap();
        Notifier::Path(path).notify(READY).unwrap();
        let mut buffer = [0_u8; 64];
        let len = receiver.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"READY=1");
    }
}
