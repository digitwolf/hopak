//! What the agent tells systemd-resolved about `hpk0` (DESIGN.md section 7.4, decision-log row 148): the
//! responder's addresses as the link's DNS servers and the mesh's zones as its routing-only domains,
//! through `resolvectl`, and `resolvectl revert` to take them back.
//!
//! [`Resolvectl::set`] runs five commands, in an order that never lets the link answer for more than the
//! mesh's zones, even when a later one fails:
//!
//! 1. `default-route <link> false`: the link is never asked for names outside its domains;
//! 2. `domain <link> ~<suffix> ~<reverse zone>…`: the routing-only domains;
//! 3. `dnssec <link> no`: the mesh's names are signed by nobody, and resolved's built-in negative trust
//!    anchors cover `internal` and the ULA's reverse tree but not 100.64.0.0/10's;
//! 4. `dnsovertls <link> no`: the responder speaks plain DNS, which a host set to strict DNS over TLS would
//!    otherwise not send it;
//! 5. `dns <link> <server>…`: last, once everything above is in place.
//!
//! `revert` undoes all of them; systemd-resolved also forgets a link that disappears. Nothing here keeps
//! state: the agent decides when to call ([`Resolvectl`] says when), and a test or a rig gives a program of
//! its own that records its arguments, so that nothing but the daemon under its unit talks to the host's
//! resolver.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::error::ResolvectlError;
use crate::nft::spawn_command;

/// How long one run of `resolvectl` may take before it is killed. It waits on D-Bus and systemd-resolved,
/// and the agent's one thread waits on it.
pub(crate) const RESOLVECTL_TIMEOUT: Duration = Duration::from_secs(5);

/// The most of `resolvectl`'s error output an error keeps, in bytes.
const MAX_STDERR: usize = 1024;

/// The directory systemd-resolved keeps its runtime files in. It exists once the service has run since
/// the host booted, which is how a host with systemd-resolved is told from one without.
pub const RESOLVED_RUNTIME_DIR: &str = "/run/systemd/resolve";

/// The `resolvectl` program and how this crate runs it (DESIGN.md section 7.4).
///
/// Every call spawns one child per command, with no input, waits for it under a time-out and kills it if
/// the time-out passes. The agent runs it as uid 0, which systemd-resolved lets change a link's settings
/// without a polkit rule (section 11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolvectl {
    program: PathBuf,
    runtime_dir: PathBuf,
}

impl Resolvectl {
    /// The program at `program`, or found on `PATH` if it is a bare name, with systemd-resolved's
    /// runtime directory at [`RESOLVED_RUNTIME_DIR`].
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            runtime_dir: PathBuf::from(RESOLVED_RUNTIME_DIR),
        }
    }

    /// The same, with the runtime directory looked for at `dir`: for tests and rigs, which share `/run`
    /// with the host.
    #[must_use]
    pub fn with_runtime_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.runtime_dir = dir.into();
        self
    }

    /// The program that is run.
    #[inline]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Where systemd-resolved's runtime directory is looked for.
    #[inline]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// Whether systemd-resolved runs on this host, as far as its runtime directory tells: the directory
    /// exists once the service has run since boot. A host without it gets no mesh names (section 7.4), and
    /// nothing is run. Read off the runtime's thread.
    pub async fn resolved_present(&self) -> bool {
        let dir = self.runtime_dir.clone();
        tokio::task::spawn_blocking(move || dir.is_dir())
            .await
            .unwrap_or(false)
    }

    /// Makes `servers` the DNS servers of `link` for `domains` alone, with five commands in this order, so
    /// that the link never answers for more than `domains`, even when a later one fails:
    /// `default-route <link> false`, `domain <link> <domains>`, `dnssec <link> no`, `dnsovertls <link> no`
    /// and last `dns <link> <servers>` (DESIGN.md section 7.4). A server on port 53 is written as its address
    /// alone.
    ///
    /// # Errors
    ///
    /// The first command that fails, with its error output; the ones before it stay in effect, and none of
    /// them sends the link a name outside `domains`.
    pub async fn set(
        &self,
        link: &str,
        servers: &[SocketAddr],
        domains: &[String],
    ) -> Result<(), ResolvectlError> {
        self.run("default-route", link, &["false".to_owned()]).await?;
        self.run("domain", link, domains).await?;
        self.run("dnssec", link, &["no".to_owned()]).await?;
        self.run("dnsovertls", link, &["no".to_owned()]).await?;
        let servers: Vec<String> = servers.iter().copied().map(server_arg).collect();
        self.run("dns", link, &servers).await
    }

    /// Takes back everything [`Self::set`] did to `link`: `resolvectl revert <link>`.
    ///
    /// # Errors
    ///
    /// As [`Self::set`].
    pub async fn revert(&self, link: &str) -> Result<(), ResolvectlError> {
        self.run("revert", link, &[]).await
    }

    async fn run(&self, command: &'static str, link: &str, args: &[String]) -> Result<(), ResolvectlError> {
        let program = || self.program.clone();
        let mut cmd = Command::new(&self.program);
        cmd.arg(command)
            .arg(link)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = spawn_command(&mut cmd)
            .await
            .map_err(|source| ResolvectlError::Spawn {
                program: program(),
                source,
            })?;
        // On a time-out the future is dropped, and with it the child, which `kill_on_drop` kills.
        let output = tokio::time::timeout(RESOLVECTL_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_elapsed| ResolvectlError::TimedOut {
                program: program(),
                command,
            })?
            .map_err(|source| ResolvectlError::Pipe {
                program: program(),
                source,
            })?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(ResolvectlError::Failed {
            program: program(),
            command,
            link: link.to_owned(),
            status: output.status,
            stderr: truncate(stderr.trim_end(), MAX_STDERR),
        })
    }
}

/// A DNS server as `resolvectl dns` takes it: the address alone on port 53, else `address:port`, with an
/// IPv6 address in brackets.
pub fn server_arg(server: SocketAddr) -> String {
    if server.port() == 53 {
        server.ip().to_string()
    } else {
        server.to_string()
    }
}

/// The text cut to at most `max` bytes, at a character boundary.
fn truncate(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// A stand-in for `resolvectl` that appends its arguments to `log`, one call a line, and fails with a
    /// message when its first argument is `fail_on`.
    fn recorder(dir: &Path, log: &Path, fail_on: &str) -> PathBuf {
        let path = dir.join("resolvectl");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >>'{}'\n\
             if [ \"$1\" = '{fail_on}' ]; then\n\
             echo 'Failed to set DNS configuration: Unit dbus-org.freedesktop.resolve1.service' \
             'not found.' >&2\n\
             exit 1\n\
             fi\n",
            log.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn servers() -> [SocketAddr; 2] {
        [
            "100.80.7.1:53".parse().unwrap(),
            "[fd5e:1c2b:3a49::1]:53".parse().unwrap(),
        ]
    }

    fn domains() -> Vec<String> {
        vec!["~mesh.internal".to_owned(), "~7.80.100.in-addr.arpa".to_owned()]
    }

    #[test]
    fn a_server_on_port_53_is_its_address_alone() {
        let [v4, v6] = servers();
        assert_eq!(server_arg(v4), "100.80.7.1");
        assert_eq!(server_arg(v6), "fd5e:1c2b:3a49::1");
        assert_eq!(server_arg("127.0.0.1:5353".parse().unwrap()), "127.0.0.1:5353");
        assert_eq!(server_arg("[::1]:5353".parse().unwrap()), "[::1]:5353");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn set_runs_the_five_commands_with_the_servers_last_and_revert_one() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls");
        let resolvectl = Resolvectl::new(recorder(dir.path(), &log, "none"));
        resolvectl.set("hpk0", &servers(), &domains()).await.unwrap();
        resolvectl.revert("hpk0").await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "default-route hpk0 false\n\
             domain hpk0 ~mesh.internal ~7.80.100.in-addr.arpa\n\
             dnssec hpk0 no\n\
             dnsovertls hpk0 no\n\
             dns hpk0 100.80.7.1 fd5e:1c2b:3a49::1\n\
             revert hpk0\n"
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn a_failed_command_stops_the_rest_and_keeps_its_message() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls");
        let resolvectl = Resolvectl::new(recorder(dir.path(), &log, "domain"));
        let error = resolvectl.set("hpk0", &servers(), &domains()).await.unwrap_err();
        let ResolvectlError::Failed {
            command,
            link,
            stderr,
            ..
        } = &error
        else {
            panic!("{error:?}");
        };
        assert_eq!((*command, link.as_str()), ("domain", "hpk0"));
        assert!(stderr.ends_with("resolve1.service not found."), "{stderr}");
        // No server was set: the link answers for nothing.
        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(calls.lines().count(), 2, "{calls}");
        assert!(!calls.contains("dns hpk0"), "{calls}");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn a_missing_program_is_a_spawn_error() {
        let resolvectl = Resolvectl::new("/nonexistent/resolvectl");
        let error = resolvectl.revert("hpk0").await.unwrap_err();
        assert!(matches!(error, ResolvectlError::Spawn { .. }), "{error:?}");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn resolved_is_present_where_its_runtime_directory_is() {
        let dir = tempfile::tempdir().unwrap();
        let resolvectl = Resolvectl::new("resolvectl").with_runtime_dir(dir.path());
        assert!(resolvectl.resolved_present().await);
        let resolvectl = resolvectl.with_runtime_dir(dir.path().join("absent"));
        assert!(!resolvectl.resolved_present().await);
    }
}
