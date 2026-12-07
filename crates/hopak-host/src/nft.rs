//! Running `nft` (DESIGN.md section 11.1): the filter, and the exit table beside it (section 8.3, row 138),
//! are replaced by spawning `nft -f -`, which applies the whole text as one transaction.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

use crate::error::NftError;
use crate::filter::{FilterScript, TABLE};

/// How long one run of `nft` may take before it is killed.
pub(crate) const NFT_TIMEOUT: Duration = Duration::from_secs(10);

/// The most of `nft`'s error output an error keeps, in bytes.
const MAX_STDERR: usize = 4096;

/// Maximum retries when `execve` transiently fails with `ETXTBSY` (`ExecutableFileBusy`) while another
/// thread concurrently `fork`s or closes a freshly written executable descriptor.
const ETXTBSY_RETRIES: u32 = 5;

/// Short delay between `ETXTBSY` spawn retries.
const ETXTBSY_BACKOFF: Duration = Duration::from_millis(5);

/// Spawns `command`, retrying up to [`ETXTBSY_RETRIES`] times only when `execve` transiently fails with
/// [`io::ErrorKind::ExecutableFileBusy`] (`ETXTBSY`).
pub(crate) async fn spawn_command(command: &mut Command) -> io::Result<Child> {
    spawn_retrying(|| command.spawn()).await
}

async fn spawn_retrying<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut retries = 0_u32;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy && retries < ETXTBSY_RETRIES => {
                retries += 1;
                tokio::time::sleep(ETXTBSY_BACKOFF).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// The `nft` program and how this crate runs it.
///
/// Every call spawns one child, hands it its input on standard input, waits for it under a time-out and
/// kills it if the time-out passes. Nothing here blocks the runtime thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nft {
    program: PathBuf,
}

impl Nft {
    /// The program at `program`, or found on `PATH` if it is a bare name.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// The program that is run.
    #[inline]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Reloads table `inet hopak` atomically with `script` in one `nft -f -` transaction without deleting
    /// the table or clearing `@pinned` (DESIGN.md section 8.3, ISSUES #32).
    ///
    /// # Errors
    ///
    /// [`NftError::Permission`] without `CAP_NET_ADMIN`, [`NftError::Failed`] if `nft` refuses the text, and
    /// the errors of running a child. The table in force before the call stays in force after any error.
    pub async fn apply(&self, script: &FilterScript) -> Result<(), NftError> {
        self.load(script.as_str()).await
    }

    /// Applies a text of rules in one transaction, `nft -f -`: the filter's, or the exit table's
    /// ([`crate::exit_table_text`]).
    pub(crate) async fn load(&self, text: &str) -> Result<(), NftError> {
        self.run(&["-f", "-"], text).await.map(drop)
    }

    /// Checks the script without applying it: `nft -c -f -`. The kernel still judges every rule, so this
    /// needs `CAP_NET_ADMIN` in the network namespace like [`Self::apply`].
    ///
    /// # Errors
    ///
    /// As [`Self::apply`].
    pub async fn check(&self, script: &FilterScript) -> Result<(), NftError> {
        self.check_text(script.as_str()).await
    }

    /// Checks arbitrary `nft` text without modifying the kernel ruleset: `nft -c -f -`.
    pub(crate) async fn check_text(&self, text: &str) -> Result<(), NftError> {
        self.run(&["-c", "-f", "-"], text).await.map(drop)
    }

    /// Removes table `inet hopak`, `nft delete table inet hopak`: `true` if it was there, `false` if
    /// there was none.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`].
    pub async fn remove_table(&self) -> Result<bool, NftError> {
        self.delete(TABLE).await
    }

    /// Removes a table given as `<family> <name>`: `true` if it was there, `false` if there was none.
    pub(crate) async fn delete(&self, table: &str) -> Result<bool, NftError> {
        let (family, name) = table.split_once(' ').unwrap_or(("inet", table));
        match self.run(&["delete", "table", family, name], "").await {
            Ok(_) => Ok(true),
            Err(NftError::Failed { stderr, .. }) if stderr.contains("No such file or directory") => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The table as the kernel holds it, `nft list table inet hopak`, or `None` if there is none.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`].
    pub async fn list_table(&self) -> Result<Option<String>, NftError> {
        self.list(TABLE).await
    }

    /// One named set inside table `inet hopak` as the kernel holds it (`nft list set inet hopak <set>`), or
    /// `None` if the table or set does not exist.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`].
    pub async fn list_set(&self, set: &str) -> Result<Option<String>, NftError> {
        let (family, name) = TABLE.split_once(' ').unwrap_or(("inet", TABLE));
        match self.run(&["list", "set", family, name, set], "").await {
            Ok(output) => Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned())),
            Err(NftError::Failed { stderr, .. }) if stderr.contains("No such file or directory") => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// A table given as `<family> <name>` as the kernel holds it, or `None` if there is none.
    pub(crate) async fn list(&self, table: &str) -> Result<Option<String>, NftError> {
        let (family, name) = table.split_once(' ').unwrap_or(("inet", table));
        match self.run(&["list", "table", family, name], "").await {
            Ok(output) => Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned())),
            Err(NftError::Failed { stderr, .. }) if stderr.contains("No such file or directory") => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Every chain of the ruleset without its rules, as JSON: `nft -j list chains`, which `doctor` reads for
    /// the forward chains of other tables (DESIGN.md section 9.2, row 138).
    pub(crate) async fn list_chains(&self) -> Result<String, NftError> {
        let output = self.run(&["-j", "list", "chains"], "").await?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn run(&self, args: &[&str], input: &str) -> Result<Output, NftError> {
        let program = || self.program.clone();
        let mut command = Command::new(&self.program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = spawn_command(&mut command)
            .await
            .map_err(|source| NftError::Spawn {
                program: program(),
                source,
            })?;
        let stdin = child.stdin.take();
        let work = async {
            let write_stdin = async move {
                if let Some(mut stdin) = stdin {
                    let res = if input.is_empty() {
                        Ok(())
                    } else {
                        stdin.write_all(input.as_bytes()).await
                    };
                    // Dropping the pipe ends the input; `nft -f -` reads until then.
                    drop(stdin);
                    res
                } else {
                    Ok(())
                }
            };
            let (stdin_res, output_res) = tokio::join!(write_stdin, child.wait_with_output());
            let output = output_res.map_err(|source| NftError::Pipe {
                program: program(),
                source,
            })?;
            match stdin_res {
                Ok(()) => Ok(output),
                // When the child exits non-zero before reading all of `stdin` (for example `nft -c -f -`
                // refusing immediately with `Operation not permitted` on a >64 KiB ruleset), ignore
                // `BrokenPipe` so the child's exit status and `stderr` are classified below.
                Err(source) if source.kind() == io::ErrorKind::BrokenPipe && !output.status.success() => {
                    Ok(output)
                }
                Err(source) => Err(NftError::Pipe {
                    program: program(),
                    source,
                }),
            }
        };
        // On a time-out the future is dropped, and with it the child, which `kill_on_drop` kills.
        let output = tokio::time::timeout(NFT_TIMEOUT, work)
            .await
            .map_err(|_elapsed| NftError::TimedOut { program: program() })??;
        if output.status.success() {
            return Ok(output);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("Operation not permitted") {
            return Err(NftError::Permission { program: program() });
        }
        Err(NftError::Failed {
            program: program(),
            status: output.status,
            stderr: truncate(stderr.trim_end(), MAX_STDERR),
        })
    }
}

impl Default for Nft {
    /// `nft` from `PATH`.
    fn default() -> Self {
        Self::new("nft")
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

    #[test]
    fn truncation_keeps_whole_characters() {
        assert_eq!(truncate("abcdef", 4), "abcd");
        assert_eq!(truncate("ab\u{e9}", 3), "ab");
        assert_eq!(truncate("ab", 10), "ab");
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_retrying_retries_only_executable_file_busy_up_to_limit() {
        let mut attempts = 0_u32;
        let ok = spawn_retrying(|| {
            attempts += 1;
            if attempts <= 3 {
                Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
            } else {
                Ok(42_u8)
            }
        })
        .await
        .unwrap();
        assert_eq!((ok, attempts), (42, 4));

        let mut busy_attempts = 0_u32;
        let err = spawn_retrying::<()>(|| {
            busy_attempts += 1;
            Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ExecutableFileBusy);
        assert_eq!(busy_attempts, ETXTBSY_RETRIES + 1);

        let mut other_attempts = 0_u32;
        let err = spawn_retrying::<()>(|| {
            other_attempts += 1;
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(other_attempts, 1);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn spawn_command_recovers_when_concurrent_writer_closes_script() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("standin");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let writer = std::fs::OpenOptions::new().write(true).open(&script).unwrap();
        let closer = async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            drop(writer);
        };
        let mut cmd = Command::new(&script);
        let ((), child) = tokio::join!(closer, spawn_command(&mut cmd));
        let status = child.unwrap().wait().await.unwrap();
        assert!(status.success());
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn a_missing_program_is_a_spawn_error() {
        let nft = Nft::new("/nonexistent/nft");
        let err = nft.list_table().await.unwrap_err();
        assert!(matches!(err, NftError::Spawn { .. }), "{err:?}");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn a_refusal_keeps_the_error_output() {
        // `false` reads nothing, prints nothing and fails: the shape of a refusal without a message.
        let nft = Nft::new("false");
        let err = nft.list_table().await.unwrap_err();
        let NftError::Failed { stderr, .. } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(stderr, "");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn fast_exiting_permission_error_with_large_stdin_reports_permission_not_broken_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let perm_script = dir.path().join("nft-perm");
        std::fs::write(
            &perm_script,
            "#!/bin/sh\n\
             echo 'Error: cache initialization failed: Operation not permitted' >&2\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&perm_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        // > 128 KiB input exceeds the default 64 KiB Linux pipe capacity, forcing `write_all` to block or
        // hit `BrokenPipe` when the child exits without draining `stdin`.
        let large_input = "add element inet hopak edge_threat_v4 { 198.51.100.1 }\n".repeat(4096);
        assert!(large_input.len() > 128 * 1024);

        let err = Nft::new(&perm_script).check_text(&large_input).await.unwrap_err();
        assert!(matches!(err, NftError::Permission { .. }), "{err:?}");

        // A child that exits 0 without reading a > 128 KiB `stdin` still surfaces `BrokenPipe`.
        let ok_unread = dir.path().join("nft-unread-ok");
        std::fs::write(&ok_unread, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&ok_unread, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = Nft::new(&ok_unread).check_text(&large_input).await.unwrap_err();
        assert!(
            matches!(
                &err,
                NftError::Pipe { source, .. } if source.kind() == io::ErrorKind::BrokenPipe
            ),
            "{err:?}"
        );
    }
}
