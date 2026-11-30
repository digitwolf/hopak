//! The command line of `wgmesh-coord`.
//!
//! ```text
//! wgmesh-coord [--state-dir DIR] [--runtime-dir DIR] [--admin-group NAME | --admin-group none]
//!              [--agent-uid UID] [--log-level LEVEL]
//! wgmesh-coord init --mesh-id HEX --authority-key KEY [--state-dir DIR] [--log-level LEVEL]
//! ```
//!
//! Without a command the daemon runs. `init` records the mesh and the authority key that its first roster
//! is judged by, once, before the first roster is submitted (decision-log row 79): the coordinator cannot
//! learn them from a roster, because the payload is not read before its signature is checked. Run it as the
//! service user, so that the database stays the daemon's.
//!
//! The directories default to systemd's `STATE_DIRECTORY` and `RUNTIME_DIRECTORY`, then to
//! `/var/lib/wgmesh-coord` and `/run/wgmesh-coord`. They are settable so that tests and the namespace rig
//! can run several coordinators on one file system (DESIGN.md section 11.1).

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use wgmesh_proto::{MeshId, SigAlg, SigPublicKey};
use wgmesh_trust::Anchor;

use crate::error::UsageError;

/// The state directory without systemd's `STATE_DIRECTORY`.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/wgmesh-coord";
/// The runtime directory without systemd's `RUNTIME_DIRECTORY`.
pub const DEFAULT_RUNTIME_DIR: &str = "/run/wgmesh-coord";
/// The database file in the state directory (DESIGN.md section 4.5).
pub const DB_FILE: &str = "coord.db";
/// The admin socket in the runtime directory.
pub const ADMIN_SOCKET: &str = "admin.sock";
/// The agent socket in the runtime directory.
pub const AGENT_SOCKET: &str = "agent.sock";
/// The group of the admin socket (DESIGN.md section 11.1).
pub const ADMIN_GROUP: &str = "wgmesh-admin";

/// The usage text for `--help`.
pub const USAGE: &str = "\
usage: wgmesh-coord [--state-dir DIR] [--runtime-dir DIR] [--admin-group NAME|none]
                    [--agent-uid UID] [--log-level error|warn|info|debug|trace]
       wgmesh-coord init --mesh-id HEX --authority-key Ed25519:HEX [--state-dir DIR]
       wgmesh-coord --help | --version
";

/// What the process environment contributes: systemd's directory variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    /// `STATE_DIRECTORY`.
    pub state_directory: Option<OsString>,
    /// `RUNTIME_DIRECTORY`.
    pub runtime_directory: Option<OsString>,
}

/// How much is logged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors: every rejected object is a warning.
    Warn,
    /// What changed, and warnings and errors.
    #[default]
    Info,
    /// Every session.
    Debug,
    /// Everything.
    Trace,
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Run the daemon.
    Run(RunConfig),
    /// Record the mesh and its anchor in the database.
    Init(InitConfig),
    /// Print the usage text.
    Help,
    /// Print the version.
    Version,
}

/// The daemon's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunConfig {
    /// The database file.
    pub db: PathBuf,
    /// The admin socket.
    pub admin_socket: PathBuf,
    /// The agent socket.
    pub agent_socket: PathBuf,
    /// The group to give the admin socket, by name, or `None` to keep the process's.
    pub admin_group: Option<String>,
    /// The only uid the agent socket accepts.
    pub agent_uid: u32,
    /// How much is logged.
    pub log: LogLevel,
}

/// The settings of `init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitConfig {
    /// The database file.
    pub db: PathBuf,
    /// The mesh.
    pub mesh: MeshId,
    /// The authority key the first roster is judged by.
    pub anchor: Anchor,
    /// How much is logged.
    pub log: LogLevel,
}

/// Reads the arguments after the program name.
pub fn parse(args: impl IntoIterator<Item = OsString>, env: &Environment) -> Result<Command, UsageError> {
    let mut args = args.into_iter().peekable();
    let init = args.next_if(|arg| arg == "init").is_some();
    let mut state_dir = first_dir(env.state_directory.as_deref()).unwrap_or_else(|| DEFAULT_STATE_DIR.into());
    let mut runtime_dir =
        first_dir(env.runtime_directory.as_deref()).unwrap_or_else(|| DEFAULT_RUNTIME_DIR.into());
    let mut admin_group = Some(ADMIN_GROUP.to_owned());
    let mut agent_uid = 0_u32;
    let mut log = LogLevel::default();
    let mut mesh = None;
    let mut key = None;
    while let Some(arg) = args.next() {
        let mut value = |option: &'static str| args.next().ok_or(UsageError::Missing { option });
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--version" | "-V") => return Ok(Command::Version),
            Some("--state-dir") => state_dir = value("--state-dir")?.into(),
            Some("--runtime-dir") if !init => runtime_dir = value("--runtime-dir")?.into(),
            Some("--admin-group") if !init => {
                let group = text("--admin-group", value("--admin-group")?)?;
                admin_group = (group != "none").then_some(group);
            }
            Some("--agent-uid") if !init => {
                let uid = text("--agent-uid", value("--agent-uid")?)?;
                agent_uid = uid.parse().map_err(|_| UsageError::Value {
                    option: "--agent-uid",
                    value: uid,
                    why: "not a uid",
                })?;
            }
            Some("--log-level") => log = log_level(text("--log-level", value("--log-level")?)?)?,
            Some("--mesh-id") if init => mesh = Some(mesh_id(&text("--mesh-id", value("--mesh-id")?)?)?),
            Some("--authority-key") if init => {
                key = Some(authority_key(&text(
                    "--authority-key",
                    value("--authority-key")?,
                )?)?);
            }
            _ => {
                return Err(UsageError::Unknown {
                    arg: arg.to_string_lossy().into_owned(),
                });
            }
        }
    }
    let db = state_dir.join(DB_FILE);
    if init {
        let mesh = mesh.ok_or(UsageError::Required { option: "--mesh-id" })?;
        let key = key.ok_or(UsageError::Required {
            option: "--authority-key",
        })?;
        return Ok(Command::Init(InitConfig {
            db,
            mesh,
            anchor: Anchor::AuthorityKey { key },
            log,
        }));
    }
    Ok(Command::Run(RunConfig {
        db,
        admin_socket: runtime_dir.join(ADMIN_SOCKET),
        agent_socket: runtime_dir.join(AGENT_SOCKET),
        admin_group,
        agent_uid,
        log,
    }))
}

/// The gid of the group `name` in the text of `/etc/group`, which the package's sysusers.d entry writes
/// (DESIGN.md section 11.1). Groups known only to another name service are not found.
pub fn group_id(name: &str, etc_group: &str) -> Option<u32> {
    etc_group.lines().find_map(|line| {
        let mut fields = line.split(':');
        let group = fields.next()?;
        let _password = fields.next()?;
        let gid = fields.next()?;
        (group == name).then(|| gid.parse().ok()).flatten()
    })
}

/// The first directory of a systemd directory variable, which may list several separated by `:`.
fn first_dir(value: Option<&OsStr>) -> Option<PathBuf> {
    let first = value?.to_str()?.split(':').next()?;
    (!first.is_empty()).then(|| PathBuf::from(first))
}

/// An option's value as UTF-8.
fn text(option: &'static str, value: OsString) -> Result<String, UsageError> {
    value.into_string().map_err(|value| UsageError::Value {
        option,
        value: value.to_string_lossy().into_owned(),
        why: "not UTF-8",
    })
}

/// A log level by name.
fn log_level(name: String) -> Result<LogLevel, UsageError> {
    match name.as_str() {
        "error" => Ok(LogLevel::Error),
        "warn" => Ok(LogLevel::Warn),
        "info" => Ok(LogLevel::Info),
        "debug" => Ok(LogLevel::Debug),
        "trace" => Ok(LogLevel::Trace),
        _ => Err(UsageError::Value {
            option: "--log-level",
            value: name,
            why: "not one of error, warn, info, debug, trace",
        }),
    }
}

/// A mesh id: 64 hex digits.
fn mesh_id(value: &str) -> Result<MeshId, UsageError> {
    let bytes = hex::<32>(value).ok_or_else(|| UsageError::Value {
        option: "--mesh-id",
        value: value.to_owned(),
        why: "not 64 hex digits",
    })?;
    Ok(MeshId::from_bytes(bytes))
}

/// An authority key as `Ed25519:` and 64 hex digits, the way a `SigPublicKey` prints.
fn authority_key(value: &str) -> Result<SigPublicKey, UsageError> {
    let invalid = |why| UsageError::Value {
        option: "--authority-key",
        value: value.to_owned(),
        why,
    };
    let Some(digits) = value.strip_prefix(&format!("{}:", SigAlg::Ed25519)) else {
        return Err(invalid("not Ed25519:<64 hex digits>"));
    };
    let key = hex::<32>(digits).ok_or_else(|| invalid("not Ed25519:<64 hex digits>"))?;
    Ok(SigPublicKey::ed25519(key))
}

/// Exactly `N` bytes written as `2 N` hex digits, in either case.
fn hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.as_bytes();
    if digits.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0_u8; N];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        let high = char::from(high).to_digit(16)?;
        let low = char::from(low).to_digit(16)?;
        *byte = u8::try_from((high << 4) | low).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_defaults_are_the_paths_of_section_11_1_or_systemds_directories() {
        let Command::Run(run) = parse(args(&[]), &Environment::default()).unwrap() else {
            panic!("no command runs the daemon");
        };
        assert_eq!(run.db, PathBuf::from("/var/lib/wgmesh-coord/coord.db"));
        assert_eq!(run.admin_socket, PathBuf::from("/run/wgmesh-coord/admin.sock"));
        assert_eq!(run.agent_socket, PathBuf::from("/run/wgmesh-coord/agent.sock"));
        assert_eq!(run.admin_group.as_deref(), Some("wgmesh-admin"));
        assert_eq!((run.agent_uid, run.log), (0, LogLevel::Info));

        let env = Environment {
            state_directory: Some("/state/a:/state/b".into()),
            runtime_directory: Some("/rt".into()),
        };
        let Command::Run(run) = parse(args(&["--agent-uid", "7", "--admin-group", "none"]), &env).unwrap()
        else {
            panic!("no command runs the daemon");
        };
        assert_eq!(run.db, PathBuf::from("/state/a/coord.db"));
        assert_eq!(run.agent_socket, PathBuf::from("/rt/agent.sock"));
        assert_eq!((run.agent_uid, run.admin_group), (7, None));
    }

    #[test]
    fn init_takes_a_mesh_id_and_an_authority_key_in_the_form_a_key_prints() {
        let key = SigPublicKey::ed25519([0xAB; 32]);
        let mesh = "00".repeat(31) + "0f";
        let parsed = parse(
            args(&[
                "init",
                "--mesh-id",
                &mesh,
                "--authority-key",
                &key.to_string(),
                "--state-dir",
                "/s",
            ]),
            &Environment::default(),
        )
        .unwrap();
        let mut expected = [0_u8; 32];
        expected[31] = 0x0F;
        assert_eq!(
            parsed,
            Command::Init(InitConfig {
                db: PathBuf::from("/s/coord.db"),
                mesh: MeshId::from_bytes(expected),
                anchor: Anchor::AuthorityKey { key },
                log: LogLevel::Info,
            })
        );
    }

    #[test]
    fn bad_arguments_are_named() {
        let env = Environment::default();
        assert_eq!(
            parse(args(&["--frobnicate"]), &env),
            Err(UsageError::Unknown {
                arg: "--frobnicate".into()
            })
        );
        assert_eq!(
            parse(args(&["--agent-uid"]), &env),
            Err(UsageError::Missing {
                option: "--agent-uid"
            })
        );
        assert!(matches!(
            parse(args(&["--agent-uid", "x"]), &env),
            Err(UsageError::Value { .. })
        ));
        assert!(matches!(
            parse(args(&["--log-level", "loud"]), &env),
            Err(UsageError::Value { .. })
        ));
        assert_eq!(
            parse(args(&["init", "--mesh-id", &"11".repeat(32)]), &env),
            Err(UsageError::Required {
                option: "--authority-key"
            })
        );
        assert!(matches!(
            parse(args(&["init", "--mesh-id", "1234"]), &env),
            Err(UsageError::Value { .. })
        ));
        let short_key = ["Ed25519:", &"11".repeat(31)].concat();
        assert!(matches!(
            parse(args(&["init", "--authority-key", &short_key]), &env),
            Err(UsageError::Value { .. })
        ));
        // The daemon's options are not options of init, and init's are not the daemon's.
        assert!(matches!(
            parse(args(&["init", "--agent-uid", "0"]), &env),
            Err(UsageError::Unknown { .. })
        ));
        assert!(matches!(
            parse(args(&["--mesh-id", "00"]), &env),
            Err(UsageError::Unknown { .. })
        ));
    }

    #[test]
    fn a_group_is_found_by_its_name_in_etc_group() {
        let etc_group = "root:x:0:\nwgmesh-admin:x:973:operator\nbroken\nwgmesh-coord:x:972:\n";
        assert_eq!(group_id("wgmesh-admin", etc_group), Some(973));
        assert_eq!(group_id("wgmesh-coord", etc_group), Some(972));
        assert_eq!(group_id("wheel", etc_group), None);
        assert_eq!(group_id("broken", etc_group), None);
    }
}
