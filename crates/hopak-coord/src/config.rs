//! The command line of `hopak-coord`.
//!
//! ```text
//! hopak-coord [--state-dir DIR] [--runtime-dir DIR] [--admin-group NAME | --admin-group none]
//!              [--agent-uid UID] [--log-level LEVEL]
//! hopak-coord init --mesh-id HEX --authority-key KEY [--state-dir DIR] [--log-level LEVEL]
//! hopak-coord backup --output FILE [--state-dir DIR] [--log-level LEVEL]
//! hopak-coord restore (--from-cache FILE | --from-backup FILE) [--mesh-id HEX]
//!                     [--authority-key KEY] [--state-dir DIR] [--log-level LEVEL]
//! ```
//!
//! Without a command the daemon runs. `init` records the mesh and the authority key that its first roster
//! is judged by, once, before the first roster is submitted (decision-log row 79): the coordinator cannot
//! learn them from a roster, because the payload is not read before its signature is checked. Run it as the
//! service user, so that the database stays the daemon's.
//!
//! The directories default to systemd's `STATE_DIRECTORY` and `RUNTIME_DIRECTORY`, then to
//! `/var/lib/hopak-coord` and `/run/hopak-coord`. They are settable so that tests and the namespace rig
//! can run several coordinators on one file system (DESIGN.md section 11.1).

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use hopak_proto::{MeshId, SigAlg, SigPublicKey};
use hopak_trust::Anchor;

use crate::error::UsageError;

/// The state directory without systemd's `STATE_DIRECTORY`.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/hopak-coord";
/// The runtime directory without systemd's `RUNTIME_DIRECTORY`.
pub const DEFAULT_RUNTIME_DIR: &str = "/run/hopak-coord";
/// The database file in the state directory (DESIGN.md section 4.5).
pub const DB_FILE: &str = "coord.db";
/// The admin socket in the runtime directory.
pub const ADMIN_SOCKET: &str = "admin.sock";
/// The agent socket in the runtime directory.
pub const AGENT_SOCKET: &str = "agent.sock";
/// The group of the admin socket (DESIGN.md section 11.1).
pub const ADMIN_GROUP: &str = "hopak-admin";

/// The usage text for `--help`.
pub const USAGE: &str = "\
usage: hopak-coord [--state-dir DIR] [--runtime-dir DIR] [--admin-group NAME|none]
                    [--agent-uid UID] [--log-level error|warn|info|debug|trace]
       hopak-coord init --mesh-id HEX --authority-key Ed25519:HEX [--state-dir DIR]
       hopak-coord backup --output FILE [--state-dir DIR] [--log-level LEVEL]
       hopak-coord restore (--from-cache FILE | --from-backup FILE)
                    [--mesh-id HEX] [--authority-key Ed25519:HEX] [--state-dir DIR]
                    [--force-new-anchor] [--allow-rollback] [--log-level LEVEL]
       hopak-coord --help | --version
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
    /// Write an atomic `VACUUM INTO` snapshot of the database.
    Backup(BackupConfig),
    /// Verify and rebuild the database from an agent cache or a backup database.
    Restore(RestoreConfig),
    /// Print the usage text.
    Help,
    /// Print the version.
    Version,
}

/// The settings of `backup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupConfig {
    /// The source coordinator database file.
    pub db: PathBuf,
    /// Where to write the mode-`0600` atomic backup snapshot.
    pub output: PathBuf,
    /// How much is logged.
    pub log: LogLevel,
}

/// Where `restore` reads signed state from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreSource {
    /// An agent cache file (`hpkcache`, DESIGN.md sections 4.4 and 4.5).
    Cache(PathBuf),
    /// A SQLite backup created by `hopak-coord backup` (DESIGN.md section 15.2).
    Backup(PathBuf),
}

/// The settings of `restore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreConfig {
    /// The target coordinator database file to rebuild.
    pub db: PathBuf,
    /// The cache or backup file to verify and restore from.
    pub source: RestoreSource,
    /// Optional trusted mesh identifier (required for `--from-cache` when no existing database holds one).
    pub mesh: Option<MeshId>,
    /// Optional trusted anchor (required for `--from-cache` when no existing database holds one).
    pub anchor: Option<Anchor>,
    /// Permit replacing an existing database belonging to a different mesh or anchor.
    pub force_new_anchor: bool,
    /// Permit restoring a backup whose roster serial or CRL number is lower than the existing database.
    pub allow_rollback: bool,
    /// How much is logged.
    pub log: LogLevel,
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

/// Subcommand recognized on the first argument, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subcommand {
    Run,
    Init,
    Backup,
    Restore,
}

/// Parsed raw option values before constructing the final [`Command`].
struct ParsedOptions {
    sub: Subcommand,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    admin_group: Option<String>,
    agent_uid: u32,
    log: LogLevel,
    mesh: Option<MeshId>,
    key: Option<SigPublicKey>,
    output: Option<PathBuf>,
    from_cache: Option<PathBuf>,
    from_backup: Option<PathBuf>,
    force_new_anchor: bool,
    allow_rollback: bool,
}

/// Reads the arguments after the program name.
pub fn parse(args: impl IntoIterator<Item = OsString>, env: &Environment) -> Result<Command, UsageError> {
    let mut args = args.into_iter().peekable();
    let sub = match args.peek().and_then(|arg| arg.to_str()) {
        Some("init") => {
            let _ = args.next();
            Subcommand::Init
        }
        Some("backup") => {
            let _ = args.next();
            Subcommand::Backup
        }
        Some("restore") => {
            let _ = args.next();
            Subcommand::Restore
        }
        _ => Subcommand::Run,
    };
    let mut opts = ParsedOptions {
        sub,
        state_dir: first_dir(env.state_directory.as_deref()).unwrap_or_else(|| DEFAULT_STATE_DIR.into()),
        runtime_dir: first_dir(env.runtime_directory.as_deref())
            .unwrap_or_else(|| DEFAULT_RUNTIME_DIR.into()),
        admin_group: Some(ADMIN_GROUP.to_owned()),
        agent_uid: 0,
        log: LogLevel::default(),
        mesh: None,
        key: None,
        output: None,
        from_cache: None,
        from_backup: None,
        force_new_anchor: false,
        allow_rollback: false,
    };
    while let Some(arg) = args.next() {
        let mut value = |option: &'static str| args.next().ok_or(UsageError::Missing { option });
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--version" | "-V") => return Ok(Command::Version),
            Some("--state-dir") => opts.state_dir = value("--state-dir")?.into(),
            Some("--runtime-dir") if sub == Subcommand::Run => {
                opts.runtime_dir = value("--runtime-dir")?.into();
            }
            Some("--admin-group") if sub == Subcommand::Run => {
                let group = text("--admin-group", value("--admin-group")?)?;
                opts.admin_group = (group != "none").then_some(group);
            }
            Some("--agent-uid") if sub == Subcommand::Run => {
                let uid = text("--agent-uid", value("--agent-uid")?)?;
                opts.agent_uid = uid.parse().map_err(|_syntax| UsageError::Value {
                    option: "--agent-uid",
                    value: uid,
                    why: "not a uid",
                })?;
            }
            Some("--log-level") => opts.log = log_level(text("--log-level", value("--log-level")?)?)?,
            Some("--mesh-id") if matches!(sub, Subcommand::Init | Subcommand::Restore) => {
                opts.mesh = Some(mesh_id(&text("--mesh-id", value("--mesh-id")?)?)?);
            }
            Some("--authority-key") if matches!(sub, Subcommand::Init | Subcommand::Restore) => {
                opts.key = Some(authority_key(&text(
                    "--authority-key",
                    value("--authority-key")?,
                )?)?);
            }
            Some("--output") if sub == Subcommand::Backup => {
                opts.output = Some(PathBuf::from(value("--output")?));
            }
            Some("--from-cache") if sub == Subcommand::Restore => {
                opts.from_cache = Some(PathBuf::from(value("--from-cache")?));
            }
            Some("--from-backup") if sub == Subcommand::Restore => {
                opts.from_backup = Some(PathBuf::from(value("--from-backup")?));
            }
            Some("--force-new-anchor") if sub == Subcommand::Restore => {
                opts.force_new_anchor = true;
            }
            Some("--allow-rollback") if sub == Subcommand::Restore => {
                opts.allow_rollback = true;
            }
            _ => {
                return Err(UsageError::Unknown {
                    arg: arg.to_string_lossy().into_owned(),
                });
            }
        }
    }
    build_command(opts)
}

/// Validates required subcommand options and constructs the final [`Command`].
fn build_command(opts: ParsedOptions) -> Result<Command, UsageError> {
    let db = opts.state_dir.join(DB_FILE);
    match opts.sub {
        Subcommand::Init => {
            let mesh = opts.mesh.ok_or(UsageError::Required { option: "--mesh-id" })?;
            let key = opts.key.ok_or(UsageError::Required {
                option: "--authority-key",
            })?;
            Ok(Command::Init(InitConfig {
                db,
                mesh,
                anchor: Anchor::AuthorityKey { key },
                log: opts.log,
            }))
        }
        Subcommand::Backup => {
            let output = opts.output.ok_or(UsageError::Required { option: "--output" })?;
            Ok(Command::Backup(BackupConfig {
                db,
                output,
                log: opts.log,
            }))
        }
        Subcommand::Restore => {
            let source = match (opts.from_cache, opts.from_backup) {
                (Some(_), Some(_)) => {
                    return Err(UsageError::Conflict {
                        first: "--from-cache",
                        second: "--from-backup",
                    });
                }
                (Some(path), None) => RestoreSource::Cache(path),
                (None, Some(path)) => RestoreSource::Backup(path),
                (None, None) => {
                    return Err(UsageError::Required {
                        option: "--from-cache or --from-backup",
                    });
                }
            };
            Ok(Command::Restore(RestoreConfig {
                db,
                source,
                mesh: opts.mesh,
                anchor: opts.key.map(|key| Anchor::AuthorityKey { key }),
                force_new_anchor: opts.force_new_anchor,
                allow_rollback: opts.allow_rollback,
                log: opts.log,
            }))
        }
        Subcommand::Run => Ok(Command::Run(RunConfig {
            db,
            admin_socket: opts.runtime_dir.join(ADMIN_SOCKET),
            agent_socket: opts.runtime_dir.join(AGENT_SOCKET),
            admin_group: opts.admin_group,
            agent_uid: opts.agent_uid,
            log: opts.log,
        })),
    }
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
        assert_eq!(run.db, PathBuf::from("/var/lib/hopak-coord/coord.db"));
        assert_eq!(run.admin_socket, PathBuf::from("/run/hopak-coord/admin.sock"));
        assert_eq!(run.agent_socket, PathBuf::from("/run/hopak-coord/agent.sock"));
        assert_eq!(run.admin_group.as_deref(), Some("hopak-admin"));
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
        let etc_group = "root:x:0:\nhopak-admin:x:973:operator\nbroken\nhopak-coord:x:972:\n";
        assert_eq!(group_id("hopak-admin", etc_group), Some(973));
        assert_eq!(group_id("hopak-coord", etc_group), Some(972));
        assert_eq!(group_id("wheel", etc_group), None);
        assert_eq!(group_id("broken", etc_group), None);
    }

    #[test]
    fn backup_and_restore_subcommands_parse_and_validate_options() {
        let env = Environment::default();
        let parsed = parse(
            args(&[
                "backup",
                "--output",
                "/tmp/out.db",
                "--state-dir",
                "/s",
                "--log-level",
                "debug",
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(
            parsed,
            Command::Backup(BackupConfig {
                db: PathBuf::from("/s/coord.db"),
                output: PathBuf::from("/tmp/out.db"),
                log: LogLevel::Debug,
            })
        );
        assert_eq!(
            parse(args(&["backup"]), &env),
            Err(UsageError::Required { option: "--output" })
        );
        assert!(matches!(
            parse(args(&["backup", "--output", "/tmp/x", "--agent-uid", "0"]), &env),
            Err(UsageError::Unknown { .. })
        ));

        let key = SigPublicKey::ed25519([0xCD; 32]);
        let mesh = "22".repeat(32);
        let parsed = parse(
            args(&[
                "restore",
                "--from-cache",
                "/tmp/cache.bin",
                "--mesh-id",
                &mesh,
                "--authority-key",
                &key.to_string(),
                "--state-dir",
                "/s",
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(
            parsed,
            Command::Restore(RestoreConfig {
                db: PathBuf::from("/s/coord.db"),
                source: RestoreSource::Cache(PathBuf::from("/tmp/cache.bin")),
                mesh: Some(MeshId::from_bytes([0x22; 32])),
                anchor: Some(Anchor::AuthorityKey { key }),
                force_new_anchor: false,
                allow_rollback: false,
                log: LogLevel::Info,
            })
        );

        let parsed = parse(args(&["restore", "--from-backup", "/tmp/bak.db"]), &env).unwrap();
        assert_eq!(
            parsed,
            Command::Restore(RestoreConfig {
                db: PathBuf::from("/var/lib/hopak-coord/coord.db"),
                source: RestoreSource::Backup(PathBuf::from("/tmp/bak.db")),
                mesh: None,
                anchor: None,
                force_new_anchor: false,
                allow_rollback: false,
                log: LogLevel::Info,
            })
        );

        assert_eq!(
            parse(
                args(&["restore", "--from-cache", "/tmp/a", "--from-backup", "/tmp/b",]),
                &env,
            ),
            Err(UsageError::Conflict {
                first: "--from-cache",
                second: "--from-backup",
            })
        );
        assert!(matches!(
            parse(args(&["restore"]), &env),
            Err(UsageError::Required { .. })
        ));
    }
}
