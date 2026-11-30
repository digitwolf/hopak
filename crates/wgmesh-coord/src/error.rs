//! The coordinator's errors, one enum per failure domain. Their cause chains are rendered with
//! [`wgmesh_proto::chain`], which the crate re-exports as [`chain`].

use std::error::Error;
use std::io;
use std::path::PathBuf;

pub use wgmesh_proto::chain;
use wgmesh_proto::{FrameError, MeshId, ValueError};

/// Why the store could not be opened, read or written (DESIGN.md section 4.5).
///
/// A refused object is not an error of the store: it is a verdict ([`crate::RosterVerdict`] and the others),
/// counted, logged and written to the audit table.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite could not open the database file or set it up.
    #[error("opening the database {path}")]
    Open {
        /// The database file.
        path: PathBuf,
        /// What SQLite reported.
        #[source]
        source: rusqlite::Error,
    },
    /// The database refused write-ahead logging, which the store needs for its readers and its backups.
    #[error("database {path} is in journal mode {mode:?}, not WAL")]
    JournalMode {
        /// The database file.
        path: PathBuf,
        /// The mode SQLite reported.
        mode: String,
    },
    /// The database was written by a newer version, whose schema this one cannot read (section 15.3).
    #[error("database {path} has schema {found}; this version reads schema {supported} and older")]
    NewerSchema {
        /// The database file.
        path: PathBuf,
        /// The schema number found.
        found: u32,
        /// The newest schema this version knows.
        supported: u32,
    },
    /// The path cannot be handed to SQLite as text, which `VACUUM INTO` needs.
    #[error("database path {path} is not UTF-8")]
    PathNotUtf8 {
        /// The path.
        path: PathBuf,
    },
    /// The copy taken before a migration could not be written. Nothing was migrated.
    #[error("copying database {path} to {backup} before migrating it")]
    Backup {
        /// The database file.
        path: PathBuf,
        /// The copy that was to be written.
        backup: PathBuf,
        /// What SQLite reported.
        #[source]
        source: rusqlite::Error,
    },
    /// A numbered migration failed. Its transaction was rolled back, and the copy taken before it is kept.
    #[error("migrating database {path} to schema {to}")]
    Migrate {
        /// The database file.
        path: PathBuf,
        /// The schema the migration was to reach.
        to: u32,
        /// What SQLite reported.
        #[source]
        source: rusqlite::Error,
    },
    /// The database holds more than one mesh. This version serves one.
    #[error("database {path} holds {count} meshes; this version serves one")]
    ManyMeshes {
        /// The database file.
        path: PathBuf,
        /// How many rows the `mesh` table holds.
        count: u64,
    },
    /// The database already belongs to another mesh, or to the same mesh under another anchor.
    #[error("database {path} belongs to mesh {found} with another anchor, not to mesh {wanted}")]
    OtherMesh {
        /// The database file.
        path: PathBuf,
        /// The mesh the database holds.
        found: MeshId,
        /// The mesh that was asked for.
        wanted: MeshId,
    },
    /// The database holds no mesh yet: `wgmesh-coord init` has not been run.
    #[error("database {path} holds no mesh yet")]
    NoMesh {
        /// The database file.
        path: PathBuf,
    },
    /// The `mesh` row cannot be read as a mesh id and an anchor.
    #[error("database {path}: the mesh row is malformed ({column})")]
    BadMeshRow {
        /// The database file.
        path: PathBuf,
        /// The column that is wrong.
        column: &'static str,
        /// What is wrong with it, where a conversion said so.
        #[source]
        source: Option<ValueError>,
    },
    /// A query failed.
    #[error("reading database {path}")]
    Read {
        /// The database file.
        path: PathBuf,
        /// What SQLite reported.
        #[source]
        source: rusqlite::Error,
    },
    /// A write failed. The transaction was rolled back and the state held in memory is unchanged.
    #[error("writing database {path}")]
    Write {
        /// The database file.
        path: PathBuf,
        /// What SQLite reported.
        #[source]
        source: rusqlite::Error,
    },
}

/// Why a request to the task that owns the store got no verdict.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The request queue is full. The caller answers `Notice{overload}` and the client tries again.
    #[error("the store is busy")]
    Busy,
    /// The task that owns the store has ended.
    #[error("the store has stopped")]
    Stopped,
    /// No verdict came within the request time-out.
    #[error("the store did not answer in time")]
    TimedOut,
    /// The store itself failed.
    #[error("the store failed")]
    Store(#[from] StoreError),
    /// The blocking task that ran a request ended without returning the store. Only a panic does that, and
    /// a panic aborts a release build, so this is seen in tests alone.
    #[error("a store task ended without returning the store")]
    Lost {
        /// What Tokio reported.
        #[source]
        source: tokio::task::JoinError,
    },
}

/// Why a session on the admin or the agent socket ended with an error. A session that ends ends alone;
/// nothing a client sends ends the daemon (DESIGN.md section 12.4).
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Reading the stream failed.
    #[error("reading the stream")]
    Read {
        /// What the socket reported.
        #[source]
        source: io::Error,
    },
    /// Writing the stream failed.
    #[error("writing the stream")]
    Write {
        /// What the socket reported.
        #[source]
        source: io::Error,
    },
    /// The client did not take a frame within the write time-out.
    #[error("the client took no frame for {secs} s")]
    WriteTimedOut {
        /// The time-out, in seconds.
        secs: u64,
    },
    /// A length prefix announced a frame over the limit, so the next frame cannot be found (section 4.2).
    #[error("the client sent a frame over the limit")]
    Framing {
        /// What the decoder reported.
        #[source]
        source: FrameError,
    },
    /// A frame this server built could not be encoded. That is a defect of the server, not of the client.
    #[error("encoding a frame")]
    Encode {
        /// What the encoder reported.
        #[source]
        source: FrameError,
    },
}

/// Why a socket could not be set up or served.
#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    /// The socket could not be bound at its temporary name.
    #[error("binding socket {path}")]
    Bind {
        /// The path bound.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// The socket's mode or group could not be set (DESIGN.md section 11.1).
    #[error("setting the permissions of socket {path}")]
    Permissions {
        /// The socket.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
    /// Something other than a socket is in the way at the socket's path.
    #[error("{path} exists and is not a socket")]
    Occupied {
        /// The path.
        path: PathBuf,
    },
    /// The socket could not be moved to its final name.
    #[error("moving socket {from} to {to}")]
    Rename {
        /// The temporary name.
        from: PathBuf,
        /// The final name.
        to: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
}

/// Why the readiness notification could not be sent to systemd.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// `NOTIFY_SOCKET` is empty or names an abstract socket where the platform has none.
    #[error("NOTIFY_SOCKET {value:?} names no socket")]
    Address {
        /// The variable's value, lossily converted.
        value: String,
    },
    /// The datagram could not be sent.
    #[error("sending {state:?} to the notification socket")]
    Send {
        /// The state line.
        state: &'static str,
        /// What the socket reported.
        #[source]
        source: io::Error,
    },
}

/// Why the command line could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UsageError {
    /// An argument this program does not know.
    #[error("unknown argument {arg:?}")]
    Unknown {
        /// The argument, lossily converted.
        arg: String,
    },
    /// An option without its value.
    #[error("{option} needs a value")]
    Missing {
        /// The option.
        option: &'static str,
    },
    /// An option whose value cannot be read.
    #[error("{option} {value:?}: {why}")]
    Value {
        /// The option.
        option: &'static str,
        /// The value, lossily converted.
        value: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// `init` without `--mesh-id` or `--authority-key`.
    #[error("init needs {option}")]
    Required {
        /// The option that is missing.
        option: &'static str,
    },
}

/// Why the daemon stopped with an error.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The store could not be opened.
    #[error("opening the store")]
    Store(#[from] StoreError),
    /// A socket could not be set up.
    #[error("setting up a socket")]
    Listen(#[from] ListenError),
    /// The task that owns the store ended with an error.
    #[error("the store task failed")]
    Service(#[from] ServiceError),
    /// A task of the daemon ended where it should not have.
    #[error("a daemon task ended unexpectedly")]
    Task {
        /// What Tokio reported.
        #[source]
        source: tokio::task::JoinError,
    },
    /// Waiting for the shutdown signal failed.
    #[error("installing the signal handler")]
    Signal {
        /// What the system reported.
        #[source]
        source: io::Error,
    },
}

const _: () = {
    const fn is_error<T: Error + Send + Sync + 'static>() {}
    is_error::<StoreError>();
    is_error::<ServiceError>();
    is_error::<SessionError>();
    is_error::<ListenError>();
    is_error::<NotifyError>();
    is_error::<UsageError>();
    is_error::<RunError>();
};
