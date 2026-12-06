//! The coordinator's errors, one enum per failure domain. Their cause chains are rendered with
//! [`hopak_proto::chain`], which the crate re-exports as [`chain`].

use std::error::Error;
use std::io;
use std::net::Ipv6Addr;
use std::path::PathBuf;

pub use hopak_proto::chain;
use hopak_proto::{CrlNumber, FrameError, MeshId, NodeId, ObjectError, Serial, ValueError, WallTime};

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
    /// The database holds no mesh yet: `hopak-coord init` has not been run.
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
    /// A verified object could not be encoded for its row. Nothing was written.
    #[error("encoding a {what} for the database")]
    Encode {
        /// What was to be stored.
        what: &'static str,
        /// What the encoder reported.
        #[source]
        source: ObjectError,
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
    /// The client of a control stream did not complete the handshake in time (DESIGN.md section 4.2).
    #[error("the client did not complete the handshake within {secs} s")]
    HandshakeTimedOut {
        /// The time-out, in seconds.
        secs: u64,
    },
    /// The operating system gave no random bytes for the server's nonce.
    #[error("drawing the server's nonce")]
    Nonce {
        /// What the source of nonces reported.
        #[source]
        source: getrandom::Error,
    },
}

/// Why a control stream was refused in its handshake (DESIGN.md section 4.2). The text goes to the client
/// in a `Notice` with code 0; it names what was wrong and carries nothing the client sent but numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The coordinator holds no mesh yet.
    #[error("the coordinator holds no mesh yet")]
    NoMesh,
    /// The coordinator holds no roster yet, so it knows no member and no invite.
    #[error("the coordinator holds no roster yet")]
    NoRoster,
    /// The `Hello` names another mesh.
    #[error("the hello names another mesh")]
    OtherMesh,
    /// The `Hello` names a number that is no node id.
    #[error("the hello names {got}, which is no node id")]
    NodeId {
        /// The number.
        got: u32,
    },
    /// The client's nonce does not have 32 bytes.
    #[error("the client's nonce has {got} bytes, not 32")]
    Nonce {
        /// Its length.
        got: usize,
    },
    /// The TCP source is not the app IPv6 address of the node the `Hello` names.
    #[error("the stream does not come from the app address of node {node}")]
    Source {
        /// The node the `Hello` names.
        node: NodeId,
    },
    /// The node is neither a member in force nor an invite of the roster in force.
    #[error("node {node} is neither a member nor an open invite")]
    Unknown {
        /// The node.
        node: NodeId,
    },
    /// The node is an invite of the roster in force, and it has lapsed.
    #[error("invite {node} lapsed at {not_after}")]
    Lapsed {
        /// The invite.
        node: NodeId,
        /// When it lapsed.
        not_after: WallTime,
    },
    /// The roster in force names no member with the coordinator role.
    #[error("the roster names no coordinator host")]
    NoCoordinator,
    /// No record of the coordinator host is held, so its mesh key, and with it the channel binding, is
    /// unknown.
    #[error("no record of the coordinator host {node} is held")]
    NoCoordinatorRecord {
        /// The coordinator host.
        node: NodeId,
    },
    /// No record of the member is held, so its mesh key, and with it the channel binding, is unknown.
    #[error("no record of member {node} is held")]
    NoRecord {
        /// The member.
        node: NodeId,
    },
    /// A message arrived that has no place at this step of the handshake.
    #[error("the handshake expected {expected} and got {got}")]
    Unexpected {
        /// The message the step takes.
        expected: &'static str,
        /// The message that arrived.
        got: &'static str,
    },
    /// The signature of the `Auth` does not verify under the key of the form.
    #[error("the Auth does not verify")]
    Auth,
    /// The roster in force no longer lists the node as it was when the stream was opened.
    #[error("node {node} is no longer listed as it was when the stream opened")]
    NoLongerListed {
        /// The node.
        node: NodeId,
    },
}

/// Why the coordinator refused a listener the agent handed over on its socket (DESIGN.md section 4.2,
/// decision-log row 104). The text goes to the agent in a `Notice` with code 0, and the descriptor is
/// closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ListenerRefusal {
    /// A `ControlListener` frame came without a descriptor.
    #[error("no descriptor came with the ControlListener frame")]
    NoDescriptor,
    /// More than one descriptor came with it.
    #[error("{count} descriptors came with the ControlListener frame, not one")]
    Descriptors {
        /// How many.
        count: usize,
    },
    /// The kernel truncated the control data, so descriptors were lost; the others were closed.
    #[error("the control data of the ControlListener frame was truncated")]
    Truncated,
    /// The descriptor cannot be inspected as a socket.
    #[error("the descriptor cannot be inspected as a socket")]
    Unreadable {
        /// What the system reported.
        #[source]
        errno: rustix::io::Errno,
    },
    /// The socket does not listen.
    #[error("the socket does not listen")]
    NotListening,
    /// The socket is not of family `AF_INET6`.
    #[error("the socket is not of family AF_INET6")]
    Family,
    /// The socket is not a stream socket.
    #[error("the socket is not a stream socket")]
    Type,
    /// The socket is not a TCP socket.
    #[error("the socket is not a TCP socket")]
    Protocol,
    /// The socket is bound to a port other than the roster's control port.
    #[error("the socket is bound to port {found}, not to the control port {expected}")]
    Port {
        /// The control port.
        expected: u16,
        /// The port it is bound to.
        found: u16,
    },
    /// The socket is bound to an address other than the coordinator host's app IPv6 address.
    #[error("the socket is bound to {found}, not to the coordinator host's app address {expected}")]
    Address {
        /// The coordinator host's app address.
        expected: Ipv6Addr,
        /// The address it is bound to.
        found: Ipv6Addr,
    },
    /// The socket is bound to an unspecified wildcard address (`[::]` or `0.0.0.0`).
    #[error("control listener must not bind to an unspecified wildcard address")]
    Unspecified,
    /// The coordinator holds a listener already; it keeps the first for its lifetime.
    #[error("the coordinator holds a control listener already")]
    Held,
    /// The coordinator no longer serves the control stream: it is stopping.
    #[error("the coordinator is not serving the control stream")]
    NotServing,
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
    /// A required option for a subcommand was omitted.
    #[error("{option} is required")]
    Required {
        /// The option that is missing.
        option: &'static str,
    },
    /// Two mutually exclusive options were given together.
    #[error("{first} and {second} cannot be used together")]
    Conflict {
        /// The first option.
        first: &'static str,
        /// The second option.
        second: &'static str,
    },
}

/// Why backing up the coordinator database failed (DESIGN.md sections 4.5 and 15.2).
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The source database does not exist.
    #[error("source database {path} does not exist")]
    MissingSource {
        /// The missing database path.
        path: PathBuf,
    },
    /// The output path has no parent directory or names an existing directory.
    #[error("backup output path {path} is not a file path")]
    InvalidOutput {
        /// The output path.
        path: PathBuf,
    },
    /// The path is not valid UTF-8, which `VACUUM INTO` requires.
    #[error("backup path {path} is not UTF-8")]
    PathNotUtf8 {
        /// The path.
        path: PathBuf,
    },
    /// Opening or querying the source database failed.
    #[error("reading source database")]
    Store(#[from] StoreError),
    /// `VACUUM INTO` failed.
    #[error("writing SQLite backup from {source_path} to {output}")]
    Vacuum {
        /// The source database.
        source_path: PathBuf,
        /// The backup output path.
        output: PathBuf,
        /// What SQLite reported.
        #[source]
        source: rusqlite::Error,
    },
    /// Filesystem staging, permission setting, syncing, or atomic rename failed.
    #[error("{action} {path}")]
    Io {
        /// What filesystem operation failed.
        action: &'static str,
        /// The path involved.
        path: PathBuf,
        /// What the OS reported.
        #[source]
        source: io::Error,
    },
}

/// Why restoring the coordinator database from a cache or backup failed (DESIGN.md sections 4.5 and 15.2).
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    /// The source file does not exist or cannot be read.
    #[error("reading restore source {path}")]
    Read {
        /// The source file.
        path: PathBuf,
        /// What the OS reported.
        #[source]
        source: io::Error,
    },
    /// The cache file exceeds the maximum allowed size.
    #[error("cache file {path} is {len} bytes, over the {max}-byte limit")]
    CacheTooLong {
        /// The cache file.
        path: PathBuf,
        /// The observed size in bytes.
        len: u64,
        /// The maximum permitted size in bytes.
        max: usize,
    },
    /// The file does not begin with the `hpkcache` magic bytes.
    #[error("{path} is not a hopak cache file")]
    NotACache {
        /// The file path.
        path: PathBuf,
    },
    /// The cache file uses an unsupported format version.
    #[error("cache file {path} has format version {got}, expected {known}")]
    UnknownCacheVersion {
        /// The cache file.
        path: PathBuf,
        /// The version byte found.
        got: u8,
        /// The version this build supports.
        known: u8,
    },
    /// The cache file's length does not match its header.
    #[error("cache file {path} has {got} bytes, header states {expected}")]
    CacheLength {
        /// The cache file.
        path: PathBuf,
        /// The expected total length.
        expected: usize,
        /// The actual length.
        got: usize,
    },
    /// The cache file's SHA-256 checksum does not match its content.
    #[error("cache file {path} failed its SHA-256 checksum")]
    CacheChecksum {
        /// The cache file.
        path: PathBuf,
    },
    /// The cache content could not be decoded as a `hopak.v1.Update`.
    #[error("decoding cache content of {path}")]
    CacheDecode {
        /// The cache file.
        path: PathBuf,
        /// What prost reported.
        #[source]
        source: prost::DecodeError,
    },
    /// A cache object could not be encoded.
    #[error("cache state of {len} bytes exceeds the {max}-byte limit")]
    CacheEncodeTooLong {
        /// The encoded length.
        len: usize,
        /// The maximum permitted size.
        max: usize,
    },
    /// Restoring from cache requires a trusted mesh id and authority key (either on the command line or
    /// from an existing database's `mesh` row).
    #[error("cannot restore from cache without a trusted --mesh-id and --authority-key")]
    MissingAnchor,
    /// The supplied authority key is not a valid canonical signing key.
    #[error("invalid authority key")]
    InvalidKey {
        /// Why the key was rejected.
        #[source]
        source: hopak_trust::KeyError,
    },
    /// The cache contained one or more unverified or tampered signed objects.
    #[error("cache file {path} contains {rejected} unverified object(s): {first_reason}")]
    TamperedCache {
        /// The cache file.
        path: PathBuf,
        /// Total rejected objects.
        rejected: u64,
        /// Reason for the first rejection.
        first_reason: String,
    },
    /// The cache verified with no roster at all.
    #[error("cache file {path} holds no verified roster")]
    EmptyCache {
        /// The cache file.
        path: PathBuf,
    },
    /// The backup database does not exist.
    #[error("backup database {path} does not exist")]
    MissingBackup {
        /// The backup file.
        path: PathBuf,
    },
    /// The backup path is a symlink, directory, or non-regular file.
    #[error("backup path {path} is not a regular file")]
    InvalidBackupFile {
        /// The backup path.
        path: PathBuf,
    },
    /// The backup database file exceeds the maximum allowed size.
    #[error("backup database {path} is {len} bytes, over the {max}-byte limit")]
    BackupTooLong {
        /// The backup file.
        path: PathBuf,
        /// Observed byte length.
        len: u64,
        /// Maximum permitted byte length.
        max: u64,
    },
    /// The backup database contains a disallowed SQLite schema object (view, trigger, or virtual table).
    #[error("backup database {path} contains disallowed schema {kind} '{name}'")]
    DisallowedSchemaObject {
        /// The backup file.
        path: PathBuf,
        /// The `sqlite_schema.type` or object kind.
        kind: String,
        /// The object name.
        name: String,
    },
    /// A backup table exceeded the maximum allowed number of rows.
    #[error("backup database {path} table '{table}' exceeds {max}-row limit")]
    BackupRowLimitExceeded {
        /// The backup file.
        path: PathBuf,
        /// The table name.
        table: &'static str,
        /// Maximum permitted rows.
        max: i64,
    },
    /// A backup table contains a BLOB exceeding the maximum allowed byte length.
    #[error("backup database {path} table '{table}' contains a BLOB exceeding {max} bytes")]
    BackupBlobTooLarge {
        /// The backup file.
        path: PathBuf,
        /// The table name.
        table: &'static str,
        /// Maximum permitted BLOB byte length.
        max: i64,
    },
    /// Restoring would roll back the target database's roster serial without `--allow-rollback`.
    #[error("refusing to roll back {path} roster serial from {existing} without --allow-rollback")]
    RosterRollback {
        /// The existing target database.
        path: PathBuf,
        /// Existing target roster serial.
        existing: Serial,
        /// Restored backup roster serial.
        backup: Option<Serial>,
    },
    /// Restoring would roll back the target database's CRL number without `--allow-rollback`.
    #[error("refusing to roll back {path} CRL number from {existing} without --allow-rollback")]
    CrlRollback {
        /// The existing target database.
        path: PathBuf,
        /// Existing target CRL number.
        existing: CrlNumber,
        /// Restored backup CRL number.
        backup: Option<CrlNumber>,
    },
    /// The backup database has schema 0 (not a Hopak coordinator database).
    #[error("backup database {path} has schema 0 and holds no coordinator tables")]
    EmptyBackupSchema {
        /// The backup file.
        path: PathBuf,
    },
    /// The backup database holds no mesh row.
    #[error("backup database {path} holds no mesh")]
    NoMeshInBackup {
        /// The backup file.
        path: PathBuf,
    },
    /// The backup's mesh id does not match the expected mesh id.
    #[error("backup {path} belongs to mesh {found}, expected {expected}")]
    MeshMismatch {
        /// The backup file.
        path: PathBuf,
        /// The mesh in the backup.
        found: MeshId,
        /// The expected mesh.
        expected: MeshId,
    },
    /// The backup's anchor does not match the expected authority key.
    #[error("backup {path} uses a different anchor than requested")]
    AnchorMismatch {
        /// The backup file.
        path: PathBuf,
    },
    /// The backup held roster rows, none of which verified against the anchor.
    #[error("backup {path} holds no verified roster ({rejected} rejected)")]
    NoVerifiedRoster {
        /// The backup file.
        path: PathBuf,
        /// How many roster rows failed verification.
        rejected: u64,
    },
    /// The target database path has no parent directory or names a directory.
    #[error("target database path {path} is not a file path")]
    InvalidTarget {
        /// The target path.
        path: PathBuf,
    },
    /// Reading or writing SQLite failed.
    #[error("database operation failed during restore")]
    Store(#[from] StoreError),
    /// Filesystem staging, permission setting, syncing, or atomic rename failed.
    #[error("{action} {path}")]
    Io {
        /// What filesystem operation failed.
        action: &'static str,
        /// The path involved.
        path: PathBuf,
        /// What the OS reported.
        #[source]
        source: io::Error,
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
    is_error::<Refusal>();
    is_error::<ListenerRefusal>();
    is_error::<ListenError>();
    is_error::<NotifyError>();
    is_error::<UsageError>();
    is_error::<BackupError>();
    is_error::<RestoreError>();
    is_error::<RunError>();
};
