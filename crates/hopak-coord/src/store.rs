//! The coordinator's store: SQLite in WAL mode, with every object verified before it is stored and again
//! when it is read back (DESIGN.md section 4.5).
//!
//! The store is blocking code. The daemon runs it on `spawn_blocking`, one request at a time, from the one
//! task that owns it ([`crate::StoreService`]).
//!
//! # What is stored, and what is believed
//!
//! The store holds the signed objects as they arrived: the envelope's fields in columns, the payload as
//! the bytes that were signed. It believes none of them because they are in the database. When it opens,
//! and whenever another writer changed the database, it rebuilds a [`TrustState`] from the anchor in the
//! `mesh` row by verifying every row again ([`TrustState::restore`]). A row that does not verify, such as a
//! spoke entry written into the database without an authority signature (M1 exit criterion 4), is left
//! out of the state, logged, counted and written to the `audit` table; it is never served.
//!
//! What arrives is judged by the same state: an object is applied to a copy of it, and only an object the
//! rules of `hopak-trust` take is written, in one `BEGIN IMMEDIATE` transaction with the copy's records and
//! statements. The copy replaces the state once the transaction has committed, so a failed write leaves
//! both as they were.
//!
//! # Compare-and-swap on the roster serial
//!
//! The coordinator takes a roster only above the serial it holds (DESIGN.md section 3.2). The `mesh` row
//! carries a generation that every write raises. A write takes SQLite's write lock first, then compares the
//! generation with the one its state was built at; if another writer moved it, the state is rebuilt from
//! the database before the roster is judged. So of two submissions of the same serial, from two
//! connections or two processes, exactly one is stored, and the other gets [`RosterVerdict::Conflict`] with
//! the roster that won.

mod enrol;
mod schema;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hopak_proto::{
    CrlNumber, MeshId, NodeId, RecordSeq, Roster, RosterHash, Serial, SigPublicKey, SignedKind, WallTime,
    wire,
};
use hopak_trust::{
    Anchor, Applied, Batch, BatchReport, CrlRejection, FreshnessRejection, RecordRejection, RosterRejection,
    RosterStep, Signed, TrustState, Verified, roster_hash,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

pub use enrol::{EnrolVerdict, HeldRedemption, REDEMPTION_HOLD, RecordFate, Settlement};
pub use schema::SCHEMA_VERSION;

pub(crate) use enrol::{Credentials, Listed, reverify as reverify_redemption};

use crate::error::{StoreError, chain};
use crate::sha256;

/// How long a connection waits for another connection's write lock before it reports the database as
/// busy.
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of rows retained in the `audit` table per mesh (ISSUES #28).
///
/// Each audit row may hold an encoded signed envelope up to 131,200 bytes. Retaining at most 1,000 rows per
/// mesh bounds worst-case audit storage to ~131 MiB even if a misbehaving local client repeatedly submits
/// refused objects, while preserving ample forensic history.
pub const MAX_AUDIT_ROWS: u64 = 1_000;

/// The `anchor_kind` of a coordinator started from an authority key.
const ANCHOR_AUTHORITY_KEY: i64 = 1;
/// The `anchor_kind` of a coordinator started from the roster of a join token.
const ANCHOR_PINNED_ROSTER: i64 = 2;

/// Where a signed object came from, for the log and the audit table.
///
/// The local sockets and the database are trusted writers: an object they send that the rules refuse is
/// audited with its envelope. A control stream is not: what it sends is logged and counted, and is not
/// audited, so that no member can fill the disk with audit rows (ISSUES #28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The admin socket, `/run/hopak-coord/admin.sock`.
    AdminSocket,
    /// The agent socket, `/run/hopak-coord/agent.sock`.
    AgentSocket,
    /// The TCP control stream of a member or of a newcomer (DESIGN.md section 4.2).
    ControlStream {
        /// The node it authenticated as: the member, or the invite.
        node: NodeId,
    },
    /// A row of the database, read back when the state was rebuilt.
    StoredRow,
}

impl Origin {
    /// The kind of origin, without the node of a control stream.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdminSocket => "admin socket",
            Self::AgentSocket => "agent socket",
            Self::ControlStream { .. } => "control stream",
            Self::StoredRow => "database row",
        }
    }

    /// Whether an object from here that the rules refuse is written to the audit table.
    const fn is_audited(self) -> bool {
        match self {
            Self::AdminSocket | Self::AgentSocket | Self::StoredRow => true,
            Self::ControlStream { .. } => false,
        }
    }
}

/// The name written to the log and the audit table: the kind, and the node of a control stream.
impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ControlStream { node } => write!(f, "control stream of node {node}"),
            Self::AdminSocket | Self::AgentSocket | Self::StoredRow => f.write_str(self.as_str()),
        }
    }
}

/// What became of a submitted roster.
#[derive(Debug)]
pub enum RosterVerdict {
    /// The roster is stored and is now the roster in force: the answer is `Ack`.
    Stored {
        /// Its serial.
        serial: Serial,
    },
    /// The store already held exactly this roster: the answer is `Ack` as well.
    Held {
        /// Its serial.
        serial: Serial,
    },
    /// The signature holds, but the roster is not above the serial in force: the compare-and-swap was
    /// lost. The answer is `Conflict` with the roster in force (DESIGN.md sections 3.2 and 13.3).
    Conflict {
        /// The roster in force, as it was stored.
        held: Box<wire::Signed>,
    },
    /// The roster was refused by the rules of `hopak-trust`. It was logged and counted, and audited unless
    /// it came over a control stream ([`Origin`]).
    Refused(RosterRejection),
}

/// What became of a published node record.
#[derive(Debug)]
pub enum RecordVerdict {
    /// The record is stored and in force: the answer is `Ack`.
    Stored {
        /// The node it is about.
        node: NodeId,
        /// Its sequence number.
        seq: RecordSeq,
    },
    /// The store already held exactly this record: the answer is `Ack` as well.
    Held {
        /// The node it is about.
        node: NodeId,
        /// Its sequence number.
        seq: RecordSeq,
    },
    /// The store already held exactly this record, out of force: kept as the floor of its node's sequence
    /// number and served to nobody (DESIGN.md section 3.2). The answer is a `Notice`, not an `Ack`.
    OutOfForce,
    /// The record was refused. It was logged and counted, and audited unless it came over a control stream.
    Refused(RecordRejection),
}

/// What became of a freshness statement.
#[derive(Debug)]
pub enum FreshnessVerdict {
    /// The statement is stored.
    Stored,
    /// The store already held this statement, or a newer one of the same witness.
    Held,
    /// The statement was refused. It was logged and counted, and audited unless it came over a control
    /// stream.
    Refused(FreshnessRejection),
}

/// What became of a submitted mesh CRL.
#[derive(Debug)]
pub enum CrlVerdict {
    /// The CRL is stored and is now active.
    Stored {
        /// Its monotonic sequence number.
        number: CrlNumber,
    },
    /// The store already held this exact CRL.
    Held {
        /// Its monotonic sequence number.
        number: CrlNumber,
    },
    /// The CRL was refused.
    Refused(CrlRejection),
}

/// How many objects the store has refused since it was opened, by kind. Rows refused when the state was
/// rebuilt are counted too.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rejected {
    /// Rosters.
    pub rosters: u64,
    /// Node records.
    pub records: u64,
    /// Freshness statements.
    pub freshness: u64,
    /// Redemptions, with the first records sent with them.
    pub enrolments: u64,
    /// Mesh CRLs.
    pub crls: u64,
}

/// The mesh the store serves, and the state verified from its rows.
#[derive(Debug, Clone)]
struct Mesh {
    state: TrustState,
    /// The `generation` of the `mesh` row the state was built at.
    generation: i64,
    /// The rosters taken, from the earliest that lists an open invite (DESIGN.md section 4.2).
    history: Vec<Listed>,
    /// The redemptions held, one per invite (DESIGN.md section 3.4).
    redemptions: BTreeMap<NodeId, HeldRedemption>,
    /// Whether redemptions read back are still to be settled against the state.
    unsettled: bool,
}

/// The coordinator's store. See the module documentation.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    path: PathBuf,
    mesh: Option<Mesh>,
    rejected: Rejected,
    /// Forged or unverified database rows discovered when rebuilding state from disk.
    forged_rows: u64,
    /// Raised whenever the state held in memory changes, so that the owner knows to publish it.
    revision: u64,
}

impl Store {
    /// Opens the database at `path`, creating it if need be, and brings it to [`SCHEMA_VERSION`].
    ///
    /// A database older than that is copied with `VACUUM INTO` first, to `<path>.schema<n>-<now>.bak`; a
    /// newer one is refused (DESIGN.md section 15.3). If the database holds a mesh, its state is rebuilt
    /// from the rows, and every row that does not verify is logged and audited.
    pub fn open(path: impl AsRef<Path>, now: WallTime) -> Result<Self, StoreError> {
        let path = path.as_ref().to_owned();
        let open_failed = |source| StoreError::Open {
            path: path.clone(),
            source,
        };
        let mut conn = Connection::open(&path).map_err(open_failed)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(open_failed)?;
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(open_failed)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::JournalMode { path, mode });
        }
        // An `Ack` promises that the object is on disk (DESIGN.md section 4.5), so every commit is synced.
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(open_failed)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(open_failed)?;
        if let Some(backup) = schema::migrate(&mut conn, &path, now)? {
            let backup = backup.display();
            tracing::info!(path = %path.display(), %backup, "database copied before migration");
        }
        let mut store = Self {
            conn,
            path,
            mesh: None,
            rejected: Rejected::default(),
            forged_rows: 0,
            revision: 0,
        };
        store.load(now)?;
        Ok(store)
    }

    /// Records the mesh this store serves and the anchor its first roster is judged by: what
    /// `hopak-coord init` does once, before the first roster is submitted.
    ///
    /// Giving the mesh and anchor the store already has changes nothing.
    pub fn init_mesh(&mut self, mesh: MeshId, anchor: Anchor, now: WallTime) -> Result<(), StoreError> {
        let Self { conn, path, .. } = self;
        let tx = begin(conn, path)?;
        if let Some(row) = mesh_row(&tx, path)? {
            if row.mesh == mesh && row.anchor == anchor {
                return Ok(());
            }
            return Err(StoreError::OtherMesh {
                path: path.clone(),
                found: row.mesh,
                wanted: mesh,
            });
        }
        let (kind, key, pin_serial, pin_hash) = match anchor {
            Anchor::AuthorityKey { key } => (ANCHOR_AUTHORITY_KEY, key, None, None),
            Anchor::PinnedRoster { signer, serial, hash } => (
                ANCHOR_PINNED_ROSTER,
                signer,
                Some(serial.get().to_be_bytes().to_vec()),
                Some(hash.as_bytes().to_vec()),
            ),
        };
        tx.execute(
            "INSERT INTO mesh (mesh_id, anchor_kind, anchor_key, pin_serial, pin_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                mesh.as_bytes(),
                kind,
                key.to_wire(),
                pin_serial,
                pin_hash,
                secs(now)
            ],
        )
        .map_err(|source| write_failed(path, source))?;
        tx.commit().map_err(|source| write_failed(path, source))?;
        self.load(now)
    }

    /// The path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The mesh the store serves, once `init_mesh` has run.
    pub fn mesh_id(&self) -> Option<MeshId> {
        self.mesh.as_ref().map(|mesh| mesh.state.mesh_id())
    }

    /// The verified state: what is served. `None` before `init_mesh`.
    pub fn state(&self) -> Option<&TrustState> {
        self.mesh.as_ref().map(|mesh| &mesh.state)
    }

    /// How many objects were refused since the store was opened.
    pub fn rejected(&self) -> Rejected {
        self.rejected
    }

    /// How many forged or unverified rows were discovered in the database during state rebuilds since the
    /// store was opened.
    pub fn forged_rows(&self) -> u64 {
        self.forged_rows
    }

    /// Runs `VACUUM INTO` to write an atomic, consistent, mode `0600` backup of this database at `output`
    /// (DESIGN.md sections 4.5 and 15.2).
    pub fn backup(
        &self,
        output: impl AsRef<Path>,
    ) -> Result<crate::backup::BackupReport, crate::BackupError> {
        crate::backup::vacuum_into(&self.conn, &self.path, output.as_ref())
    }

    /// The redemption held for this invite, verified: one per invite, until a roster confirms it or it is
    /// dropped (DESIGN.md section 3.4).
    pub fn redemption(&self, node: NodeId) -> Option<&HeldRedemption> {
        self.mesh.as_ref()?.redemptions.get(&node)
    }

    /// Every redemption held, in the order of the invites' node ids.
    pub fn redemptions(&self) -> impl Iterator<Item = &HeldRedemption> {
        self.mesh.iter().flat_map(|mesh| mesh.redemptions.values())
    }

    /// The rosters an enrolment stream may be sent, in the order they were taken.
    pub(crate) fn history(&self) -> &[Listed] {
        self.mesh
            .as_ref()
            .map(|mesh| mesh.history.as_slice())
            .unwrap_or(&[])
    }

    /// Whether [`Self::sweep`] has work at `now`: a redemption read back and not yet settled, one whose
    /// 24 hours are over, or a confirmed one whose first record waits and a record that changed since.
    pub fn sweep_due(&self, now: WallTime) -> bool {
        self.mesh.as_ref().is_some_and(|mesh| {
            mesh.unsettled || enrol::next_drop(&mesh.redemptions).is_some_and(|at| at <= now)
        })
    }

    /// When the next held redemption is dropped unless a roster confirms it first.
    pub fn next_drop(&self) -> Option<WallTime> {
        self.mesh
            .as_ref()
            .and_then(|mesh| enrol::next_drop(&mesh.redemptions))
    }

    /// A number that changes whenever the state changes. The owner publishes a new snapshot then.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Judges a roster that arrived from `origin` and stores it if the coordinator takes it.
    ///
    /// The coordinator takes a roster only above the serial in force: a roster with that serial or a lower
    /// one whose signature holds loses the compare-and-swap ([`RosterVerdict::Conflict`]), even one that a
    /// node would take as a rival of higher rank (DESIGN.md section 3.2). Errors are failures of the
    /// database; a refused roster is a verdict.
    pub fn submit_roster(
        &mut self,
        signed: wire::Signed,
        origin: Origin,
        now: WallTime,
    ) -> Result<RosterVerdict, StoreError> {
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let current = current(&tx, path, mesh, rejected, forged_rows, revision, now)?;
        let envelope = signed.clone();
        let offered = match Signed::<Roster>::from_wire(signed) {
            Ok(offered) => offered,
            Err(source) => {
                let rejection = RosterRejection::NotVerified { source };
                refuse(&tx, path, current, origin, &envelope, &rejection, now)?;
                finish(tx, path)?;
                rejected.rosters = rejected.rosters.saturating_add(1);
                return Ok(RosterVerdict::Refused(rejection));
            }
        };
        let mut next = current.state.clone();
        let verdict = match next.apply_roster(offered) {
            Ok(Applied::Changed(change)) => match change.step {
                RosterStep::First | RosterStep::Successor { .. } => {
                    let applied = next
                        .rosters_since(change.serial)
                        .find(|roster| roster_hash(roster.object()) == change.hash);
                    let Some(applied) = applied else {
                        // The state always holds the roster it just applied; if it ever did not, storing
                        // nothing and reporting the loss is the safe side.
                        let verdict = conflict(current);
                        finish(tx, path)?;
                        return Ok(verdict);
                    };
                    insert_roster(&tx, path, current, applied, now)?;
                    let listed = Listed::of(applied.object(), applied.to_wire());
                    // The roster may decide a redemption: settled in this transaction, so that a crash
                    // cannot leave a confirmed one whose record was never stored (DESIGN.md section 3.4).
                    let mut redemptions = current.redemptions.clone();
                    let settled = enrol::settle(&mut next, &mut redemptions, now);
                    let mesh_id = next.mesh_id();
                    enrol::write_settled(&tx, path, mesh_id, &current.redemptions, &settled, now)?;
                    let mut history = current.history.clone();
                    history.push(listed);
                    enrol::trim(&mut history, &next, now);
                    commit_state(tx, path, current, next, now)?;
                    current.redemptions = redemptions;
                    current.history = history;
                    *revision = revision.wrapping_add(1);
                    tracing::info!(%origin, serial = %change.serial, hash = %change.hash, "roster stored");
                    return Ok(RosterVerdict::Stored {
                        serial: change.serial,
                    });
                }
                RosterStep::Outranked { .. } | RosterStep::Contested { .. } => conflict(current),
            },
            Ok(Applied::Unchanged) => {
                let held = current
                    .state
                    .rosters_since(Serial::from(0))
                    .find(|roster| roster.object().payload() == envelope.payload.as_slice());
                match held {
                    Some(roster) => RosterVerdict::Held {
                        serial: roster.object().serial(),
                    },
                    None => conflict(current),
                }
            }
            Err(
                RosterRejection::Rollback { .. }
                | RosterRejection::Outranked { .. }
                | RosterRejection::TooManyRivals { .. },
            ) => conflict(current),
            Err(
                rejection @ (RosterRejection::NotVerified { .. }
                | RosterRejection::UpgradeRequired { .. }
                | RosterRejection::UnknownSigner { .. }
                | RosterRejection::NotPinned { .. }
                | RosterRejection::SerialJump { .. }
                | RosterRejection::NotAnAuthority { .. }
                | RosterRejection::AuthorityChange { .. }),
            ) => {
                refuse(&tx, path, current, origin, &envelope, &rejection, now)?;
                rejected.rosters = rejected.rosters.saturating_add(1);
                RosterVerdict::Refused(rejection)
            }
        };
        if let RosterVerdict::Conflict { .. } = verdict {
            tracing::info!(%origin, held = ?current.state.serial(), "roster lost the compare-and-swap");
        }
        finish(tx, path)?;
        Ok(verdict)
    }

    /// Judges a node record that arrived from `origin` and stores it if the rules take it.
    pub fn publish_record(
        &mut self,
        signed: wire::Signed,
        origin: Origin,
        now: WallTime,
    ) -> Result<RecordVerdict, StoreError> {
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let current = current(&tx, path, mesh, rejected, forged_rows, revision, now)?;
        let envelope = signed.clone();
        let outcome = Signed::from_wire(signed)
            .map_err(|source| RecordRejection::NotVerified { source })
            .and_then(|offered| {
                let mut next = current.state.clone();
                next.apply_record(offered).map(|applied| (applied, next))
            });
        match outcome {
            Ok((Applied::Changed(change), next)) => {
                commit_state(tx, path, current, next, now)?;
                // The record may free a key that the first record of a confirmed redemption claims: the
                // owner's next sweep tries it again (DESIGN.md section 3.4).
                if current.redemptions.values().any(HeldRedemption::is_confirmed) {
                    current.unsettled = true;
                }
                *revision = revision.wrapping_add(1);
                tracing::info!(%origin, node = %change.node, seq = %change.seq, "node record stored");
                Ok(RecordVerdict::Stored {
                    node: change.node,
                    seq: change.seq,
                })
            }
            Ok((Applied::Unchanged, _)) => {
                let held = current
                    .state
                    .records()
                    .find(|record| record.object().payload() == envelope.payload.as_slice())
                    .map(|record| (record.object().node_id(), record.object().seq()));
                finish(tx, path)?;
                Ok(match held {
                    Some((node, seq)) => RecordVerdict::Held { node, seq },
                    None => RecordVerdict::OutOfForce,
                })
            }
            Err(rejection) => {
                refuse(&tx, path, current, origin, &envelope, &rejection, now)?;
                finish(tx, path)?;
                rejected.records = rejected.records.saturating_add(1);
                Ok(RecordVerdict::Refused(rejection))
            }
        }
    }

    /// Judges a freshness statement that arrived from `origin` and stores it if the rules take it.
    pub fn publish_freshness(
        &mut self,
        signed: wire::Signed,
        origin: Origin,
        now: WallTime,
    ) -> Result<FreshnessVerdict, StoreError> {
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let current = current(&tx, path, mesh, rejected, forged_rows, revision, now)?;
        let envelope = signed.clone();
        let outcome = Signed::from_wire(signed)
            .map_err(|source| FreshnessRejection::NotVerified { source })
            .and_then(|offered| {
                let mut next = current.state.clone();
                next.apply_freshness(offered).map(|applied| (applied, next))
            });
        match outcome {
            Ok((Applied::Changed(change), next)) => {
                commit_state(tx, path, current, next, now)?;
                *revision = revision.wrapping_add(1);
                let (witness, time) = (change.witness, change.time);
                tracing::info!(%origin, %witness, %time, "freshness statement stored");
                Ok(FreshnessVerdict::Stored)
            }
            Ok((Applied::Unchanged, _)) => {
                finish(tx, path)?;
                Ok(FreshnessVerdict::Held)
            }
            Err(rejection) => {
                refuse(&tx, path, current, origin, &envelope, &rejection, now)?;
                finish(tx, path)?;
                rejected.freshness = rejected.freshness.saturating_add(1);
                Ok(FreshnessVerdict::Refused(rejection))
            }
        }
    }

    /// Judges an authority-signed mesh CRL and stores it if its sequence number is higher than the one held
    /// (DESIGN.md section 3.6).
    pub fn submit_crl(
        &mut self,
        signed: wire::Signed,
        origin: Origin,
        now: WallTime,
    ) -> Result<CrlVerdict, StoreError> {
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let current = current(&tx, path, mesh, rejected, forged_rows, revision, now)?;
        let envelope = signed.clone();
        let outcome = Signed::from_wire(signed)
            .map_err(|source| CrlRejection::NotVerified { source })
            .and_then(|offered| {
                let mut next = current.state.clone();
                next.apply_crl(offered).map(|applied| (applied, next))
            });
        match outcome {
            Ok((Applied::Changed(change), next)) => {
                commit_state(tx, path, current, next, now)?;
                *revision = revision.wrapping_add(1);
                tracing::info!(
                    %origin,
                    crl_number = %change.number,
                    entries = change.entries,
                    "mesh CRL stored"
                );
                Ok(CrlVerdict::Stored {
                    number: change.number,
                })
            }
            Ok((Applied::Unchanged, _)) => {
                let number = current.state.crl_number().unwrap_or(CrlNumber::from(0));
                finish(tx, path)?;
                Ok(CrlVerdict::Held { number })
            }
            Err(rejection) => {
                refuse(&tx, path, current, origin, &envelope, &rejection, now)?;
                finish(tx, path)?;
                rejected.crls = rejected.crls.saturating_add(1);
                Ok(CrlVerdict::Refused(rejection))
            }
        }
    }

    /// Judges the `Enrol` of a session that authenticated as invite `invite`, at `now`, and stores its
    /// redemption if it is the first valid one of that invite (DESIGN.md sections 3.4 and 4.2).
    ///
    /// The judgement runs inside the write transaction, so that of two newcomers with one token exactly one
    /// is kept, also across processes. A refusal is counted and logged at DEBUG; it writes no audit row,
    /// because an enrolment stream comes from a holder of a token and not from a trusted writer (ISSUES
    /// #28). The control session logs the first refusal of a stream at WARN.
    pub fn enrol(
        &mut self,
        invite: NodeId,
        redemption: wire::Signed,
        record: wire::Signed,
        now: WallTime,
    ) -> Result<EnrolVerdict, StoreError> {
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let current = current(&tx, path, mesh, rejected, forged_rows, revision, now)?;
        let verdict = match enrol::judge(
            &current.state,
            &current.redemptions,
            invite,
            redemption,
            record,
            now,
        ) {
            enrol::Judged::New(held) => {
                let mesh_id = current.state.mesh_id();
                let origin = Origin::ControlStream { node: invite }.to_string();
                enrol::insert(&tx, path, mesh_id, &held, &origin, now)?;
                let generation = raise_generation(&tx, path, current)?;
                tx.commit().map_err(|source| write_failed(path, source))?;
                current.generation = generation;
                current.redemptions.insert(invite, *held);
                *revision = revision.wrapping_add(1);
                tracing::info!(node = %invite, "redemption stored; it waits for the owner's confirmation");
                return Ok(EnrolVerdict::Stored { node: invite });
            }
            enrol::Judged::Verdict(verdict) => verdict,
        };
        finish(tx, path)?;
        match &verdict {
            EnrolVerdict::Refused(rejection) => {
                rejected.enrolments = rejected.enrolments.saturating_add(1);
                tracing::debug!(node = %invite, error = %chain(rejection), "redemption refused");
            }
            EnrolVerdict::Taken { node } => {
                tracing::debug!(%node, "redemption refused: the invite is redeemed with another key");
            }
            EnrolVerdict::OtherInvite { invite, named } => {
                rejected.enrolments = rejected.enrolments.saturating_add(1);
                tracing::debug!(%invite, %named, "redemption refused: it names another invite");
            }
            EnrolVerdict::Stored { .. } | EnrolVerdict::Held { .. } => {}
        }
        Ok(verdict)
    }

    /// Settles the redemptions that the roster in force or the clock decides at `now`: a confirmed one's
    /// record is stored by the record rules and the redemption removed, unless the rules refuse the record
    /// and the node holds none, and a void one and one unconfirmed after [`REDEMPTION_HOLD`] are removed
    /// (DESIGN.md section 3.4). Returns what was settled.
    ///
    /// The store settles in the transaction of every roster it stores; this is for the clock, for
    /// redemptions read back from the database, and for confirmed ones whose record waits once a record
    /// changed.
    pub fn sweep(&mut self, now: WallTime) -> Result<Vec<Settlement>, StoreError> {
        if self.mesh.is_none() {
            return Ok(Vec::new());
        }
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let current = current(&tx, path, mesh, rejected, forged_rows, revision, now)?;
        enrol::trim(&mut current.history, &current.state, now);
        let mut next = current.state.clone();
        let mut redemptions = current.redemptions.clone();
        let settled = enrol::settle(&mut next, &mut redemptions, now);
        if settled.is_empty() {
            finish(tx, path)?;
            // Nothing to write: a mark the settlement changed lives in memory alone.
            current.redemptions = redemptions;
            current.unsettled = false;
            return Ok(settled);
        }
        let mesh_id = next.mesh_id();
        enrol::write_settled(&tx, path, mesh_id, &current.redemptions, &settled, now)?;
        commit_state(tx, path, current, next, now)?;
        current.redemptions = redemptions;
        current.unsettled = false;
        *revision = revision.wrapping_add(1);
        Ok(settled)
    }

    /// Loads the mesh, if the database holds one, and rebuilds its state from the rows.
    fn load(&mut self, now: WallTime) -> Result<(), StoreError> {
        let Self {
            conn,
            path,
            mesh,
            rejected,
            forged_rows,
            revision,
        } = self;
        let tx = begin(conn, path)?;
        let Some(row) = mesh_row(&tx, path)? else {
            return Ok(());
        };
        *mesh = Some(rebuild(&tx, path, &row, rejected, forged_rows, now)?);
        *revision = revision.wrapping_add(1);
        tx.commit().map_err(|source| write_failed(path, source))
    }
}

/// Starts a write transaction: SQLite's write lock is taken at once, so nothing changes under the caller.
fn begin<'c>(conn: &'c mut Connection, path: &Path) -> Result<Transaction<'c>, StoreError> {
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|source| write_failed(path, source))
}

/// Commits a transaction that wrote nothing but audit rows, or nothing at all: what a rebuild inside it
/// audited is kept.
fn finish(tx: Transaction<'_>, path: &Path) -> Result<(), StoreError> {
    tx.commit().map_err(|source| write_failed(path, source))
}

/// Raises the generation of the `mesh` row inside the caller's transaction, so that another writer rebuilds
/// before it writes, and returns the new one. The caller commits, then records it in `current`.
fn raise_generation(tx: &Transaction<'_>, path: &Path, current: &Mesh) -> Result<i64, StoreError> {
    let generation = current.generation.wrapping_add(1);
    let swapped = tx
        .execute(
            "UPDATE mesh SET generation = ?1 WHERE mesh_id = ?2 AND generation = ?3",
            params![generation, current.state.mesh_id().as_bytes(), current.generation],
        )
        .map_err(|source| write_failed(path, source))?;
    if swapped != 1 {
        // The write lock was held since `begin`, so the generation cannot have moved; if it did, the
        // transaction is rolled back when it is dropped.
        return Err(write_failed(path, rusqlite::Error::StatementChangedRows(swapped)));
    }
    Ok(generation)
}

/// The state as the database holds it now, inside the caller's write transaction: the state in memory if
/// no other writer moved the generation, else one rebuilt from the rows. A mesh created by `init` while the
/// daemon runs is found here too.
fn current<'m>(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: &'m mut Option<Mesh>,
    rejected: &mut Rejected,
    forged_rows: &mut u64,
    revision: &mut u64,
    now: WallTime,
) -> Result<&'m mut Mesh, StoreError> {
    let Some(row) = mesh_row(tx, path)? else {
        return Err(StoreError::NoMesh {
            path: path.to_owned(),
        });
    };
    let stale = mesh
        .as_ref()
        .is_none_or(|held| held.generation != row.generation || held.state.mesh_id() != row.mesh);
    if stale {
        let generation = row.generation;
        tracing::info!(path = %path.display(), generation, "state rebuilt from the database");
        *mesh = Some(rebuild(tx, path, &row, rejected, forged_rows, now)?);
        *revision = revision.wrapping_add(1);
    }
    mesh.as_mut().ok_or_else(|| StoreError::NoMesh {
        path: path.to_owned(),
    })
}

/// What the `mesh` row says.
#[derive(Debug)]
pub(crate) struct MeshRow {
    pub(crate) mesh: MeshId,
    pub(crate) anchor: Anchor,
    pub(crate) generation: i64,
}

/// The columns of the `mesh` row as SQLite returns them: the mesh id, the anchor's kind, key, pinned serial
/// and pinned hash, and the generation.
type RawMeshRow = (Vec<u8>, i64, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, i64);

/// Reads the `mesh` row from a connection or transaction, if there is one, and fails if there are several.
pub(crate) fn mesh_row(conn: &Connection, path: &Path) -> Result<Option<MeshRow>, StoreError> {
    let read_failed = |source| StoreError::Read {
        path: path.to_owned(),
        source,
    };
    let count: i64 = conn
        .query_row("SELECT count(*) FROM mesh", [], |row| row.get(0))
        .map_err(read_failed)?;
    if count > 1 {
        return Err(StoreError::ManyMeshes {
            path: path.to_owned(),
            count: u64::try_from(count).unwrap_or(u64::MAX),
        });
    }
    let raw: Option<RawMeshRow> = conn
        .query_row(
            "SELECT mesh_id, anchor_kind, anchor_key, pin_serial, pin_hash, generation FROM mesh",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(read_failed)?;
    let Some((mesh, kind, key, pin_serial, pin_hash, generation)) = raw else {
        return Ok(None);
    };
    let bad = |column: &'static str, source| StoreError::BadMeshRow {
        path: path.to_owned(),
        column,
        source,
    };
    let mesh = MeshId::try_from(mesh.as_slice()).map_err(|source| bad("mesh_id", Some(source)))?;
    let key = SigPublicKey::try_from(key.as_slice()).map_err(|source| bad("anchor_key", Some(source)))?;
    let anchor = match kind {
        ANCHOR_AUTHORITY_KEY => Anchor::AuthorityKey { key },
        ANCHOR_PINNED_ROSTER => {
            let serial = pin_serial
                .as_deref()
                .and_then(be_u64)
                .ok_or_else(|| bad("pin_serial", None))?;
            let hash = pin_hash.as_deref().ok_or_else(|| bad("pin_hash", None))?;
            let hash = RosterHash::try_from(hash).map_err(|source| bad("pin_hash", Some(source)))?;
            Anchor::PinnedRoster {
                signer: key,
                serial: Serial::from(serial),
                hash,
            }
        }
        _ => return Err(bad("anchor_kind", None)),
    };
    Ok(Some(MeshRow {
        mesh,
        anchor,
        generation,
    }))
}

/// Which row a stored object came from, so that a refusal can name it and deduplicate audit entries.
#[derive(Debug)]
struct RowRef {
    table: &'static str,
    rowid: i64,
    audited_hash: Option<Vec<u8>>,
}

/// Rebuilds the state of the mesh from the rows, verifying every one, and audits each row it refuses.
fn rebuild(
    tx: &Transaction<'_>,
    path: &Path,
    row: &MeshRow,
    rejected: &mut Rejected,
    forged_rows: &mut u64,
    now: WallTime,
) -> Result<Mesh, StoreError> {
    let mesh = row.mesh.as_bytes().as_slice();
    let (rosters, roster_rows) = read_objects(
        tx,
        path,
        "SELECT rowid, key_id, alg, sig, payload, audited_hash FROM roster WHERE mesh_id = ?1 \
         ORDER BY serial, rowid",
        mesh,
        SignedKind::Roster,
        "roster",
    )?;
    let (records, record_rows) = read_objects(
        tx,
        path,
        "SELECT rowid, key_id, alg, sig, payload, audited_hash FROM record WHERE mesh_id = ?1 \
         ORDER BY node_id",
        mesh,
        SignedKind::NodeRecord,
        "record",
    )?;
    let (freshness, freshness_rows) = read_objects(
        tx,
        path,
        "SELECT rowid, key_id, alg, sig, payload, audited_hash FROM freshness WHERE mesh_id = ?1 \
         ORDER BY key_id",
        mesh,
        SignedKind::Freshness,
        "freshness",
    )?;
    let (crls, crl_rows) = read_objects(
        tx,
        path,
        "SELECT rowid, key_id, alg, sig, payload, audited_hash FROM crl WHERE mesh_id = ?1 \
         ORDER BY crl_number",
        mesh,
        SignedKind::Crl,
        "crl",
    )?;
    let batch = Batch {
        rosters,
        records,
        freshness,
        crls,
    };
    let objects = batch.clone();
    let (state, report) = TrustState::restore(row.mesh, row.anchor, batch);
    audit_rebuild(
        tx,
        path,
        row.mesh,
        &report,
        &objects,
        [&roster_rows, &record_rows, &freshness_rows, &crl_rows],
        rejected,
        forged_rows,
        now,
    )?;
    let (mut history, credentials) = history_of(&report, &objects.rosters);
    enrol::trim(&mut history, &state, now);
    let (redemptions, forged_redemptions) = enrol::load(tx, path, &state, &credentials, now)?;
    if forged_redemptions > 0 {
        rejected.enrolments = rejected.enrolments.saturating_add(forged_redemptions);
        *forged_rows = forged_rows.saturating_add(forged_redemptions);
    }
    Ok(Mesh {
        state,
        generation: row.generation,
        history,
        redemptions,
        unsettled: true,
    })
}

/// The rosters that the rebuild took, in the order it took them, as entries of the history, and the
/// credential keys of every invite they list, which the redemptions read back are verified under.
///
/// Only a row that [`TrustState::restore`] took is read, and its signature was checked when it was taken,
/// so this reads the payload of a verified roster back; nothing is re-encoded, and the entry keeps the
/// envelope as it was stored.
pub(crate) fn history_of(
    report: &BatchReport,
    rosters: &[wire::Signed],
) -> (Vec<Listed>, enrol::Credentials) {
    let mut credentials = enrol::Credentials::new();
    let history = report
        .rosters
        .iter()
        .zip(rosters)
        .filter(|(outcome, _)| matches!(outcome, Ok(Applied::Changed(_))))
        .filter_map(|(_, signed)| {
            let roster = Roster::from_payload(signed.payload.clone()).ok()?;
            for invite in roster.invites() {
                let key = invite.cred_key();
                credentials.insert((invite.node_id(), key.key_id()), key);
            }
            Some(Listed::of(&roster, signed.clone()))
        })
        .collect();
    (history, credentials)
}

/// Reads one table of signed objects as envelopes of `kind`, with the row each came from.
fn read_objects(
    tx: &Transaction<'_>,
    path: &Path,
    sql: &str,
    mesh: &[u8],
    kind: SignedKind,
    table: &'static str,
) -> Result<(Vec<wire::Signed>, Vec<RowRef>), StoreError> {
    let read_failed = |source| StoreError::Read {
        path: path.to_owned(),
        source,
    };
    let mut statement = tx.prepare(sql).map_err(read_failed)?;
    let rows = statement
        .query_map([mesh], |row| {
            let rowid: i64 = row.get(0)?;
            let signed = wire::Signed {
                kind: u32::from(kind),
                key_id: row.get(1)?,
                alg: u32::try_from(row.get::<_, i64>(2)?).unwrap_or(u32::MAX),
                sig: row.get(3)?,
                payload: row.get(4)?,
            };
            let audited_hash: Option<Vec<u8>> = row.get(5)?;
            Ok((
                signed,
                RowRef {
                    table,
                    rowid,
                    audited_hash,
                },
            ))
        })
        .map_err(read_failed)?;
    let mut objects = Vec::new();
    let mut refs = Vec::new();
    for row in rows {
        let (signed, row_ref) = row.map_err(read_failed)?;
        objects.push(signed);
        refs.push(row_ref);
    }
    Ok((objects, refs))
}

/// Logs, counts and audits every row the rebuild refused (M1 exit criterion 4).
///
/// A forged row that was already audited with the exact same envelope digest is still logged and counted,
/// but no duplicate audit row is inserted (ISSUES #28).
#[expect(
    clippy::too_many_arguments,
    reason = "one call site, which hands over what the rebuild read"
)]
fn audit_rebuild(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: MeshId,
    report: &BatchReport,
    objects: &Batch,
    rows: [&[RowRef]; 4],
    rejected: &mut Rejected,
    forged_rows: &mut u64,
    now: WallTime,
) -> Result<(), StoreError> {
    let [roster_rows, record_rows, freshness_rows, crl_rows] = rows;
    let refusals = report
        .rosters
        .iter()
        .zip(&objects.rosters)
        .zip(roster_rows)
        .filter_map(|((outcome, object), row)| {
            let error = outcome.as_ref().err()?;
            rejected.rosters = rejected.rosters.saturating_add(1);
            *forged_rows = forged_rows.saturating_add(1);
            Some((object, row, chain(error).to_string()))
        })
        .collect::<Vec<_>>();
    let records = report
        .records
        .iter()
        .zip(&objects.records)
        .zip(record_rows)
        .filter_map(|((outcome, object), row)| {
            let error = outcome.as_ref().err()?;
            rejected.records = rejected.records.saturating_add(1);
            *forged_rows = forged_rows.saturating_add(1);
            Some((object, row, chain(error).to_string()))
        })
        .collect::<Vec<_>>();
    let freshness = report
        .freshness
        .iter()
        .zip(&objects.freshness)
        .zip(freshness_rows)
        .filter_map(|((outcome, object), row)| {
            let error = outcome.as_ref().err()?;
            rejected.freshness = rejected.freshness.saturating_add(1);
            *forged_rows = forged_rows.saturating_add(1);
            Some((object, row, chain(error).to_string()))
        })
        .collect::<Vec<_>>();
    let crls = report
        .crls
        .iter()
        .zip(&objects.crls)
        .zip(crl_rows)
        .filter_map(|((outcome, object), row)| {
            let error = outcome.as_ref().err()?;
            rejected.crls = rejected.crls.saturating_add(1);
            *forged_rows = forged_rows.saturating_add(1);
            Some((object, row, chain(error).to_string()))
        })
        .collect::<Vec<_>>();
    for (object, row, reason) in refusals.into_iter().chain(records).chain(freshness).chain(crls) {
        let digest = envelope_digest(object);
        let already_audited = row.audited_hash.as_deref() == Some(digest.as_slice());
        tracing::warn!(
            origin = %Origin::StoredRow,
            table = row.table,
            rowid = row.rowid,
            key_id = %hex_text(&object.key_id),
            already_audited,
            error = %reason,
            "stored object rejected"
        );
        if !already_audited {
            let origin = format!("{} {}/{}", Origin::StoredRow, row.table, row.rowid);
            insert_audit(tx, path, mesh, &origin, object, &reason, now)?;
            mark_audited(tx, path, row, &digest)?;
        }
    }
    Ok(())
}

/// Computes a deterministic SHA-256 fingerprint of a stored signed envelope so an already-audited forged
/// row is not inserted into `audit` again on subsequent restarts (ISSUES #28).
fn envelope_digest(envelope: &wire::Signed) -> [u8; 32] {
    let kind = envelope.kind.to_be_bytes();
    let alg = envelope.alg.to_be_bytes();
    let key_len = u64::try_from(envelope.key_id.len())
        .unwrap_or(u64::MAX)
        .to_be_bytes();
    let sig_len = u64::try_from(envelope.sig.len())
        .unwrap_or(u64::MAX)
        .to_be_bytes();
    let payload_len = u64::try_from(envelope.payload.len())
        .unwrap_or(u64::MAX)
        .to_be_bytes();
    sha256::digest(&[
        &kind,
        &alg,
        &key_len,
        &envelope.key_id,
        &sig_len,
        &envelope.sig,
        &payload_len,
        &envelope.payload,
    ])
}

/// Records `digest` on the rejected stored row so future rebuilds recognize it as already audited.
fn mark_audited(
    tx: &Transaction<'_>,
    path: &Path,
    row: &RowRef,
    digest: &[u8; 32],
) -> Result<(), StoreError> {
    let sql = match row.table {
        "roster" => "UPDATE roster SET audited_hash = ?1 WHERE rowid = ?2",
        "record" => "UPDATE record SET audited_hash = ?1 WHERE rowid = ?2",
        "freshness" => "UPDATE freshness SET audited_hash = ?1 WHERE rowid = ?2",
        "crl" => "UPDATE crl SET audited_hash = ?1 WHERE rowid = ?2",
        _ => return Ok(()),
    };
    tx.execute(sql, params![digest.as_slice(), row.rowid])
        .map(drop)
        .map_err(|source| write_failed(path, source))
}

/// Logs a refused object, and audits it inside the caller's transaction, which the caller commits, if it
/// came from a trusted writer ([`Origin`]).
///
/// What a control stream sends is logged at DEBUG and not audited: the session logs the first refusal of a
/// stream at WARN with the node, and closes a stream that sends too many (DESIGN.md section 4.2).
fn refuse(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: &Mesh,
    origin: Origin,
    envelope: &wire::Signed,
    rejection: &(dyn std::error::Error + 'static),
    now: WallTime,
) -> Result<(), StoreError> {
    let reason = chain(rejection).to_string();
    // The fields are rendered only at a level that is logged.
    if !origin.is_audited() {
        tracing::debug!(
            %origin,
            kind = envelope.kind,
            key_id = %hex_text(&envelope.key_id),
            error = %reason,
            "signed object rejected"
        );
        return Ok(());
    }
    tracing::warn!(
        %origin,
        kind = envelope.kind,
        key_id = %hex_text(&envelope.key_id),
        error = %reason,
        "signed object rejected"
    );
    insert_audit(
        tx,
        path,
        mesh.state.mesh_id(),
        origin.as_str(),
        envelope,
        &reason,
        now,
    )
}

/// Appends one row to the audit table: a rejected object, with the envelope as it arrived, and trims the
/// table to [`MAX_AUDIT_ROWS`] for this mesh (ISSUES #28).
fn insert_audit(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: MeshId,
    origin: &str,
    envelope: &wire::Signed,
    reason: &str,
    now: WallTime,
) -> Result<(), StoreError> {
    let object = hopak_proto::signed::encode(envelope).ok();
    tx.execute(
        "INSERT INTO audit (mesh_id, at, event, origin, kind, key_id, reason, object)
         VALUES (?1, ?2, 'rejected', ?3, ?4, ?5, ?6, ?7)",
        params![
            mesh.as_bytes(),
            secs(now),
            origin,
            i64::from(envelope.kind),
            envelope.key_id,
            reason,
            object
        ],
    )
    .map_err(|source| write_failed(path, source))?;
    trim_audit(tx, path, mesh)
}

/// Drops the oldest audit rows of `mesh` past [`MAX_AUDIT_ROWS`], keeping the newest entries (ISSUES #28).
pub(crate) fn trim_audit(tx: &Transaction<'_>, path: &Path, mesh: MeshId) -> Result<(), StoreError> {
    let limit = i64::try_from(MAX_AUDIT_ROWS).unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM audit
         WHERE mesh_id = ?1
           AND id NOT IN (
               SELECT id FROM audit WHERE mesh_id = ?1 ORDER BY id DESC LIMIT ?2
           )",
        params![mesh.as_bytes(), limit],
    )
    .map(drop)
    .map_err(|source| write_failed(path, source))
}

/// The answer for a roster that lost the compare-and-swap: the roster in force.
fn conflict(current: &Mesh) -> RosterVerdict {
    let held = current.state.roster().map(Verified::to_wire).unwrap_or_default();
    RosterVerdict::Conflict { held: Box::new(held) }
}

/// Inserts the row of a roster the state has just taken.
fn insert_roster(
    tx: &Transaction<'_>,
    path: &Path,
    current: &Mesh,
    roster: &Verified<Roster>,
    now: WallTime,
) -> Result<(), StoreError> {
    let signed = roster.to_wire();
    tx.execute(
        "INSERT OR IGNORE INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            current.state.mesh_id().as_bytes(),
            roster.object().serial().get().to_be_bytes(),
            roster_hash(roster.object()).as_bytes(),
            signed.key_id,
            i64::from(signed.alg),
            signed.sig,
            signed.payload,
            secs(now)
        ],
    )
    .map(drop)
    .map_err(|source| write_failed(path, source))
}

/// Writes the records and statements of `next`, raises the generation, commits, and makes `next` the
/// state in memory.
///
/// The record and freshness tables mirror the state: what it holds is written, what it no longer holds is
/// deleted. The roster table is the history and only grows.
fn commit_state(
    tx: Transaction<'_>,
    path: &Path,
    current: &mut Mesh,
    next: TrustState,
    now: WallTime,
) -> Result<(), StoreError> {
    let write = |source| write_failed(path, source);
    let mesh = next.mesh_id();
    let mesh = mesh.as_bytes();
    tx.execute("DELETE FROM record WHERE mesh_id = ?1", [mesh.as_slice()])
        .map_err(write)?;
    tx.execute("DELETE FROM freshness WHERE mesh_id = ?1", [mesh.as_slice()])
        .map_err(write)?;
    tx.execute("DELETE FROM crl WHERE mesh_id = ?1", [mesh.as_slice()])
        .map_err(write)?;
    let saved = next.save();
    for signed in &saved.records {
        let Some((node, seq)) = record_head(signed) else {
            continue;
        };
        tx.execute(
            "INSERT INTO record (mesh_id, node_id, seq, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                mesh.as_slice(),
                u32::from(node),
                seq.get().to_be_bytes(),
                signed.key_id,
                i64::from(signed.alg),
                signed.sig,
                signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    for signed in &saved.freshness {
        tx.execute(
            "INSERT OR REPLACE INTO freshness (mesh_id, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                mesh.as_slice(),
                signed.key_id,
                i64::from(signed.alg),
                signed.sig,
                signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    if let Some(crl) = next.crl() {
        let signed = crl.to_wire();
        tx.execute(
            "INSERT OR REPLACE INTO crl (mesh_id, crl_number, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                mesh.as_slice(),
                crl.object().crl_number().get().to_be_bytes(),
                signed.key_id,
                i64::from(signed.alg),
                signed.sig,
                signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    let generation = current.generation.wrapping_add(1);
    let head_serial = next.serial().map(|serial| serial.get().to_be_bytes());
    let head_hash = next.hash().map(|hash| hash.as_bytes().to_vec());
    let swapped = tx
        .execute(
            "UPDATE mesh SET generation = ?1, roster_serial = ?2, roster_hash = ?3
             WHERE mesh_id = ?4 AND generation = ?5",
            params![
                generation,
                head_serial,
                head_hash,
                mesh.as_slice(),
                current.generation
            ],
        )
        .map_err(write)?;
    if swapped != 1 {
        // The write lock was held since `begin`, so the generation cannot have moved. If it did, nothing
        // is written: the transaction is rolled back when it is dropped.
        return Err(write(rusqlite::Error::StatementChangedRows(swapped)));
    }
    tx.commit().map_err(write)?;
    current.state = next;
    current.generation = generation;
    Ok(())
}

/// Writes a freshly rebuilt coordinator database at `path` from verified objects only (DESIGN.md sections
/// 4.5 and 15.2).
///
/// The caller has already verified `state`, `rosters` (the verified roster history to preserve, in order),
/// and `redemptions` through `hopak-trust`. Nothing unverified is written. The database is migrated to
/// [`SCHEMA_VERSION`], populated inside a single `BEGIN IMMEDIATE` transaction, WAL-checkpointed with
/// `TRUNCATE`, and closed cleanly so the caller can set permissions and atomically rename the single file.
pub(crate) fn write_restored_db(
    path: &Path,
    anchor: Anchor,
    state: &TrustState,
    rosters: &[Listed],
    redemptions: &[HeldRedemption],
    now: WallTime,
) -> Result<(), StoreError> {
    let open_failed = |source| StoreError::Open {
        path: path.to_owned(),
        source,
    };
    let mut conn = Connection::open(path).map_err(open_failed)?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(open_failed)?;
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
        .map_err(open_failed)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::JournalMode {
            path: path.to_owned(),
            mode,
        });
    }
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(open_failed)?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(open_failed)?;
    let _backup = schema::migrate(&mut conn, path, now)?;

    let tx = begin(&mut conn, path)?;
    write_restored_mesh_and_rosters(&tx, path, anchor, state, rosters, now)?;
    write_restored_objects(&tx, path, state, redemptions, now)?;
    tx.commit().map_err(|source| write_failed(path, source))?;
    // Flush the WAL back into the main database file before closing so renaming the single file is
    // self-contained and loses no committed rows.
    conn.pragma_update(None, "journal_mode", "DELETE")
        .map_err(|source| write_failed(path, source))?;
    Ok(())
}

/// Writes the `mesh` row and verified `roster` history inside a restore transaction.
fn write_restored_mesh_and_rosters(
    tx: &Transaction<'_>,
    path: &Path,
    anchor: Anchor,
    state: &TrustState,
    rosters: &[Listed],
    now: WallTime,
) -> Result<(), StoreError> {
    let write = |source| write_failed(path, source);
    let mesh = state.mesh_id();
    let (kind, key, pin_serial, pin_hash) = match anchor {
        Anchor::AuthorityKey { key } => (ANCHOR_AUTHORITY_KEY, key, None, None),
        Anchor::PinnedRoster { signer, serial, hash } => (
            ANCHOR_PINNED_ROSTER,
            signer,
            Some(serial.get().to_be_bytes().to_vec()),
            Some(hash.as_bytes().to_vec()),
        ),
    };
    let head_serial = state.serial().map(|serial| serial.get().to_be_bytes());
    let head_hash = state.hash().map(|hash| hash.as_bytes().to_vec());
    tx.execute(
        "INSERT INTO mesh (
             mesh_id, anchor_kind, anchor_key, pin_serial, pin_hash,
             generation, roster_serial, roster_hash, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8)",
        params![
            mesh.as_bytes(),
            kind,
            key.to_wire(),
            pin_serial,
            pin_hash,
            head_serial,
            head_hash,
            secs(now)
        ],
    )
    .map_err(write)?;

    for entry in rosters {
        tx.execute(
            "INSERT OR IGNORE INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                mesh.as_bytes(),
                entry.serial.get().to_be_bytes(),
                entry.hash.as_bytes(),
                entry.signed.key_id,
                i64::from(entry.signed.alg),
                entry.signed.sig,
                entry.signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    Ok(())
}

/// Writes verified records, freshness statements, and redemptions inside a restore transaction.
fn write_restored_objects(
    tx: &Transaction<'_>,
    path: &Path,
    state: &TrustState,
    redemptions: &[HeldRedemption],
    now: WallTime,
) -> Result<(), StoreError> {
    let write = |source| write_failed(path, source);
    let mesh = state.mesh_id();
    let saved = state.save();
    for signed in &saved.records {
        let Some((node, seq)) = record_head(signed) else {
            continue;
        };
        tx.execute(
            "INSERT INTO record (mesh_id, node_id, seq, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                mesh.as_bytes(),
                u32::from(node),
                seq.get().to_be_bytes(),
                signed.key_id,
                i64::from(signed.alg),
                signed.sig,
                signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    for signed in &saved.freshness {
        tx.execute(
            "INSERT OR REPLACE INTO freshness (mesh_id, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                mesh.as_bytes(),
                signed.key_id,
                i64::from(signed.alg),
                signed.sig,
                signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    if let Some(crl) = state.crl() {
        let signed = crl.to_wire();
        tx.execute(
            "INSERT OR REPLACE INTO crl (mesh_id, crl_number, key_id, alg, sig, payload, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                mesh.as_bytes(),
                crl.object().crl_number().get().to_be_bytes(),
                signed.key_id,
                i64::from(signed.alg),
                signed.sig,
                signed.payload,
                secs(now)
            ],
        )
        .map_err(write)?;
    }
    for held in redemptions {
        let node = held.redemption().object().node_id();
        let redemption = hopak_proto::signed::encode(&held.redemption().to_wire()).map_err(|source| {
            StoreError::Encode {
                what: "redemption",
                source,
            }
        })?;
        let record =
            hopak_proto::signed::encode(&held.record().to_wire()).map_err(|source| StoreError::Encode {
                what: "redemption",
                source,
            })?;
        tx.execute(
            "INSERT INTO redemption (mesh_id, node_id, redemption, record, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                mesh.as_bytes(),
                u32::from(node),
                redemption,
                record,
                secs(held.stored_at())
            ],
        )
        .map_err(write)?;
    }
    Ok(())
}

/// The node id and sequence number of a record that [`TrustState::save`] lists, for the columns of its row.
///
/// The record was verified and validated when the state took it, so this only reads the two numbers back
/// out of the payload; nothing is re-encoded, and the row keeps the payload as it was signed. `None` cannot
/// happen for such a record.
fn record_head(signed: &wire::Signed) -> Option<(NodeId, RecordSeq)> {
    let record = hopak_proto::NodeRecord::from_payload(signed.payload.clone()).ok()?;
    Some((record.node_id(), record.seq()))
}

/// A write failure.
fn write_failed(path: &Path, source: rusqlite::Error) -> StoreError {
    StoreError::Write {
        path: path.to_owned(),
        source,
    }
}

/// Wall-clock seconds as SQLite stores them.
fn secs(now: WallTime) -> i64 {
    i64::try_from(now.as_secs()).unwrap_or(i64::MAX)
}

/// A big-endian `u64` of exactly 8 bytes.
fn be_u64(bytes: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(bytes).ok().map(u64::from_be_bytes)
}

/// Bytes in upper-case hex, for a log field.
fn hex_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            use std::fmt::Write as _;
            let _infallible = write!(text, "{byte:02X}");
            text
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_big_endian_serial_is_eight_bytes_exactly() {
        assert_eq!(be_u64(&[0, 0, 0, 0, 0, 0, 1, 2]), Some(258));
        assert_eq!(be_u64(&[1, 2]), None);
        assert_eq!(be_u64(&[0; 9]), None);
    }

    #[test]
    fn hex_text_is_upper_case() {
        assert_eq!(hex_text(&[0x0A, 0xFF]), "0AFF");
        assert_eq!(hex_text(&[]), "");
    }
}
