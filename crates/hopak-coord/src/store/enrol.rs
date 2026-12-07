//! Redemptions and the roster history that enrolment streams are served from (DESIGN.md sections 3.4, 4.2
//! and 4.5).
//!
//! # Redemptions
//!
//! A newcomer's `Enrol` carries a redemption, signed by its invite's credential key, and its first node
//! record, signed by the identity key it made. The store keeps the first valid redemption per invite, in the
//! `redemption` table and in memory, and serves it to nobody but the admin socket (decision-log row 106).
//! Confirmation is the gate (section 3.4): the store acts on a redemption only when the roster in force says
//! where it stands ([`TrustState::confirmation`]):
//!
//! - **Confirmed**, by a member entry in force with its node id and identity key: the store applies its
//!   record by the record rules, so that it is served like any record (row 103), and removes the redemption.
//! - **Void**, because no roster held lists the invite or that member: the store removes it.
//! - **Pending** [`REDEMPTION_HOLD`] after it was stored: the store removes it, because the owner did not
//!   confirm it in time.
//!
//! A confirmed redemption is removed once the node holds a record in force, because it is of no further
//! use: the record is the node's from then on, and the admin socket is not sent it again. If the record
//! rules refuse its first record, for a WireGuard key that another record has come to claim or a floor the
//! roster sets, and the node holds no record, the redemption is kept ([`HeldRedemption::is_confirmed`]):
//! the new member has no record and so no peer on the hub, and cannot publish one of its own. Its record is
//! tried again with every roster the store takes and after every record, until the rules take it or the
//! redemption is void; it is not dropped after 24 hours, and the admin socket is still sent it, so that the
//! owner sees a member that waits. The settlement runs in the transaction that stores the roster which
//! decides it, and on the owner's timer for the 24 hours and the retries.
//!
//! What is read back is verified again: the redemption under the credential key of an invite that a roster
//! the store took lists, the record under the identity key the redemption presents. Whether the invite has
//! lapsed since is not asked: a redemption verified in time stays good until it is confirmed or dropped
//! (section 3.4), and the settlement after the rebuild drops one that is void. A row that does not verify is
//! logged, audited once and deleted, so that it is not audited again at every start (ISSUES #28).
//!
//! # History
//!
//! An enrolment stream is sent the rosters from the earliest one the coordinator holds that lists its
//! invite with its credential key, so that the newcomer starts from the roster its token pins, then every
//! later one (section 4.2, row 106). The state keeps only the path and the current serial, so the store keeps
//! the rosters it took, as they were stored, from the earliest roster that lists an invite open at the
//! store's clock; the rest stays in the `roster` table and out of memory.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use hopak_proto::{
    KeyId, MeshId, NodeId, NodeRecord, Redemption, Roster, RosterHash, Serial, SigPublicKey, SignedKind,
};
use hopak_proto::{WallTime, wire};
use hopak_trust::{
    Applied, Confirmation, EnrolRejection, RecordRejection, Signed, TrustState, Verified, roster_hash,
};
use rusqlite::{Transaction, params};

use crate::error::{StoreError, chain};

/// How long the store keeps a redemption that no roster has confirmed: 24 hours (DESIGN.md section 3.4).
pub const REDEMPTION_HOLD: Duration = Duration::from_hours(24);

/// The origin written to the audit table for what the store decides on its own.
const COORDINATOR: &str = "coordinator";

/// A redemption the store holds, verified, with its newcomer's first node record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRedemption {
    redemption: Verified<Redemption>,
    record: Verified<NodeRecord>,
    stored_at: WallTime,
    /// A roster in force confirmed it, and the record rules refused its first record.
    confirmed: bool,
}

impl HeldRedemption {
    /// Constructs a held redemption from objects that were already verified through `hopak-trust`.
    pub(crate) fn from_verified(
        redemption: Verified<Redemption>,
        record: Verified<NodeRecord>,
        stored_at: WallTime,
        confirmed: bool,
    ) -> Self {
        Self {
            redemption,
            record,
            stored_at,
            confirmed,
        }
    }

    /// The redemption, signed by the invite's credential key.
    #[inline]
    pub fn redemption(&self) -> &Verified<Redemption> {
        &self.redemption
    }

    /// The newcomer's first node record, signed by the identity key the redemption presents.
    #[inline]
    pub fn record(&self) -> &Verified<NodeRecord> {
        &self.record
    }

    /// When the store took it, by its clock.
    #[inline]
    pub fn stored_at(&self) -> WallTime {
        self.stored_at
    }

    /// When it is dropped unless a roster confirms it first.
    pub fn drop_at(&self) -> WallTime {
        WallTime::from(self.stored_at.as_secs().saturating_add(REDEMPTION_HOLD.as_secs()))
    }

    /// Whether the roster in force confirms it while the record rules refuse its first record: it is kept,
    /// past the 24 hours, and its record is tried again (see the module documentation).
    #[inline]
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }
}

/// What became of an `Enrol` (DESIGN.md sections 3.4 and 4.2).
#[derive(Debug)]
pub enum EnrolVerdict {
    /// The redemption is stored, the first valid one of its invite: the answer is `Ack` without an object.
    Stored {
        /// The invite's node id.
        node: NodeId,
    },
    /// The store holds a redemption of this invite that presents the same identity key: `Ack` again.
    Held {
        /// The invite's node id.
        node: NodeId,
    },
    /// The store holds a redemption of this invite that presents another identity key: a `Notice`.
    Taken {
        /// The invite's node id.
        node: NodeId,
    },
    /// The redemption is valid, for another invite than the one the session authenticated as: a `Notice`.
    OtherInvite {
        /// The invite of the session.
        invite: NodeId,
        /// The invite the redemption names.
        named: NodeId,
    },
    /// The rules of `hopak-trust` refused it: a `Notice` with the reason. It is logged and counted.
    Refused(EnrolRejection),
}

/// What the store did with a held redemption when the roster in force or the clock decided it.
#[derive(Debug)]
pub enum Settlement {
    /// A member entry in force confirmed it. Its record was judged by the record rules, and the redemption
    /// was removed.
    Confirmed {
        /// The node.
        node: NodeId,
        /// What became of its first record.
        record: RecordFate,
    },
    /// A member entry in force confirmed it, the record rules refused its first record, and the node holds
    /// no record: the redemption is kept, and its record tried again with every later change. Reported once.
    Waiting {
        /// The node.
        node: NodeId,
        /// Why the rules refused the record.
        rejection: RecordRejection,
    },
    /// No roster held lists its invite or a member with its node id and identity key any more.
    Void {
        /// The node.
        node: NodeId,
    },
    /// No roster confirmed it within [`REDEMPTION_HOLD`].
    Unconfirmed {
        /// The node.
        node: NodeId,
    },
}

/// What became of the first record of a confirmed redemption.
#[derive(Debug)]
pub enum RecordFate {
    /// It is now the node's record in force.
    Stored,
    /// The state held it, or a newer record of the node, already.
    Unchanged,
    /// The record rules refused it, and the node holds a record in force, such as a newer one of its own.
    Refused(RecordRejection),
}

impl Settlement {
    /// The node it was about.
    pub fn node(&self) -> NodeId {
        match self {
            Self::Confirmed { node, .. }
            | Self::Waiting { node, .. }
            | Self::Void { node }
            | Self::Unconfirmed { node } => *node,
        }
    }

    /// The audit event and the text that says why.
    fn event(&self) -> (&'static str, String) {
        match self {
            Self::Confirmed { node, record } => {
                let fate = match record {
                    RecordFate::Stored => "its first record is now the node's record".to_owned(),
                    RecordFate::Unchanged => "the node held that record or a newer one".to_owned(),
                    RecordFate::Refused(rejection) => {
                        format!("its first record was refused: {}", chain(rejection))
                    }
                };
                ("redemption confirmed", format!("member {node} confirmed; {fate}"))
            }
            Self::Waiting { node, rejection } => (
                "redemption confirmed",
                format!(
                    "member {node} confirmed; its first record was refused: {}; the redemption is kept and \
                     the record tried again with every later change",
                    chain(rejection)
                ),
            ),
            Self::Void { node } => (
                "redemption dropped",
                format!("no roster lists invite {node} or its member any more"),
            ),
            Self::Unconfirmed { node } => (
                "redemption dropped",
                format!(
                    "invite {node} was not confirmed within {} hours",
                    REDEMPTION_HOLD.as_secs() / 3600
                ),
            ),
        }
    }
}

/// The judgement of an `Enrol`: a redemption to store, or the verdict.
#[derive(Debug)]
pub(crate) enum Judged {
    /// A valid redemption, the first of its invite.
    New(Box<HeldRedemption>),
    /// Nothing to store.
    Verdict(EnrolVerdict),
}

/// Judges an `Enrol` of the session that authenticated as `invite`, at `now`, against the state and the
/// redemptions held (DESIGN.md section 3.4, "What a redemption proves").
///
/// A redemption held for the invite is compared with the offered one under the key that signed the held
/// one, so that a repeat is answered by its identity key even after the invite lapsed. Otherwise the offered
/// one is verified with [`TrustState::verify_enrolment`] at `now`.
pub(crate) fn judge(
    state: &TrustState,
    held: &BTreeMap<NodeId, HeldRedemption>,
    invite: NodeId,
    redemption: wire::Signed,
    record: wire::Signed,
    now: WallTime,
) -> Judged {
    let refused = |rejection| Judged::Verdict(EnrolVerdict::Refused(rejection));
    let offered = match Signed::<Redemption>::from_wire(redemption) {
        Ok(offered) => offered,
        Err(source) => return refused(EnrolRejection::NotVerified { source }),
    };
    if let Some(kept) = held.get(&invite) {
        let verdict = match offered.verify(state.mesh_id(), kept.redemption.signer()) {
            Err(source) => EnrolVerdict::Refused(EnrolRejection::NotVerified { source }),
            Ok(again) if again.object().node_id() != invite => {
                let got = again.object().node_id();
                EnrolVerdict::Refused(EnrolRejection::WrongNode { invite, got })
            }
            Ok(again) if again.object().identity_key() == kept.redemption.object().identity_key() => {
                EnrolVerdict::Held { node: invite }
            }
            Ok(_) => EnrolVerdict::Taken { node: invite },
        };
        return Judged::Verdict(verdict);
    }
    let record = match Signed::<NodeRecord>::from_wire(record) {
        Ok(record) => record,
        Err(source) => return refused(EnrolRejection::Record { node: invite, source }),
    };
    match state.verify_enrolment(offered, record, now) {
        Err(rejection) => refused(rejection),
        Ok(enrolment) => {
            let named = enrolment.redemption().object().node_id();
            if named == invite {
                Judged::New(Box::new(HeldRedemption {
                    redemption: enrolment.redemption().clone(),
                    record: enrolment.record().clone(),
                    stored_at: now,
                    confirmed: false,
                }))
            } else {
                Judged::Verdict(EnrolVerdict::OtherInvite { invite, named })
            }
        }
    }
}

/// Settles every held redemption that the state or the clock decides: applies the first record of each
/// confirmed one to `state`, and removes the confirmed ones whose node then holds a record, the void ones
/// and the lapsed ones from `held`. A confirmed one whose record the rules refuse while its node holds none
/// is kept and marked, and reported the first time only, so that its retries write nothing.
pub(crate) fn settle(
    state: &mut TrustState,
    held: &mut BTreeMap<NodeId, HeldRedemption>,
    now: WallTime,
) -> Vec<Settlement> {
    let mut settled = Vec::new();
    held.retain(|node, kept| {
        let node = *node;
        match state.confirmation(&kept.redemption) {
            Confirmation::Confirmed => match apply_first_record(state, &kept.record) {
                RecordFate::Refused(rejection) if state.record(node).is_none() => {
                    if !kept.confirmed {
                        kept.confirmed = true;
                        settled.push(Settlement::Waiting { node, rejection });
                    }
                    true
                }
                record @ (RecordFate::Stored | RecordFate::Unchanged | RecordFate::Refused(_)) => {
                    settled.push(Settlement::Confirmed { node, record });
                    false
                }
            },
            Confirmation::Void => {
                settled.push(Settlement::Void { node });
                false
            }
            Confirmation::Pending => {
                // Only a roster in force confirms: once none does, the clock decides it again.
                kept.confirmed = false;
                if now >= kept.drop_at() {
                    settled.push(Settlement::Unconfirmed { node });
                    false
                } else {
                    true
                }
            }
        }
    });
    settled
}

/// Applies a confirmed newcomer's first record by the record rules, like a record that arrived.
fn apply_first_record(state: &mut TrustState, record: &Verified<NodeRecord>) -> RecordFate {
    let applied = Signed::from_wire(record.to_wire())
        .map_err(|source| RecordRejection::NotVerified { source })
        .and_then(|signed| state.apply_record(signed));
    match applied {
        Ok(Applied::Changed(_)) => RecordFate::Stored,
        Ok(Applied::Unchanged) => RecordFate::Unchanged,
        Err(rejection) => RecordFate::Refused(rejection),
    }
}

/// The earliest time at which a held redemption is dropped unless a roster confirms it first. One that a
/// roster confirmed is not dropped by the clock, so it does not count.
pub(crate) fn next_drop(held: &BTreeMap<NodeId, HeldRedemption>) -> Option<WallTime> {
    held.values()
        .filter(|kept| !kept.confirmed)
        .map(HeldRedemption::drop_at)
        .min()
}

/// Writes a new redemption's row and its audit row, inside the caller's transaction.
pub(crate) fn insert(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: MeshId,
    held: &HeldRedemption,
    origin: &str,
    now: WallTime,
) -> Result<(), StoreError> {
    let node = held.redemption.object().node_id();
    let encode = |signed: wire::Signed| {
        hopak_proto::signed::encode(&signed).map_err(|source| StoreError::Encode {
            what: "redemption",
            source,
        })
    };
    let redemption = encode(held.redemption.to_wire())?;
    let record = encode(held.record.to_wire())?;
    tx.execute(
        "INSERT INTO redemption (mesh_id, node_id, redemption, record, stored_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![mesh.as_bytes(), u32::from(node), redemption, record, secs(now)],
    )
    .map_err(|source| write_failed(path, source))?;
    let reason = format!("invite {node} redeemed; it waits for the owner's confirmation");
    let key = held.redemption.signer().key_id();
    audit(tx, path, mesh, "redemption stored", origin, key, &reason, now)
}

/// Deletes the rows of settled redemptions, but for those kept to wait, and writes one audit row for each,
/// inside the caller's transaction.
pub(crate) fn write_settled(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: MeshId,
    before: &BTreeMap<NodeId, HeldRedemption>,
    settled: &[Settlement],
    now: WallTime,
) -> Result<(), StoreError> {
    for settlement in settled {
        let node = settlement.node();
        match settlement {
            Settlement::Waiting { .. } => {}
            Settlement::Confirmed { .. } | Settlement::Void { .. } | Settlement::Unconfirmed { .. } => {
                delete(tx, path, mesh, node)?;
            }
        }
        let (event, reason) = settlement.event();
        tracing::info!(%node, event, reason, "redemption settled");
        if let Some(kept) = before.get(&node) {
            let key = kept.redemption.signer().key_id();
            audit(tx, path, mesh, event, COORDINATOR, key, &reason, now)?;
        }
    }
    Ok(())
}

/// Why a stored redemption row was not taken back.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RowFault {
    /// The row's node id is none.
    #[error("the row names node id {got}, which is out of range")]
    NodeId {
        /// The column's value.
        got: i64,
    },
    /// The redemption names a key that no invite has, for the row's node, in the rosters the store took.
    #[error("no roster the store took lists invite {node} with the key that signed the redemption")]
    NoInvite {
        /// The row's node id.
        node: NodeId,
    },
    /// The objects do not verify, or are about another node.
    #[error("the stored redemption does not verify")]
    Enrol(#[source] EnrolRejection),
}

/// The credential keys of the invites that the rosters the store took list, by node id and key id: what a
/// redemption read back is verified under, also once the roster that confirmed it no longer lists the invite.
pub(crate) type Credentials = BTreeMap<(NodeId, KeyId), SigPublicKey>;

/// The redemptions of the rows, each verified again under `credentials` and marked confirmed if the roster
/// in force confirms it (see the module documentation). A row that does not verify is logged, audited and
/// deleted inside the caller's transaction. Returns the verified redemptions and how many rows were
/// rejected.
pub(crate) fn load(
    tx: &Transaction<'_>,
    path: &Path,
    state: &TrustState,
    credentials: &Credentials,
    now: WallTime,
) -> Result<(BTreeMap<NodeId, HeldRedemption>, u64), StoreError> {
    let mesh = state.mesh_id();
    let read_failed = |source| StoreError::Read {
        path: path.to_owned(),
        source,
    };
    let rows: Vec<(i64, Vec<u8>, Vec<u8>, i64)> = {
        let mut statement = tx
            .prepare(
                "SELECT node_id, redemption, record, stored_at FROM redemption WHERE mesh_id = ?1
                 ORDER BY node_id",
            )
            .map_err(read_failed)?;
        let rows = statement
            .query_map([mesh.as_bytes().as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(read_failed)?;
        rows.collect::<Result<_, _>>().map_err(read_failed)?
    };
    let mut held = BTreeMap::new();
    let mut rejected = 0_u64;
    for (node_id, redemption, record, stored_at) in rows {
        let stored_at = WallTime::from(u64::try_from(stored_at).unwrap_or(0));
        match reverify(mesh, credentials, node_id, &redemption, &record) {
            Ok((node, redemption, record)) => {
                // A row whose roster confirmed it is one whose first record was refused: the transaction
                // of that roster removed every other. It waits as it did before the store was opened.
                let confirmed = state.confirmation(&redemption) == Confirmation::Confirmed;
                held.insert(
                    node,
                    HeldRedemption {
                        redemption,
                        record,
                        stored_at,
                        confirmed,
                    },
                );
            }
            Err(fault) => {
                rejected = rejected.saturating_add(1);
                let reason = chain(&fault).to_string();
                tracing::warn!(node_id, error = %reason, "stored redemption rejected and deleted");
                tx.execute(
                    "DELETE FROM redemption WHERE mesh_id = ?1 AND node_id = ?2",
                    params![mesh.as_bytes(), node_id],
                )
                .map_err(|source| write_failed(path, source))?;
                let origin = format!("database row redemption/{node_id}");
                let key = Signed::<Redemption>::decode(&redemption)
                    .map(|signed| signed.key_id())
                    .ok();
                audit_row(tx, path, mesh, "rejected", &origin, key, &reason, now)?;
            }
        }
    }
    Ok((held, rejected))
}

/// One stored redemption, verified again: the redemption under the credential key of the invite that a
/// roster the store took lists for its node, the record under the identity key it presents.
pub(crate) fn reverify(
    mesh: MeshId,
    credentials: &Credentials,
    node_id: i64,
    redemption: &[u8],
    record: &[u8],
) -> Result<(NodeId, Verified<Redemption>, Verified<NodeRecord>), RowFault> {
    let node = u32::try_from(node_id)
        .ok()
        .and_then(|id| NodeId::try_from(id).ok())
        .ok_or(RowFault::NodeId { got: node_id })?;
    let not_verified = |source| RowFault::Enrol(EnrolRejection::NotVerified { source });
    let redemption = Signed::<Redemption>::decode(redemption).map_err(not_verified)?;
    let credential = credentials
        .get(&(node, redemption.key_id()))
        .ok_or(RowFault::NoInvite { node })?
        .clone();
    let redemption = redemption.verify(mesh, credential).map_err(not_verified)?;
    let got = redemption.object().node_id();
    if got != node {
        return Err(RowFault::Enrol(EnrolRejection::WrongNode { invite: node, got }));
    }
    let record_failed = |source| RowFault::Enrol(EnrolRejection::Record { node, source });
    let record = Signed::<NodeRecord>::decode(record)
        .map_err(record_failed)?
        .verify(mesh, redemption.object().identity_key())
        .map_err(record_failed)?;
    let got = record.object().node_id();
    if got != node {
        return Err(RowFault::Enrol(EnrolRejection::RecordNode { node, got }));
    }
    Ok((node, redemption, record))
}

/// Deletes a redemption's row.
fn delete(tx: &Transaction<'_>, path: &Path, mesh: MeshId, node: NodeId) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM redemption WHERE mesh_id = ?1 AND node_id = ?2",
        params![mesh.as_bytes(), u32::from(node)],
    )
    .map(drop)
    .map_err(|source| write_failed(path, source))
}

/// Appends an audit row about a redemption, without the objects: the row of the `redemption` table holds
/// them while they are kept, and one audit row per event keeps the table bounded by the invites the owner
/// makes (ISSUES #28).
#[expect(
    clippy::too_many_arguments,
    reason = "the columns of one audit row, from three call sites"
)]
fn audit(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: MeshId,
    event: &str,
    origin: &str,
    key: KeyId,
    reason: &str,
    now: WallTime,
) -> Result<(), StoreError> {
    audit_row(tx, path, mesh, event, origin, Some(key), reason, now)
}

/// Appends an audit row of a redemption event.
#[expect(clippy::too_many_arguments, reason = "the columns of one audit row")]
fn audit_row(
    tx: &Transaction<'_>,
    path: &Path,
    mesh: MeshId,
    event: &str,
    origin: &str,
    key: Option<KeyId>,
    reason: &str,
    now: WallTime,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO audit (mesh_id, at, event, origin, kind, key_id, reason, object)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
        params![
            mesh.as_bytes(),
            secs(now),
            event,
            origin,
            i64::from(u32::from(SignedKind::Redemption)),
            key.map(|key| key.as_bytes().to_vec()),
            reason
        ],
    )
    .map_err(|source| write_failed(path, source))?;
    crate::store::trim_audit(tx, path, mesh)
}

/// A roster the store took, as it was stored, with the invites it lists: one entry of the history that
/// enrolment streams are served from.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Listed {
    pub(crate) serial: Serial,
    pub(crate) hash: RosterHash,
    pub(crate) signed: wire::Signed,
    /// The invites of the roster: node id and the key id of the credential key.
    pub(crate) invites: Vec<(NodeId, KeyId)>,
}

impl Listed {
    /// The entry of a roster that was verified when the store took it.
    pub(crate) fn of(roster: &Roster, signed: wire::Signed) -> Self {
        Self {
            serial: roster.serial(),
            hash: roster_hash(roster),
            signed,
            invites: roster
                .invites()
                .iter()
                .map(|invite| (invite.node_id(), invite.cred_key().key_id()))
                .collect(),
        }
    }
}

/// Drops the entries of the history that no enrolment stream can be sent any more: those below the earliest
/// roster that lists an invite of the state that is open at `now`, with its credential key. Without an open
/// invite the history is empty.
pub(crate) fn trim(history: &mut Vec<Listed>, state: &TrustState, now: WallTime) {
    let floor = state
        .open_invites(now)
        .filter_map(|invite| {
            let listed = (invite.node_id(), invite.cred_key().key_id());
            history
                .iter()
                .find(|entry| entry.invites.contains(&listed))
                .map(|entry| entry.serial)
        })
        .min();
    match floor {
        Some(floor) => history.retain(|entry| entry.serial >= floor),
        None => history.clear(),
    }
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
