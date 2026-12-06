//! What the coordinator serves, and the difference each session is sent (DESIGN.md section 4.3).
//!
//! The task that owns the store publishes a [`Snapshot`] of the verified state after every change, through
//! a `watch` channel: one latest-wins slot, never a queue. Each subscribed session keeps a [`Held`], what
//! its client holds as far as the server knows, and sends the [`Difference`] between the two whenever the
//! slot changes. A slow client therefore sees the newest state and skips the ones in between; nothing piles
//! up behind it. Version one recomputes the difference against the whole snapshot on every change, which
//! stays the test oracle for a later incremental engine.
//!
//! A snapshot also carries what the control stream needs beside the objects (DESIGN.md section 4.2): the
//! verified state itself, which the handshake reads members, invites and keys from; the rosters an
//! enrolment stream is sent, from the roster history; and the redemptions held, which only `admin.sock` is
//! sent (decision-log row 106).

use std::collections::{BTreeMap, BTreeSet};

use hopak_proto::frame::{MAX_FRAME_LEN, MAX_UPDATE_OBJECTS};
use hopak_proto::{CrlNumber, KeyId, MeshId, NodeId, RecordSeq, RosterHash, Serial, WallTime, wire};
use hopak_trust::{TrustState, roster_hash};

use crate::store::{HeldRedemption, Listed};

/// The verified state of the store, as signed objects with the numbers a difference is computed from.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    mesh: Option<MeshId>,
    serial: Option<Serial>,
    hash: Option<RosterHash>,
    rosters: Vec<RosterItem>,
    records: Vec<RecordItem>,
    statements: Vec<StatementItem>,
    crl: Option<CrlItem>,
    state: Option<TrustState>,
    history: Vec<Listed>,
    redemptions: Vec<RedemptionItem>,
}

/// A redemption held, as the admin socket is sent it: an `Enrol{redemption, record}` (row 106).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RedemptionItem {
    pub(crate) redemption: wire::Signed,
    pub(crate) record: wire::Signed,
}

/// A roster of the snapshot.
#[derive(Debug, Clone, PartialEq)]
struct RosterItem {
    serial: Serial,
    hash: RosterHash,
    signed: wire::Signed,
}

/// A node record of the snapshot.
#[derive(Debug, Clone, PartialEq)]
struct RecordItem {
    node: NodeId,
    seq: RecordSeq,
    signed: wire::Signed,
}

/// A freshness statement of the snapshot, named by its witness's key.
#[derive(Debug, Clone, PartialEq)]
struct StatementItem {
    witness: KeyId,
    serial: Serial,
    time: WallTime,
    signed: wire::Signed,
}

/// The active authority-signed mesh CRL of the snapshot.
#[derive(Debug, Clone, PartialEq)]
struct CrlItem {
    number: CrlNumber,
    signed: wire::Signed,
}

impl Snapshot {
    /// The snapshot of a store that holds no mesh yet: nothing to serve.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The snapshot of a verified state. Only objects the state holds in force are served: the rosters of
    /// the path and of the current serial, the records in force, and the statements (DESIGN.md section 3.2).
    pub fn of(state: &TrustState) -> Self {
        let rosters = state
            .rosters_since(Serial::from(0))
            .map(|roster| RosterItem {
                serial: roster.object().serial(),
                hash: roster_hash(roster.object()),
                signed: roster.to_wire(),
            })
            .collect();
        let records = state
            .records()
            .map(|record| RecordItem {
                node: record.object().node_id(),
                seq: record.object().seq(),
                signed: record.to_wire(),
            })
            .collect();
        let statements = state
            .statements()
            .map(|statement| StatementItem {
                witness: statement.signer().key_id(),
                serial: statement.object().serial(),
                time: statement.object().time(),
                signed: statement.to_wire(),
            })
            .collect();
        let crl = state.crl().map(|crl| CrlItem {
            number: crl.object().crl_number(),
            signed: crl.to_wire(),
        });
        Self {
            mesh: Some(state.mesh_id()),
            serial: state.serial(),
            hash: state.hash(),
            rosters,
            records,
            statements,
            crl,
            state: Some(state.clone()),
            history: Vec::new(),
            redemptions: Vec::new(),
        }
    }

    /// The snapshot with the roster history enrolment streams are served from and the redemptions held.
    pub(crate) fn with_enrolment<'a>(
        mut self,
        history: &[Listed],
        redemptions: impl Iterator<Item = &'a HeldRedemption>,
    ) -> Self {
        self.history = history.to_vec();
        self.redemptions = redemptions
            .map(|held| RedemptionItem {
                redemption: held.redemption().to_wire(),
                record: held.record().to_wire(),
            })
            .collect();
        self
    }

    /// The verified state the snapshot was taken of, once the store holds a mesh.
    pub fn state(&self) -> Option<&TrustState> {
        self.state.as_ref()
    }

    /// The redemptions held, in the order of their invites' node ids.
    pub(crate) fn redemptions(&self) -> &[RedemptionItem] {
        &self.redemptions
    }

    /// The serial of the earliest roster of the history that lists this invite with this credential key:
    /// the roster the newcomer's token pins (DESIGN.md section 3.3).
    pub fn first_listing(&self, invite: NodeId, credential: KeyId) -> Option<Serial> {
        self.history
            .iter()
            .find(|entry| entry.invites.contains(&(invite, credential)))
            .map(|entry| entry.serial)
    }

    /// The mesh served, once the store holds one.
    pub fn mesh_id(&self) -> Option<MeshId> {
        self.mesh
    }

    /// The serial of the roster in force.
    pub fn serial(&self) -> Option<Serial> {
        self.serial
    }

    /// The roster in force, as it was stored.
    pub fn roster(&self) -> Option<&wire::Signed> {
        let hash = self.hash?;
        self.rosters
            .iter()
            .find(|roster| roster.hash == hash)
            .map(|roster| &roster.signed)
    }

    /// What the server holds, for its answer to a `Hello` (DESIGN.md section 13.3). A server without a
    /// roster sends serial 0 and an empty hash.
    pub fn heads(&self) -> wire::Heads {
        wire::Heads {
            roster_serial: self.serial.map(Serial::get).unwrap_or(0),
            roster_hash: self.hash.map(Vec::from).unwrap_or_default(),
            record_seqs: self
                .records
                .iter()
                .map(|record| wire::RecordHead {
                    node_id: u32::from(record.node),
                    seq: record.seq.get(),
                })
                .collect(),
            crl_number: self.crl.as_ref().map(|c| c.number.get()).unwrap_or(0),
        }
    }

    /// The heads of the roster alone, for the `Challenge` of an enrolment stream, which is never told about
    /// records (DESIGN.md section 4.2).
    pub fn roster_heads(&self) -> wire::Heads {
        wire::Heads {
            record_seqs: Vec::new(),
            crl_number: 0,
            ..self.heads()
        }
    }
}

/// What one client holds, as far as its session knows: what its `Hello` said, and what was sent since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Rosters below this serial are not sent: the client is past them.
    floor: Serial,
    rosters: BTreeSet<RosterHash>,
    records: BTreeMap<NodeId, RecordSeq>,
    statements: BTreeMap<KeyId, (Serial, WallTime)>,
    crl: CrlNumber,
}

impl Default for Held {
    /// A client that holds nothing.
    fn default() -> Self {
        Self {
            floor: Serial::from(0),
            rosters: BTreeSet::new(),
            records: BTreeMap::new(),
            statements: BTreeMap::new(),
            crl: CrlNumber::from(0),
        }
    }
}

impl Held {
    /// What a client holds by its heads (DESIGN.md section 13.3). A field at its default says nothing:
    /// serial 0 and an empty hash come from a client without a roster. Entries the server cannot read, a
    /// node id out of range or a hash of the wrong length, are taken as absent, so the client is sent more
    /// rather than less.
    pub fn from_heads(heads: Option<&wire::Heads>) -> Self {
        let Some(heads) = heads else {
            return Self::default();
        };
        let rosters = RosterHash::try_from(heads.roster_hash.as_slice())
            .into_iter()
            .collect();
        let records = heads
            .record_seqs
            .iter()
            .filter_map(|head| Some((NodeId::try_from(head.node_id).ok()?, RecordSeq::from(head.seq))))
            .collect();
        Self {
            floor: Serial::from(heads.roster_serial),
            rosters,
            records,
            statements: BTreeMap::new(),
            crl: CrlNumber::from(heads.crl_number),
        }
    }

    /// What a newcomer holds by the heads of its enrolment stream: the roster alone.
    pub fn of_roster(heads: Option<&wire::Heads>) -> Self {
        let mut held = Self::from_heads(heads);
        held.records.clear();
        held
    }

    /// The rosters an enrolment stream of invite `invite` with credential key `credential` lacks, which
    /// are then counted as held (DESIGN.md section 4.2, decision-log row 106): those of the history from the
    /// earliest roster that lists the invite with that key, or from the client's serial if that is later,
    /// that the client does not hold. Never a record or a statement.
    ///
    /// If the history lists no such roster, which the store's rules leave for an invite that is not open,
    /// the rosters of the snapshot are sent as to a member.
    pub fn enrolment_difference(
        &mut self,
        snapshot: &Snapshot,
        invite: NodeId,
        credential: KeyId,
    ) -> Difference {
        let mut difference = Difference::default();
        let (first, rosters): (Serial, Vec<(Serial, RosterHash, &wire::Signed)>) =
            if let Some(first) = snapshot.first_listing(invite, credential) {
                let history = snapshot.history.iter();
                (
                    first,
                    history
                        .map(|entry| (entry.serial, entry.hash, &entry.signed))
                        .collect(),
                )
            } else {
                let rosters = snapshot.rosters.iter();
                let all = rosters.map(|roster| (roster.serial, roster.hash, &roster.signed));
                (Serial::from(0), all.collect())
            };
        let floor = self.floor.max(first);
        for (serial, hash, signed) in rosters {
            if serial >= floor && self.rosters.insert(hash) {
                difference.rosters.push(signed.clone());
            }
        }
        difference
    }

    /// The objects of `snapshot` the client lacks, which are then counted as held.
    ///
    /// A roster is sent if its serial is at least the client's and the client does not hold it; a record if
    /// the client holds none of its node or an older one; a statement if it differs from the one the client
    /// holds of its witness.
    pub fn difference(&mut self, snapshot: &Snapshot) -> Difference {
        let mut difference = Difference::default();
        for roster in &snapshot.rosters {
            if roster.serial >= self.floor && self.rosters.insert(roster.hash) {
                difference.rosters.push(roster.signed.clone());
            }
        }
        for record in &snapshot.records {
            let newer = self
                .records
                .get(&record.node)
                .is_none_or(|held| record.seq > *held);
            if newer {
                self.records.insert(record.node, record.seq);
                difference.records.push(record.signed.clone());
            }
        }
        for statement in &snapshot.statements {
            let current = (statement.serial, statement.time);
            if self.statements.insert(statement.witness, current) != Some(current) {
                difference.freshness.push(statement.signed.clone());
            }
        }
        if let Some(crl) = &snapshot.crl
            && crl.number > self.crl
        {
            self.crl = crl.number;
            difference.crls.push(crl.signed.clone());
        }
        difference
    }
}

/// Signed objects one client lacks, in the lists of an `Update`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Difference {
    /// Rosters, in rising order of serial.
    pub rosters: Vec<wire::Signed>,
    /// Node records.
    pub records: Vec<wire::Signed>,
    /// Freshness statements.
    pub freshness: Vec<wire::Signed>,
    /// Authority-signed mesh CRLs.
    pub crls: Vec<wire::Signed>,
}

/// Room in a frame for the parts of an `Update` around its objects: the envelope's and the update's keys
/// and lengths, and `server_time`.
const UPDATE_OVERHEAD: usize = 32;

impl Difference {
    /// Whether the client lacks nothing.
    pub fn is_empty(&self) -> bool {
        self.rosters.is_empty()
            && self.records.is_empty()
            && self.freshness.is_empty()
            && self.crls.is_empty()
    }

    /// The `Update` messages that carry the difference, each within [`MAX_UPDATE_OBJECTS`] objects and the
    /// frame limit (DESIGN.md section 4.2). Rosters come first, then records, then statements, then CRLs.
    pub fn into_updates(self, server_time: WallTime) -> Vec<wire::Update> {
        let empty = || wire::Update {
            server_time: server_time.as_secs(),
            ..wire::Update::default()
        };
        let mut updates = vec![empty()];
        let mut bytes = 0_usize;
        let mut objects = 0_usize;
        let lists = [
            (List::Rosters, self.rosters),
            (List::Records, self.records),
            (List::Freshness, self.freshness),
            (List::Crls, self.crls),
        ];
        for (list, signed) in lists
            .into_iter()
            .flat_map(|(list, items)| items.into_iter().map(move |s| (list, s)))
        {
            let cost = field_cost(&signed);
            if objects >= MAX_UPDATE_OBJECTS || bytes.saturating_add(cost) > MAX_FRAME_LEN - UPDATE_OVERHEAD {
                if objects > 0 {
                    updates.push(empty());
                }
                bytes = 0;
                objects = 0;
            }
            bytes = bytes.saturating_add(cost);
            objects = objects.saturating_add(1);
            if let Some(update) = updates.last_mut() {
                match list {
                    List::Rosters => update.roster_path.push(signed),
                    List::Records => update.records.push(signed),
                    List::Freshness => update.freshness.push(signed),
                    List::Crls => update.crls.push(signed),
                }
            }
        }
        updates
    }
}

/// One of the lists of an `Update`.
#[derive(Debug, Clone, Copy)]
enum List {
    Rosters,
    Records,
    Freshness,
    Crls,
}

/// What one `Signed` adds to an encoded `Update`: its key, its length and its bytes.
fn field_cost(signed: &wire::Signed) -> usize {
    let len = prost::Message::encoded_len(signed);
    let len_bytes = prost::encoding::encoded_len_varint(u64::try_from(len).unwrap_or(u64::MAX));
    len.saturating_add(len_bytes).saturating_add(1)
}

// A snapshot is handed between tasks behind an `Arc`.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Snapshot>();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(len: usize) -> wire::Signed {
        wire::Signed {
            kind: 2,
            payload: vec![7; len],
            key_id: vec![1; 8],
            alg: 1,
            sig: vec![2; 64],
        }
    }

    #[test]
    fn an_empty_difference_is_one_empty_update() {
        let updates = Difference::default().into_updates(WallTime::from(5));
        assert_eq!(
            updates,
            [wire::Update {
                server_time: 5,
                ..wire::Update::default()
            }]
        );
    }

    #[test]
    fn a_large_difference_is_split_by_count_and_by_size_and_keeps_its_order() {
        let difference = Difference {
            rosters: vec![signed(100_000), signed(100_000), signed(100_000)],
            records: vec![signed(10); MAX_UPDATE_OBJECTS + 5],
            freshness: vec![signed(10)],
            crls: Vec::new(),
        };
        let updates = difference.into_updates(WallTime::from(1));
        for update in &updates {
            let envelope = wire::Envelope::from(wire::envelope::Msg::Update(update.clone()));
            let mut frame = Vec::new();
            hopak_proto::frame::encode(&envelope, &mut frame).expect("every part fits a frame");
            let objects = update.roster_path.len() + update.records.len() + update.freshness.len();
            assert!(objects <= MAX_UPDATE_OBJECTS, "{objects}");
        }
        let rosters: usize = updates.iter().map(|update| update.roster_path.len()).sum();
        let records: usize = updates.iter().map(|update| update.records.len()).sum();
        let freshness: usize = updates.iter().map(|update| update.freshness.len()).sum();
        assert_eq!((rosters, records, freshness), (3, MAX_UPDATE_OBJECTS + 5, 1));
        // Two rosters fill a frame, so the third starts the second; the records follow it.
        assert_eq!(updates[0].roster_path.len(), 2);
        assert_eq!(updates[0].records.len(), 0);
        assert_eq!(updates.last().map(|update| update.freshness.len()), Some(1));
    }
}
