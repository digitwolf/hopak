//! Two-way reconciliation on a control or sync stream (DESIGN.md section 4.3): what one end says it holds,
//! what it believes the other end holds, and the frames that give the other end what it lacks. The control
//! client and the sync server reckon alike.
//!
//! Everything here reads the caller's `TrustState`, which holds only verified objects, and sends those
//! objects as they were signed ([`Verified::to_wire`]); nothing that arrived is decoded here.

use std::collections::{BTreeMap, BTreeSet};

use hopak_proto::frame::{self, MAX_FRAME_LEN, MAX_UPDATE_OBJECTS};
use hopak_proto::wire::{self, Envelope, envelope::Msg};
use hopak_proto::{CrlNumber, FrameError, KeyId, NodeId, RecordSeq, RosterHash, Serial, WallTime};
use hopak_trust::{TrustState, Verified, roster_hash};

/// The most record heads a client's `Hello` carries.
///
/// A head is at most 17 bytes on the wire, so 8192 of them stay well inside a frame, which the 65,534 node
/// ids a mesh can issue would not. A node that holds more records names the first 8192 in the order of their
/// node ids, and the server sends it the others again, which costs bytes and nothing else: a head that is
/// missing says "send it", never "I have it".
pub const MAX_HELLO_RECORD_HEADS: usize = 8192;

/// The most bytes the `Update` message inside one frame may take: the frame, less the envelope's tag and the
/// three bytes of a length below 2^21.
const MAX_UPDATE_LEN: usize = MAX_FRAME_LEN - 4;

/// What a node holds, as `Heads` (DESIGN.md section 13.3): the serial and the hash of the roster it acts
/// on, and the `seq` of each record in force, at most [`MAX_HELLO_RECORD_HEADS`] of them.
///
/// While rosters of one serial disagree the hash is the lowest of them, the one the node acts on
/// (`TrustState::hash`); the client then sends the others to a server that names that hash (ISSUES #15).
/// A state without a roster says serial 0 and an empty hash.
pub fn heads(state: &TrustState) -> wire::Heads {
    let mut heads = roster_heads(state);
    heads.record_seqs = state
        .records()
        .take(MAX_HELLO_RECORD_HEADS)
        .map(|record| wire::RecordHead {
            node_id: u32::from(record.object().node_id()),
            seq: record.object().seq().get(),
        })
        .collect();
    heads.crl_number = state.crl_number().map(CrlNumber::get).unwrap_or(0);
    heads
}

/// The heads of the roster alone, as an enrolment stream sends them: a newcomer takes rosters and nothing
/// else (DESIGN.md section 4.2).
pub(crate) fn roster_heads(state: &TrustState) -> wire::Heads {
    wire::Heads {
        roster_serial: state.serial().map(Serial::get).unwrap_or(0),
        roster_hash: state.hash().map(Vec::from).unwrap_or_default(),
        record_seqs: Vec::new(),
        crl_number: 0,
    }
}

/// What one end of a stream believes the other end holds: what the other end's heads said, what was sent to
/// it since, and what it sent. The control client keeps one for its server, and a sync server one for its
/// client (DESIGN.md section 4.3): the reckoning is the same both ways.
///
/// The belief only ever grows. An object the other end refused is still counted as held, so it is not sent
/// again on this session; the next session starts from the other end's heads again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerHeld {
    /// Rosters below this serial are not sent: the other end is past them.
    floor: Serial,
    /// The rosters at or above the floor that the other end holds.
    rosters: BTreeSet<RosterHash>,
    /// The newest record the other end holds of each node.
    records: BTreeMap<NodeId, RecordSeq>,
    /// The newest freshness statement `(serial, time)` already sent per witness key id.
    freshness: BTreeMap<KeyId, (Serial, WallTime)>,
    /// The highest CRL number the other end holds.
    crl: CrlNumber,
}

impl PeerHeld {
    /// What the other end holds by its heads. A field at its default says nothing: serial 0 and an empty
    /// hash come from a node without a roster. A head that cannot be read (a node id out of range, a hash of
    /// the wrong length) is taken as absent, so the other end is sent more rather than less.
    pub(crate) fn from_heads(heads: Option<&wire::Heads>) -> Self {
        let Some(heads) = heads else {
            return Self {
                floor: Serial::from(0),
                rosters: BTreeSet::new(),
                records: BTreeMap::new(),
                freshness: BTreeMap::new(),
                crl: CrlNumber::from(0),
            };
        };
        let mut records = BTreeMap::new();
        for head in &heads.record_seqs {
            let Ok(node) = NodeId::try_from(head.node_id) else {
                continue;
            };
            let seq = RecordSeq::from(head.seq);
            records
                .entry(node)
                .and_modify(|held: &mut RecordSeq| *held = (*held).max(seq))
                .or_insert(seq);
        }
        Self {
            floor: Serial::from(heads.roster_serial),
            rosters: RosterHash::try_from(heads.roster_hash.as_slice())
                .into_iter()
                .collect(),
            records,
            freshness: BTreeMap::new(),
            crl: CrlNumber::from(heads.crl_number),
        }
    }

    /// The highest roster serial the other end holds: that of its heads, raised by every roster since counted
    /// as held.
    pub(crate) fn floor(&self) -> Serial {
        self.floor
    }

    /// The objects of `state` the other end lacks, which from now on count as held.
    ///
    /// A roster is sent when its serial is at least the other end's and it holds no roster with its hash:
    /// the successors, the rosters of the path a node that fell behind needs, and the other rosters of a
    /// serial the other end names with one hash. A record is sent when the other end holds none of its node
    /// or an older one. With `publish_own`, that node's own record comes back apart, for `PublishRecord`,
    /// which a server answers (decision-log row 93): a client names itself; a sync server names nobody and
    /// sends its own record in an `Update` like any other. An object whose signature is in `from_peer`
    /// arrived from the other end, which therefore holds it: it counts as held and is not sent back.
    /// Freshness statements are not sent: their heads are still open (ISSUES #6) and they are milestone 5.
    pub(crate) fn lacking(
        &mut self,
        state: &TrustState,
        publish_own: Option<NodeId>,
        from_peer: &BTreeSet<Vec<u8>>,
    ) -> Lacking {
        let mut lacking = Lacking::default();
        let floor = self.floor;
        for roster in state.rosters_since(floor) {
            let object = roster.object();
            if !self.rosters.insert(roster_hash(object)) {
                continue;
            }
            self.floor = self.floor.max(object.serial());
            push_unless_sent(&mut lacking.rosters, roster, from_peer);
        }
        for record in state.records() {
            let object = record.object();
            let (node, seq) = (object.node_id(), object.seq());
            if self.records.get(&node).is_some_and(|held| *held >= seq) {
                continue;
            }
            self.records.insert(node, seq);
            if publish_own == Some(node) {
                let wire = record.to_wire();
                lacking.own = (!from_peer.contains(&wire.sig)).then_some(wire);
            } else {
                push_unless_sent(&mut lacking.records, record, from_peer);
            }
        }
        for stmt in state.statements() {
            let object = stmt.object();
            let key_id = stmt.signer().key_id();
            let marker = (object.serial(), object.time());
            if self.freshness.get(&key_id).is_some_and(|held| *held >= marker) {
                continue;
            }
            self.freshness.insert(key_id, marker);
            push_unless_sent(&mut lacking.freshness, stmt, from_peer);
        }
        if let Some(crl) = state.crl() {
            let number = crl.object().crl_number();
            if number > self.crl {
                self.crl = number;
                push_unless_sent(&mut lacking.crls, crl, from_peer);
            }
        }
        lacking
    }
}

/// Appends the envelope of `object` to `list`, unless the other end sent it.
fn push_unless_sent<T: hopak_proto::signed::Validated>(
    list: &mut Vec<wire::Signed>,
    object: &Verified<T>,
    from_peer: &BTreeSet<Vec<u8>>,
) {
    let wire = object.to_wire();
    if !from_peer.contains(&wire.sig) {
        list.push(wire);
    }
}

/// What the other end lacks, in the order it is sent.
#[derive(Debug, Default)]
pub(crate) struct Lacking {
    /// Rosters, in rising order of serial.
    rosters: Vec<wire::Signed>,
    /// Records, in the order of their node ids: other nodes' records, and a sync server's own.
    records: Vec<wire::Signed>,
    /// Witness-signed freshness statements for the current roster.
    freshness: Vec<wire::Signed>,
    /// Authority-signed mesh CRLs.
    crls: Vec<wire::Signed>,
    /// The client's own record, for `PublishRecord`.
    own: Option<wire::Signed>,
}

/// Which list of `Update` a queued signed object belongs to.
#[derive(Clone, Copy)]
enum UpdateSlot {
    Roster,
    Record,
    Freshness,
    Crl,
}

impl Lacking {
    /// Whether there is nothing to send.
    pub(crate) fn is_empty(&self) -> bool {
        self.rosters.is_empty()
            && self.records.is_empty()
            && self.freshness.is_empty()
            && self.crls.is_empty()
            && self.own.is_none()
    }

    /// Appends the frames that carry it to `out`: as many `Update` frames as the limits of a frame need,
    /// rosters first in their order, then records, then freshness statements, then CRLs, and then the
    /// client's own record as `PublishRecord`. With `at_least_one`, an `Update` goes out even when no
    /// object does: a server's first answer to a `Hello` (decision-log row 102). Returns how many
    /// `Update` frames it wrote.
    ///
    /// # Errors
    ///
    /// What [`frame::encode`] refuses. Every object fits a frame of its own, so this shows a defect.
    pub(crate) fn encode(self, out: &mut Vec<u8>, at_least_one: bool) -> Result<u64, FrameError> {
        let mut frames = 0_u64;
        let mut update = wire::Update::default();
        let (mut objects, mut len) = (0_usize, 0_usize);
        let rosters = self.rosters.into_iter().map(|s| (UpdateSlot::Roster, s));
        let records = self.records.into_iter().map(|s| (UpdateSlot::Record, s));
        let freshness = self.freshness.into_iter().map(|s| (UpdateSlot::Freshness, s));
        let crls = self.crls.into_iter().map(|s| (UpdateSlot::Crl, s));
        for (slot, signed) in rosters.chain(records).chain(freshness).chain(crls) {
            let cost = element_len(&signed);
            if objects > 0 && (objects == MAX_UPDATE_OBJECTS || len.saturating_add(cost) > MAX_UPDATE_LEN) {
                frame::encode(&Envelope::from(Msg::Update(std::mem::take(&mut update))), out)?;
                frames = frames.saturating_add(1);
                (objects, len) = (0, 0);
            }
            match slot {
                UpdateSlot::Roster => update.roster_path.push(signed),
                UpdateSlot::Record => update.records.push(signed),
                UpdateSlot::Freshness => update.freshness.push(signed),
                UpdateSlot::Crl => update.crls.push(signed),
            }
            objects = objects.saturating_add(1);
            len = len.saturating_add(cost);
        }
        if objects > 0 || (at_least_one && frames == 0) {
            frame::encode(&Envelope::from(Msg::Update(update)), out)?;
            frames = frames.saturating_add(1);
        }
        if let Some(record) = self.own {
            let publish = wire::PublishRecord { record: Some(record) };
            frame::encode(&Envelope::from(Msg::PublishRecord(publish)), out)?;
        }
        Ok(frames)
    }
}

/// The bytes a `Signed` takes as an element of a list of `Update`: its tag, its length and itself.
///
/// It is the protobuf encoding of `Signed` (DESIGN.md section 13.1) counted by hand, because this crate does
/// not depend on prost; a unit test holds it to prost's count. Were it ever short, [`frame::encode`] would
/// refuse the frame and the session would close: never a frame over the limit, and never a panic.
fn element_len(signed: &wire::Signed) -> usize {
    let len = number_len(signed.kind)
        .saturating_add(bytes_len(&signed.payload))
        .saturating_add(bytes_len(&signed.key_id))
        .saturating_add(number_len(signed.alg))
        .saturating_add(bytes_len(&signed.sig));
    1_usize.saturating_add(varint_len(len)).saturating_add(len)
}

/// The bytes of a `uint32` field: nothing at its default, else a tag and a varint.
fn number_len(value: u32) -> usize {
    match value {
        0 => 0,
        value => 1_usize.saturating_add(varint_len(usize::try_from(value).unwrap_or(usize::MAX))),
    }
}

/// The bytes of a `bytes` field: nothing when empty, else a tag, a length and the bytes.
fn bytes_len(bytes: &[u8]) -> usize {
    match bytes.len() {
        0 => 0,
        len => 1_usize.saturating_add(varint_len(len)).saturating_add(len),
    }
}

/// The bytes of `value` as a varint: one for every seven bits, and at least one.
fn varint_len(value: usize) -> usize {
    let bits = usize::BITS.saturating_sub(value.leading_zeros()).max(1);
    usize::try_from(bits.div_ceil(7)).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(payload: usize, key_id: usize, sig: usize, kind: u32, alg: u32) -> wire::Signed {
        wire::Signed {
            kind,
            payload: vec![0xA5; payload],
            key_id: vec![0x11; key_id],
            alg,
            sig: vec![0x22; sig],
        }
    }

    #[test]
    fn the_counted_length_of_a_signed_is_what_the_encoder_writes() {
        let cases = [
            signed(0, 0, 0, 0, 0),
            signed(1, 8, 64, 1, 1),
            signed(127, 8, 64, 2, 1),
            signed(128, 8, 64, 3, 1),
            signed(16_383, 8, 64, 1, 1),
            signed(16_384, 8, 64, 1, 1),
            signed(131_072, 8, 64, 1, 1),
            signed(5, 0, 0, 300, 70_000),
        ];
        for case in cases {
            let update = wire::Update {
                roster_path: vec![case.clone()],
                ..Default::default()
            };
            let mut framed = Vec::new();
            frame::encode(&Envelope::from(Msg::Update(update)), &mut framed).expect("one object fits");
            // The frame is the 4-byte prefix, the envelope's tag and length, and the update's one element.
            let element = element_len(&case);
            let header = 4 + 1 + varint_len(element);
            assert_eq!(
                framed.len(),
                header + element,
                "{} payload bytes",
                case.payload.len()
            );
        }
    }

    #[test]
    fn a_varint_takes_one_byte_for_every_seven_bits() {
        let lens: Vec<usize> = [0, 1, 127, 128, 16_383, 16_384, 2_097_151, 2_097_152]
            .map(varint_len)
            .into();
        assert_eq!(lens, [1, 1, 1, 2, 2, 3, 3, 4]);
    }

    #[test]
    fn a_large_difference_is_split_by_bytes_and_by_count() {
        let big = || signed(131_072, 8, 64, 1, 1);
        let lacking = Lacking {
            rosters: vec![big(), big(), big()],
            records: (0..=MAX_UPDATE_OBJECTS)
                .map(|_| signed(10, 8, 64, 2, 1))
                .collect(),
            freshness: Vec::new(),
            crls: Vec::new(),
            own: None,
        };
        let mut out = Vec::new();
        let frames = lacking.encode(&mut out, true).expect("every frame fits");
        // Two rosters of 128 KiB are more than a frame: each goes alone, the third shares its frame with the
        // first records, and the records that do not fit 1024 objects follow.
        assert_eq!(frames, 4);
        let mut decoder = frame::FrameDecoder::new();
        let mut input = out.as_slice();
        let mut counts = Vec::new();
        while let Some(body) = decoder.next_frame(&mut input).expect("frames within the limit") {
            assert!(body.len() <= MAX_FRAME_LEN);
            let Msg::Update(update) = frame::decode_envelope(&body).expect("a valid update") else {
                panic!("only updates are written");
            };
            counts.push((update.roster_path.len(), update.records.len()));
        }
        assert_eq!(counts, [(1, 0), (1, 0), (1, 1023), (0, 2)]);
    }

    #[test]
    fn nothing_lacking_is_one_empty_update_only_when_one_is_asked_for() {
        let mut out = Vec::new();
        assert_eq!(Lacking::default().encode(&mut out, false).unwrap(), 0);
        assert_eq!(out, Vec::<u8>::new());
        assert_eq!(Lacking::default().encode(&mut out, true).unwrap(), 1);
        let body = frame::FrameDecoder::new()
            .next_frame(&mut out.as_slice())
            .unwrap()
            .unwrap();
        assert_eq!(
            frame::decode_envelope(&body).unwrap(),
            Msg::Update(wire::Update::default())
        );
        // With objects, asking for one changes nothing.
        let one = Lacking {
            records: vec![signed(10, 8, 64, 2, 1)],
            ..Lacking::default()
        };
        let (mut asked, mut plain) = (Vec::new(), Vec::new());
        assert_eq!(one.encode(&mut asked, true).unwrap(), 1);
        let again = Lacking {
            records: vec![signed(10, 8, 64, 2, 1)],
            ..Lacking::default()
        };
        assert_eq!(again.encode(&mut plain, false).unwrap(), 1);
        assert_eq!(asked, plain);
    }
}
