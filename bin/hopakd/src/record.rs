//! The node's own record (DESIGN.md sections 3.2 and 13.2): its WireGuard keys and ports, and on a relay, a
//! gateway or the coordinator host its local endpoints, signed by its identity key, valid for 90 days and
//! signed again every 7.

use std::net::SocketAddr;
use std::time::Duration;

use hopak_core::{BackendKind, DEFAULT_GW_QUIC_PORT, DEFAULT_QUIC_PORT};
use hopak_proto::signed::encode_payload;
use hopak_proto::{
    MeshId, NodeId, NodeRecord, QuicSpkiCommit, RecordSeq, ValidationError, WallTime, WgPublicKey, wire,
};
use hopak_trust::Signed;

use crate::state::NodeKeys;

/// The capability of this version (DESIGN.md section 13.2): 4, supporting Home Edge Shield
/// (`Roles::EXIT` / `Roles::EDGE` and `Member.allowed_exits`, section 5.10, row 166), prepared devices
/// (3, row 162), and spoke internet exits (2, row 138). An agent whose record holds another signs a new
/// one ([`needs_new`]).
pub const CAP: u32 = 4;
/// How long a record holds: 90 days, the most a record may claim.
pub const VALIDITY_S: u64 = 90 * 86_400;
/// How old a record may be before the agent signs a new one: 7 days.
pub const RESIGN_AFTER_S: u64 = 7 * 86_400;
/// How long the scans of the interfaces must have shown a changed set of local endpoints, and how old the
/// record must be, before the change makes the agent sign another: a minute, so that an interface whose
/// addresses come and go costs at most one record a minute, and a scan taken before the network came up
/// at boot withdraws nothing it does not confirm a minute later.
pub const ENDPOINTS_SETTLE_S: u64 = 60;

/// The UDP ports of the node's mesh, spoke-gateway, and post-quantum QUIC devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// The WireGuard UDP port of `hpk0` (`51821` by default).
    pub wg: u16,
    /// The WireGuard UDP port of `hpk-gw0` (`51820` by default).
    pub gw: u16,
    /// The dedicated post-quantum QUIC UDP port of `hpk0` (`51822` by default), kept separate from
    /// [`Self::wg`] so WireGuard and QUIC never share a socket.
    pub quic: u16,
    /// The dedicated post-quantum QUIC UDP port of `hpk-gw0` (`51823` by default), kept separate from
    /// [`Self::gw`] so WireGuard spokes and PQC QUIC spokes never share a socket.
    pub gw_quic: u16,
}

impl Ports {
    /// Returns the UDP port bound by `hpk0` for `backend`.
    pub const fn mesh_port(self, backend: BackendKind) -> u16 {
        match backend {
            BackendKind::Kernel => self.wg,
            BackendKind::Quinn => self.quic,
        }
    }

    /// Returns the UDP port bound by `hpk-gw0` for `backend`.
    pub const fn gateway_port(self, backend: BackendKind) -> u16 {
        match backend {
            BackendKind::Kernel => self.gw,
            BackendKind::Quinn => self.gw_quic,
        }
    }

    /// Returns a [`Ports`] whose `wg` slot carries the active mesh port advertised in `NodeRecord`.
    #[must_use]
    pub const fn advertised(self, backend: BackendKind) -> Self {
        Self {
            wg: self.mesh_port(backend),
            gw: self.gw,
            quic: self.quic,
            gw_quic: self.gw_quic,
        }
    }
}

impl Default for Ports {
    /// `51821` (`wg`), `51820` (`gw`), `51822` (`quic`), and `51823` (`gw_quic`).
    fn default() -> Self {
        Self {
            wg: 51_821,
            gw: 51_820,
            quic: DEFAULT_QUIC_PORT,
            gw_quic: DEFAULT_GW_QUIC_PORT,
        }
    }
}

/// Signs a new record of node `node` of mesh `mesh` at `now`, which publishes `local_endpoints`.
///
/// Its `seq` is the larger of `now` and one more than `last`, the `seq` of the record the node holds, so it
/// rises even when the clock went back or a backup was restored (section 3.2). Every node of version one
/// records the gateway key and port, whatever its roles (decision-log row 105). A relay, a gateway or the
/// coordinator host publishes its interface addresses as `local_endpoints`; every other node passes none.
///
/// # Errors
///
/// A [`ValidationError`] for a record that breaks a rule of section 13.2: a port of 0, or more than
/// [`MAX_ENDPOINTS`](hopak_proto::MAX_ENDPOINTS) endpoints.
pub fn sign(
    keys: &NodeKeys,
    mesh: MeshId,
    node: NodeId,
    ports: Ports,
    local_endpoints: &[SocketAddr],
    last: Option<RecordSeq>,
    now: WallTime,
) -> Result<Signed<NodeRecord>, ValidationError> {
    sign_with_lifecycle(
        keys,
        mesh,
        node,
        ports,
        local_endpoints,
        last,
        now,
        Some(now),
        None,
        None,
        None,
    )
}

/// Signs a new record with explicit `key_issued_at` (for 90-day rotation / 360-day expiry tracking),
/// optional `next_wg_pub` (for two-phase key rotation), optional `quic_spki_commit` (`hpk0`), and
/// optional `gw_quic_spki_commit` (`hpk-gw0` spoke gateway) (`CRYPTO-02` Roster-anchored `ML-DSA` SPKI
/// commitments).
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors NodeRecord's distinct cryptographic and lifecycle fields"
)]
pub fn sign_with_lifecycle(
    keys: &NodeKeys,
    mesh: MeshId,
    node: NodeId,
    ports: Ports,
    local_endpoints: &[SocketAddr],
    last: Option<RecordSeq>,
    now: WallTime,
    key_issued_at: Option<WallTime>,
    next_wg_pub: Option<WgPublicKey>,
    quic_spki_commit: Option<QuicSpkiCommit>,
    gw_quic_spki_commit: Option<QuicSpkiCommit>,
) -> Result<Signed<NodeRecord>, ValidationError> {
    let issued_at = now.as_secs();
    let after_last = last.map(|last| last.get().saturating_add(1)).unwrap_or(0);
    // Clamp key_issued_at <= issued_at so clock skew backward never violates Rule::KeyIssuedAfterRecord.
    let key_issued = key_issued_at.map(|t| t.as_secs().min(issued_at)).unwrap_or(0);
    let message = wire::NodeRecord {
        mesh_id: mesh.into(),
        node_id: node.into(),
        seq: issued_at.max(after_last),
        wg_pub: keys.mesh.public_key().into(),
        gw_pub: keys.gateway.public_key().into(),
        wg_port: ports.wg.into(),
        gw_port: ports.gw.into(),
        cap: CAP,
        features: 0,
        local_endpoints: local_endpoints.iter().map(ToString::to_string).collect(),
        issued_at,
        not_after: issued_at.saturating_add(VALIDITY_S),
        next_wg_pub: next_wg_pub.map(Vec::from).unwrap_or_default(),
        key_issued_at: key_issued,
        quic_spki_commit: quic_spki_commit
            .map(|commit| commit.as_bytes().to_vec())
            .unwrap_or_default(),
        gw_quic_spki_commit: gw_quic_spki_commit
            .map(|commit| commit.as_bytes().to_vec())
            .unwrap_or_default(),
    };
    let record = NodeRecord::from_payload(encode_payload(&message)?)?;
    Ok(keys.identity.sign(&record))
}

/// How soon a change of the local endpoints is signed (see [`needs_new`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointPace {
    /// The roles in force just changed whether the node publishes local endpoints: a new relay or gateway
    /// can be reached as soon as its roster is in force, and one that lost the role stops naming them.
    AtOnce,
    /// Anything else, an interface address that came or went among it: the change waits until the scans
    /// have shown the set for `seen_for` [`ENDPOINTS_SETTLE_S`] and the record is that old.
    Settled {
        /// How long the scans have shown the set, on the driver's monotonic clock.
        seen_for: Duration,
    },
}

/// Whether the node must sign a new record at `now`, when it should publish `local_endpoints`: it holds
/// none, the one it holds is 7 days old or more, it names keys or ports the node no longer has or a
/// capability other than [`CAP`], as after an upgrade or a rollback (section 13.2, row 138), or it publishes
/// other local endpoints, at the `pace` the cause of the change allows.
///
/// `local_endpoints` is in the order [`sign`] writes, as the agent computes it. A caller that does not know
/// the set, because no scan of the interfaces has succeeded, passes the set the record publishes.
pub fn needs_new(
    held: Option<&NodeRecord>,
    keys: &NodeKeys,
    ports: Ports,
    local_endpoints: &[SocketAddr],
    pace: EndpointPace,
    now: WallTime,
) -> bool {
    needs_new_with_next(held, keys, ports, local_endpoints, pace, now, None, None, None)
}

/// Like [`needs_new`], also checking whether `next_wg_pub`, `quic_spki_commit`, or
/// `gw_quic_spki_commit` changed.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors NodeRecord's distinct cryptographic and lifecycle fields"
)]
pub fn needs_new_with_next(
    held: Option<&NodeRecord>,
    keys: &NodeKeys,
    ports: Ports,
    local_endpoints: &[SocketAddr],
    pace: EndpointPace,
    now: WallTime,
    next_wg_pub: Option<WgPublicKey>,
    quic_spki_commit: Option<QuicSpkiCommit>,
    gw_quic_spki_commit: Option<QuicSpkiCommit>,
) -> bool {
    let Some(record) = held else {
        return true;
    };
    let gateway = record.gateway();
    let age = now.secs_since(record.issued_at());
    let stale = age.is_some_and(|age| age >= RESIGN_AFTER_S);
    let published = record.local_endpoints();
    let endpoints_moved = endpoints_to_sign(held, local_endpoints, pace, now) != published;
    stale
        || endpoints_moved
        || record.cap() != CAP
        || record.wg_key() != keys.mesh.public_key()
        || record.next_wg_key() != next_wg_pub
        || record.quic_spki_commit() != quic_spki_commit
        || record.gw_quic_spki_commit() != gw_quic_spki_commit
        || record.wg_port() != ports.wg
        || gateway.map(|gateway| gateway.key()) != Some(keys.gateway.public_key())
        || gateway.map(|gateway| gateway.port()) != Some(ports.gw)
}

/// The local endpoints a new record of the node publishes at `now`, whatever makes it sign one: `wanted`
/// when the `pace` lets a change of them through, or there is no record yet, and otherwise what `held`
/// publishes. A record signed for its age, a key or a port therefore carries no set the scans have not
/// confirmed, such as the empty one of a boot before the network came up.
pub fn endpoints_to_sign<'a>(
    held: Option<&'a NodeRecord>,
    wanted: &'a [SocketAddr],
    pace: EndpointPace,
    now: WallTime,
) -> &'a [SocketAddr] {
    let Some(record) = held else {
        return wanted;
    };
    let may_change = match pace {
        EndpointPace::AtOnce => true,
        EndpointPace::Settled { seen_for } => {
            let age = now.secs_since(record.issued_at());
            seen_for >= Duration::from_secs(ENDPOINTS_SETTLE_S)
                && age.is_some_and(|age| age >= ENDPOINTS_SETTLE_S)
        }
    };
    if may_change {
        wanted
    } else {
        record.local_endpoints()
    }
}

#[cfg(test)]
mod tests {
    use hopak_trust::{IdentitySecretKey, WgSecretKey};

    use super::*;

    fn keys() -> NodeKeys {
        NodeKeys {
            identity: IdentitySecretKey::from_bytes(&[0xB1; 32]),
            mesh: WgSecretKey::from_bytes(&[0xC1; 32]),
            gateway: WgSecretKey::from_bytes(&[0xC2; 32]),
        }
    }

    const T0: u64 = 1_800_000_000;

    fn mesh() -> MeshId {
        MeshId::from_bytes([0x4D; 32])
    }

    fn signed(endpoints: &[SocketAddr], last: Option<u64>, now: u64) -> NodeRecord {
        let signed = sign(
            &keys(),
            mesh(),
            NodeId::MIN,
            Ports::default(),
            endpoints,
            last.map(RecordSeq::from),
            WallTime::from(now),
        )
        .unwrap();
        signed
            .verify(mesh(), keys().identity.public_key())
            .unwrap()
            .object()
            .clone()
    }

    fn record(last: Option<u64>, now: u64) -> NodeRecord {
        signed(&[], last, now)
    }

    fn endpoints(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn the_seq_rises_above_the_last_even_when_the_clock_went_back() {
        assert_eq!(record(None, T0).seq().get(), T0);
        assert_eq!(record(Some(T0 + 500), T0).seq().get(), T0 + 501);
        assert_eq!(record(Some(T0 - 500), T0).seq().get(), T0);
        let held = record(None, T0);
        assert_eq!(
            held.not_after().as_secs() - held.issued_at().as_secs(),
            VALIDITY_S
        );
        assert_eq!(held.wg_port(), 51_821);
        assert_eq!(held.gateway().map(|gateway| gateway.port()), Some(51_820));
    }

    #[test]
    fn a_record_is_signed_again_after_7_days_or_when_a_key_or_port_changed() {
        let held = record(None, T0);
        let at = |secs| WallTime::from(secs);
        let none = &[];
        let pace = EndpointPace::Settled {
            seen_for: Duration::ZERO,
        };
        assert!(needs_new(None, &keys(), Ports::default(), none, pace, at(T0)));
        assert!(!needs_new(
            Some(&held),
            &keys(),
            Ports::default(),
            none,
            pace,
            at(T0 + RESIGN_AFTER_S - 1)
        ));
        assert!(needs_new(
            Some(&held),
            &keys(),
            Ports::default(),
            none,
            pace,
            at(T0 + RESIGN_AFTER_S)
        ));
        let moved = Ports {
            wg: 51_821,
            gw: 40_000,
            ..Ports::default()
        };
        assert!(needs_new(Some(&held), &keys(), moved, none, pace, at(T0)));
        let mut other = keys();
        other.gateway = WgSecretKey::from_bytes(&[0xC3; 32]);
        assert!(needs_new(
            Some(&held),
            &other,
            Ports::default(),
            none,
            pace,
            at(T0)
        ));
    }

    #[test]
    fn local_endpoints_are_signed_in_the_spelling_section_13_2_reads_back() {
        let list = endpoints(&["192.0.2.1:51821", "[2001:db8::1]:51821", "[fd00::7]:51821"]);
        let held = signed(&list, None, T0);
        assert_eq!(held.local_endpoints(), list.as_slice());
    }

    #[test]
    fn a_changed_set_of_local_endpoints_is_signed_once_seen_for_a_minute_on_a_record_a_minute_old() {
        let at = |secs| WallTime::from(secs);
        let seen = |secs| EndpointPace::Settled {
            seen_for: Duration::from_secs(secs),
        };
        let settle = ENDPOINTS_SETTLE_S;
        let ports = Ports::default();
        let first = endpoints(&["192.0.2.1:51821"]);
        let second = endpoints(&["192.0.2.1:51821", "198.51.100.4:51821"]);
        let held = signed(&first, None, T0);

        // The same set: nothing to sign, however often and however long it is asked.
        let late = at(T0 + 3_600);
        assert!(!needs_new(Some(&held), &keys(), ports, &first, seen(3_600), late));
        // Another set, the empty one of a scan before the network came up among them, waits until the scans
        // have shown it for a minute and the record is a minute old.
        for wanted in [&second[..], &[]] {
            let ask = |pace, now| needs_new(Some(&held), &keys(), ports, wanted, pace, now);
            assert!(!ask(seen(0), at(T0)));
            assert!(!ask(seen(settle - 1), at(T0 + settle)), "seen for 59 s");
            assert!(!ask(seen(settle), at(T0 + settle - 1)), "a record 59 s old");
            // An agent that starts beside a record days old waits for the scans all the same.
            assert!(!ask(seen(0), at(T0 + 3 * 86_400)), "at start");
            assert!(ask(seen(settle), at(T0 + settle)));
        }
        // The first address of a node that publishes waits as well: an interface that flaps signs at most
        // once a minute.
        let bare = signed(&[], None, T0);
        assert!(!needs_new(
            Some(&bare),
            &keys(),
            ports,
            &first,
            seen(1),
            at(T0 + 1)
        ));
        // A clock that went back below the record's issue time is no age: the set waits.
        let back = at(T0 - 600);
        assert!(!needs_new(
            Some(&held),
            &keys(),
            ports,
            &second,
            seen(settle),
            back
        ));
    }

    #[test]
    fn a_record_signed_for_its_age_keeps_the_endpoints_the_scans_have_not_confirmed() {
        let at = |secs| WallTime::from(secs);
        let seen = |secs| EndpointPace::Settled {
            seen_for: Duration::from_secs(secs),
        };
        let ports = Ports::default();
        let lan = endpoints(&["192.0.2.1:51821"]);
        // A hub that was off for a week boots before its network is up: its record is due for its age, and
        // the first scan finds nothing.
        let held = signed(&lan, None, T0);
        let boot = at(T0 + RESIGN_AFTER_S);
        assert!(needs_new(Some(&held), &keys(), ports, &[], seen(0), boot));
        assert_eq!(endpoints_to_sign(Some(&held), &[], seen(0), boot), lan.as_slice());
        // Once the scans have shown the empty set for a minute, it is signed.
        assert_eq!(
            endpoints_to_sign(Some(&held), &[], seen(60), boot),
            [] as [SocketAddr; 0]
        );
        // A change of roles signs the scanned set at once, and a first record has nothing to keep.
        let pace = EndpointPace::AtOnce;
        assert_eq!(
            endpoints_to_sign(Some(&held), &[], pace, at(T0)),
            [] as [SocketAddr; 0]
        );
        assert_eq!(endpoints_to_sign(None, &lan, seen(0), at(T0)), lan.as_slice());
    }

    /// The record of [`keys`] with capability `cap` and the endpoints `lan`, issued at `T0`, as an agent of
    /// another version signed it.
    fn record_with_cap(cap: u32, lan: &[SocketAddr]) -> NodeRecord {
        let message = wire::NodeRecord {
            mesh_id: mesh().into(),
            node_id: NodeId::MIN.into(),
            seq: T0,
            wg_pub: keys().mesh.public_key().into(),
            gw_pub: keys().gateway.public_key().into(),
            wg_port: Ports::default().wg.into(),
            gw_port: Ports::default().gw.into(),
            cap,
            features: 0,
            local_endpoints: lan.iter().map(ToString::to_string).collect(),
            issued_at: T0,
            not_after: T0 + VALIDITY_S,
            next_wg_pub: Vec::new(),
            key_issued_at: T0,
            quic_spki_commit: Vec::new(),
            gw_quic_spki_commit: Vec::new(),
        };
        NodeRecord::from_payload(encode_payload(&message).unwrap()).unwrap()
    }

    /// An upgraded agent, and one rolled back, sign a record of their own capability at start, with the
    /// endpoints the old record publishes until the scans confirm others (DESIGN.md section 13.2, row 138).
    #[test]
    fn a_record_of_another_capability_is_signed_again_with_this_one_and_its_endpoints_kept() {
        assert_eq!(
            CAP, 4,
            "the capability of a node with Edge Shield + prepared devices + exit"
        );
        let at = WallTime::from(T0 + 1);
        let pace = EndpointPace::Settled {
            seen_for: Duration::ZERO,
        };
        let ports = Ports::default();
        let lan = endpoints(&["192.0.2.1:51821"]);
        // An older agent's capabilities, and a newer one's after a rollback.
        for cap in [1, 2, 3, 5] {
            let held = record_with_cap(cap, &lan);
            assert!(
                needs_new(Some(&held), &keys(), ports, &lan, pace, at),
                "cap {cap}"
            );
            // The scans found nothing yet: the new record keeps what the old one publishes.
            assert!(needs_new(Some(&held), &keys(), ports, &[], pace, at), "cap {cap}");
            assert_eq!(endpoints_to_sign(Some(&held), &[], pace, at), lan.as_slice());
        }
        let same = record_with_cap(CAP, &lan);
        assert!(!needs_new(Some(&same), &keys(), ports, &lan, pace, at));
        assert_eq!(signed(&lan, Some(T0), T0 + 1).cap(), CAP);
    }

    #[test]
    fn a_node_whose_roles_start_or_stop_its_publishing_signs_at_once() {
        let at = |secs| WallTime::from(secs);
        let (ports, pace) = (Ports::default(), EndpointPace::AtOnce);
        let lan = endpoints(&["192.0.2.1:51821"]);
        // Roles gained: the record signed at `init` publishes nothing, the roster makes the node a gateway.
        let bare = signed(&[], None, T0);
        assert!(needs_new(Some(&bare), &keys(), ports, &lan, pace, at(T0)));
        // Roles lost: the node publishes nothing any more.
        let publishing = signed(&lan, None, T0);
        assert!(needs_new(Some(&publishing), &keys(), ports, &[], pace, at(T0)));
        // Nothing to change is nothing to sign, at any pace.
        assert!(!needs_new(Some(&publishing), &keys(), ports, &lan, pace, at(T0)));
    }

    #[test]
    fn quic_spki_commit_is_signed_into_node_record_and_triggers_resign_when_changed() {
        let at = WallTime::from(T0);
        let pace = EndpointPace::Settled {
            seen_for: Duration::ZERO,
        };
        let commit_a = QuicSpkiCommit::from_bytes([0xAA; 32]);
        let commit_b = QuicSpkiCommit::from_bytes([0xBB; 32]);
        let gw_commit_a = QuicSpkiCommit::from_bytes([0xCC; 32]);
        let gw_commit_b = QuicSpkiCommit::from_bytes([0xDD; 32]);
        let signed = sign_with_lifecycle(
            &keys(),
            mesh(),
            NodeId::MIN,
            Ports::default(),
            &[],
            None,
            at,
            Some(at),
            None,
            Some(commit_a),
            Some(gw_commit_a),
        )
        .unwrap();
        let rec = signed
            .verify(mesh(), keys().identity.public_key())
            .unwrap()
            .object()
            .clone();
        assert_eq!(rec.quic_spki_commit(), Some(commit_a));
        assert_eq!(rec.gw_quic_spki_commit(), Some(gw_commit_a));
        assert!(!needs_new_with_next(
            Some(&rec),
            &keys(),
            Ports::default(),
            &[],
            pace,
            at,
            None,
            Some(commit_a),
            Some(gw_commit_a),
        ));
        assert!(needs_new_with_next(
            Some(&rec),
            &keys(),
            Ports::default(),
            &[],
            pace,
            at,
            None,
            Some(commit_b),
            Some(gw_commit_a),
        ));
        assert!(needs_new_with_next(
            Some(&rec),
            &keys(),
            Ports::default(),
            &[],
            pace,
            at,
            None,
            Some(commit_a),
            Some(gw_commit_b),
        ));
        assert!(needs_new_with_next(
            Some(&rec),
            &keys(),
            Ports::default(),
            &[],
            pace,
            at,
            None,
            None,
            Some(gw_commit_a),
        ));
    }
}
