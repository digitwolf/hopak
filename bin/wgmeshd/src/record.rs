//! The node's own record (DESIGN.md sections 3.2 and 13.2): its WireGuard keys and ports, signed by its
//! identity key, valid for 90 days and signed again every 7.

use wgmesh_proto::signed::encode_payload;
use wgmesh_proto::{MeshId, NodeId, NodeRecord, RecordSeq, ValidationError, WallTime, wire};
use wgmesh_trust::Signed;

use crate::state::NodeKeys;

/// The capability of this version (DESIGN.md section 13.2).
pub const CAP: u32 = 1;
/// How long a record holds: 90 days, the most a record may claim.
pub const VALIDITY_S: u64 = 90 * 86_400;
/// How old a record may be before the agent signs a new one: 7 days.
pub const RESIGN_AFTER_S: u64 = 7 * 86_400;

/// The UDP ports of the node's two devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// The port of `wgm0`.
    pub wg: u16,
    /// The port of `wgm-gw0`.
    pub gw: u16,
}

impl Default for Ports {
    /// 51821 and 51820, the defaults of DESIGN.md section 13.2.
    fn default() -> Self {
        Self {
            wg: 51_821,
            gw: 51_820,
        }
    }
}

/// Signs a new record of node `node` of mesh `mesh` at `now`.
///
/// Its `seq` is the larger of `now` and one more than `last`, the `seq` of the record the node holds, so it
/// rises even when the clock went back or a backup was restored (section 3.2). Every node of version one
/// records the gateway key and port; local endpoints are not published in M1.
///
/// # Errors
///
/// A [`ValidationError`] for a record that breaks a rule of section 13.2, which only a port of 0 does.
pub fn sign(
    keys: &NodeKeys,
    mesh: MeshId,
    node: NodeId,
    ports: Ports,
    last: Option<RecordSeq>,
    now: WallTime,
) -> Result<Signed<NodeRecord>, ValidationError> {
    let issued_at = now.as_secs();
    let after_last = last.map_or(0, |last| last.get().saturating_add(1));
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
        local_endpoints: Vec::new(),
        issued_at,
        not_after: issued_at.saturating_add(VALIDITY_S),
        next_wg_pub: Vec::new(),
    };
    let record = NodeRecord::from_payload(encode_payload(&message)?)?;
    Ok(keys.identity.sign(&record))
}

/// Whether the node must sign a new record at `now`: it holds none, the one it holds is 7 days old or more,
/// or it names keys or ports the node no longer has.
pub fn needs_new(held: Option<&NodeRecord>, keys: &NodeKeys, ports: Ports, now: WallTime) -> bool {
    let Some(record) = held else {
        return true;
    };
    let gateway = record.gateway();
    let stale = now
        .secs_since(record.issued_at())
        .is_some_and(|age| age >= RESIGN_AFTER_S);
    stale
        || record.wg_key() != keys.mesh.public_key()
        || record.wg_port() != ports.wg
        || gateway.map(|gateway| gateway.key()) != Some(keys.gateway.public_key())
        || gateway.map(|gateway| gateway.port()) != Some(ports.gw)
}

#[cfg(test)]
mod tests {
    use wgmesh_trust::{IdentitySecretKey, WgSecretKey};

    use super::*;

    fn keys() -> NodeKeys {
        NodeKeys {
            identity: IdentitySecretKey::from_bytes(&[0xB1; 32]),
            mesh: WgSecretKey::from_bytes(&[0xC1; 32]),
            gateway: WgSecretKey::from_bytes(&[0xC2; 32]),
        }
    }

    const T0: u64 = 1_800_000_000;

    fn record(last: Option<u64>, now: u64) -> NodeRecord {
        let mesh = MeshId::from_bytes([0x4D; 32]);
        let signed = sign(
            &keys(),
            mesh,
            NodeId::MIN,
            Ports::default(),
            last.map(RecordSeq::from),
            WallTime::from(now),
        )
        .unwrap();
        signed
            .verify(mesh, keys().identity.public_key())
            .unwrap()
            .object()
            .clone()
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
        assert!(needs_new(None, &keys(), Ports::default(), at(T0)));
        assert!(!needs_new(
            Some(&held),
            &keys(),
            Ports::default(),
            at(T0 + RESIGN_AFTER_S - 1)
        ));
        assert!(needs_new(
            Some(&held),
            &keys(),
            Ports::default(),
            at(T0 + RESIGN_AFTER_S)
        ));
        let moved = Ports {
            wg: 51_821,
            gw: 40_000,
        };
        assert!(needs_new(Some(&held), &keys(), moved, at(T0)));
        let mut other = keys();
        other.gateway = WgSecretKey::from_bytes(&[0xC3; 32]);
        assert!(needs_new(Some(&held), &other, Ports::default(), at(T0)));
    }
}
