//! Witness freshness statements and staleness tracking (DESIGN.md section 10.3).
//!
//! A member holding the [`Roles::WITNESS`] role signs a [`FreshnessStmt`] naming the roster in force
//! (`serial`, `roster_hash`, `time`) once every [`WITNESS_INTERVAL_S`] seconds (hourly) and immediately
//! whenever a new roster is applied. Every node evaluates [`TrustState::freshness`] against its wall clock
//! to report `Fresh` / `Stale` in `status` and enforce `warn` / `enforce` policy mode from the signed
//! roster.

use hopak_proto::signed::encode_payload;
use hopak_proto::{
    CrlNumber, FreshnessMode, FreshnessStmt, MeshId, NodeId, Roles, RosterHash, Serial, ValidationError,
    WallTime, wire,
};
use hopak_trust::{FreshnessVerdict, Signed, TrustState, Verified};

use crate::state::NodeKeys;

/// How often a witness signs a new [`FreshnessStmt`] for the roster in force: hourly (DESIGN.md §10.3).
pub const WITNESS_INTERVAL_S: u64 = 3_600;

/// Returns whether `me` holds the [`Roles::WITNESS`] role in the roster currently in force.
pub fn is_witness(state: &TrustState, me: NodeId) -> bool {
    state
        .member(me)
        .is_some_and(|member| member.roles().contains(Roles::WITNESS))
}

/// Returns the freshness statement currently held in `state` that was signed by `me`, if any.
pub fn own_statement(state: &TrustState, me: NodeId) -> Option<&Verified<FreshnessStmt>> {
    let key = state.member(me)?.identity_key();
    state.statements().find(|stmt| stmt.signer() == key)
}

/// Returns whether a witness node `me` should sign a fresh [`FreshnessStmt`] at `now`: immediately when no
/// statement for the current roster is held, and every [`WITNESS_INTERVAL_S`] seconds thereafter.
pub fn needs_new(state: &TrustState, me: NodeId, now: WallTime) -> bool {
    if !is_witness(state, me) || state.roster().is_none() || state.hash().is_none() {
        return false;
    }
    match own_statement(state, me) {
        None => true,
        Some(stmt) => now
            .secs_since(stmt.object().time())
            .is_some_and(|age| age >= WITNESS_INTERVAL_S),
    }
}

/// Returns the wall-clock time at which `me` next needs to sign a freshness statement, if it is a witness
/// that already holds one for the current roster.
pub fn next_due(state: &TrustState, me: NodeId) -> Option<WallTime> {
    if !is_witness(state, me) || state.roster().is_none() || state.hash().is_none() {
        return None;
    }
    own_statement(state, me).and_then(|stmt| stmt.object().time().checked_add_secs(WITNESS_INTERVAL_S))
}

/// Signs a [`FreshnessStmt`] for `(mesh, serial, roster_hash, crl_number)` at `now` with this node's
/// identity key.
///
/// # Errors
///
/// [`ValidationError`] if encoding or validation of the statement fails.
pub fn sign(
    keys: &NodeKeys,
    mesh: MeshId,
    serial: Serial,
    roster_hash: RosterHash,
    crl_number: Option<CrlNumber>,
    now: WallTime,
) -> Result<Signed<FreshnessStmt>, ValidationError> {
    let message = wire::FreshnessStmt {
        mesh_id: mesh.into(),
        serial: serial.get(),
        roster_hash: roster_hash.into(),
        time: now.as_secs(),
        crl_number: crl_number.map(CrlNumber::get).unwrap_or(0),
    };
    let stmt = FreshnessStmt::from_payload(encode_payload(&message)?)?;
    Ok(keys.identity.sign(&stmt))
}

/// Coarse staleness label for `status` JSON (`Fresh` or `Stale`).
pub(crate) const fn verdict_state(verdict: FreshnessVerdict) -> &'static str {
    match verdict {
        FreshnessVerdict::Fresh => "Fresh",
        FreshnessVerdict::Stale | FreshnessVerdict::CutDown => "Stale",
    }
}

/// Detailed [`FreshnessVerdict`] name for `status` JSON (`fresh`, `stale`, `cut_down`).
pub(crate) const fn verdict_detail(verdict: FreshnessVerdict) -> &'static str {
    match verdict {
        FreshnessVerdict::Fresh => "fresh",
        FreshnessVerdict::Stale => "stale",
        FreshnessVerdict::CutDown => "cut_down",
    }
}

/// Policy mode name for `status` JSON (`warn` or `enforce`).
pub(crate) const fn mode_label(mode: FreshnessMode) -> &'static str {
    match mode {
        FreshnessMode::Warn => "warn",
        FreshnessMode::Enforce => "enforce",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::tests::{T0, apply_roster, empty, identity, mesh, node};
    use hopak_trust::WgSecretKey;

    fn keys(id: u8) -> NodeKeys {
        NodeKeys {
            identity: identity(id),
            mesh: WgSecretKey::from_bytes(&[0xC0 + id; 32]),
            gateway: WgSecretKey::from_bytes(&[0xD0 + id; 32]),
        }
    }

    #[test]
    fn a_witness_signs_immediately_for_a_new_roster_and_then_hourly() {
        let mut state = empty();
        apply_roster(&mut state, 1, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
        let t0 = WallTime::from(T0 + 100);
        // Node 1 is a witness; node 3 is not.
        assert!(is_witness(&state, node(1)));
        assert!(!is_witness(&state, node(3)));
        assert!(needs_new(&state, node(1), t0));
        assert!(!needs_new(&state, node(3), t0));

        let serial = state.serial().unwrap();
        let hash = state.hash().unwrap();
        let signed = sign(&keys(1), mesh(), serial, hash, Some(CrlNumber::from(7)), t0).unwrap();
        let applied = state.apply_freshness_at(signed, t0).unwrap();
        assert!(applied.is_changed());
        assert_eq!(own_statement(&state, node(1)).unwrap().object().time(), t0);
        assert_eq!(
            own_statement(&state, node(1)).unwrap().object().crl_number(),
            Some(CrlNumber::from(7))
        );

        // Not due again before an hour has elapsed.
        assert!(!needs_new(
            &state,
            node(1),
            t0.checked_add_secs(WITNESS_INTERVAL_S - 1).unwrap()
        ));
        assert!(needs_new(
            &state,
            node(1),
            t0.checked_add_secs(WITNESS_INTERVAL_S).unwrap()
        ));
        assert_eq!(next_due(&state, node(1)), t0.checked_add_secs(WITNESS_INTERVAL_S));

        // Applying a new roster clears old statements, so the witness signs at once again.
        apply_roster(&mut state, 2, &[(1, Roles::ALL, &[]), (3, Roles::NONE, &[])]);
        assert!(own_statement(&state, node(1)).is_none());
        assert!(needs_new(&state, node(1), t0.checked_add_secs(10).unwrap()));
    }
}
