//! Member key bundle, join-token summary, and enrolment bootstrap state machine (DESIGN.md sections 3.3,
//! 3.4, and 11.2).
//!
//! All secret material (`IdentitySecretKey`, `WgSecretKey`, `InviteSeed`, `CredentialSecretKey`) lives in
//! `hopak-trust` wiping types and prints fingerprints only in `Debug`. No secret ever crosses into
//! [`JoinTokenSummary`] or JSON status output.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use hopak_core::{DeviceId, DeviceSpec, IpNet, KEEPALIVE_S, PeerOp};
use hopak_proto::signed::encode_payload;
use hopak_proto::token::IntroducerEndpoint;
use hopak_proto::{
    JoinToken, KeyId, MeshId, NodeId, NodeRecord, Redemption, RosterHash, Serial, Ula, WallTime, WgPublicKey,
    wire,
};
use hopak_trust::{
    Anchor, CredentialSecretKey, EnrolFingerprint, IdentitySecretKey, InviteSeed, Signed, WgSecretKey,
};

use crate::error::EngineError;

/// Default device MTU used for the bootstrap enrolment tunnel before a roster is received (DESIGN.md
/// section 5.6: 1280 mesh MTU + 80 bytes for nested WireGuard).
pub const BOOTSTRAP_MTU: u16 = 1360;
/// Default member capability number announced in initial node records.
const INITIAL_CAP: u32 = 1;
/// Feature bit indicating a mobile node (`NodeRecord::FEATURE_MOBILE`).
const FEATURE_MOBILE: u32 = 1;

/// Secret keys owned by a mesh member engine.
///
/// Every key wipes itself on drop via `hopak-trust` (`ZeroizeOnDrop`). `Debug` prints fingerprints only.
pub struct MemberKeys {
    identity: IdentitySecretKey,
    mesh_wg: WgSecretKey,
}

impl MemberKeys {
    /// Creates a new key bundle from the member's long-lived identity key and mesh WireGuard key.
    pub fn new(identity: IdentitySecretKey, mesh_wg: WgSecretKey) -> Self {
        Self { identity, mesh_wg }
    }

    /// Returns a reference to the member's identity signing key.
    #[inline]
    pub fn identity(&self) -> &IdentitySecretKey {
        &self.identity
    }

    /// Returns a reference to the member's WireGuard private key.
    #[inline]
    pub fn mesh_wg(&self) -> &WgSecretKey {
        &self.mesh_wg
    }

    /// Returns the member's WireGuard public key.
    #[inline]
    pub fn mesh_wg_public(&self) -> WgPublicKey {
        self.mesh_wg.public_key()
    }

    /// Clones the mesh WireGuard private key bytes into a fresh wiping [`WgSecretKey`] for `DeviceSpec`.
    pub(crate) fn clone_mesh_wg(&self) -> WgSecretKey {
        WgSecretKey::from_bytes(self.mesh_wg.expose_bytes())
    }
}

impl fmt::Debug for MemberKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberKeys")
            .field("identity", &self.identity)
            .field("mesh_wg", &self.mesh_wg)
            .finish()
    }
}

/// Public, non-secret summary of a validated [`JoinToken`], safe for UI display and JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinTokenSummary {
    /// Mesh identifier.
    pub mesh_id: MeshId,
    /// Authority key identifier that signed the pinned roster.
    pub authority_key_id: KeyId,
    /// Pinned roster serial number.
    pub roster_serial: Serial,
    /// Pinned roster payload hash.
    pub roster_hash: RosterHash,
    /// Invited node id.
    pub node_id: NodeId,
    /// Introducer node id.
    pub introducer_node_id: NodeId,
    /// Number of introducer endpoints carried in the token.
    pub introducer_endpoint_count: usize,
    /// Coordinator host node id.
    pub coordinator_node_id: NodeId,
    /// Expiry timestamp (seconds since Unix epoch).
    pub not_after: WallTime,
    /// Whether this is a dial-out invitation.
    pub dial_out: bool,
}

impl JoinTokenSummary {
    /// Parses a join token text and extracts its non-secret public summary without retaining the seed.
    pub fn parse(token_text: &str) -> Result<Self, EngineError> {
        let token = JoinToken::from_str(token_text).map_err(|source| EngineError::InvalidToken { source })?;
        Ok(Self::from_token(&token))
    }

    /// Extracts the public summary from an already-validated [`JoinToken`].
    pub fn from_token(token: &JoinToken) -> Self {
        Self {
            mesh_id: token.mesh_id(),
            authority_key_id: token.authority().summary_key_id(),
            roster_serial: token.roster_serial(),
            roster_hash: token.roster_hash(),
            node_id: token.node_id(),
            introducer_node_id: token.introducer().node_id(),
            introducer_endpoint_count: token.introducer().endpoints().len(),
            coordinator_node_id: token.coordinator().node_id(),
            not_after: token.not_after(),
            dial_out: token.is_dial_out(),
        }
    }

    /// Renders this summary as a compact JSON object containing no secret fields.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "ok": true,
            "mesh_id": self.mesh_id.to_string(),
            "authority_key_id": self.authority_key_id.to_string(),
            "roster_serial": u64::from(self.roster_serial),
            "roster_hash": self.roster_hash.to_string(),
            "node_id": self.node_id.get(),
            "introducer_node_id": self.introducer_node_id.get(),
            "introducer_endpoint_count": self.introducer_endpoint_count,
            "coordinator_node_id": self.coordinator_node_id.get(),
            "not_after": u64::from(self.not_after),
            "dial_out": self.dial_out,
        })
        .to_string()
    }
}

/// Phase of the enrolment state machine (DESIGN.md section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolPhase {
    /// Bootstrap peer(s) ready; waiting for control-stream redemption and owner confirmation.
    AwaitingConfirmation,
    /// A verified roster now lists this node as a confirmed member with our identity key.
    Confirmed,
}

/// Enrolment bootstrap state derived from a [`JoinToken`] until the owner confirms membership.
pub struct EnrolmentState {
    mesh_id: MeshId,
    node_id: NodeId,
    anchor: Anchor,
    fingerprint: EnrolFingerprint,
    phase: EnrolPhase,
    not_after: WallTime,
    dial_out: bool,
    introducer_node: NodeId,
    introducer_wg: WgPublicKey,
    introducer_endpoint: Option<SocketAddr>,
    coordinator_node: NodeId,
    coordinator_wg: WgPublicKey,
    invite_seed: InviteSeed,
}

impl EnrolmentState {
    /// Validates a join token text at `wall_now`, derives its invite seed and [`EnrolFingerprint`], and
    /// prepares the bootstrap enrolment state.
    pub fn from_token_text(
        token_text: &str,
        keys: &MemberKeys,
        wall_now: WallTime,
    ) -> Result<Self, EngineError> {
        let token = JoinToken::from_str(token_text).map_err(|source| EngineError::InvalidToken { source })?;
        Self::from_token(&token, keys, wall_now)
    }

    /// Validates an already-parsed [`JoinToken`] at `wall_now` and prepares the bootstrap state.
    pub fn from_token(token: &JoinToken, keys: &MemberKeys, wall_now: WallTime) -> Result<Self, EngineError> {
        if token.is_expired(wall_now) {
            return Err(EngineError::TokenExpired {
                not_after: token.not_after(),
                now: wall_now,
            });
        }
        let mesh_id = token.mesh_id();
        let node_id = token.node_id();
        let invite_seed = InviteSeed::from_bytes(token.expose_invite_seed());
        // Verify key derivation succeeds eagerly so any failure surfaces at bootstrap creation.
        let _cred = invite_seed
            .credential_key(mesh_id, node_id)
            .map_err(|source| EngineError::KeyDerivation { source })?;
        let _wg = invite_seed
            .wg_key(mesh_id, node_id)
            .map_err(|source| EngineError::KeyDerivation { source })?;

        let introducer_endpoint = token.introducer().endpoints().iter().find_map(|ep| match ep {
            IntroducerEndpoint::Local(addr) => Some(*addr),
            IntroducerEndpoint::Static(endpoint) => endpoint.socket_addr(),
        });

        let fingerprint = EnrolFingerprint::of(mesh_id, node_id, &keys.identity().public_key());
        Ok(Self {
            mesh_id,
            node_id,
            anchor: Anchor::from_token(token),
            fingerprint,
            phase: EnrolPhase::AwaitingConfirmation,
            not_after: token.not_after(),
            dial_out: token.is_dial_out(),
            introducer_node: token.introducer().node_id(),
            introducer_wg: token.introducer().wg_key(),
            introducer_endpoint,
            coordinator_node: token.coordinator().node_id(),
            coordinator_wg: token.coordinator().wg_key(),
            invite_seed,
        })
    }

    /// Returns the trust anchor pinned by the join token.
    #[inline]
    pub fn anchor(&self) -> Anchor {
        self.anchor.clone()
    }

    /// Returns the mesh id from the token.
    #[inline]
    pub const fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// Returns the invited node id from the token.
    #[inline]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Returns the 128-bit enrolment fingerprint the owner compares out of band (DESIGN.md section 3.4).
    #[inline]
    pub const fn fingerprint(&self) -> EnrolFingerprint {
        self.fingerprint
    }

    /// Returns the current phase of enrolment.
    #[inline]
    pub const fn phase(&self) -> EnrolPhase {
        self.phase
    }

    /// Returns when the underlying invitation expires.
    #[inline]
    pub const fn not_after(&self) -> WallTime {
        self.not_after
    }

    /// Marks enrolment as confirmed once a verified roster lists this node as a member.
    pub(crate) fn mark_confirmed(&mut self) {
        self.phase = EnrolPhase::Confirmed;
    }

    /// Derives the invite credential signing key for hello auth and redemption signing.
    pub fn credential_key(&self) -> Result<CredentialSecretKey, EngineError> {
        self.invite_seed
            .credential_key(self.mesh_id, self.node_id)
            .map_err(|source| EngineError::KeyDerivation { source })
    }

    /// Derives the temporary invite WireGuard private key used until the member is confirmed.
    pub fn invite_wg_key(&self) -> Result<WgSecretKey, EngineError> {
        self.invite_seed
            .wg_key(self.mesh_id, self.node_id)
            .map_err(|source| EngineError::KeyDerivation { source })
    }

    /// Builds the bootstrap [`DeviceSpec`] carrying the derived invite WireGuard key.
    pub fn bootstrap_device_spec(&self, listen_port: u16) -> Result<DeviceSpec, EngineError> {
        Ok(DeviceSpec {
            device: DeviceId::Mesh,
            private_key: self.invite_wg_key()?,
            listen_port,
            mtu: BOOTSTRAP_MTU,
        })
    }

    /// Builds the bootstrap [`PeerOp::Upsert`] list for first contact with the introducer (and coordinator
    /// if distinct from the introducer, DESIGN.md section 3.4).
    pub fn bootstrap_peer_ops(&self) -> Vec<PeerOp> {
        let ula = Ula::from_mesh_id(&self.mesh_id);
        let keepalive_s = if self.dial_out { 0 } else { KEEPALIVE_S };
        let mut ops = Vec::new();
        if self.introducer_node == self.coordinator_node {
            let coord_v6 = IpNet::from(ula.app(self.coordinator_node));
            ops.push(PeerOp::Upsert {
                key: self.introducer_wg,
                psk: None,
                allowed_ips: vec![coord_v6],
                keepalive_s,
                initial_endpoint: self.introducer_endpoint,
            });
        } else {
            let mut intro_ips = vec![IpNet::from(ula.app(self.introducer_node))];
            if let Ok(prefix) = ula.transport_prefix(self.introducer_node)
                && let Ok(net) = IpNet::new(IpAddr::V6(prefix.network()), prefix.prefix_len())
            {
                intro_ips.push(net);
            }
            ops.push(PeerOp::Upsert {
                key: self.introducer_wg,
                psk: None,
                allowed_ips: intro_ips,
                keepalive_s,
                initial_endpoint: self.introducer_endpoint,
            });
            let coord_transport = ula
                .transport(self.introducer_node, self.coordinator_node)
                .ok()
                .map(|ip| SocketAddr::new(IpAddr::V6(ip), 51_821));
            ops.push(PeerOp::Upsert {
                key: self.coordinator_wg,
                psk: None,
                allowed_ips: vec![IpNet::from(ula.app(self.coordinator_node))],
                keepalive_s,
                initial_endpoint: coord_transport,
            });
        }
        ops
    }

    /// Builds and signs the [`Redemption`] and initial [`NodeRecord`] to submit on the enrolment stream.
    pub fn build_enrolment_objects(
        &self,
        keys: &MemberKeys,
        wg_port: u16,
        mobile: bool,
        wall_now: WallTime,
    ) -> Result<(Signed<Redemption>, Signed<NodeRecord>), EngineError> {
        let cred = self.credential_key()?;
        let wire_redemption = wire::Redemption {
            mesh_id: self.mesh_id.into(),
            node_id: self.node_id.into(),
            identity_pub: keys.identity().public_key().to_wire(),
            time: u64::from(wall_now),
        };
        let redemption_payload =
            encode_payload(&wire_redemption).map_err(|source| EngineError::EnrolObject {
                what: "redemption",
                source,
            })?;
        let redemption =
            Redemption::from_payload(redemption_payload).map_err(|source| EngineError::EnrolValidation {
                what: "redemption",
                source,
            })?;
        let signed_redemption = cred.sign(&redemption);

        let issued_at = u64::from(wall_now);
        let not_after = issued_at.saturating_add(NodeRecord::MAX_VALIDITY_SECS);
        let seq = issued_at.max(1);
        let wire_record = wire::NodeRecord {
            mesh_id: self.mesh_id.into(),
            node_id: self.node_id.into(),
            seq,
            wg_pub: keys.mesh_wg_public().into(),
            wg_port: u32::from(wg_port),
            cap: INITIAL_CAP,
            features: if mobile { FEATURE_MOBILE } else { 0 },
            issued_at,
            not_after,
            key_issued_at: issued_at,
            ..Default::default()
        };
        let record_payload = encode_payload(&wire_record).map_err(|source| EngineError::EnrolObject {
            what: "node record",
            source,
        })?;
        let record =
            NodeRecord::from_payload(record_payload).map_err(|source| EngineError::EnrolValidation {
                what: "node record",
                source,
            })?;
        let signed_record = keys.identity().sign(&record);

        Ok((signed_redemption, signed_record))
    }
}

impl fmt::Debug for EnrolmentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrolmentState")
            .field("mesh_id", &self.mesh_id)
            .field("node_id", &self.node_id)
            .field("fingerprint", &self.fingerprint)
            .field("phase", &self.phase)
            .field("not_after", &self.not_after)
            .field("dial_out", &self.dial_out)
            .field("invite_seed", &self.invite_seed)
            .finish_non_exhaustive()
    }
}
