//! Devices prepared on this gateway for the authority machine to sign (DESIGN.md section 9.1, shape 2;
//! decision-log rows 160 to 162).
//!
//! `hopak device prepare` on a gateway that holds no authority key makes the device's preshared key, and its
//! key pair unless the app made one, and hands the agent the preshared key with the device's public key. The
//! agent answers with the commitment the roster entry must carry, bound to that public key
//! ([`Psk::commit_to_key`]), and holds the preshared key in memory only. Once a verified roster in force
//! lists a spoke with that public key, this gateway and that commitment, the agent keeps the preshared key as
//! that spoke's, which installs it; the waiting command then prints the configuration.
//!
//! The rules, each with time as a value:
//!
//! - **Bounded.** At most [`MAX_PREPARED`] devices wait at once, each with its own name and public key,
//!   neither taken in the roster in force nor by another that waits.
//! - **Two deadlines.** A device waits at most [`PREPARE_TTL`] from its preparation. The waiting command
//!   looks every second, and each look holds the device for [`LEASE`] more; a command that is gone without
//!   cancelling, killed or cut off with its terminal, lets its device go when the lease runs out, so no
//!   preshared key outlives the command that would print it by more than the lease.
//! - **Matched by the roster alone.** Only an entry of the verified roster in force, through
//!   `TrustState::admit_spoke`, takes a waiting key: it names this gateway, has not lapsed, carries the
//!   device's public key and commits to the preshared key. An entry with that public key that fails one of
//!   those ends the wait, with the reason.
//! - **Told once.** An outcome, installed or gone, stays until the waiting command has looked, or for one
//!   lease; the preshared key of a device that is gone is wiped at once.
//!
//! Nothing here reads a clock or touches a file: the driver passes the instant and the wall time, and stores
//! the preshared keys this hands it.

use std::collections::BTreeMap;
use std::time::Duration;

use hopak_proto::{NodeId, NodeName, Roles, Serial, WallTime, WgPublicKey, wire};
use hopak_trust::{Psk, SpokeRefusal, TrustState, Verified};
use tokio::time::Instant;

use crate::error::PrepareRefusal;

/// How many devices may wait at once.
pub const MAX_PREPARED: usize = 4;
/// How long a device waits for its roster entry at most: as long as an invite is open by default (section
/// 3.3), time to reach the authority machine and type the passphrase.
pub const PREPARE_TTL: Duration = Duration::from_mins(15);
/// How long one look of the waiting command holds its device, and how long an outcome waits to be read.
pub const LEASE: Duration = Duration::from_secs(30);

/// `SpokePendingState.state` of a device that waits for its roster entry (DESIGN.md section 13.6).
pub const PENDING_WAITING: u32 = 1;
/// `SpokePendingState.state` of a device installed from its entry: its preshared key is a spoke's now.
pub const PENDING_INSTALLED: u32 = 2;
/// `SpokePendingState.state` of a device that is gone: cancelled, timed out, refused or never prepared here.
pub const PENDING_GONE: u32 = 3;

/// The devices prepared here.
#[derive(Debug, Default)]
pub(crate) struct Prepared {
    entries: BTreeMap<WgPublicKey, Entry>,
}

/// One prepared device.
#[derive(Debug)]
struct Entry {
    name: NodeName,
    /// When it was prepared, for `status`.
    at: WallTime,
    /// When it stops waiting.
    expires: Instant,
    /// When the waiting command's last look stops holding it, or when its outcome goes unread.
    lease: Instant,
    stage: Stage,
}

/// Where a prepared device stands.
#[derive(Debug)]
enum Stage {
    /// Waiting for its entry, with its preshared key.
    Waiting(Psk),
    /// Its entry came: the preshared key is the spoke's now.
    Installed {
        /// The entry's node id.
        node: NodeId,
        /// The roster that holds it.
        serial: Serial,
    },
    /// It will not be installed, for this reason; its preshared key is gone.
    Gone(String),
}

/// What a look of the waiting command finds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Look {
    /// Still waiting, for at most this long.
    Waiting {
        /// Until the device expires.
        expires_in: Duration,
    },
    /// Installed from the entry of node `node` in roster `serial`.
    Installed {
        /// The entry's node id.
        node: NodeId,
        /// The roster.
        serial: Serial,
    },
    /// Gone, for this reason.
    Gone(String),
}

/// A device whose entry came: the preshared key to keep for spoke `node`.
#[derive(Debug)]
pub(crate) struct Match {
    /// The device's public key, which names it here.
    pub(crate) key: WgPublicKey,
    /// Its name in the entry.
    pub(crate) name: NodeName,
    /// The entry's node id.
    pub(crate) node: NodeId,
    /// The preshared key.
    pub(crate) psk: Psk,
}

/// A device that stopped waiting by the clock, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Expired {
    /// Its name.
    pub(crate) name: NodeName,
    /// Whether its whole wait ran out; otherwise its waiting command stopped looking.
    pub(crate) timed_out: bool,
}

/// What `status` shows of a prepared device: no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedView {
    /// Its name.
    pub(crate) name: NodeName,
    /// Its public key.
    pub(crate) key: WgPublicKey,
    /// When it was prepared.
    pub(crate) at: WallTime,
    /// `waiting`, `installed` or `gone`.
    pub(crate) state: &'static str,
    /// Seconds until it expires, while it waits.
    pub(crate) expires_in_s: Option<u64>,
}

/// What the agent reads of a `SpokePrepare` request for gateway `me` under the roster in force of `state`
/// (DESIGN.md section 13.6): the device's name, its public key and its preshared key, or why it is refused.
/// The lengths come first, then [`check_roster`]. The request arrives on root's socket; whatever its bytes
/// decode to is refused or read, and never panics (the fuzz target `prepare` of `bin/hopakd/fuzz`).
///
/// # Errors
///
/// [`PrepareRefusal::Length`] for a key that is not 32 bytes long, else what [`check_roster`] refuses.
pub fn read_prepare(
    state: &TrustState,
    me: NodeId,
    request: &wire::SpokePrepare,
) -> Result<(NodeName, WgPublicKey, Psk), PrepareRefusal> {
    let key = public_key(&request.wg_pub)?;
    let psk = Psk::try_from(request.psk.as_slice()).map_err(|_err| PrepareRefusal::Length {
        what: "a preshared key",
        len: request.psk.len(),
    })?;
    let name = check_roster(state, me, &request.name, key)?;
    Ok((name, key, psk))
}

/// The public key a `SpokePending` request names (DESIGN.md section 13.6).
///
/// # Errors
///
/// [`PrepareRefusal::Length`] for a key that is not 32 bytes long.
pub fn read_pending(request: &wire::SpokePending) -> Result<WgPublicKey, PrepareRefusal> {
    public_key(&request.wg_pub)
}

fn public_key(bytes: &[u8]) -> Result<WgPublicKey, PrepareRefusal> {
    WgPublicKey::try_from(bytes).map_err(|_err| PrepareRefusal::Length {
        what: "a public key",
        len: bytes.len(),
    })
}

/// Whether gateway `me` may prepare device `name` with public key `key` under the roster in force of
/// `state` (DESIGN.md section 9.1, shape 2): `me` is a member with the gateway role and an address for
/// devices, the name has the syntax of a roster name and no entry holds it, and no spoke or invite holds the
/// key.
///
/// # Errors
///
/// The [`PrepareRefusal`] that says what to do: no roster, `me` no member, without the gateway role or
/// without an address for devices, a name that is no roster name or is taken, a key that is held.
pub fn check_roster(
    state: &TrustState,
    me: NodeId,
    name: &str,
    key: WgPublicKey,
) -> Result<NodeName, PrepareRefusal> {
    let Some(roster) = state.roster().map(Verified::object) else {
        return Err(PrepareRefusal::NoRoster);
    };
    let serial = roster.serial().get();
    let member = state
        .member(me)
        .ok_or(PrepareRefusal::NotAMember { node: me, serial })?;
    if !member.roles().contains(Roles::GATEWAY) {
        return Err(PrepareRefusal::NoGatewayRole {
            name: member.name().to_string(),
            node: me,
            serial,
        });
    }
    if member.spoke_endpoint().is_none() {
        return Err(PrepareRefusal::NoSpokeEndpoint {
            name: member.name().to_string(),
            serial,
        });
    }
    let name: NodeName = name.parse().map_err(|_err| PrepareRefusal::BadName {
        name: crate::text::shown(name),
    })?;
    let taken = roster.member_by_name(name.as_str()).is_some()
        || roster.spoke_by_name(name.as_str()).is_some()
        || roster.invite_by_name(name.as_str()).is_some();
    if taken {
        return Err(PrepareRefusal::NameTaken {
            name: name.to_string(),
            by: format!("in roster {serial}"),
        });
    }
    let held = roster.spokes().iter().any(|spoke| spoke.wg_key() == key)
        || roster.invites().iter().any(|invite| invite.wg_key() == key);
    if held {
        return Err(PrepareRefusal::KeyHeld {
            by: format!("in roster {serial}"),
        });
    }
    Ok(name)
}

impl Prepared {
    /// Holds `psk` for device `name` with public key `key`, prepared at `now` (`wall` on the wall clock),
    /// after [`check_roster`]. How long it waits.
    pub(crate) fn prepare(
        &mut self,
        now: Instant,
        wall: WallTime,
        name: NodeName,
        key: WgPublicKey,
        psk: Psk,
    ) -> Result<Duration, PrepareRefusal> {
        let waits = |entry: &Entry| matches!(entry.stage, Stage::Waiting(_));
        if self.entries.get(&key).is_some_and(waits) {
            return Err(PrepareRefusal::KeyHeld {
                by: "by another device waiting here".to_owned(),
            });
        }
        if self
            .entries
            .values()
            .any(|entry| waits(entry) && entry.name == name)
        {
            return Err(PrepareRefusal::NameTaken {
                name: name.to_string(),
                by: "by another device waiting here".to_owned(),
            });
        }
        // An outcome that waits to be read holds no key and goes within a lease, so it takes no place; one
        // of this key is told no more.
        if self.entries.values().filter(|entry| waits(entry)).count() >= MAX_PREPARED {
            return Err(PrepareRefusal::Full { max: MAX_PREPARED });
        }
        self.entries.remove(&key);
        // Outcomes keep the table within twice the bound: the oldest unread ones go first.
        while self.entries.len() >= 2 * MAX_PREPARED {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, entry)| !matches!(entry.stage, Stage::Waiting(_)))
                .min_by_key(|(_, entry)| entry.lease)
                .map(|(key, _)| *key);
            let Some(oldest) = oldest else { break };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key,
            Entry {
                name,
                at: wall,
                expires: now + PREPARE_TTL,
                lease: now + LEASE,
                stage: Stage::Waiting(psk),
            },
        );
        Ok(PREPARE_TTL)
    }

    /// The waiting command's look at device `key` at `now`, which holds a waiting device for [`LEASE`]
    /// more. An outcome is told once and then forgotten; a device not prepared here is gone.
    pub(crate) fn look(&mut self, now: Instant, key: WgPublicKey) -> Look {
        let Some(entry) = self.entries.get_mut(&key) else {
            return Look::Gone(
                "no device with this public key waits here: the wait ran out, or the agent restarted"
                    .to_owned(),
            );
        };
        match &entry.stage {
            Stage::Waiting(_) => {
                entry.lease = now + LEASE;
                Look::Waiting {
                    expires_in: entry.expires.saturating_duration_since(now),
                }
            }
            Stage::Installed { node, serial } => {
                let look = Look::Installed {
                    node: *node,
                    serial: *serial,
                };
                self.entries.remove(&key);
                look
            }
            Stage::Gone(why) => {
                let look = Look::Gone(why.clone());
                self.entries.remove(&key);
                look
            }
        }
    }

    /// Forgets device `key` and wipes its preshared key; whether it was prepared here.
    pub(crate) fn cancel(&mut self, key: WgPublicKey) -> Option<NodeName> {
        self.entries.remove(&key).map(|entry| entry.name)
    }

    /// The waiting devices whose entry the roster in force of `state` holds at `wall`, for gateway `me`:
    /// each leaves this table as a [`Match`], to be kept as its spoke's key, and is told as installed. A
    /// device whose public key an entry carries that does not take its key stops waiting, with the reason.
    pub(crate) fn take_matches(&mut self, state: &TrustState, me: NodeId, wall: WallTime) -> Vec<Match> {
        let Some(serial) = state.serial() else {
            return Vec::new();
        };
        let mut matches = Vec::new();
        for (key, entry) in &mut self.entries {
            let Stage::Waiting(psk) = &entry.stage else {
                continue;
            };
            // Withheld entries are not in force (section 3.2): the device waits for the serial that settles
            // them.
            let Some(spoke) = state.spokes().find(|spoke| spoke.wg_key() == *key) else {
                continue;
            };
            let node = spoke.node_id();
            let name = spoke.name().clone();
            let next = match state.admit_spoke(me, node, psk, wall) {
                Ok(_) => Stage::Installed { node, serial },
                Err(SpokeRefusal::OtherGateway { gateway, .. }) => Stage::Gone(format!(
                    "roster {serial} gives device {name:?} (node {node}) to gateway {gateway}, not to this \
                     computer: remove it with hopak admin device rm {name} and prepare it there"
                )),
                Err(SpokeRefusal::PskMismatch { .. }) => Stage::Gone(format!(
                    "roster {serial} lists this device's key as {name:?} (node {node}) with the commitment \
                     to another preshared key: the command signed was not the one printed here"
                )),
                Err(SpokeRefusal::Lapsed { .. }) => Stage::Gone(format!(
                    "the entry of {name:?} (node {node}) in roster {serial} has expired already"
                )),
                Err(SpokeRefusal::KeyRevoked { .. }) => Stage::Gone(format!(
                    "the WireGuard key of {name:?} (node {node}) is revoked by the mesh CRL"
                )),
                // The entry was just found and `admit_spoke` checks PSK commitments, not QUIC SPKI.
                Err(
                    SpokeRefusal::NoRoster
                    | SpokeRefusal::NotASpoke { .. }
                    | SpokeRefusal::MissingQuicSpkiCommit { .. },
                ) => continue,
            };
            let Stage::Waiting(psk) = std::mem::replace(&mut entry.stage, next) else {
                continue;
            };
            if matches!(entry.stage, Stage::Installed { .. }) {
                matches.push(Match {
                    key: *key,
                    name,
                    node,
                    psk,
                });
            }
        }
        matches
    }

    /// Tells the waiting command of device `key` that it is gone after all, as when its preshared key could
    /// not be written.
    pub(crate) fn fail(&mut self, key: WgPublicKey, why: String) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.stage = Stage::Gone(why);
        }
    }

    /// Lets go, at `now`, of every waiting device whose wait ran out or whose command stopped looking, and
    /// of every outcome nobody read within a lease. The devices that stopped waiting, for the log.
    pub(crate) fn expire(&mut self, now: Instant) -> Vec<Expired> {
        let mut expired = Vec::new();
        self.entries.retain(|_, entry| {
            let waiting = matches!(entry.stage, Stage::Waiting(_));
            if waiting && now >= entry.expires {
                expired.push(Expired {
                    name: entry.name.clone(),
                    timed_out: true,
                });
                // The command may still be looking: it is told why, once, within a lease.
                entry.stage = Stage::Gone(format!(
                    "the wait ran out after {} minutes without a roster entry for this device; prepare it \
                     again, and if the authority machine signed it meanwhile, remove it there with hopak \
                     admin device rm {}",
                    PREPARE_TTL.as_secs() / 60,
                    entry.name
                ));
                entry.lease = now + LEASE;
                return true;
            }
            if now >= entry.lease {
                if waiting {
                    expired.push(Expired {
                        name: entry.name.clone(),
                        timed_out: false,
                    });
                }
                return false;
            }
            true
        });
        expired
    }

    /// When the next device stops waiting or its outcome goes, if any.
    pub(crate) fn next_wake(&self) -> Option<Instant> {
        self.entries
            .values()
            .map(|entry| match entry.stage {
                Stage::Waiting(_) => entry.lease.min(entry.expires),
                Stage::Installed { .. } | Stage::Gone(_) => entry.lease,
            })
            .min()
    }

    /// The prepared devices for `status` at `now`, by public key.
    pub(crate) fn view(&self, now: Instant) -> Vec<PreparedView> {
        self.entries
            .iter()
            .map(|(key, entry)| {
                let (state, expires_in_s) = match entry.stage {
                    Stage::Waiting(_) => (
                        "waiting",
                        Some(entry.expires.saturating_duration_since(now).as_secs()),
                    ),
                    Stage::Installed { .. } => ("installed", None),
                    Stage::Gone(_) => ("gone", None),
                };
                PreparedView {
                    name: entry.name.clone(),
                    key: *key,
                    at: entry.at,
                    state,
                    expires_in_s,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use hopak_proto::signed::encode_payload;
    use hopak_proto::{MeshId, Roster};
    use hopak_trust::{Anchor, AuthoritySecretKey, IdentitySecretKey, WgSecretKey};
    use proptest::prelude::*;

    use super::*;

    const T0: u64 = 1_900_000_000;
    const DAY: u64 = 86_400;
    /// The gateway that prepares: box2.
    const BOX2: u16 = 2;

    fn node(id: u16) -> NodeId {
        NodeId::new(id).unwrap()
    }

    fn mesh() -> MeshId {
        MeshId::from_bytes([0x4D; 32])
    }

    fn authority() -> AuthoritySecretKey {
        AuthoritySecretKey::from_bytes(&[0xA0; 32])
    }

    fn device(fill: u8) -> WgPublicKey {
        WgSecretKey::from_bytes(&[fill; 32]).public_key()
    }

    fn psk(fill: u8) -> Psk {
        Psk::from_bytes(&[fill; 32])
    }

    fn name(text: &str) -> NodeName {
        text.parse().unwrap()
    }

    /// A member entry.
    fn member(id: u16, name: &str, roles: Roles, endpoint: &str) -> wire::Member {
        wire::Member {
            node_id: id.into(),
            name: name.into(),
            identity_pub: IdentitySecretKey::from_bytes(&[0xB0 ^ u8::try_from(id).unwrap(); 32])
                .public_key()
                .to_wire(),
            roles: roles.bits(),
            spoke_endpoint: endpoint.into(),
            allowed_exits: Vec::new(),
            ..wire::Member::default()
        }
    }

    /// A spoke entry of `gateway` with the public key of `fill`, committed to `commit`.
    fn spoke(id: u16, name: &str, gateway: u16, fill: u8, commit: hopak_proto::PskCommit) -> wire::Spoke {
        wire::Spoke {
            node_id: id.into(),
            name: name.into(),
            wg_pub: device(fill).into(),
            gateway: gateway.into(),
            tags: vec!["spoke".into()],
            psk_commit: commit.into(),
            not_after: T0 + 180 * DAY,
            renewals: 0,
            exit: false,
            quic_spki_commit: Vec::new(),
        }
    }

    /// Roster `serial`: the hub (node 1, every role) and box2 (node 2) with `roles` and, if given, an address
    /// for devices; then `spokes`.
    fn roster(serial: u64, roles: Roles, endpoint: &str, spokes: Vec<wire::Spoke>) -> wire::Roster {
        wire::Roster {
            format: Roster::FORMAT,
            mesh_id: mesh().into(),
            serial,
            issued_at: T0,
            authorities: vec![authority().public_key().to_wire()],
            params: Some(wire::Params {
                mesh4: "100.80.7.0/24".into(),
                mtu: 1280,
                dns_suffix: "mesh.internal".into(),
                min_cap: 1,
                freshness_mode: 1,
                freshness_ttl_s: 14 * DAY.try_into().unwrap_or(u32::MAX),
                freshness_quorum: 1,
                pq_mode: 0,
                control_port: 8765,
                sync_port: 8767,
            }),
            members: vec![
                member(1, "hub", Roles::ALL, "home.example.net:51820"),
                member(BOX2, "box2", roles, endpoint),
            ],
            spokes,
            invites: Vec::new(),
            tombstones: Vec::new(),
            policy_toml: String::new(),
            writer: "test".into(),
        }
    }

    /// The state of a node that took `messages`, in order.
    fn state_of(messages: &[wire::Roster]) -> TrustState {
        let mut state = TrustState::new(
            mesh(),
            Anchor::AuthorityKey {
                key: authority().public_key(),
            },
        );
        for message in messages {
            apply(&mut state, message);
        }
        state
    }

    /// `message`, signed by the authority, taken by `state`.
    fn apply(state: &mut TrustState, message: &wire::Roster) {
        let roster = Roster::from_payload(encode_payload(message).unwrap()).unwrap();
        let signed = authority().sign(&roster).into_wire();
        state
            .apply_roster(hopak_trust::Signed::from_wire(signed).unwrap())
            .unwrap();
    }

    fn gateway_roster(serial: u64, spokes: Vec<wire::Spoke>) -> wire::Roster {
        roster(serial, Roles::GATEWAY, "192.0.2.2:51820", spokes)
    }

    #[test]
    fn only_a_gateway_with_an_address_for_devices_prepares_a_free_name_and_key() {
        let at = |message| state_of(&[message]);
        let key = device(0x21);
        let ok = at(gateway_roster(1, Vec::new()));
        assert_eq!(
            check_roster(&ok, node(BOX2), "phone-stock", key),
            Ok(name("phone-stock"))
        );

        let refused =
            |state: &TrustState, me, name: &str, key| check_roster(state, node(me), name, key).unwrap_err();
        let plain = at(roster(1, Roles::NONE, "", Vec::new()));
        assert!(matches!(
            refused(&plain, BOX2, "p", key),
            PrepareRefusal::NoGatewayRole { .. }
        ));
        let text = refused(&plain, BOX2, "p", key).to_string();
        assert!(
            text.contains("\"box2\" (node 2), has no gateway role in roster 1"),
            "{text}"
        );
        let no_address = at(roster(1, Roles::GATEWAY, "", Vec::new()));
        let text = refused(&no_address, BOX2, "p", key).to_string();
        assert!(
            text.contains("hopak admin node set box2 --device-endpoint"),
            "{text}"
        );
        assert!(matches!(
            refused(&ok, 9, "p", key),
            PrepareRefusal::NotAMember { .. }
        ));
        let none = TrustState::new(
            mesh(),
            Anchor::AuthorityKey {
                key: authority().public_key(),
            },
        );
        assert_eq!(refused(&none, BOX2, "p", key), PrepareRefusal::NoRoster);
        for bad in ["", "Phone", "-p", "a.b", &"x".repeat(64)] {
            assert!(
                matches!(refused(&ok, BOX2, bad, key), PrepareRefusal::BadName { .. }),
                "{bad:?}"
            );
        }
        for taken in ["hub", "box2"] {
            assert!(
                matches!(refused(&ok, BOX2, taken, key), PrepareRefusal::NameTaken { .. }),
                "{taken}"
            );
        }
        let commit = psk(1).commit(mesh(), node(20));
        let with_spoke = at(gateway_roster(1, vec![spoke(20, "tablet", 1, 0x21, commit)]));
        assert!(matches!(
            refused(&with_spoke, BOX2, "tablet", device(0x22)),
            PrepareRefusal::NameTaken { .. }
        ));
        assert!(matches!(
            refused(&with_spoke, BOX2, "phone", key),
            PrepareRefusal::KeyHeld { .. }
        ));
    }

    #[test]
    fn the_table_is_bounded_and_a_name_or_key_waits_once() {
        let t0 = Instant::now();
        let mut prepared = Prepared::default();
        for fill in 0..u8::try_from(MAX_PREPARED).unwrap() {
            let key = device(0x30 + fill);
            let ttl = prepared.prepare(t0, WallTime::from(T0), name(&format!("d{fill}")), key, psk(fill));
            assert_eq!(ttl, Ok(PREPARE_TTL));
        }
        let full = prepared.prepare(t0, WallTime::from(T0), name("one-more"), device(0x40), psk(9));
        assert_eq!(full, Err(PrepareRefusal::Full { max: MAX_PREPARED }));
        let again = prepared.prepare(t0, WallTime::from(T0), name("other"), device(0x30), psk(9));
        assert!(matches!(again, Err(PrepareRefusal::KeyHeld { .. })), "{again:?}");
        let twice = prepared.prepare(t0, WallTime::from(T0), name("d1"), device(0x41), psk(9));
        assert!(
            matches!(twice, Err(PrepareRefusal::NameTaken { .. })),
            "{twice:?}"
        );
        // A cancelled device frees its place, its name and its key.
        assert_eq!(prepared.cancel(device(0x31)), Some(name("d1")));
        assert_eq!(prepared.cancel(device(0x31)), None);
        prepared
            .prepare(t0, WallTime::from(T0), name("d1"), device(0x31), psk(9))
            .unwrap();
    }

    #[test]
    fn a_device_waits_while_its_command_looks_and_until_its_wait_runs_out() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let key = device(0x21);
        let mut prepared = Prepared::default();
        prepared
            .prepare(t0, WallTime::from(T0), name("phone"), key, psk(1))
            .unwrap();
        assert_eq!(prepared.next_wake(), Some(at(30)));
        // Looks every 20 s hold it past the first lease...
        let mut now = 0;
        while now + 20 < PREPARE_TTL.as_secs() {
            now += 20;
            assert_eq!(prepared.expire(at(now)), []);
            let look = prepared.look(at(now), key);
            assert_eq!(
                look,
                Look::Waiting {
                    expires_in: PREPARE_TTL.checked_sub(Duration::from_secs(now)).unwrap()
                }
            );
        }
        // ...until the wait runs out: the key is wiped and the command is told why, once.
        let ttl = PREPARE_TTL.as_secs();
        assert_eq!(prepared.next_wake(), Some(at(ttl)));
        assert_eq!(prepared.expire(at(ttl - 1)), []);
        let expired = prepared.expire(at(ttl));
        assert_eq!(
            expired,
            [Expired {
                name: name("phone"),
                timed_out: true
            }]
        );
        assert_eq!(prepared.view(at(ttl))[0].state, "gone");
        let Look::Gone(why) = prepared.look(at(ttl + 1), key) else {
            panic!("gone");
        };
        assert!(why.starts_with("the wait ran out after 15 minutes"), "{why}");
        assert!(why.contains("hopak admin device rm phone"), "{why}");
        assert!(matches!(prepared.look(at(ttl + 2), key), Look::Gone(why) if why.contains("no device")));
        assert_eq!(prepared.next_wake(), None);
    }

    #[test]
    fn a_device_whose_command_stops_looking_goes_when_its_lease_runs_out() {
        let t0 = Instant::now();
        let key = device(0x21);
        let mut prepared = Prepared::default();
        prepared
            .prepare(t0, WallTime::from(T0), name("phone"), key, psk(1))
            .unwrap();
        prepared.look(t0 + Duration::from_secs(10), key);
        assert_eq!(prepared.expire(t0 + Duration::from_secs(39)), []);
        let expired = prepared.expire(t0 + Duration::from_secs(40));
        assert_eq!(
            expired,
            [Expired {
                name: name("phone"),
                timed_out: false
            }]
        );
        assert_eq!(prepared.view(t0), []);
    }

    #[test]
    fn the_entry_with_the_devices_key_and_this_gateway_takes_the_prepared_key() {
        let t0 = Instant::now();
        let wall = WallTime::from(T0);
        let key = device(0x21);
        let commit = psk(1).commit_to_key(mesh(), key);
        let mut prepared = Prepared::default();
        prepared
            .prepare(t0, wall, name("phone-stock"), key, psk(1))
            .unwrap();

        // A roster without it, and one whose other spoke has another key: still waiting.
        let without = state_of(&[gateway_roster(1, Vec::new())]);
        assert!(prepared.take_matches(&without, node(BOX2), wall).is_empty());
        let other = spoke(20, "tablet", BOX2, 0x22, commit);
        let unrelated = state_of(&[gateway_roster(1, vec![other])]);
        assert!(prepared.take_matches(&unrelated, node(BOX2), wall).is_empty());
        assert_eq!(prepared.view(t0)[0].state, "waiting");

        // The entry the authority machine signed: taken, once, under the entry's node id and name.
        let entry = spoke(21, "phone", BOX2, 0x21, commit);
        let signed = state_of(&[gateway_roster(1, Vec::new()), gateway_roster(2, vec![entry])]);
        let matches = prepared.take_matches(&signed, node(BOX2), wall);
        let [taken] = matches.as_slice() else {
            panic!("one match: {matches:?}");
        };
        assert_eq!(
            (taken.key, taken.node, taken.name.as_str()),
            (key, node(21), "phone")
        );
        assert_eq!(taken.psk.expose_bytes(), psk(1).expose_bytes());
        assert!(prepared.take_matches(&signed, node(BOX2), wall).is_empty());
        assert_eq!(
            prepared.look(t0, key),
            Look::Installed {
                node: node(21),
                serial: Serial::from(2)
            }
        );
        assert_eq!(prepared.view(t0), [], "told once");
    }

    /// An outcome nobody has read yet stays when another device is prepared, and is told to its own command;
    /// a name or a key whose device is gone may be prepared again at once. Outcomes keep the table within
    /// twice the bound, the oldest unread going first.
    #[test]
    fn preparing_another_device_keeps_the_outcomes_that_wait_to_be_read() {
        let t0 = Instant::now();
        let wall = WallTime::from(T0);
        let (key, commit) = (device(0x21), psk(1).commit_to_key(mesh(), device(0x21)));
        let mut prepared = Prepared::default();
        prepared.prepare(t0, wall, name("phone"), key, psk(1)).unwrap();
        let signed = state_of(&[gateway_roster(2, vec![spoke(21, "phone", BOX2, 0x21, commit)])]);
        assert_eq!(prepared.take_matches(&signed, node(BOX2), wall).len(), 1);
        prepared
            .prepare(t0, wall, name("tablet"), device(0x22), psk(2))
            .unwrap();
        let installed = Look::Installed {
            node: node(21),
            serial: Serial::from(2),
        };
        assert_eq!(prepared.look(t0, key), installed);

        let late = t0 + PREPARE_TTL;
        assert_eq!(prepared.expire(late).len(), 1);
        prepared
            .prepare(late, wall, name("tablet"), device(0x22), psk(3))
            .unwrap();
        assert!(matches!(prepared.look(late, device(0x22)), Look::Waiting { .. }));

        let mut prepared = Prepared::default();
        for fill in 0..12_u8 {
            let at = t0 + Duration::from_secs(fill.into());
            let key = device(0x40 + fill);
            prepared
                .prepare(at, wall, name(&format!("d{fill}")), key, psk(fill))
                .unwrap();
            prepared.fail(key, "refused".to_owned());
            assert!(prepared.entries.len() <= 2 * MAX_PREPARED, "{fill}");
        }
        let left: BTreeSet<String> = prepared
            .view(t0)
            .into_iter()
            .map(|view| view.name.to_string())
            .collect();
        let newest: BTreeSet<String> = (4..12).map(|fill| format!("d{fill}")).collect();
        assert_eq!(left, newest);
    }

    #[test]
    fn an_entry_with_the_devices_key_that_does_not_take_the_prepared_key_ends_the_wait() {
        let t0 = Instant::now();
        let wall = WallTime::from(T0);
        let key = device(0x21);
        let cases = [
            (
                spoke(21, "phone", 1, 0x21, psk(1).commit_to_key(mesh(), key)),
                "to gateway 1, not to this computer",
            ),
            (
                spoke(21, "phone", BOX2, 0x21, psk(2).commit_to_key(mesh(), key)),
                "the commitment to another preshared key",
            ),
            (
                spoke(21, "phone", BOX2, 0x21, psk(2).commit(mesh(), node(21))),
                "the commitment to another preshared key",
            ),
        ];
        for (entry, why) in cases {
            let mut prepared = Prepared::default();
            prepared.prepare(t0, wall, name("phone"), key, psk(1)).unwrap();
            let state = state_of(&[gateway_roster(1, vec![entry])]);
            assert!(
                prepared.take_matches(&state, node(BOX2), wall).is_empty(),
                "{why}"
            );
            let Look::Gone(text) = prepared.look(t0, key) else {
                panic!("gone: {why}");
            };
            assert!(text.contains(why), "{text}");
        }
        // A lapsed entry.
        let mut prepared = Prepared::default();
        prepared.prepare(t0, wall, name("phone"), key, psk(1)).unwrap();
        let entry = spoke(21, "phone", BOX2, 0x21, psk(1).commit_to_key(mesh(), key));
        let state = state_of(&[gateway_roster(1, vec![entry])]);
        let late = WallTime::from(T0 + 181 * DAY);
        assert!(prepared.take_matches(&state, node(BOX2), late).is_empty());
        assert!(matches!(prepared.look(t0, key), Look::Gone(text) if text.contains("expired already")));
    }

    #[test]
    fn a_status_view_names_the_device_and_its_key_and_holds_no_secret() {
        let t0 = Instant::now();
        let mut prepared = Prepared::default();
        prepared
            .prepare(t0, WallTime::from(T0), name("phone"), device(0x21), psk(0xE7))
            .unwrap();
        let view = prepared.view(t0 + Duration::from_secs(60));
        assert_eq!(
            view,
            [PreparedView {
                name: name("phone"),
                key: device(0x21),
                at: WallTime::from(T0),
                state: "waiting",
                expires_in_s: Some(PREPARE_TTL.as_secs() - 60),
            }]
        );
        let shown = format!("{prepared:?}");
        assert!(!shown.contains("231") && !shown.contains("E7E7"), "{shown}");
    }

    /// One command to the table: what, which of eight keys and names, and how many seconds pass first.
    #[derive(Debug, Clone)]
    enum Op {
        Prepare(u8, u8),
        Look(u8),
        Cancel(u8),
        Expire,
        Sign(u8),
    }

    fn op() -> impl Strategy<Value = (Op, u16)> {
        let which = 0_u8..8;
        let op = prop_oneof![
            3 => (which.clone(), 0_u8..8).prop_map(|(key, name)| Op::Prepare(key, name)),
            2 => which.clone().prop_map(Op::Look),
            1 => which.clone().prop_map(Op::Cancel),
            1 => Just(Op::Expire),
            1 => which.prop_map(Op::Sign),
        ];
        // Mostly within a lease, so that devices pile up; now and then past it, or past a whole wait.
        let secs = prop_oneof![6 => 0_u16..8, 1 => 0_u16..1200];
        (op, secs)
    }

    proptest! {
        // Each case signs its rosters, which a debug build does slowly.
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever a `SpokePrepare` request's bytes decode to is read or refused, and never panics: what
        /// reads has a 32-byte key and preshared key, a name that is no entry's, and a key no entry holds
        /// (DESIGN.md section 13.6). A `SpokePending` reads to its key exactly when it is 32 bytes long.
        #[test]
        fn any_request_is_read_or_refused(
            name in prop_oneof![any::<String>(), "[a-z0-9-]{0,66}", Just("tablet".to_owned())],
            wg_pub in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..40),
                Just(device(0x21).as_bytes().to_vec()),
            ],
            psk_bytes in proptest::collection::vec(any::<u8>(), 0..40),
            cancel in any::<bool>(),
        ) {
            let commit = psk(1).commit(mesh(), node(20));
            let state = state_of(&[gateway_roster(1, vec![spoke(20, "tablet", 1, 0x21, commit)])]);
            let request = wire::SpokePrepare {
                name: name.clone(),
                wg_pub: wg_pub.clone(),
                psk: psk_bytes.clone(),
            };
            match read_prepare(&state, node(BOX2), &request) {
                Ok((read, key, held)) => {
                    prop_assert_eq!(read.as_str(), name.as_str());
                    prop_assert_eq!(key.as_bytes().as_slice(), wg_pub.as_slice());
                    prop_assert_eq!(held.expose_bytes().as_slice(), psk_bytes.as_slice());
                    prop_assert!(!["hub", "box2", "tablet"].contains(&name.as_str()));
                    prop_assert_ne!(key, device(0x21));
                }
                Err(PrepareRefusal::Length { len, .. }) => {
                    prop_assert!(wg_pub.len() != 32 || psk_bytes.len() != 32, "{}", len);
                }
                Err(refusal) => prop_assert!(!refusal.to_string().is_empty()),
            }
            let pending = wire::SpokePending { wg_pub: wg_pub.clone(), cancel };
            prop_assert_eq!(read_pending(&pending).is_ok(), wg_pub.len() == 32);
        }

        /// Any sequence of prepares, looks, cancels, expiries and signed entries, with time passing between
        /// them, keeps the bounds: at most four devices wait, the table holds at most twice that, no device
        /// waits past its 15 minutes or 30 s after its last look, a name waits once, an outcome is told once,
        /// and the view shows a time left for the waiting ones alone.
        #[test]
        fn any_sequence_of_commands_keeps_the_bounds(ops in proptest::collection::vec(op(), 0..60)) {
            let t0 = Instant::now();
            let wall = WallTime::from(T0);
            let mut prepared = Prepared::default();
            let mut now = t0;
            let mut state = state_of(&[gateway_roster(1, Vec::new())]);
            let mut spokes = Vec::new();
            for (op, secs) in ops {
                now += Duration::from_secs(secs.into());
                prepared.expire(now);
                match op {
                    Op::Prepare(key, which) => {
                        let (name, key, psk) = (name(&format!("d{which}")), device(0x40 + key), psk(key));
                        drop(prepared.prepare(now, wall, name, key, psk));
                    }
                    Op::Look(key) => {
                        let first = prepared.look(now, device(0x40 + key));
                        if !matches!(first, Look::Waiting { .. }) {
                            let again = prepared.look(now, device(0x40 + key));
                            prop_assert!(matches!(again, Look::Gone(_)), "told twice: {:?}", again);
                        }
                    }
                    Op::Cancel(key) => {
                        prepared.cancel(device(0x40 + key));
                        prop_assert!(matches!(prepared.look(now, device(0x40 + key)), Look::Gone(_)));
                    }
                    Op::Expire => {}
                    Op::Sign(key) => {
                        // A roster names a key once: a key signed before is not signed again.
                        let fill = 0x40 + key;
                        if spokes.iter().any(|spoke: &wire::Spoke| spoke.wg_pub == device(fill).as_bytes()) {
                            continue;
                        }
                        let id = 30 + u16::try_from(spokes.len()).unwrap();
                        let commit = psk(key).commit_to_key(mesh(), device(fill));
                        spokes.push(spoke(id, &format!("s{id}"), BOX2, fill, commit));
                        let serial = u64::try_from(spokes.len()).unwrap() + 1;
                        apply(&mut state, &gateway_roster(serial, spokes.clone()));
                        // Any entry of the roster may take its device: each takes its own key.
                        for found in prepared.take_matches(&state, node(BOX2), wall) {
                            let which = (0..8).find(|which| device(0x40 + which) == found.key);
                            let held = psk(which.unwrap());
                            prop_assert_eq!(found.psk.expose_bytes(), held.expose_bytes());
                        }
                    }
                }
                let waiting: Vec<_> = prepared
                    .entries
                    .values()
                    .filter(|entry| matches!(entry.stage, Stage::Waiting(_)))
                    .collect();
                prop_assert!(waiting.len() <= MAX_PREPARED);
                prop_assert!(prepared.entries.len() <= 2 * MAX_PREPARED);
                let names: BTreeSet<_> = waiting.iter().map(|entry| entry.name.clone()).collect();
                prop_assert_eq!(names.len(), waiting.len());
                for entry in &waiting {
                    prop_assert!(entry.expires <= now + PREPARE_TTL && entry.lease <= now + LEASE);
                }
                for view in prepared.view(now) {
                    prop_assert_eq!(view.expires_in_s.is_some(), view.state == "waiting");
                }
                if let Some(wake) = prepared.next_wake() {
                    prop_assert!(wake <= now + PREPARE_TTL);
                }
            }
        }
    }
}
