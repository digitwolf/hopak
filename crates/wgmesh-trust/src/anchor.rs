//! The trust anchor: what a node knows before it holds any roster (DESIGN.md sections 3.2 and 3.3).

use wgmesh_proto::{JoinToken, RosterHash, Serial, SigPublicKey};

/// What the first roster of a [`TrustState`](crate::TrustState) is judged by.
///
/// Every later roster is judged by the roster before it. The first has none before it, so the node must
/// have been told something out of band: an authority key, on the machine that ran `init`, or the roster
/// that a join token pins. The anchor is local configuration and lives beside the node's keys; it is the
/// one thing about the mesh that a node believes without a signature, and with the signed objects of the
/// cache it rebuilds the whole state (section 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// An authority key. The first roster is any roster of the mesh that this key signed, and the key may
    /// set the authority set in it, like the first authority of a roster before it.
    ///
    /// The key does not say which roster is the newest. A state that holds nothing takes an old roster of
    /// that key as readily as the current one, and from there only higher serials; what brings it up to
    /// date is what brings any node up to date, sync and the freshness rules (DESIGN.md section 10.3). It
    /// is the anchor of the machine that ran `init`, which signs the first roster itself, and of a state
    /// rebuilt from a cache that started there.
    AuthorityKey {
        /// The key.
        key: SigPublicKey,
    },
    /// The roster a join token pins (section 3.3). The first roster is that one and no other: `signer`
    /// signed it, and it has this serial and this hash. No other roster with that serial is ever taken.
    PinnedRoster {
        /// The key that signed the pinned roster: the token's `authority_pub`.
        signer: SigPublicKey,
        /// The serial of the pinned roster: the token's `roster_serial`.
        serial: Serial,
        /// The hash of the pinned roster: the token's `roster_hash`.
        hash: RosterHash,
    },
}

impl Anchor {
    /// The anchor of a node that joins with `token`: the roster the token pins.
    pub fn from_token(token: &JoinToken) -> Self {
        Self::PinnedRoster {
            signer: token.authority_key(),
            serial: token.roster_serial(),
            hash: token.roster_hash(),
        }
    }

    /// The one key that may have signed the first roster.
    pub(crate) fn key(&self) -> SigPublicKey {
        match *self {
            Self::AuthorityKey { key } => key,
            Self::PinnedRoster { signer, .. } => signer,
        }
    }

    /// The serial and the hash the first roster must have, if the anchor pins them.
    pub(crate) fn pin(&self) -> Option<(Serial, RosterHash)> {
        match *self {
            Self::AuthorityKey { .. } => None,
            Self::PinnedRoster { serial, hash, .. } => Some((serial, hash)),
        }
    }
}

impl From<&JoinToken> for Anchor {
    fn from(token: &JoinToken) -> Self {
        Self::from_token(token)
    }
}
