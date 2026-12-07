//! The trust anchor: what a node knows before it holds any roster (DESIGN.md sections 3.2 and 3.3).

use hopak_proto::{AuthorityKeyCommit, JoinToken, RosterHash, Serial, SigPublicKey, TokenAuthority};

/// What the first roster of a [`TrustState`](crate::TrustState) is judged by.
///
/// Every later roster is judged by the roster before it. The first has none before it, so the node must
/// have been told something out of band: an authority key, on the machine that ran `init`, or the roster
/// that a join token pins. The anchor is local configuration and lives beside the node's keys; it is the
/// one thing about the mesh that a node believes without a signature, and with the signed objects of the
/// cache it rebuilds the whole state (section 4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// The roster a v1 (`hpk1.`) join token pins (section 3.3). The first roster is that one and no other:
    /// `signer` signed it, and it has this serial and this hash. No other roster with that serial is ever
    /// taken.
    PinnedRoster {
        /// The key that signed the pinned roster: the token's `authority_pub`.
        signer: SigPublicKey,
        /// The serial of the pinned roster: the token's `roster_serial`.
        serial: Serial,
        /// The hash of the pinned roster: the token's `roster_hash`.
        hash: RosterHash,
    },
    /// The roster a v2 (`hpk2.`) join token pins via a 48-byte `SHA-384` commitment over the signing
    /// authority's wire public key (`DESIGN.md` row 171). The newcomer locates the committed key in
    /// `Roster.authorities`, verifies `Signed<Roster>` against it before decoding, and then checks `serial`
    /// and `hash`.
    PinnedRosterCommit {
        /// 48-byte `SHA-384` commitment over `"hopak/v2/token-auth"` and `authority_pub`.
        signer_commit: AuthorityKeyCommit,
        /// The serial of the pinned roster: the token's `roster_serial`.
        serial: Serial,
        /// The hash of the pinned roster: the token's `roster_hash`.
        hash: RosterHash,
    },
}

impl Anchor {
    /// The anchor of a node that joins with `token`: the roster the token pins.
    pub fn from_token(token: &JoinToken) -> Self {
        let serial = token.roster_serial();
        let hash = token.roster_hash();
        match token.authority() {
            TokenAuthority::Key(signer) => Self::PinnedRoster {
                signer: signer.clone(),
                serial,
                hash,
            },
            TokenAuthority::Commit(signer_commit) => Self::PinnedRosterCommit {
                signer_commit: *signer_commit,
                serial,
                hash,
            },
        }
    }

    /// The serial and the hash the first roster must have, if the anchor pins them.
    pub(crate) const fn pin(&self) -> Option<(Serial, RosterHash)> {
        match *self {
            Self::AuthorityKey { .. } => None,
            Self::PinnedRoster { serial, hash, .. } | Self::PinnedRosterCommit { serial, hash, .. } => {
                Some((serial, hash))
            }
        }
    }
}

impl From<&JoinToken> for Anchor {
    fn from(token: &JoinToken) -> Self {
        Self::from_token(token)
    }
}
