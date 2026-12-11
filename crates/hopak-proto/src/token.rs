//! The join token (DESIGN.md section 3.3): its text form, `hpk1.` and the unpadded base64url of the `Token`
//! message, and its validated form, the [`JoinToken`].
//!
//! A token is a secret until it expires: with it and the owner's confirmation a device becomes a member.
//! The message can be neither cloned nor compared, wipes its invite seed when dropped, and its `Debug` shows
//! nothing of the seed (see [`Token`]); the text is a [`TokenText`], which wipes itself and cannot be
//! printed; the buffers in between are wiped here; a [`JoinToken`] wipes its seed and does not show it
//! either. Read a token from a prompt, standard input or a file, never from the argument list (DESIGN.md
//! section 3.4).
//!
//! The text is canonical: no padding, no white space, no spare bits. A caller that reads a line strips the
//! line end before it calls [`decode`] or parses a [`JoinToken`].
//!
//! [`decode`] yields the wire shape with nothing in it checked. A newcomer works on a [`JoinToken`], which
//! exists only when every field has its type and the rules of DESIGN.md section 13.2 hold. A token carries
//! no signature: what makes it authentic is the channel the owner sent it through.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use crate::addr::MAX_RELAY_ID;
use crate::check::lapsed;
use crate::codes::CandidateClass;
use crate::endpoint::{self, Endpoint, MAX_ENDPOINTS};
use crate::error::{SyntaxError, TokenError, TokenField, TokenRule, ValueError};
use crate::ids::{AuthorityKeyCommit, KeyId, MeshId, NodeId, QuicSpkiCommit, RosterHash, Serial, WallTime};
use crate::keys::{SigPublicKey, WgPublicKey};
use crate::text::{Base64Error, base64url_len, decode_base64url, encode_base64url};
use crate::wire;
use crate::wire::Token;

/// The prefix of the v1 text form (`authority_pub` embedded).
pub const PREFIX: &str = "hpk1.";
/// The prefix of the v2 text form (`authority_pub_sha384` 48-byte commitment for PQC keys; row 171).
pub const PREFIX_V2: &str = "hpk2.";
/// The longest `Token` message, in bytes. A token with one endpoint is about 280 bytes (`295` in `hpk2.`).
pub const MAX_TOKEN_LEN: usize = 1024;
/// The longest text form, in bytes: the prefix and the base64url of [`MAX_TOKEN_LEN`] bytes, 1371 in all.
pub const MAX_TOKEN_TEXT_LEN: usize = match base64url_len(MAX_TOKEN_LEN) {
    Some(len) => PREFIX.len() + len,
    None => usize::MAX,
};

/// The text form of a join token, for the terminal or a QR code.
///
/// It is a secret: it wipes itself when dropped, and `Debug` shows its length only.
pub struct TokenText(String);

impl TokenText {
    /// The text itself, for the one call that shows it to the owner.
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl Drop for TokenText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for TokenText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenText(<{} secret characters>)", self.0.len())
    }
}

/// Reads the text form of a join token.
///
/// The result is the wire shape with nothing in it checked; `not_after` is compared with the wall clock by
/// the caller.
///
/// # Errors
///
/// A text longer than [`MAX_TOKEN_TEXT_LEN`], without the [`PREFIX`], with a character outside base64url,
/// in a base64url form no encoder produces, or whose bytes are not a `Token` message. No error holds any
/// part of the token.
pub fn decode(text: &str) -> Result<Token, TokenError> {
    if text.len() > MAX_TOKEN_TEXT_LEN {
        return Err(TokenError::TooLong { len: text.len() });
    }
    let (prefix_len, encoded, is_v2) = if let Some(rest) = text.strip_prefix(PREFIX) {
        (PREFIX.len(), rest, false)
    } else if let Some(rest) = text.strip_prefix(PREFIX_V2) {
        (PREFIX_V2.len(), rest, true)
    } else {
        return Err(TokenError::Prefix);
    };
    // Sized once, so that the secret is never copied by a growing buffer; wiped when it goes out of scope.
    let mut message = Zeroizing::new(Vec::with_capacity(encoded.len()));
    decode_base64url(encoded.as_bytes(), &mut message).map_err(|error| match error {
        Base64Error::Symbol { index } => TokenError::Symbol {
            index: prefix_len.saturating_add(index),
        },
        Base64Error::Length | Base64Error::TrailingBits => TokenError::Encoding,
    })?;
    // The cause is dropped on purpose: prost's error can quote a number it read from the token.
    let token = Token::decode(message.as_slice()).map_err(|_prost| TokenError::Malformed)?;
    // Keep the text version prefix strictly bound to the authority field carried inside: `hpk1.` never
    // carries `authority_pub_sha384`, and `hpk2.` always carries `authority_pub_sha384` without
    // `authority_pub`.
    if is_v2 {
        if token.authority_pub_sha384.is_empty() || !token.authority_pub.is_empty() {
            return Err(TokenError::Malformed);
        }
    } else if !token.authority_pub_sha384.is_empty() {
        return Err(TokenError::Malformed);
    }
    Ok(token)
}

/// Writes the text form of a join token (`hpk1.` when `authority_pub_sha384` is empty, `hpk2.` when set).
///
/// # Errors
///
/// [`TokenError::Malformed`] when both `authority_pub` and `authority_pub_sha384` are populated, or
/// [`TokenError::MessageTooLong`] when the message is longer than [`MAX_TOKEN_LEN`] bytes.
pub fn encode(token: &Token) -> Result<TokenText, TokenError> {
    if !token.authority_pub.is_empty() && !token.authority_pub_sha384.is_empty() {
        return Err(TokenError::Malformed);
    }
    let prefix = if token.authority_pub_sha384.is_empty() {
        PREFIX
    } else {
        PREFIX_V2
    };
    let len = token.encoded_len();
    let too_long = TokenError::MessageTooLong { len };
    if len > MAX_TOKEN_LEN {
        return Err(too_long);
    }
    let text_len = base64url_len(len).ok_or(too_long)?;
    // Both buffers are sized once, so that the secret is never copied by a growing buffer.
    let mut message = Zeroizing::new(Vec::with_capacity(len));
    // A `Vec` grows as needed, so prost's only encoding error, a buffer that is too small, cannot occur.
    token.encode(&mut *message).map_err(|_oom| too_long)?;
    let mut text = TokenText(String::with_capacity(prefix.len().saturating_add(text_len)));
    text.0.push_str(prefix);
    encode_base64url(&message, &mut text.0);
    Ok(text)
}

/// An endpoint of a join token's introducer, by its class (DESIGN.md section 3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntroducerEndpoint {
    /// One of the introducer's own interface addresses, which serves a newcomer on its LAN.
    Local(SocketAddr),
    /// One of the introducer's static endpoints.
    Static(Endpoint),
}

/// The member through which a newcomer makes first contact: a relay, and in a home-only mesh also the
/// coordinator (DESIGN.md section 3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introducer {
    node_id: NodeId,
    wg_key: WgPublicKey,
    endpoints: Vec<IntroducerEndpoint>,
    quic_spki_commit: Option<QuicSpkiCommit>,
}

impl Introducer {
    /// The introducer's node id, at most [`MAX_RELAY_ID`].
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The introducer's WireGuard public key.
    #[inline]
    pub fn wg_key(&self) -> WgPublicKey {
        self.wg_key
    }

    /// The introducer's endpoints, at most [`MAX_ENDPOINTS`], in the order of the token. The list is empty
    /// only in a dial-out token.
    #[inline]
    pub fn endpoints(&self) -> &[IntroducerEndpoint] {
        &self.endpoints
    }

    /// Optional 32-byte commitment to the introducer's QUIC TLS SPKI from its verified `NodeRecord`.
    #[inline]
    pub const fn quic_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.quic_spki_commit
    }
}

/// The coordinator host as a join token names it (DESIGN.md section 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coordinator {
    node_id: NodeId,
    wg_key: WgPublicKey,
}

impl Coordinator {
    /// The coordinator host's node id.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The coordinator host's WireGuard public key.
    #[inline]
    pub fn wg_key(&self) -> WgPublicKey {
        self.wg_key
    }
}

/// How a join token pins the authority that signed its starting roster (DESIGN.md section 3.3, row 171).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenAuthority {
    /// Full wire public key carried in `hpk1.` tokens (Ed25519 / ECDSA P-256).
    Key(SigPublicKey),
    /// 48-byte SHA-384 commitment over `"hopak/v2/token-auth"` and the wire public key, carried in `hpk2.`
    /// tokens so post-quantum and hybrid authority keys fit QR codes comfortably.
    Commit(AuthorityKeyCommit),
}

impl TokenAuthority {
    /// Selects the canonical token representation for `key`: [`Self::Commit`] for post-quantum / hybrid
    /// algorithms (`hpk2.`) and [`Self::Key`] for compact classical algorithms (`hpk1.`).
    pub fn for_key(key: &SigPublicKey) -> Self {
        if key.alg().uses_token_commit() {
            Self::Commit(key.commit())
        } else {
            Self::Key(key.clone())
        }
    }

    /// Populates either `authority_pub` (`hpk1.`) or `authority_pub_sha384` (`hpk2.`) for `key`.
    pub fn encode_key_fields(key: &SigPublicKey) -> (Vec<u8>, Vec<u8>) {
        if key.alg().uses_token_commit() {
            (Vec::new(), Vec::from(key.commit()))
        } else {
            (key.to_wire(), Vec::new())
        }
    }

    /// Returns the embedded public key when this is an `hpk1.` [`Self::Key`].
    #[inline]
    pub const fn key(&self) -> Option<&SigPublicKey> {
        match self {
            Self::Key(key) => Some(key),
            Self::Commit(_) => None,
        }
    }

    /// Returns the 48-byte commitment (computed on the fly for [`Self::Key`]).
    pub fn commit(&self) -> AuthorityKeyCommit {
        match self {
            Self::Key(key) => key.commit(),
            Self::Commit(commit) => *commit,
        }
    }

    /// Returns an 8-byte summary identifier for UI display (`KeyId` for `hpk1.`, or the first 8 bytes of the
    /// commitment for `hpk2.` before the pinned roster is fetched).
    pub fn summary_key_id(&self) -> KeyId {
        match self {
            Self::Key(key) => key.key_id(),
            Self::Commit(commit) => {
                let raw = commit.as_bytes();
                let mut prefix = [0_u8; 8];
                if let Some(first8) = raw.get(..8) {
                    prefix.copy_from_slice(first8);
                }
                KeyId::from_bytes(prefix)
            }
        }
    }
}

/// A join token with its structure checked (DESIGN.md sections 3.3 and 13.2).
///
/// A value exists only as the result of a conversion from a [`Token`] message or of parsing the text form.
/// It is a secret: it wipes its invite seed when dropped, `Debug` shows the seed's length only, and it can
/// be neither copied nor compared. The seed leaves through [`Self::expose_invite_seed`], into the invite
/// seed type of `hopak-trust`.
pub struct JoinToken {
    mesh_id: MeshId,
    authority: TokenAuthority,
    roster_serial: Serial,
    roster_hash: RosterHash,
    introducer: Introducer,
    coordinator: Coordinator,
    node_id: NodeId,
    invite_seed: [u8; Self::SEED_LEN],
    not_after: WallTime,
    dial_out: bool,
}

impl JoinToken {
    /// The length of the invite seed in bytes.
    pub const SEED_LEN: usize = 32;

    /// The mesh to join.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// How the token pins the authority that signed the starting roster (`hpk1.` key or `hpk2.` SHA-384
    /// commitment).
    #[inline]
    pub fn authority(&self) -> &TokenAuthority {
        &self.authority
    }

    /// The embedded public key of the authority when carried directly (`hpk1.`), or `None` for `hpk2.`
    /// commitment tokens.
    #[inline]
    pub fn authority_key(&self) -> Option<&SigPublicKey> {
        self.authority.key()
    }

    /// The serial number of the roster that holds the invitation, never 0.
    #[inline]
    pub fn roster_serial(&self) -> Serial {
        self.roster_serial
    }

    /// The hash of that roster, which pins the roster the newcomer starts from.
    #[inline]
    pub fn roster_hash(&self) -> RosterHash {
        self.roster_hash
    }

    /// The member through which the newcomer makes first contact.
    #[inline]
    pub fn introducer(&self) -> &Introducer {
        &self.introducer
    }

    /// The coordinator host. It has the introducer's node id exactly when it has the introducer's key.
    #[inline]
    pub fn coordinator(&self) -> Coordinator {
        self.coordinator
    }

    /// The node id of the invitation, which is neither the introducer's nor the coordinator's. The
    /// newcomer's IPv6 addresses follow from it and the mesh id.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The seed of the invite credential key and the invite WireGuard key, for the one call that hands it
    /// to the key derivation of `hopak-trust`.
    #[inline]
    pub fn expose_invite_seed(&self) -> &[u8; Self::SEED_LEN] {
        &self.invite_seed
    }

    /// When the invitation lapses.
    #[inline]
    pub fn not_after(&self) -> WallTime {
        self.not_after
    }

    /// Whether the invitation has lapsed at `now`: `now` is at or past [`Self::not_after`].
    pub fn is_expired(&self, now: WallTime) -> bool {
        lapsed(self.not_after, now)
    }

    /// Whether this is a dial-out token: the newcomer configures the invite key and waits for the
    /// introducer's handshake instead of starting one (DESIGN.md section 3.3).
    #[inline]
    pub fn is_dial_out(&self) -> bool {
        self.dial_out
    }
}

impl TryFrom<&Token> for JoinToken {
    type Error = TokenError;

    /// Checks a decoded token.
    ///
    /// # Errors
    ///
    /// [`TokenError::Invalid`] with the field and the rule: an id, a key, a hash or the seed of the wrong
    /// length; a `roster_serial` or a `not_after` of 0; an introducer or a coordinator that is absent or
    /// has no valid node id; an introducer above [`MAX_RELAY_ID`]; more than [`MAX_ENDPOINTS`] endpoints, an
    /// endpoint that is neither `local` nor `static` or is not written as its class requires, or none at
    /// all in a token that is not dial-out; an invited node id that the introducer or the coordinator
    /// holds; an introducer and a coordinator that share a node id or a key but not both.
    fn try_from(wire: &Token) -> Result<Self, TokenError> {
        let mesh_id = convert(TokenField::MeshId, wire.mesh_id.as_slice())?;
        if !wire.authority_pub.is_empty() && !wire.authority_pub_sha384.is_empty() {
            return Err(invalid(TokenField::AuthorityPub, TokenRule::Conflict));
        }
        let authority = if wire.authority_pub_sha384.is_empty() {
            let key = convert(TokenField::AuthorityPub, wire.authority_pub.as_slice())?;
            TokenAuthority::Key(key)
        } else {
            let commit = convert(
                TokenField::AuthorityPubSha384,
                wire.authority_pub_sha384.as_slice(),
            )?;
            TokenAuthority::Commit(commit)
        };
        // No roster has serial 0 (DESIGN.md section 13.2).
        require(TokenField::RosterSerial, wire.roster_serial != 0)?;
        let roster_hash = convert(TokenField::RosterHash, wire.roster_hash.as_slice())?;
        let introducer = introducer(wire.introducer.as_ref(), wire.dial_out)?;
        let coordinator = coordinator(wire.coordinator.as_ref())?;
        let node_id: NodeId = convert(TokenField::NodeId, wire.node_id)?;
        if node_id == introducer.node_id || node_id == coordinator.node_id {
            return Err(invalid(TokenField::NodeId, TokenRule::Taken));
        }
        // One member has one mesh key. A token that says otherwise would put one address on two peers.
        let same_node = introducer.node_id == coordinator.node_id;
        let same_key = introducer.wg_key == coordinator.wg_key;
        if same_node != same_key {
            return Err(invalid(TokenField::Coordinator, TokenRule::Conflict));
        }
        // DESIGN.md section 13.1: 0 means "never" for a spoke only.
        require(TokenField::NotAfter, wire.not_after != 0)?;
        // The seed is copied last, so that no failed check leaves a copy behind.
        let invite_seed = <[u8; Self::SEED_LEN]>::try_from(wire.invite_seed.as_slice())
            .map_err(|_len| invalid(TokenField::InviteSeed, TokenRule::Length))?;
        Ok(Self {
            mesh_id,
            authority,
            roster_serial: Serial::from(wire.roster_serial),
            roster_hash,
            introducer,
            coordinator,
            node_id,
            invite_seed,
            not_after: WallTime::from(wire.not_after),
            dial_out: wire.dial_out,
        })
    }
}

impl FromStr for JoinToken {
    type Err = TokenError;

    /// Reads the text form and checks what it holds: [`decode`], then the conversion from the message.
    fn from_str(text: &str) -> Result<Self, TokenError> {
        Self::try_from(&decode(text)?)
    }
}

impl Drop for JoinToken {
    fn drop(&mut self) {
        self.invite_seed.zeroize();
    }
}

/// `Debug` shows everything but the invite seed, of which it shows the length.
impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Naming every field makes a new one a compile error here.
        let Self {
            mesh_id,
            authority,
            roster_serial,
            roster_hash,
            introducer,
            coordinator,
            node_id,
            invite_seed,
            not_after,
            dial_out,
        } = self;
        f.debug_struct("JoinToken")
            .field("mesh_id", mesh_id)
            .field("authority", authority)
            .field("roster_serial", roster_serial)
            .field("roster_hash", roster_hash)
            .field("introducer", introducer)
            .field("coordinator", coordinator)
            .field("node_id", node_id)
            .field(
                "invite_seed",
                &format_args!("<{} secret bytes>", invite_seed.len()),
            )
            .field("not_after", not_after)
            .field("dial_out", dial_out)
            .finish()
    }
}

// A token moves from the task that read it to the one that joins.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<JoinToken>();
};

/// The error that says `field` broke `rule`. It holds nothing of the token.
fn invalid(field: TokenField, rule: TokenRule) -> TokenError {
    TokenError::Invalid { field, rule }
}

/// Fails unless a field that must be there is there.
fn require(field: TokenField, present: bool) -> Result<(), TokenError> {
    if present {
        Ok(())
    } else {
        Err(invalid(field, TokenRule::Missing))
    }
}

/// Converts a field to its type. The value that did not convert is dropped, not quoted.
fn convert<T, W>(field: TokenField, wire: W) -> Result<T, TokenError>
where
    T: TryFrom<W, Error = ValueError>,
{
    T::try_from(wire).map_err(|error| {
        let rule = match error {
            ValueError::NodeId { .. } => TokenRule::NodeId,
            ValueError::Length { .. } => TokenRule::Length,
            ValueError::Unknown { .. } | ValueError::Roles { .. } => TokenRule::Unknown,
        };
        invalid(field, rule)
    })
}

/// Checks the introducer of a token.
fn introducer(wire: Option<&wire::token::Introducer>, dial_out: bool) -> Result<Introducer, TokenError> {
    let wire = wire.ok_or(invalid(TokenField::Introducer, TokenRule::Missing))?;
    let node_id: NodeId = convert(TokenField::IntroducerNodeId, wire.node_id)?;
    // The introducer is a relay (DESIGN.md section 3.3), and the newcomer reaches the coordinator host
    // through the introducer's transport prefix, which only a relay id names.
    if node_id > MAX_RELAY_ID {
        return Err(invalid(TokenField::IntroducerNodeId, TokenRule::RelayId));
    }
    let wg_key = convert(TokenField::IntroducerWgPub, wire.wg_pub.as_slice())?;
    if wire.endpoints.len() > MAX_ENDPOINTS {
        return Err(invalid(TokenField::IntroducerEndpoints, TokenRule::TooMany));
    }
    // A newcomer that starts the handshake needs an address to send it to.
    require(
        TokenField::IntroducerEndpoints,
        dial_out || !wire.endpoints.is_empty(),
    )?;
    let endpoints = wire
        .endpoints
        .iter()
        .map(introducer_endpoint)
        .collect::<Result<_, _>>()?;
    let quic_spki_commit = if wire.quic_spki_commit.is_empty() {
        None
    } else {
        Some(convert(
            TokenField::IntroducerQuicSpkiCommit,
            wire.quic_spki_commit.as_slice(),
        )?)
    };
    Ok(Introducer {
        node_id,
        wg_key,
        endpoints,
        quic_spki_commit,
    })
}

/// Checks one endpoint of the introducer: a local one is an address, a static one may be a name.
fn introducer_endpoint(wire: &wire::token::Endpoint) -> Result<IntroducerEndpoint, TokenError> {
    let field = TokenField::IntroducerEndpoints;
    let syntax = |_: SyntaxError| invalid(field, TokenRule::Endpoint);
    match convert(field, wire.class)? {
        CandidateClass::Local => endpoint::socket_addr(&wire.endpoint)
            .map(IntroducerEndpoint::Local)
            .map_err(syntax),
        CandidateClass::Static => wire
            .endpoint
            .parse()
            .map(IntroducerEndpoint::Static)
            .map_err(syntax),
        // What a token lists is what the roster and the introducer's record state: section 3.3 names no
        // other class.
        CandidateClass::Portmapped | CandidateClass::Global | CandidateClass::Reflexive => {
            Err(invalid(field, TokenRule::Class))
        }
    }
}

/// Checks the coordinator of a token.
fn coordinator(wire: Option<&wire::token::Coordinator>) -> Result<Coordinator, TokenError> {
    let wire = wire.ok_or(invalid(TokenField::Coordinator, TokenRule::Missing))?;
    Ok(Coordinator {
        node_id: convert(TokenField::CoordinatorNodeId, wire.node_id)?,
        wg_key: convert(TokenField::CoordinatorWgPub, wire.wg_pub.as_slice())?,
    })
}
