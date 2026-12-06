//! The in-band datagrams that agents exchange inside the end-to-end session (DESIGN.md sections 6.3 and
//! 13.4): UDP port 8766 between app IPv6 addresses, at most 512 bytes.
//!
//! ```text
//! byte 0     version = 1
//! byte 1     type: 1 Probe, 2 ProbeAck, 3 PathOffer, 4 PathAnswer, 5 Head, 6 Commit, 7 CommitAck
//! bytes 2-3  reserved, zero
//! bytes 4-   protobuf body
//! ```
//!
//! [`decode`] is a pure function of the datagram and yields an [`InBand`] whose fields are already the
//! types the path manager works with. WireGuard authenticates the sender, so a datagram carries no signature;
//! what it says is still only a claim, and candidate addresses pass the sanitiser of `hopak-core` before
//! use.
//!
//! `Probe`, `Commit` and `CommitAck`, the datagrams of an upgrade's hold, decode and encode without
//! allocating. The others allocate inside prost: one short buffer for the address of a `ProbeAck` and for
//! the hash of a `Head`, one per candidate of an offer or answer.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use prost::Message;

use crate::codes::{CandidateClass, InBandType};
use crate::error::InBandError;
use crate::ids::{CrlNumber, RosterHash, Serial, WallTime};
use crate::wire;

/// The UDP port of in-band datagrams, on both sides.
pub const PORT: u16 = 8766;
/// The version byte of the header.
pub const VERSION: u8 = 1;
/// The length of the header in bytes.
pub const HEADER_LEN: usize = 4;
/// The longest datagram in bytes, header included.
pub const MAX_DATAGRAM_LEN: usize = 512;
/// The most candidates an offer or answer may list (DESIGN.md section 6.2).
pub const MAX_CANDIDATES: usize = 8;

/// An in-band message (DESIGN.md section 6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InBand {
    /// With step 0: "answer me on whatever path you use". With a step: the first datagram of an upgrade
    /// exchange (DESIGN.md section 6.4).
    Probe {
        /// Names this probe; the answer repeats it.
        txid: u64,
        /// The round the probe belongs to; 0 with step 0, except in a responder's fallback, which names it.
        round: u64,
        /// The step of the round's plan, or 0.
        step: u32,
    },
    /// Answers a `Probe`.
    ProbeAck {
        /// The `txid` of the probe.
        txid: u64,
        /// The sender's current endpoint for the prober, if that is a real address. Only a relay's word is
        /// taken as a reflexive candidate.
        observed: Option<SocketAddr>,
    },
    /// Offers the sender's candidates and asks for a round.
    PathOffer {
        /// Random; names the round. A retry repeats it.
        offer_id: u64,
        /// The generation of the sender's candidate set.
        epoch: u64,
        /// The sender's candidates, at most [`MAX_CANDIDATES`].
        candidates: Vec<Candidate>,
    },
    /// Answers a `PathOffer`.
    PathAnswer {
        /// The `offer_id` of the offer.
        offer_id: u64,
        /// The generation of the sender's candidate set.
        epoch: u64,
        /// The sender's candidates, at most [`MAX_CANDIDATES`].
        candidates: Vec<Candidate>,
        /// Whether the sender declines the round.
        declined: bool,
    },
    /// Roster gossip (DESIGN.md section 10.3).
    Head {
        /// The serial of the sender's roster.
        serial: Serial,
        /// The hash of that roster.
        roster_hash: RosterHash,
        /// The time of the newest freshness statement the sender holds for that roster; the epoch itself
        /// when it holds none.
        fresh_time: WallTime,
        /// The sequence number of the newest mesh CRL the sender holds; 0 when it holds none.
        crl_number: CrlNumber,
    },
    /// The responder's half of an upgrade.
    Commit {
        /// The `txid` of the probe it answers.
        txid: u64,
    },
    /// Completes an upgrade.
    CommitAck {
        /// The `txid` of the commit it answers.
        txid: u64,
    },
}

/// An address at which a node may be reachable, with its class (DESIGN.md section 6.2).
///
/// The datagram carries the address and the port. An IPv6 flow label and scope id are not sent, and both
/// are 0 in a decoded candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Candidate {
    /// How the sender came by the address, which decides the step of the plan that tries it.
    pub class: CandidateClass,
    /// The address and UDP port.
    pub addr: SocketAddr,
}

impl InBand {
    /// The type byte of the datagram that carries this message.
    pub const fn kind(&self) -> InBandType {
        match self {
            Self::Probe { .. } => InBandType::Probe,
            Self::ProbeAck { .. } => InBandType::ProbeAck,
            Self::PathOffer { .. } => InBandType::PathOffer,
            Self::PathAnswer { .. } => InBandType::PathAnswer,
            Self::Head { .. } => InBandType::Head,
            Self::Commit { .. } => InBandType::Commit,
            Self::CommitAck { .. } => InBandType::CommitAck,
        }
    }
}

/// Decodes one datagram.
///
/// # Errors
///
/// A datagram is rejected whole: when it is longer than [`MAX_DATAGRAM_LEN`] or shorter than its header,
/// when its version is not [`VERSION`], a reserved byte is not zero or its type is unknown, when the body
/// is not the protobuf message of that type, and when a field does not fit its type (an address that is not
/// 4 or 16 bytes or is IPv4-mapped, a port above 65535, an unknown candidate class, more than
/// [`MAX_CANDIDATES`] candidates, a roster hash that is not 32 bytes). An unknown class rejects the whole
/// offer because both sides must compute one plan from the same two lists.
pub fn decode(datagram: &[u8]) -> Result<InBand, InBandError> {
    if datagram.len() > MAX_DATAGRAM_LEN {
        return Err(InBandError::TooLong { len: datagram.len() });
    }
    let Some((&[version, kind, reserved_a, reserved_b], body)) = datagram.split_first_chunk::<HEADER_LEN>()
    else {
        return Err(InBandError::Truncated { got: datagram.len() });
    };
    if version != VERSION {
        return Err(InBandError::Version { got: version });
    }
    if reserved_a != 0 || reserved_b != 0 {
        return Err(InBandError::Reserved);
    }
    let kind =
        InBandType::try_from(u32::from(kind)).map_err(|_unknown| InBandError::UnknownType { got: kind })?;
    match kind {
        InBandType::Probe => {
            let wire::Probe { txid, round, step } = body_of(kind, body)?;
            Ok(InBand::Probe { txid, round, step })
        }
        InBandType::ProbeAck => {
            let ack: wire::ProbeAck = body_of(kind, body)?;
            let absent = ack.observed_ip.is_empty() && ack.observed_port == 0;
            let observed = if absent {
                None
            } else {
                Some(socket_addr(&ack.observed_ip, ack.observed_port)?)
            };
            Ok(InBand::ProbeAck {
                txid: ack.txid,
                observed,
            })
        }
        InBandType::PathOffer => {
            let offer: wire::PathOffer = body_of(kind, body)?;
            let candidates = candidates_from_wire(&offer.candidates)?;
            Ok(InBand::PathOffer {
                offer_id: offer.offer_id,
                epoch: offer.epoch,
                candidates,
            })
        }
        InBandType::PathAnswer => {
            let answer: wire::PathAnswer = body_of(kind, body)?;
            let candidates = candidates_from_wire(&answer.candidates)?;
            let wire::PathAnswer {
                offer_id,
                epoch,
                declined,
                ..
            } = answer;
            Ok(InBand::PathAnswer {
                offer_id,
                epoch,
                candidates,
                declined,
            })
        }
        InBandType::Head => {
            let head: wire::Head = body_of(kind, body)?;
            let roster_hash = RosterHash::try_from(head.roster_hash.as_slice()).map_err(|_len| {
                InBandError::HashLength {
                    got: head.roster_hash.len(),
                }
            })?;
            let (serial, fresh_time, crl_number) = (
                Serial::from(head.serial),
                WallTime::from(head.fresh_time),
                CrlNumber::from(head.crl_number),
            );
            Ok(InBand::Head {
                serial,
                roster_hash,
                fresh_time,
                crl_number,
            })
        }
        InBandType::Commit => {
            let wire::Commit { txid } = body_of(kind, body)?;
            Ok(InBand::Commit { txid })
        }
        InBandType::CommitAck => {
            let wire::CommitAck { txid } = body_of(kind, body)?;
            Ok(InBand::CommitAck { txid })
        }
    }
}

/// Writes the datagram of a message into `out`, replacing what `out` held, so that one buffer serves every
/// send.
///
/// The longest message that encodes, an answer with eight IPv6 candidates, takes 234 bytes, well inside
/// [`MAX_DATAGRAM_LEN`].
///
/// # Errors
///
/// [`InBandError::TooManyCandidates`] and [`InBandError::MappedAddress`], for a message that [`decode`]
/// would reject. `out` is left empty.
pub fn encode(message: &InBand, out: &mut Vec<u8>) -> Result<(), InBandError> {
    out.clear();
    let written = write(message, out);
    if written.is_err() {
        out.clear();
    }
    written
}

/// Appends the header and the body of a message to `out`.
fn write(message: &InBand, out: &mut Vec<u8>) -> Result<(), InBandError> {
    out.extend_from_slice(&[VERSION, message.kind().number(), 0, 0]);
    match *message {
        InBand::Probe { txid, round, step } => append(&wire::Probe { txid, round, step }, out),
        InBand::ProbeAck { txid, observed } => {
            let (observed_ip, observed_port) = match observed {
                Some(addr) => wire_addr(addr)?,
                None => (Vec::new(), 0),
            };
            append(
                &wire::ProbeAck {
                    txid,
                    observed_ip,
                    observed_port,
                },
                out,
            )
        }
        InBand::PathOffer {
            offer_id,
            epoch,
            ref candidates,
        } => {
            let candidates = candidates_to_wire(candidates)?;
            append(
                &wire::PathOffer {
                    offer_id,
                    epoch,
                    candidates,
                },
                out,
            )
        }
        InBand::PathAnswer {
            offer_id,
            epoch,
            ref candidates,
            declined,
        } => {
            let candidates = candidates_to_wire(candidates)?;
            append(
                &wire::PathAnswer {
                    offer_id,
                    epoch,
                    candidates,
                    declined,
                },
                out,
            )
        }
        InBand::Head {
            serial,
            roster_hash,
            fresh_time,
            crl_number,
        } => {
            let (serial, fresh_time, crl_number) = (serial.get(), fresh_time.as_secs(), crl_number.get());
            append(
                &wire::Head {
                    serial,
                    roster_hash: roster_hash.into(),
                    fresh_time,
                    crl_number,
                },
                out,
            )
        }
        InBand::Commit { txid } => append(&wire::Commit { txid }, out),
        InBand::CommitAck { txid } => append(&wire::CommitAck { txid }, out),
    }
}

/// Appends the protobuf body of a datagram to `out`.
fn append(body: &impl Message, out: &mut Vec<u8>) -> Result<(), InBandError> {
    // A `Vec` grows as needed, so prost's only encoding error, a buffer that is too small, cannot occur.
    let len = out.len().saturating_add(body.encoded_len());
    body.encode(out).map_err(|_oom| InBandError::TooLong { len })
}

/// Decodes the protobuf body of a datagram of type `kind`.
fn body_of<M: Message + Default>(kind: InBandType, body: &[u8]) -> Result<M, InBandError> {
    // The cause is dropped on purpose: per-datagram errors are plain data that is counted, not reported.
    M::decode(body).map_err(|_prost| InBandError::Body { kind })
}

/// Converts the candidates of an offer or answer, all of them or none.
fn candidates_from_wire(candidates: &[wire::Candidate]) -> Result<Vec<Candidate>, InBandError> {
    if candidates.len() > MAX_CANDIDATES {
        return Err(InBandError::TooManyCandidates {
            got: candidates.len(),
        });
    }
    let convert = |candidate: &wire::Candidate| {
        let class = CandidateClass::try_from(candidate.class)
            .map_err(|_unknown| InBandError::CandidateClass { got: candidate.class })?;
        Ok(Candidate {
            class,
            addr: socket_addr(&candidate.ip, candidate.port)?,
        })
    };
    candidates.iter().map(convert).collect()
}

/// Converts candidates to their wire shape, all of them or none.
fn candidates_to_wire(candidates: &[Candidate]) -> Result<Vec<wire::Candidate>, InBandError> {
    if candidates.len() > MAX_CANDIDATES {
        return Err(InBandError::TooManyCandidates {
            got: candidates.len(),
        });
    }
    let convert = |candidate: &Candidate| {
        let (ip, port) = wire_addr(candidate.addr)?;
        Ok(wire::Candidate {
            class: candidate.class.into(),
            ip,
            port,
        })
    };
    candidates.iter().map(convert).collect()
}

/// Reads an address of 4 or 16 bytes and its port.
fn socket_addr(ip: &[u8], port: u32) -> Result<SocketAddr, InBandError> {
    let port = u16::try_from(port).map_err(|_range| InBandError::Port { got: port })?;
    if let Ok(narrow) = <[u8; 4]>::try_from(ip) {
        return Ok(SocketAddr::new(IpAddr::from(narrow), port));
    }
    let wide = <[u8; 16]>::try_from(ip).map_err(|_len| InBandError::AddressLength { got: ip.len() })?;
    let ip = Ipv6Addr::from(wide);
    if ip.to_ipv4_mapped().is_some() {
        return Err(InBandError::MappedAddress);
    }
    Ok(SocketAddr::new(IpAddr::V6(ip), port))
}

/// The wire shape of an address: 4 or 16 bytes, and the port.
fn wire_addr(addr: SocketAddr) -> Result<(Vec<u8>, u32), InBandError> {
    let ip = match addr.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => return Err(InBandError::MappedAddress),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    Ok((ip, u32::from(addr.port())))
}
