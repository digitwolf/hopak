//! The closed sets that travel as numbers (DESIGN.md section 13).
//!
//! The schemas declare these fields as `uint32`, not as protobuf enums: prost reads an enum number it does
//! not know as the default value, and a default is the one thing an unknown number must never become. Each
//! set is a Rust enum here, and a number from the wire becomes one of its values through `TryFrom<u32>`,
//! which fails for a number this version does not know. The caller then counts and drops the object, or
//! reports that an upgrade is required.

use std::fmt;

use crate::error::ValueError;

/// Defines one closed set: the enum, its number, the checked conversion from the wire and its name.
macro_rules! wire_enum {
    (
        $(#[$doc:meta])*
        $name:ident, $what:literal {
            $($(#[$variant_doc:meta])* $variant:ident = $number:literal, $label:literal;)+
        }
    ) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum $name {
            $($(#[$variant_doc])* $variant = $number,)+
        }

        impl $name {
            /// The number that stands for this value on the wire.
            #[inline]
            pub const fn number(self) -> u8 {
                self as u8
            }
        }

        impl TryFrom<u32> for $name {
            type Error = ValueError;

            /// Converts from the wire form. A number this version does not know is an error, never a
            /// default.
            fn try_from(wire: u32) -> Result<Self, ValueError> {
                match wire {
                    $($number => Ok(Self::$variant),)+
                    _ => Err(ValueError::Unknown { what: $what, got: wire }),
                }
            }
        }

        impl From<$name> for u32 {
            fn from(value: $name) -> Self {
                Self::from(value.number())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $label,)+
                })
            }
        }
    };
}

wire_enum! {
    /// What a signature covers: the `kind` of a `Signed` and the kind byte of the signing input (DESIGN.md
    /// section 13.1).
    SignedKind, "signed object kind" {
        /// A roster, signed by an authority.
        Roster = 1, "roster";
        /// A node record, signed by the node's identity key.
        NodeRecord = 2, "node record";
        /// A redemption, signed by the invite credential key.
        Redemption = 3, "redemption";
        /// A freshness statement, signed by a witness's identity key.
        Freshness = 4, "freshness statement";
        /// The control hello. It exists only as a signing input: the `Auth` message carries the bare
        /// signature, and no `Signed` of this kind travels.
        Hello = 5, "hello";
    }
}

wire_enum! {
    /// A signature algorithm: the `alg` of a `Signed` and the type byte of a signature public key, which
    /// are one numbering, so the algorithm always comes from the key (DESIGN.md section 3.1).
    SigAlg, "signature algorithm" {
        /// Ed25519, verified strictly.
        Ed25519 = 1, "Ed25519";
    }
}

impl SigAlg {
    /// The length of a public key of this algorithm, without its type byte.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
        }
    }

    /// The length of a signature of this algorithm.
    pub const fn sig_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
        }
    }
}

wire_enum! {
    /// What a node does when its roster is stale: `freshness_mode` in the roster parameters (DESIGN.md
    /// section 10.3).
    FreshnessMode, "freshness mode" {
        /// The node shows `STALE` in its status and keeps working.
        Warn = 1, "warn";
        /// The node removes every peer except relays and the coordinator host until it is fresh again.
        Enforce = 2, "enforce";
    }
}

wire_enum! {
    /// The class of a candidate address (DESIGN.md section 6.2). The order is the order in which a probe
    /// round tries the classes.
    CandidateClass, "candidate class" {
        /// A private interface address, tried when it is on-link for the other side.
        Local = 1, "local";
        /// A `static_endpoints` entry of the roster member.
        Static = 2, "static";
        /// A mapping that a router made for the WireGuard port.
        Portmapped = 3, "port-mapped";
        /// A globally routable interface address.
        Global = 4, "global";
        /// The address a relay saw the node's WireGuard socket at.
        Reflexive = 5, "reflexive";
    }
}

wire_enum! {
    /// The type byte of an in-band datagram (DESIGN.md section 13.4).
    InBandType, "in-band message type" {
        /// `Probe`.
        Probe = 1, "Probe";
        /// `ProbeAck`.
        ProbeAck = 2, "ProbeAck";
        /// `PathOffer`.
        PathOffer = 3, "PathOffer";
        /// `PathAnswer`.
        PathAnswer = 4, "PathAnswer";
        /// `Head`.
        Head = 5, "Head";
        /// `Commit`.
        Commit = 6, "Commit";
        /// `CommitAck`.
        CommitAck = 7, "CommitAck";
    }
}

wire_enum! {
    /// Why a server cannot serve a request now: the `code` of a `Notice` (DESIGN.md section 13.3).
    NoticeCode, "notice code" {
        /// The server is overloaded.
        Overload = 1, "overload";
        /// The server's store cannot be written.
        StoreUnwritable = 2, "store cannot be written";
        /// The node's software is below the roster's `min_cap`.
        UpgradeRequired = 3, "upgrade required";
    }
}
