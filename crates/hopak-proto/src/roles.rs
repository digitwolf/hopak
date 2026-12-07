//! The roles of a roster member (DESIGN.md sections 2.1 and 13.2).

use std::fmt;
use std::ops::BitOr;

use crate::error::ValueError;

/// The roles of a roster member, a bit set: coordinator 1, relay 2, gateway 4, witness 8, exit 16, edge 32.
///
/// A value holds known bits only. A number from the wire with any other bit set does not convert: a new
/// role changes who forwards and who is trusted for what, so a version that does not know it must not guess.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Roles(u32);

impl Roles {
    /// No role: an ordinary node.
    pub const NONE: Self = Self(0);
    /// Stores and forwards signed objects.
    pub const COORDINATOR: Self = Self(1);
    /// Forwards the nested sessions of pairs without a direct path.
    pub const RELAY: Self = Self(2);
    /// Attaches stock WireGuard clients as spokes.
    pub const GATEWAY: Self = Self(4);
    /// Signs freshness statements.
    pub const WITNESS: Self = Self(8);
    /// Serves as an internet exit node for authorized mesh members (DESIGN.md section 5.10, row 166).
    pub const EXIT: Self = Self(16);
    /// Acts as a first-hop perimeter edge router for a local LAN (DESIGN.md section 5.10, row 166).
    pub const EDGE: Self = Self(32);
    /// All four hub roles: coordinator, relay, gateway and witness (a home-only hub).
    pub const ALL: Self = Self(15);
    /// Every defined role bit recognized by this version
    /// (`coordinator | relay | gateway | witness | exit | edge`).
    pub const KNOWN: Self = Self(63);

    /// Each single role with its name, in bit order.
    const NAMES: [(Self, &'static str); 6] = [
        (Self::COORDINATOR, "coordinator"),
        (Self::RELAY, "relay"),
        (Self::GATEWAY, "gateway"),
        (Self::WITNESS, "witness"),
        (Self::EXIT, "exit"),
        (Self::EDGE, "edge"),
    ];

    /// The bits, as they travel on the wire.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every role of `other` is among these.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether this is no role at all.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for Roles {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl TryFrom<u32> for Roles {
    type Error = ValueError;

    /// Converts from the wire form. A bit that names no role is an error.
    fn try_from(wire: u32) -> Result<Self, ValueError> {
        if wire & !Self::KNOWN.0 == 0 {
            Ok(Self(wire))
        } else {
            Err(ValueError::Roles { got: wire })
        }
    }
}

impl From<Roles> for u32 {
    fn from(roles: Roles) -> Self {
        roles.0
    }
}

impl fmt::Display for Roles {
    /// Writes the role names joined by `+`, or `none`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        let held = Self::NAMES.iter().filter(|(role, _)| self.contains(*role));
        for (position, (_, name)) in held.enumerate() {
            if position > 0 {
                f.write_str("+")?;
            }
            f.write_str(name)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Roles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Roles({self})")
    }
}
