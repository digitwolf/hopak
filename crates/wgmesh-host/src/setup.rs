//! What `sudo wgmesh setup --ufw --nm` applies (DESIGN.md sections 11.1 and 15.1), as values: the exact
//! commands and the exact file. Nothing here runs a command or writes a file; the binary shows them, asks
//! for confirmation and then does it.
//!
//! The ufw rules are those of the node's roles and, on a gateway with an internet exit, the route rule to
//! each uplink (row 138). An uplink's name comes from the host, and Linux allows names that a shell reads
//! otherwise, such as one with `$` or `;`: a rule for such a name is not offered as a command, and
//! [`ufw_rules_by_hand`] lists it for the user to add, quoted.

use std::fmt;
use std::path::Path;

use crate::doctor::{UfwRule, UfwStatus, missing_ufw_rules};

/// Whether a word reads the same to a shell without quotes: ASCII letters and digits, `_`, `.` and `-`, the
/// characters of the interface names that every tool takes.
pub(crate) fn is_plain_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// Whether `setup` offers a rule as a command: one that names an uplink only if the name is a plain word.
pub(crate) fn offered(rule: UfwRule) -> bool {
    rule.uplink().is_none_or(|uplink| is_plain_word(uplink.as_str()))
}

/// One command, as its arguments. `Display` writes it as a shell would read it; no argument needs
/// quoting.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SetupCommand {
    argv: Vec<String>,
}

impl SetupCommand {
    fn new(argv: Vec<String>) -> Self {
        Self { argv }
    }

    /// The program and its arguments.
    #[inline]
    pub fn argv(&self) -> &[String] {
        &self.argv
    }
}

impl fmt::Display for SetupCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.argv.join(" "))
    }
}

/// The ufw commands that add what the status lacks of `needed`, in the order of `needed`. Every rule when
/// the status cannot be read: `ufw allow` skips a rule it has already. None when ufw is absent or inactive.
/// A rule for an uplink whose name is not a plain word is left out, since a [`SetupCommand`] needs no
/// quoting: [`ufw_rules_by_hand`] lists it.
pub fn ufw_commands(status: &UfwStatus, needed: &[UfwRule]) -> Vec<SetupCommand> {
    missing_ufw_rules(status, needed)
        .into_iter()
        .filter(|&rule| offered(rule))
        .map(|rule| SetupCommand::new(rule.argv()))
        .collect()
}

/// The rules that the status lacks of `needed` and [`ufw_commands`] does not offer: the route rules for an
/// uplink whose name holds a character other than ASCII letters, digits, `_`, `.` and `-`. The binary prints
/// them for the user to add by hand, with the name quoted for the shell.
pub fn ufw_rules_by_hand(status: &UfwStatus, needed: &[UfwRule]) -> Vec<UfwRule> {
    missing_ufw_rules(status, needed)
        .into_iter()
        .filter(|&rule| !offered(rule))
        .collect()
}

/// The `NetworkManager` drop-in that marks the wgmesh interfaces unmanaged, so `NetworkManager` neither takes
/// their addresses nor brings them down (DESIGN.md section 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NmDropIn {
    path: &'static str,
    contents: &'static str,
}

impl NmDropIn {
    /// Where the file goes.
    #[inline]
    pub fn path(&self) -> &'static Path {
        Path::new(self.path)
    }

    /// What the file holds, byte for byte.
    #[inline]
    pub fn contents(&self) -> &'static str {
        self.contents
    }

    /// The command that makes `NetworkManager` read it.
    pub fn reload(&self) -> SetupCommand {
        SetupCommand::new(vec!["systemctl".into(), "reload".into(), "NetworkManager".into()])
    }
}

/// The drop-in of `wgmesh setup --nm`.
///
/// `unmanaged-devices` in the `[keyfile]` section is read since `NetworkManager`'s earliest releases. The
/// key does not add up across files: a later drop-in that sets it as well replaces this one (ISSUES #33).
pub const fn nm_drop_in() -> NmDropIn {
    NmDropIn {
        path: "/etc/NetworkManager/conf.d/90-wgmesh.conf",
        contents: "# Written by `wgmesh setup --nm`: NetworkManager leaves the wgmesh interfaces alone.\n\
                   [keyfile]\n\
                   unmanaged-devices=interface-name:wgm*\n",
    }
}
