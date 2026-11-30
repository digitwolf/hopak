//! What `sudo wgmesh setup --ufw --nm` applies (DESIGN.md sections 11.1 and 15.1), as values: the exact
//! commands and the exact file. Nothing here runs a command or writes a file; the binary shows them, asks
//! for confirmation and then does it.

use std::fmt;
use std::path::Path;

use crate::doctor::{UfwRule, UfwStatus, missing_ufw_rules};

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
pub fn ufw_commands(status: &UfwStatus, needed: &[UfwRule]) -> Vec<SetupCommand> {
    missing_ufw_rules(status, needed)
        .into_iter()
        .map(|rule| SetupCommand::new(rule.argv()))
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
