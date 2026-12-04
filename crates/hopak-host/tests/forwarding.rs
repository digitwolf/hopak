//! The forwarding flags of the agent's interfaces (DESIGN.md sections 6.7 and 9.2): which flags each kind
//! of node wants, and how [`Forwarding`] reads, sets, finds reset, refuses and clears them, against a
//! directory that stands for `/proc`. Nothing here reads or writes the host's own `/proc/sys`; the
//! namespace tests (`tests/netns.rs`) do the same against a real kernel.
#![cfg(not(miri))]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::path::PathBuf;

use common::{BOX, GW2, HUB, KIOSK, NAS, NEWBOX, STOCK, Scene, T0, VPS, tunnel};
use hopak_core::DeviceId;
use hopak_host::{FilterParams, FlagChange, ForwardFlag, Forwarding, HostState, Proc, SysctlError};

const MESH4: ForwardFlag = ForwardFlag::Ipv4(DeviceId::Mesh);
const GW4: ForwardFlag = ForwardFlag::Ipv4(DeviceId::Gateway);
const MESH6: ForwardFlag = ForwardFlag::Ipv6(DeviceId::Mesh);
const GW6: ForwardFlag = ForwardFlag::Ipv6(DeviceId::Gateway);
/// What a gateway wants, in the order a state lists it.
const GATEWAY: [ForwardFlag; 4] = [MESH4, GW4, MESH6, GW6];

/// Flags of the host that the agent never writes, with values that tell a write apart: `ip_forward`, the
/// `all` and `default` switches, and another interface's flags.
const NOT_OURS: [&str; 7] = [
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.forwarding",
    "net.ipv4.conf.default.forwarding",
    "net.ipv4.conf.eth0.forwarding",
    "net.ipv6.conf.all.forwarding",
    "net.ipv6.conf.default.force_forwarding",
    "net.ipv6.conf.eth0.force_forwarding",
];

/// A directory laid out as `/proc/sys` is, under the target directory.
struct FakeProc {
    dir: tempfile::TempDir,
}

impl FakeProc {
    /// Both interfaces with IPv6 settings, every flag as given; `force` `None` for a kernel without
    /// `force_forwarding`. The flags of [`NOT_OURS`] read `0` without a line end, which no write leaves.
    fn new(ipv4: &str, force: Option<&str>) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("proc")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let fake = Self { dir };
        for name in ["hpk0", "hpk-gw0"] {
            fake.put(&format!("net.ipv4.conf.{name}.forwarding"), ipv4);
            fake.put(&format!("net.ipv6.conf.{name}.disable_ipv6"), "0\n");
            if let Some(force) = force {
                fake.put(&format!("net.ipv6.conf.{name}.force_forwarding"), force);
            }
        }
        for key in NOT_OURS {
            fake.put(key, "0");
        }
        fake
    }

    fn proc(&self) -> Proc {
        Proc::new(self.dir.path())
    }

    fn path(&self, key: &str) -> PathBuf {
        key.split('.')
            .fold(self.dir.path().join("sys"), |path, part| path.join(part))
    }

    fn put(&self, key: &str, value: &str) {
        let path = self.path(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value).unwrap();
    }

    fn get(&self, key: &str) -> String {
        std::fs::read_to_string(self.path(key)).unwrap()
    }

    /// The values of the four flags, in the order of [`GATEWAY`].
    fn ours(&self) -> [String; 4] {
        GATEWAY.map(|flag| self.get(&flag.key()))
    }

    /// Asserts that no flag but the agent's own was written.
    fn assert_others_untouched(&self) {
        for key in NOT_OURS {
            assert_eq!(self.get(key), "0", "{key}");
        }
    }
}

fn faults(forwarding: &Forwarding) -> Vec<ForwardFlag> {
    forwarding.faults().map(hopak_host::FlagFault::flag).collect()
}

#[test]
fn a_gateway_wants_both_flags_of_both_interfaces_and_no_other_node_wants_any() {
    let home = Scene::home();
    let cases = [
        (HUB, vec![STOCK, KIOSK], GATEWAY.to_vec()),
        // A gateway without spokes has its spoke device, and forwards as soon as one is installed.
        (HUB, vec![], GATEWAY.to_vec()),
        (GW2, vec![], GATEWAY.to_vec()),
        (BOX, vec![], vec![]),
        (NAS, vec![], vec![]),
        // A relay-only node forwards IPv6 nested datagrams on hpk0 (DESIGN.md section 6.7).
        (VPS, vec![], vec![MESH6]),
    ];
    for (me, held, wanted) in cases {
        let state = HostState::from_netmap(&home.netmap(me, &held, T0 + 60), FilterParams::default());
        assert_eq!(state.forwarding(), wanted, "node {me}");
    }
    let keys: Vec<String> = GATEWAY.iter().map(ToString::to_string).collect();
    assert_eq!(
        keys,
        [
            "net.ipv4.conf.hpk0.forwarding",
            "net.ipv4.conf.hpk-gw0.forwarding",
            "net.ipv6.conf.hpk0.force_forwarding",
            "net.ipv6.conf.hpk-gw0.force_forwarding",
        ]
    );
    // A newcomer forwards nothing; beside a netmap the tunnel keeps the netmap's flags.
    assert_eq!(HostState::bootstrap(&tunnel(NEWBOX)).forwarding(), []);
    let hub = HostState::from_netmap(&home.netmap(HUB, &[], T0 + 60), FilterParams::default());
    assert_eq!(hub.with_bootstrap(&tunnel(HUB)).forwarding(), GATEWAY);
}

#[test]
fn flags_are_read_first_and_only_the_ones_that_differ_are_written() {
    // IPv4 on already, as `ip_forward = 1` leaves every interface; IPv6 off, as a new interface starts.
    let fake = FakeProc::new("1", Some("0"));
    let mut forwarding = Forwarding::default();
    let changes = forwarding.set(&fake.proc(), &GATEWAY);
    assert_eq!(changes, [FlagChange::Set(MESH6), FlagChange::Set(GW6)]);
    // The IPv4 files still lack the line end a write leaves.
    assert_eq!(fake.ours(), ["1", "1", "1\n", "1\n"]);
    fake.assert_others_untouched();
    assert_eq!(forwarding.kept().collect::<Vec<_>>(), GATEWAY);
    assert_eq!(faults(&forwarding), []);
    assert_eq!((forwarding.resets(), forwarding.refused()), (0, None));
    // Everything right: nothing to write.
    assert_eq!(forwarding.set(&fake.proc(), &GATEWAY), []);
    // A read-only `/proc/sys` whose values are right, as in a container, is never written: a fresh run
    // finds every flag on.
    let mut fresh = Forwarding::default();
    assert_eq!(fresh.set(&fake.proc(), &GATEWAY), []);
    assert_eq!(fresh.kept().collect::<Vec<_>>(), GATEWAY);
}

#[test]
fn a_flag_found_off_after_it_was_on_was_reset_behind_the_agent_and_is_set_again() {
    let fake = FakeProc::new("0", Some("0"));
    let mut forwarding = Forwarding::default();
    let first = forwarding.set(&fake.proc(), &GATEWAY);
    assert_eq!(first, GATEWAY.map(FlagChange::Set));
    assert_eq!(forwarding.resets(), 0, "the first set is no reset");
    // A write of 0 to net.ipv6.conf.all.forwarding clears every force_forwarding, and a change of
    // net.ipv4.ip_forward every IPv4 flag (DESIGN.md section 6.7, row 101).
    fake.put(&MESH6.key(), "0\n");
    fake.put(&GW6.key(), "0\n");
    fake.put(&GW4.key(), "0\n");
    let again = forwarding.set(&fake.proc(), &GATEWAY);
    assert_eq!(
        again,
        [
            FlagChange::Reset(GW4),
            FlagChange::Reset(MESH6),
            FlagChange::Reset(GW6)
        ]
    );
    assert_eq!(forwarding.resets(), 3);
    assert_eq!(fake.ours(), ["1\n", "1\n", "1\n", "1\n"]);
    fake.assert_others_untouched();
}

#[test]
fn a_kernel_without_force_forwarding_gets_no_flag_at_all() {
    // Linux before 6.17: the interfaces have IPv6 settings, but no force_forwarding.
    let fake = FakeProc::new("0", None);
    let mut forwarding = Forwarding::default();
    assert_eq!(forwarding.set(&fake.proc(), &GATEWAY), []);
    assert_eq!(forwarding.refused(), Some(MESH6));
    // All or none: the IPv4 flags, which this kernel has, are not written either.
    assert_eq!(fake.get(&MESH4.key()), "0");
    assert_eq!(fake.get(&GW4.key()), "0");
    assert_eq!(forwarding.kept().count(), 0, "nothing to clear later");
    assert_eq!(faults(&forwarding), [], "the refusal says what is wrong");
    fake.assert_others_untouched();
    // A node that is no gateway any more is refused nothing.
    assert_eq!(forwarding.set(&fake.proc(), &[]), []);
    assert_eq!(forwarding.refused(), None);

    // IPv4 flags that the host's switch turned on, as a namespace or a container inherits them, are left
    // as they are: the agent writes none of the flags, not even to turn them off, and the host's switches
    // decide, with the forward chain as the boundary.
    let inherited = FakeProc::new("1", None);
    let mut forwarding = Forwarding::default();
    assert_eq!(forwarding.set(&inherited.proc(), &GATEWAY), []);
    assert_eq!(forwarding.refused(), Some(MESH6));
    assert_eq!(forwarding.clear(&inherited.proc(), &GATEWAY), []);
    assert_eq!(inherited.get(&MESH4.key()), "1");
    assert_eq!(inherited.get(&GW4.key()), "1");
    assert_eq!(forwarding.kept().count(), 0);

    // An interface without IPv6 settings, as on a host that runs without IPv6, is no old kernel: its
    // flag is a fault, and the others are set.
    let fake = FakeProc::new("0", Some("0"));
    std::fs::remove_dir_all(fake.path("net.ipv6.conf.hpk-gw0")).unwrap();
    let mut forwarding = Forwarding::default();
    let changes = forwarding.set(&fake.proc(), &GATEWAY);
    assert_eq!(
        changes,
        [
            FlagChange::Set(MESH4),
            FlagChange::Set(GW4),
            FlagChange::Set(MESH6)
        ]
    );
    assert_eq!(forwarding.refused(), None);
    let fault = forwarding.faults().next().unwrap();
    assert_eq!(fault.flag(), GW6);
    assert!(matches!(fault.error(), SysctlError::Missing { .. }), "{fault:?}");
}

#[test]
fn a_flag_that_cannot_be_read_is_a_fault_and_the_others_are_set_all_the_same() {
    let fake = FakeProc::new("0", Some("0"));
    // A directory where the file should be: reading it fails.
    let blocked = fake.path(&GW4.key());
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    let mut forwarding = Forwarding::default();
    let changes = forwarding.set(&fake.proc(), &GATEWAY);
    assert_eq!(
        changes,
        [
            FlagChange::Set(MESH4),
            FlagChange::Set(MESH6),
            FlagChange::Set(GW6)
        ]
    );
    let fault = forwarding.faults().next().unwrap();
    assert_eq!(fault.flag(), GW4);
    assert!(matches!(fault.error(), SysctlError::Read(_)), "{fault:?}");
    let text = hopak_proto::chain(fault).to_string();
    assert!(
        text.starts_with("forwarding flag net.ipv4.conf.hpk-gw0.forwarding: reading "),
        "{text}"
    );
    // Kept all the same, so that it is cleared with the role.
    assert_eq!(forwarding.kept().collect::<Vec<_>>(), GATEWAY);
    // The next call tries again, and the fault is over once the flag is set.
    std::fs::remove_dir(&blocked).unwrap();
    fake.put(&GW4.key(), "0\n");
    assert_eq!(forwarding.set(&fake.proc(), &GATEWAY), [FlagChange::Set(GW4)]);
    assert_eq!(faults(&forwarding), []);
}

#[test]
fn a_role_that_goes_clears_what_this_run_wanted_and_nothing_else() {
    let fake = FakeProc::new("1", Some("0"));
    let mut forwarding = Forwarding::default();
    forwarding.set(&fake.proc(), &GATEWAY);
    // Still a gateway: nothing to clear.
    assert_eq!(forwarding.clear(&fake.proc(), &GATEWAY), []);
    // The role went: every flag the run wanted goes off, the IPv4 ones that were on before it too.
    let cleared = forwarding.clear(&fake.proc(), &[]);
    assert_eq!(cleared, GATEWAY.map(FlagChange::Cleared));
    assert_eq!(fake.ours(), ["0\n", "0\n", "0\n", "0\n"]);
    assert_eq!(forwarding.kept().count(), 0);
    fake.assert_others_untouched();
    // Cleared once: nothing more to do.
    assert_eq!(forwarding.clear(&fake.proc(), &[]), []);

    // A run that never wanted them leaves flags that something else set alone.
    let inherited = FakeProc::new("1", Some("1"));
    let mut never = Forwarding::default();
    assert_eq!(never.clear(&inherited.proc(), &[]), []);
    assert_eq!(never.set(&inherited.proc(), &[]), []);
    assert_eq!(inherited.ours(), ["1", "1", "1", "1"]);

    // A restart, then the role goes: the new run found the flags on, wanted them, and clears them.
    let mut restarted = Forwarding::default();
    assert_eq!(restarted.set(&inherited.proc(), &GATEWAY), []);
    assert_eq!(
        restarted.clear(&inherited.proc(), &[]),
        GATEWAY.map(FlagChange::Cleared)
    );
    inherited.assert_others_untouched();
}

#[test]
fn a_flag_that_cannot_be_cleared_stays_kept_and_one_whose_interface_is_gone_is_forgotten() {
    let fake = FakeProc::new("0", Some("0"));
    let mut forwarding = Forwarding::default();
    forwarding.set(&fake.proc(), &GATEWAY);
    // hpk-gw0 is gone with its flags; hpk0's IPv4 flag cannot be read.
    std::fs::remove_dir_all(fake.path("net.ipv4.conf.hpk-gw0")).unwrap();
    std::fs::remove_dir_all(fake.path("net.ipv6.conf.hpk-gw0")).unwrap();
    let blocked = fake.path(&MESH4.key());
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    let cleared = forwarding.clear(&fake.proc(), &[]);
    assert_eq!(cleared, [FlagChange::Cleared(MESH6)]);
    assert_eq!(forwarding.kept().collect::<Vec<_>>(), [MESH4]);
    assert_eq!(faults(&forwarding), [MESH4]);
    // The next call tries again.
    std::fs::remove_dir(&blocked).unwrap();
    fake.put(&MESH4.key(), "1\n");
    assert_eq!(forwarding.clear(&fake.proc(), &[]), [FlagChange::Cleared(MESH4)]);
    assert_eq!(forwarding.kept().count(), 0);
    assert_eq!(faults(&forwarding), []);
}

#[test]
fn kept_flags_go_off_while_no_table_is_in_force_and_come_back_without_a_reset() {
    let fake = FakeProc::new("0", Some("0"));
    let mut forwarding = Forwarding::default();
    forwarding.set(&fake.proc(), &GATEWAY);
    // One of them is off already, and one cannot be read.
    fake.put(&GW4.key(), "0\n");
    let blocked = fake.path(&MESH6.key());
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    let suspended = forwarding.suspend(&fake.proc());
    assert_eq!(
        suspended,
        [FlagChange::Suspended(MESH4), FlagChange::Suspended(GW6)]
    );
    assert_eq!(fake.get(&MESH4.key()), "0\n");
    assert_eq!(fake.get(&GW6.key()), "0\n");
    assert_eq!(faults(&forwarding), [MESH6]);
    // Still kept: the role wants them, and they go on again with the table.
    assert_eq!(forwarding.kept().collect::<Vec<_>>(), GATEWAY);
    fake.assert_others_untouched();
    std::fs::remove_dir(&blocked).unwrap();
    fake.put(&MESH6.key(), "1\n");
    assert_eq!(forwarding.suspend(&fake.proc()), [FlagChange::Suspended(MESH6)]);
    assert_eq!(faults(&forwarding), []);
    assert_eq!(forwarding.suspend(&fake.proc()), [], "off already");
    // The table is in force again: every flag is set, and none counts as a reset.
    assert_eq!(
        forwarding.set(&fake.proc(), &GATEWAY),
        GATEWAY.map(FlagChange::Set)
    );
    assert_eq!(forwarding.resets(), 0);
    assert_eq!(fake.ours(), ["1\n", "1\n", "1\n", "1\n"]);

    // A run that keeps nothing, as one that never was a gateway or that a kernel refuses, writes nothing.
    let inherited = FakeProc::new("1", Some("1"));
    let mut never = Forwarding::default();
    assert_eq!(never.suspend(&inherited.proc()), []);
    let mut refused = Forwarding::default();
    let old = FakeProc::new("1", None);
    refused.set(&old.proc(), &GATEWAY);
    assert_eq!(refused.suspend(&old.proc()), []);
    assert_eq!(inherited.ours(), ["1", "1", "1", "1"]);
    assert_eq!(old.get(&MESH4.key()), "1");
}
