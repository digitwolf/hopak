//! The uplink flags of the internet exit (DESIGN.md section 9.2, decision-log row 138): interface names,
//! the ownership record, the text of table `inet hopak-exit`, and how [`Uplinks`] reads, sets, finds,
//! gives up, suspends and clears the flags against a directory that stands for `/proc`. Each test drives
//! the tracker in the order `LinuxHost::apply` does, with the exit table's load as a value. Nothing here
//! reads or writes the host's own `/proc/sys`; the namespace tests (`tests/netns.rs`) do the same against
//! a real kernel.
#![cfg(not(miri))]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use common::{BOX, HUB, KIOSK, STOCK, Scene, T0};
use hopak_host::{
    FilterParams, HostState, IfName, IfNameError, Proc, RecordError, UplinkChange, UplinkFault, UplinkRecord,
    Uplinks, exit_table_text,
};
use proptest::prelude::*;

/// The boot id of the fake `/proc`, made up for these tests.
const BOOT: &str = "00000000-0000-4000-8000-000000000001";
/// Another boot's id, as a record written before a reboot holds it.
const EARLIER_BOOT: &str = "00000000-0000-4000-8000-000000000002";

fn name(text: &str) -> IfName {
    IfName::new(text).unwrap()
}

fn names(texts: &[&str]) -> Vec<IfName> {
    texts.iter().map(|text| name(text)).collect()
}

/// The host's interfaces by name, with their indexes.
fn links(pairs: &[(&str, u32)]) -> BTreeMap<IfName, u32> {
    pairs.iter().map(|(text, index)| (name(text), *index)).collect()
}

/// A directory laid out as `/proc/sys` is, with the record file beside it.
struct FakeProc {
    dir: tempfile::TempDir,
}

impl FakeProc {
    /// `ip_forward` at `ip_forward`, the boot id, and the IPv4 forwarding flag of each interface as given.
    fn new(ip_forward: &str, flags: &[(&str, &str)]) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("uplink")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let fake = Self { dir };
        fake.put("sys/net/ipv4/ip_forward", ip_forward);
        fake.put("sys/kernel/random/boot_id", &format!("{BOOT}\n"));
        for (interface, value) in flags {
            fake.set(interface, value);
        }
        fake
    }

    fn proc(&self) -> Proc {
        Proc::new(self.dir.path().join("proc"))
    }

    fn record(&self) -> PathBuf {
        self.dir.path().join("uplink-forwarding")
    }

    fn put(&self, path: &str, value: &str) {
        let path = self.dir.path().join("proc").join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value).unwrap();
    }

    /// Sets an interface's flag, as the kernel or something behind the agent would.
    fn set(&self, interface: &str, value: &str) {
        self.put(&format!("sys/net/ipv4/conf/{interface}/forwarding"), value);
    }

    /// An interface's flag, without its line end.
    fn get(&self, interface: &str) -> String {
        let path = self
            .dir
            .path()
            .join("proc/sys/net/ipv4/conf")
            .join(interface)
            .join("forwarding");
        std::fs::read_to_string(path).unwrap().trim().to_owned()
    }

    /// The record file's text, or `None` if there is none.
    fn recorded(&self) -> Option<String> {
        std::fs::read_to_string(self.record()).ok()
    }
}

/// One apply, in the order of `LinuxHost::apply`: owned flags no longer wanted cleared first, the record
/// written again; then, last, the wanted flags read, the planned writes recorded, the exit table loaded
/// (`table` says whether it could be), owned flags turned off without it, the writes made, and the record
/// written again. The forwarding flags of `hpk0` and `hpk-gw0` and the tables are not modelled.
fn apply(
    uplinks: &mut Uplinks,
    proc: &Proc,
    wanted: &[IfName],
    links: &BTreeMap<IfName, u32>,
    table: bool,
) -> Vec<UplinkChange> {
    let mut changes = uplinks.clear(proc, wanted, links);
    uplinks.record(proc, []);
    if wanted.is_empty() {
        return changes;
    }
    let plan = uplinks.plan(proc, wanted, links);
    let planned: Vec<(IfName, u32)> = plan.writes().collect();
    let recorded = planned.is_empty() || uplinks.record(proc, planned);
    if !table {
        changes.extend(uplinks.suspend(proc, links));
    }
    changes.extend(uplinks.commit(proc, plan, recorded && table));
    uplinks.record(proc, []);
    changes
}

fn owned(uplinks: &Uplinks) -> Vec<IfName> {
    uplinks.owned().collect()
}

fn found_on(uplinks: &Uplinks) -> Vec<IfName> {
    uplinks.found_on().collect()
}

fn faults(uplinks: &Uplinks) -> Vec<String> {
    uplinks.faults().map(ToString::to_string).collect()
}

// Names.

#[test]
fn a_name_is_one_safe_component_of_a_path_an_nft_rule_and_a_record_line() {
    for good in [
        "eth0",
        "eth0.100",
        "wlp0s20f3",
        "enp3s0f1np1.100",
        "br-0123456789ab",
        "ppp0",
        "usb0",
        "bond0@x",
        "a",
    ] {
        let parsed = IfName::new(good).unwrap();
        assert_eq!(parsed.as_str(), good);
        assert_eq!(parsed.to_string(), good);
        assert_eq!(good.parse::<IfName>(), Ok(parsed));
        assert_eq!(IfName::try_from(good), Ok(parsed));
    }
    let refused = [
        ("", IfNameError::Length),
        ("enp3s0f1np1.1000", IfNameError::Length),
        (".", IfNameError::Dots),
        ("..", IfNameError::Dots),
        ("a/b", IfNameError::Character),
        ("a b", IfNameError::Character),
        ("a:b", IfNameError::Character),
        ("a\"b", IfNameError::Character),
        ("a\\b", IfNameError::Character),
        ("eth*", IfNameError::Character),
        ("a\tb", IfNameError::Character),
        ("a\0b", IfNameError::Character),
        ("eth\u{e9}", IfNameError::Character),
        ("lo", IfNameError::Reserved),
        ("all", IfNameError::Reserved),
        ("default", IfNameError::Reserved),
        ("hpk0", IfNameError::Ours),
        ("hpk-gw0", IfNameError::Ours),
        ("hpkx", IfNameError::Ours),
    ];
    for (bad, why) in refused {
        assert_eq!(IfName::new(bad), Err(why), "{bad:?}");
    }
    assert_eq!(
        name("eth0.100").forwarding_key(),
        "net.ipv4.conf.eth0/100.forwarding"
    );
    assert_eq!(format!("{:?}", name("up0")), "IfName(\"up0\")");
}

proptest! {
    /// Whatever text comes in, a name it gives is that text, one path component, and safe inside quotes.
    #[test]
    fn a_name_that_is_taken_is_the_text_and_safe_everywhere_it_goes(text in "\\PC{0,20}") {
        if let Ok(parsed) = IfName::new(&text) {
            prop_assert_eq!(parsed.as_str(), text.as_str());
            prop_assert!((1..=15).contains(&text.len()));
            prop_assert!(text != "." && text != "..");
            prop_assert!(text.bytes().all(|byte| byte.is_ascii_graphic()
                && !b"/:\"\\*".contains(&byte)));
            prop_assert!(!text.starts_with("hpk"));
        }
    }
}

// The exit table.

/// DESIGN.md section 8.3: one rule per uplink, which lets through what leaves on `hpk-gw0` and what leaves
/// on the same uplink. With `br_netfilter` the kernel hands IPv4 bridged across a bridge uplink to the
/// forward hook with the bridge as both interfaces, so a rule without the uplink in its set would drop every
/// frame between the bridge's ports.
#[test]
fn the_exit_table_drops_ipv4_entering_an_owned_uplink_unless_it_leaves_through_hpk_gw0_or_the_uplink() {
    let one: BTreeSet<IfName> = names(&["up0"]).into_iter().collect();
    assert_eq!(
        exit_table_text(&one),
        concat!(
            "# Table inet hopak-exit, generated by hopak (DESIGN.md sections 8.3 and 9.2).\n",
            "table inet hopak-exit\n",
            "delete table inet hopak-exit\n",
            "table inet hopak-exit {\n",
            "\tchain forward {\n",
            "\t\ttype filter hook forward priority filter - 10; policy accept;\n",
            "\t\tmeta nfproto ipv4 iifname \"up0\" oifname != { \"hpk-gw0\", \"hpk0\", \"up0\" } drop\n",
            "\t}\n",
            "}\n",
        )
    );
    // A bridge uplink: frames bridged between its ports enter and leave by the bridge, and pass.
    let bridge: BTreeSet<IfName> = names(&["br0"]).into_iter().collect();
    assert!(
        exit_table_text(&bridge).contains(
            "\t\tmeta nfproto ipv4 iifname \"br0\" oifname != { \"br0\", \"hpk-gw0\", \"hpk0\" } drop\n"
        ),
        "{}",
        exit_table_text(&bridge)
    );
    // Several: one rule each, in rising order whatever order they came in, so that what enters one uplink
    // and leaves by another is still dropped. Each set is in the order of its bytes, as `nft list` prints
    // a set of names.
    let several: BTreeSet<IfName> = names(&["wlan0", "up0", "eth0.100"]).into_iter().collect();
    let text = exit_table_text(&several);
    let rules: Vec<&str> = text.lines().filter(|line| line.ends_with(" drop")).collect();
    assert_eq!(
        rules,
        [
            "\t\tmeta nfproto ipv4 iifname \"eth0.100\" \
             oifname != { \"eth0.100\", \"hpk-gw0\", \"hpk0\" } drop",
            "\t\tmeta nfproto ipv4 iifname \"up0\" oifname != { \"hpk-gw0\", \"hpk0\", \"up0\" } drop",
            "\t\tmeta nfproto ipv4 iifname \"wlan0\" oifname != { \"hpk-gw0\", \"hpk0\", \"wlan0\" } drop",
        ],
        "{text}"
    );
    assert_eq!(text.matches("drop").count(), 3, "{text}");
}

// The record.

#[test]
fn a_record_reads_back_as_it_was_written() {
    let flags: BTreeMap<IfName, u32> = [(name("wlan0"), 3), (name("eth0.100"), 12)].into();
    let record = UplinkRecord::new(BOOT, flags.clone()).unwrap();
    let text = record.to_text();
    assert_eq!(text, format!("{BOOT}\neth0.100 12\nwlan0 3\n"));
    let read = UplinkRecord::parse(text.as_bytes()).unwrap();
    assert_eq!(read, record);
    assert_eq!((read.boot_id(), read.flags()), (BOOT, &flags));
    let empty = UplinkRecord::new(BOOT, BTreeMap::new()).unwrap();
    assert_eq!(UplinkRecord::parse(empty.to_text().as_bytes()), Ok(empty));
}

#[test]
fn a_record_that_is_not_one_says_where() {
    let long = format!("{BOOT}\n{}", "eth0 2\n".repeat(600));
    let cases: [(&[u8], RecordError); 13] = [
        (b"", RecordError::Unterminated),
        (b"\n", RecordError::BootId),
        (BOOT.as_bytes(), RecordError::Unterminated),
        (b"not a boot id\n", RecordError::BootId),
        (b"\xFF\n", RecordError::Text),
        (long.as_bytes(), RecordError::TooLong),
        (b"b\neth0\n", RecordError::Line { line: 2 }),
        (b"b\neth0 2 3\n", RecordError::Line { line: 2 }),
        (b"b\neth0 0\n", RecordError::Line { line: 2 }),
        (b"b\neth0 +2\n", RecordError::Line { line: 2 }),
        (b"b\neth0 2\nhpk0 3\n", RecordError::Line { line: 3 }),
        (b"b\neth0 2\n\n", RecordError::Line { line: 3 }),
        (b"b\neth0 2\neth0 3\n", RecordError::Duplicate { line: 3 }),
    ];
    for (bytes, error) in cases {
        assert_eq!(
            UplinkRecord::parse(bytes),
            Err(error),
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    assert_eq!(
        UplinkRecord::new("not a boot id", BTreeMap::new()),
        Err(RecordError::BootId)
    );
}

proptest! {
    /// No bytes make the reader panic, and what it reads writes back to a text that reads the same.
    #[test]
    fn any_bytes_read_as_a_record_or_an_error(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(record) = UplinkRecord::parse(&bytes) {
            prop_assert_eq!(UplinkRecord::parse(record.to_text().as_bytes()), Ok(record));
        }
    }

    /// Lines near the record's own form, so that most cases get past the first line.
    #[test]
    fn record_like_text_reads_as_a_record_or_an_error(
        lines in proptest::collection::vec("[a-z0-9.*/ -]{0,6} [0-9+]{0,11}", 0..8),
    ) {
        let text = lines.iter().fold(format!("{BOOT}\n"), |mut text, line| {
            text.push_str(line);
            text.push('\n');
            text
        });
        if let Ok(record) = UplinkRecord::parse(text.as_bytes()) {
            prop_assert_eq!(record.flags().len(), lines.len());
            prop_assert_eq!(record.to_text().lines().count(), lines.len() + 1);
            prop_assert_eq!(UplinkRecord::parse(record.to_text().as_bytes()), Ok(record));
        }
    }

    /// Every record the tracker can write reads back as itself.
    #[test]
    fn every_record_reads_back(
        flags in proptest::collection::btree_map("[a-z][a-z0-9.-]{0,14}", 1..=u32::MAX, 0..=32),
    ) {
        let flags: BTreeMap<IfName, u32> = flags
            .into_iter()
            .filter_map(|(text, index)| Some((IfName::new(&text).ok()?, index)))
            .collect();
        let record = UplinkRecord::new(BOOT, flags).unwrap();
        prop_assert!(record.to_text().len() <= UplinkRecord::MAX_LEN);
        prop_assert_eq!(UplinkRecord::parse(record.to_text().as_bytes()), Ok(record));
    }
}

// The tracker.

#[test]
fn a_flag_the_agent_set_is_recorded_and_cleared_when_no_exit_wants_it() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut uplinks = Uplinks::load(fake.record());
    assert!(uplinks.is_idle());
    let set = apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    assert_eq!(set, [UplinkChange::Set(name("eth0"))]);
    assert_eq!(fake.get("eth0"), "1");
    assert_eq!(owned(&uplinks), names(&["eth0"]));
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\neth0 2\n")));
    // Again: nothing to do.
    assert_eq!(apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true), []);
    // The grant goes: cleared, and the record says so.
    let cleared = apply(&mut uplinks, &proc, &[], &here, true);
    assert_eq!(cleared, [UplinkChange::Cleared(name("eth0"))]);
    assert_eq!(fake.get("eth0"), "0");
    assert_eq!(owned(&uplinks), []);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    assert!(uplinks.is_idle());
    assert_eq!(faults(&uplinks), Vec::<String>::new());
    assert_eq!(uplinks.resets(), 0);
}

#[test]
fn a_flag_found_on_is_used_and_never_written_or_cleared() {
    let fake = FakeProc::new("1", &[("eth0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut uplinks = Uplinks::load(fake.record());
    assert_eq!(apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true), []);
    assert_eq!(found_on(&uplinks), names(&["eth0"]));
    assert_eq!(owned(&uplinks), []);
    // Nothing owned, so nothing recorded: no record file at all.
    assert_eq!(fake.recorded(), None);
    // Neither suspended nor cleared.
    assert_eq!(uplinks.suspend(&proc, &here), []);
    assert_eq!(apply(&mut uplinks, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "1");
    assert!(uplinks.is_idle());
    // Found on with `ip_forward` at 0 too, as a sysctl.d line for that interface sets it.
    fake.put("sys/net/ipv4/ip_forward", "0");
    assert_eq!(apply(&mut uplinks, &proc, &names(&["eth0"]), &here, false), []);
    assert_eq!(apply(&mut uplinks, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "1");
}

/// A flag found on belongs to the exit only while an exit wants it. The host makes no call for an idle
/// tracker, so one that found a flag on is not idle until a clear without that uplink forgets it; otherwise
/// `status` would go on naming an uplink of an exit that ended, or of a node that is no member.
#[test]
fn a_flag_found_on_is_forgotten_by_the_first_clear_that_does_not_want_it() {
    let fake = FakeProc::new("1", &[("eth0", "1"), ("wlan0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2), ("wlan0", 3)]));
    let mut uplinks = Uplinks::load(fake.record());
    assert!(uplinks.is_idle());
    assert_eq!(apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true), []);
    assert_eq!(found_on(&uplinks), names(&["eth0"]));
    assert!(
        !uplinks.is_idle(),
        "the host must run one clear for the flag found on"
    );
    // The default route moved: the old uplink leaves the list at the clear, before the set step looks.
    assert_eq!(uplinks.clear(&proc, &names(&["wlan0"]), &here), []);
    assert_eq!(found_on(&uplinks), []);
    assert_eq!(apply(&mut uplinks, &proc, &names(&["wlan0"]), &here, true), []);
    assert_eq!(found_on(&uplinks), names(&["wlan0"]));
    // The grant ends, or the node is no member: what `LinuxHost::clear_uplinks` runs.
    assert_eq!(uplinks.clear(&proc, &[], &here), []);
    assert!(uplinks.record(&proc, []));
    assert_eq!(found_on(&uplinks), []);
    assert!(uplinks.is_idle());
    assert_eq!(
        (fake.get("eth0").as_str(), fake.get("wlan0").as_str()),
        ("1", "1")
    );
    assert_eq!(fake.recorded(), None);
    assert_eq!(faults(&uplinks), Vec::<String>::new());
}

#[test]
fn an_owned_flag_is_given_up_and_left_on_while_ip_forward_reads_1() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    // Docker starts and turns the host's forwarding on.
    fake.put("sys/net/ipv4/ip_forward", "1");
    let gone = apply(&mut uplinks, &proc, &[], &here, true);
    assert_eq!(gone, [UplinkChange::GivenUp(name("eth0"))]);
    assert_eq!(fake.get("eth0"), "1");
    assert_eq!(owned(&uplinks), []);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // The same holds for a suspension.
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let proc = fake.proc();
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    fake.put("sys/net/ipv4/ip_forward", "1");
    assert_eq!(
        uplinks.suspend(&proc, &here),
        [UplinkChange::GivenUp(name("eth0"))]
    );
    assert_eq!(fake.get("eth0"), "1");
}

/// ISSUES #85: a host that turns `ip_forward` on during a grant gets the flag, and with it the forwarding
/// from the uplink that the exit table would drop, back at the next set step.
#[test]
fn an_owned_flag_is_given_up_at_the_set_step_once_the_host_turns_ip_forward_on() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let wanted = names(&["eth0"]);
    let mut uplinks = Uplinks::load(fake.record());
    assert_eq!(
        apply(&mut uplinks, &proc, &wanted, &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    // Docker starts during the grant: the kernel writes 1 to every flag, and this one read 1 already.
    fake.put("sys/net/ipv4/ip_forward", "1");
    let plan = uplinks.plan(&proc, &wanted, &here);
    assert_eq!(plan.given_up().collect::<Vec<_>>(), wanted);
    assert!(plan.is_empty(), "{plan:?}");
    assert_eq!(owned(&uplinks), []);
    assert_eq!(found_on(&uplinks), wanted);
    // The exit table goes with the last owned flag, and the record follows.
    assert_eq!(uplinks.table_wanted(&plan), BTreeSet::new());
    // Reported whether or not the exit table could be brought to the flags.
    assert_eq!(
        uplinks.commit(&proc, plan, false),
        [UplinkChange::GivenUp(name("eth0"))]
    );
    assert!(uplinks.record(&proc, []));
    assert_eq!(fake.get("eth0"), "1");
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // Found on from now on: used, never written or cleared.
    assert_eq!(apply(&mut uplinks, &proc, &wanted, &here, true), []);
    assert_eq!(found_on(&uplinks), wanted);
    assert_eq!(apply(&mut uplinks, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "1");
    assert!(uplinks.is_idle());
    assert_eq!(faults(&uplinks), Vec::<String>::new());
    // `ip_forward` back at 0 writes 0 to every flag: the next grant sets it as new, and counts no reset.
    fake.put("sys/net/ipv4/ip_forward", "0");
    fake.set("eth0", "0");
    assert_eq!(
        apply(&mut uplinks, &proc, &wanted, &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(uplinks.resets(), 0);

    // The same after a restart: the record of this boot lists the flag, which reads 1 under `ip_forward`.
    let fake = FakeProc::new("1", &[("eth0", "1")]);
    std::fs::write(fake.record(), format!("{BOOT}\neth0 2\n")).unwrap();
    let mut restarted = Uplinks::load(fake.record());
    assert_eq!(
        apply(&mut restarted, &fake.proc(), &wanted, &here, true),
        [UplinkChange::GivenUp(name("eth0"))]
    );
    assert_eq!(
        (owned(&restarted), found_on(&restarted)),
        (vec![], wanted.clone())
    );
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    assert_eq!(fake.get("eth0"), "1");
}

/// A flag the host turned off by hand under `ip_forward` at 1 is written and owned, then given up at the
/// next set step and left on: the agent cannot tell its 1 from the host's (DESIGN.md section 9.2).
#[test]
fn a_flag_written_while_ip_forward_reads_1_is_given_up_at_the_next_set_step() {
    let fake = FakeProc::new("1", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let wanted = names(&["eth0"]);
    let mut uplinks = Uplinks::load(fake.record());
    assert_eq!(
        apply(&mut uplinks, &proc, &wanted, &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\neth0 2\n")));
    assert_eq!(
        apply(&mut uplinks, &proc, &wanted, &here, true),
        [UplinkChange::GivenUp(name("eth0"))]
    );
    assert_eq!(found_on(&uplinks), wanted);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    assert_eq!(apply(&mut uplinks, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "1");
}

/// While `ip_forward` cannot be read, an owned flag that reads 1 stays owned, with a fault, and the exit
/// table stays with it; once it reads 1, the flag is given up and the fault is over.
#[test]
fn an_owned_flag_stays_owned_while_ip_forward_cannot_be_read() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let wanted = names(&["eth0"]);
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &wanted, &here, true);
    // A directory where the switch should be: reading it fails.
    let switch = fake.dir.path().join("proc/sys/net/ipv4/ip_forward");
    std::fs::remove_file(&switch).unwrap();
    std::fs::create_dir(&switch).unwrap();
    let plan = uplinks.plan(&proc, &wanted, &here);
    assert_eq!(plan.given_up().count(), 0);
    assert_eq!(uplinks.table_wanted(&plan), wanted.iter().copied().collect());
    assert_eq!(uplinks.commit(&proc, plan, true), []);
    assert_eq!(owned(&uplinks), wanted);
    assert_eq!(faults(&uplinks), ["forwarding flag of uplink eth0"]);
    uplinks.record(&proc, []);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\neth0 2\n")));
    std::fs::remove_dir(&switch).unwrap();
    fake.put("sys/net/ipv4/ip_forward", "1");
    assert_eq!(
        apply(&mut uplinks, &proc, &wanted, &here, true),
        [UplinkChange::GivenUp(name("eth0"))]
    );
    assert_eq!(faults(&uplinks), Vec::<String>::new());
    assert_eq!(fake.get("eth0"), "1");
}

#[test]
fn a_suspension_turns_off_the_owned_flags_alone_and_the_next_apply_sets_them_as_new() {
    let fake = FakeProc::new("0", &[("eth0", "0"), ("wlan0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2), ("wlan0", 3)]));
    let mut uplinks = Uplinks::load(fake.record());
    let both = names(&["eth0", "wlan0"]);
    assert_eq!(
        apply(&mut uplinks, &proc, &both, &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(found_on(&uplinks), names(&["wlan0"]));
    let suspended = uplinks.suspend(&proc, &here);
    assert_eq!(suspended, [UplinkChange::Suspended(name("eth0"))]);
    assert_eq!(
        (fake.get("eth0").as_str(), fake.get("wlan0").as_str()),
        ("0", "1")
    );
    uplinks.record(&proc, []);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    assert_eq!(
        apply(&mut uplinks, &proc, &both, &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(uplinks.resets(), 0);
}

/// While the host's interfaces cannot be read and the exit table is not in force, the owned flags go off by
/// name, each taken to be on the interface it was written on, rather than stay on with nothing to hold back
/// what they let in; a flag found on stays, and `net.ipv4.ip_forward` at 1 gives a flag up as ever.
#[test]
fn without_the_interfaces_a_suspension_turns_the_owned_flags_off_by_name() {
    let fake = FakeProc::new("0", &[("eth0", "0"), ("wlan0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2), ("wlan0", 3)]));
    let wanted = names(&["eth0", "wlan0"]);
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &wanted, &here, true);
    assert_eq!(owned(&uplinks), names(&["eth0"]));
    assert_eq!(
        uplinks.suspend_unread(&proc),
        [UplinkChange::Suspended(name("eth0"))]
    );
    assert_eq!(
        (fake.get("eth0").as_str(), fake.get("wlan0").as_str()),
        ("0", "1")
    );
    assert_eq!(owned(&uplinks), []);
    assert!(uplinks.record(&proc, []));
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // Right after a restart in the same boot, before any step read the interfaces: the record's flag is
    // owned, and goes off.
    apply(&mut uplinks, &proc, &wanted, &here, true);
    assert_eq!(fake.get("eth0"), "1");
    let mut restarted = Uplinks::load(fake.record());
    assert_eq!(
        restarted.suspend_unread(&proc),
        [UplinkChange::Suspended(name("eth0"))]
    );
    assert_eq!(fake.get("eth0"), "0");
    // Under `ip_forward` at 1 the flag is the host's as well: given up and left on.
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &wanted, &here, true);
    fake.put("sys/net/ipv4/ip_forward", "1");
    assert_eq!(
        uplinks.suspend_unread(&proc),
        [UplinkChange::GivenUp(name("eth0"))]
    );
    assert_eq!(fake.get("eth0"), "1");
    assert_eq!(owned(&uplinks), []);
}

#[test]
fn nothing_is_written_while_the_exit_table_cannot_be_loaded_and_owned_flags_go_off() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut uplinks = Uplinks::load(fake.record());
    assert_eq!(apply(&mut uplinks, &proc, &names(&["eth0"]), &here, false), []);
    assert_eq!(fake.get("eth0"), "0");
    assert_eq!(owned(&uplinks), []);
    // The record listed it before the load was tried, and lists nothing once nothing is owned.
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // Owned, then the table cannot be loaded again: the flag goes off until it can.
    apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    assert_eq!(fake.get("eth0"), "1");
    let off = apply(&mut uplinks, &proc, &names(&["eth0"]), &here, false);
    assert_eq!(off, [UplinkChange::Suspended(name("eth0"))]);
    assert_eq!(fake.get("eth0"), "0");
    assert_eq!(
        apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
}

#[test]
fn a_restart_with_no_grant_clears_a_flag_recorded_in_this_boot() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut first = Uplinks::load(fake.record());
    apply(&mut first, &proc, &names(&["eth0"]), &here, true);
    drop(first);
    // The grant goes while the agent is stopped.
    let mut second = Uplinks::load(fake.record());
    assert!(!second.is_idle(), "a recorded flag must be looked at");
    assert_eq!(owned(&second), [], "compared with the boot at the first step");
    let cleared = apply(&mut second, &proc, &[], &here, true);
    assert_eq!(cleared, [UplinkChange::Cleared(name("eth0"))]);
    assert_eq!(fake.get("eth0"), "0");
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // A restart with the grant still on owns it again and writes nothing; once this run has seen it on,
    // a 0 is a reset.
    let mut first = Uplinks::load(fake.record());
    apply(&mut first, &proc, &names(&["eth0"]), &here, true);
    let mut second = Uplinks::load(fake.record());
    assert_eq!(apply(&mut second, &proc, &names(&["eth0"]), &here, true), []);
    assert_eq!(owned(&second), names(&["eth0"]));
    fake.set("eth0", "0");
    assert_eq!(
        apply(&mut second, &proc, &names(&["eth0"]), &here, true),
        [UplinkChange::Reset(name("eth0"))]
    );
    assert_eq!(second.resets(), 1);
    // A recorded flag that reads 0 at the restart was not seen on by this run: set as new, no reset.
    let mut third = Uplinks::load(fake.record());
    fake.set("eth0", "0");
    assert_eq!(
        apply(&mut third, &proc, &names(&["eth0"]), &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(third.resets(), 0);
}

#[test]
fn a_record_of_another_boot_owns_nothing_and_a_flag_at_1_is_the_hosts() {
    let fake = FakeProc::new("0", &[("eth0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    std::fs::write(fake.record(), format!("{EARLIER_BOOT}\neth0 2\n")).unwrap();
    let mut uplinks = Uplinks::load(fake.record());
    assert_eq!(apply(&mut uplinks, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "1", "a sysctl.d line set it at boot");
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    assert_eq!(owned(&uplinks), []);
    // Only an exit table an earlier run may have left is still to be removed, which the host does.
    assert!(!uplinks.is_idle());
    assert!(!uplinks.exit_table_loaded());
}

#[test]
fn a_crash_between_the_record_and_the_write_leaves_no_flag_on_that_nobody_owns() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut first = Uplinks::load(fake.record());
    let plan = first.plan(&proc, &names(&["eth0"]), &here);
    let planned: Vec<(IfName, u32)> = plan.writes().collect();
    assert!(first.record(&proc, planned));
    // The record is on disk before the flag is written; the agent dies here.
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\neth0 2\n")));
    assert_eq!(fake.get("eth0"), "0");
    drop(first);
    // Without the grant, the flag reads 0 and is dropped from the record unwritten.
    let mut second = Uplinks::load(fake.record());
    assert_eq!(apply(&mut second, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "0");
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // With it, the flag is written as new.
    std::fs::write(fake.record(), format!("{BOOT}\neth0 2\n")).unwrap();
    let mut third = Uplinks::load(fake.record());
    assert_eq!(
        apply(&mut third, &proc, &names(&["eth0"]), &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(third.resets(), 0);
}

#[test]
fn a_moved_default_route_clears_the_old_uplink_first_and_sets_the_new_one() {
    let fake = FakeProc::new("0", &[("eth0", "0"), ("wlan0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2), ("wlan0", 3)]));
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    let moved = apply(&mut uplinks, &proc, &names(&["wlan0"]), &here, true);
    assert_eq!(
        moved,
        [
            UplinkChange::Cleared(name("eth0")),
            UplinkChange::Set(name("wlan0"))
        ]
    );
    assert_eq!(
        (fake.get("eth0").as_str(), fake.get("wlan0").as_str()),
        ("0", "1")
    );
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\nwlan0 3\n")));
}

#[test]
fn an_uplink_created_again_is_set_as_new_and_counts_no_reset() {
    let fake = FakeProc::new("0", &[("ppp0", "0")]);
    let proc = fake.proc();
    let mut uplinks = Uplinks::load(fake.record());
    apply(
        &mut uplinks,
        &proc,
        &names(&["ppp0"]),
        &links(&[("ppp0", 4)]),
        true,
    );
    // The link redials: a new interface of the same name, from the `default` flags.
    fake.set("ppp0", "0");
    let again = apply(
        &mut uplinks,
        &proc,
        &names(&["ppp0"]),
        &links(&[("ppp0", 9)]),
        true,
    );
    assert_eq!(again, [UplinkChange::Set(name("ppp0"))]);
    assert_eq!(uplinks.resets(), 0);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\nppp0 9\n")));
    // A reset on the same interface counts.
    fake.set("ppp0", "0");
    let reset = apply(
        &mut uplinks,
        &proc,
        &names(&["ppp0"]),
        &links(&[("ppp0", 9)]),
        true,
    );
    assert_eq!(reset, [UplinkChange::Reset(name("ppp0"))]);
    assert_eq!(uplinks.resets(), 1);
    // Created again with the flag on, as from a `default` of 1: not the agent's, never cleared.
    fake.set("ppp0", "1");
    assert_eq!(
        apply(
            &mut uplinks,
            &proc,
            &names(&["ppp0"]),
            &links(&[("ppp0", 11)]),
            true
        ),
        []
    );
    assert_eq!(found_on(&uplinks), names(&["ppp0"]));
    assert_eq!(apply(&mut uplinks, &proc, &[], &links(&[("ppp0", 11)]), true), []);
    assert_eq!(fake.get("ppp0"), "1");
}

#[test]
fn the_flag_of_an_uplink_created_again_is_not_the_agents_to_clear() {
    let fake = FakeProc::new("0", &[("ppp0", "0")]);
    let proc = fake.proc();
    let mut uplinks = Uplinks::load(fake.record());
    apply(
        &mut uplinks,
        &proc,
        &names(&["ppp0"]),
        &links(&[("ppp0", 4)]),
        true,
    );
    // The link redials while the grant goes, and the new interface starts with its flag on.
    fake.set("ppp0", "1");
    let later = links(&[("ppp0", 9)]);
    assert_eq!(apply(&mut uplinks, &proc, &[], &later, true), []);
    assert_eq!(fake.get("ppp0"), "1");
    assert_eq!(owned(&uplinks), []);
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
    // The same at a restart: the record names the old index.
    let fake = FakeProc::new("0", &[("ppp0", "1")]);
    std::fs::write(fake.record(), format!("{BOOT}\nppp0 4\n")).unwrap();
    let mut restarted = Uplinks::load(fake.record());
    assert_eq!(restarted.suspend(&fake.proc(), &later), []);
    assert_eq!(fake.get("ppp0"), "1");
}

#[test]
fn a_flag_adopted_under_ip_forward_is_written_and_owned_once_the_switch_resets_it() {
    let fake = FakeProc::new("1", &[("eth0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    assert_eq!(found_on(&uplinks), names(&["eth0"]));
    // `ip_forward` goes to 0, and the kernel writes 0 to every interface's flag.
    fake.put("sys/net/ipv4/ip_forward", "0");
    fake.set("eth0", "0");
    let set = apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    assert_eq!(set, [UplinkChange::Set(name("eth0"))]);
    assert_eq!(owned(&uplinks), names(&["eth0"]));
    assert_eq!(found_on(&uplinks), []);
}

#[test]
fn a_node_that_is_no_member_clears_the_flags_it_owns_and_keeps_the_others() {
    let fake = FakeProc::new("0", &[("eth0", "0"), ("wlan0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2), ("wlan0", 3)]));
    let mut uplinks = Uplinks::load(fake.record());
    apply(&mut uplinks, &proc, &names(&["eth0", "wlan0"]), &here, true);
    // What `LinuxHost::clear_uplinks` does: clear with nothing wanted, then the record.
    let cleared = uplinks.clear(&proc, &[], &here);
    assert!(uplinks.record(&proc, []));
    assert_eq!(cleared, [UplinkChange::Cleared(name("eth0"))]);
    assert_eq!(
        (fake.get("eth0").as_str(), fake.get("wlan0").as_str()),
        ("0", "1")
    );
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\n")));
}

#[test]
fn without_an_exit_or_a_recorded_flag_nothing_is_read_or_written() {
    // A `/proc` that does not exist: any read of it would be a fault.
    let fake = FakeProc::new("0", &[]);
    let nowhere = Proc::new(fake.dir.path().join("nowhere"));
    for mut uplinks in [Uplinks::default(), Uplinks::load(fake.record()), {
        std::fs::write(fake.record(), format!("{EARLIER_BOOT}\n")).unwrap();
        Uplinks::load(fake.record())
    }] {
        assert!(uplinks.is_idle());
        assert_eq!(apply(&mut uplinks, &nowhere, &[], &BTreeMap::new(), true), []);
        assert_eq!(uplinks.suspend(&nowhere, &BTreeMap::new()), []);
        assert_eq!(faults(&uplinks), Vec::<String>::new());
    }
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{EARLIER_BOOT}\n")));
}

#[test]
fn without_a_record_file_or_a_writable_one_no_flag_is_written() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    let mut unrecorded = Uplinks::default();
    assert_eq!(apply(&mut unrecorded, &proc, &names(&["eth0"]), &here, true), []);
    assert_eq!(fake.get("eth0"), "0");
    assert!(
        unrecorded
            .faults()
            .any(|fault| matches!(fault, UplinkFault::NoRecord)),
        "{:?}",
        faults(&unrecorded)
    );
    let mut unwritable = Uplinks::load(fake.dir.path().join("missing/uplink-forwarding"));
    assert_eq!(apply(&mut unwritable, &proc, &names(&["eth0"]), &here, true), []);
    assert_eq!(fake.get("eth0"), "0");
    assert!(
        unwritable
            .faults()
            .any(|fault| matches!(fault, UplinkFault::WriteRecord { .. })),
        "{:?}",
        faults(&unwritable)
    );
    // The faults go with the grant, and the tracker has nothing left to do.
    for uplinks in [&mut unrecorded, &mut unwritable] {
        assert!(!uplinks.is_idle());
        assert_eq!(apply(uplinks, &proc, &[], &here, true), []);
        assert_eq!(faults(uplinks), Vec::<String>::new());
        assert!(uplinks.is_idle());
    }
}

#[test]
fn a_record_that_cannot_be_read_owns_nothing_and_is_replaced() {
    let fake = FakeProc::new("0", &[("eth0", "1")]);
    let (proc, here) = (fake.proc(), links(&[("eth0", 2)]));
    std::fs::write(fake.record(), "garbage").unwrap();
    let mut uplinks = Uplinks::load(fake.record());
    assert!(
        uplinks
            .faults()
            .any(|fault| matches!(fault, UplinkFault::BadRecord { .. })),
        "{:?}",
        faults(&uplinks)
    );
    assert!(!uplinks.is_idle(), "one step settles the fault");
    // The flag it may have listed is the host's now.
    assert_eq!(apply(&mut uplinks, &proc, &[], &here, true), []);
    assert_eq!(fake.get("eth0"), "1");
    assert_eq!(faults(&uplinks), Vec::<String>::new());
    assert!(uplinks.is_idle());
    fake.set("eth0", "0");
    assert_eq!(
        apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true),
        [UplinkChange::Set(name("eth0"))]
    );
    assert_eq!(fake.recorded().as_deref(), Some(&*format!("{BOOT}\neth0 2\n")));
    assert_eq!(faults(&uplinks), Vec::<String>::new());
}

#[test]
fn an_uplink_without_an_interface_or_a_flag_is_a_fault_that_stops_no_other() {
    let fake = FakeProc::new("0", &[("eth0", "0")]);
    let proc = fake.proc();
    let mut uplinks = Uplinks::load(fake.record());
    // `gone0` has no interface; `new0` has one, but no flag file.
    let here = links(&[("eth0", 2), ("new0", 5)]);
    let set = apply(
        &mut uplinks,
        &proc,
        &names(&["eth0", "gone0", "new0"]),
        &here,
        true,
    );
    assert_eq!(set, [UplinkChange::Set(name("eth0"))]);
    let found = faults(&uplinks);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0], "uplink gone0 has no interface");
    assert_eq!(found[1], "forwarding flag of uplink new0");
    // Once they are no longer wanted, their faults go.
    apply(&mut uplinks, &proc, &names(&["eth0"]), &here, true);
    assert_eq!(faults(&uplinks), Vec::<String>::new());
}

// The host state.

#[test]
fn a_state_keeps_uplinks_only_while_its_netmap_lists_exit_spokes() {
    let plain = Scene::home().with_invite();
    let exit = Scene::home().with_invite().with_exit(STOCK, true);
    let state = |scene: &Scene, me: u8, held: &[u8]| {
        HostState::from_netmap(&scene.netmap(me, held, T0 + 60), FilterParams::default())
    };
    let given = names(&["wlan0", "eth0", "wlan0"]);
    let hub = state(&exit, HUB, &[STOCK, KIOSK]).with_uplinks(&given);
    assert_eq!(hub.uplinks(), names(&["eth0", "wlan0"]));
    // The four flags of the agent's own interfaces are the same as without the exit.
    assert_eq!(hub.forwarding(), state(&plain, HUB, &[STOCK, KIOSK]).forwarding());
    // Without an exit spoke, given uplinks change nothing, byte for byte.
    for (scene, me, held) in [
        (&plain, HUB, &[STOCK, KIOSK][..]),
        // The grant, but not the spoke's preshared key: no exit spoke.
        (&exit, HUB, &[KIOSK][..]),
        // Another node than the spoke's gateway.
        (&exit, BOX, &[][..]),
    ] {
        let without = state(scene, me, held);
        let with = without.clone().with_uplinks(&given);
        assert_eq!(with.uplinks(), []);
        assert_eq!(with, without, "node {me}");
        assert_eq!(without.clone().with_uplinks_unknown(), without, "node {me}");
    }
    // Uplinks not known, as before the agent's first reading of the default route succeeded: no uplink is
    // wanted, and the host keeps the flags it owns, unlike a reading that found no default route.
    let unknown = hub.clone().with_uplinks_unknown();
    assert_eq!(unknown.uplinks(), []);
    assert!(unknown.uplinks_unknown());
    assert!(!hub.uplinks_unknown());
    let none = hub.clone().with_uplinks(&[]);
    assert!(!none.uplinks_unknown());
    assert_ne!(unknown, none);
    assert_eq!(
        unknown.with_uplinks(&given),
        hub,
        "a reading that succeeds ends it"
    );
    let many: Vec<IfName> = (0..40).map(|n| name(&format!("eth{n}"))).collect();
    let capped = state(&exit, HUB, &[STOCK]).with_uplinks(&many);
    assert_eq!(capped.uplinks().len(), hopak_host::MAX_UPLINKS);
}
