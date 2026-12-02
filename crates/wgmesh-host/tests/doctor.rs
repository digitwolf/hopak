//! The checks of `wgmesh doctor` and the commands of `wgmesh setup --ufw --nm`, judged on chosen inputs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::IpAddr;
use std::path::PathBuf;

use wgmesh_core::DeviceId;
use wgmesh_host::doctor::{self, AgentForwarding, InterfaceForwarding, Status};
use wgmesh_host::{Flag, ForwardingFlags, NftTable, Proc, UfwNeeds, UfwRule, UfwStatus, setup};
use wgmesh_proto::Roles;

/// `ufw status` on a hub after `wgmesh setup --ufw`, with an SSH rule of the owner's and IPv6 rules.
const HUB_UFW: &str = "\
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
Anywhere on wgm0           ALLOW       Anywhere
51820/udp                  ALLOW       Anywhere
Anywhere on wgm-gw0        ALLOW       Anywhere                   # wgmesh spokes
22/tcp (v6)                ALLOW       Anywhere (v6)
Anywhere (v6) on wgm0      ALLOW       Anywhere (v6)
51820/udp (v6)             ALLOW       Anywhere (v6)
Anywhere (v6) on wgm-gw0   ALLOW       Anywhere (v6)              # wgmesh spokes
";

fn hub_needs() -> UfwNeeds {
    UfwNeeds {
        roles: Roles::ALL,
        inbound_wg_port: Some(51_821),
        gateway_port: 51_820,
        forwarding: false,
        relay_forwarding: false,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn the_rules_follow_the_table_of_section_11_1() {
    assert_eq!(
        doctor::ufw_rules(UfwNeeds {
            roles: Roles::NONE,
            inbound_wg_port: None,
            gateway_port: 51_820,
            forwarding: false,
            relay_forwarding: false,
        }),
        [UfwRule::AllowInOn(DeviceId::Mesh)]
    );
    assert_eq!(
        doctor::ufw_rules(hub_needs()),
        [
            UfwRule::AllowInOn(DeviceId::Mesh),
            UfwRule::AllowUdp(51_821),
            UfwRule::AllowUdp(51_820),
            UfwRule::AllowInOn(DeviceId::Gateway),
        ]
    );
    // From M2 a gateway forwards between its devices; the relay forwards on wgm0 from M3.
    let from_m2 = doctor::ufw_rules(UfwNeeds {
        forwarding: true,
        ..hub_needs()
    });
    let route: Vec<String> = from_m2.iter().skip(4).map(ToString::to_string).collect();
    assert_eq!(
        route,
        [
            "ufw route allow in on wgm-gw0 out on wgm0",
            "ufw route allow in on wgm0 out on wgm-gw0",
        ]
    );
    let from_m3 = doctor::ufw_rules(UfwNeeds {
        forwarding: true,
        relay_forwarding: true,
        ..hub_needs()
    });
    let route: Vec<String> = from_m3.iter().skip(6).map(ToString::to_string).collect();
    assert_eq!(route, ["ufw route allow in on wgm0 out on wgm0"]);
}

#[test]
fn a_hub_with_its_rules_is_green_and_one_without_the_mesh_port_is_told_what_to_add() {
    let status = UfwStatus::parse(HUB_UFW);
    let needed = doctor::ufw_rules(hub_needs());
    let finding = doctor::ufw(&status, &needed);
    assert_eq!(finding.status, Status::Fail, "{finding}");
    assert_eq!(finding.summary, "missing: ufw allow 51821/udp");
    assert_eq!(finding.remedy.as_deref(), Some("sudo wgmesh setup --ufw"));
    let commands: Vec<String> = setup::ufw_commands(&status, &needed)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(commands, ["ufw allow 51821/udp"]);
    let without_inbound = doctor::ufw_rules(UfwNeeds {
        inbound_wg_port: None,
        ..hub_needs()
    });
    assert_eq!(doctor::ufw(&status, &without_inbound).status, Status::Ok);
    assert_eq!(setup::ufw_commands(&status, &without_inbound), []);
}

#[test]
fn an_ipv4_rule_without_its_ipv6_copy_is_missing_where_ufw_keeps_ipv6_rules() {
    let text = HUB_UFW.replace("Anywhere (v6) on wgm0      ALLOW       Anywhere (v6)\n", "");
    let finding = doctor::ufw(&UfwStatus::parse(&text), &[UfwRule::AllowInOn(DeviceId::Mesh)]);
    assert_eq!(finding.status, Status::Fail, "{finding}");
    // Without any IPv6 rule ufw runs without IPv6, and the IPv4 line suffices.
    let v4_only: Vec<&str> = HUB_UFW.lines().filter(|line| !line.contains("(v6)")).collect();
    let v4_only = v4_only.join("\n");
    let finding = doctor::ufw(&UfwStatus::parse(&v4_only), &[UfwRule::AllowInOn(DeviceId::Mesh)]);
    assert_eq!(finding.status, Status::Ok, "{finding}");
}

#[test]
fn a_rule_for_another_interface_or_direction_is_not_the_one_needed() {
    let text = "Status: active\n\nTo   Action   From\n--   ------   ----\n\
                Anywhere on wgm0           DENY        Anywhere\n\
                Anywhere on wgm0           ALLOW FWD   Anywhere on wgm-gw0\n";
    let status = UfwStatus::parse(text);
    let needed = [
        UfwRule::AllowInOn(DeviceId::Mesh),
        UfwRule::RouteAllow {
            from: DeviceId::Gateway,
            to: DeviceId::Mesh,
        },
        UfwRule::RouteAllow {
            from: DeviceId::Mesh,
            to: DeviceId::Gateway,
        },
    ];
    let missing = doctor::missing_ufw_rules(&status, &needed);
    assert_eq!(missing, [needed[0], needed[2]]);
}

#[test]
fn ufw_that_cannot_be_read_is_reported_so_and_setup_offers_every_rule() {
    let needed = doctor::ufw_rules(hub_needs());
    let finding = doctor::ufw(&UfwStatus::Unreadable, &needed);
    assert_eq!(finding.status, Status::Unknown);
    assert_eq!(finding.summary, "cannot read the ufw rules");
    assert_eq!(
        setup::ufw_commands(&UfwStatus::Unreadable, &needed).len(),
        needed.len()
    );
    // Output without a status line is no answer either.
    assert_eq!(
        UfwStatus::parse("ERROR: You need to be root to run this script\n"),
        UfwStatus::Unreadable
    );
    for status in [UfwStatus::NotInstalled, UfwStatus::parse("Status: inactive\n")] {
        assert_eq!(doctor::ufw(&status, &needed).status, Status::Info, "{status:?}");
        assert_eq!(setup::ufw_commands(&status, &needed), [], "{status:?}");
    }
}

#[test]
fn setup_commands_are_exact_argument_lists() {
    let commands = setup::ufw_commands(&UfwStatus::Unreadable, &doctor::ufw_rules(hub_needs()));
    let argv: Vec<&[String]> = commands.iter().map(setup::SetupCommand::argv).collect();
    assert_eq!(argv[0], ["ufw", "allow", "in", "on", "wgm0"]);
    assert_eq!(argv[1], ["ufw", "allow", "51821/udp"]);
    assert_eq!(argv[3], ["ufw", "allow", "in", "on", "wgm-gw0"]);
}

#[test]
fn the_network_manager_drop_in_marks_the_wgmesh_interfaces_unmanaged() {
    let drop_in = setup::nm_drop_in();
    assert_eq!(
        drop_in.path(),
        std::path::Path::new("/etc/NetworkManager/conf.d/90-wgmesh.conf")
    );
    let lines: Vec<&str> = drop_in
        .contents()
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(lines, ["[keyfile]", "unmanaged-devices=interface-name:wgm*"]);
    assert_eq!(drop_in.reload().to_string(), "systemctl reload NetworkManager");
}

#[test]
fn the_kernel_must_serve_the_roles() {
    assert_eq!(doctor::kernel("7.2.15-1-omarchy", Roles::ALL).status, Status::Ok);
    assert_eq!(doctor::kernel("6.17.0", Roles::RELAY).status, Status::Ok);
    let old = doctor::kernel("6.16.9-arch1", Roles::GATEWAY);
    assert_eq!(old.status, Status::Fail, "{old}");
    assert_eq!(doctor::kernel("6.16.9-arch1", Roles::WITNESS).status, Status::Ok);
    assert_eq!(doctor::kernel("5.4.0", Roles::NONE).status, Status::Fail);
    assert_eq!(doctor::kernel("weird", Roles::NONE).status, Status::Unknown);
}

fn flags(ipv4: Flag, interfaces: Flag) -> ForwardingFlags {
    ForwardingFlags {
        ipv4,
        ipv6: Flag::Off,
        interfaces: [DeviceId::Mesh, DeviceId::Gateway]
            .map(|device| InterfaceForwarding {
                device,
                ipv4: interfaces,
                ipv6_force: interfaces,
            })
            .into(),
    }
}

#[test]
fn forwarding_is_off_where_the_agent_does_not_forward_and_on_where_it_does() {
    let quiet = AgentForwarding::default();
    let gateway = AgentForwarding {
        forwards: true,
        ..AgentForwarding::default()
    };
    assert_eq!(
        doctor::forwarding(&flags(Flag::Off, Flag::Off), quiet).status,
        Status::Ok
    );
    let star = doctor::forwarding(&flags(Flag::On, Flag::On), quiet);
    assert_eq!(star.status, Status::Warn, "{star}");
    assert!(star.summary.contains("net.ipv4.ip_forward"), "{star}");
    assert!(star.summary.contains("net.ipv4.conf.wgm0.forwarding"), "{star}");
    let reset = doctor::forwarding(&flags(Flag::Off, Flag::Off), gateway);
    assert_eq!(reset.status, Status::Fail, "{reset}");
    assert!(
        reset.summary.contains("net.ipv6.conf.wgm-gw0.force_forwarding"),
        "{reset}"
    );
    assert!(
        reset.remedy.as_deref().unwrap_or("").contains("next apply"),
        "{reset}"
    );
    let on = doctor::forwarding(&flags(Flag::Off, Flag::On), gateway);
    assert_eq!(on.status, Status::Ok, "{on}");
    assert_eq!(
        doctor::forwarding(&flags(Flag::Missing, Flag::Off), quiet).status,
        Status::Unknown
    );
    // Flags that are on now but that the agent had to set again: something resets them (section 6.7).
    let was_reset = doctor::forwarding(
        &flags(Flag::Off, Flag::On),
        AgentForwarding { resets: 3, ..gateway },
    );
    assert_eq!(was_reset.status, Status::Warn, "{was_reset}");
    assert!(was_reset.summary.contains("reset 3 time(s)"), "{was_reset}");
    // Off and reset before: the failure wins, since spokes reach nothing beyond the gateway now.
    let still_off = doctor::forwarding(
        &flags(Flag::Off, Flag::Off),
        AgentForwarding { resets: 3, ..gateway },
    );
    assert_eq!(still_off.status, Status::Fail, "{still_off}");
}

/// A gateway's agent needs the flags of its interfaces alone: the host's own switches, which the interim
/// star's sysctl file turns on and M1's exit criterion 5 wants off, are reported on a gateway too.
#[test]
fn a_gateway_is_warned_of_the_hosts_own_switches_and_of_flags_the_agent_cannot_write() {
    let gateway = AgentForwarding {
        forwards: true,
        ..AgentForwarding::default()
    };
    let star = doctor::forwarding(&flags(Flag::On, Flag::On), gateway);
    assert_eq!(star.status, Status::Warn, "{star}");
    assert!(star.summary.contains("net.ipv4.ip_forward"), "{star}");
    assert!(!star.summary.contains("net.ipv4.conf.wgm0"), "{star}");
    let mut both = flags(Flag::Off, Flag::On);
    both.ipv6 = Flag::On;
    let reset_too = doctor::forwarding(&both, AgentForwarding { resets: 2, ..gateway });
    assert_eq!(reset_too.status, Status::Warn, "{reset_too}");
    for part in ["net.ipv6.conf.all.forwarding", "reset 2 time(s)"] {
        assert!(reset_too.summary.contains(part), "{reset_too}");
    }
    assert!(!reset_too.summary.contains("net.ipv4.ip_forward"), "{reset_too}");
    // Off because the agent cannot write them, as under a read-only /proc/sys: no reset to look for.
    let read_only = doctor::forwarding(
        &flags(Flag::Off, Flag::Off),
        AgentForwarding {
            faults: true,
            ..gateway
        },
    );
    assert_eq!(read_only.status, Status::Fail, "{read_only}");
    let remedy = read_only.remedy.unwrap_or_default();
    assert!(remedy.contains("cannot write"), "{remedy}");
    assert!(!remedy.contains("resets them"), "{remedy}");
}

#[test]
fn the_table_ipv6_and_the_lan_address_are_judged() {
    assert_eq!(doctor::nft_table(NftTable::Present).status, Status::Ok);
    assert_eq!(doctor::nft_table(NftTable::Absent).status, Status::Fail);
    assert_eq!(doctor::nft_table(NftTable::Unreadable).status, Status::Unknown);
    assert_eq!(doctor::nft_table(NftTable::NotInstalled).status, Status::Fail);
    assert_eq!(doctor::ipv6(Flag::Off).status, Status::Ok);
    let disabled = doctor::ipv6(Flag::On);
    assert_eq!(disabled.status, Status::Fail);
    assert_eq!(
        disabled.remedy.as_deref(),
        Some("sysctl -w net.ipv6.conf.wgm0.disable_ipv6=0")
    );
    assert_eq!(doctor::ipv6(Flag::Missing).status, Status::Fail);
    let current = [ip("192.0.2.10"), ip("2001:db8::10")];
    assert_eq!(
        doctor::lan_address(Some(ip("192.0.2.10")), &current).status,
        Status::Ok
    );
    let moved = doctor::lan_address(Some(ip("192.0.2.11")), &current);
    assert_eq!(moved.status, Status::Warn);
    assert_eq!(
        moved.summary,
        "the router forwards to 192.0.2.11, which this host no longer has (it has 192.0.2.10, 2001:db8::10)"
    );
    assert_eq!(doctor::lan_address(None, &[]).status, Status::Info);
}

#[test]
fn the_worst_status_sums_the_findings_up() {
    let findings = [doctor::nft_table(NftTable::Present), doctor::ipv6(Flag::Off)];
    assert_eq!(doctor::worst(&findings), Status::Ok);
    let findings = [doctor::nft_table(NftTable::Unreadable), doctor::ipv6(Flag::On)];
    assert_eq!(doctor::worst(&findings), Status::Fail);
    assert_eq!(doctor::worst(&[]), Status::Ok);
}

/// A `/proc` of the test's own, under the target directory.
fn fake_proc(name: &str, files: &[(&str, &str)]) -> Proc {
    let root: PathBuf = [env!("CARGO_TARGET_TMPDIR"), name].iter().collect();
    let _ = std::fs::remove_dir_all(&root);
    for (path, contents) in files {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, contents).unwrap();
    }
    Proc::new(root)
}

#[test]
fn sysctls_and_the_kernel_release_are_read_from_proc() {
    let proc = fake_proc(
        "proc-forwarding",
        &[
            ("sys/kernel/osrelease", "7.2.15-1-omarchy\n"),
            ("sys/net/ipv4/ip_forward", "1\n"),
            ("sys/net/ipv6/conf/all/forwarding", "0\n"),
            ("sys/net/ipv4/conf/wgm0/forwarding", "1\n"),
            ("sys/net/ipv6/conf/wgm0/force_forwarding", "0\n"),
            ("sys/net/ipv6/conf/wgm0/disable_ipv6", "0\n"),
        ],
    );
    assert_eq!(proc.kernel_release().unwrap(), "7.2.15-1-omarchy");
    let read = proc.forwarding(&[DeviceId::Mesh, DeviceId::Gateway]);
    assert_eq!((read.ipv4, read.ipv6), (Flag::On, Flag::Off));
    assert_eq!(
        read.interfaces,
        [
            InterfaceForwarding {
                device: DeviceId::Mesh,
                ipv4: Flag::On,
                ipv6_force: Flag::Off,
            },
            InterfaceForwarding {
                device: DeviceId::Gateway,
                ipv4: Flag::Missing,
                ipv6_force: Flag::Missing,
            },
        ]
    );
    assert_eq!(proc.ipv6_disabled(DeviceId::Mesh), Flag::Off);
    assert_eq!(proc.ipv6_disabled(DeviceId::Gateway), Flag::Missing);
    let err = fake_proc("proc-empty", &[]).kernel_release().unwrap_err();
    assert!(err.to_string().starts_with("reading "), "{err}");
}

proptest::proptest! {
    #[test]
    fn any_ufw_output_reads_as_a_status_without_a_panic(
        text in "(Status: (in)?active\n)?([ -~]{0,60}\n){0,8}",
    ) {
        match UfwStatus::parse(&text) {
            UfwStatus::Active(lines) => {
                for line in lines {
                    let filled = !line.to.is_empty() && !line.action.is_empty() && !line.from.is_empty();
                    proptest::prop_assert!(filled, "{line:?}");
                }
            }
            UfwStatus::Inactive | UfwStatus::Unreadable => {}
            UfwStatus::NotInstalled => proptest::prop_assert!(false, "parsing never says ufw is absent"),
        }
    }
}

/// ufw translates `Status: active` and the rest of its output; the doctor reads the untranslated text, so it
/// runs ufw in the C locale whatever the caller's locale is. The stand-in prints a translation unless it
/// runs with `LC_ALL=C` and without `LANGUAGE`, which Python's gettext reads first.
#[tokio::test]
async fn ufw_is_read_in_the_c_locale() {
    use std::os::unix::fs::PermissionsExt as _;
    let path: PathBuf = [
        env!("CARGO_TARGET_TMPDIR"),
        &format!("ufw-locale-{}", std::process::id()),
    ]
    .iter()
    .collect();
    std::fs::write(
        &path,
        "#!/bin/sh\nif [ \"${LC_ALL-}\" = C ] && [ -z \"${LANGUAGE-}\" ]; then echo 'Status: inactive'; \
         else echo 'Status: inaktiv'; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test of this binary that starts a process while the file is open for writing makes the exec
    // fail as busy for a moment; try again.
    let mut status = None;
    for _ in 0..50 {
        if let Ok(read) = wgmesh_host::read_ufw_status(&path).await {
            status = Some(read);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(status, Some(UfwStatus::Inactive));
}
