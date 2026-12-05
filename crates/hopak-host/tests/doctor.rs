//! The checks of `hopak doctor` and the commands of `hopak setup --ufw --nm`, judged on chosen inputs.
#![cfg(not(miri))]
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use hopak_core::DeviceId;
use hopak_core::defense::{DefenseMode, NotrackPolicy};
use hopak_host::doctor::{
    self, AgentDefense, AgentExit, AgentForwarding, DefenseHost, ExitHost, ForwardChain, InterfaceForwarding,
    KernelSupport, Status, UfwLine, resolve_notrack_ports,
};
use hopak_host::{
    Check, Finding, Flag, ForwardChains, ForwardingFlags, IfName, Nft, NftError, NftTable, Proc,
    UfwForwardPolicy, UfwNeeds, UfwRule, UfwStatus, read_forward_chains, setup,
};
use hopak_proto::Roles;

/// `ufw status` on a hub after `hopak setup --ufw`, with an SSH rule of the owner's and IPv6 rules.
const HUB_UFW: &str = "\
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
Anywhere on hpk0           ALLOW       Anywhere
51820/udp                  ALLOW       Anywhere
Anywhere on hpk-gw0        ALLOW       Anywhere                   # hopak spokes
22/tcp (v6)                ALLOW       Anywhere (v6)
Anywhere (v6) on hpk0      ALLOW       Anywhere (v6)
51820/udp (v6)             ALLOW       Anywhere (v6)
Anywhere (v6) on hpk-gw0   ALLOW       Anywhere (v6)              # hopak spokes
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
    // From M2 a gateway forwards between its devices; the relay forwards on hpk0 from M3.
    let from_m2 = doctor::ufw_rules(UfwNeeds {
        forwarding: true,
        ..hub_needs()
    });
    let route: Vec<String> = from_m2.iter().skip(4).map(ToString::to_string).collect();
    assert_eq!(
        route,
        [
            "ufw route allow in on hpk-gw0 out on hpk0",
            "ufw route allow in on hpk0 out on hpk-gw0",
        ]
    );
    let from_m3 = doctor::ufw_rules(UfwNeeds {
        forwarding: true,
        relay_forwarding: true,
        ..hub_needs()
    });
    let route: Vec<String> = from_m3.iter().skip(6).map(ToString::to_string).collect();
    assert_eq!(route, ["ufw route allow in on hpk0 out on hpk0"]);
}

#[test]
fn a_hub_with_its_rules_is_green_and_one_without_the_mesh_port_is_told_what_to_add() {
    let status = UfwStatus::parse(HUB_UFW);
    let needed = doctor::ufw_rules(hub_needs());
    let finding = doctor::ufw(&status, &needed);
    assert_eq!(finding.status, Status::Fail, "{finding}");
    assert_eq!(finding.summary, "missing: ufw allow 51821/udp");
    assert_eq!(finding.remedy.as_deref(), Some("sudo hopak setup --ufw"));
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
    let text = HUB_UFW.replace("Anywhere (v6) on hpk0      ALLOW       Anywhere (v6)\n", "");
    let finding = doctor::ufw(&UfwStatus::parse(&text), &[UfwRule::AllowInOn(DeviceId::Mesh)]);
    assert_eq!(finding.status, Status::Fail, "{finding}");
    // Without any IPv6 rule ufw runs without IPv6, and the IPv4 line suffices.
    let v4_only: Vec<&str> = HUB_UFW.lines().filter(|line| !line.contains("(v6)")).collect();
    let v4_only = v4_only.join("\n");
    let finding = doctor::ufw(&UfwStatus::parse(&v4_only), &[UfwRule::AllowInOn(DeviceId::Mesh)]);
    assert_eq!(finding.status, Status::Ok, "{finding}");
}

/// The hub's rules with the mesh port open to the LAN only, in both families, and no route rules.
fn lan_only() -> String {
    format!(
        "{HUB_UFW}51821/udp                  ALLOW       192.0.2.0/24               # hopak-hpk0\n\
         51821/udp (v6)             ALLOW       2001:db8:1::/64            # hopak-hpk0\n"
    )
}

#[test]
fn a_port_open_to_the_lan_only_is_told_so_and_setup_leaves_it_as_it_is() {
    let status = UfwStatus::parse(&lan_only());
    let needed = doctor::ufw_rules(hub_needs());
    let finding = doctor::ufw(&status, &needed);
    assert_eq!(finding.status, Status::Info, "{finding}");
    assert_eq!(
        finding.summary,
        "UDP 51821 is open only to 192.0.2.0/24 and 2001:db8:1::/64, so nothing elsewhere reaches it"
    );
    assert!(
        finding
            .remedy
            .as_deref()
            .unwrap_or("")
            .contains("sudo ufw allow 51821/udp"),
        "{finding}"
    );
    assert_eq!(doctor::missing_ufw_rules(&status, &needed), []);
    assert_eq!(setup::ufw_commands(&status, &needed), []);
    // A rule that is missing still fails, and setup adds that one alone.
    let forwarding = doctor::ufw_rules(UfwNeeds {
        forwarding: true,
        ..hub_needs()
    });
    let finding = doctor::ufw(&status, &forwarding);
    assert_eq!(finding.status, Status::Fail, "{finding}");
    assert!(
        finding
            .summary
            .starts_with("missing: ufw route allow in on hpk-gw0 out on hpk0; "),
        "{finding}"
    );
    assert!(
        finding.summary.ends_with("so nothing elsewhere reaches it"),
        "{finding}"
    );
    let commands: Vec<String> = setup::ufw_commands(&status, &forwarding)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        commands,
        [
            "ufw route allow in on hpk-gw0 out on hpk0",
            "ufw route allow in on hpk0 out on hpk-gw0"
        ]
    );
    // A port open to all in one family and to the LAN in the other is narrowed too, and told family by
    // family. ufw prints an IPv6 rule with a source without its `(v6)` mark; the marked form reads the same.
    for v6_line in [
        "51821/udp                  ALLOW       2001:db8:1::/64\n",
        "51821/udp (v6)             ALLOW       2001:db8:1::/64\n",
    ] {
        let half = format!("{HUB_UFW}51821/udp                  ALLOW       Anywhere\n{v6_line}");
        let status = UfwStatus::parse(&half);
        let finding = doctor::ufw(&status, &needed);
        assert_eq!(finding.status, Status::Info, "{finding}");
        assert_eq!(
            finding.summary,
            "UDP 51821 is open to anywhere over IPv4 but only to 2001:db8:1::/64 over IPv6, so nothing \
             elsewhere reaches it over IPv6"
        );
        assert_eq!(setup::ufw_commands(&status, &needed), []);
    }
    // The other way round, and a family with no line at all.
    let other = format!(
        "{HUB_UFW}51821/udp                  ALLOW       192.0.2.0/24\n\
         51821/udp (v6)             ALLOW       Anywhere (v6)\n"
    );
    assert_eq!(
        doctor::ufw(&UfwStatus::parse(&other), &needed).summary,
        "UDP 51821 is open to anywhere over IPv6 but only to 192.0.2.0/24 over IPv4, so nothing elsewhere \
         reaches it over IPv4"
    );
    let v4_only = format!("{HUB_UFW}51821/udp                  ALLOW       192.0.2.0/24\n");
    let status = UfwStatus::parse(&v4_only);
    assert_eq!(
        doctor::ufw(&status, &needed).summary,
        "UDP 51821 is open only to 192.0.2.0/24 over IPv4 but not at all over IPv6, so nothing elsewhere \
         reaches it"
    );
    assert_eq!(setup::ufw_commands(&status, &needed), []);
}

/// A rule limited to an incoming interface, as `ufw allow in on enp3s0 to any port 51821 proto udp` writes
/// it: ufw prints the interface in the `To` column of a rule that is not a route rule. The owner narrowed
/// the port to the LAN's interface, so it is information, and `setup --ufw` does not widen it.
#[test]
fn a_port_open_on_one_interface_only_is_narrowed_and_setup_leaves_it_as_it_is() {
    let needed = doctor::ufw_rules(hub_needs());
    let on_lan = format!(
        "{HUB_UFW}51821/udp on enp3s0        ALLOW       Anywhere\n\
         51821/udp (v6) on enp3s0   ALLOW       Anywhere (v6)\n"
    );
    let status = UfwStatus::parse(&on_lan);
    let finding = doctor::ufw(&status, &needed);
    assert_eq!(finding.status, Status::Info, "{finding}");
    assert_eq!(
        finding.summary,
        "UDP 51821 is open only to what arrives on enp3s0, so nothing elsewhere reaches it"
    );
    assert_eq!(doctor::missing_ufw_rules(&status, &needed), []);
    assert_eq!(setup::ufw_commands(&status, &needed), []);
    // The same with a source, and with the port without its protocol; `ALLOW IN` is the same action.
    let lan_on_lan = format!(
        "{HUB_UFW}51821 on enp3s0            ALLOW IN    192.0.2.0/24\n\
         51821 (v6) on enp3s0       ALLOW IN    2001:db8:1::/64\n"
    );
    let status = UfwStatus::parse(&lan_on_lan);
    assert_eq!(
        doctor::ufw(&status, &needed).summary,
        "UDP 51821 is open only to 192.0.2.0/24 on enp3s0 and 2001:db8:1::/64 on enp3s0, so nothing \
         elsewhere reaches it"
    );
    assert_eq!(setup::ufw_commands(&status, &needed), []);
    // Another port on that interface narrows nothing: 51821 is missing, and setup adds it.
    let other_port = format!("{HUB_UFW}51822/udp on enp3s0        ALLOW       Anywhere\n");
    let status = UfwStatus::parse(&other_port);
    assert_eq!(
        doctor::ufw(&status, &needed).summary,
        "missing: ufw allow 51821/udp"
    );
    let commands: Vec<String> = setup::ufw_commands(&status, &needed)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(commands, ["ufw allow 51821/udp"]);
}

#[test]
fn a_rule_for_another_interface_or_direction_is_not_the_one_needed() {
    let text = "Status: active\n\nTo   Action   From\n--   ------   ----\n\
                Anywhere on hpk0           DENY        Anywhere\n\
                Anywhere on hpk0           ALLOW FWD   Anywhere on hpk-gw0\n";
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
    assert_eq!(argv[0], ["ufw", "allow", "in", "on", "hpk0"]);
    assert_eq!(argv[1], ["ufw", "allow", "51821/udp"]);
    assert_eq!(argv[3], ["ufw", "allow", "in", "on", "hpk-gw0"]);
}

#[test]
fn the_network_manager_drop_in_marks_the_hopak_interfaces_unmanaged() {
    let drop_in = setup::nm_drop_in();
    assert_eq!(
        drop_in.path(),
        std::path::Path::new("/etc/NetworkManager/conf.d/90-hopak.conf")
    );
    let lines: Vec<&str> = drop_in
        .contents()
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(lines, ["[keyfile]", "unmanaged-devices=interface-name:hpk*"]);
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
        bridges: Vec::new(),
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
    assert!(star.summary.contains("net.ipv4.conf.hpk0.forwarding"), "{star}");
    let reset = doctor::forwarding(&flags(Flag::Off, Flag::Off), gateway);
    assert_eq!(reset.status, Status::Fail, "{reset}");
    assert!(
        reset.summary.contains("net.ipv6.conf.hpk-gw0.force_forwarding"),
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
    assert!(!star.summary.contains("net.ipv4.conf.hpk0"), "{star}");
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
        Some("sysctl -w net.ipv6.conf.hpk0.disable_ipv6=0")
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
    let listed = doctor::lan_address(None, &current);
    assert_eq!(listed.status, Status::Info);
    assert_eq!(
        listed.summary,
        "this host is at 192.0.2.10, 2001:db8::10 on the LAN"
    );
    assert!(
        listed.remedy.as_deref().unwrap_or("").contains("DHCP"),
        "{listed}"
    );
}

#[test]
fn a_switch_that_docker_turns_on_is_docker_s_and_only_noted() {
    let gateway = AgentForwarding {
        forwards: true,
        ..AgentForwarding::default()
    };
    let with = |bridges: &[&str], interfaces: Flag| ForwardingFlags {
        bridges: bridges.iter().map(ToString::to_string).collect(),
        ..flags(Flag::On, interfaces)
    };
    let docker = doctor::forwarding(&with(&["br-1f2e3d", "docker0"], Flag::On), gateway);
    assert_eq!(docker.status, Status::Info, "{docker}");
    assert_eq!(
        docker.summary,
        "the flags this node forwards with are on; net.ipv4.ip_forward is on for the whole host as well, \
         which Docker (br-1f2e3d, docker0) turns on and needs: leave it on"
    );
    // Without a bridge the switch is still a warning, and a reset still is one beside the note.
    assert_eq!(
        doctor::forwarding(&with(&[], Flag::On), gateway).status,
        Status::Warn
    );
    let reset = doctor::forwarding(
        &with(&["virbr0"], Flag::On),
        AgentForwarding { resets: 2, ..gateway },
    );
    assert_eq!(reset.status, Status::Warn, "{reset}");
    assert!(reset.summary.contains("libvirt (virbr0)"), "{reset}");
    // A node that does not forward: the switch alone is noted, the agent's flags on still warn.
    let quiet = AgentForwarding::default();
    let noted = doctor::forwarding(&with(&["docker0"], Flag::Off), quiet);
    assert_eq!(noted.status, Status::Info, "{noted}");
    assert!(noted.summary.contains("Docker (docker0)"), "{noted}");
    assert_eq!(
        doctor::forwarding(&with(&["docker0"], Flag::On), quiet).status,
        Status::Warn
    );
}

/// What a real kernel shows on a member that runs Docker: writing 1 to `net.ipv4.ip_forward` writes 1 to
/// every interface's IPv4 flag, `hpk0`'s and `hpk-gw0`'s included, and a link made later takes it from
/// `default`; their `force_forwarding` stays 0. The IPv4 flags follow the tool's switch and are noted with
/// it; the IPv6 switch is not put down to the tool, and an agent's flag that no switch turns on still warns.
#[test]
fn the_ipv4_flags_that_follow_dockers_switch_are_noted_with_it_and_the_ipv6_switch_still_warns() {
    let docker_member = |ipv6: Flag, force: Flag| ForwardingFlags {
        ipv4: Flag::On,
        ipv6,
        interfaces: [DeviceId::Mesh, DeviceId::Gateway]
            .map(|device| InterfaceForwarding {
                device,
                ipv4: Flag::On,
                ipv6_force: force,
            })
            .into(),
        bridges: vec!["docker0".to_owned()],
    };
    let quiet = AgentForwarding::default();
    let member = doctor::forwarding(&docker_member(Flag::Off, Flag::Off), quiet);
    assert_eq!(member.status, Status::Info, "{member}");
    assert_eq!(
        member.summary,
        "net.ipv4.ip_forward is on for the whole host, which Docker (docker0) turns on and needs; the agent \
         sets no forwarding flag here"
    );
    assert_eq!(member.remedy, None);
    // The same host without a bridge: the switch and the flags it turned on warn, as before.
    let bare = doctor::forwarding(
        &ForwardingFlags {
            bridges: Vec::new(),
            ..docker_member(Flag::Off, Flag::Off)
        },
        quiet,
    );
    assert_eq!(bare.status, Status::Warn, "{bare}");
    assert!(
        bare.summary
            .contains("net.ipv4.ip_forward, net.ipv4.conf.hpk0.forwarding"),
        "{bare}"
    );
    // The IPv6 switch on beside it, set by something else such as systemd-networkd: a warning that names
    // it alone, with the note.
    let ipv6 = doctor::forwarding(&docker_member(Flag::On, Flag::Off), quiet);
    assert_eq!(ipv6.status, Status::Warn, "{ipv6}");
    assert_eq!(
        ipv6.summary,
        "on although the agent sets no forwarding flag here: net.ipv6.conf.all.forwarding; \
         net.ipv4.ip_forward is on for the whole host, which Docker (docker0) turns on and needs"
    );
    // A flag of the agent's that no switch turns on, as an earlier gateway run of the agent left it.
    let left = doctor::forwarding(&docker_member(Flag::Off, Flag::On), quiet);
    assert_eq!(left.status, Status::Warn, "{left}");
    let only_force =
        "on although the agent sets no forwarding flag here: net.ipv6.conf.hpk0.force_forwarding";
    assert!(left.summary.starts_with(only_force), "{left}");
    assert!(!left.summary.contains("net.ipv4.conf.hpk0"), "{left}");
    // ip_forward at 0 with the IPv6 switch on beside docker0 is not Docker's either.
    let not_docker = doctor::forwarding(
        &ForwardingFlags {
            ipv4: Flag::Off,
            interfaces: Vec::new(),
            ..docker_member(Flag::On, Flag::Off)
        },
        quiet,
    );
    assert_eq!(not_docker.status, Status::Warn, "{not_docker}");
    assert!(!not_docker.summary.contains("Docker"), "{not_docker}");
    // A gateway: the IPv4 switch is noted, the IPv6 switch is a warning of its own.
    let gateway = AgentForwarding {
        forwards: true,
        ..AgentForwarding::default()
    };
    let hub = doctor::forwarding(&docker_member(Flag::On, Flag::On), gateway);
    assert_eq!(hub.status, Status::Warn, "{hub}");
    assert_eq!(
        hub.summary,
        "the flags this node forwards with are on, but the host's own switches are on too: \
         net.ipv6.conf.all.forwarding; net.ipv4.ip_forward is on for the whole host as well, which Docker \
         (docker0) turns on and needs: leave it on"
    );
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
    let _ignored = std::fs::remove_dir_all(&root);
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
            ("sys/net/ipv4/conf/hpk0/forwarding", "1\n"),
            ("sys/net/ipv6/conf/hpk0/force_forwarding", "0\n"),
            ("sys/net/ipv6/conf/hpk0/disable_ipv6", "0\n"),
            ("sys/net/ipv4/conf/docker0/forwarding", "1\n"),
            ("sys/net/ipv4/conf/vethab12cd/forwarding", "1\n"),
            ("sys/net/ipv4/conf/br-lan/forwarding", "1\n"),
            ("sys/net/ipv4/conf/virbr0/forwarding", "1\n"),
        ],
    );
    assert_eq!(proc.bridges(), ["docker0", "virbr0"]);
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
        if let Ok(read) = hopak_host::read_ufw_status(&path).await {
            status = Some(read);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(status, Some(UfwStatus::Inactive));
}

// The internet exit (DESIGN.md section 9.2, row 138).

/// An uplink's name.
fn uplink(name: &str) -> IfName {
    IfName::new(name).unwrap()
}

/// A rule line as ufw writes it: `%-26s %-12s%-26s`, then a logging mark and a comment
/// (`ufw/backend_iptables.py`, `get_status`).
fn ufw_line(to: &str, action: &str, from: &str) -> String {
    format!("{to:<26} {action:<12}{from:<26}")
}

/// `ufw status` of an active ufw with these rule lines.
fn ufw_active(lines: &[String]) -> UfwStatus {
    UfwStatus::parse(&format!(
        "Status: active\n\n{}\n{}\n{}\n",
        ufw_line("To", "Action", "From").trim_end(),
        ufw_line("--", "------", "----").trim_end(),
        lines.join("\n")
    ))
}

/// The two lines of `ufw route allow in on hpk-gw0 out on <out>`, IPv4 and IPv6.
fn exit_route_lines(out: &str) -> [String; 2] {
    [
        ufw_line(&format!("Anywhere on {out}"), "ALLOW FWD", "Anywhere on hpk-gw0"),
        ufw_line(
            &format!("Anywhere (v6) on {out}"),
            "ALLOW FWD",
            "Anywhere (v6) on hpk-gw0",
        ),
    ]
}

fn route_out(out: &str) -> UfwRule {
    UfwRule::RouteAllowOut {
        from: DeviceId::Gateway,
        out: uplink(out),
    }
}

/// A column of 26 characters or more leaves one space before the action, which splitting on two spaces
/// missed: such a line was dropped and its rule reported missing for ever.
#[test]
fn ufw_lines_are_read_by_their_action_word_whatever_the_width_of_their_columns() {
    // A documentation MAC address in a USB adapter's name, 15 characters, the most Linux allows.
    let long = "enx00005e005301";
    let mut lines = exit_route_lines("wlp0s20f3").to_vec();
    lines.extend(exit_route_lines(long));
    assert!(
        lines[1].starts_with("Anywhere (v6) on wlp0s20f3 ALLOW FWD   Anywhere"),
        "{lines:?}"
    );
    let UfwStatus::Active(read) = ufw_active(&lines) else {
        panic!("not active");
    };
    let expected: Vec<UfwLine> = [
        ("wlp0s20f3", false),
        ("wlp0s20f3", true),
        (long, false),
        (long, true),
    ]
    .into_iter()
    .map(|(out, v6)| UfwLine {
        to: format!("Anywhere on {out}"),
        action: "ALLOW FWD".to_owned(),
        from: "Anywhere on hpk-gw0".to_owned(),
        v6,
    })
    .collect();
    assert_eq!(read, expected);
    let status = ufw_active(&lines);
    let needed = [route_out("wlp0s20f3"), route_out(long)];
    assert_eq!(doctor::missing_ufw_rules(&status, &needed), []);
    // A To column longer than 26 characters pushes the action right; the From column may be as long.
    let wide = ufw_line(
        "2001:db8:1234::/48 443/tcp (v6) on wlp0s20f3",
        "DENY",
        "2001:db8:ffff::/48 (v6) on enx00005e005301",
    );
    let UfwStatus::Active(read) = ufw_active(&[wide]) else {
        panic!("not active");
    };
    assert_eq!(
        read,
        [UfwLine {
            to: "2001:db8:1234::/48 443/tcp on wlp0s20f3".to_owned(),
            action: "DENY".to_owned(),
            from: "2001:db8:ffff::/48 on enx00005e005301".to_owned(),
            v6: true,
        }]
    );
}

/// `ufw status verbose` adds lines about logging, the default policies and new profiles, and spells the
/// direction of every rule out: the extra lines are not rules, and `ALLOW IN` is an allow.
#[test]
fn the_lines_of_ufw_status_verbose_beside_the_rules_are_ignored() {
    let text = format!(
        "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\
         New profiles: skip\n\n{}\n{}\n{}\n{}\n{}\n",
        ufw_line("To", "Action", "From").trim_end(),
        ufw_line("--", "------", "----").trim_end(),
        ufw_line("Anywhere on hpk0", "ALLOW IN", "Anywhere"),
        ufw_line("51820/udp", "ALLOW IN", "Anywhere"),
        ufw_line("Anywhere on eth0", "ALLOW FWD", "Anywhere on hpk-gw0"),
    );
    let status = UfwStatus::parse(&text);
    let UfwStatus::Active(read) = &status else {
        panic!("not active: {status:?}");
    };
    let actions: Vec<&str> = read.iter().map(|line| line.action.as_str()).collect();
    assert_eq!(actions, ["ALLOW IN", "ALLOW IN", "ALLOW FWD"]);
    let needed = [
        UfwRule::AllowInOn(DeviceId::Mesh),
        UfwRule::AllowUdp(51_820),
        route_out("eth0"),
    ];
    assert_eq!(doctor::missing_ufw_rules(&status, &needed), []);
}

/// ufw writes a logging mark after the From column and a comment after that; neither is part of a column.
#[test]
fn a_logging_mark_and_a_comment_are_not_part_of_the_from_column() {
    for tail in [" (log)", " (log-all)", " (log) # hopak exit", " # hopak exit", ""] {
        let line = format!(
            "{}{tail}",
            ufw_line("Anywhere on eth0", "ALLOW FWD", "Anywhere on hpk-gw0")
        );
        let status = ufw_active(&[line]);
        assert_eq!(
            doctor::missing_ufw_rules(&status, &[route_out("eth0")]),
            [],
            "{tail:?}: {status:?}"
        );
    }
}

#[test]
fn the_exit_needs_a_route_rule_to_each_uplink_unless_ufw_routes_by_accept() {
    let uplinks = [uplink("eth0"), uplink("eth0.100")];
    assert_eq!(
        doctor::exit_ufw_rules(&uplinks, Some(UfwForwardPolicy::Accept)),
        []
    );
    for policy in [Some(UfwForwardPolicy::Drop), Some(UfwForwardPolicy::Reject), None] {
        let rules: Vec<String> = doctor::exit_ufw_rules(&uplinks, policy)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            rules,
            [
                "ufw route allow in on hpk-gw0 out on eth0",
                "ufw route allow in on hpk-gw0 out on eth0.100",
            ],
            "{policy:?}"
        );
    }
    assert_eq!(
        route_out("eth0").argv(),
        [
            "ufw", "route", "allow", "in", "on", "hpk-gw0", "out", "on", "eth0"
        ]
    );
}

/// A broader route rule lets the exit out too; one for another interface, direction or action does not.
/// The IPv4 line suffices where ufw keeps IPv6 rules, since the exit's IPv6 never reaches ufw.
#[test]
fn a_broader_route_rule_covers_the_exit_and_its_ipv4_line_suffices() {
    let covered =
        |lines: &[String]| doctor::missing_ufw_rules(&ufw_active(lines), &[route_out("eth0")]).is_empty();
    let v6_rule = ufw_line("22/tcp (v6)", "ALLOW", "Anywhere (v6)");
    for (to, from) in [
        ("Anywhere on eth0", "Anywhere on hpk-gw0"),
        ("Anywhere", "Anywhere on hpk-gw0"),
        ("Anywhere on eth0", "Anywhere"),
        ("Anywhere", "Anywhere"),
    ] {
        let lines = [ufw_line(to, "ALLOW FWD", from), v6_rule.clone()];
        assert!(covered(&lines), "{to} from {from}");
    }
    for (to, action, from) in [
        ("Anywhere on eth1", "ALLOW FWD", "Anywhere on hpk-gw0"),
        ("Anywhere on eth0", "ALLOW FWD", "Anywhere on hpk0"),
        ("Anywhere on hpk-gw0", "ALLOW FWD", "Anywhere on eth0"),
        ("Anywhere on eth0", "DENY FWD", "Anywhere on hpk-gw0"),
        ("Anywhere on eth0", "ALLOW", "Anywhere on hpk-gw0"),
        ("Anywhere on eth0", "ALLOW OUT", "Anywhere on hpk-gw0"),
    ] {
        assert!(
            !covered(&[ufw_line(to, action, from)]),
            "{action} {to} from {from}"
        );
    }
    // The gateway's own route rules still want their IPv6 copy.
    let gateway = UfwRule::RouteAllow {
        from: DeviceId::Gateway,
        to: DeviceId::Mesh,
    };
    let lines = [
        ufw_line("Anywhere on hpk0", "ALLOW FWD", "Anywhere on hpk-gw0"),
        v6_rule,
    ];
    assert_eq!(
        doctor::missing_ufw_rules(&ufw_active(&lines), &[gateway]),
        [gateway]
    );
}

/// `setup` offers a rule only for a name a shell reads as it is; the others are listed for the user.
#[test]
fn setup_offers_the_exit_rule_only_for_names_that_need_no_quoting() {
    let plain = ["eth0", "eth0.100", "wlp0s20f3", "br_lan-2"];
    let odd = ["up;x", "a$b", "a|b", "x'y", "a`b", "tun(1)", "eth+"];
    let needed: Vec<UfwRule> = plain
        .iter()
        .chain(&odd)
        .map(|name| route_out(name))
        .chain([UfwRule::AllowUdp(51_820)])
        .collect();
    let status = ufw_active(&[]);
    let commands: Vec<String> = setup::ufw_commands(&status, &needed)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        commands,
        [
            "ufw route allow in on hpk-gw0 out on eth0",
            "ufw route allow in on hpk-gw0 out on eth0.100",
            "ufw route allow in on hpk-gw0 out on wlp0s20f3",
            "ufw route allow in on hpk-gw0 out on br_lan-2",
            "ufw allow 51820/udp",
        ]
    );
    let by_hand: Vec<UfwRule> = odd.iter().map(|name| route_out(name)).collect();
    assert_eq!(setup::ufw_rules_by_hand(&status, &needed), by_hand);
    // Nothing is left to the user when ufw has the rules, or is inactive.
    let routed: Vec<String> = odd.iter().flat_map(|name| exit_route_lines(name)).collect();
    assert_eq!(setup::ufw_rules_by_hand(&ufw_active(&routed), &needed), []);
    assert_eq!(setup::ufw_rules_by_hand(&UfwStatus::Inactive, &needed), []);
}

/// A hub with one exit device going out through eth0, whose flag the agent owns.
fn exit_agent() -> AgentExit {
    AgentExit {
        spokes: 1,
        uplinks: Some(vec![uplink("eth0")]),
        owned: vec![uplink("eth0")],
        found_on: Vec::new(),
        faults: false,
        resets: 0,
    }
}

/// The host of [`exit_agent`] as it should be: the flag on, the exit table in force, ufw at `DROP` and no
/// other forward chain.
fn exit_host() -> ExitHost {
    ExitHost {
        flags: BTreeMap::from([(uplink("eth0"), Flag::On)]),
        table: NftTable::Present,
        forward_policy: Some(UfwForwardPolicy::Drop),
        chains: ForwardChains::Listed(Vec::new()),
    }
}

fn routed_ufw() -> UfwStatus {
    ufw_active(&exit_route_lines("eth0"))
}

/// The statuses and summaries of the findings, for a whole comparison.
fn verdicts(findings: &[Finding]) -> Vec<(Status, &str)> {
    assert!(
        findings.iter().all(|finding| finding.check == Check::Exit),
        "{findings:?}"
    );
    findings
        .iter()
        .map(|finding| (finding.status, finding.summary.as_str()))
        .collect()
}

#[test]
fn a_hub_whose_exit_has_what_it_needs_is_green_and_one_without_exit_devices_is_not_checked() {
    let findings = doctor::exit(&exit_agent(), &exit_host(), &routed_ufw());
    assert_eq!(
        verdicts(&findings),
        [
            (
                Status::Ok,
                "1 exit device(s) go out through eth0, whose forwarding flag is on"
            ),
            (Status::Ok, "table inet hopak-exit is in force for eth0"),
            (Status::Ok, "ufw routes the exit from hpk-gw0 to eth0"),
            (
                Status::Ok,
                "no forward chain of another table drops the exit's packets by its policy"
            ),
        ]
    );
    assert_eq!(doctor::worst(&findings), Status::Ok);
    assert_eq!(Check::Exit.to_string(), "exit");
    // Without exit devices nothing is checked, however the host stands.
    let broken = ExitHost {
        flags: BTreeMap::new(),
        table: NftTable::Present,
        forward_policy: None,
        chains: ForwardChains::Unreadable,
    };
    let none = AgentExit {
        spokes: 0,
        ..exit_agent()
    };
    assert_eq!(doctor::exit(&none, &broken, &UfwStatus::Unreadable), []);
    assert_eq!(
        doctor::exit(&AgentExit::default(), &exit_host(), &ufw_active(&[])),
        []
    );
}

#[test]
fn an_exit_without_a_known_uplink_is_unknown_and_one_without_a_default_route_is_warned() {
    let unknown = AgentExit {
        uplinks: None,
        owned: Vec::new(),
        ..exit_agent()
    };
    let findings = doctor::exit(&unknown, &exit_host(), &routed_ufw());
    assert_eq!(
        verdicts(&findings),
        [
            (
                Status::Unknown,
                "the agent's status names no uplink for 1 exit device(s)"
            ),
            (
                Status::Warn,
                "table inet hopak-exit stands although the agent owns no uplink flag: it drops what the \
                 host forwards from an uplink to another interface"
            ),
        ]
    );
    let no_route = AgentExit {
        uplinks: Some(Vec::new()),
        owned: Vec::new(),
        ..exit_agent()
    };
    let host = ExitHost {
        table: NftTable::Absent,
        ..exit_host()
    };
    let findings = doctor::exit(&no_route, &host, &ufw_active(&[]));
    assert_eq!(
        verdicts(&findings),
        [(
            Status::Warn,
            "the exit has no uplink: this host has no IPv4 default route, so 1 exit device(s) reach only \
             the mesh"
        )]
    );
}

#[test]
fn an_uplink_flag_that_is_off_fails_with_a_remedy_for_the_agents_faults() {
    let agent = AgentExit {
        uplinks: Some(vec![uplink("eth0"), uplink("eth0.100")]),
        ..exit_agent()
    };
    let host = ExitHost {
        flags: BTreeMap::from([(uplink("eth0"), Flag::On), (uplink("eth0.100"), Flag::Off)]),
        ..exit_host()
    };
    let off = doctor::exit(&agent, &host, &routed_ufw()).remove(0);
    assert_eq!(off.status, Status::Fail, "{off}");
    assert_eq!(
        off.summary,
        "off although 1 exit device(s) go out through it: net.ipv4.conf.eth0/100.forwarding"
    );
    assert!(off.remedy.as_deref().unwrap().contains("next apply"), "{off}");
    let faulty = AgentExit {
        faults: true,
        ..agent.clone()
    };
    let cannot = doctor::exit(&faulty, &host, &routed_ufw()).remove(0);
    assert_eq!(cannot.status, Status::Fail, "{cannot}");
    assert_eq!(
        cannot.remedy.as_deref(),
        Some("the agent cannot set it: its faults are listed under agent")
    );
    // An uplink not read, or whose flag file is gone, counts as off.
    let gone = ExitHost {
        flags: BTreeMap::from([(uplink("eth0.100"), Flag::Missing)]),
        ..exit_host()
    };
    let missing = doctor::exit(&agent, &gone, &routed_ufw()).remove(0);
    assert_eq!(
        missing.summary,
        "off although 1 exit device(s) go out through it: net.ipv4.conf.eth0.forwarding (missing), \
         net.ipv4.conf.eth0/100.forwarding (missing)"
    );
    // On, but reset behind the agent since it started.
    let reset = AgentExit {
        resets: 2,
        ..exit_agent()
    };
    let warned = doctor::exit(&reset, &exit_host(), &routed_ufw()).remove(0);
    assert_eq!(warned.status, Status::Warn, "{warned}");
    assert!(warned.summary.contains("reset 2 time(s)"), "{warned}");
}

#[test]
fn the_exit_table_must_stand_while_the_agent_owns_a_flag_and_only_then() {
    let table = |agent: &AgentExit, table: NftTable| {
        let host = ExitHost { table, ..exit_host() };
        doctor::exit(agent, &host, &routed_ufw())
            .into_iter()
            .find(|finding| finding.summary.contains("inet hopak-exit"))
    };
    let missing = table(&exit_agent(), NftTable::Absent).unwrap();
    assert_eq!(missing.status, Status::Fail, "{missing}");
    assert_eq!(
        missing.summary,
        "table inet hopak-exit is missing while the agent owns the forwarding flag of eth0, so LAN hosts \
         can route through it"
    );
    assert_eq!(
        table(&exit_agent(), NftTable::Unreadable).unwrap().status,
        Status::Unknown
    );
    // A flag found on, as under Docker's ip_forward = 1: no table is wanted, and one that stands is stale.
    let found = AgentExit {
        owned: Vec::new(),
        found_on: vec![uplink("eth0")],
        ..exit_agent()
    };
    assert_eq!(table(&found, NftTable::Absent), None);
    assert_eq!(table(&found, NftTable::Unreadable), None);
    let stale = table(&found, NftTable::Present).unwrap();
    assert_eq!(stale.status, Status::Warn, "{stale}");
    assert_eq!(
        stale.remedy.as_deref(),
        Some("the agent deletes it at its next apply; nft delete table inet hopak-exit does it at once")
    );
}

/// ufw at `DROP` or `REJECT` without the route rule drops the exit: the exact command is printed, and
/// `setup --ufw` offers it.
#[test]
fn ufw_routing_by_drop_without_the_route_rule_fails_with_the_exact_command() {
    let ufw = ufw_active(&[ufw_line("Anywhere on hpk0", "ALLOW", "Anywhere")]);
    for (policy, word) in [
        (UfwForwardPolicy::Drop, "DROP"),
        (UfwForwardPolicy::Reject, "REJECT"),
    ] {
        let host = ExitHost {
            forward_policy: Some(policy),
            ..exit_host()
        };
        let finding = doctor::exit(&exit_agent(), &host, &ufw).remove(2);
        assert_eq!(finding.status, Status::Fail, "{finding}");
        assert_eq!(
            finding.summary,
            format!(
                "ufw's routed policy is {word} and no route rule lets the exit out: missing: \
                 ufw route allow in on hpk-gw0 out on eth0"
            )
        );
        assert_eq!(finding.remedy.as_deref(), Some("sudo hopak setup --ufw"));
        let commands: Vec<String> =
            setup::ufw_commands(&ufw, &doctor::exit_ufw_rules(&[uplink("eth0")], Some(policy)))
                .iter()
                .map(ToString::to_string)
                .collect();
        assert_eq!(commands, ["ufw route allow in on hpk-gw0 out on eth0"]);
    }
    // A policy that cannot be read is no verdict, and still names the rule.
    let host = ExitHost {
        forward_policy: None,
        ..exit_host()
    };
    let unknown = doctor::exit(&exit_agent(), &host, &ufw).remove(2);
    assert_eq!(unknown.status, Status::Unknown, "{unknown}");
    assert!(
        unknown
            .summary
            .ends_with("missing: ufw route allow in on hpk-gw0 out on eth0"),
        "{unknown}"
    );
    // With the rule, the policy does not matter.
    assert_eq!(
        doctor::exit(&exit_agent(), &host, &routed_ufw())[2].status,
        Status::Ok
    );
    // A name that needs quoting is printed with a note, and left to the user by setup.
    let odd = AgentExit {
        uplinks: Some(vec![uplink("up;x")]),
        owned: vec![uplink("up;x")],
        ..exit_agent()
    };
    let host = ExitHost {
        flags: BTreeMap::from([(uplink("up;x"), Flag::On)]),
        ..exit_host()
    };
    let quoted = doctor::exit(&odd, &host, &ufw).remove(2);
    assert_eq!(quoted.status, Status::Fail, "{quoted}");
    assert!(
        quoted
            .summary
            .ends_with("missing: ufw route allow in on hpk-gw0 out on up;x (quote up;x for the shell)"),
        "{quoted}"
    );
    assert!(quoted.remedy.as_deref().unwrap().contains("by hand"), "{quoted}");
}

/// ufw at `ACCEPT`, inactive or absent drops none of the exit's packets and needs no rule, with or without
/// one. While the agent owns the uplink's flag that is a warning, since table inet hopak-exit alone then
/// filters what enters there, and the remedy says how ufw would filter it too and what that costs; with a
/// flag found on it is only worth knowing.
#[test]
fn ufw_that_drops_nothing_is_a_warning_only_while_the_agent_owns_the_flag() {
    let accept = ExitHost {
        forward_policy: Some(UfwForwardPolicy::Accept),
        ..exit_host()
    };
    let unrouted = ufw_active(&[]);
    let routed = routed_ufw();
    let found = AgentExit {
        owned: Vec::new(),
        found_on: vec![uplink("eth0")],
        ..exit_agent()
    };
    let rule = "ufw route allow in on hpk-gw0 out on eth0";
    let cost = "everything else the host routes, such as the gateway's own forwarding and Docker's, then \
                needs a route rule too";
    let cases = [
        (
            &unrouted,
            "ufw's routed policy is ACCEPT",
            Some(format!(
                "for ufw to filter it as well, ufw default deny routed and add {rule}; {cost}"
            )),
        ),
        (
            &routed,
            "ufw's routed policy is ACCEPT",
            Some(format!(
                "for ufw to filter it as well, ufw default deny routed and add {rule}; {cost}"
            )),
        ),
        (
            &UfwStatus::Inactive,
            "ufw is inactive",
            Some(format!(
                "for ufw to filter it as well, enable ufw with its routed policy DROP and add {rule}; {cost}"
            )),
        ),
        (&UfwStatus::NotInstalled, "ufw is not installed", None),
    ];
    for (ufw, what, remedy) in cases {
        let host = &accept;
        let owned = doctor::exit(&exit_agent(), host, ufw).remove(2);
        assert_eq!(owned.status, Status::Warn, "{owned}");
        assert_eq!(
            owned.summary,
            format!(
                "{what}, so ufw filters nothing that enters on eth0, whose forwarding flag the agent turned \
                 on; table inet hopak-exit alone drops what of it does not go to the exit devices"
            )
        );
        assert_eq!(owned.remedy, remedy, "{what}");
        let host = ExitHost {
            table: NftTable::Absent,
            ..(*host).clone()
        };
        let all = doctor::exit(&found, &host, ufw);
        assert_eq!(
            all[0].summary,
            "1 exit device(s) go out through eth0, whose forwarding flag is on; the agent found eth0 on and \
             leaves it on when the exit ends"
        );
        let found_on = all[1].clone();
        assert_eq!(
            (found_on.status, found_on.summary.as_str()),
            (
                Status::Info,
                format!("{what}: it drops none of the exit's packets").as_str()
            )
        );
    }
    let unreadable = doctor::exit(&exit_agent(), &exit_host(), &UfwStatus::Unreadable).remove(2);
    assert_eq!(unreadable.status, Status::Unknown, "{unreadable}");
}

/// What `nft -j list chains` printed in a namespace (nftables 1.1.7) holding Docker's table `ip filter`,
/// ufw's IPv6 chains under `iptables-nft`, hopak's two tables, a firewall of the owner's and a bridge.
const CHAINS: &str = concat!(
    r#"{"nftables": [{"metainfo": {"version": "1.1.7", "release_name": "Commodore Bullmoose #8", "#,
    r#""json_schema_version": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER", "#,
    r#""handle": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "DOCKER", "handle": 2}}, "#,
    r#"{"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "handle": 3, "type": "filter", "#,
    r#""hook": "forward", "prio": 0, "policy": "drop"}}, {"chain": {"family": "ip6", "table": "filter", "#,
    r#""name": "ufw6-before-forward", "handle": 1}}, {"chain": {"family": "ip6", "table": "filter", "#,
    r#""name": "FORWARD", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}}, "#,
    r#"{"chain": {"family": "inet", "table": "hopak", "name": "forward", "handle": 1, "type": "filter", "#,
    r#""hook": "forward", "prio": -10, "policy": "accept"}}, {"chain": {"family": "inet", "#,
    r#""table": "hopak-exit", "name": "forward", "handle": 1, "type": "filter", "hook": "forward", "#,
    r#""prio": -10, "policy": "accept"}}, {"chain": {"family": "inet", "table": "home", "name": "forward", "#,
    r#""handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}}, "#,
    r#"{"chain": {"family": "inet", "table": "home", "name": "input", "handle": 2, "type": "filter", "#,
    r#""hook": "input", "prio": 0, "policy": "drop"}}, {"chain": {"family": "bridge", "table": "lan", "#,
    r#""name": "forward", "handle": 1, "type": "filter", "hook": "forward", "prio": -200, "#,
    r#""policy": "drop"}}]}"#,
);

fn chain(family: &str, table: &str, name: &str, drops: bool, docker: bool, ufw: bool) -> ForwardChain {
    ForwardChain {
        family: family.to_owned(),
        table: table.to_owned(),
        name: name.to_owned(),
        drops,
        docker,
        ufw,
    }
}

#[test]
fn the_forward_chains_are_read_from_nfts_json_with_the_tables_docker_and_ufw_keep() {
    assert_eq!(
        ForwardChains::parse(CHAINS),
        ForwardChains::Listed(vec![
            chain("ip", "filter", "FORWARD", true, true, false),
            chain("ip6", "filter", "FORWARD", true, false, true),
            chain("inet", "hopak", "forward", false, false, false),
            chain("inet", "hopak-exit", "forward", false, false, false),
            chain("inet", "home", "forward", true, false, false),
            chain("bridge", "lan", "forward", true, false, false),
        ])
    );
    // An empty ruleset, as nft lists it.
    let empty = r#"{"nftables": [{"metainfo": {"version": "1.1.7", "json_schema_version": 1}}]}"#;
    assert_eq!(ForwardChains::parse(empty), ForwardChains::Listed(Vec::new()));
    for garbled in [
        "",
        "Error: syntax error",
        "{}",
        r#"{"nftables": {}}"#,
        r#"{"nftables": [{"chain": "FORWARD"}]}"#,
        r#"{"nftables": [{"chain": {"family": "ip", "table": "filter", "hook": "forward"}}]}"#,
        r#"{"nftables": [{"chain": {"family": "ip", "table": 7, "name": "FORWARD"}}]}"#,
    ] {
        assert_eq!(
            ForwardChains::parse(garbled),
            ForwardChains::Unparsable,
            "{garbled}"
        );
    }
}

/// Docker's `ip filter FORWARD` drops by policy what its rules do not accept, the exit too: doctor lists it
/// and prints Docker's two `DOCKER-USER` rules. Chains of other families never see the exit's IPv4, and
/// hopak's own tables are not another firewall.
#[test]
fn dockers_forward_chain_is_listed_with_its_two_docker_user_rules() {
    let host = ExitHost {
        chains: ForwardChains::parse(CHAINS),
        ..exit_host()
    };
    let finding = doctor::exit(&exit_agent(), &host, &UfwStatus::Inactive).remove(3);
    assert_eq!(finding.status, Status::Warn, "{finding}");
    assert_eq!(
        finding.summary,
        "these forward chains drop by policy what their rules do not accept, the exit's packets too unless \
         a rule lets them through: ip filter FORWARD (Docker), inet home forward"
    );
    assert_eq!(
        finding.remedy.as_deref(),
        Some(
            "iptables -I DOCKER-USER -i hpk-gw0 -o eth0 -j ACCEPT; \
             iptables -I DOCKER-USER -i eth0 -o hpk-gw0 -m conntrack --ctstate RELATED,ESTABLISHED \
             -j ACCEPT; in inet home forward, accept what enters on hpk-gw0 and leaves on eth0, and its \
             replies"
        )
    );
    // A chain of hopak's tables with policy drop is still ours; an accept policy drops nothing.
    let ours = ExitHost {
        chains: ForwardChains::Listed(vec![
            chain("inet", "hopak-exit", "forward", true, false, false),
            chain("inet", "hopak", "forward", true, false, false),
            chain("ip", "filter", "FORWARD", false, true, false),
            chain("ip6", "filter", "FORWARD", true, true, false),
            chain("bridge", "filter", "forward", true, false, false),
        ]),
        ..exit_host()
    };
    let green = doctor::exit(&exit_agent(), &ours, &UfwStatus::Inactive).remove(3);
    assert_eq!(green.status, Status::Ok, "{green}");
    // Two uplinks, one of a name that needs quoting.
    let agent = AgentExit {
        uplinks: Some(vec![uplink("eth0"), uplink("a$b")]),
        ..exit_agent()
    };
    let docker = ExitHost {
        chains: ForwardChains::Listed(vec![chain("ip", "filter", "FORWARD", true, true, false)]),
        ..exit_host()
    };
    let remedy = doctor::exit(&agent, &docker, &UfwStatus::Inactive)
        .remove(3)
        .remedy
        .unwrap();
    let commands: Vec<&str> = remedy.split("; ").collect();
    assert_eq!(commands.len(), 4, "{remedy}");
    assert_eq!(
        commands[2],
        "iptables -I DOCKER-USER -i hpk-gw0 -o a$b -j ACCEPT (quote a$b for the shell)"
    );
}

/// Under `iptables-nft` ufw keeps its chains in table `ip filter`, whose `FORWARD` policy follows ufw's
/// routed policy: the ufw finding judges it while ufw is active. Docker shares the table and sets that
/// policy to drop itself, so under ufw's `ACCEPT` the chain is listed.
#[test]
fn ufws_own_forward_chain_is_left_to_the_ufw_finding_while_ufw_is_active() {
    let listed = |docker: bool, policy: UfwForwardPolicy, ufw: &UfwStatus| {
        let host = ExitHost {
            forward_policy: Some(policy),
            chains: ForwardChains::Listed(vec![chain("ip", "filter", "FORWARD", true, docker, true)]),
            ..exit_host()
        };
        let finding = doctor::exit(&exit_agent(), &host, ufw).remove(3);
        (finding.status, finding.remedy.unwrap_or_default())
    };
    let unrouted = ufw_active(&[]);
    for docker in [false, true] {
        for policy in [UfwForwardPolicy::Drop, UfwForwardPolicy::Reject] {
            assert_eq!(
                listed(docker, policy, &unrouted).0,
                Status::Ok,
                "{docker} {policy:?}"
            );
        }
        assert_eq!(
            listed(docker, UfwForwardPolicy::Accept, &routed_ufw()).0,
            Status::Ok
        );
    }
    assert_eq!(
        listed(false, UfwForwardPolicy::Accept, &unrouted),
        (
            Status::Warn,
            "ufw route allow in on hpk-gw0 out on eth0".to_owned()
        )
    );
    let (status, remedy) = listed(true, UfwForwardPolicy::Accept, &unrouted);
    assert_eq!(status, Status::Warn);
    assert!(
        remedy.starts_with("iptables -I DOCKER-USER -i hpk-gw0 -o eth0 -j ACCEPT"),
        "{remedy}"
    );
    // ufw's chains with ufw inactive are another firewall's leftovers, listed as such.
    assert_eq!(
        listed(false, UfwForwardPolicy::Drop, &UfwStatus::Inactive).0,
        Status::Warn
    );
}

#[test]
fn forward_chains_that_cannot_be_read_are_unknown() {
    for chains in [
        ForwardChains::Unreadable,
        ForwardChains::NotInstalled,
        ForwardChains::Unparsable,
    ] {
        let host = ExitHost {
            chains: chains.clone(),
            ..exit_host()
        };
        let finding = doctor::exit(&exit_agent(), &host, &routed_ufw()).remove(3);
        assert_eq!(finding.status, Status::Unknown, "{chains:?}: {finding}");
    }
}

/// A stand-in for a program, written under the target directory; a test of this binary that starts a
/// process while the file is open for writing makes the exec fail as busy for a moment, so a reader tries
/// again.
fn stand_in(name: &str, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path: PathBuf = [
        env!("CARGO_TARGET_TMPDIR"),
        &format!("{name}-{}", std::process::id()),
    ]
    .iter()
    .collect();
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

async fn read_chains(program: &std::path::Path) -> Result<ForwardChains, NftError> {
    let nft = Nft::new(program);
    let mut last = read_forward_chains(&nft).await;
    for _ in 0..50 {
        match &last {
            Err(NftError::Spawn { source, .. }) if source.raw_os_error() == Some(26) => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                last = read_forward_chains(&nft).await;
            }
            _ => break,
        }
    }
    last
}

/// The chains are read with `nft -j list chains`; a refusal for lack of privilege is unreadable, and no
/// `nft` is not installed.
#[tokio::test]
async fn the_forward_chains_are_read_with_nft_j_list_chains() {
    let json = stand_in(
        "nft-chains",
        &format!("#!/bin/sh\n[ \"$*\" = '-j list chains' ] || exit 3\ncat <<'END'\n{CHAINS}\nEND\n"),
    );
    assert_eq!(read_chains(&json).await.unwrap(), ForwardChains::parse(CHAINS));
    let refused = stand_in(
        "nft-refused",
        "#!/bin/sh\necho 'Error: Operation not permitted (perhaps you must be root?)' >&2\nexit 1\n",
    );
    assert_eq!(read_chains(&refused).await.unwrap(), ForwardChains::Unreadable);
    let no_json = stand_in(
        "nft-no-json",
        "#!/bin/sh\necho 'Error: JSON support not compiled-in' >&2\nexit 1\n",
    );
    let error = read_chains(&no_json).await.unwrap_err();
    assert!(matches!(error, NftError::Failed { .. }), "{error:?}");
    assert_eq!(
        read_chains(std::path::Path::new("/nonexistent/nft"))
            .await
            .unwrap(),
        ForwardChains::NotInstalled
    );
    for path in [json, refused, no_json] {
        std::fs::remove_file(path).unwrap();
    }
}

/// ufw's routed policy comes from its defaults file, which any user may read; `doctor` judges the exit by
/// it, since `ufw status verbose` says `disabled (routed)` while the global switches are off.
#[test]
fn ufws_routed_policy_is_read_from_its_defaults_file_and_decides_the_route_rule() {
    let dir: PathBuf = [env!("CARGO_TARGET_TMPDIR"), "ufw-defaults"].iter().collect();
    std::fs::create_dir_all(&dir).unwrap();
    let ufw = ufw_active(&[]);
    for (text, policy, status) in [
        (
            "DEFAULT_FORWARD_POLICY=\"DROP\"\n",
            Some(UfwForwardPolicy::Drop),
            Status::Fail,
        ),
        (
            "DEFAULT_FORWARD_POLICY=REJECT\n",
            Some(UfwForwardPolicy::Reject),
            Status::Fail,
        ),
        (
            "DEFAULT_FORWARD_POLICY='ACCEPT'\n",
            Some(UfwForwardPolicy::Accept),
            Status::Warn,
        ),
        ("DEFAULT_INPUT_POLICY=\"DROP\"\n", None, Status::Unknown),
    ] {
        let path = dir.join("ufw");
        std::fs::write(&path, text).unwrap();
        let read = hopak_host::read_ufw_forward_policy(&path).unwrap();
        assert_eq!(read, policy, "{text}");
        let host = ExitHost {
            forward_policy: read,
            ..exit_host()
        };
        assert_eq!(
            doctor::exit(&exit_agent(), &host, &ufw)[2].status,
            status,
            "{text}"
        );
    }
    let missing = dir.join("absent");
    assert_eq!(hopak_host::read_ufw_forward_policy(&missing).unwrap(), None);
}

/// The columns of a rule line ufw could print, and the line it prints for them.
fn ufw_rule_line() -> impl proptest::strategy::Strategy<Value = (UfwLine, String)> {
    use proptest::prelude::*;
    let name = "[a-z0-9_.-]{1,15}";
    let column = (0..3_u8, name, 1..=65_535_u16).prop_map(|(form, name, port)| match form {
        0 => "Anywhere".to_owned(),
        1 => format!("Anywhere on {name}"),
        _ => format!("{port}/tcp"),
    });
    let action = (
        prop::sample::select(vec!["ALLOW", "DENY", "REJECT", "LIMIT"]),
        prop::sample::select(vec!["", "IN", "OUT", "FWD"]),
    );
    let tail = (
        prop::sample::select(vec!["", " (log)", " (log-all)"]),
        proptest::option::of("[a-z0-9 ]{0,20}"),
    );
    (column.clone(), action, column, any::<bool>(), tail).prop_map(
        |(to, (action, direction), from, v6, (log, comment))| {
            // ufw marks the IPv6 copy after the address, before the interface.
            let mark = |column: &str| match column.split_once(" on ") {
                Some((address, name)) => format!("{address} (v6) on {name}"),
                None => format!("{column} (v6)"),
            };
            let (shown_to, shown_from) = if v6 {
                (mark(&to), mark(&from))
            } else {
                (to.clone(), from.clone())
            };
            let shown_action = format!("{action} {direction}");
            let comment = comment.map(|text| format!(" # {text}")).unwrap_or_default();
            let line = format!(
                "{}{log}{comment}",
                ufw_line(&shown_to, &shown_action, &shown_from)
            );
            let action = shown_action.trim_end().to_owned();
            (UfwLine { to, action, from, v6 }, line)
        },
    )
}

/// A list of chains as `nft -j list chains` prints it, and what reading it gives.
fn chain_list() -> impl proptest::strategy::Strategy<Value = (String, Vec<ForwardChain>)> {
    use proptest::prelude::*;
    let one = (
        prop::sample::select(vec!["ip", "ip6", "inet", "bridge"]),
        prop::sample::select(vec!["filter", "hopak", "hopak-exit", "home"]),
        prop::sample::select(vec![
            "FORWARD",
            "DOCKER-USER",
            "ufw-user-forward",
            "ufw6-x",
            "forward",
            "fw",
        ]),
        proptest::option::of(prop::sample::select(vec!["forward", "input", "postrouting"])),
        prop::sample::select(vec!["accept", "drop"]),
    );
    proptest::collection::vec(one, 0..12).prop_map(|chains| {
        let items: Vec<serde_json::Value> = chains
            .iter()
            .map(|&(family, table, name, hook, policy)| {
                let mut chain =
                    serde_json::json!({ "family": family, "table": table, "name": name, "handle": 1 });
                if let Some(hook) = hook {
                    chain["type"] = "filter".into();
                    chain["hook"] = hook.into();
                    chain["prio"] = 0.into();
                    chain["policy"] = policy.into();
                }
                serde_json::json!({ "chain": chain })
            })
            .collect();
        let holds = |family: &str, table: &str, test: &dyn Fn(&str) -> bool| {
            chains
                .iter()
                .any(|&(f, t, name, _, _)| f == family && t == table && test(name))
        };
        let forward = chains
            .iter()
            .filter(|chain| chain.3 == Some("forward"))
            .map(|&(family, table, name, _, policy)| ForwardChain {
                family: family.to_owned(),
                table: table.to_owned(),
                name: name.to_owned(),
                drops: policy == "drop",
                docker: holds(family, table, &|name| name == "DOCKER-USER"),
                ufw: holds(family, table, &|name| {
                    name.starts_with("ufw-") || name.starts_with("ufw6-")
                }),
            })
            .collect();
        (serde_json::json!({ "nftables": items }).to_string(), forward)
    })
}

/// A line ufw could print for the mesh port, another port or with another action: with or without its
/// protocol, the `(v6)` mark and an incoming interface, from anywhere or a source of either family.
fn mesh_port_line() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::prelude::*;
    (
        prop::sample::select(vec!["51821/udp", "51821", "51822/udp", "51821/tcp"]),
        any::<bool>(),
        proptest::option::of("[a-z]{1,6}[0-9]"),
        prop::sample::select(vec!["ALLOW", "ALLOW IN", "DENY", "LIMIT"]),
        prop::sample::select(vec![
            "Anywhere",
            "192.0.2.0/24",
            "2001:db8:1::/64",
            "198.51.100.7",
        ]),
    )
        .prop_map(|(port, v6, interface, action, from)| {
            let mark = if v6 { " (v6)" } else { "" };
            let on = interface.map(|name| format!(" on {name}")).unwrap_or_default();
            let from = if v6 && from == "Anywhere" {
                "Anywhere (v6)"
            } else {
                from
            };
            ufw_line(&format!("{port}{mark}{on}"), action, from)
        })
}

/// Up to 512 arbitrary bytes.
fn any_bytes() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)
}

proptest::proptest! {
    #[test]
    fn ufw_rule_lines_read_back_as_ufw_wrote_them((expected, line) in ufw_rule_line()) {
        let status = UfwStatus::parse(&format!("Status: active\n{line}\n"));
        proptest::prop_assert_eq!(status, UfwStatus::Active(vec![expected]), "{}", line);
    }

    /// Whatever lines ufw holds for the mesh port, beside any text, the port is in, narrowed or missing,
    /// never two of them; a narrowed port gets words and no command, and `setup` offers what is missing.
    #[test]
    fn the_mesh_port_is_in_narrowed_or_missing_and_never_two_of_them(
        lines in proptest::collection::vec(mesh_port_line(), 0..6),
        text in "\\PC{0,80}",
    ) {
        let status = UfwStatus::parse(&format!("{HUB_UFW}{}\n{text}\n", lines.join("\n")));
        let needed = [UfwRule::AllowUdp(51_821)];
        let missing = doctor::missing_ufw_rules(&status, &needed);
        let narrowed = doctor::narrowed_ufw_rules(&status, &needed);
        proptest::prop_assert!(missing.is_empty() || narrowed.is_empty(), "{missing:?} {narrowed:?}");
        for (_, words) in &narrowed {
            proptest::prop_assert!(words.starts_with("UDP 51821 is open "), "{words}");
            proptest::prop_assert!(words.contains("so nothing elsewhere reaches it"), "{words}");
        }
        proptest::prop_assert_eq!(setup::ufw_commands(&status, &needed).len(), missing.len());
        let finding = doctor::ufw(&status, &needed);
        let expected = match (missing.is_empty(), narrowed.is_empty()) {
            (true, true) => Status::Ok,
            (true, false) => Status::Info,
            (false, _) => Status::Fail,
        };
        proptest::prop_assert_eq!(finding.status, expected, "{}", finding);
    }

    #[test]
    fn any_text_reads_as_a_ufw_status_without_a_panic(text in "\\PC*", bytes in any_bytes()) {
        let lossy = String::from_utf8_lossy(&bytes);
        for text in [format!("Status: active\n{text}"), format!("Status: active\n{lossy}")] {
            if let UfwStatus::Active(lines) = UfwStatus::parse(&text) {
                for line in lines {
                    let filled = !line.to.is_empty() && !line.action.is_empty() && !line.from.is_empty();
                    proptest::prop_assert!(filled, "{line:?}");
                }
            }
        }
    }

    #[test]
    fn nfts_list_of_chains_reads_back_as_it_was_printed((json, expected) in chain_list()) {
        proptest::prop_assert_eq!(ForwardChains::parse(&json), ForwardChains::Listed(expected));
    }

    #[test]
    fn any_text_reads_as_forward_chains_without_a_panic(text in "\\PC*", bytes in any_bytes()) {
        let _ = ForwardChains::parse(&text);
        let _ = ForwardChains::parse(&String::from_utf8_lossy(&bytes));
        let _ = ForwardChains::parse(&format!("{{\"nftables\": [{text}]}}"));
    }
}

#[test]
fn resolve_notrack_ports_respects_policy_and_ufw_unrestricted_allows() {
    let ports = [51_821, 51_820, 51_822, 0];
    // Never -> always empty.
    assert_eq!(
        resolve_notrack_ports(NotrackPolicy::Never, &ports, &UfwStatus::Inactive),
        [0_u16; 0]
    );
    // Always -> all non-zero ports sorted.
    assert_eq!(
        resolve_notrack_ports(NotrackPolicy::Always, &ports, &UfwStatus::Unreadable),
        [51_820, 51_821, 51_822]
    );
    // Auto with inactive/not-installed ufw -> all non-zero ports.
    assert_eq!(
        resolve_notrack_ports(NotrackPolicy::Auto, &ports, &UfwStatus::Inactive),
        [51_820, 51_821, 51_822]
    );
    assert_eq!(
        resolve_notrack_ports(NotrackPolicy::Auto, &ports, &UfwStatus::NotInstalled),
        [51_820, 51_821, 51_822]
    );
    // Auto with unreadable ufw -> empty (fail-safe).
    assert_eq!(
        resolve_notrack_ports(NotrackPolicy::Auto, &ports, &UfwStatus::Unreadable),
        [0_u16; 0]
    );
    // Auto with active ufw: only ports with unrestricted allow in both v4 and v6 qualify; narrowed
    // LAN-only allows or missing allows are excluded so ufw ESTABLISHED keeps working.
    let ufw = UfwStatus::parse(concat!(
        "Status: active\n\n",
        "To                         Action      From\n",
        "--                         ------      ----\n",
        "51821/udp                  ALLOW       Anywhere\n",
        "51821/udp (v6)             ALLOW       Anywhere (v6)\n",
        "51820/udp                  ALLOW       192.0.2.0/24\n",
        "51822/udp                  ALLOW       Anywhere\n",
    ));
    assert_eq!(resolve_notrack_ports(NotrackPolicy::Auto, &ports, &ufw), [51_821]);
}

#[test]
fn doctor_defense_checks_chains_fib_nflog_and_notrack_ufw_safety() {
    let ok_host = DefenseHost {
        raw_chains: NftTable::Present,
        fib_inet: KernelSupport::Supported,
        nflog: KernelSupport::Supported,
    };
    let agent_off = AgentDefense {
        mode: DefenseMode::Off,
        notrack: NotrackPolicy::Auto,
        active_ports: vec![51_821],
    };
    assert_eq!(doctor::defense(&agent_off, &ok_host, &UfwStatus::Inactive), []);

    let agent_ok = AgentDefense {
        mode: DefenseMode::Enforce,
        notrack: NotrackPolicy::Auto,
        active_ports: vec![51_821],
    };
    let ok_findings = doctor::defense(&agent_ok, &ok_host, &UfwStatus::Inactive);
    assert_eq!(ok_findings.len(), 3);
    assert!(
        ok_findings
            .iter()
            .all(|f| f.check == Check::Defense && f.status == Status::Ok)
    );
    assert_eq!(Check::Defense.to_string(), "defense");

    // Degraded host (missing nflog, missing fib, missing chains) + unsafe notrack=always under ufw.
    let bad_host = DefenseHost {
        raw_chains: NftTable::Absent,
        fib_inet: KernelSupport::Unsupported,
        nflog: KernelSupport::Unsupported,
    };
    let agent_always = AgentDefense {
        mode: DefenseMode::Enforce,
        notrack: NotrackPolicy::Always,
        active_ports: vec![51_820, 51_821],
    };
    let ufw_no_ports = UfwStatus::parse(concat!(
        "Status: active\n\n",
        "To                         Action      From\n",
        "--                         ------      ----\n",
        "Anywhere on hpk0           ALLOW       Anywhere\n",
    ));
    let findings = doctor::defense(&agent_always, &bad_host, &ufw_no_ports);
    assert_eq!(findings.len(), 4);
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[1].status, Status::Fail);
    assert_eq!(findings[2].status, Status::Warn);
    assert_eq!(findings[3].status, Status::Warn);
    assert!(findings[3].summary.contains("51820, 51821"), "{}", findings[3]);
}
