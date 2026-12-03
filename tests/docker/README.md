# The Docker rig

Three containers, `hub`, `box2` and `phone`, on one internal Docker network (192.0.2.0/24) that stands in
for the home LAN. The daemons run with the paths of their units (`/var/lib/wgmesh`, `/run/wgmesh-coord`, …)
and the coordinator with the unit's user and groups, which the namespace scripts (`tests/m1-netns.sh`,
`tests/m2-netns.sh`) cannot do. Kernel WireGuard and nftables are the host's, as in the namespace scripts:
a container is a set of namespaces on the same kernel. The internet exit has a project of its own,
`wgmesh-rig-exit` (`exit.yaml`, six containers on three networks, below), whose subnets do not meet these.

| File | What it is |
|---|---|
| `Dockerfile` | One Arch image for every node: iproute2, nftables, iputils, python, procps, util-linux, and the `wgmesh-coord` and `wgmesh-admin` users and groups. |
| `compose.yaml` | The three nodes and the network. The host's `target/release` binaries are mounted read-only at `/usr/bin`. |
| `lib.sh` | Shared helpers: build, the rootless check, up and down, `on <node> <cmd>`, `start_coord`, `start_agent`, `kill9`. A script may set `RIG_COMPOSE` (the compose file), `RIG_NODES` (whose daemon logs are kept) and `RIG_LOGS_ROOT` (where the log directory goes); `m1.sh` and `m2.sh` keep the defaults. |
| `m1.sh` | Milestone 1's exit criteria 1 to 4, ported from `tests/m1-netns.sh`, without its criterion 2c, and the control listener hand-over across an agent restart. Only this rig runs the coordinator under its own uid, so only here does the agent have to tell the coordinator's listener from another holder's (`DESIGN.md` section 4.2, row 112). |
| `m2.sh` | Milestone 2's cases of `tests/m2-netns.sh`: invite, join and confirm `box2`, the spoke through the gateway, a policy that takes the spoke's TCP 22 on `box2` (check and plan without the passphrase, apply without `--force` since the hub's agent holds box2's `Head`, the open TCP 22 sessions stalled within 2 s and new ones not connecting, while sessions to TCP 2022 keep echoing), a forged member row, a revocation that reaches `box2` by gossip and peer sync alone (case 5, below), box2's `wgm0` replaced between two rebuilds by a WireGuard device of the same name (case 5c, decision-log rows 130 and 135): the device configured again and both peer sockets bound again to it, shown by `ss` naming `%wgm0` instead of the old index within 75 s, box2 pinging the hub within 15 s more and its in-band socket hearing a `Head` from the hub stamped after the swap within 75 s more, with `wgm0`'s MTU and listen port as before and the agent's log showing the device configured again with no failed apply; box2's `wgm0` then deleted under its running agent and the sockets bound again to the `wgm0` the agent makes again, shown by a `Head` from the hub that the socket hears within 180 s of the deletion (case 5b; the agent's next rebuild finds `wgm0` gone, makes it again and binds the sockets again since the index changed, as in 5c), `kill -9` and box2's restart from cache. The join token passes from the hub's container to box2's through a pipe and stays in 0600 files there; it never reaches the host or the kept logs. |
| `exit.yaml` | The internet exit's project, `wgmesh-rig-exit`: `hub`, `phone` and `plain` on `cell` (198.51.100.0/24); `hub`, `router` and `nas` on `home` (10.77.0.0/24 and 2001:db8:77::/64, MTU 1400, the hub's RFC 1918 uplink subnet); `router` and `inet` on `internet` (203.0.113.0/24 and 2001:db8:ff::/64). Every network is internal; `interface_name` names the hub's uplink `up0`. The hub presets `net.ipv4.ip_forward` at 1 and `nf_conntrack_tcp_loose` at 0, the router forwards both families without NAT. |
| `exit.sh` | The internet exit (`DESIGN.md` sections 8.3, 9.1 and 9.2, row 138), the cases of `tests/exit-netns.sh` variant B with its probe tables and assertions: the grant's lines in `inet wgmesh`; the uplink flag found on, with no record, no `inet wgmesh-exit` and no fault; NAT counted at the far side from the hub's uplink address and never from the mesh range; the unflagged device, the private host and IPv6 blocked, the latter two refused within 1 s; the router's public face printed as the known limit of ISSUES #82 (a `LIMIT` line, not a pass); the MSS, 1240 both ways, and with the phone's `wgm0` at 1420 its SYN clamped on the way out from 1380 to 1240, the smaller of the route to inet (`up0`, 1400) and the route back to the device (`wgm-gw0`, 1280), which nft's `rt mtu` takes (with `wgm-gw0` raised to 1420 in the hub's container of a kept rig, the same SYN reached inet with 1360); the namespace rig, whose phone sends 1240 already, cannot show this clamp; a bare ACK leaving no mesh source; idle applies that rewrite nothing; `doctor`'s exit lines, exactly those of section 9.2 for a flag found on and no other; and `device exit phone off`, after which a session through the exit stalls within 2 s and the table is T0 again. `tests/exit-sniff.py` and the small programs are piped into the containers as `/rig`; the profiles pass from the hub's container to the devices' through pipes, and the kept `device add` output has no key. Logs under `target/docker-exit`. |

Case 5 of `m2.sh` (M2 exit criterion 7) leaves `box2` no path to the coordinator: once both agents hold each
other's `Head` and box2's control stream is up, the script loads a table of its own, `inet rig_withhold`, into
the hub's container, with counted drops of box2's mesh addresses to and from TCP 8765, input and output, and
nothing else (it checks that no rule names UDP 8766 or TCP 8767, and that box2 can no longer connect to 8765).
Then `wgmesh admin revoke phone-stock` runs on the hub without `--force`, and the case passes when box2 holds
the new roster within 60 s of the command's start, its status says it came from the hub's agent by peer sync
(`roster.from`) and its log says so too, the hub's agent served a sync, the table dropped what the coordinator
sent box2, and box2 no longer lists or routes the spoke. The case deletes the table at its end, whatever its
outcome, before case 4 kills the daemons; a script that aborts inside the case leaves it in the hub's container,
which goes with the rig unless `KEEP=1` keeps it. The table lives in the hub's own network namespace, inside
the container; the host's firewall is not touched.

```
tests/docker/m1.sh               # builds, brings the rig up, runs the checks, takes it down
tests/docker/m2.sh               # the same for milestone 2's cases
tests/docker/exit.sh             # the same for the internet exit (project wgmesh-rig-exit)
NOBUILD=1 tests/docker/m1.sh     # uses the binaries already in target/release
KEEP=1 tests/docker/m1.sh        # leaves the containers running and keeps the logs
```

## What it needs

- **A rootless Docker daemon.** The scripts refuse any other: a rootful daemon creates bridges and firewall
  rules on the host and may set `ip_forward`, which M1's exit criterion 5 rules out on the hub. On Arch:
  `pacman -S rootlesskit slirp4netns passt`, `docker-rootless-extras` from the AUR,
  `systemctl --user enable --now docker.socket`, and a `rootless` context for
  `unix://$XDG_RUNTIME_DIR/docker.sock`. `docker info --format '{{.SecurityOptions}}'` shows `name=rootless`.
- **The wireguard module loaded on the host.** A container cannot load modules.
- `python3` on the host, for the JSON and timing checks.

## What a container may do

Each node holds `NET_ADMIN` inside its own user and network namespace and nothing more: no `--privileged`
and no unmasked `/proc`. `/proc/sys` is read-only in a container, so a sysctl the agent would write at run time
fails there. The network sysctls a node needs are set in `compose.yaml` at start, in that node's own
namespace; devices created later (`wgm0`, `wgm-gw0`) take the `default` values. Checked on 2026-11-29 with
Docker 29.9.2 rootless on Linux 7.2: `net.ipv6.conf.default.force_forwarding=1` set at start gives
`force_forwarding=1` on a `wgm0` created afterwards. The agent reads each forwarding flag first and leaves a
value that is already right alone (`DESIGN.md` row 118), so the hub service alone presets
`net.ipv4.conf.default.forwarding` and `net.ipv6.conf.default.force_forwarding` at 1. Case 2 of `m2.sh`
therefore shows the hub forwarding for its spoke with the flags preset and its agent keeping them with no fault;
it does not show the agent writing a flag, which `tests/m2-netns.sh` and `crates/wgmesh-host/netns-test.sh`
cover. On the hub, `doctor` warns of `net.ipv4.ip_forward`, which the rootless Docker namespace has on.

## The uplink flag in `exit.sh`

The masqueraded replies of the internet exit arrive on the hub's uplink, and IPv4 forwards them only while that
interface's own flag, `net.ipv4.conf.up0.forwarding`, is 1 (`DESIGN.md` section 9.2). The agent writes that flag
only when it finds it at 0, and `/proc/sys` is read-only in a container, so here the flag can only be found on,
never set: the agent's write would fail, a fault, and the exit would carry nothing. A new network namespace
copies the host's IPv4 `all` and `default` values, so without a setting of its own the hub's uplink flag would
follow the host's `net.ipv4.ip_forward`, which the rig must not change. `exit.yaml` therefore sets
`net.ipv4.ip_forward: 1` in the hub, which turns on every interface's flag whatever the host says; `exit.sh`
reads the flag before its cases and prints a `SKIP` naming the host's setting if it is not on. Checked on
2026-12-02 on a host whose `ip_forward` reads 1: a throwaway container started with
`--sysctl net.ipv4.ip_forward=0` reads 0 for `ip_forward`, `all`, `default` and its `eth0`, and one without the sysctl
reads 1, so the sysctl, applied after Docker attached the interface, sets that interface's flag. The agent then
takes the found-on path of row 138, the owner's hub's, as on a host where Docker set `ip_forward`: it uses the
flag, writes and clears nothing, keeps no record and loads no `inet wgmesh-exit`, and the rig checks exactly
that. The owned path (the agent writes the flag, records it with the boot id, loads `inet wgmesh-exit` and
clears both when the grant ends) needs a writable `/proc/sys`: `tests/exit-netns.sh`, variant A, shows it, and
`exit.sh` prints a `SKIP` line that points there.

`nf_conntrack_tcp_loose` is 0 in the hub for the whole run, not only for the bare-ACK case as in the namespace
rig, since it can only be set at start. The other cases open their connections with a SYN, which does not depend
on it.
