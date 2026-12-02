# The Docker rig

Three containers, `hub`, `box2` and `phone`, on one internal Docker network (192.0.2.0/24) that stands in
for the home LAN. The daemons run with the paths of their units (`/var/lib/wgmesh`, `/run/wgmesh-coord`, …)
and the coordinator with the unit's user and groups, which the namespace scripts (`tests/m1-netns.sh`,
`tests/m2-netns.sh`) cannot do. Kernel WireGuard and nftables are the host's, as in the namespace scripts:
a container is a set of namespaces on the same kernel.

| File | What it is |
|---|---|
| `Dockerfile` | One Arch image for every node: iproute2, nftables, iputils, python, procps, util-linux, and the `wgmesh-coord` and `wgmesh-admin` users and groups. |
| `compose.yaml` | The three nodes and the network. The host's `target/release` binaries are mounted read-only at `/usr/bin`. |
| `lib.sh` | Shared helpers: build, the rootless check, up and down, `on <node> <cmd>`, `start_coord`, `start_agent`, `kill9`. |
| `m1.sh` | Milestone 1's exit criteria 1 to 4, ported from `tests/m1-netns.sh`, without its criterion 2c, and the control listener hand-over across an agent restart. Only this rig runs the coordinator under its own uid, so only here does the agent have to tell the coordinator's listener from another holder's (`DESIGN.md` section 4.2, row 112). |
| `m2.sh` | Milestone 2's cases of `tests/m2-netns.sh`: invite, join and confirm `box2`, the spoke through the gateway, a policy that takes the spoke's TCP 22 on `box2` (check and plan without the passphrase, apply without `--force` since the hub's agent holds box2's `Head`, the open TCP 22 sessions stalled within 2 s and new ones not connecting, while sessions to TCP 2022 keep echoing), a forged member row, a revocation that reaches `box2` by gossip and peer sync alone (case 5, below), box2's `wgm0` replaced between two rebuilds by a WireGuard device of the same name (case 5c, decision-log rows 130 and 135): the device configured again and both peer sockets bound again to it, shown by `ss` naming `%wgm0` instead of the old index within 75 s, box2 pinging the hub within 15 s more and its in-band socket hearing a `Head` from the hub stamped after the swap within 75 s more, with `wgm0`'s MTU and listen port as before and the agent's log showing the device configured again with no failed apply; box2's `wgm0` then deleted under its running agent and the sockets bound again to the `wgm0` the agent makes again, shown by a `Head` from the hub that the socket hears within 180 s of the deletion (case 5b; the agent's next rebuild finds `wgm0` gone, makes it again and binds the sockets again since the index changed, as in 5c), `kill -9` and box2's restart from cache. The join token passes from the hub's container to box2's through a pipe and stays in 0600 files there; it never reaches the host or the kept logs. |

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
