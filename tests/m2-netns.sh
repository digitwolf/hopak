#!/usr/bin/env bash
# Milestone 2, exit criteria 1, 2, 3, 4, 5 and 7 (DESIGN.md section 16.2), and the split flow of a device of a
# gateway that holds no authority key (section 9.1, shape 2), end to end and without real root.
#
# ASSUMPTION about commands that do not exist yet (written against DESIGN.md section 3.4; adjust the
# functions in the block "the M2 commands" below when the real interface lands):
#   - `hopak admin invite box2 --tag server` prints the token (a line starting `hpk1.`) and then may wait;
#     it runs in the background with standard input closed, and the rig reads the token from its output.
#   - `hopak join --token-file FILE` reads the token from that file (never from the argument list) and
#     prints the enrolment fingerprint: 26 base32 characters, in groups of four.
#   - `hopak admin confirm box2 --fingerprint <26 characters>` is a non-interactive confirm that is handed
#     the fingerprint `join` printed, without the spaces, and signs the member roster.
#   - Every signing command takes the hidden `--passphrase-file`, as in tests/m1-netns.sh.
#
# Like tests/m1-netns.sh, the script re-runs itself inside `unshare -Urn`: an unprivileged user namespace
# whose root owns a new network namespace. Here that outer namespace is only the home LAN's switch: it holds
# the bridge `br-lan` and nothing else. Four nested `unshare -n` namespaces hang off the bridge by veth pairs:
#
#     hub    192.0.2.1/24   hopakd and hopak-coord: hub, gateway and coordinator (`admin init`)
#     box2   192.0.2.2/24   hopakd: the second Linux node, which joins with the gateway role
#     phone  192.0.2.3/24   the `stock-phone` example: a stock app spoke of the hub's gateway
#     phone2 192.0.2.4/24   the `stock-phone` example: a stock app spoke of box2's gateway (case S)
#
# Unix sockets and directories are not namespaced, so every node gets its own state directory, runtime
# directory and sockets under one mktemp directory, passed on every invocation. Nothing touches the host's
# interfaces, routes, firewall or sysctls, and no path under /var, /run or /etc is used. Checks:
#
#   1. invite, join and confirm box2 (criterion 1 without DNS); before confirmation box2 reaches TCP 8765
#      on the hub's mesh address and nothing else; afterwards box2 and the hub ping each other's mesh
#      IPv4 and IPv6 over the bridge;
#   2. the stock spoke reaches box2's mesh addresses through the hub's gateway (criterion 2); both agents, box2
#      a gateway too, keep their four forwarding flags with no fault;
#   P. a policy that takes TCP 22 on box2 from the spoke (criterion 4): `policy check` passes its [[test]],
#      `policy plan` shows that one change, both without the passphrase, and within 2 s of `policy apply`'s
#      exit the spoke's sessions to an echo server on box2's TCP 22 (one per family, opened before) stall
#      and new ones do not connect, while its sessions to TCP 2022 on the same server keep echoing every
#      byte within 1 s; afterwards the spoke still pings box2 and reaches its TCP 2222, and the hub still
#      reaches its TCP 22. `policy apply` runs without --force: the hub's agent holds box2's Head, so the
#      stale-base check of DESIGN.md section 4.6 passes (ISSUES #53);
#   S. the split flow (DESIGN.md section 9.1, shape 2), after case P, whose plan expects one spoke:
#      a. `node set box2 --device-endpoint 192.0.2.2` on the hub; `hopak device prepare phone-b2 --lan-endpoint
#         192.0.2.2` on box2, which holds no authority key, prints one line; the rig runs that line on the
#         hub, with the passphrase file and without --force; prepare then prints the configuration, with
#         which phone2 pings box2's and the hub's mesh addresses through box2's gateway. Its preshared key is
#         in box2's state directory, and in no file of the hub (its agent's state, the coordinator's store,
#         its admin directory, its logs and the commands' output), as raw bytes or as base64;
#      b. a second prepare, sent SIGTERM while it waits, exits non-zero, and box2's agent keeps nothing of it;
#      c. `admin device rm phone-b2` on the hub: box2 drops the device and its key, and phone2 is cut off;
#   3. a member row forged into coord.db is rejected and logged (criterion 3);
#   5. with box2's TCP 8765 dropped both ways in the hub's namespace by a table of the rig's own (UDP 8766
#      and TCP 8767 untouched), `admin revoke phone-stock --prune-policy` without --force reaches box2 within 60 s
#      (criterion 7): box2's status says its roster came from the hub's agent by peer sync, and its log
#      too, the hub's agent served the sync, the coordinator holds the roster and could not send it, and
#      box2 no longer lists or routes the spoke. It runs before case 4, which kills the daemons;
#  5c. box2's hpk0 replaced between two rebuilds by a WireGuard device of the same name (decision-log rows
#      130 and 135): ss shows box2's in-band socket and sync listener on the old index at once and on hpk0 again
#      within 75 s, box2 then pings the hub within 15 s, and its in-band socket hears a Head from the hub
#      stamped after the swap within 75 s more; hpk0 has its MTU and box2 its WireGuard port again, and
#      box2's log shows hpk0 configured again and the sockets closed and bound again, with no failed apply;
#  5b. box2's hpk0 deleted under its running agent, after 5c: within 180 s the agent has made hpk0 again,
#      with a new index, and bound its in-band socket and sync listener to it again, and that socket hears a
#      Head from the hub stamped after the deletion; the status shows both bound with no error, the hub
#      connects to box2's sync port, and box2 still pings the hub. The agent's next rebuild finds hpk0
#      gone and makes it again, and binds the sockets again since hpk0's index changed, as in 5c. After 5c
#      and after 5b, box2's responder answers again and its agent sets the new link once more ("DNS" lines);
#   D. mesh DNS (criterion 1, DNS part; DESIGN.md section 7.4, rows 145 to 148): the hub's and box2's
#      responders, each asked from its own namespace on its app IPv4 and IPv6 addresses, plainly, as
#      systemd-resolved sends to a server on a local address, and with IP_UNICAST_IF / IPV6_UNICAST_IF set to
#      hpk0, give A and AAAA of both nodes' names, PTR of both nodes' app addresses in both reverse zones,
#      and NXDOMAIN for a name no node has; a stand-in `resolvectl` records that each agent set hpk0's
#      domains and then its servers, and that box2's agent reverted them on SIGTERM; box2, the stock spoke
#      over the mesh and the spoke as a LAN host routing to the hub's app address get no answer from the
#      hub's port 53 (UDP and TCP time out, and the hub's query counter does not move); box2's agent, started
#      where no systemd-resolved runs, answers and runs no resolvectl, and its status and doctor say so;
#   4. `kill -9` of coordinator and hub agent leaves the box2-hub tunnel up, and box2's agent, restarted
#      with its device and filter deleted, comes back from its cache (criterion 5), and answers the hub's
#      name from it (4c).
# Criterion 6 (Wi-Fi off) and `resolvectl query` on the hub print SKIP lines: systemd-resolved does not run
# in an unprivileged namespace, and the real resolvectl would reach the host's resolver, which this rig must
# not change. The agents run with `--resolvectl` naming a stand-in that only records its arguments.
#
# Needs: what tests/m1-netns.sh needs (util-linux `unshare` and `nsenter`, iproute2 `ip` with bridge
# support, nftables `nft`, iputils `ping`, python3 with sqlite3, unprivileged user namespaces, the wireguard
# module). Builds the release binaries first, outside the namespace, which has no network.
#
# Usage: tests/m2-netns.sh            prints one PASS, FAIL or SKIP line per check; exit status 1 on any FAIL.
#        KEEP=1 tests/m2-netns.sh     keeps the work directory with the logs.
#        NOBUILD=1 tests/m2-netns.sh  uses target/release as it is, without building.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)

if [ "${HOPAK_M2_INSIDE:-}" != 1 ]; then
    cd "$repo"
    if [ "${NOBUILD:-}" != 1 ]; then
        echo "building the release binaries..."
        cargo build --release --quiet -p hopakd -p hopak -p hopak-coord --bins
        cargo build --release --quiet -p hopakd --example stock-phone
    fi
    export HOPAK_M2_INSIDE=1 HOPAK_M2_BIN="$repo/target/release"
    exec unshare -Urn "$0" "$@"
fi

bin=$HOPAK_M2_BIN
for tool in "$bin/hopakd" "$bin/hopak" "$bin/hopak-coord" "$bin/examples/stock-phone"; do
    [ -x "$tool" ] || { echo "missing $tool" >&2; exit 2; }
done

# Refuse to run anywhere but in a fresh network namespace that holds loopback alone.
if [ "$(id -u)" != 0 ] || [ "$(ip -o link show | wc -l)" != 1 ]; then
    echo "m2-netns: not inside a fresh unshare -Urn namespace; refusing" >&2
    exit 2
fi

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/hopak-m2.XXXXXX")
# A unix socket path holds at most 107 bytes; the longest one here is $work/box2/coord-run/agent.sock.
if [ "${#work}" -gt 70 ]; then
    echo "m2-netns: work directory $work is too long for unix socket paths; set a shorter TMPDIR" >&2
    rm -rf "$work"; exit 2
fi
pids=()
failures=0
cleanup() {
    for pid in "${pids[@]}"; do kill -9 "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ "${KEEP:-}" = 1 ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
skip() { echo "SKIP  $*"; }
note() { echo "      $*"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

wait_for() { # wait_for <seconds> <command...>
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.1
    done
}

# ----- per-node directories, sockets and command lines -----
printf 'a passphrase for the namespace test\n' >"$work/passphrase"
for node in hub box2; do
    mkdir -p "$work/$node/state" "$work/$node/run" "$work/$node/coord-state" "$work/$node/coord-run" \
        "$work/$node/admin"
done
# A stand-in for resolvectl for each agent (DESIGN.md section 7.4): it records its arguments, one call a line,
# and changes nothing. Unix sockets and /run are not namespaced, so the real one would reach the host's
# systemd-resolved; resolve/ stands for systemd-resolved's runtime directory.
for node in hub box2; do
    mkdir -p "$work/$node/resolve"
    printf '#!/bin/sh\necho "$*" >>"%s"\n' "$work/$node/resolvectl.log" >"$work/$node/resolvectl"
    chmod 0755 "$work/$node/resolvectl"
done
hub_dns=(--resolvectl "$work/hub/resolvectl" --resolved-dir "$work/hub/resolve")
box2_dns=(--resolvectl "$work/box2/resolvectl" --resolved-dir "$work/box2/resolve")
# box2 has no coordinator of its own: its --coord-socket names a path where nothing listens, since hopakd
# has no way yet to say "no local coordinator".
hub_paths=(--agent-socket "$work/hub/run/agent.sock" --coord-socket "$work/hub/coord-run/admin.sock"
    --admin-dir "$work/hub/admin")
box2_paths=(--agent-socket "$work/box2/run/agent.sock" --coord-socket "$work/box2/coord-run/admin.sock"
    --admin-dir "$work/box2/admin")

# ----- the switch and the three node namespaces -----
ip link set lo up
ip link add br-lan type bridge
ip link set br-lan up
declare -A ns
declare -A lan_octet=([hub]=1 [box2]=2 [phone]=3 [phone2]=4)
for node in hub box2 phone phone2; do
    unshare -n sleep infinity &
    ns[$node]=$!; pids+=("$!")
    wait_for 5 test -e "/proc/${ns[$node]}/ns/net"
done
sleep 0.2
# Foreground use only: a function run with & leaves $! naming a bash subshell, not the program, so every
# background start below calls nsenter itself, which execs the program under the same pid.
on() { local node=$1; shift; nsenter -t "${ns[$node]}" -n "$@"; }
hub() { on hub "$@"; }
box2() { on box2 "$@"; }
phone() { on phone "$@"; }
phone2() { on phone2 "$@"; }
for node in hub box2 phone phone2; do
    ip link add "lan-$node" type veth peer name eth0 netns "${ns[$node]}"
    ip link set "lan-$node" master br-lan
    ip link set "lan-$node" up
    on "$node" ip link set lo up
    on "$node" ip addr add "192.0.2.${lan_octet[$node]}/24" dev eth0
    on "$node" ip link set eth0 up
done
hub_lan=192.0.2.1 box2_lan=192.0.2.2

hub_cli() { hub "$bin/hopak" "${hub_paths[@]}" "$@"; }
box2_cli() { box2 "$bin/hopak" "${box2_paths[@]}" "$@"; }
hub_status() { hub_cli status --json; }
box2_status() { box2_cli status --json; }

start_coord() {
    rm -f "$work/hub/coord-run/admin.sock" "$work/hub/coord-run/agent.sock"
    nsenter -t "${ns[hub]}" -n "$bin/hopak-coord" --state-dir "$work/hub/coord-state" --runtime-dir "$work/hub/coord-run" \
        --admin-group none --agent-uid 0 >>"$work/coord.log" 2>&1 &
    coord_pid=$!; pids+=("$coord_pid")
    wait_for 10 test -S "$work/hub/coord-run/admin.sock"
}
start_hub_agent() {
    rm -f "$work/hub/run/agent.sock"
    nsenter -t "${ns[hub]}" -n "$bin/hopakd" --state-dir "$work/hub/state" --runtime-dir "$work/hub/run" \
        --coord-socket "$work/hub/coord-run/agent.sock" "${hub_dns[@]}" >>"$work/hub-agent.log" 2>&1 &
    hub_agent_pid=$!; pids+=("$hub_agent_pid")
    wait_for 10 hub_status
}
start_box2_agent() {
    rm -f "$work/box2/run/agent.sock"
    nsenter -t "${ns[box2]}" -n "$bin/hopakd" --state-dir "$work/box2/state" --runtime-dir "$work/box2/run" \
        --coord-socket "$work/box2/coord-run/agent.sock" "${box2_dns[@]}" >>"$work/box2-agent.log" 2>&1 &
    box2_agent_pid=$!; pids+=("$box2_agent_pid")
    wait_for 10 box2_status
}

# mesh_addr <status json> <node id> <4|6>: the app address of a node (DESIGN.md section 7.1), from the
# mesh id (ula = fd + first five bytes of SHA-256(mesh_id), subnet 0) and mesh4 in an agent's status.
mesh_addr() {
    python3 -c '
import hashlib, ipaddress, json, sys
d = json.loads(sys.argv[1]); n = int(sys.argv[2])
if sys.argv[3] == "4":
    print(ipaddress.IPv4Network(d["roster"]["mesh4"]).network_address + n)
else:
    ula = b"\xfd" + hashlib.sha256(bytes.fromhex(d["node"]["mesh_id"])).digest()[:5]
    print(ipaddress.IPv6Address(ula + bytes(8) + n.to_bytes(2, "big")))
' "$1" "$2" "$3"
}

# ----- the M2 commands (do not exist yet; adjust here) -----
# admin_invite <name> <tag> [<role>]: starts `admin invite` on the hub in the background and leaves the token
# in $work/<name>.token (mode 0600). The token is never printed. Fails with the command's error text.
admin_invite() {
    local name=$1 tag=$2 role=${3:-}
    nsenter -t "${ns[hub]}" -n "$bin/hopak" "${hub_paths[@]}" admin invite "$name" --tag "$tag" ${role:+--role "$role"} \
        --passphrase-file "$work/passphrase" </dev/null >"$work/invite.out" 2>"$work/invite.err" &
    invite_pid=$!; pids+=("$invite_pid")
    local deadline=$((SECONDS + 15))
    until grep -q '^hpk1\.' "$work/invite.out"; do
        if ! kill -0 "$invite_pid" 2>/dev/null; then
            wait "$invite_pid" 2>/dev/null || true
            grep -q '^hpk1\.' "$work/invite.out" && break
            return 1
        fi
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.1
    done
    grep -m 1 '^hpk1\.' "$work/invite.out" >"$work/$name.token"
}
# node_join <name>: runs `join` on box2 in the background with the token file; waits for the fingerprint.
node_join() {
    local name=$1
    nsenter -t "${ns[box2]}" -n "$bin/hopak" "${box2_paths[@]}" join --token-file "$work/$name.token" \
        </dev/null >"$work/join.out" 2>"$work/join.err" &
    join_pid=$!; pids+=("$join_pid")
    local deadline=$((SECONDS + 30))
    until join_fingerprint >/dev/null; do
        if ! kill -0 "$join_pid" 2>/dev/null; then
            wait "$join_pid" 2>/dev/null || true
            join_fingerprint >/dev/null && break
            return 1
        fi
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.1
    done
}
# join_fingerprint: the enrolment fingerprint `join` printed, 26 base32 characters without the spaces.
join_fingerprint() {
    local fp
    fp=$(grep -oE '\b[A-Z2-7]{4}( [A-Z2-7]{4}){5} [A-Z2-7]{2}\b' "$work/join.out" | head -n 1 | tr -d ' ')
    [ "${#fp}" = 26 ] || return 1
    echo "$fp"
}
# admin_confirm <name> <fingerprint>: the non-interactive confirm, retried while the redemption may still be
# on its way to the coordinator.
admin_confirm() {
    local name=$1 fp=$2 deadline=$((SECONDS + 20))
    until hub_cli admin confirm "$name" --fingerprint "$fp" --passphrase-file "$work/passphrase" \
        >"$work/confirm.out" 2>"$work/confirm.err"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}

# ----- baseline: the LAN and the hub (works with milestone 1) -----
if box2 ping -c 1 -W 2 "$hub_lan" >/dev/null 2>&1 && phone ping -c 1 -W 2 "$hub_lan" >/dev/null 2>&1 \
    && hub ping -c 1 -W 2 "$box2_lan" >/dev/null 2>&1; then
    pass "setup: hub, box2 and phone ping each other over br-lan (192.0.2.0/24)"
else
    fail "setup: no ping across br-lan"; ip -br link
fi

start_coord
start_hub_agent
hub_cli admin init --name hub --endpoint "$hub_lan" --passphrase-file "$work/passphrase" >"$work/init.out"
sed 's/^/      init: /' "$work/init.out"
hub_cli admin spoke add phone-stock --passphrase-file "$work/passphrase" >"$work/spoke-add.out"
sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$work/spoke-add.out" | head -n 11 >"$work/phone.conf"

hub_json=$(hub_status)
hub_id=$(json 'd["node"]["node_id"]' <<<"$hub_json")
hub_v4=$(mesh_addr "$hub_json" "$hub_id" 4)
hub_v6=$(mesh_addr "$hub_json" "$hub_id" 6)
conf_v6=$(grep '^AllowedIPs' "$work/phone.conf" | sed 's/.*, //; s#::/64#::1#')
if [ "$conf_v6" = "$hub_v6" ]; then
    pass "setup: hub is node $hub_id at $hub_v4 and $hub_v6, as the spoke configuration says"
else
    fail "setup: mesh address $hub_v6 computed from the status, $conf_v6 in the spoke configuration"
fi

phone "$bin/examples/stock-phone" "$work/phone.conf" 51900 >"$work/phone.plan"
phone ip link set hpk0 up
while read -r what value; do
    case $what in
        address) phone ip addr add "$value" dev hpk0 ;;
        route) phone ip route add "$value" dev hpk0 ;;
    esac
done <"$work/phone.plan"
if phone ping -c 3 -W 2 "$hub_v4" >/dev/null 2>&1 && phone ping -c 3 -W 2 "$hub_v6" >/dev/null 2>&1; then
    pass "setup: the stock spoke pings the hub's mesh addresses through the bridge"
else
    fail "setup: the stock spoke does not reach $hub_v4 / $hub_v6"
fi

start_box2_agent
note "box2 agent up: initialised $(box2_status | json 'd["node"]["initialised"]'), identity $(box2_status | json 'd["node"]["identity"][:12]')..."

# A listener on another port of the hub, so that "box2 cannot connect" is not just "nothing listens".
nsenter -t "${ns[hub]}" -n python3 -c '
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", 8022)); s.listen(16)
while True: s.accept()[0].close()
' >>"$work/listener.log" 2>&1 &
pids+=("$!")
if wait_for 5 hub python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 8022), 2).close()' "$hub_v6"; then
    note "the hub accepts TCP 8022 on $hub_v6 locally"
else
    fail "setup: the test listener on the hub's TCP 8022 does not accept"
fi

# ----- case 1: invite, join, confirm -----
case1=fail
box2_v4="" box2_v6=""
box2_node_id() {
    local id
    id=$(box2_status | json 'd["node"]["node_id"]' 2>/dev/null) || id=None
    if [ "$id" = None ]; then
        id=$(hub_status | json '[p["node_id"] for x in d["devices"] for p in x.get("peers", []) if p.get("name") == "box2" or p.get("kind") == "invite"][0]' 2>/dev/null) || return 1
    fi
    [ "$id" != None ] && echo "$id"
}
if ! admin_invite box2 server gateway; then
    fail "case 1: hopak admin invite box2 --tag server --role gateway: $(tr '\n' ' ' <"$work/invite.err")"
elif ! node_join box2; then
    fail "case 1: hopak join --token-file: no fingerprint; $(tr '\n' ' ' <"$work/join.err")"
else
    fp=$(join_fingerprint)
    sed -n '/^hpk1\./!s/^/      invite: /p' "$work/invite.out"
    note "join printed the fingerprint $fp"
    if id=$(box2_node_id); then
        box2_v4=$(mesh_addr "$hub_json" "$id" 4); box2_v6=$(mesh_addr "$hub_json" "$id" 6)
        note "box2 is node $id: $box2_v4, $box2_v6"
    fi
    # Before confirmation: the control port and nothing else.
    pre_ok=1
    if wait_for 20 box2 python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 8765), 2).close()' "$hub_v6"; then
        note "before confirmation box2 reaches TCP 8765 on $hub_v6"
    else
        pre_ok=0; note "before confirmation box2 does not reach TCP 8765 on $hub_v6"
    fi
    if box2 ping -c 2 -W 1 "$hub_v6" >/dev/null 2>&1 || box2 ping -c 2 -W 1 "$hub_v4" >/dev/null 2>&1; then
        pre_ok=0; note "before confirmation box2 pings the hub's mesh address"
    fi
    if box2 python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 8022), 2).close()' "$hub_v6" 2>/dev/null; then
        pre_ok=0; note "before confirmation box2 connects to TCP 8022 on $hub_v6"
    fi
    # The other direction tests box2's own bootstrap table (ISSUES #47): the hub's output chain does not filter
    # hpk0 and the hub holds the invite peer with box2's /128, so only box2's input chain can drop these.
    if [ -n "$box2_v6" ]; then
        nsenter -t "${ns[box2]}" -n python3 -c '
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", 2222)); s.listen(16)
while True: s.accept()[0].close()
' >>"$work/listener.log" 2>&1 &
        pids+=("$!")
        if wait_for 5 box2 python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 2222), 2).close()' "$box2_v6"; then
            if hub ping -c 2 -W 1 "$box2_v6" >/dev/null 2>&1; then
                pre_ok=0; note "before confirmation the hub pings box2 at $box2_v6"
            fi
            if hub python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 2222), 2).close()' "$box2_v6" 2>/dev/null; then
                pre_ok=0; note "before confirmation the hub connects to TCP 2222 on box2 at $box2_v6"
            fi
        else
            pre_ok=0; note "setup: the test listener on box2's TCP 2222 does not accept locally"
        fi
    else
        pre_ok=0; note "box2's node id is unknown, so the hub-to-box2 direction was not tested"
    fi
    if [ "$pre_ok" = 1 ]; then
        pass "case 1a: before confirmation box2 reaches TCP 8765 on the hub's mesh address, and neither a ping nor TCP 8022; the hub reaches box2 by neither ping nor TCP 2222"
    else
        fail "case 1a: before confirmation box2 must reach TCP 8765 on $hub_v6 and nothing else"
    fi
    if ! admin_confirm box2 "$fp"; then
        fail "case 1: hopak admin confirm box2 --fingerprint: $(tr '\n' ' ' <"$work/confirm.err")"
    else
        sed 's/^/      confirm: /' "$work/confirm.out"
        wait_for 10 bash -c "! kill -0 $join_pid" || note "join still running after confirmation; left to the cleanup"
        if [ -z "$box2_v4" ] && id=$(box2_node_id); then
            box2_v4=$(mesh_addr "$hub_json" "$id" 4); box2_v6=$(mesh_addr "$hub_json" "$id" 6)
        fi
        if [ -n "$box2_v4" ] && wait_for 30 box2 ping -c 1 -W 1 "$hub_v6" \
            && box2 ping -c 3 -W 2 "$hub_v4" >/dev/null 2>&1 && box2 ping -c 3 -W 2 "$hub_v6" >/dev/null 2>&1 \
            && hub ping -c 3 -W 2 "$box2_v4" >/dev/null 2>&1 && hub ping -c 3 -W 2 "$box2_v6" >/dev/null 2>&1; then
            case1=pass
            pass "case 1b: after confirmation box2 and the hub ping each other at $box2_v4, $box2_v6 and $hub_v4, $hub_v6"
            if box2 python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 8022), 2).close()' "$hub_v6" 2>/dev/null; then
                note "after confirmation box2 connects to TCP 8022 on the hub"
            fi
        else
            fail "case 1b: box2 ($box2_v4 $box2_v6) and the hub ($hub_v4 $hub_v6) do not ping each other"
            tail -n 5 "$work/box2-agent.log" | sed 's/^/      box2 agent: /'
        fi
    fi
fi
kill "${invite_pid:-}" 2>/dev/null || true

# ----- case 2: the stock spoke reaches box2 through the gateway -----
if [ "$case1" != pass ]; then
    skip "case 2 (M2 criterion 2): not run: needs case 1"
else
    # The agents' own account: each keeps the four flags of hpk0 and hpk-gw0 and reports no fault; box2 is a
    # gateway too, for case S (DESIGN.md row 118).
    fwd='"%s kept, %d faults, refused %s" % (len(d["forwarding"]["kept"] or []), len(d["forwarding"]["faults"]), d["forwarding"]["refused"])'
    hub_fwd=$(hub_status | json "$fwd" 2>/dev/null || echo "no status")
    box2_fwd=$(box2_status | json "$fwd" 2>/dev/null || echo "no status")
    if ! { phone ping -c 3 -W 2 "$box2_v4" >/dev/null 2>&1 && phone ping -c 3 -W 2 "$box2_v6" >/dev/null 2>&1; }; then
        fail "case 2: the stock spoke does not reach box2 at $box2_v4 / $box2_v6 through the gateway (hub forwarding: $hub_fwd)"
    elif [ "$hub_fwd" != "4 kept, 0 faults, refused None" ] || [ "$box2_fwd" != "4 kept, 0 faults, refused None" ]; then
        fail "case 2: the spoke reaches box2, but the agents' forwarding is off: hub $hub_fwd; box2 $box2_fwd"
    else
        pass "case 2: the stock spoke pings box2 at $box2_v4 and $box2_v6 through the hub's gateway; each agent, box2 a gateway too, keeps its 4 forwarding flags with no fault"
    fi
fi

# ----- case D: mesh DNS (criterion 1, DNS part; DESIGN.md section 7.4, rows 145 to 148) -----
# dnsq <server> <name> <A|AAAA|PTR> [<interface>]: one query over UDP with the OPT record systemd-resolved
# adds, from a socket with IP_UNICAST_IF or IPV6_UNICAST_IF set to the interface when one is named. Prints
# "rcode=N" and each record ("A 100.80.7.1", "PTR box2.mesh.internal"), or "timeout" after 2 s.
# systemd-resolved's dns_scope_socket() sets the option, and binds to the link around connect(), only for a
# server that is not one of the host's own addresses (systemd's main branch, read 2026-12-03); to the agent's
# responder, on the host's app address, it sends as the plain query does. The variant through hpk0 is kept for a
# resolver that sets the option anyway.
dnsq='# hopak-rig-dnsq
import socket, struct, sys
server, name, qtype = sys.argv[1], sys.argv[2], sys.argv[3]
ifname = sys.argv[4] if len(sys.argv) > 4 else ""
q = struct.pack("!HHHHHH", 0x5151, 0x0100, 1, 0, 0, 1)
for label in name.split("."):
    q += bytes([len(label)]) + label.encode()
q += b"\0" + struct.pack("!HH", {"A": 1, "AAAA": 28, "PTR": 12}[qtype], 1)
q += bytes([0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0])
family = socket.AF_INET6 if ":" in server else socket.AF_INET
s = socket.socket(family, socket.SOCK_DGRAM)
if ifname:
    # IP_UNICAST_IF (50) and IPV6_UNICAST_IF (76) both take the index in network byte order.
    index = struct.pack("!I", socket.if_nametoindex(ifname))
    if family == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, 50, index)
    else:
        s.setsockopt(socket.IPPROTO_IPV6, 76, index)
s.settimeout(2)
s.sendto(q, (server, 53))
try:
    data = s.recv(600)
except socket.timeout:
    print("timeout")
    sys.exit(0)
out = ["rcode=%d" % (data[3] & 15)]
i = 12
while data[i]:
    i += data[i] + 1
i += 5
for _ in range(struct.unpack("!H", data[6:8])[0]):
    t, _, _, n = struct.unpack("!HHIH", data[i + 2:i + 12])
    rd = data[i + 12:i + 12 + n]
    i += 12 + n
    if t == 1:
        out.append("A " + socket.inet_ntop(socket.AF_INET, rd))
    elif t == 28:
        out.append("AAAA " + socket.inet_ntop(socket.AF_INET6, rd))
    elif t == 12:
        labels, j = [], 0
        while rd[j]:
            labels.append(rd[j + 1:j + 1 + rd[j]].decode())
            j += rd[j] + 1
        out.append("PTR " + ".".join(labels))
print(" ".join(out))
'
# tcp53 <server>: "timeout" when a TCP connect to port 53 gets no answer in 3 s, as the filter's drop
# gives; "refused" for a reset, which nothing listening without the drop would give; "open" otherwise.
tcp53='# hopak-rig-tcp53
import socket, sys
try:
    socket.create_connection((sys.argv[1], 53), 3).close()
    print("open")
except socket.timeout:
    print("timeout")
except ConnectionRefusedError:
    print("refused")
except OSError as error:
    print("error %s" % error.errno)
'
reverse() { python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]).reverse_pointer)' "$1"; }
dns_counter() { # dns_counter <node>: the queries its responder took since start
    "${1}_status" | json 'd["dns"]["counters"]["queries"]' 2>/dev/null || echo "no status"
}
resolvectl_log() { cat "$work/$1/resolvectl.log" 2>/dev/null || true; }
# For wait_for, which runs its command again until it succeeds.
dns_listening() { [ -n "$("${1}_status" | json '" ".join(d["dns"]["listen"])' 2>/dev/null)" ]; }
resolver_is() { [ "$("${1}_status" | json 'd["dns"]["resolver"]["state"]' 2>/dev/null)" = "$2" ]; }
answers() { [ "$(on "$1" python3 -c "$dnsq" "$2" "$3" "$4" 2>&1)" = "$5" ]; } # <node> <server> <name> <type> <answer>
log_longer() { [ "$(resolvectl_log "$1" | wc -l)" -gt "$2" ]; } # <node> <lines>
# dns_after_relink <case> <lines of box2's resolvectl log before>: after hpk0 was made anew under box2's running
# agent (cases 5c and 5b), its responder answers again on both app addresses, and its agent told the stand-in
# about the new link once more and reverted nothing: systemd-resolved forgets a link that disappears.
dns_after_relink() {
    local name=$1 before=$2 problems=() added wanted sets=0 repeated
    wait_for 75 answers box2 "$box2_v4" hub.mesh.internal A "rcode=0 A $hub_v4" \
        || problems+=("box2's responder on $box2_v4 gave '$(box2 python3 -c "$dnsq" "$box2_v4" hub.mesh.internal A 2>&1)'")
    wait_for 15 answers box2 "$box2_v6" box2.mesh.internal AAAA "rcode=0 AAAA $box2_v6" \
        || problems+=("box2's responder on $box2_v6 gave '$(box2 python3 -c "$dnsq" "$box2_v6" box2.mesh.internal AAAA 2>&1)'")
    wait_for 30 log_longer box2 "$before" || true
    added=$(resolvectl_log box2 | tail -n +$((before + 1)))
    wanted=$(wanted_set box2 "$box2_v4" "$box2_v6")
    repeated=$wanted
    for times in 1 2 3; do
        if [ "$added" = "$repeated" ]; then sets=$times; break; fi
        repeated=$repeated$'\n'$wanted
    done
    [ "$sets" -gt 0 ] || problems+=("box2's agent told resolvectl '$(tr '\n' ';' <<<"$added")' after the new link, not the five calls")
    if [ "${#problems[@]}" = 0 ]; then
        pass "case $name, DNS: after hpk0 was made anew box2's responder answers again on $box2_v4 and $box2_v6, and its agent set the new link in the stand-in resolvectl ($sets time(s)) and reverted nothing"
    else
        fail "case $name, DNS: $(IFS=';'; echo "${problems[*]}")"
    fi
}
# wanted_set <node> <v4> <v6>: the five calls the agent makes, in order, when the responder is bound.
wanted_set() {
    local status rev4 rev6
    status=$("${1}_status")
    rev4=$(json '"~" + ".".join(reversed(d["roster"]["mesh4"].split("/")[0].split(".")[:3])) + ".in-addr.arpa"' <<<"$status")
    rev6=$(python3 -c '
import hashlib, sys
ula = b"\xfd" + hashlib.sha256(bytes.fromhex(sys.argv[1])).digest()[:5]
print("~" + ".".join(reversed(ula.hex())) + ".ip6.arpa")' "$(json 'd["node"]["mesh_id"]' <<<"$status")")
    printf '%s\n' "default-route hpk0 false" "domain hpk0 ~mesh.internal $rev4 $rev6" "dnssec hpk0 no" \
        "dnsovertls hpk0 no" "dns hpk0 $2 $3"
}

if [ "$case1" != pass ]; then
    skip "case D (M2 criterion 1, DNS part): not run: needs case 1"
else
    # dns_case <node> <own v4> <own v6>: the node asks its own responder; one line per answer that is wrong.
    dns_case() {
        local node=$1 v4=$2 v6=$3 problems=() got want
        for server in "$v4" "$v6"; do
            for ifname in "" hpk0; do
                for check in "hub.mesh.internal A|rcode=0 A $hub_v4" "hub.mesh.internal AAAA|rcode=0 AAAA $hub_v6" \
                    "box2.mesh.internal A|rcode=0 A $box2_v4" "box2.mesh.internal AAAA|rcode=0 AAAA $box2_v6" \
                    "$(reverse "$hub_v4") PTR|rcode=0 PTR hub.mesh.internal" \
                    "$(reverse "$hub_v6") PTR|rcode=0 PTR hub.mesh.internal" \
                    "$(reverse "$box2_v4") PTR|rcode=0 PTR box2.mesh.internal" \
                    "$(reverse "$box2_v6") PTR|rcode=0 PTR box2.mesh.internal" \
                    "nosuch.mesh.internal A|rcode=3"; do
                    want=${check#*|}
                    # shellcheck disable=SC2086
                    got=$(on "$node" python3 -c "$dnsq" "$server" ${check%|*} $ifname 2>&1)
                    [ "$got" = "$want" ] || problems+=("$server ${check%|*} ${ifname:+(via $ifname) }gave '$got', not '$want'")
                done
            done
        done
        printf '%s\n' "${problems[@]}"
    }
    for node in hub box2; do
        if [ "$node" = hub ]; then own4=$hub_v4 own6=$hub_v6; else own4=$box2_v4 own6=$box2_v6; fi
        wait_for 15 dns_listening "$node" || true
        problems=$(dns_case "$node" "$own4" "$own6")
        listen=$("${node}_status" | json '", ".join(d["dns"]["listen"])' 2>/dev/null || echo "no status")
        if [ -z "$problems" ]; then
            pass "case D1 ($node): its responder on $listen answers, plainly and with the socket's interface set to hpk0: A and AAAA of hub.mesh.internal ($hub_v4, $hub_v6) and box2.mesh.internal ($box2_v4, $box2_v6), PTR of all four addresses in both reverse zones, and NXDOMAIN for nosuch.mesh.internal"
        else
            fail "case D1 ($node): $(tr '\n' ';' <<<"$problems")"
        fi
        # What systemd-resolved would have been told: the five calls, once, or again for each time hpk0 was
        # made anew, which a new link needs; never a revert while the responder runs.
        wanted=$(wanted_set "$node" "$own4" "$own6")
        got=$(resolvectl_log "$node")
        state=$("${node}_status" | json 'd["dns"]["resolver"]["state"]' 2>/dev/null || echo "no status")
        sets=0 repeated=$wanted
        for times in 1 2 3 4 5; do
            if [ "$got" = "$repeated" ]; then sets=$times; break; fi
            repeated=$repeated$'\n'$wanted
        done
        if [ "$sets" -gt 0 ] && [ "$state" = set ]; then
            pass "case D2 ($node): its agent told the stand-in resolvectl, in this order ($sets time(s)): $(tr '\n' ';' <<<"$wanted"); status: resolver $state"
        else
            fail "case D2 ($node): resolvectl calls '$(tr '\n' ';' <<<"$got")', wanted '$(tr '\n' ';' <<<"$wanted")'; resolver state $state"
        fi
    done

    # Nobody but the hub itself reaches the hub's port 53: box2 and the spoke over the mesh, and the spoke as
    # a LAN host that routes the hub's app address to the hub's LAN address.
    before=$(dns_counter hub)
    problems=()
    for server in "$hub_v4" "$hub_v6"; do
        got=$(box2 python3 -c "$dnsq" "$server" hub.mesh.internal A 2>&1)
        [ "$got" = timeout ] || problems+=("box2 -> $server UDP: '$got'")
        got=$(box2 python3 -c "$tcp53" "$server" 2>&1)
        [ "$got" = timeout ] || problems+=("box2 -> $server TCP: '$got'")
        got=$(phone python3 -c "$dnsq" "$server" hub.mesh.internal A 2>&1)
        [ "$got" = timeout ] || problems+=("spoke over the mesh -> $server UDP: '$got'")
    done
    phone ip route add "$hub_v4/32" via "$hub_lan" dev eth0 || problems+=("no route to $hub_v4 over the LAN on the spoke")
    got=$(phone python3 -c "$dnsq" "$hub_v4" hub.mesh.internal A 2>&1)
    [ "$got" = timeout ] || problems+=("spoke over the LAN -> $hub_v4 UDP: '$got'")
    got=$(phone python3 -c "$tcp53" "$hub_v4" 2>&1)
    [ "$got" = timeout ] || problems+=("spoke over the LAN -> $hub_v4 TCP: '$got'")
    # The same route carries a ping, so the LAN path itself is open.
    phone ping -c 1 -W 2 "$hub_v4" >/dev/null 2>&1 || problems+=("the spoke does not ping $hub_v4 over the LAN, so the LAN check proves nothing")
    phone ip route del "$hub_v4/32" via "$hub_lan" dev eth0 || true
    after=$(dns_counter hub)
    [ "$before" = "$after" ] || problems+=("the hub's responder counted $before queries before and $after after")
    if [ "${#problems[@]}" = 0 ]; then
        pass "case D3: box2 and the stock spoke get no answer from the hub's port 53 on $hub_v4 and $hub_v6, over the mesh and as a LAN host routing to $hub_v4: UDP and TCP time out (no reset), and the hub's responder took no query ($before before, $after after)"
    else
        fail "case D3: $(IFS=';'; echo "${problems[*]}")"
    fi

    # box2's agent stopped with SIGTERM reverts hpk0; started where no systemd-resolved runs, it answers and
    # runs no resolvectl, and status and doctor say so; then it starts as before.
    problems=()
    calls_before=$(resolvectl_log box2 | wc -l)
    kill -TERM "$box2_agent_pid" || true
    wait "$box2_agent_pid" 2>/dev/null || true
    last=$(resolvectl_log box2 | tail -n 1)
    [ "$last" = "revert hpk0" ] || problems+=("after SIGTERM the last call is '$last', not 'revert hpk0'")
    calls_stopped=$(resolvectl_log box2 | wc -l)
    box2_dns=(--resolvectl "$work/box2/resolvectl" --resolved-dir "$work/box2/no-resolved")
    start_box2_agent
    wait_for 30 answers box2 "$box2_v4" hub.mesh.internal A "rcode=0 A $hub_v4" || true
    got=$(box2 python3 -c "$dnsq" "$box2_v4" hub.mesh.internal A 2>&1)
    [ "$got" = "rcode=0 A $hub_v4" ] || problems+=("without systemd-resolved box2's responder gave '$got'")
    state=$(box2_status | json 'd["dns"]["resolver"]["state"]' 2>/dev/null || echo "no status")
    [ "$state" = absent ] || problems+=("without systemd-resolved box2's status says resolver '$state'")
    doctor_line=$(box2_cli doctor 2>/dev/null | grep 'mesh names' || true)
    [[ $doctor_line == *"no systemd-resolved"* ]] || problems+=("box2's doctor says '$doctor_line'")
    [ "$(resolvectl_log box2 | wc -l)" = "$calls_stopped" ] || problems+=("box2's agent ran resolvectl without systemd-resolved: $(resolvectl_log box2 | tail -n 2 | tr '\n' ';')")
    kill -TERM "$box2_agent_pid" || true
    wait "$box2_agent_pid" 2>/dev/null || true
    box2_dns=(--resolvectl "$work/box2/resolvectl" --resolved-dir "$work/box2/resolve")
    start_box2_agent
    wait_for 30 box2 ping -c 1 -W 1 "$hub_v6" || problems+=("box2 does not ping the hub after its agent started again")
    wait_for 15 resolver_is box2 set || problems+=("box2's resolver is not set again after the restart")
    if [ "${#problems[@]}" = 0 ]; then
        pass "case D4: box2's agent reverted hpk0 on SIGTERM ($calls_before calls, then '$last'); started without systemd-resolved it answered hub.mesh.internal ($got), ran no resolvectl, and its status says resolver '$state' and its doctor '$doctor_line'; started again as before, it set hpk0 again"
    else
        fail "case D4: $(IFS=';'; echo "${problems[*]}")"
    fi
fi

# ----- case P: a policy that denies the spoke SSH on box2 (criterion 4) -----
# The python3 programs of the case, the same in tests/docker/m2.sh.
# echo22 <port>...: stands in for sshd on box2: an echo server on each TCP port, both families.
echo22='# hopak-rig-echo22
import socket, sys, threading
def echo(c):
    with c:
        while True:
            data = c.recv(4096)
            if not data:
                return
            c.sendall(data)
def serve(s):
    while True:
        threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
listeners = []
for port in sys.argv[1:]:
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", int(port))); s.listen(16)
    listeners.append(s)
for s in listeners[1:]:
    threading.Thread(target=serve, args=(s,), daemon=True).start()
serve(listeners[0])
'
# session <cut port> <kept port> <address>...: two sessions to each address, opened now and kept: "cut" to
# the port the policy closes, "keep" to one it leaves open. Every 100 ms it sends a byte on each, but on a cut
# session that has stalled, and times each echo. A cut session stalls from the first byte that has no echo
# 1 s after it was sent; once all have, it listens 3 s more, counting late echoes, and stops. A kept session
# is never given up: the longest wait for an echo is its result. Lines: "echo <kind> <addr> <t>" at the first
# echo, "silent cut <addr> <t> last_echo <t>", "late cut <addr> <t>", "closed <kind> <addr> <t>", then at
# the end "keep <addr> worst <ms> last <t>" and "done <t> late <bytes>"; t is the wall clock.
session='# hopak-rig-session
import collections, select, socket, sys, time
ports = {"cut": int(sys.argv[1]), "keep": int(sys.argv[2])}
conns, sent, last, worst = {}, {}, {}, {}
for addr in sys.argv[3:]:
    for kind in ("cut", "keep"):
        c = socket.create_connection((addr, ports[kind]), 3)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conns[c], sent[c] = (kind, addr), collections.deque()
cuts = [c for c in conns if conns[c][0] == "cut"]
live, silent, late, hold, end = set(conns), {}, 0, None, time.time() + 120
while time.time() < end and (hold is None or time.time() < hold):
    tick = time.time()
    for c in live:
        if c not in silent:
            c.sendall(b"x")
            sent[c].append(tick)
    while live and time.time() < tick + 0.1:
        ready, _, _ = select.select(list(live), [], [], max(0.0, tick + 0.1 - time.time()))
        now = time.time()
        for c in ready:
            kind, addr = conns[c]
            data = c.recv(64)
            if not data:
                live.discard(c)
                silent.setdefault(c, now)
                print("closed %s %s %.3f" % (kind, addr, now), flush=True)
                continue
            for _ in data:
                if not sent[c]:
                    break
                at = sent[c].popleft()
                if c in silent:
                    late += 1
                    print("late %s %s %.3f" % (kind, addr, now), flush=True)
                    continue
                if c not in last:
                    print("echo %s %s %.3f" % (kind, addr, at), flush=True)
                last[c] = at
                worst[c] = max(worst.get(c, 0.0), now - at)
    now = time.time()
    for c in cuts:
        if c in live and c not in silent and sent[c] and now - sent[c][0] > 1.0:
            silent[c] = sent[c][0]
            print("silent cut %s %.3f last_echo %.3f" % (conns[c][1], sent[c][0], last.get(c, 0.0)), flush=True)
    if hold is None and all(c in silent for c in cuts):
        hold = time.time() + 3.0
now = time.time()
for c in conns:
    if conns[c][0] == "keep" and c in live:
        waited = max([worst.get(c, 0.0)] + [now - at for at in sent[c]][:1])
        print("keep %s worst %.0f last %.3f" % (conns[c][1], waited * 1000, last.get(c, 0.0)), flush=True)
print("done %.3f late %d" % (now, late), flush=True)
'
# fresh <timeout> <address>...: a new connection to TCP 22 of each address, all at once, each given the
# time-out for its connect and then for its echo: "<addr> <outcome> <start> <ms>". The outcome tells the two
# apart: "connect-timeout", "refused" or "connect-error-<errno>" when no connection was made, "echo",
# "connected-timeout", "connected-closed" or "connected-error-<errno>" when one was. Exit status 0 when every
# one echoed.
fresh='# hopak-rig-fresh
import socket, sys, threading, time
timeout, outcomes = float(sys.argv[1]), []
def attempt(addr):
    start = time.time()
    try:
        c = socket.create_connection((addr, 22), timeout)
    except TimeoutError:
        outcome = "connect-timeout"
    except ConnectionRefusedError:
        outcome = "refused"
    except OSError as error:
        outcome = "connect-error-%s" % error.errno
    else:
        try:
            c.settimeout(timeout); c.sendall(b"ping"); got = c.recv(16)
            outcome = "echo" if got == b"ping" else "connected-closed"
        except TimeoutError:
            outcome = "connected-timeout"
        except OSError as error:
            outcome = "connected-error-%s" % error.errno
        finally:
            c.close()
    outcomes.append(outcome)
    print("%s %s %.3f %.0f" % (addr, outcome, start, (time.time() - start) * 1000), flush=True)
threads = [threading.Thread(target=attempt, args=(addr,)) for addr in sys.argv[2:]]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
sys.exit(0 if outcomes and all(outcome == "echo" for outcome in outcomes) else 1)
'
# judge <apply start> <apply exit> <session log> <fresh log> <kept port> <address>...: whether every cut
# session stalled after apply started and at most 2 s after it returned, with no late echo; every new
# connection made at most 2 s after it returned failed to connect at all; and every kept session echoed each
# byte within 1 s from before apply started to the end of the session, 3 s after the cut ones stalled. One
# line of what was measured, times in ms from apply exit.
judge='
import sys
start, done = float(sys.argv[1]), float(sys.argv[2])
silent, keep, closed, fresh, late, end, ok, parts = {}, {}, set(), {}, None, None, True, []
for line in open(sys.argv[3]):
    w = line.split()
    if w[:2] == ["silent", "cut"]:
        silent[w[2]] = (float(w[3]), float(w[5]))
    elif w[:1] == ["closed"]:
        closed.add((w[1], w[2]))
    elif w[:1] == ["keep"]:
        keep[w[1]] = (float(w[3]), float(w[5]))
    elif w[:1] == ["done"]:
        end, late = float(w[1]), int(w[3])
for line in open(sys.argv[4]):
    w = line.split()
    if len(w) == 4:
        fresh[w[0]] = (w[1], float(w[2]), float(w[3]))
ms = lambda t: "%+.0f ms" % ((t - done) * 1000)
for addr in sys.argv[6:]:
    if ("cut", addr) in closed or addr not in silent:
        ok = False
        parts.append("%s: the session to TCP 22 %s" % (addr, "was closed" if ("cut", addr) in closed else "never stalled"))
    else:
        stalled, last = silent[addr]
        ok = ok and start < stalled <= done + 2.0
        parts.append("%s: last echo of a byte sent at %s, first unanswered byte sent at %s" % (addr, ms(last), ms(stalled)))
    outcome, began, took = fresh.get(addr, ("none", 0.0, 0.0))
    failed = outcome == "refused" or outcome.startswith("connect-")
    ok = ok and failed and began <= done + 2.0
    parts.append("new connection at %s: %s after %.0f ms" % (ms(began), outcome, took))
    if ("keep", addr) in closed or addr not in keep or end is None:
        ok = False
        parts.append("the session to TCP %s %s" % (sys.argv[5], "was closed" if ("keep", addr) in closed else "has no result"))
    else:
        worst, last = keep[addr]
        ok = ok and worst < 1000 and last >= end - 1.0
        parts.append("the session to TCP %s, which stays open, echoed every byte within %.0f ms up to %s" % (sys.argv[5], worst, ms(last)))
ok = ok and late == 0
parts.append("late echo bytes in the 3 s after the stall: %s" % late)
print("apply took %.0f ms; " % ((done - start) * 1000) + "; ".join(parts))
sys.exit(0 if ok else 1)
'
if [ "$case1" != pass ]; then
    skip "case P (M2 criterion 4): not run: needs case 1"
else
    nsenter -t "${ns[box2]}" -n python3 -c "$echo22" 22 2022 >>"$work/listener.log" 2>&1 &
    echo22_pid=$!; pids+=("$echo22_pid")
    if ! wait_for 5 box2 python3 -c 'import socket,sys; [socket.create_connection((sys.argv[1], p), 2).close() for p in (22, 2022)]' "$box2_v6"; then
        fail "case P: the echo server on box2's TCP 22 and 2022 does not accept locally"
    elif ! phone python3 -c "$fresh" 2 "$box2_v4" "$box2_v6" >"$work/fresh-before.log" 2>&1; then
        fail "case P: before the change the stock spoke gets no echo from box2's TCP 22: $(tr '\n' ' ' <"$work/fresh-before.log")"
    else
        note "before the change new connections from the spoke to box2 TCP 22 echo: $(cut -d' ' -f1,2,4 "$work/fresh-before.log" | sed 's/$/ ms/' | tr '\n' ' ')"
        # Everything the policy of init allows, but TCP 22 on box2 for the spokes: the language allows only,
        # so the narrowing lists the rest of box2's ports.
        cat >"$work/policy.toml" <<'EOF'
version = 1

[[allow]]                # nodes reach everything, as init wrote it
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]                # spokes reach every end but box2 on everything
src   = ["kind:spoke"]
dst   = ["hub", "kind:spoke"]
ports = ["*"]

[[allow]]                # and box2 on everything but SSH
src   = ["kind:spoke"]
dst   = ["box2"]
ports = ["icmp", "tcp/1-21", "tcp/23-65535", "udp/1-65535"]

[[test]]
src   = "phone-stock"
allow = ["box2:icmp", "box2:tcp/80", "hub:tcp/22"]
deny  = ["box2:tcp/22"]
EOF
        # check and plan sign nothing and leave the authority key sealed (decision-log row 121): they run
        # without the passphrase and without a controlling terminal, so one that asks for it fails at once.
        check_status=0 plan_status=0
        setsid -w nsenter -t "${ns[hub]}" -n "$bin/hopak" "${hub_paths[@]}" admin policy check "$work/policy.toml" \
            </dev/null >"$work/policy-check.out" 2>"$work/policy-check.err" || check_status=$?
        setsid -w nsenter -t "${ns[hub]}" -n "$bin/hopak" "${hub_paths[@]}" admin policy plan "$work/policy.toml" \
            </dev/null >"$work/policy-plan.out" 2>"$work/policy-plan.err" || plan_status=$?
        sed 's/^/      plan: /' "$work/policy-plan.out"
        plan_hash=$(sed -n 's/^plan: //p' "$work/policy-plan.out")
        changes=$(grep -E '^[-+] ' "$work/policy-plan.out" || true)
        if [ "$check_status" != 0 ] || ! grep -q '^tests: 1 case(s) with 4 entries: all hold$' "$work/policy-check.out"; then
            fail "case Pa: policy check exit $check_status: $(tr '\n' ' ' <"$work/policy-check.out") $(tr '\n' ' ' <"$work/policy-check.err")"
        elif [ "$plan_status" != 0 ] || [ -z "$plan_hash" ] || [ "$changes" != "- phone-stock -> box2: tcp/22" ]; then
            fail "case Pa: policy plan exit $plan_status, changes [$changes], hash [$plan_hash]: $(tr '\n' ' ' <"$work/policy-plan.err")"
        else
            pass "case Pa (M2 criterion 4): policy check passes its [[test]] (box2 icmp and tcp/80 and hub tcp/22 allowed, box2 tcp/22 denied), and plan shows one change, '$changes', with plan ${plan_hash:0:12}..., both without the passphrase"
            # The stale-base check of apply wants a Head of box2's at the hub's agent, which comes at box2's
            # session start and then every 60 s.
            box2_head() { hub_status | json 'any(p["head_received_at"] is not None for p in d["gossip"]["peers"])' | grep -qx True; }
            wait_for 70 box2_head || note "the hub's agent holds no Head of box2's after 70 s: apply will want --force"
            # The sessions opened before the apply, to TCP 22 and to TCP 2022 for each family, with an echo
            # each.
            nsenter -t "${ns[phone]}" -n python3 -c "$session" 22 2022 "$box2_v4" "$box2_v6" >"$work/session.log" 2>&1 &
            session_pid=$!; pids+=("$session_pid")
            all_echo() { [ "$(grep -c '^echo ' "$work/session.log")" = 4 ]; }
            if ! wait_for 10 all_echo; then
                fail "case Pb: the spoke's sessions to box2 TCP 22 and 2022 got no echo before the apply: $(tr '\n' ' ' <"$work/session.log")"
            else
                # No --force: box2 is a second agent node, and the hub's agent holds its Head of this run, so
                # the stale-base check of DESIGN.md section 4.6 passes (ISSUES #53); a demand for --force fails
                # the case.
                apply_status=0
                apply_start=$EPOCHREALTIME
                hub_cli admin policy apply "$work/policy.toml" --plan "$plan_hash" \
                    --passphrase-file "$work/passphrase" >"$work/policy-apply.out" 2>"$work/policy-apply.err" \
                    || apply_status=$?
                apply_exit=$EPOCHREALTIME
                phone python3 -c "$fresh" 1.5 "$box2_v4" "$box2_v6" >"$work/fresh-after.log" 2>&1 || true
                wait_for 15 grep -q '^done ' "$work/session.log" || true
                sed 's/^/      apply: /' "$work/policy-apply.out"
                if [ "$apply_status" != 0 ] && grep -q -- '--force' "$work/policy-apply.err"; then
                    fail "case Pb: policy apply wants --force although the hub's agent holds box2's Head (#53): $(tr '\n' ' ' <"$work/policy-apply.err")"
                elif [ "$apply_status" != 0 ]; then
                    fail "case Pb: policy apply exit $apply_status: $(tr '\n' ' ' <"$work/policy-apply.err")"
                elif verdict=$(python3 -c "$judge" "$apply_start" "$apply_exit" "$work/session.log" \
                    "$work/fresh-after.log" 2022 "$box2_v4" "$box2_v6"); then
                    pass "case Pb (M2 criterion 4): within 2 s of apply's exit the spoke's sessions to box2 TCP 22 opened before stall and new ones do not connect, while its sessions to TCP 2022 keep echoing throughout: $verdict"
                else
                    fail "case Pb: $verdict"
                    sed 's/^/      session: /' "$work/session.log"
                fi
            fi
            kill "${session_pid:-}" 2>/dev/null || true
            # The narrowing is exactly what the plan said: the spoke still pings box2, and a node still reaches
            # box2's TCP 22. Case 3 compares box2's serial, so box2 must hold the new roster before it starts.
            new_serial=$(hub_status | json 'd["roster"]["serial"]')
            box2_has() { [ "$(box2_status | json 'd["roster"]["serial"]')" = "$new_serial" ]; }
            if ! wait_for 30 box2_has; then
                fail "case Pc: box2 does not hold roster $new_serial 30 s after the apply"
            elif ! { phone ping -c 2 -W 2 "$box2_v4" >/dev/null 2>&1 && phone ping -c 2 -W 2 "$box2_v6" >/dev/null 2>&1; }; then
                fail "case Pc: after the apply the stock spoke no longer pings box2 at $box2_v4 / $box2_v6"
            elif ! phone python3 -c 'import socket,sys; [socket.create_connection((a, 2222), 2).close() for a in sys.argv[1:]]' \
                "$box2_v4" "$box2_v6" 2>/dev/null; then
                fail "case Pc: after the apply the stock spoke no longer connects to box2's TCP 2222, which the plan left open"
            elif ! hub python3 -c "$fresh" 2 "$box2_v4" "$box2_v6" >"$work/fresh-hub.log" 2>&1; then
                fail "case Pc: after the apply the hub gets no echo from box2's TCP 22: $(tr '\n' ' ' <"$work/fresh-hub.log")"
            else
                pass "case Pc (M2 criterion 4): after the apply the spoke still pings box2 at $box2_v4 and $box2_v6 and connects to its TCP 2222, the hub still gets an echo from box2 TCP 22 on both, and box2 holds roster $new_serial"
            fi
        fi
    fi
    kill "$echo22_pid" 2>/dev/null || true
fi

# ----- case S: a device made by the split flow on box2's gateway (DESIGN.md section 9.1, shape 2) -----
# psk_files <base64> <path>...: the regular files among <path>s and under those that are directories that
# hold the preshared key, as raw bytes or as its base64 text, one per line.
psk_files() {
    python3 -c '
import base64, os, sys
raw = base64.b64decode(sys.argv[1]); text = sys.argv[1].encode()
def files(top):
    if os.path.isfile(top):
        yield top
    for root, _, names in os.walk(top):
        yield from (os.path.join(root, name) for name in names)
for top in sys.argv[2:]:
    for path in files(top):
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        data = open(path, "rb").read()
        if raw in data or text in data:
            print(path)
' "$@"
}
case_s=fail
box2_at_serial() { [ "$(box2_status | json 'd["roster"]["serial"]')" = "$serial" ]; }
if [ "$case1" != pass ]; then
    skip "case S (DESIGN.md section 9.1, shape 2): not run: needs case 1"
elif ! hub_cli admin node set box2 --device-endpoint "$box2_lan" --passphrase-file "$work/passphrase" \
    >"$work/node-set.out" 2>"$work/node-set.err"; then
    fail "case S: admin node set box2 --device-endpoint $box2_lan: $(tr '\n' ' ' <"$work/node-set.err")"
else
    serial=$(hub_status | json 'd["roster"]["serial"]')
    wait_for 30 box2_at_serial || note "box2 is not at roster $serial 30 s after node set"
    nsenter -t "${ns[box2]}" -n "$bin/hopak" "${box2_paths[@]}" device prepare phone-b2 --lan-endpoint "$box2_lan" \
        </dev/null >"$work/prepare.out" 2>"$work/prepare.err" &
    prepare_pid=$!; pids+=("$prepare_pid")
    if ! wait_for 15 grep -q '^  sudo hopak admin device add ' "$work/prepare.out"; then
        fail "case S: hopak device prepare on box2 printed no line for the hub: $(tr '\n' ' ' <"$work/prepare.err")"
    else
        sed -n '/^prepared:/,/^Waiting/p' "$work/prepare.out" | sed 's/^/      prepare: /'
        waiting=$(box2_status | json 'len([p for p in d["prepared"] if p["state"] == "waiting"])')
        read -ra line <<<"$(grep -m 1 '^  sudo hopak admin device add ' "$work/prepare.out")"
        add_status=0
        hub_cli "${line[@]:2}" --passphrase-file "$work/passphrase" >"$work/split-add.out" 2>"$work/split-add.err" \
            || add_status=$?
        sed 's/^/      device add: /' "$work/split-add.out" | grep -v 'Key' || true
        prepare_status=0
        if [ "$add_status" = 0 ] && wait_for 30 bash -c "! kill -0 $prepare_pid"; then
            wait "$prepare_pid" 2>/dev/null || prepare_status=$?
        fi
        if [ "$add_status" != 0 ]; then
            kill -INT "$prepare_pid" 2>/dev/null || true
            fail "case S: the line prepare printed failed on the hub (exit $add_status): $(tr '\n' ' ' <"$work/split-add.err")"
        elif kill -0 "$prepare_pid" 2>/dev/null; then
            fail "case S: hopak device prepare still waits 30 s after the hub signed the device"
        elif [ "$prepare_status" != 0 ]; then
            fail "case S: hopak device prepare exit $prepare_status: $(tr '\n' ' ' <"$work/prepare.err")"
        else
            sed -n '/^agent: installed/p' "$work/prepare.out" | sed 's/^/      prepare: /'
            sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$work/prepare.out" | head -n 11 >"$work/phone2.conf"
            psk=$(sed -n 's/^PresharedKey = //p' "$work/phone2.conf")
            phone2 "$bin/examples/stock-phone" "$work/phone2.conf" 51901 >"$work/phone2.plan"
            phone2 ip link set hpk0 up
            while read -r what value; do
                case $what in
                    address) phone2 ip addr add "$value" dev hpk0 ;;
                    route) phone2 ip route add "$value" dev hpk0 ;;
                esac
            done <"$work/phone2.plan"
            device_id=$(hub_status | json '[s["node_id"] for s in d["spokes"] if s["name"] == "phone-b2"][0]')
            phone2_v4=$(mesh_addr "$hub_json" "$device_id" 4)
            hub_view=$(hub_status | json '[(s["gateway_name"], s["psk_held"]) for s in d["spokes"] if s["name"] == "phone-b2"]')
            box2_view=$(box2_status | json '[(s["psk_held"], s["installed"]) for s in d["spokes"] if s["name"] == "phone-b2"] + [len([p for p in d["prepared"] if p["state"] == "waiting"])]')
            on_box2=$(psk_files "$psk" "$work/box2/state")
            # The hub's agent state, coordinator store (with its WAL) and admin directory, its two logs and
            # the output of the commands run on it.
            on_hub=$(psk_files "$psk" "$work/hub" "$work/hub-agent.log" "$work/coord.log" "$work"/split-add.* \
                "$work"/node-set.* | tr '\n' ' ')
            problems=()
            [ "$waiting" = 1 ] || problems+=("while prepare waited, box2's status showed $waiting device(s) waiting")
            [ "$on_box2" = "$work/box2/state/spokes/$device_id.psk" ] || problems+=("box2's state holds the key in [$on_box2], not in spokes/$device_id.psk alone")
            [ -z "$on_hub" ] || problems+=("files of the hub hold the preshared key: $on_hub")
            [ "$hub_view" = "[('box2', False)]" ] || problems+=("the hub lists the device as $hub_view")
            [ "$box2_view" = "[(True, True), 0]" ] || problems+=("box2 lists the device as $box2_view")
            grep -q '^Endpoint = 192.0.2.2:51820$' "$work/phone2.conf" || problems+=("the configuration's endpoint is not box2's: $(grep '^Endpoint' "$work/phone2.conf")")
            if ! { phone2 ping -c 3 -W 2 "$box2_v4" >/dev/null 2>&1 && phone2 ping -c 3 -W 2 "$box2_v6" >/dev/null 2>&1; }; then
                problems+=("phone2 does not ping box2 at $box2_v4 / $box2_v6 through box2's gateway")
            fi
            if ! { phone2 ping -c 3 -W 2 "$hub_v4" >/dev/null 2>&1 && phone2 ping -c 3 -W 2 "$hub_v6" >/dev/null 2>&1; }; then
                problems+=("phone2 does not ping the hub at $hub_v4 / $hub_v6 over box2's mesh tunnel")
            fi
            if [ "${#problems[@]}" = 0 ]; then
                case_s=pass
                pass "case Sa (DESIGN.md section 9.1, shape 2): device phone-b2 ($phone2_v4) made by prepare on box2 and the line it printed run on the hub pings box2 at $box2_v4, $box2_v6 and the hub at $hub_v4, $hub_v6 through box2's gateway; its preshared key is in box2's spokes/$device_id.psk and in no file of the hub (agent state, coordinator store, admin directory, logs, command output)"
            else
                fail "case Sa: $(IFS=';'; echo "${problems[*]}")"
            fi
        fi
    fi
fi

# ----- case Sb: a prepare that is interrupted leaves nothing on box2 -----
# The command watches SIGINT, SIGTERM and SIGHUP; bash starts a script's background jobs with SIGINT ignored,
# so the rig sends SIGTERM, as a closing session or `kill` does.
if [ "$case_s" != pass ]; then
    skip "case Sb (DESIGN.md section 9.1, shape 2, row 161): not run: needs case Sa"
else
    nsenter -t "${ns[box2]}" -n "$bin/hopak" "${box2_paths[@]}" device prepare tablet-b2 \
        </dev/null >"$work/prepare2.out" 2>"$work/prepare2.err" &
    prepare_pid=$!; pids+=("$prepare_pid")
    waiting_now() { [ "$(box2_status | json 'len([p for p in d["prepared"] if p["state"] == "waiting"])')" = "$1" ]; }
    if ! wait_for 15 grep -q '^  sudo hopak admin device add tablet-b2 ' "$work/prepare2.out" || ! waiting_now 1; then
        kill -TERM "$prepare_pid" 2>/dev/null || true
        fail "case Sb: the second prepare did not wait: $(tr '\n' ' ' <"$work/prepare2.err")"
    else
        kill -TERM "$prepare_pid"
        prepare_status=0
        wait_for 10 bash -c "! kill -0 $prepare_pid" && { wait "$prepare_pid" 2>/dev/null || prepare_status=$?; }
        keys=$(find "$work/box2/state/spokes" -type f -name '*.psk' -printf '%f ')
        if kill -0 "$prepare_pid" 2>/dev/null; then
            fail "case Sb: hopak device prepare still runs 10 s after SIGTERM"
        elif [ "$prepare_status" = 0 ] || ! grep -q '^hopak: cancelled' "$work/prepare2.err"; then
            fail "case Sb: after SIGTERM prepare exit $prepare_status: $(tr '\n' ' ' <"$work/prepare2.err")"
        elif ! waiting_now 0 || [ "$(box2_status | json 'len(d["prepared"])')" != 0 ]; then
            fail "case Sb: box2's agent still lists the interrupted device: $(box2_status | json 'd["prepared"]')"
        elif [ "$keys" != "$device_id.psk " ]; then
            fail "case Sb: box2 keeps the preshared keys [$keys], not $device_id.psk alone"
        else
            pass "case Sb (row 161): SIGTERM to a waiting hopak device prepare on box2 ends it with exit $prepare_status ('$(head -n 1 "$work/prepare2.err")'), box2's agent lists no prepared device, and its only preshared key file is still $device_id.psk"
        fi
    fi
fi

# ----- case Sc: device rm on the hub cuts off a device of box2 -----
# The way out that every dead end of the split flow names: box2 drops the peer and the preshared key.
if [ "$case_s" != pass ]; then
    skip "case Sc (DESIGN.md section 9.1, shape 2): not run: needs case Sa"
else
    rm_status=0
    hub_cli admin device rm phone-b2 --passphrase-file "$work/passphrase" >"$work/split-rm.out" 2>"$work/split-rm.err" \
        || rm_status=$?
    gone_on_box2() {
        [ "$(box2_status | json 'len([s for s in d["spokes"] if s["name"] == "phone-b2"])')" = 0 ] &&
            [ ! -e "$work/box2/state/spokes/$device_id.psk" ]
    }
    if [ "$rm_status" != 0 ]; then
        fail "case Sc: admin device rm phone-b2 exit $rm_status: $(tr '\n' ' ' <"$work/split-rm.err")"
    elif ! wait_for 30 gone_on_box2; then
        fail "case Sc: 30 s after device rm box2 still lists phone-b2 or keeps spokes/$device_id.psk"
    elif phone2 ping -c 2 -W 2 "$box2_v4" >/dev/null 2>&1; then
        fail "case Sc: after device rm phone2 still pings box2 at $box2_v4"
    else
        pass "case Sc: admin device rm phone-b2 on the hub: box2's agent dropped the device and deleted spokes/$device_id.psk, and phone2 no longer pings box2 at $box2_v4"
    fi
fi
if [ "$case1" = pass ]; then
    # Case 3 compares box2's serial, so box2 must hold the hub's roster before it starts.
    serial=$(hub_status | json 'd["roster"]["serial"]')
    wait_for 30 box2_at_serial || note "box2 is not at roster $serial 30 s after case S"
fi

# ----- case 3: a member row forged into coord.db -----
coord_connected() { "$1" | json 'd["coordinator"]["connected"]' | grep -qx True; }
if [ "$case1" != pass ]; then
    skip "case 3 (M2 criterion 3): not run: needs case 1"
else
    kill "$coord_pid"; wait "$coord_pid" 2>/dev/null || true
    hub_serial=$(hub_status | json 'd["roster"]["serial"]')
    box2_serial=$(box2_status | json 'd["roster"]["serial"]')
    hub_members=$(hub_status | json 'd["roster"]["members"]')
    refused_before_hub=$(grep -c 'signed object refused' "$work/hub-agent.log" || true)
    refused_before_box2=$(grep -c 'signed object refused' "$work/box2-agent.log" || true)
    python3 - "$work/hub/coord-state/coord.db" <<'PY'
import hashlib, sqlite3, sys, time
def varint(n):
    out = b""
    while True:
        byte, n = n & 0x7F, n >> 7
        out += bytes([byte | (0x80 if n else 0)])
        if not n:
            return out
def field(number, wire_type, body):
    key = varint(number << 3 | wire_type)
    return key + (varint(body) if wire_type == 0 else varint(len(body)) + body)
db = sqlite3.connect(sys.argv[1])
mesh_id, serial, key_id, alg, sig, payload = db.execute(
    "SELECT mesh_id, serial, key_id, alg, sig, payload FROM roster ORDER BY serial DESC LIMIT 1").fetchone()
forged_serial = int.from_bytes(serial, "big") + 1
# A member (roster field 7): node 200, name "forged", an Ed25519 identity key (type byte 1 and 32 bytes).
member = (field(1, 0, 200) + field(2, 2, b"forged") + field(3, 2, b"\x01" + bytes(range(32)))
          + field(4, 2, b"server"))
forged = payload + field(7, 2, member) + field(3, 0, forged_serial)
db.execute("INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at) VALUES (?,?,?,?,?,?,?,?)",
           (mesh_id, forged_serial.to_bytes(8, "big"), hashlib.sha256(forged).digest(), key_id, alg, sig, forged,
            int(time.time())))
db.execute("UPDATE mesh SET generation = generation + 1")
db.commit()
print(f"      forged: roster row of serial {forged_serial} with member 'forged', the signature of serial {forged_serial - 1}")
PY
    start_coord
    wait_for 30 coord_connected hub_status || note "the hub agent did not reconnect to the coordinator"
    wait_for 60 coord_connected box2_status || note "box2's agent did not reconnect to the coordinator"
    sleep 2
    coord_logged=$(grep -c 'stored object rejected' "$work/coord.log" || true)
    hub_now=$(hub_status | json 'd["roster"]["serial"]')
    box2_now=$(box2_status | json 'd["roster"]["serial"]')
    hub_members_now=$(hub_status | json 'd["roster"]["members"]')
    forged_peers() { "$1" | json 'sum(1 for x in d["devices"] for p in x.get("peers", []) if p.get("name") == "forged")'; }
    peers_forged=$(( $(forged_peers hub_status) + $(forged_peers box2_status) ))
    if [ "$coord_logged" -ge 1 ] && [ "$hub_now" = "$hub_serial" ] && [ "$box2_now" = "$box2_serial" ] \
        && [ "$hub_members_now" = "$hub_members" ] && [ "$peers_forged" = 0 ]; then
        pass "case 3a: the forged member row is logged by the coordinator ($coord_logged line(s)); hub stays at roster $hub_now, box2 at $box2_now, no peer 'forged'"
    else
        fail "case 3a: coordinator logged $coord_logged, hub $hub_serial -> $hub_now ($hub_members -> $hub_members_now members), box2 $box2_serial -> $box2_now, forged peers $peers_forged"
    fi
    # The coordinator verifies every row before storing or forwarding it (row 80, ISSUES #88), so no agent
    # sees a forged row from an honest coordinator; agent-side refusal is proven in `hopak-sim`.
    hub_refused=$(( $(grep -c 'signed object refused' "$work/hub-agent.log" || true) - refused_before_hub ))
    box2_refused=$(( $(grep -c 'signed object refused' "$work/box2-agent.log" || true) - refused_before_box2 ))
    if [ "$hub_refused" -ge 1 ] && [ "$box2_refused" -ge 1 ]; then
        pass "case 3b: both agents logged the refusal (hub $hub_refused, box2 $box2_refused line(s))"
    elif [ "$coord_logged" -ge 1 ] && [ "$hub_now" = "$hub_serial" ] && [ "$box2_now" = "$box2_serial" ] \
        && [ "$peers_forged" = 0 ]; then
        pass "case 3b: coordinator filtered the forged row before forwarding (row 80, ISSUES #88; coordinator logged $coord_logged, agent refusals hub $hub_refused, box2 $box2_refused; agent-side refusal is proven in hopak-sim)"
    else
        fail "case 3b: forged row was neither filtered by the coordinator ($coord_logged) nor refused by both agents (hub $hub_refused, box2 $box2_refused)"
    fi
fi

# ----- case 5: a revocation that only gossip and peer sync bring to box2 (criterion 7) -----
# Before the revocation box2 is left no path to the coordinator: a table of the rig's own in the hub's
# namespace drops box2's TCP 8765 both ways, in and out, so that neither box2's packets nor the coordinator's
# pushes on box2's established control stream cross (the agent's own table answers established replies, so
# an input rule alone would let the coordinator's push through). It touches no other port: UDP 8766 and TCP
# 8767 stay open, as the agent's table has them. The agent's applies replace `inet hopak` alone, and a drop
# in any base chain is final, so the rig's table holds across them. The coordinator here is honest and does
# hold the roster; it cannot reach box2, which is what a coordinator that withholds would look like to box2.
# head_from <status command> <node id>: the serial of the last Head the agent received from that node in
# this run, or nothing.
head_from() {
    "$1" | json "next((str(p['serial']) for p in d['gossip']['peers'] if p['node_id'] == $2 and p['head_received_at'] is not None), '')"
}
# peer_field <status command> <node id> <field>: that field of the agent's gossip entry for that node.
peer_field() {
    "$1" | json "next((p['$3'] for p in d['gossip']['peers'] if p['node_id'] == $2), None)"
}
# box2_routes_phone: whether a peer of box2's hpk0 holds the stock spoke's address /32 or /128.
box2_routes_phone() {
    box2_status | python3 -c '
import ipaddress, json, sys
d = json.load(sys.stdin)
mine = {ipaddress.ip_network(sys.argv[1] + "/32"), ipaddress.ip_network(sys.argv[2] + "/128")}
print(any(ipaddress.ip_network(a) in mine for p in d["netmap"]["peers"] for a in p["allowed_ips"]))
' "$phone_v4" "$phone_v6"
}
since() { python3 -c 'import sys; print("%.1f" % (float(sys.argv[2]) - float(sys.argv[1])))' "$1" "$2"; }
case5_heads_ok=0
if [ "$case1" != pass ]; then
    skip "case 5 (M2 criterion 7): not run: needs case 1"
else
    box2_id=$(box2_status | json 'd["node"]["node_id"]')
    phone_v4=$(sed -n 's#^Address = \([^/]*\)/32, .*#\1#p' "$work/phone.conf")
    phone_v6=$(sed -n 's#^Address = .*, \([^/]*\)/128$#\1#p' "$work/phone.conf")
    heads_both_ways() { [ -n "$(head_from hub_status "$box2_id")" ] && [ -n "$(head_from box2_status "$hub_id")" ]; }
    old_serial=$(hub_status | json 'd["roster"]["serial"]')
    new_serial=$((old_serial + 1))
    box2_at() { [ "$(box2_status | json 'd["roster"]["serial"]')" = "$1" ]; }
    if ! wait_for 70 heads_both_ways; then
        fail "case 5: no Head each way between the hub and box2 within 70 s: hub has '$(head_from hub_status "$box2_id")', box2 has '$(head_from box2_status "$hub_id")'"
    elif ! wait_for 70 coord_connected box2_status; then
        fail "case 5: box2's control stream to the coordinator is not up before the block"
    elif ! wait_for 30 box2_at "$old_serial"; then
        fail "case 5: box2 is not at roster $old_serial before the revocation"
    else
        case5_heads_ok=1
        routed_before=$(box2_routes_phone || echo unknown)
        served_before=$(peer_field hub_status "$box2_id" syncs_in || echo 0)
        hub nft -f - <<EOF
table inet rig_withhold {
    chain input {
        type filter hook input priority filter - 20; policy accept;
        iifname "hpk0" ip6 saddr $box2_v6 tcp dport 8765 counter drop
        iifname "hpk0" ip saddr $box2_v4 tcp dport 8765 counter drop
    }
    chain output {
        type filter hook output priority filter - 20; policy accept;
        oifname "hpk0" ip6 daddr $box2_v6 tcp sport 8765 counter drop
        oifname "hpk0" ip daddr $box2_v4 tcp sport 8765 counter drop
    }
}
EOF
        rules=$(hub nft list table inet rig_withhold)
        # The table names TCP 8765 and nothing else: not UDP 8766, not TCP 8767.
        if [ "$(grep -c 'tcp [ds]port 8765 counter packets [0-9]* bytes [0-9]* drop' <<<"$rules")" != 4 ] \
            || grep -qE '8766|8767|udp' <<<"$rules"; then
            fail "case 5: the rig's table is not the four TCP 8765 drops: $(tr '\n' ' ' <<<"$rules")"
        elif box2 python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], 8765), 2).close()' "$hub_v6" 2>/dev/null; then
            fail "case 5: box2 still connects to TCP 8765 on $hub_v6 through the rig's table"
        else
            t0=$EPOCHREALTIME
            revoke_status=0
            hub_cli admin revoke phone-stock --prune-policy --passphrase-file "$work/passphrase" >"$work/revoke.out" \
                2>"$work/revoke.err" || revoke_status=$?
            t_exit=$EPOCHREALTIME
            sed 's/^/      revoke: /' "$work/revoke.out"
            arrived=""
            while :; do
                if box2_at "$new_serial"; then arrived=$EPOCHREALTIME; break; fi
                python3 -c 'import sys; sys.exit(float(sys.argv[2]) - float(sys.argv[1]) > 70)' "$t0" "$EPOCHREALTIME" || break
                sleep 0.2
            done
            counters=$(hub nft list table inet rig_withhold | sed -n 's/.*\(ip6\? [sd]addr\) .* tcp \([ds]port\) 8765 counter packets \([0-9]*\) .*/\1 \2 \3/p' | tr '\n' ',')
            pushed=$(hub nft list table inet rig_withhold | sed -n 's/.*oifname "hpk0" ip6 daddr .* tcp sport 8765 counter packets \([0-9]*\) .*/\1/p')
            box2_json=$(box2_status || echo '{}')
            from=$(json '"%s %s %s" % (d["roster"]["from"]["source"], d["roster"]["from"]["node_id"], d["roster"]["from"]["via"])' <<<"$box2_json" || echo "?")
            box2_took=$(json 'd["roster"]["from"]["at"]' <<<"$box2_json" || echo None)
            hub_took=$(hub_status | json 'd["roster"]["from"]["at"] if d["roster"]["serial"] == '"$new_serial"' else None' || echo None)
            spoke_left=$(json 'sum(1 for s in d["spokes"] if s["name"] == "phone-stock")' <<<"$box2_json" || echo "?")
            routed_after=$(box2_routes_phone || echo unknown)
            served_after=$(peer_field hub_status "$box2_id" syncs_in || echo 0)
            logged=$(grep -c "roster applied serial=$new_serial from=\"peer\" via=\"sync\" node=$hub_id" "$work/box2-agent.log" || true)
            if [ "$revoke_status" != 0 ]; then
                if grep -q -- '--force' "$work/revoke.err"; then
                    fail "case 5: admin revoke wants --force although the hub's agent holds box2's Head (#53): $(tr '\n' ' ' <"$work/revoke.err")"
                else
                    fail "case 5: admin revoke phone-stock exit $revoke_status: $(tr '\n' ' ' <"$work/revoke.err")"
                fi
            elif [ -z "$arrived" ]; then
                fail "case 5: box2 is still at roster $(box2_status | json 'd["roster"]["serial"]') 70 s after the revocation of roster $new_serial began (from: $from)"
            else
                took=$(since "$t0" "$arrived")
                # Both agents stamp the roster in force with the second they took it, on one clock.
                stamped=$(python3 -c 'import sys; print(int(sys.argv[2]) - int(sys.argv[1]))' "$hub_took" "$box2_took" 2>/dev/null || echo "?")
                problems=()
                python3 -c 'import sys; sys.exit(float(sys.argv[1]) > 60)' "$took" || problems+=("$took s is over 60 s")
                grep -q "^coordinator: holds roster $new_serial\$" "$work/revoke.out" || problems+=("the coordinator did not take roster $new_serial")
                [ "$from" = "peer $hub_id sync" ] || problems+=("box2's roster came from '$from', not from the hub's agent by sync")
                [ "$logged" -ge 1 ] || problems+=("box2's log has no 'roster applied serial=$new_serial from=\"peer\" via=\"sync\" node=$hub_id'")
                [ "$served_after" -gt "$served_before" ] || problems+=("the hub's agent served no sync to box2 ($served_before -> $served_after)")
                [ "${pushed:-0}" -gt 0 ] || problems+=("the rig's table dropped nothing the coordinator sent box2, so it may not have been tried")
                [ "$spoke_left" = 0 ] || problems+=("box2 still lists phone-stock")
                if [ "$routed_before" = True ] && [ "$routed_after" != False ]; then
                    problems+=("box2 still routes the spoke's addresses")
                fi
                if [ "${#problems[@]}" = 0 ]; then
                    cut="box2 no longer lists phone-stock"
                    [ "$routed_before" = True ] && cut="$cut and no longer routes its $phone_v4 and $phone_v6 to the hub"
                    pass "case 5 (M2 criterion 7): with box2's TCP 8765 dropped both ways on the hub (counters: ${counters%,}), revoke phone-stock (no --force) reached box2 by the hub's Head and peer sync in $took s from the command's start (box2's agent took it $stamped s after the hub's, by their stamps in whole seconds; the command, which unseals the key first, took $(since "$t0" "$t_exit") s): roster.from is peer $hub_id by sync, box2's log says so, the hub's agent served $((served_after - served_before)) sync(s), the coordinator holds roster $new_serial and could not send it; $cut"
                else
                    fail "case 5: $(IFS=';'; echo "${problems[*]}") (took $took s, from '$from', counters ${counters%,})"
                fi
                grep '^peers:' "$work/revoke.out" | sed 's/^/      revoke reports: /' || true
                if phone ping -c 2 -W 1 "$box2_v4" >/dev/null 2>&1; then
                    note "after the revocation the stock spoke still pings box2"
                else
                    note "after the revocation the stock spoke no longer pings box2"
                fi
            fi
        fi
        hub nft delete table inet rig_withhold 2>/dev/null || true
    fi
fi

# ----- case 5c: hpk0 replaced between two rebuilds of box2's agent (decision-log rows 130 and 135) -----
# Row 130 has the agent bind its in-band socket and sync listener again when hpk0's index changes, read with
# SIOCGIFINDEX in its own namespace, and row 135 has it configure a WireGuard device again when its index is not
# the one it had when the agent configured it: key, listen port and MTU set again, and its peers read again
# before the next list. Case 5b needs neither rule: a hpk0 that is simply gone fails the apply if the agent
# does not notice it first, and a failed apply closes the sockets and forgets the device whatever the index.
# Here the rig deletes hpk0 and at once makes a WireGuard device of that name again, down and empty, so the
# agent's next rebuild finds a hpk0 and its apply goes through: only the index tells the agent the device is
# another. The kernel shows which device a socket is bound to: ss prints [address]%hpk0:port for a socket
# bound to hpk0's index, and %if<n> for one bound to an index that no device has any more. The case passes
# when, one step after the other:
#   - both sockets show the old index straight after the swap, and %hpk0 again within 75 s of it: the next
#     rebuild is at most 60 s away;
#   - box2 then pings the hub's mesh addresses within 15 s: the new hpk0 holds box2's key and the hub as its
#     peer, and the first ping starts a WireGuard handshake;
#   - box2's in-band socket then hears a Head from the hub, stamped after the swap, within 75 s of the ping:
#     the hub's next periodic Head is at most 60 s away (one sent before the tunnel was back is lost, and the
#     hub does not answer box2's equal Head, ISSUES #75), or comes at once if the hub saw the session end and
#     start again, at its next liveness read (every 10 s); at most 165 s from the swap in all;
# and box2's hpk0 has the MTU it had before the swap and box2 the same UDP ports bound to the wildcard address
# (a device made by `ip link add` has MTU 1420 and draws a random port when it comes up), and box2's log has
# the warning that hpk0 was configured again, the sockets closed and bound again, and no failed apply or failed
# in-band socket, either of which closes the sockets whatever the index. It runs before case 5b.
# hpk0_index: hpk0's index in box2's namespace, from the kernel (not sysfs, which shows the host's), or
# nothing.
hpk0_index() { { box2 ip -o link show dev hpk0 2>/dev/null || true; } | cut -d: -f1; }
# hpk0_mtu: hpk0's MTU in box2's namespace, or nothing.
hpk0_mtu() { { box2 ip -o link show dev hpk0 2>/dev/null || true; } | sed -n 's/.* mtu \([0-9]*\) .*/\1/p'; }
# box2_logged <text>: how many lines of box2's agent log hold the text.
box2_logged() { grep -c "$1" "$work/box2-agent.log" || true; }
# socket_now <status json> <in_band|sync>: where the socket is bound and its error, as "<address> <error>".
socket_now() { json '"%s %s" % (d["gossip"]["'"$2"'"]["address"], d["gossip"]["'"$2"'"]["error"])' <<<"$1" || echo "?"; }
# sock_dev <u|t> <port>: the device ss names after the address of box2's UDP socket or TCP listener on that
# port: hpk0, if<n> for an index no device has, or nothing.
sock_dev() {
    { box2 ss -Hnl -"$1" 2>/dev/null || true; } | python3 -c '
import re, sys
for line in sys.stdin:
    m = re.search(r"%(\S+):" + sys.argv[1] + r"\s", line)
    if m:
        print(m.group(1))
        break
' "$2"
}
# wild_udp: the UDP ports box2 has bound to the wildcard address and no device, comma separated: a WireGuard
# device's listen port, while the device is up.
wild_udp() {
    { box2 ss -Hnlu 2>/dev/null || true; } | python3 -c '
import sys
ports = set()
for line in sys.stdin:
    fields = line.split()
    if len(fields) >= 4 and "%" not in fields[3]:
        host, _, port = fields[3].rpartition(":")
        if host in ("0.0.0.0", "[::]", "*"):
            ports.add(int(port))
print(",".join(str(p) for p in sorted(ports)))
'
}
if [ "$case1" != pass ]; then
    skip "case 5c (decision-log rows 130 and 135): not run: needs case 1"
elif [ "$case5_heads_ok" != 1 ]; then
    skip "case 5c (decision-log rows 130 and 135): not run: box2 and the hub exchanged no Head each way in case 5"
else
    head_at() { peer_field box2_status "$hub_id" head_received_at 2>/dev/null || echo None; }
    sync_port=$(box2_status | json 'd["gossip"]["sync"]["address"].rsplit(":", 1)[1]' 2>/dev/null || echo none)
    udp_was=$(sock_dev u 8766) tcp_was=$(sock_dev t "$sync_port")
    if [ "$udp_was" != hpk0 ] || [ "$tcp_was" != hpk0 ]; then
        skip "case 5c (decision-log rows 130 and 135): not run: ss shows box2's UDP 8766 on '%$udp_was' and TCP $sync_port on '%$tcp_was', not both on %hpk0"
    else
        index_before=$(hpk0_index)
        mtu_before=$(hpk0_mtu)
        ports_before=$(wild_udp)
        head_before=$(head_at)
        bound_before=$(box2_logged 'in-band socket bound at=')
        listening_before=$(box2_logged 'sync listener bound at=')
        failed_before=$(box2_logged 'devices not brought to the netmap')
        broken_before=$(box2_logged 'in-band socket failed')
        closed_before=$(box2_logged 'in-band socket and sync listener closed')
        warned_before=$(box2_logged 'the device was deleted behind the agent')
        swapped=0
        dns_log_before=$(resolvectl_log box2 | wc -l)
        t_swap=$EPOCHREALTIME
        box2 sh -c 'ip link del hpk0 && ip link add hpk0 type wireguard' && swapped=1
        index_after=$(hpk0_index)
        udp_stale=$(sock_dev u 8766) tcp_stale=$(sock_dev t "$sync_port")
        # 1: the sockets on %hpk0 again, within 75 s of the swap.
        rebound="" deadline=$((SECONDS + 75))
        while [ "$swapped" = 1 ]; do
            now=$EPOCHREALTIME
            if [ "$(sock_dev u 8766)" = hpk0 ] && [ "$(sock_dev t "$sync_port")" = hpk0 ]; then rebound=$now; break; fi
            [ "$SECONDS" -lt "$deadline" ] || break
            sleep 0.2
        done
        udp_now=$(sock_dev u 8766) tcp_now=$(sock_dev t "$sync_port")
        t_step=$EPOCHREALTIME
        # 2: box2 pings the hub, within 15 s of step 1's end.
        pinged="" deadline=$((SECONDS + 15))
        while [ "$swapped" = 1 ]; do
            if box2 ping -c 1 -W 1 "$hub_v6" >/dev/null 2>&1 && box2 ping -c 1 -W 1 "$hub_v4" >/dev/null 2>&1; then
                pinged=$EPOCHREALTIME; break
            fi
            [ "$SECONDS" -lt "$deadline" ] || break
            sleep 0.2
        done
        t_pinged=$EPOCHREALTIME
        # 3: a Head from the hub stamped after the swap, within 75 s of step 2's end.
        head="" head_now=None deadline=$((SECONDS + 75))
        while [ "$swapped" = 1 ]; do
            head_now=$(head_at)
            if [[ $head_now =~ ^[0-9]+$ ]] && [ "$head_now" -gt "${t_swap%.*}" ]; then head=$EPOCHREALTIME; break; fi
            [ "$SECONDS" -lt "$deadline" ] || break
            sleep 0.2
        done
        listened() { [ "$(box2_logged 'sync listener bound at=')" -gt "$listening_before" ]; }
        [ -z "$rebound" ] || wait_for 5 listened || true
        mtu_after=$(hpk0_mtu)
        ports_after=$(wild_udp)
        handshake=$(box2_status | json 'next((p["handshake_age_s"] for x in d["devices"] if x["device"] == "hpk0" for p in x.get("peers", []) if p["node_id"] == '"$hub_id"'), "no peer")' 2>/dev/null || echo "?")
        bound_after=$(box2_logged 'in-band socket bound at=')
        listening_after=$(box2_logged 'sync listener bound at=')
        failed_after=$(box2_logged 'devices not brought to the netmap')
        broken_after=$(box2_logged 'in-band socket failed')
        closed_after=$(box2_logged 'in-band socket and sync listener closed')
        warned_after=$(box2_logged 'the device was deleted behind the agent')
        problems=()
        [ "$swapped" = 1 ] || problems+=("the swap of hpk0 failed in box2's namespace")
        { [ -n "$index_after" ] && [ "$index_after" != "$index_before" ]; } \
            || problems+=("hpk0's index went from '$index_before' to '$index_after' across the swap")
        { [ "$udp_stale" = "if$index_before" ] && [ "$tcp_stale" = "if$index_before" ]; } \
            || problems+=("straight after the swap ss shows the sockets on '%$udp_stale' and '%$tcp_stale', not on the old index %if$index_before")
        [ -n "$rebound" ] || problems+=("75 s after the swap ss shows box2's UDP 8766 on '%$udp_now' and TCP $sync_port on '%$tcp_now', not on %hpk0")
        [ -n "$pinged" ] || problems+=("box2 does not ping the hub at $hub_v6 and $hub_v4 within 15 s of $(since "$t_swap" "$t_step") s after the swap (mtu $mtu_after, handshake age with the hub $handshake)")
        [ -n "$head" ] || problems+=("box2's in-band socket heard no Head from the hub within 75 s of $(since "$t_swap" "$t_pinged") s after the swap (the last stamped $head_now, the swap at ${t_swap%.*})")
        [ -n "$mtu_before" ] && [ "$mtu_after" = "$mtu_before" ] \
            || problems+=("hpk0's MTU is '$mtu_after' after the swap, '$mtu_before' before")
        [ -n "$ports_before" ] && [ "$ports_after" = "$ports_before" ] \
            || problems+=("box2's UDP ports on the wildcard address are '$ports_after' after the swap, '$ports_before' before")
        [ "$warned_after" -gt "$warned_before" ] || problems+=("box2's log has no new warning that hpk0 was deleted behind the agent and configured again")
        { [ "$failed_after" = "$failed_before" ] && [ "$broken_after" = "$broken_before" ]; } \
            || problems+=("box2's log has $((failed_after - failed_before)) failed apply and $((broken_after - broken_before)) failed in-band socket line(s) after the swap, so the case cannot tell an index change from those")
        [ "$closed_after" -gt "$closed_before" ] || problems+=("box2's log has no new 'in-band socket and sync listener closed'")
        { [ "$bound_after" -gt "$bound_before" ] && [ "$listening_after" -gt "$listening_before" ]; } \
            || problems+=("box2's log has $((bound_after - bound_before)) new in-band and $((listening_after - listening_before)) new sync listener bind(s)")
        kill -0 "$box2_agent_pid" 2>/dev/null || problems+=("box2's agent is no longer running")
        if [ "${#problems[@]}" = 0 ]; then
            last="none"
            [[ $head_before =~ ^[0-9]+$ ]] && last="stamped $(( ${t_swap%.*} - head_before )) s before it"
            pass "case 5c (decision-log rows 130 and 135): box2's hpk0 replaced between two rebuilds by a WireGuard device of the same name (index $index_before -> $index_after): ss showed box2's UDP 8766 and TCP $sync_port on %if$index_before at once and on %hpk0 again $(since "$t_swap" "$rebound") s after the swap; box2 pinged the hub at $hub_v6 and $hub_v4 $(since "$t_swap" "$pinged") s after it, and its in-band socket heard a Head from the hub $(since "$t_swap" "$head") s after it (stamped $((head_now - ${t_swap%.*})) s after it; the last before, $last); hpk0 has MTU $mtu_after and box2 UDP $ports_after on the wildcard address, as before; box2's log has $((warned_after - warned_before)) warning(s) that hpk0 was configured again, the sockets closed ($((closed_after - closed_before))) and bound again ($((bound_after - bound_before)) and $((listening_after - listening_before))), and no failed apply"
        else
            fail "case 5c (decision-log rows 130 and 135): $(IFS=';'; echo "${problems[*]}")"
            { grep -E 'in-band|sync listener|devices|hpk0|deleted behind' "$work/box2-agent.log" || true; } | tail -n 10 | sed 's/^/      box2 agent: /'
        fi
        dns_after_relink 5c "$dns_log_before"
    fi
fi

# ----- case 5b: hpk0 deleted under box2's running agent; its gossip comes back -----
# box2's in-band socket and sync listener are bound to hpk0 (SO_BINDTODEVICE), which the kernel keeps as an
# interface index: a socket left on the index of a deleted hpk0 hears nothing of the hpk0 made again, which
# gets a new index. The case deletes box2's hpk0 under its running agent and waits for a Head from the hub
# that box2's in-band socket hears, stamped after the deletion; the status alone cannot tell, since a socket
# left on the old index still shows its address and no error. The agent's next rebuild finds no hpk0 where it
# configured one: as for a hpk0 whose index changed (case 5c, which runs before this one), it configures the
# device again, which makes it, its apply goes through, and the sockets are bound again since hpk0's index
# changed. Should that rebuild fail its apply instead ("the WireGuard device does not exist"), the failure
# closes both sockets and the retry 2 s later makes hpk0 and binds them anew; the pass line says which path
# box2's log shows. The bound is 180 s: the agent makes hpk0 again at most 62 s after the deletion (its next
# rebuild, or that and the 2 s retry) and binds the sockets then; the new hpk0 has a WireGuard session once
# traffic crosses (box2's control stream connects again, or the hub's next Head), and box2's next liveness
# read, every 10 s, lists the hub as live again; the hub's Head then comes at once if the hub saw the session
# end and start again, or else with its next periodic one, at most 60 s later, since the hub does not answer
# box2's equal Head (ISSUES #75). That is at most about 135 s, with 45 s to spare. Afterwards the status shows
# both sockets bound with no error, the log a new bind of each, the hub connects to box2's sync port again,
# and box2 still pings the hub. It runs before case 4, which kills the daemons.
if [ "$case1" != pass ]; then
    skip "case 5b: not run: needs case 1"
elif [ "$case5_heads_ok" != 1 ]; then
    skip "case 5b: not run: box2 and the hub exchanged no Head each way in case 5"
else
    # head_at: the stamp, in whole seconds, of the last Head box2's agent took from the hub, or None.
    head_at() { peer_field box2_status "$hub_id" head_received_at 2>/dev/null || echo None; }
    before_json=$(box2_status)
    in_band_before=$(json 'd["gossip"]["in_band"]["address"]' <<<"$before_json")
    sync_before=$(json 'd["gossip"]["sync"]["address"]' <<<"$before_json")
    sync_port=${sync_before##*:}
    index_before=$(hpk0_index)
    head_before=$(head_at)
    bound_before=$(box2_logged 'in-band socket bound at=')
    listening_before=$(box2_logged 'sync listener bound at=')
    failed_before=$(box2_logged 'devices not brought to the netmap')
    closed_before=$(box2_logged 'in-band socket and sync listener closed')
    warned_before=$(box2_logged 'the device was deleted behind the agent')
    dns_log_before=$(resolvectl_log box2 | wc -l)
    t_del=$EPOCHREALTIME
    box2 ip link del hpk0
    gone=$(hpk0_index)
    back="" head="" index_after="" head_now=None deadline=$((SECONDS + 180))
    while :; do
        now=$EPOCHREALTIME
        if [ -z "$back" ]; then
            index_after=$(hpk0_index)
            [ -n "$index_after" ] && back=$now
        fi
        if [ -n "$back" ]; then
            head_now=$(head_at)
            if [[ $head_now =~ ^[0-9]+$ ]] && [ "$head_now" -gt "${t_del%.*}" ]; then head=$now; break; fi
        fi
        [ "$SECONDS" -lt "$deadline" ] || break
        sleep 0.2
    done
    after_json=$(box2_status || echo '{}')
    in_band_now=$(socket_now "$after_json" in_band)
    sync_now=$(socket_now "$after_json" sync)
    bound_after=$(box2_logged 'in-band socket bound at=')
    listening_after=$(box2_logged 'sync listener bound at=')
    failed_after=$(box2_logged 'devices not brought to the netmap')
    closed_after=$(box2_logged 'in-band socket and sync listener closed')
    warned_after=$(box2_logged 'the device was deleted behind the agent')
    problems=()
    [ -n "$index_before" ] || problems+=("box2 had no hpk0 before the deletion")
    [ "$in_band_before" != None ] && [ "$sync_before" != None ] \
        || problems+=("box2's sockets were not both bound before the deletion: '$in_band_before', '$sync_before'")
    [ -z "$gone" ] || problems+=("hpk0 was still there (index $gone) after ip link del")
    if [ -z "$back" ]; then
        problems+=("hpk0 is not back 180 s after the deletion")
    elif [ "$index_after" = "$index_before" ]; then
        problems+=("hpk0 came back with its old index $index_before, so nothing here needs a new bind")
    fi
    [ -n "$head" ] || problems+=("box2's in-band socket heard no Head from the hub within 180 s of the deletion (the last stamped $head_now, the deletion at ${t_del%.*})")
    [ "$bound_after" -gt "$bound_before" ] || problems+=("box2's log has no new 'in-band socket bound' ($bound_before -> $bound_after)")
    [ "$listening_after" -gt "$listening_before" ] || problems+=("box2's log has no new 'sync listener bound' ($listening_before -> $listening_after)")
    [ "$in_band_now" = "$in_band_before None" ] || problems+=("box2's in-band socket shows '$in_band_now', not '$in_band_before None'")
    [ "$sync_now" = "$sync_before None" ] || problems+=("box2's sync listener shows '$sync_now', not '$sync_before None'")
    hub python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2).close()' \
        "$box2_v6" "$sync_port" 2>/dev/null || problems+=("the hub does not connect to box2's TCP $sync_port")
    { box2 ping -c 3 -W 2 "$hub_v4" >/dev/null 2>&1 && box2 ping -c 3 -W 2 "$hub_v6" >/dev/null 2>&1; } \
        || problems+=("box2 does not ping the hub at $hub_v4 / $hub_v6")
    kill -0 "$box2_agent_pid" 2>/dev/null || problems+=("box2's agent is no longer running")
    if [ "${#problems[@]}" = 0 ]; then
        last="none"
        [[ $head_before =~ ^[0-9]+$ ]] && last="stamped $(( ${t_del%.*} - head_before )) s before it"
        if [ "$failed_after" -gt "$failed_before" ]; then
            path="after a failed apply closed them (box2's log: $((failed_after - failed_before)) 'devices not brought to the netmap', $((closed_after - closed_before)) 'in-band socket and sync listener closed')"
        else
            path="with no failed apply: the agent's next rebuild found hpk0 gone and made it again (box2's log: $((warned_after - warned_before)) warning(s) that hpk0 was configured again, $((closed_after - closed_before)) 'in-band socket and sync listener closed')"
        fi
        pass "case 5b: box2's hpk0, deleted under its running agent, was made again as index $index_after (was $index_before) $(since "$t_del" "$back") s after the deletion; the agent bound its in-band socket ($in_band_before) and sync listener again ($((bound_after - bound_before)) and $((listening_after - listening_before)) new bind(s) in its log) $path, and the in-band socket heard a Head from the hub $(since "$t_del" "$head") s after the deletion (stamped $((head_now - ${t_del%.*})) s after it; the last before, $last); the status shows both bound with no error, the hub connects to box2's TCP $sync_port again, and box2 pings the hub at $hub_v4 and $hub_v6"
    else
        back_text=never
        [ -n "$back" ] && back_text="$(since "$t_del" "$back") s after the deletion"
        fail "case 5b: $(IFS=';'; echo "${problems[*]}") (hpk0 index $index_before -> ${index_after:-none}, back $back_text)"
        { grep -E 'in-band|sync listener|devices|hpk0' "$work/box2-agent.log" || true; } | tail -n 8 | sed 's/^/      box2 agent: /'
    fi
    dns_after_relink 5b "$dns_log_before"
fi

# ----- case 4: coordinator and hub agent killed; box2 restarts from cache -----
if [ "$case1" != pass ]; then
    skip "case 4 (M2 criterion 5): not run: needs case 1"
else
    nsenter -t "${ns[box2]}" -n ping -i 0.2 -c 40 -W 1 "$hub_v4" >"$work/ping4.out" 2>&1 &
    ping_pid=$!; pids+=("$ping_pid")
    sleep 2
    kill -9 "$hub_agent_pid" "$coord_pid"
    wait "$hub_agent_pid" "$coord_pid" 2>/dev/null || true
    if hub_status >/dev/null 2>&1 || kill -0 "$hub_agent_pid" 2>/dev/null; then
        fail "case 4a: the hub agent still answers after kill -9"
    fi
    wait "$ping_pid" || true
    loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$work/ping4.out")
    if [ "$loss" = 0 ]; then
        pass "case 4a: kill -9 of hub agent and coordinator 2 s into a 40-packet ping from box2: $(tail -n 2 "$work/ping4.out" | head -n 1)"
    else
        fail "case 4a: the box2-hub ping lost packets across kill -9: $(tail -n 2 "$work/ping4.out" | head -n 1)"
    fi
    kill -9 "$box2_agent_pid"; wait "$box2_agent_pid" 2>/dev/null || true
    box2 ip link del hpk0 2>/dev/null || true
    box2 nft delete table inet hopak 2>/dev/null || true
    if box2 ping -c 1 -W 1 "$hub_v4" >/dev/null 2>&1; then
        fail "case 4b: box2 still reaches the hub with its device deleted"
    fi
    started=$SECONDS
    start_box2_agent
    if wait_for 60 box2 ping -c 1 -W 1 "$hub_v4" && box2 ping -c 2 -W 2 "$hub_v6" >/dev/null 2>&1; then
        cache=$(box2_status | json 'd["cache"]["at_start"]')
        pass "case 4b: with coordinator and hub agent stopped, box2's agent restored the tunnel from its cache ($cache) in $((SECONDS - started)) s"
        # The names come from box2's own verified state, so they resolve with the hub down.
        if wait_for 15 answers box2 "$box2_v4" hub.mesh.internal A "rcode=0 A $hub_v4"; then
            pass "case 4c: with the hub's agent and the coordinator stopped, box2's responder answers hub.mesh.internal with $hub_v4 from its cache"
        else
            fail "case 4c: with the hub down box2's responder gave '$(box2 python3 -c "$dnsq" "$box2_v4" hub.mesh.internal A 2>&1)'"
        fi
    else
        fail "case 4b: no ping from box2 after its agent restarted from its cache"
        tail -n 10 "$work/box2-agent.log" | sed 's/^/      box2 agent: /'
    fi
fi

# ----- the criteria this rig does not cover -----
skip "M2 criterion 1, DNS part: resolvectl query of the hub's own name: systemd-resolved does not run in an unprivileged namespace, and the real resolvectl would reach the host's; the agents' calls went to a stand-in (case D2), and the responders were asked directly (case D1)"
skip "M2 criterion 6: hub Wi-Fi off for 10 minutes: no Wi-Fi in a namespace rig"

if grep -q 'panicked' "$work"/*.log 2>/dev/null; then fail "a daemon panicked"; fi
echo "$failures failure(s)"
[ "$failures" = 0 ]
