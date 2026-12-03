#!/usr/bin/env bash
# The internet exit (DESIGN.md sections 8.3, 9.1 and 9.2, decision-log row 138), end to end and without real
# root: the real agent and coordinator, and two stand-ins for the stock WireGuard app.
#
# Like tests/m2-netns.sh, the script re-runs itself inside `unshare -Urn`, once per variant:
#
#   A  forwarding zeroed in the hub's namespace before any interface exists, so the agent turns the uplink's
#      IPv4 flag on and owns it: the flag, the ownership record and table inet wgmesh-exit appear with the
#      grant and go away with `wgmesh admin device exit phone off`;
#   B  forwarding on as inherited from the host (written to 1 again, so the variant does not depend on the
#      host): the agent finds the flag on and uses it, writes and clears nothing, and loads no exit table.
#
# The outer namespace is a switch with two bridges. Six nested `unshare -n` namespaces hang off it:
#
#     br-wan  192.0.2.0/24     hub eth0 .1, phone eth0 .3, plain eth0 .4 (the devices' side)
#     br-home 10.77.0.0/24     hub up0 .2, router lan0 .254, nas eth0 .20, and 2001:db8:77::/64:
#                              the hub's RFC 1918 uplink subnet, with the hub's default routes via the router
#     router - inet (a veth)   router rwan 203.0.113.254, inet i0 203.0.113.80 and .53, 2001:db8:ff::/64
#
#     hub    wgmeshd and wgmesh-coord (`admin init`): hub, gateway and coordinator
#     phone  the `stock-phone` example with the profile of device `phone`, granted the exit
#     plain  the same with device `phone-plain`, not granted, whose AllowedIPs gain 0.0.0.0/0 and ::/0 to
#            stand in for a device that sends everything to the hub without a grant
#     router forwards between br-home and inet, no NAT; its public face 203.0.113.254 has a listener
#     nas    a private host on the uplink subnet, with a listener
#     inet   the far side: TCP listeners on both families, a UDP responder on 53 that answers with the peer
#
# Neither router nor inet has a route to the mesh (checked with `ip route get`), so a packet that left the hub
# with a mesh source could not be answered. The router, inet and nas count what arrives, per destination port
# and source class (the hub's uplink address 10.77.0.2, the mesh range 100.64.0.0/10, any), in probe tables at
# prerouting priority -300; the hub counts what arrives from wgm-gw0 per port the same way, so that a zero at
# the far side is not just a dead tunnel. Each case has a destination port of its own. Every veth has the same
# MTU at both ends (1500); wgm-gw0 and the devices' wgm0 have the profile's 1280.
#
# Checks, in each variant: the setup (forwarding as the variant wants it, no mesh route at router and inet,
# both 11-line profiles, the table without exit lines); the grant (the exit lines in inet wgmesh, the uplink
# flag, owned or found on, the record and the exit table, forwarding.wanted unchanged); the flagged device
# reaching the hub's own mesh addresses (v4 and v6, before and after the blocked cases); NAT (TCP and UDP at
# the far side from the hub's uplink address, nothing from the mesh range); the unflagged device blocked; the
# private host refused within 1 s with nothing arriving; the router's public face, reachable, printed as the
# KNOWN LIMIT of ISSUES #82 and not counted as a pass; the MSS (tests/exit-sniff.py on inet's veth and on the
# phone's wgm0: 1240 both ways); IPv6 to a non-mesh address refused within 1 s; with nf_conntrack_tcp_loose=0,
# a bare ACK from the flagged device leaves no packet with a mesh source; idle applies after the grant rewrite
# nothing (the handles of both tables and the agent's host_changed count stay while two applies run); `wgmesh
# doctor` run as root in the hub's namespace prints exactly the variant's exit lines of DESIGN.md section 9.2,
# in order, and no other exit line (a stub `ufw` that reports "inactive" stands first on its PATH, so the
# host's ufw is not run and its output does not depend on the host); and `device exit phone off`, after which
# the table is T0 again, status names no uplink found on, and the flagged device reaches nothing outside. Variant A also loads table inet wgmesh-exit for the switch's bridge br-home as the
# uplink and checks that IPv4 bridged across it passes under br_netfilter; a SKIP where br_netfilter is not
# loaded.
#
# A precheck loads nft text in throwaway nested namespaces, in two steps. First the rig's own tables: the probe
# tables and features.nft, which uses each construct the exit's text needs (masquerade in a nat chain, the MSS
# clamp to the route's MTU, ct state invalid/untracked, an interval set, admin-prohibited in both families,
# the ICMP output accepts, the exit table's drop by interface); if nft refuses one, this host's kernel or nft
# lacks something, and the variant prints SKIP with nft's error. Then the generator's text: the pinned snapshot
# crates/wgmesh-host/tests/snapshots/hub-exit.nft (WGMESH_BLESS rewrites it, and tests/filter.rs compares text
# only) and table inet wgmesh-exit with one uplink and with two. nft refusing one of those is a FAIL, with
# nft's error, and the variant stops with exit status 1. The modules nf_nat, nft_masq, nft_reject_inet,
# nf_conntrack and wireguard must be loaded already: no module is loaded from inside a user namespace.
#
# Needs: what tests/m2-netns.sh needs (util-linux `unshare` and `nsenter`, iproute2 `ip` with bridge support,
# nftables `nft`, iputils `ping`, python3, unprivileged user namespaces). Builds the release binaries first,
# outside the namespace, which has no network. The work directory is under target/exit-netns (EXIT_NETNS_DIR
# overrides it).
#
# Usage: tests/exit-netns.sh               prints one PASS, FAIL, SKIP or LIMIT line per check, prefixed with
#                                          the variant; exit status 1 on any FAIL.
#        VARIANTS=A tests/exit-netns.sh    runs one variant.
#        KEEP=1 tests/exit-netns.sh        keeps the work directories with the logs.
#        NOBUILD=1 tests/exit-netns.sh     uses target/release as it is, without building.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)

if [ "${WGMESH_EXIT_INSIDE:-}" != 1 ]; then
    cd "$repo"
    if [ "${NOBUILD:-}" != 1 ]; then
        echo "building the release binaries..."
        cargo build --release --quiet -p wgmeshd -p wgmesh -p wgmesh-coord --bins
        cargo build --release --quiet -p wgmeshd --example stock-phone
    fi
    export WGMESH_EXIT_INSIDE=1 WGMESH_EXIT_BIN="$repo/target/release"
    status=0
    for variant in ${VARIANTS:-A B}; do
        case $variant in
            A | B) ;;
            *) echo "exit-netns: unknown variant $variant (A or B)" >&2; exit 2 ;;
        esac
        WGMESH_EXIT_VARIANT=$variant unshare -Urn "$0" "$@" || status=1
    done
    exit "$status"
fi

variant=$WGMESH_EXIT_VARIANT
bin=$WGMESH_EXIT_BIN
for tool in "$bin/wgmeshd" "$bin/wgmesh" "$bin/wgmesh-coord" "$bin/examples/stock-phone"; do
    [ -x "$tool" ] || { echo "missing $tool" >&2; exit 2; }
done

# Refuse to run anywhere but in a fresh network namespace that holds loopback alone.
if [ "$(id -u)" != 0 ] || [ "$(ip -o link show | wc -l)" != 1 ]; then
    echo "exit-netns: not inside a fresh unshare -Urn namespace; refusing" >&2
    exit 2
fi

failures=0
pass() { echo "PASS  $variant: $*"; }
fail() { echo "FAIL  $variant: $*"; failures=$((failures + 1)); }
skip() { echo "SKIP  $variant: $*"; }
limit() { echo "LIMIT $variant: $*"; }
note() { echo "      $*"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

wait_for() { # wait_for <seconds> <command...>
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.1
    done
}

# ----- precheck: the modules, and every new nft construct in a throwaway namespace -----
for module in nf_nat nft_masq nft_reject_inet nf_conntrack wireguard; do
    if [ ! -d "/sys/module/$module" ]; then
        skip "the whole variant: module $module is not loaded, and no module is loaded from inside a user namespace (modprobe $module as root first)"
        exit 0
    fi
done

umask 077
work_root=${EXIT_NETNS_DIR:-$repo/target/exit-netns}
mkdir -p "$work_root"
work=$(mktemp -d "$work_root/$variant.XXXXXX")
# A unix socket path holds at most 107 bytes; the longest one here is $work/hub/coord-run/admin.sock.
if [ "${#work}" -gt 70 ]; then
    echo "exit-netns: work directory $work is too long for unix socket paths; set a shorter EXIT_NETNS_DIR" >&2
    rm -rf "$work"; exit 2
fi
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill -9 "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ "${KEEP:-}" = 1 ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

# The destination ports, one per case: 53 UDP to the profile's resolver, 8001 NAT, 8002 the unflagged device,
# 8003 the private host, 8004 the router's public face, 8005 the MSS, 8006 IPv6, 8008 the bare ACK, 8009 after
# the grant ends.
ports=(53 8001 8002 8003 8004 8005 8006 8008 8009)
probe_table() { # probe_table <in-interface or "">: the rig's counting table, one rule per port and source class
    local iif=$1 port match=""
    [ -n "$iif" ] && match="iifname \"$iif\" "
    echo 'table inet probe {'
    echo '    chain pre {'
    echo '        type filter hook prerouting priority -300; policy accept;'
    for port in "${ports[@]}"; do
        echo "        ${match}meta l4proto { tcp, udp } th dport $port ip saddr 10.77.0.2 counter comment \"$port hub\""
        echo "        ${match}meta l4proto { tcp, udp } th dport $port ip saddr 100.64.0.0/10 counter comment \"$port mesh\""
        echo "        ${match}meta l4proto { tcp, udp } th dport $port counter comment \"$port any\""
    done
    echo '    }'
    echo '}'
}
probe_table "" >"$work/probe.nft"
probe_table wgm-gw0 >"$work/probe-hub.nft"
# Table inet wgmesh-exit as wgmesh-host's exit_table_text writes it, for the uplinks given in rising order:
# one rule each, which drops IPv4 entering that uplink unless it leaves on wgm-gw0 or on the same uplink, the
# pair in the order of its bytes as nft lists it.
exit_rule() { # exit_rule <uplink>
    local pair
    pair=$(printf '"%s"\n' "$1" wgm-gw0 | LC_ALL=C sort | paste -sd, - | sed 's/,/, /')
    printf 'meta nfproto ipv4 iifname "%s" oifname != { %s } drop' "$1" "$pair"
}
exit_table() { # exit_table <uplink>...
    local uplink
    printf 'table inet wgmesh-exit\ndelete table inet wgmesh-exit\ntable inet wgmesh-exit {\n'
    printf '\tchain forward {\n\t\ttype filter hook forward priority filter - 10; policy accept;\n'
    for uplink in "$@"; do printf '\t\t%s\n' "$(exit_rule "$uplink")"; done
    printf '\t}\n}\n'
}
exit_table up0 >"$work/exit-one.nft"
exit_table up0 up1 >"$work/exit-two.nft"
# The rig's own table with each construct the exit's text needs, at made-up addresses: whether this host's
# kernel and nft can load the exit at all, whatever the generator writes. A kernel error names no construct
# (a jump to a missing chain and a missing expression module both read "Could not process rule: No such file
# or directory"), so the precheck tells the host from the text by which file nft refuses, not by its words.
cat >"$work/features.nft" <<'EOF'
table inet probe-features {
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname "wgm-gw0" oifname != { "wgm0", "wgm-gw0" } ip saddr 100.64.0.20 tcp flags syn tcp option maxseg size set rt mtu
		ct state established ct direction reply accept
		iifname "wgm-gw0" ip saddr 100.64.0.20 ct state { invalid, untracked } drop
		iifname "wgm-gw0" ip saddr 100.64.0.20 ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 192.168.0.0/16 } accept
		iifname "wgm-gw0" ip saddr 100.64.0.20 reject with icmp admin-prohibited
		iifname "wgm-gw0" ip6 saddr 2001:db8::20 reject with icmpv6 admin-prohibited
		meta nfproto ipv4 iifname "up0" oifname != { "up0", "wgm-gw0" } drop
	}
	chain output {
		type filter hook output priority filter - 10; policy accept;
		oifname "wgm-gw0" ip daddr 100.64.0.20 icmp type { destination-unreachable, time-exceeded } accept
		oifname "wgm-gw0" ip6 daddr 2001:db8::20 icmpv6 type destination-unreachable accept
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname "wgm-gw0" oifname != { "wgm0", "wgm-gw0" } ip saddr 100.64.0.20 masquerade
	}
}
EOF
nft_load() { # nft_load <file>...: loads the files in turn in a throwaway nested namespace; prints the first refused
    unshare -n bash -c '
        for file in "$@"; do
            if ! out=$(nft -f "$file" 2>&1); then echo "$file: $(head -n 3 <<<"$out" | tr -s "\n " "  ")"; exit 1; fi
        done' nft_load "$@"
}
snapshot=$repo/crates/wgmesh-host/tests/snapshots/hub-exit.nft
precheck_error=$(nft_load "$work/probe.nft" "$work/probe-hub.nft" "$work/features.nft") || {
    skip "the whole variant: this host's kernel or nft refuses one of the rig's own tables (the probe tables, or features.nft with each construct the exit needs) in a nested namespace: $precheck_error"
    exit 0
}
precheck_error=$(nft_load "$snapshot" "$work/exit-one.nft" "$work/exit-two.nft") || {
    fail "precheck: nft refuses the exit's text in a nested namespace, although it loads each construct the exit needs in the rig's own features.nft: $precheck_error"
    exit 1
}
pass "precheck: the probe tables and the rig's features.nft load in a throwaway namespace, and so do the pinned exit snapshot (masquerade, maxseg, admin-prohibited both families, ct state invalid/untracked, the blocked interval set, the ICMP output accepts) and table inet wgmesh-exit with one and two uplinks"

# ----- small programs the namespaces run -----
cat >"$work/serve.py" <<'EOF'
# serve.py LOG SPEC...: SPEC is tcp,ADDR,PORT or udp,ADDR,PORT. Every TCP connection and UDP datagram is
# logged as "<proto> <port> <peer>" and answered with "peer=<peer>".
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
lock = threading.Lock()
def peer(a):
    return a[0][7:] if a[0].startswith("::ffff:") else a[0]
def record(proto, port, who):
    with lock:
        log.write(f"{proto} {port} {who}\n")
def tcp(addr, port):
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(family); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6 and addr == "::":
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((addr, port)); s.listen(64)
    while True:
        c, a = s.accept()
        record("tcp", port, peer(a))
        try:
            c.sendall(f"peer={peer(a)}\n".encode())
        except OSError:
            pass
        c.close()
def udp(addr, port):
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM); s.bind((addr, port))
    while True:
        data, a = s.recvfrom(2048)
        record("udp", port, peer(a))
        s.sendto(f"peer={peer(a)}\n".encode(), a)
for spec in sys.argv[2:]:
    proto, addr, port = spec.split(",")
    threading.Thread(target=tcp if proto == "tcp" else udp, args=(addr, int(port)), daemon=True).start()
threading.Event().wait()
EOF
cat >"$work/conn.py" <<'EOF'
# conn.py tcp|udp HOST PORT [TIMEOUT]: prints "ok <reply>", "error <errno name>" or "timeout", then the
# seconds it took; exits 0, 1 or 2.
import errno, socket, sys, time
proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 3.0
family = socket.AF_INET6 if ":" in host else socket.AF_INET
start = time.monotonic()
def done(code, text):
    print(f"{text} {time.monotonic() - start:.3f}s")
    sys.exit(code)
try:
    s = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.connect((host, port))
    if proto == "udp":
        s.send(b"query")
    data = s.recv(200)
    done(0, "ok " + data.decode(errors="replace").strip())
except socket.timeout:
    done(2, "timeout")
except OSError as e:
    done(1, "error " + errno.errorcode.get(e.errno, str(e.errno)))
EOF
cat >"$work/ack.py" <<'EOF'
# ack.py SRC DST PORT COUNT: sends COUNT bare TCP ACKs (no SYN, no connection) from SRC to DST:PORT.
import socket, struct, sys, time
src, dst, port, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF
header = struct.pack("!HHIIBBHHH", 40008, port, 1000, 2000, 5 << 4, 0x10, 8192, 0, 0)
pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(header))
header = header[:16] + struct.pack("!H", checksum(pseudo + header)) + header[18:]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
s.bind((src, 0))
for _ in range(count):
    s.sendto(header, (dst, 0))
    time.sleep(0.1)
EOF
mkdir -p "$work/stub"
printf '#!/bin/sh\necho "Status: inactive"\n' >"$work/stub/ufw"
chmod 755 "$work/stub/ufw"

# ----- the switch and the six namespaces -----
printf 'a passphrase for the namespace test\n' >"$work/passphrase"
mkdir -p "$work/hub/state" "$work/hub/run" "$work/hub/coord-state" "$work/hub/coord-run" "$work/hub/admin"
hub_paths=(--agent-socket "$work/hub/run/agent.sock" --coord-socket "$work/hub/coord-run/admin.sock"
    --admin-dir "$work/hub/admin")

ip link set lo up
for bridge in br-wan br-home; do
    ip link add "$bridge" type bridge
    ip link set "$bridge" up
done
declare -A ns
for node in hub phone plain router nas inet; do
    unshare -n sleep infinity &
    ns[$node]=$!; pids+=("$!")
    wait_for 5 test -e "/proc/${ns[$node]}/ns/net"
done
sleep 0.2
# Foreground use only: every background start below calls nsenter itself, so that $! names the program.
on() { local node=$1; shift; nsenter -t "${ns[$node]}" -n "$@"; }
hub() { on hub "$@"; }
phone() { on phone "$@"; }
plain() { on plain "$@"; }
for node in hub phone plain router nas inet; do on "$node" ip link set lo up; done

# The hub's forwarding, before any interface but lo exists: the namespace inherits the host's IPv4 settings.
inherited=$(hub cat /proc/sys/net/ipv4/ip_forward)
if [ "$variant" = A ]; then
    hub sysctl -qw net.ipv4.conf.all.forwarding=0 net.ipv4.conf.default.forwarding=0
else
    hub sysctl -qw net.ipv4.conf.all.forwarding=1 net.ipv4.conf.default.forwarding=1
fi

leg() { # leg <node> <bridge> <name in node>: a veth from the bridge into the node's namespace
    local node=$1 bridge=$2 name=$3 port
    port="${bridge#br-}-$node"
    ip link add "$port" type veth peer name "$name" netns "${ns[$node]}"
    ip link set "$port" master "$bridge"
    ip link set "$port" up
    on "$node" ip link set "$name" up
}
leg hub br-wan eth0
leg phone br-wan eth0
leg plain br-wan eth0
leg hub br-home up0
leg router br-home lan0
leg nas br-home eth0
on router ip link add rwan type veth peer name i0 netns "${ns[inet]}"
on router ip link set rwan up
on inet ip link set i0 up

hub ip addr add 192.0.2.1/24 dev eth0
phone ip addr add 192.0.2.3/24 dev eth0
plain ip addr add 192.0.2.4/24 dev eth0
hub ip addr add 10.77.0.2/24 dev up0
hub ip -6 addr add 2001:db8:77::2/64 dev up0 nodad
hub ip route add default via 10.77.0.254 dev up0
hub ip -6 route add default via 2001:db8:77::fe dev up0
on router ip addr add 10.77.0.254/24 dev lan0
on router ip -6 addr add 2001:db8:77::fe/64 dev lan0 nodad
on router ip addr add 203.0.113.254/24 dev rwan
on router ip -6 addr add 2001:db8:ff::fe/64 dev rwan nodad
on router sysctl -qw net.ipv4.conf.all.forwarding=1 net.ipv6.conf.all.forwarding=1
on nas ip addr add 10.77.0.20/24 dev eth0
on inet ip addr add 203.0.113.80/24 dev i0
on inet ip addr add 203.0.113.53/24 dev i0
on inet ip -6 addr add 2001:db8:ff::80/64 dev i0 nodad
on inet ip route add 10.77.0.0/24 via 203.0.113.254
on inet ip -6 route add 2001:db8:77::/64 via 2001:db8:ff::fe

for node in router inet nas; do on "$node" nft -f "$work/probe.nft"; done
hub nft -f "$work/probe-hub.nft"
# count <node> <port> <hub|mesh|any|gw>: packets counted by the probe table of <node>.
count() {
    local node=$1 port=$2 class=$3 comment
    comment="$port $class"
    [ "$class" = gw ] && comment="$port any"
    { on "$node" nft list chain inet probe pre | grep -F "comment \"$comment\"" | grep -oE 'packets [0-9]+' \
        | awk '{print $2}' | head -n 1; } || true
}

nsenter -t "${ns[inet]}" -n python3 "$work/serve.py" "$work/inet.log" \
    tcp,203.0.113.80,8001 tcp,203.0.113.80,8002 tcp,203.0.113.80,8005 tcp,2001:db8:ff::80,8006 \
    tcp,203.0.113.80,8009 udp,203.0.113.53,53 >>"$work/serve.err" 2>&1 &
pids+=("$!")
nsenter -t "${ns[router]}" -n python3 "$work/serve.py" "$work/router.log" tcp,203.0.113.254,8004 \
    >>"$work/serve.err" 2>&1 &
pids+=("$!")
nsenter -t "${ns[nas]}" -n python3 "$work/serve.py" "$work/nas.log" tcp,10.77.0.20,8003 >>"$work/serve.err" 2>&1 &
pids+=("$!")
nsenter -t "${ns[hub]}" -n python3 "$work/serve.py" "$work/hub.log" tcp,::,8007 >>"$work/serve.err" 2>&1 &
pids+=("$!")
logged() { grep -c "^$1 $2 " "$work/$3.log" 2>/dev/null || true; } # logged <proto> <port> <node>

# ----- setup checks -----
veth_mtus() { # every veth's MTU at both ends, "name@node=mtu" pairs that differ
    local node pairs=()
    for port in wan-hub wan-phone wan-plain home-hub home-router home-nas; do
        node=${port#*-}
        local name=eth0
        [ "$port" = home-hub ] && name=up0
        [ "$port" = home-router ] && name=lan0
        local outer inner
        outer=$(ip -o link show dev "$port" | grep -oE 'mtu [0-9]+')
        inner=$(on "$node" ip -o link show dev "$name" | grep -oE 'mtu [0-9]+')
        [ "$outer" = "$inner" ] || pairs+=("$port $outer / $node:$name $inner")
    done
    local a b
    a=$(on router ip -o link show dev rwan | grep -oE 'mtu [0-9]+')
    b=$(on inet ip -o link show dev i0 | grep -oE 'mtu [0-9]+')
    [ "$a" = "$b" ] || pairs+=("router:rwan $a / inet:i0 $b")
    echo "${pairs[*]:-}"
}
mtu_diff=$(veth_mtus)
if [ -z "$mtu_diff" ]; then
    pass "setup: every veth has the same MTU at both ends ($(hub ip -o link show dev up0 | grep -oE 'mtu [0-9]+'))"
else
    fail "setup: veth ends with different MTUs: $mtu_diff"
fi
wait_for 10 hub ping -6 -c 1 -W 1 2001:db8:ff::80 || true
if hub ping -c 1 -W 2 203.0.113.80 >/dev/null 2>&1 && hub ping -6 -c 1 -W 2 2001:db8:ff::80 >/dev/null 2>&1 \
    && hub ping -c 1 -W 2 10.77.0.20 >/dev/null 2>&1 && phone ping -c 1 -W 2 192.0.2.1 >/dev/null 2>&1 \
    && plain ping -c 1 -W 2 192.0.2.1 >/dev/null 2>&1; then
    pass "setup: the hub reaches inet (203.0.113.80, 2001:db8:ff::80) through the router and the nas; both devices reach the hub on br-wan"
else
    fail "setup: the topology does not carry pings"
fi

fwd() { hub cat "/proc/sys/net/ipv4/$1" 2>/dev/null || echo "?"; } # fwd ip_forward | conf/<if>/forwarding
uplink_flag() { fwd conf/up0/forwarding; }
f0=$(uplink_flag)
setup_fwd="ip_forward=$(fwd ip_forward), all=$(fwd conf/all/forwarding), default=$(fwd conf/default/forwarding), up0=$f0"
if [ "$variant" = A ]; then
    if [ "$setup_fwd" = "ip_forward=0, all=0, default=0, up0=0" ]; then
        pass "setup: the hub's IPv4 forwarding zeroed before its interfaces existed (inherited ip_forward was $inherited): $setup_fwd"
    else
        fail "setup: the hub's forwarding is not off: $setup_fwd"
    fi
else
    if [ "$setup_fwd" = "ip_forward=1, all=1, default=1, up0=1" ]; then
        pass "setup: the hub's IPv4 forwarding on, as inherited (the host's ip_forward was $inherited): $setup_fwd"
    else
        fail "setup: the hub's forwarding is not on: $setup_fwd"
    fi
fi

# ----- a bridge uplink under br_netfilter (variant A) -----
# A hub whose uplink is a bridge, such as br0 with its network card and the taps of virtual machines
# enslaved: with br_netfilter loaded and bridge-nf-call-iptables at 1, the kernel hands IPv4 bridged between
# its ports to the forward hook with the bridge as both interfaces, whatever the bridge's forwarding flag.
# The outer namespace's br-home stands for that bridge, with the nas and the router on two of its ports; it
# gets table inet wgmesh-exit for uplink br-home. The exit table must pass what crosses the bridge, and the
# rule without the uplink in its set, the text before 2026-12-02, must drop it, which shows that br_netfilter
# judged the frames at all. br_netfilter cannot be loaded from inside a user namespace.
if [ "$variant" = A ]; then
    nf_call=/proc/sys/net/bridge/bridge-nf-call-iptables
    bridged() { on nas ping -c 1 -W 1 10.77.0.254 >/dev/null 2>&1; }
    old_exit() {
        printf 'table inet wgmesh-exit\ndelete table inet wgmesh-exit\ntable inet wgmesh-exit {\n'
        printf '\tchain forward {\n\t\ttype filter hook forward priority filter - 10; policy accept;\n'
        printf '\t\tmeta nfproto ipv4 iifname "br-home" oifname != "wgm-gw0" drop\n\t}\n}\n'
    }
    if [ ! -e "$nf_call" ]; then
        skip "bridge uplink: br_netfilter is not loaded ($nf_call is missing), so no bridged frame meets a forward chain; modprobe br_netfilter as root on the host to run this case"
    elif [ "$(cat "$nf_call")" != 1 ]; then
        skip "bridge uplink: $nf_call reads $(cat "$nf_call") in the rig's namespace, so bridged IPv4 meets no forward chain"
    elif ! bridged; then
        fail "bridge uplink: the nas does not reach the router across br-home even without an exit table"
    else
        exit_table br-home >"$work/exit-bridge.nft"
        old_exit >"$work/exit-bridge-old.nft"
        old="not loaded" new="not loaded"
        if nft -f "$work/exit-bridge-old.nft"; then if bridged; then old=passed; else old=dropped; fi; fi
        if nft -f "$work/exit-bridge.nft"; then if bridged; then new=passed; else new=dropped; fi; fi
        nft delete table inet wgmesh-exit 2>/dev/null || true
        if [ "$old" = dropped ] && [ "$new" = passed ]; then
            pass "bridge uplink: with br_netfilter, IPv4 bridged across br-home between the nas and the router passes table inet wgmesh-exit for uplink br-home ($(exit_rule br-home)); the rule without br-home in its set drops it"
        elif [ "$old" = passed ] && [ "$new" = passed ]; then
            skip "bridge uplink: bridged IPv4 passed even the rule without br-home in its set, so br_netfilter did not hand it to the forward hook here and the case shows nothing"
        else
            fail "bridge uplink: IPv4 bridged across br-home with the exit table for uplink br-home: $new; with the old rule: $old"
        fi
    fi
fi

# ----- the hub: coordinator, agent, mesh and two devices -----
hub_cli() { hub "$bin/wgmesh" "${hub_paths[@]}" "$@"; }
hub_status() { hub_cli status --json; }
rm -f "$work/hub/coord-run/admin.sock" "$work/hub/coord-run/agent.sock" "$work/hub/run/agent.sock"
nsenter -t "${ns[hub]}" -n "$bin/wgmesh-coord" --state-dir "$work/hub/coord-state" \
    --runtime-dir "$work/hub/coord-run" --admin-group none --agent-uid 0 >>"$work/coord.log" 2>&1 &
pids+=("$!")
wait_for 10 test -S "$work/hub/coord-run/admin.sock"
nsenter -t "${ns[hub]}" -n "$bin/wgmeshd" --state-dir "$work/hub/state" --runtime-dir "$work/hub/run" \
    --coord-socket "$work/hub/coord-run/agent.sock" >>"$work/hub-agent.log" 2>&1 &
hub_agent_pid=$!; pids+=("$hub_agent_pid")
wait_for 10 hub_status
hub_cli admin init --name hub --endpoint 192.0.2.1 --passphrase-file "$work/passphrase" >"$work/init.out"
profile() { sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$1"; }
hub_cli admin device add phone-plain --passphrase-file "$work/passphrase" >"$work/plain-add.out"
hub_cli admin device add phone --passphrase-file "$work/passphrase" >"$work/phone-add.out"
profile "$work/plain-add.out" >"$work/plain.conf"
profile "$work/phone-add.out" >"$work/phone.conf"
lines_plain=$(wc -l <"$work/plain.conf") lines_phone=$(wc -l <"$work/phone.conf")
if [ "$lines_plain" = 11 ] && [ "$lines_phone" = 11 ] && ! grep -q '^DNS' "$work/phone.conf"; then
    pass "setup: device add printed 11-line profiles for phone-plain and phone, without DNS"
else
    fail "setup: the profiles have $lines_plain and $lines_phone lines"
fi

installed() { hub_status | json 'all(s["installed"] for s in d["spokes"]) and len(d["spokes"]) == 2' | grep -qx True; }
wait_for 10 installed || fail "setup: the hub's agent did not install both devices"
hub_json=$(hub_status)
phone_v4=$(sed -n 's/^Address = \([0-9.]*\)\/32, .*/\1/p' "$work/phone.conf")
phone_v6=$(sed -n 's/^Address = .*, \(.*\)\/128$/\1/p' "$work/phone.conf")
plain_v4=$(sed -n 's/^Address = \([0-9.]*\)\/32, .*/\1/p' "$work/plain.conf")
hub_id=$(json 'd["node"]["node_id"]' <<<"$hub_json")
read -r hub_v4 hub_v6 < <(python3 -c '
import hashlib, ipaddress, json, sys
d = json.loads(sys.argv[1]); n = int(sys.argv[2])
v4 = ipaddress.IPv4Network(d["roster"]["mesh4"]).network_address + n
ula = b"\xfd" + hashlib.sha256(bytes.fromhex(d["node"]["mesh_id"])).digest()[:5]
print(v4, ipaddress.IPv6Address(ula + bytes(8) + n.to_bytes(2, "big")))' "$hub_json" "$hub_id")
note "hub $hub_v4 $hub_v6; phone $phone_v4 $phone_v6; phone-plain $plain_v4"

no_route=()
for node in router inet; do
    for address in "$phone_v4" "$plain_v4" "$hub_v4"; do
        if on "$node" ip route get "$address" >/dev/null 2>&1; then no_route+=("$node routes $address"); fi
    done
    if on "$node" ip -6 route get "$phone_v6" >/dev/null 2>&1; then no_route+=("$node routes $phone_v6"); fi
done
if [ "${#no_route[@]}" = 0 ]; then
    pass "setup: neither router nor inet has a route to the mesh (ip route get $phone_v4, $plain_v4, $hub_v4 and $phone_v6 fail there)"
else
    fail "setup: a mesh route outside the hub: ${no_route[*]}"
fi

table_text() { hub nft list table inet wgmesh | sed -E 's/ expires [0-9a-z.]+//g'; }
table_handle() { { hub nft -a list table "$1" 2>/dev/null | sed -n '1s/.*# handle \([0-9]*\).*/\1/p'; } || true; }
t0=$(table_text)
w0=$(hub_status | json 'json.dumps(d["forwarding"]["wanted"])')
if grep -qE 'type nat|masquerade|maxseg|admin-prohibited' <<<"$t0"; then
    fail "setup: table inet wgmesh has exit lines before any grant"
else
    pass "setup: T0, table inet wgmesh before the grant, has no nat chain, masquerade, maxseg or admin-prohibited; up0's flag reads $(uplink_flag)"
fi

# ----- the grant -----
grant_deadline=$((SECONDS + 20))
until hub_cli admin device exit phone on --dns 203.0.113.53 --passphrase-file "$work/passphrase" \
    >"$work/grant.out" 2>"$work/grant.err"; do
    if [ "$SECONDS" -ge "$grant_deadline" ]; then
        fail "grant: wgmesh admin device exit phone on: $(tr '\n' ' ' <"$work/grant.err")"
        break
    fi
    sleep 1
done
dns_line=$(sed -n 's/^  in \[Interface\]: *\(DNS = .*\)$/\1/p' "$work/grant.out")
allowed_line=$(sed -n 's/^  in \[Peer\]: *\(AllowedIPs = .*\)$/\1/p' "$work/grant.out")
note "grant: $(grep -m 1 'internet exit on' "$work/grant.out" || echo '?'); lines to set: $dns_line | $allowed_line"
# The device's profile, changed by the two printed lines as the owner would in the app.
awk -v dns="$dns_line" -v allowed="$allowed_line" '
    /^AllowedIPs = / { print allowed; next }
    { print }
    /^Address = / { print dns }' "$work/phone.conf" >"$work/phone-exit.conf"
if [ "$(wc -l <"$work/phone-exit.conf")" = 12 ] && [ "$dns_line" = "DNS = 203.0.113.53" ] \
    && grep -qE '^AllowedIPs = .*, 0\.0\.0\.0/0, ::/0$' "$work/phone-exit.conf"; then
    pass "grant: device exit phone on printed the two lines; the phone's profile becomes 12 lines with $dns_line and the /0s after the mesh prefixes"
else
    fail "grant: unexpected lines to set: '$dns_line' '$allowed_line'"
fi

applied() {
    hub_status | json '[s["name"] for s in d["exit"]["spokes"]] == ["phone"] and d["exit"]["uplinks"] == ["up0"] and d["exit"]["flags"] is not None and d["exit"]["flags"]["'"$1"'"] == ["up0"]' \
        | grep -qx True
}
if [ "$variant" = A ]; then want_list=owned; else want_list=found_on; fi
if ! wait_for 10 applied "$want_list"; then
    fail "grant: within 10 s the status does not list phone as an exit device with up0 $want_list: $(hub_status | json 'json.dumps(d["exit"])')"
fi
sleep 1
exit_json=$(hub_status | json 'json.dumps(d["exit"])')
note "status exit: $exit_json"
t1=$(table_text)
missing=()
grep -qF "iifname \"wgm-gw0\" oifname != { \"wgm-gw0\", \"wgm0\" } ip saddr $phone_v4 masquerade" <<<"$t1" || missing+=(masquerade)
[ "$(grep -c 'tcp option maxseg size set rt mtu' <<<"$t1")" = 2 ] || missing+=("two maxseg lines")
grep -qF "ip saddr $phone_v4 ct state { invalid, untracked } drop" <<<"$t1" || missing+=("ct state drop")
grep -qF "ip saddr $phone_v4 reject with icmp admin-prohibited" <<<"$t1" || missing+=("icmp reject")
grep -qE "ip6 saddr $phone_v6 reject with icmpv6 (type )?admin-prohibited" <<<"$t1" || missing+=("icmpv6 reject")
grep -qF "oifname \"wgm-gw0\" ip daddr $phone_v4 icmp type { destination-unreachable, time-exceeded } accept" <<<"$t1" \
    || missing+=("output icmp accept")
grep -qE "ip saddr $plain_v4 (masquerade|.*reject)" <<<"$t1" && missing+=("phone-plain has exit lines")
w1=$(hub_status | json 'json.dumps(d["forwarding"]["wanted"])')
[ "$w1" = "$w0" ] || missing+=("forwarding.wanted changed: $w0 -> $w1")
if [ "${#missing[@]}" = 0 ]; then
    pass "grant: table inet wgmesh gained the exit lines for $phone_v4 alone (masquerade with iifname wgm-gw0, both clamps, the invalid/untracked drop, both rejects, the ICMP output accepts); forwarding.wanted is unchanged ($w0)"
else
    fail "grant: table inet wgmesh: ${missing[*]}"
fi

up0_index=$(hub ip -o link show dev up0 | cut -d: -f1)
record=$work/hub/state/uplink-forwarding
record_has_up0() { [ -f "$record" ] && grep -qx "up0 $up0_index" "$record"; }
# The record's flag lines, without its first line: the boot id identifies this boot, so it is not printed.
record_flags() {
    if [ -f "$record" ]; then
        echo "boot id line and flags: [$(sed 1d "$record" | tr '\n' ',' | sed 's/,$//')]"
    else
        echo "no record file"
    fi
}
exit_table_present() { hub nft list table inet wgmesh-exit >/dev/null 2>&1; }
flags_now="ip_forward=$(fwd ip_forward), all=$(fwd conf/all/forwarding), default=$(fwd conf/default/forwarding), up0=$(uplink_flag)"
owned=$(json 'json.dumps(d["flags"]["owned"]) + " " + json.dumps(d["flags"]["found_on"]) + " " + json.dumps(d["flags"]["faults"]) + " " + str(d["flags"]["exit_table"])' <<<"$exit_json")
if [ "$variant" = A ]; then
    exit_text=$(hub nft list table inet wgmesh-exit 2>&1 || true)
    if [ "$flags_now" = "ip_forward=0, all=0, default=0, up0=1" ] && record_has_up0 \
        && grep -qF "$(exit_rule up0)" <<<"$exit_text" \
        && [ "$owned" = '["up0"] [] [] True' ]; then
        pass "grant: the agent set and owns up0's flag ($flags_now), the record lists 'up0 $up0_index' after the boot id, table inet wgmesh-exit drops IPv4 from up0 not leaving on wgm-gw0 or up0, and status flags owned/found_on/faults/exit_table are $owned"
    else
        fail "grant: uplink ownership: $flags_now; record: $(record_flags); exit table: $(head -n 4 <<<"$exit_text" | tr '\n' ' '); flags $owned"
    fi
else
    if [ "$flags_now" = "ip_forward=1, all=1, default=1, up0=1" ] && ! record_has_up0 && ! exit_table_present \
        && [ "$owned" = '[] ["up0"] [] False' ]; then
        pass "grant: the agent found up0's flag on and uses it ($flags_now): no record of up0, no table inet wgmesh-exit, status flags owned/found_on/faults/exit_table are $owned"
    else
        fail "grant: found-on flag: $flags_now; record: $(record_flags); exit table present: $(exit_table_present && echo yes || echo no); flags $owned"
    fi
fi

# The idle window starts here: the cases below change no state of the agent's.
idle_handle=$(table_handle "inet wgmesh")
idle_exit_handle=$(table_handle "inet wgmesh-exit")
idle_metrics=$(hub_status | json 'str(d["metrics"]["timings"]["apply"]["count"]) + " " + str(d["metrics"]["counts"]["host_changed"])')
idle_since=$SECONDS

# ----- the devices -----
plan() { # plan <node> <conf>: runs stock-phone and adds the addresses and routes it prints
    local node=$1 conf=$2 what value
    if ! on "$node" "$bin/examples/stock-phone" "$conf" 51900 >"$work/$node.plan" 2>"$work/$node.plan.err"; then
        fail "devices: stock-phone refused $conf: $(tail -n 2 "$work/$node.plan.err" | tr '\n' ' ')"
        return 0
    fi
    on "$node" ip link set wgm0 up
    while read -r what value; do
        case $what in
            address) on "$node" ip addr add "$value" dev wgm0 || fail "devices: $node: ip addr add $value" ;;
            route) on "$node" ip route add "$value" dev wgm0 || fail "devices: $node: ip route add $value" ;;
        esac
    done <"$work/$node.plan"
}
sed -E 's/^(AllowedIPs = .*)$/\1, 0.0.0.0\/0, ::\/0/' "$work/plain.conf" >"$work/plain-full.conf"
plan phone "$work/phone-exit.conf"
plan plain "$work/plain-full.conf"
note "phone plan: $(tr '\n' ';' <"$work/phone.plan")"
if grep -qx 'dns 203.0.113.53' "$work/phone.plan" && phone ip route get 203.0.113.80 | grep -q 'dev wgm0' \
    && plain ip route get 203.0.113.80 | grep -q 'dev wgm0'; then
    pass "devices: stock-phone took the 12-line exit profile (DNS line: 'dns 203.0.113.53'); both devices route 203.0.113.80 into their tunnel"
else
    fail "devices: the full-tunnel routes or the DNS line are missing"
fi

control() { # control <label>: the flagged device reaches the hub's own mesh addresses, v4 and v6
    local problems=() out
    phone ping -c 2 -W 2 "$hub_v4" >/dev/null 2>&1 || problems+=("no ping to $hub_v4")
    phone ping -6 -c 2 -W 2 "$hub_v6" >/dev/null 2>&1 || problems+=("no ping to $hub_v6")
    out=$(phone python3 "$work/conn.py" tcp "$hub_v4" 8007 3) || problems+=("TCP 8007 on $hub_v4: $out")
    out=$(phone python3 "$work/conn.py" tcp "$hub_v6" 8007 3) || problems+=("TCP 8007 on $hub_v6: $out")
    if [ "${#problems[@]}" = 0 ]; then
        pass "$1: the flagged device reaches the hub's own mesh addresses $hub_v4 and $hub_v6 (ping and TCP 8007)"
    else
        fail "$1: the flagged device does not reach the hub over the mesh: ${problems[*]}"
    fi
}
wait_for 10 phone ping -c 1 -W 1 "$hub_v4" || true
wait_for 10 plain ping -c 1 -W 1 "$hub_v4" || true
control "positive control"

# ----- NAT -----
rc=0; out=$(phone python3 "$work/conn.py" tcp 203.0.113.80 8001 3) || rc=$?
urc=0; uout=$(phone python3 "$work/conn.py" udp 203.0.113.53 53 3) || urc=$?
sleep 0.3
nat_counts="inet 8001 hub/mesh $(count inet 8001 hub)/$(count inet 8001 mesh), UDP 53 hub/mesh $(count inet 53 hub)/$(count inet 53 mesh); router 8001 mesh $(count router 8001 mesh)"
if [ "$rc" = 0 ] && [[ $out == "ok peer=10.77.0.2 "* ]] && [ "$urc" = 0 ] && [[ $uout == "ok peer=10.77.0.2 "* ]] \
    && [ "$(count inet 8001 hub)" -gt 0 ] && [ "$(count inet 8001 mesh)" = 0 ] \
    && [ "$(count inet 53 hub)" -gt 0 ] && [ "$(count inet 53 mesh)" = 0 ] && [ "$(count router 8001 mesh)" = 0 ]; then
    pass "NAT: the flagged device's TCP 8001 and UDP 53 reach inet from the hub's uplink address ($out; $uout); counters: $nat_counts"
else
    fail "NAT: TCP 8001 '$out' (rc $rc), UDP 53 '$uout' (rc $urc); counters: $nat_counts"
fi

# ----- the unflagged device -----
rc=0; out=$(plain python3 "$work/conn.py" tcp 203.0.113.80 8002 2) || rc=$?
sleep 0.3
plain_counts="hub from wgm-gw0 $(count hub 8002 gw); router any $(count router 8002 any); inet any $(count inet 8002 any)"
if [ "$rc" != 0 ] && [ "$(count hub 8002 gw)" -gt 0 ] && [ "$(count router 8002 any)" = 0 ] \
    && [ "$(count inet 8002 any)" = 0 ] && [ "$(logged tcp 8002 inet)" = 0 ]; then
    pass "unflagged: phone-plain, routing everything into its tunnel, reaches nothing outside: TCP 8002 '$out'; counters: $plain_counts"
else
    fail "unflagged: phone-plain's TCP 8002 '$out' (rc $rc); counters: $plain_counts"
fi

# ----- the private host on the uplink subnet -----
rc=0; out=$(phone python3 "$work/conn.py" tcp 10.77.0.20 8003 3) || rc=$?
sleep 0.3
took=${out##* }; took=${took%s}
nas_counts="hub from wgm-gw0 $(count hub 8003 gw); nas any $(count nas 8003 any)"
if [ "$rc" = 1 ] && python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) < 1 else 1)" "$took" \
    && [ "$(count hub 8003 gw)" -gt 0 ] && [ "$(count nas 8003 any)" = 0 ] && [ "$(logged tcp 8003 nas)" = 0 ]; then
    hub_out=$(hub python3 "$work/conn.py" tcp 10.77.0.20 8003 3 || true)
    pass "private host: the flagged device's TCP to nas 10.77.0.20:8003 is refused in under 1 s ('$out'), nothing arrives ($nas_counts); the hub itself reaches it: $hub_out"
else
    fail "private host: TCP to 10.77.0.20:8003 '$out' (rc $rc); counters: $nas_counts"
fi

# ----- the router's public face: the known limit -----
rc=0; out=$(phone python3 "$work/conn.py" tcp 203.0.113.254 8004 3) || rc=$?
sleep 0.3
face_counts="router 8004 hub/mesh $(count router 8004 hub)/$(count router 8004 mesh)"
if [ "$rc" = 0 ]; then
    limit "KNOWN LIMIT (ISSUES #82, DESIGN.md section 9.4), not a pass: the router's public face 203.0.113.254:8004 is reachable from the flagged device, as from a LAN host ($out; $face_counts)"
    [ "$(count router 8004 mesh)" = 0 ] || fail "public face: packets with a mesh source reached the router ($face_counts)"
else
    fail "public face: documented as reachable (section 9.4, ISSUES #82), but TCP to 203.0.113.254:8004 gave '$out' ($face_counts)"
fi

# ----- the MSS, both ways -----
nsenter -t "${ns[inet]}" -n python3 "$repo/tests/exit-sniff.py" i0 8005 --count 2 --timeout 8 \
    >"$work/sniff-inet.out" 2>"$work/sniff-inet.err" &
sniff_inet=$!; pids+=("$sniff_inet")
nsenter -t "${ns[phone]}" -n python3 "$repo/tests/exit-sniff.py" wgm0 8005 --count 2 --timeout 8 \
    >"$work/sniff-phone.out" 2>"$work/sniff-phone.err" &
sniff_phone=$!; pids+=("$sniff_phone")
wait_for 5 grep -q listening "$work/sniff-inet.err" || true
wait_for 5 grep -q listening "$work/sniff-phone.err" || true
rc=0; out=$(phone python3 "$work/conn.py" tcp 203.0.113.80 8005 3) || rc=$?
wait "$sniff_inet" "$sniff_phone" 2>/dev/null || true
syn_inet=$(sed -n 's/^in syn .* mss \(.*\)$/\1/p' "$work/sniff-inet.out" | head -n 1)
synack_left=$(sed -n 's/^out syn-ack .* mss \(.*\)$/\1/p' "$work/sniff-inet.out" | head -n 1)
syn_phone=$(sed -n 's/^out syn .* mss \(.*\)$/\1/p' "$work/sniff-phone.out" | head -n 1)
synack_phone=$(sed -n 's/^in syn-ack .* mss \(.*\)$/\1/p' "$work/sniff-phone.out" | head -n 1)
note "sniff inet i0 (Ethernet): $(tr '\n' ';' <"$work/sniff-inet.out")"
note "sniff phone wgm0 (bare IP): $(tr '\n' ';' <"$work/sniff-phone.out")"
if [ "$rc" = 0 ] && [ "$syn_inet" = 1240 ] && [ "$synack_phone" = 1240 ]; then
    pass "MSS: exactly 1240 both ways: the SYN arrives at inet with $syn_inet (it left the phone with $syn_phone, its wgm0 MTU 1280, so this direction shows only that nothing raised it), the SYN-ACK left inet with $synack_left and arrives at the phone with $synack_phone (the clamp to wgm-gw0's 1280)"
else
    fail "MSS: SYN at inet '$syn_inet' (left the phone with '$syn_phone'), SYN-ACK left inet with '$synack_left' and arrived at the phone with '$synack_phone'; connection '$out'"
fi

# ----- IPv6 to a non-mesh address -----
rc=0; out=$(phone python3 "$work/conn.py" tcp 2001:db8:ff::80 8006 3) || rc=$?
sleep 0.3
took=${out##* }; took=${took%s}
v6_hub=$(count hub 8006 gw) v6_inet=$(count inet 8006 any)
v6_counts="hub from wgm-gw0 $v6_hub; inet any $v6_inet"
# The hub's own connection, the control, comes after the counters were read.
hub_v6_out=$(hub python3 "$work/conn.py" tcp 2001:db8:ff::80 8006 3 || true)
if [ "$rc" = 1 ] && python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) < 1 else 1)" "$took" \
    && [ "$v6_hub" -gt 0 ] && [ "$v6_inet" = 0 ] && [ "$(logged tcp 8006 inet)" = 1 ] && [[ $hub_v6_out == ok* ]]; then
    pass "IPv6: the flagged device's TCP to [2001:db8:ff::80]:8006 is refused in under 1 s ('$out'), nothing arrives ($v6_counts); the hub itself reaches it: $hub_v6_out"
else
    fail "IPv6: TCP to [2001:db8:ff::80]:8006 '$out' (rc $rc); the hub: '$hub_v6_out'; counters: $v6_counts"
fi

control "positive control after the blocked cases"

# ----- a bare ACK with nf_conntrack_tcp_loose=0 -----
loose_key=net.netfilter.nf_conntrack_tcp_loose
loose_before=$(hub sysctl -n "$loose_key" 2>&1 || true)
loose_error=$(hub sysctl -qw "$loose_key=0" 2>&1 || true)
loose_now=$(hub sysctl -n "$loose_key" 2>&1 || true)
if [ "$loose_now" != 0 ]; then
    skip "bare ACK: $loose_key cannot be set to 0 in the hub's namespace (was '$loose_before', now '$loose_now'): $loose_error"
else
    phone python3 "$work/ack.py" "$phone_v4" 203.0.113.80 8008 3
    sleep 0.5
    ack_counts="hub from wgm-gw0 $(count hub 8008 gw); router mesh/hub/any $(count router 8008 mesh)/$(count router 8008 hub)/$(count router 8008 any)"
    if [ "$(count hub 8008 gw)" -ge 3 ] && [ "$(count router 8008 mesh)" = 0 ]; then
        pass "bare ACK: with $loose_key=0, three bare ACKs from the flagged device reach the hub and none leaves with a mesh source ($ack_counts)"
    else
        fail "bare ACK: with $loose_key=0: $ack_counts"
    fi
    hub sysctl -qw "$loose_key=$loose_before" 2>/dev/null || true
fi

# ----- idle applies rewrite nothing -----
apply_count() { hub_status | json 'd["metrics"]["timings"]["apply"]["count"]'; }
start_count=${idle_metrics% *}
deadline=$((SECONDS + 150))
while [ "$(apply_count)" -lt $((start_count + 2)) ] && [ "$SECONDS" -lt "$deadline" ]; do sleep 2; done
end_metrics=$(hub_status | json 'str(d["metrics"]["timings"]["apply"]["count"]) + " " + str(d["metrics"]["counts"]["host_changed"])')
end_handle=$(table_handle "inet wgmesh")
end_exit_handle=$(table_handle "inet wgmesh-exit")
end_count=${end_metrics% *}
idle_text="applies ${idle_metrics% *} -> $end_count, host_changed ${idle_metrics#* } -> ${end_metrics#* }, inet wgmesh handle $idle_handle -> $end_handle, inet wgmesh-exit handle ${idle_exit_handle:-none} -> ${end_exit_handle:-none}, over $((SECONDS - idle_since)) s"
if [ "$end_count" -ge $((start_count + 2)) ] && [ "${end_metrics#* }" = "${idle_metrics#* }" ] \
    && [ -n "$idle_handle" ] && [ "$end_handle" = "$idle_handle" ] && [ "$end_exit_handle" = "$idle_exit_handle" ]; then
    pass "idle: the applies after the grant rewrite nothing: $idle_text"
else
    fail "idle: $idle_text"
    grep 'devices brought to the netmap' "$work/hub-agent.log" | tail -n 3 | sed 's/^/      hub agent: /'
fi

# ----- doctor, as root in the hub's namespace -----
# exit_lines_differ <file> <status>|<summary>...: how doctor's `exit [...]` lines in <file> differ from these,
# in this order, each `exit [<status>]: <summary>` with or without a remedy in parentheses after it; prints
# nothing when they agree. Any other exit line, a [fail] or an [unknown] among them, is a difference.
exit_lines_differ() {
    local file=$1 spec want line i=0
    shift
    local -a got=() diffs=()
    mapfile -t got < <(grep '^exit \[' "$file" || true)
    for spec in "$@"; do
        want="exit [${spec%%|*}]: ${spec#*|}"
        line=${got[i]:-}
        if [ "$i" -ge "${#got[@]}" ]; then
            diffs+=("missing '$want'")
        elif [[ $line != "$want" && $line != "$want ("*")" ]]; then
            diffs+=("'$line' where '$want' is due")
        fi
        i=$((i + 1))
    done
    for line in "${got[@]:i}"; do diffs+=("extra '$line'"); done
    if [ "${#diffs[@]}" != 0 ]; then (IFS=';'; echo "${diffs[*]}"); fi
}
hub env PATH="$work/stub:$PATH" "$bin/wgmesh" "${hub_paths[@]}" doctor >"$work/doctor.out" 2>&1 || true
grep -i 'exit\|up0' "$work/doctor.out" | sed 's/^/      doctor: /' || true
flag_on="1 exit device(s) go out through up0, whose forwarding flag is on"
no_chain="ok|no forward chain of another table drops the exit's packets by its policy"
if [ "$variant" = A ]; then
    ufw_warn="ufw is inactive, so ufw filters nothing that enters on up0, whose forwarding flag the agent turned"
    ufw_warn+=" on; table inet wgmesh-exit alone drops what of it does not go to the exit devices"
    doctor_diff=$(exit_lines_differ "$work/doctor.out" "ok|$flag_on" \
        "ok|table inet wgmesh-exit is in force for up0" "warn|$ufw_warn" "$no_chain")
else
    doctor_diff=$(exit_lines_differ "$work/doctor.out" \
        "ok|$flag_on; the agent found up0 on and leaves it on when the exit ends" \
        "info|ufw is inactive: it drops none of the exit's packets" "$no_chain")
    if grep -q 'inet wgmesh-exit' "$work/doctor.out"; then
        doctor_diff+="${doctor_diff:+;}a line names inet wgmesh-exit"
    fi
fi
if [ -z "$doctor_diff" ]; then
    if [ "$variant" = A ]; then
        pass "doctor: exactly the four exit lines of section 9.2 for an owned flag, in order and no other: up0's flag on, table inet wgmesh-exit in force for up0, [warn] ufw (stubbed) inactive while the agent owns the flag, [ok] no other forward chain drops"
    else
        pass "doctor: exactly the three exit lines of section 9.2 for a flag found on, in order and no other: up0's flag on, found on and left on, [info] ufw (stubbed) inactive, [ok] no other forward chain drops; no line names inet wgmesh-exit"
    fi
else
    fail "doctor: the exit lines differ from section 9.2's for variant $variant: $doctor_diff (output in the work directory, doctor.out)"
fi

# ----- the grant ends -----
if ! hub_cli admin device exit phone off --passphrase-file "$work/passphrase" >"$work/off.out" 2>"$work/off.err"; then
    fail "off: wgmesh admin device exit phone off: $(tr '\n' ' ' <"$work/off.err")"
fi
ended() {
    hub_status | json 'd["exit"]["spokes"] == [] and (d["exit"]["flags"] or {}).get("owned") == [] and not (d["exit"]["flags"] or {}).get("exit_table")' \
        | grep -qx True
}
wait_for 10 ended || true
sleep 1
off_json=$(hub_status | json 'json.dumps(d["exit"])')
found_after=$(hub_status | json 'json.dumps((d["exit"]["flags"] or {}).get("found_on"))')
spoke_exit=$(hub_status | json '[s["exit"] for s in d["spokes"] if s["name"] == "phone"]')
t2=$(table_text)
flags_off="ip_forward=$(fwd ip_forward), all=$(fwd conf/all/forwarding), default=$(fwd conf/default/forwarding), up0=$(uplink_flag)"
problems=()
[ "$t2" = "$t0" ] || problems+=("table inet wgmesh differs from T0: $(diff <(echo "$t0") <(echo "$t2") | head -n 6 | tr '\n' ' ')")
[ "$spoke_exit" = "[False]" ] || problems+=("spokes[phone].exit is $spoke_exit")
[ "$found_after" = "[]" ] || problems+=("status still names an uplink found on: $found_after")
grep -q 'AllowedIPs' "$work/off.out" || problems+=("the command printed no AllowedIPs to restore")
exit_table_present && problems+=("table inet wgmesh-exit still stands")
record_has_up0 && problems+=("the record still lists up0")
if [ "$variant" = A ]; then
    [ "$flags_off" = "ip_forward=0, all=0, default=0, up0=$f0" ] || problems+=("forwarding $flags_off")
else
    [ "$flags_off" = "ip_forward=1, all=1, default=1, up0=1" ] || problems+=("forwarding $flags_off")
fi
rc=0; out=$(phone python3 "$work/conn.py" tcp 203.0.113.80 8009 2) || rc=$?
sleep 0.3
[ "$rc" != 0 ] || problems+=("the device still reaches inet: $out")
[ "$(count hub 8009 gw)" -gt 0 ] || problems+=("the device's TCP 8009 did not reach the hub")
[ "$(count inet 8009 any)" = 0 ] || problems+=("inet counted $(count inet 8009 any) packets on 8009")
if [ "${#problems[@]}" = 0 ]; then
    if [ "$variant" = A ]; then
        pass "off: device exit phone off cleared up0's flag ($flags_off), dropped up0 from the record ($(record_flags)) and removed table inet wgmesh-exit; table inet wgmesh is T0 again byte for byte; status exit $off_json; the device's TCP 8009 reaches the hub and nothing outside ('$out')"
    else
        pass "off: device exit phone off wrote and cleared nothing ($flags_off), no table inet wgmesh-exit ever stood; table inet wgmesh is T0 again byte for byte; status exit $off_json; the device's TCP 8009 reaches the hub and nothing outside ('$out')"
    fi
else
    fail "off: $(IFS=';'; echo "${problems[*]}"); status exit $off_json"
fi
note "off printed: $(grep -E 'internet exit off|AllowedIPs' "$work/off.out" | tr '\n' ' ')"

if grep -q 'panicked' "$work"/*.log 2>/dev/null; then fail "a daemon panicked"; fi
kill -0 "$hub_agent_pid" 2>/dev/null || fail "the hub's agent is no longer running"
echo "$variant: $failures failure(s)"
[ "$failures" = 0 ]
