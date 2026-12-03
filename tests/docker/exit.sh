#!/usr/bin/env bash
# The internet exit (DESIGN.md sections 8.3, 9.1 and 9.2, decision-log row 138) in the Docker rig: the cases of
# tests/exit-netns.sh's variant B, with the real agent and coordinator in the hub's container, at the paths
# and under the users of their units, and two stand-ins for the stock WireGuard app in containers of their
# own. Compose project wgmesh-rig-exit (exit.yaml), beside the m1/m2 project:
#
#     cell      198.51.100.0/24   hub eth0 .10, phone eth0 .30, plain eth0 .40 (the devices' side)
#     home      10.77.0.0/24      hub up0 .2, router lan0 .254, nas eth0 .20, and 2001:db8:77::/64, MTU 1400:
#                                 the hub's RFC 1918 uplink subnet, with the hub's default routes via the router
#     internet  203.0.113.0/24    router rwan .254, inet i0 .80 and .53, and 2001:db8:ff::/64
#
#     hub    wgmeshd and wgmesh-coord (`admin init`): hub, gateway and coordinator
#     phone  the `stock-phone` example with the profile of device `phone`, granted the exit
#     plain  the same with device `phone-plain`, not granted, whose AllowedIPs gain 0.0.0.0/0 and ::/0 to stand
#            in for a device that sends everything to the hub without a grant
#     router forwards between home and internet, no NAT; its public face 203.0.113.254 has a listener
#     nas    a private host on the uplink subnet, with a listener
#     inet   the far side: TCP listeners on both families, an echo listener, a UDP responder on 53 that answers
#            with the peer
#
# The uplink flag. IPv4 asks the flag of the interface a packet arrives on, so the masqueraded replies need
# net.ipv4.conf.up0.forwarding at 1. /proc/sys is read-only in a container, so the agent cannot write it, and
# without a sysctl in exit.yaml the flag would be whatever the host's net.ipv4.ip_forward hands every new
# namespace. exit.yaml sets net.ipv4.ip_forward: 1 in the hub, the script reads the flag before the cases and
# prints SKIP naming the host's setting if it is not on, and the agent finds it on and uses it: the found-on
# path of row 138, the owner's hub's. The owned path (the agent writes, records and clears the flag and loads
# table inet wgmesh-exit) is tests/exit-netns.sh's variant A; here it is a SKIP line.
#
# Neither router nor inet has a route to the mesh (checked with `ip route get`), so a packet that left the hub
# with a mesh source could not be answered. The router, inet and nas count what arrives, per destination port
# and source class (the hub's uplink address 10.77.0.2, the mesh range 100.64.0.0/10, any), in probe tables at
# prerouting priority -300; the hub counts what arrives from wgm-gw0 per port the same way, so that a zero at
# the far side is not just a dead tunnel. Each case has a destination port of its own. Times ("under 1 s",
# "within 2 s") are taken inside the containers, by the programs that connect, not around `compose exec`.
#
# Checks: the setup (each network's MTU on every container on it, the paths through the router, the hub's
# forwarding as exit.yaml sets it, no mesh route at router and inet, both 11-line profiles, the table without
# exit lines); the grant (the exit lines in inet wgmesh, up0's flag found on, no record, no exit table, no
# fault, forwarding.wanted unchanged); the flagged device reaching the hub's own mesh addresses (v4 and v6,
# before and after the blocked cases); NAT (TCP and UDP at the far side from the hub's uplink address, nothing
# from the mesh range); the unflagged device blocked; the private host refused within 1 s with nothing
# arriving; the router's public face, reachable, printed as the KNOWN LIMIT of ISSUES #82 and not counted as a
# pass; the MSS (tests/exit-sniff.py, piped into the containers, on inet's i0 and on the phone's wgm0): 1240
# both ways with the profile's MTU, as in the namespace rig, and, with the phone's wgm0 raised to 1420, its SYN
# leaving with 1380 and reaching inet with 1240, clamped on the way out to the smaller of the route to inet
# (up0, 1400) and the route back to the device (wgm-gw0, 1280), which nft's `rt mtu` takes; IPv6 to a non-mesh
# address refused within 1 s; with nf_conntrack_tcp_loose=0 (exit.yaml, for the whole run), a bare ACK from
# the flagged device leaves no packet with a mesh source; idle applies after the grant rewrite nothing and
# report no fault; `wgmesh doctor` as root in the hub's container prints exactly the exit lines of DESIGN.md
# section 9.2 for a flag found on, in order, and no other exit line (the image has no ufw); and `device exit
# phone off`: a session the device opened to inet's echo listener stalls within 2 s of the command's exit, the
# table is T0 again with no nat chain, the flags stay as found, no fault, and the device reaches nothing
# outside.
#
# A precheck on the host wants the modules nf_nat, nft_masq, nft_reject_inet, nf_conntrack and wireguard
# loaded (a container loads none) and prints SKIP otherwise. One in the nas container then loads nft text and
# deletes it again, in two steps, as in tests/exit-netns.sh. First the rig's own tables: the probe tables and
# features.nft, with each construct the exit's text needs; if nft refuses one, the container's kernel or nft
# lacks something, and the rig prints SKIP with nft's error. Then the generator's text: the pinned snapshot
# crates/wgmesh-host/tests/snapshots/hub-exit.nft (WGMESH_BLESS rewrites it, and tests/filter.rs compares text
# only) and table inet wgmesh-exit with one uplink and with two. nft refusing one of those is a FAIL, with
# nft's error, and the rig stops with exit status 1.
#
# Needs what tests/docker/m1.sh needs (tests/docker/README.md). Usage: tests/docker/exit.sh; NOBUILD=1 uses
# the binaries in target/release; KEEP=1 keeps the containers and the logs (under target/docker-exit). Prints
# one PASS, FAIL, SKIP or LIMIT line per check; exit status 1 on any FAIL.
source "$(dirname "$0")/lib.sh"
RIG_COMPOSE=$rig_dir/exit.yaml
RIG_NODES=hub
RIG_LOGS_ROOT=$repo/target/docker-exit
mkdir -p "$RIG_LOGS_ROOT"

limit() { echo "LIMIT $*"; }
# run <node> <command...>: as `on`, with standard input closed, for commands that read none.
run() { local node=$1; shift; compose exec -T "$node" "$@" </dev/null; }
fast() { python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) < 1 else 1)" "$1"; } # fast <seconds>

# ----- precheck on the host: the modules -----
for module in nf_nat nft_masq nft_reject_inet nf_conntrack wireguard; do
    if [ ! -d "/sys/module/$module" ]; then
        skip "the whole rig: module $module is not loaded on the host, and a container loads no module (modprobe $module as root first)"
        exit 0
    fi
done
host_ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo "?")

rig_up

# ----- the programs the containers run, piped into each as /rig -----
tools=$rig_logs/rig
mkdir -p "$tools"
cp "$repo/tests/exit-sniff.py" "$tools/exit-sniff.py"
cp "$repo/crates/wgmesh-host/tests/snapshots/hub-exit.nft" "$tools/hub-exit.nft"
cat >"$tools/serve.py" <<'EOF'
# serve.py LOG SPEC...: SPEC is tcp,ADDR,PORT, udp,ADDR,PORT or echo,ADDR,PORT. A tcp or udp listener logs
# every connection or datagram as "<proto> <port> <peer>" and answers "peer=<peer>"; an echo listener logs
# "echo <port> <peer>" and sends back every byte until the peer closes. Once every socket is bound it logs
# "ready <count> -".
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
lock = threading.Lock()
def peer(a):
    return a[0][7:] if a[0].startswith("::ffff:") else a[0]
def record(proto, port, who):
    with lock:
        log.write(f"{proto} {port} {who}\n")
def bind(proto, addr, port):
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6 and addr == "::":
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((addr, port))
    if proto != "udp":
        s.listen(64)
    return s
def tcp(s, port):
    while True:
        c, a = s.accept()
        record("tcp", port, peer(a))
        try:
            c.sendall(f"peer={peer(a)}\n".encode())
        except OSError:
            pass
        c.close()
def echo_one(c):
    with c:
        while True:
            try:
                data = c.recv(4096)
                if not data:
                    return
                c.sendall(data)
            except OSError:
                return
def echo(s, port):
    while True:
        c, a = s.accept()
        record("echo", port, peer(a))
        threading.Thread(target=echo_one, args=(c,), daemon=True).start()
def udp(s, port):
    while True:
        data, a = s.recvfrom(2048)
        record("udp", port, peer(a))
        s.sendto(f"peer={peer(a)}\n".encode(), a)
serve = {"tcp": tcp, "udp": udp, "echo": echo}
for spec in sys.argv[2:]:
    proto, addr, port = spec.split(",")
    threading.Thread(target=serve[proto], args=(bind(proto, addr, int(port)), int(port)), daemon=True).start()
record("ready", len(sys.argv) - 2, "-")
threading.Event().wait()
EOF
cat >"$tools/conn.py" <<'EOF'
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
cat >"$tools/ack.py" <<'EOF'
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
cat >"$tools/session.py" <<'EOF'
# session.py HOST PORT: one TCP session to an echo listener, opened now. Every 100 ms it sends a byte and
# times its echo. The session stalls at the first byte that has no echo 1 s after it was sent; it then sends
# no more, listens 3 s for late echoes and stops. Lines: "echo <t>" at the first echo, "silent <t> last_echo
# <t>" (the send times of the first unanswered byte and of the last echoed one), "late <t>", "closed <t>", and
# at the end "done <t> late <n>"; t is the wall clock, which the containers share with the host. It stops
# after 120 s without a stall.
import collections, select, socket, sys, time
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
sent, last, silent, late, hold, end = collections.deque(), 0.0, None, 0, None, time.time() + 120
while time.time() < end and (hold is None or time.time() < hold):
    tick = time.time()
    if silent is None:
        c.sendall(b"x")
        sent.append(tick)
    while time.time() < tick + 0.1:
        ready, _, _ = select.select([c], [], [], max(0.0, tick + 0.1 - time.time()))
        if not ready:
            continue
        now = time.time()
        try:
            data = c.recv(64)
        except OSError:
            data = b""
        if not data:
            print("closed %.3f" % now, flush=True)
            end = now
            break
        for _ in data:
            if not sent:
                break
            at = sent.popleft()
            if silent is not None:
                late += 1
                print("late %.3f" % now, flush=True)
                continue
            if not last:
                print("echo %.3f" % at, flush=True)
            last = at
    if silent is None and sent and time.time() - sent[0] > 1.0:
        silent = sent[0]
        hold = time.time() + 3.0
        print("silent %.3f last_echo %.3f" % (silent, last), flush=True)
print("done %.3f late %d" % (time.time(), late), flush=True)
EOF

# The destination ports, one per case: 53 UDP to the profile's resolver, 8001 NAT, 8002 the unflagged device,
# 8003 the private host, 8004 the router's public face, 8005 the MSS at the profile's MTU, 8011 the MSS with
# the phone's wgm0 at 1420, 8006 IPv6, 8008 the bare ACK, 8009 after the grant ends, 8010 the session the
# grant's end stalls. 8007 is the hub's own listener on its mesh addresses.
ports=(53 8001 8002 8003 8004 8005 8006 8008 8009 8010 8011)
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
probe_table "" >"$tools/probe.nft"
probe_table wgm-gw0 >"$tools/probe-hub.nft"
# Table inet wgmesh-exit as wgmesh-host's exit_table_text writes it, for the uplinks given in rising order:
# one rule each, which drops IPv4 entering that uplink unless it leaves on wgm-gw0 or on the same uplink, the
# pair in the order of its bytes as nft lists it.
exit_table() { # exit_table <uplink>...
    local uplink pair
    printf 'table inet wgmesh-exit\ndelete table inet wgmesh-exit\ntable inet wgmesh-exit {\n'
    printf '\tchain forward {\n\t\ttype filter hook forward priority filter - 10; policy accept;\n'
    for uplink in "$@"; do
        pair=$(printf '"%s"\n' "$uplink" wgm-gw0 | LC_ALL=C sort | paste -sd, - | sed 's/,/, /')
        printf '\t\tmeta nfproto ipv4 iifname "%s" oifname != { %s } drop\n' "$uplink" "$pair"
    done
    printf '\t}\n}\n'
}
exit_table up0 >"$tools/exit-one.nft"
exit_table up0 up1 >"$tools/exit-two.nft"
# The rig's own table with each construct the exit's text needs, at made-up addresses: whether the
# container's kernel and nft can load the exit at all, whatever the generator writes. A kernel error names no
# construct (a jump to a missing chain and a missing expression module both read "Could not process rule: No
# such file or directory"), so the precheck tells the host from the text by which file nft refuses.
cat >"$tools/features.nft" <<'EOF'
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

nodes=(hub phone plain router nas inet)
for node in "${nodes[@]}"; do
    tar -C "$tools" -cf - . | on "$node" sh -c 'mkdir -p /rig && tar -xf - -C /rig'
done

# ----- precheck in the nas container, which has no role yet: the rig's tables, then the exit's text -----
# nas_load <file>:<table>...: loads each file of /rig in turn in the nas container and deletes its table inet
# <table> again; prints the first file that nft refuses, with the first lines of nft's error.
nas_load() {
    run nas sh -c '
        for spec in "$@"; do
            file=${spec%%:*} table=${spec#*:}
            if ! out=$(nft -f "/rig/$file" 2>&1); then echo "$file: $(echo "$out" | head -n 3 | tr -s "\n " "  ")"; exit 1; fi
            nft delete table inet "$table"
        done' nas_load "$@"
}
precheck_error=$(nas_load probe.nft:probe probe-hub.nft:probe features.nft:probe-features) || {
    skip "the whole rig: the container's kernel or nft refuses one of the rig's own tables (the probe tables, or features.nft with each construct the exit needs): $precheck_error"
    exit 0
}
precheck_error=$(nas_load hub-exit.nft:wgmesh exit-one.nft:wgmesh-exit exit-two.nft:wgmesh-exit) || {
    fail "precheck: nft refuses the exit's text in the nas container, although it loads each construct the exit needs in the rig's own features.nft: $precheck_error"
    exit 1
}
pass "precheck: the probe tables and the rig's features.nft load in the nas container, and so do the pinned exit snapshot (masquerade, maxseg, admin-prohibited both families, ct state invalid/untracked, the blocked interval set, the ICMP output accepts) and table inet wgmesh-exit with one and two uplinks; each is deleted again"

# ----- the topology -----
ifname() { run "$1" ip -o addr show to "$2" | awk '{print $2; exit}'; } # ifname <node> <IPv4 subnet>
uplink=$(ifname hub 10.77.0.0/24)
inet_if=$(ifname inet 203.0.113.0/24)
note "the hub's uplink is $uplink, inet's interface $inet_if"
run hub ip route add default via 10.77.0.254 dev "$uplink"
run hub ip -6 route add default via 2001:db8:77::fe dev "$uplink"
run inet ip addr add 203.0.113.53/24 dev "$inet_if"
run inet ip route add 10.77.0.0/24 via 203.0.113.254
run inet ip -6 route add 2001:db8:77::/64 via 2001:db8:ff::fe

mtu_of() { run "$1" ip -o link show dev "$2" | grep -oE 'mtu [0-9]+' | cut -d' ' -f2; } # mtu_of <node> <if>
mtus=() mtu_problems=()
for network in cell:198.51.100.0/24:hub,phone,plain home:10.77.0.0/24:hub,router,nas internet:203.0.113.0/24:router,inet; do
    IFS=: read -r name subnet members <<<"$network"
    seen=()
    for node in ${members//,/ }; do seen+=("$(mtu_of "$node" "$(ifname "$node" "$subnet")")"); done
    distinct=$(printf '%s\n' "${seen[@]}" | sort -u | tr '\n' ' ')
    mtus+=("$name ${distinct% }")
    [ "$(printf '%s\n' "${seen[@]}" | sort -u | wc -l)" = 1 ] || mtu_problems+=("$name: ${members} have ${seen[*]}")
done
[ "${mtus[1]}" = "home 1400" ] || mtu_problems+=("home is not at 1400")
if [ "${#mtu_problems[@]}" = 0 ]; then
    pass "setup: every container on a network has its MTU there ($(IFS=,; echo "${mtus[*]}" | sed 's/,/, /g')); the bridge ends of the veths are in the rootless daemon's namespace and not read"
else
    fail "setup: MTUs: ${mtu_problems[*]}"
fi

wait_for 10 run hub ping -6 -c 1 -W 1 2001:db8:ff::80 || true
if run hub ping -c 1 -W 2 203.0.113.80 >/dev/null 2>&1 && run hub ping -6 -c 1 -W 2 2001:db8:ff::80 >/dev/null 2>&1 \
    && run hub ping -c 1 -W 2 10.77.0.20 >/dev/null 2>&1 && run phone ping -c 1 -W 2 198.51.100.10 >/dev/null 2>&1 \
    && run plain ping -c 1 -W 2 198.51.100.10 >/dev/null 2>&1; then
    pass "setup: the hub reaches inet (203.0.113.80, 2001:db8:ff::80) through the router and the nas; both devices reach the hub on cell"
elif [ -d /sys/module/br_netfilter ]; then
    skip "the whole rig: the containers do not route through the router, and br_netfilter is loaded on the host, so the rootless daemon's firewall judges what crosses its bridges"
    exit 0
else
    fail "setup: the topology does not carry pings; nothing below can pass"
    exit 1
fi

sockets=$(run phone python3 -c '
import socket
socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)).close()
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP).close()
print("ok")' 2>&1 | tail -n 1) || true
sniff_inet_ok=$(run inet python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)).close(); print("ok")' 2>&1 | tail -n 1) || true

# The hub's forwarding, read before the cases. exit.yaml sets net.ipv4.ip_forward: 1; the agent cannot write
# any flag here.
fwd() { run hub cat "/proc/sys/net/ipv4/$1" 2>/dev/null || echo "?"; } # fwd ip_forward | conf/<if>/forwarding
uplink_flag() { fwd "conf/$uplink/forwarding"; }
proc_sys=$(run hub findmnt -no OPTIONS /proc/sys 2>/dev/null | cut -d, -f1) || proc_sys="?"
f0=$(uplink_flag)
setup_fwd="ip_forward=$(fwd ip_forward), all=$(fwd conf/all/forwarding), default=$(fwd conf/default/forwarding), $uplink=$f0"
if [ "$f0" != 1 ]; then
    skip "the exit cases: the hub's uplink flag net.ipv4.conf.$uplink.forwarding reads '$f0' ($setup_fwd), so exit.yaml's net.ipv4.ip_forward: 1 did not take; the flag then follows the host's net.ipv4.ip_forward (it reads $host_ip_forward), which this rig does not change, and the agent cannot write it (/proc/sys is $proc_sys in a container)"
    exit 0
elif [ "$setup_fwd" = "ip_forward=1, all=1, default=1, $uplink=1" ] && [ "$proc_sys" = ro ]; then
    pass "setup: the hub's IPv4 forwarding is on as exit.yaml sets it, whatever the host's net.ipv4.ip_forward (it reads $host_ip_forward): $setup_fwd; /proc/sys is read-only in the container"
else
    fail "setup: the hub's forwarding: $setup_fwd; /proc/sys mounted $proc_sys"
fi
skip "the owned uplink flag: /proc/sys is mounted $proc_sys in a container, so the agent's writing, recording and clearing of $uplink's flag and its table inet wgmesh-exit cannot be shown here; tests/exit-netns.sh, variant A, shows them (README.md, \"What a container may do\")"

for node in router inet nas; do run "$node" nft -f /rig/probe.nft; done
run hub nft -f /rig/probe-hub.nft
# count <node> <port> <hub|mesh|any|gw>: packets counted by the probe table of <node>.
count() {
    local node=$1 port=$2 class=$3 comment
    comment="$port $class"
    [ "$class" = gw ] && comment="$port any"
    { run "$node" nft list chain inet probe pre | grep -F "comment \"$comment\"" | grep -oE 'packets [0-9]+' \
        | awk '{print $2}' | head -n 1; } || true
}

compose exec -d inet python3 /rig/serve.py /root/serve.log tcp,203.0.113.80,8001 tcp,203.0.113.80,8002 \
    tcp,203.0.113.80,8005 tcp,203.0.113.80,8011 tcp,2001:db8:ff::80,8006 tcp,203.0.113.80,8009 \
    echo,203.0.113.80,8010 udp,203.0.113.53,53
compose exec -d router python3 /rig/serve.py /root/serve.log tcp,203.0.113.254,8004
compose exec -d nas python3 /rig/serve.py /root/serve.log tcp,10.77.0.20,8003
compose exec -d hub python3 /rig/serve.py /root/serve.log tcp,::,8007
for node in inet router nas hub; do
    wait_for 10 run "$node" grep -q '^ready ' /root/serve.log || fail "setup: the listeners in $node are not up"
done
logged() { run "$3" grep -c "^$1 $2 " /root/serve.log 2>/dev/null || true; } # logged <proto> <port> <node>

# ----- the hub: coordinator, agent, mesh and two devices -----
passphrase_file hub
hub_cli() { run hub wgmesh "$@"; }
hub_status() { hub_cli status --json; }
start_coord hub
start_agent hub
hub_cli admin init --name hub --endpoint 198.51.100.10 --passphrase-file /root/passphrase >"$rig_logs/init.out"
profile() { sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$1"; }
hub_cli admin device add phone-plain --passphrase-file /root/passphrase >"$rig_logs/plain-add.out"
hub_cli admin device add phone --passphrase-file /root/passphrase >"$rig_logs/phone-add.out"
profile "$rig_logs/plain-add.out" | on plain sh -c 'umask 077; cat >/root/plain.conf'
profile "$rig_logs/phone-add.out" | on phone sh -c 'umask 077; cat >/root/phone.conf'
lines_plain=$(profile "$rig_logs/plain-add.out" | wc -l) lines_phone=$(profile "$rig_logs/phone-add.out" | wc -l)
dns_in_phone=$(profile "$rig_logs/phone-add.out" | grep -c '^DNS' || true)
phone_v4=$(profile "$rig_logs/phone-add.out" | sed -n 's/^Address = \([0-9.]*\)\/32, .*/\1/p')
phone_v6=$(profile "$rig_logs/phone-add.out" | sed -n 's/^Address = .*, \(.*\)\/128$/\1/p')
plain_v4=$(profile "$rig_logs/plain-add.out" | sed -n 's/^Address = \([0-9.]*\)\/32, .*/\1/p')
# The devices' keys are in that output, which KEEP=1 keeps; leave only the lines without them.
sed -i '/^PrivateKey/d; /^PresharedKey/d' "$rig_logs/plain-add.out" "$rig_logs/phone-add.out"
if [ "$lines_plain" = 11 ] && [ "$lines_phone" = 11 ] && [ "$dns_in_phone" = 0 ]; then
    pass "setup: device add printed 11-line profiles for phone-plain and phone, without DNS"
else
    fail "setup: the profiles have $lines_plain and $lines_phone lines, $dns_in_phone DNS line(s)"
fi

installed() { hub_status | json 'all(s["installed"] for s in d["spokes"]) and len(d["spokes"]) == 2' | grep -qx True; }
wait_for 10 installed || fail "setup: the hub's agent did not install both devices"
hub_json=$(hub_status)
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
        if run "$node" ip route get "$address" >/dev/null 2>&1; then no_route+=("$node routes $address"); fi
    done
    if run "$node" ip -6 route get "$phone_v6" >/dev/null 2>&1; then no_route+=("$node routes $phone_v6"); fi
done
if [ "${#no_route[@]}" = 0 ]; then
    pass "setup: neither router nor inet has a route to the mesh (ip route get $phone_v4, $plain_v4, $hub_v4 and $phone_v6 fail there)"
else
    fail "setup: a mesh route outside the hub: ${no_route[*]}"
fi

table_text() { run hub nft list table inet wgmesh | sed -E 's/ expires [0-9a-z.]+//g'; }
table_handle() { { run hub nft -a list table "$1" 2>/dev/null | sed -n '1s/.*# handle \([0-9]*\).*/\1/p'; } || true; }
t0=$(table_text)
w0=$(hub_status | json 'json.dumps(d["forwarding"]["wanted"])')
if grep -qE 'type nat|masquerade|maxseg|admin-prohibited' <<<"$t0"; then
    fail "setup: table inet wgmesh has exit lines before any grant"
else
    pass "setup: T0, table inet wgmesh before the grant, has no nat chain, masquerade, maxseg or admin-prohibited; $uplink's flag reads $(uplink_flag)"
fi

# ----- the grant -----
grant_deadline=$((SECONDS + 20))
until hub_cli admin device exit phone on --dns 203.0.113.53 --passphrase-file /root/passphrase \
    >"$rig_logs/grant.out" 2>"$rig_logs/grant.err"; do
    if [ "$SECONDS" -ge "$grant_deadline" ]; then
        fail "grant: wgmesh admin device exit phone on: $(tr '\n' ' ' <"$rig_logs/grant.err")"
        break
    fi
    sleep 1
done
dns_line=$(sed -n 's/^  in \[Interface\]: *\(DNS = .*\)$/\1/p' "$rig_logs/grant.out")
allowed_line=$(sed -n 's/^  in \[Peer\]: *\(AllowedIPs = .*\)$/\1/p' "$rig_logs/grant.out")
note "grant: $(grep -m 1 'internet exit on' "$rig_logs/grant.out" || echo '?'); lines to set: $dns_line | $allowed_line"
# The device's profile, changed by the two printed lines as the owner would in the app. It goes from the
# phone's container to the phone's container through a pipe.
run phone cat /root/phone.conf | awk -v dns="$dns_line" -v allowed="$allowed_line" '
    /^AllowedIPs = / { print allowed; next }
    { print }
    /^Address = / { print dns }' | on phone sh -c 'umask 077; cat >/root/phone-exit.conf'
exit_lines=$(run phone sh -c 'wc -l </root/phone-exit.conf')
if [ "$exit_lines" = 12 ] && [ "$dns_line" = "DNS = 203.0.113.53" ] \
    && run phone grep -qE '^AllowedIPs = .*, 0\.0\.0\.0/0, ::/0$' /root/phone-exit.conf; then
    pass "grant: device exit phone on printed the two lines; the phone's profile becomes 12 lines with $dns_line and the /0s after the mesh prefixes"
else
    fail "grant: unexpected lines to set: '$dns_line' '$allowed_line' ($exit_lines lines)"
fi

applied() {
    hub_status | json '[s["name"] for s in d["exit"]["spokes"]] == ["phone"] and d["exit"]["uplinks"] == ["'"$uplink"'"] and d["exit"]["flags"] is not None and d["exit"]["flags"]["found_on"] == ["'"$uplink"'"]' \
        | grep -qx True
}
if ! wait_for 10 applied; then
    fail "grant: within 10 s the status does not list phone as an exit device with $uplink found on: $(hub_status | json 'json.dumps(d["exit"])')"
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

uplink_index=$(run hub ip -o link show dev "$uplink" | cut -d: -f1)
record=/var/lib/wgmesh/uplink-forwarding
record_has_uplink() { run hub grep -qx "$uplink $uplink_index" "$record" 2>/dev/null; }
record_flags() {
    if run hub test -f "$record"; then
        echo "flags after the boot id line: [$(run hub sed 1d "$record" | tr '\n' ',' | sed 's/,$//')]"
    else
        echo "no record file"
    fi
}
exit_table_present() { run hub nft list table inet wgmesh-exit >/dev/null 2>&1; }
# faults: the exit's flag faults and the forwarding faults, both lists, as one string.
faults() { hub_status | json 'json.dumps((d["exit"]["flags"] or {}).get("faults")) + " " + json.dumps(d["forwarding"]["faults"])'; }
flags_now="ip_forward=$(fwd ip_forward), all=$(fwd conf/all/forwarding), default=$(fwd conf/default/forwarding), $uplink=$(uplink_flag)"
owned=$(json 'json.dumps(d["flags"]["owned"]) + " " + json.dumps(d["flags"]["found_on"]) + " " + json.dumps(d["flags"]["faults"]) + " " + str(d["flags"]["exit_table"])' <<<"$exit_json")
grant_faults=$(faults)
if [ "$flags_now" = "ip_forward=1, all=1, default=1, $uplink=1" ] && ! record_has_uplink && ! exit_table_present \
    && [ "$owned" = "[] [\"$uplink\"] [] False" ] && [ "$grant_faults" = "[] []" ]; then
    pass "grant: the agent found $uplink's flag on and uses it ($flags_now): $(record_flags), no table inet wgmesh-exit, status flags owned/found_on/faults/exit_table are $owned, and no forwarding fault, although /proc/sys is read-only"
else
    fail "grant: found-on flag: $flags_now; record: $(record_flags); exit table present: $(exit_table_present && echo yes || echo no); flags $owned; faults (exit, forwarding) $grant_faults"
fi

# The idle window starts here: the cases below change no state of the agent's.
idle_handle=$(table_handle "inet wgmesh")
idle_exit_handle=$(table_handle "inet wgmesh-exit")
idle_metrics=$(hub_status | json 'str(d["metrics"]["timings"]["apply"]["count"]) + " " + str(d["metrics"]["counts"]["host_changed"])')
idle_since=$SECONDS

# ----- the devices -----
plan() { # plan <node> <conf>: runs stock-phone and adds the addresses and routes it prints
    local node=$1 conf=$2 what value
    if ! run "$node" stock-phone "$conf" 51900 >"$rig_logs/$node.plan" 2>"$rig_logs/$node.plan.err"; then
        fail "devices: stock-phone refused $conf in $node: $(tail -n 2 "$rig_logs/$node.plan.err" | tr '\n' ' ')"
        return 0
    fi
    run "$node" ip link set wgm0 up
    while read -r what value; do
        case $what in
            address) run "$node" ip addr add "$value" dev wgm0 || fail "devices: $node: ip addr add $value" ;;
            route) run "$node" ip route add "$value" dev wgm0 || fail "devices: $node: ip route add $value" ;;
        esac
    done <"$rig_logs/$node.plan"
}
run plain cat /root/plain.conf | sed -E 's/^(AllowedIPs = .*)$/\1, 0.0.0.0\/0, ::\/0/' \
    | on plain sh -c 'umask 077; cat >/root/plain-full.conf'
plan phone /root/phone-exit.conf
plan plain /root/plain-full.conf
note "phone plan: $(tr '\n' ';' <"$rig_logs/phone.plan")"
if grep -qx 'dns 203.0.113.53' "$rig_logs/phone.plan" && run phone ip route get 203.0.113.80 | grep -q 'dev wgm0' \
    && run plain ip route get 203.0.113.80 | grep -q 'dev wgm0'; then
    pass "devices: stock-phone took the 12-line exit profile (DNS line: 'dns 203.0.113.53'); both devices route 203.0.113.80 into their tunnel"
else
    fail "devices: the full-tunnel routes or the DNS line are missing"
fi
phone_mtu=$(mtu_of phone wgm0)

control() { # control <label>: the flagged device reaches the hub's own mesh addresses, v4 and v6
    local problems=() out
    run phone ping -c 2 -W 2 "$hub_v4" >/dev/null 2>&1 || problems+=("no ping to $hub_v4")
    run phone ping -6 -c 2 -W 2 "$hub_v6" >/dev/null 2>&1 || problems+=("no ping to $hub_v6")
    out=$(run phone python3 /rig/conn.py tcp "$hub_v4" 8007 3) || problems+=("TCP 8007 on $hub_v4: $out")
    out=$(run phone python3 /rig/conn.py tcp "$hub_v6" 8007 3) || problems+=("TCP 8007 on $hub_v6: $out")
    if [ "${#problems[@]}" = 0 ]; then
        pass "$1: the flagged device reaches the hub's own mesh addresses $hub_v4 and $hub_v6 (ping and TCP 8007)"
    else
        fail "$1: the flagged device does not reach the hub over the mesh: ${problems[*]}"
    fi
}
wait_for 10 run phone ping -c 1 -W 1 "$hub_v4" || true
wait_for 10 run plain ping -c 1 -W 1 "$hub_v4" || true
control "positive control"

# ----- NAT -----
rc=0; out=$(run phone python3 /rig/conn.py tcp 203.0.113.80 8001 3) || rc=$?
urc=0; uout=$(run phone python3 /rig/conn.py udp 203.0.113.53 53 3) || urc=$?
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
rc=0; out=$(run plain python3 /rig/conn.py tcp 203.0.113.80 8002 2) || rc=$?
sleep 0.3
plain_counts="hub from wgm-gw0 $(count hub 8002 gw); router any $(count router 8002 any); inet any $(count inet 8002 any)"
if [ "$rc" != 0 ] && [ "$(count hub 8002 gw)" -gt 0 ] && [ "$(count router 8002 any)" = 0 ] \
    && [ "$(count inet 8002 any)" = 0 ] && [ "$(logged tcp 8002 inet)" = 0 ]; then
    pass "unflagged: phone-plain, routing everything into its tunnel, reaches nothing outside: TCP 8002 '$out'; counters: $plain_counts"
else
    fail "unflagged: phone-plain's TCP 8002 '$out' (rc $rc); counters: $plain_counts"
fi

# ----- the private host on the uplink subnet -----
rc=0; out=$(run phone python3 /rig/conn.py tcp 10.77.0.20 8003 3) || rc=$?
sleep 0.3
took=${out##* }; took=${took%s}
nas_counts="hub from wgm-gw0 $(count hub 8003 gw); nas any $(count nas 8003 any)"
if [ "$rc" = 1 ] && fast "$took" && [ "$(count hub 8003 gw)" -gt 0 ] && [ "$(count nas 8003 any)" = 0 ] \
    && [ "$(logged tcp 8003 nas)" = 0 ]; then
    hub_out=$(run hub python3 /rig/conn.py tcp 10.77.0.20 8003 3 || true)
    pass "private host: the flagged device's TCP to nas 10.77.0.20:8003 is refused in under 1 s ('$out'), nothing arrives ($nas_counts); the hub itself reaches it: $hub_out"
else
    fail "private host: TCP to 10.77.0.20:8003 '$out' (rc $rc); counters: $nas_counts"
fi

# ----- the router's public face: the known limit -----
rc=0; out=$(run phone python3 /rig/conn.py tcp 203.0.113.254 8004 3) || rc=$?
sleep 0.3
face_counts="router 8004 hub/mesh $(count router 8004 hub)/$(count router 8004 mesh)"
if [ "$rc" = 0 ]; then
    limit "KNOWN LIMIT (ISSUES #82, DESIGN.md section 9.4), not a pass: the router's public face 203.0.113.254:8004 is reachable from the flagged device, as from a LAN host ($out; $face_counts)"
    [ "$(count router 8004 mesh)" = 0 ] || fail "public face: packets with a mesh source reached the router ($face_counts)"
else
    fail "public face: documented as reachable (section 9.4, ISSUES #82), but TCP to 203.0.113.254:8004 gave '$out' ($face_counts)"
fi

# ----- the MSS, both ways -----
# mss <port> <label>: sniffs on inet's interface and the phone's wgm0 while the phone connects to inet's
# <port>; sets syn_inet, synack_left, syn_phone and synack_phone, and mss_out to the connection's result.
mss() {
    local port=$1 label=$2 sniff_inet sniff_phone rc=0
    run inet python3 /rig/exit-sniff.py "$inet_if" "$port" --count 2 --timeout 8 \
        >"$rig_logs/sniff-inet-$label.out" 2>"$rig_logs/sniff-inet-$label.err" &
    sniff_inet=$!
    run phone python3 /rig/exit-sniff.py wgm0 "$port" --count 2 --timeout 8 \
        >"$rig_logs/sniff-phone-$label.out" 2>"$rig_logs/sniff-phone-$label.err" &
    sniff_phone=$!
    wait_for 5 grep -q listening "$rig_logs/sniff-inet-$label.err" || true
    wait_for 5 grep -q listening "$rig_logs/sniff-phone-$label.err" || true
    mss_out=$(run phone python3 /rig/conn.py tcp 203.0.113.80 "$port" 3) || rc=$?
    mss_out="$mss_out (rc $rc)"
    wait "$sniff_inet" "$sniff_phone" 2>/dev/null || true
    syn_inet=$(sed -n 's/^in syn .* mss \(.*\)$/\1/p' "$rig_logs/sniff-inet-$label.out" | head -n 1)
    synack_left=$(sed -n 's/^out syn-ack .* mss \(.*\)$/\1/p' "$rig_logs/sniff-inet-$label.out" | head -n 1)
    syn_phone=$(sed -n 's/^out syn .* mss \(.*\)$/\1/p' "$rig_logs/sniff-phone-$label.out" | head -n 1)
    synack_phone=$(sed -n 's/^in syn-ack .* mss \(.*\)$/\1/p' "$rig_logs/sniff-phone-$label.out" | head -n 1)
    note "sniff inet $inet_if (Ethernet), $label: $(tr '\n' ';' <"$rig_logs/sniff-inet-$label.out")"
    note "sniff phone wgm0 (bare IP), $label: $(tr '\n' ';' <"$rig_logs/sniff-phone-$label.out")"
}
if [ "$sockets" != ok ] || [ "$sniff_inet_ok" != ok ]; then
    skip "MSS: no AF_PACKET socket in the phone's or inet's container ('$sockets', '$sniff_inet_ok')"
else
    mss 8005 mtu1280
    if [[ $mss_out == ok* ]] && [ "$syn_inet" = 1240 ] && [ "$synack_phone" = 1240 ]; then
        pass "MSS: exactly 1240 both ways: the SYN arrives at inet with $syn_inet (it left the phone with $syn_phone, its wgm0 MTU $phone_mtu, so this direction shows only that nothing raised it), the SYN-ACK left inet with $synack_left and arrives at the phone with $synack_phone (the clamp to wgm-gw0's 1280)"
    else
        fail "MSS: SYN at inet '$syn_inet' (left the phone with '$syn_phone'), SYN-ACK left inet with '$synack_left' and arrived at the phone with '$synack_phone'; connection '$mss_out'"
    fi
    # The outbound clamp, which the namespace rig cannot show, since there the SYN leaves the phone at 1240
    # already: the phone's wgm0 raised to 1420, so its SYN carries 1380. nft's `rt mtu` takes the smaller of
    # the route out (up0, 1400) and the route back to the source (wgm-gw0, 1280), so the SYN reaches inet
    # with 1240, not 1360. Measured in this rig on 2026-12-02: with wgm-gw0 raised to 1420 by hand the same
    # SYN reached inet with 1360. The rig leaves wgm-gw0 alone, which the agent keeps at 1280.
    run phone ip link set wgm0 mtu 1420
    mss 8011 mtu1420
    run phone ip link set wgm0 mtu "$phone_mtu"
    if [[ $mss_out == ok* ]] && [ "$syn_phone" = 1380 ] && [ "$syn_inet" = 1240 ] && [ "$synack_phone" = 1240 ]; then
        pass "MSS: with the phone's wgm0 at 1420 its SYN leaves with $syn_phone and arrives at inet with $syn_inet, clamped on the way out to the smaller of the route to inet (up0, 1400) and the route back to the device (wgm-gw0, 1280); the SYN-ACK left inet with $synack_left and arrives with $synack_phone"
    else
        fail "MSS with the phone's wgm0 at 1420: SYN left the phone with '$syn_phone' and arrived at inet with '$syn_inet' (want 1380 and 1240), SYN-ACK left inet with '$synack_left' and arrived with '$synack_phone'; connection '$mss_out'"
    fi
fi

# ----- IPv6 to a non-mesh address -----
rc=0; out=$(run phone python3 /rig/conn.py tcp 2001:db8:ff::80 8006 3) || rc=$?
sleep 0.3
took=${out##* }; took=${took%s}
v6_hub=$(count hub 8006 gw) v6_inet=$(count inet 8006 any)
v6_counts="hub from wgm-gw0 $v6_hub; inet any $v6_inet"
# The hub's own connection, the control, comes after the counters were read.
hub_v6_out=$(run hub python3 /rig/conn.py tcp 2001:db8:ff::80 8006 3 || true)
if [ "$rc" = 1 ] && fast "$took" && [ "$v6_hub" -gt 0 ] && [ "$v6_inet" = 0 ] && [ "$(logged tcp 8006 inet)" = 1 ] \
    && [[ $hub_v6_out == ok* ]]; then
    pass "IPv6: the flagged device's TCP to [2001:db8:ff::80]:8006 is refused in under 1 s ('$out'), nothing arrives ($v6_counts); the hub itself reaches it: $hub_v6_out"
else
    fail "IPv6: TCP to [2001:db8:ff::80]:8006 '$out' (rc $rc); the hub: '$hub_v6_out'; counters: $v6_counts"
fi

control "positive control after the blocked cases"

# ----- a bare ACK with nf_conntrack_tcp_loose=0 -----
loose_key=net.netfilter.nf_conntrack_tcp_loose
loose_now=$(run hub cat /proc/sys/net/netfilter/nf_conntrack_tcp_loose 2>&1 || true)
if [ "$loose_now" != 0 ]; then
    skip "bare ACK: $loose_key reads '$loose_now' in the hub's container, not the 0 exit.yaml sets"
elif [ "$sockets" != ok ]; then
    skip "bare ACK: no raw socket in the phone's container ('$sockets')"
else
    run phone python3 /rig/ack.py "$phone_v4" 203.0.113.80 8008 3
    sleep 0.5
    ack_counts="hub from wgm-gw0 $(count hub 8008 gw); router mesh/hub/any $(count router 8008 mesh)/$(count router 8008 hub)/$(count router 8008 any)"
    if [ "$(count hub 8008 gw)" -ge 3 ] && [ "$(count router 8008 mesh)" = 0 ]; then
        pass "bare ACK: with $loose_key=0 (set by exit.yaml for the whole run), three bare ACKs from the flagged device reach the hub and none leaves with a mesh source ($ack_counts)"
    else
        fail "bare ACK: with $loose_key=0: $ack_counts"
    fi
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
idle_faults=$(faults)
idle_text="applies ${idle_metrics% *} -> $end_count, host_changed ${idle_metrics#* } -> ${end_metrics#* }, inet wgmesh handle $idle_handle -> $end_handle, inet wgmesh-exit handle ${idle_exit_handle:-none} -> ${end_exit_handle:-none}, faults (exit, forwarding) $idle_faults, over $((SECONDS - idle_since)) s"
if [ "$end_count" -ge $((start_count + 2)) ] && [ "${end_metrics#* }" = "${idle_metrics#* }" ] \
    && [ -n "$idle_handle" ] && [ "$end_handle" = "$idle_handle" ] && [ "$end_exit_handle" = "$idle_exit_handle" ] \
    && [ "$idle_faults" = "[] []" ]; then
    pass "idle: the applies after the grant rewrite nothing and report no fault: $idle_text"
else
    fail "idle: $idle_text"
    { run hub grep 'devices brought to the netmap' /var/log/wgmeshd.log | tail -n 3 | sed 's/^/      hub agent: /'; } || true
fi

# ----- doctor, as root in the hub's container (the image has no ufw) -----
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
run hub wgmesh doctor >"$rig_logs/doctor.out" 2>&1 || true
grep -i 'exit\|up0' "$rig_logs/doctor.out" | sed 's/^/      doctor: /' || true
doctor_diff=$(exit_lines_differ "$rig_logs/doctor.out" \
    "ok|1 exit device(s) go out through $uplink, whose forwarding flag is on; the agent found $uplink on and leaves it on when the exit ends" \
    "info|ufw is not installed: it drops none of the exit's packets" \
    "ok|no forward chain of another table drops the exit's packets by its policy")
if grep -q 'inet wgmesh-exit' "$rig_logs/doctor.out"; then
    doctor_diff+="${doctor_diff:+;}a line names inet wgmesh-exit"
fi
if [ -z "$doctor_diff" ]; then
    pass "doctor: exactly the three exit lines of section 9.2 for a flag found on, in order and no other: $uplink's flag on, found on and left on, [info] ufw not installed, [ok] no other forward chain drops; no line names inet wgmesh-exit"
else
    fail "doctor: the exit lines differ from section 9.2's for a flag found on: $doctor_diff (output in the log directory, doctor.out)"
fi

# ----- the grant ends -----
# A session the device opened before, to inet's echo listener, must stall within 2 s of the command's exit.
# The command is timed inside the hub's container, the session inside the phone's: one clock.
compose exec -d phone sh -c 'exec python3 /rig/session.py 203.0.113.80 8010 >/root/session.log 2>&1'
session_up=0
wait_for 10 run phone grep -q '^echo ' /root/session.log && session_up=1
timed=$(run hub sh -c 'start=$(date +%s.%N); wgmesh admin device exit phone off --passphrase-file /root/passphrase \
    >/root/off.out 2>/root/off.err; rc=$?; echo "$start $(date +%s.%N) $rc"')
read -r off_start off_end off_rc <<<"$timed"
run hub cat /root/off.out >"$rig_logs/off.out" || true
if [ "$off_rc" != 0 ]; then
    fail "off: wgmesh admin device exit phone off: $(run hub cat /root/off.err | tr '\n' ' ')"
fi
wait_for 15 run phone grep -q '^done ' /root/session.log || true
run phone cat /root/session.log >"$rig_logs/session.log" || true
run phone pkill -f /rig/session.py >/dev/null 2>&1 || true
judge='
import sys
start, done = float(sys.argv[1]), float(sys.argv[2])
echoed, silent, last, closed, late = False, None, None, False, None
for line in open(sys.argv[3]):
    w = line.split()
    if w[:1] == ["echo"]:
        echoed = True
    elif w[:1] == ["silent"]:
        silent, last = float(w[1]), float(w[3])
    elif w[:1] == ["closed"]:
        closed = True
    elif w[:1] == ["done"]:
        late = int(w[3])
if not echoed or closed or silent is None or late is None:
    why = "got no echo" if not echoed else "was closed" if closed else "never stalled" if silent is None else "did not end"
    print("the session %s; off took %.0f ms" % (why, (done - start) * 1000))
    sys.exit(1)
ms = lambda t: "%+.0f ms" % ((t - done) * 1000)
print("off took %.0f ms; from its exit, the last echoed byte was sent at %s and the first unanswered one at %s; %d late echo bytes in the 3 s after" % ((done - start) * 1000, ms(last), ms(silent), late))
sys.exit(0 if start < silent <= done + 2.0 and late == 0 else 1)
'
if [ "$session_up" != 1 ]; then
    fail "off: the device's session to inet's echo listener 203.0.113.80:8010 got no echo before the grant ended: $(tr '\n' ' ' <"$rig_logs/session.log")"
elif verdict=$(python3 -c "$judge" "$off_start" "$off_end" "$rig_logs/session.log"); then
    pass "off: the device's session to inet's echo listener, open through the exit, stalls within 2 s of device exit phone off: $verdict"
else
    fail "off: the device's session to 203.0.113.80:8010: $verdict"
    sed 's/^/      session: /' "$rig_logs/session.log"
fi

ended() {
    hub_status | json 'd["exit"]["spokes"] == [] and (d["exit"]["flags"] or {}).get("owned") == [] and not (d["exit"]["flags"] or {}).get("exit_table")' \
        | grep -qx True
}
wait_for 10 ended || true
sleep 1
off_json=$(hub_status | json 'json.dumps(d["exit"])')
spoke_exit=$(hub_status | json '[s["exit"] for s in d["spokes"] if s["name"] == "phone"]')
t2=$(table_text)
flags_off="ip_forward=$(fwd ip_forward), all=$(fwd conf/all/forwarding), default=$(fwd conf/default/forwarding), $uplink=$(uplink_flag)"
off_faults=$(faults)
problems=()
[ "$t2" = "$t0" ] || problems+=("table inet wgmesh differs from T0: $(diff <(echo "$t0") <(echo "$t2") | head -n 6 | tr '\n' ' ')")
grep -q 'type nat' <<<"$t2" && problems+=("the nat chain is still there")
[ "$spoke_exit" = "[False]" ] || problems+=("spokes[phone].exit is $spoke_exit")
grep -q 'AllowedIPs' "$rig_logs/off.out" || problems+=("the command printed no AllowedIPs to restore")
exit_table_present && problems+=("table inet wgmesh-exit stands")
record_has_uplink && problems+=("the record lists $uplink")
[ "$flags_off" = "ip_forward=1, all=1, default=1, $uplink=1" ] || problems+=("forwarding $flags_off")
[ "$off_faults" = "[] []" ] || problems+=("faults (exit, forwarding) $off_faults")
rc=0; out=$(run phone python3 /rig/conn.py tcp 203.0.113.80 8009 2) || rc=$?
sleep 0.3
[ "$rc" != 0 ] || problems+=("the device still reaches inet: $out")
[ "$(count hub 8009 gw)" -gt 0 ] || problems+=("the device's TCP 8009 did not reach the hub")
[ "$(count inet 8009 any)" = 0 ] || problems+=("inet counted $(count inet 8009 any) packets on 8009")
if [ "${#problems[@]}" = 0 ]; then
    pass "off: device exit phone off wrote and cleared nothing ($flags_off), no table inet wgmesh-exit ever stood, no fault; table inet wgmesh is T0 again byte for byte, without the nat chain; status exit $off_json; the device's TCP 8009 reaches the hub and nothing outside ('$out')"
else
    fail "off: $(IFS=';'; echo "${problems[*]}"); status exit $off_json"
fi
note "off printed: $(grep -E 'internet exit off|AllowedIPs' "$rig_logs/off.out" | tr '\n' ' ')"

if run hub grep -q 'panicked' /var/log/wgmeshd.log /var/log/wgmesh-coord.log 2>/dev/null; then fail "a daemon panicked"; fi
run hub pgrep -x wgmeshd >/dev/null || fail "the hub's agent is no longer running"
echo "exit rig: $failures failure(s)"
[ "$failures" = 0 ]
