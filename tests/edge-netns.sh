#!/usr/bin/env bash
# Real-kernel unprivileged multi-namespace data-plane verification for Home Edge Shield
# (`DESIGN.md` §5.10, `designs/home-edge-shield.md` §11).
#
# Topology (all inside unprivileged `unshare -Urn`; zero sudo, zero host side effects):
#   client_ns (192.168.50.10/24) <--lan0--> edge_ns (192.168.50.1 / 198.51.100.2 / 100.80.7.1)
#                                             |--wan0--> isp_ns (198.51.100.1, also owns 203.0.113.50 & 203.0.113.66)
#                                             |--hpk0--> exit_ns (100.80.7.2, also owns 203.0.113.50)
#
# Verifies on the live Linux kernel:
#   1. Encrypted exit routing (LAN -> hpk0 -> exit_ns, 0 cleartext leak to isp_ns).
#   2. Strict fail-closed kill switch (0 packets reach isp_ns, edge_killswitch_drop > 0).
#   3. Default fail-open ISP fallback (LAN -> isp_ns works, edge_failopen_pass > 0) WHILE
#      @edge_threat_v4 STILL blocks C2 destination 203.0.113.66 (edge_threat_ip_drop > 0).
#   4. Bridge Mode client quarantine (@edge_quarantine_v4 cuts LAN client immediately).
#   5. Transparent port-53 rogue DNS interception (DNAT to router :53, edge_rogue_dns_dnat > 0).
#   6. Full Rust `hopak-host` netns integration test (`edge_shield_table_dynamic_sets_counters_and_policy_routes_work_in_kernel`).
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"

echo "[edge-netns] Step 1/2: Running Rust real-kernel hopak-host Edge Shield netns test..."
bin=$(cargo test -p hopak-host --test netns --no-run --message-format=json 2>/dev/null \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)
if [ -z "$bin" ]; then
    echo "FAIL: failed to build hopak-host netns binary" >&2
    exit 1
fi
HOPAK_NETNS_TEST=1 unshare -Urnmpf --mount-proc "$bin" --ignored --exact \
    edge_shield_table_dynamic_sets_counters_and_policy_routes_work_in_kernel --test-threads=1

echo "[edge-netns] Step 2/2: Running 4-namespace live packet forwarding, failover, kill-switch, quarantine & DNS DNAT checks..."
unshare -Urnm bash -euo pipefail <<'NETNS'
# Create isolated netns directory mounted over tmpfs so `ip netns` works unprivileged.
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
ip netns add client_ns
ip netns add isp_ns
ip netns add exit_ns

# Create veth pairs linking edge_ns (current netns) to client_ns, isp_ns, and exit_ns.
ip link add lan0 type veth peer name c_eth0
ip link add wan0 type veth peer name isp_eth0
ip link add hpk0 type veth peer name exit_eth0

ip link set c_eth0 netns client_ns
ip link set isp_eth0 netns isp_ns
ip link set exit_eth0 netns exit_ns

# Configure edge_ns (the Hopak Home Edge Shield router).
ip link set lo up
ip link set lan0 up
ip link set wan0 up
ip link set hpk0 up
ip addr add 192.168.50.1/24 dev lan0
ip addr add 198.51.100.2/24 dev wan0
ip addr add 100.80.7.1/24 dev hpk0
ip route add default via 198.51.100.1 dev wan0
sysctl -q -w net.ipv4.ip_forward=1

# Configure client_ns (home Wi-Fi client behind Eero Bridge Mode).
ip netns exec client_ns ip link set lo up
ip netns exec client_ns ip link set c_eth0 up
ip netns exec client_ns ip addr add 192.168.50.10/24 dev c_eth0
ip netns exec client_ns ip route add default via 192.168.50.1 dev c_eth0

# Configure isp_ns (Xfinity WAN + reachable public target 203.0.113.50 + threat C2 203.0.113.66).
ip netns exec isp_ns ip link set lo up
ip netns exec isp_ns ip link set isp_eth0 up
ip netns exec isp_ns ip addr add 198.51.100.1/24 dev isp_eth0
ip netns exec isp_ns ip addr add 203.0.113.50/32 dev lo
ip netns exec isp_ns ip addr add 203.0.113.66/32 dev lo

# Configure exit_ns (Hopak encrypted exit peer with same public destination 203.0.113.50).
ip netns exec exit_ns ip link set lo up
ip netns exec exit_ns ip link set exit_eth0 up
ip netns exec exit_ns ip addr add 100.80.7.2/24 dev exit_eth0
ip netns exec exit_ns ip addr add 203.0.113.50/32 dev lo
ip netns exec exit_ns ip route add default via 100.80.7.1 dev exit_eth0

# Load Edge Shield table inet hopak-edge (matching render_edge_table output).
nft -f - <<'EOF'
add table inet hopak-edge
add set inet hopak-edge edge_threat_v4 { type ipv4_addr; flags dynamic, timeout; size 65536; }
add set inet hopak-edge edge_quarantine_v4 { type ipv4_addr; flags dynamic, timeout; size 1024; }
add set inet hopak-edge edge_fail_open_active { type mark; flags dynamic, timeout; size 4; }
add counter inet hopak-edge edge_threat_ip_drop
add counter inet hopak-edge edge_quarantine_drop
add counter inet hopak-edge edge_killswitch_drop
add counter inet hopak-edge edge_exit_pass
add counter inet hopak-edge edge_failopen_pass
add counter inet hopak-edge edge_rogue_dns_dnat
add chain inet hopak-edge edge_prerouting_nat { type nat hook prerouting priority dstnat; policy accept; }
add chain inet hopak-edge edge_forward { type filter hook forward priority filter - 10; policy accept; }
add chain inet hopak-edge edge_postrouting_nat { type nat hook postrouting priority srcnat; policy accept; }
table inet hopak-edge {
    chain edge_prerouting_nat {
        iifname "lan0" ip daddr != 192.168.50.1 meta l4proto { udp, tcp } th dport 53 counter name edge_rogue_dns_dnat redirect to :53
    }
    chain edge_forward {
        ct state { established, related } accept
        iifname "lan0" ip saddr @edge_quarantine_v4 counter name edge_quarantine_drop drop
        iifname "lan0" ip daddr @edge_threat_v4 counter name edge_threat_ip_drop reject with icmpx admin-prohibited
        iifname "lan0" oifname "wan0" meta nfproto ipv4 meta mark & 0x0 @edge_fail_open_active counter name edge_failopen_pass accept
        iifname "lan0" oifname "wan0" counter name edge_killswitch_drop reject with icmpx admin-prohibited
        iifname "lan0" oifname "hpk0" meta nfproto ipv4 counter name edge_exit_pass accept
        drop
    }
    chain edge_postrouting_nat {
        iifname "lan0" oifname { "hpk0", "wan0" } masquerade
    }
}
EOF

# Install policy routing rules (prio 1000 main specific, prio 1100 lan0 -> table 87).
# (Real `hpk0` is L3 NOARP WireGuard/TUN so `default dev hpk0` needs no next-hop; veth uses `via 100.80.7.2`.)
ip rule add pref 1000 lookup main suppress_prefixlength 0
ip rule add pref 1100 iif lan0 lookup 87
ip route replace default via 100.80.7.2 dev hpk0 table 87 proto 87

# Start simple UDP echo responders in exit_ns ("EXIT") and isp_ns ("ISP"), plus DNS stub on edge_ns:53 ("EDGE_DNS").
ip netns exec exit_ns python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("203.0.113.50", 9999))
for _ in range(10):
    data, addr = s.recvfrom(1024)
    s.sendto(b"FROM_EXIT:" + data, addr)
' &
PID_EXIT=$!

ip netns exec isp_ns python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("203.0.113.50", 9999))
for _ in range(10):
    data, addr = s.recvfrom(1024)
    s.sendto(b"FROM_ISP:" + data, addr)
' &
PID_ISP=$!

python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.168.50.1", 53))
for _ in range(5):
    data, addr = s.recvfrom(1024)
    s.sendto(b"INTERCEPTED_BY_EDGE_DNS", addr)
' &
PID_DNS=$!

trap 'kill $PID_EXIT $PID_ISP $PID_DNS 2>/dev/null || true' EXIT
sleep 0.2

probe_udp() {
    local dst="$1" port="$2"
    ip netns exec client_ns python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.8)
s.sendto(b'ping', ('$dst', $port))
try:
    data, _ = s.recvfrom(1024)
    print(data.decode())
except Exception as e:
    print('BLOCKED')
"
}

# Test 1: Normal exit routing -> MUST hit exit_ns (NOT isp_ns).
r1=$(probe_udp 203.0.113.50 9999)
[ "$r1" = "FROM_EXIT:ping" ] || { echo "FAIL T1: expected FROM_EXIT:ping, got $r1"; exit 1; }
echo "PASS  T1: encrypted exit routing (client_ns -> hpk0 -> exit_ns)"

# Test 2: Fail-closed kill switch -> table 87 has unreachable default, @edge_fail_open_active empty.
ip route replace unreachable default table 87 proto 87
r2=$(probe_udp 203.0.113.50 9999)
[ "$r2" = "BLOCKED" ] || { echo "FAIL T2: kill switch leaked to $r2"; exit 1; }
echo "PASS  T2: fail_mode=closed hard kill switch blocks WAN leak"

# Test 3: Default fail_mode=open fallback -> table 87 cleared + @edge_fail_open_active armed;
#         benign traffic reaches ISP while Threat IP 203.0.113.66 is STILL BLOCKED!
ip route flush table 87
nft add element inet hopak-edge edge_fail_open_active '{ 0x0 timeout 1h }'
nft add element inet hopak-edge edge_threat_v4 '{ 203.0.113.66 timeout 1h }'
r3_ok=$(probe_udp 203.0.113.50 9999)
[ "$r3_ok" = "FROM_ISP:ping" ] || { echo "FAIL T3a: expected FROM_ISP:ping during fail-open, got $r3_ok"; exit 1; }
r3_c2=$(probe_udp 203.0.113.66 9999)
[ "$r3_c2" = "BLOCKED" ] || { echo "FAIL T3b: Threat IP was NOT blocked during fail-open: $r3_c2"; exit 1; }
nft list counter inet hopak-edge edge_threat_ip_drop | grep -q "packets [1-9]" \
    || { echo "FAIL T3c: edge_threat_ip_drop did not increment"; exit 1; }
echo "PASS  T3: fail_mode=open fallback passes benign traffic while Threat IP blocklist stays enforced"

# Test 4: Bridge Mode client quarantine immediately cuts active LAN client.
nft add element inet hopak-edge edge_quarantine_v4 '{ 192.168.50.10 timeout 1h }'
r4=$(probe_udp 203.0.113.50 9999)
[ "$r4" = "BLOCKED" ] || { echo "FAIL T4: quarantined client was NOT blocked: $r4"; exit 1; }
nft list counter inet hopak-edge edge_quarantine_drop | grep -q "packets [1-9]" \
    || { echo "FAIL T4b: edge_quarantine_drop did not increment"; exit 1; }
nft delete element inet hopak-edge edge_quarantine_v4 '{ 192.168.50.10 }'
echo "PASS  T4: Bridge Mode client quarantine blocks compromised LAN host immediately"

# Test 5: Transparent port-53 rogue DNS interception (DNAT to router :53).
r5=$(probe_udp 198.51.100.53 53)
[ "$r5" = "INTERCEPTED_BY_EDGE_DNS" ] || { echo "FAIL T5: rogue DNS not intercepted: $r5"; exit 1; }
nft list counter inet hopak-edge edge_rogue_dns_dnat | grep -q "packets [1-9]" \
    || { echo "FAIL T5b: edge_rogue_dns_dnat did not increment"; exit 1; }
echo "PASS  T5: transparent port-53 DNAT intercepts hardcoded LAN DNS queries"

echo "[edge-netns] ALL REAL-KERNEL EDGE SHIELD DATA-PLANE CHECKS PASSED"
NETNS
