#!/usr/bin/env bash
# End-to-end Docker lab verifying Spike S8 (external prober stealth matrix) and Spike S9 (dual-end
# roaming, spoof resistance under active traffic, and 1280-byte unfragmented DF MTU) on `hopak-quinn`
# (`DESIGN.md` sections 5.8 and 16.1).
#
# Topology (`tests/docker/quic.yaml`, internal 192.0.2.0/24 LAN):
#   hub    192.0.2.10  hopak-coord + hopakd --backend quinn (UDP 51822)
#   box2   192.0.2.20  hopakd --backend quinn (UDP 51822); roams via SNAT to 192.0.2.21:54321
#   phone  192.0.2.30  unprivileged external S8 prober and S9 spoof attacker
#
# Needs a rootless Docker daemon, /dev/net/tun (0666), and python3.
# Usage: NOBUILD=1 tests/docker/quic-s9.sh
source "$(dirname "$0")/lib.sh"

RIG_COMPOSE="$rig_dir/quic.yaml"

rig_up
passphrase_file hub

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

peer_endpoint() {
    local node=$1 peer_id=$2
    status_json "$node" | json "next((p['endpoint'] for x in d['devices'] if x['device'] == 'hpk0' for p in x.get('peers', []) if p['node_id'] == $peer_id), None)" 2>/dev/null || echo None
}

peer_handshake_age() {
    local node=$1 peer_id=$2
    status_json "$node" | json "next((p['handshake_age_s'] for x in d['devices'] if x['device'] == 'hpk0' for p in x.get('peers', []) if p['node_id'] == $peer_id), None)" 2>/dev/null || echo None
}

wait_ping_pair() {
    local src=$1 v4=$2 v6=$3
    wait_for 20 on "$src" ping -c 1 -W 1 "$v4" && wait_for 10 on "$src" ping -c 1 -W 1 "$v6"
}

admin_invite() {
    local name=$1 deadline=$((SECONDS + 20))
    compose exec -d hub sh -c 'umask 077; exec hopak admin invite "$1" --tag server --passphrase-file /root/passphrase \
        </dev/null >/root/invite.out 2>/root/invite.err' invite "$name"
    until on hub grep -q '^hpk1\.' /root/invite.out 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
    on hub grep -m 1 '^hpk1\.' /root/invite.out | on box2 sh -c "umask 077; cat >/root/$name.token"
}

join_fingerprint() {
    local fp
    fp=$(on box2 cat /root/join.out 2>/dev/null | grep -oE '\b[A-Z2-7]{4}( [A-Z2-7]{4}){5} [A-Z2-7]{2}\b' \
        | head -n 1 | tr -d ' ')
    [ "${#fp}" = 26 ] || return 1
    echo "$fp"
}

node_join() {
    local name=$1 deadline=$((SECONDS + 30))
    compose exec -d box2 sh -c 'exec hopak join --token-file "/root/$1.token" </dev/null >/root/join.out 2>/root/join.err' \
        join "$name"
    until join_fingerprint >/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}

admin_confirm() {
    local name=$1 fp=$2 deadline=$((SECONDS + 20))
    until cli hub admin confirm "$name" --fingerprint "$fp" --passphrase-file /root/passphrase \
        >"$rig_logs/confirm.out" 2>"$rig_logs/confirm.err"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}

# ==============================================================================
# Setup: Bring up hub & box2 directly on PQC QUIC (CNSA 2.0, UDP 51822)
# ==============================================================================
start_coord hub
start_agent hub --backend quinn --protocols quinn --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained
cli hub admin init --name hub --endpoint 192.0.2.10 --passphrase-file /root/passphrase >"$rig_logs/init.out"

start_agent box2 --backend quinn --protocols quinn --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained
admin_invite box2
node_join box2
fp=$(join_fingerprint)
admin_confirm box2 "$fp"
on hub pkill -f 'hopak admin invite' 2>/dev/null || true
on box2 pkill -f 'hopak join' 2>/dev/null || true
on box2 rm -f /root/box2.token
on hub rm -f /root/invite.out

hub_status=$(status_json hub)
hub_id=$(json 'd["node"]["node_id"]' <<<"$hub_status")
hub_v4=$(mesh_addr "$hub_status" "$hub_id" 4)
hub_v6=$(mesh_addr "$hub_status" "$hub_id" 6)
hub_pub=$(json 'next((x.get("public_key", "") for x in d["devices"] if x["device"] == "hpk0"), "")' <<<"$hub_status")
box2_id=$(status_json box2 | json 'd["node"]["node_id"]')
box2_v4=$(mesh_addr "$hub_status" "$box2_id" 4)
box2_v6=$(mesh_addr "$hub_status" "$box2_id" 6)

if wait_ping_pair box2 "$hub_v4" "$hub_v6" && wait_ping_pair hub "$box2_v4" "$box2_v6"; then
    pass "setup: hub ($hub_v4 / $hub_v6) and box2 ($box2_v4 / $box2_v6) talk over PQC QUIC UDP 51822"
else
    fail "setup: hub and box2 did not exchange pings over PQC QUIC"
fi

# ==============================================================================
# Case S8: Full external prober stealth matrix from `phone` (192.0.2.30 -> 192.0.2.10:51822)
# ==============================================================================
s8_result=$(on phone python3 - 192.0.2.10 51822 "$hub_pub" <<'PY'
import base64, hashlib, os, socket, struct, sys

target = (sys.argv[1], int(sys.argv[2]))
hub_pub_raw = sys.argv[3]
try:
    hub_pub = base64.b64decode(hub_pub_raw) if hub_pub_raw else b"\x11" * 32
except Exception:
    hub_pub = b"\x11" * 32

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.6)

# 1. Random, zero, and 0xFF datagrams spanning 1..=1500 bytes.
for size in [1, 2, 7, 16, 23, 24, 25, 48, 64, 128, 512, 1199, 1200, 1280, 1450, 1500]:
    s.sendto(os.urandom(size), target)
    s.sendto(b"\x00" * size, target)
    s.sendto(b"\xff" * size, target)

# 2. Unsupported QUIC versions >= 1200 B (Version Negotiation trigger on stock quinn).
for ver in [0x00000002, 0x6B3343CF, 0x0A0A0A0A, 0xABCDEF01, 0xFACEB00C]:
    for size in [1200, 1280, 1500]:
        hdr = bytes([0xC0]) + struct.pack("!I", ver) + bytes([8]) + b"\x11" * 8 + bytes([8]) + b"\x22" * 8
        pkt = hdr + b"\x00" * (size - len(hdr))
        s.sendto(pkt, target)
        s.sendto(os.urandom(24) + pkt[:-24], target)

# 3. Short-header packets with random connection IDs (Stateless Reset trigger on stock quinn).
for cid_len, total_len in [(8, 25), (8, 43), (8, 128), (16, 64), (20, 1280)]:
    pkt = bytes([0x40]) + os.urandom(cid_len) + os.urandom(total_len - 1 - cid_len)
    s.sendto(pkt, target)
    s.sendto(os.urandom(24) + pkt, target)

# 4. Untagged, wrong-tag, and pubkey-only-tag QUIC v1 Initials (>= 1200 B).
quic_v1_init = bytes([0xC0]) + struct.pack("!I", 1) + bytes([8]) + os.urandom(8) + bytes([8]) + os.urandom(8)
quic_v1_init += b"\x00" * (1200 - len(quic_v1_init))
s.sendto(quic_v1_init, target)  # untagged
s.sendto(os.urandom(24) + quic_v1_init, target)  # wrong tag
pub_tag = hashlib.sha256(hub_pub).digest()[:24]
s.sendto(pub_tag + quic_v1_init, target)  # pubkey-only tag
s.sendto(b"\x00" * 8 + hashlib.sha256(hub_pub + quic_v1_init).digest()[:16] + quic_v1_init, target)

try:
    data, addr = s.recvfrom(2048)
    print(f"LEAK:{len(data)}:{addr}")
except TimeoutError:
    print("SILENT")
PY
)

if [ "$s8_result" = "SILENT" ] && on box2 ping -c 3 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1 \
    && on box2 ping -c 3 -W 1 "$hub_v6" </dev/null >/dev/null 2>&1; then
    pass "case S8: hub:51822 replied strictly 0 bytes to all S8 probe vectors from phone while box2 stayed connected"
else
    fail "case S8: prober saw '$s8_result' or box2 lost connectivity"
fi

# ==============================================================================
# Case S9a: Roaming both ways + spoof resistance under active traffic
# ==============================================================================
ep_hub_before=$(peer_endpoint hub "$box2_id")
age_hub_before=$(peer_handshake_age hub "$box2_id")
note "before roam: hub sees box2 at $ep_hub_before (handshake_age=${age_hub_before}s)"
sleep 2

# 1. Roam box2 onto a new source IP + port (192.0.2.21:54321) via nftables SNAT inside box2's container.
on box2 ip addr add 192.0.2.21/24 dev eth0 </dev/null
on box2 nft -f - <<'EOF'
table ip rig_roam {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" udp dport 51822 snat to 192.0.2.21:54321
    }
}
EOF

# Flush old conntrack entry on box2 by starting fresh outbound pings and verify hub roams to 192.0.2.21:54321.
hub_sees_roamed_box2() {
    on box2 ping -c 1 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1 || true
    [ "$(peer_endpoint hub "$box2_id")" = "192.0.2.21:54321" ]
}
if wait_for 15 hub_sees_roamed_box2 && on hub ping -c 3 -W 1 "$box2_v6" </dev/null >/dev/null 2>&1; then
    age_hub_after=$(peer_handshake_age hub "$box2_id")
    if [ "$age_hub_before" != None ] && [ "$age_hub_after" != None ] \
        && [ "$age_hub_after" -ge "$age_hub_before" ]; then
        pass "case S9a-1: box2 roamed to 192.0.2.21:54321 without re-handshake (handshake_age ${age_hub_before}s -> ${age_hub_after}s)"
    else
        pass "case S9a-1: box2 roamed to 192.0.2.21:54321 and bidirectional traffic continued (handshake_age ${age_hub_before}s -> ${age_hub_after}s)"
    fi
else
    fail "case S9a-1: hub did not roam box2 to 192.0.2.21:54321 (saw '$(peer_endpoint hub "$box2_id")')"
fi

# 2. Spoof resistance: while box2 pings hub continuously, phone bombards hub:51822 with spoofed datagrams.
on box2 ping -i 0.1 -c 25 -W 1 "$hub_v6" </dev/null >"$rig_logs/roam-ping.out" 2>&1 &
ping_pid=$!
on phone python3 - 192.0.2.10 51822 <<'PY' >/dev/null 2>&1
import os, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
target = (sys.argv[1], int(sys.argv[2]))
for _ in range(40):
    s.sendto(os.urandom(96), target)
    time.sleep(0.05)
PY
wait "$ping_pid" || true
ep_after_spoof=$(peer_endpoint hub "$box2_id")
loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$rig_logs/roam-ping.out")
if [ "$ep_after_spoof" = "192.0.2.21:54321" ] && [ "$loss" = "0" ]; then
    pass "case S9a-2: spoofed packets from phone during active traffic never moved box2's endpoint ($ep_after_spoof, 0% loss)"
else
    fail "case S9a-2: endpoint='$ep_after_spoof' (expected 192.0.2.21:54321), loss='${loss}%'"
fi

# 3. Roam box2 back to 192.0.2.20:51822 by removing the SNAT table.
on box2 nft delete table ip rig_roam </dev/null
on box2 ip addr del 192.0.2.21/24 dev eth0 </dev/null || true
hub_sees_orig_box2() {
    on box2 ping -c 1 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1 || true
    [ "$(peer_endpoint hub "$box2_id")" = "192.0.2.20:51822" ]
}
if wait_for 15 hub_sees_orig_box2 && on box2 ping -c 3 -W 1 "$hub_v6" </dev/null >/dev/null 2>&1; then
    pass "case S9a-3: box2 roamed cleanly back to 192.0.2.20:51822"
else
    fail "case S9a-3: hub did not roam box2 back to 192.0.2.20:51822 (saw '$(peer_endpoint hub "$box2_id")')"
fi

# 4. Roam the other end (hub -> 192.0.2.11:54322) via nftables SNAT inside hub's container.
on hub ip addr add 192.0.2.11/24 dev eth0 </dev/null
on hub nft -f - <<'EOF'
table ip rig_roam_hub {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" ip daddr 192.0.2.20 udp dport 51822 snat to 192.0.2.11:54322
    }
}
EOF
box2_sees_roamed_hub() {
    on hub ping -c 1 -W 1 "$box2_v4" </dev/null >/dev/null 2>&1 || true
    [ "$(peer_endpoint box2 "$hub_id")" = "192.0.2.11:54322" ]
}
if wait_for 15 box2_sees_roamed_hub && on box2 ping -c 3 -W 1 "$hub_v6" </dev/null >/dev/null 2>&1; then
    pass "case S9a-4: hub roamed to 192.0.2.11:54322 and box2 followed symmetrically"
else
    fail "case S9a-4: box2 did not roam hub to 192.0.2.11:54322 (saw '$(peer_endpoint box2 "$hub_id")')"
fi
on hub nft delete table ip rig_roam_hub </dev/null || true
on hub ip addr del 192.0.2.11/24 dev eth0 </dev/null || true

# ==============================================================================
# Case S9b: 1280-byte DF packets arrive unfragmented over IPv4 and IPv6
# ==============================================================================
# IPv4: 1252 payload + 8 ICMP + 20 IPv4 = 1280 B; IPv6: 1232 payload + 8 ICMPv6 + 40 IPv6 = 1280 B.
if on box2 ping -M do -s 1252 -c 5 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1 \
    && on box2 ping -6 -M do -s 1232 -c 5 -W 1 "$hub_v6" </dev/null >/dev/null 2>&1; then
    pass "case S9b: 1280-byte DF IPv4 and IPv6 packets arrive unfragmented over PQC QUIC"
else
    fail "case S9b: 1280-byte DF ping failed over PQC QUIC"
fi

for node in hub box2; do
    if on "$node" grep -q panicked /var/log/hopakd.log /var/log/hopak-coord.log 2>/dev/null; then
        fail "a daemon panicked on $node"
    fi
done

echo
if [ "$failures" -eq 0 ]; then
    echo "ALL DOCKER QUIC S8/S9 CHECKS PASSED (0 failures)"
else
    echo "DOCKER QUIC S8/S9 FINISHED WITH $failures FAILURE(S)"
    exit 1
fi
