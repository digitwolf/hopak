#!/usr/bin/env bash
# End-to-end Docker lab verifying:
#   1. Kernel WireGuard baseline (--backend kernel, UDP 51821)
#   2. Post-Quantum QUIC SelfIssued CNSA 2.0 (--backend quinn, separate UDP socket 51822, stealth check)
#   3. Post-Quantum QUIC OwnerCa CNSA 2.0 (hopak admin quic-ca + <state_dir>/settings + revocation)
#   4. Dual-protocol hub (hpk0 PQC QUIC UDP 51822 + hpk-gw0 stock WireGuard spoke UDP 51820 simultaneously)
#   5. Real TCP bulk throughput, RTT latency, and CPU efficiency comparison across containers.
#
# Needs a rootless Docker daemon, /dev/net/tun (0666), and python3.
# Usage: NOBUILD=1 tests/docker/quic.sh
source "$(dirname "$0")/lib.sh"

RIG_COMPOSE="$rig_dir/quic.yaml"
BENCH_MIB="${BENCH_MIB:-64}"

rig_up
passphrase_file hub

# Helper: measure single-stream TCP goodput (Mbps) + RTT (ms) + hopakd CPU usage between box2 and hub.
measure_tunnel() {
    local label=$1 target_ip=$2
    local ping_out rtt_avg
    ping_out=$(on box2 ping -c 20 -i 0.02 -W 1 "$target_ip" 2>&1 || true)
    rtt_avg=$(printf '%s\n' "$ping_out" | sed -n 's|.*= [0-9.]*/\([0-9.]*\)/.*|\1|p')
    [ -n "$rtt_avg" ] || rtt_avg="ERR"

    # Start Python TCP sink on hub (port 9901, allowed by Policy::INIT for members).
    on hub python3 - "$target_ip" <<'PY' >/dev/null 2>&1 &
import socket, sys
bind_ip = sys.argv[1]
fam = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((bind_ip, 9901))
s.listen(1)
s.settimeout(30)
conn, _ = s.accept()
buf = bytearray(262144)
while True:
    n = conn.recv_into(buf)
    if n == 0:
        break
conn.close()
s.close()
PY
    local srv_pid=$!
    sleep 0.3

    local cpu_hub_before cpu_box_before
    cpu_hub_before=$(on hub sh -c 'p=$(pgrep -x hopakd); awk "{print \$14+\$15}" /proc/$p/stat 2>/dev/null || echo 0')
    cpu_box_before=$(on box2 sh -c 'p=$(pgrep -x hopakd); awk "{print \$14+\$15}" /proc/$p/stat 2>/dev/null || echo 0')

    local mbps
    mbps=$(on box2 python3 - "$target_ip" "$BENCH_MIB" <<'PY'
import socket, sys, time
ip, mib = sys.argv[1], int(sys.argv[2])
total = mib * 1024 * 1024
fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
s.settimeout(30)
s.connect((ip, 9901))
chunk = bytes(262144)
t0 = time.monotonic()
sent = 0
while sent < total:
    n = min(len(chunk), total - sent)
    s.sendall(chunk[:n])
    sent += n
s.shutdown(socket.SHUT_WR)
s.close()
dt = time.monotonic() - t0
print(f"{(total * 8) / dt / 1e6:.1f}")
PY
    )
    wait "$srv_pid" || true

    local cpu_hub_after cpu_box_after ticks_hub ticks_box
    cpu_hub_after=$(on hub sh -c 'p=$(pgrep -x hopakd); awk "{print \$14+\$15}" /proc/$p/stat 2>/dev/null || echo 0')
    cpu_box_after=$(on box2 sh -c 'p=$(pgrep -x hopakd); awk "{print \$14+\$15}" /proc/$p/stat 2>/dev/null || echo 0')
    ticks_hub=$((cpu_hub_after - cpu_hub_before))
    ticks_box=$((cpu_box_after - cpu_box_before))

    note "BENCH [$label]: TCP ${BENCH_MIB} MiB = ${mbps} Mbps | RTT avg = ${rtt_avg} ms | hopakd CPU ticks (hub=${ticks_hub}, box2=${ticks_box})"
}

# Helper: stop hopakd and drop hpk0 cleanly so switching between kernel WG and userspace TUN starts fresh.
reset_mesh_link() {
    local node=$1
    kill9 "$node" hopakd
    on "$node" sh -c 'ip link del hpk0 2>/dev/null || true'
}

# Helper: wait until box2 can ping hub over IPv4 and IPv6.
wait_ping_pair() {
    local v4=$1 v6=$2
    wait_for 20 on box2 ping -c 1 -W 1 "$v4" && wait_for 10 on box2 ping -c 1 -W 1 "$v6"
}

# Helper: compute app IPv4/IPv6 from hub status JSON (matches tests/docker/m2.sh).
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
# Case 1: Kernel WireGuard Baseline (--backend kernel --protocols both, UDP 51821)
# ==============================================================================
start_coord hub
start_agent hub --backend kernel --protocols both --wg-port 51821 --quic-port 51822
cli hub admin init --name hub --endpoint 192.0.2.10 --passphrase-file /root/passphrase >"$rig_logs/init.out"

start_agent box2 --backend kernel --protocols both --wg-port 51821 --quic-port 51822
admin_invite box2
node_join box2
fp=$(join_fingerprint)
admin_confirm box2 "$fp"
on hub pkill -f 'hopak admin invite' 2>/dev/null || true
on box2 pkill -f 'hopak join' 2>/dev/null || true

hub_status=$(status_json hub)
hub_v4=$(mesh_addr "$hub_status" 1 4)
hub_v6=$(mesh_addr "$hub_status" 1 6)

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    pass "case 1 (kernel WireGuard, UDP 51821): box2 pings hub ($hub_v4 & $hub_v6)"
else
    fail "case 1 (kernel WireGuard): box2 could not ping hub ($hub_v4 / $hub_v6)"
fi
measure_tunnel "Kernel WireGuard (UDP 51821)" "$hub_v4"

# ==============================================================================
# Case 2: QuinnBackend SelfIssued CNSA 2.0 (separate UDP socket 51822 + stealth)
# ==============================================================================
reset_mesh_link hub
reset_mesh_link box2

start_agent hub --backend quinn --protocols both --wg-port 51821 --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained
start_agent box2 --backend quinn --protocols both --wg-port 51821 --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained

tun_info=$(status_json hub | json '(d["tunnel"]["backend"], d["tunnel"]["protocols"], d["tunnel"]["compiled_backends"], d["tunnel"]["quic_port"], d["tunnel"]["cert_mode"], d["tunnel"]["pq_kem"], d["tunnel"]["pq_sig"])')
if [ "$tun_info" = "('quinn', 'both', 'both', 51822, 'self-issued', 'mlkem1024', 'mldsa87')" ]; then
    pass "case 2a: hub status reports PQC QUIC CNSA 2.0 on dedicated port 51822: $tun_info"
else
    fail "case 2a: unexpected tunnel status: $tun_info"
fi

# Verify separate socket: UDP 51822 bound on hub, and scanner probe from phone gets zero reply.
if on hub ss -lun | grep -q ':51822 '; then
    pass "case 2b: hub bound dedicated QUIC UDP socket on port 51822"
else
    fail "case 2b: hub did not bind UDP 51822 ($(on hub ss -lun))"
fi

probe_reply=$(on phone python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.4)
for payload in [b"\xc0\x00\x00\x00\x01" + b"\x00"*1200, b"GET / HTTP/1.1\r\n\r\n", bytes(64)]:
    s.sendto(payload, ("192.0.2.10", 51822))
try:
    data, _ = s.recvfrom(2048)
    print(f"LEAK:{len(data)}")
except TimeoutError:
    print("SILENT")
PY
)
if [ "$probe_reply" = "SILENT" ]; then
    pass "case 2c: unauthorized UDP scanner probes to hub:51822 received zero reply (AES-256-GMAC stealth)"
else
    fail "case 2c: hub replied to scanner probe: $probe_reply"
fi

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    pass "case 2d (Quinn SelfIssued CNSA 2.0, UDP 51822): box2 pings hub ($hub_v4 & $hub_v6)"
else
    fail "case 2d (Quinn SelfIssued CNSA 2.0): box2 could not ping hub ($hub_v4 / $hub_v6)"
    on hub tail -n 30 /var/log/hopakd.log || true
    on box2 tail -n 30 /var/log/hopakd.log || true
fi
measure_tunnel "Quinn SelfIssued CNSA 2.0 (UDP 51822)" "$hub_v4"

# ==============================================================================
# Case 3: Dual-Protocol Hub (hpk0 PQC QUIC 51822 + hpk-gw0 Stock WG 51820 together)
# ==============================================================================
cli hub admin spoke add phone-stock --force --passphrase-file /root/passphrase >"$rig_logs/spoke-add.out"
sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$rig_logs/spoke-add.out" | head -n 11 >"$rig_logs/phone.conf"
on phone sh -c 'umask 077; cat >/root/phone.conf' <"$rig_logs/phone.conf"
rm -f "$rig_logs/phone.conf"
on phone stock-phone /root/phone.conf 51900 >"$rig_logs/phone.plan"
on phone ip link set hpk0 up
while read -r what value; do
    case $what in
        address) on phone ip addr add "$value" dev hpk0 </dev/null ;;
        route) on phone ip route add "$value" dev hpk0 </dev/null ;;
    esac
done <"$rig_logs/phone.plan"

if wait_for 15 on phone ping -c 2 -W 1 "$hub_v4" && on box2 ping -c 2 -W 1 "$hub_v4" >/dev/null 2>&1; then
    pass "case 3 (dual-protocol hub): hpk0 PQC QUIC (51822) and hpk-gw0 stock WireGuard (51820) run simultaneously"
else
    fail "case 3 (dual-protocol hub): stock WG spoke or PQC QUIC peer failed"
fi

# ==============================================================================
# Case 4: QuinnBackend OwnerCa CNSA 2.0 via `hopak admin quic-ca` + settings file
# ==============================================================================
reset_mesh_link hub
reset_mesh_link box2

# Provision offline Owner Root CA (ML-DSA-87) and sign hub + box2 participant DER certs.
cli hub admin quic-ca init --ca-seed /root/owner-ca.seed --ca-cert /root/owner-ca.der --sig mldsa87 >"$rig_logs/ca-init.out"
cli hub admin quic-ca issue --ca-seed /root/owner-ca.seed --state-dir /var/lib/hopak --out /var/lib/hopak/participant.der --sig mldsa87 >"$rig_logs/ca-hub.out"
cli box2 admin quic-ca export-spki --state-dir /var/lib/hopak --out /root/box2.spki --sig mldsa87 >"$rig_logs/box2-spki.out"
box2_pub=$(sed -n 's/.*for peer \([^ ]*\) to.*/\1/p' "$rig_logs/box2-spki.out")
on box2 cat /root/box2.spki | on hub sh -c 'cat >/root/box2.spki'
cli hub admin quic-ca issue --ca-seed /root/owner-ca.seed --spki /root/box2.spki --peer-key "$box2_pub" --out /root/box2.der --sig mldsa87 >"$rig_logs/ca-box2.out"
on hub cp /root/owner-ca.der /var/lib/hopak/owner-ca.der
on hub cat /root/owner-ca.der | on box2 sh -c 'cat >/var/lib/hopak/owner-ca.der'
on hub cat /root/box2.der | on box2 sh -c 'cat >/var/lib/hopak/participant.der'

# Write persistent <state_dir>/settings on both nodes (no backend CLI flags needed).
# Hub keeps gw_backend = kernel + protocols = both for its hpk-gw0 stock WireGuard spoke while
# running hpk0 on OwnerCa PQC QUIC; box2 (no gateway role) runs pure protocols = quinn.
on hub sh -c 'cat >/var/lib/hopak/settings <<EOF
backend = quinn
gw_backend = kernel
protocols = both
quic_port = 51822
cert_mode = owner-ca
pq_kem = mlkem1024
pq_sig = mldsa87
congestion = unconstrained
owner_ca_cert = /var/lib/hopak/owner-ca.der
participant_cert = /var/lib/hopak/participant.der
EOF
chmod 0600 /var/lib/hopak/settings'
on box2 sh -c 'cat >/var/lib/hopak/settings <<EOF
backend = quinn
protocols = quinn
quic_port = 51822
cert_mode = owner-ca
pq_kem = mlkem1024
pq_sig = mldsa87
congestion = unconstrained
owner_ca_cert = /var/lib/hopak/owner-ca.der
participant_cert = /var/lib/hopak/participant.der
EOF
chmod 0600 /var/lib/hopak/settings'

start_agent hub
start_agent box2

ca_status=$(status_json box2 | json '(d["tunnel"]["backend"], d["tunnel"]["protocols"], d["tunnel"]["cert_mode"], d["tunnel"]["owner_ca_configured"])')
if [ "$ca_status" = "('quinn', 'quinn', 'owner-ca', True)" ]; then
    pass "case 4a: box2 loaded OwnerCa CNSA 2.0 from <state_dir>/settings: $ca_status"
else
    fail "case 4a: unexpected OwnerCa settings status: $ca_status"
fi

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    pass "case 4b (Quinn OwnerCa CNSA 2.0, UDP 51822): box2 pings hub ($hub_v4 & $hub_v6)"
else
    fail "case 4b (Quinn OwnerCa CNSA 2.0): box2 could not ping hub"
    on hub tail -n 30 /var/log/hopakd.log || true
    on box2 tail -n 30 /var/log/hopakd.log || true
fi
measure_tunnel "Quinn OwnerCa CNSA 2.0 (UDP 51822)" "$hub_v4"

# Instant revocation via Roster removes peer from AuthorizedPeers + closes QUIC session.
cli hub admin revoke box2 --force --passphrase-file /root/passphrase >"$rig_logs/revoke.out"
sleep 1.5
if ! on box2 ping -c 2 -W 1 "$hub_v4" >/dev/null 2>&1; then
    pass "case 4c: OwnerCa revocation cut off box2 PQC QUIC session cleanly"
else
    fail "case 4c: box2 still pinged hub after revocation"
fi

echo
if [ "$failures" -eq 0 ]; then
    echo "ALL DOCKER QUIC LAB CHECKS PASSED (0 failures)"
else
    echo "DOCKER QUIC LAB FINISHED WITH $failures FAILURE(S)"
    exit 1
fi
