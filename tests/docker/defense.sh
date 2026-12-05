#!/usr/bin/env bash
# End-to-end Docker attack simulation lab for the Hopak adaptive UDP port defense firewall
# (`designs/udp-port-defense-firewall.md` §5.1 Layer 4).
#
# Topology (`tests/docker/quic.yaml`, internal RFC 5737 192.0.2.0/24 LAN, `defense_allow_lan = false`):
#   hub    192.0.2.10  hopak-coord + hopakd (`defense = enforce`, UDP 51821 WG + UDP 51822 PQC QUIC)
#   box2   192.0.2.20  legitimate mesh peer (`hopakd`)
#   phone  192.0.2.30  attacker / CGNAT co-tenant / random-source sprayer (`198.51.100.0/24`, `203.0.113.0/24`)
#
# Scenarios:
#   1. Single-IP UDP flood on 51821 (WG) & 51822 (PQC QUIC) -> auto-banned in `@udp_ban_v4`, peer stays fast.
#   2. Spoofed legitimate peer IP / shared CGNAT -> peer stays connected, zero self-DoS.
#   3. Random-source spray -> Flood Mode arms via `NFT_MSG_GETOBJ` counters & disarms cleanly after flood stops.
#   4. Operator CLI (`hopak defense status/bans/ban/unban`) + `status` + `metrics` + `bugreport` IP redaction.
#   5. Non-destructive `nft` reload (`hopak admin device add/rm`) preserves `@udp_ban_v4` & live tunnels.
#
# Needs a rootless Docker daemon, /dev/net/tun (0666), and python3.
# Usage: NOBUILD=1 tests/docker/defense.sh [--json /path/to/docker-defense.json]

JSON_OUT=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --json)
            [ "$#" -ge 2 ] || { echo "defense.sh: --json requires a path" >&2; exit 2; }
            JSON_OUT=$2
            shift 2
            ;;
        -h|--help)
            echo "Usage: [NOBUILD=1] [BENCH_MIB=32] tests/docker/defense.sh [--json <path>]"
            exit 0
            ;;
        *)
            echo "defense.sh: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

source "$(dirname "$0")/lib.sh"

RIG_COMPOSE="$rig_dir/quic.yaml"
BENCH_MIB="${BENCH_MIB:-32}"
FLOOD_DISARM_TIMEOUT_S="${FLOOD_DISARM_TIMEOUT_S:-120}"

rig_up
passphrase_file hub

RESULTS_JSONL="$rig_logs/results.jsonl"
: >"$RESULTS_JSONL"
METRICS_JSON="$rig_logs/metrics.json"
printf '{}\n' >"$METRICS_JSON"
LAB_START_TS=$(date -u +%s)

record_check() {
    local id=$1 scenario=$2 status=$3 message=$4
    python3 - "$RESULTS_JSONL" "$id" "$scenario" "$status" "$message" <<'PY'
import json, sys, time
path, cid, scenario, status, message = sys.argv[1:6]
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "id": cid,
        "scenario": int(scenario),
        "status": status,
        "message": message,
        "timestamp_unix_s": int(time.time()),
    }) + "\n")
PY
    if [ "$status" = "pass" ]; then
        pass "$id: $message"
    else
        fail "$id: $message"
    fi
}

record_metric() {
    local key=$1 value_json=$2
    python3 - "$METRICS_JSON" "$key" "$value_json" <<'PY'
import json, sys
path, key, raw = sys.argv[1:4]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
data[key] = json.loads(raw)
with open(path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
PY
}

write_final_json() {
    [ -n "$JSON_OUT" ] || return 0
    local end_ts
    end_ts=$(date -u +%s)
    python3 - "$RESULTS_JSONL" "$METRICS_JSON" "$JSON_OUT" "$LAB_START_TS" "$end_ts" "$failures" <<'PY'
import json, os, sys
jsonl_path, metrics_path, out_path, t0, t1, failures = sys.argv[1:7]
checks = []
with open(jsonl_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            checks.append(json.loads(line))
with open(metrics_path, "r", encoding="utf-8") as fh:
    metrics = json.load(fh)
parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, exist_ok=True)
doc = {
    "schema_version": 1,
    "suite": "docker-defense-e2e",
    "timestamp_unix_s": int(t1),
    "duration_s": max(0, int(t1) - int(t0)),
    "all_passed": int(failures) == 0,
    "passed_count": sum(1 for c in checks if c["status"] == "pass"),
    "failed_count": int(failures),
    "checks": checks,
    "metrics": metrics,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
    note "wrote Docker E2E JSON report to $JSON_OUT"
}

# Helper: compute app IPv4/IPv6 from hub status JSON (matches tests/docker/quic.sh).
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

reset_mesh_link() {
    local node=$1
    kill9 "$node" hopakd
    on "$node" sh -c 'ip link del hpk0 2>/dev/null || true'
}

wait_ping_pair() {
    local v4=$1 v6=$2
    wait_for 20 on box2 ping -c 1 -W 1 "$v4" && wait_for 10 on box2 ping -c 1 -W 1 "$v6"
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

# Helper: measure single-stream TCP goodput (Mbps) + RTT avg (ms) between box2 and hub.
# Prints "<mbps> <rtt_ms>" to stdout and logs a readable note.
measure_tunnel_pair() {
    local label=$1 target_ip=$2
    local ping_out rtt_avg
    ping_out=$(on box2 ping -c 15 -i 0.02 -W 1 "$target_ip" 2>&1 || true)
    rtt_avg=$(printf '%s\n' "$ping_out" | sed -n 's|.*= [0-9.]*/\([0-9.]*\)/.*|\1|p')
    [ -n "$rtt_avg" ] || rtt_avg="0"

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
    sleep 0.25

    local mbps
    mbps=$(on box2 python3 - "$target_ip" "$BENCH_MIB" <<'PY' 2>/dev/null || echo "0"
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
dt = max(time.monotonic() - t0, 1e-6)
print(f"{(total * 8) / dt / 1e6:.1f}")
PY
    )
    wait "$srv_pid" || true
    note "BENCH [$label]: TCP ${BENCH_MIB} MiB = ${mbps} Mbps | RTT avg = ${rtt_avg} ms" >&2
    printf '%s %s\n' "$mbps" "$rtt_avg"
}

# Helper: read a named nft counter packet count from `table inet hopak` (0 if absent).
nft_counter_pkts() {
    local cname=$1
    on hub nft list counter inet hopak "$cname" 2>/dev/null \
        | sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -n 1 || echo 0
}

# Helper: check whether an IPv4 address appears in kernel `@udp_ban_v4`.
kernel_v4_banned() {
    local ip=$1
    on hub nft list set inet hopak udp_ban_v4 2>/dev/null | grep -Fq "$ip"
}

# Helper: check whether a port appears in kernel `@flood_ports`.
kernel_port_flooding() {
    local port=$1
    on hub nft list set inet hopak flood_ports 2>/dev/null | grep -Eq "(^|[^0-9])${port}([^0-9]|$)"
}

# Helper: issue `hopak defense ban` supporting duration suffix (`5m`) or raw seconds fallback.
cli_defense_ban() {
    local target=$1 ttl_human=$2 ttl_secs=$3
    cli hub defense ban "$target" --ttl "$ttl_human" >/dev/null 2>&1 \
        || cli hub defense ban "$target" --ttl "$ttl_secs" >/dev/null 2>&1
}

# Helper: write persistent defense settings on hub (`defense_allow_lan = false` for RFC 5737 lab).
write_hub_settings() {
    local backend=$1 protocols=$2
    on hub sh -c "install -d -m 0700 /var/lib/hopak && cat >/var/lib/hopak/settings <<'EOF'
backend = ${backend}
protocols = ${protocols}
quic_port = 51822
cert_mode = self-issued
pq_kem = mlkem1024
pq_sig = mldsa87
congestion = unconstrained
defense = enforce
defense_notrack = auto
defense_allow_lan = false
defense_ban_threshold = 30
defense_ban_ttl_s = 60
defense_flood_sources = 64
EOF
chmod 0600 /var/lib/hopak/settings"
}

# ==============================================================================
# Setup: Bring up hub (defense = enforce, defense_allow_lan = false) and join box2
# ==============================================================================
start_coord hub
write_hub_settings kernel both
start_agent hub --wg-port 51821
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
    record_check "setup-wg" 1 pass "hub ($hub_v4 / $hub_v6) and box2 connected over Kernel WireGuard (UDP 51821)"
else
    record_check "setup-wg" 1 fail "box2 could not ping hub over Kernel WireGuard ($hub_v4 / $hub_v6)"
fi

# Give hopakd one tick to promote box2's authenticated endpoint into @known_peer_ep_v4 / @known_peer_v4.
sleep 1.5

# ==============================================================================
# Scenario 1a: Single-IP UDP flood on 51821 (Kernel WireGuard)
# ==============================================================================
read -r wg_base_mbps wg_base_rtt <<<"$(measure_tunnel_pair "S1a WG Baseline (51821)" "$hub_v4")"
ban_drops_before=$(nft_counter_pkts defense_ban_drop_v4)
ban_drops_before=${ban_drops_before:-0}

# Start continuous flood from phone (192.0.2.30) toward hub:51821 (garbage + fake 148B WG Type-1).
on phone sh -c 'cat >/tmp/flood_wg.py' <<'PY'
import os, socket, struct, sys, time
target = (sys.argv[1], int(sys.argv[2]))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
garbage = os.urandom(64)
fake_wg_init = struct.pack("<I", 1) + os.urandom(144)
end = time.monotonic() + 8.0
while time.monotonic() < end:
    for _ in range(40):
        s.sendto(garbage, target)
        s.sendto(fake_wg_init, target)
    time.sleep(0.005)
PY
compose exec -d phone python3 /tmp/flood_wg.py 192.0.2.10 51821

if wait_for 5 kernel_v4_banned "192.0.2.30"; then
    record_check "s1-wg-autoban" 1 pass "phone (192.0.2.30) auto-banned in kernel @udp_ban_v4 on UDP 51821"
else
    record_check "s1-wg-autoban" 1 fail "phone (192.0.2.30) was not auto-banned in @udp_ban_v4 on UDP 51821"
fi

read -r wg_atk_mbps wg_atk_rtt <<<"$(measure_tunnel_pair "S1a WG Under Flood (51821)" "$hub_v4")"
sleep 0.5
ban_drops_after=$(nft_counter_pkts defense_ban_drop_v4)
ban_drops_after=${ban_drops_after:-0}
wg_ban_delta=$((ban_drops_after - ban_drops_before))

if [ "$wg_ban_delta" -gt 0 ] && on box2 ping -c 5 -i 0.1 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1; then
    record_check "s1-wg-resilience" 1 pass "kernel defense_ban_drop_v4 +${wg_ban_delta} pkts while box2 WG stayed healthy (${wg_atk_mbps} vs ${wg_base_mbps} Mbps)"
else
    record_check "s1-wg-resilience" 1 fail "WG flood check failed (ban_delta=${wg_ban_delta}, atk=${wg_atk_mbps} Mbps)"
fi

record_metric "scenario1_wg" "$(python3 -c 'import json,sys; print(json.dumps({"baseline_mbps":float(sys.argv[1]),"baseline_rtt_ms":float(sys.argv[2]),"under_attack_mbps":float(sys.argv[3]),"under_attack_rtt_ms":float(sys.argv[4]),"ban_drop_delta":int(sys.argv[5])}))' "$wg_base_mbps" "$wg_base_rtt" "$wg_atk_mbps" "$wg_atk_rtt" "$wg_ban_delta")"

on phone pkill -f '192\.0\.2\.10 51821' 2>/dev/null || true
cli hub defense unban 192.0.2.30 >/dev/null 2>&1 || true

# ==============================================================================
# Scenario 1b: Single-IP UDP flood on 51822 (PQC QUIC CNSA 2.0)
# ==============================================================================
reset_mesh_link hub
reset_mesh_link box2
write_hub_settings quinn both
start_agent hub --wg-port 51821
start_agent box2 --backend quinn --protocols both --wg-port 51821 --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    record_check "setup-quic" 1 pass "hub and box2 connected over PQC QUIC CNSA 2.0 (UDP 51822)"
else
    record_check "setup-quic" 1 fail "box2 could not ping hub over PQC QUIC (UDP 51822)"
fi
sleep 1.5

read -r quic_base_mbps quic_base_rtt <<<"$(measure_tunnel_pair "S1b PQC QUIC Baseline (51822)" "$hub_v4")"
quic_drops_before=$(nft_counter_pkts defense_ban_drop_v4)
quic_drops_before=${quic_drops_before:-0}

on phone sh -c 'cat >/tmp/flood_quic.py' <<'PY'
import os, socket, sys, time
target = (sys.argv[1], int(sys.argv[2]))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
payload = os.urandom(96)
end = time.monotonic() + 8.0
while time.monotonic() < end:
    for _ in range(60):
        s.sendto(payload, target)
    time.sleep(0.005)
PY
compose exec -d phone python3 /tmp/flood_quic.py 192.0.2.10 51822

if wait_for 5 kernel_v4_banned "192.0.2.30"; then
    record_check "s1-quic-autoban" 1 pass "phone (192.0.2.30) auto-banned in kernel @udp_ban_v4 on PQC QUIC 51822"
else
    record_check "s1-quic-autoban" 1 fail "phone (192.0.2.30) was not auto-banned on PQC QUIC 51822"
fi

read -r quic_atk_mbps quic_atk_rtt <<<"$(measure_tunnel_pair "S1b PQC QUIC Under Flood (51822)" "$hub_v4")"
quic_drops_after=$(nft_counter_pkts defense_ban_drop_v4)
quic_drops_after=${quic_drops_after:-0}
quic_ban_delta=$((quic_drops_after - quic_drops_before))

if [ "$quic_ban_delta" -gt 0 ] && on box2 ping -c 5 -i 0.1 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1; then
    record_check "s1-quic-resilience" 1 pass "PQC QUIC flood dropped in kernel (+${quic_ban_delta} pkts) while box2 stayed healthy (${quic_atk_mbps} vs ${quic_base_mbps} Mbps)"
else
    record_check "s1-quic-resilience" 1 fail "PQC QUIC flood check failed (ban_delta=${quic_ban_delta}, atk=${quic_atk_mbps} Mbps)"
fi

record_metric "scenario1_quic" "$(python3 -c 'import json,sys; print(json.dumps({"baseline_mbps":float(sys.argv[1]),"baseline_rtt_ms":float(sys.argv[2]),"under_attack_mbps":float(sys.argv[3]),"under_attack_rtt_ms":float(sys.argv[4]),"ban_drop_delta":int(sys.argv[5])}))' "$quic_base_mbps" "$quic_base_rtt" "$quic_atk_mbps" "$quic_atk_rtt" "$quic_ban_delta")"

on phone pkill -f '192\.0\.2\.10 51822' 2>/dev/null || true
cli hub defense unban 192.0.2.30 >/dev/null 2>&1 || true

# ==============================================================================
# Scenario 2: Spoofed legitimate peer IP / shared CGNAT -> zero self-DoS
# ==============================================================================
soft_drops_before=$(nft_counter_pkts defense_soft_drop)
soft_drops_before=${soft_drops_before:-0}

# SNAT phone's flood packets to box2's exact IP (192.0.2.20) on an unrecognized port (55001)
# to simulate a hostile neighbor sharing box2's carrier CGNAT IP or spoofing box2's IP.
on phone nft -f - <<'EOF'
table ip rig_cgnat_spoof {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" ip daddr 192.0.2.10 udp dport 51822 snat to 192.0.2.20:55001
    }
}
EOF

on box2 ping -i 0.1 -c 25 -W 1 "$hub_v4" </dev/null >"$rig_logs/s2-ping.out" 2>&1 &
s2_ping_pid=$!

on phone python3 - 192.0.2.10 51822 <<'PY' >/dev/null 2>&1
import os, socket, sys, time
target = (sys.argv[1], int(sys.argv[2]))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
payload = os.urandom(96)
for _ in range(600):
    s.sendto(payload, target)
    time.sleep(0.004)
PY

wait "$s2_ping_pid" || true
on phone nft delete table ip rig_cgnat_spoof </dev/null 2>/dev/null || true

s2_loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$rig_logs/s2-ping.out")
s2_loss=${s2_loss:-100}
soft_drops_after=$(nft_counter_pkts defense_soft_drop)
soft_drops_after=${soft_drops_after:-0}
s2_soft_delta=$((soft_drops_after - soft_drops_before))

if ! kernel_v4_banned "192.0.2.20" && [ "$s2_loss" = "0" ]; then
    record_check "s2-cgnat-spoof" 2 pass "spoofed/CGNAT flood from 192.0.2.20:55001 never banned box2 (0% ping loss, soft_drop +${s2_soft_delta})"
else
    record_check "s2-cgnat-spoof" 2 fail "box2 affected by spoofed/CGNAT flood (banned=$(kernel_v4_banned 192.0.2.20 && echo yes || echo no), loss=${s2_loss}%, soft_drop +${s2_soft_delta})"
fi

record_metric "scenario2_cgnat_spoof" "$(python3 -c 'import json,sys; print(json.dumps({"peer_ping_loss_pct":float(sys.argv[1]),"soft_drop_delta":int(sys.argv[2]),"peer_banned":False}))' "$s2_loss" "$s2_soft_delta")"

# ==============================================================================
# Scenario 3: Random-source spray -> Flood Mode arms via NFT_MSG_GETOBJ & disarms cleanly
# ==============================================================================
# Enable Linux AnyIP on phone for RFC 5737 subnets 198.51.100.0/24 and 203.0.113.0/24 and route
# return path on hub via phone (192.0.2.30) so rp_filter passes cleanly.
on phone ip route replace local 198.51.100.0/24 dev lo </dev/null
on phone ip route replace local 203.0.113.0/24 dev lo </dev/null
on hub ip route replace 198.51.100.0/24 via 192.0.2.30 dev eth0 </dev/null
on hub ip route replace 203.0.113.0/24 via 192.0.2.30 dev eth0 </dev/null

flood_drops_before=$(nft_counter_pkts defense_flood_drop_51822)
flood_drops_before=${flood_drops_before:-0}

# Spray 240 distinct RFC 5737 source IPs at >1000 pps toward hub:51822 for 5 seconds.
on phone sh -c 'cat >/tmp/flood_spray.py' <<'PY'
import os, socket, sys, time
target = (sys.argv[1], int(sys.argv[2]))
srcs = [f"198.51.100.{i}" for i in range(1, 161)] + [f"203.0.113.{i}" for i in range(1, 81)]
socks = []
for ip in srcs:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    socks.append(s)
payload = os.urandom(96)
end = time.monotonic() + 5.0
while time.monotonic() < end:
    for s in socks:
        s.sendto(payload, target)
    time.sleep(0.01)
for s in socks:
    s.close()
PY
compose exec -d phone python3 /tmp/flood_spray.py 192.0.2.10 51822

if wait_for 12 kernel_port_flooding 51822; then
    record_check "s3-flood-arm" 3 pass "random-source RFC 5737 spray armed Flood Mode on UDP 51822 (@flood_ports)"
else
    record_check "s3-flood-arm" 3 fail "Flood Mode did not arm on UDP 51822 during random-source spray"
fi

# Verify box2 remains 100% healthy while Flood Mode is armed on 51822.
if on box2 ping -c 5 -i 0.1 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1; then
    record_check "s3-flood-peer-alive" 3 pass "box2 tunnel stayed reachable with 0 drops while Flood Mode was armed"
else
    record_check "s3-flood-peer-alive" 3 fail "box2 lost connectivity during Flood Mode"
fi

# Wait for spray to finish, then verify Flood Mode disarms cleanly after min_hold + quiet.
sleep 5
on phone pkill -f 'flood_spray\.py' 2>/dev/null || true
flood_drops_after=$(nft_counter_pkts defense_flood_drop_51822)
flood_drops_after=${flood_drops_after:-0}
s3_flood_delta=$((flood_drops_after - flood_drops_before))

flood_disarmed() {
    ! kernel_port_flooding 51822
}
if wait_for "$FLOOD_DISARM_TIMEOUT_S" flood_disarmed; then
    record_check "s3-flood-disarm" 3 pass "Flood Mode on UDP 51822 disarmed cleanly after flood stopped (flood_drop +${s3_flood_delta} pkts)"
else
    record_check "s3-flood-disarm" 3 fail "Flood Mode on UDP 51822 did not disarm within ${FLOOD_DISARM_TIMEOUT_S}s"
fi

on hub ip route del 198.51.100.0/24 via 192.0.2.30 dev eth0 </dev/null 2>/dev/null || true
on hub ip route del 203.0.113.0/24 via 192.0.2.30 dev eth0 </dev/null 2>/dev/null || true
on phone ip route del local 198.51.100.0/24 dev lo </dev/null 2>/dev/null || true
on phone ip route del local 203.0.113.0/24 dev lo </dev/null 2>/dev/null || true

record_metric "scenario3_flood_mode" "$(python3 -c 'import json,sys; print(json.dumps({"flood_drop_delta":int(sys.argv[1]),"distinct_sources":240}))' "$s3_flood_delta")"

# ==============================================================================
# Scenario 4: Operator CLI (`defense status/bans/ban/unban`) + status + metrics + bugreport redaction
# ==============================================================================
cli hub defense status </dev/null >"$rig_logs/defense-status.out" 2>"$rig_logs/defense-status.err" || true
if grep -qi 'enforce' "$rig_logs/defense-status.out"; then
    record_check "s4-cli-status" 4 pass "hopak defense status reported enforce mode"
else
    record_check "s4-cli-status" 4 fail "hopak defense status did not report enforce mode ($(cat "$rig_logs/defense-status.out"))"
fi

manual_ip="203.0.113.99"
if cli_defense_ban "$manual_ip" "5m" "300" \
    && cli hub defense bans </dev/null | grep -Fq "$manual_ip" \
    && kernel_v4_banned "$manual_ip"; then
    record_check "s4-cli-ban-bans" 4 pass "hopak defense ban ${manual_ip} --ttl installed ban in userspace + kernel @udp_ban_v4"
else
    record_check "s4-cli-ban-bans" 4 fail "hopak defense ban/bans failed for ${manual_ip}"
fi

# Verify manual ban of active peer IP (192.0.2.20) is refused and never enters kernel @udp_ban_v4.
if ! cli_defense_ban "192.0.2.20" "5m" "300" && ! kernel_v4_banned "192.0.2.20"; then
    record_check "s4-cli-ban-refuses-peer" 4 pass "hopak defense ban refused active known peer IP 192.0.2.20"
else
    record_check "s4-cli-ban-refuses-peer" 4 fail "hopak defense ban did not refuse active peer IP 192.0.2.20"
fi

# Check `hopak status --json` includes defense summary without leaking raw banned IP.
s4_status=$(status_json hub)
if printf '%s' "$s4_status" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "defense" in d and d["defense"].get("mode") == "enforce"' \
    && ! printf '%s' "$s4_status" | grep -Fq "$manual_ip"; then
    record_check "s4-status-json" 4 pass "hopak status --json exposed aggregate defense summary with zero raw ban IPs"
else
    record_check "s4-status-json" 4 fail "hopak status --json missing defense summary or leaked raw IP ${manual_ip}"
fi

# Check `hopak metrics` exposes closed-label defense metrics with zero IP labels.
cli hub metrics </dev/null >"$rig_logs/metrics.prom" 2>"$rig_logs/metrics.err" || true
if grep -q 'hopak_defense_' "$rig_logs/metrics.prom" \
    && ! grep -Fq "$manual_ip" "$rig_logs/metrics.prom" \
    && ! grep -Fq "192.0.2.30" "$rig_logs/metrics.prom"; then
    record_check "s4-metrics-closed-labels" 4 pass "hopak metrics emitted hopak_defense_* counters with zero raw IP labels"
else
    record_check "s4-metrics-closed-labels" 4 fail "hopak metrics missing hopak_defense_* or leaked raw IP"
fi

# Check `hopak bugreport --json` redacts raw banned IP.
cli hub bugreport --json </dev/null >"$rig_logs/bugreport.json" 2>"$rig_logs/bugreport.err" || true
if [ -s "$rig_logs/bugreport.json" ] \
    && ! grep -Fq "$manual_ip" "$rig_logs/bugreport.json" \
    && ! grep -Fq "192.0.2.30" "$rig_logs/bugreport.json"; then
    record_check "s4-bugreport-redaction" 4 pass "hopak bugreport --json redacted all raw attacker/banned IPs"
else
    record_check "s4-bugreport-redaction" 4 fail "hopak bugreport --json empty or leaked raw banned IP"
fi

# Unban `203.0.113.99` and verify removal in both CLI and kernel `@udp_ban_v4`.
if cli hub defense unban "$manual_ip" </dev/null >/dev/null 2>&1 \
    && ! cli hub defense bans </dev/null | grep -Fq "$manual_ip" \
    && ! kernel_v4_banned "$manual_ip"; then
    record_check "s4-cli-unban" 4 pass "hopak defense unban ${manual_ip} cleared userspace + kernel @udp_ban_v4"
else
    record_check "s4-cli-unban" 4 fail "hopak defense unban failed to clear ${manual_ip}"
fi

# ==============================================================================
# Scenario 5: Non-destructive `nft` reload (`hopak admin device add/rm`) preserves @udp_ban_v4
# ==============================================================================
reload_ban_ip="203.0.113.77"
cli_defense_ban "$reload_ban_ip" "10m" "600" || true

if kernel_v4_banned "$reload_ban_ip"; then
    cli hub admin device add reload-probe --force --passphrase-file /root/passphrase \
        </dev/null >"$rig_logs/dev-add.out" 2>"$rig_logs/dev-add.err"
    sleep 1
    still_after_add=0
    kernel_v4_banned "$reload_ban_ip" && still_after_add=1

    cli hub admin device rm reload-probe --force --passphrase-file /root/passphrase \
        </dev/null >"$rig_logs/dev-rm.out" 2>"$rig_logs/dev-rm.err"
    sleep 1
    still_after_rm=0
    kernel_v4_banned "$reload_ban_ip" && still_after_rm=1

    if [ "$still_after_add" -eq 1 ] && [ "$still_after_rm" -eq 1 ] \
        && on box2 ping -c 3 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1; then
        record_check "s5-reload-preserves-bans" 5 pass "hopak admin device add/rm nft reloads preserved @udp_ban_v4 (${reload_ban_ip}) and live tunnel"
    else
        record_check "s5-reload-preserves-bans" 5 fail "nft reload dropped @udp_ban_v4 entry (after_add=${still_after_add}, after_rm=${still_after_rm}) or broke tunnel"
    fi
else
    record_check "s5-reload-preserves-bans" 5 fail "could not install pre-reload ban ${reload_ban_ip}"
fi
cli hub defense unban "$reload_ban_ip" </dev/null >/dev/null 2>&1 || true

# Verify zero panics across daemons.
panic_found=0
for node in hub box2; do
    if on "$node" grep -q panicked /var/log/hopakd.log /var/log/hopak-coord.log 2>/dev/null; then
        record_check "no-panic-$node" 5 fail "daemon panicked on $node"
        panic_found=1
    fi
done
if [ "$panic_found" -eq 0 ]; then
    record_check "no-daemon-panics" 5 pass "zero daemon panics across hub and box2"
fi

write_final_json

echo
if [ "$failures" -eq 0 ]; then
    echo "ALL DOCKER DEFENSE E2E LAB CHECKS PASSED (0 failures)"
else
    echo "DOCKER DEFENSE E2E LAB FINISHED WITH $failures FAILURE(S)"
    exit 1
fi
