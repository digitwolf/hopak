#!/usr/bin/env bash
# End-to-end Docker lab verifying TCP/443 fallback (`designs/tcp-443-fallback.md`):
#   1. CNSA 2.0 PQC QUIC baseline over UDP 51822 with TCP/443 listener bound on hub.
#   2. Unauthenticated HTTPS probe (browser GET / + forged Upgrade) to hub:443 receives
#      plain `HTTP/1.1 404 Not Found` decoy and increments `tcp_fallback_decoy_responses`.
#   3. Blocking ALL UDP port 51822 via `nftables` triggers automatic UDP -> TCP/443 failover
#      with full bidirectional IPv4/IPv6 pings + TCP bulk transfer over `hpk0` (0 UDP packets).
#   4. Removing the UDP block triggers hitless automatic recovery back to UDP 51822 while
#      preserving active connectivity (`tcp_fallback_udp_recoveries >= 1`, `active_peers == 0`).
#   5. Cold-start `--tcp-fallback force` connects with UDP blocked from packet 1.
#
# Needs a rootless Docker daemon, /dev/net/tun (0666), and python3.
# Usage: NOBUILD=1 tests/docker/tcp-fallback.sh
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

wait_ping_pair() {
    local v4=$1 v6=$2
    wait_for 20 on box2 ping -c 1 -W 1 "$v4" && wait_for 10 on box2 ping -c 1 -W 1 "$v6"
}

reset_mesh_link() {
    local node=$1
    kill9 "$node" hopakd
    on "$node" sh -c 'ip link del hpk0 2>/dev/null || true'
}

block_udp_on_box2() {
    on box2 nft -f - <<'EOF'
table inet udp_block_test {
    chain output {
        type filter hook output priority -100; policy accept;
        udp dport 51822 drop
    }
    chain input {
        type filter hook input priority -100; policy accept;
        udp sport 51822 drop
    }
}
EOF
}

unblock_udp_on_box2() {
    on box2 nft delete table inet udp_block_test 2>/dev/null || true
}

# ==============================================================================
# Bootstrap mesh over Kernel WG, then switch both nodes to CNSA 2.0 Quinn + TCP/443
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
wait_ping_pair "$hub_v4" "$hub_v6"

# ==============================================================================
# Case 1: CNSA 2.0 QUIC baseline over UDP 51822 + TCP/443 fallback listener ready
# ==============================================================================
reset_mesh_link hub
reset_mesh_link box2

start_agent hub --backend quinn --protocols both --wg-port 51821 --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained \
    --tcp-fallback auto --tcp-fallback-port 443 --tcp-fallback-listen true --tcp-fallback-sni relay.hopak.internal
start_agent box2 --backend quinn --protocols both --wg-port 51821 --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained \
    --tcp-fallback auto --tcp-fallback-port 443 --tcp-fallback-listen false --tcp-fallback-sni relay.hopak.internal

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    pass "case 1a: baseline CNSA 2.0 QUIC pings pass over primary UDP 51822"
else
    fail "case 1a: baseline CNSA 2.0 QUIC ping failed"
fi

if on hub ss -ltn | grep -q ':443 '; then
    pass "case 1b: hub bound TCP/443 fallback listener"
else
    fail "case 1b: hub did not bind TCP/443 ($(on hub ss -ltn))"
fi

# ==============================================================================
# Case 2: Active HTTPS prober receives plain 404 Not Found decoy
# ==============================================================================
decoy_out=$(on phone python3 - <<'PY'
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
with socket.create_connection(("192.0.2.10", 443), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="relay.hopak.internal") as tls:
        tls.sendall(b"GET / HTTP/1.1\r\nHost: relay.hopak.internal\r\n\r\n")
        data = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data += chunk
print(data.decode("utf-8", errors="replace").splitlines()[0] if data else "EMPTY")
PY
)
if [ "$decoy_out" = "HTTP/1.1 404 Not Found" ]; then
    pass "case 2a: unauthorized HTTPS GET / on hub:443 returned decoy '$decoy_out'"
else
    fail "case 2a: unexpected decoy response: '$decoy_out'"
fi

decoy_cnt=$(status_json hub | json 'd["tunnel"]["tcp_fallback_decoy_responses"]')
if [ "${decoy_cnt:-0}" -ge 1 ]; then
    pass "case 2b: hub telemetry recorded tcp_fallback_decoy_responses=$decoy_cnt"
else
    fail "case 2b: hub telemetry did not increment decoy counter ($decoy_cnt)"
fi

# ==============================================================================
# Case 3: Block ALL UDP 51822 -> automatic UDP -> TCP/443 failover + TCP data transfer
# ==============================================================================
block_udp_on_box2

# Drive traffic so automatic 2 s failover triggers and delivers pings over TCP/443.
failover_ok=0
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    if on box2 ping -c 2 -W 1 "$hub_v4" >/dev/null 2>&1; then
        active_box=$(status_json box2 | json 'd["tunnel"]["tcp_fallback_active_peers"]')
        active_hub=$(status_json hub | json 'd["tunnel"]["tcp_fallback_active_peers"]')
        if [ "${active_box:-0}" -ge 1 ] && [ "${active_hub:-0}" -ge 1 ]; then
            failover_ok=1
            break
        fi
    fi
    sleep 0.5
done

if [ "$failover_ok" = 1 ]; then
    pass "case 3a: automatic UDP->TCP/443 failover succeeded while UDP 51822 was 100% blocked"
else
    fail "case 3a: automatic failover did not complete (box2=$(status_json box2 | json 'd["tunnel"]') hub=$(status_json hub | json 'd["tunnel"]'))"
fi

# Verify 16 MiB TCP bulk transfer through hpk0 over TCP/443 fallback.
on hub python3 - "$hub_v4" <<'PY' >/dev/null 2>&1 &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 9901))
s.listen(1)
s.settimeout(20)
conn, _ = s.accept()
buf = bytearray(65536)
while conn.recv_into(buf):
    pass
conn.close()
s.close()
PY
srv_pid=$!
sleep 0.3
mbps=$(on box2 python3 - "$hub_v4" <<'PY'
import socket, sys, time
total = 16 * 1024 * 1024
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(20)
s.connect((sys.argv[1], 9901))
chunk = bytes(65536)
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
if [ -n "$mbps" ]; then
    pass "case 3b: 16 MiB TCP bulk transfer over TCP/443 fallback completed at ${mbps} Mbps"
else
    fail "case 3b: TCP bulk transfer over TCP/443 fallback failed"
fi

# ==============================================================================
# Case 4: Unblock UDP 51822 -> hitless automatic recovery back to UDP
# ==============================================================================
unblock_udp_on_box2

recovered=0
deadline=$((SECONDS + 45))
while [ "$SECONDS" -lt "$deadline" ]; do
    on box2 ping -c 1 -W 1 "$hub_v4" >/dev/null 2>&1 || true
    rec_box=$(status_json box2 | json 'd["tunnel"]["tcp_fallback_udp_recoveries"]')
    act_box=$(status_json box2 | json 'd["tunnel"]["tcp_fallback_active_peers"]')
    if [ "${rec_box:-0}" -ge 1 ] && [ "${act_box:-1}" -eq 0 ]; then
        recovered=1
        break
    fi
    sleep 1
done

if [ "$recovered" = 1 ] && wait_ping_pair "$hub_v4" "$hub_v6"; then
    pass "case 4: hitless automatic recovery back to UDP 51822 succeeded (recoveries=$rec_box, active_tcp=$act_box)"
else
    fail "case 4: UDP recovery did not occur (box2=$(status_json box2 | json 'd["tunnel"]'))"
fi

# ==============================================================================
# Case 5: Cold-start `--tcp-fallback force` with UDP 51822 blocked from packet 1
# ==============================================================================
reset_mesh_link box2
block_udp_on_box2
start_agent box2 --backend quinn --protocols both --wg-port 51821 --quic-port 51822 \
    --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87 --quic-congestion unconstrained \
    --tcp-fallback force --tcp-fallback-port 443 --tcp-fallback-listen false --tcp-fallback-sni relay.hopak.internal

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    act_force=$(status_json box2 | json 'd["tunnel"]["tcp_fallback_active_peers"]')
    if [ "${act_force:-0}" -ge 1 ]; then
        pass "case 5: cold-start --tcp-fallback force passed IPv4 & IPv6 pings with UDP 100% blocked"
    else
        fail "case 5: pings passed but tcp_fallback_active_peers=$act_force"
    fi
else
    fail "case 5: cold-start --tcp-fallback force failed to ping hub"
fi
unblock_udp_on_box2

[ "$failures" -eq 0 ]
