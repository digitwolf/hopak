#!/usr/bin/env bash
# Milestone 1, exit criteria 1 to 4 (DESIGN.md section 16.2), in the Docker rig: the checks of
# tests/m1-netns.sh, with the hub and the stand-in for the stock app in two containers on an internal network,
# and the daemons at the paths and under the users of their units. It shows that the rig carries what the
# namespace test carries. It also checks the control listener hand-over across an agent restart, which only
# this rig can: here the coordinator runs under its own uid (DESIGN.md section 4.2, row 112). The M2 cases
# are in tests/docker/m2.sh.
#
# Needs a rootless Docker daemon (tests/docker/README.md), the wireguard module loaded on the host, and
# python3 on the host. Usage: tests/docker/m1.sh; KEEP=1 keeps the containers and the logs.
source "$(dirname "$0")/lib.sh"

rig_up
passphrase_file hub

# ----- the hub: coordinator, agent, init, spoke add -----
start_coord hub
start_agent hub
cli hub admin init --name hub --endpoint 192.0.2.10 --passphrase-file /root/passphrase >"$rig_logs/init.out"
sed 's/^/      init: /' "$rig_logs/init.out"
cli hub admin spoke add phone-stock --passphrase-file /root/passphrase >"$rig_logs/spoke-add.out"
sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$rig_logs/spoke-add.out" | head -n 11 >"$rig_logs/phone.conf"
note "configuration: $(grep -c . "$rig_logs/phone.conf") lines, $(grep -c '^PrivateKey' "$rig_logs/phone.conf") private key"
# The spoke's keys are in that output, which KEEP=1 keeps; leave only the lines without them.
sed -i '/^PrivateKey/d; /^PresharedKey/d' "$rig_logs/spoke-add.out"

held=$(status_json hub | json '(d["coordinator"]["roster_serial"], d["cache"]["state"], d["cache"]["serial"])')
if [ "$held" = "(2, 'written', 2)" ]; then
    pass "status after spoke add: coordinator holds roster 2, cache written with roster 2"
else
    fail "status after spoke add: (coordinator serial, cache state, cache serial) = $held"
fi
note "control listener after spoke add: $(status_json hub | json 'd["coordinator"].get("listener")')"
hub_v4=$(status_json hub | json 'd["roster"]["mesh4"].rsplit(".",1)[0] + ".1"')
hub_v6=$(grep '^AllowedIPs' "$rig_logs/phone.conf" | sed 's/.*, //; s#::/64#::1#')

# ----- the phone: a plain kernel WireGuard device from the printed text -----
on phone sh -c 'umask 077; cat >/root/phone.conf' <"$rig_logs/phone.conf"
rm -f "$rig_logs/phone.conf"
on phone stock-phone /root/phone.conf 51900 >"$rig_logs/phone.plan"
on phone ip link set wgm0 up
while read -r what value; do
    case $what in
        address) on phone ip addr add "$value" dev wgm0 </dev/null ;;
        route) on phone ip route add "$value" dev wgm0 </dev/null ;;
    esac
done <"$rig_logs/phone.plan"

# ----- criterion 1 -----
if on phone ping -c 3 -W 2 "$hub_v4" >"$rig_logs/ping1.out" 2>&1 \
    && on phone ping -c 3 -W 2 "$hub_v6" >>"$rig_logs/ping1.out" 2>&1; then
    pass "criterion 1: the stock spoke pings $hub_v4 and $hub_v6 across containers"
else
    fail "criterion 1: no ping from the spoke to $hub_v4 / $hub_v6"; cat "$rig_logs/ping1.out"
fi

# ----- criterion 2 -----
on phone ping -i 0.2 -c 40 -W 1 "$hub_v4" >"$rig_logs/ping2.out" 2>&1 &
ping_pid=$!
sleep 2
kill9 hub wgmeshd
kill9 hub wgmesh-coord
wait "$ping_pid" || true
loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$rig_logs/ping2.out")
if [ "$loss" = 0 ] && ! on hub pgrep -x wgmeshd >/dev/null; then
    pass "criterion 2a: kill -9 of agent and coordinator 2 s into a 40-packet ping: $(tail -n 2 "$rig_logs/ping2.out" | head -n 1)"
else
    fail "criterion 2a: loss $loss% across kill -9: $(tail -n 2 "$rig_logs/ping2.out" | head -n 1)"
fi

on hub ip link del wgm0
on hub ip link del wgm-gw0
on hub nft delete table inet wgmesh
if on phone ping -c 1 -W 1 "$hub_v4" >/dev/null 2>&1; then
    fail "criterion 2b: the spoke still reaches the hub with the devices deleted"
fi
started=$SECONDS
start_agent hub
if wait_for 60 on phone ping -c 1 -W 1 "$hub_v4"; then
    pass "criterion 2b: with the coordinator stopped the agent restored the tunnel from its cache in $((SECONDS - started)) s"
else
    fail "criterion 2b: no ping after the agent restarted from its cache"
fi

# ----- criterion 3 -----
start_coord hub
on phone ping -D -i 0.05 -W 1 -w 6 "$hub_v4" >"$rig_logs/ping3.out" 2>&1 &
ping_pid=$!
sleep 1
before=$(date +%s.%N)
cli hub admin spoke rm phone-stock --passphrase-file /root/passphrase >"$rig_logs/spoke-rm.out"
after=$(date +%s.%N)
wait "$ping_pid" || true
last=$(sed -n 's/^\[\([0-9.]*\)\] .* bytes from .*/\1/p' "$rig_logs/ping3.out" | tail -n 1)
cut=$(python3 -c "print(round(${last:-0} - $before, 2))")
took=$(python3 -c "print(round($after - $before, 2))")
if [ -n "$last" ] && python3 -c "import sys; sys.exit(0 if $last - $before <= 2.0 else 1)" \
    && ! on phone ping -c 2 -W 1 "$hub_v4" >/dev/null 2>&1; then
    pass "criterion 3: spoke rm took $took s; the last reply came $cut s after it started"
else
    fail "criterion 3: last reply $cut s after spoke rm started (took $took s)"
fi

# ----- criterion 4 -----
kill9 hub wgmesh-coord
serial=$(status_json hub | json 'd["roster"]["serial"]')
on hub python3 - /var/lib/wgmesh-coord/coord.db <<'PY'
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
spoke = (field(1, 0, 99) + field(2, 2, b"forged") + field(3, 2, bytes(range(32))) + field(4, 0, 1)
         + field(5, 2, b"spoke") + field(6, 2, bytes(32)))
forged = payload + field(8, 2, spoke) + field(3, 0, forged_serial)
db.execute("INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at) VALUES (?,?,?,?,?,?,?,?)",
           (mesh_id, forged_serial.to_bytes(8, "big"), hashlib.sha256(forged).digest(), key_id, alg, sig, forged,
            int(time.time())))
db.execute("UPDATE mesh SET generation = generation + 1")
db.commit()
print(f"      forged: roster row of serial {forged_serial} with spoke 'forged', the signature of serial {forged_serial - 1}")
PY
start_coord hub
kill9 hub wgmeshd
start_agent hub
coord_connected() { status_json hub | json 'd["coordinator"]["connected"]' | grep -qx True; }
wait_for 10 coord_connected || true
sleep 1
note "control listener after the agent restart: $(status_json hub | json 'd["coordinator"].get("listener")')"
agent_serial=$(status_json hub | json 'd["roster"]["serial"]')
spokes=$(status_json hub | json '[s["name"] for s in d["spokes"]]')
logged=$(on hub grep -c 'stored object rejected' /var/log/wgmesh-coord.log || true)
if [ "$logged" -ge 1 ] && [ "$agent_serial" = "$serial" ] && [ "$spokes" = "[]" ]; then
    pass "criterion 4: the forged row is logged ($logged line(s)); the agent stays at roster $serial with spokes $spokes"
else
    fail "criterion 4: logged $logged, agent serial $agent_serial (expected $serial), spokes $spokes"
fi

# ----- the listener hand-over (DESIGN.md section 4.2, rows 104 and 112) -----
# The coordinator runs as wgmesh-coord and the agent as root, so this is the check that the agent tells the
# coordinator's listener (created by the agent, so of the agent's uid) from another holder's.
kill9 hub wgmeshd
start_agent hub
listener_held() { status_json hub | json 'd["coordinator"].get("listener")' | grep -qx 'held by the coordinator'; }
if wait_for 10 listener_held; then
    pass "hand-over: after an agent restart the coordinator still holds the control listener, and the agent says so"
else
    fail "hand-over: after an agent restart the listener reads: $(status_json hub | json 'd["coordinator"].get("listener")')"
fi

if on hub grep -q panicked /var/log/wgmeshd.log /var/log/wgmesh-coord.log 2>/dev/null; then fail "a daemon panicked"; fi
echo "$failures failure(s)"
[ "$failures" = 0 ]
