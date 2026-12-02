#!/usr/bin/env bash
# Milestone 1, exit criteria 1 to 4 (DESIGN.md section 16.2), end to end and without real root.
#
# The script re-runs itself inside `unshare -Urn`: an unprivileged user namespace whose root owns a new network
# namespace, the hub's. Nothing it does reaches the host's interfaces, routes, firewall or sysctls, and it uses
# no path under /var, /run or /etc: every directory is a temporary one. In that namespace it starts the
# coordinator and the agent as the namespace's root, runs `wgmesh admin init` and `wgmesh admin spoke add
# phone-stock`, and plays the stock iPhone app: a second network namespace (a nested `unshare -n`) joined to
# the hub's by a veth pair, with a plain kernel WireGuard device configured from the printed configuration by
# the `stock-phone` example. Then it checks:
#
#   1. the spoke handshakes and pings the hub's mesh addresses (criterion 1, without cellular and SSH);
#   2. `kill -9` of agent and coordinator does not interrupt a running ping, and an agent started with the
#      coordinator stopped, after the devices and the filter were deleted as by a reboot, brings the tunnel
#      back from its cache (criterion 2, without the reboot and the disk unlock), and a device deleted under
#      the running agent comes back;
#   3. `wgmesh admin spoke rm` cuts the spoke within 2 s (criterion 3);
#   4. a spoke entry forged into coord.db, a roster row without a valid authority signature, is rejected and
#      logged by the coordinator and reaches no agent (criterion 4).
#
# Between criteria 1 and 2 it also runs `wgmesh dash` on a terminal of its own (util-linux `script`), and after
# criterion 3 `wgmesh metrics`, whose timings of the kernel agent's steps it prints as a baseline.
#
# Needs: util-linux `unshare`, `nsenter` and `script`, iproute2 `ip`, nftables `nft`, iputils `ping`, python3
# with its sqlite3 module, unprivileged user namespaces, and the wireguard module (loaded when a WireGuard link
# is first created anywhere). Builds the release binaries first, outside the namespace, which has no network.
#
# Usage: tests/m1-netns.sh            prints one PASS or FAIL line per check; exit status 1 on any FAIL.
#        KEEP=1 tests/m1-netns.sh     keeps the work directory with the logs.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)

if [ "${WGMESH_M1_INSIDE:-}" != 1 ]; then
    cd "$repo"
    echo "building the release binaries..."
    cargo build --release --quiet -p wgmeshd -p wgmesh -p wgmesh-coord --bins
    cargo build --release --quiet -p wgmeshd --example stock-phone
    export WGMESH_M1_INSIDE=1 WGMESH_M1_BIN="$repo/target/release"
    exec unshare -Urn "$0" "$@"
fi

bin=$WGMESH_M1_BIN
for tool in "$bin/wgmeshd" "$bin/wgmesh" "$bin/wgmesh-coord" "$bin/examples/stock-phone"; do
    [ -x "$tool" ] || { echo "missing $tool" >&2; exit 2; }
done

# Refuse to run anywhere but in a fresh network namespace that holds loopback alone.
if [ "$(id -u)" != 0 ] || [ "$(ip -o link show | wc -l)" != 1 ]; then
    echo "m1-netns: not inside a fresh unshare -Urn namespace; refusing" >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/wgmesh-m1.XXXXXX")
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
note() { echo "      $*"; }

agent_state=$work/agent-state agent_run=$work/agent-run
coord_state=$work/coord-state coord_run=$work/coord-run
mkdir -p "$agent_run" "$coord_state" "$coord_run"
printf 'a passphrase for the namespace test\n' >"$work/passphrase"
cli() {
    "$bin/wgmesh" --agent-socket "$agent_run/agent.sock" --coord-socket "$coord_run/admin.sock" \
        --admin-dir "$work/admin" "$@"
}
status_json() { cli status --json; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

wait_for() { # wait_for <seconds> <command...>
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.1
    done
}

start_coord() {
    "$bin/wgmesh-coord" --state-dir "$coord_state" --runtime-dir "$coord_run" --admin-group none \
        --agent-uid 0 >>"$work/coord.log" 2>&1 &
    coord_pid=$!; pids+=("$coord_pid")
    wait_for 10 test -S "$coord_run/admin.sock"
}
start_agent() {
    rm -f "$agent_run/agent.sock"
    "$bin/wgmeshd" --state-dir "$agent_state" --runtime-dir "$agent_run" \
        --coord-socket "$coord_run/agent.sock" >>"$work/agent.log" 2>&1 &
    agent_pid=$!; pids+=("$agent_pid")
    wait_for 10 status_json
}

# ----- the two namespaces -----
ip link set lo up
unshare -n sleep infinity &
phone_ns=$!; pids+=("$phone_ns")
wait_for 5 test -e "/proc/$phone_ns/ns/net"
sleep 0.2
phone() { nsenter -t "$phone_ns" -n "$@"; }
ip link add veth-hub type veth peer name veth-phone netns "$phone_ns"
ip addr add 192.0.2.1/24 dev veth-hub
ip link set veth-hub up
phone ip link set lo up
phone ip addr add 192.0.2.2/24 dev veth-phone
phone ip link set veth-phone up

# ----- the hub: coordinator, agent, init, spoke add -----
start_coord
start_agent
cli admin init --name hub --endpoint 192.0.2.1 --passphrase-file "$work/passphrase" >"$work/init.out"
sed 's/^/      init: /' "$work/init.out"
cli admin spoke add phone-stock --passphrase-file "$work/passphrase" >"$work/spoke-add.out"
grep -E '^(base|signed|agent|coordinator|peers|device|it reaches)' "$work/spoke-add.out" | sed 's/^/      spoke add: /'
# The configuration, from its first line to its last, exactly as printed for the app.
sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$work/spoke-add.out" | head -n 11 >"$work/phone.conf"
note "configuration: $(grep -c . "$work/phone.conf") lines, $(grep -c '^PrivateKey' "$work/phone.conf") private key"

# What `wgmesh status` says right after: the roster the coordinator holds now, and the cache on disk.
held=$(status_json | json '(d["coordinator"]["roster_serial"], d["cache"]["state"], d["cache"]["serial"])')
if [ "$held" = "(2, 'written', 2)" ] && [ -s "$agent_state/cache.bin" ]; then
    pass "status after spoke add: coordinator holds roster 2, cache written with roster 2 ($(cli status | grep '^cache:'))"
else
    fail "status after spoke add: (coordinator serial, cache state, cache serial) = $held"; cli status
fi

hub_v4=$(status_json | json 'd["roster"]["mesh4"].rsplit(".",1)[0] + ".1"')
hub_v6=$(grep '^AllowedIPs' "$work/phone.conf" | sed 's/.*, //; s#::/64#::1#')

# ----- the phone: a stock WireGuard device from the printed text -----
phone "$bin/examples/stock-phone" "$work/phone.conf" 51900 >"$work/phone.plan"
phone ip link set wgm0 up
while read -r what value; do
    case $what in
        address) phone ip addr add "$value" dev wgm0 ;;
        route) phone ip route add "$value" dev wgm0 ;;
    esac
done <"$work/phone.plan"

# ----- criterion 1 -----
if phone ping -c 3 -W 2 "$hub_v4" >"$work/ping1.out" 2>&1 && phone ping -c 3 -W 2 "$hub_v6" >>"$work/ping1.out" 2>&1; then
    age=$(status_json | json '[p["handshake_age_s"] for x in d["devices"] if x["device"]=="wgm-gw0" for p in x["peers"]]')
    pass "criterion 1: the stock spoke handshakes (wgm-gw0 handshake ages $age s) and pings $hub_v4 and $hub_v6"
else
    fail "criterion 1: no ping from the spoke to $hub_v4 / $hub_v6"; cat "$work/ping1.out"
fi

# ----- the dashboard -----
# `wgmesh dash` on a terminal of its own (script(1)) against this agent: its spokes tab shows the stock spoke
# that just handshook, and q gives the terminal back (DESIGN.md row 134). Not one of the exit criteria.
dash=$(printf '%q ' "$bin/wgmesh" --agent-socket "$agent_run/agent.sock" --coord-socket "$coord_run/admin.sock" \
    --admin-dir "$work/admin" dash)
if { sleep 3; printf 3; sleep 2; printf q; sleep 1; } |
    script -qfec "stty cols 140 rows 40; exec $dash" "$work/dash.typescript" >/dev/null 2>&1 &&
    grep -aq 'phone-stock' "$work/dash.typescript" && grep -aq 'active' "$work/dash.typescript" &&
    grep -aqF $'\e[?1049l' "$work/dash.typescript"; then
    pass "dashboard: wgmesh dash draws the spoke from the kernel agent's status and gives the terminal back on q"
else
    fail "dashboard: wgmesh dash on a terminal"; tail -c 3000 "$work/dash.typescript" | cat -v
fi

# ----- criterion 2 -----
phone ping -i 0.2 -c 40 -W 1 "$hub_v4" >"$work/ping2.out" 2>&1 &
ping_pid=$!; pids+=("$ping_pid")
sleep 2
kill -9 "$agent_pid" "$coord_pid"
wait "$agent_pid" "$coord_pid" 2>/dev/null || true
wait "$ping_pid" || true
loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$work/ping2.out")
if [ "$loss" = 0 ]; then
    pass "criterion 2a: kill -9 of agent and coordinator 2 s into a 40-packet ping: $(tail -n 2 "$work/ping2.out" | head -n 1)"
else
    fail "criterion 2a: the ping lost packets across kill -9: $(tail -n 2 "$work/ping2.out" | head -n 1)"
fi

# As at a reboot: the devices, their routes and the filter are gone; the coordinator stays stopped.
ip link del wgm0
ip link del wgm-gw0
nft delete table inet wgmesh
if phone ping -c 1 -W 1 "$hub_v4" >/dev/null 2>&1; then
    fail "criterion 2b: the spoke still reaches the hub with the devices deleted"
fi
started=$SECONDS
start_agent
if wait_for 60 phone ping -c 1 -W 1 "$hub_v4"; then
    cache=$(status_json | json 'd["cache"]["state"]')
    coord=$(status_json | json 'd["coordinator"]["connected"]')
    pass "criterion 2b: with the coordinator stopped (connected: $coord) the agent restored the tunnel from its cache ($cache) in $((SECONDS - started)) s"
else
    fail "criterion 2b: no ping after the agent restarted from its cache"; tail -n 20 "$work/agent.log"
fi

# A device deleted under the running agent is created again by its next rebuild (at most 60 s, DESIGN.md
# section 12.2) and its retries, not left failing until the agent restarts.
ip link del wgm-gw0
started=$SECONDS
if wait_for 90 phone ping -c 1 -W 1 "$hub_v4"; then
    pass "criterion 2c: wgm-gw0 deleted under the running agent came back with its spoke in $((SECONDS - started)) s"
else
    fail "criterion 2c: wgm-gw0 deleted under the running agent did not come back"; tail -n 5 "$work/agent.log"
fi

# ----- criterion 3 -----
start_coord
# ping's own deadline, not timeout(1): a cleanup that kills timeout would orphan the ping in the namespace.
phone ping -D -i 0.05 -W 1 -w 6 "$hub_v4" >"$work/ping3.out" 2>&1 &
ping_pid=$!; pids+=("$ping_pid")
sleep 1
before=$(date +%s.%N)
cli admin spoke rm phone-stock --passphrase-file "$work/passphrase" >"$work/spoke-rm.out"
after=$(date +%s.%N)
sleep 2.5
kill "$ping_pid" 2>/dev/null || true
wait "$ping_pid" 2>/dev/null || true
sed 's/^/      spoke rm: /' "$work/spoke-rm.out"
last=$(sed -n 's/^\[\([0-9.]*\)\] .* bytes from .*/\1/p' "$work/ping3.out" | tail -n 1)
cut=$(python3 -c "print(round($last - $before, 2))")
took=$(python3 -c "print(round($after - $before, 2))")
peers=$(status_json | json 'sum(len(x["peers"]) for x in d["devices"] if x["device"]=="wgm-gw0")')
if python3 -c "import sys; sys.exit(0 if $last - $before <= 2.0 else 1)" && [ "$peers" = 0 ] \
    && ! phone ping -c 2 -W 1 "$hub_v4" >/dev/null 2>&1; then
    pass "criterion 3: spoke rm took $took s; the last reply came $cut s after it started; wgm-gw0 holds $peers peers"
else
    fail "criterion 3: last reply $cut s after spoke rm started (took $took s), wgm-gw0 peers $peers"
fi

# ----- the agent's timings -----
# `wgmesh metrics` against the kernel agent (DESIGN.md row 137). Since its restart in criterion 2 it has brought
# real devices, addresses, routes and the nft table to the roster, so each step of an apply has a count and a
# duration; the line prints them as a baseline. Not one of the exit criteria.
cli metrics >"$work/metrics.prom"
step_count() { sed -n "s/^wgmesh_agent_step_seconds_count{step=\"$1\"} //p" "$work/metrics.prom"; }
baseline=$(python3 - "$work/metrics.prom" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
def series(name):
    return {m.group(1): float(m.group(2))
            for m in re.finditer(r'^%s\{step="([a-z_]+)"\} (\S+)$' % name, text, re.M)}
count, total, longest = (series("wgmesh_agent_step_seconds_count"), series("wgmesh_agent_step_seconds_sum"),
                         series("wgmesh_agent_step_max_seconds"))
parts = []
for step in ["apply", "netmap_build", "mesh_device", "gateway_device", "host", "take", "cache_write", "status",
             "coordinator_hello"]:
    n = int(count.get(step, 0))
    if n:
        parts.append("%s %dx mean %.1f ms max %.1f ms" % (step, n, total[step] / n * 1000, longest[step] * 1000))
print("; ".join(parts))
PY
)
ok=1
for step in apply netmap_build mesh_device gateway_device host take cache_write; do
    [ "$(step_count "$step")" -gt 0 ] 2>/dev/null || ok=0
done
if [ "$ok" = 1 ] && grep -q '^wgmesh_interface_peers{interface="wgm-gw0"} 0$' "$work/metrics.prom" \
    && ! grep -v '^#' "$work/metrics.prom" | grep -q 'phone-stock'; then
    pass "metrics: wgmesh metrics times the kernel agent's steps, with no device name in a series: $baseline"
else
    fail "metrics: a step of the kernel agent has no timing, or a name leaked"; cat "$work/metrics.prom"
fi

# ----- criterion 4 -----
kill "$coord_pid"; wait "$coord_pid" 2>/dev/null || true
serial=$(status_json | json 'd["roster"]["serial"]')
python3 - "$coord_state/coord.db" <<'PY'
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
# Fields appended to a message are read after the ones before: one more spoke, and a serial that wins.
forged = payload + field(8, 2, spoke) + field(3, 0, forged_serial)
db.execute("INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at) VALUES (?,?,?,?,?,?,?,?)",
           (mesh_id, forged_serial.to_bytes(8, "big"), hashlib.sha256(forged).digest(), key_id, alg, sig, forged,
            int(time.time())))
db.execute("UPDATE mesh SET generation = generation + 1")
db.commit()
print(f"      forged: roster row of serial {forged_serial} with spoke 'forged', the signature of serial {forged_serial - 1}")
PY
audits_before=$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('SELECT count(*) FROM audit').fetchone()[0])" "$coord_state/coord.db")
start_coord
kill "$agent_pid"; wait "$agent_pid" 2>/dev/null || true
start_agent
coord_connected() { status_json | json 'd["coordinator"]["connected"]' | grep -qx True; }
wait_for 10 coord_connected || true
sleep 1
audits_after=$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('SELECT count(*) FROM audit').fetchone()[0])" "$coord_state/coord.db")
agent_serial=$(status_json | json 'd["roster"]["serial"]')
coord_serial=$(status_json | json 'd["coordinator"]["roster_serial"]')
spokes=$(status_json | json '[s["name"] for s in d["spokes"]]')
logged=$(grep -c 'stored object rejected' "$work/coord.log" || true)
if [ "$logged" -ge 1 ] && [ "$audits_after" -gt "$audits_before" ] && [ "$agent_serial" = "$serial" ] \
    && [ "$coord_serial" = "$serial" ] && [ "$spokes" = "[]" ]; then
    pass "criterion 4: the forged row is logged ($logged line(s)) and audited ($audits_before -> $audits_after rows); coordinator and agent stay at roster $serial with spokes $spokes"
    grep 'stored object rejected' "$work/coord.log" | head -n 1 | sed 's/^/      coordinator: /'
else
    fail "criterion 4: logged $logged, audit $audits_before -> $audits_after, agent $agent_serial, coordinator $coord_serial, spokes $spokes"
fi

if grep -q 'panicked' "$work/agent.log" "$work/coord.log"; then fail "a daemon panicked"; fi
echo "$failures failure(s)"
[ "$failures" = 0 ]
