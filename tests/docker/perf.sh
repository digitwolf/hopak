#!/usr/bin/env bash
# End-to-end Docker performance, CPU, and memory profiling lab for Hopak.
#
# Measures real `iperf3 -J` throughput across Kernel WireGuard (UDP 51821) vs. CNSA 2.0 Post-Quantum
# QUIC (`ML-KEM-1024 + ML-DSA-87`, UDP 51822, including under active UDP flood with adaptive defense
# enabled) while sampling live `hopakd` `/proc/<pid>/stat`, `/proc/<pid>/status`, and
# `/proc/<pid>/smaps_rollup` every 250 ms on both `hub` and `node` (`box2`).
#
# Topology (RFC 5737 192.0.2.0/24 internal Docker LAN, zero personal data):
#   hub    192.0.2.10  hopak-coord + hopakd + iperf3 server
#   box2   192.0.2.20  hopakd ("node") + iperf3 client
#   phone  192.0.2.30  attacker UDP flood generator for the under-flood scenario
#
# Usage:
#   [NOBUILD=1] tests/docker/perf.sh [--json /tmp/iperf-perf.json]

set -euo pipefail

JSON_OUT="/tmp/iperf-perf.json"
TCP_SECS="${TCP_SECS:-10}"
UDP_SECS="${UDP_SECS:-5}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --json)
            [ "$#" -ge 2 ] || { echo "perf.sh: --json requires a path" >&2; exit 2; }
            JSON_OUT=$2
            shift 2
            ;;
        -h|--help)
            echo "Usage: [NOBUILD=1] [TCP_SECS=10] [UDP_SECS=5] tests/docker/perf.sh [--json <path>]"
            exit 0
            ;;
        *)
            echo "perf.sh: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

rig_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$rig_dir/../.." && pwd)
export HOPAK_BIN="${HOPAK_BIN:-$repo/target/perf-profile/release}"

failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
note() { echo "      $*"; }

rig_require_rootless() {
    if ! docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q 'name=rootless'; then
        echo "docker perf rig: Docker daemon is not rootless; refusing." >&2
        exit 2
    fi
}

build_perf_binaries() {
    if [ "${NOBUILD:-}" = 1 ]; then
        for tool in hopakd hopak hopak-coord; do
            [ -x "$HOPAK_BIN/$tool" ] || { echo "perf.sh: missing $HOPAK_BIN/$tool" >&2; exit 2; }
        done
        return
    fi
    note "building release-with-symbols binaries into target/perf-profile..."
    (cd "$repo" \
        && CARGO_TARGET_DIR=target/perf-profile \
           CARGO_PROFILE_RELEASE_DEBUG=true \
           CARGO_PROFILE_RELEASE_STRIP=none \
           RUSTFLAGS="-C force-frame-pointers=yes" \
           cargo build --release --offline --quiet -p hopakd -p hopak -p hopak-coord --bins)
}

build_perf_image() {
    if ! docker image inspect hopak-rig-node:latest >/dev/null 2>&1; then
        note "building base hopak-rig-node image..."
        docker build -f "$rig_dir/Dockerfile" -t hopak-rig-node "$rig_dir" >/dev/null
    fi
    if ! docker image inspect hopak-rig-perf:latest >/dev/null 2>&1; then
        note "building hopak-rig-perf image (iperf3 + binutils + gdb)..."
        docker build -f "$rig_dir/Dockerfile.perf" -t hopak-rig-perf "$rig_dir" >/dev/null
    fi
}

rig_logs=""
PERF_COMPOSE=""

compose() { docker compose -f "$PERF_COMPOSE" "$@"; }
on() { local node=$1; shift; compose exec -T "$node" "$@"; }
cli() { local node=$1; shift; on "$node" hopak "$@"; }
status_json() { cli "$1" status --json; }
kill9() { on "$1" pkill -9 -x "$2" || true; }

wait_for() {
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}

rig_down() {
    local status=$?
    if [ -n "$PERF_COMPOSE" ] && [ -f "$PERF_COMPOSE" ]; then
        if [ -n "$rig_logs" ]; then
            for node in hub box2 phone; do
                on "$node" sh -c 'cat /var/log/hopak*.log 2>/dev/null' >"$rig_logs/$node.log" 2>/dev/null || true
            done
        fi
        if [ "${KEEP:-}" != 1 ]; then
            compose down --volumes --remove-orphans --timeout 1 >/dev/null 2>&1 || true
        fi
    fi
    if [ "${KEEP:-}" != 1 ] && [ -n "$rig_logs" ]; then
        rm -rf "$rig_logs"
    fi
    exit "$status"
}

rig_require_rootless
build_perf_binaries
build_perf_image

rig_logs=$(mktemp -d "${TMPDIR:-/tmp}/hopak-perf.XXXXXX")
trap rig_down EXIT
PERF_COMPOSE="$rig_logs/perf-compose.yaml"

cat >"$PERF_COMPOSE" <<YAML
name: hopak-perf-lab

x-node: &node
  image: hopak-rig-perf
  init: true
  command: ["sleep", "infinity"]
  cap_add: [NET_ADMIN, SYS_PTRACE]
  devices:
    - /dev/net/tun:/dev/net/tun
  sysctls:
    net.ipv6.conf.all.disable_ipv6: 0
    net.ipv6.conf.default.disable_ipv6: 0
  volumes:
    - ${HOPAK_BIN}/hopakd:/usr/bin/hopakd:ro
    - ${HOPAK_BIN}/hopak:/usr/bin/hopak:ro
    - ${HOPAK_BIN}/hopak-coord:/usr/bin/hopak-coord:ro

networks:
  lan:
    internal: true
    ipam:
      config:
        - subnet: 192.0.2.0/24

services:
  hub:
    <<: *node
    hostname: hub
    sysctls:
      net.ipv6.conf.all.disable_ipv6: 0
      net.ipv6.conf.default.disable_ipv6: 0
      net.ipv4.conf.default.forwarding: 1
      net.ipv6.conf.default.force_forwarding: 1
    networks:
      lan:
        ipv4_address: 192.0.2.10
  box2:
    <<: *node
    hostname: box2
    networks:
      lan:
        ipv4_address: 192.0.2.20
  phone:
    <<: *node
    hostname: phone
    networks:
      lan:
        ipv4_address: 192.0.2.30
YAML

compose down --volumes --remove-orphans --timeout 1 >/dev/null 2>&1 || true
compose up --detach >/dev/null

# Install /proc telemetry sampler helper on hub and box2.
install_sampler() {
    local node=$1
    on "$node" sh -c 'cat >/tmp/proc_sampler.py' <<'PY'
#!/usr/bin/env python3
"""Live /proc/<pid> CPU & memory telemetry sampler for hopakd (250 ms cadence)."""
import argparse
import json
import os
import subprocess
import sys
import time

CLK_TCK = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))


def find_pid(proc_name: str) -> int:
    out = subprocess.check_output(["pgrep", "-x", proc_name], text=True).strip()
    return int(out.splitlines()[0])


def read_stat(pid: int) -> tuple[int, int]:
    with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as fh:
        raw = fh.read()
    # Handle comm field safely inside parentheses.
    rparen = raw.rfind(")")
    fields = raw[rparen + 2:].split()
    # fields[0] is state (field 3), so utime (14) is index 11, stime (15) is index 12.
    utime = int(fields[11])
    stime = int(fields[12])
    return utime, stime


def read_status(pid: int) -> dict[str, int]:
    wanted = {
        "VmRSS": "vm_rss_kib",
        "VmHWM": "vm_hwm_kib",
        "RssAnon": "rss_anon_kib",
        "RssFile": "rss_file_kib",
        "RssShmem": "rss_shmem_kib",
        "Threads": "threads",
        "voluntary_ctxt_switches": "voluntary_ctxt_switches",
        "nonvoluntary_ctxt_switches": "nonvoluntary_ctxt_switches",
    }
    res: dict[str, int] = {}
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
        for line in fh:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            if k in wanted:
                tok = v.strip().split()[0]
                res[wanted[k]] = int(tok)
    return res


def read_smaps_rollup(pid: int) -> dict[str, int]:
    wanted = {
        "Rss": "smaps_rss_kib",
        "Pss": "pss_kib",
        "Pss_Anon": "pss_anon_kib",
        "Private_Dirty": "private_dirty_kib",
        "Shared_Clean": "shared_clean_kib",
    }
    res: dict[str, int] = {}
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="utf-8") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k = k.strip()
                if k in wanted:
                    tok = v.strip().split()[0]
                    res[wanted[k]] = int(tok)
    except OSError:
        pass
    return res


def take_snapshot(pid: int) -> dict:
    u, s = read_stat(pid)
    st = read_status(pid)
    sm = read_smaps_rollup(pid)
    return {
        "pid": pid,
        "utime_ticks": u,
        "stime_ticks": s,
        "clk_tck": CLK_TCK,
        "vm_rss_kib": st.get("vm_rss_kib", 0),
        "vm_hwm_kib": st.get("vm_hwm_kib", 0),
        "rss_anon_kib": st.get("rss_anon_kib", 0),
        "rss_file_kib": st.get("rss_file_kib", 0),
        "pss_kib": sm.get("pss_kib", st.get("vm_rss_kib", 0)),
        "private_dirty_kib": sm.get("private_dirty_kib", st.get("rss_anon_kib", 0)),
        "threads": st.get("threads", 0),
        "voluntary_ctxt_switches": st.get("voluntary_ctxt_switches", 0),
        "nonvoluntary_ctxt_switches": st.get("nonvoluntary_ctxt_switches", 0),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proc", default="hopakd")
    ap.add_argument("--snapshot", action="store_true")
    ap.add_argument("--watch", default="")
    ap.add_argument("--interval", type=float, default=0.25)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    pid = find_pid(args.proc)
    if args.snapshot:
        print(json.dumps(take_snapshot(pid)))
        return 0

    t_start = time.monotonic()
    u0, s0 = read_stat(pid)
    st0 = read_status(pid)
    sm0 = read_smaps_rollup(pid)
    prev_u, prev_s, prev_t = u0, s0, t_start

    samples = []
    peak_cpu_pct = 0.0
    peak_user_pct = 0.0
    peak_sys_pct = 0.0
    peak_rss_kib = st0.get("vm_rss_kib", 0)
    peak_hwm_kib = st0.get("vm_hwm_kib", 0)
    peak_pss_kib = sm0.get("pss_kib", peak_rss_kib)
    peak_private_dirty_kib = sm0.get("private_dirty_kib", st0.get("rss_anon_kib", 0))
    peak_rss_anon_kib = st0.get("rss_anon_kib", 0)

    while not os.path.exists(args.watch):
        time.sleep(args.interval)
        now = time.monotonic()
        dt = max(now - prev_t, 1e-6)
        u, s = read_stat(pid)
        st = read_status(pid)
        sm = read_smaps_rollup(pid)

        du_s = (u - prev_u) / CLK_TCK
        ds_s = (s - prev_s) / CLK_TCK
        user_pct = (du_s / dt) * 100.0
        sys_pct = (ds_s / dt) * 100.0
        cpu_pct = user_pct + sys_pct

        rss_kib = st.get("vm_rss_kib", 0)
        hwm_kib = st.get("vm_hwm_kib", 0)
        anon_kib = st.get("rss_anon_kib", 0)
        pss_kib = sm.get("pss_kib", rss_kib)
        pdirty_kib = sm.get("private_dirty_kib", anon_kib)

        peak_cpu_pct = max(peak_cpu_pct, cpu_pct)
        peak_user_pct = max(peak_user_pct, user_pct)
        peak_sys_pct = max(peak_sys_pct, sys_pct)
        peak_rss_kib = max(peak_rss_kib, rss_kib)
        peak_hwm_kib = max(peak_hwm_kib, hwm_kib)
        peak_pss_kib = max(peak_pss_kib, pss_kib)
        peak_private_dirty_kib = max(peak_private_dirty_kib, pdirty_kib)
        peak_rss_anon_kib = max(peak_rss_anon_kib, anon_kib)

        samples.append({
            "t_s": round(now - t_start, 3),
            "cpu_pct": round(cpu_pct, 2),
            "user_pct": round(user_pct, 2),
            "sys_pct": round(sys_pct, 2),
            "rss_kib": rss_kib,
            "pss_kib": pss_kib,
            "private_dirty_kib": pdirty_kib,
            "rss_anon_kib": anon_kib,
        })
        prev_u, prev_s, prev_t = u, s, now

    t_end = time.monotonic()
    u1, s1 = read_stat(pid)
    st1 = read_status(pid)
    sm1 = read_smaps_rollup(pid)
    wall_s = max(t_end - t_start, 1e-6)
    user_cpu_ms = ((u1 - u0) / CLK_TCK) * 1000.0
    sys_cpu_ms = ((s1 - s0) / CLK_TCK) * 1000.0
    total_cpu_ms = user_cpu_ms + sys_cpu_ms
    avg_cpu_pct = (total_cpu_ms / (wall_s * 1000.0)) * 100.0
    avg_user_pct = (user_cpu_ms / (wall_s * 1000.0)) * 100.0
    avg_sys_pct = (sys_cpu_ms / (wall_s * 1000.0)) * 100.0

    summary = {
        "pid": pid,
        "wall_s": round(wall_s, 3),
        "sample_count": len(samples),
        "avg_cpu_pct": round(avg_cpu_pct, 2),
        "avg_user_pct": round(avg_user_pct, 2),
        "avg_sys_pct": round(avg_sys_pct, 2),
        "peak_cpu_pct": round(peak_cpu_pct, 2),
        "peak_user_pct": round(peak_user_pct, 2),
        "peak_sys_pct": round(peak_sys_pct, 2),
        "total_cpu_ms": round(total_cpu_ms, 2),
        "user_cpu_ms": round(user_cpu_ms, 2),
        "sys_cpu_ms": round(sys_cpu_ms, 2),
        "user_share_pct": round((user_cpu_ms / total_cpu_ms * 100.0) if total_cpu_ms > 0 else 0.0, 2),
        "sys_share_pct": round((sys_cpu_ms / total_cpu_ms * 100.0) if total_cpu_ms > 0 else 0.0, 2),
        "start_rss_kib": st0.get("vm_rss_kib", 0),
        "end_rss_kib": st1.get("vm_rss_kib", 0),
        "peak_rss_kib": peak_rss_kib,
        "peak_vm_hwm_kib": max(peak_hwm_kib, st1.get("vm_hwm_kib", 0)),
        "peak_rss_anon_kib": max(peak_rss_anon_kib, st1.get("rss_anon_kib", 0)),
        "peak_pss_kib": max(peak_pss_kib, sm1.get("pss_kib", 0)),
        "peak_private_dirty_kib": max(peak_private_dirty_kib, sm1.get("private_dirty_kib", 0)),
        "threads": st1.get("threads", 0),
        "voluntary_ctxt_switches_delta": max(0, st1.get("voluntary_ctxt_switches", 0) - st0.get("voluntary_ctxt_switches", 0)),
        "nonvoluntary_ctxt_switches_delta": max(0, st1.get("nonvoluntary_ctxt_switches", 0) - st0.get("nonvoluntary_ctxt_switches", 0)),
        "samples": samples,
    }
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
    else:
        print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
}

install_sampler hub
install_sampler box2

start_coord() {
    on "$1" install -d -o hopak-coord -g hopak-coord -m 0700 /var/lib/hopak-coord
    on "$1" install -d -o hopak-coord -g hopak-coord -m 0755 /run/hopak-coord
    compose exec -d "$1" sh -c 'exec setpriv --reuid hopak-coord --regid hopak-coord --groups hopak-admin \
        --inh-caps=-all hopak-coord >>/var/log/hopak-coord.log 2>&1'
    wait_for 10 on "$1" test -S /run/hopak-coord/admin.sock
}

start_agent() {
    local node=$1; shift
    on "$node" install -d -m 0700 /var/lib/hopak
    on "$node" rm -f /run/hopak/agent.sock
    compose exec -d "$node" sh -c 'exec hopakd "$@" >>/var/log/hopakd.log 2>&1' hopakd "$@"
    wait_for 10 status_json "$node"
}

passphrase_file() {
    on "$1" sh -c 'umask 077; printf "a passphrase for the docker rig\n" >/root/passphrase'
}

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

nft_counter_pkts() {
    local cname=$1
    on hub nft list counter inet hopak "$cname" 2>/dev/null \
        | sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -n 1 || echo 0
}

snapshot_node() {
    local node=$1
    on "$node" python3 /tmp/proc_sampler.py --snapshot
}

SCENARIOS_JSONL="$rig_logs/scenarios.jsonl"
: >"$SCENARIOS_JSONL"

# Run one iperf3 scenario with 250ms /proc telemetry on BOTH hub and box2 (node).
run_iperf_scenario() {
    local id=$1 label=$2 backend=$3 target_ip=$4 mode=$5
    shift 5
    local iperf_args=("$@")

    local ping_out rtt_avg_ms
    ping_out=$(on box2 ping -c 10 -i 0.02 -W 1 "$target_ip" 2>&1 || true)
    rtt_avg_ms=$(printf '%s\n' "$ping_out" | sed -n 's|.*= [0-9.]*/\([0-9.]*\)/.*|\1|p')
    [ -n "$rtt_avg_ms" ] || rtt_avg_ms="0"

    on hub rm -f /tmp/stop_samp /tmp/samp.json /tmp/iperf_srv.out
    on box2 rm -f /tmp/stop_samp /tmp/samp.json

    # Start one-shot iperf3 server on hub bound to mesh IP.
    compose exec -d hub sh -c "exec iperf3 -s -B $target_ip -p 5201 -1 >/tmp/iperf_srv.out 2>&1"
    sleep 0.35

    # Start 250ms /proc samplers on hub and box2.
    compose exec -d hub sh -c 'exec python3 /tmp/proc_sampler.py --watch /tmp/stop_samp --interval 0.25 --out /tmp/samp.json'
    compose exec -d box2 sh -c 'exec python3 /tmp/proc_sampler.py --watch /tmp/stop_samp --interval 0.25 --out /tmp/samp.json'
    sleep 0.25

    local iperf_json_file="$rig_logs/iperf_${id}.json"
    if ! on box2 iperf3 -c "$target_ip" -p 5201 -J "${iperf_args[@]}" >"$iperf_json_file" 2>"$rig_logs/iperf_${id}.err"; then
        fail "$id: iperf3 failed (stderr: $(cat "$rig_logs/iperf_${id}.err"))"
    fi

    on hub touch /tmp/stop_samp
    on box2 touch /tmp/stop_samp
    wait_for 10 on hub test -f /tmp/samp.json || true
    wait_for 10 on box2 test -f /tmp/samp.json || true
    sleep 0.15

    on hub cat /tmp/samp.json >"$rig_logs/hub_${id}.json"
    on box2 cat /tmp/samp.json >"$rig_logs/node_${id}.json"
    on hub pkill -x iperf3 2>/dev/null || true

    python3 - "$SCENARIOS_JSONL" "$id" "$label" "$backend" "$mode" "$rtt_avg_ms" \
        "$iperf_json_file" "$rig_logs/hub_${id}.json" "$rig_logs/node_${id}.json" "${iperf_args[*]}" <<'PY'
import json, sys

jsonl_path, sid, label, backend, mode, rtt_s, iperf_p, hub_p, node_p, args_str = sys.argv[1:11]
with open(iperf_p, "r", encoding="utf-8") as fh:
    ip = json.load(fh)
with open(hub_p, "r", encoding="utf-8") as fh:
    hub = json.load(fh)
with open(node_p, "r", encoding="utf-8") as fh:
    node = json.load(fh)

end = ip.get("end", {})
err = ip.get("error")

tx_mbps = 0.0
rx_mbps = 0.0
total_mbps = 0.0
total_bytes = 0
retransmits = 0
jitter_ms = None
lost_percent = None
udp_packets = None

if mode == "udp":
    s = end.get("sum", {})
    # Prefer sum_received if available, else sum.
    sr = end.get("sum_received") or s
    ss = end.get("sum_sent") or s
    tx_mbps = ss.get("bits_per_second", 0.0) / 1e6
    rx_mbps = sr.get("bits_per_second", 0.0) / 1e6
    total_mbps = rx_mbps if rx_mbps > 0 else tx_mbps
    total_bytes = int(sr.get("bytes", 0) or ss.get("bytes", 0))
    jitter_ms = round(float(sr.get("jitter_ms", s.get("jitter_ms", 0.0))), 4)
    lost_percent = round(float(sr.get("lost_percent", s.get("lost_percent", 0.0))), 3)
    udp_packets = int(sr.get("packets", s.get("packets", 0)))
elif mode == "bidir":
    ss = end.get("sum_sent", {})
    sr = end.get("sum_received", {})
    rs = end.get("sum_sent_bidir_reverse", {})
    rr = end.get("sum_received_bidir_reverse", {})
    tx_mbps = sr.get("bits_per_second", ss.get("bits_per_second", 0.0)) / 1e6
    rx_mbps = rr.get("bits_per_second", rs.get("bits_per_second", 0.0)) / 1e6
    total_mbps = tx_mbps + rx_mbps
    total_bytes = int(sr.get("bytes", 0)) + int(rr.get("bytes", 0))
    retransmits = int(ss.get("retransmits", 0)) + int(rs.get("retransmits", 0))
else:
    ss = end.get("sum_sent", {})
    sr = end.get("sum_received", {})
    tx_mbps = ss.get("bits_per_second", 0.0) / 1e6
    rx_mbps = sr.get("bits_per_second", 0.0) / 1e6
    total_mbps = rx_mbps if rx_mbps > 0 else tx_mbps
    total_bytes = int(sr.get("bytes", 0) or ss.get("bytes", 0))
    retransmits = int(ss.get("retransmits", 0))

gib = total_bytes / (1024.0 ** 3)
hub_cpu_ms_per_gib = round(hub["total_cpu_ms"] / gib, 2) if gib > 0 else 0.0
node_cpu_ms_per_gib = round(node["total_cpu_ms"] / gib, 2) if gib > 0 else 0.0
combined_cpu_ms_per_gib = round((hub["total_cpu_ms"] + node["total_cpu_ms"]) / gib, 2) if gib > 0 else 0.0

hub["cpu_ms_per_gib"] = hub_cpu_ms_per_gib
node["cpu_ms_per_gib"] = node_cpu_ms_per_gib

rec = {
    "id": sid,
    "label": label,
    "backend": backend,
    "mode": mode,
    "iperf3_args": args_str,
    "error": err,
    "rtt_avg_ms": round(float(rtt_s), 3),
    "throughput_mbps": round(total_mbps, 2),
    "tx_mbps": round(tx_mbps, 2),
    "rx_mbps": round(rx_mbps, 2),
    "total_bytes": total_bytes,
    "total_gib": round(gib, 4),
    "retransmits": retransmits,
    "jitter_ms": jitter_ms,
    "lost_percent": lost_percent,
    "udp_packets": udp_packets,
    "combined_cpu_ms_per_gib": combined_cpu_ms_per_gib,
    "hub": hub,
    "node": node,
}
with open(jsonl_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec) + "\n")

print(
    f"PASS  {sid} ({label}): {rec['throughput_mbps']:.1f} Mbps | "
    f"hub CPU avg={hub['avg_cpu_pct']:.1f}% peak={hub['peak_cpu_pct']:.1f}% ({hub_cpu_ms_per_gib:.0f} ms/GiB, RSS={hub['peak_rss_kib']/1024:.1f} MiB) | "
    f"node CPU avg={node['avg_cpu_pct']:.1f}% peak={node['peak_cpu_pct']:.1f}% ({node_cpu_ms_per_gib:.0f} ms/GiB, RSS={node['peak_rss_kib']/1024:.1f} MiB)"
)
PY
}

# ==============================================================================
# Phase 1: Kernel WireGuard Baseline (UDP 51821)
# ==============================================================================
passphrase_file hub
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
    pass "kernel WG mesh online ($hub_v4 & $hub_v6)"
else
    fail "kernel WG mesh failed to ping"
    exit 1
fi

sleep 1.0
snapshot_node hub >"$rig_logs/wg_idle_hub.json"
snapshot_node box2 >"$rig_logs/wg_idle_node.json"

run_iperf_scenario "wg_tcp_1"     "Kernel WG · TCP 1-stream"      "kernel_wg" "$hub_v4" "tcp"   -t "$TCP_SECS"
run_iperf_scenario "wg_tcp_4"     "Kernel WG · TCP 4-stream"      "kernel_wg" "$hub_v4" "tcp"   -P 4 -t "$TCP_SECS"
run_iperf_scenario "wg_tcp_bidir" "Kernel WG · TCP Bidirectional" "kernel_wg" "$hub_v4" "bidir" --bidir -t "$TCP_SECS"
run_iperf_scenario "wg_udp"       "Kernel WG · UDP Unconstrained" "kernel_wg" "$hub_v4" "udp"   -u -b 0 -l 1200 -t "$UDP_SECS"

sleep 1.5
snapshot_node hub >"$rig_logs/wg_post_hub.json"
snapshot_node box2 >"$rig_logs/wg_post_node.json"

# ==============================================================================
# Phase 2: CNSA 2.0 Post-Quantum QUIC (UDP 51822, ML-KEM-1024 + ML-DSA-87)
# ==============================================================================
reset_mesh_link hub
reset_mesh_link box2

on hub sh -c "cat >/var/lib/hopak/settings <<'EOF'
backend = quinn
protocols = both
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

on box2 sh -c "cat >/var/lib/hopak/settings <<'EOF'
backend = quinn
protocols = both
quic_port = 51822
cert_mode = self-issued
pq_kem = mlkem1024
pq_sig = mldsa87
congestion = unconstrained
defense = enforce
defense_notrack = auto
defense_allow_lan = false
EOF
chmod 0600 /var/lib/hopak/settings"

start_agent hub --wg-port 51821
start_agent box2 --wg-port 51821

if wait_ping_pair "$hub_v4" "$hub_v6"; then
    pass "CNSA 2.0 PQC QUIC mesh online ($hub_v4 & $hub_v6, UDP 51822, defense=enforce)"
else
    fail "CNSA 2.0 PQC QUIC mesh failed to ping"
    on hub tail -n 30 /var/log/hopakd.log || true
    on box2 tail -n 30 /var/log/hopakd.log || true
    exit 1
fi

sleep 1.0
snapshot_node hub >"$rig_logs/quic_idle_hub.json"
snapshot_node box2 >"$rig_logs/quic_idle_node.json"

run_iperf_scenario "quic_tcp_1"     "CNSA 2.0 QUIC · TCP 1-stream"      "pqc_quic" "$hub_v4" "tcp"   -t "$TCP_SECS"
run_iperf_scenario "quic_tcp_4"     "CNSA 2.0 QUIC · TCP 4-stream"      "pqc_quic" "$hub_v4" "tcp"   -P 4 -t "$TCP_SECS"
run_iperf_scenario "quic_tcp_bidir" "CNSA 2.0 QUIC · TCP Bidirectional" "pqc_quic" "$hub_v4" "bidir" --bidir -t "$TCP_SECS"
run_iperf_scenario "quic_udp"       "CNSA 2.0 QUIC · UDP Unconstrained" "pqc_quic" "$hub_v4" "udp"   -u -b 0 -l 1200 -t "$UDP_SECS"

# ==============================================================================
# Phase 3: CNSA 2.0 PQC QUIC TCP 1-stream under active UDP flood (defense=enforce)
# ==============================================================================
note "starting active UDP flood from phone (192.0.2.30) -> hub:51822..."
drop_before=$(nft_counter_pkts udp_ban_drops)
on phone rm -f /tmp/stop_flood /tmp/flood_stats.json /tmp/flood.py
on phone sh -c 'cat >/tmp/flood.py' <<'PY'
import json, os, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
payload = b"\x55" * 128
target = ("192.0.2.10", 51822)
sent = 0
t0 = time.monotonic()
while not os.path.exists("/tmp/stop_flood"):
    for _ in range(256):
        try:
            s.sendto(payload, target)
            sent += 1
        except OSError:
            pass
    time.sleep(0.002)
dt = max(time.monotonic() - t0, 1e-6)
with open("/tmp/flood_stats.json", "w", encoding="utf-8") as fh:
    json.dump({"packets_sent": sent, "duration_s": round(dt, 3), "pps": round(sent / dt, 1)}, fh)
PY
compose exec -d phone python3 /tmp/flood.py

# Wait up to 4s for attacker 192.0.2.30 to hit ban table before starting iperf3.
if wait_for 5 on hub sh -c 'nft list set inet hopak udp_ban_v4 2>/dev/null | grep -Fq 192.0.2.30'; then
    pass "attacker 192.0.2.30 auto-banned in kernel @udp_ban_v4 before under-flood iperf3"
else
    fail "attacker 192.0.2.30 was not banned in @udp_ban_v4"
fi
sleep 0.5

run_iperf_scenario "quic_tcp_1_flood" "CNSA 2.0 QUIC · TCP 1-stream Under UDP Flood" "pqc_quic_flood" "$hub_v4" "tcp" -t "$TCP_SECS"

on phone touch /tmp/stop_flood
wait_for 5 on phone test -f /tmp/flood_stats.json || true
on phone cat /tmp/flood_stats.json >"$rig_logs/flood_stats.json" 2>/dev/null || echo '{}' >"$rig_logs/flood_stats.json"
drop_after=$(nft_counter_pkts udp_ban_drops)
cli hub defense status --json >"$rig_logs/defense_status.json" 2>/dev/null || echo '{}' >"$rig_logs/defense_status.json"
pass "under-flood nft ban drops delta: $((drop_after - drop_before)) packets"

# Wait 3 seconds idle to measure post-load retained memory footprint.
sleep 3.0
snapshot_node hub >"$rig_logs/quic_post_hub.json"
snapshot_node box2 >"$rig_logs/quic_post_node.json"

# ==============================================================================
# Phase 4: Optional live GDB stack sampling of containerized hopakd during iperf3
# ==============================================================================
note "sampling live containerized hopakd call stacks during 4s QUIC iperf3 burst..."
compose exec -d hub sh -c "exec iperf3 -s -B $hub_v4 -p 5201 -1 >/dev/null 2>&1"
sleep 0.3
compose exec -d box2 sh -c "exec iperf3 -c $hub_v4 -p 5201 -t 5 >/dev/null 2>&1"
sleep 0.5
on hub python3 - <<'PY' >"$rig_logs/docker_gdb_stacks.json" 2>/dev/null || echo '{"samples":0,"folded":[]}' >"$rig_logs/docker_gdb_stacks.json"
import json, re, subprocess, time
from collections import Counter

pid = subprocess.check_output(["pgrep", "-x", "hopakd"], text=True).strip().splitlines()[0]
stacks = Counter()
total_snapshots = 0
for _ in range(20):
    try:
        out = subprocess.check_output(
            ["gdb", "-n", "--batch", "-ex", "set pagination off", "-ex", "thread apply all bt", "-p", pid],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
    except Exception:
        break
    total_snapshots += 1
    current_frames = []
    for line in out.splitlines():
        if line.startswith("Thread "):
            if current_frames:
                stacks[";".join(reversed(current_frames))] += 1
                current_frames = []
            continue
        m = re.match(r"^#\d+\s+(?:0x[0-9a-f]+\s+in\s+)?([^\s(]+)", line.strip())
        if m:
            fn = m.group(1)
            if fn not in ("??",):
                current_frames.append(fn)
    if current_frames:
        stacks[";".join(reversed(current_frames))] += 1
    time.sleep(0.08)

top = [{"stack": k, "count": v} for k, v in stacks.most_common(60)]
print(json.dumps({"snapshots": total_snapshots, "unique_stacks": len(stacks), "top_stacks": top}))
PY
sleep 1.0

# ==============================================================================
# Assemble final JSON output
# ==============================================================================
python3 - "$SCENARIOS_JSONL" "$rig_logs" "$JSON_OUT" "$drop_before" "$drop_after" <<'PY'
import json, os, platform, subprocess, sys, time

jsonl_p, logs_dir, out_p, drop_b, drop_a = sys.argv[1:6]

def load_json(name: str) -> dict:
    p = os.path.join(logs_dir, name)
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}

scenarios = []
with open(jsonl_p, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            scenarios.append(json.loads(line))

cpu_model = "unknown"
try:
    with open("/proc/cpuinfo", "r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
except OSError:
    pass

doc = {
    "schema_version": 1,
    "suite": "docker-iperf3-cpu-mem",
    "timestamp_unix_s": int(time.time()),
    "environment": {
        "cpu_model": cpu_model,
        "logical_cpus": os.cpu_count() or 1,
        "kernel_release": platform.release(),
        "arch": platform.machine(),
        "topology": "rootless Docker internal RFC 5737 LAN (192.0.2.0/24), MTU 1420",
    },
    "memory_snapshots": {
        "kernel_wg": {
            "idle_hub": load_json("wg_idle_hub.json"),
            "idle_node": load_json("wg_idle_node.json"),
            "post_load_hub": load_json("wg_post_hub.json"),
            "post_load_node": load_json("wg_post_node.json"),
        },
        "pqc_quic": {
            "idle_hub": load_json("quic_idle_hub.json"),
            "idle_node": load_json("quic_idle_node.json"),
            "post_load_hub": load_json("quic_post_hub.json"),
            "post_load_node": load_json("quic_post_node.json"),
        },
    },
    "flood_attack": {
        "attacker_ip": "192.0.2.30",
        "target": "192.0.2.10:51822",
        "flood_stats": load_json("flood_stats.json"),
        "nft_udp_ban_drops_delta": max(0, int(drop_a) - int(drop_b)),
        "defense_status": load_json("defense_status.json"),
    },
    "scenarios": scenarios,
    "docker_hopakd_gdb": load_json("docker_gdb_stacks.json"),
}

parent = os.path.dirname(os.path.abspath(out_p))
if parent:
    os.makedirs(parent, exist_ok=True)
with open(out_p, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
print(f"Wrote Docker perf JSON report to {out_p} ({len(scenarios)} scenarios)")
PY

if [ "$failures" -eq 0 ]; then
    echo "ALL DOCKER PERF SCENARIOS COMPLETED (0 failures)"
else
    echo "DOCKER PERF LAB FINISHED WITH $failures FAILURE(S)"
    exit 1
fi
