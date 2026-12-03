# Shared by the Docker rig's scripts (tests/docker/README.md). Sourced, not run.
#
# Builds the release binaries, refuses a Docker daemon that is not rootless, brings the containers up and
# takes them down again on exit (KEEP=1 leaves them running and keeps the logs). The daemons run inside the
# containers with their real paths, /var/lib and /run, as the units would place them.
#
# A script may set, after sourcing this file and before rig_up:
#   RIG_COMPOSE    the compose file (default compose.yaml beside this file; exit.sh uses exit.yaml);
#   RIG_NODES      the nodes whose /var/log/wgmesh*.log rig_down keeps (default: hub box2 phone);
#   RIG_LOGS_ROOT  the directory the log directory is made in (default: $TMPDIR, or /tmp).

set -euo pipefail

rig_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$rig_dir/../.." && pwd)
export WGMESH_BIN="$repo/target/release"

failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
skip() { echo "SKIP  $*"; }
note() { echo "      $*"; }

compose() { docker compose -f "${RIG_COMPOSE:-$rig_dir/compose.yaml}" "$@"; }
# on <node> <command...>: run a command in a node, standard input passed through.
on() { local node=$1; shift; compose exec -T "$node" "$@"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

wait_for() { # wait_for <seconds> <command...>
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}

rig_require_rootless() {
    if ! docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q 'name=rootless'; then
        echo "docker rig: the Docker daemon is not rootless; refusing, since a rootful daemon changes the" >&2
        echo "host's bridges and firewall. See tests/docker/README.md." >&2
        exit 2
    fi
}

rig_build() { # NOBUILD=1 uses the binaries already in target/release
    if [ "${NOBUILD:-}" = 1 ]; then
        for tool in wgmeshd wgmesh wgmesh-coord examples/stock-phone; do
            [ -x "$WGMESH_BIN/$tool" ] || { echo "docker rig: missing $WGMESH_BIN/$tool" >&2; exit 2; }
        done
        return
    fi
    echo "building the release binaries..."
    (cd "$repo" && cargo build --release --quiet -p wgmeshd -p wgmesh -p wgmesh-coord --bins \
        && cargo build --release --quiet -p wgmeshd --example stock-phone)
}

rig_logs=""
rig_down() {
    local status=$?
    if [ -n "$rig_logs" ]; then
        for node in ${RIG_NODES:-hub box2 phone}; do
            on "$node" sh -c 'cat /var/log/wgmesh*.log 2>/dev/null' >"$rig_logs/$node.log" 2>/dev/null || true
        done
    fi
    if [ "${KEEP:-}" = 1 ]; then
        echo "containers kept running (tests/docker: docker compose -f $(basename "${RIG_COMPOSE:-compose.yaml}")" \
            "down); logs in $rig_logs"
    else
        compose down --volumes --remove-orphans --timeout 1 >/dev/null 2>&1 || true
        [ -n "$rig_logs" ] && rm -rf "$rig_logs"
    fi
    exit "$status"
}

rig_up() {
    rig_require_rootless
    rig_build
    compose down --volumes --remove-orphans --timeout 1 >/dev/null 2>&1 || true
    compose up --detach --build --quiet-pull >/dev/null
    rig_logs=$(mktemp -d "${RIG_LOGS_ROOT:-${TMPDIR:-/tmp}}/wgmesh-docker.XXXXXX")
    trap rig_down EXIT
}

# ----- the daemons, with the paths and users of their units -----

cli() { local node=$1; shift; on "$node" wgmesh "$@"; }
status_json() { cli "$1" status --json; }

start_coord() { # start_coord <node>
    on "$1" install -d -o wgmesh-coord -g wgmesh-coord -m 0700 /var/lib/wgmesh-coord
    on "$1" install -d -o wgmesh-coord -g wgmesh-coord -m 0755 /run/wgmesh-coord
    # User=, Group= and SupplementaryGroups= of the unit: the admin socket is handed to group wgmesh-admin.
    compose exec -d "$1" sh -c 'exec setpriv --reuid wgmesh-coord --regid wgmesh-coord --groups wgmesh-admin \
        --inh-caps=-all wgmesh-coord >>/var/log/wgmesh-coord.log 2>&1'
    wait_for 10 on "$1" test -S /run/wgmesh-coord/admin.sock
}
start_agent() { # start_agent <node> [wgmeshd flags...]
    local node=$1; shift
    on "$node" install -d -m 0700 /var/lib/wgmesh
    on "$node" rm -f /run/wgmesh/agent.sock
    compose exec -d "$node" sh -c 'exec wgmeshd "$@" >>/var/log/wgmeshd.log 2>&1' wgmeshd "$@"
    wait_for 10 status_json "$node"
}
kill9() { on "$1" pkill -9 -x "$2" || true; }

passphrase_file() { # writes a passphrase file into a node, readable by root only
    on "$1" sh -c 'umask 077; printf "a passphrase for the docker rig\n" >/root/passphrase'
}
