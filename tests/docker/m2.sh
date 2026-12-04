#!/usr/bin/env bash
# Milestone 2, exit criteria 1, 2, 3, 4, 5 and 7 (DESIGN.md section 16.2), in the Docker rig: the cases of
# tests/m2-netns.sh, with hub, box2 and the stand-in for the stock app in three containers on one internal
# network, and the daemons at the paths and under the users of their units.
#
#     hub    192.0.2.10   hopakd and hopak-coord: hub, gateway and coordinator (`admin init`)
#     box2   192.0.2.20   hopakd: the second Linux node, which joins
#     phone  192.0.2.30   the `stock-phone` example: a stock app spoke of the hub's gateway
#
# The commands it drives (decision-log row 106; tests/m2-netns.sh has the same assumptions):
#   - `hopak admin invite box2 --tag server` prints the token on standard output, a line starting `hpk1.`,
#     and may then wait; it runs in the background with standard input closed.
#   - `hopak join --token-file FILE` prints the enrolment fingerprint: 26 base32 characters in groups of four.
#   - `hopak admin confirm box2 --fingerprint <26 characters>` confirms without a prompt.
#
# The token is a secret until its `not_after`: it goes from the hub's container to box2's through a pipe and
# lives in each only in a 0600 file under /root. It is never written to the host or to the kept logs.
#
# Cases:
#   1. invite, join and confirm box2 (criterion 1); before confirmation box2 reaches TCP 8765 on
#      the hub's mesh address and neither a ping nor another TCP port; afterwards box2 and the hub ping each
#      other's mesh addresses, and the time from confirm to box2's first ping of the hub is printed;
#   2. the stock spoke reaches box2's mesh addresses through the hub's gateway (criterion 2);
#   D. mesh DNS on both nodes (criterion 1, DNS part; ISSUES #92): A, AAAA, PTR and NXDOMAIN plainly and
#      through hpk0, stand-in resolvectl calls, port 53 blocked to peers/spokes/LAN, SIGTERM revert and
#      absent systemd-resolved fallback;
#   P. a policy that takes TCP 22 on box2 from the spoke (criterion 4): `policy check` passes its [[test]],
#      `policy plan` shows that one change, both without the passphrase, and within 2 s of `policy apply`'s
#      exit the spoke's sessions to an echo server on box2's TCP 22 (one per family, opened before) stall and
#      new ones do not connect, while its sessions to TCP 2022 on the same server keep echoing every byte
#      within 1 s; afterwards the spoke still pings box2 and reaches its TCP 2222, and the hub still reaches
#      its TCP 22. `policy apply` runs without --force: the hub's agent holds box2's Head (DESIGN.md section
#      4.6, ISSUES #53);
#   3. a member row forged into coord.db is rejected and logged (criterion 3);
#   5. with box2's TCP 8765 dropped both ways in the hub's container by a table of the rig's own (UDP 8766 and
#      TCP 8767 untouched), `admin revoke phone-stock` without --force reaches box2 within 60 s (criterion
#      7): box2's status and log say it came from the hub's agent by peer sync, the hub's agent served the
#      sync, the coordinator holds the roster and could not send it, and box2 no longer lists or routes the
#      spoke. It runs before case 4, which kills the daemons;
#  5c. box2's hpk0 replaced in its container between two rebuilds by a WireGuard device of the same name
#      (decision-log rows 130 and 135): ss shows box2's in-band socket and sync listener on the old index at once and
#      on hpk0 again within 75 s, box2 then pings the hub within 15 s, and its in-band socket hears a Head
#      from the hub stamped after the swap within 75 s more; hpk0 has its MTU and box2 its WireGuard port
#      again, and box2's log shows hpk0 configured again and the sockets closed and bound again, with no
#      failed apply;
#  5b. box2's hpk0 deleted in its container under its running agent, after 5c: within 180 s the agent has
#      made hpk0 again, with a new index, and bound its in-band socket and sync listener to it again, and that
#      socket hears a Head from the hub stamped after the deletion; the status shows both bound with no error,
#      the hub connects to box2's sync port, and box2 still pings the hub. The agent's next rebuild finds
#      hpk0 gone and makes it again, and binds the sockets again since hpk0's index changed, as in 5c;
#   4. `kill -9` of coordinator and hub agent leaves the box2-hub tunnel up, and box2's agent, restarted with
#      its device and filter deleted, comes back from its cache (criterion 5).
# Wi-Fi (criterion 6) and `resolvectl query` on the hub print SKIP lines.
#
# Needs what tests/docker/m1.sh needs (tests/docker/README.md). Usage: tests/docker/m2.sh; NOBUILD=1 uses the
# binaries in target/release; KEEP=1 keeps the containers and the logs.
source "$(dirname "$0")/lib.sh"

rig_up
passphrase_file hub

# mesh_addr <status json> <node id> <4|6>: the app address of a node (DESIGN.md section 7.1), from the mesh id
# (ula = fd + first five bytes of SHA-256(mesh_id), subnet 0) and mesh4 in an agent's status.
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
# tcp_open <node> <address> <port>: whether a TCP connection from the node to address:port is accepted.
tcp_open() {
    on "$1" python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2).close()' \
        "$2" "$3" </dev/null >/dev/null 2>&1
}
pings() { on "$1" ping -c "$3" -W 2 "$2" </dev/null >/dev/null 2>&1; }

# ----- baseline: the LAN and the hub (works with milestone 1) -----
if pings box2 192.0.2.10 1 && pings phone 192.0.2.10 1 && pings hub 192.0.2.20 1; then
    pass "setup: hub, box2 and phone ping each other on the rig network (192.0.2.0/24)"
else
    fail "setup: no ping across the rig network"
fi

# Stand-in for resolvectl in each container (DESIGN.md section 7.4, ISSUES #92): records its arguments,
# one call per line; /root/resolve stands for systemd-resolved's runtime directory.
for node in hub box2; do
    on "$node" sh -c 'mkdir -p /root/resolve; printf "#!/bin/sh\necho \"\$*\" >>/root/resolvectl.log\n" >/root/resolvectl; chmod 0755 /root/resolvectl'
done
hub_dns=(--resolvectl /root/resolvectl --resolved-dir /root/resolve)
box2_dns=(--resolvectl /root/resolvectl --resolved-dir /root/resolve)

start_coord hub
start_agent hub "${hub_dns[@]}"
cli hub admin init --name hub --endpoint 192.0.2.10 --passphrase-file /root/passphrase >"$rig_logs/init.out"
sed 's/^/      init: /' "$rig_logs/init.out"
cli hub admin spoke add phone-stock --passphrase-file /root/passphrase >"$rig_logs/spoke-add.out"
sed -n '/^\[Interface\]$/,/^PersistentKeepalive = 25$/p' "$rig_logs/spoke-add.out" | head -n 11 \
    | on phone sh -c 'umask 077; cat >/root/phone.conf'
# The spoke's private key is in that output; keep only the lines without it.
sed -i '/^PrivateKey/d; /^PresharedKey/d' "$rig_logs/spoke-add.out"

hub_json=$(status_json hub)
hub_id=$(json 'd["node"]["node_id"]' <<<"$hub_json")
hub_v4=$(mesh_addr "$hub_json" "$hub_id" 4)
hub_v6=$(mesh_addr "$hub_json" "$hub_id" 6)
note "hub is node $hub_id at $hub_v4 and $hub_v6"

on phone stock-phone /root/phone.conf 51900 >"$rig_logs/phone.plan"
on phone ip link set hpk0 up
while read -r what value; do
    case $what in
        address) on phone ip addr add "$value" dev hpk0 </dev/null ;;
        route) on phone ip route add "$value" dev hpk0 </dev/null ;;
    esac
done <"$rig_logs/phone.plan"
if pings phone "$hub_v4" 3 && pings phone "$hub_v6" 3; then
    pass "setup: the stock spoke pings the hub's mesh addresses"
else
    fail "setup: the stock spoke does not reach $hub_v4 / $hub_v6"
fi

start_agent box2 "${box2_dns[@]}"
note "box2 agent up: initialised $(status_json box2 | json 'd["node"]["initialised"]')"

# A listener on another port of the hub, so that "box2 cannot connect" is not just "nothing listens".
compose exec -d hub python3 -c '
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", 8022)); s.listen(16)
while True: s.accept()[0].close()
'
if wait_for 5 tcp_open hub "$hub_v6" 8022; then
    note "the hub accepts TCP 8022 on $hub_v6 locally"
else
    fail "setup: the test listener on the hub's TCP 8022 does not accept"
fi

# ----- the M2 commands -----
# admin_invite <name> <tag>: starts `admin invite` in the hub's container and moves the token into box2's
# container as /root/<name>.token, without its passing through a file outside the two containers.
admin_invite() {
    local name=$1 tag=$2 deadline=$((SECONDS + 15))
    compose exec -d hub sh -c 'umask 077; exec hopak admin invite "$1" --tag "$2" --passphrase-file /root/passphrase \
        </dev/null >/root/invite.out 2>/root/invite.err' invite "$name" "$tag"
    until on hub grep -q '^hpk1\.' /root/invite.out 2>/dev/null; do
        if ! on hub pgrep -f 'hopak admin invite' >/dev/null; then
            on hub grep -q '^hpk1\.' /root/invite.out 2>/dev/null && break
            return 1
        fi
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
    on hub grep -m 1 '^hpk1\.' /root/invite.out | on box2 sh -c "umask 077; cat >/root/$name.token"
}
# node_join <name>: runs `join` in box2's container with the token file and waits for the fingerprint.
node_join() {
    local name=$1 deadline=$((SECONDS + 30))
    compose exec -d box2 sh -c 'exec hopak join --token-file "/root/$1.token" </dev/null >/root/join.out 2>/root/join.err' \
        join "$name"
    until join_fingerprint >/dev/null; do
        if ! on box2 pgrep -f 'hopak join' >/dev/null; then
            join_fingerprint >/dev/null && break
            return 1
        fi
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}
# join_fingerprint: the enrolment fingerprint `join` printed, 26 base32 characters without the spaces.
join_fingerprint() {
    local fp
    fp=$(on box2 cat /root/join.out 2>/dev/null | grep -oE '\b[A-Z2-7]{4}( [A-Z2-7]{4}){5} [A-Z2-7]{2}\b' \
        | head -n 1 | tr -d ' ')
    [ "${#fp}" = 26 ] || return 1
    echo "$fp"
}
# admin_confirm <name> <fingerprint>: the non-interactive confirm, retried while the redemption may still be on
# its way to the coordinator.
admin_confirm() {
    local name=$1 fp=$2 deadline=$((SECONDS + 20))
    until cli hub admin confirm "$name" --fingerprint "$fp" --passphrase-file /root/passphrase \
        >"$rig_logs/confirm.out" 2>"$rig_logs/confirm.err"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}
box2_node_id() {
    local id
    id=$(status_json box2 | json 'd["node"]["node_id"]' 2>/dev/null) || id=None
    [ "$id" != None ] && echo "$id"
}

# ----- case 1: invite, join, confirm -----
case1=fail
box2_v4="" box2_v6=""
if ! admin_invite box2 server; then
    fail "case 1: hopak admin invite box2 --tag server: $(on hub cat /root/invite.err 2>/dev/null | tr '\n' ' ')"
elif ! node_join box2; then
    fail "case 1: hopak join --token-file: no fingerprint; $(on box2 cat /root/join.err 2>/dev/null | tr '\n' ' ')"
else
    fp=$(join_fingerprint)
    on hub cat /root/invite.out | sed -n '/^hpk1\./!s/^/      invite: /p'
    note "join printed the fingerprint $fp"
    if id=$(box2_node_id); then
        box2_v4=$(mesh_addr "$hub_json" "$id" 4); box2_v6=$(mesh_addr "$hub_json" "$id" 6)
        note "box2 is node $id: $box2_v4, $box2_v6"
    fi
    # Before confirmation: the control port and nothing else.
    pre_ok=1
    if wait_for 20 tcp_open box2 "$hub_v6" 8765; then
        note "before confirmation box2 reaches TCP 8765 on $hub_v6"
    else
        pre_ok=0; note "before confirmation box2 does not reach TCP 8765 on $hub_v6"
    fi
    if on box2 ping -c 2 -W 1 "$hub_v6" </dev/null >/dev/null 2>&1 || on box2 ping -c 2 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1; then
        pre_ok=0; note "before confirmation box2 pings the hub's mesh address"
    fi
    if tcp_open box2 "$hub_v6" 8022; then
        pre_ok=0; note "before confirmation box2 connects to TCP 8022 on $hub_v6"
    fi
    # The other direction tests box2's own bootstrap table (ISSUES #47): the hub's output chain does not filter
    # hpk0 and the hub holds the invite peer with box2's /128, so only box2's input chain can drop these.
    if [ -n "$box2_v6" ]; then
        compose exec -d box2 python3 -c '
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", 2222)); s.listen(16)
while True: s.accept()[0].close()
'
        if wait_for 5 tcp_open box2 "$box2_v6" 2222; then
            if pings hub "$box2_v6" 2; then
                pre_ok=0; note "before confirmation the hub pings box2 at $box2_v6"
            fi
            if tcp_open hub "$box2_v6" 2222; then
                pre_ok=0; note "before confirmation the hub connects to TCP 2222 on box2 at $box2_v6"
            fi
        else
            pre_ok=0; note "setup: the test listener on box2's TCP 2222 does not accept locally"
        fi
    else
        pre_ok=0; note "box2's node id is unknown, so the hub-to-box2 direction was not tested"
    fi
    if [ "$pre_ok" = 1 ]; then
        pass "case 1a: before confirmation box2 reaches TCP 8765 on the hub's mesh address, and neither a ping nor TCP 8022; the hub reaches box2 by neither ping nor TCP 2222"
    else
        fail "case 1a: before confirmation box2 must reach TCP 8765 on $hub_v6 and nothing else"
    fi
    confirmed_at=$SECONDS
    if ! admin_confirm box2 "$fp"; then
        fail "case 1: hopak admin confirm box2 --fingerprint: $(tr '\n' ' ' <"$rig_logs/confirm.err")"
    else
        sed 's/^/      confirm: /' "$rig_logs/confirm.out"
        if [ -z "$box2_v4" ] && id=$(box2_node_id); then
            box2_v4=$(mesh_addr "$hub_json" "$id" 4); box2_v6=$(mesh_addr "$hub_json" "$id" 6)
        fi
        if [ -n "$box2_v4" ] && wait_for 60 on box2 ping -c 1 -W 1 "$hub_v6"; then
            note "box2 pinged the hub $((SECONDS - confirmed_at)) s after confirm started (row 103 expects about 10 s)"
        fi
        if [ -n "$box2_v4" ] && pings box2 "$hub_v4" 3 && pings box2 "$hub_v6" 3 \
            && pings hub "$box2_v4" 3 && pings hub "$box2_v6" 3; then
            case1=pass
            pass "case 1b: after confirmation box2 and the hub ping each other at $box2_v4, $box2_v6 and $hub_v4, $hub_v6"
            if tcp_open box2 "$hub_v6" 8022; then note "after confirmation box2 connects to TCP 8022 on the hub"; fi
        else
            fail "case 1b: box2 ($box2_v4 $box2_v6) and the hub ($hub_v4 $hub_v6) do not ping each other"
            on box2 tail -n 5 /var/log/hopakd.log | sed 's/^/      box2 agent: /'
        fi
        join_done() { ! on box2 pgrep -f 'hopak join' </dev/null >/dev/null; }
        if wait_for 10 join_done; then
            note "join returned: $(on box2 cat /root/join.out | grep -v '^hpk1\.' | tail -n 1)"
        else
            note "join still running 10 s after confirmation"
        fi
    fi
fi
on hub pkill -f 'hopak admin invite' 2>/dev/null || true
on box2 rm -f /root/box2.token
on hub rm -f /root/invite.out

# ----- case 2: the stock spoke reaches box2 through the gateway -----
if [ "$case1" != pass ]; then
    skip "case 2 (M2 criterion 2): not run: needs case 1"
else
    # The agents' own account: the hub keeps the four flags of hpk0 and hpk-gw0 and reports no fault; box2,
    # no gateway, wants none (DESIGN.md row 118).
    hub_fwd=$(status_json hub | json '"%s kept, %d faults, refused %s" % (len(d["forwarding"]["kept"] or []), len(d["forwarding"]["faults"]), d["forwarding"]["refused"])' 2>/dev/null || echo "no status")
    box2_fwd=$(status_json box2 | json 'len(d["forwarding"]["wanted"])' 2>/dev/null || echo "no status")
    if ! { pings phone "$box2_v4" 3 && pings phone "$box2_v6" 3; }; then
        fail "case 2: the stock spoke does not reach box2 at $box2_v4 / $box2_v6 through the gateway (hub forwarding: $hub_fwd)"
    elif [ "$hub_fwd" != "4 kept, 0 faults, refused None" ] || [ "$box2_fwd" != 0 ]; then
        fail "case 2: the spoke reaches box2, but the agents' forwarding is off: hub $hub_fwd; box2 wants $box2_fwd flag(s)"
    else
        pass "case 2: the stock spoke pings box2 at $box2_v4 and $box2_v6 through the hub's gateway; the hub's agent keeps its 4 forwarding flags with no fault, box2 wants none"
    fi
fi

# ----- case D: mesh DNS (criterion 1, DNS part; DESIGN.md section 7.4, ISSUES #92) -----
dnsq='# hopak-rig-dnsq
import socket, struct, sys
server, name, qtype = sys.argv[1], sys.argv[2], sys.argv[3]
ifname = sys.argv[4] if len(sys.argv) > 4 else ""
q = struct.pack("!HHHHHH", 0x5151, 0x0100, 1, 0, 0, 1)
for label in name.split("."):
    q += bytes([len(label)]) + label.encode()
q += b"\0" + struct.pack("!HH", {"A": 1, "AAAA": 28, "PTR": 12}[qtype], 1)
q += bytes([0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0])
family = socket.AF_INET6 if ":" in server else socket.AF_INET
s = socket.socket(family, socket.SOCK_DGRAM)
if ifname:
    index = struct.pack("!I", socket.if_nametoindex(ifname))
    if family == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, 50, index)
    else:
        s.setsockopt(socket.IPPROTO_IPV6, 76, index)
s.settimeout(2)
s.sendto(q, (server, 53))
try:
    data = s.recv(600)
except socket.timeout:
    print("timeout")
    sys.exit(0)
out = ["rcode=%d" % (data[3] & 15)]
i = 12
while data[i]:
    i += data[i] + 1
i += 5
for _ in range(struct.unpack("!H", data[6:8])[0]):
    t, _, _, n = struct.unpack("!HHIH", data[i + 2:i + 12])
    rd = data[i + 12:i + 12 + n]
    i += 12 + n
    if t == 1:
        out.append("A " + socket.inet_ntop(socket.AF_INET, rd))
    elif t == 28:
        out.append("AAAA " + socket.inet_ntop(socket.AF_INET6, rd))
    elif t == 12:
        labels, j = [], 0
        while rd[j]:
            labels.append(rd[j + 1:j + 1 + rd[j]].decode())
            j += rd[j] + 1
        out.append("PTR " + ".".join(labels))
print(" ".join(out))
'
tcp53='# hopak-rig-tcp53
import socket, sys
try:
    socket.create_connection((sys.argv[1], 53), 3).close()
    print("open")
except socket.timeout:
    print("timeout")
except ConnectionRefusedError:
    print("refused")
except OSError as error:
    print("error %s" % error.errno)
'
reverse() { python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]).reverse_pointer)' "$1"; }
dns_counter() { status_json "$1" | json 'd["dns"]["counters"]["queries"]' 2>/dev/null || echo "no status"; }
resolvectl_log() { on "$1" cat /root/resolvectl.log </dev/null 2>/dev/null || true; }
dns_listening() { [ -n "$(status_json "$1" | json '" ".join(d["dns"]["listen"])' 2>/dev/null)" ]; }
resolver_is() { [ "$(status_json "$1" | json 'd["dns"]["resolver"]["state"]' 2>/dev/null)" = "$2" ]; }
answers() { [ "$(on "$1" python3 -c "$dnsq" "$2" "$3" "$4" </dev/null 2>&1)" = "$5" ]; }
log_longer() { [ "$(resolvectl_log "$1" | wc -l)" -gt "$2" ]; }
wanted_set() {
    local status rev4 rev6
    status=$(status_json "$1")
    rev4=$(json '"~" + ".".join(reversed(d["roster"]["mesh4"].split("/")[0].split(".")[:3])) + ".in-addr.arpa"' <<<"$status")
    rev6=$(python3 -c '
import hashlib, sys
ula = b"\xfd" + hashlib.sha256(bytes.fromhex(sys.argv[1])).digest()[:5]
print("~" + ".".join(reversed(ula.hex())) + ".ip6.arpa")' "$(json 'd["node"]["mesh_id"]' <<<"$status")")
    printf '%s\n' "default-route hpk0 false" "domain hpk0 ~mesh.internal $rev4 $rev6" "dnssec hpk0 no" \
        "dnsovertls hpk0 no" "dns hpk0 $2 $3"
}
dns_after_relink() {
    local name=$1 before=$2 problems=() added wanted sets=0 repeated
    wait_for 75 answers box2 "$box2_v4" hub.mesh.internal A "rcode=0 A $hub_v4" \
        || problems+=("box2's responder on $box2_v4 gave '$(on box2 python3 -c "$dnsq" "$box2_v4" hub.mesh.internal A </dev/null 2>&1)'")
    wait_for 15 answers box2 "$box2_v6" box2.mesh.internal AAAA "rcode=0 AAAA $box2_v6" \
        || problems+=("box2's responder on $box2_v6 gave '$(on box2 python3 -c "$dnsq" "$box2_v6" box2.mesh.internal AAAA </dev/null 2>&1)'")
    wait_for 30 log_longer box2 "$before" || true
    added=$(resolvectl_log box2 | tail -n +$((before + 1)))
    wanted=$(wanted_set box2 "$box2_v4" "$box2_v6")
    repeated=$wanted
    for times in 1 2 3; do
        if [ "$added" = "$repeated" ]; then sets=$times; break; fi
        repeated=$repeated$'\n'$wanted
    done
    [ "$sets" -gt 0 ] || problems+=("box2's agent told resolvectl '$(tr '\n' ';' <<<"$added")' after the new link, not the five calls")
    if [ "${#problems[@]}" = 0 ]; then
        pass "case $name, DNS: after hpk0 was made anew box2's responder answers again on $box2_v4 and $box2_v6, and its agent set the new link in the stand-in resolvectl ($sets time(s)) and reverted nothing"
    else
        fail "case $name, DNS: $(IFS=';'; echo "${problems[*]}")"
    fi
}
agent_stopped() { ! on "$1" pgrep -x hopakd </dev/null >/dev/null 2>&1; }

if [ "$case1" != pass ]; then
    skip "case D (M2 criterion 1, DNS part): not run: needs case 1"
else
    dns_case() {
        local node=$1 v4=$2 v6=$3 problems=() got want
        for server in "$v4" "$v6"; do
            for ifname in "" hpk0; do
                for check in "hub.mesh.internal A|rcode=0 A $hub_v4" "hub.mesh.internal AAAA|rcode=0 AAAA $hub_v6" \
                    "box2.mesh.internal A|rcode=0 A $box2_v4" "box2.mesh.internal AAAA|rcode=0 AAAA $box2_v6" \
                    "$(reverse "$hub_v4") PTR|rcode=0 PTR hub.mesh.internal" \
                    "$(reverse "$hub_v6") PTR|rcode=0 PTR hub.mesh.internal" \
                    "$(reverse "$box2_v4") PTR|rcode=0 PTR box2.mesh.internal" \
                    "$(reverse "$box2_v6") PTR|rcode=0 PTR box2.mesh.internal" \
                    "nosuch.mesh.internal A|rcode=3"; do
                    want=${check#*|}
                    # shellcheck disable=SC2086
                    got=$(on "$node" python3 -c "$dnsq" "$server" ${check%|*} $ifname </dev/null 2>&1)
                    [ "$got" = "$want" ] || problems+=("$server ${check%|*} ${ifname:+(via $ifname) }gave '$got', not '$want'")
                done
            done
        done
        printf '%s\n' "${problems[@]}"
    }
    for node in hub box2; do
        if [ "$node" = hub ]; then own4=$hub_v4 own6=$hub_v6; else own4=$box2_v4 own6=$box2_v6; fi
        wait_for 15 dns_listening "$node" || true
        problems=$(dns_case "$node" "$own4" "$own6")
        listen=$(status_json "$node" | json '", ".join(d["dns"]["listen"])' 2>/dev/null || echo "no status")
        if [ -z "$problems" ]; then
            pass "case D1 ($node): its responder on $listen answers, plainly and with the socket's interface set to hpk0: A and AAAA of hub.mesh.internal ($hub_v4, $hub_v6) and box2.mesh.internal ($box2_v4, $box2_v6), PTR of all four addresses in both reverse zones, and NXDOMAIN for nosuch.mesh.internal"
        else
            fail "case D1 ($node): $(tr '\n' ';' <<<"$problems")"
        fi
        wanted=$(wanted_set "$node" "$own4" "$own6")
        got=$(resolvectl_log "$node")
        state=$(status_json "$node" | json 'd["dns"]["resolver"]["state"]' 2>/dev/null || echo "no status")
        sets=0 repeated=$wanted
        for times in 1 2 3 4 5; do
            if [ "$got" = "$repeated" ]; then sets=$times; break; fi
            repeated=$repeated$'\n'$wanted
        done
        if [ "$sets" -gt 0 ] && [ "$state" = set ]; then
            pass "case D2 ($node): its agent told the stand-in resolvectl, in this order ($sets time(s)): $(tr '\n' ';' <<<"$wanted"); status: resolver $state"
        else
            fail "case D2 ($node): resolvectl calls '$(tr '\n' ';' <<<"$got")', wanted '$(tr '\n' ';' <<<"$wanted")'; resolver state $state"
        fi
    done

    before=$(dns_counter hub)
    problems=()
    for server in "$hub_v4" "$hub_v6"; do
        got=$(on box2 python3 -c "$dnsq" "$server" hub.mesh.internal A </dev/null 2>&1)
        [ "$got" = timeout ] || problems+=("box2 -> $server UDP: '$got'")
        got=$(on box2 python3 -c "$tcp53" "$server" </dev/null 2>&1)
        [ "$got" = timeout ] || problems+=("box2 -> $server TCP: '$got'")
        got=$(on phone python3 -c "$dnsq" "$server" hub.mesh.internal A </dev/null 2>&1)
        [ "$got" = timeout ] || problems+=("spoke over the mesh -> $server UDP: '$got'")
    done
    on phone ip route add "$hub_v4/32" via 192.0.2.10 dev eth0 </dev/null || problems+=("no route to $hub_v4 over the LAN on the spoke")
    got=$(on phone python3 -c "$dnsq" "$hub_v4" hub.mesh.internal A </dev/null 2>&1)
    [ "$got" = timeout ] || problems+=("spoke over the LAN -> $hub_v4 UDP: '$got'")
    got=$(on phone python3 -c "$tcp53" "$hub_v4" </dev/null 2>&1)
    [ "$got" = timeout ] || problems+=("spoke over the LAN -> $hub_v4 TCP: '$got'")
    on phone ping -c 1 -W 2 "$hub_v4" </dev/null >/dev/null 2>&1 || problems+=("the spoke does not ping $hub_v4 over the LAN, so the LAN check proves nothing")
    on phone ip route del "$hub_v4/32" via 192.0.2.10 dev eth0 </dev/null || true
    after=$(dns_counter hub)
    [ "$before" = "$after" ] || problems+=("the hub's responder counted $before queries before and $after after")
    if [ "${#problems[@]}" = 0 ]; then
        pass "case D3: box2 and the stock spoke get no answer from the hub's port 53 on $hub_v4 and $hub_v6, over the mesh and as a LAN host routing to $hub_v4: UDP and TCP time out (no reset), and the hub's responder took no query ($before before, $after after)"
    else
        fail "case D3: $(IFS=';'; echo "${problems[*]}")"
    fi

    problems=()
    calls_before=$(resolvectl_log box2 | wc -l)
    on box2 pkill -TERM -x hopakd </dev/null || true
    wait_for 10 agent_stopped box2 || problems+=("box2's agent did not exit on SIGTERM")
    last=$(resolvectl_log box2 | tail -n 1)
    [ "$last" = "revert hpk0" ] || problems+=("after SIGTERM the last call is '$last', not 'revert hpk0'")
    calls_stopped=$(resolvectl_log box2 | wc -l)
    box2_dns=(--resolvectl /root/resolvectl --resolved-dir /root/no-resolved)
    start_agent box2 "${box2_dns[@]}"
    wait_for 30 answers box2 "$box2_v4" hub.mesh.internal A "rcode=0 A $hub_v4" || true
    got=$(on box2 python3 -c "$dnsq" "$box2_v4" hub.mesh.internal A </dev/null 2>&1)
    [ "$got" = "rcode=0 A $hub_v4" ] || problems+=("without systemd-resolved box2's responder gave '$got'")
    state=$(status_json box2 | json 'd["dns"]["resolver"]["state"]' 2>/dev/null || echo "no status")
    [ "$state" = absent ] || problems+=("without systemd-resolved box2's status says resolver '$state'")
    doctor_line=$(cli box2 doctor </dev/null 2>/dev/null | grep 'mesh names' || true)
    [[ $doctor_line == *"no systemd-resolved"* ]] || problems+=("box2's doctor says '$doctor_line'")
    [ "$(resolvectl_log box2 | wc -l)" = "$calls_stopped" ] || problems+=("box2's agent ran resolvectl without systemd-resolved: $(resolvectl_log box2 | tail -n 2 | tr '\n' ';')")
    on box2 pkill -TERM -x hopakd </dev/null || true
    wait_for 10 agent_stopped box2 || true
    box2_dns=(--resolvectl /root/resolvectl --resolved-dir /root/resolve)
    start_agent box2 "${box2_dns[@]}"
    wait_for 30 on box2 ping -c 1 -W 1 "$hub_v6" || problems+=("box2 does not ping the hub after its agent started again")
    wait_for 15 resolver_is box2 set || problems+=("box2's resolver is not set again after the restart")
    if [ "${#problems[@]}" = 0 ]; then
        pass "case D4: box2's agent reverted hpk0 on SIGTERM ($calls_before calls, then '$last'); started without systemd-resolved it answered hub.mesh.internal ($got), ran no resolvectl, and its status says resolver '$state' and its doctor '$doctor_line'; started again as before, it set hpk0 again"
    else
        fail "case D4: $(IFS=';'; echo "${problems[*]}")"
    fi
fi

# ----- case P: a policy that denies the spoke SSH on box2 (criterion 4) -----
# The python3 programs of the case, the same in tests/m2-netns.sh.
# echo22 <port>...: stands in for sshd on box2: an echo server on each TCP port, both families.
echo22='# hopak-rig-echo22
import socket, sys, threading
def echo(c):
    with c:
        while True:
            data = c.recv(4096)
            if not data:
                return
            c.sendall(data)
def serve(s):
    while True:
        threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
listeners = []
for port in sys.argv[1:]:
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", int(port))); s.listen(16)
    listeners.append(s)
for s in listeners[1:]:
    threading.Thread(target=serve, args=(s,), daemon=True).start()
serve(listeners[0])
'
# session <cut port> <kept port> <address>...: two sessions to each address, opened now and kept: "cut" to
# the port the policy closes, "keep" to one it leaves open. Every 100 ms it sends a byte on each, but on a cut
# session that has stalled, and times each echo. A cut session stalls from the first byte that has no echo
# 1 s after it was sent; once all have, it listens 3 s more, counting late echoes, and stops. A kept session
# is never given up: the longest wait for an echo is its result. Lines: "echo <kind> <addr> <t>" at the first
# echo, "silent cut <addr> <t> last_echo <t>", "late cut <addr> <t>", "closed <kind> <addr> <t>", then at
# the end "keep <addr> worst <ms> last <t>" and "done <t> late <bytes>"; t is the wall clock, which the
# containers share with the host.
session='# hopak-rig-session
import collections, select, socket, sys, time
ports = {"cut": int(sys.argv[1]), "keep": int(sys.argv[2])}
conns, sent, last, worst = {}, {}, {}, {}
for addr in sys.argv[3:]:
    for kind in ("cut", "keep"):
        c = socket.create_connection((addr, ports[kind]), 3)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conns[c], sent[c] = (kind, addr), collections.deque()
cuts = [c for c in conns if conns[c][0] == "cut"]
live, silent, late, hold, end = set(conns), {}, 0, None, time.time() + 120
while time.time() < end and (hold is None or time.time() < hold):
    tick = time.time()
    for c in live:
        if c not in silent:
            c.sendall(b"x")
            sent[c].append(tick)
    while live and time.time() < tick + 0.1:
        ready, _, _ = select.select(list(live), [], [], max(0.0, tick + 0.1 - time.time()))
        now = time.time()
        for c in ready:
            kind, addr = conns[c]
            data = c.recv(64)
            if not data:
                live.discard(c)
                silent.setdefault(c, now)
                print("closed %s %s %.3f" % (kind, addr, now), flush=True)
                continue
            for _ in data:
                if not sent[c]:
                    break
                at = sent[c].popleft()
                if c in silent:
                    late += 1
                    print("late %s %s %.3f" % (kind, addr, now), flush=True)
                    continue
                if c not in last:
                    print("echo %s %s %.3f" % (kind, addr, at), flush=True)
                last[c] = at
                worst[c] = max(worst.get(c, 0.0), now - at)
    now = time.time()
    for c in cuts:
        if c in live and c not in silent and sent[c] and now - sent[c][0] > 1.0:
            silent[c] = sent[c][0]
            print("silent cut %s %.3f last_echo %.3f" % (conns[c][1], sent[c][0], last.get(c, 0.0)), flush=True)
    if hold is None and all(c in silent for c in cuts):
        hold = time.time() + 3.0
now = time.time()
for c in conns:
    if conns[c][0] == "keep" and c in live:
        waited = max([worst.get(c, 0.0)] + [now - at for at in sent[c]][:1])
        print("keep %s worst %.0f last %.3f" % (conns[c][1], waited * 1000, last.get(c, 0.0)), flush=True)
print("done %.3f late %d" % (now, late), flush=True)
'
# fresh <timeout> <address>...: a new connection to TCP 22 of each address, all at once, each given the
# time-out for its connect and then for its echo: "<addr> <outcome> <start> <ms>". The outcome tells the two
# apart: "connect-timeout", "refused" or "connect-error-<errno>" when no connection was made, "echo",
# "connected-timeout", "connected-closed" or "connected-error-<errno>" when one was. Exit status 0 when every
# one echoed.
fresh='# hopak-rig-fresh
import socket, sys, threading, time
timeout, outcomes = float(sys.argv[1]), []
def attempt(addr):
    start = time.time()
    try:
        c = socket.create_connection((addr, 22), timeout)
    except TimeoutError:
        outcome = "connect-timeout"
    except ConnectionRefusedError:
        outcome = "refused"
    except OSError as error:
        outcome = "connect-error-%s" % error.errno
    else:
        try:
            c.settimeout(timeout); c.sendall(b"ping"); got = c.recv(16)
            outcome = "echo" if got == b"ping" else "connected-closed"
        except TimeoutError:
            outcome = "connected-timeout"
        except OSError as error:
            outcome = "connected-error-%s" % error.errno
        finally:
            c.close()
    outcomes.append(outcome)
    print("%s %s %.3f %.0f" % (addr, outcome, start, (time.time() - start) * 1000), flush=True)
threads = [threading.Thread(target=attempt, args=(addr,)) for addr in sys.argv[2:]]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
sys.exit(0 if outcomes and all(outcome == "echo" for outcome in outcomes) else 1)
'
# judge <apply start> <apply exit> <session log> <fresh log> <kept port> <address>...: whether every cut
# session stalled after apply started and at most 2 s after it returned, with no late echo; every new
# connection made at most 2 s after it returned failed to connect at all; and every kept session echoed each
# byte within 1 s from before apply started to the end of the session, 3 s after the cut ones stalled. One
# line of what was measured, times in ms from apply exit.
judge='
import sys
start, done = float(sys.argv[1]), float(sys.argv[2])
silent, keep, closed, fresh, late, end, ok, parts = {}, {}, set(), {}, None, None, True, []
for line in open(sys.argv[3]):
    w = line.split()
    if w[:2] == ["silent", "cut"]:
        silent[w[2]] = (float(w[3]), float(w[5]))
    elif w[:1] == ["closed"]:
        closed.add((w[1], w[2]))
    elif w[:1] == ["keep"]:
        keep[w[1]] = (float(w[3]), float(w[5]))
    elif w[:1] == ["done"]:
        end, late = float(w[1]), int(w[3])
for line in open(sys.argv[4]):
    w = line.split()
    if len(w) == 4:
        fresh[w[0]] = (w[1], float(w[2]), float(w[3]))
ms = lambda t: "%+.0f ms" % ((t - done) * 1000)
for addr in sys.argv[6:]:
    if ("cut", addr) in closed or addr not in silent:
        ok = False
        parts.append("%s: the session to TCP 22 %s" % (addr, "was closed" if ("cut", addr) in closed else "never stalled"))
    else:
        stalled, last = silent[addr]
        ok = ok and start < stalled <= done + 2.0
        parts.append("%s: last echo of a byte sent at %s, first unanswered byte sent at %s" % (addr, ms(last), ms(stalled)))
    outcome, began, took = fresh.get(addr, ("none", 0.0, 0.0))
    failed = outcome == "refused" or outcome.startswith("connect-")
    ok = ok and failed and began <= done + 2.0
    parts.append("new connection at %s: %s after %.0f ms" % (ms(began), outcome, took))
    if ("keep", addr) in closed or addr not in keep or end is None:
        ok = False
        parts.append("the session to TCP %s %s" % (sys.argv[5], "was closed" if ("keep", addr) in closed else "has no result"))
    else:
        worst, last = keep[addr]
        ok = ok and worst < 1000 and last >= end - 1.0
        parts.append("the session to TCP %s, which stays open, echoed every byte within %.0f ms up to %s" % (sys.argv[5], worst, ms(last)))
ok = ok and late == 0
parts.append("late echo bytes in the 3 s after the stall: %s" % late)
print("apply took %.0f ms; " % ((done - start) * 1000) + "; ".join(parts))
sys.exit(0 if ok else 1)
'
if [ "$case1" != pass ]; then
    skip "case P (M2 criterion 4): not run: needs case 1"
else
    compose exec -d box2 python3 -c "$echo22" 22 2022
    if ! { wait_for 5 tcp_open box2 "$box2_v6" 22 && wait_for 5 tcp_open box2 "$box2_v6" 2022; }; then
        fail "case P: the echo server on box2's TCP 22 and 2022 does not accept locally"
    elif ! on phone python3 -c "$fresh" 2 "$box2_v4" "$box2_v6" </dev/null >"$rig_logs/fresh-before.log" 2>&1; then
        fail "case P: before the change the stock spoke gets no echo from box2's TCP 22: $(tr '\n' ' ' <"$rig_logs/fresh-before.log")"
    else
        note "before the change new connections from the spoke to box2 TCP 22 echo: $(cut -d' ' -f1,2,4 "$rig_logs/fresh-before.log" | sed 's/$/ ms/' | tr '\n' ' ')"
        # Everything the policy of init allows, but TCP 22 on box2 for the spokes: the language allows only,
        # so the narrowing lists the rest of box2's ports.
        on hub sh -c 'umask 077; cat >/root/policy.toml' <<'EOF'
version = 1

[[allow]]                # nodes reach everything, as init wrote it
src   = ["kind:node"]
dst   = ["*"]
ports = ["*"]

[[allow]]                # spokes reach every end but box2 on everything
src   = ["kind:spoke"]
dst   = ["hub", "kind:spoke"]
ports = ["*"]

[[allow]]                # and box2 on everything but SSH
src   = ["kind:spoke"]
dst   = ["box2"]
ports = ["icmp", "tcp/1-21", "tcp/23-65535", "udp/1-65535"]

[[test]]
src   = "phone-stock"
allow = ["box2:icmp", "box2:tcp/80", "hub:tcp/22"]
deny  = ["box2:tcp/22"]
EOF
        # check and plan sign nothing and leave the authority key sealed (decision-log row 121): they run
        # without the passphrase, and compose exec -T gives them no terminal, so one that asks for it fails.
        check_status=0 plan_status=0
        cli hub admin policy check /root/policy.toml </dev/null \
            >"$rig_logs/policy-check.out" 2>"$rig_logs/policy-check.err" || check_status=$?
        cli hub admin policy plan /root/policy.toml </dev/null \
            >"$rig_logs/policy-plan.out" 2>"$rig_logs/policy-plan.err" || plan_status=$?
        sed 's/^/      plan: /' "$rig_logs/policy-plan.out"
        plan_hash=$(sed -n 's/^plan: //p' "$rig_logs/policy-plan.out")
        changes=$(grep -E '^[-+] ' "$rig_logs/policy-plan.out" || true)
        if [ "$check_status" != 0 ] || ! grep -q '^tests: 1 case(s) with 4 entries: all hold$' "$rig_logs/policy-check.out"; then
            fail "case Pa: policy check exit $check_status: $(tr '\n' ' ' <"$rig_logs/policy-check.out") $(tr '\n' ' ' <"$rig_logs/policy-check.err")"
        elif [ "$plan_status" != 0 ] || [ -z "$plan_hash" ] || [ "$changes" != "- phone-stock -> box2: tcp/22" ]; then
            fail "case Pa: policy plan exit $plan_status, changes [$changes], hash [$plan_hash]: $(tr '\n' ' ' <"$rig_logs/policy-plan.err")"
        else
            pass "case Pa (M2 criterion 4): policy check passes its [[test]] (box2 icmp and tcp/80 and hub tcp/22 allowed, box2 tcp/22 denied), and plan shows one change, '$changes', with plan ${plan_hash:0:12}..., both without the passphrase"
            # The stale-base check of apply wants a Head of box2's at the hub's agent, which comes at box2's
            # session start and then every 60 s.
            box2_head() { status_json hub | json 'any(p["head_received_at"] is not None for p in d["gossip"]["peers"])' | grep -qx True; }
            wait_for 70 box2_head || note "the hub's agent holds no Head of box2's after 70 s: apply will want --force"
            # The sessions opened before the apply, to TCP 22 and to TCP 2022 for each family, with an echo
            # each.
            compose exec -d phone sh -c 'exec python3 -c "$1" 22 2022 "$2" "$3" >/root/session.log 2>&1' session \
                "$session" "$box2_v4" "$box2_v6"
            all_echo() { [ "$(on phone grep -c '^echo ' /root/session.log </dev/null)" = 4 ]; }
            if ! wait_for 10 all_echo; then
                fail "case Pb: the spoke's sessions to box2 TCP 22 and 2022 got no echo before the apply: $(on phone cat /root/session.log </dev/null | tr '\n' ' ')"
            else
                # No --force: box2 is a second agent node, and the hub's agent holds its Head of this run, so
                # the stale-base check of DESIGN.md section 4.6 passes (ISSUES #53); a demand for --force fails
                # the case. The times are taken in the hub's container, since compose exec takes a while to
                # return.
                apply_status=0
                on hub sh -c 'date +%s.%N >/root/apply.start
                    hopak admin policy apply /root/policy.toml --plan "$1" --passphrase-file /root/passphrase \
                        >/root/apply.out 2>/root/apply.err
                    status=$?; date +%s.%N >/root/apply.exit; exit $status' apply "$plan_hash" </dev/null \
                    || apply_status=$?
                on phone python3 -c "$fresh" 1.5 "$box2_v4" "$box2_v6" </dev/null >"$rig_logs/fresh-after.log" 2>&1 || true
                wait_for 15 on phone grep -q '^done ' /root/session.log || true
                on phone cat /root/session.log </dev/null >"$rig_logs/session.log"
                on hub cat /root/apply.out </dev/null | sed 's/^/      apply: /'
                apply_start=$(on hub cat /root/apply.start </dev/null)
                apply_exit=$(on hub cat /root/apply.exit </dev/null)
                if [ "$apply_status" != 0 ] && on hub grep -q -- '--force' /root/apply.err </dev/null; then
                    fail "case Pb: policy apply wants --force although the hub's agent holds box2's Head (#53): $(on hub cat /root/apply.err </dev/null | tr '\n' ' ')"
                elif [ "$apply_status" != 0 ]; then
                    fail "case Pb: policy apply exit $apply_status: $(on hub cat /root/apply.err </dev/null | tr '\n' ' ')"
                elif verdict=$(python3 -c "$judge" "$apply_start" "$apply_exit" "$rig_logs/session.log" \
                    "$rig_logs/fresh-after.log" 2022 "$box2_v4" "$box2_v6"); then
                    pass "case Pb (M2 criterion 4): within 2 s of apply's exit the spoke's sessions to box2 TCP 22 opened before stall and new ones do not connect, while its sessions to TCP 2022 keep echoing throughout: $verdict"
                else
                    fail "case Pb: $verdict"
                    sed 's/^/      session: /' "$rig_logs/session.log"
                fi
            fi
            on phone pkill -f hopak-rig-session </dev/null 2>/dev/null || true
            # The narrowing is exactly what the plan said: the spoke still pings box2, and a node still reaches
            # box2's TCP 22. Case 3 compares box2's serial, so box2 must hold the new roster before it starts.
            new_serial=$(status_json hub | json 'd["roster"]["serial"]')
            box2_has() { [ "$(status_json box2 | json 'd["roster"]["serial"]')" = "$new_serial" ]; }
            if ! wait_for 30 box2_has; then
                fail "case Pc: box2 does not hold roster $new_serial 30 s after the apply"
            elif ! { pings phone "$box2_v4" 2 && pings phone "$box2_v6" 2; }; then
                fail "case Pc: after the apply the stock spoke no longer pings box2 at $box2_v4 / $box2_v6"
            elif ! { tcp_open phone "$box2_v4" 2222 && tcp_open phone "$box2_v6" 2222; }; then
                fail "case Pc: after the apply the stock spoke no longer connects to box2's TCP 2222, which the plan left open"
            elif ! on hub python3 -c "$fresh" 2 "$box2_v4" "$box2_v6" </dev/null >"$rig_logs/fresh-hub.log" 2>&1; then
                fail "case Pc: after the apply the hub gets no echo from box2's TCP 22: $(tr '\n' ' ' <"$rig_logs/fresh-hub.log")"
            else
                pass "case Pc (M2 criterion 4): after the apply the spoke still pings box2 at $box2_v4 and $box2_v6 and connects to its TCP 2222, the hub still gets an echo from box2 TCP 22 on both, and box2 holds roster $new_serial"
            fi
        fi
    fi
    on box2 pkill -f hopak-rig-echo22 </dev/null 2>/dev/null || true
fi

# ----- case 3: a member row forged into coord.db -----
coord_connected() { status_json "$1" | json 'd["coordinator"]["connected"]' | grep -qx True; }
if [ "$case1" != pass ]; then
    skip "case 3 (M2 criterion 3): not run: needs case 1"
else
    kill9 hub hopak-coord
    hub_serial=$(status_json hub | json 'd["roster"]["serial"]')
    box2_serial=$(status_json box2 | json 'd["roster"]["serial"]')
    hub_members=$(status_json hub | json 'd["roster"]["members"]')
    refused_before_hub=$(on hub grep -c 'signed object refused' /var/log/hopakd.log || true)
    refused_before_box2=$(on box2 grep -c 'signed object refused' /var/log/hopakd.log || true)
    on hub python3 - /var/lib/hopak-coord/coord.db <<'PY'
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
# A member (roster field 7): node 200, name "forged", an Ed25519 identity key (type byte 1 and 32 bytes).
member = (field(1, 0, 200) + field(2, 2, b"forged") + field(3, 2, b"\x01" + bytes(range(32)))
          + field(4, 2, b"server"))
forged = payload + field(7, 2, member) + field(3, 0, forged_serial)
db.execute("INSERT INTO roster (mesh_id, serial, hash, key_id, alg, sig, payload, stored_at) VALUES (?,?,?,?,?,?,?,?)",
           (mesh_id, forged_serial.to_bytes(8, "big"), hashlib.sha256(forged).digest(), key_id, alg, sig, forged,
            int(time.time())))
db.execute("UPDATE mesh SET generation = generation + 1")
db.commit()
print(f"      forged: roster row of serial {forged_serial} with member 'forged', the signature of serial {forged_serial - 1}")
PY
    start_coord hub
    wait_for 30 coord_connected hub || note "the hub agent did not reconnect to the coordinator"
    wait_for 70 coord_connected box2 || note "box2's agent did not reconnect to the coordinator"
    sleep 2
    coord_logged=$(on hub grep -c 'stored object rejected' /var/log/hopak-coord.log || true)
    hub_now=$(status_json hub | json 'd["roster"]["serial"]')
    box2_now=$(status_json box2 | json 'd["roster"]["serial"]')
    hub_members_now=$(status_json hub | json 'd["roster"]["members"]')
    forged_peers() { status_json "$1" | json 'sum(1 for x in d["devices"] for p in x.get("peers", []) if p.get("name") == "forged")'; }
    peers_forged=$(( $(forged_peers hub) + $(forged_peers box2) ))
    if [ "$coord_logged" -ge 1 ] && [ "$hub_now" = "$hub_serial" ] && [ "$box2_now" = "$box2_serial" ] \
        && [ "$hub_members_now" = "$hub_members" ] && [ "$peers_forged" = 0 ]; then
        pass "case 3a: the forged member row is logged by the coordinator ($coord_logged line(s)); hub stays at roster $hub_now, box2 at $box2_now, no peer 'forged'"
    else
        fail "case 3a: coordinator logged $coord_logged, hub $hub_serial -> $hub_now ($hub_members -> $hub_members_now members), box2 $box2_serial -> $box2_now, forged peers $peers_forged"
    fi
    # The coordinator verifies every row before storing or forwarding it (row 80, ISSUES #88), so no agent
    # sees a forged row from an honest coordinator; agent-side refusal is proven in `hopak-sim`.
    hub_refused=$(( $(on hub grep -c 'signed object refused' /var/log/hopakd.log || true) - refused_before_hub ))
    box2_refused=$(( $(on box2 grep -c 'signed object refused' /var/log/hopakd.log || true) - refused_before_box2 ))
    if [ "$hub_refused" -ge 1 ] && [ "$box2_refused" -ge 1 ]; then
        pass "case 3b: both agents logged the refusal (hub $hub_refused, box2 $box2_refused line(s))"
    elif [ "$coord_logged" -ge 1 ] && [ "$hub_now" = "$hub_serial" ] && [ "$box2_now" = "$box2_serial" ] \
        && [ "$peers_forged" = 0 ]; then
        pass "case 3b: coordinator filtered the forged row before forwarding (row 80, ISSUES #88; coordinator logged $coord_logged, agent refusals hub $hub_refused, box2 $box2_refused; agent-side refusal is proven in hopak-sim)"
    else
        fail "case 3b: forged row was neither filtered by the coordinator ($coord_logged) nor refused by both agents (hub $hub_refused, box2 $box2_refused)"
    fi
fi

# ----- case 5: a revocation that only gossip and peer sync bring to box2 (criterion 7) -----
# As in tests/m2-netns.sh: before the revocation a table of the rig's own in the hub's container drops box2's
# TCP 8765 both ways, in and out, so that neither box2's packets nor the coordinator's pushes on box2's
# established control stream cross; UDP 8766 and TCP 8767 stay open. The agent's applies replace
# `inet hopak` alone, and a drop in any base chain is final. The coordinator is honest and holds the roster;
# it cannot reach box2. The times are taken in the containers, on the host's one clock.
# head_from <node> <node id>: the serial of the last Head the node's agent received from that node in this
# run, or nothing.
head_from() {
    status_json "$1" | json "next((str(p['serial']) for p in d['gossip']['peers'] if p['node_id'] == $2 and p['head_received_at'] is not None), '')"
}
# peer_field <node> <node id> <field>: that field of the agent's gossip entry for that node.
peer_field() {
    status_json "$1" | json "next((p['$3'] for p in d['gossip']['peers'] if p['node_id'] == $2), None)"
}
# box2_routes_phone: whether a peer of box2's hpk0 holds the stock spoke's address /32 or /128.
box2_routes_phone() {
    status_json box2 | python3 -c '
import ipaddress, json, sys
d = json.load(sys.stdin)
mine = {ipaddress.ip_network(sys.argv[1] + "/32"), ipaddress.ip_network(sys.argv[2] + "/128")}
print(any(ipaddress.ip_network(a) in mine for p in d["netmap"]["peers"] for a in p["allowed_ips"]))
' "$phone_v4" "$phone_v6"
}
since() { python3 -c 'import sys; print("%.1f" % (float(sys.argv[2]) - float(sys.argv[1])))' "$1" "$2"; }
case5_heads_ok=0
if [ "$case1" != pass ]; then
    skip "case 5 (M2 criterion 7): not run: needs case 1"
else
    box2_id=$(box2_node_id || echo 0)
    phone_v4=$(on phone sed -n 's#^Address = \([^/]*\)/32, .*#\1#p' /root/phone.conf </dev/null)
    phone_v6=$(on phone sed -n 's#^Address = .*, \([^/]*\)/128$#\1#p' /root/phone.conf </dev/null)
    heads_both_ways() { [ -n "$(head_from hub "$box2_id")" ] && [ -n "$(head_from box2 "$hub_id")" ]; }
    old_serial=$(status_json hub | json 'd["roster"]["serial"]')
    new_serial=$((old_serial + 1))
    box2_at() { [ "$(status_json box2 | json 'd["roster"]["serial"]')" = "$1" ]; }
    if ! wait_for 70 heads_both_ways; then
        fail "case 5: no Head each way between the hub and box2 within 70 s: hub has '$(head_from hub "$box2_id" || true)', box2 has '$(head_from box2 "$hub_id" || true)'"
    elif ! wait_for 70 coord_connected box2; then
        fail "case 5: box2's control stream to the coordinator is not up before the block"
    elif ! wait_for 30 box2_at "$old_serial"; then
        fail "case 5: box2 is not at roster $old_serial before the revocation"
    else
        case5_heads_ok=1
        routed_before=$(box2_routes_phone || echo unknown)
        served_before=$(peer_field hub "$box2_id" syncs_in || echo 0)
        on hub nft -f - <<EOF
table inet rig_withhold {
    chain input {
        type filter hook input priority filter - 20; policy accept;
        iifname "hpk0" ip6 saddr $box2_v6 tcp dport 8765 counter drop
        iifname "hpk0" ip saddr $box2_v4 tcp dport 8765 counter drop
    }
    chain output {
        type filter hook output priority filter - 20; policy accept;
        oifname "hpk0" ip6 daddr $box2_v6 tcp sport 8765 counter drop
        oifname "hpk0" ip daddr $box2_v4 tcp sport 8765 counter drop
    }
}
EOF
        rules=$(on hub nft list table inet rig_withhold </dev/null)
        # The table names TCP 8765 and nothing else: not UDP 8766, not TCP 8767.
        if [ "$(grep -c 'tcp [ds]port 8765 counter packets [0-9]* bytes [0-9]* drop' <<<"$rules")" != 4 ] \
            || grep -qE '8766|8767|udp' <<<"$rules"; then
            fail "case 5: the rig's table is not the four TCP 8765 drops: $(tr '\n' ' ' <<<"$rules")"
        elif tcp_open box2 "$hub_v6" 8765; then
            fail "case 5: box2 still connects to TCP 8765 on $hub_v6 through the rig's table"
        else
            revoke_status=0
            on hub sh -c 'date +%s.%N >/root/revoke.start
                hopak admin revoke phone-stock --passphrase-file /root/passphrase >/root/revoke.out 2>/root/revoke.err
                status=$?; date +%s.%N >/root/revoke.exit; exit $status' revoke </dev/null || revoke_status=$?
            t0=$(on hub cat /root/revoke.start </dev/null)
            t_exit=$(on hub cat /root/revoke.exit </dev/null)
            on hub cat /root/revoke.out </dev/null >"$rig_logs/revoke.out"
            on hub cat /root/revoke.err </dev/null >"$rig_logs/revoke.err"
            sed 's/^/      revoke: /' "$rig_logs/revoke.out"
            arrived=""
            while :; do
                if box2_at "$new_serial"; then arrived=$(date +%s.%N); break; fi
                python3 -c 'import sys; sys.exit(float(sys.argv[2]) - float(sys.argv[1]) > 70)' "$t0" "$(date +%s.%N)" || break
                sleep 0.2
            done
            table=$(on hub nft list table inet rig_withhold </dev/null)
            counters=$(sed -n 's/.*\(ip6\? [sd]addr\) .* tcp \([ds]port\) 8765 counter packets \([0-9]*\) .*/\1 \2 \3/p' <<<"$table" | tr '\n' ',')
            pushed=$(sed -n 's/.*oifname "hpk0" ip6 daddr .* tcp sport 8765 counter packets \([0-9]*\) .*/\1/p' <<<"$table")
            box2_json=$(status_json box2 || echo '{}')
            from=$(json '"%s %s %s" % (d["roster"]["from"]["source"], d["roster"]["from"]["node_id"], d["roster"]["from"]["via"])' <<<"$box2_json" || echo "?")
            box2_took=$(json 'd["roster"]["from"]["at"]' <<<"$box2_json" || echo None)
            hub_took=$(status_json hub | json 'd["roster"]["from"]["at"] if d["roster"]["serial"] == '"$new_serial"' else None' || echo None)
            spoke_left=$(json 'sum(1 for s in d["spokes"] if s["name"] == "phone-stock")' <<<"$box2_json" || echo "?")
            routed_after=$(box2_routes_phone || echo unknown)
            served_after=$(peer_field hub "$box2_id" syncs_in || echo 0)
            logged=$(on box2 grep -c "roster applied serial=$new_serial from=\"peer\" via=\"sync\" node=$hub_id" /var/log/hopakd.log </dev/null || true)
            if [ "$revoke_status" != 0 ]; then
                if grep -q -- '--force' "$rig_logs/revoke.err"; then
                    fail "case 5: admin revoke wants --force although the hub's agent holds box2's Head (#53): $(tr '\n' ' ' <"$rig_logs/revoke.err")"
                else
                    fail "case 5: admin revoke phone-stock exit $revoke_status: $(tr '\n' ' ' <"$rig_logs/revoke.err")"
                fi
            elif [ -z "$arrived" ]; then
                fail "case 5: box2 is still at roster $(status_json box2 | json 'd["roster"]["serial"]' || true) 70 s after the revocation of roster $new_serial began (from: $from)"
            else
                took=$(since "$t0" "$arrived")
                # Both agents stamp the roster in force with the second they took it, on one clock.
                stamped=$(python3 -c 'import sys; print(int(sys.argv[2]) - int(sys.argv[1]))' "$hub_took" "$box2_took" 2>/dev/null || echo "?")
                problems=()
                python3 -c 'import sys; sys.exit(float(sys.argv[1]) > 60)' "$took" || problems+=("$took s is over 60 s")
                grep -q "^coordinator: holds roster $new_serial\$" "$rig_logs/revoke.out" || problems+=("the coordinator did not take roster $new_serial")
                [ "$from" = "peer $hub_id sync" ] || problems+=("box2's roster came from '$from', not from the hub's agent by sync")
                [ "${logged:-0}" -ge 1 ] || problems+=("box2's log has no 'roster applied serial=$new_serial from=\"peer\" via=\"sync\" node=$hub_id'")
                [ "$served_after" -gt "$served_before" ] || problems+=("the hub's agent served no sync to box2 ($served_before -> $served_after)")
                [ "${pushed:-0}" -gt 0 ] || problems+=("the rig's table dropped nothing the coordinator sent box2, so it may not have been tried")
                [ "$spoke_left" = 0 ] || problems+=("box2 still lists phone-stock")
                if [ "$routed_before" = True ] && [ "$routed_after" != False ]; then
                    problems+=("box2 still routes the spoke's addresses")
                fi
                if [ "${#problems[@]}" = 0 ]; then
                    cut="box2 no longer lists phone-stock"
                    [ "$routed_before" = True ] && cut="$cut and no longer routes its $phone_v4 and $phone_v6 to the hub"
                    pass "case 5 (M2 criterion 7): with box2's TCP 8765 dropped both ways in the hub's container (counters: ${counters%,}), revoke phone-stock (no --force) reached box2 by the hub's Head and peer sync in $took s from the command's start (box2's agent took it $stamped s after the hub's, by their stamps in whole seconds; the command, which unseals the key first, took $(since "$t0" "$t_exit") s): roster.from is peer $hub_id by sync, box2's log says so, the hub's agent served $((served_after - served_before)) sync(s), the coordinator holds roster $new_serial and could not send it; $cut"
                else
                    fail "case 5: $(IFS=';'; echo "${problems[*]}") (took $took s, from '$from', counters ${counters%,})"
                fi
                grep '^peers:' "$rig_logs/revoke.out" | sed 's/^/      revoke reports: /' || true
                if pings phone "$box2_v4" 2; then
                    note "after the revocation the stock spoke still pings box2"
                else
                    note "after the revocation the stock spoke no longer pings box2"
                fi
            fi
        fi
        on hub nft delete table inet rig_withhold </dev/null 2>/dev/null || true
    fi
fi

# ----- case 5c: hpk0 replaced between two rebuilds of box2's agent (decision-log rows 130 and 135) -----
# As in tests/m2-netns.sh, and before case 5b: row 130 has the agent bind its in-band socket and sync listener
# again when hpk0's index changes, and row 135 has it configure a WireGuard device again when its index is not the
# one it had when the agent configured it (key, listen port and MTU, and its peers read again). Case 5b needs
# neither rule: a hpk0 that is simply gone fails the apply if the agent does not notice it first, and a failed
# apply closes the sockets and forgets the device whatever the index. Here the rig deletes hpk0 in box2's
# container and at once makes a WireGuard device of that name again, down and empty, so the agent's next
# rebuild finds a hpk0 and its apply goes through: only the index tells the agent the device is another. ss
# prints [address]%hpk0:port for a socket bound to hpk0's index and %if<n> for one bound to an index that no
# device has any more. The case passes when, one step after the other: both sockets show the old index
# straight after the swap, and %hpk0 again within 75 s of it (the next rebuild is at most 60 s away); box2
# then pings the hub's mesh addresses within 15 s (the new hpk0 holds box2's key and the hub as its peer, and
# the first ping starts a handshake); and box2's in-band socket then hears a Head from the hub, stamped after
# the swap, within 75 s of the ping (the hub's next periodic Head is at most 60 s away, since one sent before
# the tunnel was back is lost and the hub does not answer box2's equal Head, ISSUES #75, or it comes at once
# if the hub saw the session end and start again, at its next liveness read, every 10 s): at most 165 s from
# the swap in all. Besides, hpk0 has the MTU it had before and box2 the same UDP ports on the wildcard address
# (a device made by `ip link add` has MTU 1420 and draws a random port when it comes up), and box2's log has
# the warning that hpk0 was configured again, the sockets closed and bound again, and no failed apply or
# failed in-band socket, either of which closes the sockets whatever the index. The swap is timed in box2's
# container, and the steps on the host's clock, which the containers share, each within the time a compose
# exec takes.
# hpk0_index: hpk0's index in box2's container, or nothing.
hpk0_index() { { on box2 ip -o link show dev hpk0 </dev/null 2>/dev/null || true; } | cut -d: -f1; }
# hpk0_mtu: hpk0's MTU in box2's container, or nothing.
hpk0_mtu() { { on box2 ip -o link show dev hpk0 </dev/null 2>/dev/null || true; } | sed -n 's/.* mtu \([0-9]*\) .*/\1/p'; }
# box2_logged <text>: how many lines of box2's agent log hold the text.
box2_logged() { on box2 grep -c "$1" /var/log/hopakd.log </dev/null || true; }
# socket_now <status json> <in_band|sync>: where the socket is bound and its error, as "<address> <error>".
socket_now() { json '"%s %s" % (d["gossip"]["'"$2"'"]["address"], d["gossip"]["'"$2"'"]["error"])' <<<"$1" || echo "?"; }
# sock_dev <u|t> <port>: the device ss names after the address of box2's UDP socket or TCP listener on that
# port: hpk0, if<n> for an index no device has, or nothing.
sock_dev() {
    { on box2 ss -Hnl -"$1" </dev/null 2>/dev/null || true; } | python3 -c '
import re, sys
for line in sys.stdin:
    m = re.search(r"%(\S+):" + sys.argv[1] + r"\s", line)
    if m:
        print(m.group(1))
        break
' "$2"
}
# wild_udp: the UDP ports box2 has bound to the wildcard address and no device, comma separated: a WireGuard
# device's listen port, while the device is up.
wild_udp() {
    { on box2 ss -Hnlu </dev/null 2>/dev/null || true; } | python3 -c '
import sys
ports = set()
for line in sys.stdin:
    fields = line.split()
    if len(fields) >= 4 and "%" not in fields[3]:
        host, _, port = fields[3].rpartition(":")
        if host in ("0.0.0.0", "[::]", "*"):
            ports.add(int(port))
print(",".join(str(p) for p in sorted(ports)))
'
}
# pings_once <address>: one ping from box2 that is answered within 1 s.
pings_once() { on box2 ping -c 1 -W 1 "$1" </dev/null >/dev/null 2>&1; }
if [ "$case1" != pass ]; then
    skip "case 5c (decision-log rows 130 and 135): not run: needs case 1"
elif [ "$case5_heads_ok" != 1 ]; then
    skip "case 5c (decision-log rows 130 and 135): not run: box2 and the hub exchanged no Head each way in case 5"
else
    head_at() { peer_field box2 "$hub_id" head_received_at 2>/dev/null || echo None; }
    sync_port=$(status_json box2 | json 'd["gossip"]["sync"]["address"].rsplit(":", 1)[1]' 2>/dev/null || echo none)
    udp_was=$(sock_dev u 8766) tcp_was=$(sock_dev t "$sync_port")
    if [ "$udp_was" != hpk0 ] || [ "$tcp_was" != hpk0 ]; then
        skip "case 5c (decision-log rows 130 and 135): not run: ss shows box2's UDP 8766 on '%$udp_was' and TCP $sync_port on '%$tcp_was', not both on %hpk0"
    else
        agent_before=$(on box2 pgrep -x hopakd </dev/null || true)
        index_before=$(hpk0_index)
        mtu_before=$(hpk0_mtu)
        ports_before=$(wild_udp)
        head_before=$(head_at)
        bound_before=$(box2_logged 'in-band socket bound at=')
        listening_before=$(box2_logged 'sync listener bound at=')
        failed_before=$(box2_logged 'devices not brought to the netmap')
        broken_before=$(box2_logged 'in-band socket failed')
        closed_before=$(box2_logged 'in-band socket and sync listener closed')
        warned_before=$(box2_logged 'the device was deleted behind the agent')
        dns_log_before=$(resolvectl_log box2 | wc -l)
        t_swap=$(on box2 sh -c 'ip link del hpk0 && ip link add hpk0 type wireguard && date +%s.%N' </dev/null || true)
        index_after=$(hpk0_index)
        udp_stale=$(sock_dev u 8766) tcp_stale=$(sock_dev t "$sync_port")
        # 1: the sockets on %hpk0 again, within 75 s of the swap.
        rebound="" deadline=$((SECONDS + 75))
        while [ -n "$t_swap" ]; do
            now=$(date +%s.%N)
            if [ "$(sock_dev u 8766)" = hpk0 ] && [ "$(sock_dev t "$sync_port")" = hpk0 ]; then rebound=$now; break; fi
            [ "$SECONDS" -lt "$deadline" ] || break
            sleep 0.2
        done
        udp_now=$(sock_dev u 8766) tcp_now=$(sock_dev t "$sync_port")
        t_step=$(date +%s.%N)
        # 2: box2 pings the hub, within 15 s of step 1's end.
        pinged="" deadline=$((SECONDS + 15))
        while [ -n "$t_swap" ]; do
            if pings_once "$hub_v6" && pings_once "$hub_v4"; then pinged=$(date +%s.%N); break; fi
            [ "$SECONDS" -lt "$deadline" ] || break
            sleep 0.2
        done
        t_pinged=$(date +%s.%N)
        # 3: a Head from the hub stamped after the swap, within 75 s of step 2's end.
        head="" head_now=None deadline=$((SECONDS + 75))
        while [ -n "$t_swap" ]; do
            head_now=$(head_at)
            if [[ $head_now =~ ^[0-9]+$ ]] && [ "$head_now" -gt "${t_swap%.*}" ]; then head=$(date +%s.%N); break; fi
            [ "$SECONDS" -lt "$deadline" ] || break
            sleep 0.2
        done
        listened() { [ "$(box2_logged 'sync listener bound at=')" -gt "$listening_before" ]; }
        [ -z "$rebound" ] || wait_for 5 listened || true
        mtu_after=$(hpk0_mtu)
        ports_after=$(wild_udp)
        handshake=$(status_json box2 | json 'next((p["handshake_age_s"] for x in d["devices"] if x["device"] == "hpk0" for p in x.get("peers", []) if p["node_id"] == '"$hub_id"'), "no peer")' 2>/dev/null || echo "?")
        bound_after=$(box2_logged 'in-band socket bound at=')
        listening_after=$(box2_logged 'sync listener bound at=')
        failed_after=$(box2_logged 'devices not brought to the netmap')
        broken_after=$(box2_logged 'in-band socket failed')
        closed_after=$(box2_logged 'in-band socket and sync listener closed')
        warned_after=$(box2_logged 'the device was deleted behind the agent')
        agent_after=$(on box2 pgrep -x hopakd </dev/null || true)
        problems=()
        [ -n "$t_swap" ] || problems+=("the swap of hpk0 failed in box2's container")
        t_swap=${t_swap:-$(date +%s.%N)}
        { [ -n "$index_after" ] && [ "$index_after" != "$index_before" ]; } \
            || problems+=("hpk0's index went from '$index_before' to '$index_after' across the swap")
        { [ "$udp_stale" = "if$index_before" ] && [ "$tcp_stale" = "if$index_before" ]; } \
            || problems+=("straight after the swap ss shows the sockets on '%$udp_stale' and '%$tcp_stale', not on the old index %if$index_before")
        [ -n "$rebound" ] || problems+=("75 s after the swap ss shows box2's UDP 8766 on '%$udp_now' and TCP $sync_port on '%$tcp_now', not on %hpk0")
        [ -n "$pinged" ] || problems+=("box2 does not ping the hub at $hub_v6 and $hub_v4 within 15 s of $(since "$t_swap" "$t_step") s after the swap (mtu $mtu_after, handshake age with the hub $handshake)")
        [ -n "$head" ] || problems+=("box2's in-band socket heard no Head from the hub within 75 s of $(since "$t_swap" "$t_pinged") s after the swap (the last stamped $head_now, the swap at ${t_swap%.*})")
        [ -n "$mtu_before" ] && [ "$mtu_after" = "$mtu_before" ] \
            || problems+=("hpk0's MTU is '$mtu_after' after the swap, '$mtu_before' before")
        [ -n "$ports_before" ] && [ "$ports_after" = "$ports_before" ] \
            || problems+=("box2's UDP ports on the wildcard address are '$ports_after' after the swap, '$ports_before' before")
        [ "$warned_after" -gt "$warned_before" ] || problems+=("box2's log has no new warning that hpk0 was deleted behind the agent and configured again")
        { [ "$failed_after" = "$failed_before" ] && [ "$broken_after" = "$broken_before" ]; } \
            || problems+=("box2's log has $((failed_after - failed_before)) failed apply and $((broken_after - broken_before)) failed in-band socket line(s) after the swap, so the case cannot tell an index change from those")
        [ "$closed_after" -gt "$closed_before" ] || problems+=("box2's log has no new 'in-band socket and sync listener closed'")
        { [ "$bound_after" -gt "$bound_before" ] && [ "$listening_after" -gt "$listening_before" ]; } \
            || problems+=("box2's log has $((bound_after - bound_before)) new in-band and $((listening_after - listening_before)) new sync listener bind(s)")
        [ -n "$agent_before" ] && [ "$agent_after" = "$agent_before" ] \
            || problems+=("box2's agent is not the one that ran before the swap (pid '$agent_before' -> '$agent_after')")
        if [ "${#problems[@]}" = 0 ]; then
            last="none"
            [[ $head_before =~ ^[0-9]+$ ]] && last="stamped $(( ${t_swap%.*} - head_before )) s before it"
            pass "case 5c (decision-log rows 130 and 135): box2's hpk0 replaced between two rebuilds by a WireGuard device of the same name (index $index_before -> $index_after): ss showed box2's UDP 8766 and TCP $sync_port on %if$index_before at once and on %hpk0 again $(since "$t_swap" "$rebound") s after the swap; box2 pinged the hub at $hub_v6 and $hub_v4 $(since "$t_swap" "$pinged") s after it, and its in-band socket heard a Head from the hub $(since "$t_swap" "$head") s after it (stamped $((head_now - ${t_swap%.*})) s after it; the last before, $last); hpk0 has MTU $mtu_after and box2 UDP $ports_after on the wildcard address, as before; box2's log has $((warned_after - warned_before)) warning(s) that hpk0 was configured again, the sockets closed ($((closed_after - closed_before))) and bound again ($((bound_after - bound_before)) and $((listening_after - listening_before))), and no failed apply"
        else
            fail "case 5c (decision-log rows 130 and 135): $(IFS=';'; echo "${problems[*]}")"
            { on box2 grep -E 'in-band|sync listener|devices|hpk0|deleted behind' /var/log/hopakd.log </dev/null || true; } | tail -n 10 \
                | sed 's/^/      box2 agent: /'
        fi
        dns_after_relink 5c "$dns_log_before"
    fi
fi

# ----- case 5b: hpk0 deleted under box2's running agent; its gossip comes back -----
# As in tests/m2-netns.sh: box2's in-band socket and sync listener are bound to hpk0 (SO_BINDTODEVICE), that
# is to its interface index, and a socket left on the index of a deleted hpk0 hears nothing of the one made
# again. The case deletes box2's hpk0 in its container under its running agent and waits for a Head from the
# hub that box2's in-band socket hears, stamped after the deletion; the status alone cannot tell, since a
# socket left on the old index still shows its address and no error. The agent's next rebuild finds no hpk0
# where it configured one: as for a hpk0 whose index changed (case 5c, which runs before this one), it
# configures the device again, which makes it, its apply goes through, and the sockets are bound again since
# hpk0's index changed. Should that rebuild fail its apply instead, the failure closes both sockets and the
# retry 2 s later makes hpk0 and binds them anew; the pass line says which path box2's log shows. The bound is
# 180 s: hpk0 is made again at most 62 s after the deletion (the next rebuild, or that and the 2 s retry), and
# the sockets bound then; the new hpk0 has a WireGuard session once traffic crosses, box2's next liveness read
# (every 10 s) lists the hub as live again, and the hub's Head comes at once if the hub saw the session end
# and start again, or else with its next periodic one, at most 60 s later (the hub does not answer box2's
# equal Head, ISSUES #75): at most about 135 s, with 45 s to spare. The deletion is timed in box2's container,
# and the polls on the host's clock, which the containers share, each within the time a compose exec takes. It
# runs before case 4, which kills the daemons.
if [ "$case1" != pass ]; then
    skip "case 5b: not run: needs case 1"
elif [ "$case5_heads_ok" != 1 ]; then
    skip "case 5b: not run: box2 and the hub exchanged no Head each way in case 5"
else
    # head_at: the stamp, in whole seconds, of the last Head box2's agent took from the hub, or None.
    head_at() { peer_field box2 "$hub_id" head_received_at 2>/dev/null || echo None; }
    before_json=$(status_json box2)
    in_band_before=$(json 'd["gossip"]["in_band"]["address"]' <<<"$before_json")
    sync_before=$(json 'd["gossip"]["sync"]["address"]' <<<"$before_json")
    sync_port=${sync_before##*:}
    agent_before=$(on box2 pgrep -x hopakd </dev/null || true)
    index_before=$(hpk0_index)
    head_before=$(head_at)
    bound_before=$(box2_logged 'in-band socket bound at=')
    listening_before=$(box2_logged 'sync listener bound at=')
    failed_before=$(box2_logged 'devices not brought to the netmap')
    closed_before=$(box2_logged 'in-band socket and sync listener closed')
    warned_before=$(box2_logged 'the device was deleted behind the agent')
    dns_log_before=$(resolvectl_log box2 | wc -l)
    t_del=$(on box2 sh -c 'ip link del hpk0 && date +%s.%N' </dev/null || true)
    gone=$(hpk0_index)
    back="" head="" index_after="" head_now=None deadline=$((SECONDS + 180))
    while [ -n "$t_del" ]; do
        now=$(date +%s.%N)
        if [ -z "$back" ]; then
            index_after=$(hpk0_index)
            [ -n "$index_after" ] && back=$now
        fi
        if [ -n "$back" ]; then
            head_now=$(head_at)
            if [[ $head_now =~ ^[0-9]+$ ]] && [ "$head_now" -gt "${t_del%.*}" ]; then head=$now; break; fi
        fi
        [ "$SECONDS" -lt "$deadline" ] || break
        sleep 0.2
    done
    after_json=$(status_json box2 || echo '{}')
    in_band_now=$(socket_now "$after_json" in_band)
    sync_now=$(socket_now "$after_json" sync)
    bound_after=$(box2_logged 'in-band socket bound at=')
    listening_after=$(box2_logged 'sync listener bound at=')
    failed_after=$(box2_logged 'devices not brought to the netmap')
    closed_after=$(box2_logged 'in-band socket and sync listener closed')
    warned_after=$(box2_logged 'the device was deleted behind the agent')
    agent_after=$(on box2 pgrep -x hopakd </dev/null || true)
    problems=()
    [ -n "$index_before" ] || problems+=("box2 had no hpk0 before the deletion")
    [ "$in_band_before" != None ] && [ "$sync_before" != None ] \
        || problems+=("box2's sockets were not both bound before the deletion: '$in_band_before', '$sync_before'")
    [ -n "$t_del" ] || problems+=("ip link del hpk0 failed in box2's container")
    [ -z "$gone" ] || problems+=("hpk0 was still there (index $gone) after ip link del")
    if [ -z "$back" ]; then
        problems+=("hpk0 is not back 180 s after the deletion")
    elif [ "$index_after" = "$index_before" ]; then
        problems+=("hpk0 came back with its old index $index_before, so nothing here needs a new bind")
    fi
    [ -n "$head" ] || problems+=("box2's in-band socket heard no Head from the hub within 180 s of the deletion (the last stamped $head_now, the deletion at ${t_del%.*})")
    [ "$bound_after" -gt "$bound_before" ] || problems+=("box2's log has no new 'in-band socket bound' ($bound_before -> $bound_after)")
    [ "$listening_after" -gt "$listening_before" ] || problems+=("box2's log has no new 'sync listener bound' ($listening_before -> $listening_after)")
    [ "$in_band_now" = "$in_band_before None" ] || problems+=("box2's in-band socket shows '$in_band_now', not '$in_band_before None'")
    [ "$sync_now" = "$sync_before None" ] || problems+=("box2's sync listener shows '$sync_now', not '$sync_before None'")
    tcp_open hub "$box2_v6" "$sync_port" || problems+=("the hub does not connect to box2's TCP $sync_port")
    { pings box2 "$hub_v4" 3 && pings box2 "$hub_v6" 3; } || problems+=("box2 does not ping the hub at $hub_v4 / $hub_v6")
    [ -n "$agent_before" ] && [ "$agent_after" = "$agent_before" ] \
        || problems+=("box2's agent is not the one that ran before the deletion (pid '$agent_before' -> '$agent_after')")
    if [ "${#problems[@]}" = 0 ]; then
        last="none"
        [[ $head_before =~ ^[0-9]+$ ]] && last="stamped $(( ${t_del%.*} - head_before )) s before it"
        if [ "$failed_after" -gt "$failed_before" ]; then
            path="after a failed apply closed them (box2's log: $((failed_after - failed_before)) 'devices not brought to the netmap', $((closed_after - closed_before)) 'in-band socket and sync listener closed')"
        else
            path="with no failed apply: the agent's next rebuild found hpk0 gone and made it again (box2's log: $((warned_after - warned_before)) warning(s) that hpk0 was configured again, $((closed_after - closed_before)) 'in-band socket and sync listener closed')"
        fi
        pass "case 5b: box2's hpk0, deleted under its running agent, was made again as index $index_after (was $index_before) $(since "$t_del" "$back") s after the deletion; the agent bound its in-band socket ($in_band_before) and sync listener again ($((bound_after - bound_before)) and $((listening_after - listening_before)) new bind(s) in its log) $path, and the in-band socket heard a Head from the hub $(since "$t_del" "$head") s after the deletion (stamped $((head_now - ${t_del%.*})) s after it; the last before, $last); the status shows both bound with no error, the hub connects to box2's TCP $sync_port again, and box2 pings the hub at $hub_v4 and $hub_v6"
    else
        back_text=never
        [ -n "$back" ] && back_text="$(since "$t_del" "$back") s after the deletion"
        fail "case 5b: $(IFS=';'; echo "${problems[*]}") (hpk0 index $index_before -> ${index_after:-none}, back $back_text)"
        { on box2 grep -E 'in-band|sync listener|devices|hpk0' /var/log/hopakd.log </dev/null || true; } | tail -n 8 \
            | sed 's/^/      box2 agent: /'
    fi
    dns_after_relink 5b "$dns_log_before"
fi

# ----- case 4: coordinator and hub agent killed; box2 restarts from cache -----
if [ "$case1" != pass ]; then
    skip "case 4 (M2 criterion 5): not run: needs case 1"
else
    on box2 ping -i 0.2 -c 40 -W 1 "$hub_v4" >"$rig_logs/ping4.out" 2>&1 &
    ping_pid=$!
    sleep 2
    kill9 hub hopakd
    kill9 hub hopak-coord
    wait "$ping_pid" || true
    if on hub pgrep -x hopakd >/dev/null; then fail "case 4a: the hub agent still runs after kill -9"; fi
    loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$rig_logs/ping4.out")
    if [ "$loss" = 0 ]; then
        pass "case 4a: kill -9 of hub agent and coordinator 2 s into a 40-packet ping from box2: $(tail -n 2 "$rig_logs/ping4.out" | head -n 1)"
    else
        fail "case 4a: the box2-hub ping lost packets across kill -9: $(tail -n 2 "$rig_logs/ping4.out" | head -n 1)"
    fi
    kill9 box2 hopakd
    on box2 ip link del hpk0 2>/dev/null || true
    on box2 nft delete table inet hopak 2>/dev/null || true
    if on box2 ping -c 1 -W 1 "$hub_v4" </dev/null >/dev/null 2>&1; then
        fail "case 4b: box2 still reaches the hub with its device deleted"
    fi
    started=$SECONDS
    start_agent box2 "${box2_dns[@]}"
    if wait_for 60 on box2 ping -c 1 -W 1 "$hub_v4" && pings box2 "$hub_v6" 2; then
        cache=$(status_json box2 | json 'd["cache"]["at_start"]')
        pass "case 4b: with coordinator and hub agent stopped, box2's agent restored the tunnel from its cache ($cache) in $((SECONDS - started)) s"
        if wait_for 15 answers box2 "$box2_v4" hub.mesh.internal A "rcode=0 A $hub_v4"; then
            pass "case 4c: with the hub's agent and the coordinator stopped, box2's responder answers hub.mesh.internal with $hub_v4 from its cache"
        else
            fail "case 4c: with the hub down box2's responder gave '$(on box2 python3 -c "$dnsq" "$box2_v4" hub.mesh.internal A </dev/null 2>&1)'"
        fi
    else
        fail "case 4b: no ping from box2 after its agent restarted from its cache"
        on box2 tail -n 10 /var/log/hopakd.log | sed 's/^/      box2 agent: /'
    fi
fi

# ----- the criteria this rig does not cover -----
skip "M2 criterion 1, DNS part: resolvectl query of the hub's own name: systemd-resolved does not run in a container; the agents' calls went to a stand-in (case D2), and the responders were asked directly (case D1)"
skip "M2 criterion 6: hub Wi-Fi off for 10 minutes: no Wi-Fi in the rig"

for node in hub box2; do
    if on "$node" grep -q panicked /var/log/hopakd.log /var/log/hopak-coord.log 2>/dev/null; then
        fail "a daemon panicked on $node"
    fi
done
echo "$failures failure(s)"
[ "$failures" = 0 ]
