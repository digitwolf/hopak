#!/usr/bin/env bash
# Adds a device to the WireGuard network on this laptop and prints its QR code.
# Usage: ./add-peer.sh <name> [public-host-or-ip]
#   name: letters, digits, - or _ (e.g. phone, ipad, work-laptop)
#   public host defaults to the current public IPv4; pass a DDNS name if you have one.
# Re-showing an existing device's QR:  sudo qrencode -t ansiutf8 < /etc/wireguard/<name>.conf
set -euo pipefail
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"

NAME="${1:?usage: add-peer.sh <name> [public-host-or-ip]}"
[[ "$NAME" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "Name may only contain letters, digits, - and _." >&2; exit 1; }

cd /etc/wireguard
[[ -f wg0.conf ]] || { echo "No /etc/wireguard/wg0.conf; run setup-wg.sh first." >&2; exit 1; }
if grep -qx "# $NAME" wg0.conf; then
  echo "Device '$NAME' already exists. Its config is /etc/wireguard/$NAME.conf." >&2; exit 1
fi

PORT=$(awk -F' *= *' '/^ListenPort/ {print $2}' wg0.conf)
if [[ ! "${PORT}" =~ ^[0-9]{1,5}$ ]] || (( 10#${PORT} < 1 || 10#${PORT} > 65535 )); then
  echo "Invalid ListenPort in /etc/wireguard/wg0.conf." >&2; exit 1
fi

valid_ipv4() {
  local ip="$1"
  [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS='.'
  local -a octets
  read -r -a octets <<<"${ip}"
  local o
  for o in "${octets[@]}"; do
    (( 10#${o} <= 255 )) || return 1
  done
  return 0
}

if [[ -n "${2:-}" ]]; then
  ENDPOINT="$2"
else
  ENDPOINT="$(curl -fsS -4 --proto '=https' --tlsv1.2 --max-time 5 https://ifconfig.me | tr -d '\r\n')"
  if ! valid_ipv4 "${ENDPOINT}"; then
    echo "Could not detect valid public IPv4 address; pass endpoint host/IP as the second argument." >&2
    exit 1
  fi
fi

# Strictly validate $ENDPOINT (single-line IPv4, bracketed IPv6, or RFC 1123 hostname; rejects newlines/PostUp injection).
if [[ "${ENDPOINT}" == *$'\n'* || "${ENDPOINT}" == *$'\r'* ]] \
   || [[ ! "${ENDPOINT}" =~ ^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$ ]]; then
  echo "Invalid endpoint host or IP: must be an IPv4 address, [IPv6], or DNS hostname." >&2
  exit 1
fi

# Next free address after the highest one in use (server is .1).
LAST=$(grep -oP '^AllowedIPs = 10\.8\.0\.\K[0-9]+' wg0.conf | sort -n | tail -1)
N=$(( ${LAST:-1} + 1 ))
(( N <= 254 )) || { echo "No free addresses left in 10.8.0.0/24." >&2; exit 1; }

umask 077
wg genkey > "$NAME.key"
wg pubkey < "$NAME.key" > "$NAME.pub"
wg genpsk > "$NAME.psk"

cat >> wg0.conf <<EOF

[Peer]
# $NAME
PublicKey = $(cat "$NAME.pub")
PresharedKey = $(cat "$NAME.psk")
AllowedIPs = 10.8.0.$N/32
EOF

# Split tunnel: only VPN traffic (the laptop hub and the other devices) goes through the tunnel.
cat > "$NAME.conf" <<EOF
[Interface]
Address = 10.8.0.$N/32
PrivateKey = $(cat "$NAME.key")

[Peer]
PublicKey = $(cat server.pub)
PresharedKey = $(cat "$NAME.psk")
Endpoint = $ENDPOINT:$PORT
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
EOF

# Apply to the running interface without dropping existing connections.
if ip link show wg0 &>/dev/null; then
  wg syncconf wg0 <(wg-quick strip wg0)
fi

echo "Added '$NAME' as 10.8.0.$N (endpoint $ENDPOINT:$PORT)."
echo "Config file: /etc/wireguard/$NAME.conf  (for computers: import this file into the WireGuard app)"
echo "For phones/tablets, scan this in the WireGuard app (+ > Scan from QR code):"
qrencode -t ansiutf8 < "$NAME.conf"
