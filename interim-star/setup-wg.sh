#!/usr/bin/env bash
# Sets up this laptop as the hub of a star WireGuard network (wg0, 10.8.0.1/24):
# every device connects to the laptop, and the laptop relays traffic between devices.
# Also adds a first device, "phone".
# Usage: ./setup-wg.sh [public-host-or-ip]   (defaults to the current public IPv4)
# Add more devices afterwards with ./add-peer.sh <name>.
# Safe to re-run: an existing wg0.conf and its devices are left alone.
set -euo pipefail
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
HERE="$(cd "$(dirname "$0")" && pwd)"

PORT=51820

pacman -S --needed --noconfirm wireguard-tools qrencode

install -d -m 700 /etc/wireguard
cd /etc/wireguard
umask 077
[[ -f server.key ]] || wg genkey > server.key
wg pubkey < server.key > server.pub

if [[ ! -f wg0.conf ]]; then
  cat > wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = $PORT
PrivateKey = $(cat server.key)
EOF
fi

# Hub: relay traffic between devices (wg0 -> wg0). No NAT; it never leaves the VPN.
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-wireguard-hub.conf
sysctl -q -p /etc/sysctl.d/90-wireguard-hub.conf

if systemctl is-active -q ufw; then
  ufw allow "$PORT"/udp comment wireguard
  ufw allow in on wg0 comment wireguard-peers
  ufw route allow in on wg0 out on wg0 comment wireguard-hub
fi

systemctl enable wg-quick@wg0
systemctl restart wg-quick@wg0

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

if ! grep -qx "# phone" wg0.conf; then
  PUBLIC_HOST="${1:-}"
  if [[ -z "${PUBLIC_HOST}" ]]; then
    PUBLIC_HOST="$(curl -fsS -4 --proto '=https' --tlsv1.2 --max-time 5 https://ifconfig.me | tr -d '\r\n')"
    if ! valid_ipv4 "${PUBLIC_HOST}"; then
      echo "Could not detect valid public IPv4 address; pass public-host-or-ip as argument." >&2
      exit 1
    fi
  elif [[ "${PUBLIC_HOST}" == *$'\n'* || "${PUBLIC_HOST}" == *$'\r'* ]] \
       || [[ ! "${PUBLIC_HOST}" =~ ^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$ ]]; then
    echo "Invalid public host or IP argument." >&2
    exit 1
  fi
  "$HERE/add-peer.sh" phone "${PUBLIC_HOST}"
fi
wg show wg0
