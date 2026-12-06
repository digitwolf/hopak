#!/usr/bin/env python3
"""Render Ubuntu 26.04 Subiquity autoinstall user-data and meta-data from an env file."""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path
import yaml

DEFAULT_APT_REPO_URL = "https://digitwolf.github.io/hopak/apt"
DEFAULT_APT_KEY_FPR = "D78787E4FDA3D63EF66DF1A65FFFAD8D9C1DE323"


def parse_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Malformed line in {path}: {raw_line!r}")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        env[key] = val
    return env


def validate_config(cfg: dict[str, str]) -> None:
    hostname = cfg.get("APPLIANCE_HOSTNAME", "")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", hostname):
        raise ValueError(f"Invalid APPLIANCE_HOSTNAME: {hostname!r}")

    username = cfg.get("ADMIN_USER", "")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username):
        raise ValueError(f"Invalid ADMIN_USER: {username!r}")

    pubkey = cfg.get("ADMIN_SSH_PUBKEY", "")
    if not pubkey or "REPLACE_WITH_YOUR_PUBLIC_KEY" in pubkey:
        raise ValueError(
            "ADMIN_SSH_PUBKEY is unset or still contains the placeholder. "
            "Set your real SSH public key in deploy/ubuntu-appliance/local.env."
        )
    if any(ch in pubkey for ch in ("\n", "\r", "\x00")):
        raise ValueError("ADMIN_SSH_PUBKEY must be a single line without control characters")
    if not re.fullmatch(
        r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) "
        r"[A-Za-z0-9+/=]{32,}( [A-Za-z0-9._@+-]{1,128})?",
        pubkey,
    ):
        raise ValueError(f"ADMIN_SSH_PUBKEY does not look like a valid OpenSSH public key: {pubkey[:32]!r}")

    password_hash = cfg.get("ADMIN_PASSWORD_HASH") or "!"
    if password_hash != "!" and not re.fullmatch(r"\$[0-9a-z]+\$[A-Za-z0-9./$+=_-]{8,}", password_hash):
        raise ValueError("Invalid ADMIN_PASSWORD_HASH format")

    tz = cfg.get("APPLIANCE_TIMEZONE", "UTC")
    if not re.fullmatch(r"[A-Za-z0-9_/+.-]+", tz):
        raise ValueError(f"Invalid APPLIANCE_TIMEZONE: {tz!r}")

    apt_url = cfg.get("HOPAK_APT_REPO_URL", DEFAULT_APT_REPO_URL).rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9._:/-]+", apt_url):
        raise ValueError(f"Invalid HOPAK_APT_REPO_URL (must be strict https:// URL): {apt_url!r}")

    apt_fpr = cfg.get("HOPAK_APT_KEY_FPR", DEFAULT_APT_KEY_FPR).replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40}", apt_fpr):
        raise ValueError(f"Invalid HOPAK_APT_KEY_FPR (expected 40 hex chars): {apt_fpr!r}")


def build_autoinstall(cfg: dict[str, str]) -> dict:
    hostname = cfg["APPLIANCE_HOSTNAME"]
    username = cfg["ADMIN_USER"]
    pubkey = cfg["ADMIN_SSH_PUBKEY"]
    password_hash = cfg.get("ADMIN_PASSWORD_HASH") or "!"
    tz = cfg.get("APPLIANCE_TIMEZONE", "UTC")
    apt_repo_url = cfg.get("HOPAK_APT_REPO_URL", DEFAULT_APT_REPO_URL).rstrip("/")
    apt_key_fpr = cfg.get("HOPAK_APT_KEY_FPR", DEFAULT_APT_KEY_FPR).replace(" ", "").upper()
    storage_interactive = cfg.get("STORAGE_INTERACTIVE", "false").lower() == "true"
    passwordless_sudo = cfg.get("PASSWORDLESS_SUDO", "true").lower() == "true"
    q_user = shlex.quote(username)
    q_apt_url = shlex.quote(apt_repo_url)
    q_apt_fpr = shlex.quote(apt_key_fpr)

    late_commands: list[str] = [
        # 1. Install Hopak .deb built against Ubuntu 26.04 glibc (also installs 52-hopak-unattended-upgrades).
        "cp /cdrom/hopak/hopak-latest_amd64.deb /target/tmp/hopak.deb",
        "curtin in-target --target=/target -- apt-get install -y /tmp/hopak.deb",
        "rm -f /target/tmp/hopak.deb",
        # 2. Overlay appliance configs, firewall profiles, media stack, APT bootstrap timer, and CLI.
        "cp -a /cdrom/hopak/rootfs/. /target/",
        "chmod 0755 /target/usr/local/sbin/hopak-appliance /target/usr/local/sbin/hopak-docker-forward",
        # 3. Record configured Hopak APT repository URL & pinned GPG fingerprint safely.
        (
            f"mkdir -p /target/etc/hopak-box && "
            f"printf 'HOPAK_APT_REPO_URL=%s\\nHOPAK_APT_KEY_FPR=%s\\n' {q_apt_url} {q_apt_fpr} "
            f"> /target/etc/hopak-box/apt-repo.env"
        ),
        (
            "if [ -f /cdrom/hopak/apt/hopak-archive-keyring.gpg ] && [ -f /cdrom/hopak/apt/hopak.sources ]; then "
            "install -d -m 0755 /target/usr/share/keyrings /target/etc/apt/sources.list.d && "
            "install -m 0644 /cdrom/hopak/apt/hopak-archive-keyring.gpg /target/usr/share/keyrings/hopak-archive-keyring.gpg && "
            "install -m 0644 /cdrom/hopak/apt/hopak.sources /target/etc/apt/sources.list.d/hopak.sources && "
            "curtin in-target --target=/target -- apt-get update && "
            "curtin in-target --target=/target -- apt-get install --only-upgrade -y hopak || true; "
            "else "
            "curtin in-target --target=/target -- systemctl enable hopak-apt-bootstrap.timer; "
            "fi"
        ),
        # 4. Grant admin user Docker, Hopak admin, and Radeon 660M GPU VA-API group access.
        f"curtin in-target --target=/target -- usermod -aG docker,hopak-admin,render,video {q_user}",
        # 5. Disable UFW so pure nftables (`inet hopak` + `inet hopak_appliance`) is authoritative.
        "curtin in-target --target=/target -- systemctl disable ufw.service || true",
        "curtin in-target --target=/target -- systemctl mask ufw.service || true",
        # 6. Keep hopak-update.timer disabled so APT + unattended-upgrades owns updates without dpkg lock races.
        "curtin in-target --target=/target -- systemctl disable hopak-update.timer || true",
        # 7. Enable core services and daily APT unattended-upgrades timers (dnsmasq stays disabled in LAN mode).
        "curtin in-target --target=/target -- systemctl enable "
        "systemd-resolved.service nftables.service docker.service "
        "hopakd.service hopak-coord.service hopak-docker-forward.service "
        "unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer",
        # 8. Apply default LAN mode (stages nftables, disables dnsmasq, writes /opt/media/.env).
        "curtin in-target --target=/target -- /usr/local/sbin/hopak-appliance mode lan",
        # 9. Ensure admin user owns /srv/media for easy SFTP/rsync media uploads.
        f"curtin in-target --target=/target -- chown -R {q_user}:{q_user} /srv/media",
    ]

    if passwordless_sudo:
        late_commands.append(
            f"printf '%s ALL=(ALL) NOPASSWD:ALL\\n' {q_user} > /target/etc/sudoers.d/90-hopak-admin && "
            "chmod 0440 /target/etc/sudoers.d/90-hopak-admin"
        )

    autoinstall: dict = {
        "version": 1,
        "source": {
            "id": "ubuntu-server-minimized",
            "search_drivers": False,
        },
        "locale": "en_US.UTF-8",
        "timezone": tz,
        "keyboard": {
            "layout": "us",
        },
        "network": {
            "version": 2,
            "ethernets": {
                "all-en": {
                    "match": {"name": "en*"},
                    "dhcp4": True,
                    "dhcp6": True,
                    "optional": True,
                }
            },
        },
        "identity": {
            "hostname": hostname,
            "username": username,
            "password": password_hash,
        },
        "ssh": {
            "install-server": True,
            "allow-pw": False,
            "authorized-keys": [pubkey],
        },
        "updates": "security",
        "packages": [
            # Hopak & networking
            "nftables",
            "wireguard-tools",
            "iproute2",
            "ethtool",
            "systemd-resolved",
            "dnsmasq",
            "tcpdump",
            "conntrack",
            # Media & containers (Radeon 660M VA-API + Docker)
            "docker.io",
            "docker-compose-v2",
            "mesa-va-drivers",
            "vainfo",
            "libva-drm2",
            "amd64-microcode",
            "linux-firmware",
            # Ops, APT verification & diagnostics
            "gnupg",
            "unattended-upgrades",
            "apt-listchanges",
            "ca-certificates",
            "curl",
            "jq",
            "htop",
            "tmux",
        ],
        "late-commands": late_commands,
        "shutdown": "reboot",
    }

    if storage_interactive:
        autoinstall["interactive-sections"] = ["storage"]
    else:
        autoinstall["storage"] = {
            "layout": {
                "name": "direct",
                "match": {
                    "size": "largest",
                },
            }
        }

    return {"autoinstall": autoinstall}


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <local.env> <output-nocloud-dir>", file=sys.stderr)
        return 2

    env_path = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    cfg = parse_env_file(env_path)
    validate_config(cfg)

    doc = build_autoinstall(cfg)
    user_data = "#cloud-config\n" + yaml.safe_dump(doc, sort_keys=False, width=120)
    (out_dir / "user-data").write_text(user_data, encoding="utf-8")

    meta_doc = {
        "instance-id": f"hopak-appliance-{cfg['APPLIANCE_HOSTNAME']}",
        "local-hostname": cfg["APPLIANCE_HOSTNAME"],
    }
    meta_data = yaml.safe_dump(meta_doc, sort_keys=False)
    (out_dir / "meta-data").write_text(meta_data, encoding="utf-8")

    print(f"Rendered autoinstall seed into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
