#!/usr/bin/env python3
"""Render Ubuntu 26.04 Subiquity autoinstall user-data and meta-data from an env file."""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

DEFAULT_APT_REPO_URL = "https://digitwolf.github.io/hopak/apt"
DEFAULT_APT_KEY_FPR = "D78787E4FDA3D63EF66DF1A65FFFAD8D9C1DE323"
MIN_LUKS_PASSWORD_LEN = 8
VALID_LUKS_UNLOCK_MODES = ("passphrase", "tpm2")

# Single source of truth for extra Ubuntu packages bundled into /hopak/offline-apt/ on the ISO
# so installation succeeds 100% offline (no Ethernet/internet required during Subiquity install).
# Note: linux-firmware, cryptsetup, systemd-cryptsetup, and systemd-resolved are already in
# ubuntu-server-minimal.squashfs; tpm2-tools is always bundled so TPM2 enrollment works offline too.
OFFLINE_PACKAGES: tuple[str, ...] = (
    # Hopak & networking
    "nftables",
    "wireguard-tools",
    "iproute2",
    "ethtool",
    "dnsmasq",
    "tcpdump",
    "conntrack",
    # TPM2 unlock tooling (cryptsetup, systemd-cryptsetup, systemd-resolved, and linux-firmware
    # are already pre-installed inside ubuntu-server-minimal.squashfs)
    "tpm2-tools",
    # Media & containers (Radeon 660M VA-API + Docker)
    "docker.io",
    "docker-compose-v2",
    "mesa-va-drivers",
    "vainfo",
    "libva-drm2",
    "amd64-microcode",
    # Ops, APT verification & diagnostics
    "gnupg",
    "unattended-upgrades",
    "apt-listchanges",
    "ca-certificates",
    "curl",
    "jq",
    "htop",
    "tmux",
)

_SSH_PUBKEY_RE = re.compile(
    r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) "
    r"[A-Za-z0-9+/=]{32,}( [A-Za-z0-9._@+-]{1,128})?"
)


def _unescape_double_quoted(val: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(val):
        ch = val[i]
        if ch == "\\" and i + 1 < len(val) and val[i + 1] in ('"', "\\"):
            out.append(val[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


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
        if len(val) >= 2 and val[0] == val[-1] and val[0] == '"':
            val = _unescape_double_quoted(val[1:-1])
        elif len(val) >= 2 and val[0] == val[-1] and val[0] == "'":
            val = val[1:-1]
        env[key] = val
    return env


def validate_hostname(hostname: str) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", hostname):
        raise ValueError(f"Invalid APPLIANCE_HOSTNAME: {hostname!r}")


def validate_username(username: str) -> None:
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username):
        raise ValueError(f"Invalid ADMIN_USER: {username!r}")


def is_valid_ssh_pubkey(pubkey: str) -> bool:
    if not pubkey or "REPLACE_WITH_YOUR_PUBLIC_KEY" in pubkey:
        return False
    if any(ch in pubkey for ch in ("\n", "\r", "\x00")):
        return False
    return bool(_SSH_PUBKEY_RE.fullmatch(pubkey))


def validate_ssh_pubkey(pubkey: str) -> None:
    if not pubkey or "REPLACE_WITH_YOUR_PUBLIC_KEY" in pubkey:
        raise ValueError(
            "ADMIN_SSH_PUBKEY is unset or still contains the placeholder. "
            "Set your real SSH public key in deploy/ubuntu-appliance/local.env."
        )
    if any(ch in pubkey for ch in ("\n", "\r", "\x00")):
        raise ValueError("ADMIN_SSH_PUBKEY must be a single line without control characters")
    if not _SSH_PUBKEY_RE.fullmatch(pubkey):
        raise ValueError(f"ADMIN_SSH_PUBKEY does not look like a valid OpenSSH public key: {pubkey[:32]!r}")


def validate_timezone(tz: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_/+.-]+", tz):
        raise ValueError(f"Invalid APPLIANCE_TIMEZONE: {tz!r}")


def validate_apt_repo_url(apt_url: str) -> None:
    url = apt_url.rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9._:/-]+", url):
        raise ValueError(f"Invalid HOPAK_APT_REPO_URL (must be strict https:// URL): {url!r}")


def validate_luks_password(luks_password: str) -> None:
    if not luks_password or "REPLACE_WITH_" in luks_password:
        raise ValueError(
            "LUKS_PASSWORD is required for mandatory full-disk encryption. "
            "Run `./deploy/ubuntu-appliance/build.sh --configure` to set it."
        )
    if any(ch in luks_password for ch in ("\n", "\r", "\x00")):
        raise ValueError("LUKS_PASSWORD must not contain newlines or NUL bytes")
    if len(luks_password) < MIN_LUKS_PASSWORD_LEN:
        raise ValueError(
            f"LUKS_PASSWORD must be at least {MIN_LUKS_PASSWORD_LEN} characters long"
        )


def validate_luks_unlock_mode(mode: str) -> None:
    if mode.lower() not in VALID_LUKS_UNLOCK_MODES:
        raise ValueError(
            f"Invalid LUKS_UNLOCK_MODE: {mode!r} (expected one of: {', '.join(VALID_LUKS_UNLOCK_MODES)})"
        )


def validate_config(cfg: dict[str, str]) -> None:
    validate_hostname(cfg.get("APPLIANCE_HOSTNAME", ""))
    validate_username(cfg.get("ADMIN_USER", ""))
    validate_ssh_pubkey(cfg.get("ADMIN_SSH_PUBKEY", ""))

    password_hash = cfg.get("ADMIN_PASSWORD_HASH") or "!"
    if password_hash != "!" and not re.fullmatch(r"\$[0-9a-z]+\$[A-Za-z0-9./$+=_-]{8,}", password_hash):
        raise ValueError("Invalid ADMIN_PASSWORD_HASH format")

    validate_timezone(cfg.get("APPLIANCE_TIMEZONE", "UTC"))
    luks_enabled = cfg.get("LUKS_ENABLED", "true").lower() == "true"
    if luks_enabled:
        validate_luks_password(cfg.get("LUKS_PASSWORD", ""))
        validate_luks_unlock_mode(cfg.get("LUKS_UNLOCK_MODE", "tpm2"))
    validate_apt_repo_url(cfg.get("HOPAK_APT_REPO_URL", DEFAULT_APT_REPO_URL))

    apt_fpr = cfg.get("HOPAK_APT_KEY_FPR", DEFAULT_APT_KEY_FPR).replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40}", apt_fpr):
        raise ValueError(f"Invalid HOPAK_APT_KEY_FPR (expected 40 hex chars): {apt_fpr!r}")


def build_autoinstall(cfg: dict[str, str]) -> dict:
    hostname = cfg["APPLIANCE_HOSTNAME"]
    username = cfg["ADMIN_USER"]
    pubkey = cfg["ADMIN_SSH_PUBKEY"]
    password_hash = cfg.get("ADMIN_PASSWORD_HASH") or "!"
    tz = cfg.get("APPLIANCE_TIMEZONE", "UTC")
    luks_enabled = cfg.get("LUKS_ENABLED", "true").lower() == "true"
    luks_password = cfg.get("LUKS_PASSWORD", "")
    luks_unlock_mode = cfg.get("LUKS_UNLOCK_MODE", "tpm2").lower()
    apt_repo_url = cfg.get("HOPAK_APT_REPO_URL", DEFAULT_APT_REPO_URL).rstrip("/")
    apt_key_fpr = cfg.get("HOPAK_APT_KEY_FPR", DEFAULT_APT_KEY_FPR).replace(" ", "").upper()
    storage_interactive = cfg.get("STORAGE_INTERACTIVE", "false").lower() == "true"
    passwordless_sudo = cfg.get("PASSWORDLESS_SUDO", "true").lower() == "true"
    q_user = shlex.quote(username)
    q_apt_url = shlex.quote(apt_repo_url)
    q_apt_fpr = shlex.quote(apt_key_fpr)
    q_luks_mode = shlex.quote(luks_unlock_mode if luks_enabled else "disabled")

    offline_pkg_args = " ".join(shlex.quote(p) for p in (*OFFLINE_PACKAGES, "hopak"))

    late_commands: list[str] = [
        # 1. Install all extra Ubuntu packages + Hopak .deb from the ISO's self-contained offline APT repo
        #    (works 100% offline without internet; also installs 52-hopak-unattended-upgrades).
        "cp -a /cdrom/hopak/offline-apt /target/tmp/hopak-offline-apt",
        "printf 'deb [trusted=yes] file:/tmp/hopak-offline-apt ./\\n' > /target/tmp/hopak-offline.list",
        (
            "curtin in-target --target=/target -- apt-get "
            "-o Dir::Etc::sourcelist=/tmp/hopak-offline.list "
            "-o Dir::Etc::sourceparts=- "
            "-o APT::Get::List-Cleanup=0 update"
        ),
        (
            "curtin in-target --target=/target -- env DEBIAN_FRONTEND=noninteractive apt-get "
            "-o Dir::Etc::sourcelist=/tmp/hopak-offline.list "
            "-o Dir::Etc::sourceparts=- "
            f"install -y --no-install-recommends {offline_pkg_args}"
        ),
        "rm -rf /target/tmp/hopak-offline-apt /target/tmp/hopak-offline.list",
        # 2. Overlay appliance configs, firewall profiles, media stack, APT bootstrap timer, and CLI.
        "cp -a /cdrom/hopak/rootfs/. /target/",
        "chmod 0755 /target/usr/local/sbin/hopak-appliance /target/usr/local/sbin/hopak-docker-forward",
        # 3. Record configured Hopak APT repository URL & pinned GPG fingerprint safely.
        (
            f"mkdir -p /target/etc/hopak-box && "
            f"printf 'HOPAK_APT_REPO_URL=%s\\nHOPAK_APT_KEY_FPR=%s\\n' {q_apt_url} {q_apt_fpr} "
            f"> /target/etc/hopak-box/apt-repo.env"
        ),
        # Configure signed online Hopak APT repo offline so unattended-upgrades takes over once connected.
        (
            "if [ -f /cdrom/hopak/apt/hopak-archive-keyring.gpg ] && [ -f /cdrom/hopak/apt/hopak.sources ]; then "
            "install -d -m 0755 /target/usr/share/keyrings /target/etc/apt/sources.list.d && "
            "install -m 0644 /cdrom/hopak/apt/hopak-archive-keyring.gpg /target/usr/share/keyrings/hopak-archive-keyring.gpg && "
            "install -m 0644 /cdrom/hopak/apt/hopak.sources /target/etc/apt/sources.list.d/hopak.sources; "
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
        # 10. Record LUKS policy; when LUKS is disabled, unattended 04:00 kernel reboots work automatically.
        (
            f"mkdir -p /target/etc/hopak-box && "
            f"printf 'LUKS_ENABLED=%s\\nLUKS_UNLOCK_MODE=%s\\nTPM2_ENROLLED=false\\n' "
            f"{'true' if luks_enabled else 'false'} {q_luks_mode} "
            f"> /target/etc/hopak-box/luks.env"
        ),
        # 11. Scrub installer seed/log copies on target so install metadata never lingers on disk.
        "rm -f /target/autoinstall.yaml /target/var/log/installer/autoinstall-user-data* "
        "/target/var/log/installer/subiquity-*.log* || true",
    ]

    if luks_enabled:
        late_commands.append(
            "printf '// Held off while LUKS requires a console passphrase at boot.\\n"
            "// Removed automatically by `sudo hopak-appliance luks enroll-tpm2`.\\n"
            "Unattended-Upgrade::Automatic-Reboot \"false\";\\n' "
            "> /target/etc/apt/apt.conf.d/53-hopak-luks-no-auto-reboot"
        )

    if passwordless_sudo:
        late_commands.append(
            f"printf '%s ALL=(ALL) NOPASSWD:ALL\\n' {q_user} > /target/etc/sudoers.d/90-hopak-admin && "
            "chmod 0440 /target/etc/sudoers.d/90-hopak-admin"
        )

    autoinstall: dict = {
        "version": 1,
        "source": {
            "id": "ubuntu-server-minimal",
            "search_drivers": False,
        },
        "apt": {
            "fallback": "offline-install",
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
        "late-commands": late_commands,
        "shutdown": "reboot",
    }

    if storage_interactive:
        autoinstall["interactive-sections"] = ["storage"]
    elif luks_enabled:
        autoinstall["storage"] = {
            "layout": {
                "name": "lvm",
                "match": {
                    "size": "largest",
                },
                "sizing-policy": "all",
                "password": luks_password,
            }
        }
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
    if len(sys.argv) == 2 and sys.argv[1] == "--print-packages":
        print(" ".join(OFFLINE_PACKAGES))
        return 0

    import yaml

    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <local.env> <output-nocloud-dir>", file=sys.stderr)
        print(f"       {sys.argv[0]} --print-packages", file=sys.stderr)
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
