#!/usr/bin/env python3
"""Interactive setup and validation for the Hopak Ubuntu 26.04 Appliance build (local.env)."""

from __future__ import annotations

import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# Import shared parsing and validation helpers from render-autoinstall.py.
import importlib.util

_RENDER_SPEC = importlib.util.spec_from_file_location(
    "render_autoinstall", SCRIPT_DIR / "render-autoinstall.py"
)
if _RENDER_SPEC is None or _RENDER_SPEC.loader is None:
    raise RuntimeError("Could not load render-autoinstall.py")
_render = importlib.util.module_from_spec(_RENDER_SPEC)
_RENDER_SPEC.loader.exec_module(_render)

DEFAULT_APT_REPO_URL: str = _render.DEFAULT_APT_REPO_URL
DEFAULT_ISO_URL = "https://releases.ubuntu.com/26.04/ubuntu-26.04.1-live-server-amd64.iso"
DEFAULT_ISO_SHA256 = "cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927"
MIN_LUKS_PASSWORD_LEN: int = _render.MIN_LUKS_PASSWORD_LEN


def detect_ssh_pubkey() -> str:
    """Return the first valid OpenSSH public key found in ~/.ssh, or empty string."""
    ssh_dir = Path.home() / ".ssh"
    candidates = [
        ssh_dir / "id_ed25519.pub",
        ssh_dir / "id_ecdsa.pub",
        ssh_dir / "id_rsa.pub",
    ]
    if ssh_dir.is_dir():
        for path in sorted(ssh_dir.glob("*.pub")):
            if path not in candidates:
                candidates.append(path)
    for path in candidates:
        if not path.is_file():
            continue
        try:
            first_line = path.read_text(encoding="utf-8").splitlines()[0].strip()
        except (OSError, IndexError):
            continue
        if _render.is_valid_ssh_pubkey(first_line):
            return first_line
    return ""


def detect_timezone() -> str:
    """Detect the host's IANA timezone, falling back to UTC."""
    tz_file = Path("/etc/timezone")
    if tz_file.is_file():
        try:
            tz = tz_file.read_text(encoding="utf-8").strip()
            if re.fullmatch(r"[A-Za-z0-9_/+.-]+", tz):
                return tz
        except OSError:
            pass
    localtime = Path("/etc/localtime")
    if localtime.is_symlink():
        try:
            target = str(localtime.resolve())
            marker = "/zoneinfo/"
            idx = target.find(marker)
            if idx != -1:
                tz = target[idx + len(marker) :]
                if re.fullmatch(r"[A-Za-z0-9_/+.-]+", tz):
                    return tz
        except OSError:
            pass
    return "UTC"


def prompt_text(
    label: str,
    default: str,
    validator,
    hint: str = "",
) -> str:
    """Prompt until a value passes validator(val) -> None or raises ValueError."""
    if hint:
        print(f"  {hint}")
    while True:
        suffix = f" [{default}]" if default else ""
        raw = input(f"{label}{suffix}: ").strip()
        val = raw if raw else default
        try:
            validator(val)
            return val
        except ValueError as err:
            print(f"  error: {err}", file=sys.stderr)


def prompt_bool(label: str, default: bool, hint: str = "") -> bool:
    if hint:
        print(f"  {hint}")
    choice = "Y/n" if default else "y/N"
    while True:
        raw = input(f"{label} [{choice}]: ").strip().lower()
        if not raw:
            return default
        if raw in ("y", "yes", "true", "1"):
            return True
        if raw in ("n", "no", "false", "0"):
            return False
        print("  error: answer y or n", file=sys.stderr)


def prompt_luks_password(existing: str) -> str:
    """Prompt twice (hidden) for a mandatory LUKS2 full-disk encryption passphrase."""
    print("")
    print("--- Full-Disk Encryption (LUKS2 — Mandatory) ---")
    print(
        f"  The appliance root disk is always encrypted with LUKS2 (minimum {MIN_LUKS_PASSWORD_LEN} characters)."
    )
    print(
        "  Write this passphrase down safely: without it, the encrypted disk cannot be unlocked."
    )

    if existing:
        try:
            _render.validate_luks_password(existing)
            if prompt_bool(
                f"Keep existing LUKS passphrase ({len(existing)} chars)?", True
            ):
                return existing
        except ValueError:
            print("  Existing LUKS_PASSWORD is missing or invalid; a new passphrase is required.")

    while True:
        first = getpass.getpass(f"LUKS disk encryption passphrase (min {MIN_LUKS_PASSWORD_LEN} chars): ")
        try:
            _render.validate_luks_password(first)
        except ValueError as err:
            print(f"  error: {err}", file=sys.stderr)
            continue
        confirm = getpass.getpass("Confirm LUKS disk encryption passphrase: ")
        if first != confirm:
            print("  error: passphrases did not match; try again.", file=sys.stderr)
            continue
        return first


def hash_password_sha512(plaintext: str) -> str:
    """Hash a local console password with SHA-512 crypt via openssl."""
    proc = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=plaintext + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl passwd -6 failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    hashed = proc.stdout.strip()
    if not re.fullmatch(r"\$6\$[A-Za-z0-9./$+=_-]{8,}", hashed):
        raise RuntimeError("openssl passwd -6 returned an unexpected hash format")
    return hashed


def prompt_console_password(existing_hash: str) -> str:
    """Optionally set or keep a local console/sudo SHA-512 password hash."""
    print("")
    print("--- Local Console / Sudo Password (Optional) ---")
    print("  SSH always remains key-only. A console password is only for local keyboard login / sudo fallback.")
    if existing_hash and existing_hash != "!":
        if prompt_bool("Keep existing local console password hash?", True):
            return existing_hash
    if not prompt_bool("Set a local console password?", False):
        return ""
    while True:
        first = getpass.getpass("Local console password: ")
        if len(first) < 8:
            print("  error: console password must be at least 8 characters.", file=sys.stderr)
            continue
        if any(ch in first for ch in ("\n", "\r", "\x00")):
            print("  error: password must not contain control characters.", file=sys.stderr)
            continue
        confirm = getpass.getpass("Confirm local console password: ")
        if first != confirm:
            print("  error: passwords did not match; try again.", file=sys.stderr)
            continue
        return hash_password_sha512(first)


def quote_env_value(val: str) -> str:
    """Safely format a value for local.env using double-quote escaping."""
    escaped = (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
    )
    return f'"{escaped}"'


def write_env_file_atomic(path: Path, cfg: dict[str, str]) -> None:
    """Atomically write local.env with mode 0600 so secrets are never world-readable."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Generated by deploy/ubuntu-appliance/scripts/configure.py (mode 0600, gitignored).",
        "# Never commit this file or share the built ISO/USB stick containing your LUKS passphrase.",
        "",
        f"APPLIANCE_HOSTNAME={quote_env_value(cfg['APPLIANCE_HOSTNAME'])}",
        f"ADMIN_USER={quote_env_value(cfg['ADMIN_USER'])}",
        f"ADMIN_SSH_PUBKEY={quote_env_value(cfg['ADMIN_SSH_PUBKEY'])}",
        f"ADMIN_PASSWORD_HASH={quote_env_value(cfg.get('ADMIN_PASSWORD_HASH', ''))}",
        f"APPLIANCE_TIMEZONE={quote_env_value(cfg['APPLIANCE_TIMEZONE'])}",
        "",
        "# Optional LUKS2 full-disk encryption (default disabled for unattended headless boot).",
        f"LUKS_ENABLED={quote_env_value(cfg.get('LUKS_ENABLED', 'false'))}",
        f"LUKS_PASSWORD={quote_env_value(cfg.get('LUKS_PASSWORD', ''))}",
        f"LUKS_UNLOCK_MODE={quote_env_value(cfg.get('LUKS_UNLOCK_MODE', 'passphrase'))}",
        "",
        f"STORAGE_INTERACTIVE={quote_env_value(cfg['STORAGE_INTERACTIVE'])}",
        f"PASSWORDLESS_SUDO={quote_env_value(cfg['PASSWORDLESS_SUDO'])}",
        f"HOPAK_APT_REPO_URL={quote_env_value(cfg['HOPAK_APT_REPO_URL'])}",
        f"HOPAK_APT_KEYRING={quote_env_value(cfg.get('HOPAK_APT_KEYRING', ''))}",
    ]
    if cfg.get("HOPAK_APT_KEY_FPR"):
        lines.append(f"HOPAK_APT_KEY_FPR={quote_env_value(cfg['HOPAK_APT_KEY_FPR'])}")
    lines.extend(
        [
            f"UBUNTU_ISO_URL={quote_env_value(cfg.get('UBUNTU_ISO_URL', DEFAULT_ISO_URL))}",
            f"UBUNTU_ISO_SHA256={quote_env_value(cfg.get('UBUNTU_ISO_SHA256', DEFAULT_ISO_SHA256))}",
            "",
        ]
    )
    body = "\n".join(lines).encode("utf-8")

    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, body)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_path, path)


def run_check(env_path: Path) -> int:
    if not env_path.is_file():
        print(f"error: configuration file not found: {env_path}", file=sys.stderr)
        return 1
    try:
        cfg = _render.parse_env_file(env_path)
        _render.validate_config(cfg)
    except ValueError as err:
        print(f"error: invalid configuration in {env_path}: {err}", file=sys.stderr)
        return 1
    return 0


def run_interactive(env_path: Path) -> int:
    existing: dict[str, str] = {}
    if env_path.is_file():
        try:
            existing = _render.parse_env_file(env_path)
        except ValueError as err:
            print(f"note: ignoring malformed existing {env_path}: {err}", file=sys.stderr)

    print("============================================================")
    print("  Hopak Ubuntu 26.04 Appliance — Build Configuration Setup")
    print("============================================================")
    print(f"Target config file: {env_path}")
    print("")

    hostname = prompt_text(
        "Appliance hostname",
        existing.get("APPLIANCE_HOSTNAME") or "hopak-box",
        _render.validate_hostname,
        hint="Lowercase DNS label (a-z, 0-9, '-').",
    )
    username = prompt_text(
        "Admin username",
        existing.get("ADMIN_USER") or "hopak",
        _render.validate_username,
    )

    default_pubkey = existing.get("ADMIN_SSH_PUBKEY", "")
    if not _render.is_valid_ssh_pubkey(default_pubkey):
        default_pubkey = detect_ssh_pubkey()
    pubkey = prompt_text(
        "Admin SSH public key",
        default_pubkey,
        _render.validate_ssh_pubkey,
        hint="OpenSSH public key line (e.g. from ~/.ssh/id_ed25519.pub). SSH is key-only.",
    )

    tz = prompt_text(
        "Timezone (IANA)",
        existing.get("APPLIANCE_TIMEZONE") or detect_timezone(),
        _render.validate_timezone,
        hint="Examples: America/Los_Angeles, America/New_York, Europe/Kyiv, UTC.",
    )

    default_luks = existing.get("LUKS_ENABLED", "true").lower() == "true"
    luks_enabled = prompt_bool(
        "Enable LUKS2 full-disk encryption?",
        default_luks,
        hint="Yes (recommended with TPM2) = encrypted root disk + unattended auto-unlock via TPM 2.0.",
    )
    if luks_enabled:
        luks_password = prompt_luks_password(existing.get("LUKS_PASSWORD", ""))

        print("")
        print("--- LUKS Boot Unlock Policy ---")
        print("  tpm2       : (recommended) keep passphrase as recovery slot; run")
        print("               `sudo hopak-appliance luks enroll-tpm2` on first boot for unattended reboots.")
        print("  passphrase : require console LUKS passphrase on every boot (disables 04:00 auto-reboot).")
        luks_unlock_mode = prompt_text(
            "LUKS boot unlock mode (tpm2|passphrase)",
            existing.get("LUKS_UNLOCK_MODE") or "tpm2",
            _render.validate_luks_unlock_mode,
        ).lower()
    else:
        luks_password = ""
        luks_unlock_mode = "tpm2"

    password_hash = prompt_console_password(existing.get("ADMIN_PASSWORD_HASH", ""))

    default_pwless = (
        existing.get("PASSWORDLESS_SUDO", "true" if not password_hash else "false").lower() == "true"
    )
    passwordless_sudo = prompt_bool(
        "Enable passwordless sudo for admin user?",
        default_pwless,
    )

    default_interactive_storage = existing.get("STORAGE_INTERACTIVE", "false").lower() == "true"
    storage_interactive = prompt_bool(
        "Pause at interactive disk picker during install?",
        default_interactive_storage,
        hint="No = automatically wipe largest disk with LUKS2 + LVM; Yes = pick disk manually.",
    )

    apt_repo_url = prompt_text(
        "Hopak signed APT repository URL",
        existing.get("HOPAK_APT_REPO_URL") or DEFAULT_APT_REPO_URL,
        _render.validate_apt_repo_url,
    ).rstrip("/")

    cfg = dict(existing)
    cfg.update(
        {
            "APPLIANCE_HOSTNAME": hostname,
            "ADMIN_USER": username,
            "ADMIN_SSH_PUBKEY": pubkey,
            "ADMIN_PASSWORD_HASH": password_hash,
            "APPLIANCE_TIMEZONE": tz,
            "LUKS_ENABLED": "true" if luks_enabled else "false",
            "LUKS_PASSWORD": luks_password,
            "LUKS_UNLOCK_MODE": luks_unlock_mode,
            "STORAGE_INTERACTIVE": "true" if storage_interactive else "false",
            "PASSWORDLESS_SUDO": "true" if passwordless_sudo else "false",
            "HOPAK_APT_REPO_URL": apt_repo_url,
            "HOPAK_APT_KEYRING": existing.get("HOPAK_APT_KEYRING", ""),
            "UBUNTU_ISO_URL": existing.get("UBUNTU_ISO_URL", DEFAULT_ISO_URL),
            "UBUNTU_ISO_SHA256": existing.get("UBUNTU_ISO_SHA256", DEFAULT_ISO_SHA256),
        }
    )

    _render.validate_config(cfg)
    write_env_file_atomic(env_path, cfg)

    print("")
    print("=== Configuration Saved (mode 0600) ===")
    print(f"  File:             {env_path}")
    print(f"  Hostname:         {hostname}")
    print(f"  Admin user:       {username} (passwordless sudo: {cfg['PASSWORDLESS_SUDO']})")
    print(f"  Console password: {'set (SHA-512 hash)' if password_hash else 'locked (SSH key only)'}")
    print(f"  Timezone:         {tz}")
    if luks_enabled:
        print(f"  LUKS2 encryption: enabled (passphrase {len(luks_password)} chars, mode={luks_unlock_mode})")
    else:
        print("  LUKS2 encryption: disabled (unattended automatic boot)")
    print(
        f"  Storage picker:   "
        f"{'interactive' if storage_interactive else ('unattended LUKS2 + LVM' if luks_enabled else 'unattended direct ext4')} (largest disk)"
    )
    print(f"  APT repo:         {apt_repo_url}")
    print("")
    print("Security reminder: Subiquity autoinstall embeds the initial LUKS passphrase in the")
    print("ISO's nocloud seed. Keep the ISO and USB stick private, wipe the USB stick after")
    print("installation, and consider rotating the key on first boot (`sudo cryptsetup luksChangeKey`).")
    return 0


def main() -> int:
    args = sys.argv[1:]
    check_only = False
    if args and args[0] == "--check":
        check_only = True
        args = args[1:]
    if len(args) > 1 or (args and args[0] in ("-h", "--help")):
        print(f"Usage: {sys.argv[0]} [--check] [path/to/local.env]", file=sys.stderr)
        return 0 if args and args[0] in ("-h", "--help") else 2

    env_path = Path(args[0]) if args else (SCRIPT_DIR.parent / "local.env")
    if check_only:
        return run_check(env_path)
    if not sys.stdin.isatty():
        print(
            f"error: interactive setup requires a terminal; populate {env_path} or run with a TTY.",
            file=sys.stderr,
        )
        return 1
    return run_interactive(env_path)


if __name__ == "__main__":
    raise SystemExit(main())
