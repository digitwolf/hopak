#!/usr/bin/env python3
"""Dynamic DNS for the hub: keep one A record at name.com pointed at this network's public IPv4.

The stock WireGuard profile of a spoke names the hub by host name (DESIGN.md section 9); a home
connection's public address changes now and then, so a timer runs this every few minutes. It asks
two public "what is my IP" services, acts only when both agree, and calls the name.com Core API
only when the address differs from the last one it set (and once a day regardless).

Configuration, outside the repository, mode 0600 (the API token is a secret):
    ~/.config/namecom-ddns/config
        username = <name.com user name>
        token    = <name.com API token>
        domain   = <zone, e.g. example.org>
        host     = <label inside the zone, e.g. home>
        ttl      = 300                 (optional; name.com's minimum is 300)

Usage: namecom-ddns.py [--dry-run] [--force] [--config PATH]
Exit status: 0 done or nothing to do, 1 error, 2 bad configuration.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Basic Auth credentials and IP lookups never follow redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Refusing HTTP redirect ({code})", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirectHandler())

API = "https://api.name.com/core/v1"
# Two independent services must report the same address before the record changes, so that one
# wrong or hostile answer cannot repoint the name. Each returns the bare address as text.
IP_SERVICES = ("https://api.ipify.org", "https://ipv4.icanhazip.com")
TIMEOUT_S = 15
RECHECK_S = 24 * 3600  # Ask the API once a day even when the address has not changed.
# After name.com refuses or fails, wait this long before asking again, so that a wrong user name or
# token does not log in every five minutes (an account can be locked for that).
BACKOFF_S = 3600
USER_AGENT = "namecom-ddns/1"


class ConfigError(Exception):
    pass


def default_config() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "namecom-ddns" / "config"


def default_state() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "namecom-ddns" / "last"


def load_config(path: Path) -> dict[str, str]:
    """Reads `key = value` lines; refuses symlinks and files others can read, as ssh does with keys."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise ConfigError(f"{path} does not exist (see the header of this script)") from None
    except OSError as e:
        raise ConfigError(f"cannot safely open {path} (symlinks refused): {e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{path} is not a regular file")
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigError(f"{path} is readable by others; run: chmod 600 {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            raw_text = fh.read()
    finally:
        if fd >= 0:
            os.close(fd)
    cfg: dict[str, str] = {}
    for n, raw in enumerate(raw_text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise ConfigError(f"{path}:{n}: expected key = value")
        cfg[key.strip()] = value.strip()
    for key in ("username", "token", "domain", "host"):
        if not cfg.get(key):
            raise ConfigError(f"{path}: {key} is missing")
    if cfg["host"] in ("@", ""):
        raise ConfigError(f"{path}: refusing to manage the zone apex; name a host such as home")
    if len(cfg["domain"]) > 253 or not DOMAIN_RE.fullmatch(cfg["domain"]):
        raise ConfigError(f"{path}: invalid domain name {cfg['domain']!r}")
    if len(cfg["host"]) > 253 or not HOST_RE.fullmatch(cfg["host"]):
        raise ConfigError(f"{path}: invalid host label {cfg['host']!r}")
    try:
        ttl = int(cfg.get("ttl", "300"))
    except ValueError:
        raise ConfigError(f"{path}: ttl must be a number of seconds") from None
    cfg["ttl"] = str(max(ttl, 300))
    return cfg


def fetch(url: str, *, method: str = "GET", body: dict | None = None,
          auth: tuple[str, str] | None = None) -> tuple[int, bytes]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if auth is not None:
        pair = f"{auth[0]}:{auth[1]}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(pair).decode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _OPENER.open(req, timeout=TIMEOUT_S) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def public_ipv4() -> str:
    """The address both services report; raises when either fails or they disagree."""
    seen = []
    for url in IP_SERVICES:
        try:
            status, body = fetch(url)
        except (OSError, urllib.error.URLError) as e:
            raise RuntimeError(f"{url}: {e}") from None
        if status != 200:
            raise RuntimeError(f"{url}: HTTP {status}")
        text = body.decode("ascii", "replace").strip()
        try:
            addr = ipaddress.IPv4Address(text)
        except ValueError:
            raise RuntimeError(f"{url}: not an IPv4 address: {text[:40]!r}") from None
        if not addr.is_global:
            raise RuntimeError(f"{url}: {addr} is not a public address")
        seen.append(str(addr))
    if len(set(seen)) != 1:
        raise RuntimeError(f"the services disagree: {', '.join(seen)}; not changing anything")
    return seen[0]


def api(cfg: dict[str, str], method: str, path: str, body: dict | None = None) -> dict:
    status, raw = fetch(f"{API}{path}", method=method, body=body,
                        auth=(cfg["username"], cfg["token"]))
    try:
        doc = json.loads(raw) if raw else {}
    except ValueError:
        doc = {}
    if status != 200:
        # The error body carries "message" and "details"; it never echoes the token.
        detail = doc.get("message") or raw[:200].decode("utf-8", "replace")
        if doc.get("details"):
            detail += f" ({doc['details']})"
        hint = ""
        if status in (401, 403):
            hint = ("; check the user name and token, and with two-factor authentication on, "
                    "allow API access under Account Settings, Security")
        raise RuntimeError(f"name.com {method} {path}: HTTP {status}: {detail}{hint}")
    return doc


def find_records(cfg: dict[str, str]) -> list[dict]:
    """Every A record of the host, across pages."""
    host = cfg["host"].lower()
    found, page = [], 1
    while True:
        doc = api(cfg, "GET", f"/domains/{cfg['domain']}/records?perPage=1000&page={page}")
        for rec in doc.get("records", []):
            if rec.get("type") == "A" and (rec.get("host") or "").lower() == host:
                found.append(rec)
        if not doc.get("nextPage"):
            return found
        page = int(doc["nextPage"])


def read_state(path: Path) -> tuple[str, float]:
    try:
        ip, _, when = path.read_text(encoding="ascii").strip().partition(" ")
        return ip, float(when)
    except (OSError, ValueError):
        return "", 0.0


def write_state(path: Path, ip: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(f"{ip} {time.time():.0f}\n", encoding="ascii")
    tmp.replace(path)


def failed_path(state: Path) -> Path:
    return state.with_name("failed")


def run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    name = f"{cfg['host']}.{cfg['domain']}"
    ip = public_ipv4()

    last_ip, last_when = read_state(args.state)
    if not args.force and not args.dry_run and ip == last_ip and time.time() - last_when < RECHECK_S:
        return 0  # Quiet: the timer runs this every few minutes.

    failed = failed_path(args.state)
    try:
        since = time.time() - failed.stat().st_mtime
        # A configuration file edited after the failure (a fixed user name or token) is tried at once.
        if not args.force and since < BACKOFF_S and failed.stat().st_mtime > args.config.stat().st_mtime:
            print(f"name.com failed {since / 60:.0f} min ago; waiting {BACKOFF_S // 60} min "
                  f"(or run with --force)", file=sys.stderr)
            return 1
    except FileNotFoundError:
        pass
    try:
        return update(cfg, name, ip, args)
    except RuntimeError:
        args.state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        failed.touch()
        raise


def update(cfg: dict[str, str], name: str, ip: str, args: argparse.Namespace) -> int:
    records = find_records(cfg)
    if len(records) > 1:
        ids = ", ".join(str(r.get("id")) for r in records)
        raise RuntimeError(f"{name} has {len(records)} A records (ids {ids}); keep one by hand")
    body = {"host": cfg["host"], "type": "A", "answer": ip, "ttl": int(cfg["ttl"])}

    if records and records[0].get("answer") == ip:
        print(f"{name} already points at {ip}")
    elif args.dry_run:
        current = records[0].get("answer") if records else "nothing (no A record)"
        print(f"dry run: {name} points at {current}; would set {ip}")
        return 0
    elif records:
        try:
            record_id = int(records[0]["id"])
        except (KeyError, TypeError, ValueError):
            raise RuntimeError(f"name.com returned non-integer record id: {records[0].get('id')!r}") from None
        if record_id <= 0:
            raise RuntimeError(f"name.com returned invalid record id: {record_id}")
        api(cfg, "PUT", f"/domains/{cfg['domain']}/records/{record_id}", body)
        print(f"{name}: {records[0].get('answer')} -> {ip}")
    else:
        api(cfg, "POST", f"/domains/{cfg['domain']}/records", body)
        print(f"{name}: created, {ip}")
    if not args.dry_run:
        write_state(args.state, ip)
        failed_path(args.state).unlink(missing_ok=True)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dry-run", action="store_true", help="read the record, change nothing")
    p.add_argument("--force", action="store_true", help="ask the API even if the address is unchanged")
    p.add_argument("--config", type=Path, default=default_config())
    p.add_argument("--state", type=Path, default=default_state(), help=argparse.SUPPRESS)
    args = p.parse_args()
    try:
        return run(args)
    except ConfigError as e:
        print(f"namecom-ddns: {e}", file=sys.stderr)
        return 2
    except (RuntimeError, OSError, urllib.error.URLError) as e:
        print(f"namecom-ddns: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
