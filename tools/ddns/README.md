# Dynamic DNS for the hub (name.com)

A home connection's public IPv4 changes now and then, and a stock WireGuard profile names the hub by
host name. `namecom-ddns.py` keeps one A record at name.com pointed at the current address, through
the name.com Core API (`https://api.name.com/core/v1`, HTTP Basic with the account user name and an API
token). A systemd **user** timer runs it every five minutes; it calls name.com only when the address
changed, and once a day regardless. It acts only when two public address services agree.

The home router still has to forward UDP 51820 to the hub; this only keeps the name current.

## Set up

1. At name.com, create an API token for the account. If the account uses two-factor authentication,
   allow API access under Account Settings, Security (the API refuses otherwise).
2. Write the configuration yourself; the token is a secret and stays out of this repository:

   ```
   install -d -m 700 ~/.config/namecom-ddns
   install -m 600 /dev/null ~/.config/namecom-ddns/config
   $EDITOR ~/.config/namecom-ddns/config
   ```

   ```
   username = <name.com user name>
   token    = <API token>
   domain   = <your zone, e.g. example.org>
   host     = home
   ```

3. Try it, then install the timer:

   ```
   python3 -I tools/ddns/namecom-ddns.py --dry-run    # reads the record, changes nothing
   python3 -I tools/ddns/namecom-ddns.py              # creates or updates the record
   install -D -m 755 tools/ddns/namecom-ddns.py ~/.local/bin/namecom-ddns
   install -D -m 644 -t ~/.config/systemd/user tools/ddns/namecom-ddns.service tools/ddns/namecom-ddns.timer
   systemctl --user daemon-reload
   systemctl --user enable --now namecom-ddns.timer
   ```

   The timer runs without a login only with lingering on (`loginctl show-user $USER -p Linger`).
   Logs: `journalctl --user -u namecom-ddns`.

The script refuses to manage the zone apex, refuses a configuration file that others can read, and
stops when the host has more than one A record. State (the last address set) lives in
`~/.local/state/namecom-ddns/last`.
