# Custom Ubuntu 26.04 LTS Appliance ISO for GMKtec NucBox M6

Builds a bootable, unattended **Ubuntu 26.04.1 LTS (Server Minimized, Linux 7.0)** USB installer tailored for the **GMKtec NucBox M6** (AMD Ryzen 5 6600H, Radeon 660M iGPU, dual Realtek RTL8125 2.5GbE) running **Hopak** + **Jellyfin** + an optional ready-to-activate **inline router** profile.

## Why Ubuntu 26.04.1 LTS?
- Ships **Linux 7.0**, natively satisfying Hopak's Linux `>= 6.17` IPv6 `force_forwarding` requirement for relay/gateway nodes (`hopak doctor`).
- Native `r8169` support for the M6's dual 2.5GbE RTL8125 NICs and Mesa VA-API for Radeon 660M hardware transcoding.
- Everything builds cleanly inside Docker containers—no `sudo`, `dpkg-deb`, or `xorriso` needed on your host.

## What's baked into the ISO

| Layer | Included |
|---|---|
| **Hopak `.deb`** | `hopak`, `hopakd`, `hopak-coord` compiled against Ubuntu 26.04's `glibc`, systemd units, `sysusers.d`, and `/usr/lib/modules-load.d/hopak.conf` (`wireguard`, `nf_tables`, `nfnetlink_log`, `nft_fib_inet`). |
| **Default LAN Mode (behind Eero)** | `nftables` table `inet hopak_appliance` (never flushes `inet hopak` or Docker chains, accepts UDP `51820–51823` before `ct state invalid` for `notrack` UDP defense), `dnsmasq` disabled so it never fights Eero's DHCP, `hopak-docker-forward.service` (`DOCKER-USER` allow for `hpk0`/`hpk-gw0`). |
| **Ready-to-enable Inline Router Mode** | Pre-staged `systemd-networkd` WAN (DHCP + Xfinity IPv6 PD) & LAN templates, LAN-bound `dnsmasq`, and WAN-hardened NAT/MSS-clamping `nftables` profile via `sudo hopak-appliance mode inline-router`. |
| **Media Stack (`/opt/media`)** | Docker (`docker.io` + `docker-compose-v2`) + Jellyfin Compose stack with `/dev/dri` Radeon 660M VA-API hardware transcoding pre-wired. |
| **Hardening & Ops** | SSH key-only auth, `ufw` disabled/masked in favor of native `nftables`, `unattended-upgrades` (04:00 auto-reboot when required), `RuntimeWatchdogSec=30s` hardware watchdog, BBR + 2.5GbE UDP buffers, and `hopak-appliance` CLI. |

## Build the ISO

1. Copy the config template and add your SSH public key:
   ```bash
   cp deploy/ubuntu-appliance/local.env.example deploy/ubuntu-appliance/local.env
   $EDITOR deploy/ubuntu-appliance/local.env
   ```
   *(Optional: set `ADMIN_PASSWORD_HASH` via `openssl passwd -6` if you want a local console password; SSH remains strictly key-only.)*

2. Build the Hopak `.deb` + bootable Ubuntu 26.04 Autoinstall ISO:
   ```bash
   ./deploy/ubuntu-appliance/build.sh
   ```
   - Outputs land in `deploy/ubuntu-appliance/out/` (gitignored):
     - `hopak_0.1.0_amd64.deb`
     - `hopak-ubuntu-26.04-m6-amd64.iso` (+ `.sha256`)
   - Useful flags: `--deb-only` (rebuild just the `.deb`), `--iso-only` (repack just the ISO using the cached Ubuntu base ISO and existing `.deb`).

3. Flash the ISO to a USB stick:
   ```bash
   sudo dd if=deploy/ubuntu-appliance/out/hopak-ubuntu-26.04-m6-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
   ```

## Install on the GMKtec M6

1. **BIOS recommended settings:**
   - Enable **Restore on AC Power Loss → Power On** (unattended recovery after power outages).
   - Boot in **UEFI** mode from the USB stick.
2. Plug **one Ethernet port** into your Eero (or LAN switch behind Eero).
3. Boot the USB stick—after the 5-second GRUB countdown, **Install Hopak Ubuntu 26.04 Appliance (Autoinstall)** runs hands-free and reboots automatically.
   - *(Tip: set `STORAGE_INTERACTIVE="true"` in `local.env` if you want to confirm the target NVMe disk interactively.)*

## First-boot setup (behind Eero)

1. SSH in with your key:
   ```bash
   ssh hopak@<m6-lan-ip>
   ```
2. Reserve `<m6-lan-ip>` in the Eero app (DHCP reservation) and port-forward **UDP `51820–51823`** to it.
3. Initialize Hopak:
   ```bash
   sudo hopak admin init --name hub --endpoint home.example.net
   sudo hopak-appliance status
   ```
4. Start the Jellyfin media server:
   ```bash
   sudo hopak-appliance gpu-check
   sudo hopak-appliance media up
   ```
   Then open `http://<m6-lan-ip>:8096` and enable **VAAPI** (`/dev/dri/renderD128`) under **Dashboard → Playback → Transcoding**.

## Optional: switching to Inline Router Mode later

If you ever move the GMKtec M6 between **Xfinity (Bridge Mode)** and **Eero (Bridge Mode)**:

```bash
ip -br link show                                                      # identify your two 2.5GbE NICs
sudo hopak-appliance mode inline-router --wan enp2s0 --lan enp3s0     # switches WAN/LAN, NAT, IPv6 PD & dnsmasq
```

To switch back to LAN mode at any time:
```bash
sudo hopak-appliance mode lan
```
