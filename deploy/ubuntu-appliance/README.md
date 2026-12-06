# Custom Ubuntu 26.04 LTS Appliance ISO for GMKtec NucBox M6

Builds a bootable, unattended **Ubuntu 26.04.1 LTS (Server Minimized, Linux 7.0)** USB installer tailored for the **GMKtec NucBox M6** (AMD Ryzen 5 6600H, Radeon 660M iGPU, dual Realtek RTL8125 2.5GbE) running **Hopak** (with automatic updates from the official signed APT server) + **Jellyfin** + an optional ready-to-activate **inline router** profile.

## Why Ubuntu 26.04.1 LTS?
- Ships **Linux 7.0**, natively satisfying Hopak's Linux `>= 6.17` IPv6 `force_forwarding` requirement for relay/gateway nodes (`hopak doctor`).
- Native `r8169` support for the M6's dual 2.5GbE RTL8125 NICs and Mesa VA-API for Radeon 660M hardware transcoding.
- Everything builds cleanly inside Docker containers—no `sudo`, `dpkg-deb`, or `xorriso` needed on your host.

## What's baked into the ISO

| Layer | Included |
|---|---|
| **Hopak `.deb`** | `hopak`, `hopakd`, `hopak-coord` compiled against Ubuntu 26.04's `glibc` using the exact layout of `.github/workflows/release.yml` (`/usr/lib/systemd/system/`, `hopak-update.{service,timer}`, `sysusers.d`, `modules-load.d`, and `/etc/apt/apt.conf.d/52-hopak-unattended-upgrades`). |
| **Signed APT Auto-Updates** | Configured for `https://digitwolf.github.io/hopak/apt` (`origin=Hopak,label=Hopak`) with `20auto-upgrades` + `52-hopak-unattended-upgrades` + `apt-daily-upgrade.timer`. If the APT repo is live at build time (or `HOPAK_APT_KEYRING` is set), the keyring and `hopak.sources` are baked straight into the ISO and `hopak` upgrades during install. If the first `vX.Y.Z` release isn't published yet, `hopak-apt-bootstrap.timer` auto-enrolls the appliance as soon as the repo comes online. `hopak-update.timer` stays disabled so APT + `unattended-upgrades` owns updates cleanly with no `dpkg` lock races. |
| **Default LAN Mode (behind Eero)** | `nftables` table `inet hopak_appliance` (never flushes `inet hopak` or Docker chains, accepts UDP `51820–51823` before `ct state invalid` for `notrack` UDP defense), `dnsmasq` disabled so it never fights Eero's DHCP, `hopak-docker-forward.service` (`DOCKER-USER` allow for `hpk0`/`hpk-gw0`). |
| **Ready-to-enable Inline Router Mode** | Pre-staged `systemd-networkd` WAN (DHCP + Xfinity IPv6 PD) & LAN templates, LAN-bound `dnsmasq`, and WAN-hardened NAT/MSS-clamping `nftables` profile via `sudo hopak-appliance mode inline-router`. |
| **Media Stack (`/opt/media`)** | Docker (`docker.io` + `docker-compose-v2`) + Jellyfin Compose stack with `/dev/dri` Radeon 660M VA-API hardware transcoding pre-wired. |
| **Mandatory Full-Disk Encryption (LUKS2)** | Automated `lvm` + LUKS2 root encryption (`sizing-policy: all`) enforced at ISO build time (minimum 8-character passphrase, `local.env` mode `0600`). Installer logs on `/target` are scrubbed after install, and automatic 04:00 kernel reboots are held off (`53-hopak-luks-no-auto-reboot`) unless you opt into TPM2 auto-unlock (`sudo hopak-appliance luks enroll-tpm2`). |
| **Hardening & Ops** | SSH key-only auth, `ufw` disabled/masked in favor of native `nftables`, `unattended-upgrades` (auto-reboot held off while console LUKS unlock is active; 04:00 auto-reboot enabled after TPM2 enrollment), `RuntimeWatchdogSec=30s` hardware watchdog, BBR + 2.5GbE UDP buffers, and `hopak-appliance` CLI. |

## Build the ISO

1. Run the interactive **setup/configuration phase** (creates `deploy/ubuntu-appliance/local.env` with mode `0600`, auto-detects your SSH key & timezone, and prompts for the **mandatory LUKS2 passphrase** and boot unlock policy):
   ```bash
   ./deploy/ubuntu-appliance/build.sh --configure-only
   ```
   *(If you skip this step and run `./deploy/ubuntu-appliance/build.sh` directly in a terminal, it launches the setup phase automatically whenever `local.env` is missing or incomplete. You can also re-run setup before a build with `./deploy/ubuntu-appliance/build.sh --configure`.)*

2. Build the Hopak `.deb` + bootable Ubuntu 26.04 Autoinstall ISO:
   ```bash
   ./deploy/ubuntu-appliance/build.sh
   ```
   - Outputs land in `deploy/ubuntu-appliance/out/` (gitignored):
     - `hopak_0.2.0_amd64.deb` (and `hopak-latest_amd64.deb`)
     - `hopak-ubuntu-26.04-m6-amd64.iso` (+ `.sha256`)
   - Useful flags: `--configure` / `--configure-only` (setup wizard), `--deb-only` (rebuild just the `.deb`), `--iso-only` (repack just the ISO using the cached Ubuntu base ISO and existing `.deb`).

3. Flash the ISO to a USB stick:
   ```bash
   sudo dd if=deploy/ubuntu-appliance/out/hopak-ubuntu-26.04-m6-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
   ```
   > **USB Hygiene:** Because Subiquity autoinstall embeds your initial LUKS passphrase in the ISO's `nocloud` seed, keep the ISO and USB stick private, wipe/reformat the USB stick after installation, and optionally rotate the LUKS passphrase on first boot (`sudo cryptsetup luksChangeKey <luks-dev>`).

## Install on the GMKtec M6

1. **BIOS recommended settings:**
   - Enable **Restore on AC Power Loss → Power On** (unattended recovery after power outages).
   - Boot in **UEFI** mode from the USB stick.
2. Plug **one Ethernet port** into your Eero (or LAN switch behind Eero).
3. Boot the USB stick—after the 5-second GRUB countdown, **Install Hopak Ubuntu 26.04 Appliance (Autoinstall)** formats the largest disk with **LUKS2 + LVM**, installs Hopak, scrubs installer logs, and reboots automatically.
4. At first boot, unlock the LUKS2 disk at the console with the passphrase you configured.

## First-boot setup & verifying APT auto-updates

1. SSH in with your key:
   ```bash
   ssh hopak@<m6-lan-ip>
   ```
2. *(Optional — unattended reboots via TPM2)* If you want the appliance to survive power loss and 04:00 security kernel reboots without typing the LUKS passphrase at the console (keeping your passphrase as recovery fallback):
   ```bash
   sudo hopak-appliance luks enroll-tpm2
   sudo hopak-appliance luks status
   ```
   To switch back to console-passphrase-only boot at any time: `sudo hopak-appliance luks remove-tpm2`.
3. Reserve `<m6-lan-ip>` in the Eero app (DHCP reservation) and port-forward **UDP `51820–51823`** to it.
3. Initialize Hopak and verify automatic APT updates:
   ```bash
   sudo hopak admin init --name hub --endpoint home.example.net
   sudo hopak-appliance status
   sudo hopak-appliance apt check
   ```
   - To manually enroll or pull an update immediately at any time:
     ```bash
     sudo hopak-appliance apt setup
     sudo hopak-appliance apt upgrade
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
