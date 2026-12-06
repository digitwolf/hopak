#!/usr/bin/env bash
set -euo pipefail

# Executed inside the Ubuntu 26.04 iso-builder container.
# Embeds autoinstall seed, Hopak .deb, and appliance rootfs into an official Ubuntu 26.04 Server ISO,
# preserving its exact hybrid UEFI/BIOS boot metadata via `xorriso -boot_image any replay`.

BASE_ISO="${BASE_ISO:-/cache/ubuntu-26.04.1-live-server-amd64.iso}"
ENV_FILE="${ENV_FILE:-/config/local.env}"
DEB_FILE="${DEB_FILE:-/out/hopak-latest_amd64.deb}"
ROOTFS_DIR="${ROOTFS_DIR:-/src/deploy/ubuntu-appliance/rootfs}"
RENDER_SCRIPT="${RENDER_SCRIPT:-/src/deploy/ubuntu-appliance/scripts/render-autoinstall.py}"
OUT_ISO="${OUT_ISO:-/out/hopak-ubuntu-26.04-m6-amd64.iso}"

for req in "${BASE_ISO}" "${ENV_FILE}" "${DEB_FILE}"; do
  if [[ ! -f "${req}" ]]; then
    echo "error: required file not found: ${req}" >&2
    exit 1
  fi
done

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/nocloud" "${WORK}/hopak" "${WORK}/grub"

echo "==> Rendering Subiquity autoinstall seed..."
python3 "${RENDER_SCRIPT}" "${ENV_FILE}" "${WORK}/nocloud"

echo "==> Extracting /boot/grub/grub.cfg from base ISO..."
xorriso -osirrox on -indev "${BASE_ISO}" \
  -extract /boot/grub/grub.cfg "${WORK}/grub/grub.cfg.orig" >/dev/null

echo "==> Patching GRUB menu with Hopak Autoinstall default entry..."
python3 - "${WORK}/grub/grub.cfg.orig" "${WORK}/grub/grub.cfg" <<'PYEOF'
import re
import sys
from pathlib import Path

orig = Path(sys.argv[1]).read_text(encoding="utf-8")
out_path = Path(sys.argv[2])

# Set a brief 5-second timeout so you can still pick the interactive fallback if needed.
patched = re.sub(r"set\s+timeout=\d+", "set timeout=5", orig, count=1)

autoinstall_entry = '''menuentry "Install Hopak Ubuntu 26.04 Appliance (Autoinstall)" {
\tset gfxpayload=keep
\tlinux\t/casper/vmlinuz autoinstall "ds=nocloud;s=/cdrom/nocloud/" quiet ---
\tinitrd\t/casper/initrd
}
'''

idx = patched.find("menuentry ")
if idx == -1:
    raise SystemExit("error: could not locate menuentry in base ISO grub.cfg")

patched = patched[:idx] + autoinstall_entry + "\n" + patched[idx:]
out_path.write_text(patched, encoding="utf-8")
PYEOF

echo "==> Staging Hopak .deb and appliance rootfs..."
cp -f "${DEB_FILE}" "${WORK}/hopak/hopak-latest_amd64.deb"
cp -a "${ROOTFS_DIR}" "${WORK}/hopak/rootfs"

echo "==> Building hybrid UEFI/BIOS ISO: ${OUT_ISO}..."
rm -f "${OUT_ISO}" "${OUT_ISO}.sha256"

xorriso \
  -indev "${BASE_ISO}" \
  -outdev "${OUT_ISO}" \
  -volid "HOPAK_UBUNTU_2604" \
  -boot_image any replay \
  -update "${WORK}/grub/grub.cfg" /boot/grub/grub.cfg \
  -map "${WORK}/nocloud" /nocloud \
  -map "${WORK}/hopak" /hopak

(
  cd "$(dirname "${OUT_ISO}")"
  sha256sum "$(basename "${OUT_ISO}")" > "$(basename "${OUT_ISO}").sha256"
)

echo "==> Built bootable ISO:"
ls -lh "${OUT_ISO}" "${OUT_ISO}.sha256"
cat "${OUT_ISO}.sha256"
