#!/usr/bin/env bash
set -euo pipefail

# Executed inside the Ubuntu 26.04 iso-builder container.
# Embeds autoinstall seed, Hopak .deb, Hopak APT keyring/sources (when available), and appliance rootfs
# into an official Ubuntu 26.04 Server ISO, preserving hybrid UEFI/BIOS boot metadata via xorriso.

BASE_ISO="${BASE_ISO:-/cache/ubuntu-26.04.1-live-server-amd64.iso}"
ENV_FILE="${ENV_FILE:-/config/local.env}"
DEB_FILE="${DEB_FILE:-/out/hopak-latest_amd64.deb}"
ROOTFS_DIR="${ROOTFS_DIR:-/src/deploy/ubuntu-appliance/rootfs}"
RENDER_SCRIPT="${RENDER_SCRIPT:-/src/deploy/ubuntu-appliance/scripts/render-autoinstall.py}"
OUT_ISO="${OUT_ISO:-/out/hopak-ubuntu-26.04-m6-amd64.iso}"
APT_KEYRING_OVERRIDE="${APT_KEYRING_OVERRIDE:-}"

for req in "${BASE_ISO}" "${ENV_FILE}" "${DEB_FILE}"; do
  if [[ ! -f "${req}" ]]; then
    echo "error: required file not found: ${req}" >&2
    exit 1
  fi
done

# shellcheck disable=SC1090
source "${ENV_FILE}"
HOPAK_APT_REPO_URL="${HOPAK_APT_REPO_URL:-https://digitwolf.github.io/hopak/apt}"
HOPAK_APT_REPO_URL="${HOPAK_APT_REPO_URL%/}"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/nocloud" "${WORK}/hopak/apt" "${WORK}/grub"

echo "==> Rendering Subiquity autoinstall seed..."
python3 "${RENDER_SCRIPT}" "${ENV_FILE}" "${WORK}/nocloud"

echo "==> Staging Hopak APT repository metadata (${HOPAK_APT_REPO_URL})..."
if [[ -n "${APT_KEYRING_OVERRIDE}" && -f "${APT_KEYRING_OVERRIDE}" ]]; then
  if ! gpg --batch --show-keys --with-colons "${APT_KEYRING_OVERRIDE}" 2>/dev/null | grep -q '^pub:'; then
    echo "error: HOPAK_APT_KEYRING (${APT_KEYRING_OVERRIDE}) is not a valid OpenPGP keyring" >&2
    exit 1
  fi
  install -m 0644 "${APT_KEYRING_OVERRIDE}" "${WORK}/hopak/apt/hopak-archive-keyring.gpg"
  cat > "${WORK}/hopak/apt/hopak.sources" <<EOF
Types: deb
URIs: ${HOPAK_APT_REPO_URL}
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/hopak-archive-keyring.gpg
EOF
  echo "    Embedded local APT keyring + hopak.sources for ${HOPAK_APT_REPO_URL}."
elif curl -fsSL --connect-timeout 10 --max-time 30 \
    "${HOPAK_APT_REPO_URL}/hopak-archive-keyring.gpg" -o "${WORK}/hopak/apt/hopak-archive-keyring.gpg" \
  && curl -fsSL --connect-timeout 10 --max-time 30 \
    "${HOPAK_APT_REPO_URL}/hopak.sources" -o "${WORK}/hopak/apt/hopak.sources" \
  && gpg --batch --show-keys --with-colons "${WORK}/hopak/apt/hopak-archive-keyring.gpg" 2>/dev/null | grep -q '^pub:'; then
  echo "    Fetched and verified live APT keyring + hopak.sources from ${HOPAK_APT_REPO_URL}."
else
  rm -f "${WORK}/hopak/apt/hopak-archive-keyring.gpg" "${WORK}/hopak/apt/hopak.sources"
  echo "    Note: ${HOPAK_APT_REPO_URL} is not yet published; appliance will enable hopak-apt-bootstrap.timer"
  echo "          to auto-enroll once the first signed vX.Y.Z release goes live."
fi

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
