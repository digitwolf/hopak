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

read_env_value() {
  local file="$1" want_key="$2" line key val
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    [[ "${line}" == *"="* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ "${key}" == "${want_key}" ]] || continue
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ "${#val}" -ge 2 ]]; then
      if [[ "${val:0:1}" == '"' && "${val: -1}" == '"' ]]; then
        val="${val:1:${#val}-2}"
      elif [[ "${val:0:1}" == "'" && "${val: -1}" == "'" ]]; then
        val="${val:1:${#val}-2}"
      fi
    fi
    printf '%s' "${val}"
    return 0
  done < "${file}"
}

DEFAULT_APT_KEY_FPR="D78787E4FDA3D63EF66DF1A65FFFAD8D9C1DE323"
HOPAK_APT_REPO_URL="$(read_env_value "${ENV_FILE}" "HOPAK_APT_REPO_URL")"
HOPAK_APT_REPO_URL="${HOPAK_APT_REPO_URL:-https://digitwolf.github.io/hopak/apt}"
HOPAK_APT_REPO_URL="${HOPAK_APT_REPO_URL%/}"
HOPAK_APT_KEY_FPR="$(read_env_value "${ENV_FILE}" "HOPAK_APT_KEY_FPR")"
HOPAK_APT_KEY_FPR="${HOPAK_APT_KEY_FPR:-${DEFAULT_APT_KEY_FPR}}"
HOPAK_APT_KEY_FPR="${HOPAK_APT_KEY_FPR^^}"
HOPAK_APT_KEY_FPR="${HOPAK_APT_KEY_FPR// /}"

if [[ ! "${HOPAK_APT_REPO_URL}" =~ ^https://[A-Za-z0-9._:/-]+$ ]]; then
  echo "error: invalid HOPAK_APT_REPO_URL: ${HOPAK_APT_REPO_URL}" >&2
  exit 1
fi
if [[ ! "${HOPAK_APT_KEY_FPR}" =~ ^[0-9A-F]{40}$ ]]; then
  echo "error: invalid HOPAK_APT_KEY_FPR: ${HOPAK_APT_KEY_FPR}" >&2
  exit 1
fi

verify_keyring_fpr() {
  local keyring="$1" actual
  actual="$(gpg --batch --show-keys --with-colons "${keyring}" 2>/dev/null | awk -F: '$1=="fpr"{print toupper($10); exit}')"
  [[ -n "${actual}" && "${actual}" == "${HOPAK_APT_KEY_FPR}" ]]
}

WORK="$(mktemp -d)"
chmod 0755 "${WORK}"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/nocloud" "${WORK}/hopak/apt" "${WORK}/grub"

echo "==> Rendering Subiquity autoinstall seed..."
python3 "${RENDER_SCRIPT}" "${ENV_FILE}" "${WORK}/nocloud"

echo "==> Validating autoinstall source.id against base ISO /casper/install-sources.yaml..."
xorriso -osirrox on -indev "${BASE_ISO}" \
  -extract /casper/install-sources.yaml "${WORK}/install-sources.yaml" >/dev/null
python3 - "${WORK}/install-sources.yaml" "${WORK}/nocloud/user-data" <<'PYEOF'
import sys, yaml
from pathlib import Path

sources_doc = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))
valid_ids = [s["id"] for s in sources_doc.get("sources", []) if "id" in s]
ud = yaml.safe_load(Path(sys.argv[2]).read_text(encoding="utf-8"))
src_id = ud.get("autoinstall", {}).get("source", {}).get("id")
if src_id not in valid_ids:
    raise SystemExit(
        f"error: autoinstall source.id {src_id!r} not in base ISO install-sources.yaml ({valid_ids})"
    )
print(f"    Verified source.id={src_id!r} against base ISO catalog {valid_ids}.")
PYEOF

echo "==> Staging Hopak APT repository metadata (${HOPAK_APT_REPO_URL})..."
if [[ -n "${APT_KEYRING_OVERRIDE}" && -f "${APT_KEYRING_OVERRIDE}" ]]; then
  if ! verify_keyring_fpr "${APT_KEYRING_OVERRIDE}"; then
    echo "error: HOPAK_APT_KEYRING (${APT_KEYRING_OVERRIDE}) fingerprint does not match ${HOPAK_APT_KEY_FPR}" >&2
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
elif curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 30 \
    "${HOPAK_APT_REPO_URL}/hopak-archive-keyring.gpg" -o "${WORK}/hopak/apt/hopak-archive-keyring.gpg" \
  && verify_keyring_fpr "${WORK}/hopak/apt/hopak-archive-keyring.gpg"; then
  cat > "${WORK}/hopak/apt/hopak.sources" <<EOF
Types: deb
URIs: ${HOPAK_APT_REPO_URL}
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/hopak-archive-keyring.gpg
EOF
  echo "    Fetched and verified live APT keyring (${HOPAK_APT_KEY_FPR}) + generated hopak.sources."
else
  rm -f "${WORK}/hopak/apt/hopak-archive-keyring.gpg" "${WORK}/hopak/apt/hopak.sources"
  echo "    Note: ${HOPAK_APT_REPO_URL} is not yet published or did not match pinned key; appliance will enable hopak-apt-bootstrap.timer"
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

echo "==> Staging Hopak .deb, offline Ubuntu APT bundle, and appliance rootfs..."
cp -f "${DEB_FILE}" "${WORK}/hopak/hopak-latest_amd64.deb"
cp -a "${ROOTFS_DIR}" "${WORK}/hopak/rootfs"

# Build a self-contained offline APT repository on the ISO (/hopak/offline-apt/) solved against
# the base ISO's ACTUAL ubuntu-server-minimal dpkg status so installation succeeds 100% offline
# with zero missing dependencies or systemd lockstep conflicts.
OFFLINE_CACHE="/cache/offline-apt"
OFFLINE_STAGE="${WORK}/hopak/offline-apt"
mkdir -p "${OFFLINE_CACHE}/partial" "${OFFLINE_STAGE}" "${WORK}/target-dpkg"

echo "    Extracting target dpkg/status from base ISO /casper/ubuntu-server-minimal.squashfs..."
xorriso -osirrox on -indev "${BASE_ISO}" \
  -extract /casper/ubuntu-server-minimal.squashfs "${WORK}/minimal.squashfs" >/dev/null
unsquashfs -no-xattrs -d "${WORK}/target-dpkg" "${WORK}/minimal.squashfs" var/lib/dpkg/status >/dev/null
rm -f "${WORK}/minimal.squashfs"
TARGET_STATUS="${WORK}/target-dpkg/var/lib/dpkg/status"

read -r -a OFFLINE_PKGS <<< "$(python3 "${RENDER_SCRIPT}" --print-packages)"
echo "    Downloading offline dependency closure against target dpkg/status (${#OFFLINE_PKGS[@]} root packages)..."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y --download-only --no-install-recommends \
  -o Dir::State::status="${TARGET_STATUS}" \
  -o Dir::Cache::archives="${OFFLINE_CACHE}" \
  "${OFFLINE_PKGS[@]}" >/dev/null

# Copy ONLY the exact .deb files needed by the target closure + hopak .deb into the ISO.
# Field 2 of `apt-get --print-uris` is the exact archive filename written into OFFLINE_CACHE.
mapfile -t RESOLVED_DEBS < <(
  apt-get install -y --print-uris --no-install-recommends \
    -o Dir::State::status="${TARGET_STATUS}" \
    "${OFFLINE_PKGS[@]}" | awk '/^'\''http/ {print $2}'
)
for deb_name in "${RESOLVED_DEBS[@]}"; do
  if [[ ! -f "${OFFLINE_CACHE}/${deb_name}" ]]; then
    echo "error: offline package missing from cache: ${deb_name}" >&2
    exit 1
  fi
  cp -f "${OFFLINE_CACHE}/${deb_name}" "${OFFLINE_STAGE}/${deb_name}"
done
cp -f "${DEB_FILE}" "${OFFLINE_STAGE}/hopak-latest_amd64.deb"

(
  cd "${OFFLINE_STAGE}"
  LC_ALL=C dpkg-scanpackages --multiversion . /dev/null > Packages
  gzip -9 -n -k -f Packages
)
OFFLINE_COUNT="$(find "${OFFLINE_STAGE}" -maxdepth 1 -name '*.deb' | wc -l)"
OFFLINE_SIZE="$(du -sh "${OFFLINE_STAGE}" | awk '{print $1}')"
echo "    Bundled ${OFFLINE_COUNT} .deb packages (${OFFLINE_SIZE}) into /hopak/offline-apt/."

# Build-time verification gate: prove offline apt-get install resolves cleanly against target dpkg/status.
printf 'deb [trusted=yes] file:%s ./\n' "${OFFLINE_STAGE}" > "${WORK}/verify-offline.list"
apt-get -o Dir::State::status="${TARGET_STATUS}" \
  -o Dir::Etc::sourcelist="${WORK}/verify-offline.list" \
  -o Dir::Etc::sourceparts=- \
  -o APT::Get::List-Cleanup=0 update >/dev/null
apt-get -s -o Dir::State::status="${TARGET_STATUS}" \
  -o Dir::Etc::sourcelist="${WORK}/verify-offline.list" \
  -o Dir::Etc::sourceparts=- \
  install --no-install-recommends "${OFFLINE_PKGS[@]}" hopak >/dev/null
echo "    Verified offline APT closure resolves with 0 dependency errors against target dpkg/status."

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
