#!/usr/bin/env bash
set -euo pipefail

# Boot and test the built Hopak Ubuntu 26.04 ISO in a native host KVM/QEMU UEFI VM
# (emulated NVMe disk + real OVMF UEFI boot through our patched GRUB menu — no Docker).
#
# Prerequisites on Arch/Omarchy:
#   sudo pacman -S --needed qemu-desktop edk2-ovmf
#
# Usage:
#   ./deploy/ubuntu-appliance/scripts/test-vm.sh              # GUI window + serial console
#   ./deploy/ubuntu-appliance/scripts/test-vm.sh --headless   # terminal serial console only
#   ./deploy/ubuntu-appliance/scripts/test-vm.sh --boot-disk  # boot existing installed VM disk (no ISO)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPLIANCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ISO_PATH="${ISO_PATH:-${APPLIANCE_DIR}/out/hopak-ubuntu-26.04-m6-amd64.iso}"
VM_DIR="${VM_DIR:-${APPLIANCE_DIR}/out/vm-test}"
DISK_PATH="${VM_DIR}/nvme0n1.qcow2"
OVMF_VARS_COPY="${VM_DIR}/OVMF_VARS.fd"

HEADLESS=0
BOOT_DISK_ONLY=0
RESET_DISK=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --headless)   HEADLESS=1; shift ;;
    --boot-disk)  BOOT_DISK_ONLY=1; RESET_DISK=0; shift ;;
    --keep-disk)  RESET_DISK=0; shift ;;
    --iso)        ISO_PATH="$2"; shift 2 ;;
    -h|--help)
      sed -n '3,14p' "$0"
      exit 0
      ;;
    *) echo "error: unknown option: $1" >&2; exit 2 ;;
  esac
done

for cmd in qemu-system-x86_64 qemu-img; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "error: '${cmd}' is not installed." >&2
    echo "Install on Arch/Omarchy with:" >&2
    echo "  sudo pacman -S --needed qemu-desktop edk2-ovmf" >&2
    exit 1
  fi
done

OVMF_CODE=""
OVMF_VARS=""
for pair in \
  "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
  "/usr/share/edk2/x64/OVMF_CODE.fd:/usr/share/edk2/x64/OVMF_VARS.fd" \
  "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
  "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"; do
  c="${pair%%:*}"
  v="${pair#*:}"
  if [[ -f "${c}" && -f "${v}" ]]; then
    OVMF_CODE="${c}"
    OVMF_VARS="${v}"
    break
  fi
done

if [[ -z "${OVMF_CODE}" ]]; then
  echo "error: OVMF UEFI firmware not found. Install 'edk2-ovmf' (Arch) or 'ovmf' (Ubuntu/Debian)." >&2
  exit 1
fi

mkdir -p "${VM_DIR}"

if [[ "${RESET_DISK}" -eq 1 || ! -f "${DISK_PATH}" ]]; then
  echo "==> Creating fresh 25 GiB NVMe test disk: ${DISK_PATH}"
  rm -f "${DISK_PATH}" "${OVMF_VARS_COPY}"
  qemu-img create -f qcow2 "${DISK_PATH}" 25G >/dev/null
  cp "${OVMF_VARS}" "${OVMF_VARS_COPY}"
elif [[ ! -f "${OVMF_VARS_COPY}" ]]; then
  cp "${OVMF_VARS}" "${OVMF_VARS_COPY}"
fi

QEMU_ARGS=(
  -machine q35,accel=kvm
  -cpu host
  -smp 4
  -m 4096
  -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
  -drive "if=pflash,format=raw,file=${OVMF_VARS_COPY}"
  -drive "id=nvm,file=${DISK_PATH},format=qcow2,if=none"
  -device nvme,serial=hopakm6test,drive=nvm
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8096-:8096"
  -device virtio-net-pci,netdev=net0
)

if [[ "${BOOT_DISK_ONLY}" -eq 0 ]]; then
  if [[ ! -f "${ISO_PATH}" ]]; then
    echo "error: ISO not found at ${ISO_PATH}" >&2
    exit 1
  fi
  QEMU_ARGS+=(
    -drive "file=${ISO_PATH},media=cdrom,readonly=on"
    -boot order=dc
  )
  echo "==> Booting ISO via UEFI + GRUB (emulated NVMe): ${ISO_PATH}"
else
  QEMU_ARGS+=(-boot order=c)
  echo "==> Booting installed NVMe disk: ${DISK_PATH}"
fi

if [[ "${HEADLESS}" -eq 1 ]]; then
  QEMU_ARGS+=(-nographic)
  echo "    Headless serial mode (exit QEMU with Ctrl-A X)"
else
  QEMU_ARGS+=(-serial mon:stdio)
  echo "    GUI window + serial console on stdio"
fi

echo "    After install & reboot, SSH in via: ssh -p 2222 hopak@127.0.0.1"
exec qemu-system-x86_64 "${QEMU_ARGS[@]}"
