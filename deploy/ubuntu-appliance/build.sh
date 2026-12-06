#!/usr/bin/env bash
set -euo pipefail

# Build the custom Ubuntu 26.04 LTS Hopak Appliance .deb and bootable USB Autoinstall ISO.
# Everything runs inside Ubuntu 26.04 Docker containers — no sudo or host ISO tools required.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
CACHE_DIR="${SCRIPT_DIR}/cache"
ENV_FILE="${SCRIPT_DIR}/local.env"

DO_CONFIGURE=0
CONFIGURE_ONLY=0
DO_DEB=1
DO_ISO=1

usage() {
  cat <<'EOF'
Usage: ./deploy/ubuntu-appliance/build.sh [options]

Options:
  --configure, --setup          Run the interactive setup/configuration phase before building
  --configure-only, --setup-only
                                Run only the interactive setup/configuration phase (write local.env)
  --deb-only                    Build only the Ubuntu 26.04 Hopak .deb package
  --iso-only                    Build only the bootable Autoinstall ISO (reuses existing .deb)
  --env <path>                  Use a custom env file instead of deploy/ubuntu-appliance/local.env
  -h, --help                    Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --configure|--setup)           DO_CONFIGURE=1; shift ;;
    --configure-only|--setup-only) DO_CONFIGURE=1; CONFIGURE_ONLY=1; DO_DEB=0; DO_ISO=0; shift ;;
    --deb-only)                    DO_ISO=0; shift ;;
    --iso-only)                    DO_DEB=0; shift ;;
    --env)                         ENV_FILE="$2"; shift 2 ;;
    -h|--help)                     usage; exit 0 ;;
    *)                             echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

read_env_value() {
  local file="$1" want_key="$2"
  python3 - "${SCRIPT_DIR}/scripts/render-autoinstall.py" "${file}" "${want_key}" <<'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("render_autoinstall", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = mod.parse_env_file(pathlib.Path(sys.argv[2]))
sys.stdout.write(cfg.get(sys.argv[3], ""))
PY
}

mkdir -p "${OUT_DIR}" "${CACHE_DIR}"

if [[ "${DO_CONFIGURE}" -eq 1 ]]; then
  echo "==> [0/2] Running Ubuntu appliance setup/configuration phase..."
  python3 "${SCRIPT_DIR}/scripts/configure.py" "${ENV_FILE}"
  if [[ "${CONFIGURE_ONLY}" -eq 1 ]]; then
    exit 0
  fi
fi

if [[ "${DO_ISO}" -eq 1 ]]; then
  if ! python3 "${SCRIPT_DIR}/scripts/configure.py" --check "${ENV_FILE}" 2>/dev/null; then
    if [[ -t 0 ]]; then
      echo "==> Configuration file ${ENV_FILE} is missing or incomplete (e.g. mandatory LUKS passphrase)."
      echo "    Launching interactive setup phase..."
      python3 "${SCRIPT_DIR}/scripts/configure.py" "${ENV_FILE}"
    else
      python3 "${SCRIPT_DIR}/scripts/configure.py" --check "${ENV_FILE}" || true
      cat >&2 <<EOF

Run the interactive setup phase first:
  ./deploy/ubuntu-appliance/build.sh --configure-only

Or copy the template and fill in ADMIN_SSH_PUBKEY and mandatory LUKS_PASSWORD:
  cp "${SCRIPT_DIR}/local.env.example" "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
  \$EDITOR "${ENV_FILE}"
EOF
      exit 1
    fi
  fi
fi

if [[ "${DO_DEB}" -eq 1 ]]; then
  echo "==> [1/2] Building Hopak .deb inside Ubuntu 26.04 container..."
  docker build -t hopak-ubuntu2604-deb-builder \
    -f "${SCRIPT_DIR}/docker/Dockerfile.deb" \
    "${SCRIPT_DIR}/docker"

  docker run --rm \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${OUT_DIR}:/out" \
    -v hopak-ubuntu2604-cargo-registry:/opt/cargo/registry \
    -v hopak-ubuntu2604-cargo-git:/opt/cargo/git \
    -v hopak-ubuntu2604-target:/cache/target \
    hopak-ubuntu2604-deb-builder \
    bash /src/deploy/ubuntu-appliance/scripts/package-deb.sh
fi

if [[ "${DO_ISO}" -eq 1 ]]; then
  if [[ ! -f "${OUT_DIR}/hopak-latest_amd64.deb" ]]; then
    echo "error: ${OUT_DIR}/hopak-latest_amd64.deb not found; run without --iso-only first." >&2
    exit 1
  fi

  UBUNTU_ISO_URL="$(read_env_value "${ENV_FILE}" "UBUNTU_ISO_URL")"
  UBUNTU_ISO_SHA256="$(read_env_value "${ENV_FILE}" "UBUNTU_ISO_SHA256")"
  HOPAK_APT_KEYRING="$(read_env_value "${ENV_FILE}" "HOPAK_APT_KEYRING")"
  UBUNTU_ISO_URL="${UBUNTU_ISO_URL:-https://releases.ubuntu.com/26.04/ubuntu-26.04.1-live-server-amd64.iso}"
  UBUNTU_ISO_SHA256="${UBUNTU_ISO_SHA256:-cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927}"
  BASE_ISO_NAME="$(basename "${UBUNTU_ISO_URL}")"
  BASE_ISO_PATH="${CACHE_DIR}/${BASE_ISO_NAME}"

  if [[ ! -f "${BASE_ISO_PATH}" ]]; then
    echo "==> Downloading ${UBUNTU_ISO_URL}..."
    curl -fL --progress-bar -o "${BASE_ISO_PATH}.part" "${UBUNTU_ISO_URL}"
    mv -f "${BASE_ISO_PATH}.part" "${BASE_ISO_PATH}"
  fi

  echo "==> Verifying SHA-256 of ${BASE_ISO_NAME}..."
  echo "${UBUNTU_ISO_SHA256}  ${BASE_ISO_PATH}" | sha256sum -c -

  echo "==> [2/2] Building custom Ubuntu 26.04 Autoinstall ISO (LUKS2 encrypted)..."
  docker build -t hopak-ubuntu2604-iso-builder \
    -f "${SCRIPT_DIR}/docker/Dockerfile.iso" \
    "${SCRIPT_DIR}/docker"

  EXTRA_DOCKER_ARGS=()
  if [[ -n "${HOPAK_APT_KEYRING:-}" ]]; then
    if [[ ! -f "${HOPAK_APT_KEYRING}" ]]; then
      echo "error: HOPAK_APT_KEYRING file not found: ${HOPAK_APT_KEYRING}" >&2
      exit 1
    fi
    EXTRA_DOCKER_ARGS+=(
      -e "APT_KEYRING_OVERRIDE=/config/hopak-archive-keyring.gpg"
      -v "$(realpath "${HOPAK_APT_KEYRING}"):/config/hopak-archive-keyring.gpg:ro"
    )
  fi

  docker run --rm \
    -e "BASE_ISO=/cache/${BASE_ISO_NAME}" \
    -e "ENV_FILE=/config/local.env" \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${CACHE_DIR}:/cache" \
    -v "${OUT_DIR}:/out" \
    -v "$(realpath "${ENV_FILE}"):/config/local.env:ro" \
    "${EXTRA_DOCKER_ARGS[@]}" \
    hopak-ubuntu2604-iso-builder \
    bash /src/deploy/ubuntu-appliance/scripts/build-iso.sh

  echo ""
  echo "==> Done! Flash to USB with:"
  echo "    sudo dd if=${OUT_DIR}/hopak-ubuntu-26.04-m6-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync"
  echo ""
  echo "Security reminder: the ISO's autoinstall seed contains your initial LUKS passphrase."
  echo "Wipe/reformat the USB stick after installation (and optionally rotate the key on first boot"
  echo "with \`sudo cryptsetup luksChangeKey\`)."
fi
