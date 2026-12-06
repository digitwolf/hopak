#!/usr/bin/env bash
set -euo pipefail

# Build the custom Ubuntu 26.04 LTS Hopak Appliance .deb and bootable USB Autoinstall ISO.
# Everything runs inside Ubuntu 26.04 Docker containers — no sudo or host ISO tools required.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
CACHE_DIR="${SCRIPT_DIR}/cache"
ENV_FILE="${SCRIPT_DIR}/local.env"

DO_DEB=1
DO_ISO=1

usage() {
  cat <<'EOF'
Usage: ./deploy/ubuntu-appliance/build.sh [options]

Options:
  --deb-only          Build only the Ubuntu 26.04 Hopak .deb package
  --iso-only          Build only the bootable Autoinstall ISO (reuses existing .deb)
  --env <path>        Use a custom env file instead of deploy/ubuntu-appliance/local.env
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deb-only) DO_ISO=0; shift ;;
    --iso-only) DO_DEB=0; shift ;;
    --env)      ENV_FILE="$2"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *)          echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "${OUT_DIR}" "${CACHE_DIR}"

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
  if [[ ! -f "${ENV_FILE}" ]]; then
    cat >&2 <<EOF
error: missing configuration file: ${ENV_FILE}

Create it from the template and paste your SSH public key:
  cp "${SCRIPT_DIR}/local.env.example" "${SCRIPT_DIR}/local.env"
  \$EDITOR "${SCRIPT_DIR}/local.env"

Then re-run:
  ./deploy/ubuntu-appliance/build.sh --iso-only
EOF
    exit 1
  fi

  if [[ ! -f "${OUT_DIR}/hopak-latest_amd64.deb" ]]; then
    echo "error: ${OUT_DIR}/hopak-latest_amd64.deb not found; run without --iso-only first." >&2
    exit 1
  fi

  # shellcheck disable=SC1090
  source "${ENV_FILE}"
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

  echo "==> [2/2] Building custom Ubuntu 26.04 Autoinstall ISO..."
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
    -v "${CACHE_DIR}:/cache:ro" \
    -v "${OUT_DIR}:/out" \
    -v "$(realpath "${ENV_FILE}"):/config/local.env:ro" \
    "${EXTRA_DOCKER_ARGS[@]}" \
    hopak-ubuntu2604-iso-builder \
    bash /src/deploy/ubuntu-appliance/scripts/build-iso.sh

  echo ""
  echo "==> Done! Flash to USB with:"
  echo "    sudo dd if=${OUT_DIR}/hopak-ubuntu-26.04-m6-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync"
fi
