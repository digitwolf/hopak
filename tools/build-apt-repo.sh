#!/usr/bin/env bash
# Build and GPG-sign a static Debian/Ubuntu APT repository for Hopak.
#
# Usage:
#   tools/build-apt-repo.sh \
#     --input-dir <dir-with-debs> \
#     --output-dir <output-apt-dir> \
#     [--repo-url https://digitwolf.github.io/hopak/apt] \
#     [--source-manifest <tsv: tag\tfilename>] \
#     [--gpg-key <fingerprint-or-uid>] \
#     [--gpg-passphrase-file <path>]
#
# Expects `dpkg-scanpackages`, `apt-ftparchive`, `gpg`, and `gzip` (Ubuntu packages:
# `dpkg-dev`, `apt-utils`, `gnupg`, `gzip`).
#
# Output layout inside --output-dir:
#   pool/main/h/hopak/hopak_<ver>_<arch>.deb
#   dists/stable/main/binary-amd64/Packages{,.gz}
#   dists/stable/main/binary-arm64/Packages{,.gz}
#   dists/stable/Release
#   dists/stable/InRelease
#   dists/stable/Release.gpg
#   hopak-archive-keyring.gpg   (binary OpenPGP public key for APT Signed-By)
#   hopak-archive-keyring.asc   (ASCII-armored public key)
#   hopak.sources               (DEB822 /etc/apt/sources.list.d/hopak.sources)
#   pool-manifest.tsv           (<sha256>\t<tag>\t<filename>\t<pool_relpath>)
#   index.html                  (human-readable setup instructions)

set -euo pipefail

INPUT_DIR=""
OUTPUT_DIR=""
REPO_URL="https://digitwolf.github.io/hopak/apt"
SOURCE_MANIFEST=""
GPG_KEY=""
GPG_PASSPHRASE_FILE=""
SUITE="stable"
COMPONENT="main"
ORIGIN="Hopak"
LABEL="Hopak"
ARCHES=("amd64" "arm64")

usage() {
  sed -n '2,28p' "$0" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --input-dir)           INPUT_DIR="$2"; shift 2 ;;
    --output-dir)          OUTPUT_DIR="$2"; shift 2 ;;
    --repo-url)            REPO_URL="${2%/}"; shift 2 ;;
    --source-manifest)     SOURCE_MANIFEST="$2"; shift 2 ;;
    --gpg-key)             GPG_KEY="$2"; shift 2 ;;
    --gpg-passphrase-file) GPG_PASSPHRASE_FILE="$2"; shift 2 ;;
    -h|--help)             usage ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [[ -z "${INPUT_DIR}" || -z "${OUTPUT_DIR}" ]]; then
  echo "error: --input-dir and --output-dir are required" >&2
  usage
fi

if [[ ! "${REPO_URL}" =~ ^https://[A-Za-z0-9._:/-]+$ ]]; then
  echo "error: invalid --repo-url (must be strict https:// URL without special characters): ${REPO_URL}" >&2
  exit 2
fi

case "${OUTPUT_DIR}" in
  ""|"/"|"."|".."|"${HOME:-}"|"${HOME:-}/")
    echo "error: refusing unsafe --output-dir: '${OUTPUT_DIR}'" >&2
    exit 2
    ;;
esac

for cmd in dpkg-scanpackages apt-ftparchive gpg gzip sha256sum; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "error: required tool '${cmd}' not found in PATH" >&2
    exit 1
  fi
done

shopt -s nullglob
DEBS=("${INPUT_DIR}"/*.deb)
shopt -u nullglob

if [[ "${#DEBS[@]}" -eq 0 ]]; then
  echo "error: no .deb files found in ${INPUT_DIR}" >&2
  exit 1
fi

# Resolve GPG signing key fingerprint (default to the single secret key in GNUPGHOME).
if [[ -z "${GPG_KEY}" ]]; then
  GPG_KEY="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')"
fi
if [[ -z "${GPG_KEY}" ]]; then
  echo "error: no GPG secret key found in GNUPGHOME (${GNUPGHOME:-~/.gnupg})" >&2
  exit 1
fi

GPG_FPR="$(gpg --batch --with-colons --fingerprint "${GPG_KEY}" | awk -F: '$1=="fpr"{print $10; exit}')"
if [[ -z "${GPG_FPR}" ]]; then
  echo "error: could not resolve fingerprint for GPG key '${GPG_KEY}'" >&2
  exit 1
fi

GPG_SIGN_ARGS=(
  --batch
  --yes
  --pinentry-mode loopback
  --digest-algo SHA512
  --local-user "${GPG_FPR}"
)
if [[ -n "${GPG_PASSPHRASE_FILE}" ]]; then
  GPG_SIGN_ARGS+=(--passphrase-file "${GPG_PASSPHRASE_FILE}")
fi

# Load optional filename -> release_tag mapping (TSV: <tag>\t<filename>).
declare -A FILE_TO_TAG=()
if [[ -n "${SOURCE_MANIFEST}" ]]; then
  while IFS=$'\t' read -r tag fname; do
    [[ -z "${tag}" || "${tag}" == \#* ]] && continue
    FILE_TO_TAG["${fname}"]="${tag}"
  done < "${SOURCE_MANIFEST}"
fi

rm -rf -- "${OUTPUT_DIR:?}"
mkdir -p "${OUTPUT_DIR}/pool/${COMPONENT}/h/hopak"
for arch in "${ARCHES[@]}"; do
  mkdir -p "${OUTPUT_DIR}/dists/${SUITE}/${COMPONENT}/binary-${arch}"
done

# Copy .deb packages into pool/ in deterministic order and write pool-manifest.tsv.
: > "${OUTPUT_DIR}/pool-manifest.tsv"
while IFS= read -r deb; do
  fname="$(basename "${deb}")"
  relpath="pool/${COMPONENT}/h/hopak/${fname}"
  cp -f "${deb}" "${OUTPUT_DIR}/${relpath}"
  sha="$(sha256sum "${OUTPUT_DIR}/${relpath}" | awk '{print $1}')"
  tag="${FILE_TO_TAG[${fname}]:-local}"
  printf '%s\t%s\t%s\t%s\n' "${sha}" "${tag}" "${fname}" "${relpath}" >> "${OUTPUT_DIR}/pool-manifest.tsv"
done < <(printf '%s\n' "${DEBS[@]}" | LC_ALL=C sort)

# Build per-architecture Packages and Packages.gz indexes.
(
  cd "${OUTPUT_DIR}"
  for arch in "${ARCHES[@]}"; do
    pkg_dir="dists/${SUITE}/${COMPONENT}/binary-${arch}"
    LC_ALL=C dpkg-scanpackages --multiversion --arch "${arch}" "pool/${COMPONENT}" > "${pkg_dir}/Packages"
    gzip -9 -n -k -f "${pkg_dir}/Packages"
  done

  # Generate Release file with explicit Origin/Label for unattended-upgrades matching.
  apt-ftparchive \
    -o "APT::FTPArchive::Release::Origin=${ORIGIN}" \
    -o "APT::FTPArchive::Release::Label=${LABEL}" \
    -o "APT::FTPArchive::Release::Suite=${SUITE}" \
    -o "APT::FTPArchive::Release::Codename=${SUITE}" \
    -o "APT::FTPArchive::Release::Architectures=${ARCHES[*]}" \
    -o "APT::FTPArchive::Release::Components=${COMPONENT}" \
    -o "APT::FTPArchive::Release::Description=Hopak Official Signed APT Repository" \
    release "dists/${SUITE}" > "dists/${SUITE}/Release"
)

# Sign Release -> InRelease (clearsigned) and Release.gpg (detached).
gpg "${GPG_SIGN_ARGS[@]}" \
  --clearsign \
  --output "${OUTPUT_DIR}/dists/${SUITE}/InRelease" \
  "${OUTPUT_DIR}/dists/${SUITE}/Release"

gpg "${GPG_SIGN_ARGS[@]}" \
  --armor \
  --detach-sign \
  --output "${OUTPUT_DIR}/dists/${SUITE}/Release.gpg" \
  "${OUTPUT_DIR}/dists/${SUITE}/Release"

# Export public keys for APT Signed-By verification.
gpg --batch --yes --export "${GPG_FPR}" > "${OUTPUT_DIR}/hopak-archive-keyring.gpg"
gpg --batch --yes --armor --export "${GPG_FPR}" > "${OUTPUT_DIR}/hopak-archive-keyring.asc"

# Self-verify signatures using only the exported public keyring in an isolated GNUPGHOME.
VERIFY_GNUPG="$(mktemp -d)"
trap 'rm -rf "${VERIFY_GNUPG}"' EXIT
chmod 0700 "${VERIFY_GNUPG}"
gpg --homedir "${VERIFY_GNUPG}" --batch --no-default-keyring \
  --keyring "${OUTPUT_DIR}/hopak-archive-keyring.gpg" \
  --verify "${OUTPUT_DIR}/dists/${SUITE}/InRelease"
gpg --homedir "${VERIFY_GNUPG}" --batch --no-default-keyring \
  --keyring "${OUTPUT_DIR}/hopak-archive-keyring.gpg" \
  --verify "${OUTPUT_DIR}/dists/${SUITE}/Release.gpg" "${OUTPUT_DIR}/dists/${SUITE}/Release"

# Emit ready-to-install DEB822 .sources file.
cat > "${OUTPUT_DIR}/hopak.sources" <<EOF
Types: deb
URIs: ${REPO_URL}
Suites: ${SUITE}
Components: ${COMPONENT}
Signed-By: /usr/share/keyrings/hopak-archive-keyring.gpg
EOF

# Emit a lightweight landing page at /apt/ with copy-paste install instructions.
cat > "${OUTPUT_DIR}/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hopak Ubuntu/Debian APT Repository</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 2.5rem auto; padding: 0 1rem; line-height: 1.6; color: #1f2328; }
    pre { background: #f6f8fa; padding: 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.9rem; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .note { background: #ddf4ff; border-left: 4px solid #0969da; padding: 0.75rem 1rem; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>Hopak APT Repository</h1>
  <p>Official GPG-signed Debian/Ubuntu package repository for <strong>Hopak</strong> (<code>amd64</code>, <code>arm64</code>).</p>
  <p><strong>Signing key fingerprint:</strong> <code>${GPG_FPR}</code></p>

  <h2>Install on Ubuntu (24.04 / 26.04)</h2>
  <pre><code>sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL ${REPO_URL}/hopak-archive-keyring.gpg | sudo tee /usr/share/keyrings/hopak-archive-keyring.gpg &gt;/dev/null
curl -fsSL ${REPO_URL}/hopak.sources | sudo tee /etc/apt/sources.list.d/hopak.sources &gt;/dev/null
sudo apt-get update
sudo apt-get install -y hopak</code></pre>

  <div class="note">
    <strong>Automatic updates:</strong> The <code>hopak</code> package installs
    <code>/etc/apt/apt.conf.d/52-hopak-unattended-upgrades</code> so Ubuntu's
    <code>unattended-upgrades</code> service automatically keeps Hopak up to date
    from <code>origin=${ORIGIN},label=${LABEL}</code>. Verify with
    <code>sudo unattended-upgrade --dry-run --debug</code>.
  </div>

  <h2>Artifacts</h2>
  <ul>
    <li><a href="hopak-archive-keyring.gpg">hopak-archive-keyring.gpg</a> (binary keyring)</li>
    <li><a href="hopak-archive-keyring.asc">hopak-archive-keyring.asc</a> (ASCII-armored key)</li>
    <li><a href="hopak.sources">hopak.sources</a> (DEB822 APT source definition)</li>
    <li><a href="dists/${SUITE}/InRelease">dists/${SUITE}/InRelease</a></li>
  </ul>
</body>
</html>
EOF

echo "==> Built signed APT repository in ${OUTPUT_DIR} (GPG key ${GPG_FPR})"
cat "${OUTPUT_DIR}/pool-manifest.tsv"
