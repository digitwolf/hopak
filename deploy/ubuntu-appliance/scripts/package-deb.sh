#!/usr/bin/env bash
set -euo pipefail

# Executed inside the Ubuntu 26.04 deb-builder container.
# Builds hopak, hopakd, and hopak-coord and emits hopak_<version>_amd64.deb into /out.
#
# Layout matches `.github/workflows/release.yml` exactly (/usr/lib/systemd/system,
# hopak-update.{service,timer}, 52-hopak-unattended-upgrades conffile, /etc/hopak/release-keys.d)
# so upgrading from this ISO-baked .deb to signed APT releases is seamless with no shadowed units.

SRC_DIR="${SRC_DIR:-/src}"
OUT_DIR="${OUT_DIR:-/out}"
TARGET_DIR="${CARGO_TARGET_DIR:-/cache/target}"
ARCH="${DEB_ARCH:-amd64}"

mkdir -p "${OUT_DIR}" "${TARGET_DIR}"

# Extract workspace version from Cargo.toml (first `version = "..."` under [workspace.package]).
VERSION="${DEB_VERSION:-$(awk '
  /^\[workspace\.package\]/ { in_pkg=1; next }
  /^\[/ { in_pkg=0 }
  in_pkg && /^version[[:space:]]*=/ {
    gsub(/.*=[[:space:]]*"/, "")
    gsub(/".*/, "")
    print
    exit
  }
' "${SRC_DIR}/Cargo.toml")}"

if [[ -z "${VERSION}" ]]; then
  echo "error: could not parse workspace.package.version from ${SRC_DIR}/Cargo.toml" >&2
  exit 1
fi

echo "==> Building Hopak ${VERSION} release binaries for Ubuntu 26.04 (${ARCH})..."
cd "${SRC_DIR}"
# Override rust-toolchain.toml component list so minimal rustup image doesn't download rust-analyzer/rust-src.
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" \
CARGO_TARGET_DIR="${TARGET_DIR}" cargo build --release --locked \
  -p hopakd -p hopak -p hopak-coord --bins

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

PKG_ROOT="${STAGE}/hopak_${VERSION}_${ARCH}"
install -d -m 0755 \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/system" \
  "${PKG_ROOT}/etc/apt/apt.conf.d" \
  "${PKG_ROOT}/etc/hopak/release-keys.d" \
  "${PKG_ROOT}/usr/lib/sysusers.d" \
  "${PKG_ROOT}/usr/lib/modules-load.d"

install -m 0755 "${TARGET_DIR}/release/hopak"       "${PKG_ROOT}/usr/bin/hopak"
install -m 0755 "${TARGET_DIR}/release/hopakd"      "${PKG_ROOT}/usr/bin/hopakd"
install -m 0755 "${TARGET_DIR}/release/hopak-coord" "${PKG_ROOT}/usr/bin/hopak-coord"

install -m 0644 "${SRC_DIR}/bin/hopakd/systemd/hopakd.service" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopakd.service"
install -m 0644 "${SRC_DIR}/crates/hopak-coord/systemd/hopak-coord.service" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopak-coord.service"
install -m 0644 "${SRC_DIR}/bin/hopak/systemd/hopak-update.service" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopak-update.service"
install -m 0644 "${SRC_DIR}/bin/hopak/systemd/hopak-update.timer" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopak-update.timer"
install -m 0644 "${SRC_DIR}/bin/hopak/systemd/hopak-edge-feeds.service" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopak-edge-feeds.service"
install -m 0644 "${SRC_DIR}/bin/hopak/systemd/hopak-edge-feeds.timer" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopak-edge-feeds.timer"
install -m 0644 "${SRC_DIR}/bin/hopak/systemd/hopak-signerd.service" \
  "${PKG_ROOT}/usr/lib/systemd/system/hopak-signerd.service"

cat > "${PKG_ROOT}/etc/apt/apt.conf.d/52-hopak-unattended-upgrades" <<'EOF'
// Allow Ubuntu unattended-upgrades to automatically update Hopak from the official signed APT repository.
Unattended-Upgrade::Origins-Pattern {
    "origin=Hopak,label=Hopak";
};
EOF
chmod 0644 "${PKG_ROOT}/etc/apt/apt.conf.d/52-hopak-unattended-upgrades"

cat > "${PKG_ROOT}/DEBIAN/conffiles" <<'EOF'
/etc/apt/apt.conf.d/52-hopak-unattended-upgrades
EOF

cat > "${PKG_ROOT}/usr/lib/sysusers.d/hopak.conf" <<'EOF'
u hopak-coord - "hopak coordinator" -
g hopak-admin -
EOF
chmod 0644 "${PKG_ROOT}/usr/lib/sysusers.d/hopak.conf"

# Pre-load kernel modules required by hopakd before ProtectKernelModules=yes takes effect.
cat > "${PKG_ROOT}/usr/lib/modules-load.d/hopak.conf" <<'EOF'
wireguard
nf_tables
nfnetlink_log
nft_fib_inet
EOF
chmod 0644 "${PKG_ROOT}/usr/lib/modules-load.d/hopak.conf"

INSTALLED_KB="$(du -sk "${PKG_ROOT}/usr" "${PKG_ROOT}/etc" | awk '{s+=$1} END {print s}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: hopak
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Hopak Release Engineering <noreply@users.noreply.github.com>
Homepage: https://github.com/digitwolf/hopak
Depends: nftables, iproute2, systemd, systemd-resolved, libtss2-esys-3.0.2-0t64, libtss2-mu-4.0.1-0t64, libtss2-sys1t64, libtss2-tctildr0t64, libtss2-tcti-device0t64
Recommends: wireguard-tools
Description: Hopak managed WireGuard and PQC QUIC mesh VPN
 Installs the hopakd agent, hopak-coord coordinator, hopak CLI,
 systemd units, sysusers definitions, kernel module autoload rules,
 and Ubuntu unattended-upgrades origin configuration.
EOF

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
  if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/hopak.conf || true
  fi

  # Enable core units cleanly in both live systems and offline chroot installers (Subiquity/curtin).
  # hopak-update.timer stays disabled by default so APT + unattended-upgrades owns updates without lock races.
  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable hopakd.service hopak-coord.service >/dev/null 2>&1 || true
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload || true
      systemctl try-restart hopakd.service hopak-coord.service hopak-web.service hopak-signerd.service || true
    fi
  fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  if [ -d /run/systemd/system ]; then
    systemctl stop hopak-edge-feeds.timer hopak-update.timer hopak-coord.service hopakd.service >/dev/null 2>&1 || true
  fi
  systemctl disable hopak-edge-feeds.timer hopak-update.timer hopak-coord.service hopakd.service >/dev/null 2>&1 || true
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/prerm"

DEB_PATH="${OUT_DIR}/hopak_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${DEB_PATH}"

# Provide a stable filename for autoinstall late-commands.
cp -f "${DEB_PATH}" "${OUT_DIR}/hopak-latest_${ARCH}.deb"

echo "==> Built Debian package: ${DEB_PATH}"
dpkg-deb --info "${DEB_PATH}"
dpkg-deb --contents "${DEB_PATH}"
