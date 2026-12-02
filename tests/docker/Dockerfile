# One image for every node of the Docker rig (tests/docker/README.md). The wgmesh binaries are not in it:
# compose.yaml mounts the host's release build read-only at /usr/bin, so a rebuild needs no image rebuild.
# Arch, so that the glibc the host built against is the one the container runs.
FROM archlinux:base

RUN pacman -Syu --noconfirm --needed iproute2 nftables iputils python procps-ng util-linux \
    && pacman -Scc --noconfirm

# The users and groups of the units and of sysusers.d (README.md, "Install and try milestone 1").
RUN groupadd --system wgmesh-admin \
    && useradd --system --user-group --home-dir /var/lib/wgmesh-coord --shell /usr/bin/nologin wgmesh-coord
