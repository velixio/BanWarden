#!/usr/bin/env bash
# Builds the Debian/Ubuntu packages (amd64 and arm64) into dist/.
#
#   packaging/linux/build-deb.sh            # version from cmd/banwarden/main.go
#   packaging/linux/build-deb.sh 1.2.0
#
# Needs: go, dpkg-deb. Installing the package (double click, or
# "sudo apt install ./banwarden_1.0.0_amd64.deb") installs and starts the service.
set -euo pipefail
source "$(dirname "$0")/../version.sh"
command -v dpkg-deb >/dev/null || { echo "dpkg-deb not found (sudo apt-get install dpkg)" >&2; exit 1; }

mkdir -p "$root/dist" "$root/bin"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for arch in amd64 arm64; do
  bin="$root/bin/banwarden-linux-$arch"
  (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$bin" ./cmd/banwarden)

  pkg="$work/$arch"
  install -D -m 755 "$bin" "$pkg/usr/bin/banwarden"
  install -D -m 644 "$root/LICENSE-EvlWatcher" "$pkg/usr/share/doc/banwarden/copyright"
  mkdir -p "$pkg/DEBIAN"
  cat > "$pkg/DEBIAN/control" <<CONTROL
Package: banwarden
Version: $version
Architecture: $arch
Maintainer: ${MAINTAINER:-BanWarden <noreply@banwarden.invalid>}
Depends: nftables, systemd
Section: admin
Priority: optional
Homepage: https://github.com/velixio/BanWarden
Description: bans IP addresses that brute force this computer
 BanWarden reads the system log for failed SSH logins and blocks the
 attacking addresses with nftables. It runs as a systemd service.
CONTROL
  cat > "$pkg/DEBIAN/postinst" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    # also restarts the service after an upgrade
    banwarden install || echo "BanWarden: the service could not be started, run: sudo banwarden install"
fi
SCRIPT
  cat > "$pkg/DEBIAN/prerm" <<'SCRIPT'
#!/bin/sh
set -e
case "$1" in
    remove) banwarden uninstall || true ;;
    upgrade) systemctl stop banwarden.service 2>/dev/null || true ;;
esac
SCRIPT
  cat > "$pkg/DEBIAN/postrm" <<'SCRIPT'
#!/bin/sh
set -e
# "apt purge" also removes config.xml, the ban lists and the log
if [ "$1" = "purge" ]; then
    rm -rf /var/lib/banwarden
fi
SCRIPT
  chmod 755 "$pkg/DEBIAN/postinst" "$pkg/DEBIAN/prerm" "$pkg/DEBIAN/postrm"

  out="$root/dist/banwarden_${version}_${arch}.deb"
  dpkg-deb --root-owner-group --build "$pkg" "$out" >/dev/null
  ls -l "$out"
done
