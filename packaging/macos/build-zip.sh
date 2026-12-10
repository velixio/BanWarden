#!/usr/bin/env bash
# Builds dist/BanWarden-<version>-macos.zip on Linux or macOS.
#
#   packaging/macos/build-zip.sh            # version from cmd/banwarden/main.go
#   packaging/macos/build-zip.sh 1.2.0
#
# The zip holds the program for Apple silicon and Intel and two files to
# double-click in Finder: "Install BanWarden.command" and
# "Uninstall BanWarden.command". Needs: go, zip.
set -euo pipefail
source "$(dirname "$0")/../version.sh"
here="$(cd "$(dirname "$0")" && pwd)"
command -v zip >/dev/null || { echo "zip not found (sudo apt-get install zip)" >&2; exit 1; }

mkdir -p "$root/dist" "$root/bin"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
pkg="$work/BanWarden"
mkdir "$pkg"

for arch in arm64 amd64; do
  bin="$root/bin/banwarden-darwin-$arch"
  (cd "$root" && CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$bin" ./cmd/banwarden)
  install -m 755 "$bin" "$pkg/banwarden-$arch"
done
install -m 755 "$here/install.command" "$pkg/Install BanWarden.command"
install -m 755 "$here/uninstall.command" "$pkg/Uninstall BanWarden.command"
install -m 644 "$here/README.txt" "$pkg/README.txt"

out="$root/dist/BanWarden-$version-macos.zip"
rm -f "$out"
(cd "$work" && zip -q -r -X "$out" BanWarden)
ls -l "$out"
