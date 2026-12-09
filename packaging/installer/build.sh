#!/usr/bin/env bash
# Builds the EXE installer (NSIS) and the MSI (wixl) for x64 on Linux.
#
#   packaging/installer/build.sh            # version from main_windows.go
#   packaging/installer/build.sh 1.2.0
#
# Needs: go, makensis (package nsis), wixl (package wixl).
# Optional signing with osslsigncode, needed for a Store submission:
#   SIGN_PFX=/path/cert.pfx SIGN_PASS=... packaging/installer/build.sh
# Optional: MANUFACTURER="Your Company" (shown in Apps > Installed apps).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
version="${1:-$(sed -n 's/^\tversion *= *"\(.*\)"$/\1/p' "$root/main_windows.go")}"
manufacturer="${MANUFACTURER:-BanWarden}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must look like 1.2.3, got '$version'" >&2; exit 1; }
for tool in go makensis wixl; do
  command -v "$tool" >/dev/null || { echo "$tool not found (sudo apt-get install nsis wixl)" >&2; exit 1; }
done

dist="$root/dist"
mkdir -p "$dist" "$root/bin"
exe="$root/bin/banwarden.exe"
setup="$dist/BanWarden-$version-x64-setup.exe"
msi="$dist/BanWarden-$version-x64.msi"

sign() {
  [[ -n "${SIGN_PFX:-}" ]] || return 0
  command -v osslsigncode >/dev/null || { echo "osslsigncode not found (sudo apt-get install osslsigncode)" >&2; exit 1; }
  osslsigncode sign -pkcs12 "$SIGN_PFX" -pass "${SIGN_PASS:-}" -h sha256 \
    -n "BanWarden" -ts "${SIGN_TIMESTAMP_URL:-http://timestamp.digicert.com}" \
    -in "$1" -out "$1.signed"
  mv "$1.signed" "$1"
  echo "signed: $1"
}

(cd "$root" && GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$exe" .)
sign "$exe" # the Store wants every exe inside the installer signed too

rm -f "$setup" "$msi"
(cd "$here" && makensis -V2 -DVERSION="$version" -DPUBLISHER="$manufacturer" -DEXE="$exe" -DOUT="$setup" banwarden.nsi)
sign "$setup"

wixl -a x64 -D Version="$version" -D Manufacturer="$manufacturer" -D Exe="$exe" -D Root="$root" -o "$msi" "$here/banwarden.wxs"
sign "$msi"

[[ -n "${SIGN_PFX:-}" ]] || echo "not signed (set SIGN_PFX to sign)"
ls -l "$setup" "$msi"
