package main

import (
	"net/http"
	"path/filepath"
	"strings"

	"banwarden/core"
)

// A new machine gets BanWarden from the server, without building it and
// without a package: the remote address serves two small scripts that
// download the program of the published release (update.go) for the
// system they run on, check it against the list of the release, install
// the service and, given a join code, join the server.
//
//	curl -fsSL https://name/install.sh | sudo sh -s -- <join code>
//	& ([scriptblock]::Create((irm https://name/install.ps1))) <join code>
//
// The scripts trust the HTTPS certificate of that address, so they are
// for a server behind a reverse proxy with a real certificate.

const installSh = `#!/bin/sh
# Installs BanWarden from BASE and joins that server if a join code is given.
set -eu
base="BASE"
code="${1:-}"
[ "$(id -u)" = 0 ] || { echo "Run this as root, with sudo." >&2; exit 1; }
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "BanWarden has no program for $(uname -s)." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "BanWarden has no program for $(uname -m)." >&2; exit 1 ;;
esac
name="banwarden-$os-$arch"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $name from $base ..."
curl -fsSL "$base/update/manifest.json" -o "$tmp/manifest.json"
curl -fSL --progress-bar "$base/update/$name" -o "$tmp/banwarden"
want="$(awk -v n="\"$name\":" '$1 == n { f = 1 } f && /"sha256"/ { gsub(/[",]/, "", $2); print $2; exit }' "$tmp/manifest.json")"
if command -v sha256sum >/dev/null 2>&1; then have="$(sha256sum "$tmp/banwarden" | cut -d' ' -f1)"
else have="$(shasum -a 256 "$tmp/banwarden" | cut -d' ' -f1)"; fi
[ -n "$want" ] && [ "$want" = "$have" ] || { echo "The download is not the program of the release. Nothing was installed." >&2; exit 1; }
mkdir -p /usr/local/bin
install -m 755 "$tmp/banwarden" /usr/local/bin/banwarden
/usr/local/bin/banwarden install
if [ -n "$code" ]; then
  /usr/local/bin/banwarden join "$base" "$code"
else
  echo "BanWarden is installed. To connect it to the server, make a join command there."
fi
`

const installPs1 = `# Installs BanWarden from BASE and joins that server if a join code is given.
param([string]$Code = "")
$ErrorActionPreference = "Stop"
$base = "BASE"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this in a PowerShell window that was opened as Administrator." }
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$name = "banwarden-windows-$arch.exe"
$dir = Join-Path $env:ProgramFiles "BanWarden"
$exe = Join-Path $dir "banwarden.exe"
$tmp = Join-Path $env:TEMP ("banwarden-" + [guid]::NewGuid() + ".exe")
Write-Host "Downloading $name from $base ..."
$manifest = Invoke-RestMethod "$base/update/manifest.json"
Invoke-WebRequest "$base/update/$name" -OutFile $tmp -UseBasicParsing
$want = $manifest.files.$name.sha256
$have = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
if (-not $want -or $want -ne $have) { Remove-Item $tmp; throw "The download is not the program of the release. Nothing was installed." }
New-Item -ItemType Directory -Force $dir | Out-Null
Move-Item -Force $tmp $exe
& $exe install
if ($LASTEXITCODE -ne 0) { throw "The service could not be installed." }
if ($Code) { & $exe join $base $Code } else { Write-Host "BanWarden is installed. To connect it to the server, make a join command there." }
`

// installBase is the address the install scripts download from: the
// ServerAddress if it names a reverse proxy, else the address the script
// itself was asked from.
func installBase(dir string, r *http.Request) (string, bool) {
	if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil && strings.HasPrefix(cfg.ServerAddress, "https://") {
		return cfg.ServerAddress, true
	}
	if r == nil || !core.ServerAddressOK(r.Host) {
		return "", false
	}
	return "https://" + r.Host, true
}

// installCommands are the lines that install BanWarden on a new machine
// and join it, for an address with a certificate that the machine accepts.
func installCommands(base, code string) (unix, windows string) {
	return "curl -fsSL " + base + "/install.sh | sudo sh -s -- " + code,
		"& ([scriptblock]::Create((irm " + base + "/install.ps1))) " + code
}

// serveInstall answers /install.sh and /install.ps1.
func serveInstall(dir string, w http.ResponseWriter, r *http.Request) {
	script := installSh
	if r.URL.Path == "/install.ps1" {
		script = installPs1
	}
	base, ok := installBase(dir, r)
	switch {
	case r.Method != http.MethodGet || !ok:
		http.NotFound(w, r)
		return
	case publishedManifest(dir) == nil:
		http.Error(w, "echo 'This server offers no release yet. On the server: "+exeName+" update publish <folder>'; exit 1", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(strings.ReplaceAll(script, "BASE", base)))
}
