#!/bin/bash
# Double-click this file in Finder to install BanWarden.
cd "$(dirname "$0")" || exit 1
case "$(uname -m)" in
  arm64) bin="banwarden-arm64" ;;
  *)     bin="banwarden-amd64" ;;
esac

echo "Installing BanWarden. macOS asks for your password, because the"
echo "firewall and the background service need administrator rights."
echo
sudo /bin/sh -c '
  set -e
  mkdir -p /usr/local/bin
  cp "$1" /usr/local/bin/banwarden
  chmod 755 /usr/local/bin/banwarden
  # a downloaded file is quarantined, which would stop the service from starting
  xattr -d com.apple.quarantine /usr/local/bin/banwarden 2>/dev/null || true
  /usr/local/bin/banwarden install
' sh "$bin"
status=$?
echo
if [ $status -eq 0 ]; then
  echo "BanWarden is installed and runs in the background."
  echo "It protects Remote Login (SSH). Type \"banwarden status\" in Terminal to see the bans."
else
  echo "The installation failed, see the message above."
fi
read -r -p "Press Enter to close this window. "
