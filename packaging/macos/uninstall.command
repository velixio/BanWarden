#!/bin/bash
# Double-click this file in Finder to remove BanWarden.
echo "Removing BanWarden. macOS asks for your password."
echo
sudo /bin/sh -c '
  if [ -x /usr/local/bin/banwarden ]; then
    /usr/local/bin/banwarden uninstall
    rm -f /usr/local/bin/banwarden
  else
    echo "BanWarden is not installed."
  fi
'
echo
echo "config.xml, the ban lists and the log were kept in"
echo "/Library/Application Support/BanWarden. Delete that folder to remove them too."
read -r -p "Press Enter to close this window. "
