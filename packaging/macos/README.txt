BanWarden for macOS
===================

BanWarden watches the log for failed Remote Login (SSH) attempts and blocks
the attacking addresses with the built-in pf firewall.

Install:    double-click "Install BanWarden.command"
Uninstall:  double-click "Uninstall BanWarden.command"

The first time, macOS may refuse to open the file because it was downloaded
from the internet. In that case right-click the file, choose "Open", and
confirm with "Open".

After the installation, in Terminal:

    banwarden status              service state and banned addresses
    sudo banwarden scan 60        what the rules find in the last 60 minutes
    sudo banwarden ban 1.2.3.4    ban an address
    sudo banwarden unban 1.2.3.4  lift a ban

Rules and the whitelist: /Library/Application Support/BanWarden/config.xml
