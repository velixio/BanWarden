# EXE installer and MSI

Two classic installers for 64-bit Windows. Both install `banwarden.exe` into
`C:\Program Files\BanWarden`, register and start the service, and add an entry
under *Settings > Apps > Installed apps*.

| File | Built with | Silent install | Silent uninstall |
| --- | --- | --- | --- |
| `BanWarden-<version>-x64-setup.exe` | NSIS (`banwarden.nsi`) | `BanWarden-<version>-x64-setup.exe /S` | `"C:\Program Files\BanWarden\uninstall.exe" /S` |
| `BanWarden-<version>-x64.msi` | wixl (`banwarden.wxs`) | `msiexec /i BanWarden-<version>-x64.msi /qn` | `msiexec /x BanWarden-<version>-x64.msi /qn` |

Use the MSI for Group Policy or Intune, the EXE for everything else. Do not
install both on the same computer.

## Build

On Linux, no Windows needed:

```
sudo apt-get install nsis wixl      # once
packaging/installer/build.sh        # version from cmd/banwarden/main.go
packaging/installer/build.sh 1.2.0  # or a given version
```

The installers are written to `dist/`, the plain exe to `bin/`. CI builds them on every push (job `build`)
and the manual `installers` job installs and removes both on the Windows runner.

## Behaviour

- Installing over an existing installation is the update. The service is
  stopped, the exe replaced, the service started again. Bans are kept.
- Uninstalling removes the service and the firewall rules `BanWarden-001`, ...
  `config.xml`, `state.json` and the log stay in `C:\Program Files\BanWarden`,
  so a later reinstall keeps your rules, whitelist and ban list.
- The MSI lets Windows Installer manage the service. Its only custom action
  removes the firewall rules on an uninstall.
- ARM64 Windows runs the x64 exe through emulation. There is no ARM64 installer.

## Signing

The installers are not signed unless you pass a certificate:

```
sudo apt-get install osslsigncode
SIGN_PFX=/path/cert.pfx SIGN_PASS='...' MANUFACTURER="Your Company" packaging/installer/build.sh
```

This signs `banwarden.exe`, the EXE installer and the MSI. Unsigned installers
work, but Windows SmartScreen warns about them. The Microsoft Store accepts an
EXE or MSI installer only if the installer and every exe inside it are signed
with a certificate from a CA in the Microsoft Trusted Root Program.

## Not verified

Both installers were built and inspected on Linux. They have not been run on
Windows yet; the `installers` job in CI is the first real check.

## Do not change

`UpgradeCode` in `banwarden.wxs` is how a new MSI finds and replaces the old
version. Changing it gives two installations side by side.
