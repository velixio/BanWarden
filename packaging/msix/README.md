# MSIX package (Microsoft Store)

This folder builds BanWarden as an MSIX package that installs the exe and
registers the Windows service.

| File | Purpose |
| --- | --- |
| `AppxManifest.xml` | Package manifest: the exe, the `banwarden.exe` command alias and the service |
| `Assets\*.png` | Placeholder logos. Made by `genassets.go`, replace them with real artwork |
| `build-msix.ps1` | Stages the files and runs MakeAppx, optionally SignTool |
| `genassets.go` | Draws the placeholder logos: `go run packaging/msix/genassets.go packaging/msix/Assets` |
| `STORE-SUBMISSION.md` | Checklist for the Store submission, with draft texts for the capability approval and the listing |

## Prerequisites

- Windows 10 or 11 with the Windows SDK (for `MakeAppx.exe` and `SignTool.exe`).
- The exe built first, see "Build" in the main README (`dist\banwarden.exe`
  or `dist\banwarden-arm64.exe`).
- The package installs on Windows 10 version 2004 (build 19041) or later,
  the first version that supports packaged services.

## Replace the placeholders

Partner Center shows the values under *Product management > Product identity*.
Put them into `AppxManifest.xml`:

| Placeholder | Manifest field |
| --- | --- |
| `PLACEHOLDER-IDENTITY-NAME` | `Identity/@Name` (Package/Identity/Name) |
| `CN=PLACEHOLDER-PUBLISHER` | `Identity/@Publisher` (Package/Identity/Publisher) |
| `PLACEHOLDER-PUBLISHER-DISPLAY-NAME` | `Properties/PublisherDisplayName` |

`build-msix.ps1` refuses to build while placeholders are left, unless you pass
`-AllowPlaceholders` for a local test build.

## Build

```
.\packaging\msix\build-msix.ps1 -Arch x64 -Version 1.0.0.0
.\packaging\msix\build-msix.ps1 -Arch arm64 -Version 1.0.0.0
```

The result is `dist\BanWarden_<version>_<arch>.msix`. For the Store, upload
it unsigned; Microsoft signs it. To install it yourself (sideloading), sign it
with a certificate whose subject equals `Identity/@Publisher`:

```
.\packaging\msix\build-msix.ps1 -CertificatePath C:\keys\test.pfx -CertificatePassword (Read-Host -AsSecureString)
```

The certificate must be trusted on the test computer (Local Machine, Trusted
People). Install with `Add-AppxPackage .\dist\BanWarden_1.0.0.0_x64.msix`.

## Store approval

The manifest uses the restricted capabilities `runFullTrust`,
`packagedServices` and `localSystemServices`. The service needs LocalSystem to
read the Security log and to change Windows Firewall, and a LocalSystem service
needs both `packagedServices` and `localSystemServices`. Explain this in the
submission notes. Microsoft has to approve these capabilities, and its
documentation says that in most cases it does not approve
`packagedServices`/`localSystemServices` for Store apps. Plan for a rejection.
The Store also accepts a classic installer (MSI or EXE) as an alternative.

Sideloading a signed package does not need the approval.

## How the packaged version differs from `banwarden.exe install`

- Windows registers the service `BanWarden` (LocalSystem, automatic start)
  when the package is installed and removes it when the package is
  uninstalled. `banwarden.exe install` refuses to run in the packaged version.
  `banwarden.exe uninstall` stops the service and removes the firewall rules,
  then you uninstall the app in Settings > Apps. `start`, `stop`, `status`,
  `scan`, `ban`, `unban` work as usual.
- The commands are started through the alias `banwarden.exe` in a terminal
  opened as Administrator. There is no Start menu entry.
- The install folder is read-only, so `config.xml`, `state.json`,
  `banwarden.log` and `requests.txt` are in `%ProgramData%\BanWarden`.
  The folder is readable by all users and writable only by Administrators and
  SYSTEM.
- Uninstalling the package does not run any code of the app. Run
  `banwarden.exe uninstall` first, otherwise the firewall rules
  `BanWarden-001`, ... stay (remove them later with
  `netsh advfirewall firewall delete rule name=BanWarden-001`, -002, ...).
  `%ProgramData%\BanWarden` is always kept.
- The service sets its own restart-on-failure actions at its first start,
  because the manifest cannot declare them.

## Not verified

This package was written without access to Windows. MakeAppx has not
validated the manifest yet, and the packaged service has not run.

The `msix` job in `.github/workflows/ci.yml` is the first real check. It is
started by hand and runs on the self-hosted Windows runner, which needs the
Windows SDK:

```
gh workflow run ci.yml --ref main -f msix=true
gh workflow run ci.yml --ref main -f msix=true -f msix_install=true
```

With `msix` it builds both packages with MakeAppx. With `msix_install` it also
signs the x64 package with a throwaway certificate, installs it on the runner,
waits for the service `BanWarden` to run, checks that its files appear in
`%ProgramData%\BanWarden`, and removes the package and the certificate again.
The runner works as SYSTEM, and installing a package for SYSTEM may not be
possible; if that step fails for this reason, install the package by hand on a
test computer. The packages use the placeholder identity and are for testing
only.
