# Store submission checklist (MSIX)

What is needed to submit the MSIX package to the Microsoft Store, in order.
Steps marked **you** need your Partner Center account and cannot be prepared
in this repository.

## 1. Before you submit

| Step | Who | Status |
| --- | --- | --- |
| Run the CI on the Windows runner with the MSIX job: `gh workflow run ci.yml --ref main -f msix=true`. It builds the package with MakeAppx | you (the repository needs a Windows runner) | not run yet |
| Test the plain `banwarden.exe` on a real server and confirm it bans attackers | you | not done yet |
| Partner Center developer account | you | |
| Reserve the app name in Partner Center (the name `BanWarden` may be taken, the manifest `DisplayName` must equal the reserved name) | you | |
| Copy the three identity values into `AppxManifest.xml`, see `README.md` | you | placeholders |
| Replace the five placeholder logos in `Assets` with real artwork, same file names and pixel sizes | you | placeholders |
| Privacy policy on a public URL, see the draft in section 4 | you | draft below |
| At least one screenshot of the app. It has no window, so use a terminal showing `banwarden.exe status` or `scan` | you | |

## 2. Build the packages to upload

On Windows with the Windows SDK, after the placeholders are replaced:

```
go build -trimpath -ldflags "-s -w" -o bin\banwarden.exe .\cmd\banwarden
$env:GOARCH = "arm64"; go build -trimpath -ldflags "-s -w" -o bin\banwarden-arm64.exe .\cmd\banwarden; $env:GOARCH = ""
.\packaging\msix\build-msix.ps1 -Arch x64   -Version 1.0.0.0
.\packaging\msix\build-msix.ps1 -Arch arm64 -Version 1.0.0.0
```

Upload both `.msix` files from `dist` to the same submission, unsigned.
Microsoft signs them. The fourth part of the version must stay `0`, and every
later submission needs a higher version.

## 3. Restricted capabilities: text for the "Submission options" page

Partner Center asks why the app needs each restricted capability. Microsoft's
documentation says `packagedServices` and `localSystemServices` are not
approved "in most cases", so this text decides the submission. Draft:

> **runFullTrust** – BanWarden is a classic Win32 command line program and
> Windows service. It calls the Windows Event Log API and configures Windows
> Firewall, which is not possible from an AppContainer.
>
> **packagedServices** – The product is a background service and has no other
> function. It must run without a signed-in user, from system start, because
> the brute force attacks it stops (Remote Desktop, SMB, OpenSSH, SQL Server)
> arrive while nobody is logged on. The package declares one service,
> `BanWarden`, and nothing outside the package.
>
> **localSystemServices** – The service reads the Security event log (failed
> logon events 4625) and adds block rules to Windows Firewall. Both need
> administrative rights; LocalService and NetworkService cannot do either. The
> service opens no network port, makes no outbound connection, and only
> changes firewall rules whose names start with `BanWarden-`.
>
> The source code is public: `<repository URL>`.

If the capabilities are refused, the same exe can be submitted to the Store as
a classic EXE or MSI installer, which `packaging/installer` already builds (silent install, signed with a certificate from
a CA in the Microsoft Trusted Root Program, hosted on your own HTTPS URL), or
the signed MSIX can be distributed outside the Store.

## 4. Store listing drafts

**Short description**

> Blocks IP addresses that try to guess passwords on your Windows computer.

**Description**

> BanWarden is a fail2ban for Windows. It runs as a Windows service, reads
> the event log for failed logins and blocks the attacking IP addresses in
> Windows Firewall.
>
> - Works out of the box for Remote Desktop, SMB, OpenSSH, SQL Server, MariaDB,
>   Exchange SMTP, VPN and RD Web.
> - 5 failed attempts within 2 minutes give a 1 hour ban, the third ban of the
>   same address is permanent. Every limit can be changed.
> - Whitelist for your own addresses and networks.
> - Bans survive a restart.
> - Add your own rules: an event log name and a regular expression that finds
>   the IP address.
>
> BanWarden is a command line tool for administrators. Open a terminal as
> Administrator and run `banwarden.exe status`. It is a rewrite of the open
> source project EvlWatcher (MIT licence).

**Privacy policy (draft, publish it on your own URL)**

> BanWarden reads the Windows event log of the computer it is installed on
> to find the IP addresses of failed login attempts. These addresses, the time
> of the ban and the rule that caused it are stored only on that computer, in
> `%ProgramData%\BanWarden`. BanWarden sends no data to the developer or
> to anyone else and makes no network connections.

**Notes for certification** (testers need to know how to see it work)

> The app has no window and no Start menu entry. After installation the
> service `BanWarden` is running. Open Windows Terminal as Administrator
> and run `banwarden.exe status`, then `banwarden.exe ban 203.0.113.99` and,
> after 30 seconds, `banwarden.exe status` again. The address then appears
> under "Permanent bans" and in the firewall rule `BanWarden-001`.
> `banwarden.exe uninstall` removes the firewall rules.

## 5. Open points

- Nothing in this folder has run on Windows yet. Step 1, line 1 is the first real check.
- Whether certification accepts an app without a window or Start menu entry is
  not known. If it is refused, the smallest fix is a Start menu entry that
  opens a terminal with `banwarden.exe status`.
- Listing requirements (screenshot sizes, age rating questions, privacy policy
  rules) change; follow what Partner Center shows at submission.
