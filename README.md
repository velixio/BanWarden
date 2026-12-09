# BanWarden

A fail2ban for Windows, written in Go. It reads the Windows event log for failed
logins (RDP, SMB, OpenSSH, SQL Server, MariaDB, Exchange SMTP, VPN, RD Web) and
blocks the attacking IP addresses in Windows Firewall.

It is a rewrite of the discontinued [EvlWatcher](https://github.com/devnulli/EvlWatcher)
and uses the same `config.xml` rule format and the same default rules.

## Install

**With an installer** (64-bit Windows): run `BanWarden-<version>-x64-setup.exe`
or `BanWarden-<version>-x64.msi`. It installs into `C:\Program Files\BanWarden`
and starts the service. See `packaging/installer` for silent installation.

**Without an installer:**

1. Copy `banwarden.exe` into a folder that stays, for example `C:\Program Files\BanWarden\`.
2. Open a terminal with **Run as administrator** in that folder.
3. Check first what it would do (this bans nothing):

   ```
   banwarden.exe scan 60
   ```

4. Install and start the service:

   ```
   banwarden.exe install
   ```

If the original EvlWatcher is still installed, stop or uninstall it. To keep your
old rules, whitelist and permanent ban list, copy the old `config.xml` next to
`banwarden.exe` (for the installers: into `C:\Program Files\BanWarden` before
you run the installer).

A Microsoft Store (MSIX) package is prepared in `packaging/msix`, see the
README there. In that version the service is installed with the app.

## Commands

| Command | What it does |
| --- | --- |
| `banwarden.exe status` | Service state, data folder and all banned addresses |
| `banwarden.exe scan [minutes]` | Shows what every rule finds in the logs. Changes nothing |
| `banwarden.exe ban <ip>` | Bans an address permanently |
| `banwarden.exe unban <ip>` | Removes an address from all ban lists |
| `banwarden.exe start` / `stop` | Starts or stops the service |
| `banwarden.exe uninstall` | Removes the service and its firewall rules |
| `banwarden.exe run` | Runs in the terminal window instead of as a service |

`ban` and `unban` are applied by the running service at its next check.

## Files

All files are in the data folder. That is the folder of `banwarden.exe`. If
that folder is read-only (the Store version, or a folder where the exe cannot
write and no `config.xml` exists yet), it is `%ProgramData%\BanWarden`
instead, which only Administrators can change. `banwarden.exe status` shows
which folder is used.

| File | Purpose |
| --- | --- |
| `config.xml` | Rules, whitelist, check interval. Created on first run, reloaded when saved |
| `state.json` | Current bans and strike counts. Written by the service, do not edit while it runs |
| `banwarden.log` | Every ban, unban and problem |
| `requests.txt` | `ban` and `unban` commands waiting for the service. Removed when applied |

The whitelist in `config.xml` accepts wildcards (`192.168.*`), single addresses
and ranges (`10.0.0.0/8`), separated by `;`. **Add your own public IP address
before you install on a remote server, so that you cannot lock yourself out.**

## How banning works

Each rule counts matching events per IP address. The default is 5 failed attempts
within 120 seconds, which gives a 1 hour ban. The third ban of the same address
is permanent. The bans are written to firewall rules named `BanWarden-001`,
`BanWarden-002`, ... with up to 400 addresses each.

## Differences from the original EvlWatcher

- One exe, no .NET, no installer (a Store package is optional).
- No graphical console. Use the commands above.
- Bans and strike counts survive a restart, and stay in the firewall while the service is stopped.
- The ban list is split over several firewall rules, so a long list cannot break banning.
- A log that cannot be read no longer stops the other rules.
- A manual unban is done with `banwarden.exe unban`, the `Banlist` in `config.xml` is only imported.
- Rule regexes use Go syntax (RE2). Lookahead, lookbehind and backreferences are not supported. A rule with an unsupported regex is skipped and reported in the log.

## If the service does not start

Look at `banwarden.log` in the data folder. A `config.xml` that is not valid
XML stops the service at start (exit code 1, shown by `sc query BanWarden`).
Windows restarts the service after 1 minute, and again every 5 minutes, so it
starts again on its own once the file is fixed.

## Build

```
make build       # exes for x64 and arm64 into bin/
make installers  # EXE installer and MSI into dist/ (Linux only; needs nsis and wixl)
make test        # gofmt check, vet and unit tests
make kill        # stop BanWarden processes and builds started from this folder
make clean       # kill, then remove bin/ and dist/
```

`make installers` runs `packaging/installer/build.sh`.

On Windows, in a terminal started as Administrator, the integration tests
use the real firewall and event log (they create and remove their own test
rules):

```
set BANWARDEN_INTEGRATION=1
go test -v -run Integration .
```

CI runs on our own self-hosted runners, see `.github/workflows/ci.yml`. Every
push to `main` runs the unit tests and builds the Windows files on the Linux
runner. The Windows part is started by hand and uses the real firewall, event
log and service on the Windows runner (install, ban, unban, uninstall):

```
gh workflow run ci.yml --ref main                 # build + Windows tests + installer tests
gh workflow run ci.yml --ref main -f msix=true    # also build the MSIX packages
```

The default rules in `core/config.xml` come from EvlWatcher (MIT licence, see `LICENSE-EvlWatcher`).
