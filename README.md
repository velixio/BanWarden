# BanWarden

A fail2ban written in Go, for Windows first, and also for Linux and macOS.
It reads the log for failed logins and blocks the attacking IP addresses in
the firewall of the system.

| System | Logins watched | Log | Firewall | Service |
| --- | --- | --- | --- | --- |
| Windows | RDP, SMB, OpenSSH, SQL Server, MariaDB, Exchange SMTP, VPN, RD Web | Event log | Windows Firewall | Windows service |
| Linux | SSH | systemd journal, or a log file | nftables | systemd |
| macOS | SSH (Remote Login) | Unified log | pf | launchd |

It is a rewrite of the discontinued [EvlWatcher](https://github.com/devnulli/EvlWatcher)
and uses the same `config.xml` rule format and the same default rules.

## Install on Windows

**Double-click `banwarden.exe`:** Windows asks for permission, then the
service is installed and started and the web UI opens. The exe stays where it is, so put it in a
folder that stays first.

**With an installer** (64-bit Windows): run `BanWarden-<version>-x64-setup.exe`
or `BanWarden-<version>-x64.msi`. It installs into `C:\Program Files\BanWarden`
and starts the service. See `packaging/installer` for silent installation.

**Without an installer:**

1. Copy `banwarden.exe` into a folder that stays, for example `C:\Program Files\BanWarden\`.
2. Open a terminal in that folder. It does not have to be an Administrator
   terminal: commands that need the rights show the Windows permission
   prompt themselves and print their result in the same terminal.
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

## Install on Linux

Double-click `banwarden_<version>_amd64.deb` (or `_arm64`), or:

```
sudo apt install ./banwarden_1.0.0_amd64.deb
```

This installs `/usr/bin/banwarden` and starts the service. It needs systemd
and nftables. On other distributions copy `banwarden-linux-amd64` to
`/usr/local/bin/banwarden` and run `sudo banwarden install`.

`sudo apt remove banwarden` removes the service and the bans, `purge` also
the data folder `/var/lib/banwarden`.

## Install on macOS

Unzip `BanWarden-<version>-macos.zip` and double-click
**Install BanWarden.command**. It asks for your password, copies the program
to `/usr/local/bin/banwarden` and starts the service. The program is not
signed by Apple, so the first time you may have to right-click the file and
choose **Open**. **Uninstall BanWarden.command** removes it again.

BanWarden turns the pf firewall on if it is off. The data folder is
`/Library/Application Support/BanWarden`.

## Web UI

The service has a web page that fills the browser window like an app. It
is live: the service sends every change to the open page (WebSocket), the
page does not ask on a timer. A switch in the side bar sets light or dark
colours (Auto follows the computer). It has these sections:

- **Overview**: how many addresses are blocked, the failed logins per
  minute of the last hour as a chart, the login types, the most active
  addresses and the latest events.
- **Bans**: temporary and permanent bans, ban and unban an address.
- **Activity**: the failed login attempts of the last 24 hours per address
  and type (Remote Desktop, SMB, SSH, SQL Server, ...), also for addresses
  that are not banned yet, with buttons to ban or whitelist them. The list
  is kept in memory and starts empty when the service starts.
- **Whitelist**: add and remove entries.
- **Rules** and **Log**: read-only. Open it with:

```
banwarden ui
```

or go to `http://127.0.0.1:7878` in a browser on the same computer (on
Windows the installer also adds a Start menu entry). From another computer,
forward the port first: `ssh -L 7878:127.0.0.1:7878 your-server`.

The page has **no login**. It is reachable from the computer itself only,
but there every user and every program can open it and ban or unban. On a
computer that other people log in to, turn it off with
`<WebPort>0</WebPort>` in `config.xml` (and restart the service), or change
the port there.

## Remote viewing

The web UI can also be opened from another computer. This is **off** until
you turn it on. One command does it all:

```
banwarden link
```

If remote viewing is off it asks whether to turn it on (HTTPS on port 7879),
then prints a link to open in your browser. `banwarden link --yes` skips the
question, `banwarden remote on <port>` chooses another port. The same can be
done on the **Remote** page of the local web UI: turn it on, create a link,
copy it.

Open the port in the firewall of the server (Linux: `sudo ufw allow 7879/tcp`)
and of your provider. No static IP address is needed.

How it is kept safe:

- **Always HTTPS.** BanWarden makes the certificate itself, so the
  connection is encrypted, but the browser cannot verify who made it and
  warns once. `banwarden link` prints the fingerprint of the certificate; compare it with
  the one the browser shows to be sure it is your server.
- **No password.** A link holds a long random secret, works once and must
  be opened within 15 minutes. The browser then has a session for 12 hours.
  `banwarden link revoke` ends all links and sessions, `banwarden remote off` too.
- **View only.** A remote session can look but not ban, unban or change the
  whitelist. `<RemoteChanges>true</RemoteChanges>` in `config.xml` allows changes.
- **Optional address list.** With a fixed address, set
  `<RemoteAllow>203.0.113.5;</RemoteAllow>` and nobody else can connect.
- **Guessing is banned.** An address that sends 5 wrong links within 10
  minutes is banned permanently. An expired link of your own does not count.
- Only hashes of the secrets are stored in the data folder.
- A remote session can never make links or turn remote viewing on or off,
  so a session cannot keep itself alive.
- The local web UI has no login, so everybody who can use a browser on the
  server can make a link there. On a server with several user accounts turn
  the local page off (`<WebPort>0</WebPort>`) and use `banwarden link`.

The safest way stays a tunnel or VPN, which needs none of this:
`ssh -L 7878:127.0.0.1:7878 your-server`.

## Commands

On Linux and macOS the program is called `banwarden`, and commands that
change something need `sudo`.

| Command | What it does |
| --- | --- |
| `banwarden.exe ui` | Opens the web UI in the browser |
| `banwarden.exe remote` | Shows whether remote viewing is on. `remote on [port]` and `remote off` change it |
| `banwarden.exe link` | Makes a one-time link for remote viewing. `link revoke` ends all links and sessions |
| `banwarden.exe status` | Service state, data folder and all banned addresses |
| `banwarden.exe scan [minutes]` | Shows what every rule finds in the logs. Changes nothing |
| `banwarden.exe ban <ip>` | Bans an address permanently |
| `banwarden.exe unban <ip>` | Removes an address from all ban lists |
| `banwarden.exe whitelist` | Shows the whitelist. `whitelist add <entry>` and `whitelist remove <entry>` change it |
| `banwarden.exe start` / `stop` | Starts or stops the service |
| `banwarden.exe uninstall` | Removes the service and its firewall rules |
| `banwarden.exe run` | Runs in the terminal window instead of as a service |

`ban` and `unban` are applied by the running service at its next check.
`install` on a computer where BanWarden is already installed updates it: the
service is restarted with the exe you ran, bans and settings are kept.

## Files

All files are in the data folder: `/var/lib/banwarden` on Linux,
`/Library/Application Support/BanWarden` on macOS. On Windows that is the folder of `banwarden.exe`. If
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

The whitelist accepts wildcards (`192.168.*`), single addresses and ranges
(`10.0.0.0/8`). Change it in the web UI, with `banwarden whitelist add`, or
in `config.xml` (entries separated by `;`). An address that is banned when
you whitelist it is unbanned. **Add your own public IP address
before you install on a remote server, so that you cannot lock yourself out.**

## How banning works

Each rule counts matching events per IP address. The default is 5 failed attempts
within 120 seconds, which gives a 1 hour ban. The third ban of the same address
is permanent.

Many attacks stay below that on purpose: hundreds of addresses take turns
and each one tries only once every minute or two. For these there is a
second, slow limit: 10 failed attempts within one hour also give a ban.
Change it with `<SlowTriggerCount>` and `<SlowEventAge>` in the `Global`
part of `config.xml` (0 turns it off); a rule can have its own
`<SlowTriggerCount>`. The two `RdpCore131` rules have no slow limit, because
they also count successful Remote Desktop connections.

- Windows: the bans are written to firewall rules named `BanWarden-001`,
  `BanWarden-002`, ... with up to 400 addresses each.
- Linux: the nftables table `inet banwarden` (`sudo nft list table inet banwarden`).
- macOS: the pf anchor `com.apple/banwarden` (`sudo pfctl -a com.apple/banwarden -t banwarden -T show`).

On Linux and macOS the rules in `config.xml` name a program in the system
log (`<EventPath>sshd,sshd-session</EventPath>`) or a log file
(`<EventPath>/var/log/auth.log</EventPath>`), and the regex is matched
against each log line.

## Differences from the original EvlWatcher

- One exe, no .NET. Installers and a Store package are optional.
- A web UI instead of the graphical console.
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
make build       # programs for Windows, Linux and macOS (x64 and arm64) into bin/
make install     # install or update BanWarden on this computer and restart its service
make installers  # Windows setup exe and MSI, .deb packages and the macOS zip into dist/
                 # (Linux only; needs nsis, wixl, dpkg-deb and zip)
make test        # gofmt check, vet and unit tests
make kill        # stop BanWarden processes and builds started from this folder
make clean       # kill, then remove bin/ and dist/
```

`make installers` runs `packaging/installer/build.sh`,
`packaging/linux/build-deb.sh` and `packaging/macos/build-zip.sh`.

On Windows, in a terminal started as Administrator, the integration tests
use the real firewall and event log (they create and remove their own test
rules):

```
set BANWARDEN_INTEGRATION=1
go test -v -run Integration .
```

CI runs on our own self-hosted runners, see `.github/workflows/ci.yml`. Every
push to `main` runs the unit tests, tests the nftables part in a private
network namespace and builds the files for all three systems on the Linux
runner. Nothing is tested on macOS. The Windows part is started by hand and uses the real firewall, event
log and service on the Windows runner (install, ban, unban, uninstall):

```
gh workflow run ci.yml --ref main                 # build + Windows tests + installer tests
gh workflow run ci.yml --ref main -f msix=true    # also build the MSIX packages
```

The default Windows rules in `core/config.xml` come from EvlWatcher (MIT licence, see `LICENSE-EvlWatcher`).
