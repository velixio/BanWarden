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

Without an admin login the page has **no login**. It is reachable from the
computer itself only, but there every user and every program can open it
and ban or unban. On a computer that other people log in to, set up the
admin login (next section), or turn the page off with `<WebPort>0</WebPort>`
in `config.xml` (and restart the service).

## Admin login

The admin login protects the web UI with a password and a code of an
authenticator app on your phone (two-factor authentication: Google
Authenticator, Microsoft Authenticator, Aegis, 1Password and others).

**Set it up in the web UI**: open **Account** and choose *Set up the admin
login* (a server without a login shows this page by itself). You type a
username and a password twice (at least 12 characters), scan the QR code with the app, or
type the key shown under it, enter a code of the app to check that it works,
and get 8 recovery codes. Write them down: each one works once instead of a
code, for example when the phone is lost. They are not shown again.

Whoever sets it up becomes the admin, so the page asks for a **setup code**
on the remote port and on a server. It proves that the server is yours.
Make one on the computer; it works for one hour:

```
sudo banwarden admin code
```

The local page of a computer that is not a server asks for no setup code.

The same can be done in a terminal with `banwarden admin setup`. Later, the
**Account** page changes the password, moves to a new app (a new QR code)
and makes new recovery codes. Each change asks for the current password.

From then on the local page and the remote viewing port both show a sign-in
page, and one-time links are not used any more. **A server (see below)
needs the admin login**: until it is set up, its web UI shows only the setup
page. The machines that connect to it are not affected.

- **Signing in has two steps**: the username and the password first, and
  only when both are right the code of the app. A wrong first step never
  says whether the username or the password was wrong. The username is
  `admin` unless you chose another one at the setup; change it on the
  **Account** page. An account made by an older version has the username
  `admin`.
- A session lasts at most 12 hours, and ends after 60 minutes without use.
  An open page counts as use. With **Remember me** ticked at the sign-in,
  the session of that browser lasts 30 days and does not end for not being
  used; changes that need a fresh code still ask for one. **Sign out** is at the bottom of the side bar;
  **Everywhere** ends every session on every computer.
- Creating a join command, removing a machine, turning the server on or off
  and signing out everywhere ask for a fresh code of the app (one entered
  within the last 5 minutes; the code of the sign-in counts).
- A code works once.
- **Guessing is banned.** An address with 5 wrong sign-ins or codes within
  10 minutes is banned (this computer itself is only refused for a while).
  More than 20 wrong sign-ins from all addresses together within 10 minutes
  stop all sign-ins for 5 minutes; open sessions keep working.
- Signing in and out, wrong sign-ins and every change made by a signed-in
  session or sent to another machine are written to the log, with the
  address.
- `admin.json` holds a slow hash of the password (PBKDF2-SHA256), the key of
  the app and hashes of the recovery codes. Only administrators can read it.

| Command | What it does |
| --- | --- |
| `banwarden admin` | Shows whether the login is set up, whether the web UI needs it, and the open sessions |
| `banwarden admin setup` | Sets up the login, or replaces it (this ends all sessions) |
| `banwarden admin code` | Prints a setup code for setting up the login in the web UI |
| `banwarden admin password` | Changes the password (asks the old one and a code) |
| `banwarden admin reset-2fa` | New key for the app and new recovery codes (asks the password) |
| `banwarden admin signout` | Ends all sessions |
| `banwarden admin remove` | Removes the login (asks the password and a code). Not possible while this computer is a server |

Whoever can change the files in the data folder can replace `admin.json`, so
these commands need administrator rights and nothing more.

**Development mode.** For testing a server without the login, set
`<DevMode>true</DevMode>` in `config.xml`. The page then shows a red warning
and the log says it at every start. Never use it on a real server. It has
no effect once an admin login exists.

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
- **A link instead of a password**, as long as there is no admin login. A
  link holds a long random secret, works once and must be opened within 15
  minutes. The browser then has a session for 12 hours. `banwarden link
  revoke` ends all links and sessions, `banwarden remote off` too. With the
  admin login, the remote port asks for it instead, and links are not used.
- **View only.** A link session can look but not ban, unban or change the
  whitelist. `<RemoteChanges>true</RemoteChanges>` in `config.xml` allows changes.
  A signed-in session (admin login) can do everything.
- **Optional address list.** With a fixed address, set
  `<RemoteAllow>203.0.113.5;</RemoteAllow>` and nobody else can connect.
- **Guessing is banned.** An address that sends 5 wrong links within 10
  minutes is banned permanently. An expired link of your own does not count.
- Only hashes of the secrets are stored in the data folder.
- A remote session can never make links or turn remote viewing on or off,
  so a session cannot keep itself alive.
- Without an admin login the local web UI has no login, so everybody who can
  use a browser on the server can make a link there. On a server with
  several user accounts set up the admin login.

To use a normal address with a certificate that browsers trust, put nginx in
front: `deploy/nginx` has the configuration and the steps
(`<RemoteProxy>true</RemoteProxy>`).

The safest way stays a tunnel or VPN, which needs none of this:
`ssh -L 7878:127.0.0.1:7878 your-server`.

## Several machines: one server

With several machines, make one of them the **server**. Every other machine
connects out to it over one encrypted connection, so only the server opens a
port. The web UI of the server then has a **Machines** section that lists all
machines, and a switch at the top of the side bar shows the Overview, Bans,
Activity, Whitelist, Rules and Log of any of them. It is off until you turn
it on. On the server:

```
banwarden server invite
```

If the server is off it asks whether to turn it on (HTTPS on port 7880,
`--yes` skips the question), then prints a command like this, which you run
on the other machine:

```
sudo banwarden join https://203.0.113.5:7880 3q2-...xY.9f86d081884c7d65...
```

The same can be done in the **Machines** section of the local web UI: turn
it on, create a join command, copy it. Open the port in the firewall of the
server (Linux: `sudo ufw allow 7880/tcp`) and of your provider.

- **Each machine decides what the server may do there**, with
  `<ServerChanges>` in its own `config.xml`: `none` (only look), `ban` (the
  default: add bans, nothing else) or `all` (also unban and change the
  whitelist). The web UI of the server hides what a machine does not allow.
- **Every machine keeps working on its own** when the server cannot be
  reached. It connects again by itself (after 1 second, then waiting
  longer, up to a minute); the server shows it as offline with its last
  known state.
- **The web UI of the server needs the admin login** (`banwarden admin
  setup`, see above). `server on` and `server invite` offer to set it up.
- **The join code works once and for 15 minutes.** It also holds the
  SHA-256 of the public key of the server's certificate, so the machine
  talks to this server only, and nobody can listen in between. The machine then gets a
  long random token; the server stores only hashes of codes and tokens.
- **Guessing is banned.** An address that sends 5 wrong codes or tokens
  within 10 minutes is banned on the server.
- The server port serves only the machine connections, never the web UI.
- Turning the server on or off, making join commands and removing machines
  need the local page or a signed-in session, and a fresh code of the app.
- Bans are not shared between machines: the server shows them and sends the
  commands you give.

**Through a reverse proxy.** With nginx in front of remote viewing
(`deploy/nginx`), the machines can use the same address and port 443, and
port 7880 stays closed: set `<ServerAddress>https://your.name</ServerAddress>`
(or `BANWARDEN_SERVER_ADDRESS` in `.env`). The join command then names that
address, and the machine checks the certificate of the proxy like a browser
does, instead of the key of the server.

**A new machine in one line.** Behind such a proxy, and with a release
published on the server (`banwarden update publish`, see Updates), the join
command comes with a second form for a machine that has no BanWarden yet. It
downloads the program from the server, checks it against the list of the
release, installs and starts the service and joins:

```
curl -fsSL https://your.name/install.sh | sudo sh -s -- <join code>
```

On Windows, in PowerShell opened as Administrator:

```
& ([scriptblock]::Create((irm https://your.name/install.ps1))) <join code>
```

`banwarden server invite` prints both, and the Machines page shows them
under the join command. Nothing is built and no package is needed. The
script trusts the HTTPS certificate of that address.

`banwarden server` shows whether the server is on and how many machines are
online, `server list` lists them, `server remove <name>` removes one (it
disconnects within a check and needs a new join command to come back),
`server off` closes the port and keeps the list. On a machine,
`banwarden leave` disconnects it from its server, and `banwarden status`
shows the server it joined.

The certificate of the server lasts 800 days. When fewer than 30 days are
left it is renewed with the same key, so the machines stay connected. Only
if `remote-cert.pem` is deleted or replaced does the server get a new key;
the machines then refuse it, and you join them again with a new code.

## Commands

On Linux and macOS the program is called `banwarden`, and commands that
change something need `sudo`.

| Command | What it does |
| --- | --- |
| `banwarden.exe ui` | Opens the web UI in the browser |
| `banwarden.exe update` | Installs the newest version and restarts the service. `update check` only looks; on a server, `update publish <folder>` offers a release to its machines |
| `banwarden.exe remote` | Shows whether remote viewing is on. `remote on [port]` and `remote off` change it |
| `banwarden.exe link` | Makes a one-time link for remote viewing. `link revoke` ends all links and sessions |
| `banwarden.exe server` | Shows whether this computer is a server for other machines. `server on [port]`, `server off`, `server invite [address]`, `server list`, `server remove <name>` |
| `banwarden.exe join <address> <code>` | Connects this machine to a server; the server prints the whole command |
| `banwarden.exe leave` | Disconnects this machine from its server |
| `banwarden.exe admin` | Shows the admin login of the web UI. `admin setup`, `admin password`, `admin reset-2fa`, `admin signout`, `admin remove` |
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
| `admin.json` | The admin login: password hash, key of the authenticator app, hashes of the recovery codes |
| `remote-cert.pem` | The self-made certificate of remote viewing and of the server port, with its private key |
| `remote-sessions.json`, `remote-links.json` | Hashes of the session cookies and of the one-time links |
| `machines.json` | On a server: the machines that joined, hashes of their tokens and of join codes. Written by the service |
| `fleet-requests.txt` | On a server: join codes and removals of the command line, waiting for the service |
| `server-link.json` | On a machine that joined a server: its address, the key pin of the server and its token. Keep it private: the token lets anybody connect as this machine |

`admin.json`, `server-link.json`, `machines.json`, `remote-cert.pem`,
`remote-sessions.json` and `remote-links.json` are readable by
administrators only: root on Linux and macOS, Administrators and SYSTEM on
Windows.

The whitelist accepts wildcards (`192.168.*`), single addresses and ranges
(`10.0.0.0/8`). Change it in the web UI, with `banwarden whitelist add`, or
in `config.xml` (entries separated by `;`). An address that is banned when
you whitelist it is unbanned. **Add your own public IP address
before you install on a remote server, so that you cannot lock yourself out.**

## Updates

`banwarden update` installs the newest version and restarts the service. A
machine takes it from the server it joined; a server, or a computer on its
own, from the address in `<UpdateURL>` or from the one you give:

```
sudo banwarden update                              # from the joined server or <UpdateURL>
sudo banwarden update https://your.name/update     # from a web address
sudo banwarden update check                        # only look
```

**Automatic.** Once a release with a higher version is published on a
server (below), the server installs it on itself within one check, and
tells every connected machine with a lower version over its connection that the release is there. The
machine then downloads it from the server, checks the signature and
installs it by itself. A machine that connects later is told when it
connects. A machine whose `<ServerChanges>` is `none` is not told and does
not update itself; update it with `sudo banwarden update`.

The **Machines** page also shows an **Update** button next to every machine
(and the server itself) that runs an older program, to update it right away;
a rebuild of the same version is only installed this way. So raise the
version for every release that should reach the machines by itself.
Updates need no authenticator code: only a signed release, never an older
version, can be installed.

**Offering a release.** Copy the release folder to the server and run:

```
sudo banwarden update publish <folder>
```

The server then serves it to its machines on the machine port and, with
remote viewing on, under `/update/` of the remote address.

**Updates are signed.** A release is a folder with the program for every
system, a list with their SHA-256 (`manifest.json`) and a signature of the
list (`manifest.sig`, Ed25519). The key that checks it is built into the
program (`cmd/banwarden/update.pub`). A program that was not signed with the
matching key is never installed, wherever it comes from, and neither is an
older version. So a broken-into server or web address cannot hand out
anything but real releases.

Making releases: `make release` builds all systems into `dist/update` and
signs them with the key in `~/.config/banwarden/update-key` (`UPDATE_KEY=...`
for another place). Keep that file secret and keep a copy: without it no
installed BanWarden accepts your updates any more. A new pair is made with
`banwarden update keygen <file>`, which prints the public half for
`update.pub`. Raise `version` in `cmd/banwarden/main.go` for every release.

A version installed from a `.deb` is replaced in place (`/usr/bin/banwarden`);
the package manager still shows the old version number. A version from the
Microsoft Store is updated by the Store.

## Settings in a .env file

Settings that belong to one computer (a port, the address of a proxy) can go
in a file named `.env` in the data folder, next to `config.xml`. A value there
replaces the same setting in `config.xml`:

```
BANWARDEN_REMOTE_PORT=7879
BANWARDEN_REMOTE_PROXY=10.0.0.9
```

Names: `BANWARDEN_CHECK_INTERVAL`, `BANWARDEN_WEB_PORT`,
`BANWARDEN_REMOTE_PORT`, `BANWARDEN_REMOTE_ALLOW`, `BANWARDEN_REMOTE_CHANGES`,
`BANWARDEN_REMOTE_PROXY`, `BANWARDEN_SERVER_PORT`, `BANWARDEN_SERVER_ADDRESS`,
`BANWARDEN_SERVER_CHANGES`,
`BANWARDEN_DEV_MODE`, `BANWARDEN_UPDATE_URL`. `deploy/.env.example` explains each. The service reads a
change at its next check. A setting that is in `.env` cannot be changed with a
command or in the web UI (`banwarden remote off` says so): change the file.
Only the file is read, not the environment of the shell.

## How banning works

Each rule counts matching events per IP address. The default is 5 failed attempts
within 120 seconds, which gives a 1 hour ban. The third ban of the same address
is permanent.

Earlier bans count forever by default, also when years lie between them. To
change that, set `<StrikeExpiryDays>` in the `Global` part of `config.xml`:
with `90`, an address that gets no new ban for 90 days after its last
temporary ban ended starts again at zero. Permanent bans stay. `0` means
never. For bans from before the update to a version with this setting, the
days start when you turn it on.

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
go test -v -run Integration ./cmd/banwarden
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
