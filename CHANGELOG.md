# Changelog

What changed for people who use BanWarden, newest version first.

## Unreleased

- BanWarden has a licence (MIT, see `LICENSE`) and a page that says how to
  report security problems (`SECURITY.md`).

## 1.0.0

The first version, a rewrite of the discontinued EvlWatcher in Go.

- **Windows, Linux and macOS.** Watches failed logins (on Windows RDP, SMB,
  OpenSSH, SQL Server and others, on Linux and macOS SSH) and blocks the
  attacking addresses in the firewall of the system.
- **Bans.** By default 5 failed attempts within 120 seconds give a ban of
  1 hour, and the third ban of the same address is permanent. Slow attacks
  are banned too: 10 failed attempts within one hour. Bans survive a restart.
- **EvlWatcher settings.** Uses the same `config.xml` rule format, so old
  rules, whitelist and permanent bans can be kept. Rules with lookahead,
  lookbehind or backreferences are not supported.
- **Installation.** Setup exe and MSI for Windows, `.deb` packages for Linux
  and a zip for macOS, or the program alone.
- **Web UI** on the computer itself: bans, failed logins, whitelist, rules
  and log, live and with light and dark colours.
- **Admin login** for the web UI, with a password and a code of an
  authenticator app.
- **Remote viewing** of the web UI over HTTPS. Off until you turn it on.
- **Several machines** in the web UI of one server. Each machine decides what
  the server may do there. Off until you turn it on.
- **Signed updates** with `banwarden update`. Machines that joined a server
  get new versions from it by themselves, unless their `<ServerChanges>` is
  `none`.
