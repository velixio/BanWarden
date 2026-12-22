# Security

## Supported version

Only the newest version of BanWarden is supported. Please check that the
problem is still there in the newest version before you report it.
`banwarden version` prints the version you have.

## Report a problem

Please do not report security problems in public issues, pull requests or
discussions. Report them privately on GitHub:

1. Open the [Security tab](https://github.com/velixio/BanWarden/security) of
   the repository.
2. Choose **Report a vulnerability** and fill in the form.

A report sent this way is not public.

## What to include

- The version of BanWarden, the operating system, and how it was installed.
- What an attacker can do, and what access they need for it.
- The steps to reproduce it, with a small example if you have one.
- The settings in `config.xml` or `.env` and the log lines that matter.

Remove passwords, tokens, keys and real IP addresses first. Do not attach
`admin.json`, `server-link.json` or `remote-cert.pem`: they hold secrets.
