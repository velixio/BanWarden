# BanWarden behind nginx

Use this if you want to open the BanWarden web UI from other computers under
a normal address such as `https://banwarden.example.com`, with a certificate
that browsers trust. Without nginx, remote viewing still works: BanWarden
then serves HTTPS itself on port 7879 with its own certificate, and the
browser warns once.

The file has no comments; everything about it is explained here.

You need: a Linux server with nginx 1.29.7 or newer (the file was written
for 1.31), a DNS name that points to it, ports 80 and 443 open, and
BanWarden installed on the same server.

The file relies on what nginx does by itself since 1.29.7: HTTP/1.1 and
kept-open connections to BanWarden, and TLS 1.2 and 1.3 only. On an older
nginx add `keepalive 4;` to the `upstream` block and
`proxy_http_version 1.1;` to the second `server` block.

## File

There is one file, `banwarden.conf`. It goes to
`/etc/nginx/conf.d/banwarden.conf`.

## Steps

1. **Set up the login.** Behind nginx the page is reachable by everybody who
   knows the name, so use the login with password and authenticator app
   instead of one-time links:

   ```
   sudo banwarden admin setup
   ```

2. **Tell BanWarden about the proxy.** In `/var/lib/banwarden/config.xml`,
   in the `Global` section:

   ```xml
   <RemotePort>7879</RemotePort>
   <RemoteProxy>true</RemoteProxy>
   ```

   BanWarden reloads the file within a minute. With `RemoteProxy` on, port
   7879 listens on `127.0.0.1` only, so it cannot be reached from outside
   any more, and BanWarden takes the address of the visitor from nginx.
   Do not open port 7879 in the firewall; close it if you opened it before
   (`sudo ufw delete allow 7879/tcp`).

3. **Get a certificate.** For example with certbot, before nginx uses port 80
   for this name:

   ```
   sudo certbot certonly --webroot -w /var/www/html -d banwarden.example.com
   ```

   (`--standalone` instead of `--webroot …` if nginx is not running yet.)

4. **Install the file:** copy `banwarden.conf` to `/etc/nginx/conf.d/`,
   replace `banwarden.example.com` in it (4 places), then:

   ```
   sudo nginx -t && sudo systemctl reload nginx
   ```

5. Open `https://banwarden.example.com` and sign in.

## nginx on another computer

If nginx runs on another computer than BanWarden, the address of the nginx
computer is a setting of that one installation, so it goes in the `.env` file
of BanWarden's data folder (`/var/lib/banwarden/.env` on Linux), not in the
code or the shared `config.xml`:

```
BANWARDEN_REMOTE_PORT=7879
BANWARDEN_REMOTE_PROXY=<address of the nginx computer>
```

Port 7879 then listens on all addresses, but answers only that computer.
[`../.env.example`](../.env.example) lists every name.

- In `banwarden.conf`, point the `upstream` block at BanWarden:
  `server <address of the BanWarden computer>:7879;`
- If a firewall runs on the BanWarden computer, open 7879 for the nginx
  computer only:
  `sudo ufw allow from <address of the nginx computer> to any port 7879 proto tcp`

## Optional: only your own addresses

To let only certain addresses reach the page at all, add inside the second
`server { }` block:

```nginx
allow 203.0.113.5;
deny  all;
```

## What must not be changed

- **No `proxy_set_header` inside a `location`**: nginx would then drop the
  four headers set in the `server` block for that location.

- **`proxy_set_header Host $host`**: BanWarden compares the name with the
  page's origin. With another value the page loads but stays on
  "Service not reachable".
- **`proxy_set_header X-Real-IP $remote_addr`**: without it every visitor
  looks like `127.0.0.1`. `<RemoteAllow>` then lets nobody in, and five wrong
  sign-ins by anybody lock everybody out for ten minutes.
- **`proxy_pass https://…`** (not `http://`): the remote port only speaks
  HTTPS, and the sign-in cookie is only set over it.
- **`<RemoteProxy>true</RemoteProxy>` only together with a proxy.** With it
  on, BanWarden believes the `X-Real-IP` header.

If nginx itself is behind another proxy or a load balancer, `$remote_addr`
is that proxy. Set up nginx's `real_ip` module (`set_real_ip_from`,
`real_ip_header`) so that `$remote_addr` is the visitor again.

## The port for machines (7880) stays direct

If this computer is a BanWarden server that other machines join
(`banwarden server on`), those machines connect to port 7880 and check the
key of BanWarden's own certificate. They refuse any other certificate, also
the one nginx would show. So do not put port 7880 behind this configuration:
open it directly in the firewall (`sudo ufw allow 7880/tcp`).

If everything has to go through nginx, pass the port through untouched with
the `stream` module (in `nginx.conf`, outside `http { }`):

```nginx
stream {
    server {
        listen 7880;
        proxy_pass 127.0.0.1:7881;   # and <ServerPort>7881</ServerPort> in config.xml
    }
}
```

BanWarden then sees every machine as `127.0.0.1`. An address that sends
wrong join codes can then not be banned, and five wrong codes within ten
minutes stop every machine from joining or reconnecting for that time. Use
the direct port if you can.

If the machines reach the server under a name (through such a pass-through or
a port forward), tell BanWarden, so the join commands use it. In `.env`:

```
BANWARDEN_SERVER_ADDRESS=banwarden.example.com
```

## Not tested

The file was written from the nginx documentation and change list, without
an nginx at hand: run `sudo nginx -t` after you install it. BanWarden's side (the `RemoteProxy` setting, sign-in, the live
connection and the visitor's address through a reverse proxy) is covered by
the test `TestBehindProxy`.
