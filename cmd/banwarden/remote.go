package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"banwarden/core"
)

// Remote viewing: the web UI for other computers. It is off unless
// <RemotePort> is set, and it is a second, separate door:
//
//   - always HTTPS, with a certificate that BanWarden makes itself. Browsers
//     cannot verify who made it and warn once, but the connection is
//     encrypted; "banwarden link" prints the fingerprint to compare.
//   - no passwords. "banwarden link" makes a link with a long random secret
//     that works once and for a short time. Opening it gives the browser a
//     session cookie; the secret is then worthless.
//   - only hashes of the secrets are stored, so reading the files in the
//     data folder does not let anybody in.
//   - an address that guesses links is banned like any other attacker.
//   - a session can only look, unless <RemoteChanges> is true.

const (
	remoteCertFile     = "remote-cert.pem" // certificate and private key
	remoteLinksFile    = "remote-links.json"
	remoteSessionsFile = "remote-sessions.json"
	remoteCookie       = "bw_session"

	linkLifetime    = 15 * time.Minute
	sessionLifetime = 12 * time.Hour
	certLifetime    = 800 * 24 * time.Hour // browsers refuse longer ones
	guessLimit      = 5                    // wrong links from one address ...
	guessWindow     = 10 * time.Minute     // ... within this time give a ban
	defaultRemote   = 7879
)

// ---- certificate

// certRenewBefore: a certificate with less time left is made new, with the
// same key.
const certRenewBefore = 30 * 24 * time.Hour

// ensureCert loads the certificate of the remote port and the server port,
// and makes one if there is none or it is about to end. It returns the
// SHA-256 fingerprint that browsers show in the certificate details.
//
// A renewed certificate keeps the private key. Machines that joined this
// server check the key (keyPin), not the certificate, so they stay
// connected across a renewal.
func ensureCert(dir string) (tls.Certificate, string, error) {
	path := filepath.Join(dir, remoteCertFile)
	for try := 0; try < 2; try++ {
		var key *ecdsa.PrivateKey
		if data, err := os.ReadFile(path); err == nil {
			if cert, err := tls.X509KeyPair(data, data); err == nil {
				if time.Until(cert.Leaf.NotAfter) > certRenewBefore {
					return cert, fingerprint(cert.Certificate[0]), nil
				}
				key, _ = cert.PrivateKey.(*ecdsa.PrivateKey)
			} else {
				key = keyFromPEM(data) // the certificate part is damaged, the key may be fine
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return tls.Certificate{}, "", err
		}
		if key != nil {
			// renewal: the same key, so the file is simply replaced. If the
			// service and the command line both do it, both certificates
			// have this key and either one is fine.
			data, err := newCert(key, time.Now())
			if err == nil {
				err = writeSecretFile(path, data)
			}
			if err != nil {
				return tls.Certificate{}, "", err
			}
			continue
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		data, err := newCert(key, time.Now())
		if err != nil {
			return tls.Certificate{}, "", err
		}
		// A new key: the service and the command line may both arrive
		// here. Link creates the file only if it does not exist, so both
		// end up with the same key. An unusable file is moved aside first.
		if _, err := os.Stat(path); err == nil {
			os.Rename(path, path+".broken")
		}
		tmp := path + ".tmp" + strconv.Itoa(os.Getpid())
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := restrictFile(tmp); err != nil {
			secretWarnOnce.Do(func() { secretLog("cannot limit the access to %s to administrators: %v", remoteCertFile, err) })
		}
		err = os.Link(tmp, path)
		os.Remove(tmp)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return tls.Certificate{}, "", err
		}
	}
	return tls.Certificate{}, "", fmt.Errorf("cannot create %s", path)
}

// keyFromPEM finds the private key in remote-cert.pem, nil if there is none.
func keyFromPEM(data []byte) *ecdsa.PrivateKey {
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			return nil
		}
		if b.Type == "PRIVATE KEY" {
			if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
				if ec, ok := k.(*ecdsa.PrivateKey); ok {
					return ec
				}
			}
		}
	}
}

// keyPin is the SHA-256 of the certificate's public key (its
// SubjectPublicKeyInfo) in hex. It is the part of the join code that
// machines check; it stays the same when the certificate is renewed.
func keyPin(cert tls.Certificate) string {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return ""
		}
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// certGetter serves the certificate and renews it when it is about to end,
// so a service that runs for years never shows browsers an expired one.
func certGetter(dir string, cert tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	current := &cert
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if current.Leaf != nil && time.Until(current.Leaf.NotAfter) < certRenewBefore {
			if c, _, err := ensureCert(dir); err == nil {
				current = &c
			}
		}
		return current, nil
	}
}

// newCert makes a self-signed certificate for the key, valid from now.
func newCert(key *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	return newCertValid(key, now.Add(-time.Hour), now.Add(certLifetime))
}

func newCertValid(key *ecdsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "BanWarden on " + host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	if host != "" {
		tpl.DNSNames = append(tpl.DNSNames, host)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				tpl.IPAddresses = append(tpl.IPAddresses, n.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...), nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// ---- links (written by the command line, read by the service)

type remoteLink struct {
	Hash    string    `json:"hash"` // SHA-256 of the secret
	Expires time.Time `json:"expires"`
}

type remoteLinks struct {
	Revoked time.Time    `json:"revoked,omitzero"` // sessions made before this time are over
	Links   []remoteLink `json:"links"`
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readLinks(dir string) remoteLinks {
	l, _ := loadLinks(dir)
	return l
}

// loadLinks is readLinks for a change: a file that exists but cannot be
// read is an error, so it is not overwritten with an empty list (on
// Windows the error repeats the command as Administrator).
func loadLinks(dir string) (remoteLinks, error) {
	var l remoteLinks
	data, err := os.ReadFile(filepath.Join(dir, remoteLinksFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return l, err
	}
	json.Unmarshal(data, &l)
	return l, nil
}

// newLink stores a new one-time link and returns its secret.
func newLink(dir string, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	l, err := loadLinks(dir)
	if err != nil {
		return "", err
	}
	keep := l.Links[:0]
	for _, k := range l.Links {
		// used and expired links stay a day, so that opening one again
		// says "expired" and is not counted as guessing
		if now.Sub(k.Expires) < 24*time.Hour {
			keep = append(keep, k)
		}
	}
	l.Links = append(keep, remoteLink{Hash: hashSecret(secret), Expires: now.Add(linkLifetime)})
	return secret, writeJSONFile(filepath.Join(dir, remoteLinksFile), l)
}

// revokeLinks ends every link and every session.
func revokeLinks(dir string, now time.Time) error {
	return writeJSONFile(filepath.Join(dir, remoteLinksFile), remoteLinks{Revoked: now, Links: []remoteLink{}})
}

// ---- links: exchanged for a session (remoteAuth, auth.go)

const (
	linkOK      = iota
	linkExpired // known, but used or too old
	linkUnknown // a guess
)

// open exchanges a link secret for a session cookie value.
func (a *remoteAuth) open(secret string, now time.Time) (cookie string, result int) {
	h := hashSecret(secret)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, l := range readLinks(a.dir).Links {
		if l.Hash != h {
			continue
		}
		if _, used := a.Used[h]; used || !now.Before(l.Expires) {
			return "", linkExpired
		}
		cookie, err := newSecret(32)
		if err != nil {
			return "", linkExpired
		}
		a.Used[h] = now
		a.Sessions[hashSecret(cookie)] = remoteSession{Created: now, Expires: now.Add(sessionLifetime)}
		a.save(now)
		return cookie, linkOK
	}
	return "", linkUnknown
}

// valid reports whether a cookie belongs to a link session.
func (a *remoteAuth) valid(cookie string, now time.Time) bool {
	return cookie != "" && a.validHash(hashSecret(cookie), now)
}

func (a *remoteAuth) validHash(h string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.Sessions[h]
	if !ok || s.Admin || !now.Before(s.Expires) {
		return false
	}
	return s.Created.After(readLinks(a.dir).Revoked)
}

// ---- the HTTPS server

type remoteServer struct {
	ui        *webUI // the same pages and sessions (ui.auth) as the local web UI
	allow     *core.Whitelist
	proxy     bool         // behind a reverse proxy, see realAddress
	proxyFrom []netip.Addr // the proxy is one of these other computers
	logf      func(string, ...any)
	srv       *http.Server

	once   sync.Once
	routes http.Handler
}

// remotePage is a small page of its own: a message instead of the web UI.
// It has the colours of the web UI and follows the light or dark setting
// of the computer.
func remotePage(w http.ResponseWriter, code int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>BanWarden</title><link rel="icon" href="data:image/svg+xml,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%%3E%%3Cpath d='M12 2.5 4 5.5v6c0 4.7 3.3 8.6 8 10 4.7-1.4 8-5.3 8-10v-6l-8-3Z' fill='%%23257de0'/%%3E%%3Cpath d='m8.5 12 2.5 2.5 4.5-5' stroke='%%23fff' stroke-width='2' fill='none' stroke-linecap='round' stroke-linejoin='round'/%%3E%%3C/svg%%3E"><style>
:root{--page:#f3f5f9;--card:#fff;--line:#e3e7ee;--text:#131a26;--muted:#5d6b82;--grid:#edf0f5;--accent:#257de0;--shadow:0 1px 2px rgba(16,24,39,.06);color-scheme:light}
@media (prefers-color-scheme:dark){:root{--page:#0b0f17;--card:#141a25;--line:#242d3d;--text:#e8ecf3;--muted:#9aa6ba;--grid:#1e2635;--accent:#338ced;--shadow:none;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--page);color:var(--text);
font:14px/1.55 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",sans-serif;padding:20px}
main{width:100%%;max-width:460px;background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);padding:26px 28px}
.brand{display:flex;align-items:center;gap:10px;font-size:15px;font-weight:650;margin-bottom:18px}.brand svg{width:26px;height:26px}
h1{font-size:19px;margin:0 0 8px;letter-spacing:-.015em;font-weight:650}p{margin:0;color:var(--muted)}a{color:var(--accent);font-weight:600}
code{font-family:ui-monospace,"Cascadia Mono",SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;background:var(--grid);color:var(--text);padding:1px 6px;border-radius:4px;white-space:nowrap}
</style></head><body><main><div class="brand">%s<span>BanWarden</span></div><h1>%s</h1><p>%s</p></main></body></html>`, brandIcon, html.EscapeString(title), text)
}

// brandIcon is the shield of the web UI.
const brandIcon = `<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 2.5 4 5.5v6c0 4.7 3.3 8.6 8 10 4.7-1.4 8-5.3 8-10v-6l-8-3Z" fill="#257de0"/><path d="m8.5 12 2.5 2.5 4.5-5" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`

func (rs *remoteServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rs.once.Do(func() { rs.routes = rs.ui.routes() })
	if rs.proxy {
		// only the proxy may connect, and only it is believed
		peer, ok := clientIP(r)
		if !ok || !(peer.IsLoopback() || slices.Contains(rs.proxyFrom, peer)) {
			http.Error(w, "use the address of the proxy", http.StatusForbidden)
			return
		}
		realAddress(r)
		if r.TLS == nil {
			// The proxy came over plain HTTP. The visitor is on HTTPS at the
			// proxy all the same, and cookies and addresses must say so.
			r.TLS = &tls.ConnectionState{}
		}
	} else if r.TLS == nil {
		http.Error(w, "use https", http.StatusBadRequest)
		return
	}
	ip, ok := clientIP(r)
	if !ok {
		http.Error(w, "bad address", http.StatusBadRequest)
		return
	}
	// Machines of a server may come in here too, through the reverse proxy
	// on the usual HTTPS port. They are not visitors: the allow list is
	// for people, and a machine proves itself with its code or token.
	switch {
	case r.URL.Path == "/join" || r.URL.Path == "/agent":
		if f := rs.ui.fleet; f != nil {
			f.handler().ServeHTTP(w, r)
		} else {
			http.NotFound(w, r)
		}
		return
	case r.URL.Path == "/install.sh" || r.URL.Path == "/install.ps1":
		serveInstall(rs.ui.dir, w, r)
		return
	case strings.HasPrefix(r.URL.Path, "/update/"):
		// signed releases for "banwarden update": public, like a download page
		serveUpdate(rs.ui.dir, w, r)
		return
	}
	// the allow list comes first, also for the sign-in
	if rs.allow != nil && !rs.allow.Contains(ip) {
		http.Error(w, "not allowed from this address", http.StatusForbidden)
		return
	}
	securityHeaders(w)
	w.Header().Set("X-Robots-Tag", "noindex")

	if secret, ok := strings.CutPrefix(r.URL.Path, "/l/"); ok && r.Method == http.MethodGet {
		rs.openLink(w, r, ip, secret)
		return
	}
	rs.ui.gate(w, r, rs.routes)
}

// realAddress is for a remote port behind a reverse proxy: every
// connection then comes from the proxy, and the allow list, the bans for
// wrong logins and the log would all see the proxy instead of the visitor.
// The proxy puts the visitor's address into X-Real-IP. The caller has
// checked that the connection comes from the proxy; nobody else is
// believed, because anybody can send such a header.
func realAddress(r *http.Request) {
	ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP")))
	if err != nil {
		return
	}
	r.RemoteAddr = netip.AddrPortFrom(ip.Unmap().WithZone(""), 0).String()
}

// openLink exchanges a one-time link for a session. With an admin login
// links are not used at all.
func (rs *remoteServer) openLink(w http.ResponseWriter, r *http.Request, ip netip.Addr, secret string) {
	auth := rs.ui.authStore()
	now := auth.now()
	switch m := auth.mode(); {
	case m.locked:
		lockedPage(w)
		return
	case m.required:
		remotePage(w, http.StatusForbidden, "Sign in instead",
			`This server has an admin login, so links are not used. <a href="/">Sign in</a> with the password and a code of your authenticator app.`)
		return
	}
	if auth.guess(ip, now, false) >= guessLimit {
		remotePage(w, http.StatusTooManyRequests, "Too many wrong links", "This address is blocked.")
		return
	}
	cookie, result := auth.open(secret, now)
	switch result {
	case linkOK:
		http.SetCookie(w, &http.Cookie{Name: remoteCookie, Value: cookie, Path: "/", MaxAge: int(sessionLifetime / time.Second),
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		rs.logf("remote viewing: session opened from %s", ip)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case linkExpired:
		remotePage(w, http.StatusGone, "This link no longer works",
			"A link works once and for 15 minutes. Make a new one on the server with <code>"+exeName+" link</code>.")
	default:
		if n := auth.guess(ip, now, true); n == guessLimit {
			rs.logf("remote viewing: %d wrong links from %s, banning it", n, ip)
			if !ip.IsLoopback() {
				appendRequest(rs.ui.dir, "ban", ip)
				if rs.ui.wake != nil {
					rs.ui.wake()
				}
			}
		}
		remotePage(w, http.StatusNotFound, "This link is not valid", "Make one on the server with <code>"+exeName+" link</code>.")
	}
}

// syncRemote starts, restarts or stops remote viewing after config.xml
// was (re)loaded.
func (a *app) syncRemote(ctx context.Context) {
	want := ""
	if a.cfg.RemotePort != 0 {
		want = fmt.Sprint(a.cfg.RemotePort, a.cfg.RemoteAllowEntries, a.cfg.RemoteChanges, a.cfg.RemoteProxy, a.cfg.RemoteProxyFrom)
	}
	if want == a.remoteKey {
		return
	}
	a.remoteKey = want
	if a.remote != nil {
		a.remote.srv.Close()
		a.remote = nil
		a.logf("remote viewing stopped")
	}
	if want == "" {
		return
	}
	cert, print, err := ensureCert(a.dir)
	if err != nil {
		a.logf("remote viewing not started: %v", err)
		return
	}
	listen := ":" + strconv.Itoa(a.cfg.RemotePort)
	if a.cfg.RemoteProxy && len(a.cfg.RemoteProxyFrom) == 0 {
		listen = "127.0.0.1" + listen // only the proxy on this computer can reach it
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		a.logf("remote viewing not started: %v (change <RemotePort> in config.xml)", err)
		return
	}
	rs := &remoteServer{
		ui: &webUI{dir: a.dir, port: a.cfg.RemotePort, wake: a.wakeUp, attempts: a.attempts, done: ctx.Done(), hub: a.hub,
			remote: true, viewOnly: !a.cfg.RemoteChanges, fleet: a.fleet, agent: a.agent, auth: a.auth, logf: a.logf},
		allow: a.cfg.RemoteAllow,
		proxy: a.cfg.RemoteProxy, proxyFrom: a.cfg.RemoteProxyFrom,
		logf: a.logf,
	}
	rs.srv = &http.Server{
		Handler:           rs,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{GetCertificate: certGetter(a.dir, cert), MinVersion: tls.VersionTLS12},
		// HTTP/1.1 only: the live connection (WebSocket) needs it
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	a.remote = rs
	if rs.proxy {
		// the proxy may use https:// or http:// to get here
		conf := rs.srv.TLSConfig.Clone()
		conf.NextProtos = []string{"http/1.1"}
		go rs.srv.Serve(newSniffListener(ln, conf))
	} else {
		go rs.srv.ServeTLS(ln, "", "")
	}
	go func(srv *http.Server) {
		<-ctx.Done()
		srv.Close()
	}(rs.srv)
	mode := "view only"
	if a.cfg.RemoteChanges {
		mode = "changes allowed"
	}
	from := "every address"
	if a.cfg.RemoteAllow != nil {
		from = strings.Join(a.cfg.RemoteAllowEntries, ", ")
	}
	if accountExists(a.dir) {
		a.logf("remote viewing on port %d (HTTPS, admin login, from %s)", a.cfg.RemotePort, from)
	} else {
		a.logf("remote viewing on port %d (HTTPS, %s, from %s), make a link with: %s link", a.cfg.RemotePort, mode, from, exeName)
	}
	a.logf("remote viewing certificate fingerprint (SHA-256): %s", print)
}

// ---- command line

// setRemotePort writes <RemotePort> to config.xml (0 = off). The running
// service reloads the file at its next check.
func setRemotePort(dir string, port int) error {
	if err := envOwned(dir, "RemotePort"); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.xml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		data, err = defaultConfig(), nil
	}
	if err != nil {
		return err
	}
	out, err := core.SetGlobalValue(data, "RemotePort", strconv.Itoa(port))
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if port == 0 {
		return revokeLinks(dir, time.Now())
	}
	return nil
}

// remoteCommand shows or changes whether remote viewing is on.
func remoteCommand(args []string) error {
	dir, err := ensureDataDir()
	if err != nil {
		return err
	}
	action := ""
	if len(args) > 0 {
		action = strings.ToLower(args[0])
	}
	switch action {
	case "on":
		port := defaultRemote
		if len(args) > 1 {
			if port, err = strconv.Atoi(args[1]); err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("%q is not a port number", args[1])
			}
		}
		if err := setRemotePort(dir, port); err != nil {
			return err
		}
		fmt.Printf("Remote viewing is on (HTTPS, port %d).\n\n", port)
		fmt.Printf("1. Open the port in the firewall of this server and of your provider:\n   %s\n", openPortHint(port))
		if accountExists(dir) {
			fmt.Printf("2. Open https://<this server>:%d/ in a browser and sign in with the admin login.\n", port)
		} else {
			fmt.Printf("2. Make a link:\n   %s link\n", exeName)
		}
	case "off":
		if err := setRemotePort(dir, 0); err != nil {
			return err
		}
		fmt.Println("Remote viewing is off. All links and sessions are ended.")
	case "":
		cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if cfg == nil || cfg.RemotePort == 0 {
			fmt.Printf("Remote viewing is off. To turn it on and get a link, run: %s link\n", exeName)
			return nil
		}
		fmt.Printf("Remote viewing is on (HTTPS, port %d).\n", cfg.RemotePort)
		if cfg.RemoteAllow != nil {
			fmt.Println("Only these addresses can connect:", strings.Join(cfg.RemoteAllowEntries, ", "))
		} else {
			fmt.Println("Every address can connect (set <RemoteAllow> in config.xml to limit that).")
		}
		if cfg.RemoteChanges {
			fmt.Println("A remote session can ban, unban and change the whitelist.")
		} else {
			fmt.Println("A remote session can only look (<RemoteChanges> in config.xml).")
		}
		fmt.Printf("Make a link with: %s link\n", exeName)
	default:
		return fmt.Errorf("use: %s remote [on [port] | off]", exeName)
	}
	return nil
}

// askYes asks a yes/no question in the terminal. Without a terminal (a
// script, or the hidden Administrator copy on Windows) the answer is no.
func askYes(question string) bool {
	if st, err := os.Stdin.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	fmt.Print(question + " [Y/n] ")
	answer, _ := readLine()
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "" || answer == "y" || answer == "yes"
}

// waitForPort waits until something listens on a local port.
func waitForPort(port int, wait time.Duration) bool {
	for end := time.Now().Add(wait); ; {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err == nil {
			c.Close()
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// linkCommand prints a new one-time link, or ends all links and sessions.
// If remote viewing is off it offers to turn it on first.
func linkCommand(args []string) error {
	dir, err := ensureDataDir()
	if err != nil {
		return err
	}
	yes, host := false, ""
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-y", "--yes":
			yes = true
		case "revoke":
			if err := revokeLinks(dir, time.Now()); err != nil {
				return err
			}
			fmt.Println("All links and remote sessions are ended.")
			return nil
		default:
			host = a
		}
	}
	if accountExists(dir) {
		p := defaultRemote
		if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil && cfg.RemotePort != 0 {
			p = cfg.RemotePort
		}
		fmt.Println("This computer has an admin login, so one-time links are not used.")
		fmt.Println("Open the remote port in a browser and sign in with the password and a code")
		fmt.Printf("of your authenticator app: https://%s/\n", net.JoinHostPort(ownAddress(), strconv.Itoa(p)))
		fmt.Printf("Turn remote viewing on with: %s remote on [port]. Show the login with: %s admin status\n", exeName, exeName)
		return nil
	}

	cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	port := 0
	if cfg != nil {
		port = cfg.RemotePort
	}
	turnedOn := false
	if port == 0 {
		fmt.Println("Remote viewing is off. It lets you open the web UI from another computer")
		fmt.Printf("over HTTPS (port %d), with one-time links, view only.\n", defaultRemote)
		if !yes && !askYes("Turn it on now?") {
			fmt.Printf("Nothing was changed. To turn it on without the question: %s link --yes\n", exeName)
			return nil
		}
		// The answer is kept for the case that Windows has to repeat this
		// command as Administrator, where nobody can be asked again.
		if !yes {
			os.Args = append(os.Args, "--yes")
		}
		port = defaultRemote
		if err := setRemotePort(dir, port); err != nil {
			return err
		}
		turnedOn = true
		fmt.Println("Remote viewing is on.")
	}

	_, print, err := ensureCert(dir)
	if err != nil {
		return err
	}
	secret, err := newLink(dir, time.Now())
	if err != nil {
		return err
	}
	guessed := host == ""
	if guessed {
		host = ownAddress()
	}
	host = strings.Trim(host, "[]")

	// the service needs a moment to open the port after the change
	listening := waitForPort(port, 3*time.Second)
	if !listening && turnedOn {
		fmt.Print("Waiting for the service to open the port ...")
		listening = waitForPort(port, 45*time.Second)
		fmt.Println()
	}

	fmt.Printf("\nOpen this link in your browser:\n\n  https://%s/l/%s\n\n", net.JoinHostPort(host, strconv.Itoa(port)), secret)
	fmt.Println("- It works once and must be opened within 15 minutes. You then stay signed in for 12 hours.")
	fmt.Println("- The browser warns once about the certificate. That is expected, BanWarden made it itself.")
	fmt.Println("  Choose \"Advanced\" and continue. To be sure it is this server, compare the SHA-256")
	fmt.Println("  fingerprint the browser shows with: " + print)
	if guessed {
		fmt.Printf("- If you reach this server under another address than %s, put that into the link,\n  or run: %s link <address or name>\n", host, exeName)
	}
	if turnedOn {
		fmt.Printf("- Port %d must be open in the firewall of this server and of your provider:\n  %s\n", port, openPortHint(port))
	}
	if !listening {
		fmt.Printf("\nNote: nothing answers on port %d yet. Is the BanWarden service running? Check with: %s status\n", port, exeName)
	}
	return nil
}

// ownAddress guesses the address of this computer on the network. Nothing
// is sent: a UDP "connection" only asks the system which address it would use.
func ownAddress() string {
	c, err := net.Dial("udp", "192.0.2.1:9")
	if err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
			return a.IP.String()
		}
	}
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "SERVER"
}
