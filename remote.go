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

// ensureCert loads the certificate of the remote port and makes one if
// there is none or it is about to end. It returns the SHA-256 fingerprint
// that browsers show in the certificate details.
func ensureCert(dir string) (tls.Certificate, string, error) {
	path := filepath.Join(dir, remoteCertFile)
	for try := 0; try < 2; try++ {
		if data, err := os.ReadFile(path); err == nil {
			if cert, err := tls.X509KeyPair(data, data); err == nil {
				if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
					return cert, fingerprint(cert.Certificate[0]), nil
				}
			}
			os.Remove(path) // unusable or ending soon
		}
		data, err := newCert()
		if err != nil {
			return tls.Certificate{}, "", err
		}
		// The service and the command line may both arrive here. Link
		// creates the file only if it does not exist, so both end up
		// with the same certificate.
		tmp := path + ".tmp" + strconv.Itoa(os.Getpid())
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
		err = os.Link(tmp, path)
		os.Remove(tmp)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return tls.Certificate{}, "", err
		}
	}
	return tls.Certificate{}, "", fmt.Errorf("cannot create %s", path)
}

func newCert() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "BanWarden on " + host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certLifetime),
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
	var l remoteLinks
	if data, err := os.ReadFile(filepath.Join(dir, remoteLinksFile)); err == nil {
		json.Unmarshal(data, &l)
	}
	return l
}

func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// newLink stores a new one-time link and returns its secret.
func newLink(dir string, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	l := readLinks(dir)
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

// ---- sessions (kept by the service)

type remoteSession struct {
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

type remoteAuth struct {
	dir string

	mu       sync.Mutex
	Sessions map[string]remoteSession `json:"sessions"`   // by hash of the cookie
	Used     map[string]time.Time     `json:"used_links"` // by hash of the link secret
	guesses  map[netip.Addr][]time.Time
}

func loadRemoteAuth(dir string) *remoteAuth {
	a := &remoteAuth{dir: dir}
	if data, err := os.ReadFile(filepath.Join(dir, remoteSessionsFile)); err == nil {
		json.Unmarshal(data, a)
	}
	if a.Sessions == nil {
		a.Sessions = map[string]remoteSession{}
	}
	if a.Used == nil {
		a.Used = map[string]time.Time{}
	}
	a.guesses = map[netip.Addr][]time.Time{}
	return a
}

// save is called with the lock held.
func (a *remoteAuth) save(now time.Time) {
	for h, s := range a.Sessions {
		if !now.Before(s.Expires) {
			delete(a.Sessions, h)
		}
	}
	for h, at := range a.Used {
		if now.Sub(at) > 48*time.Hour {
			delete(a.Used, h)
		}
	}
	writeJSONFile(filepath.Join(a.dir, remoteSessionsFile), a)
}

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
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return "", linkExpired
		}
		cookie = base64.RawURLEncoding.EncodeToString(raw)
		a.Used[h] = now
		a.Sessions[hashSecret(cookie)] = remoteSession{Created: now, Expires: now.Add(sessionLifetime)}
		a.save(now)
		return cookie, linkOK
	}
	return "", linkUnknown
}

func (a *remoteAuth) valid(cookie string, now time.Time) bool {
	if cookie == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.Sessions[hashSecret(cookie)]
	if !ok || !now.Before(s.Expires) {
		return false
	}
	return s.Created.After(readLinks(a.dir).Revoked)
}

// guess counts a wrong link and returns how many this address has sent
// within the window.
func (a *remoteAuth) guess(ip netip.Addr, now time.Time, count bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := a.guesses[ip][:0]
	for _, at := range a.guesses[ip] {
		if now.Sub(at) < guessWindow {
			keep = append(keep, at)
		}
	}
	if count {
		keep = append(keep, now)
	}
	if len(keep) == 0 {
		delete(a.guesses, ip)
	} else {
		a.guesses[ip] = keep
	}
	return len(keep)
}

// ---- the HTTPS server

type remoteServer struct {
	ui    *webUI // the same pages as the local web UI
	auth  *remoteAuth
	allow *core.Whitelist
	logf  func(string, ...any)
	srv   *http.Server
}

func remotePage(w http.ResponseWriter, code int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>BanWarden</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0f17;color:#e8ecf3;font:15px/1.5 "Segoe UI",system-ui,sans-serif}
div{max-width:440px;padding:28px}h1{font-size:20px;margin:0 0 8px}p{margin:0;color:#9aa6ba}code{color:#e8ecf3}</style>
<div><h1>%s</h1><p>%s</p></div></html>`, html.EscapeString(title), text)
}

func (rs *remoteServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "bad address", http.StatusBadRequest)
		return
	}
	ip := ap.Addr().Unmap().WithZone("")
	if rs.allow != nil && !rs.allow.Contains(ip) {
		http.Error(w, "not allowed from this address", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex")

	if secret, ok := strings.CutPrefix(r.URL.Path, "/l/"); ok && r.Method == http.MethodGet {
		if rs.auth.guess(ip, now, false) >= guessLimit {
			remotePage(w, http.StatusTooManyRequests, "Too many wrong links", "This address is blocked.")
			return
		}
		cookie, result := rs.auth.open(secret, now)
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
			if n := rs.auth.guess(ip, now, true); n == guessLimit {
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
		return
	}

	c, _ := r.Cookie(remoteCookie)
	if c == nil || !rs.auth.valid(c.Value, now) {
		remotePage(w, http.StatusUnauthorized, "BanWarden",
			"To look at this server, make a link on it with <code>"+exeName+" link</code> and open it here. A session lasts 12 hours.")
		return
	}
	rs.ui.routes().ServeHTTP(w, r)
}

// syncRemote starts, restarts or stops remote viewing after config.xml
// was (re)loaded.
func (a *app) syncRemote(ctx context.Context) {
	want := ""
	if a.cfg.RemotePort != 0 {
		want = fmt.Sprint(a.cfg.RemotePort, a.cfg.RemoteAllowEntries, a.cfg.RemoteChanges)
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
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(a.cfg.RemotePort))
	if err != nil {
		a.logf("remote viewing not started: %v (change <RemotePort> in config.xml)", err)
		return
	}
	rs := &remoteServer{
		ui: &webUI{dir: a.dir, port: a.cfg.RemotePort, wake: a.wakeUp, attempts: a.attempts, done: ctx.Done(), hub: a.hub,
			remote: true, viewOnly: !a.cfg.RemoteChanges},
		auth:  loadRemoteAuth(a.dir),
		allow: a.cfg.RemoteAllow,
		logf:  a.logf,
	}
	rs.srv = &http.Server{
		Handler:           rs,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		// HTTP/1.1 only: the live connection (WebSocket) needs it
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     nil,
	}
	a.remote = rs
	go rs.srv.ServeTLS(ln, "", "")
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
	a.logf("remote viewing on port %d (HTTPS, %s, from %s), make a link with: %s link", a.cfg.RemotePort, mode, from, exeName)
	a.logf("remote viewing certificate fingerprint (SHA-256): %s", print)
}

// ---- command line

// remoteCommand shows or changes whether remote viewing is on.
func remoteCommand(args []string) error {
	dir, err := ensureDataDir()
	if err != nil {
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
	set := func(value string) error {
		out, err := core.SetGlobalValue(data, "RemotePort", value)
		if err != nil {
			return err
		}
		tmp := path + ".new"
		if err := os.WriteFile(tmp, out, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, path)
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
		if err := set(strconv.Itoa(port)); err != nil {
			return err
		}
		fmt.Printf(`Remote viewing is on, HTTPS on port %d. The service picks this up within a minute.

1. Open the port in the firewall of this server and of your provider, for
   example: %s
2. Make a link:  %s link
`, port, openPortHint(port), exeName)
	case "off":
		if err := set("0"); err != nil {
			return err
		}
		revokeLinks(dir, time.Now())
		fmt.Println("Remote viewing is off. All links and sessions are ended.")
	case "":
		cfg, err := core.ParseConfig(data)
		if err != nil {
			return err
		}
		if cfg.RemotePort == 0 {
			fmt.Printf("Remote viewing is off. Turn it on with: %s remote on [port]\n", exeName)
			return nil
		}
		fmt.Printf("Remote viewing is on, HTTPS on port %d.\n", cfg.RemotePort)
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
	default:
		return fmt.Errorf("use: %s remote [on [port] | off]", exeName)
	}
	return nil
}

// linkCommand prints a new one-time link, or ends all links and sessions.
func linkCommand(args []string) error {
	dir, err := ensureDataDir()
	if err != nil {
		return err
	}
	if len(args) > 0 && strings.EqualFold(args[0], "revoke") {
		if err := revokeLinks(dir, time.Now()); err != nil {
			return err
		}
		fmt.Println("All links and remote sessions are ended.")
		return nil
	}
	cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
	if err != nil || cfg.RemotePort == 0 {
		return fmt.Errorf("remote viewing is off, turn it on first with: %s remote on", exeName)
	}
	_, print, err := ensureCert(dir)
	if err != nil {
		return err
	}
	secret, err := newLink(dir, time.Now())
	if err != nil {
		return err
	}
	host, guessed := "", false
	if len(args) > 0 {
		host = args[0]
	} else {
		host, guessed = ownAddress(), true
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]" // IPv6
	}
	fmt.Printf("https://%s/l/%s\n\n", net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(cfg.RemotePort)), secret)
	fmt.Println("The link works once and must be opened within 15 minutes. The session then lasts 12 hours.")
	if guessed {
		fmt.Printf("If %s is not the address you reach this server at, replace it in the link,\nor run: %s link <address or name>\n", host, exeName)
	}
	fmt.Println("\nThe browser warns once that it cannot verify the certificate. That is expected: BanWarden")
	fmt.Println("made the certificate itself. To be sure it is this server, compare the SHA-256 fingerprint")
	fmt.Println("in the certificate details of the browser with:")
	fmt.Println("  " + print)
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
