package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"banwarden/core"
)

func TestRealAddress(t *testing.T) {
	req := func(header string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:5000"
		if header != "" {
			r.Header.Set("X-Real-IP", header)
		}
		realAddress(r)
		ip, _ := clientIP(r)
		return ip.String()
	}
	if got := req("203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("header from the proxy: %s", got)
	}
	if got := req("2001:db8::9"); got != "2001:db8::9" {
		t.Fatalf("IPv6: %s", got)
	}
	for _, bad := range []string{"", "not an address", "203.0.113.9, 10.0.0.1"} {
		if got := req(bad); got != "127.0.0.1" {
			t.Fatalf("header %q: %s", bad, got)
		}
	}
}

// In proxy mode only the proxy can connect: a visitor that reaches the port
// directly is refused and cannot pretend to be somebody else.
func TestOnlyTheProxyConnects(t *testing.T) {
	e := newAuthEnv(t, true)
	rs := &remoteServer{ui: e.ui(true), logf: e.log.logf, proxy: true, proxyFrom: []netip.Addr{netip.MustParseAddr("10.0.0.9")}}
	code := func(peer string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Real-IP", "203.0.113.9")
		w := httptest.NewRecorder()
		rs.ServeHTTP(w, r)
		return w.Code
	}
	if c := code("198.51.100.1:5000"); c != http.StatusForbidden {
		t.Fatalf("somebody else: %d", c)
	}
	for _, proxy := range []string{"10.0.0.9:5000", "127.0.0.1:5000"} {
		if c := code(proxy); c != http.StatusUnauthorized { // reaches the sign-in page
			t.Fatalf("the proxy %s: %d", proxy, c)
		}
	}

	cfg := func(v string) *core.Config {
		data, _ := core.SetGlobalValue(defaultConfig(), "RemoteProxy", v)
		data, _ = core.SetGlobalValue(data, "RemotePort", "7879")
		c, err := core.ParseConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := cfg("true"); !c.RemoteProxy || len(c.RemoteProxyFrom) != 0 || c.RemotePort != 7879 {
		t.Fatalf("true: %+v", c.RemoteProxyFrom)
	}
	if c := cfg("10.0.0.9; 10.0.0.5"); !c.RemoteProxy || len(c.RemoteProxyFrom) != 2 {
		t.Fatalf("addresses: %+v", c.RemoteProxyFrom)
	}
	if c := cfg("false"); c.RemoteProxy {
		t.Fatal("false must be off")
	}
	if c := cfg("192.168.0.2oo"); c.RemotePort != 0 || len(c.Warnings) == 0 {
		t.Fatal("a mistyped proxy address must turn remote viewing off, not open it")
	}
}

// TestBehindProxy puts a reverse proxy with its own certificate and name in
// front of the remote port, the way deploy/nginx/banwarden.conf does, and
// signs in through it: the cookie, the live connection (WebSocket) and the
// address of the visitor must all work.
func TestBehindProxy(t *testing.T) {
	e := newAuthEnv(t, true)
	rs, backend, _ := remoteEnv(t, e)
	rs.proxy = true
	target, _ := url.Parse(backend)

	visitor := "203.0.113.9"
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host // proxy_set_header Host $host
			p.Out.Header.Set("X-Real-IP", visitor)
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // proxy_ssl_verify off
	}
	front := httptest.NewTLSServer(proxy)
	defer front.Close()
	client := front.Client()
	client.Jar, _ = cookiejar.New(nil)
	host := strings.TrimPrefix(front.URL, "https://")

	if r := send(t, client, "GET", front.URL+"/api/status", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("status without session through the proxy: %d", r.code)
	}
	r := send(t, client, "POST", front.URL+"/api/login", loginBody(testPassword, e.code()))
	if r.code != 200 || r.cookie == nil || !r.cookie.Secure {
		t.Fatalf("sign in through the proxy: %d %s", r.code, r.body)
	}
	if !e.log.has("admin " + visitor + ": admin signed in") {
		t.Fatalf("the log must name the visitor, not the proxy: %v", e.log.lines)
	}
	if r := send(t, client, "GET", front.URL+"/api/status", ""); r.code != 200 || !strings.Contains(r.body, "dataDir") {
		t.Fatalf("status with session through the proxy: %d", r.code)
	}
	// the page is told to connect to the name of the proxy
	if r := send(t, client, "GET", front.URL+"/", ""); !strings.Contains(r.header.Get("Content-Security-Policy"), "wss://"+host) {
		t.Fatalf("page through the proxy: %s", r.header.Get("Content-Security-Policy"))
	}
	ws, err := wsDial(t.Context(), "wss://"+host+"/api/live", &tls.Config{InsecureSkipVerify: true},
		http.Header{"Origin": {"https://" + host}, "Cookie": {r.cookie.Name + "=" + r.cookie.Value}})
	if err != nil {
		t.Fatalf("live connection through the proxy: %v", err)
	}
	if msg, err := ws.ReadMessage(); err != nil || !strings.Contains(string(msg), "dataDir") {
		t.Fatalf("first live message: %v", err)
	}
	ws.Close()

	// the allow list is checked against the visitor
	rs.allow, _ = core.NewWhitelist([]string{"198.51.100.0/24"})
	if r := send(t, client, "GET", front.URL+"/", ""); r.code != http.StatusForbidden {
		t.Fatalf("visitor not on the allow list: %d", r.code)
	}
	visitor = "198.51.100.7"
	if r := send(t, client, "GET", front.URL+"/api/status", ""); r.code != 200 {
		t.Fatalf("visitor on the allow list: %d", r.code)
	}
}

// A setting that the .env file decides is not written to config.xml.
func TestEnvOwnedSetting(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, core.EnvFile), []byte("BANWARDEN_REMOTE_PORT=7879\n"), 0o644)
	if err := setRemotePort(dir, 0); err == nil || !strings.Contains(err.Error(), "BANWARDEN_REMOTE_PORT") {
		t.Fatalf("setRemotePort: %v", err)
	}
	if err := setGlobal(dir, "ServerPort", "7880"); err != nil {
		t.Fatalf("a setting that is not in .env: %v", err)
	}
}

// A machine joins and stays connected through the reverse proxy, on its
// address and with its certificate, without the port for machines.
func TestMachineThroughProxy(t *testing.T) {
	s := newTestServer(t)
	cert, _, _ := ensureCert(s.dir)
	auth := loadRemoteAuth(s.dir)
	rs := &remoteServer{logf: s.log.logf, proxy: true,
		ui: &webUI{dir: s.dir, port: 7879, attempts: newAttemptLog(), hub: s.hub, auth: auth, logf: s.log.logf, remote: true, viewOnly: true, fleet: s.fleet}}
	backend := httptest.NewUnstartedServer(rs)
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	backend.StartTLS()
	defer backend.Close()
	target, _ := url.Parse(backend.URL)
	front := httptest.NewTLSServer(&httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host
			p.Out.Header.Set("X-Real-IP", "203.0.113.20")
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	})
	defer front.Close()
	proxyRoots = front.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	defer func() { proxyRoots = nil }()

	secret, _ := s.fleet.newInvite(time.Now())
	address, code := joinTarget(front.URL, defaultServerPort, secret, cert)
	if address != front.URL || !strings.HasSuffix(code, "."+caPin) {
		t.Fatalf("join command for a proxy: %s %s", address, code)
	}
	// a code with the key of the server does not fit the certificate of the proxy
	other, _ := s.fleet.newInvite(time.Now())
	if _, err := joinServer(newMachineDir(t), front.URL, joinCode(other, keyPin(cert)), "wrong"); err == nil {
		t.Fatal("the certificate of the proxy passed as the key of the server")
	}
	dir := newMachineDir(t)
	l, err := joinServer(dir, address, code, "behind")
	if err != nil {
		t.Fatalf("join through the proxy: %v", err)
	}
	if l.KeyPin != caPin {
		t.Fatalf("pin %q", l.KeyPin)
	}
	if again, err := readServerLink(dir); err != nil || again.URL != front.URL {
		t.Fatalf("server-link.json: %v", err)
	}
	startAgent(t, dir)
	eventually(t, "the machine is online through the proxy", func() bool {
		rows := s.fleet.rows()
		return len(rows) == 1 && rows[0].Online && rows[0].Known
	})
	if !s.log.has("203.0.113.20") {
		t.Fatalf("the log must name the machine, not the proxy: %v", s.log.lines)
	}
	// the release is served the same way
	if resp, err := front.Client().Get(front.URL + "/update/manifest.json"); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no release yet: %v", err)
	}
}

// Behind a proxy the remote port takes plain HTTP as well as HTTPS, and a
// session made over plain HTTP still gets a cookie for HTTPS only.
func TestProxyOverPlainHTTP(t *testing.T) {
	e := newAuthEnv(t, true)
	cert, _, _ := ensureCert(e.dir)
	rs := &remoteServer{ui: e.ui(true), logf: e.log.logf, proxy: true}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: rs}
	go srv.Serve(newSniffListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}))
	defer srv.Close()
	addr := ln.Addr().String()

	secure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if r := send(t, secure, "GET", "https://"+addr+"/api/status", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("https on the port: %d", r.code)
	}
	plain := &http.Client{}
	if r := send(t, plain, "GET", "http://"+addr+"/api/status", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("http on the port: %d", r.code)
	}
	r := send(t, plain, "POST", "http://"+addr+"/api/login", loginBody(testPassword, e.code()))
	if r.code != 200 || r.cookie == nil || !r.cookie.Secure {
		t.Fatalf("sign in over plain HTTP from the proxy: %d %+v", r.code, r.cookie)
	}
	// without a proxy the handler never answers plain HTTP
	direct := &remoteServer{ui: e.ui(true), logf: e.log.logf}
	w := httptest.NewRecorder()
	direct.ServeHTTP(w, httptest.NewRequest("GET", "/api/status", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("plain HTTP without a proxy: %d", w.Code)
	}
}
