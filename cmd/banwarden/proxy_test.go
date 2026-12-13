package main

import (
	"crypto/tls"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"banwarden/core"
)

func TestRealAddress(t *testing.T) {
	req := func(peer, header string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		if header != "" {
			r.Header.Set("X-Real-IP", header)
		}
		realAddress(r)
		ip, _ := clientIP(r)
		return ip.String()
	}
	if got := req("127.0.0.1:5000", "203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("header from the proxy on this computer: %s", got)
	}
	if got := req("[::1]:5000", "2001:db8::9"); got != "2001:db8::9" {
		t.Fatalf("IPv6: %s", got)
	}
	// a visitor that reaches the port directly cannot pretend to be somebody else
	if got := req("198.51.100.1:5000", "203.0.113.9"); got != "198.51.100.1" {
		t.Fatalf("header from somewhere else must be ignored: %s", got)
	}
	for _, bad := range []string{"", "not an address", "203.0.113.9, 10.0.0.1"} {
		if got := req("127.0.0.1:5000", bad); got != "127.0.0.1" {
			t.Fatalf("header %q: %s", bad, got)
		}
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
	if !e.log.has("admin " + visitor + ": signed in") {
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
