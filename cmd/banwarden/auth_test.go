package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"banwarden/core"
)

const testPassword = "correct horse battery"

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// fakeClock is the time the sign-in sees.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// authEnv is a data folder with an admin login and a web UI that sees a
// fake clock.
type authEnv struct {
	dir   string
	key   []byte   // the secret of the authenticator app
	codes []string // the recovery codes
	clock *fakeClock
	log   *testLog
	auth  *remoteAuth
	woken int
}

func newAuthEnv(t *testing.T, withAccount bool) *authEnv {
	t.Helper()
	e := &authEnv{dir: t.TempDir(), clock: &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}, log: &testLog{}}
	os.WriteFile(filepath.Join(e.dir, "config.xml"), defaultConfig(), 0o644)
	if withAccount {
		e.createAccount(t)
	}
	e.auth = loadRemoteAuth(e.dir)
	e.auth.clock = e.clock.now
	return e
}

func (e *authEnv) createAccount(t *testing.T) {
	t.Helper()
	ph, err := newPasswordHash(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := newTOTPSecret()
	e.key, _ = decodeTOTPSecret(secret)
	a := &adminAccount{Password: ph, TOTPSecret: secret, Created: e.clock.now().Add(-time.Hour), SessionsValidAfter: e.clock.now().Add(-time.Hour)}
	if e.codes, err = a.newRecoveryCodes(); err != nil {
		t.Fatal(err)
	}
	if err := writeAccount(e.dir, a); err != nil {
		t.Fatal(err)
	}
}

// code returns a fresh code: the clock moves on to the next period first,
// because a code works only once.
func (e *authEnv) code() string {
	e.clock.add(totpPeriod * time.Second)
	return hotp(e.key, uint64(totpStep(e.clock.now())), totpDigits)
}

func (e *authEnv) ui(remote bool) *webUI {
	port := 7878
	if remote {
		port = 7879
	}
	return &webUI{dir: e.dir, port: port, attempts: newAttemptLog(), hub: &hub{}, auth: e.auth, logf: e.log.logf,
		remote: remote, viewOnly: remote, wake: func() { e.woken++ }}
}

// call sends one request to the local handler. from is the address of the
// browser, "" = this computer.
type reply struct {
	code   int
	body   string
	json   map[string]any
	cookie *http.Cookie
	header http.Header
}

func callLocal(h http.Handler, method, path, body, cookie, from string) reply {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:7878"
	r.RemoteAddr = "127.0.0.1:50000"
	if from != "" {
		r.RemoteAddr = net.JoinHostPort(from, "50000")
	}
	if method == "POST" {
		r.Header.Set("X-BanWarden", "1")
	}
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: localCookie, Value: cookie})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := reply{code: w.Code, body: w.Body.String(), header: w.Header()}
	json.Unmarshal(w.Body.Bytes(), &out.json)
	for _, c := range w.Result().Cookies() {
		out.cookie = c
	}
	return out
}

func loginBody(password, code string) string {
	b, _ := json.Marshal(map[string]string{"username": defaultUsername, "password": password, "code": code})
	return string(b)
}

func TestLoginLocal(t *testing.T) {
	e := newAuthEnv(t, true)
	ui := e.ui(false)
	h := ui.handler()

	// no session: the sign-in page, and nothing of the API
	r := callLocal(h, "GET", "/", "", "", "")
	if r.code != http.StatusUnauthorized || !strings.Contains(r.body, "<title>Sign in - BanWarden</title>") || strings.Contains(r.body, "tabRemoteBtn") {
		t.Fatalf("page without session: %d", r.code)
	}
	if r.header.Get("X-Frame-Options") != "DENY" || !strings.Contains(r.header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("headers: %v", r.header)
	}
	for _, p := range []string{"/api/status", "/api/live"} {
		if r := callLocal(h, "GET", p, "", "", ""); r.code != http.StatusUnauthorized || r.json["login"] != true || strings.Contains(r.body, "dataDir") {
			t.Fatalf("%s without session: %d %s", p, r.code, r.body)
		}
	}
	for _, p := range []string{"/api/ban", "/api/fleet", "/api/verify", "/api/logout-all", "/api/remote"} {
		if r := callLocal(h, "POST", p, `{"ip":"198.51.100.1"}`, "", ""); r.code != http.StatusUnauthorized {
			t.Fatalf("%s without session: %d", p, r.code)
		}
	}
	// the sign-in has the same Host check as everything else
	req := httptest.NewRequest("POST", "/api/login", strings.NewReader(loginBody(testPassword, e.code())))
	req.Host, req.RemoteAddr = "evil.example:7878", "127.0.0.1:1"
	req.Header.Set("X-BanWarden", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatalf("sign-in with a foreign host name: %d", w.Code)
	}
	// and needs our header
	req = httptest.NewRequest("POST", "/api/login", strings.NewReader(loginBody(testPassword, e.code())))
	req.Host = "127.0.0.1:7878"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("sign-in without header: %d", w.Code)
	}

	// wrong password or wrong code: the same answer, never which part
	code := e.code()
	wrongPw := callLocal(h, "POST", "/api/login", loginBody("wrong password!", code), "", "")
	wrongCode := callLocal(h, "POST", "/api/login", loginBody(testPassword, "000000"), "", "")
	if wrongPw.code != http.StatusForbidden || wrongPw.body != wrongCode.body || wrongPw.code != wrongCode.code || wrongPw.cookie != nil ||
		wrongPw.json["error"] != "Wrong username, password or code." {
		t.Fatalf("wrong sign-in: %d %s / %d %s", wrongPw.code, wrongPw.body, wrongCode.code, wrongCode.body)
	}
	// a wrong password did not use up the code
	ok := callLocal(h, "POST", "/api/login", loginBody(testPassword, code), "", "")
	c := ok.cookie
	if ok.code != 200 || c == nil || c.Name != localCookie || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure || c.Path != "/" {
		t.Fatalf("sign-in: %d %+v", ok.code, c)
	}
	// ... but now it is used: the same code again is refused
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, code), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("replayed code: %d", r.code)
	}
	if !e.log.has("admin 127.0.0.1: admin signed in") || !e.log.has("admin 127.0.0.1: wrong sign-in") {
		t.Fatalf("audit: %v", e.log.lines)
	}

	r = callLocal(h, "GET", "/api/status", "", c.Value, "")
	var st webStatus
	json.Unmarshal([]byte(r.body), &st)
	if r.code != 200 || !st.Auth.Required || !st.Auth.Admin || st.Auth.DevMode || len(st.Rules) == 0 {
		t.Fatalf("status signed in: %d %+v", r.code, st.Auth)
	}
	if r := callLocal(h, "GET", "/", "", c.Value, ""); r.code != 200 || !strings.Contains(r.body, "<title>BanWarden</title>") {
		t.Fatalf("page signed in: %d", r.code)
	}
	// a change, logged with the address
	if r := callLocal(h, "POST", "/api/ban", `{"ip":"198.51.100.7"}`, c.Value, ""); r.code != 200 || !e.log.has("admin 127.0.0.1: ban 198.51.100.7") {
		t.Fatalf("ban signed in: %d %v", r.code, e.log.lines)
	}
	// only the hash of the cookie is stored
	data, _ := os.ReadFile(filepath.Join(e.dir, remoteSessionsFile))
	if strings.Contains(string(data), c.Value) || !strings.Contains(string(data), hashSecret(c.Value)) {
		t.Fatal("remote-sessions.json must hold the hash of the cookie only")
	}
	if st, _ := os.Stat(filepath.Join(e.dir, adminFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("admin.json mode %v", st.Mode())
	}

	// a restart of the service keeps the session
	e.auth = loadRemoteAuth(e.dir)
	e.auth.clock = e.clock.now
	ui2 := e.ui(false)
	h2 := ui2.handler()
	if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != 200 {
		t.Fatalf("session after a restart: %d", r.code)
	}

	// idle: 59 minutes are fine (and count as activity) ...
	e.clock.add(59 * time.Minute)
	if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != 200 {
		t.Fatalf("after 59 idle minutes: %d", r.code)
	}
	e.clock.add(59 * time.Minute)
	if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != 200 {
		t.Fatalf("59 minutes after the last request: %d", r.code)
	}
	// ... 61 minutes without a request end the session
	e.clock.add(61 * time.Minute)
	if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != http.StatusUnauthorized {
		t.Fatalf("after 61 idle minutes: %d", r.code)
	}

	// absolute: 12 hours, however active
	c = callLocal(h2, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie
	for i := 0; i < 23; i++ {
		e.clock.add(30 * time.Minute)
		if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != 200 {
			t.Fatalf("active session after %d min: %d", (i+1)*30, r.code)
		}
	}
	e.clock.add(31 * time.Minute)
	if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != http.StatusUnauthorized {
		t.Fatalf("session older than 12 hours: %d", r.code)
	}

	// sign out
	c = callLocal(h2, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie
	if r := callLocal(h2, "POST", "/api/logout", "", c.Value, ""); r.code != 200 || r.cookie == nil || r.cookie.MaxAge >= 0 {
		t.Fatalf("logout: %d %+v", r.code, r.cookie)
	}
	if r := callLocal(h2, "GET", "/api/status", "", c.Value, ""); r.code != http.StatusUnauthorized || !e.log.has("admin 127.0.0.1: signed out") {
		t.Fatalf("after logout: %d", r.code)
	}

	// sign out everywhere: needs a fresh code, ends every session
	a := callLocal(h2, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie
	b := callLocal(h2, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie
	e.clock.add(6 * time.Minute)
	if r := callLocal(h2, "POST", "/api/logout-all", "", a.Value, ""); r.code != http.StatusForbidden || r.json["needCode"] != true {
		t.Fatalf("logout-all without a fresh code: %d %s", r.code, r.body)
	}
	if r := callLocal(h2, "POST", "/api/verify", `{"code":"`+e.code()+`"}`, a.Value, ""); r.code != 200 {
		t.Fatalf("verify: %d %s", r.code, r.body)
	}
	if r := callLocal(h2, "POST", "/api/logout-all", "", a.Value, ""); r.code != 200 {
		t.Fatalf("logout-all: %d %s", r.code, r.body)
	}
	for _, s := range []*http.Cookie{a, b} {
		if r := callLocal(h2, "GET", "/api/status", "", s.Value, ""); r.code != http.StatusUnauthorized {
			t.Fatalf("session after logout-all: %d", r.code)
		}
	}
	if acct, _ := readAccount(e.dir); !acct.SessionsValidAfter.Equal(e.clock.now()) || !e.log.has("signed out everywhere") {
		t.Fatalf("sessionsValidAfter: %v", acct.SessionsValidAfter)
	}
	// a new sign-in after that works
	e.clock.add(time.Second)
	if r := callLocal(h2, "POST", "/api/login", loginBody(testPassword, e.code()), "", ""); r.code != 200 {
		t.Fatalf("sign-in after logout-all: %d", r.code)
	}

	// a recovery code works instead of the app code, once
	if r := callLocal(h2, "POST", "/api/login", loginBody(testPassword, strings.ToUpper(e.codes[0])), "", ""); r.code != 200 {
		t.Fatalf("sign-in with a recovery code: %d", r.code)
	}
	if r := callLocal(h2, "POST", "/api/login", loginBody(testPassword, e.codes[0]), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("recovery code twice: %d", r.code)
	}
	if acct, _ := readAccount(e.dir); len(acct.Recovery) != recoveryCount-1 {
		t.Fatalf("recovery codes left: %d", len(acct.Recovery))
	}
}

// The live connection needs a session too, and ends with it.
func TestLoginLive(t *testing.T) {
	e := newAuthEnv(t, true)
	ui := e.ui(false)
	done := make(chan struct{})
	defer close(done)
	ui.done = done
	srv := httptest.NewUnstartedServer(nil)
	ui.port = srv.Listener.Addr().(*net.TCPAddr).Port
	srv.Config.Handler = ui.handler()
	srv.Start()
	defer srv.Close()
	host := "127.0.0.1:" + strconv.Itoa(ui.port)

	_, err := wsDial(t.Context(), "ws://"+host+"/api/live", nil, http.Header{"Origin": {"http://" + host}})
	var he *wsHTTPError
	if !errors.As(err, &he) || he.Code != http.StatusUnauthorized {
		t.Fatalf("live without session: %v", err)
	}

	req, _ := http.NewRequest("POST", "http://"+host+"/api/login", strings.NewReader(loginBody(testPassword, e.code())))
	req.Header.Set("X-BanWarden", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("sign-in: %v", err)
	}
	resp.Body.Close()
	cookie := resp.Cookies()[0]
	ws, err := wsDial(t.Context(), "ws://"+host+"/api/live", nil, http.Header{"Origin": {"http://" + host}, "Cookie": {cookie.Name + "=" + cookie.Value}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.conn.SetDeadline(time.Now().Add(8 * time.Second))
	msg, err := ws.ReadMessage()
	var st webStatus
	if err != nil || json.Unmarshal(msg, &st) != nil || !st.Auth.Admin {
		t.Fatalf("live first message: %v %+v", err, st.Auth)
	}
	// signing out ends the open connection
	req, _ = http.NewRequest("POST", "http://"+host+"/api/logout", nil)
	req.Header.Set("X-BanWarden", "1")
	req.AddCookie(cookie)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for {
		if _, err := ws.ReadMessage(); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("the live connection stayed open after the sign-out")
			}
			break
		}
	}
}

// remoteEnv is the remote port of an authEnv over real HTTPS.
func remoteEnv(t *testing.T, e *authEnv) (*remoteServer, string, *http.Client) {
	t.Helper()
	cert, _, err := ensureCert(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	rs := &remoteServer{ui: e.ui(true), logf: e.log.logf}
	srv := httptest.NewUnstartedServer(rs)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Jar, _ = cookiejar.New(nil)
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	return rs, srv.URL, client
}

func send(t *testing.T, client *http.Client, method, url, body string) reply {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if method == "POST" {
		req.Header.Set("X-BanWarden", "1")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := reply{code: resp.StatusCode, body: string(data), header: resp.Header}
	json.Unmarshal(data, &out.json)
	for _, c := range resp.Cookies() {
		out.cookie = c
	}
	return out
}

func TestLoginRemote(t *testing.T) {
	e := newAuthEnv(t, true)
	// a server with machines, remote sessions view only (<RemoteChanges> false)
	if err := setServerPort(e.dir, defaultServerPort); err != nil {
		t.Fatal(err)
	}
	f := newFleet(e.dir, nil, &hub{}, nil)
	rs, url, client := remoteEnv(t, e)
	rs.ui.fleet = f

	for _, p := range []string{"/", "/api/status", "/api/live"} {
		if r := send(t, client, "GET", url+p, ""); r.code != http.StatusUnauthorized || strings.Contains(r.body, "dataDir") {
			t.Fatalf("%s without session: %d", p, r.code)
		}
	}
	if r := send(t, client, "GET", url+"/", ""); !strings.Contains(r.body, "Sign in") || r.header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("the remote port must show the sign-in page")
	}
	// links are not used with an admin login, and they are no guesses either
	secret, _ := newLink(e.dir, time.Now())
	for _, l := range []string{secret, "guess"} {
		if r := send(t, client, "GET", url+"/l/"+l, ""); r.code != http.StatusForbidden || !strings.Contains(r.body, "Sign in instead") || r.cookie != nil {
			t.Fatalf("link in login mode: %d", r.code)
		}
	}
	if e.auth.guess(netipMust("127.0.0.1"), e.clock.now(), false) != 0 {
		t.Fatal("a link must not count as a guess in login mode")
	}

	r := send(t, client, "POST", url+"/api/login", loginBody(testPassword, e.code()))
	if r.code != 200 || r.cookie == nil || r.cookie.Name != remoteCookie || !r.cookie.Secure || !r.cookie.HttpOnly || r.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("sign-in: %d %+v", r.code, r.cookie)
	}
	if !e.log.has("signed in on the remote port") {
		t.Fatal("the sign-in must be logged")
	}
	var st webStatus
	r = send(t, client, "GET", url+"/api/status", "")
	json.Unmarshal([]byte(r.body), &st)
	if r.code != 200 || st.ViewOnly || !st.Auth.Admin || !st.Remote.Session || st.Fleet == nil {
		t.Fatalf("status: %d viewOnly %v auth %+v", r.code, st.ViewOnly, st.Auth)
	}
	// the admin may change things although remote sessions are view only
	if r := send(t, client, "POST", url+"/api/ban", `{"ip":"198.51.100.7"}`); r.code != 200 {
		t.Fatalf("ban from the remote port: %d %s", r.code, r.body)
	}
	// the server and its machines: allowed from far away, with a fresh code
	r = send(t, client, "POST", url+"/api/fleet", `{"action":"invite"}`)
	if r.code != 200 || len(r.json["code"].(string)) < 100 || !e.log.has("join command created") {
		t.Fatalf("invite from the remote port: %d %s", r.code, r.body)
	}
	e.clock.add(stepUpLifetime + time.Second)
	if r := send(t, client, "POST", url+"/api/fleet", `{"action":"invite"}`); r.code != http.StatusForbidden || r.json["needCode"] != true {
		t.Fatalf("invite with an old code: %d %s", r.code, r.body)
	}
	if r := send(t, client, "POST", url+"/api/verify", `{"code":"123456"}`); r.code != http.StatusForbidden {
		t.Fatalf("verify with a wrong code: %d", r.code)
	}
	if r := send(t, client, "POST", url+"/api/verify", `{"code":"`+e.code()+`"}`); r.code != 200 {
		t.Fatalf("verify: %d %s", r.code, r.body)
	}
	if r := send(t, client, "POST", url+"/api/fleet", `{"action":"invite"}`); r.code != 200 {
		t.Fatalf("invite after verify: %d %s", r.code, r.body)
	}
	ans, c, _ := f.join(netipMust("192.0.2.1"), joinRequest{Code: "x", Name: "db"}, time.Now())
	_ = ans
	if c != http.StatusForbidden {
		t.Fatalf("join with a wrong code: %d", c)
	}
	// remove a machine: also needs the fresh code, which is still fresh
	f.applyRequests(time.Now())
	secretOK, _ := f.newInvite(time.Now())
	ans, c, _ = f.join(netipMust("192.0.2.1"), joinRequest{Code: secretOK, Name: "db"}, time.Now())
	if c != 200 {
		t.Fatalf("join: %d", c)
	}
	if r := send(t, client, "POST", url+"/api/fleet", `{"action":"remove","id":"`+ans.ID+`"}`); r.code != 200 || len(f.rows()) != 0 {
		t.Fatalf("remove from the remote port: %d %s", r.code, r.body)
	}
	// remote viewing itself and links stay on the local page
	for _, p := range []string{"/api/remote", "/api/link"} {
		if r := send(t, client, "POST", url+p, `{"action":"off"}`); r.code != http.StatusForbidden {
			t.Fatalf("%s from the remote port: %d", p, r.code)
		}
	}

	// the allow list keeps everybody else out, the sign-in too
	rs.allow, _ = core.NewWhitelist([]string{"203.0.113.0/24"})
	if r := send(t, client, "POST", url+"/api/login", loginBody(testPassword, e.code())); r.code != http.StatusForbidden || r.cookie != nil {
		t.Fatalf("sign-in from an address not on the allow list: %d", r.code)
	}
}

func TestServerLockedWithoutLogin(t *testing.T) {
	e := newAuthEnv(t, false)
	h := e.ui(false).handler()
	// not a server, no login: as before
	if r := callLocal(h, "GET", "/api/status", "", "", ""); r.code != 200 || r.json["auth"].(map[string]any)["required"] != false {
		t.Fatalf("plain machine: %d", r.code)
	}
	// the server cannot be turned on from the page without a login
	if r := callLocal(h, "POST", "/api/fleet", `{"action":"on"}`, "", ""); r.code != http.StatusBadRequest || !strings.Contains(r.json["error"].(string), "admin setup") {
		t.Fatalf("server on without a login: %d %s", r.code, r.body)
	}

	setServerPort(e.dir, defaultServerPort)
	r := callLocal(h, "GET", "/", "", "", "")
	if r.code != http.StatusForbidden || !strings.Contains(r.body, "Set up the admin login") ||
		!strings.Contains(r.body, "const needCode = true") || strings.Contains(r.body, "tabRemoteBtn") {
		t.Fatalf("locked page: %d %s", r.code, r.body)
	}
	for _, p := range []string{"/api/status", "/api/live"} {
		if r := callLocal(h, "GET", p, "", "", ""); r.code != http.StatusForbidden || r.json["locked"] != true || strings.Contains(r.body, "dataDir") {
			t.Fatalf("%s locked: %d %s", p, r.code, r.body)
		}
	}
	if r := callLocal(h, "POST", "/api/ban", `{"ip":"198.51.100.1"}`, "", ""); r.code != http.StatusForbidden {
		t.Fatalf("ban locked: %d", r.code)
	}
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, "123456"), "", ""); r.code != http.StatusBadRequest {
		t.Fatalf("sign-in without an account: %d", r.code)
	}
	// the remote port is locked as well, links included
	_, url, client := remoteEnv(t, e)
	secret, _ := newLink(e.dir, time.Now())
	for _, p := range []string{"/", "/l/" + secret} {
		if r := send(t, client, "GET", url+p, ""); r.code != http.StatusForbidden || !strings.Contains(r.body, "Set up the admin login") || r.cookie != nil {
			t.Fatalf("remote %s locked: %d", p, r.code)
		}
	}
	// machines can still join and connect: their port does not look at this
	fh := newFleet(e.dir, nil, &hub{}, nil).handler()
	req := httptest.NewRequest("POST", "/join", strings.NewReader(`{"code":"nope"}`))
	w := httptest.NewRecorder()
	fh.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not valid") {
		t.Fatalf("join port while the web UI is locked: %d %s", w.Code, w.Body)
	}

	// development mode opens it, and says so
	setGlobal(e.dir, "DevMode", "true")
	r = callLocal(h, "GET", "/api/status", "", "", "")
	var st webStatus
	json.Unmarshal([]byte(r.body), &st)
	if r.code != 200 || !st.Auth.DevMode || st.Auth.Required || st.Fleet == nil {
		t.Fatalf("development mode: %d %+v", r.code, st.Auth)
	}
	if r := callLocal(h, "GET", "/", "", "", ""); r.code != 200 || !strings.Contains(r.body, "Development mode: no login. Do not use on a real server.") {
		t.Fatalf("page in development mode: %d", r.code)
	}

	// an admin login always wins over development mode
	e.createAccount(t)
	if r := callLocal(h, "GET", "/api/status", "", "", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("development mode with an account: %d", r.code)
	}
	c := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie
	r = callLocal(h, "GET", "/api/status", "", c.Value, "")
	st = webStatus{}
	json.Unmarshal([]byte(r.body), &st)
	if r.code != 200 || st.Auth.DevMode || !st.Auth.Required {
		t.Fatalf("status with account and DevMode: %d %+v", r.code, st.Auth)
	}
}

func TestStepUpLocal(t *testing.T) {
	e := newAuthEnv(t, true)
	setServerPort(e.dir, defaultServerPort)
	ui := e.ui(false)
	ui.fleet = newFleet(e.dir, nil, ui.hub, nil)
	h := ui.handler()
	c := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie

	// the code of the sign-in counts for 5 minutes
	if r := callLocal(h, "POST", "/api/fleet", `{"action":"off"}`, c.Value, ""); r.code != 200 {
		t.Fatalf("server off just after the sign-in: %d %s", r.code, r.body)
	}
	e.clock.add(4 * time.Minute)
	if r := callLocal(h, "POST", "/api/fleet", `{"action":"on"}`, c.Value, ""); r.code != 200 || !e.log.has("admin 127.0.0.1: server on") {
		t.Fatalf("server on after 4 minutes: %d %s", r.code, r.body)
	}
	e.clock.add(2 * time.Minute)
	for _, body := range []string{`{"action":"off"}`, `{"action":"invite"}`, `{"action":"remove","id":"x"}`} {
		if r := callLocal(h, "POST", "/api/fleet", body, c.Value, ""); r.code != http.StatusForbidden || r.json["needCode"] != true {
			t.Fatalf("%s after 6 minutes: %d %s", body, r.code, r.body)
		}
	}
	// ordinary changes need no code
	if r := callLocal(h, "POST", "/api/ban", `{"ip":"198.51.100.9"}`, c.Value, ""); r.code != 200 {
		t.Fatalf("ban: %d", r.code)
	}
	// a used code does not confirm again
	code := e.code()
	if r := callLocal(h, "POST", "/api/verify", `{"code":"`+code+`"}`, c.Value, ""); r.code != 200 {
		t.Fatalf("verify: %d %s", r.code, r.body)
	}
	if r := callLocal(h, "POST", "/api/verify", `{"code":"`+code+`"}`, c.Value, ""); r.code != http.StatusForbidden {
		t.Fatalf("the same code twice: %d", r.code)
	}
	if r := callLocal(h, "POST", "/api/fleet", `{"action":"off"}`, c.Value, ""); r.code != 200 {
		t.Fatalf("server off after verify: %d %s", r.code, r.body)
	}
	// without a sign-in there is nothing to verify
	if r := callLocal(h, "POST", "/api/verify", `{"code":"`+e.code()+`"}`, "", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("verify without session: %d", r.code)
	}
}

func TestLoginBruteForce(t *testing.T) {
	e := newAuthEnv(t, true)
	h := e.ui(false).handler()

	// one address: the fifth wrong sign-in bans it, then it is refused at once
	for i := 1; i <= guessLimit; i++ {
		if r := callLocal(h, "POST", "/api/login", loginBody("nope nope nope", "123456"), "", "203.0.113.9"); r.code != http.StatusForbidden {
			t.Fatalf("wrong sign-in %d: %d", i, r.code)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(e.dir, requestsFileName)); string(data) != "ban 203.0.113.9\n" || e.woken != 1 {
		t.Fatalf("not banned: %q woken %d", data, e.woken)
	}
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "203.0.113.9"); r.code != http.StatusTooManyRequests || r.cookie != nil {
		t.Fatalf("a blocked address with the right password: %d", r.code)
	}
	if !e.log.has("admin 203.0.113.9: 5 wrong sign-ins or codes, banning it") {
		t.Fatalf("log: %v", e.log.lines)
	}
	// this computer is refused for a while, never banned
	for i := 1; i <= guessLimit; i++ {
		callLocal(h, "POST", "/api/login", loginBody("nope nope nope", "123456"), "", "")
	}
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", ""); r.code != http.StatusTooManyRequests {
		t.Fatalf("loopback after 5 wrong: %d", r.code)
	}
	if data, _ := os.ReadFile(filepath.Join(e.dir, requestsFileName)); strings.Contains(string(data), "127.0.0.1") {
		t.Fatal("loopback must not be banned")
	}
	// a wrong code to confirm an action counts the same way
	e.clock.add(guessWindow) // the counts above are over
	c := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "198.51.100.20").cookie
	for i := 1; i <= guessLimit; i++ {
		callLocal(h, "POST", "/api/verify", `{"code":"000000"}`, c.Value, "198.51.100.20")
	}
	if r := callLocal(h, "POST", "/api/verify", `{"code":"`+e.code()+`"}`, c.Value, "198.51.100.20"); r.code != http.StatusTooManyRequests {
		t.Fatalf("verify after 5 wrong codes: %d", r.code)
	}

	// many addresses: more than 20 wrong sign-ins stop all sign-ins
	e.clock.add(guessWindow)
	good := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "192.0.2.200").cookie
	for i := 1; i <= brakeLimit+1; i++ {
		ip := fmt.Sprintf("198.18.0.%d", i)
		if r := callLocal(h, "POST", "/api/login", loginBody("nope nope nope", "123456"), "", ip); r.code != http.StatusForbidden {
			t.Fatalf("wrong sign-in %d: %d", i, r.code)
		}
	}
	r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "192.0.2.201")
	if r.code != http.StatusTooManyRequests || !strings.Contains(r.json["error"].(string), "paused for 5 minutes") || !e.log.has("all sign-ins are refused for 5 minutes") {
		t.Fatalf("sign-in during the brake: %d %s", r.code, r.body)
	}
	// a signed-in session keeps working
	if r := callLocal(h, "GET", "/api/status", "", good.Value, "192.0.2.200"); r.code != 200 {
		t.Fatalf("session during the brake: %d", r.code)
	}
	e.clock.add(brakeTime)
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "192.0.2.201"); r.code != 200 {
		t.Fatalf("sign-in after the brake: %d %s", r.code, r.body)
	}
}

// One-time links belong to the mode without login.
func TestLinksRefusedInLoginMode(t *testing.T) {
	e := newAuthEnv(t, false)
	setGlobal(e.dir, "RemotePort", "7879")
	_, url, client := remoteEnv(t, e)
	secret, _ := newLink(e.dir, time.Now())
	if r := send(t, client, "GET", url+"/l/"+secret, ""); r.code != 200 {
		t.Fatalf("link without login: %d", r.code)
	}
	if r := send(t, client, "GET", url+"/api/status", ""); r.code != 200 {
		t.Fatalf("link session: %d", r.code)
	}
	// the admin login is set up: the link session is over, new links are refused
	e.createAccount(t)
	if r := send(t, client, "GET", url+"/api/status", ""); r.code != http.StatusUnauthorized || r.json["login"] != true {
		t.Fatalf("link session in login mode: %d", r.code)
	}
	other, _ := newLink(e.dir, time.Now())
	if r := send(t, client, "GET", url+"/l/"+other, ""); r.code != http.StatusForbidden {
		t.Fatalf("new link in login mode: %d", r.code)
	}
	// the link cookie is no sign-in on the local page either
	h := e.ui(false).handler()
	c := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", "").cookie
	if r := callLocal(h, "POST", "/api/link", "{}", c.Value, ""); r.code != http.StatusBadRequest || !strings.Contains(r.json["error"].(string), "links are not used") {
		t.Fatalf("making a link in login mode: %d %s", r.code, r.body)
	}
}

// ---- the command line

// scriptConsole answers the questions of "banwarden admin".
type scriptConsole struct {
	term    bool
	answers []func(prompt string) string
	prompts []string
}

func (c *scriptConsole) terminal() bool                    { return c.term }
func (c *scriptConsole) password(p string) (string, error) { return c.next(p) }
func (c *scriptConsole) line(p string) (string, error)     { return c.next(p) }
func (c *scriptConsole) next(p string) (string, error) {
	c.prompts = append(c.prompts, p)
	if len(c.answers) == 0 {
		return "", io.EOF
	}
	f := c.answers[0]
	c.answers = c.answers[1:]
	return f(p), nil
}

func say(s string) func(string) string { return func(string) string { return s } }

var uriSecret = regexp.MustCompile(`otpauth://totp/[^?]+\?secret=([A-Z2-7]+)`)

// appCode reads the secret the command printed last and returns the code
// an app would show at the time of clock.
func appCode(out *bytes.Buffer, clock *fakeClock, offset int64) func(string) string {
	return func(string) string {
		m := uriSecret.FindAllStringSubmatch(out.String(), -1)
		if len(m) == 0 {
			return "none"
		}
		key, _ := decodeTOTPSecret(m[len(m)-1][1])
		return hotp(key, uint64(totpStep(clock.now())+offset), totpDigits)
	}
}

func TestAdminCLI(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)
	clock := &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	out := &bytes.Buffer{}
	logged := &testLog{}
	cli := func(answers ...func(string) string) *adminCLI {
		return &adminCLI{dir: dir, in: &scriptConsole{term: true, answers: answers}, out: out, now: clock.now, log: logged.logf}
	}

	// without a terminal nothing is asked
	c := &adminCLI{dir: dir, in: &scriptConsole{}, out: out, now: clock.now, log: logged.logf}
	if err := c.run("setup"); err == nil || !strings.Contains(err.Error(), "needs a terminal") {
		t.Fatalf("setup without terminal: %v", err)
	}
	// status without an account
	if err := cli().run("status"); err != nil || !strings.Contains(out.String(), "not set up") {
		t.Fatalf("status: %v %s", err, out)
	}

	// setup: a common password is refused, two different ones too (three
	// tries), then a wrong code, then the right one
	out.Reset()
	err := cli(say(""), say("password1234"), say(testPassword), say("something else!"),
		say(testPassword), say(testPassword), say("000000"), appCode(out, clock, 0)).run("setup")
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	text := out.String()
	for _, want := range []string{"first that attackers try", "not the same", "That code is not right",
		"otpauth://totp/BanWarden:", "&issuer=BanWarden", "Recovery codes", "The admin login is set up"} {
		if !strings.Contains(text, want) {
			t.Fatalf("setup output lacks %q:\n%s", want, text)
		}
	}
	codes := regexp.MustCompile(`\b[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}\b`).FindAllString(text, -1)
	acct, err := readAccount(dir)
	if err != nil || len(codes) != recoveryCount || len(acct.Recovery) != recoveryCount || acct.LastStep != totpStep(clock.now()) ||
		!acct.Password.verify(testPassword) || strings.Contains(string(mustJSON(t, acct)), codes[0]) {
		t.Fatalf("account after setup: %+v %v, %d codes", acct, err, len(codes))
	}
	if !logged.has("admin login was set up") {
		t.Fatal("setup must be logged")
	}
	// the code used at setup does not work again
	if _, _, ok := acct.matchCode(hotp(mustKey(t, acct), uint64(acct.LastStep), 6), clock.now()); ok {
		t.Fatal("the setup code must be spent")
	}

	// setup again: asks first, "no" changes nothing
	out.Reset()
	if err := cli(say("n")).run("setup"); err != nil || !strings.Contains(out.String(), "Nothing was changed") {
		t.Fatalf("setup again: %v %s", err, out)
	}

	// password: a wrong code changes nothing, the right one does
	clock.add(time.Minute)
	if err := cli(say(testPassword), say("000000")).run("password"); err == nil || !strings.Contains(err.Error(), "wrong password or code") {
		t.Fatalf("password with a wrong code: %v", err)
	}
	keyCode := func() func(string) string {
		return func(string) string {
			a, _ := readAccount(dir)
			return hotp(mustKey(t, a), uint64(totpStep(clock.now())), 6)
		}
	}
	if err := cli(say(testPassword), keyCode(), say("a new password 2"), say("a new password 2")).run("password"); err != nil {
		t.Fatalf("password: %v", err)
	}
	acct, _ = readAccount(dir)
	if !acct.Password.verify("a new password 2") || !acct.SessionsValidAfter.Equal(clock.now()) {
		t.Fatal("password not changed, or sessions not ended")
	}

	// reset-2fa: a new secret and new recovery codes
	clock.add(time.Minute)
	old := acct.TOTPSecret
	out.Reset()
	if err := cli(say("a new password 2"), appCode(out, clock, 1)).run("reset-2fa"); err != nil {
		t.Fatalf("reset-2fa: %v\n%s", err, out)
	}
	acct, _ = readAccount(dir)
	if acct.TOTPSecret == old || acct.RecoverySalt == "" || len(acct.Recovery) != recoveryCount {
		t.Fatal("reset-2fa did not replace the secret")
	}
	if _, _, ok := acct.matchCode(codes[0], clock.now()); ok {
		t.Fatal("old recovery codes must stop working")
	}

	// signout
	clock.add(time.Minute)
	if err := cli().run("signout"); err != nil {
		t.Fatal(err)
	}
	if acct, _ = readAccount(dir); !acct.SessionsValidAfter.Equal(clock.now()) {
		t.Fatal("signout must end the sessions")
	}

	// status with an account
	out.Reset()
	if err := cli().run("status"); err != nil || !strings.Contains(out.String(), "sign-in required") || !strings.Contains(out.String(), "0 session(s)") {
		t.Fatalf("status: %v %s", err, out)
	}

	// remove: refused while this is a server, unless development mode
	setServerPort(dir, defaultServerPort)
	clock.add(time.Minute)
	if err := cli(say("a new password 2"), keyCode()).run("remove"); err == nil || !strings.Contains(err.Error(), "server off") {
		t.Fatalf("remove on a server: %v", err)
	}
	setGlobal(dir, "DevMode", "true")
	if err := cli(say("a new password 2"), keyCode()).run("remove"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if accountExists(dir) || !logged.has("admin login was removed") {
		t.Fatal("admin.json must be gone")
	}
}

func mustKey(t *testing.T, a *adminAccount) []byte {
	t.Helper()
	k, err := decodeTOTPSecret(a.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A stored hash with less work than today is made new at the next sign-in.
func TestPasswordUpgradeAtLogin(t *testing.T) {
	e := newAuthEnv(t, true) // made with 1000 iterations
	passwordIterations = 3000
	defer func() { passwordIterations = 1000 }()
	if !e.auth.admin.login(defaultUsername, testPassword, e.code(), e.clock.now()) {
		t.Fatal("sign-in with an older hash")
	}
	acct, _ := readAccount(e.dir)
	if acct.Password.Iterations != 3000 || !acct.Password.verify(testPassword) {
		t.Fatalf("hash after sign-in: %+v", acct.Password)
	}
	// a wrong sign-in changes nothing
	passwordIterations = 4000
	if e.auth.admin.login(defaultUsername, "wrong wrong wrong", e.code(), e.clock.now()) {
		t.Fatal("wrong password accepted")
	}
	if acct, _ := readAccount(e.dir); acct.Password.Iterations != 3000 {
		t.Fatal("a wrong sign-in must not touch the hash")
	}
}
