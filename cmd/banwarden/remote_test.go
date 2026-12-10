package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"banwarden/core"
)

func TestRemoteViewing(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)

	// the certificate is made once and then reused
	cert, print, err := ensureCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, again, err := ensureCert(dir); err != nil || again != print || len(print) != 95 {
		t.Fatalf("certificate must be stable: %q then %q, %v", print, again, err)
	}

	var logged []string
	woken := 0
	rs := &remoteServer{
		ui:   &webUI{dir: dir, port: 7879, attempts: newAttemptLog(), hub: &hub{}, wake: func() { woken++ }, remote: true, viewOnly: true, auth: loadRemoteAuth(dir)},
		logf: func(f string, a ...any) { logged = append(logged, f) },
	}
	srv := httptest.NewUnstartedServer(rs)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := srv.Client()
	client.Jar = jar
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	get := func(path string) (int, string) {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// without a session nothing is shown, not even the status
	for _, path := range []string{"/", "/api/status", "/api/live"} {
		if code, body := get(path); code != http.StatusUnauthorized || strings.Contains(body, "dataDir") {
			t.Fatalf("%s without session: %d", path, code)
		}
	}

	now := time.Now()
	secret, err := newLink(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	// only the hash is stored
	if data, _ := os.ReadFile(filepath.Join(dir, remoteLinksFile)); strings.Contains(string(data), secret) {
		t.Fatal("the link secret must not be stored")
	}

	// the link opens a session and leads to the page
	if code, body := get("/l/" + secret); code != 200 || !strings.Contains(body, "<title>BanWarden</title>") {
		t.Fatalf("link: %d", code)
	}
	code, body := get("/api/status")
	var st webStatus
	if err := json.Unmarshal([]byte(body), &st); code != 200 || err != nil || !st.ViewOnly || len(st.Rules) == 0 {
		t.Fatalf("status with session: %d %v", code, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, remoteSessionsFile)); strings.Contains(string(data), jar.Cookies(mustURL(t, srv.URL))[0].Value) {
		t.Fatal("the session cookie must not be stored")
	}
	c := jar.Cookies(mustURL(t, srv.URL))[0]
	if c.Name != remoteCookie {
		t.Fatalf("cookie: %+v", c)
	}

	// view only: a change is refused even with the header
	req, _ := http.NewRequest("POST", srv.URL+"/api/ban", strings.NewReader(`{"ip":"198.51.100.1"}`))
	req.Header.Set("X-BanWarden", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := os.Stat(filepath.Join(dir, requestsFileName)); resp.StatusCode != http.StatusForbidden || err == nil {
		t.Fatalf("ban in a view-only session: %d, requests file exists: %v", resp.StatusCode, err == nil)
	}

	// the link works once: a second browser gets nothing
	other := srv.Client()
	other2 := *other
	other2.Jar, _ = cookiejar.New(nil)
	resp, _ = other2.Get(srv.URL + "/l/" + secret)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("used link: %d", resp.StatusCode)
	}
	// an old link is "expired", not a guess
	old, _ := newLink(dir, now.Add(-time.Hour))
	if code, _ := get("/l/" + old); code != http.StatusGone {
		t.Fatalf("expired link: %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, requestsFileName)); err == nil {
		t.Fatal("expired links must not ban anybody")
	}

	// a restart keeps the session, a revoke ends it
	rs.ui.auth = loadRemoteAuth(dir)
	if code, _ := get("/api/status"); code != 200 {
		t.Fatalf("session after restart: %d", code)
	}
	if err := revokeLinks(dir, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if code, _ := get("/api/status"); code != http.StatusUnauthorized {
		t.Fatalf("session after revoke: %d", code)
	}

	// guessing links: the fifth wrong one queues a ban (not for 127.0.0.1,
	// where this test comes from), after that the address is refused at once
	for i := 1; i <= guessLimit; i++ {
		if code, _ := get("/l/guess"); code != http.StatusNotFound {
			t.Fatalf("guess %d: %d", i, code)
		}
	}
	if code, _ := get("/l/guess"); code != http.StatusTooManyRequests {
		t.Fatalf("after %d guesses: %d", guessLimit, code)
	}
	if len(logged) == 0 || !strings.Contains(logged[len(logged)-1], "wrong links") {
		t.Fatalf("guessing must be logged: %v", logged)
	}

	// an allow list keeps everybody else out before anything is looked at
	rs.allow, _ = core.NewWhitelist([]string{"203.0.113.0/24"})
	if code, _ := get("/"); code != http.StatusForbidden {
		t.Fatalf("address not on the allow list: %d", code)
	}
}

func TestRemoteConfig(t *testing.T) {
	cfg, err := core.ParseConfig(defaultConfig())
	if err != nil || cfg.RemotePort != 0 || cfg.RemoteAllow != nil || cfg.RemoteChanges {
		t.Fatalf("remote viewing must be off by default: %+v %v", cfg, err)
	}
	on, err := core.SetGlobalValue(defaultConfig(), "RemotePort", "7879")
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := core.ParseConfig(on); cfg.RemotePort != 7879 || len(cfg.Tasks) == 0 {
		t.Fatalf("RemotePort after change: %d", cfg.RemotePort)
	}
	// a config file of an older version has no RemotePort line
	old := strings.Replace(string(defaultConfig()), "<RemotePort>0</RemotePort>", "", 1)
	on, err = core.SetGlobalValue([]byte(old), "RemotePort", "9000")
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := core.ParseConfig(on); cfg.RemotePort != 9000 {
		t.Fatalf("RemotePort added to an old file: %d", cfg.RemotePort)
	}
	// the same port as the local web UI cannot work
	same, _ := core.SetGlobalValue(defaultConfig(), "RemotePort", "7878")
	if cfg, _ := core.ParseConfig(same); cfg.RemotePort != 0 || len(cfg.Warnings) == 0 {
		t.Fatal("RemotePort equal to WebPort must be refused with a warning")
	}
}

func TestRemoteFromLocalPage(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)
	call := func(ui *webUI, path, body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("X-BanWarden", "1")
		w := httptest.NewRecorder()
		ui.routes().ServeHTTP(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	woken := 0
	local := &webUI{dir: dir, port: 7878, attempts: newAttemptLog(), wake: func() { woken++ }}
	// a remote session must not be able to keep itself alive, even when it may change things
	far := &webUI{dir: dir, port: 7879, attempts: newAttemptLog(), remote: true, viewOnly: false}

	if code, _ := call(local, "/api/link", "{}"); code != http.StatusBadRequest {
		t.Fatalf("link while remote viewing is off: %d", code)
	}
	if code, _ := call(far, "/api/remote", `{"action":"on"}`); code != http.StatusForbidden {
		t.Fatalf("remote session turning remote viewing on: %d", code)
	}
	if code, _ := call(local, "/api/remote", `{"action":"on"}`); code != 200 || woken != 1 {
		t.Fatalf("turn on: %d, woken %d", code, woken)
	}
	if st := local.buildStatus(time.Now()); st.Remote.Port != defaultRemote || st.Remote.Session || st.Remote.OpenPort == "" {
		t.Fatalf("status after turning on: %+v", st.Remote)
	}
	if st := far.buildStatus(time.Now()); !st.Remote.Session || st.Remote.Host != "" {
		t.Fatalf("status of a remote session: %+v", st.Remote)
	}
	if code, _ := call(far, "/api/link", "{}"); code != http.StatusForbidden {
		t.Fatalf("remote session making a link: %d", code)
	}

	code, out := call(local, "/api/link", "{}")
	secret, _ := out["secret"].(string)
	if code != 200 || len(secret) < 40 || out["port"] != float64(defaultRemote) || out["fingerprint"] == "" {
		t.Fatalf("link: %d %v", code, out)
	}
	auth := loadRemoteAuth(dir)
	cookie, result := auth.open(secret, time.Now())
	if result != linkOK || !auth.valid(cookie, time.Now()) {
		t.Fatal("the link made by the page must open a session")
	}

	// turning it off ends the session
	time.Sleep(10 * time.Millisecond)
	if code, _ := call(local, "/api/remote", `{"action":"off"}`); code != 200 {
		t.Fatalf("turn off: %d", code)
	}
	if cfg, _ := core.LoadConfig(filepath.Join(dir, "config.xml")); cfg.RemotePort != 0 {
		t.Fatal("RemotePort must be 0 after turning off")
	}
	if auth.valid(cookie, time.Now()) {
		t.Fatal("session still valid after remote viewing was turned off")
	}
}
