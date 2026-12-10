package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"banwarden/core"
)

// testLog collects log lines, safe for several goroutines.
type testLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *testLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }

func (l *testLog) has(part string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, part) {
			return true
		}
	}
	return false
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); !cond(); {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// testServer is a server data folder with its fleet behind a loopback
// HTTPS port, like syncServer starts it.
type testServer struct {
	dir   string
	fleet *fleet
	hub   *hub
	log   *testLog
	url   string
	print string // the certificate fingerprint, for browsers
	pin   string // the key pin, for machines
	woken int
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	s := &testServer{dir: t.TempDir(), hub: &hub{}, log: &testLog{}}
	os.WriteFile(filepath.Join(s.dir, "config.xml"), defaultConfig(), 0o644)
	if err := setServerPort(s.dir, defaultServerPort); err != nil {
		t.Fatal(err)
	}
	// these tests are about the machines, not the sign-in (auth_test.go):
	// a server without an admin login needs development mode
	if err := setGlobal(s.dir, "DevMode", "true"); err != nil {
		t.Fatal(err)
	}
	cert, print, err := ensureCert(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s.print, s.pin = print, keyPin(cert)
	s.fleet = newFleet(s.dir, s.log.logf, s.hub, func() { s.woken++ })
	srv := httptest.NewUnstartedServer(s.fleet.handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(func() {
		s.fleet.closeAll()
		srv.Close()
	})
	s.url = srv.URL
	return s
}

func (s *testServer) code(t *testing.T) string {
	t.Helper()
	secret, err := s.fleet.newInvite(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return joinCode(secret, s.pin)
}

func newMachineDir(t *testing.T) string {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)
	return dir
}

func TestFleetJoin(t *testing.T) {
	s := newTestServer(t)
	code := s.code(t)
	if !strings.Contains(code, ".") || len(code) < 64+40 {
		t.Fatalf("code: %q", code)
	}

	m1 := newMachineDir(t)
	l, err := joinServer(m1, s.url, code, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if l.Name != "web1" || l.URL != s.url || l.KeyPin != s.pin || len(s.pin) != 64 {
		t.Fatalf("link: %+v", l)
	}
	if st, err := os.Stat(filepath.Join(m1, serverLinkFile)); err != nil || (st.Mode().Perm() != 0o600 && os.PathSeparator == '/') {
		t.Fatalf("server-link.json: %v", err)
	}
	if again, err := readServerLink(m1); err != nil || *again != *l {
		t.Fatalf("server-link.json read back: %+v %v", again, err)
	}
	// only hashes are stored on the server
	data, _ := os.ReadFile(filepath.Join(s.dir, machinesFile))
	secret, _, _ := strings.Cut(code, ".")
	if strings.Contains(string(data), l.Token) || strings.Contains(string(data), secret) || !strings.Contains(string(data), hashSecret(l.Token)) {
		t.Fatal("machines.json must hold hashes only")
	}
	if st, _ := os.Stat(filepath.Join(s.dir, machinesFile)); os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
		t.Fatalf("machines.json mode %v", st.Mode())
	}
	// a second join of the same machine is refused before anything is sent
	if _, err := joinServer(m1, s.url, s.code(t), "web1"); err == nil || !strings.Contains(err.Error(), "leave") {
		t.Fatalf("joined twice: %v", err)
	}

	// the code works once; "used" is not a guess
	m2 := newMachineDir(t)
	if _, err := joinServer(m2, s.url, code, "web2"); err == nil || !strings.Contains(err.Error(), "used already") {
		t.Fatalf("used code: %v", err)
	}
	// an old code (made on the command line) is "expired", not a guess
	old, _ := queueInvite(s.dir, time.Now().Add(-time.Hour))
	if _, err := joinServer(m2, s.url, joinCode(old, s.pin), "web2"); err == nil || !strings.Contains(err.Error(), "older than 15 minutes") {
		t.Fatalf("expired code: %v", err)
	}
	s.fleet.mu.Lock()
	guesses := len(s.fleet.guesses)
	s.fleet.mu.Unlock()
	if guesses != 0 {
		t.Fatal("used and expired codes must not count as guesses")
	}
	if _, err := os.Stat(filepath.Join(m2, serverLinkFile)); err == nil {
		t.Fatal("a refused join must not write server-link.json")
	}

	// names are made unique
	l2, err := joinServer(m2, s.url, s.code(t), "WEB1")
	if err != nil || l2.Name != "WEB1-2" {
		t.Fatalf("second machine: %+v %v", l2, err)
	}

	// a code from another server: the certificate does not match, nothing is sent
	other := t.TempDir()
	otherCert, _, _ := ensureCert(other)
	otherPin := keyPin(otherCert)
	m3 := newMachineDir(t)
	good := s.code(t)
	sec, _, _ := strings.Cut(good, ".")
	_, err = joinServer(m3, s.url, joinCode(sec, otherPin), "m3")
	if err == nil || !strings.Contains(err.Error(), "not the server that made this code") {
		t.Fatalf("pinning: %v", err)
	}
	// the agent connection is pinned the same way
	_, err = wsDial(t.Context(), s.url+"/agent", pinnedTLS(otherPin), http.Header{})
	if !errors.Is(err, errWrongServer) {
		t.Fatalf("agent pinning: %v", err)
	}
	// the code was not used up by the refused try
	if _, err := joinServer(m3, s.url, good, "m3"); err != nil {
		t.Fatalf("code after a refused certificate: %v", err)
	}
	if _, err := joinServer(newMachineDir(t), s.url, "short", "x"); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Fatalf("incomplete code: %v", err)
	}
	if _, err := joinServer(newMachineDir(t), "http://"+strings.TrimPrefix(s.url, "https://"), good, "x"); err == nil {
		t.Fatal("http must be refused")
	}

	// wrong codes from loopback: refused, then blocked, never banned
	for i := 1; i <= guessLimit; i++ {
		_, err := joinServer(newMachineDir(t), s.url, joinCode("wrong"+strconv.Itoa(i), s.pin), "x")
		if err == nil || !strings.Contains(err.Error(), "not valid") {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	if _, err := joinServer(newMachineDir(t), s.url, s.code(t), "x"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("after %d guesses even a good code is refused: %v", guessLimit, err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, requestsFileName)); err == nil {
		t.Fatal("loopback must not be banned")
	}

	// from a real address the fifth wrong code queues a ban
	h := s.fleet.handler()
	post := func(path, body, auth string) int {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		if path == "/agent" {
			r.Method = "GET"
			r.Header.Set("Authorization", auth)
		}
		r.RemoteAddr = "203.0.113.9:40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 1; i < guessLimit; i++ {
		if code := post("/join", `{"code":"nope"}`, ""); code != http.StatusForbidden {
			t.Fatalf("wrong code %d: %d", i, code)
		}
	}
	// a wrong token counts the same way
	if code := post("/agent", "", "Bearer "+l.ID+".wrongtoken"); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	if data, _ := os.ReadFile(filepath.Join(s.dir, requestsFileName)); string(data) != "ban 203.0.113.9\n" || s.woken != 1 {
		t.Fatalf("guesser not banned: %q, woken %d", data, s.woken)
	}
	if code := post("/join", `{"code":"nope"}`, ""); code != http.StatusTooManyRequests {
		t.Fatalf("after the ban: %d", code)
	}
	// the port serves nothing else
	if code := post("/", "", ""); code != http.StatusNotFound {
		t.Fatalf("other path: %d", code)
	}
}

// startAgent runs the machine side of a joined data folder.
func startAgent(t *testing.T, dir string) (*agentLink, *hub, *testLog) {
	t.Helper()
	h, lg := &hub{}, &testLog{}
	g := &agentLink{dir: dir, logf: lg.logf, hub: h, attempts: newAttemptLog()}
	g.sync(t.Context())
	t.Cleanup(g.stop)
	return g, h, lg
}

func TestFleetEndToEnd(t *testing.T) {
	s := newTestServer(t)
	mdir := newMachineDir(t)
	os.WriteFile(filepath.Join(mdir, "banwarden.log"), []byte("2026-12-10 10:00:00 machine started\n"), 0o644)
	l, err := joinServer(mdir, s.url, s.code(t), "web1")
	if err != nil {
		t.Fatal(err)
	}
	g, mhub, mlog := startAgent(t, mdir)

	row := func() webMachine {
		rows := s.fleet.rows()
		if len(rows) != 1 {
			return webMachine{}
		}
		return rows[0]
	}
	eventually(t, "machine online with a status", func() bool { r := row(); return r.Online && r.Known })
	if r := row(); r.Name != "web1" || r.Changes != "ban" || r.System == "" || r.Version != version {
		t.Fatalf("row: %+v", r)
	}
	if _, connected := g.state(); !connected || !mlog.has("connected to the server") {
		t.Fatal("the machine must know and log that it is connected")
	}
	if d, _ := readFleetData(s.dir); len(d.Machines) != 1 || !d.Machines[0].Online {
		t.Fatalf("machines.json must say online: %+v", d.Machines)
	}

	// the web UI of the server
	ui := &webUI{dir: s.dir, port: 7878, hub: s.hub, fleet: s.fleet, attempts: newAttemptLog(), done: t.Context().Done()}
	web := httptest.NewUnstartedServer(nil)
	ui.port = web.Listener.Addr().(*net.TCPAddr).Port
	web.Config.Handler = ui.handler()
	web.Start()
	defer web.Close()
	host := "127.0.0.1:" + strconv.Itoa(ui.port)
	call := func(method, path, body string, header bool) (int, map[string]any, webStatus) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = host
		if header {
			r.Header.Set("X-BanWarden", "1")
		}
		w := httptest.NewRecorder()
		ui.handler().ServeHTTP(w, r)
		var out map[string]any
		var st webStatus
		json.Unmarshal(w.Body.Bytes(), &out)
		json.Unmarshal(w.Body.Bytes(), &st)
		return w.Code, out, st
	}

	code, _, own := call("GET", "/api/status", "", false)
	if code != 200 || own.Fleet == nil || own.Machine != nil || len(own.Fleet.Machines) != 1 || !own.Fleet.Machines[0].Online ||
		own.Fleet.Port != defaultServerPort || own.Fleet.Self.Name != "This server" {
		t.Fatalf("own status: %d %+v", code, own.Fleet)
	}
	code, _, ms := call("GET", "/api/status?machine="+l.ID, "", false)
	if code != 200 || ms.Machine == nil || ms.Machine.Name != "web1" || !ms.Machine.Online || ms.Machine.Changes != "ban" ||
		ms.Fleet == nil || ms.DataDir != mdir || len(ms.Rules) == 0 || ms.Remote.Port != 0 || ms.ServerLink != nil ||
		len(ms.Log) == 0 || ms.Log[0] != "2026-12-10 10:00:00 machine started" {
		t.Fatalf("machine status: %d %+v", code, ms.Machine)
	}
	if code, _, _ := call("GET", "/api/status?machine=nobody", "", false); code != http.StatusNotFound {
		t.Fatalf("unknown machine: %d", code)
	}

	// live: the page of the machine follows its changes
	ws, err := wsDial(t.Context(), "ws://"+host+"/api/live?machine="+l.ID, nil, http.Header{"Origin": {"http://" + host}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.conn.SetDeadline(time.Now().Add(8 * time.Second))
	var live webStatus
	msg, err := ws.ReadMessage()
	if json.Unmarshal(msg, &live); err != nil || live.Machine == nil || live.Machine.ID != l.ID {
		t.Fatalf("live first message: %v", err)
	}
	f, _ := os.OpenFile(filepath.Join(mdir, "banwarden.log"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("2026-12-10 10:00:05 something new\n")
	f.Close()
	mhub.poke() // the service does this after every check
	for live.Log[0] != "2026-12-10 10:00:05 something new" {
		msg, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("live update: %v", err)
		}
		live = webStatus{}
		json.Unmarshal(msg, &live)
	}
	if _, err := wsDial(t.Context(), "ws://"+host+"/api/live?machine=nobody", nil, http.Header{"Origin": {"http://" + host}}); err == nil {
		t.Fatal("live of an unknown machine")
	}

	// commands: a ban is queued on the machine
	if code, _, _ := call("POST", "/api/ban?machine="+l.ID, `{"ip":"198.51.100.7"}`, false); code != http.StatusForbidden {
		t.Fatalf("ban without header: %d", code)
	}
	if code, out, _ := call("POST", "/api/ban?machine="+l.ID, `{"ip":"198.51.100.7"}`, true); code != 200 {
		t.Fatalf("ban: %d %v", code, out)
	}
	if data, _ := os.ReadFile(filepath.Join(mdir, requestsFileName)); string(data) != "ban 198.51.100.7\n" {
		t.Fatalf("machine requests.txt: %q", data)
	}
	if _, err := os.Stat(filepath.Join(s.dir, requestsFileName)); err == nil {
		t.Fatal("the ban was queued on the server instead of the machine")
	}
	// the machine checks like its own web UI does
	if code, out, _ := call("POST", "/api/ban?machine="+l.ID, `{"ip":"127.0.0.1"}`, true); code != http.StatusConflict ||
		out["error"] != "web1: this address cannot be banned" {
		t.Fatalf("loopback ban: %d %v", code, out)
	}
	// ServerChanges=ban: no unban, no whitelist; the server refuses at once ...
	if code, out, _ := call("POST", "/api/unban?machine="+l.ID, `{"ip":"198.51.100.7"}`, true); code != http.StatusConflict ||
		out["error"] != "web1 does not allow this (ServerChanges in its config.xml)" {
		t.Fatalf("unban under ServerChanges=ban: %d %v", code, out)
	}
	// ... and the machine refuses by itself, whatever the server thinks
	s.fleet.mu.Lock()
	s.fleet.reports[l.ID].changes = "all"
	s.fleet.mu.Unlock()
	if err := s.fleet.command(l.ID, "whitelist-add", "203.0.113.0/24", commandWait); err == nil ||
		err.Error() != "web1 does not allow this (ServerChanges in its config.xml)" {
		t.Fatalf("machine must refuse by itself: %v", err)
	}
	if cfg, _ := core.LoadConfig(filepath.Join(mdir, "config.xml")); strings.Contains(strings.Join(cfg.WhitelistEntries, ";"), "203.0.113.0/24") {
		t.Fatal("refused whitelist change was made")
	}

	// ServerChanges=all on the machine: the new status says so, and unban works
	if err := setGlobal(mdir, "ServerChanges", "all"); err != nil {
		t.Fatal(err)
	}
	mhub.poke()
	eventually(t, "changes=all reported", func() bool { return row().Changes == "all" })
	if code, out, _ := call("POST", "/api/unban?machine="+l.ID, `{"ip":"198.51.100.7"}`, true); code != 200 {
		t.Fatalf("unban under ServerChanges=all: %d %v", code, out)
	}
	if code, out, _ := call("POST", "/api/whitelist?machine="+l.ID, `{"action":"add","entry":"203.0.113.0/24"}`, true); code != 200 {
		t.Fatalf("whitelist add: %d %v", code, out)
	}
	if data, _ := os.ReadFile(filepath.Join(mdir, requestsFileName)); string(data) != "ban 198.51.100.7\nunban 198.51.100.7\n" {
		t.Fatalf("machine requests.txt: %q", data)
	}
	if cfg, _ := core.LoadConfig(filepath.Join(mdir, "config.xml")); !strings.Contains(strings.Join(cfg.WhitelistEntries, ";"), "203.0.113.0/24") {
		t.Fatalf("machine whitelist: %v", cfg.WhitelistEntries)
	}
	if code, out, _ := call("POST", "/api/whitelist?machine="+l.ID, `{"action":"remove","entry":"192.0.2.99"}`, true); code != http.StatusConflict ||
		!strings.Contains(out["error"].(string), "not on the whitelist") {
		t.Fatalf("whitelist remove of a missing entry: %d %v", code, out)
	}

	// a view-only remote session cannot send commands either
	far := &webUI{dir: s.dir, port: 7879, hub: s.hub, fleet: s.fleet, attempts: newAttemptLog(), remote: true, viewOnly: true}
	r := httptest.NewRequest("POST", "/api/ban?machine="+l.ID, strings.NewReader(`{"ip":"198.51.100.8"}`))
	r.Header.Set("X-BanWarden", "1")
	w := httptest.NewRecorder()
	far.routes().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("view-only session: %d", w.Code)
	}

	// offline: the last status stays visible, commands get a clear error
	g.stop()
	eventually(t, "machine offline", func() bool { return !row().Online })
	if code, out, _ := call("POST", "/api/ban?machine="+l.ID, `{"ip":"198.51.100.9"}`, true); code != http.StatusConflict || out["error"] != "web1 is offline" {
		t.Fatalf("ban while offline: %d %v", code, out)
	}
	code, _, ms = call("GET", "/api/status?machine="+l.ID, "", false)
	if code != 200 || ms.Machine.Online || ms.Machine.LastSeen.IsZero() || len(ms.Rules) == 0 {
		t.Fatalf("status of an offline machine: %d %+v", code, ms.Machine)
	}

	// back online, then removed on the command line: the connection is dropped
	g.mu.Lock()
	g.key = ""
	g.mu.Unlock()
	g.sync(t.Context())
	eventually(t, "machine online again", func() bool { return row().Online })
	if err := appendFleetRequest(s.dir, "remove "+l.ID); err != nil {
		t.Fatal(err)
	}
	s.fleet.applyRequests(time.Now())
	if rows := s.fleet.rows(); len(rows) != 0 {
		t.Fatalf("still listed: %+v", rows)
	}
	eventually(t, "machine told it was removed", func() bool {
		_, connected := g.state()
		return !connected && mlog.has("was removed from the server")
	})
	if code, _, _ := call("GET", "/api/status?machine="+l.ID, "", false); code != http.StatusNotFound {
		t.Fatalf("status of a removed machine: %d", code)
	}
	s.fleet.mu.Lock()
	guesses := len(s.fleet.guesses)
	s.fleet.mu.Unlock()
	if guesses != 0 {
		t.Fatal("a removed machine that tries again is no guesser")
	}

	// leave: the machine side stops
	os.Remove(filepath.Join(mdir, serverLinkFile))
	g.sync(t.Context())
	if link, _ := g.state(); link != nil || !mlog.has("left the server") {
		t.Fatal("leave must stop the link")
	}
}

func TestFleetWebAPI(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)
	setGlobal(dir, "DevMode", "true") // the sign-in is tested in auth_test.go
	h := &hub{}
	f := newFleet(dir, nil, h, nil)
	woken := 0
	local := &webUI{dir: dir, port: 7878, hub: h, fleet: f, attempts: newAttemptLog(), wake: func() { woken++ }}
	far := &webUI{dir: dir, port: 7879, hub: h, fleet: f, attempts: newAttemptLog(), remote: true}
	call := func(ui *webUI, body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "/api/fleet", strings.NewReader(body))
		r.Header.Set("X-BanWarden", "1")
		w := httptest.NewRecorder()
		ui.routes().ServeHTTP(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	if st := local.buildStatus(time.Now()); st.Fleet != nil || st.ServerLink != nil {
		t.Fatal("no fleet while the server is off")
	}
	if code, _ := call(local, `{"action":"invite"}`); code != http.StatusBadRequest {
		t.Fatalf("invite while off: %d", code)
	}
	if code, _ := call(far, `{"action":"on"}`); code != http.StatusForbidden {
		t.Fatalf("remote session turning the server on: %d", code)
	}
	if code, _ := call(local, `{"action":"on"}`); code != 200 || woken != 1 {
		t.Fatalf("on: %d", code)
	}
	st := local.buildStatus(time.Now())
	if st.Fleet == nil || st.Fleet.Port != defaultServerPort || st.Fleet.OpenPort == "" || len(st.Fleet.Machines) != 0 {
		t.Fatalf("fleet after on: %+v", st.Fleet)
	}
	if code, _ := call(far, `{"action":"invite"}`); code != http.StatusForbidden {
		t.Fatalf("remote session making a code: %d", code)
	}
	code, out := call(local, `{"action":"invite"}`)
	joinCodeText, _ := out["code"].(string)
	secret, print, _ := strings.Cut(joinCodeText, ".")
	if code != 200 || len(print) != 64 || out["port"] != float64(defaultServerPort) || out["host"] == "" {
		t.Fatalf("invite: %d %v", code, out)
	}
	ans, c, _ := f.join(netipMust("192.0.2.1"), joinRequest{Code: joinCodeText, Name: "db"}, time.Now())
	if c != 200 || ans.Name != "db" {
		t.Fatalf("the page's code must work: %d", c)
	}
	_, c, _ = f.join(netipMust("192.0.2.1"), joinRequest{Code: secret, Name: "db"}, time.Now())
	if c != http.StatusGone {
		t.Fatalf("page code used twice: %d", c)
	}

	// off keeps the machines; remove takes one away
	if code, _ := call(local, `{"action":"off"}`); code != 200 {
		t.Fatalf("off: %d", code)
	}
	if d, _ := readFleetData(dir); len(d.Machines) != 1 {
		t.Fatal("off must keep machines.json")
	}
	if code, _ := call(local, `{"action":"remove","id":"bad id\ninvite x"}`); code != http.StatusBadRequest {
		t.Fatalf("remove with a bad id: %d", code)
	}
	if code, _ := call(local, `{"action":"remove","id":"`+ans.ID+`"}`); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if d, _ := readFleetData(dir); len(d.Machines) != 0 || len(d.Removed) != 1 {
		t.Fatalf("after remove: %+v", d)
	}
	// with the server off, a machine view does not exist
	if code := httptest.NewRecorder(); true {
		r := httptest.NewRequest("GET", "/api/status?machine=x", nil)
		local.routes().ServeHTTP(code, r)
		if code.Code != http.StatusNotFound {
			t.Fatalf("machine view while off: %d", code.Code)
		}
	}

	// a machine that joined a server shows the link
	mdir := newMachineDir(t)
	os.WriteFile(filepath.Join(mdir, serverLinkFile), []byte(`{"url":"https://192.0.2.5:7880","keyPin":"`+strings.Repeat("ab", 32)+`","id":"x1","token":"t","name":"web1"}`), 0o600)
	setGlobal(mdir, "ServerChanges", "none")
	m := &webUI{dir: mdir, attempts: newAttemptLog()}
	if st := m.buildStatus(time.Now()); st.ServerLink == nil || st.ServerLink.URL != "https://192.0.2.5:7880" || st.ServerLink.Changes != "none" || st.ServerLink.Connected {
		t.Fatalf("server link in the status: %+v", st.ServerLink)
	}
}

func TestServerConfig(t *testing.T) {
	cfg, err := core.ParseConfig(defaultConfig())
	if err != nil || cfg.ServerPort != 0 || cfg.ServerChanges != "ban" {
		t.Fatalf("defaults: %d %q %v", cfg.ServerPort, cfg.ServerChanges, err)
	}
	// a config file of an older version has neither element
	old := string(defaultConfig())
	for _, e := range []string{"<ServerPort>0</ServerPort>", "<ServerChanges>ban</ServerChanges>"} {
		if !strings.Contains(old, e) {
			t.Fatalf("default config.xml has no %s", e)
		}
		old = strings.Replace(old, e, "", 1)
	}
	if cfg, err := core.ParseConfig([]byte(old)); err != nil || cfg.ServerPort != 0 || cfg.ServerChanges != "ban" || len(cfg.Warnings) != 0 {
		t.Fatalf("old file: %+v %v", cfg, err)
	}
	for value, want := range map[string]string{"ALL": "all", " none ": "none", "ban": "ban", "everything": "none"} {
		out, err := core.SetGlobalValue([]byte(old), "ServerChanges", value)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ := core.ParseConfig(out)
		if cfg.ServerChanges != want || (value == "everything") != (len(cfg.Warnings) == 1) {
			t.Fatalf("ServerChanges %q: %q, warnings %v", value, cfg.ServerChanges, cfg.Warnings)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), []byte(old), 0o644)
	if err := setServerPort(dir, 9000); err != nil {
		t.Fatal(err)
	}
	if cfg, _ := core.LoadConfig(filepath.Join(dir, "config.xml")); cfg.ServerPort != 9000 || len(cfg.Tasks) == 0 {
		t.Fatalf("ServerPort added to an old file: %d", cfg.ServerPort)
	}
	// the port of the web UI or of remote viewing cannot be used
	if err := setServerPort(dir, 7878); err == nil {
		t.Fatal("ServerPort equal to WebPort must be refused")
	}
	same, _ := core.SetGlobalValue([]byte(old), "ServerPort", "7878")
	if cfg, _ := core.ParseConfig(same); cfg.ServerPort != 0 || len(cfg.Warnings) != 1 {
		t.Fatal("ServerPort equal to WebPort must be off with a warning")
	}
	if cfg, _ := core.LoadConfig(filepath.Join(dir, "config.xml")); cfg.ServerPort != 9000 {
		t.Fatal("a refused change must leave config.xml as it was")
	}
}

// The service opens the port when <ServerPort> is set and closes it, with
// every machine connection, when it is set to 0 again.
func TestServerSyncPort(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := setServerPort(dir, port); err != nil {
		t.Fatal(err)
	}
	a := &app{dir: dir, hub: &hub{}, wake: make(chan struct{}, 1)}
	a.fleet = newFleet(dir, a.logf, a.hub, a.wakeUp)
	cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
	if err != nil {
		t.Fatal(err)
	}
	a.cfg = cfg
	a.syncServer(t.Context())
	if a.server == nil {
		t.Fatalf("server not started: %s", tailLines(filepath.Join(dir, "banwarden.log"), 1000))
	}
	cert, _, _ := ensureCert(dir)
	pin := keyPin(cert)
	secret, _ := a.fleet.newInvite(time.Now())
	url := "https://127.0.0.1:" + strconv.Itoa(port)
	mdir := newMachineDir(t)
	if _, err := joinServer(mdir, url, joinCode(secret, pin), "m1"); err != nil {
		t.Fatal(err)
	}
	g, _, _ := startAgent(t, mdir)
	eventually(t, "machine online", func() bool { _, c := g.state(); return c })

	// HTTP/1.1 only, and no web pages on this port
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: pinnedTLS(pin), ForceAttemptHTTP2: true}}
	resp, err := client.Get(url + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || resp.ProtoMajor != 1 {
		t.Fatalf("page on the server port: %d %s", resp.StatusCode, resp.Proto)
	}

	a.cfg.ServerPort = 0
	a.syncServer(t.Context())
	if _, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second); err == nil {
		t.Fatal("port still open after turning the server off")
	}
	eventually(t, "machine disconnected", func() bool { _, c := g.state(); return !c })
	if d, _ := readFleetData(dir); len(d.Machines) != 1 || d.Machines[0].Online {
		t.Fatalf("off keeps the machines, offline: %+v", d.Machines)
	}
}

// A machine the server does not know (machines.json lost, say) stops
// trying instead of being banned as a guesser after a few minutes.
func TestAgentStopsWhenUnknown(t *testing.T) {
	s := newTestServer(t)
	mdir := newMachineDir(t)
	link := serverLink{URL: s.url, KeyPin: s.pin, ID: "unknownid", Token: "x", Name: "m"}
	data, _ := json.Marshal(link)
	os.WriteFile(filepath.Join(mdir, serverLinkFile), data, 0o600)
	_, _, lg := startAgent(t, mdir)
	eventually(t, "the machine gives up", func() bool { return lg.has("does not know this machine") })
	time.Sleep(2500 * time.Millisecond) // two more tries would have happened by now
	s.fleet.mu.Lock()
	n := len(s.fleet.guesses[netipMust("127.0.0.1")])
	s.fleet.mu.Unlock()
	if n != 1 {
		t.Fatalf("the machine tried %d times", n)
	}
}

// A certificate that is about to end is renewed with the same key, and a
// machine that joined with the key pin keeps connecting. Another key is
// refused.
func TestCertRenewalKeepsMachines(t *testing.T) {
	dir := t.TempDir()
	first, firstPrint, err := ensureCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	pin := keyPin(first)
	if len(pin) != 64 {
		t.Fatalf("pin %q", pin)
	}
	if st, _ := os.Stat(filepath.Join(dir, remoteCertFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("remote-cert.pem mode %v", st.Mode())
	}

	// make the stored certificate end in 10 days, with the same key
	key := keyFromPEM(mustRead(t, filepath.Join(dir, remoteCertFile)))
	if key == nil {
		t.Fatal("no key in remote-cert.pem")
	}
	old, err := newCertValid(key, time.Now().Add(-790*24*time.Hour), time.Now().Add(10*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSecretFile(filepath.Join(dir, remoteCertFile), old); err != nil {
		t.Fatal(err)
	}
	oldCert, oldPrint, err := ensureCertNoRenew(dir)
	if err != nil || oldPrint == firstPrint || keyPin(oldCert) != pin {
		t.Fatalf("test setup: %v", err)
	}

	renewed, newPrint, err := ensureCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	if newPrint == oldPrint || keyPin(renewed) != pin || time.Until(renewed.Leaf.NotAfter) < 700*24*time.Hour {
		t.Fatalf("renewal: print changed %v, pin kept %v, ends %v", newPrint != oldPrint, keyPin(renewed) == pin, renewed.Leaf.NotAfter)
	}
	if st, _ := os.Stat(filepath.Join(dir, remoteCertFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("renewed remote-cert.pem mode %v", st.Mode())
	}

	// the machine's pinned connection accepts the renewed certificate ...
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{renewed}}
	srv.StartTLS()
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: pinnedTLS(pin)}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("pinned connection to the renewed certificate: %v", err)
	}
	resp.Body.Close()
	// ... and refuses a certificate with another key, even with the same name
	other, _, _ := ensureCert(t.TempDir())
	srv2 := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv2.TLS = &tls.Config{Certificates: []tls.Certificate{other}}
	srv2.StartTLS()
	defer srv2.Close()
	if _, err := client.Get(srv2.URL); !errors.Is(err, errWrongServer) {
		t.Fatalf("another key: %v", err)
	}

	// the running port renews by itself (certGetter)
	if err := writeSecretFile(filepath.Join(dir, remoteCertFile), old); err != nil {
		t.Fatal(err)
	}
	get := certGetter(dir, oldCert)
	c, err := get(nil)
	if err != nil || c.Leaf == nil || time.Until(c.Leaf.NotAfter) < 700*24*time.Hour || keyPin(*c) != pin {
		t.Fatalf("certGetter: %v", err)
	}

	// a damaged file gets a new key; the old file is kept aside
	os.WriteFile(filepath.Join(dir, remoteCertFile), []byte("garbage"), 0o600)
	fresh, _, err := ensureCert(dir)
	if err != nil || keyPin(fresh) == pin {
		t.Fatalf("damaged file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, remoteCertFile+".broken")); err != nil {
		t.Fatal("the damaged file must be kept aside")
	}
}

// ensureCertNoRenew reads remote-cert.pem as it is.
func ensureCertNoRenew(dir string) (tls.Certificate, string, error) {
	data, err := os.ReadFile(filepath.Join(dir, remoteCertFile))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := tls.X509KeyPair(data, data)
	if err != nil {
		return c, "", err
	}
	return c, fingerprint(c.Certificate[0]), nil
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
