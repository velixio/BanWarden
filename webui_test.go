package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebUI(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644); err != nil {
		t.Fatal(err)
	}
	state := `{"temporary_bans":{"203.0.113.5":{"until":"2999-01-01T00:00:00Z","rule":"R1"},"203.0.113.6":{"until":"2000-01-01T00:00:00Z","rule":"old"}},
"permanent_bans":{"2001:db8::7":{"since":"2026-01-01T00:00:00Z","reason":"manual"}}}`
	os.WriteFile(filepath.Join(dir, "state.json"), []byte(state), 0o600)
	os.WriteFile(filepath.Join(dir, "banwarden.log"), []byte("first\nsecond\n"), 0o644)

	woken := 0
	seen := newAttemptLog()
	for i := 0; i < 4; i++ {
		seen.add("BlockSSHFailedLogins", netip.MustParseAddr("203.0.113.5"), time.Now().Add(-time.Duration(i)*time.Minute))
	}
	seen.add("BlockSMBBruters", netip.MustParseAddr("198.51.100.9"), time.Now().Add(-10*time.Minute))
	ui := &webUI{dir: dir, port: 7878, wake: func() { woken++ }, attempts: seen}
	h := ui.handler()
	do := func(method, path, host, body string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const host = "127.0.0.1:7878"
	mine := map[string]string{"X-BanWarden": "1"}

	if w := do("GET", "/", host, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "<title>BanWarden</title>") {
		t.Fatalf("page: %d", w.Code)
	}
	// a foreign host name (DNS rebinding) and a wrong port are refused
	for _, bad := range []string{"evil.example:7878", "127.0.0.1:9999", "127.0.0.1"} {
		if w := do("GET", "/api/status", bad, "", nil); w.Code != http.StatusForbidden {
			t.Fatalf("host %q: got %d, want 403", bad, w.Code)
		}
	}

	w := do("GET", "/api/status", "localhost:7878", "", nil)
	var st webStatus
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != 200 {
		t.Fatalf("status: %d %v", w.Code, err)
	}
	if len(st.Temp) != 1 || st.Temp[0].IP != "203.0.113.5" || st.Temp[0].Rule != "R1" {
		t.Fatalf("temporary bans (the expired one must be hidden): %+v", st.Temp)
	}
	if len(st.Perma) != 1 || st.Perma[0].IP != "2001:db8::7" || st.Perma[0].Reason != "manual" {
		t.Fatalf("permanent bans: %+v", st.Perma)
	}
	if len(st.Rules) == 0 || len(st.Whitelist) == 0 || st.CheckInterval != 30 {
		t.Fatalf("config part: %d rules, whitelist %v, interval %d", len(st.Rules), st.Whitelist, st.CheckInterval)
	}
	if len(st.Attempts) != 2 || st.Attempts[0].IP != "203.0.113.5" || st.Attempts[0].Count != 4 || st.Attempts[0].Type != "SSH" ||
		st.Attempts[0].State != "banned" || st.Attempts[1].State != "watching" || st.Attempts[1].Type != "File sharing (SMB)" {
		t.Fatalf("attempts: %+v", st.Attempts)
	}
	if len(st.Log) != 2 || st.Log[0] != "second" {
		t.Fatalf("log must be newest first: %v", st.Log)
	}

	// a change without the header (a form on another web site) is refused
	if w := do("POST", "/api/ban", host, `{"ip":"198.51.100.1"}`, nil); w.Code != http.StatusForbidden {
		t.Fatalf("ban without header: %d", w.Code)
	}
	if w := do("POST", "/api/ban", host, `{"ip":"not-an-ip"}`, mine); w.Code != http.StatusBadRequest {
		t.Fatalf("bad ip: %d", w.Code)
	}
	if w := do("POST", "/api/ban", host, `{"ip":"127.0.0.1"}`, mine); w.Code != http.StatusBadRequest {
		t.Fatalf("loopback: %d", w.Code)
	}
	wl := "192.168.1.9"
	if st.System != "windows" {
		wl = "10.1.2.3"
	}
	if w := do("POST", "/api/ban", host, `{"ip":"`+wl+`"}`, mine); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "whitelist") {
		t.Fatalf("whitelisted address: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(dir, requestsFileName)); err == nil {
		t.Fatal("a refused request was queued")
	}

	if w := do("POST", "/api/ban", host, `{"ip":" ::ffff:198.51.100.1 "}`, mine); w.Code != 200 {
		t.Fatalf("ban: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/unban", host, `{"ip":"203.0.113.5"}`, mine); w.Code != 200 {
		t.Fatalf("unban: %d %s", w.Code, w.Body)
	}
	data, _ := os.ReadFile(filepath.Join(dir, requestsFileName))
	if string(data) != "ban 198.51.100.1\nunban 203.0.113.5\n" || woken != 2 {
		t.Fatalf("requests.txt %q, woken %d", data, woken)
	}
	w = do("GET", "/api/status", host, "", nil)
	json.Unmarshal(w.Body.Bytes(), &st)
	if len(st.Pending) != 2 {
		t.Fatalf("pending: %v", st.Pending)
	}
	// whitelist: add an entry that covers a banned address, then remove it
	if w := do("POST", "/api/whitelist", host, `{"action":"add","entry":"2001:db8::/32"}`, nil); w.Code != http.StatusForbidden {
		t.Fatalf("whitelist without header: %d", w.Code)
	}
	if w := do("POST", "/api/whitelist", host, `{"action":"add","entry":"0.0.0.0/0"}`, mine); w.Code != http.StatusBadRequest {
		t.Fatalf("whitelist everything: %d", w.Code)
	}
	os.Remove(filepath.Join(dir, requestsFileName))
	if w := do("POST", "/api/whitelist", host, `{"action":"add","entry":"2001:db8::1/32"}`, mine); w.Code != 200 {
		t.Fatalf("whitelist add: %d %s", w.Code, w.Body)
	}
	w = do("GET", "/api/status", host, "", nil)
	json.Unmarshal(w.Body.Bytes(), &st)
	if st.Whitelist[len(st.Whitelist)-1] != "2001:db8::/32" || len(st.Rules) == 0 || st.ConfigError != "" {
		t.Fatalf("after add: %v, %d rules, %q", st.Whitelist, len(st.Rules), st.ConfigError)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, requestsFileName)); string(data) != "unban 2001:db8::7\n" {
		t.Fatalf("the banned address covered by the new entry must be unbanned, got %q", data)
	}
	n := len(st.Whitelist)
	if w := do("POST", "/api/whitelist", host, `{"action":"remove","entry":"2001:db8::/32"}`, mine); w.Code != 200 {
		t.Fatalf("whitelist remove: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/whitelist", host, `{"action":"remove","entry":"2001:db8::/32"}`, mine); w.Code != http.StatusBadRequest {
		t.Fatalf("removing twice: %d", w.Code)
	}
	w = do("GET", "/api/status", host, "", nil)
	json.Unmarshal(w.Body.Bytes(), &st)
	if len(st.Whitelist) != n-1 {
		t.Fatalf("after remove: %v", st.Whitelist)
	}

	if w := do("GET", "/api/nothing", host, "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", w.Code)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
