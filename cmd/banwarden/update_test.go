package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testRelease makes a signed release folder and makes its key the one
// that updates are checked with.
func testRelease(t *testing.T, ver string, programs map[string]string) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := updatePub
	updatePub = pub
	t.Cleanup(func() { updatePub = old })
	return signedFolder(t, priv, ver, programs), priv
}

func signedFolder(t *testing.T, key ed25519.PrivateKey, ver string, programs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range programs {
		os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755)
	}
	if _, err := signRelease(dir, key, ver); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestUpdateChecks(t *testing.T) {
	programs := map[string]string{"banwarden-linux-amd64": "new linux program", "banwarden-windows-amd64.exe": "new windows program", "notes.txt": "ignored"}
	dir, key := testRelease(t, "1.2.0", programs)
	fetch := func(folder, goos, have, build string) ([]byte, error) {
		_, bin, err := fetchUpdate(dirSource(folder), goos, "amd64", have, build)
		return bin, err
	}

	bin, err := fetch(dir, "linux", "1.1.9", "x")
	if err != nil || string(bin) != "new linux program" {
		t.Fatalf("good update: %q %v", bin, err)
	}
	if bin, _ := fetch(dir, "windows", "1.2.0", "x"); string(bin) != "new windows program" {
		t.Fatal("the same version with another program is an update (a rebuilt release)")
	}
	if _, err := fetch(dir, "linux", "1.2.1", "x"); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("an older version was accepted: %v", err)
	}
	if _, err := fetch(dir, "darwin", "1.0.0", "x"); err == nil || !strings.Contains(err.Error(), "no program for this system") {
		t.Fatalf("missing system: %v", err)
	}
	m, _ := readManifest(mustReadFile(t, dir, manifestName), mustReadFile(t, dir, signatureName))
	if _, err := fetch(dir, "linux", "1.0.0", m.Files["banwarden-linux-amd64"].SHA256); !errors.Is(err, errUpToDate) {
		t.Fatalf("the same program: %v", err)
	}
	if _, ok := m.Files["notes.txt"]; ok {
		t.Fatal("a file that is no program is in the list")
	}

	// a changed program
	bad := signedFolder(t, key, "1.2.0", programs)
	os.WriteFile(filepath.Join(bad, "banwarden-linux-amd64"), []byte("bad linux program"), 0o755)
	if _, err := fetch(bad, "linux", "1.0.0", "x"); err == nil || !strings.Contains(err.Error(), "not the one in the signed list") {
		t.Fatalf("a changed program was accepted: %v", err)
	}
	// a changed list
	bad = signedFolder(t, key, "1.2.0", programs)
	list := strings.Replace(string(mustReadFile(t, bad, manifestName)), "1.2.0", "9.9.9", 1)
	os.WriteFile(filepath.Join(bad, manifestName), []byte(list), 0o644)
	if _, err := fetch(bad, "linux", "1.0.0", "x"); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a changed list was accepted: %v", err)
	}
	// signed by somebody else
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := fetch(signedFolder(t, other, "1.2.0", programs), "linux", "1.0.0", "x"); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a release of another key was accepted: %v", err)
	}
	// no signature at all
	bad = signedFolder(t, key, "1.2.0", programs)
	os.Remove(filepath.Join(bad, signatureName))
	if _, err := fetch(bad, "linux", "1.0.0", "x"); err == nil {
		t.Fatal("a release without signature was accepted")
	}
	// a build without a key never updates
	updatePub = nil
	if _, err := fetch(dir, "linux", "1.0.0", "x"); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Fatalf("no key: %v", err)
	}
}

func mustReadFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestUpdateFromServer(t *testing.T) {
	programs := map[string]string{"banwarden-linux-amd64": "new linux program", "banwarden-windows-arm64.exe": "new windows program"}
	release, key := testRelease(t, "1.2.0", programs)
	data := t.TempDir()
	if publishedManifest(data) != nil {
		t.Fatal("a release before one was published")
	}
	m, err := publish(data, release)
	if err != nil || m.Version != "1.2.0" {
		t.Fatalf("publish: %v", err)
	}
	if _, err := publish(data, signedFolder(t, key, "1.1.0", programs)); err == nil {
		t.Fatal("an older release replaced a newer one")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := publish(data, signedFolder(t, other, "1.3.0", programs)); err == nil {
		t.Fatal("a release of another key was published")
	}
	if p := publishedManifest(data); p == nil || p.Version != "1.2.0" {
		t.Fatalf("published: %+v", p)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveUpdate(data, w, r) }))
	defer srv.Close()
	src := httpSource{srv.URL + "/update", srv.Client()}
	_, bin, err := fetchUpdate(src, "windows", "arm64", "1.0.0", "x")
	if err != nil || string(bin) != "new windows program" {
		t.Fatalf("over HTTPS: %q %v", bin, err)
	}
	os.WriteFile(filepath.Join(data, "secret.txt"), []byte("no"), 0o644)
	os.WriteFile(filepath.Join(data, updatesFolder, "other.txt"), []byte("no"), 0o644)
	for _, p := range []string{"/update/other.txt", "/update/../secret.txt", "/update/..%2Fsecret.txt", "/update/", "/update/banwarden-linux-arm64"} {
		resp, err := srv.Client().Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}

	// what the Machines page offers
	sum := m.Files["banwarden-linux-amd64"].SHA256
	for _, c := range []struct{ version, build, want string }{
		{"1.0.0", "old", "1.2.0"}, {"1.2.0", "rebuilt", "1.2.0"}, {"1.2.0", sum, ""}, {"1.3.0", "newer", ""}, {"1.0.0", "", ""},
	} {
		if got := offerUpdate(m, c.version, c.build); got != c.want {
			t.Fatalf("offerUpdate(%s, %s) = %q, want %q", c.version, c.build, got, c.want)
		}
	}
	if !allows("ban", "update") || !allows("all", "update") || allows("none", "update") || allows("ban", "whitelist-add") {
		t.Fatal("who may update is wrong")
	}
}

func TestReplaceProgram(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "banwarden")
	os.WriteFile(exe, []byte("old"), 0o755)
	if err := replaceFile(exe, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "new" {
		t.Fatalf("program is %q", got)
	}
	if _, err := os.Stat(exe + ".new"); err == nil {
		t.Fatal("the temporary file was left")
	}
	for _, c := range []struct {
		a, b string
		less bool
	}{{"1.0.0", "1.0.1", true}, {"1.9.0", "1.10.0", true}, {"2.0.0", "1.99.99", false}, {"1.0.0", "1.0.0", false}} {
		if versionLess(c.a, c.b) != c.less {
			t.Fatalf("versionLess(%s, %s)", c.a, c.b)
		}
	}
}

func TestInstallScripts(t *testing.T) {
	release, _ := testRelease(t, "1.2.0", map[string]string{"banwarden-linux-amd64": "linux program", "banwarden-windows-amd64.exe": "windows program"})
	data := t.TempDir()
	os.WriteFile(filepath.Join(data, "config.xml"), defaultConfig(), 0o644)
	get := func(path, host string) (int, string) {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		serveInstall(data, w, r)
		return w.Code, w.Body.String()
	}
	if code, _ := get("/install.sh", "ban.example.com"); code != http.StatusNotFound {
		t.Fatalf("without a release: %d", code)
	}
	if _, err := publish(data, release); err != nil {
		t.Fatal(err)
	}
	code, sh := get("/install.sh", "ban.example.com")
	if code != 200 || !strings.Contains(sh, `base="https://ban.example.com"`) || strings.Contains(sh, "BASE") {
		t.Fatalf("install.sh: %d", code)
	}
	if code, ps := get("/install.ps1", "ban.example.com"); code != 200 || !strings.Contains(ps, `$base = "https://ban.example.com"`) {
		t.Fatalf("install.ps1: %d", code)
	}
	// a Host that could carry shell text is refused
	if code, _ := get("/install.sh", `x";rm -rf /;"`); code != http.StatusNotFound {
		t.Fatalf("bad host: %d", code)
	}
	// the set address wins over the one in the request
	setGlobal(data, "ServerAddress", "https://real.example.com")
	if _, sh := get("/install.sh", "other.example.com"); !strings.Contains(sh, `base="https://real.example.com"`) {
		t.Fatal("ServerAddress is not used")
	}
	unix, win := installCommands("https://real.example.com", "abc.ca")
	if unix != "curl -fsSL https://real.example.com/install.sh | sudo sh -s -- abc.ca" || !strings.HasSuffix(win, "/install.ps1))) abc.ca") {
		t.Fatalf("commands: %s / %s", unix, win)
	}
}

// A server with a newer release tells a connected machine, and the machine
// fetches the release by itself. The release has no program for this
// system, so nothing is installed over the test program.
func TestServerAnnouncesUpdate(t *testing.T) {
	release, _ := testRelease(t, "9.0.0", map[string]string{"banwarden-plan9-amd64": "other system"})
	s := newTestServer(t)
	mdir := newMachineDir(t)
	if _, err := joinServer(mdir, s.url, s.code(t), "web1"); err != nil {
		t.Fatal(err)
	}
	_, _, mlog := startAgent(t, mdir)
	eventually(t, "machine online with a status", func() bool { r := s.fleet.rows(); return len(r) == 1 && r[0].Known })

	s.fleet.offerUpdates(nil) // nothing published: nothing to say
	if _, err := publish(s.dir, release); err != nil {
		t.Fatal(err)
	}
	m := publishedManifest(s.dir)
	same := *m
	same.Version = version // a rebuild of the same version: only with the button
	s.fleet.offerUpdates(&same)
	if s.log.has("was told") {
		t.Fatal("a machine was told about a rebuild of its own version")
	}
	s.fleet.offerUpdates(m)
	eventually(t, "the machine fetched the release", func() bool {
		return mlog.has("has version 9.0.0, updating") && mlog.has("has no program for this system")
	})
	if !s.log.has("machine web1 was told that version 9.0.0 is available") {
		t.Fatal("the server must log the notice")
	}

	// once per release and connection
	s.fleet.offerUpdates(m)
	s.log.mu.Lock()
	n := 0
	for _, line := range s.log.lines {
		if strings.Contains(line, "was told that version") {
			n++
		}
	}
	s.log.mu.Unlock()
	if n != 1 {
		t.Fatalf("told %d times", n)
	}

	// Update all: every machine behind, then this server; nothing here
	// has a program for this system, so both fail and say why
	ui := &webUI{dir: s.dir, fleet: s.fleet, hub: s.hub, attempts: newAttemptLog()}
	out := ui.updateAll(httptest.NewRequest("POST", "/api/fleet", nil))
	b, _ := json.Marshal(out)
	if got := string(b); !strings.Contains(got, `"name":"web1"`) || !strings.Contains(got, `"name":"this server"`) || !strings.Contains(got, "no program for this system") || strings.Contains(got, `"self"`) {
		t.Fatalf("update all: %s", got)
	}
}
