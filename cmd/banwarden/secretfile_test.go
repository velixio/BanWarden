package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestWriteSecretFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "admin.json")
	// an existing file that everybody could read is replaced by a private one
	os.WriteFile(p, []byte("old"), 0o644)
	if err := writeSecretFile(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(p); string(data) != "new" {
		t.Fatalf("content %q", data)
	}
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
	// every file that holds a secret is written this way
	e := newAuthEnv(t, true)
	e.auth.startAdmin(netipMust("127.0.0.1"), time.Now(), false)
	newLink(e.dir, time.Now())
	ensureCert(e.dir)
	newFleet(e.dir, nil, &hub{}, nil).newInvite(time.Now())
	for _, name := range []string{adminFile, remoteSessionsFile, remoteLinksFile, remoteCertFile, machinesFile} {
		st, err := os.Stat(filepath.Join(e.dir, name))
		if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
			t.Fatalf("%s: %v %v", name, err, st)
		}
	}
}
