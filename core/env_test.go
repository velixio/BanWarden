package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.xml"), defaultUnixConfigForTest(t), 0o644); err != nil {
		t.Fatal(err)
	}
	load := func() *Config {
		c, err := LoadConfig(filepath.Join(dir, "config.xml"))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := load(); c.RemotePort != 0 || c.RemoteProxy || len(c.EnvSet) != 0 {
		t.Fatalf("without .env: %+v", c.EnvSet)
	}
	env := "# this computer\nexport BANWARDEN_REMOTE_PORT=7879\nBANWARDEN_REMOTE_PROXY = \"10.0.0.9; 10.0.0.10\"\n\nBANWARDEN_TYPO=1\n"
	if err := os.WriteFile(filepath.Join(dir, EnvFile), []byte(env), 0o644); err != nil {
		t.Fatal(err)
	}
	c := load()
	if c.RemotePort != 7879 || !c.RemoteProxy || len(c.RemoteProxyFrom) != 2 {
		t.Fatalf("port %d proxy %v from %v", c.RemotePort, c.RemoteProxy, c.RemoteProxyFrom)
	}
	if c.EnvSet["RemotePort"] != "7879" || EnvName("RemotePort") != "BANWARDEN_REMOTE_PORT" {
		t.Fatalf("EnvSet %v", c.EnvSet)
	}
	if !strings.Contains(strings.Join(c.Warnings, "\n"), "BANWARDEN_TYPO is not a known setting") {
		t.Fatalf("no warning for the unknown name: %v", c.Warnings)
	}

	// a wrong proxy address turns remote viewing off, as in config.xml
	os.WriteFile(filepath.Join(dir, EnvFile), []byte("BANWARDEN_REMOTE_PORT=7879\nBANWARDEN_REMOTE_PROXY=nginx\n"), 0o644)
	if c := load(); c.RemotePort != 0 {
		t.Fatalf("remote viewing stayed on with a wrong proxy address")
	}
	os.WriteFile(filepath.Join(dir, EnvFile), []byte("no equals sign\n"), 0o644)
	if _, err := LoadConfig(filepath.Join(dir, "config.xml")); err == nil {
		t.Fatal("a broken .env was accepted")
	}
}

func defaultUnixConfigForTest(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("config_unix.xml")
	if err != nil {
		t.Fatal(err)
	}
	return data
}
