package main

import (
	"os"
	"testing"
	"time"

	"banwarden/core"
)

// The engine must get StrikeExpiryDays at the start and again after every
// change of config.xml: the scan cycle reloads the file with loadConfig too.
func TestLoadConfigSetsStrikeExpiry(t *testing.T) {
	a := &app{dir: t.TempDir()}
	a.eng = core.NewEngine(nil, a.logf)
	for _, tc := range []struct {
		days string
		want time.Duration
	}{{"30", 30 * 24 * time.Hour}, {"90", 90 * 24 * time.Hour}, {"0", 0}} {
		data, err := core.SetGlobalValue(defaultConfig(), "StrikeExpiryDays", tc.days)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a.path("config.xml"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := a.loadConfig(); err != nil {
			t.Fatal(err)
		}
		if a.eng.StrikeExpiry != tc.want {
			t.Fatalf("StrikeExpiryDays %s: the engine has %v, want %v", tc.days, a.eng.StrikeExpiry, tc.want)
		}
	}
}
