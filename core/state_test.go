package core

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A state.json of an older version can hold addresses with a zone, or IPv4
// addresses written as IPv6. They are read as the plain address.

func loadStateText(t *testing.T, wl *Whitelist, text string) (e *Engine, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	e = NewEngine(wl, nil)
	if err := e.LoadState(path); err != nil {
		t.Fatal(err)
	}
	return e, path
}

const zonedState = `{
  "permanent_bans": {"fe80::1%eth0": {"since": "2026-12-01T00:00:00Z", "reason": "config.xml"}},
  "config_bans_imported": {"fe80::1%eth0": true}
}`

var (
	linkLocal = netip.MustParseAddr("fe80::1")
	zoned     = netip.MustParseAddr("fe80::1%eth0")
	stateNow  = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
)

func TestStateWithZoneUnban(t *testing.T) {
	for _, typed := range []netip.Addr{linkLocal, zoned} {
		e, _ := loadStateText(t, nil, zonedState)
		if l := e.BanList(); len(l) != 1 || l[0] != linkLocal {
			t.Fatalf("ban list %v", l)
		}
		e.Unban(typed, stateNow)
		if l := e.BanList(); len(l) != 0 {
			t.Fatalf("after unban %s: %v", typed, l)
		}
		// the entry that is still in config.xml does not bring it back
		e.ImportConfigBans([]netip.Addr{linkLocal, zoned}, stateNow)
		if l := e.BanList(); len(l) != 0 {
			t.Fatalf("imported a second time: %v", l)
		}
	}
}

func TestStateWithZoneImportedOnce(t *testing.T) {
	e, path := loadStateText(t, nil, zonedState)
	if err := e.SaveState(path); err != nil {
		t.Fatal(err)
	}
	e.ImportConfigBans([]netip.Addr{linkLocal}, stateNow)
	if e.dirty || len(e.State.Perma) != 1 || len(e.State.ConfigBans) != 1 {
		t.Fatalf("imported a second time: %+v", e.State)
	}
	if e.State.Perma[linkLocal].Since.Day() != 1 {
		t.Fatalf("the ban lost its date: %+v", e.State.Perma)
	}
}

func TestStateWithZoneWhitelist(t *testing.T) {
	for _, entry := range []string{"fe80::/10", "fe80::1", "fe80::1%eth0", "fe80::*", "FE80:0::1"} {
		wl, bad := NewWhitelist([]string{entry})
		if len(bad) != 0 {
			t.Fatalf("%s: %v", entry, bad)
		}
		e, _ := loadStateText(t, wl, zonedState)
		if l := e.BanList(); len(l) != 0 {
			t.Errorf("whitelist %s: ban list %v", entry, l)
		}
		if !wl.Contains(linkLocal) {
			t.Errorf("whitelist %s does not cover the address", entry)
		}
		if wl.Contains(netip.MustParseAddr("2001:db8::1")) {
			t.Errorf("whitelist %s covers another address", entry)
		}
	}
	// an IPv4 address in its IPv6 form
	for _, entry := range []string{"10.0.0.0/8", "10.0.0.1", "::ffff:10.0.0.1", "10.*"} {
		wl, _ := NewWhitelist([]string{entry})
		e, _ := loadStateText(t, wl, `{"permanent_bans": {"::ffff:10.0.0.1": {}, "::ffff:203.0.113.7": {}}}`)
		if l := e.BanList(); len(l) != 1 || l[0] != netip.MustParseAddr("203.0.113.7") {
			t.Errorf("whitelist %s: ban list %v", entry, l)
		}
	}
}

func TestStateMergesDuplicates(t *testing.T) {
	// ::1:x are in one map each, twice or three times; ::2 is in all of them
	const text = `{
  "temporary_bans": {
    "fe80::1:1":      {"until": "2026-12-10T13:00:00Z", "rule": "early"},
    "fe80::1:1%eth0": {"until": "2026-12-10T15:00:00Z", "rule": "late"},
    "fe80::1:1%eth1": {"until": "2026-12-10T14:00:00Z", "rule": "middle"},
    "fe80::2":        {"until": "2026-12-10T15:00:00Z", "rule": "r"}
  },
  "permanent_bans": {
    "fe80::1:2":      {"since": "2026-12-05T00:00:00Z", "reason": "manual"},
    "fe80::1:2%eth0": {"since": "2026-12-01T00:00:00Z", "reason": "config.xml"},
    "fe80::2%eth0":   {"since": "2026-12-01T00:00:00Z", "reason": "config.xml"}
  },
  "strikes": {"fe80::1:1": 1, "fe80::1:1%eth0": 2, "fe80::1:3": 2, "fe80::1:3%eth0": 1, "fe80::2": 2},
  "strike_times": {
    "fe80::1:1": "2026-12-10T15:00:00Z", "fe80::1:1%eth0": "2026-12-10T14:00:00Z",
    "fe80::1:3%eth0": "2026-12-09T00:00:00Z", "fe80::2": "2026-12-10T15:00:00Z"
  },
  "forgotten": {"fe80::1:4": "2026-12-10T11:30:00Z", "fe80::1:4%eth0": "2026-12-10T11:45:00Z"},
  "config_bans_imported": {"fe80::1:2": false, "fe80::1:2%eth0": true}
}`
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC) }
	a1, a2, a3, a4, all := netip.MustParseAddr("fe80::1:1"), netip.MustParseAddr("fe80::1:2"), netip.MustParseAddr("fe80::1:3"), netip.MustParseAddr("fe80::1:4"), netip.MustParseAddr("fe80::2")

	check := func(e *Engine) {
		t.Helper()
		s := e.State
		// a permanent ban wins over a temporary one and ends the strikes
		if len(s.Temp) != 1 || s.Temp[a1] != (TempBan{Until: at(10, 15, 0), Rule: "late"}) {
			t.Fatalf("temporary bans: %+v", s.Temp)
		}
		if len(s.Perma) != 2 || s.Perma[a2] != (PermaBan{Since: at(1, 0, 0), Reason: "config.xml"}) || s.Perma[all].Reason != "config.xml" {
			t.Fatalf("permanent bans: %+v", s.Perma)
		}
		if len(s.Strikes) != 2 || s.Strikes[a1] != 2 || s.Strikes[a3] != 2 {
			t.Fatalf("strikes: %+v", s.Strikes)
		}
		if len(s.StrikeTimes) != 2 || !s.StrikeTimes[a1].Equal(at(10, 15, 0)) || !s.StrikeTimes[a3].Equal(at(9, 0, 0)) {
			t.Fatalf("strike times: %+v", s.StrikeTimes)
		}
		if len(s.Forgotten) != 1 || !s.Forgotten[a4].Equal(at(10, 11, 45)) {
			t.Fatalf("forgotten: %+v", s.Forgotten)
		}
		if len(s.ConfigBans) != 1 || !s.ConfigBans[a2] {
			t.Fatalf("imported: %+v", s.ConfigBans)
		}
	}
	for range 20 { // the order of a Go map is random, the result must not be
		e, path := loadStateText(t, nil, text)
		check(e)
		// saved once in the clean form, then there is nothing left to do
		if err := e.SaveState(path); err != nil {
			t.Fatal(err)
		}
		again := NewEngine(nil, nil)
		if err := again.LoadState(path); err != nil {
			t.Fatal(err)
		}
		if again.dirty {
			t.Fatal("the clean file was changed again")
		}
		check(again)
	}
}

func TestNormalStateStaysUnchanged(t *testing.T) {
	// 203.0.113.8 has both kinds of ban: the Banlist can add a permanent one
	// while a temporary one runs. That is no duplicate to clean up.
	const text = `{
  "temporary_bans": {
    "203.0.113.7": {"until": "2026-12-10T13:00:00Z", "rule": "r"},
    "203.0.113.8": {"until": "2026-12-10T13:00:00Z", "rule": "r"}
  },
  "permanent_bans": {
    "2001:db8::1": {"since": "2026-12-01T00:00:00Z", "reason": "manual"},
    "203.0.113.8": {"since": "2026-12-01T00:00:00Z", "reason": "config.xml"}
  },
  "strikes": {"203.0.113.7": 1},
  "strike_times": {"203.0.113.7": "2026-12-10T13:00:00Z"},
  "forgotten": {"203.0.113.9": "2026-12-10T11:30:00Z"},
  "config_bans_imported": {"203.0.113.8": true}
}`
	e, path := loadStateText(t, nil, text)
	if err := e.SaveState(path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, []byte(text)) {
		t.Fatalf("the file was rewritten, err %v:\n%s", err, got)
	}
	s := e.State
	if len(s.Temp) != 2 || len(s.Perma) != 2 || len(s.Strikes) != 1 || len(s.StrikeTimes) != 1 || len(s.Forgotten) != 1 || len(s.ConfigBans) != 1 {
		t.Fatalf("state: %+v", s)
	}
}

func TestEngineTakesPlainAddresses(t *testing.T) {
	e := NewEngine(nil, nil)
	e.Ban(zoned, stateNow)
	e.ImportConfigBans([]netip.Addr{netip.MustParseAddr("::ffff:203.0.113.7")}, stateNow)
	if l := e.BanList(); len(l) != 2 || l[0] != netip.MustParseAddr("203.0.113.7") || l[1] != linkLocal {
		t.Fatalf("ban list %v", l)
	}
}
