package core

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	day      = 24 * time.Hour
	lockTime = time.Hour // of strikeRule
)

var (
	strikeIP    = netip.MustParseAddr("203.0.113.9")
	strikeStart = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	strikeRule  = &Task{Name: "r", LockTime: int(lockTime / time.Second), PermaBanCount: 3}
)

// strike makes the rule see an attack of strikeIP at the given time.
func strike(e *Engine, at time.Time) {
	e.decide(strikeRule, map[netip.Addr][]time.Time{strikeIP: {at}}, 1, "", at)
}

// reload saves the state and reads it with a new engine, like a restart.
func reload(t *testing.T, e *Engine) *Engine {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state.json")
	e.dirty = true
	if err := e.SaveState(p); err != nil {
		t.Fatal(err)
	}
	e2 := NewEngine(nil, nil)
	e2.StrikeExpiry = e.StrikeExpiry
	if err := e2.LoadState(p); err != nil {
		t.Fatal(err)
	}
	return e2
}

func wantStrikes(t *testing.T, e *Engine, want int, when string) {
	t.Helper()
	if got := e.State.Strikes[strikeIP]; got != want {
		t.Fatalf("%s: %d strikes, want %d", when, got, want)
	}
	if _, ok := e.State.StrikeTimes[strikeIP]; want == 0 && ok {
		t.Fatalf("%s: the time of a forgotten strike is still stored", when)
	}
}

func TestStrikeExpirySetting(t *testing.T) {
	for name, src := range map[string][]byte{"windows": DefaultConfigXML, "unix": UnixConfigXML} {
		if !strings.Contains(string(src), "<StrikeExpiryDays>0</StrikeExpiryDays>") {
			t.Errorf("%s: the default config does not show the setting", name)
		}
		old := strings.Replace(string(src), "<StrikeExpiryDays>0</StrikeExpiryDays>", "", 1)
		if c, err := ParseConfig([]byte(old)); err != nil || c.StrikeExpiry != 0 || len(c.Warnings) != 0 {
			t.Errorf("%s: a missing setting must mean never, without a warning: %v", name, err)
		}
		for _, tc := range []struct {
			value    string
			want     time.Duration
			warnings int
		}{
			{"0", 0, 0}, {"", 0, 0}, {"1", day, 0}, {" 90 ", 90 * day, 0}, {"36500", 36500 * day, 0},
			{" ", 0, 0}, {"-1", 0, 1}, {"36501", 0, 1}, {"99999999999999999999", 0, 1},
			{"soon", 0, 1}, {"30d", 0, 1}, {"1.5", 0, 1},
		} {
			out, err := SetGlobalValue(src, "StrikeExpiryDays", tc.value)
			if err != nil {
				t.Fatal(err)
			}
			c, err := ParseConfig(out)
			if err != nil {
				t.Fatal(err)
			}
			if c.StrikeExpiry != tc.want || len(c.Warnings) != tc.warnings {
				t.Errorf("%s: %q gives %v, warnings %v", name, tc.value, c.StrikeExpiry, c.Warnings)
			}
		}
	}
}

func TestStrikesNeverExpireByDefault(t *testing.T) {
	e := NewEngine(nil, nil)
	at := strikeStart
	for i := 1; i <= 2; i++ {
		strike(e, at)
		at = at.Add(5 * 365 * day)
		e.Expire(at)
		e = reload(t, e)
		wantStrikes(t, e, i, "years later")
	}
	strike(e, at)
	if _, ok := e.State.Perma[strikeIP]; !ok {
		t.Fatal("the third ban must be permanent, also years later")
	}
	wantStrikes(t, e, 0, "after the permanent ban")
}

func TestStrikesExpire(t *testing.T) {
	e := NewEngine(nil, nil)
	e.StrikeExpiry = 30 * day
	strike(e, strikeStart)
	e.Expire(strikeStart.Add(2 * time.Hour))

	// a new strike restarts the time for all of them
	second := strikeStart.Add(20 * day)
	strike(e, second)
	ended := second.Add(lockTime)
	e.Expire(ended)
	e = reload(t, e)
	e.Expire(strikeStart.Add(31 * day))
	wantStrikes(t, e, 2, "31 days after the first, 11 after the second strike")
	e.Expire(ended.Add(30*day - time.Second))
	wantStrikes(t, e, 2, "one second early")
	e.dirty = false
	e.Expire(ended.Add(30 * day))
	wantStrikes(t, e, 0, "30 days after the last ban ended")
	if !e.dirty {
		t.Fatal("the change would not be saved")
	}

	strike(e, second.Add(31*day))
	wantStrikes(t, e, 1, "next ban")
	if _, ok := e.State.Temp[strikeIP]; !ok {
		t.Fatal("the next ban must be temporary again")
	}
}

// The rules run before Expire, so after a long stop of the service an attack
// can meet strikes that should be gone.
func TestStrikesExpireBeforeNewStrike(t *testing.T) {
	for _, tc := range []struct {
		pause time.Duration
		perma bool
	}{{30*day - time.Second, true}, {30 * day, false}} {
		e := NewEngine(nil, nil)
		e.StrikeExpiry = 30 * day
		strike(e, strikeStart)
		e.Expire(strikeStart.Add(day))
		strike(e, strikeStart.Add(day))
		e.Expire(strikeStart.Add(day + lockTime))
		e = reload(t, e)
		strike(e, strikeStart.Add(day+lockTime+tc.pause))
		if _, ok := e.State.Perma[strikeIP]; ok != tc.perma {
			t.Errorf("third ban %v after the end of the second: permanent %v, want %v", tc.pause, ok, tc.perma)
		}
	}
}

// A ban that lasts longer than the expiry must not use up the time.
func TestStrikesWithLongLockTime(t *testing.T) {
	long := *strikeRule
	long.LockTime = 3 * 86400
	ban := func(e *Engine, at time.Time) {
		e.decide(&long, map[netip.Addr][]time.Time{strikeIP: {at}}, 1, "", at)
	}
	start := func() *Engine {
		e := NewEngine(nil, nil)
		e.StrikeExpiry = day
		ban(e, strikeStart)
		return e
	}

	e := start()
	e.Expire(strikeStart.Add(2 * day))
	wantStrikes(t, e, 1, "still banned")
	e = reload(t, e)
	e.Expire(strikeStart.Add(3 * day))
	if len(e.State.Temp) != 0 {
		t.Fatal("ban not lifted")
	}
	wantStrikes(t, e, 1, "ban just ended")
	e.Expire(strikeStart.Add(4*day - time.Second))
	wantStrikes(t, e, 1, "one second early")
	e.Expire(strikeStart.Add(4 * day))
	wantStrikes(t, e, 0, "a day after the end of the ban")

	// back within a day after each ban: the third one is permanent
	e = start()
	at := strikeStart
	for i := 2; i <= 3; i++ {
		at = at.Add(3 * day)
		e.Expire(at)
		at = at.Add(23 * time.Hour)
		ban(e, at)
	}
	if _, ok := e.State.Perma[strikeIP]; !ok {
		t.Fatal("a LockTime longer than the expiry must still reach the permanent ban")
	}
	wantStrikes(t, e, 0, "after the permanent ban")
}

func TestStrikesOfOldStateFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	old := `{"temporary_bans":{},"permanent_bans":{},"strikes":{"203.0.113.9":2},"forgotten":{},"config_bans_imported":{}}`
	if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(expiry time.Duration) *Engine {
		e := NewEngine(nil, nil)
		e.StrikeExpiry = expiry
		if err := e.LoadState(p); err != nil {
			t.Fatal(err)
		}
		return e
	}

	// off: nothing changes
	e := load(0)
	e.Expire(strikeStart)
	wantStrikes(t, e, 2, "setting off")
	if e.dirty || len(e.State.StrikeTimes) != 0 {
		t.Fatal("the state changed although the setting is off")
	}

	// on: the time starts at the first check and survives a restart
	e = load(30 * day)
	e.Expire(strikeStart)
	wantStrikes(t, e, 2, "first check")
	if !e.dirty {
		t.Fatal("the start time would not be saved, so it would begin again at every restart")
	}
	e = reload(t, e)
	e.Expire(strikeStart.Add(30*day - time.Second))
	wantStrikes(t, e, 2, "one second early")
	e.Expire(strikeStart.Add(30 * day))
	wantStrikes(t, e, 0, "30 days after the first check")

	// an attack before the first check still counts the old strikes
	e = load(30 * day)
	strike(e, strikeStart)
	if _, ok := e.State.Perma[strikeIP]; !ok {
		t.Fatal("old strikes must count")
	}
	wantStrikes(t, e, 0, "after the permanent ban")
}

// The service was stopped, or the computer slept, past the end of a ban and
// past the expiry. The firewall kept blocking, so the time starts when the ban
// is really lifted.
func TestStrikesWithLateLift(t *testing.T) {
	// off while the ban is lifted, turned on later: the time is right too
	for _, atLift := range []time.Duration{day, 0} {
		e := NewEngine(nil, nil)
		e.StrikeExpiry = atLift
		strike(e, strikeStart)
		e = reload(t, e)
		lifted := strikeStart.Add(10 * day)
		strike(e, lifted) // the rules run before Expire: still banned
		e.Expire(lifted)
		if len(e.State.Temp) != 0 {
			t.Fatal("ban not lifted")
		}
		wantStrikes(t, e, 1, "check that lifts the ban")
		e = reload(t, e)
		e.StrikeExpiry = day
		e.Expire(lifted.Add(day - time.Second))
		wantStrikes(t, e, 1, "one second early")
		e.Expire(lifted.Add(day))
		wantStrikes(t, e, 0, "a day after the ban was lifted")
	}

	// every ban is lifted late, and the attacker is back an hour later
	e := NewEngine(nil, nil)
	e.StrikeExpiry = day
	at := strikeStart
	strike(e, at)
	for i := 2; i <= 3; i++ {
		e = reload(t, e)
		at = at.Add(5 * day)
		e.Expire(at)
		at = at.Add(time.Hour)
		strike(e, at)
	}
	if _, ok := e.State.Perma[strikeIP]; !ok {
		t.Fatal("bans that are lifted late must still lead to the permanent ban")
	}
	wantStrikes(t, e, 0, "after the permanent ban")

	// a clock that was set back does not make the time earlier than planned
	e = NewEngine(nil, nil)
	planned := strikeStart.Add(2 * day)
	e.State.Strikes[strikeIP] = 1
	e.State.StrikeTimes[strikeIP] = planned
	e.State.Temp[strikeIP] = TempBan{Until: strikeStart, Rule: "r"}
	e.Expire(strikeStart)
	if got := e.State.StrikeTimes[strikeIP]; !got.Equal(planned) {
		t.Fatalf("stored time went back from %v to %v", planned, got)
	}
}

// state.json is only written when something changed, not at every check.
func TestSettledStateIsNotRewritten(t *testing.T) {
	banned := netip.MustParseAddr("198.51.100.1")
	perma := netip.MustParseAddr("198.51.100.2")
	untimed := netip.MustParseAddr("198.51.100.3")
	orphan := netip.MustParseAddr("198.51.100.4")
	for _, expiry := range []time.Duration{0, 30 * day} {
		e := NewEngine(nil, nil)
		e.StrikeExpiry = expiry
		strike(e, strikeStart) // its ban is over at the first check
		now := strikeStart.Add(2 * time.Hour)
		e.State.Strikes[banned] = 1
		e.State.Temp[banned] = TempBan{Until: now.Add(day), Rule: "r"}
		e.State.Strikes[untimed] = 2 // from an older version
		e.State.StrikeTimes[orphan] = strikeStart
		e.Ban(perma, strikeStart)

		p := filepath.Join(t.TempDir(), "state.json")
		check := func() {
			t.Helper()
			e.decide(strikeRule, map[netip.Addr][]time.Time{banned: {now}, perma: {now}}, 1, "", now)
			e.Expire(now)
			if err := e.SaveState(p); err != nil {
				t.Fatal(err)
			}
			now = now.Add(30 * time.Second)
		}
		check()
		// without the file, any further write shows
		if err := os.Remove(p); err != nil {
			t.Fatalf("expiry %v: the first check must save: %v", expiry, err)
		}
		for i := 0; i < 20; i++ {
			check()
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("expiry %v: check %d wrote the file although nothing changed (%v)", expiry, i+2, err)
			}
		}
		if len(e.State.Strikes) != 3 || len(e.State.Temp) != 1 {
			t.Fatalf("expiry %v: unexpected state %+v", expiry, e.State)
		}
	}
}

// An old file with a ban that still runs: the time must not start before the
// ban has ended.
func TestStrikesOfOldStateFileWhileBanned(t *testing.T) {
	e := NewEngine(nil, nil)
	e.StrikeExpiry = day
	e.State.Strikes[strikeIP] = 2
	e.State.Temp[strikeIP] = TempBan{Until: strikeStart.Add(3 * day), Rule: "r"}
	e = reload(t, e)
	for _, at := range []time.Duration{0, 2 * day, 3 * day, 4*day - time.Second} {
		e.Expire(strikeStart.Add(at))
		wantStrikes(t, e, 2, at.String())
	}
	e.Expire(strikeStart.Add(4 * day))
	wantStrikes(t, e, 0, "a day after the end of the ban")
}

// oldState is State as it was before strike times existed. An update can be
// rolled back, so files must stay readable for it.
type oldState struct {
	Temp       map[netip.Addr]TempBan   `json:"temporary_bans"`
	Perma      map[netip.Addr]PermaBan  `json:"permanent_bans"`
	Strikes    map[netip.Addr]int       `json:"strikes"`
	Forgotten  map[netip.Addr]time.Time `json:"forgotten"`
	ConfigBans map[netip.Addr]bool      `json:"config_bans_imported"`
}

func TestStateReadableByOldVersion(t *testing.T) {
	e := NewEngine(nil, nil)
	e.StrikeExpiry = 30 * day
	strike(e, strikeStart)
	other := netip.MustParseAddr("198.51.100.1")
	e.Ban(other, strikeStart)
	p := filepath.Join(t.TempDir(), "state.json")
	if err := e.SaveState(p); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var old oldState
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatalf("an older version cannot read the file: %v\n%s", err, data)
	}
	if old.Strikes[strikeIP] != 1 || len(old.Temp) != 1 || len(old.Perma) != 1 {
		t.Fatalf("an older version reads something else: %+v", old)
	}

	// the older version saves without the times, then the update comes again
	if data, err = json.Marshal(old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e = NewEngine(nil, nil)
	e.StrikeExpiry = 30 * day
	if err := e.LoadState(p); err != nil {
		t.Fatal(err)
	}
	e.Expire(strikeStart.Add(100 * day))
	wantStrikes(t, e, 1, "first check after the rollback")
}

func TestNoStaleStrikeTimes(t *testing.T) {
	for name, end := range map[string]func(*Engine, time.Time){
		"manual unban": func(e *Engine, now time.Time) { e.Unban(strikeIP, now) },
		"manual ban":   func(e *Engine, now time.Time) { e.Ban(strikeIP, now) },
		"ban list of config.xml": func(e *Engine, now time.Time) {
			e.ImportConfigBans([]netip.Addr{strikeIP}, now)
		},
		"times without strikes": func(e *Engine, now time.Time) {
			delete(e.State.Strikes, strikeIP)
			e.Expire(now)
		},
	} {
		e := NewEngine(nil, nil)
		strike(e, strikeStart)
		if len(e.State.StrikeTimes) != 1 {
			t.Fatal("the time of a strike must be stored also while the setting is off")
		}
		end(e, strikeStart.Add(time.Minute))
		wantStrikes(t, e, 0, name)
	}

	// permanent bans are not touched by the expiry
	e := NewEngine(nil, nil)
	e.StrikeExpiry = day
	e.Ban(strikeIP, strikeStart)
	e.Expire(strikeStart.Add(1000 * day))
	if len(e.BanList()) != 1 {
		t.Fatal("permanent ban expired")
	}
}
