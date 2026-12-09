package core

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLogSpans(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	started := now.Add(-10 * time.Second)
	window := &Task{Name: "w", Active: true, EventAge: 120, EventPaths: []string{"Security", "Application"}}
	onlyNew := &Task{Name: "n", Active: true, OnlyNew: true, EventAge: 120, EventPaths: []string{"Security", "Custom"}}
	off := &Task{Name: "off", Active: false, EventAge: 99999, EventPaths: []string{"Off"}}

	spans := LogSpans([]*Task{window, onlyNew, off}, 30, map[string]time.Time{}, started, now)
	if spans["Application"] != 120*time.Second || spans["Security"] != 120*time.Second {
		t.Fatalf("window spans %v", spans)
	}
	if spans["Custom"] != 90*time.Second { // minimum 3 intervals
		t.Fatalf("Custom span %v, want 90s", spans["Custom"])
	}
	if _, ok := spans["Off"]; ok {
		t.Fatal("inactive rule must not be read")
	}

	// the last handled event is 10 minutes old (slow cycle, sleep): the span must reach it
	last := map[string]time.Time{"Custom": now.Add(-10 * time.Minute)}
	spans = LogSpans([]*Task{onlyNew}, 30, last, started, now)
	if spans["Custom"] < 10*time.Minute {
		t.Fatalf("OnlyNew span %v does not reach the last handled event", spans["Custom"])
	}
	last["Custom"] = now.Add(-30 * 24 * time.Hour)
	spans = LogSpans([]*Task{onlyNew}, 30, last, started, now)
	if spans["Custom"] != maxOnlyNewSpan {
		t.Fatalf("span not capped: %v", spans["Custom"])
	}
}

func TestSelectEventsAndLastSeen(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	started := now.Add(-time.Minute)
	ev := func(ago time.Duration) Event {
		return Event{Time: now.Add(-ago), XML: fmt.Sprintf(ev4625, "203.0.113.1")}
	}
	events := map[string][]Event{"Security": {ev(10 * time.Second), ev(90 * time.Second), ev(200 * time.Second)}}
	lastSeen := map[string]time.Time{}

	window := &Task{EventAge: 120, EventPaths: []string{"Security"}}
	if n := len(SelectEvents(window, events, lastSeen, started, now)); n != 2 {
		t.Fatalf("window rule got %d events, want 2", n)
	}
	onlyNew := &Task{OnlyNew: true, EventAge: 120, EventPaths: []string{"Security"}}
	if n := len(SelectEvents(onlyNew, events, lastSeen, started, now)); n != 1 {
		t.Fatalf("OnlyNew before first cycle got %d events, want 1 (only after start)", n)
	}
	UpdateLastSeen(lastSeen, events)
	if !lastSeen["Security"].Equal(now.Add(-10 * time.Second)) {
		t.Fatalf("lastSeen %v", lastSeen)
	}
	if n := len(SelectEvents(onlyNew, events, lastSeen, started, now)); n != 0 {
		t.Fatalf("OnlyNew saw %d old events again", n)
	}
	events["Security"] = append(events["Security"], ev(time.Second))
	if n := len(SelectEvents(onlyNew, events, lastSeen, started, now)); n != 1 {
		t.Fatalf("OnlyNew got %d new events, want 1", n)
	}
}

func TestParseRequests(t *testing.T) {
	data := "ban 203.0.113.5\r\nUNBAN ::ffff:198.51.100.7\n\nban notanip\nkick 1.2.3.4\nban\nban fe80::1%eth0\n"
	got := ParseRequests(data)
	want := []Request{
		{"ban", netip.MustParseAddr("203.0.113.5")},
		{"unban", netip.MustParseAddr("198.51.100.7")},
		{"ban", netip.MustParseAddr("fe80::1")},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %v want %v", i, got[i], want[i])
		}
	}
	// an unmapped address must hit an IPv4 whitelist entry
	wl, _ := NewWhitelist([]string{"198.51.100.*"})
	if !wl.Contains(got[1].IP) {
		t.Fatal("mapped address escaped the whitelist")
	}
}

func TestChooseDataDir(t *testing.T) {
	yes := func(string) bool { return true }
	no := func(string) bool { return false }
	const pd = `C:\ProgramData`
	shared := `C:\ProgramData\BanWarden`
	cases := []struct {
		name      string
		exeDir    string
		packaged  bool
		hasData   func(string) bool
		writable  func(string) bool
		want      string
		wantShare bool
	}{
		{"plain writable", `C:\Tools\BanWarden`, false, no, yes, `C:\Tools\BanWarden`, false},
		{"plain with data, not writable for this user", `C:\Program Files\BanWarden`, false, yes, no, `C:\Program Files\BanWarden`, false},
		{"read only, no data", `C:\Program Files\BanWarden`, false, no, no, shared, true},
		{"msix path", `C:\Program Files\WindowsApps\BanWarden_1.0.0.0_x64__abc`, false, yes, yes, shared, true},
		{"msix alias path", `C:\Users\u\AppData\Local\Microsoft\WindowsApps`, false, no, yes, shared, true},
		{"package identity", `D:\Apps\Somewhere`, true, yes, yes, shared, true},
	}
	for _, c := range cases {
		got, sh := ChooseDataDir(c.exeDir, pd, c.packaged, c.hasData, c.writable)
		if got != c.want || sh != c.wantShare {
			t.Errorf("%s: got %q %v, want %q %v", c.name, got, sh, c.want, c.wantShare)
		}
	}
	if got, _ := ChooseDataDir(`C:\X`, "", true, no, no); got != `C:\X` {
		t.Errorf("without ProgramData the exe folder must be used, got %q", got)
	}
	if UnderWindowsApps(`C:\Program Files\NotWindowsAppsX\a`) {
		t.Error("false positive for WindowsApps")
	}
}

func TestEventTimeFormats(t *testing.T) {
	for _, s := range []string{
		`<TimeCreated SystemTime='2026-12-09T10:00:00.1234567Z'/>`,
		`<TimeCreated SystemTime='2026-12-09T10:00:00.123456700Z'/>`,
		`<TimeCreated SystemTime="2026-12-09T10:00:00Z"/>`,
	} {
		ts, ok := EventTime(s)
		if !ok || ts.Unix() != time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC).Unix() {
			t.Errorf("%s: %v %v", s, ts, ok)
		}
	}
}

func TestSlowLimit(t *testing.T) {
	cfg, err := ParseConfig(DefaultConfigXML)
	if err != nil {
		t.Fatal(err)
	}
	var rdp, all131 *Task
	for _, task := range cfg.Tasks {
		switch task.Name {
		case "BlockRDPBrutersBySecurity4625":
			rdp = task
		case "BlockRDPBrutersByRdpCore131":
			all131 = task
		}
	}
	if rdp == nil || rdp.SlowTriggerCount != 10 || rdp.SlowEventAge != 3600 {
		t.Fatalf("slow limit of the 4625 rule: %+v", rdp)
	}
	if all131 == nil || all131.SlowTriggerCount != 0 {
		t.Fatalf("the 131 rule counts successful connections and must have no slow limit: %+v", all131)
	}

	// a config file of an older version has no slow limit elements
	old := strings.Replace(string(DefaultConfigXML), "<SlowTriggerCount>10</SlowTriggerCount>", "", 1)
	if c, err := ParseConfig([]byte(old)); err != nil || c.Tasks[0].SlowTriggerCount != DefaultSlowTriggerCount {
		t.Fatalf("old config must get the default slow limit: %v", err)
	}
	off := strings.Replace(string(DefaultConfigXML), "<SlowTriggerCount>10<", "<SlowTriggerCount>0<", 1)
	if c, _ := ParseConfig([]byte(off)); c.Tasks[0].SlowTriggerCount != 0 {
		t.Fatal("SlowTriggerCount 0 must turn the slow limit off")
	}

	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	slow := netip.MustParseAddr("203.0.113.7")
	few := netip.MustParseAddr("203.0.113.8")
	local := netip.MustParseAddr("192.168.1.5")
	hits := map[netip.Addr][]time.Time{}
	for i := 0; i < 10; i++ { // one attempt every 5 minutes: never 5 in 120 seconds
		at := now.Add(-time.Duration(i) * 5 * time.Minute)
		hits[slow] = append(hits[slow], at)
		hits[local] = append(hits[local], at)
		if i < 9 {
			hits[few] = append(hits[few], at)
		}
	}
	e := NewEngine(cfg.Whitelist, nil)
	e.ProcessSlow(rdp, hits, now)
	if _, ok := e.State.Temp[slow]; !ok {
		t.Fatal("10 attempts in an hour must be banned")
	}
	if len(e.State.Temp) != 1 {
		t.Fatalf("only the slow attacker may be banned: %v", e.State.Temp)
	}
	e.ProcessSlow(all131, hits, now.Add(time.Second))
	if len(e.State.Temp) != 1 || e.State.Strikes[slow] != 1 {
		t.Fatal("a rule without slow limit must not ban, and a banned address gets no second strike")
	}

	// after a manual unban the old attempts do not count again
	e.Unban(slow, now.Add(time.Minute))
	e.ProcessSlow(rdp, hits, now.Add(2*time.Minute))
	if _, ok := e.State.Temp[slow]; ok {
		t.Fatal("banned again from attempts made before the manual unban")
	}
}
