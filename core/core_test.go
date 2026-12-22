package core

import (
	"bytes"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const ev4625 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-09T10:00:00.1234567Z'/><EventRecordID>77</EventRecordID><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>%s</Data><Data Name='IpPort'>0</Data></EventData></Event>`

func mustCfg(t *testing.T) *Config {
	t.Helper()
	c, err := ParseConfig(DefaultConfigXML)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func task(t *testing.T, c *Config, name string) *Task {
	t.Helper()
	for _, k := range c.Tasks {
		if k.Name == name {
			return k
		}
	}
	t.Fatalf("task %s not found", name)
	return nil
}

func TestDefaultConfigLoadsEveryRule(t *testing.T) {
	c := mustCfg(t)
	if len(c.Warnings) != 0 {
		t.Fatalf("warnings: %v", c.Warnings)
	}
	if len(c.Tasks) != 12 {
		t.Fatalf("got %d tasks, want 12", len(c.Tasks))
	}
	if c.CheckInterval != 30 {
		t.Fatalf("interval %d", c.CheckInterval)
	}
	for _, k := range c.Tasks {
		if !k.Active || k.TriggerCount <= 0 || k.EventAge <= 0 || len(k.EventPaths) == 0 {
			t.Errorf("task %s parsed badly: %+v", k.Name, k)
		}
	}
}

func TestExtractIP(t *testing.T) {
	c := mustCfg(t)
	k := task(t, c, "BlockRDPBrutersBySecurity4625")
	ip, ok := k.ExtractIP(fmt.Sprintf(ev4625, "203.0.113.9"))
	if !ok || ip.String() != "203.0.113.9" {
		t.Fatalf("got %v %v", ip, ok)
	}
	for _, bad := range []string{"-", "", "0.0.0.0", "127.0.0.1"} {
		if ip, ok := k.ExtractIP(fmt.Sprintf(ev4625, bad)); ok {
			t.Errorf("%q should not match, got %v", bad, ip)
		}
	}
	rdp := task(t, c, "BlockRDPBrutersByRdpCore140")
	x := `<Event><System><EventID>140</EventID><TimeCreated SystemTime='2026-12-09T10:00:00Z'/></System><EventData><Data Name='IPString'>198.51.100.7</Data></EventData></Event>`
	if ip, ok := rdp.ExtractIP(x); !ok || ip.String() != "198.51.100.7" {
		t.Fatalf("rdp140 got %v %v", ip, ok)
	}
	v6 := task(t, c, "BlockRDPBrutersByRdpCore131_IPV6")
	x6 := `<Event><System><EventID>131</EventID></System><EventData><Data Name='ConnType'>TCP</Data><Data Name='ClientIP'>[2001:db8:1:2:3:4:5:6]:50000</Data></EventData></Event>`
	if ip, ok := v6.ExtractIP(x6); !ok || ip.String() != "2001:db8:1:2:3:4:5:6" {
		t.Fatalf("rdp131 v6 got %v %v", ip, ok)
	}
}

func TestWhitelist(t *testing.T) {
	w, bad := NewWhitelist([]string{"192.168.*", "10.0.0.*", "127.0.0.1", "172.16.0.0/12", "nonsense/99"})
	if len(bad) != 1 {
		t.Fatalf("bad = %v", bad)
	}
	cases := map[string]bool{
		"192.168.1.5": true, "10.0.0.9": true, "110.0.0.9": false, "10.0.1.9": false,
		"172.20.1.1": true, "172.32.1.1": false, "8.8.8.8": false,
	}
	for s, want := range cases {
		if got := w.Contains(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: got %v want %v", s, got, want)
		}
	}
}

func events(ip string, n int, at time.Time) []Event {
	var out []Event
	for i := 0; i < n; i++ {
		out = append(out, Event{Time: at, XML: fmt.Sprintf(ev4625, ip)})
	}
	return out
}

func TestBanLifecycle(t *testing.T) {
	c := mustCfg(t)
	k := task(t, c, "BlockRDPBrutersBySecurity4625")
	e := NewEngine(c.Whitelist, nil)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	bad := netip.MustParseAddr("203.0.113.9")

	e.Process(k, events("203.0.113.9", 4, now), now)
	if len(e.BanList()) != 0 {
		t.Fatal("4 hits must not ban")
	}
	e.Process(k, events("192.168.1.50", 50, now), now)
	if len(e.BanList()) != 0 {
		t.Fatal("whitelisted address was banned")
	}
	e.Process(k, events("203.0.113.9", 5, now), now)
	e.Process(k, events("203.0.113.9", 5, now), now) // same events seen again next cycle
	if l := e.BanList(); len(l) != 1 || l[0] != bad {
		t.Fatalf("ban list %v", l)
	}
	if e.State.Strikes[bad] != 1 {
		t.Fatalf("strikes %d, want 1", e.State.Strikes[bad])
	}

	// state survives a restart
	p := filepath.Join(t.TempDir(), "state.json")
	if err := e.SaveState(p); err != nil {
		t.Fatal(err)
	}
	e2 := NewEngine(c.Whitelist, nil)
	if err := e2.LoadState(p); err != nil {
		t.Fatal(err)
	}
	if l := e2.BanList(); len(l) != 1 || l[0] != bad {
		t.Fatalf("after reload %v", l)
	}

	// expiry, then strike 2, expiry, strike 3 = permanent
	now = now.Add(time.Duration(k.LockTime+1) * time.Second)
	e2.Expire(now)
	if len(e2.BanList()) != 0 {
		t.Fatal("ban did not expire")
	}
	e2.Process(k, events("203.0.113.9", 5, now), now)
	now = now.Add(time.Duration(k.LockTime+1) * time.Second)
	e2.Expire(now)
	e2.Process(k, events("203.0.113.9", 5, now), now)
	if _, ok := e2.State.Perma[bad]; !ok {
		t.Fatal("third strike should be permanent")
	}
	now = now.Add(100 * time.Hour)
	e2.Expire(now)
	if len(e2.BanList()) != 1 {
		t.Fatal("permanent ban expired")
	}

	// manual unban ignores the old events but reacts to new ones
	e2.Unban(bad, now)
	e2.Process(k, events("203.0.113.9", 9, now.Add(-time.Second)), now)
	if len(e2.BanList()) != 0 {
		t.Fatal("unbanned address was banned again by old events")
	}
	e2.Process(k, events("203.0.113.9", 9, now.Add(time.Minute)), now.Add(time.Minute))
	if len(e2.BanList()) != 1 {
		t.Fatal("new attack after unban not banned")
	}
}

func TestConfigBansImportedOnce(t *testing.T) {
	e := NewEngine(nil, nil)
	ip := netip.MustParseAddr("198.51.100.1")
	now := time.Now()
	e.ImportConfigBans([]netip.Addr{ip}, now)
	if len(e.BanList()) != 1 {
		t.Fatal("not imported")
	}
	e.Unban(ip, now)
	e.ImportConfigBans([]netip.Addr{ip}, now)
	if len(e.BanList()) != 0 {
		t.Fatal("unban undone by config reload")
	}
}

func TestChunkAndHelpers(t *testing.T) {
	var ips []netip.Addr
	for i := 0; i < 950; i++ {
		ips = append(ips, netip.AddrFrom4([4]byte{203, 0, byte(i / 256), byte(i % 256)}))
	}
	ch := Chunk(ips, 400)
	if len(ch) != 3 {
		t.Fatalf("%d chunks", len(ch))
	}
	if len(Chunk(nil, 400)) != 0 {
		t.Fatal("empty list must give no chunks")
	}
	ts, ok := EventTime(fmt.Sprintf(ev4625, "1.2.3.4"))
	if !ok || ts.UTC().Hour() != 10 {
		t.Fatalf("event time %v %v", ts, ok)
	}
	base := time.Now()
	times := []time.Time{base, base.Add(10 * time.Second), base.Add(20 * time.Second), base.Add(10 * time.Minute)}
	if n := MaxInWindow(times, 2*time.Minute); n != 3 {
		t.Fatalf("MaxInWindow = %d", n)
	}
}

func TestUnixConfig(t *testing.T) {
	c, err := ParseConfig(UnixConfigXML)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 0 || len(c.Tasks) != 2 {
		t.Fatalf("want 2 rules without warnings, got %d rules, warnings %v", len(c.Tasks), c.Warnings)
	}
	failed, aborted := c.Tasks[0], c.Tasks[1]
	cases := []struct {
		task *Task
		line string
		want string // empty = must not match
	}{
		{failed, "sshd[811]: Failed password for root from 203.0.113.5 port 51234 ssh2", "203.0.113.5"},
		{failed, "sshd[811]: Failed password for invalid user admin from 2001:db8::7 port 4022 ssh2", "2001:db8::7"},
		{failed, "sshd-session[9]: error: maximum authentication attempts exceeded for root from 203.0.113.5 port 1 ssh2 [preauth]", "203.0.113.5"},
		{failed, "sshd[811]: Accepted publickey for alice from 203.0.113.5 port 51234 ssh2", ""},
		{failed, "sshd[811]: Invalid user admin from 203.0.113.5 port 51234", ""},
		{aborted, "sshd[811]: Connection closed by authenticating user root 203.0.113.9 port 40000 [preauth]", "203.0.113.9"},
		{aborted, "sshd[811]: Connection closed by invalid user from 1.2.3.4 203.0.113.9 port 40000 [preauth]", "203.0.113.9"},
		{aborted, "sshd-session[7]: Disconnected from invalid user test 203.0.113.9 port 40000 [preauth]", "203.0.113.9"},
		{aborted, "sshd[811]: Connection closed by 203.0.113.9 port 40000 [preauth]", ""},
		{aborted, "sshd[811]: Disconnected from user alice 203.0.113.9 port 40000", ""},
	}
	for _, tc := range cases {
		ip, ok := tc.task.ExtractIP(tc.line)
		got := ""
		if ok {
			got = ip.String()
		}
		if got != tc.want {
			t.Errorf("%s on %q: got %q, want %q", tc.task.Name, tc.line, got, tc.want)
		}
	}
	for _, s := range []string{"10.1.2.3", "172.20.0.1", "192.168.1.1"} {
		if !c.Whitelist.Contains(netip.MustParseAddr(s)) {
			t.Errorf("%s should be whitelisted", s)
		}
	}
}

func TestWhitelistEdit(t *testing.T) {
	good := map[string]string{
		" 203.0.113.5 ": "203.0.113.5", "::ffff:203.0.113.5": "203.0.113.5", "2001:DB8::1": "2001:db8::1",
		"10.1.2.3/8": "10.0.0.0/8", "192.168.*": "192.168.*", "2001:db8:*": "2001:db8:*",
	}
	for in, want := range good {
		if got, err := CheckWhitelistEntry(in); err != nil || got != want {
			t.Errorf("CheckWhitelistEntry(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "*", "*.*", "0.0.0.0/0", "::/0", "example.com", "1.2.3.4;5.6.7.8", "<x>", "10.0.0.0/33", "1.2.3.*x"} {
		if got, err := CheckWhitelistEntry(bad); err == nil {
			t.Errorf("CheckWhitelistEntry(%q) accepted as %q", bad, got)
		}
	}

	for name, src := range map[string][]byte{"windows": DefaultConfigXML, "unix": UnixConfigXML} {
		before, _ := ParseConfig(src)
		want := []string{"203.0.113.5", "10.0.0.0/8", "192.168.*"}
		out, err := SetWhitelist(src, want)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		after, err := ParseConfig(out)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Join(after.WhitelistEntries, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: whitelist %v", name, after.WhitelistEntries)
		}
		if len(after.Tasks) != len(before.Tasks) || after.CheckInterval != before.CheckInterval || len(after.Warnings) != 0 {
			t.Fatalf("%s: the rest of the file changed", name)
		}
		if len(out)-len(src) > 60 || len(src)-len(out) > 60 || !bytes.Equal(out[:20], src[:20]) {
			t.Fatalf("%s: more than the whitelist line changed", name)
		}
		if out, err = SetWhitelist(out, nil); err != nil {
			t.Fatal(err)
		}
		if c, _ := ParseConfig(out); len(c.WhitelistEntries) != 0 {
			t.Fatalf("%s: whitelist not emptied: %v", name, c.WhitelistEntries)
		}
	}

	// a file without the element, and one with the short form
	for _, src := range []string{"<Config><Global><CheckInterval>30</CheckInterval></Global></Config>", "<Config><Global><WhiteList /></Global></Config>"} {
		out, err := SetWhitelist([]byte(src), []string{"203.0.113.5"})
		if err != nil {
			t.Fatal(err)
		}
		if c, _ := ParseConfig(out); len(c.WhitelistEntries) != 1 || !c.Whitelist.Contains(netip.MustParseAddr("203.0.113.5")) {
			t.Fatalf("%q -> %s", src, out)
		}
	}
}

// The zone (%eth0) has no meaning in a firewall rule: nft refuses it together
// with all other bans, and an unban (without the zone) would not find it.
func TestConfigBanlistAddresses(t *testing.T) {
	cfg, err := ParseConfig([]byte(`<Config><Global><Banlist>203.0.113.7; ::ffff:203.0.113.8; fe80::1%eth0; nonsense</Banlist></Global></Config>`))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8"), netip.MustParseAddr("fe80::1")}
	if !slices.Equal(cfg.Banlist, want) {
		t.Fatalf("got %v, want %v", cfg.Banlist, want)
	}
}

// Whitelist and RemoteAllow read their entries the same way: one complete
// address counts in its plain form, anything else as it is written.
func TestAddressListEntries(t *testing.T) {
	samples := []string{"0.0.0.1", "1.2.3.4", "10.1.2.3", "203.0.113.7", "255.255.255.255",
		"::", "::1", "::a:b", "fe80::1", "fe80::2", "2001:db8::1", "2001:db8::a:b"}
	for entry, want := range map[string]string{ // the only sample it covers
		"fe80::1%eth0":      "fe80::1",
		"FE80:0::1":         "fe80::1",
		"::ffff:10.1.2.3":   "10.1.2.3",
		"10.1.2.3":          "10.1.2.3",
		"::ffff:0:0/96":     "",
		"::ffff:1.2.3.4/96": "",
		"*%eth0:1":          "",
		"*%:":               "",
		"?*%a:b":            "",
		"*:*%eth0":          "",
		"fe80::*%eth0":      "",
	} {
		cfg, err := ParseConfig([]byte("<Config><Global><WhiteList>" + entry + "</WhiteList><RemoteAllow>" + entry + "</RemoteAllow></Global></Config>"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Whitelist == nil || cfg.RemoteAllow == nil {
			t.Fatalf("%s: a list is missing, that would allow every address", entry)
		}
		for _, s := range samples {
			ip := netip.MustParseAddr(s)
			if got := cfg.Whitelist.Contains(ip); got != (s == want) {
				t.Errorf("whitelist %s, address %s: %v", entry, s, got)
			}
			if got := cfg.RemoteAllow.Contains(ip); got != (s == want) {
				t.Errorf("RemoteAllow %s, address %s: %v", entry, s, got)
			}
		}
	}
}
