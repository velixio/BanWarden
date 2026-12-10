//go:build windows

package main

// Integration tests against the real Windows Firewall and event log.
// They change the firewall and the Application log, so they only run with
// BANWARDEN_INTEGRATION=1 in an elevated terminal (the GitHub Actions
// Windows runner is elevated):
//
//	set BANWARDEN_INTEGRATION=1
//	go test -v -run Integration .
//
// All firewall rules use their own prefix (BanWardenTest-<pid>-) and are
// removed at the end, so the rules of an installed service are not touched.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"banwarden/core"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/eventlog"
)

func integration(t *testing.T) {
	t.Helper()
	if os.Getenv("BANWARDEN_INTEGRATION") != "1" {
		t.Skip("set BANWARDEN_INTEGRATION=1 (elevated) to run against the real firewall and event log")
	}
	if !isAdmin() {
		t.Fatal("the integration tests need an elevated terminal")
	}
}

func useTestRulePrefix(t *testing.T) {
	t.Helper()
	old := rulePrefix
	rulePrefix = fmt.Sprintf("BanWardenTest-%d-", os.Getpid())
	t.Cleanup(func() {
		removeRulesFrom(0)
		rulePrefix = old
	})
}

// showRule returns the "show rule" output of one rule, or "" if it does not exist.
func showRule(t *testing.T, name string) string {
	t.Helper()
	out, err := netsh("advfirewall", "firewall", "show", "rule", "name="+name)
	if err != nil {
		return ""
	}
	return out
}

func containsAddr(out string, ip netip.Addr) bool {
	// netsh prints single addresses as 1.2.3.4/32 and 2001:db8::1/128
	re := regexp.MustCompile(`(^|[\s,])` + regexp.QuoteMeta(ip.String()) + `(/\d+)?($|[\s,])`)
	return re.MatchString(out)
}

func TestIntegrationNetshExitCodes(t *testing.T) {
	integration(t)
	useTestRulePrefix(t)
	name := ruleName(0)

	if ruleExists(name) {
		t.Fatalf("%s exists before the test", name)
	}
	// documents the behaviour the firewall code relies on
	if _, err := netsh("advfirewall", "firewall", "set", "rule", "name="+name, "new", "enable=yes"); err == nil {
		t.Errorf("netsh set rule on a missing rule exited with 0")
	}
	if deleteRule(name) {
		t.Errorf("netsh delete rule on a missing rule exited with 0")
	}
	if err := setRule(name, "203.0.113.1"); err != nil {
		t.Fatal(err)
	}
	if !ruleExists(name) {
		t.Fatal("rule not found after add")
	}
	if err := setRule(name, "203.0.113.2,2001:db8:1:2:3:4:5:6"); err != nil {
		t.Fatal(err)
	}
	out := showRule(t, name)
	if !containsAddr(out, netip.MustParseAddr("203.0.113.2")) || containsAddr(out, netip.MustParseAddr("203.0.113.1")) {
		t.Fatalf("set rule did not replace remoteip:\n%s", out)
	}
	if n := strings.Count(strings.ToLower(out), strings.ToLower(name)); n != 1 {
		t.Fatalf("expected exactly one rule named %s, output mentions it %d times:\n%s", name, n, out)
	}
	if !deleteRule(name) || ruleExists(name) {
		t.Fatal("delete rule failed")
	}
}

func TestIntegrationFirewallSync(t *testing.T) {
	integration(t)
	useTestRulePrefix(t)

	// 400 IPv6 addresses of maximum text length (39 characters) fill the
	// first rule: the longest command line the code can produce.
	var ips []netip.Addr
	for i := 0; i < 400; i++ {
		ips = append(ips, netip.MustParseAddr(fmt.Sprintf("fd12:3456:ffff:ffff:ffff:ffff:%04x:%04x", 0x1000+i, 0xa000+i)))
	}
	for i := 0; i < 450; i++ {
		ips = append(ips, netip.AddrFrom4([4]byte{198, 18, byte(i / 250), byte(1 + i%250)}))
	}
	ips = sortAddrs(ips)

	var fw firewall
	if _, err := fw.sync(ips, true); err != nil {
		t.Fatal(err)
	}
	chunks := core.Chunk(ips, ruleChunkSize)
	if len(chunks) != 3 {
		t.Fatalf("%d chunks", len(chunks))
	}
	for i := range chunks {
		out := showRule(t, ruleName(i))
		if out == "" {
			t.Fatalf("rule %s missing", ruleName(i))
		}
		first := ips[i*ruleChunkSize]
		if !containsAddr(out, first) {
			t.Fatalf("rule %s does not contain %s:\n%.2000s", ruleName(i), first, out)
		}
	}

	// unchanged list: nothing to do
	if changed, err := fw.sync(ips, false); err != nil || changed {
		t.Fatalf("second sync changed=%v err=%v", changed, err)
	}

	// shrink to one rule: the other two are deleted
	small := ips[:3]
	if _, err := fw.sync(small, false); err != nil {
		t.Fatal(err)
	}
	if showRule(t, ruleName(0)) == "" || showRule(t, ruleName(1)) != "" || showRule(t, ruleName(2)) != "" {
		t.Fatal("rules not reduced to one")
	}
	if out := showRule(t, ruleName(0)); containsAddr(out, ips[5]) || !containsAddr(out, ips[2]) {
		t.Fatalf("rule 1 not updated:\n%s", out)
	}

	// empty list: no rule left
	if _, err := fw.sync(nil, false); err != nil {
		t.Fatal(err)
	}
	if showRule(t, ruleName(0)) != "" {
		t.Fatal("rule left after the ban list became empty")
	}
}

func sortAddrs(ips []netip.Addr) []netip.Addr {
	m := map[netip.Addr]bool{}
	for _, ip := range ips {
		m[ip] = true
	}
	return sortedKeys(m)
}

func TestIntegrationEventLog(t *testing.T) {
	integration(t)

	// write a recognisable event into the Application log
	const source = "BanWardenTest"
	if err := eventlog.InstallAsEventCreate(source, eventlog.Info|eventlog.Warning|eventlog.Error); err != nil &&
		!strings.Contains(err.Error(), "exists") {
		t.Fatal(err)
	}
	defer eventlog.Remove(source)
	l, err := eventlog.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	marker := fmt.Sprintf("banwarden-integration-%d-%d 203.0.113.250", os.Getpid(), time.Now().UnixNano())
	if err := l.Info(1, marker); err != nil {
		t.Fatal(err)
	}
	l.Close()

	var found *core.Event
	for try := 0; try < 20 && found == nil; try++ {
		evs, err := readEvents("Application", 5*time.Minute, maxEventsPerLog)
		if err != nil {
			t.Fatal(err)
		}
		for i := range evs {
			if strings.Contains(evs[i].XML, marker) {
				found = &evs[i]
				break
			}
		}
		if found == nil {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if found == nil {
		t.Fatal("event written to the Application log was not read back")
	}
	if age := time.Since(found.Time); age < -time.Minute || age > 5*time.Minute {
		t.Fatalf("event time %v is wrong (age %v)", found.Time, age)
	}

	// a rule regex works on the rendered XML
	k := &core.Task{Regex: regexp.MustCompile(`banwarden-integration-\d+-\d+ ([0-9.]+)`)}
	if ip, ok := k.ExtractIP(found.XML); !ok || ip.String() != "203.0.113.250" {
		t.Fatalf("regex on rendered XML: %v %v\n%s", ip, ok, found.XML)
	}

	// the window is respected: nothing older than maxAge (plus clock slack)
	evs, err := readEvents("Application", 2*time.Second, maxEventsPerLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if time.Since(ev.Time) > time.Minute {
			t.Fatalf("event of %v returned for a 2 s window", ev.Time)
		}
	}

	// the Security log is readable when elevated
	if _, err := readEvents("Security", time.Minute, 100); err != nil {
		t.Fatalf("Security log: %v", err)
	}

	// a missing log gives the documented error
	_, err = readEvents("BanWarden-No-Such-Log/Operational", time.Minute, 10)
	if !errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
		t.Fatalf("missing log: got %v, want ERROR_EVT_CHANNEL_NOT_FOUND", err)
	}
}

// TestIntegrationCycle runs full scan cycles with a queued ban and unban,
// like the service does, and checks the firewall.
func TestIntegrationCycle(t *testing.T) {
	integration(t)
	useTestRulePrefix(t)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.xml"), core.DefaultConfigXML, 0o644); err != nil {
		t.Fatal(err)
	}
	a := &app{dir: dir, stop: t.Context(), started: time.Now(),
		lastSeen: map[string]time.Time{}, logErr: map[string]string{}}
	a.eng = core.NewEngine(nil, a.logf)
	if err := a.loadConfig(); err != nil {
		t.Fatal(err)
	}
	// no log rules: real failed logons on the machine must not change the result
	for _, k := range a.cfg.Tasks {
		k.Active = false
	}
	ip := netip.MustParseAddr("203.0.113.77")

	write := func(line string) {
		if err := os.WriteFile(filepath.Join(dir, requestsFileName), []byte(line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ban " + ip.String())
	a.runCycle(time.Now())
	if !containsAddr(showRule(t, ruleName(0)), ip) {
		log, _ := os.ReadFile(filepath.Join(dir, "banwarden.log"))
		t.Fatalf("queued ban not in the firewall. Log:\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(dir, requestsFileName)); err == nil {
		t.Fatal("requests.txt not consumed")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal("state.json not written")
	}

	write("unban " + ip.String())
	a.runCycle(time.Now())
	if showRule(t, ruleName(0)) != "" {
		t.Fatal("rule left after unban of the only address")
	}
}
