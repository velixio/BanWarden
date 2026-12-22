package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"banwarden/core"
)

// These tests never touch the computer they run on, also not as root and
// also not when they fail: from the first moment no command is found on
// PATH and the fixed paths lead nowhere. newSandbox then gives a test its
// own folder with fake commands. Only TestNftablesSync uses realPath.

var realPath = os.Getenv("PATH")

func init() {
	const nowhere = "/nonexistent/banwarden-test"
	os.Setenv("PATH", nowhere)
	dataDirPath = nowhere + "/data"
	unitPath = nowhere + "/" + unitName
	fallbackLogFiles = nil
}

type sandbox struct {
	t   *testing.T
	dir string
}

// newSandbox points PATH, the data folder and the unit file at a new
// temporary folder. No command exists there until fake adds it.
func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	s := &sandbox{t: t, dir: t.TempDir()}
	oldData, oldUnit, oldLogs := dataDirPath, unitPath, fallbackLogFiles
	t.Cleanup(func() { dataDirPath, unitPath, fallbackLogFiles = oldData, oldUnit, oldLogs })
	dataDirPath, unitPath, fallbackLogFiles = s.path("data"), s.path(unitName), nil
	for _, d := range []string{"bin", "data"} {
		if err := os.Mkdir(s.path(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", s.path("bin"))
	return s
}

func (s *sandbox) path(name string) string { return filepath.Join(s.dir, name) }

func (s *sandbox) write(name, content string) string {
	s.t.Helper()
	if err := os.WriteFile(s.path(name), []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
	return s.path(name)
}

func (s *sandbox) read(name string) string {
	s.t.Helper()
	data, err := os.ReadFile(s.path(name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.t.Fatal(err)
	}
	return string(data)
}

func (s *sandbox) remove(name string) {
	s.t.Helper()
	if err := os.Remove(s.path(name)); err != nil {
		s.t.Fatal(err)
	}
}

// fake adds a command: a shell script that notes its arguments and then runs
// body in the folder of the sandbox. PATH is empty of real commands there too.
func (s *sandbox) fake(name, body string) {
	s.t.Helper()
	script := fmt.Sprintf("#!/bin/sh\ncd '%s' || exit 99\necho \"%s $*\" >> calls\n%s\n", s.dir, name, body)
	if err := os.WriteFile(s.path("bin/"+name), []byte(script), 0o755); err != nil {
		s.t.Fatal(err)
	}
}

// fakeNft keeps the last script it was given in nft.in. It fails, without
// taking the script, as long as the file nft.fail exists.
func (s *sandbox) fakeNft() {
	s.fake("nft", `if [ -e nft.fail ]; then echo "Error: Could not process rule: Operation not permitted" >&2; exit 1; fi
if [ "$1" = -f ]; then /bin/cat > nft.in; fi`)
}

// calls returns the commands that ran since the last time it was asked.
func (s *sandbox) calls() []string {
	s.t.Helper()
	text := s.read("calls")
	os.Remove(s.path("calls"))
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func (s *sandbox) wantCalls(what string, want ...string) {
	s.t.Helper()
	if got := s.calls(); !slices.Equal(got, want) {
		s.t.Fatalf("%s: commands that ran:\n%q\nwant:\n%q", what, got, want)
	}
}

func testAddrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// ---------------------------------------------------------------- firewall

func TestNftScript(t *testing.T) {
	// Declaring the table first makes the delete valid when there is none.
	// Everything is one script, which nft applies as one transaction.
	script := func(v4, v6 string) string {
		return `table inet banwarden
delete table inet banwarden
table inet banwarden {
	set v4 { type ipv4_addr;` + v4 + ` }
	set v6 { type ipv6_addr;` + v6 + ` }
	chain input {
		type filter hook input priority -150; policy accept;
		ip saddr @v4 drop
		ip6 saddr @v6 drop
	}
}
`
	}
	a4, a6 := []string{"203.0.113.7", "203.0.113.8"}, []string{"2001:db8::7", "2001:db8::8"}
	const e4, e6 = " elements = { 203.0.113.7, 203.0.113.8 }", " elements = { 2001:db8::7, 2001:db8::8 }"
	for _, c := range []struct {
		name   string
		v4, v6 []string
		want   string
	}{
		// "elements = { }" is a syntax error for nft, so an empty set has none
		{"empty", nil, nil, script("", "")},
		{"IPv4 only", a4, nil, script(e4, "")},
		{"IPv6 only", nil, a6, script("", e6)},
		{"both", a4, a6, script(e4, e6)},
	} {
		if got := nftScript(c.v4, c.v6); got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
	}
}

func TestFirewallSync(t *testing.T) {
	s := newSandbox(t)
	s.fakeNft()
	var fw firewall
	sync := func(what string, ips []netip.Addr, force, wantWrite bool) {
		t.Helper()
		changed, err := fw.sync(ips, force)
		if err != nil || changed != wantWrite {
			t.Fatalf("%s: changed=%v err=%v", what, changed, err)
		}
		if wantWrite {
			s.wantCalls(what, "nft -f -") // one call: the replace is atomic
		} else {
			s.wantCalls(what)
		}
	}

	// also an empty list is written the first time: old bans may be left there
	sync("first sync, empty", nil, false, true)
	if s.read("nft.in") != nftScript(nil, nil) {
		t.Fatalf("empty list:\n%s", s.read("nft.in"))
	}
	sync("still empty", nil, false, false)

	mixed := testAddrs("203.0.113.7", "2001:db8::7", "203.0.113.8", "2001:db8::8")
	sync("mixed list", mixed, false, true)
	want := nftScript([]string{"203.0.113.7", "203.0.113.8"}, []string{"2001:db8::7", "2001:db8::8"})
	if got := s.read("nft.in"); got != want {
		t.Fatalf("addresses in the wrong set:\n%s\nwant:\n%s", got, want)
	}
	sync("same list", mixed, false, false)
	s.remove("nft.in")
	sync("same list, forced", mixed, true, true)
	if s.read("nft.in") != want {
		t.Fatalf("forced sync wrote:\n%s", s.read("nft.in"))
	}
	sync("same list after a forced sync", mixed, false, false)

	sync("one address less", mixed[:3], false, true)
	if got := s.read("nft.in"); strings.Contains(got, "2001:db8::8") || !strings.Contains(got, "2001:db8::7") {
		t.Fatalf("after an unban:\n%s", got)
	}
	sync("list emptied", nil, false, true)
	if s.read("nft.in") != nftScript(nil, nil) {
		t.Fatalf("emptied list:\n%s", s.read("nft.in"))
	}
}

func TestFirewallSyncAfterError(t *testing.T) {
	s := newSandbox(t)
	s.fakeNft()
	var fw firewall
	one, two := testAddrs("203.0.113.7"), testAddrs("203.0.113.7", "203.0.113.8")
	if _, err := fw.sync(one, false); err != nil {
		t.Fatal(err)
	}
	s.write("nft.fail", "")
	for range 2 { // it is tried again, and reported again, at every check
		if _, err := fw.sync(two, false); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Fatalf("the message of nft must be in the error: %v", err)
		}
	}
	s.remove("nft.fail")
	s.calls()

	// the list that was applied before the error counts as unknown as well
	if changed, err := fw.sync(one, false); err != nil || !changed {
		t.Fatalf("after an error: changed=%v err=%v", changed, err)
	}
	s.wantCalls("after an error", "nft -f -")
	if changed, err := fw.sync(one, false); err != nil || changed {
		t.Fatalf("once it worked: changed=%v err=%v", changed, err)
	}
}

func TestFirewallWithoutNft(t *testing.T) {
	s := newSandbox(t)
	var fw firewall
	ips := testAddrs("203.0.113.7")
	if _, err := fw.sync(ips, false); err == nil || !strings.Contains(err.Error(), "install the nftables package") {
		t.Fatalf("error without nft: %v", err)
	}
	s.fakeNft() // installed while the service runs
	if changed, err := fw.sync(ips, false); err != nil || !changed || !strings.Contains(s.read("nft.in"), "203.0.113.7") {
		t.Fatalf("after installing nft: changed=%v err=%v", changed, err)
	}
}

// One address that nft cannot read would make it refuse the whole script,
// and then no ban at all is applied.
func TestFirewallSyncNormalisesAddresses(t *testing.T) {
	s := newSandbox(t)
	s.fakeNft()
	var fw firewall
	if _, err := fw.sync(testAddrs("::ffff:203.0.113.7", "fe80::1%eth0"), false); err != nil {
		t.Fatal(err)
	}
	if got, want := s.read("nft.in"), nftScript([]string{"203.0.113.7"}, []string{"fe80::1"}); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRemoveAllRules(t *testing.T) {
	s := newSandbox(t)
	s.fakeNft()
	removeAllRules()
	s.wantCalls("removeAllRules", "nft delete table inet banwarden") // only the own table
}

// The whole way of a ban: journal, rule, ban list, nftables.
func TestCycleAppliesBans(t *testing.T) {
	s := newSandbox(t)
	s.fakeNft()
	s.fake("journalctl", `case "$*" in *"-t sshd") /bin/cat journal ;; esac`)
	now := time.Now()
	var journal strings.Builder
	for i := range 6 {
		fmt.Fprintf(&journal, "%d.000000 host sshd[811]: Failed password for root from 203.0.113.7 port 4%d ssh2\n", now.Unix()-10+int64(i), i)
	}
	s.write("journal", journal.String())

	oldLog := secretLog
	t.Cleanup(func() { secretLog = oldLog })
	a, err := newApp(false)
	if err != nil {
		t.Fatal(err)
	}
	cycle := func() (nftCalls int) {
		a.runCycle(now)
		for _, c := range s.calls() {
			if strings.HasPrefix(c, "nft ") {
				nftCalls++
			}
		}
		return nftCalls
	}

	s.write("nft.fail", "")
	if cycle() != 1 || !strings.Contains(s.read("data/banwarden.log"), "FIREWALL ERROR, bans are not applied: nft: ") {
		t.Fatalf("a failing firewall must be in the log:\n%s", s.read("data/banwarden.log"))
	}
	s.remove("nft.fail")
	if n := cycle(); n != 1 || !strings.Contains(s.read("nft.in"), "elements = { 203.0.113.7 }") {
		t.Fatalf("the ban must be applied at the next check, %d nft calls:\n%s", n, s.read("nft.in"))
	}
	if n := cycle(); n != 0 {
		t.Fatalf("nothing changed, but nft ran %d times", n)
	}

	a.cycle = forceSyncEvery - 1 // the regular repair of outside changes
	s.remove("nft.in")
	if n := cycle(); n != 1 || !strings.Contains(s.read("nft.in"), "203.0.113.7") {
		t.Fatalf("regular full write: %d nft calls", n)
	}

	if err := appendRequest(a.dir, "unban", netip.MustParseAddr("203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	if n := cycle(); n != 1 || s.read("nft.in") != nftScript(nil, nil) {
		t.Fatalf("after the unban, %d nft calls:\n%s", n, s.read("nft.in"))
	}
}

// ---------------------------------------------------------------- logs

func TestReadJournal(t *testing.T) {
	s := newSandbox(t)
	s.fake("journalctl", "/bin/cat journal")
	since := time.Unix(1_800_000_000, 0)
	s.write("journal", `1799999999.900000 host sshd[1]: too old
1800000001.500000 host sshd[1]: one
                  1800000002.000000 host sshd[1]: second line of a message, not an event
1800000003.000000 host sshd[1]: two
-- Boot 0123456789abcdef --
1800000004.000000 host sshd[1]: three
`)
	evs, err := readSystemLog("sshd", since, 0)
	if err != nil || len(evs) != 3 {
		t.Fatalf("events %+v, err %v", evs, err)
	}
	if evs[0].XML != "host sshd[1]: one" || !evs[0].Time.Equal(since.Add(1500*time.Millisecond)) {
		t.Fatalf("first event: %+v", evs[0])
	}
	s.wantCalls("journal", "journalctl -q --no-pager -o short-unix --since @1800000000 -t sshd")

	// the limit keeps the newest
	if evs, err = readSystemLog("sshd", since, 2); err != nil || len(evs) != 2 || evs[1].XML != "host sshd[1]: three" {
		t.Fatalf("with a limit: %+v, err %v", evs, err)
	}

	s.fake("journalctl", `echo "Failed to open the journal" >&2; exit 1`)
	if evs, err = readSystemLog("sshd", since, 0); err == nil || evs != nil || !strings.Contains(err.Error(), "Failed to open the journal") {
		t.Fatalf("failing journalctl: %+v, err %v", evs, err)
	}
}

// journalctl shows a user without rights an empty journal and no error. That
// must not look like a quiet log.
func TestJournalWithoutPermission(t *testing.T) {
	s := newSandbox(t)
	s.fake("journalctl", "")
	evs, err := readSystemLog("sshd", time.Now(), 0)
	if isRoot() {
		if err != nil || len(evs) != 0 {
			t.Fatalf("root, quiet log: %+v, err %v", evs, err)
		}
	} else if !errors.Is(err, os.ErrPermission) || !strings.HasPrefix(explainLogError(err), "no permission, run as root") {
		t.Fatalf("journal that this user cannot read: %+v, err %v", evs, err)
	}

	// system messages can be read, there is just nothing from sshd
	s.fake("journalctl", `case "$*" in *_UID=0) echo "Dec 09 12:00:00 host systemd[1]: Started." ;; esac`)
	if evs, err := readSystemLog("sshd", time.Now(), 0); err != nil || len(evs) != 0 {
		t.Fatalf("quiet log: %+v, err %v", evs, err)
	}
}

func TestLogFileFallback(t *testing.T) {
	s := newSandbox(t) // without journalctl
	since := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	fallbackLogFiles = []string{s.path("auth.log"), s.path("secure")}
	if _, err := readSystemLog("sshd", since, 0); err == nil || !strings.Contains(err.Error(), "EventPath") {
		t.Fatalf("no journal and no file: %v", err)
	}

	s.write("secure", `2026-12-09T11:59:59Z host sshd[1]: too old
2026-12-09T12:00:01Z host sshd[1]: one
2026-12-09T12:00:02Z host sshd[1]: two
2026-12-09T12:00:03Z host sudo: other program
2026-12-09T12:00:04Z host sshd-session[2]: other program too
2026-12-09T12:00:05Z host cron[3]: sshd[1]: not from sshd
`)
	evs, err := readSystemLog("sshd", since, 0)
	if err != nil || len(evs) != 2 || evs[0].XML != "host sshd[1]: one" || evs[1].XML != "host sshd[1]: two" {
		t.Fatalf("second file: %+v, err %v", evs, err)
	}
	// The limit counts the lines of the program, not those of the file:
	// a chatty program must not push the attack out of view.
	if evs, err = readSystemLog("sshd", since, 1); err != nil || len(evs) != 1 || evs[0].XML != "host sshd[1]: two" {
		t.Fatalf("with a limit: %+v, err %v", evs, err)
	}

	s.write("auth.log", "2026-12-09T12:00:01Z host sshd[1]: from auth.log\n")
	if evs, err = readSystemLog("sshd", since, 0); err != nil || len(evs) != 1 || evs[0].XML != "host sshd[1]: from auth.log" {
		t.Fatalf("the first file that exists is used: %+v, err %v", evs, err)
	}
	if !isRoot() {
		if err := os.Chmod(s.path("auth.log"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err = readSystemLog("sshd", since, 0); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("file without read permission: %v", err)
		}
	}
}

func TestKeepProgram(t *testing.T) {
	var evs []core.Event
	for _, line := range []string{
		"host sshd[811]: with a process number",
		"host sshd: without",
		"host sshd-session[812]: longer name",
		"host xsshd[1]: other name",
		"sshd[811]: no host name",
		"host",
		"",
	} {
		evs = append(evs, core.Event{XML: line})
	}
	texts := func(evs []core.Event) (out []string) {
		for _, ev := range evs {
			out = append(out, ev.XML)
		}
		return out
	}
	if got := texts(keepProgram(evs, "sshd", 0)); !slices.Equal(got, []string{evs[0].XML, evs[1].XML}) {
		t.Errorf("sshd: %q", got)
	}
	if got := texts(keepProgram(evs, "sshd-session", 0)); !slices.Equal(got, []string{evs[2].XML}) {
		t.Errorf("sshd-session: %q", got)
	}
	if got := texts(keepProgram(evs, "sshd", 1)); !slices.Equal(got, []string{evs[1].XML}) {
		t.Errorf("the limit must keep the newest: %q", got)
	}
}

func TestReadEvents(t *testing.T) {
	s := newSandbox(t)
	s.fake("journalctl", `echo "$(/bin/cat stamp).000000 host app[1]: from the journal"`)
	now := time.Now()
	s.write("stamp", fmt.Sprint(now.Unix()))
	line := func(age time.Duration, text string) string {
		return now.Add(-age).Format(time.RFC3339Nano) + " host app[1]: " + text + "\n"
	}
	// one minute more than asked for is read, in case the clock is changed
	p := s.write("app.log", line(12*time.Minute, "too old")+line(10*time.Minute+30*time.Second, "slack")+line(time.Second, "new"))

	evs, err := readEvents(p, 10*time.Minute, 0)
	if err != nil || len(evs) != 2 || evs[0].XML != "host app[1]: slack" || evs[1].XML != "host app[1]: new" {
		t.Fatalf("file: %+v, err %v", evs, err)
	}
	s.wantCalls("a path is read as a file")
	if evs, err = readEvents("app", 10*time.Minute, 0); err != nil || len(evs) != 1 || evs[0].XML != "host app[1]: from the journal" {
		t.Fatalf("program name: %+v, err %v", evs, err)
	}
	if _, err = readEvents(s.path("missing.log"), time.Minute, 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

// Of a huge log file only the end is read. The file here is sparse, it takes
// almost no room on the disk.
func TestReadHugeLogFile(t *testing.T) {
	s := newSandbox(t)
	now := time.Now()
	stamp := now.Format(time.RFC3339Nano)
	p := s.write("huge.log", stamp+" host app[1]: at the start\n")
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("\n"+stamp+" host app[1]: at the end\n"), maxLogFileRead); err != nil {
		t.Fatal(err)
	}
	evs, err := readLogFile(p, now.Add(-time.Minute), now, 0)
	if err != nil || len(evs) != 1 || evs[0].XML != "host app[1]: at the end" {
		t.Fatalf("%d events, err %v", len(evs), err)
	}
}

func TestExplainLogError(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "open", Path: "/var/log/x", Err: fs.ErrNotExist}, "not found: open /var/log/x: file does not exist"},
		{fmt.Errorf("journal: %w", os.ErrPermission), "no permission, run as root: journal: permission denied"},
		{errors.New("something else"), "something else"},
	} {
		if got := explainLogError(c.err); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	if !isAccessDenied(errNeedRoot) || isAccessDenied(os.ErrNotExist) {
		t.Error("isAccessDenied")
	}
}

// ---------------------------------------------------------------- commands

func TestRunErrors(t *testing.T) {
	s := newSandbox(t)
	s.fake("tool", `echo output; echo "  what went wrong  " >&2; exit 3`)
	out, err := run("", "tool")
	var exit *exec.ExitError
	if out != "output\n" || !errors.As(err, &exit) || exit.ExitCode() != 3 || err.Error() != "tool: exit status 3: what went wrong" {
		t.Fatalf("out %q, err %v", out, err)
	}
	s.fake("tool", "echo only on stdout; exit 1")
	if _, err = run("", "tool"); err == nil || err.Error() != "tool: exit status 1: only on stdout" {
		t.Fatalf("message on stdout: %v", err)
	}
	s.fake("tool", "exit 1")
	if _, err = run("", "tool"); err == nil || err.Error() != "tool: exit status 1" {
		t.Fatalf("no message: %v", err)
	}
	// nft repeats the whole ban list in its message, the log must not
	s.fake("tool", "/bin/cat >&2; exit 1")
	if _, err = run(strings.Repeat("x", 5000), "tool"); err == nil || len(err.Error()) > 450 || !strings.HasSuffix(err.Error(), "xxx...") {
		t.Fatalf("long message: %v", err)
	}
	if _, err = run("", "missing-tool"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("missing command: %v", err)
	}
}

// ---------------------------------------------------------------- service

func TestUnitFile(t *testing.T) {
	for exe, want := range map[string]string{
		"/usr/bin/banwarden":           `ExecStart="/usr/bin/banwarden" run`,
		"/opt/Ban Warden/bin/ban ward": `ExecStart="/opt/Ban Warden/bin/ban ward" run`,
		// % starts a specifier for systemd, also inside quotes
		"/opt/100%h/banwarden": `ExecStart="/opt/100%%h/banwarden" run`,
	} {
		var start []string
		sections := map[string][]string{}
		section := ""
		for _, line := range strings.Split(unitFile(exe), "\n") {
			switch {
			case strings.HasPrefix(line, "["):
				section = line
			case line != "":
				sections[section] = append(sections[section], line)
			}
			if strings.HasPrefix(line, "ExecStart=") {
				start = append(start, line)
			}
		}
		if len(start) != 1 || start[0] != want {
			t.Errorf("%s: %q, want %q", exe, start, want)
		}
		for sec, line := range map[string]string{
			"[Unit]":    "After=network.target nftables.service", // its start usually flushes all tables
			"[Service]": "Restart=on-failure",
			"[Install]": "WantedBy=multi-user.target", // start at boot
		} {
			if !slices.Contains(sections[sec], line) {
				t.Errorf("%q missing in %s: %q", line, sec, sections[sec])
			}
		}
	}
}

func TestServiceState(t *testing.T) {
	s := newSandbox(t)
	s.fake("systemctl", `/bin/cat state; exit "$(/bin/cat code)"`)
	if got := serviceState(); got != "not installed" {
		t.Fatalf("without a unit file: %q", got)
	}
	s.wantCalls("without a unit file")
	s.write(unitName, unitFile("/usr/bin/banwarden"))
	for _, c := range []struct{ state, code, want string }{
		{"active", "0", "RUNNING"},
		{"inactive", "3", "STOPPED"}, // systemctl fails for everything but active
		{"failed", "3", "STOPPED"},
		{"activating", "3", "changing state"},
		{"deactivating", "3", "changing state"},
		{"", "1", "installed, state unknown"},
	} {
		s.write("state", c.state+"\n")
		s.write("code", c.code)
		if got := serviceState(); got != c.want {
			t.Errorf("%q: got %q, want %q", c.state, got, c.want)
		}
		s.wantCalls("state", "systemctl is-active banwarden.service")
	}
	s.remove("bin/systemctl")
	if got := serviceState(); got != "installed, state unknown" {
		t.Errorf("without systemctl: %q", got)
	}
}

func TestServiceCommands(t *testing.T) {
	s := newSandbox(t)
	for _, f := range []func() error{startService, stopService, restartSelf} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "systemd was not found") {
			t.Fatalf("without systemctl: %v", err)
		}
	}
	s.fake("systemctl", "")
	for _, c := range []struct {
		f    func() error
		want string
	}{
		{startService, "systemctl start banwarden.service"},
		{stopService, "systemctl stop banwarden.service"},
		// without --no-block it would wait for its own end
		{restartSelf, "systemctl restart --no-block banwarden.service"},
	} {
		if err := c.f(); err != nil {
			t.Fatalf("%s: %v", c.want, err)
		}
		s.wantCalls("service command", c.want)
	}
	s.fake("systemctl", `echo "Access denied" >&2; exit 4`)
	for _, f := range []func() error{startService, stopService, restartSelf} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "Access denied") {
			t.Fatalf("failing systemctl: %v", err)
		}
	}
}

// As root this runs the real code on the paths of the sandbox. A normal user
// must be refused before anything happens.
func TestInstallAndUninstall(t *testing.T) {
	s := newSandbox(t)
	s.fakeNft()
	s.fake("systemctl", `if [ "$1" = "$(/bin/cat refuse 2>/dev/null)" ]; then echo "refused" >&2; exit 1; fi`)

	if !isRoot() {
		s.write(unitName, "old unit")
		for name, f := range map[string]func() error{"install": installService, "uninstall": uninstallService} {
			if err := f(); !isAccessDenied(err) {
				t.Errorf("%s as a normal user: %v", name, err)
			}
		}
		s.wantCalls("as a normal user")
		if s.read(unitName) != "old unit" || s.read("data/config.xml") != "" {
			t.Error("files were changed without root")
		}
		return
	}

	// a broken config.xml is reported, the installed service stays as it is
	s.write("data/config.xml", "<Config")
	if err := installService(); err == nil {
		t.Fatal("installed with a broken config.xml")
	}
	s.wantCalls("broken config.xml")
	if s.read(unitName) != "" {
		t.Fatal("unit file written with a broken config.xml")
	}

	if err := os.RemoveAll(s.path("data")); err != nil {
		t.Fatal(err)
	}
	if err := installService(); err != nil {
		t.Fatal(err)
	}
	s.wantCalls("install", "systemctl daemon-reload", "systemctl enable banwarden.service", "systemctl restart banwarden.service")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if s.read(unitName) != unitFile(exe) || s.read("data/config.xml") != string(defaultConfig()) {
		t.Fatalf("unit file:\n%s", s.read(unitName))
	}
	// whoever can write to the data folder can ban and unban
	if st, err := os.Stat(s.path("data")); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("data folder: %v, err %v", st.Mode(), err)
	}

	s.write("refuse", "enable")
	if err := installService(); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("systemctl enable failed: %v", err)
	}
	s.wantCalls("failed install", "systemctl daemon-reload", "systemctl enable banwarden.service")
	s.remove("refuse")

	// installing again keeps the settings
	own := strings.Replace(string(defaultConfig()), "<LockTime>3600<", "<LockTime>1800<", 1)
	s.write("data/config.xml", own)
	if err := installService(); err != nil || s.read("data/config.xml") != own {
		t.Fatalf("second install: err %v, or config.xml was replaced", err)
	}
	s.calls()

	if err := uninstallService(); err != nil {
		t.Fatal(err)
	}
	s.wantCalls("uninstall", "systemctl disable --now banwarden.service", "systemctl daemon-reload", "nft delete table inet banwarden")
	if s.read(unitName) != "" || s.read("data/config.xml") != own {
		t.Fatal("uninstall must remove the unit file and keep config.xml")
	}
	// no service left: bans in the firewall are still removed
	if err := uninstallService(); err != nil {
		t.Fatal(err)
	}
	s.wantCalls("second uninstall", "nft delete table inet banwarden")
}

func TestDataFolder(t *testing.T) {
	s := newSandbox(t)
	s.remove("data")
	dir, err := ensureDataDir()
	if dir != s.path("data") || dataDir() != dir {
		t.Fatalf("data folder %q", dir)
	}
	_, statErr := os.Stat(dir)
	if isRoot() {
		if err != nil || statErr != nil {
			t.Fatalf("root creates it: %v, %v", err, statErr)
		}
		return
	}
	if !isAccessDenied(err) || statErr == nil {
		t.Fatalf("only root creates it: %v", err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureDataDir(); err != nil {
		t.Fatalf("existing folder: %v", err)
	}
}

func TestOpenBrowserWithoutDesktop(t *testing.T) {
	s := newSandbox(t)
	s.fake("xdg-open", "")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	if err := openBrowser("http://127.0.0.1:7878/"); err == nil {
		t.Error("no desktop, but no error")
	}
	if isRoot() {
		t.Setenv("DISPLAY", ":0")
		if err := openBrowser("http://127.0.0.1:7878/"); err == nil {
			t.Error("a browser must not be started as root")
		}
	}
	s.wantCalls("openBrowser")
}
