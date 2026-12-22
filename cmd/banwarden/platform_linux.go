package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"banwarden/core"

	"golang.org/x/sys/unix"
)

// Linux: logs from the systemd journal, bans in nftables, service in systemd.

// the requests that read and set the terminal mode (term_unix.go)
const (
	ioctlGetTermios = unix.TCGETS
	ioctlSetTermios = unix.TCSETS
)

// variables, so that the tests can point them at a temporary folder
var (
	dataDirPath = "/var/lib/banwarden"
	unitPath    = "/etc/systemd/system/" + unitName
)

const (
	unitName = "banwarden.service"
	nftTable = "inet banwarden"

	platformUsage = `Rules and the whitelist are in /var/lib/banwarden/config.xml, which is
reloaded automatically when you save it. Activity is written to
banwarden.log in the same folder. Bans are kept in the nftables table
"inet banwarden".
`
)

// fallbackLogFiles are read when the computer has no systemd journal.
var fallbackLogFiles = []string{"/var/log/auth.log", "/var/log/secure"}

// readSystemLog returns the journal lines of one program (for example sshd).
func readSystemLog(program string, since time.Time, limit int) ([]core.Event, error) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		for _, p := range fallbackLogFiles {
			if _, err := os.Stat(p); err == nil {
				evs, err := readLogFile(p, since, time.Now(), 0)
				return keepProgram(evs, program, limit), err
			}
		}
		return nil, errors.New("no systemd journal and no /var/log/auth.log or /var/log/secure; set EventPath in config.xml to your log file")
	}
	out, err := run("", "journalctl", "-q", "--no-pager", "-o", "short-unix",
		"--since", fmt.Sprintf("@%d", since.Unix()), "-t", program)
	if err != nil {
		return nil, err
	}
	evs := core.ParseLogLines(out, since, limit, core.ParseJournalLine)
	if len(evs) == 0 && !isRoot() && !canReadJournal() {
		return nil, fmt.Errorf("the system journal is only readable by root: %w", os.ErrPermission)
	}
	return evs, nil
}

// canReadJournal reports whether this user sees system messages at all.
func canReadJournal() bool {
	out, err := run("", "journalctl", "-q", "--no-pager", "-n", "1", "_UID=0")
	return err == nil && strings.TrimSpace(out) != ""
}

// keepProgram keeps the lines of a syslog file that come from program:
// "host sshd[811]: message".
func keepProgram(evs []core.Event, program string, limit int) []core.Event {
	var out []core.Event
	for _, ev := range evs {
		f := strings.Fields(ev.XML)
		if len(f) < 2 {
			continue
		}
		tag := strings.TrimSuffix(f[1], ":")
		if i := strings.IndexByte(tag, '['); i >= 0 {
			tag = tag[:i]
		}
		if tag == program {
			out = append(out, ev)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// nftScript replaces the whole table in one transaction, so there is never
// a moment without the bans. The first line makes sure the table exists,
// otherwise the delete would fail.
func nftScript(v4, v6 []string) string {
	elements := func(ips []string) string {
		if len(ips) == 0 {
			return ""
		}
		return " elements = { " + strings.Join(ips, ", ") + " }"
	}
	return "table " + nftTable + "\n" +
		"delete table " + nftTable + "\n" +
		"table " + nftTable + " {\n" +
		"\tset v4 { type ipv4_addr;" + elements(v4) + " }\n" +
		"\tset v6 { type ipv6_addr;" + elements(v6) + " }\n" +
		"\tchain input {\n" +
		"\t\ttype filter hook input priority -150; policy accept;\n" +
		"\t\tip saddr @v4 drop\n" +
		"\t\tip6 saddr @v6 drop\n" +
		"\t}\n" +
		"}\n"
}

func applyBans(v4, v6 []string) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("the nft command was not found, install the nftables package")
	}
	_, err := run(nftScript(v4, v6), "nft", "-f", "-")
	return err
}

func removeAllRules() {
	run("", "nft", "delete", "table", "inet", "banwarden")
}

// ---------------------------------------------------------------- service

func unitFile(exe string) string {
	exe = strings.ReplaceAll(exe, "%", "%%") // systemd replaces %h and the like
	return `[Unit]
Description=BanWarden brute force protection
Documentation=https://github.com/velixio/BanWarden
After=network.target nftables.service

[Service]
ExecStart="` + exe + `" run
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
`
}

func systemctl(args ...string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New(`systemd was not found. Start "banwarden run" as root from your own init system instead`)
	}
	_, err := run("", "systemctl", args...)
	return err
}

func installService() error {
	exe, dir, err := prepareInstall()
	if err != nil {
		return err
	}
	if err := os.WriteFile(unitPath, []byte(unitFile(exe)), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	fmt.Println("Service installed and started. It starts automatically at boot.")
	fmt.Println("Data folder:", dir)
	return nil
}

func uninstallService() error {
	if !isRoot() {
		return errNeedRoot
	}
	if _, err := os.Stat(unitPath); err == nil {
		systemctl("disable", "--now", unitName)
		if err := os.Remove(unitPath); err != nil {
			return err
		}
		systemctl("daemon-reload")
	}
	removeAllRules()
	fmt.Println("Service and firewall rules removed. config.xml, state.json and the log were kept in", dataDirPath)
	return nil
}

func startService() error {
	if err := systemctl("start", unitName); err != nil {
		return err
	}
	fmt.Println("Service started.")
	return nil
}

func stopService() error {
	if err := systemctl("stop", unitName); err != nil {
		return err
	}
	fmt.Println("Service stopped. Existing bans stay in the firewall.")
	return nil
}

func serviceState() string {
	if _, err := os.Stat(unitPath); err != nil {
		return "not installed"
	}
	out, _ := run("", "systemctl", "is-active", unitName)
	switch strings.TrimSpace(out) {
	case "active":
		return "RUNNING"
	case "inactive", "failed":
		return "STOPPED"
	case "":
		return "installed, state unknown"
	}
	return "changing state"
}

// restartSelf restarts the service from inside it: systemd is only asked,
// it then stops this process and starts the new program.
func restartSelf() error { return systemctl("restart", "--no-block", unitName) }
