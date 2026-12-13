package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"banwarden/core"

	"golang.org/x/sys/unix"
)

// macOS: logs from the unified log, bans in pf, service in launchd.

// the requests that read and set the terminal mode (term_unix.go)
const (
	ioctlGetTermios = unix.TIOCGETA
	ioctlSetTermios = unix.TIOCSETA
)

const (
	dataDirPath = "/Library/Application Support/BanWarden"
	daemonLabel = "com.banwarden.daemon"
	plistPath   = "/Library/LaunchDaemons/" + daemonLabel + ".plist"

	// The default /etc/pf.conf of macOS evaluates every anchor below
	// "com.apple", so no change to pf.conf is needed.
	pfAnchor = "com.apple/banwarden"

	platformUsage = `Rules and the whitelist are in config.xml in
/Library/Application Support/BanWarden, which is reloaded automatically
when you save it. Activity is written to banwarden.log in the same folder.
Bans are kept in the pf anchor "com.apple/banwarden".
`
)

// readSystemLog returns the unified log lines of one program (for example sshd).
func readSystemLog(program string, since time.Time, limit int) ([]core.Event, error) {
	if strings.ContainsAny(program, `"\`) {
		return nil, fmt.Errorf("EventPath %q is not a program name", program)
	}
	out, err := run("", "/usr/bin/log", "show", "--style", "syslog", "--info",
		"--start", since.Format("2006-01-02 15:04:05"),
		"--predicate", `process == "`+program+`"`)
	if err != nil {
		return nil, err
	}
	return core.ParseLogLines(out, since, limit, core.ParseMacLogLine), nil
}

func pfctl(args ...string) (string, error) {
	return run("", "/sbin/pfctl", args...)
}

func applyBans(v4, v6 []string) error {
	table := filepath.Join(dataDirPath, "pf-banned.txt")
	rules := filepath.Join(dataDirPath, "pf-rules.conf")
	list := strings.Join(append(append([]string{}, v4...), v6...), "\n") + "\n"
	if err := os.WriteFile(table, []byte(list), 0o644); err != nil {
		return err
	}
	conf := "table <banwarden> persist file \"" + table + "\"\n" +
		"block drop in quick from <banwarden>\n"
	if err := os.WriteFile(rules, []byte(conf), 0o644); err != nil {
		return err
	}
	if _, err := pfctl("-q", "-a", pfAnchor, "-f", rules); err != nil {
		return err
	}
	// pf is off by default on macOS; rules in a disabled pf block nothing
	if info, _ := pfctl("-s", "info"); !strings.Contains(info, "Status: Enabled") {
		if _, err := pfctl("-q", "-e"); err != nil {
			return fmt.Errorf("cannot enable the pf firewall: %w", err)
		}
	}
	return nil
}

// removeAllRules empties the anchor. pf itself stays enabled, because
// other software may rely on it by now.
func removeAllRules() {
	pfctl("-q", "-a", pfAnchor, "-F", "all")
}

// ---------------------------------------------------------------- service

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func plist(exe string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + daemonLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlEscape(exe) + `</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>60</integer>
</dict>
</plist>
`
}

func launchctl(args ...string) (string, error) {
	return run("", "/bin/launchctl", args...)
}

func loaded() bool {
	_, err := launchctl("print", "system/"+daemonLabel)
	return err == nil
}

func installService() error {
	exe, dir, err := prepareInstall()
	if err != nil {
		return err
	}
	if err := os.WriteFile(plistPath, []byte(plist(exe)), 0o644); err != nil {
		return err
	}
	if loaded() {
		launchctl("bootout", "system/"+daemonLabel)
	}
	if _, err := launchctl("bootstrap", "system", plistPath); err != nil {
		return fmt.Errorf("service installed but could not be started: %w", err)
	}
	fmt.Println("Service installed and started. It starts automatically at boot.")
	fmt.Println("Data folder:", dir)
	return nil
}

func uninstallService() error {
	if !isRoot() {
		return errNeedRoot
	}
	if loaded() {
		launchctl("bootout", "system/"+daemonLabel)
	}
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	removeAllRules()
	fmt.Println("Service and firewall rules removed. config.xml, state.json and the log were kept in", dataDirPath)
	return nil
}

func startService() error {
	if _, err := os.Stat(plistPath); err != nil {
		return fmt.Errorf("the service is not installed (%w)", err)
	}
	if !loaded() {
		if _, err := launchctl("bootstrap", "system", plistPath); err != nil {
			return err
		}
	}
	fmt.Println("Service started.")
	return nil
}

func stopService() error {
	if loaded() {
		if _, err := launchctl("bootout", "system/"+daemonLabel); err != nil {
			return err
		}
	}
	fmt.Println("Service stopped until the next boot or \"banwarden start\". Existing bans stay in the firewall.")
	return nil
}

func serviceState() string {
	if _, err := os.Stat(plistPath); err != nil {
		return "not installed"
	}
	out, err := launchctl("print", "system/"+daemonLabel)
	switch {
	case err != nil:
		return "STOPPED"
	case strings.Contains(out, "state = running"):
		return "RUNNING"
	}
	return "installed, not running"
}

// restartSelf restarts the service from inside it.
func restartSelf() error {
	_, err := launchctl("kickstart", "-k", "system/"+daemonLabel)
	return err
}
