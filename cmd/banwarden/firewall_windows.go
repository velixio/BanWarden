package main

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"banwarden/core"
)

// The ban list is written to Windows Firewall block rules through netsh.
// The list is split over several rules (BanWarden-001, -002, ...) because
// one rule and one command line cannot hold an unlimited number of addresses.
//
// netsh is started directly (CreateProcess, not through cmd.exe), so the
// 8191 character limit of cmd.exe does not apply, only the 32767 character
// limit of a command line. 400 IPv6 addresses need at most 400*40 = 16000
// characters. os/exec quotes an argument only if it contains a space, tab or
// quote; none of the arguments below do.

// rulePrefix is a variable only so that the integration test can use its own names.
var rulePrefix = "BanWarden-"

const (
	ruleChunkSize = 400
	// when cleaning up, stop after this many rule numbers in a row are missing
	ruleCleanupGap = 3
)

type firewall struct {
	applied []string // remoteip value of every rule as last written
}

func ruleName(i int) string { return fmt.Sprintf("%s%03d", rulePrefix, i+1) }

func netsh(args ...string) (string, error) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	if _, err := os.Stat(exe); err != nil {
		exe = "netsh"
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ruleExists reports whether at least one firewall rule has this name.
// "netsh advfirewall firewall show rule" exits with code 1 and prints the
// (translated) text "No rules match the specified criteria." when no rule
// matches; the exit code is used because the text depends on the language.
func ruleExists(name string) bool {
	_, err := netsh("advfirewall", "firewall", "show", "rule", "name="+name)
	return err == nil
}

func setRule(name, remoteIPs string) error {
	// Update in place if the rule exists, so there is no unprotected moment.
	// The existence is checked first instead of falling back to "add" after a
	// failed "set": a "set" that fails for another reason would otherwise
	// create a second rule with the same name.
	if ruleExists(name) {
		out, err := netsh("advfirewall", "firewall", "set", "rule", "name="+name,
			"new", "remoteip="+remoteIPs, "enable=yes")
		if err != nil {
			return fmt.Errorf("netsh set rule %s: %v: %s", name, err, out)
		}
		return nil
	}
	out, err := netsh("advfirewall", "firewall", "add", "rule", "name="+name,
		"dir=in", "action=block", "enable=yes", "profile=any",
		"description=Addresses_banned_by_BanWarden._Managed_automatically.",
		"remoteip="+remoteIPs)
	if err != nil {
		return fmt.Errorf("netsh add rule %s: %v: %s", name, err, out)
	}
	return nil
}

func deleteRule(name string) bool {
	_, err := netsh("advfirewall", "firewall", "delete", "rule", "name="+name)
	return err == nil
}

// sync makes the firewall rules match the ban list. With force it rewrites
// every rule even if nothing changed, which repairs rules edited by hand.
func (f *firewall) sync(ips []netip.Addr, force bool) (changed bool, err error) {
	want := core.Chunk(ips, ruleChunkSize)
	if !force && equalStrings(want, f.applied) {
		return false, nil
	}
	for i, remote := range want {
		if !force && i < len(f.applied) && f.applied[i] == remote {
			continue
		}
		if err := setRule(ruleName(i), remote); err != nil {
			f.applied = nil // unknown state, rewrite everything next time
			return true, err
		}
	}
	removeRulesFrom(len(want))
	f.applied = want
	return true, nil
}

// removeRulesFrom deletes the rules with index first and higher.
func removeRulesFrom(first int) {
	missing := 0
	for i := first; missing < ruleCleanupGap; i++ {
		if deleteRule(ruleName(i)) {
			missing = 0
		} else {
			missing++
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
