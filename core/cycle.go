package core

import (
	"net/netip"
	"strings"
	"time"
)

// maxOnlyNewSpan limits how far back a log is read for OnlyNew rules, for
// example after the computer was asleep for a long time.
const maxOnlyNewSpan = 24 * time.Hour

// LogSpans returns for every event log how far back it must be read in this
// cycle. lastSeen holds the newest event time already handled per log; a log
// that is not in lastSeen uses started (the service start time).
//
// Rules with OnlyNew need every event since the last one handled. The span
// therefore covers the real time since then plus one check interval as a
// margin, and never less than three check intervals. A cycle that took long
// (slow log, many events, sleep) can then not lose events.
func LogSpans(tasks []*Task, checkInterval int, lastSeen map[string]time.Time, started, now time.Time) map[string]time.Duration {
	interval := time.Duration(checkInterval) * time.Second
	spans := map[string]time.Duration{}
	for _, t := range tasks {
		if !t.Active {
			continue
		}
		for _, p := range t.EventPaths {
			w := time.Duration(t.EventAge) * time.Second
			if t.OnlyNew {
				since, ok := lastSeen[p]
				if !ok {
					since = started
				}
				w = now.Sub(since) + interval
				if w < 3*interval {
					w = 3 * interval
				}
				if w > maxOnlyNewSpan {
					w = maxOnlyNewSpan
				}
			}
			if w > spans[p] {
				spans[p] = w
			}
		}
	}
	return spans
}

// SelectEvents returns the events of one rule for this cycle: for OnlyNew
// rules the events newer than the last handled one, otherwise the events
// inside the rule's EventAge.
func SelectEvents(t *Task, events map[string][]Event, lastSeen map[string]time.Time, started, now time.Time) []Event {
	var mine []Event
	age := time.Duration(t.EventAge) * time.Second
	for _, p := range t.EventPaths {
		since, ok := lastSeen[p]
		if !ok {
			since = started
		}
		for _, ev := range events[p] {
			if t.OnlyNew {
				if !ev.Time.After(since) {
					continue
				}
			} else if now.Sub(ev.Time) > age {
				continue
			}
			mine = append(mine, ev)
		}
	}
	return mine
}

// UpdateLastSeen records the newest event time per log.
func UpdateLastSeen(lastSeen map[string]time.Time, events map[string][]Event) {
	for p, evs := range events {
		for _, ev := range evs {
			if ev.Time.After(lastSeen[p]) {
				lastSeen[p] = ev.Time
			}
		}
	}
}

// Request is one ban or unban command queued by the command line.
type Request struct {
	Action string // "ban" or "unban"
	IP     netip.Addr
}

// ParseRequests reads the lines of requests.txt ("ban 1.2.3.4"). Lines that
// cannot be understood are skipped. Addresses are unmapped (::ffff:1.2.3.4
// becomes 1.2.3.4) so that they match the whitelist and the ban list.
func ParseRequests(data string) []Request {
	var out []Request
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		action := strings.ToLower(f[0])
		if action != "ban" && action != "unban" {
			continue
		}
		ip, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		out = append(out, Request{Action: action, IP: ip.Unmap().WithZone("")})
	}
	return out
}

// DataDirName is the folder below %ProgramData% that is used when the folder
// of the exe cannot be written (for example inside an MSIX package).
const DataDirName = "BanWarden"

// ChooseDataDir decides where config.xml, state.json, the log and
// requests.txt live. The decision must not depend on who runs the command,
// so that the command line (any user) and the service (LocalSystem) agree:
//
//  1. Packaged (MSIX) or under a WindowsApps folder: %ProgramData%\BanWarden.
//  2. config.xml or state.json already next to the exe: next to the exe.
//  3. The exe folder is writable: next to the exe.
//  4. Otherwise %ProgramData%\BanWarden.
//
// shared reports whether the ProgramData folder was chosen. Windows paths
// are joined with a backslash so that this function is testable on any OS.
func ChooseDataDir(exeDir, programData string, packaged bool, hasData, writable func(dir string) bool) (dir string, shared bool) {
	sharedDir := ""
	if programData != "" {
		sharedDir = strings.TrimRight(programData, `\/`) + `\` + DataDirName
	}
	if sharedDir != "" && (packaged || UnderWindowsApps(exeDir)) {
		return sharedDir, true
	}
	if hasData(exeDir) || writable(exeDir) || sharedDir == "" {
		return exeDir, false
	}
	return sharedDir, true
}

// UnderWindowsApps reports whether a path is inside a WindowsApps folder
// (the MSIX install location or the execution alias folder).
func UnderWindowsApps(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(p+`\`, `\windowsapps\`)
}
