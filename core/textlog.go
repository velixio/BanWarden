package core

import (
	"strconv"
	"strings"
	"time"
)

// The functions in this file turn one line of a Linux or macOS log into an
// Event. Event.XML then holds the plain log line (the name comes from the
// Windows event log, where it holds XML).

// ParseJournalLine parses a line of "journalctl -o short-unix":
// "1733750000.123456 host sshd[811]: message".
func ParseJournalLine(line string) (Event, bool) {
	stamp, rest, ok := strings.Cut(line, " ")
	if !ok {
		return Event{}, false
	}
	sec, err := strconv.ParseFloat(stamp, 64)
	if err != nil || sec <= 0 {
		return Event{}, false
	}
	whole := int64(sec)
	return Event{Time: time.Unix(whole, int64((sec-float64(whole))*1e9)), XML: rest}, true
}

// ParseMacLogLine parses a line of "log show --style syslog":
// "2026-12-09 12:00:00.123456-0800  host sshd[811]: message".
func ParseMacLogLine(line string) (Event, bool) {
	const layout = "2006-01-02 15:04:05.000000-0700"
	if len(line) <= len(layout) {
		return Event{}, false
	}
	t, err := time.Parse(layout, line[:len(layout)])
	if err != nil {
		return Event{}, false
	}
	return Event{Time: t, XML: strings.TrimLeft(line[len(layout):], " ")}, true
}

// ParseSyslogLine parses a line of a text log file. Two time formats are
// understood: RFC 3339 ("2026-12-09T12:00:00.123456+01:00 host ...") and the
// classic one without a year ("Dec  9 12:00:00 host ..."), which is read as
// local time in the year that puts it closest before now.
func ParseSyslogLine(line string, now time.Time) (Event, bool) {
	if stamp, rest, ok := strings.Cut(line, " "); ok && len(stamp) >= 19 && stamp[10] == 'T' {
		if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			return Event{Time: t, XML: rest}, true
		}
	}
	const layout = "Jan _2 15:04:05"
	if len(line) <= len(layout) {
		return Event{}, false
	}
	t, err := time.ParseInLocation(layout, line[:len(layout)], now.Location())
	if err != nil {
		return Event{}, false
	}
	t = t.AddDate(now.Year(), 0, 0)
	if t.After(now.Add(24 * time.Hour)) { // a December line read in January
		t = t.AddDate(-1, 0, 0)
	}
	return Event{Time: t, XML: strings.TrimLeft(line[len(layout):], " ")}, true
}

// ParseLogLines parses every line with parse, drops events older than
// since and keeps at most limit events (the newest).
func ParseLogLines(text string, since time.Time, limit int, parse func(string) (Event, bool)) []Event {
	var out []Event
	for _, line := range strings.Split(text, "\n") {
		ev, ok := parse(strings.TrimRight(line, "\r"))
		if !ok || ev.Time.Before(since) {
			continue
		}
		out = append(out, ev)
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}
