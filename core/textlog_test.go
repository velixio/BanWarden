package core

import (
	"testing"
	"time"
)

func TestParseLogLines(t *testing.T) {
	ev, ok := ParseJournalLine("1733750000.250000 host sshd[811]: Failed password for root from 203.0.113.5 port 1 ssh2")
	if !ok || ev.Time.Unix() != 1733750000 || ev.XML != "host sshd[811]: Failed password for root from 203.0.113.5 port 1 ssh2" {
		t.Fatalf("journal line: %v %+v", ok, ev)
	}
	if _, ok := ParseJournalLine("-- No entries --"); ok {
		t.Fatal("journal: a line without a time must be skipped")
	}

	ev, ok = ParseMacLogLine("2026-12-09 12:00:00.123456-0800  mac sshd[811]: Failed password for root from 203.0.113.5 port 1 ssh2")
	want := time.Date(2026, 12, 9, 20, 0, 0, 123456000, time.UTC)
	if !ok || !ev.Time.Equal(want) || ev.XML != "mac sshd[811]: Failed password for root from 203.0.113.5 port 1 ssh2" {
		t.Fatalf("mac line: %v %+v", ok, ev)
	}
	if _, ok := ParseMacLogLine("Timestamp                       (process)[PID]"); ok {
		t.Fatal("mac: the header line must be skipped")
	}

	now := time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	ev, ok = ParseSyslogLine("2026-12-31T23:59:00.5+00:00 host sshd[1]: x", now)
	if !ok || !ev.Time.Equal(time.Date(2026, 12, 31, 23, 59, 0, 500000000, time.UTC)) || ev.XML != "host sshd[1]: x" {
		t.Fatalf("rfc3339 line: %v %+v", ok, ev)
	}
	ev, ok = ParseSyslogLine("Dec 31 23:59:00 host sshd[1]: x", now)
	if !ok || !ev.Time.Equal(time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)) || ev.XML != "host sshd[1]: x" {
		t.Fatalf("classic line across new year: %v %+v", ok, ev)
	}
	ev, ok = ParseSyslogLine("Jan  1 00:04:00 host sshd[1]: x", now)
	if !ok || !ev.Time.Equal(time.Date(2027, 1, 1, 0, 4, 0, 0, time.UTC)) {
		t.Fatalf("classic line: %v %+v", ok, ev)
	}

	text := "100.0 a\n200.0 b\ngarbage\n300.0 c\n400.0 d\n"
	got := ParseLogLines(text, time.Unix(150, 0), 2, ParseJournalLine)
	if len(got) != 2 || got[0].XML != "c" || got[1].XML != "d" {
		t.Fatalf("ParseLogLines: %+v", got)
	}
}
