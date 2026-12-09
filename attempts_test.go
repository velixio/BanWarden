package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestAttemptLog(t *testing.T) {
	l := newAttemptLog()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	a, b := netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("203.0.113.6")
	for i := 0; i < 3; i++ { // the same events are read again at every check
		l.add("BlockRDPBrutersBySecurity4625", a, now.Add(-10*time.Second))
		l.add("BlockRDPBrutersBySecurity4625", a, now.Add(-20*time.Second))
		l.add("BlockRDPBrutersBySecurity4625", a, now.Add(-2*time.Hour))
		l.add("BlockSSHFailedLogins", a, now.Add(-30*time.Second))
		l.add("MariaDB", b, now.Add(-25*time.Hour))
		l.add("SomethingElse", b, now.Add(-time.Minute))
	}
	l.prune(now)
	g := l.groups(now, 10)
	if len(g) != 3 {
		t.Fatalf("want 3 groups (the 25 hour old one is dropped), got %+v", g)
	}
	if g[0].IP != "203.0.113.5" || g[0].Type != "Remote Desktop" || g[0].Count != 3 || g[0].LastHour != 2 {
		t.Fatalf("newest group: %+v", g[0])
	}
	if g[1].Type != "SSH" || g[1].Count != 1 || g[2].Type != "Other" {
		t.Fatalf("order or types: %+v", g)
	}
	if len(l.seen) != 5 || len(l.groups(now, 2)) != 2 {
		t.Fatalf("seen %d", len(l.seen))
	}
	for rule, want := range map[string]string{"BlockRDWEBBruteAttacksPOST": "Remote Desktop Web", "BlockSMBBruters": "File sharing (SMB)", "BlockMSSQLBruteforce": "SQL Server", "BlockVPNBrutersBySecurity6273": "VPN", "BlockSMTPAuthExchangeFrontend": "Mail (SMTP)"} {
		if got := attemptType(rule); got != want {
			t.Errorf("attemptType(%s) = %s, want %s", rule, got, want)
		}
	}
	var none *attemptLog
	none.add("x", a, now)
	none.prune(now)
	if len(none.groups(now, 5)) != 0 {
		t.Fatal("nil log")
	}
}
