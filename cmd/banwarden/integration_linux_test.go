package main

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// These tests change the real nftables rule set. They only run with
// BANWARDEN_INTEGRATION=1 and as root; CI runs them inside a fresh network
// namespace (unshare -n), so the firewall of the runner is not touched.

func TestNftablesSync(t *testing.T) {
	if os.Getenv("BANWARDEN_INTEGRATION") != "1" {
		t.Skip("set BANWARDEN_INTEGRATION=1 to run (needs root and nft)")
	}
	t.Setenv("PATH", realPath) // the other tests cannot reach the real nft
	t.Cleanup(removeAllRules)
	list := func() string {
		out, err := run("", "nft", "list", "table", "inet", "banwarden")
		if err != nil {
			return ""
		}
		return out
	}
	addrs := func(s ...string) []netip.Addr {
		var out []netip.Addr
		for _, a := range s {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}

	var fw firewall
	changed, err := fw.sync(addrs("203.0.113.7", "203.0.113.8", "2001:db8::7"), false)
	if err != nil || !changed {
		t.Fatalf("first sync: changed=%v err=%v", changed, err)
	}
	got := list()
	for _, want := range []string{"203.0.113.7", "203.0.113.8", "2001:db8::7", "ip saddr @v4 drop", "ip6 saddr @v6 drop", "hook input"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q missing in the table:\n%s", want, got)
		}
	}

	if changed, err := fw.sync(addrs("203.0.113.7", "203.0.113.8", "2001:db8::7"), false); err != nil || changed {
		t.Fatalf("same list again: changed=%v err=%v", changed, err)
	}

	// replacing the list must drop the old addresses; an empty set must be valid
	if _, err := fw.sync(addrs("203.0.113.9"), false); err != nil {
		t.Fatal(err)
	}
	got = list()
	if !strings.Contains(got, "203.0.113.9") || strings.Contains(got, "203.0.113.7") || strings.Contains(got, "2001:db8::7") {
		t.Fatalf("table after replace:\n%s", got)
	}
	if _, err := fw.sync(nil, false); err != nil {
		t.Fatalf("empty ban list: %v", err)
	}
	if got = list(); strings.Contains(got, "203.0.113.9") || !strings.Contains(got, "hook input") {
		t.Fatalf("table after emptying:\n%s", got)
	}

	// a table deleted by someone else is restored by a forced sync
	removeAllRules()
	if _, err := fw.sync(addrs("203.0.113.9"), true); err != nil || !strings.Contains(list(), "203.0.113.9") {
		t.Fatalf("forced sync did not restore the table: %v", err)
	}

	removeAllRules()
	if list() != "" {
		t.Fatal("table left after removeAllRules")
	}
}
