package main

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// attemptLog remembers the failed login attempts that the rules found, so
// that the web UI can show who is trying what, also before a ban. It is
// kept in memory only and starts empty after a restart.
type attemptLog struct {
	mu   sync.Mutex
	hits []attempt
	seen map[attempt]bool // a log is read again every check; count each event once
}

type attempt struct {
	Rule string
	IP   netip.Addr
	At   int64 // event time, Unix nanoseconds
}

const (
	attemptKeep = 24 * time.Hour
	attemptMax  = 50000
)

func newAttemptLog() *attemptLog { return &attemptLog{seen: map[attempt]bool{}} }

func (l *attemptLog) add(rule string, ip netip.Addr, at time.Time) {
	if l == nil {
		return
	}
	h := attempt{rule, ip, at.UnixNano()}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[h] {
		return
	}
	l.seen[h] = true
	l.hits = append(l.hits, h)
}

// prune drops attempts older than a day and keeps the newest attemptMax.
func (l *attemptLog) prune(now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	limit := now.Add(-attemptKeep).UnixNano()
	sort.SliceStable(l.hits, func(i, j int) bool { return l.hits[i].At < l.hits[j].At })
	first := sort.Search(len(l.hits), func(i int) bool { return l.hits[i].At >= limit })
	if extra := len(l.hits) - first - attemptMax; extra > 0 {
		first += extra
	}
	if first == 0 {
		return
	}
	for _, h := range l.hits[:first] {
		delete(l.seen, h)
	}
	l.hits = append([]attempt(nil), l.hits[first:]...)
}

// attemptGroup is all attempts of one address against one rule.
type attemptGroup struct {
	IP       string    `json:"ip"`
	Rule     string    `json:"rule"`
	Type     string    `json:"type"`
	Count    int       `json:"count"`    // in the last 24 hours
	LastHour int       `json:"lastHour"` // in the last hour
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	State    string    `json:"state"` // "banned", "whitelisted" or "watching", set by the caller
}

// since returns the times of the attempts of one rule per address, from
// the given time on.
func (l *attemptLog) since(rule string, from time.Time) map[netip.Addr][]time.Time {
	out := map[netip.Addr][]time.Time{}
	if l == nil {
		return out
	}
	limit := from.UnixNano()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, h := range l.hits {
		if h.Rule == rule && h.At >= limit {
			out[h.IP] = append(out[h.IP], time.Unix(0, h.At))
		}
	}
	return out
}

// timeline returns the attempts per minute for the last n minutes, oldest
// first. The last entry is the minute that is running now. An attempt that
// several rules of one type saw is counted once, like in groups.
func (l *attemptLog) timeline(now time.Time, n int) []int {
	out := make([]int, n)
	if l == nil {
		return out
	}
	type key struct {
		rule   string
		bucket int
	}
	perRule := map[key]int{}
	end := now.Unix() / 60
	l.mu.Lock()
	for _, h := range l.hits {
		if b := n - 1 - int(end-h.At/int64(time.Minute)); b >= 0 && b < n {
			perRule[key{h.Rule, b}]++
		}
	}
	l.mu.Unlock()
	perType := map[key]int{}
	for k, c := range perRule {
		if t := (key{attemptType(k.rule), k.bucket}); c > perType[t] {
			perType[t] = c
		}
	}
	for k, c := range perType {
		out[k.bucket] += c
	}
	return out
}

// groups returns the attempts per address and type, newest first, at most
// max. Several rules can see the same login attempt (Remote Desktop writes
// it to more than one log), so an address has one line per type, with the
// numbers of the rule that counted the most.
func (l *attemptLog) groups(now time.Time, max int) []attemptGroup {
	out := []attemptGroup{}
	if l == nil {
		return out
	}
	type key struct {
		rule string
		ip   netip.Addr
	}
	l.mu.Lock()
	byKey := map[key]*attemptGroup{}
	hour := now.Add(-time.Hour).UnixNano()
	for _, h := range l.hits {
		k := key{h.Rule, h.IP}
		g := byKey[k]
		t := time.Unix(0, h.At)
		if g == nil {
			g = &attemptGroup{IP: h.IP.String(), Rule: h.Rule, Type: attemptType(h.Rule), First: t, Last: t}
			byKey[k] = g
		}
		g.Count++
		if h.At >= hour {
			g.LastHour++
		}
		if t.Before(g.First) {
			g.First = t
		}
		if t.After(g.Last) {
			g.Last = t
		}
	}
	l.mu.Unlock()

	byType := map[key]*attemptGroup{} // key.rule holds the type here
	for _, g := range byKey {
		k := key{g.Type, netip.MustParseAddr(g.IP)}
		m := byType[k]
		if m == nil {
			byType[k] = g
			continue
		}
		if g.Count > m.Count || (g.Count == m.Count && g.Rule < m.Rule) {
			m.Rule, m.Count = g.Rule, g.Count
		}
		if g.LastHour > m.LastHour {
			m.LastHour = g.LastHour
		}
		if g.First.Before(m.First) {
			m.First = g.First
		}
		if g.Last.After(m.Last) {
			m.Last = g.Last
		}
	}
	for _, g := range byType {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].IP+out[i].Type < out[j].IP+out[j].Type
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// attemptType names what a rule protects, from the rule name.
func attemptType(rule string) string {
	r := strings.ToUpper(rule)
	for _, t := range []struct{ key, label string }{
		{"RDWEB", "Remote Desktop Web"},
		{"RDP", "Remote Desktop"},
		{"SMB", "File sharing (SMB)"},
		{"SSH", "SSH"},
		{"MSSQL", "SQL Server"},
		{"MARIADB", "MariaDB"},
		{"MYSQL", "MySQL"},
		{"SMTP", "Mail (SMTP)"},
		{"VPN", "VPN"},
		{"FTP", "FTP"},
	} {
		if strings.Contains(r, t.key) {
			return t.label
		}
	}
	return "Other"
}
