package core

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Event is one Windows event log record.
type Event struct {
	Time time.Time
	XML  string
}

// TempBan is a ban that is lifted automatically.
type TempBan struct {
	Until time.Time `json:"until"`
	Rule  string    `json:"rule"`
}

// PermaBan is a ban that stays until someone removes it.
type PermaBan struct {
	Since  time.Time `json:"since"`
	Reason string    `json:"reason"`
}

// State is everything that survives a restart. It is stored as state.json.
type State struct {
	Temp    map[netip.Addr]TempBan  `json:"temporary_bans"`
	Perma   map[netip.Addr]PermaBan `json:"permanent_bans"`
	Strikes map[netip.Addr]int      `json:"strikes"`
	// StrikeTimes holds per address when the temporary ban of its last strike
	// ends, or when it was really lifted if that was later; StrikeExpiry
	// counts from there. It is kept apart from Strikes so that older versions
	// can still read the file. A strike without a time comes from such a
	// version.
	StrikeTimes map[netip.Addr]time.Time `json:"strike_times"`
	Forgotten   map[netip.Addr]time.Time `json:"forgotten"`
	// ConfigBans remembers which config.xml Banlist entries were already
	// imported, so that an unban is not undone by the next config reload.
	ConfigBans map[netip.Addr]bool `json:"config_bans_imported"`
}

func newState() *State {
	return &State{
		Temp:        map[netip.Addr]TempBan{},
		Perma:       map[netip.Addr]PermaBan{},
		Strikes:     map[netip.Addr]int{},
		StrikeTimes: map[netip.Addr]time.Time{},
		Forgotten:   map[netip.Addr]time.Time{},
		ConfigBans:  map[netip.Addr]bool{},
	}
}

// Engine keeps the ban lists and decides who gets banned.
type Engine struct {
	State     *State
	Whitelist *Whitelist
	// StrikeExpiry is the time after the end of the last temporary ban at
	// which the strikes of an address are forgotten, 0 = never.
	StrikeExpiry time.Duration
	Logf         func(format string, args ...any)
	dirty        bool
}

// NewEngine creates an engine with an empty state.
func NewEngine(wl *Whitelist, logf func(string, ...any)) *Engine {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Engine{State: newState(), Whitelist: wl, Logf: logf}
}

// LoadState reads state.json. A missing file is not an error.
func (e *Engine) LoadState(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	s := newState()
	if err := json.Unmarshal(data, s); err != nil {
		return err
	}
	// maps are nil when the key was missing in the file
	fresh := newState()
	if s.Temp == nil {
		s.Temp = fresh.Temp
	}
	if s.Perma == nil {
		s.Perma = fresh.Perma
	}
	if s.Strikes == nil {
		s.Strikes = fresh.Strikes
	}
	if s.StrikeTimes == nil {
		s.StrikeTimes = fresh.StrikeTimes
	}
	if s.Forgotten == nil {
		s.Forgotten = fresh.Forgotten
	}
	if s.ConfigBans == nil {
		s.ConfigBans = fresh.ConfigBans
	}
	if s.plainAddrs() {
		e.dirty = true
	}
	e.State = s
	return nil
}

// plainAddr returns the address as it is used for bans: without a zone
// (fe80::1%eth0), which no firewall rule can hold, and IPv4 as IPv4.
func plainAddr(ip netip.Addr) netip.Addr { return ip.Unmap().WithZone("") }

// plainAddrs replaces addresses that an older version stored in another form
// and reports whether there were any. When the plain address is in the state
// as well, the two are merged: the later end and the higher strike count win,
// a permanent ban keeps its first date, and a permanent ban replaces a
// temporary one together with the strikes.
func (s *State) plainAddrs() bool {
	changed := map[netip.Addr]bool{}
	later := func(a, b time.Time) time.Time {
		if b.After(a) {
			return b
		}
		return a
	}
	mergePlain(s.Temp, changed, func(a, b TempBan) TempBan {
		if b.Until.After(a.Until) {
			return b
		}
		return a
	})
	mergePlain(s.Perma, changed, func(a, b PermaBan) PermaBan {
		if b.Since.Before(a.Since) {
			return b
		}
		return a
	})
	mergePlain(s.Strikes, changed, func(a, b int) int { return max(a, b) })
	mergePlain(s.StrikeTimes, changed, later)
	mergePlain(s.Forgotten, changed, later)
	mergePlain(s.ConfigBans, changed, func(a, b bool) bool { return a || b })
	for ip := range changed {
		if _, ok := s.Perma[ip]; ok {
			delete(s.Temp, ip)
			delete(s.Strikes, ip)
			delete(s.StrikeTimes, ip)
		}
	}
	return len(changed) > 0
}

// mergePlain gives every entry of m its plain address and notes in changed
// which ones were moved. On a tie the entry that sorts first stays.
func mergePlain[V any](m map[netip.Addr]V, changed map[netip.Addr]bool, merge func(a, b V) V) {
	var move []netip.Addr
	for ip := range m {
		if ip != plainAddr(ip) {
			move = append(move, ip)
		}
	}
	sort.Slice(move, func(i, j int) bool { return move[i].Less(move[j]) })
	for _, ip := range move {
		plain, v := plainAddr(ip), m[ip]
		delete(m, ip)
		if old, ok := m[plain]; ok {
			v = merge(old, v)
		}
		m[plain] = v
		changed[plain] = true
	}
}

// SaveState writes state.json if something changed since the last save.
func (e *Engine) SaveState(path string) error {
	if !e.dirty {
		return nil
	}
	data, err := json.MarshalIndent(e.State, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	e.dirty = false
	return nil
}

// ImportConfigBans adds the Banlist of config.xml to the permanent bans, once per address.
func (e *Engine) ImportConfigBans(ips []netip.Addr, now time.Time) {
	for _, ip := range ips {
		ip = plainAddr(ip)
		if e.State.ConfigBans[ip] {
			continue
		}
		e.State.ConfigBans[ip] = true
		e.dirty = true
		if _, ok := e.State.Perma[ip]; !ok {
			e.State.Perma[ip] = PermaBan{Since: now, Reason: "config.xml"}
			e.forgetStrikes(ip)
		}
	}
}

// Process feeds the events of one rule into the engine. The events must
// already be limited to the time window of the rule.
func (e *Engine) Process(t *Task, events []Event, now time.Time) {
	hits := map[netip.Addr][]time.Time{}
	for _, ev := range events {
		if ip, ok := t.ExtractIP(ev.XML); ok {
			hits[ip] = append(hits[ip], ev.Time)
		}
	}
	e.decide(t, hits, t.TriggerCount, "", now)
}

// ProcessSlow applies the slow limit of a rule. hits holds the times of the
// matches per address inside the last SlowEventAge seconds.
func (e *Engine) ProcessSlow(t *Task, hits map[netip.Addr][]time.Time, now time.Time) {
	if t.SlowTriggerCount <= 0 {
		return
	}
	e.decide(t, hits, t.SlowTriggerCount, fmt.Sprintf(" in %d min, slow attack", (t.SlowEventAge+59)/60), now)
}

// decide bans every address that has at least trigger hits.
func (e *Engine) decide(t *Task, hits map[netip.Addr][]time.Time, trigger int, note string, now time.Time) {
	for ip, times := range hits {
		if len(times) < trigger {
			continue
		}
		n := len(times)
		if forgotAt, ok := e.State.Forgotten[ip]; ok {
			n = 0 // manually unbanned: only later events count
			for _, at := range times {
				if at.After(forgotAt) {
					n++
				}
			}
			if n < trigger {
				continue
			}
		}
		if e.Whitelist.Contains(ip) {
			continue
		}
		if _, ok := e.State.Perma[ip]; ok {
			continue
		}
		if _, ok := e.State.Temp[ip]; ok {
			continue
		}
		// Expire runs after the rules, and not at all while the service is
		// stopped, so old strikes can still be here
		e.expireStrikes(ip, now)
		e.State.Strikes[ip]++
		strikes := e.State.Strikes[ip]
		e.dirty = true
		if t.PermaBanCount >= 0 && strikes >= t.PermaBanCount {
			e.State.Perma[ip] = PermaBan{Since: now, Reason: t.Name}
			e.forgetStrikes(ip)
			e.Logf("BAN permanent %s (rule %s, %d hits%s, strike %d)", ip, t.Name, n, note, strikes)
			continue
		}
		until := now.Add(time.Duration(t.LockTime) * time.Second)
		e.State.Temp[ip] = TempBan{Until: until, Rule: t.Name}
		e.State.StrikeTimes[ip] = until.Round(0) // wall clock, also right after a sleep
		e.Logf("BAN temporary %s until %s (rule %s, %d hits%s, strike %d)",
			ip, until.Format("15:04:05"), t.Name, n, note, strikes)
	}
}

// forgetStrikes removes everything that is stored about the strikes of an address.
func (e *Engine) forgetStrikes(ip netip.Addr) {
	delete(e.State.Strikes, ip)
	delete(e.State.StrikeTimes, ip)
}

// expireStrikes forgets the strikes of an address when its last temporary ban
// ended at least StrikeExpiry ago. While a ban runs it does nothing.
func (e *Engine) expireStrikes(ip netip.Addr, now time.Time) {
	if e.StrikeExpiry <= 0 || e.State.Strikes[ip] == 0 {
		return
	}
	if _, banned := e.State.Temp[ip]; banned {
		return
	}
	last, ok := e.State.StrikeTimes[ip]
	if !ok {
		// written by an older version, and the end of the last ban is not
		// known any more: the time starts now
		e.State.StrikeTimes[ip] = now.Round(0)
		e.dirty = true
		return
	}
	if now.Before(last.Add(e.StrikeExpiry)) {
		return
	}
	e.forgetStrikes(ip)
	e.dirty = true
	e.Logf("strikes of %s forgotten (no new ban for %d days after the last one ended)", ip, int(e.StrikeExpiry/(24*time.Hour)))
}

// Expire lifts temporary bans that ran out and forgets old strikes.
func (e *Engine) Expire(now time.Time) {
	for ip, b := range e.State.Temp {
		if !now.Before(b.Until) {
			delete(e.State.Temp, ip)
			// The ban can end late: the firewall keeps it while the service
			// is stopped or the computer sleeps. Its strikes must not expire
			// together with it. Compared and stored as wall clock time.
			if lifted := now.Round(0); e.State.Strikes[ip] > 0 && lifted.After(e.State.StrikeTimes[ip]) {
				e.State.StrikeTimes[ip] = lifted
			}
			e.dirty = true
			e.Logf("UNBAN %s (temporary ban expired)", ip)
		}
	}
	for ip := range e.State.Strikes {
		e.expireStrikes(ip, now)
	}
	for ip := range e.State.StrikeTimes {
		if _, ok := e.State.Strikes[ip]; !ok {
			delete(e.State.StrikeTimes, ip)
			e.dirty = true
		}
	}
	for ip, at := range e.State.Forgotten {
		if now.Sub(at) > time.Hour {
			delete(e.State.Forgotten, ip)
			e.dirty = true
		}
	}
}

// Ban adds a permanent ban by hand.
func (e *Engine) Ban(ip netip.Addr, now time.Time) {
	ip = plainAddr(ip)
	delete(e.State.Temp, ip)
	e.forgetStrikes(ip) // only an unban ends the ban, and that clears them too
	e.State.Perma[ip] = PermaBan{Since: now, Reason: "manual"}
	e.dirty = true
	e.Logf("BAN permanent %s (manual)", ip)
}

// Unban removes every ban of the address and ignores its past events.
func (e *Engine) Unban(ip netip.Addr, now time.Time) {
	ip = plainAddr(ip)
	delete(e.State.Temp, ip)
	delete(e.State.Perma, ip)
	e.forgetStrikes(ip)
	e.State.Forgotten[ip] = now
	e.dirty = true
	e.Logf("UNBAN %s (manual)", ip)
}

// BanList returns every address that must be blocked right now, sorted.
func (e *Engine) BanList() []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(ip netip.Addr) {
		if seen[ip] || e.Whitelist.Contains(ip) || ip.IsUnspecified() || ip.IsLoopback() {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	for ip := range e.State.Temp {
		add(ip)
	}
	for ip := range e.State.Perma {
		add(ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// Chunk splits the ban list into comma separated strings of at most size
// addresses. One Windows firewall rule cannot hold an unlimited list.
func Chunk(ips []netip.Addr, size int) []string {
	var out []string
	for len(ips) > 0 {
		n := size
		if len(ips) < n {
			n = len(ips)
		}
		parts := make([]string, n)
		for i, ip := range ips[:n] {
			parts[i] = ip.String()
		}
		out = append(out, strings.Join(parts, ","))
		ips = ips[n:]
	}
	return out
}

// MaxInWindow returns the highest number of timestamps that fall into any
// window of the given length. It is used by the scan report.
func MaxInWindow(times []time.Time, window time.Duration) int {
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	best, lo := 0, 0
	for hi := range times {
		for times[hi].Sub(times[lo]) > window {
			lo++
		}
		if hi-lo+1 > best {
			best = hi - lo + 1
		}
	}
	return best
}

var systemTimeRe = regexp.MustCompile(`SystemTime=['"]([^'"]+)['"]`)

// EventTime extracts the creation time from an event XML.
func EventTime(eventXML string) (time.Time, bool) {
	m := systemTimeRe.FindStringSubmatch(eventXML)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, m[1])
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
