// Package core holds the platform independent logic: configuration,
// rule matching and ban bookkeeping. It is testable on any OS.
package core

import (
	_ "embed"
	"encoding/xml"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultConfigXML is the rule set shipped with EvlWatcher 2.1.62 (MIT licence).
//
//go:embed config.xml
var DefaultConfigXML []byte

// UnixConfigXML is the default rule set for Linux and macOS (SSH).
//
//go:embed config_unix.xml
var UnixConfigXML []byte

// DefaultWebPort is used when config.xml has no <WebPort>. Old config
// files therefore get the web UI too; <WebPort>0</WebPort> turns it off.
const DefaultWebPort = 7878

// DefaultServerChanges is used when config.xml has no <ServerChanges>: a
// server that this machine joined may add bans, but not lift them.
const DefaultServerChanges = "ban"

// Defaults of the slow limit, used when config.xml does not set them, so
// that config files written by older versions get the slow limit too.
const (
	DefaultSlowTriggerCount = 10
	DefaultSlowEventAge     = 3600
)

// maxStrikeExpiryDays keeps the setting far below what a time.Duration holds.
const maxStrikeExpiryDays = 36500

// Task is one detection rule: which logs to read and how to find an attacker IP.
type Task struct {
	Name          string
	Active        bool
	LockTime      int // seconds a temporary ban lasts
	OnlyNew       bool
	EventAge      int // seconds of history that are inspected
	TriggerCount  int // matches inside EventAge that cause a ban
	PermaBanCount int // temporary bans until the ban is permanent, negative = never
	// The slow limit catches attacks that stay below TriggerCount on
	// purpose: SlowTriggerCount matches inside SlowEventAge seconds also
	// cause a ban. 0 = off.
	SlowTriggerCount int
	SlowEventAge     int
	EventPaths       []string
	Boosters         []string
	Regex            *regexp.Regexp
}

// Config is the parsed config.xml.
type Config struct {
	LogLevel      string
	CheckInterval int // seconds between scans
	WebPort       int // port of the web UI on 127.0.0.1, 0 = off
	// StrikeExpiry is the time after the end of the last temporary ban at
	// which the strikes of an address are forgotten (<StrikeExpiryDays>),
	// 0 = never.
	StrikeExpiry time.Duration
	// Remote viewing: the web UI over HTTPS for other computers, behind a
	// link made with "banwarden link". Off unless RemotePort is set.
	RemotePort         int
	RemoteAllow        *Whitelist // nil = every address may try
	RemoteAllowEntries []string
	RemoteChanges      bool // false = remote sessions can only look
	// RemoteProxy: a reverse proxy (nginx) stands in front of the remote
	// port. Only the proxy can connect then, and the visitor's address is
	// taken from the X-Real-IP header of the proxy. With "true" the proxy
	// is on this computer and the port listens on 127.0.0.1 only. With
	// addresses in RemoteProxyFrom the proxy is another computer: the port
	// listens everywhere but answers only those addresses.
	RemoteProxy      bool
	RemoteProxyFrom  []netip.Addr
	Whitelist        *Whitelist
	WhitelistEntries []string     // the whitelist as written in config.xml
	Banlist          []netip.Addr // permanent bans listed in config.xml
	Tasks            []*Task
	Warnings         []string          // rules that were skipped, with the reason
	EnvSet           map[string]string // Global settings taken from the .env file

	// The central server: other machines connect out to this one (see
	// fleet.go in package main). 0 = this machine is no server.
	ServerPort int
	// ServerAddress is the name or address under which other machines reach
	// this server, for the join command. Empty = guess.
	ServerAddress string
	// UpdateURL is the https address of a release folder for "banwarden update".
	UpdateURL string
	// What a server that this machine joined may do here: "none" (only
	// look), "ban" (add bans) or "all" (also unban and change the whitelist).
	ServerChanges string
	// DevMode lets a server's web UI work without the admin login, for
	// development only. It has no effect once an admin login exists.
	DevMode bool
}

type xmlConfig struct {
	Global struct {
		LogLevel      string `xml:"LogLevel"`
		CheckInterval string `xml:"CheckInterval"`
		WebPort       string `xml:"WebPort"`
		SlowTrigger   string `xml:"SlowTriggerCount"`
		SlowEventAge  string `xml:"SlowEventAge"`
		StrikeExpiry  string `xml:"StrikeExpiryDays"`
		RemotePort    string `xml:"RemotePort"`
		RemoteAllow   string `xml:"RemoteAllow"`
		RemoteChanges string `xml:"RemoteChanges"`
		RemoteProxy   string `xml:"RemoteProxy"`
		ServerPort    string `xml:"ServerPort"`
		ServerAddress string `xml:"ServerAddress"`
		UpdateURL     string `xml:"UpdateURL"`
		ServerChanges string `xml:"ServerChanges"`
		DevMode       string `xml:"DevMode"`
		WhiteList     string `xml:"WhiteList"`
		Banlist       string `xml:"Banlist"`
	} `xml:"Global"`
	Tasks []xmlTask `xml:"Tasks>Task"`
}

type xmlTask struct {
	Name          string   `xml:"Name,attr"`
	Active        string   `xml:"Active,attr"`
	LockTime      string   `xml:"LockTime"`
	OnlyNew       string   `xml:"OnlyNew"`
	EventAge      string   `xml:"EventAge"`
	TriggerCount  string   `xml:"TriggerCount"`
	PermaBanCount string   `xml:"PermaBanCount"`
	SlowTrigger   string   `xml:"SlowTriggerCount"`
	EventPath     string   `xml:"EventPath"`
	Boosters      []string `xml:"RegexBoosters>Booster"`
	Regex         string   `xml:"Regex"`
}

// ParseConfig parses config.xml content. A broken rule does not fail the
// whole file: it is skipped and reported in Config.Warnings.
func ParseConfig(data []byte) (*Config, error) {
	data = []byte(strings.TrimPrefix(string(data), "\ufeff"))
	var x xmlConfig
	if err := xml.Unmarshal(data, &x); err != nil {
		return nil, fmt.Errorf("config.xml is not valid XML: %w", err)
	}

	c := &Config{
		LogLevel:      strings.TrimSpace(x.Global.LogLevel),
		CheckInterval: atoiDefault(x.Global.CheckInterval, 30),
		WebPort:       atoiDefault(x.Global.WebPort, DefaultWebPort),
	}
	if c.WebPort < 0 || c.WebPort > 65535 {
		c.Warnings = append(c.Warnings, "WebPort is not a port number, the web UI is off")
		c.WebPort = 0
	}
	if c.CheckInterval < 5 {
		c.CheckInterval = 5
	}
	if s := strings.TrimSpace(x.Global.StrikeExpiry); s != "" {
		days, err := strconv.Atoi(s)
		if err != nil || days < 0 || days > maxStrikeExpiryDays {
			c.Warnings = append(c.Warnings, fmt.Sprintf("StrikeExpiryDays must be a whole number of days between 0 and %d, strikes never expire", maxStrikeExpiryDays))
			days = 0
		}
		c.StrikeExpiry = time.Duration(days) * 24 * time.Hour
	}

	c.RemotePort = atoiDefault(x.Global.RemotePort, 0)
	if c.RemotePort < 0 || c.RemotePort > 65535 || (c.RemotePort != 0 && c.RemotePort == c.WebPort) {
		c.Warnings = append(c.Warnings, "RemotePort must be a free port number that is not the WebPort, remote viewing is off")
		c.RemotePort = 0
	}
	c.RemoteChanges = strings.EqualFold(strings.TrimSpace(x.Global.RemoteChanges), "true")
	switch v := strings.ToLower(strings.TrimSpace(x.Global.RemoteProxy)); v {
	case "", "false":
	case "true":
		c.RemoteProxy = true
	default:
		for _, s := range strings.Split(v, ";") {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			ip, err := netip.ParseAddr(s)
			if err != nil {
				// a typing mistake must not leave the port open for everybody
				c.Warnings = append(c.Warnings, "RemoteProxy: "+s+" is not an IP address, remote viewing is off")
				c.RemotePort = 0
				break
			}
			c.RemoteProxyFrom = append(c.RemoteProxyFrom, ip.Unmap().WithZone(""))
		}
		c.RemoteProxy = len(c.RemoteProxyFrom) > 0
	}
	for _, p := range strings.Split(x.Global.RemoteAllow, ";") {
		if p = strings.TrimSpace(p); p != "" {
			c.RemoteAllowEntries = append(c.RemoteAllowEntries, p)
		}
	}
	if len(c.RemoteAllowEntries) > 0 {
		allow, bad := NewWhitelist(c.RemoteAllowEntries)
		for _, b := range bad {
			// a typing mistake must not open the port for everybody
			c.Warnings = append(c.Warnings, "RemoteAllow entry ignored: "+b)
		}
		c.RemoteAllow = allow
	}

	if u := strings.TrimSpace(x.Global.UpdateURL); u != "" {
		if strings.HasPrefix(u, "https://") && !strings.ContainsAny(u, " \t\"'<>") {
			c.UpdateURL = u
		} else {
			c.Warnings = append(c.Warnings, "UpdateURL must be an https:// address, it is ignored")
		}
	}
	c.ServerPort = atoiDefault(x.Global.ServerPort, 0)
	if a := strings.TrimSpace(x.Global.ServerAddress); a != "" {
		if ServerAddressOK(a) {
			c.ServerAddress = a
		} else {
			c.Warnings = append(c.Warnings, "ServerAddress must be a name or an address, or https://name of a reverse proxy; it is ignored")
		}
	}
	if c.ServerPort < 0 || c.ServerPort > 65535 || (c.ServerPort != 0 && (c.ServerPort == c.WebPort || c.ServerPort == c.RemotePort)) {
		c.Warnings = append(c.Warnings, "ServerPort must be a free port number that is not the WebPort or the RemotePort, the server is off")
		c.ServerPort = 0
	}
	switch v := strings.ToLower(strings.TrimSpace(x.Global.ServerChanges)); v {
	case "":
		c.ServerChanges = DefaultServerChanges
	case "none", "ban", "all":
		c.ServerChanges = v
	default:
		// a typing mistake must not give the server more rights
		c.Warnings = append(c.Warnings, "ServerChanges must be none, ban or all; the server can only look")
		c.ServerChanges = "none"
	}

	c.DevMode = strings.EqualFold(strings.TrimSpace(x.Global.DevMode), "true")

	var patterns []string
	for _, p := range strings.Split(x.Global.WhiteList, ";") {
		if p = strings.TrimSpace(p); p != "" {
			patterns = append(patterns, p)
		}
	}
	wl, bad := NewWhitelist(patterns)
	c.WhitelistEntries = append([]string{}, patterns...)
	c.Whitelist = wl
	for _, b := range bad {
		c.Warnings = append(c.Warnings, "whitelist entry ignored: "+b)
	}

	for _, s := range strings.Split(x.Global.Banlist, ";") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			c.Warnings = append(c.Warnings, "ban list entry ignored: "+s)
			continue
		}
		c.Banlist = append(c.Banlist, plainAddr(ip))
	}

	slowCount := atoiDefault(x.Global.SlowTrigger, DefaultSlowTriggerCount)
	slowAge := atoiDefault(x.Global.SlowEventAge, DefaultSlowEventAge)
	if slowAge < 1 || slowAge > 86400 {
		c.Warnings = append(c.Warnings, "SlowEventAge must be between 1 and 86400 seconds, the default is used")
		slowAge = DefaultSlowEventAge
	}

	for _, xt := range x.Tasks {
		t, err := xt.toTask()
		if err != nil {
			c.Warnings = append(c.Warnings, fmt.Sprintf("rule %q skipped: %v", xt.Name, err))
			continue
		}
		t.SlowEventAge = slowAge
		switch {
		case strings.TrimSpace(xt.SlowTrigger) != "":
			t.SlowTriggerCount = atoiDefault(xt.SlowTrigger, slowCount)
		case strings.Contains(t.Name, "RdpCore131"):
			// These default rules count every Remote Desktop connection,
			// also the successful ones. Over a whole hour that would ban
			// people who simply work on the server.
			t.SlowTriggerCount = 0
		default:
			t.SlowTriggerCount = slowCount
		}
		if t.SlowTriggerCount < 0 {
			t.SlowTriggerCount = 0
		}
		c.Tasks = append(c.Tasks, t)
	}
	return c, nil
}

func (xt xmlTask) toTask() (*Task, error) {
	if strings.TrimSpace(xt.Name) == "" {
		return nil, fmt.Errorf("rule has no Name")
	}
	t := &Task{
		Name:          strings.TrimSpace(xt.Name),
		Active:        strings.EqualFold(strings.TrimSpace(xt.Active), "true"),
		LockTime:      atoiDefault(xt.LockTime, 3600),
		OnlyNew:       strings.EqualFold(strings.TrimSpace(xt.OnlyNew), "true"),
		EventAge:      atoiDefault(xt.EventAge, 120),
		TriggerCount:  atoiDefault(xt.TriggerCount, 5),
		PermaBanCount: atoiDefault(xt.PermaBanCount, 3),
	}
	for _, p := range strings.Split(xt.EventPath, ",") {
		if p = strings.TrimSpace(p); p != "" {
			t.EventPaths = append(t.EventPaths, p)
		}
	}
	if len(t.EventPaths) == 0 {
		return nil, fmt.Errorf("no EventPath")
	}
	for _, b := range xt.Boosters {
		if b = strings.TrimSpace(b); b != "" {
			t.Boosters = append(t.Boosters, b)
		}
	}
	re, err := regexp.Compile(strings.TrimSpace(xt.Regex))
	if err != nil {
		return nil, fmt.Errorf("regex not supported: %v", err)
	}
	if re.NumSubexp() != 1 {
		return nil, fmt.Errorf("regex must have exactly one capture group (the IP), it has %d", re.NumSubexp())
	}
	t.Regex = re
	return t, nil
}

func atoiDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

// ExtractIP returns the attacker IP from an event XML if this rule matches it.
func (t *Task) ExtractIP(eventXML string) (netip.Addr, bool) {
	for _, b := range t.Boosters {
		if !strings.Contains(eventXML, b) {
			return netip.Addr{}, false
		}
	}
	m := t.Regex.FindStringSubmatch(eventXML)
	if len(m) != 2 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(m[1]))
	if err != nil {
		return netip.Addr{}, false
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsUnspecified() || ip.IsLoopback() {
		return netip.Addr{}, false
	}
	return ip, true
}

// Whitelist decides which addresses must never be banned. Entries are either
// wildcard patterns ("192.168.*"), single addresses or CIDR ranges ("10.0.0.0/8").
type Whitelist struct {
	patterns []*regexp.Regexp
	prefixes []netip.Prefix
}

// NewWhitelist builds a whitelist and returns the entries it could not use.
func NewWhitelist(entries []string) (*Whitelist, []string) {
	w := &Whitelist{}
	var bad []string
	for _, e := range entries {
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				bad = append(bad, e)
				continue
			}
			w.prefixes = append(w.prefixes, p.Masked())
			continue
		}
		// One complete address is compared in its plain form. Everything
		// else is a pattern and is taken as it is written.
		pattern := e
		if ip, err := netip.ParseAddr(e); err == nil {
			pattern = plainAddr(ip).String()
		}
		expr := regexp.QuoteMeta(pattern)
		expr = strings.ReplaceAll(expr, `\*`, ".*")
		expr = strings.ReplaceAll(expr, `\?`, ".")
		re, err := regexp.Compile("^" + expr + "$")
		if err != nil {
			bad = append(bad, e)
			continue
		}
		w.patterns = append(w.patterns, re)
	}
	return w, bad
}

// Contains reports whether the address is whitelisted.
func (w *Whitelist) Contains(ip netip.Addr) bool {
	if w == nil {
		return false
	}
	for _, p := range w.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	s := ip.String()
	for _, re := range w.patterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// ServerAddressOK accepts a host name or an IP address, or the https
// address of a reverse proxy in front of the server (https://name[:port]).
func ServerAddressOK(a string) bool {
	a = strings.TrimPrefix(a, "https://")
	if a == "" || len(a) > 253 {
		return false
	}
	for _, r := range a {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':', r == '[', r == ']':
		default:
			return false
		}
	}
	return true
}
