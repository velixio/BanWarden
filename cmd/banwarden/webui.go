package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"banwarden/core"
)

// The web UI is served by the service on 127.0.0.1 only. Without an admin
// login (admin.go) whoever can open a browser on this computer can use it;
// with one, it asks for the password and a code (auth.go). Two checks keep
// other web sites out: the Host header must name this computer, and every
// change needs a header that a foreign page cannot send.
//
// The handlers never touch the running engine: they read state.json and
// config.xml, and queue ban/unban requests in requests.txt, exactly like
// the command line does.

const logTailBytes = 24 << 10

//go:embed webui.html
var webPage []byte

type webUI struct {
	dir      string
	port     int
	wake     func()          // asks the service to run a check now
	attempts *attemptLog     // shared with the service, has its own lock
	done     <-chan struct{} // closed when the service stops
	hub      *hub            // tells the open pages that something changed
	remote   bool            // served over HTTPS to other computers, see remote.go
	viewOnly bool            // changes are refused
	fleet    *fleet          // the machines that joined this server, see fleet.go; nil = read machines.json
	agent    *agentLink      // the connection to a server this machine joined, see agent.go
	auth     *remoteAuth     // sessions and the admin login, shared with the remote port (auth.go)
	logf     func(string, ...any)
	authOnce sync.Once
}

// startWeb starts the web UI if it is enabled. Problems are logged and do
// not stop the service.
func (a *app) startWeb(ctx context.Context) {
	port := a.cfg.WebPort
	if port == 0 {
		return
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		a.logf("web UI not started: %v (change <WebPort> in config.xml)", err)
		return
	}
	ui := &webUI{dir: a.dir, port: port, wake: a.wakeUp, attempts: a.attempts, done: ctx.Done(), hub: a.hub, fleet: a.fleet, agent: a.agent,
		auth: a.auth, logf: a.logf}
	srv := &http.Server{Handler: ui.handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	a.logf("web UI on http://127.0.0.1:%d, open it with: %s ui", port, exeName)
}

// handler is the local web UI: only the names of this computer are
// accepted. A web page that points its own domain at 127.0.0.1 (DNS
// rebinding) is refused.
func (ui *webUI) handler() http.Handler {
	routes := ui.routes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strconv.Itoa(ui.port)
		if r.Host != "127.0.0.1:"+p && r.Host != "localhost:"+p {
			http.Error(w, "wrong host name", http.StatusForbidden)
			return
		}
		securityHeaders(w)
		ui.gate(w, r, routes) // the sign-in, when there is an admin login
	})
}

// routes are the page and its API, for the local and the remote web UI.
func (ui *webUI) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		live := "ws://" + r.Host
		if r.TLS != nil {
			live = "wss://" + r.Host
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' "+live+"; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Write(webPage)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		_, body, ok := ui.statusJSON(r.URL.Query().Get("machine"), time.Now(), r)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "This machine is not in the list."})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	})
	mux.HandleFunc("GET /api/live", ui.live)
	mux.HandleFunc("POST /api/ban", ui.request("ban"))
	mux.HandleFunc("POST /api/unban", ui.request("unban"))
	mux.HandleFunc("POST /api/whitelist", ui.whitelist)
	mux.HandleFunc("POST /api/remote", ui.remoteSwitch)
	mux.HandleFunc("POST /api/link", ui.remoteLink)
	mux.HandleFunc("POST /api/fleet", ui.fleetSwitch)
	mux.HandleFunc("POST /api/verify", ui.verify)
	mux.HandleFunc("POST /api/account/{action}", ui.account)
	mux.HandleFunc("POST /api/logout-all", ui.logoutAll)
	return mux
}

// mayChange refuses a change that comes without our header (a plain HTML
// form on another web site cannot send it) or from a view-only session. A
// signed-in session is the admin and is never view only.
func (ui *webUI) mayChange(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return false
	}
	if ui.viewOnly && !signedIn(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This remote session can only look. Changes are turned on with <RemoteChanges> in config.xml."})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

type webBan struct {
	IP     string    `json:"ip"`
	Rule   string    `json:"rule,omitempty"`
	Type   string    `json:"type,omitempty"` // what the rule protects, for example "Remote Desktop"
	Until  time.Time `json:"until,omitzero"`
	Since  time.Time `json:"since,omitzero"`
	Reason string    `json:"reason,omitempty"`
}

type webRule struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Active   bool     `json:"active"`
	Trigger  int      `json:"trigger"`
	Slow     int      `json:"slow"`    // slow limit, 0 = off
	SlowAge  int      `json:"slowAge"` // seconds
	Age      int      `json:"age"`
	LockTime int      `json:"lockTime"`
	Perma    int      `json:"permaBanCount"`
	Logs     []string `json:"logs"`
}

// webRemote is the state of remote viewing, for the Remote page.
type webRemote struct {
	Session  bool     `json:"session"` // this page itself is a remote session
	Port     int      `json:"port"`    // 0 = off
	Changes  bool     `json:"changes"` // remote sessions may change things
	Allow    []string `json:"allow"`   // addresses that may connect, empty = all
	Host     string   `json:"host,omitempty"`
	OpenPort string   `json:"openPort,omitempty"` // how to open the port in the firewall
}

type webStatus struct {
	Version       string         `json:"version"`
	Build         string         `json:"build,omitempty"` // SHA-256 of the program, to see whether an update is newer
	System        string         `json:"system"`
	DataDir       string         `json:"dataDir"`
	Now           time.Time      `json:"now"`
	CheckInterval int            `json:"checkInterval"`
	ConfigError   string         `json:"configError,omitempty"`
	Whitelist     []string       `json:"whitelist"`
	Temp          []webBan       `json:"temp"`
	Perma         []webBan       `json:"perma"`
	Pending       []string       `json:"pending"`
	Rules         []webRule      `json:"rules"`
	Log           []string       `json:"log"`
	Attempts      []attemptGroup `json:"attempts"`
	ViewOnly      bool           `json:"viewOnly"` // a remote session that cannot change anything
	Auth          webAuth        `json:"auth"`
	Remote        webRemote      `json:"remote"`
	Timeline      []int          `json:"timeline"`             // attempts per minute, last hour, oldest first
	Fleet         *webFleet      `json:"fleet,omitempty"`      // this machine is a server (fleet.go)
	Machine       *webMachine    `json:"machine,omitempty"`    // this status is that of another machine
	ServerLink    *webServerLink `json:"serverLink,omitempty"` // this machine joined a server (agent.go)
}

// webAuth tells the page about the sign-in.
type webAuth struct {
	Required bool   `json:"required"`       // the admin login is set up: the page has "Sign out"
	DevMode  bool   `json:"devMode"`        // a server without login on purpose: the page warns
	Admin    bool   `json:"admin"`          // this page is signed in
	User     string `json:"user,omitempty"` // the username of the signed-in admin
}

// webServerLink is the server this machine joined.
type webServerLink struct {
	URL       string `json:"url"`
	Name      string `json:"name"` // the name of this machine on the server
	Connected bool   `json:"connected"`
	Changes   string `json:"changes"` // its ServerChanges: none, ban or all
}

// buildStatus collects everything the page shows.
func (ui *webUI) buildStatus(now time.Time) webStatus {
	st := webStatus{
		Remote:  webRemote{Session: ui.remote, Allow: []string{}},
		Version: version, Build: ownBuild(), System: runtime.GOOS, DataDir: ui.dir, Now: now, ViewOnly: ui.viewOnly,
		Whitelist: []string{}, Temp: []webBan{}, Perma: []webBan{}, Pending: []string{}, Rules: []webRule{},
	}

	cfg, err := core.LoadConfig(filepath.Join(ui.dir, "config.xml"))
	if err != nil {
		st.ConfigError = err.Error()
	} else {
		st.CheckInterval = cfg.CheckInterval
		st.Remote.Port, st.Remote.Changes, st.Remote.Allow = cfg.RemotePort, cfg.RemoteChanges, cfg.RemoteAllowEntries
		if !ui.remote && cfg.RemotePort != 0 {
			st.Remote.Host, st.Remote.OpenPort = ownAddress(), openPortHint(cfg.RemotePort)
		}
		st.Whitelist = cfg.WhitelistEntries
		for _, t := range cfg.Tasks {
			st.Rules = append(st.Rules, webRule{t.Name, attemptType(t.Name), t.Active, t.TriggerCount, t.SlowTriggerCount, t.SlowEventAge, t.EventAge, t.LockTime, t.PermaBanCount, t.EventPaths})
		}
	}

	eng := core.NewEngine(nil, nil)
	if err := eng.LoadState(filepath.Join(ui.dir, "state.json")); err == nil {
		for _, ip := range sortedKeys(eng.State.Temp) {
			b := eng.State.Temp[ip]
			if b.Until.After(now) {
				st.Temp = append(st.Temp, webBan{IP: ip.String(), Rule: b.Rule, Type: attemptType(b.Rule), Until: b.Until})
			}
		}
		for _, ip := range sortedKeys(eng.State.Perma) {
			b := eng.State.Perma[ip]
			wb := webBan{IP: ip.String(), Since: b.Since, Reason: b.Reason}
			if b.Reason != "manual" && b.Reason != "config.xml" {
				wb.Type = attemptType(b.Reason) // the reason is the name of the rule
			}
			st.Perma = append(st.Perma, wb)
		}
	}

	for _, name := range []string{requestsFileName + ".work", requestsFileName} {
		if data, err := os.ReadFile(filepath.Join(ui.dir, name)); err == nil {
			for _, r := range core.ParseRequests(string(data)) {
				st.Pending = append(st.Pending, r.Action+" "+r.IP.String())
			}
		}
	}

	st.Timeline = ui.attempts.timeline(now, 60)
	st.Attempts = ui.attempts.groups(now, 500)
	for i := range st.Attempts {
		g := &st.Attempts[i]
		ip, _ := netip.ParseAddr(g.IP)
		_, temp := eng.State.Temp[ip]
		_, perma := eng.State.Perma[ip]
		switch {
		case cfg != nil && cfg.Whitelist.Contains(ip):
			g.State = "whitelisted"
		case perma || (temp && eng.State.Temp[ip].Until.After(now)):
			g.State = "banned"
		default:
			g.State = "watching"
		}
	}

	st.Log = tailLines(filepath.Join(ui.dir, "banwarden.log"), logTailBytes)

	changes := core.DefaultServerChanges
	if cfg != nil {
		changes = cfg.ServerChanges
	}
	if l, connected := ui.linkState(); l != nil {
		st.ServerLink = &webServerLink{URL: l.URL, Name: l.Name, Connected: connected, Changes: changes}
	}
	if cfg != nil && cfg.ServerPort != 0 {
		fl := &webFleet{Port: cfg.ServerPort, Machines: ui.fleetRows()}
		if !ui.remote {
			fl.Host, fl.Address, fl.OpenPort = serverAddress(cfg), cfg.ServerAddress, openPortHint(cfg.ServerPort)
		}
		fl.Self = webMachine{Name: "This server", Online: true, System: st.System, Version: st.Version, Changes: "all", Known: true,
			Blocked: len(st.Temp) + len(st.Perma)}
		fl.Proxied = ui.remote && cfg.RemoteProxy && cfg.RemotePort != 0
		if fl.Proxied && strings.HasPrefix(cfg.ServerAddress, "https://") {
			fl.Address = cfg.ServerAddress
		}
		release := publishedManifest(ui.dir)
		if release != nil {
			fl.Release = release.Version
		}
		fl.Self.Update = offerUpdate(release, st.Version, ownBuild())
		for i := range fl.Machines {
			m := &fl.Machines[i]
			m.Update = offerUpdate(release, m.Version, m.build)
			if !m.Online || !allows(m.Changes, "update") {
				m.Update = ""
			}
		}
		for _, g := range st.Attempts {
			fl.Self.AttemptsLastHour += g.LastHour
			if g.State == "watching" {
				fl.Self.Watching++
			}
		}
		st.Fleet = fl
	}
	return st
}

// linkState returns the server this machine joined, nil if none.
func (ui *webUI) linkState() (*serverLink, bool) {
	if ui.agent != nil {
		return ui.agent.state()
	}
	l, _ := readServerLink(ui.dir)
	return l, false
}

// fleetRows lists the machines that joined this server. Without the
// service's fleet (tests, a second copy) they are read from the file.
func (ui *webUI) fleetRows() []webMachine {
	if ui.fleet != nil {
		return ui.fleet.rows()
	}
	out := []webMachine{}
	d, _ := readFleetData(ui.dir)
	for _, m := range d.Machines {
		out = append(out, webMachine{ID: m.ID, Name: m.Name, LastSeen: m.LastSeen, System: m.System, Version: m.Version})
	}
	return out
}

// statusJSON is the status for the page that sent r: of this machine, or
// with a machine id that of a machine that joined this server. same leaves
// out the clock, to see whether anything changed. ok is false for an
// unknown machine.
func (ui *webUI) statusJSON(machine string, now time.Time, r *http.Request) (same, full []byte, ok bool) {
	st := ui.buildStatus(now)
	m := ui.authStore().mode()
	st.Auth = webAuth{Required: m.required, DevMode: m.devMode, Admin: signedIn(r)}
	if st.Auth.Admin {
		st.Auth.User = ui.authStore().admin.username()
	}
	st.ViewOnly = ui.viewOnly && !st.Auth.Admin
	if machine != "" {
		if st.Fleet == nil {
			return nil, nil, false // the server is off
		}
		ms, row, found := ui.fleet.machineStatus(machine)
		if !found {
			return nil, nil, false
		}
		ms.Fleet, ms.Machine = st.Fleet, &row
		// the Remote page is about this server, not about the machine
		ms.Remote = webRemote{Session: ui.remote, Allow: []string{}}
		ms.ViewOnly, ms.ServerLink, ms.Auth = st.ViewOnly, nil, st.Auth
		// a machine that has not reported yet, or an older version, may leave lists out
		for _, l := range []*[]string{&ms.Whitelist, &ms.Pending, &ms.Log} {
			if *l == nil {
				*l = []string{}
			}
		}
		if ms.Temp == nil {
			ms.Temp = []webBan{}
		}
		if ms.Perma == nil {
			ms.Perma = []webBan{}
		}
		if ms.Rules == nil {
			ms.Rules = []webRule{}
		}
		if ms.Attempts == nil {
			ms.Attempts = []attemptGroup{}
		}
		if ms.Timeline == nil {
			ms.Timeline = make([]int, 60)
		}
		st = ms
	}
	st.Now = time.Time{}
	same, _ = json.Marshal(st)
	st.Now = now // the clock of this server: the page counts "ago" and "left" with it
	full, _ = json.Marshal(st)
	return same, full, true
}

// tailLines returns the last lines of a file, newest first.
func tailLines(path string, maxBytes int64) []string {
	out := []string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	cut := false
	if st, err := f.Stat(); err == nil && st.Size() > maxBytes {
		f.Seek(-maxBytes, io.SeekEnd)
		cut = true
	}
	data, _ := io.ReadAll(f)
	lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if cut && len(lines) > 0 {
		lines = lines[1:] // the first line is probably incomplete
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimRight(lines[i], "\r"); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (ui *webUI) request(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !ui.mayChange(w, r) {
			return
		}
		var body struct {
			IP string `json:"ip"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if m := r.URL.Query().Get("machine"); m != "" {
			ui.forward(w, r, m, action, strings.TrimSpace(body.IP))
			return
		}
		ip, err := checkRequest(ui.dir, action, body.IP)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := appendRequest(ui.dir, action, ip); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if signedIn(r) {
			ui.audit(r, "%s %s", action, ip)
		}
		ui.hub.poke() // the pages show the request as waiting
		if ui.wake != nil {
			ui.wake()
		}
		writeJSON(w, http.StatusOK, map[string]string{"queued": action + " " + ip.String()})
	}
}

// checkRequest checks an address for a ban or unban: the web UI, and
// commands of a server (agent.go).
func checkRequest(dir, action, text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", text)
	}
	ip = ip.Unmap().WithZone("")
	if action == "ban" {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return netip.Addr{}, errors.New("this address cannot be banned")
		}
		if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil && cfg.Whitelist.Contains(ip) {
			return netip.Addr{}, errors.New(ip.String() + " is on the whitelist in config.xml and is never banned")
		}
	}
	return ip, nil
}

// forward sends a change to a machine that joined this server and waits
// for its answer.
func (ui *webUI) forward(w http.ResponseWriter, r *http.Request, machine, action, value string) {
	_, row, ok := ui.fleet.machineStatus(machine)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "This machine is not in the list."})
		return
	}
	if err := ui.fleet.command(machine, action, value, commandWait); err != nil {
		ui.audit(r, "%s %s on %s refused: %v", action, value, row.Name, err)
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	ui.audit(r, "%s %s on %s", action, value, row.Name)
	writeJSON(w, http.StatusOK, map[string]string{"done": action + " " + value})
}

// whitelist adds or removes one whitelist entry in config.xml.
func (ui *webUI) whitelist(w http.ResponseWriter, r *http.Request) {
	if !ui.mayChange(w, r) {
		return
	}
	var body struct {
		Action string `json:"action"`
		Entry  string `json:"entry"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body); err != nil || (body.Action != "add" && body.Action != "remove") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if m := r.URL.Query().Get("machine"); m != "" {
		ui.forward(w, r, m, "whitelist-"+body.Action, strings.TrimSpace(body.Entry))
		return
	}
	list, err := changeWhitelist(ui.dir, body.Action, body.Entry)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if signedIn(r) {
		ui.audit(r, "whitelist %s %s", body.Action, strings.TrimSpace(body.Entry))
	}
	if ui.wake != nil {
		ui.wake() // reload config.xml and update the firewall now
	}
	writeJSON(w, http.StatusOK, map[string]any{"whitelist": list})
}

// appendRequest queues a ban or unban for the service.
func appendRequest(dir, action string, ip netip.Addr) error {
	f, err := os.OpenFile(filepath.Join(dir, requestsFileName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s %s\n", action, ip)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// openUI is the "ui" command: it opens the web UI in the browser.
func openUI() error {
	port := core.DefaultWebPort
	cfg, err := core.LoadConfig(filepath.Join(dataDir(), "config.xml"))
	switch {
	case err == nil:
		port = cfg.WebPort
	case !os.IsNotExist(err) && !errors.Is(err, os.ErrPermission):
		return err
	}
	if port == 0 {
		return errors.New("the web UI is turned off (<WebPort>0</WebPort> in config.xml)")
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	if !webReachable(port) {
		return fmt.Errorf("nothing answers on %s. The web UI is part of the service, start it with: %s install", url, exeName)
	}
	fmt.Println("BanWarden web UI:", url)
	if err := openBrowser(url); err != nil {
		fmt.Println("Open the address in a browser on this computer.")
		fmt.Printf("From another computer, forward the port first: ssh -L %d:127.0.0.1:%d <this server>\n", port, port)
	}
	return nil
}

// webReachable reports whether the web UI accepts connections.
func webReachable(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// localOnly refuses what a link session must never do, whatever
// <RemoteChanges> says: a session that could make links or turn remote
// viewing on could keep itself alive for ever. With admin set, a
// signed-in session may do it from the remote port too (the server and its
// machines); remote viewing itself and links stay on the local page only.
func (ui *webUI) localOnly(w http.ResponseWriter, r *http.Request, admin bool) bool {
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return false
	}
	if ui.remote && !(admin && signedIn(r)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This can only be done on the server itself."})
		return false
	}
	return true
}

// remoteSwitch turns remote viewing on or off, or ends all sessions.
func (ui *webUI) remoteSwitch(w http.ResponseWriter, r *http.Request) {
	if !ui.localOnly(w, r, false) {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body)
	var err error
	switch body.Action {
	case "on":
		err = setRemotePort(ui.dir, defaultRemote)
	case "off":
		err = setRemotePort(ui.dir, 0)
	case "revoke":
		err = revokeLinks(ui.dir, time.Now())
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if signedIn(r) {
		ui.audit(r, "remote viewing %s", body.Action)
	}
	ui.hub.poke()
	if ui.wake != nil {
		ui.wake() // reload config.xml and open or close the port now
	}
	writeJSON(w, http.StatusOK, map[string]string{"done": body.Action})
}

// remoteLink makes a one-time link. The page builds the address from it.
func (ui *webUI) remoteLink(w http.ResponseWriter, r *http.Request) {
	if !ui.localOnly(w, r, false) {
		return
	}
	if ui.authStore().mode().required {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "This computer has an admin login, so links are not used. Open the remote port and sign in."})
		return
	}
	cfg, err := core.LoadConfig(filepath.Join(ui.dir, "config.xml"))
	if err != nil || cfg.RemotePort == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Remote viewing is off."})
		return
	}
	_, print, err := ensureCert(ui.dir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	secret, err := newLink(ui.dir, time.Now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "port": cfg.RemotePort, "fingerprint": print})
}

// updateAll tells every online machine with an older program to update,
// all at once, and waits for their answers; then it updates this server,
// last, because the machines download from it.
func (ui *webUI) updateAll(r *http.Request) map[string]any {
	release := publishedManifest(ui.dir)
	type failure struct {
		Name  string `json:"name"`
		Error string `json:"error"`
	}
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		updated = []string{}
		failed  = []failure{}
	)
	for _, m := range ui.fleet.rows() {
		if !m.Online || !allows(m.Changes, "update") || offerUpdate(release, m.Version, m.build) == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := ui.fleet.command(m.ID, "update", "", 5*time.Minute)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = append(failed, failure{m.Name, strings.TrimPrefix(err.Error(), m.Name+": ")})
				return
			}
			updated = append(updated, m.Name)
		}()
	}
	wg.Wait()
	out := map[string]any{"updated": updated, "failed": failed}
	if offerUpdate(release, version, ownBuild()) != "" {
		if v, err := updateSelf(ui.dir, ui.log); err != nil {
			failed = append(failed, failure{"this server", err.Error()})
			out["failed"] = failed
		} else {
			out["self"] = true
			if signedIn(r) {
				ui.audit(r, "this server was updated to %s", v)
			}
		}
	}
	if signedIn(r) && len(updated) > 0 {
		ui.audit(r, "machines %s were told to update", strings.Join(updated, ", "))
	}
	return out
}

// fleetSwitch turns the server on or off, makes a join code or removes a
// machine. The local page may do this, and a signed-in session also from
// the remote port; a signed-in session must have entered a code a short
// time ago (needCode), except for updates.
func (ui *webUI) fleetSwitch(w http.ResponseWriter, r *http.Request) {
	if !ui.localOnly(w, r, true) {
		return
	}
	var body struct {
		Action string `json:"action"`
		ID     string `json:"id"`
		Host   string `json:"host"` // invite: the address of this server, or https://name of its proxy
	}
	json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body)
	switch body.Action {
	case "on", "off", "invite", "remove":
		// updates need no code: only a signed release of the same or a
		// newer version is installed
		if ui.needCode(w, r) {
			return
		}
	}
	now := time.Now()
	var err error
	switch body.Action {
	case "on":
		// Without an admin login the page would lock itself: say how to
		// set one up instead.
		if m := ui.authStore().mode(); !m.required && !m.devMode {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "The web UI of a server needs an admin login. Set it up first on this computer: " + exeName + " admin setup"})
			return
		}
		// a port chosen in config.xml or with "server on <port>" stays
		if cfg, cfgErr := core.LoadConfig(filepath.Join(ui.dir, "config.xml")); cfgErr != nil || cfg.ServerPort == 0 {
			err = setServerPort(ui.dir, defaultServerPort)
		}
	case "off":
		err = setServerPort(ui.dir, 0)
	case "invite":
		cfg, cfgErr := core.LoadConfig(filepath.Join(ui.dir, "config.xml"))
		if cfgErr != nil || cfg.ServerPort == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "The server is off."})
			return
		}
		cert, _, certErr := ensureCert(ui.dir)
		if certErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": certErr.Error()})
			return
		}
		var secret string
		if ui.fleet != nil {
			secret, err = ui.fleet.newInvite(now)
		} else {
			secret, err = queueInvite(ui.dir, now)
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if signedIn(r) {
			ui.audit(r, "join command created")
		}
		host := strings.TrimRight(strings.TrimSpace(body.Host), "/")
		if host == "" {
			host = serverAddress(cfg)
		}
		if !core.ServerAddressOK(host) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "That is not a name or an address of this server."})
			return
		}
		target, code := joinTarget(host, cfg.ServerPort, secret, cert)
		out := map[string]any{"command": "banwarden join " + target + " " + code, "code": code, "port": cfg.ServerPort, "host": host}
		if strings.HasPrefix(host, "https://") && publishedManifest(ui.dir) != nil {
			// a machine without BanWarden: download from here, install and join in one line
			out["install"], out["installWindows"] = installCommands(target, code)
		}
		writeJSON(w, http.StatusOK, out)
		return
	case "update":
		if !validID(body.ID) || ui.fleet == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		// the machine downloads, checks and installs; that takes a moment
		if err = ui.fleet.command(body.ID, "update", "", 5*time.Minute); err == nil && signedIn(r) {
			ui.audit(r, "machine %s was told to update", body.ID)
		}
	case "update-all":
		if ui.fleet == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "This computer is not a server."})
			return
		}
		writeJSON(w, http.StatusOK, ui.updateAll(r))
		return
	case "update-self":
		var v string
		if v, err = updateSelf(ui.dir, ui.log); err == nil && signedIn(r) {
			ui.audit(r, "this server was updated to %s", v)
		}
	case "remove":
		if !validID(body.ID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if ui.fleet != nil {
			err = ui.fleet.remove(body.ID, now)
		} else {
			err = appendFleetRequest(ui.dir, "remove "+body.ID)
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if signedIn(r) {
		ui.audit(r, "server %s %s", body.Action, body.ID)
	}
	ui.hub.poke()
	if ui.wake != nil {
		ui.wake() // reload config.xml and open or close the port now
	}
	writeJSON(w, http.StatusOK, map[string]string{"done": body.Action})
}
