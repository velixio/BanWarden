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
	"time"

	"banwarden/core"
)

// The web UI is served by the service on 127.0.0.1 only, without a login:
// whoever can open a browser on this computer can use it. Two checks keep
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
	ui := &webUI{dir: a.dir, port: port, wake: a.wakeUp, attempts: a.attempts, done: ctx.Done(), hub: a.hub}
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
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		routes.ServeHTTP(w, r)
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
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' "+live+"; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Write(webPage)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, ui.buildStatus(time.Now()))
	})
	mux.HandleFunc("GET /api/live", ui.live)
	mux.HandleFunc("POST /api/ban", ui.request("ban"))
	mux.HandleFunc("POST /api/unban", ui.request("unban"))
	mux.HandleFunc("POST /api/whitelist", ui.whitelist)
	mux.HandleFunc("POST /api/remote", ui.remoteSwitch)
	mux.HandleFunc("POST /api/link", ui.remoteLink)
	return mux
}

// mayChange refuses a change that comes without our header (a plain HTML
// form on another web site cannot send it) or from a view-only session.
func (ui *webUI) mayChange(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return false
	}
	if ui.viewOnly {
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
	Remote        webRemote      `json:"remote"`
	Timeline      []int          `json:"timeline"` // attempts per minute, last hour, oldest first
}

// buildStatus collects everything the page shows.
func (ui *webUI) buildStatus(now time.Time) webStatus {
	st := webStatus{
		Remote:  webRemote{Session: ui.remote, Allow: []string{}},
		Version: version, System: runtime.GOOS, DataDir: ui.dir, Now: now, ViewOnly: ui.viewOnly,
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
	return st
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
		ip, err := netip.ParseAddr(strings.TrimSpace(body.IP))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("%q is not an IP address", body.IP)})
			return
		}
		ip = ip.Unmap().WithZone("")
		if action == "ban" {
			if ip.IsLoopback() || ip.IsUnspecified() {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this address cannot be banned"})
				return
			}
			if cfg, err := core.LoadConfig(filepath.Join(ui.dir, "config.xml")); err == nil && cfg.Whitelist.Contains(ip) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": ip.String() + " is on the whitelist in config.xml and is never banned"})
				return
			}
		}
		if err := appendRequest(ui.dir, action, ip); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		ui.hub.poke() // the pages show the request as waiting
		if ui.wake != nil {
			ui.wake()
		}
		writeJSON(w, http.StatusOK, map[string]string{"queued": action + " " + ip.String()})
	}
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
	list, err := changeWhitelist(ui.dir, body.Action, body.Entry)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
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

// localOnly refuses what a remote session must never do, whatever
// <RemoteChanges> says: a session that could make links or turn remote
// viewing on could keep itself alive for ever.
func (ui *webUI) localOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return false
	}
	if ui.remote {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This can only be done on the server itself."})
		return false
	}
	return true
}

// remoteSwitch turns remote viewing on or off, or ends all sessions.
func (ui *webUI) remoteSwitch(w http.ResponseWriter, r *http.Request) {
	if !ui.localOnly(w, r) {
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
	ui.hub.poke()
	if ui.wake != nil {
		ui.wake() // reload config.xml and open or close the port now
	}
	writeJSON(w, http.StatusOK, map[string]string{"done": body.Action})
}

// remoteLink makes a one-time link. The page builds the address from it.
func (ui *webUI) remoteLink(w http.ResponseWriter, r *http.Request) {
	if !ui.localOnly(w, r) {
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
