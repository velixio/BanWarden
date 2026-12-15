package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"banwarden/core"
)

// The central server: a machine with <ServerPort> set lets other machines
// join it. Each of them connects OUT to the server over one WebSocket
// (agent.go), so only the server opens a port. The server's web UI then
// shows all machines and can send them ban/unban/whitelist commands, which
// each machine checks against its own <ServerChanges>.
//
//   - the port is HTTPS with the same self-made certificate as remote
//     viewing. The join code holds the SHA-256 of its public key, so the
//     machine knows it talks to this server and nobody in between. A
//     renewed certificate keeps the key (ensureCert), so machines stay.
//   - a join code works once and for 15 minutes. A machine gets an id and a
//     long random token in exchange; only hashes of codes and tokens are
//     stored.
//   - an address that sends wrong codes or tokens is banned like an attacker.
//   - the port serves only /join and /agent, never the web pages.
//
// machines.json is written by the service only. The command line queues
// invites and removals in fleet-requests.txt, the same way as requests.txt.

const (
	machinesFile      = "machines.json"
	fleetRequestsFile = "fleet-requests.txt"
	defaultServerPort = 7880
	inviteLifetime    = 15 * time.Minute
	commandWait       = 10 * time.Second
	agentReadWait     = 90 * time.Second // the machine pings every 30 s
)

type fleetMachine struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	TokenHash string    `json:"tokenHash"`
	Joined    time.Time `json:"joined"`
	LastSeen  time.Time `json:"lastSeen,omitzero"`
	System    string    `json:"system"`
	Version   string    `json:"version"`
	Online    bool      `json:"online,omitempty"` // for "banwarden server list"; the service knows it better
}

type fleetInvite struct {
	Hash    string    `json:"hash"` // SHA-256 of the secret part of the code
	Expires time.Time `json:"expires"`
	Used    time.Time `json:"used,omitzero"`
}

// fleetRemoved remembers removed machines for a while, so that one that
// still tries to connect is told so and not banned as a guesser.
type fleetRemoved struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

type fleetData struct {
	Machines []*fleetMachine `json:"machines"`
	Invites  []fleetInvite   `json:"invites"`
	Removed  []fleetRemoved  `json:"removed,omitempty"`
}

// readFleetData reads machines.json; a missing file is an empty list.
func readFleetData(dir string) (fleetData, error) {
	var d fleetData
	data, err := os.ReadFile(filepath.Join(dir, machinesFile))
	if err == nil {
		err = json.Unmarshal(data, &d)
	} else if os.IsNotExist(err) {
		err = nil
	}
	if d.Machines == nil {
		d.Machines = []*fleetMachine{}
	}
	if d.Invites == nil {
		d.Invites = []fleetInvite{}
	}
	return d, err
}

// fleetReport is the last status a machine sent, with the numbers the
// Machines table shows.
type fleetReport struct {
	status   webStatus
	blocked  int
	lastHour int
	watching int
	changes  string // its ServerChanges: none, ban or all
}

type cmdResult struct {
	OK     bool
	Denied bool
	Error  string
}

type fleetPeer struct {
	ws   *wsConn
	done chan struct{} // closed when the connection is over

	mu      sync.Mutex
	waiting map[int]chan cmdResult

	offered string // the release this connection was told about, guarded by fleet.mu
}

// fleet is the server side, kept by the service. Its lock guards
// everything below it; the web UI handlers use it directly.
type fleet struct {
	dir  string
	logf func(string, ...any)
	hub  *hub   // poked when a machine reports or goes on- or offline
	wake func() // a check now: a guesser was banned

	mu      sync.Mutex
	data    fleetData
	peers   map[string]*fleetPeer
	reports map[string]*fleetReport
	guesses map[netip.Addr][]time.Time
	nextCmd int
	saved   time.Time
}

func newFleet(dir string, logf func(string, ...any), h *hub, wake func()) *fleet {
	f := &fleet{dir: dir, logf: logf, hub: h, wake: wake,
		peers: map[string]*fleetPeer{}, reports: map[string]*fleetReport{}, guesses: map[netip.Addr][]time.Time{}}
	d, err := readFleetData(dir)
	if err != nil {
		f.log("machines.json is unreadable, starting with no machines: %v", err)
	}
	for _, m := range d.Machines {
		m.Online = false // nobody is connected yet
	}
	f.data = d
	return f
}

func (f *fleet) log(format string, args ...any) {
	if f.logf != nil {
		f.logf(format, args...)
	}
}

// save writes machines.json; called with the lock held.
func (f *fleet) save(now time.Time) {
	keep := f.data.Invites[:0]
	for _, in := range f.data.Invites {
		// used and expired codes stay a day, so that using one again says
		// "expired" and is not counted as guessing
		if now.Sub(in.Expires) < 24*time.Hour {
			keep = append(keep, in)
		}
	}
	f.data.Invites = keep
	removed := f.data.Removed[:0]
	for _, r := range f.data.Removed {
		if now.Sub(r.At) < 90*24*time.Hour {
			removed = append(removed, r)
		}
	}
	f.data.Removed = removed
	if err := writeJSONFile(filepath.Join(f.dir, machinesFile), f.data); err != nil {
		f.log("cannot save %s: %v", machinesFile, err)
	}
	f.saved = now
}

func (f *fleet) machine(id string) *fleetMachine {
	for _, m := range f.data.Machines {
		if m.ID == id {
			return m
		}
	}
	return nil
}

// newSecret returns n random bytes as text that fits into URLs and codes.
func newSecret(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// joinCode puts the secret and the key pin (keyPin) together. The pin lets
// the machine check that it talks to this server.
func joinCode(secret, pin string) string {
	return secret + "." + strings.ToLower(strings.ReplaceAll(pin, ":", ""))
}

// newInvite stores a new one-time join code (the web UI, in the service).
func (f *fleet) newInvite(now time.Time) (string, error) {
	secret, err := newSecret(32)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data.Invites = append(f.data.Invites, fleetInvite{Hash: hashSecret(secret), Expires: now.Add(inviteLifetime)})
	f.save(now)
	return secret, nil
}

// queueInvite is the command line's way: the service takes the code from
// fleet-requests.txt, at the latest when the code is used.
func queueInvite(dir string, now time.Time) (string, error) {
	secret, err := newSecret(32)
	if err != nil {
		return "", err
	}
	return secret, appendFleetRequest(dir, fmt.Sprintf("invite %s %d", hashSecret(secret), now.Add(inviteLifetime).Unix()))
}

func appendFleetRequest(dir, line string) error {
	f, err := os.OpenFile(filepath.Join(dir, fleetRequestsFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(f, line)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// applyRequests takes the invites and removals of the command line. The
// file is renamed before it is read, like requests.txt (see processRequests).
func (f *fleet) applyRequests(now time.Time) {
	if f == nil {
		return
	}
	src := filepath.Join(f.dir, fleetRequestsFile)
	work := src + ".work"
	if _, err := os.Stat(work); err != nil {
		if err := os.Rename(src, work); err != nil {
			return
		}
	}
	data, err := os.ReadFile(work)
	if err != nil {
		return
	}
	f.mu.Lock()
	changed := false
	var drop []*fleetPeer
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 3 && fields[0] == "invite":
			unix, err := strconv.ParseInt(fields[2], 10, 64)
			if err == nil && len(fields[1]) == 64 {
				f.data.Invites = append(f.data.Invites, fleetInvite{Hash: fields[1], Expires: time.Unix(unix, 0)})
				changed = true
			}
		case len(fields) == 2 && fields[0] == "remove":
			if ok, p := f.removeLocked(fields[1], now); ok {
				changed = true
				drop = append(drop, p)
			}
		}
	}
	if changed {
		f.save(now)
	}
	f.mu.Unlock()
	for _, p := range drop {
		p.close()
	}
	if changed {
		f.hub.poke()
	}
	if err := os.Remove(work); err != nil {
		f.log("cannot remove %s: %v", work, err)
	}
}

// remove deletes a machine and ends its connection (the web UI).
func (f *fleet) remove(id string, now time.Time) error {
	f.mu.Lock()
	ok, p := f.removeLocked(id, now)
	if ok {
		f.save(now)
	}
	f.mu.Unlock()
	p.close()
	if !ok {
		return errors.New("this machine is not in the list")
	}
	f.hub.poke()
	return nil
}

// removeLocked deletes a machine; the caller closes the returned
// connection after unlocking (a close may wait for a slow write).
func (f *fleet) removeLocked(id string, now time.Time) (bool, *fleetPeer) {
	for i, m := range f.data.Machines {
		if m.ID != id {
			continue
		}
		f.data.Machines = append(f.data.Machines[:i], f.data.Machines[i+1:]...)
		f.data.Removed = append(f.data.Removed, fleetRemoved{ID: id, At: now})
		delete(f.reports, id)
		p := f.peers[id]
		delete(f.peers, id)
		f.log("server: machine %s removed", m.Name)
		return true, p
	}
	return false, nil
}

func (p *fleetPeer) close() {
	if p != nil {
		p.ws.Close()
	}
}

// countGuess counts a wrong code or token of an address (when count is
// set) and returns how many it sent within the guess window. Called with
// the lock held.
func (f *fleet) countGuess(ip netip.Addr, now time.Time, count bool) int {
	keep := f.guesses[ip][:0]
	for _, at := range f.guesses[ip] {
		if now.Sub(at) < guessWindow {
			keep = append(keep, at)
		}
	}
	if count {
		keep = append(keep, now)
	}
	if len(keep) == 0 {
		delete(f.guesses, ip)
	} else {
		f.guesses[ip] = keep
	}
	n := len(keep)
	if count && n == guessLimit {
		f.log("server: %d wrong join codes or tokens from %s, banning it", n, ip)
		if !ip.IsLoopback() {
			appendRequest(f.dir, "ban", ip)
			if f.wake != nil {
				f.wake()
			}
		}
	}
	return n
}

// uniqueName returns name, or name-2, name-3 ... if a machine has it.
// Called with the lock held.
func (f *fleet) uniqueName(name string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(name))
	if r := []rune(clean); len(r) > 40 {
		clean = strings.TrimSpace(string(r[:40]))
	}
	if clean == "" {
		clean = "machine"
	}
	taken := map[string]bool{"this server": true}
	for _, m := range f.data.Machines {
		taken[strings.ToLower(m.Name)] = true
	}
	out := clean
	for i := 2; taken[strings.ToLower(out)]; i++ {
		out = clean + "-" + strconv.Itoa(i)
	}
	return out
}

// validID reports whether s looks like a machine id (letters, digits, - and _).
func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func clientIP(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

// ---- the HTTPS port: only /join and /agent

type joinRequest struct {
	Code    string `json:"code"`
	Name    string `json:"name"`
	System  string `json:"system"`
	Version string `json:"version"`
}

type joinAnswer struct {
	ID    string `json:"id"`
	Token string `json:"token"`
	Name  string `json:"name"` // the name in the list, made unique
}

func (f *fleet) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /join", f.handleJoin)
	mux.HandleFunc("GET /agent", f.handleAgent)
	mux.HandleFunc("GET /update/{name}", func(w http.ResponseWriter, r *http.Request) { serveUpdate(f.dir, w, r) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex")
		mux.ServeHTTP(w, r)
	})
}

func (f *fleet) handleJoin(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ip, ok := clientIP(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad address"})
		return
	}
	var req joinRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	f.applyRequests(now) // a code made on the command line a moment ago
	ans, code, msg := f.join(ip, req, now)
	if code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	writeJSON(w, http.StatusOK, ans)
}

// join exchanges a one-time code for an id and a token.
func (f *fleet) join(ip netip.Addr, req joinRequest, now time.Time) (joinAnswer, int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.countGuess(ip, now, false) >= guessLimit {
		return joinAnswer{}, http.StatusTooManyRequests, "Too many wrong codes. This address is blocked."
	}
	secret, _, _ := strings.Cut(strings.TrimSpace(req.Code), ".") // the key pin is for the machine
	h := hashSecret(secret)
	for i := range f.data.Invites {
		in := &f.data.Invites[i]
		if subtle.ConstantTimeCompare([]byte(in.Hash), []byte(h)) != 1 {
			continue
		}
		if !in.Used.IsZero() || !now.Before(in.Expires) {
			return joinAnswer{}, http.StatusGone, "This join code was used already or is older than 15 minutes. Make a new one on the server with: banwarden server invite"
		}
		id, err1 := newSecret(9)
		token, err2 := newSecret(32)
		if err1 != nil || err2 != nil {
			return joinAnswer{}, http.StatusInternalServerError, "no random numbers"
		}
		in.Used = now
		m := &fleetMachine{ID: id, Name: f.uniqueName(req.Name), TokenHash: hashSecret(token), Joined: now,
			System: limitText(req.System, 20), Version: limitText(req.Version, 20)}
		f.data.Machines = append(f.data.Machines, m)
		f.save(now)
		f.log("server: machine %s joined from %s", m.Name, ip)
		go f.hub.poke()
		return joinAnswer{ID: id, Token: token, Name: m.Name}, http.StatusOK, ""
	}
	f.countGuess(ip, now, true)
	return joinAnswer{}, http.StatusForbidden, "This join code is not valid. Make one on the server with: banwarden server invite"
}

func limitText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// authenticate checks "Authorization: Bearer <id>.<token>".
func (f *fleet) authenticate(ip netip.Addr, header string, now time.Time) (string, int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.countGuess(ip, now, false) >= guessLimit {
		return "", http.StatusTooManyRequests, "Too many wrong tokens. This address is blocked."
	}
	cred, _ := strings.CutPrefix(header, "Bearer ")
	id, token, _ := strings.Cut(cred, ".")
	if m := f.machine(id); m != nil && token != "" &&
		subtle.ConstantTimeCompare([]byte(m.TokenHash), []byte(hashSecret(token))) == 1 {
		return id, http.StatusOK, ""
	}
	if f.machine(id) == nil {
		for _, r := range f.data.Removed {
			if r.ID == id && id != "" {
				return "", http.StatusGone, "This machine was removed from the server. Run \"banwarden leave\" on it, or join again with a new code."
			}
		}
	}
	f.countGuess(ip, now, true)
	return "", http.StatusUnauthorized, "The server does not know this machine."
}

func (f *fleet) handleAgent(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ip, ok := clientIP(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad address"})
		return
	}
	id, code, msg := f.authenticate(ip, r.Header.Get("Authorization"), now)
	if code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	ws, err := wsAccept(w, r)
	if err != nil {
		return
	}
	f.serve(id, ip, ws)
}

// agentMessage is every message between server and machine.
type agentMessage struct {
	Type    string          `json:"type"`
	Name    string          `json:"name,omitempty"`
	System  string          `json:"system,omitempty"`
	Version string          `json:"version,omitempty"`
	Status  json.RawMessage `json:"status,omitempty"`
	ID      int             `json:"id,omitempty"`
	Action  string          `json:"action,omitempty"`
	Value   string          `json:"value,omitempty"`
	OK      bool            `json:"ok,omitempty"`
	Denied  bool            `json:"denied,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// serve runs one machine connection until it ends.
func (f *fleet) serve(id string, ip netip.Addr, ws *wsConn) {
	p := &fleetPeer{ws: ws, done: make(chan struct{}), waiting: map[int]chan cmdResult{}}
	ws.readWait = agentReadWait
	ws.onFrame = func() {
		f.mu.Lock()
		if m := f.machine(id); m != nil {
			m.LastSeen = time.Now()
		}
		f.mu.Unlock()
	}

	f.mu.Lock()
	m := f.machine(id)
	if m == nil { // removed in the meantime
		f.mu.Unlock()
		ws.Close()
		return
	}
	old := f.peers[id] // the machine reconnected before we noticed the old one died
	f.peers[id] = p
	m.Online, m.LastSeen = true, time.Now()
	name := m.Name
	f.save(time.Now())
	f.mu.Unlock()
	old.close()
	f.log("server: machine %s connected from %s", name, ip)
	f.hub.poke()

	defer func() {
		close(p.done)
		ws.Close()
		f.mu.Lock()
		mine := f.peers[id] == p
		if mine {
			delete(f.peers, id)
			if m := f.machine(id); m != nil {
				m.Online, m.LastSeen = false, time.Now()
				f.save(time.Now())
			}
		}
		f.mu.Unlock()
		if mine {
			f.log("server: machine %s disconnected", name)
			f.hub.poke()
		}
	}()

	for {
		data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var msg agentMessage
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "hello":
			f.mu.Lock()
			if m := f.machine(id); m != nil {
				m.System, m.Version = limitText(msg.System, 20), limitText(msg.Version, 20)
			}
			f.mu.Unlock()
		case "status":
			rep, ok := newReport(msg.Status)
			if !ok {
				continue
			}
			f.mu.Lock()
			if f.peers[id] == p {
				f.reports[id] = rep
				if m := f.machine(id); m != nil {
					if rep.status.System != "" {
						m.System = limitText(rep.status.System, 20)
					}
					if rep.status.Version != "" {
						m.Version = limitText(rep.status.Version, 20)
					}
				}
			}
			f.mu.Unlock()
			f.hub.poke()
		case "result":
			p.mu.Lock()
			c := p.waiting[msg.ID]
			delete(p.waiting, msg.ID)
			p.mu.Unlock()
			if c != nil {
				c <- cmdResult{OK: msg.OK, Denied: msg.Denied, Error: msg.Error}
			}
		}
	}
}

// newReport reads a status a machine sent. Only the fields of webStatus
// are kept, everything else it might have sent is dropped.
func newReport(raw json.RawMessage) (*fleetReport, bool) {
	var st webStatus
	if len(raw) == 0 || json.Unmarshal(raw, &st) != nil {
		return nil, false
	}
	st.Fleet, st.Machine = nil, nil
	rep := &fleetReport{status: st, blocked: len(st.Temp) + len(st.Perma), changes: "none"}
	for _, a := range st.Attempts {
		rep.lastHour += a.LastHour
		if a.State == "watching" {
			rep.watching++
		}
	}
	if st.ServerLink != nil {
		switch st.ServerLink.Changes {
		case "ban", "all":
			rep.changes = st.ServerLink.Changes
		}
	}
	return rep, true
}

// allows reports whether a ServerChanges value permits an action.
func allows(changes, action string) bool {
	switch changes {
	case "all":
		return true
	case "ban":
		// an update is a signed program of the makers, never an older one:
		// it changes no setting, so it needs no more trust than a ban
		return action == "ban" || action == "update"
	}
	return false
}

// command sends a command to a machine and waits for its answer. The
// errors are for the person in front of the web UI.
func (f *fleet) command(id, action, value string, wait time.Duration) error {
	f.mu.Lock()
	m := f.machine(id)
	if m == nil {
		f.mu.Unlock()
		return errors.New("this machine is not in the list any more")
	}
	name, p, rep := m.Name, f.peers[id], f.reports[id]
	if p == nil {
		f.mu.Unlock()
		return fmt.Errorf("%s is offline", name)
	}
	if rep != nil && !allows(rep.changes, action) {
		f.mu.Unlock()
		return fmt.Errorf("%s does not allow this (ServerChanges in its config.xml)", name)
	}
	f.nextCmd++
	n := f.nextCmd
	f.mu.Unlock()

	c := make(chan cmdResult, 1)
	p.mu.Lock()
	p.waiting[n] = c
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, n)
		p.mu.Unlock()
	}()
	msg, _ := json.Marshal(agentMessage{Type: "cmd", ID: n, Action: action, Value: value})
	if err := p.ws.WriteText(msg); err != nil {
		return fmt.Errorf("%s is offline", name)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case res := <-c:
		switch {
		case res.OK:
			return nil
		case res.Denied:
			return fmt.Errorf("%s does not allow this (ServerChanges in its config.xml)", name)
		default:
			return fmt.Errorf("%s: %s", name, res.Error)
		}
	case <-p.done:
		return fmt.Errorf("%s went offline before it answered", name)
	case <-timer.C:
		return fmt.Errorf("%s did not answer within %d seconds", name, int(wait/time.Second))
	}
}

// tick is called by the service every check: it keeps "last seen" in
// machines.json fresh enough for "banwarden server list".
func (f *fleet) tick(now time.Time) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.peers) > 0 && now.Sub(f.saved) >= time.Minute {
		f.save(now)
	}
}

// offerUpdates tells every connected machine with a lower version than the
// published release (a rebuild of the same version only with the button), and lets the server install updates, that there is
// one. The machine then downloads, checks and installs it by itself. Each
// connection hears of a release once; a machine that reconnects hears again.
func (f *fleet) offerUpdates(release *updateManifest) {
	if f == nil || release == nil {
		return
	}
	key := release.key()
	type notice struct {
		p       *fleetPeer
		name, v string
	}
	var send []notice
	f.mu.Lock()
	for id, p := range f.peers {
		m, rep := f.machine(id), f.reports[id]
		if m == nil || rep == nil || p.offered == key || !allows(rep.changes, "update") {
			continue
		}
		if v := offerUpdate(release, m.Version, rep.status.Build); v != "" && versionLess(m.Version, v) {
			p.offered = key
			send = append(send, notice{p, m.Name, v})
		}
	}
	f.mu.Unlock()
	for _, n := range send {
		msg, _ := json.Marshal(agentMessage{Type: "update", Version: n.v})
		if n.p.ws.WriteText(msg) == nil {
			f.log("server: machine %s was told that version %s is available", n.name, n.v)
		}
	}
}

// closeAll ends every machine connection (the server was turned off).
func (f *fleet) closeAll() {
	if f == nil {
		return
	}
	now := time.Now()
	f.mu.Lock()
	peers := f.peers
	f.peers = map[string]*fleetPeer{}
	for _, m := range f.data.Machines {
		if m.Online {
			m.Online, m.LastSeen = false, now
		}
	}
	f.save(now)
	f.mu.Unlock()
	for _, p := range peers {
		p.ws.Close()
	}
	f.hub.poke()
}

// ---- what the web UI shows

type webMachine struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Online           bool      `json:"online"`
	LastSeen         time.Time `json:"lastSeen,omitzero"`
	System           string    `json:"system,omitempty"`
	Version          string    `json:"version,omitempty"`
	Blocked          int       `json:"blocked"`
	AttemptsLastHour int       `json:"attemptsLastHour"`
	Watching         int       `json:"watching"`
	Changes          string    `json:"changes"`          // its ServerChanges, "" = not reported yet
	Known            bool      `json:"known"`            // it sent a status since the service started
	Update           string    `json:"update,omitempty"` // the published version it can be updated to
	build            string    // SHA-256 of its program
}

type webFleet struct {
	Port     int          `json:"port"`
	Host     string       `json:"host,omitempty"`     // a guess of this server's address, for the join command
	Address  string       `json:"address,omitempty"`  // the ServerAddress setting, if set
	OpenPort string       `json:"openPort,omitempty"` // how to open the port in the firewall
	Self     webMachine   `json:"self"`
	Release  string       `json:"release,omitempty"` // the version published for the machines
	Proxied  bool         `json:"proxied,omitempty"` // this page came through the reverse proxy: machines can use its address
	Machines []webMachine `json:"machines"`
}

// rows returns the machines for the web UI, sorted by name.
func (f *fleet) rows() []webMachine {
	out := []webMachine{}
	if f == nil {
		return out
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.data.Machines {
		out = append(out, f.rowLocked(m))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (f *fleet) rowLocked(m *fleetMachine) webMachine {
	row := webMachine{ID: m.ID, Name: m.Name, Online: f.peers[m.ID] != nil, LastSeen: m.LastSeen, System: m.System, Version: m.Version}
	if rep := f.reports[m.ID]; rep != nil {
		row.Blocked, row.AttemptsLastHour, row.Watching, row.Changes, row.Known = rep.blocked, rep.lastHour, rep.watching, rep.changes, true
		row.build = rep.status.Build
	}
	return row
}

// machineStatus is the last status of a machine as the web UI shows it.
// ok is false for an unknown id.
func (f *fleet) machineStatus(id string) (webStatus, webMachine, bool) {
	if f == nil {
		return webStatus{}, webMachine{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.machine(id)
	if m == nil {
		return webStatus{}, webMachine{}, false
	}
	row := f.rowLocked(m)
	st := webStatus{System: m.System, Version: m.Version}
	if rep := f.reports[id]; rep != nil {
		st = rep.status
	}
	return st, row, true
}

// ---- starting and stopping the port

// syncServer starts or stops the server port after config.xml was (re)loaded.
func (a *app) syncServer(ctx context.Context) {
	want := 0
	if a.cfg != nil {
		want = a.cfg.ServerPort
	}
	if want == a.serverPort && (want == 0 || a.server != nil) {
		return
	}
	if a.server != nil {
		a.server.Close()
		a.server = nil
		a.fleet.closeAll()
		a.logf("server stopped, machines cannot connect")
	}
	a.serverPort = want
	if want == 0 {
		return
	}
	cert, print, err := ensureCert(a.dir)
	if err != nil {
		a.logf("server not started: %v", err)
		return
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(want))
	if err != nil {
		a.logf("server not started: %v (change <ServerPort> in config.xml)", err)
		return
	}
	srv := &http.Server{
		Handler:           a.fleet.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{GetCertificate: certGetter(a.dir, cert), MinVersion: tls.VersionTLS12},
		// HTTP/1.1 only: the machine connection (WebSocket) needs it
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	a.server = srv
	go srv.ServeTLS(ln, "", "")
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	a.logf("server on port %d (HTTPS), add a machine with: %s server invite", want, exeName)
	a.logf("server certificate fingerprint (SHA-256): %s", print)
}

// ---- command line

// setGlobal writes one value of the Global part of config.xml. The running
// service reloads the file at its next check.
// envOwned reports a setting that the .env file decides: writing it to
// config.xml would change nothing.
func envOwned(dir, name string) error {
	raw, err := os.ReadFile(filepath.Join(dir, core.EnvFile))
	if err != nil {
		return nil
	}
	env, _ := core.ParseEnv(raw)
	if k := core.EnvName(name); k != "" {
		if _, ok := env[k]; ok {
			return fmt.Errorf("%s is set in %s (%s), change it there", name, filepath.Join(dir, core.EnvFile), k)
		}
	}
	return nil
}

func setGlobal(dir, name, value string) error {
	if err := envOwned(dir, name); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.xml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		data, err = defaultConfig(), nil
	}
	if err != nil {
		return err
	}
	out, err := core.SetGlobalValue(data, name, value)
	if err != nil {
		return err
	}
	if cfg, err := core.ParseConfig(out); err == nil {
		for _, w := range cfg.Warnings {
			if strings.HasPrefix(w, name) {
				return errors.New(w)
			}
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func setServerPort(dir string, port int) error {
	return setGlobal(dir, "ServerPort", strconv.Itoa(port))
}

// findMachine finds a machine by id or by name (any case).
func findMachine(d fleetData, key string) *fleetMachine {
	for _, m := range d.Machines {
		if m.ID == key {
			return m
		}
	}
	for _, m := range d.Machines {
		if strings.EqualFold(m.Name, key) {
			return m
		}
	}
	return nil
}

// onlineInFile reports what machines.json says about a connection. The
// service refreshes it every minute while a machine is connected.
func onlineInFile(m *fleetMachine, now time.Time) bool {
	return m.Online && now.Sub(m.LastSeen) < 3*time.Minute
}

// serverCommand is "banwarden server [on [port] | off | invite | list | remove <name>]".
func serverCommand(args []string) error {
	dir, err := ensureDataDir()
	if err != nil {
		return err
	}
	action := ""
	if len(args) > 0 {
		action = strings.ToLower(args[0])
	}
	cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	port := 0
	if cfg != nil {
		port = cfg.ServerPort
	}
	now := time.Now()
	switch action {
	case "on":
		p := defaultServerPort
		if len(args) > 1 {
			if p, err = strconv.Atoi(args[1]); err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("%q is not a port number", args[1])
			}
		}
		if err := setServerPort(dir, p); err != nil {
			return err
		}
		fmt.Printf("The server is on (HTTPS, port %d).\n\n", p)
		fmt.Printf("1. Open the port in the firewall of this server and of your provider:\n   %s\n", openPortHint(p))
		fmt.Printf("2. Add a machine:\n   %s server invite\n", exeName)
		offerAdminSetup(dir)
	case "off":
		if err := setServerPort(dir, 0); err != nil {
			return err
		}
		fmt.Println("The server is off. The machines stay in the list and connect again when you turn it on.")
	case "invite", "join", "add":
		return serverInvite(dir, args[1:], port)
	case "list", "":
		d, err := readFleetData(dir)
		if err != nil {
			return fmt.Errorf("cannot read %s: %w", machinesFile, err)
		}
		if action == "" {
			if port == 0 {
				fmt.Println("The server is off. It lets other machines connect to this one, so that its web UI shows them all.")
				fmt.Printf("Turn it on and add a machine with: %s server invite\n", exeName)
				if len(d.Machines) > 0 {
					fmt.Printf("%d machine(s) are in the list and connect again when it is on.\n", len(d.Machines))
				}
				return nil
			}
			online := 0
			for _, m := range d.Machines {
				if onlineInFile(m, now) {
					online++
				}
			}
			fmt.Printf("The server is on (HTTPS, port %d). Machines online: %d of %d.\n", port, online, len(d.Machines))
			fmt.Printf("Show them with: %s server list   Add one with: %s server invite\n", exeName, exeName)
			return nil
		}
		if len(d.Machines) == 0 {
			fmt.Printf("No machines yet. Add one with: %s server invite\n", exeName)
			return nil
		}
		sort.Slice(d.Machines, func(i, j int) bool { return strings.ToLower(d.Machines[i].Name) < strings.ToLower(d.Machines[j].Name) })
		fmt.Printf("%-24s %-20s %-8s %-8s %s\n", "NAME", "ID", "SYSTEM", "VERSION", "STATE")
		for _, m := range d.Machines {
			state := "offline"
			switch {
			case onlineInFile(m, now):
				state = "online"
			case !m.LastSeen.IsZero():
				state = "offline, last seen " + m.LastSeen.Local().Format("2006-01-02 15:04")
			case port == 0:
				state = "offline (the server is off)"
			}
			fmt.Printf("%-24s %-20s %-8s %-8s %s\n", m.Name, m.ID, m.System, m.Version, state)
		}
	case "remove", "delete", "rm":
		if len(args) != 2 {
			return fmt.Errorf("usage: %s server remove <name or id>", exeName)
		}
		d, err := readFleetData(dir)
		if err != nil {
			return fmt.Errorf("cannot read %s: %w", machinesFile, err)
		}
		m := findMachine(d, args[1])
		if m == nil {
			return fmt.Errorf("no machine %q. Show them with: %s server list", args[1], exeName)
		}
		if err := appendFleetRequest(dir, "remove "+m.ID); err != nil {
			return err
		}
		fmt.Printf("Queued: remove %s. The running service applies it and drops the connection at its next check.\n", m.Name)
		fmt.Printf("To connect again, the machine needs a new join command; on the machine, \"%s leave\" removes the link.\n", "banwarden")
	default:
		return fmt.Errorf("use: %s server [on [port] | off | invite [address] | list | remove <name>]", exeName)
	}
	return nil
}

// serverInvite prints a join command. If the server is off it offers to
// turn it on first, like linkCommand does for remote viewing.
func serverInvite(dir string, args []string, port int) error {
	yes, host := false, ""
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-y", "--yes":
			yes = true
		default:
			host = a
		}
	}
	turnedOn := false
	if port == 0 {
		fmt.Println("The server is off. With it on, other machines connect to this one over HTTPS")
		fmt.Printf("(port %d) and the web UI here shows them all. Only this machine opens a port.\n", defaultServerPort)
		if !yes && !askYes("Turn it on now?") {
			fmt.Printf("Nothing was changed. To turn it on without the question: %s server invite --yes\n", exeName)
			return nil
		}
		// The answer is kept for the case that Windows has to repeat this
		// command as Administrator, where nobody can be asked again.
		if !yes {
			os.Args = append(os.Args, "--yes")
		}
		port = defaultServerPort
		if err := setServerPort(dir, port); err != nil {
			return err
		}
		turnedOn = true
		fmt.Println("The server is on.")
	}
	cert, _, err := ensureCert(dir)
	if err != nil {
		return err
	}
	secret, err := queueInvite(dir, time.Now())
	if err != nil {
		return err
	}
	guessed := host == ""
	if guessed {
		if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil && cfg.ServerAddress != "" {
			host, guessed = cfg.ServerAddress, false
		} else {
			host = ownAddress()
		}
	}
	if !core.ServerAddressOK(host) {
		return fmt.Errorf("%q is not a name or an address", host)
	}
	target, code := joinTarget(host, port, secret, cert)
	proxied := strings.HasPrefix(host, "https://")

	listening := waitForPort(port, 3*time.Second)
	if !listening && turnedOn {
		fmt.Print("Waiting for the service to open the port ...")
		listening = waitForPort(port, 45*time.Second)
		fmt.Println()
	}
	fmt.Printf("\nRun this on the machine that should join (as root with sudo, or banwarden.exe on Windows):\n\n")
	fmt.Printf("  banwarden join %s %s\n\n", target, code)
	fmt.Println("- It works once and must be used within 15 minutes.")
	if proxied {
		fmt.Println("- The machine connects through the reverse proxy at that address and checks")
		fmt.Println("  its certificate like a browser does. Remote viewing must be on, with the")
		fmt.Printf("  proxy in front of it (deploy/nginx). Port %d needs no opening.\n", port)
		if publishedManifest(dir) != nil {
			sh, ps := installCommands(target, code)
			fmt.Printf("\nBanWarden is not on the machine yet? One line downloads it from this server,\ninstalls it, joins and starts it.\n\n  Linux and macOS:\n  %s\n\n  Windows, in PowerShell opened as Administrator:\n  %s\n", sh, ps)
		}
		offerAdminSetup(dir)
		return nil
	}
	fmt.Println("- The code holds the key of this server's certificate, so the machine")
	fmt.Println("  connects to this server only, and nobody can listen in between.")
	if guessed {
		fmt.Printf("- If the machine reaches this server under another address than %s, change it in\n  the command, or run: %s server invite <address or name>\n", host, exeName)
	}
	fmt.Printf("- Port %d must be open in the firewall of this server and of your provider:\n  %s\n", port, openPortHint(port))
	if !listening {
		fmt.Printf("\nNote: nothing answers on port %d yet. Is the BanWarden service running? Check with: %s status\n", port, exeName)
	}
	offerAdminSetup(dir)
	return nil
}

// serverAddress is the address for join commands: the one that is set,
// else the address of this computer.
func serverAddress(cfg *core.Config) string {
	if cfg.ServerAddress != "" {
		return cfg.ServerAddress
	}
	return ownAddress()
}

// offerUpdate returns the published version if a machine with this version
// and program can be updated to it, else "".
func offerUpdate(m *updateManifest, version, build string) string {
	if m == nil || build == "" || m.hasBuild(build) || versionLess(m.Version, version) {
		return ""
	}
	return m.Version
}

// joinTarget returns the address and the code for a join command. address
// is a name or IP address (the machine then connects to the ServerPort and
// checks the key of this server), or the https address of a reverse proxy
// in front of the remote port (the machine then checks its certificate
// like a browser does).
func joinTarget(address string, port int, secret string, cert tls.Certificate) (url, code string) {
	if strings.HasPrefix(address, "https://") {
		return strings.TrimRight(address, "/"), joinCode(secret, caPin)
	}
	return "https://" + net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port)), joinCode(secret, keyPin(cert))
}
