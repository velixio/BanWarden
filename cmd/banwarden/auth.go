package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"banwarden/core"
)

// Who may use the web UI. There are three modes, decided at every request
// from admin.json and config.xml, so a change on the command line counts
// at once:
//
//   - login: admin.json exists. The local page and the remote port both
//     show a sign-in page; every /api/ call and the live connection need a
//     signed-in session. One-time links are not used.
//   - locked: a server (<ServerPort>) without an admin login. The web UI
//     only says how to set one up. The port the machines connect to is not
//     affected.
//   - open: everything else, as before: the local page needs no login,
//     the remote port uses one-time links. <DevMode> makes a server open
//     too, with a warning on the page.
//
// Sessions of both kinds (links and sign-ins) are kept in one store,
// remoteAuth, with only hashes of the cookies, in remote-sessions.json; a
// restart of the service keeps them.

const (
	localCookie   = "bw_local" // the local page; the remote port uses remoteCookie
	adminLifetime = 12 * time.Hour
	adminIdle     = 60 * time.Minute
	// "Remember me": the session of this browser lasts this long and does
	// not end for not being used. Dangerous actions still ask for a code.
	rememberLifetime = 30 * 24 * time.Hour
	// between the password and the code of a sign-in
	ticketLifetime = 5 * time.Minute
	ticketTries    = 5
	ticketMax      = 64
	activityEvery  = time.Minute     // activity is written at most this often
	stepUpLifetime = 5 * time.Minute // a code confirms dangerous actions this long
	brakeLimit     = 20              // more wrong sign-ins from all addresses ...
	brakeWindow    = 10 * time.Minute
	brakeTime      = 5 * time.Minute // ... stop all sign-ins this long
)

//go:embed login.html
var loginPage []byte

// ---- sessions

type remoteSession struct {
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	// a signed-in session of the admin; otherwise one opened with a link
	Admin    bool      `json:"admin,omitempty"`
	LastSeen time.Time `json:"lastSeen,omitzero"` // updated at most once a minute
	Verified time.Time `json:"verified,omitzero"` // the last code entered in this session
	Addr     string    `json:"addr,omitempty"`
	Remember bool      `json:"remember,omitempty"` // "Remember me": 30 days, no idle end
}

type remoteAuth struct {
	dir   string
	admin *adminStore
	clock func() time.Time // tests set it

	mu       sync.Mutex
	Sessions map[string]remoteSession `json:"sessions"`   // by hash of the cookie
	Used     map[string]time.Time     `json:"used_links"` // by hash of the link secret
	guesses  map[netip.Addr][]time.Time
	fails    []time.Time // wrong sign-ins of all addresses, for the brake
	brakeEnd time.Time

	tickets map[string]*loginTicket // by hash; password right, code to come
	pending pendingStore            // authenticator secrets shown but not yet proved (account_web.go)

	// the last config.xml that could be read: a broken file must not
	// unlock a server
	cfgRead    bool
	serverMode bool
	devMode    bool
}

func loadRemoteAuth(dir string) *remoteAuth {
	a := &remoteAuth{dir: dir, admin: newAdminStore(dir)}
	if data, err := os.ReadFile(filepath.Join(dir, remoteSessionsFile)); err == nil {
		json.Unmarshal(data, a)
	}
	if a.Sessions == nil {
		a.Sessions = map[string]remoteSession{}
	}
	if a.Used == nil {
		a.Used = map[string]time.Time{}
	}
	a.guesses = map[netip.Addr][]time.Time{}
	return a
}

func (a *remoteAuth) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

// save is called with the lock held.
func (a *remoteAuth) save(now time.Time) {
	validAfter := a.admin.validAfter()
	for h, s := range a.Sessions {
		if !now.Before(s.Expires) || (s.Admin && !adminAlive(s, now, validAfter)) {
			delete(a.Sessions, h)
		}
	}
	for h, at := range a.Used {
		if now.Sub(at) > 48*time.Hour {
			delete(a.Used, h)
		}
	}
	writeJSONFile(filepath.Join(a.dir, remoteSessionsFile), a)
}

func adminAlive(s remoteSession, now, validAfter time.Time) bool {
	return s.Admin && now.Before(s.Expires) && (s.Remember || now.Sub(s.LastSeen) < adminIdle) && s.Created.After(validAfter)
}

// guess counts a wrong link, sign-in or code (when count is set) and
// returns how many this address sent within the window.
func (a *remoteAuth) guess(ip netip.Addr, now time.Time, count bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := a.guesses[ip][:0]
	for _, at := range a.guesses[ip] {
		if now.Sub(at) < guessWindow {
			keep = append(keep, at)
		}
	}
	if count {
		keep = append(keep, now)
	}
	if len(keep) == 0 {
		delete(a.guesses, ip)
	} else {
		a.guesses[ip] = keep
	}
	return len(keep)
}

// countFail counts a wrong sign-in for the brake. started reports that it
// started the brake now.
func (a *remoteAuth) countFail(now time.Time) (n int, started bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := a.fails[:0]
	for _, at := range a.fails {
		if now.Sub(at) < brakeWindow {
			keep = append(keep, at)
		}
	}
	a.fails = append(keep, now)
	if len(a.fails) > brakeLimit && !now.Before(a.brakeEnd) {
		a.brakeEnd = now.Add(brakeTime)
		return len(a.fails), true
	}
	return len(a.fails), false
}

func (a *remoteAuth) braked(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return now.Before(a.brakeEnd)
}

// startAdmin makes a signed-in session. The code used to sign in counts as
// the first confirmation of a dangerous action.
func (a *remoteAuth) startAdmin(ip netip.Addr, now time.Time, remember bool) (string, error) {
	cookie, err := newSecret(32)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Sessions[hashSecret(cookie)] = remoteSession{Admin: true, Created: now, Expires: now.Add(sessionLength(remember)),
		LastSeen: now, Verified: now, Addr: ip.String(), Remember: remember}
	a.save(now)
	return cookie, nil
}

func sessionLength(remember bool) time.Duration {
	if remember {
		return rememberLifetime
	}
	return adminLifetime
}

// loginTicket stands for a username and password that were right, until
// the code of the app follows.
type loginTicket struct {
	ip       netip.Addr
	created  time.Time
	tries    int
	remember bool
}

func (a *remoteAuth) newTicket(ip netip.Addr, now time.Time, remember bool) (string, error) {
	token, err := newSecret(24)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, t := range a.tickets {
		if now.Sub(t.created) >= ticketLifetime {
			delete(a.tickets, k)
		}
	}
	if len(a.tickets) >= ticketMax {
		return "", errors.New("Too many sign-ins were started. Wait a few minutes.")
	}
	if a.tickets == nil {
		a.tickets = map[string]*loginTicket{}
	}
	a.tickets[hashSecret(token)] = &loginTicket{ip: ip, created: now, remember: remember}
	return token, nil
}

// useTicket checks a ticket for the second step. spend reports the result
// of the code: a right code or the last wrong one ends the ticket.
func (a *remoteAuth) useTicket(token string, ip netip.Addr, now time.Time) (t *loginTicket, spend func(ok bool)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := hashSecret(token)
	t = a.tickets[k]
	if t == nil || t.ip != ip || now.Sub(t.created) >= ticketLifetime {
		delete(a.tickets, k)
		return nil, nil
	}
	return t, func(ok bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if t.tries++; ok || t.tries >= ticketTries {
			delete(a.tickets, k)
		}
	}
}

// adminSession checks the hash of a session cookie and counts the request
// as activity.
func (a *remoteAuth) adminSession(h string, now time.Time) bool {
	validAfter := a.admin.validAfter()
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.Sessions[h]
	if !ok || !adminAlive(s, now, validAfter) {
		return false
	}
	if now.Sub(s.LastSeen) >= activityEvery {
		s.LastSeen = now
		a.Sessions[h] = s
		a.save(now)
	}
	return true
}

// fresh reports whether a code was entered in the session a short time ago.
func (a *remoteAuth) fresh(h string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.Sessions[h]
	return ok && !s.Verified.IsZero() && now.Sub(s.Verified) < stepUpLifetime && !now.Before(s.Verified)
}

func (a *remoteAuth) markVerified(h string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.Sessions[h]; ok {
		s.Verified = now
		a.Sessions[h] = s
		a.save(now)
	}
}

// end ends one session.
func (a *remoteAuth) end(h string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.Sessions[h]; ok {
		delete(a.Sessions, h)
		a.save(now)
	}
}

// countAdminSessions counts the signed-in sessions in the file, for
// "banwarden admin status".
func countAdminSessions(dir string, validAfter, now time.Time) int {
	var stored struct {
		Sessions map[string]remoteSession `json:"sessions"`
	}
	if data, err := os.ReadFile(filepath.Join(dir, remoteSessionsFile)); err == nil {
		json.Unmarshal(data, &stored)
	}
	n := 0
	for _, s := range stored.Sessions {
		if adminAlive(s, now, validAfter) {
			n++
		}
	}
	return n
}

// ---- the mode

type authMode struct {
	required bool // admin.json exists: sign in
	locked   bool // a server without an admin login
	devMode  bool // <DevMode> on and no admin login: open, with a warning
}

func (a *remoteAuth) mode() authMode {
	if a.admin.exists() {
		return authMode{required: true}
	}
	cfg, err := core.LoadConfig(filepath.Join(a.dir, "config.xml"))
	a.mu.Lock()
	switch {
	case err == nil:
		a.cfgRead, a.serverMode, a.devMode = true, cfg.ServerPort != 0, cfg.DevMode
	case os.IsNotExist(err):
		a.cfgRead, a.serverMode, a.devMode = true, false, false // the defaults
	}
	read, server, dev := a.cfgRead, a.serverMode, a.devMode
	a.mu.Unlock()
	if !read || (server && !dev) {
		return authMode{locked: true}
	}
	return authMode{devMode: dev}
}

// ---- who sent a request

const (
	accessOpen  = iota // no login needed
	accessLink         // a session opened with a one-time link
	accessAdmin        // a signed-in session
)

type access struct {
	kind int
	hash string // of the session cookie
	ip   netip.Addr
}

type accessKey struct{}

func accessOf(r *http.Request) *access {
	a, _ := r.Context().Value(accessKey{}).(*access)
	return a
}

// signedIn reports whether the request comes from a signed-in session.
func signedIn(r *http.Request) bool {
	a := accessOf(r)
	return a != nil && a.kind == accessAdmin
}

// authStore returns the session store; tests may leave it out.
func (ui *webUI) authStore() *remoteAuth {
	ui.authOnce.Do(func() {
		if ui.auth == nil {
			ui.auth = loadRemoteAuth(ui.dir)
		}
	})
	return ui.auth
}

func (ui *webUI) cookieName() string {
	if ui.remote {
		return remoteCookie
	}
	return localCookie
}

func (ui *webUI) log(format string, args ...any) {
	if ui.logf != nil {
		ui.logf(format, args...)
	}
}

func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

// securityHeaders are sent with every answer of the local and the remote web UI.
func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
}

func lockedPage(w http.ResponseWriter) {
	remotePage(w, http.StatusForbidden, "Set up the admin login",
		"This computer is a BanWarden server. <a href=\"/setup\">Set up the admin login</a> first.")
}

func serveLogin(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusUnauthorized)
	w.Write(loginPage)
}

// gate lets a request through to the page and its API, or answers it
// itself: with the sign-in page, the locked page, or a refusal.
func (ui *webUI) gate(w http.ResponseWriter, r *http.Request, next http.Handler) {
	auth := ui.authStore()
	switch r.URL.Path {
	case "/api/login":
		ui.login(w, r)
		return
	case "/api/logout":
		ui.logout(w, r)
		return
	case "/setup", "/api/setup/start", "/api/setup/finish":
		ui.setup(w, r)
		return
	}
	now := auth.now()
	ip, _ := clientIP(r)
	acc := &access{kind: accessOpen, ip: ip}
	switch m := auth.mode(); {
	case m.locked:
		if isAPI(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "This computer is a BanWarden server. Set up the admin login first: " + exeName + " admin setup", "locked": true})
		} else if r.URL.Path == "/" && r.Method == http.MethodGet {
			ui.serveSetup(w, http.StatusForbidden)
		} else {
			lockedPage(w)
		}
		return
	case m.required:
		c, _ := r.Cookie(ui.cookieName())
		if c == nil || c.Value == "" || !auth.adminSession(hashSecret(c.Value), now) {
			if r.URL.Path == "/" && r.Method == http.MethodGet {
				serveLogin(w)
			} else {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Sign in first.", "login": true})
			}
			return
		}
		acc.kind, acc.hash = accessAdmin, hashSecret(c.Value)
	case ui.remote:
		c, _ := r.Cookie(remoteCookie)
		if c == nil || !auth.valid(c.Value, now) {
			remotePage(w, http.StatusUnauthorized, "BanWarden",
				"To look at this server, make a link on it with <code>"+exeName+" link</code> and open it here. A session lasts 12 hours.")
			return
		}
		acc.kind, acc.hash = accessLink, hashSecret(c.Value)
	}
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessKey{}, acc)))
}

// stillAllowed checks again whether the request may go on: the live
// connection asks this every time it wakes up. An open page counts as
// activity of its session.
func (ui *webUI) stillAllowed(r *http.Request) bool {
	acc := accessOf(r)
	if acc == nil {
		return true // not behind the gate (tests of single handlers)
	}
	auth := ui.authStore()
	now := auth.now()
	m := auth.mode()
	switch acc.kind {
	case accessAdmin:
		return m.required && auth.adminSession(acc.hash, now)
	case accessLink:
		return !m.required && !m.locked && auth.validHash(acc.hash, now)
	}
	return !m.required && !m.locked
}

// needCode refuses a dangerous action of a signed-in session that did not
// enter a code within the last minutes. The page then asks for one.
func (ui *webUI) needCode(w http.ResponseWriter, r *http.Request) bool {
	acc := accessOf(r)
	if acc == nil || acc.kind != accessAdmin {
		return false
	}
	if ui.authStore().fresh(acc.hash, ui.authStore().now()) {
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "Enter a code of your authenticator app to confirm this.", "needCode": true})
	return true
}

// audit writes a change to the log: every change of a signed-in session,
// and every change sent to another machine.
func (ui *webUI) audit(r *http.Request, format string, args ...any) {
	acc := accessOf(r)
	who := "web UI"
	ip, _ := clientIP(r)
	if acc != nil && acc.kind == accessAdmin {
		who = "admin"
	}
	ui.log(who+" %s: "+format, append([]any{ip}, args...)...)
}

// ---- sign in, sign out, codes

// wrongLogin counts a wrong password or code: the fifth of one address
// within 10 minutes bans it (like a wrong link), and more than 20 of all
// addresses stop all sign-ins for a while.
func (ui *webUI) wrongLogin(ip netip.Addr, now time.Time, what string) {
	auth := ui.authStore()
	n := auth.guess(ip, now, true)
	ui.log("admin %s: %s", ip, what)
	if n == guessLimit {
		if ip.IsLoopback() {
			ui.log("admin %s: %d wrong sign-ins or codes, refused for 10 minutes (this computer is never banned)", ip, n)
		} else {
			ui.log("admin %s: %d wrong sign-ins or codes, banning it", ip, n)
			appendRequest(ui.dir, "ban", ip)
			if ui.wake != nil {
				ui.wake()
			}
		}
	}
	if total, started := auth.countFail(now); started {
		ui.log("admin: %d wrong sign-ins from all addresses within 10 minutes, all sign-ins are refused for 5 minutes", total)
	}
}

func (ui *webUI) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return
	}
	auth := ui.authStore()
	now := auth.now()
	ip, _ := clientIP(r)
	if !auth.mode().required {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No admin login is set up on this computer."})
		return
	}
	if auth.guess(ip, now, false) >= guessLimit {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many wrong sign-ins. This address is blocked."})
		return
	}
	if auth.braked(now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many wrong sign-ins from many addresses. Signing in is paused for 5 minutes."})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
		Ticket   string `json:"ticket"`   // the second step: what the first step answered
		Remember bool   `json:"remember"` // stay signed in on this browser for 30 days
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	remember := body.Remember
	switch {
	case body.Ticket != "":
		// step 2: the code, after the username and password were right
		t, spend := auth.useTicket(body.Ticket, ip, now)
		if t == nil || auth.admin.validAfter().After(t.created) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "That took too long. Sign in again.", "restart": true})
			return
		}
		ok := auth.admin.checkCode(body.Code, now)
		spend(ok)
		if !ok {
			ui.wrongLogin(ip, now, "wrong code at sign-in")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Wrong code."})
			return
		}
		remember = t.remember
	case body.Code != "":
		// everything in one request (scripts)
		if !auth.admin.login(body.Username, body.Password, body.Code, now) {
			ui.wrongLogin(ip, now, "wrong sign-in")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Wrong username, password or code."})
			return
		}
	default:
		// step 1: username and password. The code is asked only when they are right.
		if !auth.admin.checkPassword(body.Username, body.Password) {
			ui.wrongLogin(ip, now, "wrong username or password")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Wrong username or password."})
			return
		}
		ticket, err := auth.newTicket(ip, now, body.Remember)
		if err != nil {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"needCode": true, "ticket": ticket})
		return
	}
	cookie, err := auth.startAdmin(ip, now, remember)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ui.cookieName(), Value: cookie, Path: "/", MaxAge: int(sessionLength(remember) / time.Second),
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
	where := "this computer"
	if ui.remote {
		where = "the remote port"
	}
	if remember {
		where += ", remembered for 30 days"
	}
	ui.log("admin %s: %s signed in on %s", ip, auth.admin.username(), where)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (ui *webUI) clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: ui.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
}

func (ui *webUI) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return
	}
	auth := ui.authStore()
	now := auth.now()
	if c, _ := r.Cookie(ui.cookieName()); c != nil && c.Value != "" {
		h := hashSecret(c.Value)
		if auth.adminSession(h, now) {
			ip, _ := clientIP(r)
			ui.log("admin %s: signed out", ip)
		}
		auth.end(h, now)
	}
	ui.clearCookie(w, r)
	ui.hub.poke() // its live connection ends
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// verify takes a code that confirms dangerous actions for a few minutes.
func (ui *webUI) verify(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return
	}
	acc := accessOf(r)
	if acc == nil || acc.kind != accessAdmin {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Only a signed-in session confirms with a code."})
		return
	}
	auth := ui.authStore()
	now := auth.now()
	if auth.guess(acc.ip, now, false) >= guessLimit {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many wrong codes. This address is blocked."})
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !auth.admin.checkCode(body.Code, now) {
		ui.wrongLogin(acc.ip, now, "wrong code to confirm an action")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Wrong code."})
		return
	}
	auth.markVerified(acc.hash, now)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// logoutAll ends every signed-in session, this one too.
func (ui *webUI) logoutAll(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-BanWarden") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing header"})
		return
	}
	if !signedIn(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No admin login is set up on this computer."})
		return
	}
	if ui.needCode(w, r) {
		return
	}
	auth := ui.authStore()
	now := auth.now()
	if err := auth.admin.endSessions(now); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.mu.Lock()
	auth.save(now) // drops the ended sessions from the file
	auth.mu.Unlock()
	ui.audit(r, "signed out everywhere")
	ui.clearCookie(w, r)
	ui.hub.poke()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
