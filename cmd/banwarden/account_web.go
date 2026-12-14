package main

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The admin login in the web UI: setting it up, and changing it later.
//
// Setting it up means that whoever does it becomes the admin, so it needs
// a proof of being the owner of the computer. On the local page of a
// computer that is not a server there is none to ask for: without an admin
// login that page is open anyway. Everywhere else (the remote port, and a
// server that is locked until it has a login) it is a setup code, made
// with "banwarden admin code" by somebody who is root or Administrator.

//go:embed setup.html
var setupPage []byte

const (
	setupCodeFile     = "setup-code.json"
	setupCodeLifetime = time.Hour
	pendingLifetime   = 10 * time.Minute
	pendingTries      = 5
	pendingMax        = 8
)

type setupCode struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// newSetupCode makes a setup code, stores its hash and returns the code.
func newSetupCode(dir string, now time.Time) (string, error) {
	code, err := newSecret(12)
	if err != nil {
		return "", err
	}
	return code, writeJSONFile(filepath.Join(dir, setupCodeFile), setupCode{Hash: hashSecret(code), Expires: now.Add(setupCodeLifetime)})
}

func setupCodeOK(dir, code string, now time.Time) bool {
	data, err := os.ReadFile(filepath.Join(dir, setupCodeFile))
	if err != nil {
		return false
	}
	var sc setupCode
	if json.Unmarshal(data, &sc) != nil || sc.Hash == "" || !now.Before(sc.Expires) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashSecret(code)), []byte(sc.Hash)) == 1
}

// pendingSecret is an authenticator secret that was shown but not yet
// proved with a code. Nothing is saved before that.
type pendingSecret struct {
	username string        // of a new account
	password *passwordHash // set for a new account
	session  string        // set for a new secret of an account: the session that asked
	secret   string
	tries    int
	expires  time.Time
}

type pendingStore struct {
	mu sync.Mutex
	m  map[string]*pendingSecret
}

func (p *pendingStore) add(ps *pendingSecret, now time.Time) (string, error) {
	token, err := newSecret(18)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.m {
		if !now.Before(v.expires) {
			delete(p.m, k)
		}
	}
	if len(p.m) >= pendingMax {
		return "", errors.New("Too many setups were started. Wait 10 minutes.")
	}
	if p.m == nil {
		p.m = map[string]*pendingSecret{}
	}
	ps.expires = now.Add(pendingLifetime)
	p.m[hashSecret(token)] = ps
	return token, nil
}

// prove checks the code of the app against a pending secret. ok = the
// secret is proved and taken out; gone = start again.
func (p *pendingStore) prove(token, code string, now time.Time) (ps *pendingSecret, step int64, ok, gone bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := hashSecret(token)
	ps = p.m[k]
	if ps == nil || !now.Before(ps.expires) {
		delete(p.m, k)
		return nil, 0, false, true
	}
	key, _ := decodeTOTPSecret(ps.secret)
	if step, ok = totpMatch(key, normalizeCode(code), now, 0); ok {
		delete(p.m, k)
		return ps, step, true, false
	}
	if ps.tries++; ps.tries >= pendingTries {
		delete(p.m, k)
		return nil, 0, false, true
	}
	return ps, 0, false, false
}

// shown is what the page needs to show a secret: the QR code, and the
// key to type where a camera is not at hand.
func shownSecret(token, secret string) (map[string]any, error) {
	host, _ := os.Hostname()
	uri := totpURI(secret, host)
	qr, err := qrRows(uri)
	if err != nil {
		return nil, err
	}
	return map[string]any{"token": token, "key": groupSecret(secret), "uri": uri, "qr": qr}, nil
}

// ---- the account in the service: changes

// create saves a new account. It fails if there is one already.
func (s *adminStore) create(a *adminAccount) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if accountExists(s.dir) {
		return errors.New("An admin login is set up already.")
	}
	return s.saveLocked(a)
}

// update changes the account, if password is its password.
func (s *adminStore) update(password string, change func(a *adminAccount) error) error {
	a, _ := s.current()
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	if a == nil {
		return errors.New("no admin login")
	}
	if !a.Password.verify(password) {
		return errWrongPassword
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.currentLocked()
	if cur == nil || cur.Password != a.Password {
		return errWrongPassword // changed meanwhile
	}
	next := *cur
	next.Recovery = append([]string(nil), cur.Recovery...)
	if err := change(&next); err != nil {
		return err
	}
	return s.saveLocked(&next)
}

var errWrongPassword = errors.New("Wrong password.")

// ---- requests

func jsonError(w http.ResponseWriter, status int, text string) {
	writeJSON(w, status, map[string]string{"error": text})
}

// post reads the body of a POST that the page itself sent.
func readPost(w http.ResponseWriter, r *http.Request, into any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return false
	}
	if r.Header.Get("X-BanWarden") != "1" {
		jsonError(w, http.StatusForbidden, "missing header")
		return false
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(into); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return false
	}
	return true
}

// setupNeedsCode: see the top of this file.
func (ui *webUI) setupNeedsCode() bool {
	return ui.remote || ui.authStore().mode().locked
}

func (ui *webUI) serveSetup(w http.ResponseWriter, status int) {
	need := "false"
	if ui.setupNeedsCode() {
		need = "true"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	w.Write(bytes.Replace(setupPage, []byte("NEED_SETUP_CODE"), []byte(need), 1))
}

// setup answers the pages and requests that make the first admin login.
// It runs in front of the gate: there is no session yet.
func (ui *webUI) setup(w http.ResponseWriter, r *http.Request) {
	auth := ui.authStore()
	now := auth.now()
	ip, _ := clientIP(r)
	if r.URL.Path == "/setup" {
		if auth.admin.exists() {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		ui.serveSetup(w, http.StatusOK)
		return
	}
	var body struct {
		SetupCode string `json:"setupCode"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		Token     string `json:"token"`
		Code      string `json:"code"`
	}
	if !readPost(w, r, &body) {
		return
	}
	if auth.admin.exists() {
		jsonError(w, http.StatusConflict, "An admin login is set up already. Sign in with it.")
		return
	}
	if auth.guess(ip, now, false) >= guessLimit || auth.braked(now) {
		jsonError(w, http.StatusTooManyRequests, "Too many wrong tries. Wait and try again.")
		return
	}
	switch r.URL.Path {
	case "/api/setup/start":
		if ui.setupNeedsCode() && !setupCodeOK(ui.dir, body.SetupCode, now) {
			ui.wrongLogin(ip, now, "wrong setup code")
			jsonError(w, http.StatusForbidden, "This setup code is not right or older than an hour. Make one on the server with: "+exeName+" admin code")
			return
		}
		username := cleanUsername(body.Username)
		if username == "" {
			username = defaultUsername
		}
		if err := checkUsername(username); err != nil {
			jsonError(w, http.StatusBadRequest, "Not accepted: "+err.Error()+".")
			return
		}
		if err := checkNewPassword(body.Password); err != nil {
			jsonError(w, http.StatusBadRequest, "Not accepted: "+err.Error()+".")
			return
		}
		ph, err := newPasswordHash(body.Password)
		if err != nil {
			jsonError(w, http.StatusInternalServerError, err.Error())
			return
		}
		ui.startSecret(w, &pendingSecret{username: username, password: &ph}, now)
	case "/api/setup/finish":
		ps, step, ok, gone := auth.pending.prove(body.Token, body.Code, now)
		if !ok {
			wrongAppCode(w, gone)
			return
		}
		if ps.password == nil {
			jsonError(w, http.StatusBadRequest, "bad request")
			return
		}
		a := &adminAccount{Username: ps.username, Password: *ps.password, TOTPSecret: ps.secret, LastStep: step, SessionsValidAfter: now, Created: now}
		codes, err := a.newRecoveryCodes()
		if err == nil {
			err = auth.admin.create(a)
		}
		if err != nil {
			jsonError(w, http.StatusInternalServerError, err.Error())
			return
		}
		os.Remove(filepath.Join(ui.dir, setupCodeFile))
		ui.log("admin %s: the admin login was set up in the web UI", ip)
		// the one who set it up is signed in
		if cookie, err := auth.startAdmin(ip, now.Add(time.Second), false); err == nil {
			http.SetCookie(w, &http.Cookie{Name: ui.cookieName(), Value: cookie, Path: "/", MaxAge: int(adminLifetime / time.Second),
				HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
		}
		ui.hub.poke()
		writeJSON(w, http.StatusOK, map[string]any{"recovery": codes})
	default:
		http.NotFound(w, r)
	}
}

func wrongAppCode(w http.ResponseWriter, gone bool) {
	if gone {
		writeJSON(w, http.StatusGone, map[string]any{"error": "Too many wrong codes, or more than 10 minutes passed. Start again.", "restart": true})
		return
	}
	jsonError(w, http.StatusForbidden, "That code is not right. Check that the clocks of the phone and of the server are correct.")
}

// startSecret makes a new authenticator secret and sends it to the page.
func (ui *webUI) startSecret(w http.ResponseWriter, ps *pendingSecret, now time.Time) {
	secret, err := newTOTPSecret()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ps.secret = secret
	token, err := ui.authStore().pending.add(ps, now)
	if err != nil {
		jsonError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	out, err := shownSecret(token, secret)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// account changes the admin login of the signed-in session: the password,
// the authenticator app, the recovery codes. Every change wants the
// password again and a fresh code.
func (ui *webUI) account(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"` // the current one
		New      string `json:"new"`
		Token    string `json:"token"`
		Code     string `json:"code"`
	}
	if !readPost(w, r, &body) {
		return
	}
	acc := accessOf(r)
	if acc == nil || acc.kind != accessAdmin {
		jsonError(w, http.StatusForbidden, "Sign in with the admin login first.")
		return
	}
	auth := ui.authStore()
	now := auth.now()
	if auth.guess(acc.ip, now, false) >= guessLimit {
		jsonError(w, http.StatusTooManyRequests, "Too many wrong tries. This address is blocked.")
		return
	}
	action := r.PathValue("action")
	if action != "2fa-finish" && ui.needCode(w, r) {
		return
	}
	fail := func(err error) {
		if errors.Is(err, errWrongPassword) {
			ui.wrongLogin(acc.ip, now, "wrong password to change the admin login")
			jsonError(w, http.StatusForbidden, "Wrong password.")
			return
		}
		jsonError(w, http.StatusInternalServerError, err.Error())
	}
	switch action {
	case "password":
		if err := checkNewPassword(body.New); err != nil {
			jsonError(w, http.StatusBadRequest, "Not accepted: "+err.Error()+".")
			return
		}
		ph, err := newPasswordHash(body.New)
		if err == nil {
			err = auth.admin.update(body.Password, func(a *adminAccount) error {
				a.Password, a.SessionsValidAfter = ph, now
				return nil
			})
		}
		if err != nil {
			fail(err)
			return
		}
		ui.audit(r, "the password was changed, all sessions ended")
		ui.endAll(w, r, now)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "username":
		name := cleanUsername(body.New)
		if err := checkUsername(name); err != nil {
			jsonError(w, http.StatusBadRequest, "Not accepted: "+err.Error()+".")
			return
		}
		if err := auth.admin.update(body.Password, func(a *adminAccount) error {
			a.Username = name
			return nil
		}); err != nil {
			fail(err)
			return
		}
		ui.audit(r, "the username was changed to %s", name)
		ui.hub.poke()
		writeJSON(w, http.StatusOK, map[string]string{"username": name})
	case "recovery":
		var codes []string
		err := auth.admin.update(body.Password, func(a *adminAccount) (err error) {
			codes, err = a.newRecoveryCodes()
			return err
		})
		if err != nil {
			fail(err)
			return
		}
		ui.audit(r, "new recovery codes were made")
		writeJSON(w, http.StatusOK, map[string]any{"recovery": codes})
	case "2fa-start":
		if err := auth.admin.update(body.Password, func(*adminAccount) error { return nil }); err != nil {
			fail(err)
			return
		}
		ui.startSecret(w, &pendingSecret{session: acc.hash}, now)
	case "2fa-finish":
		ps, step, ok, gone := auth.pending.prove(body.Token, body.Code, now)
		if !ok {
			wrongAppCode(w, gone)
			return
		}
		if ps.session == "" || ps.session != acc.hash {
			jsonError(w, http.StatusBadRequest, "bad request")
			return
		}
		var codes []string
		err := auth.admin.change(func(a *adminAccount) (err error) {
			a.TOTPSecret, a.LastStep, a.SessionsValidAfter = ps.secret, step, now
			codes, err = a.newRecoveryCodes()
			return err
		})
		if err != nil {
			fail(err)
			return
		}
		ui.audit(r, "the authenticator app and the recovery codes were replaced, all sessions ended")
		ui.endAll(w, r, now)
		writeJSON(w, http.StatusOK, map[string]any{"recovery": codes})
	default:
		http.NotFound(w, r)
	}
}

// change changes the account without asking for the password (the caller did).
func (s *adminStore) change(change func(a *adminAccount) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.currentLocked()
	if cur == nil {
		return errors.New("no admin login")
	}
	next := *cur
	next.Recovery = append([]string(nil), cur.Recovery...)
	if err := change(&next); err != nil {
		return err
	}
	return s.saveLocked(&next)
}

// endAll finishes a change that ended every session: this browser's too.
func (ui *webUI) endAll(w http.ResponseWriter, r *http.Request, now time.Time) {
	auth := ui.authStore()
	auth.mu.Lock()
	auth.save(now)
	auth.mu.Unlock()
	ui.clearCookie(w, r)
	ui.hub.poke()
}
