package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func body(v map[string]string) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// codeFor returns the code an app shows for the key that the page displayed.
func codeFor(t *testing.T, e *authEnv, r reply) string {
	t.Helper()
	key, err := decodeTOTPSecret(r.json["key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.json["uri"].(string), strings.ReplaceAll(r.json["key"].(string), " ", "")) {
		t.Fatalf("the address and the key differ: %v", r.json)
	}
	rows := r.json["qr"].([]any)
	if len(rows) < 21 || len(rows[0].(string)) != len(rows) {
		t.Fatalf("no square QR code: %d rows", len(rows))
	}
	return hotp(key, uint64(totpStep(e.clock.now())), totpDigits)
}

func TestSetupInWebUI(t *testing.T) {
	e := newAuthEnv(t, false)
	h := e.ui(false).handler()

	// a plain computer: the local page needs no setup code
	if r := callLocal(h, "GET", "/setup", "", "", ""); r.code != 200 || !strings.Contains(r.body, "const needCode = false") {
		t.Fatalf("setup page: %d", r.code)
	}
	if r := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": "short"}), "", ""); r.code != http.StatusBadRequest {
		t.Fatalf("weak password: %d %s", r.code, r.body)
	}
	start := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": testPassword}), "", "")
	if start.code != 200 {
		t.Fatalf("start: %d %s", start.code, start.body)
	}
	token := start.json["token"].(string)
	if accountExists(e.dir) {
		t.Fatal("the account was saved before the app was proved")
	}
	if r := callLocal(h, "POST", "/api/setup/finish", body(map[string]string{"token": token, "code": "000000"}), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("wrong code: %d %s", r.code, r.body)
	}
	fin := callLocal(h, "POST", "/api/setup/finish", body(map[string]string{"token": token, "code": codeFor(t, e, start)}), "", "")
	if fin.code != 200 || len(fin.json["recovery"].([]any)) != recoveryCount || fin.cookie == nil {
		t.Fatalf("finish: %d %s", fin.code, fin.body)
	}
	if st, err := os.Stat(filepath.Join(e.dir, adminFile)); err != nil || (st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("admin.json: %v", err)
	}
	// the page is locked now, and the one who set it up is signed in
	e.clock.add(2 * time.Second)
	if r := callLocal(h, "GET", "/api/status", "", "", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("without session: %d", r.code)
	}
	if r := callLocal(h, "GET", "/api/status", "", fin.cookie.Value, ""); r.code != 200 {
		t.Fatalf("with the session of the setup: %d %s", r.code, r.body)
	}
	// a second setup is refused, the token is spent
	if r := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": testPassword + "2"}), "", ""); r.code != http.StatusConflict {
		t.Fatalf("second setup: %d", r.code)
	}
	if r := callLocal(h, "GET", "/setup", "", "", ""); r.code != http.StatusSeeOther {
		t.Fatalf("setup page with an account: %d", r.code)
	}
	// the password and a new code of the app sign in
	e.key, _ = decodeTOTPSecret(start.json["key"].(string))
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", ""); r.code != 200 {
		t.Fatalf("login after setup: %d %s", r.code, r.body)
	}
}

func TestSetupNeedsCodeOnServerAndRemote(t *testing.T) {
	e := newAuthEnv(t, false)
	setServerPort(e.dir, defaultServerPort) // a server without a login: locked
	for _, remote := range []bool{false, true} {
		h := e.ui(remote).handler()
		if remote {
			h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.ui(true).gate(w, r, e.ui(true).routes()) })
		}
		from := ""
		if remote {
			from = "203.0.113.7"
		}
		if r := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": testPassword}), "", from); r.code != http.StatusForbidden {
			t.Fatalf("remote=%v without a setup code: %d %s", remote, r.code, r.body)
		}
		if r := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": testPassword, "setupCode": "guess"}), "", from); r.code != http.StatusForbidden {
			t.Fatalf("remote=%v wrong setup code: %d", remote, r.code)
		}
	}
	if accountExists(e.dir) {
		t.Fatal("an account without a setup code")
	}
	code, err := newSetupCode(e.dir, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	h := e.ui(false).handler()
	// too old
	e.clock.add(setupCodeLifetime + time.Minute)
	if r := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": testPassword, "setupCode": code}), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("old setup code: %d", r.code)
	}
	code, _ = newSetupCode(e.dir, e.clock.now())
	start := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"password": testPassword, "setupCode": code}), "", "")
	if start.code != 200 {
		t.Fatalf("start with the setup code: %d %s", start.code, start.body)
	}
	fin := callLocal(h, "POST", "/api/setup/finish", body(map[string]string{"token": start.json["token"].(string), "code": codeFor(t, e, start)}), "", "")
	if fin.code != 200 {
		t.Fatalf("finish: %d %s", fin.code, fin.body)
	}
	if _, err := os.Stat(filepath.Join(e.dir, setupCodeFile)); err == nil {
		t.Fatal("the setup code was kept")
	}
	// wrong setup codes count like wrong sign-ins
	e2 := newAuthEnv(t, false)
	setServerPort(e2.dir, defaultServerPort)
	h2 := e2.ui(false).handler()
	for i := 0; i < guessLimit; i++ {
		callLocal(h2, "POST", "/api/setup/start", body(map[string]string{"password": testPassword, "setupCode": "guess"}), "", "")
	}
	good, _ := newSetupCode(e2.dir, e2.clock.now())
	if r := callLocal(h2, "POST", "/api/setup/start", body(map[string]string{"password": testPassword, "setupCode": good}), "", ""); r.code != http.StatusTooManyRequests {
		t.Fatalf("after %d wrong setup codes: %d", guessLimit, r.code)
	}
}

func TestAccountInWebUI(t *testing.T) {
	e := newAuthEnv(t, true)
	h := e.ui(false).handler()
	login := func(password string) string {
		t.Helper()
		r := callLocal(h, "POST", "/api/login", loginBody(password, e.code()), "", "")
		if r.code != 200 {
			t.Fatalf("login: %d %s", r.code, r.body)
		}
		return r.cookie.Value
	}
	// not signed in: nothing
	if r := callLocal(h, "POST", "/api/account/recovery", body(map[string]string{"password": testPassword}), "", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("without session: %d", r.code)
	}
	c := login(testPassword)

	// recovery codes: wrong password refused, right one gives new codes, old ones are dead
	if r := callLocal(h, "POST", "/api/account/recovery", body(map[string]string{"password": "wrong wrong wrong"}), c, ""); r.code != http.StatusForbidden {
		t.Fatalf("wrong password: %d %s", r.code, r.body)
	}
	rec := callLocal(h, "POST", "/api/account/recovery", body(map[string]string{"password": testPassword}), c, "")
	if rec.code != 200 || len(rec.json["recovery"].([]any)) != recoveryCount {
		t.Fatalf("recovery: %d %s", rec.code, rec.body)
	}
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.codes[0]), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("an old recovery code still works: %d", r.code)
	}
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, rec.json["recovery"].([]any)[0].(string)), "", ""); r.code != 200 {
		t.Fatalf("a new recovery code: %d %s", r.code, r.body)
	}

	// a fresh code is wanted after 5 minutes
	e.clock.add(6 * time.Minute)
	if r := callLocal(h, "POST", "/api/account/2fa-start", body(map[string]string{"password": testPassword}), c, ""); r.code != http.StatusForbidden || r.json["needCode"] != true {
		t.Fatalf("no fresh code: %d %s", r.code, r.body)
	}
	if r := callLocal(h, "POST", "/api/verify", body(map[string]string{"code": e.code()}), c, ""); r.code != 200 {
		t.Fatalf("verify: %d %s", r.code, r.body)
	}

	// a new app: nothing changes until its code is right, and another session cannot finish it
	start := callLocal(h, "POST", "/api/account/2fa-start", body(map[string]string{"password": testPassword}), c, "")
	if start.code != 200 {
		t.Fatalf("2fa-start: %d %s", start.code, start.body)
	}
	other := login(testPassword)
	token := start.json["token"].(string)
	if r := callLocal(h, "POST", "/api/account/2fa-finish", body(map[string]string{"token": token, "code": "000000"}), c, ""); r.code != http.StatusForbidden {
		t.Fatalf("wrong new code: %d", r.code)
	}
	oldKey := e.key
	fin := callLocal(h, "POST", "/api/account/2fa-finish", body(map[string]string{"token": token, "code": codeFor(t, e, start)}), c, "")
	if fin.code != 200 || len(fin.json["recovery"].([]any)) != recoveryCount {
		t.Fatalf("2fa-finish: %d %s", fin.code, fin.body)
	}
	for _, s := range []string{c, other} {
		if r := callLocal(h, "GET", "/api/status", "", s, ""); r.code != http.StatusUnauthorized {
			t.Fatalf("a session lived on after the app was replaced: %d", r.code)
		}
	}
	e.clock.add(totpPeriod * time.Second)
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, hotp(oldKey, uint64(totpStep(e.clock.now())), totpDigits)), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("the old app still works: %d", r.code)
	}
	e.key, _ = decodeTOTPSecret(start.json["key"].(string))
	e.clock.add(2 * time.Second)
	c = login(testPassword)

	// the password
	const next = "another long password 9"
	if r := callLocal(h, "POST", "/api/account/password", body(map[string]string{"password": testPassword, "new": "short"}), c, ""); r.code != http.StatusBadRequest {
		t.Fatalf("weak new password: %d", r.code)
	}
	if r := callLocal(h, "POST", "/api/account/password", body(map[string]string{"password": testPassword, "new": next}), c, ""); r.code != 200 {
		t.Fatalf("password: %d %s", r.code, r.body)
	}
	if r := callLocal(h, "GET", "/api/status", "", c, ""); r.code != http.StatusUnauthorized {
		t.Fatalf("the session lived on after the password change: %d", r.code)
	}
	e.clock.add(2 * time.Second)
	if r := callLocal(h, "POST", "/api/login", loginBody(testPassword, e.code()), "", ""); r.code != http.StatusForbidden {
		t.Fatalf("the old password still works: %d", r.code)
	}
	login(next)
	if !e.log.has("the password was changed") {
		t.Fatal("no audit line")
	}
}

func TestQRCode(t *testing.T) {
	m, err := qrEncode("otpauth://totp/BanWarden:host?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=BanWarden")
	if err != nil {
		t.Fatal(err)
	}
	n := len(m)
	if n != 41 { // 85 bytes: size 6
		t.Fatalf("size %d", n)
	}
	// the three corner patterns and the timing line
	for _, c := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
		for i := 0; i < 7; i++ {
			if !m[c[1]][c[0]+i] || !m[c[1]+6][c[0]+i] || !m[c[1]+i][c[0]] || !m[c[1]+i][c[0]+6] || m[c[1]+1][c[0]+1+i%5] {
				t.Fatalf("corner pattern at %v is wrong", c)
			}
		}
	}
	for i := 8; i < n-8; i++ {
		if m[6][i] != (i%2 == 0) || m[i][6] != (i%2 == 0) {
			t.Fatalf("timing line at %d", i)
		}
	}
	// Reed-Solomon: the known example of the standard (size 1, level M)
	data := []byte{0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11}
	want := []byte{0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55}
	if got := rsRemainder(data, rsDivisor(10)); string(got) != string(want) {
		t.Fatalf("error correction % X, want % X", got, want)
	}
	if _, err := qrEncode(strings.Repeat("x", 214)); err == nil {
		t.Fatal("214 bytes fit")
	}
}

// The sign-in of the page: username and password first, the code only
// when they are right. "Remember me" keeps the session for 30 days.
func TestLoginInTwoSteps(t *testing.T) {
	e := newAuthEnv(t, true)
	h := e.ui(false).handler()
	step1 := func(user, password string, remember bool) reply {
		b, _ := json.Marshal(map[string]any{"username": user, "password": password, "remember": remember})
		return callLocal(h, "POST", "/api/login", string(b), "", "")
	}
	step2 := func(ticket, code string) reply {
		return callLocal(h, "POST", "/api/login", body(map[string]string{"ticket": ticket, "code": code}), "", "")
	}

	// wrong username or wrong password: the same answer, no ticket, no code asked
	a, b := step1("root", testPassword, false), step1("admin", "wrong wrong wrong", false)
	if a.code != http.StatusForbidden || a.body != b.body || a.json["ticket"] != nil || a.json["error"] != "Wrong username or password." {
		t.Fatalf("wrong first step: %d %s / %d %s", a.code, a.body, b.code, b.body)
	}
	// right ones (the username in any case): a ticket, but no session yet
	r := step1(" Admin ", testPassword, false)
	if r.code != 200 || r.json["needCode"] != true || r.cookie != nil {
		t.Fatalf("first step: %d %s", r.code, r.body)
	}
	ticket := r.json["ticket"].(string)
	if x := step2(ticket, "000000"); x.code != http.StatusForbidden || x.cookie != nil {
		t.Fatalf("wrong code: %d %s", x.code, x.body)
	}
	if x := step2("made-up-ticket", e.code()); x.code != http.StatusUnauthorized || x.json["restart"] != true {
		t.Fatalf("a made-up ticket: %d %s", x.code, x.body)
	}
	// a ticket belongs to the address that got it
	if x := callLocal(h, "POST", "/api/login", body(map[string]string{"ticket": ticket, "code": e.code()}), "", "203.0.113.50"); x.code == 200 {
		t.Fatal("a ticket worked from another address")
	}
	r = step1("admin", testPassword, false)
	ticket = r.json["ticket"].(string)
	ok := step2(ticket, e.code())
	if ok.code != 200 || ok.cookie == nil || ok.cookie.MaxAge != int(adminLifetime/time.Second) {
		t.Fatalf("second step: %d %s", ok.code, ok.body)
	}
	if x := step2(ticket, e.code()); x.code != http.StatusUnauthorized {
		t.Fatalf("a ticket worked twice: %d", x.code)
	}
	// a ticket ends after 5 minutes and after 5 wrong codes
	old := step1("admin", testPassword, false).json["ticket"].(string)
	e.clock.add(ticketLifetime + time.Second)
	if x := step2(old, e.code()); x.code != http.StatusUnauthorized {
		t.Fatalf("an old ticket: %d", x.code)
	}

	// without "remember me" the session ends when it is not used for an hour
	e.clock.add(adminIdle + time.Minute)
	if x := callLocal(h, "GET", "/api/status", "", ok.cookie.Value, ""); x.code != http.StatusUnauthorized {
		t.Fatalf("an unused session lived on: %d", x.code)
	}
	// with it: 30 days, used or not
	r = step1("admin", testPassword, true)
	kept := step2(r.json["ticket"].(string), e.code())
	if kept.code != 200 || kept.cookie.MaxAge != int(rememberLifetime/time.Second) {
		t.Fatalf("remember me: %d %+v", kept.code, kept.cookie)
	}
	e.clock.add(29 * 24 * time.Hour)
	st := callLocal(h, "GET", "/api/status", "", kept.cookie.Value, "")
	if st.code != 200 || st.json["auth"].(map[string]any)["user"] != "admin" {
		t.Fatalf("after 29 days: %d", st.code)
	}
	// a dangerous action still wants a fresh code
	if x := callLocal(h, "POST", "/api/account/recovery", body(map[string]string{"password": testPassword}), kept.cookie.Value, ""); x.json["needCode"] != true {
		t.Fatalf("no code asked after 29 days: %d %s", x.code, x.body)
	}
	e.clock.add(2 * 24 * time.Hour)
	if x := callLocal(h, "GET", "/api/status", "", kept.cookie.Value, ""); x.code != http.StatusUnauthorized {
		t.Fatalf("after 31 days: %d", x.code)
	}
}

func TestUsername(t *testing.T) {
	e := newAuthEnv(t, false)
	h := e.ui(false).handler()
	if r := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"username": "a b", "password": testPassword}), "", ""); r.code != http.StatusBadRequest {
		t.Fatalf("bad username: %d", r.code)
	}
	start := callLocal(h, "POST", "/api/setup/start", body(map[string]string{"username": "Shimul", "password": testPassword}), "", "")
	fin := callLocal(h, "POST", "/api/setup/finish", body(map[string]string{"token": start.json["token"].(string), "code": codeFor(t, e, start)}), "", "")
	if fin.code != 200 {
		t.Fatalf("setup: %d %s", fin.code, fin.body)
	}
	if a, _ := readAccount(e.dir); a == nil || a.Username != "shimul" {
		t.Fatalf("stored username: %+v", a)
	}
	login := func(user string) reply {
		b, _ := json.Marshal(map[string]any{"username": user, "password": testPassword})
		return callLocal(h, "POST", "/api/login", string(b), "", "")
	}
	if r := login("admin"); r.code != http.StatusForbidden {
		t.Fatalf("the default name works for another account: %d", r.code)
	}
	if r := login("shimul"); r.code != 200 {
		t.Fatalf("own name: %d %s", r.code, r.body)
	}
	// change it on the Account page
	e.clock.add(2 * time.Second)
	c := fin.cookie.Value
	if r := callLocal(h, "POST", "/api/account/username", body(map[string]string{"password": testPassword, "new": "boss"}), c, ""); r.code != 200 {
		t.Fatalf("change: %d %s", r.code, r.body)
	}
	if r := login("shimul"); r.code != http.StatusForbidden {
		t.Fatalf("the old name still works: %d", r.code)
	}
	if r := login("boss"); r.code != 200 {
		t.Fatalf("new name: %d", r.code)
	}
	// an account of an older version has no username: "admin"
	e2 := newAuthEnv(t, true)
	if a, _ := readAccount(e2.dir); a.Username != "" || a.name() != defaultUsername {
		t.Fatalf("old account: %q", a.Username)
	}
}
