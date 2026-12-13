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
