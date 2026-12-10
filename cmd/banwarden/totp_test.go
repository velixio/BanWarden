package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// shippedPasswordIterations is the PBKDF2 work of the program as shipped.
// It is read before TestMain lowers it for speed.
var shippedPasswordIterations = passwordIterations

func TestMain(m *testing.M) {
	// Every sign-in in the tests hashes a password; 600 000 rounds each
	// would make them slow. TestPasswordHash checks the real number.
	passwordIterations = 1000
	os.Exit(m.Run())
}

// RFC 4226, appendix D: the HOTP values of the test key for counters 0 to 9.
func TestHOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := hotp(key, uint64(i), 6); got != w {
			t.Fatalf("counter %d: %s, want %s", i, got, w)
		}
	}
}

// RFC 6238, appendix B: the SHA-1 values (8 digits, 30 second periods).
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		if got := hotp(key, uint64(totpStep(time.Unix(unix, 0))), 8); got != want {
			t.Fatalf("time %d: %s, want %s", unix, got, want)
		}
	}
}

func TestTOTPMatch(t *testing.T) {
	key := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	cur := totpStep(now)
	code := func(step int64) string { return hotp(key, uint64(step), totpDigits) }

	// the current period and one on each side are accepted
	for _, d := range []int64{-1, 0, 1} {
		if step, ok := totpMatch(key, code(cur+d), now, 0); !ok || step != cur+d {
			t.Fatalf("period %+d: %d %v", d, step, ok)
		}
	}
	// two periods away is too far
	for _, d := range []int64{-2, 2} {
		if _, ok := totpMatch(key, code(cur+d), now, 0); ok {
			t.Fatalf("period %+d must be refused", d)
		}
	}
	// replay: the period that was used, and older ones, are refused
	if _, ok := totpMatch(key, code(cur), now, cur); ok {
		t.Fatal("a used code must be refused")
	}
	if _, ok := totpMatch(key, code(cur-1), now, cur); ok {
		t.Fatal("a code older than the used one must be refused")
	}
	if step, ok := totpMatch(key, code(cur+1), now, cur); !ok || step != cur+1 {
		t.Fatal("the next code must still work")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := totpMatch(key, bad, now, 0); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestTOTPSecretText(t *testing.T) {
	s, err := newTOTPSecret()
	if err != nil || len(s) != 32 || strings.ContainsAny(s, "=018") {
		t.Fatalf("secret %q %v", s, err)
	}
	raw, err := decodeTOTPSecret(strings.ToLower(groupSecret(s)))
	if err != nil || len(raw) != totpSecretSize {
		t.Fatalf("typed secret: %d bytes, %v", len(raw), err)
	}
	if g := groupSecret("ABCDEFGHIJ"); g != "ABCD EFGH IJ" {
		t.Fatalf("groups: %q", g)
	}
	if u := totpURI("ABCD", "web 1"); u != "otpauth://totp/BanWarden:web%201?secret=ABCD&issuer=BanWarden" {
		t.Fatalf("uri: %q", u)
	}
}

func TestRecoveryCodes(t *testing.T) {
	a := &adminAccount{TOTPSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}
	codes, err := a.newRecoveryCodes()
	if err != nil || len(codes) != recoveryCount || len(a.Recovery) != recoveryCount {
		t.Fatalf("codes: %v %v", codes, err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 14 || c[4] != '-' || c[9] != '-' || seen[c] || strings.ContainsAny(c, "01lio") {
			t.Fatalf("code %q", c)
		}
		seen[c] = true
		for _, h := range a.Recovery {
			if strings.Contains(h, c) {
				t.Fatal("only hashes are kept")
			}
		}
	}
	now := time.Now()
	// typed in another form: upper case, without dashes, with spaces
	typed := strings.ToUpper(strings.ReplaceAll(codes[3], "-", " "))
	step, idx, ok := a.matchCode(typed, now)
	if !ok || idx < 0 || step != 0 {
		t.Fatalf("recovery code: %d %d %v", step, idx, ok)
	}
	a.useCode(step, idx)
	if _, _, ok := a.matchCode(codes[3], now); ok || len(a.Recovery) != recoveryCount-1 {
		t.Fatal("a recovery code works once")
	}
	if _, _, ok := a.matchCode(codes[4], now); !ok {
		t.Fatal("the other codes still work")
	}
	if _, _, ok := a.matchCode("aaaa-bbbb-cccc", now); ok {
		t.Fatal("an unknown code was accepted")
	}
}

func TestPasswordHash(t *testing.T) {
	if shippedPasswordIterations != 600_000 {
		t.Fatalf("PBKDF2 iterations of new hashes: %d, want 600000", shippedPasswordIterations)
	}
	// one hash with the real work, as the program makes it
	passwordIterations = shippedPasswordIterations
	h, err := newPasswordHash("correct horse battery")
	passwordIterations = 1000
	if err != nil || h.Algo != passwordAlgo || h.Iterations != 600_000 {
		t.Fatalf("hash: %+v %v", h, err)
	}
	if !h.verify("correct horse battery") || h.verify("correct horse batterz") || h.verify("") {
		t.Fatal("verify")
	}
	if h.outdated() {
		t.Fatal("a hash with the current work is not outdated")
	}
	if !strings.Contains(string(mustJSON(t, h)), `"iterations": 600000`) {
		t.Fatal("the parameters must be stored with the hash")
	}

	weak, _ := newPasswordHash("correct horse battery")
	if weak.Iterations != 1000 || !weak.verify("correct horse battery") {
		t.Fatal("a hash with other parameters must still verify")
	}
	passwordIterations = 2000
	if !weak.outdated() {
		t.Fatal("a hash with less work than now is outdated")
	}
	passwordIterations = 1000

	// damaged hashes never match, also not with an empty password
	for _, bad := range []passwordHash{{}, {Algo: "md5", Iterations: 1000, Salt: weak.Salt, Hash: weak.Hash},
		{Algo: passwordAlgo, Iterations: 1 << 40, Salt: weak.Salt, Hash: weak.Hash}, {Algo: passwordAlgo, Iterations: 1000, Salt: "!!", Hash: weak.Hash}} {
		if bad.verify("correct horse battery") || bad.verify("") {
			t.Fatalf("damaged hash accepted: %+v", bad)
		}
	}
}

func TestCheckNewPassword(t *testing.T) {
	for pw, ok := range map[string]bool{
		"short":                 false,
		"elevenchars":           false,
		"Password1234":          false, // common, any case
		"aaaaaaaaaaaaaaa":       false,
		"tänzer im mondschein":  true,
		"correct horse battery": true,
	} {
		if err := checkNewPassword(pw); (err == nil) != ok {
			t.Fatalf("%q: %v", pw, err)
		}
	}
}
