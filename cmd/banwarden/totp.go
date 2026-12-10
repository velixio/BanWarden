package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// The pieces of the admin login (admin.go): one-time codes of an
// authenticator app (TOTP, RFC 6238), the password hash and the recovery
// codes. Everything is the standard library, nothing else.

// ---- one-time codes

const (
	totpPeriod     = 30 // seconds per code
	totpDigits     = 6
	totpSecretSize = 20 // bytes, the size of an HMAC-SHA1 key (RFC 4226)
)

// b32 is the base32 of the authenticator apps: A-Z and 2-7, no padding.
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// hotp is the code for one counter value (RFC 4226).
func hotp(key []byte, counter uint64, digits int) string {
	mac := hmac.New(sha1.New, key)
	mac.Write(binary.BigEndian.AppendUint64(nil, counter))
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// totpStep is the number of the 30 second period a time is in.
func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// totpMatch checks a 6-digit code. It accepts the current period and the
// one before and after it (the clock of the phone may be a little off),
// but never a period at or before last: a code that was used once, or an
// older one, does not work again. It returns the period of the code.
func totpMatch(key []byte, code string, now time.Time, last int64) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	var found int64
	ok := false
	cur := totpStep(now)
	for step := cur - 1; step <= cur+1; step++ {
		if step <= last || step < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(step), totpDigits)), []byte(code)) == 1 {
			found, ok = step, true
		}
	}
	return found, ok
}

func newTOTPSecret() (string, error) {
	raw := make([]byte, totpSecretSize)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return b32.EncodeToString(raw), nil
}

// decodeTOTPSecret reads a secret as stored or as typed: any case, with
// or without spaces.
func decodeTOTPSecret(s string) ([]byte, error) {
	return b32.DecodeString(strings.ToUpper(strings.ReplaceAll(s, " ", "")))
}

// groupSecret writes the secret in groups of four, easier to type.
func groupSecret(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

// totpURI is the address that authenticator apps read from a QR code or
// accept pasted.
func totpURI(secret, host string) string {
	if host == "" {
		host = "server"
	}
	return "otpauth://totp/BanWarden:" + url.PathEscape(host) + "?secret=" + secret + "&issuer=BanWarden"
}

// ---- recovery codes

const (
	recoveryCount = 8
	// no 0/o, 1/l/i: a code written on paper must be readable
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

// newRecoveryCode returns a code like "k7d2-q9xm-4tfa" (about 59 bits).
func newRecoveryCode() (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for n := 0; n < 12; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		// 248 is the largest multiple of 31 below 256: no letter is more likely
		if buf[0] >= 248 {
			continue
		}
		if n == 4 || n == 8 {
			b.WriteByte('-')
		}
		b.WriteByte(recoveryAlphabet[int(buf[0])%len(recoveryAlphabet)])
		n++
	}
	return b.String(), nil
}

// recoveryHash is what admin.json keeps of a recovery code.
func recoveryHash(salt, code string) string {
	sum := sha256.Sum256([]byte(salt + ":" + code))
	return hex.EncodeToString(sum[:])
}

// normalizeCode takes what a person typed into the code field: "123 456",
// "K7D2-Q9XM-4TFA" and "k7d2q9xm4tfa" are all fine.
func normalizeCode(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == ' ' || r == '-' || r == '\t':
			return -1
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return r
	}, strings.TrimSpace(s))
}

// ---- password

const (
	passwordAlgo   = "pbkdf2-sha256"
	passwordMinLen = 12
)

// passwordIterations is the PBKDF2 work for new hashes. When it is raised,
// older hashes are made new at the next sign-in (passwordHash.outdated).
// Tests lower it to stay fast.
var passwordIterations = 600_000

type passwordHash struct {
	Algo       string `json:"algo"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"` // base64
	Hash       string `json:"hash"` // base64
}

func newPasswordHash(password string) (passwordHash, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return passwordHash{}, err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	if err != nil {
		return passwordHash{}, err
	}
	return passwordHash{Algo: passwordAlgo, Iterations: passwordIterations,
		Salt: base64.StdEncoding.EncodeToString(salt), Hash: base64.StdEncoding.EncodeToString(key)}, nil
}

// verify checks a password in constant time. A damaged hash does the same
// work and then fails, so the time never tells anything.
func (p passwordHash) verify(password string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(p.Salt)
	want, err2 := base64.StdEncoding.DecodeString(p.Hash)
	iter := p.Iterations
	usable := p.Algo == passwordAlgo && err1 == nil && err2 == nil && len(salt) >= 16 && len(want) == 32 &&
		iter >= 1000 && iter <= 50_000_000 // a huge number in a damaged file must not hang the service
	if !usable {
		salt, iter = make([]byte, 16), passwordIterations
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	return usable && err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// outdated reports that the hash is weaker than a new one would be.
func (p passwordHash) outdated() bool {
	return p.Algo != passwordAlgo || p.Iterations < passwordIterations
}

// commonPasswords are refused although they are long enough. A short list
// on purpose: it catches the first guesses of every attacker.
var commonPasswords = map[string]bool{
	"password1234": true, "password12345": true, "password123456": true, "passwordpassword": true,
	"password123!": true, "passw0rd1234": true, "p@ssw0rd1234": true, "p@ssword1234": true,
	"123456789012": true, "1234567890123": true, "12345678901234": true, "123456123456": true,
	"qwertyuiop12": true, "qwerty123456": true, "qwertyuiopasdf": true, "qwertzuiop12": true,
	"1q2w3e4r5t6y": true, "1qaz2wsx3edc": true, "zaq12wsxcde3": true, "azertyuiop12": true,
	"administrator": true, "administrator1": true, "adminadmin123": true, "admin1234567": true,
	"letmein12345": true, "iloveyou1234": true, "welcome12345": true, "changeme1234": true,
	"banwarden123": true, "banwarden1234": true, "abcdefghijkl": true, "abc123456789": true,
	"trustno1trustno1": true, "monkey123456": true, "football1234": true, "superman1234": true,
}

// checkNewPassword explains what is wrong with a new password, nil if it is fine.
func checkNewPassword(p string) error {
	if utf8.RuneCountInString(p) < passwordMinLen {
		return fmt.Errorf("the password must have at least %d characters", passwordMinLen)
	}
	if commonPasswords[strings.ToLower(p)] {
		return errors.New("this password is one of the first that attackers try. Choose another one")
	}
	if strings.Count(p, string([]rune(p)[:1])) == utf8.RuneCountInString(p) {
		return errors.New("the password is one character repeated. Choose another one")
	}
	return nil
}
