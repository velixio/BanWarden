package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"banwarden/core"
)

// The admin login: one account in admin.json, a password and a code of an
// authenticator app. When admin.json exists, the local page and the remote
// viewing port both ask for it (auth.go). It is set up and changed on the
// command line only ("banwarden admin ..."): whoever may run that is the
// administrator of this computer anyway, and could replace admin.json.
//
// admin.json holds no password, only a slow hash of it. It does hold the
// secret of the authenticator app, which is needed to check codes, so it
// is a secret file that only administrators can read.

const adminFile = "admin.json"

type adminAccount struct {
	Username   string       `json:"username,omitempty"` // empty in files of older versions: "admin"
	Password   passwordHash `json:"password"`
	TOTPSecret string       `json:"totpSecret"` // base32
	// LastStep is the time period of the newest code that was accepted.
	// A code of this period or an older one is refused (replay).
	LastStep     int64    `json:"lastStep"`
	RecoverySalt string   `json:"recoverySalt"`
	Recovery     []string `json:"recovery"` // hashes of the recovery codes not used yet
	// Sessions made before this time are over ("sign out everywhere").
	SessionsValidAfter time.Time `json:"sessionsValidAfter"`
	Created            time.Time `json:"created"`
}

const defaultUsername = "admin"

// name is the username of the account.
func (a *adminAccount) name() string {
	if a.Username == "" {
		return defaultUsername
	}
	return a.Username
}

// cleanUsername writes a typed username as it is stored and compared:
// lower case, no spaces around it.
func cleanUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// checkUsername explains what is wrong with a new username, nil if it is fine.
func checkUsername(s string) error {
	if len(s) < 3 || len(s) > 32 {
		return errors.New("the username must have 3 to 32 characters")
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' || r == '@') {
			return errors.New("the username may have letters, digits and . - _ @ only")
		}
	}
	return nil
}

func (a *adminAccount) nameIs(typed string) bool {
	return subtle.ConstantTimeCompare([]byte(cleanUsername(typed)), []byte(a.name())) == 1
}

func readAccount(dir string) (*adminAccount, error) {
	data, err := os.ReadFile(filepath.Join(dir, adminFile))
	if err != nil {
		return nil, err
	}
	var a adminAccount
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", adminFile, err)
	}
	if _, err := decodeTOTPSecret(a.TOTPSecret); err != nil || a.TOTPSecret == "" {
		return nil, fmt.Errorf("%s is damaged: no usable code secret", adminFile)
	}
	return &a, nil
}

func writeAccount(dir string, a *adminAccount) error {
	return writeJSONFile(filepath.Join(dir, adminFile), a)
}

func accountExists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, adminFile))
	return err == nil || !errors.Is(err, os.ErrNotExist) // unreadable counts as there: never open up by mistake
}

// matchCode checks a code of the app or a recovery code. It returns the
// period of an app code, or the index of the recovery code.
func (a *adminAccount) matchCode(code string, now time.Time) (step int64, recovery int, ok bool) {
	code = normalizeCode(code)
	recovery = -1
	if len(code) == totpDigits {
		key, err := decodeTOTPSecret(a.TOTPSecret)
		if err != nil {
			return 0, -1, false
		}
		step, ok = totpMatch(key, code, now, a.LastStep)
		return step, -1, ok
	}
	if len(code) != 12 || a.RecoverySalt == "" {
		return 0, -1, false
	}
	h := recoveryHash(a.RecoverySalt, code[0:4]+"-"+code[4:8]+"-"+code[8:12])
	for i, r := range a.Recovery {
		if subtle.ConstantTimeCompare([]byte(r), []byte(h)) == 1 {
			recovery = i
		}
	}
	return 0, recovery, recovery >= 0
}

// useCode marks a matched code as used: an app code and every older one
// stop working, a recovery code is gone.
func (a *adminAccount) useCode(step int64, recovery int) {
	if recovery >= 0 {
		a.Recovery = append(a.Recovery[:recovery:recovery], a.Recovery[recovery+1:]...)
	} else if step > a.LastStep {
		a.LastStep = step
	}
}

// newRecoveryCodes makes the codes, sets their hashes and returns them for
// showing once.
func (a *adminAccount) newRecoveryCodes() ([]string, error) {
	salt, err := newSecret(16)
	if err != nil {
		return nil, err
	}
	a.RecoverySalt, a.Recovery = salt, nil
	codes := make([]string, recoveryCount)
	for i := range codes {
		if codes[i], err = newRecoveryCode(); err != nil {
			return nil, err
		}
		a.Recovery = append(a.Recovery, recoveryHash(salt, codes[i]))
	}
	return codes, nil
}

// ---- the account in the service

// adminStore is admin.json as the service sees it. The command line may
// change the file at any time; it is read again when it changed.
type adminStore struct {
	dir   string
	slots chan struct{} // password checks at the same time; each is slow on purpose

	mu   sync.Mutex
	key  string // modification time and size of the file read last
	acct *adminAccount
}

func newAdminStore(dir string) *adminStore {
	return &adminStore{dir: dir, slots: make(chan struct{}, 2)}
}

// current returns the account, and whether admin.json exists. An account
// that exists but cannot be read is (nil, true): nobody can sign in.
func (s *adminStore) current() (*adminAccount, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentLocked()
}

func (s *adminStore) currentLocked() (*adminAccount, bool) {
	st, err := os.Stat(filepath.Join(s.dir, adminFile))
	if errors.Is(err, os.ErrNotExist) {
		s.key, s.acct = "", nil
		return nil, false
	}
	if err != nil {
		return nil, true
	}
	key := st.ModTime().String() + fmt.Sprint(st.Size())
	if key != s.key {
		a, _ := readAccount(s.dir)
		s.key, s.acct = key, a
	}
	return s.acct, true
}

func (s *adminStore) exists() bool {
	_, ok := s.current()
	return ok
}

// validAfter is the time before which sessions are over.
func (s *adminStore) validAfter() time.Time {
	a, ok := s.current()
	switch {
	case !ok:
		return time.Time{}
	case a == nil:
		return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) // unreadable: no session is valid
	}
	return a.SessionsValidAfter
}

// saveLocked writes a changed account and remembers it as read.
func (s *adminStore) saveLocked(a *adminAccount) error {
	if err := writeAccount(s.dir, a); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Join(s.dir, adminFile)); err == nil {
		s.key = st.ModTime().String() + fmt.Sprint(st.Size())
	}
	s.acct = a
	return nil
}

// login checks a password and a code. Both are always checked, and the
// password check costs the same whether it is right or wrong, so the time
// of the answer tells nothing. A used code is spent only when both are right.
func (s *adminStore) login(username, password, code string, now time.Time) bool {
	a, _ := s.current()
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	if a == nil {
		passwordHash{}.verify(password) // the same work
		return false
	}
	pwOK := a.Password.verify(password) && a.nameIs(username)

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.currentLocked()
	if cur == nil || cur.Password != a.Password {
		return false // changed on the command line meanwhile
	}
	step, recovery, codeOK := cur.matchCode(code, now)
	if !pwOK || !codeOK {
		return false
	}
	next := *cur
	next.Recovery = append([]string(nil), cur.Recovery...)
	next.useCode(step, recovery)
	if next.Password.outdated() {
		if h, err := newPasswordHash(password); err == nil {
			next.Password = h
		}
	}
	// Without saving, the code could be used again after a restart: refuse.
	return s.saveLocked(&next) == nil
}

// checkPassword checks a username and a password, the first step of the
// sign-in. It costs the same whether they are right or wrong.
func (s *adminStore) checkPassword(username, password string) bool {
	a, _ := s.current()
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	if a == nil {
		passwordHash{}.verify(password) // the same work
		return false
	}
	ok := a.Password.verify(password)
	return a.nameIs(username) && ok
}

// username returns the username of the account, "" if there is none.
func (s *adminStore) username() string {
	if a, _ := s.current(); a != nil {
		return a.name()
	}
	return ""
}

// checkCode checks a code alone (a signed-in session confirms an action)
// and spends it.
func (s *adminStore) checkCode(code string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.currentLocked()
	if cur == nil {
		return false
	}
	step, recovery, ok := cur.matchCode(code, now)
	if !ok {
		return false
	}
	next := *cur
	next.Recovery = append([]string(nil), cur.Recovery...)
	next.useCode(step, recovery)
	return s.saveLocked(&next) == nil
}

// endSessions ends every session ("sign out everywhere").
func (s *adminStore) endSessions(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.currentLocked()
	if cur == nil {
		return errors.New("no admin login")
	}
	next := *cur
	next.SessionsValidAfter = now
	return s.saveLocked(&next)
}

// ---- command line

// console asks the person at the terminal. Tests answer with a script.
type console interface {
	terminal() bool
	password(prompt string) (string, error) // not shown while typed
	line(prompt string) (string, error)
}

// stdin is shared by every question, so no typed answer is lost in a buffer.
var stdin = bufio.NewReader(os.Stdin)

func readLine() (string, error) {
	s, err := stdin.ReadString('\n')
	if err != nil && (s == "" || err != io.EOF) {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

type termConsole struct{}

func (termConsole) terminal() bool { return stdinIsTerminal() }

func (termConsole) password(prompt string) (string, error) {
	fmt.Print(prompt)
	return readPassword()
}

func (termConsole) line(prompt string) (string, error) {
	fmt.Print(prompt)
	return readLine()
}

func stdinIsTerminal() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type adminCLI struct {
	dir string
	in  console
	out io.Writer
	now func() time.Time
	log func(string, ...any) // banwarden.log, where the web UI shows it
}

func (c *adminCLI) say(format string, args ...any) { fmt.Fprintf(c.out, format+"\n", args...) }

func (c *adminCLI) yes(question string) bool {
	answer, err := c.in.line(question + " [y/N] ")
	answer = strings.ToLower(strings.TrimSpace(answer))
	return err == nil && (answer == "y" || answer == "yes")
}

// adminCommand is "banwarden admin [status | setup | password | reset-2fa | signout | remove]".
func adminCommand(args []string) error {
	dir, err := ensureDataDir()
	if _, statErr := os.Stat(dir); statErr != nil {
		if err == nil {
			err = statErr
		}
		return err
	}
	c := &adminCLI{dir: dir, in: termConsole{}, out: os.Stdout, now: time.Now, log: (&app{dir: dir}).logf}
	action := "status"
	if len(args) > 0 {
		action = strings.ToLower(args[0])
	}
	return c.run(action)
}

// adminInteractive lists the admin commands that ask questions. On
// Windows they get their own visible Administrator window (elevate).
var adminInteractive = map[string]bool{"setup": true, "password": true, "reset-2fa": true, "remove": true}

func (c *adminCLI) run(action string) error {
	if adminInteractive[action] && !c.in.terminal() {
		return fmt.Errorf("\"%s admin %s\" asks for a password and needs a terminal. Run it in a terminal window", exeName, action)
	}
	switch action {
	case "status", "":
		return c.status()
	case "setup":
		return c.setup()
	case "password":
		return c.changePassword()
	case "reset-2fa":
		return c.reset2FA()
	case "signout", "sign-out", "logout":
		return c.signout()
	case "remove":
		return c.remove()
	case "code", "setup-code":
		return c.setupCode()
	}
	return fmt.Errorf("use: %s admin [status | setup | code | password | reset-2fa | signout | remove]", exeName)
}

func (c *adminCLI) account() (*adminAccount, error) {
	a, err := readAccount(c.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no admin login is set up. Set one up with: %s admin setup", exeName)
	}
	return a, err
}

func (c *adminCLI) config() *core.Config {
	cfg, err := core.LoadConfig(filepath.Join(c.dir, "config.xml"))
	if err != nil {
		cfg, _ = core.ParseConfig(defaultConfig())
	}
	return cfg
}

func (c *adminCLI) status() error {
	cfg := c.config()
	a, err := readAccount(c.dir)
	exists := accountExists(c.dir)
	if exists && err != nil {
		return err // most often: no right to read it, which repeats the command elevated
	}
	switch {
	case exists:
		c.say("Admin login:      set up on %s, %d recovery code(s) left", a.Created.Local().Format("2006-01-02"), len(a.Recovery))
		c.say("Username:         %s", a.name())
		c.say("Web UI:           sign-in required (password and a code of the app), here and on the remote port")
	case cfg.ServerPort != 0 && !cfg.DevMode:
		c.say("Admin login:      not set up")
		c.say("Web UI:           LOCKED. This computer is a server and its web UI needs a login. Set it up with: %s admin setup", exeName)
	case cfg.DevMode:
		c.say("Admin login:      not set up")
		c.say("Web UI:           no login, development mode. Do not use on a real server")
	default:
		c.say("Admin login:      not set up")
		c.say("Web UI:           no login; only this computer can open it (set one up with: %s admin setup)", exeName)
	}
	c.say("Development mode: %s", map[bool]string{true: "on (<DevMode> in config.xml)", false: "off"}[cfg.DevMode])
	if exists {
		n := countAdminSessions(c.dir, a.SessionsValidAfter, c.now())
		c.say("Signed in:        %d session(s). End them with: %s admin signout", n, exeName)
	}
	return nil
}

// askUsername asks for the username; an empty answer means "admin".
func (c *adminCLI) askUsername() (string, error) {
	for try := 0; try < 3; try++ {
		name, err := c.in.line(fmt.Sprintf("Username (Enter for %q): ", defaultUsername))
		if err != nil {
			return "", err
		}
		if name = cleanUsername(name); name == "" {
			return defaultUsername, nil
		}
		if err := checkUsername(name); err != nil {
			c.say("Not accepted: %v.", err)
			continue
		}
		return name, nil
	}
	return "", errors.New("no username was set. Nothing was changed")
}

// askNewPassword asks twice, without showing what is typed.
func (c *adminCLI) askNewPassword() (string, error) {
	for try := 0; try < 3; try++ {
		p1, err := c.in.password(fmt.Sprintf("New password (at least %d characters): ", passwordMinLen))
		if err != nil {
			return "", err
		}
		if err := checkNewPassword(p1); err != nil {
			c.say("Not accepted: %v.", err)
			continue
		}
		p2, err := c.in.password("Type it again: ")
		if err != nil {
			return "", err
		}
		if p1 != p2 {
			c.say("The two passwords are not the same.")
			continue
		}
		return p1, nil
	}
	return "", errors.New("no password was set. Nothing was changed")
}

// newSecondFactor makes an app secret, shows it, and returns it with the
// period of the code that proved it works.
func (c *adminCLI) newSecondFactor(again string) (string, int64, error) {
	secret, err := newTOTPSecret()
	if err != nil {
		return "", 0, err
	}
	host, _ := os.Hostname()
	c.say("")
	c.say("Add BanWarden to your authenticator app (for example Google Authenticator,")
	c.say("Microsoft Authenticator, Aegis or 1Password): choose \"enter a setup key\",")
	c.say("time based, and type this key:")
	c.say("")
	c.say("    %s", groupSecret(secret))
	c.say("")
	c.say("Or give the app this address:")
	c.say("    %s", totpURI(secret, host))
	c.say("")
	key, _ := decodeTOTPSecret(secret)
	for try := 0; try < 3; try++ {
		code, err := c.in.line("Code shown in the app now: ")
		if err != nil {
			return "", 0, err
		}
		if step, ok := totpMatch(key, normalizeCode(code), c.now(), 0); ok {
			return secret, step, nil
		}
		c.say("That code is not right. Check that the clocks of the phone and of this computer are correct.")
	}
	return "", 0, fmt.Errorf("the code was wrong three times. Nothing was changed; run \"%s admin %s\" again", exeName, again)
}

func (c *adminCLI) showRecoveryCodes(codes []string) {
	c.say("")
	c.say("Recovery codes. Each one works once instead of a code of the app, for example")
	c.say("when the phone is lost. Write them down and keep them in a safe place.")
	c.say("They are not shown again:")
	c.say("")
	for i := 0; i < len(codes); i += 2 {
		c.say("    %s    %s", codes[i], codes[min(i+1, len(codes)-1)])
	}
	c.say("")
}

func (c *adminCLI) setup() error {
	replacing := accountExists(c.dir)
	if replacing {
		c.say("An admin login is set up already. A new one ends all sessions, and the old")
		c.say("password, app entry and recovery codes stop working.")
		if !c.yes("Replace it?") {
			c.say("Nothing was changed.")
			return nil
		}
	} else {
		c.say("The admin login protects the web UI with a password and a code of an")
		c.say("authenticator app on your phone (two-factor authentication).")
	}
	c.say("")
	username, err := c.askUsername()
	if err != nil {
		return err
	}
	password, err := c.askNewPassword()
	if err != nil {
		return err
	}
	ph, err := newPasswordHash(password)
	if err != nil {
		return err
	}
	secret, step, err := c.newSecondFactor("setup")
	if err != nil {
		return err
	}
	now := c.now()
	a := &adminAccount{Username: username, Password: ph, TOTPSecret: secret, LastStep: step, SessionsValidAfter: now, Created: now}
	codes, err := a.newRecoveryCodes()
	if err != nil {
		return err
	}
	if err := writeAccount(c.dir, a); err != nil {
		return err
	}
	c.showRecoveryCodes(codes)
	if replacing {
		c.log("admin: the admin login was replaced on the command line, all sessions ended")
	} else {
		c.log("admin: the admin login was set up on the command line")
	}
	c.say("The admin login is set up. The web UI now asks for the username %q, the password and a code,", username)
	c.say("on this computer and on the remote port. Links are not used any more.")
	return nil
}

// confirm asks for the password and a code and checks both. The code is
// spent in a (the caller saves it).
func (c *adminCLI) confirm(a *adminAccount, withCode bool) error {
	password, err := c.in.password("Password: ")
	if err != nil {
		return err
	}
	pwOK := a.Password.verify(password)
	if !withCode {
		if !pwOK {
			return errors.New("wrong password. Nothing was changed")
		}
		return nil
	}
	code, err := c.in.line("Code of the app (or a recovery code): ")
	if err != nil {
		return err
	}
	step, recovery, codeOK := a.matchCode(code, c.now())
	if !pwOK || !codeOK {
		return errors.New("wrong password or code. Nothing was changed")
	}
	a.useCode(step, recovery)
	return nil
}

func (c *adminCLI) changePassword() error {
	a, err := c.account()
	if err != nil {
		return err
	}
	if err := c.confirm(a, true); err != nil {
		return err
	}
	password, err := c.askNewPassword()
	if err != nil {
		return err
	}
	if a.Password, err = newPasswordHash(password); err != nil {
		return err
	}
	a.SessionsValidAfter = c.now()
	if err := writeAccount(c.dir, a); err != nil {
		return err
	}
	c.log("admin: the password was changed on the command line, all sessions ended")
	c.say("The password is changed. All sessions are ended; sign in again.")
	return nil
}

func (c *adminCLI) reset2FA() error {
	a, err := c.account()
	if err != nil {
		return err
	}
	c.say("This replaces the entry in the authenticator app and the recovery codes.")
	if err := c.confirm(a, false); err != nil {
		return err
	}
	secret, step, err := c.newSecondFactor("reset-2fa")
	if err != nil {
		return err
	}
	a.TOTPSecret, a.LastStep, a.SessionsValidAfter = secret, step, c.now()
	codes, err := a.newRecoveryCodes()
	if err != nil {
		return err
	}
	if err := writeAccount(c.dir, a); err != nil {
		return err
	}
	c.showRecoveryCodes(codes)
	c.log("admin: the app entry and the recovery codes were replaced on the command line, all sessions ended")
	c.say("Done. Delete the old BanWarden entry in the app. All sessions are ended; sign in again.")
	return nil
}

func (c *adminCLI) signout() error {
	a, err := c.account()
	if err != nil {
		return err
	}
	a.SessionsValidAfter = c.now()
	if err := writeAccount(c.dir, a); err != nil {
		return err
	}
	c.log("admin: all sessions ended on the command line")
	c.say("All sessions are ended. Open pages ask for the sign-in within a minute.")
	return nil
}

func (c *adminCLI) remove() error {
	a, err := c.account()
	if err != nil {
		return err
	}
	if cfg := c.config(); cfg.ServerPort != 0 && !cfg.DevMode {
		return fmt.Errorf("this computer is a server, and its web UI needs the admin login. Turn the server off first (%s server off), or make a new login with: %s admin setup", exeName, exeName)
	}
	if err := c.confirm(a, true); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(c.dir, adminFile)); err != nil {
		return err
	}
	c.log("admin: the admin login was removed on the command line")
	c.say("The admin login is removed. The local web UI needs no sign-in again; remote")
	c.say("viewing uses one-time links (%s link).", exeName)
	return nil
}

// offerAdminSetup is called after the server was turned on: a server's web
// UI is locked until there is an admin login.
func offerAdminSetup(dir string) {
	if accountExists(dir) {
		return
	}
	if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil && cfg.DevMode {
		return
	}
	fmt.Println()
	fmt.Println("The web UI of a server needs an admin login (a password and a code of an")
	fmt.Printf("authenticator app). Until it is set up, the web UI is locked. Set it up with:\n   %s admin setup\n", exeName)
	if !stdinIsTerminal() || !askYes("Set it up now?") {
		return
	}
	c := &adminCLI{dir: dir, in: termConsole{}, out: os.Stdout, now: time.Now, log: (&app{dir: dir}).logf}
	if err := c.setup(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
}

// setupCode prints the code that allows to set up the admin login in the
// web UI: the proof that the one at the browser owns this computer.
func (c *adminCLI) setupCode() error {
	if accountExists(c.dir) {
		c.say("The admin login is set up already. Change it in the web UI under Account,")
		c.say("or replace it with: %s admin setup", exeName)
		return nil
	}
	code, err := newSetupCode(c.dir, c.now())
	if err != nil {
		return err
	}
	c.say("Setup code, for the page that sets up the admin login in the web UI:")
	c.say("")
	c.say("    %s", code)
	c.say("")
	c.say("It works for one hour and until the login is set up. An older code stops working now.")
	return nil
}
