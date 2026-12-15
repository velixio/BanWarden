package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"banwarden/core"
)

// The machine side of the central server (fleet.go): "banwarden join"
// writes server-link.json, and the running service keeps one WebSocket to
// the server open. It sends its status whenever it changes and carries out
// the commands its <ServerChanges> allows. Without the server everything
// here keeps working on its own.

const serverLinkFile = "server-link.json"

type serverLink struct {
	URL    string `json:"url"`
	KeyPin string `json:"keyPin"` // SHA-256 of the public key of the server's certificate, hex
	ID     string `json:"id"`
	Token  string `json:"token"`
	Name   string `json:"name"`
}

func readServerLink(dir string) (*serverLink, error) {
	data, err := os.ReadFile(filepath.Join(dir, serverLinkFile))
	if err != nil {
		return nil, err
	}
	var l serverLink
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, err
	}
	if l.URL == "" || l.ID == "" || l.Token == "" || (len(l.KeyPin) != 64 && l.KeyPin != caPin) {
		return nil, errors.New("server-link.json is incomplete")
	}
	return &l, nil
}

// errWrongServer: the server's key is not the one in the join code.
var errWrongServer = errors.New("the server's certificate does not have the key in the join code")

// pinnedTLS trusts exactly one key: the public key whose SHA-256 is in the
// join code. The server made its certificate itself, so no authority could
// vouch for it; the pin is safer than that anyway. It is the key and not
// the certificate, because the server renews the certificate with the
// same key (ensureCert) and the machines must stay connected.
func pinnedTLS(pin string) *tls.Config {
	if pin == caPin {
		// the server is behind a reverse proxy with a certificate of a
		// certificate authority: checked like every https address
		return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, RootCAs: proxyRoots}
	}
	want, _ := hex.DecodeString(pin)
	return &tls.Config{
		InsecureSkipVerify: true, // replaced by the check below
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || len(want) != sha256.Size {
				return errWrongServer
			}
			// the TLS handshake already proved that the server holds the
			// private key of this certificate
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errWrongServer
			}
			return nil
		},
	}
}

// caPin stands in a join code and in server-link.json where the key of the
// server would be, if the machine reaches the server through a reverse
// proxy: the certificate there is a public one, and is checked as such.
const caPin = "ca"

// proxyRoots are the authorities for caPin, nil = those of the system. Tests set it.
var proxyRoots *x509.CertPool

// serverURL cleans what the user typed: "host:port" or "https://host:port".
func serverURL(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "https" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%q is not a server address like https://203.0.113.5:%d", s, defaultServerPort)
	}
	return "https://" + u.Host, nil
}

// joinServer exchanges a join code for an id and a token and writes
// server-link.json.
func joinServer(dir, rawURL, code, name string) (*serverLink, error) {
	base, err := serverURL(rawURL)
	if err != nil {
		return nil, err
	}
	secret, pin, ok := strings.Cut(strings.TrimSpace(code), ".")
	pin = strings.ToLower(strings.ReplaceAll(pin, ":", ""))
	if _, err := hex.DecodeString(pin); !ok || secret == "" || (pin != caPin && (err != nil || len(pin) != 64)) {
		return nil, errors.New("the code is not complete. Copy the whole join command the server printed")
	}
	if l, err := readServerLink(dir); err == nil {
		return nil, fmt.Errorf("this machine is joined to %s already. Run \"%s leave\" first", l.URL, exeName)
	} else if errors.Is(err, os.ErrPermission) {
		return nil, err // only administrators can read it: try again as one
	}
	// Check that the file can be written before the code is used up: on
	// Windows a refused write repeats the command as Administrator.
	path := filepath.Join(dir, serverLinkFile)
	if err := writeSecretFile(path+".check", nil); err != nil {
		return nil, err
	}
	os.Remove(path + ".check")

	body, _ := json.Marshal(joinRequest{Code: secret, Name: name, System: runtime.GOOS, Version: version})
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: pinnedTLS(pin), ForceAttemptHTTP2: false}}
	resp, err := client.Post(base+"/join", "application/json", bytes.NewReader(body))
	if err != nil {
		if errors.Is(err, errWrongServer) {
			return nil, fmt.Errorf("%s is not the server that made this code: its certificate has another key. Check the address, or make a new code on the server with: banwarden server invite", base)
		}
		if pin == caPin {
			return nil, fmt.Errorf("cannot reach the server at %s: %v. This code is for the address of the reverse proxy in front of the server, with a certificate that browsers accept", base, err)
		}
		return nil, fmt.Errorf("cannot reach the server: %v. Is the address right and the port open in its firewall?", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server refused: %s", errorText(data))
	}
	var ans joinAnswer
	if err := json.Unmarshal(data, &ans); err != nil || ans.ID == "" || ans.Token == "" {
		return nil, errors.New("the server sent an answer that is not understood")
	}
	l := &serverLink{URL: base, KeyPin: pin, ID: ans.ID, Token: ans.Token, Name: ans.Name}
	if err := writeJSONFile(path, l); err != nil {
		return nil, err
	}
	return l, nil
}

// ---- the connection, kept by the service

// agentLink keeps the connection to the server, if this machine joined one.
type agentLink struct {
	dir      string
	logf     func(string, ...any)
	hub      *hub
	wake     func()
	attempts *attemptLog

	mu        sync.Mutex
	key       string // modification time and size of server-link.json
	link      *serverLink
	connected bool
	cancel    context.CancelFunc
	done      chan struct{}

	updating atomic.Bool // an update the server announced is being installed
}

func (g *agentLink) log(format string, args ...any) {
	if g.logf != nil {
		g.logf(format, args...)
	}
}

// state returns the link and whether it is connected now; nil when this
// machine joined no server.
func (g *agentLink) state() (*serverLink, bool) {
	if g == nil {
		return nil, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.link, g.connected
}

func (g *agentLink) setConnected(on bool) {
	g.mu.Lock()
	g.connected = on
	g.mu.Unlock()
	g.hub.poke()
}

// sync is called every check: it starts, restarts or stops the connection
// when server-link.json appeared, changed or was removed.
func (g *agentLink) sync(ctx context.Context) {
	if g == nil {
		return
	}
	key := ""
	if st, err := os.Stat(filepath.Join(g.dir, serverLinkFile)); err == nil {
		key = st.ModTime().String() + fmt.Sprint(st.Size())
	}
	g.mu.Lock()
	if key == g.key {
		g.mu.Unlock()
		return
	}
	g.key = key
	cancel, done, had := g.cancel, g.done, g.link
	g.cancel, g.done, g.link, g.connected = nil, nil, nil, false
	g.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	if key == "" {
		if had != nil {
			g.log("left the server %s", had.URL)
		}
		g.hub.poke()
		return
	}
	l, err := readServerLink(g.dir)
	if err != nil {
		g.log("%s cannot be used: %v", serverLinkFile, err)
		g.hub.poke()
		return
	}
	runCtx, stop := context.WithCancel(ctx)
	g.mu.Lock()
	g.link, g.cancel, g.done = l, stop, make(chan struct{})
	done = g.done
	g.mu.Unlock()
	g.hub.poke()
	go func() {
		defer close(done)
		g.run(runCtx, l)
	}()
}

// stop ends the connection (the service stops).
func (g *agentLink) stop() {
	if g == nil {
		return
	}
	g.mu.Lock()
	cancel, done := g.cancel, g.done
	g.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// run connects again and again, with a growing pause, until ctx ends. A
// connection or a failure is logged once, not every try.
func (g *agentLink) run(ctx context.Context, l *serverLink) {
	backoff := time.Second
	failing := false
	for {
		up, err := g.session(ctx, l)
		if ctx.Err() != nil {
			return
		}
		// A removed or unknown machine stops trying: its tries would count
		// as guessing on the server, and the server would ban this address.
		var he *wsHTTPError
		if errors.As(err, &he) && (he.Code == http.StatusGone || he.Code == http.StatusUnauthorized) {
			g.log("server %s: %s Join again with a new code (after \"%s leave\").", l.URL, he.Text, exeName)
			return // waits for server-link.json to change
		}
		if up {
			g.log("connection to the server %s lost: %v; connecting again", l.URL, err)
			backoff, failing = time.Second, false
		} else if !failing {
			g.log("cannot connect to the server %s: %v; trying again, BanWarden keeps working on its own", l.URL, explainDial(err))
			failing = true
		}
		wait := backoff/2 + rand.N(backoff/2+1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func explainDial(err error) string {
	if errors.Is(err, errWrongServer) {
		return "its certificate does not have the key this machine joined with (remote-cert.pem on the server was deleted or replaced, or somebody is in between); join again with a new code"
	}
	return err.Error()
}

// session is one connection. up reports that it was established.
func (g *agentLink) session(ctx context.Context, l *serverLink) (up bool, err error) {
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+l.ID+"."+l.Token)
	ws, err := wsDial(ctx, l.URL+"/agent", pinnedTLS(l.KeyPin), hdr)
	if err != nil {
		return false, err
	}
	defer ws.Close()
	ws.readWait = agentReadWait
	g.log("connected to the server %s as %s", l.URL, l.Name)
	g.setConnected(true)
	defer g.setConnected(false)

	hello, _ := json.Marshal(agentMessage{Type: "hello", Name: l.Name, System: runtime.GOOS, Version: version})
	if err := ws.WriteText(hello); err != nil {
		return true, err
	}

	readErr := make(chan error, 1)
	go func() {
		for {
			data, err := ws.ReadMessage()
			if err != nil {
				readErr <- err
				return
			}
			var msg agentMessage
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			if msg.Type == "update" {
				// the server has a newer release: fetch it, in the
				// background so that the connection keeps answering
				g.updateAvailable(l.URL, msg.Version)
				continue
			}
			if msg.Type != "cmd" {
				continue
			}
			var ok, denied bool
			var text string
			if msg.Action == "update" {
				ok, denied, text = g.updateFromServer()
			} else {
				ok, denied, text = applyServerCommand(g.dir, msg.Action, msg.Value)
			}
			if ok && msg.Action == "update" {
				g.log("the server %s: update", l.URL)
			} else if ok {
				g.log("the server %s: %s %s", l.URL, msg.Action, msg.Value)
				g.hub.poke()
				if g.wake != nil {
					g.wake()
				}
			}
			res, _ := json.Marshal(agentMessage{Type: "result", ID: msg.ID, OK: ok, Denied: denied, Error: text})
			if err := ws.WriteText(res); err != nil {
				readErr <- err
				return
			}
		}
	}()

	ui := &webUI{dir: g.dir, attempts: g.attempts, hub: g.hub, agent: g}
	changed := g.hub.subscribe()
	defer g.hub.unsubscribe(changed)
	ping := time.NewTicker(wsPingEvery)
	defer ping.Stop()
	var sent []byte
	for {
		st := ui.buildStatus(time.Now())
		now := st.Now
		st.Now = time.Time{} // the clock alone is not a change
		same, _ := json.Marshal(st)
		if !bytes.Equal(same, sent) {
			st.Now = now
			raw, _ := json.Marshal(st)
			msg, _ := json.Marshal(agentMessage{Type: "status", Status: raw})
			if err := ws.WriteText(msg); err != nil {
				return true, err
			}
			sent = same
		}
	wait:
		for {
			select {
			case <-ctx.Done():
				return true, ctx.Err()
			case err := <-readErr:
				return true, err
			case <-ping.C:
				if err := ws.Ping(); err != nil {
					return true, err
				}
			case <-changed:
				break wait
			}
		}
	}
}

// applyServerCommand carries out a command of the server if this
// machine's <ServerChanges> allows it, with the same checks as the web UI.
func applyServerCommand(dir, action, value string) (ok, denied bool, text string) {
	cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml"))
	if err != nil {
		return false, false, "its config.xml cannot be read: " + err.Error()
	}
	switch action {
	case "ban", "unban", "whitelist-add", "whitelist-remove":
	default:
		return false, false, fmt.Sprintf("unknown command %q (an older BanWarden version?)", action)
	}
	if !allows(cfg.ServerChanges, action) {
		return false, true, "This machine does not allow this. Change <ServerChanges> in its config.xml."
	}
	switch action {
	case "ban", "unban":
		ip, err := checkRequest(dir, action, value)
		if err != nil {
			return false, false, err.Error()
		}
		if err := appendRequest(dir, action, ip); err != nil {
			return false, false, err.Error()
		}
	default:
		if _, err := changeWhitelist(dir, strings.TrimPrefix(action, "whitelist-"), value); err != nil {
			return false, false, err.Error()
		}
	}
	return true, false, ""
}

// ---- command line

// joinCommand is "banwarden join <url> <code>".
func joinCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: %s join <server address> <code>\nThe server prints the whole command with: banwarden server invite", exeName)
	}
	dir, err := ensureDataDir()
	if err != nil {
		return err
	}
	name, _ := os.Hostname()
	l, err := joinServer(dir, args[0], args[1], name)
	if err != nil {
		return err
	}
	changes := core.DefaultServerChanges
	if cfg, err := core.LoadConfig(filepath.Join(dir, "config.xml")); err == nil {
		changes = cfg.ServerChanges
	}
	fmt.Printf("Joined %s as %q. The running service connects at its next check (about 30 seconds).\n", l.URL, l.Name)
	fmt.Println(changesText(changes) + " Change it with <ServerChanges> in config.xml (none, ban or all).")
	if serviceState() != "RUNNING" {
		fmt.Printf("Note: the service is not running. It connects when it starts (%s start).\n", exeName)
	}
	return nil
}

func changesText(changes string) string {
	switch changes {
	case "all":
		return "The server may ban, unban and change the whitelist of this machine."
	case "ban":
		return "The server may add bans on this machine, nothing else."
	}
	return "The server can only look at this machine."
}

// leaveCommand is "banwarden leave".
func leaveCommand() error {
	dir := dataDir()
	l, _ := readServerLink(dir)
	if err := os.Remove(filepath.Join(dir, serverLinkFile)); err != nil {
		if os.IsNotExist(err) {
			fmt.Println("This machine is not joined to a server.")
			return nil
		}
		return err
	}
	fmt.Println("Left the server. The running service disconnects at its next check.")
	if l != nil {
		fmt.Printf("The server still lists this machine as offline until it is removed there: banwarden server remove %s\n", l.Name)
	}
	return nil
}

// updateAvailable installs the release the server announced, unless this
// machine does not let the server install updates or one is running.
func (g *agentLink) updateAvailable(server, v string) {
	if !g.updating.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer g.updating.Store(false)
		g.log("the server %s has version %s, updating", server, limitText(v, 20))
		if ok, denied, text := g.updateFromServer(); denied {
			g.log("update: not installed, this machine does not let the server install updates (ServerChanges in config.xml)")
		} else if !ok {
			g.log("update: version %s was not installed: %s", limitText(v, 20), text)
		}
	}()
}

// updateFromServer installs the release of the server, if this machine
// lets the server do things at all. The program is checked against the
// key built into this one, so the server cannot install anything else.
func (g *agentLink) updateFromServer() (ok, denied bool, text string) {
	cfg, err := core.LoadConfig(filepath.Join(g.dir, "config.xml"))
	if err != nil {
		return false, false, "its config.xml cannot be read: " + err.Error()
	}
	if !allows(cfg.ServerChanges, "update") {
		return false, true, "This machine does not allow this. Change <ServerChanges> in its config.xml."
	}
	if _, err := updateSelf(g.dir, g.log); err != nil {
		return false, false, err.Error()
	}
	return true, false, ""
}
