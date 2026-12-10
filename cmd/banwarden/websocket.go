package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// A small WebSocket implementation (RFC 6455), enough for BanWarden: the
// web UI gets the status pushed by the service, and machines that joined a
// server keep one connection open to it (fleet.go, agent.go). It is written
// here so that BanWarden stays one exe without extra libraries.
//
// One goroutine reads, any number may write: writes are serialised by a
// mutex, and every write has a deadline so a stuck peer cannot block us.

const (
	wsPingEvery  = 30 * time.Second // finds connections that died silently
	wsWriteWait  = 10 * time.Second
	wsMaxMessage = 4 << 20 // a status with 500 attempt groups is far below this
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var errWSTooBig = errors.New("WebSocket message too large")

// wsConn is one WebSocket connection, client or server side.
type wsConn struct {
	conn     net.Conn
	r        *bufio.Reader
	client   bool          // a client masks what it sends, a server must not
	max      int           // largest message that is accepted
	readWait time.Duration // 0 = wait for ever; otherwise every frame must arrive within it
	onFrame  func()        // called for every frame read, also pings and pongs

	wmu       sync.Mutex
	closeOnce sync.Once
}

// wsHTTPError is the answer of a server that did not switch to WebSocket.
type wsHTTPError struct {
	Code int
	Text string // the "error" of a JSON answer, or the body
}

func (e *wsHTTPError) Error() string {
	if e.Text == "" {
		return fmt.Sprintf("the server answered %d %s", e.Code, http.StatusText(e.Code))
	}
	return e.Text
}

func wsAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// headerHas reports whether a comma separated header has the token.
func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// wsAccept switches an HTTP request to a WebSocket (server side). On
// failure it has already answered the request.
func wsAccept(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !headerHas(r.Header, "Connection", "upgrade") || key == "" {
		http.Error(w, "this address is a WebSocket", http.StatusBadRequest)
		return nil, errors.New("not a WebSocket request")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "WebSocket not possible", http.StatusInternalServerError)
		return nil, errors.New("connection cannot be taken over")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(wsWriteWait))
	_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		wsAcceptKey(key) + "\r\n\r\n")
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	// rw.Reader may already hold the first frames the client sent
	return &wsConn{conn: conn, r: rw.Reader, max: wsMaxMessage}, nil
}

// wsDial opens a WebSocket to a ws://, wss://, http:// or https:// address
// (client side). tlsConf is used for wss and https.
func wsDial(ctx context.Context, rawURL string, tlsConf *tls.Config, header http.Header) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	secure := false
	switch u.Scheme {
	case "wss", "https":
		secure = true
	case "ws", "http":
	default:
		return nil, fmt.Errorf("%q is not a web address", rawURL)
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), map[bool]string{true: "443", false: "80"}[secure])
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	dialer := &net.Dialer{}
	var conn net.Conn
	if secure {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConf}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)

	raw := make([]byte, 16)
	rand.Read(raw)
	key := base64.StdEncoding.EncodeToString(raw)
	var req bytes.Buffer
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n",
		u.RequestURI(), u.Host, key)
	header.Write(&req) // replaces line breaks in values, so no header can be smuggled in
	req.WriteString("\r\n")
	if _, err := conn.Write(req.Bytes()); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		conn.Close()
		return nil, &wsHTTPError{Code: resp.StatusCode, Text: errorText(body)}
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAcceptKey(key) {
		conn.Close()
		return nil, errors.New("the server did not accept the WebSocket")
	}
	conn.SetDeadline(time.Time{})
	return &wsConn{conn: conn, r: br, client: true, max: wsMaxMessage}, nil
}

// errorText takes the "error" out of a JSON answer, or returns the text.
func errorText(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	return strings.TrimSpace(string(body))
}

// ReadMessage returns the next text or binary message. Pings are answered,
// pongs skipped. A close from the other side gives io.EOF.
func (c *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	started := false
	for {
		if c.readWait > 0 {
			c.conn.SetReadDeadline(time.Now().Add(c.readWait))
		}
		fin, op, payload, err := c.readFrame(c.max - len(msg))
		if err != nil {
			return nil, err
		}
		if c.onFrame != nil {
			c.onFrame()
		}
		switch op {
		case 9: // ping
			if err := c.writeFrame(10, payload); err != nil {
				return nil, err
			}
			continue
		case 10: // pong
			continue
		case 8: // close: answer it, then the connection is over
			if len(payload) > 2 {
				payload = payload[:2]
			}
			c.writeFrame(8, payload)
			return nil, io.EOF
		case 0: // continuation
			if !started {
				return nil, errors.New("WebSocket continuation without a start")
			}
		case 1, 2:
			if started {
				return nil, errors.New("WebSocket message started inside another one")
			}
			started = true
		default:
			return nil, fmt.Errorf("WebSocket opcode %d not supported", op)
		}
		msg = append(msg, payload...)
		if fin {
			if msg == nil {
				msg = []byte{}
			}
			return msg, nil
		}
	}
}

// readFrame reads one frame. limit is the most payload a data frame may have.
func (c *wsConn) readFrame(limit int) (fin bool, op byte, payload []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(c.r, head[:]); err != nil {
		return
	}
	fin, op = head[0]&0x80 != 0, head[0]&0x0f
	if head[0]&0x70 != 0 {
		return false, 0, nil, errors.New("WebSocket extension bits set")
	}
	// a client must mask every frame, a server must not (RFC 6455, 5.1)
	if masked := head[1]&0x80 != 0; masked == c.client {
		return false, 0, nil, errors.New("WebSocket frame masked wrongly")
	}
	n := uint64(head[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(c.r, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(c.r, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if op >= 8 && (!fin || n > 125) {
		return false, 0, nil, errors.New("WebSocket control frame too long or split")
	}
	if op < 8 && n > uint64(max(limit, 0)) {
		return false, 0, nil, errWSTooBig
	}
	var mask [4]byte
	if !c.client {
		if _, err = io.ReadFull(c.r, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(c.r, payload); err != nil {
		return
	}
	if !c.client {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, op, payload, nil
}

// WriteText sends one text message.
func (c *wsConn) WriteText(msg []byte) error { return c.writeFrame(1, msg) }

// Ping sends a ping; the other side answers with a pong.
func (c *wsConn) Ping() error { return c.writeFrame(9, nil) }

// writeFrame sends one whole frame: opcode 1 is text, 8 close, 9 ping, 10 pong.
func (c *wsConn) writeFrame(op byte, payload []byte) error {
	head := []byte{0x80 | op, 0} // final frame
	switch n := len(payload); {
	case n < 126:
		head[1] = byte(n)
	case n < 1<<16:
		head[1] = 126
		head = binary.BigEndian.AppendUint16(head, uint16(n))
	default:
		head[1] = 127
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	frame := head
	if c.client {
		frame[1] |= 0x80
		var mask [4]byte
		rand.Read(mask[:])
		frame = append(frame, mask[:]...)
		start := len(frame)
		frame = append(frame, payload...)
		for i := range payload {
			frame[start+i] ^= mask[i%4]
		}
	} else {
		frame = append(frame, payload...)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	_, err := c.conn.Write(frame)
	return err
}

// Close says goodbye (if the other side still listens) and closes the
// connection. It may be called more than once and from any goroutine.
func (c *wsConn) Close() error {
	c.closeOnce.Do(func() {
		c.wmu.Lock()
		c.conn.SetWriteDeadline(time.Now().Add(time.Second))
		head := []byte{0x88, 2}
		if c.client {
			head = []byte{0x88, 0x82, 0, 0, 0, 0}
		}
		c.conn.Write(append(head, 0x03, 0xe8)) // 1000: normal closure (mask 0 leaves it as is)
		c.wmu.Unlock()
		c.conn.Close()
	})
	return nil
}

// ---- the change notifier of the open pages

// hub tells the open pages that something changed. Nothing is polled: the
// service pokes the hub after every check and after every change made in
// the web UI.
type hub struct {
	mu   sync.Mutex
	subs map[chan struct{}]bool
}

func (h *hub) subscribe() chan struct{} {
	c := make(chan struct{}, 1)
	if h != nil {
		h.mu.Lock()
		if h.subs == nil {
			h.subs = map[chan struct{}]bool{}
		}
		h.subs[c] = true
		h.mu.Unlock()
	}
	return c
}

func (h *hub) unsubscribe(c chan struct{}) {
	if h != nil {
		h.mu.Lock()
		delete(h.subs, c)
		h.mu.Unlock()
	}
}

func (h *hub) poke() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- struct{}{}:
		default: // already told, the page reads the newest status anyway
		}
	}
}

// live upgrades the request to a WebSocket and sends the status whenever
// it changes. With ?machine=<id> it is the status of a machine that
// joined this server (fleet.go).
func (ui *webUI) live(w http.ResponseWriter, r *http.Request) {
	// Browsers let any web site open a WebSocket to this computer, so the
	// page that asks must be our own.
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	if r.Header.Get("Origin") != scheme+r.Host { // the local handler already checked Host
		http.Error(w, "wrong origin", http.StatusForbidden)
		return
	}
	machine := r.URL.Query().Get("machine")
	if _, _, ok := ui.statusJSON(machine, time.Now(), r); !ok {
		http.Error(w, "unknown machine", http.StatusNotFound)
		return
	}
	ws, err := wsAccept(w, r)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.max = 4 << 10 // the browser sends nothing but "close"

	gone := make(chan struct{})
	go func() {
		defer close(gone)
		for {
			if _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	changed := ui.hub.subscribe()
	defer ui.hub.unsubscribe(changed)
	ping := time.NewTicker(wsPingEvery)
	defer ping.Stop()
	var sent []byte
	for {
		// A session that ended (signed out, too old, a new admin login)
		// loses the connection; the page then shows the sign-in.
		if !ui.stillAllowed(r) {
			return
		}
		same, msg, ok := ui.statusJSON(machine, time.Now(), r)
		if !ok {
			return // the machine was removed; the page goes back to this server
		}
		if !bytes.Equal(same, sent) {
			if ws.WriteText(msg) != nil {
				return
			}
			sent = same
		}
	wait:
		for {
			select {
			case <-gone:
				return
			case <-ui.done:
				return
			case <-ping.C:
				// an open page is activity: this keeps its session alive
				if ws.Ping() != nil || !ui.stillAllowed(r) {
					return
				}
			case <-changed:
				break wait
			}
		}
	}
}
