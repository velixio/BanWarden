package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A small WebSocket server, enough for the web UI: the service sends the
// status as text messages, the browser sends nothing but "close". It is
// written here so that BanWarden stays one exe without extra libraries.

const (
	wsPingEvery = 30 * time.Second // finds connections that died silently
	wsWriteWait = 10 * time.Second
)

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
// it changes.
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
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "this address is a WebSocket", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "WebSocket not possible", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
	if err != nil || rw.Flush() != nil {
		return
	}

	gone := make(chan struct{})
	go func() {
		defer close(gone)
		wsReadUntilClose(rw.Reader)
	}()

	changed := ui.hub.subscribe()
	defer ui.hub.unsubscribe(changed)
	ping := time.NewTicker(wsPingEvery)
	defer ping.Stop()
	var sent []byte
	for {
		now := time.Now()
		st := ui.buildStatus(now)
		st.Now = time.Time{} // the clock alone is not a change
		body, _ := json.Marshal(st)
		if !bytes.Equal(body, sent) {
			st.Now = now
			msg, _ := json.Marshal(st)
			if wsWrite(conn, 1, msg) != nil {
				return
			}
			sent = body
		}
	wait:
		for {
			select {
			case <-gone:
				return
			case <-ui.done:
				return
			case <-ping.C:
				if wsWrite(conn, 9, nil) != nil {
					return
				}
			case <-changed:
				break wait
			}
		}
	}
}

// wsWrite sends one message: opcode 1 is text, 9 is a ping.
func wsWrite(conn net.Conn, opcode byte, msg []byte) error {
	head := []byte{0x80 | opcode} // final frame
	switch n := len(msg); {
	case n < 126:
		head = append(head, byte(n))
	case n < 1<<16:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127)
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	_, err := conn.Write(append(head, msg...))
	return err
}

// wsReadUntilClose reads what the browser sends and returns when the
// browser closes the connection or sends something unexpected.
func wsReadUntilClose(r *bufio.Reader) {
	for {
		var head [2]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return
		}
		opcode := head[0] & 0x0f
		n := int(head[1] & 0x7f)
		if opcode == 8 || n > 125 || head[1]&0x80 == 0 {
			return // close, a large message, or not masked as a browser must
		}
		if _, err := r.Discard(4 + n); err != nil { // mask key and payload
			return
		}
	}
}
