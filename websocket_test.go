package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// readFrame reads one WebSocket frame sent by the server.
func readFrame(t *testing.T, r *bufio.Reader) (opcode byte, payload []byte) {
	t.Helper()
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		t.Fatalf("read frame: %v", err)
	}
	n := uint64(head[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		io.ReadFull(r, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		io.ReadFull(r, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return head[0] & 0x0f, payload
}

func TestLive(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.xml"), defaultConfig(), 0o644)
	seen := newAttemptLog()
	h := &hub{}
	done := make(chan struct{})
	defer close(done)
	ui := &webUI{dir: dir, attempts: seen, hub: h, done: done}
	srv := httptest.NewUnstartedServer(nil)
	ui.port = srv.Listener.Addr().(*net.TCPAddr).Port
	srv.Config.Handler = ui.handler()
	srv.Start()
	defer srv.Close()
	addr := "127.0.0.1:" + strconv.Itoa(ui.port)

	open := func(origin string) (net.Conn, *bufio.Reader, string) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "GET /api/live HTTP/1.1\r\nHost: "+addr+"\r\nOrigin: "+origin+
			"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
		r := bufio.NewReader(c)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c, r, resp.Status + " " + resp.Header.Get("Sec-WebSocket-Accept")
	}

	// another web site must not be able to listen
	c, _, status := open("http://evil.example")
	c.Close()
	if !strings.HasPrefix(status, "403") {
		t.Fatalf("foreign origin: %s", status)
	}

	c, r, status := open("http://" + addr)
	defer c.Close()
	// the accept value for this key is the example of RFC 6455
	if status != "101 Switching Protocols s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("handshake: %s", status)
	}
	var st webStatus
	op, body := readFrame(t, r)
	if err := json.Unmarshal(body, &st); op != 1 || err != nil || len(st.Rules) == 0 || len(st.Attempts) != 0 || st.Now.IsZero() {
		t.Fatalf("first message: opcode %d, %v", op, err)
	}

	// a poke without a change sends nothing, a change is sent at once
	h.poke()
	time.Sleep(50 * time.Millisecond)
	seen.add("BlockSSHFailedLogins", netip.MustParseAddr("203.0.113.5"), time.Now())
	h.poke()
	op, body = readFrame(t, r)
	st = webStatus{}
	if err := json.Unmarshal(body, &st); op != 1 || err != nil || len(st.Attempts) != 1 || st.Attempts[0].IP != "203.0.113.5" {
		t.Fatalf("pushed message: opcode %d, %v, %+v", op, err, st.Attempts)
	}

	// the browser closes: the server side must end and unsubscribe
	c.Write([]byte{0x88, 0x80, 0, 0, 0, 0})
	for i := 0; ; i++ {
		h.mu.Lock()
		n := len(h.subs)
		h.mu.Unlock()
		if n == 0 {
			break
		}
		if i > 100 {
			t.Fatal("connection still subscribed after close")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// wsPair connects a client wsConn to a server wsConn over loopback.
func wsPair(t *testing.T) (client, server *wsConn) {
	t.Helper()
	got := make(chan *wsConn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") != "yes" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no test header"})
			return
		}
		if ws, err := wsAccept(w, r); err == nil {
			got <- ws
		}
	}))
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/x"

	// a refusal comes back as wsHTTPError with the error text of the server
	_, err := wsDial(t.Context(), url, nil, http.Header{})
	var he *wsHTTPError
	if !errors.As(err, &he) || he.Code != http.StatusUnauthorized || he.Text != "no test header" {
		t.Fatalf("refused dial: %v", err)
	}

	client, err = wsDial(t.Context(), url, nil, http.Header{"X-Test": {"yes"}})
	if err != nil {
		t.Fatal(err)
	}
	server = <-got
	for _, c := range []*wsConn{client, server} {
		c.conn.SetDeadline(time.Now().Add(10 * time.Second))
		t.Cleanup(func() { c.Close() })
	}
	return client, server
}

// rawFrame builds one frame by hand, to send what wsConn itself never would.
func rawFrame(fin bool, op byte, payload []byte, mask bool) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	head := []byte{b0}
	m := byte(0)
	if mask {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		head = append(head, m|byte(n))
	case n < 1<<16:
		head = append(head, m|126)
		head = binary.BigEndian.AppendUint16(head, uint16(n))
	default:
		head = append(head, m|127)
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	if !mask {
		return append(head, payload...)
	}
	key := []byte{1, 2, 3, 4}
	out := append(head, key...)
	for i, b := range payload {
		out = append(out, b^key[i%4])
	}
	return out
}

func TestWSRoundTrip(t *testing.T) {
	client, server := wsPair(t)
	if !client.client || server.client {
		t.Fatal("sides mixed up")
	}
	// both directions, with a small and a large (64-bit length) message
	big := bytes.Repeat([]byte("0123456789abcdef"), 200<<10/16) // 200 KiB
	for _, msg := range [][]byte{[]byte(`{"type":"hello"}`), big, {}} {
		go client.WriteText(msg)
		if got, err := server.ReadMessage(); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("client to server, %d bytes: %v", len(msg), err)
		}
		go server.WriteText(msg)
		if got, err := client.ReadMessage(); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("server to client, %d bytes: %v", len(msg), err)
		}
	}
	// a 16-bit length
	mid := bytes.Repeat([]byte("x"), 1000)
	go client.WriteText(mid)
	if got, err := server.ReadMessage(); err != nil || !bytes.Equal(got, mid) {
		t.Fatalf("1000 bytes: %v", err)
	}

	// writers may run at the same time
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); server.WriteText(big[:70000]) }()
	}
	for i := 0; i < 20; i++ {
		if got, err := client.ReadMessage(); err != nil || len(got) != 70000 {
			t.Fatalf("concurrent message %d: %d bytes, %v", i, len(got), err)
		}
	}
	wg.Wait()

	// close: the other side gets io.EOF
	go client.Close()
	if _, err := server.ReadMessage(); err != io.EOF {
		t.Fatalf("after close: %v", err)
	}
}

func TestWSFragmentsAndPings(t *testing.T) {
	client, server := wsPair(t)
	frames := 0
	server.onFrame = func() { frames++ }

	// a message in three frames with a ping in between (allowed by RFC 6455)
	var raw []byte
	raw = append(raw, rawFrame(false, 1, []byte("hel"), true)...)
	raw = append(raw, rawFrame(true, 9, []byte("p"), true)...)
	raw = append(raw, rawFrame(false, 0, []byte("lo "), true)...)
	raw = append(raw, rawFrame(true, 0, []byte("world"), true)...)
	go client.conn.Write(raw)
	if got, err := server.ReadMessage(); err != nil || string(got) != "hello world" || frames != 4 {
		t.Fatalf("fragmented: %q %v, %d frames", got, err, frames)
	}
	// the ping was answered with a pong carrying the same data
	r := bufio.NewReader(client.conn)
	if op, body := readFrame(t, r); op != 10 || string(body) != "p" {
		t.Fatalf("pong: opcode %d %q", op, body)
	}

	// the client answers pings of the server too, and skips pongs
	seen := 0
	client.onFrame = func() { seen++ }
	go func() {
		server.Ping()
		server.writeFrame(10, nil)
		server.WriteText([]byte("after"))
	}()
	if got, err := client.ReadMessage(); err != nil || string(got) != "after" || seen != 3 {
		t.Fatalf("after ping: %q %v, %d frames", got, err, seen)
	}
	// the pong for the server's ping is read and skipped by the server
	go client.WriteText([]byte("last"))
	frames = 0
	if got, err := server.ReadMessage(); err != nil || string(got) != "last" || frames != 2 {
		t.Fatalf("server after its ping: %q %v, %d frames", got, err, frames)
	}
}

func TestWSRefusals(t *testing.T) {
	// too large: one frame, and a message whose fragments together are too large
	client, server := wsPair(t)
	server.max = 1 << 10
	go client.WriteText(make([]byte, 2<<10))
	if _, err := server.ReadMessage(); err != errWSTooBig {
		t.Fatalf("oversize frame: %v", err)
	}
	client, server = wsPair(t)
	server.max = 1 << 10
	go client.conn.Write(append(rawFrame(false, 1, make([]byte, 800), true), rawFrame(true, 0, make([]byte, 800), true)...))
	if _, err := server.ReadMessage(); err != errWSTooBig {
		t.Fatalf("oversize fragments: %v", err)
	}

	// a client must mask, a server must not
	client, server = wsPair(t)
	go client.conn.Write(rawFrame(true, 1, []byte("plain"), false))
	if _, err := server.ReadMessage(); err == nil || !strings.Contains(err.Error(), "masked") {
		t.Fatalf("unmasked frame from a client: %v", err)
	}
	client, server = wsPair(t)
	go server.conn.Write(rawFrame(true, 1, []byte("masked"), true))
	if _, err := client.ReadMessage(); err == nil || !strings.Contains(err.Error(), "masked") {
		t.Fatalf("masked frame from a server: %v", err)
	}
	// what the client sends is masked on the wire
	client, server = wsPair(t)
	go client.WriteText([]byte("secret text"))
	head := make([]byte, 6+11)
	if _, err := io.ReadFull(server.r, head); err != nil || head[1]&0x80 == 0 || bytes.Contains(head, []byte("secret")) {
		t.Fatalf("client frame not masked: % x", head)
	}

	// a control frame may not be split or long, an unknown opcode ends it
	client, server = wsPair(t)
	go client.conn.Write(rawFrame(false, 9, []byte("x"), true))
	if _, err := server.ReadMessage(); err == nil {
		t.Fatal("split ping accepted")
	}
	client, server = wsPair(t)
	go client.conn.Write(rawFrame(true, 3, []byte("x"), true))
	if _, err := server.ReadMessage(); err == nil {
		t.Fatal("unknown opcode accepted")
	}
	client, server = wsPair(t)
	go client.conn.Write(rawFrame(true, 0, []byte("x"), true))
	if _, err := server.ReadMessage(); err == nil {
		t.Fatal("continuation without start accepted")
	}
}
