package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
