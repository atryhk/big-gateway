package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Browser presence socket (/api/presence), its own route: the
// relay node owns /ws, so the game socket never collides with it
// when the tunnel inbound is live.
//
// The game page always opens this socket and the about page describes
// it as a silent join: the upgrade completes, no welcome or state
// message follows, and the lobby count includes the joined socket for
// its lifetime. When the relay inbound is live the same upgrade is
// claimed presence channel exists in every deployment shape,
// relay live or not. A plain non-upgrade GET stays the app 404.

const presenceWSIdle = 90 * time.Second

// isPresenceUpgrade reports whether req is a WebSocket upgrade aimed
// at the exact presence route.
func isPresenceUpgrade(req *requestHead) bool {
	if req == nil || req.method != "GET" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.headers["upgrade"]), "websocket") {
		return false
	}
	return req.exactPath() == "/api/presence"
}

func wsKeyValid(key string) bool {
	decoded, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(decoded) == 16 &&
		base64.StdEncoding.EncodeToString(decoded) == key
}

func wsAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// servePresenceWS completes the upgrade and holds the socket silent:
// join/telemetry frames are read and discarded, ping is answered with
// pong, close is echoed once. Malformed handshakes get the game's own
// error page (400, or 426 naming version 13), matching the retired
// forms' answers.
func (s *runtimeState) servePresenceWS(conn net.Conn, br *bufio.Reader, bw *bufio.Writer, req *requestHead) {
	key := strings.TrimSpace(req.headers["sec-websocket-key"])
	version := strings.TrimSpace(req.headers["sec-websocket-version"])
	connTokens := strings.Split(strings.ToLower(req.headers["connection"]), ",")
	hasUpgradeToken := false
	for _, token := range connTokens {
		if strings.TrimSpace(token) == "upgrade" {
			hasUpgradeToken = true
		}
	}
	status := 0
	var extras []headerPair
	switch {
	case !hasUpgradeToken || !wsKeyValid(key) || version == "":
		status = 400
	case version != "13":
		status = 426
		extras = []headerPair{{"Sec-WebSocket-Version", "13"}}
	}
	if status != 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = writeResponse(bw, req, status, htmlContent, errorPageFor(status), extras, false)
		if conn.RemoteAddr() != nil {
			s.logRemoteAccess(conn.RemoteAddr().String(), "GET", "/api/presence", status)
		}
		return
	}
	if s.driftState().playersOnline() >= driftlineCapacity {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = writeResponse(bw, req, 503, jsonContent,
			[]byte(`{"error":"room full","capacity":32}`), nil, false)
		if conn.RemoteAddr() != nil {
			s.logRemoteAccess(conn.RemoteAddr().String(), "GET", "/api/presence", 503)
		}
		return
	}

	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	head := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Server: " + frontendToken + "\r\n" +
		"Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"
	if _, err := io.WriteString(bw, head); err != nil {
		return
	}
	if err := bw.Flush(); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	st := s.driftState()
	st.socketJoined()
	defer st.socketLeft()
	// Server ping every 30s: browsers do not ping on their own,
	// so a silent join used to hit the 90s read deadline and drop
	// (and the client never reconnected). Pong/any frame extends.
	done := make(chan struct{})
	defer close(done)
	var writeMu sync.Mutex
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				err := writeWSFrame(conn, 9, nil)
				_ = conn.SetWriteDeadline(time.Time{})
				writeMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	if conn.RemoteAddr() != nil {
		s.logRemoteAccess(conn.RemoteAddr().String(), "GET", "/api/presence", 101)
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(presenceWSIdle))
		opcode, payload, err := readWSFrame(br)
		if err != nil {
			return
		}
		switch opcode {
		case 8: // close: echo once, then end
			writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = writeWSFrame(conn, 8, payload)
			writeMu.Unlock()
			return
		case 9: // ping -> pong, same payload
			writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			err := writeWSFrame(conn, 10, payload)
			_ = conn.SetWriteDeadline(time.Time{})
			writeMu.Unlock()
			if err != nil {
				return
			}
		default:
			// Join/telemetry and pong: silent, as the about page says.
		}
	}
}

// readWSFrame reads one client frame (masked, per RFC 6455) and
// returns its opcode and unmasked payload. Payloads are capped; an
// oversized or unmasked frame ends the socket.
func readWSFrame(br *bufio.Reader) (int, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return 0, nil, err
	}
	opcode := int(head[0] & 0x0f)
	masked := head[1]&0x80 != 0
	length := int64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	if !masked || length < 0 || length > 64<<10 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return opcode, payload, nil
}

// writeWSFrame writes one unmasked server frame with a short payload
// (pong/close echoes are at most 125 bytes by construction here).
func writeWSFrame(conn net.Conn, opcode int, payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	frame := make([]byte, 0, 2+len(payload))
	frame = append(frame, 0x80|byte(opcode), byte(len(payload)))
	frame = append(frame, payload...)
	_, err := conn.Write(frame)
	return err
}
