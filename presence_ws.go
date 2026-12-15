package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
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

// presenceWSPing is well inside the idle deadline: the server
// pings, the browser pongs automatically, and each pong resets
// the read deadline, so a healthy socket never idle-drops.
const presenceWSPing = 30 * time.Second

// presenceSessionKey resolves the lobby session a presence socket
// belongs to, using the same keys as the game page: the session
// cookie when presented, else the client address. Joining and
// refreshing that session is what makes the online count a union
// instead of max(sessions, sockets): a socket-only browser is in
// the session set, a page+socket browser is in it once.
func presenceSessionKey(req *requestHead) string {
	if id := sessionCookieFromRequest(req); id != "" {
		return "c:" + id
	}
	if req.remote != "" {
		return clientKeyAddr(req.remote)
	}
	return ""
}

// presenceOriginOK rejects cross-site WebSocket joins when an
// Origin is presented: any web page could otherwise open this
// socket in a visitor's browser and spend lobby capacity.
// Non-browser clients send no Origin and are unaffected.
func presenceOriginOK(req *requestHead) bool {
	origin := strings.TrimSpace(req.headers["origin"])
	if origin == "" {
		return true
	}
	host := strings.TrimSpace(req.headers["host"])
	if host == "" {
		return false
	}
	rest := origin
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	} else {
		return false // "null" and other opaque origins
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return strings.EqualFold(rest, host)
}

// presenceReserve atomically checks capacity and counts the
// socket. The old check-then-join let a concurrent burst all
// pass the gate before any of them was counted.
func (st *driftlineState) presenceReserve() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.playersOnlineLocked(time.Now()) >= driftlineCapacity {
		return false
	}
	st.joinedSockets++
	return true
}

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
	case !hasUpgradeToken || !wsKeyValid(key) || version == "" ||
		!presenceOriginOK(req):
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
	st := s.driftState()
	if !st.presenceReserve() {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = writeResponse(bw, req, 503, jsonContent,
			[]byte(`{"error":"room full","capacity":`+
				strconv.Itoa(driftlineCapacity)+`}`), nil, false)
		if conn.RemoteAddr() != nil {
			s.logRemoteAccess(conn.RemoteAddr().String(), "GET", "/api/presence", 503)
		}
		return
	}
	// The reservation is the join count; release it on every exit.
	defer st.socketLeft()

	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	head := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Server: " + frontendToken + "\r\n" +
		"Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n"
	// Echo the first requested subprotocol when it is a plain
	// token: a client that asked for one fails the handshake in
	// the browser if the server selects none.
	if proto := strings.TrimSpace(
		strings.Split(req.headers["sec-websocket-protocol"], ",")[0]); proto != "" &&
		strings.IndexFunc(proto, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' ||
				strings.ContainsRune("!#$%&'*+-.^_`|~", r))
		}) < 0 {
		head += "Sec-WebSocket-Protocol: " + proto + "\r\n"
	}
	head += "\r\n"
	if _, err := io.WriteString(bw, head); err != nil {
		return
	}
	if err := bw.Flush(); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	// Join the lobby session this socket belongs to (see
	// presenceSessionKey). A cookie socket retires the address
	// entry its first cookieless page load created, exactly like
	// the game-page route, so one browser is never two pilots.
	skey := presenceSessionKey(req)
	if skey != "" {
		if strings.HasPrefix(skey, "c:") && req.remote != "" {
			st.forgetSession(clientKeyAddr(req.remote))
		}
		st.touchSession(skey, true)
	}
	// Server ping every 30s: browsers do not ping on their own,
	// so a silent join used to hit the 90s read deadline and drop
	// (and the client never reconnected). Pong/any frame extends.
	done := make(chan struct{})
	defer close(done)
	var writeMu sync.Mutex
	go func() {
		t := time.NewTicker(presenceWSPing)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				// The socket is alive, so its lobby session is
				// too: refresh inside the 45 s TTL instead of
				// letting the session expire under a live
				// socket and the count fall back to max().
				if skey != "" {
					st.touchSession(skey, true)
				}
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
	fin := head[0]&0x80 != 0
	rsv := head[0] & 0x70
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
	switch opcode {
	case 0, 1, 2, 8, 9, 10:
	default:
		return 0, nil, io.ErrUnexpectedEOF
	}
	// Control frames are never fragmented and carry at most
	// 125 bytes (RFC 6455 §5.5); RSV bits need a negotiated
	// extension, which this socket never negotiates.
	if !masked || rsv != 0 || length < 0 || length > 64<<10 ||
		(opcode >= 8 && (!fin || length > 125)) ||
		(opcode == 8 && length == 1) {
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
