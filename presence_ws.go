package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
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

// presenceWSFrameRate bounds inbound frames per socket: presence
// telemetry is a few frames a minute, but an uncapped ping flood
// made the server pong at line rate (CPU + bandwidth, 1:1).
// Burst 60, refill 10/s; exceeding it ends the socket.
type wsFrameLimiter struct {
	tokens float64
	last   time.Time
}

func (l *wsFrameLimiter) allow(now time.Time) bool {
	if l.last.IsZero() {
		l.tokens, l.last = 60, now
	}
	l.tokens += now.Sub(l.last).Seconds() * 10
	if l.tokens > 60 {
		l.tokens = 60
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// presenceSessionKey resolves the lobby session a presence socket
// belongs to, using the same keys as the game page: the session
// cookie when presented, else the client address. Joining and
// refreshing that session is what makes the online count a union
// instead of max(sessions, sockets): a socket-only browser is in
// the session set, a page+socket browser is in it once.
func (s *runtimeState) presenceSessionKey(req *requestHead) string {
	if id := sessionCookieFromRequest(req); id != "" {
		return "c:" + id
	}
	// clientRateKey buckets tunnel arrivals by CF-Connecting-IP
	// (only when the request really came through the tunnel):
	// keying on req.remote alone put every tunnel visitor in
	// one loopback bucket.
	if req.remote != "" {
		return s.clientRateKey(req)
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
	// Default ports are the same authority spelled two
	// ways: Origin https://example.com:443 with Host
	// example.com (or the reverse, behind a tunnel/proxy
	// that rewrites Host) used to 400 legitimate presence.
	scheme := ""
	if i := strings.Index(origin, "://"); i >= 0 {
		scheme = strings.ToLower(origin[:i])
	}
	stripDefault := func(authority string) string {
		if scheme == "https" &&
			strings.HasSuffix(authority, ":443") {
			return authority[:len(authority)-4]
		}
		if scheme == "http" &&
			strings.HasSuffix(authority, ":80") {
			return authority[:len(authority)-3]
		}
		return authority
	}
	return strings.EqualFold(stripDefault(rest),
		stripDefault(host))
}

// presenceReserve is the keyless form (each socket its own
// pilot), kept for callers without a session key.
func (st *driftlineState) presenceReserve() bool {
	return st.presenceReserveKey("", "")
}

const (
	presenceMaxPerKey  = 8   // tabs per browser
	presenceMaxPerIP   = 64  // sockets per client address (NAT-safe)
	presenceMaxSockets = 256 // global presence socket budget
	// presenceMaxDistinctPerIP caps distinct pilots (session
	// keys, or keyless sockets) one address may hold at once,
	// matching the homepage distinct-creation rate: 24 forged
	// keys from one address used to spend the whole
	// non-reserve room. NAT取舍: more genuinely distinct
	// browsers than this behind one address still get the
	// page and status poll; only extra presence sockets wait.
	presenceMaxDistinctPerIP = 8
	// relayReserveSlots are room slots presence can never
	// take: a presence socket creates a lobby session, and
	// the relay gate counts sessions, so fake-session
	// presence floods filled the room and 503'd the tunnel
	// node even though presence itself was excluded.
	relayReserveSlots = 8
)

// presenceSocketBudget is the global presence budget for a
// connection ceiling: at most presenceMaxSockets, and always
// leaving a reserve of connection slots for relay and ordinary
// HTTP. A fixed 256 against a low-memory ceiling of ~48 let
// presence sockets spend the whole connSem and shed everyone
// else. connLimit <= 0 (no semaphore yet) keeps the old cap.
func presenceSocketBudget(connLimit int) int {
	if connLimit <= 0 {
		return presenceMaxSockets
	}
	reserve := connLimit / 4
	if reserve < 16 {
		reserve = 16
	}
	if reserve > connLimit/2 && connLimit >= 16 {
		// Small tiers were non-monotonic: limit 23 gave
		// budget 11 (reserve 12 via the tiny-tier floor
		// below) while 24 gave 8 (reserve 16) -- one more
		// connection slot, three fewer presence seats.
		// Capping the reserve at half the ceiling keeps
		// budget monotonic and still leaves at least half
		// for relay/HTTP at every tier.
		reserve = connLimit / 2
	}
	budget := connLimit - reserve
	if budget < 8 {
		// Tiny ceilings (CONN_LIMIT is console-settable down
		// to 1): the old floor of 8 made the reserve negative
		// and let presence spend slots that do not exist.
		// Keep at least half the ceiling for everyone else;
		// budget stays >= 1 because 0 means "no cap" to the
		// reservation check.
		budget = connLimit / 2
		if budget < 1 {
			budget = 1
		}
	}
	if budget > presenceMaxSockets {
		budget = presenceMaxSockets
	}
	return budget
}

// presenceMaxLifetime bounds one presence socket's life; the
// browser client reconnects with backoff, so rotation costs a
// brief rejoin and stops a socket (or a flood of them) from
// holding its connection slot forever. Jitter by session key
// keeps a roomful of sockets from rotating in one second.
const presenceMaxLifetime = 30 * time.Minute

func presenceLifetime(key string) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return presenceMaxLifetime +
		time.Duration(h.Sum32()%300)*time.Second
}

// presenceReserveKey atomically checks capacity and counts the
// socket under its lobby session key. A browser already counted
// (another tab) is admitted even when the room is full -- it
// adds no pilot -- subject to per-key/per-IP socket caps so one
// source cannot spend the whole socket budget. A new key is
// admitted only below capacity. Presence never blocks the
// relay gate (see relayReserve), so unauthenticated presence
// cannot 503 the tunnel node.
func (st *driftlineState) presenceReserveKey(key, ipKey string) bool {
	return st.presenceReserveBudget(key, ipKey,
		presenceMaxSockets, presenceMaxPerIP)
}

// presenceReserveBudget is presenceReserveKey with the caller's
// socket budget and per-address cap (aligned to the connection
// ceiling by servePresenceWS).
func (st *driftlineState) presenceReserveBudget(key, ipKey string,
	budget, perIP int) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.presenceKeys == nil {
		st.presenceKeys = map[string]int{}
	}
	if st.presenceIPs == nil {
		st.presenceIPs = map[string]int{}
	}
	if st.presenceIPKeys == nil {
		st.presenceIPKeys = map[string]map[string]int{}
	}
	if st.presenceAnonIPs == nil {
		st.presenceAnonIPs = map[string]int{}
	}
	// Distinct-pilot cap per address (see the const): a new
	// key from an address already holding the cap of distinct
	// keys is refused; tabs of a held key and other addresses
	// are unaffected. Keyless sockets count the same way.
	if ipKey != "" {
		if key == "" {
			if st.presenceAnonIPs[ipKey] >= presenceMaxDistinctPerIP {
				return false
			}
		} else if st.presenceIPKeys[ipKey][key] == 0 &&
			st.presenceKeys[key] == 0 &&
			len(st.presenceIPKeys[ipKey]) >= presenceMaxDistinctPerIP {
			// A tab of a key already present from another
			// address (IP rotation / dual-stack) adds no
			// pilot; it used to be refused by the new
			// address's distinct cap anyway.
			return false
		}
	}
	if key != "" && st.presenceKeys[key] >= presenceMaxPerKey {
		return false
	}
	if ipKey != "" && perIP > 0 && st.presenceIPs[ipKey] >= perIP {
		return false
	}
	if budget > 0 && st.joinedSockets-st.relaySockets >= budget {
		return false
	}
	already := key != "" && st.presenceKeys[key] > 0
	ownSession := false
	if !already && key != "" {
		// Own lobby session already occupies a pilot slot;
		// the socket adds none, so the admission count
		// below must not refuse it. The distinct-presence
		// room cap still applies: exempting it let a table
		// of forged sessions each open a socket past the
		// room cap (bugfix5 pin).
		if seen, ok := st.sessions[key]; ok &&
			time.Since(seen) <= driftlineSessionTTL {
			ownSession = true
		}
	}
	if !already {
		// A new distinct presence pilot is bounded by the
		// room itself. Tabs of a key already present stay
		// exempt: they add no pilot.
		if len(st.presenceKeys)+st.presenceAnon >=
			driftlineCapacity {
			return false
		}
	}
	if !already && !ownSession &&
		st.countForAdmissionLocked(time.Now()) >=
			driftlineCapacity-relayReserveSlots {
		return false
	}
	if !already && !ownSession && ipKey != "" {
		// Distinct-creation rate per address, the same
		// 8/min the homepage charges (homeSessionDistinct
		// PerIP): the concurrent distinct cap alone was
		// walked around sequentially -- join, leave,
		// rejoin under a fresh cookie, each round leaving
		// a 45 s session, until one address held the whole
		// non-reserve room and legitimate newcomers were
		// refused. A browser that loaded the page first
		// holds a live session and is exempt above, so
		// this never double-charges the normal join; only
		// socket-first distinct pilots pay, exactly the
		// forged-cookie shape. NAT取舍同主页: past 8 new
		// socket-first pilots a minute behind one address,
		// presence waits for the window; page/status serve.
		now := time.Now()
		if st.presenceHits == nil {
			st.presenceHits = map[string][]time.Time{}
		}
		hits := st.presenceHits[ipKey][:0]
		for _, at := range st.presenceHits[ipKey] {
			if now.Sub(at) < time.Minute {
				hits = append(hits, at)
			}
		}
		if len(hits) >= presenceMaxDistinctPerIP {
			st.presenceHits[ipKey] = hits
			return false
		}
		st.presenceHits[ipKey] = append(hits, now)
		if len(st.presenceHits) > 1024 {
			for k, v := range st.presenceHits {
				if len(v) == 0 ||
					now.Sub(v[len(v)-1]) >= time.Minute {
					delete(st.presenceHits, k)
				}
			}
		}
	}
	st.joinedSockets++
	if key == "" {
		st.presenceAnon++
	} else {
		st.presenceKeys[key]++
	}
	if ipKey != "" {
		st.presenceIPs[ipKey]++
		if key == "" {
			st.presenceAnonIPs[ipKey]++
		} else {
			keys := st.presenceIPKeys[ipKey]
			if keys == nil {
				keys = map[string]int{}
				st.presenceIPKeys[ipKey] = keys
			}
			keys[key]++
		}
	}
	return true
}

// presenceLeft releases one presenceReserveKey admission.
func (st *driftlineState) presenceLeft(key, ipKey string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.joinedSockets > 0 {
		st.joinedSockets--
	}
	if key == "" {
		if st.presenceAnon > 0 {
			st.presenceAnon--
		}
	} else if st.presenceKeys[key] <= 1 {
		delete(st.presenceKeys, key)
	} else {
		st.presenceKeys[key]--
	}
	if ipKey != "" {
		if st.presenceIPs[ipKey] <= 1 {
			delete(st.presenceIPs, ipKey)
		} else {
			st.presenceIPs[ipKey]--
		}
		if key == "" {
			if st.presenceAnonIPs[ipKey] <= 1 {
				delete(st.presenceAnonIPs, ipKey)
			} else {
				st.presenceAnonIPs[ipKey]--
			}
		} else if keys := st.presenceIPKeys[ipKey]; keys != nil {
			if keys[key] <= 1 {
				delete(keys, key)
			} else {
				keys[key]--
			}
			if len(keys) == 0 {
				delete(st.presenceIPKeys, ipKey)
			}
		}
	}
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

// firstValidWSToken returns the first subprotocol token
// that is a plain token: only the first used to be looked
// at, so an invalid first entry suppressed a valid second
// and subprotocol-requiring clients failed the handshake.
func firstValidWSToken(header string) string {
	for _, tok := range strings.Split(header, ",") {
		tok = strings.TrimSpace(tok)
		if tok != "" && strings.IndexFunc(tok, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' ||
				strings.ContainsRune("!#$%&'*+-.^_`|~", r))
		}) < 0 {
			return tok
		}
	}
	return ""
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
	skey := s.presenceSessionKey(req)
	ipKey := ""
	if req.remote != "" {
		ipKey = s.clientRateKey(req)
	}
	connLimit := 0
	if s.connSem != nil {
		connLimit = cap(s.connSem)
	}
	perIP := presenceMaxPerIP
	if n := s.perIPConnLimit(); n < perIP {
		perIP = n // align with the per-address connection ceiling
	}
	if !st.presenceReserveBudget(skey, ipKey,
		presenceSocketBudget(connLimit), perIP) {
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
	defer st.presenceLeft(skey, ipKey)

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
	if proto := firstValidWSToken(
		req.headers["sec-websocket-protocol"]); proto != "" &&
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
	if skey != "" {
		if req.remote != "" {
			// Retire the address-keyed entry the first cookieless
			// page load created (loopback bucket behind the
			// tunnel included), so one browser is one pilot --
			// but only on handover, when this cookie session is
			// new. A browser whose session is already live
			// deleting the address entry on every reconnect
			// kept erasing a cookieless neighbour behind the
			// same NAT; that entry expires on its own TTL.
			st.mu.Lock()
			handover := !st.sessionLiveLocked(skey, time.Now())
			st.mu.Unlock()
			if handover {
				st.forgetSession(clientKeyAddr(req.remote))
				if ipKey != "" && ipKey != skey {
					st.forgetSession(ipKey)
				}
			}
		}
		st.touchSession(skey, true)
	}
	// Server ping every 30s: browsers do not ping on their own,
	// so a silent join used to hit the 90s read deadline and drop
	// (and the client never reconnected). Pong/any frame extends.
	done := make(chan struct{})
	defer close(done)
	var writeMu sync.Mutex
	// Lifetime rotation (see presenceMaxLifetime): close with
	// 1001 so the client reconnects instead of holding the
	// slot indefinitely.
	rotate := time.AfterFunc(presenceLifetime(skey), func() {
		writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = writeWSFrame(conn, 8, []byte{0x03, 0xe9}) // 1001
		writeMu.Unlock()
		_ = conn.Close()
	})
	defer rotate.Stop()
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
					// Refresh-only: a creating touch
					// revived an address session the
					// cookie handover had retired,
					// counting one browser as two
					// pilots for the socket's life.
					// The 30 s ping lands inside the
					// 45 s TTL, so a live session
					// never lapses under its socket.
					st.touchSession(skey, false)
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

	fragmenting := false
	var frameLimit wsFrameLimiter
	for {
		_ = conn.SetReadDeadline(time.Now().Add(presenceWSIdle))
		opcode, payload, fin, err :=
			readWSFrameFinLimited(br, &frameLimit)
		if err != nil {
			return
		}
		// Fragmentation state machine: a continuation without a
		// start, or a new data frame mid-message, ends the
		// socket (control frames may interleave legally).
		switch {
		case opcode == 0 && !fragmenting:
			return
		case (opcode == 1 || opcode == 2) && fragmenting:
			return
		case opcode == 1 && fin && !utf8.Valid(payload):
			return // text messages must be valid UTF-8
		case opcode == 1 || opcode == 2:
			fragmenting = !fin
		case opcode == 0 && fin:
			fragmenting = false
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

// readWSFrame reads one client frame; see readWSFrameFin.
func readWSFrame(br *bufio.Reader) (int, []byte, error) {
	opcode, payload, _, err := readWSFrameFin(br)
	return opcode, payload, err
}

// readWSFrameFin reads one client frame (masked, per RFC 6455)
// and returns its opcode, unmasked payload and FIN bit.
// Payloads are capped; a malformed frame ends the socket:
// unmasked, RSV bits, non-minimal length encoding, fragmented
// or oversized control frames, 1-byte close payloads and
// reserved close codes are all rejected.
func readWSFrameFin(br *bufio.Reader) (int, []byte, bool, error) {
	return readWSFrameFinLimited(br, nil)
}

// readWSFrameFinLimited charges the frame limiter after the
// header (length known, frame shape validated) but before
// the payload is allocated, read and unmasked: charging
// after the whole 64 KiB frame was processed let a burst
// spend the full allocation+unmask cost per frame before
// the socket was ended.
func readWSFrameFinLimited(br *bufio.Reader,
	limit *wsFrameLimiter) (int, []byte, bool, error) {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return 0, nil, false, err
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
			return 0, nil, false, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
		if length < 126 {
			return 0, nil, false, io.ErrUnexpectedEOF // non-minimal
		}
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, false, err
		}
		if ext[0]&0x80 != 0 {
			return 0, nil, false, io.ErrUnexpectedEOF // MSB must be 0
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
		if length < 65536 {
			return 0, nil, false, io.ErrUnexpectedEOF // non-minimal
		}
	}
	switch opcode {
	case 0, 1, 2, 8, 9, 10:
	default:
		return 0, nil, false, io.ErrUnexpectedEOF
	}
	// Control frames are never fragmented and carry at most
	// 125 bytes (RFC 6455 \u00a75.5); RSV bits need a negotiated
	// extension, which this socket never negotiates.
	if !masked || rsv != 0 || length < 0 || length > 64<<10 ||
		(opcode >= 8 && (!fin || length > 125)) ||
		(opcode == 8 && length == 1) {
		return 0, nil, false, io.ErrUnexpectedEOF
	}
	if limit != nil && !limit.allow(time.Now()) {
		return 0, nil, false, io.ErrUnexpectedEOF
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return 0, nil, false, err
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, false, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	if opcode == 8 && length >= 2 {
		code := int(binary.BigEndian.Uint16(payload[:2]))
		// Reserved/invalid close codes (1004, 1005, 1006, 1015,
		// <1000, 1016-2999 unassigned ranges we do not accept).
		if code < 1000 || code == 1004 || code == 1005 ||
			code == 1006 || code == 1015 ||
			(code >= 1016 && code < 3000) || code >= 5000 {
			return 0, nil, false, io.ErrUnexpectedEOF
		}
		if !utf8.Valid(payload[2:]) {
			return 0, nil, false, io.ErrUnexpectedEOF
		}
	}
	return opcode, payload, fin, nil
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
