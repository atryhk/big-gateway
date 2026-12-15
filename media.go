package main

// Private media fetch desk (operator's own library, direct fetch,
// no transcoding, no cache library). Default ON and linked from
// the homepage nav: the /media face is public, while the desk
// and playback stay gated below. Only an explicit MEDIA_ENABLE
// 0/false/no/off turns it off; while off every /media path
// answers exactly like an unknown game page. Playback is
// signature-triggered only; the desk needs the operator session or
// a media entry cookie. Upstream fetching is SSRF-gated on every
// hop (see mediaValidateTarget) and streamed, never buffered whole
// and never stored. Statistics record only bytes that really moved.

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type mediaItem struct {
	ID         string `json:"id"`
	URL        string `json:"url"`
	Title      string `json:"title"`
	Kind       string `json:"kind"` // prog | hls | audio | img
	Size       int64  `json:"size"`
	Referer    string `json:"referer,omitempty"`
	AddedAt    int64  `json:"added_at"`
	LastPlay   int64  `json:"last_play"`
	BytesOut   int64  `json:"bytes_out"`
	Unverified bool   `json:"unverified,omitempty"`
}

type mediaStat struct {
	At     int64  `json:"at"`
	Item   string `json:"item"`
	Kind   string `json:"kind"`
	Entry  string `json:"entry"` // direct | tunnel
	In     int64  `json:"in"`
	Out    int64  `json:"out"`
	Ms     int64  `json:"ms"`
	Status int    `json:"status"`
}

type mediaState struct {
	Key string `json:"key"` // hex, media-only signing key
	// EntryEpoch revokes every outstanding entry link/cookie when
	// bumped from the desk (admin session only). Epoch 0 signs the
	// historical "desk" id; later epochs sign "desk|<epoch>".
	EntryEpoch int              `json:"entry_epoch,omitempty"`
	Items      []*mediaItem     `json:"items"`
	Daily      map[string]int64 `json:"daily_out"`
	Stats      []mediaStat      `json:"stats,omitempty"`
}

type mediaRuntime struct {
	mu      sync.Mutex
	loaded  bool
	st      *mediaState
	streams int
	imgSem  chan struct{}
	imgRL   map[string][]time.Time
}

var mediaRTs sync.Map // *runtimeState -> *mediaRuntime

func (s *runtimeState) mediaRT() *mediaRuntime {
	rt, _ := mediaRTs.LoadOrStore(s, &mediaRuntime{
		imgSem: make(chan struct{}, 2),
		imgRL:  map[string][]time.Time{},
	})
	return rt.(*mediaRuntime)
}

// mediaEnabled defaults ON: only an explicit off spelling
// (0/false/no/off) disables the desk. Unset, empty and the
// on spellings all serve the public face.
func (s *runtimeState) mediaEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(s.getEnv("MEDIA_ENABLE", ""))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

func (s *runtimeState) mediaMaxStreams() int {
	n, err := strconv.Atoi(strings.TrimSpace(s.getEnv("MEDIA_MAX_STREAMS", "")))
	if err != nil || n < 1 {
		return 2
	}
	if n > 4 {
		return 4 // clamp, do not silently reset an explicit setting
	}
	return n
}

// mediaLoad reads (or mints) the sealed media state. A damaged file
// degrades to an empty library with a console warning; the signing
// key is never silently rotated without that warning.
func (s *runtimeState) mediaLoad() *mediaState {
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.loaded {
		return rt.st
	}
	rt.loaded = true
	rt.st = &mediaState{Daily: map[string]int64{}}
	path := s.statePath("media.dat")
	if raw, ok := readStateFile(path); ok && len(raw) > 0 {
		var st mediaState
		if json.Unmarshal(raw, &st) == nil && st.Key != "" {
			if st.Daily == nil {
				st.Daily = map[string]int64{}
			}
			rt.st = &st
			return rt.st
		}
		consoleLogPush("[warn] 媒体库状态损坏，已降级为空库（旧链接失效）")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return rt.st
	}
	rt.st.Key = hex.EncodeToString(key)
	s.mediaSaveLocked(rt)
	return rt.st
}

func (s *runtimeState) mediaSaveLocked(rt *mediaRuntime) {
	raw, err := json.Marshal(rt.st)
	if err != nil {
		return
	}
	_ = writeSealedState(s.statePath("media.dat"), raw)
}

func (s *runtimeState) mediaKey() []byte {
	st := s.mediaLoad()
	key, _ := hex.DecodeString(st.Key)
	return key
}

func (s *runtimeState) mediaSign(scope, id string, exp int64) string {
	key := s.mediaKey()
	if len(key) == 0 {
		// No key could be minted (rand failure): fail closed
		// instead of signing with a predictable empty key.
		return ""
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s|%s|%d", scope, id, exp)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

func (s *runtimeState) mediaVerify(scope, id, sig string, exp int64) bool {
	if exp < time.Now().Unix() || sig == "" {
		return false
	}
	want := s.mediaSign(scope, id, exp)
	return subtle.ConstantTimeCompare([]byte(sig), []byte(want)) == 1
}

func (s *runtimeState) mediaSignedPath(scope, id string, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	return fmt.Sprintf("sig=%s&exp=%d", s.mediaSign(scope, id, exp), exp)
}

// --- SSRF gate -------------------------------------------------------

var mediaBlockedPorts = map[int]bool{
	22: true, 23: true, 25: true, 53: true, 111: true, 135: true,
	139: true, 445: true, 1433: true, 1521: true, 2049: true,
	2181: true, 2375: true, 2376: true, 2379: true, 2380: true,
	3306: true, 5432: true, 5601: true, 5672: true, 5900: true,
	5984: true, 5985: true, 5986: true, 6379: true, 6378: true,
	7001: true, 8009: true, 8086: true, 8500: true, 9000: true,
	9200: true, 11211: true, 27017: true,
}

func mediaIPBlocked(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] >= 240:
			return true
		case v4[0] == 100 && v4[1]&0xc0 == 64: // CGNAT 100.64/10
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0/24
			return true
		case v4[0] == 198 && v4[1]&0xfe == 18: // benchmarking 198.18/15
			return true
		}
		return false
	}
	// IPv6: only global unicast outside documentation/reserved space.
	if ip[0]&0xe0 != 0x20 {
		return true
	}
	if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
		return true // 2001:db8::/32 documentation
	}
	if ip[0] == 0x20 && ip[1] == 0x02 {
		return true // 2002::/16 6to4 embeds an IPv4 address
	}
	if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x00 && ip[3] == 0x00 {
		return true // 2001::/32 Teredo embeds an IPv4 address
	}
	return false
}

// mediaValidateTarget checks scheme/credentials/port and resolves
// the host, rejecting if ANY answer is non-public. It returns the
// pinned IPs to dial (DNS-rebinding safe: dial what was checked).
func mediaValidateTarget(u *url.URL, publicImg bool) ([]net.IP, error) {
	return mediaValidateTargetPort(u, publicImg, 0)
}

// mediaValidateTargetPort additionally restricts the port to
// 80/443 or extraPort when extraPort > 0. Playlist/segment and
// redirect targets use it so upstream-controlled URLs cannot aim
// the fetcher at arbitrary public ports; only the operator-added
// item URL itself may name a non-standard port.
func mediaValidateTargetPort(u *url.URL, publicImg bool, extraPort int) ([]net.IP, error) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("scheme not allowed")
	}
	if u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("credentials/fragment not allowed")
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, fmt.Errorf("bad host")
	}
	port := u.Port()
	pnum := 443
	if u.Scheme == "http" {
		pnum = 80
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("bad port")
		}
		pnum = p
	}
	if publicImg && pnum != 80 && pnum != 443 {
		return nil, fmt.Errorf("port not allowed")
	}
	if extraPort > 0 && pnum != 80 && pnum != 443 && pnum != extraPort {
		return nil, fmt.Errorf("port not allowed")
	}
	if mediaBlockedPorts[pnum] {
		return nil, fmt.Errorf("port blocked")
	}
	if ip := net.ParseIP(host); ip != nil {
		if mediaIPBlocked(ip) {
			return nil, fmt.Errorf("non-public address")
		}
		return []net.IP{ip}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve failed")
	}
	for _, ip := range ips {
		if mediaIPBlocked(ip) {
			return nil, fmt.Errorf("non-public address")
		}
	}
	return ips, nil
}

// mediaFetch performs one SSRF-gated request, following at most 5
// redirects with full revalidation per hop. The dialer pins the
// validated IP; TLS ServerName and Host keep the original name and
// certificate verification stays on.
func (s *runtimeState) mediaFetch(ctx context.Context, rawurl, method string,
	headers map[string]string, publicImg bool) (*http.Response, string, error) {
	return s.mediaFetchAllowed(ctx, rawurl, method, headers, publicImg, 0)
}

// mediaFetchAllowed is mediaFetch with a port policy: when
// allowedPort > 0 every hop (first and redirects) must use
// 80/443 or allowedPort. HLS passes the item's port, because
// playlist/segment URLs are upstream-controlled. Operator-added
// prog items pass 0 and keep redirect freedom (blocked service
// ports and non-public addresses still apply on every hop).
func (s *runtimeState) mediaFetchAllowed(ctx context.Context, rawurl, method string,
	headers map[string]string, publicImg bool, allowedPort int) (*http.Response, string, error) {
	current := rawurl
	for hop := 0; hop <= 5; hop++ {
		u, err := url.Parse(current)
		if err != nil {
			return nil, "", fmt.Errorf("bad url")
		}
		ips, err := mediaValidateTargetPort(u, publicImg, allowedPort)
		if err != nil {
			return nil, "", err
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		if len(ips) > 6 {
			ips = ips[:6] // bound sequential dial attempts per hop
		}
		tr := &http.Transport{
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 15 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			TLSClientConfig:       &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var lastErr error
				for _, ip := range ips {
					c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
					if err == nil {
						return c, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
		}
		req, err := http.NewRequestWithContext(ctx, method, current, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126 Safari/537.36")
		req.Header.Set("Accept", "*/*")
		for k, v := range headers {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			if loc == "" || hop == 5 {
				return nil, "", fmt.Errorf("redirect limit")
			}
			next, err := u.Parse(loc)
			if err != nil {
				return nil, "", fmt.Errorf("bad redirect")
			}
			current = next.String()
			continue
		}
		return resp, current, nil
	}
	return nil, "", fmt.Errorf("redirect limit")
}

// --- streaming --------------------------------------------------------

func mediaEntryKind(s *runtimeState, req *requestHead) string {
	host := req.headers["host"]
	s.mu.RLock()
	argo := s.argoDomain
	s.mu.RUnlock()
	if argo != "" && strings.EqualFold(host, argo) {
		return "tunnel"
	}
	return "direct"
}

func (s *runtimeState) mediaRecord(stat mediaStat) {
	if stat.In < 0 {
		stat.In = 0
	}
	if stat.Out < 0 {
		stat.Out = 0
	}
	st := s.mediaLoad() // never silently drop a stat pre-load
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st.Stats = append(st.Stats, stat)
	if len(st.Stats) > 512 {
		// Copy on trim: reslicing kept the ever-growing backing
		// array alive for the life of the process.
		st.Stats = append([]mediaStat(nil), st.Stats[len(st.Stats)-512:]...)
	}
	day := time.Unix(stat.At, 0).Format("2006-01-02")
	st.Daily[day] += stat.Out
	for len(st.Daily) > 30 {
		keys := make([]string, 0, len(st.Daily))
		for k := range st.Daily {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		delete(st.Daily, keys[0])
	}
	for _, it := range st.Items {
		if it.ID == stat.Item {
			it.BytesOut += stat.Out
			// A failed fetch is recorded as an attempt, but it
			// is not a play: LastPlay only moves on success,
			// or eviction/recency read a lie.
			if stat.Status > 0 && stat.Status < 400 {
				it.LastPlay = stat.At
			}
		}
	}
	s.mediaSaveLocked(rt)
}

// mediaStreamUpstream writes the upstream response to the client,
// streaming in 32KiB chunks with per-chunk flush. Range answers are
// passed through honestly (206 only when upstream said 206).
// mediaStreamUpstream returns (in, out, complete). complete=false
// means the body was cut short (write error or byte cap): the
// caller must close the connection, never keep-alive on a frame
// whose Content-Length/chunked body did not finish.
func (s *runtimeState) mediaStreamUpstream(bw *bufio.Writer, req *requestHead,
	resp *http.Response, maxBytes int64) (in, out int64, complete bool) {
	return s.mediaStreamUpstreamCtx(bw, req, resp, maxBytes, nil)
}

// mediaStreamIdle bounds upstream silence mid-stream.
var mediaStreamIdle = 90 * time.Second

// mediaStreamUpstreamCtx additionally arms an idle watchdog: a
// trickling upstream used to hold a stream slot for the whole
// request context (6 h for prog). No chunk for 90 s cancels the
// fetch. out counts only chunks whose flush succeeded, so the
// ledger never claims bytes the client did not receive.
func (s *runtimeState) mediaStreamUpstreamCtx(bw *bufio.Writer, req *requestHead,
	resp *http.Response, maxBytes int64, cancel context.CancelFunc) (in, out int64, complete bool) {
	status := resp.StatusCode
	req.respStatus = status
	ctype := resp.Header.Get("Content-Type")
	if ctype == "" || strings.ContainsAny(ctype, "\r\n") {
		ctype = "application/octet-stream"
	}
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	fmt.Fprintf(&hdr, "Content-Type: %s\r\n", ctype)
	chunked := resp.ContentLength < 0
	if !chunked {
		fmt.Fprintf(&hdr, "Content-Length: %d\r\n", resp.ContentLength)
	} else {
		hdr.WriteString("Transfer-Encoding: chunked\r\n")
	}
	for _, h := range []string{"Content-Range", "Accept-Ranges", "ETag", "Last-Modified"} {
		if v := resp.Header.Get(h); v != "" && !strings.ContainsAny(v, "\r\n") {
			fmt.Fprintf(&hdr, "%s: %s\r\n", h, v)
		}
	}
	hdr.WriteString("Cache-Control: private, no-store\r\n")
	hdr.WriteString("Referrer-Policy: no-referrer\r\n")
	hdr.WriteString("X-Content-Type-Options: nosniff\r\n")
	// Upstream bytes are untrusted same-origin content (an SVG or
	// error page can carry script): sandbox it so it can never run
	// in this origin and reach the console/session.
	hdr.WriteString("Content-Security-Policy: sandbox\r\n")
	if req.keepAlive {
		hdr.WriteString("Connection: keep-alive\r\n")
	} else {
		hdr.WriteString("Connection: close\r\n")
	}
	hdr.WriteString("\r\n")
	if req.extendWrite != nil {
		req.extendWrite()
	}
	if _, err := bw.WriteString(hdr.String()); err != nil {
		return 0, 0, false
	}
	if err := bw.Flush(); err != nil {
		return 0, 0, false
	}
	if req.method == "HEAD" {
		return 0, 0, true
	}
	buf := make([]byte, 32<<10)
	cut := false
	var idle *time.Timer
	if cancel != nil {
		idle = time.AfterFunc(mediaStreamIdle, cancel)
		defer idle.Stop()
	}
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if idle != nil {
				idle.Reset(mediaStreamIdle)
			}
			in += int64(n)
			write := n
			over := false
			if maxBytes > 0 && out+int64(write) > maxBytes {
				// Deliver exactly up to the cap, then cut:
				// discarding the whole chunk under-delivered
				// and left in/out unreconcilable.
				write = int(maxBytes - out)
				over = true
			}
			if write > 0 {
				if req.extendWrite != nil {
					req.extendWrite()
				}
				var werr error
				if chunked {
					_, werr = fmt.Fprintf(bw, "%x\r\n", write)
					if werr == nil {
						_, werr = bw.Write(buf[:write])
					}
					if werr == nil {
						_, werr = bw.WriteString("\r\n")
					}
				} else {
					_, werr = bw.Write(buf[:write])
				}
				if werr == nil {
					werr = bw.Flush()
				}
				if werr != nil {
					cut = true
					break
				}
				out += int64(write)
			}
			if over {
				cut = true
				break
			}
		}
		if err != nil {
			if err != io.EOF {
				cut = true
			}
			break
		}
	}
	if chunked && !cut {
		if req.extendWrite != nil {
			req.extendWrite()
		}
		if _, err := bw.WriteString("0\r\n\r\n"); err != nil {
			cut = true
		} else if err := bw.Flush(); err != nil {
			cut = true
		}
	}
	return in, out, !cut
}

func mediaContentAllowed(ctype string) bool {
	ct := strings.ToLower(strings.Split(ctype, ";")[0])
	ct = strings.TrimSpace(ct)
	switch {
	case strings.HasPrefix(ct, "video/"), strings.HasPrefix(ct, "audio/"),
		strings.HasPrefix(ct, "image/"):
		return true
	case ct == "application/octet-stream", ct == "application/vnd.apple.mpegurl",
		ct == "application/x-mpegurl", ct == "audio/mpegurl":
		return true
	}
	return false
}

// --- auth -------------------------------------------------------------

// mediaEntryID is the signed id for entry links/cookies at the
// current epoch. Bumping the epoch revokes all of them at once.
func (s *runtimeState) mediaEntryID() string {
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if st.EntryEpoch <= 0 {
		return "desk"
	}
	return "desk|" + strconv.Itoa(st.EntryEpoch)
}

func (s *runtimeState) mediaEntrySign(exp int64) string {
	return s.mediaSign("entry", s.mediaEntryID(), exp)
}

func (s *runtimeState) mediaEntryVerify(sig string, exp int64) bool {
	return s.mediaVerify("entry", s.mediaEntryID(), sig, exp)
}

// mediaAuthKind: 2 = operator (admin) session, 1 = entry cookie,
// 0 = neither. Only the operator may mint or revoke entry links:
// an entry-cookie holder used to open the desk and mint a fresh
// 30-day link forever, so the credential renewed itself and could
// never be revoked.
func (s *runtimeState) mediaAuthKind(req *requestHead) int {
	if adminState.session(adminCookieValue(req), "secret") != nil {
		return 2
	}
	for _, pair := range strings.Split(req.headers["cookie"], ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && k == "driftline_media" {
			parts := strings.Split(v, ".")
			if len(parts) == 2 {
				exp, _ := strconv.ParseInt(parts[1], 10, 64)
				if s.mediaEntryVerify(parts[0], exp) {
					return 1
				}
			}
		}
	}
	return 0
}

func (s *runtimeState) mediaAuthed(req *requestHead) bool {
	return s.mediaAuthKind(req) > 0
}

// mediaWrite429 answers the stream-cap refusal and reports the
// keep-alive truth: a failed write must not keep the connection.
func mediaWrite429(bw *bufio.Writer, req *requestHead, keep bool) bool {
	err := writeResponse(bw, req, 429, plainContent,
		[]byte("已有路在播，关掉一路再来"),
		[]headerPair{{"Retry-After", "10"}}, keep)
	return keep && err == nil
}

func (s *runtimeState) mediaCSRF() string {
	return s.mediaCSRFDay(time.Now())
}

func (s *runtimeState) mediaCSRFDay(day time.Time) string {
	mac := hmac.New(sha256.New, s.mediaKey())
	fmt.Fprintf(mac, "csrf|%s", day.Format("2006-01-02"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:12])
}

// mediaCSRFValid accepts today and yesterday: a desk form rendered
// before midnight used to 403 on submit after it.
func (s *runtimeState) mediaCSRFValid(v string) bool {
	if v == "" {
		return false
	}
	for _, day := range []time.Time{time.Now(), time.Now().AddDate(0, 0, -1)} {
		if subtle.ConstantTimeCompare([]byte(v),
			[]byte(s.mediaCSRFDay(day))) == 1 {
			return true
		}
	}
	return false
}

// --- routing ----------------------------------------------------------

func (s *runtimeState) respondMedia(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	defer func() { _ = recover() }() // media faults never take the game down
	path := req.path
	if req.exactPath() != path {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	switch {
	case path == "/media" && (req.method == "GET" || req.method == "HEAD"):
		_ = writeResponse(bw, req, 200, htmlContent,
			[]byte(s.mediaFacePage()), nil, keep)
	case path == "/media/enter" && req.method == "GET":
		exp, _ := strconv.ParseInt(queryValue(req.query, "exp"), 10, 64)
		if !s.mediaEntryVerify(queryValue(req.query, "sig"), exp) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		maxAge := exp - time.Now().Unix()
		if maxAge < 0 {
			maxAge = 0
		}
		if maxAge > 30*24*3600 {
			maxAge = 30 * 24 * 3600
		}
		cookie := fmt.Sprintf("driftline_media=%s.%d; Path=/media; HttpOnly; SameSite=Lax; Max-Age=%d",
			s.mediaEntrySign(exp), exp, maxAge)
		_ = writeResponse(bw, req, 303, htmlContent, []byte("ok"),
			[]headerPair{{"Set-Cookie", cookie}, {"Location", "/media/desk"}}, keep)
	case path == "/media/desk" && req.method == "GET":
		kind := s.mediaAuthKind(req)
		if kind == 0 {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, htmlContent,
			[]byte(s.mediaDeskPage(kind == 2)), nil, keep)
	case path == "/media/entry/rotate" && req.method == "POST":
		// Revoke every entry link/cookie. Operator session only:
		// an entry holder must not be able to lock the operator
		// out, nor renew itself (see mediaAuthKind).
		if s.mediaAuthKind(req) != 2 {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		form, _ := url.ParseQuery(string(body.data))
		if !s.mediaCSRFValid(form.Get("csrf")) {
			s.writeError(bw, req, 403, keep)
			return keep
		}
		st := s.mediaLoad()
		rt := s.mediaRT()
		rt.mu.Lock()
		st.EntryEpoch++
		s.mediaSaveLocked(rt)
		rt.mu.Unlock()
		_ = writeResponse(bw, req, 303, htmlContent, []byte("ok"),
			[]headerPair{{"Location", "/media/desk"}}, keep)
	case path == "/media/add" && req.method == "POST":
		if !s.mediaAuthed(req) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		form, _ := url.ParseQuery(string(body.data))
		if !s.mediaCSRFValid(form.Get("csrf")) {
			s.writeError(bw, req, 403, keep)
			return keep
		}
		item, err := s.mediaAdd(form.Get("url"), form.Get("referer"))
		if err != nil {
			_ = writeResponse(bw, req, 400, htmlContent,
				[]byte("<p>添加失败："+html.EscapeString(err.Error())+"</p><p><a href=\"/media/desk\">返回</a></p>"), nil, keep)
			return keep
		}
		_ = writeResponse(bw, req, 303, htmlContent, []byte("ok"),
			[]headerPair{{"Location", "/media/item/" + item.ID}}, keep)
	case strings.HasPrefix(path, "/media/item/") && req.method == "GET":
		if !s.mediaAuthed(req) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		item := s.mediaFind(strings.TrimPrefix(path, "/media/item/"))
		if item == nil {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, htmlContent, []byte(s.mediaItemPage(item)), nil, keep)
	case strings.HasPrefix(path, "/media/stream/") && (req.method == "GET" || req.method == "HEAD"):
		return s.mediaStream(bw, req, keep, strings.TrimPrefix(path, "/media/stream/"))
	case strings.HasPrefix(path, "/media/hls/"):
		return s.mediaHLS(bw, req, keep, strings.TrimPrefix(path, "/media/hls/"))
	case path == "/media/img" && (req.method == "GET" || req.method == "HEAD"):
		return s.mediaImg(bw, req, keep)
	case path == "/media/stats" && req.method == "GET":
		if !s.mediaAuthed(req) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, jsonContent, s.mediaStatsJSON(), nil, keep)
	default:
		s.writeError(bw, req, 404, keep)
	}
	return keep
}

// mediaFacePage is the public /media face: what the library is
// and its real aggregate shape (item count by kind, bytes that
// really moved today / this week). Titles, source URLs and every
// operator value stay behind the desk; a visitor learns the
// library exists and is used, nothing about its contents.
func (s *runtimeState) mediaFacePage() string {
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	kinds := map[string]int{}
	for _, it := range st.Items {
		kinds[it.Kind]++
	}
	today := st.Daily[time.Now().Format("2006-01-02")]
	var week int64
	for i := 0; i < 7; i++ {
		week += st.Daily[time.Now().AddDate(0, 0, -i).Format("2006-01-02")]
	}
	items := len(st.Items)
	rt.mu.Unlock()
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
		"<title>Media library</title>" +
		"<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>" +
		"<h1>Media library</h1>" +
		"<p>A small private media library for the server owner. " +
		"Direct fetch, no transcoding, no cache library; playback " +
		"links are signed and shared by the owner.</p>")
	fmt.Fprintf(&b, "<p>%d items in the library", items)
	if items > 0 {
		parts := []string{}
		for _, kind := range []string{"prog", "hls", "audio", "img"} {
			if n := kinds[kind]; n > 0 {
				label := map[string]string{"prog": "video", "hls": "HLS",
					"audio": "audio", "img": "image"}[kind]
				parts = append(parts, fmt.Sprintf("%d %s", n, label))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
		}
	}
	fmt.Fprintf(&b, ". Served today: %d bytes; last 7 days: %d bytes. "+
		"At most %d streams play at once.</p>",
		today, week, s.mediaMaxStreams())
	b.WriteString("<p><a href=\"/media/desk\">Owner desk</a> - " +
		"<a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - " +
		"<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
	return b.String()
}

func (s *runtimeState) mediaFind(id string) *mediaItem {
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, it := range st.Items {
		if it.ID == id {
			cp := *it
			return &cp
		}
	}
	return nil
}

func (s *runtimeState) mediaAdd(rawurl, referer string) (*mediaItem, error) {
	rawurl = strings.TrimSpace(rawurl)
	referer = strings.TrimSpace(referer)
	if len(rawurl) > 4096 || len(referer) > 2048 {
		return nil, fmt.Errorf("链接太长")
	}
	if referer != "" {
		ru, rerr := url.Parse(referer)
		if rerr != nil || (ru.Scheme != "http" && ru.Scheme != "https") ||
			ru.Host == "" || strings.ContainsAny(referer, "\r\n") {
			return nil, fmt.Errorf("Referer 格式不对")
		}
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, fmt.Errorf("链接格式不对")
	}
	if _, err := mediaValidateTarget(u, false); err != nil {
		return nil, fmt.Errorf("目标不允许（私网/回环/保留地址一律拒绝）：%v", err)
	}
	item := &mediaItem{URL: u.String(), Referer: strings.TrimSpace(referer),
		AddedAt: time.Now().Unix(), Kind: "prog", Unverified: true}
	// Light probe: HEAD (or ranged GET) for type/size/title.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hdr := map[string]string{}
	if item.Referer != "" {
		hdr["Referer"] = item.Referer
	}
	if resp, final, err := s.mediaFetch(ctx, item.URL, "HEAD", hdr, false); err == nil {
		_ = resp.Body.Close()
		item.URL = final
		if resp.ContentLength > 0 {
			item.Size = resp.ContentLength
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		finalPath := u.Path
		if fu, ferr := url.Parse(final); ferr == nil {
			finalPath = fu.Path
		}
		switch {
		case strings.Contains(ct, "mpegurl") ||
			strings.HasSuffix(strings.ToLower(finalPath), ".m3u8"):
			item.Kind = "hls"
		case strings.HasPrefix(ct, "audio/"):
			item.Kind = "audio"
		case strings.HasPrefix(ct, "image/"):
			item.Kind = "img"
		}
		// A 4xx/5xx probe verified nothing about the media.
		item.Unverified = resp.StatusCode >= 400
	}
	if item.Title == "" {
		base := u.Path
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if dec, err := url.PathUnescape(base); err == nil && dec != "" {
			item.Title = dec
		} else {
			item.Title = u.Hostname()
		}
	}
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for {
		idb := make([]byte, 6)
		if _, err := rand.Read(idb); err != nil {
			return nil, fmt.Errorf("生成条目编号失败")
		}
		item.ID = hex.EncodeToString(idb)
		dup := false
		for _, it := range st.Items {
			if it.ID == item.ID {
				dup = true
			}
		}
		if !dup {
			break
		}
	}
	st.Items = append(st.Items, item)
	mediaEvictLocked(st)
	s.mediaSaveLocked(rt)
	cp := *item
	return &cp, nil
}

// mediaEvictLocked bounds the library at 200, evicting least
// recently used. Recency is LastPlay, or AddedAt for
// never-played items: sorting on LastPlay alone evicted the
// just-added item first (LastPlay=0), so adding to a full
// library silently did nothing. Caller holds rt.mu.
func mediaEvictLocked(st *mediaState) {
	if len(st.Items) <= 200 {
		return
	}
	recency := func(it *mediaItem) int64 {
		if it.LastPlay > it.AddedAt {
			return it.LastPlay
		}
		return it.AddedAt
	}
	sort.Slice(st.Items, func(i, j int) bool {
		return recency(st.Items[i]) < recency(st.Items[j])
	})
	st.Items = st.Items[len(st.Items)-200:]
}

func (s *runtimeState) mediaDeskPage(admin bool) string {
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	// Copy values, not pointers: rendering pointer fields after
	// unlocking raced mediaRecord's BytesOut/LastPlay writes.
	items := make([]mediaItem, 0, len(st.Items))
	for _, it := range st.Items {
		items = append(items, *it)
	}
	rt.mu.Unlock()
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\"><title>媒体库管理</title></head><body>")
	b.WriteString("<h1>私人媒体库</h1><p>直接播放、无转码、无缓存。空库就是空库，用起来后看统计。</p>")
	b.WriteString("<form method=\"post\" action=\"/media/add\">")
	fmt.Fprintf(&b, "<input type=\"hidden\" name=\"csrf\" value=\"%s\">", s.mediaCSRF())
	b.WriteString("<label>直链（文件/HLS/音频/图片）<input name=\"url\" size=\"60\"></label> ")
	b.WriteString("<label>Referer（可选）<input name=\"referer\" size=\"30\"></label> ")
	b.WriteString("<button type=\"submit\">添加</button></form>")
	if len(items) == 0 {
		b.WriteString("<p>暂无条目。</p>")
	}
	b.WriteString("<ul>")
	for _, it := range items {
		fmt.Fprintf(&b, "<li><a href=\"/media/item/%s\">%s</a> [%s] 已传输 %d 字节</li>",
			it.ID, html.EscapeString(it.Title), it.Kind, it.BytesOut)
	}
	b.WriteString("</ul>")
	if admin {
		exp := time.Now().Add(30 * 24 * time.Hour).Unix()
		entry := fmt.Sprintf("/media/enter?sig=%s&exp=%d",
			s.mediaEntrySign(exp), exp)
		fmt.Fprintf(&b, "<p>入口链接（等同凭据，勿外发）：<code>%s</code></p>",
			html.EscapeString(entry))
		fmt.Fprintf(&b, "<form method=\"post\" action=\"/media/entry/rotate\">"+
			"<input type=\"hidden\" name=\"csrf\" value=\"%s\">"+
			"<button type=\"submit\">作废全部入口链接</button></form>",
			s.mediaCSRF())
	} else {
		b.WriteString("<p>入口链接只能在控制台登录后查看或作废。</p>")
	}
	b.WriteString("<p><a href=\"/media/stats\">统计 JSON</a> - <a href=\"/\">游戏</a></p></body></html>")
	return b.String()
}

func (s *runtimeState) mediaItemPage(item *mediaItem) string {
	var src string
	if item.Kind == "hls" {
		src = "/media/hls/" + item.ID + "/index.m3u8?" + s.mediaSignedPath("hls", item.ID, 6*time.Hour)
	} else {
		src = "/media/stream/" + item.ID + "?" + s.mediaSignedPath("stream", item.ID, 6*time.Hour)
	}
	tag := "video"
	if item.Kind == "audio" {
		tag = "audio"
	}
	return "<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\"><title>" +
		html.EscapeString(item.Title) + "</title></head><body><h1>" +
		html.EscapeString(item.Title) + "</h1>" +
		"<" + tag + " controls autoplay style=\"max-width:100%\" src=\"" + html.EscapeString(src) + "\"></" + tag + ">" +
		"<p>流链接（6 小时有效，可复制给外部播放器）：<code>" + html.EscapeString(src) + "</code></p>" +
		"<p>HLS 在非 Safari 浏览器请复制链接用 VLC/mpv 播放。</p>" +
		"<p><a href=\"/media/desk\">返回媒体台</a></p></body></html>"
}

func (s *runtimeState) mediaAcquire() bool {
	rt := s.mediaRT()
	// Mutex counter, not a channel len() check: two acquirers could
	// both send into the 4-slot channel and both read len<=max
	// before either counted the other (cap bypass race).
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.streams >= s.mediaMaxStreams() {
		return false
	}
	rt.streams++
	return true
}

func (s *runtimeState) mediaRelease() {
	rt := s.mediaRT()
	rt.mu.Lock()
	if rt.streams > 0 {
		rt.streams--
	}
	rt.mu.Unlock()
}

func (s *runtimeState) mediaStream(bw *bufio.Writer, req *requestHead, keep bool, id string) bool {
	exp, _ := strconv.ParseInt(queryValue(req.query, "exp"), 10, 64)
	if !s.mediaVerify("stream", id, queryValue(req.query, "sig"), exp) {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	item := s.mediaFind(id)
	if item == nil {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	if rng := req.headers["range"]; len(rng) > 256 {
		s.writeError(bw, req, 416, keep)
		return keep
	}
	if !s.mediaAcquire() {
		return mediaWrite429(bw, req, keep)
	}
	defer s.mediaRelease()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	hdr := map[string]string{"Range": req.headers["range"], "If-Range": req.headers["if-range"]}
	if item.Referer != "" {
		hdr["Referer"] = item.Referer
	}
	resp, _, err := s.mediaFetch(ctx, item.URL, req.method, hdr, false)
	if err != nil {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: id, Kind: "prog",
			Entry: mediaEntryKind(s, req),
			Ms:    time.Since(start).Milliseconds(), Status: 502})
		_ = writeResponse(bw, req, 502, plainContent, []byte("源站取回失败"), nil, keep)
		return keep
	}
	defer resp.Body.Close()
	if (resp.StatusCode < 400 && !mediaContentAllowed(resp.Header.Get("Content-Type"))) ||
		(resp.StatusCode >= 400 &&
			strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")) {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: id, Kind: "prog",
			Entry: mediaEntryKind(s, req),
			Ms:    time.Since(start).Milliseconds(), Status: resp.StatusCode})
		_ = writeResponse(bw, req, 502, plainContent,
			[]byte("源站返回的不是媒体内容（可能是错误页/登录页）"), nil, keep)
		return keep
	}
	in, out, complete := s.mediaStreamUpstreamCtx(bw, req, resp, 0, cancel)
	s.mediaRecord(mediaStat{At: start.Unix(), Item: id, Kind: "prog",
		Entry: mediaEntryKind(s, req), In: in, Out: out,
		Ms: time.Since(start).Milliseconds(), Status: resp.StatusCode})
	return keep && req.keepAlive && complete
}

func (s *runtimeState) mediaImg(bw *bufio.Writer, req *requestHead, keep bool) bool {
	if strings.ToLower(strings.TrimSpace(s.getEnv("MEDIA_PUBLIC_IMG", ""))) != "1" &&
		strings.ToLower(strings.TrimSpace(s.getEnv("MEDIA_PUBLIC_IMG", ""))) != "on" {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	raw, err := base64.RawURLEncoding.DecodeString(queryValue(req.query, "u"))
	if err != nil || len(raw) > 2048 {
		s.writeError(bw, req, 400, keep)
		return keep
	}
	rt := s.mediaRT()
	now := time.Now()
	rt.mu.Lock()
	if len(rt.imgRL) > 512 {
		// Sweep expired keys: the map used to grow by one entry
		// per client forever.
		for k, ts := range rt.imgRL {
			alive := false
			for _, t := range ts {
				if now.Sub(t) < time.Minute {
					alive = true
					break
				}
			}
			if !alive {
				delete(rt.imgRL, k)
			}
		}
	}
	key := s.clientRateKey(req)
	hits := rt.imgRL[key][:0]
	for _, t := range rt.imgRL[key] {
		if now.Sub(t) < time.Minute {
			hits = append(hits, t)
		}
	}
	if len(hits) >= 10 {
		rt.imgRL[key] = hits
		rt.mu.Unlock()
		s.writeError(bw, req, 429, keep)
		return keep
	}
	rt.imgRL[key] = append(hits, now)
	rt.mu.Unlock()
	select {
	case rt.imgSem <- struct{}{}:
		defer func() { <-rt.imgSem }()
	default:
		s.writeError(bw, req, 429, keep)
		return keep
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	resp, _, err := s.mediaFetch(ctx, string(raw), req.method, nil, true)
	if err != nil {
		s.mediaRecord(mediaStat{At: start.Unix(), Kind: "img",
			Entry: mediaEntryKind(s, req),
			Ms:    time.Since(start).Milliseconds(), Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	defer resp.Body.Close()
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "image/") || resp.ContentLength > 8<<20 {
		s.mediaRecord(mediaStat{At: start.Unix(), Kind: "img",
			Entry: mediaEntryKind(s, req),
			Ms:    time.Since(start).Milliseconds(), Status: resp.StatusCode})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	in, out, complete := s.mediaStreamUpstreamCtx(bw, req, resp, 8<<20, cancel)
	s.mediaRecord(mediaStat{At: start.Unix(), Kind: "img",
		Entry: mediaEntryKind(s, req), In: in, Out: out,
		Ms: time.Since(start).Milliseconds(), Status: resp.StatusCode})
	return keep && req.keepAlive && complete
}

func (s *runtimeState) mediaStatsJSON() []byte {
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	today := time.Now().Format("2006-01-02")
	var week int64
	for i := 0; i < 7; i++ {
		week += st.Daily[time.Now().AddDate(0, 0, -i).Format("2006-01-02")]
	}
	doc := map[string]interface{}{
		"items": len(st.Items), "today_out": st.Daily[today],
		"week_out": week, "daily_out": st.Daily,
		"recent": st.Stats, "node_bytes": "未接入（不估算冒充实测）",
	}
	raw, _ := json.Marshal(doc)
	return raw
}

// mediaDivisionCard is the in-console traffic-division card:
// entry link, honest rerouting gauge from real media bytes, and
// the plain statement that node bytes are not measured here.
// Empty library claims no rerouting benefit.
func (s *runtimeState) mediaDivisionCard() string {
	if !s.mediaEnabled() {
		return `<div class="card"><label>媒体库</label>` +
			`<p class="note">已显式关闭（默认开）。在上方变量里把 MEDIA_ENABLE ` +
			`设为 1 保存后，这里会出现入口链接与流量分工账。` +
			`开启后媒体走本站签名链接取回，节点只跑游戏与轻流量；` +
			`空库时不宣称任何改道收益。</p></div>`
	}
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	var week int64
	for i := 0; i < 7; i++ {
		week += st.Daily[time.Now().AddDate(0, 0, -i).
			Format("2006-01-02")]
	}
	items := len(st.Items)
	rt.mu.Unlock()
	exp := time.Now().Add(30 * 24 * time.Hour).Unix()
	entry := fmt.Sprintf("/media/enter?sig=%s&exp=%d",
		s.mediaEntrySign(exp), exp)
	var b strings.Builder
	b.WriteString(`<div class="card"><label>媒体库 · 流量统计</label>`)
	b.WriteString(`<p class="note">库里 ` + strconv.Itoa(items) +
		` 件；近 7 天媒体传输 ` +
		strconv.FormatInt(week/1024/1024, 10) +
		` MB（本站真账）。节点字节未接入统计，不估算冒充实测，` +
		`改道占比等真账积累后再调默认。</p>`)
	b.WriteString(`<input type="hidden" id="media-entry" value="` +
		html.EscapeString(entry) + `">` +
		`<button type="button" data-copy-from="media-entry" ` +
		`data-copy-msg="媒体入口已复制，这个链接等于钥匙，别外发">` +
		`复制媒体入口</button>`)
	b.WriteString(`<p class="note">入口链接等同钥匙：拿到的人能进媒体库。` +
		`并发上限 ` + strconv.Itoa(s.mediaMaxStreams()) +
		` 路；关 HY2 时 UDP 心跳由独立监听补洞。</p></div>`)
	return b.String()
}
