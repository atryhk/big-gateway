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
	Key   string           `json:"key"` // hex, media-only signing key
	Items []*mediaItem     `json:"items"`
	Daily map[string]int64 `json:"daily_out"`
	Stats []mediaStat      `json:"stats,omitempty"`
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
	n, _ := strconv.Atoi(strings.TrimSpace(s.getEnv("MEDIA_MAX_STREAMS", "")))
	if n < 1 || n > 4 {
		return 2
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
	mac := hmac.New(sha256.New, s.mediaKey())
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
	22: true, 25: true, 2375: true, 3306: true, 5432: true,
	6379: true, 9200: true, 11211: true, 27017: true, 6378: true,
	5984: true, 8086: true, 9000: true,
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
	current := rawurl
	for hop := 0; hop <= 5; hop++ {
		u, err := url.Parse(current)
		if err != nil {
			return nil, "", fmt.Errorf("bad url")
		}
		ips, err := mediaValidateTarget(u, publicImg)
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
		tr := &http.Transport{
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 15 * time.Second,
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
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st := rt.st
	if st == nil {
		return
	}
	st.Stats = append(st.Stats, stat)
	if len(st.Stats) > 512 {
		st.Stats = st.Stats[len(st.Stats)-512:]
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
			it.LastPlay = stat.At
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
	status := resp.StatusCode
	req.respStatus = status
	ctype := resp.Header.Get("Content-Type")
	if ctype == "" {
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
		if v := resp.Header.Get(h); v != "" {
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
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			in += int64(n)
			if maxBytes > 0 && in > maxBytes {
				cut = true
				break // over cap: cut the stream, counted honestly
			}
			if req.extendWrite != nil {
				req.extendWrite()
			}
			if chunked {
				fmt.Fprintf(bw, "%x\r\n", n)
				_, _ = bw.Write(buf[:n])
				_, _ = bw.WriteString("\r\n")
			} else {
				_, _ = bw.Write(buf[:n])
			}
			out += int64(n)
			if ferr := bw.Flush(); ferr != nil {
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

func (s *runtimeState) mediaAuthed(req *requestHead) bool {
	if adminState.session(adminCookieValue(req), "secret") != nil {
		return true
	}
	for _, pair := range strings.Split(req.headers["cookie"], ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && k == "driftline_media" {
			parts := strings.Split(v, ".")
			if len(parts) == 2 {
				exp, _ := strconv.ParseInt(parts[1], 10, 64)
				return s.mediaVerify("entry", "desk", parts[0], exp)
			}
		}
	}
	return false
}

func (s *runtimeState) mediaCSRF() string {
	day := time.Now().Format("2006-01-02")
	mac := hmac.New(sha256.New, s.mediaKey())
	fmt.Fprintf(mac, "csrf|%s", day)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:12])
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
		if !s.mediaVerify("entry", "desk", queryValue(req.query, "sig"), exp) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		cookie := fmt.Sprintf("driftline_media=%s.%d; Path=/media; HttpOnly; SameSite=Lax; Max-Age=%d",
			s.mediaSign("entry", "desk", exp), exp, 30*24*3600)
		_ = writeResponse(bw, req, 303, htmlContent, []byte("ok"),
			[]headerPair{{"Set-Cookie", cookie}, {"Location", "/media/desk"}}, keep)
	case path == "/media/desk" && req.method == "GET":
		if !s.mediaAuthed(req) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, htmlContent, []byte(s.mediaDeskPage()), nil, keep)
	case path == "/media/add" && req.method == "POST":
		if !s.mediaAuthed(req) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		form, _ := url.ParseQuery(string(body.data))
		if subtle.ConstantTimeCompare([]byte(form.Get("csrf")), []byte(s.mediaCSRF())) != 1 {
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
	u, err := url.Parse(strings.TrimSpace(rawurl))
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
		item.Size = resp.ContentLength
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		switch {
		case strings.Contains(ct, "mpegurl") || strings.HasSuffix(strings.ToLower(u.Path), ".m3u8"):
			item.Kind = "hls"
		case strings.HasPrefix(ct, "audio/"):
			item.Kind = "audio"
		case strings.HasPrefix(ct, "image/"):
			item.Kind = "img"
		}
		item.Unverified = false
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
	idb := make([]byte, 6)
	_, _ = rand.Read(idb)
	item.ID = hex.EncodeToString(idb)
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st.Items = append(st.Items, item)
	if len(st.Items) > 200 {
		// Evict least recently played (visible in desk ordering).
		sort.Slice(st.Items, func(i, j int) bool { return st.Items[i].LastPlay < st.Items[j].LastPlay })
		st.Items = st.Items[len(st.Items)-200:]
	}
	s.mediaSaveLocked(rt)
	return item, nil
}

func (s *runtimeState) mediaDeskPage() string {
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	items := append([]*mediaItem(nil), st.Items...)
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
	entry := "/media/enter?" + s.mediaSignedPath("entry", "desk", 30*24*time.Hour)
	fmt.Fprintf(&b, "<p>入口链接（等同凭据，勿外发）：<code>%s</code></p>", html.EscapeString(entry))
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
		_ = writeResponse(bw, req, 429, plainContent,
			[]byte("已有路在播，关掉一路再来"), []headerPair{{"Retry-After", "10"}}, keep)
		return keep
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
		_ = writeResponse(bw, req, 502, plainContent, []byte("源站取回失败"), nil, keep)
		return keep
	}
	defer resp.Body.Close()
	if resp.StatusCode < 400 && !mediaContentAllowed(resp.Header.Get("Content-Type")) {
		_ = writeResponse(bw, req, 502, plainContent,
			[]byte("源站返回的不是媒体内容（可能是错误页/登录页）"), nil, keep)
		return keep
	}
	in, out, complete := s.mediaStreamUpstream(bw, req, resp, 0)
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
	resp, _, err := s.mediaFetch(ctx, string(raw), req.method, nil, true)
	if err != nil {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	defer resp.Body.Close()
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "image/") {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	start := time.Now()
	in, out, complete := s.mediaStreamUpstream(bw, req, resp, 8<<20)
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
	entry := "/media/enter?" +
		s.mediaSignedPath("entry", "desk", 30*24*time.Hour)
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
