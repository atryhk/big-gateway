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
	"bytes"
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
	"os"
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
	// addHits bounds desk adds (each add probes upstream, so an
	// unbounded add loop is an outbound fetch amplifier).
	addHits []time.Time
	// addMu serialises the commit half of mediaAdd (append +
	// evict + persist + rollback). Probes still run parallel;
	// without it one add's rollback restored a snapshot taken
	// before a concurrent add succeeded, silently un-adding it.
	addMu sync.Mutex
	// Save debounce + write serialisation: stats used to marshal
	// and write the whole state under rt.mu on every segment.
	lastSave   time.Time
	saveGen    int64
	writtenGen int64
	saveMu     sync.Mutex
	saveWarnAt time.Time
	enableWarn string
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
// disables the desk. Unset, empty and the on spellings serve
// the public face. An unrecognised non-empty value (a typo like
// "flase") fails CLOSED with a console warning: silently
// treating it as on left a desk the operator believed disabled
// publicly linked.
func (s *runtimeState) mediaEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(s.getEnv("MEDIA_ENABLE", "")))
	switch v {
	case "", "1", "true", "yes", "on", "enable", "enabled":
		return true
	case "0", "false", "no", "off", "disable", "disabled":
		return false
	}
	rt := s.mediaRT()
	rt.mu.Lock()
	if rt.enableWarn != v {
		rt.enableWarn = v
		consoleLogPush("[warn] MEDIA_ENABLE 取值无法识别（" + v +
			"），媒体库已按关闭处理；请改成 1 或 0")
	}
	rt.mu.Unlock()
	return false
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

// mediaLoad reads (or mints) the sealed media state. A damaged
// file is quarantined to media.dat.bad-<unix> (never silently
// overwritten by the next save), the .bak copy written on every
// save is tried next, and only then does the library degrade to
// empty -- each step with a console warning, because a rotated
// signing key kills every outstanding link.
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
	parse := func(raw []byte) *mediaState {
		var st mediaState
		if json.Unmarshal(raw, &st) != nil {
			return nil
		}
		if key, err := hex.DecodeString(st.Key); err != nil || len(key) != 32 {
			return nil
		}
		if st.Daily == nil {
			st.Daily = map[string]int64{}
		}
		return &st
	}
	if raw, ok := readStateFile(path); ok && len(raw) > 0 {
		if st := parse(raw); st != nil {
			rt.st = st
			return rt.st
		}
		bad := path + ".bad-" + strconv.FormatInt(time.Now().Unix(), 10)
		if err := os.Rename(path, bad); err == nil {
			_ = os.Chmod(bad, 0600)
			consoleLogPush("[warn] 媒体库状态损坏，原件已隔离为 " +
				bad + "，尝试从备份恢复")
		} else {
			consoleLogPush("[warn] 媒体库状态损坏且隔离失败，尝试从备份恢复")
		}
	}
	if raw, ok := readStateFile(path + ".bak"); ok && len(raw) > 0 {
		if st := parse(raw); st != nil {
			rt.st = st
			consoleLogPush("[warn] 媒体库已从备份恢复（media.dat.bak）")
			if err := s.mediaSaveLocked(rt); err != nil {
				consoleLogPush("[warn] 媒体库恢复后回写失败：" + err.Error())
			}
			return rt.st
		}
		// Corrupt backup: quarantine it before minting a fresh
		// key, whose first save would otherwise overwrite the
		// only recovery copy.
		bad := path + ".bak.bad-" +
			strconv.FormatInt(time.Now().Unix(), 10)
		if err := os.Rename(path+".bak", bad); err == nil {
			_ = os.Chmod(bad, 0600)
			consoleLogPush("[warn] 媒体库备份损坏，原件已隔离为 " + bad)
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		consoleLogPush("[warn] 媒体库签名钥生成失败，媒体链接功能不可用")
		return rt.st
	}
	rt.st.Key = hex.EncodeToString(key)
	if err := s.mediaSaveLocked(rt); err != nil {
		consoleLogPush("[warn] 媒体库状态保存失败：" + err.Error())
	}
	return rt.st
}

// mediaMarshalLocked snapshots the state for writing outside
// rt.mu. The generation lets mediaPersist drop a stale snapshot
// that lost the race to a newer one. Caller holds rt.mu.
func (s *runtimeState) mediaMarshalLocked(rt *mediaRuntime) (int64, []byte, error) {
	raw, err := json.Marshal(rt.st)
	if err != nil {
		return 0, nil, err
	}
	rt.saveGen++
	rt.lastSave = time.Now()
	return rt.saveGen, raw, nil
}

// mediaPersist writes one snapshot (main + .bak) serialised
// against other writers; a snapshot older than the last written
// generation is dropped instead of resurrecting stale state.
func (s *runtimeState) mediaPersist(gen int64, raw []byte) error {
	rt := s.mediaRT()
	rt.saveMu.Lock()
	defer rt.saveMu.Unlock()
	if gen <= rt.writtenGen {
		return nil
	}
	path := s.statePath("media.dat")
	if err := writeSealedState(path, raw); err != nil {
		return err
	}
	rt.writtenGen = gen
	// Best-effort backup: the main file already landed, a failed
	// .bak must not report the save as failed.
	_ = writeSealedState(path+".bak", raw)
	return nil
}

// mediaSaveLocked marshals and writes while the caller holds
// rt.mu (rare operator actions: add/rotate/load). It reports the
// failure instead of swallowing it, so the desk never claims a
// save that did not reach disk.
func (s *runtimeState) mediaSaveLocked(rt *mediaRuntime) error {
	gen, raw, err := s.mediaMarshalLocked(rt)
	if err != nil {
		return err
	}
	return s.mediaPersist(gen, raw)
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
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 2, // TEST-NET-1
			v4[0] == 198 && v4[1] == 51 && v4[2] == 100, // TEST-NET-2
			v4[0] == 203 && v4[1] == 0 && v4[2] == 113:  // TEST-NET-3
			return true
		case v4[0] == 192 && v4[1] == 31 && v4[2] == 196, // AS112
			v4[0] == 192 && v4[1] == 52 && v4[2] == 193, // AMT
			v4[0] == 192 && v4[1] == 88 && v4[2] == 99,  // 6to4 relay (deprecated)
			v4[0] == 192 && v4[1] == 175 && v4[2] == 48, // AS112-v4
			v4[0] == 192 && v4[1] == 12 && v4[2] == 109, // AS112
			v4[0] == 198 && v4[1] == 97 && v4[2] == 38:  // AS112
			// IANA special-purpose anycast/infrastructure
			// space, the IPv4 half of the table the IPv6
			// side already carried.
			return true
		}
		return false
	}
	// IPv6: only global unicast outside documentation/reserved space.
	if ip[0]&0xe0 != 0x20 {
		return true
	}
	// IANA special-purpose ranges inside 2000::/3 that embed or
	// alias another address, or are not ordinary unicast hosts:
	// Teredo/benchmarking/AMT/AS112/EID/ORCHID/documentation/
	// 6to4. (NAT64 64:ff9b::/96 and SRv6 5f00::/16 already fail
	// the 2000::/3 test above.)
	for _, p := range []struct {
		prefix net.IP
		bits   int
	}{
		{net.ParseIP("2001::"), 32},       // Teredo
		{net.ParseIP("2001:1::"), 48},     // port-control anycast etc.
		{net.ParseIP("2001:2::"), 48},     // benchmarking
		{net.ParseIP("2001:3::"), 32},     // AMT
		{net.ParseIP("2001:4:112::"), 48}, // AS112
		{net.ParseIP("2001:5::"), 32},     // EID space
		{net.ParseIP("2001:10::"), 28},    // ORCHID (deprecated)
		{net.ParseIP("2001:20::"), 28},    // ORCHIDv2
		{net.ParseIP("2001:db8::"), 32},   // documentation
		{net.ParseIP("2002::"), 16},       // 6to4 embeds IPv4
		{net.ParseIP("3fff::"), 20},       // documentation (RFC 9637)
	} {
		if (&net.IPNet{IP: p.prefix,
			Mask: net.CIDRMask(p.bits, 128)}).Contains(ip) {
			return true
		}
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
	return mediaValidateTargetPortCtx(context.Background(), u,
		publicImg, extraPort)
}

func mediaValidateTargetPortCtx(ctx context.Context, u *url.URL,
	publicImg bool, extraPort int) ([]net.IP, error) {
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
	if net.ParseIP(host) == nil && mediaHostStaticBlocked(host) {
		// localhost./.internal/numeric-spelling hosts: the
		// resolver may still parse some of these as loopback
		// (inet_aton forms), so refuse before resolving.
		return nil, fmt.Errorf("non-public address")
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
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(rctx, "ip", host)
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

// mediaCancelBody ties a response body to its hop context:
// Close cancels the context the request ran under.
type mediaCancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *mediaCancelBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// mediaFetch performs one SSRF-gated request, following at most 5
// redirects with full revalidation per hop. The dialer pins the
// validated IP; TLS ServerName and Host keep the original name and
// certificate verification stays on.
func (s *runtimeState) mediaFetch(ctx context.Context, rawurl, method string,
	headers map[string]string, publicImg bool) (*http.Response, string, error) {
	return s.mediaFetchAllowed(ctx, rawurl, method, headers, publicImg, 0)
}

// mediaEncodedResp reports a non-identity
// Content-Encoding: a body the playlist sniffers cannot
// read as-is.
func mediaEncodedResp(resp *http.Response) bool {
	for _, v := range resp.Header.Values("Content-Encoding") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" && tok != "identity" {
				return true
			}
		}
	}
	return false
}

// mediaFetchGateRefuses is the fetch-level encoding gate:
// a GET body that arrives compressed despite the identity
// request is refused. HEAD carries no body to leak and
// stays usable for classification; error statuses are
// never relayed body-first anyway.
func mediaFetchGateRefuses(resp *http.Response, method string) bool {
	return method == "GET" && resp.StatusCode < 400 &&
		mediaEncodedResp(resp)
}

// mediaFetchAllowed is mediaFetch with a port policy: when
// allowedPort > 0 every hop (first and redirects) must use
// 80/443 or allowedPort. HLS passes the item's port, because
// playlist/segment URLs are upstream-controlled. Operator-added
// prog items pass 0 and keep redirect freedom (blocked service
// ports and non-public addresses still apply on every hop).
// mediaFetchTotalTimeout bounds the fetch-to-headers phase
// across all redirect hops. Per-hop timeouts alone summed to
// ~9-10 minutes worst case (resolve+dial+TLS+headers+drain
// per hop) holding a stream slot, and a client disconnect
// did not cancel it. The body phase keeps the caller's
// context (segment/prog lifetimes); only header arrival is
// budgeted here.
var mediaFetchTotalTimeout = 45 * time.Second

func (s *runtimeState) mediaFetchAllowed(ctx context.Context, rawurl, method string,
	headers map[string]string, publicImg bool, allowedPort int) (*http.Response, string, error) {
	fetchDeadline := time.Now().Add(mediaFetchTotalTimeout)
	current := rawurl
	for hop := 0; hop <= 5; hop++ {
		u, err := url.Parse(current)
		if err != nil {
			return nil, "", fmt.Errorf("bad url")
		}
		vctx, vcancel := context.WithDeadline(ctx, fetchDeadline)
		ips, err := mediaValidateTargetPortCtx(vctx, u,
			publicImg, allowedPort)
		vcancel()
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
			DisableKeepAlives: true,
			// No transport-level gzip magic: the request
			// below asks for identity explicitly, and a
			// body the sniffers cannot read must be
			// refused, not silently decompressed on some
			// paths (no-Range) and raw on others.
			DisableCompression:    true,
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
		hopCtx, hopCancel := context.WithCancel(ctx)
		req, err := http.NewRequestWithContext(hopCtx, method, current, nil)
		if err != nil {
			hopCancel()
			return nil, "", err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126 Safari/537.36")
		req.Header.Set("Accept", "*/*")
		for k, v := range headers {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		// Identity, always, overriding any caller value:
		// media is incompressible and playlists are small,
		// while a compressed body blinds every playlist
		// sniffer -- a gzip playlist labelled video/mp4
		// used to stream raw and become readable again
		// through the forwarded Content-Encoding label.
		req.Header.Set("Accept-Encoding", "identity")
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		// Header-arrival budget across hops: run Do aside
		// and abandon (cancel) it past the deadline. The
		// request context is the caller's, so cancelling
		// here must not kill a body that arrived in time --
		// the timer only fires while headers are missing.
		type fetchResult struct {
			resp *http.Response
			err  error
		}
		done := make(chan fetchResult, 1)
		go func() {
			r, e := client.Do(req)
			done <- fetchResult{r, e}
		}()
		var resp *http.Response
		remain := time.Until(fetchDeadline)
		if remain <= 0 {
			hopCancel()
			return nil, "", fmt.Errorf("fetch timeout")
		}
		timer := time.NewTimer(remain)
		select {
		case fr := <-done:
			timer.Stop()
			if fr.err != nil {
				hopCancel()
				return nil, "", fr.err
			}
			resp = fr.resp
			// Body lifetime owns the hop context from
			// here: closing the body cancels it, so a
			// long stream is not cut by the header
			// budget and no cancel func leaks.
			resp.Body = &mediaCancelBody{
				ReadCloser: resp.Body, cancel: hopCancel}
		case <-timer.C:
			hopCancel() // abort the in-flight Do
			return nil, "", fmt.Errorf("fetch timeout")
		case <-ctx.Done():
			timer.Stop()
			hopCancel()
			return nil, "", ctx.Err()
		}
		// Only real redirects are followed. 300/304/305/306
		// used to enter the redirect branch, find no
		// Location and 502 -- which made the forwarded
		// If-None-Match/If-Modified-Since revalidation
		// unusable (every 304 became a full refetch or an
		// error). They return to the caller as-is; the
		// streamer already frames 304 bodyless.
		if resp.StatusCode == 301 || resp.StatusCode == 302 ||
			resp.StatusCode == 303 || resp.StatusCode == 307 ||
			resp.StatusCode == 308 {
			loc := resp.Header.Get("Location")
			// Bounded drain with a deadline: a slow-drip
			// redirect body held the stream slot for the
			// whole fetch context (6 h on the prog route).
			drained := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard,
					io.LimitReader(resp.Body, 64<<10))
				close(drained)
			}()
			select {
			case <-drained:
			case <-time.After(mediaRedirectDrainTimeout):
			case <-ctx.Done():
			}
			_ = resp.Body.Close()
			<-drained
			if loc == "" || hop == 5 {
				return nil, "", fmt.Errorf("redirect limit")
			}
			next, err := u.Parse(loc)
			if err != nil {
				return nil, "", fmt.Errorf("bad redirect")
			}
			// A fragment is client-side only; a Location
			// carrying one used to fail the next hop's
			// validation and 502 the whole chain.
			next.Fragment = ""
			next.RawFragment = ""
			if u.Scheme == "https" && next.Scheme == "http" {
				// Downgrade: the operator's Referer must not
				// travel in cleartext, and an upstream-controlled
				// playlist/segment chain (allowedPort set) may
				// not downgrade at all.
				if allowedPort > 0 {
					return nil, "", fmt.Errorf("https downgrade refused")
				}
				delete(headers, "Referer")
			}
			current = next.String()
			continue
		}
		if mediaFetchGateRefuses(resp, method) {
			// Upstream compressed despite identity: the
			// sniffers read raw bytes, so this body
			// cannot be verified. Fail closed (502 at
			// every caller) rather than stream it raw
			// with its encoding label. Declared取舍: a
			// CDN that ignores identity and always
			// gzips segments stops playing here.
			_ = resp.Body.Close()
			return nil, "", fmt.Errorf("encoded upstream body refused")
		}
		return resp, current, nil
	}
	return nil, "", fmt.Errorf("redirect limit")
}

// mediaRedirectDrainTimeout bounds draining a redirect body.
var mediaRedirectDrainTimeout = 10 * time.Second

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
	// Persist at most every 15 s and never write while holding
	// rt.mu: every segment used to marshal+write the full state
	// under the lock (~50 ms), stalling every other media call.
	// Operator actions (add/rotate) still save immediately, and
	// they carry any pending stats with them.
	var gen int64
	var raw []byte
	var merr error
	if time.Since(rt.lastSave) >= 15*time.Second {
		gen, raw, merr = s.mediaMarshalLocked(rt)
	}
	rt.mu.Unlock()
	if merr != nil {
		consoleLogPush("[warn] 媒体统计保存失败：" + merr.Error())
		return
	}
	if raw != nil {
		if err := s.mediaPersist(gen, raw); err != nil {
			rt.mu.Lock()
			warn := time.Since(rt.saveWarnAt) >= time.Minute
			if warn {
				rt.saveWarnAt = time.Now()
			}
			rt.mu.Unlock()
			if warn {
				consoleLogPush("[warn] 媒体统计保存失败：" + err.Error())
			}
		}
	}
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
	// 204/304 carry no body: forwarding the upstream
	// Content-Length (or chunked framing) left the client
	// waiting for bytes that must never come.
	noBody := status == 204 || status == 304
	chunked := resp.ContentLength < 0 && !noBody
	if noBody {
		// no length, no chunked
	} else if !chunked {
		fmt.Fprintf(&hdr, "Content-Length: %d\r\n", resp.ContentLength)
	} else {
		hdr.WriteString("Transfer-Encoding: chunked\r\n")
	}
	for _, h := range []string{"Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Content-Encoding"} {
		// Content-Encoding forwarded for honesty; the
		// fetch gate has already refused any non-identity
		// GET body, so in practice only an explicit
		// "identity" label can arrive here.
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
	if req.method == "HEAD" || noBody {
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
	if ct == "" {
		// Plenty of file servers send no Content-Type at all;
		// the stream is served as octet-stream with nosniff +
		// CSP sandbox, so an empty type is not an HTML page in
		// disguise. It used to 502 playable media.
		return true
	}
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
	key := s.mediaKey()
	if len(key) == 0 {
		// No key: an HMAC under an empty key is predictable by
		// anyone. Fail closed like mediaSign does.
		return ""
	}
	mac := hmac.New(sha256.New, key)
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
		gen, raw, merr := s.mediaMarshalLocked(rt)
		rt.mu.Unlock()
		if merr == nil {
			merr = s.mediaPersist(gen, raw)
		}
		if merr != nil {
			rt.mu.Lock()
			st.EntryEpoch--
			gen2, raw2, _ := s.mediaMarshalLocked(rt)
			rt.mu.Unlock()
			// A stats snapshot may already have persisted the
			// bumped epoch; re-persist the rolled-back state
			// or a restart revokes links the operator was
			// told were not revoked.
			if raw2 != nil {
				if perr := s.mediaPersist(gen2, raw2); perr != nil {
					consoleLogPush("[warn] 入口作废回滚落盘失败，重启后入口链接可能已被作废：" +
						perr.Error())
				}
			}
			_ = writeResponse(bw, req, 500, htmlContent,
				[]byte("<p>作废失败：状态保存失败（"+html.EscapeString(merr.Error())+"），入口链接未作废。</p>"), nil, keep)
			return keep
		}
		_ = writeResponse(bw, req, 303, htmlContent, []byte("ok"),
			[]headerPair{{"Location", "/media/desk"}}, keep)
	case path == "/media/add" && req.method == "POST":
		// Adding (and the eviction it can trigger at the 200-item
		// cap) is operator-only. An entry-cookie holder could
		// otherwise flood the library and evict the operator's
		// own items; entry holders keep desk/playback access.
		if s.mediaAuthKind(req) != 2 {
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
		// Method matrix, aligned with the retired forms and
		// the rest of the cover: a known media route with the
		// wrong method is a 405, an unknown path is a 404.
		// (POST /media used to 404 here while POST /gallery
		// 405'd in the same engine.)
		if mediaKnownPath(path) {
			s.writeError(bw, req, 405, keep)
		} else {
			s.writeError(bw, req, 404, keep)
		}
	}
	return keep
}

// mediaKnownPath reports whether path is a media route shape
// (any method), for the 405/404 split above.
func mediaKnownPath(path string) bool {
	switch path {
	case "/media", "/media/enter", "/media/desk",
		"/media/entry/rotate", "/media/add", "/media/img",
		"/media/stats":
		return true
	}
	return strings.HasPrefix(path, "/media/item/") ||
		strings.HasPrefix(path, "/media/stream/") ||
		strings.HasPrefix(path, "/media/hls/")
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

// mediaClassifyKind decides the item kind from the probe result.
// The URL path is evidence too: a .m3u8 whose HEAD probe failed
// (many CDNs refuse HEAD) is still HLS -- classifying it "prog"
// streamed the playlist raw and leaked every upstream segment
// URL to the player.
func mediaClassifyKind(ct, finalPath string) string {
	switch {
	case strings.Contains(ct, "mpegurl") ||
		strings.HasSuffix(strings.ToLower(finalPath), ".m3u8"):
		return "hls"
	case strings.HasPrefix(ct, "audio/"):
		return "audio"
	case strings.HasPrefix(ct, "image/"):
		return "img"
	}
	return "prog"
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
		ru.Fragment = ""
		referer = ru.String()
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, fmt.Errorf("链接格式不对")
	}
	// A fragment is client-side only; pasted links often carry
	// one. Strip it instead of rejecting the add outright.
	u.Fragment = ""
	u.RawFragment = ""
	if _, err := mediaValidateTarget(u, false); err != nil {
		return nil, fmt.Errorf("目标不允许（私网/回环/保留地址一律拒绝）：%v", err)
	}
	// Rate limit + dedupe before probing: each add is an outbound
	// fetch, and re-adding the same URL must not mint duplicates
	// (which also evicted real items at the cap).
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	now := time.Now()
	hits := rt.addHits[:0]
	for _, t := range rt.addHits {
		if now.Sub(t) < time.Minute {
			hits = append(hits, t)
		}
	}
	rt.addHits = hits
	if len(hits) >= 10 {
		rt.mu.Unlock()
		return nil, fmt.Errorf("添加太频繁，请一分钟后再试")
	}
	for _, it := range st.Items {
		if it.URL == u.String() {
			cp := *it
			rt.mu.Unlock()
			return &cp, nil
		}
	}
	rt.addHits = append(rt.addHits, now)
	rt.mu.Unlock()

	item := &mediaItem{URL: u.String(), Referer: referer,
		AddedAt: time.Now().Unix(), Kind: "prog", Unverified: true}
	// Light probe: HEAD first; on failure or an error status,
	// a ranged GET (bytes=0-0) -- CDNs that refuse HEAD used to
	// leave HLS misclassified as prog.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hdr := map[string]string{}
	if item.Referer != "" {
		hdr["Referer"] = item.Referer
	}
	probe := func(method string, extra map[string]string) bool {
		h := map[string]string{}
		for k, v := range hdr {
			h[k] = v
		}
		for k, v := range extra {
			h[k] = v
		}
		// Per-probe deadline: HEAD and GET used to share
		// one 20 s budget, so a slow HEAD ate the GET
		// probe's time and raised misclassification odds.
		probeCtx, probeCancel := context.WithTimeout(ctx,
			12*time.Second)
		defer probeCancel()
		resp, final, err := s.mediaFetch(probeCtx, item.URL, method, h, false)
		if err != nil {
			return false
		}
		// Drain a bounded prefix so a playlist body can confirm
		// HLS even with a generic content type, then close.
		// Line-start scan to the sniff cap: 512 bytes of
		// padding before #EXTM3U misclassified the item as
		// prog and streamed the playlist raw. The sniff
		// watchdog gets the probe cancel, not nil.
		_, sniffed, _ := mediaReadSniffPrefix(resp.Body, probeCancel)
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			return false
		}
		item.URL = final
		if resp.ContentLength > 0 && method == "HEAD" {
			item.Size = resp.ContentLength
		}
		if cr := resp.Header.Get("Content-Range"); cr != "" {
			if i := strings.LastIndex(cr, "/"); i >= 0 {
				if n, perr := strconv.ParseInt(cr[i+1:], 10, 64); perr == nil {
					item.Size = n
				}
			}
		}
		finalPath := u.Path
		if fu, ferr := url.Parse(final); ferr == nil {
			finalPath = fu.Path
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		item.Kind = mediaClassifyKind(ct, finalPath)
		if sniffed {
			item.Kind = "hls"
		}
		item.Unverified = false
		return true
	}
	if !probe("HEAD", nil) {
		probe("GET", map[string]string{
			"Range": "bytes=0-65535"})
	} else if item.Kind != "hls" {
		// HEAD has no body to sniff: a playlist labelled
		// prog/audio/image off a non-.m3u8 path classified
		// by label alone and only the stream-time sniff
		// saved it (desk showed the wrong kind). One
		// ranged GET decides; a failed GET keeps the HEAD
		// verdict (probe mutates only on success).
		probe("GET", map[string]string{
			"Range": "bytes=0-65535"})
	}
	if item.Unverified {
		// Probe verified nothing, but the path still classifies:
		// never stream a .m3u8 raw as prog.
		item.Kind = mediaClassifyKind("", u.Path)
	}
	if item.Title == "" {
		// Title from the final (post-redirect) URL the
		// probe settled on, not the pasted original.
		base := u.Path
		if fu, ferr := url.Parse(item.URL); ferr == nil &&
			fu.Path != "" {
			base = fu.Path
		}
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if dec, err := url.PathUnescape(base); err == nil && dec != "" {
			item.Title = dec
		} else {
			item.Title = u.Hostname()
		}
	}
	rt.addMu.Lock()
	defer rt.addMu.Unlock()
	rt.mu.Lock()
	// Re-check dedupe after the probe: a concurrent add of the
	// same (possibly redirected) URL wins, this one returns it.
	for _, it := range st.Items {
		if it.URL == item.URL {
			cp := *it
			rt.mu.Unlock()
			return &cp, nil
		}
	}
	for {
		idb := make([]byte, 6)
		if _, err := rand.Read(idb); err != nil {
			rt.mu.Unlock()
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
	// Snapshot before append+evict: rolling back only the new
	// item on a persist failure used to lose whatever the
	// eviction had just dropped, permanently. The commit is
	// serialised by addMu, so no concurrent add can be caught
	// in the snapshot; a stats save may still have marshalled
	// a newer generation containing this item, which the
	// generation check below detects and re-persists corrected.
	savedItems := append([]*mediaItem(nil), st.Items...)
	st.Items = append(st.Items, item)
	mediaEvictLocked(st)
	gen, raw, merr := s.mediaMarshalLocked(rt)
	rt.mu.Unlock()
	if merr == nil {
		merr = s.mediaPersist(gen, raw)
	}
	if merr != nil {
		// Roll back only this add: remove the new item and
		// restore whatever its eviction dropped that is not
		// back already. Restoring the whole snapshot used to
		// un-add a concurrent successful add.
		rt.mu.Lock()
		kept := st.Items[:0]
		for _, it := range st.Items {
			if it.ID != item.ID {
				kept = append(kept, it)
			}
		}
		st.Items = kept
		present := map[string]bool{}
		for _, it := range st.Items {
			present[it.ID] = true
		}
		for _, it := range savedItems {
			if !present[it.ID] {
				st.Items = append(st.Items, it)
			}
		}
		mediaEvictLocked(st)
		genChanged := rt.saveGen != gen
		var gen2 int64
		var raw2 []byte
		if genChanged {
			gen2, raw2, _ = s.mediaMarshalLocked(rt)
		}
		rt.mu.Unlock()
		if genChanged && raw2 != nil {
			if perr := s.mediaPersist(gen2, raw2); perr != nil {
				// Memory rolled back but the disk copy may
				// still carry the item a stats snapshot
				// saved: a restart would revive an add the
				// operator was told failed. Say so loudly
				// instead of swallowing it.
				consoleLogPush("[warn] 媒体条目回滚落盘失败，重启后未添加成功的条目可能重新出现：" +
					perr.Error())
			}
		}
		return nil, fmt.Errorf("状态保存失败，条目未添加：%v", merr)
	}
	rt.mu.Lock()
	cp := *item
	rt.mu.Unlock()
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
	if !admin {
		b.WriteString("<p>入口链接只能查看与播放；添加条目请在控制台登录后操作。</p>")
	}
	if admin {
		b.WriteString("<form method=\"post\" action=\"/media/add\">")
		fmt.Fprintf(&b, "<input type=\"hidden\" name=\"csrf\" value=\"%s\">", s.mediaCSRF())
		b.WriteString("<label>直链（文件/HLS/音频/图片）<input name=\"url\" size=\"60\"></label> ")
		b.WriteString("<label>Referer（可选）<input name=\"referer\" size=\"30\"></label> ")
		b.WriteString("<button type=\"submit\">添加</button></form>")
	}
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
	if item.Kind == "img" {
		return "<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\"><title>" +
			html.EscapeString(item.Title) + "</title></head><body><h1>" +
			html.EscapeString(item.Title) + "</h1>" +
			"<img style=\"max-width:100%\" src=\"" + html.EscapeString(src) + "\" alt=\"" +
			html.EscapeString(item.Title) + "\">" +
			"<p>流链接（6 小时有效，可复制给外部播放器）：<code>" + html.EscapeString(src) + "</code></p>" +
			"<p><a href=\"/media/desk\">返回媒体台</a></p></body></html>"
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
		"<p>HLS 在非 Safari 浏览器请复制链接用 VLC/mpv 播放。DRM 加密流（SAMPLE-AES/FairPlay 等）不支持。</p>" +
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
	hdr := map[string]string{"Range": req.headers["range"], "If-Range": req.headers["if-range"],
		"If-None-Match":     req.headers["if-none-match"],
		"If-Modified-Since": req.headers["if-modified-since"]}
	if item.Referer != "" {
		hdr["Referer"] = item.Referer
	}
	resp, final, err := s.mediaFetch(ctx, item.URL, req.method, hdr, false)
	if err != nil {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: id, Kind: "prog",
			Entry: mediaEntryKind(s, req),
			Ms:    time.Since(start).Milliseconds(), Status: 502})
		_ = writeResponse(bw, req, 502, plainContent, []byte("源站取回失败"), nil, keep)
		return keep
	}
	if resp.StatusCode == 304 {
		// Conditional revalidation: frame bodyless before
		// the CT verdict (304 with text/html used to 502).
		defer resp.Body.Close()
		in, out, complete := s.mediaStreamUpstreamCtx(
			bw, req, resp, 0, cancel)
		s.mediaRecord(mediaStat{At: start.Unix(), Item: id,
			Kind: "prog", Entry: mediaEntryKind(s, req),
			In: in, Out: out,
			Ms:     time.Since(start).Milliseconds(),
			Status: 304})
		return keep && req.keepAlive && complete
	}
	if resp.StatusCode == 300 {
		_ = resp.Body.Close()
		s.mediaRecord(mediaStat{At: start.Unix(), Item: id,
			Kind: "prog", Entry: mediaEntryKind(s, req),
			Ms:     time.Since(start).Milliseconds(),
			Status: 502})
		_ = writeResponse(bw, req, 502, plainContent,
			[]byte("源站取回失败"), nil, keep)
		return keep
	}
	// A prog item whose upstream now answers a playlist (probe
	// failed at add time, or the origin changed) must not stream
	// raw: every segment URL would leak to the player. Sniff by
	// type/path/body -- a ranged slice past byte 0 gets its own
	// head probe, same as the HLS segment route -- and hand a
	// recognised playlist to the rewriting path instead.
	if req.method == "GET" && resp.StatusCode < 400 {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		isPlaylist := mediaHLSIsPlaylist(ct, final, nil)
		var prefix []byte
		// Head probe for a real ranged slice at any
		// status; an upstream ignoring Range answers a
		// plain 200 from byte 0 and that body is sniffed
		// in place below (it used to stream raw). The
		// slice shape is read off the response
		// Content-Range, not the client's Range header: a
		// misaligned slice to a bytes=0- request skipped both
		// probe and sniff and streamed raw. A probe that
		// cannot decide fails closed (502), never streams
		// the unverified slice.
		skipsHead := mediaRespSkipsHead(resp)
		if !isPlaylist && skipsHead {
			var conclusive bool
			isPlaylist, conclusive = s.mediaSniffPlaylist(
				ctx, item, item.URL, 0)
			if !conclusive {
				_ = resp.Body.Close()
				s.mediaRecord(mediaStat{At: start.Unix(),
					Item: id, Kind: "prog",
					Entry:  mediaEntryKind(s, req),
					Ms:     time.Since(start).Milliseconds(),
					Status: 502})
				_ = writeResponse(bw, req, 502, plainContent,
					[]byte("源站取回失败"), nil, keep)
				return keep
			}
		}
		if !isPlaylist && !skipsHead {
			var sniffed bool
			var sniffErr error
			prefix, sniffed, sniffErr = mediaReadSniffPrefix(
				resp.Body, cancel)
			if sniffErr != nil && !sniffed {
				_ = resp.Body.Close()
				s.mediaRecord(mediaStat{At: start.Unix(), Item: id,
					Kind: "prog", Entry: mediaEntryKind(s, req),
					In:     int64(len(prefix)),
					Ms:     time.Since(start).Milliseconds(),
					Status: 502})
				_ = writeResponse(bw, req, 502, plainContent,
					[]byte("源站取回失败"), nil, keep)
				return keep
			}
			resp.Body = io.NopCloser(io.MultiReader(
				bytes.NewReader(prefix), resp.Body))
			isPlaylist = sniffed
		}
		if isPlaylist {
			if prefix == nil || resp.StatusCode == 206 ||
				resp.Header.Get("Content-Range") != "" {
				// A ranged slice (even from byte 0) is a
				// fragment: refetch whole and rewrite,
				// never serve a truncated playlist as 200.
				_ = resp.Body.Close()
				// Prog port policy (redirect freedom),
				// same as the initial fetch: the item
				// port 502'd a playlist that redirected
				// to a non-standard port.
				return s.mediaHLSPlaylistPort(bw, req, keep,
					item, item.URL, 0, exp, 0)
			}
			return s.mediaHLSPlaylistRespCancel(bw, req, keep, item,
				final, 0, exp, resp, start, cancel)
		}
	}
	defer resp.Body.Close()
	// Error bodies are never relayed, any type: a 404/416
	// carrying a playlist-shaped body leaked upstream URLs.
	if resp.StatusCode >= 400 ||
		!mediaContentAllowed(resp.Header.Get("Content-Type")) {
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
	switch strings.ToLower(strings.TrimSpace(
		s.getEnv("MEDIA_PUBLIC_IMG", ""))) {
	case "1", "true", "yes", "on", "enable", "enabled":
	default:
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
	if _, known := rt.imgRL[key]; !known && len(rt.imgRL) >= 1024 {
		// Hard cap: the expired-key sweep alone let a flood of
		// fresh keys inside one minute grow the map without
		// bound. New keys wait for the sweep.
		rt.mu.Unlock()
		s.writeError(bw, req, 429, keep)
		return keep
	}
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
	resp, _, err := s.mediaFetch(ctx, string(raw), req.method,
		map[string]string{"If-None-Match": req.headers["if-none-match"],
			"If-Modified-Since": req.headers["if-modified-since"]}, true)
	if err != nil {
		s.mediaRecord(mediaStat{At: start.Unix(), Kind: "img",
			Entry: mediaEntryKind(s, req),
			Ms:    time.Since(start).Milliseconds(), Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	defer resp.Body.Close()
	if resp.StatusCode == 304 {
		in, out, complete := s.mediaStreamUpstreamCtx(
			bw, req, resp, 0, cancel)
		s.mediaRecord(mediaStat{At: start.Unix(), Kind: "img",
			Entry: mediaEntryKind(s, req), In: in, Out: out,
			Ms:     time.Since(start).Milliseconds(),
			Status: 304})
		return keep && req.keepAlive && complete
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode == 300 ||
		!strings.HasPrefix(ct, "image/") || resp.ContentLength > 8<<20 {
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
