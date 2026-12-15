package main

// Thin-mode net plugin manager.
//
// In a thin deployment the launcher is a plain game-server skeleton: it
// downloads the engine plugin, loads it, and stops there. Nobody is left
// to run the relay connector the way the classic launcher does, so the
// core does it itself in plugin engine mode:
//
//   - the relay state comes from the same relay.want signal file the
//     admin panel already writes for the classic launcher watcher;
//   - turning the relay on downloads net-{arch}.so from the asset base
//     (sha256 checked against assets.json), maps it from a memfd and
//     calls cf_start against the local multiplexer port;
//   - cf_host is polled and published as PUBLIC_HOST with LINK_FAIL
//     cleared, exactly the contract the classic launcher maintains, so
//     refreshSubscription adopts the host and publishes the node;
//   - turning it off calls cf_stop and writes LINK_FAIL=off.
//
// Classic deployments never set the plugin mode and are untouched
// by this manager; their launcher owns the same contract there:
// after a connector self-death it must cf_stop (restoring stdio)
// before any later cf_start, and an "on" must not early-return
// on a stale running flag. The module side now also restores
// stdio itself when the connector exits, so a missed cf_stop
// no longer silences the console -- but only the launcher can
// decide to restart a classic connector.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// netPlugin is the loaded connector module, abstracted so the manager
// state machine is testable without a real .so.
type netPlugin interface {
	start(origin string) int
	stop() int
	host() string
	state() string
}

type netManager struct {
	s       *runtimeState
	plugin  netPlugin
	running bool
	runID   int
	lastGen string
	// needsStop: a start succeeded and no stop has run since.
	// A connector that dies on its own leaves stdio redirected
	// into its capture pipe (fd 1/2, drain goroutine, saved
	// console descriptors) until cf_stop restores it; starting
	// again without that stop redirects the pipe into a second
	// pipe and loses the real console descriptors for good
	// (stdio套娃: fd/drain leak per cycle, console silenced).
	// Every start therefore stops first when needsStop, and
	// watchHost stops the moment it sees the self-death.
	needsStop bool
	// lastPublishedHost is the hostname watchHost last wrote
	// into PUBLIC_HOST, so off/death can clear exactly that
	// residue instead of leaving a dead domain in the environ
	// for a later LINK_FAIL clear to resurrect.
	lastPublishedHost string
	// watchWake interrupts watchHost's poll sleep on
	// off/restart/death so the goroutine exits promptly
	// instead of lingering up to one slow poll.
	watchWake chan struct{}
	// watchDone closes when the current watchHost goroutine
	// exits (shutdown/tests synchronise on it).
	watchDone chan struct{}
	// applyMu serialises relay actions: the initial start runs in its
	// own goroutine (staggered on low-memory panels) while the
	// relay.want watcher can fire concurrently.
	applyMu sync.Mutex
	// intentSeq/intent: every apply bumps the sequence. The
	// module download and cf_start run OUTSIDE applyMu (they
	// can take minutes / wait out a slow connector exit), so
	// an off that lands mid-download must win over the on
	// that started first: the on re-checks its sequence
	// before publishing running, and stops a connector it
	// just started if a newer intent superseded it.
	intentSeq uint64
	intent    string
	// starting: an on/restart is in its unlocked load/start
	// phase; a duplicate on is a no-op, off/restart still
	// proceed (they bump intentSeq).
	starting bool
	// stopped latches on manager shutdown (rt1): a staggered
	// or queued on must not resurrect the connector after
	// the engine stopped.
	stopped bool
	// loadMu serialises the download itself so two racing
	// restarts do not fetch/map the module twice.
	loadMu sync.Mutex
	// startMu serialises the unlocked load+start phase so two
	// restarts cannot cf_start concurrently; off never takes
	// it, so off stays prompt and wins via intentSeq.
	startMu sync.Mutex
	// retrying: one slow-exit retry loop at a time.
	retrying bool
	// load fetches and maps the module; swapped in tests.
	load func() (netPlugin, string)
}

func netArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86"
	case "arm64":
		return "arm"
	}
	return ""
}

// parseRelayWant splits "on <gen>" into action and generation.
func parseRelayWant(body string) (action, gen string) {
	fields := strings.Fields(strings.TrimSpace(body))
	if len(fields) == 0 {
		return "", ""
	}
	action = strings.ToLower(fields[0])
	if len(fields) > 1 {
		gen = fields[1]
	}
	return action, gen
}

// manifestDigest returns the sha256 recorded for name in an assets.json
// body, or "" when absent/unparseable.
func manifestDigest(body []byte, name string) string {
	var doc struct {
		Assets []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"assets"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	for _, a := range doc.Assets {
		if a.Name == name {
			return strings.ToLower(strings.TrimSpace(a.SHA256))
		}
	}
	return ""
}

// validSHA256Hex reports whether v is a full sha256 hex digest.
func validSHA256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

func (s *runtimeState) assetBase() string {
	// 资源更新开关与启动器同受约束：关了就不拉任何组件。
	if strings.TrimSpace(os.Getenv("DRIFTLINE_UPDATE")) == "0" {
		return ""
	}
	for _, name := range []string{"DRIFTLINE_UPDATE_URL", "ASSET_BASE"} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return strings.TrimRight(v, "/")
		}
		if v := strings.TrimSpace(s.getEnv(name, "")); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return ""
}

func (s *runtimeState) relayWantPath() string {
	dir := s.runtimeDir
	if dir == "" {
		base := s.baseDir
		if base == "" {
			base = s.resolveBaseDir()
		}
		dir = filepath.Join(base, s.getEnv("FILE_PATH", ".local/state"))
	}
	return filepath.Join(dir, relayWantName)
}

// manifestFetchCap bounds assets.json / its signature. Both
// are small documents; the old 64 MiB cap let a hostile or
// broken supply endpoint make a 128 MB panel buffer tens of
// megabytes for a file that is never legitimately near 1 MiB.
const manifestFetchCap = 1 << 20

func fetchBytes(url string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Driftline/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, io.ErrUnexpectedEOF
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, manifestFetchCap+1))
	if err != nil {
		return nil, err
	}
	if len(body) > manifestFetchCap {
		return nil, io.ErrUnexpectedEOF
	}
	return body, nil
}

// --- verified-manifest counter persistence (net segment) ---
//
// verifyManifest checks expiry and signature but, alone,
// remembers nothing: a once-valid older manifest could be
// replayed after a newer one was accepted (rollback), and a
// manifest-service outage refused the module even though a
// previously verified digest was known -- while the launcher
// side happily reuses its cached index indefinitely
// (expiry asymmetry). The record below is written ONLY after
// a signature verifies, so an unauthenticated manifest can
// never poison the counter (the index-cache poisoning shape:
// a huge counter from an unverified source would refuse every
// later legitimate index). Equal counter with different
// manifest bytes is a replay and is refused; the cached
// digest may be reused only when the manifest cannot be
// fetched at all, or the exact bytes verified before have
// since expired -- never when a different manifest arrives
// and fails verification.
type netManifestRecord struct {
	Counter int64  `json:"counter"`
	BodySHA string `json:"body_sha256"`
	Asset   string `json:"asset"`
	Digest  string `json:"digest"`
}

func (s *runtimeState) netManifestRecordPath() string {
	return filepath.Join(filepath.Dir(s.relayWantPath()),
		"net-manifest-record.json")
}

func (s *runtimeState) loadNetManifestRecord() (netManifestRecord, bool) {
	raw, err := os.ReadFile(s.netManifestRecordPath())
	if err != nil {
		return netManifestRecord{}, false
	}
	var rec netManifestRecord
	if json.Unmarshal(raw, &rec) != nil || rec.Counter <= 0 ||
		!validSHA256Hex(rec.Digest) || !validSHA256Hex(rec.BodySHA) {
		return netManifestRecord{}, false
	}
	return rec, true
}

func (s *runtimeState) storeNetManifestRecord(rec netManifestRecord) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	dir := filepath.Dir(s.netManifestRecordPath())
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, "net-manifest-record.tmp-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		_ = os.Remove(name)
		return
	}
	_ = tmp.Chmod(0600)
	if tmp.Close() != nil || os.Rename(name, s.netManifestRecordPath()) != nil {
		_ = os.Remove(name)
	}
}

// manifestEnvelopeCounter reads rollback_counter/expires_at
// from a manifest body (0 when absent/unparseable).
func manifestEnvelopeCounter(body []byte) (counter, expires int64) {
	var env struct {
		RollbackCounter int64 `json:"rollback_counter"`
		ExpiresAt       int64 `json:"expires_at"`
	}
	if json.Unmarshal(body, &env) != nil {
		return 0, 0
	}
	return env.RollbackCounter, env.ExpiresAt
}

// checkVerifiedManifest applies the counter gate for a
// manifest whose signature HAS verified, and records it.
// Returns false on rollback/replay.
func (s *runtimeState) checkVerifiedManifest(body []byte, counter int64, asset, digest string) bool {
	if counter <= 0 || !validSHA256Hex(digest) {
		return false
	}
	sum := sha256.Sum256(body)
	rec := netManifestRecord{Counter: counter,
		BodySHA: hex.EncodeToString(sum[:]), Asset: asset, Digest: digest}
	if prev, ok := s.loadNetManifestRecord(); ok {
		if counter < prev.Counter ||
			counter == prev.Counter && rec.BodySHA != prev.BodySHA {
			return false
		}
	}
	s.storeNetManifestRecord(rec)
	return true
}

// cachedManifestDigest returns the previously verified digest
// for asset, for the fetch-failure / exact-bytes-expired
// fallback. ok=false when nothing verified was recorded.
func (s *runtimeState) cachedManifestDigest(asset string) (string, bool) {
	rec, ok := s.loadNetManifestRecord()
	if !ok || rec.Asset != asset {
		return "", false
	}
	return rec.Digest, true
}

// expiredVerifiedManifest reports whether body is byte-for-
// byte the manifest verified before, now past its expiry:
// reusing its digest is the symmetric counterpart of the
// launcher index cache, without trusting any new bytes.
func (s *runtimeState) expiredVerifiedManifest(body []byte, asset string) (string, bool) {
	_, expires := manifestEnvelopeCounter(body)
	if expires <= 0 || time.Now().Unix() <= expires {
		return "", false
	}
	rec, ok := s.loadNetManifestRecord()
	if !ok || rec.Asset != asset {
		return "", false
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != rec.BodySHA {
		return "", false
	}
	return rec.Digest, true
}

// openNetPluginStream fetches net-{arch}.so as a stream plus the
// manifest digest to verify while it lands. The module is ~30 MB:
// buffering it whole (the old fetchBytes path) held the blob, the
// memfd image and both Go heaps at once and set the process VmHWM
// ~30 MB above steady state -- on a 128 MB panel that overlap is the
// difference between fitting and OOM. Streaming straight into the
// memfd keeps one copy, the one that has to exist anyway.
func (s *runtimeState) openNetPluginStream() (io.ReadCloser, string, string) {
	arch := netArch()
	if arch == "" {
		return nil, "", "arch"
	}
	base := s.assetBase()
	if base == "" {
		return nil, "", "download"
	}
	name := "net-" + arch + ".so"
	manifestURL := strings.TrimSuffix(base, "/lib") + "/assets.json"
	// Fail closed on the manifest in every era: no manifest,
	// no module download, no dlopen. The old path treated a
	// missing manifest (or a manifest without this asset) as
	// want="" and dlopened whatever the asset base served --
	// signature verification only gated the manifest when it
	// happened to arrive. While releaseKeys is empty the
	// digest is hash-only (declared unsigned era); the digest
	// itself is never optional. A manifest fetch failure is
	// "download" (watchdog retries with backoff); a manifest
	// that arrives but does not vouch for this asset is
	// "refused".
	body, err := fetchBytes(manifestURL, 15*time.Second)
	if err != nil {
		// Manifest service unreachable: fall back to the
		// digest verified on an earlier start, if any.
		// Nothing new is trusted; without a record this
		// stays a plain download failure.
		if digest, ok := s.cachedManifestDigest(name); ok {
			return s.openNetModuleStream(base, name, digest)
		}
		return nil, "", "download"
	}
	want := manifestDigest(body, name)
	if len(releaseKeys) > 0 {
		sig, serr := fetchBytes(manifestURL+".sig", 15*time.Second)
		if serr != nil || !verifyManifest(body, sig) {
			if digest, ok := s.expiredVerifiedManifest(body, name); ok {
				return s.openNetModuleStream(base, name, digest)
			}
			return nil, "", "refused"
		}
		counter, _ := manifestEnvelopeCounter(body)
		if !s.checkVerifiedManifest(body, counter, name, want) {
			return nil, "", "refused"
		}
	}
	if !validSHA256Hex(want) {
		return nil, "", "refused"
	}
	return s.openNetModuleStream(base, name, want)
}

// openNetModuleStream fetches the module body for a digest
// that has already been vouched for.
func (s *runtimeState) openNetModuleStream(base, name, want string) (io.ReadCloser, string, string) {
	client := &http.Client{Timeout: 120 * time.Second}
	req, err := http.NewRequest(http.MethodGet, base+"/"+name, nil)
	if err != nil {
		return nil, "", "download"
	}
	req.Header.Set("User-Agent", "Driftline/1.0")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return nil, "", "download"
	}
	return resp.Body, want, ""
}

// stopPluginLocked calls cf_stop whenever a previous start
// has not been stopped, even if the connector already died on
// its own (running=false): cf_stop is what restores stdio and
// closes the capture pipe. Caller holds applyMu.
func (m *netManager) stopPluginLocked() {
	if m.plugin != nil && (m.needsStop || m.running) {
		m.plugin.stop()
	}
	m.needsStop = false
	m.running = false
	m.wakeWatchLocked()
}

func (m *netManager) wakeWatchLocked() {
	if m.watchWake != nil {
		close(m.watchWake)
		m.watchWake = nil
	}
}

// clearPublishedHostLocked removes the hostname this manager
// published from the environ and from core state. A configured
// fixed hostname is the operator's, not residue: it stays in
// the environ for the next start, but core state still stops
// claiming the link is up.
func (m *netManager) clearPublishedHostLocked() {
	host := m.lastPublishedHost
	m.lastPublishedHost = ""
	if host != "" && m.s.configuredRelayValue("PUBLIC_HOST") != host {
		_ = envUnset("PUBLIC_HOST")
	}
	m.s.mu.Lock()
	m.s.tunnelUp = false
	m.s.linkGen++
	if host != "" && m.s.argoDomain == host {
		m.s.argoDomain = ""
		m.s.tunnelHost = ""
	}
	m.s.mu.Unlock()
}

func (m *netManager) setLinkFail(reason string) {
	if reason == "" {
		_ = envUnset("LINK_FAIL")
	} else {
		_ = envSet("LINK_FAIL", reason)
	}
}

// apply drives one relay action. It mirrors the classic launcher:
// warming while connecting, PUBLIC_HOST + cleared LINK_FAIL on success,
// a reason word on failure so no dead node is published.
//
// Locking: applyMu covers state transitions only. The module
// download (manifest+signature+module, minutes on a bad link)
// and cf_start (which may wait out a slow connector exit) run
// unlocked, guarded by intentSeq: an off/restart that lands
// during either bumps the sequence and wins -- the stale on
// discards its result, stopping a connector it just started
// rather than resurrecting a tunnel the operator turned off.
// The old shape held applyMu across the download, so off was
// delayed by up to the full fetch and then applied after the
// on it was meant to pre-empt.
func (m *netManager) apply(action string) {
	m.applyMu.Lock()
	m.intentSeq++
	seq := m.intentSeq
	m.intent = action
	switch action {
	case "off":
		m.runID++
		// Stop even when running is already false: a
		// self-dead connector still holds redirected stdio
		// until cf_stop, and off is a valid moment to
		// restore the console. A start still in its
		// unlocked phase is stopped by its own sequence
		// re-check when it lands.
		m.stopPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.applyMu.Unlock()
		m.s.refreshSubscription()
		return
	case "on", "restart":
	default:
		m.applyMu.Unlock()
		return
	}
	if m.stopped {
		m.applyMu.Unlock()
		return
	}
	if m.s.tunnelIntent().offline {
		// OFFLINE/DISABLE_ARGO is absolute: never start.
		m.stopPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.applyMu.Unlock()
		return
	}
	if m.s.relayPairCleared() && !m.s.currentForm().wantConnector {
		// The credential pair that was the tunnel's only
		// reason was just cleared in the console. A
		// staggered initial "on" or a stale relay.want
		// must not resurrect it as a quick tunnel.
		m.stopPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.applyMu.Unlock()
		m.s.refreshSubscription()
		return
	}
	if m.s.connectorSoftOffBlocked() {
		// Soft explicit off (TUNNEL_MODE=off / TUNNEL_ENABLE=0)
		// with a form that wants no connector: refuse on/restart
		// even if a stale relay.want or TUNNEL_ENABLE=1 /
		// TUNNEL_SECRET / PUBLIC_HOST asked for the tunnel. The
		// console panel-only override derives wantConnector=true
		// and passes. A running connector is stopped, not left
		// up under an explicit off.
		wasRunning := m.running
		m.stopPluginLocked()
		m.clearPublishedHostLocked()
		m.runID++
		m.setLinkFail("off")
		m.applyMu.Unlock()
		if wasRunning {
			m.s.refreshSubscription()
		}
		return
	}
	if action == "on" && (m.running || m.starting) {
		m.applyMu.Unlock()
		return
	}
	// restart, or "on" after a self-death the watcher has not
	// processed yet: stop first even when running is already
	// false -- starting over a still-redirected stdio is the
	//套娃 leak, and the old published hostname is residue
	// until the new run registers its own.
	m.stopPluginLocked()
	m.clearPublishedHostLocked()
	m.setLinkFail("warming")
	m.starting = true
	plugin := m.plugin
	m.applyMu.Unlock()

	// Unlocked phase: download (serialised by loadMu so racing
	// restarts fetch once) and cf_start.
	m.startMu.Lock()
	if plugin == nil {
		m.loadMu.Lock()
		m.applyMu.Lock()
		plugin = m.plugin
		m.applyMu.Unlock()
		if plugin == nil {
			loaded, reason := m.load()
			if loaded == nil {
				m.loadMu.Unlock()
				m.startMu.Unlock()
				if reason == "" {
					reason = "load"
				}
				m.finishStartFailure(seq, reason)
				return
			}
			plugin = loaded
			m.applyMu.Lock()
			if m.plugin == nil {
				m.plugin = plugin
			} else {
				plugin = m.plugin
			}
			m.applyMu.Unlock()
		}
		m.loadMu.Unlock()
	}
	origin := "http://127.0.0.1:" + itoa(m.s.port)
	startRC := plugin.start(origin)
	m.startMu.Unlock()

	m.applyMu.Lock()
	m.starting = false
	if seq != m.intentSeq || m.stopped {
		// Superseded while loading/starting: the newer
		// intent (off, restart, shutdown) owns the state.
		// Stop a connector this stale start just brought
		// up unless the newer intent already adopted it
		// as running.
		if startRC == 0 && !m.running {
			plugin.stop()
			m.needsStop = false
		}
		m.applyMu.Unlock()
		return
	}
	if startRC != 0 {
		m.applyMu.Unlock()
		m.finishStartFailure(seq, "start")
		return
	}
	m.running = true
	m.needsStop = true
	m.runID++
	m.watchWake = make(chan struct{})
	wake := m.watchWake
	m.watchDone = make(chan struct{})
	done := m.watchDone
	runID := m.runID
	m.applyMu.Unlock()
	go func() {
		defer close(done)
		m.watchHost(runID, wake)
	}()
}

// finishStartFailure records a load/start failure if this
// intent is still current, and schedules a bounded retry for
// the slow-exit shape: cf_start refused because the previous
// connector had not finished leaving. LINK_FAIL=start is a
// hard failure the watchdog will not retry, so without this
// one slow exit killed the tunnel until the next manual
// toggle. Retries re-check intentSeq, so an off in the
// meantime cancels them.
var netStartRetryDelay = 20 * time.Second

func (m *netManager) finishStartFailure(seq uint64, reason string) {
	m.applyMu.Lock()
	m.starting = false
	current := seq == m.intentSeq && !m.stopped
	if current {
		m.setLinkFail(reason)
	}
	m.applyMu.Unlock()
	if !current {
		return
	}
	m.s.refreshSubscription()
	if reason != "start" {
		return
	}
	m.applyMu.Lock()
	if m.retrying {
		m.applyMu.Unlock()
		return
	}
	m.retrying = true
	m.applyMu.Unlock()
	go func() {
		defer func() {
			m.applyMu.Lock()
			m.retrying = false
			m.applyMu.Unlock()
		}()
		for attempt := 0; attempt < 3; attempt++ {
			time.Sleep(netStartRetryDelay)
			m.applyMu.Lock()
			still := seq == m.intentSeq && !m.stopped && !m.running
			m.applyMu.Unlock()
			if !still {
				return
			}
			m.apply("on")
			m.applyMu.Lock()
			running := m.running
			m.applyMu.Unlock()
			if running {
				return
			}
			// apply bumped intentSeq; adopt the new
			// sequence so the next retry is not
			// cancelled by our own retry.
			m.applyMu.Lock()
			seq = m.intentSeq
			m.applyMu.Unlock()
		}
	}()
}

// shutdown latches the manager stopped and stops the
// connector: rt1 must not leave a thin tunnel running behind
// a stopped engine, and a staggered on must not resurrect it.
func (m *netManager) shutdown() {
	m.applyMu.Lock()
	m.stopped = true
	m.intentSeq++
	m.intent = "off"
	m.runID++
	m.stopPluginLocked()
	m.clearPublishedHostLocked()
	m.setLinkFail("off")
	m.applyMu.Unlock()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// watchSnapshot reads the manager state watchHost needs under
// applyMu: apply writes running/runID/plugin under that lock, so an
// unlocked poll here races every off/restart. The plugin call itself
// stays outside the lock (see watchHost).
func (m *netManager) watchSnapshot(runID int) (netPlugin, bool) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.plugin, m.running && m.runID == runID
}

// watchHost polls cf_host until the relay registers, publishes
// it the same way the classic launcher does, then keeps watching:
// a connector that dies later must unpublish the node (LINK_FAIL)
// instead of leaving a dead VMess entry forever, and a slow
// registration (>2min) must still publish when it lands. The
// watch ends only when this run is superseded (off/restart) or
// the connector stops.
// Poll cadence for watchHost; vars so tests can shrink them.
var (
	watchPollFast = 2 * time.Second
	watchPollSlow = 10 * time.Second
	// watchDisconnectGrace mirrors the classic launcher
	// watcher: a registered hostname that vanishes while the
	// connector still runs (edge disconnect, reconnecting)
	// gets this long to come back before the node is
	// unpublished, so a few seconds of flap does not churn
	// the subscription -- but a dead name is not advertised
	// forever either (the thin watcher previously only
	// reacted to cf_state=stopped, so a disconnect that
	// never recovered left a dead VMess entry published
	// indefinitely, unlike classic).
	watchDisconnectGrace = 30 * time.Second
)

func (m *netManager) watchHost(runID int, wake <-chan struct{}) {
	publishedHost := ""
	var missingSince time.Time
	unpublished := false
	for {
		plugin, current := m.watchSnapshot(runID)
		if !current || plugin == nil {
			return
		}
		if state := plugin.state(); state == "stopped" || state == "idle" {
			// Self-death (or an external cf_stop): stop the
			// module NOW, not at the next start. cf_stop is
			// what restores fd 1/2 and closes the capture
			// pipe; leaving it redirected silences the host
			// console (only whitelisted lines are forwarded)
			// and makes the next start redirect pipe-into-
			// pipe, leaking the saved console descriptors
			// and a drain goroutine per cycle. The published
			// hostname is residue from here on: cf_host
			// keeps returning it after death, so clear it
			// from the environ/core state before refreshing.
			m.applyMu.Lock()
			dead := m.running && m.runID == runID
			if dead {
				m.runID++
				m.stopPluginLocked()
				m.clearPublishedHostLocked()
				m.setLinkFail("stopped")
			}
			m.applyMu.Unlock()
			if dead {
				m.s.refreshSubscription()
			}
			return
		}
		// A quick tunnel that reconnects registers a NEW hostname
		// under the same run: republish whenever the host changes,
		// or the subscription keeps pointing at the dead domain.
		// Only a syntactically valid relay hostname is published:
		// a truncated or garbled cf_host must not become a
		// healthy-looking dead node.
		host := normalizeRelayHost(plugin.host())
		if host != "" {
			missingSince = time.Time{}
			// Republish on change, and also when the SAME
			// name returns after a disconnect unpublish:
			// LINK_FAIL=stopped is still suppressing it,
			// so equality with publishedHost must not
			// skip the re-send.
			if host != publishedHost || unpublished {
				m.applyMu.Lock()
				if m.running && m.runID == runID {
					_ = envSet("PUBLIC_HOST", host)
					m.lastPublishedHost = host
					m.setLinkFail("")
					publishedHost = host
					unpublished = false
				}
				m.applyMu.Unlock()
				if publishedHost != host {
					return
				}
				m.s.refreshSubscription()
			}
		} else if publishedHost != "" && !unpublished {
			// Registered name vanished, connector still
			// running: grace, then unpublish as stopped
			// (classic watcher parity). The hostname is
			// kept as lastPublishedHost so a same-name
			// reconnect republishes and an eventual off
			// still clears exactly that residue.
			if missingSince.IsZero() {
				missingSince = time.Now()
			} else if time.Since(missingSince) >= watchDisconnectGrace {
				m.applyMu.Lock()
				if m.running && m.runID == runID {
					m.setLinkFail("stopped")
					unpublished = true
					m.s.mu.Lock()
					m.s.tunnelUp = false
					m.s.linkGen++
					m.s.mu.Unlock()
				}
				m.applyMu.Unlock()
				if unpublished {
					m.s.refreshSubscription()
				}
			}
		}
		poll := watchPollFast
		if publishedHost != "" && missingSince.IsZero() {
			poll = watchPollSlow
		}
		select {
		case <-wake:
			return
		case <-time.After(poll):
		}
	}
}

// pluginMode reports the thin form: the launcher loaded the engine
// plugin from disk instead of a cached asset pack.
func (s *runtimeState) pluginMode() bool {
	return os.Getenv("DRIFTLINE_ENGINE_MODE") == "plugin" ||
		s.getEnv("DRIFTLINE_ENGINE_MODE", "") == "plugin" ||
		os.Getenv("ENGINE_THIN") == "1" || s.getEnv("ENGINE_THIN", "") == "1"
}

// offlineMode reports the fully offline form: the plain engine .so
// sits beside the launcher, nothing is downloaded and there is no
// second pack to miss.
func (s *runtimeState) offlineMode() bool {
	return os.Getenv("DRIFTLINE_ENGINE_MODE") == "offline" ||
		s.getEnv("DRIFTLINE_ENGINE_MODE", "") == "offline"
}

// netPluginManager is the plugin-mode entry point, started from rt0.
func (s *runtimeState) netPluginManager(stopCh <-chan struct{}) {
	if !s.pluginMode() {
		return
	}
	m := &netManager{s: s}
	m.load = func() (netPlugin, string) {
		body, want, reason := s.openNetPluginStream()
		if body == nil {
			return nil, reason
		}
		defer body.Close()
		return loadNetPluginStream(body, want)
	}
	// Initial state follows the same request logic as boot config.
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	bootWantGen := ""
	if body, err := os.ReadFile(s.relayWantPath()); err == nil {
		_, bootWantGen = parseRelayWant(string(body))
	}
	if s.connectorInitialStart() {
		_ = disabled
		// Low-memory stagger: the core's boot burst (config, certs,
		// engine init) and the connector's image+heap landing in the
		// same seconds is the startup peak. The direct entries are
		// already listening; letting the core settle (and return its
		// boot pages) before the second runtime loads flattens the
		// overlap. A relay.want change in the window still applies
		// immediately through the watcher; applyMu keeps the two
		// paths from double-starting.
		go func() {
			if lowMemMode {
				select {
				case <-stopCh:
					return
				case <-time.After(12 * time.Second):
				}
			}
			// Re-check the want at fire time, not boot
			// time: an off written during the stagger
			// window (relay.want off, console switch,
			// credential clear) was already applied by
			// the watcher, and this stale initial on
			// must not resurrect the connector behind
			// it. Any apply that already landed wins;
			// the boot decision must also still hold.
			m.applyMu.Lock()
			already := m.intentSeq > 0 || m.stopped
			m.applyMu.Unlock()
			if already || !s.connectorInitialStart() {
				return
			}
			if body, err := os.ReadFile(s.relayWantPath()); err == nil {
				// Only an off written after boot counts;
				// a stale off file from a previous run
				// does not veto the boot decision.
				if action, gen := parseRelayWant(string(body)); action == "off" && gen != bootWantGen {
					return
				}
			}
			m.apply("on")
		}()
	} else {
		m.setLinkFail("off")
	}
	// relay.want hot switch: the admin panel writes action+generation;
	// only changes after boot are acted on, a stale file does not flip
	// the initial state (same rule as the classic launcher watcher).
	path := s.relayWantPath()
	if body, err := os.ReadFile(path); err == nil {
		_, m.lastGen = parseRelayWant(string(body))
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			// rt1: stop the thin connector with the
			// engine and latch the manager, so no
			// staggered/queued on resurrects it and a
			// later rt0 starts from a clean cf_state.
			m.shutdown()
			return
		case <-ticker.C:
			body, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			action, gen := parseRelayWant(string(body))
			if action == "" || gen == m.lastGen {
				continue
			}
			m.lastGen = gen
			m.apply(action)
		}
	}
}
