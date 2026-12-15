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
// Classic deployments never set the plugin mode and are untouched.

import (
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
	// applyMu serialises relay actions: the initial start runs in its
	// own goroutine (staggered on low-memory panels) while the
	// relay.want watcher can fire concurrently.
	applyMu sync.Mutex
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
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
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
		return nil, "", "download"
	}
	if len(releaseKeys) > 0 {
		sig, serr := fetchBytes(manifestURL+".sig", 15*time.Second)
		if serr != nil || !verifyManifest(body, sig) {
			return nil, "", "refused"
		}
	}
	want := manifestDigest(body, name)
	if !validSHA256Hex(want) {
		return nil, "", "refused"
	}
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
func (m *netManager) apply(action string) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	switch action {
	case "off":
		m.runID++
		// Stop even when running is already false: a
		// self-dead connector still holds redirected stdio
		// until cf_stop, and off is a valid moment to
		// restore the console.
		m.stopPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.s.refreshSubscription()
	case "on", "restart":
		if m.s.tunnelIntent().offline {
			m.stopPluginLocked()
			m.clearPublishedHostLocked()
			m.setLinkFail("off")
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
			if wasRunning {
				m.s.refreshSubscription()
			}
			return
		}
		if action == "restart" {
			// Stop first even after a self-death (running
			// already false): starting over a still-
			// redirected stdio is the套娃 leak. The old
			// published hostname is residue until the new
			// run registers its own.
			m.stopPluginLocked()
			m.clearPublishedHostLocked()
		} else if m.running {
			return
		} else {
			// "on" after a self-death the watcher has not
			// processed yet: same stop-before-start rule.
			m.stopPluginLocked()
			m.clearPublishedHostLocked()
		}
		m.setLinkFail("warming")
		if m.plugin == nil {
			plugin, reason := m.load()
			if plugin == nil {
				if reason == "" {
					reason = "load"
				}
				m.setLinkFail(reason)
				m.s.refreshSubscription()
				return
			}
			m.plugin = plugin
		}
		origin := "http://127.0.0.1:" + itoa(m.s.port)
		if m.plugin.start(origin) != 0 {
			m.setLinkFail("start")
			m.s.refreshSubscription()
			return
		}
		m.running = true
		m.needsStop = true
		m.runID++
		m.watchWake = make(chan struct{})
		go m.watchHost(m.runID, m.watchWake)
	}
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
)

func (m *netManager) watchHost(runID int, wake <-chan struct{}) {
	publishedHost := ""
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
			if m.running && m.runID == runID {
				m.runID++
				m.stopPluginLocked()
				m.clearPublishedHostLocked()
				m.setLinkFail("stopped")
				m.s.refreshSubscription()
			}
			m.applyMu.Unlock()
			return
		}
		// A quick tunnel that reconnects registers a NEW hostname
		// under the same run: republish whenever the host changes,
		// or the subscription keeps pointing at the dead domain.
		// Only a syntactically valid relay hostname is published:
		// a truncated or garbled cf_host must not become a
		// healthy-looking dead node.
		if host := normalizeRelayHost(plugin.host()); host != "" && host != publishedHost {
			m.applyMu.Lock()
			if m.running && m.runID == runID {
				_ = envSet("PUBLIC_HOST", host)
				m.lastPublishedHost = host
				m.setLinkFail("")
				m.s.refreshSubscription()
				publishedHost = host
			}
			m.applyMu.Unlock()
			if publishedHost != host {
				return
			}
		}
		poll := watchPollFast
		if publishedHost != "" {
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
