package main

// Direct-reachability judgement and single-connector multiplexing.
//
// Three layers, kept apart on purpose (design-state-machine.md):
// evidence (manual > real external connection, TCP/UDP separate >
// panel allocation > self-probe; egress IP is never evidence),
// verdict (unknown/proven/no-entry per protocol, hysteresis here),
// form (desired inbounds + publish flags + connector role).
// Execution reuses the existing single-slot engine rebuild and the
// relay.want signal file; the connector itself never learns roles.
//
// Thresholds are single-source constants below (pressure-thresholds
// + design-rulings); tests reference them instead of copying numbers.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	reachObserveWindow     = 10 * time.Minute // initial unknown observation
	reachObserveWeakWindow = 20 * time.Minute // weak allocation: longer
	reachFallbackJitter    = 5 * time.Minute  // fallback starts 10-15m, not on the dot
	reachSelfFailMin       = 3
	reachSelfFailSpan      = 5 * time.Minute
	reachSelfFailWeakMin   = 5
	reachSelfFailWeakSpan  = 10 * time.Minute
	reachProvenSilence     = 24 * time.Hour
	reachProvenFailSpan    = time.Hour
	reachUDPWeakWindow     = 10 * time.Minute
	reachUDPWeakGap        = time.Second
	reachUDPReplyWindow    = 60 * time.Second
	reachPersistTTL        = 7 * 24 * time.Hour
	reachWeakTTL           = 24 * time.Hour
	reachRecheckThrottle   = 30 * time.Second
	reachSwitchMinGap      = 10 * time.Minute
	reachSwitchPerHour     = 1 // three limits in parallel (fix-round ruling)
	reachSwitchPerDay      = 2
	reachProbeTCPTimeout   = 3 * time.Second
	reachProbeUDPTimeout   = 2 * time.Second
	reachEvidenceLogMax    = 32
	reachObserveCarryMax   = 24 * time.Hour // cross-restart observation cap
	reachSnoozeWindow      = 7 * 24 * time.Hour
	reachRecoveryCooling   = 24 * time.Hour // after confirm, no auto re-cut
)

// Connector restart backoff (design-rulings §1.4), jittered ±20% at use.
var reachConnectorBackoff = []time.Duration{
	time.Minute, 2 * time.Minute, 5 * time.Minute,
	15 * time.Minute, 30 * time.Minute, time.Hour,
}

type reachVerdict int

const (
	verdictUnknown reachVerdict = iota
	verdictProven
	verdictNoEntry
)

func (v reachVerdict) String() string {
	switch v {
	case verdictProven:
		return "proven"
	case verdictNoEntry:
		return "no-entry"
	}
	return "unknown"
}

func parseVerdict(s string) reachVerdict {
	switch s {
	case "proven":
		return verdictProven
	case "no-entry":
		return verdictNoEntry
	}
	return verdictUnknown
}

type allocClass int

const (
	allocNone allocClass = iota
	allocPrivateOnly
	allocPublic
	allocHostname
)

func (a allocClass) String() string {
	switch a {
	case allocPrivateOnly:
		return "private-only"
	case allocPublic:
		return "public"
	case allocHostname:
		return "hostname"
	}
	return "none"
}

// argoRole: what the single connector is for. panel+hook is the
// webhook coexistence role (design-review M-11): console + hook
// path only, no node published.
type argoRole int

const (
	roleOff argoRole = iota
	rolePanelOnly
	rolePanelHook
	roleNodePanel
	roleNodeOnly
)

func (r argoRole) String() string {
	switch r {
	case rolePanelOnly:
		return roleLabelSolo
	case rolePanelHook:
		return roleLabelCombo
	case roleNodePanel:
		return "node+panel"
	case roleNodeOnly:
		return "node-only"
	}
	return "off"
}

// --- settings parsing (illegal values never cut, never start) ---

func normDirectMode(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return "auto", false
	case "auto":
		return "auto", true
	case "direct", "force-direct":
		return "direct", true
	case "relay", "force-argo":
		return "relay", true
	}
	return "auto", false // illegal: auto + console warning, never relay
}

func normPanelMode(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return "auto", false
	case "auto":
		return "auto", true
	case "direct":
		return "direct", true
	case "relay", "cf":
		return "relay", true
	case "off":
		return "off", true
	}
	return "auto", false
}

func normNodeSwitch(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on":
		return "on"
	case "off":
		return "off"
	}
	return "auto"
}

func reachSettingIllegal(s *runtimeState) bool {
	for _, k := range []string{cfgKeyDirect, cfgKeyPanel} {
		v := strings.TrimSpace(s.getEnv(k, ""))
		if v == "" {
			continue
		}
		if k == cfgKeyDirect {
			if _, ok := normDirectMode(v); !ok {
				return true
			}
		} else if _, ok := normPanelMode(v); !ok {
			return true
		}
	}
	for _, k := range []string{"NODE_TCP", "NODE_UDP", "NODE_WS"} {
		switch strings.ToLower(strings.TrimSpace(s.getEnv(k, ""))) {
		case "", "auto", "on", "off":
		default:
			return true
		}
	}
	return false
}

// envSourceLayer reports where a value visibly comes from:
// "env" (real environment/libc), "console" (sealed settings),
// "default" (compiled defaults), "" (unset). Explicit-off
// detection (design-rulings §3.2) must not count build defaults.
func (s *runtimeState) envSourceLayer(key string) string {
	names := []string{key}
	names = append(names, envAliases[key]...)
	// Console-owned relay/rotation values outrank env in readEnv.
	if relayConsoleKey(key) && s.relayConsoleOwned() {
		s.mu.RLock()
		_, ok := s.envOverrides[key]
		s.mu.RUnlock()
		if ok {
			return "console"
		}
	}
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return "env"
		}
		if _, ok := envFromLibc(n); ok {
			return "env"
		}
	}
	s.mu.RLock()
	_, ok := s.envOverrides[key]
	s.mu.RUnlock()
	if ok {
		return "console"
	}
	for _, n := range names {
		if strings.TrimSpace(buildDefaults[n]) != "" {
			return "default"
		}
	}
	return ""
}

// tunnelIntent is three facts, not one boolean (S-01):
// requested (node tunnel wanted), explicitOff (hard off, layer 1),
// offline (OFFLINE_MODE/DISABLE_ARGO: also freezes direct cutting
// and forbids any outbound probe).
type tunnelIntent struct {
	requested   bool
	explicitOff bool
	offline     bool
	// softOff: TUNNEL_ENABLE=0 / TUNNEL_MODE=off from env/console.
	// A freshly console-saved PANEL_MODE=relay may override this
	// for panel-only only (design-review V-6); offline never yields.
	softOff bool
}

func (s *runtimeState) tunnelIntent() tunnelIntent {
	var in tunnelIntent
	// OFFLINE_MODE / DISABLE_ARGO checked separately (alias chain
	// would let one spelling shadow the other).
	for _, k := range []string{"OFFLINE_MODE", "DISABLE_ARGO"} {
		if envTruthy(s.getEnv(k, "")) {
			in.offline = true
			in.explicitOff = true
		}
	}
	if reachTunnelModeOff(s) {
		in.softOff = true
		if !in.offline {
			in.explicitOff = true
		}
	}
	if v := strings.TrimSpace(s.getEnv("TUNNEL_ENABLE", "")); v != "" && !envTruthy(v) {
		// A visible 0 counts as explicit off unless it only comes
		// from compiled defaults / launcher header defaults.
		if layer := s.envSourceLayer("TUNNEL_ENABLE"); layer == "env" || layer == "console" {
			in.softOff = true
			if !in.offline {
				in.explicitOff = true
			}
		}
	}
	in.requested = s.tunnelRequested() && !in.offline
	if in.explicitOff {
		in.requested = false
	}
	return in
}

// --- allocation / ingress / egress ---

var allocCandidateKeys = []string{
	"SERVER_IP", "P_SERVER_IP", "ALLOCATION_IP", "PTERODACTYL_IP",
	"DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
	"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME", "KOYEB_PUBLIC_DOMAIN",
	"ZEABUR_WEB_URL", "SPACE_HOST", "PUBLIC_IP", "NODE_IP",
}

func cleanAllocCandidate(v string) string {
	v = strings.TrimSpace(v)
	if idx := strings.Index(v, "://"); idx != -1 {
		v = v[idx+3:]
	}
	v = strings.SplitN(v, "/", 2)[0]
	if strings.HasPrefix(v, "[") && strings.Contains(v, "]") {
		v = v[1:strings.Index(v, "]")]
	} else if strings.Count(v, ":") == 1 {
		v = strings.SplitN(v, ":", 2)[0]
	}
	return strings.TrimSpace(v)
}

// classifyAlloc is pure: candidate values in, class + publishable
// candidate out. Relay hostname candidates are skipped (a name
// reachable *through* the relay is not this host's ingress).
func classifyAlloc(values []string, relayName string) (allocClass, string) {
	private := ""
	for _, raw := range values {
		v := cleanAllocCandidate(raw)
		if v == "" || v == "0.0.0.0" || v == "127.0.0.1" || strings.EqualFold(v, "localhost") {
			continue
		}
		if relayName != "" && strings.EqualFold(strings.TrimSuffix(v, "."), relayName) {
			continue
		}
		if ip := net.ParseIP(v); ip != nil {
			if !isNonPublicIP(ip) {
				return allocPublic, v
			}
			if private == "" {
				private = v
			}
			continue
		}
		if normalizeManualNodeHost(v) != "" {
			return allocHostname, v
		}
		if private == "" {
			private = v
		}
	}
	if private != "" {
		return allocPrivateOnly, private
	}
	return allocNone, ""
}

func (s *runtimeState) allocInfo() (allocClass, string) {
	values := make([]string, 0, len(allocCandidateKeys))
	for _, k := range allocCandidateKeys {
		values = append(values, s.getEnv(k, ""))
	}
	relay := strings.ToLower(strings.TrimSuffix(s.relayHost(), "."))
	return classifyAlloc(values, relay)
}

// ingressCandidate is the only address direct nodes may publish:
// manual NODE_HOST > public/hostname allocation > cached serverIP
// (which is now only ever fed from ingress, never from egress).
// OFFLINE/private-manual exception: a typed private address, or a
// private allocation while offline, is publishable for LAN use
// (design-review M-13); non-offline private allocation is not.
func (s *runtimeState) ingressCandidate() string {
	if host := s.manualNodeHost(); host != "" {
		return host
	}
	class, cand := s.allocInfo()
	if class == allocPublic || class == allocHostname {
		return cand
	}
	s.mu.RLock()
	cached := strings.TrimSpace(s.serverIP)
	s.mu.RUnlock()
	if cached != "" {
		if ip := net.ParseIP(cached); ip == nil || !isPrivateIP(ip) {
			if normalizeManualNodeHost(cached) != "" {
				return cached
			}
		}
	}
	if class == allocPrivateOnly && s.tunnelIntent().offline {
		return cand
	}
	return ""
}

// egressIP is diagnostics only: exclusion set, console prefill for
// one-click confirm. Never published, never evidence. Offline:
// no query at all (DR-10).
func (s *runtimeState) egressIP() string {
	if s.tunnelIntent().offline {
		return ""
	}
	endpoints := []string{"https://api.ipify.org", "https://icanhazip.com"}
	if raw := strings.TrimSpace(s.getEnv("IP_LOOKUP_ENDPOINTS", "")); raw != "" {
		endpoints = nil
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			if part = strings.TrimSpace(part); part != "" {
				endpoints = append(endpoints, part)
			}
		}
	}
	client := &http.Client{Timeout: 4 * time.Second}
	for _, ep := range endpoints {
		req, err := http.NewRequest("GET", ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/7.88.1")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		_ = resp.Body.Close()
		if ip := strings.TrimSpace(string(b)); net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// --- form derivation (pure) ---

type reachFormInput struct {
	tcpVerdict, udpVerdict reachVerdict
	frozenTCP, frozenUDP   bool // recoveryPending freeze (auto-cut side)
	directMode             string
	directModeSet          bool
	panelMode              string
	panelModeConsole       bool // saved from console (V-6 override)
	nodeTCP, nodeUDP       string
	nodeWS                 string
	noPublicPort           bool
	intent                 tunnelIntent
	ingress                string
	certOK                 bool
	observeDone            bool // observation window (+jitter) elapsed
	decayedUnknown         bool // proven decayed: never auto-fallback
	directCap              bool // heying DIRECT_ENABLE / variant cap
	hy2Cap                 bool
	webhook                bool
	lowMemBelowFloor       bool
	offlineForm            bool // offline launcher form: no connector exists
}

type reachForm struct {
	runTCP, runUDP, runWS      bool
	pubTCP, pubUDP, pubWS      bool
	role                       argoRole
	wantConnector              bool
	cutTCPReason, cutUDPReason string
	comboNote                  string
}

func deriveForm(in reachFormInput) reachForm {
	var f reachForm
	directMode := in.directMode
	if directMode == "" {
		directMode = "auto"
	}
	panelMode := in.panelMode
	if panelMode == "" {
		panelMode = "auto"
	}
	// Direct nodes.
	cut := func(proto string, verdict reachVerdict, frozen bool, node string) (run bool, reason string) {
		if !in.directCap {
			return false, "direct-disabled"
		}
		if proto == "udp" && !in.hy2Cap {
			return false, "not-compiled"
		}
		if node == "off" {
			return false, "manual-off"
		}
		if node == "on" {
			return true, ""
		}
		if directMode == "relay" {
			return false, "direct-mode-relay"
		}
		if in.noPublicPort && !in.directModeSet {
			return false, cutReasonManualPort
		}
		if directMode == "direct" {
			return true, ""
		}
		if in.intent.offline {
			return true, "" // frozen: judgement displays, never cuts
		}
		if frozen {
			return false, "recovery-pending"
		}
		if verdict == verdictNoEntry {
			return false, "no-entry"
		}
		return true, ""
	}
	f.runTCP, f.cutTCPReason = cut("tcp", in.tcpVerdict, in.frozenTCP, in.nodeTCP)
	f.runUDP, f.cutUDPReason = cut("udp", in.udpVerdict, in.frozenUDP, in.nodeUDP)
	if in.intent.explicitOff && !in.intent.offline {
		// Explicit tunnel off + no direct: direct inbounds keep
		// running as sensors; publish only what truly runs with a
		// real ingress address (commander ruling). Verdict cut
		// still applies above via auto path.
	}
	f.pubTCP = f.runTCP && in.ingress != ""
	f.pubUDP = f.runUDP && in.ingress != "" && in.certOK

	// Connector role.
	nodeWanted := in.intent.requested || in.nodeWS == "on"
	panelWanted := false
	switch panelMode {
	case "relay":
		panelWanted = true
	case "auto":
		if in.tcpVerdict == verdictNoEntry {
			panelWanted = true
		} else if in.tcpVerdict == verdictUnknown && in.observeDone && !in.decayedUnknown {
			panelWanted = true
		}
	case "direct", "off":
		panelWanted = false
	}
	// DIRECT_MODE=relay with nothing else: panel door immediately,
	// or there is no door at all (rulings table 2.2).
	if directMode == "relay" && panelMode == "auto" {
		panelWanted = true
	}
	if in.lowMemBelowFloor && panelMode == "auto" &&
		in.tcpVerdict != verdictNoEntry {
		// <96MB: unknown does not start the fallback (M-14);
		// no-entry / explicit relay still try once per boot.
		panelWanted = false
		f.comboNote = "low-mem-floor"
	}
	hardOff := in.intent.offline
	softOverride := false
	if in.intent.explicitOff && !hardOff && panelMode == "relay" && in.panelModeConsole {
		// Fresh console intent overrides a stale TUNNEL_ENABLE=0
		// for panel-only only; node tunnel stays off (V-6).
		softOverride = true
		nodeWanted = false
		panelWanted = true
	}
	switch {
	case hardOff || (in.intent.explicitOff && !softOverride) || in.offlineForm:
		f.role = roleOff
		f.wantConnector = false
		if in.offlineForm && (panelWanted || nodeWanted) {
			f.comboNote = "offline-form"
		}
	case nodeWanted && in.nodeWS != "off" && panelWanted:
		f.role = roleNodePanel
		f.wantConnector = true
	case nodeWanted && in.nodeWS != "off":
		f.role = roleNodeOnly
		f.wantConnector = true
	case panelWanted && in.webhook:
		f.role = rolePanelHook
		f.wantConnector = true
	case panelWanted:
		f.role = rolePanelOnly
		f.wantConnector = true
	default:
		f.role = roleOff
	}
	f.runWS = (f.role == roleNodePanel || f.role == roleNodeOnly) && in.nodeWS != "off"
	f.pubWS = f.runWS
	return f
}

// --- verdict transitions (pure) ---

type verdictEvidence struct {
	allocClass     allocClass
	portAllocated  bool
	manualHost     bool
	manualPort     bool
	observeElapsed time.Duration
	zeroExternal   bool
	selfFailCount  int
	selfFailSpan   time.Duration
	noCandidate    bool // nothing to probe: self-fail item counts met
	realStand      bool // independent TLS port: never auto no-entry (TCP)
	cooling        bool // post-recovery 24h no auto re-cut
}

func strongAlloc(ev verdictEvidence) bool {
	// A manually typed port is an address claim, not evidence of a
	// panel allocation: it must not make judgement impossible.
	return (ev.allocClass == allocPublic || ev.allocClass == allocHostname) &&
		ev.portAllocated
}

func weakAlloc(ev verdictEvidence) bool {
	if strongAlloc(ev) {
		return false
	}
	return ev.allocClass == allocPublic || ev.allocClass == allocHostname ||
		ev.portAllocated || ev.manualPort
}

// canJudgeNoEntryTCP: all conditions (rulings §1.3). Strong
// allocation never auto-judges dead.
func canJudgeNoEntryTCP(ev verdictEvidence) (bool, string) {
	if ev.manualHost || ev.cooling || ev.realStand {
		return false, ""
	}
	if strongAlloc(ev) {
		return false, ""
	}
	if !ev.zeroExternal {
		return false, ""
	}
	window := reachObserveWindow
	failMin, failSpan := reachSelfFailMin, reachSelfFailSpan
	if weakAlloc(ev) {
		window = reachObserveWeakWindow
		failMin, failSpan = reachSelfFailWeakMin, reachSelfFailWeakSpan
	}
	if ev.observeElapsed < window {
		return false, ""
	}
	if !ev.noCandidate && (ev.selfFailCount < failMin || ev.selfFailSpan < failSpan) {
		return false, ""
	}
	switch {
	case ev.allocClass == allocPrivateOnly:
		return true, "private-only"
	case weakAlloc(ev):
		return true, "weak-alloc-self-fail"
	default:
		return true, "no-alloc"
	}
}

// UDP follows only on overall no-entry (asymmetry, M-08).
func canJudgeNoEntryUDP(ev verdictEvidence, tcpVerdict reachVerdict, udpWeakFresh bool) bool {
	if udpWeakFresh || ev.manualHost || ev.cooling {
		return false
	}
	if tcpVerdict != verdictNoEntry {
		return false
	}
	ok, _ := canJudgeNoEntryTCP(ev)
	return ok
}

func provenDecayed(silence time.Duration, failCount int, failSpan time.Duration) bool {
	return silence >= reachProvenSilence && failCount >= reachSelfFailMin &&
		failSpan >= reachProvenFailSpan
}

// udpWeakGate: two qualified packets in window, gap>=1s, or a
// follow-up after our reply within 60s.
func udpWeakGate(first, second, repliedAt time.Time) bool {
	if first.IsZero() || second.IsZero() {
		return false
	}
	if !repliedAt.IsZero() && second.After(repliedAt) &&
		second.Sub(repliedAt) <= reachUDPReplyWindow {
		return true
	}
	return second.Sub(first) >= reachUDPWeakGap &&
		second.Sub(first) <= reachUDPWeakWindow
}

// isExternalSource: qualified external source (exclusion set).
// isNonPublicIP adds CGNAT 100.64/10 to the usual private set:
// Go's IsPrivate does not cover it, but a CGNAT address is never
// a public ingress or a qualified external source.
func isNonPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}

func isExternalSource(ipStr string, self map[string]bool) bool {
	ip := net.ParseIP(strings.Trim(ipStr, "[]"))
	if ip == nil {
		return false
	}
	if isNonPublicIP(ip) {
		return false
	}
	if self[ip.String()] {
		return false
	}
	return true
}

func backoffFor(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(reachConnectorBackoff) {
		attempt = len(reachConnectorBackoff) - 1
	}
	return reachConnectorBackoff[attempt]
}

func hardConnectorFailure(reason string) bool {
	switch reason {
	case "arch", "libc", "noexec", "cpu", "refused":
		return true
	}
	return false
}

// --- runtime state ---

type reachState struct {
	mu sync.Mutex

	tcpVerdict, udpVerdict reachVerdict
	frozenTCP, frozenUDP   bool
	pendingTCP, pendingUDP bool
	pendingSince           time.Time
	snoozeTCP, snoozeUDP   time.Time
	everProvenTCP          bool
	decayedUnknown         bool
	reasonTCP, reasonUDP   string
	evidenceKind           string
	lastCheck              time.Time
	lastTCPExternal        time.Time
	lastUDPExternal        time.Time
	udpWeakAt              time.Time
	udpWeakFirst           time.Time
	udpRepliedAt           time.Time
	udpWeakCount           int
	selfFailTCP            int
	selfFailTCPFirst       time.Time
	selfFailUDP            int
	selfFailUDPFirst       time.Time
	selfOKTCP, selfOKUDP   bool
	selfRTTms              int64
	egress                 string
	egressAt               time.Time
	observeCarry           time.Duration // accumulated unknown time, persisted
	observeLastTick        time.Time     // last carry accounting instant
	observePersisted       time.Duration // carry value last written to disk
	judgedAt               time.Time     // no-entry judgement time (TTL anchor)
	bootMono               time.Time
	listenAt               time.Time
	fallbackDue            time.Time // observe end + jitter, set once
	coolingUntil           time.Time
	lastSwitch             time.Time
	switchTimes            []time.Time
	switchDeferredUntil    time.Time
	fallbackLatched        bool // sentinel-started panel fallback: never auto-tear
	wantOffWritten         bool
	form                   reachForm
	formInit               bool
	formGen                uint64
	sentinelStarted        bool // we started the connector for panel
	connectorStarts        int
	connectorAttempt       int
	connectorNextTry       time.Time
	connectorStableSince   time.Time
	lowMemTried            bool
	lastRecheck            time.Time
	evidenceLog            []string
	udpSensor              net.PacketConn
	udpSensorErr           string
	udpWeakKind            string // "game" | "datagram"
	lastDatagramNote       time.Time
	probeRunning           bool
	lastRenderProbe        time.Time
	lastProbeAt            time.Time
	engineBuilt            bool
	engineForm             reachForm // form of last successful engine build
	liveTCP, liveUDP       bool      // actual inbounds in the running engine
	liveWS                 bool
	engineErr              string
	rebuildPending         bool
	selfSetCache           map[string]bool
	selfSetAt              time.Time
	probeNonce             string
	probeUntil             time.Time
	manualResolved         map[string]bool // cached manual hostname IPs
	manualResolvedAt       time.Time
	wake                   chan struct{}
	// test seams (P0): fake clock, probe dialers, connector driver
	nowFn         func() time.Time
	probeTCPFn    func(host string, port int) (time.Duration, error)
	probeUDPFn    func(host string, port int) (time.Duration, error)
	connectorFn   func(on bool)
	egressFn      func() string
	engineBuildFn func() error // test seam: replaces startEmbeddedEngine
	forceLowMem   bool         // test seam: pretend cgroup below floor
	// test seams: claim-retry cadence/bound (0 = production 2s/30)
	rebuildRetryDelay  time.Duration
	rebuildMaxAttempts int
}

var reachInitMu sync.Mutex

// reach lazy-inits under its own mutex: callers may already hold
// s.mu (diagMap does), so s.mu here would self-deadlock.
func (s *runtimeState) reach() *reachState {
	// No unlocked fast-path read: a refresh goroutine racing the
	// first reach() call on another goroutine read/wrote reachSt
	// concurrently (race-detector caught, flake family).
	reachInitMu.Lock()
	defer reachInitMu.Unlock()
	if s.reachSt == nil {
		now := time.Now()
		s.reachSt = &reachState{
			bootMono:        now,
			observeLastTick: now,
			wake:            make(chan struct{}, 1),
			selfRTTms:       -1,
		}
	}
	return s.reachSt
}

func (r *reachState) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (s *runtimeState) reachWake() {
	r := s.reach()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *reachState) logEvidence(kind string) {
	r.evidenceKind = kind
	r.evidenceLog = append(r.evidenceLog,
		fmt.Sprintf("%s %s", r.now().UTC().Format(time.RFC3339), kind))
	if len(r.evidenceLog) > reachEvidenceLogMax {
		r.evidenceLog = r.evidenceLog[len(r.evidenceLog)-reachEvidenceLogMax:]
	}
}

// selfAddrSet: addresses that are us (hairpin exclusion). Cached
// for a minute: this sits on the per-connection/per-datagram path
// and rebuilding it (env reads, interface walk) every packet is
// exactly the 128MB hot-path cost the audit flagged. Inputs change
// rarely (manual host, allocation, egress); a minute of staleness
// only ever risks treating our own address as external briefly,
// and noteExternal still requires a qualified public source.
func (s *runtimeState) selfAddrSet() map[string]bool {
	r0 := s.reach()
	now := r0.now()
	r0.mu.Lock()
	if r0.selfSetCache != nil && now.Sub(r0.selfSetAt) < time.Minute {
		cached := r0.selfSetCache
		r0.mu.Unlock()
		return cached
	}
	r0.mu.Unlock()
	set := map[string]bool{}
	add := func(v string) {
		if ip := net.ParseIP(strings.Trim(strings.TrimSpace(v), "[]")); ip != nil {
			set[ip.String()] = true
		}
	}
	add(s.manualNodeHost())
	if _, cand := s.allocInfo(); cand != "" {
		add(cand)
	}
	s.mu.RLock()
	add(s.serverIP)
	s.mu.RUnlock()
	r := s.reach()
	r.mu.Lock()
	add(r.egress)
	for ip := range r.manualResolved {
		set[ip] = true
	}
	r.mu.Unlock()
	for _, a := range localAddrs() {
		add(a)
	}
	if h := hostIP(); h != "" {
		add(h)
	}
	r0.mu.Lock()
	r0.selfSetCache = set
	r0.selfSetAt = now
	r0.mu.Unlock()
	return set
}

func remoteIP(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return clientKeyAddr(remote)
}

// noteExternalTCP: first bytes received from a qualified external
// source = proven (rulings §1.1). Tunnel origin is loopback and
// never counts.
func (s *runtimeState) noteExternalTCP(remote string) {
	ip := remoteIP(remote)
	if !isExternalSource(ip, s.selfAddrSet()) {
		return
	}
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	was := r.tcpVerdict
	r.tcpVerdict = verdictProven
	r.everProvenTCP = true
	r.decayedUnknown = false
	r.lastTCPExternal = now
	r.selfFailTCP = 0
	r.logEvidence("tcp-external")
	if r.frozenTCP && now.After(r.snoozeTCP) && !r.pendingTCP {
		// Recovery: prompt only, form stays frozen until confirm.
		// Also re-prompts once after an active snooze expires and
		// fresh evidence arrives.
		r.pendingTCP = true
		r.pendingSince = now
	}
	r.mu.Unlock()
	if was != verdictProven {
		s.persistReach()
		s.reachWake()
	}
}

// noteUDPDatagram: qualified game packet = weak evidence; double
// packet / reply-follow-up = proven. Non-game datagrams (overlay
// observe) only ever count weak.
func (s *runtimeState) noteUDPDatagram(addr net.Addr, game bool, replied bool) {
	if addr == nil {
		return
	}
	ip := remoteIP(addr.String())
	if !isExternalSource(ip, s.selfAddrSet()) {
		return
	}
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	was := r.udpVerdict
	if !game {
		// Sensor/overlay datagrams: rate-limit bookkeeping and
		// never renew weak evidence indefinitely -- an arbitrary
		// datagram stream must not block UDP judgement forever.
		if now.Sub(r.lastDatagramNote) < time.Second {
			r.mu.Unlock()
			return
		}
		r.lastDatagramNote = now
		if !r.udpWeakAt.IsZero() && now.Sub(r.udpWeakAt) <= reachWeakTTL {
			r.mu.Unlock()
			return
		}
	}
	if game {
		if r.udpWeakFirst.IsZero() || now.Sub(r.udpWeakFirst) > reachUDPWeakWindow {
			r.udpWeakFirst = now
			r.udpWeakCount = 1
		} else {
			r.udpWeakCount++
		}
		r.udpWeakAt = now
		r.udpWeakKind = "game"
		if udpWeakGate(r.udpWeakFirst, now, r.udpRepliedAt) && r.udpWeakCount >= 2 {
			r.udpVerdict = verdictProven
			r.lastUDPExternal = now
			r.selfFailUDP = 0
			r.logEvidence("udp-game-double")
			if r.frozenUDP && now.After(r.snoozeUDP) && !r.pendingUDP {
				r.pendingUDP = true
				r.pendingSince = now
			}
		} else {
			r.logEvidence("udp-game-weak")
		}
		if replied {
			r.udpRepliedAt = now
		}
	} else {
		// Overlay observe: weak only (renewal capped above).
		r.udpWeakAt = now
		r.udpWeakKind = "datagram"
		r.logEvidence("udp-datagram-weak")
	}
	changed := r.udpVerdict != was
	r.mu.Unlock()
	if changed {
		s.persistReach()
		s.reachWake()
	}
}

func (s *runtimeState) noteUDPObserveAddr(addr net.Addr) {
	s.noteUDPDatagram(addr, false, false)
}

// --- persistence (.c6, sealed, fingerprint-guarded) ---

type reachPersist struct {
	Version      int       `json:"v"`
	TCP          string    `json:"tcp"`
	UDP          string    `json:"udp"`
	FrozenTCP    bool      `json:"ftcp,omitempty"`
	FrozenUDP    bool      `json:"fudp,omitempty"`
	PendingTCP   bool      `json:"ptcp,omitempty"`
	PendingUDP   bool      `json:"pudp,omitempty"`
	PendingSince time.Time `json:"psince,omitempty"`
	SnoozeTCP    time.Time `json:"stcp,omitempty"`
	SnoozeUDP    time.Time `json:"sudp,omitempty"`
	EvidenceAt   time.Time `json:"eat,omitempty"`
	JudgedAt     time.Time `json:"jat,omitempty"`
	SavedAt      time.Time `json:"sat,omitempty"`
	WeakAt       time.Time `json:"wat,omitempty"`
	ObserveCarry int64     `json:"carry,omitempty"` // seconds
	Fingerprint  string    `json:"fp"`
}

func (s *runtimeState) reachFingerprint() string {
	class, cand := s.allocInfo()
	raw := fmt.Sprintf("%s|%v|%s|%s|%d", class, s.portAllocated,
		cand, s.manualNodeHost(), s.port)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

func (s *runtimeState) persistReach() {
	if s.runtimeDir == "" {
		return
	}
	r := s.reach()
	r.mu.Lock()
	p := reachPersist{
		Version: 1, TCP: r.tcpVerdict.String(), UDP: r.udpVerdict.String(),
		FrozenTCP: r.frozenTCP, FrozenUDP: r.frozenUDP,
		PendingTCP: r.pendingTCP, PendingUDP: r.pendingUDP,
		PendingSince: r.pendingSince, SnoozeTCP: r.snoozeTCP, SnoozeUDP: r.snoozeUDP,
		EvidenceAt: r.lastTCPExternal, WeakAt: r.udpWeakAt,
		JudgedAt: r.judgedAt, SavedAt: r.now(),
		ObserveCarry: int64(r.observeCarry / time.Second),
	}
	r.observePersisted = r.observeCarry
	r.mu.Unlock()
	p.Fingerprint = s.reachFingerprint()
	raw, err := json.Marshal(p)
	if err != nil {
		return
	}
	_ = writeSealedState(s.statePath("reach.dat"), raw)
}

func (s *runtimeState) loadReach() {
	raw, ok := readStateFile(s.statePath("reach.dat"))
	if !ok {
		return
	}
	var p reachPersist
	if json.Unmarshal(raw, &p) != nil || p.Version != 1 {
		return // corrupt: fail-open unknown
	}
	now := time.Now()
	for _, ts := range []time.Time{p.EvidenceAt, p.JudgedAt, p.SavedAt, p.PendingSince} {
		if ts.After(now.Add(5 * time.Minute)) {
			return // clock nonsense: fail-open
		}
	}
	if p.Fingerprint != s.reachFingerprint() {
		return // allocation changed: verdicts+frozen void together (V-3)
	}
	// TTL anchor: the latest of evidence/judgement/save times. A
	// no-entry verdict with no timestamp at all (legacy zero
	// EvidenceAt) must not live forever: it is void.
	anchor := p.EvidenceAt
	if p.JudgedAt.After(anchor) {
		anchor = p.JudgedAt
	}
	if anchor.IsZero() {
		anchor = p.PendingSince
	}
	verdictFresh := !anchor.IsZero() && now.Sub(anchor) <= reachPersistTTL &&
		(p.TCP != "" || p.UDP != "")
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observeLastTick = now
	if verdictFresh {
		r.tcpVerdict = parseVerdict(p.TCP)
		r.udpVerdict = parseVerdict(p.UDP)
		r.lastTCPExternal = p.EvidenceAt
		r.judgedAt = p.JudgedAt
		if r.tcpVerdict == verdictProven {
			r.everProvenTCP = true
		}
		// Frozen lives and dies with its verdict.
		r.frozenTCP, r.frozenUDP = p.FrozenTCP, p.FrozenUDP
		if !p.PendingSince.IsZero() && now.Sub(p.PendingSince) <= reachPersistTTL {
			r.pendingTCP, r.pendingUDP = p.PendingTCP, p.PendingUDP
			r.pendingSince = p.PendingSince
		}
	}
	r.snoozeTCP, r.snoozeUDP = p.SnoozeTCP, p.SnoozeUDP
	if !p.WeakAt.IsZero() && now.Sub(p.WeakAt) <= reachWeakTTL {
		r.udpWeakAt = p.WeakAt
		r.udpWeakKind = "datagram"
	}
	if p.ObserveCarry > 0 {
		carry := time.Duration(p.ObserveCarry) * time.Second
		if carry > reachObserveCarryMax {
			carry = reachObserveCarryMax
		}
		r.observeCarry = carry
		r.observePersisted = carry
	}
}

// --- form application ---

// observeElapsedLocked advances unknown-time accounting by the
// real increment since the last tick and returns the accumulated
// total. Carry only ever grows by true elapsed unknown time --
// the old elapsed=now-listen+carry; carry=elapsed doubled every
// round and judged deployments dead at ~4 real minutes.
// Caller holds r.mu.
func (r *reachState) observeElapsedLocked(now time.Time) time.Duration {
	if r.observeLastTick.IsZero() {
		r.observeLastTick = now
		return r.observeCarry
	}
	if r.tcpVerdict == verdictUnknown && !r.decayedUnknown {
		if delta := now.Sub(r.observeLastTick); delta > 0 {
			r.observeCarry += delta
			if r.observeCarry > reachObserveCarryMax {
				r.observeCarry = reachObserveCarryMax
			}
		}
	}
	r.observeLastTick = now
	return r.observeCarry
}

// observeElapsedPeek is the read-only twin for rendering/form
// derivation: same total, no mutation. Caller holds r.mu.
func (r *reachState) observeElapsedPeek(now time.Time) time.Duration {
	total := r.observeCarry
	if r.tcpVerdict == verdictUnknown && !r.decayedUnknown &&
		!r.observeLastTick.IsZero() {
		if delta := now.Sub(r.observeLastTick); delta > 0 {
			total += delta
		}
	}
	if total > reachObserveCarryMax {
		total = reachObserveCarryMax
	}
	return total
}

func (s *runtimeState) currentFormInput() reachFormInput {
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	in := reachFormInput{
		tcpVerdict: r.tcpVerdict, udpVerdict: r.udpVerdict,
		frozenTCP: r.frozenTCP, frozenUDP: r.frozenUDP,
		decayedUnknown: r.decayedUnknown,
	}
	elapsed := r.observeElapsedPeek(now)
	due := r.fallbackDue
	r.mu.Unlock()
	in.observeDone = elapsed >= reachObserveWindow &&
		(due.IsZero() || !now.Before(due))
	in.directMode, in.directModeSet = normDirectMode(s.getEnv(cfgKeyDirect, ""))
	in.panelMode, _ = normPanelMode(s.getEnv(cfgKeyPanel, ""))
	in.panelModeConsole = s.envSourceLayer(cfgKeyPanel) == "console"
	in.nodeTCP = normNodeSwitch(s.getEnv("NODE_TCP", ""))
	in.nodeUDP = normNodeSwitch(s.getEnv("NODE_UDP", ""))
	in.nodeWS = normNodeSwitch(s.getEnv("NODE_WS", ""))
	in.noPublicPort = s.noPublicPort
	in.intent = s.tunnelIntent()
	in.ingress = s.ingressCandidate()
	s.mu.RLock()
	in.certOK = s.certPin != ""
	s.mu.RUnlock()
	in.directCap = reachDirectCap(s)
	in.hy2Cap = reachHy2Cap(s)
	in.webhook = reachWebhookActive(s)
	in.offlineForm = s.offlineMode()
	if limit := cgroupMemoryLimit(); limit > 0 && limit < lowMemFloor {
		in.lowMemBelowFloor = true
	}
	r.mu.Lock()
	if r.forceLowMem {
		in.lowMemBelowFloor = true
	}
	r.mu.Unlock()
	return in
}

func (s *runtimeState) currentForm() reachForm {
	r := s.reach()
	r.mu.Lock()
	if r.formInit {
		f := r.form
		r.mu.Unlock()
		// Publish flags follow ingress/cert facts live, in both
		// directions: boot may derive before they exist, and an
		// ingress that later disappears must stop being published
		// (never an empty-address node).
		s.mu.RLock()
		certOK := s.certPin != ""
		s.mu.RUnlock()
		ingress := s.ingressCandidate()
		f.pubTCP = f.runTCP && ingress != ""
		f.pubUDP = f.runUDP && ingress != "" && certOK
		f.pubWS = f.runWS
		return f
	}
	r.mu.Unlock()
	f := deriveForm(s.currentFormInput())
	r.mu.Lock()
	if !r.formInit {
		r.form = f
		r.formInit = true
	}
	f = r.form
	r.mu.Unlock()
	return f
}

// connectorSoftOffBlocked is the thin-form soft-off gate shared by
// the connector manager's initial decision and netManager.apply.
// TUNNEL_MODE=off (or TUNNEL_ENABLE=0) is a soft explicit off that
// tunnelRequested() deliberately does not recognise -- disableArgo
// seeding and the WS publish gate hang off tunnelRequested(), so
// folding TUNNEL_MODE into it would move more than this gate. The
// form is derived fresh (never the cached currentForm, which may
// predate the explicit off): under a soft off deriveForm wants no
// connector except the one sanctioned override, a freshly
// console-saved PANEL_MODE=relay, which yields panel-only
// (wantConnector=true, runWS=false) and must still start. So:
// explicitOff && !wantConnector blocks, console panel-only passes,
// and TUNNEL_MODE=off coexisting with TUNNEL_ENABLE=1 /
// TUNNEL_SECRET / PUBLIC_HOST (including enable_argo build
// defaults) can no longer start the connector at boot or via a
// relay.want on/restart. Hard off (offline) is gated separately.
func (s *runtimeState) connectorSoftOffBlocked() bool {
	in := s.currentFormInput()
	if !in.intent.explicitOff || in.intent.offline {
		return false
	}
	return !deriveForm(in).wantConnector
}

// connectorInitialStart is the thin connector manager's boot
// decision, extracted so the TUNNEL_MODE=off matrix is testable
// without running the manager loop.
func (s *runtimeState) connectorInitialStart() bool {
	return (s.tunnelRequested() || s.currentForm().wantConnector) &&
		!s.tunnelIntent().offline && !s.connectorSoftOffBlocked()
}

// applyForm recomputes the form and drives engine/connector/
// subscription. Manual=true bypasses auto-switch rate limiting.
func (s *runtimeState) applyForm(manual bool) reachForm {
	in := s.currentFormInput()
	f := deriveForm(in)
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	prev := r.form
	hadPrev := r.formInit
	// I-03 latch: a sentinel-started panel fallback is never torn
	// down automatically (e.g. TCP turns proven): the panel CF
	// link the operator may be holding must not silently die.
	// Explicit off / panel-mode direct|off / offline still stop it.
	if hadPrev && r.fallbackLatched && !f.wantConnector &&
		!in.intent.explicitOff && !in.offlineForm &&
		in.panelMode == "auto" && prev.wantConnector {
		f.role = prev.role
		if f.role == roleNodePanel || f.role == roleNodeOnly {
			f.role = rolePanelOnly
			if in.webhook {
				f.role = rolePanelHook
			}
		}
		f.wantConnector = true
		f.runWS = false
		f.pubWS = false
		f.comboNote = "fallback-latched"
	}
	changed := !hadPrev || prev != f
	if changed && hadPrev && !manual {
		// Auto-switch rate limit, three limits in parallel:
		// gap >=10m, rolling 1h <=1, rolling 24h <=2. Deferred,
		// never silently dropped: console shows the wait.
		recentHour, recentDay := 0, 0
		for _, t := range r.switchTimes {
			if now.Sub(t) < time.Hour {
				recentHour++
			}
			if now.Sub(t) < 24*time.Hour {
				recentDay++
			}
		}
		until := time.Time{}
		if !r.lastSwitch.IsZero() && now.Sub(r.lastSwitch) < reachSwitchMinGap {
			until = r.lastSwitch.Add(reachSwitchMinGap)
		}
		if recentHour >= reachSwitchPerHour {
			// earliest switch inside the hour frees the slot
			for _, t := range r.switchTimes {
				if now.Sub(t) < time.Hour {
					if u := t.Add(time.Hour); until.IsZero() || u.After(until) {
						until = u
					}
					break
				}
			}
		}
		if recentDay >= reachSwitchPerDay {
			for _, t := range r.switchTimes {
				if now.Sub(t) < 24*time.Hour {
					if u := t.Add(24 * time.Hour); u.After(until) {
						until = u
					}
					break
				}
			}
		}
		if !until.IsZero() && now.Before(until) {
			r.switchDeferredUntil = until
			r.mu.Unlock()
			return prev
		}
	}
	if changed {
		r.form = f
		r.formInit = true
		r.formGen++
		r.switchDeferredUntil = time.Time{}
		if hadPrev && !manual {
			r.lastSwitch = now
			r.switchTimes = append(r.switchTimes, now)
			// prune beyond a day
			kept := r.switchTimes[:0]
			for _, t := range r.switchTimes {
				if now.Sub(t) < 24*time.Hour {
					kept = append(kept, t)
				}
			}
			r.switchTimes = kept
		}
	}
	gen := r.formGen
	r.mu.Unlock()
	if !changed {
		// Sensor takeover retry: a cut-UDP rebuild that was queued
		// behind the claim made the first sensor bind fail (engine
		// still held the port); an unchanged form must still retry
		// the bind, or UDP recovery observation stays absent until
		// the form happens to change again.
		s.syncUDPSensor(f)
		return f
	}
	s.driveConnector(f, in)
	// HY2 recovery order: the UDP sensor must release hy2Port
	// BEFORE the engine rebuild tries to bind it, or the engine
	// silently degrades to no-HY2 and a dead node gets published.
	// Cutting is the mirror: sensor takes the port only after the
	// engine has released it.
	if f.runUDP {
		s.syncUDPSensor(f)
	}
	if !hadPrev || prev.runTCP != f.runTCP || prev.runUDP != f.runUDP || prev.runWS != f.runWS {
		s.rebuildEngineDesired(prev, gen, in)
	}
	s.syncUDPSensor(f)
	go s.refreshSubscription()
	return f
}

// softOverridePanel: the single sanctioned override of a soft
// explicit off -- fresh console PANEL_MODE=relay, panel role only.
// Node tunnel stays off; hard off (offline) never yields.
func softOverridePanel(f reachForm, in reachFormInput) bool {
	return in.intent.explicitOff && !in.intent.offline &&
		in.panelMode == "relay" && in.panelModeConsole &&
		(f.role == rolePanelOnly || f.role == rolePanelHook)
}

func (s *runtimeState) driveConnector(f reachForm, in reachFormInput) {
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	started := r.sentinelStarted
	hook := r.connectorFn
	r.mu.Unlock()
	drive := func(on bool) {
		if hook != nil {
			hook(on)
			return
		}
		if on {
			s.mu.Lock()
			s.disableArgo = false
			s.mu.Unlock()
			s.writeRelayWant("on")
		} else {
			s.writeRelayWant("off")
		}
	}
	if in.intent.offline {
		// Double insurance for classic launchers (old launcher +
		// new engine): core writes relay.want off under hardOff
		// and refuses toggle-on (applyRelayToggle).
		r.mu.Lock()
		already := r.wantOffWritten
		r.wantOffWritten = true
		wasStarted := r.sentinelStarted
		r.sentinelStarted = false
		r.fallbackLatched = false
		r.mu.Unlock()
		if !already || wasStarted {
			drive(false)
		}
		s.mu.Lock()
		s.disableArgo = true
		s.tunnelUp = false
		s.mu.Unlock()
		return
	}
	if f.wantConnector && in.intent.explicitOff && !in.intent.offline &&
		!softOverridePanel(f, in) {
		// Soft explicit off (TUNNEL_ENABLE=0 / TUNNEL_MODE=off) is
		// recognised by the core in every repo, not only by the
		// classic launcher: a stale form or an auto-fallback must
		// never start the connector. The one exception is a fresh
		// console PANEL_MODE=relay overriding the stale soft off
		// for panel-only (softOverridePanel). Write want-off so an
		// old launcher watcher is stopped too.
		r.mu.Lock()
		already := r.wantOffWritten
		r.wantOffWritten = true
		wasStarted := r.sentinelStarted
		r.sentinelStarted = false
		r.fallbackLatched = false
		r.mu.Unlock()
		if !already || wasStarted {
			drive(false)
		}
		s.mu.Lock()
		s.disableArgo = true
		s.tunnelUp = false
		s.mu.Unlock()
		return
	}
	if f.wantConnector {
		if in.intent.requested {
			// User-requested tunnel is already owned by the
			// launcher/thin manager; don't rewrite relay.want.
			return
		}
		if in.lowMemBelowFloor {
			r.mu.Lock()
			if r.lowMemTried && !started {
				r.mu.Unlock()
				return
			}
			r.lowMemTried = true
			r.mu.Unlock()
		}
		r.mu.Lock()
		already := r.sentinelStarted
		if !already {
			r.sentinelStarted = true
			r.connectorStarts++
			r.connectorNextTry = now.Add(backoffFor(r.connectorAttempt))
		}
		if f.role == rolePanelOnly || f.role == rolePanelHook {
			r.fallbackLatched = true
		}
		r.mu.Unlock()
		if !already {
			drive(true)
		}
		return
	}
	if started {
		r.mu.Lock()
		r.sentinelStarted = false
		r.fallbackLatched = false
		r.mu.Unlock()
		drive(false)
		if in.intent.explicitOff {
			s.mu.Lock()
			s.disableArgo = true
			s.tunnelUp = false
			s.mu.Unlock()
		}
	}
}

// rebuildEngineDesired: single claim slot, generation-checked,
// rollback to the form the engine last built successfully.
// Claim-busy retries coalesce into one bounded goroutine. The
// queued retry deliberately does NOT capture prevForm/in as truth:
// by the time the claim frees, the operator may have flipped an
// explicit off or a new desired form, so rebuildClaimed re-reads
// the current form/input and the generation at build time (the
// passed prevForm/in are only the never-built fallback). Retry
// exhaustion is explicit: engineErr=rebuild-exhausted, desired
// rolled back to the engine's actual form, sensor/connector
// re-driven from fresh input -- never a silent desired!=engine.
func (s *runtimeState) rebuildEngineDesired(prevForm reachForm, gen uint64, in reachFormInput) {
	r := s.reach()
	r.mu.Lock()
	buildFn := r.engineBuildFn
	delay := r.rebuildRetryDelay
	maxAttempts := r.rebuildMaxAttempts
	r.mu.Unlock()
	if delay <= 0 {
		delay = 2 * time.Second
	}
	if maxAttempts <= 0 {
		maxAttempts = 30
	}
	if buildFn == nil {
		s.mu.RLock()
		hasEngine := s.boxInst != nil
		s.mu.RUnlock()
		if !hasEngine {
			return
		}
	}
	if !s.claimArgoRebuild() {
		r.mu.Lock()
		if r.rebuildPending {
			r.mu.Unlock()
			return // one coalesced retry already queued; it builds latest
		}
		r.rebuildPending = true
		r.mu.Unlock()
		go func() {
			defer func() {
				r.mu.Lock()
				r.rebuildPending = false
				r.mu.Unlock()
			}()
			for attempt := 0; attempt < maxAttempts; attempt++ {
				time.Sleep(delay)
				if s.claimArgoRebuild() {
					// Fresh generation/input at claim time: a stale
					// prevForm/in must not resurrect an old intent
					// (e.g. relay.want on after explicit off).
					r.mu.Lock()
					genNow := r.formGen
					r.mu.Unlock()
					s.rebuildClaimed(prevForm, genNow, s.currentFormInput())
					return
				}
			}
			s.rebuildExhausted(prevForm)
		}()
		return
	}
	s.rebuildClaimed(prevForm, gen, in)
}

// rebuildExhausted: claim never freed within the bound. Say so
// (engineErr + banner), roll desired back to what the engine
// actually runs when there is one, and re-drive sensor/connector
// from fresh input so no stale intent is written. The next
// applyForm re-derives from settings and retries the switch.
func (s *runtimeState) rebuildExhausted(prevForm reachForm) {
	r := s.reach()
	r.mu.Lock()
	built := r.engineBuilt
	engineForm := r.engineForm
	if built {
		r.form = engineForm
		r.formInit = true
		r.formGen++
	}
	r.engineErr = "rebuild-exhausted"
	r.mu.Unlock()
	debugf("engine rebuild retry exhausted; desired rolled back, engine unchanged")
	if built {
		s.syncUDPSensor(engineForm)
		s.driveConnector(engineForm, s.currentFormInput())
	}
	go s.refreshSubscription()
}

// rebuildClaimed runs with the claim held and releases it. The
// generation participates for real: each build snapshots formGen,
// and a desired form that changed during the build is rebuilt
// under the same claim (bounded), instead of being coalesced
// into a pending retry nobody runs. A failed build never rolls
// back over a newer desired form.
func (s *runtimeState) rebuildClaimed(prevForm reachForm, gen uint64, in reachFormInput) {
	defer func() {
		s.mu.Lock()
		s.argoRebuildBusy = false
		s.mu.Unlock()
	}()
	r := s.reach()
	for loop := 0; ; loop++ {
		r.mu.Lock()
		buildFn := r.engineBuildFn
		genAtBuild := r.formGen
		desired := r.form
		rollback := prevForm
		if r.engineBuilt {
			rollback = r.engineForm
		} else if gen != genAtBuild {
			// Stale caller and nothing built yet: the current
			// desired form is the only honest rollback target.
			rollback = desired
		}
		r.mu.Unlock()
		s.syncArgoInboundLive()
		if desired.runUDP {
			// Release the sensor before the engine binds HY2,
			// including on the queued-retry path.
			s.syncUDPSensor(desired)
		}
		build := buildFn
		if build == nil {
			build = s.startEmbeddedEngine
		}
		err := build()
		r.mu.Lock()
		superseded := r.formGen != genAtBuild
		r.mu.Unlock()
		if err == nil {
			// Sensor takeover after a cut: the queued rebuild held
			// the port while applyForm first tried to bind, so the
			// success path must (re)sync the sensor to the form the
			// engine now runs.
			s.syncUDPSensor(s.currentForm())
			r.mu.Lock()
			switch r.engineErr {
			case "rebuild-failed", "rollback-failed", "engine-failed", "rebuild-exhausted":
				r.engineErr = ""
			}
			r.mu.Unlock()
			if superseded && loop < 2 {
				continue // build the newer desired form under this claim
			}
			if superseded {
				r.mu.Lock()
				r.engineErr = "rebuild-exhausted"
				r.mu.Unlock()
			}
			go s.refreshSubscription()
			return
		}
		debugf("engine rebuild for desired form failed: %v", err)
		if superseded && loop < 2 {
			continue // newer desired wins; do not roll back over it
		}
		// Restore desired form to what the engine actually runs,
		// so cards/subscription agree with reality. Connector is
		// re-driven from FRESH input, never the captured old one.
		r.mu.Lock()
		r.form = rollback
		r.formInit = true
		r.formGen++
		r.mu.Unlock()
		s.syncUDPSensor(rollback)
		s.driveConnector(rollback, s.currentFormInput())
		if err2 := build(); err2 != nil {
			debugf("engine rollback rebuild failed: %v", err2)
			r.mu.Lock()
			r.engineErr = "rollback-failed"
			r.liveTCP, r.liveUDP, r.liveWS = false, false, false
			r.mu.Unlock()
		} else {
			s.syncUDPSensor(rollback)
			// After the rollback build (which clears the code on
			// success): the switch failure stays visible.
			r.mu.Lock()
			r.engineErr = "rebuild-failed"
			r.mu.Unlock()
		}
		go s.refreshSubscription()
		return
	}
}

// noteEngineBuilt records what the running engine actually bound.
// Called by startEmbeddedEngine on success; subscription publish
// and node cards gate on this, not on desired form alone.
func (s *runtimeState) noteEngineBuilt(f reachForm, tcp, udp, ws bool) {
	r := s.reach()
	r.mu.Lock()
	r.engineBuilt = true
	r.engineForm = f
	r.liveTCP, r.liveUDP, r.liveWS = tcp, udp, ws
	if udp == f.runUDP && tcp == f.runTCP {
		r.engineErr = ""
	} else if f.runUDP && !udp {
		r.engineErr = "hy2-bind-failed"
	}
	r.mu.Unlock()
}

func (s *runtimeState) noteEngineFailed() {
	r := s.reach()
	r.mu.Lock()
	r.engineErr = "engine-failed"
	r.liveTCP, r.liveUDP, r.liveWS = false, false, false
	r.mu.Unlock()
	s.mu.Lock()
	s.argoInboundLive = false
	s.mu.Unlock()
}

// engineLiveOK gates publishing one inbound: optimistic only
// before the first build AND with no engine error recorded. A
// first-build failure (engineBuilt=false, engineErr set) must
// unpublish, not keep advertising dead nodes forever.
func engineLiveOK(built bool, errCode string, live bool) bool {
	return live || (!built && errCode == "")
}

// wsEngineLiveOK: WS publish gate against engine actuals.
func (s *runtimeState) wsEngineLiveOK() bool {
	built, _, _, liveWS, errCode := s.engineActual()
	return engineLiveOK(built, errCode, liveWS)
}

// reachPublishable is the actual publishable set, mirroring
// refreshSubscription's gates (form pub flags + engine actuals +
// cert/domain/tunnel facts). Empty-subscription wording and any
// other honesty surface must judge emptiness by this set, never
// by the pub flags alone.
func (s *runtimeState) reachPublishable() (tcp, udp, ws bool) {
	f := s.currentForm()
	built, liveTCP, liveUDP, liveWS, errCode := s.engineActual()
	s.mu.RLock()
	certOK := s.certPin != ""
	domain, tunnelUp, disabled, inboundLive := s.argoDomain, s.tunnelUp, s.disableArgo, s.argoInboundLive
	s.mu.RUnlock()
	tcp = f.pubTCP && engineLiveOK(built, errCode, liveTCP)
	udp = f.pubUDP && certOK && engineLiveOK(built, errCode, liveUDP)
	ws = f.pubWS && domain != "" && tunnelUp && !disabled && inboundLive &&
		engineLiveOK(built, errCode, liveWS) && !hardLinkFailure(s.linkFailure())
	return tcp, udp, ws
}

// engineActual returns (built, liveTCP, liveUDP, liveWS, errCode).
func (s *runtimeState) engineActual() (bool, bool, bool, bool, string) {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.engineBuilt, r.liveTCP, r.liveUDP, r.liveWS, r.engineErr
}

// syncArgoInboundLive: in-ws desired only when form runs WS and
// the connector is confirmed up. Panel-only never builds it (V-1).
func (s *runtimeState) syncArgoInboundLive() {
	f := s.currentForm()
	s.mu.Lock()
	want := f.runWS && s.tunnelUp && !s.disableArgo
	changed := s.argoInboundLive != want
	s.argoInboundLive = want
	s.mu.Unlock()
	_ = changed
}

// --- UDP sensor (HY2 cut: independent listener takes the port) ---

func (s *runtimeState) syncUDPSensor(f reachForm) {
	r := s.reach()
	want := !f.runUDP && reachDirectCap(s) && reachHy2Cap(s) && s.hy2Port > 0
	r.mu.Lock()
	have := r.udpSensor != nil
	if !want {
		// Sensor not needed (HY2 runs or no cap): a stale bind
		// error from an earlier cut must not keep warning.
		r.udpSensorErr = ""
		conn := r.udpSensor
		r.udpSensor = nil
		r.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	if have {
		r.udpSensorErr = ""
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	conn, err := net.ListenPacket("udp", fmt.Sprintf(":%d", s.hy2Port))
	if err != nil {
		r.mu.Lock()
		r.udpSensorErr = "bind-failed"
		r.mu.Unlock()
		debugf("udp sensor bind failed: %v", err)
		return
	}
	r.mu.Lock()
	if r.udpSensor != nil || (r.formInit && r.form.runUDP) {
		// Another sync won, or the form flipped back to running
		// HY2 while we bound: never hold the engine's port.
		r.mu.Unlock()
		_ = conn.Close()
		return
	}
	r.udpSensor = conn
	r.udpSensorErr = ""
	r.mu.Unlock()
	go s.udpSensorLoop(conn)
}

func (s *runtimeState) udpSensorLoop(conn net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		if _, _, _, ok := classifyUDPGamePacket(pkt); ok {
			reply := s.handleUDPGamePacket(pkt, addr)
			if len(reply) > 0 {
				_, _ = conn.WriteTo(reply, addr)
			}
		} else {
			s.noteUDPDatagram(addr, false, false)
		}
	}
}

// --- self-probe (weakest evidence, strictly limited) ---

func (s *runtimeState) selfProbeTCP(host string, port int) (time.Duration, error) {
	r := s.reach()
	if r.probeTCPFn != nil {
		return r.probeTCPFn(host, port)
	}
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	token := hex.EncodeToString(nonce)
	r.mu.Lock()
	r.probeNonce = token
	r.probeUntil = time.Now().Add(10 * time.Second)
	r.mu.Unlock()
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), reachProbeTCPTimeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(reachProbeTCPTimeout))
	// Ordinary game-page request; nonce rides a normal header so
	// the response shape is unchanged.
	_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nIf-None-Match: \"%s\"\r\nConnection: close\r\n\r\n", host, token)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n == 0 {
		if err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("empty reply")
	}
	return time.Since(start), nil
}

func (s *runtimeState) selfProbeUDP(host string, port int) (time.Duration, error) {
	r := s.reach()
	if r.probeUDPFn != nil {
		return r.probeUDPFn(host, port)
	}
	if !s.udpGameEnabled() {
		return 0, errProbeUnavailable
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(port)), reachProbeUDPTimeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	pkt := buildUDPGameRequest(udpGamePing, 1, nonce, udpGameMinRequest)
	start := time.Now()
	_ = conn.SetDeadline(time.Now().Add(reachProbeUDPTimeout))
	if _, err := conn.Write(pkt); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < udpGameReplyLen {
		if err == nil {
			err = fmt.Errorf("short reply")
		}
		return 0, err
	}
	return time.Since(start), nil
}

var errProbeUnavailable = fmt.Errorf("probe unavailable")

// shouldSelfProbe is the steady-state probe gate (D7): evaluation
// is cheap and frequent, knocking on our own public address is
// not. Manual recheck always probes; recovery-pending never does;
// no-entry probes every ~6h (recovery is sensor-driven); proven /
// steady unknown only when an hour passed with zero external
// evidence. The first 2h of unknown (observation + fallback
// window) probes every round, as judgement needs the failures.
func (s *runtimeState) shouldSelfProbe(manual bool, now time.Time) bool {
	if manual {
		return true
	}
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pendingTCP || r.pendingUDP {
		return false
	}
	bootAge := now.Sub(r.bootMono)
	switch r.tcpVerdict {
	case verdictNoEntry:
		return r.lastProbeAt.IsZero() || now.Sub(r.lastProbeAt) >= 6*time.Hour
	case verdictProven:
		if !r.lastTCPExternal.IsZero() && now.Sub(r.lastTCPExternal) < time.Hour {
			return false
		}
		return r.lastProbeAt.IsZero() || now.Sub(r.lastProbeAt) >= 55*time.Minute
	default: // unknown
		if bootAge < 2*time.Hour && !r.decayedUnknown {
			return true
		}
		if !r.lastTCPExternal.IsZero() && now.Sub(r.lastTCPExternal) < time.Hour {
			return false
		}
		return r.lastProbeAt.IsZero() || now.Sub(r.lastProbeAt) >= 55*time.Minute
	}
}

// maybeProbeFromRender: console rendering may nudge one diagnostic
// round at most once a minute (egress prefill), never per refresh.
func (s *runtimeState) maybeProbeFromRender() {
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	if now.Sub(r.lastRenderProbe) < time.Minute && !r.lastRenderProbe.IsZero() {
		r.mu.Unlock()
		return
	}
	r.lastRenderProbe = now
	r.mu.Unlock()
	s.startProbeRound(false)
}

// probeRound: one sentinel evaluation. Returns false when a
// round is already running (single-flight) so callers can say so
// honestly instead of reporting a swallowed recheck as applied.
// Never probes offline, never probes egress.
func (s *runtimeState) probeRound(manual bool) bool {
	if !s.claimProbeRound() {
		return false
	}
	defer s.releaseProbeRound()
	s.probeRoundBody(manual)
	return true
}

// startProbeRound claims the single-flight slot synchronously and
// runs the round in the background; false means already running.
func (s *runtimeState) startProbeRound(manual bool) bool {
	if !s.claimProbeRound() {
		return false
	}
	go func() {
		defer s.releaseProbeRound()
		s.probeRoundBody(manual)
	}()
	return true
}

func (s *runtimeState) claimProbeRound() bool {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.probeRunning {
		return false
	}
	r.probeRunning = true
	return true
}

func (s *runtimeState) releaseProbeRound() {
	r := s.reach()
	r.mu.Lock()
	r.probeRunning = false
	r.mu.Unlock()
}

func (s *runtimeState) probeRoundBody(manual bool) {
	r := s.reach()
	intent := s.tunnelIntent()
	now := r.now()
	r.mu.Lock()
	r.lastCheck = now
	if r.fallbackDue.IsZero() {
		// 10-15 minute randomised fallback start (M-21), measured
		// in accumulated unknown time so restarts keep the window.
		jitter := time.Duration(now.UnixNano() % int64(reachFallbackJitter))
		remain := reachObserveWindow + jitter - r.observeElapsedPeek(now)
		r.fallbackDue = now.Add(remain)
	}
	r.mu.Unlock()

	class, cand := s.allocInfo()
	manualHost := s.manualNodeHost()
	probeHost := manualHost
	if probeHost == "" && (class == allocPublic || class == allocHostname) {
		probeHost = cand
	}
	// Resolve manual hostname for exclusion set (sentinel only,
	// never on the connection path; M-05).
	if manualHost != "" && net.ParseIP(manualHost) == nil && !intent.offline {
		if ips, err := net.LookupIP(manualHost); err == nil {
			r.mu.Lock()
			r.manualResolved = map[string]bool{}
			for _, ip := range ips {
				r.manualResolved[ip.String()] = true
			}
			r.manualResolvedAt = now
			r.mu.Unlock()
		}
	}
	// Egress diagnostic, low frequency, never offline.
	if !intent.offline {
		r.mu.Lock()
		stale := r.egress == "" || now.Sub(r.egressAt) > time.Hour
		r.mu.Unlock()
		if stale {
			eg := ""
			if r.egressFn != nil {
				eg = r.egressFn()
			} else if probeHost == "" || manual {
				eg = s.egressIP()
			}
			r.mu.Lock()
			if eg != "" {
				r.egress = eg
			}
			r.egressAt = now // throttle even on failure
			r.mu.Unlock()
		}
	}

	if !intent.offline && probeHost != "" && s.shouldSelfProbe(manual, now) {
		r.mu.Lock()
		r.lastProbeAt = now
		r.mu.Unlock()
		advTCP, advUDP := s.realityPort, s.hy2Port
		if mp := s.manualNodePort(); mp > 0 {
			if s.realityPort == s.port {
				advTCP = mp
			}
			if s.hy2Port == s.port {
				advUDP = mp
			}
		}
		if rtt, err := s.selfProbeTCP(probeHost, advTCP); err == nil {
			r.mu.Lock()
			r.selfOKTCP = true
			r.selfFailTCP = 0
			r.selfRTTms = rtt.Milliseconds()
			r.mu.Unlock()
		} else {
			r.mu.Lock()
			if r.selfFailTCP == 0 {
				r.selfFailTCPFirst = now
			}
			r.selfFailTCP++
			r.mu.Unlock()
		}
		if rtt, err := s.selfProbeUDP(probeHost, advUDP); err == nil {
			r.mu.Lock()
			r.selfOKUDP = true
			r.selfFailUDP = 0
			if r.selfRTTms < 0 {
				r.selfRTTms = rtt.Milliseconds()
			}
			r.mu.Unlock()
		} else if err != errProbeUnavailable {
			r.mu.Lock()
			if r.selfFailUDP == 0 {
				r.selfFailUDPFirst = now
			}
			r.selfFailUDP++
			r.mu.Unlock()
		}
	}
	s.evaluateVerdicts(class, probeHost == "")
	s.applyForm(manual)
	s.connectorWatchdog()
}

func (s *runtimeState) evaluateVerdicts(class allocClass, noCandidate bool) {
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	elapsed := r.observeElapsedLocked(now)
	ev := verdictEvidence{
		allocClass: class, portAllocated: s.portAllocated,
		// A typed-but-invalid NODE_HOST is still manual intent:
		// never read a format error as "no entrance, judge dead".
		manualHost:     strings.TrimSpace(s.getEnv("NODE_HOST", "")) != "",
		manualPort:     s.manualNodePort() > 0,
		observeElapsed: elapsed, noCandidate: noCandidate,
		realStand: s.realStand, cooling: now.Before(r.coolingUntil),
	}
	changed := false
	// TCP
	if r.tcpVerdict == verdictUnknown {
		ev.zeroExternal = r.lastTCPExternal.IsZero()
		ev.selfFailCount = r.selfFailTCP
		if r.selfFailTCP > 0 {
			ev.selfFailSpan = now.Sub(r.selfFailTCPFirst)
		}
		if ok, reason := canJudgeNoEntryTCP(ev); ok {
			r.tcpVerdict = verdictNoEntry
			r.judgedAt = now
			r.frozenTCP = true
			r.reasonTCP = reason
			r.logEvidence("tcp-no-entry")
			changed = true
		}
	} else if r.tcpVerdict == verdictProven {
		silence := now.Sub(r.lastTCPExternal)
		span := time.Duration(0)
		if r.selfFailTCP > 0 {
			span = now.Sub(r.selfFailTCPFirst)
		}
		if provenDecayed(silence, r.selfFailTCP, span) {
			r.tcpVerdict = verdictUnknown
			r.decayedUnknown = true
			r.logEvidence("tcp-decayed")
			changed = true
		}
	}
	// UDP (asymmetric follow)
	if r.udpVerdict == verdictUnknown {
		ev.zeroExternal = r.lastUDPExternal.IsZero()
		ev.selfFailCount = r.selfFailUDP
		ev.selfFailSpan = 0
		if r.selfFailUDP > 0 {
			ev.selfFailSpan = now.Sub(r.selfFailUDPFirst)
		}
		ev.realStand = false
		weakFresh := !r.udpWeakAt.IsZero() && now.Sub(r.udpWeakAt) <= reachWeakTTL
		if canJudgeNoEntryUDP(ev, r.tcpVerdict, weakFresh) {
			r.udpVerdict = verdictNoEntry
			if r.judgedAt.IsZero() {
				r.judgedAt = now
			}
			r.frozenUDP = true
			r.reasonUDP = "no-entry"
			r.logEvidence("udp-no-entry")
			changed = true
		}
	}
	// Pending expiry
	if (r.pendingTCP || r.pendingUDP) && !r.pendingSince.IsZero() &&
		now.Sub(r.pendingSince) > reachPersistTTL {
		r.pendingTCP, r.pendingUDP = false, false
		changed = true
	}
	carryDirty := r.observeCarry-r.observePersisted >= time.Minute
	r.mu.Unlock()
	if changed || carryDirty {
		// Throttled carry persistence: frequent restarts keep the
		// accumulated observation without writing every round.
		s.persistReach()
	}
}

// connectorWatchdog: re-assert relay.want on with fresh generation
// after connector death, backoff-capped; hard failures never retry.
// Backoff clears only after >=10m stable up (a connector that
// registers then dies a minute later must keep climbing the
// ladder, not restart at 1m forever).
func (s *runtimeState) connectorWatchdog() {
	f := s.currentForm()
	if !f.wantConnector {
		return
	}
	in := s.currentFormInput()
	reason := s.linkFailure()
	r := s.reach()
	now := r.now()
	if reason == "" || reason == "warming" {
		s.mu.RLock()
		up := s.tunnelUp
		s.mu.RUnlock()
		r.mu.Lock()
		if up && reason == "" {
			if r.connectorStableSince.IsZero() {
				r.connectorStableSince = now
			} else if now.Sub(r.connectorStableSince) >= 10*time.Minute {
				r.connectorAttempt = 0
			}
		} else {
			r.connectorStableSince = time.Time{}
		}
		r.mu.Unlock()
		return
	}
	if hardConnectorFailure(reason) || reason == "off" {
		return
	}
	if in.intent.explicitOff && !softOverridePanel(f, in) {
		return // explicit off (hard or soft): watchdog never re-asserts on
	}
	r.mu.Lock()
	if in.lowMemBelowFloor && r.lowMemTried {
		// <96MB: at most one sentinel connector attempt per boot,
		// including after the started connector dies -- the
		// watchdog must not bypass the promise by retrying.
		r.mu.Unlock()
		return
	}
	if in.lowMemBelowFloor {
		r.lowMemTried = true // this watchdog attempt is the one try
	}
	if now.Before(r.connectorNextTry) {
		r.mu.Unlock()
		return
	}
	r.connectorAttempt++
	base := backoffFor(r.connectorAttempt)
	jitter := time.Duration(now.UnixNano() % int64(base/5+1)) // 0..20%
	if now.UnixNano()%2 == 0 {
		jitter = -jitter
	}
	r.connectorNextTry = now.Add(base + jitter)
	r.connectorStableSince = time.Time{}
	hook := r.connectorFn
	r.mu.Unlock()
	if hook != nil {
		hook(true)
	} else {
		s.writeRelayWant("on") // fresh generation each time
	}
}

// sentinel: single goroutine, jittered schedule (rulings §6.1).
func (s *runtimeState) directSentinel(stopCh <-chan struct{}) {
	r := s.reach()
	// First probe 20-40s after listen, off the startup peak.
	first := 20*time.Second + time.Duration(time.Now().UnixNano()%int64(20*time.Second))
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-r.wake:
			// Debounce event evaluations.
			select {
			case <-stopCh:
				return
			case <-time.After(2 * time.Second):
			}
			s.probeRound(false)
		case <-timer.C:
			s.probeRound(false)
		}
		timer.Reset(s.sentinelInterval())
	}
}

func (s *runtimeState) sentinelInterval() time.Duration {
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	elapsed := now.Sub(r.bootMono)
	verdict := r.tcpVerdict
	r.mu.Unlock()
	jitter := func(base, spread time.Duration) time.Duration {
		if spread <= 0 {
			return base
		}
		return base - spread + time.Duration(now.UnixNano()%int64(2*spread))
	}
	// Independent backoff wake: a 1m/2m retry must not wait for
	// the hourly steady-state evaluation.
	r.mu.Lock()
	nextTry := r.connectorNextTry
	want := r.form.wantConnector
	r.mu.Unlock()
	if want && !nextTry.IsZero() {
		if remain := nextTry.Sub(now); remain > 0 && remain < time.Hour {
			if remain < 5*time.Second {
				return 5 * time.Second
			}
			return remain
		}
	}
	switch {
	case elapsed < 2*time.Minute:
		return 30 * time.Second
	case elapsed < reachObserveWeakWindow:
		return time.Minute
	case verdict == verdictUnknown && elapsed < 2*time.Hour:
		return jitter(15*time.Minute, 3*time.Minute)
	default:
		return jitter(time.Hour, 10*time.Minute)
	}
}

// initReach: load persisted verdicts, derive initial form.
// Called from initConfig once runtimeDir exists.
func (s *runtimeState) initReach() {
	s.loadReach()
	r := s.reach()
	r.mu.Lock()
	// Persisted no-entry: fallback immediately (observeDone via
	// verdict), direct stays cut/frozen.
	r.mu.Unlock()
	_ = s.currentForm()
}

// confirmRecovery: user one-click switch back (per protocol).
func (s *runtimeState) confirmRecovery(proto string) {
	r := s.reach()
	r.mu.Lock()
	if proto == "tcp" || proto == "both" {
		r.frozenTCP = false
		r.pendingTCP = false
	}
	if proto == "udp" || proto == "both" {
		r.frozenUDP = false
		r.pendingUDP = false
	}
	r.coolingUntil = r.now().Add(reachRecoveryCooling)
	r.mu.Unlock()
	s.persistReach()
	s.applyForm(true)
}

// tunnelOrigin: loopback source + (CF header OR Host=argoDomain).
// Panel-only additionally fails closed structurally (see gate).
func (s *runtimeState) tunnelOrigin(req *requestHead) bool {
	if req == nil {
		return false
	}
	ip := net.ParseIP(remoteIP(req.remote))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	if req.headers["cf-ray"] != "" || req.headers["cf-connecting-ip"] != "" {
		return true
	}
	s.mu.RLock()
	domain := s.argoDomain
	s.mu.RUnlock()
	host := strings.ToLower(strings.TrimSpace(req.headers["host"]))
	if domain != "" && (host == strings.ToLower(domain) ||
		strings.HasPrefix(host, strings.ToLower(domain)+":")) {
		return true
	}
	return false
}

func isLoopbackRemote(remote string) bool {
	ip := net.ParseIP(remoteIP(remote))
	return ip != nil && ip.IsLoopback()
}

// tunnelGateAllowed decides whether a request may pass given the
// connector role. Direct (non-tunnel) requests always pass here;
// other gates apply. Panel-only/panel+hook fail closed on
// loopback regardless of headers (M-16).
func (s *runtimeState) tunnelGateAllowed(req *requestHead) bool {
	f := s.currentForm()
	if f.role == roleOff {
		return true
	}
	path := req.exactPath()
	secret := s.adminSecretPath()
	isSecret := path == secret || strings.HasPrefix(path, secret+"/")
	isHealth := path == "/health" || path == "/healthz" || path == "/ping"
	isWS := false
	for _, p := range reachWSPaths(s) {
		if path == p {
			isWS = true
		}
	}
	isSub := s.subPath != "" && equalSubPath(path, s.subPath) && reachSubEndpoint(s)
	isHook := reachWebhookActive(s) && path == reachHookPath(s)
	switch f.role {
	case rolePanelOnly, rolePanelHook:
		if !isLoopbackRemote(req.remote) {
			return true // direct visitor: ordinary rules
		}
		if isSecret || isHealth {
			return true
		}
		if f.role == rolePanelHook && isHook {
			return true
		}
		return false
	case roleNodeOnly:
		if !s.tunnelOrigin(req) {
			return true
		}
		return !isSecret
	case roleNodePanel:
		if !s.tunnelOrigin(req) {
			return true
		}
		return isSecret || isHealth || isWS || isSub || isHook
	}
	return true
}

// adminLockKey: tunnel visitors bucket by real client IP when the
// request provably came through the connector; direct requests
// never trust forwarding headers.
func (s *runtimeState) adminLockKey(req *requestHead, scope string) string {
	key := clientKeyAddr(req.remote)
	if s.tunnelOrigin(req) {
		if v := strings.TrimSpace(req.headers["cf-connecting-ip"]); v != "" &&
			net.ParseIP(v) != nil {
			key = v
		} else if xff := req.headers["x-forwarded-for"]; xff != "" {
			parts := strings.Split(xff, ",")
			last := strings.TrimSpace(parts[len(parts)-1])
			if net.ParseIP(last) != nil {
				key = last
			}
		}
	}
	return key + "|" + scope
}

// reachDiag: verdict/role/reason codes only, no IPs or hostnames.
func (s *runtimeState) reachDiag() map[string]interface{} {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return map[string]interface{}{
		"tcp": r.tcpVerdict.String(), "udp": r.udpVerdict.String(),
		"role": r.form.role.String(), "reason": r.reasonTCP,
		"evidence": r.evidenceKind,
	}
}

func reachEscape(v string) string { return html.EscapeString(v) }

var _ = filepath.Join

// reachNotifyNote: plain-ops TG line for empty/panel-only states.
// No verdict/cat vocabulary beyond what TG already carries.
func (s *runtimeState) reachNotifyNote(subscription string) string {
	f := s.currentForm()
	if (f.role == rolePanelOnly || f.role == rolePanelHook) && !f.pubWS {
		s.mu.RLock()
		domain := s.argoDomain
		s.mu.RUnlock()
		if domain != "" {
			// D6 ruling: TG carries no address at all -- neither
			// the secret-door path nor the tunnel domain (the
			// domain root is not the panel, and inventing a
			// direct address would be a fake). The entrance
			// path lives inside the gate only.
			return "面板入口隧道已通（入口路径见门内设置，TG 不带地址）；隧道节点未开启，需要时去控制台节点卡开启。"
		}
		return "面板入口隧道启动中；隧道节点未开启，需要时去控制台节点卡开启。"
	}
	if s.ingressCandidate() == "" {
		r := s.reach()
		r.mu.Lock()
		egress := r.egress
		r.mu.Unlock()
		if egress != "" {
			return "当前只有出口地址，直连节点未公布（TG 不带地址）；请开控制台一键确认填 NODE_HOST 后再刷新订阅。"
		}
		if subscription == "" {
			return "当前无可公布节点：无入网地址且隧道未开启，详情见控制台。"
		}
	}
	return ""
}
