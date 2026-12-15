package main

// Manual node form + single-connector multiplexing.
//
// User ruling (2026-12-15): no automatic reachability judgement.
// The program cannot reliably discover whether the public ingress
// works (self-dialling its own IP:port may only prove NAT hairpin),
// so there is no sentinel, no verdict, no auto-cut: all three
// nodes run and publish by default, and the operator turns off
// per node what does not work (persisted NODE_TCP/NODE_UDP/
// NODE_WS switches). The panel entrance follows the tunnel
// switch: tunnel on = panel reachable through the same connector,
// tunnel off = direct only. Explicit tunnel off / OFFLINE still
// wins over everything. Publish address is the best candidate:
// manual NODE_HOST > panel allocation > egress candidate.

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Connector restart backoff, jittered ±20% at use.
var reachConnectorBackoff = []time.Duration{
	time.Minute, 2 * time.Minute, 5 * time.Minute,
	15 * time.Minute, 30 * time.Minute, time.Hour,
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
)

// labelCN is the operator-facing role wording (门内大白话);
// String() stays the short diag code.
func (r argoRole) labelCN() string {
	switch r {
	case rolePanelOnly:
		return "面板专用隧道"
	case rolePanelHook:
		return "面板+接收面隧道"
	case roleNodePanel:
		return "节点+面板隧道"
	}
	return "隧道关"
}

func (r argoRole) String() string {
	switch r {
	case rolePanelOnly:
		return roleLabelSolo
	case rolePanelHook:
		return roleLabelCombo
	case roleNodePanel:
		return "node+panel"
	}
	return "off"
}

// --- settings parsing (illegal values never cut, never start) ---

func normNodeSwitch(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on":
		return "on"
	case "off":
		return "off"
	}
	return "auto"
}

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
		if raw, _ := buildDefaultValue(n); strings.TrimSpace(raw) != "" {
			return "default"
		}
	}
	return ""
}

// tunnelIntent is three facts, not one boolean:
// requested (tunnel wanted), explicitOff, offline
// (OFFLINE_MODE/DISABLE_ARGO: no connector, no outbound probe).
type tunnelIntent struct {
	requested   bool
	explicitOff bool
	offline     bool
	// softOff: TUNNEL_ENABLE=0 / TUNNEL_MODE=off from env/console.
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

// ingressCandidate is the address direct nodes publish, best
// candidate first: manual NODE_HOST > public/hostname allocation
// > egress IP as candidate > cached detected address. Default-three
// ruling (2026-12-15): nodes publish by default and the operator
// turns off what does not work, so an egress-only deployment
// publishes the egress address as the candidate instead of
// withholding direct nodes; the console/TG wording says it is a
// candidate that may not be the ingress address.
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
	r := s.reach()
	r.mu.Lock()
	egress := r.egress
	r.mu.Unlock()
	if egress != "" && normalizeManualNodeHost(egress) != "" {
		return egress
	}
	// Cached detected address last: it is a memo of an earlier
	// candidate, so a fresher egress/alloc/manual value must win
	// over it instead of the stale copy pinning the publish
	// address forever.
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

// egressIP feeds the exclusion set, the console one-click confirm
// and, since the default-three ruling, the publish candidate when
// nothing better exists. Never evidence. Offline: no query at
// all (DR-10).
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

// --- form derivation (pure, manual switches only) ---

type reachFormInput struct {
	nodeTCP, nodeUDP string
	nodeWS           string
	intent           tunnelIntent
	ingress          string
	certOK           bool
	directCap        bool // heying DIRECT_ENABLE / variant cap
	hy2Cap           bool
	webhook          bool
	offlineForm      bool // offline launcher form: no connector exists
}

type reachForm struct {
	runTCP, runUDP, runWS      bool
	pubTCP, pubUDP, pubWS      bool
	role                       argoRole
	wantConnector              bool
	cutTCPReason, cutUDPReason string
	comboNote                  string
}

// deriveForm: auto/on both run (auto is the default-on spelling
// kept for persisted values); only an explicit off, or a
// compiled-out capability, stops a node. Tunnel on puts the panel
// on the same connector; tunnel off means direct panel only.
func deriveForm(in reachFormInput) reachForm {
	var f reachForm
	cut := func(proto, node string) (bool, string) {
		if !in.directCap {
			return false, "direct-disabled"
		}
		if proto == "udp" && !in.hy2Cap {
			return false, "not-compiled"
		}
		if node == "off" {
			return false, "manual-off"
		}
		return true, ""
	}
	f.runTCP, f.cutTCPReason = cut("tcp", in.nodeTCP)
	f.runUDP, f.cutUDPReason = cut("udp", in.nodeUDP)
	f.pubTCP = f.runTCP && in.ingress != ""
	f.pubUDP = f.runUDP && in.ingress != "" && in.certOK

	tunnelWanted := in.intent.requested || in.nodeWS == "on"
	switch {
	case in.intent.offline || in.intent.explicitOff || in.offlineForm:
		f.role = roleOff
		if in.offlineForm && tunnelWanted {
			f.comboNote = "offline-form"
		}
	case tunnelWanted && in.nodeWS != "off":
		f.role = roleNodePanel
		f.wantConnector = true
	case tunnelWanted && in.webhook:
		f.role = rolePanelHook
		f.wantConnector = true
	case tunnelWanted:
		f.role = rolePanelOnly
		f.wantConnector = true
	default:
		f.role = roleOff
	}
	f.runWS = f.role == roleNodePanel && in.nodeWS != "off"
	f.pubWS = f.runWS
	return f
}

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

func remoteIP(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return clientKeyAddr(remote)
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

	egress   string // publish candidate when nothing better exists
	egressAt time.Time

	form                     reachForm
	formInit                 bool
	formGen                  uint64
	started                  bool // we started the connector via relay.want
	wantOffWritten           bool
	connectorAttempt         int
	connectorNextTry         time.Time
	connectorStableSince     time.Time
	engineBuilt              bool
	engineForm               reachForm // form of last successful engine build
	liveTCP, liveUDP, liveWS bool
	engineErr                string
	rebuildPending           bool

	// test seams
	nowFn              func() time.Time
	connectorFn        func(on bool)
	egressFn           func() string
	engineBuildFn      func() error
	rebuildRetryDelay  time.Duration
	rebuildMaxAttempts int
}

var reachInitMu sync.Mutex

// reach lazy-inits under its own mutex: callers may already hold
// s.mu (diagMap does), so s.mu here would self-deadlock.
func (s *runtimeState) reach() *reachState {
	reachInitMu.Lock()
	defer reachInitMu.Unlock()
	if s.reachSt == nil {
		s.reachSt = &reachState{}
	}
	return s.reachSt
}

func (r *reachState) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (s *runtimeState) currentFormInput() reachFormInput {
	in := reachFormInput{
		nodeTCP: normNodeSwitch(s.getEnv("NODE_TCP", "")),
		nodeUDP: normNodeSwitch(s.getEnv("NODE_UDP", "")),
		nodeWS:  normNodeSwitch(s.getEnv("NODE_WS", "")),
		intent:  s.tunnelIntent(),
		ingress: s.ingressCandidate(),
	}
	s.mu.RLock()
	in.certOK = s.certPin != ""
	s.mu.RUnlock()
	in.directCap = reachDirectCap(s)
	in.hy2Cap = reachHy2Cap(s)
	in.webhook = reachWebhookActive(s)
	in.offlineForm = s.offlineMode()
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
		// address that later disappears must stop being published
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

// connectorSoftOffBlocked: explicit tunnel off blocks connector
// start in every form (thin manager gate).
func (s *runtimeState) connectorSoftOffBlocked() bool {
	in := s.currentFormInput()
	if !in.intent.explicitOff || in.intent.offline {
		return false
	}
	return !deriveForm(in).wantConnector
}

// connectorInitialStart is the thin connector manager's boot
// decision, extracted so the TUNNEL_MODE=off matrix is testable.
func (s *runtimeState) connectorInitialStart() bool {
	return (s.tunnelRequested() || s.currentForm().wantConnector) &&
		!s.tunnelIntent().offline && !s.connectorSoftOffBlocked()
}

// applyForm recomputes the manual form and drives
// engine/connector/subscription. No judgement, no rate limiting:
// the operator's switch is the only input.
func (s *runtimeState) applyForm(manual bool) reachForm {
	in := s.currentFormInput()
	f := deriveForm(in)
	r := s.reach()
	r.mu.Lock()
	prev := r.form
	hadPrev := r.formInit
	changed := !hadPrev || prev != f
	if changed {
		r.form = f
		r.formInit = true
		r.formGen++
	}
	gen := r.formGen
	r.mu.Unlock()
	s.watchUDPHeartbeat()
	if !changed {
		s.syncUDPHeartbeat()
		return f
	}
	// HY2 taking the UDP port back: release the standalone
	// heartbeat socket before the engine rebuild binds it.
	if f.runUDP {
		s.stopUDPHeartbeat()
	}
	s.driveConnector(f, in)
	if !hadPrev || prev.runTCP != f.runTCP || prev.runUDP != f.runUDP || prev.runWS != f.runWS {
		s.rebuildEngineDesired(prev, gen, in)
	}
	go s.refreshSubscription()
	s.syncUDPHeartbeat()
	return f
}

func (s *runtimeState) driveConnector(f reachForm, in reachFormInput) {
	r := s.reach()
	r.mu.Lock()
	started := r.started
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
	if in.intent.offline || in.intent.explicitOff {
		// Explicit off wins: write want-off once (double insurance
		// against an old classic launcher) and mark core state.
		r.mu.Lock()
		already := r.wantOffWritten
		r.wantOffWritten = true
		wasStarted := r.started
		r.started = false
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
	r.mu.Lock()
	r.wantOffWritten = false
	r.mu.Unlock()
	if f.wantConnector {
		if in.intent.requested {
			// User-requested tunnel is owned by the
			// launcher/thin manager; don't rewrite relay.want.
			return
		}
		// NODE_WS=on asked for the tunnel: start it ourselves.
		r.mu.Lock()
		already := r.started
		if !already {
			r.started = true
			r.connectorNextTry = r.now().Add(backoffFor(r.connectorAttempt))
		}
		r.mu.Unlock()
		if !already {
			drive(true)
		}
		return
	}
	if started {
		r.mu.Lock()
		r.started = false
		r.mu.Unlock()
		drive(false)
	}
}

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
// actually runs when there is one, and re-drive connector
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
		build := buildFn
		if build == nil {
			build = s.startEmbeddedEngine
		}
		err := build()
		r.mu.Lock()
		superseded := r.formGen != genAtBuild
		r.mu.Unlock()
		if err == nil {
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
		s.driveConnector(rollback, s.currentFormInput())
		if err2 := build(); err2 != nil {
			debugf("engine rollback rebuild failed: %v", err2)
			r.mu.Lock()
			r.engineErr = "rollback-failed"
			r.liveTCP, r.liveUDP, r.liveWS = false, false, false
			r.mu.Unlock()
		} else {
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

// --- connector watchdog ---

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
	if in.intent.explicitOff {
		return // explicit off: watchdog never re-asserts on
	}
	r.mu.Lock()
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

// connectorLoop: the only periodic reach work left -- connector
// watchdog plus an hourly egress-candidate refresh when no better
// publish address exists. No probing of our own ingress, ever.
func (s *runtimeState) connectorLoop(stopCh <-chan struct{}) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
		}
		s.connectorWatchdog()
		if s.tunnelIntent().offline {
			continue
		}
		r := s.reach()
		r.mu.Lock()
		stale := r.egress == "" || r.now().Sub(r.egressAt) > time.Hour
		r.mu.Unlock()
		if stale && s.manualNodeHost() == "" {
			if class, _ := s.allocInfo(); class != allocPublic && class != allocHostname {
				eg := ""
				if r.egressFn != nil {
					eg = r.egressFn()
				} else {
					eg = s.egressIP()
				}
				r.mu.Lock()
				if eg != "" {
					r.egress = eg
				}
				r.egressAt = r.now()
				r.mu.Unlock()
				if eg != "" {
					go s.refreshSubscription()
				}
			}
		}
	}
}

// initReach derives the initial manual form.
func (s *runtimeState) initReach() {
	_ = s.currentForm()
}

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

// isCoverPath reports whether path is part of the public game
// face: pages, assets, status/score APIs, media, spectate and the
// ordinary /admin door. The secret console, subscription, relay
// /ws and hook are gated separately by the caller.
func isCoverPath(path string) bool {
	switch path {
	case "/", "/leaderboard", "/about", "/media", "/spectate",
		"/api/status", "/api/rooms", "/api/leaderboard",
		"/api/assets", "/api/score", "/api/spectate",
		"/api/presence", "/favicon.ico", "/robots.txt", "/gallery",
		"/admin":
		return true
	}
	return strings.HasPrefix(path, "/assets/") ||
		strings.HasPrefix(path, "/gallery/") ||
		strings.HasPrefix(path, "/media/") ||
		strings.HasPrefix(path, "/admin/")
}

// tunnelGateAllowed decides whether a request may pass given the
// connector role. Direct (non-tunnel) requests always pass here;
// other gates apply. Panel-only/panel+hook fail closed on
// loopback regardless of headers (M-16). Node+panel serves the
// whole public face through the tunnel domain too -- the game,
// media and spectate are the site the domain names -- so only
// non-cover, non-operator paths stay closed there.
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
	case roleNodePanel:
		if !s.tunnelOrigin(req) {
			return true
		}
		return isSecret || isHealth || isWS || isSub || isHook ||
			isCoverPath(path)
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

// clientRateKey buckets per-client limits (score, media image):
// tunnel visitors by their CF-Connecting-IP, everyone else by
// peer address. Without this every tunnel visitor shares the
// connector's loopback bucket and one player rate-limits all.
func (s *runtimeState) clientRateKey(req *requestHead) string {
	if s.tunnelOrigin(req) {
		if v := strings.TrimSpace(req.headers["cf-connecting-ip"]); v != "" &&
			net.ParseIP(v) != nil {
			return v
		}
	}
	return clientKeyAddr(req.remote)
}

// reachDiag: form codes only, no IPs or hostnames.
func (s *runtimeState) reachDiag() map[string]interface{} {
	f := s.currentForm()
	return map[string]interface{}{
		"role": f.role.String(),
		"tcp":  f.runTCP, "udp": f.runUDP, "ws": f.runWS,
	}
}

type telegramEntrySet struct {
	directEntry, directPanel, directSub string
	tunnelEntry, tunnelPanel, tunnelSub string
}

// tunnelLiveNow is the connector fact TG/panel entrances gate on:
// confirmed up, not disabled, no hard link failure. A residual
// domain with a dead connector is not an entrance.
func (s *runtimeState) tunnelLiveNow() bool {
	s.mu.RLock()
	up, disabled, domain := s.tunnelUp, s.disableArgo, s.argoDomain
	s.mu.RUnlock()
	return up && !disabled && domain != "" && !hardLinkFailure(s.linkFailure())
}

// telegramEntries builds both entrances for the operator card,
// gated on the same publishable facts as the console copy row:
//   - address is ingressCandidate() only (manual > allocation >
//     best candidate), never a stale cached serverIP first;
//   - subscription entrances exist only where a subscription
//     endpoint is actually served (heying account mode has none)
//     and the corresponding nodes are publishable (engine
//     actuals, not desired form);
//   - tunnel entrances exist only while the connector is live;
//     panel-only still gets its panel entrance, never a tunnel
//     subscription.
func (s *runtimeState) telegramEntries() telegramEntrySet {
	var e telegramEntrySet
	s.mu.RLock()
	port := s.port
	subPath := strings.TrimLeft(s.subPath, "/")
	domain := s.argoDomain
	s.mu.RUnlock()
	host := s.ingressCandidate()
	if mp := s.manualNodePort(); mp > 0 {
		port = mp
	}
	tokenQ := ""
	if token := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); token != "" {
		tokenQ = "?token=" + url.QueryEscape(token)
	}
	secretPath := s.adminSecretPath()
	pubTCP, pubUDP, pubWS := s.reachPublishable()
	if host != "" && port >= 1 && port <= 65535 {
		h := strings.Trim(host, "[]")
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		e.directEntry = h + ":" + strconv.Itoa(port)
		base := "http://" + e.directEntry
		if secretPath != "" {
			e.directPanel = base + secretPath
		}
		if reachSubEndpoint(s) && (pubTCP || pubUDP) {
			e.directSub = base
			if subPath != "" {
				e.directSub += "/" + subPath
			}
			e.directSub += tokenQ
		}
	}
	f := s.currentForm()
	if f.role != roleOff && s.tunnelLiveNow() {
		e.tunnelEntry = domain
		base := "https://" + domain
		if secretPath != "" {
			e.tunnelPanel = base + secretPath
		}
		if reachSubEndpoint(s) && pubWS {
			e.tunnelSub = base
			if subPath != "" {
				e.tunnelSub += "/" + subPath
			}
			e.tunnelSub += tokenQ
		}
	}
	return e
}

// reachNotifyNote: plain-ops TG line for panel-only / candidate
// states, consistent with the entrances the card actually lists.
func (s *runtimeState) reachNotifyNote(subscription string) string {
	f := s.currentForm()
	if (f.role == rolePanelOnly || f.role == rolePanelHook) && !f.pubWS {
		s.mu.RLock()
		domain := s.argoDomain
		s.mu.RUnlock()
		if domain != "" && s.tunnelLiveNow() {
			return "面板专用隧道已通（面板入口见上方隧道入口）；隧道节点未开启，需要时去控制台节点行开启。"
		}
		return "面板专用隧道启动中，通了会带面板入口；隧道节点未开启，需要时去控制台节点行开启。"
	}
	if s.ingressCandidate() == "" && subscription == "" {
		return "当前无可公布节点：暂无可用地址且隧道未开启，详情见控制台。"
	}
	r := s.reach()
	r.mu.Lock()
	egress := r.egress
	r.mu.Unlock()
	if egress != "" && s.manualNodeHost() == "" && s.ingressCandidate() == egress {
		return "直连公布地址暂用出口地址作候选，入出地址不同时可能不通；不通的节点可逐个关。"
	}
	return ""
}
