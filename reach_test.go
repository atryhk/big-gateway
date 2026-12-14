package main

import (
	"encoding/base64"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// DR-04/§0.1: strong allocation + self-fail forever never judges dead.
func TestReachDR04StrongAllocNeverNoEntry(t *testing.T) {
	ev := verdictEvidence{allocClass: allocPublic, portAllocated: true,
		observeElapsed: 24 * time.Hour, zeroExternal: true,
		selfFailCount: 100, selfFailSpan: 24 * time.Hour}
	if ok, _ := canJudgeNoEntryTCP(ev); ok {
		t.Fatal("strong allocation judged no-entry")
	}
}

// DR-01/02: no alloc / private-only, observe full, zero external.
func TestReachDR01NoAllocJudgesAfterObserve(t *testing.T) {
	base := verdictEvidence{allocClass: allocNone, zeroExternal: true,
		noCandidate: true, observeElapsed: reachObserveWindow - time.Minute}
	if ok, _ := canJudgeNoEntryTCP(base); ok {
		t.Fatal("judged before observation window")
	}
	base.observeElapsed = reachObserveWindow
	ok, reason := canJudgeNoEntryTCP(base)
	if !ok || reason != "no-alloc" {
		t.Fatalf("want no-alloc judgement, got %v %q", ok, reason)
	}
	base.allocClass = allocPrivateOnly
	ok, reason = canJudgeNoEntryTCP(base)
	if !ok || reason != "private-only" {
		t.Fatalf("want private-only, got %v %q", ok, reason)
	}
	// Manual host blocks; cooling blocks; realStand blocks.
	base.manualHost = true
	if ok, _ := canJudgeNoEntryTCP(base); ok {
		t.Fatal("manual host must block judgement")
	}
}

// Weak allocation: 20m + 5 fails / 10m span, boundary exact.
func TestReachWeakAllocBoundary(t *testing.T) {
	ev := verdictEvidence{allocClass: allocPublic, portAllocated: false,
		zeroExternal: true, observeElapsed: reachObserveWeakWindow - time.Minute,
		selfFailCount: reachSelfFailWeakMin, selfFailSpan: reachSelfFailWeakSpan}
	if ok, _ := canJudgeNoEntryTCP(ev); ok {
		t.Fatal("weak alloc judged at 19m")
	}
	ev.observeElapsed = reachObserveWeakWindow
	ev.selfFailCount = reachSelfFailWeakMin - 1
	if ok, _ := canJudgeNoEntryTCP(ev); ok {
		t.Fatal("weak alloc judged with too few fails")
	}
	ev.selfFailCount = reachSelfFailWeakMin
	if ok, reason := canJudgeNoEntryTCP(ev); !ok || reason != "weak-alloc-self-fail" {
		t.Fatalf("weak alloc boundary: %v %q", ok, reason)
	}
}

// DR-06 revised: TCP proven/unknown-with-alloc, UDP silence never cuts HY2.
func TestReachDR06UDPAsymmetry(t *testing.T) {
	ev := verdictEvidence{allocClass: allocNone, zeroExternal: true,
		noCandidate: true, observeElapsed: time.Hour}
	if canJudgeNoEntryUDP(ev, verdictProven, false) {
		t.Fatal("UDP judged while TCP proven")
	}
	if canJudgeNoEntryUDP(ev, verdictUnknown, false) {
		t.Fatal("UDP judged while TCP unknown")
	}
	if !canJudgeNoEntryUDP(ev, verdictNoEntry, false) {
		t.Fatal("UDP should follow overall no-entry")
	}
	if canJudgeNoEntryUDP(ev, verdictNoEntry, true) {
		t.Fatal("fresh UDP weak evidence must block judgement")
	}
}

// UDP double-packet gate boundaries.
func TestReachUDPWeakGate(t *testing.T) {
	t0 := time.Unix(1000, 0)
	if udpWeakGate(t0, t0.Add(500*time.Millisecond), time.Time{}) {
		t.Fatal("gap <1s must not prove")
	}
	if !udpWeakGate(t0, t0.Add(2*time.Second), time.Time{}) {
		t.Fatal("double packet >=1s should prove")
	}
	if udpWeakGate(t0, t0.Add(11*time.Minute), time.Time{}) {
		t.Fatal("outside window must not prove")
	}
	if !udpWeakGate(t0, t0.Add(30*time.Second), t0.Add(10*time.Second)) {
		t.Fatal("reply follow-up should prove")
	}
}

// Evidence qualification: exclusion set.
func TestReachExternalSourceExclusions(t *testing.T) {
	self := map[string]bool{"203.0.113.10": true, "203.0.113.99": true}
	for _, ip := range []string{"127.0.0.1", "::1", "192.168.1.5", "10.0.0.5",
		"172.16.0.5", "100.64.1.5", "169.254.1.1", "203.0.113.10", "203.0.113.99", "bogus"} {
		if isExternalSource(ip, self) {
			t.Errorf("%s must not count as external", ip)
		}
	}
	if !isExternalSource("198.51.100.7", self) {
		t.Error("real external must count")
	}
}

// Form table: rulings §2.2 twelve cells + corrections (subset pinned).
func TestReachFormTable(t *testing.T) {
	base := reachFormInput{directMode: "auto", panelMode: "auto",
		nodeTCP: "auto", nodeUDP: "auto", nodeWS: "auto",
		ingress: "203.0.113.10", certOK: true, directCap: true, hy2Cap: true,
		observeDone: true}
	// unknown + auto: three nodes + panel-only
	f := deriveForm(base)
	if !f.runTCP || !f.runUDP || f.role != rolePanelOnly || f.pubWS {
		t.Fatalf("unknown auto: %+v", f)
	}
	// proven: no fallback
	in := base
	in.tcpVerdict = verdictProven
	if f := deriveForm(in); f.role != roleOff || f.wantConnector {
		t.Fatalf("proven auto must not start connector: %+v", f)
	}
	// decayed unknown: no fallback
	in = base
	in.decayedUnknown = true
	if f := deriveForm(in); f.wantConnector {
		t.Fatalf("decayed unknown started fallback: %+v", f)
	}
	// no-entry: cut direct, panel-only, no VMess steal
	in = base
	in.tcpVerdict, in.udpVerdict = verdictNoEntry, verdictNoEntry
	in.frozenTCP, in.frozenUDP = true, true
	f = deriveForm(in)
	if f.runTCP || f.runUDP || f.pubTCP || f.role != rolePanelOnly || f.pubWS {
		t.Fatalf("no-entry auto: %+v", f)
	}
	// node WS on in no-entry: node+panel
	in.nodeWS = "on"
	if f := deriveForm(in); f.role != roleNodePanel || !f.pubWS {
		t.Fatalf("no-entry ws on: %+v", f)
	}
	// explicit off beats everything
	in = base
	in.intent = tunnelIntent{explicitOff: true, softOff: true}
	in.panelMode = "relay"
	if f := deriveForm(in); f.wantConnector || f.role != roleOff {
		t.Fatalf("explicit off started connector: %+v", f)
	}
	// console panel relay overrides soft off, panel-only only
	in.panelModeConsole = true
	in.nodeWS = "on"
	if f := deriveForm(in); f.role != rolePanelOnly || f.pubWS {
		t.Fatalf("console cf override: %+v", f)
	}
	// offline beats console cf
	in.intent = tunnelIntent{explicitOff: true, offline: true}
	if f := deriveForm(in); f.wantConnector {
		t.Fatalf("offline started connector: %+v", f)
	}
	// tunnel requested + panel direct = node-only
	in = base
	in.intent = tunnelIntent{requested: true}
	in.panelMode = "direct"
	if f := deriveForm(in); f.role != roleNodeOnly || !f.pubWS {
		t.Fatalf("node-only: %+v", f)
	}
	// tunnel requested + ws off = panel-only
	in.panelMode = "auto"
	in.nodeWS = "off"
	if f := deriveForm(in); f.role != rolePanelOnly || f.pubWS || f.runWS {
		t.Fatalf("ws off panel: %+v", f)
	}
	// direct relay + panel direct: nothing, honestly
	in = base
	in.directMode = "relay"
	in.panelMode = "direct"
	if f := deriveForm(in); f.runTCP || f.wantConnector {
		t.Fatalf("relay+direct: %+v", f)
	}
	// node on escapes relay/no-public-port
	in.nodeTCP = "on"
	in.noPublicPort = true
	in.directMode = "auto"
	in.directModeSet = false
	if f := deriveForm(in); !f.runTCP || f.runUDP {
		t.Fatalf("node escape: %+v", f)
	}
	// illegal modes normalised upstream never relay
	if m, _ := normDirectMode("relai"); m != "auto" {
		t.Fatalf("illegal direct mode = %q", m)
	}
	if m, _ := normPanelMode("cf"); m != "relay" {
		t.Fatalf("cf alias = %q", m)
	}
	// webhook + panel fallback = panel+hook, no node steal
	in = base
	in.webhook = true
	if f := deriveForm(in); f.role != rolePanelHook || f.pubWS {
		t.Fatalf("panel+hook: %+v", f)
	}
	// <96MB unknown auto: no fallback; no-entry: fallback
	in = base
	in.lowMemBelowFloor = true
	if f := deriveForm(in); f.wantConnector {
		t.Fatalf("below floor unknown started: %+v", f)
	}
	in.tcpVerdict = verdictNoEntry
	in.frozenTCP = true
	if f := deriveForm(in); !f.wantConnector {
		t.Fatalf("below floor no-entry must try: %+v", f)
	}
	// egress-only: ingress empty => run, don't publish
	in = base
	in.ingress = ""
	if f := deriveForm(in); !f.runTCP || f.pubTCP || f.pubUDP {
		t.Fatalf("egress only: %+v", f)
	}
	// direct cap off (heying): never resurrect
	in = base
	in.directCap = false
	in.nodeTCP = "on"
	in.directMode = "direct"
	if f := deriveForm(in); f.runTCP {
		t.Fatalf("direct cap resurrected: %+v", f)
	}
}

// Subscription publication follows form (sim harness).
func TestReachSubscriptionFollowsForm(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0"})
	lines := simDecode(t, s)
	if len(lines) != 2 {
		t.Fatalf("explicit off direct nodes: %d %v", len(lines), lines)
	}
	// Cut both via NODE switches: empty subscription, honest.
	s2 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"NODE_TCP": "off", "NODE_UDP": "off"})
	enc := s2.refreshSubscription()
	raw, _ := base64.StdEncoding.DecodeString(enc)
	if strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("empty form published %q", raw)
	}
	// NO_PUBLIC_PORT = relay: direct cut even though ingress exists.
	s3 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0", "NO_PUBLIC_PORT": "1"})
	enc = s3.refreshSubscription()
	raw, _ = base64.StdEncoding.DecodeString(enc)
	if strings.Contains(string(raw), "vless://") || strings.Contains(string(raw), "hysteria2://") {
		t.Fatalf("NO_PUBLIC_PORT still publishes direct: %q", raw)
	}
	// Egress-only: no allocation, no manual => no direct publish.
	s4 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"SERVER_IP": "", "SERVER_PORT": ""})
	s4.serverIP = ""
	enc = s4.refreshSubscription()
	raw, _ = base64.StdEncoding.DecodeString(enc)
	if strings.Contains(string(raw), "203.0.113") {
		t.Fatalf("egress/serverIP leaked: %q", raw)
	}
}

// Panel-only gate: loopback structural fail-closed; direct passes.
func TestReachPanelOnlyGate(t *testing.T) {
	s := adminTestState(t)
	s.subPath = "subpath"
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.mu.Unlock()
	mk := func(path, remote string, headers map[string]string) *requestHead {
		return &requestHead{method: "GET", path: path, rawPath: path,
			remote: remote, headers: headers}
	}
	secret := s.adminSecretPath()
	for _, path := range []string{"/", "/admin", "/ws", "/subpath", "/api/status", "/nope"} {
		if s.tunnelGateAllowed(mk(path, "127.0.0.1:1", map[string]string{})) {
			t.Errorf("panel-only loopback allowed %s", path)
		}
	}
	for _, path := range []string{secret, secret + "/login", "/health"} {
		if !s.tunnelGateAllowed(mk(path, "127.0.0.1:1", map[string]string{})) {
			t.Errorf("panel-only loopback denied %s", path)
		}
	}
	// Direct external visitor unaffected (ordinary rules elsewhere).
	if !s.tunnelGateAllowed(mk("/", "198.51.100.7:1", map[string]string{})) {
		t.Error("direct visitor gated")
	}
	// Forged CF headers from direct source: not tunnel origin.
	if s.tunnelOrigin(mk("/", "198.51.100.7:1",
		map[string]string{"cf-ray": "x", "cf-connecting-ip": "1.2.3.4"})) {
		t.Error("forged CF header counted as tunnel origin")
	}
	// Lock key: tunnel origin uses CF-Connecting-IP, direct doesn't.
	req := mk(secret+"/login", "127.0.0.1:1",
		map[string]string{"cf-ray": "x", "cf-connecting-ip": "198.51.100.9"})
	if got := s.adminLockKey(req, "secret"); got != "198.51.100.9|secret" {
		t.Errorf("lock key = %q", got)
	}
	req2 := mk(secret+"/login", "198.51.100.7:1",
		map[string]string{"cf-connecting-ip": "10.0.0.1"})
	if got := s.adminLockKey(req2, "secret"); strings.HasPrefix(got, "10.") {
		t.Errorf("direct lock key trusted header: %q", got)
	}
}

// Connector counting seam: explicit off never starts; panel-only once.
func TestReachConnectorCounting(t *testing.T) {
	s := adminTestState(t)
	r := s.reach()
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	for _, k := range []string{"TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_DOMAIN",
		"TUNNEL_TOKEN", "ARGO_AUTH", "DISABLE_ARGO", "PANEL_MODE",
		"DIRECT_MODE", "NODE_WS", "NO_PUBLIC_PORT", "TUNNEL_MODE"} {
		t.Setenv(k, "")
	}
	// explicit off via env
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("OFFLINE_MODE", "")
	s.applyForm(true)
	if starts != 0 {
		t.Fatalf("explicit off started connector %d times", starts)
	}
	// unrequested + observe done unknown => panel-only once
	t.Setenv("TUNNEL_ENABLE", "")
	r.mu.Lock()
	r.bootMono = time.Now().Add(-time.Hour)
	r.listenAt = r.bootMono
	r.observeLastTick = r.bootMono
	r.fallbackDue = time.Now().Add(-time.Minute)
	r.mu.Unlock()
	s.applyForm(true)
	s.applyForm(true)
	if starts != 1 {
		t.Fatalf("panel fallback starts = %d, want 1", starts)
	}
	if f := s.currentForm(); f.role != rolePanelOnly || f.pubWS {
		t.Fatalf("form after fallback: %+v", f)
	}
}

// Persistence fingerprint void + corrupt fail-open.
func TestReachPersistenceFingerprint(t *testing.T) {
	t.Setenv("CHANNEL_MODE", "single")
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0", "CHANNEL_MODE": "single", "SUB_MODE": "account"})
	r := s.reach()
	r.mu.Lock()
	r.tcpVerdict = verdictNoEntry
	r.frozenTCP = true
	r.judgedAt = time.Now()
	r.mu.Unlock()
	s.persistReach()
	// Same fingerprint: reload into fresh state.
	s2 := &runtimeState{envOverrides: map[string]string{},
		baseDir: s.baseDir, runtimeDir: s.runtimeDir, port: s.port,
		portAllocated: s.portAllocated}
	s2.loadReach()
	if s2.reach().tcpVerdict != verdictNoEntry {
		t.Fatal("persisted no-entry not restored")
	}
	// Fingerprint change (manual host appears): void.
	t.Setenv("NODE_HOST", "198.51.100.20")
	s3 := &runtimeState{envOverrides: map[string]string{},
		baseDir: s.baseDir, runtimeDir: s.runtimeDir, port: s.port,
		portAllocated: s.portAllocated}
	s3.loadReach()
	if s3.reach().tcpVerdict == verdictNoEntry {
		t.Fatal("stale fingerprint restored no-entry")
	}
	t.Setenv("NODE_HOST", "")
	// Corrupt file: fail-open unknown, no crash.
	_ = os.WriteFile(s.statePath("reach.dat"), []byte("garbage"), 0600)
	s4 := &runtimeState{envOverrides: map[string]string{},
		baseDir: s.baseDir, runtimeDir: s.runtimeDir, port: s.port}
	s4.loadReach()
	if s4.reach().tcpVerdict != verdictUnknown {
		t.Fatal("corrupt state not fail-open")
	}
	if st, err := os.Stat(filepath.Join(s.runtimeDir, ".c6")); err == nil {
		if st.Mode().Perm()&0077 != 0 {
			t.Fatalf("reach state perms %v", st.Mode())
		}
	}
}

// External evidence intake + recovery freeze.
func TestReachEvidenceAndRecovery(t *testing.T) {
	s := adminTestState(t)
	s.port = 10385
	r := s.reach()
	r.mu.Lock()
	r.tcpVerdict = verdictNoEntry
	r.frozenTCP = true
	r.form = deriveForm(reachFormInput{tcpVerdict: verdictNoEntry,
		frozenTCP: true, directCap: true, hy2Cap: true, ingress: "203.0.113.10"})
	r.formInit = true
	r.mu.Unlock()
	// Loopback never proves.
	s.noteExternalTCP("127.0.0.1:9")
	if s.reach().tcpVerdict == verdictProven {
		t.Fatal("loopback proved direct")
	}
	s.noteExternalTCP("198.51.100.7:9")
	r.mu.Lock()
	pending, frozen := r.pendingTCP, r.frozenTCP
	r.mu.Unlock()
	if !pending || !frozen {
		t.Fatalf("recovery pending/frozen = %v/%v", pending, frozen)
	}
	if f := s.currentForm(); f.runTCP {
		t.Fatal("form auto-switched on recovery evidence")
	}
	s.confirmRecovery("tcp")
	if f := s.currentForm(); reachDirectCap(s) && !f.runTCP {
		t.Fatal("confirm did not restore TCP")
	}
}

// UDP weak evidence via handler classification path.
func TestReachUDPWeakEvidence(t *testing.T) {
	s := adminTestState(t)
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 9}
	pkt := buildUDPGameRequest(udpGamePing, 1, []byte("12345678"), udpGameMinRequest)
	_ = s.handleUDPGamePacket(pkt, addr)
	if s.reach().udpVerdict == verdictProven {
		t.Fatal("single DLG1 proved UDP")
	}
	// Second packet after gap (fake clock via state manipulation).
	r := s.reach()
	r.mu.Lock()
	r.udpWeakFirst = time.Now().Add(-2 * time.Second)
	r.mu.Unlock()
	_ = s.handleUDPGamePacket(pkt, addr)
	if s.reach().udpVerdict != verdictProven {
		t.Fatal("double DLG1 did not prove UDP")
	}
}

// Console: secret door has cards/cat-mouse, ordinary + unauth don't.
func TestReachConsoleIsolation(t *testing.T) {
	s := adminTestState(t)
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	wants := []string{"鼠洞", "重新检测", "邻居鼠 100 轮已收官", "末日鼠 107 有效轮已收官（111 台账行，6 缺陷已修复·本地未推）", "面板入口档位"}
	if reachDirectCap(s) {
		wants = append(wants, "入口判定", "大门")
	} else {
		wants = append(wants, "入口诊断")
	}
	for _, want := range wants {
		if !strings.Contains(resp, want) {
			t.Errorf("secret console missing %q", want)
		}
	}
	for _, want := range []string{"点开显示", "secretval", "自动", "复制"} {
		if !strings.Contains(resp, want) {
			t.Errorf("secret console missing reveal/copy %q", want)
		}
	}
	if strings.Contains(resp, "末日鼠鏖战中") || strings.Contains(resp, "src=\"http") {
		t.Error("stale record or external resource in console")
	}
	respAdmin := driftRespond(t, s, "GET", "/admin", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, banned := range []string{"入口判定", "大门", "鼠洞", "邻居鼠", "DIRECT_MODE"} {
		if strings.Contains(respAdmin, banned) {
			t.Errorf("/admin leaks %q", banned)
		}
	}
	resp404 := driftRespond(t, s, "GET", secret, "192.0.2.41:1", nil, "")
	for _, banned := range []string{"入口判定", "大门", "鼠洞", "邻居鼠", "哨兵"} {
		if strings.Contains(resp404, banned) {
			t.Errorf("unauth 404 leaks %q", banned)
		}
	}
	// Node action via POST + CSRF.
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=tcp&value=off")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("node action = %q", statusLine(resp))
	}
	if got := s.getEnv("NODE_TCP", ""); got != "off" {
		t.Fatalf("NODE_TCP = %q", got)
	}
	// Without CSRF rejected.
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "action=node&proto=tcp&value=on")
	if !strings.Contains(statusLine(resp), " 403 ") {
		t.Fatalf("reach without csrf = %q", statusLine(resp))
	}
	_ = url.Values{}
}

// Backoff sequence + hard failure classification.
func TestReachBackoff(t *testing.T) {
	want := []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute,
		15 * time.Minute, 30 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		if got := backoffFor(i); got != w {
			t.Errorf("backoff %d = %v want %v", i, got, w)
		}
	}
	if !hardConnectorFailure("arch") || hardConnectorFailure("download") {
		t.Error("hard failure classification wrong")
	}
}

// ---- fix-round regression tests (P0 甲-辛 negative evidence) ----

// setReachEnv writes envOverrides under s.mu, the same lock
// readEnv holds while reading the map. Direct test writes raced
// applyForm's refresh goroutine into concurrent-map panics
// (heying TestReach flake); every test write goes through here.
func setReachEnv(s *runtimeState, key, value string) {
	s.mu.Lock()
	if s.envOverrides == nil {
		s.envOverrides = map[string]string{}
	}
	if value == "" {
		delete(s.envOverrides, key)
	} else {
		s.envOverrides[key] = value
	}
	s.mu.Unlock()
}

func reachTestState(t *testing.T) *runtimeState {
	t.Helper()
	for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"ARGO_DOMAIN", "TUNNEL_TOKEN", "ARGO_AUTH", "DISABLE_ARGO",
		"OFFLINE_MODE", "PANEL_MODE", "DIRECT_MODE", "NODE_TCP", "NODE_UDP",
		"NODE_WS", "NODE_HOST", "NODE_PORT", "NO_PUBLIC_PORT", "TUNNEL_MODE",
		"LINK_FAIL", "SERVER_IP", "SERVER_PORT"} {
		t.Setenv(k, "")
	}
	t.Setenv("DIRECT_ENABLE", "1")
	s := adminTestState(t)
	s.port = 10385
	s.hy2Port = 10385
	s.realityPort = 10385
	s.serverIP = "203.0.113.10"
	return s
}

// P0-甲: equivalent clock -- carry grows by real unknown time only.
func TestReachCarryEquivalentClock(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	r.mu.Lock()
	r.bootMono, r.listenAt, r.observeLastTick = t0, t0, t0
	r.mu.Unlock()
	// One round a minute: old logic judged dead at ~4 real minutes.
	for m := 1; m <= 9; m++ {
		now = t0.Add(time.Duration(m) * time.Minute)
		s.evaluateVerdicts(allocNone, true)
		if r.tcpVerdict == verdictNoEntry {
			t.Fatalf("judged no-entry at real %dm (carry inflated)", m)
		}
	}
	now = t0.Add(9*time.Minute + 59*time.Second)
	s.evaluateVerdicts(allocNone, true)
	if r.tcpVerdict == verdictNoEntry {
		t.Fatal("judged at 9:59")
	}
	if got := r.observeCarry; got != 9*time.Minute+59*time.Second {
		t.Fatalf("carry = %v, want real elapsed", got)
	}
	now = t0.Add(10 * time.Minute)
	s.evaluateVerdicts(allocNone, true)
	if r.tcpVerdict != verdictNoEntry {
		t.Fatal("not judged at real 10:00")
	}
	// Clock rollback produces no negative/instant carry.
	s2 := reachTestState(t)
	r2 := s2.reach()
	now2 := t0
	r2.nowFn = func() time.Time { return now2 }
	r2.mu.Lock()
	r2.bootMono, r2.observeLastTick = t0, t0
	r2.mu.Unlock()
	now2 = t0.Add(-time.Hour)
	s2.evaluateVerdicts(allocNone, true)
	if r2.observeCarry != 0 || r2.tcpVerdict == verdictNoEntry {
		t.Fatalf("rollback carry=%v verdict=%v", r2.observeCarry, r2.tcpVerdict)
	}
	// Weak allocation: real 20m, not ~10m.
	s3 := reachTestState(t)
	r3 := s3.reach()
	now3 := t0
	r3.nowFn = func() time.Time { return now3 }
	r3.mu.Lock()
	r3.bootMono, r3.observeLastTick = t0, t0
	r3.selfFailTCP = reachSelfFailWeakMin
	r3.selfFailTCPFirst = t0
	r3.mu.Unlock()
	for m := 1; m <= 19; m++ {
		now3 = t0.Add(time.Duration(m) * time.Minute)
		s3.evaluateVerdicts(allocPublic, false)
		if r3.tcpVerdict == verdictNoEntry {
			t.Fatalf("weak alloc judged at real %dm", m)
		}
	}
	now3 = t0.Add(reachObserveWeakWindow)
	s3.evaluateVerdicts(allocPublic, false)
	if r3.tcpVerdict != verdictNoEntry {
		t.Fatal("weak alloc not judged at real 20m")
	}
}

// Boundary pairs: fails 2v3, span 4:59/5:00, observe 9:59/10:00,
// weak span 9:59/10:00, manual port is not strong allocation.
func TestReachBoundaryPairs(t *testing.T) {
	base := verdictEvidence{allocClass: allocNone, zeroExternal: true,
		observeElapsed: reachObserveWindow,
		selfFailCount:  reachSelfFailMin, selfFailSpan: reachSelfFailSpan}
	if ok, _ := canJudgeNoEntryTCP(base); !ok {
		t.Fatal("exact boundary must judge")
	}
	for name, mut := range map[string]func(*verdictEvidence){
		"fails-1":   func(e *verdictEvidence) { e.selfFailCount-- },
		"span-1s":   func(e *verdictEvidence) { e.selfFailSpan -= time.Second },
		"observe-1": func(e *verdictEvidence) { e.observeElapsed -= time.Second },
	} {
		ev := base
		mut(&ev)
		if ok, _ := canJudgeNoEntryTCP(ev); ok {
			t.Errorf("%s judged below boundary", name)
		}
	}
	weak := verdictEvidence{allocClass: allocPublic, zeroExternal: true,
		observeElapsed: reachObserveWeakWindow,
		selfFailCount:  reachSelfFailWeakMin, selfFailSpan: reachSelfFailWeakSpan - time.Second}
	if ok, _ := canJudgeNoEntryTCP(weak); ok {
		t.Fatal("weak span 9:59 judged")
	}
	weak.selfFailSpan = reachSelfFailWeakSpan
	if ok, _ := canJudgeNoEntryTCP(weak); !ok {
		t.Fatal("weak span 10:00 must judge")
	}
	// Manual NODE_PORT alone: weak, never strong.
	ev := verdictEvidence{allocClass: allocPublic, manualPort: true,
		zeroExternal: true, observeElapsed: time.Hour,
		selfFailCount: 100, selfFailSpan: time.Hour}
	if strongAlloc(ev) {
		t.Fatal("manual port made strongAlloc")
	}
	if ok, _ := canJudgeNoEntryTCP(ev); !ok {
		t.Fatal("manual-port weak alloc must be judgeable")
	}
}

// P0-丁: TTL anchors on judgement time; frozen dies with verdict.
func TestReachPersistenceExpiry(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "account", "DIRECT_ENABLE": "1"})
	r := s.reach()
	set := func(judged time.Time) {
		r.mu.Lock()
		r.tcpVerdict, r.udpVerdict = verdictNoEntry, verdictNoEntry
		r.frozenTCP, r.frozenUDP = true, true
		r.judgedAt = judged
		r.lastTCPExternal = time.Time{}
		r.pendingSince = time.Time{}
		r.mu.Unlock()
		s.persistReach()
	}
	load := func() *reachState {
		s2 := &runtimeState{envOverrides: map[string]string{},
			baseDir: s.baseDir, runtimeDir: s.runtimeDir, port: s.port,
			portAllocated: s.portAllocated}
		s2.loadReach()
		return s2.reach()
	}
	set(time.Now().Add(-6*24*time.Hour - 23*time.Hour))
	if got := load(); got.tcpVerdict != verdictNoEntry || !got.frozenTCP {
		t.Fatalf("6d23h must restore, got %v frozen=%v", got.tcpVerdict, got.frozenTCP)
	}
	set(time.Now().Add(-7*24*time.Hour - time.Hour))
	if got := load(); got.tcpVerdict == verdictNoEntry || got.frozenTCP {
		t.Fatalf("7d1h must expire, got %v frozen=%v", got.tcpVerdict, got.frozenTCP)
	}
	// Legacy zero timestamps: void, never eternal.
	set(time.Time{})
	if got := load(); got.tcpVerdict == verdictNoEntry || got.frozenTCP {
		t.Fatal("zero-timestamp no-entry restored (TTL bypass)")
	}
	// Future judgement: fail-open.
	set(time.Now().Add(24 * time.Hour))
	if got := load(); got.tcpVerdict == verdictNoEntry {
		t.Fatal("future-dated verdict restored")
	}
}

// P0-乙: sensor releases hy2Port before engine rebuild; dead HY2
// is not published, recovered HY2 is.
func TestReachHY2RecoveryOrder(t *testing.T) {
	s := reachTestState(t)
	// Free UDP port for the sensor/engine dance.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.hy2Port = pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	r := s.reach()
	sensorAtBuild := true
	r.engineBuildFn = func() error {
		r.mu.Lock()
		sensorAtBuild = r.udpSensor != nil
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	r.connectorFn = func(bool) {}
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true)
	r.mu.Lock()
	haveSensor := r.udpSensor != nil
	r.mu.Unlock()
	if !haveSensor {
		t.Fatal("sensor did not take cut HY2 port")
	}
	setReachEnv(s, "NODE_UDP", "on")
	s.applyForm(true)
	if sensorAtBuild {
		t.Fatal("engine rebuilt while sensor still held hy2Port (dead HY2)")
	}
	if _, _, liveUDP, _, _ := s.engineActual(); !liveUDP {
		t.Fatal("HY2 not live after recovery")
	}
	// Publish gate: built engine without HY2 bound => no HY2 node.
	sim := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "account", "DIRECT_ENABLE": "1"})
	f := sim.currentForm()
	sim.noteEngineBuilt(f, true, false, false)
	raw, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if strings.Contains(string(raw), "hysteria2://") {
		t.Fatalf("dead HY2 published:\n%s", raw)
	}
	sim.noteEngineBuilt(f, true, true, false)
	raw, _ = base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw), "hysteria2://") {
		t.Fatalf("recovered HY2 not published:\n%s", raw)
	}
}

// P0-丙 core side: hard off refuses toggle-on, writes want off.
func TestReachExplicitOffCore(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("DISABLE_ARGO", "1")
	s.applyRelayToggle(true, false)
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	if !disabled {
		t.Fatal("toggle-on under DISABLE_ARGO enabled argo")
	}
	body, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(body), "off") {
		t.Fatalf("relay.want = %q err=%v, want off", body, err)
	}
	// Console panel-relay cannot override hard off.
	setReachEnv(s, "PANEL_MODE", "relay")
	if f := s.applyForm(true); f.wantConnector || f.role != roleOff {
		t.Fatalf("hard off overridden: %+v", f)
	}
	// TUNNEL_MODE=off: core recognises the soft off in every repo
	// (hard assertion; the conditional form hid the xiao/day gap).
	s2 := reachTestState(t)
	t.Setenv("DISABLE_ARGO", "")
	t.Setenv("TUNNEL_MODE", "off")
	if !reachTunnelModeOff(s2) {
		t.Fatal("core does not recognise TUNNEL_MODE=off")
	}
	s2.applyRelayToggle(true, false)
	s2.mu.RLock()
	disabled = s2.disableArgo
	s2.mu.RUnlock()
	if !disabled {
		t.Fatal("toggle-on under TUNNEL_MODE=off enabled argo")
	}
}

// P0-戊: TG note carries domain/hint only, never the secret path.
func TestReachTGNoteNoSecret(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.mu.Unlock()
	s.mu.Lock()
	s.argoDomain = "panel.example.test"
	s.mu.Unlock()
	note := s.reachNotifyNote("")
	if strings.Contains(note, "panel.example.test") || strings.Contains(note, "https://") {
		t.Fatalf("TG note carries an address (D6: none, no fake): %q", note)
	}
	if !strings.Contains(note, "不带地址") || !strings.Contains(note, "入口路径见门内") {
		t.Fatalf("TG note missing no-address explanation: %q", note)
	}
	if secret := s.adminSecretPath(); secret != "" && strings.Contains(note, secret) {
		t.Fatal("TG note leaks secret-door path")
	}
}

// P0-己: status matrix never claims running/published falsely.
func TestReachStatusHonest(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.mu.Lock()
	r.form = deriveForm(reachFormInput{directCap: true, hy2Cap: true,
		ingress: "203.0.113.10", certOK: true, observeDone: true})
	r.formInit = true
	r.engineBuilt, r.liveTCP, r.liveUDP = true, true, false
	r.engineErr = "hy2-bind-failed"
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "PIN"
	s.mu.Unlock()
	html := s.reachStatusHTML(s.adminSecretPath(), "csrf")
	if len(html) > 24*1024 {
		t.Fatalf("status HTML %d bytes over 24KB", len(html))
	}
	if !strings.Contains(html, "HY2 入站未绑定") {
		t.Fatal("HY2 card does not admit unbound inbound")
	}
	if !strings.Contains(html, "末日鼠 107 有效轮已收官（111 台账行，6 缺陷已修复·本地未推）") {
		t.Fatal("record corner not at ruled wording")
	}
	// Connector hard failure is not "starting".
	t.Setenv("LINK_FAIL", "arch")
	r.mu.Lock()
	r.form.role = rolePanelOnly
	r.form.wantConnector = true
	r.mu.Unlock()
	html = s.reachStatusHTML(s.adminSecretPath(), "csrf")
	if !strings.Contains(html, "连接器硬失败") {
		t.Fatal("hard connector failure still shown as starting")
	}
	// Empty subscription wording.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.mu.Lock()
	r2.form = reachForm{role: rolePanelOnly}
	r2.formInit = true
	r2.mu.Unlock()
	if note := s2.reachEmptySubNote(); !strings.Contains(note, "无可公布节点") {
		t.Fatalf("empty sub note = %q", note)
	}
	// Soft-override banner agrees with the form (D2).
	s3 := reachTestState(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("TUNNEL_ENABLE", "0")
	setReachEnv(s3, "PANEL_MODE", "relay")
	// envSourceLayer: PANEL_MODE from console overrides.
	r3 := s3.reach()
	r3.connectorFn = func(bool) {}
	f := s3.applyForm(true)
	if f.role != rolePanelOnly {
		t.Fatalf("soft-override form = %+v, want panel-only", f)
	}
	html = s3.reachStatusHTML(s3.adminSecretPath(), "csrf")
	if strings.Contains(html, "面板兜底不启用") {
		t.Fatal("soft-override banner contradicts panel-only form")
	}
	if !strings.Contains(html, "软关已被控制台") {
		t.Fatal("soft-override banner missing")
	}
}

// P0-庚: failed rebuild rolls back to last built form; claim
// retries coalesce into one bounded waiter.
func TestReachRebuildRollback(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		if !f.runTCP {
			return errProbeUnavailable // failing target form
		}
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	f := s.applyForm(true)
	if !f.runTCP {
		t.Fatalf("initial form %+v", f)
	}
	setReachEnv(s, "NODE_TCP", "off")
	s.applyForm(true)
	if got := s.currentForm(); !got.runTCP {
		t.Fatalf("rollback failed, form = %+v", got)
	}
	if _, _, _, _, code := s.engineActual(); code != "rebuild-failed" {
		t.Fatalf("engineErr = %q", code)
	}
	// Claim busy: two calls, one pending waiter, then it completes.
	if !s.claimArgoRebuild() {
		t.Fatal("claim should be free")
	}
	in := s.currentFormInput()
	s.rebuildEngineDesired(s.currentForm(), 99, in)
	s.rebuildEngineDesired(s.currentForm(), 100, in)
	r.mu.Lock()
	pending := r.rebuildPending
	r.mu.Unlock()
	if !pending {
		t.Fatal("no coalesced retry queued")
	}
	s.mu.Lock()
	s.argoRebuildBusy = false
	s.mu.Unlock()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		pending = r.rebuildPending
		r.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pending {
		t.Fatal("coalesced retry never completed")
	}
}

// P0-辛: empty set clears subscription file; recovery republishes.
func TestReachSubFileEmptyClears(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "mixed",
		"DIRECT_ENABLE": "1", "EXPORT_FILE": "sub-export.txt"})
	if enc := s.refreshSubscription(); enc == "" {
		t.Fatal("initial subscription empty")
	}
	path := s.subFilePath
	if path == "" {
		t.Fatal("sub file path empty")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("sub file not written: %v", err)
	}
	setReachEnv(s, "NODE_TCP", "off")
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true)
	if enc := s.refreshSubscription(); enc != "" {
		raw, _ := base64.StdEncoding.DecodeString(enc)
		if strings.TrimSpace(string(raw)) != "" {
			t.Fatalf("empty form published %q", raw)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale sub file remains after empty set: %v", err)
	}
	setReachEnv(s, "NODE_TCP", "auto")
	setReachEnv(s, "NODE_UDP", "auto")
	s.applyForm(true)
	if enc := s.refreshSubscription(); enc == "" {
		t.Fatal("recovery subscription empty")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("sub file not republished: %v", err)
	}
}

// I-03 latch + switch three limits (F core).
func TestReachLatchAndSwitchLimits(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	starts, stops := 0, 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		} else {
			stops++
		}
	}
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	r.mu.Lock()
	r.bootMono, r.listenAt, r.observeLastTick = t0.Add(-time.Hour), t0.Add(-time.Hour), t0
	r.fallbackDue = t0.Add(-time.Minute)
	r.observeCarry = time.Hour
	r.mu.Unlock()
	f := s.applyForm(true)
	if f.role != rolePanelOnly || starts != 1 {
		t.Fatalf("fallback form=%+v starts=%d", f, starts)
	}
	// TCP proven: fallback must not be torn down automatically.
	r.mu.Lock()
	r.tcpVerdict = verdictProven
	r.mu.Unlock()
	f = s.applyForm(true)
	if stops != 0 || !f.wantConnector {
		t.Fatalf("latched fallback torn down: %+v stops=%d", f, stops)
	}
	// Explicit panel direct releases the latch.
	setReachEnv(s, "PANEL_MODE", "direct")
	f = s.applyForm(true)
	if stops != 1 || f.wantConnector {
		t.Fatalf("latch not released by panel direct: %+v stops=%d", f, stops)
	}
	setReachEnv(s, "PANEL_MODE", "")

	// Three limits: a switch 30m ago blocks the next auto switch
	// (1h<=1) even though the 10m gap passed.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	now2 := t0
	r2.nowFn = func() time.Time { return now2 }
	r2.mu.Lock()
	r2.bootMono, r2.observeLastTick = t0.Add(-time.Hour), t0
	r2.fallbackDue = t0.Add(-time.Minute)
	r2.observeCarry = time.Hour
	r2.mu.Unlock()
	s2.applyForm(true) // initial form, not counted
	r2.mu.Lock()
	r2.lastSwitch = t0.Add(-30 * time.Minute)
	r2.switchTimes = []time.Time{t0.Add(-30 * time.Minute)}
	r2.mu.Unlock()
	setReachEnv(s2, "NODE_TCP", "off")
	f2 := s2.applyForm(false)
	if !f2.runTCP {
		t.Fatal("auto switch inside 1h window applied (1h<=1 violated)")
	}
	r2.mu.Lock()
	deferred := r2.switchDeferredUntil
	r2.mu.Unlock()
	if deferred.IsZero() {
		t.Fatal("deferred switch not recorded for console")
	}
	now2 = t0.Add(31 * time.Minute)
	f2 = s2.applyForm(false)
	if f2.runTCP {
		t.Fatal("auto switch after 1h window still blocked")
	}
}

// D3/D7: single-flight probe + steady-state probe gate.
func TestReachProbeGateAndSingleFlight(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	r.mu.Lock()
	r.bootMono = t0.Add(-3 * time.Hour)
	r.tcpVerdict = verdictProven
	r.lastTCPExternal = t0.Add(-10 * time.Minute)
	r.mu.Unlock()
	if s.shouldSelfProbe(false, now) {
		t.Fatal("proven with recent external traffic probed")
	}
	r.mu.Lock()
	r.lastTCPExternal = t0.Add(-2 * time.Hour)
	r.mu.Unlock()
	if !s.shouldSelfProbe(false, now) {
		t.Fatal("proven silent 2h should probe")
	}
	r.mu.Lock()
	r.tcpVerdict = verdictNoEntry
	r.lastProbeAt = t0.Add(-time.Hour)
	r.mu.Unlock()
	if s.shouldSelfProbe(false, now) {
		t.Fatal("no-entry probed inside 6h")
	}
	r.mu.Lock()
	r.pendingTCP = true
	r.lastProbeAt = time.Time{}
	r.mu.Unlock()
	if s.shouldSelfProbe(false, now) {
		t.Fatal("recovery-pending probed")
	}
	if !s.shouldSelfProbe(true, now) {
		t.Fatal("manual recheck gated")
	}
	// Single-flight under concurrency.
	s2 := reachTestState(t)
	t.Setenv("NODE_HOST", "203.0.113.10")
	t.Setenv("TUNNEL_ENABLE", "0")
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	r2.egressFn = func() string { return "" }
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	dials := 0
	r2.probeTCPFn = func(string, int) (time.Duration, error) {
		dials++
		entered <- struct{}{}
		<-release
		return time.Millisecond, nil
	}
	r2.probeUDPFn = func(string, int) (time.Duration, error) {
		return time.Millisecond, nil
	}
	done := make(chan struct{})
	go func() { s2.probeRound(true); close(done) }()
	<-entered
	s2.probeRound(true) // must return at once, no second dial
	if dials != 1 {
		t.Fatalf("concurrent probe dials = %d", dials)
	}
	close(release)
	<-done
}

// D core: backoff ladder, stable-10m clear, low-mem once.
func TestReachWatchdogBackoff(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.sentinelStarted = true
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "download")
	s.connectorWatchdog()
	if starts != 1 {
		t.Fatalf("watchdog starts=%d", starts)
	}
	r.mu.Lock()
	next, attempt := r.connectorNextTry, r.connectorAttempt
	r.mu.Unlock()
	if attempt != 1 || next.Before(t0.Add(96*time.Second)) || next.After(t0.Add(144*time.Second)) {
		t.Fatalf("backoff attempt=%d next=%v (want ~2m ±20%%)", attempt, next)
	}
	// Stable <10m does not clear; >=10m does.
	t.Setenv("LINK_FAIL", "")
	s.mu.Lock()
	s.tunnelUp = true
	s.mu.Unlock()
	r.mu.Lock()
	r.connectorStableSince = t0.Add(-9 * time.Minute)
	r.mu.Unlock()
	s.connectorWatchdog()
	r.mu.Lock()
	attempt = r.connectorAttempt
	r.mu.Unlock()
	if attempt != 1 {
		t.Fatal("backoff cleared before 10m stable")
	}
	r.mu.Lock()
	r.connectorStableSince = t0.Add(-11 * time.Minute)
	r.mu.Unlock()
	s.connectorWatchdog()
	r.mu.Lock()
	attempt = r.connectorAttempt
	r.mu.Unlock()
	if attempt != 0 {
		t.Fatal("backoff not cleared after 10m stable")
	}
	// <96MB: watchdog cannot bypass once-per-boot.
	r.mu.Lock()
	r.forceLowMem = true
	r.lowMemTried = true
	r.sentinelStarted = true // started, then died: still once per boot
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "download")
	before := starts
	s.connectorWatchdog()
	if starts != before {
		t.Fatal("watchdog bypassed <96MB once-per-boot")
	}
}

// F5 snooze: active snooze 7d, re-prompt only on fresh evidence.
func TestReachSnoozeSevenDays(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	r.mu.Lock()
	r.tcpVerdict = verdictNoEntry
	r.frozenTCP = true
	r.snoozeTCP = t0.Add(reachSnoozeWindow)
	r.mu.Unlock()
	now = t0.Add(time.Hour)
	s.noteExternalTCP("198.51.100.7:9")
	now = t0.Add(25 * time.Hour)
	s.noteExternalTCP("198.51.100.7:9")
	r.mu.Lock()
	pending := r.pendingTCP
	r.mu.Unlock()
	if pending {
		t.Fatal("snoozed recovery re-prompted inside 7d")
	}
	now = t0.Add(reachSnoozeWindow + time.Hour)
	s.noteExternalTCP("198.51.100.7:9")
	r.mu.Lock()
	pending = r.pendingTCP
	r.mu.Unlock()
	if !pending {
		t.Fatal("no re-prompt after snooze expiry + fresh evidence")
	}
	// Frozen cut itself is pinned by the form table; here the
	// pending re-prompt above is the hard assertion.
}

// DR-12/13/16/25/26 core subset + identity across forms.
func TestReachManualAndMatrixCore(t *testing.T) {
	// Manual on escapes no-entry; sentinel does not re-cut form.
	s := reachTestState(t)
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error { return nil }
	r.mu.Lock()
	r.tcpVerdict = verdictNoEntry
	r.frozenTCP = true
	r.mu.Unlock()
	setReachEnv(s, "NODE_TCP", "on")
	if f := s.applyForm(true); reachDirectCap(s) && !f.runTCP {
		t.Fatalf("manual on did not restore TCP: %+v", f)
	}
	// Manual relay is not topped by external evidence.
	s2 := reachTestState(t)
	setReachEnv(s2, "DIRECT_MODE", "relay")
	s2.reach().connectorFn = func(bool) {}
	s2.reach().engineBuildFn = func() error { return nil }
	s2.noteExternalTCP("198.51.100.7:9")
	if f := s2.applyForm(true); f.runTCP {
		t.Fatal("external evidence topped manual relay")
	}
	// IPv6 qualification + allocation.
	if !isExternalSource("2606:4700:4700::1111", nil) {
		t.Fatal("public IPv6 not external")
	}
	for _, ip := range []string{"fd00::1", "fe80::1", "::1"} {
		if isExternalSource(ip, nil) {
			t.Errorf("%s counted external", ip)
		}
	}
	if class, _ := classifyAlloc([]string{"2606:4700:4700::1111"}, ""); class != allocPublic {
		t.Fatalf("IPv6 alloc class = %v", class)
	}
	// Sensor bind failure is honest, then recovers.
	s3 := reachTestState(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s3.hy2Port = pc.LocalAddr().(*net.UDPAddr).Port
	cut := reachForm{runUDP: false}
	s3.syncUDPSensor(cut)
	r3 := s3.reach()
	r3.mu.Lock()
	sensorErr, have := r3.udpSensorErr, r3.udpSensor != nil
	r3.mu.Unlock()
	if have || sensorErr == "" {
		t.Fatalf("bind conflict sensor=%v err=%q", have, sensorErr)
	}
	_ = pc.Close()
	s3.syncUDPSensor(cut)
	r3.mu.Lock()
	have = r3.udpSensor != nil
	r3.mu.Unlock()
	if !have {
		t.Fatal("sensor did not bind after port freed")
	}
	s3.syncUDPSensor(reachForm{runUDP: true})
	// Identity stable across subscription forms.
	sim := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "account", "DIRECT_ENABLE": "1"})
	raw1, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw1), sim.uuid) {
		t.Fatal("uuid missing in direct form")
	}
	setReachEnv(sim, "NODE_TCP", "off")
	setReachEnv(sim, "NODE_UDP", "off")
	sim.applyForm(true)
	raw2, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if strings.TrimSpace(string(raw2)) != "" {
		t.Fatalf("both-off form published %q", raw2)
	}
	setReachEnv(sim, "NODE_TCP", "auto")
	setReachEnv(sim, "NODE_UDP", "auto")
	sim.applyForm(true)
	raw3, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw3), sim.uuid) {
		t.Fatal("identity changed across forms")
	}
	// OFFLINE asTag: no third-party lookup result.
	t.Setenv("OFFLINE_MODE", "1")
	if tag := sim.asTagFor("203.0.113.10"); tag != "" {
		t.Fatalf("offline asTag = %q", tag)
	}
}

// G-05/D4/adminSave: invalid actions rejected honestly, pending
// expiry keeps the exit, unrelated save does not force applyForm.
func TestReachActionValidation(t *testing.T) {
	s := reachTestState(t)
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.50:1",
		map[string]string{"Cookie": cookie}, "")
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=tcp&value=bogus")
	if !strings.Contains(statusLine(resp), " 400 ") {
		t.Fatalf("invalid node value = %q", statusLine(resp))
	}
	if got := s.getEnv("NODE_TCP", ""); got == "bogus" {
		t.Fatal("invalid node value saved")
	}
	t.Setenv("DISABLE_ARGO", "1")
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("restart under explicit off = %q, want honest 409", statusLine(resp))
	}
	t.Setenv("DISABLE_ARGO", "")
	// D4: frozen+proven, pending expired => exit still shown.
	r := s.reach()
	r.mu.Lock()
	r.tcpVerdict = verdictProven
	r.frozenTCP = true
	r.pendingTCP = false
	r.mu.Unlock()
	html := s.reachStatusHTML(secret, csrf)
	if !strings.Contains(html, "已证实，未切回") {
		t.Fatal("D4 proven-frozen exit missing")
	}
	// adminSave with unchanged reach keys must not applyForm.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	r2.engineBuildFn = func() error { return nil }
	s2.applyForm(true)
	r2.mu.Lock()
	gen := r2.formGen
	r2.tcpVerdict = verdictNoEntry
	r2.frozenTCP = true
	r2.mu.Unlock()
	form := map[string][]string{"DIRECT_MODE": {"auto"}, "PANEL_MODE": {"auto"},
		"NODE_TCP": {"auto"}, "NODE_UDP": {"auto"}, "NODE_WS": {"auto"}}
	if _, err := s2.adminSave("secret", form); err != nil {
		t.Fatalf("adminSave: %v", err)
	}
	r2.mu.Lock()
	genAfter := r2.formGen
	r2.mu.Unlock()
	if genAfter != gen {
		t.Fatalf("unrelated save forced applyForm gen %d -> %d", gen, genAfter)
	}
}

// ---- second fix-round regression tests (reaudit 必修五项 + P1) ----

func reachPoll(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// 丙: TUNNEL_MODE=off soft off recognised by the core in every
// repo -- auto-fallback, node toggle and watchdog all refuse;
// console panel-relay is the one sanctioned override.
func TestReachTunnelModeOffCoreMatrix(t *testing.T) {
	for _, v := range []string{"off", "none", "disabled", "OFF", " Off "} {
		s := reachTestState(t)
		t.Setenv("TUNNEL_MODE", v)
		if !reachTunnelModeOff(s) {
			t.Fatalf("TUNNEL_MODE=%q not recognised as soft off", v)
		}
	}
	for _, v := range []string{"", "quick", "fixed", "bogus"} {
		s := reachTestState(t)
		t.Setenv("TUNNEL_MODE", v)
		if reachTunnelModeOff(s) {
			t.Fatalf("TUNNEL_MODE=%q wrongly recognised as soft off", v)
		}
	}
	// Auto-fallback after no-entry judgement must not start it.
	s := reachTestState(t)
	t.Setenv("TUNNEL_MODE", "off")
	r := s.reach()
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	r.mu.Lock()
	r.tcpVerdict = verdictNoEntry
	r.frozenTCP = true
	r.mu.Unlock()
	if f := s.applyForm(true); f.wantConnector || f.role != roleOff || starts != 0 {
		t.Fatalf("auto-fallback under TUNNEL_MODE=off: form=%+v starts=%d", f, starts)
	}
	// Watchdog must not re-assert on under soft off (pair: without
	// the soft off the same watchdog does retry).
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.sentinelStarted = true
	r.connectorNextTry = time.Now().Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "download")
	s.connectorWatchdog()
	if starts != 0 {
		t.Fatal("watchdog restarted connector under TUNNEL_MODE=off")
	}
	t.Setenv("TUNNEL_MODE", "")
	s.connectorWatchdog()
	if starts != 1 {
		t.Fatalf("watchdog pair case starts=%d, want 1", starts)
	}
	// Console panel-relay overrides soft off for panel-only only.
	s2 := reachTestState(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("TUNNEL_MODE", "off")
	setReachEnv(s2, "PANEL_MODE", "relay")
	starts2 := 0
	s2.reach().connectorFn = func(on bool) {
		if on {
			starts2++
		}
	}
	if f := s2.applyForm(true); f.role != rolePanelOnly || f.runWS || starts2 != 1 {
		t.Fatalf("console panel-relay override: form=%+v starts=%d", f, starts2)
	}
	// Node toggle pair: off refuses, quick allows.
	s3 := reachTestState(t)
	t.Setenv("TUNNEL_MODE", "off")
	s3.applyRelayToggle(true, false)
	s3.mu.RLock()
	disabled := s3.disableArgo
	s3.mu.RUnlock()
	if !disabled {
		t.Fatal("node toggle-on under TUNNEL_MODE=off enabled argo")
	}
	t.Setenv("TUNNEL_MODE", "quick")
	s3.applyRelayToggle(true, false)
	s3.mu.RLock()
	disabled = s3.disableArgo
	s3.mu.RUnlock()
	if disabled {
		t.Fatal("node toggle-on under TUNNEL_MODE=quick refused")
	}
	// Thin form (丙残口): the connector lives in-core, so the boot
	// decision and netManager.apply must honour the soft off even
	// when a tunnel-wanting signal coexists -- tunnelRequested()
	// alone does not recognise TUNNEL_MODE. Paired cases: every
	// off combination refuses initial+on+restart, the console
	// panel-only override and plain TUNNEL_ENABLE=1 still start.
	thin := func(env map[string]string) (*runtimeState, *netManager, *fakeNetPlugin) {
		s := reachTestState(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		fake := &fakeNetPlugin{}
		m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
		return s, m, fake
	}
	for name, env := range map[string]map[string]string{
		"off alone":       {"TUNNEL_MODE": "off"},
		"off+ENABLE=1":    {"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "1"},
		"off+SECRET":      {"TUNNEL_MODE": "off", "TUNNEL_SECRET": "dummy"},
		"off+PUBLIC_HOST": {"TUNNEL_MODE": "off", "PUBLIC_HOST": "node.example.test"},
	} {
		s, m, fake := thin(env)
		if s.connectorInitialStart() {
			t.Fatalf("%s: thin initial decision starts connector", name)
		}
		m.apply("on")
		m.apply("restart")
		if fake.started != 0 || m.running {
			t.Fatalf("%s: m.apply started=%d running=%v, want refused", name, fake.started, m.running)
		}
		if got := os.Getenv("LINK_FAIL"); got != "off" {
			t.Fatalf("%s: LINK_FAIL=%q, want off", name, got)
		}
	}
	// enable_argo build default: TUNNEL_ENABLE=1 compiled in, env
	// silent, TUNNEL_MODE=off on top -- still refused.
	func() {
		prev, had := buildDefaults["TUNNEL_ENABLE"]
		buildDefaults["TUNNEL_ENABLE"] = "1"
		defer func() {
			if had {
				buildDefaults["TUNNEL_ENABLE"] = prev
			} else {
				delete(buildDefaults, "TUNNEL_ENABLE")
			}
		}()
		s, m, fake := thin(map[string]string{"TUNNEL_MODE": "off"})
		// Premise: the compiled-in enable is visible to config.
		// (Heying's tunnelRequested already vetoes TUNNEL_MODE=off;
		// the soft gate is the second layer there, the only layer
		// in xiaoying/daying.)
		if s.getEnv("TUNNEL_ENABLE", "") != "1" {
			t.Fatal("build-default TUNNEL_ENABLE=1 not visible (pair premise)")
		}
		if s.connectorInitialStart() {
			t.Fatal("off+build-default ENABLE=1: thin initial starts")
		}
		m.apply("on")
		if fake.started != 0 || m.running {
			t.Fatal("off+build-default ENABLE=1: m.apply started")
		}
	}()
	// Stale cached form wanting a connector must not resurrect it,
	// and a running connector is stopped by on/restart under off.
	s4, m4, fake4 := thin(map[string]string{"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "1"})
	r4 := s4.reach()
	r4.mu.Lock()
	r4.form = reachForm{role: roleNodePanel, runWS: true, wantConnector: true}
	r4.formInit = true
	r4.mu.Unlock()
	if s4.connectorInitialStart() {
		t.Fatal("stale wantConnector form resurrects connector under off")
	}
	m4.plugin, m4.running = fake4, true
	m4.apply("restart")
	if fake4.started != 0 || fake4.stopped != 1 || m4.running {
		t.Fatalf("running under off: started=%d stopped=%d running=%v",
			fake4.started, fake4.stopped, m4.running)
	}
	// Pair: TUNNEL_ENABLE=1 without the off still starts.
	s5, m5, fake5 := thin(map[string]string{"TUNNEL_ENABLE": "1"})
	if !s5.connectorInitialStart() {
		t.Fatal("ENABLE=1 pair case: thin initial refuses")
	}
	m5.apply("on")
	if fake5.started != 1 || !m5.running {
		t.Fatalf("ENABLE=1 pair case: started=%d running=%v", fake5.started, m5.running)
	}
	m5.apply("off")
	// Console only-CF override: panel-only starts (and restarts),
	// node WS stays off, despite TUNNEL_MODE=off+ENABLE=1.
	s6, m6, fake6 := thin(map[string]string{"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "1"})
	setReachEnv(s6, "PANEL_MODE", "relay")
	if f := deriveForm(s6.currentFormInput()); f.role != rolePanelOnly || !f.wantConnector || f.runWS {
		t.Fatalf("console override form=%+v, want panel-only", f)
	}
	if !s6.connectorInitialStart() {
		t.Fatal("console panel-only override: thin initial refuses")
	}
	m6.apply("on")
	m6.apply("restart")
	if fake6.started != 2 || fake6.stopped != 1 || !m6.running {
		t.Fatalf("console override apply: started=%d stopped=%d running=%v",
			fake6.started, fake6.stopped, m6.running)
	}
	m6.apply("off")
}

// 己: first-build engine failure unpublishes; empty-set wording
// follows the actual publishable set, not the pub flags.
func TestReachEngineFailedUnpublishes(t *testing.T) {
	sim := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "account", "DIRECT_ENABLE": "1"})
	raw, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw), "vless://") {
		t.Fatalf("boot-optimistic publish missing (pair case): %q", raw)
	}
	sim.noteEngineFailed()
	raw, _ = base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("engine-failed still publishes dead nodes: %q", raw)
	}
	if note := sim.reachEmptySubNote(); !strings.Contains(note, "无可公布节点") {
		t.Fatalf("empty note after engine failure = %q", note)
	}
	// Partial recovery: TCP live, HY2 unbound -> only TCP, note empty.
	f := sim.currentForm()
	sim.noteEngineBuilt(f, true, false, false)
	raw, _ = base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw), "vless://") || strings.Contains(string(raw), "hysteria2://") {
		t.Fatalf("partial recovery publish wrong: %q", raw)
	}
	if note := sim.reachEmptySubNote(); note != "" {
		t.Fatalf("note with live TCP = %q, want empty", note)
	}
	// pubWS true but no domain/tunnel yet: actual set empty.
	s := reachTestState(t)
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: roleNodePanel, runWS: true, pubWS: true, wantConnector: true}
	r.formInit = true
	r.engineBuilt, r.liveWS = true, true
	r.mu.Unlock()
	if note := s.reachEmptySubNote(); !strings.Contains(note, "无可公布节点") {
		t.Fatalf("pubWS-without-domain note = %q", note)
	}
	s.mu.Lock()
	s.argoDomain, s.tunnelUp, s.argoInboundLive = "node.example.test", true, true
	s.mu.Unlock()
	if note := s.reachEmptySubNote(); note != "" {
		t.Fatalf("note with live WS = %q, want empty", note)
	}
	// WS card: engine not built must not claim running/published.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.mu.Lock()
	r2.form = reachForm{role: roleNodePanel, runWS: true, pubWS: true, wantConnector: true}
	r2.formInit = true
	r2.mu.Unlock()
	s2.mu.Lock()
	s2.argoDomain, s2.tunnelUp, s2.argoInboundLive = "node.example.test", true, true
	s2.mu.Unlock()
	html := s2.reachStatusHTML(s2.adminSecretPath(), "csrf")
	if strings.Contains(html, "运行中 · "+reachPublishWord(s2)) {
		t.Fatal("WS card claims running/published before engine built")
	}
	if !strings.Contains(html, "等待引擎启动，未公布确认") {
		t.Fatal("WS card does not admit unconfirmed engine")
	}
	// Node-only banner must not render a panel entrance URL.
	r2.mu.Lock()
	r2.form.role = roleNodeOnly
	r2.engineBuilt, r2.liveWS = true, true
	r2.mu.Unlock()
	html = s2.reachStatusHTML(s2.adminSecretPath(), "csrf")
	if strings.Contains(html, "鼠洞入口") || !strings.Contains(html, "节点专用，面板入口不经隧道") {
		t.Fatal("node-only banner renders panel entrance")
	}
}

// 辛: restart leftover subscription file cleared by first empty
// publish and by reap; current file before deadline untouched.
func TestReachSubFileRestartLeftover(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "mixed",
		"DIRECT_ENABLE": "1", "EXPORT_FILE": "sub-export.txt"})
	if enc := s.refreshSubscription(); enc == "" {
		t.Fatal("initial subscription empty")
	}
	path := s.subFilePath
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("sub file not written: %v", err)
	}
	// Pair: reap before deadline keeps the current file.
	s.reapSubscriptionFile()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("reap removed current sub file early: %v", err)
	}
	// Restart simulation: per-process memory empty, file remains.
	s.subFileMu.Lock()
	s.subFileLast = ""
	s.subFileMu.Unlock()
	s.publishSubscriptionFile("")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("restart leftover survived empty publish: %v", err)
	}
	// Reap path clears a leftover too.
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	s.reapSubscriptionFile()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("restart leftover survived reap: %v", err)
	}
	// Expired latch: empty publish still clears a stray, but a
	// later non-empty publish must not resurrect past the TTL.
	if err := os.WriteFile(path, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	s.subFileMu.Lock()
	s.subFileExpired = true
	s.subFileMu.Unlock()
	s.publishSubscriptionFile("")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired stray survived empty publish: %v", err)
	}
	s.publishSubscriptionFile("bm9kZQ==")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired sub file republished: %v", err)
	}
}

// 乙相邻: cut UDP with rebuild queued behind the claim -- sensor
// bind fails first, then takes over after the queued rebuild
// without waiting for another form change.
func TestReachSensorAsyncTakeover(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.hy2Port = pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.rebuildRetryDelay = 20 * time.Millisecond
	r.rebuildMaxAttempts = 100
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	setReachEnv(s, "NODE_UDP", "on")
	s.applyForm(true)
	// Engine now holds the UDP port (fake listener).
	holder, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(s.hy2Port))
	if err != nil {
		holder, err = net.ListenPacket("udp", ":"+strconv.Itoa(s.hy2Port))
		if err != nil {
			t.Fatal(err)
		}
	}
	if !s.claimArgoRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true) // rebuild queued; sensor抢绑 must fail now
	r.mu.Lock()
	have, sensorErr := r.udpSensor != nil, r.udpSensorErr
	r.mu.Unlock()
	if have || sensorErr == "" {
		t.Fatalf("sensor state during queued rebuild: have=%v err=%q", have, sensorErr)
	}
	// Queued rebuild releases the engine port; sensor takes over
	// on its own (no further applyForm).
	r.engineBuildFn = func() error {
		_ = holder.Close()
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.mu.Lock()
	s.argoRebuildBusy = false
	s.mu.Unlock()
	reachPoll(t, "sensor takeover after queued rebuild", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.udpSensor != nil && r.udpSensorErr == ""
	})
	s.syncUDPSensor(reachForm{runUDP: true})

	// Pair: unchanged form retries the bind after a failure.
	s2 := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s2.hy2Port = pc2.LocalAddr().(*net.UDPAddr).Port
	_ = pc2.Close()
	holder2, err := net.ListenPacket("udp", ":"+strconv.Itoa(s2.hy2Port))
	if err != nil {
		t.Fatal(err)
	}
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	r2.engineBuildFn = func() error {
		r2.mu.Lock()
		f := r2.form
		r2.mu.Unlock()
		s2.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	setReachEnv(s2, "NODE_UDP", "off")
	s2.applyForm(true)
	r2.mu.Lock()
	have = r2.udpSensor != nil
	r2.mu.Unlock()
	if have {
		t.Fatal("sensor bound while holder occupied the port")
	}
	_ = holder2.Close()
	s2.applyForm(true) // unchanged form: must retry sensor bind
	r2.mu.Lock()
	have = r2.udpSensor != nil
	r2.mu.Unlock()
	if !have {
		t.Fatal("unchanged applyForm did not retry sensor takeover")
	}
	s2.syncUDPSensor(reachForm{runUDP: true})
}

// 庚相邻: queued retry uses fresh intent/generation; exhaustion
// is explicit with desired rolled back to the engine form.
func TestReachClaimRetryFreshAndExhausted(t *testing.T) {
	// Fresh intent: explicit off flipped while queued; the failed
	// rebuild's rollback must write off, never resurrect want-on.
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	ons, offs := 0, 0
	r.connectorFn = func(on bool) {
		if on {
			ons++
		} else {
			offs++
		}
	}
	r.rebuildRetryDelay = 20 * time.Millisecond
	r.rebuildMaxAttempts = 100
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		if !f.runTCP {
			return errProbeUnavailable
		}
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.applyForm(true)
	if !s.claimArgoRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s, "NODE_TCP", "off")
	s.applyForm(true) // queued behind claim
	t.Setenv("DISABLE_ARGO", "1")
	s.mu.Lock()
	s.argoRebuildBusy = false
	s.mu.Unlock()
	reachPoll(t, "queued rebuild rollback", func() bool {
		_, _, _, _, code := s.engineActual()
		return code == "rebuild-failed"
	})
	if ons != 0 {
		t.Fatalf("rollback resurrected connector under explicit off: ons=%d offs=%d", ons, offs)
	}
	if f := s.currentForm(); !f.runTCP {
		t.Fatalf("rollback form = %+v, want TCP restored", f)
	}
	t.Setenv("DISABLE_ARGO", "")

	// Exhaustion: claim never frees within the bound.
	s2 := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	r2.rebuildRetryDelay = 10 * time.Millisecond
	r2.rebuildMaxAttempts = 3
	r2.engineBuildFn = func() error {
		r2.mu.Lock()
		f := r2.form
		r2.mu.Unlock()
		s2.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s2.applyForm(true)
	if !s2.claimArgoRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s2, "NODE_TCP", "off")
	s2.applyForm(true)
	reachPoll(t, "rebuild exhaustion", func() bool {
		_, _, _, _, code := s2.engineActual()
		return code == "rebuild-exhausted"
	})
	if f := s2.currentForm(); !f.runTCP {
		t.Fatalf("exhaustion did not roll desired back to engine form: %+v", f)
	}
	if html := s2.reachStatusHTML(s2.adminSecretPath(), "csrf"); !strings.Contains(html, "引擎仍跑旧形态") ||
		!strings.Contains(html, "限速/迟滞窗口内可能延后") {
		t.Fatal("exhaustion banner not explicit / retry wording overpromises")
	}
	s2.mu.Lock()
	s2.argoRebuildBusy = false
	s2.mu.Unlock()

	// Pair: claim frees in time -> switch lands, no error.
	s3 := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r3 := s3.reach()
	r3.connectorFn = func(bool) {}
	r3.rebuildRetryDelay = 10 * time.Millisecond
	r3.rebuildMaxAttempts = 100
	r3.engineBuildFn = func() error {
		r3.mu.Lock()
		f := r3.form
		r3.mu.Unlock()
		s3.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s3.applyForm(true)
	if !s3.claimArgoRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s3, "NODE_TCP", "off")
	s3.applyForm(true)
	s3.mu.Lock()
	s3.argoRebuildBusy = false
	s3.mu.Unlock()
	reachPoll(t, "queued rebuild success", func() bool {
		r3.mu.Lock()
		defer r3.mu.Unlock()
		return !r3.form.runTCP && !r3.rebuildPending && r3.engineErr == ""
	})
}

// 庚 gen: a desired form changed during the build is rebuilt
// under the same claim, not coalesced into oblivion.
func TestReachRebuildSupersededGen(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.hy2Port = pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.rebuildRetryDelay = 20 * time.Millisecond
	r.rebuildMaxAttempts = 100
	builds := 0
	flipped := false
	r.engineBuildFn = func() error {
		builds++
		if builds == 2 && !flipped {
			// Mid-build: operator also cuts TCP. applyForm queues
			// behind our claim; gen check must rebuild latest.
			flipped = true
			setReachEnv(s, "NODE_TCP", "off")
			s.applyForm(true)
		}
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.applyForm(true) // build 1: both on
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true) // build 2 flips TCP mid-build, loop rebuilds
	reachPoll(t, "superseded rebuild settles", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.rebuildPending
	})
	r.mu.Lock()
	form, engineForm, code := r.form, r.engineForm, r.engineErr
	r.mu.Unlock()
	if form.runTCP || form.runUDP || engineForm.runTCP || engineForm.runUDP || code != "" {
		t.Fatalf("superseded gen not rebuilt: form=%+v engine=%+v err=%q builds=%d",
			form, engineForm, code, builds)
	}
	if builds < 3 {
		t.Fatalf("builds=%d, want initial + cut + superseded rebuild", builds)
	}
	s.syncUDPSensor(reachForm{runUDP: true})
}

// P1: watchdog <96MB once-per-boot pair + UDP banner truth.
func TestReachWatchdogLowMemOnceAndUDPBanner(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.forceLowMem = true
	r.sentinelStarted = true
	r.connectorNextTry = time.Now().Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "download")
	s.connectorWatchdog() // the one try
	if starts != 1 {
		t.Fatalf("first low-mem watchdog starts=%d, want 1", starts)
	}
	r.mu.Lock()
	tried := r.lowMemTried
	r.connectorNextTry = time.Now().Add(-time.Minute)
	r.mu.Unlock()
	if !tried {
		t.Fatal("watchdog attempt did not count as the one low-mem try")
	}
	s.connectorWatchdog() // died again: no second try this boot
	if starts != 1 {
		t.Fatalf("low-mem watchdog retried: starts=%d", starts)
	}
	// UDP banner: reply off != observation off; obfs is blind.
	t.Setenv("LINK_FAIL", "")
	t.Setenv("UDP_GAME", "0")
	html := s.reachStatusHTML(s.adminSecretPath(), "csrf")
	if !strings.Contains(html, "游戏回复关闭，游戏包证据观测仍开启") ||
		strings.Contains(html, "观测关闭（混淆或游戏回复关）") {
		t.Fatal("UDP reply-off banner still claims observation off")
	}
	s.hy2Obfs = true
	html = s.reachStatusHTML(s.adminSecretPath(), "csrf")
	if !strings.Contains(html, "游戏包证据观测关闭（混淆开") {
		t.Fatal("UDP obfs banner does not admit blind observation")
	}
	s.hy2Obfs = false
	t.Setenv("UDP_GAME", "")
}

// P1 G-05: async actions say queued (409 when swallowed), engine
// restart is synchronous and reports real failure.
func TestReachActionHonestAsync(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.50:1",
		map[string]string{"Cookie": cookie}, "")
	csrf := adminCSRF(t, resp)
	post := func(body string) string {
		return driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
			map[string]string{"Cookie": cookie}, "csrf="+csrf+"&"+body)
	}
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.egressFn = func() string { return "" }
	// Recheck swallowed by single-flight: honest 409, throttle kept.
	r.mu.Lock()
	r.probeRunning = true
	r.mu.Unlock()
	resp = post("action=recheck")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("recheck while running = %q, want 409", statusLine(resp))
	}
	r.mu.Lock()
	r.probeRunning = false
	lastRecheck := r.lastRecheck
	r.mu.Unlock()
	if !lastRecheck.IsZero() {
		t.Fatal("swallowed recheck consumed the throttle")
	}
	resp = post("action=recheck")
	if !strings.Contains(statusLine(resp), " 303 ") || !strings.Contains(resp, "saved=queued") {
		t.Fatalf("recheck queued response dishonest: %q", statusLine(resp))
	}
	reachPoll(t, "recheck round finishes", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.probeRunning
	})
	// Engine restart synchronous: success after build, failure 500,
	// claim busy 409 without building.
	builds := 0
	r.engineBuildFn = func() error { builds++; return nil }
	resp = post("action=restart&proto=tcp")
	if !strings.Contains(statusLine(resp), " 303 ") || builds != 1 {
		t.Fatalf("restart tcp = %q builds=%d", statusLine(resp), builds)
	}
	r.engineBuildFn = func() error { builds++; return errProbeUnavailable }
	resp = post("action=restart&proto=udp")
	if !strings.Contains(statusLine(resp), " 500 ") {
		t.Fatalf("failed restart = %q, want honest 500", statusLine(resp))
	}
	if !s.claimArgoRebuild() {
		t.Fatal("claim should be free")
	}
	before := builds
	resp = post("action=restart&proto=tcp")
	if !strings.Contains(statusLine(resp), " 409 ") || builds != before {
		t.Fatalf("busy restart = %q builds %d->%d", statusLine(resp), before, builds)
	}
	s.mu.Lock()
	s.argoRebuildBusy = false
	s.mu.Unlock()
	// WS restart is a queued signal, labelled as such.
	t.Setenv("TUNNEL_ENABLE", "")
	resp = post("action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 303 ") || !strings.Contains(resp, "saved=queued") {
		t.Fatalf("ws restart response dishonest: %q", statusLine(resp))
	}
	body, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(body), "restart") {
		t.Fatalf("relay.want = %q err=%v, want restart", body, err)
	}
	// Soft off + console panel-only override: the running panel
	// connector restarts from the card (no explicitOff 409);
	// without the override the same restart honestly 409s and
	// writes nothing.
	t.Setenv("TUNNEL_MODE", "off")
	setReachEnv(s, "PANEL_MODE", "relay")
	resp = post("action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 303 ") || !strings.Contains(resp, "saved=queued") {
		t.Fatalf("ws restart under soft-override = %q, want queued 303", statusLine(resp))
	}
	body, err = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(body), "restart") {
		t.Fatalf("soft-override relay.want = %q err=%v, want restart", body, err)
	}
	setReachEnv(s, "PANEL_MODE", "")
	resp = post("action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("ws restart under plain soft off = %q, want 409", statusLine(resp))
	}
	body2, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || string(body2) != string(body) {
		t.Fatalf("refused ws restart rewrote relay.want: %q -> %q", body, body2)
	}
}

// Flake root: concurrent refresh goroutines + locked map writes
// must never panic; final subscription matches final form.
func TestReachRefreshConcurrentWrites(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("AS_TAG", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	for i := 0; i < 50; i++ {
		if i%2 == 0 {
			setReachEnv(s, "NODE_TCP", "off")
		} else {
			setReachEnv(s, "NODE_TCP", "on")
		}
		s.applyForm(true)
		_ = s.refreshSubscription()
	}
	setReachEnv(s, "NODE_TCP", "on")
	s.applyForm(true)
	raw, _ := base64.StdEncoding.DecodeString(s.refreshSubscription())
	if !strings.Contains(string(raw), "vless://") {
		t.Fatalf("final subscription does not match final form: %q", raw)
	}
}
