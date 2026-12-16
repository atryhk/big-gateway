package main

// fix9 F 组隧道侧回归钉（G2）：令牌别名序与核心对齐
// （TUNNEL_SECRET > ARGO_AUTH > TUNNEL_TOKEN）、TUNNEL_MODE
// 在执行层被遵守（quick 忽略凭据对/落单令牌、fixed 无完整
// 对拒绝、off/none/disabled 不启动）、落单/不完整对拒绝
// reason 专用化（nodomain/notoken/nopair/off，与下载/加载
// 失败区分，经 cf_state + cf_lasterr 暴露）。

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urfave/cli/v2"
)

type bugfix9Capture struct {
	args     []string
	tokenEnv string
}

func bugfix9Stub(t *testing.T) (*atomic.Int32, chan bugfix9Capture) {
	t.Helper()
	calls := &atomic.Int32{}
	captured := make(chan bugfix9Capture, 8)
	oldRun := runConnectorApp
	runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
		calls.Add(1)
		captured <- bugfix9Capture{
			args:     append([]string(nil), args...),
			tokenEnv: getenvAny("TUNNEL_TOKEN"),
		}
		<-quitCh
	}
	t.Cleanup(func() { runConnectorApp = oldRun })
	return calls, captured
}

func bugfix9WaitCapture(t *testing.T, captured chan bugfix9Capture) bugfix9Capture {
	t.Helper()
	select {
	case c := <-captured:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("connector stub never ran")
		return bugfix9Capture{}
	}
}

func bugfix9ArgsContain(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func bugfix9LastErr() string {
	errMu.Lock()
	defer errMu.Unlock()
	return lastErr
}

// G2-1: alias order matches the core. A stale TUNNEL_TOKEN
// (published by a previous start) must never shadow the new
// TUNNEL_SECRET a panel save wrote.
func TestBugfix9FTokenAliasOrder(t *testing.T) {
	t.Setenv("TUNNEL_TOKEN", "stale-dummy")
	t.Setenv("ARGO_AUTH", "argo-dummy")
	t.Setenv("TUNNEL_SECRET", "secret-dummy")
	if got := tunnelToken(); got != "secret-dummy" {
		t.Fatalf("tunnelToken with all aliases=%q, want TUNNEL_SECRET value", got)
	}
	t.Setenv("TUNNEL_SECRET", "")
	if got := tunnelToken(); got != "argo-dummy" {
		t.Fatalf("tunnelToken without secret=%q, want ARGO_AUTH value", got)
	}
	t.Setenv("ARGO_AUTH", "  ")
	if got := tunnelToken(); got != "stale-dummy" {
		t.Fatalf("tunnelToken legacy only=%q, want TUNNEL_TOKEN value", got)
	}
}

// G2-2/3: the pure mode resolution table.
func TestBugfix9FResolveTunnelStart(t *testing.T) {
	cases := []struct {
		mode, token, domain string
		wantToken           string
		wantDomain          string
		wantRefuse          string
	}{
		// quick ignores pair and orphan alike.
		{"quick", "tok", "fixed.example.test", "", "", ""},
		{"QUICK", "tok", "", "", "", ""},
		{" quick ", "", "fixed.example.test", "", "", ""},
		{"quick", "", "", "", "", ""},
		// fixed requires the complete pair, never degrades.
		{"fixed", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"fixed", "tok", "", "", "", "nodomain"},
		{"fixed", "", "fixed.example.test", "", "", "notoken"},
		{"fixed", "", "", "", "", "nopair"},
		// off spellings refuse.
		{"off", "tok", "fixed.example.test", "", "", "off"},
		{"none", "", "", "", "", "off"},
		{"disabled", "tok", "", "", "", "off"},
		{" Off ", "", "", "", "", "off"},
		// Legacy inference without an explicit mode.
		{"", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"", "tok", "", "", "", "nodomain"},
		{"", "", "fixed.example.test", "", "fixed.example.test", ""},
		{"", "", "", "", "", ""},
		{"on", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"bogus", "tok", "", "", "", "nodomain"},
	}
	for _, c := range cases {
		tok, dom, refuse := resolveTunnelStart(c.mode, c.token, c.domain)
		if tok != c.wantToken || dom != c.wantDomain || refuse != c.wantRefuse {
			t.Errorf("resolveTunnelStart(%q,%q,%q)=(%q,%q,%q) want (%q,%q,%q)",
				c.mode, c.token, c.domain, tok, dom, refuse,
				c.wantToken, c.wantDomain, c.wantRefuse)
		}
	}
}

// G2-2: quick+pair and quick+orphan both run temporary;
// legacy domain-only also degrades to quick, not refusal.
func TestBugfix9FQuickIgnoresPairAndOrphan(t *testing.T) {
	resetStartStateForTest(t)
	_, captured := bugfix9Stub(t)

	t.Setenv("TUNNEL_MODE", "quick")
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick+pair start rc=%d, want 0", rc)
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") || bugfix9ArgsContain(c.args, "run") {
		t.Fatalf("quick+pair args=%v, want --url quick tunnel, no run", c.args)
	}
	if c.tokenEnv == "pair-dummy" {
		t.Fatal("quick+pair published the fixed token into TUNNEL_TOKEN")
	}
	hostMu.Lock()
	preset := hostname
	hostMu.Unlock()
	if preset != "" {
		t.Fatalf("quick+pair preset hostname=%q, want none (temporary name pending)", preset)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}

	// Quick with an orphan token: previously refused.
	t.Setenv("PUBLIC_HOST", "")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick+orphan-token start rc=%d, want 0", rc)
	}
	c = bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("quick+orphan args=%v, want --url", c.args)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}

	// Legacy (no mode) domain-only: quick, not refused.
	t.Setenv("TUNNEL_MODE", "")
	t.Setenv("TUNNEL_SECRET", "")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("legacy domain-only start rc=%d, want 0", rc)
	}
	c = bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") || bugfix9ArgsContain(c.args, "run") {
		t.Fatalf("legacy domain-only args=%v, want --url quick tunnel", c.args)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// G2-2/3: fixed without the complete pair is refused with a
// dedicated reason in both cf_state and cf_lasterr, and the
// connector never launches.
func TestBugfix9FFixedIncompleteRefused(t *testing.T) {
	resetStartStateForTest(t)
	calls, _ := bugfix9Stub(t)
	t.Setenv("TUNNEL_MODE", "fixed")

	cases := []struct {
		token, domain, want string
	}{
		{"tok-dummy", "", "nodomain"},
		{"", "fixed.example.test", "notoken"},
		{"", "", "nopair"},
	}
	for _, c := range cases {
		t.Setenv("TUNNEL_SECRET", c.token)
		t.Setenv("PUBLIC_HOST", c.domain)
		if rc := start("http://127.0.0.1:3000"); rc != 1 {
			t.Fatalf("fixed token=%q domain=%q rc=%d, want refusal",
				c.token, c.domain, rc)
		}
		if got := state(); got != c.want {
			t.Fatalf("fixed token=%q domain=%q state=%q, want %q",
				c.token, c.domain, got, c.want)
		}
		if got := bugfix9LastErr(); got != c.want {
			t.Fatalf("fixed token=%q domain=%q lastErr=%q, want %q",
				c.token, c.domain, got, c.want)
		}
		// The caller's cleanup cf_stop must not erase the
		// diagnosis.
		_ = cf_stop()
		if got := state(); got != c.want {
			t.Fatalf("state after cleanup cf_stop=%q, want %q preserved", got, c.want)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("connector launched %d times under fixed-incomplete refusal", n)
	}
}

// G2-2: off/none/disabled never start, and a start asked
// under off stops a connector that is already running.
func TestBugfix9FOffRefusesAndStopsRunning(t *testing.T) {
	resetStartStateForTest(t)
	calls, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")

	for _, mode := range []string{"off", "none", "disabled", "Off"} {
		t.Setenv("TUNNEL_MODE", mode)
		if rc := start("http://127.0.0.1:3000"); rc != 1 {
			t.Fatalf("TUNNEL_MODE=%s start rc=%d, want refusal", mode, rc)
		}
		if got := state(); got != "off" {
			t.Fatalf("TUNNEL_MODE=%s state=%q, want off", mode, got)
		}
		if got := bugfix9LastErr(); got != "off" {
			t.Fatalf("TUNNEL_MODE=%s lastErr=%q, want off", mode, got)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("connector launched %d times under off", n)
	}

	// Running connector + mode flips to off + a stale start
	// ask: refusal stops the old connector.
	t.Setenv("TUNNEL_MODE", "quick")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick start rc=%d", rc)
	}
	_ = bugfix9WaitCapture(t, captured)
	t.Setenv("TUNNEL_MODE", "off")
	if rc := start("http://127.0.0.1:3000"); rc != 1 {
		t.Fatalf("off start over running rc=%d, want refusal", rc)
	}
	mu.Lock()
	stillRunning := running
	mu.Unlock()
	if stillRunning {
		t.Fatal("connector still running after off refusal")
	}
	if got := state(); got != "off" {
		t.Fatalf("state after off refusal=%q, want off", got)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("connector launches=%d, want 1 (off launched nothing)", n)
	}
}

// G2-1+2 integration: fixed+complete pair runs the named
// tunnel with the NEW secret, not the stale TUNNEL_TOKEN a
// previous start published.
func TestBugfix9FFixedPairUsesNewSecretOverStaleToken(t *testing.T) {
	resetStartStateForTest(t)
	_, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_MODE", "fixed")
	t.Setenv("TUNNEL_TOKEN", "stale-dummy")
	t.Setenv("TUNNEL_SECRET", "new-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("fixed+pair start rc=%d, want 0", rc)
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "run") || bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("fixed+pair args=%v, want tunnel run", c.args)
	}
	if c.tokenEnv != "new-dummy" {
		t.Fatalf("connector TUNNEL_TOKEN=%q, want new TUNNEL_SECRET value", c.tokenEnv)
	}
	hostMu.Lock()
	preset := hostname
	hostMu.Unlock()
	if preset != "fixed.example.test" {
		t.Fatalf("fixed preset hostname=%q, want configured domain", preset)
	}
	if strings.Contains(strings.Join(c.args, " "), "new-dummy") {
		t.Fatal("token leaked into connector argv")
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// Quick adopt: a pair appearing in the environ while mode
// stays quick is not a configuration change -- the running
// temporary connector is adopted, not churned into fixed.
func TestBugfix9FQuickAdoptIgnoresPairAppearance(t *testing.T) {
	resetStartStateForTest(t)
	calls, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_MODE", "quick")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick start rc=%d", rc)
	}
	_ = bugfix9WaitCapture(t, captured)
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick adopt start rc=%d, want 0", rc)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("quick adopt churned connector: launches=%d, want 1", n)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}
