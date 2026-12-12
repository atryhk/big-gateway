package main

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func adminTestState(t *testing.T) *runtimeState {
	t.Helper()
	adminFailDelay = func(int) {}
	adminState.dropAllSessions()
	adminState.mu.Lock()
	adminState.failures = make(map[string]*adminFailure)
	adminState.mu.Unlock()
	dir := t.TempDir()
	return &runtimeState{
		port: 10385, baseDir: dir,
		runtimeDir:   filepath.Join(dir, ".local", "state"),
		envOverrides: make(map[string]string),
	}
}

func adminCookieFrom(t *testing.T, resp string) string {
	t.Helper()
	m := regexp.MustCompile(`driftline_admin=([0-9a-f]+)`).FindStringSubmatch(resp)
	if m == nil {
		t.Fatalf("no session cookie in %q", resp)
	}
	return "driftline_admin=" + m[1]
}

func adminCSRF(t *testing.T, resp string) string {
	t.Helper()
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`).FindStringSubmatch(resp)
	if m == nil {
		t.Fatalf("no csrf in %q", resp)
	}
	return m[1]
}

// loginAndChange drives default-password login + forced change and
// returns a session cookie for the given door.
func loginAndChange(t *testing.T, s *runtimeState, base string) string {
	t.Helper()
	resp := driftRespond(t, s, "POST", base+"/login", "192.0.2.40:1", nil,
		"password="+url.QueryEscape(adminDefaultPassword))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("default login = %q", statusLine(resp))
	}
	cookie := adminCookieFrom(t, resp)
	// Settings are blocked until the password changes.
	resp = driftRespond(t, s, "GET", base, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	if !strings.Contains(resp, "首次登录请先修改默认口令") {
		t.Fatalf("must-change gate missing: %q", respBody(resp))
	}
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", base+"/password", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&new_password="+url.QueryEscape("correct horse battery"))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("password change = %q %q", statusLine(resp), respBody(resp))
	}
	return adminCookieFrom(t, resp)
}

func TestAdminDualDoorsAndSave(t *testing.T) {
	s := adminTestState(t)
	secret := s.adminSecretPath()
	if secret == "" || secret == "/admin" {
		t.Fatalf("secret path = %q", secret)
	}
	cookie := loginAndChange(t, s, "/admin")

	// Ordinary door: game settings only, no node variables.
	resp := driftRespond(t, s, "GET", "/admin", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, want := range []string{"bot 暖场", "UDP 游戏回包"} {
		if !strings.Contains(resp, want) {
			t.Errorf("/admin missing %q", want)
		}
	}
	for _, banned := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "中继接入"} {
		if strings.Contains(resp, banned) {
			t.Errorf("/admin leaks node field %q", banned)
		}
	}
	// Save a game setting: hot through envOverrides + sealed file.
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", "/admin/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&SIM_PLAYERS=0&SIM_LEVEL=lively&UDP_GAME=0")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("game save = %q", statusLine(resp))
	}
	if s.getEnv("SIM_PLAYERS", "") != "0" || s.getEnv("SIM_LEVEL", "") != "lively" {
		t.Fatalf("game settings not live: %q %q",
			s.getEnv("SIM_PLAYERS", ""), s.getEnv("SIM_LEVEL", ""))
	}
	raw, err := os.ReadFile(filepath.Join(s.baseDir, "driftline-settings.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SIM_LEVEL") {
		t.Fatal("settings file not sealed")
	}
	if plain, ok := unsealEnv(raw); !ok || !strings.Contains(string(plain), "SIM_LEVEL=lively") {
		t.Fatalf("sealed settings round-trip failed ok=%v", ok)
	}

	// Operator door needs its own login scope: the /admin session
	// (scope admin) must not open it.
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	if !strings.Contains(resp, "管理员登录") {
		t.Fatalf("admin session opened secret door: %q", respBody(resp))
	}
	resp = driftRespond(t, s, "POST", secret+"/login", "192.0.2.40:1", nil,
		"password="+url.QueryEscape("correct horse battery"))
	cookie = adminCookieFrom(t, resp)
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, want := range []string{"中继接入", "中继凭据", "小规格模式"} {
		if !strings.Contains(resp, want) {
			t.Errorf("secret door missing %q", want)
		}
	}
	// Relay toggle on: want-file for the launcher + core state flip.
	csrf = adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&TUNNEL_ENABLE=1&TUNNEL_SECRET="+url.QueryEscape("tok-secret-value"))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("relay save = %q %q", statusLine(resp), respBody(resp))
	}
	want, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(want), "on ") {
		t.Fatalf("relay want = %q err=%v", want, err)
	}
	if s.disableArgo {
		t.Fatal("core still has relay disabled after toggle on")
	}
	// Sensitive value never echoed back.
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	if strings.Contains(resp, "tok-secret-value") {
		t.Fatal("secret value echoed in panel")
	}
	if !strings.Contains(resp, "已设置") {
		t.Fatal("secret set-state not shown")
	}
	// Toggle off: want-file off, core disabled.
	csrf = adminCSRF(t, resp)
	driftRespond(t, s, "POST", secret+"/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&TUNNEL_ENABLE=0")
	want, _ = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if !strings.HasPrefix(string(want), "off ") || !s.disableArgo {
		t.Fatalf("relay off: want=%q disableArgo=%v", want, s.disableArgo)
	}
}

func TestAdminCSRFAndLockout(t *testing.T) {
	s := adminTestState(t)
	cookie := loginAndChange(t, s, "/admin")
	resp := driftRespond(t, s, "POST", "/admin/save", "192.0.2.41:1",
		map[string]string{"Cookie": cookie}, "SIM_PLAYERS=0")
	if !strings.Contains(statusLine(resp), " 403 ") {
		t.Fatalf("save without csrf = %q, want 403", statusLine(resp))
	}
	// Operator door locks after 5 failures (stricter than /admin's 10).
	secret := s.adminSecretPath()
	for i := 0; i < 5; i++ {
		driftRespond(t, s, "POST", secret+"/login", "192.0.2.42:1", nil, "password=wrong")
	}
	resp = driftRespond(t, s, "POST", secret+"/login", "192.0.2.42:1", nil,
		"password="+url.QueryEscape("correct horse battery"))
	if !strings.Contains(statusLine(resp), " 429 ") {
		t.Fatalf("locked secret login = %q, want 429", statusLine(resp))
	}
}

func TestAdminEnvManagedWins(t *testing.T) {
	s := adminTestState(t)
	t.Setenv("SIM_LEVEL", "quiet")
	cookie := loginAndChange(t, s, "/admin")
	resp := driftRespond(t, s, "GET", "/admin", "192.0.2.43:1",
		map[string]string{"Cookie": cookie}, "")
	if !strings.Contains(resp, "由面板环境变量接管") {
		t.Fatal("env-managed note missing")
	}
	csrf := adminCSRF(t, resp)
	driftRespond(t, s, "POST", "/admin/save", "192.0.2.43:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&SIM_LEVEL=lively&SIM_PLAYERS=1")
	if got := s.envOverrides["SIM_LEVEL"]; got != "" {
		t.Fatalf("env-managed field written to settings: %q", got)
	}
	if s.getEnv("SIM_LEVEL", "") != "quiet" {
		t.Fatal("environment no longer wins")
	}
}
