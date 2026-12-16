package main

// Fix group H2 regression pins (100-seat hunt):
//  1. TUNNEL_ENABLE=1 + TUNNEL_MODE=off displayed the switch
//     on while the tunnel was off, and an unchanged whole-form
//     save compared equal on both fields so the toggle-on
//     escape hatch (mode tombstone) could never fire.
//  2. A whole-form save applies synchronously before the
//     response is written; the 30s write deadline set before
//     routing expired during a slow rebuild, adminWrite
//     discarded the flush error and reported keep-alive, and
//     the tunnel front answered its own 502 for a landed save.
//  3. CDN_PROTOCOL was in neither the publish list nor the
//     boot replay list, so a console-saved transport never
//     reached the connector environ it reads at cf_start.

import (
	"bufio"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func h2ClearCDNEnv(t *testing.T) {
	t.Helper()
	// Let any async refresh from a previous save land before
	// clearing, same guard as replayPairClearEnv.
	time.Sleep(75 * time.Millisecond)
	for _, key := range []string{"CDN_PROTOCOL", "ARGO_PROTOCOL"} {
		// Exact restore, not bugfix2UnsetEnv: publish/replay
		// write these names into the environ during the case,
		// and a leaked value with its self-published record
		// cleared reads as panel-managed to later tests
		// (CDN field locked, illegal values silently skipped).
		old, had := os.LookupEnv(key)
		_ = os.Unsetenv(key)
		noteSelfPublishedEnv(key, "")
		noteEnvCleared(key, false)
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(key, old)
			} else {
				_ = os.Unsetenv(key)
			}
			noteSelfPublishedEnv(key, "")
			noteEnvCleared(key, false)
		})
	}
}

// --- 1. mode=off display + escape hatch -----------------------------

func TestH2ModeOffDisplayMatrix(t *testing.T) {
	replayPairClearEnv(t)
	bugfix2UnsetEnv(t, "NODE_WS")
	f := adminField{key: "TUNNEL_ENABLE", kind: "toggle"}
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"enable=1 mode=off shows actual off",
			map[string]string{"TUNNEL_ENABLE": "1", "TUNNEL_MODE": "off"}, "0"},
		{"enable=1 mode=none shows actual off",
			map[string]string{"TUNNEL_ENABLE": "1", "TUNNEL_MODE": "none"}, "0"},
		{"enable=1 mode=disabled shows actual off",
			map[string]string{"TUNNEL_ENABLE": "1", "TUNNEL_MODE": "disabled"}, "0"},
		{"enable=1 no mode shows on",
			map[string]string{"TUNNEL_ENABLE": "1"}, "1"},
		{"enable=1 offline still shows stored on",
			map[string]string{"TUNNEL_ENABLE": "1", "OFFLINE_MODE": "1"}, "1"},
		{"enable=1 offline+mode=off shows off",
			map[string]string{"TUNNEL_ENABLE": "1", "OFFLINE_MODE": "1",
				"TUNNEL_MODE": "off"}, "0"},
		{"pair mode=off shows off",
			map[string]string{"TUNNEL_SECRET": "tok",
				"PUBLIC_HOST": "fixed.example.test", "TUNNEL_MODE": "off"}, "0"},
		{"enable=0 mode=off shows off",
			map[string]string{"TUNNEL_ENABLE": "0", "TUNNEL_MODE": "off"}, "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := bugfix3State(t, tc.env)
			if got := s.adminFieldCurrent(f); got != tc.want {
				t.Fatalf("display = %q, want %q", got, tc.want)
			}
		})
	}
	// The form note names the cause and the way back on.
	s := bugfix3State(t, map[string]string{
		"TUNNEL_ENABLE": "1", "TUNNEL_MODE": "off",
	})
	form := s.adminSettingsFormMsg("secret", "/x", "csrf", "")
	if !strings.Contains(form, "隧道模式为 off，隧道实际关闭") ||
		!strings.Contains(form, "拨到开并保存会自动清除 off") {
		t.Fatal("mode=off form note missing")
	}
}

// Panel TUNNEL_ENABLE=1 + TUNNEL_MODE=off: an unchanged save
// stays honestly off (no ownership grab), then toggling the
// displayed-off switch on fires the escape hatch: mode
// tombstone sealed, relay ownership taken, tunnel requested.
func TestH2ModeOffToggleOnEscape(t *testing.T) {
	replayPairClearEnv(t)
	bugfix2UnsetEnv(t, "NODE_WS")
	bugfix2SetEnv(t, "TUNNEL_ENABLE", "1")
	bugfix2SetEnv(t, "TUNNEL_MODE", "off")
	s := bugfix3State(t, nil)
	f := adminField{key: "TUNNEL_ENABLE", kind: "toggle"}
	if got := s.adminFieldCurrent(f); got != "0" {
		t.Fatalf("display = %q, want 0 (actual off)", got)
	}
	if s.tunnelIntent().requested {
		t.Fatal("mode=off tunnel requested")
	}
	// Unchanged whole-form values as displayed.
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"0"}, "TUNNEL_MODE": {"off"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.tunnelIntent().requested || s.adminFieldCurrent(f) != "0" {
		t.Fatal("unchanged save turned the tunnel on")
	}
	if s.relayConsoleOwned() {
		t.Fatal("unchanged save took relay ownership")
	}
	// Toggle on, mode field left at off as displayed.
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"}, "TUNNEL_MODE": {"off"},
	}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{
		"TUNNEL_ENABLE=1", "TUNNEL_MODE=\n", "RELAY_CONSOLE=1",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("settings missing %q:\n%s", want, plain)
		}
	}
	if got := os.Getenv("TUNNEL_MODE"); got != "" {
		t.Fatalf("environ TUNNEL_MODE = %q, want cleared", got)
	}
	if !s.tunnelIntent().requested {
		t.Fatal("escape hatch did not request the tunnel")
	}
	if got := s.adminFieldCurrent(f); got != "1" {
		t.Fatalf("display after escape = %q, want 1", got)
	}
}

// Clearing the mode in the form while the switch submits the
// 0 it displayed under mode=off must stay off (no revival of
// the stored enable=1); a constructed mode-only clear with no
// switch field keeps the stored-switch resume rule.
func TestH2ModeClearHonoursSubmittedSwitchOff(t *testing.T) {
	t.Run("form clear with switch off stays off", func(t *testing.T) {
		replayPairClearEnv(t)
		bugfix2SetEnv(t, "TUNNEL_ENABLE", "1")
		bugfix2SetEnv(t, "TUNNEL_MODE", "off")
		s := bugfix3State(t, nil)
		if _, err := s.adminSave("secret", url.Values{
			"TUNNEL_ENABLE": {"0"}, "TUNNEL_MODE": {""},
		}); err != nil {
			t.Fatal(err)
		}
		if s.tunnelIntent().requested {
			t.Fatal("mode clear revived stored enable=1 over submitted switch off")
		}
		plain := bugfix2SettingsPlain(t, s, "")
		if !strings.Contains(plain, "TUNNEL_ENABLE=0") {
			t.Fatalf("submitted switch off not pinned:\n%s", plain)
		}
	})
	t.Run("constructed mode-only clear resumes stored switch", func(t *testing.T) {
		replayPairClearEnv(t)
		bugfix2SetEnv(t, "TUNNEL_ENABLE", "1")
		bugfix2SetEnv(t, "TUNNEL_MODE", "off")
		s := bugfix3State(t, nil)
		if _, err := s.adminSave("secret", url.Values{
			"TUNNEL_MODE": {""},
		}); err != nil {
			t.Fatal(err)
		}
		if !s.tunnelIntent().requested {
			t.Fatal("mode-only clear did not resume stored enable=1")
		}
	})
}

// --- 2. adminWrite deadline + honest failure ------------------------

type h2OrderWriter struct {
	extended *bool
	sawFirst *bool
	buf      strings.Builder
}

func (w *h2OrderWriter) Write(p []byte) (int, error) {
	if !*w.sawFirst {
		*w.sawFirst = true
		if !*w.extended {
			return 0, errors.New("bytes written before extendWrite")
		}
	}
	return w.buf.Write(p)
}

type h2FailWriter struct{}

func (h2FailWriter) Write(p []byte) (int, error) {
	return 0, errors.New("write deadline exceeded")
}

func TestH2AdminWriteExtendsAndReportsFailure(t *testing.T) {
	s := &runtimeState{}
	// Success: deadline extended before the first byte, keep
	// honoured both ways.
	for _, keep := range []bool{true, false} {
		extended, sawFirst := false, false
		extends := 0
		req := &requestHead{method: "GET", extendWrite: func() {
			extended = true
			extends++
		}}
		w := &h2OrderWriter{extended: &extended, sawFirst: &sawFirst}
		bw := bufio.NewWriterSize(w, 16)
		if got := s.adminWrite(bw, req, 200,
			adminPage("已保存", "<p>ok</p>"), nil, keep); got != keep {
			t.Fatalf("keep=%v: adminWrite returned %v", keep, got)
		}
		if extends != 1 {
			t.Fatalf("extendWrite called %d times, want 1", extends)
		}
		if !strings.Contains(w.buf.String(), "200") ||
			!strings.Contains(w.buf.String(), "no-store") {
			t.Fatalf("response malformed: %q", w.buf.String())
		}
	}
	// Failure: extend still happens first, and the result is
	// close, never a false keep-alive over a truncated frame.
	extends := 0
	req := &requestHead{method: "POST", extendWrite: func() { extends++ }}
	bw := bufio.NewWriterSize(h2FailWriter{}, 16)
	if got := s.adminWrite(bw, req, 303,
		adminPage("已保存", "<p>ok</p>"),
		[]headerPair{{"Location", "/x?saved=1"}}, true); got {
		t.Fatal("write failure reported keep-alive")
	}
	if extends != 1 {
		t.Fatalf("extendWrite called %d times on failure path, want 1", extends)
	}
	// Nil extendWrite (test-built request) must not panic.
	bw = bufio.NewWriterSize(&strings.Builder{}, 4096)
	if got := s.adminWrite(bw, &requestHead{method: "GET"}, 200,
		adminPage("x", "y"), nil, true); !got {
		t.Fatal("nil extendWrite success reported close")
	}
}

// --- 3. CDN_PROTOCOL publish + replay -------------------------------

func TestH2CDNReplayMatrix(t *testing.T) {
	cases := []struct {
		name  string
		env   map[string]string
		saved map[string]string
		want  map[string]string
	}{
		{"no marker, environ empty fills",
			nil,
			map[string]string{"CDN_PROTOCOL": "quic"},
			map[string]string{"CDN_PROTOCOL": "quic"}},
		{"no marker, panel canonical wins",
			map[string]string{"CDN_PROTOCOL": "http2"},
			map[string]string{"CDN_PROTOCOL": "quic"},
			map[string]string{"CDN_PROTOCOL": "http2"}},
		{"no marker, panel alias wins",
			map[string]string{"ARGO_PROTOCOL": "auto"},
			map[string]string{"CDN_PROTOCOL": "quic"},
			map[string]string{"CDN_PROTOCOL": "", "ARGO_PROTOCOL": "auto"}},
		{"marker, console wins and alias cleared, case normalised",
			map[string]string{"CDN_PROTOCOL": "http2", "ARGO_PROTOCOL": "auto"},
			map[string]string{"RELAY_CONSOLE": "1", "CDN_PROTOCOL": "QUIC"},
			map[string]string{"CDN_PROTOCOL": "quic", "ARGO_PROTOCOL": ""}},
		{"marker, empty saved is not a tombstone",
			map[string]string{"CDN_PROTOCOL": "http2"},
			map[string]string{"RELAY_CONSOLE": "1", "CDN_PROTOCOL": ""},
			map[string]string{"CDN_PROTOCOL": "http2"}},
		{"garbage saved does not replay",
			nil,
			map[string]string{"CDN_PROTOCOL": "bogus"},
			map[string]string{"CDN_PROTOCOL": ""}},
		{"mode=off still replays transport for later hot enable",
			nil,
			map[string]string{"TUNNEL_MODE": "off", "CDN_PROTOCOL": "auto"},
			map[string]string{"CDN_PROTOCOL": "auto"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayPairClearEnv(t)
			h2ClearCDNEnv(t)
			for k, v := range tc.env {
				bugfix2SetEnv(t, k, v)
			}
			applyBootSettingsReplay(tc.saved)
			for k, want := range tc.want {
				if got := os.Getenv(k); got != want {
					t.Errorf("environ %s = %q, want %q", k, got, want)
				}
			}
		})
	}
	// Replayed value is recorded self-published, so the boot
	// snapshot does not reclassify it as a panel copy and
	// lock/strip the console field.
	t.Run("replayed transport is self-published", func(t *testing.T) {
		replayPairClearEnv(t)
		h2ClearCDNEnv(t)
		applyBootSettingsReplay(map[string]string{"CDN_PROTOCOL": "quic"})
		if !isSelfPublishedEnv("CDN_PROTOCOL", "quic") {
			t.Fatal("replayed CDN_PROTOCOL not recorded self-published")
		}
	})
}

func TestH2CDNPublish(t *testing.T) {
	t.Run("publishRelayEnv mirrors and clears alias", func(t *testing.T) {
		h2ClearCDNEnv(t)
		bugfix2SetEnv(t, "ARGO_PROTOCOL", "auto")
		publishRelayEnv(map[string]string{"CDN_PROTOCOL": "quic"})
		if got := os.Getenv("CDN_PROTOCOL"); got != "quic" {
			t.Fatalf("environ CDN_PROTOCOL = %q, want quic", got)
		}
		if got := os.Getenv("ARGO_PROTOCOL"); got != "" {
			t.Fatalf("stale ARGO_PROTOCOL = %q, want cleared", got)
		}
		if !isSelfPublishedEnv("CDN_PROTOCOL", "quic") {
			t.Fatal("published CDN_PROTOCOL not recorded self-published")
		}
	})
	// A transport-only console save publishes immediately (next
	// connector restart uses it) without taking relay ownership.
	t.Run("transport-only save publishes, no relay marker", func(t *testing.T) {
		replayPairClearEnv(t)
		h2ClearCDNEnv(t)
		s := bugfix3State(t, nil)
		restart, err := s.adminSave("secret", url.Values{
			"CDN_PROTOCOL": {"quic"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !restart {
			t.Fatal("CDN_PROTOCOL change did not claim restart-required")
		}
		if got := os.Getenv("CDN_PROTOCOL"); got != "quic" {
			t.Fatalf("environ CDN_PROTOCOL = %q, want quic", got)
		}
		plain := bugfix2SettingsPlain(t, s, "")
		if !strings.Contains(plain, "CDN_PROTOCOL=quic") {
			t.Fatalf("settings missing CDN_PROTOCOL:\n%s", plain)
		}
		if strings.Contains(plain, "RELAY_CONSOLE=1") {
			t.Fatalf("transport-only save took relay ownership:\n%s", plain)
		}
	})
}
