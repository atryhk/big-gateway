package main

import (
	"sync"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

type fakeNetPlugin struct {
	mu       sync.Mutex
	started  int
	stopped  int
	hostVal  string
	stateVal string
}

func (f *fakeNetPlugin) start(origin string) int { f.started++; return 0 }
func (f *fakeNetPlugin) stop() int               { f.stopped++; return 0 }
func (f *fakeNetPlugin) setHost(h string) {
	f.mu.Lock()
	f.hostVal = h
	f.mu.Unlock()
}
func (f *fakeNetPlugin) host() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hostVal
}
func (f *fakeNetPlugin) state() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stateVal != "" {
		return f.stateVal
	}
	if f.hostVal != "" {
		return "up"
	}
	return "noanswer"
}

func TestParseRelayWant(t *testing.T) {
	action, gen := parseRelayWant("on abc123\n")
	if action != "on" || gen != "abc123" {
		t.Fatalf("got %q %q", action, gen)
	}
	if action, _ := parseRelayWant("  "); action != "" {
		t.Fatalf("empty body action %q", action)
	}
}

func TestManifestDigest(t *testing.T) {
	body := []byte(`{"assets":[{"name":"net-x86.so","sha256":"AB12"},{"name":"engine-x86.so","sha256":"cd34"}]}`)
	if got := manifestDigest(body, "net-x86.so"); got != "ab12" {
		t.Fatalf("digest %q", got)
	}
	if got := manifestDigest(body, "net-arm.so"); got != "" {
		t.Fatalf("missing digest %q", got)
	}
	if got := manifestDigest([]byte("nope"), "net-x86.so"); got != "" {
		t.Fatalf("bad body digest %q", got)
	}
}

// clearTunnelIntentEnv isolates manager mechanics from tunnel
// intent leaked into the process env by earlier tests (admin save
// publishes TUNNEL_ENABLE=0): m.apply now refuses on/restart under
// a soft explicit off, which is the gate under test in reach_test,
// not here.
func clearTunnelIntentEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"TUNNEL_MODE", "TUNNEL_ENABLE", "TUNNEL_SECRET",
		"PUBLIC_HOST", "ARGO_DOMAIN", "OFFLINE_MODE", "DISABLE_ARGO", "NODE_WS"} {
		t.Setenv(k, "")
		if prev, had := buildDefaultValue(k); had {
			setBuildDefault(k, "")
			t.Cleanup(func() { setBuildDefault(k, prev) })
		}
	}
}

func TestNetManagerToggle(t *testing.T) {
	clearTunnelIntentEnv(t)
	prev, had := os.LookupEnv("LINK_FAIL")
	t.Cleanup(func() {
		if had {
			os.Setenv("LINK_FAIL", prev)
		} else {
			os.Unsetenv("LINK_FAIL")
		}
	})
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &fakeNetPlugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	if fake.started != 1 || !m.running {
		t.Fatalf("started=%d running=%v", fake.started, m.running)
	}
	// Second "on" while running is a no-op.
	m.apply("on")
	if fake.started != 1 {
		t.Fatalf("double start %d", fake.started)
	}
	m.apply("off")
	if fake.stopped != 1 || m.running {
		t.Fatalf("stopped=%d running=%v", fake.stopped, m.running)
	}
	if got := os.Getenv("LINK_FAIL"); got != "off" {
		t.Fatalf("LINK_FAIL=%q", got)
	}
	m.apply("restart")
	if fake.started != 2 || !m.running {
		t.Fatalf("restart started=%d running=%v", fake.started, m.running)
	}
	m.apply("off")
}

func TestNetManagerLoadFailure(t *testing.T) {
	clearTunnelIntentEnv(t)
	prev, had := os.LookupEnv("LINK_FAIL")
	t.Cleanup(func() {
		if had {
			os.Setenv("LINK_FAIL", prev)
		} else {
			os.Unsetenv("LINK_FAIL")
		}
	})
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	m := &netManager{s: s, load: func() (netPlugin, string) { return nil, "download" }}
	m.apply("on")
	if m.running {
		t.Fatal("running after load failure")
	}
	if got := os.Getenv("LINK_FAIL"); got != "download" {
		t.Fatalf("LINK_FAIL=%q", got)
	}
}

func TestLoadNetPluginStreamRefusesBadDigest(t *testing.T) {
	// Hash is verified while streaming into the memfd, before any
	// dlopen: a mismatched module is refused, never mapped.
	plugin, reason := loadNetPluginStream(strings.NewReader("not an elf"), strings.Repeat("0", 64))
	if plugin != nil || reason != "refused" {
		t.Fatalf("plugin=%v reason=%q", plugin, reason)
	}
	// Correct digest of a non-ELF body reaches dlopen and fails as load.
	sum := sha256.Sum256([]byte("not an elf"))
	plugin, reason = loadNetPluginStream(strings.NewReader("not an elf"), hex.EncodeToString(sum[:]))
	if plugin != nil || reason != "load" {
		t.Fatalf("plugin=%v reason=%q", plugin, reason)
	}
}
