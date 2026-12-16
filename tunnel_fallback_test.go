package main

import (
	"os"
	"testing"
)

// 2026-12-16 regression: restart came up with only the two
// direct nodes. Stock shapes that must not kill the tunnel:
// empty TUNNEL_ENABLE in console-owned settings, a complete
// pair that cannot register, legacy config-refusal words.
func TestTunnelFallbackStockShapes(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{
		"RELAY_CONSOLE": "1",
		"TUNNEL_ENABLE": "",
	}}
	if v, ok := s.ownedSettingsValue("TUNNEL_ENABLE"); ok {
		t.Fatalf("empty TUNNEL_ENABLE owned as %q, want fallthrough to default", v)
	}
	s.envOverrides["TUNNEL_ENABLE"] = "0"
	if v, ok := s.ownedSettingsValue("TUNNEL_ENABLE"); !ok || v != "0" {
		t.Fatalf("explicit off = %q,%v want 0,true", v, ok)
	}
	for _, w := range []string{"nodomain", "notoken", "nopair", "manifest", "refused"} {
		if hardConnectorFailure(w) {
			t.Fatalf("%s must be watchdog-retryable, not terminal", w)
		}
	}
}

func TestMaybeFixedFallbackClearsEnvironPair(t *testing.T) {
	t.Setenv("TUNNEL_SECRET", "dummy-token")
	t.Setenv("PUBLIC_HOST", "fixed.example.com")
	t.Setenv("CDN_PROTOCOL", "quic")
	s := &runtimeState{envOverrides: map[string]string{}}
	if !s.maybeFixedFallback() {
		t.Fatal("complete pair: fallback did not trigger")
	}
	if os.Getenv("TUNNEL_SECRET") != "" || os.Getenv("PUBLIC_HOST") != "" {
		t.Fatal("pair still in environ after fallback")
	}
	if os.Getenv("CDN_PROTOCOL") != "http2" {
		t.Fatal("fallback must force http2")
	}
	if s.maybeFixedFallback() {
		t.Fatal("fallback must trigger once per run")
	}
	// Republish must not resurrect the dead pair.
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["TUNNEL_SECRET"] = "dummy-token"
	s.envOverrides["PUBLIC_HOST"] = "fixed.example.com"
	s.republishConfiguredFixedHost()
	defer func() {
		_ = envUnset("CDN_PROTOCOL")
		noteSelfPublishedEnv("CDN_PROTOCOL", "")
	}()
	if os.Getenv("TUNNEL_SECRET") != "" {
		t.Fatal("republish resurrected dead pair behind fallback")
	}
}
