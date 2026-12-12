// Focused dynamic check (launcher-dynamic work): env UUID override path.
// Fake UUID/IP only. Verifies the env-UUID escape hatch from IP-derived UUIDs.
package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestUUIDEnvOverride(t *testing.T) {
	const override = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	const otherIP = "198.51.100.23" // TEST-NET-2

	// Case 1: UUID env set -> uuid is the env value, subscription uses it.
	s1 := simBoot(t, map[string]string{"UUID": override})
	if s1.uuid != override {
		t.Fatalf("env UUID: got uuid %q, want %q", s1.uuid, override)
	}
	nodes := simDecode(t, s1)
	if len(nodes) != 2 {
		t.Fatalf("env UUID: got %d nodes, want 2", len(nodes))
	}
	if !strings.Contains(nodes[0], override) || !strings.Contains(nodes[1], override) {
		t.Fatalf("env UUID: subscription nodes do not carry override uuid:\n%s", strings.Join(nodes, "\n"))
	}
	t.Logf("case1 env-override: uuid=%s, both nodes carry it", s1.uuid)

	// Case 2: UUID env unset -> UUID is derived from the (fake) panel IP,
	// stable across boots, and different from the override.
	s2 := simBoot(t, map[string]string{"UUID": "", "SERVER_IP": otherIP})
	s2.serverIP = otherIP
	want := uuidFromSeed("ip|" + otherIP)
	if s2.uuid != want {
		t.Fatalf("no env UUID: got uuid %q, want derived %q", s2.uuid, want)
	}
	if s2.uuid == override {
		t.Fatalf("no env UUID: derived uuid equals the override (override leaked)")
	}
	nodes2 := simDecode(t, s2)
	if !strings.Contains(nodes2[0], want) || !strings.Contains(nodes2[1], want) {
		t.Fatalf("no env UUID: subscription nodes do not carry derived uuid:\n%s", strings.Join(nodes2, "\n"))
	}
	// Re-boot with the same IP: derived UUID must be identical.
	s3 := simBoot(t, map[string]string{"UUID": "", "SERVER_IP": otherIP})
	s3.serverIP = otherIP
	if s3.uuid != want {
		t.Fatalf("no env UUID: second boot uuid %q != first %q", s3.uuid, want)
	}
	t.Logf("case2 ip-derived: uuid=%s stable across boots, differs from override", s2.uuid)
	_ = base64.StdEncoding
}
