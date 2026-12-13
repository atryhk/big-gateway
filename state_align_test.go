package main

// Patrol-cats state alignment: store .db -> .json dual-read migration,
// engine cache .c3 -> driftline-cache.db, leaderboard file present from
// first load, and restart recovery across all three.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreLegacyDBMigratesToJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".c4")
	identity := []byte("11111111-2222-3333-4444-555555555555\n")
	sealed, err := sealState(identity)
	if err != nil {
		t.Fatal(err)
	}
	doc := storeDoc{Version: 1, Entries: map[string]string{
		"arena-id": base64.StdEncoding.EncodeToString(sealed),
	}}
	body, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, legacyStoreFileName), body, 0600); err != nil {
		t.Fatal(err)
	}
	// Read through the legacy name: identity intact.
	got, ok := readStateFile(path)
	if !ok || string(got) != string(identity) {
		t.Fatalf("legacy store read = %q, %v", got, ok)
	}
	// A write lands under the new name and removes the legacy file.
	if err := writeSealedState(path, identity); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, storeFileName)); err != nil {
		t.Fatalf("new store name missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, legacyStoreFileName)); !os.IsNotExist(err) {
		t.Fatalf("legacy store name still present")
	}
	// Restart recovery: a fresh read still returns the identity.
	got, ok = readStateFile(path)
	if !ok || string(got) != string(identity) {
		t.Fatalf("post-migration read = %q, %v", got, ok)
	}
}

func TestCacheLegacyNameMigrates(t *testing.T) {
	dir := t.TempDir()
	s := &runtimeState{runtimeDir: dir}
	if err := os.WriteFile(filepath.Join(dir, ".c3"), []byte("cache-bytes"), 0660); err != nil {
		t.Fatal(err)
	}
	got := s.statePath("cache.db")
	if filepath.Base(got) != "driftline-cache.db" {
		t.Fatalf("cache path = %s", got)
	}
	raw, err := os.ReadFile(got)
	if err != nil || string(raw) != "cache-bytes" {
		t.Fatalf("migrated cache = %q, %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".c3")); !os.IsNotExist(err) {
		t.Fatalf("legacy cache name still present")
	}
}

func TestLeaderboardFileAppearsOnFirstLoad(t *testing.T) {
	dir := t.TempDir()
	s := &runtimeState{runtimeDir: dir}
	st := s.driftState()
	if st.scoreCount() != 0 {
		t.Fatalf("fresh board not empty")
	}
	raw, err := os.ReadFile(filepath.Join(dir, driftlineStateFile))
	if err != nil {
		t.Fatalf("leaderboard file absent after first load: %v", err)
	}
	var stored struct {
		Scores []scoreEntry `json:"scores"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("leaderboard file not valid JSON: %v", err)
	}
	// Score persists and survives a restart (fresh state object).
	if _, persisted := st.addScore(dir, "pilot", 42); !persisted {
		t.Fatalf("score not persisted")
	}
	s2 := &runtimeState{runtimeDir: dir}
	if s2.driftState().scoreCount() != 1 {
		t.Fatalf("score lost across restart")
	}
}
