package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestVerifyManifest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	raw, _ := json.Marshal(map[string]interface{}{
		"version": 1, "key_id": "driftline-release-test-1",
		"rollback_counter": time.Now().Unix(),
		"expires_at":       time.Now().Add(time.Hour).Unix(),
		"assets":           map[string]string{},
	})
	sig, _ := json.Marshal(map[string]string{
		"alg": "ed25519", "key_id": "driftline-release-test-1",
		"signature": base64.StdEncoding.EncodeToString(
			ed25519.Sign(priv, raw)),
	})
	old := releaseKeys
	defer func() { releaseKeys = old }()
	releaseKeys = nil
	if !verifyManifest(raw, nil) {
		t.Fatal("hash-only era must pass (declared unsigned)")
	}
	releaseKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	if !verifyManifest(raw, sig) {
		t.Fatal("valid signature refused")
	}
	if verifyManifest(raw, nil) {
		t.Fatal("missing signature accepted with keys configured")
	}
	tampered := append([]byte{}, raw...)
	tampered[10] ^= 1
	if verifyManifest(tampered, sig) {
		t.Fatal("tampered manifest accepted")
	}
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	badSig, _ := json.Marshal(map[string]string{
		"alg": "ed25519", "key_id": "driftline-release-test-1",
		"signature": base64.StdEncoding.EncodeToString(
			ed25519.Sign(otherPriv, raw)),
	})
	if verifyManifest(raw, badSig) {
		t.Fatal("wrong-key signature accepted")
	}
}
