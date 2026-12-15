package main

// Manifest signature check for the net module supply path.
// releaseKeys is empty until the signing ceremony fills it (see
// docs/abi-v1.md sibling runbook in the night-build ledger):
// while empty, the manifest digest is trusted on hash alone and
// the console log says so plainly. Once a key is configured, a
// missing or invalid signature refuses the manifest outright --
// verify-if-present becomes fail-closed with no code change.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

var releaseKeys []string

type netManifestEnvelope struct {
	Version         int    `json:"version"`
	KeyID           string `json:"key_id"`
	RollbackCounter int64  `json:"rollback_counter"`
	ExpiresAt       int64  `json:"expires_at"`
}

type netManifestSignature struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// verifyManifest returns true when the manifest may be trusted:
// no keys configured (hash-only era, declared), or a valid,
// unexpired ed25519 signature from a configured key.
func verifyManifest(raw, sigRaw []byte) bool {
	if len(releaseKeys) == 0 {
		return true
	}
	var env netManifestEnvelope
	var sig netManifestSignature
	if json.Unmarshal(raw, &env) != nil ||
		json.Unmarshal(sigRaw, &sig) != nil {
		return false
	}
	if env.Version != 1 || sig.Alg != "ed25519" ||
		env.KeyID == "" || sig.KeyID != env.KeyID ||
		env.RollbackCounter <= 0 || env.ExpiresAt <= 0 ||
		time.Now().Unix() > env.ExpiresAt {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(sig.Signature))
	if err != nil {
		return false
	}
	for _, encoded := range releaseKeys {
		pub, err := base64.StdEncoding.DecodeString(
			strings.TrimSpace(encoded))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		// key_id binds the verifying key's fingerprint, same
		// derivation as the launchers: a renamed/impersonated
		// id refuses even with a valid signature.
		sum := sha256.Sum256(pub)
		if env.KeyID != "driftline-release-big-"+hex.EncodeToString(sum[:])[:12] {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pub), raw, signature) {
			return true
		}
	}
	return false
}
