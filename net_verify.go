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
	"fmt"
	"strconv"
	"strings"
	"time"
)

var releaseKeys []string

// envelopeInt64 is a manifest envelope integer in the one
// spelling every segment accepts: a plain decimal integer
// inside the JS safe-integer range. The py launcher refuses
// integral floats (type(counter) is not int: 5.0/1e3 out),
// the node launcher refuses magnitudes past 2^53-1
// (Number.isSafeInteger), and bool version is out in node/Go
// (py's True==1 is the outlier). fix6's flexInt64 accepted
// 1.0/5.0/1e3 in Go on the mistaken premise both launchers
// did (hunt8 team15 P3-4), splitting the segments on a
// manifest the py launcher had already rejected. The signer
// only ever produces plain integers, so strictness costs
// nothing and unifies the口径.
type envelopeInt64 int64

func (f *envelopeInt64) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > 9007199254740991 || n < -9007199254740991 {
		return fmt.Errorf("not a plain safe envelope integer: %s", s)
	}
	*f = envelopeInt64(n)
	return nil
}

type netManifestEnvelope struct {
	Version         envelopeInt64 `json:"version"`
	KeyID           string        `json:"key_id"`
	RollbackCounter envelopeInt64 `json:"rollback_counter"`
	ExpiresAt       envelopeInt64 `json:"expires_at"`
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
		time.Now().Unix() > int64(env.ExpiresAt) {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(sig.Signature))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	// A malformed configured key (bad base64, wrong length)
	// is skipped, never fatal: one mistyped key during
	// rotation must not brick verification for the good keys
	// behind it.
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
