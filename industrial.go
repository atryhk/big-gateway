package main

import (
	"log"
	"strconv"
	"strings"
	"time"
)

// Industrial upgrade (Boss moves, selective): credential rotation
// grace + optional honeypot + secret zeroize audit helpers.
//
// Rotation: ACCESS_TOKEN is the current subscription token.
// ACCESS_TOKEN_PREV keeps the previous token valid until
// ACCESS_TOKEN_PREV_UNTIL (unix seconds; empty/0 = no grace), so
// rotating the token does not instantly break imported clients.
// Node UUID rotation stays manual (console field) because it
// invalidates every imported subscription by construction.
//
// Honeypot: HONEYPOT_TOKEN is a format-valid credential the real
// business never uses. If a request presents it, someone read it
// from memory/state they should not have: log loudly and (when
// notifications are on) alert. Default is alert-only, never
// self-destruct, so a false positive cannot kill the node.
// Empty (default) disables the honeypot entirely.

// zeroizeBytes overwrites a secret-bearing buffer in place. Go
// strings are immutable and cannot be wiped; this covers the
// []byte copies made for hashing/comparison so plaintext-derived
// material does not linger past its use window.
func zeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// subTokenAccepted reports whether tok may fetch the subscription:
// current token, or previous token inside its grace window.
// A honeypot hit is reported and never accepted.
func (s *runtimeState) subTokenAccepted(tok string) bool {
	want := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", ""))
	if want == "" {
		return true
	}
	if s.tokenOK(tok, want) {
		return true
	}
	if prev := strings.TrimSpace(s.getEnv("ACCESS_TOKEN_PREV", "")); prev != "" && prev != want {
		until, _ := strconv.ParseInt(strings.TrimSpace(s.getEnv("ACCESS_TOKEN_PREV_UNTIL", "")), 10, 64)
		if until > time.Now().Unix() && s.tokenOK(tok, prev) {
			return true
		}
	}
	s.checkHoneypot(tok)
	return false
}

func (s *runtimeState) checkHoneypot(tok string) {
	hp := strings.TrimSpace(s.getEnv("HONEYPOT_TOKEN", ""))
	if hp == "" || tok == "" {
		return
	}
	if s.tokenOK(tok, hp) {
		log.Printf("security: honeypot credential presented; possible unauthorized memory/state read")
		if s.tgNotifyEnabled() {
			go s.notifyHoneypot()
		}
	}
}

// notifyHoneypot alerts via the existing notification channel.
// Alert-only by design: no credential is revoked automatically.
func (s *runtimeState) notifyHoneypot() {
	_ = s.sendTelegramNotification("security alert: honeypot credential presented; possible unauthorized memory/state read; rotate credentials")
}
