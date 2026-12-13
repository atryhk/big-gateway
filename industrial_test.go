package main

import (
	"os"
	"strconv"
	"testing"
	"time"
)

func TestSubTokenRotationGrace(t *testing.T) {
	s := &runtimeState{}
	t.Setenv("ACCESS_TOKEN", "new-token")
	t.Setenv("ACCESS_TOKEN_PREV", "old-token")
	t.Setenv("ACCESS_TOKEN_PREV_UNTIL", strconv.FormatInt(time.Now().Unix()+3600, 10))
	if !s.subTokenAccepted("new-token") || !s.subTokenAccepted("old-token") {
		t.Fatal("current and grace tokens must be accepted")
	}
	if s.subTokenAccepted("wrong") {
		t.Fatal("wrong token accepted")
	}
	t.Setenv("ACCESS_TOKEN_PREV_UNTIL", strconv.FormatInt(time.Now().Unix()-10, 10))
	if s.subTokenAccepted("old-token") {
		t.Fatal("expired grace token accepted")
	}
}

func TestHoneypotNeverAccepted(t *testing.T) {
	s := &runtimeState{}
	t.Setenv("ACCESS_TOKEN", "real-token")
	t.Setenv("HONEYPOT_TOKEN", "decoy-token")
	if s.subTokenAccepted("decoy-token") {
		t.Fatal("honeypot token must never be accepted")
	}
	_ = os.Getenv
}

func TestZeroizeBytes(t *testing.T) {
	b := []byte("secret")
	zeroizeBytes(b)
	for _, c := range b {
		if c != 0 {
			t.Fatal("buffer not zeroized")
		}
	}
}
