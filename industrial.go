package main

import (
	"html"
	"log"
	"os"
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

// --- Instance identity for notifications -------------------------------
//
// One operator runs many mice and every alert lands in the same chat,
// so a bare "honeypot presented" does not say WHICH mouse rang. Every
// notification therefore carries an identity line: instance name,
// form, host and time. The name is operator-chosen (NOTIFY_NAME in
// the console or environment, alias INSTANCE_NAME); without one it
// falls back to the node prefix, then the machine hostname, and the
// host falls back through the addresses the runtime already knows.
// No network I/O here: an alert must never block on a probe, and the
// identity must never carry a secret (name/host/form/time only).

// cleanNotifyLabel trims a label to one short printable line so a
// typed name cannot break the message layout.
func cleanNotifyLabel(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	r := []rune(v)
	if len(r) > 48 {
		r = r[:48]
	}
	return strings.TrimSpace(string(r))
}

// notifyForm names the deployment form plus tunnel mode, e.g.
// "thin/quick", "classic/fixed", "offline".
func (s *runtimeState) notifyForm() string {
	form := "classic"
	switch {
	case s.offlineMode():
		form = "offline"
	case s.pluginMode():
		form = "thin"
	}
	s.mu.RLock()
	mode := strings.TrimSpace(s.tunnelMode)
	disabled := s.disableArgo
	s.mu.RUnlock()
	if disabled || mode == "" {
		return form
	}
	return form + "/" + mode
}

// notifyIdentityAt renders the identity line at a given instant
// (split out so tests can pin the clock).
func (s *runtimeState) notifyIdentityAt(now time.Time) string {
	name := cleanNotifyLabel(s.getEnv("NOTIFY_NAME", ""))
	if name == "" {
		name = cleanNotifyLabel(s.getEnv("NODE_PREFIX", ""))
	}
	hostname, _ := os.Hostname()
	if name == "" {
		name = cleanNotifyLabel(hostname)
	}
	if name == "" {
		name = "未命名"
	}
	s.mu.RLock()
	serverIP := strings.TrimSpace(s.serverIP)
	argo := strings.TrimSpace(s.argoDomain)
	if argo == "" {
		argo = strings.TrimSpace(s.tunnelHost)
	}
	port := s.port
	s.mu.RUnlock()
	host := s.manualNodeHost()
	withPort := true
	if host == "" {
		host = serverIP
	}
	if host == "" {
		host = argo
		withPort = false // relay name is dialled on 443, not s.port
	}
	if host == "" {
		host = cleanNotifyLabel(s.getEnv("PUBLIC_HOST", ""))
		withPort = false
	}
	if host == "" {
		host = cleanNotifyLabel(hostname)
	}
	if host == "" {
		host = "未知主机"
	}
	if mp := s.manualNodePort(); mp > 0 {
		port = mp
	}
	if withPort && port >= 1 && port <= 65535 {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		host += ":" + strconv.Itoa(port)
	}
	return "🐭 实例: " + name + " · 形态: " + s.notifyForm() +
		" · 主机: " + host + " · 时间: " + now.Format("2006-01-02 15:04:05 -07:00")
}

func (s *runtimeState) notifyIdentity() string {
	return s.notifyIdentityAt(time.Now())
}

// notifyHoneypot alerts via the existing notification channel.
// Alert-only by design: no credential is revoked automatically.
// It sends its own alert card (not the subscription card), headed
// by the instance identity so the operator knows which mouse rang.
func (s *runtimeState) notifyHoneypot() {
	body := "🚨 蜜罐告警\n" + html.EscapeString(s.notifyIdentity()) +
		"\n\n有人使用了蜜罐凭据拉取订阅，疑似未授权读取内存/状态。" +
		"请轮换订阅令牌（旧令牌可填宽限，节点与隧道不受影响）。"
	_ = s.sendTelegramText(body)
}
