package main

import (
	"crypto/rand"
	"encoding/hex"
	"html"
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
// from memory/state they should not have: log loudly, alert, and
// auto-rotate the subscription token (old token keeps a 24h grace
// so imported clients keep working; node UUID and tunnel are
// untouched) plus the honeypot itself. Never self-destruct, so a
// false positive cannot kill the node. Empty (default) disables
// the honeypot entirely.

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
	// Honeypot first, even with no ACCESS_TOKEN set and even if
	// the operator mistakenly set both to the same value: a
	// presented decoy is the signal, and accepting it as the real
	// token (or as an open subscription) silences the alarm.
	if s.checkHoneypot(tok) {
		return false
	}
	want := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", ""))
	if want == "" {
		return true
	}
	if s.tokenOK(tok, want) {
		return true
	}
	// Two grace slots: a second rotation inside the first grace
	// window shifts the older token to PREV2 instead of voiding it,
	// so clients imported under either previous token keep working
	// until their own deadline.
	for _, slot := range []string{"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2"} {
		prev := strings.TrimSpace(s.getEnv(slot, ""))
		if prev == "" || prev == want {
			continue
		}
		until, _ := strconv.ParseInt(strings.TrimSpace(s.getEnv(slot+"_UNTIL", "")), 10, 64)
		if until > time.Now().Unix() && s.tokenOK(tok, prev) {
			return true
		}
	}
	return false
}

// checkHoneypot reports whether tok is the decoy. Alerts are
// debounced on the same 10-minute window as rotation: a flood of
// hits must not flood Telegram (or stamp a timing fingerprint of
// one outbound alert per 404).
func (s *runtimeState) checkHoneypot(tok string) bool {
	hp := strings.TrimSpace(s.getEnv("HONEYPOT_TOKEN", ""))
	if hp == "" || tok == "" || !s.tokenOK(tok, hp) {
		return false
	}
	now := time.Now()
	consoleLogPush("[warn] 安全告警：诱饵凭据被使用，疑似未授权读取，已自动轮换")
	rotated := s.rotateOnHoneypot(now)
	if s.tgNotifyEnabled() {
		s.honeypotMu.Lock()
		alert := s.lastHoneypotAlert.IsZero() ||
			now.Sub(s.lastHoneypotAlert) >= honeypotDebounce
		suppressed := 0
		if alert {
			s.lastHoneypotAlert = now
			suppressed = s.honeypotSuppressed
			s.honeypotSuppressed = 0
		} else {
			s.honeypotSuppressed++
		}
		s.honeypotMu.Unlock()
		if alert {
			go s.notifyHoneypot(rotated, now, suppressed)
		}
	}
	return true
}

// --- Auto-rotation on a honeypot hit -----------------------------------
//
// The cat read memory/state, so every credential it could have seen
// is burned: mint a fresh ACCESS_TOKEN and a fresh HONEYPOT_TOKEN,
// keep the old subscription token as ACCESS_TOKEN_PREV for a 24h
// grace (imported clients/subscriptions keep working, nobody has to
// re-import), and persist into the sealed settings. Node UUID and
// tunnel credentials are deliberately NOT touched. The
// ACCESS_TOKEN_ROTATED marker makes the rotated values win over a
// panel environment variable after a restart (same pattern as
// RELAY_CONSOLE for the relay fields). Debounced: repeat hits
// inside 10 minutes alert again but do not rotate again.

const honeypotGrace = 24 * time.Hour
const honeypotDebounce = 10 * time.Minute

func rotationKey(key string) bool {
	switch key {
	case "ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN":
		return true
	}
	return false
}

func (s *runtimeState) rotationOwned() bool {
	s.mu.RLock()
	owned := s.envOverrides["ACCESS_TOKEN_ROTATED"] == "1"
	known := map[string]bool{}
	for _, k := range []string{"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2"} {
		if v := strings.TrimSpace(s.envOverrides[k]); v != "" {
			known[v] = true
		}
	}
	s.mu.RUnlock()
	if !owned {
		return false
	}
	// Escape hatch: rotated values win over the panel variable the
	// cat read, but that must not lock the operator out forever.
	// If the panel now carries a token that is neither the rotated
	// current token nor either grace token, the operator set a
	// fresh one on purpose after the rotation: hand ownership back
	// to the panel. The pre-rotation panel value equals a grace
	// token, so an untouched panel never triggers this.
	panel := strings.TrimSpace(os.Getenv("ACCESS_TOKEN"))
	if panel == "" {
		if v, ok := envFromLibc("ACCESS_TOKEN"); ok {
			panel = strings.TrimSpace(v)
		}
	}
	if panel != "" && !known[panel] {
		return false
	}
	return true
}

func mintToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// rotateOnHoneypot burns the exposed credentials. It reports
// whether the subscription token actually rotated (false when no
// token was set -- minting one would suddenly lock out tokenless
// clients -- or when debounced, or on a mint failure).
func (s *runtimeState) rotateOnHoneypot(now time.Time) bool {
	s.honeypotMu.Lock()
	defer s.honeypotMu.Unlock()
	if !s.lastHoneypotRotate.IsZero() && now.Sub(s.lastHoneypotRotate) < honeypotDebounce {
		return true // already rotated moments ago; card still says so
	}
	newHP, err := mintToken()
	if err != nil {
		consoleLogPush("[warn] 安全告警：令牌轮换生成失败")
		return false
	}
	updates := map[string]string{
		"HONEYPOT_TOKEN":       newHP,
		"ACCESS_TOKEN_ROTATED": "1",
	}
	rotated := false
	if cur := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); cur != "" {
		newTok, err := mintToken()
		if err != nil {
			consoleLogPush("[warn] 安全告警：令牌轮换生成失败")
			return false
		}
		updates["ACCESS_TOKEN"] = newTok
		// Shift a still-valid grace token to PREV2 with its own
		// deadline intact instead of voiding it: a second hit
		// inside 24h must not break clients imported under the
		// token before last.
		if prev := strings.TrimSpace(s.getEnv("ACCESS_TOKEN_PREV", "")); prev != "" && prev != cur {
			prevUntil := strings.TrimSpace(s.getEnv("ACCESS_TOKEN_PREV_UNTIL", ""))
			if until, _ := strconv.ParseInt(prevUntil, 10, 64); until > now.Unix() {
				updates["ACCESS_TOKEN_PREV2"] = prev
				updates["ACCESS_TOKEN_PREV2_UNTIL"] = prevUntil
			}
		}
		updates["ACCESS_TOKEN_PREV"] = cur
		updates["ACCESS_TOKEN_PREV_UNTIL"] = strconv.FormatInt(now.Add(honeypotGrace).Unix(), 10)
		rotated = true
	}
	// In-memory overrides apply even if the sealed write fails, so
	// this process is protected either way; the failure is logged.
	// (Ordinary saves commit memory only after a successful write.)
	if err := s.persistAdminSettingsMode(updates, true); err != nil {
		consoleLogPush("[warn] 安全告警：令牌轮换保存失败（内存中已生效）")
	}
	s.lastHoneypotRotate = now
	consoleLogPush("[warn] 安全告警：凭据已自动轮换，旧令牌宽限 24 小时")
	return rotated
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

// notifyParts resolves (instance name, form, host:port) with no
// network I/O, shared by the one-line identity and the honeypot card.
func (s *runtimeState) notifyParts() (string, string, string) {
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
	return name, s.notifyForm(), host
}

// notifyTime renders an instant in UTC+8 (the operator's clock),
// whatever timezone the panel host runs in.
func notifyTime(now time.Time) string {
	return now.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05 +08:00")
}

// notifyIdentityAt renders the identity line at a given instant
// (split out so tests can pin the clock).
func (s *runtimeState) notifyIdentityAt(now time.Time) string {
	name, form, host := s.notifyParts()
	return notifyMarkPrefix + name + " · 形态: " + form +
		" · 主机: " + host + " · 时间: " + notifyTime(now)
}

// honeypotCardAt is the operator-approved cute alert card: which
// mouse (instance/form), where (IP:port), when (UTC+8), and the
// disposition (auto-rotated, nodes/tunnel untouched).
func (s *runtimeState) honeypotCardAt(now time.Time, rotated bool) string {
	return s.honeypotCardSuppressed(now, rotated, 0)
}

func (s *runtimeState) honeypotCardSuppressed(now time.Time, rotated bool, suppressed int) string {
	name, form, host := s.notifyParts()
	lock := alertLockLine
	if !rotated {
		lock = "订阅令牌未自动轮换（未设令牌或轮换失败），节点与隧道照常"
	}
	card := alertHeadLine +
		"📍 " + html.EscapeString(name) + " · " + html.EscapeString(form) + "\n" +
		"🌐 " + html.EscapeString(host) + " · " + notifyTime(now) + "\n" +
		lock
	if suppressed > 0 {
		card += "\n（另有 " + strconv.Itoa(suppressed) + " 次命中已合并，未逐条告警）"
	}
	return card
}

func (s *runtimeState) notifyIdentity() string {
	return s.notifyIdentityAt(time.Now())
}

// notifyHoneypot alerts via the existing notification channel with
// the cute card. Rotation already happened in checkHoneypot; the
// card only reports it. It never carries a secret.
//
// A failed send must not consume the debounce window: the stamp
// checkHoneypot took is rolled back so the next hit re-alerts
// instead of the failure silently swallowing the only alarm for
// ten minutes (sendTelegramText already retried internally).
func (s *runtimeState) notifyHoneypot(rotated bool, stamp time.Time, suppressed int) {
	if err := s.sendTelegramText(s.honeypotCardSuppressed(time.Now(), rotated, suppressed)); err != nil {
		consoleLogPush("[warn] 安全告警：告警发送失败，下次命中将重试")
		s.honeypotAlertFailed(stamp)
	}
}

// honeypotAlertFailed releases the debounce stamp taken for a send
// that never landed, unless a newer alert has already taken it.
func (s *runtimeState) honeypotAlertFailed(stamp time.Time) {
	s.honeypotMu.Lock()
	defer s.honeypotMu.Unlock()
	if s.lastHoneypotAlert.Equal(stamp) {
		s.lastHoneypotAlert = time.Time{}
	}
}
