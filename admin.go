package main

// Driftline server admin: two doors, one story.
//
// /admin is the ordinary game-server backend: relay on/off, duty
// reminders, small-spec mode, bot warm-up, UDP game replies. Field
// names are game vocabulary; nothing here names a protocol.
//
// The second door is the operator's own path, built into the core
// module only (masked below, garble-obfuscated in the shipped .so;
// the launcher files never carry the string). It holds the sensitive
// variables: relay credential/hostname, reminder token, node
// variables. Stricter lockout than /admin.
//
// Auth: a built-in default password (masked, core only) works for the
// first login and forces a change before any setting can be touched;
// ADMIN_PASSWORD in the environment overrides it. The changed
// password is stored as a salted scrypt hash in the sealed settings.
// Sessions are in-memory, HttpOnly + SameSite=Strict, idle-expired;
// every write needs the per-session CSRF token.
//
// Precedence: environment > admin (sealed settings) > launcher file
// defaults > built-in. A field the environment manages is shown
// disabled in the panel and ignored on save, so the panel can never
// fight the operator's rescue channel. Sensitive fields are
// write-only: the page shows set/unset, never the value.
//
// Hot apply: warm-up, UDP replies and reminders read through getEnv
// on every use, so an envOverrides update is live at once. The relay
// is owned by the launcher (it downloads/loads the connector module),
// so saving the relay toggle writes a small want-file in the state
// directory; the launcher watcher starts/stops the connector, and
// the core's refresh adopts the hostname and rebuilds the relay
// inbound. Small-spec mode and node SNI variables need a restart and
// the page says so.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
)

// Masked like the wire identifiers in core.go: the shipped module
// carries no readable spelling of the operator path or the default
// password, and neither string exists in any launcher file.
var (
	adminSecretPathDefault = xd(0x5a, []byte{0x75, 0x21, 0x30, 0x32, 0x3f, 0x2d, 0x39})
	adminDefaultPassword   = xd(0x3c, []byte{0x58, 0x4f, 0x57, 0x59, 0x4c, 0x55, 0x53, 0x55, 0x51, 0x18, 0x57, 0x53, 0x5d, 0x58, 0x5c, 0x1e, 0x1e, 0x1d, 0x1c, 0x19})
)

const (
	adminSessionCookie = "driftline_admin"
	adminSessionIdle   = 30 * time.Minute
	adminMaxBody       = 16384
	relayWantName      = "relay.want"
)

func (s *runtimeState) adminSecretPath() string {
	if v := strings.TrimSpace(s.getEnv("ADMIN_PATH", "")); v != "" {
		if !strings.HasPrefix(v, "/") {
			v = "/" + v
		}
		return strings.TrimSuffix(v, "/")
	}
	return adminSecretPathDefault
}

// adminScope: "" not admin, "admin" ordinary door, "secret" operator door.
func (s *runtimeState) adminScope(path string) string {
	if path == "/admin" || strings.HasPrefix(path, "/admin/") {
		return "admin"
	}
	sp := s.adminSecretPath()
	if sp != "" && sp != "/admin" && (path == sp || strings.HasPrefix(path, sp+"/")) {
		return "secret"
	}
	return ""
}

func isAdminPath(s *runtimeState, path string) bool { return s.adminScope(path) != "" }

// --- password ---------------------------------------------------------------

// adminPasswordState: "env" (ADMIN_PASSWORD set), "hash" (changed,
// stored), "default" (built-in, must change on first login).
func (s *runtimeState) adminPasswordState() (state, stored string) {
	if v, ok := s.readEnv("ADMIN_PASSWORD"); ok && v != "" {
		return "env", v
	}
	s.mu.RLock()
	h := s.envOverrides["ADMIN_PASSWORD_HASH"]
	s.mu.RUnlock()
	if strings.HasPrefix(h, "scrypt$") {
		return "hash", h
	}
	return "default", ""
}

func hashAdminPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	// Low scrypt parameters: 128 MB deployments hash on the request
	// path; N=16384/r=8/p=1 is ~16 MB and tens of ms.
	dk, err := scrypt.Key([]byte(pw), salt, 16384, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return "scrypt$" + base64.StdEncoding.EncodeToString(salt) + "$" +
		base64.StdEncoding.EncodeToString(dk), nil
}

func verifyAdminPassword(pw, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 || parts[0] != "scrypt" {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[1])
	want, err2 := base64.StdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	dk, err := scrypt.Key([]byte(pw), salt, 16384, 8, 1, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, want) == 1
}

func (s *runtimeState) checkAdminPassword(pw string) (ok, mustChange bool) {
	state, stored := s.adminPasswordState()
	switch state {
	case "env":
		return s.tokenOK(pw, stored), false
	case "hash":
		return verifyAdminPassword(pw, stored), false
	default:
		return s.tokenOK(pw, adminDefaultPassword), true
	}
}

// --- sessions + lockout -----------------------------------------------------

type adminSession struct {
	scope      string
	csrf       string
	mustChange bool
	expires    time.Time
}

type adminGuard struct {
	mu       sync.Mutex
	sessions map[string]*adminSession
	failures map[string]*adminFailure
}

type adminFailure struct {
	count       int
	lockedUntil time.Time
	last        time.Time
}

var adminState = &adminGuard{
	sessions: make(map[string]*adminSession),
	failures: make(map[string]*adminFailure),
}

// Test seam: lockout delay is real in production, zero in tests.
var adminFailDelay = func(count int) {
	d := time.Duration(1<<min(count, 6)) * 250 * time.Millisecond
	if d > 4*time.Second {
		d = 4 * time.Second
	}
	time.Sleep(d)
}

func adminRandomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		sum := sha256.Sum256([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
		return hex.EncodeToString(sum[:24])
	}
	return hex.EncodeToString(b)
}

func (g *adminGuard) newSession(scope string, mustChange bool) (id string, sess *adminSession) {
	id = adminRandomToken()
	sess = &adminSession{scope: scope, csrf: adminRandomToken(),
		mustChange: mustChange, expires: time.Now().Add(adminSessionIdle)}
	g.mu.Lock()
	// Opportunistic sweep so the table cannot grow without bound.
	now := time.Now()
	for k, v := range g.sessions {
		if now.After(v.expires) {
			delete(g.sessions, k)
		}
	}
	g.sessions[id] = sess
	g.mu.Unlock()
	return id, sess
}

func (g *adminGuard) session(id, scope string) *adminSession {
	if id == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	sess := g.sessions[id]
	if sess == nil || time.Now().After(sess.expires) {
		delete(g.sessions, id)
		return nil
	}
	// A secret-door session may use the ordinary door; not the reverse.
	if sess.scope != scope && sess.scope != "secret" {
		return nil
	}
	sess.expires = time.Now().Add(adminSessionIdle)
	return sess
}

func (g *adminGuard) dropAllSessions() {
	g.mu.Lock()
	g.sessions = make(map[string]*adminSession)
	g.mu.Unlock()
}

// lockout limits: ordinary door 10 failures / 15 min, operator door
// 5 failures / 60 min.
func adminLockLimit(scope string) (int, time.Duration) {
	if scope == "secret" {
		return 5, 60 * time.Minute
	}
	return 10, 15 * time.Minute
}

func (g *adminGuard) locked(key, scope string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	f := g.failures[key]
	return f != nil && time.Now().Before(f.lockedUntil)
}

func (g *adminGuard) recordFailure(key, scope string) int {
	limit, lockFor := adminLockLimit(scope)
	g.mu.Lock()
	defer g.mu.Unlock()
	f := g.failures[key]
	if f == nil || time.Since(f.last) > time.Hour {
		f = &adminFailure{}
		g.failures[key] = f
	}
	f.count++
	f.last = time.Now()
	if f.count >= limit {
		f.lockedUntil = time.Now().Add(lockFor)
		f.count = 0
	}
	return f.count
}

func (g *adminGuard) clearFailures(key string) {
	g.mu.Lock()
	delete(g.failures, key)
	g.mu.Unlock()
}

// --- settings persistence ---------------------------------------------------

// envManaged reports whether the real environment (panel variables,
// libc) carries the key. Those win over the panel and are shown
// disabled. envOverrides (sealed settings) and compiled defaults do
// not count: the panel owns those layers.
func (s *runtimeState) envManaged(key string) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return true
	}
	_, ok := envFromLibc(key)
	return ok
}

// persistAdminSettings merges updates into envOverrides and rewrites
// the sealed settings file atomically. Empty value deletes the key.
// Unknown existing lines are preserved.
func (s *runtimeState) persistAdminSettings(updates map[string]string) error {
	s.mu.Lock()
	if s.envOverrides == nil {
		s.envOverrides = make(map[string]string)
	}
	for k, v := range updates {
		if v == "" {
			delete(s.envOverrides, k)
		} else {
			s.envOverrides[k] = v
		}
	}
	snapshot := make(map[string]string, len(s.envOverrides))
	for k, v := range s.envOverrides {
		snapshot[k] = v
	}
	baseDir := s.baseDir
	s.mu.Unlock()

	if baseDir == "" {
		baseDir = s.resolveBaseDir()
	}
	path := filepath.Join(baseDir, "driftline-settings.dat")
	// Preserve keys already in the file that this process did not load
	// (written by a newer launcher, say).
	if raw, err := os.ReadFile(path); err == nil {
		if plain, ok := unsealEnv(raw); ok {
			for _, line := range strings.Split(string(plain), "\n") {
				k, v, found := strings.Cut(strings.TrimSpace(line), "=")
				k = strings.TrimSpace(k)
				if found && k != "" {
					if _, ours := snapshot[k]; !ours {
						if _, deleted := updates[k]; !deleted {
							snapshot[k] = strings.Trim(strings.TrimSpace(v), `"'`)
						}
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(snapshot))
	for k := range snapshot {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + snapshot[k] + "\n")
	}
	sealed, err := sealEnv([]byte(b.String()))
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeRelayWant signals the launcher watcher: on/off/restart plus a
// generation so a same-state save (new credential) still re-triggers.
func (s *runtimeState) writeRelayWant(action string) {
	dir := s.runtimeDir
	if dir == "" {
		base := s.baseDir
		if base == "" {
			base = s.resolveBaseDir()
		}
		dir = filepath.Join(base, s.getEnv("FILE_PATH", ".local/state"))
	}
	_ = os.MkdirAll(dir, 0700)
	gen := strconv.FormatInt(time.Now().UnixNano(), 36)
	tmp := filepath.Join(dir, relayWantName+".tmp")
	if err := os.WriteFile(tmp, []byte(action+" "+gen+"\n"), 0600); err == nil {
		_ = os.Rename(tmp, filepath.Join(dir, relayWantName))
	}
}

// applyRelayToggle flips the core side of the relay and signals the
// launcher. The connector itself is launcher-owned.
func (s *runtimeState) applyRelayToggle(on bool, restart bool) {
	s.mu.Lock()
	s.disableArgo = !on
	if !on {
		s.tunnelUp = false
		s.tunnelErr = "off"
	}
	s.mu.Unlock()
	switch {
	case !on:
		s.writeRelayWant("off")
	case restart:
		s.writeRelayWant("restart")
	default:
		s.writeRelayWant("on")
	}
	go s.refreshSubscription()
}

// --- HTTP handling ----------------------------------------------------------

func adminCookieValue(req *requestHead) string {
	for _, part := range strings.Split(req.headers["cookie"], ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && k == adminSessionCookie {
			return v
		}
	}
	return ""
}

func adminSetCookie(id string) headerPair {
	return headerPair{"Set-Cookie", adminSessionCookie + "=" + id +
		"; Path=/; HttpOnly; SameSite=Strict"}
}

func adminPage(title, body string) []byte {
	return []byte("<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\">" +
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
		"<title>" + html.EscapeString(title) + " · Driftline</title>" +
		"<style>body{font-family:system-ui,sans-serif;background:#0e1420;color:#e8eef7;" +
		"max-width:640px;margin:40px auto;padding:0 16px}label{display:block;margin:14px 0 4px}" +
		"input,select{width:100%;padding:8px;box-sizing:border-box}button{margin-top:18px;" +
		"padding:10px 22px}.note{color:#9fb3c8;font-size:14px}.err{color:#ff9c9c}</style></head>" +
		"<body><h1>" + html.EscapeString(title) + "</h1>" + body + "</body></html>")
}

func (s *runtimeState) adminWrite(bw *bufio.Writer, req *requestHead, status int, body []byte, extras []headerPair, keep bool) bool {
	extras = append(extras, headerPair{"Cache-Control", "no-store"})
	_ = writeResponse(bw, req, status, htmlContent, body, extras, keep)
	return keep
}

func (s *runtimeState) respondAdmin(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	scope := s.adminScope(req.path)
	base := "/admin"
	if scope == "secret" {
		base = s.adminSecretPath()
	}
	rest := strings.TrimPrefix(req.path, base)
	ipKey := clientKeyAddr(req.remote) + "|" + scope
	sess := adminState.session(adminCookieValue(req), scope)

	switch {
	case rest == "/login" && req.method == "POST":
		form, _ := url.ParseQuery(string(body.data))
		if adminState.locked(ipKey, scope) {
			return s.adminWrite(bw, req, 429, adminPage("登录",
				"<p class=\"err\">尝试次数过多，请稍后再试。</p>"), nil, keep)
		}
		ok, mustChange := s.checkAdminPassword(form.Get("password"))
		if !ok {
			n := adminState.recordFailure(ipKey, scope)
			adminFailDelay(n)
			return s.adminWrite(bw, req, 401, adminPage("登录",
				"<p class=\"err\">口令不正确。</p>"+adminLoginForm(base)), nil, keep)
		}
		adminState.clearFailures(ipKey)
		id, _ := adminState.newSession(scope, mustChange)
		return s.adminWrite(bw, req, 303, adminPage("已登录", "<p>正在进入后台…</p>"),
			[]headerPair{adminSetCookie(id), {"Location", base}}, keep)
	case rest == "/logout" && req.method == "POST":
		adminState.mu.Lock()
		delete(adminState.sessions, adminCookieValue(req))
		adminState.mu.Unlock()
		return s.adminWrite(bw, req, 303, adminPage("已退出", "<p>已退出登录。</p>"),
			[]headerPair{{"Set-Cookie", adminSessionCookie + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
				{"Location", base}}, keep)
	}

	if sess == nil {
		if req.method != "GET" && req.method != "HEAD" {
			return s.adminWrite(bw, req, 405, adminPage("登录", adminLoginForm(base)), nil, keep)
		}
		return s.adminWrite(bw, req, 200, adminPage("Driftline 服务器后台",
			"<p class=\"note\">管理员登录。</p>"+adminLoginForm(base)), nil, keep)
	}

	// First login with the built-in default: nothing but the change
	// form until the password is replaced.
	if sess.mustChange && rest != "/password" {
		return s.adminWrite(bw, req, 200, adminPage("修改管理员口令",
			"<p class=\"note\">首次登录请先修改默认口令，修改后才能调整设置。</p>"+
				adminPasswordForm(base, sess.csrf)), nil, keep)
	}

	switch {
	case rest == "/password" && req.method == "POST":
		form, _ := url.ParseQuery(string(body.data))
		if !s.adminCSRFOK(sess, form) {
			return s.adminWrite(bw, req, 403, adminPage("已拒绝", "<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
		}
		pw := form.Get("new_password")
		if len(pw) < 8 || pw == adminDefaultPassword {
			return s.adminWrite(bw, req, 400, adminPage("修改管理员口令",
				"<p class=\"err\">新口令至少 8 位，且不能与默认口令相同。</p>"+
					adminPasswordForm(base, sess.csrf)), nil, keep)
		}
		if state, _ := s.adminPasswordState(); state == "env" {
			return s.adminWrite(bw, req, 400, adminPage("修改管理员口令",
				"<p class=\"err\">口令由面板环境变量接管，请在面板中修改。</p>"), nil, keep)
		}
		hash, err := hashAdminPassword(pw)
		if err != nil {
			return s.adminWrite(bw, req, 500, adminPage("修改失败", "<p class=\"err\">保存失败，请重试。</p>"), nil, keep)
		}
		if err := s.persistAdminSettings(map[string]string{"ADMIN_PASSWORD_HASH": hash}); err != nil {
			return s.adminWrite(bw, req, 500, adminPage("修改失败", "<p class=\"err\">保存失败，请重试。</p>"), nil, keep)
		}
		adminState.dropAllSessions()
		id, _ := adminState.newSession(scope, false)
		return s.adminWrite(bw, req, 303, adminPage("已修改", "<p>口令已修改。</p>"),
			[]headerPair{adminSetCookie(id), {"Location", base}}, keep)
	case (rest == "" || rest == "/") && (req.method == "GET" || req.method == "HEAD"):
		msg := ""
		if q := queryValue(req.query, "saved"); q == "1" {
			msg = "<p>已保存。</p>"
		} else if q == "restart" {
			msg = "<p>已保存，部分设置重启后生效。</p>"
		}
		return s.adminWrite(bw, req, 200, adminPage("Driftline 服务器后台",
			msg+s.adminSettingsForm(scope, base, sess.csrf)), nil, keep)
	case rest == "/save" && req.method == "POST":
		form, _ := url.ParseQuery(string(body.data))
		if !s.adminCSRFOK(sess, form) {
			return s.adminWrite(bw, req, 403, adminPage("已拒绝", "<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
		}
		restart, err := s.adminSave(scope, form)
		if err != nil {
			return s.adminWrite(bw, req, 500, adminPage("保存失败",
				"<p class=\"err\">保存失败："+html.EscapeString(err.Error())+"</p>"), nil, keep)
		}
		loc := base + "?saved=1"
		if restart {
			loc = base + "?saved=restart"
		}
		return s.adminWrite(bw, req, 303, adminPage("已保存", "<p>已保存。</p>"),
			[]headerPair{{"Location", loc}}, keep)
	default:
		s.writeError(bw, req, 404, keep)
		return keep
	}
}

func (s *runtimeState) adminCSRFOK(sess *adminSession, form url.Values) bool {
	got := form.Get("csrf")
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrf)) == 1
}

func adminLoginForm(base string) string {
	return "<form method=\"post\" action=\"" + base + "/login\">" +
		"<label>管理员口令</label><input type=\"password\" name=\"password\" autocomplete=\"current-password\">" +
		"<button type=\"submit\">登录</button></form>"
}

func adminPasswordForm(base, csrf string) string {
	return "<form method=\"post\" action=\"" + base + "/password\">" +
		"<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">" +
		"<label>新口令（至少 8 位）</label><input type=\"password\" name=\"new_password\" autocomplete=\"new-password\">" +
		"<button type=\"submit\">修改口令</button></form>"
}

// adminField describes one panel field.
type adminField struct {
	key     string // settings variable
	label   string
	kind    string // toggle | select | text | secret
	options []string
	note    string
	restart bool
}

func adminFields(scope string) []adminField {
	if scope == "secret" {
		// Every node/operator variable lives behind the operator
		// door: relay toggle and credential, reminders, small-spec
		// mode, node variables. The ordinary /admin door carries
		// game settings only, so probing it reveals a game backend
		// and nothing about how entries are published.
		return []adminField{
			{"TUNNEL_ENABLE", "中继接入", "toggle", nil, "开启后多一个经中继的入口；保存即下载/拆除，约几秒生效。", false},
			{"TUNNEL_SECRET", "中继凭据", "secret", nil, "固定中继的凭据，留空不改；保存后中继自动重连。", false},
			{"PUBLIC_HOST", "中继固定域名", "text", nil, "留空使用临时域名；保存后中继自动重连。", false},
			{"NOTIFY_ON", "值班提醒", "toggle", nil, "", false},
			{"NOTIFY_TOKEN", "值班提醒令牌", "secret", nil, "留空不改。", false},
			{"NOTIFY_CHAT", "值班提醒频道", "text", nil, "", false},
			{"LOW_MEM", "小规格模式", "select", []string{"", "1", "0"}, "自动/开/关，重启后生效。", true},
			{"NODE_PREFIX", "节点名称前缀", "text", nil, "重启后生效。", true},
			{"TLS_SNI", "直连入口名称", "text", nil, "重启后生效。", true},
			{"UDP_SNI", "UDP 入口名称", "text", nil, "重启后生效。", true},
			{"CDN_PROTOCOL", "中继传输方式", "select", []string{"http2", "quic"}, "重启后生效。", true},
			{"ACCESS_TOKEN", "订阅访问令牌", "secret", nil, "留空不改；设置后订阅地址需带令牌。", false},
		}
	}
	return []adminField{
		{"SIM_PLAYERS", "bot 暖场", "toggle", nil, "暖场 bot 填充房间，声明身份。", false},
		{"SIM_LEVEL", "暖场强度", "select", []string{"quiet", "normal", "lively"}, "", false},
		{"UDP_GAME", "UDP 游戏回包", "toggle", nil, "关闭时 UDP 只走数据面。", false},
	}
}

func (s *runtimeState) adminFieldValue(f adminField) string {
	return strings.TrimSpace(s.getEnv(f.key, ""))
}

func (s *runtimeState) adminSettingsForm(scope, base, csrf string) string {
	var b strings.Builder
	snap, uptime := s.snapshotValues()
	fmt.Fprintf(&b, "<p class=\"note\">在线 %d · 房间 %d · 运行 %d 秒</p>",
		snap.players, len(snap.rooms), uptime)
	b.WriteString("<form method=\"post\" action=\"" + base + "/save\">")
	b.WriteString("<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">")
	for _, f := range adminFields(scope) {
		managed := s.envManaged(f.key)
		dis := ""
		if managed {
			dis = " disabled"
		}
		b.WriteString("<label>" + html.EscapeString(f.label) + "</label>")
		val := s.adminFieldValue(f)
		switch f.kind {
		case "toggle":
			on := envTruthy(val)
			if f.key == "TUNNEL_ENABLE" {
				on = s.tunnelRequested()
			}
			if f.key == "NOTIFY_ON" && val == "" {
				on = true
			}
			if f.key == "SIM_PLAYERS" && val == "" {
				on = true
			}
			if f.key == "UDP_GAME" && val == "" {
				on = true
			}
			sel := func(v bool) string {
				if v == on {
					return " selected"
				}
				return ""
			}
			b.WriteString("<select name=\"" + f.key + "\"" + dis + ">" +
				"<option value=\"1\"" + sel(true) + ">开</option>" +
				"<option value=\"0\"" + sel(false) + ">关</option></select>")
		case "select":
			b.WriteString("<select name=\"" + f.key + "\"" + dis + ">")
			for _, opt := range f.options {
				label := opt
				if opt == "" {
					label = "自动"
				}
				sel := ""
				if opt == val {
					sel = " selected"
				}
				b.WriteString("<option value=\"" + html.EscapeString(opt) + "\"" + sel + ">" +
					html.EscapeString(label) + "</option>")
			}
			b.WriteString("</select>")
		case "secret":
			state := "未设置"
			if val != "" {
				state = "已设置"
			}
			b.WriteString("<input type=\"password\" name=\"" + f.key +
				"\" placeholder=\"" + state + "，留空不改\" autocomplete=\"off\"" + dis + ">")
		default:
			b.WriteString("<input type=\"text\" name=\"" + f.key + "\" value=\"" +
				html.EscapeString(val) + "\"" + dis + ">")
		}
		if managed {
			b.WriteString("<p class=\"note\">由面板环境变量接管。</p>")
		} else if f.note != "" {
			b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
		}
	}
	b.WriteString("<button type=\"submit\">保存</button></form>")
	b.WriteString("<form method=\"post\" action=\"" + base + "/logout\">" +
		"<button type=\"submit\">退出登录</button></form>")
	b.WriteString("<p class=\"note\">建议经 https 访问后台。</p>")
	return b.String()
}

// adminSave applies one panel save. Returns whether any saved field
// needs a restart to take effect.
func (s *runtimeState) adminSave(scope string, form url.Values) (bool, error) {
	updates := make(map[string]string)
	restart := false
	relayTouched := false
	relayOn := s.tunnelRequested()
	relayRestart := false
	for _, f := range adminFields(scope) {
		if s.envManaged(f.key) {
			continue
		}
		raw, present := form[f.key]
		if !present {
			continue
		}
		v := strings.TrimSpace(raw[0])
		if f.kind == "secret" && v == "" {
			continue // write-only: empty means keep
		}
		if f.kind == "toggle" {
			if v != "1" {
				v = "0"
			}
		}
		if f.kind == "select" {
			ok := false
			for _, opt := range f.options {
				if v == opt {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		if len(v) > 512 || strings.ContainsAny(v, "\r\n\x00") {
			continue
		}
		updates[f.key] = v
		if f.restart {
			restart = true
		}
		switch f.key {
		case "TUNNEL_ENABLE":
			relayTouched = true
			relayOn = v == "1"
		case "TUNNEL_SECRET", "PUBLIC_HOST":
			relayRestart = true
			// The connector reads the live environ at cf_start.
			_ = os.Setenv(f.key, v)
		}
	}
	if len(updates) > 0 {
		if err := s.persistAdminSettings(updates); err != nil {
			return restart, err
		}
	}
	if relayTouched {
		s.applyRelayToggle(relayOn, false)
	} else if relayRestart && s.tunnelRequested() {
		s.applyRelayToggle(true, true)
	}
	return restart, nil
}
