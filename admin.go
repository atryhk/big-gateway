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
// variables. Stricter lockout than /admin. Unauthenticated, the
// operator door answers with the game's ordinary 404 page (status
// included); only the 404 heading itself is a quiet link to the
// login form, so the door looks like any other missing page.
//
// Auth: a built-in default password (masked, core only) works as-is;
// changing it is voluntary (settings page). ADMIN_PASSWORD in the
// environment overrides it. The changed
// password is stored as a salted scrypt hash in the sealed settings.
// Sessions are in-memory, HttpOnly + SameSite=Strict, idle-expired;
// every write needs the per-session CSRF token.
//
// Precedence: environment > admin (sealed settings) > launcher file
// defaults > built-in. A field the environment manages is shown
// disabled in the panel and ignored on save, so the panel can never
// fight the operator's rescue channel. Sensitive fields live only
// behind the operator door and show their current value there (the
// operator asked to see/edit them; the page is authenticated and
// no-store). The ordinary /admin door carries no sensitive fields.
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
	adminDefaultPassword   = xd(0x3c, []byte{0x0d, 0x0f, 0x0d, 0x0b, 0x0d, 0x0f, 0x0d, 0x03, 0x0d, 0x6f, 0x59, 0x42, 0x1e})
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
// stored), "default" (built-in; change is voluntary).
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

func (s *runtimeState) checkAdminPassword(pw string) bool {
	state, stored := s.adminPasswordState()
	switch state {
	case "env":
		return s.tokenOK(pw, stored)
	case "hash":
		return verifyAdminPassword(pw, stored)
	default:
		return s.tokenOK(pw, adminDefaultPassword)
	}
}

// --- sessions + lockout -----------------------------------------------------

type adminSession struct {
	scope   string
	csrf    string
	expires time.Time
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

func (g *adminGuard) newSession(scope string) (id string, sess *adminSession) {
	id = adminRandomToken()
	sess = &adminSession{scope: scope, csrf: adminRandomToken(),
		expires: time.Now().Add(adminSessionIdle)}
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

// relayConsoleKey marks the three relay fields the operator door
// always owns. The running connector publishes its (possibly
// temporary) hostname into the environ, and a panel variable may
// also carry an old token/host; neither may lock the fields --
// filling in a fixed token+hostname and saving must switch the
// tunnel in place, without an off/on round trip. Once saved from
// the console (RELAY_CONSOLE marker in the sealed settings) the
// console values win over the panel environment, including after
// a restart; before that the environment still wins as before.
func relayConsoleKey(key string) bool {
	switch key {
	case "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST":
		return true
	}
	return false
}

func (s *runtimeState) relayConsoleOwned() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.envOverrides["RELAY_CONSOLE"] == "1"
}

// configuredRelayValue is what the console shows/edits for the
// token and hostname: the operator's configured value, never the
// temporary hostname the running connector published at runtime.
func (s *runtimeState) configuredRelayValue(key string) string {
	if s.relayConsoleOwned() {
		s.mu.RLock()
		v := s.envOverrides[key]
		s.mu.RUnlock()
		return strings.TrimSpace(v)
	}
	v := strings.TrimSpace(s.getEnv(key, ""))
	if key == "PUBLIC_HOST" && strings.HasSuffix(strings.ToLower(v), ".trycloudflare.com") {
		return ""
	}
	return v
}

// publishRelayEnv mirrors console-owned relay values into the live
// environ the connector module reads at cf_start, clearing stale
// alias spellings so an old ARGO_* value cannot shadow the new one.
func publishRelayEnv(values map[string]string) {
	for _, key := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST"} {
		v, ok := values[key]
		if !ok {
			continue
		}
		if strings.TrimSpace(v) == "" {
			_ = envUnset(key)
		} else {
			_ = envSet(key, v)
		}
	}
	if _, ok := values["TUNNEL_SECRET"]; ok {
		_ = envUnset("ARGO_AUTH")
		_ = envUnset("TUNNEL_TOKEN")
	}
	if _, ok := values["PUBLIC_HOST"]; ok {
		_ = envUnset("ARGO_DOMAIN")
	}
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
		if v == "" && k != "TUNNEL_SECRET" && k != "PUBLIC_HOST" {
			delete(s.envOverrides, k)
		} else {
			// Relay token/host keep an explicit empty tombstone:
			// clearing them in the console must keep winning over
			// a panel variable after a restart, not resurrect it.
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
		if _, ok := unsealEnv(raw); !ok && !looksLikePlaintextSettings(raw) {
			// Damaged while running: keep the bytes aside instead
			// of overwriting them with this save in silence.
			aside := quarantineDamaged(path)
			operatorWarnf("settings file %s was damaged or empty; %s", filepath.Base(path), quarantineClause(aside))
		}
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
	// Same atomic write as every other state path: unique temp
	// name (no fixed .tmp for concurrent saves to stomp), 0600
	// before any bytes land, fsync before rename.
	if err := atomicWrite0600(path, sealed); err != nil {
		return err
	}
	// Same-generation backup, as with the server store: a later
	// torn or bit-flipped settings file restores from this copy.
	backupStateFile(path)
	return nil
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
	if on && (s.tunnelIntent().offline || reachTunnelModeOff(s)) {
		// Hard explicit off (OFFLINE/DISABLE_ARGO, TUNNEL_MODE=off
		// where that spelling exists) refuses toggle-on and
		// actively writes relay.want off -- double insurance
		// against an old classic launcher.
		on = false
		restart = false
	}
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
	// Duplicate Cookie headers (some proxies restate them) arrive
	// merged with ", " by the head parser, so a ";" part can carry
	// "a=1, driftline_admin=xyz"; split on both separators. The
	// session id is hex, so a comma can never be part of its value.
	raw := req.headers["cookie"]
	for raw != "" {
		part, rest, more := strings.Cut(raw, ";")
		for {
			p, r, m := strings.Cut(part, ",")
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && k == adminSessionCookie {
				return strings.TrimSpace(v)
			}
			if !m {
				break
			}
			part = r
		}
		if !more {
			break
		}
		raw = rest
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
		"max-width:640px;margin:40px auto;padding:0 16px 96px}label{display:block;margin:14px 0 4px}" +
		"input,select,textarea{width:100%;padding:8px;box-sizing:border-box}button{margin-top:18px;" +
		"padding:10px 22px}.note{color:#9fb3c8;font-size:14px}.err{color:#ff9c9c}" +
		// Floating save: the settings list is long, so the save
		// button stays pinned to the viewport corner instead of
		// forcing a scroll to the very bottom. Body bottom
		// padding above keeps the last fields clear of it.
		".savebar{position:fixed;right:16px;bottom:16px;z-index:10;margin:0;" +
		"padding:12px 28px;border:0;border-radius:999px;background:#2f6fed;color:#fff;" +
		"font-size:16px;box-shadow:0 4px 16px rgba(0,0,0,.45);cursor:pointer}</style></head>" +
		"<body><h1>" + html.EscapeString(title) + "</h1>" + body + "</body></html>")
}

func (s *runtimeState) adminWrite(bw *bufio.Writer, req *requestHead, status int, body []byte, extras []headerPair, keep bool) bool {
	extras = append(extras, headerPair{"Cache-Control", "no-store"})
	_ = writeResponse(bw, req, status, htmlContent, body, extras, keep)
	return keep
}

// secretDoorNotFound is the game's ordinary 404 page with one
// quiet difference: the heading links to the operator login form,
// styled to inherit the heading look so nothing on the page reads
// as a door. Everything else -- title, style block, back link --
// matches appErrorPage(404, ...) exactly.
func secretDoorNotFound(base string) []byte {
	return []byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
		"<title>Not found</title>" + driftlinePageStyle + "</head><body><h1>" +
		"<a href=\"" + html.EscapeString(base) + "/login\" " +
		"style=\"color:inherit;text-decoration:none\">404 — page not found</a></h1>" +
		"<p><a href=\"/\">Back to Driftline</a></p></body></html>")
}

func (s *runtimeState) respondAdmin(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	scope := s.adminScope(req.path)
	base := "/admin"
	if scope == "secret" {
		base = s.adminSecretPath()
	}
	rest := strings.TrimPrefix(req.path, base)
	ipKey := s.adminLockKey(req, scope)
	sess := adminState.session(adminCookieValue(req), scope)

	switch {
	case rest == "/login" && req.method == "POST":
		form, _ := url.ParseQuery(string(body.data))
		if adminState.locked(ipKey, scope) {
			return s.adminWrite(bw, req, 429, adminPage("登录",
				"<p class=\"err\">尝试次数过多，请稍后再试。</p>"), nil, keep)
		}
		ok := s.checkAdminPassword(form.Get("password"))
		if !ok {
			n := adminState.recordFailure(ipKey, scope)
			adminFailDelay(n)
			return s.adminWrite(bw, req, 401, adminPage("登录",
				"<p class=\"err\">口令不正确。</p>"+adminLoginForm(base)), nil, keep)
		}
		adminState.clearFailures(ipKey)
		id, _ := adminState.newSession(scope)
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
		if scope == "secret" && rest != "/login" {
			// Hidden in plain sight: the operator door itself
			// answers exactly like a missing game page. The 404
			// heading is the only way in -- it links to the
			// login form below. No no-store header here, so the
			// answer matches writeError's 404 byte for byte in
			// shape (status, headers, page furniture).
			_ = writeResponse(bw, req, 404, htmlContent,
				secretDoorNotFound(base), nil, keep)
			return keep
		}
		if req.method != "GET" && req.method != "HEAD" {
			return s.adminWrite(bw, req, 405, adminPage("登录", adminLoginForm(base)), nil, keep)
		}
		return s.adminWrite(bw, req, 200, adminPage("Driftline Admin · 服务器后台",
			"<p class=\"note\">Administrator sign-in · 管理员登录。</p>"+adminLoginForm(base)), nil, keep)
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
		id, _ := adminState.newSession(scope)
		return s.adminWrite(bw, req, 303, adminPage("已修改", "<p>口令已修改。</p>"),
			[]headerPair{adminSetCookie(id), {"Location", base}}, keep)
	case (rest == "" || rest == "/") && (req.method == "GET" || req.method == "HEAD"):
		msg := ""
		if q := queryValue(req.query, "saved"); q == "1" {
			msg = "<p>已保存。</p>"
		} else if q == "restart" {
			msg = "<p>已保存，部分设置重启后生效。</p>"
		} else if q == "queued" {
			msg = "<p>已排队执行（检测/连接器重启进行中），稍后刷新本页确认结果。</p>"
		}
		return s.adminWrite(bw, req, 200, adminPage("Driftline 服务器后台",
			msg+s.adminSettingsForm(scope, base, sess.csrf)), nil, keep)
	case rest == "/reach" && req.method == "POST" && scope == "secret":
		return s.respondReachAction(bw, req, body, keep, base, sess)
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
		"<label>Password · 管理员口令</label><input type=\"password\" name=\"password\" autocomplete=\"current-password\">" +
		"<button type=\"submit\">Sign in · 登录</button></form>"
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
			{"TUNNEL_ENABLE", "中继接入", "toggle", nil, "实质：中继隧道开关，开=临时域名中继节点（填凭据+固定域名则固定）；保存即下载/拆除，约几秒生效。", false},
			{"TUNNEL_SECRET", "中继凭据", "secret", nil, "实质：固定隧道令牌；直接填写并保存即切换固定隧道并自动重连，无需先关中继；清空并保存回到临时隧道。", false},
			{"PUBLIC_HOST", "中继固定域名", "text", nil, "实质：固定隧道域名，与凭据成对；直接填写并保存即切换并自动重连，无需先关中继；清空并保存回到临时域名。", false},
			{"NODE_HOST", "手动入口 IP/域名", "text", nil, "实质：直连节点公布的入口地址，手动填写优先于自动探测（出入口 IP 不同时填入口）；留空自动探测。保存即生效。", false},
			{"NODE_PORT", "手动入口端口", "text", nil, "实质：直连节点公布的入口端口，NAT/面板映射端口与监听端口不同时填写；留空用监听端口。保存即生效。", false},
			{"DIRECT_MODE", "直连档位", "select", []string{"auto", "direct", "relay"}, "实质：auto=按判定，direct=强制直连不自动砍，relay=强制只隧道停直连。保存即生效。", false},
			{"PANEL_MODE", "面板入口档位", "select", []string{"auto", "direct", "relay", "off"}, "实质：auto=按判定兜底，direct=只直连，relay=只CF面板入口，off=关闭兜底。保存即生效。", false},
			{"NODE_TCP", "直连TCP节点", "select", []string{"auto", "on", "off"}, "实质：REALITY 节点开关，on=强制开压判定，off=停用。保存即生效。", false},
			{"NODE_UDP", "直连UDP节点", "select", []string{"auto", "on", "off"}, "实质：HY2 节点开关，on=强制开压判定，off=停用。保存即生效。", false},
			{"NODE_WS", "隧道WS节点", "select", []string{"auto", "on", "off"}, "实质：隧道 WS 节点开关，on=请求节点隧道，off=不建不公布（面板可仍走隧道）。保存即生效。", false},
			{"NOTIFY_ON", "值班提醒", "toggle", nil, "实质：启动通知开关，推送订阅地址与节点。", false},
			{"NOTIFY_TOKEN", "值班提醒令牌", "secret", nil, "实质：通知机器人令牌。", false},
			{"NOTIFY_CHAT", "值班提醒频道", "text", nil, "实质：通知接收频道/会话编号。", false},
			{"NOTIFY_NAME", "实例标识名", "text", nil, "实质：通知与蜜罐告警里标注是哪一只（多台部署时区分）；留空依次用节点前缀/主机名。保存即生效。", false},
			{"LOW_MEM", "小规格模式", "select", []string{"", "1", "0"}, "实质：低内存档（连接数/堆/并发）；自动/开/关，重启后生效。", true},
			{"NODE_PREFIX", "节点名称前缀", "text", nil, "实质：订阅里各节点显示名前缀，重启后生效。", true},
			{"TLS_SNI", "直连入口名称", "text", nil, "实质：直连 TCP 节点借用的握手域名，重启后生效。", true},
			{"UDP_SNI", "UDP 入口名称", "text", nil, "实质：UDP 节点证书/握手域名，重启后生效。", true},
			{"CDN_PROTOCOL", "中继传输方式", "select", []string{"http2", "quic"}, "实质：隧道传输协议 http2/quic，重启后生效。", true},
			{"ACCESS_TOKEN", "订阅访问令牌", "secret", nil, "实质：订阅路径访问令牌，设置后订阅地址需带令牌。", false},
			{"ACCESS_TOKEN_PREV", "订阅令牌轮换宽限（旧令牌）", "secret", nil, "实质：轮换订阅令牌时填旧令牌，宽限期内旧订阅仍可拉取；留空不启用。", false},
			{"ACCESS_TOKEN_PREV_UNTIL", "旧令牌宽限截止（Unix 秒）", "text", nil, "实质：旧订阅令牌失效时刻（Unix 秒）；过期后仅新令牌有效。", false},
			{"HONEYPOT_TOKEN", "蜜罐凭据（可选）", "secret", nil, "实质：业务永不使用的诱饵令牌，有人用它拉订阅即判定未授权读取，自动轮换订阅令牌（旧令牌宽限24小时，节点与隧道不动）并告警；留空关闭。", false},
			{"API_PATH", "订阅路径", "text", nil, "实质：自定义订阅路径（不带斜杠）；留空用默认固定路径。重启后生效，旧订阅地址随之失效。", true},
			{"API_PATH_SEED", "订阅路径模式", "select", []string{"", "0", "1"}, "实质：空/0=默认固定路径，1=每部署派生不可猜路径（API_PATH 填写时优先）。重启后生效。", true},
			{"EDGE_HOST", "中继优选入口", "text", nil, "实质：中继节点公布的优选入口地址（IP/域名）；留空用内置默认。重启后生效。", true},
			{"EDGE_PORT", "中继优选端口", "text", nil, "实质：中继节点公布的优选入口端口；留空 443。重启后生效。", true},
			{"TLS_PORT", "直连独立端口", "text", nil, "实质：直连 TCP 节点独立监听端口（面板多端口映射时用）；留空与主端口相同。重启后生效。", true},
			{"UDP_PORT", "UDP 独立端口", "text", nil, "实质：UDP 节点独立监听端口；留空与主端口相同。重启后生效。", true},
			{"UDP_BRUTAL", "UDP Brutal 拥塞", "toggle", nil, "实质：开=信任客户端声明带宽强发（大规格默认开、小规格默认关）；重启后生效，客户端需重新导入订阅。", true},
			{"UDP_UP_MBPS", "Brutal 上传上限 Mbps", "text", nil, "实质：客户端下载方向上限；留空默认 100。重启后生效。", true},
			{"UDP_DOWN_MBPS", "Brutal 下载上限 Mbps", "text", nil, "实质：客户端上传方向上限；留空默认 50。重启后生效。", true},
			{"UDP_LAX", "UDP 不安全连接", "toggle", nil, "实质：订阅 UDP 节点带 insecure=1（默认开）；关=仅证书指纹。保存即刷新订阅。", false},
			{"UDP_MASK", "UDP 混淆", "toggle", nil, "实质：UDP 流量混淆；开启后 UDP 游戏回包自动停用。重启后生效，客户端需重新导入订阅。", true},
			{"UDP_MASK_KEY", "UDP 混淆口令", "secret", nil, "实质：混淆口令，未设置时自动派生，留空不改。重启后生效。", true},
			{"CONN_LIMIT", "连接数上限", "text", nil, "实质：全局并发连接上限；留空按规格档位。重启后生效。", true},
			{"DNS_FINAL", "出口 DNS", "text", nil, "实质：节点出口解析用的 DNS（如 1.1.1.1 或 https://…/dns-query）；留空自动。重启后生效。", true},
			{"AS_TAG", "节点地区标签", "text", nil, "实质：订阅节点名地区标签，填 0 关闭自动探测；留空自动。保存即刷新订阅。", false},
			{"NOTIFY_API", "值班提醒接口", "text", nil, "实质：通知接口基地址（自建反代时填）；留空官方。保存即生效。", false},
			{"UUID", "节点身份 UUID", "secret", nil, "实质：全部节点共用身份（v4 UUID）；改动后所有客户端必须重新导入订阅，留空不改。重启后生效，慎改。", true},
			{"DEBUG_LOG", "调试日志", "select", []string{"", "1", "0"}, "实质：详细诊断日志开关；排查问题时开。重启后生效。", true},
		}
	}
	return []adminField{
		{"SIM_PLAYERS", "bot 暖场", "toggle", nil, "暖场 bot 填充房间，声明身份。", false},
		{"SIM_LEVEL", "暖场强度", "select", []string{"quiet", "normal", "lively"}, "", false},
		{"UDP_GAME", "UDP 游戏回包", "toggle", nil, "关闭时 UDP 只走数据面。", false},
		{"SIM_MAX", "暖场人数上限", "text", nil, "bot 暖场最多人数；留空按强度档位。保存即生效。", false},
		{"SIM_TZ", "暖场时区", "text", nil, "昼夜曲线时区（如 Asia/Shanghai）；留空跟随服务器。保存即生效。", false},
	}
}

// validManualNodeHost mirrors manualNodeHost's acceptance test for
// a value that has not been saved yet, so the console rejects a
// typo instead of silently falling back to detection.
func validManualNodeHost(v string) bool {
	return normalizeManualNodeHost(v) != ""
}

func (s *runtimeState) adminFieldValue(f adminField) string {
	return strings.TrimSpace(s.getEnv(f.key, ""))
}

// isTempRelayHost reports whether host is a quick-tunnel hostname
// assigned at runtime, as opposed to a fixed hostname the operator
// configured.
func isTempRelayHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), ".trycloudflare.com")
}

// tempRelayHost returns the live quick-tunnel hostname, or "" when
// the relay is fixed/off. The connector publishes it as PUBLIC_HOST,
// so it must never be mistaken for operator configuration: the panel
// shows it as a placeholder hint, not as the field value.
func (s *runtimeState) tempRelayHost() string {
	s.mu.RLock()
	candidates := []string{s.argoDomain, s.tunnelHost}
	mode := s.tunnelMode
	s.mu.RUnlock()
	candidates = append(candidates, s.relayHost())
	for _, host := range candidates {
		host = normalizeRelayHost(host)
		if host != "" && (isTempRelayHost(host) || mode == "quick") {
			return host
		}
	}
	return ""
}

func (s *runtimeState) adminSettingsForm(scope, base, csrf string) string {
	var b strings.Builder
	snap, uptime := s.snapshotValues()
	fmt.Fprintf(&b, "<p class=\"note\">在线 %d · 房间 %d · 运行 %d 秒</p>",
		snap.players, len(snap.rooms), uptime)
	if scope == "secret" {
		b.WriteString(s.reachStatusHTML(base, csrf))
		// Operator door only: the node subscription itself (base64),
		// copyable, plus its URL. Cached value only -- never refresh
		// synchronously here (public-IP probe would hang the page);
		// the background refresh keeps it current.
		s.mu.RLock()
		sub := s.cachedSub
		haveIP := s.serverIP != ""
		s.mu.RUnlock()
		b.WriteString("<label>节点订阅（base64）</label>")
		if sub == "" {
			if note := s.reachEmptySubNote(); note != "" {
				b.WriteString("<p class=\"note\">" + html.EscapeString(note) + "</p>")
			} else {
				b.WriteString("<p class=\"note\">节点生成中，稍后刷新本页。</p>")
			}
		} else {
			b.WriteString("<textarea id=\"node-sub\" rows=\"6\" readonly>" +
				html.EscapeString(sub) + "</textarea>")
			b.WriteString("<button type=\"button\" onclick=\"var t=document.getElementById('node-sub');t.select();if(navigator.clipboard){navigator.clipboard.writeText(t.value)}else{document.execCommand('copy')}\">复制节点</button>")
			if haveIP {
				if link := s.subscriptionURL(); link != "" {
					b.WriteString("<label>订阅地址</label><input type=\"text\" readonly value=\"" +
						html.EscapeString(link) + "\">")
				}
			}
		}
	}
	b.WriteString("<form method=\"post\" action=\"" + base + "/save\">")
	b.WriteString("<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">")
	for _, f := range adminFields(scope) {
		managed := s.envManaged(f.key) && !relayConsoleKey(f.key)
		dis := ""
		if managed {
			dis = " disabled"
		}
		label := f.label
		if scope == "secret" {
			effect := "热生效"
			if f.restart {
				effect = "重启生效"
			}
			label += "（" + f.key + " · " + effect + "）"
		}
		b.WriteString("<label>" + html.EscapeString(label) + "</label>")
		val := s.adminFieldValue(f)
		if f.key == "TUNNEL_SECRET" || f.key == "PUBLIC_HOST" {
			val = s.configuredRelayValue(f.key)
		}
		placeholder := ""
		if f.key == "PUBLIC_HOST" && (val == "" || isTempRelayHost(val)) {
			if temp := s.tempRelayHost(); temp != "" {
				// Quick-tunnel hostname as a hint only: visible in
				// the box, but not the value, so typing a fixed
				// hostname starts from empty and saving empty
				// keeps the temporary relay untouched. It is a
				// runtime-published value, not panel-managed
				// configuration, so the field stays editable.
				placeholder = "临时隧道：" + temp + "（填固定域名保存即更新）"
				val = ""
				managed = false
				dis = ""
			}
		}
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
			if f.key == "UDP_LAX" && val == "" {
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
			// Operator door only, plain language inside the gate:
			// value is viewable, but masked by default with
			// click-to-reveal + copy + auto-hide (screenshot guard).
			// Empty on save still means keep.
			b.WriteString("<input type=\"password\" class=\"secretval\" name=\"" + f.key + "\" value=\"" +
				html.EscapeString(val) + "\" placeholder=\"未设置，留空不改\" autocomplete=\"off\"" + dis + ">" +
				"<button type=\"button\" class=\"revealbtn\">点开显示</button>" +
				"<button type=\"button\" class=\"copybtn\">复制</button>")
		default:
			ph := ""
			if placeholder != "" {
				ph = " placeholder=\"" + html.EscapeString(placeholder) + "\""
			}
			b.WriteString("<input type=\"text\" name=\"" + f.key + "\" value=\"" +
				html.EscapeString(val) + "\"" + ph + dis + ">")
		}
		if managed {
			b.WriteString("<p class=\"note\">由面板环境变量接管，如需修改请改面板变量后重启。</p>")
		} else if relayConsoleKey(f.key) && s.envManaged(f.key) && f.key != "PUBLIC_HOST" {
			b.WriteString("<p class=\"note\">面板环境变量也有此项；在此直接填写保存后以控制台为准，重启后仍以控制台保存值为准。</p>")
			if f.note != "" {
				b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
			}
		} else if f.note != "" {
			b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
		}
	}
	b.WriteString("<button class=\"savebar\" type=\"submit\">保存</button></form>")
	if scope == "secret" {
		// Reveal/copy/auto-hide for secret values inside the gate.
		b.WriteString("<script>(function(){function hide(i){i.type='password'}document.querySelectorAll('.revealbtn').forEach(function(btn){var i=btn.previousElementSibling;btn.onclick=function(){i.type='text';setTimeout(function(){hide(i)},15000)};i.onblur=function(){setTimeout(function(){hide(i)},300)}});document.querySelectorAll('.copybtn').forEach(function(btn){var i=btn.previousElementSibling.previousElementSibling;btn.onclick=function(){if(navigator.clipboard){navigator.clipboard.writeText(i.value)}}});var sub=document.getElementById('node-sub');if(sub){sub.style.filter='blur(5px)';sub.onclick=function(){sub.style.filter='';setTimeout(function(){sub.style.filter='blur(5px)'},20000)}}})();</script>")
	}
	if state, _ := s.adminPasswordState(); state != "env" {
		b.WriteString("<p class=\"note\">管理员口令可自愿修改，不改也能正常使用后台。</p>")
		b.WriteString(adminPasswordForm(base, csrf))
	}
	b.WriteString("<form method=\"post\" action=\"" + base + "/logout\">" +
		"<button type=\"submit\">退出登录</button></form>")
	b.WriteString("<p class=\"note\">建议经 https 访问后台。</p>")
	return b.String()
}

// adminSave applies one panel save. Returns whether any saved field
// needs a restart to take effect.
func (s *runtimeState) adminSave(scope string, form url.Values) (bool, error) {
	// Snapshot reach keys before the save: the form always submits
	// them, and an unrelated save must not become a manual
	// applyForm(true) that bypasses auto-switch rate limiting.
	reachKeys := []string{"DIRECT_MODE", "PANEL_MODE", "NODE_TCP", "NODE_UDP",
		"NODE_WS", "NODE_HOST", "NODE_PORT", "DIRECT_ENABLE", "DISGUISE", "TUNNEL_MODE"}
	reachBefore := make(map[string]string, len(reachKeys))
	for _, k := range reachKeys {
		v := s.getEnv(k, "")
		switch k {
		case "DIRECT_MODE":
			v, _ = normDirectMode(v)
		case "PANEL_MODE":
			v, _ = normPanelMode(v)
		case "NODE_TCP", "NODE_UDP", "NODE_WS":
			v = normNodeSwitch(v)
		}
		reachBefore[k] = v
	}
	updates := make(map[string]string)
	restart := false
	relayTouched := false
	relayOn := s.tunnelRequested()
	relayRestart := false
	for _, f := range adminFields(scope) {
		if s.envManaged(f.key) && !relayConsoleKey(f.key) {
			continue
		}
		raw, present := form[f.key]
		if !present {
			continue
		}
		v := strings.TrimSpace(raw[0])
		if f.kind == "secret" && v == "" && f.key != "TUNNEL_SECRET" {
			continue // empty means keep the current value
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
		limit := 512
		if f.key == "TUNNEL_SECRET" {
			limit = 4096
		}
		if len(v) > limit || strings.ContainsAny(v, "\r\n\x00") {
			continue
		}
		if f.key == "PUBLIC_HOST" && v != "" && normalizeRelayHost(v) == "" {
			return restart, fmt.Errorf("中继固定域名格式不正确（只填域名，不要带 https:// 或路径）")
		}
		if f.key == "NODE_PORT" && v != "" {
			if p, err := strconv.Atoi(v); err != nil || p < 1 || p > 65535 {
				return restart, fmt.Errorf("手动入口端口须为 1-65535 的数字")
			}
		}
		if f.key == "NODE_HOST" && v != "" && !validManualNodeHost(v) {
			return restart, fmt.Errorf("手动入口 IP/域名格式不正确")
		}
		switch f.key {
		case "EDGE_PORT", "TLS_PORT", "UDP_PORT":
			if v != "" {
				if p, err := strconv.Atoi(v); err != nil || p < 1 || p > 65535 {
					return restart, fmt.Errorf("%s 须为 1-65535 的数字", f.label)
				}
			}
		case "UDP_UP_MBPS", "UDP_DOWN_MBPS", "CONN_LIMIT", "SIM_MAX":
			if v != "" {
				if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 100000 {
					return restart, fmt.Errorf("%s 须为非负数字", f.label)
				}
			}
		case "UUID":
			if v != "" && !isValidUUIDv4(v) {
				return restart, fmt.Errorf("节点身份 UUID 须为 v4 UUID 格式")
			}
		case "API_PATH":
			if strings.ContainsAny(v, " \\?#") || strings.Contains(v, "..") {
				return restart, fmt.Errorf("订阅路径格式不正确（不要带空格、?、# 或 ..）")
			}
		}
		updates[f.key] = v
		if f.restart {
			restart = true
		}
		switch f.key {
		case "DIRECT_MODE":
			v, _ = normDirectMode(v)
			updates[f.key] = v
		case "PANEL_MODE":
			v, _ = normPanelMode(v)
			updates[f.key] = v
		case "NODE_TCP", "NODE_UDP", "NODE_WS":
			v = normNodeSwitch(v)
			updates[f.key] = v
		case "TUNNEL_ENABLE":
			// Only a real change touches the relay: the form always
			// submits the toggle, and re-applying "off" on every
			// unrelated save would kill a panel-only fallback (S-08).
			if v == "1" || s.tunnelRequested() {
				// "on" re-apply is a no-op for a running
				// connector; only unchanged "off" is
				// suppressed (would kill panel fallback).
				relayTouched = true
			}
			relayOn = v == "1"
		case "TUNNEL_SECRET", "PUBLIC_HOST":
			// The form always submits the shown values; only an
			// actual change restarts the connector.
			if v != s.configuredRelayValue(f.key) {
				relayRestart = true
			}
		}
	}
	relaySaved := relayTouched || relayRestart
	if relaySaved {
		// Mark console ownership so these values keep winning
		// over panel variables after a restart, and mirror them
		// into the live environ before the connector restarts.
		updates["RELAY_CONSOLE"] = "1"
		for _, key := range []string{"TUNNEL_SECRET", "PUBLIC_HOST"} {
			if _, ok := updates[key]; !ok {
				updates[key] = s.configuredRelayValue(key)
			}
		}
	}
	if len(updates) > 0 {
		if err := s.persistAdminSettings(updates); err != nil {
			return restart, err
		}
	}
	if relaySaved {
		publishRelayEnv(updates)
	}
	switch {
	case relayTouched && !relayOn:
		s.applyRelayToggle(false, false)
	case relayRestart && (relayOn || s.tunnelRequested()):
		// Token/host edited while the relay is on: restart the
		// connector in place with the new values. The toggle is
		// always submitted with the form, so this must not be
		// masked by the plain "on" path (which is a no-op for a
		// connector that is already running).
		s.applyRelayToggle(true, true)
	case relayTouched:
		s.applyRelayToggle(relayOn, false)
	}
	if _, ok := updates["NODE_HOST"]; ok {
		// Drop the cached detected address so clearing the manual
		// value re-probes instead of keeping the old manual host.
		s.mu.Lock()
		s.serverIP = ""
		s.mu.Unlock()
	}
	for _, key := range reachKeys {
		if v, ok := updates[key]; ok && v != reachBefore[key] {
			s.applyForm(true)
			s.reachWake()
			break
		}
	}
	for _, key := range []string{"NODE_HOST", "NODE_PORT", "UDP_LAX", "AS_TAG"} {
		if _, ok := updates[key]; ok {
			go s.refreshSubscription()
			break
		}
	}
	return restart, nil
}
