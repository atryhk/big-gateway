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
// libc) carries the key -- under its canonical name OR any alias
// spelling it replaced. Those win over the panel and are shown
// disabled. Checking only the canonical name let an alias-deployed
// secret (TG_BOT_TOKEN, SUB_TOKEN, CFIP, REALITY_SNI, ...) render
// editable and a whole-form save copy it into the sealed settings
// under the canonical key, after which alias rotation in the panel
// environment could never win again. envOverrides (sealed settings)
// and compiled defaults do not count: the panel owns those layers.
func (s *runtimeState) envManaged(key string) bool {
	names := []string{key}
	names = append(names, envAliases[key]...)
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return true
		}
		if _, ok := envFromLibc(name); ok {
			return true
		}
	}
	return false
}

// envManagedViaAlias reports whether the environment carries the
// key only under an old spelling, for the honest form note.
func (s *runtimeState) envManagedViaAlias(key string) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return false
	}
	if _, ok := envFromLibc(key); ok {
		return false
	}
	for _, name := range envAliases[key] {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return true
		}
		if _, ok := envFromLibc(name); ok {
			return true
		}
	}
	return false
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
	case "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE":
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
		v, ok := s.envOverrides[key]
		s.mu.RUnlock()
		if ok {
			return strings.TrimSpace(v)
		}
		// Console owns the relay toggle but never saved this
		// field: the environment value is still the configured
		// one. (Ownership alone must not blank it, and an
		// unrelated save must not mirror it into settings.)
	}
	v := strings.TrimSpace(s.getEnv(key, ""))
	if key == "PUBLIC_HOST" && strings.HasSuffix(strings.ToLower(v), quickTunnelSuffix) {
		return ""
	}
	return v
}

// publishRelayEnv mirrors console-owned relay values into the live
// environ the connector module reads at cf_start, clearing stale
// alias spellings so an old ARGO_* value cannot shadow the new one.
func publishRelayEnv(values map[string]string) {
	for _, key := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE"} {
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

// legacyReachKeys are the deleted sentinel-era档位 keys. They are
// ignored by every reader now; a settings file still carrying them
// gets a console notice and the next persist strips them, instead
// of silently keeping a dead档位 forever.
var legacyReachKeys = []string{"DIRECT_MODE", "PANEL_MODE", "NO_PUBLIC_PORT"}

func (s *runtimeState) legacyReachKeysPresent() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, k := range legacyReachKeys {
		if _, ok := s.envOverrides[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// adminPersistMu serialises settings writes process-wide: two
// concurrent saves (node action + whole-form) must not snapshot
// under the lock and then race the file write outside it, letting
// the later writer clobber the earlier one's newer values.
var adminPersistMu sync.Mutex

// environSnapshotKeys records, per runtime state, which names
// snapshotEnv copied out of the process environment at boot
// (stealth_linux.go). envOverrides deliberately mixes three layers
// -- the environ snapshot, the sealed settings file and the
// launcher profile -- because every reader wants one merged view.
// Persistence must not: writing the merged view back copied every
// panel variable (tokens, ADMIN_PASSWORD, PATH, ...) into the
// sealed settings file, after which deleting or rotating the panel
// variable resurrected the stale copy on the next boot and the
// envManaged "console never copies the environment" design was
// bypassed wholesale. persistAdminSettingsMode therefore writes
// only the settings layer already on disk plus the caller's
// updates, and this registry (plus the live environ) identifies
// environ-sourced names so a settings file contaminated by an
// older build is cleaned on the next save.
var environSnapshotMu sync.Mutex
var environSnapshotKeys = map[*runtimeState]map[string]bool{}

func noteEnvironSnapshotKeys(s *runtimeState, keys map[string]bool) {
	if s == nil || len(keys) == 0 {
		return
	}
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	dst := environSnapshotKeys[s]
	if dst == nil {
		dst = make(map[string]bool, len(keys))
		environSnapshotKeys[s] = dst
	}
	for k := range keys {
		dst[k] = true
	}
}

func (s *runtimeState) environSnapshotHas(name string) bool {
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	return environSnapshotKeys[s][name]
}

// envClearedKeys records names this process deliberately unset
// before the boot snapshot (applyBootSettingsReplay clearing an
// unpaired tunnel credential, a TUNNEL_MODE tombstone, stale relay
// aliases). snapshotEnv merges the exec-time /proc/self/environ
// block, which still carries the panel value the clear removed;
// without this record the snapshot resurrects exactly the value
// the replay decided must not run. A later envSet of the same name
// cancels the record.
var envClearedMu sync.Mutex
var envClearedKeys = map[string]bool{}

func noteEnvCleared(key string, cleared bool) {
	envClearedMu.Lock()
	defer envClearedMu.Unlock()
	if cleared {
		envClearedKeys[key] = true
	} else {
		delete(envClearedKeys, key)
	}
}

func envClearedHas(key string) bool {
	envClearedMu.Lock()
	defer envClearedMu.Unlock()
	return envClearedKeys[key]
}

// simPlayersMarkerName is the plaintext game-settings marker the
// thin launcher's fallback reads. The sealed settings are
// deliberately opaque to the launcher (it is a plain game server
// and must not touch operator configuration), so a console
// SIM_PLAYERS=0 never reached the fallback bots: they kept
// warming the arena while the operator had turned them off. The
// marker carries only this one non-secret game toggle.
const simPlayersMarkerName = "driftline-game.json"

// syncSimPlayersMarker writes the effective SIM_PLAYERS toggle to
// the plaintext marker beside the leaderboard, where the thin
// fallback looks. Called after settings load and on console save,
// so the marker is current before the next restart's fallback
// window. Skipped when baseDir is unknown (unit-test states): the
// deployment directory is the only place the launcher reads.
func (s *runtimeState) syncSimPlayersMarker() {
	s.mu.RLock()
	base := s.baseDir
	s.mu.RUnlock()
	if base == "" {
		return
	}
	on := 1
	switch strings.ToLower(strings.TrimSpace(s.getEnv("SIM_PLAYERS", ""))) {
	case "0", "false", "no", "off":
		on = 0
	}
	dir := filepath.Join(base, ".local", "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		operatorWarnf("game settings marker could not be written (%v); the fallback server may not honour the bot toggle", err)
		return
	}
	body := fmt.Sprintf("{\"sim_players\": %d}\n", on)
	if err := atomicWrite0600(filepath.Join(dir, simPlayersMarkerName), []byte(body)); err != nil {
		operatorWarnf("game settings marker could not be written (%v); the fallback server may not honour the bot toggle", err)
	}
}

// settingsKeyNames returns key plus every alias spelling in both
// directions: the names a canonical key replaced, and (when key is
// itself an old spelling found in a settings file) its canonical
// name and sibling spellings.
func settingsKeyNames(key string) []string {
	names := []string{key}
	names = append(names, envAliases[key]...)
	for canonical, aliases := range envAliases {
		for _, alias := range aliases {
			if alias == key {
				names = append(names, canonical)
				names = append(names, aliases...)
			}
		}
	}
	seen := make(map[string]bool, len(names))
	out := names[:0]
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// environSourcedKey reports whether the process environment carries
// the key (any spelling): the boot snapshot registry covers values
// that arrived through libc setenv and were scrubbed from the block
// afterwards, os.Getenv covers the exec-time copy, and envFromLibc
// covers names published into the live block after boot (the
// connector's temporary hostname, relay values republished by
// publishRelayEnv).
func (s *runtimeState) environSourcedKey(key string) bool {
	for _, name := range settingsKeyNames(key) {
		if s.environSnapshotHas(name) {
			return true
		}
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return true
		}
		if _, ok := envFromLibc(name); ok {
			return true
		}
	}
	return false
}

// validSettingsKey is the KEY shape the settings loader and the
// plaintext discriminator accept. Anything else (a newline smuggled
// in a key, punctuation) can never round-trip and must not be
// written: one injected line could mint a whole extra setting.
func validSettingsKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') ||
			(i > 0 && '0' <= c && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// validSettingsValue rejects values the line format cannot
// round-trip: CR/LF/NUL and other control bytes would inject extra
// settings lines on the next load, and leading/trailing space or
// quote characters are trimmed by the loader, silently corrupting
// the stored value. Rejecting honestly beats persisting a value
// that reads back as a different one.
func validSettingsValue(v string) bool {
	if v != strings.TrimSpace(v) {
		return false
	}
	if strings.HasPrefix(v, "\"") || strings.HasPrefix(v, "'") ||
		strings.HasSuffix(v, "\"") || strings.HasSuffix(v, "'") {
		return false
	}
	for i := 0; i < len(v); i++ {
		if (v[i] < 0x20 && v[i] != '\t') || v[i] == 0x7f {
			return false
		}
	}
	return true
}

// neverPersistSettingsKeys are names that are never settings, no
// matter which layer they arrived from: ADMIN_PASSWORD (the stored
// form is the salted hash; a plaintext copy in settings outlives
// panel-variable deletion and overrides a changed password),
// runtime signals and seal material, and plain process-environment
// entries a whole-environ snapshot used to copy in. KSRT_* decision
// switches and the legacy sentinel keys are handled alongside.
var neverPersistSettingsKeys = map[string]bool{
	"ADMIN_PASSWORD": true, "LINK_FAIL": true, "STATE_SEAL_KEY": true,
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true,
	"SHELL": true, "TERM": true, "PWD": true, "OLDPWD": true,
	"SHLVL": true, "HOSTNAME": true, "LS_COLORS": true,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	"GOTRACEBACK": true, "GOMEMLIMIT": true, "GOGC": true,
	"GOMAXPROCS": true, "NODE_ENV": true,
}

func neverPersistSettingsKey(key string) bool {
	if neverPersistSettingsKeys[key] || strings.HasPrefix(key, "KSRT_") {
		return true
	}
	for _, lk := range legacyReachKeys {
		if key == lk {
			return true
		}
	}
	return false
}

// parseSettingsLayer reads KEY=value lines exactly the way
// loadProfileLocked does (trimmed line, trimmed key, quote-trimmed
// value, last duplicate wins), so the layer persist rewrites is
// the layer the loader would have read.
func parseSettingsLayer(plain []byte) map[string]string {
	layer := make(map[string]string)
	for _, line := range strings.Split(string(plain), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !found || k == "" {
			continue
		}
		layer[k] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return layer
}

// readSettingsLayer returns the settings layer currently on disk:
// the main file when it unseals (or is an operator plaintext
// upload), otherwise the same-generation backup. A damaged main
// file is quarantined and warned about, never silently overwritten
// -- and a damaged backup is quarantined too, instead of being
// silently replaced by the next backup refresh.
func readSettingsLayer(path string) map[string]string {
	if raw, err := os.ReadFile(path); err == nil {
		if plain, ok := unsealEnv(raw); ok {
			return parseSettingsLayer(plain)
		}
		if looksLikePlaintextSettings(raw) {
			return parseSettingsLayer(raw)
		}
		aside := quarantineDamaged(path)
		operatorWarnf("settings file %s was damaged or empty; %s", filepath.Base(path), quarantineClause(aside))
	} else if !os.IsNotExist(err) {
		operatorWarnf("settings file %s could not be read (%v); falling back to its backup", filepath.Base(path), err)
	}
	if raw, err := os.ReadFile(path + ".bak"); err == nil {
		if plain, ok := unsealEnv(raw); ok {
			return parseSettingsLayer(plain)
		}
		if looksLikePlaintextSettings(raw) {
			return parseSettingsLayer(raw)
		}
		aside := quarantineDamaged(path + ".bak")
		operatorWarnf("settings backup %s was damaged or empty; %s", filepath.Base(path)+".bak", quarantineClause(aside))
	} else if !os.IsNotExist(err) {
		operatorWarnf("settings backup %s could not be read (%v)", filepath.Base(path)+".bak", err)
	}
	return make(map[string]string)
}

// filterSettingsLayer decides which inherited on-disk entries may
// be written back. Console-owned relay values and honeypot-rotated
// credentials are settings by design and survive even when the
// panel environment also carries the name (that override is their
// whole point); internal markers and the password hash likewise.
// Everything environ-sourced is stripped so deleting or rotating a
// panel variable takes effect instead of resurrecting the copy an
// older build sealed into the file. purgeMemory lists entries that
// must also leave the live merged view: legacy keys, malformed
// entries, and a settings-sourced ADMIN_PASSWORD (an environ one
// stays live -- it is the operator's current password source, it
// just never reaches disk).
func (s *runtimeState) filterSettingsLayer(layer, updates map[string]string) (kept map[string]string, purgeMemory []string, relayOwned, rotationOwned bool) {
	relayOwned = layer["RELAY_CONSOLE"] == "1" || updates["RELAY_CONSOLE"] == "1" || s.relayConsoleOwned()
	rotationOwned = layer["ACCESS_TOKEN_ROTATED"] == "1" || updates["ACCESS_TOKEN_ROTATED"] == "1" || s.rotationOwned()
	kept = make(map[string]string, len(layer))
	for k, v := range layer {
		if _, inUpdates := updates[k]; inUpdates {
			continue // the caller's update (or deletion) decides
		}
		switch {
		case !validSettingsKey(k) || !validSettingsValue(v):
			purgeMemory = append(purgeMemory, k)
		case neverPersistSettingsKey(k):
			if k == "ADMIN_PASSWORD" && !s.environSourcedKey(k) {
				purgeMemory = append(purgeMemory, k)
			}
			for _, lk := range legacyReachKeys {
				if k == lk {
					purgeMemory = append(purgeMemory, k)
				}
			}
		case v == "" && !relayOwned:
			// A dead empty line (the loader ignores it outside the
			// relay tombstones, and those only mean something
			// under console ownership).
		case (k == "RELAY_CONSOLE" || k == "ACCESS_TOKEN_ROTATED") && v != "1":
			// A dead marker value: ownership is "1" or nothing.
		case k == "PUBLIC_HOST" && isTempRelayHost(v):
			// The connector's runtime hostname is not operator
			// configuration and must not be sealed as if it were.
		case relayOwned && relayConsoleKey(k):
			kept[k] = v
		case rotationOwned && rotationKey(k):
			kept[k] = v
		case k == "ADMIN_PASSWORD_HASH" || k == "RELAY_CONSOLE" || k == "ACCESS_TOKEN_ROTATED":
			kept[k] = v
		case s.environSourcedKey(k):
			// Environ copy sealed in by an older build: strip it
			// so the panel variable stays the single source. The
			// live snapshot in memory is untouched.
		default:
			kept[k] = v
		}
	}
	return kept, purgeMemory, relayOwned, rotationOwned
}

// healSettingsLayer restores the bounded set of settings-owned
// entries from memory when the disk layer lost them (main and
// backup both damaged/deleted mid-run, or a honeypot rotation
// whose sealed write failed): the password hash, the ownership
// markers, and the values those markers own. Nothing else is
// healed from the merged view -- environ and profile values are
// indistinguishable there, and copying them back is the bug.
func (s *runtimeState) healSettingsLayer(kept, updates map[string]string, relayOwned, rotationOwned bool) {
	keys := []string{"ADMIN_PASSWORD_HASH", "RELAY_CONSOLE", "ACCESS_TOKEN_ROTATED"}
	if relayOwned {
		keys = append(keys, "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE")
	}
	if rotationOwned {
		keys = append(keys, "ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
			"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN")
	}
	s.mu.RLock()
	mem := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := s.envOverrides[k]; ok {
			mem[k] = v
		}
	}
	s.mu.RUnlock()
	for k, v := range mem {
		if _, ok := kept[k]; ok {
			continue
		}
		if _, ok := updates[k]; ok {
			continue
		}
		if !validSettingsValue(v) {
			continue
		}
		if (k == "RELAY_CONSOLE" || k == "ACCESS_TOKEN_ROTATED") && v != "1" {
			continue
		}
		if k == "PUBLIC_HOST" && isTempRelayHost(v) {
			continue
		}
		if v == "" && !(relayOwned && (k == "TUNNEL_SECRET" || k == "PUBLIC_HOST" || k == "TUNNEL_MODE")) {
			continue
		}
		kept[k] = v
	}
}

// persistAdminSettings merges updates into the sealed settings
// file atomically. Empty value deletes the key (relay token/host/
// mode keep an explicit empty tombstone). Only the settings layer
// already on disk, the bounded healed entries and this call's
// updates are written -- never the merged envOverrides view, whose
// environ snapshot must not reach disk. Memory commits only after
// the file write succeeds: a failed write must not leave hot
// fields live in memory yet gone after restart while the panel
// reports failure. The commit merges into the live map instead of
// replacing it, so a concurrent update landing during the file
// write is not clobbered by a stale snapshot.
func (s *runtimeState) persistAdminSettings(updates map[string]string) error {
	return s.persistAdminSettingsMode(updates, false)
}

// commitOnFailure is the honeypot-rotation exception: burned
// credentials must stay burned in this process even if the sealed
// write fails.
func (s *runtimeState) persistAdminSettingsMode(updates map[string]string, commitOnFailure bool) error {
	for k, v := range updates {
		if !validSettingsKey(k) || neverPersistSettingsKey(k) {
			return fmt.Errorf("设置项 %q 不允许写入设置文件，未保存", k)
		}
		if !validSettingsValue(v) {
			return fmt.Errorf("设置项 %s 的值含换行/控制字符或首尾引号空格，未保存", k)
		}
	}
	adminPersistMu.Lock()
	defer adminPersistMu.Unlock()
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		baseDir = s.resolveBaseDir()
	}
	path := filepath.Join(baseDir, "driftline-settings.dat")
	layer := readSettingsLayer(path)
	kept, purgeMemory, relayOwned, rotationOwned := s.filterSettingsLayer(layer, updates)
	s.healSettingsLayer(kept, updates, relayOwned, rotationOwned)
	for k, v := range updates {
		if v == "" && k != "TUNNEL_SECRET" && k != "PUBLIC_HOST" && k != "TUNNEL_MODE" {
			delete(kept, k)
		} else {
			// Relay token/host/mode keep an explicit empty
			// tombstone: clearing them in the console must keep
			// winning over a panel variable after a restart, not
			// resurrect it.
			kept[k] = v
		}
	}
	commit := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.envOverrides == nil {
			s.envOverrides = make(map[string]string)
		}
		for _, k := range legacyReachKeys {
			delete(s.envOverrides, k)
		}
		for _, k := range purgeMemory {
			if _, inUpdates := updates[k]; !inUpdates {
				delete(s.envOverrides, k)
			}
		}
		for k, v := range updates {
			if v == "" && k != "TUNNEL_SECRET" && k != "PUBLIC_HOST" && k != "TUNNEL_MODE" {
				delete(s.envOverrides, k)
			} else {
				s.envOverrides[k] = v
			}
		}
	}
	keys := make([]string, 0, len(kept))
	for k := range kept {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + kept[k] + "\n")
	}
	sealed, err := sealEnv([]byte(b.String()))
	if err != nil {
		if commitOnFailure {
			commit()
		}
		return err
	}
	// Same atomic write as every other state path: unique temp
	// name (no fixed .tmp for concurrent saves to stomp), 0600
	// before any bytes land, fsync before rename.
	if err := atomicWrite0600(path, sealed); err != nil {
		if commitOnFailure {
			commit()
		}
		return err
	}
	commit()
	// Same-generation backup, as with the server store: a later
	// torn or bit-flipped settings file restores from this copy.
	// The backup is a copy of the just-written filtered file, so
	// stripped environ copies leave both generations at once.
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
	s.linkGen++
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
	case rest == "/password" && req.method == "POST" && scope == "secret":
		// Password change is operator-door only: the ordinary
		// /admin door shares the default password, so letting it
		// change the password hands full takeover (both doors)
		// to anyone who knows the default.
		form, _ := url.ParseQuery(string(body.data))
		if !s.adminCSRFOK(sess, form) {
			return s.adminWrite(bw, req, 403, adminPage("已拒绝", "<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
		}
		if !s.checkAdminPassword(form.Get("current_password")) {
			return s.adminWrite(bw, req, 403, adminPage("修改管理员口令",
				"<p class=\"err\">当前口令不正确。</p>"+
					adminPasswordForm(base, sess.csrf)), nil, keep)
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
		consoleLogPush("[ok] 管理员口令已修改，全部会话已踢掉")
		adminState.dropAllSessions()
		id, _ := adminState.newSession(scope)
		return s.adminWrite(bw, req, 303, adminPage("已修改", "<p>口令已修改。</p>"),
			[]headerPair{adminSetCookie(id), {"Location", base}}, keep)
	case (rest == "" || rest == "/") && (req.method == "GET" || req.method == "HEAD"):
		msg := ""
		if q := queryValue(req.query, "saved"); q == "1" {
			msg = "已保存。"
		} else if q == "restart" {
			msg = "已保存，部分设置重启后生效。"
		} else if q == "queued" {
			msg = "已排队执行（连接器重启进行中），稍后刷新本页确认结果。"
		}
		if scope == "secret" {
			return s.adminWrite(bw, req, 200,
				consolePage(s.adminSettingsFormMsg(scope, base, sess.csrf, msg)), nil, keep)
		}
		if msg != "" {
			msg = "<p>" + msg + "</p>"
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
		if err == nil && scope == "secret" {
			consoleLogPush("[ok] 控制台配置已保存")
		}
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
		"<label>当前口令</label><input type=\"password\" name=\"current_password\" autocomplete=\"current-password\">" +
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
			{"TUNNEL_ENABLE", "隧道接入", "toggle", nil, "隧道开关，开=临时域名隧道节点（填凭据+固定域名则固定）；保存即下载/拆除，约几秒生效。", false},
			{"TUNNEL_SECRET", "隧道令牌", "secret", nil, "固定隧道令牌（推荐长期用：域名不变、不用每次重导订阅）。三步：①Cloudflare Zero Trust 建 Tunnel 复制 token 填这里；②下面填绑定的固定域名；③保存即自动切换重连。清空并保存回到临时隧道。", false},
			{"PUBLIC_HOST", "隧道固定域名", "text", nil, "固定隧道域名，与上面令牌成对（在 Cloudflare 给隧道绑的那个域名）。填好保存即切换；清空并保存回到临时域名（每次重启会变）。", false},
			{"NODE_HOST", "手动入口 IP/域名", "text", nil, "直连节点公布的入口地址，手动填写优先于自动探测（出入口 IP 不同时填入口）；留空自动探测。保存即生效。", false},
			{"NODE_PORT", "手动入口端口", "text", nil, "直连节点公布的入口端口，NAT/面板映射端口与监听端口不同时填写；留空用监听端口。保存即生效。", false},
			{"NODE_TCP", "直连TCP节点", "select", []string{"auto", "on", "off"}, "REALITY 节点手动开关，auto/on=开（默认全开），off=停用，保存即生效且重启不擅自恢复。", false},
			{"NODE_UDP", "直连UDP节点", "select", []string{"auto", "on", "off"}, "HY2 节点手动开关，auto/on=开（默认全开），off=停用，保存即生效且重启不擅自恢复。", false},
			{"NODE_WS", "隧道WS节点", "select", []string{"auto", "on", "off"}, "隧道 WS 节点手动开关，auto=随隧道开关，on=请求起隧道，off=不建不公布（隧道开时面板仍可走隧道）。保存即生效。", false},
			{"MEDIA_ENABLE", "媒体库", "toggle", nil, "私人媒体库开关（默认开，首页导航可见）；/media 页面公开，管理页需入口链接或本控制台会话，播放走签名链接；显式关才下线。保存即生效。", false},
			{"MEDIA_PUBLIC_IMG", "公开贴图代理", "toggle", nil, "公开图片代理开关（默认关）；仅图片、限流、SSRF 防护。保存即生效。", false},
			{"MEDIA_MAX_STREAMS", "媒体并发路数", "text", nil, "同时播放路数 1-4，默认 2。保存即生效。", false},
			{"NOTIFY_ON", "启动通知", "toggle", nil, "启动通知开关，推送订阅地址与节点。", false},
			{"NOTIFY_TOKEN", "通知令牌", "secret", nil, "通知机器人令牌。", false},
			{"NOTIFY_CHAT", "通知频道", "text", nil, "通知接收频道/会话编号。", false},
			{"NOTIFY_NAME", "实例标识名", "text", nil, "通知与安全告警里标注是哪一台（多台部署时区分）；留空依次用节点前缀/主机名。保存即生效。", false},
			{"LOW_MEM", "小规格模式", "select", []string{"", "1", "0"}, "低内存档（连接数/堆/并发）；自动/开/关，重启后生效。", true},
			{"NODE_PREFIX", "节点名称前缀", "text", nil, "订阅里各节点显示名前缀，重启后生效。", true},
			{"TLS_SNI", "直连入口名称", "text", nil, "直连 TCP 节点借用的握手域名，重启后生效。", true},
			{"UDP_SNI", "UDP 入口名称", "text", nil, "UDP 节点证书/握手域名，重启后生效。", true},
			{"CDN_PROTOCOL", "隧道传输方式", "select", []string{"http2", "quic"}, "隧道传输协议 http2/quic，重启后生效。", true},
			{"ACCESS_TOKEN", "订阅访问令牌", "secret", nil, "订阅路径访问令牌，设置后订阅地址需带令牌。", false},
			{"ACCESS_TOKEN_PREV", "订阅令牌轮换宽限（旧令牌）", "secret", nil, "轮换订阅令牌时填旧令牌，宽限期内旧订阅仍可拉取；留空不启用。", false},
			{"ACCESS_TOKEN_PREV_UNTIL", "旧令牌宽限截止（Unix 秒）", "text", nil, "旧订阅令牌失效时刻（Unix 秒）；过期后仅新令牌有效。", false},
			{"HONEYPOT_TOKEN", "诱饵凭据（可选）", "secret", nil, "业务永不使用的诱饵令牌，有人用它拉订阅即判定未授权读取，自动轮换订阅令牌（旧令牌宽限24小时，节点与隧道不动）并告警；留空关闭。", false},
			{"API_PATH", "订阅路径", "text", nil, "自定义订阅路径（不带斜杠）；留空用默认固定路径。重启后生效，旧订阅地址随之失效。", true},
			{"API_PATH_SEED", "订阅路径模式", "select", []string{"", "0", "1"}, "空/0=默认固定路径，1=每部署派生不可猜路径（API_PATH 填写时优先）。重启后生效。", true},
			{"EDGE_HOST", "隧道入口地址", "text", nil, "隧道节点公布的入口地址（IP/域名）；留空用内置默认。重启后生效。", true},
			{"EDGE_PORT", "隧道入口端口", "text", nil, "隧道节点公布的入口端口；留空 443。重启后生效。", true},
			{"TLS_PORT", "直连独立端口", "text", nil, "直连 TCP 节点独立监听端口（面板多端口映射时用）；留空与主端口相同。重启后生效。", true},
			{"UDP_PORT", "UDP 独立端口", "text", nil, "UDP 节点独立监听端口；留空与主端口相同。重启后生效。", true},
			{"UDP_BRUTAL", "UDP Brutal 拥塞", "toggle", nil, "开=信任客户端声明带宽强发（大规格默认开、小规格默认关）；重启后生效，客户端需重新导入订阅。", true},
			{"UDP_UP_MBPS", "Brutal 上传上限 Mbps", "text", nil, "客户端下载方向上限；留空默认 100。重启后生效。", true},
			{"UDP_DOWN_MBPS", "Brutal 下载上限 Mbps", "text", nil, "客户端上传方向上限；留空默认 50。重启后生效。", true},
			{"UDP_LAX", "UDP 不安全连接", "toggle", nil, "订阅 UDP 节点带 insecure=1（默认开）；关=只校验证书。保存即刷新订阅。", false},
			{"UDP_MASK", "UDP 报文处理", "toggle", nil, "UDP 报文变换处理；开启后 UDP 游戏回包自动停用。重启后生效，客户端需重新导入订阅。", true},
			{"UDP_MASK_KEY", "UDP 报文处理口令", "secret", nil, "处理口令，未设置时自动派生，留空不改。重启后生效。", true},
			{"CONN_LIMIT", "连接数上限", "text", nil, "全局并发连接上限；留空按规格档位。重启后生效。", true},
			{"DNS_FINAL", "出口 DNS", "text", nil, "节点出口解析用的 DNS（如 1.1.1.1 或 https://…/dns-query）；留空自动。重启后生效。", true},
			{"AS_TAG", "节点地区标签", "text", nil, "订阅节点名地区标签，填 0 关闭自动探测；留空自动。保存即刷新订阅。", false},
			{"NOTIFY_API", "通知接口", "text", nil, "通知接口基地址（自建反代时填）；留空官方。保存即生效。", false},
			{"UUID", "节点身份 UUID", "secret", nil, "全部节点共用身份（v4 UUID）；改动后所有客户端必须重新导入订阅，留空不改。重启后生效，慎改。", true},
			{"DEBUG_LOG", "调试日志", "select", []string{"", "1", "0"}, "详细诊断日志开关；排查问题时开。重启后生效。", true},
		}
	}
	return []adminField{
		{"SIM_PLAYERS", "机器人陪练", "toggle", nil, "陪练机器人 填充房间，声明身份。", false},
		{"SIM_LEVEL", "陪练强度", "select", []string{"quiet", "normal", "lively"}, "", false},
		{"UDP_GAME", "UDP 游戏回包", "toggle", nil, "关闭时 UDP 只走数据面。", false},
		{"SIM_MAX", "陪练人数上限", "text", nil, "机器人陪练最多人数；留空按强度档位。保存即生效。", false},
		{"SIM_TZ", "陪练时区", "text", nil, "昼夜曲线时区（如 Asia/Shanghai）；留空跟随服务器。保存即生效。", false},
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

// adminSelectDefault is the effective value of a select field when
// nothing is configured (or the configured value is not an option
// the form can show). The form must render THIS as selected and a
// save must compare against it: rendering nothing selected made
// the browser submit the first option, and whole-form saves pinned
// that default into settings on any unrelated edit.
func adminSelectDefault(key string) string {
	switch key {
	case "NODE_TCP", "NODE_UDP", "NODE_WS", "CHANNEL_PROTOCOL", "RESOURCE_TIER":
		return "auto"
	case "CDN_PROTOCOL":
		return "http2"
	case "SIM_LEVEL":
		if lowMemMode {
			return "quiet"
		}
		return "normal"
	case "CHANNEL_MODE":
		return "single"
	case "SUB_MODE":
		return "account"
	case "DISGUISE":
		return "game"
	case "SEED_MODE":
		return "1"
	}
	return ""
}

// adminFieldCurrent is the field's current effective value in the
// exact spelling the form submits (toggle "1"/"0", select option,
// text/secret value). Display and change-set save both use it, so
// what the operator sees is what an unchanged save compares equal
// to -- including code defaults a plain env read misses (the
// big-mouse UDP_BRUTAL default-on, empty-means-on toggles, the
// tunnel toggle following TUNNEL_SECRET/PUBLIC_HOST presence).
func (s *runtimeState) adminFieldCurrent(f adminField) string {
	switch f.key {
	case "TUNNEL_ENABLE":
		if s.tunnelRequested() {
			return "1"
		}
		return "0"
	case "TUNNEL_SECRET", "PUBLIC_HOST":
		return s.configuredRelayValue(f.key)
	}
	val := s.adminFieldValue(f)
	switch f.kind {
	case "toggle":
		switch strings.ToLower(val) {
		case "1", "true", "yes", "on":
			return "1"
		case "0", "false", "no", "off":
			return "0"
		}
		// Empty (or an unrecognised spelling the readers treat
		// as unset) follows the field's code default.
		if adminToggleDefaultOn(f.key) {
			return "1"
		}
		return "0"
	case "select":
		v := strings.ToLower(val)
		if f.key == "TUNNEL_MODE" {
			switch v {
			case "none", "disabled":
				v = "off"
			case "on":
				v = "quick"
			}
		}
		for _, opt := range f.options {
			if v == opt {
				return v
			}
		}
		return adminSelectDefault(f.key)
	}
	return val
}

// isTempRelayHost reports whether host is a quick-tunnel hostname
// assigned at runtime, as opposed to a fixed hostname the operator
// configured.
func isTempRelayHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), quickTunnelSuffix)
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
	return s.adminSettingsFormMsg(scope, base, csrf, "")
}

// adminSettingsFormMsg renders the settings page body. The secret
// door is the reskinned console (dark single page: copy row, node
// rows, status card, config card with every variable, output
// card, floating save bar). The ordinary door keeps its plain
// game-backend rendering byte for byte in structure.
func (s *runtimeState) adminSettingsFormMsg(scope, base, csrf, msg string) string {
	var b strings.Builder
	snap, uptime := s.snapshotValues()
	secret := scope == "secret"
	fields := adminFields(scope)
	if secret {
		fields = consoleOrderedFields(fields)
		badges, nodes, status := s.reachConsoleParts(base, csrf)
		b.WriteString("<h1>" + html.EscapeString(consoleTitle) +
			" " + badges + "</h1>")
		b.WriteString(s.consoleCopyRow())
		b.WriteString(nodes)
		b.WriteString(status)
		fmt.Fprintf(&b, "<p class=\"note\">在线 %d · 房间 %d · 运行 %d 秒</p>",
			snap.players, len(snap.rooms), uptime)
	} else {
		fmt.Fprintf(&b, "<p class=\"note\">在线 %d · 房间 %d · 运行 %d 秒</p>",
			snap.players, len(snap.rooms), uptime)
	}
	if secret {
		b.WriteString(`<div class="card">`)
	}
	b.WriteString("<form method=\"post\" action=\"" + base + "/save\">")
	b.WriteString("<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">")
	for _, f := range fields {
		managed := s.envManaged(f.key) && !relayConsoleKey(f.key)
		dis := ""
		if managed {
			dis = " disabled"
		}
		val := s.adminFieldValue(f)
		if f.kind == "toggle" || f.kind == "select" {
			// Render the effective value (code defaults
			// included) as the selected option; an unselected
			// select submits its first option and would pin a
			// default the operator never chose.
			val = s.adminFieldCurrent(f)
		}
		if f.key == "TUNNEL_SECRET" || f.key == "PUBLIC_HOST" {
			val = s.configuredRelayValue(f.key)
		}
		placeholder := ""
		if f.key == "PUBLIC_HOST" && (val == "" || isTempRelayHost(val)) {
			if temp := s.tempRelayHost(); temp != "" {
				// Quick-tunnel hostname as a hint only: visible in
				// the box, but not the value, so typing a fixed
				// hostname starts from empty and saving empty
				// keeps the temporary relay untouched.
				placeholder = "临时隧道：" + temp + "（填固定域名保存即更新）"
				val = ""
				managed = false
				dis = ""
			}
		}
		if secret {
			effect := "热生效"
			if f.restart {
				effect = "重启生效"
			}
			keyLine := f.key + " · " + effect
			if f.kind == "secret" {
				keyLine += " · 秘密"
			}
			hint := f.note
			if f.kind == "secret" {
				// Honest per-field wording: TUNNEL_SECRET empty
				// really clears back to the temporary tunnel;
				// every other secret keeps its value on empty.
				if f.key == "TUNNEL_SECRET" {
					if val != "" {
						hint = "已设置，清空保存 = 清掉回临时隧道。" + hint
					} else {
						hint = "未设置（临时隧道），填上切固定隧道。" + hint
					}
				} else if val != "" {
					hint = "已设置，留空不改。" + hint
				} else {
					hint = "未设置，留空不改。" + hint
				}
			}
			b.WriteString("<label>" + html.EscapeString(f.label) +
				` <span class="key">` + html.EscapeString(keyLine) + `</span>`)
			if hint != "" {
				b.WriteString(` <span class="hint">` + html.EscapeString(hint) + `</span>`)
			}
			b.WriteString("</label>")
		} else {
			b.WriteString("<label>" + html.EscapeString(f.label) + "</label>")
		}
		switch f.kind {
		case "toggle":
			on := val == "1"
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
				if secret {
					label = consoleOptionLabel(f.key, opt)
				} else if opt == "" {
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
			// Operator door only: value viewable inside the gate,
			// masked by default with click-to-reveal + copy +
			// auto-hide (screenshot guard). No placeholder demo
			// text; the label hint carries the state. Empty on
			// save still means keep (TUNNEL_SECRET excepted).
			b.WriteString(`<div class="secretrow"><input type="password" class="secretval" name="` + f.key + `" value="` +
				html.EscapeString(val) + `" autocomplete="off"` + dis + `>` +
				`<button type="button" class="revealbtn ghost">点开显示</button>` +
				`<button type="button" class="copybtn ghost">复制</button></div>`)
			if val != "" && !managed {
				b.WriteString(`<label class="hint"><input type="checkbox" name="` +
					f.key + `__clear" value="1"> 清除此秘密（保存后生效）</label>`)
			}
		default:
			ph := ""
			if placeholder != "" {
				ph = " placeholder=\"" + html.EscapeString(placeholder) + "\""
			}
			b.WriteString("<input type=\"text\" name=\"" + f.key + "\" value=\"" +
				html.EscapeString(val) + "\"" + ph + dis + ">")
		}
		if managed {
			if s.envManagedViaAlias(f.key) {
				b.WriteString("<p class=\"note\">由面板环境变量（旧拼写）接管，如需修改请改面板变量后重启；控制台不会把旧拼写的值抄进设置。</p>")
			} else {
				b.WriteString("<p class=\"note\">由面板环境变量接管，如需修改请改面板变量后重启。</p>")
			}
		} else if secret && (f.key == "NODE_TCP" || f.key == "NODE_UDP") && !reachDirectCap(s) {
			b.WriteString("<p class=\"note\">直连未启用（策略关闭/当前配置不含），此开关暂不生效；先在设置里开启直连再调它。</p>")
		} else if secret && f.key == "NODE_UDP" && !reachHy2Cap(s) {
			b.WriteString("<p class=\"note\">当前配置未包含 UDP 直连，此开关不生效。</p>")
		} else if secret && f.key == "NODE_WS" && s.tunnelIntent().explicitOff {
			b.WriteString("<p class=\"note\">隧道已显式关闭，此开关压不过它；先开隧道接入（或改隧道模式）再调它。</p>")
		} else if secret && f.key == "TUNNEL_ENABLE" && s.tunnelIntent().offline {
			b.WriteString("<p class=\"note\">隧道被 OFFLINE/DISABLE_ARGO 硬关闭，此开关压不过它；改面板变量并重启后才恢复。</p>")
		} else if secret && s.envSourceLayer(f.key) == "default" && val != "" {
			b.WriteString("<p class=\"note\">当前值来自构建/启动器默认值；改动保存后以控制台为准，清空保存恢复默认值。</p>")
		} else if relayConsoleKey(f.key) && s.envManaged(f.key) && f.key != "PUBLIC_HOST" {
			b.WriteString("<p class=\"note\">面板环境变量也有此项；在此直接填写保存后以控制台为准，重启后仍以控制台保存值为准。</p>")
			if !secret && f.note != "" {
				b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
			}
		} else if !secret && f.note != "" {
			b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
		}
	}
	if secret {
		// Floating save bar triggers the same whole-form save.
		b.WriteString(consoleSaveBar(base, msg))
		b.WriteString("</form></div>")
		b.WriteString(s.mediaDivisionCard())
		b.WriteString(s.consoleOutputCard())
	} else {
		b.WriteString("<button class=\"savebar\" type=\"submit\">保存</button></form>")
	}
	if secret {
		b.WriteString(`<div class="card">`)
	}
	if secret {
		if state, _ := s.adminPasswordState(); state != "env" {
			b.WriteString("<p class=\"note\">管理员口令可自愿修改，不改也能正常使用后台。</p>")
			b.WriteString(adminPasswordForm(base, csrf))
		}
	}
	b.WriteString("<form method=\"post\" action=\"" + base + "/logout\">" +
		"<button type=\"submit\">退出登录</button></form>")
	b.WriteString("<p class=\"note\">建议经 https 访问后台。</p>")
	if secret {
		b.WriteString(`</div>`)
	}
	return b.String()
}

// adminSave applies one panel save. Returns whether any CHANGED
// field needs a restart to take effect.
//
// Change-set save: the form submits every field, but only values
// that differ from the current effective value (adminFieldCurrent,
// code defaults included) are persisted. Whole-form persistence
// pinned defaults into settings on any unrelated edit, copied
// alias-deployed secrets under their canonical key, stole relay
// ownership, and (big-mouse) silently turned UDP_BRUTAL off
// because the toggle displayed the empty env, not the default.
func (s *runtimeState) adminSave(scope string, form url.Values) (bool, error) {
	// Snapshot node keys before the save: only a real change
	// re-applies the manual form.
	// 隧道开关/凭据/域名也在内：热开隧道后 form（wantConnector/
	// runWS/角色分流）必须重算，否则节点与面板分流失效到重启
	// （bug-hunt P0-6）。applyRelayToggle 只驱动连接器，不重算 form。
	reachKeys := []string{"NODE_TCP", "NODE_UDP",
		"NODE_WS", "NODE_HOST", "NODE_PORT", "DIRECT_ENABLE", "DISGUISE", "TUNNEL_MODE",
		"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST"}
	reachBefore := make(map[string]string, len(reachKeys))
	for _, k := range reachKeys {
		v := s.getEnv(k, "")
		switch k {
		case "NODE_TCP", "NODE_UDP", "NODE_WS":
			v = normNodeSwitch(v)
		}
		reachBefore[k] = v
	}
	updates := make(map[string]string)
	restart := false
	relayOn := s.tunnelRequested()
	for _, f := range adminFields(scope) {
		if s.envManaged(f.key) && !relayConsoleKey(f.key) {
			continue
		}
		raw, present := form[f.key]
		if !present || len(raw) == 0 {
			continue
		}
		v := strings.TrimSpace(raw[0])
		if f.kind == "secret" && len(form[f.key+"__clear"]) > 0 &&
			form[f.key+"__clear"][0] == "1" {
			// Explicit clear: empty alone means keep, so clearing
			// a secret needs its own unambiguous signal.
			updates[f.key] = ""
			if f.restart {
				restart = true
			}
			if f.key == "TUNNEL_SECRET" {
				relayOn = false
			}
			continue
		}
		if f.kind == "secret" && v == "" && f.key != "TUNNEL_SECRET" {
			continue // empty means keep the current value
		}
		// Normalise node switches before comparing: the form
		// submits auto/on/off, current is already normalised.
		if f.key == "NODE_TCP" || f.key == "NODE_UDP" || f.key == "NODE_WS" {
			if v != "auto" && v != "on" && v != "off" {
				return restart, fmt.Errorf("%s 取值不合法：%q", f.label, v)
			}
		}
		if v == s.adminFieldCurrent(f) {
			continue // unchanged: never pin, copy or take ownership
		}
		// Strict validation of changed values only. An illegal
		// value rejects the whole save honestly instead of being
		// silently skipped while the panel reports success; an
		// unchanged illegal env value does not block unrelated
		// edits (it was compared equal above and skipped).
		if f.kind == "toggle" && v != "1" && v != "0" {
			return restart, fmt.Errorf("%s 取值不合法：%q", f.label, v)
		}
		if f.kind == "select" {
			ok := false
			for _, opt := range f.options {
				if v == opt {
					ok = true
				}
			}
			if !ok {
				return restart, fmt.Errorf("%s 取值不合法：%q", f.label, v)
			}
		}
		limit := 512
		if f.key == "TUNNEL_SECRET" {
			limit = 4096
		}
		if len(v) > limit || strings.ContainsAny(v, "\r\n\x00") {
			return restart, fmt.Errorf("%s 过长或含非法字符，未保存", f.label)
		}
		if f.key == "PUBLIC_HOST" && v != "" && normalizeRelayHost(v) == "" {
			return restart, fmt.Errorf("隧道固定域名格式不正确（只填域名，不要带 https:// 或路径）")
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
		if f.key == "TUNNEL_ENABLE" {
			relayOn = v == "1"
		}
	}
	// Relay ownership is taken only by a real relay change: an
	// unrelated save while the tunnel is on must not write
	// RELAY_CONSOLE or mirror the credential/hostname into
	// settings (after which panel-variable changes stop working).
	_, relayToggled := updates["TUNNEL_ENABLE"]
	_, secretChanged := updates["TUNNEL_SECRET"]
	_, hostChanged := updates["PUBLIC_HOST"]
	relayRestart := secretChanged || hostChanged
	if _, modeChosen := updates["TUNNEL_MODE"]; relayToggled && relayOn && !modeChosen && reachTunnelModeOff(s) {
		// TUNNEL_MODE=off from the panel environment has no
		// console field on this variant: an explicit console
		// toggle-on is the escape hatch, recorded as a
		// console-owned empty tombstone that wins over env. An
		// explicit TUNNEL_MODE in this same save (e.g. fixed)
		// must never be overwritten by the tombstone.
		updates["TUNNEL_MODE"] = ""
	}
	relaySaved := relayToggled || relayRestart
	if secretChanged || hostChanged {
		// Token and fixed domain are a pair: exactly one set is a
		// dead tunnel that looks configured (token alone never
		// publishes a host, domain alone is ignored by the quick
		// tunnel). Reject the save with the way out spelled.
		effSecret := s.configuredRelayValue("TUNNEL_SECRET")
		if v, ok := updates["TUNNEL_SECRET"]; ok {
			effSecret = v
		}
		effHost := s.configuredRelayValue("PUBLIC_HOST")
		if v, ok := updates["PUBLIC_HOST"]; ok {
			effHost = v
		}
		if (effSecret == "") != (effHost == "") {
			return restart, fmt.Errorf("隧道令牌与固定域名须成对填写（固定隧道两个都填；临时隧道两个都清空）")
		}
	}
	if relaySaved {
		updates["RELAY_CONSOLE"] = "1"
	}
	{
		eff := func(key string) string {
			if v, ok := updates[key]; ok {
				return v
			}
			return s.getEnv(key, "")
		}
		if hp, at := eff("HONEYPOT_TOKEN"), eff("ACCESS_TOKEN"); hp != "" && hp == at {
			return restart, fmt.Errorf("诱饵凭据不能与订阅令牌相同（相同则诱饵永远不触发）")
		}
	}
	if len(updates) > 0 {
		if err := s.persistAdminSettings(updates); err != nil {
			return restart, err
		}
	}
	if _, ok := updates["SIM_PLAYERS"]; ok {
		s.syncSimPlayersMarker()
	}
	for _, k := range []string{"NOTIFY_ON", "NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_API", "NOTIFY_NAME"} {
		if _, ok := updates[k]; ok {
			// Hot enable / credential change: force a fresh card
			// to the (possibly new) destination and make sure
			// the watcher is running, instead of waiting for a
			// restart that may never come.
			s.mu.Lock()
			s.tgForceNotify = true
			s.mu.Unlock()
			s.startTelegramNotify()
			break
		}
	}
	if relaySaved {
		publishRelayEnv(updates)
	}
	switch {
	case relayToggled && !relayOn:
		s.applyRelayToggle(false, false)
	case relayRestart && s.tunnelRequested():
		// Token/host edited while the relay is (now) requested:
		// restart the connector in place with the new values.
		s.applyRelayToggle(true, true)
	case relayToggled:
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
			s.refreshSubscription()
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
