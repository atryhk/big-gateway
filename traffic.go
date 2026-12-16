package main

// Real traffic self-monitoring: counters for bytes that actually
// moved through this process, kept per day (90 days) plus a
// running total, persisted in the sealed state file traffic.dat
// (on disk as .c8, see neutralNames) so a restart does not lose
// them. Nothing here estimates or invents numbers: a counter only
// moves when a caller reports bytes it really handled, and the
// one figure this process cannot measure itself (the whole-site
// total across every deployment) is shown only as an operator-
// filled value, labelled as such.
//
// Counting contract for callers (trafficAdd / trafficConn):
//
//   - kind is one of "site" (this site's HTTP), "media" (media
//     library fetch + playback), "tcp", "udp", "ws" (the three
//     node transports). Unknown kinds are ignored.
//   - in  = bytes this process received (from a visitor, a node
//     client, or an upstream server it fetched from).
//   - out = bytes this process sent (to a visitor, a node
//     client, or an upstream server).
//   - Count application-layer bytes actually read/written, once
//     per direction per connection. The counting point differs
//     per kind, and the card says so instead of pretending the
//     kinds reconcile with each other or with the interface:
//     site counts the HTTP bytes exchanged with the visitor;
//     media counts both legs (in = fetched from the origin
//     server, out = sent to the player, so the same content is
//     counted once in each direction); a node relay (tcp/udp/
//     ws) reports the client-facing leg only (in = bytes read
//     from the client, out = bytes written back to the client)
//     and never the target-facing leg. Media counts body bytes
//     only. Presence traffic, UDP game datagrams, the encrypted
//     tunnel leg and this process's own other outbound traffic
//     are not in this ledger at all. Connection counts are not
//     one definition either: tcp counts accepted connections
//     including ones that never authenticate, ws counts
//     accepted connections including failed handshakes, and udp
//     counts each new peer once. TLS/TCP/IP headers,
//     retransmissions and keepalive overhead are NOT included.
//     The category sum is therefore not an interface total: the
//     gap to the interface counters is a residual (headers,
//     retransmissions, other processes in the namespace, the
//     uncounted legs, and the different time windows -- the
//     interface delta runs since process start while the
//     category total survives restarts), shown labelled as a
//     residual and never apportioned across the kinds.
//   - Negative values are clamped to zero; a failed or aborted
//     transfer counts only the bytes that really moved before
//     the failure, which is the caller's to report honestly.
//   - trafficConn records one accepted connection/session for
//     the kind (a cumulative count of connections, not the
//     number currently open).
//
// Persistence: adds only touch memory; a debounced writer seals
// the state to disk at most every trafficSaveDelay (15s). A
// failed write does not advance the written generation and does
// not clear the dirty flag, so the next debounce tick retries
// with the full counters instead of silently dropping them.

import (
	"encoding/json"
	"fmt"
	"html"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// trafficKinds is the fixed counter set, in display order.
var trafficKinds = []string{"site", "media", "tcp", "udp", "ws"}

// trafficKindLabels are the console labels. The public page uses
// its own wording and never names the node transports.
var trafficKindLabels = map[string]string{
	"site":  "站点 HTTP",
	"media": "媒体",
	"tcp":   "节点 TCP",
	"udp":   "节点 UDP",
	"ws":    "节点 WS",
}

func trafficKindOK(kind string) bool {
	_, ok := trafficKindLabels[kind]
	return ok
}

// trafficCounters is one kind's tally for one period.
type trafficCounters struct {
	In    int64 `json:"in"`
	Out   int64 `json:"out"`
	Conns int64 `json:"conns"`
}

// trafficState is the persisted shape: a running total per kind
// plus per-day tallies keyed by local date (YYYY-MM-DD). Daily
// entries older than 90 days are pruned on write; the total is
// never pruned.
type trafficState struct {
	Total map[string]*trafficCounters            `json:"total"`
	Daily map[string]map[string]*trafficCounters `json:"daily"`
}

func newTrafficState() *trafficState {
	return &trafficState{
		Total: map[string]*trafficCounters{},
		Daily: map[string]map[string]*trafficCounters{},
	}
}

type trafficRuntime struct {
	mu     sync.Mutex
	loaded bool
	st     *trafficState
	dirty  bool
	timer  *time.Timer
	// saveGen/writtenGen follow the media pattern: a snapshot
	// older than the last written generation is dropped, and a
	// failed write leaves writtenGen untouched so the retry
	// still carries every counter.
	saveGen    int64
	writtenGen int64
	// bumpGen advances on every counted add/conn. A flush
	// snapshots it together with the counters and may clear
	// dirty after its write only if bumpGen has not moved: an
	// add that raced the write is not in the snapshot, and
	// clearing dirty for it would drop its persistence until
	// some later add happened to re-arm the writer.
	bumpGen    int64
	saveMu     sync.Mutex
	saveWarnAt time.Time
}

var trafficRTs sync.Map // *runtimeState -> *trafficRuntime

func (s *runtimeState) trafficRT() *trafficRuntime {
	rt, _ := trafficRTs.LoadOrStore(s, &trafficRuntime{})
	return rt.(*trafficRuntime)
}

// trafficSaveDelay is the persistence debounce window. A var so
// tests can shrink it; production keeps 15s.
var trafficSaveDelay = 15 * time.Second

// trafficNow is the clock for day bucketing; a var for tests.
var trafficNow = time.Now

func trafficDayKey(t time.Time) string {
	return t.Format("2006-01-02")
}

// trafficDayZoneLabel names the zone the daily buckets use
// (the server's local zone, with its current UTC offset) so
// "today" on the cards is never read as the viewer's day.
func trafficDayZoneLabel() string {
	name, off := trafficNow().Zone()
	sign := "+"
	if off < 0 {
		sign = "-"
		off = -off
	}
	label := fmt.Sprintf("UTC%s%02d:%02d", sign, off/3600, off%3600/60)
	if sec := off % 60; sec != 0 {
		label += fmt.Sprintf(":%02d", sec)
	}
	if name != "" {
		return "服务器时区 " + name + "（" + label + "）"
	}
	return "服务器时区（" + label + "）"
}

// trafficLoadLocked reads the sealed state once. Caller holds
// rt.mu. A damaged main file is quarantined (never silently
// overwritten by the next save) and the .bak copy written by
// every save is tried next; only then do counters start from
// zero, with a console warning either way.
func (s *runtimeState) trafficLoadLocked(rt *trafficRuntime) *trafficState {
	if rt.loaded {
		return rt.st
	}
	rt.loaded = true
	rt.st = newTrafficState()
	path := s.statePath("traffic.dat")
	parse := func(raw []byte) *trafficState {
		var st trafficState
		if json.Unmarshal(raw, &st) != nil {
			return nil
		}
		if st.Total == nil {
			st.Total = map[string]*trafficCounters{}
		}
		if st.Daily == nil {
			st.Daily = map[string]map[string]*trafficCounters{}
		}
		// Drop anything outside the fixed kind set and clamp
		// negatives: a hand-edited or torn file must not mint
		// counters the display does not know how to label.
		for kind, c := range st.Total {
			if !trafficKindOK(kind) || c == nil {
				delete(st.Total, kind)
				continue
			}
			c.In, c.Out, c.Conns = max64(c.In, 0), max64(c.Out, 0), max64(c.Conns, 0)
		}
		for day, kinds := range st.Daily {
			if kinds == nil {
				delete(st.Daily, day)
				continue
			}
			for kind, c := range kinds {
				if !trafficKindOK(kind) || c == nil {
					delete(kinds, kind)
					continue
				}
				c.In, c.Out, c.Conns = max64(c.In, 0), max64(c.Out, 0), max64(c.Conns, 0)
			}
		}
		return &st
	}
	if raw, ok := readStateFile(path); ok && len(raw) > 0 {
		if st := parse(raw); st != nil {
			rt.st = st
			return rt.st
		}
		bad := path + ".bad-" + strconv.FormatInt(trafficNow().Unix(), 10)
		if err := os.Rename(path, bad); err == nil {
			_ = os.Chmod(bad, 0600)
			consoleLogPush("[warn] 流量统计状态损坏，原件已隔离为 " + bad + "，尝试从备份恢复")
		} else {
			consoleLogPush("[warn] 流量统计状态损坏且隔离失败，尝试从备份恢复")
		}
	} else if _, err := os.Stat(path); err == nil {
		// The file exists but did not open (damaged seal):
		// quarantine before any save can overwrite the only
		// copy, same as the media state.
		bad := path + ".bad-" + strconv.FormatInt(trafficNow().Unix(), 10)
		if err := os.Rename(path, bad); err == nil {
			_ = os.Chmod(bad, 0600)
			consoleLogPush("[warn] 流量统计状态损坏，原件已隔离为 " + bad + "，尝试从备份恢复")
		} else {
			consoleLogPush("[warn] 流量统计状态损坏且隔离失败，尝试从备份恢复")
		}
	}
	if raw, ok := readStateFile(path + ".bak"); ok && len(raw) > 0 {
		if st := parse(raw); st != nil {
			rt.st = st
			consoleLogPush("[warn] 流量统计已从备份恢复")
			rt.dirty = true
			rt.bumpGen++
			s.trafficScheduleLocked(rt)
			return rt.st
		}
		bad := path + ".bak.bad-" + strconv.FormatInt(trafficNow().Unix(), 10)
		if err := os.Rename(path+".bak", bad); err == nil {
			_ = os.Chmod(bad, 0600)
			consoleLogPush("[warn] 流量统计备份损坏，原件已隔离为 " + bad)
		}
	}
	return rt.st
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// trafficAddSat adds without wrapping past MaxInt64: a counter
// that wrapped negative would read as traffic going backwards.
func trafficAddSat(cur, delta int64) int64 {
	if delta <= 0 {
		return cur
	}
	if cur > math.MaxInt64-delta {
		return math.MaxInt64
	}
	return cur + delta
}

// trafficBumpLocked applies one delta to today + total. Caller
// holds rt.mu and has loaded the state.
func (s *runtimeState) trafficBumpLocked(rt *trafficRuntime, kind string, in, out, conns int64) {
	st := rt.st
	day := trafficDayKey(trafficNow())
	kinds, ok := st.Daily[day]
	if !ok {
		kinds = map[string]*trafficCounters{}
		st.Daily[day] = kinds
	}
	for _, m := range []map[string]*trafficCounters{st.Total, kinds} {
		c, ok := m[kind]
		if !ok {
			c = &trafficCounters{}
			m[kind] = c
		}
		c.In = trafficAddSat(c.In, in)
		c.Out = trafficAddSat(c.Out, out)
		c.Conns = trafficAddSat(c.Conns, conns)
	}
	rt.dirty = true
	rt.bumpGen++
	s.trafficScheduleLocked(rt)
}

// trafficAdd records bytes that really moved. See the counting
// contract at the top of this file. Safe for concurrent use;
// never blocks on disk.
func (s *runtimeState) trafficAdd(kind string, in, out int64) {
	if s == nil || !trafficKindOK(kind) {
		return
	}
	if in < 0 {
		in = 0
	}
	if out < 0 {
		out = 0
	}
	if in == 0 && out == 0 {
		return
	}
	rt := s.trafficRT()
	rt.mu.Lock()
	s.trafficLoadLocked(rt)
	s.trafficBumpLocked(rt, kind, in, out, 0)
	rt.mu.Unlock()
}

// trafficConn records one accepted connection/session for kind.
func (s *runtimeState) trafficConn(kind string) {
	if s == nil || !trafficKindOK(kind) {
		return
	}
	rt := s.trafficRT()
	rt.mu.Lock()
	s.trafficLoadLocked(rt)
	s.trafficBumpLocked(rt, kind, 0, 0, 1)
	rt.mu.Unlock()
}

// trafficScheduleLocked arms the debounce timer if none is
// pending. The first dirty add starts the 15s window; later adds
// inside the window coalesce into the same write, so persistence
// lag is bounded by one window no matter how busy traffic gets.
// Caller holds rt.mu.
func (s *runtimeState) trafficScheduleLocked(rt *trafficRuntime) {
	if rt.timer != nil {
		return
	}
	rt.timer = time.AfterFunc(trafficSaveDelay, func() {
		rt.mu.Lock()
		rt.timer = nil
		rt.mu.Unlock()
		s.trafficFlush()
	})
}

// trafficFlush writes the current counters if dirty. On failure
// the dirty flag and writtenGen stay put and a retry is armed,
// so no counted byte is dropped by a transient disk error. An
// add that lands while the write is in flight is not in the
// snapshot: bumpGen comparison keeps dirty set for it and the
// debounce is re-armed, so it persists on the next tick instead
// of being silently marked saved.
func (s *runtimeState) trafficFlush() {
	rt := s.trafficRT()
	rt.mu.Lock()
	s.trafficLoadLocked(rt)
	if !rt.dirty {
		rt.mu.Unlock()
		return
	}
	// Prune daily buckets beyond 90 days (today plus the
	// previous 89) before snapshotting.
	cutoff := trafficDayKey(trafficNow().AddDate(0, 0, -89))
	for day := range rt.st.Daily {
		if day < cutoff {
			delete(rt.st.Daily, day)
		}
	}
	raw, err := json.Marshal(rt.st)
	if err != nil {
		rt.mu.Unlock()
		consoleLogPush("[warn] 流量统计保存失败：" + err.Error())
		return
	}
	rt.saveGen++
	gen := rt.saveGen
	snapBump := rt.bumpGen
	rt.mu.Unlock()

	rt.saveMu.Lock()
	defer rt.saveMu.Unlock()
	if gen <= rt.writtenGen {
		return // a newer snapshot already landed
	}
	path := s.statePath("traffic.dat")
	if err := writeSealedState(path, raw); err != nil {
		rt.mu.Lock()
		warn := trafficNow().Sub(rt.saveWarnAt) >= time.Minute
		if warn {
			rt.saveWarnAt = trafficNow()
		}
		// Failure does not advance anything: dirty stays set
		// and the retry timer carries the full counters.
		s.trafficScheduleLocked(rt)
		rt.mu.Unlock()
		if warn {
			consoleLogPush("[warn] 流量统计保存失败：" + err.Error())
		}
		return
	}
	rt.writtenGen = gen
	// Best-effort backup: the main file already landed, a failed
	// .bak must not report the save as failed.
	_ = writeSealedState(path+".bak", raw)
	rt.mu.Lock()
	// Only clear dirty when no add raced the write. bumpGen
	// moves on every add, so a raced add (absent from the
	// snapshot just written) keeps dirty set; re-arm the
	// debounce here as well, because the raced add may have
	// found a timer already pending whose flush is this one.
	if rt.bumpGen == snapBump {
		rt.dirty = false
	} else {
		rt.dirty = true
		s.trafficScheduleLocked(rt)
	}
	rt.mu.Unlock()
}

// trafficSnapshot returns copies of today's and the total
// counters per kind (zero-filled for kinds never seen).
func (s *runtimeState) trafficSnapshot() (today, total map[string]trafficCounters) {
	rt := s.trafficRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st := s.trafficLoadLocked(rt)
	today = map[string]trafficCounters{}
	total = map[string]trafficCounters{}
	dayKinds := st.Daily[trafficDayKey(trafficNow())]
	for _, kind := range trafficKinds {
		if c := dayKinds[kind]; c != nil {
			today[kind] = *c
		}
		if c := st.Total[kind]; c != nil {
			total[kind] = *c
		}
	}
	return today, total
}

// trafficFmtBytes renders a byte count for humans (1024-based).
func trafficFmtBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	v := float64(n)
	u := 0
	for v >= 1024 && u < len(units)-1 {
		v /= 1024
		u++
	}
	if u == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.2f %s", v, units[u])
}

// trafficManualLine renders the whole-site total row for the
// console. This process cannot measure other deployments, so
// the figure comes from the operator-filled
// TRAFFIC_MANUAL_TOTAL_BYTES (with an optional
// TRAFFIC_MANUAL_NOTE) and is always labelled as filled in by
// hand; unset says so plainly instead of showing a made-up
// number. The note is shown on the public page too, so the
// console labels it publicly visible -- the operator must not
// put anything private in it.
func (s *runtimeState) trafficManualLine() string {
	return s.trafficManualLineFor(false)
}

// trafficManualLinePublic is the same row for the public page:
// an unset (or unusable) figure is just 未填写 there, with no
// backend variable name and no filling instructions.
func (s *runtimeState) trafficManualLinePublic() string {
	return s.trafficManualLineFor(true)
}

func (s *runtimeState) trafficManualLineFor(public bool) string {
	raw := strings.TrimSpace(s.getEnv("TRAFFIC_MANUAL_TOTAL_BYTES", ""))
	note := strings.TrimSpace(s.getEnv("TRAFFIC_MANUAL_NOTE", ""))
	notePart := ""
	if note != "" {
		if public {
			notePart = "；备注：" + html.EscapeString(note)
		} else {
			notePart = "；备注（公开可见）：" + html.EscapeString(note)
		}
	}
	if raw == "" {
		if public {
			return "全站汇总·后台填写：未填写" + notePart
		}
		return "全站汇总·后台填写：未填写（在后台变量 TRAFFIC_MANUAL_TOTAL_BYTES 填写真值后显示）" + notePart
	}
	// Same parse as the backend save path (ParseUint 64), so
	// every value the backend accepted also displays here:
	// values above MaxInt64 saturate instead of reading as
	// unrecognisable.
	u, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		if public {
			return "全站汇总·后台填写：未填写" + notePart
		}
		return "全站汇总·后台填写：填写值无法识别（请填纯数字字节数），当前不显示汇总数" + notePart
	}
	n := int64(math.MaxInt64)
	if u <= math.MaxInt64 {
		n = int64(u)
	}
	return fmt.Sprintf("全站汇总·后台填写：%s（%d 字节）", trafficFmtBytes(n), n) + notePart
}

// --- network interface comparison -------------------------------------
//
// /proc/net/dev counters cover the whole network namespace
// (every process, plus protocol headers and retransmissions),
// so they read higher than the application counters above. The
// console card shows the growth since this process started as a
// cross-check, labelled as such; loopback is excluded because
// local legs would double-count payload already reported.

// trafficNetDevPath is a var so tests can point it at a fixture.
var trafficNetDevPath = "/proc/net/dev"

// Baseline captured at package init, i.e. when the core loads --
// the closest this code gets to process start.
var (
	trafficIfaceBaseIn  int64
	trafficIfaceBaseOut int64
	trafficIfaceBaseOK  bool
)

func init() {
	trafficIfaceBaseIn, trafficIfaceBaseOut, trafficIfaceBaseOK = trafficReadNetDev()
}

// trafficReadNetDev sums receive/transmit bytes over all
// non-loopback interfaces. ok is false when the file cannot be
// read or holds no usable interface line.
func trafficReadNetDev() (in, out int64, ok bool) {
	raw, err := os.ReadFile(trafficNetDevPath)
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		if strings.TrimSpace(name) == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseInt(fields[0], 10, 64)
		tx, err2 := strconv.ParseInt(fields[8], 10, 64)
		if err1 != nil || err2 != nil || rx < 0 || tx < 0 {
			continue
		}
		in += rx
		out += tx
		ok = true
	}
	return in, out, ok
}

// trafficIfaceLine renders the interface cross-check row,
// saying plainly when the counters cannot be read.
func trafficIfaceLine() string {
	if !trafficIfaceBaseOK {
		return "网卡对照（/proc/net/dev）：进程启动时读不到网卡计数，无法给出增量"
	}
	in, out, ok := trafficReadNetDev()
	if !ok {
		return "网卡对照（/proc/net/dev）：现在读不到网卡计数，无法给出增量"
	}
	dIn, dOut := in-trafficIfaceBaseIn, out-trafficIfaceBaseOut
	note := ""
	if dIn < 0 || dOut < 0 {
		// Interface counters reset (interface recreated):
		// show the current values and say why they are not a
		// clean since-start delta.
		if dIn < 0 {
			dIn = in
		}
		if dOut < 0 {
			dOut = out
		}
		note = "（网卡计数中途重置过，重置方向显示当前值）"
	}
	return fmt.Sprintf("网卡对照（/proc/net/dev，不含回环）：本进程启动以来进 %s · 出 %s%s；"+
		"网卡数含同机其他进程与协议开销，且时段与上方分类累计不同（网卡只算本进程启动以来，分类累计含重启前）；"+
		"两者之差为残差，只明标为残差，不摊派到任何分类",
		trafficFmtBytes(dIn), trafficFmtBytes(dOut), note)
}

// trafficCardHTML is the console card: this deployment's real
// automatically-counted traffic (site HTTP, media, and each node
// transport with connection counts; today + total), the
// operator-filled whole-site row, and the interface cross-check.
func (s *runtimeState) trafficCardHTML() string {
	today, total := s.trafficSnapshot()
	var b strings.Builder
	b.WriteString(`<div class="card"><strong>流量统计</strong> ` +
		`<span class="muted">本站真实自动统计：应用层实际进出字节（不含协议头与重传），按日保留 90 天，重启不丢；` +
		`今日按` + html.EscapeString(trafficDayZoneLabel()) + `分日。` +
		`口径：各分类计数点不同——站点按与访客往来的 HTTP 字节计；` +
		`媒体进为从源站取回、出为发给播放端，只计正文（body）字节，同一内容进出各计一次（双腿）；` +
		`节点 TCP/UDP/WS 只计与客户端往来的一腿（进为客户端发来、出为发回客户端），与目标往来的一腿不计。` +
		`在线状态（presence）、UDP 游戏报文、隧道加密腿、本进程自身对外流量不在账内。` +
		`连接数定义不同：TCP 按接入计（含未鉴权的），WS 按接入计（含失败握手的），UDP 按新对端（peer）计，不可直接相加比较。</span>`)
	for _, kind := range trafficKinds {
		t, tot := today[kind], total[kind]
		// Site/media connection counts are not recorded by any
		// caller, so a 0 there would read as a measured zero;
		// omit the segment until a count actually exists. Node
		// kinds do record connections and keep showing 0.
		connSeg := func(c trafficCounters) string {
			if (kind == "site" || kind == "media") && c.Conns == 0 {
				return ""
			}
			return fmt.Sprintf(" · 连接 %d 次", c.Conns)
		}
		fmt.Fprintf(&b, `<p class="note">%s：今日进 %s · 出 %s%s；累计进 %s · 出 %s%s</p>`,
			html.EscapeString(trafficKindLabels[kind]),
			trafficFmtBytes(t.In), trafficFmtBytes(t.Out), connSeg(t),
			trafficFmtBytes(tot.In), trafficFmtBytes(tot.Out), connSeg(tot))
	}
	// This deployment's own sum across every kind, so the
	// operator can compare it against the hand-filled
	// whole-site figure below without adding rows by eye.
	var sumToday, sumTotal trafficCounters
	for _, kind := range trafficKinds {
		t, tot := today[kind], total[kind]
		sumToday.In += t.In
		sumToday.Out += t.Out
		sumTotal.In += tot.In
		sumTotal.Out += tot.Out
	}
	fmt.Fprintf(&b, `<p class="note">本站合计（各分类之和，非网卡总量）：今日进 %s · 出 %s；累计进 %s · 出 %s；`+
		`与网卡对照的差为残差（协议头、重传、同机其他进程、未计的腿与时段不同），不摊派到任何分类</p>`,
		trafficFmtBytes(sumToday.In), trafficFmtBytes(sumToday.Out),
		trafficFmtBytes(sumTotal.In), trafficFmtBytes(sumTotal.Out))
	b.WriteString(`<p class="note">` + s.trafficManualLine() + `</p>`)
	b.WriteString(`<p class="note">全站汇总的备注为公开可见文字（本站流量区同步显示），请勿填写私密内容。</p>`)
	b.WriteString(`<p class="note">` + html.EscapeString(trafficIfaceLine()) + `</p>`)
	b.WriteString(`</div>`)
	return b.String()
}

// trafficPublicHTML is the public-facing block: only this site's
// own service and media traffic (today + total) plus the
// operator-filled whole-site row. Node transports are never
// named or included here, and neither are backend variable
// names: an unfilled whole-site figure is just 未填写.
func (s *runtimeState) trafficPublicHTML() string {
	today, total := s.trafficSnapshot()
	var b strings.Builder
	b.WriteString(`<div class="card"><strong>本站流量</strong> ` +
		`<span class="muted">本站服务与媒体的真实流量统计，今日按` + html.EscapeString(trafficDayZoneLabel()) + `分日。` +
		`各分类计数点不同：本站服务按与访客往来的字节计；` +
		`媒体进为从源站取回、出为发给播放端，只计正文（body）字节，同一内容进出各计一次。</span>`)
	rows := []struct{ kind, label string }{
		{"site", "本站服务"},
		{"media", "媒体"},
	}
	for _, row := range rows {
		t, tot := today[row.kind], total[row.kind]
		fmt.Fprintf(&b, `<p class="note">%s：今日进 %s · 出 %s；累计进 %s · 出 %s</p>`,
			row.label,
			trafficFmtBytes(t.In), trafficFmtBytes(t.Out),
			trafficFmtBytes(tot.In), trafficFmtBytes(tot.Out))
	}
	b.WriteString(`<p class="note">` + s.trafficManualLinePublic() + `</p>`)
	b.WriteString(`</div>`)
	return b.String()
}

// trafficDailyDays lists the retained day keys, oldest first.
// Used by tests to prove the 90-day prune.
func (s *runtimeState) trafficDailyDays() []string {
	rt := s.trafficRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st := s.trafficLoadLocked(rt)
	days := make([]string, 0, len(st.Daily))
	for day := range st.Daily {
		days = append(days, day)
	}
	sort.Strings(days)
	return days
}
